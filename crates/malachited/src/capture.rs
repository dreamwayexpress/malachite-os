//! Live Linux `AF_PACKET` raw wire-capture driver for Malachite OS.
//!
//! Captures real Ethernet frames (including 802.1Q VLAN trunks from Intel X520-DA2 / i350 NICs),
//! parses IPv4 + TCP/UDP headers, extracts Layer-7 DPI metadata (TLS SNI/JA4, DNS/DGA, HTTP,
//! SSH, QUIC, WireGuard), and feeds live `FlowObservation` events directly into `malachite-ml`.

use std::ffi::CString;
use std::net::Ipv4Addr;

use chrono::Utc;
use malachite_dpi::inspect_l7_payload_bidirectional;
use malachite_ml::FlowObservation;
use tracing::{info, warn};
use uuid::Uuid;

use crate::state::SharedState;

/// Parse a raw Ethernet frame (supporting optional 802.1Q VLAN tag) into an enriched `FlowObservation`.
pub fn parse_ethernet_frame(frame: &[u8]) -> Option<FlowObservation> {
    if frame.len() < 14 {
        return None;
    }

    let mut eth_type = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;

    // Unwrap 802.1Q / QinQ VLAN tags (e.g. X520-DA2 10GbE trunk)
    while (eth_type == 0x8100 || eth_type == 0x88a8) && offset + 4 <= frame.len() {
        eth_type = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }

    // IPv4 only for initial fast-path parser
    if eth_type != 0x0800 || offset + 20 > frame.len() {
        return None;
    }

    let ip = &frame[offset..];
    let version = ip[0] >> 4;
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if version != 4 || ihl < 20 || ihl > ip.len() {
        return None;
    }

    let total_len = usize::min(u16::from_be_bytes([ip[2], ip[3]]) as usize, ip.len());
    if total_len < ihl {
        return None;
    }

    let proto = ip[9];
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).to_string();
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]).to_string();
    let l4 = &ip[ihl..total_len];

    let (src_port, dst_port, proto_name, l4_payload) = match proto {
        6 if l4.len() >= 20 => {
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            let payload = if data_off <= l4.len() {
                &l4[data_off..]
            } else {
                &[]
            };
            (sp, dp, "TCP", payload)
        }
        17 if l4.len() >= 8 => {
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            (sp, dp, "UDP", &l4[8..])
        }
        1 => (0, 0, "ICMP", &[][..]),
        _ => return None,
    };

    let dpi = inspect_l7_payload_bidirectional(proto, src_port, dst_port, l4_payload);

    Some(FlowObservation {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto: proto_name.to_string(),
        bytes_out: total_len as u64,
        bytes_in: 0,
        packets: 1,
        dpi,
    })
}

/// Spawn a blocking OS thread capturing live frames from `iface` via Linux `AF_PACKET` (`SOCK_RAW`).
/// Uses a bounded channel + 250ms 5-tuple flow coalescer so multi-gigabit traffic never spawns
/// unbounded Tokio tasks or blows up RAM/CPU while still forwarding L7 DPI frames immediately.
/// Requires `CAP_NET_RAW` (granted automatically by `malachited.service` on bare-metal Malachite OS).
pub fn spawn_af_packet_capture(iface: String, state: SharedState) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<FlowObservation>(512);
    let consumer_state = state.clone();
    tokio::spawn(async move {
        let mut batch = Vec::with_capacity(64);
        while let Some(first) = rx.recv().await {
            batch.clear();
            batch.push(first);
            while batch.len() < 64 {
                match rx.try_recv() {
                    Ok(item) => batch.push(item),
                    Err(_) => break,
                }
            }
            let mut guard = consumer_state.write().await;
            for obs in batch.drain(..) {
                guard.ingest_flow(obs);
            }
        }
    });

    std::thread::spawn(move || {
        match open_af_packet_socket(&iface) {
            Ok(fd) => {
                info!("Live AF_PACKET wire capture active on interface '{}'", iface);
                let mut buf = vec![0u8; 65536];
                let mut coalesced: std::collections::HashMap<(String, String, u16, u16, String), FlowObservation> =
                    std::collections::HashMap::with_capacity(256);
                let mut last_flush = std::time::Instant::now();
                loop {
                    let n = unsafe {
                        libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                    };
                    if n <= 0 {
                        continue;
                    }
                    if let Some(obs) = parse_ethernet_frame(&buf[..n as usize]) {
                        let has_l7_signal = obs.dpi.sni.is_some()
                            || obs.dpi.dns_query.is_some()
                            || obs.dpi.ja4.is_some()
                            || obs.dpi.prompt_injection_detected
                            || obs.dpi.offensive_tool_match.is_some()
                            || obs.dpi.suricata_signature.is_some();

                        if has_l7_signal {
                            let _ = tx.try_send(obs);
                        } else {
                            let key = (
                                obs.src_ip.clone(),
                                obs.dst_ip.clone(),
                                obs.src_port,
                                obs.dst_port,
                                obs.proto.clone(),
                            );
                            if let Some(existing) = coalesced.get_mut(&key) {
                                existing.bytes_out = existing.bytes_out.saturating_add(obs.bytes_out);
                                existing.packets = existing.packets.saturating_add(obs.packets);
                                existing.timestamp = obs.timestamp;
                            } else if coalesced.len() < 512 {
                                coalesced.insert(key, obs);
                            }
                        }

                        if last_flush.elapsed() >= std::time::Duration::from_millis(250)
                            || coalesced.len() >= 256
                        {
                            for (_, agg) in coalesced.drain() {
                                let _ = tx.try_send(agg);
                            }
                            last_flush = std::time::Instant::now();
                        }
                    }
                }
            }
            Err(err) => {
                warn!(
                    "Could not open AF_PACKET capture on '{}' ({}); continuing without live wire sniff.",
                    iface, err
                );
            }
        }
    });
}

fn open_af_packet_socket(iface: &str) -> Result<i32, String> {
    let c_iface = CString::new(iface).map_err(|e| e.to_string())?;
    let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if ifindex == 0 {
        return Err(format!("interface '{}' not found", iface));
    }

    let eth_p_all = (libc::ETH_P_ALL as u16).to_be() as i32;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, eth_p_all) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_PACKET) failed: {} (needs CAP_NET_RAW or root)",
            std::io::Error::last_os_error()
        ));
    }

    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    sll.sll_ifindex = ifindex as i32;

    let rc = unsafe {
        libc::bind(
            fd,
            (&sll as *const libc::sockaddr_ll) as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("bind('{}') failed: {}", iface, err));
    }

    Ok(fd)
}

/// Tail Suricata's `eve.json` alert stream asynchronously and inject live IDS signature alerts
/// into `malachite-ml` (`FlowObservation` with `suricata_signature` + `suricata_severity`).
/// Seeks to EOF on startup to avoid replaying historical alerts and automatically recovers
/// across log rotation/truncation or Suricata restarts.
pub fn spawn_suricata_eve_tailer(path: std::path::PathBuf, state: SharedState) {
    tokio::spawn(async move {
        use std::io::{BufRead, Seek, SeekFrom};
        let mut offset: u64 = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(500));
        loop {
            interval.tick().await;
            let p = path.clone();
            let prev_off = offset;
            let read_res = tokio::task::spawn_blocking(move || -> Option<(u64, Vec<String>)> {
                let meta = std::fs::metadata(&p).ok()?;
                let mut file = std::fs::File::open(&p).ok()?;
                let mut start = prev_off;
                if meta.len() < start {
                    // File rotated or truncated
                    start = 0;
                }
                if meta.len() == start {
                    return Some((start, Vec::new()));
                }
                file.seek(SeekFrom::Start(start)).ok()?;
                let mut reader = std::io::BufReader::new(file);
                let mut lines = Vec::new();
                let mut cur = start;
                // Cap per-tick ingestion to 128 lines (max 16 KiB/line) to bound CPU/RAM
                use std::io::Read;
                for _ in 0..128 {
                    let mut buf = String::new();
                    match reader.by_ref().take(16_385).read_line(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if buf.len() > 16_384 {
                                // Oversized line — advance past it safely and discard
                                cur = cur.saturating_add(n as u64);
                                continue;
                            }
                            if !buf.ends_with('\n') {
                                // Partial line at EOF — do not advance offset; retry next tick
                                break;
                            }
                            cur = cur.saturating_add(n as u64);
                            if buf.contains("\"event_type\":\"alert\"") {
                                lines.push(buf);
                            }
                        }
                        Err(_) => break,
                    }
                }
                Some((cur, lines))
            })
            .await
            .ok()
            .flatten();

            let Some((new_off, lines)) = read_res else {
                continue;
            };
            offset = new_off;
            if lines.is_empty() {
                continue;
            }
            let mut parsed_obs = Vec::new();
            for line in lines {
                if let Some(alert) = malachite_dpi::parse_suricata_eve_line(&line) {
                    if malachite_ml::is_informational_suricata_signature(&alert.signature) {
                        continue;
                    }
                    let mut dpi = malachite_dpi::DpiMetadata::default();
                    dpi.app_name = format!("Suricata ({})", alert.category);
                    dpi.app_category = Some(malachite_dpi::AppCategory::Suspicious);
                    dpi.suricata_signature = Some(alert.signature);
                    dpi.suricata_severity = Some(alert.severity);
                    parsed_obs.push(FlowObservation {
                        id: Uuid::new_v4().to_string(),
                        timestamp: Utc::now(),
                        src_ip: alert.src_ip,
                        dst_ip: alert.dest_ip,
                        src_port: alert.src_port.unwrap_or(0),
                        dst_port: alert.dest_port.unwrap_or(0),
                        proto: alert.proto,
                        bytes_out: 0,
                        bytes_in: 0,
                        packets: 1,
                        dpi,
                    });
                }
            }
            if !parsed_obs.is_empty() {
                let mut guard = state.write().await;
                for obs in parsed_obs {
                    guard.ingest_flow(obs);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vlan_tagged_ipv4_udp_dns_frame() {
        // Ethernet dst(6) + src(6) + 802.1Q (0x8100, VLAN 30) + EtherType IPv4 (0x0800)
        let mut frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc,
            0x81, 0x00, 0x00, 0x1e, // 802.1Q VLAN 30
            0x08, 0x00, // IPv4
        ];

        // DNS query for "malachiteos.com"
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in ["malachiteos", "com"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let udp_len = (8 + dns.len()) as u16;
        let ip_len = (20 + udp_len) as u16;

        // IPv4 header: 192.168.30.42 -> 1.1.1.1, proto=17 (UDP)
        frame.extend_from_slice(&[
            0x45, 0x00,
            (ip_len >> 8) as u8, (ip_len & 0xff) as u8,
            0x00, 0x01, 0x00, 0x00,
            0x40, 17, 0x00, 0x00,
            192, 168, 30, 42,
            1, 1, 1, 1,
        ]);

        // UDP header: 51234 -> 53
        frame.extend_from_slice(&[
            (51234u16 >> 8) as u8, (51234u16 & 0xff) as u8,
            0x00, 53,
            (udp_len >> 8) as u8, (udp_len & 0xff) as u8,
            0x00, 0x00,
        ]);
        frame.extend_from_slice(&dns);

        let obs = parse_ethernet_frame(&frame).expect("valid frame");
        assert_eq!(obs.src_ip, "192.168.30.42");
        assert_eq!(obs.dst_ip, "1.1.1.1");
        assert_eq!(obs.dst_port, 53);
        assert_eq!(obs.dpi.dns_query.as_deref(), Some("malachiteos.com"));
    }
}
