//! Safe, zero-shell network diagnostics handlers for Malachite OS.
//! Every external tool is invoked directly via argv with strict allowlist validation,
//! bounded execution timeouts, and capped output buffers.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::state::AppContext;

const MAX_OUTPUT: usize = 16 * 1024;

#[derive(Deserialize)]
pub struct PingReq {
    pub target: String,
    pub count: Option<u8>,
}

#[derive(Deserialize)]
pub struct TraceReq {
    pub target: String,
    pub max_hops: Option<u8>,
}

#[derive(Deserialize)]
pub struct DnsLookupReq {
    pub host: String,
    pub record_type: Option<String>,
    pub server: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct ArpEntry {
    pub ip: String,
    pub dev: String,
    pub mac: String,
    pub state: String,
}

#[derive(Deserialize)]
pub struct ConntrackQuery {
    pub filter: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ConntrackEntry {
    pub proto: String,
    pub state: String,
    pub src: String,
    pub dst: String,
    pub sport: String,
    pub dport: String,
    pub bytes: u64,
    pub ttl_secs: u64,
}

#[derive(Deserialize)]
pub struct WolReq {
    pub mac: String,
    pub broadcast_ip: Option<String>,
}

pub fn is_valid_diag_target(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    if s.starts_with('-') || s.ends_with('-') || s.ends_with('.') || s.starts_with('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

pub fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let mac = mac.trim();
    let sep = if mac.contains(':') {
        ':'
    } else if mac.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts: Vec<&str> = mac.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return None;
        }
        bytes[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(bytes)
}

pub fn build_wol_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let off = 6 + i * 6;
        pkt[off..off + 6].copy_from_slice(&mac);
    }
    pkt
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str("\n... [output truncated]");
}

async fn run_cmd_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> (Option<i32>, String, bool) {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let not_found = e.kind() == std::io::ErrorKind::NotFound;
            return (None, format!("spawn error: {e}"), not_found);
        }
    };

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let mut text = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr_text = String::from_utf8_lossy(&output.stderr);
            if !stderr_text.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&stderr_text);
            }
            truncate_utf8(&mut text, MAX_OUTPUT);
            (output.status.code(), text, false)
        }
        Ok(Err(e)) => (None, format!("wait error: {e}"), false),
        Err(_) => (None, "Command timed out".to_string(), false),
    }
}

pub async fn diag_ping(
    State(ctx): State<AppContext>,
    Json(req): Json<PingReq>,
) -> impl IntoResponse {
    let target = req.target.trim().to_string();
    if !is_valid_diag_target(&target) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid IP address or hostname" })),
        );
    }
    let count = req.count.unwrap_or(4).clamp(1, 6);
    let count_str = count.to_string();
    let start = tokio::time::Instant::now();
    let (exit_code, output, _) = run_cmd_with_timeout(
        "ping",
        &["-c", &count_str, "-W", "2", "-n", "--", &target],
        Duration::from_secs(12),
    )
    .await;
    let duration_ms = start.elapsed().as_millis();
    ctx.state
        .read()
        .await
        .store
        .record_audit("admin", "diag_ping", &target, &format!("count={} exit={:?}", count, exit_code));
    (
        StatusCode::OK,
        Json(json!({
            "ok": exit_code == Some(0),
            "target": target,
            "count": count,
            "exit_code": exit_code,
            "output": output,
            "duration_ms": duration_ms
        })),
    )
}

pub async fn diag_traceroute(
    State(ctx): State<AppContext>,
    Json(req): Json<TraceReq>,
) -> impl IntoResponse {
    let target = req.target.trim().to_string();
    if !is_valid_diag_target(&target) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid IP address or hostname" })),
        );
    }
    let max_hops = req.max_hops.unwrap_or(15).clamp(1, 25);
    let hops_str = max_hops.to_string();
    let start = tokio::time::Instant::now();
    let (mut exit_code, mut output, not_found) = run_cmd_with_timeout(
        "traceroute",
        &["-n", "-m", &hops_str, "-w", "2", "-q", "1", "--", &target],
        Duration::from_secs(20),
    )
    .await;
    if not_found {
        let (ec2, out2, _) = run_cmd_with_timeout(
            "tracepath",
            &["-n", "-m", &hops_str, &target],
            Duration::from_secs(20),
        )
        .await;
        exit_code = ec2;
        output = out2;
    }
    let duration_ms = start.elapsed().as_millis();
    ctx.state
        .read()
        .await
        .store
        .record_audit("admin", "diag_traceroute", &target, &format!("hops={} exit={:?}", max_hops, exit_code));
    (
        StatusCode::OK,
        Json(json!({
            "ok": exit_code == Some(0),
            "target": target,
            "max_hops": max_hops,
            "exit_code": exit_code,
            "output": output,
            "duration_ms": duration_ms
        })),
    )
}

pub async fn diag_dns(
    State(ctx): State<AppContext>,
    Json(req): Json<DnsLookupReq>,
) -> impl IntoResponse {
    let host = req.host.trim().trim_end_matches('.').to_string();
    if !is_valid_diag_target(&host) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid hostname or IP" })),
        );
    }
    let record_type = req
        .record_type
        .as_deref()
        .unwrap_or("A")
        .trim()
        .to_ascii_uppercase();
    if !matches!(
        record_type.as_str(),
        "A" | "AAAA" | "MX" | "TXT" | "NS" | "CNAME" | "PTR" | "SOA"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Unsupported DNS record type" })),
        );
    }
    let server = match req.server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s.parse::<IpAddr>().is_ok() => s.to_string(),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Invalid DNS server IP" })),
            );
        }
        None => "127.0.0.1".to_string(),
    };

    let server_at = format!("@{}", server);
    let (exit_code, output, not_found) = run_cmd_with_timeout(
        "dig",
        &["+time=2", "+tries=1", "+noall", "+answer", "+stats", &server_at, &host, &record_type],
        Duration::from_secs(6),
    )
    .await;

    let mut resolved_ips = Vec::new();
    let (ok, final_output) = if not_found {
        match tokio::net::lookup_host((host.as_str(), 0u16)).await {
            Ok(addrs) => {
                let mut seen = std::collections::HashSet::new();
                for a in addrs {
                    let ip = a.ip().to_string();
                    if seen.insert(ip.clone()) {
                        resolved_ips.push(ip);
                    }
                }
                let out = format!(
                    ";; dig not installed; resolved via system resolver\n{}",
                    resolved_ips
                        .iter()
                        .map(|ip| format!("{host}\tIN\t{}\t{ip}", if ip.contains(':') { "AAAA" } else { "A" }))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
                (!resolved_ips.is_empty(), out)
            }
            Err(e) => (false, format!("Lookup failed: {e}")),
        }
    } else {
        for line in output.lines() {
            if line.starts_with(';') || line.trim().is_empty() {
                continue;
            }
            if let Some(last) = line.split_whitespace().last() {
                let clean = last.trim_end_matches('.');
                if clean.parse::<IpAddr>().is_ok() {
                    resolved_ips.push(clean.to_string());
                }
            }
        }
        (exit_code == Some(0), output)
    };

    ctx.state
        .read()
        .await
        .store
        .record_audit("admin", "diag_dns", &host, &format!("{} @{}", record_type, server));
    (
        StatusCode::OK,
        Json(json!({
            "ok": ok,
            "host": host,
            "record_type": record_type,
            "server": server,
            "output": final_output,
            "resolved_ips": resolved_ips
        })),
    )
}

pub async fn diag_arp() -> impl IntoResponse {
    let (ec, out, _) = run_cmd_with_timeout("ip", &["-j", "neigh", "show"], Duration::from_secs(4)).await;
    let mut entries = Vec::new();
    if ec == Some(0) {
        if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str(&out) {
            for item in arr {
                let ip = item.get("dst").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if ip.is_empty() {
                    continue;
                }
                let dev = item.get("dev").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let mac = item.get("lladdr").and_then(|v| v.as_str()).unwrap_or("—").to_string();
                let state = item
                    .get("state")
                    .and_then(|v| {
                        v.as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str())
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                            .or_else(|| v.as_str().map(String::from))
                    })
                    .unwrap_or_default();
                entries.push(ArpEntry { ip, dev, mac, state });
            }
        }
    }
    if entries.is_empty() {
        let (ec2, out2, _) = run_cmd_with_timeout("ip", &["neigh", "show"], Duration::from_secs(4)).await;
        if ec2 == Some(0) {
            entries = parse_ip_neigh_text(&out2);
        }
    }
    (StatusCode::OK, Json(json!({ "ok": true, "entries": entries })))
}

fn parse_ip_neigh_text(text: &str) -> Vec<ArpEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let tok: Vec<&str> = line.split_whitespace().collect();
        if tok.len() < 3 {
            continue;
        }
        let ip = tok[0].to_string();
        let mut dev = String::new();
        let mut mac = String::from("—");
        for i in 0..tok.len().saturating_sub(1) {
            if tok[i] == "dev" {
                dev = tok[i + 1].to_string();
            } else if tok[i] == "lladdr" {
                mac = tok[i + 1].to_string();
            }
        }
        let state = tok.last().copied().unwrap_or("").to_string();
        entries.push(ArpEntry { ip, dev, mac, state });
    }
    entries
}

pub async fn diag_conntrack(Query(q): Query<ConntrackQuery>) -> impl IntoResponse {
    use tokio::io::{AsyncBufReadExt, BufReader};

    const MAX_SCAN_LINES: usize = 50_000;
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    let filter = q
        .filter
        .as_deref()
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty());

    let mut total = 0usize;
    let mut entries = Vec::new();
    let mut push_line = |line: &str| {
        if let Some(entry) = parse_conntrack_line(line) {
            if let Some(ref f) = filter {
                let hay = format!(
                    "{} {} {} {} {} {}",
                    entry.proto, entry.state, entry.src, entry.dst, entry.sport, entry.dport
                )
                .to_ascii_lowercase();
                if !hay.contains(f.as_str()) {
                    return;
                }
            }
            total += 1;
            if entries.len() < limit {
                entries.push(entry);
            }
        }
    };

    if let Ok(file) = tokio::fs::File::open("/proc/net/nf_conntrack").await {
        let mut lines = BufReader::new(file).lines();
        let mut scanned = 0usize;
        while scanned < MAX_SCAN_LINES {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    scanned += 1;
                    push_line(&line);
                }
                _ => break,
            }
        }
    } else {
        let (ec, out, _) = run_cmd_with_timeout("conntrack", &["-L", "-n"], Duration::from_secs(4)).await;
        if ec == Some(0) {
            for line in out.lines().take(MAX_SCAN_LINES) {
                push_line(line);
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "total": total, "entries": entries })),
    )
}

pub fn parse_conntrack_line(line: &str) -> Option<ConntrackEntry> {
    // Supports both `/proc/net/nf_conntrack`:
    //   `ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=54321 dport=443 packets=10 bytes=1024 ...`
    // and `conntrack -L -n`:
    //   `tcp 6 431999 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=54321 dport=443 ...`
    let tok: Vec<&str> = line.split_whitespace().collect();
    if tok.len() < 6 {
        return None;
    }
    let mut idx = 0;
    if tok[0] == "ipv4" || tok[0] == "ipv6" {
        idx = 2;
    }
    if idx + 2 >= tok.len() {
        return None;
    }
    let proto = tok[idx].to_ascii_uppercase();
    let ttl_secs = tok.get(idx + 2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let mut state = String::new();
    let mut src = String::new();
    let mut dst = String::new();
    let mut sport = String::new();
    let mut dport = String::new();
    let mut bytes: u64 = 0;

    for &t in &tok[idx + 2..] {
        if let Some(v) = t.strip_prefix("src=") {
            if src.is_empty() {
                src = v.to_string();
            }
        } else if let Some(v) = t.strip_prefix("dst=") {
            if dst.is_empty() {
                dst = v.to_string();
            }
        } else if let Some(v) = t.strip_prefix("sport=") {
            if sport.is_empty() {
                sport = v.to_string();
            }
        } else if let Some(v) = t.strip_prefix("dport=") {
            if dport.is_empty() {
                dport = v.to_string();
            }
        } else if let Some(v) = t.strip_prefix("bytes=") {
            bytes = bytes.saturating_add(v.parse::<u64>().unwrap_or(0));
        } else if matches!(
            t,
            "ESTABLISHED" | "SYN_SENT" | "SYN_RECV" | "FIN_WAIT" | "TIME_WAIT" | "CLOSE_WAIT" | "CLOSE" | "LISTEN"
        ) && state.is_empty()
        {
            state = t.to_string();
        } else if (t == "[ASSURED]" || t == "[UNREPLIED]") && state.is_empty() {
            state = t.trim_matches(|c| c == '[' || c == ']').to_string();
        }
    }
    if src.is_empty() || dst.is_empty() {
        return None;
    }
    if state.is_empty() {
        state = "ACTIVE".into();
    }
    Some(ConntrackEntry {
        proto,
        state,
        src,
        dst,
        sport,
        dport,
        bytes,
        ttl_secs,
    })
}

pub async fn diag_wol(
    State(ctx): State<AppContext>,
    Json(req): Json<WolReq>,
) -> impl IntoResponse {
    let Some(mac_bytes) = parse_mac_bytes(&req.mac) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid MAC address (expected XX:XX:XX:XX:XX:XX)" })),
        );
    };
    let bcast_ip: Ipv4Addr = match req.broadcast_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => match s.parse::<Ipv4Addr>() {
            Ok(ip) => ip,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Invalid IPv4 broadcast address" })),
                );
            }
        },
        None => Ipv4Addr::BROADCAST,
    };

    let packet = build_wol_packet(mac_bytes);
    let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("UDP bind failed: {e}") })),
            );
        }
    };
    if let Err(e) = sock.set_broadcast(true) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("SO_BROADCAST failed: {e}") })),
        );
    }
    if let Err(e) = sock.send_to(&packet, (bcast_ip, 9)).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("WoL send failed: {e}") })),
        );
    }

    let mac_norm = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac_bytes[0], mac_bytes[1], mac_bytes[2], mac_bytes[3], mac_bytes[4], mac_bytes[5]
    );
    ctx.state
        .read()
        .await
        .store
        .record_audit("admin", "diag_wol", &mac_norm, &format!("Sent 102B magic packet to {}:9", bcast_ip));
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "mac": mac_norm, "broadcast": format!("{}:9", bcast_ip) })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_diag_targets_strictly() {
        assert!(is_valid_diag_target("1.1.1.1"));
        assert!(is_valid_diag_target("2606:4700:4700::1111"));
        assert!(is_valid_diag_target("cloudflare.com"));
        assert!(!is_valid_diag_target("-c 1 1.1.1.1"));
        assert!(!is_valid_diag_target("1.1.1.1; id"));
        assert!(!is_valid_diag_target("$(whoami).evil.com"));
        assert!(!is_valid_diag_target(""));
    }

    #[test]
    fn builds_valid_102_byte_wol_magic_packet() {
        let mac = parse_mac_bytes("aa:bb:cc:dd:ee:ff").unwrap();
        let pkt = build_wol_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
    }

    #[test]
    fn parses_proc_net_nf_conntrack_line() {
        let line = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=54321 dport=443 packets=10 bytes=1024 src=1.1.1.1 dst=192.168.1.10 sport=443 dport=54321 packets=5 bytes=512 [ASSURED] mark=0 use=2";
        let e = parse_conntrack_line(line).unwrap();
        assert_eq!(e.proto, "TCP");
        assert_eq!(e.state, "ESTABLISHED");
        assert_eq!(e.src, "192.168.1.10");
        assert_eq!(e.dst, "1.1.1.1");
        assert_eq!(e.sport, "54321");
        assert_eq!(e.dport, "443");
        assert_eq!(e.bytes, 1536);
        assert_eq!(e.ttl_secs, 431999);
    }
}
