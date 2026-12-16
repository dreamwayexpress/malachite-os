#![no_std]
#![no_main]

//! MalachiteRouter Aya eBPF XDP Fast-Path Program.
//!
//! Enforces sub-millisecond automated defense directly at the NIC ingress driver:
//! 1. `XDP_BLOCKLIST` (LPM Trie): Drops malicious external/internal IPs & CIDRs.
//! 2. `XDP_QUARANTINE` (HashMap): Isolates compromised LAN hosts from lateral RFC1918 traffic.
//! 3. `XDP_RATELIMIT` (HashMap): Token-bucket throttles anomalous endpoints.
//! 4. `FLOW_EVENTS` (RingBuf): Streams compact 5-tuple metadata to `malachited` for DPI & ML.

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{lpm_trie::Key as LpmKey, HashMap, LpmTrie, PerCpuArray, RingBuf},
    programs::XdpContext,
};
use malachite_common::{
    BlockEntry, FlowEvent, QuarantineEntry, RateLimitState, XdpActionCode, XdpStats,
};

const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[repr(C)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    ether_type: u16,
}

#[repr(C)]
struct Ipv4Hdr {
    ver_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    proto: u8,
    check: u16,
    src_addr: u32,
    dst_addr: u32,
}

#[repr(C)]
struct TcpHdr {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack_seq: u32,
    doff_res: u8,
    flags: u8,
    window: u16,
    check: u16,
    urg_ptr: u16,
}

#[repr(C)]
struct UdpHdr {
    src_port: u16,
    dst_port: u16,
    len: u16,
    check: u16,
}

/// IPv4 CIDR blocklist populated atomically by `malachited` / Tier-1 ML defense.
#[map]
static XDP_BLOCKLIST: LpmTrie<u32, BlockEntry> = LpmTrie::with_max_entries(65_536, 0);

/// Compromised LAN hosts isolated from lateral RFC1918 movement.
#[map]
static XDP_QUARANTINE: HashMap<u32, QuarantineEntry> = HashMap::with_max_entries(4_096, 0);

/// Per-source token-bucket rate limiter / tarpit.
#[map]
static XDP_RATELIMIT: HashMap<u32, RateLimitState> = HashMap::with_max_entries(4_096, 0);

/// Per-CPU counters read by `malachited` for live throughput & drop dashboards.
#[map]
static XDP_STATS: PerCpuArray<XdpStats> = PerCpuArray::with_max_entries(1, 0);

/// Zero-copy RingBuf delivering compact flow telemetry events to userspace.
#[map]
static FLOW_EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

/// Returns true if an IPv4 address (network byte order) is in RFC1918 private space.
#[inline(always)]
fn is_rfc1918(ip_be: u32) -> bool {
    let ip = u32::from_be(ip_be);
    let b0 = (ip >> 24) as u8;
    let b1 = ((ip >> 16) & 0xff) as u8;
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    b0 == 10 || (b0 == 172 && (16..=31).contains(&b1)) || (b0 == 192 && b1 == 168)
}

#[xdp]
pub fn malachite_xdp_ingress(ctx: XdpContext) -> u32 {
    match try_malachite_xdp(&ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

fn try_malachite_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let eth = unsafe { &*ptr_at::<EthHdr>(ctx, 0)? };
    if u16::from_be(eth.ether_type) != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip_offset = mem::size_of::<EthHdr>();
    let ip = unsafe { &*ptr_at::<Ipv4Hdr>(ctx, ip_offset)? };
    let ihl = ((ip.ver_ihl & 0x0f) as usize) * 4;
    if ihl < mem::size_of::<Ipv4Hdr>() {
        return Ok(xdp_action::XDP_PASS);
    }

    let src_ip = ip.src_addr;
    let dst_ip = ip.dst_addr;
    let proto = ip.proto;
    let pkt_len = u16::from_be(ip.tot_len) as u32;
    let now_ns = unsafe { bpf_ktime_get_ns() };

    let l4_offset = ip_offset + ihl;
    let (src_port, dst_port, tcp_flags) = match proto {
        IPPROTO_TCP => {
            let tcp = unsafe { &*ptr_at::<TcpHdr>(ctx, l4_offset)? };
            (u16::from_be(tcp.src_port), u16::from_be(tcp.dst_port), tcp.flags)
        }
        IPPROTO_UDP => {
            let udp = unsafe { &*ptr_at::<UdpHdr>(ctx, l4_offset)? };
            (u16::from_be(udp.src_port), u16::from_be(udp.dst_port), 0)
        }
        _ => (0, 0, 0),
    };

    if let Some(stats) = XDP_STATS.get_ptr_mut(0) {
        unsafe {
            (*stats).rx_packets += 1;
            (*stats).rx_bytes += pkt_len as u64;
        }
    }

    // 1. Check XDP LPM Blocklist (source or destination IP)
    let src_key = LpmKey::new(32, src_ip);
    let dst_key = LpmKey::new(32, dst_ip);
    if is_block_active(&src_key, now_ns) || is_block_active(&dst_key, now_ns) {
        if let Some(stats) = XDP_STATS.get_ptr_mut(0) {
            unsafe { (*stats).dropped_blocklist += 1 };
        }
        emit_flow_event(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            tcp_flags,
            XdpActionCode::DropBlocklist as u8,
            pkt_len,
            now_ns,
        );
        return Ok(xdp_action::XDP_DROP);
    }

    // 2. Check Per-Device Quarantine (block lateral RFC1918 LAN movement)
    if let Some(q_ptr) = XDP_QUARANTINE.get_ptr_mut(&src_ip) {
        let active = unsafe { (*q_ptr).expires_at_ns == 0 || now_ns < (*q_ptr).expires_at_ns };
        let allowed_gw = unsafe { (*q_ptr).allow_gateway_ip };
        if active && is_rfc1918(dst_ip) && dst_ip != allowed_gw {
            unsafe { (*q_ptr).dropped_lateral_pkts += 1 };
            if let Some(stats) = XDP_STATS.get_ptr_mut(0) {
                unsafe { (*stats).dropped_quarantine += 1 };
            }
            emit_flow_event(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                XdpActionCode::DropQuarantine as u8,
                pkt_len,
                now_ns,
            );
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // 3. Check Per-Source Token-Bucket Rate Limit / Tarpit
    if let Some(rl_ptr) = XDP_RATELIMIT.get_ptr_mut(&src_ip) {
        let drop_pkt = unsafe {
            let rl = &mut *rl_ptr;
            let elapsed_ns = now_ns.saturating_sub(rl.last_refill_ns);
            let refill = (elapsed_ns / 1_000_000) * (rl.rate_bytes_per_sec / 1_000);
            if refill > 0 {
                rl.tokens = core::cmp::min(rl.burst_bytes, rl.tokens.saturating_add(refill));
                rl.last_refill_ns = now_ns;
            }
            if rl.tokens >= pkt_len as u64 {
                rl.tokens -= pkt_len as u64;
                false
            } else {
                rl.dropped_pkts += 1;
                true
            }
        };
        if drop_pkt {
            if let Some(stats) = XDP_STATS.get_ptr_mut(0) {
                unsafe { (*stats).dropped_ratelimit += 1 };
            }
            emit_flow_event(
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                XdpActionCode::DropRateLimit as u8,
                pkt_len,
                now_ns,
            );
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // 4. Pass to Linux kernel routing / nftables flowtable fast-path & emit telemetry
    if let Some(stats) = XDP_STATS.get_ptr_mut(0) {
        unsafe { (*stats).passed_packets += 1 };
    }
    emit_flow_event(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
        tcp_flags,
        XdpActionCode::Pass as u8,
        pkt_len,
        now_ns,
    );

    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
fn is_block_active(key: &LpmKey<u32>, now_ns: u64) -> bool {
    if let Some(entry) = XDP_BLOCKLIST.get(key) {
        entry.expires_at_ns == 0 || now_ns < entry.expires_at_ns
    } else {
        false
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn emit_flow_event(
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    action: u8,
    pkt_len: u32,
    timestamp_ns: u64,
) {
    if let Some(mut buf) = FLOW_EVENTS.reserve::<FlowEvent>(0) {
        buf.write(FlowEvent {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            tcp_flags,
            action,
            _pad: 0,
            pkt_len,
            timestamp_ns,
        });
        buf.submit(0);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
