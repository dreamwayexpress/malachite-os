#![cfg_attr(not(feature = "user"), no_std)]

//! Shared zero-copy ABI structs exchanged between the Aya eBPF XDP/TC dataplane
//! and the userspace `malachited` control plane.

/// Action enforced by the eBPF XDP program on a packet.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "user", derive(serde::Serialize, serde::Deserialize))]
pub enum XdpActionCode {
    Pass = 0,
    DropBlocklist = 1,
    DropQuarantine = 2,
    DropRateLimit = 3,
}

/// Compact flow telemetry event pushed from eBPF RingBuf to userspace.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "user", derive(serde::Serialize, serde::Deserialize))]
pub struct FlowEvent {
    /// Source IPv4 in network byte order (big-endian u32).
    pub src_ip: u32,
    /// Destination IPv4 in network byte order (big-endian u32).
    pub dst_ip: u32,
    /// Source L4 port (host byte order).
    pub src_port: u16,
    /// Destination L4 port (host byte order).
    pub dst_port: u16,
    /// IP protocol (6 = TCP, 17 = UDP, 1 = ICMP).
    pub proto: u8,
    /// TCP flags bitmask (0 for non-TCP).
    pub tcp_flags: u8,
    /// Action taken at XDP (matches `XdpActionCode`).
    pub action: u8,
    /// Reserved alignment padding.
    pub _pad: u8,
    /// Total L3 packet length in bytes.
    pub pkt_len: u32,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
}

/// Entry stored in the XDP `LpmTrie` blocklist map.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "user", derive(serde::Serialize, serde::Deserialize))]
pub struct BlockEntry {
    /// Numeric threat/policy reason code.
    pub reason_code: u32,
    pub _pad: u32,
    /// Monotonic expiry timestamp in nanoseconds (0 = permanent until removed).
    pub expires_at_ns: u64,
    /// Total packets dropped by this rule.
    pub hit_count: u64,
}

/// Entry stored in the XDP per-source quarantine map.
/// Blocks lateral LAN-to-LAN traffic while permitting gateway management/DNS.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "user", derive(serde::Serialize, serde::Deserialize))]
pub struct QuarantineEntry {
    /// Gateway IPv4 (network byte order) still allowed for DHCP/DNS/health checks.
    pub allow_gateway_ip: u32,
    pub _pad: u32,
    /// Monotonic expiry timestamp in nanoseconds (0 = manual release required).
    pub expires_at_ns: u64,
    /// Count of lateral LAN packets blocked.
    pub dropped_lateral_pkts: u64,
}

/// Token-bucket state stored in the XDP per-source rate-limit / tarpit map.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "user", derive(serde::Serialize, serde::Deserialize))]
pub struct RateLimitState {
    /// Available byte tokens in the bucket.
    pub tokens: u64,
    /// Last refill timestamp in nanoseconds.
    pub last_refill_ns: u64,
    /// Sustained refill rate in bytes per second.
    pub rate_bytes_per_sec: u64,
    /// Maximum burst bucket capacity in bytes.
    pub burst_bytes: u64,
    /// Count of packets dropped due to rate limiting.
    pub dropped_pkts: u64,
}

/// Per-CPU XDP dataplane packet/drop counters.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "user", derive(serde::Serialize, serde::Deserialize))]
pub struct XdpStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub passed_packets: u64,
    pub dropped_blocklist: u64,
    pub dropped_quarantine: u64,
    pub dropped_ratelimit: u64,
}
