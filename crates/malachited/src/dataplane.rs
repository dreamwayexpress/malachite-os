//! Linux host dataplane discovery & `nftables` dry-run validation for Malachite OS.

use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostNic {
    pub name: String,
    pub operstate: String,
    pub mac: String,
    pub driver: String,
    pub pci_slot: Option<String>,
    pub xdp_native_capable: bool,
    pub mtu: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub speed_mbps: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftCheckResult {
    pub nft_binary_present: bool,
    pub validated: bool,
    pub applied: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub os_name: String,
    pub kernel_release: String,
    pub active_slot: String,
    pub nics: Vec<HostNic>,
    pub ebpf_loaded: bool,
    pub sqlite_path: String,
}

/// Return all currently present interface names from `/sys/class/net`.
pub fn live_iface_names() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// Detect real WAN interface from `/run/malachite-wan1-iface` or the default IPv4 route.
pub fn detected_physical_wan_iface() -> Option<String> {
    if let Ok(runtime) = fs::read_to_string("/run/malachite-wan1-iface") {
        let trimmed = runtime.trim().to_string();
        if !trimmed.is_empty() && is_valid_iface_name(&trimmed) {
            return Some(trimmed);
        }
    }
    default_route_iface().filter(|d| is_valid_iface_name(d))
}

pub fn default_route_iface() -> Option<String> {
    let raw = fs::read_to_string("/proc/net/route").ok()?;
    for line in raw.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let iface = cols.next()?;
        let dest = cols.next()?;
        if dest == "00000000" && !iface.is_empty() {
            return Some(iface.to_string());
        }
    }
    None
}

pub fn primary_wan_iface(cfg: &malachite_config::RouterConfig) -> String {
    if let Ok(runtime) = fs::read_to_string("/run/malachite-wan1-iface") {
        let trimmed = runtime.trim().to_string();
        if !trimmed.is_empty() && is_valid_iface_name(&trimmed) {
            return trimmed;
        }
    }
    if let Some(def) = default_route_iface() {
        if is_valid_iface_name(&def) {
            return def;
        }
    }
    cfg.multi_wan
        .links
        .iter()
        .find(|l| l.enabled)
        .map(|l| l.interface.clone())
        .or_else(|| {
            cfg.interfaces
                .iter()
                .find(|i| i.role == malachite_config::InterfaceRole::Wan)
                .map(|i| i.name.clone())
        })
        .unwrap_or_else(|| "wan0".into())
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u32(path: &Path) -> Option<u32> {
    read_trimmed(path).and_then(|s| s.parse().ok())
}

fn read_u64(path: &Path) -> Option<u64> {
    read_trimmed(path).and_then(|s| s.parse().ok())
}

fn read_i32(path: &Path) -> Option<i32> {
    read_trimmed(path).and_then(|s| s.parse().ok())
}

fn is_xdp_native_driver(driver: &str) -> bool {
    matches!(
        driver,
        "ixgbe"
            | "igb"
            | "i40e"
            | "ice"
            | "igc"
            | "mlx5_core"
            | "mlx4_en"
            | "virtio_net"
            | "veth"
            | "r8169"
            | "bnxt_en"
            | "ena"
    )
}

/// Enumerate real Linux network interfaces from `/sys/class/net`.
pub fn discover_host_nics() -> Vec<HostNic> {
    let mut nics = Vec::new();
    let net_dir = Path::new("/sys/class/net");

    let entries = match fs::read_dir(net_dir) {
        Ok(entries) => entries,
        Err(_) => return nics,
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.is_empty() {
            continue;
        }
        let base = net_dir.join(&name);
        let operstate = read_trimmed(&base.join("operstate")).unwrap_or_else(|| "unknown".into());
        let mac = read_trimmed(&base.join("address")).unwrap_or_default();
        let driver = fs::read_link(base.join("device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
            .unwrap_or_else(|| if name == "lo" { "loopback".into() } else { "virtual".into() });
        let pci_slot = fs::read_link(base.join("device"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_string()));
        let xdp_native_capable = is_xdp_native_driver(&driver);
        let mtu = read_u32(&base.join("mtu")).unwrap_or(0);
        let rx_bytes = read_u64(&base.join("statistics/rx_bytes")).unwrap_or(0);
        let tx_bytes = read_u64(&base.join("statistics/tx_bytes")).unwrap_or(0);
        let speed_mbps = read_i32(&base.join("speed")).filter(|&speed| speed > 0);

        nics.push(HostNic {
            name,
            operstate,
            mac,
            driver,
            pci_slot,
            xdp_native_capable,
            mtu,
            rx_bytes,
            tx_bytes,
            speed_mbps,
        });
    }

    nics.sort_by(|a, b| a.name.cmp(&b.name));
    nics
}

/// Collect live Malachite OS appliance telemetry (kernel, A/B slot, NICs, SQLite & eBPF state).
pub fn collect_system_status(ebpf_loaded: bool, sqlite_path: &str) -> SystemStatus {
    let kernel_release = read_trimmed(Path::new("/proc/sys/kernel/osrelease"))
        .unwrap_or_else(|| "unknown".to_string());
    let cmdline = read_trimmed(Path::new("/proc/cmdline")).unwrap_or_default();

    let active_slot = if cmdline.contains("root-a") {
        "root-a (dm-verity)".to_string()
    } else if cmdline.contains("root-b") {
        "root-b (dm-verity)".to_string()
    } else {
        "dev-host".to_string()
    };

    SystemStatus {
        os_name: format!("Malachite OS v{} (malachiteos.com)", env!("CARGO_PKG_VERSION")),
        kernel_release,
        active_slot,
        nics: discover_host_nics(),
        ebpf_loaded,
        sqlite_path: sqlite_path.to_string(),
    }
}

/// Strictly validate an IPv4 address before passing it to `nft` or `malachite-xdp-ctl`.
pub fn parse_valid_ipv4(ip: &str) -> Result<Ipv4Addr, String> {
    ip.parse::<Ipv4Addr>()
        .map_err(|e| format!("Invalid IPv4 address '{}': {}", ip, e))
}

/// Strictly validate a Linux network interface name (`IFNAMSIZ - 1` = 15 bytes, safe charset).
pub fn is_valid_iface_name(iface: &str) -> bool {
    let len = iface.len();
    if len == 0 || len > 15 || iface == "." || iface == ".." {
        return false;
    }
    iface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn run_command_with_stdin(
    program: &str,
    args: &[&str],
    input: &str,
) -> std::io::Result<std::process::Output> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())?;
    }
    child.wait_with_output()
}

/// Dry-run validate a compiled `nftables` ruleset using `nft -c -f -` over stdin (no `/tmp` files).
pub fn dry_run_nftables(ruleset: &str) -> NftCheckResult {
    let output = run_command_with_stdin("nft", &["-c", "-f", "-"], ruleset);

    match output {
        Ok(out) if out.status.success() => NftCheckResult {
            nft_binary_present: true,
            validated: true,
            applied: false,
            message: "nft -c -f syntax & semantic check passed.".into(),
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let perm_hint = if stderr.contains("Operation not permitted") {
                " (requires CAP_NET_ADMIN for kernel netlink check)"
            } else {
                ""
            };
            NftCheckResult {
                nft_binary_present: true,
                validated: false,
                applied: false,
                message: format!("{}{}", stderr, perm_hint),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => NftCheckResult {
            nft_binary_present: false,
            validated: false,
            applied: false,
            message: "nft binary not found on host".into(),
        },
        Err(e) => NftCheckResult {
            nft_binary_present: false,
            validated: false,
            applied: false,
            message: format!("Failed to invoke nft: {}", e),
        },
    }
}

/// Atomically compile and apply active `RouterConfig` (nftables + SQM + WireGuard) to the Linux kernel.
pub fn apply_active_config_to_kernel(
    cfg: &malachite_config::RouterConfig,
    state_dir: &Path,
) -> Result<String, String> {
    let live = live_iface_names();
    let nft = malachite_config::compile_nftables_for_host(cfg, Some(&live));
    let res = apply_nftables_atomic(&nft);
    if !res.applied {
        return Err(res.message);
    }
    let sqm_script = malachite_config::compile_sqm_cake(&cfg.sqm);
    if let Err(err) = apply_sqm_script(&sqm_script) {
        tracing::warn!("CAKE SQM sync warning: {}", err);
    }
    if let Err(err) = apply_wireguard_kernel(&cfg.wireguard, state_dir) {
        tracing::warn!("WireGuard kernel sync warning: {}", err);
    }
    Ok(nft)
}

/// Atomically validate (`nft -c -f -`) and apply (`nft -f -`) a ruleset via stdin (no `/tmp` files).
pub fn apply_nftables_atomic(ruleset: &str) -> NftCheckResult {
    // 1. Validate before touching live kernel state
    match run_command_with_stdin("nft", &["-c", "-f", "-"], ruleset) {
        Ok(out) if !out.status.success() => {
            return NftCheckResult {
                nft_binary_present: true,
                validated: false,
                applied: false,
                message: format!(
                    "Dry-run failed; live kernel untouched: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(e) => {
            return NftCheckResult {
                nft_binary_present: false,
                validated: false,
                applied: false,
                message: format!("Failed to invoke nft: {}", e),
            };
        }
        _ => {}
    }

    // 2. Atomic kernel commit
    match run_command_with_stdin("nft", &["-f", "-"], ruleset) {
        Ok(out) if out.status.success() => NftCheckResult {
            nft_binary_present: true,
            validated: true,
            applied: true,
            message: "Atomically validated and applied to Linux kernel via nft -f.".into(),
        },
        Ok(out) => NftCheckResult {
            nft_binary_present: true,
            validated: true,
            applied: false,
            message: format!(
                "nft -f failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Err(e) => NftCheckResult {
            nft_binary_present: false,
            validated: true,
            applied: false,
            message: format!("Failed to apply nftables: {}", e),
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NativeXdpStats {
    pub active: bool,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub passed_packets: u64,
    pub dropped_blocklist: u64,
    pub vlan201_packets: u64,
    pub blocked_ips: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CakeTinLive {
    pub name: String,
    pub sent_bytes: u64,
    pub sent_packets: u64,
    pub drops: u64,
    pub ecn_marks: u64,
    pub peak_delay_us: u64,
    pub avg_delay_us: u64,
    pub target_us: u64,
    pub threshold_mbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveHardwareSnapshot {
    pub cpu_temp_c: Option<f64>,
    pub pch_temp_c: Option<f64>,
    pub chassis_temp_c: Option<f64>,
    pub xdp: NativeXdpStats,
    pub cake_wan_iface: String,
    pub cake_total_drops: u64,
    pub cake_total_packets: u64,
    pub cake_total_bytes: u64,
    pub cake_tins: Vec<CakeTinLive>,
    pub var_total_gb: f64,
    pub var_avail_gb: f64,
    pub wan_driver: String,
}

pub fn xdp_ctl_bin() -> Option<&'static str> {
    for p in ["/var/lib/malachite/bin/malachite-xdp-ctl", "/usr/sbin/malachite-xdp-ctl"] {
        if Path::new(p).exists() {
            return Some(p);
        }
    }
    None
}

pub fn read_native_xdp_stats() -> Option<NativeXdpStats> {
    let bin = xdp_ctl_bin()?;
    let out = Command::new(bin).arg("stats").output().ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

pub fn xdp_block_ip(ip: &str, ttl_secs: u64) {
    let Ok(valid_ip) = parse_valid_ipv4(ip) else {
        return;
    };
    let ip_str = valid_ip.to_string();
    if let Some(bin) = xdp_ctl_bin() {
        let _ = Command::new(bin)
            .args(["block", &ip_str, &ttl_secs.to_string()])
            .output();
    }
}

pub fn xdp_unblock_ip(ip: &str) {
    let Ok(valid_ip) = parse_valid_ipv4(ip) else {
        return;
    };
    let ip_str = valid_ip.to_string();
    if let Some(bin) = xdp_ctl_bin() {
        let _ = Command::new(bin).args(["unblock", &ip_str]).output();
    }
}

pub fn read_cpu_temp_c() -> Option<f64> {
    let dir = fs::read_dir("/sys/class/thermal").ok()?;
    for entry in dir.flatten() {
        let p = entry.path();
        if let Ok(t) = fs::read_to_string(p.join("type")) {
            if t.trim() == "x86_pkg_temp" {
                if let Ok(raw) = fs::read_to_string(p.join("temp")) {
                    if let Ok(mc) = raw.trim().parse::<f64>() {
                        return Some((mc / 100.0).round() / 10.0);
                    }
                }
            }
        }
    }
    None
}

pub fn read_live_cake_tins(wan: &str) -> (u64, u64, u64, Vec<CakeTinLive>) {
    if !is_valid_iface_name(wan) {
        return (0, 0, 0, Vec::new());
    }
    let out = match Command::new("tc").args(["-j", "-s", "qdisc", "show", "dev", wan]).output() {
        Ok(o) if o.status.success() => o,
        _ => return (0, 0, 0, Vec::new()),
    };
    let arr: Vec<serde_json::Value> = match serde_json::from_slice(&out.stdout) {
        Ok(v) => v,
        Err(_) => return (0, 0, 0, Vec::new()),
    };
    let Some(cake) = arr.into_iter().find(|q| q["kind"].as_str() == Some("cake")) else {
        return (0, 0, 0, Vec::new());
    };
    let total_drops = cake["drops"].as_u64().unwrap_or(0);
    let total_packets = cake["packets"].as_u64().unwrap_or(0);
    let total_bytes = cake["bytes"].as_u64().unwrap_or(0);
    let names = ["Bulk (Tin 0)", "Best Effort (Tin 1)", "Video (Tin 2)", "Voice (Tin 3)"];
    let mut tins = Vec::new();
    if let Some(list) = cake["tins"].as_array() {
        for (i, t) in list.iter().enumerate() {
            let name = names.get(i).copied().unwrap_or("Tin").to_string();
            tins.push(CakeTinLive {
                name,
                sent_bytes: t["sent_bytes"].as_u64().unwrap_or(0),
                sent_packets: t["sent_packets"].as_u64().unwrap_or(0),
                drops: t["drops"].as_u64().unwrap_or(0),
                ecn_marks: t["ecn_mark"].as_u64().unwrap_or(0),
                peak_delay_us: t["peak_delay_us"].as_u64().unwrap_or(0),
                avg_delay_us: t["avg_delay_us"].as_u64().unwrap_or(0),
                target_us: t["target_us"].as_u64().unwrap_or(5000),
                threshold_mbps: ((t["threshold_rate"].as_f64().unwrap_or(0.0) * 8.0 / 1_000_000.0) * 10.0).round() / 10.0,
            });
        }
    }
    (total_drops, total_packets, total_bytes, tins)
}

pub fn read_hardware_telemetry(wan: &str) -> LiveHardwareSnapshot {
    let mut cpu_temp_c = None;
    let mut pch_temp_c = None;
    let mut chassis_temp_c = None;
    if let Ok(dir) = fs::read_dir("/sys/class/thermal") {
        for entry in dir.flatten() {
            let p = entry.path();
            if let (Ok(t), Ok(raw)) = (fs::read_to_string(p.join("type")), fs::read_to_string(p.join("temp"))) {
                if let Ok(mc) = raw.trim().parse::<f64>() {
                    let c = (mc / 100.0).round() / 10.0;
                    match t.trim() {
                        "x86_pkg_temp" => cpu_temp_c = Some(c),
                        "pch_cannonlake" => pch_temp_c = Some(c),
                        "acpitz" => chassis_temp_c = Some(c),
                        _ => {}
                    }
                }
            }
        }
    }
    let xdp = read_native_xdp_stats().unwrap_or_default();
    let (cake_total_drops, cake_total_packets, cake_total_bytes, cake_tins) = read_live_cake_tins(wan);
    let (var_total_gb, var_avail_gb) = Command::new("df")
        .args(["-B1", "--output=size,avail", "/var"])
        .output()
        .ok()
        .and_then(|o| {
            let txt = String::from_utf8_lossy(&o.stdout);
            let line = txt.lines().nth(1)?;
            let mut parts = line.split_whitespace();
            let tot = parts.next()?.parse::<f64>().ok()?;
            let av = parts.next()?.parse::<f64>().ok()?;
            Some((
                (tot / 1_073_741_824.0 * 10.0).round() / 10.0,
                (av / 1_073_741_824.0 * 10.0).round() / 10.0,
            ))
        })
        .unwrap_or((0.0, 0.0));
    let physical_wan = wan.split('.').next().unwrap_or(wan);
    let wan_driver = fs::read_link(format!("/sys/class/net/{}/device/driver", wan))
        .or_else(|_| fs::read_link(format!("/sys/class/net/{}/device/driver", physical_wan)))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".into());

    LiveHardwareSnapshot {
        cpu_temp_c,
        pch_temp_c,
        chassis_temp_c,
        xdp,
        cake_wan_iface: wan.to_string(),
        cake_total_drops,
        cake_total_packets,
        cake_total_bytes,
        cake_tins,
        var_total_gb,
        var_avail_gb,
        wan_driver,
    }
}

fn defense_table_preamble() -> &'static str {
    "\
table inet malachite_defense {
    set blocked_ips { type ipv4_addr; flags timeout; }
    set quarantined_ips { type ipv4_addr; flags timeout; }
    set throttled_ips { type ipv4_addr; flags timeout; }
    chain prerouting_drop {
        type filter hook prerouting priority -150; policy accept;
    }
}
flush chain inet malachite_defense prerouting_drop
add rule inet malachite_defense prerouting_drop ip saddr @blocked_ips counter drop
add rule inet malachite_defense prerouting_drop ip daddr @blocked_ips counter drop
add rule inet malachite_defense prerouting_drop ip saddr @quarantined_ips ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter drop
add rule inet malachite_defense prerouting_drop ip saddr @throttled_ips meta mark set 0x4d4c
add rule inet malachite_defense prerouting_drop ip saddr @throttled_ips limit rate over 25/second burst 50 packets counter drop
"
}

fn flush_conntrack_for_ip(ip_str: &str) {
    for flag in ["-s", "-d"] {
        match Command::new("conntrack").args(["-D", flag, ip_str]).output() {
            Ok(out) => {
                if !out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !stdout.contains("0 flow entries have been deleted")
                        && !stderr.contains("0 flow entries have been deleted")
                    {
                        let detail = if !stderr.trim().is_empty() {
                            stderr.trim()
                        } else {
                            stdout.trim()
                        };
                        tracing::warn!(
                            "conntrack -D {} {} failed (status {:?}): {}",
                            flag,
                            ip_str,
                            out.status.code(),
                            detail
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to run conntrack -D {} {} (already-offloaded flows may persist until expiry): {}",
                    flag,
                    ip_str,
                    e
                );
            }
        }
    }
}

fn format_defense_element(ip_str: &str, ttl_secs: Option<u64>) -> String {
    match ttl_secs {
        Some(0) => ip_str.to_string(),
        Some(secs) => format!("{} timeout {}s", ip_str, secs.clamp(1, 315_360_000)),
        None => format!("{} timeout 900s", ip_str),
    }
}

/// Immediately enforce an automated/manual IP block or LAN quarantine in the live Linux kernel via nftables
/// AND native eBPF/XDP (`blocked_ipv4` BPF hash map on the active WAN interface).
pub fn enforce_kernel_mitigation(
    target_ip: &str,
    quarantine: bool,
    ttl_secs: Option<u64>,
) -> Result<(), String> {
    let ip_str = parse_valid_ipv4(target_ip)?.to_string();
    if !quarantine {
        let xdp_ttl = match ttl_secs {
            Some(0) => 0,
            Some(s) => s.clamp(1, 315_360_000),
            None => 900,
        };
        xdp_block_ip(&ip_str, xdp_ttl);
    }
    let set_name = if quarantine { "quarantined_ips" } else { "blocked_ips" };
    let elem = format_defense_element(&ip_str, ttl_secs);
    let script = format!(
        "{}add element inet malachite_defense {} {{ {} }}\n",
        defense_table_preamble(),
        set_name,
        elem
    );
    let res = apply_nftables_atomic(&script);
    if res.applied {
        flush_conntrack_for_ip(&ip_str);
        Ok(())
    } else {
        Err(res.message)
    }
}

/// Enforce kernel-level rate limiting (`25/sec burst 50`) for a throttled LAN/WAN IP in `inet malachite_defense`.
pub fn enforce_kernel_throttle(target_ip: &str, ttl_secs: u64) -> Result<(), String> {
    let ip_str = parse_valid_ipv4(target_ip)?.to_string();
    let elem = format_defense_element(&ip_str, Some(ttl_secs));
    let script = format!(
        "{}add element inet malachite_defense throttled_ips {{ {} }}\n",
        defense_table_preamble(),
        elem
    );
    let res = apply_nftables_atomic(&script);
    if res.applied {
        flush_conntrack_for_ip(&ip_str);
        Ok(())
    } else {
        Err(res.message)
    }
}

/// Release a previously blocked, quarantined, or throttled IPv4 from both native XDP and `inet malachite_defense`.
pub fn release_kernel_mitigation(target_ip: &str) -> Result<(), String> {
    let ip_str = parse_valid_ipv4(target_ip)?.to_string();
    xdp_unblock_ip(&ip_str);
    for set_name in ["blocked_ips", "quarantined_ips", "throttled_ips"] {
        let cmd = format!(
            "delete element inet malachite_defense {} {{ {} }}\n",
            set_name, ip_str
        );
        // Ignore missing-element / non-existent-table errors so removal from other sets proceeds cleanly.
        let _ = run_command_with_stdin("nft", &["-f", "-"], &cmd);
    }
    Ok(())
}

/// Strictly validate an RFC 1035 domain / FQDN before writing Unbound local-zone rules.
pub fn is_valid_fqdn(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.');
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Atomically persist all AI DGA sinkholed domains and push `always_nxdomain` into running Unbound.
pub fn sync_dga_sinkhole_unbound(domain: &str, all_domains: &[String]) -> Result<(), String> {
    let dom = domain.trim().trim_end_matches('.');
    if !is_valid_fqdn(dom) {
        return Err(format!("Invalid DGA domain '{}'", domain));
    }

    let mut body = String::from("# Auto-generated AI DGA sinkhole zones (Malachite OS)\nserver:\n");
    for d in all_domains {
        let clean = d.trim().trim_end_matches('.');
        if is_valid_fqdn(clean) {
            body.push_str(&format!("    local-zone: \"{}.\" always_nxdomain\n", clean));
        }
    }

    let dir = Path::new("/var/lib/malachite");
    fs::create_dir_all(dir).map_err(|e| format!("create /var/lib/malachite failed: {}", e))?;
    let tmp = dir.join(".unbound-dga-sinkhole.conf.tmp");
    let final_path = dir.join("unbound-dga-sinkhole.conf");
    fs::write(&tmp, body.as_bytes()).map_err(|e| format!("write dga sinkhole failed: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    }
    fs::rename(&tmp, &final_path).map_err(|e| format!("rename dga sinkhole failed: {}", e))?;

    let zone_arg = format!("{}.", dom);
    let mut ctl_args: Vec<&str> = Vec::new();
    if Path::new("/var/lib/malachite/unbound.conf").exists() {
        ctl_args.extend(["-c", "/var/lib/malachite/unbound.conf"]);
    } else if Path::new("/etc/unbound/malachite-unbound.conf").exists() {
        ctl_args.extend(["-c", "/etc/unbound/malachite-unbound.conf"]);
    }
    ctl_args.extend(["local_zone", &zone_arg, "always_nxdomain"]);
    let out = Command::new("unbound-control")
        .args(&ctl_args)
        .output()
        .map_err(|e| format!("unbound-control local_zone failed: {}", e))?;
    if !out.status.success() {
        let mut reload_args: Vec<&str> = Vec::new();
        if Path::new("/var/lib/malachite/unbound.conf").exists() {
            reload_args.extend(["-c", "/var/lib/malachite/unbound.conf"]);
        } else if Path::new("/etc/unbound/malachite-unbound.conf").exists() {
            reload_args.extend(["-c", "/etc/unbound/malachite-unbound.conf"]);
        }
        reload_args.push("reload");
        let r = Command::new("unbound-control")
            .args(&reload_args)
            .output()
            .map_err(|e| format!("unbound-control reload failed: {}", e))?;
        if !r.status.success() {
            return Err(String::from_utf8_lossy(&r.stderr).trim().to_string());
        }
    }
    Ok(())
}

/// Apply `WireGuardConfig` directly to the Linux kernel via `ip link`, `ip addr`, and `wg syncconf`.
pub fn apply_wireguard_kernel(
    wg: &malachite_config::WireGuardConfig,
    state_dir: &Path,
) -> Result<String, String> {
    if !is_valid_iface_name(&wg.interface) {
        return Err(format!("Invalid WireGuard interface name '{}'", wg.interface));
    }
    let cidr_ok = wg
        .address_cidr
        .split_once('/')
        .and_then(|(ip, prefix)| {
            let addr = ip.parse::<std::net::IpAddr>().ok()?;
            let bits: u8 = prefix.parse().ok()?;
            let max_bits = if addr.is_ipv4() { 32 } else { 128 };
            (bits <= max_bits).then_some(())
        })
        .is_some();
    if !cidr_ok {
        return Err(format!("Invalid WireGuard address CIDR '{}'", wg.address_cidr));
    }
    if !wg.enabled {
        let _ = Command::new("ip")
            .args(["link", "del", "dev", &wg.interface])
            .output();
        return Ok(format!("WireGuard interface '{}' disabled/removed", wg.interface));
    }

    let syncconf = malachite_config::compile_wireguard_syncconf(wg)?;

    // Create device if missing (ignore "File exists")
    let add_out = Command::new("ip")
        .args(["link", "add", "dev", &wg.interface, "type", "wireguard"])
        .output()
        .map_err(|e| format!("ip link add failed: {}", e))?;
    if !add_out.status.success() {
        let stderr = String::from_utf8_lossy(&add_out.stderr);
        if !stderr.contains("File exists") {
            return Err(format!("ip link add {} failed: {}", wg.interface, stderr.trim()));
        }
    }

    let addr_out = Command::new("ip")
        .args(["address", "replace", &wg.address_cidr, "dev", &wg.interface])
        .output()
        .map_err(|e| format!("ip address replace failed: {}", e))?;
    if !addr_out.status.success() {
        return Err(format!(
            "ip address replace failed: {}",
            String::from_utf8_lossy(&addr_out.stderr).trim()
        ));
    }

    let mtu_str = wg.mtu.clamp(576, 9000).to_string();
    let up_out = Command::new("ip")
        .args(["link", "set", "dev", &wg.interface, "mtu", &mtu_str, "up"])
        .output()
        .map_err(|e| format!("ip link set up failed: {}", e))?;
    if !up_out.status.success() {
        return Err(format!(
            "ip link set up failed: {}",
            String::from_utf8_lossy(&up_out.stderr).trim()
        ));
    }

    fs::create_dir_all(state_dir).map_err(|e| format!("create state_dir failed: {}", e))?;
    let tmp_conf = state_dir.join(format!(".wg-{}.conf.tmp", wg.interface));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_conf)
            .map_err(|e| format!("open tmp wg conf failed: {}", e))?;
        f.write_all(syncconf.as_bytes())
            .map_err(|e| format!("write tmp wg conf failed: {}", e))?;
    }
    #[cfg(not(unix))]
    fs::write(&tmp_conf, syncconf.as_bytes())
        .map_err(|e| format!("write tmp wg conf failed: {}", e))?;

    let tmp_str = tmp_conf.to_string_lossy().into_owned();
    let wg_out = Command::new("wg")
        .args(["syncconf", &wg.interface, &tmp_str])
        .output();
    let _ = fs::remove_file(&tmp_conf);

    let wg_out = wg_out.map_err(|e| format!("wg syncconf failed: {}", e))?;
    if !wg_out.status.success() {
        return Err(format!(
            "wg syncconf failed: {}",
            String::from_utf8_lossy(&wg_out.stderr).trim()
        ));
    }

    Ok(format!(
        "Synchronized WireGuard interface '{}' ({} peers)",
        wg.interface,
        wg.peers.iter().filter(|p| p.enabled).count()
    ))
}

/// Read real live packet drop counters from the kernel `inet malachite_defense` table.
/// Returns `(blocked_packets, quarantined_packets)` directly from `nft -j`.
pub fn read_kernel_defense_drop_packets() -> Option<(u64, u64)> {
    let out = Command::new("nft")
        .args(["-j", "list", "table", "inet", "malachite_defense"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let items = val.get("nftables")?.as_array()?;
    let mut blocked = 0u64;
    let mut quarantined = 0u64;
    for item in items {
        let Some(rule) = item.get("rule") else { continue };
        let Some(exprs) = rule.get("expr").and_then(|e| e.as_array()) else { continue };
        let rule_str = rule.to_string();
        let mut pkts = 0u64;
        for ex in exprs {
            if let Some(c) = ex.get("counter") {
                if let Some(p) = c.get("packets").and_then(|v| v.as_u64()) {
                    pkts = p;
                }
            }
        }
        if rule_str.contains("@quarantined_ips") {
            quarantined += pkts;
        } else if rule_str.contains("@blocked_ips") {
            blocked += pkts;
        }
    }
    Some((blocked, quarantined))
}

/// Live-adjust an active Linux CAKE qdisc bandwidth ceiling on `wan` without dropping packets.
pub fn tune_cake_bandwidth_live(wan: &str, mbit: u32) -> Result<(), String> {
    if !is_valid_iface_name(wan) {
        return Err(format!("Invalid interface name: {}", wan));
    }
    let bw = format!("{}mbit", mbit.clamp(50, 10000));
    let out = Command::new("tc")
        .args(["qdisc", "change", "dev", wan, "root", "cake", "bandwidth", &bw])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Apply a compiled Linux `tc qdisc cake` SQM script on bare metal via stdin (no `/tmp` files).
pub fn apply_sqm_script(tc_script: &str) -> Result<String, String> {
    match run_command_with_stdin("bash", &["-s"], tc_script) {
        Ok(o) if o.status.success() => Ok("Applied Linux CAKE SQM qdiscs.".into()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Install Malachite OS kernel `nftables` DSCP mangle rules at `prerouting` (before flowtable offload & CAKE)
/// so real-time gaming/voice UDP lands in CAKE Tin 3 (Voice, DSCP EF 46) and massive bulk downloads
/// drop to Tin 0 (Bulk, DSCP CS1 8).
pub fn apply_qos_dscp_mangle() -> Result<String, String> {
    let script = "\
table inet malachite_qos {
    set ml_voice_flows {
        type ipv4_addr . inet_service
        flags timeout
    }
    chain prerouting_qos {
        type filter hook prerouting priority mangle; policy accept;
        # 1. Dynamic ML-discovered ephemeral gaming/voice UDP flows -> CAKE Tin 3 (Voice / EF 46)
        ip saddr . udp dport @ml_voice_flows meta length < 650 ip dscp set ef counter comment \"ML Gaming/Voice -> Tin 3 Voice\"
        # 2. Known competitive gaming & voice UDP ranges (packet-size guarded so downloads never abuse Voice tin)
        udp dport { 3074, 3478-3480, 3659, 5000-5500, 6112-6119, 7000-8500, 9000-9010, 27000-27100, 37000-40000, 50000-50100, 64738 } meta length < 650 ip dscp set ef counter comment \"Gaming/Voice UDP -> Tin 3 Voice\"
        # 3. Promote small interactive UDP marked CS3/CS4/CS5/AF41 (previously Tin 2 Video) -> Tin 3 Voice
        ip protocol udp meta length < 500 ip dscp { cs3, cs4, cs5, af41, af42 } ip dscp set ef counter comment \"Promote Small Interactive UDP -> Tin 3 Voice\"
        # 4. Demote sustained >50MB bulk HTTP/HTTPS transfers -> CAKE Tin 0 (Bulk / CS1 8)
        tcp dport { 80, 443 } ct bytes > 50000000 ip dscp set cs1 counter comment \"Bulk >50MB -> Tin 0 Bulk\"
    }
}
flush chain inet malachite_qos prerouting_qos
add rule inet malachite_qos prerouting_qos ip saddr . udp dport @ml_voice_flows meta length < 650 ip dscp set ef counter comment \"ML Gaming/Voice -> Tin 3 Voice\"
add rule inet malachite_qos prerouting_qos udp dport { 3074, 3478-3480, 3659, 5000-5500, 6112-6119, 7000-8500, 9000-9010, 27000-27100, 37000-40000, 50000-50100, 64738 } meta length < 650 ip dscp set ef counter comment \"Gaming/Voice UDP -> Tin 3 Voice\"
add rule inet malachite_qos prerouting_qos ip protocol udp meta length < 500 ip dscp { cs3, cs4, cs5, af41, af42 } ip dscp set ef counter comment \"Promote Small Interactive UDP -> Tin 3 Voice\"
add rule inet malachite_qos prerouting_qos tcp dport { 80, 443 } ct bytes > 50000000 ip dscp set cs1 counter comment \"Bulk >50MB -> Tin 0 Bulk\"
";
    let res = apply_nftables_atomic(script);
    if res.applied {
        Ok("Applied malachite_qos prerouting DSCP mangle (Tin 3 Voice EF + Tin 0 Bulk CS1).".into())
    } else {
        Err(res.message)
    }
}

/// Promote a live ML-classified ephemeral gaming/voice UDP flow `(src_ip, dst_port)` into the kernel
/// `inet malachite_qos @ml_voice_flows` set (5m timeout) so every packet gets `DSCP EF` -> CAKE Tin 3 Voice.
pub fn promote_qos_voice_flow(src_ip: &str, dst_port: u16) {
    let Ok(ip) = parse_valid_ipv4(src_ip) else {
        return;
    };
    let elem = format!(
        "add element inet malachite_qos ml_voice_flows {{ {} . {} timeout 5m }}",
        ip, dst_port
    );
    let _ = run_command_with_stdin("nft", &["-f", "-"], &elem);
}

/// Auto-select physical dataplane NICs (ixgbe, igb, igc, i40e, ice, mlx5_core, r8169) for live capture.
pub fn auto_select_capture_nics() -> Vec<String> {
    discover_host_nics()
        .into_iter()
        .filter(|n| n.xdp_native_capable && n.name != "lo")
        .map(|n| n.name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_host_status_and_nics() {
        let status = collect_system_status(false, ":memory:");
        assert!(!status.kernel_release.is_empty());
        assert!(status.os_name.contains("Malachite OS"));
    }

    #[test]
    fn rejects_ipv4_and_iface_injection() {
        assert!(parse_valid_ipv4("192.168.1.50").is_ok());
        assert!(parse_valid_ipv4("1.2.3.4 }; flush ruleset; #").is_err());
        assert!(parse_valid_ipv4("1.2.3.4\nflush ruleset").is_err());
        assert!(enforce_kernel_mitigation("1.2.3.4 }; flush ruleset; #", false, Some(900)).is_err());
        assert!(enforce_kernel_mitigation("not-an-ip", true, Some(900)).is_err());
        assert!(enforce_kernel_throttle("not-an-ip", 600).is_err());
        assert!(release_kernel_mitigation("not-an-ip").is_err());
        assert!(is_valid_fqdn("bad.example.com"));
        assert!(!is_valid_fqdn("bad domain; rm -rf /"));
        assert!(!is_valid_fqdn("-leading-dash.com"));

        assert!(is_valid_iface_name("wan0.201"));
        assert!(is_valid_iface_name("eth0"));
        assert!(!is_valid_iface_name("wan1; rm -rf /"));
        assert!(!is_valid_iface_name(".."));
        assert!(!is_valid_iface_name(""));
        assert!(!is_valid_iface_name(&"a".repeat(16)));
        assert!(tune_cake_bandwidth_live("wan1; rm -rf /", 900).is_err());
    }
}
