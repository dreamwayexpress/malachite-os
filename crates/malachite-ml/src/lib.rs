//! MalachiteRouter Tier-1 Local Adaptive ML & Automated Defense Engine.
//!
//! Runs 100% locally in-process at millisecond latency:
//! - Builds online per-device behavioral baselines (EWMA bytes/flow, known JA4s, known destinations).
//! - Detects DNS DGA & tunneling, C2 periodic beaconing (inter-arrival CoV), lateral port scans,
//!   anomalous upload exfiltration spikes, and rare/suspicious TLS fingerprints.
//! - Adapts immediately to admin feedback (`Benign` / `Malicious`).
//! - Executes Graduated Automated Defense (`Observe` -> `Throttle` -> `Quarantine` -> `XdpDrop`)
//!   with TTL auto-expiry and strict admin-lockout protection.

use std::collections::{HashMap, HashSet, VecDeque};

use chrono::{DateTime, Duration, Utc};
use malachite_dpi::DpiMetadata;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomyMode {
    /// Only log and surface anomalies; never modify XDP/firewall state automatically.
    ObserveOnly,
    /// Auto-throttle low-risk anomalies; require approval for Quarantine/XDP Drop.
    Assisted,
    /// Full graduated automated defense (Observe -> Throttle -> Quarantine -> XDP Drop with TTL).
    Autonomous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseAction {
    None,
    Observe,
    Throttle,
    Quarantine,
    XdpDrop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    Normal,
    DnsDga,
    DnsTunneling,
    C2Beaconing,
    LateralScan,
    DataExfiltration,
    SuspiciousTls,
    SignatureAlert,
    CanaryTripwire,
    CredentialSpray,
    AgenticKillChain,
    PromptInjectionAttack,
    OffensiveTooling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryDecoy {
    pub ip: String,
    pub label: String,
    pub decoy_ports: Vec<u16>,
    pub tarpit_enabled: bool,
    pub hit_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryHitEvent {
    pub timestamp: DateTime<Utc>,
    pub src_ip: String,
    pub decoy_ip: String,
    pub decoy_port: u16,
    pub decoy_label: String,
    pub tarpitted: bool,
    pub action: DefenseAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillChainSummary {
    pub device_ip: String,
    pub stages: Vec<String>,
    pub last_updated: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiArtexStatus {
    pub canaries: Vec<CanaryDecoy>,
    pub recent_canary_hits: Vec<CanaryHitEvent>,
    pub active_kill_chains: Vec<KillChainSummary>,
    pub prompt_injections_blocked: u64,
    pub offensive_tools_flagged: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackVerdict {
    Benign,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefensePolicy {
    pub autonomy_mode: AutonomyMode,
    pub throttle_threshold: f64,
    pub quarantine_threshold: f64,
    pub xdp_drop_threshold: f64,
    pub default_mitigation_ttl_secs: i64,
    /// Protected IPs (gateway, admin workstation) that are NEVER auto-quarantined or dropped.
    pub protected_ips: Vec<String>,
}

impl Default for DefensePolicy {
    fn default() -> Self {
        Self {
            autonomy_mode: AutonomyMode::ObserveOnly,
            throttle_threshold: 0.65,
            quarantine_threshold: 0.80,
            xdp_drop_threshold: 0.92,
            default_mitigation_ttl_secs: 900,
            protected_ips: vec![
                "192.168.1.1".into(),
                "192.168.10.1".into(),
                "192.168.10.10".into(),
                "192.168.99.1".into(),
                "127.0.0.1".into(),
            ],
        }
    }
}

/// Incoming enriched flow observation fed from eBPF + DPI into the ML engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowObservation {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub packets: u64,
    pub dpi: DpiMetadata,
}

/// Explainable risk assessment returned for every flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowAssessment {
    pub flow_id: String,
    pub timestamp: DateTime<Utc>,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub app_name: String,
    pub anomaly_score: f64,
    pub category: ThreatCategory,
    pub action: DefenseAction,
    pub reasons: Vec<String>,
    pub dpi: DpiMetadata,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

/// Active automated or manual XDP/firewall defense mitigation with TTL expiry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveMitigation {
    pub id: String,
    pub target_ip: String,
    pub action: DefenseAction,
    pub reason: String,
    pub score: f64,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub automated: bool,
    pub hit_count: u64,
}

/// Learned behavioral baseline & live risk state for a LAN device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub ip: String,
    pub hostname: String,
    pub vendor: String,
    pub zone: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub total_flows: u64,
    pub total_bytes_out: u64,
    pub total_bytes_in: u64,
    pub ewma_bytes_out: f64,
    pub ewma_variance_bytes: f64,
    pub risk_score: f64,
    pub quarantined: bool,
    pub throttled: bool,
    pub known_ja4s: HashSet<String>,
    pub known_domains: HashSet<String>,
    pub trusted_indicators: HashSet<String>,
    pub adaptive_sensitivity_offset: f64,
    pub recent_reasons: Vec<String>,
    /// Per-device pinned MQTT brokers (`dst_ip:port`) for IoT beaconing baseline.
    #[serde(default)]
    pub pinned_brokers: HashSet<String>,
}

#[derive(Debug, Default)]
struct DeviceWindowState {
    /// Recent (timestamp, dst_ip, dst_port) entries within 60s for scan/fan-out & cred-spray detection.
    recent_targets: VecDeque<(DateTime<Utc>, String, u16)>,
    /// Recent timestamps per dst_ip for C2 periodic beaconing CoV analysis.
    dst_timestamps: HashMap<String, VecDeque<i64>>,
    /// Distinct kill-chain stages observed within the last 10 minutes: (timestamp, stage_name).
    kill_chain_stages: VecDeque<(DateTime<Utc>, String)>,
}

pub struct AdaptiveDefenseEngine {
    pub policy: DefensePolicy,
    devices: HashMap<String, DeviceProfile>,
    windows: HashMap<String, DeviceWindowState>,
    mitigations: Vec<ActiveMitigation>,
    malicious_indicators: HashSet<String>,
    recent_threats: VecDeque<FlowAssessment>,
    canaries: Vec<CanaryDecoy>,
    canary_hits: VecDeque<CanaryHitEvent>,
    prompt_injections_blocked: u64,
    offensive_tools_flagged: u64,
    /// Configured LAN/VLAN/OOB/VPN IPv4 subnets `(network, mask)`. When non-empty, only sources
    /// inside these subnets become tracked devices (spoofed RFC1918 sources are ignored).
    lan_nets: Vec<(u32, u32)>,
}

/// Hard cap on tracked device profiles; least-recently-seen non-quarantined devices are evicted.
pub const MAX_TRACKED_DEVICES: usize = 1024;

fn parse_ipv4_u32(ip: &str) -> Option<u32> {
    ip.parse::<std::net::Ipv4Addr>().ok().map(u32::from)
}

impl AdaptiveDefenseEngine {
    /// Set the LAN subnets (CIDR strings like `192.168.1.1/24`) used for device admission control.
    pub fn set_lan_subnets<S: AsRef<str>>(&mut self, cidrs: &[S]) {
        self.lan_nets = cidrs
            .iter()
            .filter_map(|c| {
                let (ip, len) = c.as_ref().split_once('/')?;
                let len: u32 = len.trim().parse().ok()?;
                if len > 32 {
                    return None;
                }
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                Some((parse_ipv4_u32(ip.trim())? & mask, mask))
            })
            .collect();
    }

    fn in_lan_subnets(&self, ip: &str) -> bool {
        if self.lan_nets.is_empty() {
            return true;
        }
        match parse_ipv4_u32(ip) {
            Some(v) => self.lan_nets.iter().any(|(net, mask)| v & mask == *net),
            None => false,
        }
    }

    fn evict_stale_device_if_full(&mut self) {
        if self.devices.len() < MAX_TRACKED_DEVICES {
            return;
        }
        let victim = self
            .devices
            .values()
            .filter(|d| !d.quarantined)
            .min_by_key(|d| d.last_seen)
            .map(|d| d.ip.clone());
        if let Some(ip) = victim {
            self.devices.remove(&ip);
            self.windows.remove(&ip);
        }
    }

    pub fn new(policy: DefensePolicy) -> Self {
        Self {
            policy,
            devices: HashMap::new(),
            windows: HashMap::new(),
            mitigations: Vec::new(),
            malicious_indicators: HashSet::new(),
            recent_threats: VecDeque::with_capacity(256),
            lan_nets: Vec::new(),
            canaries: vec![
                CanaryDecoy {
                    ip: "192.168.10.250".into(),
                    label: "LAN Decoy DC / SMB-SSH Tarpit".into(),
                    decoy_ports: vec![22, 445, 3389, 8443],
                    tarpit_enabled: true,
                    hit_count: 0,
                },
                CanaryDecoy {
                    ip: "192.168.30.250".into(),
                    label: "IoT Subnet Honeypot Decoy".into(),
                    decoy_ports: vec![22, 23, 80, 445, 554],
                    tarpit_enabled: true,
                    hit_count: 0,
                },
            ],
            canary_hits: VecDeque::with_capacity(64),
            prompt_injections_blocked: 0,
            offensive_tools_flagged: 0,
        }
    }

    pub fn add_or_update_canary(&mut self, decoy: CanaryDecoy) {
        if let Some(existing) = self.canaries.iter_mut().find(|c| c.ip == decoy.ip) {
            existing.label = decoy.label;
            existing.decoy_ports = decoy.decoy_ports;
            existing.tarpit_enabled = decoy.tarpit_enabled;
        } else {
            self.canaries.push(decoy);
        }
    }

    pub fn remove_canary(&mut self, ip: &str) -> bool {
        let before = self.canaries.len();
        self.canaries.retain(|c| c.ip != ip);
        self.canaries.len() < before
    }

    pub fn anti_artex_status(&self) -> AntiArtexStatus {
        let cutoff = Utc::now() - Duration::minutes(10);
        let mut active_kill_chains = Vec::new();
        for (ip, win) in &self.windows {
            let mut stages: Vec<String> = Vec::new();
            let mut last = None;
            for (ts, st) in &win.kill_chain_stages {
                if *ts >= cutoff {
                    if !stages.contains(st) {
                        stages.push(st.clone());
                    }
                    last = Some(*ts);
                }
            }
            if !stages.is_empty() {
                active_kill_chains.push(KillChainSummary {
                    device_ip: ip.clone(),
                    stages,
                    last_updated: last.unwrap_or_else(Utc::now),
                });
            }
        }
        active_kill_chains.sort_by(|a, b| b.stages.len().cmp(&a.stages.len()));

        AntiArtexStatus {
            canaries: self.canaries.clone(),
            recent_canary_hits: self.canary_hits.iter().cloned().collect(),
            active_kill_chains,
            prompt_injections_blocked: self.prompt_injections_blocked,
            offensive_tools_flagged: self.offensive_tools_flagged,
        }
    }

    /// Restore a persisted `DeviceProfile` baseline loaded from SQLite WAL on boot.
    pub fn restore_device_profile(&mut self, profile: DeviceProfile) {
        self.devices.insert(profile.ip.clone(), profile);
    }

    /// Pre-register or update inventory metadata for a LAN device.
    pub fn upsert_device_metadata(&mut self, ip: &str, hostname: &str, vendor: &str, zone: &str) {
        let now = Utc::now();
        if !self.devices.contains_key(ip) {
            self.evict_stale_device_if_full();
        }
        let entry = self.devices.entry(ip.to_string()).or_insert_with(|| DeviceProfile {
            ip: ip.to_string(),
            hostname: hostname.to_string(),
            vendor: vendor.to_string(),
            zone: zone.to_string(),
            first_seen: now,
            last_seen: now,
            total_flows: 0,
            total_bytes_out: 0,
            total_bytes_in: 0,
            ewma_bytes_out: 4096.0,
            ewma_variance_bytes: 2048.0 * 2048.0,
            risk_score: 0.04,
            quarantined: false,
            throttled: false,
            known_ja4s: HashSet::new(),
            known_domains: HashSet::new(),
            trusted_indicators: HashSet::new(),
            adaptive_sensitivity_offset: 0.0,
            recent_reasons: Vec::new(),
            pinned_brokers: HashSet::new(),
        });
        entry.hostname = hostname.to_string();
        entry.vendor = vendor.to_string();
        entry.zone = zone.to_string();
    }

    pub fn devices(&self) -> Vec<DeviceProfile> {
        let mut list: Vec<_> = self.devices.values().cloned().collect();
        list.sort_by(|a, b| b.risk_score.partial_cmp(&a.risk_score).unwrap_or(std::cmp::Ordering::Equal));
        list
    }

    pub fn get_device(&self, ip: &str) -> Option<&DeviceProfile> {
        self.devices.get(ip)
    }

    pub fn active_mitigations(&mut self) -> Vec<ActiveMitigation> {
        self.prune_expired_mitigations(Utc::now());
        self.mitigations.clone()
    }

    pub fn recent_threats(&self) -> Vec<FlowAssessment> {
        self.recent_threats.iter().cloned().collect()
    }

    /// Remove expired TTL mitigations and restore device state.
    pub fn prune_expired_mitigations(&mut self, now: DateTime<Utc>) {
        self.mitigations.retain(|m| m.expires_at.map(|e| e > now).unwrap_or(true));
        self.sync_device_flags();
    }

    fn sync_device_flags(&mut self) {
        for dev in self.devices.values_mut() {
            dev.quarantined = self
                .mitigations
                .iter()
                .any(|m| m.target_ip == dev.ip && m.action == DefenseAction::Quarantine);
            dev.throttled = self
                .mitigations
                .iter()
                .any(|m| m.target_ip == dev.ip && m.action == DefenseAction::Throttle);
        }
    }

    /// Evaluate a live flow against the device's adaptive baseline and execute graduated defense.
    pub fn evaluate_flow(&mut self, flow: &FlowObservation) -> FlowAssessment {
        self.prune_expired_mitigations(flow.timestamp);

        let now = flow.timestamp;
        let src_ip = flow.src_ip.clone();
        let dst_ip = flow.dst_ip.clone();

        // Ensure device profile exists for LAN/IoT endpoints (never track router self IPs as LAN clients)
        let is_self_gw = is_router_self_ip(&src_ip);
        let is_lan_src = is_private_ip(&src_ip) && !is_self_gw && self.in_lan_subnets(&src_ip);
        if is_lan_src && !self.devices.contains_key(&src_ip) {
            let (host, vendor, zone) = resolve_known_lan_device(&src_ip);
            self.upsert_device_metadata(&src_ip, &host, &vendor, &zone);
        }

        let mut score: f64 = 0.03;
        let mut category = ThreatCategory::Normal;
        let mut reasons: Vec<String> = Vec::new();
        let mut triggered_stages: Vec<&'static str> = Vec::new();
        let mut canary_hit_info: Option<(String, bool)> = None;

        // 0A. Zero-False-Positive LAN Canary Honeypot Tripwire (Anti-ARTEX Trap)
        if let Some(canary) = self.canaries.iter_mut().find(|c| c.ip == dst_ip) {
            canary.hit_count += 1;
            score = score.max(0.98);
            category = ThreatCategory::CanaryTripwire;
            triggered_stages.push("canary_tripwire");
            canary_hit_info = Some((canary.label.clone(), canary.tarpit_enabled));
            reasons.push(format!(
                "CANARY TRIPWIRE: Probed decoy '{}' ({}:{}) — zero-false-positive automated intrusion{}",
                canary.label,
                dst_ip,
                flow.dst_port,
                if canary.tarpit_enabled { " [TARPIT ENGAGED]" } else { "" }
            ));
        }

        // 0B. Adversarial Prompt-Injection Payload on the Wire
        if flow.dpi.prompt_injection_detected {
            self.prompt_injections_blocked += 1;
            if 0.94 > score {
                score = 0.94;
                category = ThreatCategory::PromptInjectionAttack;
            }
            triggered_stages.push("prompt_injection");
            reasons.push(
                "Adversarial LLM prompt-injection payload detected in wire metadata — neutralized & flagged".into(),
            );
        }

        // 0C. Offensive / Autonomous Recon Tool Fingerprint (Nuclei, Impacket, Paramiko, Hydra, etc.)
        if let Some(tool) = &flow.dpi.offensive_tool_match {
            let is_low_conf = flow.dpi.offensive_tool_low_confidence
                || is_generic_automation_tool_label(tool);
            if !is_low_conf {
                self.offensive_tools_flagged += 1;
                let tool_score = if is_private_ip(&dst_ip) { 0.78 } else { 0.66 };
                if tool_score > score {
                    score = tool_score;
                    category = ThreatCategory::OffensiveTooling;
                }
                triggered_stages.push("offensive_tool");
                reasons.push(format!(
                    "Offensive/automation tool fingerprint detected: {}",
                    tool
                ));
            } else {
                // Generic HTTP/SSH automation libraries (Go-http-client, python-requests, aiohttp,
                // minimal Go TLS) are used by legitimate apps like Tailscale. Only elevate when
                // targeting internal LAN/IoT auth services; otherwise keep informational.
                const SENSITIVE_INTERNAL_PORTS: &[u16] = &[22, 23, 445, 3389, 5900, 5985, 8443];
                if is_private_ip(&dst_ip)
                    && SENSITIVE_INTERNAL_PORTS.contains(&flow.dst_port)
                    && !self.policy.protected_ips.contains(&dst_ip)
                {
                    self.offensive_tools_flagged += 1;
                    let tool_score = 0.62;
                    if tool_score > score {
                        score = tool_score;
                        category = ThreatCategory::OffensiveTooling;
                    }
                    triggered_stages.push("automation_internal_auth");
                    reasons.push(format!(
                        "Generic automation client targeting internal auth port {}:{}: {}",
                        dst_ip, flow.dst_port, tool
                    ));
                }
            }
        }

        // Check known malicious indicators (from prior feedback or threat intel)
        if self.malicious_indicators.contains(&dst_ip)
            || flow
                .dpi
                .sni
                .as_ref()
                .map(|s| self.malicious_indicators.contains(s))
                .unwrap_or(false)
            || flow
                .dpi
                .dns_query
                .as_ref()
                .map(|q| self.malicious_indicators.contains(q))
                .unwrap_or(false)
        {
            score = score.max(0.95);
            category = ThreatCategory::SignatureAlert;
            reasons.push(format!("Matches confirmed malicious indicator ({})", dst_ip));
        }

        // 1. Suricata signature alert ingestion
        if let Some(sig) = &flow.dpi.suricata_signature {
            if is_informational_suricata_signature(sig) {
                // Corporate-policy / informational rules (ET INFO, ET POLICY, ET GAMES,
                // ET USER_AGENTS, ET CHAT, ET HUNTING) must never throttle or quarantine home traffic.
                score = score.max(0.20);
            } else {
                let sev_score = match flow.dpi.suricata_severity.unwrap_or(2) {
                    1 => 0.94,
                    2 => 0.78,
                    _ => 0.42, // Severity 3 = Observe-only (below throttle threshold)
                };
                if sev_score > score {
                    score = sev_score;
                    category = ThreatCategory::SignatureAlert;
                }
                if sev_score >= 0.78 {
                    triggered_stages.push("signature_alert");
                }
                reasons.push(format!("IDS signature hit: {}", sig));
            }
        }

        // 2. DNS DGA & DNS Tunneling detection
        if let Some(q) = &flow.dpi.dns_query {
            let dev = self.devices.get(&src_ip);
            let trusted = dev
                .map(|d| d.trusted_indicators.contains(q))
                .unwrap_or(false);
            let known_domain = dev
                .map(|d| d.known_domains.contains(q))
                .unwrap_or(false);

            if !trusted && !known_domain && !is_local_nonroutable_domain(q) {
                let is_cloud_cdn = is_common_cdn_or_cloud_suffix(q);
                let has_corroboration = score >= 0.50 || !triggered_stages.is_empty();

                if flow.dpi.dns_tunnel_suspect {
                    if is_cloud_cdn && !has_corroboration {
                        // Cloud/CDN domain with single-signal tunnel heuristic — stay in Observe-only
                        // (no blind bypass if corroborated by another threat stage!)
                        score = score.max(0.20);
                    } else {
                        score = score.max(0.84);
                        category = ThreatCategory::DnsTunneling;
                        triggered_stages.push("dns_tunnel");
                        reasons.push(format!("Suspected DNS tunneling query ({} chars): {}", q.len(), q));
                    }
                } else if let Some(ent) = flow.dpi.dns_entropy {
                    let first_label = q.split('.').next().unwrap_or("");
                    let hyphen_segments = first_label.matches('-').count();
                    let is_hyphenated_cloud_label = hyphen_segments >= 3
                        && first_label.split('-').all(|seg| !seg.is_empty() && seg.len() <= 10);
                    if first_label.len() >= 14 && ent >= 3.95 && !is_hyphenated_cloud_label {
                        if is_cloud_cdn && !has_corroboration {
                            // Uncorroborated high-entropy cloud CDN label — stay benign/observe
                            score = score.max(0.20);
                        } else {
                            let dga_score = (0.74 + (ent - 3.95) * 0.40).min(0.93);
                            if dga_score > score {
                                score = dga_score;
                                category = ThreatCategory::DnsDga;
                            }
                            triggered_stages.push("dns_dga");
                            reasons.push(format!(
                                "High-entropy DGA domain '{}' (Shannon entropy {:.2})",
                                q, ent
                            ));
                        }
                    }
                }
            }
        }

        // 3. Per-device adaptive behavioral scoring (fan-out, beaconing, exfiltration, JA4 novelty)
        if is_lan_src {
            let window = self.windows.entry(src_ip.clone()).or_default();
            let cutoff = now - Duration::seconds(60);
            window.recent_targets.push_back((now, dst_ip.clone(), flow.dst_port));
            while window.recent_targets.len() > 512
                || window.recent_targets.front().map(|(t, _, _)| *t < cutoff).unwrap_or(false)
            {
                window.recent_targets.pop_front();
            }

            // Lateral scan / port scan fan-out detection
            // Exclude protected infra (router/AP), multicast/broadcast, discovery ports (SSDP/mDNS/NetBIOS/NAT-PMP),
            // and high ephemeral reply ports (>=32768) so smart TVs / Chromecast / media servers never FP.
            // Only evaluate LateralScan when the CURRENT flow itself targets an internal non-discovery LAN port,
            // so outbound WAN traffic is never mislabeled as LateralScan during the 60s window.
            let is_infra_src = self.policy.protected_ips.contains(&src_ip);
            let current_is_lateral_probe = !is_infra_src
                && is_private_ip(&dst_ip)
                && !is_multicast_or_broadcast(&dst_ip)
                && dst_ip != src_ip
                && flow.dst_port > 0
                && flow.dst_port < 32768
                && !matches!(flow.dst_port, 137 | 138 | 1900 | 5351 | 5353 | 5355);
            let unique_lateral_pairs: HashSet<(&str, u16)> = if !current_is_lateral_probe {
                HashSet::new()
            } else {
                window
                    .recent_targets
                    .iter()
                    .filter(|(_, d, p)| {
                        is_private_ip(d)
                            && !is_multicast_or_broadcast(d)
                            && d != &src_ip
                            && *p > 0
                            && *p < 32768
                            && !matches!(*p, 137 | 138 | 1900 | 5351 | 5353 | 5355)
                    })
                    .map(|(_, d, p)| (d.as_str(), *p))
                    .collect()
            };

            if unique_lateral_pairs.len() >= 8 {
                let scan_score = (0.76 + (unique_lateral_pairs.len() as f64 - 8.0) * 0.03).min(0.95);
                if scan_score > score {
                    score = scan_score;
                    category = ThreatCategory::LateralScan;
                }
                triggered_stages.push("lateral_recon");
                reasons.push(format!(
                    "Lateral LAN reconnaissance: {} unique internal host:port targets in 60s",
                    unique_lateral_pairs.len()
                ));
            }

            // Single-port internal Credential Spray / Brute-Force Burst detection (ARTEX worker pattern)
            // Exclude plain HTTP/HTTPS (80/443) so normal internal web apps don't FP, and exclude router mgmt polling.
            const AUTH_PORTS: &[u16] = &[22, 23, 445, 3389, 5900, 5985, 8443];
            let is_router_mgmt_poll = self.policy.protected_ips.contains(&dst_ip)
                && matches!(flow.dst_port, 53 | 80 | 443 | 8088 | 8443);
            if is_private_ip(&dst_ip) && AUTH_PORTS.contains(&flow.dst_port) && !is_router_mgmt_poll {
                let same_auth_hits = window
                    .recent_targets
                    .iter()
                    .filter(|(_, d, p)| d == &dst_ip && *p == flow.dst_port)
                    .count();
                if same_auth_hits >= 10 {
                    let spray_score = (0.85 + (same_auth_hits as f64 - 10.0) * 0.015).min(0.96);
                    if spray_score > score {
                        score = spray_score;
                        category = ThreatCategory::CredentialSpray;
                    }
                    triggered_stages.push("credential_spray");
                    reasons.push(format!(
                        "High-velocity credential spray: {} rapid attempts to {}:{} in 60s",
                        same_auth_hits, dst_ip, flow.dst_port
                    ));
                }
            }

            // Periodic C2 beaconing detection with per-device broker pinning & corroboration
            // Only globally exempt strict overhead ports (NTP/STUN/WebRTC), ICMP connectivity pings,
            // and public DNS resolvers.
            let is_overhead_port = matches!(flow.dst_port, 123 | 3478 | 3488 | 19302);
            let is_icmp_ping = flow.dst_port == 0 || flow.proto.eq_ignore_ascii_case("ICMP");
            let is_dns_resolver =
                matches!(dst_ip.as_str(), "1.1.1.1" | "1.0.0.1" | "8.8.8.8" | "8.8.4.4" | "9.9.9.9");
            if !is_private_ip(&dst_ip)
                && !is_multicast_or_broadcast(&dst_ip)
                && !is_overhead_port
                && !is_icmp_ping
                && !is_dns_resolver
            {
                if !window.dst_timestamps.contains_key(&dst_ip) && window.dst_timestamps.len() >= 128 {
                    if let Some(oldest_k) = window.dst_timestamps.keys().next().cloned() {
                        window.dst_timestamps.remove(&oldest_k);
                    }
                }
                let ts_list = window.dst_timestamps.entry(dst_ip.clone()).or_default();
                ts_list.push_back(now.timestamp_millis());
                while ts_list.len() > 10 {
                    ts_list.pop_front();
                }
                if ts_list.len() >= 6 {
                    let deltas: Vec<f64> = ts_list
                        .iter()
                        .zip(ts_list.iter().skip(1))
                        .map(|(a, b)| (*b - *a) as f64)
                        .filter(|&d| d > 500.0)
                        .collect();
                    if deltas.len() >= 5 {
                        let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
                        let var = deltas.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / deltas.len() as f64;
                        let cv = var.sqrt() / mean.max(1.0);

                        let is_known_dest = self
                            .devices
                            .get(&src_ip)
                            .map(|d| {
                                d.trusted_indicators.contains(&dst_ip)
                                    || flow
                                        .dpi
                                        .sni
                                        .as_ref()
                                        .map(|s| d.trusted_indicators.contains(s) || d.known_domains.contains(s))
                                        .unwrap_or(false)
                            })
                            .unwrap_or(false);

                        let is_mqtt_port = matches!(flow.dst_port, 1883 | 8883);
                        let is_https_port = flow.dst_port == 443;
                        let is_consumer_range = is_consumer_service_range(&dst_ip);
                        let is_iot = self
                            .devices
                            .get(&src_ip)
                            .map(|d| d.zone.eq_ignore_ascii_case("IoT"))
                            .unwrap_or(false);
                        let has_corroboration = score >= 0.50 || !triggered_stages.is_empty();

                        if cv < 0.08 && !is_known_dest {
                            if is_mqtt_port {
                                let broker_key = format!("{}:{}", dst_ip, flow.dst_port);
                                if is_iot && !has_corroboration {
                                    let is_pinned = if let Some(dev) = self.devices.get_mut(&src_ip) {
                                        if dev.pinned_brokers.is_empty() {
                                            dev.pinned_brokers.insert(broker_key.clone());
                                        }
                                        dev.pinned_brokers.contains(&broker_key)
                                    } else {
                                        false
                                    };
                                    if !is_pinned {
                                        let beacon_score = (0.86 - cv).min(0.94);
                                        if beacon_score > score {
                                            score = beacon_score;
                                            category = ThreatCategory::C2Beaconing;
                                        }
                                        triggered_stages.push("c2_beacon");
                                        reasons.push(format!(
                                            "IoT device beaconing to unpinned MQTT broker {} (interval {:.1}s, jitter CV {:.3})",
                                            broker_key,
                                            mean / 1000.0,
                                            cv
                                        ));
                                    }
                                } else {
                                    let beacon_score = (0.86 - cv).min(0.94);
                                    if beacon_score > score {
                                        score = beacon_score;
                                        category = ThreatCategory::C2Beaconing;
                                    }
                                    triggered_stages.push("c2_beacon");
                                    reasons.push(format!(
                                        "Suspicious periodic MQTT beacon to {}:{} (interval {:.1}s, jitter CV {:.3})",
                                        dst_ip,
                                        flow.dst_port,
                                        mean / 1000.0,
                                        cv
                                    ));
                                }
                            } else if (is_consumer_range
                                || is_known_push_or_relay_service(&dst_ip, flow.dst_port))
                                && !has_corroboration
                            {
                                // Verified consumer push/gaming/relay keepalive (Apple APNs, Google FCM :5228,
                                // Steam, Telegram, Tailscale control plane) without corroboration — stay benign
                            } else if is_https_port {
                                let novel_ja4 = flow
                                    .dpi
                                    .ja4
                                    .as_ref()
                                    .map(|ja4| {
                                        self.devices
                                            .get(&src_ip)
                                            .map(|d| {
                                                let has_suspicious_tls_stack =
                                                    flow.dpi.offensive_tool_match.is_some();
                                                ((!d.known_ja4s.is_empty()
                                                    && !d.known_ja4s.contains(ja4))
                                                    || has_suspicious_tls_stack)
                                                    && !d.trusted_indicators.contains(ja4)
                                            })
                                            .unwrap_or(false)
                                    })
                                    .unwrap_or(false);
                                if !has_corroboration
                                    && !novel_ja4
                                    && is_major_cloud_https_keepalive(&dst_ip)
                                {
                                    // Uncorroborated periodic HTTPS/443 heartbeat to verified Google/Cloudflare
                                    // infrastructure with known TLS stack — stay benign/observe
                                    score = score.max(0.22);
                                } else {
                                    let beacon_score = if has_corroboration || novel_ja4 {
                                        (0.86 - cv).min(0.94)
                                    } else {
                                        0.78
                                    };
                                    if beacon_score > score {
                                        score = beacon_score;
                                        category = ThreatCategory::C2Beaconing;
                                    }
                                    triggered_stages.push("c2_beacon");
                                    reasons.push(format!(
                                        "Periodic HTTPS/443 C2 beacon rhythm to {} (interval {:.1}s, jitter CV {:.3})",
                                        dst_ip,
                                        mean / 1000.0,
                                        cv
                                    ));
                                }
                            } else {
                                let beacon_score = (0.86 - cv).min(0.94);
                                if beacon_score > score {
                                    score = beacon_score;
                                    category = ThreatCategory::C2Beaconing;
                                }
                                triggered_stages.push("c2_beacon");
                                reasons.push(format!(
                                    "Periodic C2 beacon rhythm to {}:{} (interval {:.1}s, jitter CV {:.3})",
                                    dst_ip,
                                    flow.dst_port,
                                    mean / 1000.0,
                                    cv
                                ));
                            }
                        }
                    }
                }
            }

            // 10-Minute Multi-Stage Agentic Kill-Chain Correlator (catches slow-and-low ARTEX chains & C2 follow-ons)
            let kc_cutoff = now - Duration::minutes(10);
            while window.kill_chain_stages.front().map(|(t, _)| *t < kc_cutoff).unwrap_or(false) {
                window.kill_chain_stages.pop_front();
            }
            for st in &triggered_stages {
                window.kill_chain_stages.push_back((now, (*st).to_string()));
            }
            while window.kill_chain_stages.len() > 128 {
                window.kill_chain_stages.pop_front();
            }
            let distinct_stages: HashSet<&str> = window
                .kill_chain_stages
                .iter()
                .map(|(_, s)| s.as_str())
                .collect();
            const STRONG_STAGES: &[&str] = &[
                "canary_tripwire",
                "prompt_injection",
                "credential_spray",
                "dns_tunnel",
                "offensive_tool",
                "signature_alert",
            ];
            let strong_count = distinct_stages
                .iter()
                .filter(|s| STRONG_STAGES.contains(s))
                .count();
            let weak_count = distinct_stages.len().saturating_sub(strong_count);
            let kc_score = if strong_count >= 2 {
                Some(0.96)
            } else if strong_count >= 1 && weak_count >= 1 {
                Some(0.90)
            } else if weak_count >= 3 {
                Some(0.84)
            } else {
                None
            };
            if let Some(escalated) = kc_score {
                if !triggered_stages.is_empty() {
                    if escalated > score {
                        score = escalated;
                        category = ThreatCategory::AgenticKillChain;
                    }
                    let mut stage_list: Vec<&str> = distinct_stages.into_iter().collect();
                    stage_list.sort_unstable();
                    reasons.push(format!(
                        "Multi-stage Agentic Kill-Chain correlated ({} stages in 10m: {}; {} strong / {} weak)",
                        stage_list.len(),
                        stage_list.join(" -> "),
                        strong_count,
                        weak_count
                    ));
                }
            }

            // Per-device EWMA exfiltration & TLS JA4 novelty scoring
            if let Some(dev) = self.devices.get_mut(&src_ip) {
                dev.last_seen = now;
                dev.total_flows += 1;
                dev.total_bytes_out += flow.bytes_out;
                dev.total_bytes_in += flow.bytes_in;

                // Online Z-score for WAN upload exfiltration spike after warm-up (15 flows).
                // Exclude internal LAN transfers (scp/NAS/SMB), and raise floor for uncorroborated
                // bursts to verified major cloud providers (Google/Cloudflare/Apple/Microsoft) so
                // routine 15-20 MB Drive/photo uploads do not trip 91% DataExfiltration alerts.
                let is_major_cloud_dst = is_google_as15169_ip(&dst_ip)
                    || is_cloudflare_edge_ip(&dst_ip)
                    || is_microsoft_azure_ip(&dst_ip)
                    || dst_ip.starts_with("17.");
                let exfil_floor: u64 = if is_major_cloud_dst && triggered_stages.is_empty() && score < 0.50 {
                    50_000_000
                } else {
                    5_000_000
                };
                if dev.total_flows >= 15 && !is_private_ip(&dst_ip) && flow.bytes_out > exfil_floor {
                    let std_dev = dev.ewma_variance_bytes.sqrt().max(32_768.0);
                    let z = (flow.bytes_out as f64 - dev.ewma_bytes_out) / std_dev;
                    if z > 6.0 {
                        let raw_exfil = (0.68 + (z - 6.0) * 0.04).min(0.91);
                        let exfil_score = if is_major_cloud_dst && triggered_stages.is_empty() && score < 0.50 {
                            raw_exfil.min(0.72)
                        } else {
                            raw_exfil
                        };
                        if exfil_score > score {
                            score = exfil_score;
                            category = ThreatCategory::DataExfiltration;
                        }
                        reasons.push(format!(
                            "Anomalous outbound transfer ({:.2} MB, z-score {:.1}σ above device baseline)",
                            flow.bytes_out as f64 / 1_048_576.0,
                            z
                        ));
                    }
                }

                // Novel TLS JA4 fingerprint on an established IoT/appliance profile.
                // Require at least 10 learned baseline JA4s so multi-app phones/smart devices on
                // IoT VLAN 10 can finish learning their normal TLS stacks, and score uncorroborated
                // novelty at 0.58 (Observe-only) instead of auto-throttling.
                if let Some(ja4) = &flow.dpi.ja4 {
                    if dev.total_flows >= 20
                        && dev.known_ja4s.len() >= 10
                        && dev.zone.eq_ignore_ascii_case("IoT")
                        && !dev.known_ja4s.contains(ja4)
                        && !dev.trusted_indicators.contains(ja4)
                    {
                        let tls_score = 0.58;
                        if tls_score > score {
                            score = tls_score;
                            category = ThreatCategory::SuspiciousTls;
                        }
                        reasons.push(format!("Unseen TLS JA4 fingerprint '{}' on IoT device", ja4));
                    }
                }

                // Apply adaptive sensitivity offset learned from admin feedback
                score = (score + dev.adaptive_sensitivity_offset).clamp(0.0, 1.0);

                // Update online EWMA baseline only for benign flows so attackers can't poison it
                if score < 0.50 {
                    let alpha = 0.12;
                    let diff = flow.bytes_out as f64 - dev.ewma_bytes_out;
                    dev.ewma_bytes_out += alpha * diff;
                    dev.ewma_variance_bytes = (1.0 - alpha) * (dev.ewma_variance_bytes + alpha * diff * diff);
                    if let Some(ja4) = &flow.dpi.ja4 {
                        if flow.dpi.offensive_tool_match.is_none() && dev.known_ja4s.len() < 32 {
                            dev.known_ja4s.insert(ja4.clone());
                        }
                    }
                    if let Some(sni) = flow.dpi.sni.as_ref().or(flow.dpi.dns_query.as_ref()) {
                        if dev.known_domains.len() < 64 {
                            dev.known_domains.insert(sni.clone());
                        }
                    }
                }

                // Update decayed device risk score
                dev.risk_score = (dev.risk_score * 0.72 + score * 0.28).max(score * 0.85).clamp(0.0, 1.0);
                if !reasons.is_empty() {
                    dev.recent_reasons = reasons.clone();
                }
            }
        }

        // 4. Graduated Automated Defense Decision
        let action = self.decide_and_apply_defense(flow, score, category, &reasons);

        if let Some((decoy_label, tarpitted)) = canary_hit_info {
            self.canary_hits.push_front(CanaryHitEvent {
                timestamp: flow.timestamp,
                src_ip: flow.src_ip.clone(),
                decoy_ip: flow.dst_ip.clone(),
                decoy_port: flow.dst_port,
                decoy_label,
                tarpitted,
                action,
            });
            while self.canary_hits.len() > 64 {
                self.canary_hits.pop_back();
            }
        }

        let assessment = FlowAssessment {
            flow_id: flow.id.clone(),
            timestamp: flow.timestamp,
            src_ip: flow.src_ip.clone(),
            dst_ip: flow.dst_ip.clone(),
            dst_port: flow.dst_port,
            app_name: flow.dpi.app_name.clone(),
            anomaly_score: (score * 1000.0).round() / 1000.0,
            category,
            action,
            reasons,
            dpi: flow.dpi.clone(),
            bytes_out: flow.bytes_out,
            bytes_in: flow.bytes_in,
        };

        if score >= 0.45 {
            self.recent_threats.push_front(assessment.clone());
            while self.recent_threats.len() > 200 {
                self.recent_threats.pop_back();
            }
        }

        assessment
    }

    fn decide_and_apply_defense(
        &mut self,
        flow: &FlowObservation,
        score: f64,
        category: ThreatCategory,
        reasons: &[String],
    ) -> DefenseAction {
        if score < 0.40 {
            return DefenseAction::None;
        }

        let desired = if score >= self.policy.xdp_drop_threshold {
            DefenseAction::XdpDrop
        } else if score >= self.policy.quarantine_threshold {
            DefenseAction::Quarantine
        } else if score >= self.policy.throttle_threshold {
            DefenseAction::Throttle
        } else {
            DefenseAction::Observe
        };

        // Respect Autonomy Mode guardrails
        let enforced = match self.policy.autonomy_mode {
            AutonomyMode::ObserveOnly => DefenseAction::Observe,
            AutonomyMode::Assisted => match desired {
                DefenseAction::Quarantine | DefenseAction::XdpDrop => DefenseAction::Throttle,
                other => other,
            },
            AutonomyMode::Autonomous => desired,
        };

        if enforced <= DefenseAction::Observe {
            return enforced;
        }

        // Multi-signal corroboration guard: single-signal heuristic alerts cap at Throttle
        // until corroborated by a second detection signal or kill-chain stage.
        let is_single_signal_heuristic = matches!(
            category,
            ThreatCategory::DnsDga
                | ThreatCategory::C2Beaconing
                | ThreatCategory::DataExfiltration
                | ThreatCategory::SuspiciousTls
        ) && reasons.len() < 2;
        let enforced = if is_single_signal_heuristic && enforced > DefenseAction::Throttle {
            DefenseAction::Throttle
        } else {
            enforced
        };

        // Choose enforcement target:
        // - For LateralScan or Quarantine/Throttle: act on the LAN source device
        // - For XdpDrop on outbound C2/DGA/Signature: never XDP-drop a shared CDN/cloud IP LAN-wide;
        //   quarantine the affected LAN source instead!
        let (target_ip, final_action) = match enforced {
            DefenseAction::XdpDrop if !is_private_ip(&flow.dst_ip) => {
                let is_shared_cdn = flow
                    .dpi
                    .sni
                    .as_ref()
                    .map(|s| is_common_cdn_or_cloud_suffix(s))
                    .unwrap_or(false)
                    || flow
                        .dpi
                        .dns_query
                        .as_ref()
                        .map(|q| is_common_cdn_or_cloud_suffix(q))
                        .unwrap_or(false);
                if is_shared_cdn {
                    (flow.src_ip.clone(), DefenseAction::Quarantine)
                } else {
                    (flow.dst_ip.clone(), DefenseAction::XdpDrop)
                }
            }
            DefenseAction::XdpDrop => (flow.src_ip.clone(), DefenseAction::Quarantine),
            other => (flow.src_ip.clone(), other),
        };

        // Admin lockout safety: never block/quarantine/throttle protected management IPs
        if self.policy.protected_ips.contains(&target_ip) {
            return DefenseAction::Observe;
        }

        let reason_text = reasons
            .first()
            .cloned()
            .unwrap_or_else(|| format!("Automated {:?} mitigation", category));

        self.apply_mitigation(
            &target_ip,
            final_action,
            &reason_text,
            score,
            Some(self.policy.default_mitigation_ttl_secs),
            true,
        );
        final_action
    }

    /// Manually or automatically install a mitigation rule (backed by XDP maps in production).
    pub fn apply_mitigation(
        &mut self,
        target_ip: &str,
        action: DefenseAction,
        reason: &str,
        score: f64,
        ttl_secs: Option<i64>,
        automated: bool,
    ) -> ActiveMitigation {
        let now = Utc::now();
        let expires_at = ttl_secs.map(|s| now + Duration::seconds(s));

        if let Some(existing) = self
            .mitigations
            .iter_mut()
            .find(|m| m.target_ip == target_ip && m.action == action)
        {
            existing.hit_count += 1;
            // Cap sliding TTL renewal at 24h from creation so auto-blocks cannot extend indefinitely
            let max_expiry = existing.created_at + Duration::hours(24);
            existing.expires_at = expires_at.map(|e| e.min(max_expiry));
            existing.score = existing.score.max(score);
            let cloned = existing.clone();
            self.sync_device_flags();
            return cloned;
        }

        let mitigation = ActiveMitigation {
            id: Uuid::new_v4().to_string(),
            target_ip: target_ip.to_string(),
            action,
            reason: reason.to_string(),
            score,
            created_at: now,
            expires_at,
            automated,
            hit_count: 1,
        };
        self.mitigations.push(mitigation.clone());
        self.sync_device_flags();
        mitigation
    }

    pub fn remove_mitigation_returning(&mut self, id: &str) -> Option<ActiveMitigation> {
        let pos = self.mitigations.iter().position(|m| m.id == id)?;
        let removed = self.mitigations.remove(pos);
        self.sync_device_flags();
        Some(removed)
    }

    pub fn remove_mitigation(&mut self, id: &str) -> bool {
        self.remove_mitigation_returning(id).is_some()
    }

    pub fn release_device(&mut self, ip: &str) {
        self.mitigations.retain(|m| m.target_ip != ip);
        if let Some(dev) = self.devices.get_mut(ip) {
            dev.risk_score = (dev.risk_score * 0.35).min(0.25);
            dev.recent_reasons.clear();
        }
        self.sync_device_flags();
    }

    /// Adaptive human-in-the-loop feedback: teaches the local model immediately.
    pub fn submit_feedback(
        &mut self,
        device_ip: &str,
        indicator: Option<&str>,
        verdict: FeedbackVerdict,
    ) {
        match verdict {
            FeedbackVerdict::Benign => {
                if let Some(ind) = indicator {
                    self.malicious_indicators.remove(ind);
                }
                if let Some(dev) = self.devices.get_mut(device_ip) {
                    if let Some(ind) = indicator {
                        dev.trusted_indicators.insert(ind.to_string());
                        // If the operator trusted a JA4 hash (e.g. `t12d2010h2_..._...`),
                        // also teach it directly into the device's baseline JA4 set.
                        if (ind.starts_with('t') || ind.starts_with('q'))
                            && ind.matches('_').count() == 2
                            && dev.known_ja4s.len() < 64
                        {
                            dev.known_ja4s.insert(ind.to_string());
                        }
                    }
                    dev.adaptive_sensitivity_offset = (dev.adaptive_sensitivity_offset - 0.08).max(-0.25);
                    dev.risk_score = (dev.risk_score * 0.4).min(0.2);
                    dev.recent_reasons.clear();
                }
                self.mitigations.retain(|m| {
                    m.target_ip != device_ip
                        && indicator.map(|ind| m.target_ip != ind).unwrap_or(true)
                });
                // Clear already-resolved alerts for this device + indicator from the live feed
                self.recent_threats.retain(|t| {
                    if t.src_ip != device_ip {
                        return true;
                    }
                    match indicator {
                        Some(ind) => {
                            t.dst_ip != ind
                                && t.dpi.dns_query.as_deref() != Some(ind)
                                && t.dpi.sni.as_deref() != Some(ind)
                                && t.dpi.ja4.as_deref() != Some(ind)
                        }
                        None => false,
                    }
                });
                self.sync_device_flags();
            }
            FeedbackVerdict::Malicious => {
                if let Some(ind) = indicator {
                    self.malicious_indicators.insert(ind.to_string());
                    // Only install an IP-level XdpDrop mitigation for valid external, non-protected IPv4s
                    if parse_ipv4_octets(ind).is_some()
                        && !is_private_ip(ind)
                        && !self.policy.protected_ips.iter().any(|p| p == ind)
                    {
                        self.apply_mitigation(
                            ind,
                            DefenseAction::XdpDrop,
                            "Confirmed malicious by administrator feedback",
                            0.99,
                            Some(86_400),
                            false,
                        );
                    }
                }
                if let Some(dev) = self.devices.get_mut(device_ip) {
                    dev.adaptive_sensitivity_offset = (dev.adaptive_sensitivity_offset + 0.08).min(0.25);
                    dev.risk_score = dev.risk_score.max(0.88);
                }
            }
        }
    }
}

pub fn is_private_ip(ip: &str) -> bool {
    ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("127.")
        || (ip.starts_with("172.")
            && ip
                .split('.')
                .nth(1)
                .and_then(|s| s.parse::<u8>().ok())
                .map(|b| (16..=31).contains(&b))
                .unwrap_or(false))
}

pub fn is_router_self_ip(ip: &str) -> bool {
    matches!(ip, "192.168.1.1" | "192.168.10.1" | "192.168.99.1" | "127.0.0.1" | "0.0.0.0")
}

fn is_multicast_or_broadcast(ip: &str) -> bool {
    if ip == "255.255.255.255" || ip.ends_with(".255") {
        return true;
    }
    ip.split('.')
        .next()
        .and_then(|oct| oct.parse::<u8>().ok())
        .map(|o| (224..=239).contains(&o))
        .unwrap_or(false)
}

pub fn is_informational_suricata_signature(sig: &str) -> bool {
    let u = sig.to_ascii_uppercase();
    const NOISE_PREFIXES: &[&str] = &[
        "ET INFO ",
        "ET POLICY ",
        "ET GAMES ",
        "ET CHAT ",
        "ET USER_AGENTS ",
        "ET HUNTING ",
        "ET P2P ",
        "ET ADWARE_PUP ",
        "ET INAPPROPRIATE ",
    ];
    NOISE_PREFIXES.iter().any(|p| u.starts_with(p))
        || u.contains("POSSIBLE SSDP AMPLIFICATION")
}

fn is_generic_automation_tool_label(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    l.contains("go-http-client")
        || l.contains("python requests")
        || l.contains("python aiohttp")
        || l.contains("automated ssh client (go/libssh)")
        || l.contains("automated non-browser tls stack")
}

fn parse_ipv4_octets(ip: &str) -> Option<(u8, u8, u8, u8)> {
    let [a, b, c, d] = ip.parse::<std::net::Ipv4Addr>().ok()?.octets();
    Some((a, b, c, d))
}

fn is_google_as15169_ip(ip: &str) -> bool {
    let Some((a, b, c, _)) = parse_ipv4_octets(ip) else {
        return false;
    };
    // Verified Google AS15169 edge/FCM/1e100.net blocks
    (a == 192 && (178..=179).contains(&b)) // 192.178.0.0/15 (mtalk / FCM)
        || (a == 142 && (250..=251).contains(&b)) // 142.250.0.0/15
        || (a == 172 && b == 217) // 172.217.0.0/16
        || (a == 172 && b == 253) // 172.253.0.0/16 (mtalk / FCM)
        || (a == 74 && b == 125) // 74.125.0.0/16
        || (a == 173 && b == 194) // 173.194.0.0/16
        || (a == 216 && b == 58 && (192..=223).contains(&c)) // 216.58.192.0/19
        || (a == 64 && b == 233 && (160..=191).contains(&c)) // 64.233.160.0/19
        || (a == 108 && b == 177 && c < 128) // 108.177.0.0/17
        || (a == 209 && b == 85 && c >= 128) // 209.85.128.0/17
}

fn is_cloudflare_edge_ip(ip: &str) -> bool {
    let Some((a, b, _c, _)) = parse_ipv4_octets(ip) else {
        return false;
    };
    // Official Cloudflare IPv4 ranges: 104.16.0.0/13 (16..=23) + 104.24.0.0/14 (24..=27)
    (a == 104 && (16..=27).contains(&b))
        || (a == 172 && (64..=71).contains(&b)) // 172.64.0.0/13 (Cloudflare)
        || (a == 162 && (158..=159).contains(&b)) // 162.158.0.0/15
}

fn is_microsoft_azure_ip(ip: &str) -> bool {
    let Some((a, b, _c, _)) = parse_ipv4_octets(ip) else {
        return false;
    };
    (a == 13 && (64..=107).contains(&b))
        || (a == 20 && b < 128)
        || (a == 40 && (64..=127).contains(&b))
        || (a == 52 && (96..=127).contains(&b))
}

fn is_meta_as32934_ip(ip: &str) -> bool {
    let Some((a, b, _c, _)) = parse_ipv4_octets(ip) else {
        return false;
    };
    // Verified Meta / Facebook / WhatsApp AS32934 edge blocks
    (a == 57 && b == 144) || (a == 157 && b == 240)
}

fn is_gcp_as396982_ip(ip: &str) -> bool {
    let Some((a, b, _c, _)) = parse_ipv4_octets(ip) else {
        return false;
    };
    // Google Cloud / GCP holds 34.0.0.0 - 34.191.255.255 (34.192.0.0/10 is AWS)
    a == 34 && b < 192
}

/// Deterministic provider/ASN hint for autonomous AI triage when reverse DNS (PTR) is absent.
pub fn classify_known_ip_provider(ip: &str) -> Option<&'static str> {
    if is_private_ip(ip) {
        return Some("Private LAN / RFC1918");
    }
    let (a, b, c, _) = parse_ipv4_octets(ip)?;
    if is_google_as15169_ip(ip) {
        return Some("Google LLC (AS15169)");
    }
    if is_gcp_as396982_ip(ip) {
        return Some("Google Cloud / GCP (AS396982)");
    }
    if is_cloudflare_edge_ip(ip) {
        return Some("Cloudflare Edge (AS13335)");
    }
    if is_meta_as32934_ip(ip) {
        return Some("Meta / WhatsApp (AS32934)");
    }
    if a == 17 {
        return Some("Apple Inc. (AS714)");
    }
    if (a == 192 && b == 200 && c == 0)
        || (a == 199 && b == 38 && (180..=181).contains(&c))
        || (a == 199 && b == 165 && c == 136)
    {
        return Some("Tailscale Control Plane / Relay");
    }
    if is_microsoft_azure_ip(ip) {
        return Some("Microsoft / Azure / Teams (AS8075)");
    }
    if a == 162 && b == 254 && (192..=199).contains(&c) {
        return Some("Valve Steam (AS32590)");
    }
    if (a == 149 && b == 154 && (160..=175).contains(&c))
        || (a == 91 && b == 108 && (4..=7).contains(&c))
    {
        return Some("Telegram (AS62041)");
    }
    None
}

/// Port + IP-range corroborated push/relay services that emit perfectly periodic keepalives
/// by design (CV ≈ 0.000). Never port-only: a C2 beacon on :5228 to a non-Google IP still fires!
fn is_known_push_or_relay_service(ip: &str, dst_port: u16) -> bool {
    let Some((a, b, c, _)) = parse_ipv4_octets(ip) else {
        return false;
    };
    // Google FCM / Chrome / Android push (mtalk.google.com on TCP 5228-5230)
    if matches!(dst_port, 5228 | 5229 | 5230) && is_google_as15169_ip(ip) {
        return true;
    }
    // Gmail IMAPS IDLE keepalive (TCP 993 on verified Google AS15169 edge IPs)
    if dst_port == 993 && is_google_as15169_ip(ip) {
        return true;
    }
    // Apple APNs push keepalive (TCP 5223 / 2197 on 17.0.0.0/8)
    if matches!(dst_port, 5223 | 2197) && a == 17 {
        return true;
    }
    // Tailscale coordination / relay control plane (192.200.0.0/24, 199.38.180.0/23, 199.165.136.0/24 on HTTPS 443)
    if dst_port == 443
        && ((a == 192 && b == 200 && c == 0)
            || (a == 199 && b == 38 && (180..=181).contains(&c))
            || (a == 199 && b == 165 && c == 136))
    {
        return true;
    }
    false
}

/// Verified major cloud HTTPS/443 endpoints whose uncorroborated keepalives (known JA4, no IDS/DGA)
/// should stay in Observe instead of triggering false-positive C2Beaconing throttles.
fn is_major_cloud_https_keepalive(ip: &str) -> bool {
    is_google_as15169_ip(ip) || is_cloudflare_edge_ip(ip) || is_meta_as32934_ip(ip)
}

fn is_consumer_service_range(ip: &str) -> bool {
    let Some((a, b, c, _d)) = parse_ipv4_octets(ip) else {
        return false;
    };
    // Apple 17.0.0.0/8 (APNs, FaceTime, iCloud, HomeKit)
    if a == 17 {
        return true;
    }
    // Valve Steam 162.254.192.0/21
    if a == 162 && b == 254 && (192..=199).contains(&c) {
        return true;
    }
    // Telegram MTProto 149.154.160.0/20 & 91.108.4.0/22
    if (a == 149 && b == 154 && (160..=175).contains(&c))
        || (a == 91 && b == 108 && (4..=7).contains(&c))
    {
        return true;
    }
    false
}

/// Strictly non-routable / link-local RFC 6761 & LAN DNS suffixes that are always exempt from DGA checks.
fn is_local_nonroutable_domain(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    const LOCAL_SUFFIXES: &[&str] = &[".local", ".invalid", ".arpa", ".home.arpa", ".lan"];
    LOCAL_SUFFIXES.iter().any(|suf| d.ends_with(suf))
}

/// Shared multi-tenant CDN & cloud infrastructure suffixes.
/// Never blindly exempt when corroborated by another threat signal, AND never XDP-dropped LAN-wide!
fn is_common_cdn_or_cloud_suffix(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    const CDN_SUFFIXES: &[&str] = &[
        ".amazonaws.com",
        ".a2z.com",
        ".cloudfront.net",
        ".akamaiedge.net",
        ".akamai.net",
        ".akadns.net",
        ".aaplimg.com",
        ".apple-dns.net",
        ".cdn-apple.com",
        ".apple.com",
        ".icloud.com",
        ".cloudflare.net",
        ".cloudflare.com",
        ".cloudflare-dns.com",
        ".pacloudflare.com",
        ".googleapis.com",
        ".gstatic.com",
        ".googlevideo.com",
        ".google.com",
        ".1e100.net",
        ".ytimg.com",
        ".ggpht.com",
        ".doubleclick.net",
        ".microsoft.com",
        ".windows.com",
        ".core.windows.net",
        ".azureedge.net",
        ".azurefd.net",
        ".trafficmanager.net",
        ".msedge.net",
        ".office.com",
        ".live.com",
        ".ctrliq.cloud",
        ".canonical.com",
        ".ubuntu.com",
        ".debian.org",
        ".fedoraproject.org",
        ".fbcdn.net",
        ".facebook.com",
        ".instagram.com",
        ".whatsapp.net",
        ".sardine.ai",
        ".sfmc-marketing.com",
        ".sfmc-content.com",
        ".email-messaging.com",
        ".cellrebel.com",
        ".steampowered.com",
        ".steamcontent.com",
        ".steamstatic.com",
        ".valvesoftware.com",
        ".fastly.net",
        ".fastly-edge.com",
        ".nielsen.com",
        ".usercontent.goog",
        ".googleusercontent.com",
        ".run.app",
        ".gvt1.com",
        ".gvt2.com",
        ".office.net",
        ".azure.com",
        ".azure.net",
        ".visualstudio.com",
        ".tailscale.com",
        ".ts.net",
        ".tailscale.dev",
        ".cursorvm.com",
        ".grok-sandbox.com",
        ".icloud-content.com",
        ".notify.windows.com",
        ".push.services.mozilla.com",
        ".qualtrics.com",
    ];
    CDN_SUFFIXES.iter().any(|suf| d.ends_with(suf))
}

pub fn resolve_known_lan_device(ip: &str) -> (String, String, String) {
    let last = ip.rsplit('.').next().unwrap_or("node");
    if ip.starts_with("192.168.10.") {
        (format!("iot-{}", last), "IoT Device".into(), "IoT".into())
    } else if ip.starts_with("192.168.99.") {
        (format!("mgmt-{}", last), "OOB Management Host".into(), "MGMT".into())
    } else {
        (format!("lan-{}", last), "LAN Endpoint".into(), "LAN".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_flow(src: &str, dst: &str, dst_port: u16, dpi: DpiMetadata) -> FlowObservation {
        FlowObservation {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            src_ip: src.into(),
            dst_ip: dst.into(),
            src_port: 50000,
            dst_port,
            proto: "TCP".into(),
            bytes_out: 1500,
            bytes_in: 3000,
            packets: 12,
            dpi,
        }
    }

    fn autonomous_policy() -> DefensePolicy {
        DefensePolicy {
            autonomy_mode: AutonomyMode::Autonomous,
            ..DefensePolicy::default()
        }
    }

    #[test]
    fn default_policy_is_observe_only() {
        assert_eq!(DefensePolicy::default().autonomy_mode, AutonomyMode::ObserveOnly);
    }

    #[test]
    fn lateral_scan_auto_quarantines_unprotected_device() {
        let mut engine = AdaptiveDefenseEngine::new(autonomous_policy());
        engine.upsert_device_metadata("192.168.10.42", "tuya-cam", "Tuya", "IoT");

        let mut last = None;
        for port in [22u16, 23, 80, 135, 139, 445, 3389, 5900, 8080, 8443] {
            let flow = mk_flow("192.168.10.42", "192.168.10.20", port, DpiMetadata::default());
            last = Some(engine.evaluate_flow(&flow));
        }

        let assessment = last.unwrap();
        assert_eq!(assessment.category, ThreatCategory::LateralScan);
        assert_eq!(assessment.action, DefenseAction::Quarantine);
        assert!(engine.get_device("192.168.10.42").unwrap().quarantined);
    }

    #[test]
    fn protected_admin_ip_is_never_locked_out() {
        let mut engine = AdaptiveDefenseEngine::new(DefensePolicy::default());
        for port in 20..35 {
            let flow = mk_flow("192.168.10.10", "192.168.10.20", port, DpiMetadata::default());
            let res = engine.evaluate_flow(&flow);
            assert_ne!(res.action, DefenseAction::Quarantine);
            assert_ne!(res.action, DefenseAction::XdpDrop);
        }
    }

    #[test]
    fn adaptive_feedback_learns_benign_indicator() {
        let mut engine = AdaptiveDefenseEngine::new(DefensePolicy::default());
        let dga_domain = "x9k4m2q7z8p1w3v5r6t0.example.net";
        let dpi = DpiMetadata {
            dns_query: Some(dga_domain.into()),
            dns_entropy: Some(4.25),
            ..Default::default()
        };

        let first = engine.evaluate_flow(&mk_flow("192.168.10.55", "1.1.1.1", 53, dpi.clone()));
        assert!(first.anomaly_score > 0.75);

        engine.submit_feedback("192.168.10.55", Some(dga_domain), FeedbackVerdict::Benign);

        let second = engine.evaluate_flow(&mk_flow("192.168.10.55", "1.1.1.1", 53, dpi));
        assert!(second.anomaly_score < 0.25);
    }

    #[test]
    fn canary_honeypot_tripwire_quarantines_immediately() {
        let mut engine = AdaptiveDefenseEngine::new(autonomous_policy());
        engine.upsert_device_metadata("192.168.30.42", "garage-cam", "Tuya", "IoT");

        let hit = engine.evaluate_flow(&mk_flow(
            "192.168.30.42",
            "192.168.10.250",
            445,
            DpiMetadata::default(),
        ));
        assert_eq!(hit.category, ThreatCategory::CanaryTripwire);
        assert!(hit.anomaly_score >= 0.98);
        assert_eq!(hit.action, DefenseAction::Quarantine);
        assert!(engine.get_device("192.168.30.42").unwrap().quarantined);
        assert_eq!(engine.anti_artex_status().recent_canary_hits.len(), 1);
    }

    #[test]
    fn detects_credential_spray_and_multi_stage_artex_kill_chain() {
        let mut engine = AdaptiveDefenseEngine::new(autonomous_policy());
        engine.upsert_device_metadata("192.168.30.48", "compromised-host", "Linux", "IoT");

        // Stage 1: Offensive tool recon
        let mut tool_dpi = DpiMetadata::default();
        tool_dpi.offensive_tool_match = Some("Nuclei Vulnerability Scanner".into());
        let s1 = engine.evaluate_flow(&mk_flow("192.168.30.48", "192.168.10.20", 80, tool_dpi));
        assert_eq!(s1.category, ThreatCategory::OffensiveTooling);

        // Stage 2: Single-port SSH credential spray (10 rapid attempts) -> correlates into AgenticKillChain!
        let mut last = s1;
        for _ in 0..10 {
            last = engine.evaluate_flow(&mk_flow(
                "192.168.30.48",
                "192.168.10.20",
                22,
                DpiMetadata::default(),
            ));
        }
        assert_eq!(last.category, ThreatCategory::AgenticKillChain);
        assert!(last.anomaly_score >= 0.95);
        assert_eq!(last.action, DefenseAction::Quarantine);
    }

    #[test]
    fn suppresses_real_world_home_false_positives() {
        let mut engine = AdaptiveDefenseEngine::new(DefensePolicy::default());

        // 1. mDNS .local, Chrome .invalid, Rocky mirrors, Sardine.ai, Amazon Minerva should not fire DGA/tunneling
        for dom in [
            "smarttv-4k-ffm-c1b8a7d2._googlecast._tcp.local",
            "this-url-does-not-exist-9a8f1b2c-3d4e-5f6a.invalid",
            "rocky-linux-us-central1.production.gcp.mirrors.ctrliq.cloud",
            "a9f3k8m2q7z1x4v6p0w5r8t2n9c3b7d1.d.sardine.ai",
            "us-east-1.prod.service.minerva.devices.a2z.com",
        ] {
            let dpi = DpiMetadata {
                dns_query: Some(dom.into()),
                dns_entropy: Some(4.4),
                dns_tunnel_suspect: true,
                ..Default::default()
            };
            let res = engine.evaluate_flow(&mk_flow("192.168.1.20", "192.168.1.1", 53, dpi));
            assert_eq!(res.category, ThreatCategory::Normal, "FP on benign domain {dom}");
            assert!(res.anomaly_score < 0.25);
        }

        // 2. Smart TV SSDP multicast + high ephemeral reply ports should NOT fire LateralScan
        for (dst, port) in [
            ("239.255.255.250", 1900u16),
            ("192.168.1.177", 40780),
            ("192.168.1.197", 45224),
            ("192.168.1.141", 51870),
            ("192.168.1.118", 50640),
            ("192.168.1.160", 52926),
            ("192.168.1.20", 49152),
            ("192.168.1.194", 55123),
            ("192.168.1.30", 60111),
            ("192.168.1.244", 41234),
        ] {
            let res = engine.evaluate_flow(&mk_flow("192.168.1.101", dst, port, DpiMetadata::default()));
            assert_ne!(res.category, ThreatCategory::LateralScan);
        }

        // 3. First IoT MQTT broker (pinned per-device), Steam, Telegram, Apple keepalives do NOT FP
        let base = Utc::now();
        for (src, dst, port) in [
            ("192.168.10.197", "47.253.214.226", 1883u16),
            ("192.168.10.176", "54.185.138.159", 8883u16),
            ("192.168.1.20", "162.254.194.56", 27018u16),
            ("192.168.1.160", "149.154.166.110", 5222u16),
            ("192.168.10.168", "17.188.182.72", 3488u16),
        ] {
            for i in 0..8 {
                let mut f = mk_flow(src, dst, port, DpiMetadata::default());
                f.timestamp = base + Duration::seconds(i * 10);
                let res = engine.evaluate_flow(&f);
                assert_ne!(res.category, ThreatCategory::C2Beaconing, "FP beacon on {dst}:{port}");
            }
        }
    }

    #[test]
    fn closes_global_c2_blindspots_and_protects_shared_cdns() {
        let mut engine = AdaptiveDefenseEngine::new(autonomous_policy());
        let base = Utc::now();

        // 1. Periodic C2 beacon over HTTPS/443 to an unknown external IP IS caught (and capped at Throttle if uncorroborated)
        let mut last = None;
        for i in 0..8 {
            let mut f = mk_flow("192.168.1.55", "185.220.101.45", 443, DpiMetadata::default());
            f.timestamp = base + Duration::seconds(i * 10);
            last = Some(engine.evaluate_flow(&f));
        }
        let beacon = last.unwrap();
        assert_eq!(beacon.category, ThreatCategory::C2Beaconing);
        assert_eq!(beacon.action, DefenseAction::Throttle);

        // 2. IoT device pins its first clean MQTT broker, then flags a SECOND rogue MQTT broker
        for i in 0..8 {
            let mut f = mk_flow("192.168.10.197", "47.253.214.226", 1883, DpiMetadata::default());
            f.timestamp = base + Duration::seconds(i * 10);
            let res = engine.evaluate_flow(&f);
            assert_ne!(res.category, ThreatCategory::C2Beaconing);
        }
        let mut rogue = None;
        for i in 0..8 {
            let mut f = mk_flow("192.168.10.197", "198.51.100.77", 1883, DpiMetadata::default());
            f.timestamp = base + Duration::seconds(100 + i * 10);
            rogue = Some(engine.evaluate_flow(&f));
        }
        assert_eq!(rogue.unwrap().category, ThreatCategory::C2Beaconing);

        // 3. Normal internal web traffic on ports 80/443 must NOT fire CredentialSpray
        for _ in 0..15 {
            let r80 = engine.evaluate_flow(&mk_flow("192.168.1.20", "192.168.1.30", 80, DpiMetadata::default()));
            let r443 = engine.evaluate_flow(&mk_flow("192.168.1.20", "192.168.1.30", 443, DpiMetadata::default()));
            assert_ne!(r80.category, ThreatCategory::CredentialSpray);
            assert_ne!(r443.category, ThreatCategory::CredentialSpray);
        }

        // 4. High-severity malicious flow hosted on a shared CDN (CloudFront) must Quarantine src_ip,
        //    NEVER XdpDrop the shared CDN IP LAN-wide!
        let mut cdn_dpi = DpiMetadata::default();
        cdn_dpi.sni = Some("d111111abcdef8.cloudfront.net".into());
        cdn_dpi.suricata_signature = Some("ET MALWARE Sliver C2 over CloudFront".into());
        cdn_dpi.suricata_severity = Some(1);
        let res = engine.evaluate_flow(&mk_flow("192.168.1.88", "13.225.10.40", 443, cdn_dpi));
        assert_eq!(res.action, DefenseAction::Quarantine);
        assert!(engine.get_device("192.168.1.88").unwrap().quarantined);
        assert!(!engine.active_mitigations().iter().any(|m| m.target_ip == "13.225.10.40"));
    }

    #[test]
    fn lan_subnet_admission_and_device_cap_prevent_spoof_oom() {
        let mut engine = AdaptiveDefenseEngine::new(DefensePolicy::default());
        engine.set_lan_subnets(&["192.168.1.1/24", "192.168.10.1/24"]);

        let mk = |src: &str| mk_flow(src, "1.1.1.1", 443, DpiMetadata::default());

        // Spoofed private IPs outside configured LAN subnets must NOT create devices
        for i in 1..=20 {
            engine.evaluate_flow(&mk(&format!("10.99.0.{}", i)));
            engine.evaluate_flow(&mk(&format!("172.20.0.{}", i)));
        }
        assert!(engine.devices().is_empty());

        // Real LAN subnet client IS admitted
        engine.evaluate_flow(&mk("192.168.1.42"));
        assert!(engine.get_device("192.168.1.42").is_some());

        // Hard cap MAX_TRACKED_DEVICES is enforced even within configured subnets
        engine.set_lan_subnets(&["10.0.0.1/16"]);
        for i in 1..=(MAX_TRACKED_DEVICES + 25) {
            let ip = format!("10.0.{}.{}", (i / 250) + 1, (i % 250) + 1);
            engine.upsert_device_metadata(&ip, "host", "Unknown", "LAN");
        }
        assert!(engine.devices().len() <= MAX_TRACKED_DEVICES);
    }

    #[test]
    fn suppresses_fcm_tailscale_cloud_fps_and_fixes_iot_ja4_deadlock() {
        let mut engine = AdaptiveDefenseEngine::new(DefensePolicy::default());
        let base = Utc::now();

        // 1. Google FCM :5228 & Tailscale control plane :443 stay benign, while rogue :5228 fires!
        for (src, dst, port) in [
            ("192.168.1.197", "192.179.25.188", 5228u16),
            ("192.168.1.118", "142.250.123.188", 5228u16),
            ("192.168.10.168", "192.200.0.113", 443u16),
            ("192.168.1.141", "172.217.117.4", 443u16),
            ("192.168.1.177", "172.66.0.227", 443u16),
        ] {
            for i in 0..8 {
                let mut f = mk_flow(src, dst, port, DpiMetadata::default());
                f.timestamp = base + Duration::seconds(i * 45);
                let res = engine.evaluate_flow(&f);
                assert_ne!(res.category, ThreatCategory::C2Beaconing, "FP beacon on {dst}:{port}");
            }
        }
        // Non-Google IP on port 5228 MUST still trigger C2Beaconing (no port-only blind bypass!)
        let mut rogue_5228 = None;
        for i in 0..8 {
            let mut f = mk_flow("192.168.1.77", "198.51.100.88", 5228, DpiMetadata::default());
            f.timestamp = base + Duration::seconds(i * 45);
            rogue_5228 = Some(engine.evaluate_flow(&f));
        }
        assert_eq!(rogue_5228.unwrap().category, ThreatCategory::C2Beaconing);

        // 2. Tailscale Go-http-client + periodic DERP/control-plane traffic must NOT trigger AgenticKillChain
        let mut go_dpi = DpiMetadata::default();
        go_dpi.offensive_tool_match = Some("Go-http-client Automation".into());
        go_dpi.offensive_tool_low_confidence = true;
        let go_res = engine.evaluate_flow(&mk_flow("192.168.10.168", "157.180.28.32", 443, go_dpi));
        assert_ne!(go_res.category, ThreatCategory::AgenticKillChain);
        assert!(go_res.anomaly_score < 0.45);

        // 3. New cloud suffixes (.usercontent.goog, .office.net, .azure.com, .ts.net) do NOT fire DGA
        for dom in [
            "2hbckz6ij2mg965lvjfhot5cbz9sdhg3llu7fxqkcqv82xquuy-h1039199418.scf.usercontent.goog",
            "partition-cname-trouter-ic3-edf-trouter-service.cosmic.office.net",
            "m365copilotapp-svc-cloud-microsoft-bx-fugxb7d3fvaqescg.z14-frontdoor.azure.com",
            "a1b2c3d4e5f6g7h8i9j0k1.tail682248.ts.net",
        ] {
            let dpi = DpiMetadata {
                dns_query: Some(dom.into()),
                dns_entropy: Some(4.7),
                dns_tunnel_suspect: true,
                ..Default::default()
            };
            let res = engine.evaluate_flow(&mk_flow("192.168.1.20", "192.168.1.1", 53, dpi));
            assert_eq!(res.category, ThreatCategory::Normal, "FP DGA on cloud domain {dom}");
        }

        // 4. IoT device with >=20 DNS flows before first TLS must learn its first 10 JA4s (no deadlock),
        //    and THEN flag an 11th unseen JA4 at Observe-only (0.58)!
        engine.upsert_device_metadata("192.168.10.168", "iot-iphone", "Apple", "IoT");
        for _ in 0..25 {
            engine.evaluate_flow(&mk_flow("192.168.10.168", "192.168.10.1", 53, DpiMetadata::default()));
        }
        for i in 0..10 {
            let mut dpi = DpiMetadata::default();
            dpi.ja4 = Some(format!("t13d15{:02}h2_8daaf6152771_e5627efa2a{:02}", 10 + i, i));
            let r = engine.evaluate_flow(&mk_flow("192.168.10.168", "17.248.207.9", 443, dpi));
            assert_ne!(r.category, ThreatCategory::SuspiciousTls);
        }
        assert_eq!(engine.get_device("192.168.10.168").unwrap().known_ja4s.len(), 10);
        let mut unseen = DpiMetadata::default();
        unseen.ja4 = Some("t12d090400_deadbeef1234_cafebabe5678".into());
        let flagged = engine.evaluate_flow(&mk_flow("192.168.10.168", "198.51.100.42", 443, unseen));
        assert_eq!(flagged.category, ThreatCategory::SuspiciousTls);
        assert!(flagged.anomaly_score <= 0.60);

        // 5. Audit tightening checks: strict IPv4 parsing, narrowed Cloudflare CIDR (104.28+ NOT exempt),
        //    Google 192.178.0.0/15, and empty-baseline device using automated non-browser TLS stack on :443
        assert!(parse_ipv4_octets("17.0.0.1.extra").is_none());
        assert!(is_cloudflare_edge_ip("104.27.1.1"));
        assert!(!is_cloudflare_edge_ip("104.28.1.1"));
        assert!(is_google_as15169_ip("192.178.12.34"));
        let mut rogue_tls = None;
        for i in 0..8 {
            let mut dpi = DpiMetadata::default();
            dpi.ja4 = Some("t12d040500_aaaaaaaaaaaa_bbbbbbbbbbbb".into());
            dpi.offensive_tool_match = Some("Automated Non-Browser TLS Stack (t12d040500_)".into());
            dpi.offensive_tool_low_confidence = true;
            let mut f = mk_flow("192.168.1.99", "104.18.32.7", 443, dpi);
            f.timestamp = base + Duration::seconds(200 + i * 30);
            rogue_tls = Some(engine.evaluate_flow(&f));
        }
        assert_eq!(rogue_tls.unwrap().category, ThreatCategory::C2Beaconing);

        // 6. LateralScan must NOT bleed onto subsequent public WAN flows, and NAT-PMP :5351 is excluded
        for i in 1..=9u8 {
            engine.evaluate_flow(&mk_flow("192.168.1.118", &format!("192.168.1.{}", 20 + i), 8080, DpiMetadata::default()));
        }
        let wan_after = engine.evaluate_flow(&mk_flow("192.168.1.118", "162.159.140.229", 443, DpiMetadata::default()));
        assert_ne!(wan_after.category, ThreatCategory::LateralScan);
        assert_eq!(classify_known_ip_provider("172.217.118.4"), Some("Google LLC (AS15169)"));
        assert_eq!(classify_known_ip_provider("52.112.53.82"), Some("Microsoft / Azure / Teams (AS8075)"));

        // 7. Routine 20 MB upload to Google (AS15169) or internal LAN scp must NOT fire 91% DataExfiltration
        for _ in 0..20 {
            engine.evaluate_flow(&mk_flow("192.168.1.177", "172.217.118.4", 443, DpiMetadata::default()));
        }
        let mut google_ul = mk_flow("192.168.1.177", "172.217.118.4", 443, DpiMetadata::default());
        google_ul.bytes_out = 20_000_000;
        let g_res = engine.evaluate_flow(&google_ul);
        assert_ne!(g_res.category, ThreatCategory::DataExfiltration);
        let mut lan_scp = mk_flow("192.168.1.141", "192.168.1.1", 22, DpiMetadata::default());
        lan_scp.bytes_out = 20_000_000;
        assert_ne!(engine.evaluate_flow(&lan_scp).category, ThreatCategory::DataExfiltration);

        // 8. ICMP connectivity pings (port 0), Google 172.253.0.0/16:5228, and .run.app / .fastly-edge.com
        for i in 0..8 {
            let mut icmp = mk_flow("192.168.10.197", "104.18.28.114", 0, DpiMetadata::default());
            icmp.proto = "ICMP".into();
            icmp.timestamp = base + Duration::seconds(500 + i * 5);
            assert_ne!(engine.evaluate_flow(&icmp).category, ThreatCategory::C2Beaconing);

            let mut fcm2 = mk_flow("192.168.1.141", "172.253.151.188", 5228, DpiMetadata::default());
            fcm2.timestamp = base + Duration::seconds(600 + i * 45);
            assert_ne!(engine.evaluate_flow(&fcm2).category, ThreatCategory::C2Beaconing);
        }
        for dom in [
            "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
            "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
        ] {
            let dpi = DpiMetadata {
                dns_query: Some(dom.into()),
                dns_entropy: Some(4.3),
                dns_tunnel_suspect: true,
                ..Default::default()
            };
            assert_eq!(
                engine.evaluate_flow(&mk_flow("192.168.1.141", "192.168.1.1", 53, dpi)).category,
                ThreatCategory::Normal
            );
        }

        // 9. Trust (Learn) on a JA4 indicator teaches known_ja4s, clears recent_reasons + recent_threats,
        //    and Confirm Threat on a non-IP indicator never creates a bogus XdpDrop IP mitigation.
        let ja4 = "t12d2010h2_a09f3c656075_a2ce37640ee1";
        engine.submit_feedback("192.168.10.168", Some(ja4), FeedbackVerdict::Benign);
        let iot_dev = engine.get_device("192.168.10.168").unwrap();
        assert!(iot_dev.known_ja4s.contains(ja4));
        assert!(iot_dev.recent_reasons.is_empty());
        engine.submit_feedback("192.168.1.50", Some("evil-domain.example"), FeedbackVerdict::Malicious);
        assert!(!engine.active_mitigations().iter().any(|m| m.target_ip == "evil-domain.example"));

        // 10. Informational Suricata ET INFO / ET USER_AGENTS (e.g. Steam, STUN, Discord) must NEVER throttle,
        //     while real ET MALWARE Sev-1 alerts still trigger Quarantine / XdpDrop.
        for (sig, sev) in [
            ("ET INFO Session Traversal Utilities for NAT (STUN Binding Request)", 3u8),
            ("ET USER_AGENTS Steam HTTP Client User-Agent", 1u8),
            ("ET POLICY Curl User-Agent Outbound", 2u8),
        ] {
            let mut dpi = DpiMetadata::default();
            dpi.suricata_signature = Some(sig.into());
            dpi.suricata_severity = Some(sev);
            let r = engine.evaluate_flow(&mk_flow("192.168.1.177", "209.177.158.15", 3478, dpi));
            assert_eq!(r.action, DefenseAction::None, "Informational Suricata rule mitigated: {sig}");
        }
        let mut real_ids = DpiMetadata::default();
        real_ids.suricata_signature = Some("ET MALWARE CobaltStrike Beacon Activity".into());
        real_ids.suricata_severity = Some(1);
        let mal = engine.evaluate_flow(&mk_flow("192.168.1.99", "198.51.100.66", 443, real_ids));
        assert_eq!(mal.category, ThreatCategory::SignatureAlert);
        assert!(mal.anomaly_score >= 0.90);

        // 11. Gmail IMAPS :993 keepalive (Google AS15169), Tailscale 199.165.136.0/24 :443, and .cursorvm.com DNS
        //     stay benign, while periodic :993 to an unverified external IP STILL triggers C2Beaconing.
        assert_eq!(classify_known_ip_provider("199.165.136.100"), Some("Tailscale Control Plane / Relay"));
        for i in 0..8 {
            let mut gmail_imap = mk_flow("192.168.1.94", "142.251.176.108", 993, DpiMetadata::default());
            gmail_imap.timestamp = base + Duration::seconds(900 + i * 30);
            assert_ne!(engine.evaluate_flow(&gmail_imap).category, ThreatCategory::C2Beaconing);

            let mut ts_relay = mk_flow("192.168.1.118", "199.165.136.100", 443, DpiMetadata::default());
            ts_relay.timestamp = base + Duration::seconds(1200 + i * 30);
            assert_ne!(engine.evaluate_flow(&ts_relay).category, ThreatCategory::C2Beaconing);

            let mut unknown_imaps = mk_flow("192.168.1.99", "203.0.113.99", 993, DpiMetadata::default());
            unknown_imaps.timestamp = base + Duration::seconds(1500 + i * 30);
            let res = engine.evaluate_flow(&unknown_imaps);
            if i == 7 {
                assert_eq!(res.category, ThreatCategory::C2Beaconing);
            }
        }
        let cursor_dpi = DpiMetadata {
            dns_query: Some("pod-8x9k2m7q4z1w3v5b.us10.cursorvm.com".into()),
            dns_entropy: Some(4.2),
            dns_tunnel_suspect: true,
            ..Default::default()
        };
        assert_eq!(
            engine.evaluate_flow(&mk_flow("192.168.1.141", "192.168.1.1", 53, cursor_dpi)).category,
            ThreatCategory::Normal
        );
    }
}
