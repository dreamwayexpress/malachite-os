//! MalachiteRouter Transactional Configuration Store & `nftables` Compiler.
//!
//! Features:
//! - Strongly-typed declarative `RouterConfig` (interfaces, zones, firewall rules, WireGuard, defense & AI policy)
//! - Semantic validation (prevents invalid CIDRs and warns/blocks admin lockout rules)
//! - Human-readable structured diffing (`ConfigDiff`)
//! - Atomic `nftables` ruleset compiler with Linux kernel `flowtable` fast-path offload
//! - `commit-confirm` rollback state machine (auto-reverts unconfirmed commits after timeout)

pub mod wireguard;

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use malachite_ml::DefensePolicy;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::wireguard::generate_wireguard_keypair;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("no pending commit-confirm transaction")]
    NoPendingCommit,
    #[error("no previous revision available to rollback")]
    NoPreviousRevision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceRole {
    Wan,
    Lan,
    Vlan,
    WireGuard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    pub role: InterfaceRole,
    pub zone: String,
    pub cidr: String,
    pub vlan_id: Option<u16>,
    pub dhcp_enabled: bool,
    pub mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Accept,
    Drop,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub src_zone: String,
    pub dst_zone: String,
    pub src_cidr: Option<String>,
    pub dst_cidr: Option<String>,
    pub proto: Option<String>,
    pub dst_port: Option<String>,
    pub action: RuleAction,
    pub log: bool,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    BuiltInLocal,
    LocalLlamaCpp,
    Ollama,
    OpenAiCompatible,
    OpenAi,
    Anthropic,
    Gemini,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSettings {
    pub provider: AiProviderKind,
    pub endpoint: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    pub redact_private_ips: bool,
    pub allow_config_proposals: bool,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            provider: AiProviderKind::BuiltInLocal,
            endpoint: String::new(),
            model: "deterministic-local".into(),
            api_key: None,
            redact_private_ips: false,
            allow_config_proposals: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeer {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub assigned_ip: String,
    pub allowed_ips: String,
    pub created_at: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub enabled: bool,
    pub interface: String,
    pub listen_port: u16,
    pub address_cidr: String,
    pub endpoint_host: String,
    pub dns_server: String,
    pub server_private_key: String,
    pub server_public_key: String,
    pub peers: Vec<WireGuardPeer>,
    #[serde(default = "default_wg_mtu")]
    pub mtu: u16,
}

fn default_wg_mtu() -> u16 {
    1420
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        let (priv_k, pub_k) = generate_wireguard_keypair();
        Self {
            enabled: true,
            interface: "wg0".into(),
            listen_port: 51820,
            address_cidr: "10.66.0.1/24".into(),
            endpoint_host: "vpn.example.com".into(),
            dns_server: "192.168.1.1".into(),
            server_private_key: priv_k,
            server_public_key: pub_k,
            peers: vec![],
            mtu: 1420,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqmFraming {
    FiberEthernet,
    Docsis,
    PppoeVdsl,
    Starlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqmCakeConfig {
    pub enabled: bool,
    pub wan_interface: String,
    pub download_mbps: u32,
    pub upload_mbps: u32,
    pub framing: SqmFraming,
    pub per_host_fairness: bool,
    pub diffserv_mode: String,
}

impl Default for SqmCakeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            wan_interface: "wan0".into(),
            download_mbps: 0,
            upload_mbps: 0,
            framing: SqmFraming::FiberEthernet,
            per_host_fairness: true,
            diffserv_mode: "diffserv4".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsShieldConfig {
    pub enabled: bool,
    pub upstream_dot: String,
    pub block_malware_c2: bool,
    pub block_phishing: bool,
    pub block_ads_trackers: bool,
    pub auto_sinkhole_ai_dga: bool,
    pub custom_blocked_domains: Vec<String>,
    pub custom_allowed_domains: Vec<String>,
}

impl Default for DnsShieldConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            upstream_dot: "tls://1.1.1.1@853#cloudflare-dns.com".into(),
            block_malware_c2: true,
            block_phishing: true,
            block_ads_trackers: true,
            auto_sinkhole_ai_dga: true,
            custom_blocked_domains: vec![
                "telemetry.malicious-c2.xyz".into(),
                "drop-cdn-09.ru".into(),
            ],
            custom_allowed_domains: vec!["updates.debian.org".into()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanLinkConfig {
    pub id: String,
    pub name: String,
    pub interface: String,
    pub driver_hint: String,
    pub priority: u8,
    pub probe_target: String,
    pub speed_label: String,
    pub enabled: bool,
    /// Optional 802.1Q WAN VLAN tag (e.g. `Some(201)` or `Some(35)` for tagged ISP GPON ONTs).
    #[serde(default)]
    pub vlan_id: Option<u16>,
    /// Connection mode: `"dhcp_untagged"` | `"dhcp_vlan"` | `"dhcp_auto_vlan201"` | `"pppoe"`
    #[serde(default = "default_wan_mode")]
    pub connection_mode: String,
    #[serde(default)]
    pub pppoe_username: Option<String>,
    #[serde(default)]
    pub pppoe_password: Option<String>,
    #[serde(default)]
    pub mac_clone: Option<String>,
    #[serde(default = "default_mtu_1500")]
    pub mtu: u16,
}

fn default_wan_mode() -> String {
    "dhcp_untagged".into()
}

fn default_mtu_1500() -> u16 {
    1500
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWanConfig {
    pub mode: String, // "failover" | "load_balance"
    pub failover_threshold_loss_pct: u8,
    pub links: Vec<WanLinkConfig>,
}

impl Default for MultiWanConfig {
    fn default() -> Self {
        Self {
            mode: "failover".into(),
            failover_threshold_loss_pct: 25,
            links: vec![
                WanLinkConfig {
                    id: "wan1".into(),
                    name: "WAN1 Primary (DHCP)".into(),
                    interface: "wan0".into(),
                    driver_hint: "Auto-detected physical WAN NIC".into(),
                    priority: 1,
                    probe_target: "1.1.1.1".into(),
                    speed_label: "1 Gbps".into(),
                    enabled: true,
                    vlan_id: None,
                    connection_mode: "dhcp_untagged".into(),
                    pppoe_username: None,
                    pppoe_password: None,
                    mac_clone: None,
                    mtu: 1500,
                },
                WanLinkConfig {
                    id: "wan2".into(),
                    name: "WAN2 Failover (Optional)".into(),
                    interface: "wan1".into(),
                    driver_hint: "Secondary WAN NIC (if present)".into(),
                    priority: 2,
                    probe_target: "9.9.9.9".into(),
                    speed_label: "1 Gbps".into(),
                    enabled: false,
                    vlan_id: None,
                    connection_mode: "dhcp_untagged".into(),
                    pppoe_username: None,
                    pppoe_password: None,
                    mac_clone: None,
                    mtu: 1500,
                },
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanNetwork {
    pub id: u16,
    pub name: String,
    pub parent_interface: String,
    pub zone: String,
    pub gateway_cidr: String,
    pub dhcp_start: String,
    pub dhcp_end: String,
    pub isolate_clients: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatIntelFeed {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub enabled: bool,
    pub indicators_loaded: u32,
    pub xdp_enforced: bool,
}

pub fn default_vlans() -> Vec<VlanNetwork> {
    vec![
        VlanNetwork {
            id: 1,
            name: "Main LAN (br-lan)".into(),
            parent_interface: "br-lan".into(),
            zone: "LAN".into(),
            gateway_cidr: "192.168.1.1/24".into(),
            dhcp_start: "192.168.1.50".into(),
            dhcp_end: "192.168.1.199".into(),
            isolate_clients: false,
        },
        VlanNetwork {
            id: 10,
            name: "Isolated IoT VLAN (br-lan.10)".into(),
            parent_interface: "br-lan".into(),
            zone: "IoT".into(),
            gateway_cidr: "192.168.10.1/24".into(),
            dhcp_start: "192.168.10.100".into(),
            dhcp_end: "192.168.10.200".into(),
            isolate_clients: true,
        },
        VlanNetwork {
            id: 99,
            name: "OOB Management (Optional)".into(),
            parent_interface: "mgmt0".into(),
            zone: "MGMT".into(),
            gateway_cidr: "192.168.99.1/24".into(),
            dhcp_start: "192.168.99.10".into(),
            dhcp_end: "192.168.99.50".into(),
            isolate_clients: false,
        },
    ]
}

pub fn default_threat_feeds() -> Vec<ThreatIntelFeed> {
    vec![
        ThreatIntelFeed {
            id: "spamhaus-drop".into(),
            name: "Spamhaus DROP & EDROP".into(),
            category: "Hijacked / Botnet Prefixes".into(),
            url: "https://www.spamhaus.org/drop/drop.txt".into(),
            enabled: true,
            indicators_loaded: 1_482,
            xdp_enforced: true,
        },
        ThreatIntelFeed {
            id: "abusech-feodo".into(),
            name: "Abuse.ch Feodo C2 Tracker".into(),
            category: "Active Command & Control".into(),
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt".into(),
            enabled: true,
            indicators_loaded: 914,
            xdp_enforced: true,
        },
        ThreatIntelFeed {
            id: "et-compromised".into(),
            name: "Emerging Threats Compromised IPs".into(),
            category: "Active Scanners & Exploiters".into(),
            url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt".into(),
            enabled: true,
            indicators_loaded: 2_310,
            xdp_enforced: true,
        },
        ThreatIntelFeed {
            id: "firehol-l1".into(),
            name: "FireHOL Level 1".into(),
            category: "High-Confidence Malicious CIDRs".into(),
            url: "https://iplists.firehol.org/files/firehol_level1.netset".into(),
            enabled: false,
            indicators_loaded: 0,
            xdp_enforced: true,
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub proto: String,
    pub wan_port: String,
    pub dst_ip: String,
    pub dst_port: String,
    #[serde(default)]
    pub hairpin_nat: bool,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpReservation {
    pub id: String,
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsHostOverride {
    pub id: String,
    pub hostname: String,
    pub ip: String,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute {
    pub id: String,
    pub destination: String,
    pub gateway: String,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default = "default_route_metric")]
    pub metric: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub comment: String,
}

fn default_route_metric() -> u32 {
    100
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAlias {
    pub ip: String,
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub bandwidth_limit_mbps: Option<u32>,
    #[serde(default)]
    pub qos_dscp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomQosRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub proto: String,
    #[serde(default)]
    pub dst_port: Option<String>,
    #[serde(default)]
    pub src_ip: Option<String>,
    pub dscp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WirelessApModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub stats_url: String,
    #[serde(default)]
    pub ctl_url: String,
    #[serde(default)]
    pub mgmt_url: String,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub main_ssid: String,
    #[serde(default)]
    pub iot_ssid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModulesConfig {
    #[serde(default)]
    pub wireless_ap: WirelessApModuleConfig,
    #[serde(default)]
    pub local_llm_enabled: bool,
    #[serde(default = "default_true")]
    pub suricata_ids_enabled: bool,
    #[serde(default)]
    pub display_telemetry_enabled: bool,
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            wireless_ap: WirelessApModuleConfig::default(),
            local_llm_enabled: false,
            suricata_ids_enabled: true,
            display_telemetry_enabled: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSettings {
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_ntp_servers")]
    pub ntp_servers: Vec<String>,
    #[serde(default)]
    pub ssh_authorized_keys: Vec<String>,
    #[serde(default = "default_true")]
    pub tls_enabled: bool,
}

fn default_timezone() -> String {
    "UTC".into()
}

fn default_ntp_servers() -> Vec<String> {
    vec!["0.pool.ntp.org".into(), "1.pool.ntp.org".into()]
}

impl Default for SystemSettings {
    fn default() -> Self {
        Self {
            timezone: default_timezone(),
            ntp_servers: default_ntp_servers(),
            ssh_authorized_keys: vec![],
            tls_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    pub hostname: String,
    pub enable_flowtable_offload: bool,
    pub enable_live_dpi: bool,
    pub interfaces: Vec<NetworkInterface>,
    pub firewall_rules: Vec<FirewallRule>,
    pub defense_policy: DefensePolicy,
    pub ai: AiSettings,
    #[serde(default)]
    pub wireguard: WireGuardConfig,
    #[serde(default)]
    pub sqm: SqmCakeConfig,
    #[serde(default)]
    pub dns_shield: DnsShieldConfig,
    #[serde(default)]
    pub multi_wan: MultiWanConfig,
    #[serde(default = "default_vlans")]
    pub vlans: Vec<VlanNetwork>,
    #[serde(default = "default_threat_feeds")]
    pub threat_feeds: Vec<ThreatIntelFeed>,
    #[serde(default)]
    pub port_forwards: Vec<PortForwardRule>,
    #[serde(default)]
    pub dhcp_reservations: Vec<DhcpReservation>,
    #[serde(default)]
    pub dns_overrides: Vec<DnsHostOverride>,
    #[serde(default)]
    pub static_routes: Vec<StaticRoute>,
    #[serde(default)]
    pub device_aliases: Vec<DeviceAlias>,
    #[serde(default)]
    pub custom_qos_rules: Vec<CustomQosRule>,
    #[serde(default)]
    pub system_settings: SystemSettings,
    #[serde(default)]
    pub modules: ModulesConfig,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            hostname: "malachite-gw".into(),
            enable_flowtable_offload: true,
            enable_live_dpi: true,
            interfaces: vec![
                NetworkInterface {
                    name: "wan0".into(),
                    role: InterfaceRole::Wan,
                    zone: "WAN1".into(),
                    cidr: "203.0.113.2/24".into(),
                    vlan_id: None,
                    dhcp_enabled: false,
                    mtu: 1500,
                },
                NetworkInterface {
                    name: "br-lan".into(),
                    role: InterfaceRole::Lan,
                    zone: "LAN".into(),
                    cidr: "192.168.1.1/24".into(),
                    vlan_id: None,
                    dhcp_enabled: true,
                    mtu: 1500,
                },
                NetworkInterface {
                    name: "br-lan.10".into(),
                    role: InterfaceRole::Vlan,
                    zone: "IoT".into(),
                    cidr: "192.168.10.1/24".into(),
                    vlan_id: Some(10),
                    dhcp_enabled: true,
                    mtu: 1500,
                },
                NetworkInterface {
                    name: "wg0".into(),
                    role: InterfaceRole::WireGuard,
                    zone: "VPN".into(),
                    cidr: "10.66.0.1/24".into(),
                    vlan_id: None,
                    dhcp_enabled: false,
                    mtu: 1420,
                },
            ],
            firewall_rules: vec![
                FirewallRule {
                    id: "rule-iot-isolate".into(),
                    name: "Block IoT Lateral to LAN".into(),
                    enabled: true,
                    src_zone: "IoT".into(),
                    dst_zone: "LAN".into(),
                    src_cidr: Some("192.168.10.0/24".into()),
                    dst_cidr: Some("192.168.1.0/24".into()),
                    proto: None,
                    dst_port: None,
                    action: RuleAction::Drop,
                    log: true,
                    comment: "Zero-trust IoT VLAN isolation from Main LAN".into(),
                },
                FirewallRule {
                    id: "rule-lan-wan".into(),
                    name: "Allow Main LAN to WAN".into(),
                    enabled: true,
                    src_zone: "LAN".into(),
                    dst_zone: "WAN".into(),
                    src_cidr: Some("192.168.1.0/24".into()),
                    dst_cidr: None,
                    proto: None,
                    dst_port: None,
                    action: RuleAction::Accept,
                    log: false,
                    comment: "Default outbound internet access for trusted LAN".into(),
                },
                FirewallRule {
                    id: "rule-iot-wan".into(),
                    name: "Allow IoT VLAN Outbound Internet".into(),
                    enabled: true,
                    src_zone: "IoT".into(),
                    dst_zone: "WAN".into(),
                    src_cidr: Some("192.168.10.0/24".into()),
                    dst_cidr: None,
                    proto: None,
                    dst_port: None,
                    action: RuleAction::Accept,
                    log: false,
                    comment: "Permit isolated IoT internet access (after SMB/SMTP/Telnet drops)".into(),
                },
                FirewallRule {
                    id: "rule-vpn-lan".into(),
                    name: "Allow WireGuard Admin to LAN".into(),
                    enabled: true,
                    src_zone: "VPN".into(),
                    dst_zone: "LAN".into(),
                    src_cidr: Some("10.66.0.0/24".into()),
                    dst_cidr: Some("192.168.1.0/24".into()),
                    proto: None,
                    dst_port: None,
                    action: RuleAction::Accept,
                    log: true,
                    comment: "Remote admin access over kernel WireGuard".into(),
                },
            ],
            defense_policy: DefensePolicy::default(),
            ai: AiSettings::default(),
            wireguard: WireGuardConfig::default(),
            sqm: SqmCakeConfig::default(),
            dns_shield: DnsShieldConfig::default(),
            multi_wan: MultiWanConfig::default(),
            vlans: default_vlans(),
            threat_feeds: default_threat_feeds(),
            port_forwards: vec![],
            dhcp_reservations: vec![],
            dns_overrides: vec![],
            static_routes: vec![],
            device_aliases: vec![],
            custom_qos_rules: vec![],
            system_settings: SystemSettings::default(),
            modules: ModulesConfig::default(),
        }
    }
}

/// Placeholder returned to API clients instead of real secret material.
pub const REDACTED_SECRET: &str = "<redacted>";

impl RouterConfig {
    /// Clone with secret material (WireGuard server private key + PPPoE passwords) replaced for API responses.
    pub fn redacted(&self) -> RouterConfig {
        let mut c = self.clone();
        if !c.wireguard.server_private_key.is_empty() {
            c.wireguard.server_private_key = REDACTED_SECRET.to_string();
        }
        if let Some(ref key) = c.ai.api_key {
            if !key.is_empty() {
                c.ai.api_key = Some(REDACTED_SECRET.to_string());
            }
        }
        for link in &mut c.multi_wan.links {
            if let Some(ref pw) = link.pppoe_password {
                if !pw.is_empty() {
                    link.pppoe_password = Some(REDACTED_SECRET.to_string());
                }
            }
        }
        if let Some(ref tok) = c.modules.wireless_ap.auth_token {
            if !tok.is_empty() {
                c.modules.wireless_ap.auth_token = Some(REDACTED_SECRET.to_string());
            }
        }
        c
    }

    /// When a client round-trips a redacted config, keep the real secrets from `current`.
    pub fn restore_secrets_from(&mut self, current: &RouterConfig) {
        if self.wireguard.server_private_key.is_empty()
            || self.wireguard.server_private_key == REDACTED_SECRET
        {
            self.wireguard.server_private_key = current.wireguard.server_private_key.clone();
        }
        if matches!(self.ai.api_key.as_deref(), Some(REDACTED_SECRET)) {
            self.ai.api_key = current.ai.api_key.clone();
        }
        for link in &mut self.multi_wan.links {
            let is_redacted = matches!(link.pppoe_password.as_deref(), Some(REDACTED_SECRET));
            if is_redacted {
                link.pppoe_password = current
                    .multi_wan
                    .links
                    .iter()
                    .find(|orig| orig.id == link.id)
                    .and_then(|orig| orig.pppoe_password.clone());
            }
        }
        if matches!(self.modules.wireless_ap.auth_token.as_deref(), Some(REDACTED_SECRET)) {
            self.modules.wireless_ap.auth_token = current.modules.wireless_ap.auth_token.clone();
        }
    }
}

impl ConfigRevision {
    pub fn redacted(&self) -> ConfigRevision {
        ConfigRevision { config: self.config.redacted(), ..self.clone() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRevision {
    pub revision: u64,
    pub timestamp: DateTime<Utc>,
    pub author: String,
    pub message: String,
    pub config: RouterConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigDiff {
    pub summary: Vec<String>,
    pub added_rules: Vec<FirewallRule>,
    pub removed_rule_ids: Vec<String>,
    pub modified_rules: Vec<FirewallRule>,
    pub nftables_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCommit {
    pub token: String,
    pub previous_revision: u64,
    pub new_revision: u64,
    pub expires_at: DateTime<Utc>,
}

pub struct ConfigStore {
    revisions: Vec<ConfigRevision>,
    pending_confirm: Option<PendingCommit>,
}

impl Default for ConfigStore {
    fn default() -> Self {
        Self::new(RouterConfig::default())
    }
}

impl ConfigStore {
    pub fn new(initial: RouterConfig) -> Self {
        Self {
            revisions: vec![ConfigRevision {
                revision: 1,
                timestamp: Utc::now(),
                author: "system".into(),
                message: "Initial appliance bootstrap configuration".into(),
                config: initial,
            }],
            pending_confirm: None,
        }
    }

    /// Rehydrate a `ConfigStore` from persisted SQLite revisions across appliance reboots.
    pub fn from_revisions(revisions: Vec<ConfigRevision>) -> Self {
        if revisions.is_empty() {
            Self::default()
        } else {
            Self {
                revisions,
                pending_confirm: None,
            }
        }
    }

    pub fn current(&self) -> &RouterConfig {
        &self.revisions.last().expect("at least one revision").config
    }

    pub fn current_revision(&self) -> u64 {
        self.revisions.last().map(|r| r.revision).unwrap_or(1)
    }

    pub fn history(&self) -> Vec<ConfigRevision> {
        self.revisions.iter().rev().cloned().collect()
    }

    pub fn pending_confirm(&self) -> Option<PendingCommit> {
        self.pending_confirm.clone()
    }

    /// Semantically validate a candidate configuration before staging or committing.
    pub fn validate(candidate: &RouterConfig) -> Result<(), ConfigError> {
        // ── hostname ──────────────────────────────────────────────────────────────
        if candidate.hostname.trim().is_empty() {
            return Err(ConfigError::Validation("hostname cannot be empty".into()));
        }
        if !is_valid_domain(&candidate.hostname) {
            return Err(ConfigError::Validation(format!(
                "hostname '{}' is not a valid RFC1035 domain",
                candidate.hostname
            )));
        }

        // ── interfaces ────────────────────────────────────────────────────────────
        for iface in &candidate.interfaces {
            if !is_valid_iface(&iface.name) {
                return Err(ConfigError::Validation(format!(
                    "interface name '{}' invalid (must match [A-Za-z0-9._-]{{1,15}})",
                    iface.name
                )));
            }
            iface
                .cidr
                .parse::<IpNet>()
                .map_err(|e| ConfigError::Validation(format!("interface {} invalid CIDR '{}': {}", iface.name, iface.cidr, e)))?;
            if !is_safe_label(&iface.zone) {
                return Err(ConfigError::Validation(format!(
                    "interface '{}' zone '{}' is not a safe label",
                    iface.name, iface.zone
                )));
            }
        }

        // ── firewall rules ────────────────────────────────────────────────────────
        for rule in &candidate.firewall_rules {
            if !is_safe_label(&rule.id) {
                return Err(ConfigError::Validation(format!(
                    "rule id '{}' is not a safe label",
                    rule.id
                )));
            }
            if !is_safe_label(&rule.name) {
                return Err(ConfigError::Validation(format!(
                    "rule name '{}' is not a safe label (1..=64 printable ASCII, no \"\\;'#{{}})",
                    rule.name
                )));
            }
            if !is_safe_text(&rule.comment) {
                return Err(ConfigError::Validation(format!(
                    "rule '{}' comment is not a safe label",
                    rule.id
                )));
            }
            if !is_safe_label(&rule.src_zone) {
                return Err(ConfigError::Validation(format!(
                    "rule '{}' src_zone '{}' is not a safe label",
                    rule.id, rule.src_zone
                )));
            }
            if !is_safe_label(&rule.dst_zone) {
                return Err(ConfigError::Validation(format!(
                    "rule '{}' dst_zone '{}' is not a safe label",
                    rule.id, rule.dst_zone
                )));
            }
            let mut src_is_v6 = None;
            if let Some(cidr) = &rule.src_cidr {
                let net = cidr
                    .parse::<IpNet>()
                    .map_err(|e| ConfigError::Validation(format!("rule '{}' invalid src_cidr '{}': {}", rule.name, cidr, e)))?;
                src_is_v6 = Some(matches!(net, IpNet::V6(_)));
            }
            let mut dst_is_v6 = None;
            if let Some(cidr) = &rule.dst_cidr {
                let net = cidr
                    .parse::<IpNet>()
                    .map_err(|e| ConfigError::Validation(format!("rule '{}' invalid dst_cidr '{}': {}", rule.name, cidr, e)))?;
                dst_is_v6 = Some(matches!(net, IpNet::V6(_)));
            }
            if let (Some(sv6), Some(dv6)) = (src_is_v6, dst_is_v6) {
                if sv6 != dv6 {
                    return Err(ConfigError::Validation(format!(
                        "rule '{}' mixes IPv4 and IPv6 CIDRs between src_cidr and dst_cidr",
                        rule.name
                    )));
                }
            }
            if let Some(proto) = &rule.proto {
                if !is_valid_proto(proto) {
                    return Err(ConfigError::Validation(format!(
                        "rule '{}' invalid proto '{}' (must be tcp|udp|icmp|sctp|any)",
                        rule.name, proto
                    )));
                }
            }
            if let Some(port) = &rule.dst_port {
                if !is_valid_port_spec(port) {
                    return Err(ConfigError::Validation(format!(
                        "rule '{}' invalid dst_port '{}' (port 1-65535, range a-b, or comma list max 16 entries)",
                        rule.name, port
                    )));
                }
                let port_proto_ok = matches!(
                    rule.proto.as_deref(),
                    Some("tcp") | Some("udp") | Some("sctp")
                );
                if !port_proto_ok {
                    return Err(ConfigError::Validation(format!(
                        "rule '{}' specifies dst_port '{}' but proto {:?} does not support L4 ports (requires tcp|udp|sctp)",
                        rule.name, port, rule.proto
                    )));
                }
            }
        }

        // ── defense policy ────────────────────────────────────────────────────────
        if candidate.defense_policy.protected_ips.is_empty() {
            return Err(ConfigError::Validation(
                "defense_policy.protected_ips must retain at least one management IP to prevent admin lockout".into(),
            ));
        }
        for ip in &candidate.defense_policy.protected_ips {
            if ip.parse::<std::net::IpAddr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "defense_policy.protected_ips entry '{}' is not a valid IP address",
                    ip
                )));
            }
        }

        // ── vlans ─────────────────────────────────────────────────────────────────
        for vlan in &candidate.vlans {
            if vlan.id == 0 || vlan.id > 4094 {
                return Err(ConfigError::Validation(format!(
                    "VLAN '{}' has invalid 802.1Q ID {} (must be 1..=4094)",
                    vlan.name, vlan.id
                )));
            }
            if !is_safe_label(&vlan.name) {
                return Err(ConfigError::Validation(format!(
                    "VLAN {} name '{}' is not a safe label",
                    vlan.id, vlan.name
                )));
            }
            if !is_valid_iface(&vlan.parent_interface) {
                return Err(ConfigError::Validation(format!(
                    "VLAN {} parent_interface '{}' is not a valid interface name",
                    vlan.id, vlan.parent_interface
                )));
            }
            if !is_safe_label(&vlan.zone) {
                return Err(ConfigError::Validation(format!(
                    "VLAN {} zone '{}' is not a safe label",
                    vlan.id, vlan.zone
                )));
            }
            vlan.gateway_cidr.parse::<IpNet>().map_err(|e| {
                ConfigError::Validation(format!(
                    "VLAN {} invalid gateway CIDR '{}': {}",
                    vlan.id, vlan.gateway_cidr, e
                ))
            })?;
            vlan.dhcp_start.parse::<std::net::IpAddr>().map_err(|_| {
                ConfigError::Validation(format!(
                    "VLAN {} dhcp_start '{}' is not a valid IP address",
                    vlan.id, vlan.dhcp_start
                ))
            })?;
            vlan.dhcp_end.parse::<std::net::IpAddr>().map_err(|_| {
                ConfigError::Validation(format!(
                    "VLAN {} dhcp_end '{}' is not a valid IP address",
                    vlan.id, vlan.dhcp_end
                ))
            })?;
        }

        // ── multi_wan links ───────────────────────────────────────────────────────
        for link in &candidate.multi_wan.links {
            if !is_valid_iface(&link.interface) {
                return Err(ConfigError::Validation(format!(
                    "WAN link '{}' interface '{}' is not a valid interface name",
                    link.id, link.interface
                )));
            }
            if !is_safe_label(&link.name) {
                return Err(ConfigError::Validation(format!(
                    "WAN link '{}' name '{}' is not a safe label",
                    link.id, link.name
                )));
            }
            if !is_safe_text(&link.driver_hint) {
                return Err(ConfigError::Validation(format!(
                    "WAN link '{}' driver_hint '{}' is not a safe label",
                    link.id, link.driver_hint
                )));
            }
            if !is_valid_domain(&link.probe_target) && link.probe_target.parse::<std::net::IpAddr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "WAN link '{}' probe_target '{}' is not a valid domain or IP",
                    link.id, link.probe_target
                )));
            }
            if let Some(ref mac) = link.mac_clone {
                if mac.is_empty() || mac.len() > 17 || !mac.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
                    return Err(ConfigError::Validation(format!(
                        "WAN link '{}' mac_clone '{}' is not a valid MAC address",
                        link.id, mac
                    )));
                }
            }
        }

        // ── sqm ───────────────────────────────────────────────────────────────────
        if !is_valid_iface(&candidate.sqm.wan_interface) {
            return Err(ConfigError::Validation(format!(
                "sqm.wan_interface '{}' is not a valid interface name",
                candidate.sqm.wan_interface
            )));
        }
        if !is_valid_diffserv_mode(&candidate.sqm.diffserv_mode) {
            return Err(ConfigError::Validation(format!(
                "sqm.diffserv_mode '{}' must be one of besteffort|diffserv3|diffserv4|diffserv8|precedence",
                candidate.sqm.diffserv_mode
            )));
        }

        // ── dns_shield ────────────────────────────────────────────────────────────
        if candidate.dns_shield.custom_blocked_domains.len() > 4096 {
            return Err(ConfigError::Validation(
                "dns_shield.custom_blocked_domains exceeds maximum of 4096 entries".into(),
            ));
        }
        for domain in &candidate.dns_shield.custom_blocked_domains {
            if !is_valid_domain(domain) {
                return Err(ConfigError::Validation(format!(
                    "dns_shield.custom_blocked_domains entry '{}' is not a valid domain",
                    domain
                )));
            }
        }
        if candidate.dns_shield.custom_allowed_domains.len() > 4096 {
            return Err(ConfigError::Validation(
                "dns_shield.custom_allowed_domains exceeds maximum of 4096 entries".into(),
            ));
        }
        for domain in &candidate.dns_shield.custom_allowed_domains {
            if !is_valid_domain(domain) {
                return Err(ConfigError::Validation(format!(
                    "dns_shield.custom_allowed_domains entry '{}' is not a valid domain",
                    domain
                )));
            }
        }

        // ── wireguard ─────────────────────────────────────────────────────────────
        let wg = &candidate.wireguard;
        if !is_valid_iface(&wg.interface) {
            return Err(ConfigError::Validation(format!(
                "wireguard.interface '{}' is not a valid interface name",
                wg.interface
            )));
        }
        wg.address_cidr.parse::<IpNet>().map_err(|e| {
            ConfigError::Validation(format!(
                "wireguard.address_cidr '{}' is not a valid CIDR: {}",
                wg.address_cidr, e
            ))
        })?;
        if !is_valid_endpoint_host(&wg.endpoint_host) {
            return Err(ConfigError::Validation(format!(
                "wireguard.endpoint_host '{}' is not a valid domain or IP",
                wg.endpoint_host
            )));
        }
        if wg.dns_server.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Validation(format!(
                "wireguard.dns_server '{}' is not a valid IP address",
                wg.dns_server
            )));
        }
        if !wg.server_public_key.is_empty() && !is_valid_wg_pubkey(&wg.server_public_key) {
            return Err(ConfigError::Validation(
                "wireguard.server_public_key is not a valid 44-char base64 key ending in '='".into(),
            ));
        }
        for peer in &wg.peers {
            if !is_safe_label(&peer.id) {
                return Err(ConfigError::Validation(format!(
                    "wireguard peer id '{}' is not a safe label",
                    peer.id
                )));
            }
            if !is_safe_label(&peer.name) {
                return Err(ConfigError::Validation(format!(
                    "wireguard peer name '{}' is not a safe label",
                    peer.name
                )));
            }
            if !is_valid_wg_pubkey(&peer.public_key) {
                return Err(ConfigError::Validation(format!(
                    "wireguard peer '{}' public_key is not a valid 44-char base64 key ending in '='",
                    peer.name
                )));
            }
            if !is_valid_cidr_list(&peer.assigned_ip) {
                return Err(ConfigError::Validation(format!(
                    "wireguard peer '{}' assigned_ip '{}' is not a valid CIDR or comma-separated CIDR list",
                    peer.name, peer.assigned_ip
                )));
            }
            if !is_valid_cidr_list(&peer.allowed_ips) {
                return Err(ConfigError::Validation(format!(
                    "wireguard peer '{}' allowed_ips '{}' is not a valid CIDR or comma-separated CIDR list",
                    peer.name, peer.allowed_ips
                )));
            }
        }
        if !(576..=9000).contains(&wg.mtu) {
            return Err(ConfigError::Validation(format!(
                "wireguard.mtu {} must be between 576 and 9000",
                wg.mtu
            )));
        }

        validate_extended_config(candidate)?;
        Ok(())
    }

    /// Compute a structured diff + `nftables` preview between the active config and a candidate.
    pub fn diff(&self, candidate: &RouterConfig) -> Result<ConfigDiff, ConfigError> {
        Self::validate(candidate)?;
        let active = self.current();

        let mut summary = Vec::new();
        if active.hostname != candidate.hostname {
            summary.push(format!("Hostname: {} -> {}", active.hostname, candidate.hostname));
        }
        if active.enable_flowtable_offload != candidate.enable_flowtable_offload {
            summary.push(format!(
                "Kernel flowtable offload: {} -> {}",
                active.enable_flowtable_offload, candidate.enable_flowtable_offload
            ));
        }
        if active.defense_policy.autonomy_mode != candidate.defense_policy.autonomy_mode {
            summary.push(format!(
                "Defense autonomy mode: {:?} -> {:?}",
                active.defense_policy.autonomy_mode, candidate.defense_policy.autonomy_mode
            ));
        }

        let mut added_rules = Vec::new();
        let mut modified_rules = Vec::new();
        let mut removed_rule_ids = Vec::new();

        for cand_r in &candidate.firewall_rules {
            match active.firewall_rules.iter().find(|r| r.id == cand_r.id) {
                None => {
                    summary.push(format!(
                        "+ Rule '{}' ({} -> {}, {:?})",
                        cand_r.name, cand_r.src_zone, cand_r.dst_zone, cand_r.action
                    ));
                    added_rules.push(cand_r.clone());
                }
                Some(old_r) if old_r != cand_r => {
                    summary.push(format!("~ Modified rule '{}' ({:?})", cand_r.name, cand_r.action));
                    modified_rules.push(cand_r.clone());
                }
                _ => {}
            }
        }

        for old_r in &active.firewall_rules {
            if !candidate.firewall_rules.iter().any(|r| r.id == old_r.id) {
                summary.push(format!("- Removed rule '{}'", old_r.name));
                removed_rule_ids.push(old_r.id.clone());
            }
        }

        if summary.is_empty() {
            summary.push("No structural changes detected.".into());
        }

        Ok(ConfigDiff {
            summary,
            added_rules,
            removed_rule_ids,
            modified_rules,
            nftables_preview: compile_nftables(candidate),
        })
    }

    /// Commit a validated configuration, optionally requiring `commit-confirm` within `confirm_secs`.
    pub fn commit(
        &mut self,
        candidate: RouterConfig,
        author: &str,
        message: &str,
        confirm_secs: Option<i64>,
    ) -> Result<(u64, Option<PendingCommit>), ConfigError> {
        Self::validate(&candidate)?;
        let prev_rev = self.current_revision();
        let new_rev = prev_rev + 1;
        self.revisions.push(ConfigRevision {
            revision: new_rev,
            timestamp: Utc::now(),
            author: author.to_string(),
            message: message.to_string(),
            config: candidate,
        });

        let pending = confirm_secs.map(|secs| PendingCommit {
            token: Uuid::new_v4().to_string(),
            previous_revision: prev_rev,
            new_revision: new_rev,
            expires_at: Utc::now() + Duration::seconds(secs.max(15)),
        });
        self.pending_confirm = pending.clone();
        Ok((new_rev, pending))
    }

    /// Confirm an active `commit-confirm` transaction to make it permanent.
    pub fn confirm(&mut self) -> Result<u64, ConfigError> {
        let pending = self.pending_confirm.take().ok_or(ConfigError::NoPendingCommit)?;
        Ok(pending.new_revision)
    }

    /// Roll back to the previous revision (or auto-rollback if `commit-confirm` timer expired).
    pub fn rollback(&mut self) -> Result<u64, ConfigError> {
        if self.revisions.len() < 2 {
            return Err(ConfigError::NoPreviousRevision);
        }
        self.revisions.pop();
        self.pending_confirm = None;
        Ok(self.current_revision())
    }

    /// Time-travel rollback: restore any historical revision as a new active revision.
    pub fn restore_revision(&mut self, target_rev: u64, author: &str) -> Result<u64, ConfigError> {
        let target = self
            .revisions
            .iter()
            .find(|r| r.revision == target_rev)
            .cloned()
            .ok_or(ConfigError::NoPreviousRevision)?;
        // Old revisions may predate v1.3.2 validation; never resurrect an injectable config.
        Self::validate(&target.config)?;
        let new_rev = self.current_revision() + 1;
        self.revisions.push(ConfigRevision {
            revision: new_rev,
            timestamp: Utc::now(),
            author: author.to_string(),
            message: format!("Time-travel restored from revision #{}", target_rev),
            config: target.config,
        });
        self.pending_confirm = None;
        Ok(new_rev)
    }

    /// Called periodically by `malachited`: automatically rolls back expired unconfirmed commits.
    pub fn check_confirm_timeout(&mut self, now: DateTime<Utc>) -> Option<u64> {
        if let Some(pending) = &self.pending_confirm {
            if now >= pending.expires_at {
                return self.rollback().ok();
            }
        }
        None
    }
}

/// Collect deduplicated WAN interface names dynamically from `interfaces` and `multi_wan`.
fn collect_wan_ifaces(cfg: &RouterConfig) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |iface: &str| {
        if !iface.is_empty() && !out.iter().any(|x| x == iface) {
            out.push(iface.to_string());
        }
    };
    for iface in &cfg.interfaces {
        if iface.role == InterfaceRole::Wan {
            push_unique(&iface.name);
        }
    }
    for link in &cfg.multi_wan.links {
        if link.enabled {
            push_unique(&link.interface);
            if link.connection_mode == "pppoe" {
                push_unique("ppp0");
            }
            if let Some(vid) = link.vlan_id {
                push_unique(&format!("wan1.{}", vid));
            }
        }
    }
    if out.is_empty() {
        out.push("wan0".into());
    }
    out
}

fn format_iface_set(ifaces: &[String]) -> String {
    if ifaces.len() == 1 {
        format!("\"{}\"", ifaces[0])
    } else {
        let quoted: Vec<String> = ifaces.iter().map(|i| format!("\"{}\"", i)).collect();
        format!("{{ {} }}", quoted.join(", "))
    }
}

fn format_nft_port_spec(port: &str) -> String {
    let trimmed = port.trim();
    if trimmed.contains(',') {
        let parts: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        format!("{{ {} }}", parts.join(", "))
    } else {
        trimmed.to_string()
    }
}

/// Compile a `RouterConfig` into an atomic, fast-path `nftables` ruleset with kernel flowtables.
pub fn compile_nftables(cfg: &RouterConfig) -> String {
    compile_nftables_for_host(cfg, None)
}

/// Compile a `RouterConfig` into an atomic `nftables` ruleset, optionally filtering flowtable
/// `devices` to interfaces present in `live_ifaces` so missing default names (e.g. `wan0`) never
/// break kernel batch load on real hardware.
pub fn compile_nftables_for_host(cfg: &RouterConfig, live_ifaces: Option<&[String]>) -> String {
    let mut out = String::new();
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str(&format!("# Generated atomically by Malachite OS (malachiteos.com) — {}\n", cfg.hostname));
    out.push_str("# Scoped table replacement preserves inet malachite_defense & inet malachite_qos.\n");
    out.push_str("table inet malachite_bootstrap {}\n");
    out.push_str("delete table inet malachite_bootstrap\n");
    out.push_str("table inet malachite {}\n");
    out.push_str("delete table inet malachite\n");
    out.push_str("table ip malachite_nat {}\n");
    out.push_str("delete table ip malachite_nat\n");
    out.push_str("table inet malachite_custom_qos {}\n");
    out.push_str("delete table inet malachite_custom_qos\n\n");
    out.push_str("table inet malachite {\n");

    let wan_ifaces = collect_wan_ifaces(cfg);
    let wan_set = format_iface_set(&wan_ifaces);
    let mut lan_ifaces: Vec<String> = Vec::new();
    let mut vlan_ifaces: Vec<String> = Vec::new();
    for iface in &cfg.interfaces {
        match iface.role {
            InterfaceRole::Lan if !lan_ifaces.contains(&iface.name) => lan_ifaces.push(iface.name.clone()),
            InterfaceRole::Vlan if !vlan_ifaces.contains(&iface.name) => vlan_ifaces.push(iface.name.clone()),
            _ => {}
        }
    }
    if lan_ifaces.is_empty() {
        lan_ifaces.push("br-lan".into());
    }
    let mut internal_ifaces = lan_ifaces.clone();
    for v in &vlan_ifaces {
        if !internal_ifaces.contains(v) {
            internal_ifaces.push(v.clone());
        }
    }
    let lan_set = format_iface_set(&lan_ifaces);
    let internal_set = format_iface_set(&internal_ifaces);

    // Hardware/Software kernel flowtable fast-path for line-rate forwarding
    let flowtable_devs: Option<Vec<String>> = if cfg.enable_flowtable_offload {
        let mut devs: Vec<String> = Vec::new();
        let mut push_dev = |iface: &str| {
            let q = format!("\"{}\"", iface);
            let is_present = live_ifaces
                .map(|present| present.iter().any(|p| p == iface))
                .unwrap_or(true);
            if is_present && !devs.contains(&q) {
                devs.push(q);
            }
        };
        for iface in &cfg.interfaces {
            if matches!(iface.role, InterfaceRole::Wan | InterfaceRole::Lan) {
                push_dev(&iface.name);
            }
        }
        for w in &wan_ifaces {
            push_dev(w);
        }
        let min_devs = if live_ifaces.is_some() { 2 } else { 1 };
        if devs.len() >= min_devs {
            Some(devs)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(ref devs) = flowtable_devs {
        out.push_str("    flowtable fastpath {\n");
        out.push_str("        hook ingress priority 0;\n");
        out.push_str(&format!("        devices = {{ {} }};\n", devs.join(", ")));
        out.push_str("    }\n\n");
    }

    // Input chain (Router host protection)
    out.push_str("    chain input {\n");
    out.push_str("        type filter hook input priority 0; policy drop;\n");
    out.push_str("        iifname \"lo\" accept\n");
    out.push_str("        ct state established,related accept\n");
    out.push_str("        ct state invalid drop\n");
    for iface in &cfg.interfaces {
        if matches!(iface.role, InterfaceRole::Lan | InterfaceRole::WireGuard) {
            out.push_str(&format!(
                "        iifname \"{}\" tcp dport {{ 22, 53, 8088, 8443 }} accept comment \"Admin UI & SSH ({})\"\n",
                iface.name, iface.zone
            ));
            out.push_str(&format!(
                "        iifname \"{}\" udp dport {{ 53, 67, 123 }} accept comment \"DNS/DHCP/NTP ({})\"\n",
                iface.name, iface.zone
            ));
        }
        if iface.role == InterfaceRole::Vlan {
            out.push_str(&format!(
                "        iifname \"{}\" udp dport {{ 53, 67, 123 }} accept comment \"IoT VLAN DNS/DHCP/NTP ({})\"\n",
                iface.name, iface.zone
            ));
            out.push_str(&format!(
                "        iifname \"{}\" tcp dport 53 accept comment \"IoT VLAN TCP DNS ({})\"\n",
                iface.name, iface.zone
            ));
        }
    }
    if cfg.wireguard.enabled {
        out.push_str(&format!(
            "        iifname {} udp dport {} accept comment \"WireGuard VPN Ingress\"\n",
            wan_set, cfg.wireguard.listen_port
        ));
    }
    out.push_str(&format!(
        "        iifname {} udp dport {{ 68, 546 }} accept comment \"WAN DHCPv4/v6 Client\"\n",
        wan_set
    ));
    out.push_str("        icmp type echo-request limit rate 15/second accept\n");
    out.push_str("        icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n");
    out.push_str("    }\n\n");

    // Forward chain (Inter-zone routing + flowtable offload + TCP MSS clamping + egress hygiene)
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority 0; policy drop;\n");
    out.push_str("        tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n");
    if flowtable_devs.is_some() {
        out.push_str("        meta mark != 0x4d4c ip protocol { tcp, udp } ct state established flow add @fastpath\n");
    }
    out.push_str("        ct state established,related accept\n");
    out.push_str("        ct state invalid drop\n");
    out.push_str(&format!(
        "        iifname {} oifname {} tcp dport {{ 137, 138, 139, 445 }} reject comment \"Block SMB Egress to WAN\"\n",
        internal_set, wan_set
    ));
    out.push_str(&format!(
        "        iifname {} oifname {} udp dport {{ 137, 138, 139, 445, 1900 }} reject comment \"Block SMB/SSDP Egress to WAN\"\n",
        internal_set, wan_set
    ));
    if !vlan_ifaces.is_empty() {
        let vlan_set = format_iface_set(&vlan_ifaces);
        out.push_str(&format!(
            "        iifname {} oifname {} tcp dport {{ 23, 25, 465, 587 }} reject comment \"Block IoT Telnet/SMTP Egress\"\n",
            vlan_set, wan_set
        ));
        out.push_str(&format!(
            "        iifname {} oifname {} udp dport 69 reject comment \"Block IoT TFTP Egress\"\n",
            vlan_set, wan_set
        ));
        out.push_str(&format!(
            "        iifname {} oifname {} log prefix \"malachite:iot-lateral: \" drop comment \"IoT VLAN Block Lateral to LAN/MGMT (IPv4+IPv6)\"\n",
            vlan_set, lan_set
        ));
    }
    out.push_str("        ip saddr 192.168.10.0/24 ip daddr { 192.168.1.0/24, 192.168.99.0/24 } drop comment \"IoT VLAN Block Lateral IPv4 CIDR\"\n");

    for rule in cfg.firewall_rules.iter().filter(|r| r.enabled) {
        let mut line = String::from("        ");
        if let Some(src) = &rule.src_cidr {
            let kw = match src.parse::<IpNet>() {
                Ok(IpNet::V6(_)) => "ip6 saddr",
                _ => "ip saddr",
            };
            line.push_str(&format!("{} {} ", kw, src));
        }
        if let Some(dst) = &rule.dst_cidr {
            let kw = match dst.parse::<IpNet>() {
                Ok(IpNet::V6(_)) => "ip6 daddr",
                _ => "ip daddr",
            };
            line.push_str(&format!("{} {} ", kw, dst));
        }
        if let Some(proto) = &rule.proto {
            if proto == "any" {
                // No protocol filter for "any"
            } else if let Some(port) = &rule.dst_port {
                if matches!(proto.as_str(), "tcp" | "udp" | "sctp") {
                    line.push_str(&format!("{} dport {} ", proto, format_nft_port_spec(port)));
                } else {
                    line.push_str(&format!("meta l4proto {} ", proto));
                }
            } else {
                line.push_str(&format!("meta l4proto {} ", proto));
            }
        }
        if rule.log {
            line.push_str(&format!("log prefix \"malachite:{}: \" ", rule.id));
        }
        let verdict = match rule.action {
            RuleAction::Accept => "accept",
            RuleAction::Drop => "drop",
            RuleAction::Reject => "reject",
        };
        line.push_str(&format!("{} comment \"{}\"\n", verdict, rule.name.replace('"', "'")));
        out.push_str(&line);
    }

    let (pf_dnat, pf_forward, pf_hairpin_post) = compile_port_forwards_nft(cfg);
    if !pf_forward.is_empty() {
        out.push_str(&pf_forward);
    }

    out.push_str("    }\n\n");
    out.push_str("    chain output {\n");
    out.push_str("        type filter hook output priority 0; policy accept;\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");

    // Masquerade NAT & Force-DNS redirect table derived dynamically from configured WAN + internal interfaces
    if !wan_ifaces.is_empty() {
        out.push_str("table ip malachite_nat {\n");
        out.push_str("    chain prerouting {\n");
        out.push_str("        type nat hook prerouting priority dstnat; policy accept;\n");
        out.push_str(&format!(
            "        iifname {} udp dport 53 redirect to :53 comment \"Force-DNS UDP -> Unbound\"\n",
            internal_set
        ));
        out.push_str(&format!(
            "        iifname {} tcp dport 53 redirect to :53 comment \"Force-DNS TCP -> Unbound\"\n",
            internal_set
        ));
        if !pf_dnat.is_empty() {
            out.push_str(&pf_dnat);
        }
        out.push_str("    }\n");
        out.push_str("    chain postrouting {\n");
        out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
        for wan in &wan_ifaces {
            out.push_str(&format!("        oifname \"{}\" masquerade\n", wan));
        }
        if !pf_hairpin_post.is_empty() {
            out.push_str(&pf_hairpin_post);
        }
        out.push_str("    }\n");
        out.push_str("}\n");
    }

    let custom_qos = compile_custom_qos_nft(cfg);
    if !custom_qos.is_empty() {
        out.push('\n');
        out.push_str(&custom_qos);
    }

    out
}

/// Compile a Linux `tc qdisc cake` Anti-Bufferbloat SQM script from `SqmCakeConfig`.
pub fn compile_sqm_cake(sqm: &SqmCakeConfig) -> String {
    if !sqm.enabled {
        return format!(
            "#!/usr/bin/env bash\n# SQM CAKE disabled\ntc qdisc del dev {} root 2>/dev/null || true\n",
            sqm.wan_interface
        );
    }

    let framing_arg = match sqm.framing {
        SqmFraming::FiberEthernet => "ethernet overhead 18",
        SqmFraming::Docsis => "docsis",
        SqmFraming::PppoeVdsl => "pppoe-ptm overhead 30",
        SqmFraming::Starlink => "ethernet overhead 18 ack-filter",
    };
    let nat_egress = if sqm.per_host_fairness {
        "nat dual-srchost"
    } else {
        "nat"
    };
    let nat_ingress = if sqm.per_host_fairness {
        "nat dual-dsthost ingress"
    } else {
        "nat ingress"
    };

    format!(
        "#!/usr/bin/env bash\n\
# Generated atomically by Malachite OS (malachiteos.com) — Linux CAKE Anti-Bufferbloat SQM\n\
set -euo pipefail\n\
IFACE=\"{iface}\"\n\
IFB=\"ifb4${{IFACE}}\"\n\n\
# Egress (Upload) CAKE qdisc: {up} Mbit\n\
tc qdisc replace dev \"${{IFACE}}\" root cake bandwidth {up}mbit {diffserv} {framing} {nat_egress}\n\n\
# Ingress (Download) IFB mirror + CAKE qdisc: {down} Mbit\n\
ip link add name \"${{IFB}}\" type ifb 2>/dev/null || true\n\
ip link set dev \"${{IFB}}\" up\n\
tc qdisc replace dev \"${{IFACE}}\" handle ffff: ingress\n\
tc filter replace dev \"${{IFACE}}\" parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev \"${{IFB}}\"\n\
tc qdisc replace dev \"${{IFB}}\" root cake bandwidth {down}mbit {diffserv} {framing} {nat_ingress}\n",
        iface = sqm.wan_interface,
        up = sqm.upload_mbps,
        down = sqm.download_mbps,
        diffserv = sqm.diffserv_mode,
        framing = framing_arg,
        nat_egress = nat_egress,
        nat_ingress = nat_ingress,
    )
}

/// Compile kernel WireGuard `wg syncconf` configuration containing the real `PrivateKey`.
/// Never expose this output over read-only API endpoints (`compile_wireguard_server` stays redacted).
pub fn compile_wireguard_syncconf(wg: &WireGuardConfig) -> Result<String, String> {
    let priv_k = wg.server_private_key.trim();
    if priv_k.is_empty() || priv_k == REDACTED_SECRET {
        return Err("WireGuard server_private_key is missing or redacted".into());
    }
    if wg.listen_port == 0 {
        return Err("WireGuard listen_port must be 1..=65535".into());
    }
    let mut out = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = {}\n\n",
        priv_k, wg.listen_port
    );
    for p in wg.peers.iter().filter(|p| p.enabled) {
        out.push_str(&format!(
            "[Peer]\nPublicKey = {}\nAllowedIPs = {}\n\n",
            p.public_key.trim(),
            p.assigned_ip.trim()
        ));
    }
    Ok(out)
}

/// Compile kernel WireGuard `wg0.conf` server configuration (secret redacted for UI display).
pub fn compile_wireguard_server(wg: &WireGuardConfig) -> String {
    let mut out = format!(
        "# Generated atomically by Malachite OS (malachiteos.com)\n\
[Interface]\n\
Address = {}\n\
ListenPort = {}\n\
PrivateKey = <stored-in-malachite-keystore>\n\n",
        wg.address_cidr, wg.listen_port
    );
    for p in wg.peers.iter().filter(|p| p.enabled) {
        out.push_str(&format!(
            "# Peer: {}\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n\n",
            p.name, p.public_key, p.assigned_ip
        ));
    }
    out
}

/// Generate a ready-to-import WireGuard client `.conf` (and QR payload) for a newly provisioned peer.
pub fn render_wireguard_client_conf(
    wg: &WireGuardConfig,
    peer: &WireGuardPeer,
    client_private_key: &str,
) -> String {
    format!(
        "[Interface]\n\
PrivateKey = {}\n\
Address = {}\n\
DNS = {}\n\
MTU = 1420\n\n\
[Peer]\n\
PublicKey = {}\n\
Endpoint = {}:{}\n\
AllowedIPs = {}\n\
PersistentKeepalive = 25\n",
        client_private_key,
        peer.assigned_ip,
        wg.dns_server,
        wg.server_public_key,
        wg.endpoint_host,
        wg.listen_port,
        peer.allowed_ips
    )
}

/// Compile `systemd-networkd` `.netdev` and `.network` units for 802.1Q VLAN trunks & Multi-WAN.
pub fn compile_systemd_networkd(cfg: &RouterConfig) -> String {
    let mut out = String::new();
    out.push_str("# Generated atomically by Malachite OS (malachiteos.com) — systemd-networkd\n\n");

    for link in &cfg.multi_wan.links {
        if !link.enabled {
            continue;
        }
        let metric = (link.priority as u32) * 100;
        out.push_str(&format!(
            "# --- /etc/systemd/network/10-{id}.network ({name}) ---\n\
[Match]\n\
Name={iface}\n\n\
[Network]\n\
DHCP=ipv4\n\
IPv6AcceptRA=yes\n\
DNSDefaultRoute=yes\n\n\
[DHCPv4]\n\
RouteMetric={metric}\n\n",
            id = link.id,
            name = link.name,
            iface = link.interface,
            metric = metric
        ));
    }

    for vlan in &cfg.vlans {
        out.push_str(&format!(
            "# --- /etc/systemd/network/20-vlan{id}.netdev ({name}) ---\n\
[NetDev]\n\
Name={parent}.{id}\n\
Kind=vlan\n\n\
[VLAN]\n\
Id={id}\n\n\
# --- /etc/systemd/network/20-vlan{id}.network ---\n\
[Match]\n\
Name={parent}.{id}\n\n\
[Network]\n\
Address={cidr}\n\
IPForward=yes\n\
DHCPServer=yes\n\n",
            id = vlan.id,
            name = vlan.name,
            parent = vlan.parent_interface,
            cidr = vlan.gateway_cidr
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_wireguard_syncconf_with_private_key_and_peers() {
        let mut cfg = RouterConfig::default();
        cfg.wireguard.peers.push(WireGuardPeer {
            id: "wg-1".into(),
            name: "pixel9".into(),
            public_key: "aB3dEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG=".into(),
            assigned_ip: "10.66.0.2/32".into(),
            allowed_ips: "0.0.0.0/0, ::/0".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            enabled: true,
        });
        let sync = compile_wireguard_syncconf(&cfg.wireguard).unwrap();
        assert!(sync.contains("[Interface]"));
        assert!(sync.contains(&format!("PrivateKey = {}", cfg.wireguard.server_private_key)));
        assert!(sync.contains("ListenPort = 51820"));
        assert!(!sync.contains("Address ="), "wg syncconf must not emit Address");
        assert!(sync.contains("AllowedIPs = 10.66.0.2/32"));

        let red = cfg.redacted();
        assert!(compile_wireguard_syncconf(&red.wireguard).is_err());
    }

    #[test]
    fn compiles_flowtable_and_rules_to_nftables() {
        let cfg = RouterConfig::default();
        let nft = compile_nftables(&cfg);
        assert!(!nft.contains("flush ruleset"), "must use scoped table replacement, not flush ruleset");
        assert!(nft.contains("delete table inet malachite"));
        assert!(nft.contains("flowtable fastpath"));
        assert!(nft.contains("flow add @fastpath"));
        assert!(nft.contains("Block IoT Lateral to LAN"));
        assert!(nft.contains("masquerade"));
    }

    #[test]
    fn compiles_ipv6_multiport_and_skips_missing_flowtable_ifaces() {
        let mut cfg = RouterConfig::default();
        cfg.wireguard.listen_port = 51821;
        cfg.firewall_rules.push(FirewallRule {
            id: "r-v6".into(),
            name: "Allow Web v6".into(),
            enabled: true,
            src_zone: "LAN".into(),
            dst_zone: "WAN".into(),
            src_cidr: Some("fd00:1::/64".into()),
            dst_cidr: Some("2001:db8::/32".into()),
            proto: Some("tcp".into()),
            dst_port: Some("80,443".into()),
            action: RuleAction::Accept,
            log: false,
            comment: "".into(),
        });
        assert!(ConfigStore::validate(&cfg).is_ok());
        let nft = compile_nftables(&cfg);
        assert!(nft.contains("udp dport 51821 accept comment \"WireGuard VPN Ingress\""));
        assert!(nft.contains("meta mark != 0x4d4c ip protocol { tcp, udp } ct state established flow add @fastpath"));
        assert!(nft.contains("ip6 saddr fd00:1::/64 ip6 daddr 2001:db8::/32 tcp dport { 80, 443 } accept"));

        // When wan0 is absent from live_ifaces, flowtable must be omitted instead of failing nft -f
        let live = vec!["lo".to_string(), "br-lan".to_string()];
        let nft_live = compile_nftables_for_host(&cfg, Some(&live));
        assert!(!nft_live.contains("flowtable fastpath"));
        assert!(!nft_live.contains("flow add @fastpath"));

        // Reject icmp + dst_port and IPv4/IPv6 family mismatch
        let mut bad_icmp = RouterConfig::default();
        bad_icmp.firewall_rules[0].proto = Some("icmp".into());
        bad_icmp.firewall_rules[0].dst_port = Some("80".into());
        assert!(ConfigStore::validate(&bad_icmp).is_err());

        let mut bad_mix = RouterConfig::default();
        bad_mix.firewall_rules[0].src_cidr = Some("192.168.1.0/24".into());
        bad_mix.firewall_rules[0].dst_cidr = Some("2001:db8::/32".into());
        assert!(ConfigStore::validate(&bad_mix).is_err());
    }

    #[test]
    fn commit_confirm_auto_rolls_back_on_timeout() {
        let mut store = ConfigStore::default();
        let mut cand = store.current().clone();
        cand.hostname = "malachite-edge-02".into();

        let (rev, pending) = store
            .commit(cand, "admin", "Rename router", Some(30))
            .expect("commit succeeds");
        assert_eq!(rev, 2);
        assert!(pending.is_some());
        assert_eq!(store.current().hostname, "malachite-edge-02");

        // Simulate timeout expiry
        let future = Utc::now() + Duration::seconds(60);
        let rolled_back = store.check_confirm_timeout(future);
        assert_eq!(rolled_back, Some(1));
        assert_eq!(store.current().hostname, "malachite-gw");
    }

    #[test]
    fn rejects_invalid_cidr() {
        let mut cand = RouterConfig::default();
        cand.firewall_rules[0].src_cidr = Some("not-a-cidr".into());
        assert!(ConfigStore::validate(&cand).is_err());
    }
}

// ── Config injection hardening helpers (v1.3.2) ──
fn is_valid_iface(s: &str) -> bool {
    if s.is_empty() || s.len() > 15 {
        return false;
    }
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn is_safe_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    s.chars().all(|c| {
        !c.is_control() && c != '"' && c != '\\' && c != '\'' && c != ';' && c != '#' && c != '{' && c != '}'
    })
}

fn is_valid_proto(s: &str) -> bool {
    matches!(s, "tcp" | "udp" | "icmp" | "sctp" | "any")
}

fn is_valid_single_port(s: &str) -> bool {
    if s.is_empty() || s.len() > 5 {
        return false;
    }
    if !s.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let n: u16 = s.parse().unwrap_or(0);
    n >= 1
}

fn is_valid_port_spec(s: &str) -> bool {
    if s.is_empty() || s.len() > 115 {
        return false;
    }
    let entries: Vec<&str> = s.split(',').collect();
    if entries.len() > 16 {
        return false;
    }
    for entry in &entries {
        if entry.contains('-') {
            let parts: Vec<&str> = entry.split('-').collect();
            if parts.len() != 2 {
                return false;
            }
            if !is_valid_single_port(parts[0]) || !is_valid_single_port(parts[1]) {
                return false;
            }
            let a: u16 = parts[0].parse().unwrap();
            let b: u16 = parts[1].parse().unwrap();
            if a > b {
                return false;
            }
        } else {
            if !is_valid_single_port(entry) {
                return false;
            }
        }
    }
    true
}

fn is_valid_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    true
}

fn is_valid_wg_pubkey(s: &str) -> bool {
    if s.len() != 44 {
        return false;
    }
    if !s.ends_with('=') {
        return false;
    }
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
}

fn is_valid_cidr_list(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    for part in s.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.parse::<IpNet>().is_err() {
            return false;
        }
    }
    true
}

fn is_valid_endpoint_host(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok() || is_valid_domain(s)
}

fn is_valid_diffserv_mode(s: &str) -> bool {
    matches!(s, "besteffort" | "diffserv3" | "diffserv4" | "diffserv8" | "precedence")
}

fn is_safe_text(s: &str) -> bool {
    s.is_empty() || (s.len() <= 160 && s.chars().all(|c| !c.is_control() && !matches!(c, '"' | '\\' | '\'' | ';' | '#' | '{' | '}')))
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn rejects_diffserv_mode_with_injection() {
        let mut cfg = RouterConfig::default();
        cfg.sqm.diffserv_mode = "diffserv4; reboot".into();
        let err = ConfigStore::validate(&cfg).unwrap_err();
        assert!(
            err.to_string().contains("diffserv_mode"),
            "expected diffserv_mode error, got: {}",
            err
        );
    }

    #[test]
    fn rejects_rule_name_with_backslash() {
        let mut cfg = RouterConfig::default();
        cfg.firewall_rules[0].name = "Bad\\Rule".into();
        let err = ConfigStore::validate(&cfg).unwrap_err();
        assert!(
            err.to_string().contains("rule name"),
            "expected rule name error, got: {}",
            err
        );
    }

    #[test]
    fn rejects_iface_name_with_quote() {
        let mut cfg = RouterConfig::default();
        cfg.interfaces[0].name = "eth0\"x".into();
        let err = ConfigStore::validate(&cfg).unwrap_err();
        assert!(
            err.to_string().contains("interface name"),
            "expected interface name error, got: {}",
            err
        );
    }

    #[test]
    fn accepts_default_config() {
        let cfg = RouterConfig::default();
        assert!(ConfigStore::validate(&cfg).is_ok());
    }
}


// ── Extended Validation & Compilers (Daily-Driver Web UI Features) ────────────

pub fn is_valid_mac(s: &str) -> bool {
    if s.len() != 17 {
        return false;
    }
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn is_valid_dscp(s: &str) -> bool {
    matches!(s, "EF" | "CS4" | "AF21" | "CS1")
}

fn is_valid_timezone(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && !s.starts_with('/')
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '+' | '.' | '-'))
}

fn is_valid_ssh_key(s: &str) -> bool {
    if s.is_empty() || s.len() > 1024 || s.chars().any(|c| c.is_control()) {
        return false;
    }
    s.starts_with("ssh-ed25519 ")
        || s.starts_with("ssh-rsa ")
        || s.starts_with("ecdsa-sha2-nistp256 ")
        || s.starts_with("sk-ssh-ed25519@openssh.com ")
}

fn is_valid_proto_triple(s: &str) -> bool {
    matches!(s, "tcp" | "udp" | "tcp+udp")
}

pub fn validate_extended_config(candidate: &RouterConfig) -> Result<(), ConfigError> {
    if candidate.port_forwards.len() > 256 {
        return Err(ConfigError::Validation("port_forwards exceeds maximum of 256 entries".into()));
    }
    for pf in &candidate.port_forwards {
        if !is_safe_label(&pf.id) || !is_safe_label(&pf.name) || !is_safe_text(&pf.comment) {
            return Err(ConfigError::Validation(format!("port_forward '{}' has invalid id/name/comment", pf.id)));
        }
        if !is_valid_proto_triple(&pf.proto) {
            return Err(ConfigError::Validation(format!("port_forward '{}' proto '{}' must be tcp|udp|tcp+udp", pf.id, pf.proto)));
        }
        if !is_valid_port_spec(&pf.wan_port) || !is_valid_port_spec(&pf.dst_port) {
            return Err(ConfigError::Validation(format!("port_forward '{}' has invalid port spec", pf.id)));
        }
        if pf.dst_ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(ConfigError::Validation(format!("port_forward '{}' dst_ip '{}' must be a valid IPv4 address", pf.id, pf.dst_ip)));
        }
    }

    if candidate.dhcp_reservations.len() > 512 {
        return Err(ConfigError::Validation("dhcp_reservations exceeds maximum of 512 entries".into()));
    }
    for res in &candidate.dhcp_reservations {
        if !is_safe_label(&res.id) || !is_safe_text(&res.comment) {
            return Err(ConfigError::Validation(format!("dhcp_reservation '{}' has invalid id/comment", res.id)));
        }
        if !is_valid_mac(&res.mac) {
            return Err(ConfigError::Validation(format!("dhcp_reservation '{}' mac '{}' is not valid XX:XX:XX:XX:XX:XX", res.id, res.mac)));
        }
        if res.ip.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(ConfigError::Validation(format!("dhcp_reservation '{}' ip '{}' must be a valid IPv4 address", res.id, res.ip)));
        }
        if !res.hostname.is_empty() && !is_valid_domain(&res.hostname) {
            return Err(ConfigError::Validation(format!("dhcp_reservation '{}' hostname '{}' is not a valid domain", res.id, res.hostname)));
        }
    }

    if candidate.dns_overrides.len() > 512 {
        return Err(ConfigError::Validation("dns_overrides exceeds maximum of 512 entries".into()));
    }
    for ovr in &candidate.dns_overrides {
        if !is_safe_label(&ovr.id) || !is_safe_text(&ovr.comment) {
            return Err(ConfigError::Validation(format!("dns_override '{}' has invalid id/comment", ovr.id)));
        }
        if !is_valid_domain(&ovr.hostname) {
            return Err(ConfigError::Validation(format!("dns_override '{}' hostname '{}' is not a valid domain", ovr.id, ovr.hostname)));
        }
        if ovr.ip.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Validation(format!("dns_override '{}' ip '{}' is not a valid IP address", ovr.id, ovr.ip)));
        }
    }

    if candidate.static_routes.len() > 256 {
        return Err(ConfigError::Validation("static_routes exceeds maximum of 256 entries".into()));
    }
    for route in &candidate.static_routes {
        if !is_safe_label(&route.id) || !is_safe_text(&route.comment) {
            return Err(ConfigError::Validation(format!("static_route '{}' has invalid id/comment", route.id)));
        }
        route.destination.parse::<IpNet>().map_err(|e| {
            ConfigError::Validation(format!("static_route '{}' invalid destination '{}': {}", route.id, route.destination, e))
        })?;
        if route.gateway.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Validation(format!("static_route '{}' invalid gateway '{}'", route.id, route.gateway)));
        }
        if let Some(ref iface) = route.interface {
            if !iface.is_empty() && !is_valid_iface(iface) {
                return Err(ConfigError::Validation(format!("static_route '{}' invalid interface '{}'", route.id, iface)));
            }
        }
    }

    if candidate.device_aliases.len() > 1024 {
        return Err(ConfigError::Validation("device_aliases exceeds maximum of 1024 entries".into()));
    }
    for alias in &candidate.device_aliases {
        if alias.ip.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Validation(format!("device_alias invalid IP '{}'", alias.ip)));
        }
        if !is_safe_label(&alias.name) || !is_safe_text(&alias.icon) || !is_safe_text(&alias.notes) {
            return Err(ConfigError::Validation(format!("device_alias '{}' has invalid name/icon/notes", alias.ip)));
        }
        if let Some(ref dscp) = alias.qos_dscp {
            if !is_valid_dscp(dscp) {
                return Err(ConfigError::Validation(format!("device_alias '{}' qos_dscp '{}' must be EF|CS4|AF21|CS1", alias.ip, dscp)));
            }
        }
    }

    if candidate.custom_qos_rules.len() > 256 {
        return Err(ConfigError::Validation("custom_qos_rules exceeds maximum of 256 entries".into()));
    }
    for rule in &candidate.custom_qos_rules {
        if !is_safe_label(&rule.id) || !is_safe_label(&rule.name) {
            return Err(ConfigError::Validation(format!("custom_qos_rule '{}' has invalid id/name", rule.id)));
        }
        if !is_valid_proto_triple(&rule.proto) {
            return Err(ConfigError::Validation(format!("custom_qos_rule '{}' proto '{}' must be tcp|udp|tcp+udp", rule.id, rule.proto)));
        }
        if !is_valid_dscp(&rule.dscp) {
            return Err(ConfigError::Validation(format!("custom_qos_rule '{}' dscp '{}' must be EF|CS4|AF21|CS1", rule.id, rule.dscp)));
        }
        if let Some(ref port) = rule.dst_port {
            if !port.is_empty() && !is_valid_port_spec(port) {
                return Err(ConfigError::Validation(format!("custom_qos_rule '{}' invalid dst_port '{}'", rule.id, port)));
            }
        }
        if let Some(ref src) = rule.src_ip {
            if !src.is_empty() && src.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(ConfigError::Validation(format!("custom_qos_rule '{}' invalid src_ip '{}'", rule.id, src)));
            }
        }
    }

    let sys = &candidate.system_settings;
    if !is_valid_timezone(&sys.timezone) {
        return Err(ConfigError::Validation(format!("system_settings.timezone '{}' is invalid", sys.timezone)));
    }
    if sys.ntp_servers.len() > 8 {
        return Err(ConfigError::Validation("system_settings.ntp_servers exceeds maximum of 8 entries".into()));
    }
    for ntp in &sys.ntp_servers {
        if !is_valid_domain(ntp) && ntp.parse::<std::net::IpAddr>().is_err() {
            return Err(ConfigError::Validation(format!("system_settings.ntp_servers '{}' is not a valid domain or IP", ntp)));
        }
    }
    if sys.ssh_authorized_keys.len() > 32 {
        return Err(ConfigError::Validation("system_settings.ssh_authorized_keys exceeds maximum of 32 entries".into()));
    }
    for key in &sys.ssh_authorized_keys {
        if !is_valid_ssh_key(key) {
            return Err(ConfigError::Validation("system_settings.ssh_authorized_keys contains an invalid SSH public key".into()));
        }
    }
    Ok(())
}

/// Returns `(dnat_prerouting, forward_accept, hairpin_postrouting)` nftables snippets for enabled port forwards.
pub fn compile_port_forwards_nft(cfg: &RouterConfig) -> (String, String, String) {
    let wan_list = collect_wan_ifaces(cfg);
    let wan_ifaces = format_iface_set(&wan_list);
    let mut dnat = String::new();
    let mut forward = String::new();
    let mut hairpin_post = String::new();

    for pf in cfg.port_forwards.iter().filter(|p| p.enabled) {
        let protos: &[&str] = match pf.proto.as_str() {
            "udp" => &["udp"],
            "tcp+udp" => &["tcp", "udp"],
            _ => &["tcp"],
        };
        let target = if pf.dst_port == pf.wan_port && pf.dst_port.contains('-') {
            pf.dst_ip.clone()
        } else {
            format!("{}:{}", pf.dst_ip, pf.dst_port)
        };
        let label = pf.name.replace('"', "'");
        let wan_port_nft = format_nft_port_spec(&pf.wan_port);
        let dst_port_nft = format_nft_port_spec(&pf.dst_port);
        for proto in protos {
            dnat.push_str(&format!(
                "        iifname {} {} dport {} dnat to {} comment \"PF: {}\"\n",
                wan_ifaces, proto, wan_port_nft, target, label
            ));
            forward.push_str(&format!(
                "        iifname {} ip daddr {} {} dport {} ct state new accept comment \"PF: {}\"\n",
                wan_ifaces, pf.dst_ip, proto, dst_port_nft, label
            ));
            if pf.hairpin_nat {
                hairpin_post.push_str(&format!(
                    "        iifname \"br-lan\" oifname \"br-lan\" ip daddr {} {} dport {} masquerade comment \"Hairpin: {}\"\n",
                    pf.dst_ip, proto, dst_port_nft, label
                ));
            }
        }
    }
    (dnat, forward, hairpin_post)
}

/// Generates `table inet malachite_custom_qos` mangle postrouting rules for custom QoS rules & device pins.
pub fn compile_custom_qos_nft(cfg: &RouterConfig) -> String {
    let mut rules = String::new();
    for rule in cfg.custom_qos_rules.iter().filter(|r| r.enabled) {
        let dscp_val = rule.dscp.to_ascii_lowercase();
        let protos: &[&str] = match rule.proto.as_str() {
            "udp" => &["udp"],
            "tcp+udp" => &["tcp", "udp"],
            _ => &["tcp"],
        };
        let label = rule.name.replace('"', "'");
        for proto in protos {
            let mut line = String::from("        ");
            if let Some(ref src) = rule.src_ip {
                if !src.is_empty() {
                    line.push_str(&format!("ip saddr {} ", src));
                }
            }
            if let Some(ref port) = rule.dst_port {
                if !port.is_empty() {
                    line.push_str(&format!("{} dport {} ", proto, format_nft_port_spec(port)));
                } else {
                    line.push_str(&format!("meta l4proto {} ", proto));
                }
            } else {
                line.push_str(&format!("meta l4proto {} ", proto));
            }
            line.push_str(&format!("ip dscp set {} comment \"QoS: {}\"\n", dscp_val, label));
            rules.push_str(&line);
        }
    }
    for alias in &cfg.device_aliases {
        if let Some(ref dscp) = alias.qos_dscp {
            if alias.ip.parse::<std::net::Ipv4Addr>().is_ok() {
                let dscp_val = dscp.to_ascii_lowercase();
                let label = alias.name.replace('"', "'");
                rules.push_str(&format!(
                    "        ip saddr {} ip dscp set {} comment \"Device QoS: {}\"\n",
                    alias.ip, dscp_val, label
                ));
                rules.push_str(&format!(
                    "        ip daddr {} ip dscp set {} comment \"Device QoS: {}\"\n",
                    alias.ip, dscp_val, label
                ));
            }
        }
    }
    if rules.is_empty() {
        return String::new();
    }
    format!(
        "table inet malachite_custom_qos {{\n    chain postrouting {{\n        type filter hook postrouting priority mangle; policy accept;\n{}    }}\n}}\n",
        rules
    )
}

/// Generates Unbound `server:` `local-data` and `local-zone` overrides.
pub fn compile_unbound_overrides(cfg: &RouterConfig) -> String {
    let mut out = String::from("# Unbound DNS overrides generated by Malachite OS\nserver:\n");
    for ovr in &cfg.dns_overrides {
        let rtype = if ovr.ip.contains(':') { "AAAA" } else { "A" };
        out.push_str(&format!("    local-data: \"{} {} {}\"\n", ovr.hostname, rtype, ovr.ip));
    }
    let allowed: std::collections::HashSet<&str> = cfg
        .dns_shield
        .custom_allowed_domains
        .iter()
        .map(String::as_str)
        .collect();
    for domain in &cfg.dns_shield.custom_blocked_domains {
        if !allowed.contains(domain.as_str()) {
            out.push_str(&format!("    local-zone: \"{}.\" always_nxdomain\n", domain));
        }
    }
    for domain in &cfg.dns_shield.custom_allowed_domains {
        out.push_str(&format!("    local-zone: \"{}.\" always_transparent\n", domain));
    }
    out
}

/// Generates dnsmasq `dhcp-host` static reservation lines.
pub fn compile_dnsmasq_reservations(cfg: &RouterConfig) -> String {
    let mut out = String::from("# DHCP static reservations generated by Malachite OS\n");
    for res in &cfg.dhcp_reservations {
        if res.hostname.is_empty() {
            out.push_str(&format!("dhcp-host={},{}\n", res.mac, res.ip));
        } else {
            out.push_str(&format!("dhcp-host={},{},{}\n", res.mac, res.ip, res.hostname));
        }
    }
    out
}

#[cfg(test)]
mod extended_config_tests {
    use super::*;

    #[test]
    fn deserializes_legacy_config_without_new_fields() {
        let mut val = serde_json::to_value(RouterConfig::default()).unwrap();
        let obj = val.as_object_mut().unwrap();
        for key in [
            "port_forwards",
            "dhcp_reservations",
            "dns_overrides",
            "static_routes",
            "device_aliases",
            "custom_qos_rules",
            "system_settings",
        ] {
            obj.remove(key);
        }
        let parsed: RouterConfig = serde_json::from_value(val).unwrap();
        assert!(ConfigStore::validate(&parsed).is_ok());
        assert_eq!(parsed.system_settings.timezone, "UTC");
        assert_eq!(parsed.wireguard.mtu, 1420);
    }

    #[test]
    fn compiles_port_forwards_custom_qos_unbound_and_dnsmasq() {
        let mut cfg = RouterConfig::default();
        cfg.port_forwards.push(PortForwardRule {
            id: "pf-1".into(),
            name: "Minecraft".into(),
            enabled: true,
            proto: "tcp+udp".into(),
            wan_port: "25565".into(),
            dst_ip: "192.168.1.50".into(),
            dst_port: "25565".into(),
            hairpin_nat: true,
            comment: "Game server".into(),
        });
        cfg.custom_qos_rules.push(CustomQosRule {
            id: "qos-1".into(),
            name: "Game UDP".into(),
            enabled: true,
            proto: "udp".into(),
            dst_port: Some("27015".into()),
            src_ip: Some("192.168.1.100".into()),
            dscp: "CS4".into(),
        });
        cfg.dns_overrides.push(DnsHostOverride {
            id: "dns-1".into(),
            hostname: "nas.lan".into(),
            ip: "192.168.1.20".into(),
            comment: "Synology".into(),
        });
        cfg.dhcp_reservations.push(DhcpReservation {
            id: "dhcp-1".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ip: "192.168.1.20".into(),
            hostname: "nas".into(),
            comment: "".into(),
        });
        assert!(ConfigStore::validate(&cfg).is_ok());
        let nft = compile_nftables(&cfg);
        assert!(nft.contains("tcp dport 25565 dnat to 192.168.1.50:25565"));
        assert!(nft.contains("udp dport 25565 dnat to 192.168.1.50:25565"));
        assert!(nft.contains("table inet malachite_custom_qos"));
        assert!(nft.contains("ip saddr 192.168.1.100 udp dport 27015 ip dscp set cs4"));
        let ub = compile_unbound_overrides(&cfg);
        assert!(ub.contains("local-data: \"nas.lan A 192.168.1.20\""));
        let dm = compile_dnsmasq_reservations(&cfg);
        assert!(dm.contains("dhcp-host=aa:bb:cc:dd:ee:ff,192.168.1.20,nas"));
    }

    #[test]
    fn rejects_injection_in_ssh_keys_mac_and_dscp() {
        let mut cfg = RouterConfig::default();
        cfg.system_settings.ssh_authorized_keys.push("ssh-ed25519 AAAAC3\ncommand=\"id\"".into());
        assert!(ConfigStore::validate(&cfg).is_err());

        let mut cfg2 = RouterConfig::default();
        cfg2.dhcp_reservations.push(DhcpReservation {
            id: "d1".into(),
            mac: "not-a-mac".into(),
            ip: "192.168.1.50".into(),
            hostname: "box".into(),
            comment: "".into(),
        });
        assert!(ConfigStore::validate(&cfg2).is_err());

        let mut cfg3 = RouterConfig::default();
        cfg3.custom_qos_rules.push(CustomQosRule {
            id: "q1".into(),
            name: "Bad".into(),
            enabled: true,
            proto: "udp".into(),
            dst_port: None,
            src_ip: None,
            dscp: "EF; flush ruleset".into(),
        });
        assert!(ConfigStore::validate(&cfg3).is_err());
    }

    #[test]
    fn redacts_and_restores_pppoe_password() {
        let mut cfg = RouterConfig::default();
        cfg.multi_wan.links[0].pppoe_password = Some("s3cr3t-isp-pass".into());
        let red = cfg.redacted();
        assert_eq!(red.multi_wan.links[0].pppoe_password.as_deref(), Some(REDACTED_SECRET));
        let mut roundtrip = red.clone();
        roundtrip.restore_secrets_from(&cfg);
        assert_eq!(roundtrip.multi_wan.links[0].pppoe_password.as_deref(), Some("s3cr3t-isp-pass"));
    }
}
