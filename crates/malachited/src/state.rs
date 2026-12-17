use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use malachite_common::XdpStats;
use malachite_config::{ConfigStore, PendingCommit, RouterConfig};
use malachite_qos::{MlQosEngine, QosFeatureInput};
use malachite_ml::{
    ActiveMitigation, AdaptiveDefenseEngine, DefenseAction, DeviceProfile, FlowAssessment,
    FlowObservation,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, RwLock};

use crate::{auth::AuthManager, storage::StateStore};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThroughputPoint {
    pub timestamp: DateTime<Utc>,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub flows_per_sec: u32,
    pub xdp_drops: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppBreakdownItem {
    pub app: String,
    pub category: String,
    pub bytes: u64,
    pub flows: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTriageVerdict {
    pub timestamp: DateTime<Utc>,
    pub flow_id: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub category: String,
    pub score: f64,
    pub model: String,
    pub verdict: String,
    pub action: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewSnapshot {
    pub hostname: String,
    pub uptime_secs: u64,
    pub dataplane_mode: String,
    pub config_revision: u64,
    pub pending_commit: Option<PendingCommit>,
    pub xdp_stats: XdpStats,
    pub throughput_history: Vec<ThroughputPoint>,
    pub app_breakdown: Vec<AppBreakdownItem>,
    pub total_devices: usize,
    pub quarantined_devices: usize,
    pub active_mitigations_count: usize,
    pub threat_posture: String,
    pub autonomy_mode: String,
    pub wan_rtt_ms: f64,
    pub wan_baseline_rtt_ms: f64,
    pub wan_bloat_ms: f64,
    pub ai_triage_count: usize,
    pub cpu_temp_c: Option<f64>,
    pub xdp_native_active: bool,
    pub enabled_modules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryPush {
    pub overview: OverviewSnapshot,
    pub recent_flows: Vec<FlowAssessment>,
    pub devices: Vec<DeviceProfile>,
    pub threats: Vec<FlowAssessment>,
    pub mitigations: Vec<ActiveMitigation>,
    pub ai_triage_verdicts: Vec<AiTriageVerdict>,
}

pub struct RuntimeState {
    pub started_at: DateTime<Utc>,
    pub dataplane_mode: String,
    pub ebpf_loaded: bool,
    pub apply_kernel: bool,
    pub dev_sim: bool,
    pub wan1_outage_simulated: bool,
    pub prev_wan_counters: Option<(u64, u64)>,
    pub state_dir: std::path::PathBuf,
    pub auth: AuthManager,
    pub qos: MlQosEngine,
    pub store: StateStore,
    pub engine: AdaptiveDefenseEngine,
    pub config_store: ConfigStore,
    pub tls: crate::tls::TlsManager,
    /// Optional shutdown handle for the LAN display telemetry HTTP server.
    pub display_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    /// Explicit CLI `--display-listen` override, if configured.
    pub display_listen_override: Option<std::net::SocketAddr>,
    /// Optional test override for the `unbound-control` binary path.
    pub unbound_control_bin: Option<std::path::PathBuf>,
    /// Unconfirmed AI nftables change awaiting operator confirmation (auto-reverts after 60s).
    pub pending_nft_revert: Option<PendingNftRevert>,
    /// Candidate revision rolled back on startup, cleared from SQLite once startup kernel apply succeeds.
    pub startup_rolled_back_rev: Option<u64>,
    pub recent_flows: VecDeque<FlowAssessment>,
    pub throughput_history: VecDeque<ThroughputPoint>,
    pub app_stats: HashMap<String, (String, u64, u64)>, // app -> (category, bytes, flows)
    pub xdp_stats: XdpStats,
    pub dns_queries_total: u64,
    pub dns_queries_blocked: u64,
    pub ai_sinkholed_domains: VecDeque<(DateTime<Utc>, String, String)>, // (ts, domain, reason)
    pub ai_triage_verdicts: VecDeque<AiTriageVerdict>,
    pub triaged_flow_ids: VecDeque<String>,
    pub wan_rtt_ms: f64,
    pub wan_baseline_rtt_ms: f64,
    pub wan_bloat_ms: f64,
    pub cpu_temp_c: Option<f64>,
    pub kernel_poll_tick: u64,
    pub tick_rx_bytes: u64,
    pub tick_tx_bytes: u64,
    pub tick_flows: u32,
    pub tick_drops: u64,
}

impl RuntimeState {
    pub fn new(
        dataplane_mode: String,
        state_dir: &Path,
        ebpf_loaded: bool,
        apply_kernel: bool,
        dev_sim: bool,
    ) -> Self {
        let store = StateStore::open(state_dir);

        // Rehydrate persisted config revisions across reboots (falling back to bootstrap defaults).
        // If an unconfirmed commit-confirm transaction was active before restart, roll it back.
        let mut saved_revs = store.load_config_revisions().unwrap_or_default();
        let mut startup_rolled_back_rev = None;
        if let Ok(Some(pending)) = store.load_pending_confirm() {
            saved_revs.retain(|r| r.revision != pending.candidate_revision);
            if !apply_kernel {
                let _ = store.delete_config_revision(pending.candidate_revision);
                let _ = store.clear_pending_confirm();
            } else {
                startup_rolled_back_rev = Some(pending.candidate_revision);
            }
            store.record_audit(
                "system",
                "commit_confirm_startup_rollback",
                &format!("rev#{}", pending.candidate_revision),
                &format!(
                    "Unconfirmed commit revision #{} rolled back to #{} across restart",
                    pending.candidate_revision, pending.previous_revision
                ),
            );
        }
        let config_store = if saved_revs.is_empty() {
            let mut initial = RouterConfig::default();
            if !dev_sim {
                // Safe production default on bare metal: ObserveOnly until operator opts into Assisted/Autonomous
                initial.defense_policy.autonomy_mode = malachite_ml::AutonomyMode::ObserveOnly;
                if initial.wireguard.server_private_key.is_empty() {
                    let (priv_k, pub_k) = malachite_config::wireguard::generate_wireguard_keypair();
                    initial.wireguard.server_private_key = priv_k;
                    initial.wireguard.server_public_key = pub_k;
                }
                if let Some(detected_wan) = crate::dataplane::detected_physical_wan_iface() {
                    for iface in &mut initial.interfaces {
                        if iface.role == malachite_config::InterfaceRole::Wan && iface.name == "wan0" {
                            iface.name = detected_wan.clone();
                        }
                    }
                    if let Some(link0) = initial.multi_wan.links.first_mut() {
                        if link0.interface == "wan0" {
                            link0.interface = detected_wan.clone();
                        }
                    }
                    if initial.sqm.wan_interface == "wan0" {
                        initial.sqm.wan_interface = detected_wan;
                    }
                }
            }
            let cs = ConfigStore::new(initial);
            if let Some(latest) = cs.history().first() {
                let _ = store.save_config_revision(latest);
            }
            cs
        } else {
            ConfigStore::from_revisions(saved_revs)
        };

        let cfg = config_store.current().clone();
        store.record_audit(
            "system",
            "boot",
            &cfg.hostname,
            &format!(
                "Malachite OS v{} started ({}, apply_kernel={}, rev=#{}, db={})",
                env!("CARGO_PKG_VERSION"),
                dataplane_mode,
                apply_kernel,
                config_store.current_revision(),
                store.db_path()
            ),
        );
        let mut policy = cfg.defense_policy.clone();
        if !dev_sim {
            // Auto-protect every local host & WAN IPv4 address + configured AP host so infra can never self-quarantine
            for ip in discover_local_ipv4_addrs() {
                if !policy.protected_ips.contains(&ip) {
                    policy.protected_ips.push(ip);
                }
            }
            if cfg.modules.wireless_ap.enabled {
                if let Ok(url) = reqwest::Url::parse(&cfg.modules.wireless_ap.stats_url) {
                    if let Some(host) = url.host_str() {
                        if host.parse::<std::net::Ipv4Addr>().is_ok()
                            && !policy.protected_ips.iter().any(|ip| ip == host)
                        {
                            policy.protected_ips.push(host.to_string());
                        }
                    }
                }
            }
        }
        let mut engine = AdaptiveDefenseEngine::new(policy);
        // H3: only admit device profiles from configured LAN/VLAN/OOB/VPN subnets (spoofed RFC1918 ignored).
        engine.set_lan_subnets(&lan_subnets_from_config(&cfg));

        // Rehydrate persisted learned ML device baselines from SQLite WAL.
        // Only seed demo hosts & synthetic QoS sessions when running in --dev-sim mode!
        let saved_devices = store.load_device_profiles().unwrap_or_default();
        const LEGACY_DEMO_HOSTS: &[&str] = &[
            "malachite-gw",
            "admin-workstation",
            "synology-nas",
            "homelab-k8s",
            "livingroom-appletv",
            "garage-tuya-cam",
            "thermostat-hub",
        ];
        if saved_devices.is_empty() {
            if dev_sim {
                engine.upsert_device_metadata("192.168.10.1", "malachite-gw", "Malachite Appliance", "LAN");
                engine.upsert_device_metadata("192.168.10.10", "admin-workstation", "ThinkPad X1", "LAN");
                engine.upsert_device_metadata("192.168.10.20", "synology-nas", "Synology DS923+", "LAN");
                engine.upsert_device_metadata("192.168.10.25", "homelab-k8s", "Minisforum MS-01", "LAN");
                engine.upsert_device_metadata("192.168.10.31", "livingroom-appletv", "Apple TV 4K", "LAN");
                engine.upsert_device_metadata("192.168.30.42", "garage-tuya-cam", "Tuya SmartCam", "IoT");
                engine.upsert_device_metadata("192.168.30.48", "thermostat-hub", "Ecobee", "IoT");
            }
        } else {
            for mut dev in saved_devices {
                if !dev_sim
                    && (malachite_ml::is_router_self_ip(&dev.ip)
                        || LEGACY_DEMO_HOSTS.contains(&dev.hostname.as_str()))
                {
                    continue;
                }
                if !dev_sim
                    && (dev.hostname.starts_with("host-")
                        || dev.hostname.starts_with("lan-")
                        || dev.hostname.starts_with("iot-"))
                {
                    let (host, vendor, zone) = malachite_ml::resolve_known_lan_device(&dev.ip);
                    dev.hostname = host;
                    dev.vendor = vendor;
                    dev.zone = zone;
                }
                engine.restore_device_profile(dev);
            }
        }
        // Re-apply persisted custom device aliases onto live device profiles
        for alias in &cfg.device_aliases {
            let (vendor, zone) = engine
                .get_device(&alias.ip)
                .map(|d| (d.vendor.clone(), d.zone.clone()))
                .unwrap_or_else(|| ("LAN Host".into(), "LAN".into()));
            engine.upsert_device_metadata(&alias.ip, &alias.name, &vendor, &zone);
        }

        let tls = crate::tls::TlsManager::new(state_dir, cfg.system_settings.tls_enabled);

        let mut qos = MlQosEngine::new(cfg.sqm.download_mbps, cfg.sqm.upload_mbps);
        if dev_sim {
            qos.classify_and_track(QosFeatureInput {
                flow_key: "192.168.10.10->66.22.244.12:50004".into(),
                src_ip: "192.168.10.10".into(),
                dst_ip: "66.22.244.12".into(),
                dst_port: 50004,
                proto: "UDP".into(),
                app_hint: "Discord Voice (Opus 50pps)".into(),
                bytes_out: 3_400,
                bytes_in: 3_800,
                packets: 50,
                pps: 50.0,
                iat_jitter_ms: 0.42,
            });
            qos.classify_and_track(QosFeatureInput {
                flow_key: "192.168.10.10->162.249.72.1:57123".into(),
                src_ip: "192.168.10.10".into(),
                dst_ip: "162.249.72.1".into(),
                dst_port: 57123,
                proto: "UDP".into(),
                app_hint: "Valorant / CS2 128Hz Match".into(),
                bytes_out: 7_200,
                bytes_in: 9_800,
                packets: 128,
                pps: 128.0,
                iat_jitter_ms: 0.36,
            });
        }

        let enforce_auth = !dev_sim
            || std::env::var("MALACHITE_ENFORCE_AUTH")
                .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
                .unwrap_or(false);
        let auth = if dev_sim {
            AuthManager::new(enforce_auth)
        } else {
            AuthManager::new_with_state_dir(enforce_auth, Some(state_dir))
        };

        let wan_iface = crate::dataplane::primary_wan_iface(&cfg);
        Self {
            started_at: Utc::now(),
            dataplane_mode,
            ebpf_loaded,
            apply_kernel,
            dev_sim,
            wan1_outage_simulated: false,
            prev_wan_counters: read_active_wan_bytes(&wan_iface),
            state_dir: state_dir.to_path_buf(),
            auth,
            qos,
            store,
            engine,
            config_store,
            tls,
            display_shutdown: None,
            display_listen_override: None,
            unbound_control_bin: None,
            pending_nft_revert: None,
            startup_rolled_back_rev,
            recent_flows: VecDeque::with_capacity(200),
            throughput_history: VecDeque::with_capacity(60),
            app_stats: HashMap::new(),
            xdp_stats: XdpStats::default(),
            dns_queries_total: 0,
            dns_queries_blocked: 0,
            ai_sinkholed_domains: VecDeque::with_capacity(64),
            ai_triage_verdicts: VecDeque::with_capacity(24),
            triaged_flow_ids: VecDeque::with_capacity(64),
            wan_rtt_ms: 0.0,
            wan_baseline_rtt_ms: 0.0,
            wan_bloat_ms: 0.0,
            cpu_temp_c: crate::dataplane::read_cpu_temp_c(),
            kernel_poll_tick: 0,
            tick_rx_bytes: 0,
            tick_tx_bytes: 0,
            tick_flows: 0,
            tick_drops: 0,
        }
    }

    /// Auto-revert an unconfirmed AI nftables change once its 60s confirm window expires.
    pub fn check_nft_revert_timeout(&mut self, now: DateTime<Utc>) -> bool {
        let expired = matches!(&self.pending_nft_revert, Some(p) if now >= p.deadline);
        if !expired {
            return false;
        }
        let pending = self.pending_nft_revert.take().unwrap();
        let mut res = crate::dataplane::apply_nftables_atomic(&format!("flush ruleset\n{}", pending.snapshot));
        if !res.applied {
            // Fallback: at minimum restore Malachite's compiled policy so management access returns.
            let live = crate::dataplane::live_iface_names();
            let nft = malachite_config::compile_nftables_for_host(
                self.config_store.current(),
                Some(&live),
            );
            res = crate::dataplane::apply_nftables_atomic(&nft);
        }
        self.store.record_audit(
            "system",
            "ai_nft_auto_revert",
            if res.applied { "reverted" } else { "revert_failed" },
            &format!("{} | change: {}", res.message, pending.snippet_preview),
        );
        true
    }

    /// Apply a newly committed config to the kernel (`--apply-kernel`). If nftables fails,
    /// immediately roll back `config_store` without persisting the broken revision to SQLite.
    pub fn finalize_nft_commit(
        &mut self,
        pending: Option<&PendingCommit>,
    ) -> Result<String, String> {
        let live = crate::dataplane::live_iface_names();
        let nft = malachite_config::compile_nftables_for_host(
            self.config_store.current(),
            Some(&live),
        );
        if self.apply_kernel {
            let res = crate::dataplane::apply_nftables_atomic(&nft);
            if !res.applied {
                let _ = self.config_store.rollback();
                self.sync_engine_policy_from_config();
                return Err(res.message);
            }
        }
        self.sync_engine_policy_from_config();
        if let Some(latest) = self.config_store.history().first() {
            let _ = self.store.save_config_revision(latest);
        }
        if let Some(p) = pending {
            let _ = self.store.save_pending_confirm(
                p.previous_revision,
                p.new_revision,
                p.expires_at,
            );
        }
        Ok(nft)
    }

    /// Roll back the latest config revision across memory, SQLite, and live kernel policy.
    /// When `--apply-kernel` is enabled, kernel application must succeed BEFORE popping the
    /// candidate revision from memory and SQLite so failed rollbacks remain inspectable/recoverable.
    pub fn apply_rollback_and_sync(&mut self) -> Result<u64, String> {
        let hist = self.config_store.history();
        let prev = hist
            .get(1)
            .cloned()
            .ok_or_else(|| malachite_config::ConfigError::NoPreviousRevision.to_string())?;
        let popped_rev = self.config_store.current_revision();
        if self.apply_kernel {
            crate::dataplane::apply_active_config_to_kernel(&prev.config, &self.state_dir)?;
        }
        let prev_rev = self
            .config_store
            .rollback()
            .map_err(|e| e.to_string())?;
        let _ = self.store.delete_config_revision(popped_rev);
        let _ = self.store.clear_pending_confirm();
        self.sync_engine_policy_from_config();
        Ok(prev_rev)
    }

    /// Check `commit-confirm` timer and execute full kernel + SQLite rollback if expired.
    pub fn check_and_apply_confirm_timeout(&mut self, now: DateTime<Utc>) -> Option<u64> {
        let pending = self.config_store.pending_confirm()?;
        if now < pending.expires_at {
            return None;
        }
        match self.apply_rollback_and_sync() {
            Ok(rev) => Some(rev),
            Err(err) => {
                tracing::error!("Automatic commit-confirm kernel rollback failed: {}", err);
                None
            }
        }
    }

    /// Re-apply the active config's defense policy to the ML engine without dropping the
    /// boot-time auto-protected router/AP IPs, and refresh LAN admission subnets.
    pub fn sync_engine_policy_from_config(&mut self) {
        let cfg = self.config_store.current().clone();
        let mut policy = cfg.defense_policy.clone();
        for ip in &self.engine.policy.protected_ips {
            if !policy.protected_ips.contains(ip) {
                policy.protected_ips.push(ip.clone());
            }
        }
        self.engine.policy = policy;
        self.engine.set_lan_subnets(&lan_subnets_from_config(&cfg));
    }

    pub fn ingest_flow(&mut self, obs: FlowObservation) -> FlowAssessment {
        let assessment = self.engine.evaluate_flow(&obs);

        // Live DNS Shield tracking & AI DGA Auto-Sinkhole
        if let Some(q) = &obs.dpi.dns_query {
            self.dns_queries_total += 1;
            let shield = &self.config_store.current().dns_shield;
            let is_custom_blocked = shield
                .custom_blocked_domains
                .iter()
                .any(|d| q.eq_ignore_ascii_case(d) || q.ends_with(&format!(".{}", d)));
            let is_ai_dga = shield.enabled
                && shield.auto_sinkhole_ai_dga
                && matches!(
                    assessment.category,
                    malachite_ml::ThreatCategory::DnsDga | malachite_ml::ThreatCategory::DnsTunneling
                );

            if is_custom_blocked || is_ai_dga {
                self.dns_queries_blocked += 1;
                let reason = if is_ai_dga {
                    format!(
                        "AI DGA Auto-Sinkhole (H={:.2})",
                        obs.dpi.dns_entropy.unwrap_or(0.0)
                    )
                } else {
                    "DNS Shield Blocklist".to_string()
                };
                if !self.ai_sinkholed_domains.iter().any(|(_, d, _)| d == q) {
                    let mut synced = true;
                    if self.apply_kernel {
                        let mut all_domains: Vec<String> = self
                            .ai_sinkholed_domains
                            .iter()
                            .map(|(_, d, _)| d.clone())
                            .collect();
                        all_domains.insert(0, q.clone());
                        all_domains.truncate(64);
                        if let Err(err) = crate::dataplane::sync_dga_sinkhole_unbound(q, &all_domains) {
                            tracing::warn!(
                                "DGA Unbound sinkhole sync failed for {} (will retry on next query): {}",
                                q,
                                err
                            );
                            synced = false;
                        }
                    }
                    if synced {
                        self.ai_sinkholed_domains.push_front((Utc::now(), q.clone(), reason.clone()));
                        while self.ai_sinkholed_domains.len() > 64 {
                            self.ai_sinkholed_domains.pop_back();
                        }
                        self.store.record_audit("malachite-ml", "dns_sinkhole", q, &reason);
                    }
                }
            }
        }

        self.xdp_stats.rx_packets += obs.packets;
        self.xdp_stats.rx_bytes += obs.bytes_in + obs.bytes_out;
        match assessment.action {
            DefenseAction::XdpDrop => {
                self.xdp_stats.dropped_blocklist += obs.packets;
                self.tick_drops += obs.packets;
                if self.apply_kernel && !malachite_ml::is_private_ip(&obs.dst_ip) {
                    let _ = crate::dataplane::enforce_kernel_mitigation(&obs.dst_ip, false, Some(900));
                }
            }
            DefenseAction::Quarantine => {
                self.xdp_stats.dropped_quarantine += obs.packets;
                self.tick_drops += obs.packets;
                if self.apply_kernel {
                    let _ = crate::dataplane::enforce_kernel_mitigation(&obs.src_ip, true, Some(900));
                }
            }
            DefenseAction::Throttle => {
                self.xdp_stats.dropped_ratelimit += (obs.packets / 2).max(1);
                self.tick_drops += (obs.packets / 2).max(1);
                if self.apply_kernel {
                    let _ = crate::dataplane::enforce_kernel_throttle(&obs.src_ip, 600);
                }
            }
            _ => {
                self.xdp_stats.passed_packets += obs.packets;
            }
        }

        self.tick_rx_bytes += obs.bytes_in;
        self.tick_tx_bytes += obs.bytes_out;
        self.tick_flows += 1;

        // Live Real-Time ML Gaming & Voice QoS Classification + Dynamic Kernel DSCP EF Promotion
        if !self.dev_sim
            && malachite_ml::is_private_ip(&obs.src_ip)
            && !malachite_ml::is_private_ip(&obs.dst_ip)
            && obs.packets >= 3
        {
            let pps = (obs.packets as f64) * 4.0; // 250ms coalescer window -> packets/sec
            let flow_key = format!("{}:{}:{}", obs.src_ip, obs.proto, obs.dst_port);
            let qflow = self.qos.classify_and_track(QosFeatureInput {
                flow_key,
                src_ip: obs.src_ip.clone(),
                dst_ip: obs.dst_ip.clone(),
                dst_port: obs.dst_port,
                proto: obs.proto.clone(),
                bytes_out: obs.bytes_out,
                bytes_in: obs.bytes_in,
                packets: obs.packets,
                pps,
                iat_jitter_ms: 0.35,
                app_hint: obs.dpi.app_name.clone(),
            });
            if self.apply_kernel
                && obs.proto.eq_ignore_ascii_case("UDP")
                && matches!(
                    qflow.traffic_class,
                    malachite_qos::TrafficClass::CompetitiveGaming
                        | malachite_qos::TrafficClass::RealtimeVoice
                )
            {
                crate::dataplane::promote_qos_voice_flow(&obs.src_ip, obs.dst_port);
            }
        }

        let app_key = if obs.dpi.app_name.is_empty() {
            "Unknown".to_string()
        } else {
            obs.dpi.app_name.clone()
        };
        let cat = obs
            .dpi
            .app_category
            .as_ref()
            .map(|c| format!("{:?}", c))
            .unwrap_or_else(|| "Unknown".into());
        let entry = self.app_stats.entry(app_key).or_insert((cat, 0, 0));
        entry.1 += obs.bytes_in + obs.bytes_out;
        entry.2 += 1;

        // Feed live flow into Real-Time ML QoS classifier for automatic DSCP / CAKE tin steering
        let flow_key = format!("{}->{}:{}", obs.src_ip, obs.dst_ip, obs.dst_port);
        let est_pps = (obs.packets as f64).clamp(1.0, 2000.0);
        let app_hint = obs
            .dpi
            .sni
            .clone()
            .unwrap_or_else(|| obs.dpi.app_name.clone());
        self.qos.classify_and_track(QosFeatureInput {
            flow_key,
            src_ip: obs.src_ip.clone(),
            dst_ip: obs.dst_ip.clone(),
            dst_port: obs.dst_port,
            proto: obs.proto.clone(),
            app_hint,
            bytes_out: obs.bytes_out,
            bytes_in: obs.bytes_in,
            packets: obs.packets,
            pps: est_pps,
            iat_jitter_ms: 0.5,
        });

        self.recent_flows.push_front(assessment.clone());
        while self.recent_flows.len() > 150 {
            self.recent_flows.pop_back();
        }

        assessment
    }

    pub fn record_throughput_tick(&mut self) {
        let wan_iface = crate::dataplane::primary_wan_iface(self.config_store.current());
        let (rx_bytes, tx_bytes) = if !self.dev_sim {
            if let Some((cur_rx, cur_tx)) = read_active_wan_bytes(&wan_iface) {
                let delta = match self.prev_wan_counters {
                    Some((prx, ptx)) => (cur_rx.saturating_sub(prx), cur_tx.saturating_sub(ptx)),
                    None => (0, 0),
                };
                self.prev_wan_counters = Some((cur_rx, cur_tx));
                delta
            } else {
                (self.tick_rx_bytes, self.tick_tx_bytes)
            }
        } else {
            (self.tick_rx_bytes, self.tick_tx_bytes)
        };
        self.kernel_poll_tick = self.kernel_poll_tick.wrapping_add(1);
        if !self.dev_sim && self.kernel_poll_tick % 2 == 0 {
            match crate::dataplane::read_native_xdp_stats() {
                Some(xdp) if xdp.active => {
                    self.ebpf_loaded = true;
                    self.dataplane_mode = format!(
                        "Native eBPF/XDP (active on {}) + nftables + CAKE + Malachite ML",
                        wan_iface
                    );
                    let prev_drops = self.xdp_stats.dropped_blocklist;
                    if xdp.dropped_blocklist > prev_drops {
                        self.tick_drops = self.tick_drops.saturating_add(xdp.dropped_blocklist - prev_drops);
                    }
                    self.xdp_stats.rx_packets = xdp.rx_packets;
                    self.xdp_stats.rx_bytes = xdp.rx_bytes;
                    self.xdp_stats.passed_packets = xdp.passed_packets;
                    self.xdp_stats.dropped_blocklist = xdp.dropped_blocklist;
                }
                _ => {
                    self.ebpf_loaded = false;
                }
            }
        }
        if !self.dev_sim && self.kernel_poll_tick % 5 == 0 {
            self.cpu_temp_c = crate::dataplane::read_cpu_temp_c();
            if self.apply_kernel {
                if let Some((blk_pkts, quar_pkts)) = crate::dataplane::read_kernel_defense_drop_packets() {
                    self.xdp_stats.dropped_quarantine = quar_pkts;
                    if !self.ebpf_loaded {
                        let prev_total = self.xdp_stats.dropped_blocklist + self.xdp_stats.dropped_quarantine;
                        let cur_total = blk_pkts + quar_pkts;
                        if cur_total >= prev_total {
                            self.tick_drops = self.tick_drops.saturating_add(cur_total - prev_total);
                        }
                        self.xdp_stats.dropped_blocklist = blk_pkts;
                    }
                }
            }
        }
        let point = ThroughputPoint {
            timestamp: Utc::now(),
            rx_mbps: ((rx_bytes as f64 * 8.0) / 1_000_000.0 * 100.0).round() / 100.0,
            tx_mbps: ((tx_bytes as f64 * 8.0) / 1_000_000.0 * 100.0).round() / 100.0,
            flows_per_sec: self.tick_flows,
            xdp_drops: self.tick_drops,
        };
        self.throughput_history.push_back(point);
        while self.throughput_history.len() > 60 {
            self.throughput_history.pop_front();
        }
        self.tick_rx_bytes = 0;
        self.tick_tx_bytes = 0;
        self.tick_flows = 0;
        self.tick_drops = 0;
    }

    pub fn build_overview(&mut self) -> OverviewSnapshot {
        let mitigations = self.engine.active_mitigations();
        let devices = self.engine.devices();
        let quarantined_devices = devices.iter().filter(|d| d.quarantined).count();
        let max_risk = devices.iter().map(|d| d.risk_score).fold(0.0_f64, f64::max);

        let threat_posture = if quarantined_devices > 0 || max_risk >= 0.80 {
            "Elevated — Active Automated Defense".to_string()
        } else if max_risk >= 0.50 {
            "Guarded — Anomalies Under Observation".to_string()
        } else {
            "Nominal — All Baselines Healthy".to_string()
        };

        let mut app_breakdown: Vec<AppBreakdownItem> = self
            .app_stats
            .iter()
            .map(|(app, (category, bytes, flows))| AppBreakdownItem {
                app: app.clone(),
                category: category.clone(),
                bytes: *bytes,
                flows: *flows,
            })
            .collect();
        app_breakdown.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        app_breakdown.truncate(8);

        let cfg = self.config_store.current();
        let enabled_modules = crate::modules::list_modules(Some(&self.state_dir), &cfg.modules)
            .modules
            .into_iter()
            .filter(|m| m.enabled)
            .map(|m| m.id)
            .collect();
        OverviewSnapshot {
            hostname: cfg.hostname.clone(),
            uptime_secs: (Utc::now() - self.started_at).num_seconds().max(0) as u64,
            dataplane_mode: self.dataplane_mode.clone(),
            config_revision: self.config_store.current_revision(),
            pending_commit: self.config_store.pending_confirm(),
            xdp_stats: self.xdp_stats,
            throughput_history: self.throughput_history.iter().cloned().collect(),
            app_breakdown,
            total_devices: devices.len(),
            quarantined_devices,
            active_mitigations_count: mitigations.len(),
            threat_posture,
            autonomy_mode: format!("{:?}", self.engine.policy.autonomy_mode),
            wan_rtt_ms: (self.wan_rtt_ms * 100.0).round() / 100.0,
            wan_baseline_rtt_ms: (self.wan_baseline_rtt_ms * 100.0).round() / 100.0,
            wan_bloat_ms: (self.wan_bloat_ms * 100.0).round() / 100.0,
            ai_triage_count: self.ai_triage_verdicts.len(),
            cpu_temp_c: self.cpu_temp_c,
            xdp_native_active: self.ebpf_loaded,
            enabled_modules,
        }
    }

    pub fn build_telemetry_push(&mut self) -> TelemetryPush {
        let overview = self.build_overview();
        let devices = self.engine.devices();
        let threats = self.engine.recent_threats().into_iter().take(40).collect();
        let mitigations = self.engine.active_mitigations();
        let recent_flows = self.recent_flows.iter().take(50).cloned().collect();
        let ai_triage_verdicts = self.ai_triage_verdicts.iter().take(12).cloned().collect();

        TelemetryPush {
            overview,
            recent_flows,
            devices,
            threats,
            mitigations,
            ai_triage_verdicts,
        }
    }
}

pub type SharedState = Arc<RwLock<RuntimeState>>;

fn read_active_wan_bytes(preferred_wan: &str) -> Option<(u64, u64)> {
    // Prefer physical base NIC counters so nftables flowtable fast-path & XDP traffic are fully counted
    // (Linux VLAN sub-interfaces like eth0.201 skip rx_bytes on flowtable-offloaded forwarded packets).
    let physical = preferred_wan.split('.').next().unwrap_or(preferred_wan);
    let mut candidates = Vec::new();
    for c in [physical, preferred_wan, "ppp0"] {
        if !c.is_empty() && !candidates.contains(&c) {
            candidates.push(c);
        }
    }
    for iface in candidates {
        let rx_path = format!("/sys/class/net/{}/statistics/rx_bytes", iface);
        let tx_path = format!("/sys/class/net/{}/statistics/tx_bytes", iface);
        if let (Ok(rx_s), Ok(tx_s)) = (std::fs::read_to_string(&rx_path), std::fs::read_to_string(&tx_path)) {
            if let (Ok(rx), Ok(tx)) = (rx_s.trim().parse::<u64>(), tx_s.trim().parse::<u64>()) {
                if rx > 0 || tx > 0 {
                    return Some((rx, tx));
                }
            }
        }
    }
    None
}

fn discover_local_ipv4_addrs() -> Vec<String> {
    let mut addrs = vec![
        "127.0.0.1".to_string(),
        "192.168.1.1".to_string(),
        "192.168.10.1".to_string(),
        "192.168.99.1".to_string(),
    ];
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(cidr) = line.split_whitespace().nth(3) {
                    if let Some(ip) = cidr.split('/').next() {
                        if !ip.is_empty() && !addrs.iter().any(|x| x == ip) {
                            addrs.push(ip.to_string());
                        }
                    }
                }
            }
        }
    }
    addrs
}

#[derive(Clone)]
pub struct AppContext {
    pub state: SharedState,
    pub tx: broadcast::Sender<TelemetryPush>,
}

#[derive(Clone, Debug)]
pub struct PendingNftRevert {
    pub deadline: DateTime<Utc>,
    pub snapshot: String,
    pub snippet_preview: String,
}

/// Non-WAN interface CIDRs + VLAN gateway CIDRs used for ML device admission control.
pub fn lan_subnets_from_config(cfg: &malachite_config::RouterConfig) -> Vec<String> {
    let mut nets: Vec<String> = cfg
        .interfaces
        .iter()
        .filter(|i| !i.zone.to_ascii_uppercase().starts_with("WAN"))
        .map(|i| i.cidr.clone())
        .collect();
    nets.extend(cfg.vlans.iter().map(|v| v.gateway_cidr.clone()));
    nets.sort();
    nets.dedup();
    nets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_confirm_persisted_rollback_on_restart() {
        let dir = std::env::temp_dir().join(format!("mlc-state-reboot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        {
            let mut st = RuntimeState::new("test".into(), &dir, false, false, true);
            assert_eq!(st.config_store.current_revision(), 1);
            let mut cand = st.config_store.current().clone();
            cand.hostname = "unconfirmed-gw".into();
            let (rev, pending) = st
                .config_store
                .commit(cand, "admin", "Risky change", Some(60))
                .unwrap();
            assert_eq!(rev, 2);
            st.finalize_nft_commit(pending.as_ref()).unwrap();
            assert_eq!(st.config_store.current().hostname, "unconfirmed-gw");
            assert!(st.store.load_pending_confirm().unwrap().is_some());
        }

        // Simulate daemon restart while pending_confirm was still active
        let st2 = RuntimeState::new("test".into(), &dir, false, false, true);
        assert_eq!(st2.config_store.current_revision(), 1);
        assert_eq!(st2.config_store.current().hostname, "malachite-gw");
        assert!(st2.store.load_pending_confirm().unwrap().is_none());
        assert_eq!(st2.store.load_config_revisions().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
