mod api;
mod auth;
mod capture;
mod dataplane;
mod diagnostics;
mod features_api;
mod modules;
mod screen;
mod simulator;
mod state;
mod storage;
mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use tokio::sync::{broadcast, RwLock};
use tracing::{info, warn};

use crate::simulator::{generate_benign_flows, trigger_attack_scenario};
use crate::state::{AppContext, RuntimeState};

#[derive(Parser, Debug)]
#[command(
    name = "malachited",
    version,
    about = "MalachiteRouter Unified Control Plane, Live DPI & Adaptive ML Defense Daemon"
)]
struct Cli {
    /// Listen address for the REST API, WebSocket telemetry stream, and Web UI.
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,

    /// Run live dev/simulation traffic & attack generator (no root/eBPF privileges required).
    #[arg(long, default_value_t = false)]
    dev_sim: bool,

    /// Persistent state directory for config snapshots and ML profiles.
    #[arg(long, default_value = "/var/lib/malachite")]
    state_dir: PathBuf,

    /// Optional directory containing built static Web UI assets (`web/dist`).
    #[arg(long)]
    web_dir: Option<PathBuf>,

    /// Path to compiled Aya eBPF XDP bytecode object (production appliance mode).
    #[arg(long)]
    ebpf_obj: Option<PathBuf>,

    /// Optional Linux network interface(s) to sniff live via AF_PACKET (e.g. --capture-iface enp1s0f0).
    #[arg(long)]
    capture_iface: Vec<String>,

    /// Automatically detect and attach AF_PACKET wire capture on all Native-XDP physical NICs (bare-metal mode).
    #[arg(long, default_value_t = false)]
    auto_capture: bool,

    /// Enforce compiled nftables, kernel defense sets, and CAKE SQM directly in the Linux kernel (requires CAP_NET_ADMIN).
    #[arg(long, default_value_t = false)]
    apply_kernel: bool,

    /// Optional LAN-only plain HTTP address for hardware display telemetry (/api/display, e.g. 0.0.0.0:8088).
    #[arg(long, alias = "screen-listen")]
    display_listen: Option<SocketAddr>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "malachited=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();

    let ebpf_loaded = if cli.dev_sim {
        false
    } else {
        dataplane::read_native_xdp_stats()
            .map(|s| s.active)
            .unwrap_or(false)
    };
    let mut capture_ifaces = cli.capture_iface.clone();
    if cli.auto_capture && capture_ifaces.is_empty() {
        capture_ifaces = dataplane::auto_select_capture_nics();
    }

    let dataplane_mode = if !capture_ifaces.is_empty() {
        format!(
            "Bare-Metal Live Wire Capture ({}) + {} + Local ML",
            capture_ifaces.join(", "),
            if cli.apply_kernel { "Kernel nft/CAKE Enforced" } else { "Observe Mode" }
        )
    } else if cli.dev_sim {
        "Dev Simulation (Live Wire-Format DPI + Local Adaptive ML)".to_string()
    } else if ebpf_loaded {
        "Production eBPF/XDP + nftables Flowtable".to_string()
    } else {
        "Userspace Control Plane (eBPF object not attached)".to_string()
    };

    info!("Starting Malachite OS v{} daemon ({})", env!("CARGO_PKG_VERSION"), dataplane_mode);
    info!("State directory: {:?}", cli.state_dir);

    let state = Arc::new(RwLock::new(RuntimeState::new(
        dataplane_mode,
        &cli.state_dir,
        ebpf_loaded,
        cli.apply_kernel,
        cli.dev_sim,
    )));

    // On bare metal (--apply-kernel), atomically load active nftables + CAKE SQM + WireGuard on startup
    if cli.apply_kernel {
        let (nft_rules, sqm_script, wg_cfg) = {
            let guard = state.read().await;
            let cfg = guard.config_store.current();
            let live = dataplane::live_iface_names();
            (
                malachite_config::compile_nftables_for_host(cfg, Some(&live)),
                malachite_config::compile_sqm_cake(&cfg.sqm),
                cfg.wireguard.clone(),
            )
        };
        let nft_res = dataplane::apply_nftables_atomic(&nft_rules);
        if nft_res.applied {
            info!("Startup nftables enforcement: {}", nft_res.message);
            let mut guard = state.write().await;
            if let Some(rolled_rev) = guard.startup_rolled_back_rev.take() {
                let _ = guard.store.delete_config_revision(rolled_rev);
                let _ = guard.store.clear_pending_confirm();
            }
        } else {
            tracing::error!("Startup nftables enforcement FAILED: {}", nft_res.message);
            let guard = state.read().await;
            guard.store.record_audit(
                "system",
                "startup_nftables_failed",
                "nftables",
                &nft_res.message,
            );
        }
        match dataplane::apply_sqm_script(&sqm_script) {
            Ok(msg) => info!("Startup CAKE SQM enforcement: {}", msg),
            Err(err) => warn!("Startup CAKE SQM skipped: {}", err),
        }
        match dataplane::apply_qos_dscp_mangle() {
            Ok(msg) => info!("Startup QoS DSCP mangle enforcement: {}", msg),
            Err(err) => warn!("Startup QoS DSCP mangle skipped: {}", err),
        }
        match dataplane::apply_wireguard_kernel(&wg_cfg, &cli.state_dir) {
            Ok(msg) => info!("Startup WireGuard enforcement: {}", msg),
            Err(err) => warn!("Startup WireGuard skipped: {}", err),
        }
    }

    for iface in &capture_ifaces {
        capture::spawn_af_packet_capture(iface.clone(), state.clone());
    }
    let (tx, _) = broadcast::channel(64);
    let ctx = AppContext {
        state: state.clone(),
        tx: tx.clone(),
    };

    // Background 1Hz telemetry, commit-confirm watchdog & optional dev-sim traffic loop
    let bg_state = state.clone();
    let bg_tx = tx.clone();
    let dev_sim = cli.dev_sim;
    tokio::spawn(async move {
        let mut tick: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));

        // Pre-warm device baselines in dev-sim mode so exfiltration & JA4 novelty detectors are active immediately
        if dev_sim {
            let mut guard = bg_state.write().await;
            for _ in 0..8 {
                for obs in generate_benign_flows() {
                    guard.ingest_flow(obs);
                }
            }
            guard.record_throughput_tick();
        }

        loop {
            interval.tick().await;
            tick += 1;

            if dev_sim {
                let flows = generate_benign_flows();
                {
                    let mut guard = bg_state.write().await;
                    for obs in flows {
                        guard.ingest_flow(obs);
                    }
                }

                // Periodically inject realistic threat scenarios so the dashboard stays alive
                if tick == 8 {
                    let _ = trigger_attack_scenario(&bg_state, "dga_dns").await;
                } else if tick == 24 {
                    let _ = trigger_attack_scenario(&bg_state, "lateral_scan").await;
                } else if tick % 60 == 45 {
                    let _ = trigger_attack_scenario(&bg_state, "suricata_c2").await;
                }
            }

            let push = {
                let mut guard = bg_state.write().await;
                if let Some(prev_rev) = guard.check_and_apply_confirm_timeout(Utc::now()) {
                    warn!(
                        "commit-confirm timer expired — rolled back revision, SQLite, and kernel ruleset to revision {}",
                        prev_rev
                    );
                }
                if guard.check_nft_revert_timeout(Utc::now()) {
                    warn!("AI nftables change was not confirmed within 60s — automatically reverted");
                }
                guard.record_throughput_tick();
                if tick % 15 == 0 {
                    for dev in guard.engine.devices() {
                        let _ = guard.store.save_device_profile(&dev);
                    }
                }
                guard.build_telemetry_push()
            };

            let _ = bg_tx.send(push);
        }
    });

    let display_enabled = {
        let mut guard = state.write().await;
        guard.display_listen_override = cli.display_listen;
        guard.config_store.current().modules.display_telemetry_enabled
    };
    if let Some(display_addr) = cli.display_listen.or_else(|| {
        display_enabled.then(screen::default_display_bind_addr)
    }) {
        match screen::spawn_display_server(display_addr, state.clone()).await {
            Ok(stop_tx) => {
                state.write().await.display_shutdown = Some(stop_tx);
            }
            Err(err) => {
                warn!("Could not bind display telemetry server on {}: {}", display_addr, err);
            }
        }
    }

    if !cli.dev_sim {
        capture::spawn_suricata_eve_tailer(
            std::path::PathBuf::from("/var/log/suricata/eve.json"),
            state.clone(),
        );
    }

    // Background Closed-Loop WAN RTT Bufferbloat Probe & Adaptive CAKE Auto-Tuner (bare-metal mode)
    if !cli.dev_sim {
        let rtt_state = state.clone();
        let apply_kernel = cli.apply_kernel;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            let mut last_applied_ul: u32 = 0;
            loop {
                interval.tick().await;
                let probe_start = std::time::Instant::now();
                let connected = tokio::time::timeout(
                    Duration::from_millis(1200),
                    tokio::net::TcpStream::connect("1.1.1.1:443"),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
                    || tokio::time::timeout(
                        Duration::from_millis(1200),
                        tokio::net::TcpStream::connect("9.9.9.9:443"),
                    )
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false);

                if !connected {
                    continue;
                }
                let rtt_ms = probe_start.elapsed().as_secs_f64() * 1000.0;
                let tune_req = {
                    let mut guard = rtt_state.write().await;
                    let latest_mbps = guard
                        .throughput_history
                        .back()
                        .map(|p| p.rx_mbps + p.tx_mbps)
                        .unwrap_or(0.0);
                    let heavy_bulk = latest_mbps > 150.0;
                    let prev_ul = guard.qos.snapshot().tuner.effective_up_mbps;
                    guard.qos.observe_wan_rtt(rtt_ms, heavy_bulk);
                    let snap = guard.qos.snapshot();
                    guard.wan_rtt_ms = rtt_ms;
                    guard.wan_baseline_rtt_ms = snap.tuner.baseline_rtt_ms;
                    guard.wan_bloat_ms = snap.tuner.bloat_delta_ms;
                    let new_ul = snap.tuner.effective_up_mbps;
                    let wan_iface = guard.config_store.current().sqm.wan_interface.clone();
                    if apply_kernel && new_ul != prev_ul && new_ul != last_applied_ul {
                        Some((wan_iface, new_ul))
                    } else {
                        None
                    }
                };
                if let Some((wan_iface, new_ul)) = tune_req {
                    if let Ok(()) = dataplane::tune_cake_bandwidth_live(&wan_iface, new_ul) {
                        last_applied_ul = new_ul;
                        info!("Closed-loop CAKE auto-tuner set {} ceiling -> {} Mbit (RTT {:.1} ms)", &wan_iface, new_ul, rtt_ms);
                    }
                }
            }
        });
    }

    // Background Autonomous On-Box AI Threat Triage Loop (queries local Malachite-NetSec-3B on confirmed critical alerts)
    {
        let ai_state = state.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok();
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            let mut last_global_triage: Option<std::time::Instant> = None;
            let mut last_triaged_sig: std::collections::HashMap<String, std::time::Instant> =
                std::collections::HashMap::new();
            loop {
                interval.tick().await;
                let Some(ref http) = client else { continue };
                let now_inst = std::time::Instant::now();
                if let Some(prev) = last_global_triage {
                    if now_inst.duration_since(prev) < Duration::from_secs(300) {
                        continue;
                    }
                }
                last_triaged_sig.retain(|_, t| now_inst.duration_since(*t) < Duration::from_secs(1800));
                let candidate = {
                    let guard = ai_state.read().await;
                    let ai_cfg = guard.config_store.current().ai.clone();
                    if matches!(
                        ai_cfg.provider,
                        malachite_config::AiProviderKind::BuiltInLocal
                            | malachite_config::AiProviderKind::Anthropic
                    ) {
                        None
                    } else {
                        guard
                            .engine
                            .recent_threats()
                            .into_iter()
                            .find(|t| {
                                let sig = format!("{}:{}:{:?}", t.src_ip, t.dst_ip, t.category);
                                t.anomaly_score >= 0.86
                                    && !guard.triaged_flow_ids.iter().any(|id| id == &t.flow_id)
                                    && !last_triaged_sig.contains_key(&sig)
                            })
                            .map(|t| {
                                let dev = guard.engine.get_device(&t.src_ip).cloned();
                                let protected_ips = guard.engine.policy.protected_ips.clone();
                                let mem_notes: Vec<String> = guard
                                    .store
                                    .list_ai_memory(24)
                                    .into_iter()
                                    .filter(|m| {
                                        m.subject == t.src_ip
                                            || m.subject == t.dst_ip
                                            || m.kind == "fp_policy"
                                    })
                                    .take(4)
                                    .map(|m| {
                                        format!(
                                            "[{}] {}: {}",
                                            m.kind,
                                            m.subject,
                                            malachite_ai::sanitize_untrusted_telemetry(&m.note)
                                        )
                                    })
                                    .collect();
                                (ai_cfg, t, dev, protected_ips, mem_notes)
                            })
                    }
                };
                let Some((ai_cfg, threat, dev_opt, protected_ips, mem_notes)) = candidate else {
                    continue;
                };
                // Throttle attempts globally so an unreachable LLM never hot-loops,
                // but only record sig/flow_id as triaged after a valid LLM reply arrives.
                last_global_triage = Some(now_inst);

                let dst_ptr = resolve_ptr_with_timeout(&threat.dst_ip, Duration::from_millis(350))
                    .await
                    .unwrap_or_else(|| "none".to_string());
                let dst_provider = malachite_ml::classify_known_ip_provider(&threat.dst_ip)
                    .unwrap_or("unlisted/external");
                let port_hint = known_port_service_hint(threat.dst_port);
                let (dev_label, dev_domains, dev_trusted) = match dev_opt.as_ref() {
                    Some(d) => {
                        let doms: Vec<String> = d
                            .known_domains
                            .iter()
                            .take(6)
                            .map(|s| malachite_ai::sanitize_untrusted_telemetry(s))
                            .collect();
                        let tr: Vec<String> = d
                            .trusted_indicators
                            .iter()
                            .take(6)
                            .map(|s| malachite_ai::sanitize_untrusted_telemetry(s))
                            .collect();
                        (
                            format!("{} ({}, zone={})", d.hostname, d.vendor, d.zone),
                            if doms.is_empty() {
                                "none".to_string()
                            } else {
                                doms.join(", ")
                            },
                            if tr.is_empty() {
                                "none".to_string()
                            } else {
                                tr.join(", ")
                            },
                        )
                    }
                    None => ("unknown".to_string(), "none".to_string(), "none".to_string()),
                };
                let safe_reasons = malachite_ai::sanitize_untrusted_telemetry(&threat.reasons.join("; "));
                let safe_sni = threat
                    .dpi
                    .sni
                    .as_deref()
                    .map(malachite_ai::sanitize_untrusted_telemetry)
                    .unwrap_or_else(|| "none".to_string());
                let safe_dns = threat
                    .dpi
                    .dns_query
                    .as_deref()
                    .map(malachite_ai::sanitize_untrusted_telemetry)
                    .unwrap_or_else(|| "none".to_string());
                let safe_ja4 = threat.dpi.ja4.as_deref().unwrap_or("none");
                let mem_section = if mem_notes.is_empty() {
                    String::new()
                } else {
                    format!("\n- Relevant Operator Memory:\n  - {}", mem_notes.join("\n  - "))
                };

                let prompt = format!(
                    "Triage this live Malachite alert concisely and emit one ```json block:\n\
                     - Source: {} [{}]\n\
                     - Destination: {}:{} ({}) | Provider: {} | rDNS PTR: {}\n\
                     - Category: {:?} (score {:.2})\n\
                     - Reasons: {}\n\
                     - SNI: {} | DNS: {} | JA4: {}\n\
                     - Device baseline domains: {}\n\
                     - Device trusted indicators: {}{}",
                    threat.src_ip,
                    dev_label,
                    threat.dst_ip,
                    threat.dst_port,
                    port_hint,
                    dst_provider,
                    dst_ptr,
                    threat.category,
                    threat.anomaly_score,
                    safe_reasons,
                    safe_sni,
                    safe_dns,
                    safe_ja4,
                    dev_domains,
                    dev_trusted,
                    mem_section
                );
                let mut body = serde_json::json!({
                    "model": ai_cfg.model,
                    "temperature": 0.0,
                    "max_tokens": 320,
                    "messages": [
                        {
                            "role": "system",
                            "content": malachite_ai::CANONICAL_TRIAGE_SYSTEM_PROMPT
                        },
                        { "role": "user", "content": prompt }
                    ]
                });
                if malachite_ai::is_local_llama_endpoint(&ai_cfg.provider, &ai_cfg.endpoint) {
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("repeat_penalty".into(), serde_json::json!(1.08));
                        obj.insert("cache_prompt".into(), serde_json::json!(true));
                    }
                }
                let mut req = http.post(&ai_cfg.endpoint).json(&body);
                if let Some(ref key) = ai_cfg.api_key {
                    if !key.is_empty() && key != "<redacted>" {
                        req = req.bearer_auth(key);
                    }
                }
                match req.send().await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(val) = resp.json::<serde_json::Value>().await {
                            if let Some(raw_txt) = val["choices"][0]["message"]["content"].as_str() {
                                let clean_txt = if malachite_ai::contains_cjk(raw_txt) {
                                    malachite_ai::strip_cjk_artifacts(raw_txt)
                                } else {
                                    raw_txt.to_string()
                                };
                                let parsed = malachite_ai::parse_triage_response(
                                    &clean_txt,
                                    &threat.src_ip,
                                    &threat.dst_ip,
                                    &protected_ips,
                                );
                                let sig = format!(
                                    "{}:{}:{:?}",
                                    threat.src_ip, threat.dst_ip, threat.category
                                );
                                last_triaged_sig.insert(sig, now_inst);

                                let entry = state::AiTriageVerdict {
                                    timestamp: Utc::now(),
                                    flow_id: threat.flow_id.clone(),
                                    src_ip: threat.src_ip.clone(),
                                    dst_ip: threat.dst_ip.clone(),
                                    category: format!("{:?}", threat.category),
                                    score: threat.anomaly_score,
                                    model: ai_cfg.model.clone(),
                                    verdict: parsed.verdict.clone(),
                                    action: parsed.action.clone(),
                                    summary: parsed.summary.clone(),
                                };
                                let mut guard = ai_state.write().await;
                                if !guard.triaged_flow_ids.iter().any(|id| id == &threat.flow_id) {
                                    guard.triaged_flow_ids.push_back(threat.flow_id.clone());
                                    while guard.triaged_flow_ids.len() > 512 {
                                        guard.triaged_flow_ids.pop_front();
                                    }
                                }
                                guard.ai_triage_verdicts.push_front(entry);
                                while guard.ai_triage_verdicts.len() > 20 {
                                    guard.ai_triage_verdicts.pop_back();
                                }
                                guard.store.record_audit(
                                    "malachite-netsec-3b",
                                    "ai_auto_triage",
                                    &threat.src_ip,
                                    &format!(
                                        "verdict={} action={} json={} ptr={} — {}",
                                        parsed.verdict,
                                        parsed.action,
                                        parsed.json_parsed,
                                        dst_ptr,
                                        parsed.summary
                                    ),
                                );
                            }
                        }
                    }
                    Ok(resp) => {
                        warn!(
                            "Autonomous AI triage endpoint {} returned HTTP {}",
                            ai_cfg.endpoint,
                            resp.status()
                        );
                    }
                    Err(e) => {
                        warn!("Autonomous AI triage request failed: {}", e);
                    }
                }
            }
        });
    }

    let tls_mgr = ctx.state.read().await.tls.clone();
    let router = api::build_router(ctx, cli.web_dir);
    let listener = tokio::net::TcpListener::bind(cli.listen).await?;
    let scheme = if tls_mgr.is_enabled() { "https" } else { "http" };
    info!(
        "MalachiteRouter API & WebSocket listening on {}://{} (TLS enabled={})",
        scheme,
        cli.listen,
        tls_mgr.is_enabled()
    );
    crate::tls::serve_with_optional_tls(listener, router, tls_mgr).await?;

    Ok(())
}

fn known_port_service_hint(port: u16) -> &'static str {
    match port {
        22 => "SSH",
        53 => "DNS",
        80 => "HTTP",
        123 => "NTP",
        443 => "HTTPS/TLS",
        445 => "SMB",
        1883 | 8883 => "MQTT IoT",
        3389 => "RDP",
        3478 | 3488 => "STUN/DERP",
        5222 => "XMPP/Messaging",
        5223 | 2197 => "Apple APNs push",
        5228 | 5229 | 5230 => "Google FCM/mtalk push",
        41641 => "Tailscale/WireGuard",
        _ => "custom/ephemeral",
    }
}

/// Best-effort zero-shell reverse DNS (PTR) lookup via `libc::getnameinfo`, bounded by `timeout`.
async fn resolve_ptr_with_timeout(ip: &str, timeout: Duration) -> Option<String> {
    let ipv4: std::net::Ipv4Addr = ip.parse().ok()?;
    let numeric = ipv4.to_string();
    let handle = tokio::task::spawn_blocking(move || {
        let octets = ipv4.octets();
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(octets),
        };
        let mut host = [0u8; 256];
        let rc = unsafe {
            libc::getnameinfo(
                (&sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                host.as_mut_ptr().cast::<libc::c_char>(),
                host.len() as libc::socklen_t,
                std::ptr::null_mut(),
                0,
                libc::NI_NAMEREQD,
            )
        };
        if rc == 0 {
            let cstr = unsafe { std::ffi::CStr::from_ptr(host.as_ptr().cast::<libc::c_char>()) };
            let name = cstr.to_string_lossy().trim().to_string();
            if !name.is_empty() && name != numeric {
                return Some(malachite_ai::sanitize_untrusted_telemetry(&name));
            }
        }
        None
    });
    tokio::time::timeout(timeout, handle)
        .await
        .ok()
        .and_then(|res| res.ok())
        .flatten()
}
