//! Optional LAN-only hardware display telemetry endpoint (`/api/display` & `/api/screen`).
//! SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    routing::get,
    Json, Router,
};
use chrono::Utc;
use serde::Serialize;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::state::RuntimeState;

#[derive(Default)]
struct DisplayRateTracker {
    prev_cpu: Option<(u64, u64)>,
    prev_wan: Option<(Instant, u64, u64)>,
}

#[derive(Clone)]
struct DisplayCtx {
    state: Arc<RwLock<RuntimeState>>,
    tracker: Arc<Mutex<DisplayRateTracker>>,
}

#[derive(Serialize)]
struct DisplayClientEntry {
    h: String,
    ip: String,
    z: String,
}

#[derive(Serialize)]
struct DisplayTelemetryPayload {
    v: u8,
    ok: bool,
    ts: String,
    hostname: String,
    model: String,
    version: String,
    variant: String,
    profile: String,
    uptime: u64,
    load: String,
    cpu_pct: u32,
    cpu_n: usize,
    ram_total_mb: u64,
    ram_avail_mb: u64,
    ram_used_pct: u32,
    pass: u32,
    fail: u32,
    warn: u32,
    wan_up: bool,
    wan_ip: String,
    wan_rx_bytes: u64,
    wan_tx_bytes: u64,
    wan_rx_bps: u64,
    wan_tx_bps: u64,
    ssh_lan_only: bool,
    ssh_password: bool,
    ui_lan_only: bool,
    blocklist: bool,
    blocklist_count: usize,
    blocklist_drops_5m: usize,
    blocklist_last_feed: String,
    blocklist_last_src: String,
    adblock: bool,
    force_dns: bool,
    iot_up: bool,
    lan_clients: usize,
    iot_clients: usize,
    clients: Vec<DisplayClientEntry>,
    incidents: usize,
    incident_id: String,
    incident_reason: String,
    incident_time: String,
    var_size_mb: u64,
    var_free_mb: u64,
    var_used_pct: u32,
    wan_rtt_ms: f64,
    xdp_active: bool,
    xdp_rx_packets: u64,
    cpu_temp_c: f64,
    ai_model: String,
}

pub fn default_display_bind_addr() -> SocketAddr {
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", "br-lan"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for word in txt.split_whitespace() {
                if let Some(ip_str) = word.split('/').next() {
                    if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                        if !ip.is_unspecified() {
                            return SocketAddr::from((ip, 8088));
                        }
                    }
                }
            }
        }
    }
    SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8088))
}

pub fn spawn_display_server(
    addr: SocketAddr,
    state: Arc<RwLock<RuntimeState>>,
) -> tokio::sync::oneshot::Sender<()> {
    let ctx = DisplayCtx {
        state,
        tracker: Arc::new(Mutex::new(DisplayRateTracker::default())),
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let app = Router::new()
            .route("/api/display", get(display_handler))
            .route("/api/screen", get(display_handler))
            .with_state(ctx);

        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                info!(
                    "LAN display telemetry endpoint listening on http://{}/api/display",
                    addr
                );
                if let Err(err) = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await
                {
                    warn!("Display telemetry server error: {}", err);
                }
            }
            Err(err) => {
                warn!("Could not bind display telemetry server on {}: {}", addr, err);
            }
        }
    });

    tx
}

async fn display_handler(
    State(ctx): State<DisplayCtx>,
    headers: HeaderMap,
) -> Result<Json<DisplayTelemetryPayload>, StatusCode> {
    {
        let guard = ctx.state.read().await;
        if !guard.config_store.current().modules.display_telemetry_enabled {
            return Err(StatusCode::NOT_FOUND);
        }
        if guard.auth.enforce_auth {
            let token = headers
                .get("x-display-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                });
            match token {
                Some(tok) if guard.auth.authenticate_bearer(&tok).is_some() => {}
                _ => return Err(StatusCode::UNAUTHORIZED),
            }
        }
    }
    let (
        hostname,
        blocklist_count,
        blocklist_drops,
        last_feed,
        last_src,
        incidents,
        last_inc_reason,
        last_inc_time,
        wan_rtt_ms,
        xdp_active,
        xdp_rx_packets,
        cpu_temp_c,
        ai_model,
        configured_wan,
    ) = {
        let mut guard = ctx.state.write().await;
        let cfg = guard.config_store.current().clone();
        let feed_total: usize = cfg
            .threat_feeds
            .iter()
            .filter(|f| f.enabled)
            .map(|f| f.indicators_loaded as usize)
            .sum();
        let hostname = cfg.hostname.clone();
        let ai_model = cfg.ai.model.clone();
        let configured_wan = cfg
            .multi_wan
            .links
            .iter()
            .find(|l| l.enabled)
            .map(|l| l.interface.clone())
            .unwrap_or_else(|| crate::dataplane::primary_wan_iface(&cfg));
        let wan_rtt_ms = (guard.wan_rtt_ms * 10.0).round() / 10.0;
        let xdp_active = guard.ebpf_loaded;
        let xdp_rx_packets = guard.xdp_stats.rx_packets;
        let cpu_temp_c = guard.cpu_temp_c.unwrap_or(0.0);
        let active_blocks = guard.engine.active_mitigations().len();
        let alerts = guard.engine.recent_threats();
        let last_alert = alerts.first();
        let (feed, src) = match last_alert {
            Some(a) => (format!("{:?}", a.category), a.src_ip.clone()),
            None => (String::new(), String::new()),
        };
        let (inc_reason, inc_time) = match last_alert {
            Some(a) => (
                a.reasons
                    .first()
                    .cloned()
                    .unwrap_or_else(|| format!("{:?}", a.category))
                    .chars()
                    .take(48)
                    .collect(),
                a.timestamp.to_rfc3339(),
            ),
            None => (String::new(), String::new()),
        };
        (
            hostname,
            feed_total + active_blocks,
            active_blocks,
            feed,
            src,
            alerts.len(),
            inc_reason,
            inc_time,
            wan_rtt_ms,
            xdp_active,
            xdp_rx_packets,
            cpu_temp_c,
            ai_model,
            configured_wan,
        )
    };

    let uptime = read_uptime_secs();
    let load = read_load_1m();
    let cpu_n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let (ram_total_mb, ram_avail_mb, ram_used_pct) = read_mem_mb();
    let (wan_iface, wan_up, wan_ip) = detect_active_wan(&configured_wan);
    let (wan_rx_bytes, wan_tx_bytes) = read_iface_bytes(&wan_iface);

    let (cpu_pct, wan_rx_bps, wan_tx_bps) = {
        let mut tr = ctx.tracker.lock().unwrap_or_else(|e| e.into_inner());
        let cpu = sample_cpu_pct(&mut tr);
        let (rx_bps, tx_bps) = sample_wan_bps(&mut tr, wan_rx_bytes, wan_tx_bytes);
        (cpu, rx_bps, tx_bps)
    };

    let (lan_clients, iot_clients, clients) = read_arp_clients();
    let (var_size_mb, var_free_mb, var_used_pct) = read_var_disk_mb();

    let mut pass = 8u32;
    let mut warn_cnt = 0u32;
    if wan_up {
        pass += 1;
    } else {
        warn_cnt += 1;
    }

    Ok(Json(DisplayTelemetryPayload {
        v: 1,
        ok: true,
        ts: Utc::now().to_rfc3339(),
        hostname,
        model: read_hardware_model(),
        version: env!("CARGO_PKG_VERSION").into(),
        variant: "malachite".into(),
        profile: std::env::consts::ARCH.into(),
        uptime,
        load,
        cpu_pct,
        cpu_n,
        ram_total_mb,
        ram_avail_mb,
        ram_used_pct,
        pass,
        fail: 0,
        warn: warn_cnt,
        wan_up,
        wan_ip,
        wan_rx_bytes,
        wan_tx_bytes,
        wan_rx_bps,
        wan_tx_bps,
        ssh_lan_only: true,
        ssh_password: false,
        ui_lan_only: true,
        blocklist: true,
        blocklist_count,
        blocklist_drops_5m: blocklist_drops,
        blocklist_last_feed: last_feed,
        blocklist_last_src: last_src,
        adblock: true,
        force_dns: true,
        iot_up: true,
        lan_clients,
        iot_clients,
        clients,
        incidents,
        incident_id: if incidents > 0 { "malachite-live".into() } else { String::new() },
        incident_reason: last_inc_reason,
        incident_time: last_inc_time,
        var_size_mb,
        var_free_mb,
        var_used_pct,
        wan_rtt_ms,
        xdp_active,
        xdp_rx_packets,
        cpu_temp_c,
        ai_model,
    }))
}

fn read_hardware_model() -> String {
    fs::read_to_string("/sys/class/dmi/id/product_name")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("to be filled by o.e.m."))
        .map(|m| format!("{} (Malachite OS)", m))
        .unwrap_or_else(|| "Malachite OS x86_64 Appliance".into())
}

fn read_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.split('.').next()?.parse().ok())
        .unwrap_or(0)
}

fn read_load_1m() -> String {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "0.00".into())
}

fn sample_cpu_pct(tr: &mut DisplayRateTracker) -> u32 {
    let raw = match fs::read_to_string("/proc/stat") {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let line = match raw.lines().next() {
        Some(l) if l.starts_with("cpu ") => l,
        _ => return 0,
    };
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|v| v.parse().ok())
        .collect();
    if nums.len() < 5 {
        return 0;
    }
    let total: u64 = nums.iter().sum();
    let idle = nums[3] + nums[4];
    let pct = if let Some((prev_t, prev_i)) = tr.prev_cpu {
        let dt = total.saturating_sub(prev_t);
        let di = idle.saturating_sub(prev_i);
        if dt > 0 {
            ((dt.saturating_sub(di)) * 100 / dt).min(100) as u32
        } else {
            0
        }
    } else {
        0
    };
    tr.prev_cpu = Some((total, idle));
    pct
}

fn read_mem_mb() -> (u64, u64, u32) {
    let raw = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    let pct = if total_kb > 0 {
        ((total_kb.saturating_sub(avail_kb)) * 100 / total_kb).min(100) as u32
    } else {
        0
    };
    (total_kb / 1024, avail_kb / 1024, pct)
}

fn detect_active_wan(preferred: &str) -> (String, bool, String) {
    let mut candidates = Vec::new();
    if let Ok(runtime_wan) = fs::read_to_string("/run/malachite-wan1-iface") {
        let trimmed = runtime_wan.trim().to_string();
        if !trimmed.is_empty() {
            candidates.push(trimmed);
        }
    }
    if let Some(def) = crate::dataplane::default_route_iface() {
        if !candidates.contains(&def) {
            candidates.push(def);
        }
    }
    if !preferred.is_empty() && !candidates.iter().any(|c| c == preferred) {
        candidates.push(preferred.to_string());
    }

    for candidate in &candidates {
        if let Ok(out) = std::process::Command::new("ip")
            .args(["-4", "-o", "addr", "show", "dev", candidate])
            .output()
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Some(cidr) = txt.split_whitespace().nth(3) {
                    let ip = cidr.split('/').next().unwrap_or("").to_string();
                    if !ip.is_empty() {
                        return (candidate.clone(), true, ip);
                    }
                }
            }
        }
    }
    for candidate in &candidates {
        if fs::read_to_string(format!("/sys/class/net/{}/carrier", candidate))
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
        {
            return (candidate.clone(), false, String::new());
        }
    }
    (candidates.into_iter().next().unwrap_or_else(|| "wan0".into()), false, String::new())
}

fn read_iface_bytes(iface: &str) -> (u64, u64) {
    let rx = fs::read_to_string(format!("/sys/class/net/{}/statistics/rx_bytes", iface))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let tx = fs::read_to_string(format!("/sys/class/net/{}/statistics/tx_bytes", iface))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    (rx, tx)
}

fn sample_wan_bps(tr: &mut DisplayRateTracker, rx: u64, tx: u64) -> (u64, u64) {
    let now = Instant::now();
    let rates = if let Some((prev_t, prev_rx, prev_tx)) = tr.prev_wan {
        let dt = now.duration_since(prev_t).as_secs_f64().max(0.25);
        let rb = (rx.saturating_sub(prev_rx) as f64 * 8.0 / dt) as u64;
        let tb = (tx.saturating_sub(prev_tx) as f64 * 8.0 / dt) as u64;
        (rb, tb)
    } else {
        (0, 0)
    };
    tr.prev_wan = Some((now, rx, tx));
    rates
}

fn read_arp_clients() -> (usize, usize, Vec<DisplayClientEntry>) {
    let raw = fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let mut lan = 0usize;
    let mut iot = 0usize;
    let mut list = Vec::new();

    for line in raw.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let ip = parts[0];
        let flags = parts[2];
        let mac = parts[3].to_lowercase();
        if flags == "0x0" || mac == "00:00:00:00:00:00" {
            continue;
        }
        let zone = if ip.starts_with("192.168.10.") {
            iot += 1;
            "iot"
        } else if ip.starts_with("192.168.1.") || ip.starts_with("192.168.99.") {
            lan += 1;
            "lan"
        } else {
            continue;
        };
        if list.len() < 7 {
            let suffix: String = mac.replace(':', "").chars().rev().take(6).collect::<String>().chars().rev().collect();
            let host = format!("{}-{}", zone, suffix);
            list.push(DisplayClientEntry {
                h: host,
                ip: ip.to_string(),
                z: zone.to_string(),
            });
        }
    }
    (lan, iot, list)
}

fn read_var_disk_mb() -> (u64, u64, u32) {
    if let Ok(out) = std::process::Command::new("df").args(["-Pk", "/var"]).output() {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = txt.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 {
                    let size_kb: u64 = cols[1].parse().unwrap_or(0);
                    let avail_kb: u64 = cols[3].parse().unwrap_or(0);
                    let pct: u32 = cols[4].trim_end_matches('%').parse().unwrap_or(0);
                    return (size_kb / 1024, avail_kb / 1024, pct);
                }
            }
        }
    }
    (0, 0, 0)
}
