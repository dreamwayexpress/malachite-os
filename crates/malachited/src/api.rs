use std::net::SocketAddr;
use std::path::PathBuf;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path, Request, State,
    },
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use malachite_ai::{handle_copilot_query, test_ai_connection, TelemetryContext};
use malachite_config::{
    compile_nftables, compile_sqm_cake, compile_systemd_networkd,
    render_wireguard_client_conf, wireguard::generate_wireguard_keypair, AiSettings,
    DnsShieldConfig, FirewallRule, RouterConfig, SqmCakeConfig, VlanNetwork, WireGuardPeer,
};
use malachite_ml::{AutonomyMode, CanaryDecoy, DefenseAction, FeedbackVerdict};
use malachite_qos::QosFeatureInput;
use serde::{Deserialize, Serialize};
use tower_http::services::{ServeDir, ServeFile};

use crate::{
    auth::AuthScope,
    dataplane::{collect_system_status, dry_run_nftables},
    simulator::trigger_attack_scenario,
    state::AppContext,
};

pub fn build_router(ctx: AppContext, web_dir: Option<PathBuf>) -> Router {
    let api = Router::new()
        .route("/api/health", get(health))
        .route("/api/overview", get(get_overview))
        .route("/api/flows", get(get_flows))
        .route("/api/devices", get(get_devices))
        .route("/api/devices/:ip/quarantine", post(quarantine_device))
        .route("/api/devices/:ip/release", post(release_device))
        .route("/api/threats", get(get_threats))
        .route("/api/threats/feedback", post(submit_feedback))
        .route("/api/defense/mitigations", get(get_mitigations))
        .route("/api/defense/mitigations", post(create_mitigation))
        .route("/api/defense/mitigations/:id", delete(delete_mitigation))
        .route("/api/defense/policy", post(update_defense_policy))
        .route("/api/anti-artex", get(get_anti_artex))
        .route("/api/anti-artex/canaries", post(upsert_canary))
        .route("/api/config", get(get_config))
        .route("/api/config/export", get(export_config))
        .route("/api/config/nftables", get(get_nftables))
        .route("/api/config/nftables/check", post(check_nftables))
        .route("/api/config/diff", post(diff_config))
        .route("/api/config/commit", post(commit_config))
        .route("/api/config/confirm", post(confirm_config))
        .route("/api/config/rollback", post(rollback_config))
        .route("/api/config/restore/:rev", post(restore_config_revision))
        .route("/api/config/import", post(crate::features_api::import_config))
        .route("/api/config/rules", post(add_firewall_rule))
        .route(
            "/api/config/rules/:id",
            axum::routing::put(crate::features_api::update_firewall_rule)
                .delete(crate::features_api::delete_firewall_rule),
        )
        .route("/api/config/rules/reorder", post(crate::features_api::reorder_firewall_rules))
        .route("/api/firewall/counters", get(crate::features_api::get_firewall_counters))
        .route(
            "/api/firewall/port-forwards",
            get(crate::features_api::list_port_forwards)
                .post(crate::features_api::upsert_port_forward),
        )
        .route(
            "/api/firewall/port-forwards/:id",
            delete(crate::features_api::delete_port_forward),
        )
        .route("/api/dhcp/leases", get(crate::features_api::list_dhcp_leases))
        .route(
            "/api/dhcp/reservations",
            post(crate::features_api::upsert_dhcp_reservation),
        )
        .route(
            "/api/dhcp/reservations/:id",
            delete(crate::features_api::delete_dhcp_reservation),
        )
        .route(
            "/api/devices/aliases",
            get(crate::features_api::list_device_aliases),
        )
        .route(
            "/api/devices/:ip/meta",
            post(crate::features_api::upsert_device_alias)
                .delete(crate::features_api::delete_device_alias),
        )
        .route("/api/wireguard", get(crate::features_api::get_wireguard_enriched))
        .route("/api/wireguard/settings", post(crate::features_api::update_wireguard_settings))
        .route("/api/wireguard/peers", post(create_wireguard_peer))
        .route(
            "/api/wireguard/peers/:id",
            axum::routing::put(crate::features_api::update_wireguard_peer)
                .delete(delete_wireguard_peer),
        )
        .route("/api/sqm", get(get_sqm).post(update_sqm))
        .route("/api/qos", get(get_qos_status))
        .route("/api/qos/toggle", post(toggle_qos_tuner))
        .route(
            "/api/qos/rules",
            get(crate::features_api::list_qos_rules).post(crate::features_api::upsert_qos_rule),
        )
        .route("/api/qos/rules/:id", delete(crate::features_api::delete_qos_rule))
        .route("/api/qos/sim/gaming-load", post(simulate_gaming_under_load))
        .route("/api/dns-shield", get(get_dns_shield).post(update_dns_shield))
        .route("/api/dns-shield/block", post(add_dns_block))
        .route("/api/dns-shield/block/:domain", delete(crate::features_api::remove_dns_block))
        .route("/api/dns-shield/allow", post(crate::features_api::add_dns_allow))
        .route("/api/dns-shield/allow/:domain", delete(crate::features_api::remove_dns_allow))
        .route(
            "/api/dns-shield/overrides",
            get(crate::features_api::list_dns_overrides)
                .post(crate::features_api::upsert_dns_override),
        )
        .route(
            "/api/dns-shield/overrides/:id",
            delete(crate::features_api::delete_dns_override),
        )
        .route("/api/dns-shield/unbound-stats", get(crate::features_api::get_unbound_stats))
        .route("/api/dns-shield/flush", post(crate::features_api::flush_unbound_cache))
        .route("/api/network/multiwan", get(get_multiwan))
        .route("/api/network/multiwan/failover-sim", post(toggle_wan1_outage))
        .route("/api/network/wan1/isp", post(update_wan1_isp))
        .route("/api/network/wan/:id/renew", post(crate::features_api::renew_wan_dhcp))
        .route("/api/network/wan/:id", post(crate::features_api::update_wan_link))
        .route(
            "/api/network/routes",
            get(crate::features_api::list_static_routes)
                .post(crate::features_api::upsert_static_route),
        )
        .route("/api/network/routes/:id", delete(crate::features_api::delete_static_route))
        .route("/api/network/vlans", get(get_vlans).post(add_vlan))
        .route("/api/network/vlans/:id", delete(delete_vlan))
        .route("/api/network/systemd-networkd", get(get_systemd_networkd))
        .route("/api/diagnostics/ping", post(crate::diagnostics::diag_ping))
        .route("/api/diagnostics/traceroute", post(crate::diagnostics::diag_traceroute))
        .route("/api/diagnostics/dns", post(crate::diagnostics::diag_dns))
        .route("/api/diagnostics/arp", get(crate::diagnostics::diag_arp))
        .route("/api/diagnostics/conntrack", get(crate::diagnostics::diag_conntrack))
        .route("/api/diagnostics/wol", post(crate::diagnostics::diag_wol))
        .route("/api/anti-artex/canaries/:ip", delete(crate::features_api::delete_canary))
        .route(
            "/api/modules",
            get(crate::features_api::get_modules).put(crate::features_api::update_modules),
        )
        .route("/api/system/slots", get(crate::features_api::get_ab_slots))
        .route("/api/threat-intel", get(get_threat_intel))
        .route("/api/threat-intel/:id/toggle", post(toggle_threat_feed))
        .route("/api/auth/status", get(get_auth_status))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/password", post(change_admin_password))
        .route("/api/auth/tokens", get(list_api_tokens).post(create_api_token))
        .route("/api/auth/tokens/:id", delete(revoke_api_token))
        .route("/api/ai/chat", post(ai_chat))
        .route("/api/ai/settings", get(get_ai_settings).post(update_ai_settings))
        .route("/api/ai/test", post(ai_test_connection))
        .route("/api/ai/triage", get(get_ai_triage))
        .route("/api/ai/memory", get(list_ai_memory).post(add_ai_memory))
        .route("/api/ai/memory/:id", delete(delete_ai_memory))
        .route("/api/ai/validate-nft", post(ai_validate_nft))
        .route("/api/ai/apply-nft", post(ai_apply_nft))
        .route("/api/ai/apply-nft/confirm", post(ai_confirm_nft))
        .route("/api/system/hardware", get(get_system_hardware))
        .route("/api/system/audit", post(run_live_audit))
        .route(
            "/api/system/settings",
            get(crate::features_api::get_system_settings)
                .post(crate::features_api::update_system_settings),
        )
        .route("/api/system/power", post(crate::features_api::system_power))
        .route(
            "/api/system/tls",
            get(crate::features_api::get_tls_status).post(crate::features_api::update_tls_config),
        )
        .route("/api/system/tls/regenerate", post(crate::features_api::regenerate_tls_cert))
        .route("/api/wireless/ap", get(get_wireless_ap))
        .route("/api/wireless/ap/config", post(crate::features_api::update_wireless_ap_config))
        .route("/api/wireless/ap/kick", post(crate::features_api::kick_wireless_ap_client))
        .route("/api/system/status", get(get_system_status))
        .route("/api/audit", get(get_audit_log))
        .route("/api/sim/trigger", post(sim_trigger))
        .route("/ws/telemetry", get(ws_telemetry))
        .route_layer(middleware::from_fn_with_state(ctx.clone(), auth_middleware))
        .with_state(ctx);

    if let Some(dir) = web_dir {
        if dir.exists() {
            let index = dir.join("index.html");
            return api.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
        }
    }

    api
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "malachited",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn get_overview(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;
    let snap = guard.build_overview();
    Json(serde_json::to_value(snap).unwrap())
}

async fn get_flows(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let flows: Vec<_> = guard.recent_flows.iter().take(100).cloned().collect();
    Json(serde_json::to_value(flows).unwrap())
}

async fn get_devices(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(guard.engine.devices()).unwrap())
}

#[derive(Deserialize)]
struct QuarantineReq {
    reason: Option<String>,
    ttl_secs: Option<i64>,
}

async fn quarantine_device(
    State(ctx): State<AppContext>,
    Path(ip): Path<String>,
    Json(req): Json<QuarantineReq>,
) -> impl IntoResponse {
    let Ok(valid_ip) = crate::dataplane::parse_valid_ipv4(&ip) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid IPv4 address" })),
        );
    };
    let ip_str = valid_ip.to_string();
    let (m, apply_kernel) = {
        let mut guard = ctx.state.write().await;
        let reason = req.reason.as_deref().unwrap_or("Manual operator quarantine");
        let m = guard.engine.apply_mitigation(
            &ip_str,
            DefenseAction::Quarantine,
            reason,
            0.90,
            req.ttl_secs,
            false,
        );
        guard.store.record_audit("admin", "quarantine_device", &ip_str, reason);
        (m, guard.apply_kernel)
    };
    let mut val = serde_json::to_value(m).unwrap();
    if apply_kernel {
        let ttl_u64 = req.ttl_secs.map(|t| t.max(0) as u64);
        match crate::dataplane::enforce_kernel_mitigation(&ip_str, true, ttl_u64) {
            Ok(()) => {
                val["kernel_enforced"] = serde_json::json!(true);
            }
            Err(err) => {
                val["kernel_enforced"] = serde_json::json!(false);
                val["kernel_error"] = serde_json::json!(err);
            }
        }
    }
    (StatusCode::OK, Json(val))
}

async fn release_device(State(ctx): State<AppContext>, Path(ip): Path<String>) -> Json<serde_json::Value> {
    let should_kernel_release = {
        let mut guard = ctx.state.write().await;
        guard.engine.release_device(&ip);
        if let Some(dev) = guard.engine.get_device(&ip).cloned() {
            let _ = guard.store.save_device_profile(&dev);
        }
        guard
            .store
            .record_audit("admin", "release_device", &ip, "Released from quarantine/throttle");
        guard.apply_kernel
    };
    if should_kernel_release {
        let _ = crate::dataplane::release_kernel_mitigation(&ip);
    }
    Json(serde_json::json!({ "released": ip }))
}

async fn get_threats(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(guard.engine.recent_threats()).unwrap())
}

#[derive(Deserialize)]
struct FeedbackReq {
    device_ip: String,
    indicator: Option<String>,
    verdict: FeedbackVerdict,
}

async fn submit_feedback(
    State(ctx): State<AppContext>,
    Json(req): Json<FeedbackReq>,
) -> Json<serde_json::Value> {
    let xdp_ops: Vec<(bool, String)> = {
        let mut guard = ctx.state.write().await;
        guard
            .engine
            .submit_feedback(&req.device_ip, req.indicator.as_deref(), req.verdict);
        if let Some(dev) = guard.engine.get_device(&req.device_ip).cloned() {
            let _ = guard.store.save_device_profile(&dev);
        }
        guard.store.record_audit(
            "admin",
            "ml_feedback",
            &req.device_ip,
            &format!("Marked {:?} (indicator={:?})", req.verdict, req.indicator),
        );
        let verdict_tag = match req.verdict {
            FeedbackVerdict::Malicious => "[VERDICT:MALICIOUS]",
            FeedbackVerdict::Benign => "[VERDICT:BENIGN]",
        };
        let _ = guard.store.save_ai_memory(
            "operator_feedback",
            &req.device_ip,
            &format!(
                "{} Operator ruled device {} indicator {:?} as {:?}. Respect this ruling in future triage.",
                verdict_tag, req.device_ip, req.indicator, req.verdict
            ),
        );
        let mut ops = Vec::new();
        if guard.apply_kernel {
            match req.verdict {
                FeedbackVerdict::Benign => {
                    ops.push((false, req.device_ip.clone()));
                    if let Some(ref ind) = req.indicator {
                        if crate::dataplane::parse_valid_ipv4(ind).is_ok() {
                            ops.push((false, ind.clone()));
                        }
                    }
                }
                FeedbackVerdict::Malicious => {
                    if let Some(ref ind) = req.indicator {
                        if let Ok(v4) = crate::dataplane::parse_valid_ipv4(ind) {
                            let ip_str = v4.to_string();
                            if !malachite_ml::is_private_ip(&ip_str)
                                && !guard.engine.policy.protected_ips.contains(&ip_str)
                            {
                                ops.push((true, ip_str));
                            }
                        }
                    }
                }
            }
        }
        ops
    };
    for (is_block, ip) in xdp_ops {
        if is_block {
            let _ = crate::dataplane::enforce_kernel_mitigation(&ip, false, Some(86_400));
        } else {
            let _ = crate::dataplane::release_kernel_mitigation(&ip);
        }
    }
    Json(serde_json::json!({
        "status": "adapted",
        "device_ip": req.device_ip,
        "verdict": req.verdict
    }))
}

async fn get_mitigations(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;
    Json(serde_json::to_value(guard.engine.active_mitigations()).unwrap())
}

#[derive(Deserialize)]
struct CreateMitigationReq {
    target_ip: String,
    action: DefenseAction,
    reason: String,
    ttl_secs: Option<i64>,
}

async fn create_mitigation(
    State(ctx): State<AppContext>,
    Json(req): Json<CreateMitigationReq>,
) -> impl IntoResponse {
    let Ok(valid_ip) = crate::dataplane::parse_valid_ipv4(&req.target_ip) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid IPv4 target_ip" })),
        );
    };
    let ip_str = valid_ip.to_string();
    let (m, xdp_block_ttl) = {
        let mut guard = ctx.state.write().await;
        if guard.engine.policy.protected_ips.contains(&ip_str) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "Cannot mitigate protected infrastructure IP" })),
            );
        }
        let m = guard
            .engine
            .apply_mitigation(&ip_str, req.action, &req.reason, 0.95, req.ttl_secs, false);
        let ttl = if guard.apply_kernel && req.action == DefenseAction::XdpDrop {
            Some(req.ttl_secs.unwrap_or(86_400).clamp(60, 86_400) as u64)
        } else {
            None
        };
        (m, ttl)
    };
    if let Some(ttl) = xdp_block_ttl {
        crate::dataplane::xdp_block_ip(&ip_str, ttl);
    }
    (StatusCode::OK, Json(serde_json::to_value(m).unwrap()))
}

async fn delete_mitigation(State(ctx): State<AppContext>, Path(id): Path<String>) -> impl IntoResponse {
    let removed_xdp: Option<Option<String>> = {
        let mut guard = ctx.state.write().await;
        if let Some(removed) = guard.engine.remove_mitigation_returning(&id) {
            if let Some(dev) = guard.engine.get_device(&removed.target_ip).cloned() {
                let _ = guard.store.save_device_profile(&dev);
            }
            let unblock = if guard.apply_kernel && removed.action == DefenseAction::XdpDrop {
                Some(removed.target_ip)
            } else {
                None
            };
            Some(unblock)
        } else {
            None
        }
    };
    match removed_xdp {
        Some(maybe_ip) => {
            if let Some(ip) = maybe_ip {
                crate::dataplane::xdp_unblock_ip(&ip);
            }
            (StatusCode::OK, Json(serde_json::json!({ "removed": id })))
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "mitigation not found" })),
        ),
    }
}

#[derive(Deserialize)]
struct UpdatePolicyReq {
    autonomy_mode: AutonomyMode,
}

async fn update_defense_policy(
    State(ctx): State<AppContext>,
    Json(req): Json<UpdatePolicyReq>,
) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;
    guard.engine.policy.autonomy_mode = req.autonomy_mode;
    let mut next_cfg = guard.config_store.current().clone();
    next_cfg.defense_policy.autonomy_mode = req.autonomy_mode;
    let _ = guard
        .config_store
        .commit(next_cfg, "admin", "Updated defense autonomy mode", None);
    if let Some(latest) = guard.config_store.history().first().cloned() {
        let _ = guard.store.save_config_revision(&latest);
    }
    guard.store.record_audit(
        "admin",
        "update_defense_policy",
        &format!("{:?}", req.autonomy_mode),
        "Persisted defense autonomy mode to SQLite WAL",
    );
    Json(serde_json::to_value(&guard.engine.policy).unwrap())
}

async fn get_anti_artex(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(guard.engine.anti_artex_status()).unwrap())
}

async fn upsert_canary(
    State(ctx): State<AppContext>,
    Json(mut decoy): Json<CanaryDecoy>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    // M5: a canary must be a valid, otherwise-unused IPv4 — never shadow a real device or infra IP,
    // or every legitimate connection to it becomes a "canary hit" and triggers false quarantine.
    let ip = match crate::dataplane::parse_valid_ipv4(&decoy.ip) {
        Ok(ip) => ip.to_string(),
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))),
    };
    if guard.engine.policy.protected_ips.contains(&ip) || guard.engine.get_device(&ip).is_some() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "Canary IP is already in use by a protected host or live device" })),
        );
    }
    decoy.ip = ip;
    decoy.label = decoy.label.chars().filter(|c| !c.is_control()).take(64).collect();
    guard.store.record_audit(
        "admin",
        "canary_honeypot_upsert",
        &decoy.ip,
        &format!("{} (tarpit={})", decoy.label, decoy.tarpit_enabled),
    );
    guard.engine.add_or_update_canary(decoy);
    (StatusCode::OK, Json(serde_json::to_value(guard.engine.anti_artex_status()).unwrap()))
}

async fn get_config(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::json!({
        "revision": guard.config_store.current_revision(),
        "pending_commit": guard.config_store.pending_confirm(),
        "config": guard.config_store.current().redacted(),
        "history": guard.config_store.history().into_iter().take(15).map(|r| r.redacted()).collect::<Vec<_>>(),
    }))
}

async fn get_nftables(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let nft = compile_nftables(guard.config_store.current());
    Json(serde_json::json!({
        "revision": guard.config_store.current_revision(),
        "ruleset": nft
    }))
}

async fn check_nftables(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let nft = {
        let guard = ctx.state.read().await;
        compile_nftables(guard.config_store.current())
    };
    let result = dry_run_nftables(&nft);
    Json(serde_json::to_value(result).unwrap())
}

async fn get_ai_settings(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let ai = &guard.config_store.current().ai;
    let has_api_key = ai.api_key.as_deref().map(|k| !k.is_empty()).unwrap_or(false);
    let mut red = ai.clone();
    if has_api_key {
        red.api_key = Some(malachite_config::REDACTED_SECRET.to_string());
    }
    let mut val = serde_json::to_value(red).unwrap();
    val["has_api_key"] = serde_json::json!(has_api_key);
    Json(val)
}

async fn update_ai_settings(
    State(ctx): State<AppContext>,
    Json(mut settings): Json<AiSettings>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    // Preserve existing stored API key if caller leaves it unset or sends "<redacted>"
    match settings.api_key.as_deref() {
        None | Some(malachite_config::REDACTED_SECRET) => {
            settings.api_key = cand.ai.api_key.clone();
        }
        Some("") => {
            settings.api_key = None;
        }
        Some(k) => {
            settings.api_key = Some(k.trim().to_string());
        }
    }
    cand.ai = settings.clone();
    match guard
        .config_store
        .commit(cand, "admin", "Updated Tier-2 AI provider settings", None)
    {
        Ok((rev, _)) => {
            if let Some(latest) = guard.config_store.history().first() {
                let _ = guard.store.save_config_revision(latest);
            }
            guard.store.record_audit(
                "admin",
                "update_ai_settings",
                &format!("{:?}", settings.provider),
                &format!("model={} endpoint={} (rev #{})", settings.model, settings.endpoint, rev),
            );
            let has_api_key = settings.api_key.as_deref().map(|k| !k.is_empty()).unwrap_or(false);
            let mut red = settings;
            if has_api_key {
                red.api_key = Some(malachite_config::REDACTED_SECRET.to_string());
            }
            let mut val = serde_json::to_value(red).unwrap();
            val["has_api_key"] = serde_json::json!(has_api_key);
            (StatusCode::OK, Json(val))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct AiTestReq {
    endpoint: String,
    model: String,
    api_key: Option<String>,
}

fn should_attach_saved_ai_key(configured_endpoint: &str, requested_endpoint: &str) -> bool {
    let (Ok(a), Ok(b)) = (
        reqwest::Url::parse(configured_endpoint.trim()),
        reqwest::Url::parse(requested_endpoint.trim()),
    ) else {
        return false;
    };
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

async fn ai_test_connection(
    State(ctx): State<AppContext>,
    Json(req): Json<AiTestReq>,
) -> Json<serde_json::Value> {
    let (configured_endpoint, saved_key) = {
        let guard = ctx.state.read().await;
        let ai = &guard.config_store.current().ai;
        (ai.endpoint.clone(), ai.api_key.clone())
    };
    let key_env = std::env::var("MALACHITE_AI_API_KEY").ok();
    let req_key = req.api_key.as_deref().filter(|k| !k.is_empty() && *k != malachite_config::REDACTED_SECRET);
    let same_origin = should_attach_saved_ai_key(&configured_endpoint, &req.endpoint);
    let effective_key = req_key.or_else(|| {
        if same_origin {
            saved_key.as_deref().or(key_env.as_deref())
        } else {
            None
        }
    });
    let res = test_ai_connection(&req.endpoint, &req.model, effective_key).await;
    Json(serde_json::to_value(res).unwrap())
}

async fn get_system_status(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let (ebpf_loaded, sqlite_path) = {
        let guard = ctx.state.read().await;
        (guard.ebpf_loaded, guard.store.db_path().to_string())
    };
    let status = collect_system_status(ebpf_loaded, &sqlite_path);
    Json(serde_json::to_value(status).unwrap())
}

async fn get_audit_log(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(guard.store.list_audit(100)).unwrap())
}

async fn export_config(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::json!({
        "schema": format!("malachite-os/v{}", env!("CARGO_PKG_VERSION")),
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "revision": guard.config_store.current_revision(),
        "config": guard.config_store.current().redacted(),
    }))
}

async fn get_multiwan(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let mw = &guard.config_store.current().multi_wan;
    let outage = guard.wan1_outage_simulated;
    let active_link_id = if outage { "wan2" } else { "wan1" };

    let link_health: Vec<_> = mw
        .links
        .iter()
        .map(|l| {
            let is_down = l.id == "wan1" && outage;
            let (status, rtt_ms, jitter_ms, loss_pct) = if is_down {
                ("down", 0.0, 0.0, 100.0)
            } else if l.id == "wan1" {
                ("active", 3.8, 0.4, 0.0)
            } else if outage {
                ("active_failover", 16.4, 1.9, 0.0)
            } else {
                ("standby", 16.2, 1.7, 0.0)
            };
            serde_json::json!({
                "id": l.id,
                "name": l.name,
                "interface": l.interface,
                "driver_hint": l.driver_hint,
                "priority": l.priority,
                "probe_target": l.probe_target,
                "speed_label": l.speed_label,
                "vlan_id": l.vlan_id,
                "connection_mode": l.connection_mode,
                "pppoe_username": l.pppoe_username,
                "mac_clone": l.mac_clone,
                "mtu": l.mtu,
                "status": status,
                "rtt_ms": rtt_ms,
                "jitter_ms": jitter_ms,
                "loss_pct": loss_pct,
            })
        })
        .collect();

    Json(serde_json::json!({
        "mode": mw.mode,
        "active_link_id": active_link_id,
        "wan1_outage_simulated": outage,
        "links": link_health,
    }))
}

async fn toggle_wan1_outage(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;
    guard.wan1_outage_simulated = !guard.wan1_outage_simulated;
    let outage = guard.wan1_outage_simulated;
    guard.store.record_audit(
        "admin",
        "multiwan_failover",
        if outage { "wan1 -> wan2" } else { "wan2 -> wan1" },
        if outage {
            "Simulated WAN1 10GbE fiber cut — failed over to WAN2 i350 backup"
        } else {
            "WAN1 10GbE fiber restored — failed back to primary route"
        },
    );
    Json(serde_json::json!({
        "wan1_outage_simulated": outage,
        "active_link_id": if outage { "wan2" } else { "wan1" }
    }))
}

#[derive(Deserialize)]
struct UpdateWanIspReq {
    connection_mode: String,
    vlan_id: Option<u16>,
    pppoe_username: Option<String>,
    pppoe_password: Option<String>,
    mac_clone: Option<String>,
    mtu: Option<u16>,
}

async fn update_wan1_isp(
    State(ctx): State<AppContext>,
    Json(req): Json<UpdateWanIspReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let base_wan = crate::dataplane::primary_wan_iface(&cand);
    if let Some(wan1) = cand.multi_wan.links.iter_mut().find(|l| l.id == "wan1") {
        wan1.connection_mode = req.connection_mode.clone();
        wan1.vlan_id = req.vlan_id;
        wan1.pppoe_username = req.pppoe_username.filter(|s| !s.trim().is_empty());
        if let Some(pw) = req.pppoe_password {
            if !pw.is_empty() && pw != malachite_config::REDACTED_SECRET {
                wan1.pppoe_password = Some(pw);
            }
        }
        wan1.mac_clone = req.mac_clone.filter(|s| !s.trim().is_empty());
        wan1.mtu = req.mtu.unwrap_or_else(|| {
            if req.connection_mode == "pppoe" {
                1492
            } else {
                1500
            }
        });
        wan1.interface = match req.connection_mode.as_str() {
            "pppoe" => "ppp0".into(),
            "dhcp_untagged" => base_wan.split('.').next().unwrap_or(&base_wan).to_string(),
            _ => format!("wan1.{}", req.vlan_id.unwrap_or(201)),
        };
    }
    match guard.config_store.commit(
        cand,
        "admin",
        &format!("Updated WAN1 connection profile ({})", req.connection_mode),
        None,
    ) {
        Ok((rev, _)) => {
            if let Some(latest) = guard.config_store.history().first() {
                let _ = guard.store.save_config_revision(latest);
            }
            guard.store.record_audit(
                "admin",
                "update_wan1_isp",
                &req.connection_mode,
                &format!("vlan={:?} rev=#{}", req.vlan_id, rev),
            );
            (StatusCode::OK, Json(serde_json::json!({ "revision": rev, "mode": req.connection_mode })))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn get_vlans(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(&guard.config_store.current().vlans).unwrap())
}

async fn add_vlan(
    State(ctx): State<AppContext>,
    Json(vlan): Json<VlanNetwork>,
) -> impl IntoResponse {
    if !crate::dataplane::is_valid_iface_name(&vlan.parent_interface) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid parent_interface name" })),
        );
    }
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    cand.vlans.retain(|v| v.id != vlan.id);
    cand.vlans.push(vlan.clone());
    cand.vlans.sort_by_key(|v| v.id);
    match guard
        .config_store
        .commit(cand, "admin", &format!("Configured VLAN {} ({})", vlan.id, vlan.name), None)
    {
        Ok((rev, _)) => {
            if let Some(latest) = guard.config_store.history().first() {
                let _ = guard.store.save_config_revision(latest);
            }
            guard.store.record_audit(
                "admin",
                "vlan_upsert",
                &format!("VLAN {} ({})", vlan.id, vlan.gateway_cidr),
                &format!("Parent {} (rev #{})", vlan.parent_interface, rev),
            );
            (StatusCode::OK, Json(serde_json::to_value(vlan).unwrap()))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn delete_vlan(State(ctx): State<AppContext>, Path(id): Path<u16>) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let before = cand.vlans.len();
    cand.vlans.retain(|v| v.id != id);
    if cand.vlans.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "VLAN not found" })),
        );
    }
    let _ = guard
        .config_store
        .commit(cand, "admin", &format!("Removed VLAN {}", id), None);
    guard
        .store
        .record_audit("admin", "vlan_delete", &format!("VLAN {}", id), "Removed 802.1Q interface");
    (StatusCode::OK, Json(serde_json::json!({ "deleted_vlan": id })))
}

async fn get_systemd_networkd(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::json!({
        "revision": guard.config_store.current_revision(),
        "units": compile_systemd_networkd(guard.config_store.current())
    }))
}

async fn get_threat_intel(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let feeds = &guard.config_store.current().threat_feeds;
    let total_xdp_indicators: u32 = feeds
        .iter()
        .filter(|f| f.enabled)
        .map(|f| f.indicators_loaded)
        .sum();
    Json(serde_json::json!({
        "total_xdp_indicators": total_xdp_indicators,
        "feeds": feeds
    }))
}

async fn toggle_threat_feed(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    if let Some(feed) = cand.threat_feeds.iter_mut().find(|f| f.id == id) {
        feed.enabled = !feed.enabled;
        if feed.enabled && feed.indicators_loaded == 0 {
            feed.indicators_loaded = 3_420;
        }
        let enabled = feed.enabled;
        let name = feed.name.clone();
        let _ = guard.config_store.commit(
            cand,
            "admin",
            &format!("{} Threat-Intel feed '{}'", if enabled { "Enabled" } else { "Disabled" }, name),
            None,
        );
        guard.store.record_audit(
            "admin",
            "threat_intel_toggle",
            &name,
            &format!("enabled={} (XDP LpmTrie synced)", enabled),
        );
        return (StatusCode::OK, Json(serde_json::json!({ "id": id, "enabled": enabled })));
    }
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "feed not found" })),
    )
}

fn extract_auth_token(
    headers: &HeaderMap,
    uri_query: Option<&str>,
    allow_query_token: bool,
) -> Option<String> {
    if let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(rest) = auth_val
            .strip_prefix("Bearer ")
            .or_else(|| auth_val.strip_prefix("bearer "))
        {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }

    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("malachite_session=") {
                let tok = val.trim();
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }

    if allow_query_token {
        if let Some(q) = uri_query {
            for pair in q.split('&') {
                if let Some(val) = pair.strip_prefix("token=") {
                    let tok = val.trim();
                    if !tok.is_empty() {
                        return Some(tok.to_string());
                    }
                }
            }
        }
    }

    None
}

fn required_scope_for(method: &Method, path: &str) -> Option<AuthScope> {
    if !path.starts_with("/api/") && !path.starts_with("/ws/") {
        return None;
    }
    if matches!(
        path,
        "/api/health" | "/api/auth/status" | "/api/auth/login" | "/api/auth/logout"
    ) {
        return None;
    }

    let is_read_method = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);

    // High-privilege admin-only endpoints (credentials, API keys, LLM memory/test, sim trigger, live nft/SQM/network/WG/system/TLS/AP mutations)
    if path.starts_with("/api/auth/")
        || path.starts_with("/api/ai/memory")
        || path.starts_with("/api/ai/apply-nft")
        || path == "/api/ai/test"
        || path == "/api/sim/trigger"
        || (!is_read_method
            && (path == "/api/ai/settings"
                || path == "/api/defense/policy"
                || path == "/api/sqm"
                || path.starts_with("/api/config/rules")
                || path == "/api/config/commit"
                || path == "/api/config/confirm"
                || path == "/api/config/rollback"
                || path == "/api/config/import"
                || path.starts_with("/api/config/restore/")
                || path.starts_with("/api/firewall/")
                || path.starts_with("/api/dhcp/")
                || path.starts_with("/api/qos/rules")
                || path.starts_with("/api/dns-shield/overrides")
                || path == "/api/dns-shield/flush"
                || path.starts_with("/api/network/")
                || path.starts_with("/api/anti-artex/")
                || path == "/api/modules"
                || path.starts_with("/api/wireguard")
                || path.starts_with("/api/wireless/ap/")
                || path.starts_with("/api/system/settings")
                || path.starts_with("/api/system/tls")
                || path == "/api/system/power"))
    {
        return Some(AuthScope::Admin);
    }

    if is_read_method {
        Some(AuthScope::Read)
    } else {
        Some(AuthScope::Write)
    }
}

async fn auth_middleware(State(ctx): State<AppContext>, mut req: Request, next: Next) -> Response {
    let Some(required) = required_scope_for(req.method(), req.uri().path()) else {
        return next.run(req).await;
    };

    let (identity, must_change_password) = {
        let guard = ctx.state.read().await;
        if !guard.auth.enforce_auth {
            drop(guard);
            return next.run(req).await;
        }
        let allow_query = req.uri().path() == "/ws/telemetry";
        let Some(token) = extract_auth_token(req.headers(), req.uri().query(), allow_query) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Authentication required" })),
            )
                .into_response();
        };
        let Some(id) = guard.auth.authenticate_bearer(&token) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Invalid, expired, or revoked credentials" })),
            )
                .into_response();
        };
        (id, guard.auth.must_change_password())
    };

    if must_change_password && req.uri().path() != "/api/auth/password" {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Password rotation required before using appliance API",
                "must_change_password": true
            })),
        )
            .into_response();
    }

    if !identity.scope.allows(required) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Insufficient token scope",
                "required": required,
                "actual": identity.scope
            })),
        )
            .into_response();
    }

    req.extensions_mut().insert(identity);
    next.run(req).await
}

async fn get_auth_status(
    State(ctx): State<AppContext>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let identity = extract_auth_token(&headers, None, false)
        .and_then(|t| guard.auth.authenticate_bearer(&t));
    let authenticated = !guard.auth.enforce_auth || identity.is_some();
    Json(serde_json::json!({
        "enforce_auth": guard.auth.enforce_auth,
        "authenticated": authenticated,
        "principal": identity.as_ref().map(|i| i.principal.clone()),
        "scope": identity.as_ref().map(|i| i.scope),
        "is_session": identity.as_ref().map(|i| i.is_session).unwrap_or(false),
        "must_change_password": if authenticated { guard.auth.must_change_password() } else { false },
        "active_api_tokens": if authenticated { guard.auth.tokens.len() } else { 0 },
        "default_user": "admin",
        "tls_ready": guard.tls.is_enabled()
    }))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn auth_login(
    State(ctx): State<AppContext>,
    peer: Option<ConnectInfo<SocketAddr>>,
    peer_tls: Option<axum::Extension<crate::tls::PeerTls>>,
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    let client_key = peer
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "local".to_string());
    // Set Secure cookie flag strictly from the real TLS connection state (never X-Forwarded-Proto).
    let is_https = peer_tls.map(|t| t.0 .0).unwrap_or(false);

    let (salt, expected_hash) = {
        let mut guard = ctx.state.write().await;
        if let Err(retry_after) = guard.auth.check_rate_limit(&client_key) {
            guard.store.record_audit(
                &req.username,
                "auth_rate_limited",
                &client_key,
                &format!("Locked out for {}s", retry_after),
            );
            return (
                StatusCode::TOO_MANY_REQUESTS,
                HeaderMap::new(),
                Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Too many failed login attempts. Try again in {}s.", retry_after),
                    "retry_after_secs": retry_after
                })),
            );
        }
        guard.auth.password_material()
    };

    let valid = if req.username == "admin" {
        let cand_pw = req.password.clone();
        let salt_bg = salt.clone();
        let hash_bg = expected_hash.clone();
        tokio::task::spawn_blocking(move || {
            crate::auth::verify_password_hash(&cand_pw, &salt_bg, &hash_bg)
        })
        .await
        .unwrap_or(false)
    } else {
        false
    };

    let mut guard = ctx.state.write().await;
    let password_unchanged = guard.auth.password_material().1 == expected_hash;
    if valid && password_unchanged {
        guard.auth.clear_login_failures(&client_key);
        let (token, expires_at) = guard.auth.issue_session_token(&req.username);
        let must_change_password = guard.auth.must_change_password();
        guard
            .store
            .record_audit("admin", "auth_login", &client_key, "Issued HMAC-SHA256 session token");

        let mut resp_headers = HeaderMap::new();
        let secure_flag = if is_https { "; Secure" } else { "" };
        let cookie_val = format!(
            "malachite_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200{}",
            token, secure_flag
        );
        if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
            resp_headers.insert(header::SET_COOKIE, hv);
        }

        (
            StatusCode::OK,
            resp_headers,
            Json(serde_json::json!({
                "ok": true,
                "token": token,
                "expires_at": expires_at,
                "must_change_password": must_change_password
            })),
        )
    } else {
        guard.auth.record_login_failure(&client_key);
        let enforce = guard.auth.enforce_auth;
        guard
            .store
            .record_audit(&req.username, "auth_failed", &client_key, "Invalid credentials");
        let msg = if enforce {
            "Invalid username or password"
        } else {
            "Invalid credentials (dev-sim default: admin / malachite)"
        };
        (
            StatusCode::UNAUTHORIZED,
            HeaderMap::new(),
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
    }
}

async fn auth_logout(State(ctx): State<AppContext>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(tok) = extract_auth_token(&headers, None, false) {
        let mut guard = ctx.state.write().await;
        if guard.auth.revoke_session_token(&tok) {
            guard
                .store
                .record_audit("admin", "auth_logout", "web-ui", "Revoked HMAC session jti");
        }
    }
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("malachite_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"),
    );
    (StatusCode::OK, resp_headers, Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    current_password: String,
    new_password: String,
}

async fn change_admin_password(
    State(ctx): State<AppContext>,
    peer_tls: Option<axum::Extension<crate::tls::PeerTls>>,
    Json(req): Json<ChangePasswordReq>,
) -> impl IntoResponse {
    let secure_flag = if peer_tls.map(|t| t.0 .0).unwrap_or(false) { "; Secure" } else { "" };
    if req.new_password.len() < 12 {
        return (
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            Json(serde_json::json!({ "ok": false, "error": "New password must be at least 12 characters" })),
        );
    }
    let (old_salt, old_hash) = {
        let guard = ctx.state.read().await;
        guard.auth.password_material()
    };
    let cur_pw = req.current_password.clone();
    let new_pw = req.new_password.clone();
    let old_hash_cmp = old_hash.clone();
    let hashed = tokio::task::spawn_blocking(move || -> Result<(String, String), String> {
        if !crate::auth::verify_password_hash(&cur_pw, &old_salt, &old_hash_cmp) {
            return Err("Current password is incorrect".into());
        }
        Ok(crate::auth::hash_new_password(&new_pw))
    })
    .await
    .map_err(|e| format!("Password hashing task failed: {}", e))
    .and_then(|res| res);

    let mut guard = ctx.state.write().await;
    let rotate_res = match hashed {
        Ok((new_salt, new_hash)) => guard
            .auth
            .apply_rotated_password(&old_hash, new_salt, new_hash),
        Err(e) => Err(e),
    };
    match rotate_res {
        Ok(()) => {
            guard.store.record_audit(
                "admin",
                "password_rotated",
                "admin",
                "Admin password rotated; session key rotated & API tokens revoked",
            );
            // Re-issue a session for the operator who just rotated, under the new signing key.
            let (token, expires_at) = guard.auth.issue_session_token("admin");
            let mut resp_headers = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&format!(
                "malachite_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200{}",
                token, secure_flag
            )) {
                resp_headers.insert(header::SET_COOKIE, hv);
            }
            (
                StatusCode::OK,
                resp_headers,
                Json(serde_json::json!({
                    "ok": true,
                    "sessions_revoked": true,
                    "api_tokens_revoked": true,
                    "expires_at": expires_at
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

async fn list_api_tokens(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(&guard.auth.tokens).unwrap())
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
    scope: Option<String>,
}

async fn create_api_token(
    State(ctx): State<AppContext>,
    Json(req): Json<CreateTokenReq>,
) -> impl IntoResponse {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Token name must be 1..=64 characters" })),
        );
    }
    let scope = req.scope.unwrap_or_else(|| "read_write".into());
    if AuthScope::parse(&scope).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid scope (allowed: read_only, read_write, admin)" })),
        );
    }
    let mut guard = ctx.state.write().await;
    let (record, plaintext) = guard.auth.create_api_token(name, &scope);
    guard.store.record_audit(
        "admin",
        "api_token_created",
        &record.name,
        &format!("scope={} prefix={}", record.scope, record.prefix),
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "record": record,
            "plaintext_token": plaintext
        })),
    )
}

async fn revoke_api_token(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    if guard.auth.revoke_api_token(&id) {
        guard
            .store
            .record_audit("admin", "api_token_revoked", &id, "Revoked API automation key");
        (StatusCode::OK, Json(serde_json::json!({ "revoked": id })))
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "token not found" })),
        )
    }
}

async fn diff_config(
    State(ctx): State<AppContext>,
    Json(mut candidate): Json<RouterConfig>,
) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    candidate.restore_secrets_from(guard.config_store.current());
    match guard.config_store.diff(&candidate) {
        Ok(diff) => (StatusCode::OK, Json(serde_json::to_value(diff).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct CommitReq {
    config: RouterConfig,
    message: Option<String>,
    confirm_secs: Option<i64>,
}

async fn commit_config(
    State(ctx): State<AppContext>,
    Json(req): Json<CommitReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut req = req;
    let msg = req.message.take().unwrap_or_else(|| "Web UI configuration commit".into());
    req.config.restore_secrets_from(guard.config_store.current());
    match guard
        .config_store
        .commit(req.config.clone(), "admin", &msg, req.confirm_secs)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(nft) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "revision": rev,
                    "pending_commit": pending,
                    "nftables": nft
                })),
            ),
            Err(nft_err) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("nftables apply failed; commit rolled back: {}", nft_err)
                })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn add_firewall_rule(
    State(ctx): State<AppContext>,
    Json(rule): Json<FirewallRule>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    cand.firewall_rules.insert(0, rule.clone());
    match guard
        .config_store
        .commit(cand, "admin", &format!("Added firewall rule '{}'", rule.name), Some(60))
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit(
                    "admin",
                    "add_firewall_rule",
                    &rule.name,
                    &format!("Committed revision #{} (60s commit-confirm)", rev),
                );
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "revision": rev,
                        "pending_commit": pending,
                        "config": guard.config_store.current().redacted()
                    })),
                )
            }
            Err(nft_err) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("nftables apply failed; commit rolled back: {}", nft_err)
                })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn confirm_config(State(ctx): State<AppContext>) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    match guard.config_store.confirm() {
        Ok(rev) => {
            let _ = guard.store.clear_pending_confirm();
            (StatusCode::OK, Json(serde_json::json!({ "confirmed_revision": rev })))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn rollback_config(State(ctx): State<AppContext>) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    match guard.apply_rollback_and_sync() {
        Ok(rev) => {
            guard
                .store
                .record_audit("admin", "config_rollback", &format!("rev#{}", rev), "Rolled back configuration & kernel ruleset");
            (StatusCode::OK, Json(serde_json::json!({ "rolled_back_to": rev })))
        }
        Err(e) => {
            let status = if e.contains("previous revision") || e.contains("NoPreviousRevision") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, Json(serde_json::json!({ "error": e })))
        }
    }
}

async fn restore_config_revision(
    State(ctx): State<AppContext>,
    Path(target_rev): Path<u64>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    match guard.config_store.restore_revision(target_rev, "admin") {
        Ok(new_rev) => match guard.finalize_nft_commit(None) {
            Ok(_) => {
                guard.store.record_audit(
                    "admin",
                    "time_travel_restore",
                    &format!("rev#{} -> rev#{}", target_rev, new_rev),
                    "Restored historical configuration snapshot",
                );
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "restored_from": target_rev,
                        "new_revision": new_rev
                    })),
                )
            }
            Err(nft_err) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": format!("nftables apply failed during restore: {}", nft_err)
                })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct CreatePeerReq {
    name: String,
    allowed_ips: Option<String>,
}

async fn create_wireguard_peer(
    State(ctx): State<AppContext>,
    Json(req): Json<CreatePeerReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();

    // Allocate next free /32 IP in 10.66.0.0/24 starting at .2
    let Some(next_octet) = (2u8..=250).find(|o| {
        let ip_prefix = format!("10.66.0.{}/32", o);
        !cand.wireguard.peers.iter().any(|p| p.assigned_ip == ip_prefix)
    }) else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "WireGuard address pool 10.66.0.2-250 is exhausted" })),
        );
    };

    let (client_priv, client_pub) = generate_wireguard_keypair();
    let peer = WireGuardPeer {
        id: format!("wg-{}", &uuid::Uuid::new_v4().to_string()[..8]),
        name: req.name.trim().to_string(),
        public_key: client_pub,
        assigned_ip: format!("10.66.0.{}/32", next_octet),
        allowed_ips: req.allowed_ips.unwrap_or_else(|| "0.0.0.0/0, ::/0".into()),
        created_at: chrono::Utc::now().to_rfc3339(),
        enabled: true,
    };

    let client_config = render_wireguard_client_conf(&cand.wireguard, &peer, &client_priv);
    cand.wireguard.peers.push(peer.clone());

    match guard
        .config_store
        .commit(cand, "admin", &format!("Provisioned WireGuard peer '{}'", peer.name), None)
    {
        Ok((rev, _)) => {
            if let Some(latest) = guard.config_store.history().first() {
                let _ = guard.store.save_config_revision(latest);
            }
            if guard.apply_kernel {
                let wg = guard.config_store.current().wireguard.clone();
                let sdir = guard.state_dir.clone();
                if let Err(err) = crate::dataplane::apply_wireguard_kernel(&wg, &sdir) {
                    tracing::warn!("WireGuard kernel sync failed on peer add: {}", err);
                }
            }
            guard.store.record_audit(
                "admin",
                "wireguard_add_peer",
                &peer.name,
                &format!("Assigned {} (RFC 7748 Curve25519, rev #{})", peer.assigned_ip, rev),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "peer": peer,
                    "client_config": client_config,
                    "revision": rev
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn delete_wireguard_peer(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let before = cand.wireguard.peers.len();
    cand.wireguard.peers.retain(|p| p.id != id);
    if cand.wireguard.peers.len() == before {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "peer not found" })),
        );
    }
    let _ = guard
        .config_store
        .commit(cand, "admin", &format!("Revoked WireGuard peer {}", id), None);
    if let Some(latest) = guard.config_store.history().first() {
        let _ = guard.store.save_config_revision(latest);
    }
    if guard.apply_kernel {
        let wg = guard.config_store.current().wireguard.clone();
        let sdir = guard.state_dir.clone();
        if let Err(err) = crate::dataplane::apply_wireguard_kernel(&wg, &sdir) {
            tracing::warn!("WireGuard kernel sync failed on peer revoke: {}", err);
        }
    }
    guard
        .store
        .record_audit("admin", "wireguard_revoke_peer", &id, "Revoked peer key");
    (StatusCode::OK, Json(serde_json::json!({ "revoked": id })))
}

async fn get_sqm(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let sqm = &guard.config_store.current().sqm;
    let grade = if sqm.enabled && sqm.per_host_fairness {
        "A+"
    } else if sqm.enabled {
        "A"
    } else {
        "C (Unshaped)"
    };
    Json(serde_json::json!({
        "config": sqm,
        "bufferbloat_grade": grade,
        "tc_script": compile_sqm_cake(sqm),
    }))
}

async fn get_qos_status(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(guard.qos.snapshot()).unwrap())
}

#[derive(Deserialize)]
struct ToggleQosReq {
    enabled: bool,
}

async fn toggle_qos_tuner(
    State(ctx): State<AppContext>,
    Json(req): Json<ToggleQosReq>,
) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;
    guard.qos.set_enabled(req.enabled);
    guard.store.record_audit(
        "admin",
        "ml_qos_toggle",
        "cake_diffserv4",
        &format!("Adaptive ML Gaming/Voice QoS enabled={}", req.enabled),
    );
    Json(serde_json::to_value(guard.qos.snapshot()).unwrap())
}

/// Simulate a saturated 900 Mbps Steam download + NAS cloud backup running simultaneously
/// alongside a 128Hz Competitive FPS match and Discord Voice call!
async fn simulate_gaming_under_load(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;

    guard.qos.classify_and_track(QosFeatureInput {
        flow_key: "192.168.10.10->162.249.72.1:57123".into(),
        src_ip: "192.168.10.10".into(),
        dst_ip: "162.249.72.1".into(),
        dst_port: 57123,
        proto: "UDP".into(),
        app_hint: "Competitive FPS 128Hz (Ephemeral UDP)".into(),
        bytes_out: 8_400,
        bytes_in: 11_200,
        packets: 128,
        pps: 128.0,
        iat_jitter_ms: 0.38,
    });
    guard.qos.classify_and_track(QosFeatureInput {
        flow_key: "192.168.10.10->66.22.244.12:50004".into(),
        src_ip: "192.168.10.10".into(),
        dst_ip: "66.22.244.12".into(),
        dst_port: 50004,
        proto: "UDP".into(),
        app_hint: "Discord Voice (Opus 50pps)".into(),
        bytes_out: 3_600,
        bytes_in: 3_900,
        packets: 50,
        pps: 50.0,
        iat_jitter_ms: 0.44,
    });
    guard.qos.classify_and_track(QosFeatureInput {
        flow_key: "192.168.10.10->155.133.248.34:443".into(),
        src_ip: "192.168.10.10".into(),
        dst_ip: "155.133.248.34".into(),
        dst_port: 443,
        proto: "TCP".into(),
        app_hint: "Steam CDN 900Mbps Bulk Download".into(),
        bytes_out: 64_000,
        bytes_in: 112_500_000,
        packets: 76_000,
        pps: 76_000.0,
        iat_jitter_ms: 0.12,
    });
    guard.qos.classify_and_track(QosFeatureInput {
        flow_key: "192.168.10.20->52.94.236.248:443".into(),
        src_ip: "192.168.10.20".into(),
        dst_ip: "52.94.236.248".into(),
        dst_port: 443,
        proto: "TCP".into(),
        app_hint: "Synology NAS S3 Cloud Backup".into(),
        bytes_out: 68_000_000,
        bytes_in: 48_000,
        packets: 46_000,
        pps: 46_000.0,
        iat_jitter_ms: 0.18,
    });

    // Simulate heavy ISP queue pressure (raw unshaped RTT would spike to 68ms!)
    guard.qos.observe_wan_rtt(68.0, true);
    guard.store.record_audit(
        "malachite-qos",
        "adaptive_gaming_boost",
        "cake_diffserv4",
        &guard.qos.tuner.last_adjustment_reason.clone(),
    );

    Json(serde_json::to_value(guard.qos.snapshot()).unwrap())
}

async fn update_sqm(
    State(ctx): State<AppContext>,
    Json(sqm): Json<SqmCakeConfig>,
) -> impl IntoResponse {
    if !crate::dataplane::is_valid_iface_name(&sqm.wan_interface) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid wan_interface name" })),
        );
    }
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    cand.sqm = sqm.clone();
    match guard
        .config_store
        .commit(cand, "admin", "Updated Linux CAKE Anti-Bufferbloat SQM", None)
    {
        Ok((rev, _)) => {
            if let Some(latest) = guard.config_store.history().first() {
                let _ = guard.store.save_config_revision(latest);
            }
            let tc_script = compile_sqm_cake(&sqm);
            if guard.apply_kernel {
                let _ = crate::dataplane::apply_sqm_script(&tc_script);
            }
            guard.store.record_audit(
                "admin",
                "update_sqm_cake",
                &sqm.wan_interface,
                &format!("{}M↓ / {}M↑ ({:?}, rev #{})", sqm.download_mbps, sqm.upload_mbps, sqm.framing, rev),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "config": sqm,
                    "tc_script": tc_script,
                    "revision": rev
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn get_dns_shield(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let sinkholed: Vec<_> = guard
        .ai_sinkholed_domains
        .iter()
        .map(|(ts, domain, reason)| {
            serde_json::json!({
                "timestamp": ts,
                "domain": domain,
                "reason": reason
            })
        })
        .collect();
    Json(serde_json::json!({
        "config": guard.config_store.current().dns_shield,
        "queries_total": guard.dns_queries_total,
        "queries_blocked": guard.dns_queries_blocked,
        "sinkholed_feed": sinkholed
    }))
}

async fn update_dns_shield(
    State(ctx): State<AppContext>,
    Json(dns): Json<DnsShieldConfig>,
) -> impl IntoResponse {
    let upstream = dns.upstream_dot.clone();
    let enabled = dns.enabled;
    let dga = dns.auto_sinkhole_ai_dga;
    match crate::features_api::commit_dns_config_with_sync(
        &ctx,
        "admin",
        "Updated DNS Shield & AI DGA Sinkhole policy".to_string(),
        "update_dns_shield",
        &upstream,
        |rev| format!("enabled={} ai_dga_sinkhole={} (rev #{})", enabled, dga, rev),
        |cand| {
            cand.dns_shield = dns.clone();
            true
        },
    )
    .await
    {
        Ok(_) => (StatusCode::OK, Json(serde_json::to_value(dns).unwrap())).into_response(),
        Err((code, msg)) => (code, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AddDnsBlockReq {
    domain: String,
}

async fn add_dns_block(
    State(ctx): State<AppContext>,
    Json(req): Json<AddDnsBlockReq>,
) -> impl IntoResponse {
    let domain = req.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match crate::features_api::commit_dns_config_with_sync(
        &ctx,
        "admin",
        format!("DNS Shield blocked '{}'", domain),
        "dns_shield_block",
        &domain,
        |_| "Added to custom DNS sinkhole".to_string(),
        |cand| {
            if !domain.is_empty() && !cand.dns_shield.custom_blocked_domains.contains(&domain) {
                cand.dns_shield.custom_blocked_domains.insert(0, domain.clone());
                true
            } else {
                false
            }
        },
    )
    .await
    {
        Ok((_, cfg)) => (StatusCode::OK, Json(serde_json::to_value(&cfg.dns_shield).unwrap())).into_response(),
        Err((code, msg)) => (code, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AiChatReq {
    prompt: String,
    api_key: Option<String>,
}

async fn ai_chat(State(ctx): State<AppContext>, Json(req): Json<AiChatReq>) -> Json<serde_json::Value> {
    let (settings, telemetry_ctx) = {
        let mut guard = ctx.state.write().await;
        let active_config = guard.config_store.current().clone();
        let settings = active_config.ai.clone();
        let memories = guard.store.list_ai_memory(8);
        let operator_memory: Vec<String> = memories
            .iter()
            .map(|m| format!("- [{}] {}: {}", m.kind, m.subject, m.note))
            .collect();
        let telemetry_ctx = TelemetryContext {
            devices: guard.engine.devices(),
            threats: guard.engine.recent_threats(),
            mitigations: guard.engine.active_mitigations(),
            active_config,
            operator_memory,
        };
        (settings, telemetry_ctx)
    };

    let key_env = std::env::var("MALACHITE_AI_API_KEY").ok();
    let effective_key = req
        .api_key
        .as_deref()
        .filter(|k| !k.is_empty() && *k != malachite_config::REDACTED_SECRET)
        .or(settings.api_key.as_deref().filter(|k| !k.is_empty()))
        .or(key_env.as_deref());
    let resp = handle_copilot_query(&req.prompt, &settings, &telemetry_ctx, effective_key).await;
    Json(serde_json::to_value(resp).unwrap())
}

#[derive(Deserialize)]
struct AddAiMemoryReq {
    kind: Option<String>,
    subject: String,
    note: String,
}

async fn list_ai_memory(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    Json(serde_json::to_value(guard.store.list_ai_memory(30)).unwrap())
}

async fn add_ai_memory(
    State(ctx): State<AppContext>,
    Json(req): Json<AddAiMemoryReq>,
) -> impl IntoResponse {
    let kind: String = req
        .kind
        .as_deref()
        .unwrap_or("operator_rule")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    let subject: String = req
        .subject
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let note: String = req
        .note
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();

    if subject.is_empty() || subject.len() > 80 || note.is_empty() || note.len() > 240 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "subject (1..=80 chars) and note (1..=240 chars) are required"
            })),
        );
    }
    let clean_note = malachite_ai::sanitize_untrusted_telemetry(&note);
    let guard = ctx.state.read().await;
    let id = guard
        .store
        .save_ai_memory(&kind, &subject, &clean_note)
        .unwrap_or(0);
    guard
        .store
        .record_audit("admin", "ai_memory_add", &subject, &clean_note);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": id > 0, "id": id })),
    )
}

async fn delete_ai_memory(
    State(ctx): State<AppContext>,
    Path(id): Path<i64>,
) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let deleted = guard.store.delete_ai_memory(id);
    Json(serde_json::json!({ "ok": deleted, "id": id }))
}

async fn get_system_hardware(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let wan = {
        let guard = ctx.state.read().await;
        guard.config_store.current().sqm.wan_interface.clone()
    };
    let snap = crate::dataplane::read_hardware_telemetry(&wan);
    Json(serde_json::to_value(snap).unwrap())
}

async fn run_live_audit(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let (wan, ai_endpoint, tls_enabled) = {
        let guard = ctx.state.read().await;
        let cfg = guard.config_store.current();
        (
            crate::dataplane::primary_wan_iface(cfg),
            cfg.ai.endpoint.clone(),
            guard.tls.is_enabled(),
        )
    };

    // 1. Live multi-sample WAN RTT & Jitter (4 samples to 1.1.1.1:443)
    let mut rtts = Vec::new();
    for _ in 0..4 {
        let t0 = std::time::Instant::now();
        if tokio::time::timeout(
            std::time::Duration::from_millis(1200),
            tokio::net::TcpStream::connect("1.1.1.1:443"),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
        {
            rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let avg_rtt = if rtts.is_empty() { 0.0 } else { rtts.iter().sum::<f64>() / rtts.len() as f64 };
    let jitter = if rtts.len() >= 2 {
        let min_r = rtts.iter().cloned().fold(f64::INFINITY, f64::min);
        let max_r = rtts.iter().cloned().fold(0.0_f64, f64::max);
        max_r - min_r
    } else {
        0.0
    };

    // 2. Local Unbound DNS reachability latency
    let dns_t0 = std::time::Instant::now();
    let unbound_ok = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::TcpStream::connect("127.0.0.1:53"),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    let dns_ms = dns_t0.elapsed().as_secs_f64() * 1000.0;

    // 3. Hardware + Native XDP + CAKE 4-tin state + Suricata IDS + nftables firewall check
    let wan_clone = wan.clone();
    let (hw, suricata_active, suricata_rule_kb, nft_ok, nft_detail) =
        tokio::task::spawn_blocking(move || {
            let hw = crate::dataplane::read_hardware_telemetry(&wan_clone);

            let suri_active = std::process::Command::new("systemctl")
                .args(["is-active", "--quiet", "suricata"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let rule_bytes = [
                "/var/lib/suricata/rules/suricata.rules",
                "/var/lib/malachite/suricata/suricata.rules",
            ]
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
            .max()
            .unwrap_or(0);

            let (nft_ok, nft_detail) = match std::process::Command::new("nft")
                .args(["list", "table", "inet", "malachite"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let body = String::from_utf8_lossy(&out.stdout);
                    let drop_policy = body.contains("policy drop;");
                    let forward_section = body.split("chain forward").nth(1).unwrap_or("");
                    let iot_iso = forward_section.contains("iifname \"br-lan.10\" oifname")
                        && forward_section.contains("drop");
                    if drop_policy && iot_iso {
                        (
                            true,
                            "ACTIVE inet malachite • default-drop + IPv4/IPv6 IoT isolation".to_string(),
                        )
                    } else if drop_policy {
                        (
                            false,
                            "Default-drop active, but missing interface-based IoT isolation".to_string(),
                        )
                    } else {
                        (false, "inet malachite missing default-drop policy".to_string())
                    }
                }
                _ => (false, "table inet malachite not loaded".to_string()),
            };

            (hw, suri_active, rule_bytes / 1024, nft_ok, nft_detail)
        })
        .await
        .unwrap_or_else(|_| {
            (
                crate::dataplane::read_hardware_telemetry(&wan),
                false,
                0,
                false,
                "Audit worker failed".to_string(),
            )
        });

    // 4. On-Box AI Health Check
    let ai_health_url = ai_endpoint
        .replace("/v1/chat/completions", "/health")
        .replace("/chat/completions", "/health");
    let ai_t0 = std::time::Instant::now();
    let ai_ok = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()
        .map(|c| async move {
            c.get(&ai_health_url)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
        });
    let ai_healthy = match ai_ok {
        Some(fut) => fut.await,
        None => false,
    };
    let ai_ms = ai_t0.elapsed().as_secs_f64() * 1000.0;

    let mut score = 100i32;
    let mut checks = Vec::new();
    checks.push(serde_json::json!({
        "name": "Native eBPF/XDP (xdpdrv / xdpgeneric)",
        "ok": hw.xdp.active,
        "detail": if hw.xdp.active {
            format!("ACTIVE on {} • {} pkts inspected • {} XDP drops", wan, hw.xdp.rx_packets, hw.xdp.dropped_blocklist)
        } else {
            "Not attached".into()
        }
    }));
    if !hw.xdp.active { score -= 12; }

    let cake_ok = !hw.cake_tins.is_empty();
    checks.push(serde_json::json!({
        "name": "Linux CAKE diffserv4 SQM",
        "ok": cake_ok,
        "detail": if cake_ok {
            format!("ACTIVE on {} • {} tins • {} drops / {} pkts", wan, hw.cake_tins.len(), hw.cake_total_drops, hw.cake_total_packets)
        } else {
            format!("No CAKE qdisc on {}", wan)
        }
    }));
    if !cake_ok { score -= 10; }

    let wan_ok = !rtts.is_empty() && jitter < 8.0;
    checks.push(serde_json::json!({
        "name": "WAN Latency & Jitter (1.1.1.1)",
        "ok": wan_ok,
        "detail": format!("Avg {:.1} ms • Jitter {:.2} ms ({} probes)", avg_rtt, jitter, rtts.len())
    }));
    if !wan_ok { score -= 8; }

    checks.push(serde_json::json!({
        "name": "Local Unbound DNS (.lan + Cache)",
        "ok": unbound_ok,
        "detail": if unbound_ok { format!("ONLINE on 127.0.0.1:53 ({:.2} ms)", dns_ms) } else { "Unreachable".into() }
    }));
    if !unbound_ok { score -= 12; }

    checks.push(serde_json::json!({
        "name": "On-Box Malachite-NetSec-3B AI",
        "ok": ai_healthy,
        "detail": if ai_healthy { format!("ONLINE local CPU inference ({:.1} ms health)", ai_ms) } else { "Offline".into() }
    }));
    if !ai_healthy { score -= 8; }

    let suri_ok = suricata_active && suricata_rule_kb > 0;
    checks.push(serde_json::json!({
        "name": "Suricata IDS/IPS Engine",
        "ok": suri_ok,
        "detail": if suri_ok {
            format!("ACTIVE • {} KB rules loaded • EVE JSON wired", suricata_rule_kb)
        } else if suricata_active {
            "ACTIVE but 0 rules loaded (/var/lib/suricata/rules/suricata.rules missing)".into()
        } else {
            "FAILED / OFFLINE — signature IDS disabled".into()
        }
    }));
    if !suri_ok { score -= 15; }

    checks.push(serde_json::json!({
        "name": "Admin Web UI TLS / HTTPS",
        "ok": tls_enabled,
        "detail": if tls_enabled {
            "ENABLED (native rustls HTTPS + 307 redirect + Secure cookies)"
        } else {
            "PLAINTEXT HTTP on :8443 — enable TLS in Settings & AI"
        }
    }));
    if !tls_enabled { score -= 10; }

    checks.push(serde_json::json!({
        "name": "nftables Firewall & IoT Isolation",
        "ok": nft_ok,
        "detail": nft_detail
    }));
    if !nft_ok { score -= 15; }

    let temp_ok = hw.cpu_temp_c.map(|t| t < 85.0).unwrap_or(true);
    checks.push(serde_json::json!({
        "name": "Hardware Thermal & Storage Health",
        "ok": temp_ok,
        "detail": format!(
            "CPU {:.1}°C • PCH {:.1}°C • /var {:.1}/{:.1} GB free",
            hw.cpu_temp_c.unwrap_or(0.0),
            hw.pch_temp_c.unwrap_or(0.0),
            hw.var_avail_gb,
            hw.var_total_gb
        )
    }));
    if !temp_ok { score -= 10; }

    let grade = if score >= 95 { "A+" } else if score >= 85 { "A" } else if score >= 75 { "B" } else { "C" };
    Json(serde_json::json!({
        "grade": grade,
        "score": score.max(0),
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "wan_avg_rtt_ms": (avg_rtt * 100.0).round() / 100.0,
        "wan_jitter_ms": (jitter * 100.0).round() / 100.0,
        "checks": checks,
        "hardware": hw,
    }))
}

async fn get_wireless_ap(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let (ap_cfg, ap_enabled) = {
        let guard = ctx.state.read().await;
        let wap = guard.config_store.current().modules.wireless_ap.clone();
        let enabled = wap.enabled;
        (wap, enabled)
    };
    let ap_url = std::env::var("MALACHITE_AP_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| ap_cfg.stats_url.trim().to_string());

    if !ap_enabled {
        return Json(serde_json::json!({
            "ok": false,
            "disabled": true,
            "error": "Wireless AP module is disabled. Enable it in Settings & AI -> Modules & Add-Ons."
        }));
    }
    if ap_url.is_empty() {
        return Json(serde_json::json!({
            "ok": false,
            "error": "No Wireless AP stats URL configured. Set it in Settings & AI -> Modules & Add-Ons."
        }));
    }

    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(2500))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return Json(serde_json::json!({ "ok": false, "error": e.to_string(), "ap_url": ap_url }));
        }
    };

    let resp = match client.get(&ap_url).send().await {
        Ok(r) => r,
        Err(e) => {
            return Json(serde_json::json!({ "ok": false, "error": format!("AP unreachable: {}", e), "ap_url": ap_url }));
        }
    };

    let mut data: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            return Json(serde_json::json!({ "ok": false, "error": format!("Invalid AP telemetry JSON: {}", e), "ap_url": ap_url }));
        }
    };

    // Build MAC -> IP lookup from router kernel neighbor table (covers LAN & VLANs)
    let mut mac_to_ip: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "neigh", "show"])
        .output()
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(ll_idx) = parts.iter().position(|&p| p == "lladdr") {
                    if let (Some(ip), Some(mac)) = (parts.first(), parts.get(ll_idx + 1)) {
                        mac_to_ip.insert(mac.to_ascii_lowercase(), (*ip).to_string());
                    }
                }
            }
        }
    }

    // Build IP -> hostname lookup from malachite-ml known device profiles
    let ip_to_host: std::collections::HashMap<String, String> = {
        let guard = ctx.state.read().await;
        guard
            .engine
            .devices()
            .into_iter()
            .map(|d| (d.ip, d.hostname))
            .collect()
    };

    if let Some(stations) = data.get_mut("stations").and_then(|s| s.as_array_mut()) {
        for st in stations.iter_mut() {
            let mac = st["mac"].as_str().unwrap_or("").to_ascii_lowercase();
            let ip = mac_to_ip.get(&mac).cloned().unwrap_or_default();
            let hostname = if !ip.is_empty() {
                ip_to_host.get(&ip).cloned().unwrap_or_else(|| {
                    malachite_ml::resolve_known_lan_device(&ip).0
                })
            } else {
                "wifi-client".to_string()
            };
            if let Some(obj) = st.as_object_mut() {
                obj.insert("ip".into(), serde_json::Value::String(ip));
                obj.insert("hostname".into(), serde_json::Value::String(hostname));
            }
        }
    }

    if let Some(obj) = data.as_object_mut() {
        if !ap_cfg.mgmt_url.trim().is_empty() {
            obj.insert("luci_url".into(), serde_json::Value::String(ap_cfg.mgmt_url.trim().to_string()));
        }
    }

    Json(data)
}

async fn get_ai_triage(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let guard = ctx.state.read().await;
    let items: Vec<_> = guard.ai_triage_verdicts.iter().cloned().collect();
    Json(serde_json::to_value(items).unwrap())
}

#[derive(Deserialize)]
struct NftSnippetReq {
    snippet: String,
}

fn validate_specific_non_mgmt_saddr(tok: &str, is_v6: bool) -> Result<(), String> {
    let clean = tok.trim().trim_matches(|c| c == '{' || c == '}' || c == ',');
    if clean.is_empty() || clean == "__q__" {
        return Err("Refused by Anti-Lockout Guard: invalid source address in input drop rule".into());
    }
    let (ip_str, prefix_opt) = match clean.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (clean, None),
    };
    if !is_v6 {
        let addr: std::net::Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("Refused by Anti-Lockout Guard: invalid IPv4 saddr '{}'", clean))?;
        let prefix: u8 = match prefix_opt {
            Some(p) => p
                .parse()
                .ok()
                .filter(|&n: &u8| n <= 32)
                .ok_or_else(|| format!("Refused by Anti-Lockout Guard: invalid IPv4 CIDR '{}'", clean))?,
            None => 32,
        };
        if prefix < 24 {
            return Err(format!(
                "Refused by Anti-Lockout Guard: overly broad IPv4 saddr '{}' (requires >= /24)",
                clean
            ));
        }
        let mask: u32 = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        let net = u32::from(addr) & mask;
        let is_unspec = (net & 0xff00_0000) == 0;
        let is_loopback = (net & 0xff00_0000) == u32::from(std::net::Ipv4Addr::new(127, 0, 0, 0));
        let is_lan = (net & 0xffff_ff00) == u32::from(std::net::Ipv4Addr::new(192, 168, 1, 0));
        let is_oob = (net & 0xffff_ff00) == u32::from(std::net::Ipv4Addr::new(192, 168, 99, 0));
        let is_wg = (net & 0xffff_ff00) == u32::from(std::net::Ipv4Addr::new(10, 66, 0, 0));
        if is_unspec || is_loopback || is_lan || is_oob || is_wg {
            return Err(format!(
                "Refused by Anti-Lockout Guard: saddr '{}' overlaps protected management subnet",
                clean
            ));
        }
    } else {
        let addr: std::net::Ipv6Addr = ip_str
            .parse()
            .map_err(|_| format!("Refused by Anti-Lockout Guard: invalid IPv6 saddr '{}'", clean))?;
        let prefix: u8 = match prefix_opt {
            Some(p) => p
                .parse()
                .ok()
                .filter(|&n: &u8| n <= 128)
                .ok_or_else(|| format!("Refused by Anti-Lockout Guard: invalid IPv6 CIDR '{}'", clean))?,
            None => 128,
        };
        if prefix < 48 || addr.is_unspecified() || addr.is_loopback() {
            return Err(format!(
                "Refused by Anti-Lockout Guard: overly broad or loopback IPv6 saddr '{}'",
                clean
            ));
        }
    }
    Ok(())
}

pub fn check_nft_anti_lockout(snippet: &str) -> Result<(), String> {
    if snippet.trim().is_empty() {
        return Err("Empty nftables snippet".into());
    }
    if snippet.len() > 16 * 1024 {
        return Err("Refused by Anti-Lockout Guard: snippet exceeds 16 KiB".into());
    }

    // Extract double-quoted literals (replaced with "__q__" in the token stream), strip `# ...`
    // comments outside quotes, and join backslash line continuations (`\\\n`, `\\\r\n`).
    let mut extracted_quoted: Vec<String> = Vec::new();
    let mut unquoted = String::with_capacity(snippet.len());
    let mut in_quote = false;
    let mut in_comment = false;
    let mut quote_buf = String::new();
    let chars: Vec<char> = snippet.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                unquoted.push('\n');
            }
            i += 1;
            continue;
        }
        if in_quote {
            if ch == '"' {
                in_quote = false;
                extracted_quoted.push(quote_buf.to_lowercase());
                quote_buf.clear();
                unquoted.push_str("__q__");
            } else {
                quote_buf.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\\' {
            if i + 1 < chars.len() && chars[i + 1] == '\n' {
                unquoted.push(' ');
                i += 2;
                continue;
            }
            if i + 2 < chars.len() && chars[i + 1] == '\r' && chars[i + 2] == '\n' {
                unquoted.push(' ');
                i += 3;
                continue;
            }
        }
        if ch == '"' {
            in_quote = true;
        } else if ch == '#' {
            in_comment = true;
        } else {
            for lc in ch.to_lowercase() {
                unquoted.push(lc);
            }
        }
        i += 1;
    }

    let mut collapsed = String::with_capacity(unquoted.len());
    let mut prev_space = false;
    for ch in unquoted.chars() {
        if ch.is_whitespace() && ch != '\n' {
            if !prev_space {
                collapsed.push(' ');
            }
            prev_space = true;
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    if collapsed.contains("policy drop") || collapsed.contains("policy reject") {
        return Err("Refused by Anti-Lockout Guard: AI snippets may not set a drop policy on any chain".into());
    }
    let statements: Vec<&str> = collapsed
        .split(|c| c == '\n' || c == ';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if statements.is_empty() {
        return Err("Empty nftables snippet".into());
    }
    const MGMT_IFACES: &[&str] = &["lo", "br-lan", "mgmt0", "wg0"];
    for stmt in &statements {
        let first = stmt.split_whitespace().next().unwrap_or("");
        if matches!(first, "flush" | "delete" | "destroy" | "reset" | "replace") {
            return Err(format!(
                "Refused by Anti-Lockout Guard: destructive '{}' statements are not allowed in AI snippets",
                first
            ));
        }
        if matches!(first, "include" | "monitor" | "export" | "import")
            || stmt
                .split(|c: char| c.is_whitespace() || c == '{' || c == '}')
                .any(|tok| tok == "include")
        {
            return Err(
                "Refused by Anti-Lockout Guard: external file/stream statements ('include', 'import', 'export', 'monitor') are not allowed in AI snippets".into(),
            );
        }
        let padded = format!(" {} ", stmt);
        if matches!(first, "add" | "insert")
            && (padded.contains(" rule inet malachite input ") || padded.contains(" inet malachite input "))
            && (padded.contains(" drop ") || padded.contains(" reject "))
        {
            if padded.contains(" iifname ") {
                let bad_quoted = extracted_quoted.iter().any(|q| {
                    q.contains('*')
                        || q.contains('?')
                        || MGMT_IFACES.iter().any(|m| q == *m || q.starts_with(m) || m.starts_with(q.as_str()))
                });
                let words: Vec<&str> = stmt.split_whitespace().collect();
                let bad_unquoted = words.windows(2).any(|w| {
                    w[0] == "iifname" && {
                        let tok = w[1].trim_matches(|c| c == '{' || c == '}' || c == ',');
                        tok.contains('*')
                            || tok.contains('?')
                            || MGMT_IFACES.iter().any(|m| tok == *m || tok.starts_with(m))
                    }
                }) || MGMT_IFACES.iter().any(|m| {
                    padded.contains(&format!(" {} ", m))
                        || padded.contains(&format!(" {} }}", m))
                        || padded.contains(&format!("{{ {} ", m))
                        || padded.contains(&format!("{},", m))
                });
                if bad_quoted || bad_unquoted {
                    return Err("Refused by Anti-Lockout Guard: wildcard or management interface drop/reject is forbidden in input chain".into());
                }
            }

            if padded.contains(" saddr != ") {
                return Err("Refused by Anti-Lockout Guard: negated saddr drop/reject is forbidden in input chain".into());
            }

            let words: Vec<&str> = stmt.split_whitespace().collect();
            let mut found_valid_saddr = false;
            let mut idx = 0;
            while idx + 2 < words.len() {
                if (words[idx] == "ip" || words[idx] == "ip6") && words[idx + 1] == "saddr" {
                    let is_v6 = words[idx] == "ip6";
                    if words[idx + 2] == "{" {
                        let mut j = idx + 3;
                        let mut count = 0usize;
                        while j < words.len() && words[j] != "}" {
                            let item = words[j].trim_end_matches(',');
                            if !item.is_empty() {
                                validate_specific_non_mgmt_saddr(item, is_v6)?;
                                count += 1;
                            }
                            j += 1;
                        }
                        if count == 0 || j >= words.len() {
                            return Err("Refused by Anti-Lockout Guard: malformed saddr set in input drop rule".into());
                        }
                        found_valid_saddr = true;
                        idx = j + 1;
                        continue;
                    } else {
                        validate_specific_non_mgmt_saddr(words[idx + 2], is_v6)?;
                        found_valid_saddr = true;
                    }
                }
                idx += 1;
            }
            if !found_valid_saddr {
                return Err("Refused by Anti-Lockout Guard: unqualified or broad drop/reject in the management input chain".into());
            }
        }
    }
    Ok(())
}

async fn ai_validate_nft(Json(req): Json<NftSnippetReq>) -> Json<serde_json::Value> {
    if let Err(reason) = check_nft_anti_lockout(&req.snippet) {
        return Json(serde_json::json!({
            "nft_binary_present": true,
            "validated": false,
            "applied": false,
            "message": reason
        }));
    }
    let res = crate::dataplane::dry_run_nftables(&req.snippet);
    Json(serde_json::to_value(res).unwrap())
}

/// Stateless snapshot of the live kernel ruleset used for AI-apply auto-revert.
pub fn snapshot_nft_ruleset() -> Option<String> {
    let out = std::process::Command::new("nft").args(["-s", "list", "ruleset"]).output().ok()?;
    if out.status.success() {
        String::from_utf8(out.stdout).ok()
    } else {
        None
    }
}

async fn ai_apply_nft(
    State(ctx): State<AppContext>,
    Json(req): Json<NftSnippetReq>,
) -> Json<serde_json::Value> {
    if let Err(reason) = check_nft_anti_lockout(&req.snippet) {
        return Json(serde_json::json!({
            "nft_binary_present": true,
            "validated": false,
            "applied": false,
            "message": reason
        }));
    }
    {
        let guard = ctx.state.read().await;
        if guard.pending_nft_revert.is_some() {
            return Json(serde_json::json!({
                "nft_binary_present": true,
                "validated": false,
                "applied": false,
                "message": "Another AI nftables change is awaiting confirmation; confirm it or wait for auto-revert"
            }));
        }
    }
    let Some(snapshot) = snapshot_nft_ruleset() else {
        return Json(serde_json::json!({
            "nft_binary_present": true,
            "validated": false,
            "applied": false,
            "message": "Cannot snapshot current ruleset; refusing unsafe apply"
        }));
    };
    let res = crate::dataplane::apply_nftables_atomic(&req.snippet);
    let mut guard = ctx.state.write().await;
    let mut deadline = None;
    if res.applied {
        let d = chrono::Utc::now() + chrono::Duration::seconds(60);
        guard.pending_nft_revert = Some(crate::state::PendingNftRevert {
            deadline: d,
            snapshot,
            snippet_preview: req.snippet.chars().take(200).collect(),
        });
        deadline = Some(d);
    }
    guard.store.record_audit(
        "admin",
        "ai_apply_nft",
        if res.applied { "applied (pending confirm)" } else { "rejected" },
        &res.message,
    );
    let mut value = serde_json::to_value(&res).unwrap();
    if let Some(d) = deadline {
        value["confirm_required"] = serde_json::json!(true);
        value["confirm_deadline"] = serde_json::json!(d.to_rfc3339());
    }
    Json(value)
}

async fn ai_confirm_nft(State(ctx): State<AppContext>) -> Json<serde_json::Value> {
    let mut guard = ctx.state.write().await;
    if guard.pending_nft_revert.take().is_some() {
        guard.store.record_audit("admin", "ai_confirm_nft", "confirmed", "Operator confirmed AI nftables change");
        Json(serde_json::json!({ "confirmed": true }))
    } else {
        Json(serde_json::json!({ "confirmed": false, "message": "No pending AI nftables change" }))
    }
}

#[derive(Deserialize)]
struct SimTriggerReq {
    scenario: String,
}

#[derive(Serialize)]
struct SimTriggerResp {
    scenario: String,
    events: Vec<String>,
}

async fn sim_trigger(
    State(ctx): State<AppContext>,
    Json(req): Json<SimTriggerReq>,
) -> impl IntoResponse {
    if !ctx.state.read().await.dev_sim {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Attack simulation trigger is disabled outside --dev-sim mode"
            })),
        )
            .into_response();
    }
    let events = trigger_attack_scenario(&ctx.state, &req.scenario).await;
    let push = {
        let mut guard = ctx.state.write().await;
        guard.build_telemetry_push()
    };
    let _ = ctx.tx.send(push);
    (
        StatusCode::OK,
        Json(SimTriggerResp {
            scenario: req.scenario,
            events,
        }),
    )
        .into_response()
}

async fn ws_telemetry(ws: WebSocketUpgrade, State(ctx): State<AppContext>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, ctx))
}

async fn handle_ws(socket: WebSocket, ctx: AppContext) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = ctx.tx.subscribe();

    // Send immediate initial snapshot on connect
    let initial = {
        let mut guard = ctx.state.write().await;
        guard.build_telemetry_push()
    };
    if let Ok(json) = serde_json::to_string(&initial) {
        let _ = sender.send(Message::Text(json)).await;
    }

    let send_task = tokio::spawn(async move {
        while let Ok(push) = rx.recv().await {
            if let Ok(json) = serde_json::to_string(&push) {
                if sender.send(Message::Text(json)).await.is_err() {
                    break;
                }
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }
    send_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use std::sync::Arc;
    use tokio::sync::{broadcast, RwLock};
    use tower::ServiceExt;

    fn test_router(enforce_auth: bool) -> (Router, AppContext, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mlc-api-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = crate::state::RuntimeState::new("test".into(), &dir, false, false, true);
        st.auth = crate::auth::AuthManager::new(enforce_auth);
        let state = Arc::new(RwLock::new(st));
        let (tx, _) = broadcast::channel(8);
        let ctx = AppContext { state, tx };
        let router = build_router(ctx.clone(), None);
        (router, ctx, dir)
    }

    #[tokio::test]
    async fn enforces_auth_scopes_cookies_and_logout_revocation() {
        let (app, ctx, dir) = test_router(true);

        // 1. Public health + auth/status work without credentials
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. Protected telemetry & admin endpoints return 401 when unauthenticated
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/api/overview").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ai/memory")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"subject":"x","note":"pwn"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 3. Mint read_only and read_write tokens & test strict scope isolation
        let (ro_tok, rw_tok) = {
            let mut g = ctx.state.write().await;
            let (_, ro) = g.auth.create_api_token("ha", "read_only");
            let (_, rw) = g.auth.create_api_token("ops", "read_write");
            (ro, rw)
        };

        // read_only can GET /api/overview but gets 403 on Write and Admin routes
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header("authorization", format!("Bearer {}", ro_tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/threats/feedback")
                    .header("authorization", format!("Bearer {}", ro_tok))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"device_ip":"192.168.1.50","verdict":"benign"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // read_write can POST /api/threats/feedback but gets 403 on Admin routes (/api/ai/memory, /api/auth/tokens)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/threats/feedback")
                    .header("authorization", format!("Bearer {}", rw_tok))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"device_ip":"192.168.1.50","verdict":"benign"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ai/memory")
                    .header("authorization", format!("Bearer {}", rw_tok))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"subject":"x","note":"nope"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/tokens")
                    .header("authorization", format!("Bearer {}", rw_tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // read_write also gets 403 on newly promoted Admin routes (/api/sqm, /api/ai/test)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ai/test")
                    .header("authorization", format!("Bearer {}", rw_tok))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"endpoint":"http://127.0.0.1:8081/v1/chat/completions","model":"m"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // 4. Login issues HttpOnly cookie; cookie authorizes Admin routes; logout revokes jti
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"username":"admin","password":"malachite"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let set_cookie = login_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Admin session cookie passes /api/ai/memory (and oversized note rejected 400)
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ai/memory")
                    .header(header::COOKIE, &cookie_pair)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"subject":"192.168.1.101","note":"Trusted Smart TV"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let huge_note = "a".repeat(300);
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ai/memory")
                    .header(header::COOKIE, &cookie_pair)
                    .header("content-type", "application/json")
                    .body(Body::from(format!(r#"{{"subject":"x","note":"{}"}}"#, huge_note)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Input injection guards on quarantine_device and update_sqm reject malicious payloads with 400
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/devices/1.2.3.4%3Bevil/quarantine")
                    .header(header::COOKIE, &cookie_pair)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let mut bad_sqm = SqmCakeConfig::default();
        bad_sqm.wan_interface = "wan1; id".into();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/sqm")
                    .header(header::COOKIE, &cookie_pair)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&bad_sqm).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Logout revokes session jti -> subsequent request with same cookie returns 401
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/logout")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anti_lockout_guard_blocks_bypasses_and_allows_safe_rules() {
        assert!(check_nft_anti_lockout("flush  table inet malachite").is_err());
        assert!(check_nft_anti_lockout("destroy table inet malachite").is_err());
        assert!(check_nft_anti_lockout("include \"/etc/nftables.conf\"").is_err());
        assert!(check_nft_anti_lockout("table inet malachite { include \"/tmp/bad.nft\" }").is_err());
        assert!(check_nft_anti_lockout("import ruleset json").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input drop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input iifname \"br-lan\" drop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input drop comment \"saddr\"").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input drop # ip saddr 1.2.3.4").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input iifname \"br-lan\" \\\ndrop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input iifname \"br-lan*\" ip saddr 198.51.100.1 drop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input ip saddr 0.0.0.0/0 drop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input ip6 saddr ::/0 drop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input ip saddr 192.168.1.0/24 drop").is_err());
        assert!(check_nft_anti_lockout("add rule inet malachite input ip saddr != 198.51.100.1 drop").is_err());
        assert!(check_nft_anti_lockout("chain input { type filter hook input priority 0; policy drop; }").is_err());
        assert!(check_nft_anti_lockout(
            "add rule inet malachite input iifname \"wan0\" ip saddr 198.51.100.10 drop"
        )
        .is_ok());
        assert!(check_nft_anti_lockout(
            "add rule inet malachite forward ip saddr 192.168.10.0/24 ip daddr 192.168.1.0/24 drop"
        )
        .is_ok());
        assert!(check_nft_anti_lockout(
            "add element inet malachite_defense blocked_ips { 203.0.113.9 timeout 15m }"
        )
        .is_ok());
    }

    #[test]
    fn ai_test_same_origin_check() {
        assert!(should_attach_saved_ai_key(
            "https://api.openai.com/v1/chat/completions",
            "https://api.openai.com/v1/models"
        ));
        assert!(!should_attach_saved_ai_key(
            "https://api.openai.com/v1/chat/completions",
            "https://evil.example.com/steal"
        ));
        assert!(!should_attach_saved_ai_key(
            "http://127.0.0.1:8080/v1/chat/completions",
            "http://127.0.0.1:9999/v1/chat/completions"
        ));
    }

    #[tokio::test]
    async fn production_sim_trigger_disabled_and_must_change_password_enforced() {
        let dir = std::env::temp_dir().join(format!("mlc-phase1-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = crate::state::RuntimeState::new("prod".into(), &dir, false, false, false);
        let init_pw = std::fs::read_to_string(dir.join("initial-admin-password.txt"))
            .unwrap()
            .trim()
            .to_string();
        let adm_tok = st.auth.create_api_token("adm", "admin").1;
        let pre_tok = st.auth.create_api_token("pre-pw", "admin").1;
        let state = Arc::new(RwLock::new(st));
        let (tx, _) = broadcast::channel(8);
        let ctx = AppContext { state, tx };
        let app = build_router(ctx.clone(), None);

        // must_change_password blocks regular API endpoints with 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::AUTHORIZATION, format!("Bearer {}", adm_tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Rotating password via /api/auth/password succeeds and revokes pre-existing API tokens
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/password")
                    .header(header::AUTHORIZATION, format!("Bearer {}", adm_tok))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"current_password":"{}","new_password":"NewStrongPass!2026"}}"#,
                        init_pw
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::AUTHORIZATION, format!("Bearer {}", pre_tok))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Mint fresh admin token; /api/sim/trigger must still return 403 when dev_sim=false
        let new_adm_tok = ctx.state.write().await.auth.create_api_token("adm2", "admin").1;
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/sim/trigger")
                    .header(header::AUTHORIZATION, format!("Bearer {}", new_adm_tok))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"scenario":"dga_dns"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v132_redaction_quorum_and_scope_regressions() {
        let (app, ctx, dir) = test_router(true);
        let (ro_token, rw_token, admin_token, protected_ip) = {
            let mut g = ctx.state.write().await;
            let ro = g.auth.create_api_token("ro", "read_only").1;
            let rw = g.auth.create_api_token("rw", "read_write").1;
            let adm = g.auth.create_api_token("adm", "admin").1;
            let pip = g.engine.policy.protected_ips[0].clone();
            (ro, rw, adm, pip)
        };

        // H1: read_only GET /api/config & /api/config/export must NEVER leak wireguard.server_private_key
        for uri in ["/api/config", "/api/config/export"] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::AUTHORIZATION, format!("Bearer {}", ro_token))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let body = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["config"]["wireguard"]["server_private_key"], "<redacted>");
        }

        // M5: read_write cannot write canaries or modules
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/anti-artex/canaries")
                    .header(header::AUTHORIZATION, format!("Bearer {}", rw_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"ip":"192.168.1.99","label":"decoy","tarpit_enabled":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // M5: Admin canary shadowing protected IP returns 409 CONFLICT
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/anti-artex/canaries")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"ip":"{}","label":"ap","decoy_ports":[22,445],"tarpit_enabled":true,"hit_count":0}}"#,
                        protected_ip
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);

        // M5: Invalid DNS shield domain rejected with 400
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-shield/block")
                    .header(header::AUTHORIZATION, format!("Bearer {}", rw_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"domain":"bad domain; rm -rf /"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Module toggle requires Admin scope, persists opt-in wireless AP settings, and masks auth_token
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/modules")
                    .header(header::AUTHORIZATION, format!("Bearer {}", rw_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"wireless_ap":{"enabled":true,"stats_url":"http://192.168.1.2:8088/cgi-bin/malachite-ap-stats","ctl_url":"http://192.168.1.2:8088/cgi-bin/malachite-ap-ctl","mgmt_url":"https://192.168.1.2","auth_token":"secret-ap-tok","main_ssid":"HomeWiFi","iot_ssid":"HomeIoT"},"local_llm_enabled":false,"suricata_ids_enabled":true,"display_telemetry_enabled":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/modules")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"wireless_ap":{"enabled":true,"stats_url":"http://192.168.1.2:8088/cgi-bin/malachite-ap-stats","ctl_url":"http://192.168.1.2:8088/cgi-bin/malachite-ap-ctl","mgmt_url":"https://192.168.1.2","auth_token":"secret-ap-tok","main_ssid":"HomeWiFi","iot_ssid":"HomeIoT"},"local_llm_enabled":false,"suricata_ids_enabled":true,"display_telemetry_enabled":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let mv: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(mv["modules"]["config"]["wireless_ap"]["enabled"], true);
        assert_eq!(mv["modules"]["config"]["wireless_ap"]["auth_token"], "<redacted>");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn packs_1_to_5_crud_diagnostics_and_admin_scope() {
        let (app, ctx, dir) = test_router(true);
        let (rw_token, admin_token) = {
            let mut g = ctx.state.write().await;
            (
                g.auth.create_api_token("rw", "read_write").1,
                g.auth.create_api_token("adm", "admin").1,
            )
        };

        // Power action requires Admin scope AND confirm=true
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/power")
                    .header(header::AUTHORIZATION, format!("Bearer {}", rw_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"action":"reboot","confirm":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/power")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"action":"reboot","confirm":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Port forward upsert + list + delete
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/firewall/port-forwards")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"id":"pf-test","name":"SSH Lab","enabled":true,"proto":"tcp","wan_port":"2222","dst_ip":"192.168.1.50","dst_port":"22","hairpin_nat":false,"comment":""}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Diagnostics ping rejects shell metacharacters with 400
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/diagnostics/ping")
                    .header(header::AUTHORIZATION, format!("Bearer {}", rw_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"target":"1.1.1.1; rm -rf /"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // DHCP static reservation + DNS override + Device alias
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dhcp/reservations")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"id":"","mac":"aa:bb:cc:dd:ee:01","ip":"192.168.1.50","hostname":"nas","comment":""}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-shield/overrides")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"id":"","hostname":"nas.lan","ip":"192.168.1.50","comment":"NAS"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/devices/192.168.1.50/meta")
                    .header(header::AUTHORIZATION, format!("Bearer {}", rw_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"Synology NAS","icon":"server","notes":"Primary storage","qos_dscp":"AF21"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // WireGuard enriched response never leaks server_private_key
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/wireguard")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("server_private_key"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dns_sync_failure_does_not_commit_config_revision() {
        let (app, ctx, dir) = test_router(true);
        let (admin_token, rev_before) = {
            let mut g = ctx.state.write().await;
            g.apply_kernel = true;
            g.unbound_control_bin = Some(dir.join("missing-unbound-control"));
            (
                g.auth.create_api_token("adm", "admin").1,
                g.config_store.current_revision(),
            )
        };

        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-shield/block")
                    .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"domain":"failed-sync.example"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let guard = ctx.state.read().await;
        assert_eq!(guard.config_store.current_revision(), rev_before);
        assert!(
            !guard
                .config_store
                .current()
                .dns_shield
                .custom_blocked_domains
                .iter()
                .any(|d| d == "failed-sync.example")
        );
        let overrides_txt = std::fs::read_to_string(dir.join("unbound-overrides.conf")).unwrap();
        assert!(!overrides_txt.contains("failed-sync.example"));
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
