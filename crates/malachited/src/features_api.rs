//! Daily-driver router & NGFW feature API handlers (Packs 1–5):
//! Firewall CRUD + live nft counters, Port Forwarding (DNAT), DHCP Leases & Static Reservations,
//! DNS Host Overrides / Allowlist / Unbound stats & flush, Device Aliases, WireGuard live stats
//! & peer/server editing, Custom QoS Rules, Static Routes & WAN renew/WAN2, Config Import,
//! System Settings / Power / Native TLS management, Canary delete, Modules & A/B Slots, and Opt-In Wireless AP controls.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use malachite_config::{
    compile_dnsmasq_reservations, compile_unbound_overrides,
    compile_wireguard_server, is_valid_mac, wireguard::generate_wireguard_keypair, CustomQosRule,
    DeviceAlias, DhcpReservation, DnsHostOverride, FirewallRule, PortForwardRule, RouterConfig,
    StaticRoute, REDACTED_SECRET,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::process::Command;

use crate::dataplane::{is_valid_iface_name, parse_valid_ipv4};
use crate::state::{AppContext, RuntimeState};

fn ok(v: Value) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(v))
}

fn err(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "ok": false, "error": msg.into() })))
}

fn persist_latest(guard: &mut RuntimeState) {
    if let Some(latest) = guard.config_store.history().first() {
        let _ = guard.store.save_config_revision(latest);
    }
}

fn unbound_control_args<'a>(subcmd: &'a [&'a str]) -> Vec<&'a str> {
    let mut args = Vec::with_capacity(subcmd.len() + 2);
    if std::path::Path::new("/var/lib/malachite/unbound.conf").exists() {
        args.push("-c");
        args.push("/var/lib/malachite/unbound.conf");
    } else if std::path::Path::new("/etc/unbound/malachite-unbound.conf").exists() {
        args.push("-c");
        args.push("/etc/unbound/malachite-unbound.conf");
    }
    args.extend_from_slice(subcmd);
    args
}

static DNS_SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn write_unbound_overrides_files(
    state_dir: &std::path::Path,
    text: &str,
) -> Result<(), String> {
    tokio::fs::create_dir_all(state_dir)
        .await
        .map_err(|e| format!("Failed to create {}: {}", state_dir.display(), e))?;
    let tmp_path = state_dir.join(".unbound-overrides.conf.tmp");
    let dst_path = state_dir.join("unbound-overrides.conf");
    tokio::fs::write(&tmp_path, text)
        .await
        .map_err(|e| format!("Failed to write {}: {}", tmp_path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(
            &tmp_path,
            std::fs::Permissions::from_mode(0o644),
        )
        .await;
    }
    tokio::fs::rename(&tmp_path, &dst_path)
        .await
        .map_err(|e| format!("Failed to replace {}: {}", dst_path.display(), e))?;
    if state_dir == std::path::Path::new("/var/lib/malachite")
        && tokio::fs::create_dir_all("/etc/unbound/unbound.conf.d").await.is_ok()
    {
        let _ = tokio::fs::write("/etc/unbound/unbound.conf.d/malachite-overrides.conf", text).await;
    }
    Ok(())
}

pub(crate) async fn sync_unbound_if_enabled(
    apply_kernel: bool,
    state_dir: &std::path::Path,
    unbound_control_bin: Option<&std::path::Path>,
    cfg: &RouterConfig,
    rollback_cfg: Option<&RouterConfig>,
) -> Result<(), String> {
    if !apply_kernel {
        return Ok(());
    }
    let text = compile_unbound_overrides(cfg);
    write_unbound_overrides_files(state_dir, &text).await?;
    let args = unbound_control_args(&["reload"]);
    let bin = unbound_control_bin
        .map(|p| p.as_os_str())
        .unwrap_or_else(|| std::ffi::OsStr::new("unbound-control"));
    let reload_err = match Command::new(bin).args(&args).output().await {
        Ok(out) if out.status.success() => return Ok(()),
        Ok(out) => format!(
            "unbound-control reload failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => format!("Failed to invoke {}: {}", bin.to_string_lossy(), e),
    };
    if let Some(prev) = rollback_cfg {
        let prev_text = compile_unbound_overrides(prev);
        if let Err(restore_err) = write_unbound_overrides_files(state_dir, &prev_text).await {
            tracing::error!(
                "Failed to restore previous Unbound overrides file after '{}': {}",
                reload_err,
                restore_err
            );
            return Err(format!(
                "{}; failed to restore previous overrides file: {}",
                reload_err, restore_err
            ));
        }
    }
    Err(reload_err)
}

fn dns_policy_digest(cfg: &RouterConfig) -> String {
    serde_json::to_string(&(&cfg.dns_shield, &cfg.dns_overrides)).unwrap_or_default()
}

/// Validate and apply a DNS policy/override change to Unbound before committing the config revision.
pub(crate) async fn commit_dns_config_with_sync<F, D>(
    ctx: &AppContext,
    author: &str,
    commit_msg: String,
    audit_action: &str,
    audit_target: &str,
    audit_details: D,
    mut mutate: F,
) -> Result<(u64, RouterConfig), (StatusCode, String)>
where
    F: FnMut(&mut RouterConfig) -> bool,
    D: FnOnce(u64) -> String,
{
    let _dns_guard = DNS_SYNC_LOCK.lock().await;
    let (apply_kernel, state_dir, uc_bin, prev_cfg, cand, prev_digest) = {
        let guard = ctx.state.read().await;
        let prev_cfg = guard.config_store.current().clone();
        let mut cand = prev_cfg.clone();
        if !mutate(&mut cand) {
            return Ok((guard.config_store.current_revision(), prev_cfg));
        }
        if let Err(e) = malachite_config::ConfigStore::validate(&cand) {
            return Err((StatusCode::BAD_REQUEST, e.to_string()));
        }
        (
            guard.apply_kernel,
            guard.state_dir.clone(),
            guard.unbound_control_bin.clone(),
            prev_cfg.clone(),
            cand,
            dns_policy_digest(&prev_cfg),
        )
    };

    if let Err(e) = sync_unbound_if_enabled(
        apply_kernel,
        &state_dir,
        uc_bin.as_deref(),
        &cand,
        Some(&prev_cfg),
    )
    .await
    {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
    }

    let post_failure: (StatusCode, String, bool, std::path::PathBuf, Option<std::path::PathBuf>, RouterConfig) = {
        let mut guard = ctx.state.write().await;
        let cur_cfg = guard.config_store.current().clone();
        if dns_policy_digest(&cur_cfg) != prev_digest {
            (
                StatusCode::CONFLICT,
                "Concurrent DNS configuration change detected; retry".into(),
                guard.apply_kernel,
                guard.state_dir.clone(),
                guard.unbound_control_bin.clone(),
                cur_cfg,
            )
        } else {
            let mut final_cand = cur_cfg.clone();
            let _ = mutate(&mut final_cand);
            match guard.config_store.commit(final_cand, author, &commit_msg, None) {
                Ok((rev, _)) => {
                    persist_latest(&mut guard);
                    let details = audit_details(rev);
                    guard.store.record_audit(author, audit_action, audit_target, &details);
                    return Ok((rev, guard.config_store.current().clone()));
                }
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    e.to_string(),
                    guard.apply_kernel,
                    guard.state_dir.clone(),
                    guard.unbound_control_bin.clone(),
                    cur_cfg,
                ),
            }
        }
    };

    let (code, err_msg, ak, sd, bin, rollback_target) = post_failure;
    if let Err(resync_err) =
        sync_unbound_if_enabled(ak, &sd, bin.as_deref(), &rollback_target, None).await
    {
        tracing::error!(
            "Failed to restore Unbound to active policy after '{}': {}",
            err_msg,
            resync_err
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "{}; failed to restore Unbound to active policy: {}",
                err_msg, resync_err
            ),
        ));
    }
    Err((code, err_msg))
}

fn read_ap_ctl_token(cfg: &RouterConfig) -> Option<String> {
    cfg.modules
        .wireless_ap
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != REDACTED_SECRET)
        .map(str::to_string)
        .or_else(|| {
            std::env::var("MALACHITE_AP_CTL_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            std::fs::read_to_string("/var/lib/malachite/ap-ctl.token")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

async fn sync_dnsmasq_if_enabled(apply_kernel: bool, cfg: &RouterConfig) {
    if !apply_kernel {
        return;
    }
    let text = compile_dnsmasq_reservations(cfg);
    let _ = tokio::fs::create_dir_all("/etc/dnsmasq.d").await;
    let _ = tokio::fs::write("/etc/dnsmasq.d/malachite-static.conf", text).await;
    let _ = Command::new("systemctl").args(["reload", "dnsmasq"]).output().await;
}

fn short_id(prefix: &str) -> String {
    format!("{}-{}", prefix, &uuid::Uuid::new_v4().to_string()[..8])
}

// ── 1. Firewall Rule CRUD & Live nftables Counters ───────────────────────────

#[derive(Deserialize)]
pub struct ReorderReq {
    pub ids: Vec<String>,
}

pub async fn update_firewall_rule(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
    Json(mut rule): Json<FirewallRule>,
) -> impl IntoResponse {
    rule.id = id.clone();
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let Some(pos) = cand.firewall_rules.iter().position(|r| r.id == id) else {
        return err(StatusCode::NOT_FOUND, "Firewall rule not found");
    };
    cand.firewall_rules[pos] = rule.clone();
    match guard
        .config_store
        .commit(cand, "admin", &format!("Updated firewall rule '{}'", rule.name), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit("admin", "fw_rule_update", &rule.id, &rule.name);
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "firewall_rules": guard.config_store.current().firewall_rules
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_firewall_rule(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let before = cand.firewall_rules.len();
    cand.firewall_rules.retain(|r| r.id != id);
    if cand.firewall_rules.len() == before {
        return err(StatusCode::NOT_FOUND, "Firewall rule not found");
    }
    match guard
        .config_store
        .commit(cand, "admin", &format!("Deleted firewall rule '{}'", id), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit("admin", "fw_rule_delete", &id, "Removed firewall rule");
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "firewall_rules": guard.config_store.current().firewall_rules
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn reorder_firewall_rules(
    State(ctx): State<AppContext>,
    Json(req): Json<ReorderReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let mut by_id: HashMap<String, FirewallRule> = cand
        .firewall_rules
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
    let mut ordered = Vec::with_capacity(by_id.len());
    for id in &req.ids {
        if let Some(r) = by_id.remove(id) {
            ordered.push(r);
        }
    }
    for (_, r) in by_id {
        ordered.push(r);
    }
    cand.firewall_rules = ordered;
    match guard
        .config_store
        .commit(cand, "admin", "Reordered firewall rules", None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit("admin", "fw_rule_reorder", "firewall", "Updated rule priority order");
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "firewall_rules": guard.config_store.current().firewall_rules
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn get_firewall_counters() -> impl IntoResponse {
    let mut counters: HashMap<String, Value> = HashMap::new();
    if let Ok(out) = Command::new("nft")
        .args(["-j", "list", "table", "inet", "malachite"])
        .output()
        .await
    {
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                if let Some(arr) = v.get("nftables").and_then(|n| n.as_array()) {
                    for entry in arr {
                        let Some(rule) = entry.get("rule") else { continue };
                        let Some(comment) = rule.get("comment").and_then(|c| c.as_str()) else {
                            continue;
                        };
                        let mut packets = 0u64;
                        let mut bytes = 0u64;
                        if let Some(exprs) = rule.get("expr").and_then(|e| e.as_array()) {
                            for ex in exprs {
                                if let Some(c) = ex.get("counter") {
                                    packets += c.get("packets").and_then(|x| x.as_u64()).unwrap_or(0);
                                    bytes += c.get("bytes").and_then(|x| x.as_u64()).unwrap_or(0);
                                }
                            }
                        }
                        counters.insert(
                            comment.to_string(),
                            json!({ "packets": packets, "bytes": bytes }),
                        );
                    }
                }
            }
        }
    }
    ok(json!({ "ok": true, "counters": counters }))
}

// ── 2. Port Forwarding / DNAT CRUD ───────────────────────────────────────────

pub async fn list_port_forwards(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    ok(json!({
        "ok": true,
        "port_forwards": guard.config_store.current().port_forwards
    }))
}

pub async fn upsert_port_forward(
    State(ctx): State<AppContext>,
    Json(mut pf): Json<PortForwardRule>,
) -> impl IntoResponse {
    if pf.id.trim().is_empty() {
        pf.id = short_id("pf");
    }
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    if let Some(pos) = cand.port_forwards.iter().position(|p| p.id == pf.id) {
        cand.port_forwards[pos] = pf.clone();
    } else {
        cand.port_forwards.push(pf.clone());
    }
    match guard
        .config_store
        .commit(cand, "admin", &format!("Saved port forward '{}'", pf.name), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit(
                    "admin",
                    "port_forward_upsert",
                    &pf.name,
                    &format!("{} {} -> {}:{}", pf.proto, pf.wan_port, pf.dst_ip, pf.dst_port),
                );
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "port_forwards": guard.config_store.current().port_forwards
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_port_forward(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    cand.port_forwards.retain(|p| p.id != id);
    match guard
        .config_store
        .commit(cand, "admin", &format!("Deleted port forward '{}'", id), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit("admin", "port_forward_delete", &id, "Removed DNAT rule");
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "port_forwards": guard.config_store.current().port_forwards
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ── 3. DHCP Leases & Static Reservations ─────────────────────────────────────

async fn read_dnsmasq_leases(path: &str) -> Vec<Value> {
    let Ok(content) = tokio::fs::read_to_string(path).await else {
        return vec![];
    };
    let mut leases = Vec::new();
    for line in content.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 4 {
            leases.push(json!({
                "expires": p[0].parse::<i64>().unwrap_or(0),
                "mac": p[1],
                "ip": p[2],
                "hostname": if p[3] == "*" { "" } else { p[3] },
                "source": "dnsmasq"
            }));
        }
    }
    leases
}

pub async fn list_dhcp_leases(State(ctx): State<AppContext>) -> impl IntoResponse {
    let mut leases = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    for p in ["/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases"] {
        for item in read_dnsmasq_leases(p).await {
            if let Some(ip) = item.get("ip").and_then(|v| v.as_str()) {
                seen_ips.insert(ip.to_string());
            }
            leases.push(item);
        }
    }
    // Merge live LAN/IoT/MGMT neighbors (systemd-networkd DHCP server holds leases in-memory)
    if let Ok(out) = Command::new("ip").args(["-4", "-j", "neigh", "show"]).output().await {
        if out.status.success() {
            if let Ok(Value::Array(arr)) = serde_json::from_slice(&out.stdout) {
                let guard = ctx.state.read().await;
                for item in arr {
                    let ip = item.get("dst").and_then(|v| v.as_str()).unwrap_or("");
                    let mac = item.get("lladdr").and_then(|v| v.as_str()).unwrap_or("");
                    let dev = item.get("dev").and_then(|v| v.as_str()).unwrap_or("");
                    if !ip.is_empty()
                        && !mac.is_empty()
                        && !seen_ips.contains(ip)
                        && (dev.starts_with("br-") || dev == "eno1")
                    {
                        seen_ips.insert(ip.to_string());
                        let host = guard
                            .engine
                            .get_device(ip)
                            .map(|d| d.hostname.clone())
                            .unwrap_or_default();
                        leases.push(json!({
                            "expires": 0,
                            "mac": mac,
                            "ip": ip,
                            "hostname": host,
                            "dev": dev,
                            "source": format!("lan-arp ({dev})")
                        }));
                    }
                }
            }
        }
    }
    let guard = ctx.state.read().await;
    ok(json!({
        "ok": true,
        "leases": leases,
        "reservations": guard.config_store.current().dhcp_reservations
    }))
}

pub async fn upsert_dhcp_reservation(
    State(ctx): State<AppContext>,
    Json(mut res): Json<DhcpReservation>,
) -> impl IntoResponse {
    if res.id.trim().is_empty() {
        res.id = short_id("dhcp");
    }
    res.mac = res.mac.trim().to_ascii_lowercase();
    res.ip = res.ip.trim().to_string();
    res.hostname = res.hostname.trim().to_string();
    let (apply_kernel, cfg_clone, rev, reservations) = {
        let mut guard = ctx.state.write().await;
        let mut cand = guard.config_store.current().clone();
        if let Some(pos) = cand.dhcp_reservations.iter().position(|r| r.id == res.id || r.mac == res.mac) {
            cand.dhcp_reservations[pos] = res.clone();
        } else {
            cand.dhcp_reservations.push(res.clone());
        }
        match guard
            .config_store
            .commit(cand, "admin", &format!("Saved DHCP reservation {} -> {}", res.mac, res.ip), None)
        {
            Ok((rev, _)) => {
                persist_latest(&mut guard);
                guard.store.record_audit("admin", "dhcp_reservation_upsert", &res.mac, &res.ip);
                (
                    guard.apply_kernel,
                    guard.config_store.current().clone(),
                    rev,
                    guard.config_store.current().dhcp_reservations.clone(),
                )
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };
    sync_dnsmasq_if_enabled(apply_kernel, &cfg_clone).await;
    ok(json!({ "ok": true, "revision": rev, "reservations": reservations }))
}

pub async fn delete_dhcp_reservation(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let (apply_kernel, cfg_clone, rev, reservations) = {
        let mut guard = ctx.state.write().await;
        let mut cand = guard.config_store.current().clone();
        cand.dhcp_reservations.retain(|r| r.id != id);
        match guard
            .config_store
            .commit(cand, "admin", &format!("Deleted DHCP reservation '{}'", id), None)
        {
            Ok((rev, _)) => {
                persist_latest(&mut guard);
                guard.store.record_audit("admin", "dhcp_reservation_delete", &id, "Removed static lease");
                (
                    guard.apply_kernel,
                    guard.config_store.current().clone(),
                    rev,
                    guard.config_store.current().dhcp_reservations.clone(),
                )
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };
    sync_dnsmasq_if_enabled(apply_kernel, &cfg_clone).await;
    ok(json!({ "ok": true, "revision": rev, "reservations": reservations }))
}

// ── 4. DNS Overrides, Allowlist, Blocklist Remove, Unbound Stats & Flush ─────

#[derive(Deserialize)]
pub struct DomainReq {
    pub domain: String,
}

pub async fn list_dns_overrides(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    let cfg = guard.config_store.current();
    ok(json!({
        "ok": true,
        "overrides": cfg.dns_overrides,
        "blocked": cfg.dns_shield.custom_blocked_domains,
        "allowed": cfg.dns_shield.custom_allowed_domains,
    }))
}

pub async fn upsert_dns_override(
    State(ctx): State<AppContext>,
    Json(mut ovr): Json<DnsHostOverride>,
) -> impl IntoResponse {
    if ovr.id.trim().is_empty() {
        ovr.id = short_id("dns");
    }
    ovr.hostname = ovr.hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    ovr.ip = ovr.ip.trim().to_string();
    let msg = format!("DNS override {} -> {}", ovr.hostname, ovr.ip);
    let ip_copy = ovr.ip.clone();
    match commit_dns_config_with_sync(
        &ctx,
        "admin",
        msg,
        "dns_override_upsert",
        &ovr.hostname,
        |_| ip_copy,
        |cand| {
            if let Some(pos) = cand
                .dns_overrides
                .iter()
                .position(|o| o.id == ovr.id || o.hostname == ovr.hostname)
            {
                cand.dns_overrides[pos] = ovr.clone();
            } else {
                cand.dns_overrides.push(ovr.clone());
            }
            true
        },
    )
    .await
    {
        Ok((_, cfg)) => ok(json!({ "ok": true, "overrides": cfg.dns_overrides })),
        Err((code, msg)) => err(code, msg),
    }
}

pub async fn delete_dns_override(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match commit_dns_config_with_sync(
        &ctx,
        "admin",
        format!("Deleted DNS override '{}'", id),
        "dns_override_delete",
        &id,
        |_| "Removed local DNS record".to_string(),
        |cand| {
            cand.dns_overrides.retain(|o| o.id != id);
            true
        },
    )
    .await
    {
        Ok((_, cfg)) => ok(json!({ "ok": true, "overrides": cfg.dns_overrides })),
        Err((code, msg)) => err(code, msg),
    }
}

pub async fn remove_dns_block(
    State(ctx): State<AppContext>,
    Path(domain): Path<String>,
) -> impl IntoResponse {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match commit_dns_config_with_sync(
        &ctx,
        "admin",
        format!("Unblocked DNS domain '{}'", dom),
        "dns_shield_unblock",
        &dom,
        |_| "Removed custom block".to_string(),
        |cand| {
            cand.dns_shield
                .custom_blocked_domains
                .retain(|d| !d.eq_ignore_ascii_case(&dom));
            true
        },
    )
    .await
    {
        Ok((_, cfg)) => ok(json!({ "ok": true, "dns_shield": cfg.dns_shield })),
        Err((code, msg)) => err(code, msg),
    }
}

pub async fn add_dns_allow(
    State(ctx): State<AppContext>,
    Json(req): Json<DomainReq>,
) -> impl IntoResponse {
    let dom = req.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match commit_dns_config_with_sync(
        &ctx,
        "admin",
        format!("Allowlisted DNS domain '{}'", dom),
        "dns_shield_allow",
        &dom,
        |_| "Added to DNS allowlist".to_string(),
        |cand| {
            if !dom.is_empty() && !cand.dns_shield.custom_allowed_domains.contains(&dom) {
                cand.dns_shield.custom_allowed_domains.insert(0, dom.clone());
            }
            true
        },
    )
    .await
    {
        Ok((_, cfg)) => ok(json!({ "ok": true, "dns_shield": cfg.dns_shield })),
        Err((code, msg)) => err(code, msg),
    }
}

pub async fn remove_dns_allow(
    State(ctx): State<AppContext>,
    Path(domain): Path<String>,
) -> impl IntoResponse {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match commit_dns_config_with_sync(
        &ctx,
        "admin",
        format!("Removed DNS allowlist '{}'", dom),
        "dns_shield_allow_remove",
        &dom,
        |_| "Removed allowlist entry".to_string(),
        |cand| {
            cand.dns_shield
                .custom_allowed_domains
                .retain(|d| !d.eq_ignore_ascii_case(&dom));
            true
        },
    )
    .await
    {
        Ok((_, cfg)) => ok(json!({ "ok": true, "dns_shield": cfg.dns_shield })),
        Err((code, msg)) => err(code, msg),
    }
}

pub async fn get_unbound_stats() -> impl IntoResponse {
    let args = unbound_control_args(&["stats_noreset"]);
    let out = Command::new("unbound-control").args(&args).output().await;
    match out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout);
            let (mut queries, mut hits, mut miss, mut avg_ms) = (0u64, 0u64, 0u64, 0.0f64);
            for line in txt.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    let f = v.trim().parse::<f64>().unwrap_or(0.0);
                    match k {
                        "total.num.queries" => queries = f as u64,
                        "total.num.cachehits" => hits = f as u64,
                        "total.num.cachemiss" => miss = f as u64,
                        "total.recursion.time.avg" => avg_ms = f * 1000.0,
                        _ => {}
                    }
                }
            }
            let ratio = if queries > 0 { (hits as f64 / queries as f64) * 100.0 } else { 0.0 };
            ok(json!({
                "available": true,
                "queries": queries,
                "cache_hits": hits,
                "cache_miss": miss,
                "hit_ratio_pct": (ratio * 10.0).round() / 10.0,
                "avg_recursion_ms": (avg_ms * 10.0).round() / 10.0
            }))
        }
        _ => ok(json!({
            "available": false,
            "queries": 0,
            "cache_hits": 0,
            "cache_miss": 0,
            "hit_ratio_pct": 0.0,
            "avg_recursion_ms": 0.0
        })),
    }
}

pub async fn flush_unbound_cache(State(ctx): State<AppContext>) -> impl IntoResponse {
    let args = unbound_control_args(&["flush_zone", "."]);
    let res = Command::new("unbound-control").args(&args).output().await;
    let ok_flag = matches!(&res, Ok(o) if o.status.success());
    let msg = match res {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
        Err(e) => format!("unbound-control unavailable: {e}"),
    };
    ctx.state
        .read()
        .await
        .store
        .record_audit("admin", "dns_cache_flush", "unbound", &msg);
    ok(json!({ "ok": ok_flag, "message": msg }))
}

// ── 5. Device Aliases (Rename / Icon / Notes / Bandwidth Cap / QoS Pin) ──────

#[derive(Deserialize)]
pub struct DeviceAliasReq {
    pub name: String,
    pub icon: Option<String>,
    pub notes: Option<String>,
    pub bandwidth_limit_mbps: Option<u32>,
    pub qos_dscp: Option<String>,
}

pub async fn list_device_aliases(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    ok(json!({ "ok": true, "aliases": guard.config_store.current().device_aliases }))
}

pub async fn upsert_device_alias(
    State(ctx): State<AppContext>,
    Path(ip): Path<String>,
    Json(req): Json<DeviceAliasReq>,
) -> impl IntoResponse {
    let ip_norm = match parse_valid_ipv4(&ip) {
        Ok(v) => v.to_string(),
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let alias = DeviceAlias {
        ip: ip_norm.clone(),
        name: req.name.trim().to_string(),
        icon: req.icon.unwrap_or_default().trim().to_string(),
        notes: req.notes.unwrap_or_default().trim().to_string(),
        bandwidth_limit_mbps: req.bandwidth_limit_mbps.filter(|&b| b > 0),
        qos_dscp: req.qos_dscp.filter(|s| !s.trim().is_empty()),
    };
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    if let Some(pos) = cand.device_aliases.iter().position(|a| a.ip == ip_norm) {
        cand.device_aliases[pos] = alias.clone();
    } else {
        cand.device_aliases.push(alias.clone());
    }
    match guard
        .config_store
        .commit(cand, "admin", &format!("Updated device alias {} -> '{}'", ip_norm, alias.name), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                // Update live DeviceProfile hostname immediately so UI reflects it on next 1Hz tick
                let (vendor, zone) = guard
                    .engine
                    .get_device(&ip_norm)
                    .map(|d| (d.vendor.clone(), d.zone.clone()))
                    .unwrap_or_else(|| ("LAN Host".into(), "LAN".into()));
                guard
                    .engine
                    .upsert_device_metadata(&ip_norm, &alias.name, &vendor, &zone);
                if let Some(dev) = guard.engine.get_device(&ip_norm).cloned() {
                    let _ = guard.store.save_device_profile(&dev);
                }
                guard.store.record_audit("admin", "device_alias_upsert", &ip_norm, &alias.name);
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "alias": alias,
                    "aliases": guard.config_store.current().device_aliases
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_device_alias(
    State(ctx): State<AppContext>,
    Path(ip): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    cand.device_aliases.retain(|a| a.ip != ip);
    match guard
        .config_store
        .commit(cand, "admin", &format!("Removed device alias for {}", ip), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => ok(json!({ "ok": true, "revision": rev, "aliases": guard.config_store.current().device_aliases })),
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ── 6. WireGuard Live Handshakes, Server Settings & Peer Edit ────────────────

#[derive(Debug, Serialize, Clone)]
pub struct WgLivePeerStats {
    pub public_key: String,
    pub endpoint: String,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

fn parse_wg_dump(raw: &str) -> HashMap<String, WgLivePeerStats> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        // `wg show all dump` peer lines have 9 cols: iface, pubkey, psk, endpoint, allowed, handshake, rx, tx, keepalive
        // `wg show <if> dump` peer lines have 8 cols: pubkey, psk, endpoint, allowed, handshake, rx, tx, keepalive
        let off = if f.len() >= 9 && f[1].len() == 44 {
            1
        } else if f.len() == 8 && f[0].len() == 44 {
            0
        } else {
            continue;
        };
        let pubkey = f[off].to_string();
        map.insert(
            pubkey.clone(),
            WgLivePeerStats {
                public_key: pubkey,
                endpoint: f[off + 2].to_string(),
                latest_handshake: f[off + 4].parse().unwrap_or(0),
                rx_bytes: f[off + 5].parse().unwrap_or(0),
                tx_bytes: f[off + 6].parse().unwrap_or(0),
            },
        );
    }
    map
}

pub async fn get_wireguard_enriched(State(ctx): State<AppContext>) -> impl IntoResponse {
    let live = match Command::new("wg").args(["show", "all", "dump"]).output().await {
        Ok(o) if o.status.success() => parse_wg_dump(&String::from_utf8_lossy(&o.stdout)),
        _ => HashMap::new(),
    };
    let guard = ctx.state.read().await;
    let wg = &guard.config_store.current().wireguard;
    let peers_enriched: Vec<Value> = wg
        .peers
        .iter()
        .map(|p| {
            let mut v = serde_json::to_value(p).unwrap();
            v["live"] = serde_json::to_value(live.get(&p.public_key)).unwrap_or(Value::Null);
            v
        })
        .collect();
    ok(json!({
        "enabled": wg.enabled,
        "interface": wg.interface,
        "listen_port": wg.listen_port,
        "address_cidr": wg.address_cidr,
        "endpoint_host": wg.endpoint_host,
        "dns_server": wg.dns_server,
        "mtu": wg.mtu,
        "server_public_key": wg.server_public_key,
        "peers": peers_enriched,
        "server_conf": compile_wireguard_server(wg),
    }))
}

#[derive(Deserialize)]
pub struct WgSettingsReq {
    pub enabled: Option<bool>,
    pub listen_port: Option<u16>,
    pub endpoint_host: Option<String>,
    pub dns_server: Option<String>,
    pub mtu: Option<u16>,
    pub rotate_keys: Option<bool>,
}

pub async fn update_wireguard_settings(
    State(ctx): State<AppContext>,
    Json(req): Json<WgSettingsReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    if let Some(v) = req.enabled { cand.wireguard.enabled = v; }
    if let Some(v) = req.listen_port { cand.wireguard.listen_port = v; }
    if let Some(v) = req.endpoint_host { cand.wireguard.endpoint_host = v.trim().to_string(); }
    if let Some(v) = req.dns_server { cand.wireguard.dns_server = v.trim().to_string(); }
    if let Some(v) = req.mtu { cand.wireguard.mtu = v; }
    let rotated = req.rotate_keys.unwrap_or(false);
    if rotated {
        let (priv_k, pub_k) = generate_wireguard_keypair();
        cand.wireguard.server_private_key = priv_k;
        cand.wireguard.server_public_key = pub_k;
    }
    match guard.config_store.commit(
        cand,
        "admin",
        if rotated { "Rotated WireGuard server keypair" } else { "Updated WireGuard server settings" },
        None,
    ) {
        Ok((rev, _)) => {
            persist_latest(&mut guard);
            if guard.apply_kernel {
                let wg = guard.config_store.current().wireguard.clone();
                let sdir = guard.state_dir.clone();
                if let Err(sync_err) = crate::dataplane::apply_wireguard_kernel(&wg, &sdir) {
                    return err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("WireGuard kernel sync failed: {}", sync_err),
                    );
                }
            }
            guard.store.record_audit("admin", "wireguard_settings", "wg0", &format!("rev #{} rotated={}", rev, rotated));
            ok(json!({
                "ok": true,
                "revision": rev,
                "server_public_key": guard.config_store.current().wireguard.server_public_key
            }))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct WgPeerUpdateReq {
    pub name: Option<String>,
    pub allowed_ips: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn update_wireguard_peer(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
    Json(req): Json<WgPeerUpdateReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    let Some(peer) = cand.wireguard.peers.iter_mut().find(|p| p.id == id) else {
        return err(StatusCode::NOT_FOUND, "WireGuard peer not found");
    };
    if let Some(v) = req.name { peer.name = v.trim().to_string(); }
    if let Some(v) = req.allowed_ips { peer.allowed_ips = v.trim().to_string(); }
    if let Some(v) = req.enabled { peer.enabled = v; }
    let pname = peer.name.clone();
    match guard
        .config_store
        .commit(cand, "admin", &format!("Updated WireGuard peer '{}'", pname), None)
    {
        Ok((rev, _)) => {
            persist_latest(&mut guard);
            if guard.apply_kernel {
                let wg = guard.config_store.current().wireguard.clone();
                let sdir = guard.state_dir.clone();
                if let Err(sync_err) = crate::dataplane::apply_wireguard_kernel(&wg, &sdir) {
                    return err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("WireGuard kernel sync failed: {}", sync_err),
                    );
                }
            }
            guard.store.record_audit("admin", "wireguard_peer_update", &id, &pname);
            ok(json!({ "ok": true, "revision": rev }))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ── 7. Custom QoS Rules ──────────────────────────────────────────────────────

pub async fn list_qos_rules(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    ok(json!({
        "ok": true,
        "rules": guard.config_store.current().custom_qos_rules,
        "device_pins": guard.config_store.current().device_aliases
            .iter()
            .filter(|a| a.qos_dscp.is_some() || a.bandwidth_limit_mbps.is_some())
            .cloned()
            .collect::<Vec<_>>()
    }))
}

pub async fn upsert_qos_rule(
    State(ctx): State<AppContext>,
    Json(mut rule): Json<CustomQosRule>,
) -> impl IntoResponse {
    if rule.id.trim().is_empty() {
        rule.id = short_id("qos");
    }
    rule.dscp = rule.dscp.trim().to_ascii_uppercase();
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    if let Some(pos) = cand.custom_qos_rules.iter().position(|r| r.id == rule.id) {
        cand.custom_qos_rules[pos] = rule.clone();
    } else {
        cand.custom_qos_rules.push(rule.clone());
    }
    match guard
        .config_store
        .commit(cand, "admin", &format!("Saved custom QoS rule '{}'", rule.name), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit("admin", "qos_rule_upsert", &rule.name, &rule.dscp);
                ok(json!({ "ok": true, "revision": rev, "rules": guard.config_store.current().custom_qos_rules }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn delete_qos_rule(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    cand.custom_qos_rules.retain(|r| r.id != id);
    match guard
        .config_store
        .commit(cand, "admin", &format!("Deleted QoS rule '{}'", id), None)
    {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => ok(json!({ "ok": true, "revision": rev, "rules": guard.config_store.current().custom_qos_rules })),
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ── 8. Static Routes & WAN Renew / Link Update ───────────────────────────────

pub async fn list_static_routes(State(ctx): State<AppContext>) -> impl IntoResponse {
    let kernel_routes = Command::new("ip")
        .args(["-j", "route", "show"])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .unwrap_or_else(|| json!([]));
    let guard = ctx.state.read().await;
    ok(json!({
        "ok": true,
        "configured": guard.config_store.current().static_routes,
        "kernel_routes": kernel_routes
    }))
}

pub async fn upsert_static_route(
    State(ctx): State<AppContext>,
    Json(mut route): Json<StaticRoute>,
) -> impl IntoResponse {
    if route.id.trim().is_empty() {
        route.id = short_id("rt");
    }
    let (apply_kernel, rev, routes) = {
        let mut guard = ctx.state.write().await;
        let mut cand = guard.config_store.current().clone();
        if let Some(pos) = cand.static_routes.iter().position(|r| r.id == route.id) {
            cand.static_routes[pos] = route.clone();
        } else {
            cand.static_routes.push(route.clone());
        }
        match guard
            .config_store
            .commit(cand, "admin", &format!("Saved static route {} via {}", route.destination, route.gateway), None)
        {
            Ok((rev, _)) => {
                persist_latest(&mut guard);
                guard.store.record_audit("admin", "static_route_upsert", &route.destination, &route.gateway);
                (guard.apply_kernel, rev, guard.config_store.current().static_routes.clone())
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };
    if apply_kernel && route.enabled {
        let mut args = vec!["route", "replace", &route.destination, "via", &route.gateway];
        let metric_s = route.metric.to_string();
        if let Some(ref dev) = route.interface {
            if !dev.is_empty() && is_valid_iface_name(dev) {
                args.push("dev");
                args.push(dev);
            }
        }
        args.push("metric");
        args.push(&metric_s);
        let _ = Command::new("ip").args(&args).output().await;
    }
    ok(json!({ "ok": true, "revision": rev, "configured": routes }))
}

pub async fn delete_static_route(
    State(ctx): State<AppContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let (apply_kernel, removed, rev, routes) = {
        let mut guard = ctx.state.write().await;
        let mut cand = guard.config_store.current().clone();
        let removed = cand.static_routes.iter().find(|r| r.id == id).cloned();
        cand.static_routes.retain(|r| r.id != id);
        match guard
            .config_store
            .commit(cand, "admin", &format!("Deleted static route '{}'", id), None)
        {
            Ok((rev, _)) => {
                persist_latest(&mut guard);
                (guard.apply_kernel, removed, rev, guard.config_store.current().static_routes.clone())
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };
    if apply_kernel {
        if let Some(r) = removed {
            let _ = Command::new("ip")
                .args(["route", "del", &r.destination, "via", &r.gateway])
                .output()
                .await;
        }
    }
    ok(json!({ "ok": true, "revision": rev, "configured": routes }))
}

pub async fn renew_wan_dhcp(
    State(ctx): State<AppContext>,
    Path(link_id): Path<String>,
) -> impl IntoResponse {
    let (iface, apply_kernel) = {
        let guard = ctx.state.read().await;
        let Some(link) = guard.config_store.current().multi_wan.links.iter().find(|l| l.id == link_id) else {
            return err(StatusCode::NOT_FOUND, "WAN link not found");
        };
        (link.interface.clone(), guard.apply_kernel)
    };
    if !is_valid_iface_name(&iface) {
        return err(StatusCode::BAD_REQUEST, "Invalid WAN interface name");
    }
    let msg = if apply_kernel {
        let out = Command::new("networkctl").args(["renew", &iface]).output().await;
        match out {
            Ok(o) if o.status.success() => format!("DHCP lease renewed on {iface}"),
            _ => {
                let _ = Command::new("dhclient").args(["-r", &iface]).output().await;
                let _ = Command::new("dhclient").args(["-4", &iface]).output().await;
                format!("DHCP renew dispatched on {iface}")
            }
        }
    } else {
        format!("Simulated DHCP renew on {iface} (--apply-kernel off)")
    };
    ctx.state.read().await.store.record_audit("admin", "wan_dhcp_renew", &iface, &msg);
    ok(json!({ "ok": true, "interface": iface, "message": msg }))
}

#[derive(Deserialize)]
pub struct UpdateWanLinkReq {
    pub enabled: Option<bool>,
    pub priority: Option<u8>,
    pub probe_target: Option<String>,
    pub interface: Option<String>,
    pub connection_mode: Option<String>,
    pub pppoe_username: Option<String>,
    pub pppoe_password: Option<String>,
    pub mtu: Option<u16>,
    pub multi_wan_mode: Option<String>,
    pub failover_threshold_loss_pct: Option<u8>,
}

pub async fn update_wan_link(
    State(ctx): State<AppContext>,
    Path(link_id): Path<String>,
    Json(req): Json<UpdateWanLinkReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let mut cand = guard.config_store.current().clone();
    if let Some(mode) = req.multi_wan_mode {
        if matches!(mode.as_str(), "failover" | "load_balance") {
            cand.multi_wan.mode = mode;
        }
    }
    if let Some(loss) = req.failover_threshold_loss_pct {
        cand.multi_wan.failover_threshold_loss_pct = loss.clamp(5, 100);
    }
    let Some(link) = cand.multi_wan.links.iter_mut().find(|l| l.id == link_id) else {
        return err(StatusCode::NOT_FOUND, "WAN link not found");
    };
    if let Some(v) = req.enabled { link.enabled = v; }
    if let Some(v) = req.priority { link.priority = v; }
    if let Some(v) = req.probe_target { link.probe_target = v.trim().to_string(); }
    if let Some(v) = req.interface { link.interface = v.trim().to_string(); }
    if let Some(v) = req.connection_mode { link.connection_mode = v; }
    if let Some(v) = req.pppoe_username {
        link.pppoe_username = if v.trim().is_empty() { None } else { Some(v.trim().to_string()) };
    }
    if let Some(v) = req.pppoe_password {
        if !v.is_empty() && v != REDACTED_SECRET {
            link.pppoe_password = Some(v);
        }
    }
    if let Some(v) = req.mtu { link.mtu = v; }
    match guard
        .config_store
        .commit(cand, "admin", &format!("Updated WAN link '{}'", link_id), None)
    {
        Ok((rev, _)) => {
            persist_latest(&mut guard);
            guard.store.record_audit("admin", "wan_link_update", &link_id, &format!("rev #{}", rev));
            ok(json!({ "ok": true, "revision": rev, "multi_wan": guard.config_store.current().redacted().multi_wan }))
        }
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ── 9. Config Import, System Settings, Power, TLS, Canary/Mesh Delete, AP ────

#[derive(Deserialize)]
pub struct ImportConfigReq {
    pub config: RouterConfig,
    pub message: Option<String>,
    pub confirm_secs: Option<i64>,
}

pub async fn import_config(
    State(ctx): State<AppContext>,
    Json(mut req): Json<ImportConfigReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    req.config.restore_secrets_from(guard.config_store.current());
    let msg = req.message.unwrap_or_else(|| "Imported JSON config backup".into());
    match guard.config_store.commit(req.config, "admin", &msg, req.confirm_secs) {
        Ok((rev, pending)) => match guard.finalize_nft_commit(pending.as_ref()) {
            Ok(_) => {
                guard.store.record_audit("admin", "config_import", &format!("rev #{}", rev), &msg);
                ok(json!({
                    "ok": true,
                    "revision": rev,
                    "pending_commit": pending,
                    "config": guard.config_store.current().redacted()
                }))
            }
            Err(nft_err) => err(StatusCode::UNPROCESSABLE_ENTITY, format!("nftables apply failed; rolled back: {}", nft_err)),
        },
        Err(e) => err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn get_system_settings(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    let cfg = guard.config_store.current();
    ok(json!({
        "ok": true,
        "hostname": cfg.hostname,
        "system_settings": cfg.system_settings,
        "tls": guard.tls.status()
    }))
}

#[derive(Deserialize)]
pub struct SystemSettingsReq {
    pub hostname: Option<String>,
    pub timezone: Option<String>,
    pub ntp_servers: Option<Vec<String>>,
    pub ssh_authorized_keys: Option<Vec<String>>,
}

pub async fn update_system_settings(
    State(ctx): State<AppContext>,
    Json(req): Json<SystemSettingsReq>,
) -> impl IntoResponse {
    let (apply_kernel, hostname, tz, update_keys, ssh_keys, rev, settings) = {
        let mut guard = ctx.state.write().await;
        let mut cand = guard.config_store.current().clone();
        if let Some(h) = req.hostname { cand.hostname = h.trim().to_string(); }
        if let Some(tz) = req.timezone { cand.system_settings.timezone = tz.trim().to_string(); }
        if let Some(ntp) = req.ntp_servers {
            cand.system_settings.ntp_servers = ntp.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        let update_keys = req.ssh_authorized_keys.is_some();
        if let Some(keys) = req.ssh_authorized_keys {
            cand.system_settings.ssh_authorized_keys = keys.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        match guard.config_store.commit(cand, "admin", "Updated system settings", None) {
            Ok((rev, _)) => {
                persist_latest(&mut guard);
                let cur = guard.config_store.current();
                guard.store.record_audit("admin", "system_settings_update", &cur.hostname, &cur.system_settings.timezone);
                (
                    guard.apply_kernel,
                    cur.hostname.clone(),
                    cur.system_settings.timezone.clone(),
                    update_keys,
                    cur.system_settings.ssh_authorized_keys.clone(),
                    rev,
                    cur.system_settings.clone(),
                )
            }
            Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    };
    if apply_kernel {
        let _ = Command::new("hostnamectl").args(["set-hostname", "--", &hostname]).output().await;
        let _ = Command::new("timedatectl").args(["set-timezone", "--", &tz]).output().await;
        if update_keys {
            let ssh_dir = "/var/lib/malachite/ssh";
            if let Err(e) = tokio::fs::create_dir_all(ssh_dir).await {
                return err(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create {}: {}", ssh_dir, e));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) = std::fs::set_permissions(ssh_dir, std::fs::Permissions::from_mode(0o700)) {
                    return err(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to chmod {}: {}", ssh_dir, e));
                }
            }
            let body = if ssh_keys.is_empty() {
                String::new()
            } else {
                format!("{}\n", ssh_keys.join("\n"))
            };
            let tmp_path = "/var/lib/malachite/ssh/.authorized_keys.malachite.tmp";
            let final_path = "/var/lib/malachite/ssh/authorized_keys";
            if let Err(e) = tokio::fs::write(tmp_path, &body).await {
                return err(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to write {}: {}", tmp_path, e));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) = std::fs::set_permissions(tmp_path, std::fs::Permissions::from_mode(0o600)) {
                    return err(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to chmod {}: {}", tmp_path, e));
                }
            }
            if let Err(e) = tokio::fs::rename(tmp_path, final_path).await {
                return err(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to install {}: {}", final_path, e));
            }
        }
    }
    ok(json!({ "ok": true, "revision": rev, "hostname": hostname, "system_settings": settings }))
}

#[derive(Deserialize)]
pub struct PowerReq {
    pub action: String,
    pub confirm: bool,
}

pub async fn system_power(
    State(ctx): State<AppContext>,
    Json(req): Json<PowerReq>,
) -> impl IntoResponse {
    if !req.confirm {
        return err(StatusCode::BAD_REQUEST, "Confirmation flag is required");
    }
    if !matches!(req.action.as_str(), "reboot" | "poweroff") {
        return err(StatusCode::BAD_REQUEST, "Action must be 'reboot' or 'poweroff'");
    }
    let apply_kernel = {
        let guard = ctx.state.read().await;
        guard.store.record_audit("admin", "system_power", &req.action, "Operator requested appliance power action");
        guard.apply_kernel
    };
    if apply_kernel {
        let act = req.action.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            let _ = Command::new("systemctl").arg(&act).output().await;
        });
        ok(json!({ "ok": true, "action": req.action, "message": format!("System {} scheduled in 1.5s", req.action) }))
    } else {
        ok(json!({ "ok": true, "action": req.action, "simulated": true, "message": format!("Simulated {} (--apply-kernel off)", req.action) }))
    }
}

pub async fn get_tls_status(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    ok(json!({ "ok": true, "tls": guard.tls.status() }))
}

#[derive(Deserialize)]
pub struct TlsUpdateReq {
    pub enabled: Option<bool>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
}

pub async fn update_tls_config(
    State(ctx): State<AppContext>,
    Json(req): Json<TlsUpdateReq>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    let hostname = guard.config_store.current().hostname.clone();
    if let (Some(cert), Some(key)) = (req.cert_pem.as_deref(), req.key_pem.as_deref()) {
        if !cert.trim().is_empty() && !key.trim().is_empty() {
            if let Err(e) = guard.tls.install_custom_pem(cert, key) {
                return err(StatusCode::BAD_REQUEST, e);
            }
            guard.store.record_audit("admin", "tls_cert_upload", "https", "Installed custom TLS certificate");
        }
    }
    if let Some(enabled) = req.enabled {
        if let Err(e) = guard.tls.set_enabled(enabled, &hostname) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
        let mut cand = guard.config_store.current().clone();
        cand.system_settings.tls_enabled = enabled;
        if guard.config_store.commit(cand, "admin", if enabled { "Enabled native HTTPS TLS" } else { "Disabled HTTPS TLS" }, None).is_ok() {
            persist_latest(&mut guard);
        }
        guard.store.record_audit("admin", "tls_toggle", "https", &format!("enabled={enabled}"));
    }
    ok(json!({ "ok": true, "tls": guard.tls.status() }))
}

pub async fn regenerate_tls_cert(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    let hostname = guard.config_store.current().hostname.clone();
    match guard.tls.ensure_self_signed(&hostname) {
        Ok(status) => {
            guard.store.record_audit("admin", "tls_cert_regenerate", &hostname, "Generated fresh EC P-256 self-signed cert");
            ok(json!({ "ok": true, "tls": status }))
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub async fn delete_canary(
    State(ctx): State<AppContext>,
    Path(ip): Path<String>,
) -> impl IntoResponse {
    let mut guard = ctx.state.write().await;
    if !guard.engine.remove_canary(&ip) {
        return err(StatusCode::NOT_FOUND, "Canary IP not found");
    }
    guard.store.record_audit("admin", "canary_honeypot_delete", &ip, "Removed canary decoy");
    ok(serde_json::to_value(guard.engine.anti_artex_status()).unwrap())
}

pub async fn get_modules(State(ctx): State<AppContext>) -> impl IntoResponse {
    let guard = ctx.state.read().await;
    let mut snap = crate::modules::list_modules(
        Some(&guard.state_dir),
        &guard.config_store.current().modules,
    );
    snap.config = guard.config_store.current().redacted().modules;
    ok(serde_json::to_value(snap).unwrap())
}

pub async fn update_modules(
    State(ctx): State<AppContext>,
    Json(mut incoming): Json<malachite_config::ModulesConfig>,
) -> impl IntoResponse {
    for (label, raw) in [
        ("wireless_ap.stats_url", incoming.wireless_ap.stats_url.trim()),
        ("wireless_ap.ctl_url", incoming.wireless_ap.ctl_url.trim()),
        ("wireless_ap.mgmt_url", incoming.wireless_ap.mgmt_url.trim()),
    ] {
        if !raw.is_empty() {
            match reqwest::Url::parse(raw) {
                Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {}
                _ => {
                    return err(
                        StatusCode::BAD_REQUEST,
                        format!("{} must be a valid http(s) URL", label),
                    )
                }
            }
        }
    }
    let (rev, bind_target) = {
        let mut guard = ctx.state.write().await;
        let mut cand = guard.config_store.current().clone();
        cand.modules = incoming;
        cand.restore_secrets_from(guard.config_store.current());
        incoming = cand.modules.clone();
        let rev = match guard
            .config_store
            .commit(cand, "admin", "Updated Malachite modules configuration", None)
        {
            Ok((rev, _)) => rev,
            Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
        };
        let target = if incoming.display_telemetry_enabled {
            if guard.display_shutdown.is_none() {
                Some(
                    guard
                        .display_listen_override
                        .unwrap_or_else(crate::screen::default_display_bind_addr),
                )
            } else {
                None
            }
        } else {
            if let Some(stop_tx) = guard.display_shutdown.take() {
                let _ = stop_tx.send(());
            }
            None
        };
        (rev, target)
    };

    if let Some(addr) = bind_target {
        match crate::screen::spawn_display_server(addr, ctx.state.clone()).await {
            Ok(stop_tx) => {
                let mut guard = ctx.state.write().await;
                guard.display_shutdown = Some(stop_tx);
            }
            Err(bind_err) => {
                let mut guard = ctx.state.write().await;
                let _ = guard.config_store.rollback();
                guard.sync_engine_policy_from_config();
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to bind display telemetry listener on {}: {}", addr, bind_err),
                );
            }
        }
    }

    let mut guard = ctx.state.write().await;
    persist_latest(&mut guard);
    guard.sync_engine_policy_from_config();
    guard.store.record_audit(
        "admin",
        "modules_update",
        "modules",
        &format!(
            "wireless_ap={} suricata={} local_llm={} display_api={} rev=#{}",
            incoming.wireless_ap.enabled,
            incoming.suricata_ids_enabled,
            incoming.local_llm_enabled,
            incoming.display_telemetry_enabled,
            rev
        ),
    );
    let mut snap = crate::modules::list_modules(
        Some(&guard.state_dir),
        &guard.config_store.current().modules,
    );
    snap.config = guard.config_store.current().redacted().modules;
    ok(json!({ "ok": true, "revision": rev, "modules": snap }))
}

pub async fn get_ab_slots() -> impl IntoResponse {
    let status = tokio::task::spawn_blocking(crate::modules::get_ab_slot_status)
        .await
        .unwrap_or_else(|_| crate::modules::AbSlotStatus {
            active_slot: "unknown".into(),
            inactive_slot: "unknown".into(),
            verity_active: false,
            root_source: "unknown".into(),
            ota_installed: false,
            boot_blessed: None,
        });
    ok(serde_json::to_value(status).unwrap())
}

#[derive(Deserialize, Serialize)]
pub struct ApConfigReq {
    pub radio: String,
    pub ssid: String,
    pub passphrase: Option<String>,
    pub channel: String,
    pub htmode: String,
    pub txpower: u8,
}

#[derive(Deserialize, Serialize)]
pub struct ApKickReq {
    pub mac: String,
    pub iface: String,
}

pub async fn update_wireless_ap_config(
    State(ctx): State<AppContext>,
    Json(req): Json<ApConfigReq>,
) -> impl IntoResponse {
    if !matches!(req.radio.as_str(), "radio0" | "radio1") {
        return err(StatusCode::BAD_REQUEST, "radio must be radio0 or radio1");
    }
    if req.ssid.is_empty() || req.ssid.len() > 32 || req.ssid.chars().any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\')) {
        return err(StatusCode::BAD_REQUEST, "Invalid SSID (1..=32 safe ASCII chars)");
    }
    if let Some(ref pw) = req.passphrase {
        if !pw.is_empty() && (pw.len() < 8 || pw.len() > 63 || pw.chars().any(|c| c.is_control())) {
            return err(StatusCode::BAD_REQUEST, "WPA passphrase must be 8..=63 printable chars");
        }
    }
    let ch_ok = req.channel == "auto" || req.channel.parse::<u16>().map(|n| (1..=177).contains(&n)).unwrap_or(false);
    if !ch_ok {
        return err(StatusCode::BAD_REQUEST, "channel must be 'auto' or 1..=177");
    }
    if !matches!(req.htmode.as_str(), "HT20" | "HT40" | "HE20" | "HE40" | "HE80" | "HE160") {
        return err(StatusCode::BAD_REQUEST, "Invalid htmode");
    }
    if !(1..=30).contains(&req.txpower) {
        return err(StatusCode::BAD_REQUEST, "txpower must be 1..=30 dBm");
    }

    let (ctl_url, tok, enabled) = {
        let guard = ctx.state.read().await;
        let cfg = guard.config_store.current();
        let url = std::env::var("MALACHITE_AP_CTL_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| cfg.modules.wireless_ap.ctl_url.trim().to_string());
        (url, read_ap_ctl_token(cfg), cfg.modules.wireless_ap.enabled)
    };
    if !enabled {
        return err(StatusCode::BAD_REQUEST, "Wireless AP module is disabled. Enable it in Settings & AI -> Modules.");
    }
    if ctl_url.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Configure the Wireless AP Control URL in Settings & AI -> Modules first.");
    }
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    ctx.state.read().await.store.record_audit(
        "admin",
        "ap_config_update",
        &req.radio,
        &format!("ssid={} ch={} {} {}dBm", req.ssid, req.channel, req.htmode, req.txpower),
    );
    let mut req_builder = client.post(&ctl_url).json(&json!({ "action": "set_radio", "config": req }));
    if let Some(tok) = tok {
        req_builder = req_builder.header("X-Malachite-AP-Token", tok);
    }
    match req_builder.send().await {
        Ok(r) if r.status().is_success() => {
            let body = r.json::<Value>().await.unwrap_or_else(|_| json!({ "ok": true }));
            ok(body)
        }
        Ok(r) => err(StatusCode::BAD_GATEWAY, format!("AP control returned HTTP {} (ensure malachite-ap-ctl CGI is installed on AP)", r.status())),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("AP control endpoint unreachable ({ctl_url}): {e}")),
    }
}

pub async fn kick_wireless_ap_client(
    State(ctx): State<AppContext>,
    Json(req): Json<ApKickReq>,
) -> impl IntoResponse {
    if !is_valid_mac(&req.mac) {
        return err(StatusCode::BAD_REQUEST, "Invalid client MAC address");
    }
    let iface_ok = ((req.iface.starts_with("phy0-ap") || req.iface.starts_with("phy1-ap")) && req.iface.len() <= 10)
        || (req.iface.starts_with("wlan") && req.iface.len() <= 6);
    if !iface_ok || !req.iface.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return err(StatusCode::BAD_REQUEST, "Invalid AP wireless interface");
    }
    let (ctl_url, tok, enabled) = {
        let guard = ctx.state.read().await;
        let cfg = guard.config_store.current();
        let url = std::env::var("MALACHITE_AP_CTL_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| cfg.modules.wireless_ap.ctl_url.trim().to_string());
        (url, read_ap_ctl_token(cfg), cfg.modules.wireless_ap.enabled)
    };
    if !enabled {
        return err(StatusCode::BAD_REQUEST, "Wireless AP module is disabled. Enable it in Settings & AI -> Modules.");
    }
    if ctl_url.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Configure the Wireless AP Control URL in Settings & AI -> Modules first.");
    }
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    ctx.state.read().await.store.record_audit("admin", "ap_kick_client", &req.mac, &req.iface);
    let mut req_builder = client.post(&ctl_url).json(&json!({ "action": "kick", "mac": req.mac, "iface": req.iface }));
    if let Some(tok) = tok {
        req_builder = req_builder.header("X-Malachite-AP-Token", tok);
    }
    match req_builder.send().await {
        Ok(r) if r.status().is_success() => ok(json!({ "ok": true, "mac": req.mac, "iface": req.iface })),
        Ok(r) => err(StatusCode::BAD_GATEWAY, format!("AP control returned HTTP {}", r.status())),
        Err(e) => err(StatusCode::BAD_GATEWAY, format!("AP control endpoint unreachable: {e}")),
    }
}
