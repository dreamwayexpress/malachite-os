//! Malachite OS Modular Feature Registry & A/B System Slot Introspection.
//! SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;

use malachite_config::ModulesConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDescriptor {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub kind: String, // "builtin" | "addon" | "available_addon"
    pub enabled: bool,
    pub ui_tab: Option<String>,
    pub systemd_unit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModulesSnapshot {
    pub config: ModulesConfig,
    pub modules: Vec<ModuleDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbSlotStatus {
    pub active_slot: String,
    pub inactive_slot: String,
    pub verity_active: bool,
    pub root_source: String,
    pub ota_installed: bool,
    pub boot_blessed: Option<bool>,
}

/// Build the combined view of built-in toggleable modules and discovered `<state_dir>/modules/*/module.json` add-ons.
pub fn list_modules(state_dir: Option<&Path>, cfg: &ModulesConfig) -> ModulesSnapshot {
    let mut modules = vec![
        ModuleDescriptor {
            id: "wireless-ap".into(),
            name: "Wireless AP Companion (OpenWrt)".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Opt-in management tab for an external OpenWrt / AX wireless access point over LAN API.".into(),
            kind: "builtin".into(),
            enabled: cfg.wireless_ap.enabled,
            ui_tab: Some("wireless".into()),
            systemd_unit: None,
        },
        ModuleDescriptor {
            id: "suricata-ids".into(),
            name: "Suricata 7 Deep Packet IDS/IPS".into(),
            version: "7.x".into(),
            description: "Signature-based intrusion detection feeding correlated alerts into the adaptive ML engine.".into(),
            kind: "builtin".into(),
            enabled: cfg.suricata_ids_enabled,
            ui_tab: None,
            systemd_unit: Some("suricata.service".into()),
        },
        ModuleDescriptor {
            id: "local-llm".into(),
            name: "On-Box Local AI Inference (llama.cpp)".into(),
            version: "optional".into(),
            description: "Optional local GGUF inference daemon for air-gapped threat triage (recommended >= 8 GiB RAM + AVX2).".into(),
            kind: "builtin".into(),
            enabled: cfg.local_llm_enabled,
            ui_tab: None,
            systemd_unit: Some("malachite-llm.service".into()),
        },
        ModuleDescriptor {
            id: "display-telemetry".into(),
            name: "LAN Display Telemetry API (/api/display)".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description: "Lightweight unauthenticated JSON telemetry endpoint for external e-ink/ESP32 LAN status screens.".into(),
            kind: "builtin".into(),
            enabled: cfg.display_telemetry_enabled,
            ui_tab: None,
            systemd_unit: None,
        },
    ];

    let mut installed_hive = false;
    if let Some(dir) = state_dir {
        let mod_root = dir.join("modules");
        if let Ok(entries) = fs::read_dir(&mod_root) {
            for entry in entries.flatten() {
                let manifest = entry.path().join("module.json");
                if let Ok(raw) = fs::read_to_string(&manifest) {
                    if let Ok(mut parsed) = serde_json::from_str::<ModuleDescriptor>(&raw) {
                        if parsed.id == "hive-swarm" {
                            installed_hive = true;
                        }
                        if parsed.kind.is_empty() {
                            parsed.kind = "addon".into();
                        }
                        modules.push(parsed);
                    }
                }
            }
        }
    }

    if !installed_hive {
        modules.push(ModuleDescriptor {
            id: "hive-swarm".into(),
            name: "Hive / Swarm / Quorum Mesh (Add-On Package)".into(),
            version: "addon".into(),
            description: "Distributed multi-router M-of-N consensus and federated threat DNA sharing. Install via future add-on package into /var/lib/malachite/modules/hive-swarm/.".into(),
            kind: "available_addon".into(),
            enabled: false,
            ui_tab: None,
            systemd_unit: None,
        });
    }

    ModulesSnapshot {
        config: cfg.clone(),
        modules,
    }
}

/// Inspect active Linux root mount / cmdline to determine current A/B dm-verity slot.
pub fn get_ab_slot_status() -> AbSlotStatus {
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let root_source = mounts
        .lines()
        .find_map(|line| {
            let mut cols = line.split_whitespace();
            let dev = cols.next()?;
            let mp = cols.next()?;
            (mp == "/").then(|| dev.to_string())
        })
        .unwrap_or_else(|| "unknown".into());

    let verity_active = root_source.contains("/dev/mapper/") || cmdline.contains("roothash=");
    let active_slot = if cmdline.contains("malachite-root-b") || cmdline.contains("slot=b") {
        "B"
    } else if cmdline.contains("malachite-root-a") || cmdline.contains("slot=a") || verity_active {
        "A"
    } else {
        "host"
    };
    let inactive_slot = match active_slot {
        "A" => "B",
        "B" => "A",
        _ => "N/A",
    };

    let ota_installed = Path::new("/usr/sbin/malachite-ota").exists();
    let boot_blessed = if Path::new("/usr/lib/systemd/systemd-bless-boot").exists() {
        std::process::Command::new("/usr/lib/systemd/systemd-bless-boot")
            .arg("status")
            .output()
            .ok()
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                if s.contains("good") {
                    Some(true)
                } else if s.contains("bad") || s.contains("indeterminate") {
                    Some(false)
                } else {
                    None
                }
            })
    } else {
        None
    };

    AbSlotStatus {
        active_slot: active_slot.into(),
        inactive_slot: inactive_slot.into(),
        verity_active,
        root_source,
        ota_installed,
        boot_blessed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn discovers_dropin_addon_modules() {
        let dir = std::env::temp_dir().join(format!("mlc-mod-test-{}", Uuid::new_v4()));
        let addon_dir = dir.join("modules").join("custom-telemetry");
        fs::create_dir_all(&addon_dir).unwrap();
        fs::write(
            addon_dir.join("module.json"),
            r#"{"id":"custom-telemetry","name":"Custom Exporter","version":"0.1.0","description":"Demo add-on","kind":"addon","enabled":true,"ui_tab":null,"systemd_unit":null}"#,
        )
        .unwrap();

        let snap = list_modules(Some(&dir), &ModulesConfig::default());
        assert!(snap.modules.iter().any(|m| m.id == "custom-telemetry" && m.enabled));
        assert!(snap.modules.iter().any(|m| m.id == "wireless-ap" && !m.enabled));
        let _ = fs::remove_dir_all(&dir);
    }
}
