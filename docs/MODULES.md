# Malachite OS Module & Add-On Architecture

Malachite OS separates core routing/NGFW dataplane functionality from optional hardware companions and future distributed add-ons.

## Built-In Toggleable Modules (`Settings & AI -> Modules & Add-Ons`)

Configured in `RouterConfig.modules` (`/api/modules` — Admin scope required to modify):

| Module ID | Default | Purpose |
|---|---|---|
| `wireless-ap` | Disabled (`false`) | Opt-in Web UI tab (**Wireless AP**) and API proxies (`/api/wireless/ap*`) for an external OpenWrt LAN access point (`stats_url`, `ctl_url`, `mgmt_url`, optional bearer token). |
| `suricata-ids` | Enabled (`true`) | Suricata 7 IDS/IPS EVE alert tailer correlated into Malachite adaptive ML baselines. Populate rules via `malachite-suricata-update`. |
| `local-llm` | Disabled (`false`) | Optional on-box `llama.cpp` inference server (`malachite-llm.service`, port `8081`). Recommended >= 8 GiB RAM and AVX2 (`malachite-ai-pull`). |
| `display-telemetry` | Disabled (`false`) | Optional unauthenticated LAN JSON endpoint (`/api/display` / `/api/screen` on port `8088`) for small status screens. |

---

## External Drop-In Add-On Manifests

Third-party or add-on packages (such as the future **Hive / Swarm / Quorum** multi-router consensus add-on) install into:

```text
/var/lib/malachite/modules/<module-id>/module.json
```

Schema:

```json
{
  "id": "hive-swarm",
  "name": "Hive / Swarm / Quorum Mesh",
  "version": "1.0.0",
  "description": "Multi-router M-of-N consensus and anonymized threat DNA sharing.",
  "kind": "addon",
  "enabled": true,
  "ui_tab": null,
  "systemd_unit": "malachite-swarm.service"
}
```

`malachited` discovers manifests automatically at `/api/modules` and surfaces their status in **Settings & AI -> Modules & Add-Ons**.
