<p align="center">
  <img src="docs/malachite-banner.svg" alt="Malachite OS — AI-Native Linux NGFW" width="100%" />
</p>

<h1 align="center">Malachite OS (<a href="https://malachiteos.com">malachiteos.com</a>)</h1>

<p align="center">
  <strong>The AI-native, x86_64 Linux next-generation firewall &amp; router distribution</strong> — pairing a line-rate <strong>C/libbpf eBPF/XDP + <code>nftables</code> flowtable</strong> dataplane and <strong>live JA4/DGA Deep Packet Inspection</strong> with <strong>local adaptive ML automated defense</strong>, <strong>1-click WireGuard QR / CAKE SQM / AI DNS Shield</strong>, and an <strong>immutable A/B <code>dm-verity</code> Debian appliance OS</strong>.
</p>

---

## Alpha Capabilities (v0.1.0-alpha)

- **Immutable A/B Appliance OS (`os/mkosi/`)**: Minimal Debian built with `mkosi` into read-only `squashfs` + `dm-verity` A/B root partitions, signed OTA staging (`malachite-ota` + `healthcheck.sh` + `systemd-bless-boot`), password-gated `tty1` console (`malachite-console`), and hardware-agnostic PCI multi-NIC role auto-discovery (`tune-nics.sh`) + XDP fallback (`xdpdrv -> xdpgeneric`).
- **Line-Rate Dataplane (`ebpf/malachite_xdp.bpf.c`, `malachited`)**: C/libbpf XDP edge blocking (bidirectional source/destination `blocked_ipv4`), lateral RFC1918 quarantine & throttling (`inet malachite_defense` + `br_netfilter`), scoped `nftables` + `flowtable` fast-path offload, and live 802.1Q VLAN-aware `AF_PACKET` wire capture (`--capture-iface` / `--auto-capture`). Experimental Aya crate (`crates/malachite-ebpf`) is excluded from the default workspace.
- **Live Deep Packet Inspection (`crates/malachite-dpi`)**: Wire-format TLS SNI + **JA4 fingerprinting** (with `0x000d` signature algorithms), DNS + **Shannon entropy DGA** & tunneling detection, QUIC v1/v2 version ID, HTTP/1.1, SSH, WireGuard, and Suricata 7 EVE JSON ingestion.
- **Tier-1 Local Adaptive ML (`crates/malachite-ml`)**: Per-device EWMA baselines, exfiltration spikes, C2 periodic beaconing CoV, lateral port scans, adaptive **Trust / Confirm** feedback, and graduated `Observe → Throttle → Quarantine → XDP Drop` defense (`ObserveOnly` safe public default).
- **Tier-2 Pluggable AI Copilot (`crates/malachite-ai`)**: Built-in deterministic offline analyst by default, plus optional `llama.cpp` / Ollama / OpenAI-compatible / Anthropic / Gemini endpoints with model auto-discovery, RFC1918 IP redaction, English-only guard, and anti-lockout-validated firewall diff proposals.
- **Modular Extensions (`Settings & AI -> Modules & Add-Ons`)**: Opt-in OpenWrt Wireless AP companion, Suricata 7 IDS, optional local LLM, authenticated LAN display telemetry API (`br-lan`/`127.0.0.1:8088`), and drop-in `/var/lib/malachite/modules/` manifests.
- **Complete Network Services (`crates/malachite-config`)**:
  - **1-Click WireGuard VPN Studio**: Pure-Rust **RFC 7748 Curve25519** keygen + phone-scannable QR codes + `.conf` export + live kernel `wg syncconf` synchronization.
  - **Anti-Bufferbloat SQM**: Linux `tc qdisc cake` compiler with Fiber/DOCSIS/PPPoE/Starlink framing, per-host fairness, and real measured RTT/IPDV jitter telemetry.
  - **Encrypted DNS Shield + AI DGA Auto-Sinkhole**: DoT + DNSSEC Unbound resolver (`dns-root-data`) with live Unbound `always_nxdomain` sinkholing of high-entropy DGA domains caught by Tier-1 ML.
  - **Multi-WAN Failover, 802.1Q VLANs & XDP Threat-Intel Feeds**: Compiled `systemd-networkd` units + Spamhaus/Feodo/ET XDP sync.
  - **Transactional `commit-confirm`, Time-Travel Snapshots, SQLite WAL Persistence, LAN-Only Bootstrap Firewall & HMAC-SHA256 Auth/API Keys** (with enforced `must_change_password` first-boot rotation).
- **Modern Secure Web UI (`web/`)**: Live 1Hz WebSocket telemetry, **Interactive Live Network Topology & Threat Map**, global **`Ctrl+K` Command Palette**, and native `tokio-rustls` HTTPS on `:8443`.

---

## Quick Start

```bash
# 1. Build Web UI & run Malachite OS in live dev simulation mode
cd web && npm install && npm run build && cd ..
cargo run --bin malachited -- --dev-sim --listen 127.0.0.1:8443 --state-dir ./var/state --web-dir ./web/dist

# Open Appliance Console: https://127.0.0.1:8443

# 2. Sniff real packets off a bare-metal Linux interface
sudo ./target/release/malachited --auto-capture --listen 0.0.0.0:8443 --web-dir /usr/share/malachite/web

# 3. Build immutable x86_64 Debian A/B disk image & provision a USB installer
make image
./os/scripts/flash-usb.sh
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/MODULES.md](docs/MODULES.md), [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), and [SECURITY.md](SECURITY.md) for architecture, module, open-source attribution, and security policy details.
