# MalachiteRouter Architecture Blueprint

**MalachiteRouter** is an AI-native, x86_64 Linux next-generation firewall (NGFW) and router distribution designed to deliver multi-gigabit packet forwarding, live deep packet inspection (DPI), real-time local adaptive ML defense, and a modern transactional Web UI + AI Copilot on commodity x86_64 mini-PCs and network appliances.

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph NIC["Hardware NICs (2.5GbE / 10GbE / Intel i226 / X710 / Mellanox)"]
        WAN["WAN Interface"]
        LAN["LAN / VLAN Trunk"]
    end

    subgraph Kernel["Linux Kernel Dataplane"]
        XDP["C/libbpf XDP Ingress Filter (ebpf/malachite_xdp.bpf.c)\n(blocked_ipv4 src/dst, 802.1Q/QinQ unwrap)"]
        NFT["nftables + Kernel Flowtable + inet malachite_defense\n(NAT, Zone Policy, Quarantine/Throttle, br_netfilter)"]
        WG["Kernel WireGuard (wg syncconf)\n(FRR BGP/OSPF — planned roadmap)"]
        TC["AF_PACKET Live Wire Capture\n(--capture-iface / --auto-capture)"]
        Aya["Experimental Aya Crate (crates/malachite-ebpf)\n(excluded from default workspace)"]
    end

    subgraph Daemon["malachited (Rust Control Plane & Security Engine)"]
        DPI["Live DPI Engine (malachite-dpi)\nTLS JA4/SNI, DNS/DGA, QUIC, HTTP, SSH, Suricata EVE"]
        ML["Tier-1 Adaptive ML (malachite-ml)\nPer-Device Baselines, Beaconing, Fan-out, Feedback"]
        Defense["Automated Defense Orchestrator\nObserve -> Throttle -> Quarantine -> XDP Drop (TTL)"]
        Config["Transactional Config Engine (malachite-config)\nSnapshots, Diffs, Scoped nftables, Commit-Confirm"]
        AI["Tier-2 AI Copilot (malachite-ai)\nPluggable LLM (Ollama/llama.cpp/Cloud) + Scoped Tools"]
        API["HTTPS REST + WebSocket API (Axum)\nHMAC-SHA256 Sessions / Scoped API Keys / 20k SHA-256"]
    end

    subgraph UI["Modern Secure Web UI (React + TypeScript + Tailwind)"]
        Dash["Live Telemetry & L7 App Breakdown"]
        Flows["Live DPI Flow Inspector"]
        Devices["Device Risk & 1-Click Quarantine"]
        Copilot["AI Copilot Drawer & Config Diff Approvals"]
    end

    WAN --> XDP
    LAN --> XDP
    XDP -->|"XDP_PASS"| NFT
    NFT --> WG
    NFT --> TC
    TC --> DPI
    DPI --> ML
    ML --> Defense
    Defense -->|"Atomic BPF Map Update"| XDP
    Config -->|"Atomic nft -f"| NFT
    AI -->|"Read Telemetry / Propose Diff"| Config
    AI -->|"Read Flows & Threats"| ML
    API <--> UI
    API <--> Config
    API <--> AI
    API <--> ML
    API <--> DPI
```

---

## 2. Immutable A/B Appliance OS (`os/mkosi/`)

MalachiteRouter boots from a **read-only, cryptographically verified SquashFS root filesystem** built from minimal Debian via `mkosi` and partitioned with `systemd-repart` (with `squashfs` + `dm_verity` initramfs support):

| Partition | Format | Mount | Purpose |
| :--- | :--- | :--- | :--- |
| `ESP` | FAT32 (`512 MB`) | `/efi` | `systemd-boot` entries + kernel/initrd images |
| `malachite-root-a` | SquashFS + `dm-verity` (`768M–1536M`) | `/` (read-only) | Active immutable root slot verified at boot |
| `malachite-verity-a` | `dm-verity` hash tree (`64M–128M`) | — | Runtime block-level integrity verification for Slot A |
| `malachite-root-b` / `verity-b` | Empty standby (`768M–1536M` / `64M–128M`) | — | Standby A/B slot populated and `dm-verity`-formatted on OTA by `malachite-ota` |
| `malachite-var` | Plain `ext4` (min `512M`, grows to disk) | `/var` | Transactional config DB, ML device baselines, DPI telemetry, TLS certs (TPM2 PCR-lock masked on unsigned builds; LUKS2+TPM2 is optional operator hardening) |

### Upgrade & Rollback Safety
1. New OS images stream into the inactive slot (`malachite-root-b`) and `malachite-ota` computes/verifies the `dm-verity` Merkle tree on `malachite-verity-b`.
2. `malachite-ota` verifies OpenSSL SHA-256 detached signatures (covering squashfs, kernel, and initrd, plus optional signed roothash manifests) before staging Slot B.
3. `systemd-boot` sets `boot-tries=3` on the new Slot B boot entry.
4. On boot, `malachite-healthcheck.service` (`/usr/lib/malachite/healthcheck.sh`) verifies HTTPS 200 on `:8443/api/health`, `nft list table inet malachite`, and `br-lan` link presence.
5. If the health check fails 3 times, the bootloader automatically falls back to `malachite-root-a`.

---

## 3. Dataplane & Live DPI (`ebpf/` + `malachite-dpi`)

### Kernel Fast-Path
- **C/libbpf XDP Ingress (`ebpf/malachite_xdp.bpf.c` + `malachite-xdp-ctl`)**: Runs before `sk_buff` allocation.
  - Checks `blocked_ipv4` (`BPF_MAP_TYPE_HASH`, both source and destination IPv4s) with monotonic TTL expiration and unwraps up to two 802.1Q / QinQ VLAN tags.
- **nftables Defense & Bridge Filtering (`inet malachite_defense` + `br_netfilter`)**:
  - `blocked_ips`, `quarantined_ips` (blocks lateral RFC1918 LAN movement including bridged frames via `br_netfilter`), and `throttled_ips` (`limit rate over 25/second`).
- **Experimental Aya Crate (`crates/malachite-ebpf`)**: Experimental Aya `LpmTrie` / `RingBuf` workspace-excluded crate kept separate from the production C/libbpf loader.
- **AF_PACKET Wire Capture (`capture.rs`)**: Sniffs live wire traffic on physical/bridged NICs for L7 DPI and Tier-1 ML scoring.
- **nftables Flowtable Offload**: Established benign TCP/UDP flows are promoted into Linux kernel `flowtable` bypass when present WAN+LAN devices exist so 2.5GbE–10GbE throughput runs near line-rate on an Intel N100/N305.

### Live Layer-7 DPI (`malachite-dpi`)
- **Zero-dependency Rust protocol parsers** inspect initial handshake packets directly:
  - **TLS**: Extracts ClientHello SNI, ALPN, TLS version, cipher suites, signature algorithms (`0x000d`), and computes **JA4 fingerprints**.
  - **DNS**: Parses query names/types, detects tunneling payload lengths, and computes **Shannon entropy** for DGA (Domain Generation Algorithm) detection.
  - **QUIC**: Identifies Initial packet version (`QUIC v1` / `QUIC v2`); does not decrypt QUIC TLS ClientHello.
  - **HTTP/1.1 & SSH**: Extracts Host/User-Agent headers and SSH client banners.
  - **WireGuard**: Identifies handshake initiation/response packets.
- **Suricata EVE JSON Ingestor**: Optional live Unix-socket / tail reader merges Suricata IDS/IPS signature alerts directly into the unified flow & threat pipeline.

---

## 4. Two-Tier AI-Native Defense (`malachite-ml` + `malachite-ai`)

### Tier 1: Local Real-Time Adaptive ML (`malachite-ml`)
Runs 100% locally in-process inside `malachited` with millisecond latency and <100 MB RAM:
- **Per-Device Behavioral Baselines**: Automatically fingerprints every LAN IP/MAC and maintains online EWMA (Exponentially Weighted Moving Average) statistics for:
  - Bytes/sec and flows/min (upload exfiltration detection)
  - Unique destination IPs/ports per window (port scan & lateral movement fan-out detection)
  - Known TLS JA4 fingerprints & destination domains/ASNs (novelty scoring)
  - DNS query Shannon entropy & NXDOMAIN/long-label ratio (DGA & DNS tunneling detection)
  - Inter-arrival timing Coefficient of Variation (periodic C2 beaconing detection)
- **Adaptive Human-in-the-Loop Feedback**:
  - Marking an alert or device behavior as **Trusted / Normal** immediately incorporates its JA4/destinations into the device's baseline and widens its variance envelope.
  - Marking as **Malicious** immediately elevates the threat score and adds indicators to the defense blocklist.
- **Graduated Automated Defense (Safe by Default)**:
  - Protected management/admin allowlist ensures the router **never locks out the administrator**.
  - Configurable autonomy policy (`observe_only`, `assisted`, `autonomous`):
    1. `0.40 – 0.64`: **Observe** (log + UI badge + incident correlation)
    2. `0.65 – 0.79`: **Throttle** (`nftables` `inet malachite_defense` `throttled_ips` `limit rate over 25/second` with `meta mark 0x4d4c` flowtable bypass)
    3. `0.80 – 0.91`: **Quarantine** (block lateral LAN-to-LAN traffic from the compromised endpoint)
    4. `0.92 – 1.00`: **XDP Hard Drop** (edge drop for malicious external IP or active C2 flow, with TTL auto-expiry)

### Tier 2: Pluggable AI Copilot (`malachite-ai`)
- Supports **Local LLMs** (Ollama / `llama.cpp` OpenAI-compatible endpoint) and **Cloud APIs** (OpenAI, Anthropic, Gemini) — plus a built-in deterministic local analyzer fallback when no LLM provider is configured.
- Operates strictly through **typed, audited router tools** (never arbitrary shell execution):
  - `query_flows` / `inspect_device` / `list_incidents`
  - `quarantine_device` / `unblock_ip`
  - `propose_firewall_rule` → returns a **validated transactional config diff** for user review & `commit-confirm` approval!

---

## 5. Transactional Configuration & Commit-Confirm (`malachite-config`)

Inspired by VyOS/JunOS but built for modern Web UI & API automation:
1. Configuration is a single strongly-typed document (`RouterConfig`) stored with immutable revision history.
2. Changes are staged as **Candidate Configs**, validated semantically (no overlapping subnets, valid CIDR, protected management access), and rendered into an atomic `nftables` ruleset (`nft -c -f` dry-run check).
3. Commits support **`commit-confirm` (default 60s)**: pending state is persisted in SQLite (`pending_confirm`); if the client does not confirm reachability before the timer expires (or after an unclean restart), `malachited` automatically rolls back `RouterConfig` + `nftables` + `SQM` + `WireGuard` to the previous revision. Scoped table replacement preserves `inet malachite_defense` and `inet malachite_qos` across commits and rollbacks.
4. *(Roadmap note: Argon2id / WebAuthn authentication and FRR dynamic BGP/OSPF control are planned for future releases; shipped v0.1.0-alpha uses HMAC-SHA256 sessions, 20,000-round SHA-256 password hashing, scoped API tokens, and kernel `wg syncconf`.)*
