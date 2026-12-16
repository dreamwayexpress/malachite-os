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
        XDP["Aya eBPF XDP Program\n(LPM Blocklist, Quarantine, Rate-Limit)"]
        NFT["nftables + Kernel Flowtable Fast-Path\n(NAT, Stateful Firewall, Zone Policy)"]
        WG["Kernel WireGuard + FRR (BGP/OSPF)"]
        TC["Aya eBPF TC Telemetry Hook\n(5-Tuple, Flags, Cadence, Entropy)"]
        RingBuf["eBPF RingBuf / AF_PACKET"]
    end

    subgraph Daemon["malachited (Rust Control Plane & Security Engine)"]
        DPI["Live DPI Engine (malachite-dpi)\nTLS JA4/SNI, DNS/DGA, QUIC, HTTP, SSH, Suricata EVE"]
        ML["Tier-1 Adaptive ML (malachite-ml)\nPer-Device Baselines, Beaconing, Fan-out, Feedback"]
        Defense["Automated Defense Orchestrator\nObserve -> Throttle -> Quarantine -> XDP Drop (TTL)"]
        Config["Transactional Config Engine (malachite-config)\nSnapshots, Diffs, nftables Compiler, Commit-Confirm"]
        AI["Tier-2 AI Copilot (malachite-ai)\nPluggable LLM (Ollama/llama.cpp/Cloud) + Scoped Tools"]
        API["HTTPS REST + WebSocket API (Axum)\nArgon2 / JWT / WebAuthn Auth"]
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
    TC --> RingBuf
    RingBuf --> DPI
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

MalachiteRouter boots from a **read-only, cryptographically verified SquashFS/erofs root filesystem** built from minimal Debian via `mkosi` and partitioned with `systemd-repart`:

| Partition | Format | Mount | Purpose |
| :--- | :--- | :--- | :--- |
| `ESP` | FAT32 (512 MB) | `/efi` | Unified Kernel Images (UKIs) + `systemd-boot` |
| `root-a` / `root-b` | SquashFS + `dm-verity` (2 GB each) | `/` (read-only) | Atomic A/B OS slots for zero-downtime upgrades & instant rollback |
| `verity-a` / `verity-b` | `dm-verity` hash trees | — | Runtime block-level integrity verification |
| `malachite-state` | ext4/btrfs (remaining disk, optional LUKS2+TPM2) | `/var/lib/malachite` | Transactional config DB, ML device baselines, DPI telemetry, TLS certs |

### Upgrade & Rollback Safety
1. New OS images stream into the inactive slot (`root-b`).
2. `systemd-boot` sets `boot-tries=3` on the new UKI entry.
3. On boot, `malachite-healthcheck.service` verifies `malachited` startup, `nftables` load, and LAN/WAN link state.
4. If the health check fails 3 times, the bootloader automatically falls back to `root-a`.

---

## 3. Dataplane & Live DPI (`malachite-ebpf` + `malachite-dpi`)

### Kernel Fast-Path
- **XDP Ingress (`malachite_xdp_ingress`)**: Runs before `sk_buff` allocation.
  - Checks `XDP_BLOCKLIST` (`LpmTrie<u32, BlockEntry>`) for instant CIDR/IP drops with nanosecond lookup.
  - Checks `XDP_QUARANTINE` (`HashMap<u32, QuarantineEntry>`) to block lateral RFC1918 LAN-to-LAN movement for compromised devices while still allowing controlled gateway/DNS/telemetry logging.
  - Checks `XDP_RATELIMIT` (`HashMap<u32, TokenBucket>`) for automated throttling/tarpitting of anomalous sources.
  - Emits compact `FlowEvent` records to `FLOW_EVENTS` (`RingBuf`) without copying full payloads for benign flows.
- **nftables Flowtable Offload**: Established benign TCP/UDP flows are promoted into Linux kernel `flowtable` bypass so 2.5GbE–10GbE throughput runs near line-rate on an Intel N100/N305.

### Live Layer-7 DPI (`malachite-dpi`)
- **Zero-dependency Rust protocol parsers** inspect initial handshake packets directly:
  - **TLS**: Extracts ClientHello SNI, ALPN, TLS version, cipher suite count, and computes **JA4 fingerprints**.
  - **DNS**: Parses query names/types, detects tunneling payload lengths, and computes **Shannon entropy** for DGA (Domain Generation Algorithm) detection.
  - **QUIC**: Extracts Initial packet version and TLS-over-QUIC ClientHello SNI.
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
    2. `0.65 – 0.79`: **Throttle** (XDP/TC token-bucket rate limit with TTL)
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
3. Commits support **`commit-confirm` (default 60s)**: if the client does not confirm reachability before the timer expires, `malachited` automatically rolls back to the previous revision and reloads `nftables` + eBPF maps.
