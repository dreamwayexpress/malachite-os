# Security Policy — Malachite OS

**Malachite OS** — the AI-native, x86_64 Linux next-generation firewall & router distribution
Repository: <https://github.com/dreamwayexpress/malachite-os> · Website: <https://malachiteos.com>

Malachite OS sits inline on untrusted networks: a C/libbpf XDP ingress filter (`ebpf/malachite_xdp.bpf.c`), `inet malachite_defense` (`nftables` + `br_netfilter`), and an `nftables` flowtable fast-path handle packets, `malachited` performs live Layer-7 DPI and adaptive ML scoring, and an Axum HTTPS API + React Web UI on `:8443` provide authenticated control. Because the trust boundary spans **WAN-facing packet parsing, kernel dataplane maps, an authenticated REST/WebSocket API, and an immutable A/B appliance OS**, security reports are welcome from anyone.

Please read this policy before reporting.

---

## 1. Supported Versions

The Cargo workspace declares `version = "0.1.0-alpha"` (`edition = "2021"`, `license = "Apache-2.0"`). Security fixes are applied to the **`main` branch** and to the **latest tagged release**.

| Version / Channel | Status | Security fixes |
| :--- | :--- | :--- |
| `main` branch (current development head) | ✅ **Supported** | Yes — primary target for all patches |
| `v0.1.x` line (latest tagged release) | ✅ **Supported** | Yes — patch releases are cut from `main` and back-tagged |
| `v0.1.0-alpha` (pre-release alpha) | ⚠️ **Supported, best-effort** | Yes, on a best-effort basis; no backward-compatibility guarantees |
| Any earlier tag, snapshot, or arbitrary commit | ❌ **Unsupported** | No — upgrade to `main` or the latest tag |
| `--dev-sim` local development simulation builds | ❌ **Unsupported** | Development convenience mode only |

**Notes on versioning**

- Malachite OS is currently a **pre-release alpha** (`v0.1.0-alpha`). Workspace crates, daemon runtime strings, Web UI metadata, and OS image scripts all track this release version.
- The `crates/malachite-ebpf` tree is **excluded from the Cargo workspace** (`exclude = ["crates/malachite-ebpf"]` in the root `Cargo.toml`) and is built/attached separately. Report eBPF findings against the file path and kernel version rather than a crate version.
- Always include the exact **commit hash** (or `cargo tree` / `git describe` output) with your report — tag names alone are ambiguous during alpha development.

---

## 2. Reporting a Vulnerability

> ### ⚠️ Do NOT open a public GitHub Issue, Pull Request, or Discussion for a security vulnerability.
>
> Public issues are indexed by crawlers and disclosed immediately. Malachite OS is an inline firewall — a public, unpatched dataplane or authentication bug affects every appliance running it.

**Primary channel — GitHub Private Vulnerability Reporting (preferred):**

👉 <https://github.com/dreamwayexpress/malachite-os/security/advisories/new>

This creates a private advisory visible only to you and the maintainers, supports attachments (PCAP, PoC Rust binaries, `nft` rulesets, BPF object files, screenshots), and can be promoted to a published GitHub Security Advisory after the fix lands.

**Secondary channel — email:**

📧 **security@malachiteos.com**

Use email if you cannot access GitHub private advisories, or if your report contains sensitive infrastructure details (topologies, real WAN IPs, customer data). Send a plain-text email; encryption is not required, but if you already have a PGP workflow you are welcome to state so in the body. *(No project PGP key or fingerprint is published at this time — do not assume one exists.)*

**What to expect after you send a report**

1. You will receive an acknowledgment and, if useful, a request for clarification.
2. Please keep the discussion in the private advisory thread (or email reply chain) until a fix is released.
3. Please do not publish a blog post, PoC repo, or write-up until a fixed release is available or we agree on an embargo date.

---

## 3. What to Include in a Report

A complete report dramatically shortens triage. Please include:

### 3.1 Affected component / crate

Name the crate or path, for example:

- `ebpf/malachite_xdp.bpf.c` (XDP ingress, `blocked_ipv4` map, VLAN unwrapping)
- `crates/malachite-ebpf` (userspace map loader / attach logic)
- `crates/malachite-dpi` (TLS SNI/JA4, DNS entropy, QUIC, HTTP/1.1, SSH, WireGuard, Suricata 7 EVE JSON)
- `crates/malachited` — `src/auth.rs`, `src/tls.rs`, API router, WebSocket telemetry
- `crates/malachite-config` (`nftables`, `tc qdisc cake`, WireGuard, `systemd-networkd` compilers, `commit-confirm`)
- `crates/malachite-ml` / `crates/malachite-ai`
- `crates/malachite-qos`, `crates/malachite-common`
- `os/mkosi/` (A/B image, `dm-verity` Slot A / OTA-formatted Slot B, `malachite-ota`, `systemd-bless-boot`)
- `web/` (React + TypeScript UI)
- Drop-in module manifests under `/var/lib/malachite/modules/<module-id>/module.json`

### 3.2 Version and commit

Exact commit hash or tag, plus `rustc --version`, `cargo --version`, and (for dataplane work) `uname -r` and the NIC driver.

### 3.3 Attack vector

State which boundary you crossed:

- **WAN / untrusted external** — reachable from the Internet without credentials (XDP fast-path, DPI parsers, `:8443` pre-auth surface)
- **LAN / RFC1918 internal** — reachable from a compromised or hostile LAN client, including 802.1Q / QinQ-tagged traffic
- **Authenticated API** — requires a valid `mlc_sess_…` session token or a scoped `mlc_api_…` token (`read`, `read_write`, or `admin`)
- **Boot / OS** — image build, `dm-verity` verification, A/B slot rollback, OTA update, module manifest loading
- **Local / privileged** — requires root or write access to `/var/lib/malachite` (lower severity, still useful)

### 3.4 Reproduction or PoC

Step-by-step instructions, and ideally:

- A minimal Rust test, `cargo test -p malachited auth::tests` (or `cargo test --lib auth` from `crates/malachited`), is the fastest way to confirm or refute an authentication finding: the suite already covers password verification, tampered session-token rejection, session revocation, scope ordering (`AuthScope::allows`), bearer authentication for `read_only` / `read_write` / `admin` tokens, rejection of an unknown scope string (`"superuser"`), the 5-failure / 300-second rate-limit lockout, and `state_dir` bootstrap plus key rotation.
- For TLS findings, `cargo test -p malachited tls::tests` exercises `TlsManager::install_custom_pem` with malformed PEM and with 64 KiB+ inputs. Add your own case against `build_server_config` / `load_acceptor` if the issue concerns certificate or key acceptance.
- For the XDP fast path, reproduce against a running kernel (the program targets Linux 6.12+): attach `malachite_xdp.bpf.c` to a veth or NIC ingress, insert a `blocked_ipv4` key, and confirm `XDP_DROP` plus the `dropped_blocklist` counter in the `xdp_stats` per-CPU array. Tagged frames are useful here — the program unwraps at most two VLAN/QinQ tags (`ETH_P_8021Q`, `ETH_P_8021AD`) and only counts VID `201` separately, so short or truncated frames that fail the `data_end` bounds checks are intentionally `XDP_PASS`.
- For the appliance control plane, run `malachited` with a scratch `--state-dir` and `--dev-sim` (the in-memory `AuthManager::new` path is documented as the unit-test / `--dev-sim` constructor), then drive the API with `curl -k https://127.0.0.1:8443/...` and an `Authorization: Bearer …` header. Because `serve_with_optional_tls` peeks the first byte, you can also verify the cleartext path with plain `curl http://127.0.0.1:8443/` and expect a `307 Temporary Redirect` to `https://`.
- Please include: the exact commit or image tag, kernel version, whether the appliance is an A/B `mkosi` image or a source build, the relevant `tracing` output, and the raw request/response or `bpftool` map dump. Redact `session.key`, `admin.auth`, `initial-admin-password.txt`, `bootstrap-password.seed`, and `tls/key.pem` contents — only hashes, prefixes, and lengths are needed.
- Do not paste live secrets into the report. `ApiTokenRecord.token_hash` is `#[serde(skip_serializing)]`, so the `prefix` field (first 16 characters of the plaintext token) is the safe identifier to share.

### 3.5 Impact & Severity Guidance

Use the following anchors when you propose a severity; they are derived from what the code actually protects.

| Area | What an issue here affects | Suggested baseline |
| :--- | :--- | :--- |
| `auth.rs` — session token forgery, `jti` revocation bypass, scope escalation | Full admin API takeover (`AuthScope::Admin` is granted to every valid session) | High / Critical |
| `auth.rs` — `enforce_auth` disabled or bearer check skipped on a route | Unauthenticated API access | High |
| `auth.rs` — rate limiter (`check_rate_limit`, `record_login_failure`) | Online password guessing; 5 failures per 300 s window per key | Medium |
| `auth.rs` — `stretch_password` (20,000 SHA-256 rounds over `salt:password`); `must_change_password` gate | Offline cracking of a leaked `admin.auth`; bypass of forced first-boot password change | Low / Medium |
| `tls.rs` — acceptor swap, PEM size limits, key file mode | Private key exposure or handshake downgrade | Medium / High |
| `malachite_xdp.bpf.c` — bounds-check or map-lookup error | Traffic that should be dropped is forwarded (fail-open) | Medium |
| `malachite-dpi` / `malachite-ml` — parser panic or baseline poisoning | Detection evasion, daemon crash | Medium |
| `malachite-config` — candidate config that bypasses validation or `commit-confirm` rollback | Lockout or persistent bad ruleset | High |
| `malachite-ai` — prompt injection / tool invocation beyond the typed tool set or guardrail bypass | Unauthorized config change, management lockout, or RFC1918 redaction leak | High |
| `display-telemetry` (port `8088`, binds `br-lan`/`127.0.0.1`) | LAN status telemetry; requires bearer/`X-Display-Token` when `enforce_auth` is enabled; `404` + listener shutdown when disabled | Low / Medium (if auth bypassed or bound externally) |
| `os/mkosi` image build, A/B slot selection, `dm-verity` | Persistent compromise or failed rollback | High |

Fail-open behavior in the dataplane is weighted higher than fail-closed behavior: a parser that drops legitimate traffic is an availability bug, while a parser that forwards a blocked source is a security bug.

---

## 4. Response & Disclosure Timeline

These are commitments, not guarantees.

| Stage | Target |
| :--- | :--- |
| Initial acknowledgement of your report | 72 hours |
| Triage and severity assignment | 7 business days |
| First substantive update (reproduction confirmed, or questions) | 14 days |
| Fix or mitigation merged for confirmed High/Critical | 30 days from triage |
| Fix or mitigation merged for Medium/Low | Next scheduled release train |
| Public advisory / `SECURITY` notes update | After the fix ships in a released image |

Process notes:

- Reports are triaged against the code paths listed in §5. If a finding spans `malachited`, the eBPF program, and the `os/mkosi` image, it is tracked as one issue with the highest applicable severity.
- You will be credited in the changelog / GitHub Security Advisory unless you ask not to be. Credit uses your name or handle only — no email addresses are published.
- Coordinated embargo is respected up to 90 days. If a fix is not available by then, you may publish.
- Because Malachite OS ships as an immutable A/B appliance image, a fix reaches users as a new image in the inactive slot with `boot-tries=3` and automatic fallback to the previous slot if `malachite-healthcheck.service` fails three times. Please allow for that release path when judging "fixed."
- If we cannot reproduce, we will say so with the exact commands we ran and close the report; you can reopen with additional detail.

---

## 5. Scope: In-Scope & Out-of-Scope

### 5.1 In scope

**Control plane and authentication (`crates/malachited/src/auth.rs`)**

- Session token construction and verification: the `mlc_sess_<hex payload>.<hmac>` format, the HMAC-SHA256 construction over the 32-byte `signing_secret`, and constant-time signature comparison.
- The 12-hour session lifetime, `jti` generation via `Uuid::new_v4()`, and revocation semantics including `revoked_jtis` pruning and persistence across restart.
- Signing-key lifecycle: `session.key` generation, the 32-byte length check on load, and rotation on `change_admin_password` (which must invalidate all previously issued sessions).
- Scoped API tokens: `mlc_api_` prefix, 24 random bytes of entropy, SHA-256 storage, the 16-character `prefix`, and the `AuthScope` ordering (`Read < Write < Admin`) used by `allows`.
- Credential bootstrap priority order: `MALACHITE_ADMIN_PASSWORD`, then `bootstrap-password.seed` (minimum 12 characters, consumed and deleted on first boot), then the generated 20-hex-character (80-bit) password written to `initial-admin-password.txt`.
- File handling in `write_private_file` (`0o600` create + explicit `set_permissions`), the 12-character minimum on password change, and salt rotation.
- The in-memory rate limiter: 5 failures per 300-second window, the 512-entry eviction threshold, and `clear_login_failures`.

**TLS termination (`crates/malachited/src/tls.rs`)**

- `rustls 0.23` server configuration: `ring` provider, `with_safe_default_protocol_versions()`, `with_no_client_auth()`, and the `http/1.1` ALPN list.
- Self-signed generation via the `openssl` CLI: EC `prime256v1`, 825-day validity, and the SAN set (`IP:192.168.1.1`, `IP:192.168.99.1`, `IP:127.0.0.1`, plus `DNS:<cn>`, `DNS:malachite-gw`, `DNS:malachite.local`).
- Custom PEM installation: the 64 KiB per-input limit, cert/key mismatch detection, and the `0o700` directory / `0o600` key / `0o644` cert permissions.
- The accept loop: the 5-second first-byte peek, the `0x16` ClientHello discriminator, hot reload of the acceptor, and the `PeerTls` extension.
- The cleartext `307` redirect path, including the sanitization applied to the `Host` header (128 chars, alphanumeric plus `.-:[]`) and request path (512 chars, control characters stripped).

**Web UI (`web/`)**

- XSS, CSRF, WebSocket auth bypass, or client-side secret/token exposure in the React + TypeScript appliance console.

**Dataplane (`ebpf/malachite_xdp.bpf.c`, `crates/malachite-ebpf`)**

- Verifier-safety and bounds checking on `data`/`data_end` for `ethhdr`, `vlan_hdr`, and `iphdr`.
- VLAN/QinQ unwrapping depth (two tags) and VID `201` accounting.
- `blocked_ipv4` lookup semantics, `expires_ns == 0` permanent entries, TTL expiry against `bpf_ktime_get_ns()`, and `drop_count` updates.
- Map sizing and counter correctness in `xdp_stats` (`rx_packets`, `rx_bytes`, `passed_packets`, `dropped_blocklist`, `vlan201_packets`, `syn_packets`).

**Crates**

- `malachite-dpi` — TLS/JA4/SNI, DNS and entropy-based DGA heuristics, QUIC Initial parsing, HTTP/1.1 and SSH banner extraction, WireGuard handshake identification, and the Suricata EVE JSON ingestor. Focus on panics, unbounded allocation, and parser confusion on malformed handshakes.
- `malachite-config` — `RouterConfig` validation, candidate-config staging, the `nft -c -f` dry-run gate, `tc qdisc cake` / WireGuard / `systemd-networkd` config generation, and `commit-confirm` (default 60 s) rollback of both `nftables` and eBPF maps.
- `malachite-ml` — per-device EWMA baselines, beaconing/fan-out/entropy scoring, trusted/malicious feedback ingestion, and the graduated response thresholds (`0.40–0.64` observe, `0.65–0.79` throttle, `0.80–0.91` quarantine, `0.92–1.00` hard drop).
- `malachite-ai` — prompt injection via untrusted wire strings, RFC1918 redaction leaks, protected management IP / CDN guardrail bypasses, the typed tool surface (`query_flows`, `inspect_device`, `list_incidents`, `quarantine_device`, `unblock_ip`, `propose_firewall_rule`), and any path that reaches execution outside those tools.

**Image and packaging (`os/mkosi/`)**

- Build-time configuration of the immutable A/B layout, `systemd-repart` partitioning, `systemd-boot` entries, `dm-verity` root hashes, and the `malachite-var` partition mounted at `/var`.
- Upgrade and rollback logic, including `boot-tries=3` and `malachite-healthcheck.service` verification of `malachited` startup, `nftables` load, and LAN/WAN link state.

**Modules and add-ons**

- Built-in toggleable modules: `wireless-ap`, `suricata-ids`, `local-llm`, `display-telemetry`.
- Drop-in add-on manifests at `/var/lib/malachite/modules/<module-id>/module.json` — manifest parsing, the `kind`/`enabled`/`ui_tab`/`systemd_unit` fields, and how discovered manifests are surfaced at `/api/modules`.

### 5.2 Out of scope

- Local `--dev-sim` development simulation mode and non-persistent in-memory defaults.
- Findings that require the attacker to already hold `AuthScope::Admin` or a valid session token, unless they demonstrate privilege escalation beyond that scope.
- The `display-telemetry` module's port `8088` (`/api/display`, `/api/screen`) when accessed over a trusted LAN with valid bearer/`X-Display-Token` authentication while enabled (it binds `br-lan` or `127.0.0.1` by default, shuts down / returns `404` when disabled, and enforces auth when `enforce_auth` is enabled). Report it if it exposes data beyond status telemetry, bypasses authentication, or binds WAN interfaces by default.
- The `local-llm` module's port `8081` and its `>= 8 GiB RAM` / AVX2 recommendations.
- The default `wireless-ap` proxy targets (`stats_url`, `ctl_url`, `mgmt_url`) and the trust placed in an operator-supplied bearer token for an external OpenWrt access point.
- Self-signed certificate warnings caused by the default SAN set. Pinning expectations for production CAs are the operator's responsibility.
- Vulnerabilities in third-party components (Linux, `nftables`, Suricata, Unbound, Kea, FRR, OpenWrt, `llama.cpp`, Ollama, React/TypeScript/Tailwind, the Rust and Aya crates) unless a Malachite-specific configuration or code path introduces or amplifies the flaw. Report those upstream and link them.
- Cloud LLM provider behaviors (OpenAI, Anthropic, Gemini) beyond how `malachite-ai` invokes them.
- Non-security-boundary ML false positives or false negatives, or denial of service achieved by saturating a link at 2.5GbE/10GbE, or by exhausting the `blocked_ipv4` map's 65,536 entries through legitimate operator action.
- Social engineering, phishing, physical access attacks, cold-boot memory extraction, and TPM2/LUKS2 configuration choices made by the deployer.
- Automated scanners without a demonstrated proof of concept, and reports duplicating an existing advisory or issue.

---

## 6. Deployment Hardening & Security Model Notes

This section documents the security properties the code actually provides, so that reports can be judged against the intended model rather than an assumed one.

### 6.1 Authentication model (`auth.rs`)

- **Single admin principal.** There is one admin password per appliance. Sessions authenticate as `admin`; there is no per-user account system in `auth.rs`.
- **Password storage.** `stretch_password` performs 20,000 iterations of SHA-256 over `salt:password` with a 16-byte random salt. This is a deliberately dependency-light KDF, not Argon2/scrypt. Treat `admin.auth` as sensitive and size your threat model accordingly.
- **Session tokens.** `mlc_sess_<hex(username:exp:jti)>.<hmac-sha256>`. Verification checks the signature in constant time, then expiry, then the revoked-`jti` set. Tokens are bearer credentials valid for 12 hours and always carry `AuthScope::Admin`.
- **Revocation.** `revoke_session_token` records the `jti` with its expiry; entries are pruned once expired and are persisted, so revocations survive a restart. Password change rotates `session.key` and clears all issued API tokens (`tokens.clear()`), invalidating all prior sessions and API keys in one step.
- **API tokens.** `mlc_api_` + 48 hex characters (24 random bytes), stored only as SHA-256 hashes. Scopes are ordered and monotonic: `Admin` allows `Read`/`Write`/`Admin`, `Write` allows `Read`/`Write`, `Read` allows only `Read`. An unrecognized scope string yields no identity at all.
- **Brute-force damping.** `check_rate_limit` permits 5 failures per 300-second window per key and returns a `Retry-After`-style delay. The limiter is in-process and in-memory; it is not distributed and is not a substitute for a fronting proxy.
- **Bootstrap & forced rotation.** With a `state_dir`, credentials are provisioned in priority order (`MALACHITE_ADMIN_PASSWORD` env var → `bootstrap-password.seed` → generated 20-hex password). Both the seed and `initial-admin-password.txt` are removed once a password is set, and `must_change_password` is raised for the seed and generated paths — blocking all authenticated API routes except `/api/auth/password` with `403 Forbidden` until rotated. **Without** a `state_dir` (the `--dev-sim` / unit-test constructor), the password defaults to `malachite` and the signing secret is ephemeral — never expose a `--dev-sim` instance on a reachable network.

### 6.2 TLS model (`tls.rs`)

- Server-side only, `with_no_client_auth()`. There is no mTLS; client identity comes from bearer tokens.
- Protocol versions come from `with_safe_default_protocol_versions()`; ALPN advertises `http/1.1` only.
- Certificates live in `<state_dir>/tls/` with the directory at `0o700`, `key.pem` at `0o600`, and `cert.pem` at `0o644`.
- Generation shells out to `openssl req -x509` with an EC P-256 key and 825-day validity. If generation or loading fails, `TlsManager::new` logs a warning and sets `enabled` to `false`.
- Custom PEM is capped at 64 KiB per input and is validated by building the `ServerConfig` *before* anything is written to disk, so a bad upload cannot leave the appliance without a working acceptor.
- Port `:8443` is dual-purpose: a first byte of `0x16` selects TLS, anything else receives a `307` redirect to `https://`. The redirect's `Host` and path are sanitized before being interpolated into the response header.
- The default self-signed SAN set covers `192.168.1.1`, `192.168.99.1`, `127.0.0.1`, and `malachite-gw` / `malachite.local`. Install a custom PEM for anything else.

### 6.3 Dataplane and defense model

- The XDP program is **fail-open by construction**: any bounds-check failure returns `XDP_PASS`. It checks `blocked_ipv4` **bidirectionally** against both source and destination IPv4s and drops hits whose `expires_ns` is `0` or in the future.
- Kernel-side enforcement uses `inet malachite_defense` nftables sets (`blocked_ips`, `quarantined_ips` with `br_netfilter` bridge filtering, and `throttled_ips`) alongside XDP so manual quarantine, automated throttling, and release synchronization stay consistent in the kernel.
- Enforcement is graduated and operator-selectable via the autonomy policy (`observe_only`, `assisted`, `autonomous`). In `ObserveOnly` / `observe_only` (the safe public default), the orchestrator logs, badges, and correlates incidents but does not write throttle, quarantine, or drop entries — so "traffic was not blocked" is expected behavior in that mode, not a vulnerability.
- A protected management/admin allowlist is maintained so the router does not lock out the administrator during automated enforcement, and bootstrap `nftables.conf` / `sshd` restrict SSH (`22`) and the UI (`8443`) to `br-lan` and `mgmt0` only.
- All automated drops carry a TTL and auto-expire; recovery does not depend on operator action.
- Configuration changes are transactional: candidate configs are validated, dry-run through `nft -c -f` using scoped table replacement (preserving `inet malachite_defense` and `inet malachite_qos`), and subject to `commit-confirm` (default 60 s, persisted in SQLite `pending_confirm`) with automatic rollback of `RouterConfig`, `nftables`, `SQM`, and `WireGuard` on timeout or unclean restart.

### 6.4 Image and state model (`os/mkosi/`)

- Slot A (`malachite-root-a`) ships as a read-only SquashFS + `dm-verity` filesystem; Slot B (`malachite-root-b` / `malachite-verity-b`) is provisioned as an empty standby partition populated and `dm-verity`-formatted on OTA upgrades. The writable persistent state lives on plain `ext4` (`malachite-var` mounted at `/var`, containing `/var/lib/malachite`).
- TPM2 PCR-lock units are masked on unsigned builds; encrypting `/var` (`malachite-var`) with LUKS2 + TPM2 is optional operator hardening rather than enabled by default, so an unencrypted deployment leaks `session.key`, `admin.auth`, and `tls/key.pem` on physical disk capture.
- Upgrades stream to the inactive slot with `boot-tries=3`; `malachite-ota` enforces OpenSSL SHA-256 detached signature verification across squashfs, kernel, and initrd (plus optional signed roothash manifest verification) before staging (`--allow-unsigned` required only when no signing key is configured). On boot, `malachite-healthcheck.service` (`/usr/lib/malachite/healthcheck.sh`) verifies HTTPS `200` on `:8443/api/health`, `nft list table inet malachite`, and `br-lan` link presence; three consecutive failures fall back to the previous slot. Privileged `tty1` `malachite-console` operations require verifying the admin password against `/var/lib/malachite/admin.auth`.

### 6.5 Operator hardening checklist

- **Keep `:8443` off untrusted WAN interfaces.** Bootstrap `nftables.conf` and `sshd` bind/allow management only on `br-lan` and `mgmt0`; preserve those interface rules in custom firewall edits.
- **Rotate initial credentials and install trusted TLS certs.** Replace the bootstrap password (`initial-admin-password.txt`) immediately (`must_change_password` blocks other API routes until rotated) and upload a CA-signed PEM certificate for production appliances.
- **Disable unused optional modules.** Keep `display-telemetry` (`br-lan`/`127.0.0.1:8088`, authenticated when `enforce_auth` is enabled), `wireless-ap`, and `local-llm` (`8081`) disabled unless explicitly required.
- **Encrypt persistent state & sign OTA updates.** Optionally encrypt `malachite-var` (`/var`) with LUKS2 + TPM2 and provision `/etc/malachite/ota-signing-pub.pem` for physical deployments.

### 6.6 Pre-release status

Malachite OS is **pre-release alpha**. The following are expected and are not treated as vulnerabilities:

- API surface, module IDs, and manifest schemas may change between builds.
- `docs/ARCHITECTURE.md` and this policy reflect the shipped `v0.1.0-alpha` control plane (`auth.rs` HMAC-SHA256 sessions + 20k-round SHA-256 + scoped API tokens, C/libbpf XDP + `inet malachite_defense`, kernel `wg syncconf`, DoT/DNSSEC Unbound), while noting Argon2id/WebAuthn, FRR dynamic routing, and the experimental Aya crate (`crates/malachite-ebpf`) as roadmap items. Report against the code.
- Default credentials, default ports (`8443` control plane, `8081` local LLM, `8088` display telemetry), and default module toggles are development conveniences.
- No stability, performance, or CVE-numbering guarantees are made for alpha images.

---

## 7. Safe Harbor

We consider good-faith security research on Malachite OS a contribution, not a threat.

If you:

- access or test only systems and networks you own or are authorized to test,
- keep your testing to non-destructive proof of concept — no mass scanning, no service disruption, no data exfiltration beyond the minimum needed to demonstrate impact,
- do not degrade the experience of other users, and
- give us a reasonable opportunity to ship a fix before publishing,

then your research is authorized, and we will not initiate legal action against you under the project's security policy.

Practical commitments:

- **No data collection.** Reports are used to fix the issue. We do not profile researchers.
- **Credit on request.** You are credited by name or handle unless you opt out.
- **Embargo.** We will not publish details of your report before the agreed date, up to 90 days.
- **Scope ambiguity is not a trap.** If you are unsure whether something is in scope, send it anyway — we would rather triage it than have you skip it.

Test environments that are cheap to reproduce in are the ones we can fix fastest: a `--dev-sim` instance with a scratch `--state-dir`, a veth pair with the XDP program attached, and a throwaway `mkosi` image cover the large majority of findings without touching production hardware.
