# Third-Party Licenses & Attribution

Malachite OS (`malachited`, core Rust crates, configuration compiler, Web UI, and provisioning scripts) is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

## License Boundary Architecture

Malachite OS maintains clean separation across license boundaries:
- **Apache-2.0 Userspace**: `malachited`, `malachite-common`, `malachite-config`, `malachite-dpi`, `malachite-ml`, `malachite-qos`, `malachite-ai`, the React/TypeScript Web UI, and OS integration scripts.
- **Linux Kernel eBPF (`bpf()` syscall boundary)**: `ebpf/malachite_xdp.bpf.c` is licensed under **GPL-2.0** (`SPDX-License-Identifier: GPL-2.0`) as required for Linux eBPF kernel programs. `ebpf/malachite-xdp-ctl.c` is Apache-2.0 and dynamically links against `libbpf` under `libbpf`'s **BSD-2-Clause** (or LGPL-2.1) license option. `malachited` invokes `malachite-xdp-ctl` as a separate subprocess.
- **OS Packages**: Networking daemons (`nftables`, `suricata`, `unbound`, `kea`, `frr`, `wireguard-tools`, `openssh-server`, `systemd`, Linux kernel) are standard Debian distribution packages invoked as independent OS services or subprocesses.

---

## Attributed Upstream Projects

| Component | Purpose | License | Upstream / Copyright |
|---|---|---|---|
| **Linux Kernel** | Kernel networking, CAKE SQM, XDP, dm-verity | GPL-2.0 | Linux Kernel Contributors |
| **libbpf** | eBPF ELF loader & BPF map API | BSD-2-Clause / LGPL-2.1 | libbpf Developers |
| **systemd & systemd-boot** | Init, networkd, boot counting, dm-verity | LGPL-2.1-or-later | systemd Developers |
| **nftables** | Firewall ruleset & flowtable offload | GPL-2.0 | Netfilter Project |
| **WireGuard** | Kernel VPN tunnel & `wg` tools | GPL-2.0 | Jason A. Donenfeld |
| **Suricata** | Deep packet IDS/IPS engine | GPL-2.0 | Open Information Security Foundation (OISF) |
| **Emerging Threats Open Rules** | Network threat signatures (if enabled/downloaded) | BSD-3-Clause | Proofpoint / Emerging Threats Contributors |
| **Unbound** | Validating recursive DNS resolver | BSD-3-Clause | NLnet Labs |
| **Kea DHCP** | DHCPv4 server | MPL-2.0 | Internet Systems Consortium (ISC) |
| **FRRouting** | Dynamic routing suite | GPL-2.0-or-later | FRRouting Contributors |
| **OpenSSH** | Encrypted shell & host key authentication | BSD | OpenBSD / OpenSSH Developers |
| **llama.cpp** | Optional local LLM inference engine | MIT | Georgi Gerganov & llama.cpp Contributors |
| **Qwen2.5-3B** | Optional base weights for Malachite-NetSec fine-tuning | Apache-2.0 | Alibaba Cloud Qwen Team |
| **Rust Crate Ecosystem** | `tokio`, `axum`, `serde`, `reqwest` (`rustls-tls`, no OpenSSL), `rustls`, `rusqlite` (`bundled`), `ipnet`, `clap`, `sha2`, `rand` | MIT / Apache-2.0 / BSD | Respective Crate Authors |
| **SQLite** | Embedded relational state store (`rusqlite` `bundled`) | Public Domain | SQLite Authors |
| **Frontend Ecosystem** | `React`, `Vite`, `Tailwind CSS`, `qrcode` | MIT | Meta, Evan You, Tailwind Labs, Soldair |
| **Lucide Icons** | UI iconography | ISC | Lucide Contributors |

Run `cargo metadata` or `npm ls` for the complete resolved dependency tree and exact versions.
