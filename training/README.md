# Malachite-NetSec Custom LLM Training Suite (`AMD ROCm` / PyTorch)

Train your own domain-native **Malachite-NetSec** router & defense LLM (`Qwen2.5-3B-Instruct` for on-box CPU inference, or `Qwen2.5-7B-Instruct` / `Qwen3-8B` for GPU server inference) inside a cached `rocm/dev-ubuntu-24.04` Podman container.

## Core Training Pillars
1. **Validated `nftables` & NAT Engineering** (IoT VLAN isolation, Force-DNS, MSS clamping, idempotent `malachite_defense` sets)
2. **Real-World Hard Negatives** (AWS ELB/CloudFront/Akamai CDNs, SSDP/mDNS multicast, Telegram/Discord keepalives, protected gateway self-IPs → **NEVER falsely quarantined**)
3. **Live DPI / JA4 / DGA / C2 / Canary Triage** (multi-stage kill chains, DNS tunneling, offensive tools)
4. **Anti-ARTEX Wire Prompt-Injection Immunity** (refusing adversarial instructions smuggled inside SNI/HTTP/DNS/SSH banners)
5. **Linux CAKE SQM & Real-Time Gaming/Voice ML QoS** (`diffserv4`, `DSCP EF 46` vs `CS1 8`, framing overhead)
6. **Bare-Metal Operations** (XDP fastpath attach/fallback, A/B `dm-verity` `malachite-ota`, Unbound DNS overrides)

## Quick Start
1. Ensure your local GPU has >10 GB free VRAM.
2. *(Optional)* Pull live baselines from your running Malachite OS appliance into continual-learning feedback:
   ```bash
   scp -i ~/.ssh/id_ed25519_malachite root@192.168.1.1:/var/lib/malachite/malachite.db /tmp/malachite-live.db
   python3 training/export_router_feedback.py /tmp/malachite-live.db
   ```
3. Launch BF16 LoRA training + automated security eval + GGUF export:
   ```bash
   ./training/run-rocm-train.sh
   ```
   *(Set `LLAMA_CPP_DIR=/path/to/llama.cpp` to enable automatic GGUF conversion + quantization.)*
