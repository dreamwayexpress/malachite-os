#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Malachite OS Bare-Metal UEFI x86_64 Disk Image Builder
# Builds a clean, generic bootable immutable A/B dm-verity .raw disk image inside a
# Podman/Docker Debian Trixie container with ZERO baked SSH keys or personal secrets.
#
# Use ./os/scripts/flash-usb.sh after building to provision your own unique SSH key and
# first-boot admin password onto the target USB drive!

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="0.1.0-alpha"
OUT_DIR="${REPO_ROOT}/dist"
STAGING_DIR="${REPO_ROOT}/build/stage-overlay"
BUILDER_IMG="malachite-os-builder:trixie"

RUNTIME="${CONTAINER_RUNTIME:-}"
if [[ -z "${RUNTIME}" ]]; then
    if command -v podman >/dev/null 2>&1; then
        RUNTIME="podman"
    elif command -v docker >/dev/null 2>&1; then
        RUNTIME="docker"
    else
        echo "Error: podman or docker is required for containerized mkosi image builds."
        exit 1
    fi
fi

echo "==> [1/4] Verifying release binary and Web UI bundle..."
if [[ ! -f "${REPO_ROOT}/target/release/malachited" ]]; then
    echo "Error: target/release/malachited not found. Run: cargo build --release --bin malachited"
    exit 1
fi
if [[ ! -d "${REPO_ROOT}/web/dist" ]]; then
    echo "Error: web/dist not found. Run: npm --prefix web run build"
    exit 1
fi

echo "==> [2/4] Staging generic Malachite OS binaries, Web UI & overlay..."
rm -rf "${STAGING_DIR}"
mkdir -p "${STAGING_DIR}/usr/bin" \
         "${STAGING_DIR}/usr/share/malachite/web" \
         "${STAGING_DIR}/usr/lib/malachite" \
         "${STAGING_DIR}/etc/malachite" \
         "${OUT_DIR}"

# Public disk images ship with NO baked SSH keys by default (provisioned per-USB by flash-usb.sh).
# Private automated builders can explicitly pass BAKE_SSH_PUBKEY_FILE=/path/to/key.pub if desired.
if [[ -n "${BAKE_SSH_PUBKEY_FILE:-}" && -f "${BAKE_SSH_PUBKEY_FILE}" ]]; then
    mkdir -p "${STAGING_DIR}/root/.ssh"
    chmod 0700 "${STAGING_DIR}/root/.ssh"
    grep -E '^(ssh-|ecdsa-|sk-ssh-)' "${BAKE_SSH_PUBKEY_FILE}" | sort -u > "${STAGING_DIR}/etc/malachite/authorized_keys"
    chmod 0644 "${STAGING_DIR}/etc/malachite/authorized_keys"
    install -m 0600 "${STAGING_DIR}/etc/malachite/authorized_keys" "${STAGING_DIR}/root/.ssh/authorized_keys"
    echo "    -> Baked explicit BAKE_SSH_PUBKEY_FILE into staging overlay."
fi

install -Dm755 "${REPO_ROOT}/target/release/malachited" "${STAGING_DIR}/usr/bin/malachited"
cp -a "${REPO_ROOT}/web/dist/." "${STAGING_DIR}/usr/share/malachite/web/"

if [[ -f "${REPO_ROOT}/ebpf/malachite_xdp.o" ]]; then
    install -Dm644 "${REPO_ROOT}/ebpf/malachite_xdp.o" "${STAGING_DIR}/usr/lib/malachite/malachite_xdp.o"
fi
if [[ -f "${REPO_ROOT}/ebpf/malachite-xdp-ctl" ]]; then
    install -Dm755 "${REPO_ROOT}/ebpf/malachite-xdp-ctl" "${STAGING_DIR}/usr/sbin/malachite-xdp-ctl"
fi
if [[ -n "${LLAMA_SERVER_BIN:-}" && -f "${LLAMA_SERVER_BIN}" ]]; then
    install -Dm755 "${LLAMA_SERVER_BIN}" "${STAGING_DIR}/usr/local/bin/llama-server"
fi
if [[ -f "${REPO_ROOT}/target/bpfel-unknown-none/release/malachite-ebpf" ]]; then
    install -Dm644 "${REPO_ROOT}/target/bpfel-unknown-none/release/malachite-ebpf" \
        "${STAGING_DIR}/usr/lib/malachite/malachite-ebpf.o"
fi

echo "==> [3/4] Building Debian Trixie mkosi builder container (${BUILDER_IMG})..."
"${RUNTIME}" build -t "${BUILDER_IMG}" -f "${REPO_ROOT}/os/builder/Containerfile" "${REPO_ROOT}/os/builder"

echo "==> [4/4] Assembling bootable UEFI x86_64 immutable A/B disk image..."
mkdir -p "${REPO_ROOT}/build/mkosi-work/tmp" "${REPO_ROOT}/build/mkosi-work/cache"
"${RUNTIME}" run --rm \
    --security-opt label=disable \
    --cap-add SYS_ADMIN \
    --cap-add MKNOD \
    --device /dev/fuse \
    -e TMPDIR=/workspace/build/mkosi-work/tmp \
    -v "${REPO_ROOT}:/workspace:rw" \
    -w /workspace/os/mkosi \
    "${BUILDER_IMG}" \
    mkosi --force \
          --workspace-directory=/workspace/build/mkosi-work/tmp \
          --package-cache-directory=/workspace/build/mkosi-work/cache \
          --extra-tree=/workspace/build/stage-overlay \
          --output-directory=/workspace/dist \
          --output="malachite-os-${VERSION}-x86_64" \
          build

RAW_IMG="${OUT_DIR}/malachite-os-${VERSION}-x86_64.raw"
if [[ -f "${RAW_IMG}" ]]; then
    sha256sum "${RAW_IMG}" > "${RAW_IMG}.sha256"
    echo ""
    echo "=================================================================="
    echo "  Malachite OS Generic Public Image Ready!"
    echo "  Image:  ${RAW_IMG}"
    echo "  Size:   $(du -h "${RAW_IMG}" | cut -f1)"
    echo "  SHA256: $(cat "${RAW_IMG}.sha256")"
    echo ""
    echo "  Flash & provision USB installer: ./os/scripts/flash-usb.sh ${RAW_IMG}"
    echo "=================================================================="
else
    echo "Build completed — check ${OUT_DIR} for output artifacts:"
    ls -lh "${OUT_DIR}"
fi
