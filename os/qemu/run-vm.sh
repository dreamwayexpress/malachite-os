#!/usr/bin/env bash
set -euo pipefail

# Multi-NIC x86_64 QEMU Router Testbed for MalachiteRouter
# - NIC 0 (eth0 / enp0s3): WAN (user-mode SLIRP NAT with host port forwards: 8443 -> Web UI, 2222 -> SSH)
# - NIC 1 (eth1 / enp0s4): LAN (isolated virtual switch socket)
# - NIC 2 (eth2 / enp0s5): OPT/DMZ/IoT VLAN trunk

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_IMG="${SCRIPT_DIR}/../../dist/malachite-os-0.1.0-alpha-x86_64.raw"
if [[ ! -f "${DEFAULT_IMG}" ]]; then
    LATEST_IMG="$(ls -1t "${SCRIPT_DIR}/../../dist"/malachite-os-*-x86_64.raw 2>/dev/null | head -n1 || true)"
    [[ -n "${LATEST_IMG}" ]] && DEFAULT_IMG="${LATEST_IMG}"
fi
IMAGE="${1:-${DEFAULT_IMG}}"
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/ovmf/OVMF_CODE.fd}"

if [[ ! -f "${IMAGE}" ]]; then
    echo "Error: Disk image not found at ${IMAGE}"
    echo "Build it first with: make image"
    exit 1
fi

ACCEL_ARGS=()
if [[ -w /dev/kvm ]]; then
    ACCEL_ARGS+=(-enable-kvm -cpu host)
else
    ACCEL_ARGS+=(-cpu qemu64)
fi

UEFI_ARGS=()
if [[ -f "${OVMF_CODE}" ]]; then
    UEFI_ARGS+=(-drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}")
fi

echo "Booting MalachiteRouter x86_64 appliance VM..."
echo "  Web UI: https://127.0.0.1:8443"
echo "  SSH:    ssh -p 2222 root@127.0.0.1"
echo "  Console: Ctrl-A then X to exit"

exec qemu-system-x86_64 \
    "${ACCEL_ARGS[@]}" \
    -machine q35 \
    -smp 4 \
    -m 4096 \
    "${UEFI_ARGS[@]}" \
    -drive "file=${IMAGE},format=raw,if=virtio" \
    -netdev "user,id=wan0,hostfwd=tcp::8443-:8443,hostfwd=tcp::2222-:22" \
    -device "virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01" \
    -netdev "socket,id=lan0,mcast=230.0.0.1:1234" \
    -device "virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02" \
    -netdev "socket,id=opt0,mcast=230.0.0.1:1235" \
    -device "virtio-net-pci,netdev=opt0,mac=52:54:00:12:34:03" \
    -nographic
