#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Malachite OS Safe Bare-Metal USB Flasher & Unique Credential Provisioner
# - Lists ONLY removable USB drives so internal disks cannot be overwritten.
# - After flashing, mounts the writable `malachite-var` partition to provision:
#     1. A user-supplied or freshly generated Ed25519 SSH public key
#     2. A unique high-entropy first-boot admin password seed (consumed once at boot)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="${1:-${REPO_ROOT}/dist/malachite-os-0.1.0-alpha-x86_64.raw}"

if [[ ! -f "${IMAGE}" ]]; then
    echo "Error: Image not found at ${IMAGE}"
    echo "Build it first with: make image"
    exit 1
fi

if [[ -f "${IMAGE}.sha256" ]]; then
    echo "==> Verifying SHA-256 checksum..."
    (cd "$(dirname "${IMAGE}")" && sha256sum -c "$(basename "${IMAGE}.sha256")")
fi

echo ""
echo "=== Removable USB Drives Detected ==="
lsblk -d -p -o NAME,SIZE,MODEL,TRAN,RM | awk 'NR==1 || ($4=="usb" && $5=="1")'
echo ""

read -rp "Enter target USB device (e.g. /dev/sda): " USB_DEV
if [[ ! -b "${USB_DEV}" ]]; then
    echo "Error: '${USB_DEV}' is not a block device."
    exit 1
fi

TRAN="$(lsblk -no TRAN "${USB_DEV}" | head -n1)"
RM="$(lsblk -no RM "${USB_DEV}" | head -n1)"
if [[ "${TRAN}" != "usb" || "${RM}" != "1" ]]; then
    echo "SAFETY BLOCK: '${USB_DEV}' does not appear to be a removable USB drive (TRAN=${TRAN}, RM=${RM}). Refusing to write!"
    exit 1
fi

echo ""
echo "WARNING: ALL DATA ON ${USB_DEV} WILL BE ERASED AND REPLACED WITH MALACHITE OS!"
read -rp "Type FLASH to proceed: " CONFIRM
if [[ "${CONFIRM}" != "FLASH" ]]; then
    echo "Aborted."
    exit 0
fi

echo "==> Unmounting any mounted partitions on ${USB_DEV}..."
for part in "${USB_DEV}"*; do
    [[ "${part}" == "${USB_DEV}" ]] && continue
    sudo umount "${part}" 2>/dev/null || true
done

echo "==> Flashing ${IMAGE} -> ${USB_DEV}..."
sudo dd if="${IMAGE}" of="${USB_DEV}" bs=4M status=progress oflag=direct conv=fsync
sync

# Wait for kernel to re-read GPT table on the freshly flashed USB drive
sudo partprobe "${USB_DEV}" 2>/dev/null || sudo blockdev --rereadpt "${USB_DEV}" 2>/dev/null || true
sudo udevadm settle --timeout=5 2>/dev/null || sleep 2

VAR_PART="$(lsblk -rnpo NAME,PARTLABEL "${USB_DEV}" | awk '$2=="malachite-var"{print $1; exit}')"
if [[ -z "${VAR_PART}" ]]; then
    for candidate in "${USB_DEV}6" "${USB_DEV}5" "${USB_DEV}p6" "${USB_DEV}p5"; do
        if [[ -b "${candidate}" ]]; then
            VAR_PART="${candidate}"
            break
        fi
    done
fi

PUBKEY_LINE=""
echo ""
echo "=== Provision SSH Public Key (Key-Only Root Access) ==="
echo "  1) Select an existing ~/.ssh/*.pub key"
echo "  2) Generate a fresh Ed25519 keypair (~/.ssh/id_ed25519_malachite)"
echo "  3) Paste an SSH public key string manually"
echo "  4) Skip (configure later on local TTY console)"
read -rp "Select option [1-4]: " ssh_choice

case "${ssh_choice:-2}" in
    1)
        shopt -s nullglob
        PUBS=("${HOME}/.ssh/"*.pub)
        shopt -u nullglob
        if [[ ${#PUBS[@]} -eq 0 ]]; then
            echo "No ~/.ssh/*.pub files found."
        else
            for idx in "${!PUBS[@]}"; do
                echo "  [$idx] ${PUBS[$idx]}"
            done
            read -rp "Pick index [0]: " kidx
            kidx="${kidx:-0}"
            if [[ -f "${PUBS[$kidx]:-}" ]]; then
                PUBKEY_LINE="$(grep -E '^(ssh-|ecdsa-|sk-ssh-)' "${PUBS[$kidx]}" | head -n1 || true)"
            fi
        fi
        ;;
    2)
        mkdir -p "${HOME}/.ssh"
        chmod 0700 "${HOME}/.ssh"
        KEY_OUT="${HOME}/.ssh/id_ed25519_malachite"
        if [[ -f "${KEY_OUT}" ]]; then
            KEY_OUT="${HOME}/.ssh/id_ed25519_malachite_$(date +%Y%m%d%H%M%S)"
        fi
        ssh-keygen -t ed25519 -C "malachite-admin" -f "${KEY_OUT}"
        PUBKEY_LINE="$(cat "${KEY_OUT}.pub")"
        echo "  Saved private key to: ${KEY_OUT}"
        ;;
    3)
        read -rp "Paste SSH public key line: " pasted
        if [[ "${pasted}" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-|sk-ssh-) ]]; then
            PUBKEY_LINE="${pasted}"
        else
            echo "Invalid SSH key format; skipping."
        fi
        ;;
    *)
        echo "Skipping SSH key provisioning."
        ;;
esac

# Generate a unique 20-char random bootstrap password (consumed on first boot)
if command -v openssl >/dev/null 2>&1; then
    ADMIN_PASS="$(openssl rand -hex 10)"
else
    ADMIN_PASS="$(od -An -tx1 -N10 /dev/urandom | tr -d ' \n')"
fi

KEY_INFO="Skipped (use local console menu Option 5 on first boot)"
if [[ -n "${VAR_PART}" && -b "${VAR_PART}" ]]; then
    MNT_VAR="$(mktemp -d)"
    trap 'sudo umount "${MNT_VAR}" 2>/dev/null || true; rmdir "${MNT_VAR}" 2>/dev/null || true' EXIT
    sudo mount "${VAR_PART}" "${MNT_VAR}"
    sudo mkdir -p "${MNT_VAR}/lib/malachite/ssh"
    sudo chmod 0700 "${MNT_VAR}/lib/malachite/ssh"

    if [[ -n "${PUBKEY_LINE}" ]]; then
        printf '%s\n' "${PUBKEY_LINE}" | sudo tee "${MNT_VAR}/lib/malachite/ssh/authorized_keys" >/dev/null
        sudo chmod 0600 "${MNT_VAR}/lib/malachite/ssh/authorized_keys"
        KEY_INFO="Provisioned into /var/lib/malachite/ssh/authorized_keys"
    fi

    printf '%s\n' "${ADMIN_PASS}" | sudo tee "${MNT_VAR}/lib/malachite/bootstrap-password.seed" >/dev/null
    sudo chmod 0600 "${MNT_VAR}/lib/malachite/bootstrap-password.seed"
    sync
    sudo umount "${MNT_VAR}"
    rmdir "${MNT_VAR}"
    trap - EXIT
else
    echo "Warning: Could not mount malachite-var partition on ${USB_DEV}; Malachite will auto-generate a password in /var/lib/malachite/initial-admin-password.txt on first boot."
    ADMIN_PASS="(auto-generated on first boot)"
fi

echo ""
echo "=================================================================="
echo "  USB Flash & Provisioning Complete!"
echo "  SSH Key:       ${KEY_INFO}"
echo "  Admin User:    admin"
echo "  First-Boot PW: ${ADMIN_PASS}"
echo "  (Save this password now — the seed file deletes itself on boot)"
echo ""
echo "  Next steps on target router hardware:"
echo "  1. Boot target x86_64 machine via UEFI USB (disable Secure Boot if dev image)."
echo "  2. Plug WAN ISP link into Port 0 and LAN client into Port 1."
echo "  3. Open https://192.168.1.1:8443 and rotate your admin password."
echo "  4. On local tty1/serial console, select Option 3 to install to internal NVMe/SSD."
echo "=================================================================="
