#!/usr/bin/env bash
set -euo pipefail

# Malachite OS First-Boot SSH Host Key & Authorized Keys Initializer
# Generates unique hardware-bound Ed25519 + RSA host keys on the persistent
# /var/lib/malachite state partition so host identity survives A/B OS upgrades.

SSH_STATE_DIR="/var/lib/malachite/ssh"
BAKED_KEYS="/etc/malachite/authorized_keys"

mkdir -p /run/sshd
chmod 0755 /run/sshd

mkdir -p "${SSH_STATE_DIR}"
chmod 0700 "${SSH_STATE_DIR}"

if [[ ! -f "${SSH_STATE_DIR}/ssh_host_ed25519_key" ]]; then
    ssh-keygen -q -t ed25519 -N "" -C "root@malachite-gw" -f "${SSH_STATE_DIR}/ssh_host_ed25519_key"
fi

if [[ ! -f "${SSH_STATE_DIR}/ssh_host_rsa_key" ]]; then
    ssh-keygen -q -t rsa -b 4096 -N "" -C "root@malachite-gw" -f "${SSH_STATE_DIR}/ssh_host_rsa_key"
fi

chmod 0600 "${SSH_STATE_DIR}/ssh_host_ed25519_key" "${SSH_STATE_DIR}/ssh_host_rsa_key"
chmod 0644 "${SSH_STATE_DIR}/ssh_host_ed25519_key.pub" "${SSH_STATE_DIR}/ssh_host_rsa_key.pub"

# Seed writable authorized_keys on first boot from keys baked into the image
if [[ ! -f "${SSH_STATE_DIR}/authorized_keys" ]]; then
    if [[ -f "${BAKED_KEYS}" ]]; then
        install -m 0600 "${BAKED_KEYS}" "${SSH_STATE_DIR}/authorized_keys"
    else
        install -m 0600 /dev/null "${SSH_STATE_DIR}/authorized_keys"
    fi
fi

# Cache Ed25519 fingerprint for tty1 console banner
ssh-keygen -lf "${SSH_STATE_DIR}/ssh_host_ed25519_key.pub" | awk '{print $2}' > /run/malachite-ssh-fingerprint 2>/dev/null || true
