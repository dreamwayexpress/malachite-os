#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Malachite OS A/B Boot Health Verification
# Verifies HTTPS :8443/api/health returns 200 JSON, compiled inet malachite nftables table is
# loaded (replacing bootstrap), and br-lan exists before blessing the active boot slot.

BLESS_BIN="/usr/lib/systemd/systemd-bless-boot"

check_health() {
    local code body
    body="$(curl -sk --max-time 3 -w '\n%{http_code}' https://127.0.0.1:8443/api/health 2>/dev/null || true)"
    code="$(echo "${body}" | tail -n1)"
    [[ "${code}" == "200" ]] || return 1
    echo "${body}" | grep -q '"status":"ok"' || echo "${body}" | grep -q '"status": "ok"' || return 1
    nft list table inet malachite >/dev/null 2>&1 || return 1
    ip link show dev br-lan >/dev/null 2>&1 || return 1
    return 0
}

for _ in $(seq 1 30); do
    if check_health; then
        if [[ -x "${BLESS_BIN}" ]]; then
            "${BLESS_BIN}" good || true
        fi
        exit 0
    fi
    sleep 1
done

echo "Malachite OS boot healthcheck failed (TLS API, inet malachite nftables, or br-lan missing)" >&2
if [[ -x "${BLESS_BIN}" ]]; then
    "${BLESS_BIN}" bad || true
fi
exit 1
