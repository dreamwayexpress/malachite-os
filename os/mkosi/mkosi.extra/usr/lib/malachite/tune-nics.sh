#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Malachite OS Hardware-Agnostic NIC Tuner & Multi-Port Role Mapper
# Discovers physical wired Ethernet NICs deterministically by PCI bus address
# (supports Intel igb/igc/ixgbe/i40e/ice/e1000e, Realtek r8169, virtio_net, Mellanox, etc.).
#
# Default automatic mapping (when /var/lib/malachite/nic-roles.env is absent):
#   - 1 NIC:    Port 0 -> br-lan fallback
#   - 2+ NICs:  Port 0 -> WAN1 (Untagged DHCP default)
#               Ports 1..N-1 -> br-lan (Switched LAN Bridge, 192.168.1.1/24 + DHCP)
# Operators can override roles anytime via `malachite-wan-setup` or `/var/lib/malachite/nic-roles.env`.

ROLES_ENV="/var/lib/malachite/nic-roles.env"
SILICOM_UNBYPASS="${SILICOM_UNBYPASS:-0}"
if [[ -f "${ROLES_ENV}" ]]; then
    # shellcheck disable=SC1090
    source "${ROLES_ENV}"
fi

# Opt-in Silicom hardware bypass unlock (never disable fail-open bypass unless explicitly requested)
if [[ "${SILICOM_UNBYPASS}" == "1" || -f /var/lib/malachite/enable-silicom-unbypass ]]; then
    if [[ -x /usr/sbin/malachite-silicom-unbypass ]]; then
        /usr/sbin/malachite-silicom-unbypass 2>/dev/null || true
        udevadm settle --timeout=5 2>/dev/null || sleep 1
    fi
fi

# Cool-running default for silent appliances when intel_pstate EPP is writable
for epp in /sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference; do
    [[ -w "${epp}" ]] && echo balance_power > "${epp}" 2>/dev/null || true
done

NICS_PCI=()
ALL_NICS=()

for netpath in /sys/class/net/*; do
    iface="$(basename "${netpath}")"
    [[ "${iface}" == "lo" ]] && continue
    [[ ! -L "${netpath}/device/driver" ]] && continue
    [[ -d "${netpath}/wireless" ]] && continue
    [[ "$(cat "${netpath}/type" 2>/dev/null || echo 0)" != "1" ]] && continue

    driver="$(basename "$(readlink -f "${netpath}/device/driver")")"
    pci_slot="$(basename "$(readlink -f "${netpath}/device")")"
    echo "[malachite-nic-tune] Detected wired NIC ${iface} (driver=${driver}, pci=${pci_slot})"

    case "${driver}" in
        ixgbe|i40e|ice|mlx5_core)
            ethtool -G "${iface}" rx 4096 tx 4096 2>/dev/null || true
            ethtool -K "${iface}" lro off gro off tso off gso off 2>/dev/null || true
            ;;
        igb|igc|e1000e|r8169|virtio_net|tg3|bnxt_en)
            ethtool -G "${iface}" rx 4096 tx 4096 2>/dev/null || true
            ethtool -K "${iface}" lro off gro off 2>/dev/null || true
            ;;
    esac

    NICS_PCI+=("${pci_slot}:${iface}")
done

if [[ ${#NICS_PCI[@]} -eq 0 ]]; then
    echo "[malachite-nic-tune] Warning: no physical wired NICs found."
    exit 0
fi

IFS=$'\n' SORTED_NICS=($(printf '%s\n' "${NICS_PCI[@]}" | sort))
unset IFS
for item in "${SORTED_NICS[@]}"; do
    ALL_NICS+=("${item##*:}")
done

WAN1_IFACE=""
WAN2_IFACE=""
MGMT_IFACE=""
LAN_IFACES=""
WAN1_MODE="dhcp_untagged"
WAN1_VLAN=""

if [[ -f "${ROLES_ENV}" ]]; then
    # shellcheck disable=SC1090
    source "${ROLES_ENV}"
fi

iface_exists() {
    local target="$1"
    [[ -n "${target}" && -d "/sys/class/net/${target}" ]]
}

# Validate persisted WAN1 or default to Port 0 (when >= 2 NICs)
if ! iface_exists "${WAN1_IFACE}"; then
    if [[ ${#ALL_NICS[@]} -ge 2 ]]; then
        WAN1_IFACE="${ALL_NICS[0]}"
    else
        WAN1_IFACE=""
    fi
fi

# Validate persisted LAN_IFACES or assign all remaining NICs to br-lan
VALID_LANS=()
if [[ -n "${LAN_IFACES}" ]]; then
    for cand in ${LAN_IFACES}; do
        if iface_exists "${cand}" && [[ "${cand}" != "${WAN1_IFACE}" && "${cand}" != "${WAN2_IFACE}" && "${cand}" != "${MGMT_IFACE}" ]]; then
            VALID_LANS+=("${cand}")
        fi
    done
fi

if [[ ${#VALID_LANS[@]} -eq 0 ]]; then
    for cand in "${ALL_NICS[@]}"; do
        [[ "${cand}" == "${WAN1_IFACE}" ]] && continue
        iface_exists "${WAN2_IFACE}" && [[ "${cand}" == "${WAN2_IFACE}" ]] && continue
        iface_exists "${MGMT_IFACE}" && [[ "${cand}" == "${MGMT_IFACE}" ]] && continue
        VALID_LANS+=("${cand}")
    done
fi

mkdir -p /run/systemd/network
rm -f /run/systemd/network/09-wan1-vlan*.netdev \
      /run/systemd/network/10-wan1*.network \
      /run/systemd/network/11-wan2*.network \
      /run/systemd/network/12-mgmt*.network \
      /run/systemd/network/2*-lan*.network

if [[ -n "${WAN1_IFACE}" ]]; then
    EFFECTIVE_WAN1="${WAN1_IFACE}"
    case "${WAN1_MODE}" in
        dhcp_vlan|dhcp_auto_vlan201)
            vid="${WAN1_VLAN:-201}"
            EFFECTIVE_WAN1="wan1.${vid}"
            cat > "/run/systemd/network/09-wan1-vlan${vid}.netdev" <<EOF
[NetDev]
Name=${EFFECTIVE_WAN1}
Kind=vlan

[VLAN]
Id=${vid}
EOF
            if [[ "${WAN1_MODE}" == "dhcp_auto_vlan201" ]]; then
                cat > "/run/systemd/network/10-wan1-parent.network" <<EOF
[Match]
Name=${WAN1_IFACE}

[Network]
VLAN=${EFFECTIVE_WAN1}
DHCP=ipv4
IPv6AcceptRA=yes
IPv4Forwarding=yes

[DHCPv4]
ClientIdentifier=mac
RouteMetric=110
EOF
            else
                cat > "/run/systemd/network/10-wan1-parent.network" <<EOF
[Match]
Name=${WAN1_IFACE}

[Network]
VLAN=${EFFECTIVE_WAN1}
IPv4Forwarding=yes
EOF
            fi
            cat > "/run/systemd/network/10-wan1-vlan.network" <<EOF
[Match]
Name=${EFFECTIVE_WAN1}

[Network]
DHCP=ipv4
IPv6AcceptRA=yes
IPv4Forwarding=yes

[DHCPv4]
ClientIdentifier=mac
RouteMetric=100
EOF
            ;;
        *)
            cat > "/run/systemd/network/10-wan1.network" <<EOF
[Match]
Name=${WAN1_IFACE}

[Network]
DHCP=ipv4
IPv6AcceptRA=yes
IPv4Forwarding=yes

[DHCPv4]
ClientIdentifier=mac
RouteMetric=100
EOF
            ;;
    esac
    echo "${EFFECTIVE_WAN1}" > /run/malachite-wan1-iface
    echo "${WAN1_IFACE}" > /run/malachite-wan1-parent
    echo "[malachite-nic-tune] WAN1 -> ${EFFECTIVE_WAN1} (parent=${WAN1_IFACE}, mode=${WAN1_MODE})"
fi

if iface_exists "${WAN2_IFACE}"; then
    cat > "/run/systemd/network/11-wan2.network" <<EOF
[Match]
Name=${WAN2_IFACE}

[Network]
DHCP=ipv4
IPv6AcceptRA=yes
IPv4Forwarding=yes

[DHCPv4]
ClientIdentifier=mac
RouteMetric=200
EOF
    echo "[malachite-nic-tune] WAN2 -> ${WAN2_IFACE}"
fi

if iface_exists "${MGMT_IFACE}"; then
    cat > "/run/systemd/network/12-mgmt.network" <<EOF
[Match]
Name=${MGMT_IFACE}

[Network]
Address=192.168.99.1/24
DHCPServer=yes
IPv4Forwarding=yes
ConfigureWithoutCarrier=yes

[DHCPServer]
PoolOffset=10
PoolSize=40
EmitDNS=yes
DNS=192.168.99.1
EOF
    echo "[malachite-nic-tune] MGMT -> ${MGMT_IFACE} (192.168.99.1/24)"
fi

idx=0
for lan_nic in "${VALID_LANS[@]}"; do
    cat > "/run/systemd/network/2${idx}-lan-${lan_nic}.network" <<EOF
[Match]
Name=${lan_nic}

[Network]
Bridge=br-lan
ConfigureWithoutCarrier=yes
EOF
    echo "[malachite-nic-tune] LAN Bridge -> ${lan_nic}"
    idx=$((idx + 1))
done
printf '%s\n' "${VALID_LANS[*]:-}" > /run/malachite-lan-ifaces

networkctl reload 2>/dev/null || true
