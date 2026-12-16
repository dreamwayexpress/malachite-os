import type {
  AiSettings,
  AiTestResult,
  AntiArtexStatus,
  ApiTokenRecord,
  AuditEntry,
  CanaryDecoy,
  ConfigResponse,
  CopilotResponse,
  DnsShieldConfig,
  DnsShieldStatus,
  FirewallRule,
  ModulesConfig,
  ModulesSnapshot,
  MultiWanStatus,
  QosStatusSnapshot,
  SqmCakeConfig,
  SqmStatus,
  SystemStatus,
  ThreatIntelStatus,
  VlanNetwork,
  WireGuardPeer,
  WireGuardStatus,
} from "./types";

async function jsonReq<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: "same-origin",
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    window.dispatchEvent(new CustomEvent("malachite:unauthorized"));
  }
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`HTTP ${res.status}: ${body}`);
  }
  return (await res.json()) as T;
}

export const api = {
  getConfig: () => jsonReq<ConfigResponse>("/api/config"),
  getNftables: () => jsonReq<{ revision: number; ruleset: string }>("/api/config/nftables"),
  confirmConfig: () => jsonReq<{ confirmed_revision: number }>("/api/config/confirm", { method: "POST" }),
  rollbackConfig: () => jsonReq<{ rolled_back_to: number }>("/api/config/rollback", { method: "POST" }),
  addFirewallRule: (rule: FirewallRule) =>
    jsonReq<{ revision: number }>("/api/config/rules", {
      method: "POST",
      body: JSON.stringify(rule),
    }),
  quarantineDevice: (ip: string, reason?: string) =>
    jsonReq(`/api/devices/${encodeURIComponent(ip)}/quarantine`, {
      method: "POST",
      body: JSON.stringify({ reason, ttl_secs: 900 }),
    }),
  releaseDevice: (ip: string) =>
    jsonReq(`/api/devices/${encodeURIComponent(ip)}/release`, {
      method: "POST",
    }),
  blockIp: (target_ip: string, reason: string) =>
    jsonReq("/api/defense/mitigations", {
      method: "POST",
      body: JSON.stringify({
        target_ip,
        action: "xdp_drop",
        reason,
        ttl_secs: 3600,
      }),
    }),
  removeMitigation: (id: string) =>
    jsonReq(`/api/defense/mitigations/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  updateAutonomy: (autonomy_mode: "observe_only" | "assisted" | "autonomous") =>
    jsonReq("/api/defense/policy", {
      method: "POST",
      body: JSON.stringify({ autonomy_mode }),
    }),
  submitFeedback: (device_ip: string, indicator: string | null, verdict: "benign" | "malicious") =>
    jsonReq("/api/threats/feedback", {
      method: "POST",
      body: JSON.stringify({ device_ip, indicator, verdict }),
    }),
  triggerSimulation: (scenario: string) =>
    jsonReq<{ scenario: string; events: string[] }>("/api/sim/trigger", {
      method: "POST",
      body: JSON.stringify({ scenario }),
    }),
  chatAi: (prompt: string) =>
    jsonReq<CopilotResponse>("/api/ai/chat", {
      method: "POST",
      body: JSON.stringify({ prompt }),
    }),
  getAiSettings: () => jsonReq<AiSettings>("/api/ai/settings"),
  updateAiSettings: (settings: AiSettings) =>
    jsonReq<AiSettings>("/api/ai/settings", {
      method: "POST",
      body: JSON.stringify(settings),
    }),
  testAiConnection: (endpoint: string, model: string, api_key?: string) =>
    jsonReq<AiTestResult>("/api/ai/test", {
      method: "POST",
      body: JSON.stringify({ endpoint, model, api_key: api_key || undefined }),
    }),
  getAuditLog: () => jsonReq<AuditEntry[]>("/api/audit"),
  getSystemStatus: () => jsonReq<SystemStatus>("/api/system/status"),
  restoreRevision: (rev: number) =>
    jsonReq<{ restored_from: number; new_revision: number }>(`/api/config/restore/${rev}`, {
      method: "POST",
    }),
  getWireGuard: () => jsonReq<WireGuardStatus>("/api/wireguard"),
  createWireGuardPeer: (name: string, allowed_ips?: string) =>
    jsonReq<{ peer: WireGuardPeer; client_config: string; revision: number }>(
      "/api/wireguard/peers",
      {
        method: "POST",
        body: JSON.stringify({ name, allowed_ips }),
      }
    ),
  deleteWireGuardPeer: (id: string) =>
    jsonReq(`/api/wireguard/peers/${encodeURIComponent(id)}`, { method: "DELETE" }),
  getSqm: () => jsonReq<SqmStatus>("/api/sqm"),
  updateSqm: (cfg: SqmCakeConfig) =>
    jsonReq<{ config: SqmCakeConfig; tc_script: string; revision: number }>("/api/sqm", {
      method: "POST",
      body: JSON.stringify(cfg),
    }),
  getDnsShield: () => jsonReq<DnsShieldStatus>("/api/dns-shield"),
  updateDnsShield: (cfg: DnsShieldConfig) =>
    jsonReq<DnsShieldConfig>("/api/dns-shield", {
      method: "POST",
      body: JSON.stringify(cfg),
    }),
  addDnsBlock: (domain: string) =>
    jsonReq<DnsShieldConfig>("/api/dns-shield/block", {
      method: "POST",
      body: JSON.stringify({ domain }),
    }),
  getMultiWan: () => jsonReq<MultiWanStatus>("/api/network/multiwan"),
  toggleWan1Outage: () =>
    jsonReq<{ wan1_outage_simulated: boolean; active_link_id: string }>(
      "/api/network/multiwan/failover-sim",
      { method: "POST" }
    ),
  updateWan1Isp: (payload: {
    connection_mode: string;
    vlan_id: number | null;
    pppoe_username?: string;
    pppoe_password?: string;
    mac_clone?: string;
    mtu?: number;
  }) =>
    jsonReq<{ revision: number; mode: string }>("/api/network/wan1/isp", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getVlans: () => jsonReq<VlanNetwork[]>("/api/network/vlans"),
  addVlan: (vlan: VlanNetwork) =>
    jsonReq<VlanNetwork>("/api/network/vlans", {
      method: "POST",
      body: JSON.stringify(vlan),
    }),
  deleteVlan: (id: number) =>
    jsonReq(`/api/network/vlans/${id}`, { method: "DELETE" }),
  getSystemdNetworkd: () =>
    jsonReq<{ revision: number; units: string }>("/api/network/systemd-networkd"),
  getThreatIntel: () => jsonReq<ThreatIntelStatus>("/api/threat-intel"),
  toggleThreatFeed: (id: string) =>
    jsonReq<{ id: string; enabled: boolean }>(
      `/api/threat-intel/${encodeURIComponent(id)}/toggle`,
      { method: "POST" }
    ),
  exportConfig: () => jsonReq<Record<string, unknown>>("/api/config/export"),
  getAuthStatus: () =>
    jsonReq<{
      enforce_auth: boolean;
      authenticated: boolean;
      principal: string | null;
      scope: string | null;
      must_change_password: boolean;
      active_api_tokens: number;
      default_user: string;
      tls_ready: boolean;
    }>("/api/auth/status"),
  login: (username: string, password: string) =>
    jsonReq<{ ok: boolean; token?: string; must_change_password?: boolean; error?: string }>(
      "/api/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ username, password }),
      }
    ),
  logout: () =>
    jsonReq<{ ok: boolean }>("/api/auth/logout", {
      method: "POST",
    }),
  changePassword: (current_password: string, new_password: string) =>
    jsonReq<{ ok: boolean; error?: string }>("/api/auth/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),
  listApiTokens: () => jsonReq<ApiTokenRecord[]>("/api/auth/tokens"),
  createApiToken: (name: string, scope = "read_write") =>
    jsonReq<{ record: ApiTokenRecord; plaintext_token: string }>("/api/auth/tokens", {
      method: "POST",
      body: JSON.stringify({ name, scope }),
    }),
  revokeApiToken: (id: string) =>
    jsonReq(`/api/auth/tokens/${encodeURIComponent(id)}`, { method: "DELETE" }),
  getAntiArtex: () => jsonReq<AntiArtexStatus>("/api/anti-artex"),
  upsertCanary: (decoy: CanaryDecoy) =>
    jsonReq<AntiArtexStatus>("/api/anti-artex/canaries", {
      method: "POST",
      body: JSON.stringify(decoy),
    }),
  getModules: () => jsonReq<ModulesSnapshot>("/api/modules"),
  updateModules: (cfg: ModulesConfig) =>
    jsonReq<{ ok: boolean; revision: number; modules: ModulesSnapshot }>("/api/modules", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  getAbSlots: () => jsonReq<import("./types").AbSlotStatus>("/api/system/slots"),
  getQosStatus: () => jsonReq<QosStatusSnapshot>("/api/qos"),
  toggleQosTuner: (enabled: boolean) =>
    jsonReq<QosStatusSnapshot>("/api/qos/toggle", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),
  simulateGamingLoad: () =>
    jsonReq<QosStatusSnapshot>("/api/qos/sim/gaming-load", {
      method: "POST",
    }),
  validateAiNft: (snippet: string) =>
    jsonReq<{ nft_binary_present: boolean; validated: boolean; applied: boolean; message: string }>(
      "/api/ai/validate-nft",
      { method: "POST", body: JSON.stringify({ snippet }) }
    ),
  applyAiNft: (snippet: string) =>
    jsonReq<{
      nft_binary_present: boolean;
      validated: boolean;
      applied: boolean;
      message: string;
      confirm_required?: boolean;
      confirm_deadline?: string;
    }>("/api/ai/apply-nft", { method: "POST", body: JSON.stringify({ snippet }) }),
  confirmAiNft: () =>
    jsonReq<{ confirmed: boolean; message?: string }>("/api/ai/apply-nft/confirm", { method: "POST" }),
  getSystemHardware: () => jsonReq<import("./types").LiveHardwareSnapshot>("/api/system/hardware"),
  runLiveAudit: () =>
    jsonReq<import("./types").LiveAuditReport>("/api/system/audit", { method: "POST" }),
  getWirelessAp: () => jsonReq<import("./types").WirelessApStatus>("/api/wireless/ap"),
  updateWirelessApConfig: (req: {
    radio: "radio0" | "radio1";
    ssid: string;
    passphrase?: string;
    channel: string;
    htmode: string;
    txpower: number;
  }) =>
    jsonReq<{ ok: boolean; error?: string }>("/api/wireless/ap/config", {
      method: "POST",
      body: JSON.stringify(req),
    }),
  kickWirelessApClient: (mac: string, iface: string) =>
    jsonReq<{ ok: boolean; error?: string }>("/api/wireless/ap/kick", {
      method: "POST",
      body: JSON.stringify({ mac, iface }),
    }),

  // Pack 1: Firewall CRUD + Counters + Port Forwards + Diff/Check
  updateFirewallRule: (id: string, rule: import("./types").FirewallRule) =>
    jsonReq<{ ok: boolean; revision: number; firewall_rules: import("./types").FirewallRule[] }>(
      `/api/config/rules/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(rule) }
    ),
  deleteFirewallRule: (id: string) =>
    jsonReq<{ ok: boolean; revision: number; firewall_rules: import("./types").FirewallRule[] }>(
      `/api/config/rules/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),
  reorderFirewallRules: (ids: string[]) =>
    jsonReq<{ ok: boolean; revision: number; firewall_rules: import("./types").FirewallRule[] }>(
      "/api/config/rules/reorder",
      { method: "POST", body: JSON.stringify({ ids }) }
    ),
  getFirewallCounters: () =>
    jsonReq<{ ok: boolean; counters: Record<string, { packets: number; bytes: number }> }>(
      "/api/firewall/counters"
    ),
  checkNftables: () =>
    jsonReq<{ nft_binary_present: boolean; validated: boolean; applied: boolean; message: string }>(
      "/api/config/nftables/check",
      { method: "POST" }
    ),
  listPortForwards: () =>
    jsonReq<{ ok: boolean; port_forwards: import("./types").PortForwardRule[] }>(
      "/api/firewall/port-forwards"
    ),
  upsertPortForward: (pf: import("./types").PortForwardRule) =>
    jsonReq<{ ok: boolean; revision: number; port_forwards: import("./types").PortForwardRule[] }>(
      "/api/firewall/port-forwards",
      { method: "POST", body: JSON.stringify(pf) }
    ),
  deletePortForward: (id: string) =>
    jsonReq<{ ok: boolean; revision: number; port_forwards: import("./types").PortForwardRule[] }>(
      `/api/firewall/port-forwards/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),

  // Pack 2: DHCP Leases/Reservations + DNS Overrides/Allowlist/Unbound + Device Aliases
  getDhcpLeases: () =>
    jsonReq<{
      ok: boolean;
      leases: import("./types").DhcpLease[];
      reservations: import("./types").DhcpReservation[];
    }>("/api/dhcp/leases"),
  upsertDhcpReservation: (res: import("./types").DhcpReservation) =>
    jsonReq<{ ok: boolean; reservations: import("./types").DhcpReservation[] }>(
      "/api/dhcp/reservations",
      { method: "POST", body: JSON.stringify(res) }
    ),
  deleteDhcpReservation: (id: string) =>
    jsonReq<{ ok: boolean; reservations: import("./types").DhcpReservation[] }>(
      `/api/dhcp/reservations/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),
  getDnsOverrides: () =>
    jsonReq<{
      ok: boolean;
      overrides: import("./types").DnsHostOverride[];
      blocked: string[];
      allowed: string[];
    }>("/api/dns-shield/overrides"),
  upsertDnsOverride: (ovr: import("./types").DnsHostOverride) =>
    jsonReq<{ ok: boolean; overrides: import("./types").DnsHostOverride[] }>(
      "/api/dns-shield/overrides",
      { method: "POST", body: JSON.stringify(ovr) }
    ),
  deleteDnsOverride: (id: string) =>
    jsonReq<{ ok: boolean; overrides: import("./types").DnsHostOverride[] }>(
      `/api/dns-shield/overrides/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),
  removeDnsBlock: (domain: string) =>
    jsonReq<{ ok: boolean; dns_shield: import("./types").DnsShieldConfig }>(
      `/api/dns-shield/block/${encodeURIComponent(domain)}`,
      { method: "DELETE" }
    ),
  addDnsAllow: (domain: string) =>
    jsonReq<{ ok: boolean; dns_shield: import("./types").DnsShieldConfig }>(
      "/api/dns-shield/allow",
      { method: "POST", body: JSON.stringify({ domain }) }
    ),
  removeDnsAllow: (domain: string) =>
    jsonReq<{ ok: boolean; dns_shield: import("./types").DnsShieldConfig }>(
      `/api/dns-shield/allow/${encodeURIComponent(domain)}`,
      { method: "DELETE" }
    ),
  getUnboundStats: () => jsonReq<import("./types").UnboundStats>("/api/dns-shield/unbound-stats"),
  flushUnboundCache: () =>
    jsonReq<{ ok: boolean; message: string }>("/api/dns-shield/flush", { method: "POST" }),
  listDeviceAliases: () =>
    jsonReq<{ ok: boolean; aliases: import("./types").DeviceAlias[] }>("/api/devices/aliases"),
  upsertDeviceAlias: (
    ip: string,
    body: {
      name: string;
      icon?: string;
      notes?: string;
      bandwidth_limit_mbps?: number | null;
      qos_dscp?: "EF" | "CS4" | "AF21" | "CS1" | null;
    }
  ) =>
    jsonReq<{ ok: boolean; alias: import("./types").DeviceAlias; aliases: import("./types").DeviceAlias[] }>(
      `/api/devices/${encodeURIComponent(ip)}/meta`,
      { method: "POST", body: JSON.stringify(body) }
    ),
  deleteDeviceAlias: (ip: string) =>
    jsonReq<{ ok: boolean; aliases: import("./types").DeviceAlias[] }>(
      `/api/devices/${encodeURIComponent(ip)}/meta`,
      { method: "DELETE" }
    ),

  // Pack 3: Diagnostics + Config Import + System Settings + Power + Native TLS
  diagPing: (target: string, count = 4) =>
    jsonReq<{ ok: boolean; target: string; count: number; exit_code: number | null; output: string; duration_ms: number }>(
      "/api/diagnostics/ping",
      { method: "POST", body: JSON.stringify({ target, count }) }
    ),
  diagTraceroute: (target: string, max_hops = 15) =>
    jsonReq<{ ok: boolean; target: string; max_hops: number; exit_code: number | null; output: string; duration_ms: number }>(
      "/api/diagnostics/traceroute",
      { method: "POST", body: JSON.stringify({ target, max_hops }) }
    ),
  diagDns: (host: string, record_type = "A", server?: string) =>
    jsonReq<{ ok: boolean; host: string; record_type: string; server: string; output: string; resolved_ips: string[] }>(
      "/api/diagnostics/dns",
      { method: "POST", body: JSON.stringify({ host, record_type, server: server || undefined }) }
    ),
  diagArp: () => jsonReq<{ ok: boolean; entries: import("./types").ArpEntry[] }>("/api/diagnostics/arp"),
  diagConntrack: (filter?: string, limit = 200) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (filter) qs.set("filter", filter);
    return jsonReq<{ ok: boolean; total: number; entries: import("./types").ConntrackEntry[] }>(
      `/api/diagnostics/conntrack?${qs.toString()}`
    );
  },
  diagWol: (mac: string, broadcast_ip?: string) =>
    jsonReq<{ ok: boolean; mac: string; broadcast: string }>("/api/diagnostics/wol", {
      method: "POST",
      body: JSON.stringify({ mac, broadcast_ip: broadcast_ip || undefined }),
    }),
  importConfig: (config: unknown, message?: string, confirm_secs?: number) =>
    jsonReq<{ ok: boolean; revision: number }>("/api/config/import", {
      method: "POST",
      body: JSON.stringify({ config, message, confirm_secs }),
    }),
  getSystemSettings: () =>
    jsonReq<{
      ok: boolean;
      hostname: string;
      system_settings: import("./types").SystemSettings;
      tls: import("./types").TlsStatusInfo;
    }>("/api/system/settings"),
  updateSystemSettings: (req: {
    hostname?: string;
    timezone?: string;
    ntp_servers?: string[];
    ssh_authorized_keys?: string[];
  }) =>
    jsonReq<{ ok: boolean; revision: number; hostname: string; system_settings: import("./types").SystemSettings }>(
      "/api/system/settings",
      { method: "POST", body: JSON.stringify(req) }
    ),
  systemPower: (action: "reboot" | "poweroff") =>
    jsonReq<{ ok: boolean; message: string; simulated?: boolean }>("/api/system/power", {
      method: "POST",
      body: JSON.stringify({ action, confirm: true }),
    }),
  getTlsStatus: () => jsonReq<{ ok: boolean; tls: import("./types").TlsStatusInfo }>("/api/system/tls"),
  updateTlsConfig: (req: { enabled?: boolean; cert_pem?: string; key_pem?: string }) =>
    jsonReq<{ ok: boolean; tls: import("./types").TlsStatusInfo }>("/api/system/tls", {
      method: "POST",
      body: JSON.stringify(req),
    }),
  regenerateTlsCert: () =>
    jsonReq<{ ok: boolean; tls: import("./types").TlsStatusInfo }>("/api/system/tls/regenerate", {
      method: "POST",
    }),

  // Pack 4: WireGuard settings/peer edit + Custom QoS + Static Routes + WAN renew/link
  updateWireGuardSettings: (req: {
    enabled?: boolean;
    listen_port?: number;
    endpoint_host?: string;
    dns_server?: string;
    mtu?: number;
    rotate_keys?: boolean;
  }) =>
    jsonReq<{ ok: boolean; revision: number; server_public_key: string }>("/api/wireguard/settings", {
      method: "POST",
      body: JSON.stringify(req),
    }),
  updateWireGuardPeer: (id: string, req: { name?: string; allowed_ips?: string; enabled?: boolean }) =>
    jsonReq<{ ok: boolean; revision: number }>(`/api/wireguard/peers/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(req),
    }),
  listQosRules: () =>
    jsonReq<{ ok: boolean; rules: import("./types").CustomQosRule[]; device_pins: import("./types").DeviceAlias[] }>(
      "/api/qos/rules"
    ),
  upsertQosRule: (rule: import("./types").CustomQosRule) =>
    jsonReq<{ ok: boolean; rules: import("./types").CustomQosRule[] }>("/api/qos/rules", {
      method: "POST",
      body: JSON.stringify(rule),
    }),
  deleteQosRule: (id: string) =>
    jsonReq<{ ok: boolean; rules: import("./types").CustomQosRule[] }>(
      `/api/qos/rules/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),
  listStaticRoutes: () =>
    jsonReq<{ ok: boolean; configured: import("./types").StaticRoute[]; kernel_routes: Array<Record<string, unknown>> }>(
      "/api/network/routes"
    ),
  upsertStaticRoute: (route: import("./types").StaticRoute) =>
    jsonReq<{ ok: boolean; configured: import("./types").StaticRoute[] }>("/api/network/routes", {
      method: "POST",
      body: JSON.stringify(route),
    }),
  deleteStaticRoute: (id: string) =>
    jsonReq<{ ok: boolean; configured: import("./types").StaticRoute[] }>(
      `/api/network/routes/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    ),
  renewWanDhcp: (linkId: string) =>
    jsonReq<{ ok: boolean; interface: string; message: string }>(
      `/api/network/wan/${encodeURIComponent(linkId)}/renew`,
      { method: "POST" }
    ),
  updateWanLink: (
    linkId: string,
    req: {
      enabled?: boolean;
      priority?: number;
      probe_target?: string;
      interface?: string;
      connection_mode?: string;
      pppoe_username?: string;
      pppoe_password?: string;
      mtu?: number;
      multi_wan_mode?: string;
      failover_threshold_loss_pct?: number;
    }
  ) =>
    jsonReq<{ ok: boolean; revision: number }>(`/api/network/wan/${encodeURIComponent(linkId)}`, {
      method: "POST",
      body: JSON.stringify(req),
    }),

  // Pack 5: Unwired backend quick-wins (AI Memory, Canary/Mesh Delete, REST telemetry fallbacks)
  listAiMemory: () => jsonReq<import("./types").AiMemoryEntry[]>("/api/ai/memory"),
  addAiMemory: (subject: string, note: string) =>
    jsonReq<{ ok: boolean; id: number; memories: import("./types").AiMemoryEntry[] }>("/api/ai/memory", {
      method: "POST",
      body: JSON.stringify({ subject, note }),
    }),
  deleteAiMemory: (id: number) =>
    jsonReq<{ ok: boolean }>(`/api/ai/memory/${id}`, { method: "DELETE" }),
  deleteCanary: (ip: string) =>
    jsonReq<import("./types").AntiArtexStatus>(`/api/anti-artex/canaries/${encodeURIComponent(ip)}`, {
      method: "DELETE",
    }),
  getOverviewRest: () => jsonReq<import("./types").OverviewSnapshot>("/api/overview"),
  getFlowsRest: () => jsonReq<import("./types").FlowAssessment[]>("/api/flows"),
  getDevicesRest: () => jsonReq<import("./types").DeviceProfile[]>("/api/devices"),
  getThreatsRest: () => jsonReq<import("./types").FlowAssessment[]>("/api/threats"),
};

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[i]}`;
}
