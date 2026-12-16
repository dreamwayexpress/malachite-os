export interface XdpStats {
  rx_packets: number;
  rx_bytes: number;
  passed_packets: number;
  dropped_blocklist: number;
  dropped_quarantine: number;
  dropped_ratelimit: number;
}

export interface ThroughputPoint {
  timestamp: string;
  rx_mbps: number;
  tx_mbps: number;
  flows_per_sec: number;
  xdp_drops: number;
}

export interface AppBreakdownItem {
  app: string;
  category: string;
  bytes: number;
  flows: number;
}

export interface PendingCommit {
  token: string;
  previous_revision: number;
  new_revision: number;
  expires_at: string;
}

export interface AiTriageVerdict {
  timestamp: string;
  flow_id: string;
  src_ip: string;
  dst_ip: string;
  category: string;
  score: number;
  model: string;
  verdict: string;
  action: string;
  summary: string;
}

export interface OverviewSnapshot {
  hostname: string;
  uptime_secs: number;
  dataplane_mode: string;
  config_revision: number;
  pending_commit: PendingCommit | null;
  xdp_stats: XdpStats;
  throughput_history: ThroughputPoint[];
  app_breakdown: AppBreakdownItem[];
  total_devices: number;
  quarantined_devices: number;
  active_mitigations_count: number;
  threat_posture: string;
  autonomy_mode: string;
  wan_rtt_ms?: number;
  wan_baseline_rtt_ms?: number;
  wan_bloat_ms?: number;
  ai_triage_count?: number;
  cpu_temp_c?: number | null;
  xdp_native_active?: boolean;
  enabled_modules?: string[];
}

export interface CakeTinLive {
  name: string;
  sent_bytes: number;
  sent_packets: number;
  drops: number;
  ecn_marks: number;
  peak_delay_us: number;
  avg_delay_us: number;
  target_us: number;
  threshold_mbps: number;
}

export interface LiveHardwareSnapshot {
  cpu_temp_c: number | null;
  pch_temp_c: number | null;
  chassis_temp_c: number | null;
  xdp: {
    active: boolean;
    rx_packets: number;
    rx_bytes: number;
    passed_packets: number;
    dropped_blocklist: number;
    vlan201_packets: number;
    blocked_ips: number;
  };
  cake_wan_iface: string;
  cake_total_drops: number;
  cake_total_packets: number;
  cake_total_bytes: number;
  cake_tins: CakeTinLive[];
  var_total_gb: number;
  var_avail_gb: number;
  wan_driver: string;
}

export interface LiveAuditReport {
  grade: string;
  score: number;
  timestamp: string;
  wan_avg_rtt_ms: number;
  wan_jitter_ms: number;
  checks: { name: string; ok: boolean; detail: string }[];
  hardware: LiveHardwareSnapshot;
}

export interface WirelessVap {
  iface: string;
  ssid: string;
  band: string;
  vlan: string;
  channel: string;
  width: string;
  txpower_dbm: string;
}

export interface WirelessStation {
  mac: string;
  ip: string;
  hostname: string;
  iface: string;
  ssid: string;
  band: string;
  vlan: string;
  signal_dbm: number;
  tx_mbps: number;
  rx_mbps: number;
  rx_bytes: number;
  tx_bytes: number;
  inactive_ms: number;
}

export interface WirelessApStatus {
  ok: boolean;
  error?: string;
  hostname?: string;
  model?: string;
  mode?: string;
  ip?: string;
  luci_url?: string;
  uptime_secs?: number;
  load_1m?: string;
  wed_offload?: string;
  radio0_temp_c?: number;
  radio1_temp_c?: number;
  wifi_clients?: number;
  vaps?: WirelessVap[];
  stations?: WirelessStation[];
}

export interface DpiMetadata {
  app_protocol?: string | null;
  app_name: string;
  app_category?: string | null;
  sni?: string | null;
  ja4?: string | null;
  alpn?: string | null;
  dns_query?: string | null;
  dns_entropy?: number | null;
  dns_tunnel_suspect: boolean;
  http_method?: string | null;
  http_host?: string | null;
  http_user_agent?: string | null;
  ssh_banner?: string | null;
  suricata_signature?: string | null;
  suricata_severity?: number | null;
}

export interface FlowAssessment {
  flow_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  app_name: string;
  anomaly_score: number;
  category: string;
  action: "none" | "observe" | "throttle" | "quarantine" | "xdp_drop";
  reasons: string[];
  dpi: DpiMetadata;
  bytes_out: number;
  bytes_in: number;
}

export interface DeviceProfile {
  ip: string;
  hostname: string;
  vendor: string;
  zone: string;
  first_seen: string;
  last_seen: string;
  total_flows: number;
  total_bytes_out: number;
  total_bytes_in: number;
  ewma_bytes_out: number;
  risk_score: number;
  quarantined: boolean;
  throttled: boolean;
  known_ja4s: string[];
  known_domains: string[];
  trusted_indicators: string[];
  recent_reasons: string[];
}

export interface ActiveMitigation {
  id: string;
  target_ip: string;
  action: "none" | "observe" | "throttle" | "quarantine" | "xdp_drop";
  reason: string;
  score: number;
  created_at: string;
  expires_at: string | null;
  automated: boolean;
  hit_count: number;
}

export interface TelemetryPush {
  overview: OverviewSnapshot;
  recent_flows: FlowAssessment[];
  devices: DeviceProfile[];
  threats: FlowAssessment[];
  mitigations: ActiveMitigation[];
  ai_triage_verdicts?: AiTriageVerdict[];
}

export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  src_zone: string;
  dst_zone: string;
  src_cidr?: string | null;
  dst_cidr?: string | null;
  proto?: string | null;
  dst_port?: string | null;
  action: "accept" | "drop" | "reject";
  log: boolean;
  comment: string;
}

export type AiProviderKind =
  | "local_llama_cpp"
  | "built_in_local"
  | "ollama"
  | "open_ai_compatible"
  | "open_ai"
  | "gemini"
  | "anthropic";

export interface AiSettings {
  provider: AiProviderKind;
  endpoint: string;
  model: string;
  api_key?: string | null;
  has_api_key?: boolean;
  redact_private_ips: boolean;
  allow_config_proposals: boolean;
}

export interface AiTestResult {
  ok: boolean;
  latency_ms: number;
  models: string[];
  reply_preview: string;
  error?: string | null;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  details: string;
}

export interface HostNic {
  name: string;
  operstate: string;
  mac: string;
  driver: string;
  pci_slot?: string | null;
  xdp_native_capable: boolean;
  mtu: number;
  rx_bytes: number;
  tx_bytes: number;
  speed_mbps?: number | null;
}

export interface SystemStatus {
  os_name: string;
  kernel_release: string;
  active_slot: string;
  ebpf_loaded: boolean;
  sqlite_path: string;
  nics: HostNic[];
}

export interface RouterConfig {
  hostname: string;
  enable_flowtable_offload: boolean;
  enable_live_dpi: boolean;
  interfaces: Array<{
    name: string;
    role: string;
    zone: string;
    cidr: string;
    vlan_id?: number | null;
    dhcp_enabled: boolean;
    mtu: number;
  }>;
  firewall_rules: FirewallRule[];
  defense_policy: {
    autonomy_mode: "observe_only" | "assisted" | "autonomous";
    throttle_threshold: number;
    quarantine_threshold: number;
    xdp_drop_threshold: number;
    default_mitigation_ttl_secs: number;
    protected_ips: string[];
  };
  ai: AiSettings;
}

export interface WgLivePeerStats {
  public_key: string;
  endpoint: string;
  latest_handshake: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface WireGuardPeer {
  id: string;
  name: string;
  public_key: string;
  assigned_ip: string;
  allowed_ips: string;
  created_at: string;
  enabled: boolean;
  live?: WgLivePeerStats | null;
}

export interface WireGuardStatus {
  enabled: boolean;
  interface: string;
  listen_port: number;
  address_cidr: string;
  endpoint_host: string;
  dns_server: string;
  mtu?: number;
  server_public_key: string;
  peers: WireGuardPeer[];
  server_conf: string;
}

export interface SqmCakeConfig {
  enabled: boolean;
  wan_interface: string;
  download_mbps: number;
  upload_mbps: number;
  framing: "fiber_ethernet" | "docsis" | "pppoe_vdsl" | "starlink";
  per_host_fairness: boolean;
  diffserv_mode: string;
}

export interface SqmStatus {
  config: SqmCakeConfig;
  bufferbloat_grade: string;
  tc_script: string;
}

export interface DnsShieldConfig {
  enabled: boolean;
  upstream_dot: string;
  block_malware_c2: boolean;
  block_phishing: boolean;
  block_ads_trackers: boolean;
  auto_sinkhole_ai_dga: boolean;
  custom_blocked_domains: string[];
  custom_allowed_domains: string[];
}

export interface DnsShieldStatus {
  config: DnsShieldConfig;
  queries_total: number;
  queries_blocked: number;
  sinkholed_feed: Array<{ timestamp: string; domain: string; reason: string }>;
}

export interface ConfigRevisionSummary {
  revision: number;
  timestamp: string;
  author: string;
  message: string;
}

export interface ConfigResponse {
  revision: number;
  pending_commit: PendingCommit | null;
  config: RouterConfig;
  history?: ConfigRevisionSummary[];
}

export interface WanLinkHealth {
  id: string;
  name: string;
  interface: string;
  driver_hint: string;
  priority: number;
  probe_target: string;
  speed_label: string;
  vlan_id?: number | null;
  connection_mode?: string;
  pppoe_username?: string | null;
  mac_clone?: string | null;
  mtu?: number;
  status: "active" | "active_failover" | "standby" | "down";
  rtt_ms: number;
  jitter_ms: number;
  loss_pct: number;
}

export interface MultiWanStatus {
  mode: string;
  active_link_id: string;
  wan1_outage_simulated: boolean;
  links: WanLinkHealth[];
}

export interface VlanNetwork {
  id: number;
  name: string;
  parent_interface: string;
  zone: string;
  gateway_cidr: string;
  dhcp_start: string;
  dhcp_end: string;
  isolate_clients: boolean;
}

export interface ThreatIntelFeed {
  id: string;
  name: string;
  category: string;
  url: string;
  enabled: boolean;
  indicators_loaded: number;
  xdp_enforced: boolean;
}

export interface ThreatIntelStatus {
  total_xdp_indicators: number;
  feeds: ThreatIntelFeed[];
}

export interface ApiTokenRecord {
  id: string;
  name: string;
  scope: string;
  prefix: string;
  created_at: string;
}

export interface CanaryDecoy {
  ip: string;
  label: string;
  decoy_ports: number[];
  tarpit_enabled: boolean;
  hit_count: number;
}

export interface CanaryHitEvent {
  timestamp: string;
  src_ip: string;
  decoy_ip: string;
  decoy_port: number;
  decoy_label: string;
  tarpitted: boolean;
  action: string;
}

export interface KillChainSummary {
  device_ip: string;
  stages: string[];
  last_updated: string;
}

export interface AntiArtexStatus {
  canaries: CanaryDecoy[];
  recent_canary_hits: CanaryHitEvent[];
  active_kill_chains: KillChainSummary[];
  prompt_injections_blocked: number;
  offensive_tools_flagged: number;
}

export interface WirelessApModuleConfig {
  enabled: boolean;
  stats_url: string;
  ctl_url: string;
  mgmt_url: string;
  auth_token?: string | null;
  main_ssid: string;
  iot_ssid: string;
}

export interface ModulesConfig {
  wireless_ap: WirelessApModuleConfig;
  local_llm_enabled: boolean;
  suricata_ids_enabled: boolean;
  display_telemetry_enabled: boolean;
}

export interface ModuleDescriptor {
  id: string;
  name: string;
  version: string;
  description: string;
  kind: "builtin" | "addon" | "available_addon" | string;
  enabled: boolean;
  ui_tab?: string | null;
  systemd_unit?: string | null;
}

export interface ModulesSnapshot {
  config: ModulesConfig;
  modules: ModuleDescriptor[];
}

export interface AbSlotStatus {
  active_slot: string;
  inactive_slot: string;
  verity_active: boolean;
  root_source: string;
  ota_installed: boolean;
  boot_blessed?: boolean | null;
}

export interface ClassifiedQosFlow {
  flow_key: string;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  proto: string;
  label: string;
  traffic_class:
    | "competitive_gaming"
    | "realtime_voice"
    | "video_conferencing"
    | "interactive_web"
    | "bulk_scavenger";
  cake_tin: "voice" | "video" | "best_effort" | "bulk";
  dscp_name: string;
  dscp_value: number;
  confidence: number;
  mean_pkt_bytes: number;
  pps: number;
  jitter_ms: number;
  bytes_total: number;
  updated_at: string;
}

export interface CakeTinMetrics {
  tin: "voice" | "video" | "best_effort" | "bulk";
  label: string;
  dscp_marks: string;
  active_flows: number;
  total_bytes: number;
  avg_delay_ms: number;
}

export interface AdaptiveTunerState {
  enabled: boolean;
  gaming_boost_active: boolean;
  baseline_rtt_ms: number;
  live_rtt_ms: number;
  bloat_delta_ms: number;
  gaming_jitter_ms: number;
  configured_down_mbps: number;
  effective_down_mbps: number;
  configured_up_mbps: number;
  effective_up_mbps: number;
  grade: string;
  last_adjustment_reason: string;
}

export interface QosStatusSnapshot {
  tuner: AdaptiveTunerState;
  tins: CakeTinMetrics[];
  active_sessions: ClassifiedQosFlow[];
  nft_dscp_ruleset: string;
}

export interface ToolExecution {
  tool: string;
  summary: string;
}

export type ProposedAction =
  | {
      kind: "add_firewall_rule";
      description: string;
      rule: FirewallRule;
    }
  | {
      kind: "quarantine_device";
      description: string;
      target_ip: string;
      reason: string;
    }
  | {
      kind: "block_external_ip";
      description: string;
      target_ip: string;
      reason: string;
    };

export interface CopilotResponse {
  answer: string;
  provider_used: string;
  tool_calls: ToolExecution[];
  proposed_actions: ProposedAction[];
}

// ── Packs 1-5 Daily-Driver Router Types ─────────────────────────────────────

export interface PortForwardRule {
  id: string;
  name: string;
  enabled: boolean;
  proto: "tcp" | "udp" | "tcp+udp";
  wan_port: string;
  dst_ip: string;
  dst_port: string;
  hairpin_nat: boolean;
  comment: string;
}

export interface DhcpLease {
  expires: number;
  mac: string;
  ip: string;
  hostname: string;
  dev?: string;
  source: string;
}

export interface DhcpReservation {
  id: string;
  mac: string;
  ip: string;
  hostname: string;
  comment: string;
}

export interface DnsHostOverride {
  id: string;
  hostname: string;
  ip: string;
  comment: string;
}

export interface UnboundStats {
  available: boolean;
  queries: number;
  cache_hits: number;
  cache_miss: number;
  hit_ratio_pct: number;
  avg_recursion_ms: number;
}

export interface DeviceAlias {
  ip: string;
  name: string;
  icon: string;
  notes: string;
  bandwidth_limit_mbps?: number | null;
  qos_dscp?: "EF" | "CS4" | "AF21" | "CS1" | null;
}

export interface CustomQosRule {
  id: string;
  name: string;
  enabled: boolean;
  proto: "tcp" | "udp" | "tcp+udp";
  dst_port?: string | null;
  src_ip?: string | null;
  dscp: "EF" | "CS4" | "AF21" | "CS1";
}

export interface StaticRoute {
  id: string;
  destination: string;
  gateway: string;
  interface?: string | null;
  metric: number;
  enabled: boolean;
  comment: string;
}

export interface SystemSettings {
  timezone: string;
  ntp_servers: string[];
  ssh_authorized_keys: string[];
  tls_enabled: boolean;
}

export interface TlsStatusInfo {
  enabled: boolean;
  cert_present: boolean;
  fingerprint_sha256?: string | null;
  subject?: string | null;
  not_before?: string | null;
  not_after?: string | null;
  cert_path: string;
}

export interface AiMemoryEntry {
  id: number;
  timestamp: string;
  subject: string;
  note: string;
}

export interface ArpEntry {
  ip: string;
  dev: string;
  mac: string;
  state: string;
}

export interface ConntrackEntry {
  proto: string;
  state: string;
  src: string;
  dst: string;
  sport: string;
  dport: string;
  bytes: number;
  ttl_secs: number;
}
