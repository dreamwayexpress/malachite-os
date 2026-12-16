import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  Command,
  Cpu,
  Download,
  Flame,
  Gamepad2,
  KeyRound,
  Laptop,
  Lock,
  Network,
  Radio,
  RotateCcw,
  Router,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  ThumbsDown,
  ThumbsUp,
  Unlock,
  Wifi,
  Zap,
} from "lucide-react";
import { api, formatBytes } from "./api";
import { CommandPalette } from "./components/CommandPalette";
import { CopilotDrawer } from "./components/CopilotDrawer";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { FirewallView } from "./components/FirewallView";
import { MalachiteLogo } from "./components/MalachiteLogo";
import { QosView } from "./components/QosView";
import { ServicesView } from "./components/ServicesView";
import { SettingsView } from "./components/SettingsView";
import { ThroughputChart } from "./components/ThroughputChart";
import { TopologyView } from "./components/TopologyView";
import { WanVlanView } from "./components/WanVlanView";
import { WirelessApView } from "./components/WirelessApView";
import type { TelemetryPush } from "./types";

type Tab = "overview" | "topology" | "wireless" | "qos" | "wan" | "flows" | "devices" | "services" | "firewall" | "diagnostics" | "settings";

export function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [telemetry, setTelemetry] = useState<TelemetryPush | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotSeed, setCopilotSeed] = useState<string | undefined>(undefined);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [locked, setLocked] = useState(false);
  const [authChecked, setAuthChecked] = useState(false);
  const [authEnforced, setAuthEnforced] = useState(false);
  const [mustChangePassword, setMustChangePassword] = useState(false);
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [loginError, setLoginError] = useState<string | null>(null);
  const [flowQuery, setFlowQuery] = useState("");
  const [toast, setToast] = useState<string | null>(null);
  const [auditReport, setAuditReport] = useState<import("./types").LiveAuditReport | null>(null);
  const [auditRunning, setAuditRunning] = useState(false);
  const [wirelessModuleEnabled, setWirelessModuleEnabled] = useState(false);

  useEffect(() => {
    const modEnabled = telemetry?.overview?.enabled_modules?.includes("wireless-ap");
    if (typeof modEnabled === "boolean") {
      setWirelessModuleEnabled(modEnabled);
      if (!modEnabled && tab === "wireless") {
        setTab("overview");
      }
    }
  }, [telemetry?.overview?.enabled_modules, tab]);

  useEffect(() => {
    if (!authChecked || locked) return;
    api
      .getModules()
      .then((snap) => {
        const on = Boolean(snap.config.wireless_ap.enabled);
        setWirelessModuleEnabled(on);
      })
      .catch(() => {});
  }, [authChecked, locked]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((p) => !p);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((curr) => (curr === msg ? null : curr)), 4500);
  };

  useEffect(() => {
    const checkAuth = async () => {
      try {
        const status = await api.getAuthStatus();
        setAuthEnforced(status.enforce_auth);
        setMustChangePassword(status.must_change_password);
        if (status.enforce_auth && !status.authenticated) {
          setLocked(true);
        }
      } catch {
        // Keep checking via normal requests
      } finally {
        setAuthChecked(true);
      }
    };
    void checkAuth();

    const onUnauthorized = () => {
      setLocked(true);
      setWsConnected(false);
    };
    const onPasswordRotated = () => setMustChangePassword(false);
    window.addEventListener("malachite:unauthorized", onUnauthorized);
    window.addEventListener("malachite:password-rotated", onPasswordRotated);
    return () => {
      window.removeEventListener("malachite:unauthorized", onUnauthorized);
      window.removeEventListener("malachite:password-rotated", onPasswordRotated);
    };
  }, []);

  useEffect(() => {
    if (!authChecked || locked) {
      setWsConnected(false);
      return;
    }

    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let alive = true;

    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      const wsUrl = `${proto}://${window.location.host}/ws/telemetry`;
      ws = new WebSocket(wsUrl);
      ws.onopen = () => alive && setWsConnected(true);
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data) as TelemetryPush;
          if (alive) setTelemetry(data);
        } catch {
          // ignore malformed frame
        }
      };
      ws.onclose = () => {
        if (!alive) return;
        setWsConnected(false);
        reconnectTimer = window.setTimeout(connect, 2000);
      };
      ws.onerror = () => ws?.close();
    };

    connect();
    // REST fallback poll whenever WebSocket is disconnected so Overview/Flows/Devices never go stale
    const restFallback = window.setInterval(async () => {
      if (!alive || (ws && ws.readyState === WebSocket.OPEN)) return;
      try {
        const [ov, flows, devs, threats] = await Promise.all([
          api.getOverviewRest(),
          api.getFlowsRest(),
          api.getDevicesRest(),
          api.getThreatsRest(),
        ]);
        if (!alive) return;
        setTelemetry((prev) => ({
          overview: ov,
          recent_flows: flows,
          devices: devs,
          threats,
          mitigations: prev?.mitigations ?? [],
        }));
      } catch {
        // ignore offline retry
      }
    }, 5000);
    return () => {
      alive = false;
      window.clearInterval(restFallback);
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [authChecked, locked]);

  const filteredFlows = useMemo(() => {
    const list = telemetry?.recent_flows ?? [];
    const q = flowQuery.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (f) =>
        f.src_ip.includes(q) ||
        f.dst_ip.includes(q) ||
        f.app_name.toLowerCase().includes(q) ||
        (f.dpi.sni ?? "").toLowerCase().includes(q) ||
        (f.dpi.dns_query ?? "").toLowerCase().includes(q) ||
        (f.dpi.ja4 ?? "").toLowerCase().includes(q)
    );
  }, [telemetry?.recent_flows, flowQuery]);

  const overview = telemetry?.overview;
  const totalXdpDrops = overview
    ? overview.xdp_stats.dropped_blocklist +
      overview.xdp_stats.dropped_quarantine +
      overview.xdp_stats.dropped_ratelimit
    : 0;
  const latestPoint = overview?.throughput_history[overview.throughput_history.length - 1];

  const triggerSim = async (scenario: string) => {
    if (!scenario) return;
    try {
      const res = await api.triggerSimulation(scenario);
      notify(res.events[0] ?? `Triggered simulation: ${scenario}`);
    } catch (e) {
      notify(`Simulation failed: ${String(e)}`);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Header Bar */}
      <header className="sticky top-0 z-30 border-b border-emerald-500/20 bg-slate-950/90 backdrop-blur shadow-[0_1px_24px_rgba(16,185,129,0.08)]">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-3">
            <MalachiteLogo className="h-10 w-10 drop-shadow-[0_0_12px_rgba(16,185,129,0.45)]" />
            <div>
              <div className="flex items-center gap-2">
                <span className="font-extrabold tracking-tight bg-gradient-to-r from-white via-emerald-200 to-teal-300 bg-clip-text text-transparent">
                  MALACHITE OS
                </span>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-mono uppercase text-emerald-300">
                  {overview?.hostname ?? "malachite-gw"}
                </span>
                <a
                  href="/malachiteos/"
                  target="_blank"
                  rel="noreferrer"
                  className="hidden sm:inline text-[10px] font-mono text-slate-400 hover:text-emerald-300 transition"
                >
                  malachiteos.com ↗
                </a>
              </div>
              <p className="text-[11px] text-slate-400">
                {overview?.dataplane_mode ?? "Connecting to malachited..."}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium border ${
                wsConnected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-300"
              }`}
            >
              <Radio className={`h-3.5 w-3.5 ${wsConnected ? "animate-pulse" : ""}`} />
              {wsConnected ? "Live 1Hz Stream" : "Reconnecting"}
            </span>

            <select
              defaultValue=""
              onChange={(e) => {
                void triggerSim(e.target.value);
                e.target.value = "";
              }}
              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-amber-300 hover:border-amber-500/50 focus:outline-none"
            >
              <option value="" disabled>
                ⚡ Simulate Threat...
              </option>
              <option value="artex_agent">🤖 ARTEX Autonomous AI Intrusion</option>
              <option value="dga_dns">DNS DGA Domain</option>
              <option value="lateral_scan">IoT Lateral Port Scan</option>
              <option value="exfiltration">NAS Data Exfiltration</option>
              <option value="suricata_c2">Suricata C2 Beacon Alert</option>
            </select>

            <button
              onClick={() => setPaletteOpen(true)}
              className="hidden sm:flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:border-emerald-500/40 px-2.5 py-1.5 text-xs text-slate-300"
              title="Open Command Palette (Ctrl+K)"
            >
              <Command className="h-3.5 w-3.5 text-emerald-400" />
              <span className="font-mono text-[11px] text-slate-400">Ctrl+K</span>
            </button>

            <button
              onClick={async () => {
                try {
                  await api.logout();
                } catch {
                  // ignore
                }
                setLoginPass("");
                setLoginError(null);
                setLocked(true);
              }}
              className="rounded-lg border border-slate-700 bg-slate-900 hover:border-rose-500/40 p-1.5 text-slate-400 hover:text-rose-300"
              title="Sign Out & Lock Malachite OS Console"
            >
              <Lock className="h-3.5 w-3.5" />
            </button>

            <button
              onClick={() => {
                setCopilotSeed(undefined);
                setCopilotOpen(true);
              }}
              className="flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white shadow shadow-emerald-500/20 transition"
            >
              <Sparkles className="h-3.5 w-3.5" />
              AI Copilot
            </button>
          </div>
        </div>

        {/* First-boot bootstrap password rotation warning banner */}
        {!locked && mustChangePassword && (
          <div className="border-t border-amber-500/40 bg-amber-500/10 px-4 py-2">
            <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 text-xs text-amber-200">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-amber-400" />
                <span>
                  <strong>First-Boot Password Active:</strong> Rotate the generated bootstrap admin password to remove{" "}
                  <code className="font-mono text-amber-100">/var/lib/malachite/initial-admin-password.txt</code>.
                </span>
              </div>
              <button
                type="button"
                onClick={() => setTab("settings")}
                className="rounded-lg border border-amber-400/50 bg-amber-500/20 hover:bg-amber-500/30 px-3 py-1 font-semibold text-amber-100"
              >
                Rotate Password in Settings
              </button>
            </div>
          </div>
        )}

        {/* Pending commit-confirm safety banner */}
        {overview?.pending_commit && (
          <div className="border-t border-amber-500/40 bg-amber-500/10 px-4 py-2">
            <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 text-xs text-amber-200">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-400" />
                <span>
                  <strong>Commit-Confirm Active:</strong> Revision #{overview.pending_commit.new_revision} will automatically roll back to #{overview.pending_commit.previous_revision} unless confirmed.
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={async () => {
                    await api.confirmConfig();
                    notify("Configuration revision confirmed permanently");
                  }}
                  className="flex items-center gap-1 rounded bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1 font-medium text-white"
                >
                  <Check className="h-3.5 w-3.5" /> Confirm Reachability
                </button>
                <button
                  onClick={async () => {
                    await api.rollbackConfig();
                    notify("Rolled back configuration revision");
                  }}
                  className="flex items-center gap-1 rounded border border-amber-500/50 hover:bg-amber-500/20 px-2.5 py-1 font-medium text-amber-200"
                >
                  <RotateCcw className="h-3.5 w-3.5" /> Rollback Now
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Navigation Tabs */}
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-1 gap-y-0.5 px-4 pt-1">
          {(
            [
              ["overview", "Overview", Activity],
              ["topology", "Live Topology", Network],
              ...(wirelessModuleEnabled ? ([["wireless", "Wireless AP", Wifi]] as const) : []),
              ["qos", "ML Gaming & Voice QoS", Gamepad2],
              ["wan", "Multi-WAN & VLANs", Router],
              ["flows", "Live DPI & Flows", Zap],
              ["devices", "Devices & ML", Laptop],
              ["services", "VPN / SQM / DNS", KeyRound],
              ["firewall", "Defense & Firewall", Shield],
              ["diagnostics", "Diagnostics", Terminal],
              ["settings", "Settings & AI", Settings],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`flex items-center gap-1.5 whitespace-nowrap border-b-2 px-3 py-2 text-xs font-medium transition ${
                tab === id
                  ? "border-emerald-400 text-emerald-300"
                  : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              {label}
            </button>
          ))}
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 p-4 md:p-6 space-y-6">
        {tab === "overview" && (
          <>
            {/* Threat Posture Banner */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-gradient-to-r from-slate-900 via-slate-900 to-emerald-950/30 px-5 py-3.5">
              <div className="flex items-center gap-3">
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
                <div>
                  <div className="text-sm font-semibold text-slate-100">
                    {overview?.threat_posture ?? "Initializing Adaptive Engine..."}
                  </div>
                  <div className="text-xs text-slate-400">
                    Autonomy:{" "}
                    <button
                      type="button"
                      onClick={() => setTab("firewall")}
                      title="ObserveOnly = passive monitoring only; Assisted = auto-throttle only, manual quarantine/XDP drop; Autonomous = full auto throttle, quarantine & XDP drop. Click to configure."
                      className="text-emerald-300 font-mono underline decoration-dotted underline-offset-2 hover:text-emerald-200 transition"
                    >
                      {overview?.autonomy_mode ?? "Autonomous"}
                    </button>{" "}
                    • Config Rev #{overview?.config_revision ?? 1} • Uptime {overview?.uptime_secs ?? 0}s
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                {overview?.xdp_native_active && (
                  <span className="rounded-full border border-emerald-400/50 bg-emerald-500/15 px-3 py-1 text-emerald-300 font-semibold">
                    XDP: NATIVE xdpdrv
                  </span>
                )}
                {overview?.cpu_temp_c != null && overview.cpu_temp_c > 0 && (
                  <span className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-slate-300">
                    CPU {overview.cpu_temp_c.toFixed(1)}°C
                  </span>
                )}
                {overview?.wan_rtt_ms !== undefined && overview.wan_rtt_ms > 0 && (
                  <span
                    className={`rounded-full border px-3 py-1 ${
                      (overview.wan_bloat_ms ?? 0) > 4
                        ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                        : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    }`}
                  >
                    WAN RTT {overview.wan_rtt_ms.toFixed(1)} ms ({(overview.wan_bloat_ms ?? 0) >= 0 ? "+" : ""}
                    {(overview.wan_bloat_ms ?? 0).toFixed(1)} ms bloat)
                  </span>
                )}
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-cyan-300">
                  On-Box AI: Malachite-NetSec-3B ({overview?.ai_triage_count ?? 0} triaged)
                </span>
                <button
                  disabled={auditRunning}
                  onClick={async () => {
                    setAuditRunning(true);
                    try {
                      const rep = await api.runLiveAudit();
                      setAuditReport(rep);
                      notify(`Live Appliance Audit complete — Grade ${rep.grade} (${rep.score}/100)`);
                    } catch (e) {
                      notify(`Audit failed: ${String(e)}`);
                    } finally {
                      setAuditRunning(false);
                    }
                  }}
                  className="rounded-full border border-emerald-500/50 bg-emerald-600/20 hover:bg-emerald-600/35 px-3 py-1 text-emerald-200 font-semibold transition disabled:opacity-50"
                >
                  {auditRunning ? "Auditing..." : "Run Live Audit"}
                </button>
              </div>
            </div>

            {auditReport && (
              <div className="rounded-xl border border-emerald-500/40 bg-slate-900/80 p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-emerald-500/20 border border-emerald-400/50 text-xl font-bold text-emerald-300 font-mono">
                      {auditReport.grade}
                    </div>
                    <div>
                      <h3 className="font-semibold text-sm text-slate-100">
                        Live Bare-Metal Appliance Audit — {auditReport.score}/100
                      </h3>
                      <p className="text-xs text-slate-400 font-mono">
                        WAN Avg {auditReport.wan_avg_rtt_ms.toFixed(1)} ms • Jitter {auditReport.wan_jitter_ms.toFixed(2)} ms • Driver {auditReport.hardware.wan_driver}
                      </p>
                    </div>
                  </div>
                  <button
                    onClick={() => setAuditReport(null)}
                    className="text-xs text-slate-400 hover:text-slate-200"
                  >
                    Dismiss
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {auditReport.checks.map((c) => (
                    <div
                      key={c.name}
                      className={`rounded-lg border px-3 py-2 text-xs ${
                        c.ok
                          ? "border-emerald-500/30 bg-emerald-950/30 text-emerald-200"
                          : "border-amber-500/40 bg-amber-950/30 text-amber-200"
                      }`}
                    >
                      <div className="font-semibold">{c.ok ? "✓" : "!"} {c.name}</div>
                      <div className="text-[11px] opacity-85 font-mono mt-0.5">{c.detail}</div>
                    </div>
                  ))}
                </div>

                {auditReport.hardware.cake_tins.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300">
                      Live Linux Kernel CAKE 4-Tin Counters ({auditReport.hardware.cake_wan_iface})
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                      {auditReport.hardware.cake_tins.map((tin) => (
                        <div
                          key={tin.name}
                          className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs font-mono space-y-1"
                        >
                          <div className="text-emerald-300 font-semibold">{tin.name}</div>
                          <div className="text-slate-200">
                            {formatBytes(tin.sent_bytes)} ({tin.sent_packets.toLocaleString()} pkts)
                          </div>
                          <div className="text-[11px] text-slate-400">
                            Peak {(tin.peak_delay_us / 1000).toFixed(2)} ms • Drops {tin.drops} • Cap {tin.threshold_mbps}M
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* KPI Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <KpiCard
                title="Live Throughput"
                value={`${((latestPoint?.rx_mbps ?? 0) + (latestPoint?.tx_mbps ?? 0)).toFixed(1)} Mbps`}
                sub={`RX ${latestPoint?.rx_mbps.toFixed(1) ?? "0.0"} / TX ${latestPoint?.tx_mbps.toFixed(1) ?? "0.0"} Mbps`}
                icon={<Activity className="h-4 w-4 text-emerald-400" />}
              />
              <KpiCard
                title="XDP Edge Inspected"
                value={(overview?.xdp_stats.rx_packets ?? 0).toLocaleString()}
                sub={`${totalXdpDrops.toLocaleString()} packets dropped at XDP`}
                icon={<Cpu className="h-4 w-4 text-cyan-400" />}
              />
              <KpiCard
                title="Monitored Devices"
                value={`${overview?.total_devices ?? 0}`}
                sub={`${overview?.quarantined_devices ?? 0} currently quarantined`}
                icon={<Laptop className="h-4 w-4 text-indigo-400" />}
              />
              <KpiCard
                title="Active Mitigations"
                value={`${overview?.active_mitigations_count ?? 0}`}
                sub={`${telemetry?.threats.length ?? 0} correlated alerts logged`}
                icon={<Flame className="h-4 w-4 text-amber-400" />}
              />
            </div>

            {/* Throughput Chart + L7 DPI App Breakdown */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                <h3 className="font-semibold text-sm text-slate-100 mb-3">
                  Real-Time Dataplane Throughput (60s Window)
                </h3>
                <ThroughputChart points={overview?.throughput_history ?? []} />
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                <h3 className="font-semibold text-sm text-slate-100 mb-3">
                  Live Layer-7 DPI Applications
                </h3>
                <div className="space-y-3">
                  {(overview?.app_breakdown ?? []).map((item) => {
                    const maxBytes = overview?.app_breakdown[0]?.bytes || 1;
                    const pct = Math.max(4, Math.round((item.bytes / maxBytes) * 100));
                    return (
                      <div key={item.app} className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-slate-200 font-medium">{item.app}</span>
                          <span className="text-slate-400 font-mono">
                            {formatBytes(item.bytes)} ({item.flows})
                          </span>
                        </div>
                        <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-cyan-400"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                  {(!overview || overview.app_breakdown.length === 0) && (
                    <p className="text-xs text-slate-500">Waiting for live DPI classification...</p>
                  )}
                </div>
              </div>
            </div>

            {/* Autonomous On-Box AI Triage Feed (Malachite-NetSec-3B) */}
            {(telemetry?.ai_triage_verdicts?.length ?? 0) > 0 && (
              <div className="rounded-xl border border-cyan-500/30 bg-slate-900/70 p-5">
                <div className="flex items-center justify-between mb-3">
                  <div>
                    <h3 className="font-semibold text-sm text-cyan-200">
                      Autonomous On-Box AI Threat Triage (Malachite-NetSec-3B)
                    </h3>
                    <p className="text-xs text-slate-400">
                      High-risk alerts automatically analyzed locally on the router CPU with zero cloud dependency.
                    </p>
                  </div>
                </div>
                <div className="space-y-2">
                  {(telemetry?.ai_triage_verdicts ?? []).slice(0, 6).map((v) => {
                    const vl = v.verdict.toLowerCase();
                    const cleanSummary = v.summary
                      .replace(/\*\*/g, "")
                      .replace(/`/g, "")
                      .trim();
                    const isBenign =
                      vl.includes("benign") ||
                      vl.includes("protected") ||
                      (vl === "triaged" && cleanSummary.toLowerCase().includes("verdict: benign"));
                    const isMalicious =
                      !isBenign &&
                      (vl.includes("malicious") ||
                        vl.includes("critical") ||
                        vl.includes("intrusion") ||
                        vl.includes("confirmed"));
                    const badgeClass = isBenign
                      ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                      : isMalicious
                        ? "bg-rose-500/15 text-rose-300 border border-rose-500/30"
                        : "bg-amber-500/15 text-amber-300 border border-amber-500/30";
                    const actionClass =
                      v.action === "mark_benign"
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        : v.action === "quarantine" || v.action === "xdp_drop"
                          ? "border-rose-500/30 bg-rose-500/10 text-rose-300"
                          : v.action === "throttle"
                            ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                            : "border-cyan-500/30 bg-cyan-500/10 text-cyan-300";
                    return (
                      <div
                        key={`${v.flow_id}-${v.timestamp}`}
                        className="flex items-start justify-between gap-4 rounded-lg border border-slate-800 bg-slate-950/80 px-4 py-2.5 text-xs"
                      >
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2 font-mono">
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${badgeClass}`}
                            >
                              {v.verdict.replace(/_/g, " ")}
                            </span>
                            <span className="text-slate-100">
                              {v.src_ip} → {v.dst_ip}
                            </span>
                            <span className="text-slate-400">
                              ({v.category} • {Math.round(v.score * 100)}%)
                            </span>
                          </div>
                          <div className="text-slate-300 break-words">{cleanSummary}</div>
                        </div>
                        <span
                          className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[11px] ${actionClass}`}
                        >
                          action: {v.action}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Recent Threats with Adaptive Learning Feedback */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <div className="flex items-center justify-between mb-3">
                <div>
                  <h3 className="font-semibold text-sm text-slate-100">
                    Adaptive ML Threats & Automated Defense Feed
                  </h3>
                  <p className="text-xs text-slate-400">
                    Provide feedback to train per-device baselines in real time.
                  </p>
                </div>
              </div>

              {(telemetry?.threats ?? []).length === 0 ? (
                <p className="text-xs text-slate-400 py-4">
                  No high-risk anomalies yet. Use <strong>Simulate Threat</strong> in the header to test DGA DNS, lateral scans, or C2 detection.
                </p>
              ) : (
                <div className="space-y-2">
                  {(telemetry?.threats ?? []).slice(0, 8).map((t) => {
                    const indicator =
                      t.category === "suspicious_tls" && t.dpi.ja4
                        ? t.dpi.ja4
                        : (t.dpi.dns_query ?? t.dpi.sni ?? t.dst_ip);
                    const isIpv4Indicator = /^\d{1,3}(\.\d{1,3}){3}$/.test(indicator);
                    return (
                      <div
                        key={t.flow_id}
                        className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3 text-xs"
                      >
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <ActionBadge action={t.action} />
                            <span className="font-mono text-slate-100">
                              {t.src_ip} → {t.dst_ip}:{t.dst_port}
                            </span>
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                              {t.category}
                            </span>
                            <span className="font-mono text-amber-300 font-semibold">
                              Risk {(t.anomaly_score * 100).toFixed(0)}%
                            </span>
                          </div>
                          <p className="text-slate-400">{t.reasons.join(" • ")}</p>
                        </div>

                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={async () => {
                              await api.submitFeedback(t.src_ip, indicator, "benign");
                              notify(`Learned benign baseline for ${t.src_ip} (${indicator})`);
                            }}
                            className="flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-300 hover:bg-emerald-500/20"
                          >
                            <ThumbsUp className="h-3 w-3" /> Trust (Learn)
                          </button>
                          <button
                            onClick={async () => {
                              await api.submitFeedback(t.src_ip, indicator, "malicious");
                              notify(
                                isIpv4Indicator
                                  ? `Confirmed malicious indicator ${indicator} — XDP block enforced`
                                  : `Confirmed malicious indicator ${indicator}`
                              );
                            }}
                            className="flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-rose-300 hover:bg-rose-500/20"
                          >
                            <ThumbsDown className="h-3 w-3" /> Confirm Threat
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        )}

        {tab === "topology" && (
          <TopologyView
            overview={overview ?? null}
            devices={telemetry?.devices ?? []}
            mitigations={telemetry?.mitigations ?? []}
            onAskAi={(prompt) => {
              setCopilotSeed(prompt);
              setCopilotOpen(true);
            }}
            onNotify={notify}
          />
        )}

        {tab === "qos" && <QosView onNotify={notify} />}

        {tab === "wan" && <WanVlanView onNotify={notify} />}

        {tab === "services" && <ServicesView onNotify={notify} />}

        {tab === "flows" && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="font-semibold text-slate-100">Live Deep Packet Inspection (DPI) Stream</h3>
                <p className="text-xs text-slate-400">
                  Real-time L7 classification with TLS SNI, JA4 fingerprints, DNS Shannon entropy, and ML risk scores.
                </p>
              </div>
              <div className="flex items-center gap-2 w-full sm:w-auto">
                <div className="relative flex-1 sm:w-72">
                  <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
                  <input
                    value={flowQuery}
                    onChange={(e) => setFlowQuery(e.target.value)}
                    placeholder="Filter IP, SNI, DNS, JA4, App..."
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-9 pr-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
                <button
                  onClick={() => {
                    const hdr = "timestamp,src_ip,dst_ip,dst_port,app,category,sni,dns,ja4,bytes_in,bytes_out,risk,action";
                    const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
                    const rows = filteredFlows.map((f) =>
                      [
                        f.timestamp,
                        f.src_ip,
                        f.dst_ip,
                        f.dst_port,
                        f.app_name || f.dpi.app_name,
                        f.category,
                        f.dpi.sni ?? "",
                        f.dpi.dns_query ?? "",
                        f.dpi.ja4 ?? "",
                        f.bytes_in,
                        f.bytes_out,
                        f.anomaly_score.toFixed(2),
                        f.action,
                      ]
                        .map(esc)
                        .join(",")
                    );
                    const blob = new Blob([[hdr, ...rows].join("\n")], { type: "text/csv;charset=utf-8" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `malachite-flows-${Date.now()}.csv`;
                    a.click();
                    window.setTimeout(() => URL.revokeObjectURL(url), 250);
                    notify(`Exported ${filteredFlows.length} flows to CSV`);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 hover:border-emerald-500/40 px-2.5 py-1.5 text-xs text-slate-200 shrink-0"
                  title="Export filtered flows as CSV"
                >
                  <Download className="h-3.5 w-3.5 text-emerald-400" /> CSV
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Source → Destination</th>
                    <th className="py-2 pr-3">L7 App</th>
                    <th className="py-2 pr-3">DPI Metadata (SNI / DNS / JA4)</th>
                    <th className="py-2 pr-3">Volume</th>
                    <th className="py-2 pr-3">Risk</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredFlows.map((f) => (
                    <tr key={f.flow_id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-3 font-mono text-slate-200 whitespace-nowrap">
                        {f.src_ip} → {f.dst_ip}:{f.dst_port}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-200 whitespace-nowrap">{f.app_name}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                        <div className="text-cyan-300">
                          {f.dpi.sni ?? f.dpi.dns_query ?? f.dpi.http_host ?? f.dpi.ssh_banner ?? "—"}
                          {f.dpi.dns_entropy ? ` (H=${f.dpi.dns_entropy})` : ""}
                        </div>
                        {f.dpi.ja4 && <div className="text-slate-500">JA4: {f.dpi.ja4}</div>}
                        {f.dpi.suricata_signature && (
                          <div className="text-rose-400">{f.dpi.suricata_signature}</div>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300 whitespace-nowrap">
                        ↑{formatBytes(f.bytes_out)} / ↓{formatBytes(f.bytes_in)}
                      </td>
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <span
                          className={`font-mono font-semibold ${
                            f.anomaly_score >= 0.8
                              ? "text-rose-400"
                              : f.anomaly_score >= 0.45
                                ? "text-amber-300"
                                : "text-emerald-400"
                          }`}
                        >
                          {(f.anomaly_score * 100).toFixed(0)}%
                        </span>
                      </td>
                      <td className="py-2.5 whitespace-nowrap">
                        <ActionBadge action={f.action} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "devices" && (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {(telemetry?.devices ?? []).map((dev) => {
              const riskPct = Math.round(dev.risk_score * 100);
              return (
                <div
                  key={dev.ip}
                  className={`rounded-xl border p-4 space-y-3 ${
                    dev.quarantined
                      ? "border-amber-500/60 bg-amber-950/15"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-100">{dev.hostname}</div>
                      <div className="text-xs font-mono text-slate-400">
                        {dev.ip} • {dev.vendor}
                      </div>
                    </div>
                    <span className="rounded-full border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] font-mono text-slate-300">
                      {dev.zone}
                    </span>
                  </div>

                  <div className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-slate-400">Adaptive Risk Score</span>
                      <span
                        className={`font-mono font-semibold ${
                          riskPct >= 75
                            ? "text-rose-400"
                            : riskPct >= 45
                              ? "text-amber-300"
                              : "text-emerald-400"
                        }`}
                      >
                        {riskPct}%
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all ${
                          riskPct >= 75
                            ? "bg-rose-500"
                            : riskPct >= 45
                              ? "bg-amber-400"
                              : "bg-emerald-500"
                        }`}
                        style={{ width: `${Math.max(4, riskPct)}%` }}
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-3 gap-2 rounded-lg bg-slate-950/70 p-2.5 text-center text-[11px]">
                    <div>
                      <div className="text-slate-500">Flows</div>
                      <div className="font-mono text-slate-200">{dev.total_flows}</div>
                    </div>
                    <div>
                      <div className="text-slate-500">JA4s Learned</div>
                      <div className="font-mono text-slate-200">{dev.known_ja4s.length}</div>
                    </div>
                    <div>
                      <div className="text-slate-500">Outbound</div>
                      <div className="font-mono text-slate-200">{formatBytes(dev.total_bytes_out)}</div>
                    </div>
                  </div>

                  {dev.recent_reasons.length > 0 && (
                    <div className="rounded-md bg-rose-500/10 border border-rose-500/20 px-2.5 py-1.5 text-[11px] text-rose-200">
                      {dev.recent_reasons[0]}
                    </div>
                  )}

                  <div className="flex items-center gap-2 pt-1">
                    {dev.quarantined ? (
                      <button
                        onClick={async () => {
                          await api.releaseDevice(dev.ip);
                          notify(`Released ${dev.hostname} (${dev.ip}) from quarantine`);
                        }}
                        className="flex-1 flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 py-1.5 text-xs font-medium text-white"
                      >
                        <Unlock className="h-3.5 w-3.5" /> Release
                      </button>
                    ) : (
                      <button
                        onClick={async () => {
                          await api.quarantineDevice(dev.ip, "Operator manual quarantine");
                          notify(`Quarantined ${dev.hostname} (${dev.ip})`);
                        }}
                        className="flex-1 flex items-center justify-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 py-1.5 text-xs font-medium text-amber-300"
                      >
                        <Lock className="h-3.5 w-3.5" /> Quarantine
                      </button>
                    )}
                    <button
                      onClick={() => {
                        setCopilotSeed(`Inspect ${dev.ip}`);
                        setCopilotOpen(true);
                      }}
                      className="rounded-lg border border-slate-700 bg-slate-950 hover:border-emerald-500/40 px-3 py-1.5 text-xs text-slate-300"
                    >
                      Ask AI
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {tab === "wireless" && (
          <WirelessApView
            onAskAi={(prompt) => {
              setCopilotSeed(prompt);
              setCopilotOpen(true);
            }}
            onNotify={notify}
          />
        )}

        {tab === "firewall" && (
          <FirewallView
            mitigations={telemetry?.mitigations ?? []}
            autonomyMode={overview?.autonomy_mode ?? "Autonomous"}
            onNotify={notify}
          />
        )}

        {tab === "diagnostics" && <DiagnosticsView onNotify={notify} />}

        {tab === "settings" && (
          <SettingsView
            onNotify={notify}
            onModulesChanged={(wirelessEnabled) => setWirelessModuleEnabled(wirelessEnabled)}
          />
        )}
      </main>

      <CopilotDrawer
        open={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        initialPrompt={copilotSeed}
        onActionApplied={notify}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        devices={telemetry?.devices ?? []}
        onNavigate={(t) => setTab(t as Tab)}
        onAskAi={(prompt) => {
          setCopilotSeed(prompt);
          setCopilotOpen(true);
        }}
        onTriggerSim={(sc) => void triggerSim(sc)}
        onExportBackup={async () => {
          const snap = await api.exportConfig();
          const blob = new Blob([JSON.stringify(snap, null, 2)], { type: "application/json" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = `malachite-os-backup-rev${String(snap.revision ?? 1)}.json`;
          a.click();
          URL.revokeObjectURL(url);
          notify("Exported full declarative Malachite OS backup (.json)");
        }}
        onLock={() => {
          setLoginPass("");
          setLoginError(null);
          setLocked(true);
        }}
      />

      {locked && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/95 backdrop-blur-md p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setLoginError(null);
              try {
                const res = await api.login(loginUser, loginPass);
                if (res.ok) {
                  setLocked(false);
                  setMustChangePassword(Boolean(res.must_change_password));
                  notify("Signed in to Malachite OS (HMAC-SHA256 HttpOnly session active)");
                }
              } catch (err) {
                const text = String(err);
                if (text.includes("429")) {
                  setLoginError("Too many failed attempts — rate limited for 5 minutes.");
                } else {
                  setLoginError(
                    authEnforced
                      ? "Invalid username or password."
                      : "Invalid credentials (dev-sim default: admin / malachite)"
                  );
                }
              }
            }}
            className="w-full max-w-sm rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl space-y-4"
          >
            <div className="flex items-center gap-3">
              <MalachiteLogo className="h-11 w-11 drop-shadow-[0_0_12px_rgba(16,185,129,0.45)]" />
              <div>
                <h2 className="font-extrabold tracking-tight text-slate-100">MALACHITE OS</h2>
                <p className="text-xs text-emerald-300/80 font-mono">malachiteos.com • Admin Sign-In</p>
              </div>
            </div>
            <div className="space-y-2.5 text-xs">
              <input
                name="username"
                autoComplete="username"
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                placeholder="Username"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              />
              <input
                type="password"
                name="password"
                autoComplete="current-password"
                autoFocus
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                placeholder={authEnforced ? "Admin password" : "Password (dev-sim: malachite)"}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
              />
            </div>
            {authEnforced && (
              <p className="text-[11px] text-slate-400 leading-relaxed">
                First boot? Retrieve the one-time password over SSH:{" "}
                <code className="font-mono text-emerald-300">cat /var/lib/malachite/initial-admin-password.txt</code>
              </p>
            )}
            {loginError && <p className="text-xs text-rose-400">{loginError}</p>}
            <button
              type="submit"
              className="w-full rounded-lg bg-emerald-600 hover:bg-emerald-500 py-2 text-xs font-semibold text-white"
            >
              Unlock Console
            </button>
          </form>
        </div>
      )}

      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-emerald-500/40 bg-slate-900/95 px-4 py-3 text-xs text-emerald-200 shadow-2xl">
          {toast}
        </div>
      )}
    </div>
  );
}

function KpiCard({
  title,
  value,
  sub,
  icon,
}: {
  title: string;
  value: string;
  sub: string;
  icon: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-1.5">
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>{title}</span>
        {icon}
      </div>
      <div className="text-2xl font-bold tracking-tight text-slate-100 font-mono">{value}</div>
      <div className="text-[11px] text-slate-400">{sub}</div>
    </div>
  );
}

function ActionBadge({ action }: { action: string }) {
  const styles: Record<string, string> = {
    none: "bg-slate-800 text-slate-400",
    observe: "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30",
    throttle: "bg-indigo-500/15 text-indigo-300 border border-indigo-500/30",
    quarantine: "bg-amber-500/20 text-amber-300 border border-amber-500/30",
    xdp_drop: "bg-rose-500/20 text-rose-300 border border-rose-500/30",
  };
  const label = action === "none" ? "PASS" : action.replace("_", " ").toUpperCase();
  return (
    <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${styles[action] ?? styles.none}`}>
      {label}
    </span>
  );
}

export default App;
