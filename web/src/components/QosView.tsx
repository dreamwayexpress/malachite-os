import { useEffect, useState } from "react";
import { Code2, Gamepad2, Gauge, Headphones, Power, Zap } from "lucide-react";
import { api, formatBytes } from "../api";
import type { QosStatusSnapshot } from "../types";
import { CustomQosRulesPanel } from "./ServicesAdvancedPanels";

export function QosView({ onNotify }: { onNotify: (msg: string) => void }) {
  const [qos, setQos] = useState<QosStatusSnapshot | null>(null);
  const [showDscp, setShowDscp] = useState(false);

  const refresh = async () => {
    try {
      const data = await api.getQosStatus();
      setQos(data);
    } catch (e) {
      onNotify(`Failed to load ML QoS: ${String(e)}`);
    }
  };

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => void refresh(), 2500);
    return () => window.clearInterval(id);
  }, []);

  const tuner = qos?.tuner;

  const handleStressTest = async () => {
    const res = await api.simulateGamingLoad();
    setQos(res);
    onNotify(res.tuner.last_adjustment_reason);
  };

  const handleToggle = async () => {
    if (!tuner) return;
    const res = await api.toggleQosTuner(!tuner.enabled);
    setQos(res);
    onNotify(
      res.tuner.enabled
        ? `Adaptive ML Gaming/Voice QoS ENABLED — Grade ${res.tuner.grade} (${res.tuner.live_rtt_ms} ms)`
        : `Adaptive ML QoS DISABLED — raw bufferbloat exposed (${res.tuner.live_rtt_ms} ms, Grade ${res.tuner.grade})`
    );
  };

  const tinStyle = (tin: string) => {
    switch (tin) {
      case "voice":
        return "border-emerald-500/50 bg-emerald-950/25 text-emerald-300";
      case "video":
        return "border-cyan-500/40 bg-cyan-950/20 text-cyan-300";
      case "best_effort":
        return "border-slate-700 bg-slate-950/70 text-slate-300";
      default:
        return "border-amber-500/35 bg-amber-950/15 text-amber-300";
    }
  };

  const classBadge = (cls: string) => {
    switch (cls) {
      case "competitive_gaming":
        return "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40";
      case "realtime_voice":
        return "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40";
      case "video_conferencing":
        return "bg-indigo-500/20 text-indigo-300 border border-indigo-500/40";
      case "bulk_scavenger":
        return "bg-amber-500/20 text-amber-300 border border-amber-500/40";
      default:
        return "bg-slate-800 text-slate-300";
    }
  };

  return (
    <div className="space-y-6">
      {/* Hero Real-Time Gaming & Voice Latency Cockpit */}
      <div className="rounded-xl border border-emerald-500/35 bg-gradient-to-r from-slate-900 via-emerald-950/25 to-slate-900 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Gamepad2 className="h-5 w-5 text-emerald-400" />
              <Headphones className="h-4 w-4 text-cyan-400" />
              <h2 className="text-lg font-bold text-slate-100">
                Real-Time ML Gaming &amp; Voice Latency Optimizer
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Zero static port rules — classifies ephemeral UDP gaming ticks &amp; 50pps Opus voice in milliseconds, auto-marks DSCP `EF`, demotes bulk downloads to `CS1`, and dynamically tunes CAKE to crush bufferbloat.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => void handleToggle()}
              className={`flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold border transition ${
                tuner?.enabled
                  ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300 hover:bg-rose-500/15 hover:text-rose-300 hover:border-rose-500/40"
                  : "border-rose-500/50 bg-rose-500/20 text-rose-200 hover:bg-emerald-600 hover:text-white"
              }`}
            >
              <Power className="h-3.5 w-3.5" />
              {tuner?.enabled ? "Adaptive ML QoS: ON" : "Adaptive ML QoS: OFF"}
            </button>
            <button
              onClick={() => void handleStressTest()}
              className="flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 px-3.5 py-2 text-xs font-bold text-slate-950 shadow-lg shadow-emerald-500/20"
            >
              <Zap className="h-3.5 w-3.5" /> Simulate 128Hz Gaming + 900Mbps Steam Load
            </button>
          </div>
        </div>

        {/* Latency & Adaptive CAKE KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 text-xs font-mono">
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Live Gaming Ping</div>
            <div
              className={`mt-1 text-xl font-black ${
                (tuner?.live_rtt_ms ?? 0) > 25 ? "text-rose-400" : "text-emerald-300"
              }`}
            >
              {tuner?.live_rtt_ms.toFixed(1) ?? "—"} ms
            </div>
            <div className="text-[10px] text-slate-500">
              Baseline {tuner?.baseline_rtt_ms.toFixed(1) ?? "—"} ms (+{tuner?.bloat_delta_ms.toFixed(1) ?? "0.0"} ms bloat)
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Voice / Game Jitter</div>
            <div
              className={`mt-1 text-xl font-black ${
                (tuner?.gaming_jitter_ms ?? 0) > 3 ? "text-rose-400" : "text-cyan-300"
              }`}
            >
              {tuner?.gaming_jitter_ms.toFixed(2) ?? "—"} ms
            </div>
            <div className="text-[10px] text-slate-500">Target &lt; 1.00 ms</div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Bufferbloat Grade</div>
            <div
              className={`mt-1 text-xl font-black ${
                tuner?.grade === "A+" ? "text-emerald-400" : "text-rose-400"
              }`}
            >
              {tuner?.grade ?? "A+"}
            </div>
            <div className="text-[10px] text-slate-500">
              {tuner?.gaming_boost_active ? "EF Gaming Boost Active" : "Idle"}
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Adaptive CAKE Down</div>
            <div className="mt-1 text-xl font-black text-slate-100">
              {tuner?.effective_down_mbps ?? 1000} <span className="text-xs text-slate-400">Mbps</span>
            </div>
            <div className="text-[10px] text-slate-500">
              Max {tuner?.configured_down_mbps ?? 1000} Mbps
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Adaptive CAKE Up</div>
            <div className="mt-1 text-xl font-black text-slate-100">
              {tuner?.effective_up_mbps ?? 1000} <span className="text-xs text-slate-400">Mbps</span>
            </div>
            <div className="text-[10px] text-slate-500">
              Max {tuner?.configured_up_mbps ?? 1000} Mbps
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/75 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <Gauge className="h-4 w-4 text-emerald-400 shrink-0" />
          <span>{tuner?.last_adjustment_reason ?? "Initializing adaptive controller..."}</span>
        </div>
      </div>

      {/* 4-Tin CAKE diffserv4 Priority Lanes */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {(qos?.tins ?? []).map((t) => (
          <div key={t.tin} className={`rounded-xl border p-4 space-y-2 ${tinStyle(t.tin)}`}>
            <div className="text-xs font-bold">{t.label}</div>
            <div className="text-[11px] font-mono opacity-80">{t.dscp_marks}</div>
            <div className="grid grid-cols-3 gap-2 pt-1 font-mono text-[11px] text-slate-200">
              <div>
                <div className="text-[10px] text-slate-400">Flows</div>
                <div className="font-bold">{t.active_flows}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-400">Volume</div>
                <div className="font-bold">{formatBytes(t.total_bytes)}</div>
              </div>
              <div>
                <div className="text-[10px] text-slate-400">Q-Delay</div>
                <div className="font-bold">{t.avg_delay_ms} ms</div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Real-Time ML-Classified Flows & Dynamic DSCP Ruleset */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-slate-100">
              Real-Time ML-Classified Latency Sessions ({qos?.active_sessions.length ?? 0})
            </h3>
            <p className="text-xs text-slate-400">
              Classified automatically via packet-size distribution, symmetry, and PPS cadence — works on randomized ephemeral UDP ports.
            </p>
          </div>
          <button
            onClick={() => setShowDscp((s) => !s)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-emerald-400 hover:border-emerald-500/40"
          >
            <Code2 className="h-3.5 w-3.5" />
            {showDscp ? "Hide nftables DSCP Mangle" : "View Compiled nftables DSCP"}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Session / App</th>
                <th className="py-2 pr-3">Endpoint</th>
                <th className="py-2 pr-3">ML Traffic Class</th>
                <th className="py-2 pr-3">Cadence / Size</th>
                <th className="py-2 pr-3">DSCP → CAKE Tin</th>
                <th className="py-2 text-right">Volume</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(qos?.active_sessions ?? []).map((s) => (
                <tr key={s.flow_key} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3 font-medium text-slate-100">{s.label}</td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                    {s.src_ip} → {s.dst_ip}:{s.dst_port} ({s.proto})
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-mono font-bold uppercase ${classBadge(
                        s.traffic_class
                      )}`}
                    >
                      {s.traffic_class.replace(/_/g, " ")}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300 whitespace-nowrap">
                    {s.pps} pps • {s.mean_pkt_bytes} B avg
                  </td>
                  <td className="py-2.5 pr-3 font-mono whitespace-nowrap">
                    <span className="text-emerald-300 font-bold">
                      {s.dscp_name} ({s.dscp_value})
                    </span>{" "}
                    <span className="text-slate-500">→</span>{" "}
                    <span className="text-cyan-300 uppercase">{s.cake_tin.replace("_", " ")}</span>
                  </td>
                  <td className="py-2.5 text-right font-mono text-slate-300 whitespace-nowrap">
                    {formatBytes(s.bytes_total)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {showDscp && qos && (
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs font-mono text-emerald-300 overflow-x-auto max-h-80">
            {qos.nft_dscp_ruleset}
          </pre>
        )}
      </div>

      <CustomQosRulesPanel onNotify={onNotify} />
    </div>
  );
}
