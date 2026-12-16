import { useEffect, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Bot,
  CheckCircle2,
  Code2,
  Crosshair,
  Pencil,
  Plus,
  Shield,
  ShieldAlert,
  ToggleLeft,
  ToggleRight,
  Trash2,
  Zap,
} from "lucide-react";
import { api, formatBytes } from "../api";
import type { ActiveMitigation, AntiArtexStatus, ConfigResponse, FirewallRule } from "../types";
import { PortForwardPanel } from "./PortForwardPanel";

interface Props {
  mitigations: ActiveMitigation[];
  autonomyMode: string;
  onNotify: (msg: string) => void;
}

export function FirewallView({ mitigations, autonomyMode, onNotify }: Props) {
  const [cfg, setCfg] = useState<ConfigResponse | null>(null);
  const [nftables, setNftables] = useState<string>("");
  const [antiArtex, setAntiArtex] = useState<AntiArtexStatus | null>(null);
  const [canaryIp, setCanaryIp] = useState("192.168.20.250");
  const [canaryLabel, setCanaryLabel] = useState("Servers Subnet Decoy");
  const [showNft, setShowNft] = useState(false);
  const [counters, setCounters] = useState<Record<string, { packets: number; bytes: number }>>({});
  const [nftCheckMsg, setNftCheckMsg] = useState<string | null>(null);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);

  const [ruleName, setRuleName] = useState("");
  const [srcZone, setSrcZone] = useState("IoT");
  const [dstZone, setDstZone] = useState("WAN");
  const [dstCidr, setDstCidr] = useState("");
  const [dstPort, setDstPort] = useState("");
  const [proto, setProto] = useState<string>("tcp");
  const [action, setAction] = useState<"accept" | "drop" | "reject">("drop");

  const refresh = async () => {
    try {
      const [c, n, aa, cnt] = await Promise.all([
        api.getConfig(),
        api.getNftables(),
        api.getAntiArtex(),
        api.getFirewallCounters().catch(() => ({ ok: false, counters: {} })),
      ]);
      setCfg(c);
      setNftables(n.ruleset);
      setAntiArtex(aa);
      setCounters(cnt.counters ?? {});
    } catch (e) {
      onNotify(`Failed to load config: ${String(e)}`);
    }
  };

  useEffect(() => {
    void refresh();
  }, [mitigations.length, autonomyMode]);

  const handleAutonomy = async (mode: "observe_only" | "assisted" | "autonomous") => {
    await api.updateAutonomy(mode);
    onNotify(`Defense autonomy mode updated to ${mode}`);
    void refresh();
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim()) return;
    const rule: FirewallRule = {
      id: editingRuleId ?? `rule-ui-${Date.now().toString(36)}`,
      name: ruleName.trim(),
      enabled: true,
      src_zone: srcZone,
      dst_zone: dstZone,
      src_cidr: null,
      dst_cidr: dstCidr.trim() || null,
      proto: dstPort.trim() ? proto : null,
      dst_port: dstPort.trim() || null,
      action,
      log: true,
      comment: editingRuleId ? "Updated via Web UI" : "Added via Web UI",
    };
    try {
      if (editingRuleId) {
        await api.updateFirewallRule(editingRuleId, rule);
        onNotify(`Updated firewall rule "${rule.name}"`);
      } else {
        await api.addFirewallRule(rule);
        onNotify(`Added firewall rule "${rule.name}" (60s commit-confirm)`);
      }
      setEditingRuleId(null);
      setRuleName("");
      setDstCidr("");
      setDstPort("");
      void refresh();
    } catch (err) {
      onNotify(`Rule error: ${String(err)}`);
    }
  };

  const handleMoveRule = async (index: number, delta: -1 | 1) => {
    const rules = [...(cfg?.config.firewall_rules ?? [])];
    const target = index + delta;
    if (target < 0 || target >= rules.length) return;
    [rules[index], rules[target]] = [rules[target], rules[index]];
    try {
      await api.reorderFirewallRules(rules.map((r) => r.id));
      onNotify("Updated firewall rule evaluation order");
      void refresh();
    } catch (err) {
      onNotify(`Reorder failed: ${String(err)}`);
    }
  };

  const policy = cfg?.config.defense_policy;
  const currentMode = policy?.autonomy_mode ?? "autonomous";
  const throttlePct = Math.round((policy?.throttle_threshold ?? 0.65) * 100);
  const quarantinePct = Math.round((policy?.quarantine_threshold ?? 0.8) * 100);
  const xdpDropPct = Math.round((policy?.xdp_drop_threshold ?? 0.92) * 100);
  const ttlMins = Math.round((policy?.default_mitigation_ttl_secs ?? 900) / 60);
  const protectedCount = policy?.protected_ips.length ?? 0;

  const modeCatalog: Record<
    "observe_only" | "assisted" | "autonomous",
    {
      label: string;
      badge: string;
      shortCompare: string;
      summary: string;
      cardClass: string;
      badgeClass: string;
      tiers: Array<{ tier: string; threshold: string; effect: string; active: boolean; capped?: boolean }>;
    }
  > = {
    observe_only: {
      label: "Observe Only",
      badge: "Passive IDS • Zero Auto-Blocking",
      shortCompare: "Logs ML, Suricata & AI triage only. Never auto-throttles, quarantines, or XDP-drops.",
      summary:
        "Passive IDS & monitoring mode. Scores all ML, Suricata, DGA, and kill-chain alerts and runs autonomous on-box AI triage (≥ 86%), but never automatically throttles, quarantines, or installs kernel XDP drops. Manual operator enforcement remains available.",
      cardClass: "border-cyan-500/30 bg-cyan-950/20",
      badgeClass: "border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
      tiers: [
        { tier: "Observe", threshold: "≥ 40%", effect: "Auto-Logged", active: true },
        { tier: "Throttle", threshold: `≥ ${throttlePct}%`, effect: "Alert Only", active: false },
        { tier: "Quarantine", threshold: `≥ ${quarantinePct}%`, effect: "Alert Only", active: false },
        { tier: "XDP Drop", threshold: `≥ ${xdpDropPct}%`, effect: "Alert Only", active: false },
      ],
    },
    assisted: {
      label: "Assisted",
      badge: "Recommended • Human-in-the-Loop",
      shortCompare: "Auto-throttles suspicious flows, but caps Quarantine/XDP Drop until you confirm.",
      summary: `Human-in-the-loop graduated defense (recommended for daily use). Automatically applies Throttle (≥ ${throttlePct}%, ${ttlMins}m TTL) to dampen suspicious flows, but caps higher-severity actions (≥ ${quarantinePct}% / ≥ ${xdpDropPct}%) at Throttle — never auto-quarantines a LAN device or auto-installs a kernel XDP drop without operator approval (Confirm Threat / Quarantine).`,
      cardClass: "border-amber-500/30 bg-amber-950/15",
      badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
      tiers: [
        { tier: "Observe", threshold: "≥ 40%", effect: "Auto-Logged", active: true },
        { tier: "Throttle", threshold: `≥ ${throttlePct}%`, effect: "Auto-Enforced", active: true },
        { tier: "Quarantine", threshold: `≥ ${quarantinePct}%`, effect: "Capped → Throttle", active: false, capped: true },
        { tier: "XDP Drop", threshold: `≥ ${xdpDropPct}%`, effect: "Capped → Throttle", active: false, capped: true },
      ],
    },
    autonomous: {
      label: "Autonomous",
      badge: "Full Automated Enforcement",
      shortCompare: "Auto-throttles, auto-quarantines LAN clients, and auto-installs kernel XDP drops.",
      summary: `Full graduated automated defense across all tiers — auto-Throttles (≥ ${throttlePct}%), auto-Quarantines corroborated LAN devices in nftables (≥ ${quarantinePct}%), and auto-installs wire-speed eBPF/XDP Drops (≥ ${xdpDropPct}%) on external malicious IPs (shared cloud/CDN domains automatically fall back to quarantining only the affected LAN client).`,
      cardClass: "border-rose-500/30 bg-rose-950/15",
      badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
      tiers: [
        { tier: "Observe", threshold: "≥ 40%", effect: "Auto-Logged", active: true },
        { tier: "Throttle", threshold: `≥ ${throttlePct}%`, effect: "Auto-Enforced", active: true },
        { tier: "Quarantine", threshold: `≥ ${quarantinePct}%`, effect: "Auto-Enforced (Corroborated)", active: true },
        { tier: "XDP Drop", threshold: `≥ ${xdpDropPct}%`, effect: "Auto-Enforced (External IP)", active: true },
      ],
    },
  };
  const activeModeInfo = modeCatalog[currentMode];

  return (
    <div className="space-y-6">
      {/* Autonomy Mode Selector */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Shield className="h-4 w-4 text-emerald-400" />
              Graduated Automated Defense Policy
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Controls how Tier-1 Local Adaptive ML enforces XDP Drops, Device Quarantines, and Rate-Limits. Protected management IPs are always exempt.
            </p>
          </div>
          <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-1 text-xs">
            {(
              [
                ["observe_only", "Observe Only"],
                ["assisted", "Assisted"],
                ["autonomous", "Autonomous"],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                onClick={() => handleAutonomy(val)}
                className={`rounded-md px-3 py-1.5 font-medium transition ${
                  currentMode === val
                    ? "bg-emerald-600 text-white shadow"
                    : "text-slate-400 hover:text-slate-100"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Active Mode Explanation & 4-Tier Live Enforcement Grid */}
        <div className={`rounded-lg border p-4 space-y-3 ${activeModeInfo.cardClass}`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-slate-100">
                Active Mode: {activeModeInfo.label}
              </span>
              <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${activeModeInfo.badgeClass}`}>
                {activeModeInfo.badge}
              </span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Mitigation TTL: {ttlMins}m • Protected IPs: {protectedCount}
            </span>
          </div>
          <p className="text-xs text-slate-200 leading-relaxed">{activeModeInfo.summary}</p>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
            {activeModeInfo.tiers.map((t) => (
              <div
                key={t.tier}
                className="rounded-md border border-slate-800/90 bg-slate-950/80 px-3 py-2"
              >
                <div className="flex items-center justify-between font-mono text-[11px] text-slate-400">
                  <span>{t.tier}</span>
                  <span>{t.threshold}</span>
                </div>
                <div
                  className={`mt-1 font-medium ${
                    t.capped
                      ? "text-amber-300"
                      : t.active
                        ? "text-emerald-300"
                        : "text-slate-400"
                  }`}
                >
                  {t.effect}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Quick-Compare Strip (Observe Only vs Assisted vs Autonomous) */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
          {(["observe_only", "assisted", "autonomous"] as const).map((modeKey) => {
            const m = modeCatalog[modeKey];
            const selected = currentMode === modeKey;
            return (
              <button
                key={modeKey}
                type="button"
                onClick={() => handleAutonomy(modeKey)}
                className={`text-left rounded-lg border p-3 transition ${
                  selected
                    ? "border-emerald-500/60 bg-emerald-950/20"
                    : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{m.label}</span>
                  {selected && (
                    <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-mono text-emerald-300">
                      SELECTED
                    </span>
                  )}
                </div>
                <p className="mt-1 text-[11px] text-slate-400 leading-snug">{m.shortCompare}</p>
              </button>
            );
          })}
        </div>

        {/* Safety Guardrails Footer */}
        <div className="text-[11px] text-slate-400 border-t border-slate-800/80 pt-2.5 flex flex-wrap gap-x-3 gap-y-1">
          <span>
            • Single-signal heuristics (<span className="font-mono text-slate-300">C2Beaconing</span>,{" "}
            <span className="font-mono text-slate-300">DnsDga</span>,{" "}
            <span className="font-mono text-slate-300">DataExfiltration</span>,{" "}
            <span className="font-mono text-slate-300">SuspiciousTls</span>) cap at Throttle until corroborated.
          </span>
          <span>• Shared CDNs never trigger LAN-wide XDP drops.</span>
          <span>• Automated mitigations expire after {ttlMins}m (24h sliding cap).</span>
          <span>• {protectedCount} protected management IPs are always exempt.</span>
        </div>
      </div>

      {/* Anti-ARTEX Counter-Agentic Defense Center */}
      <div className="rounded-xl border border-emerald-500/30 bg-gradient-to-br from-slate-900/90 via-slate-900/70 to-emerald-950/25 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-rose-400" />
              Anti-ARTEX Counter-Agentic Defense (Canary Honeypots • Kill-Chain • Prompt-Injection Shield)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Zero-false-positive LAN decoy tarpits, 10-minute multi-stage kill-chain correlation, offensive tool JA4 matching, and wire-level LLM prompt-injection neutralization.
            </p>
          </div>
          <button
            onClick={async () => {
              const res = await api.triggerSimulation("artex_agent");
              onNotify(res.events[res.events.length - 1] ?? "Simulated ARTEX autonomous intrusion");
              void refresh();
            }}
            className="flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 hover:bg-rose-500/25 px-3 py-1.5 text-xs font-semibold text-rose-300"
          >
            <Zap className="h-3.5 w-3.5" /> Simulate ARTEX Attack
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Canary Decoys</div>
            <div className="mt-1 text-lg font-bold text-emerald-300">
              {antiArtex?.canaries.length ?? 0} Active
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Canary Tripwires Hit</div>
            <div className="mt-1 text-lg font-bold text-rose-400">
              {antiArtex?.recent_canary_hits.length ?? 0}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Prompt Injections Blocked</div>
            <div className="mt-1 text-lg font-bold text-amber-300">
              {antiArtex?.prompt_injections_blocked ?? 0}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3">
            <div className="text-slate-400">Offensive Tools Flagged</div>
            <div className="mt-1 text-lg font-bold text-cyan-300">
              {antiArtex?.offensive_tools_flagged ?? 0}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {/* Canary Decoys */}
          <div className="space-y-2.5">
            <div className="font-medium text-slate-200 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
              Active LAN Canary Honeypot Decoys
            </div>
            <div className="space-y-1.5">
              {(antiArtex?.canaries ?? []).map((c) => (
                <div
                  key={c.ip}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2"
                >
                  <div>
                    <div className="font-mono text-emerald-300 font-semibold">
                      {c.ip} <span className="text-slate-300 font-sans font-normal">— {c.label}</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Ports: {c.decoy_ports.join(", ")} • {c.tarpit_enabled ? "TARPIT ON" : "ALERT ONLY"}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full bg-slate-900 border border-slate-700 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                      {c.hit_count} hits
                    </span>
                    <button
                      onClick={async () => {
                        try {
                          await api.deleteCanary(c.ip);
                          onNotify(`Removed canary decoy ${c.ip}`);
                          void refresh();
                        } catch (err) {
                          onNotify(`Delete canary failed: ${String(err)}`);
                        }
                      }}
                      className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                      title="Delete Canary"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!canaryIp.trim()) return;
                await api.upsertCanary({
                  ip: canaryIp.trim(),
                  label: canaryLabel.trim() || "Custom Decoy",
                  decoy_ports: [22, 445, 3389, 8443],
                  tarpit_enabled: true,
                  hit_count: 0,
                });
                onNotify(`Deployed LAN Canary Decoy at ${canaryIp.trim()}`);
                void refresh();
              }}
              className="flex gap-2"
            >
              <input
                value={canaryIp}
                onChange={(e) => setCanaryIp(e.target.value)}
                placeholder="Unused LAN IP"
                className="w-36 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-slate-100"
              />
              <input
                value={canaryLabel}
                onChange={(e) => setCanaryLabel(e.target.value)}
                placeholder="Decoy label"
                className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-100"
              />
              <button
                type="submit"
                className="rounded bg-emerald-600 hover:bg-emerald-500 px-3 py-1 font-semibold text-white"
              >
                + Decoy
              </button>
            </form>
          </div>

          {/* Active Multi-Stage Kill-Chains & Canary Hits */}
          <div className="space-y-2.5">
            <div className="font-medium text-slate-200 flex items-center gap-1.5">
              <Bot className="h-3.5 w-3.5 text-rose-400" />
              Correlated Kill-Chains &amp; Canary Tripwires
            </div>
            {(antiArtex?.active_kill_chains.length ?? 0) === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-slate-500">
                No multi-stage agentic kill chains detected. Click <strong>Simulate ARTEX Attack</strong> to watch Prompt-Injection + Paramiko SSH Spray + Canary Tripwire get crushed in real time.
              </div>
            ) : (
              <div className="space-y-2">
                {antiArtex?.active_kill_chains.map((kc) => (
                  <div
                    key={kc.device_ip}
                    className="rounded-lg border border-rose-500/40 bg-rose-950/20 p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between font-mono">
                      <span className="text-rose-200 font-bold">{kc.device_ip}</span>
                      <span className="text-[10px] text-rose-300">
                        {kc.stages.length} STAGES CORRELATED
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {kc.stages.map((st) => (
                        <span
                          key={st}
                          className="rounded bg-rose-500/20 border border-rose-500/30 px-2 py-0.5 font-mono text-[10px] text-rose-200"
                        >
                          {st}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Active XDP / Automated Mitigations */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <h3 className="font-semibold text-slate-100 mb-3">
          Active eBPF/XDP & Automated Mitigations ({mitigations.length})
        </h3>
        {mitigations.length === 0 ? (
          <p className="text-xs text-slate-400 py-4">
            No active mitigations. Trigger a simulated attack from the top bar to watch XDP auto-defense engage in real time.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Target IP</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Reason</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Hits</th>
                  <th className="py-2 text-right">Revoke</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {mitigations.map((m) => (
                  <tr key={m.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-slate-100">{m.target_ip}</td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 font-medium ${
                          m.action === "xdp_drop"
                            ? "bg-rose-500/20 text-rose-300 border border-rose-500/30"
                            : m.action === "quarantine"
                              ? "bg-amber-500/20 text-amber-300 border border-amber-500/30"
                              : "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                        }`}
                      >
                        {m.action.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300">{m.reason}</td>
                    <td className="py-2.5 pr-3 text-slate-400">
                      {m.automated ? "Tier-1 ML Auto" : "Operator"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{m.hit_count}</td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={async () => {
                          await api.removeMitigation(m.id);
                          onNotify(`Revoked mitigation for ${m.target_ip}`);
                        }}
                        className="rounded p-1 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Declarative Firewall Rules + Add Rule Form */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-slate-100">
              Declarative Firewall Rules (Revision #{cfg?.revision ?? 1})
            </h3>
            <p className="text-xs text-slate-400">
              Compiled atomically into nftables with kernel flowtable fast-path offload.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={async () => {
                try {
                  const res = await api.checkNftables();
                  setNftCheckMsg(`${res.validated ? "VALID" : "INVALID"}: ${res.message}`);
                  onNotify(res.validated ? "nftables dry-run passed" : `nftables check failed: ${res.message}`);
                } catch (err) {
                  setNftCheckMsg(`Error: ${String(err)}`);
                }
              }}
              className="flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20"
            >
              <CheckCircle2 className="h-3.5 w-3.5" /> Dry-Run (nft -c)
            </button>
            <button
              onClick={() => setShowNft((s) => !s)}
              className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-emerald-400 hover:border-emerald-500/40"
            >
              <Code2 className="h-3.5 w-3.5" />
              {showNft ? "Hide Compiled nftables" : "View Compiled nftables"}
            </button>
          </div>
        </div>
        {nftCheckMsg && (
          <div className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono text-cyan-300">
            {nftCheckMsg}
          </div>
        )}

        <form
          onSubmit={handleAddRule}
          className="grid grid-cols-1 md:grid-cols-8 gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
        >
          <input
            value={ruleName}
            onChange={(e) => setRuleName(e.target.value)}
            placeholder="Rule name (e.g. Block External C2)"
            className="md:col-span-2 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
          />
          <select
            value={srcZone}
            onChange={(e) => setSrcZone(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-100"
          >
            <option value="LAN">Src: LAN</option>
            <option value="IoT">Src: IoT</option>
            <option value="VPN">Src: VPN</option>
            <option value="WAN">Src: WAN</option>
          </select>
          <select
            value={dstZone}
            onChange={(e) => setDstZone(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-100"
          >
            <option value="WAN">Dst: WAN</option>
            <option value="LAN">Dst: LAN</option>
            <option value="IoT">Dst: IoT</option>
          </select>
          <input
            value={dstCidr}
            onChange={(e) => setDstCidr(e.target.value)}
            placeholder="Dst CIDR (opt)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100 font-mono"
          />
          <div className="flex gap-1">
            <select
              value={proto}
              onChange={(e) => setProto(e.target.value)}
              className="w-16 rounded border border-slate-700 bg-slate-900 px-1 py-1.5 text-slate-100"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <input
              value={dstPort}
              onChange={(e) => setDstPort(e.target.value)}
              placeholder="Port"
              className="flex-1 min-w-0 rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-100 font-mono"
            />
          </div>
          <div className="md:col-span-2 flex gap-1.5">
            <select
              value={action}
              onChange={(e) => setAction(e.target.value as "accept" | "drop" | "reject")}
              className="w-20 rounded border border-slate-700 bg-slate-900 px-1.5 py-1.5 text-slate-100"
            >
              <option value="drop">DROP</option>
              <option value="accept">ACCEPT</option>
              <option value="reject">REJECT</option>
            </select>
            <button
              type="submit"
              className="flex-1 flex items-center justify-center gap-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-medium px-2.5 py-1.5"
            >
              <Plus className="h-3.5 w-3.5" /> {editingRuleId ? "Update" : "Add"}
            </button>
            {editingRuleId && (
              <button
                type="button"
                onClick={() => {
                  setEditingRuleId(null);
                  setRuleName("");
                  setDstCidr("");
                  setDstPort("");
                }}
                className="rounded border border-slate-700 px-2 text-slate-400 hover:text-white"
              >
                Cancel
              </button>
            )}
          </div>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-2">On</th>
                <th className="py-2 pr-3">Rule</th>
                <th className="py-2 pr-3">Zones</th>
                <th className="py-2 pr-3">Match</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Hits</th>
                <th className="py-2 text-right">Manage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(cfg?.config.firewall_rules ?? []).map((r, idx, arr) => {
                const cnt = counters[r.name];
                return (
                  <tr key={r.id} className={`hover:bg-slate-800/30 ${!r.enabled ? "opacity-50" : ""}`}>
                    <td className="py-2 pr-2">
                      <button
                        onClick={async () => {
                          try {
                            await api.updateFirewallRule(r.id, { ...r, enabled: !r.enabled });
                            onNotify(`${r.enabled ? "Disabled" : "Enabled"} rule "${r.name}"`);
                            void refresh();
                          } catch (err) {
                            onNotify(`Toggle failed: ${String(err)}`);
                          }
                        }}
                      >
                        {r.enabled ? (
                          <ToggleRight className="h-5 w-5 text-emerald-400" />
                        ) : (
                          <ToggleLeft className="h-5 w-5 text-slate-500" />
                        )}
                      </button>
                    </td>
                    <td className="py-2.5 pr-3 font-medium text-slate-100">
                      {r.name}
                      {r.comment && <div className="text-[10px] text-slate-500">{r.comment}</div>}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">
                      {r.src_zone} → {r.dst_zone}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {[r.src_cidr, r.dst_cidr, r.proto && r.dst_port ? `${r.proto}/${r.dst_port}` : null]
                        .filter(Boolean)
                        .join(" • ") || "Any"}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 font-medium ${
                          r.action === "accept"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-rose-500/20 text-rose-300"
                        }`}
                      >
                        {r.action.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                      {cnt ? `${cnt.packets} pkts (${formatBytes(cnt.bytes)})` : "—"}
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap space-x-1">
                      <button
                        disabled={idx === 0}
                        onClick={() => void handleMoveRule(idx, -1)}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-30"
                        title="Move Up"
                      >
                        <ArrowUp className="h-3.5 w-3.5" />
                      </button>
                      <button
                        disabled={idx === arr.length - 1}
                        onClick={() => void handleMoveRule(idx, 1)}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-30"
                        title="Move Down"
                      >
                        <ArrowDown className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => {
                          setEditingRuleId(r.id);
                          setRuleName(r.name);
                          setSrcZone(r.src_zone);
                          setDstZone(r.dst_zone);
                          setDstCidr(r.dst_cidr ?? "");
                          setDstPort(r.dst_port ?? "");
                          setProto(r.proto ?? "tcp");
                          setAction(r.action);
                        }}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-emerald-300"
                        title="Edit Rule"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={async () => {
                          if (!window.confirm(`Delete firewall rule "${r.name}"?`)) return;
                          try {
                            await api.deleteFirewallRule(r.id);
                            onNotify(`Deleted rule "${r.name}"`);
                            void refresh();
                          } catch (err) {
                            onNotify(`Delete failed: ${String(err)}`);
                          }
                        }}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                        title="Delete Rule"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {showNft && (
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs font-mono text-emerald-300 overflow-x-auto max-h-80">
            {nftables}
          </pre>
        )}
      </div>

      {/* Port Forwarding / DNAT */}
      <PortForwardPanel onNotify={onNotify} onChanged={() => void refresh()} />
    </div>
  );
}
