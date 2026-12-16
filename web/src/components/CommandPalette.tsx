import { useEffect, useMemo, useState } from "react";
import { Command, Download, Laptop, Lock, Network, Search, Shield, Sparkles, Zap } from "lucide-react";
import type { DeviceProfile } from "../types";

export interface PaletteCommand {
  id: string;
  label: string;
  sublabel: string;
  group: string;
  icon: React.ReactNode;
  run: () => void;
}

interface Props {
  open: boolean;
  onClose: () => void;
  devices: DeviceProfile[];
  onNavigate: (tab: string) => void;
  onAskAi: (prompt: string) => void;
  onTriggerSim: (scenario: string) => void;
  onExportBackup: () => void;
  onLock: () => void;
}

export function CommandPalette({
  open,
  onClose,
  devices,
  onNavigate,
  onAskAi,
  onTriggerSim,
  onExportBackup,
  onLock,
}: Props) {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (open) setQuery("");
  }, [open]);

  const commands = useMemo<PaletteCommand[]>(() => {
    const base: PaletteCommand[] = [
      {
        id: "nav-topology",
        label: "Open Live Network Topology Map",
        sublabel: "Interactive eBPF/XDP traffic & threat graph",
        group: "Navigation",
        icon: <Network className="h-4 w-4 text-emerald-400" />,
        run: () => onNavigate("topology"),
      },
      {
        id: "nav-qos",
        label: "Open Real-Time ML Gaming & Voice QoS",
        sublabel: "Ephemeral UDP tick/voice detection, DSCP EF & adaptive CAKE tuning",
        group: "Navigation",
        icon: <Zap className="h-4 w-4 text-emerald-400" />,
        run: () => onNavigate("qos"),
      },
      {
        id: "nav-wan",
        label: "Open Multi-WAN Failover & 802.1Q VLANs",
        sublabel: "Physical WAN/LAN links, ISP profiles & Threat-Intel feeds",
        group: "Navigation",
        icon: <Shield className="h-4 w-4 text-cyan-400" />,
        run: () => onNavigate("wan"),
      },
      {
        id: "nav-services",
        label: "Open WireGuard VPN, SQM CAKE & AI DNS Shield",
        sublabel: "Generate RFC 7748 QR codes & bufferbloat shaping",
        group: "Navigation",
        icon: <Zap className="h-4 w-4 text-amber-400" />,
        run: () => onNavigate("services"),
      },
      {
        id: "nav-settings",
        label: "Open Settings, AI Copilot & Audit Log",
        sublabel: "Configure Tier-2 AI, API keys & Linux hardware",
        group: "Navigation",
        icon: <Command className="h-4 w-4 text-slate-400" />,
        run: () => onNavigate("settings"),
      },
      {
        id: "act-ai",
        label: "Ask Malachite AI: Summarize Security Posture",
        sublabel: "Run scoped threat & mitigation triage",
        group: "Quick Actions",
        icon: <Sparkles className="h-4 w-4 text-emerald-400" />,
        run: () => onAskAi("Summarize live security posture & top anomalies"),
      },
      {
        id: "act-sim-artex",
        label: "Simulate Threat: ARTEX Autonomous AI Intrusion",
        sublabel: "Prompt-Injection + Paramiko SSH Spray + LAN Canary Tripwire",
        group: "Quick Actions",
        icon: <Zap className="h-4 w-4 text-rose-400" />,
        run: () => onTriggerSim("artex_agent"),
      },
      {
        id: "act-sim-scan",
        label: "Simulate Threat: IoT Lateral Port Scan",
        sublabel: "Watch Tier-1 ML auto-quarantine 192.168.30.42",
        group: "Quick Actions",
        icon: <Zap className="h-4 w-4 text-rose-400" />,
        run: () => onTriggerSim("lateral_scan"),
      },
      {
        id: "act-sim-dga",
        label: "Simulate Threat: High-Entropy DGA DNS",
        sublabel: "Trigger AI DGA Auto-Sinkhole & XDP drop",
        group: "Quick Actions",
        icon: <Zap className="h-4 w-4 text-amber-400" />,
        run: () => onTriggerSim("dga_dns"),
      },
      {
        id: "act-export",
        label: "Export Declarative GitOps Appliance Backup (.json)",
        sublabel: "Download full config snapshot",
        group: "Quick Actions",
        icon: <Download className="h-4 w-4 text-cyan-400" />,
        run: onExportBackup,
      },
      {
        id: "act-lock",
        label: "Lock Malachite OS Console",
        sublabel: "Require admin sign-in (default: admin / malachite)",
        group: "Security",
        icon: <Lock className="h-4 w-4 text-rose-400" />,
        run: onLock,
      },
    ];

    const devCmds: PaletteCommand[] = devices.map((d) => ({
      id: `dev-${d.ip}`,
      label: `Inspect ${d.hostname} (${d.ip})`,
      sublabel: `Zone ${d.zone} • Risk ${Math.round(d.risk_score * 100)}% • ${d.known_ja4s.length} JA4s`,
      group: "Endpoints",
      icon: <Laptop className="h-4 w-4 text-indigo-400" />,
      run: () => onAskAi(`Inspect ${d.ip}`),
    }));

    return [...base, ...devCmds];
  }, [devices, onNavigate, onAskAi, onTriggerSim, onExportBackup, onLock]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands.slice(0, 10);
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.sublabel.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q)
    );
  }, [commands, query]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/65 backdrop-blur-sm pt-20 px-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-slate-700/80 bg-slate-950 shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-slate-800 px-4 py-3.5">
          <Search className="h-4 w-4 text-emerald-400" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              if (e.key === "Enter" && filtered[0]) {
                filtered[0].run();
                onClose();
              }
            }}
            placeholder="Jump to view, inspect device IP, run threat sim, or ask AI..."
            className="flex-1 bg-transparent text-sm text-slate-100 placeholder-slate-500 focus:outline-none"
          />
          <kbd className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] font-mono text-slate-400">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.map((cmd) => (
            <button
              key={cmd.id}
              onClick={() => {
                cmd.run();
                onClose();
              }}
              className="w-full flex items-center justify-between gap-3 rounded-lg px-3 py-2.5 text-left hover:bg-emerald-500/10 hover:border-emerald-500/30 transition"
            >
              <div className="flex items-center gap-3 min-w-0">
                {cmd.icon}
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-100 truncate">{cmd.label}</div>
                  <div className="text-[11px] text-slate-400 truncate">{cmd.sublabel}</div>
                </div>
              </div>
              <span className="shrink-0 rounded bg-slate-900 px-2 py-0.5 text-[10px] font-mono text-slate-500">
                {cmd.group}
              </span>
            </button>
          ))}
          {filtered.length === 0 && (
            <div className="py-6 text-center text-xs text-slate-500">
              No matching commands or endpoints.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
