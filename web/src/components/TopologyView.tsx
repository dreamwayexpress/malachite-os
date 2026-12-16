import { useEffect, useMemo, useState } from "react";
import { Lock, Pencil, Save, Search, ShieldAlert, ShieldCheck, Sparkles, Unlock } from "lucide-react";
import { api, formatBytes } from "../api";
import type { ActiveMitigation, DeviceAlias, DeviceProfile, OverviewSnapshot } from "../types";

interface Props {
  overview: OverviewSnapshot | null;
  devices: DeviceProfile[];
  mitigations: ActiveMitigation[];
  onAskAi: (prompt: string) => void;
  onNotify: (msg: string) => void;
}

export function TopologyView({ overview, devices, mitigations, onAskAi, onNotify }: Props) {
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [aliases, setAliases] = useState<Record<string, DeviceAlias>>({});
  const [editOpen, setEditOpen] = useState(false);
  const [editName, setEditName] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [editDscp, setEditDscp] = useState<"" | "EF" | "CS4" | "AF21" | "CS1">("");
  const [editCapMbps, setEditCapMbps] = useState("");

  useEffect(() => {
    void api.listDeviceAliases().then((r) => {
      const m: Record<string, DeviceAlias> = {};
      for (const a of r.aliases ?? []) m[a.ip] = a;
      setAliases(m);
    }).catch(() => {});
  }, []);

  const nonGwDevices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return devices.filter((d) => {
      if (
        d.ip === "192.168.1.1" ||
        d.ip === "192.168.10.1" ||
        d.ip === "192.168.99.1" ||
        d.ip === "127.0.0.1"
      ) {
        return false;
      }
      if (!q) return true;
      const aliasName = aliases[d.ip]?.name ?? "";
      return (
        d.ip.toLowerCase().includes(q) ||
        d.hostname.toLowerCase().includes(q) ||
        aliasName.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        d.zone.toLowerCase().includes(q)
      );
    });
  }, [devices, searchQuery, aliases]);

  const lanDevices = useMemo(
    () =>
      nonGwDevices
        .filter((d) => !d.zone.toLowerCase().includes("iot"))
        .sort((a, b) => b.total_bytes_out + b.total_bytes_in - (a.total_bytes_out + a.total_bytes_in)),
    [nonGwDevices]
  );
  const iotDevices = useMemo(
    () =>
      nonGwDevices
        .filter((d) => d.zone.toLowerCase().includes("iot"))
        .sort((a, b) => b.total_bytes_out + b.total_bytes_in - (a.total_bytes_out + a.total_bytes_in)),
    [nonGwDevices]
  );

  const selected = useMemo(
    () => devices.find((d) => d.ip === selectedIp) ?? nonGwDevices[0] ?? null,
    [devices, nonGwDevices, selectedIp]
  );

  const latest = overview?.throughput_history[overview.throughput_history.length - 1];
  const totalDrops = overview
    ? overview.xdp_stats.dropped_blocklist +
      overview.xdp_stats.dropped_quarantine +
      overview.xdp_stats.dropped_ratelimit
    : 0;
  const xdpBlocks = mitigations.filter((m) => m.action === "xdp_drop");

  // Dynamic non-overlapping layout coordinates (54px vertical pitch per real endpoint card)
  const cardPitch = 54;
  const lanTop = 24;
  const lanHeight = Math.max(120, lanDevices.length * cardPitch + 46);
  const iotTop = lanTop + lanHeight + 18;
  const iotHeight = Math.max(96, iotDevices.length * cardPitch + 46);
  const svgHeight = Math.max(465, iotTop + iotHeight + 24);
  const centerY = Math.round(svgHeight / 2);
  const wanPos = { x: 110, y: centerY };
  const corePos = { x: 350, y: centerY };

  const layoutNodes = useMemo(() => {
    const out: Array<{ dev: DeviceProfile; x: number; y: number; zoneColor: string }> = [];
    lanDevices.forEach((dev, i) => {
      out.push({ dev, x: 675, y: lanTop + 58 + i * cardPitch, zoneColor: "#10b981" });
    });
    iotDevices.forEach((dev, i) => {
      out.push({ dev, x: 675, y: iotTop + 58 + i * cardPitch, zoneColor: "#f59e0b" });
    });
    return out;
  }, [lanDevices, iotDevices, lanTop, iotTop]);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
      {/* Interactive SVG Live Topology Canvas */}
      <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-sm text-slate-100">
              Live eBPF/XDP Network Topology &amp; Threat Map
            </h3>
            <p className="text-xs text-slate-400">
              Click any endpoint node to inspect learned TLS JA4 fingerprints, adaptive risk, or isolate at XDP.
            </p>
          </div>
          <div className="flex items-center gap-3 text-[11px] font-mono">
            <span className="flex items-center gap-1 text-emerald-400">
              <span className="h-2 w-2 rounded-full bg-emerald-400" /> Healthy
            </span>
            <span className="flex items-center gap-1 text-amber-400">
              <span className="h-2 w-2 rounded-full bg-amber-400" /> Quarantined / Guarded
            </span>
            <span className="flex items-center gap-1 text-rose-400">
              <span className="h-2 w-2 rounded-full bg-rose-500" /> High Risk / XDP Drop
            </span>
          </div>
          <div className="relative w-full sm:w-56">
            <Search className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP, name, zone..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 pl-8 pr-2.5 py-1 text-xs text-slate-200 placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>
        </div>

        <svg
          viewBox={`0 0 820 ${svgHeight}`}
          className="w-full rounded-xl border border-slate-800/90 bg-slate-950"
        >
          <defs>
            <radialGradient id="coreGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#10b981" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0" />
            </radialGradient>
            <style>{`
              @keyframes flowDash {
                to { stroke-dashoffset: -24; }
              }
              .flow-anim {
                stroke-dasharray: 6 6;
                animation: flowDash 1.4s linear infinite;
              }
              .flow-blocked {
                stroke-dasharray: 4 4;
              }
            `}</style>
          </defs>

          {/* Subtle grid background */}
          <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
            <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#0f172a" strokeWidth="1" />
          </pattern>
          <rect width="820" height={svgHeight} fill="url(#grid)" />

          {/* Zone Backdrop Boxes */}
          <rect
            x="545"
            y={lanTop}
            width="255"
            height={lanHeight}
            rx="14"
            fill="#022c22"
            fillOpacity="0.22"
            stroke="#065f46"
            strokeOpacity="0.5"
            strokeDasharray="4 4"
          />
          <text x="560" y={lanTop + 20} fill="#34d399" fontSize="10" fontFamily="monospace" fontWeight="700">
            MAIN HIVE LAN • 192.168.1.0/24 ({lanDevices.length})
          </text>
          {lanDevices.length === 0 && (
            <text x="672" y={lanTop + 68} textAnchor="middle" fill="#64748b" fontSize="10" fontFamily="monospace">
              Listening for live LAN hosts...
            </text>
          )}

          <rect
            x="545"
            y={iotTop}
            width="255"
            height={iotHeight}
            rx="14"
            fill="#451a03"
            fillOpacity="0.22"
            stroke="#b45309"
            strokeOpacity="0.55"
            strokeDasharray="4 4"
          />
          <text x="560" y={iotTop + 20} fill="#fbbf24" fontSize="10" fontFamily="monospace" fontWeight="700">
            ISOLATED IoT VLAN 10 • 192.168.10.0/24 ({iotDevices.length})
          </text>
          {iotDevices.length === 0 && (
            <text x="672" y={iotTop + 56} textAnchor="middle" fill="#78716c" fontSize="10" fontFamily="monospace">
              No active IoT clients on VLAN 10
            </text>
          )}

          {/* WAN <-> Core Animated Trunk */}
          <line
            x1={wanPos.x + 56}
            y1={wanPos.y}
            x2={corePos.x - 68}
            y2={corePos.y}
            stroke="#22d3ee"
            strokeWidth="3"
            className="flow-anim"
          />
          <rect x="168" y={centerY - 25} width="112" height="20" rx="6" fill="#0f172a" stroke="#164e63" />
          <text x="224" y={centerY - 12} textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace">
            WAN1 Uplink
          </text>
          <text x="224" y={centerY + 16} textAnchor="middle" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
            ↓{(latest?.rx_mbps ?? 0).toFixed(1)} / ↑{(latest?.tx_mbps ?? 0).toFixed(1)} Mbps
          </text>

          {/* Core <-> Device Links */}
          {layoutNodes.map(({ dev, x, y }) => {
            const isDanger = dev.quarantined || dev.risk_score >= 0.75;
            const isWarn = !isDanger && dev.risk_score >= 0.45;
            const stroke = dev.quarantined
              ? "#f59e0b"
              : isDanger
                ? "#f43f5e"
                : isWarn
                  ? "#fbbf24"
                  : "#10b981";
            const midX = (corePos.x + 68 + (x - 108)) / 2;
            const d = `M ${corePos.x + 68} ${corePos.y} C ${midX} ${corePos.y}, ${midX} ${y}, ${x - 108} ${y}`;
            return (
              <path
                key={`link-${dev.ip}`}
                d={d}
                fill="none"
                stroke={stroke}
                strokeWidth={selected?.ip === dev.ip ? 2.6 : 1.7}
                strokeOpacity={dev.quarantined ? 0.65 : 0.85}
                className={dev.quarantined ? "flow-blocked" : "flow-anim"}
              />
            );
          })}

          {/* WAN Node */}
          <g transform={`translate(${wanPos.x}, ${wanPos.y})`}>
            <circle r="54" fill="#0f172a" stroke="#0e7490" strokeWidth="2" />
            <text y="-10" textAnchor="middle" fill="#22d3ee" fontSize="11" fontWeight="700" fontFamily="monospace">
              WAN UPLINK
            </text>
            <text y="6" textAnchor="middle" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
              Internet / ISP
            </text>
            <text y="24" textAnchor="middle" fill={totalDrops > 0 ? "#fb7185" : "#34d399"} fontSize="9" fontFamily="monospace">
              {totalDrops.toLocaleString()} XDP drops
            </text>
          </g>

          {/* XDP Edge Blocklist Callout under WAN */}
          {xdpBlocks.length > 0 && (
            <g transform="translate(24, 330)">
              <rect width="174" height="74" rx="10" fill="#4c0519" fillOpacity="0.45" stroke="#be123c" />
              <text x="12" y="20" fill="#fda4af" fontSize="9.5" fontFamily="monospace" fontWeight="700">
                XDP EDGE BLOCKED ({xdpBlocks.length})
              </text>
              {xdpBlocks.slice(0, 2).map((b, i) => (
                <text key={b.id} x="12" y={38 + i * 16} fill="#fecdd3" fontSize="9.5" fontFamily="monospace">
                  ✕ {b.target_ip}
                </text>
              ))}
            </g>
          )}

          {/* Malachite OS Core Node */}
          <g transform={`translate(${corePos.x}, ${corePos.y})`}>
            <circle r="86" fill="url(#coreGlow)" />
            <rect
              x="-68"
              y="-56"
              width="136"
              height="112"
              rx="18"
              fill="#020617"
              stroke="#10b981"
              strokeWidth="2.5"
            />
            <text y="-24" textAnchor="middle" fill="#34d399" fontSize="12" fontWeight="800">
              MALACHITE OS
            </text>
            <text y="-7" textAnchor="middle" fill="#cbd5e1" fontSize="9.5" fontFamily="monospace">
              eBPF/XDP + Flowtable
            </text>
            <text y="10" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace">
              Live JA4 / DGA DPI
            </text>
            <rect x="-52" y="20" width="104" height="22" rx="6" fill="#064e3b" />
            <text y="34" textAnchor="middle" fill="#a7f3d0" fontSize="9" fontFamily="monospace" fontWeight="700">
              ML: {overview?.autonomy_mode ?? "Autonomous"}
            </text>
          </g>

          {/* Device Endpoint Nodes */}
          {layoutNodes.map(({ dev, x, y }) => {
            const riskPct = Math.round(dev.risk_score * 100);
            const isSelected = selected?.ip === dev.ip;
            const border = dev.quarantined
              ? "#f59e0b"
              : riskPct >= 75
                ? "#f43f5e"
                : isSelected
                  ? "#34d399"
                  : "#334155";
            const fill = dev.quarantined
              ? "#451a03"
              : isSelected
                ? "#064e3b"
                : "#0f172a";

            return (
              <g
                key={dev.ip}
                transform={`translate(${x}, ${y})`}
                onClick={() => setSelectedIp(dev.ip)}
                className="cursor-pointer"
              >
                <rect
                  x="-108"
                  y="-22"
                  width="216"
                  height="44"
                  rx="10"
                  fill={fill}
                  stroke={border}
                  strokeWidth={isSelected ? 2.2 : 1.3}
                />
                <circle
                  cx="-92"
                  cy="0"
                  r="5"
                  fill={dev.quarantined ? "#fbbf24" : riskPct >= 75 ? "#fb7185" : "#34d399"}
                />
                <text x="-80" y="-4" fill="#f1f5f9" fontSize="10.5" fontWeight="600">
                  {dev.hostname}
                </text>
                <text x="-80" y="11" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                  {dev.ip} • {dev.known_ja4s.length} JA4
                </text>
                <text
                  x="98"
                  y="4"
                  textAnchor="end"
                  fill={dev.quarantined ? "#fbbf24" : riskPct >= 75 ? "#fb7185" : "#34d399"}
                  fontSize="10"
                  fontWeight="700"
                  fontFamily="monospace"
                >
                  {dev.quarantined ? "ISOLATED" : `${riskPct}%`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Live Selected Node Inspector */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 flex flex-col justify-between space-y-4">
        {selected ? (
          <>
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs uppercase tracking-wider text-emerald-400 font-mono">
                    Selected Endpoint
                  </div>
                  <h3 className="text-lg font-bold text-slate-100 mt-0.5">{selected.hostname}</h3>
                  <div className="text-xs font-mono text-slate-400">
                    {selected.ip} • {selected.vendor} • Zone {selected.zone}
                  </div>
                </div>
                {selected.quarantined ? (
                  <ShieldAlert className="h-6 w-6 text-amber-400 shrink-0" />
                ) : (
                  <ShieldCheck className="h-6 w-6 text-emerald-400 shrink-0" />
                )}
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                  <div className="text-slate-500">Adaptive Risk</div>
                  <div className="text-base font-mono font-bold text-slate-100">
                    {Math.round(selected.risk_score * 100)}%
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
                  <div className="text-slate-500">Traffic (↑ / ↓)</div>
                  <div className="text-xs font-mono text-slate-200 mt-1">
                    {formatBytes(selected.total_bytes_out)} / {formatBytes(selected.total_bytes_in)}
                  </div>
                </div>
              </div>

              {selected.recent_reasons.length > 0 && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-3 text-xs text-rose-200 space-y-1">
                  <div className="font-semibold text-rose-300">Active ML Anomaly Reasons</div>
                  {selected.recent_reasons.map((r, i) => (
                    <div key={i}>• {r}</div>
                  ))}
                </div>
              )}

              <div className="space-y-1.5">
                <div className="text-xs font-medium text-slate-300">
                  Learned TLS JA4 Fingerprints ({selected.known_ja4s.length})
                </div>
                <div className="max-h-24 overflow-y-auto space-y-1">
                  {selected.known_ja4s.length > 0 ? (
                    selected.known_ja4s.slice(0, 4).map((ja4) => (
                      <div
                        key={ja4}
                        className="rounded bg-slate-950 px-2 py-1 font-mono text-[10px] text-cyan-300 truncate"
                      >
                        {ja4}
                      </div>
                    ))
                  ) : (
                    <div className="text-xs text-slate-500">Learning baseline fingerprints...</div>
                  )}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-xs font-medium text-slate-300">
                  Baseline Domains ({selected.known_domains.length})
                </div>
                <div className="flex flex-wrap gap-1">
                  {selected.known_domains.slice(0, 6).map((dom) => (
                    <span
                      key={dom}
                      className="rounded-full border border-slate-800 bg-slate-950 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                    >
                      {dom}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-2 pt-2 border-t border-slate-800">
              {editOpen ? (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!editName.trim()) return;
                    try {
                      const res = await api.upsertDeviceAlias(selected.ip, {
                        name: editName.trim(),
                        notes: editNotes.trim(),
                        qos_dscp: editDscp || null,
                        bandwidth_limit_mbps: Number(editCapMbps) > 0 ? Number(editCapMbps) : null,
                      });
                      setAliases((prev) => ({ ...prev, [selected.ip]: res.alias }));
                      setEditOpen(false);
                      onNotify(`Saved device label "${editName.trim()}" (${selected.ip})`);
                    } catch (err) {
                      onNotify(`Rename failed: ${String(err)}`);
                    }
                  }}
                  className="rounded-lg border border-slate-700 bg-slate-950 p-2.5 space-y-2 text-xs"
                >
                  <input
                    required
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    placeholder="Friendly name (e.g. Chris's Workstation)"
                    className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                  />
                  <input
                    value={editNotes}
                    onChange={(e) => setEditNotes(e.target.value)}
                    placeholder="Notes (optional)"
                    className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                  />
                  <div className="grid grid-cols-2 gap-1.5">
                    <select
                      value={editDscp}
                      onChange={(e) =>
                        setEditDscp(e.target.value as "" | "EF" | "CS4" | "AF21" | "CS1")
                      }
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
                    >
                      <option value="">QoS: Auto ML</option>
                      <option value="EF">EF (Voice/Realtime)</option>
                      <option value="CS4">CS4 (Gaming/Video)</option>
                      <option value="AF21">AF21 (Priority)</option>
                      <option value="CS1">CS1 (Bulk)</option>
                    </select>
                    <input
                      type="number"
                      min={0}
                      placeholder="Cap Mbps (opt)"
                      value={editCapMbps}
                      onChange={(e) => setEditCapMbps(e.target.value)}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-slate-100"
                    />
                  </div>
                  <div className="flex gap-1.5">
                    <button
                      type="submit"
                      className="flex-1 inline-flex items-center justify-center gap-1 rounded bg-emerald-600 hover:bg-emerald-500 py-1 font-medium text-white"
                    >
                      <Save className="h-3 w-3" /> Save
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditOpen(false)}
                      className="rounded border border-slate-700 px-2.5 py-1 text-slate-300"
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              ) : (
                <button
                  onClick={() => {
                    const a = aliases[selected.ip];
                    setEditName(a?.name || selected.hostname);
                    setEditNotes(a?.notes || "");
                    setEditDscp(a?.qos_dscp ?? "");
                    setEditCapMbps(a?.bandwidth_limit_mbps ? String(a.bandwidth_limit_mbps) : "");
                    setEditOpen(true);
                  }}
                  className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:border-emerald-500/50 py-1.5 text-xs font-medium text-slate-200"
                >
                  <Pencil className="h-3.5 w-3.5 text-emerald-400" /> Rename / Pin QoS
                </button>
              )}

              {selected.quarantined ? (
                <button
                  onClick={async () => {
                    await api.releaseDevice(selected.ip);
                    onNotify(`Released ${selected.hostname} from XDP quarantine`);
                  }}
                  className="flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 py-2 text-xs font-semibold text-white"
                >
                  <Unlock className="h-3.5 w-3.5" /> Release from XDP Quarantine
                </button>
              ) : (
                <button
                  onClick={async () => {
                    await api.quarantineDevice(selected.ip, "Isolated from Live Topology Map");
                    onNotify(`Quarantined ${selected.hostname} (${selected.ip}) at XDP`);
                  }}
                  className="flex items-center justify-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 hover:bg-amber-500/25 py-2 text-xs font-semibold text-amber-300"
                >
                  <Lock className="h-3.5 w-3.5" /> Quarantine Device at XDP
                </button>
              )}

              <button
                onClick={() => onAskAi(`Inspect ${selected.ip}`)}
                className="flex items-center justify-center gap-1.5 rounded-lg border border-emerald-500/30 bg-slate-950 hover:border-emerald-500 py-2 text-xs font-medium text-emerald-300"
              >
                <Sparkles className="h-3.5 w-3.5" /> Investigate with Malachite AI
              </button>
            </div>
          </>
        ) : (
          <div className="text-xs text-slate-400">Waiting for endpoints...</div>
        )}
      </div>
    </div>
  );
}
