import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowRightLeft,
  Loader2,
  Network,
  Play,
  Power,
  RefreshCw,
  Search,
  Terminal,
} from "lucide-react";
import { api, formatBytes } from "../api";
import type { ArpEntry, ConntrackEntry } from "../types";

interface DiagnosticsViewProps {
  onNotify: (msg: string) => void;
}

type SubTab = "network" | "arp-wol" | "conntrack";

const cardCls =
  "bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex flex-col gap-3";
const inputCls =
  "bg-slate-950/80 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-200 placeholder-slate-500 outline-none focus:border-emerald-500/60";
const selectCls =
  "bg-slate-950/80 border border-slate-700 rounded-lg px-2 py-1.5 text-sm text-slate-200 outline-none focus:border-emerald-500/60 cursor-pointer";
const btnPrimary =
  "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors disabled:opacity-50";
const terminalCls =
  "bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-300 overflow-auto max-h-64 min-h-[5rem] whitespace-pre-wrap leading-relaxed";

export const DiagnosticsView: React.FC<DiagnosticsViewProps> = ({ onNotify }) => {
  const [subTab, setSubTab] = useState<SubTab>("network");

  // Network tools state
  const [pingTarget, setPingTarget] = useState("1.1.1.1");
  const [pingCount, setPingCount] = useState(4);
  const [pingLoading, setPingLoading] = useState(false);
  const [pingRes, setPingRes] = useState<{
    ok: boolean;
    exit_code: number | null;
    output: string;
    duration_ms: number;
  } | null>(null);

  const [traceTarget, setTraceTarget] = useState("1.1.1.1");
  const [traceHops, setTraceHops] = useState(15);
  const [traceLoading, setTraceLoading] = useState(false);
  const [traceRes, setTraceRes] = useState<{
    ok: boolean;
    exit_code: number | null;
    output: string;
    duration_ms: number;
  } | null>(null);

  const [dnsHost, setDnsHost] = useState("malachiteos.com");
  const [dnsRtype, setDnsRtype] = useState("A");
  const [dnsServer, setDnsServer] = useState("127.0.0.1");
  const [dnsLoading, setDnsLoading] = useState(false);
  const [dnsRes, setDnsRes] = useState<{
    ok: boolean;
    output: string;
    resolved_ips: string[];
  } | null>(null);

  // ARP + WoL state
  const [arpEntries, setArpEntries] = useState<ArpEntry[]>([]);
  const [arpFilter, setArpFilter] = useState("");
  const [arpLoading, setArpLoading] = useState(false);
  const [wolMac, setWolMac] = useState("");
  const [wolBcast, setWolBcast] = useState("");
  const [wakingMac, setWakingMac] = useState<string | null>(null);

  // Conntrack state
  const [ctEntries, setCtEntries] = useState<ConntrackEntry[]>([]);
  const [ctTotal, setCtTotal] = useState(0);
  const [ctFilter, setCtFilter] = useState("");
  const [ctLoading, setCtLoading] = useState(false);

  const loadArp = useCallback(async () => {
    setArpLoading(true);
    try {
      const res = await api.diagArp();
      setArpEntries(res.entries ?? []);
    } catch (e) {
      onNotify(`ARP error: ${String(e)}`);
    } finally {
      setArpLoading(false);
    }
  }, [onNotify]);

  const loadConntrack = useCallback(
    async (filterOverride?: string) => {
      setCtLoading(true);
      try {
        const q = (filterOverride ?? ctFilter).trim() || undefined;
        const res = await api.diagConntrack(q, 250);
        setCtEntries(res.entries ?? []);
        setCtTotal(res.total ?? 0);
      } catch (e) {
        onNotify(`Conntrack error: ${String(e)}`);
      } finally {
        setCtLoading(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [onNotify]
  );

  useEffect(() => {
    if (subTab === "arp-wol") void loadArp();
    if (subTab === "conntrack") void loadConntrack("");
  }, [subTab, loadArp, loadConntrack]);

  const sendWol = async (mac: string, bcast?: string) => {
    setWakingMac(mac);
    try {
      const res = await api.diagWol(mac, bcast);
      onNotify(`Wake-on-LAN magic packet sent to ${res.mac} (${res.broadcast})`);
    } catch (e) {
      onNotify(`WoL failed: ${String(e)}`);
    } finally {
      setWakingMac(null);
    }
  };

  const filteredArp = arpEntries.filter((e) => {
    const q = arpFilter.trim().toLowerCase();
    if (!q) return true;
    return (
      e.ip.toLowerCase().includes(q) ||
      e.mac.toLowerCase().includes(q) ||
      e.dev.toLowerCase().includes(q) ||
      e.state.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white flex items-center gap-2">
            <Terminal className="h-5 w-5 text-emerald-400" />
            Network Diagnostics &amp; Live Kernel Tables
          </h2>
          <p className="text-xs text-slate-400">
            Zero-shell validated Ping, Traceroute, Unbound DNS probe, ARP neighbor table, Wake-on-LAN, and live NAT conntrack.
          </p>
        </div>
        <div className="flex items-center gap-1.5 rounded-lg bg-slate-900 border border-slate-800 p-1">
          {(
            [
              ["network", "Ping / Trace / DNS", Activity],
              ["arp-wol", "ARP & Wake-on-LAN", Power],
              ["conntrack", "Conntrack Table", ArrowRightLeft],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setSubTab(id)}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                subTab === id
                  ? "bg-emerald-600 text-white"
                  : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
        </div>
      </div>

      {subTab === "network" && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className={cardCls}>
            <div className="flex items-center gap-2 text-emerald-400 text-sm font-semibold">
              <Activity className="h-4 w-4" /> Ping Probe
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                className={`${inputCls} flex-1 min-w-[8rem] font-mono`}
                placeholder="1.1.1.1 or host"
                value={pingTarget}
                onChange={(e) => setPingTarget(e.target.value)}
              />
              <select
                className={selectCls}
                value={pingCount}
                onChange={(e) => setPingCount(Number(e.target.value))}
              >
                {[1, 2, 4, 6].map((n) => (
                  <option key={n} value={n}>
                    {n} pkts
                  </option>
                ))}
              </select>
              <button
                className={btnPrimary}
                disabled={pingLoading || !pingTarget.trim()}
                onClick={async () => {
                  setPingLoading(true);
                  try {
                    setPingRes(await api.diagPing(pingTarget.trim(), pingCount));
                  } catch (e) {
                    onNotify(`Ping error: ${String(e)}`);
                  } finally {
                    setPingLoading(false);
                  }
                }}
              >
                {pingLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                Run
              </button>
            </div>
            {pingRes && (
              <pre className={terminalCls}>
                <span className="text-slate-500">
                  exit={pingRes.exit_code ?? "?"} · {pingRes.duration_ms}ms{"\n"}
                </span>
                {pingRes.output}
              </pre>
            )}
          </div>

          <div className={cardCls}>
            <div className="flex items-center gap-2 text-emerald-400 text-sm font-semibold">
              <Network className="h-4 w-4" /> Traceroute
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                className={`${inputCls} flex-1 min-w-[8rem] font-mono`}
                placeholder="1.1.1.1 or host"
                value={traceTarget}
                onChange={(e) => setTraceTarget(e.target.value)}
              />
              <select
                className={selectCls}
                value={traceHops}
                onChange={(e) => setTraceHops(Number(e.target.value))}
              >
                {[10, 15, 20, 25].map((n) => (
                  <option key={n} value={n}>
                    {n} hops
                  </option>
                ))}
              </select>
              <button
                className={btnPrimary}
                disabled={traceLoading || !traceTarget.trim()}
                onClick={async () => {
                  setTraceLoading(true);
                  try {
                    setTraceRes(await api.diagTraceroute(traceTarget.trim(), traceHops));
                  } catch (e) {
                    onNotify(`Traceroute error: ${String(e)}`);
                  } finally {
                    setTraceLoading(false);
                  }
                }}
              >
                {traceLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                Trace
              </button>
            </div>
            {traceRes && (
              <pre className={terminalCls}>
                <span className="text-slate-500">
                  exit={traceRes.exit_code ?? "?"} · {traceRes.duration_ms}ms{"\n"}
                </span>
                {traceRes.output}
              </pre>
            )}
          </div>

          <div className={cardCls}>
            <div className="flex items-center gap-2 text-emerald-400 text-sm font-semibold">
              <Search className="h-4 w-4" /> DNS Lookup
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                className={`${inputCls} flex-1 min-w-[8rem] font-mono`}
                placeholder="Hostname"
                value={dnsHost}
                onChange={(e) => setDnsHost(e.target.value)}
              />
              <select
                className={selectCls}
                value={dnsRtype}
                onChange={(e) => setDnsRtype(e.target.value)}
              >
                {["A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR", "SOA"].map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                className={`${inputCls} flex-1 min-w-[8rem] font-mono`}
                placeholder="Resolver IP (127.0.0.1)"
                value={dnsServer}
                onChange={(e) => setDnsServer(e.target.value)}
              />
              <button
                className={btnPrimary}
                disabled={dnsLoading || !dnsHost.trim()}
                onClick={async () => {
                  setDnsLoading(true);
                  try {
                    setDnsRes(
                      await api.diagDns(dnsHost.trim(), dnsRtype, dnsServer.trim() || undefined)
                    );
                  } catch (e) {
                    onNotify(`DNS lookup error: ${String(e)}`);
                  } finally {
                    setDnsLoading(false);
                  }
                }}
              >
                {dnsLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                Query
              </button>
            </div>
            {dnsRes && (
              <>
                {dnsRes.resolved_ips.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {dnsRes.resolved_ips.map((ip) => (
                      <span
                        key={ip}
                        className="px-2 py-0.5 rounded bg-emerald-950/70 border border-emerald-500/30 text-emerald-300 text-xs font-mono"
                      >
                        {ip}
                      </span>
                    ))}
                  </div>
                )}
                <pre className={terminalCls}>{dnsRes.output}</pre>
              </>
            )}
          </div>
        </div>
      )}

      {subTab === "arp-wol" && (
        <div className="space-y-4">
          <div className={cardCls}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-semibold text-emerald-400">
                Kernel ARP / Neighbor Table ({filteredArp.length})
              </div>
              <div className="flex items-center gap-2">
                <input
                  className={`${inputCls} w-64`}
                  placeholder="Filter IP, MAC, dev, state..."
                  value={arpFilter}
                  onChange={(e) => setArpFilter(e.target.value)}
                />
                <button
                  onClick={() => void loadArp()}
                  disabled={arpLoading}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-emerald-500/40"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${arpLoading ? "animate-spin" : ""}`} />
                  Refresh
                </button>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">IP Address</th>
                    <th className="py-2 pr-3">MAC Address</th>
                    <th className="py-2 pr-3">Interface</th>
                    <th className="py-2 pr-3">State</th>
                    <th className="py-2 text-right">Wake-on-LAN</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {filteredArp.map((e, i) => (
                    <tr key={`${e.ip}-${e.mac}-${i}`} className="hover:bg-slate-800/30">
                      <td className="py-2 pr-3 text-slate-100">{e.ip}</td>
                      <td className="py-2 pr-3 text-cyan-300">{e.mac}</td>
                      <td className="py-2 pr-3 text-slate-400">{e.dev}</td>
                      <td className="py-2 pr-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] ${
                            e.state.includes("REACHABLE")
                              ? "bg-emerald-950/70 text-emerald-300 border border-emerald-500/30"
                              : "bg-slate-800 text-slate-400"
                          }`}
                        >
                          {e.state || "—"}
                        </span>
                      </td>
                      <td className="py-2 text-right">
                        {e.mac.includes(":") && (
                          <button
                            disabled={wakingMac === e.mac}
                            onClick={() => void sendWol(e.mac)}
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 px-2 py-0.5 text-[11px] font-sans text-emerald-200"
                          >
                            <Power className="h-3 w-3" />
                            {wakingMac === e.mac ? "Sending..." : "Wake"}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {filteredArp.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500 font-sans">
                        No neighbor entries found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className={cardCls}>
            <div className="text-sm font-semibold text-emerald-400 flex items-center gap-2">
              <Power className="h-4 w-4" /> Manual Wake-on-LAN Magic Packet
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                className={`${inputCls} flex-1 min-w-[12rem] font-mono`}
                placeholder="MAC Address (AA:BB:CC:DD:EE:FF)"
                value={wolMac}
                onChange={(e) => setWolMac(e.target.value)}
              />
              <input
                className={`${inputCls} w-52 font-mono`}
                placeholder="Broadcast IP (255.255.255.255)"
                value={wolBcast}
                onChange={(e) => setWolBcast(e.target.value)}
              />
              <button
                className={btnPrimary}
                disabled={!wolMac.trim() || wakingMac !== null}
                onClick={() => void sendWol(wolMac.trim(), wolBcast.trim() || undefined)}
              >
                <Power className="h-3.5 w-3.5" /> Send Magic Packet
              </button>
            </div>
          </div>
        </div>
      )}

      {subTab === "conntrack" && (
        <div className={cardCls}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold text-emerald-400">
              Live Kernel Connection Tracker ({ctEntries.length} shown / {ctTotal} matching)
            </div>
            <div className="flex items-center gap-2">
              <input
                className={`${inputCls} w-64 font-mono`}
                placeholder="Filter IP, port, proto, state..."
                value={ctFilter}
                onChange={(e) => setCtFilter(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && void loadConntrack()}
              />
              <button
                onClick={() => void loadConntrack()}
                disabled={ctLoading}
                className={btnPrimary}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${ctLoading ? "animate-spin" : ""}`} />
                Refresh
              </button>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Proto</th>
                  <th className="py-2 pr-3">State</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Destination</th>
                  <th className="py-2 pr-3">Bytes</th>
                  <th className="py-2 text-right">TTL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {ctEntries.map((c, idx) => (
                  <tr key={`${c.src}:${c.sport}-${c.dst}:${c.dport}-${idx}`} className="hover:bg-slate-800/30">
                    <td className="py-1.5 pr-3 text-cyan-300">{c.proto}</td>
                    <td className="py-1.5 pr-3 text-emerald-300">{c.state}</td>
                    <td className="py-1.5 pr-3 text-slate-200">
                      {c.src}
                      {c.sport ? `:${c.sport}` : ""}
                    </td>
                    <td className="py-1.5 pr-3 text-slate-200">
                      {c.dst}
                      {c.dport ? `:${c.dport}` : ""}
                    </td>
                    <td className="py-1.5 pr-3 text-slate-300">{formatBytes(c.bytes)}</td>
                    <td className="py-1.5 text-right text-slate-400">{c.ttl_secs}s</td>
                  </tr>
                ))}
                {ctEntries.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                      No conntrack entries (requires Linux nf_conntrack on live appliance).
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
