import { useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  Code2,
  Copy,
  Download,
  Gauge,
  GlobeLock,
  History,
  KeyRound,
  Plus,
  QrCode,
  RotateCcw,
  Save,
  ToggleLeft,
  ToggleRight,
  Trash2,
} from "lucide-react";
import { api, formatBytes } from "../api";
import { DnsAdvancedPanel, WireGuardServerPanel } from "./ServicesAdvancedPanels";
import type {
  ConfigResponse,
  DnsShieldStatus,
  SqmCakeConfig,
  SqmStatus,
  WireGuardStatus,
} from "../types";

export function ServicesView({ onNotify }: { onNotify: (msg: string) => void }) {
  const [wg, setWg] = useState<WireGuardStatus | null>(null);
  const [peerName, setPeerName] = useState("");
  const [peerAllowed, setPeerAllowed] = useState("0.0.0.0/0, ::/0");
  const [newPeerModal, setNewPeerModal] = useState<{
    name: string;
    conf: string;
    qrDataUrl: string;
  } | null>(null);
  const [showWgConf, setShowWgConf] = useState(false);

  const [sqm, setSqm] = useState<SqmStatus | null>(null);
  const [sqmDraft, setSqmDraft] = useState<SqmCakeConfig | null>(null);
  const [showTc, setShowTc] = useState(false);

  const [dns, setDns] = useState<DnsShieldStatus | null>(null);
  const [blockDomain, setBlockDomain] = useState("");

  const [cfg, setCfg] = useState<ConfigResponse | null>(null);

  const refresh = async () => {
    try {
      const [w, s, d, c] = await Promise.all([
        api.getWireGuard(),
        api.getSqm(),
        api.getDnsShield(),
        api.getConfig(),
      ]);
      setWg(w);
      setSqm(s);
      setSqmDraft(s.config);
      setDns(d);
      setCfg(c);
    } catch (e) {
      onNotify(`Failed to load network services: ${String(e)}`);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const handleAddPeer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!peerName.trim()) return;
    try {
      const res = await api.createWireGuardPeer(peerName.trim(), peerAllowed.trim());
      const qrDataUrl = await QRCode.toDataURL(res.client_config, {
        width: 240,
        margin: 2,
        color: { dark: "#020617", light: "#ffffff" },
      });
      setNewPeerModal({ name: res.peer.name, conf: res.client_config, qrDataUrl });
      setPeerName("");
      onNotify(`Provisioned WireGuard peer "${res.peer.name}" (${res.peer.assigned_ip})`);
      void refresh();
    } catch (err) {
      onNotify(`Failed to provision peer: ${String(err)}`);
    }
  };

  const downloadConf = (name: string, conf: string) => {
    const blob = new Blob([conf], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${name.toLowerCase().replace(/[^a-z0-9-_]/g, "-")}-wg0.conf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSaveSqm = async () => {
    if (!sqmDraft) return;
    try {
      await api.updateSqm(sqmDraft);
      onNotify(`Saved CAKE SQM (${sqmDraft.download_mbps}M↓ / ${sqmDraft.upload_mbps}M↑)`);
      void refresh();
    } catch (e) {
      onNotify(`SQM update failed: ${String(e)}`);
    }
  };

  const toggleDnsFlag = async (
    key: "enabled" | "block_malware_c2" | "block_phishing" | "block_ads_trackers" | "auto_sinkhole_ai_dga"
  ) => {
    if (!dns) return;
    const next = { ...dns.config, [key]: !dns.config[key] };
    await api.updateDnsShield(next);
    onNotify(`Updated DNS Shield setting (${key})`);
    void refresh();
  };

  const handleBlockDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blockDomain.trim()) return;
    await api.addDnsBlock(blockDomain.trim());
    onNotify(`Added ${blockDomain.trim()} to DNS Shield sinkhole`);
    setBlockDomain("");
    void refresh();
  };

  return (
    <div className="space-y-6">
      {/* 1. WireGuard VPN Studio (Pure-Rust RFC 7748 Curve25519 + Scannable QR) */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-emerald-400" />
              Kernel WireGuard VPN Studio (RFC 7748 Curve25519)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              1-click cryptographic peer provisioning with instant scannable QR codes and `.conf` downloads.
            </p>
          </div>
          <button
            onClick={() => setShowWgConf((s) => !s)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-emerald-400 hover:border-emerald-500/40"
          >
            <Code2 className="h-3.5 w-3.5" />
            {showWgConf ? "Hide wg0.conf" : "View Compiled wg0.conf"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400">Server Public Key (wg0)</div>
            <div className="mt-1 font-mono text-[11px] text-cyan-300 truncate">
              {wg?.server_public_key ?? "—"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400">Endpoint / Tunnel Subnet</div>
            <div className="mt-1 font-mono text-slate-100">
              {wg?.endpoint_host}:{wg?.listen_port} • {wg?.address_cidr}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400">Active Peers</div>
            <div className="mt-1 font-mono text-emerald-300 text-sm font-bold">
              {wg?.peers.length ?? 0} Provisioned
            </div>
          </div>
        </div>

        <WireGuardServerPanel wg={wg} onNotify={onNotify} onRefresh={() => void refresh()} />

        <form
          onSubmit={handleAddPeer}
          className="grid grid-cols-1 md:grid-cols-6 gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
        >
          <input
            value={peerName}
            onChange={(e) => setPeerName(e.target.value)}
            placeholder="Peer name (e.g. Chris-iPhone, ThinkPad-Road)"
            className="md:col-span-2 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-100"
          />
          <input
            value={peerAllowed}
            onChange={(e) => setPeerAllowed(e.target.value)}
            placeholder="AllowedIPs (0.0.0.0/0 for full tunnel)"
            className="md:col-span-2 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-slate-100"
          />
          <div className="flex gap-1">
            <button
              type="button"
              onClick={() => setPeerAllowed("0.0.0.0/0, ::/0")}
              className="flex-1 rounded border border-slate-700 bg-slate-900 hover:border-emerald-500/40 px-2 py-1.5 text-[11px] text-slate-300"
              title="Route all traffic through home router"
            >
              Full Tunnel
            </button>
            <button
              type="button"
              onClick={() => setPeerAllowed("192.168.1.0/24, 192.168.10.0/24, 10.66.0.0/24")}
              className="flex-1 rounded border border-slate-700 bg-slate-900 hover:border-emerald-500/40 px-2 py-1.5 text-[11px] text-slate-300"
              title="LAN/Homelab split tunnel only"
            >
              Split LAN
            </button>
          </div>
          <button
            type="submit"
            className="flex items-center justify-center gap-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold px-3 py-1.5"
          >
            <Plus className="h-3.5 w-3.5" /> Generate Key + QR
          </button>
        </form>

        {newPeerModal && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/20 p-4 grid grid-cols-1 md:grid-cols-3 gap-4 items-center">
            <div className="flex flex-col items-center justify-center gap-2">
              <img
                src={newPeerModal.qrDataUrl}
                alt="WireGuard QR"
                className="rounded-xl border-4 border-white shadow-lg w-48 h-48"
              />
              <span className="text-[11px] text-emerald-300 flex items-center gap-1">
                <QrCode className="h-3.5 w-3.5" /> Scan in WireGuard iOS / Android app
              </span>
            </div>
            <div className="md:col-span-2 space-y-2.5">
              <div className="flex items-center justify-between">
                <div className="text-sm font-semibold text-emerald-200">
                  Client Config Ready: {newPeerModal.name}
                </div>
                <button
                  onClick={() => setNewPeerModal(null)}
                  className="text-xs text-slate-400 hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
              <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto">
                {newPeerModal.conf}
              </pre>
              <div className="flex flex-wrap gap-2">
                <button
                  onClick={() => {
                    void navigator.clipboard.writeText(newPeerModal.conf);
                    onNotify("Copied WireGuard client config to clipboard");
                  }}
                  className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:border-emerald-500/40 px-3 py-1.5 text-xs text-slate-200"
                >
                  <Copy className="h-3.5 w-3.5" /> Copy Config
                </button>
                <button
                  onClick={() => downloadConf(newPeerModal.name, newPeerModal.conf)}
                  className="flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white"
                >
                  <Download className="h-3.5 w-3.5" /> Download .conf
                </button>
              </div>
            </div>
          </div>
        )}

        {(wg?.peers.length ?? 0) > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-2">On</th>
                  <th className="py-2 pr-3">Peer</th>
                  <th className="py-2 pr-3">Tunnel IP</th>
                  <th className="py-2 pr-3">Allowed IPs</th>
                  <th className="py-2 pr-3">Live Handshake / Transfer</th>
                  <th className="py-2 text-right">Revoke</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {wg?.peers.map((p) => (
                  <tr key={p.id} className={`hover:bg-slate-800/30 ${!p.enabled ? "opacity-50" : ""}`}>
                    <td className="py-2 pr-2">
                      <button
                        onClick={async () => {
                          await api.updateWireGuardPeer(p.id, { enabled: !p.enabled });
                          onNotify(`${p.enabled ? "Paused" : "Enabled"} WireGuard peer "${p.name}"`);
                          void refresh();
                        }}
                        title={p.enabled ? "Pause peer" : "Enable peer"}
                      >
                        {p.enabled ? (
                          <ToggleRight className="h-5 w-5 text-emerald-400" />
                        ) : (
                          <ToggleLeft className="h-5 w-5 text-slate-500" />
                        )}
                      </button>
                    </td>
                    <td className="py-2 pr-3">
                      <div className="font-medium text-slate-100">{p.name}</div>
                      <div className="font-mono text-[10px] text-slate-500 truncate max-w-[180px]">
                        {p.public_key}
                      </div>
                    </td>
                    <td className="py-2 pr-3 font-mono text-emerald-300">{p.assigned_ip}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300">{p.allowed_ips}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                      {p.live && p.live.latest_handshake > 0 ? (
                        <div>
                          <div className="text-emerald-300">
                            {new Date(p.live.latest_handshake * 1000).toLocaleTimeString()} ({p.live.endpoint})
                          </div>
                          <div>
                            ↓ {formatBytes(p.live.rx_bytes)} / ↑ {formatBytes(p.live.tx_bytes)}
                          </div>
                        </div>
                      ) : (
                        <span className="text-slate-500">No handshake yet</span>
                      )}
                    </td>
                    <td className="py-2 text-right">
                      <button
                        onClick={async () => {
                          await api.deleteWireGuardPeer(p.id);
                          onNotify(`Revoked WireGuard peer "${p.name}"`);
                          void refresh();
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

        {showWgConf && wg && (
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs font-mono text-emerald-300 overflow-x-auto">
            {wg.server_conf}
          </pre>
        )}
      </div>

      {/* 2. Anti-Bufferbloat SQM (Linux tc qdisc cake) + 3. AI DNS Shield */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* SQM CAKE */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="font-semibold text-slate-100 flex items-center gap-2">
                <Gauge className="h-4 w-4 text-cyan-400" />
                Anti-Bufferbloat SQM (Linux CAKE)
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Eliminates latency spikes under heavy load using `tc qdisc cake` per-host fairness.
              </p>
            </div>
            <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-center">
              <div className="text-[9px] uppercase tracking-wider text-emerald-300">Grade</div>
              <div className="text-lg font-black font-mono text-emerald-300">
                {sqm?.bufferbloat_grade ?? "A+"}
              </div>
            </div>
          </div>

          {sqmDraft && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-slate-400">Download Limit (Mbps)</span>
                  <input
                    type="number"
                    value={sqmDraft.download_mbps}
                    onChange={(e) =>
                      setSqmDraft({ ...sqmDraft, download_mbps: Number(e.target.value) || 0 })
                    }
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Upload Limit (Mbps)</span>
                  <input
                    type="number"
                    value={sqmDraft.upload_mbps}
                    onChange={(e) =>
                      setSqmDraft({ ...sqmDraft, upload_mbps: Number(e.target.value) || 0 })
                    }
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">ISP Link Framing</span>
                  <select
                    value={sqmDraft.framing}
                    onChange={(e) =>
                      setSqmDraft({
                        ...sqmDraft,
                        framing: e.target.value as SqmCakeConfig["framing"],
                      })
                    }
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
                  >
                    <option value="fiber_ethernet">Fiber / Ethernet (18B overhead)</option>
                    <option value="docsis">DOCSIS Cable</option>
                    <option value="pppoe_vdsl">PPPoE / VDSL</option>
                    <option value="starlink">Starlink (ACK-filter)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">WAN Interface</span>
                  <input
                    value={sqmDraft.wan_interface}
                    onChange={(e) => setSqmDraft({ ...sqmDraft, wan_interface: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
              </div>

              <div className="flex flex-wrap gap-4">
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={sqmDraft.enabled}
                    onChange={(e) => setSqmDraft({ ...sqmDraft, enabled: e.target.checked })}
                  />
                  Enable CAKE Shaping
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={sqmDraft.per_host_fairness}
                    onChange={(e) =>
                      setSqmDraft({ ...sqmDraft, per_host_fairness: e.target.checked })
                    }
                  />
                  Per-Host Fairness (`dual-dsthost` / `dual-srchost`)
                </label>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  onClick={() => void handleSaveSqm()}
                  className="flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-1.5 font-semibold text-white"
                >
                  <Save className="h-3.5 w-3.5" /> Save SQM Policy
                </button>
                <button
                  onClick={() => setShowTc((s) => !s)}
                  className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-cyan-300"
                >
                  <Code2 className="h-3.5 w-3.5" /> {showTc ? "Hide tc Script" : "View tc Script"}
                </button>
              </div>

              {showTc && sqm && (
                <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-cyan-300 overflow-x-auto">
                  {sqm.tc_script}
                </pre>
              )}
            </div>
          )}
        </div>

        {/* AI DNS Shield & Auto-Sinkhole */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="font-semibold text-slate-100 flex items-center gap-2">
                <GlobeLock className="h-4 w-4 text-emerald-400" />
                Encrypted DNS Shield &amp; AI DGA Sinkhole
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                DNS-over-TLS upstream with real-time AI auto-sinkholing of DGA/tunneling domains.
              </p>
            </div>
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-right font-mono">
              <div className="text-[9px] uppercase text-rose-300">Sinkholed</div>
              <div className="text-base font-bold text-rose-300">
                {dns?.queries_blocked ?? 0} / {dns?.queries_total ?? 0}
              </div>
            </div>
          </div>

          {dns && (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2">
                {(
                  [
                    ["block_malware_c2", "Malware & C2 Feeds"],
                    ["block_phishing", "Phishing Protection"],
                    ["block_ads_trackers", "Ads & Telemetry Trackers"],
                    ["auto_sinkhole_ai_dga", "AI DGA Auto-Sinkhole"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    onClick={() => void toggleDnsFlag(key)}
                    className={`rounded-lg border px-3 py-2 text-left font-medium transition ${
                      dns.config[key]
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                        : "border-slate-800 bg-slate-950 text-slate-500"
                    }`}
                  >
                    {dns.config[key] ? "● " : "○ "}
                    {label}
                  </button>
                ))}
              </div>

              <form onSubmit={handleBlockDomain} className="flex gap-2">
                <input
                  value={blockDomain}
                  onChange={(e) => setBlockDomain(e.target.value)}
                  placeholder="Block domain immediately (e.g. bad-tracker.net)"
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-slate-100"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-rose-600 hover:bg-rose-500 px-3 py-1.5 font-semibold text-white"
                >
                  Sinkhole
                </button>
              </form>

              <div className="space-y-1.5">
                <div className="text-slate-400 font-medium">
                  Live AI Auto-Sinkhole Feed ({dns.sinkholed_feed.length})
                </div>
                <div className="max-h-32 overflow-y-auto space-y-1">
                  {dns.sinkholed_feed.length > 0 ? (
                    dns.sinkholed_feed.map((item, idx) => (
                      <div
                        key={idx}
                        className="flex items-center justify-between rounded bg-slate-950 px-2.5 py-1.5 font-mono text-[11px]"
                      >
                        <span className="text-rose-300 truncate">{item.domain}</span>
                        <span className="text-slate-400 shrink-0 ml-2">{item.reason}</span>
                      </div>
                    ))
                  ) : (
                    <div className="text-slate-500">
                      Trigger "DNS DGA Domain" in the header to watch AI DGA Auto-Sinkhole fire live.
                    </div>
                  )}
                </div>
              </div>

              <DnsAdvancedPanel onNotify={onNotify} onRefresh={() => void refresh()} />
            </div>
          )}
        </div>
      </div>

      {/* 4. Time-Travel Declarative Configuration Snapshots */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <History className="h-4 w-4 text-emerald-400" />
              Time-Travel Configuration Snapshots (Active Rev #{cfg?.revision ?? 1})
            </h3>
            <p className="text-xs text-slate-400">
              Every change creates an immutable revision — jump back to any historical snapshot in 1 click.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Rev</th>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Author</th>
                <th className="py-2 pr-3">Change Message</th>
                <th className="py-2 text-right">Time-Travel</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(cfg?.history ?? []).map((rev) => (
                <tr key={rev.revision} className="hover:bg-slate-800/30">
                  <td className="py-2 pr-3 font-mono font-bold text-emerald-300">#{rev.revision}</td>
                  <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">
                    {new Date(rev.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-2 pr-3 font-mono text-cyan-300">{rev.author}</td>
                  <td className="py-2 pr-3 text-slate-200">{rev.message}</td>
                  <td className="py-2 text-right">
                    {rev.revision === cfg?.revision ? (
                      <span className="rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-mono text-emerald-300">
                        ACTIVE
                      </span>
                    ) : (
                      <button
                        onClick={async () => {
                          const r = await api.restoreRevision(rev.revision);
                          onNotify(`Time-travel restored revision #${r.restored_from} as #${r.new_revision}`);
                          void refresh();
                        }}
                        className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 hover:border-emerald-500/40 px-2 py-0.5 text-[11px] text-slate-200"
                      >
                        <RotateCcw className="h-3 w-3" /> Restore
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
