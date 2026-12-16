import React, { useCallback, useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Database,
  Gauge,
  KeyRound,
  Plus,
  RefreshCw,
  Save,
  Shield,
  ShieldCheck,
  ToggleLeft,
  ToggleRight,
  Trash2,
  Wifi,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  CustomQosRule,
  DeviceAlias,
  DnsHostOverride,
  UnboundStats,
  WireGuardStatus,
} from "../types";

export const WireGuardServerPanel: React.FC<{
  wg: WireGuardStatus | null;
  onNotify: (m: string) => void;
  onRefresh: () => void;
}> = ({ wg, onNotify, onRefresh }) => {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [enabled, setEnabled] = useState(wg?.enabled ?? true);
  const [listenPort, setListenPort] = useState(String(wg?.listen_port ?? 51820));
  const [endpointHost, setEndpointHost] = useState(wg?.endpoint_host ?? "");
  const [dnsServer, setDnsServer] = useState(wg?.dns_server ?? "");
  const [mtu, setMtu] = useState(String(wg?.mtu ?? 1420));

  useEffect(() => {
    if (wg) {
      setEnabled(wg.enabled);
      setListenPort(String(wg.listen_port));
      setEndpointHost(wg.endpoint_host);
      setDnsServer(wg.dns_server);
      setMtu(String(wg.mtu ?? 1420));
    }
  }, [wg]);

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between px-3.5 py-2.5 text-xs font-semibold text-emerald-400 hover:text-emerald-300"
      >
        <span className="flex items-center gap-1.5">
          {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          <Wifi className="h-3.5 w-3.5" />
          Server Settings, MTU &amp; Key Rotation
        </span>
        <span className="font-mono text-[11px] text-slate-400">
          {enabled ? "ENABLED" : "DISABLED"} • UDP/{listenPort} • MTU {mtu}
        </span>
      </button>

      {open && (
        <div className="border-t border-slate-800 p-3.5 space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
            <label className="flex items-center gap-2 rounded border border-slate-800 bg-slate-900 px-3 py-1.5 text-slate-200">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="rounded border-slate-600 bg-slate-950"
              />
              Enable wg0 Server
            </label>
            <input
              type="number"
              value={listenPort}
              onChange={(e) => setListenPort(e.target.value)}
              placeholder="Listen port (51820)"
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
            <input
              value={endpointHost}
              onChange={(e) => setEndpointHost(e.target.value)}
              placeholder="Endpoint host / DDNS"
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
            <input
              value={dnsServer}
              onChange={(e) => setDnsServer(e.target.value)}
              placeholder="Client DNS (192.168.1.1)"
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
            <input
              type="number"
              value={mtu}
              onChange={(e) => setMtu(e.target.value)}
              placeholder="MTU (1420)"
              className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={saving}
              onClick={async () => {
                setSaving(true);
                try {
                  await api.updateWireGuardSettings({
                    enabled,
                    listen_port: Number(listenPort) || 51820,
                    endpoint_host: endpointHost.trim(),
                    dns_server: dnsServer.trim(),
                    mtu: Number(mtu) || 1420,
                  });
                  onNotify("Saved WireGuard server settings");
                  onRefresh();
                } catch (e) {
                  onNotify(`WG save failed: ${String(e)}`);
                } finally {
                  setSaving(false);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" /> {saving ? "Saving..." : "Save WG Settings"}
            </button>
            <button
              type="button"
              disabled={rotating}
              onClick={async () => {
                if (!window.confirm("Rotate WireGuard Curve25519 server keypair? Existing peers must update their server PublicKey.")) {
                  return;
                }
                setRotating(true);
                try {
                  await api.updateWireGuardSettings({ rotate_keys: true });
                  onNotify("Rotated WireGuard Curve25519 server keypair");
                  onRefresh();
                } catch (e) {
                  onNotify(`Key rotation failed: ${String(e)}`);
                } finally {
                  setRotating(false);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 px-3 py-1.5 font-medium text-amber-200 disabled:opacity-50"
            >
              <KeyRound className="h-3.5 w-3.5" /> {rotating ? "Rotating..." : "Rotate Server Keypair"}
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

export const DnsAdvancedPanel: React.FC<{
  onNotify: (m: string) => void;
  onRefresh?: () => void;
}> = ({ onNotify, onRefresh }) => {
  const [overrides, setOverrides] = useState<DnsHostOverride[]>([]);
  const [blocked, setBlocked] = useState<string[]>([]);
  const [allowed, setAllowed] = useState<string[]>([]);
  const [stats, setStats] = useState<UnboundStats | null>(null);
  const [flushing, setFlushing] = useState(false);

  const [ovHost, setOvHost] = useState("");
  const [ovIp, setOvIp] = useState("192.168.1.");
  const [ovComment, setOvComment] = useState("");
  const [allowInput, setAllowInput] = useState("");

  const load = useCallback(async () => {
    try {
      const [ov, st] = await Promise.all([api.getDnsOverrides(), api.getUnboundStats()]);
      setOverrides(ov.overrides ?? []);
      setBlocked(ov.blocked ?? []);
      setAllowed(ov.allowed ?? []);
      setStats(st);
    } catch {
      // ignore initial load hiccup
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-4 pt-3 border-t border-slate-800">
      {/* Unbound Live Cache Stats + Flush */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-400">
            <Database className="h-3.5 w-3.5" /> Unbound Resolver
          </span>
          {stats?.available ? (
            <>
              <span className="font-mono text-slate-300">
                Queries: <strong className="text-white">{stats.queries.toLocaleString()}</strong>
              </span>
              <span className="font-mono text-emerald-300">
                Cache Hit: <strong>{stats.hit_ratio_pct.toFixed(1)}%</strong>
              </span>
              <span className="font-mono text-cyan-300">
                Avg Recursion: <strong>{stats.avg_recursion_ms.toFixed(1)} ms</strong>
              </span>
            </>
          ) : (
            <span className="text-slate-500">unbound-control stats unavailable in dev mode</span>
          )}
        </div>
        <button
          type="button"
          disabled={flushing}
          onClick={async () => {
            setFlushing(true);
            try {
              const r = await api.flushUnboundCache();
              onNotify(r.ok ? "Flushed Unbound DNS cache" : `Flush: ${r.message}`);
              void load();
            } catch (e) {
              onNotify(`Flush error: ${String(e)}`);
            } finally {
              setFlushing(false);
            }
          }}
          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 hover:border-emerald-500/40 px-2.5 py-1 text-slate-200"
        >
          <RefreshCw className={`h-3 w-3 ${flushing ? "animate-spin" : ""}`} /> Flush DNS Cache
        </button>
      </div>

      {/* Local DNS Host Overrides (*.lan) */}
      <div className="space-y-2">
        <div className="text-xs font-semibold text-slate-200">
          Local DNS Host Overrides (<code>*.lan</code> / Homelab Services)
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-xs">
          <input
            value={ovHost}
            onChange={(e) => setOvHost(e.target.value)}
            placeholder="nas.lan"
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            value={ovIp}
            onChange={(e) => setOvIp(e.target.value)}
            placeholder="192.168.1.50"
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            value={ovComment}
            onChange={(e) => setOvComment(e.target.value)}
            placeholder="Comment (optional)"
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <button
            type="button"
            onClick={async () => {
              if (!ovHost.trim() || !ovIp.trim()) return;
              try {
                const res = await api.upsertDnsOverride({
                  id: "",
                  hostname: ovHost.trim(),
                  ip: ovIp.trim(),
                  comment: ovComment.trim(),
                });
                setOverrides(res.overrides ?? []);
                setOvHost("");
                setOvComment("");
                onNotify(`Saved local DNS override ${ovHost.trim()} → ${ovIp.trim()}`);
                onRefresh?.();
              } catch (e) {
                onNotify(`DNS override failed: ${String(e)}`);
              }
            }}
            className="inline-flex items-center justify-center gap-1 rounded bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white"
          >
            <Plus className="h-3.5 w-3.5" /> Add Record
          </button>
        </div>
        {overrides.length > 0 && (
          <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/60 text-xs">
            {overrides.map((o) => (
              <div key={o.id} className="flex items-center justify-between px-3 py-1.5">
                <div className="font-mono">
                  <span className="text-emerald-300">{o.hostname}</span>
                  <span className="text-slate-500 mx-2">→</span>
                  <span className="text-cyan-300">{o.ip}</span>
                  {o.comment && <span className="ml-2 font-sans text-slate-500">({o.comment})</span>}
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    if (!window.confirm(`Remove local DNS override ${o.hostname} -> ${o.ip}?`)) return;
                    try {
                      const res = await api.deleteDnsOverride(o.id);
                      setOverrides(res.overrides ?? []);
                      onNotify(`Removed DNS record ${o.hostname}`);
                    } catch (e) {
                      onNotify(`Delete failed: ${String(e)}`);
                    }
                  }}
                  className="rounded p-1 text-slate-400 hover:text-rose-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Blocklist chips (removable) + Allowlist (add/remove) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
          <div className="font-semibold text-rose-300 flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5" /> Custom Blocked Domains ({blocked.length})
          </div>
          <div className="flex flex-wrap gap-1.5">
            {blocked.length === 0 && <span className="text-slate-500">None</span>}
            {blocked.map((dom) => (
              <span
                key={dom}
                className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-950/40 px-2 py-0.5 font-mono text-[11px] text-rose-200"
              >
                {dom}
                <button
                  type="button"
                  onClick={async () => {
                    await api.removeDnsBlock(dom);
                    setBlocked((prev) => prev.filter((d) => d !== dom));
                    onNotify(`Unblocked ${dom}`);
                    onRefresh?.();
                  }}
                  className="hover:text-white"
                  title="Remove from blocklist"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
          <div className="font-semibold text-emerald-300 flex items-center gap-1.5">
            <ShieldCheck className="h-3.5 w-3.5" /> DNS Allowlist / Whitelist ({allowed.length})
          </div>
          <div className="flex gap-1.5">
            <input
              value={allowInput}
              onChange={(e) => setAllowInput(e.target.value)}
              placeholder="domain to bypass blocklists"
              className="flex-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-slate-100"
            />
            <button
              type="button"
              onClick={async () => {
                const dom = allowInput.trim();
                if (!dom) return;
                try {
                  const res = await api.addDnsAllow(dom);
                  setAllowed(res.dns_shield.custom_allowed_domains ?? []);
                  setAllowInput("");
                  onNotify(`Allowlisted ${dom}`);
                  onRefresh?.();
                } catch (e) {
                  onNotify(`Allowlist error: ${String(e)}`);
                }
              }}
              className="rounded bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1 font-medium text-white"
            >
              Allow
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {allowed.map((dom) => (
              <span
                key={dom}
                className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-950/40 px-2 py-0.5 font-mono text-[11px] text-emerald-200"
              >
                {dom}
                <button
                  type="button"
                  onClick={async () => {
                    await api.removeDnsAllow(dom);
                    setAllowed((prev) => prev.filter((d) => d !== dom));
                    onNotify(`Removed ${dom} from allowlist`);
                    onRefresh?.();
                  }}
                  className="hover:text-white"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

export const CustomQosRulesPanel: React.FC<{ onNotify: (m: string) => void }> = ({ onNotify }) => {
  const [rules, setRules] = useState<CustomQosRule[]>([]);
  const [pins, setPins] = useState<DeviceAlias[]>([]);
  const [name, setName] = useState("");
  const [proto, setProto] = useState<CustomQosRule["proto"]>("udp");
  const [dstPort, setDstPort] = useState("");
  const [srcIp, setSrcIp] = useState("");
  const [dscp, setDscp] = useState<CustomQosRule["dscp"]>("EF");

  const load = useCallback(async () => {
    try {
      const r = await api.listQosRules();
      setRules(r.rules ?? []);
      setPins(r.device_pins ?? []);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="font-semibold text-slate-100 flex items-center gap-2 text-sm">
            <Gauge className="h-4 w-4 text-emerald-400" />
            Custom DSCP Port &amp; Device Priority Rules (Compiled to nftables Mangle)
          </h3>
          <p className="text-xs text-slate-400">
            Pin specific game ports, VoIP servers, or LAN devices directly to CAKE tins (`EF` Voice, `CS4` Gaming/Video, `AF21` Priority, `CS1` Bulk).
          </p>
        </div>
      </div>

      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (!name.trim()) return;
          try {
            const res = await api.upsertQosRule({
              id: "",
              name: name.trim(),
              enabled: true,
              proto,
              dst_port: dstPort.trim() || null,
              src_ip: srcIp.trim() || null,
              dscp,
            });
            setRules(res.rules ?? []);
            setName("");
            setDstPort("");
            setSrcIp("");
            onNotify(`Added custom QoS DSCP rule (${dscp})`);
          } catch (err) {
            onNotify(`QoS rule failed: ${String(err)}`);
          }
        }}
        className="grid grid-cols-1 sm:grid-cols-6 gap-2 text-xs"
      >
        <input
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Rule name (e.g. Valorant UDP)"
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
        />
        <select
          value={proto}
          onChange={(e) => setProto(e.target.value as CustomQosRule["proto"])}
          className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
        >
          <option value="udp">UDP</option>
          <option value="tcp">TCP</option>
          <option value="tcp+udp">TCP+UDP</option>
        </select>
        <input
          value={dstPort}
          onChange={(e) => setDstPort(e.target.value)}
          placeholder="Dst Port (e.g. 27015 or 7000-8000)"
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
        />
        <input
          value={srcIp}
          onChange={(e) => setSrcIp(e.target.value)}
          placeholder="Src LAN IP (opt)"
          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
        />
        <select
          value={dscp}
          onChange={(e) => setDscp(e.target.value as CustomQosRule["dscp"])}
          className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-emerald-300"
        >
          <option value="EF">EF (Tin 3 Voice/RT)</option>
          <option value="CS4">CS4 (Tin 2 Video/Game)</option>
          <option value="AF21">AF21 (Priority)</option>
          <option value="CS1">CS1 (Tin 0 Bulk)</option>
        </select>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1 rounded bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white"
        >
          <Plus className="h-3.5 w-3.5" /> Add QoS Rule
        </button>
      </form>

      {rules.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-1.5 pr-2">On</th>
                <th className="py-1.5 pr-3">Rule</th>
                <th className="py-1.5 pr-3">Match</th>
                <th className="py-1.5 pr-3">DSCP Mark</th>
                <th className="py-1.5 text-right">Delete</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {rules.map((r) => (
                <tr key={r.id} className={!r.enabled ? "opacity-50" : ""}>
                  <td className="py-1.5 pr-2">
                    <button
                      onClick={async () => {
                        try {
                          const res = await api.upsertQosRule({ ...r, enabled: !r.enabled });
                          setRules(res.rules ?? []);
                        } catch (err) {
                          onNotify(`QoS toggle failed: ${String(err)}`);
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
                  <td className="py-1.5 pr-3 font-medium text-slate-100">{r.name}</td>
                  <td className="py-1.5 pr-3 font-mono text-slate-300">
                    {r.proto.toUpperCase()}
                    {r.dst_port ? `:${r.dst_port}` : ""}
                    {r.src_ip ? ` from ${r.src_ip}` : ""}
                  </td>
                  <td className="py-1.5 pr-3 font-mono text-emerald-300 font-semibold">{r.dscp}</td>
                  <td className="py-1.5 text-right">
                    <button
                      onClick={async () => {
                        if (!window.confirm(`Delete QoS rule "${r.name}"?`)) return;
                        try {
                          const res = await api.deleteQosRule(r.id);
                          setRules(res.rules ?? []);
                          onNotify(`Deleted QoS rule "${r.name}"`);
                        } catch (err) {
                          onNotify(`Delete failed: ${String(err)}`);
                        }
                      }}
                      className="rounded p-1 text-slate-400 hover:text-rose-400"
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

      {pins.length > 0 && (
        <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-400">Pinned Devices (from Topology):</span>
          {pins.map((p) => (
            <span
              key={p.ip}
              className="rounded-full border border-emerald-500/30 bg-emerald-950/40 px-2.5 py-0.5 font-mono text-[11px] text-emerald-200"
            >
              {p.name} ({p.ip}) {p.qos_dscp ? `• ${p.qos_dscp}` : ""}
              {p.bandwidth_limit_mbps ? ` • ≤${p.bandwidth_limit_mbps}Mbps` : ""}
            </span>
          ))}
        </div>
      )}
    </div>
  );
};
