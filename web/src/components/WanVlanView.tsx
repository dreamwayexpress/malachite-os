import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Layers,
  Plus,
  Radar,
  RefreshCw,
  Router,
  Trash2,
  Zap,
} from "lucide-react";
import { api } from "../api";
import type { MultiWanStatus, ThreatIntelStatus, VlanNetwork } from "../types";
import { DhcpRoutesPanel } from "./DhcpRoutesPanel";

export function WanVlanView({ onNotify }: { onNotify: (msg: string) => void }) {
  const [multiWan, setMultiWan] = useState<MultiWanStatus | null>(null);
  const [vlans, setVlans] = useState<VlanNetwork[]>([]);
  const [intel, setIntel] = useState<ThreatIntelStatus | null>(null);
  const [networkd, setNetworkd] = useState<string>("");
  const [showNetworkd, setShowNetworkd] = useState(false);

  const [vlanId, setVlanId] = useState("40");
  const [vlanName, setVlanName] = useState("");
  const [vlanParent, setVlanParent] = useState("br-lan");
  const [vlanCidr, setVlanCidr] = useState("192.168.40.1/24");
  const [vlanIsolate, setVlanIsolate] = useState(true);

  const [ontMode, setOntMode] = useState("dhcp_untagged");
  const [ontVlan, setOntVlan] = useState("");
  const [ontPppoeUser, setOntPppoeUser] = useState("");
  const [ontPppoePass, setOntPppoePass] = useState("");
  const [ontMacClone, setOntMacClone] = useState("");

  const refresh = async () => {
    try {
      const [mw, vs, ti, nd] = await Promise.all([
        api.getMultiWan(),
        api.getVlans(),
        api.getThreatIntel(),
        api.getSystemdNetworkd(),
      ]);
      setMultiWan(mw);
      setVlans(vs);
      setIntel(ti);
      setNetworkd(nd.units);
      const w1 = mw.links.find((l) => l.id === "wan1");
      if (w1?.connection_mode) setOntMode(w1.connection_mode);
      if (w1?.vlan_id) setOntVlan(String(w1.vlan_id));
      if (w1?.pppoe_username) setOntPppoeUser(w1.pppoe_username);
      if (w1?.mac_clone) setOntMacClone(w1.mac_clone);
    } catch (e) {
      onNotify(`Failed to load WAN/VLAN state: ${String(e)}`);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const handleToggleFailover = async () => {
    const res = await api.toggleWan1Outage();
    onNotify(
      res.wan1_outage_simulated
        ? "WAN1 outage simulated — traffic failed over to WAN2!"
        : "WAN1 restored — failed back to primary route!"
    );
    void refresh();
  };

  const handleAddVlan = async (e: React.FormEvent) => {
    e.preventDefault();
    const idNum = Number(vlanId);
    if (!idNum || !vlanName.trim()) return;
    const prefix = vlanCidr.split(".").slice(0, 3).join(".");
    try {
      await api.addVlan({
        id: idNum,
        name: vlanName.trim(),
        parent_interface: vlanParent.trim(),
        zone: vlanName.trim().toUpperCase().replace(/\s+/g, "_"),
        gateway_cidr: vlanCidr.trim(),
        dhcp_start: `${prefix}.50`,
        dhcp_end: `${prefix}.200`,
        isolate_clients: vlanIsolate,
      });
      setVlanName("");
      onNotify(`Created 802.1Q VLAN ${idNum} (${vlanCidr})`);
      void refresh();
    } catch (err) {
      onNotify(`VLAN validation failed: ${String(err)}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* 1. Multi-WAN Active/Failover Health Monitor */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Router className="h-4 w-4 text-emerald-400" />
              Multi-WAN Failover &amp; Link Health
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Active gateway probes across configured physical &amp; VLAN WAN interfaces and LAN bridge ports.
            </p>
          </div>
          <button
            onClick={() => void handleToggleFailover()}
            className={`flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
              multiWan?.wan1_outage_simulated
                ? "bg-emerald-600 hover:bg-emerald-500 text-white"
                : "border border-amber-500/40 bg-amber-500/15 hover:bg-amber-500/25 text-amber-300"
            }`}
          >
            <Zap className="h-3.5 w-3.5" />
            {multiWan?.wan1_outage_simulated
              ? "Restore Primary WAN1"
              : "Simulate WAN1 Outage"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {(multiWan?.links ?? []).map((link) => {
            const isDown = link.status === "down";
            const isActive = link.status === "active" || link.status === "active_failover";
            return (
              <div
                key={link.id}
                className={`rounded-xl border p-4 space-y-3 ${
                  isDown
                    ? "border-rose-500/50 bg-rose-950/20"
                    : isActive
                      ? "border-emerald-500/50 bg-emerald-950/15"
                      : "border-slate-800 bg-slate-950/60"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-100 flex items-center gap-2">
                      {isDown ? (
                        <AlertTriangle className="h-4 w-4 text-rose-400" />
                      ) : (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      )}
                      {link.name}
                    </div>
                    <div className="text-xs font-mono text-slate-400 mt-0.5">
                      {link.interface} • {link.driver_hint}
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-mono uppercase font-bold ${
                      isDown
                        ? "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                        : link.status === "active_failover"
                          ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                          : isActive
                            ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                            : "bg-slate-800 text-slate-300"
                    }`}
                  >
                    {link.status.replace("_", " ")}
                  </span>
                </div>
                <div className="flex items-center justify-end">
                  <button
                    onClick={async () => {
                      try {
                        const r = await api.renewWanDhcp(link.id);
                        onNotify(r.message);
                      } catch (err) {
                        onNotify(`WAN renew failed: ${String(err)}`);
                      }
                    }}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 hover:border-emerald-500/40 px-2 py-0.5 text-[11px] text-slate-300"
                  >
                    <RefreshCw className="h-3 w-3" /> Renew DHCP
                  </button>
                </div>

                <div className="grid grid-cols-4 gap-2 rounded-lg bg-slate-950/80 p-2.5 text-center text-[11px] font-mono">
                  <div>
                    <div className="text-slate-500">Speed</div>
                    <div className="text-cyan-300">{link.speed_label}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">RTT</div>
                    <div className="text-slate-100">{isDown ? "—" : `${link.rtt_ms} ms`}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Jitter</div>
                    <div className="text-slate-100">{isDown ? "—" : `${link.jitter_ms} ms`}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Loss</div>
                    <div className={isDown ? "text-rose-400 font-bold" : "text-emerald-400"}>
                      {link.loss_pct}%
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 1B. WAN1 ISP Connection Profile */}
      <div className="rounded-xl border border-cyan-500/35 bg-gradient-to-r from-slate-900/90 via-cyan-950/20 to-slate-900/90 p-5 space-y-3">
        <div>
          <h3 className="font-semibold text-slate-100 text-sm">
            WAN1 ISP Connection Profile (DHCP / VLAN / PPPoE / Static)
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Default <strong>Untagged DHCP</strong> connects automatically behind standard cable/fiber ONTs and modems. Select <strong>VLAN DHCP</strong> or <strong>PPPoE</strong> if your ISP requires 802.1Q tagging (e.g. VLAN 201 for CenturyLink/Brightspeed/Quantum or VLAN 35 for Bell).
          </p>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const vid = ontMode === "dhcp_untagged" ? null : Number(ontVlan) || 201;
            await api.updateWan1Isp({
              connection_mode: ontMode,
              vlan_id: vid,
              pppoe_username: ontPppoeUser.trim() || undefined,
              pppoe_password: ontPppoePass || undefined,
              mac_clone: ontMacClone.trim() || undefined,
              mtu: ontMode === "pppoe" ? 1492 : 1500,
            });
            setOntPppoePass("");
            onNotify(`Saved WAN1 ISP profile (${ontMode}, VLAN ${vid ?? "none"})`);
            void refresh();
          }}
          className="grid grid-cols-1 md:grid-cols-5 gap-2 text-xs"
        >
          <select
            value={ontMode}
            onChange={(e) => setOntMode(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
          >
            <option value="dhcp_untagged">Standard Untagged DHCP (MTU 1500 — Default)</option>
            <option value="dhcp_vlan">802.1Q Tagged VLAN DHCP (Custom VLAN ID)</option>
            <option value="dhcp_auto_vlan201">ISP Preset: Auto Dual-Probe (VLAN 201 + Untagged DHCP)</option>
            <option value="pppoe">PPPoE (ISP Username/Password, MTU 1492 + MSS Clamp)</option>
          </select>
          <input
            value={ontVlan}
            onChange={(e) => setOntVlan(e.target.value)}
            disabled={ontMode === "dhcp_untagged"}
            placeholder="VLAN ID (e.g. 35, 201)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 disabled:opacity-40"
          />
          <input
            value={ontMacClone}
            onChange={(e) => setOntMacClone(e.target.value)}
            placeholder="Optional MAC Clone (AA:BB:...)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100"
          />
          <button
            type="submit"
            className="rounded-lg bg-cyan-600 hover:bg-cyan-500 px-3 py-2 font-semibold text-white"
          >
            Save WAN1 Profile
          </button>
          {ontMode === "pppoe" && (
            <>
              <input
                value={ontPppoeUser}
                onChange={(e) => setOntPppoeUser(e.target.value)}
                placeholder="ISP PPPoE Username"
                className="md:col-span-3 rounded-lg border border-amber-500/40 bg-slate-950 px-3 py-2 font-mono text-amber-200"
              />
              <input
                type="password"
                name="wan_pppoe_secret"
                autoComplete="new-password"
                data-1p-ignore
                data-lpignore="true"
                value={ontPppoePass}
                onChange={(e) => setOntPppoePass(e.target.value)}
                placeholder="PPPoE Password (leave blank to keep existing)"
                className="md:col-span-2 rounded-lg border border-amber-500/40 bg-slate-950 px-3 py-2 font-mono text-amber-200"
              />
            </>
          )}
        </form>
      </div>

      {/* 2. 802.1Q VLAN Trunk Studio */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Layers className="h-4 w-4 text-cyan-400" />
              802.1Q VLANs &amp; Segmentation Trunk
            </h3>
            <p className="text-xs text-slate-400">
              Compiled atomically into `systemd-networkd` `.netdev`/`.network` units for 10GbE switch trunks.
            </p>
          </div>
          <button
            onClick={() => setShowNetworkd((s) => !s)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-cyan-300 hover:border-cyan-500/40"
          >
            <Code2 className="h-3.5 w-3.5" />
            {showNetworkd ? "Hide systemd-networkd" : "View systemd-networkd Units"}
          </button>
        </div>

        <form
          onSubmit={handleAddVlan}
          className="grid grid-cols-1 md:grid-cols-6 gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
        >
          <input
            type="number"
            min={1}
            max={4094}
            value={vlanId}
            onChange={(e) => setVlanId(e.target.value)}
            placeholder="VLAN ID"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            value={vlanName}
            onChange={(e) => setVlanName(e.target.value)}
            placeholder="Name (e.g. Guest Wi-Fi)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
          />
          <input
            value={vlanParent}
            onChange={(e) => setVlanParent(e.target.value)}
            placeholder="Parent NIC (enp1s0f1)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            value={vlanCidr}
            onChange={(e) => setVlanCidr(e.target.value)}
            placeholder="Gateway CIDR"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <label className="flex items-center gap-1.5 px-2 text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={vlanIsolate}
              onChange={(e) => setVlanIsolate(e.target.checked)}
            />
            Isolate Clients
          </label>
          <button
            type="submit"
            className="flex items-center justify-center gap-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold px-3 py-1.5"
          >
            <Plus className="h-3.5 w-3.5" /> Add VLAN
          </button>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">VLAN ID</th>
                <th className="py-2 pr-3">Name / Zone</th>
                <th className="py-2 pr-3">Trunk Interface</th>
                <th className="py-2 pr-3">Gateway CIDR</th>
                <th className="py-2 pr-3">DHCP Pool</th>
                <th className="py-2 pr-3">Isolation</th>
                <th className="py-2 text-right">Remove</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {vlans.map((v) => (
                <tr key={v.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3 font-mono font-bold text-cyan-300">VLAN {v.id}</td>
                  <td className="py-2.5 pr-3 text-slate-100 font-medium">
                    {v.name} <span className="text-slate-500 font-mono">({v.zone})</span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">
                    {v.parent_interface}.{v.id}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-emerald-300">{v.gateway_cidr}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">
                    {v.dhcp_start} – {v.dhcp_end}
                  </td>
                  <td className="py-2.5 pr-3">
                    {v.isolate_clients ? (
                      <span className="rounded-full bg-amber-500/20 text-amber-300 px-2 py-0.5 text-[10px] font-mono">
                        ZERO-TRUST
                      </span>
                    ) : (
                      <span className="text-slate-500 text-[11px]">Standard</span>
                    )}
                  </td>
                  <td className="py-2.5 text-right">
                    <button
                      onClick={async () => {
                        await api.deleteVlan(v.id);
                        onNotify(`Removed VLAN ${v.id}`);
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

        {showNetworkd && (
          <pre className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs font-mono text-cyan-300 overflow-x-auto max-h-80">
            {networkd}
          </pre>
        )}
      </div>

      {/* 3. XDP Edge Threat-Intel Feeds */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Radar className="h-4 w-4 text-rose-400" />
              eBPF XDP Threat-Intelligence Feeds (LpmTrie Sync)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Malicious botnet &amp; C2 prefixes loaded directly into kernel XDP maps for zero-CPU NIC drops.
            </p>
          </div>
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1.5 text-right font-mono">
            <div className="text-[9px] uppercase text-emerald-300">Active XDP Prefixes</div>
            <div className="text-lg font-black text-emerald-300">
              {(intel?.total_xdp_indicators ?? 0).toLocaleString()}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(intel?.feeds ?? []).map((feed) => (
            <div
              key={feed.id}
              className={`rounded-xl border p-4 flex items-center justify-between gap-3 ${
                feed.enabled
                  ? "border-emerald-500/30 bg-slate-950/80"
                  : "border-slate-800 bg-slate-950/40 opacity-75"
              }`}
            >
              <div className="space-y-0.5">
                <div className="font-semibold text-xs text-slate-100">{feed.name}</div>
                <div className="text-[11px] text-slate-400">{feed.category}</div>
                <div className="text-[11px] font-mono text-cyan-300">
                  {feed.enabled
                    ? `${feed.indicators_loaded.toLocaleString()} prefixes enforced at XDP`
                    : "Disabled"}
                </div>
              </div>
              <button
                onClick={async () => {
                  await api.toggleThreatFeed(feed.id);
                  onNotify(`Updated Threat-Intel feed "${feed.name}"`);
                  void refresh();
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  feed.enabled
                    ? "bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40"
                    : "bg-slate-800 text-slate-200 hover:bg-emerald-600 hover:text-white"
                }`}
              >
                {feed.enabled ? "Enabled" : "Enable"}
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* 4. DHCP Leases, Static Reservations & Static Routes */}
      <DhcpRoutesPanel onNotify={onNotify} />
    </div>
  );
}
