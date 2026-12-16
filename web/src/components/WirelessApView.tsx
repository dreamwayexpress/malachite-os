import { useEffect, useState } from "react";
import {
  Cpu,
  ExternalLink,
  Radio,
  RefreshCw,
  Save,
  Shield,
  Signal,
  Thermometer,
  UserX,
  Wifi,
} from "lucide-react";
import { api, formatBytes } from "../api";
import type { WirelessApStatus } from "../types";

interface Props {
  onAskAi: (prompt: string) => void;
  onNotify?: (msg: string) => void;
}

function formatUptime(secs = 0): string {
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (h >= 24) {
    const d = Math.floor(h / 24);
    return `${d}d ${h % 24}h ${m}m`;
  }
  return `${h}h ${m}m`;
}

function signalColor(dbm: number): string {
  if (dbm >= -58) return "text-emerald-400";
  if (dbm >= -70) return "text-cyan-400";
  if (dbm >= -78) return "text-amber-400";
  return "text-rose-400";
}

function signalPct(dbm: number): number {
  return Math.max(8, Math.min(100, Math.round(((dbm + 95) / 55) * 100)));
}

export function WirelessApView({ onAskAi, onNotify }: Props) {
  const [ap, setAp] = useState<WirelessApStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<"all" | "lan" | "iot">("all");
  const [radio, setRadio] = useState<"radio0" | "radio1">("radio1");
  const [ssid, setSsid] = useState("Malachite-WiFi");
  const [passphrase, setPassphrase] = useState("");
  const [channel, setChannel] = useState("auto");
  const [htmode, setHtmode] = useState("HE80");
  const [txpower, setTxpower] = useState("20");
  const [savingRadio, setSavingRadio] = useState(false);

  const load = async () => {
    try {
      const data = await api.getWirelessAp();
      setAp(data);
    } catch (e) {
      setAp({ ok: false, error: String(e) });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(timer);
  }, []);

  if (loading && !ap) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
        Connecting to configured Companion Wireless AP...
      </div>
    );
  }

  if (!ap || !ap.ok) {
    return (
      <div className="rounded-xl border border-amber-500/40 bg-amber-950/20 p-6 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-amber-300 font-semibold text-sm">
            <Wifi className="h-4 w-4" />
            Companion Wireless AP Unreachable
          </div>
          <button
            onClick={() => void load()}
            className="rounded-lg border border-amber-500/40 px-3 py-1 text-xs text-amber-200 hover:bg-amber-500/20"
          >
            Retry
          </button>
        </div>
        <p className="text-xs font-mono text-amber-200/80">
          {ap?.error ?? "Configure your companion OpenWrt AP URL in Settings & AI -> Modules & Add-Ons."}
        </p>
      </div>
    );
  }

  const stations = (ap.stations ?? []).filter((s) => {
    if (filter === "lan") return !s.vlan.includes("IoT");
    if (filter === "iot") return s.vlan.includes("IoT");
    return true;
  });

  const sortedStations = [...stations].sort((a, b) => b.signal_dbm - a.signal_dbm);

  return (
    <div className="space-y-5">
      {/* AP Hero Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-500/30 bg-gradient-to-r from-slate-900 via-slate-900 to-emerald-950/30 p-5">
        <div className="flex items-center gap-3.5">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-400">
            <Wifi className="h-6 w-6" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold text-slate-100">
                {ap.hostname ?? "malachite-ap"}
              </h2>
              <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-mono text-emerald-300">
                {ap.ip ?? "LAN AP"}
              </span>
              {ap.wed_offload === "Y" && (
                <span className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 text-[11px] font-mono text-cyan-300 font-semibold">
                  MT7986 WED OFFLOAD: ON
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              {ap.model} • Pure L2 VLAN-Trunked Dumb-AP • 802.1Q VLAN 1 (LAN) + VLAN 10 (IoT Cage) • Uptime{" "}
              {formatUptime(ap.uptime_secs)}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => void load()}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:border-emerald-500/40"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          {ap.luci_url && /^https?:\/\//i.test(ap.luci_url) && (
            <a
              href={ap.luci_url}
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white"
            >
              Open AP Admin <ExternalLink className="h-3.5 w-3.5" />
            </a>
          )}
        </div>
      </div>

      {/* AP Telemetry KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Connected Wi-Fi Clients</span>
            <Wifi className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono text-slate-100">
            {ap.wifi_clients ?? 0}
          </div>
          <div className="text-xs text-slate-400 mt-0.5">
            {(ap.stations ?? []).filter((s) => !s.vlan.includes("IoT")).length} Main LAN •{" "}
            {(ap.stations ?? []).filter((s) => s.vlan.includes("IoT")).length} IoT VLAN 10
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>AP CPU Load (1m)</span>
            <Cpu className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono text-slate-100">
            {ap.load_1m ?? "0.00"}
          </div>
          <div className="text-xs text-slate-400 mt-0.5">
            {ap.wed_offload === "Y" ? "Hardware WED silicon bridging" : "Software bridging"}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>5 GHz AX6000 Radio</span>
            <Radio className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono text-slate-100">
            160 MHz
          </div>
          <div className="text-xs text-slate-400 mt-0.5">
            Ch 36 • {(ap.radio1_temp_c ?? 0).toFixed(1)}°C • 4×4 MIMO
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>2.4 GHz Radio Temp</span>
            <Thermometer className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono text-slate-100">
            {(ap.radio0_temp_c ?? 0).toFixed(1)}°C
          </div>
          <div className="text-xs text-slate-400 mt-0.5">
            Ch 1 • HE20 • 30 dBm • 802.11r + WMM EF
          </div>
        </div>
      </div>

      {/* Live SSID / VAP Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {(ap.vaps ?? []).map((v) => {
          const isIot = v.vlan.includes("IoT");
          const count = (ap.stations ?? []).filter((s) => s.iface === v.iface).length;
          return (
            <div
              key={v.iface}
              className={`rounded-xl border p-4 space-y-2 ${
                isIot
                  ? "border-amber-500/30 bg-amber-950/10"
                  : "border-emerald-500/30 bg-emerald-950/10"
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-sm text-slate-100">{v.ssid}</span>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] font-mono font-semibold ${
                    isIot
                      ? "bg-amber-500/15 text-amber-300 border border-amber-500/30"
                      : "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                  }`}
                >
                  {v.band}
                </span>
              </div>
              <div className="text-xs font-mono text-slate-400">
                {v.vlan} • {v.iface}
              </div>
              <div className="flex items-center justify-between pt-1 text-xs font-mono text-slate-300 border-t border-slate-800/80">
                <span>
                  Ch {v.channel} ({v.width})
                </span>
                <span className="text-emerald-300 font-semibold">{count} clients</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Live Connected Wi-Fi Stations Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-sm text-slate-100 flex items-center gap-2">
              <Signal className="h-4 w-4 text-emerald-400" />
              Live Connected Wi-Fi Stations (Enriched with Router ARP &amp; ML Hostnames)
            </h3>
            <p className="text-xs text-slate-400">
              Real-time RSSI signal strength, PHY link rates, and VLAN isolation status across both bands.
            </p>
          </div>
          <div className="flex items-center gap-1.5 text-xs">
            {(
              [
                ["all", "All"],
                ["lan", "Main LAN"],
                ["iot", "IoT VLAN 10"],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                onClick={() => setFilter(k)}
                className={`rounded-lg px-3 py-1 transition ${
                  filter === k
                    ? "bg-emerald-600 text-white font-medium"
                    : "border border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-2 pr-3">Device / IP</th>
                <th className="py-2 pr-3">SSID & VLAN</th>
                <th className="py-2 pr-3">Band</th>
                <th className="py-2 pr-3">Signal (RSSI)</th>
                <th className="py-2 pr-3">PHY Rate (TX / RX)</th>
                <th className="py-2 pr-3">Traffic (RX / TX)</th>
                <th className="py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {sortedStations.map((st) => {
                const isIot = st.vlan.includes("IoT");
                return (
                  <tr key={`${st.iface}-${st.mac}`} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-slate-100">{st.hostname}</div>
                      <div className="font-mono text-[11px] text-slate-400">
                        {st.ip || "L2-only"} • {st.mac}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[11px] ${
                          isIot
                            ? "bg-amber-500/15 text-amber-300 border border-amber-500/30"
                            : "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                        }`}
                      >
                        <Shield className="h-3 w-3" />
                        {st.ssid} ({isIot ? "VLAN 10" : "LAN"})
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{st.band}</td>
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-14 rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className="h-full bg-emerald-400 rounded-full"
                            style={{ width: `${signalPct(st.signal_dbm)}%` }}
                          />
                        </div>
                        <span className={`font-mono font-medium ${signalColor(st.signal_dbm)}`}>
                          {st.signal_dbm} dBm
                        </span>
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">
                      {st.tx_mbps.toFixed(0)} / {st.rx_mbps.toFixed(0)} Mbps
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {formatBytes(st.rx_bytes)} / {formatBytes(st.tx_bytes)}
                    </td>
                    <td className="py-2.5 text-right space-x-1.5 whitespace-nowrap">
                      <button
                        onClick={async () => {
                          if (!window.confirm(`Disconnect Wi-Fi client ${st.hostname} (${st.mac})?`)) return;
                          try {
                            await api.kickWirelessApClient(st.mac, st.iface);
                            onNotify?.(`Sent deauth kick for ${st.mac} on ${st.iface}`);
                          } catch (err) {
                            onNotify?.(`Kick failed: ${String(err)}`);
                          }
                        }}
                        className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-2 py-1 text-[11px] text-rose-200"
                        title="Deauth / kick station"
                      >
                        <UserX className="h-3 w-3" /> Kick
                      </button>
                      <button
                        onClick={() =>
                          onAskAi(
                            `Inspect Wi-Fi client ${st.hostname} (${st.ip || st.mac}) on ${st.ssid} (${st.band}, ${st.signal_dbm} dBm, ${st.tx_mbps} Mbps)`
                          )
                        }
                        className="rounded border border-slate-700 bg-slate-950 hover:border-emerald-500/40 px-2.5 py-1 text-[11px] text-slate-300"
                      >
                        Ask AI
                      </button>
                    </td>
                  </tr>
                );
              })}
              {sortedStations.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-slate-500">
                    No Wi-Fi stations match the selected filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Wireless Radio & SSID Controls */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Radio className="h-4 w-4 text-emerald-400" />
          AP Radio, Channel, TxPower &amp; SSID Control (Companion OpenWrt AP)
        </div>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setSavingRadio(true);
            try {
              await api.updateWirelessApConfig({
                radio,
                ssid: ssid.trim(),
                passphrase: passphrase || undefined,
                channel: channel.trim() || "auto",
                htmode,
                txpower: Number(txpower) || 20,
              });
              setPassphrase("");
              onNotify?.(`Applied radio config to ${radio} (SSID ${ssid})`);
            } catch (err) {
              onNotify?.(`AP update failed: ${String(err)}`);
            } finally {
              setSavingRadio(false);
            }
          }}
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2 text-xs"
        >
          <select
            value={radio}
            onChange={(e) => setRadio(e.target.value as "radio0" | "radio1")}
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          >
            <option value="radio1">5 GHz (radio1)</option>
            <option value="radio0">2.4 GHz (radio0)</option>
          </select>
          <input
            required
            value={ssid}
            onChange={(e) => setSsid(e.target.value)}
            placeholder="SSID"
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <input
            type="password"
            name="ap_wpa_passphrase"
            autoComplete="new-password"
            data-1p-ignore
            data-lpignore="true"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            placeholder="New WPA2/3 passphrase (opt)"
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <input
            value={channel}
            onChange={(e) => setChannel(e.target.value)}
            placeholder="Channel (auto / 36 / 149)"
            className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <div className="flex gap-1.5">
            <select
              value={htmode}
              onChange={(e) => setHtmode(e.target.value)}
              className="flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-slate-100"
            >
              <option value="HE160">HE160</option>
              <option value="HE80">HE80</option>
              <option value="HE40">HE40</option>
              <option value="HE20">HE20</option>
              <option value="HT40">HT40</option>
              <option value="HT20">HT20</option>
            </select>
            <input
              type="number"
              min={1}
              max={30}
              value={txpower}
              onChange={(e) => setTxpower(e.target.value)}
              title="TxPower (dBm)"
              className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
            />
          </div>
          <button
            type="submit"
            disabled={savingRadio}
            className="inline-flex items-center justify-center gap-1.5 rounded bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" /> {savingRadio ? "Applying..." : "Apply to AP"}
          </button>
        </form>
      </div>
    </div>
  );
}
