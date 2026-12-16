import React, { useCallback, useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Network,
  Pin,
  Plus,
  RefreshCw,
  Route,
  Trash2,
} from "lucide-react";
import { api } from "../api";
import type { DhcpLease, DhcpReservation, StaticRoute } from "../types";

interface DhcpRoutesPanelProps {
  onNotify: (msg: string) => void;
}

export const DhcpRoutesPanel: React.FC<DhcpRoutesPanelProps> = ({ onNotify }) => {
  const [leases, setLeases] = useState<DhcpLease[]>([]);
  const [reservations, setReservations] = useState<DhcpReservation[]>([]);
  const [resMac, setResMac] = useState("");
  const [resIp, setResIp] = useState("192.168.1.");
  const [resHost, setResHost] = useState("");
  const [resComment, setResComment] = useState("");

  const [routes, setRoutes] = useState<StaticRoute[]>([]);
  const [kernelRoutes, setKernelRoutes] = useState<Array<Record<string, unknown>>>([]);
  const [showKernel, setShowKernel] = useState(false);
  const [rtDst, setRtDst] = useState("");
  const [rtGw, setRtGw] = useState("");
  const [rtDev, setRtDev] = useState("");
  const [rtMetric, setRtMetric] = useState("100");
  const [rtComment, setRtComment] = useState("");

  const loadAll = useCallback(async () => {
    try {
      const [dhcp, rt] = await Promise.all([api.getDhcpLeases(), api.listStaticRoutes()]);
      setLeases(dhcp.leases ?? []);
      setReservations(dhcp.reservations ?? []);
      setRoutes(rt.configured ?? []);
      setKernelRoutes(rt.kernel_routes ?? []);
    } catch (e) {
      onNotify(`DHCP/Routes load failed: ${String(e)}`);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const pinLease = async (lease: DhcpLease) => {
    try {
      const r = await api.upsertDhcpReservation({
        id: "",
        mac: lease.mac,
        ip: lease.ip,
        hostname: lease.hostname || "",
        comment: "Pinned from active lease",
      });
      setReservations(r.reservations ?? []);
      onNotify(`Pinned static DHCP reservation ${lease.mac} → ${lease.ip}`);
    } catch (e) {
      onNotify(`Reservation failed: ${String(e)}`);
    }
  };

  const addReservation = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const r = await api.upsertDhcpReservation({
        id: "",
        mac: resMac.trim(),
        ip: resIp.trim(),
        hostname: resHost.trim(),
        comment: resComment.trim(),
      });
      setReservations(r.reservations ?? []);
      setResMac("");
      setResIp("192.168.1.");
      setResHost("");
      setResComment("");
      onNotify("Saved DHCP static reservation");
    } catch (err) {
      onNotify(`Reservation error: ${String(err)}`);
    }
  };

  const addRoute = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const r = await api.upsertStaticRoute({
        id: "",
        destination: rtDst.trim(),
        gateway: rtGw.trim(),
        interface: rtDev.trim() || null,
        metric: Number(rtMetric) || 100,
        enabled: true,
        comment: rtComment.trim(),
      });
      setRoutes(r.configured ?? []);
      setRtDst("");
      setRtGw("");
      setRtDev("");
      setRtComment("");
      onNotify("Saved static route");
      void loadAll();
    } catch (err) {
      onNotify(`Static route error: ${String(err)}`);
    }
  };

  return (
    <div className="space-y-4">
      {/* DHCP Leases & Static Reservations */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Network className="h-4 w-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-white">
              DHCP Leases ({leases.length}) &amp; Static Reservations ({reservations.length})
            </h3>
          </div>
          <button
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 hover:border-emerald-500/40"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>

        <form onSubmit={(e) => void addReservation(e)} className="grid grid-cols-1 sm:grid-cols-5 gap-2 text-xs">
          <input
            required
            placeholder="MAC (aa:bb:cc:dd:ee:ff)"
            value={resMac}
            onChange={(e) => setResMac(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            required
            placeholder="Static IP (192.168.1.50)"
            value={resIp}
            onChange={(e) => setResIp(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            placeholder="Hostname (nas)"
            value={resHost}
            onChange={(e) => setResHost(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <input
            placeholder="Comment"
            value={resComment}
            onChange={(e) => setResComment(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1 rounded-md bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white"
          >
            <Plus className="h-3.5 w-3.5" /> Reserve IP
          </button>
        </form>

        {reservations.length > 0 && (
          <div className="overflow-x-auto">
            <div className="text-[11px] uppercase tracking-wider text-emerald-400 mb-1.5">
              Static Reservations (dnsmasq)
            </div>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-1.5 pr-3">MAC</th>
                  <th className="py-1.5 pr-3">Reserved IP</th>
                  <th className="py-1.5 pr-3">Hostname</th>
                  <th className="py-1.5 pr-3">Comment</th>
                  <th className="py-1.5 text-right">Remove</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {reservations.map((r) => (
                  <tr key={r.id}>
                    <td className="py-1.5 pr-3 font-mono text-cyan-300">{r.mac}</td>
                    <td className="py-1.5 pr-3 font-mono text-emerald-300">{r.ip}</td>
                    <td className="py-1.5 pr-3 text-slate-200">{r.hostname || "—"}</td>
                    <td className="py-1.5 pr-3 text-slate-400">{r.comment || "—"}</td>
                    <td className="py-1.5 text-right">
                      <button
                        onClick={async () => {
                          if (!window.confirm(`Remove static DHCP reservation for ${r.ip} (${r.mac})?`)) return;
                          try {
                            const out = await api.deleteDhcpReservation(r.id);
                            setReservations(out.reservations ?? []);
                            onNotify(`Removed reservation ${r.ip}`);
                          } catch (e) {
                            onNotify(`Delete failed: ${String(e)}`);
                          }
                        }}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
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

        <div className="overflow-x-auto">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 mb-1.5">
            Active Leases / LAN Neighbors
          </div>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-1.5 pr-3">IP</th>
                <th className="py-1.5 pr-3">MAC</th>
                <th className="py-1.5 pr-3">Hostname</th>
                <th className="py-1.5 pr-3">Source</th>
                <th className="py-1.5 text-right">Pin Static</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {leases.map((l, i) => (
                <tr key={`${l.ip}-${l.mac}-${i}`}>
                  <td className="py-1.5 pr-3 text-slate-100">{l.ip}</td>
                  <td className="py-1.5 pr-3 text-cyan-300">{l.mac}</td>
                  <td className="py-1.5 pr-3 font-sans text-slate-300">{l.hostname || "—"}</td>
                  <td className="py-1.5 pr-3 font-sans text-slate-500">{l.source}</td>
                  <td className="py-1.5 text-right">
                    {l.mac.includes(":") && (
                      <button
                        onClick={() => void pinLease(l)}
                        className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 hover:bg-emerald-500/20 px-2 py-0.5 text-[11px] font-sans text-emerald-200"
                      >
                        <Pin className="h-3 w-3" /> Pin
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {leases.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-4 text-center font-sans text-slate-500">
                    No active DHCP leases reported.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Static Routes & Live Kernel Routing Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Route className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">Static Routes &amp; Kernel RIB</h3>
          </div>
          <button
            onClick={() => setShowKernel((v) => !v)}
            className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-emerald-300"
          >
            {showKernel ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            Kernel Routes ({kernelRoutes.length})
          </button>
        </div>

        <form onSubmit={(e) => void addRoute(e)} className="grid grid-cols-1 sm:grid-cols-6 gap-2 text-xs">
          <input
            required
            placeholder="Dest CIDR (10.20.0.0/24)"
            value={rtDst}
            onChange={(e) => setRtDst(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            required
            placeholder="Gateway IP (192.168.1.2)"
            value={rtGw}
            onChange={(e) => setRtGw(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            placeholder="Interface (optional)"
            value={rtDev}
            onChange={(e) => setRtDev(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            type="number"
            placeholder="Metric"
            value={rtMetric}
            onChange={(e) => setRtMetric(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
          />
          <input
            placeholder="Comment"
            value={rtComment}
            onChange={(e) => setRtComment(e.target.value)}
            className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1 rounded-md bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white"
          >
            <Plus className="h-3.5 w-3.5" /> Add Route
          </button>
        </form>

        {routes.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-1.5 pr-3">Destination</th>
                  <th className="py-1.5 pr-3">Gateway</th>
                  <th className="py-1.5 pr-3">Interface</th>
                  <th className="py-1.5 pr-3">Metric</th>
                  <th className="py-1.5 pr-3">Comment</th>
                  <th className="py-1.5 text-right">Delete</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {routes.map((r) => (
                  <tr key={r.id}>
                    <td className="py-1.5 pr-3 text-emerald-300">{r.destination}</td>
                    <td className="py-1.5 pr-3 text-slate-200">{r.gateway}</td>
                    <td className="py-1.5 pr-3 text-cyan-300">{r.interface || "auto"}</td>
                    <td className="py-1.5 pr-3 text-slate-400">{r.metric}</td>
                    <td className="py-1.5 pr-3 font-sans text-slate-400">{r.comment || "—"}</td>
                    <td className="py-1.5 text-right">
                      <button
                        onClick={async () => {
                          if (!window.confirm(`Delete static route ${r.destination} via ${r.gateway}?`)) return;
                          try {
                            const out = await api.deleteStaticRoute(r.id);
                            setRoutes(out.configured ?? []);
                            onNotify(`Removed route ${r.destination}`);
                          } catch (e) {
                            onNotify(`Delete failed: ${String(e)}`);
                          }
                        }}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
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

        {showKernel && (
          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2">
            <table className="w-full text-left text-[11px] font-mono">
              <thead className="border-b border-slate-800 text-slate-500">
                <tr>
                  <th className="py-1 pr-3">Dst</th>
                  <th className="py-1 pr-3">Gateway</th>
                  <th className="py-1 pr-3">Dev</th>
                  <th className="py-1 pr-3">Proto</th>
                  <th className="py-1">Metric</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/50 text-slate-300">
                {kernelRoutes.map((kr, idx) => (
                  <tr key={idx}>
                    <td className="py-1 pr-3 text-emerald-300">{String(kr.dst ?? "—")}</td>
                    <td className="py-1 pr-3">{String(kr.gateway ?? "direct")}</td>
                    <td className="py-1 pr-3 text-cyan-300">{String(kr.dev ?? "—")}</td>
                    <td className="py-1 pr-3 text-slate-400">{String(kr.protocol ?? "—")}</td>
                    <td className="py-1 text-slate-400">{String(kr.metric ?? "—")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
