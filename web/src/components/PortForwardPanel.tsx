import React, { useCallback, useEffect, useState } from "react";
import {
  ArrowRightLeft,
  Pencil,
  Plus,
  Save,
  ToggleLeft,
  ToggleRight,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { api } from "../api";
import type { PortForwardRule } from "../types";

interface PortForwardPanelProps {
  onNotify: (msg: string) => void;
  onChanged?: () => void;
}

const emptyRule = (): PortForwardRule => ({
  id: "",
  name: "",
  enabled: true,
  proto: "tcp",
  wan_port: "",
  dst_ip: "192.168.1.",
  dst_port: "",
  hairpin_nat: false,
  comment: "",
});

const presets: Array<{
  label: string;
  name: string;
  proto: PortForwardRule["proto"];
  wan_port: string;
  dst_port: string;
}> = [
  { label: "SSH 2222→22", name: "SSH Lab", proto: "tcp", wan_port: "2222", dst_port: "22" },
  { label: "HTTPS 443", name: "Web HTTPS", proto: "tcp", wan_port: "443", dst_port: "443" },
  { label: "Minecraft 25565", name: "Minecraft", proto: "tcp+udp", wan_port: "25565", dst_port: "25565" },
  { label: "WireGuard 51820", name: "WireGuard", proto: "udp", wan_port: "51820", dst_port: "51820" },
];

export const PortForwardPanel: React.FC<PortForwardPanelProps> = ({ onNotify, onChanged }) => {
  const [rules, setRules] = useState<PortForwardRule[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState<PortForwardRule>(emptyRule());
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await api.listPortForwards();
      setRules(res.port_forwards ?? []);
    } catch (e) {
      onNotify(`Port forward load failed: ${String(e)}`);
    }
  }, [onNotify]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await api.upsertPortForward(form);
      setRules(res.port_forwards ?? []);
      setShowForm(false);
      setForm(emptyRule());
      onNotify(`Saved DNAT port forward "${form.name}"`);
      onChanged?.();
    } catch (err) {
      onNotify(`Port forward error: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ArrowRightLeft className="h-4 w-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-white">Port Forwarding (DNAT + Hairpin NAT)</h3>
          <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-mono text-slate-300">
            {rules.length}
          </span>
        </div>
        <button
          onClick={() => {
            setForm(emptyRule());
            setShowForm((v) => !v);
          }}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white"
        >
          <Plus className="h-3.5 w-3.5" /> Add Port Forward
        </button>
      </div>

      {showForm && (
        <form
          onSubmit={(e) => void handleSave(e)}
          className="rounded-lg border border-slate-700 bg-slate-950/70 p-3.5 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              {presets.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() =>
                    setForm((f) => ({
                      ...f,
                      name: p.name,
                      proto: p.proto,
                      wan_port: p.wan_port,
                      dst_port: p.dst_port,
                    }))
                  }
                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300"
                >
                  <Zap className="h-3 w-3" /> {p.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="text-slate-400 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs">
            <input
              required
              placeholder="Rule name"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
            />
            <select
              value={form.proto}
              onChange={(e) => setForm({ ...form, proto: e.target.value as PortForwardRule["proto"] })}
              className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="tcp+udp">TCP + UDP</option>
            </select>
            <input
              required
              placeholder="WAN port (e.g. 443 or 8000-8010)"
              value={form.wan_port}
              onChange={(e) => setForm({ ...form, wan_port: e.target.value })}
              className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
            <input
              required
              placeholder="LAN target IP (192.168.1.50)"
              value={form.dst_ip}
              onChange={(e) => setForm({ ...form, dst_ip: e.target.value })}
              className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
            <input
              required
              placeholder="LAN target port"
              value={form.dst_port}
              onChange={(e) => setForm({ ...form, dst_port: e.target.value })}
              className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-100"
            />
            <input
              placeholder="Comment (optional)"
              value={form.comment}
              onChange={(e) => setForm({ ...form, comment: e.target.value })}
              className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-slate-100"
            />
          </div>
          <div className="flex items-center justify-between">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={form.hairpin_nat}
                onChange={(e) => setForm({ ...form, hairpin_nat: e.target.checked })}
                className="rounded border-slate-600 bg-slate-900"
              />
              Enable Hairpin NAT (LAN loopback)
            </label>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" /> {saving ? "Saving..." : form.id ? "Update" : "Create"}
            </button>
          </div>
        </form>
      )}

      {rules.length === 0 ? (
        <div className="text-xs text-slate-500 py-3">
          No DNAT port forwarding rules configured. Click <span className="text-slate-300">Add Port Forward</span> to expose an internal homelab service.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-1.5 pr-2">On</th>
                <th className="py-1.5 pr-3">Name</th>
                <th className="py-1.5 pr-3">Proto</th>
                <th className="py-1.5 pr-3">WAN Port</th>
                <th className="py-1.5 pr-3">Internal Target</th>
                <th className="py-1.5 pr-3">Hairpin</th>
                <th className="py-1.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {rules.map((r) => (
                <tr key={r.id} className={!r.enabled ? "opacity-50" : ""}>
                  <td className="py-2 pr-2">
                    <button
                      onClick={async () => {
                        try {
                          const res = await api.upsertPortForward({ ...r, enabled: !r.enabled });
                          setRules(res.port_forwards ?? []);
                          onChanged?.();
                        } catch (e) {
                          onNotify(`Toggle failed: ${String(e)}`);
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
                  <td className="py-2 pr-3 font-medium text-slate-100">{r.name}</td>
                  <td className="py-2 pr-3 font-mono uppercase text-cyan-300">{r.proto}</td>
                  <td className="py-2 pr-3 font-mono text-slate-200">{r.wan_port}</td>
                  <td className="py-2 pr-3 font-mono text-emerald-300">
                    {r.dst_ip}:{r.dst_port}
                  </td>
                  <td className="py-2 pr-3 text-slate-400">{r.hairpin_nat ? "Yes" : "No"}</td>
                  <td className="py-2 text-right space-x-1">
                    <button
                      onClick={() => {
                        setForm(r);
                        setShowForm(true);
                      }}
                      className="inline-flex rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-emerald-300"
                      title="Edit"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      onClick={async () => {
                        if (!window.confirm(`Delete port forward "${r.name}" (${r.wan_port} -> ${r.dst_ip}:${r.dst_port})?`)) return;
                        try {
                          const res = await api.deletePortForward(r.id);
                          setRules(res.port_forwards ?? []);
                          onNotify(`Deleted port forward "${r.name}"`);
                          onChanged?.();
                        } catch (e) {
                          onNotify(`Delete failed: ${String(e)}`);
                        }
                      }}
                      className="inline-flex rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                      title="Delete"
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
  );
};
