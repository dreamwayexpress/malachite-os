import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Brain,
  ChevronDown,
  ChevronUp,
  FileJson,
  Plus,
  Power,
  RefreshCw,
  Save,
  Server,
  Shield,
  ShieldCheck,
  Trash2,
  Upload,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type { AiMemoryEntry, TlsStatusInfo } from "../types";

interface SystemAdminPanelsProps {
  onNotify: (msg: string) => void;
  onConfigImported?: () => void;
}

const TIMEZONE_PRESETS = [
  "UTC",
  "America/Chicago",
  "America/New_York",
  "America/Denver",
  "America/Los_Angeles",
  "Europe/London",
  "Europe/Berlin",
  "Asia/Tokyo",
] as const;

export const SystemAdminPanels: React.FC<SystemAdminPanelsProps> = ({
  onNotify,
  onConfigImported,
}) => {
  // Card 1: System Identity, NTP & SSH Keys
  const [hostname, setHostname] = useState("");
  const [timezone, setTimezone] = useState("UTC");
  const [ntpServers, setNtpServers] = useState("");
  const [sshKeys, setSshKeys] = useState("");
  const [savingIdentity, setSavingIdentity] = useState(false);

  // Card 2: Native HTTPS / TLS
  const [tls, setTls] = useState<TlsStatusInfo | null>(null);
  const [showCustomCert, setShowCustomCert] = useState(false);
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [tlsBusy, setTlsBusy] = useState(false);

  // Card 3: Config JSON Import
  const [configPreview, setConfigPreview] = useState<{
    hostname: string;
    ruleCount: number;
    raw: Record<string, unknown>;
  } | null>(null);
  const [confirmCommit, setConfirmCommit] = useState(true);
  const [importing, setImporting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Card 4: AI Operator Memory Manager
  const [memories, setMemories] = useState<AiMemoryEntry[]>([]);
  const [newSubject, setNewSubject] = useState("");
  const [newNote, setNewNote] = useState("");
  const [addingMemory, setAddingMemory] = useState(false);

  // Card 5: Power
  const [powerBusy, setPowerBusy] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [sys, mems] = await Promise.all([api.getSystemSettings(), api.listAiMemory()]);
      if (sys.ok) {
        setHostname(sys.hostname);
        setTls(sys.tls);
        setTimezone(sys.system_settings.timezone || "UTC");
        setNtpServers((sys.system_settings.ntp_servers ?? []).join(", "));
        setSshKeys((sys.system_settings.ssh_authorized_keys ?? []).join("\n"));
      }
      setMemories(mems ?? []);
    } catch (e) {
      onNotify(`Failed to load admin settings: ${String(e)}`);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const inputCls =
    "w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none";

  return (
    <div className="space-y-5">
      {/* 1. System Identity, NTP & SSH Keys */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Server className="h-4 w-4 text-emerald-400" />
          System Identity, Timezone, NTP &amp; SSH Authorized Keys
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Hostname</label>
            <input
              className={`${inputCls} font-mono`}
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="malachite-gw"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Timezone</label>
            <select
              className={inputCls}
              value={timezone}
              onChange={(e) => setTimezone(e.target.value)}
            >
              {TIMEZONE_PRESETS.map((tz) => (
                <option key={tz} value={tz}>
                  {tz}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">NTP Servers (comma-separated)</label>
            <input
              className={`${inputCls} font-mono`}
              value={ntpServers}
              onChange={(e) => setNtpServers(e.target.value)}
              placeholder="0.pool.ntp.org, 1.pool.ntp.org"
            />
          </div>
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">
            Root SSH Authorized Public Keys (one per line — Ed25519 / RSA / ECDSA)
          </label>
          <textarea
            className={`${inputCls} min-h-[76px] font-mono`}
            value={sshKeys}
            onChange={(e) => setSshKeys(e.target.value)}
            placeholder="ssh-ed25519 AAAA... operator@workstation"
          />
        </div>
        <button
          disabled={savingIdentity}
          onClick={async () => {
            setSavingIdentity(true);
            try {
              await api.updateSystemSettings({
                hostname: hostname.trim(),
                timezone,
                ntp_servers: ntpServers.split(",").map((s) => s.trim()).filter(Boolean),
                ssh_authorized_keys: sshKeys.split("\n").map((s) => s.trim()).filter(Boolean),
              });
              onNotify("Saved system identity, NTP & SSH keys");
            } catch (e) {
              onNotify(`Save failed: ${String(e)}`);
            } finally {
              setSavingIdentity(false);
            }
          }}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
        >
          <Save className="h-3.5 w-3.5" /> {savingIdentity ? "Saving..." : "Save System Settings"}
        </button>
      </div>

      {/* 2. Native HTTPS / TLS Certificate Manager */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Shield className="h-4 w-4 text-emerald-400" />
            Native HTTPS / TLS Manager (:8443)
          </div>
          {tls?.enabled ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-950/60 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" /> HTTPS Active (Secure Cookies)
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-950/50 px-2.5 py-0.5 text-[11px] font-medium text-amber-300">
              <XCircle className="h-3.5 w-3.5" /> Plain HTTP
            </span>
          )}
        </div>

        {tls?.cert_present && (
          <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs space-y-1 font-mono text-slate-300">
            <div>
              <span className="text-slate-500">SHA-256:</span> {tls.fingerprint_sha256 ?? "—"}
            </div>
            <div>
              <span className="text-slate-500">Subject:</span> {tls.subject ?? "—"}
            </div>
            <div>
              <span className="text-slate-500">Valid Until:</span> {tls.not_after ?? "—"}
            </div>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <button
            disabled={tlsBusy}
            onClick={async () => {
              if (tls?.enabled && !window.confirm("Disable HTTPS and downgrade the admin UI to plain HTTP?")) {
                return;
              }
              setTlsBusy(true);
              try {
                const res = await api.updateTlsConfig({ enabled: !tls?.enabled });
                setTls(res.tls);
                onNotify(
                  res.tls.enabled
                    ? "Native HTTPS enabled on :8443 — plain HTTP requests now redirect to https://"
                    : "HTTPS disabled (serving plain HTTP)"
                );
              } catch (e) {
                onNotify(`TLS toggle failed: ${String(e)}`);
              } finally {
                setTlsBusy(false);
              }
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50 ${
              tls?.enabled ? "bg-rose-600/80 hover:bg-rose-500" : "bg-emerald-600 hover:bg-emerald-500"
            }`}
          >
            {tls?.enabled ? "Disable HTTPS" : "Enable Native HTTPS"}
          </button>
          <button
            disabled={tlsBusy}
            onClick={async () => {
              if (tls?.enabled && !window.confirm("Disable HTTPS and downgrade the admin UI to plain HTTP?")) {
                return;
              }
              setTlsBusy(true);
              try {
                const res = await api.regenerateTlsCert();
                setTls(res.tls);
                onNotify("Regenerated self-signed EC P-256 certificate");
              } catch (e) {
                onNotify(`Cert regen failed: ${String(e)}`);
              } finally {
                setTlsBusy(false);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Regenerate EC P-256 Cert
          </button>
          <button
            onClick={() => setShowCustomCert((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs text-slate-200"
          >
            {showCustomCert ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            Upload Custom PEM
          </button>
        </div>

        {showCustomCert && (
          <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2.5">
            <textarea
              className={`${inputCls} min-h-[70px] font-mono`}
              placeholder="-----BEGIN CERTIFICATE-----"
              value={certPem}
              onChange={(e) => setCertPem(e.target.value)}
            />
            <textarea
              className={`${inputCls} min-h-[70px] font-mono`}
              placeholder="-----BEGIN PRIVATE KEY-----"
              value={keyPem}
              onChange={(e) => setKeyPem(e.target.value)}
            />
            <button
              disabled={tlsBusy || !certPem.trim() || !keyPem.trim()}
              onClick={async () => {
                setTlsBusy(true);
                try {
                  const res = await api.updateTlsConfig({ enabled: true, cert_pem: certPem, key_pem: keyPem });
                  setTls(res.tls);
                  setShowCustomCert(false);
                  onNotify("Installed custom TLS certificate & hot-reloaded listener");
                } catch (e) {
                  onNotify(`PEM install failed: ${String(e)}`);
                } finally {
                  setCertPem("");
                  setKeyPem("");
                  setTlsBusy(false);
                }
              }}
              className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
            >
              Validate &amp; Install Certificate
            </button>
          </div>
        )}
      </div>

      {/* 3. Config JSON Backup Import */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Upload className="h-4 w-4 text-cyan-400" />
          Config Backup Import (JSON)
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:border-emerald-500/40 px-3 py-1.5 text-xs text-slate-200 cursor-pointer">
            <FileJson className="h-3.5 w-3.5 text-cyan-400" />
            Choose Backup JSON
            <input
              ref={fileInputRef}
              type="file"
              accept=".json"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                const reader = new FileReader();
                reader.onload = () => {
                  try {
                    const parsed = JSON.parse(String(reader.result)) as Record<string, unknown>;
                    const cfg =
                      "config" in parsed && typeof parsed.config === "object" && parsed.config !== null
                        ? (parsed.config as Record<string, unknown>)
                        : parsed;
                    setConfigPreview({
                      hostname: typeof cfg.hostname === "string" ? cfg.hostname : "(unknown)",
                      ruleCount: Array.isArray(cfg.firewall_rules) ? cfg.firewall_rules.length : 0,
                      raw: cfg,
                    });
                  } catch {
                    onNotify("Invalid JSON backup file");
                    setConfigPreview(null);
                  }
                };
                reader.readAsText(file);
              }}
            />
          </label>
          <label className="inline-flex items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={confirmCommit}
              onChange={(e) => setConfirmCommit(e.target.checked)}
              className="rounded border-slate-600 bg-slate-950"
            />
            Use 60s commit-confirm safety timer
          </label>
        </div>
        {configPreview && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-3 text-xs">
            <div className="text-slate-200">
              Ready to import: <span className="font-mono text-emerald-300">{configPreview.hostname}</span>{" "}
              ({configPreview.ruleCount} firewall rules; redacted secrets preserved automatically)
            </div>
            <button
              disabled={importing}
              onClick={async () => {
                setImporting(true);
                try {
                  const res = await api.importConfig(
                    configPreview.raw,
                    "Imported via Web UI backup restore",
                    confirmCommit ? 60 : undefined
                  );
                  onNotify(`Imported config cleanly as revision #${res.revision}`);
                  setConfigPreview(null);
                  if (fileInputRef.current) fileInputRef.current.value = "";
                  onConfigImported?.();
                } catch (err) {
                  onNotify(`Import rejected: ${String(err)}`);
                } finally {
                  setImporting(false);
                }
              }}
              className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 font-medium text-white disabled:opacity-50"
            >
              {importing ? "Importing..." : "Validate & Import"}
            </button>
          </div>
        )}
      </div>

      {/* 4. AI Operator Memory Manager */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Brain className="h-4 w-4 text-emerald-400" />
          AI Operator Memory ({memories.length} persisted rules)
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            className={`${inputCls} w-44`}
            placeholder="Subject (e.g. 192.168.1.50)"
            value={newSubject}
            onChange={(e) => setNewSubject(e.target.value)}
          />
          <input
            className={`${inputCls} flex-1 min-w-[200px]`}
            placeholder="Note for Malachite-NetSec-3B (e.g. Synology NAS rsync backup at 2am is benign)"
            value={newNote}
            onChange={(e) => setNewNote(e.target.value)}
          />
          <button
            disabled={addingMemory || !newSubject.trim() || !newNote.trim()}
            onClick={async () => {
              setAddingMemory(true);
              try {
                const res = await api.addAiMemory(newSubject.trim(), newNote.trim());
                setMemories(res.memories ?? []);
                setNewSubject("");
                setNewNote("");
                onNotify("Saved AI operator memory note");
              } catch (e) {
                onNotify(`Memory save failed: ${String(e)}`);
              } finally {
                setAddingMemory(false);
              }
            }}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" /> Add Note
          </button>
        </div>
        {memories.length > 0 && (
          <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/60">
            {memories.map((m) => (
              <div key={m.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                <div className="min-w-0">
                  <span className="font-mono text-emerald-300 mr-2">[{m.subject}]</span>
                  <span className="text-slate-200">{m.note}</span>
                </div>
                <button
                  onClick={async () => {
                    try {
                      await api.deleteAiMemory(m.id);
                      setMemories((prev) => prev.filter((x) => x.id !== m.id));
                      onNotify("Deleted AI memory entry");
                    } catch (e) {
                      onNotify(`Delete failed: ${String(e)}`);
                    }
                  }}
                  className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                  title="Delete memory"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 5. Appliance Power Controls */}
      <div className="rounded-xl border border-rose-900/50 bg-rose-950/15 p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-sm font-semibold text-rose-200 flex items-center gap-2">
            <Power className="h-4 w-4 text-rose-400" />
            Appliance Power Controls
          </div>
          <p className="text-xs text-slate-400">
            Gracefully reboot or power off the Malachite OS router appliance (Admin scope + confirmation required).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            disabled={powerBusy}
            onClick={async () => {
              if (!window.confirm("Reboot the Malachite OS router now? Active LAN/WAN connections will drop briefly.")) {
                return;
              }
              setPowerBusy(true);
              try {
                const res = await api.systemPower("reboot");
                onNotify(res.message);
              } catch (e) {
                onNotify(`Reboot failed: ${String(e)}`);
              } finally {
                setPowerBusy(false);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-600/20 hover:bg-amber-600/30 px-3 py-1.5 text-xs font-medium text-amber-200"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Reboot Router
          </button>
          <button
            disabled={powerBusy}
            onClick={async () => {
              if (!window.confirm("POWER OFF the Malachite OS router? You will need physical access to turn it back on.")) {
                return;
              }
              setPowerBusy(true);
              try {
                const res = await api.systemPower("poweroff");
                onNotify(res.message);
              } catch (e) {
                onNotify(`Shutdown failed: ${String(e)}`);
              } finally {
                setPowerBusy(false);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600/80 hover:bg-rose-500 px-3 py-1.5 text-xs font-medium text-white"
          >
            <Power className="h-3.5 w-3.5" /> Power Off
          </button>
        </div>
      </div>
    </div>
  );
};
