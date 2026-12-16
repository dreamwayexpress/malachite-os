import { useEffect, useState } from "react";
import {
  Bot,
  CheckCircle2,
  Cpu,
  Database,
  Download,
  HardDrive,
  KeyRound,
  Layers,
  Network,
  Plus,
  RefreshCw,
  Save,
  ScrollText,
  Sparkles,
  Trash2,
  Wifi,
  XCircle,
} from "lucide-react";
import { api, formatBytes } from "../api";
import { SystemAdminPanels } from "./SystemAdminPanels";
import type {
  AbSlotStatus,
  AiProviderKind,
  AiSettings,
  AiTestResult,
  ApiTokenRecord,
  AuditEntry,
  ModulesConfig,
  ModulesSnapshot,
  SystemStatus,
} from "../types";

const PROVIDER_PRESETS: Record<
  AiProviderKind,
  { label: string; endpoint: string; model: string; cloud: boolean; needsKey: boolean; keyHint: string }
> = {
  local_llama_cpp: {
    label: "On-Box Malachite-NetSec-3B (llama.cpp)",
    endpoint: "http://127.0.0.1:8081/v1/chat/completions",
    model: "malachite-netsec-3b",
    cloud: false,
    needsKey: false,
    keyHint: "Not required for local loopback llama-server",
  },
  built_in_local: {
    label: "Built-In Deterministic Analyst (Offline / Zero-LLM)",
    endpoint: "",
    model: "deterministic-local",
    cloud: false,
    needsKey: false,
    keyHint: "",
  },
  ollama: {
    label: "Ollama (Local / LAN)",
    endpoint: "http://127.0.0.1:11434/v1/chat/completions",
    model: "qwen2.5:7b",
    cloud: false,
    needsKey: false,
    keyHint: "Optional bearer token (leave blank for local Ollama)",
  },
  open_ai_compatible: {
    label: "OpenAI-Compatible (llama.cpp / vLLM / LM Studio / OpenRouter)",
    endpoint: "http://127.0.0.1:8080/v1/chat/completions",
    model: "",
    cloud: false,
    needsKey: false,
    keyHint: "Optional Bearer API key",
  },
  open_ai: {
    label: "OpenAI API (Cloud)",
    endpoint: "https://api.openai.com/v1/chat/completions",
    model: "gpt-4o-mini",
    cloud: true,
    needsKey: true,
    keyHint: "sk-... (OpenAI API key)",
  },
  gemini: {
    label: "Google Gemini API (Cloud — AI Studio)",
    endpoint: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    model: "gemini-2.5-flash",
    cloud: true,
    needsKey: true,
    keyHint: "AIza... (Google AI Studio API key)",
  },
  anthropic: {
    label: "Anthropic Claude API (Cloud — Messages)",
    endpoint: "https://api.anthropic.com/v1/messages",
    model: "claude-sonnet-4-5",
    cloud: true,
    needsKey: true,
    keyHint: "sk-ant-... (Anthropic API key)",
  },
};

const DEFAULT_AI: AiSettings = {
  provider: "built_in_local",
  endpoint: PROVIDER_PRESETS.built_in_local.endpoint,
  model: PROVIDER_PRESETS.built_in_local.model,
  redact_private_ips: false,
  allow_config_proposals: true,
};

const DEFAULT_MODULES: ModulesConfig = {
  wireless_ap: {
    enabled: false,
    stats_url: "",
    ctl_url: "",
    mgmt_url: "",
    auth_token: "",
    main_ssid: "",
    iot_ssid: "",
  },
  local_llm_enabled: false,
  suricata_ids_enabled: true,
  display_telemetry_enabled: false,
};

export function SettingsView({
  onNotify,
  onModulesChanged,
}: {
  onNotify: (msg: string) => void;
  onModulesChanged?: (wirelessEnabled: boolean) => void;
}) {
  const [ai, setAi] = useState<AiSettings>(DEFAULT_AI);
  const [modulesSnap, setModulesSnap] = useState<ModulesSnapshot | null>(null);
  const [modCfg, setModCfg] = useState<ModulesConfig>(DEFAULT_MODULES);
  const [apTokenInput, setApTokenInput] = useState("");
  const [savingModules, setSavingModules] = useState(false);
  const [slots, setSlots] = useState<AbSlotStatus | null>(null);
  const [aiApiKeyInput, setAiApiKeyInput] = useState("");
  const [testResult, setTestResult] = useState<AiTestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [system, setSystem] = useState<SystemStatus | null>(null);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [tokens, setTokens] = useState<ApiTokenRecord[]>([]);
  const [tokenName, setTokenName] = useState("");
  const [tokenScope, setTokenScope] = useState<"read_only" | "read_write" | "admin">("read_only");
  const [newTokenPlain, setNewTokenPlain] = useState<string | null>(null);
  useEffect(() => {
    if (!newTokenPlain) return;
    const t = window.setTimeout(() => setNewTokenPlain(null), 60_000);
    return () => window.clearTimeout(t);
  }, [newTokenPlain]);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [rotatingPw, setRotatingPw] = useState(false);
  const [auditFilter, setAuditFilter] = useState("");

  const loadAll = async () => {
    try {
      const [settings, sys, logs, toks, mods, abSlots] = await Promise.all([
        api.getAiSettings(),
        api.getSystemStatus(),
        api.getAuditLog(),
        api.listApiTokens(),
        api.getModules(),
        api.getAbSlots().catch(() => null),
      ]);
      setAi(settings);
      setSystem(sys);
      setAudit(logs);
      setTokens(toks);
      setModulesSnap(mods);
      setModCfg(mods.config);
      if (abSlots) setSlots(abSlots);
      onModulesChanged?.(mods.config.wireless_ap.enabled);
    } catch (e) {
      onNotify(`Failed to load settings: ${String(e)}`);
    }
  };

  const handleSaveModules = async (nextCfg?: ModulesConfig) => {
    const base = nextCfg ?? modCfg;
    setSavingModules(true);
    try {
      const payload: ModulesConfig = {
        ...base,
        wireless_ap: {
          ...base.wireless_ap,
          auth_token: apTokenInput.trim() ? apTokenInput.trim() : base.wireless_ap.auth_token,
        },
      };
      const res = await api.updateModules(payload);
      setModulesSnap(res.modules);
      setModCfg(res.modules.config);
      setApTokenInput("");
      onModulesChanged?.(res.modules.config.wireless_ap.enabled);
      onNotify(`Saved Modules configuration (Config Rev #${res.revision})`);
    } catch (e) {
      onNotify(`Failed to save modules: ${String(e)}`);
    } finally {
      setSavingModules(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.testAiConnection(
        ai.endpoint,
        ai.model,
        aiApiKeyInput.trim() || undefined
      );
      setTestResult(res);
      if (res.ok && res.models.length > 0 && !ai.model.trim()) {
        setAi((prev) => ({ ...prev, model: res.models[0] }));
      }
      onNotify(
        res.ok
          ? `Connected to LLM in ${res.latency_ms}ms (${res.models.length} models discovered)`
          : `Connection test failed: ${res.error ?? "unknown error"}`
      );
    } catch (e) {
      onNotify(`Test error: ${String(e)}`);
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const payload: AiSettings = {
        ...ai,
        api_key: aiApiKeyInput.trim() ? aiApiKeyInput.trim() : ai.api_key,
      };
      const saved = await api.updateAiSettings(payload);
      setAi(saved);
      setAiApiKeyInput("");
      onNotify(`Saved Tier-2 AI provider (${PROVIDER_PRESETS[saved.provider]?.label ?? saved.provider})`);
      const logs = await api.getAuditLog();
      setAudit(logs);
    } catch (e) {
      onNotify(`Save failed: ${String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const activePreset = PROVIDER_PRESETS[ai.provider] ?? PROVIDER_PRESETS.open_ai_compatible;

  return (
    <div className="space-y-6">
      {/* 1. Tier-2 AI Copilot & Local / Cloud LLM Engine */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Bot className="h-4 w-4 text-emerald-400" />
              Tier-2 AI Copilot &amp; LLM Provider
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Connect Malachite OS to the on-box Malachite-NetSec-3B (`llama.cpp`), local Ollama/vLLM, or a Cloud API (OpenAI, Google Gemini, Anthropic Claude). Falls back automatically to the built-in offline analyst if unreachable.
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              setAi((prev) => ({
                ...prev,
                provider: "local_llama_cpp",
                endpoint: PROVIDER_PRESETS.local_llama_cpp.endpoint,
                model: PROVIDER_PRESETS.local_llama_cpp.model,
                redact_private_ips: false,
              }))
            }
            className="flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Use On-Box Malachite-NetSec-3B (127.0.0.1:8081)
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-slate-400">Provider</span>
            <select
              value={ai.provider}
              onChange={(e) => {
                const next = e.target.value as AiProviderKind;
                const preset = PROVIDER_PRESETS[next];
                setAi((prev) => ({
                  ...prev,
                  provider: next,
                  endpoint: preset.endpoint || prev.endpoint,
                  model: preset.model || prev.model,
                  redact_private_ips: preset.cloud ? true : prev.redact_private_ips,
                }));
              }}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
            >
              {(Object.keys(PROVIDER_PRESETS) as AiProviderKind[]).map((key) => (
                <option key={key} value={key}>
                  {PROVIDER_PRESETS[key].label}
                </option>
              ))}
            </select>
          </label>

          {ai.provider !== "built_in_local" && (
            <>
              <label className="md:col-span-2 space-y-1">
                <span className="text-slate-400">API Endpoint URL</span>
                <input
                  value={ai.endpoint}
                  onChange={(e) => setAi({ ...ai, endpoint: e.target.value })}
                  placeholder={activePreset.endpoint}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-emerald-500 focus:outline-none"
                />
              </label>

              <label className="md:col-span-2 space-y-1">
                <span className="text-slate-400">Model Identifier</span>
                <input
                  value={ai.model}
                  onChange={(e) => setAi({ ...ai, model: e.target.value })}
                  placeholder={activePreset.model || "malachite-netsec-3b"}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-emerald-500 focus:outline-none"
                />
              </label>

              <label className="space-y-1">
                <span className="text-slate-400 flex items-center justify-between">
                  <span>API Key {activePreset.needsKey ? "(Required)" : "(Optional)"}</span>
                  {ai.has_api_key && (
                    <span className="text-[10px] font-mono text-emerald-400">SAVED ON ROUTER</span>
                  )}
                </span>
                <input
                  type="password"
                  name="malachite_llm_api_key"
                  autoComplete="new-password"
                  data-1p-ignore
                  data-lpignore="true"
                  value={aiApiKeyInput}
                  onChange={(e) => setAiApiKeyInput(e.target.value)}
                  placeholder={ai.has_api_key ? "•••••••• (leave blank to keep)" : activePreset.keyHint}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 focus:border-emerald-500 focus:outline-none"
                />
              </label>
            </>
          )}
        </div>

        <div className="flex flex-wrap gap-5 text-xs text-slate-300">
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={ai.redact_private_ips}
              onChange={(e) => setAi({ ...ai, redact_private_ips: e.target.checked })}
              className="rounded border-slate-700 bg-slate-950 text-emerald-500"
            />
            Redact RFC1918 LAN IPs before sending prompts to LLM
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={ai.allow_config_proposals}
              onChange={(e) => setAi({ ...ai, allow_config_proposals: e.target.checked })}
              className="rounded border-slate-700 bg-slate-950 text-emerald-500"
            />
            Allow AI Copilot to stage transactional firewall diffs
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 pt-1">
          <button
            type="button"
            disabled={testing}
            onClick={() => void handleTest()}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:border-cyan-500/50 px-3.5 py-2 text-xs font-medium text-cyan-300 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${testing ? "animate-spin" : ""}`} />
            {testing ? "Testing & Discovering..." : "Test & Discover Models"}
          </button>

          <button
            type="button"
            disabled={saving}
            onClick={() => void handleSave()}
            className="flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? "Saving..." : "Save AI Settings"}
          </button>
        </div>

        {testResult && (
          <div
            className={`rounded-lg border p-3.5 text-xs space-y-2 ${
              testResult.ok
                ? "border-emerald-500/40 bg-emerald-950/20 text-emerald-200"
                : "border-rose-500/40 bg-rose-950/20 text-rose-200"
            }`}
          >
            <div className="flex items-center gap-2 font-medium">
              {testResult.ok ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              ) : (
                <XCircle className="h-4 w-4 text-rose-400" />
              )}
              <span>
                {testResult.ok
                  ? `Connected in ${testResult.latency_ms} ms — "${testResult.reply_preview}"`
                  : `Connection failed (${testResult.latency_ms} ms): ${testResult.error}`}
              </span>
            </div>

            {testResult.models.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <span className="text-slate-400">Discovered models:</span>
                {testResult.models.map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => setAi((prev) => ({ ...prev, model: m }))}
                    className="rounded-full border border-emerald-500/30 bg-slate-950 px-2.5 py-0.5 font-mono text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                  >
                    {m}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* 1b. Modules & Add-Ons + A/B System Slots */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <Layers className="h-4 w-4 text-emerald-400" />
              Modules &amp; Add-Ons
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Enable or hide optional router companions and discover add-on packages in{" "}
              <code className="font-mono text-slate-300">/var/lib/malachite/modules/</code>.
            </p>
          </div>
          <button
            type="button"
            disabled={savingModules}
            onClick={() => void handleSaveModules()}
            className="flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white"
          >
            <Save className="h-3.5 w-3.5" />
            {savingModules ? "Saving..." : "Save Modules"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <label className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={modCfg.wireless_ap.enabled}
              onChange={(e) => {
                const enabled = e.target.checked;
                setModCfg((prev) => ({
                  ...prev,
                  wireless_ap: { ...prev.wireless_ap, enabled },
                }));
              }}
              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-500"
            />
            <div>
              <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                <Wifi className="h-3.5 w-3.5 text-cyan-400" />
                Wireless AP Companion (Opt-In)
              </div>
              <div className="text-slate-400 mt-0.5">
                Shows the Wireless AP tab for managing an external OpenWrt LAN access point.
              </div>
            </div>
          </label>

          <label className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={modCfg.suricata_ids_enabled}
              onChange={(e) =>
                setModCfg((prev) => ({ ...prev, suricata_ids_enabled: e.target.checked }))
              }
              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-500"
            />
            <div>
              <div className="font-semibold text-slate-100">Suricata 7 IDS/IPS Engine</div>
              <div className="text-slate-400 mt-0.5">
                Deep packet signature ruleset correlated into Malachite ML baselines.
              </div>
            </div>
          </label>

          <label className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={modCfg.local_llm_enabled}
              onChange={(e) =>
                setModCfg((prev) => ({ ...prev, local_llm_enabled: e.target.checked }))
              }
              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-500"
            />
            <div>
              <div className="font-semibold text-slate-100">On-Box Local AI (llama.cpp)</div>
              <div className="text-slate-400 mt-0.5">
                Optional local 3B security model (requires ≥ 8 GiB RAM, AVX2, and pulled GGUF weights).
              </div>
            </div>
          </label>

          <label className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-slate-950/70 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={modCfg.display_telemetry_enabled}
              onChange={(e) =>
                setModCfg((prev) => ({ ...prev, display_telemetry_enabled: e.target.checked }))
              }
              className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-500"
            />
            <div>
              <div className="font-semibold text-slate-100">LAN Display Telemetry API (/api/display)</div>
              <div className="text-slate-400 mt-0.5">
                Unauthenticated LAN JSON status endpoint on port 8088 for hardware status displays (restart required).
              </div>
            </div>
          </label>
        </div>

        {modCfg.wireless_ap.enabled && (
          <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/15 p-3.5 grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">AP Stats CGI URL</label>
              <input
                value={modCfg.wireless_ap.stats_url}
                onChange={(e) =>
                  setModCfg((prev) => ({
                    ...prev,
                    wireless_ap: { ...prev.wireless_ap, stats_url: e.target.value },
                  }))
                }
                placeholder="http://192.168.1.2:8088/cgi-bin/malachite-ap-stats"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">AP Control CGI URL</label>
              <input
                value={modCfg.wireless_ap.ctl_url}
                onChange={(e) =>
                  setModCfg((prev) => ({
                    ...prev,
                    wireless_ap: { ...prev.wireless_ap, ctl_url: e.target.value },
                  }))
                }
                placeholder="http://192.168.1.2:8088/cgi-bin/malachite-ap-ctl"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">AP LuCI / Admin URL</label>
              <input
                value={modCfg.wireless_ap.mgmt_url}
                onChange={(e) =>
                  setModCfg((prev) => ({
                    ...prev,
                    wireless_ap: { ...prev.wireless_ap, mgmt_url: e.target.value },
                  }))
                }
                placeholder="https://192.168.1.2"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">AP Control Bearer Token (optional)</label>
              <input
                type="password"
                name="wap_ctl_token"
                autoComplete="new-password"
                data-1p-ignore
                data-lpignore="true"
                value={apTokenInput}
                onChange={(e) => setApTokenInput(e.target.value)}
                placeholder={
                  modCfg.wireless_ap.auth_token === "<redacted>"
                    ? "Token saved (leave blank to keep)"
                    : "Shared AP token"
                }
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Main LAN SSID</label>
              <input
                value={modCfg.wireless_ap.main_ssid}
                onChange={(e) =>
                  setModCfg((prev) => ({
                    ...prev,
                    wireless_ap: { ...prev.wireless_ap, main_ssid: e.target.value },
                  }))
                }
                placeholder="Malachite-WiFi"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">IoT VLAN SSID</label>
              <input
                value={modCfg.wireless_ap.iot_ssid}
                onChange={(e) =>
                  setModCfg((prev) => ({
                    ...prev,
                    wireless_ap: { ...prev.wireless_ap, iot_ssid: e.target.value },
                  }))
                }
                placeholder="Malachite-IoT"
                className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </div>
          </div>
        )}

        {/* Discovered Add-Ons & Available Packages */}
        {(modulesSnap?.modules ?? []).filter((m) => m.kind !== "builtin").length > 0 && (
          <div className="space-y-2">
            <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">
              Add-On Packages
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
              {(modulesSnap?.modules ?? [])
                .filter((m) => m.kind !== "builtin")
                .map((m) => (
                  <div
                    key={m.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 flex items-start justify-between gap-2"
                  >
                    <div>
                      <div className="font-semibold text-slate-200">{m.name}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{m.description}</div>
                    </div>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-mono ${
                        m.kind === "addon" && m.enabled
                          ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                          : "bg-slate-800 text-slate-400"
                      }`}
                    >
                      {m.kind === "available_addon" ? "FUTURE ADD-ON" : m.enabled ? "INSTALLED" : "DISABLED"}
                    </span>
                  </div>
                ))}
            </div>
          </div>
        )}

        {/* A/B Immutable System Slots Card */}
        {slots && (
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-100">
                A/B Immutable System Slots:{" "}
                <span className="font-mono text-emerald-300">Active Slot {slots.active_slot}</span>
                {slots.inactive_slot !== "N/A" && (
                  <span className="text-slate-400 font-mono"> • Standby Slot {slots.inactive_slot}</span>
                )}
              </div>
              <div className="text-[11px] text-slate-400 font-mono">
                Root: {slots.root_source} • dm-verity: {slots.verity_active ? "VERIFIED" : "RW/Dev"} •
                Boot Health:{" "}
                {slots.boot_blessed === true
                  ? "BLESSED GOOD"
                  : slots.boot_blessed === false
                    ? "UNBLESSED"
                    : "N/A"}
              </div>
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              CLI OTA: <span className="text-cyan-300">malachite-ota status | install | rollback</span>
            </div>
          </div>
        )}
      </div>

      {/* 2. Malachite OS Appliance & Hardware NICs */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold text-slate-100 flex items-center gap-2">
            <HardDrive className="h-4 w-4 text-cyan-400" />
            Malachite OS Appliance &amp; Linux Dataplane
          </h3>
          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-mono text-emerald-300">
            {system?.os_name ?? "Malachite OS v0.1.0-alpha (malachiteos.com)"}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400 flex items-center gap-1.5">
              <Cpu className="h-3.5 w-3.5 text-cyan-400" /> Linux Kernel
            </div>
            <div className="mt-1 font-mono text-slate-100 truncate">
              {system?.kernel_release ?? "—"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400 flex items-center gap-1.5">
              <HardDrive className="h-3.5 w-3.5 text-emerald-400" /> A/B Root Slot
            </div>
            <div className="mt-1 font-mono text-emerald-300">{system?.active_slot ?? "—"}</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400 flex items-center gap-1.5">
              <Database className="h-3.5 w-3.5 text-indigo-400" /> SQLite WAL Store
            </div>
            <div className="mt-1 font-mono text-slate-100 truncate">
              {system?.sqlite_path ?? "—"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-slate-400 flex items-center gap-1.5">
              <Network className="h-3.5 w-3.5 text-amber-400" /> Aya eBPF XDP
            </div>
            <div className="mt-1 font-mono text-slate-100">
              {system?.ebpf_loaded ? "Attached (NIC Driver)" : "Dev Simulation Mode"}
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Interface</th>
                <th className="py-2 pr-3">Driver / PCIe</th>
                <th className="py-2 pr-3">State</th>
                <th className="py-2 pr-3">MAC Address</th>
                <th className="py-2 pr-3">MTU / Speed</th>
                <th className="py-2">Counters (RX / TX)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(system?.nics ?? []).map((nic) => (
                <tr key={nic.name} className="hover:bg-slate-800/30">
                  <td className="py-2 pr-3 font-mono font-medium text-slate-100">{nic.name}</td>
                  <td className="py-2 pr-3 font-mono text-[11px]">
                    <div className="flex items-center gap-1.5">
                      <span className="text-cyan-300">{nic.driver}</span>
                      {nic.xdp_native_capable && (
                        <span className="rounded bg-emerald-500/20 border border-emerald-500/40 px-1.5 py-0.5 text-[9px] font-semibold text-emerald-300">
                          NATIVE XDP
                        </span>
                      )}
                    </div>
                    {nic.pci_slot && <div className="text-slate-500 text-[10px]">{nic.pci_slot}</div>}
                  </td>
                  <td className="py-2 pr-3">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-mono uppercase ${
                        nic.operstate === "up"
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "bg-slate-800 text-slate-400"
                      }`}
                    >
                      {nic.operstate}
                    </span>
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400">{nic.mac || "—"}</td>
                  <td className="py-2 pr-3 font-mono text-slate-300">
                    {nic.mtu} {nic.speed_mbps ? `• ${nic.speed_mbps} Mbps` : ""}
                  </td>
                  <td className="py-2 font-mono text-slate-300">
                    ↓{formatBytes(nic.rx_bytes)} / ↑{formatBytes(nic.tx_bytes)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3. Admin Password Rotation */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div>
          <h3 className="font-semibold text-slate-100 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-emerald-400" />
            Admin Console Password
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Rotate the appliance administrator password (minimum 12 characters). Persisted hashed at mode 0600 in <code className="font-mono">/var/lib/malachite/admin.auth</code>.
          </p>
        </div>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!currentPw || newPw.length < 12) {
              onNotify("New password must be at least 12 characters.");
              return;
            }
            setRotatingPw(true);
            try {
              await api.changePassword(currentPw, newPw);
              setCurrentPw("");
              setNewPw("");
              window.dispatchEvent(new CustomEvent("malachite:password-rotated"));
              onNotify("Admin password rotated successfully (initial bootstrap password removed).");
              void loadAll();
            } catch (err) {
              onNotify(`Password change failed: ${String(err)}`);
            } finally {
              setRotatingPw(false);
            }
          }}
          className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs"
        >
          <input
            type="password"
            name="malachite_current_pw"
            autoComplete="new-password"
            data-1p-ignore
            data-lpignore="true"
            value={currentPw}
            onChange={(e) => setCurrentPw(e.target.value)}
            placeholder="Current password"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
          />
          <input
            type="password"
            name="malachite_new_pw"
            autoComplete="new-password"
            data-1p-ignore
            data-lpignore="true"
            value={newPw}
            onChange={(e) => setNewPw(e.target.value)}
            placeholder="New password (12+ chars)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
          />
          <button
            type="submit"
            disabled={rotatingPw}
            className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 font-semibold text-white disabled:opacity-50"
          >
            {rotatingPw ? "Rotating..." : "Rotate Admin Password"}
          </button>
        </form>
      </div>

      {/* 4. Scoped API Automation Tokens & Declarative GitOps Backup */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold text-slate-100 flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-amber-400" />
              Automation API Tokens &amp; GitOps Config Backup
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Issue scoped `mlc_api_...` tokens for Terraform, Home Assistant, or CI pipelines, and export declarative snapshots.
            </p>
          </div>
          <button
            type="button"
            onClick={async () => {
              const snap = await api.exportConfig();
              const blob = new Blob([JSON.stringify(snap, null, 2)], { type: "application/json" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = `malachite-os-backup-rev${String(snap.revision ?? 1)}.json`;
              a.click();
              window.setTimeout(() => URL.revokeObjectURL(url), 250);
              onNotify("Exported declarative Malachite OS GitOps snapshot (.json)");
            }}
            className="flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-1.5 text-xs font-medium text-cyan-300"
          >
            <Download className="h-3.5 w-3.5" /> Export Full GitOps JSON
          </button>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!tokenName.trim()) return;
            const res = await api.createApiToken(tokenName.trim(), tokenScope);
            setNewTokenPlain(res.plaintext_token);
            setTokenName("");
            onNotify(`Created ${res.record.scope} API token "${res.record.name}"`);
            void loadAll();
          }}
          className="flex flex-wrap gap-2 text-xs"
        >
          <input
            value={tokenName}
            onChange={(e) => setTokenName(e.target.value)}
            placeholder="Token label (e.g. HomeAssistant-Telemetry, Terraform-Prod)"
            className="flex-1 min-w-[220px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
          />
          <select
            value={tokenScope}
            onChange={(e) => setTokenScope(e.target.value as "read_only" | "read_write" | "admin")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-slate-100"
          >
            <option value="read_only">read_only (Telemetry)</option>
            <option value="read_write">read_write (Ops)</option>
            <option value="admin">admin (Full Control)</option>
          </select>
          <button
            type="submit"
            className="flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-1.5 font-semibold text-white"
          >
            <Plus className="h-3.5 w-3.5" /> Mint API Token
          </button>
        </form>

        {newTokenPlain && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-950/20 p-3 text-xs space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="text-amber-300 font-semibold">
                Copy this API token now — it is hashed with SHA-256 and clears automatically:
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(newTokenPlain);
                    setNewTokenPlain(null);
                  }}
                  className="rounded border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 px-2 py-0.5 text-[11px] font-medium text-emerald-200"
                >
                  Copy &amp; Dismiss
                </button>
                <button
                  type="button"
                  onClick={() => setNewTokenPlain(null)}
                  className="rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300"
                >
                  Dismiss
                </button>
              </div>
            </div>
            <div className="font-mono text-emerald-300 break-all bg-slate-950 rounded px-2.5 py-1.5">
              {newTokenPlain}
            </div>
          </div>
        )}

        {tokens.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-1.5 pr-3">Label</th>
                  <th className="py-1.5 pr-3">Prefix</th>
                  <th className="py-1.5 pr-3">Scope</th>
                  <th className="py-1.5 text-right">Revoke</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td className="py-2 pr-3 font-medium text-slate-100">{t.name}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{t.prefix}…</td>
                    <td className="py-2 pr-3 font-mono text-slate-400">{t.scope}</td>
                    <td className="py-2 text-right">
                      <button
                        type="button"
                        onClick={async () => {
                          if (!window.confirm(`Revoke API token "${t.name}"? Integrations using it will immediately receive 401.`)) return;
                          await api.revokeApiToken(t.id);
                          onNotify(`Revoked API token "${t.name}"`);
                          void loadAll();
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
      </div>

      {/* 3b. System Identity, Native TLS, Config Import, AI Memory & Power */}
      <SystemAdminPanels onNotify={onNotify} onConfigImported={() => void loadAll()} />

      {/* 4. Immutable Security Audit Log */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold text-slate-100 flex items-center gap-2">
            <ScrollText className="h-4 w-4 text-emerald-400" />
            Security Audit Log (SQLite WAL)
          </h3>
          <div className="flex items-center gap-2">
            <input
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
              placeholder="Filter actor, action, target..."
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200 placeholder-slate-500"
            />
            <button
              type="button"
              onClick={() => void loadAll()}
              className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-300 hover:border-emerald-500/40"
            >
              <RefreshCw className="h-3 w-3" /> Refresh
            </button>
          </div>
        </div>

        <div className="overflow-x-auto max-h-72 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Target</th>
                <th className="py-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {audit
                .filter((entry) => {
                  const q = auditFilter.trim().toLowerCase();
                  if (!q) return true;
                  return (
                    entry.actor.toLowerCase().includes(q) ||
                    entry.action.toLowerCase().includes(q) ||
                    entry.target.toLowerCase().includes(q) ||
                    entry.details.toLowerCase().includes(q)
                  );
                })
                .map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-800/30">
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                    {new Date(entry.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-2 pr-3 font-mono text-cyan-300">{entry.actor}</td>
                  <td className="py-2 pr-3 font-mono text-emerald-300">{entry.action}</td>
                  <td className="py-2 pr-3 font-mono text-slate-200">{entry.target}</td>
                  <td className="py-2 text-slate-400">{entry.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
