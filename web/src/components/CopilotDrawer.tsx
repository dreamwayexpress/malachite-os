import { useEffect, useState } from "react";
import { Bot, CheckCircle2, Send, ShieldAlert, Sparkles, Terminal, X } from "lucide-react";
import { api } from "../api";
import type { CopilotResponse, ProposedAction } from "../types";

interface Message {
  role: "user" | "assistant";
  content: string;
  response?: CopilotResponse;
}

interface Props {
  open: boolean;
  onClose: () => void;
  initialPrompt?: string;
  onActionApplied: (msg: string) => void;
}

const QUICK_PROMPTS = [
  "Summarize live security posture & top anomalies",
  "Write an atomic nftables policy rule to block IoT VLAN 10 (br-lan.10, 192.168.10.0/24) from initiating connections to our main LAN on br-lan (192.168.1.0/24) while still permitting internet egress over wan0.",
  "Check CAKE anti-bufferbloat status & gaming latency",
  "Inspect active LAN devices and tell me if anything looks malicious",
];

function extractNftBlocks(text: string): string[] {
  const blocks: string[] = [];
  const re = /```nft\s*\n([\s\S]*?)```/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const code = match[1].trim();
    if (code) blocks.push(code);
  }
  return blocks;
}

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return (
        <strong key={i} className="font-semibold text-slate-50">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return (
        <code
          key={i}
          className="rounded bg-slate-800/90 border border-slate-700/60 px-1 py-0.5 font-mono text-[12px] text-emerald-300"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <span key={i}>{tok}</span>;
  });
}

function FormattedCopilotMessage({ content }: { content: string }) {
  const segments = content.split(/(```[\w-]*\s*\n[\s\S]*?```)/g);
  return (
    <div className="space-y-2 font-sans text-sm leading-relaxed">
      {segments.map((seg, sIdx) => {
        const fence = seg.match(/^```([\w-]*)\s*\n([\s\S]*?)```$/);
        if (fence) {
          const lang = (fence[1] || "code").toLowerCase();
          const code = fence[2].trimEnd();
          return (
            <div
              key={sIdx}
              className="rounded-lg border border-slate-800 bg-slate-950/90 overflow-hidden"
            >
              <div className="border-b border-slate-800/80 px-2.5 py-1 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                {lang}
              </div>
              <pre className="overflow-x-auto p-2.5 font-mono text-xs text-cyan-200 leading-snug">
                {code}
              </pre>
            </div>
          );
        }
        const lines = seg.split("\n");
        return (
          <div key={sIdx} className="space-y-1">
            {lines.map((line, lIdx) => {
              const trimmed = line.trim();
              if (!trimmed) return null;
              if (trimmed.startsWith("### ")) {
                return (
                  <div key={lIdx} className="font-semibold text-emerald-300 pt-1">
                    {renderInlineMarkdown(trimmed.slice(4))}
                  </div>
                );
              }
              if (trimmed.startsWith("- ") || trimmed.startsWith("• ")) {
                return (
                  <div key={lIdx} className="flex items-start gap-2 pl-1">
                    <span className="text-emerald-400 select-none">•</span>
                    <span>{renderInlineMarkdown(trimmed.slice(2))}</span>
                  </div>
                );
              }
              return <p key={lIdx}>{renderInlineMarkdown(line)}</p>;
            })}
          </div>
        );
      })}
    </div>
  );
}

export function CopilotDrawer({ open, onClose, initialPrompt, onActionApplied }: Props) {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      content:
        "I'm **Malachite AI**, connected directly to your router's live DPI, adaptive ML baselines, and transactional firewall engine. Ask me to investigate anomalies, explain device risk scores, or draft safe `commit-confirm` firewall rules.",
    },
  ]);
  const [input, setInput] = useState(initialPrompt ?? "");
  const [loading, setLoading] = useState(false);
  const [appliedKeys, setAppliedKeys] = useState<Record<string, boolean>>({});
  const [nftStatus, setNftStatus] = useState<
    Record<string, { state: "idle" | "checking" | "valid" | "pending" | "applied" | "error"; msg: string }>
  >({});

  useEffect(() => {
    if (open && initialPrompt) {
      setInput(initialPrompt);
    }
  }, [open, initialPrompt]);

  if (!open) return null;

  const sendPrompt = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || loading) return;
    setMessages((prev) => [...prev, { role: "user", content: trimmed }]);
    setInput("");
    setLoading(true);
    try {
      const resp = await api.chatAi(trimmed);
      setMessages((prev) => [
        ...prev,
        { role: "assistant", content: resp.answer, response: resp },
      ]);
    } catch (e) {
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: `Failed to reach Malachite AI endpoint: ${String(e)}`,
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const applyProposal = async (key: string, action: ProposedAction) => {
    try {
      if (action.kind === "quarantine_device") {
        await api.quarantineDevice(action.target_ip, action.reason);
        onActionApplied(`Quarantined ${action.target_ip} at XDP layer`);
      } else if (action.kind === "block_external_ip") {
        await api.blockIp(action.target_ip, action.reason);
        onActionApplied(`Installed XDP DROP rule for ${action.target_ip}`);
      } else if (action.kind === "add_firewall_rule") {
        await api.addFirewallRule(action.rule);
        onActionApplied(`Staged firewall rule "${action.rule.name}" (60s commit-confirm active)`);
      }
      setAppliedKeys((prev) => ({ ...prev, [key]: true }));
    } catch (e) {
      onActionApplied(`Error applying action: ${String(e)}`);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-sm">
      <div className="flex h-full w-full max-w-lg flex-col border-l border-slate-800 bg-slate-950 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
              <Sparkles className="h-5 w-5" />
            </div>
            <div>
              <h2 className="font-semibold text-slate-100">Malachite AI Copilot</h2>
              <p className="text-xs text-slate-400">Scoped router tools • Transactional config diffs</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {QUICK_PROMPTS.map((q) => (
              <button
                key={q}
                onClick={() => sendPrompt(q)}
                className="rounded-full border border-slate-800 bg-slate-900/90 px-3 py-1 text-xs text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300 transition"
              >
                {q}
              </button>
            ))}
          </div>

          {messages.map((m, idx) => (
            <div
              key={idx}
              className={`rounded-xl p-3.5 text-sm leading-relaxed ${
                m.role === "user"
                  ? "ml-10 bg-emerald-500/15 border border-emerald-500/30 text-emerald-50"
                  : "mr-4 bg-slate-900 border border-slate-800 text-slate-200"
              }`}
            >
              <div className="mb-1.5 flex items-center justify-between text-[11px] uppercase tracking-wider text-slate-400">
                <span className="flex items-center gap-1.5">
                  {m.role === "assistant" && <Bot className="h-3.5 w-3.5 text-emerald-400" />}
                  {m.role === "user" ? "Operator" : m.response?.provider_used ?? "Malachite AI"}
                </span>
              </div>

              <FormattedCopilotMessage content={m.content} />

              {m.role === "assistant" &&
                extractNftBlocks(m.content).map((snippet, nIdx) => {
                  const nKey = `nft-${idx}-${nIdx}`;
                  const st = nftStatus[nKey];
                  return (
                    <div
                      key={nKey}
                      className="mt-3 rounded-lg border border-cyan-500/30 bg-slate-950/90 p-2.5 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-mono text-cyan-300 flex items-center gap-1.5">
                          <Terminal className="h-3.5 w-3.5" />
                          Verified Kernel nftables Block #{nIdx + 1}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={async () => {
                              setNftStatus((p) => ({ ...p, [nKey]: { state: "checking", msg: "Running nft -c -f..." } }));
                              try {
                                const res = await api.validateAiNft(snippet);
                                setNftStatus((p) => ({
                                  ...p,
                                  [nKey]: { state: res.validated ? "valid" : "error", msg: res.message },
                                }));
                              } catch (e) {
                                setNftStatus((p) => ({ ...p, [nKey]: { state: "error", msg: String(e) } }));
                              }
                            }}
                            className="rounded-md border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 px-2.5 py-1 text-[11px] font-medium text-cyan-200 transition"
                          >
                            Verify (nft -c)
                          </button>
                          <button
                            disabled={st?.state === "applied"}
                            onClick={async () => {
                              if (st?.state === "pending") {
                                try {
                                  const c = await api.confirmAiNft();
                                  setNftStatus((p) => ({
                                    ...p,
                                    [nKey]: c.confirmed
                                      ? { state: "applied", msg: "Confirmed — change kept permanently." }
                                      : { state: "error", msg: c.message ?? "Confirm window expired; change was auto-reverted." },
                                  }));
                                  if (c.confirmed) onActionApplied("Confirmed AI nftables change");
                                } catch (e) {
                                  setNftStatus((p) => ({ ...p, [nKey]: { state: "error", msg: String(e) } }));
                                }
                                return;
                              }
                              const ok = window.confirm(
                                "Apply this AI-generated nftables snippet to the live kernel?\n\n" +
                                  snippet.slice(0, 600) +
                                  (snippet.length > 600 ? "\n…" : "") +
                                  "\n\nIt auto-reverts in 60s unless you click Keep Change."
                              );
                              if (!ok) return;
                              setNftStatus((p) => ({ ...p, [nKey]: { state: "checking", msg: "Applying atomically..." } }));
                              try {
                                const res = await api.applyAiNft(snippet);
                                setNftStatus((p) => ({
                                  ...p,
                                  [nKey]: res.applied
                                    ? { state: "pending", msg: `Applied — auto-reverts at ${res.confirm_deadline ? new Date(res.confirm_deadline).toLocaleTimeString() : "60s"} unless kept.` }
                                    : { state: "error", msg: res.message },
                                }));
                                if (res.applied) onActionApplied("Applied AI nftables block (pending 60s confirm)");
                              } catch (e) {
                                setNftStatus((p) => ({ ...p, [nKey]: { state: "error", msg: String(e) } }));
                              }
                            }}
                            className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                              st?.state === "applied"
                                ? "bg-emerald-950 text-emerald-400 border border-emerald-800 cursor-default"
                                : "bg-emerald-600 hover:bg-emerald-500 text-white"
                            }`}
                          >
                            {st?.state === "applied" ? "Applied" : st?.state === "pending" ? "Keep Change" : "Apply (60s confirm)"}
                          </button>
                        </div>
                      </div>
                      {st && (
                        <div
                          className={`text-[11px] font-mono px-2 py-1 rounded ${
                            st.state === "pending"
                              ? "bg-amber-950/60 text-amber-300 border border-amber-500/30"
                              : st.state === "valid" || st.state === "applied"
                              ? "bg-emerald-950/60 text-emerald-300 border border-emerald-500/30"
                              : st.state === "error"
                              ? "bg-rose-950/60 text-rose-300 border border-rose-500/30"
                              : "bg-slate-900 text-slate-300"
                          }`}
                        >
                          {st.msg}
                        </div>
                      )}
                    </div>
                  );
                })}

              {m.response && m.response.tool_calls.length > 0 && (
                <div className="mt-3 space-y-1 border-t border-slate-800 pt-2.5">
                  {m.response.tool_calls.map((tc, tIdx) => (
                    <div
                      key={tIdx}
                      className="flex items-center gap-2 text-xs text-slate-400 font-mono"
                    >
                      <Terminal className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                      <span className="text-cyan-300">{tc.tool}</span>
                      <span className="truncate">— {tc.summary}</span>
                    </div>
                  ))}
                </div>
              )}

              {m.response && m.response.proposed_actions.length > 0 && (
                <div className="mt-3 space-y-2 border-t border-slate-800 pt-3">
                  <div className="text-xs font-medium text-amber-300 flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Proposed Actions (Requires Approval)
                  </div>
                  {m.response.proposed_actions.map((act, aIdx) => {
                    const key = `${idx}-${aIdx}`;
                    const done = appliedKeys[key];
                    return (
                      <div
                        key={key}
                        className="rounded-lg border border-slate-700/80 bg-slate-950/90 p-2.5 flex items-center justify-between gap-3"
                      >
                        <div className="text-xs text-slate-200">{act.description}</div>
                        <button
                          disabled={done}
                          onClick={() => applyProposal(key, act)}
                          className={`shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium flex items-center gap-1 transition ${
                            done
                              ? "bg-emerald-950 text-emerald-400 border border-emerald-800 cursor-default"
                              : "bg-emerald-600 hover:bg-emerald-500 text-white"
                          }`}
                        >
                          {done ? (
                            <>
                              <CheckCircle2 className="h-3.5 w-3.5" /> Applied
                            </>
                          ) : (
                            "Apply"
                          )}
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          ))}

          {loading && (
            <div className="text-xs text-emerald-400 animate-pulse px-2">
              Querying live DPI & adaptive baselines...
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void sendPrompt(input);
          }}
          className="border-t border-slate-800 p-3 flex items-center gap-2"
        >
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about anomalies, devices, or propose firewall rules..."
            className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="rounded-lg bg-emerald-600 p-2.5 text-white hover:bg-emerald-500 disabled:opacity-40 transition"
          >
            <Send className="h-4 w-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
