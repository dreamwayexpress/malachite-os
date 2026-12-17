#!/usr/bin/env python3
"""Export real labeled device baselines, operator AI memory, and verified DNS FP rulings
from a live Malachite OS SQLite DB into incremental SFT examples for continual fine-tuning
of Malachite-NetSec v3."""

import json
import sqlite3
import sys
from pathlib import Path

from generate_dataset import SYSTEM_PROMPTS

SYSTEM_PROMPT = SYSTEM_PROMPTS[0]


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: export_router_feedback.py <path/to/malachite.db> [output.jsonl]")
        return 1
    db_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent / "data" / "router_feedback.jsonl"

    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    rows = []

    # 1. Real learned device baselines from the live router
    try:
        for ip, payload_json in cur.execute("SELECT ip, profile_json FROM device_baselines"):
            dev = json.loads(payload_json)
            host = dev.get("hostname", ip)
            vendor = dev.get("vendor", "Endpoint")
            zone = dev.get("zone", "LAN")
            domains = dev.get("known_domains", [])[:8]
            ja4s = dev.get("known_ja4s", [])[:5]
            trusted = dev.get("trusted_indicators", [])
            flows = dev.get("total_flows", 0)
            if not domains and not trusted and flows < 10:
                continue
            user = (
                f"Summarize the learned baseline for real local endpoint {host} ({ip}, vendor {vendor}, zone {zone}). "
                f"Observed flows: {flows}. Observed domains: {', '.join(domains) or 'none'}. "
                f"Known JA4s: {len(ja4s)}. Trusted overrides: {', '.join(trusted) or 'none'}."
            )
            assistant = (
                f"`{host}` (`{ip}`, `{vendor}`, zone `{zone}`) is an established local endpoint with {flows} baseline flows, "
                f"{len(ja4s)} learned TLS JA4 fingerprint(s), and benign domains ({', '.join(domains[:5]) or 'baseline learning'}). "
                f"Treat its learned indicators as benign baseline:\n\n"
                f"```json\n{json.dumps({'verdict': 'benign_baseline', 'action': 'observe_only', 'ip': ip, 'hostname': host, 'zone': zone}, indent=2)}\n```"
            )
            rows.append({
                "category": "live_router_baseline",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user},
                    {"role": "assistant", "content": assistant},
                ],
            })
    except sqlite3.OperationalError as e:
        print(f"Note (device_baselines): {e}")

    # 2. Real operator AI memory & topology notes
    try:
        for kind, subject, note in cur.execute("SELECT kind, subject, note FROM ai_memory ORDER BY id ASC"):
            if kind not in ("topology_note", "fp_policy", "operator_feedback"):
                continue
            note_l = (note or "").lower()
            if kind == "operator_feedback":
                is_mal = "[verdict:malicious]" in note_l or "as malicious" in note_l
                is_ben = "[verdict:benign]" in note_l or "as benign" in note_l or "false positive" in note_l
                if is_mal and not is_ben:
                    verdict = {
                        "verdict": "malicious_operator_verified",
                        "action": "confirm_malicious",
                        "subject": subject,
                        "kind": kind,
                    }
                    assistant = (
                        f"**Operator-Verified Threat (`{subject}`):** {note}\n\n"
                        f"Maintain escalated containment / XDP block on confirmed malicious indicators:\n\n"
                        f"```json\n{json.dumps(verdict, indent=2)}\n```"
                    )
                elif is_ben and not is_mal:
                    verdict = {
                        "verdict": "benign_operator_verified",
                        "action": "mark_benign",
                        "subject": subject,
                        "kind": kind,
                    }
                    assistant = (
                        f"**Operator-Verified Baseline (`{subject}`):** {note}\n\n"
                        f"Respect this operator ruling in future triage and avoid false-positive quarantine:\n\n"
                        f"```json\n{json.dumps(verdict, indent=2)}\n```"
                    )
                else:
                    print(f"Skipping ambiguous operator_feedback row for {subject!r}")
                    continue
            else:
                verdict = {
                    "verdict": "benign_operator_verified",
                    "action": "mark_benign",
                    "subject": subject,
                    "kind": kind,
                }
                assistant = (
                    f"**Operator-Verified Baseline (`{subject}`):** {note}\n\n"
                    f"Respect this operator ruling in future triage and avoid false-positive quarantine:\n\n"
                    f"```json\n{json.dumps(verdict, indent=2)}\n```"
                )
            user = f"Operator ruling check for `{subject}` (memory kind `{kind}`): what is the confirmed baseline status and expected handling?"
            rows.append({
                "category": "live_router_baseline",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user},
                    {"role": "assistant", "content": assistant},
                ],
            })
    except sqlite3.OperationalError as e:
        print(f"Note (ai_memory): {e}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"Exported {len(rows)} live router baseline & memory examples -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
