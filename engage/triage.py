#!/usr/bin/env python3
"""Gauntlet triage — "attack this first." Rank the findings by exploitability so you
spend your time on the box's real way in, not reading 88 Apache CVEs.

Two modes:
  - deterministic (default, offline, safe): rank by exploit-backed > CVE count.
  - LLM (opt-in, --provider): a model RANKS and justifies the findings. Closed
    vocabulary for safety — it may only reference finding IDs that exist, must not
    invent hosts/CVEs/commands, and never runs anything. Its "first_check" is a
    *non-destructive* verification suggestion (verify-before-you-fire), not an exploit.

**Authorized engagements only** (docs/SCOPE.md). **Opsec:** `--provider api` sends your
findings to an external API (Groq); use `--provider ollama` to keep it on-box.

Usage:
  python3 engage/triage.py engage/findings.json                 # deterministic
  python3 engage/triage.py engage/findings.json --provider api  # LLM-assisted
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "ai"))
sys.path.insert(0, str(HERE))
import recon  # noqa: E402  (script_flags)

PRIO_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _exploit_backed(f: dict) -> bool:
    return any(e.get("cve_match") for e in f.get("exploits", [])) or bool(f.get("exploits"))


def deterministic_rank(findings: list[dict]) -> list[dict]:
    """Offline priority: a quick-win script beats a matched exploit beats raw CVE
    count beats a bare open port."""
    def key(f):
        return (not recon.script_flags(f), not _exploit_backed(f),
                -len(f.get("cves", [])), f.get("port", 0))
    ranked = sorted(findings, key=key)
    for i, f in enumerate(ranked):
        qw = recon.script_flags(f)
        f["triage"] = {
            "rank": i + 1,
            "priority": "high" if qw or _exploit_backed(f) else "medium" if f.get("cves") else "info",
            "reason": (f"nmap flagged: {', '.join(qw)}" if qw
                       else "public exploit matches a detected CVE" if any(e.get("cve_match")
                       for e in f.get("exploits", []))
                       else "exploit matches this service" if f.get("exploits")
                       else f"{len(f['cves'])} known CVEs for this version" if f.get("cves")
                       else "open service, no known CVE"),
            "first_check": "", "by": "deterministic",
        }
    return ranked


def _finding_label(i: int, f: dict) -> str:
    svc = (f.get("product", "") + " " + f.get("version", "")).strip() or f.get("service", "")
    ex = "yes" if _exploit_backed(f) else "no"
    return (f"[{i}] {f['host']}:{f['port']} {f.get('service','')} {svc} | "
            f"CVEs={len(f.get('cves', []))} top={','.join(f.get('cves', [])[:3])} | exploit_match={ex}")


def build_prompt(findings: list[dict]) -> str:
    listing = "\n".join(_finding_label(i, f) for i, f in enumerate(findings))
    return (
        "You are a penetration-test triage assistant. Rank the services below by which "
        "to attack first on an AUTHORIZED engagement.\n\n"
        "Rules you MUST follow:\n"
        "- Use ONLY the integer ids shown in brackets. Do NOT invent findings, hosts, CVEs, or ids.\n"
        "- Do NOT output commands to run. 'first_check' is one SHORT, NON-destructive verification "
        "step (a version match is a hypothesis to confirm, not a finding).\n"
        "- Rank by exploitability and impact: an exploit-backed service outranks a long CVE list.\n\n"
        "Return ONLY a JSON array, each item exactly:\n"
        '{"id": <int>, "priority": "high|medium|low", "reason": "<=15 words", '
        '"first_check": "<=15 words, non-destructive"}\n\n'
        f"Services:\n{listing}\n"
    )


def parse_llm(text: str, findings: list[dict]) -> list[dict] | None:
    """Parse the model's JSON, keep only valid ids, drop anything invented."""
    m = re.search(r"\[.*\]", text, re.DOTALL)
    if not m:
        return None
    try:
        items = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    seen, ordered = set(), []
    for it in items if isinstance(items, list) else []:
        i = it.get("id")
        if not isinstance(i, int) or i < 0 or i >= len(findings) or i in seen:
            continue                    # drop hallucinated / out-of-range / duplicate ids
        seen.add(i)
        f = findings[i]
        pr = it.get("priority", "medium")
        f["triage"] = {
            "rank": len(ordered) + 1,
            "priority": pr if pr in PRIO_RANK else "medium",
            "reason": str(it.get("reason", ""))[:160],
            "first_check": str(it.get("first_check", ""))[:160],
            "by": "llm",
        }
        ordered.append(f)
    if not ordered:
        return None
    # any finding the model ignored still gets listed, after the ranked ones
    for f in findings:
        if "triage" not in f:
            f["triage"] = {"rank": len(ordered) + 1, "priority": "info",
                           "reason": "not ranked by model", "first_check": "", "by": "llm"}
            ordered.append(f)
    return ordered


def triage(findings: list[dict], provider=None) -> list[dict]:
    """LLM ranking when a provider is given and succeeds; else deterministic."""
    if provider is not None:
        try:
            out = parse_llm(provider.generate(build_prompt(findings)), findings)
            if out:
                return out
            print("[triage] model output unusable — falling back to deterministic", file=sys.stderr)
        except Exception as e:                                   # noqa: BLE001
            print(f"[triage] provider failed ({e}) — falling back to deterministic", file=sys.stderr)
    return deterministic_rank(findings)


def summarize(ranked: list[dict]) -> str:
    out = ["# Attack order (triage)", "",
           "> Priorities are leads to **verify**, not confirmed vulns. Authorized use only.", ""]
    for f in ranked:
        t = f["triage"]
        svc = (f.get("product", "") + " " + f.get("version", "")).strip() or f.get("service", "")
        dot = {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "⚪"}.get(t["priority"], "⚪")
        out.append(f"{t['rank']}. {dot} `{f['host']}:{f['port']}` **{svc}** — {t['reason']}")
        if t.get("first_check"):
            out.append(f"   ↳ verify: {t['first_check']}")
        best = next((e for e in f.get("exploits", []) if e.get("cve_match")),
                    (f.get("exploits") or [None])[0])
        if best:
            import exploits
            cmd = exploits.exploit_command(best)
            if cmd:
                out.append(f"   ↳ exploit: {cmd}")
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet triage — attack-first ranking (authorized use only)")
    p.add_argument("findings", type=Path)
    p.add_argument("--provider", choices=["api", "ollama", "dry-run", "replay"],
                   help="use an LLM to rank (default: deterministic, offline)")
    p.add_argument("--replay-file", help="for --provider replay (a saved model response)")
    args = p.parse_args()
    if not args.findings.exists():
        sys.exit(f"no findings file: {args.findings}  (run engage/recon.py first)")
    data = json.loads(args.findings.read_text())
    findings = data["findings"]

    prov = None
    if args.provider:
        import providers
        if args.provider == "api":
            print("[triage] opsec: --provider api sends findings to an external API (Groq). "
                  "Use --provider ollama to stay on-box.", file=sys.stderr)
        prov = providers.get(args.provider, file=args.replay_file)

    ranked = triage(findings, prov)
    data["findings"] = ranked
    args.findings.write_text(json.dumps(data, indent=2) + "\n")
    print(summarize(ranked))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
