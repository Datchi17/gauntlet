#!/usr/bin/env python3
"""Gauntlet mission pipeline — one command, scan in, report out.

Stages: recon (ingest nmap -oX, or --run it) -> CVE enrichment (NVD) -> exploit
matching (searchsploit) -> triage ("attack this first") -> report (markdown draft).
Writes findings.json + report.md and prints the attack order.

**Authorized engagements only** — see docs/SCOPE.md.

Usage:
  python3 engage/run.py scan.xml --target "ACME web box"
  python3 engage/run.py --run 10.10.0.11 --target "ACME"     # scan it ourselves
  python3 engage/run.py scan.xml --provider ollama           # on-box LLM triage
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import exploits  # noqa: E402
import recon  # noqa: E402
import report  # noqa: E402
import resources  # noqa: E402
import triage  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet mission pipeline (authorized use only)")
    p.add_argument("nmap_xml", type=Path, nargs="?", help="nmap -oX file to ingest")
    p.add_argument("--run", metavar="TARGET", help="run nmap -sV against an AUTHORIZED target")
    p.add_argument("--full", action="store_true", help="with --run: all 65535 ports (-p-)")
    p.add_argument("--scripts", action="store_true", help="with --run: default scripts (-sC)")
    p.add_argument("--target", default="", help="engagement name for the report title")
    p.add_argument("--offline", action="store_true", help="NVD cache only, no network")
    p.add_argument("--api-key", help="NVD API key (optional)")
    p.add_argument("--provider", choices=["api", "ollama", "dry-run", "replay"],
                   help="LLM for triage (default: deterministic, offline)")
    p.add_argument("--web", action="store_true",
                   help="run nuclei on each discovered web service (live, authorized target)")
    p.add_argument("--web-dirs", action="store_true", help="with --web, also ffuf for endpoints")
    p.add_argument("-w", "--wordlist", default=resources.wordlist())
    p.add_argument("--outdir", type=Path, default=HERE / "reports")
    args = p.parse_args()

    if args.run:
        print(f"[1/4] recon: nmap against {args.run} — authorized only (docs/SCOPE.md)...",
              file=sys.stderr)
        findings = recon.run_nmap(args.run, full=args.full, scripts=args.scripts)
        stem = re.sub(r"[^A-Za-z0-9._-]", "_", args.run)
    elif args.nmap_xml and args.nmap_xml.exists():
        print(f"[1/4] recon: ingesting {args.nmap_xml}...", file=sys.stderr)
        findings = recon.parse_nmap(args.nmap_xml)
        stem = args.nmap_xml.stem
    else:
        sys.exit("give an nmap -oX file, or --run <authorized-target>")
    if not findings:
        sys.exit("no open services found")

    recon.enrich(findings, online=not args.offline, api_key=args.api_key)

    if args.web:
        import webenum
        targets = webenum.web_targets(findings)
        print(f"[web] enumerating {len(targets)} web service(s) "
              f"(nuclei{'+ffuf' if args.web_dirs else ''}) — authorized only...", file=sys.stderr)
        nres = []
        for f, url in targets:
            if args.web_dirs:
                webenum.attach_endpoints(findings, webenum.run_ffuf(url, args.wordlist))
            nres += webenum.run_nuclei(url)
        print(f"[web] {webenum.nuclei_to_findings(findings, nres)} web-vuln findings added",
              file=sys.stderr)

    print("[2/4] exploits: matching Exploit-DB via searchsploit...", file=sys.stderr)
    exploits.add_exploits(findings)

    prov = None
    if args.provider:
        import providers
        if args.provider == "api":
            print("[triage] opsec: --provider api sends findings off-box (Groq).", file=sys.stderr)
        prov = providers.get(args.provider)
    print(f"[3/4] triage: ranking ({'LLM' if prov else 'deterministic'})...", file=sys.stderr)
    findings = triage.triage(findings, prov)
    print("[4/4] report: rendering...", file=sys.stderr)

    args.outdir.mkdir(parents=True, exist_ok=True)
    fjson = args.outdir / f"{stem}.findings.json"
    fmd = args.outdir / f"{stem}.report.md"
    fjson.write_text(json.dumps({"findings": findings}, indent=2) + "\n")
    fmd.write_text(report.render(findings, target=args.target or stem))

    print(triage.summarize(findings))
    print(f"[+] findings: {fjson}\n[+] report:   {fmd}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
