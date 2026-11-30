#!/usr/bin/env python3
"""Gauntlet mission pipeline — one command, scan in, report out.

Runs all three stages: recon (nmap XML -> CVE-grounded findings) -> exploit matching
(searchsploit) -> report (markdown draft). Writes findings.json + report.md and
prints the triage table.

**Authorized engagements only** — see docs/SCOPE.md.

Usage:
  nmap -sV -oX scan.xml <authorized-target>
  python3 engage/run.py scan.xml --target "ACME web box"
  python3 engage/run.py scan.xml --offline        # NVD cache only, no network
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import exploits  # noqa: E402
import recon  # noqa: E402
import report  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet mission pipeline (authorized use only)")
    p.add_argument("nmap_xml", type=Path, help="nmap -oX output to ingest")
    p.add_argument("--target", default="", help="engagement name for the report title")
    p.add_argument("--offline", action="store_true", help="NVD cache only, no network")
    p.add_argument("--api-key", help="NVD API key (optional)")
    p.add_argument("--outdir", type=Path, default=HERE / "reports")
    args = p.parse_args()

    if not args.nmap_xml.exists():
        sys.exit(f"no such scan: {args.nmap_xml}  (run: nmap -sV -oX scan.xml <target>)")
    findings = recon.parse_nmap(args.nmap_xml)
    if not findings:
        sys.exit("no open services found in that scan")

    print(f"[1/3] recon: {len(findings)} services — enriching with NVD"
          f"{' (offline)' if args.offline else ''}...", file=sys.stderr)
    recon.enrich(findings, online=not args.offline, api_key=args.api_key)
    print("[2/3] exploits: matching Exploit-DB via searchsploit...", file=sys.stderr)
    exploits.add_exploits(findings)
    print("[3/3] report: rendering...", file=sys.stderr)

    args.outdir.mkdir(parents=True, exist_ok=True)
    stem = args.nmap_xml.stem
    fjson = args.outdir / f"{stem}.findings.json"
    fmd = args.outdir / f"{stem}.report.md"
    fjson.write_text(json.dumps({"findings": findings}, indent=2) + "\n")
    fmd.write_text(report.render(findings, target=args.target or stem))

    print(recon.summarize(findings))
    print(f"[+] findings: {fjson}\n[+] report:   {fmd}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
