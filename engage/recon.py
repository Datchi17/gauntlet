#!/usr/bin/env python3
"""Gauntlet recon triage — turn an nmap -sV scan into a prioritized, CVE-grounded
findings list, so the 'what's on this box and what's known-vulnerable' grind of a
mission takes seconds instead of an afternoon.

**Authorized engagements only** — see docs/SCOPE.md. This tool ingests a scan you
already ran; it does not scan anything itself.

How: nmap -sV emits a CPE per service in its XML. We parse hosts/ports/services +
those CPEs, then enrich each with the CVEs NVD lists for that CPE (reusing
ai/nvd_lookup.py's CPE-exact, range-aware matching, cached to disk). Output: a
findings.json (the shared object the exploitation + reporting stages consume) and a
ranked human summary.

Usage:
  nmap -sV -oX scan.xml <authorized-target>
  python3 engage/recon.py scan.xml -o engage/findings.json
  python3 engage/recon.py scan.xml --offline     # no network, cache only
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ai"))
import nvd_lookup  # noqa: E402  (reuses the CVE-grounding we already built)

NVD_URL = "https://nvd.nist.gov/vuln/detail/"


def cpe22_to_23(cpe: str | None) -> str | None:
    """nmap emits CPE 2.2 ('cpe:/a:apache:http_server:2.4.49'); NVD wants 2.3."""
    if not cpe:
        return None
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if cpe.startswith("cpe:/"):
        return "cpe:2.3:" + ":".join(cpe[len("cpe:/"):].split(":"))
    return cpe


def _parse_root(root) -> list[dict]:
    findings: list[dict] = []
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address")
        ip = addr.get("addr") if addr is not None else "?"
        ports = host.find("ports")
        if ports is None:
            continue
        for port in ports.findall("port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            s = svc.attrib if svc is not None else {}
            cpes = [c.text for c in svc.findall("cpe")] if svc is not None else []
            app_cpe = next((c for c in cpes if ":/a:" in c or c.startswith("cpe:2.3:a:")),
                           cpes[0] if cpes else None)
            scripts = [{"id": sc.get("id", ""), "output": (sc.get("output") or "").strip()}
                       for sc in port.findall("script")]
            findings.append({
                "host": ip,
                "port": int(port.get("portid")),
                "proto": port.get("protocol"),
                "service": s.get("name", ""),
                "product": s.get("product", ""),
                "version": s.get("version", ""),
                "cpe": cpe22_to_23(app_cpe),
                "cves": [],
                "scripts": scripts,          # nmap -sC default-script output
                "notes": [],
            })
    return findings


# nmap scripts whose presence is usually a quick win worth flagging
QUICKWIN = ("ftp-anon", "nfs-showmount", "nfs-ls", "smb-enum-shares", "rsync-list-modules")


def script_flags(f: dict) -> list[str]:
    """Notable -sC results: a vuln script, an anonymous/guest hit, or a known quick-win."""
    out = []
    for sc in f.get("scripts", []):
        low = (sc["id"] + " " + sc["output"]).lower()
        if sc["id"] in QUICKWIN or "vuln" in sc["id"] or "anonymous" in low or "VULNERABLE" in sc["output"]:
            out.append(sc["id"])
    return out


def parse_nmap(xml_path: Path) -> list[dict]:
    """Parse an nmap -oX file into one finding per open port."""
    return _parse_root(ET.parse(xml_path).getroot())


def run_nmap(target: str, extra: list[str] | None = None, *, full: bool = False,
             scripts: bool = False, timeout: int = 1800) -> list[dict]:
    """Run nmap against an AUTHORIZED target and parse the result. List-form argv
    (no shell), so the target string can't inject a command. full=all 65535 ports
    (-p-); scripts=nmap default scripts (-sC) for free service enumeration."""
    cmd = ["nmap", "-sV"] + (["-sC"] if scripts else []) + (["-p-"] if full else []) \
        + ["-oX", "-", *(extra or []), target]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        sys.exit("nmap not found — install it, or pass an existing -oX file instead")
    if r.returncode != 0 or not r.stdout.strip():
        sys.exit(f"nmap failed: {(r.stderr or r.stdout)[:300]}")
    return _parse_root(ET.fromstring(r.stdout))


def enrich(findings: list[dict], *, online: bool = True, api_key: str | None = None,
           cache: dict | None = None) -> list[dict]:
    """Attach NVD CVEs to each finding that carries a CPE."""
    own = cache is None
    cache = nvd_lookup.load_cache() if own else cache
    for f in findings:
        prod, ver = f.get("product", ""), f.get("version", "")
        cves, src = [], "none"
        if f.get("cpe"):
            cves = nvd_lookup.lookup(prod, ver, f["cpe"], online=online,
                                     api_key=api_key, cache=cache).get("cves", [])
            src = "cpe" if cves else src
        # Fallback: nmap's CPE vendor guess can miss NVD's (e.g. vsftpd vs
        # vsftpd_project hid CVE-2011-2523). If CPE found nothing, try keyword so a
        # real vuln can't vanish on a vendor-name mismatch.
        if not cves and prod and ver:
            cves = nvd_lookup.lookup(prod, ver, None, online=online,
                                     api_key=api_key, cache=cache).get("cves", [])
            src = "keyword" if cves else src
        f["cves"], f["cve_source"] = cves, src
    if own and online:
        nvd_lookup.save_cache(cache)
    return findings


def summarize(findings: list[dict]) -> str:
    """Rank by CVE count (rough priority) and print a scannable triage summary."""
    ranked = sorted(findings, key=lambda f: len(f["cves"]), reverse=True)
    hosts = {f["host"] for f in findings}
    withcve = [f for f in findings if f["cves"]]
    out = [
        "# Gauntlet recon triage",
        "",
        f"{len(findings)} open services across {len(hosts)} host(s); "
        f"{len(withcve)} carry known CVEs.",
        "",
        "| Prio | Host:Port | Service | Version | Known CVEs |",
        "|---|---|---|---|---|",
    ]
    for f in ranked:
        n = len(f["cves"])
        prio = "🔴" if n >= 5 else "🟠" if n >= 1 else "⚪"
        top = ", ".join(f["cves"][:3]) + ("…" if n > 3 else "")
        prod = (f["product"] + " " + f["version"]).strip() or f["service"] or "?"
        out.append(f"| {prio} | {f['host']}:{f['port']} | {f['service']} | "
                   f"{prod} | {n}{(' — ' + top) if top else ''} |")
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet recon triage (authorized use only)")
    p.add_argument("nmap_xml", type=Path, nargs="?", help="nmap -oX file to ingest")
    p.add_argument("--run", metavar="TARGET",
                   help="run nmap -sV against an AUTHORIZED target instead of ingesting a file")
    p.add_argument("--full", action="store_true", help="with --run: all 65535 ports (-p-)")
    p.add_argument("--scripts", action="store_true", help="with --run: default scripts (-sC)")
    p.add_argument("-o", "--out", type=Path, default=ROOT / "engage" / "findings.json")
    p.add_argument("--offline", action="store_true", help="cache only, no NVD network")
    p.add_argument("--api-key", help="NVD API key (optional; raises the rate limit)")
    args = p.parse_args()

    if args.run:
        print(f"[recon] running nmap against {args.run} — authorized targets only (docs/SCOPE.md)",
              file=sys.stderr)
        findings = run_nmap(args.run, full=args.full, scripts=args.scripts)
    elif args.nmap_xml:
        if not args.nmap_xml.exists():
            sys.exit(f"no such scan file: {args.nmap_xml}  (run: nmap -sV -oX scan.xml <target>)")
        findings = parse_nmap(args.nmap_xml)
    else:
        sys.exit("give an nmap -oX file, or --run <authorized-target>")
    if not findings:
        sys.exit("no open services found in that scan")
    enrich(findings, online=not args.offline, api_key=args.api_key)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"findings": findings}, indent=2) + "\n")
    print(summarize(findings))
    print(f"[+] {len(findings)} findings written to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
