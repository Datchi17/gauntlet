#!/usr/bin/env python3
"""Gauntlet web enumeration — fold directory-discovery and web-vuln output into the
findings, so content and web bugs land in the same triage/report as the port scan.

Safe-by-design: it **ingests the output of tools you run** (ffuf, gobuster, nuclei) —
it never embeds or executes their code. `--run-ffuf` launches your installed ffuf
with list-form argv (no shell) against an AUTHORIZED url only.

- ffuf / gobuster results -> discovered endpoints attached to the matching web service.
- nuclei results (JSONL)   -> web-vuln findings (with CVEs) appended, so they flow
                              through exploit-matching, triage and the report too.

**Authorized engagements only** — see docs/SCOPE.md.

Usage:
  python3 engage/webenum.py findings.json --ffuf ffuf.json
  python3 engage/webenum.py findings.json --gobuster gob.txt --url http://10.10.0.11/
  python3 engage/webenum.py findings.json --nuclei nuclei.jsonl
  python3 engage/webenum.py findings.json --run-ffuf http://10.10.0.11/ -w /path/words.txt
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import resources  # noqa: E402  (SecLists wordlist default)

WEB_SERVICES = {"http", "https", "http-proxy", "http-alt", "https-alt"}
WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888, 8081}
GOBUSTER_RE = re.compile(r"^(\S+)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?")


def _host_port(url: str) -> tuple[str, int]:
    u = urlsplit(url if "://" in url else "http://" + url)
    return u.hostname or "", u.port or (443 if u.scheme == "https" else 80)


def is_web(f: dict) -> bool:
    return f.get("service") in WEB_SERVICES or f.get("port") in WEB_PORTS


def web_url(f: dict) -> str:
    https = f.get("service") in {"https", "https-alt", "ssl/http"} or f.get("port") in {443, 8443}
    return f"{'https' if https else 'http'}://{f['host']}:{f['port']}/"


def web_targets(findings: list[dict]) -> list[tuple[dict, str]]:
    """(finding, url) for each real web service — skips findings we added ourselves."""
    return [(f, web_url(f)) for f in findings if is_web(f) and f.get("source") != "nuclei"]


# ---- parsers (pure, unit-tested) ------------------------------------------------

def parse_ffuf(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out = []
    for r in data.get("results", []):
        out.append({"url": r.get("url", ""), "status": r.get("status"),
                    "size": r.get("length")})
    return out


def parse_gobuster(text: str, base_url: str) -> list[dict]:
    host, port = _host_port(base_url)
    base = base_url.rstrip("/")
    out = []
    for line in text.splitlines():
        m = GOBUSTER_RE.match(line.strip())
        if m:
            path = m.group(1)
            out.append({"url": base + (path if path.startswith("/") else "/" + path),
                        "status": int(m.group(2)),
                        "size": int(m.group(3)) if m.group(3) else None})
    return out


def parse_nuclei(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = r.get("info", {})
        cls = info.get("classification") or {}
        cves = sorted({c.upper() for c in (cls.get("cve-id") or []) if c})
        out.append({
            "template": r.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": info.get("severity", "unknown"),
            "matched_at": r.get("matched-at", r.get("host", "")),
            "cves": cves,
        })
    return out


# ---- merge into findings --------------------------------------------------------

def attach_endpoints(findings: list[dict], endpoints: list[dict]) -> int:
    """Attach discovered URLs to the web finding for their host:port."""
    n = 0
    for ep in endpoints:
        host, port = _host_port(ep["url"])
        target = next((f for f in findings if f.get("host") == host and f.get("port") == port), None)
        if target is None:
            target = next((f for f in findings if f.get("host") == host and is_web(f)), None)
        if target is None:
            continue
        target.setdefault("endpoints", []).append(
            {"path": urlsplit(ep["url"]).path or "/", "status": ep.get("status"),
             "size": ep.get("size")})
        n += 1
    return n


def nuclei_to_findings(findings: list[dict], results: list[dict]) -> int:
    """Append each nuclei hit as a web-vuln finding (flows into triage/report)."""
    for r in results:
        host, port = _host_port(r["matched_at"])
        findings.append({
            "host": host or r["matched_at"], "port": port, "proto": "tcp",
            "service": "http", "product": "", "version": "",
            "cpe": None, "cves": r["cves"], "notes": [f"nuclei:{r['template']} ({r['severity']})"],
            "source": "nuclei", "severity": r["severity"], "matched_at": r["matched_at"],
            "exploits": [],
        })
    return len(results)


# ---- optional runners (your installed tools; authorized targets only) -----------

def run_ffuf(url: str, wordlist: str, timeout: int = 1800) -> list[dict]:
    if "FUZZ" not in url:
        url = url.rstrip("/") + "/FUZZ"
    with tempfile.NamedTemporaryFile("r", suffix=".json", delete=True) as tmp:
        cmd = ["ffuf", "-u", url, "-w", wordlist, "-of", "json", "-o", tmp.name, "-s"]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            sys.exit("ffuf not found — install it, or ingest a saved -of json file with --ffuf")
        return parse_ffuf(Path(tmp.name).read_text() or "{}")


def run_nuclei(target: str, extra: list[str] | None = None, timeout: int = 3600) -> list[dict]:
    """Run nuclei against an AUTHORIZED url, returning parsed JSONL findings. Note:
    nuclei's first run downloads its templates from the official repo (network)."""
    cmd = ["nuclei", "-u", target, "-jsonl", "-silent", *(extra or [])]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        sys.exit("nuclei not found — install it, or ingest -jsonl output with --nuclei")
    return parse_nuclei(r.stdout)


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet web enumeration (authorized use only)")
    p.add_argument("findings", type=Path, help="findings.json from recon.py")
    p.add_argument("--ffuf", type=Path, help="ingest ffuf -of json output")
    p.add_argument("--gobuster", type=Path, help="ingest gobuster output (needs --url)")
    p.add_argument("--nuclei", type=Path, help="ingest nuclei -jsonl output")
    p.add_argument("--url", help="base url for --gobuster relative paths")
    p.add_argument("--run-ffuf", metavar="URL", help="run ffuf against an AUTHORIZED url")
    p.add_argument("--run-nuclei", metavar="URL", help="run nuclei against an AUTHORIZED url")
    p.add_argument("-w", "--wordlist", default=resources.wordlist())
    args = p.parse_args()
    if not args.findings.exists():
        sys.exit(f"no findings file: {args.findings}  (run engage/recon.py first)")
    data = json.loads(args.findings.read_text())
    findings = data["findings"]

    eps, vulns = [], 0
    if args.ffuf:
        eps += parse_ffuf(args.ffuf.read_text())
    if args.gobuster:
        if not args.url:
            sys.exit("--gobuster needs --url <base> (gobuster paths are relative)")
        eps += parse_gobuster(args.gobuster.read_text(), args.url)
    if args.run_ffuf:
        print(f"[webenum] ffuf against {args.run_ffuf} — authorized only (docs/SCOPE.md)",
              file=sys.stderr)
        eps += run_ffuf(args.run_ffuf, args.wordlist)
    nuclei_results = []
    if args.nuclei:
        nuclei_results += parse_nuclei(args.nuclei.read_text())
    if args.run_nuclei:
        print(f"[webenum] nuclei against {args.run_nuclei} — authorized only (docs/SCOPE.md); "
              "first run fetches templates from the official repo", file=sys.stderr)
        nuclei_results += run_nuclei(args.run_nuclei)
    if nuclei_results:
        vulns = nuclei_to_findings(findings, nuclei_results)

    attached = attach_endpoints(findings, eps)
    data["findings"] = findings
    args.findings.write_text(json.dumps(data, indent=2) + "\n")
    print(f"[+] {attached} endpoints attached, {vulns} nuclei web-vulns added -> {args.findings}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
