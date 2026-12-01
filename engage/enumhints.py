#!/usr/bin/env python3
"""Gauntlet enumeration hints — per discovered service, the next-step commands from
the roadmap's Phase 2.2, with {host}/{port}/{url} filled in. Turns "port 445 is open"
into "run enum4linux -a <ip>" so you never stall on "what do I do with this service".

It prints commands for YOU to run on an AUTHORIZED target (docs/SCOPE.md); it executes
nothing. Consumes findings.json from recon.py.

Usage:  python3 engage/enumhints.py engage/findings.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import resources  # noqa: E402  (SecLists wordlist)
import webenum  # noqa: E402  (is_web / web_url)

# canonical service key -> ordered next-step commands (roadmap Phase 2.2)
HINTS: dict[str, list[str]] = {
    "ftp": ["ftp {host}        # anonymous: user 'anonymous', blank pass",
            "nmap --script ftp-anon -p{port} {host}"],
    "ssh": ["nc {host} {port}  # grab banner -> searchsploit the version",
            "# brute only as a last resort: hydra -l <user> -P rockyou.txt ssh://{host}"],
    "smtp": ["nc {host} {port}  # EHLO test ; VRFY root (user enum if enabled)",
             "smtp-user-enum -M VRFY -U /usr/share/seclists/Usernames/top-usernames-shortlist.txt -t {host}"],
    "dns": ["dig axfr @{host} <domain>   # zone transfer dumps everything if misconfigured",
            "gobuster dns -d <domain> -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"],
    "http": ["curl -si {url}             # headers + source: note CMS / X-Powered-By / comments",
             "curl -s {url}robots.txt",
             "gobuster dir -u {url} -w {wl} -x php,txt,html,bak",
             "whatweb {url} ; nikto -h {url}      # (nikto is noisy)"],
    "smb": ["smbclient -L //{host} -N            # list shares anonymously",
            "enum4linux -a {host}                # users, shares, policy via null session",
            "nmap --script 'smb-vuln*' -p445 {host}   # EternalBlue etc. (safe checks)"],
    "ldap": ["ldapsearch -x -H ldap://{host} -b ''   # anonymous: read the base DN, then dump",
             "nmap --script 'ldap*' -p{port} {host}"],
    "rpcbind": ["rpcinfo -p {host}", "showmount -e {host}      # exported NFS shares"],
    "nfs": ["showmount -e {host}", "sudo mount -t nfs {host}:/<share> /mnt -o nolock"],
    "mysql": ["mysql -h {host} -u root            # try blank / default creds"],
    "ms-sql-s": ["impacket-mssqlclient <user>:<pass>@{host}   # try sa/blank"],
    "postgresql": ["psql -h {host} -U postgres             # default creds"],
    "redis": ["redis-cli -h {host}                 # then: INFO ; CONFIG GET dir"],
    "snmp": ["snmpwalk -v2c -c public {host}        # community 'public' (UDP 161)"],
    "mountd": ["showmount -e {host}"],
}

ALIAS = {
    "microsoft-ds": "smb", "netbios-ssn": "smb", "netbios-dgm": "smb",
    "domain": "dns", "ms-sql": "ms-sql-s", "mssql": "ms-sql-s",
    "postgres": "postgresql", "imaps": "imap", "submission": "smtp",
}


def _key(f: dict) -> str | None:
    if webenum.is_web(f):
        return "http"
    svc = (f.get("service") or "").lower()
    svc = ALIAS.get(svc, svc)
    return svc if svc in HINTS else None


def hints_for(f: dict) -> list[str]:
    key = _key(f)
    if not key:
        return []
    ctx = {"host": f.get("host", ""), "port": f.get("port", ""),
           "url": webenum.web_url(f), "wl": resources.wordlist()}
    return [c.format(**ctx) for c in HINTS[key]]


def hints_md(findings: list[dict]) -> str:
    out = ["# Enumeration next-steps", "",
           "> Roadmap Phase 2.2. Authorized target only; run these yourself.", ""]
    any_hit = False
    for f in findings:
        hs = hints_for(f)
        if not hs:
            continue
        any_hit = True
        svc = (f.get("product", "") + " " + f.get("version", "")).strip() or f.get("service", "")
        out.append(f"## `{f['host']}:{f['port']}` {f.get('service','')} ({svc})")
        out += [f"    {h}" for h in hs]
        out.append("")
    if not any_hit:
        out.append("No service-specific hints for these findings.")
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet enumeration hints (authorized use only)")
    p.add_argument("findings", type=Path, help="findings.json from recon.py")
    args = p.parse_args()
    if not args.findings.exists():
        sys.exit(f"no findings file: {args.findings}  (run engage/recon.py first)")
    print(hints_md(json.loads(args.findings.read_text())["findings"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
