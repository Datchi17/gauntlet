#!/usr/bin/env python3
"""Local offensive resources Gauntlet points at — wordlists (SecLists), payloads
(PayloadsAllTheThings), webshells, privesc tools. Lets the tool reference a real,
maintained arsenal instead of hand-written patterns.

Everything is optional and env-overridable, and degrades gracefully when a resource
is missing — so the tool still runs anywhere (another machine, CI). Nothing here
executes anything; it only resolves paths.

Env: GAUNTLET_MISC (default ~/Desktop/misc), GAUNTLET_SECLISTS, GAUNTLET_PATT.
See what's found:  python3 engage/resources.py   (or `make arsenal`)
"""
from __future__ import annotations

import os
from pathlib import Path


def _misc() -> Path:
    return Path(os.environ.get("GAUNTLET_MISC", str(Path.home() / "Desktop" / "misc")))


def _dir(env: str, default: Path) -> Path | None:
    p = Path(os.environ.get(env, str(default)))
    return p if p.is_dir() else None


def seclists() -> Path | None:
    return _dir("GAUNTLET_SECLISTS", _misc() / "SecLists")


def patt() -> Path | None:
    return _dir("GAUNTLET_PATT", _misc() / "PayloadsAllTheThings")


def res(rel: str) -> str | None:
    """Path under misc/ if it exists (e.g. 'Shell/p0wny-shell.php')."""
    p = _misc() / rel
    return str(p) if p.exists() else None


_WL_FALLBACKS = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]


def wordlist() -> str:
    """Best web-content wordlist: SecLists if present, else a Kali fallback."""
    sl = seclists()
    if sl:
        wc = sl / "Discovery" / "Web-Content"
        for cand in ("raft-medium-directories.txt", "common.txt", "big.txt"):
            if (wc / cand).is_file():
                return str(wc / cand)
    for fb in _WL_FALLBACKS:
        if Path(fb).is_file():
            return fb
    return _WL_FALLBACKS[1]


# vuln keyword -> PayloadsAllTheThings folder (exact on-disk names)
PATT_FOLDER = {
    "command injection": "Command Injection", "ssti": "Server Side Template Injection",
    "xxe": "XXE Injection", "xss": "XSS Injection", "ssrf": "Server Side Request Forgery",
    "sql": "SQL Injection", "nosql": "NoSQL Injection", "lfi": "File Inclusion",
    "file inclusion": "File Inclusion", "traversal": "Directory Traversal",
    "upload": "Upload Insecure Files", "jwt": "JSON Web Token", "auth": "JSON Web Token",
    "idor": "Insecure Direct Object References", "bola": "Insecure Direct Object References",
}


def patt_ref(label: str) -> str | None:
    """Local PayloadsAllTheThings folder for a vuln label (matched by keyword)."""
    base = patt()
    if not base:
        return None
    low = label.lower()
    folder = next((v for k, v in PATT_FOLDER.items() if k in low), None)
    if folder and (base / folder).is_dir():
        return str(base / folder)
    return None


def webshells() -> list[str]:
    sh = _misc() / "Shell"
    return sorted(str(p) for p in sh.glob("*.php")) if sh.is_dir() else []


def summary() -> str:
    m = lambda p: str(p) if p else "— not found"       # noqa: E731
    return "\n".join([
        "Gauntlet local arsenal:",
        f"  SecLists:             {m(seclists())}",
        f"  PayloadsAllTheThings: {m(patt())}",
        f"  default wordlist:     {wordlist()}",
        f"  webshells:            {len(webshells())} in {_misc() / 'Shell'}",
        f"  misc root:            {_misc()}  (override: GAUNTLET_MISC/SECLISTS/PATT)",
    ])


if __name__ == "__main__":
    print(summary())
