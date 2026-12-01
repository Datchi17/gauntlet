#!/usr/bin/env python3
"""Gauntlet web checklist — fingerprint a web app's tech/CMS and print the web-vuln
testing playbook (roadmap Phase 2.2 + 4.1) with {url} filled in. Turns "there's a
website" into "it's WordPress+PHP; here's wpscan and the LFI/SQLi/SSTI tests to try".

It prints tests for YOU to run on an AUTHORIZED target (docs/SCOPE.md). `--fetch` does
ONE GET to read the server headers + homepage for fingerprinting; nothing else touches
the target.

Usage:
  python3 engage/webcheck.py --url http://10.10.0.11/           # generic checklist
  python3 engage/webcheck.py --fetch http://10.10.0.11/         # + live fingerprint
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aihelp  # noqa: E402  (opt-in grounded reasoning)
import resources  # noqa: E402  (local wordlists + PayloadsAllTheThings refs)

# (tech name, predicate(headers, body), tailored hint)
SIGNATURES = [
    ("WordPress", lambda h, b: "wp-content" in b or "wp-json" in b,
     "wpscan --url {url} --enumerate u,vp,vt   # users, vuln plugins/themes"),
    ("Joomla", lambda h, b: "com_content" in b or "/administrator/" in b or "Joomla" in b,
     "joomscan --url {url}"),
    ("Drupal", lambda h, b: "Drupal" in b or "sites/default/files" in b,
     "droopescan scan drupal -u {url}"),
    ("PHP", lambda h, b: "php" in h.get("x-powered-by", "").lower() or ".php" in b,
     "PHP -> test LFI (?page=/etc/passwd), php://filter, log poisoning -> RCE"),
    ("ASP.NET", lambda h, b: "asp.net" in h.get("x-powered-by", "").lower() or "__VIEWSTATE" in b,
     "test ViewState, .aspx upload, default handlers"),
    ("Tomcat", lambda h, b: "tomcat" in h.get("server", "").lower() or "/manager/html" in b,
     "default creds -> /manager/html -> deploy a WAR shell"),
    ("Flask/Werkzeug (Python)", lambda h, b: "werkzeug" in h.get("server", "").lower()
     or "python" in h.get("server", "").lower(),
     "Jinja2 -> test SSTI {{7*7}} in any reflected input; if DEBUG=on, Werkzeug console at /console (PIN)"),
    ("Express/Node", lambda h, b: "express" in h.get("x-powered-by", "").lower(),
     "Node -> prototype pollution, SSTI (if templated), path traversal"),
    ("Apache", lambda h, b: "apache" in h.get("server", "").lower(), ""),
    ("nginx", lambda h, b: "nginx" in h.get("server", "").lower(), ""),
    ("IIS", lambda h, b: "iis" in h.get("server", "").lower(), ""),
]

CHECKLIST = [
    ("Map it", ["curl -si {url} ; curl -s {url}robots.txt {url}sitemap.xml",
                "view source: comments, JS files, hidden paths, API routes"]),
    ("Content discovery", ["gobuster dir -u {url} -w {wl} -x php,txt,html,bak",
                           "ffuf -u {url}FUZZ -w {wl} -fc 404"]),
    ("LFI / path traversal", ["curl \"{url}?page=/etc/passwd\"",
                              "{url}?page=php://filter/convert.base64-encode/resource=config.php"]),
    ("SQL injection", ["add ' to a param; watch for SQL errors / changed responses",
                       "sqlmap -u \"{url}?id=1\" --batch --dbs"]),
    ("Command injection", ["{url}?host=127.0.0.1;id    (break with ; | & `` $())",
                           "blind: ;sleep 5  or an OOB (interactsh) callback"]),
    ("SSTI", ["inject {{7*7}} or ${7*7}; 49 rendered = template injection (often RCE)"]),
    ("XSS", ["reflect a benign marker that RENDERS as HTML; check stored inputs too"]),
    ("IDOR / BOLA", ["swap your object id for another user's with YOUR session",
                     "200 + their data = no ownership check"]),
    ("SSRF", ["point a url param at your interactsh/collaborator; try 127.0.0.1 and 169.254.169.254"]),
    ("XXE", ["if it parses XML: <!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>"]),
    ("File upload", ["shell.php.jpg, shell.pHp, double ext, Content-Type bypass -> webshell"]),
    ("Auth / JWT", ["jwt_tool <jwt>: alg:none, RS256->HS256 confusion, crack weak HS256 secret"]),
]


def fetch(url: str, timeout: int = 15) -> tuple[dict, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "gauntlet-bench/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            body = r.read(200_000).decode("utf-8", "replace")
            return headers, body
    except Exception as e:                                   # noqa: BLE001
        sys.exit(f"fetch failed for {url}: {e}")


def normalize_url(u: str) -> str:
    """Tolerate common paste slips: a doubled scheme (http://http://host) or a
    missing scheme (host:port) — so the tool gives a result, not a DNS error."""
    u = u.strip()
    u = re.sub(r"^(https?://)(?:https?://)+", r"\1", u)     # http://http://x -> http://x
    if not re.match(r"^https?://", u):
        u = "http://" + u
    p = urlsplit(u)
    return urlunsplit(p._replace(path=p.path or "/"))       # host:port -> host:port/ ({url}robots.txt)


def fetch_text(url: str, timeout: int = 12) -> str:
    """Tolerant GET returning the body (or '') — for pulling referenced JS files."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "gauntlet-bench/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(300_000).decode("utf-8", "replace")
    except Exception:                                        # noqa: BLE001
        return ""


def fingerprint(headers: dict, body: str) -> list[tuple[str, str]]:
    h = {k.lower(): v for k, v in headers.items()}
    return [(name, hint) for name, pred, hint in SIGNATURES if pred(h, body or "")]


SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
API_RE = re.compile(r'/(?:api|rest|graphql)[A-Za-z0-9_./-]*', re.I)
FETCH_RE = re.compile(r'(?:fetch|axios|open)\(\s*["\'`]([^"\'`]+)', re.I)
LIB_RE = re.compile(r'(jquery|bootstrap|angular|react|vue|popper|modernizr|moment)', re.I)
INTERESTING = ("secret", "hidden", "admin", "flag", "debug", "token", "passw",
               "api_key", "apikey", "backdoor", "/console", "is_admin", "role")


def same_origin_scripts(base: str, body: str) -> list[str]:
    """Same-origin <script src> URLs, skipping common libraries (jquery/bootstrap…)."""
    host = urlsplit(base).netloc
    out = []
    for src in SCRIPT_RE.findall(body):
        full = src if src.startswith("http") else urljoin(base, src)
        if urlsplit(full).netloc == host and not LIB_RE.search(full):
            out.append(full)
    return list(dict.fromkeys(out))                       # de-dupe, keep order


def extract_endpoints(text: str) -> list[str]:
    eps = set(API_RE.findall(text))
    eps |= {f.split("?")[0] for f in FETCH_RE.findall(text) if f.startswith("/")}
    return sorted(eps)


def extract_interesting(text: str) -> list[str]:
    low = text.lower()
    return sorted({k for k in INTERESTING if k in low})


def orient(base: str, body: str, scripts: list[str], endpoints: list[str],
           interesting: list[str]) -> str:
    """The 'where to look first' section — reads the app's shape and points at the
    right door (so you don't blindly run LFI/SQLi on params that don't exist)."""
    low = body.lower()
    has_forms = "<form" in low or "<textarea" in low or "<input" in low
    js_app = bool(scripts)
    out = ["## Where to look first", ""]
    if endpoints or (js_app and not has_forms):
        out.append("- **Shape:** JS-driven client app"
                   + (" with a JSON API" if endpoints else "") +
                   " — the logic lives in the browser. **Read the client JS and enumerate the "
                   "API; look for hidden params/commands the UI never shows** (not param injection).")
    elif has_forms:
        out.append("- **Shape:** server-rendered app with input(s) — test them with the playbook "
                   "below (injection / upload / logic / XXE if it takes XML).")
    else:
        out.append("- **Shape:** server-rendered, few obvious inputs — brute content "
                   "(gobuster/ffuf) and re-read headers/source.")
    if scripts:
        out += ["- **Read the client JS (logic + endpoints live here):**"]
        out += [f"    curl -s {u}" for u in scripts[:8]]
    if endpoints:
        out += ["- **Endpoints referenced in the client code — hit these directly (GET first), "
                "and diff what the UI sends vs what the server accepts:**"]
        out += [f"    curl -s {base.rstrip('/')}{e}" for e in endpoints[:12]]
    if interesting:
        out.append(f"- **Interesting strings spotted:** `{'`, `'.join(interesting)}` "
                   "— grep the JS/responses around these (a hidden command/param is the usual win).")
    out.append("")
    return "\n".join(out)


def ai_facts(url: str, headers: dict, body: str, tech, scripts, endpoints, interesting) -> str:
    h = {k.lower(): v for k, v in headers.items()}
    title = re.search(r"<title[^>]*>([^<]{0,80})", body, re.I)
    return "\n".join([
        f"Target: {url}",
        f"Server: {h.get('server', '?')}   X-Powered-By: {h.get('x-powered-by', '-')}",
        f"Fingerprint: {', '.join(n for n, _ in tech) or 'none matched'}",
        f"Page title: {title.group(1).strip() if title else '-'}",
        f"Same-origin JS: {', '.join(scripts[:8]) or 'none'}",
        f"Endpoints found in client code: {', '.join(endpoints) or 'none'}",
        f"Interesting strings: {', '.join(interesting) or 'none'}",
        "Has HTML form/input: " + ("yes" if re.search(r"<(form|input|textarea)", body, re.I) else "no"),
    ])


def render(url: str, tech: list[tuple[str, str]] | None = None,
           orientation: str | None = None) -> str:
    out = [f"# Web checklist — {url}", "",
           "> Authorized target only; run these yourself. Roadmap Phase 2.2 + 4.1.", ""]
    if tech is not None:
        out.append("## Fingerprint")
        if tech:
            for name, hint in tech:
                out.append(f"- **{name}**" + (f" — `{hint.replace('{url}', url)}`" if hint else ""))
        else:
            out.append("- (nothing matched the signatures — check the raw headers/source)")
        out.append("")
    if orientation:
        out.append(orientation)
    wl = resources.wordlist()
    out.append("## Test playbook")
    for title, items in CHECKLIST:
        out.append(f"### {title}")
        out += [f"    {it.replace('{url}', url).replace('{wl}', wl)}" for it in items]
        ref = resources.patt_ref(title)
        if ref:
            out.append(f"    payloads: {ref}/")        # local PayloadsAllTheThings
        out.append("")
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet web checklist (authorized use only)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--url", help="print the checklist for this url (no requests)")
    g.add_argument("--fetch", metavar="URL", help="GET the url once to fingerprint, then checklist")
    p.add_argument("--ai", action="store_true", help="add a grounded AI 'likely path' suggestion (with --fetch)")
    p.add_argument("--provider", choices=["ollama", "api", "dry-run", "replay"], default="ollama",
                   help="LLM for --ai (default ollama = on-box; api = Groq, off-box)")
    args = p.parse_args()
    if args.fetch:
        url = normalize_url(args.fetch)
        if url != args.fetch.strip():
            print(f"[webcheck] fixed URL -> {url}", file=sys.stderr)
        print(f"[webcheck] GET {url} (+ its JS) — authorized only (docs/SCOPE.md)", file=sys.stderr)
        headers, body = fetch(url)
        scripts = same_origin_scripts(url, body)
        blob = body + "".join(fetch_text(u) for u in scripts[:8])   # mine the client JS too
        endpoints, interesting = extract_endpoints(blob), extract_interesting(blob)
        tech = fingerprint(headers, body)
        print(render(url, tech, orient(url, body, scripts, endpoints, interesting)))
        if args.ai:
            if args.provider == "api":
                print("[webcheck] opsec: --ai --provider api sends these facts off-box (Groq).",
                      file=sys.stderr)
            facts = ai_facts(url, headers, body, tech, scripts, endpoints, interesting)
            print(aihelp.section(facts, aihelp.get_provider(args.provider)))
    else:
        print(render(normalize_url(args.url)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
