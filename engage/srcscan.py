#!/usr/bin/env python3
"""Gauntlet srcscan — white-box triage of challenge source ("scenario files").

Greps a source tree for dangerous SINKS (command exec, eval, raw SQL, SSTI, LFI,
XXE, deserialization, SSRF), reports file:line + the likely vuln class, raises the
confidence when the line/file touches user input, and parses the Dockerfile for the
flag's location. Links each class to your local PayloadsAllTheThings.

It READS source; it executes nothing. For authorized CTF / engagement review.
**Static triage, not proof** — a flagged sink can be safe, and logic bugs (a hidden
command, an auth flaw) won't show. For a real audit use Semgrep; this is the fast,
zero-dependency, "find me the flag" version.

Usage:  python3 engage/srcscan.py ~/ctf/krop/
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aihelp  # noqa: E402  (opt-in grounded reasoning)
import resources  # noqa: E402  (PayloadsAllTheThings refs)

# (vuln class, pattern, short note) — matched per line
SINKS: list[tuple[str, re.Pattern, str]] = [
    ("Command Injection", re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\("), "PHP shell exec"),
    ("Command Injection", re.compile(r"os\.(system|popen)\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True"), "Python shell"),
    ("Command Injection", re.compile(r"child_process\.(exec|execSync)\s*\("), "Node exec"),
    ("Code Injection", re.compile(r"\beval\s*\(|\bassert\s*\(|\bcreate_function\s*\(|new Function\s*\("), "dynamic code eval"),
    ("Deserialization", re.compile(r"\bunserialize\s*\(|pickle\.loads\s*\(|yaml\.load\s*\((?![^)]*Loader)|marshal\.loads\s*\("), "untrusted deserialize"),
    ("SSTI", re.compile(r"render_template_string\s*\(|createTemplate\s*\(|Template\s*\([^)]*\)\.render"), "template injection"),
    ("SQL Injection", re.compile(r"(execute|->query|mysqli_query|db\.query|cursor\.execute)\s*\([^)]*(\+|%|f[\"']|\.\s*\$)", re.I), "query built from input"),
    ("LFI / Path Traversal", re.compile(r"\b(include|include_once|require|require_once|file_get_contents|fopen|readfile)\s*\(\s*[^)]*\$"), "file op on a variable"),
    ("LFI / Path Traversal", re.compile(r"\b(open|send_file)\s*\(\s*[^)]*(request|argv|input|\+)"), "python file op on input"),
    ("XXE", re.compile(r"simplexml_load_(string|file)\s*\(|->loadXML\s*\(|etree\.(parse|fromstring)\s*\(|libxml_disable_entity_loader"), "XML parse (check entities)"),
    ("SSRF", re.compile(r"curl_exec\s*\(|file_get_contents\s*\(\s*[^)]*(https?:|\$url|request)|requests\.(get|post)\s*\(\s*[^)]*(request|url|input)|urlopen\s*\("), "server-side fetch"),
]

INPUT_SRC = re.compile(
    r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|request\.(args|form|values|json|data|cookies|params)"
    r"|req\.(query|body|params|headers)|sys\.argv|\binput\s*\(")
DYNAMIC = re.compile(r"[\$]|request|argv|\binput\b|\+")        # the matched line looks input-driven

SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".idea", "dist", "build", ".svn"}
TEXT_EXT = {".php", ".py", ".js", ".ts", ".html", ".htm", ".phtml", ".rb", ".java", ".go",
            ".pl", ".sh", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".xml", ".txt", ".env",
            ".json", ".twig", ".jinja", ".jinja2", ".tpl", ".ejs", ".sql"}
FLAG_FILES = re.compile(r"^(dockerfile|docker-compose|entrypoint|build[_-]?docker|supervisord)", re.I)


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > 1_000_000:
            return None
        t = p.read_text("utf-8", "replace")
    except OSError:
        return None
    return None if "\x00" in t[:1024] else t


def iter_files(root: Path):
    for p in sorted(root.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in TEXT_EXT or FLAG_FILES.match(p.name):
            yield p


def scan_file(path: Path) -> tuple[list[dict], bool]:
    text = _read(path)
    if text is None:
        return [], False
    has_input = bool(INPUT_SRC.search(text))
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        for vuln, rx, note in SINKS:
            if rx.search(line):
                out.append({"vuln": vuln, "line": i, "code": line.strip()[:150],
                            "note": note, "dynamic": bool(DYNAMIC.search(line))})
                break
    return out, has_input


def flag_locations(root: Path) -> list[tuple[str, int, str]]:
    hits = []
    for p in iter_files(root):
        if not FLAG_FILES.match(p.name):
            continue
        text = _read(p) or ""
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"(?i)\bflag\b", line):
                hits.append((p.name, i, line.strip()[:150]))
    return hits


def render(root: Path, results: list[tuple[str, bool, list[dict]]],
           flags: list[tuple[str, int, str]]) -> str:
    rows = [(rel, has_input, f) for rel, has_input, fs in results for f in fs]
    rows.sort(key=lambda t: not (t[1] or t[2]["dynamic"]))      # confident ones first
    out = [f"# srcscan — {root}", "",
           "> Static sink triage, not proof. Authorized / CTF only.", ""]
    if rows:
        out.append(f"## Candidate vulnerabilities ({len(rows)})")
        linked = set()
        for rel, has_input, f in rows:
            conf = "🔴 likely" if (has_input or f["dynamic"]) else "🟠 review"
            out.append(f"- {conf}  **{f['vuln']}**  `{rel}:{f['line']}`  _({f['note']})_")
            out.append(f"      {f['code']}")
            ref = resources.patt_ref(f["vuln"])
            if ref and f["vuln"] not in linked:
                out.append(f"      payloads: {ref}/")
                linked.add(f["vuln"])
        out.append("")
    else:
        out += ["No dangerous sinks matched — likely a logic/auth bug; read the code by hand.", ""]
    if flags:
        out += ["## Flag location (from Docker / build files)", ""]
        out += [f"- `{name}:{i}`  {code}" for name, i, code in flags]
        out.append("")
    return "\n".join(out) + "\n"


def ai_facts(results: list, flags: list) -> str:
    lines = ["Static scan of the challenge source. Flagged sinks (file:line | class | code):"]
    for rel, _hi, fs in results:
        for f in fs:
            lines.append(f"  {rel}:{f['line']} | {f['vuln']} | {f['code']}")
    if flags:
        lines.append("Flag-location hints: " + "; ".join(f"{n}:{i} {c}" for n, i, c in flags[:5]))
    lines.append("Pick the real bug, give the exact request/payload to exploit it and read the flag.")
    return "\n".join(lines)


def main() -> int:
    p = argparse.ArgumentParser(description="Gauntlet source triage (authorized/CTF review)")
    p.add_argument("path", type=Path, help="extracted scenario-files / source directory")
    p.add_argument("--ai", action="store_true", help="add a grounded AI 'which bug + exploit' suggestion")
    p.add_argument("--provider", choices=["ollama", "api", "dry-run", "replay"], default="ollama",
                   help="LLM for --ai (default ollama = on-box; api = Groq, off-box)")
    args = p.parse_args()
    if not args.path.exists():
        sys.exit(f"no such path: {args.path}")
    root = args.path if args.path.is_dir() else args.path.parent
    results = []
    for f in iter_files(root):
        fs, has_input = scan_file(f)
        if fs:
            results.append((str(f.relative_to(root)), has_input, fs))
    flags = flag_locations(root)
    print(render(root, results, flags))
    if args.ai:
        if args.provider == "api":
            print("[srcscan] opsec: --ai --provider api sends the flagged code off-box (Groq).",
                  file=sys.stderr)
        print(aihelp.section(ai_facts(results, flags), aihelp.get_provider(args.provider)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
