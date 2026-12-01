"""AI-layer tests (engage). No network — Replay/DryRun providers.
Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import aihelp  # noqa: E402  (also puts ai/ on sys.path)
import providers  # noqa: E402


def test_reason_passes_facts_and_returns_model_text():
    out = aihelp.reason("Server: Werkzeug (Flask)", providers.Replay("Likely SSTI — try {{7*7}}"))
    assert "SSTI" in out


def test_reason_degrades_on_provider_failure():
    class Boom:
        def generate(self, prompt):
            raise RuntimeError("no api key")
    assert "ai unavailable" in aihelp.reason("x", Boom())


def test_reason_notes_empty_output():
    assert "returned nothing" in aihelp.reason("x", providers.DryRun())


def test_section_is_labelled_a_suggestion():
    s = aihelp.section("facts here", providers.Replay("do the thing"))
    assert "AI suggestion" in s and "verify" in s and "do the thing" in s


def test_webcheck_ai_facts_are_grounded():
    import webcheck
    f = webcheck.ai_facts("http://t/", {"Server": "Werkzeug"}, "<title>X</title>",
                          [("Flask/Werkzeug (Python)", "h")], ["/s/m.js"], ["/api/x"], ["secret"])
    assert "Werkzeug" in f and "/api/x" in f and "secret" in f and "Flask" in f


def test_srcscan_ai_facts_list_sinks():
    import srcscan
    results = [("m.php", True, [{"vuln": "Command Injection", "line": 11,
                                 "code": "exec($x)", "note": "n", "dynamic": True}])]
    f = srcscan.ai_facts(results, [("Dockerfile", 28, "COPY flag /flag")])
    assert "Command Injection" in f and "m.php:11" in f and "COPY flag /flag" in f
