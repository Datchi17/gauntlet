"""Triage tests (engage). No network: deterministic + a Replay-stubbed LLM.
Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import triage  # noqa: E402  (also puts ai/ on sys.path)
import providers  # noqa: E402


def _findings():
    return [
        {"host": "h", "port": 80, "service": "http", "product": "Apache", "version": "2.4.49",
         "cves": ["CVE-2021-41773", "CVE-2021-42013"], "exploits": []},          # CVEs, no exploit
        {"host": "h", "port": 21, "service": "ftp", "product": "vsftpd", "version": "2.3.4",
         "cves": ["CVE-2011-2523"],
         "exploits": [{"edb_id": "17491", "cve_match": True}]},                    # exploit-backed
        {"host": "h", "port": 25, "service": "smtp", "cves": [], "exploits": []},  # bare open port
    ]


def test_deterministic_puts_exploit_backed_first():
    ranked = triage.deterministic_rank(_findings())
    assert ranked[0]["port"] == 21 and ranked[0]["triage"]["priority"] == "high"
    assert ranked[-1]["port"] == 25 and ranked[-1]["triage"]["priority"] == "info"


def test_llm_closed_vocabulary_drops_invented_ids():
    findings = _findings()
    # model ranks id 1 then 0, then invents id 99 (out of range) -> must be dropped
    canned = '[{"id":1,"priority":"high","reason":"backdoor","first_check":"anon login"},' \
             '{"id":0,"priority":"medium","reason":"path traversal"},' \
             '{"id":99,"priority":"high","reason":"INVENTED"}]'
    out = triage.triage(findings, providers.Replay(canned))
    ranks = [f["port"] for f in out]
    assert ranks[0] == 21 and ranks[1] == 80       # model order honored
    assert all(f["triage"]["by"] == "llm" for f in out if f["triage"]["rank"] <= 2)
    assert len(out) == 3                            # id 99 dropped; smtp appended as unranked


def test_falls_back_to_deterministic_on_garbage():
    findings = _findings()
    out = triage.triage(findings, providers.Replay("not json at all"))
    assert out[0]["port"] == 21 and out[0]["triage"]["by"] == "deterministic"


def test_summarize_renders_order_and_verify_note():
    md = triage.summarize(triage.deterministic_rank(_findings()))
    assert "Attack order" in md and "verify" in md
