"""Recon-triage tests (engage). No network — parsing + offline enrichment.
Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import recon  # noqa: E402

FIX = HERE / "fixtures" / "sample_nmap.xml"


def test_cpe_22_to_23():
    assert recon.cpe22_to_23("cpe:/a:apache:http_server:2.4.49") == \
        "cpe:2.3:a:apache:http_server:2.4.49"
    assert recon.cpe22_to_23("cpe:2.3:a:x:y:1") == "cpe:2.3:a:x:y:1"
    assert recon.cpe22_to_23(None) is None


def test_parse_skips_closed_ports_and_extracts_cpe():
    f = recon.parse_nmap(FIX)
    assert len(f) == 3                         # 3 open; the closed telnet is skipped
    ports = {x["port"] for x in f}
    assert ports == {21, 22, 80} and 23 not in ports
    apache = next(x for x in f if x["port"] == 80)
    assert apache["product"] == "Apache httpd"
    assert apache["cpe"] == "cpe:2.3:a:apache:http_server:2.4.49"


def test_parses_nse_scripts_and_flags_quickwin():
    f = recon.parse_nmap(FIX)
    ftp = next(x for x in f if x["port"] == 21)
    assert any(s["id"] == "ftp-anon" for s in ftp["scripts"])
    assert "ftp-anon" in recon.script_flags(ftp)          # anon FTP = quick win
    http = next(x for x in f if x["port"] == 80)
    assert recon.script_flags(http) == []                 # http-title isn't a quick win


def test_enrich_offline_from_cache():
    findings = recon.parse_nmap(FIX)
    cache = {"cpe:2.3:a:apache:http_server:2.4.49": {"cves": ["CVE-2021-41773"]}}
    recon.enrich(findings, online=False, cache=cache)
    apache = next(x for x in findings if x["port"] == 80)
    ftp = next(x for x in findings if x["port"] == 21)
    assert apache["cves"] == ["CVE-2021-41773"]   # cache hit
    assert ftp["cves"] == []                       # cache miss, offline -> empty


def test_summarize_ranks_and_renders():
    findings = recon.parse_nmap(FIX)
    findings[2]["cves"] = ["CVE-2021-41773", "CVE-2021-42013"]  # apache
    md = recon.summarize(findings)
    assert "recon triage" in md and "CVE-2021-41773" in md
