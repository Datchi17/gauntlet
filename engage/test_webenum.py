"""Web-enum tests (engage). No tools, no network — parsing + merge only.
Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import webenum  # noqa: E402

FFUF = '{"results":[{"url":"http://10.10.0.11/admin","status":200,"length":1234},' \
       '{"url":"http://10.10.0.11/backup","status":301,"length":0}]}'
GOBUSTER = "/admin                (Status: 200) [Size: 1234]\n" \
           "/secret               (Status: 403)\nnonsense line\n"
NUCLEI = '{"template-id":"CVE-2021-41773","info":{"name":"Apache Path Traversal",' \
         '"severity":"critical","classification":{"cve-id":["cve-2021-41773"]}},' \
         '"matched-at":"10.10.0.11:80"}\n'


def _web():
    return [{"host": "10.10.0.11", "port": 80, "service": "http", "cves": [], "exploits": []}]


def test_parse_ffuf():
    r = webenum.parse_ffuf(FFUF)
    assert len(r) == 2 and r[0]["status"] == 200 and r[0]["url"].endswith("/admin")


def test_parse_gobuster_skips_junk():
    r = webenum.parse_gobuster(GOBUSTER, "http://10.10.0.11/")
    assert len(r) == 2
    assert r[0]["url"] == "http://10.10.0.11/admin" and r[0]["size"] == 1234
    assert r[1]["status"] == 403


def test_parse_nuclei_normalizes_cve_case():
    r = webenum.parse_nuclei(NUCLEI)
    assert r[0]["cves"] == ["CVE-2021-41773"] and r[0]["severity"] == "critical"


def test_attach_endpoints_matches_host_port():
    findings = _web()
    webenum.attach_endpoints(findings, webenum.parse_ffuf(FFUF))
    paths = [e["path"] for e in findings[0]["endpoints"]]
    assert "/admin" in paths and "/backup" in paths


def test_web_targets_builds_urls_and_skips_own_nuclei_findings():
    findings = [
        {"host": "10.0.0.1", "port": 80, "service": "http"},
        {"host": "10.0.0.1", "port": 443, "service": "https"},
        {"host": "10.0.0.1", "port": 22, "service": "ssh"},               # not web
        {"host": "10.0.0.1", "port": 80, "service": "http", "source": "nuclei"},  # skip
    ]
    tgts = dict((url, f) for f, url in webenum.web_targets(findings))
    assert "http://10.0.0.1:80/" in tgts and "https://10.0.0.1:443/" in tgts
    assert not any(":22" in u for u in tgts)                 # ssh excluded
    assert sum(1 for f, _ in webenum.web_targets(findings)) == 2   # the nuclei one skipped


def test_nuclei_becomes_a_finding_with_cves():
    findings = _web()
    webenum.nuclei_to_findings(findings, webenum.parse_nuclei(NUCLEI))
    vuln = findings[-1]
    assert vuln["source"] == "nuclei" and vuln["cves"] == ["CVE-2021-41773"]
    assert vuln["host"] == "10.10.0.11" and vuln["port"] == 80   # flows into triage/report
