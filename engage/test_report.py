"""Report-rendering tests (engage). Pure Python. Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import report  # noqa: E402


def _findings():
    return [
        {"host": "10.0.0.1", "port": 21, "service": "ftp", "product": "vsftpd",
         "version": "2.3.4", "cves": ["CVE-2011-2523"],
         "exploits": [{"title": "vsftpd backdoor", "edb_id": "17491", "type": "remote",
                       "cves": ["CVE-2011-2523"], "cve_match": True}]},
        {"host": "10.0.0.1", "port": 25, "service": "smtp", "product": "Postfix",
         "version": "3.1", "cves": [], "exploits": []},
    ]


def test_priority_levels():
    f = _findings()
    assert report.priority(f[0]) == "high"      # has a matched exploit
    assert report.priority(f[1]) == "info"      # open, no CVE
    assert report.priority({"cves": ["CVE-2020-1"], "exploits": []}) == "medium"


def test_render_has_summary_findings_and_links():
    md = report.render(_findings(), target="BoxA")
    assert "Engagement report — BoxA" in md
    assert "**Hosts:** 1" in md and "matched exploit:** 1" in md
    assert "nvd.nist.gov/vuln/detail/CVE-2011-2523" in md     # CVE link
    assert "exploit-db.com/exploits/17491" in md              # exploit link
    assert "HIGH" in md and "INFO" in md                      # per-finding priority


def test_render_no_high_priority_is_graceful():
    md = report.render([{"host": "h", "port": 9, "service": "x", "cves": [], "exploits": []}])
    assert "none — no exploit matched" in md
