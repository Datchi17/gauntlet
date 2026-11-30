"""Enum-hints tests (engage). Pure Python. Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import enumhints  # noqa: E402


def test_smb_alias_and_substitution():
    f = {"host": "10.0.0.5", "port": 445, "service": "microsoft-ds"}   # alias -> smb
    hs = enumhints.hints_for(f)
    assert any("enum4linux -a 10.0.0.5" in h for h in hs)
    assert any("smbclient -L //10.0.0.5" in h for h in hs)


def test_http_uses_url():
    f = {"host": "10.0.0.5", "port": 8080, "service": "http-proxy"}    # is_web -> http
    hs = enumhints.hints_for(f)
    assert any("http://10.0.0.5:8080/" in h for h in hs)
    assert any("gobuster dir" in h for h in hs)


def test_ftp_and_unknown_service():
    assert any("anonymous" in h for h in enumhints.hints_for(
        {"host": "h", "port": 21, "service": "ftp"}))
    assert enumhints.hints_for({"host": "h", "port": 9999, "service": "weird"}) == []


def test_hints_md_groups_and_handles_empty():
    md = enumhints.hints_md([{"host": "h", "port": 21, "service": "ftp"}])
    assert "Enumeration next-steps" in md and "h:21" in md
    assert "No service-specific hints" in enumhints.hints_md(
        [{"host": "h", "port": 9999, "service": "weird"}])
