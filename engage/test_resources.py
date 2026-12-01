"""Resource-resolver tests (engage). No real arsenal needed — uses temp dirs + env.
Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import resources  # noqa: E402


def test_absent_degrades_gracefully(tmp_path, monkeypatch):
    monkeypatch.setenv("GAUNTLET_MISC", str(tmp_path / "nope"))
    monkeypatch.delenv("GAUNTLET_SECLISTS", raising=False)
    monkeypatch.delenv("GAUNTLET_PATT", raising=False)
    assert resources.seclists() is None
    assert resources.patt() is None
    assert resources.patt_ref("SSTI") is None
    assert resources.webshells() == []
    assert isinstance(resources.wordlist(), str)          # always a usable path string


def test_present_resources_resolve(tmp_path, monkeypatch):
    wc = tmp_path / "SecLists" / "Discovery" / "Web-Content"
    wc.mkdir(parents=True)
    (wc / "raft-medium-directories.txt").write_text("a")
    (tmp_path / "PayloadsAllTheThings" / "Server Side Template Injection").mkdir(parents=True)
    (tmp_path / "Shell").mkdir()
    (tmp_path / "Shell" / "p0wny-shell.php").write_text("<?php")
    monkeypatch.setenv("GAUNTLET_MISC", str(tmp_path))
    monkeypatch.delenv("GAUNTLET_SECLISTS", raising=False)
    monkeypatch.delenv("GAUNTLET_PATT", raising=False)

    assert resources.wordlist().endswith("raft-medium-directories.txt")
    assert resources.patt_ref("SSTI tests").endswith("Server Side Template Injection")
    assert resources.patt_ref("Command injection") is None      # folder absent -> no link
    assert resources.webshells()[0].endswith("p0wny-shell.php")
