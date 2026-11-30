"""Post-ex helper tests (engage). Pure Python. Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import postex  # noqa: E402


def test_suid_flags_gtfo_hits_and_unusual_skips_normal():
    r = postex.match_suid(["/usr/bin/find", "/usr/bin/passwd", "/opt/custom_backup",
                           "/usr/bin/python3"])
    assert "/usr/bin/find" in r and "exploitable" in r      # GTFOBins escape
    assert "/usr/bin/python3" in r                          # GTFOBins escape
    assert "/opt/custom_backup" in r                        # unusual -> investigate
    assert "/usr/bin/passwd" not in r                       # normal SUID, skipped


def test_sudo_parses_binary_and_full_root():
    r = postex.match_sudo("    (ALL) NOPASSWD: /usr/bin/vim\n")
    assert "/usr/bin/vim" in r and "vim -c" in r and "NOPASSWD" in r
    assert "full root" in postex.match_sudo("(ALL : ALL) ALL")


def test_checklist_linux_and_windows():
    assert "checklist (linux)" in postex.checklist_md("linux")
    assert "user.txt" in postex.checklist_md("linux")
    assert "whoami /priv" in postex.checklist_md("windows")
