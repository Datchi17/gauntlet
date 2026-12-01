"""srcscan tests (engage). Pure Python on temp files. Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import srcscan  # noqa: E402


def test_finds_php_command_injection_with_input(tmp_path):
    (tmp_path / "m.php").write_text('<?php $x=$_GET["c"]; $out = exec("date +".$x);')
    fs, has_input = srcscan.scan_file(tmp_path / "m.php")
    assert has_input and any(f["vuln"] == "Command Injection" for f in fs)


def test_python_subprocess_and_pickle(tmp_path):
    (tmp_path / "a.py").write_text(
        "import subprocess, pickle\nsubprocess.run(cmd, shell=True)\npickle.loads(data)\n")
    fs, _ = srcscan.scan_file(tmp_path / "a.py")
    vulns = {f["vuln"] for f in fs}
    assert "Command Injection" in vulns and "Deserialization" in vulns


def test_flag_location_from_dockerfile(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM x\nCOPY flag /flag\nEXPOSE 80\n")
    hits = srcscan.flag_locations(tmp_path)
    assert any("COPY flag /flag" in c for _, _, c in hits)


def test_render_links_payloads_and_ranks(tmp_path):
    (tmp_path / "m.php").write_text('<?php exec($_GET["c"]);')
    results = [("m.php", True, srcscan.scan_file(tmp_path / "m.php")[0])]
    md = srcscan.render(tmp_path, results, [])
    assert "Command Injection" in md and "m.php:1" in md and "🔴 likely" in md


def test_no_sinks_is_graceful(tmp_path):
    (tmp_path / "x.py").write_text("print('hello')\n")
    md = srcscan.render(tmp_path, [], [])
    assert "No dangerous sinks" in md
