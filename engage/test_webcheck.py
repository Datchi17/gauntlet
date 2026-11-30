"""Web-checklist tests (engage). No network — fingerprint + render only.
Run: python3 -m pytest engage/ -q"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import webcheck  # noqa: E402


def test_fingerprint_wordpress_and_php():
    tech = dict(webcheck.fingerprint({"X-Powered-By": "PHP/7.4"},
                                     "<link href='/wp-content/themes/x'>"))
    assert "WordPress" in tech and "PHP" in tech
    assert "wpscan" in tech["WordPress"]


def test_fingerprint_tomcat_from_server_header():
    tech = dict(webcheck.fingerprint({"Server": "Apache-Coyote/1.1 (Tomcat)"}, ""))
    assert "Tomcat" in tech


def test_fingerprint_flask_werkzeug():
    # earned by a live HTB challenge: Werkzeug server header -> Flask/Jinja2 (SSTI/XXE)
    tech = dict(webcheck.fingerprint({"Server": "Werkzeug/3.0.3 Python/3.12.3"}, ""))
    assert "Flask/Werkzeug (Python)" in tech and "SSTI" in tech["Flask/Werkzeug (Python)"]


def test_render_checklist_substitutes_url():
    md = webcheck.render("http://t/")
    assert "Web checklist — http://t/" in md
    assert "SQL injection" in md and "SSTI" in md and "IDOR" in md
    assert "{url}" not in md                       # all placeholders filled


def test_render_includes_fingerprint_when_given():
    md = webcheck.render("http://t/", [("PHP", "do {url} stuff")])
    assert "## Fingerprint" in md and "**PHP**" in md and "http://t/ stuff" in md
