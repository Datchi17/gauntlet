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


def test_same_origin_scripts_filters_libs_and_cross_origin():
    body = ('<script src="/static/js/main.js"></script>'
            '<script src="/static/js/jquery.min.js"></script>'
            '<script src="https://cdn.other.com/x.js"></script>')
    assert webcheck.same_origin_scripts("http://t:40157/", body) == \
        ["http://t:40157/static/js/main.js"]


def test_extract_endpoints_and_interesting_strings():
    js = 'await fetch("/api/monitor",{method:"POST"}); // see /api/options ; the secret flag'
    assert webcheck.extract_endpoints(js) == ["/api/monitor", "/api/options"]
    found = webcheck.extract_interesting(js)
    assert "secret" in found and "flag" in found


def test_orient_points_at_js_and_api_for_a_client_app():
    # mirrors the "Flag Command" shape: a JS terminal app + JSON API
    body = '<div id="terminal"></div><script src="/static/js/main.js"></script>'
    o = webcheck.orient("http://t/", body, ["http://t/static/js/main.js"],
                        ["/api/options", "/api/monitor"], ["secret", "flag"])
    assert "JS-driven" in o and "Read the client JS" in o
    assert "/api/options" in o and "secret" in o


def test_normalize_url_fixes_double_and_missing_scheme():
    assert webcheck.normalize_url("http://http://1.2.3.4:8080/") == "http://1.2.3.4:8080/"
    assert webcheck.normalize_url("1.2.3.4:8080") == "http://1.2.3.4:8080/"   # scheme + trailing /
    assert webcheck.normalize_url("https://x/") == "https://x/"      # left alone


def test_orient_distinguishes_form_app_from_bare():
    assert "with input" in webcheck.orient("http://t/", "<form></form>", [], [], [])
    assert "few obvious inputs" in webcheck.orient("http://t/", "<p>hi</p>", [], [], [])
