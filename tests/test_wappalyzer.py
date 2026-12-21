"""Wappalyzer matching, against a small database written for the test (the
real one is downloaded at scan time and is not in the repo)."""
import json

import pytest

from smap.intelligence import cves as _cves
from smap.core.models import Service
from smap.fingerprint import wappalyzer, web

DB = {
    "WordPress": {"cats": [1, 11], "cpe": "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*",
                  "meta": {"generator": "^WordPress(?: ([\\d.]+))?\\;version:\\1"},
                  "scriptSrc": ["/wp-(?:content|includes)/"]},
    "Contact Form 7": {"cats": [87, 110], "requires": ["WordPress"],
                       "scriptSrc": ["/wp-content/plugins/contact-form-7/.+\\.js(?:\\?ver=(\\d+(?:\\.\\d+)+))?\\;version:\\1"]},
    "jQuery": {"cats": [59], "cpe": "cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*",
               "scriptSrc": ["jquery(?:-(\\d+\\.\\d+\\.\\d+))?\\.js\\;version:\\1"]},
    "Jenkins": {"cats": [44], "cpe": "cpe:2.3:a:jenkins:jenkins:*:*:*:*:*:*:*:*",
                "headers": {"X-Jenkins": "([\\d.]+)\\;version:\\1"}},
    "Nextcloud": {"cats": [95, 19], "cpe": "cpe:2.3:a:nextcloud:nextcloud:*:*:*:*:*:*:*:*",
                  "cookies": {" __Host-nc_sameSiteCookielax": ""}},
    "Tern": {"cats": [1], "html": ["<b>tern (?<v>\\d+)\\;version:\\1?\\1.0:none"]},
    "Weak": {"cats": [1], "html": ["weakmarker\\;confidence:25"]},
}


@pytest.fixture
def db(tmp_path, monkeypatch):
    f = tmp_path / "wappalyzer.json"
    f.write_text(json.dumps(DB))
    monkeypatch.setattr(wappalyzer.cache, "feed_path", lambda name: f)
    monkeypatch.setattr(wappalyzer, "MODE", "on")
    monkeypatch.setattr(wappalyzer, "_DB", None)
    yield
    wappalyzer._DB = None


def names(found):
    return {t["name"]: t["version"] for t in found}


def test_meta_scriptsrc_and_plugin_version(db):
    html = (b'<meta name="generator" content="WordPress 5.0">'
            b'<script src="/wp-content/plugins/contact-form-7/includes/js/scripts.js?ver=5.0.3"></script>'
            b'<script src="/wp-includes/js/jquery/jquery-1.12.4.js"></script>')
    got = names(wappalyzer.detect({}, html, "http://x/"))
    # the browser library is matched but not reported
    assert got == {"WordPress": "5.0", "Contact Form 7": "5.0.3"}


def test_plugin_needs_its_platform(db):
    html = b'<script src="/wp-content/plugins/contact-form-7/x.js?ver=5.0.3"></script>'
    # the plugin's own path implies WordPress' /wp-content/ rule, so both are present
    assert "Contact Form 7" in names(wappalyzer.detect({}, html))
    del DB["WordPress"]["scriptSrc"]
    try:
        wappalyzer._DB = None
        wappalyzer.cache.feed_path("x").write_text(json.dumps(DB))
        assert "Contact Form 7" not in names(wappalyzer.detect({}, html))
    finally:
        DB["WordPress"]["scriptSrc"] = ["/wp-(?:content|includes)/"]


def test_headers_cookies_ternary_confidence(db):
    got = names(wappalyzer.detect({"X-Jenkins": "2.150.3",
                                   "Set-Cookie": "oc_sessionPassphrase=a; path=/, __Host-nc_sameSiteCookielax=true; path=/"},
                                  b"<b>tern 7</b> weakmarker"))
    assert got["Jenkins"] == "2.150.3"
    assert "Nextcloud" in got
    assert got["Tern"] == "7.0"               # JS named group and \\1?a:b template
    assert "Weak" not in got                  # 25% confidence alone is not a detection


def test_off_or_no_database_does_nothing(db, monkeypatch):
    monkeypatch.setattr(wappalyzer, "MODE", "off")
    assert wappalyzer.detect({"X-Jenkins": "2.1"}, b"") == []


def test_wappalyze_adds_app_with_cpe_and_versions_own_product(db):
    s = Service(host_ip="10.0.0.1", port=8080, proto="tcp", name="http", product="Jetty")
    web.wappalyze(s, {}, b'<meta name="generator" content="WordPress 5.0">', "http://10.0.0.1:8080/")
    app = next(a for a in s.apps if a["product"] == "WordPress")
    assert app["version"] == "5.0" and app["cpe"].startswith("cpe:2.3:a:wordpress:wordpress")
    j = Service(host_ip="10.0.0.1", port=8080, proto="tcp", name="http", product="Jenkins")
    web.wappalyze(j, {"X-Jenkins": "2.150.3"}, b"", "http://10.0.0.1:8080/")
    assert j.version == "2.150.3" and not j.apps


def test_app_cpe_skips_name_guessing(monkeypatch):
    from smap.intelligence import engine, nvd
    seen = {}

    def fake_discover(product, version, **kw):
        seen["cpe"] = kw.get("resolved")
        return [], kw.get("resolved")
    monkeypatch.setattr(_cves, "discover_cves", fake_discover)
    monkeypatch.setattr(nvd, "resolve_app_cpe", lambda *a, **k: pytest.fail("name guessed"))
    monkeypatch.setattr(engine.exploitdb, "available", lambda: False)
    s = Service(host_ip="10.0.0.1", port=80, proto="tcp", name="http", product="Apache httpd")
    s.apps.append({"product": "Roundcube", "version": "1.4.1", "source": "wappalyzer", "client": False,
                   "cpe": "cpe:2.3:a:roundcube:webmail:*:*:*:*:*:*:*:*"})
    engine._enrich_apps(s, offline=True, include_not_applicable=False)
    assert (seen["cpe"].vendor, seen["cpe"].product) == ("roundcube", "webmail")
