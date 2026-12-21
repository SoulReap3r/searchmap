"""The evidence miner: pairs from any text, judged against real-product checks."""
import pytest

from smap.core.models import Service
from smap.fingerprint import evidence, web
from smap.intelligence import engine


def _mine(text, where="page"):
    s = Service(80, "tcp", "http", product="Apache httpd", version="2.4.18", host_ip="10.0.0.1")
    evidence.mine(s, text, where)
    return [(c["name"], c["version"], c["shape"]) for c in s.mined]


def test_shapes_find_pairs_wherever_they_sit():
    assert ("mod_ssl", "2.8.4", "name/version") in _mine("(Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b")
    assert ("Xdebug", "2.5.5", "name: version") in _mine("Server: Apache\nXdebug: 2.5.5\nContent-Type: text/html")
    assert ("Searchor", "2.4.0", "name version") in _mine("Powered by Flask and Searchor 2.4.0")
    atom = ('<feed><title>splunkd</title><generator build="78803f08aabb" version="9.2.1"/>'
            '<author><name>Splunk</name></author></feed>')
    assert ("Splunk", "9.2.1", "<generator version>") in _mine(atom)
    assert ("Splunk", "9.2.1", "<generator version>") in _mine('<generator version="9.2.1">Splunk</generator>')
    assert ("dompdf", "", "html comment") in _mine("<html><!-- Todo: test dompdf on php 7.x --><body>")
    assert ("Gitea", "1.13.0", "json") in _mine('{"Gitea": {"version": "1.13.0"}}')
    assert ("Jenkins", "2.150.3", "name: version") in _mine("X-Jenkins: 2.150.3")
    assert not [c for c in _mine("you need 2.0 of these, see version: 3") if c[0] in ("need", "see")]


def test_noise_is_not_a_candidate():
    got = _mine("HTTP/1.1 200 OK\nUser-Agent: Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/91.0 Safari/537.36\n"
                "220 ProFTPD Server (Debian) [::ffff:10.10.11.32]\nCopyright 2019\nVersion: 2\nContent-Length: 4660")
    names = {n.lower() for n, _, _ in got}
    assert not names & {"http", "mozilla", "applewebkit", "chrome", "safari", "ffff", "copyright", "content-length", "version"}


def test_apply_keeps_known_products_and_fills_the_ports_own_version(monkeypatch):
    from smap.intelligence import nvd
    monkeypatch.setattr(evidence, "_known_names", lambda: {"xdebug"})
    monkeypatch.setattr(evidence, "_exploit_titles_name", lambda name: False)
    monkeypatch.setattr(evidence, "_cves_under_own_name", lambda name, offline: False)
    monkeypatch.setattr(nvd, "exact_match", lambda name, offline=False: name.lower() == "mod_ssl")
    s = Service(443, "tcp", "https", product="Splunkd httpd", host_ip="10.0.0.1")
    evidence.mine(s, "Xdebug: 2.5.5\nFoo-Thing: 1.2.3\nmod_ssl/2.8.4 Randomword 3.1", "response headers")
    evidence.mine(s, '<generator version="9.2.1"/><author><name>Splunk</name></author>', "page")
    kept = evidence.apply(s, offline=True)
    got = {a["product"]: a["version"] for a in s.apps}
    assert got == {"Xdebug": "2.5.5", "mod_ssl": "2.8.4"}
    assert s.version == "9.2.1" and any("9.2.1" in k for k in kept)
    assert all("Foo-Thing" not in a["product"] and "Randomword" not in a["product"] for a in s.apps)


def test_powered_by_names_every_product_and_gives_the_version_to_the_last():
    assert web.powered_by_all("Powered by Flask and Searchor 2.4.0") == [("Flask", ""), ("Searchor", "2.4.0")]
    assert web.powered_by("Powered by request-baskets | Version: 1.2.1") == ("request-baskets", "1.2.1")


def test_linked_vhosts_are_the_sites_own_names_only():
    html = ('<a href="http://sqlpad.sightless.htb/">SQLPad</a> <a href="https://github.com/x">gh</a>'
            '<a href="http://sightless.htb/about">about</a> <img src="http://static.sightless.htb/a.png">')
    assert web.linked_vhosts(html, "sightless.htb") == ["sqlpad.sightless.htb", "static.sightless.htb"]
    assert web.linked_vhosts(html, "") == []


def test_an_apps_finding_is_not_marked_as_a_distro_backport():
    from smap.core.models import Confidence, CveFinding
    from smap.intelligence import verdicts
    s = Service(80, "tcp", "http", product="nginx", version="1.18.0", extrainfo="Ubuntu", host_ip="10.0.0.1")
    own = CveFinding(cve_id="CVE-2021-23017", confidence=Confidence.PROBABLE, source="NVD")
    app = CveFinding(cve_id="CVE-2022-0944", confidence=Confidence.PROBABLE, source="NVD", component="SQLPad")
    s.findings = [own, app]
    verdicts._mark_backports(s)
    assert own.backport and not app.backport


def test_info_leak_that_reads_files_is_a_file_read():
    from smap.core.models import classify_impact
    assert classify_impact(["CWE-200"], "AV:N/AC:M/Au:N/C:P/I:P/A:P",
                           "dompdf before 0.6.1 allows remote attackers to read arbitrary files via a crafted URL") == "file read"
    assert classify_impact(["CWE-200"], "AV:N/AC:L/Au:N/C:P/I:N/A:N", "leaks the server's hostname") == "info leak"


def test_extrainfo_that_is_a_field_is_not_an_app():
    from smap.fingerprint import apps
    s = Service(389, "tcp", "ldap", product="Microsoft Windows Active Directory LDAP",
                extrainfo="Domain: haze.htb0., Site: Default-First-Site-Name", host_ip="10.0.0.1")
    apps.from_extrainfo(s)
    t = Service(80, "tcp", "http", product="Indy httpd", version="18.1.37", extrainfo="Paessler PRTG bandwidth monitor", host_ip="10.0.0.1")
    apps.from_extrainfo(t)
    assert s.apps == [] and t.apps[0]["product"] == "Paessler PRTG bandwidth monitor"
