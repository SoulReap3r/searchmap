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


def test_high_complexity_vectors_rank_like_any_other():
    from smap.core.models import Confidence, CveFinding, ExploitRef
    easy = CveFinding(cve_id="CVE-2022-0739", confidence=Confidence.PROBABLE, cvss_score=7.5,
                      cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe=["CWE-89"])
    hard = CveFinding(cve_id="CVE-2026-87902", confidence=Confidence.CONFIRMED, cvss_score=8.1, kev=True,
                      cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe=["CWE-98"],
                      exploits=[ExploitRef(edb_id="1", title="x", source="exploit-db")])
    v4 = CveFinding(cve_id="CVE-2026-109618", confidence=Confidence.CONFIRMED, cvss_score=9.2, kev=True,
                    cvss_vector="CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H", cwe=["CWE-787"])
    assert easy.priority[0] == 0 and hard.priority[0] == -1 and v4.priority[0] == 0
    plain = CveFinding(cve_id="x", confidence=Confidence.CONFIRMED, cvss_score=8.1, kev=True,
                       cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe=["CWE-98"],
                       exploits=[ExploitRef(edb_id="1", title="x", source="exploit-db")])
    assert plain.actionability == hard.actionability and hard.go_first and plain.go_first


def test_title_leads_take_wildcard_and_range_titles():
    from smap.intelligence.titles import title_fits, versioned_title
    assert versioned_title("Redis 4.x/5.x - Unauthenticated Code Execution (Metasploit)")
    assert title_fits("Redis 4.x/5.x - Unauthenticated Code Execution (Metasploit)", "4.0.14")
    assert not versioned_title("DistCC Daemon - Command Execution")
    assert engine._HOT_TITLE.search("October CMS < 1.0.412 - Multiple Vulnerabilities")


def test_header_hosts_are_bare_hostnames_only():
    hs = {"X-Backend-Server": "office.paper", "Server": "Apache/2.4.37", "Content-Type": "text/html",
          "X-Frame-Options": "SAMEORIGIN", "Location": "http://x.y/", "X-Upstream": "10.0.0.5"}
    assert web.header_hosts(hs, "paper.htb") == ["office.paper"]
    assert web.header_hosts(hs, "office.paper") == []


def test_round_four_readers():
    from smap.fingerprint import apps
    assert apps._split_name_version("htmLawed (1.2.5) test") == ("htmLawed", "1.2.5")
    assert apps._split_name_version("Drupal 7 (http://drupal.org)") == ("Drupal", "7")
    assert web.robots_dirs("User-agent: *\nDisallow: sar2HTML\nDisallow: /admin/") == ["/admin/", "/sar2HTML/"] or \
        web.robots_dirs("User-agent: *\nDisallow: sar2HTML\nDisallow: /admin/") == ["/sar2HTML/", "/admin/"]
    assert web.robots_dirs("1 disallowed entry \nsar2HTML") == ["/sar2HTML/"]
    assert engine._HOT_TITLE.search("Cassandra Web 0.5.0 - Remote File Read")


def test_a_listed_default_login_makes_an_authenticated_bug_a_lead():
    from smap.core.models import Confidence, CveFinding, ExploitRef
    f = CveFinding(cve_id="CVE-2019-15949", confidence=Confidence.POSSIBLE, cvss_score=8.8, kev=True, cwe=["CWE-78"],
                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                   exploits=[ExploitRef(edb_id="47299", title="Nagios XI 5.6.5 - Remote Code Execution", source="exploit-db")])
    assert f.priority[0] == 1
    f.login_listed = True
    assert f.priority[0] == 0
    e = CveFinding(cve_id="EDB-48891", confidence=Confidence.POSSIBLE, description="CS-Cart 1.3.3 - Authenticated File Upload",
                   exploits=[ExploitRef(edb_id="48891", title="x", source="exploit-db")])
    assert e.priority[0] == 1
    e.login_listed = True
    assert e.priority[0] == 0


def test_short_plain_robots_answer_is_read_and_kev_waives_the_crowd():
    from smap.core.models import Confidence, CveFinding, ExploitRef
    crowd = CveFinding(cve_id="CVE-2019-15949", confidence=Confidence.POSSIBLE, cvss_score=8.8, kev=True, cwe=["CWE-78"],
                       cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", pool=19, component="Nagios XI",
                       exploits=[ExploitRef(edb_id="47299", title="x", source="exploit-db")])
    assert crowd.priority[0] == 0
    crowd.component = "port lead"
    assert crowd.priority[0] == 1          # sixty modules default to the port: a guess, KEV or not
    crowd.component, crowd.kev = "Nagios XI", False
    assert crowd.priority[0] == 1


def test_described_cve_leads_need_a_brand_like_name(monkeypatch):
    from smap.intelligence import leads, nvd, cves as _cves
    from smap.core.models import CveFinding, Confidence
    monkeypatch.setattr(nvd, "search_cves", lambda name, offline=False: [{"id": "CVE-2022-35914"}] if name == "htmLawed" else [])
    monkeypatch.setattr(_cves, "_lead_finding", lambda cid, comp, *, offline, evidence: CveFinding(cve_id=cid, confidence=Confidence.POSSIBLE, component=comp, evidence=[evidence]))
    s = Service(80, "tcp", "http", product="Apache httpd", version="2.4.56", host_ip="10.0.0.1")
    app = {"product": "htmLawed", "version": "1.2.5", "source": "page title"}
    leads._described_cve_leads(s, app, offline=True)
    assert [f.cve_id for f in s.findings] == ["CVE-2022-35914"] and app["known"] == "by description"
    t = Service(80, "tcp", "http", product="Apache httpd", host_ip="10.0.0.1")
    leads._described_cve_leads(t, {"product": "about", "version": ""}, offline=True)
    assert t.findings == []



def test_sibling_products_from_dictionary_and_configurations(monkeypatch):
    from smap.intelligence import nvd
    from smap.core import cache, http
    from smap.core.cpe import CPE
    monkeypatch.setattr(cache, "get", lambda *a, **k: None)
    monkeypatch.setattr(cache, "put", lambda *a, **k: None)
    def fake(url, params=None, **kw):
        if url == nvd.API_CPE:
            return {"products": [{"cpe": {"cpeName": "cpe:2.3:a:atlassian:confluence_server:7.13.6:*:*:*:*:*:*:*"}},
                                 {"cpe": {"cpeName": "cpe:2.3:a:atlassian:confluence_server:7.13.7:*:*:*:*:*:*:*"}},
                                 {"cpe": {"cpeName": "cpe:2.3:a:refinedwiki:confluence_theme:1.0:*:*:*:*:*:*:*"}}]}
        return {"vulnerabilities": [{"cve": {"configurations": [{"nodes": [{"cpeMatch": [
            {"criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*"},
            {"criteria": "cpe:2.3:a:atlassian:confluence_server:*:*:*:*:*:*:*:*"},
            {"criteria": "cpe:2.3:a:atlassian:jira:*:*:*:*:*:*:*:*"}]}]}]}}]}
    monkeypatch.setattr(http, "get_json", fake)
    sibs = nvd.sibling_products(CPE("a", "atlassian", "confluence", "*"))
    assert sibs == ["confluence_server", "confluence_data_center"]
    assert nvd.sibling_products(CPE("a", "atlassian", "confluence_server", "*")) == []   # already the long name
    assert nvd.sibling_products(CPE("a", "*", "confluence", "*")) == []                  # no vendor to walk
