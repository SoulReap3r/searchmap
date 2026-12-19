"""Engine patterns behind the blind batch 5 misses (2026-12-20). Each test is
the general rule, not the box: a runtime version header, page-title furniture,
a reply that names a device without a number, a bare release line, a login
prompt that names its account, and the landing-page reads a live scan makes
(HTTP on an 'unknown' port, a script redirect, a footer version, a changelog
robots.txt lists)."""
import http.server
import threading

import pytest

from smap.core.models import Confidence, Service
from smap.correlation import applicability
from smap.core.cpe import CPE
from smap.discovery import servicefp
from smap.fingerprint import apps, web
from smap.intelligence import creds


def test_x_powered_by_runtime_version_is_an_app():
    s = Service(80, "tcp", "http", product="Apache httpd", version="2.4.41")
    apps.from_headers(s, {"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/8.1.0-dev"})
    assert ("PHP", "8.1.0-dev") in {(a["product"], a["version"]) for a in s.apps}
    s = Service(80, "tcp", "http", product="Microsoft IIS httpd", version="10.0")
    apps.from_headers(s, {"X-Powered-By": "ASP.NET"})
    assert s.apps == []                      # a runtime with no version says nothing


@pytest.mark.parametrize("title,want", [
    ("Login to Cacti", [("Cacti", "")]),
    ("Cacti Login", [("Cacti", "")]),
    ("Elastix - Login page", [("Elastix", "")]),
    ("Sign in · GitLab", [("GitLab", "")]),
    ("Welcome to 10.10.10.9 | 10.10.10.9", []),
    ("Welcome to box.htb", []),
    ("Index of /", []),
    ("Simple PHP Photo Gallery", [("Simple PHP Photo Gallery", "")]),
    ("Apache Tomcat/7.0.88", [("Apache Tomcat", "7.0.88")]),
])
def test_title_furniture_and_addresses_are_not_products(title, want):
    assert apps.title_candidates(title) == want


@pytest.mark.parametrize("reply,want", [
    ("HP JetDirect ⏎ ⏎ Password:", "HP JetDirect"),
    ("MikroTik RouterOS ⏎ Login:", "MikroTik RouterOS"),
    ("Access denied", ""),
    ("Please Wait For Login", ""),
    ("HTTP/1.1 400 Bad Request ⏎ Content-Type: text/plain", ""),
    ("SSH-2.0-SSH Server - Banana Studio", ""),
])
def test_reply_that_names_itself_without_a_number(reply, want):
    assert servicefp.name_version(reply) == (want, "")


def _cve(cid, **bounds):
    m = {"criteria": "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*", "vulnerable": True}
    m.update(bounds)
    return {"id": cid, "descriptions": [{"lang": "en", "value": "x"}],
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [m]}]}]}


def test_bare_release_line_matches_ranges_that_reach_it_as_likely():
    seven = CPE.parse("cpe:2.3:a:drupal:drupal:7:*:*:*:*:*:*:*")
    f = applicability.assess(_cve("CVE-2018-7600", versionStartIncluding="7.0", versionEndExcluding="7.58"), seven)
    assert f.confidence == Confidence.PROBABLE      # on the line, release unknown: never confirmed
    f = applicability.assess(_cve("CVE-OLD", versionEndExcluding="7.0"), seven)
    assert f.confidence == Confidence.NOT_APPLICABLE
    f = applicability.assess(_cve("CVE-EIGHT", versionStartIncluding="8.0", versionEndExcluding="8.3.9"), seven)
    assert f.confidence == Confidence.NOT_APPLICABLE


def test_login_prompt_that_names_its_account_leads_the_creds():
    realm = "HTTP/1.1 401 Unauthorized\r\n  Basic realm=MFP Firmware Update Center. Please enter password for admin"
    assert creds.prompt_user(realm) == "admin"
    assert creds.prompt_user('Digest realm="Login for the router"') == ""
    got, src = creds.lead_with_user(["root:root", "admin:1234", "guest:guest"], "defaultcreds generic", "admin")
    assert got[:3] == ["admin:1234", "admin:admin", "admin:password"] and src.startswith(creds.PROMPT_SOURCE)


def test_landing_page_readers():
    assert web.redirect_target('<script>window.location.href = "Pages/login.htm";</script>') == "Pages/login.htm"
    assert web.redirect_target('<meta http-equiv="refresh" content="0; url=/admin/">') == "/admin/"
    assert web.redirect_target('location.href="https://elsewhere.example/"') == ""   # never off-site
    assert web.version_near("User Login Version 1.2.22 | (c) 2004-2022 - The Cacti Group", "Cacti") == "1.2.22"
    assert web.version_near("Cacti fixed 3.5 issues", "Cacti") == ""
    assert web.powered_by("Powered by request-baskets | Version: 1.2.1") == ("request-baskets", "1.2.1")
    assert web.version_files("/themes/ /CHANGELOG.txt /cron.php /INSTALL.mysql.txt") == ["/CHANGELOG.txt"]
    assert web.version_from_file("\nDrupal 7.54, 2017-02-01\n----") == ("Drupal", "7.54")


# --- the same, live against a local web server ---------------------------

PAGES = {
    "/": (302, {"Location": "/web"}, b""),
    "/web": (200, {}, b"<html><title>Request Baskets</title><body>... <footer>Powered by "
                      b"<a href='https://github.com/darklynx/request-baskets'>request-baskets</a> | Version: 1.2.1"
                      b"</footer></body></html>"),
    "/nvms/": (200, {}, b'<html><head><title></title><script type="text/javascript">'
                        b'window.location.href = "Pages/login.htm";</script></head></html>'),
    "/nvms/Pages/login.htm": (200, {}, b"<html><head><title>NVMS-1000</title></head></html>"),
    "/CHANGELOG.txt": (200, {}, b"\nDrupal 7.54, 2017-02-01\n-----------------------\n"),
}


class _Handler(http.server.BaseHTTPRequestHandler):
    prefix = ""

    def do_GET(self):
        code, hdrs, body = PAGES.get(self.server.prefix + self.path, (404, {}, b"no"))
        self.send_response(code)
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setattr(apps, "available", lambda: False)        # no whatweb in tests
    servers = []

    def start(prefix=""):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        srv.prefix = prefix
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1]
    yield start
    for s in servers:
        s.shutdown()


def test_unknown_port_that_answers_http_is_fingerprinted_and_its_footer_read(site):
    port = site()
    s = Service(port, "tcp", "unknown", host_ip="127.0.0.1")
    s.reply = "HTTP/1.0 400 Bad Request ⏎ Content-Type: text/plain; charset=utf-8 ⏎…"
    assert web.is_web(s)
    web.fingerprint(s)
    assert ("request-baskets", "1.2.1") in {(a["product"], a["version"]) for a in s.apps}


def test_script_redirect_is_followed_for_the_title(site):
    port = site("/nvms")
    s = Service(port, "tcp", "http", host_ip="127.0.0.1")
    web.fingerprint(s)
    assert "NVMS-1000" in {a["product"] for a in s.apps}


def test_changelog_named_in_robots_gives_the_version(site):
    port = site()
    s = Service(port, "tcp", "http", product="Microsoft IIS httpd", version="7.5", host_ip="127.0.0.1")
    s.scripts = {"http-robots.txt": "36 disallowed entries (15 shown)\n/themes/ /CHANGELOG.txt /cron.php"}
    apps.add_app(s, "Drupal", "7", "nmap http-generator")
    web.fingerprint(s)
    assert ("Drupal", "7.54") in {(a["product"], a["version"]) for a in s.apps}
