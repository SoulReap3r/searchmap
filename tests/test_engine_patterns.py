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
    ("Welcome to TWiki - A Web-based Collaboration Platform", [("TWiki", "")]),   # a tagline is not a product
    ("Metasploitable2 - Linux", [("Metasploitable2", "")]),                       # nor is the OS
    ("phpinfo()", []),
    ("Voting System using PHP", [("Voting System", "")]),                         # the language is not the name
    ("Online Hotel Booking in PHP and MySQL", [("Online Hotel Booking", "")]),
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
    # phpinfo: 'Linux metasploitable 2.6.24 ... PHP Version 5.2.4' is not Linux 5.2.4
    assert web.version_near("System Linux metasploitable 2.6.24-16-server #1 SMP Thu Apr 10 13:58:00 UTC 2008 "
                            "i686 Build Date Jan 6 2010 PHP Version 5.2.4", "Linux") == ""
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


# --- web discovery: the site behind a name, robots.txt directories ---------

class _VhostHandler(http.server.BaseHTTPRequestHandler):
    """'/' by IP redirects to http://box.test/; with Host: box.test it is the
    real site; with Host: dev.box.test another app; /robots.txt lists /app/."""

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host == "box.test" and self.path == "/":
            code, hdrs, body = 200, {}, b"<html><title>Box Corp</title><meta name='generator' " \
                                        b"content='Subrion CMS - Open Source Content Management'></html>"
        elif host == "dev.box.test" and self.path == "/":
            code, hdrs, body = 200, {}, b"<html><title>Home</title><meta name=\"generator\" content=\"Joomla! - Open " \
                                        b"Source Content Management\"></html>"
        elif host == "box.test" and self.path == "/robots.txt":
            code, hdrs, body = 200, {}, b"User-agent: *\nDisallow: /app/\nDisallow: /themes/\n"
        elif host == "box.test" and self.path == "/app/":
            code, hdrs, body = 200, {}, b"<title>Login to Gerapy</title><p>Gerapy v0.9.6</p>"
        elif host == "box.test" and self.path == "/secret/":
            code, hdrs, body = 401, {"WWW-Authenticate": 'Basic realm="RaspAP"'}, b"no"
        elif not host.endswith("box.test"):
            code, hdrs, body = 302, {"Location": "http://box.test/"}, b""
        else:
            code, hdrs, body = 404, {}, b"no"
        self.send_response(code)
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def vhost_site(monkeypatch):
    monkeypatch.setattr(apps, "available", lambda: False)
    srv = http.server.HTTPServer(("127.0.0.1", 0), _VhostHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_redirect_to_a_name_is_read_with_that_host_header(vhost_site):
    s = Service(vhost_site, "tcp", "http", product="nginx", version="1.18.0", host_ip="127.0.0.1")
    web.fingerprint(s)
    got = {a["product"] for a in s.apps}
    assert "Subrion CMS" in got                       # the generator on the named site
    assert "Gerapy" in got                            # /app/ from that site's robots.txt
    assert ("Gerapy", "0.9.6") in {(a["product"], a["version"]) for a in s.apps}
    assert any(fp.get("source") == "vhost" and fp.get("host") == "box.test" for fp in s.fingerprints)
    assert any("/etc/hosts" in n for n in s.notes)


def test_generator_and_realm_name_products():
    assert apps.generator_candidate("CMS Made Simple - Copyright (C) 2004-2019. All rights reserved.") == \
        ("CMS Made Simple", "")
    assert apps.generator_candidate("Joomla! - Open Source Content Management") == ("Joomla", "")
    assert apps.generator_candidate("Drupal 7 (http://drupal.org)") == ("Drupal", "7")
    assert apps.realm_candidates("HTTP/1.1 401 Unauthorized\r\n  Basic realm=RaspAP") == [("RaspAP", "")]
    assert apps.realm_candidates('Basic realm="Restricted"') == []
    assert web.robots_dirs("1 disallowed entry \n/writeup/") == ["/writeup/"]
    assert web.robots_dirs("/includes/ /misc/ /CHANGELOG.txt /cron.php") == []


def test_web_enum_reads_fuzzed_vhosts_and_brute_forced_paths(vhost_site, monkeypatch):
    from smap.discovery import webenum
    s = Service(vhost_site, "tcp", "http", product="nginx", version="1.18.0", host_ip="127.0.0.1")
    web.fingerprint(s)
    assert webenum.vhost_names(s) == ["box.test"]
    monkeypatch.setattr(webenum, "fuzz_vhosts", lambda svc, domain: [f"dev.{domain}"])
    monkeypatch.setattr(webenum, "brute_dirs", lambda svc, host="": ["/secret/"])
    log = webenum.enumerate_port(s)
    assert "Joomla" in {a["product"] for a in s.apps}
    assert any("dev.box.test" in ln for ln in log)


def test_web_enum_parses_tool_output(monkeypatch, tmp_path):
    from smap.discovery import webenum
    s = Service(80, "tcp", "http", host_ip="10.0.0.9")
    monkeypatch.setattr(webenum, "available", lambda: {"ffuf": True, "feroxbuster": True})

    def fake_run(cmd, timeout):
        out = cmd[cmd.index("-o") + 1]
        if cmd[0] == "ffuf":
            json_ = '{"results": [{"input": {"FUZZ": "dev"}, "status": 200}, {"input": {"FUZZ": "x"}, "status": 400}]}'
            open(out, "w").write(json_)
        else:
            open(out, "w").write('{"type":"response","url":"http://10.0.0.9:80/ona","status":301}\n'
                                 '{"type":"response","url":"http://10.0.0.9:80/favicon.ico","status":200}\n'
                                 '{"type":"statistics"}\n')
    monkeypatch.setattr(webenum, "_run", fake_run)
    assert webenum.fuzz_vhosts(s, "box.htb") == ["dev.box.htb"]
    assert webenum.brute_dirs(s) == ["/ona"]


def test_tagged_version_and_vendor_named_on_the_page(monkeypatch):
    assert apps.generator_candidate("FlatPress fp-1.2.1") == ("FlatPress", "1.2.1")
    assert apps._split_name_version("Foo Bar-2") == ("Foo Bar-2", "")      # only known tags: fp-, rel-, v-, build-
    from smap.intelligence import nvd
    from smap.core import cache
    names = ["cpe:2.3:a:codologic:com_freichat:9.4:*:*:*:*:joomla\\!:*:*"] + \
            [f"cpe:2.3:a:codologic:codoforum:{v}:*:*:*:*:*:*:*" for v in ("4.8.3", "4.9", "5.1")]
    monkeypatch.setattr(cache, "get", lambda kind, key, ttl, offline=False: names if key == "codologic" else None)
    got = nvd.resolve_app_cpe("CODOLOGIC", offline=True)
    assert (got.vendor, got.product) == ("codologic", "codoforum")


def test_web_brute_force_is_on_by_default():
    import argparse
    from smap import cli

    class Pol:
        def allows(self, cap):
            return True
    for flags, want in (({}, True), ({"no_web_enum": True}, False), ({"no_fp": True}, False)):
        a = argparse.Namespace(workers=2, no_udp=True, no_fp=flags.get("no_fp", False),
                               no_web_enum=flags.get("no_web_enum", False))
        assert bool(cli._Run(a, Pol(), None, None, None).web_enum) is want


def test_vulncheck_kev_and_exploit_links(monkeypatch):
    from smap.intelligence import vulncheck, cisa
    from smap.core.models import ExploitRef
    monkeypatch.setattr(vulncheck, "_INDEX", {"CVE-2023-27163": {"added": "2023-07-01",
                        "xdb": [["https://github.com/entr0pie/CVE-2023-27163", "initial-access"]]}})
    monkeypatch.setattr(cisa, "_INDEX", {})
    monkeypatch.setattr(vulncheck, "MODE", "off")
    assert not cisa.is_kev("CVE-2023-27163") and vulncheck.exploits("CVE-2023-27163") == []
    monkeypatch.setattr(vulncheck, "MODE", "kev")
    assert cisa.is_kev("CVE-2023-27163") and vulncheck.exploits("CVE-2023-27163") == []
    monkeypatch.setattr(vulncheck, "MODE", "kev+xdb")
    (e,) = vulncheck.exploits("CVE-2023-27163")
    assert e.url.startswith("https://github.com/") and e.runnable
    monkeypatch.setattr(vulncheck, "MODE", "kev")
    assert not e.runnable                       # a link counts as runnable only in kev+xdb
    monkeypatch.setattr(vulncheck, "MODE", "links")   # the default: shown, ranking untouched
    assert not cisa.is_kev("CVE-2023-27163") and vulncheck.exploits("CVE-2023-27163")
    assert not e.runnable and not e.scored
    assert ExploitRef(title="x", source="Exploit-DB", edb_id="1").runnable


def test_port_leads_skip_other_products_on_a_named_port(monkeypatch):
    from smap.intelligence import engine, msf
    mods = [{"module": "exploit/multi/http/cleo_rce_cve_2024_55956",
             "name": "Cleo LexiCom, VLTrader, and Harmony Unauthenticated Remote Code Execution", "cves": ["CVE-X-1"]},
            {"module": "exploit/unix/misc/distcc_exec", "name": "DistCC Daemon Command Execution", "cves": ["CVE-X-2"]}]
    monkeypatch.setattr(msf, "by_port", lambda port: mods)
    made = []
    monkeypatch.setattr(engine, "_lead_finding", lambda cid, comp, offline, evidence: made.append(cid) or None)
    engine._port_leads(Service(5080, "tcp", "sip", product="FreeSWITCH mod_sofia", version="1.10.1"), offline=True)
    assert made == []                                  # neither module is about FreeSWITCH
    engine._port_leads(Service(3632, "tcp", "distccd", product="distccd", version="v1"), offline=True)
    assert made == ["CVE-X-2"]                         # 'distccd' and 'DistCC Daemon'
    made.clear()
    engine._port_leads(Service(4506, "tcp", "zmtp", product="ZeroMQ ZMTP", version="2.0"), offline=True)
    assert made == ["CVE-X-1", "CVE-X-2"]              # a transport names no app: leads stay


def test_lead_for_another_windows_generation_is_dropped(monkeypatch):
    from smap.intelligence import engine, nvd
    bluekeep = {"id": "CVE-2019-0708", "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"criteria": "cpe:2.3:o:microsoft:windows_7:-:sp1:*:*:*:*:*:*", "vulnerable": True},
        {"criteria": "cpe:2.3:o:microsoft:windows_server_2008:r2:sp1:*:*:*:*:*:*", "vulnerable": True}]}]}]}
    monkeypatch.setattr(nvd, "fetch_one", lambda cid, offline=False: bluekeep)
    assert engine._other_windows("CVE-2019-0708", 19041, offline=True)        # Windows 10 2004
    assert not engine._other_windows("CVE-2019-0708", 7601, offline=True)     # Windows 7 SP1
    svcs = [Service(445, "tcp", "microsoft-ds", product="Microsoft Windows 10 2004-22H2", version="10.0.19041",
                    host_ip="10.0.0.5"),
            Service(3389, "tcp", "ms-wbt-server", product="Microsoft Terminal Services", host_ip="10.0.0.5")]
    engine.mark_os_family(svcs)
    assert svcs[1].os_build == 19041


def test_version_endpoints_need_the_apps_own_answer():
    s = Service(3000, "tcp", "http", product="Grafana http", host_ip="127.0.0.1")
    pages = {"/api/health": (200, b'{"commit":"abc","database":"ok","version":"8.3.0"}'),
             "/api/v1/status/buildinfo": (200, b"<html>catch-all page</html>")}
    get = lambda p: ({}, pages.get(p, (404, b""))[1], pages.get(p, (404, b""))[0])
    got = web.version_endpoints(s, get)
    assert got == ["Grafana 8.3.0 (/api/health)"] and s.version == "8.3.0"
    # a catch-all that answers 200 with the same page everywhere names nothing
    s2 = Service(9090, "tcp", "http", product="Golang net/http server", host_ip="127.0.0.1")
    every = lambda p: ({}, b"<html><title>App</title> version 1.2.3</html>", 200)
    assert web.version_endpoints(s2, every) == [] and s2.apps == []
    # Consul's API under nmap's wrong guess: named and versioned from its own answer
    s3 = Service(8500, "tcp", "daap", product="mt-daapd DAAP", host_ip="127.0.0.1")
    assert web.is_web(s3)
    cons = lambda p: ({}, b'{"Config":{"Datacenter":"dc1","Version":"1.9.0"}}', 200) if p == "/v1/agent/self" \
        else ({}, b"", 404)
    web.version_endpoints(s3, cons)
    assert ("Consul", "1.9.0") in {(a["product"], a["version"]) for a in s3.apps}


def test_error_page_names_the_server_behind_a_proxy():
    s = Service(80, "tcp", "http", product="nginx", version="1.18.0", host_ip="127.0.0.1")
    tomcat404 = (b"<html><head><title>HTTP Status 404 \\xe2\\x80\\x93 Not Found</title></head><body>"
                 b"<h3>Apache Tomcat/9.0.30</h3></body></html>")
    got = web.error_page(s, lambda p: ({"Server": "nginx/1.18.0"}, tomcat404, 404))
    assert got == ["Apache Tomcat 9.0.30"]
    assert ("Apache Tomcat", "9.0.30") in {(a["product"], a["version"]) for a in s.apps}
    # the front server's own signature adds nothing new
    s2 = Service(80, "tcp", "http", product="nginx", version="1.18.0", host_ip="127.0.0.1")
    assert web.error_page(s2, lambda p: ({}, b"<center>nginx/1.18.0</center>", 404)) == []


def test_info_script_versions():
    from smap.discovery import nmap
    s = Service(6379, "tcp", "redis", product="Redis key-value store")
    s.scripts = {"redis-info": "\n  Version: 5.0.9\n  Operating System: Linux 5.10 x86_64\n  Architecture: 64 bits"}
    nmap.script_version(s)
    assert s.version == "5.0.9"
    s2 = Service(3306, "tcp", "mysql", product="MySQL", version="5.7.30")
    s2.scripts = {"mysql-info": "\n  Version: 9.9.9"}
    nmap.script_version(s2)
    assert s2.version == "5.7.30"                      # -sV's own version is never overwritten


def test_random_keys_are_not_apps():
    from smap.fingerprint import apps
    s = Service(host_ip="10.0.0.1", port=8080, proto="tcp", name="http", product="Jetty")
    for junk in ("lAFOs+zzsl 8tnJObDNsgZ2fziQIz9", "8tnJObDNsgZ2fziQIz9"):
        apps.add_app(s, junk, "", "header")
    for real in ("phpMyAdmin", "Notepad++", "WordPress", "Contact Form 7", "Win32 OpenSSH"):
        apps.add_app(s, real, "", "header")
    assert [a["product"] for a in s.apps] == ["phpMyAdmin", "Notepad++", "WordPress", "Contact Form 7", "Win32 OpenSSH"]


def test_version_before_name_is_not_another_products():
    # WAMP's home page: MySQL's version, then a link to phpMyAdmin
    page = "MySQL Version : 5.5.20 Tools phpinfo() phpmyadmin Your Projects"
    assert web.version_near(page, "phpmyadmin") == ""
    # the real page: the 40-character window starts at 'Version', past 'MySQL'
    real = ("Apache Version : 2.2.21 PHP Version : 5.3.10 MySQL Version : 5.5.20 &nbsp; Tools phpinfo() "
            "phpmyadmin Your Projects")
    assert web.version_near(real, "phpMyAdmin") == ""
    assert web.version_near("User Login Version 1.2.22 | (c) 2004-2022 - The Cacti Group", "Cacti") == "1.2.22"


def test_wordpress_note_points_where_wordpress_is():
    s = Service(host_ip="10.0.0.1", port=8585, proto="tcp", name="http", product="Apache httpd")
    s.apps.append({"product": "WordPress", "version": "", "source": "whatweb", "client": False})
    web.wordpress_note(s)
    s.apps[0]["source"] = "generator tag at /wordpress (brute force)"
    web.wordpress_note(s)
    wp = [n for n in s.notes if n.startswith("WordPress")]
    assert len(wp) == 1 and "--url http://10.0.0.1:8585/wordpress/ " in wp[0]


def test_page_titles_of_a_known_app_are_pages():
    s = Service(host_ip="10.0.0.1", port=8484, proto="tcp", name="http", product="Jetty")
    s.apps.append({"product": "Jenkins", "version": "", "source": "signature", "client": False})
    for t in ("Remote API [Jenkins]", "Log [Jenkins]", "About Jenkins 1.637"):
        web.read_page(s, {}, f"<title>{t}</title>".encode(), " at /x (brute force)")
    assert [(a["product"], a["version"]) for a in s.apps] == [("Jenkins", "1.637")]
