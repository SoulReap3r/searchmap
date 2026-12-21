"""V2 probes: HTTP on table-named ports, login surface, actuator, WordPress
plugin paths, IPMI, auxiliary port leads, overflow titles."""
import http.server
import socket
import threading

import pytest

from smap.intelligence import cves as _cves
from smap.core.models import Confidence, Service
from smap.discovery import ipmi
from smap.fingerprint import web
from smap.intelligence import engine


class _H(http.server.BaseHTTPRequestHandler):
    pages = {}

    def do_GET(self):
        code, body = self.pages.get(self.path, (404, b'{"timestamp":"2026","status":404,"error":"Not Found","path":"%s"}' % self.path.encode()))
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_probe_http_turns_a_table_named_port_into_a_web_port(server):
    _H.pages = {"/": (302, b"<a href=/login>Found</a>")}
    s = Service(server.server_port, "tcp", "ppp", host_ip="127.0.0.1", named_by="table")
    assert not web.is_web(s)
    assert web.probe_http(s) is True
    assert web.is_web(s) and s.name == "http" and "port table" in s.notes[0]


def test_probe_http_leaves_probed_protocols_and_silent_ports_alone():
    s = Service(2222, "tcp", "ssh", host_ip="127.0.0.1", named_by="probed")
    assert web.probe_http(s) is False and s.name == "ssh"
    free = socket.socket(); free.bind(("127.0.0.1", 0)); port = free.getsockname()[1]; free.close()
    s = Service(port, "tcp", "unknown", host_ip="127.0.0.1", named_by="table")
    assert web.probe_http(s, timeout=0.5) is False and s.name == "unknown"


def test_spring_boot_json_404_names_the_framework_and_actuator_is_read(server):
    _H.pages = {"/": (200, b"<title>API</title>"),
                "/actuator": (200, b'{"_links":{"self":{"href":"http://x/actuator"},"env":{"href":"http://x/actuator/env"},'
                                   b'"heapdump":{"href":"http://x/actuator/heapdump"},"health":{"href":"http://x/actuator/health"}}}')}
    s = Service(server.server_port, "tcp", "http", product="Apache Tomcat", host_ip="127.0.0.1")
    web.fingerprint(s)
    assert any(a["product"] == "Spring Boot" for a in s.apps)
    note = next(n for n in s.notes if n.startswith("Spring Boot Actuator"))
    assert "/actuator/env" in note and "heapdump" in note
    exposed = next(f for f in s.fingerprints if f["source"] == "actuator" and "exposed" in f)
    assert exposed["exposed"][:2] == ["env", "heapdump"]


def test_tomcat_without_a_manager_offers_no_tomcat_logins(server):
    _H.pages = {"/": (200, b"<title>API</title>")}
    s = Service(server.server_port, "tcp", "http", product="Apache Tomcat", version="9.0.30", host_ip="127.0.0.1")
    web.fingerprint(s)
    assert s.no_login == ["tomcat"]
    assert any("no Tomcat admin app" in n for n in s.notes)
    engine.enrich_service(s, offline=True)
    assert s.default_creds == []


def test_tomcat_with_a_manager_keeps_them_and_says_where(server):
    _H.pages = {"/": (200, b"<title>Apache Tomcat/9.0.30</title>"), "/manager/html": (401, b"Unauthorized")}
    s = Service(server.server_port, "tcp", "http", product="Apache Tomcat", version="9.0.30", host_ip="127.0.0.1")
    web.fingerprint(s)
    assert s.no_login == [] and any("/manager/html (401)" in n for n in s.notes)
    engine.enrich_service(s, offline=True)
    assert "tomcat:tomcat" in s.default_creds


def test_wordpress_plugin_paths_name_the_plugin_not_the_core_version():
    html = ('<meta name="generator" content="WordPress 5.6.2" />'
            '<link href="/wp-content/plugins/bookingpress-appointment-booking/css/x.css?ver=1.0.10">'
            '<script src="/wp-content/plugins/foo-bar/a.js?ver=5.6.2"></script>'
            '<script src="/wp-content/plugins/bookingpress-appointment-booking/js/y.js?ver=1.0.10"></script>'
            '<a href="/wp-content/plugins/ebook-download/readme.txt">')
    assert web.wp_plugins(html) == [("bookingpress-appointment-booking", "1.0.10"), ("foo-bar", ""),
                                    ("ebook-download", "")]
    s = Service(80, "tcp", "http", product="nginx", version="1.18.0", host_ip="10.0.0.1")
    web.read_page(s, {}, html.encode())
    got = {a["product"]: a["version"] for a in s.apps}
    assert got["bookingpress appointment booking"] == "1.0.10" and got["ebook download"] == ""


def test_wordpress_plugin_readme_gives_the_version(server):
    _H.pages = {"/": (200, b'<meta name="generator" content="WordPress 5.6.2" /><a href="/wp-content/plugins/ebook-download/x">'),
                "/wp-content/plugins/ebook-download/readme.txt": (200, b"=== Ebook Download ===\nTags: ebook\nStable tag: 1.1\n")}
    s = Service(server.server_port, "tcp", "http", product="nginx", version="1.18.0", host_ip="127.0.0.1")
    web.fingerprint(s)
    assert next(a for a in s.apps if a["product"] == "ebook download")["version"] == "1.1"


def _bmc(answer: bool):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)

    def run():
        try:
            data, peer = s.recvfrom(2048)
            if answer and data == ipmi.PING:
                s.sendto(bytes([0x06, 0x00, 0xFF, 0x06, 0x00, 0x00, 0x11, 0xBE, 0x40, 0x80, 0x00, 0x10]) + b"\0" * 16, peer)
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return s


def test_ipmi_probe_open_silent_closed_and_service():
    a = _bmc(True)
    assert ipmi.probe("127.0.0.1", a.getsockname()[1], timeout=1, tries=1) == "open"
    q = _bmc(False)
    assert ipmi.probe("127.0.0.1", q.getsockname()[1], timeout=0.5, tries=1) == "open|filtered"
    a.close(); q.close()
    free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    free.bind(("127.0.0.1", 0)); port = free.getsockname()[1]; free.close()
    assert ipmi.probe("127.0.0.1", port, timeout=1, tries=1) == "closed"
    assert ipmi.to_service("10.0.0.1", "open|filtered") is None
    s = ipmi.to_service("10.0.0.1", "open")
    assert (s.port, s.proto, s.name) == (623, "udp", "ipmi") and "CVE-2013-4786" in s.notes[0]


def test_a_port_with_only_auxiliary_modules_still_leads_when_they_carry_a_cve(monkeypatch):
    from smap.intelligence import msf
    mods = [{"module": "auxiliary/scanner/ipmi/ipmi_dumphashes", "name": "IPMI 2.0 RAKP Remote SHA1 Password Hash Retrieval",
             "cves": ["CVE-2013-4786"]},
            {"module": "auxiliary/scanner/ipmi/ipmi_cipher_zero", "name": "IPMI 2.0 Cipher Zero Authentication Bypass Scanner",
             "cves": ["CVE-2013-4782"]},
            {"module": "auxiliary/scanner/ipmi/ipmi_version", "name": "IPMI Information Discovery", "cves": []}]
    monkeypatch.setattr(msf, "by_port", lambda port, name="": mods if port == 623 else [])
    monkeypatch.setattr(msf, "siblings", lambda m: [])
    made = []

    def lead(cid, component, *, offline, evidence):
        from smap.core.models import CveFinding
        made.append(cid)
        f = CveFinding(cve_id=cid, description="IPMI RAKP", confidence=Confidence.POSSIBLE, component=component)
        f.evidence = [evidence]
        return f
    monkeypatch.setattr(_cves, "_lead_finding", lead)
    s = Service(623, "udp", "ipmi", host_ip="10.0.0.1")
    engine._port_leads(s, offline=True)
    assert made == ["CVE-2013-4786", "CVE-2013-4782"]
    assert all(f.pool == 1 for f in s.findings)      # the protocol's own modules are one lead
    # a port whose only module is a version scanner gets nothing
    monkeypatch.setattr(msf, "by_port", lambda port, name="": mods[2:])
    t = Service(624, "udp", "x", host_ip="10.0.0.1")
    engine._port_leads(t, offline=True)
    assert t.findings == []


def test_remote_overflow_titles_are_hot_but_dos_ones_are_not():
    assert engine._HOT_TITLE.search("Achat 0.150 beta7 - Remote Buffer Overflow")
    assert engine._HOT_TITLE.search("Easy File Sharing Web Server 7.2 - Remote SEH Buffer Overflow")
    assert engine._DOS_RX.search("Some Server 1.0 - Buffer Overflow (DoS)")
    assert not engine._HOT_TITLE.search("Some Server 1.0 - Cross-Site Scripting")
    assert engine._title_tier("X - Remote Buffer Overflow") == 1
