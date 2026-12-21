"""Existence checks: one browse-class request per top candidate that says
whether the vulnerable component is actually there.

The ranking runs out of evidence a scan can read: the real foothold sits
under newer CVEs for the same version whose preconditions one request
would rule out. So after ranking, each of a host's top candidates with a
check in the table gets it: Tomcat PUT needs PUT in the OPTIONS answer,
Ghostcat needs AJP open, the Jenkins script console answers at /script,
phpMyAdmin's setup.php either exists or does not. Nothing here fires a
bug: GET, HEAD, OPTIONS, one FTP HELP, one Redis PING, one TCP connect -
the same requests a browser or a client makes on first contact.

A check answers 'present' (the component is there), 'absent' (it is not),
'login' (there but behind a login), or nothing (could not tell). The
ranking moves present rows up and absent rows down (models.priority); the
table shows the mark and the evidence line says what was asked."""
from __future__ import annotations
import re
import socket
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..core.models import Service


@dataclass
class Check:
    ids: set                      # CVE / EDB ids the check speaks for
    kind: str                     # http | tcp | ftp | redis | options
    about: str                    # what is being looked for, for the evidence line
    paths: list = field(default_factory=list)      # http: paths to ask, first answer decides
    present: Optional[str] = None                   # http: regex the body/headers must match for 'present'
    port: int = 0                 # tcp: a port that must be open on the host
    statuses_present: tuple = (200,)
    statuses_login: tuple = (401, 403)
    product: str = ""             # only on services whose product/app names match (regex)


CHECKS = [
    Check({"CVE-2017-12615", "CVE-2017-12617"}, "options", "PUT allowed (Tomcat readonly=false)",
          paths=["/"], present=r"(?im)^allow:.*\bPUT\b", product=r"tomcat|coyote"),
    Check({"CVE-2009-3548", "CVE-2010-4094"}, "http", "the Tomcat manager application",
          paths=["/manager/html", "/host-manager/html"], product=r"tomcat|coyote"),
    Check({"CVE-2020-1938"}, "tcp", "AJP listening (Ghostcat needs the AJP connector)", port=8009),
    Check({"CVE-2017-1000353", "CVE-2018-1000861", "CVE-2019-1003000", "CVE-2019-1003029", "CVE-2019-1003030"},
          "http", "the Jenkins script console", paths=["/script"], product=r"jenkins|jetty|winstone"),
    Check({"CVE-2024-23897"}, "http", "the Jenkins CLI jar", paths=["/jnlpJars/jenkins-cli.jar"],
          product=r"jenkins|jetty|winstone"),
    Check({"CVE-2009-1151", "CVE-2009-1285"}, "http", "phpMyAdmin's setup script",
          paths=["/scripts/setup.php", "/phpMyAdmin/scripts/setup.php", "/phpmyadmin/scripts/setup.php"],
          product=r"phpmyadmin|apache|nginx|http"),
    Check({"CVE-2012-1823", "CVE-2012-2311", "CVE-2012-2335", "CVE-2012-2336"}, "http", "PHP running as a CGI binary",
          paths=["/cgi-bin/php", "/cgi-bin/php5", "/cgi-bin/php-cgi", "/cgi-bin/php.cgi"],
          statuses_present=(200, 500, 301, 302), product=r"php|apache|nginx|http"),
    Check({"CVE-2018-7600", "CVE-2018-7602"}, "http", "a Drupal form that renders for anonymous users",
          paths=["/user/register", "/user/password"], present=r"form_build_id", product=r"drupal|apache|nginx|http"),
    Check({"CVE-2014-3120", "CVE-2015-1427"}, "http", "the Elasticsearch REST API open without a login",
          paths=["/_nodes", "/_cluster/health"], present=r'"cluster_name"|"nodes"', product=r"elasticsearch"),
    Check({"CVE-2010-0219"}, "http", "the Axis2 admin console", paths=["/axis2/axis2-admin/", "/axis2/axis2-admin/login"],
          product=r"axis|tomcat|coyote|http"),
    Check({"CVE-2017-7269"}, "options", "WebDAV on IIS 6 (PROPFIND allowed)", paths=["/"],
          present=r"(?im)^allow:.*\bPROPFIND\b", product=r"iis"),
    Check({"CVE-2015-3306"}, "ftp", "mod_copy's SITE CPFR/CPTO commands", present=r"CPFR|CPTO", product=r"proftpd"),
    Check({"CVE-2022-0543", "EDB-47195", "CVE-2016-8339"}, "redis", "Redis answering without a password",
          present=r"\+PONG", product=r"redis"),
    Check({"CVE-2021-3156", "CVE-2014-6271", "CVE-2014-6278"}, "http", "a CGI directory the server serves",
          paths=["/cgi-bin/"], statuses_present=(403, 200), product=r"apache|http"),
    Check({"CVE-2017-9841"}, "http", "PHPUnit's eval-stdin script",
          paths=["/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"], product=r"php|apache|nginx|http"),
    Check({"CVE-2019-15107"}, "http", "Webmin's password-change page",
          paths=["/password_change.cgi"], statuses_present=(200,), product=r"webmin|miniserv"),
]

MAX_PER_HOST = 40            # candidates checked per host, top of its ranking (answers are cached per check and port)
TIMEOUT = 4.0


def tcp_open(ip: str, port: int, timeout: float = TIMEOUT) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _line_exchange(ip: str, port: int, send: bytes, timeout: float = TIMEOUT) -> str:
    """Connect, read what the service says first, send one line, return everything."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            out = b""
            try:
                out += s.recv(2048)
            except OSError:
                pass
            s.sendall(send)
            try:
                for _ in range(4):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    out += chunk
                    if len(out) > 16000:
                        break
            except OSError:
                pass
            return out.decode("latin-1", "replace")
    except OSError:
        return ""


def _http_probe(get, svc: Service, chk: Check, method: str = "GET") -> tuple[str, str]:
    """('present'|'absent'|'login'|'', evidence)."""
    from ..fingerprint import web
    base = web._url(svc)
    seen = []
    for p in chk.paths:
        h, b, c = get(base + p, method)
        if c == 0:
            continue
        text = "\n".join(f"{k}: {v}" for k, v in (h or {}).items()) + "\n" + (b or b"")[:20000].decode("latin-1", "replace")
        seen.append(f"{p} -> {c}")
        if chk.present:
            if c in chk.statuses_present and re.search(chk.present, text):
                return "present", f"{chk.about}: {method} {p} answered {c} and says so"
            continue
        if c in chk.statuses_present:
            return "present", f"{chk.about}: {method} {p} answered {c}"
        if c in chk.statuses_login:
            return "login", f"{chk.about}: {method} {p} answered {c} (there, behind a login)"
    if not seen:
        return "", ""
    return "absent", f"{chk.about}: " + ", ".join(seen) + (" (no such answer)" if chk.present else " (not there)")


def _applies(chk: Check, svc: Service) -> bool:
    if not chk.product:
        return True
    names = " ".join([svc.product or "", svc.name or ""] + [a.get("product", "") for a in svc.apps]).lower()
    return bool(re.search(chk.product, names))


def run_host(services: list, *, get: Callable, tcp: Callable = tcp_open, exchange: Callable = _line_exchange,
             per_host: int = MAX_PER_HOST) -> int:
    """Check the host's top candidates in place. get(url, method) ->
    (headers, body, status); tcp(ip, port) -> bool; exchange(ip, port,
    bytes) -> str. Returns how many findings were marked."""
    cands = [(s, f) for s in services for f in s.findings]
    cands.sort(key=lambda sf: sf[1].priority)
    ip = next((s.host_ip for s in services if s.host_ip), "")
    open_ports = {s.port for s in services if s.proto == "tcp"}
    done, marked = {}, 0
    for s, f in cands:
        if len(done) >= per_host:
            break
        chk = next((c for c in CHECKS if f.cve_id in c.ids and _applies(c, s)), None)
        if chk is None:
            continue
        key = (id(chk), s.port)
        if key not in done:
            if chk.kind in ("http", "options"):
                from ..fingerprint import web
                if not web.is_web(s):
                    done[key] = ("", "")
                else:
                    done[key] = _http_probe(get, s, chk, "OPTIONS" if chk.kind == "options" else "GET")
            elif chk.kind == "tcp":
                up = chk.port in open_ports or tcp(ip, chk.port)
                done[key] = (("present", f"{chk.about}: port {chk.port} is open") if up
                             else ("absent", f"{chk.about}: port {chk.port} is closed"))
            elif chk.kind == "ftp":
                text = exchange(ip, s.port, b"SITE HELP\r\n")
                done[key] = (("present", f"{chk.about}: SITE HELP lists them") if re.search(chk.present, text)
                             else ("absent", f"{chk.about}: SITE HELP does not list them") if text else ("", ""))
            elif chk.kind == "redis":
                text = exchange(ip, s.port, b"PING\r\n")
                done[key] = (("present", f"{chk.about}: PING answered PONG") if re.search(chk.present, text)
                             else ("login", f"{chk.about}: PING was refused (NOAUTH)") if "NOAUTH" in text
                             else ("", ""))
            else:
                done[key] = ("", "")
        verdict, why = done[key]
        if verdict:
            f.check, f.check_evidence = verdict, why
            marked += 1
    for s in services:
        s.findings.sort(key=lambda f: f.priority)
    return marked
