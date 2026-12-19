"""Active fingerprinting of web services.

Recovers the real product + version that nmap's banner misses (the Tomcat under
a ManageEngine console). Evidence is recorded on the Service so the report can
show *why* a product was claimed, and conflicting signals are preserved rather
than silently overwritten.
"""
from __future__ import annotations
import re
import socket
import ssl
import urllib.request

from ..core.models import Service
from . import signatures

TIMEOUT = 6
WEB_PORTS = {80, 443, 8080, 8443, 8000, 8008, 8888, 7001, 9090, 5000, 3000, 8081, 10000}


def is_web(svc: Service) -> bool:
    n = svc.name.lower()
    return (svc.port in WEB_PORTS or "http" in n or svc.tunnel == "ssl"
            or n in ("https-alt", "wsmans", "sun-answerbook")
            # nmap could not name it, but it answered nmap's probes in HTTP
            # (request-baskets on 55555 is 'unknown' with a 302 to /web)
            or (getattr(svc, "reply", "") or "").startswith("HTTP/"))


def is_tls(svc: Service) -> bool:
    n = svc.name.lower()
    return svc.tunnel == "ssl" or "https" in n or "ssl" in n or svc.port in (443, 8443, 8081)


def _url(svc: Service) -> str:
    scheme = "https" if is_tls(svc) else "http"
    return f"{scheme}://{svc.host_ip}:{svc.port}"


def _http_get(url: str):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "searchmap"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
            return dict(r.headers), r.read(65536), r.status
    except urllib.error.HTTPError as e:
        try:
            return dict(e.headers), (e.read(65536) if hasattr(e, "read") else b""), e.code
        except Exception:
            return {}, b"", getattr(e, "code", 0)
    except Exception:
        return {}, b"", 0


def _tls_cert_cn(host: str, port: int) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
    except Exception:
        return ""
    if not der:
        return ""
    # cheap CN extraction from the DER without a crypto dep: find the CN OID
    # (55 04 03) and read the following printable string
    m = re.search(rb"\x55\x04\x03.(.)([ -~]{1,64})", der)
    if m:
        try:
            ln = m.group(1)[0]
            return m.group(2)[:ln].decode("latin-1", "replace")
        except Exception:
            return ""
    return ""


# ---- landing-page evidence: pure functions, unit-tested without a network ----

_JS_REDIRECT = re.compile(r"""(?:window|document|self|top)?\.?location(?:\.href)?\s*=\s*['"]([^'"]{1,200})['"]""", re.I)
_META_REFRESH = re.compile(r"""<meta[^>]+http-equiv\s*=\s*['"]?refresh['"]?[^>]*content\s*=\s*['"]?\s*\d+\s*;\s*url\s*=\s*([^'" >]{1,200})""", re.I)


def redirect_target(html: str) -> str:
    """A page that only sends the browser elsewhere ('window.location.href =
    "Pages/login.htm"', a meta refresh). urllib follows 30x itself; these it
    does not. Only same-site relative or absolute paths are returned."""
    for rx in (_META_REFRESH, _JS_REDIRECT):
        m = rx.search(html or "")
        if m:
            target = m.group(1).strip()
            if not re.match(r"(?i)[a-z][a-z0-9+.-]*:", target) and not target.startswith("//"):
                return target
    return ""


def plain_text(html: str) -> str:
    html = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html or "")
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()


_VER_WORD = re.compile(r"(?i)\b(?:version|ver\.?|v)\s*:?\s*(\d+\.\d+(?:\.\d+){0,2})\b")


def version_near(text: str, name: str, window: int = 100) -> str:
    """The version printed next to an identified product on its own page:
    'Version 1.2.22 | (c) 2004-2022 - The Cacti Group', 'Powered by
    request-baskets | Version: 1.2.1', 'Webmin 1.580'."""
    if not text or not name:
        return ""
    for m in re.finditer(re.escape(name), text, re.I):
        lo, hi = max(0, m.start() - window), m.end() + window
        after = text[m.end():hi]
        d = re.match(r"\s*v?(\d+\.\d+(?:\.\d+){0,2})\b", after)
        if d:
            return d.group(1)
        near = _VER_WORD.search(after) or _VER_WORD.search(text[lo:m.start()])
        if near:
            return near.group(1)
    return ""


_POWERED = re.compile(r"(?i)\bpowered\s+by\s*:?\s*([A-Za-z][\w.+-]*(?:\s+[A-Z][\w.+-]*){0,3})")


def powered_by(text: str) -> tuple[str, str]:
    """'Powered by request-baskets | Version: 1.2.1' -> ('request-baskets', '1.2.1')."""
    m = _POWERED.search(text or "")
    if not m:
        return "", ""
    name = re.sub(r"\s+v?\d[\d.]*$", "", m.group(1)).strip(" .-")
    return name, version_near(text[m.start():m.start() + 200], name)


_VERSION_FILE = re.compile(r"(?i)(/[\w./-]*?(?:changelog|changes|version|release[-_]?notes|readme)(?:\.txt|\.md)?)(?=\s|$)")


def version_files(robots: str) -> list[str]:
    """Paths in nmap's http-robots.txt output that name a changelog, version
    or readme file: Drupal lists /CHANGELOG.txt, whose first line is
    'Drupal 7.54, 2017-02-01'."""
    out = []
    for m in _VERSION_FILE.finditer(robots or ""):
        p = m.group(1)
        if p not in out and "*" not in p:
            out.append(p)
    return out[:2]


_FILE_LINE = re.compile(r"^\s*(?:[-=#*\s]*)([A-Z][A-Za-z0-9 ._+-]{1,40}?)\s+v?(\d+\.\d+(?:\.\d+){0,2})\b")


def version_from_file(text: str) -> tuple[str, str]:
    """The first 'Name x.y.z' line of a changelog or version file."""
    for line in (text or "").splitlines()[:15]:
        m = _FILE_LINE.match(line)
        if m and m.group(1).strip().lower() not in ("version", "release", "changes", "changelog"):
            return m.group(1).strip(), m.group(2)
        m = re.match(r"^\s*v?(\d+\.\d+(?:\.\d+){0,2})\s*$", line)
        if m:
            return "", m.group(1)
    return "", ""


GENERIC_PRODUCTS = {"", "appmanager", "httpd", "http", "https-alt", "ssl/https-alt", "unknown"}


def _extract_version(sig, hay: str) -> str:
    for rx in sig.version_re:
        m = re.search(rx, hay, re.I)
        if m:
            return m.group(1)
    return ""


def fingerprint(svc: Service) -> None:
    if not is_web(svc):
        return
    base = _url(svc)
    hdrs, body, code = _http_get(base + "/")
    if not hdrs and not body and code == 0:
        return
    text = body.decode("latin-1", "replace")
    title_m = re.search(r"<title[^>]*>([^<]{1,160})</title>", text, re.I)
    title = title_m.group(1).strip() if title_m else ""
    # a landing page that only redirects by script or meta refresh: read the
    # page it sends the browser to (ServMon: '/' -> Pages/login.htm, NVMS-1000)
    target = redirect_target(text) if len(body) < 4096 else ""
    if target:
        import urllib.parse
        url2 = urllib.parse.urljoin(base + "/", target)
        h2, b2, c2 = _http_get(url2)
        if b2:
            t2 = b2.decode("latin-1", "replace")
            m2 = re.search(r"<title[^>]*>([^<]{1,160})</title>", t2, re.I)
            title = (m2.group(1).strip() if m2 else "") or title
            text = text + "\n" + t2
            svc.fingerprints.append({"source": "redirect", "url": url2, "status": c2})
    server = hdrs.get("Server", "")
    powered = hdrs.get("X-Powered-By", "")
    cookie = hdrs.get("Set-Cookie", "")
    svc.fingerprints.append({k: v for k, v in {
        "source": "http", "url": base + "/", "status": code, "server": server,
        "title": title, "x-powered-by": powered,
        "www-authenticate": hdrs.get("WWW-Authenticate", "")}.items() if v})

    if is_tls(svc):
        cn = _tls_cert_cn(svc.host_ip, svc.port)
        if cn:
            svc.fingerprints.append({"source": "tls-cert", "cn": cn})

    hay = " ".join([server, title, powered, cookie, text[:8000]]).lower()

    # which signatures match on the landing page?
    matched_sigs = [s for s in signatures.SIGNATURES
                    if any(t in server.lower() for t in s.server_tokens)
                    or any(t in hay for t in s.body_tokens)]

    # DEEP PROBE: many apps (ManageEngine, CMS login pages) hide their version
    # on "/" but leak it on a login/version page. Fetch those and fold them in.
    probe_paths: list[str] = []
    for s in matched_sigs:
        for p in s.probe_paths:
            if p not in probe_paths:
                probe_paths.append(p)
    for p in probe_paths[:4]:
        ph, pb, pc = _http_get(base + p)
        if pb:
            hay += " " + pb.decode("latin-1", "replace").lower()
            svc.fingerprints.append({"source": "probe", "url": base + p, "status": pc})

    parsed = signatures.parse_server_header(server)
    matched = [(s.product, _extract_version(s, hay)) for s in matched_sigs]
    for s in matched_sigs:
        if s.note and s.note not in svc.notes:
            svc.notes.append(s.note)

    chosen = parsed or next((m for m in matched if m[1]), None) or (matched[0] if matched else None)
    if chosen:
        prod, ver = chosen
        generic = (svc.product or "").lower() in GENERIC_PRODUCTS
        if generic or (not svc.product):
            svc.product = prod or svc.product
            if ver:
                svc.version = ver
            svc.cpe_source = "active-fingerprint"
        elif prod.lower() not in svc.product.lower() and svc.product.lower() not in prod.lower():
            svc.notes.append(f"fingerprint also suggests {prod} {ver}".rstrip() +
                             f" (nmap said {svc.product} {svc.version})".rstrip())
        elif not svc.version and ver:
            svc.version = ver
        if ver and re.fullmatch(r"\d{4,6}", ver):
            svc.notes.append(f"Build No: {ver} — map this build to the product's known exploits")

    # applications behind the server software: our own signatures, the page
    # title, then whatweb. Each becomes a candidate with its own CVE lookup.
    from . import apps
    apps.from_headers(svc, hdrs)
    for prod_, ver_ in matched:
        apps.add_app(svc, prod_, ver_, "signature")
    for n, v in apps.title_candidates(title):
        apps.add_app(svc, n, v, "page title")
    page = plain_text(text)
    n, v = powered_by(page)
    if n:
        apps.add_app(svc, n, v, "page footer")
    # changelog / version files the box's own robots.txt lists
    for p in version_files(svc.scripts.get("http-robots.txt", "")):
        _, fb, fc = _http_get(base + p)
        if not fb or fc != 200:
            continue
        name, ver = version_from_file(fb[:4000].decode("latin-1", "replace"))
        if not ver:
            continue
        svc.fingerprints.append({"source": "version file", "url": base + p, "line": f"{name} {ver}".strip()})
        own = next((a for a in svc.apps if name and a["product"].lower().split()[0] in name.lower()), None)
        if own is not None and (not own["version"] or ver.startswith(own["version"])):
            own["version"], own["source"] = ver, f"{p}"
        elif name:
            apps.add_app(svc, name, ver, p)
    apps.from_whatweb(svc, base + "/")
    # an identified app with no version: the version printed next to its name
    # on the page itself (footer, login box)
    for a in svc.apps:
        if not a["version"] and not a.get("client"):
            v = version_near(page, a["product"])
            if v:
                a["version"], a["source"] = v, a["source"] + " + version on the page"
