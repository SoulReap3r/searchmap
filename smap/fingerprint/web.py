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
import urllib.parse
import urllib.request

from ..core.models import Service
from . import signatures

TIMEOUT = 6
WEB_PORTS = {80, 443, 8080, 8443, 8000, 8008, 8888, 7001, 9090, 5000, 3000, 8081, 10000}


def is_web(svc: Service) -> bool:
    n = svc.name.lower()
    return (svc.port in WEB_PORTS or "http" in n or svc.tunnel == "ssl"
            or n in ("https-alt", "wsmans", "sun-answerbook", "daap")
            # nmap guessed another HTTP-based product (Consul's API reads as 'mt-daapd DAAP')
            or re.search(r"(?i)\bhttp|\bdaap\b|rest api", svc.product or "")
            # nmap could not name it, but it answered nmap's probes in HTTP
            # (request-baskets on 55555 is 'unknown' with a 302 to /web)
            or (getattr(svc, "reply", "") or "").startswith("HTTP/"))


# protocols nmap names from a matched probe that never carry HTTP: not worth a GET
_NOT_HTTP = {"ssh", "ftp", "smtp", "pop3", "imap", "domain", "dns", "telnet", "msrpc", "netbios-ssn",
             "microsoft-ds", "ms-sql-s", "mysql", "postgresql", "oracle-tns", "rdp", "ms-wbt-server", "vnc",
             "ldap", "kerberos-sec", "kpasswd5", "smtps", "imaps", "pop3s", "nfs", "rpcbind", "mountd",
             "ssl/ldap", "ldapssl", "ntp", "snmp", "tftp", "irc", "sip", "x11", "distccd", "java-rmi",
             "ajp13", "redis", "memcached", "mongodb", "amqp", "svn", "exec", "login", "shell", "ingreslock"}


def probe_http(svc: Service, timeout: float = 3.0) -> bool:
    """nmap named this port from its port table ('ppp' for 3000, 'unknown'),
    not from anything it answered. One GET, http then https, says whether it
    speaks HTTP; if it does, it is a web port from here on and gets the full
    fingerprint (Grafana on 3000 was never fetched while it was 'ppp')."""
    if is_web(svc) or svc.proto != "tcp" or svc.product or svc.state != "open":
        return False
    n = svc.name.lower()
    if svc.named_by == "probed" and n not in ("", "unknown"):
        return False                       # nmap matched a real protocol
    if n in _NOT_HTTP:
        return False
    for scheme in ("http", "https"):
        h, b, c = _http_get(f"{scheme}://{svc.host_ip}:{svc.port}/", timeout=timeout)
        if c:
            if scheme == "https":
                svc.tunnel = "ssl"
            was = svc.name or "unknown"
            svc.name, svc.named_by = "http", "searchmap http probe"
            svc.notes.append(f"answers HTTP ({scheme}, status {c}); nmap called it '{was}' from its port "
                             f"table, so it is read as a web port")
            return True
    return False


def is_tls(svc: Service) -> bool:
    n = svc.name.lower()
    return svc.tunnel == "ssl" or "https" in n or "ssl" in n or svc.port in (443, 8443, 8081)


def _url(svc: Service) -> str:
    scheme = "https" if is_tls(svc) else "http"
    return f"{scheme}://{svc.host_ip}:{svc.port}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are followed by fetch(), which keeps every hop on this box."""
    def redirect_request(self, *a, **k):
        return None


def _http_get(url: str, host: str = "", timeout: float = 0, method: str = "GET", ua: str = ""):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)
    headers = {"User-Agent": ua or "searchmap"}
    if host:
        headers["Host"] = host
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout or TIMEOUT) as r:
            return _headers(r.headers), r.read(65536), r.status
    except urllib.error.HTTPError as e:
        try:
            return _headers(e.headers), (e.read(65536) if hasattr(e, "read") else b""), e.code
        except Exception:
            return {}, b"", getattr(e, "code", 0)
    except Exception:
        return {}, b"", 0


def _headers(msg) -> dict:
    """Response headers as a dict, repeated ones (Set-Cookie) joined, not dropped."""
    out: dict = {}
    for k, v in msg.items():
        out[k] = f"{out[k]}, {v}" if k in out else v
    return out


def _hdr(headers: dict, name: str) -> str:
    low = name.lower()
    return next((str(v) for k, v in (headers or {}).items() if str(k).lower() == low), "")


_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9a-f:]*:[0-9a-f:]*$", re.I)


def fetch(svc: Service, path: str = "/", host: str = ""):
    """GET a path on this service and follow redirects by hand, staying on
    this box: a redirect to a NAME ('http://bizness.htb/') is followed with
    that name in the Host header against the same IP, so the real site is
    read without an /etc/hosts entry. A redirect to another IP stops.
    Returns (headers, body, status, url, host) - host is the name the site
    answered as, or ''."""
    scheme = "https" if is_tls(svc) else "http"
    port, ip = svc.port, svc.host_ip
    h, b, c, url = {}, b"", 0, ""
    fallback = 0
    for _ in range(5):
        url = f"{scheme}://{ip}:{port}{path}"
        h, b, c = _http_get(url, host)
        if c == 0 and fallback and fallback != port:
            # 'http://box.htb/' from a site on 8080 names no port: the default
            # port answered nothing, so the name is served where we came from
            port, fallback = fallback, 0
            url = f"{scheme}://{ip}:{port}{path}"
            h, b, c = _http_get(url, host)
        loc = _hdr(h, "Location")
        if c not in (301, 302, 303, 307, 308) or not loc:
            return h, b, c, f"{scheme}://{host or ip}:{port}{path}", host
        nxt = urllib.parse.urlsplit(urllib.parse.urljoin(f"{scheme}://{host or ip}:{port}{path}", loc))
        name = (nxt.hostname or "").lower()
        if name and name != ip:
            if _IP.match(name):
                break                                   # another box: not ours to read
            host = name
        if nxt.hostname:
            same_scheme = (nxt.scheme or scheme) == scheme
            scheme = nxt.scheme or scheme
            fallback = port if (same_scheme and not nxt.port) else 0
            port = nxt.port or (443 if scheme == "https" else 80)
        path = (nxt.path or "/") + (("?" + nxt.query) if nxt.query else "")
    return h, b, c, url, host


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


def version_near(text: str, name: str, window: int = 40) -> str:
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
        near = _VER_WORD.search(after)
        if not near:
            # before the name: 'Version 1.2.22 | ... The Cacti Group', but not
            # another product's ('MySQL Version : 5.5.20' then a phpmyadmin link)
            before = list(_VER_WORD.finditer(text[lo:m.start()]))
            if before:
                prev = re.findall(r"[\w.+-]+", text[max(0, lo - 30):lo + before[-1].start()])
                if not (prev and re.fullmatch(r"[A-Z]{2,}\w*|\w*[a-z][A-Z]\w*", prev[-1])
                        and prev[-1].lower() != name.lower()):
                    near = before[-1]
        if near:
            return near.group(1)
    return ""


_POWERED = re.compile(r"(?i)\bpowered\s+by\s*:?\s*([A-Za-z][\w.+-]*(?:\s+[A-Z][\w.+-]*){0,3})")


def powered_by(text: str) -> tuple[str, str]:
    """'Powered by request-baskets | Version: 1.2.1' -> ('request-baskets', '1.2.1')."""
    found = powered_by_all(text)
    return found[-1] if found else ("", "")


def powered_by_all(text: str) -> list[tuple[str, str]]:
    """Every product a 'Powered by' line names: 'Powered by Flask and
    Searchor 2.4.0' is two products, and the version written after the last
    one is the last one's."""
    m = _POWERED.search(text or "")
    if not m:
        return []
    phrase = re.sub(r"\s+v?\d[\d.]*$", "", m.group(1)).strip(" .-")
    names = [n.strip(" .-") for n in re.split(r"\s+(?:and|&|\+|,|/)\s+|,\s*", phrase) if n.strip(" .-")]
    out = []
    for i, name in enumerate(names):
        ver = version_near(text[m.start():m.start() + 200], name) if i == len(names) - 1 else ""
        out.append((name, ver))
    return out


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


_META_GEN = re.compile(r"""<meta\s[^>]*name\s*=\s*['"]generator['"][^>]*content\s*=\s*['"]([^'"]{2,120})"""
                       r"""|<meta\s[^>]*content\s*=\s*['"]([^'"]{2,120})['"][^>]*name\s*=\s*['"]generator""", re.I)


def generator(html: str) -> str:
    """The page's <meta name="generator"> (nmap's http-generator reads only
    the IP's landing page; this reads every page searchmap fetches)."""
    m = _META_GEN.search(html or "")
    return (m.group(1) or m.group(2)).strip() if m else ""


# directories robots.txt lists that are a CMS's own furniture, not an app
_ROBOTS_SKIP = {"includes", "misc", "modules", "profiles", "scripts", "themes", "images", "img", "css", "js",
                "fonts", "static", "assets", "cgi-bin", "tmp", "temp", "cache", "core", "vendor", "node_modules",
                "search", "media", "files", "uploads", "lib", "libraries", "language", "plugins", "templates",
                "components", "layouts", "cli", "bin", "logs", "xmlrpc.php", "feed", "trackback", "comments"}
_PATH_TOKEN = re.compile(r"(?<![\w/:.])(/[A-Za-z0-9_.~%-]+(?:/[A-Za-z0-9_.~%-]+)*/?)")


def robots_dirs(text: str, limit: int = 3) -> list[str]:
    """Directories robots.txt asks crawlers to skip, from nmap's
    http-robots.txt output or the file itself ('Disallow: /writeup/'): the
    place a box often keeps its real app. CMS furniture and files are
    skipped (files with a version go through version_files)."""
    out = []
    # a bare entry ('Disallow: sar2HTML', or nmap's listing of it) is a path too
    bare = [f"/{m}/" for m in re.findall(r"(?im)^\s*(?:(?:dis)?allow:\s*)?([A-Za-z0-9][A-Za-z0-9_~-]{2,40})/?\s*$", text or "")
            if not re.match(r"(?i)^(?:user-agent|sitemap|crawl-delay|disallow|allow|\d+ disallowed entr\w+)$", m)]
    for p in _PATH_TOKEN.findall(text or "") + bare:
        seg = p.strip("/").split("/")[0].lower()
        last = p.rstrip("/").rsplit("/", 1)[-1]
        if not seg or seg in _ROBOTS_SKIP or "*" in p or ("." in last and not p.endswith("/")):
            continue
        p = p if p.endswith("/") else p + "/"
        if p not in out:
            out.append(p)
    return out[:limit]


# Fixed URLs where an application states its own version with no login.
# (product, path, structure the answer must show, version regex, only-when)
# 'only-when' None = probe every web port, accepted only on that structure
# (a catch-all page answering 200 to everything does not have it); otherwise
# probe only once a product of that name is already seen on the port.
ENDPOINTS = [
    ("Grafana", "/api/health", r'"database"\s*:', r'"version"\s*:\s*"v?(\d+\.\d+[\w.-]*)"', None),
    ("Prometheus", "/api/v1/status/buildinfo", r'"goVersion"', r'"version"\s*:\s*"v?(\d+\.\d+[\w.-]*)"', None),
    ("Consul", "/v1/agent/self", r'"Datacenter"', r'"Version"\s*:\s*"v?(\d+\.\d+[\w.-]*)"', None),
    ("Elasticsearch", "/", r'"cluster_name"', r'"number"\s*:\s*"(\d+\.\d+[\w.-]*)"', None),
    ("CouchDB", "/", r'"couchdb"\s*:\s*"Welcome"', r'"version"\s*:\s*"(\d+\.\d+[\w.-]*)"', None),
    ("Kibana", "/api/status", r'"kibana|"name"\s*:\s*"kibana', r'"number"\s*:\s*"(\d+\.\d+[\w.-]*)"', None),
    ("Jira", "/rest/api/2/serverInfo", r'"serverTitle"', r'"version"\s*:\s*"(\d+\.\d+[\w.-]*)"', None),
    ("Apache Solr", "/solr/admin/info/system?wt=json", r'"solr-spec-version"',
     r'"solr-spec-version"\s*:\s*"(\d+\.\d+[\w.-]*)', None),
    ("Docker", "/version", r'"ApiVersion"', r'"Version"\s*:\s*"(\d+\.\d+[\w.-]*)"', None),
    ("Kubernetes", "/version", r'"gitVersion"', r'"gitVersion"\s*:\s*"v?(\d+\.\d+[\w.-]*)"', None),
    ("Gitea", "/api/v1/version", r'^\s*\{\s*"version"', r'"version"\s*:\s*"v?(\d+\.\d+[\w.+-]*)"', "gitea|gogs"),
    ("SonarQube", "/api/server/version", r'^\s*\d+\.\d+', r'^\s*(\d+\.\d+(?:\.\d+)*)', "sonar"),
    ("Joomla", "/administrator/manifests/files/joomla.xml", r'<extension', r'<version>(\d+\.\d+[\w.-]*)</version>',
     "joomla"),
    ("WordPress", "/feed/", r'wordpress\.org/\?v=', r'wordpress\.org/\?v=(\d+\.\d+[\w.-]*)', "wordpress"),
    ("phpMyAdmin", "/README", r'phpMyAdmin', r'Version\s+(\d+\.\d+[\w.-]*)', "phpmyadmin"),
    ("Drupal", "/CHANGELOG.txt", r'Drupal', r'Drupal\s+(\d+\.\d+[\w.-]*)', "drupal"),
    ("Drupal", "/core/CHANGELOG.txt", r'Drupal', r'Drupal\s+(\d+\.\d+[\w.-]*)', "drupal"),
]


# What servers print on their own error pages ('Apache Tomcat/9.0.30', the
# footer '<address>Apache/2.4.41 ...'): a backend behind a proxy, or a server
# whose home page is an app, still signs its 404.
_ERROR_SIGS = [
    (r"Apache Tomcat/(\d+\.\d+\.\d+[\w.-]*)", "Apache Tomcat"),
    (r"Powered by Jetty:// ?(\d+\.\d+\.\d+[\w.-]*)", "Jetty"),
    (r"<address>\s*Apache/(\d+\.\d+\.\d+)", "Apache httpd"),
    (r"<center>nginx/(\d+\.\d+\.\d+)</center>", "nginx"),
    (r"lighttpd/(\d+\.\d+\.\d+)", "lighttpd"),
    (r"WEBrick/(\d+\.\d+\.\d+)", "WEBrick"),
    (r"Werkzeug/(\d+\.\d+\.\d+)", "Werkzeug"),
    (r"GlassFish Server Open Source Edition\s+(\d+(?:\.\d+)+)", "GlassFish"),
    (r"JBoss(?:Web)?/(\d+\.\d+\.\d+[\w.-]*)", "JBoss"),
    (r"WildFly[ /](\d+(?:\.\d+)+)", "WildFly"),
    (r"Microsoft-IIS/(\d+\.\d+)", "Microsoft IIS"),
    (r"Whitelabel Error Page", "Spring Boot"),
    # a REST API's JSON 404: {"timestamp":...,"status":404,"error":"Not Found","path":"/..."}
    (r'\{(?=[^}]*"status"\s*:\s*404)(?=[^}]*"error"\s*:\s*"Not Found")(?=[^}]*"path"\s*:)', "Spring Boot"),
]


# Spring Boot's management endpoints and what each gives when it is exposed
_ACTUATOR_MEANS = {
    "env": "configuration with credentials (curl -s URL/env | grep -iE 'pass|secret|key')",
    "heapdump": "a JVM heap dump with live credentials and tokens in it (download it, run strings)",
    "jolokia": "JMX over HTTP, code execution through MBeans",
    "gateway": "Spring Cloud Gateway routes: SpEL code execution (CVE-2022-22947)",
    "mappings": "every route the app serves, hidden ones included",
    "configprops": "configuration properties with secrets",
    "logfile": "the application log",
    "threaddump": "thread dump",
    "beans": "the wiring of the app",
    "sessions": "live sessions",
    "shutdown": "stops the app (do not call it)",
}


def actuator(svc: Service, get) -> list[str]:
    """A Spring Boot app: are its management endpoints open? /actuator (2.x)
    lists them; 1.x has them at the root (/env, /health). Returns what is
    exposed, worst first, and writes the operator's note."""
    names = " ".join([svc.product or ""] + [a["product"] for a in svc.apps]).lower()
    if "spring" not in names:
        return []
    found: list[str] = []
    h, body, code = get("/actuator")
    text = body[:20000].decode("latin-1", "replace") if body else ""
    if code == 200 and '"_links"' in text:
        found = [n for n in re.findall(r'"([a-z][a-z0-9-]{1,30})"\s*:\s*\{\s*"href"', text)
                 if n not in ("self",)]
    if not found:
        for p in ("/env", "/actuator/env"):          # 1.x root layout, or a list that is hidden
            h, b, c = get(p)
            if c == 200 and b and re.search(r'"(?:systemProperties|propertySources|activeProfiles)"', b[:4000].decode("latin-1", "replace")):
                found = ["env"]
                break
    if not found:
        return []
    order = list(_ACTUATOR_MEANS)
    found = sorted(set(found), key=lambda n: order.index(n) if n in order else len(order))
    serious = [n for n in found if n in ("env", "heapdump", "jolokia", "gateway", "configprops")]
    root = "/actuator" if code == 200 and '"_links"' in text else ""
    lines = [f"{n}: {_ACTUATOR_MEANS[n]}" for n in found if n in _ACTUATOR_MEANS]
    note = (f"Spring Boot Actuator is exposed at {_url(svc)}{root or ''} ({', '.join(found[:12])}). "
            + ("Way in: " + "; ".join(f"{root}/{n} gives {_ACTUATOR_MEANS[n]}" for n in serious[:3])
               if serious else "nothing that leaks secrets is listed; read mappings and health anyway"))
    if note not in svc.notes:
        svc.notes.append(note)
    svc.fingerprints.append({"source": "actuator", "url": _url(svc) + (root or "/env"), "exposed": found})
    return lines


def login_surface(svc: Service, get) -> list[str]:
    """Products whose default logins live on an optional admin app: is it
    there? A Tomcat with no manager (Spring Boot's embedded one) gets no
    tomcat:s3cret row; one that answers 401 at /manager/html gets a note
    saying exactly where to try the defaults."""
    from ..intelligence import creds
    names = [svc.product or ""] + [a["product"] for a in svc.apps if not a.get("client")]
    out = []
    for key, paths in creds.LOGIN_SURFACE.items():
        if not any(key in n.lower() for n in names):
            continue
        where = []
        for p in paths:
            h, b, c = get(p)
            if c and c != 404:
                where.append(f"{p} ({c})")
        if where:
            out.append(f"{key}: login at {', '.join(where)}")
            note = f"{key.title()} admin login answers at {', '.join(where)}: try the default logins below there"
        else:
            svc.no_login.append(key)
            out.append(f"{key}: no login surface ({', '.join(paths)} are 404)")
            note = (f"no {key.title()} admin app here ({' and '.join(paths)} are 404): the usual default "
                    f"logins have nowhere to go - an embedded {key.title()} under a Java app, look at the app itself")
        if note not in svc.notes:
            svc.notes.append(note)
    return out


# a plugin's own script or stylesheet on the page: the slug names it and
# ?ver= is usually its version (WordPress appends its own when a plugin
# gives none, so a version equal to WordPress's is not the plugin's)
_WP_PLUGIN = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9_-]{2,60})/(?:[^\"'\s<>?]*\?ver=(\d+(?:\.\d+)+))?", re.I)
_STABLE_TAG = re.compile(r"(?im)^\s*stable tag:\s*v?(\d+(?:\.\d+)+)")
_WP_CORE = re.compile(r"(?i)wordpress(?:\.org/\?v=|[ /])(\d+(?:\.\d+)+)")


def wp_plugins(text: str) -> list[tuple[str, str]]:
    """(slug, version) for every plugin the HTML mentions, in page order, one
    entry per slug; the version is its own ?ver= when it has one, else ''."""
    core = set(_WP_CORE.findall(text))
    out: dict = {}
    for slug, ver in _WP_PLUGIN.findall(text):
        slug = slug.lower()
        if ver in core:
            ver = ""
        if slug not in out or (ver and not out[slug]):
            out[slug] = ver
    return list(out.items())


def wp_plugin_readmes(svc: Service, get) -> list[str]:
    """A plugin the page named without a version: its readme.txt states one
    ('Stable tag: 1.0.10'), the file wpscan reads. One request per plugin."""
    from . import apps
    out = []
    for a in svc.apps:
        m = re.search(r"\(/wp-content/plugins/([a-z0-9_-]+)/\)", a.get("source", ""))
        if not m or a.get("version"):
            continue
        base = next((p for p in re.findall(r"(/[\w./-]*?)/wp-content/", " ".join(svc.notes)) if p), "")
        for root in dict.fromkeys([base, ""]):
            h, b, c = get(f"{root}/wp-content/plugins/{m.group(1)}/readme.txt")
            tag = _STABLE_TAG.search(b[:4000].decode("latin-1", "replace")) if c == 200 and b else None
            if tag:
                a["version"], a["source"] = tag.group(1), a["source"] + " + readme.txt"
                out.append(f"{a['product']} {tag.group(1)} ({m.group(1)}/readme.txt)")
                break
        if len(out) >= 4:
            break
    return out


def error_page(svc: Service, get) -> list[str]:
    """Ask for a path that cannot exist and read what the server signs."""
    import secrets
    from . import apps
    h, body, code = get(f"/smap-{secrets.token_hex(4)}-404")
    if code == 0:
        return []
    text = " ".join([_hdr(h, "Server"), _hdr(h, "X-Powered-By"), (body or b"")[:20000].decode("latin-1", "replace")])
    from . import evidence
    evidence.mine(svc, text, "its own error page")
    out = []
    for rx, prod in _ERROR_SIGS:
        m = re.search(rx, text, re.I)
        if not m:
            continue
        ver = m.group(1) if m.groups() else ""
        before = len(svc.apps)
        if prod.lower().split()[-1] in (svc.product or "").lower():
            if ver and not svc.version:
                svc.version = ver
                out.append(f"{prod} {ver}")
            continue
        apps.add_app(svc, prod, ver, "its own error page")
        if len(svc.apps) > before or ver:
            out.append(f"{prod} {ver}".strip())
    return out


def version_endpoints(svc: Service, get, landing: bytes = b"") -> list[str]:
    """Ask the fixed version URLs. Returns 'Product x.y (path)' lines."""
    from . import apps
    seen = " ".join([svc.product or ""] + [a["product"] for a in svc.apps]).lower()
    done, out = set(), []
    for prod, path, shape, ver_rx, only in ENDPOINTS:
        if only and not re.search(only, seen):
            continue
        if prod in done:
            continue
        if path == "/" and landing:
            body = landing
        else:
            h, body, code = get(path)
            if code != 200 or not body:
                continue
        text = body[:20000].decode("latin-1", "replace")
        if not re.search(shape, text, re.I | re.S):
            continue
        m = re.search(ver_rx, text, re.I | re.S)
        if not m:
            continue
        ver = m.group(1)
        own = next((a for a in svc.apps if a["product"].lower() == prod.lower()), None)
        if prod.lower() in (svc.product or "").lower():
            # nmap named it without a version ('Grafana http'): the version is the port's own
            if not svc.version:
                svc.version = ver
                svc.notes.append(f"version {ver} from {path}")
        elif own is not None:
            own["version"], own["source"] = ver, f"version endpoint {path}"
        else:
            apps.add_app(svc, prod, ver, f"version endpoint {path}")
            # nmap guessed another product for this port: the app's own answer wins
            if (svc.product or "").lower() not in ("", ) and prod.lower().split()[-1] not in (svc.product or "").lower():
                svc.notes.append(f"{prod} {ver} answers at {path} (nmap said {svc.product or svc.name})")
        done.add(prod)
        out.append(f"{prod} {ver} ({path})")
    return out


def read_page(svc: Service, headers: dict, body: bytes, where: str = "") -> tuple[str, str]:
    """Everything one fetched page says about the app behind it: response
    headers, title, generator tag, login realm, a 'Powered by' footer and the
    version printed beside a name already found. Used for the landing page,
    the page a redirect lands on, robots.txt directories and --web-enum hits.
    Returns (title, html)."""
    from . import apps
    text = (body or b"").decode("latin-1", "replace")
    m = re.search(r"<title[^>]*>([^<]{1,160})</title>", text, re.I)
    title = m.group(1).strip() if m else ""
    apps.from_headers(svc, headers)
    apps.from_server_header(svc, _hdr(headers, "Server"))
    # a page of an app already named on this port ('Remote API [Jenkins]',
    # 'About Jenkins 1.637'): the rest of the title is the page, not an app
    known = next((k for k in [a["product"] for a in svc.apps if not a.get("client")] + [svc.product or ""]
                  if len(k) >= 4 and re.search(rf"(?i)\b{re.escape(k)}\b", title)), "")
    if known:
        v = version_near(title, known)
        if v:
            apps.add_app(svc, known, v, f"page title{where}")
            if known == svc.product and not svc.version:
                svc.version = v
    else:
        for n, v in apps.title_candidates(title):
            apps.add_app(svc, n, v, f"page title{where}")
    g = generator(text)
    if g:
        n, v = apps.generator_candidate(g)
        apps.add_app(svc, n, v, f"generator tag{where}")
    for n, v in apps.realm_candidates(_hdr(headers, "WWW-Authenticate")):
        apps.add_app(svc, n, v, f"login realm{where}")
    page = plain_text(text)
    for n, v in powered_by_all(page):
        apps.add_app(svc, n, v, f"page footer{where}")
    # everything else the page and its headers say, judged later (evidence.apply)
    from . import evidence
    evidence.mine(svc, "\n".join(f"{k}: {v}" for k, v in (headers or {}).items()), f"response headers{where}")
    evidence.mine(svc, text[:60000], f"page{where}")
    if "/wp-content/" in text:
        for slug, ver in wp_plugins(text)[:6]:
            apps.add_app(svc, slug.replace("-", " ").replace("_", " "), ver,
                         f"WordPress plugin path on the page{where} (/wp-content/plugins/{slug}/)")
    for a in svc.apps:
        if not a["version"] and not a.get("client"):
            v = version_near(page, a["product"])
            if v:
                a["version"], a["source"] = v, a["source"] + f" + version on the page{where}"
    return title, text


def fingerprint(svc: Service) -> None:
    if not is_web(svc):
        return
    hdrs, body, code, url, vhost = fetch(svc, "/")
    if not hdrs and not body and code == 0:
        return
    base = url.rsplit("/", 1)[0] if url.count("/") > 2 else url

    def get(path: str):
        h_, b_, c_, _, _ = fetch(svc, path, vhost)
        return h_, b_, c_

    pages_seen: dict = {}            # path -> html, for the loot reader
    svc._pages = pages_seen

    if vhost:
        svc.fingerprints.append({"source": "vhost", "host": vhost})
        note = (f"the site answers as {vhost}: add '{svc.host_ip} {vhost}' to /etc/hosts to browse it; "
                f"other sites on this IP: ffuf -u {_url(svc)}/ -H 'Host: FUZZ.{_domain(vhost)}' "
                f"-w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -ac")
        if note not in svc.notes:
            svc.notes.append(note)
    text = body.decode("latin-1", "replace")
    pages_seen["/"] = text
    title_m = re.search(r"<title[^>]*>([^<]{1,160})</title>", text, re.I)
    title = title_m.group(1).strip() if title_m else ""
    # a landing page that only redirects by script or meta refresh: read the
    # page it sends the browser to (ServMon: '/' -> Pages/login.htm, NVMS-1000)
    target = redirect_target(text) if len(body) < 4096 else ""
    second = None
    if target:
        nxt = urllib.parse.urlsplit(urllib.parse.urljoin(url, target))
        path2 = (nxt.path or "/") + (("?" + nxt.query) if nxt.query else "")
        h2, b2, c2 = get(path2)
        if b2:
            second = (h2, b2)
            t2 = b2.decode("latin-1", "replace")
            pages_seen[path2] = t2
            m2 = re.search(r"<title[^>]*>([^<]{1,160})</title>", t2, re.I)
            title = (m2.group(1).strip() if m2 else "") or title
            text = text + "\n" + t2
            svc.fingerprints.append({"source": "redirect", "url": urllib.parse.urljoin(url, target), "status": c2})
    server = hdrs.get("Server", "") or _hdr(hdrs, "Server")
    powered = _hdr(hdrs, "X-Powered-By")
    cookie = _hdr(hdrs, "Set-Cookie")
    svc.fingerprints.append({k: v for k, v in {
        "source": "http", "url": url, "status": code, "server": server,
        "title": title, "x-powered-by": powered,
        "www-authenticate": _hdr(hdrs, "WWW-Authenticate")}.items() if v})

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
        ph, pb, pc = get(p)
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

    # applications behind the server software: our own signatures, then what
    # each page says (title, generator, realm, footer), then whatweb. Each
    # becomes a candidate with its own CVE lookup.
    from . import apps
    for prod_, ver_ in matched:
        apps.add_app(svc, prod_, ver_, "signature")
    read_page(svc, hdrs, body, f" on {vhost}" if vhost else "")
    if second:
        read_page(svc, second[0], second[1], " (redirect)")
    # the Wappalyzer database against the same pages (no further requests)
    wappalyze(svc, hdrs, body, url)
    if second:
        wappalyze(svc, second[0], second[1], url)
    # a sister vhost the page links to, or a backend a header names: same IP, another Host header
    for other in dict.fromkeys(linked_vhosts(text, vhost) + header_hosts(hdrs, vhost)):
        oh, ob, oc, ourl, _ = fetch(svc, "/", other)
        if oc != 200 or not ob:
            continue
        t_, _ = read_page(svc, oh, ob, f" on {other}")
        wappalyze(svc, oh, ob, ourl)
        svc.fingerprints.append({k: v for k, v in {"source": "linked vhost", "host": other, "title": t_}.items() if v})
        note = f"the site links to {other} on this IP: add it to /etc/hosts too"
        if note not in svc.notes:
            svc.notes.append(note)
    # the pages the landing page itself links to, on this site
    for p in linked_paths(text, url):
        lh, lb, lc = get(p)
        if lc != 200 or not lb:
            continue
        pages_seen[p] = lb.decode("latin-1", "replace")
        t_, _ = read_page(svc, lh, lb, f" at {p} (linked from /)")
        wappalyze(svc, lh, lb, base + p)
        svc.fingerprints.append({k: v for k, v in {"source": "linked page", "url": base + p, "title": t_}.items() if v})

    # robots.txt: changelog/version files give a version, directories are read
    # like pages (Writeup keeps CMS Made Simple under /writeup/)
    robots = "" if vhost else svc.scripts.get("http-robots.txt", "")
    if not robots:
        rh, rb, rc = get("/robots.txt")
        # a real robots.txt, or any short plain-text answer (sar's is the one word 'sar2HTML')
        robots = (rb[:8000].decode("latin-1", "replace")
                  if rc == 200 and (b"isallow" in rb or (0 < len(rb) <= 2000 and b"<" not in rb)) else "")
        if not robots:
            # a robots.txt served only to crawlers (Inclusiveness answers Googlebot alone)
            gh, gb, gc = _http_get(f"{_url(svc)}/robots.txt", vhost, ua="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
            if gc == 200 and gb and (b"isallow" in gb or (0 < len(gb) <= 2000 and b"<" not in gb)):
                robots = gb[:8000].decode("latin-1", "replace")
                svc.notes.append("robots.txt answers only a search-engine User-Agent (fetched as Googlebot)")
    svc._robots = robots
    for p in version_files(robots):
        _, fb, fc = get(p)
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
    for p in robots_dirs(robots):
        dh, db, dc = get(p)
        if dc == 200 and db:
            pages_seen[p] = db.decode("latin-1", "replace")
            t_, _ = read_page(svc, dh, db, f" at {p} (robots.txt)")
            wappalyze(svc, dh, db, base + p)
            svc.fingerprints.append({k: v for k, v in {"source": "robots.txt dir", "url": base + p,
                                                        "title": t_}.items() if v})
    apps.from_whatweb(svc, f"{'https' if is_tls(svc) else 'http'}://{svc.host_ip}:{svc.port}/", host=vhost)
    # a 404 the server writes itself names the server behind any proxy
    for line in error_page(svc, get):
        svc.fingerprints.append({"source": "error page", "line": line})
    # applications that state their version at a fixed URL (after whatweb, so
    # an app only whatweb named still gets its version URL asked)
    for line in version_endpoints(svc, get, body):
        svc.fingerprints.append({"source": "version endpoint", "line": line})
    # a WordPress plugin named on the page without a version: its readme says
    for line in wp_plugin_readmes(svc, get):
        svc.fingerprints.append({"source": "plugin readme", "line": line})
    # is the admin app the default logins belong to actually deployed?
    for line in login_surface(svc, get):
        svc.fingerprints.append({"source": "login surface", "line": line})
    # a Spring Boot app: open management endpoints are the way in
    for line in actuator(svc, get):
        svc.fingerprints.append({"source": "actuator", "line": line})
    wordpress_note(svc)


def wordpress_note(svc: Service) -> None:
    """A CMS whose way in is usually a plugin or theme: name the scanner for
    it, pointed at where WordPress was found (/wordpress, not the server root)."""
    wp = next((a for a in svc.apps if a["product"].lower() == "wordpress"), None)
    if wp is None:
        return
    m = re.search(r" at (/[^\s()]*)", wp.get("source", ""))
    path = m.group(1).rstrip("/") if m else ""
    svc.notes = [n for n in svc.notes if not n.startswith("WordPress: plugins and themes")]
    svc.notes.append(f"WordPress: plugins and themes are the usual way in: wpscan --url {_url(svc)}{path}/ "
                     f"-e ap,at --plugins-detection aggressive")


def wappalyze(svc: Service, headers: dict, body: bytes, url: str) -> None:
    """Technologies the Wappalyzer database names on a page become apps, each
    carrying the NVD CPE the database gives it."""
    from . import apps, wappalyzer
    for t in wappalyzer.detect(headers, body, url):
        name, ver = t["name"], t["version"]
        mine = (svc.product or "").lower()
        if mine and (name.lower() in mine or mine in name.lower()):
            if ver and not svc.version:
                svc.version = ver                # the port's own product, now with a version
            continue
        apps.add_app(svc, name, ver, "wappalyzer")
        app = next((a for a in svc.apps if a["product"].lower() == name.lower()), None)
        if app is not None and t["cpe"] and not app.get("cpe"):
            app["cpe"] = t["cpe"]
        svc.fingerprints.append({k: v for k, v in {"source": "wappalyzer", "tech": name,
                                                    "version": ver}.items() if v})


_STATIC = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|xml|json|txt|map)(?:$|\?)", re.I)
_UNSAFE = re.compile(r"(?i)logout|log-out|signout|sign-out|delete|remove|destroy|shutdown|reset")


def linked_vhosts(html: str, vhost: str, limit: int = 2) -> list[str]:
    """Other names of this site the page links to (sqlpad.box.htb from
    box.htb): they live on the same IP and answer to a Host header."""
    if not vhost:
        return []
    dom = _domain(vhost).lower()
    out = []
    for href in re.findall(r"""(?:href|src|action)\s*=\s*['"]?(https?://[^'"\s/>]+)""", html, re.I):
        h = urllib.parse.urlsplit(href).hostname
        h = (h or "").lower()
        if h and h != vhost.lower() and (h == dom or h.endswith("." + dom)) and h not in out:
            out.append(h)
    return out[:limit]


_HOSTNAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{1,}$", re.I)
_HOST_HDR_SKIP = {"content-type", "date", "server", "set-cookie", "via", "x-powered-by", "www-authenticate",
                  "content-security-policy", "access-control-allow-origin", "link", "etag", "last-modified"}


def header_hosts(headers: dict, vhost: str, limit: int = 2) -> list[str]:
    """Hostnames a response header states as its whole value (Paper's
    'X-Backend-Server: office.paper'): the backend's own name, which this
    IP answers to with a Host header."""
    out = []
    for k, v in (headers or {}).items():
        if str(k).lower() in _HOST_HDR_SKIP:
            continue
        val = str(v).strip().lower()
        if _HOSTNAME.match(val) and val != (vhost or "").lower() and val not in out and not val.endswith((".js", ".css", ".png")):
            out.append(val)
    return out[:limit]


def linked_paths(html: str, url: str, limit: int = 5) -> list[str]:
    """Paths the landing page links to on this same site, in page order,
    shortest first: the nav of a CMS front end (/events/ with the booking
    plugin, /blog/ with the engine). Static files, anchors, other hosts and
    anything that looks like an action are left out."""
    u = urllib.parse.urlsplit(url)
    here = (u.hostname or "").lower()
    seen, out = {u.path or "/"}, []
    for href in re.findall(r"""<a\s[^>]*?href\s*=\s*['"]([^'"#?]{1,200})""", html, re.I):
        t = urllib.parse.urlsplit(urllib.parse.urljoin(url, href.strip()))
        if t.scheme not in ("http", "https", "") or (t.hostname and t.hostname.lower() != here):
            continue
        path = t.path or "/"
        if path in seen or _STATIC.search(path) or _UNSAFE.search(path) or path.count("/") > 3:
            continue
        seen.add(path)
        out.append(path)
    out.sort(key=len)
    return out[:limit]


def _domain(host: str) -> str:
    """'www.box.htb' -> 'box.htb': the name subdomains hang off."""
    parts = host.split(".")
    return ".".join(parts[1:]) if len(parts) > 2 and parts[0] in ("www", "web", "portal") else host
