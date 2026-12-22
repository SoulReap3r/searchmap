"""Applications ON a web port, beyond the server software.

nmap's product string names the server (nginx); the thing with the CVEs is
often the application behind it (a CMS, a framework, an admin console). Two
sources name it:

  * nmap's own NSE output, already in the XML when the scan used -sC:
    http-title, http-generator. Free - no extra request.
  * whatweb, which recognises well over a thousand web applications. One
    polite request per port (-a1). Active, so it runs only when active
    fingerprinting is allowed and --no-fp is not set.

Every name found here is a CANDIDATE. It becomes a finding only if NVD has a
product of exactly that name (nvd.resolve_app_cpe); otherwise it is shown as
"seen" and nothing is claimed.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
import tempfile

from ..core.models import Service

# title chunks that are page furniture, not product names
_STOP = {
    "home", "homepage", "index", "login", "log in", "sign in", "signin", "welcome", "dashboard",
    "admin", "administration", "page", "site", "default", "test", "error", "not found", "forbidden",
    "main", "main page", "portal", "start", "untitled", "document", "it works", "under construction",
    "coming soon", "web", "website", "panel", "console", "about", "contact", "blog", "news",
    "404", "403", "500", "401", "unauthorized", "bad request", "redirect", "redirecting", "loading",
    "new tab", "my site", "my blog", "my website", "example", "hello world", "status", "api", "docs",
    "login page", "log in page", "sign in page", "user login", "admin login", "index of",
    # an OS or a diagnostic page named in a title, not an app: 'Metasploitable2 - Linux', 'phpinfo()'
    "linux", "windows", "ubuntu", "debian", "centos", "unix", "freebsd", "phpinfo", "phpinfo()",
    # forum and blog page names: 'All topics | CODOLOGIC' matched a phpBB 'All Topics Mod' exploit
    "all topics", "topics", "forum", "forums", "forum index", "board index", "categories", "latest posts",
    "recent posts", "latest", "posts", "archives",
}
# page furniture around a product name: 'Login to Cacti', 'Welcome to nginx',
# 'Cacti Login', 'Elastix - Login page'
_TITLE_LEAD = re.compile(r"(?i)^(?:welcome\s+to|log\s*in\s+to|login\s+to|log\s*into|sign\s*in\s+to|sign\s*into)\s+")
_TITLE_TAIL = re.compile(r"(?i)\s+(?:log\s*in|login|sign\s*in)(?:\s+page)?$")
# 'Voting System using PHP', 'Hotel Booking in PHP and MySQL': the language
# it is written in is not part of the product's name
_TITLE_TECH = re.compile(r"(?i)\s+(?:using|with|in|on|built\s+with|written\s+in|powered\s+by)\s+"
                         r"(?:php|mysql|mariadb|python|django|flask|laravel|codeigniter|node(?:\.?js)?|java|"
                         r"asp\.net|ajax|javascript|jquery|bootstrap|html5?|css3?)"
                         r"(?:\s*(?:and|&|/|,)\s*[\w.]+)*$")
# a chunk that is the box's own address or host name, not a product
_ADDR = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|[a-z0-9-]+(?:\.[a-z0-9-]+)+)$")
_NO_TITLE = re.compile(r"doesn't have a title|did not follow redirect|requested resource", re.I)
# 'FlatPress fp-1.2.1', 'Foo rel-2.0': a short tag before the number is part of the version
_VER = re.compile(r"^(.*?)[\s/v]+(?:(?i:fp|rel|release|ver|version|build|r|v)[-_])?(\d+(?:\.\d+){0,3}[\w.-]*)$")

# whatweb plugins that describe the response, not an application
_WW_GENERIC = {
    "ip", "country", "title", "httpserver", "html5", "script", "cookies", "uncommonheaders",
    "x-frame-options", "x-xss-protection", "x-ua-compatible", "strict-transport-security",
    "content-security-policy", "email", "meta-author", "redirectlocation", "httponly",
    "passwordfield", "frame", "open-graph-protocol", "x-powered-by", "metagenerator", "poweredby",
    "via-proxy", "allow", "www-authenticate", "access-control-allow-methods", "meta-refresh-redirect",
    "object", "probably", "md5", "footer-hash", "header-hash", "tag-hash", "content-language",
    "x-content-type-options", "x-permitted-cross-domain-policies", "html", "prototype", "lightbox",
    # a <link rel="search"> for the browser, not the OpenSearch database
    "opensearch",
}
# Files the BROWSER downloads and runs. Their CVEs are browser-side (XSS in a
# page that passes attacker input to the library); they are not flaws in the
# server and give no access to it. Listed on the port, never looked up.
_CLIENT_SIDE = {
    "jquery", "jquery ui", "jquery mobile", "bootstrap", "modernizr", "angularjs", "angular", "react",
    "vue", "vue.js", "font awesome", "fontawesome", "lightbox", "prototype", "moment", "moment.js",
    "underscore", "underscore.js", "backbone", "backbone.js", "d3", "popper", "swiper", "select2",
    "datatables", "lodash", "handlebars", "mustache", "knockout", "ember", "dojo", "yui", "mootools",
    "scriptaculous", "requirejs", "google analytics", "google font api", "google fonts", "cloudflare",
    "recaptcha", "html5shiv", "respond", "slick", "owl carousel", "animate.css", "normalize.css",
}
WHATWEB_TIMEOUT = 40


def _split_name_version(text: str) -> tuple[str, str]:
    # 'htmLawed (1.2.5) test': a version in brackets after the name is the version
    m = re.match(r"^(.+?)\s*[(\[]\s*v?(\d+(?:\.\d+)+)\s*[)\]]", text.strip())
    if m and re.search(r"[A-Za-z]{3}", m.group(1)):
        return m.group(1).strip(" -/"), m.group(2)
    # drop a trailing URL or parenthetical: 'Drupal 7 (http://drupal.org)'
    text = re.sub(r"\s*[(\[][^)\]]*[)\]]\s*$|\s+https?://\S+$", "", text.strip()).strip()
    m = _VER.match(text)
    return (m.group(1).strip(" -/"), m.group(2)) if m else (text, "")


_SERVER_PAGE_WORDS = {"windows", "server", "default", "web", "page", "welcome", "ubuntu", "debian",
                      "centos", "apache2", "it", "works", "test"}


def names_only_the_server(svc: Service, product: str) -> bool:
    """'IIS Windows' on IIS, 'Apache2 Default Page' on Apache: the server's own
    default page, not an application running on it."""
    own = set(re.findall(r"[a-z0-9]+", (svc.product or "").lower())) | _SERVER_PAGE_WORDS
    words = set(re.findall(r"[a-z0-9]+", (product or "").lower()))
    return bool(words) and words <= own


def _random_token(name: str) -> bool:
    """A key or session id read as a name ('lAFOs+zzsl 8tnJObDNsgZ2fziQIz9',
    Jenkins' instance identity): base64 punctuation inside a word, or a long
    word of mixed case and digits."""
    if re.search(r"[A-Za-z0-9][+=][A-Za-z0-9]", name):
        return True
    return any(sum(c.isdigit() for c in w) >= 2 and sum(c.isupper() for c in w) >= 2
               and sum(c.islower() for c in w) >= 2 for w in re.findall(r"[A-Za-z0-9]{14,}", name))


def add_app(svc: Service, product: str, version: str, source: str) -> None:
    product = (product or "").strip()
    if not product or len(product) < 3 or product.lower() in _STOP or _random_token(product):
        return
    mine = (svc.product or "").lower()
    if product.lower() in mine or (mine and mine in product.lower()):
        return                                   # that is the port's own product
    if names_only_the_server(svc, product):
        return                                   # 'IIS Windows': the server's default page
    for a in svc.apps:
        if a["product"].lower() == product.lower():
            if version and not a["version"]:
                a["version"], a["source"] = version, source
            return
    # 'Nexus' (Server header) and 'Nexus Repository Manager' (title) are one
    # program: both are kept, since NVD may file them as different products,
    # and a version either carries is both of theirs
    low = product.lower()
    for a in svc.apps:
        other = a["product"].lower()
        if other.startswith(low + " ") or low.startswith(other + " "):
            if version and not a["version"]:
                a["version"], a["source"] = version, f"{a['source']} + {source}"
            elif a["version"] and not version:
                version, source = a["version"], f"{source} + {a['source']}"
    svc.apps.append({"product": product, "version": version or "", "source": source,
                     "client": product.lower() in _CLIENT_SIDE})


_GENERIC_TITLE_WORDS = {"login", "log", "sign", "in", "page", "admin", "administration", "panel", "home",
                        "dashboard", "welcome", "index", "portal", "site", "web", "server", "default", "test",
                        "my", "the", "of", "and", "to", "for", "your", "user", "console", "management"}


def _product_like(name: str) -> bool:
    """'Simple PHP Photo Gallery' is a product name, 'Welcome to our new site'
    is prose: up to five words, each capitalised (or a number), at least two
    of them not page words."""
    words = name.split()
    if not 2 <= len(words) <= 5 or not all(re.match(r"[A-Z0-9]", w) for w in words):
        return False
    return sum(1 for w in words if w.lower() not in _GENERIC_TITLE_WORDS) >= 2


def title_candidates(title: str) -> list[tuple[str, str]]:
    """'Home | Mezzanine' -> [('Mezzanine', '')].  'Gitea: Git with a cup of
    tea' -> [('Gitea', '')]. Chunks of more than three words are prose, unless
    they read as a product name ('Simple PHP Photo Gallery')."""
    if not title or _NO_TITLE.search(title) or re.match(r"(?i)\s*index of\b", title):
        return []                                  # no title, or a directory listing
    out = []
    # "Dashboard [Jenkins]": Jenkins puts its own name in brackets on every page
    for chunk in re.split(r"\s*[|–—·»:\[\]]\s*|\s+-\s+", title):
        chunk = _TITLE_TAIL.sub("", _TITLE_LEAD.sub("", chunk.strip())).rstrip("!. ")
        chunk = _TITLE_TECH.sub("", chunk)
        if _ADDR.match(chunk.strip()):
            continue
        name, ver = _split_name_version(chunk)
        low = name.lower().strip()
        if re.match(r"(?i)(?:a|an|the|your|our)\s", name):
            continue                                   # 'A Web-based Collaboration Platform': a tagline
        if (not low or low in _STOP or (len(name.split()) > 3 and not _product_like(name))
                or not re.search(r"[A-Za-z]{3}", name)
                or re.match(r"^[1-5]\d\d\b", low)):         # an HTTP status page: "503 Service Unavailable"
            continue
        out.append((name, ver))
    return out[:4]


_GENERATOR_NOT_APPS = re.compile(r"(?i)^(?:mozilla|netscape|microsoft (?:frontpage|word|visual studio)|"
                                 r"adobe (?:dreamweaver|golive)|bluegriffon|kompozer|nvu|amaya)\b")


def generator_candidate(content: str) -> tuple[str, str]:
    """'CMS Made Simple - Copyright (C) 2004-2019. All rights reserved.' ->
    ('CMS Made Simple', ''); 'Joomla! - Open Source Content Management' ->
    ('Joomla', ''); 'Drupal 7 (http://drupal.org)' -> ('Drupal', '7')."""
    if _GENERATOR_NOT_APPS.match(content.strip()):
        return "", ""           # 'Mozilla/4.61 [en] (X11; I; Linux)': the editor that saved the page
    head = re.split(r"\s+-\s+|,|;|\s+copyright\b|\s*\(c\)|\s+\(|\s+https?://", content.strip(), maxsplit=1,
                    flags=re.I)[0]
    return _split_name_version(head.strip().rstrip("!"))


_REALM_STOP = {"restricted", "restricted area", "restricted access", "authorization required", "authentication required",
               "protected", "protected area", "private", "secure area", "members only", "login", "log in", "realm",
               "enter password", "password required", "admin", "administrator", "default", "basic", "digest",
               "please login", "access denied", "users", "user", "web", "server", "site"}


def realm_candidates(text: str) -> list[tuple[str, str]]:
    """A login realm that names the product ('Basic realm=RaspAP',
    'realm="MFP Firmware Update Center. Please enter password for admin"')."""
    m = re.search(r'realm\s*=\s*"?([^"\r\n]{2,120})', text or "", re.I)
    if not m:
        return []
    realm = re.split(r"\.\s|\s*\bplease\b", m.group(1).strip(), maxsplit=1, flags=re.I)[0].strip(" .")
    if realm.lower() in _REALM_STOP:
        return []
    return title_candidates(realm)


# modules and libraries a Server header lists after the server: not applications
_SERVER_MODULES = {"openssl", "mod_ssl", "mod_perl", "mod_python", "mod_wsgi", "mod_fcgid", "mod_jk", "mod_auth_kerb",
                   "mod_auth_passthrough", "mod_bwlimited", "mod_antiloris", "mod_dav_svn", "mod_ssl", "frontpage",
                   "perl", "python", "ruby", "passenger", "phusion_passenger", "dav", "svn", "ubuntu", "debian",
                   "centos", "fedora", "red_hat", "win32", "win64", "unix", "openbsd", "freebsd"}


def from_server_header(svc: Service, value: str, source: str = "Server header") -> None:
    """A Server header that names an application rather than the server:
    'Nexus/3.21.0-05 (OSS)' on a Jetty port, 'PRTG/18.1.37.13946' on Indy.
    Each name/version token is an application with a version - the port's
    own product (add_app skips it) and the server's modules excepted; a name
    that begins an app already seen ('Nexus' for 'Nexus Repository Manager'
    from the title) shares its version with it (add_app)."""
    for name, ver in _HDR_TOKEN.findall(value or ""):
        low = name.lower()
        if low in _HDR_NOT_APPS or low in _SERVER_MODULES or low.startswith("mod_"):
            continue
        add_app(svc, name, re.sub(r"-\d+$", "", ver.rstrip(".-")), source)


def from_nmap_scripts(svc: Service) -> None:
    """Free evidence already in the XML: http-title, http-generator, the
    login realm http-auth reports, and the Server header http-server-header
    recorded (read for the application it may name)."""
    srv = svc.scripts.get("http-server-header", "")
    if srv:
        from_server_header(svc, srv.splitlines()[0], "nmap http-server-header")
    gen = svc.scripts.get("http-generator", "")
    if gen:
        name, ver = generator_candidate(gen.splitlines()[0])
        add_app(svc, name, ver, "nmap http-generator")
    for name, ver in realm_candidates(svc.scripts.get("http-auth", "")):
        add_app(svc, name, ver, "nmap http-auth realm")
    title = svc.scripts.get("http-title", "")
    if title:
        first = title.splitlines()[0].strip()
        if not any(fp.get("title") for fp in svc.fingerprints):
            svc.fingerprints.append({"source": "nmap", "title": first})
        for name, ver in title_candidates(first):
            add_app(svc, name, ver, "nmap http-title")


def from_reply(svc: Service) -> None:
    """An unidentified service that names itself in its reply ('220 CorpBackup
    Agent v2.1 ready'): that name gets the CVE and exploit lookup an app gets."""
    if svc.product or not svc.reply:
        return
    from ..discovery import servicefp
    name, ver = servicefp.name_version(svc.reply)
    # 'Mobile Mouse Server' -> 'Mobile Mouse': exploit titles and NVD name the
    # product, not the word 'Server' after it
    name = re.sub(r"(?i)(?<=\w)\s+(?:server|daemon|service|httpd|web server)$", "", name)
    if name:
        add_app(svc, name, ver, "the service's own reply")


_EXTRA_NOISE = re.compile(
    r"^(protocol|ubuntu|debian|centos|red hat|fedora|freebsd|win(32|64)|unix|workgroup|\(|access denied|"
    r"unauthorized|ssl|tls|rpc #|status \d|allowed|open|closed|blocked|host .* is|too many|refused|denied|"
    r"error|not allowed|unavailable|forbidden)|^[\d. ;:()-]*$", re.I)


def from_extrainfo(svc: Service) -> None:
    """nmap sometimes names the real application in extrainfo while the
    product field holds an embedded server: 'Indy httpd 18.1.37 (Paessler
    PRTG bandwidth monitor)'. Record it; the engine checks it against NVD
    and, when it holds, gives it the banner's version."""
    extra = (svc.extrainfo or "").strip()
    if len(extra) < 6 or _EXTRA_NOISE.search(extra) or len(extra.split()) < 2:
        return
    if re.match(r"^[A-Za-z][\w ]{1,24}:\s", extra):
        return                  # 'Domain: haze.htb0., Site: ...', 'server time: ...': a field, not a product
    svc.apps.append({"product": extra, "version": "", "source": "nmap extrainfo",
                     "client": False, "described": True})


# Headers whose 'name/version' tokens are not an application behind the port:
# the server's own banner (read elsewhere), plumbing. X-Powered-By is read:
# 'PHP/8.1.0-dev' is the runtime stating its exact build (whatweb reports the
# same header live; a runtime with no version is skipped by the engine).
_HDR_SKIP = {"server", "x-aspnet-version", "x-aspnetmvc-version", "content-type", "accept",
             "user-agent", "date", "etag", "last-modified", "set-cookie", "location", "link", "alt-svc",
             "content-security-policy", "strict-transport-security", "upgrade"}
_HDR_TOKEN = re.compile(r"(?<![\w/])([A-Za-z][A-Za-z0-9_.+-]{1,30})/v?(\d[\w.-]{0,20})")
_HDR_NOT_APPS = {"http", "https", "h2", "h3", "spdy", "text", "application", "mozilla"}


def from_headers(svc: Service, headers: dict) -> None:
    """Applications named in response headers other than Server. A proxy in
    front of an app often says what it forwards to ('X-Upstream:
    salt-api/3000-1', 'X-Jenkins: 2.60', 'Via: 1.1 varnish/6.0'), and a
    'name/version' token in a header is the app stating its own version -
    the same thing `curl -v` shows by eye."""
    for key, val in (headers or {}).items():
        k = str(key).lower()
        if k in _HDR_SKIP:
            continue
        found = False
        for name, ver in _HDR_TOKEN.findall(str(val)):
            if name.lower() in _HDR_NOT_APPS:
                continue
            ver = re.sub(r"-\d+$", "", ver.rstrip(".-"))       # '3000-1' is 3000, package revision 1
            add_app(svc, name, ver, f"header {key}")
            found = True
        # 'X-Jenkins: 2.60.3': the header NAME is the product, the value its version
        m = re.fullmatch(r"x-([a-z][a-z0-9]{2,20})(?:-version)?", k)
        if not found and m and re.fullmatch(r"v?\d+(?:\.\d+)+[\w.-]*", str(val).strip()):
            add_app(svc, m.group(1), str(val).strip().lstrip("v"), f"header {key}")


def available() -> bool:
    return shutil.which("whatweb") is not None


def parse_whatweb(svc: Service, records: list[dict]) -> None:
    for rec in records:
        plugins = rec.get("plugins") or {}
        for name, data in plugins.items():
            data = data or {}
            low = name.lower()
            vers = [v for v in (data.get("version") or []) if v]
            ver = str(vers[0]) if vers else ""
            if low in ("metagenerator", "poweredby", "x-powered-by"):
                for sval in (data.get("string") or [])[:2]:
                    n, v = _split_name_version(str(sval).replace("/", " "))
                    add_app(svc, n, v, f"whatweb {name}")
                continue
            if low == "title":
                for sval in (data.get("string") or [])[:1]:
                    for n, v in title_candidates(str(sval)):
                        add_app(svc, n, v, "whatweb title")
                continue
            if low in _WW_GENERIC:
                continue
            add_app(svc, name.replace("-", " "), ver, "whatweb")


def from_whatweb(svc: Service, url: str, host: str = "") -> None:
    """One whatweb pass at aggression 1 (a single GET plus redirects); with
    host, the request carries that Host header (the site the IP redirects to)."""
    if not available():
        return
    fd, path = tempfile.mkstemp(prefix="smap_ww_", suffix=".json")
    os.close(fd)
    try:
        extra = ["--header", f"Host:{host}"] if host else []
        subprocess.run(["whatweb", "-a1", "--color=never", "-q", f"--log-json={path}",
                        "--open-timeout", "8", "--read-timeout", "12"] + extra + [url],
                       timeout=WHATWEB_TIMEOUT, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raw = open(path, encoding="utf-8", errors="replace").read().strip()
        if not raw:
            return
        try:
            records = json.loads(raw)
        except ValueError:                         # older builds write one object per line
            records = [json.loads(l.rstrip(",")) for l in raw.splitlines()
                       if l.strip().startswith("{")]
        parse_whatweb(svc, [r for r in records if isinstance(r, dict)])
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
