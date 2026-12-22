"""The evidence miner: every product-and-version pair in the bytes the scan
already holds, wherever it sits.

nmap reports one product and one version per port and drops the rest into
extrainfo; the page readers each look in one place (title, generator tag,
Server header, footer). Blind batches kept missing versions that were in
text we had fetched but in a spot no reader covered: 'mod_ssl/2.8.4' inside
extrainfo, a header whose NAME is the product ('Xdebug: 2.5.5'), an Atom
feed's <generator version="9.2.1">Splunk</generator>, a name inside an HTML
comment. This pass mines all of it with a handful of shapes and keeps a pair
only when the name is a real product: the port's own, one Wappalyzer knows,
or one the NVD CPE dictionary resolves under that whole name. Candidates are
collected while fetching (mine) and judged once per port in the engine
(apply), where the offline flag and the dictionary cache are."""
from __future__ import annotations
import re

from ..core.models import Service

MAX_CANDIDATES = 12          # kept per port before judging
MAX_DICTIONARY = 6           # NVD dictionary questions per port (cached, online once)

_VER = r"v?(\d+(?:\.\d+){1,3}(?:[a-z]\d*|[-_.]?(?:p|rc|beta|alpha|b)\d+)?)"
SHAPES = [
    # mod_ssl/2.8.4, OpenSSL/0.9.6b, Werkzeug/2.1.2, PHP/7.2.3
    ("name/version", re.compile(r"(?<![\w/.:-])([A-Za-z][A-Za-z0-9_.+-]{2,30})/" + _VER + r"(?![\w.])")),
    # Xdebug: 2.5.5, X-Version: 1.2, version = 3.4.1 after a name
    ("name: version", re.compile(r"(?<![\w-])([A-Za-z][A-Za-z0-9_+-]{2,30})\s*(?:[-_ ]?(?:version|ver))?\s*[:=]\s*" + _VER + r"(?![\w.])", re.I)),
    # Searchor 2.4.0, Splunk 9.2.1, Apache Struts 2.3.12 (one to three capitalised words)
    ("name version", re.compile(r"(?<![\w.-])([A-Z][A-Za-z0-9_+-]{2,30}(?: [A-Z][A-Za-z0-9+-]{1,20}){0,2})(?: version)?\s+" + _VER + r"(?![\w.])")),
    # <generator version="9.2.1">Splunk</generator>  (Atom / RSS)
    ("<generator version>", re.compile(r"<generator\b[^>]*\bversion\s*=\s*[\"']" + _VER + r"[\"'][^>]*>\s*([A-Za-z][\w .+-]{2,30}?)\s*<", re.I)),
    # name="X" ... version="Y" in one tag, and "X": {"version": "Y"} in JSON
    ('name= version=', re.compile(r"(?:name|product|generator|app(?:lication)?)\s*=\s*[\"']([A-Za-z][\w .+-]{2,30})[\"'][^<>]{0,120}?\bversion\s*=\s*[\"']" + _VER, re.I)),
    ("json", re.compile(r"\"([A-Za-z][\w .+-]{2,30})\"\s*:\s*\{[^{}]{0,200}?\"version\"\s*:\s*\"" + _VER, re.I)),
]
# <generator build="..." version="9.2.1"/> with the name elsewhere in the
# feed: <author><name>Splunk</name> or the <title>
_GEN_BARE = re.compile(r"<generator\b[^>]*\bversion\s*=\s*[\"']" + _VER + r"[\"'][^>]*/>", re.I)
_FEED_AUTHOR = re.compile(r"<author>\s*<name>\s*([A-Za-z][\w .+-]{2,30}?)\s*</name>", re.I | re.S)
_FEED_TITLE = re.compile(r"<title>\s*([A-Za-z][\w .+-]{2,30}?)\s*</title>", re.I | re.S)
_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_WORD = re.compile(r"(?<![\w/.-])([A-Za-z][A-Za-z0-9_+-]{3,30})(?![\w/])")

# tokens that look like products and are not: protocol and browser words,
# page furniture, words every description has
STOP = {
    "http", "https", "html", "xhtml", "mozilla", "gecko", "chrome", "safari", "applewebkit", "khtml",
    "firefox", "edge", "opera", "like", "version", "versions", "build", "release", "copyright", "powered",
    "protocol", "page", "pages", "home", "index", "admin", "login", "user", "users", "server", "servers",
    "client", "windows", "linux", "unix", "ubuntu", "debian", "centos", "redhat", "red-hat", "mac", "macos",
    "android", "ios", "win32", "win64", "x86", "x86_64", "amd64", "i386", "i686", "arm", "arm64", "aarch64",
    "the", "and", "for", "with", "from", "this", "that", "new", "all", "test", "testing", "todo", "note",
    "date", "time", "year", "day", "ssl", "tls", "ssh", "ftp", "smtp", "pop3", "imap", "dns", "utf", "utf-8",
    "charset", "content", "length", "type", "accept", "cache", "control", "expires", "pragma", "connection",
    "keep-alive", "location", "status", "code", "error", "warning", "deprecated", "fixed", "bug", "issue",
    "id", "rev", "revision", "api", "rest", "json", "xml", "rss", "atom", "feed", "css", "javascript",
    "jquery", "bootstrap", "font", "fonts", "icon", "img", "image", "images", "width", "height", "size",
    "level", "section", "chapter", "part", "step", "phase", "item", "items", "total", "count", "number",
    "generator", "name", "product", "app", "application", "description", "title", "author", "license",
    "ipv4", "ipv6", "port", "ports", "host", "hosts", "domain", "site", "www", "web", "www2", "mail",
    "php", "python", "perl", "ruby", "java", "node", "nodejs", "openssl", "libssl", "zlib", "glibc", "gcc",
    # specifications, connectors and old editors that sign pages: not products with CVEs of their own
    "websocket", "websockets", "frame", "frames", "class", "classes", "object", "objects", "module", "modules",
    "plugin", "plugins", "theme", "themes", "widget", "widgets", "component", "components", "library", "libraries",
    "framework", "foundation", "project", "projects", "group", "systems", "software", "solutions", "technologies",
    "jsp", "servlet", "servlets", "jsp examples", "servlet examples", "coyote", "apache-coyote", "mozilla",
    "netscape", "msie", "trident", "webkit", "w3c", "doctype", "xhtml", "html5", "css3", "ecmascript",
    "unicode", "ascii", "iso", "rfc", "oid", "snmp", "mib", "ldap", "kerberos", "ntlm", "basic", "digest",
}
# runtime and library names are allowed only when a version comes with them
_LIBS = {"php", "python", "perl", "ruby", "java", "node", "nodejs", "openssl", "libssl", "zlib", "glibc", "gcc"}


def _clean(name: str) -> str:
    name = name.strip(" .-_:/")
    name = re.sub(r"\s+", " ", name)
    return name


def _ok_version(v: str) -> bool:
    head = v.split(".")[0]
    return head.isdigit() and int(head) < 1000 and len(v) <= 20


def _hexish(name: str) -> bool:
    """'ffff' before an IPv6-mapped address, a hash fragment: not a name."""
    return bool(re.fullmatch(r"[0-9a-f]{3,8}", name.lower())) and any(ch.isdigit() for ch in name) or name.lower() in ("ffff",)


def mine(svc: Service, text: str, where: str) -> list:
    """Collect candidate (name, version) pairs from one piece of text."""
    if not text:
        return []
    have = {(c["name"].lower(), c["version"]) for c in svc.mined}
    out = []

    def keep(name, ver, shape):
        name = _clean(name)
        name = re.sub(r"(?i)^x-(?=[a-z])", "", name)        # 'X-Jenkins: 2.150.3' names Jenkins
        low = name.lower()
        # a plain lowercase word before a version ('need 2.0', 'version 2')
        # is prose; a product written in prose is capitalised or punctuated
        if shape in ("name version", "name: version") and re.fullmatch(r"[a-z]+", name):
            return
        if len(name) < 3 or low in STOP or (low in _LIBS and not ver) or low.isdigit() or _hexish(name):
            return
        if any(low == w or low.startswith(w + " ") for w in ("copyright", "version", "powered by")):
            return
        if ver and not _ok_version(ver):
            return
        if (low, ver) in have:
            return
        have.add((low, ver))
        out.append({"name": name, "version": ver, "where": where, "shape": shape})

    for shape, rx in SHAPES:
        for m in rx.finditer(text):
            a, b = m.group(1), m.group(2)
            if shape == "<generator version>":
                a, b = b, a
            keep(a, b, shape)
    for m in _GEN_BARE.finditer(text):
        n = _FEED_AUTHOR.search(text) or _FEED_TITLE.search(text)
        if n:
            keep(n.group(1), m.group(1), "<generator version>")
    # a product named in an HTML comment, version or not ('test dompdf on php 7.x')
    for c in _COMMENT.findall(text):
        for w in _WORD.findall(c)[:40]:
            if w.lower() not in STOP and not w.isupper():
                keep(w, "", "html comment")
    svc.mined.extend(out)
    return out


def mine_names(svc: Service, names: list[str], where: str, *, offline: bool = False) -> list[str]:
    """Names with no version from a source that states products outright (a
    process path, a service name): kept as apps when Exploit-DB writes
    exploits for them, Wappalyzer or NVD's dictionary knows them. Returns the
    names kept."""
    from ..intelligence import nvd
    from . import apps
    known = _known_names()
    kept, asked = [], 0
    for name in names[:12]:
        low = name.lower()
        if len(name) < 4 or low in STOP or _hexish(name) or re.fullmatch(r"[a-z]+", name) and low not in known:
            if not (re.fullmatch(r"[a-z]+", name) and len(name) >= 6 and _exploit_titles_name(name)):
                continue
        words = set(low.split())
        # 'Desktop Central' after 'ManageEngine Desktop Central' is the same product
        if any(a["product"].lower() == low or words <= set(a["product"].lower().split()) for a in svc.apps):
            continue
        why = ""
        if low in known or low.replace(" ", "-") in known:
            why = "Wappalyzer knows it"
        elif _exploit_titles_name(name):
            why = "Exploit-DB has exploits for it"
        elif asked < MAX_DICTIONARY and len(name) >= 5:
            asked += 1
            if nvd.exact_match(name, offline=offline):
                why = "NVD's dictionary knows it"
        if not why:
            continue
        before = len(svc.apps)
        apps.add_app(svc, name, "", f"{where} ({why})")
        if len(svc.apps) > before:
            kept.append(name)
    return kept


def _known_names() -> set:
    try:
        from . import wappalyzer
        if wappalyzer.MODE == "off" or not wappalyzer.have_feed():
            return set()
        return {k.lower() for k in wappalyzer._db()}
    except Exception:
        return set()


def _exploit_titles_name(name: str) -> bool:
    """Exploit-DB has entries whose title begins with this name: a product
    with exploits written for it is a product (Xdebug, which NVD's
    dictionary does not list)."""
    from ..intelligence import exploitdb
    if not exploitdb.available():
        return False
    low = name.lower()
    # the title must go straight on to a version or the dash: 'Oracle' leads
    # a thousand titles about other products
    return any(re.match(re.escape(low) + r"\s*(?:<=?\s*)?(?:v?\d|-\s)", e.title.lower())
               for e in exploitdb.by_query(name)[:40])


def _cves_under_own_name(name: str, *, offline: bool) -> bool:
    """NVD files many products as vendor = product (splunk:splunk,
    sqlpad:sqlpad): CVEs under that pair say the name is a product."""
    from ..core.cpe import CPE
    from ..intelligence import nvd
    low = re.sub(r"[\s-]+", "_", name.strip().lower())
    if not re.fullmatch(r"[a-z0-9_.]+", low):
        return False
    return bool(nvd.fetch_cves(CPE("a", low, low, "*"), offline=offline, max_pages=1))


def apply(svc: Service, *, offline: bool = False) -> list[str]:
    """Judge the port's candidates and add the real products as apps.
    Returns 'Name version (where)' lines for what was kept."""
    from ..intelligence import nvd
    from . import apps
    if not svc.mined:
        return []
    own = {w for w in re.findall(r"[a-z0-9]+", (svc.product or "").lower())}
    known = _known_names()
    # a name with a version before one without; shapes that state a version
    # by design before free text
    order = {s: i for i, (s, _) in enumerate(SHAPES)}
    cands = sorted(svc.mined, key=lambda c: (0 if c["version"] else 1, order.get(c["shape"], 9)))[:MAX_CANDIDATES]
    kept, asked = [], 0
    for c in cands:
        name, ver, low = c["name"], c["version"], c["name"].lower()
        words = set(re.findall(r"[a-z0-9]+", low))
        # the port's own product under a shorter or longer spelling: 'Splunk'
        # for 'Splunkd httpd', 'Apache' for 'Apache httpd'
        is_own = bool(words) and (words <= own or (len(words) == 1 and any(
            len(w) >= 4 and (w.startswith(low) or low.startswith(w)) for w in own)))
        if is_own:
            if ver and not svc.version:
                svc.version = ver
                svc.notes.append(f"version {ver} read from {c['where']}")
                kept.append(f"{svc.product} {ver} ({c['where']})")
            continue
        app = next((a for a in svc.apps if a["product"].lower() == low), None)
        # a plain lowercase word ('class', 'frame') is prose unless the
        # dictionary knows it whole; a brand is capitalised or punctuated
        plain = bool(re.fullmatch(r"[a-z]+", name))
        brand = not plain and len(name) >= 4
        why = ""
        if app is not None:
            why = "already an app"
        elif low in known or low.replace(" ", "-") in known or low.replace("_", "-") in known:
            why = "Wappalyzer knows it"
        elif ver and brand and _exploit_titles_name(name):
            why = "Exploit-DB has exploits for it"
        elif asked < MAX_DICTIONARY and (ver or c["shape"] == "html comment") and len(name) >= 5:
            asked += 1
            if nvd.exact_match(name, offline=offline):
                why = "NVD's dictionary knows it"
            elif brand and ver and _cves_under_own_name(name, offline=offline):
                why = "NVD files CVEs under it"
        if not why:
            continue
        before = len(svc.apps)
        apps.add_app(svc, name, ver, f"mined from {c['where']} ({why})")
        if len(svc.apps) > before or (app is not None and ver and app["version"] == ver):
            kept.append(f"{name} {ver} ({c['where']})".replace("  ", " "))
    return kept
