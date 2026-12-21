"""Default-credential lookup, keyed to the product searchmap fingerprints.

Exam-safe: this only *prints* the known defaults to try (a curated table, then
the DefaultCreds cheat-sheet as fallback, the same data the `creds` CLI uses).
Actually testing them is the opt-in, lab-only `--creds-test` path (see
`test_login`), which wraps `changeme`.
"""
from __future__ import annotations
import csv
import glob
import json
import os
import re
import shutil
import subprocess
import threading
from typing import Optional

from ..core import cache, http

# Fallback when BUILTIN has nothing: the DefaultCreds-Cheat-Sheet CSV (~3.7k
# rows, the list the `creds` CLI searches), synced by `searchmap update-db`.
FEED_URL = "https://raw.githubusercontent.com/ihebski/DefaultCreds-cheat-sheet/main/DefaultCreds-Cheat-Sheet.csv"
FEED_FILE = "defaultcreds.csv"
FEED_SOURCE = "defaultcreds"
# The `creds` CLI keeps the same rows as a TinyDB JSON: its per-user copy after
# `creds search/update`, else the copy shipped inside the package (offline).
CREDS_DB_GLOBS = (
    "~/.local/share/defaultcreds-cheat-sheet/DefaultCreds_db.json",
    "~/.local/share/pipx/venvs/defaultcreds-cheat-sheet/lib/python3*/site-packages/DefaultCreds/DefaultCreds_db.json",
    "/usr/lib/python3*/dist-packages/DefaultCreds/DefaultCreds_db.json",
    "/usr/share/defaultcreds-cheat-sheet/DefaultCreds_db.json",
)

# Umbrella vendors / protocol names: hundreds of unrelated device defaults, so
# they are only shown (tagged generic) when nothing more specific matched.
_FEED_SKIP = {
    "microsoft", "windows", "apache", "oracle", "ibm", "cisco", "hp", "dell",
    "intel", "sun", "linux", "unix", "novell", "compaq", "snmp", "telnet",
    "ssh", "ftp", "http", "https", "vnc", "award", "ami", "prime", "rm",
    "generic", "default",
}
# Feed rows that are notes, not a credential you can type.
_FEED_PLACEHOLDERS = {"any", "(any)", "(random password)", "<see comment>", "serial#"}

# normalized product substring  ->  ["user:pass", ...] most-likely first
BUILTIN: dict[str, list[str]] = {
    "manageengine applications manager": ["admin:admin"],
    "manageengine":            ["admin:admin"],
    "apache tomcat":           ["tomcat:tomcat", "admin:admin", "tomcat:s3cret", "role1:role1", "manager:manager"],
    "tomcat":                  ["tomcat:tomcat", "admin:admin", "tomcat:s3cret"],
    "jenkins":                 ["admin:admin", "admin:password"],
    "gitlab":                  ["root:5iveL!fe", "root:password"],
    "grafana":                 ["admin:admin"],
    "phpmyadmin":              ["root:", "root:root", "root:password"],
    "webmin":                  ["admin:admin", "root:root"],
    "jboss":                   ["admin:admin", "admin:"],
    "wildfly":                 ["admin:admin"],
    "weblogic":                ["weblogic:weblogic1", "weblogic:welcome1", "system:password"],
    "zabbix":                  ["Admin:zabbix"],
    "kibana":                  ["elastic:changeme"],
    "elasticsearch":           ["elastic:changeme"],
    "rabbitmq":                ["guest:guest"],
    "splunk":                  ["admin:changeme"],
    "splunkd":                 ["admin:changeme"],      # nmap: "Splunkd httpd"
    "nagios":                  ["nagiosadmin:nagiosadmin", "nagiosadmin:PASSW0RD"],
    "cacti":                   ["admin:admin"],
    "pfsense":                 ["admin:pfsense"],
    "openmediavault":          ["admin:openmediavault"],
    "drupal":                  ["admin:admin"],
    "joomla":                  ["admin:admin"],
    "wordpress":               ["admin:admin", "admin:password"],
    "iis":                     [],
    "mysql":                   ["root:", "root:root"],
    "mariadb":                 ["root:", "root:root"],
    "postgresql":              ["postgres:postgres", "postgres:"],
    "sql server":              ["sa:", "sa:sa"],
    "ms-sql-s":                ["sa:", "sa:sa"],
    "mssql":                   ["sa:", "sa:sa"],
    "mongodb":                 ["admin:"],
    "redis":                   [],
    "snmp":                    [":public", ":private"],   # community strings
    "microsoft-ds":            [":", "guest:"],           # SMB null / guest session
    "netbios-ssn":             [":", "guest:"],
    "samba":                   [":", "guest:"],
    "ldap":                    [":"],                     # anonymous bind
    "ldapssl":                 [":"],                     # nmap's names for 636 / 3268 / 3269
    "globalcatldap":           [":"],
    "globalcatldapssl":        [":"],
    "ftp":                     ["anonymous:", "ftp:ftp"],
    "ftpd":                    ["anonymous:", "ftp:ftp"],   # Microsoft / Pure-FTPd / FileZilla ftpd
    "vsftpd":                  ["anonymous:", "ftp:ftp"],
    "proftpd":                 ["anonymous:", "ftp:ftp"],
    "vnc":                     [],
    # Oracle DB only: a bare "oracle" key also hit GlassFish and WebLogic
    "oracle tns":              ["system:manager", "sys:change_on_install", "scott:tiger"],
    "oracle database":         ["system:manager", "sys:change_on_install", "scott:tiger"],
    "oracle db":               ["system:manager", "sys:change_on_install", "scott:tiger"],
    "glassfish":               ["admin:", "admin:adminadmin"],
    "prtg":                    ["prtgadmin:prtgadmin"],
    "gerapy":                  ["admin:admin"],
    "hp power manager":        ["admin:admin"],
    "h2 console":              ["sa:"],
    "h2 database":             ["sa:"],
    "servicedesk":             ["administrator:administrator"],
    "apache activemq":         ["admin:admin"],
    "apache airflow":          ["airflow:airflow"],
    "portainer":               [],
    "grafana oss":             ["admin:admin"],
    "sonarqube":               ["admin:admin"],
    "jupyter":                 [],
    "cisco":                   ["cisco:cisco", "admin:admin"],
    "printer":                 ["admin:admin", "admin:"],
    # FreeSWITCH event socket (ESL, usually :8021) accepts password only; the
    # EDB-47799 command-exec path hinges on the shipped default ClueCon.
    "freeswitch":              [":ClueCon"],
    "asterisk":                ["admin:amp111", "admin:admin"],
}


def _tokens(s: str) -> tuple[str, ...]:
    return tuple(re.findall(r"[a-z0-9]+", s.lower()))


def _has(toks: tuple[str, ...], key: tuple[str, ...]) -> bool:
    """Whole-word match, so nmap's "oracleas-https" is not Oracle."""
    n = len(key)
    return any(toks[i:i + n] == key for i in range(len(toks) - n + 1))


def _match(toks: tuple[str, ...], key: tuple[str, ...], exact: bool) -> bool:
    return toks == key if exact else _has(toks, key)


def _curated_keys(product: str, exact: bool = False) -> list[str]:
    toks = _tokens(product or "")
    return [k for k in sorted(BUILTIN, key=len, reverse=True) if _match(toks, _tokens(k), exact)]


def defaults_for(product: str, exact: bool = False) -> list[str]:
    """Known default user:pass pairs for a fingerprinted product. Longest
    (most specific) matching key wins, merged with shorter ones."""
    out: list[str] = []
    for key in _curated_keys(product, exact):
        out += [c for c in BUILTIN[key] if c not in out]
    return out


def _blank(s: str) -> str:
    s = s.strip()
    return "" if s.lower() == "<blank>" else s


def creds_db_path() -> Optional[str]:
    for pattern in CREDS_DB_GLOBS:
        hits = sorted(glob.glob(os.path.expanduser(pattern)))
        if hits:
            return hits[-1]
    return None


def feed_location() -> Optional[str]:
    """Where fallback rows come from: searchmap's own synced CSV, else the
    `creds` CLI's database."""
    own = cache.feed_path(FEED_FILE)
    return str(own) if own.exists() else creds_db_path()


def _read_rows(path: str) -> list[tuple[str, str, str]]:
    try:
        if path.endswith(".json"):
            table = json.load(open(path, encoding="utf-8")).get("_default", {})
            raw = [(r.get("product", ""), r.get("username", ""), r.get("password", ""))
                   for r in table.values()]
        else:
            with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                raw = [tuple(r) for r in csv.reader(fh) if len(r) == 3]
    except (OSError, ValueError, AttributeError):
        return []
    return [(v.strip(), _blank(u), _blank(p)) for v, u, p in raw
            if v.strip().lower() != "productvendor"]


_ROWS: Optional[list[tuple[str, str, str]]] = None
_FEED: Optional[dict[tuple[str, ...], list[str]]] = None
# correlation runs services in threads: each table is built whole, then
# published, so no thread reads a half-filled one ("none known" on 5985 while
# the same HTTPAPI on 47001 got its creds)
_LOAD_LOCK = threading.RLock()


def feed_rows() -> list[tuple[str, str, str]]:
    """Every fallback row as (vendor, user, password), blanks already ''."""
    global _ROWS
    if _ROWS is None:
        with _LOAD_LOCK:
            if _ROWS is None:
                loc = feed_location()
                _ROWS = _read_rows(loc) if loc else []
    return _ROWS


def _feed_index() -> dict[tuple[str, ...], list[str]]:
    """Vendor tokens (the '(web)' / '(ssh)' suffix dropped) -> 'user:pass' list."""
    global _FEED
    if _FEED is not None:
        return _FEED
    with _LOAD_LOCK:
        if _FEED is not None:
            return _FEED
        feed: dict[tuple[str, ...], list[str]] = {}
        for vendor, user, pw in feed_rows():
            key = _tokens(re.sub(r"\(.*?\)", " ", vendor))
            if not key:
                continue
            if user.lower() in _FEED_PLACEHOLDERS or pw.lower() in _FEED_PLACEHOLDERS:
                continue
            lst = feed.setdefault(key, [])
            if f"{user}:{pw}" not in lst:
                lst.append(f"{user}:{pw}")
        _FEED = feed
    return _FEED


_RANK: Optional[dict[str, int]] = None


def _by_commonness(creds: list[str]) -> list[str]:
    """Most widely shipped creds first (counted across the whole feed), so a
    long generic list leads with public/admin:admin, not the alphabet."""
    global _RANK
    if _RANK is None:
        with _LOAD_LOCK:
            if _RANK is None:
                rank: dict[str, int] = {}
                for _, u, p in feed_rows():
                    rank[f"{u}:{p}"] = rank.get(f"{u}:{p}", 0) + 1
                _RANK = rank
    return sorted(creds, key=lambda c: -_RANK.get(c, 0))


def _reset() -> None:
    global _ROWS, _FEED, _RANK
    _ROWS = _FEED = _RANK = None


def _umbrella(key: tuple[str, ...]) -> bool:
    return all(t in _FEED_SKIP for t in key)


def _feed_keys(product: str, exact: bool = False) -> list[tuple[str, ...]]:
    """Specific feed vendors whose whole words appear in the product string;
    only the most specific (longest) vendor names are kept."""
    toks = _tokens(product or "")
    hits = [k for k in _feed_index() if not _umbrella(k) and _match(toks, k, exact)]
    longest = max((len(k) for k in hits), default=0)
    return [k for k in hits if len(k) == longest]


def feed_defaults(product: str, exact: bool = False) -> list[str]:
    """Feed creds for a product, two ways in:
    - vendors named inside the product ("Apache Solr" -> "Apache Solr (web)");
    - vendors that extend what the product was identified as, anchored on the
      curated key or the vendor above ("Apache Tomcat" -> "Apache Tomcat Host
      Manager (web)"). Only multi-word anchors expand, never umbrella ones."""
    fwd = _feed_keys(product, exact)
    anchors = [_tokens(k) for k in _curated_keys(product, exact)] + fwd
    # one-word anchors are too loose: "ldap" would pull in LDAP Account Manager
    anchors = [a for a in anchors if len(a) > 1 and not _umbrella(a)]
    wider = [k for k in _feed_index()
             if k not in fwd and not _umbrella(k) and any(_has(k, a) for a in anchors)]
    out: list[str] = []
    for k in fwd:
        out += [c for c in _feed_index()[k] if c not in out]
    more: list[str] = []
    for k in wider:
        more += [c for c in _feed_index()[k] if c not in out and c not in more]
    return out + _by_commonness(more)


# Windows plumbing with no login of its own: a generic "Microsoft" hit there
# ("Microsoft Windows RPC", "... Kerberos") is not a cred for it.
_NO_LOGIN = {"rpc", "msrpc", "kerberos", "epmap", "dns", "domain"}


def generic_defaults(product: str, exact: bool = False) -> list[str]:
    """Umbrella-vendor / protocol rows named in the product ("Microsoft ...",
    a bare "snmp" or "vnc" service): broad, but better than showing nothing."""
    toks = _tokens(product or "")
    if _NO_LOGIN & set(toks):
        return []
    out: list[str] = []
    for k in _feed_index():
        if _umbrella(k) and _match(toks, k, exact):
            out += [c for c in _feed_index()[k] if c not in out]
    return _by_commonness(out)


GENERIC_SOURCE = FEED_SOURCE + " generic"


def no_creds_reason(product: str) -> str:
    """Why a port shows no default creds, so 'none' reads as checked, not skipped."""
    if _NO_LOGIN & set(_tokens(product or "")):
        return "n/a · no login on this service"
    if feed_location() is None:
        return "none known · curated table only, no DefaultCreds db (run: searchmap update-db)"
    return "none known · checked curated + DefaultCreds"


def lookup(product: str, exact: bool = False) -> tuple[list[str], str]:
    """(creds, source): the curated table first, then the feed creds it lacks;
    the generic umbrella rows only when neither had anything. Source is
    'curated', FEED_SOURCE, 'curated+<FEED_SOURCE>', GENERIC_SOURCE or ''.
    exact=True is for a bare nmap service name, which is only a guess from the
    port number: "ftp" is FTP, "ftp-proxy" is not."""
    cur = defaults_for(product, exact)
    extra = [c for c in feed_defaults(product, exact) if c not in cur]
    if cur or extra:
        return cur + extra, "+".join(n for n, got in (("curated", cur), (FEED_SOURCE, extra)) if got)
    gen = generic_defaults(product, exact)
    return gen, (GENERIC_SOURCE if gen else "")


def for_service(product: str, name: str = "", apps: tuple[str, ...] = ()) -> tuple[list[str], str]:
    """Everything a port's evidence points at, most specific first: apps found
    on it (page title, headers, extrainfo; Jenkins behind a Jetty banner), the
    banner product, then the bare service name when it is a protocol with
    defaults of its own (any FTP server gets anonymous). Generic umbrella rows
    only when all of those came back empty."""
    out: list[str] = []
    used: list[str] = []

    def take(creds: list[str], src: str) -> None:
        new = [c for c in creds if c not in out]
        out.extend(new)
        if new:
            used.extend(x for x in src.split("+") if x not in used)

    for app in apps:
        cur = defaults_for(app)
        take(cur, "curated")
        take(feed_defaults(app), FEED_SOURCE)
    if product:
        take(defaults_for(product), "curated")
        take(feed_defaults(product), FEED_SOURCE)
    if name in ("unknown", "tcpwrapped", "?", "generic"):
        name = ""            # nmap's placeholders, not names (DefaultCreds has a vendor called "Unknown")
    if name:
        take(defaults_for(name, exact=True), "curated")
        take(feed_defaults(name, exact=True), FEED_SOURCE)
    if out:
        return out, "+".join(used)
    if product:
        return lookup(product)
    return lookup(name, exact=True) if name else ([], "")


# Products whose default logins belong to an optional admin application.
# web.login_surface asks for these paths; when every one is 404 the product
# goes on Service.no_login and its defaults are not offered.
LOGIN_SURFACE = {
    "tomcat": ["/manager/html", "/host-manager/html"],
    "jboss": ["/jmx-console/", "/admin-console/", "/web-console/"],
    "axis2": ["/axis2/axis2-admin/"],
    "weblogic": ["/console/"],
}

PROMPT_SOURCE = "login prompt"
# 'Basic realm=MFP Firmware Update Center. Please enter password for admin',
# 'Enter the password for user operator': the prompt names the account
_PROMPT_USER = re.compile(r"(?i)\b(?:password|passphrase|credentials)\s+for\s+(?:the\s+)?(?:user\s+|account\s+)?"
                          r"['\"]?([A-Za-z0-9_.@-]{2,32})|\buser(?:name)?\s*[:=]\s*['\"]?([A-Za-z0-9_.@-]{2,32})")
_NOT_USER = {"the", "this", "your", "user", "access", "realm", "login", "a", "an", "account", "site", "server"}


def prompt_user(text: str) -> str:
    """The account a login prompt names, or ''."""
    for m in _PROMPT_USER.finditer(text or ""):
        u = (m.group(1) or m.group(2) or "").rstrip(".")
        if u and u.lower() not in _NOT_USER:
            return u
    return ""


def lead_with_user(creds: list[str], src: str, user: str) -> tuple[list[str], str]:
    """Put the named account first: its known defaults, then the passwords
    people set on a named account (its own name, password, admin, blank)."""
    own = [c for c in creds if c.split(":", 1)[0].lower() == user.lower()]
    guesses = [f"{user}:{p}" for p in (user, "password", "admin", "")]
    first = list(dict.fromkeys(own + guesses))
    rest = [c for c in creds if c not in first]
    return first + rest, PROMPT_SOURCE + ("+" + src if src else "")


def search(keyword: str) -> list[tuple[str, str, str]]:
    """Manual lookup, like `creds search`: (source, product, 'user:pass') for
    every curated key and feed vendor containing the keyword. Unlike the
    per-service fallback this keeps umbrella vendors: you asked for them."""
    kw = (keyword or "").lower().strip()
    if not kw:
        return []
    out = [("curated", key, c) for key in sorted(BUILTIN) if kw in key for c in BUILTIN[key]]
    out += [(FEED_SOURCE, v, f"{u}:{p}") for v, u, p in feed_rows() if kw in v.lower()]
    return out


def export(rows: list[tuple[str, str, str]], keyword: str, outdir: str = ".") -> list[str]:
    """Wordlists for a spray: <kw>-userpass.txt (hydra -C), -users.txt, -passwords.txt."""
    stem = re.sub(r"[^a-z0-9]+", "-", keyword.lower()).strip("-") or "creds"
    pairs = list(dict.fromkeys(c for _, _, c in rows))
    users = list(dict.fromkeys(c.split(":", 1)[0] for c in pairs))
    pwds = list(dict.fromkeys(c.split(":", 1)[1] for c in pairs))
    os.makedirs(outdir, exist_ok=True)
    written = []
    for suffix, lines in (("userpass", pairs), ("users", users), ("passwords", pwds)):
        path = os.path.join(outdir, f"{stem}-{suffix}.txt")
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        written.append(path)
    return written


def update() -> dict:
    dest = cache.feed_path(FEED_FILE)
    n = http.download(FEED_URL, dest)
    _reset()
    return {"bytes": n, "vendors": len(_feed_index()),
            "rows": sum(len(v) for v in _feed_index().values())}


def have_feed() -> bool:
    return feed_location() is not None


def search_term(product: str) -> str:
    """What to hand `creds search`: the key that matched, else the first word
    that is not an umbrella vendor ("Apache Solr" -> solr, not apache)."""
    keys = _curated_keys(product)
    if keys:
        return keys[0]
    fk = _feed_keys(product)
    if fk:
        return " ".join(fk[0])
    toks = _tokens(product or "")
    # the creds came from the umbrella tier: search that vendor ("apache"), not "httpd"
    gk = [k for k in _feed_index() if _umbrella(k) and _has(toks, k)]
    if gk:
        return " ".join(gk[0])
    return next((t for t in toks if t not in _FEED_SKIP), toks[0] if toks else "")


def hint_subject(product: str, name: str = "", apps: tuple[str, ...] = ()) -> str:
    """What the "more:" hint should search for: the app on the port that has
    creds (ManageEngine behind an Apache banner), else the banner, else the name."""
    for app in apps:
        if defaults_for(app) or feed_defaults(app):
            return app
    return product or name


def lookup_cmd(product: str) -> str:
    """The command to look up *more* defaults for this product."""
    term = search_term(product)
    if not term:
        return "searchmap creds <product>"
    return f'searchmap creds "{term}"' if " " in term else f"searchmap creds {term}"


def test_login(url: str, timeout: int = 120) -> list[str]:
    """LAB ONLY — wrap `changeme` to actively test defaults against a web login.
    Returns any credentials it reports as valid."""
    if not shutil.which("changeme"):
        return []
    try:
        out = subprocess.run(["changeme", "--timeout", "8", url],
                             capture_output=True, text=True, timeout=timeout).stdout
    except (subprocess.SubprocessError, OSError):
        return []
    hits = []
    for ln in out.splitlines():
        s = ln.strip()
        if "valid cred" in s.lower() or ("found" in s.lower() and ":" in s):
            hits.append(s)
    return hits
