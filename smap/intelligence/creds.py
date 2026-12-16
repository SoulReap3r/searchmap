"""Default-credential lookup, keyed to the product searchmap fingerprints.

Exam-safe: this only *prints* the known defaults to try (a curated table, then
the synced DefaultCreds cheat-sheet as fallback). Actually testing them is the opt-in, lab-only
`--creds-test` path (see `test_login`), which wraps `changeme`.
"""
from __future__ import annotations
import csv
import re
import shutil
import subprocess
from typing import Optional

from ..core import cache, http

# Fallback when BUILTIN has nothing: the DefaultCreds-Cheat-Sheet CSV (~3.7k
# rows, the list the `creds` CLI searches), synced by `searchmap update-db`.
FEED_URL = "https://raw.githubusercontent.com/ihebski/DefaultCreds-cheat-sheet/main/DefaultCreds-Cheat-Sheet.csv"
FEED_FILE = "defaultcreds.csv"
FEED_SOURCE = "defaultcreds"

# Umbrella vendors / protocol names: hundreds of unrelated device defaults, so a
# hit on "Microsoft IIS httpd" or a bare "telnet" service would only be noise.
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
    "vnc":                     [],
    "oracle":                  ["system:manager", "sys:change_on_install", "scott:tiger"],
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


def _curated_keys(product: str) -> list[str]:
    toks = _tokens(product or "")
    return [k for k in sorted(BUILTIN, key=len, reverse=True) if _has(toks, _tokens(k))]


def defaults_for(product: str) -> list[str]:
    """Known default user:pass pairs for a fingerprinted product. Longest
    (most specific) matching key wins, merged with shorter ones."""
    out: list[str] = []
    for key in _curated_keys(product):
        out += [c for c in BUILTIN[key] if c not in out]
    return out


def _blank(s: str) -> str:
    s = s.strip()
    return "" if s.lower() == "<blank>" else s


_FEED: Optional[dict[tuple[str, ...], list[str]]] = None


def _feed_index() -> dict[tuple[str, ...], list[str]]:
    """Vendor tokens (the '(web)' / '(ssh)' suffix dropped) -> 'user:pass' list."""
    global _FEED
    if _FEED is None:
        _FEED = {}
        path = cache.feed_path(FEED_FILE)
        try:
            with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                rows = csv.reader(fh)
                next(rows, None)
                for row in rows:
                    if len(row) != 3:
                        continue
                    key = _tokens(re.sub(r"\(.*?\)", " ", row[0]))
                    if not key or (len(key) == 1 and key[0] in _FEED_SKIP):
                        continue
                    user, pw = _blank(row[1]), _blank(row[2])
                    if user.lower() in _FEED_PLACEHOLDERS or pw.lower() in _FEED_PLACEHOLDERS:
                        continue
                    cred = f"{user}:{pw}"
                    lst = _FEED.setdefault(key, [])
                    if cred not in lst:
                        lst.append(cred)
        except OSError:
            pass
    return _FEED


def _feed_keys(product: str) -> list[tuple[str, ...]]:
    """Feed vendors whose whole words appear in the product string; only the
    most specific (longest) vendor names are kept."""
    toks = _tokens(product or "")
    hits = [k for k in _feed_index() if _has(toks, k)]
    longest = max((len(k) for k in hits), default=0)
    return [k for k in hits if len(k) == longest]


def feed_defaults(product: str) -> list[str]:
    out: list[str] = []
    for k in _feed_keys(product):
        out += [c for c in _feed_index()[k] if c not in out]
    return out


def lookup(product: str) -> tuple[list[str], str]:
    """(creds, source): the curated table first, the synced feed only when it
    has nothing. Source is 'curated', FEED_SOURCE, or '' for no hit."""
    out = defaults_for(product)
    if out:
        return out, "curated"
    out = feed_defaults(product)
    return out, (FEED_SOURCE if out else "")


def update() -> dict:
    global _FEED
    dest = cache.feed_path(FEED_FILE)
    n = http.download(FEED_URL, dest)
    _FEED = None
    return {"bytes": n, "vendors": len(_feed_index()),
            "rows": sum(len(v) for v in _feed_index().values())}


def have_feed() -> bool:
    return cache.feed_path(FEED_FILE).exists()


def creds_cli_available() -> bool:
    return shutil.which("creds") is not None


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
    return next((t for t in toks if t not in _FEED_SKIP), toks[0] if toks else "")


def lookup_cmd(product: str) -> str:
    """The exam-legal command to look up *more* defaults for this product."""
    term = search_term(product)
    if not term:
        return "creds search <product>"
    return f'creds search "{term}"' if " " in term else f"creds search {term}"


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
