"""Vulnerability-intelligence orchestrator.

product+version  ->  CPE  ->  NVD CVEs  ->  applicability/confidence
             ->  + EPSS  + KEV  + Exploit-DB/PoC references
All source-traceable, all cached.
"""
from __future__ import annotations
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from ..core.cpe import CPE
from ..core.models import Confidence, CveFinding, ExploitRef, Service
from ..correlation.applicability import assess
from . import cisa, exploitdb, msf, nvd

MAX_EXPLOIT_LOOKUPS = 25


def discover_cves(product: str, version: str = "", *, offline: bool = False,
                  include_not_applicable: bool = False, resolved: Optional[CPE] = None,
                  with_exploits: bool = True, _depth: int = 0) -> tuple[list[CveFinding], Optional[CPE]]:
    from ..core.versioning import clean_version, looks_like_version
    cv = clean_version(version)            # '10.3.24 or later' -> '10.3.24'
    match_version = cv if (cv and looks_like_version(cv)) else ""
    alternates: list = []
    if resolved:
        cpe = resolved
    else:
        cands = nvd.resolve_candidates(product, match_version, offline=offline)
        cpe = cands[0] if cands else None
        alternates = cands[1:]
    if cpe is None:
        return [], None
    if match_version and not cpe.has_version:
        cpe = cpe.with_version(match_version)

    # if the detected version is a build number we couldn't match, pass it as a
    # label so findings say "detected build 14710, not comparable" not "unknown"
    build_label = version.strip() if (version and not match_version) else ""

    # NVD's version-aware search is not trusted to filter: its comparator
    # misses records assess() finds in range (PRTG 18.1.37.13946 against
    # 'versionEndExcluding 18.2.39'; a bare 'Drupal 7' against 7.0 - 7.58;
    # 6.6.1 against a CVE pinned to the line '6.6'). Fetch the product's
    # whole list, once per product (cached, shared by every version seen),
    # and judge each record here.
    from ..core.cpe import CPE as _CPE
    from . import grype
    # Grype 'only' mode (measurement): its offline database replaces the NVD list
    use_only = grype.MODE == "only" and grype.available()
    raw = [] if use_only else nvd.fetch_cves(cpe.with_version("*"), offline=offline)
    # The same product under ANY vendor: NVD accepts a wildcard vendor in the
    # match string, which covers vendor renames without a table of them. Only
    # for a distinctive product name - 'server' or 'manager' under every
    # vendor would be other people's software.
    any_vendor = len(cpe.product) >= 5 and cpe.product not in _GENERIC_PRODUCT_NAMES
    if any_vendor and not use_only:
        ids = {c.get("id") for c in raw}
        raw = raw + [c for c in nvd.fetch_cves(_CPE(cpe.part, "*", cpe.product, "*"), offline=offline)
                     if c.get("id") not in ids]
    # a vendor rename (zohocorp:manageengine_X was manageengine:X): the old
    # name still holds older CVEs (CVE-2014-5301, ServiceDesk Plus)
    old_name = cpe.renamed()
    if old_name and not use_only:
        ids = {c.get("id") for c in raw}
        raw = raw + [c for c in nvd.fetch_cves(old_name.with_version("*"), offline=offline)
                     if c.get("id") not in ids]
    pairs: list[tuple[dict, CPE]] = [(c, cpe) for c in raw]
    # NVD files one program under its short and its long name (sonatype:nexus
    # holds CVE-2020-10199, sonatype:nexus_repository_manager the other 66;
    # apache:james and james_server): the vendor's product named by the long
    # name's first word is read too, each record judged under its own name
    head = cpe.product.split("_")[0]
    if "_" in cpe.product and cpe.vendor != "*" and len(head) >= 4 and head not in _GENERIC_PRODUCT_NAMES \
            and not use_only:
        short = _CPE(cpe.part, cpe.vendor, head, cpe.version)
        ids = {c.get("id") for c in raw}
        pairs += [(c, short) for c in nvd.fetch_cves(short.with_version("*"), offline=offline)
                  if c.get("id") not in ids]
    findings: list[CveFinding] = []
    for cve, judge in pairs:
        f = assess(cve, judge, build_label=build_label, any_vendor=any_vendor)
        if f is None:
            continue
        if f.confidence == Confidence.NOT_APPLICABLE and not include_not_applicable:
            continue
        findings.append(f)
    # Grype's offline database (the same NVD ranges, matched locally). By
    # default it fills in where the NVD route had nothing for the product
    # (empty offline cache, NVD down, a CPE its search cannot find); in "on"
    # mode it supplements every lookup, which measured worse (see grype.py).
    # A version is needed: without one every CVE of the product would match.
    if match_version and grype.available() and (grype.MODE in ("on", "only") or not pairs):
        have = {f.cve_id for f in findings}
        findings += grype.findings(cpe.to_string(), product, match_version, exclude=have)

    # Ambiguous product name: NVD files one program under several product
    # entries that fit the banner equally (nazgul:nostromo and
    # nazgul:nostromo_nhttpd; apache:james and apache:james_server). Their
    # CVE lists are disjoint, so read them all and merge.
    if alternates and _depth == 0:
        have = {f.cve_id for f in findings}
        for alt in alternates:
            alt_f, _ = discover_cves(product, version, offline=offline,
                                     include_not_applicable=include_not_applicable,
                                     resolved=alt, with_exploits=False, _depth=1)
            findings += [f for f in alt_f if f.cve_id not in have]
            have |= {f.cve_id for f in alt_f}
    if _depth:
        return findings, cpe
    # KEV feed cross-check. EPSS was removed 2026-12-03: it scores internet-
    # wide attack traffic, which says little about a lab box or your own
    # network, and it was moving the order without the reader seeing why.
    # The module (intelligence/epss.py) is kept; to restore, fetch scores
    # here and add the term back in CveFinding.actionability.
    for f in findings:
        if not f.kev and cisa.is_kev(f.cve_id):
            f.kev = True
            rec = cisa.lookup(f.cve_id) or {}
            f.kev_date = rec.get("dateAdded", "")

    findings.sort(key=lambda f: f.priority)

    # exploit correlation for the most promising findings only (bounded subprocess)
    if with_exploits and exploitdb.available():
        top = findings[:MAX_EXPLOIT_LOOKUPS]
        with ThreadPoolExecutor(max_workers=8) as pool:
            for f, refs in zip(top, pool.map(exploitdb.by_cve, [f.cve_id for f in top])):
                _attach_exploits(f, refs)
    # Metasploit modules for the CVE: one dict lookup per finding, no subprocess
    for f in findings:
        for m in msf.by_cve(f.cve_id):
            if not any(e.is_metasploit and e.path == m.path for e in f.exploits):
                f.exploits.append(m)
    # exploit repositories VulnCheck links for a known-exploited CVE (offline index)
    for f in findings:
        _attach_vulncheck(f)
    # always fold NVD exploit-tagged references in (free, no subprocess)
    for f in findings:
        for r in f.references:
            if r.is_exploit and not any(e.url == r.url for e in f.exploits):
                f.exploits.append(ExploitRef(title="PoC / exploit reference", source="NVD-ref",
                                             url=r.url, cves=[f.cve_id]))
    # re-rank now that exploit availability is known: the first sort ran before
    # exploits were attached, so "has a public exploit" (+4) hadn't counted — which
    # is why a high-EPSS no-exploit finding could outrank an RCE with a PoC.
    findings.sort(key=lambda f: f.priority)
    return findings, cpe


def _attach_exploits(f: CveFinding, refs: list[ExploitRef]) -> None:
    seen = {(e.source, e.edb_id, e.url) for e in f.exploits}
    for r in refs:
        key = (r.source, r.edb_id, r.url)
        if key not in seen:
            f.exploits.append(r)
            seen.add(key)


# Banner corrections. nmap names what answered its probe; for these the banner
# is a connector or embedded server whose name or VERSION is not the product's,
# so CVE lookup would run against the wrong thing. (What listens on a port
# nobody can name is NOT handled here - see _port_leads, which reads the
# Metasploit index instead of a hand-kept table.) Each row is a documented,
# product-independent fact about a default port or banner - not a guess about
# a particular box. (ports or None for any, regex on "product name",
# real product, keep nmap's version?, note)
_PAIRINGS = [
    (None, r"apache jserv|\bajp1[34]\b", "Apache Tomcat", False,
     "AJP is Tomcat's connector; nmap's 'Jserv 1.3' is the protocol version, not Tomcat's. "
     "Get the Tomcat version from its HTTP port"),
    (None, r"tomcat/coyote jsp engine", "Apache Tomcat", False,
     "Coyote 1.1 is the connector version, not Tomcat's; read the Tomcat version off an error page"),
    (None, r"\bminiserv\b", "Webmin", True,
     "MiniServ is Webmin's built-in web server and shares its version number"),
    (None, r"activemq openwire", "Apache ActiveMQ", True,
     "OpenWire is ActiveMQ's wire protocol; the broker version is the one that matters"),
    ({2181}, r"zookeeper", "Apache ZooKeeper", True, ""),
    (None, r"zeromq zmtp|\bzmtp\b", "ZeroMQ", False,
     "ZMTP 2.0 is the wire-protocol version, not the ZeroMQ library's and not the application's"),
    (None, r"oracle tns listener", "Oracle Database Server", True,
     "the TNS listener is the network front of Oracle Database and carries its version"),
    (None, r"werkzeug", "Werkzeug", True,
     "Werkzeug is the Flask dev server - check /console for the debugger"),
]
_PAIRINGS = [(p, re.compile(rx, re.I), prod, keep, note) for p, rx, prod, keep, note in _PAIRINGS]


def apply_pairings(svc: Service) -> None:
    """Rename a transport / component banner to the application it belongs to."""
    if svc.cpe_source == "operator --set":
        return                                  # the operator's word is final
    label = f"{svc.product} {svc.name}"
    for ports, rx, product, keep_version, note in _PAIRINGS:
        if (ports is None or svc.port in ports) and rx.search(label):
            if svc.product.lower() == product.lower():
                return
            was = f"{svc.product} {svc.version}".strip()
            svc.product = product
            if not keep_version:
                svc.version = ""
            svc.cpe_source = "port/banner pairing"
            svc.notes.insert(0, f"read as {product} (nmap said: {was}). {note}".strip())
            return


_GENERIC_PRODUCT_NAMES = {
    "server", "client", "manager", "agent", "proxy", "gateway", "portal", "console", "framework",
    "library", "toolkit", "viewer", "player", "reader", "editor", "browser", "office", "database",
    "application", "platform", "service", "services", "system", "connector", "monitor", "firewall",
    "router", "switch", "camera", "printer", "firmware", "kernel", "linux", "windows", "plugin",
    "module", "extension", "driver", "utility", "utilities", "tools", "suite", "enterprise", "http_server",
    "ftp_server", "web_server", "mail_server", "file_server", "http_file_server",
}


_SMTP_STATUS = re.compile(r"^[245]\.0\.0$")


def drop_status_code_version(svc: Service) -> None:
    """A mail server's '2.0.0' is the RFC 3463 status code in its replies
    ('214 2.0.0 This is OpenSMTPD', '221 2.0.0 Bye'), not its version: nmap
    reported OpenSMTPD 2.0.0 on a box running 6.6.1, and the version-pinned
    CVE-2020-7247 (OpenSMTPD 6.6) was then ruled out. Treat it as unknown."""
    mail = svc.name in ("smtp", "submission", "smtps") or re.search(r"smtp|mail", svc.product or "", re.I)
    if mail and _SMTP_STATUS.match(svc.version or ""):
        svc.notes.append(f"nmap's version '{svc.version}' is an SMTP status code from the server's reply, "
                         f"not a version: treated as unknown")
        svc.version = ""


def share_versions(services: list) -> None:
    """One program often listens on two ports and only one banner carries
    the version (Tomcat: HTTP on 8080 says 9.0.30, AJP on 8009 says nothing).
    Without it the silent port lists every CVE the product ever had. Give a
    versionless service the version of the same product on the same host."""
    for s in services:
        drop_status_code_version(s)
        apply_pairings(s)
    known = {}
    for s in services:
        if s.product and s.version:
            known.setdefault((s.host_ip, s.product.lower()), (s.version, s.port))
    for s in services:
        hit = known.get((s.host_ip, (s.product or "").lower()))
        if s.product and not s.version and hit:
            s.version = hit[0]
            s.notes.append(f"version {hit[0]} taken from the same product on port {hit[1]}")
    mark_os_family(services)


_WIN_BANNER = re.compile(r"\bMicrosoft\b|Windows|\bIIS\b|HTTPAPI", re.I)      # "OpenSSH for_Windows_8.1"
_LINUX_BANNER = re.compile(r"\b(?:Linux|Ubuntu|Debian|CentOS|Red Hat|Fedora|SUSE|FreeBSD|OpenBSD)\b|\bel\d\b", re.I)


def mark_os_family(services: list) -> None:
    """Which OS a host runs, from its own banners: Windows if any service is
    a Microsoft one, Linux/Unix if any names a distro and none is Microsoft.
    Left empty when the banners do not say (a lone nginx)."""
    by_host: dict = {}
    for s in services:
        by_host.setdefault(s.host_ip, []).append(s)
    for svcs in by_host.values():
        text = [f"{s.product} {s.version} {s.extrainfo}" for s in svcs]
        fam = "windows" if any(_WIN_BANNER.search(t) for t in text) else \
              "linux" if any(_LINUX_BANNER.search(t) for t in text) else ""
        build = _host_build(svcs) if fam == "windows" else 0
        for s in svcs:
            s.os_family = fam
            s.os_build = build


def _host_build(svcs: list) -> int:
    """The host's Windows build: the SMB service's version after the NTLM
    answer named it ('10.0.19041'), or a build number in an SMB banner
    ('Windows 7 Professional 7601 Service Pack 1')."""
    for s in svcs:
        m = re.fullmatch(r"\d+\.\d+\.(\d{4,5})", s.version or "")
        if m and (s.port in (139, 445) or "windows" in (s.product or "").lower()):
            return int(m.group(1))
    for s in svcs:
        m = re.search(r"\b(2600|3790|600[012]|760[01]|9200|9600|1\d{4}|2\d{4})\b", f"{s.product} {s.version}")
        if m and s.port in (139, 445):
            return int(m.group(1))
    return 0


MAX_LEAD_CVES = 6

# products that name a transport or an OS service, not the application behind it
_TRANSPORT = re.compile(r"(?i)zeromq|zmtp|java rmi|rmiregistry|jserv|ajp|httpapi|\brpc\b|msrpc|"
                        r"terminal service|ms-wbt|microsoft-ds|netbios|windows rpc|tcpwrapped|ssl|upnp|"
                        # a web server hosts the app; its banner does not name it
                        # (SmarterMail on 9998 shows only 'Microsoft IIS httpd')
                        r"\biis\b|apache httpd|nginx|lighttpd|jetty|tomcat|coyote|kestrel|werkzeug|"
                        r"net/http|http server|web server|httpd\b")
_STEM_SKIP = {"server", "remote", "code", "execution", "command", "service", "daemon", "httpd", "http", "web",
              "api", "unauthenticated", "authenticated", "arbitrary", "file", "upload", "exploit", "multi",
              "the", "and", "for", "with", "via", "rce", "injection", "overflow", "buffer", "mod"}


def _stems(text: str) -> set:
    """Distinctive word stems (first five letters) of a product or module name:
    'distccd' and 'DistCC Daemon' share 'distc'."""
    return {w[:5] for w in re.findall(r"[a-z][a-z0-9]{3,}", (text or "").lower()) if w not in _STEM_SKIP}


# NVD names each Windows release as its own product; a build belongs to one family
_WIN_FAMILY = [((2195, 2600, 3790), ("windows_2000", "windows_xp", "windows_server_2003")),
               ((6000, 6001, 6002), ("windows_vista", "windows_server_2008")),
               ((7600, 7601), ("windows_7", "windows_server_2008")),
               ((9200,), ("windows_8", "windows_server_2012", "windows_rt")),
               ((9600,), ("windows_8.1", "windows_server_2012", "windows_rt_8.1"))]


def _windows_products(build: int) -> tuple:
    for builds, prods in _WIN_FAMILY:
        if build in builds:
            return prods
    if build >= 10240:
        return ("windows_10", "windows_11", "windows_server_2016", "windows_server_2019", "windows_server_2022",
                "windows_server_2025", "windows_server_20h2", "windows_server_1", "windows_server_23h2")
    return ()


def _other_windows(cid: str, build: int, *, offline: bool) -> bool:
    """The CVE's NVD record lists Windows releases, and none is the host's:
    a lead for another Windows generation."""
    mine = _windows_products(build)
    if not mine:
        return False
    raw = nvd.fetch_one(cid, offline=offline)
    if not raw:
        return False
    wins = set()
    for m, _op, _node in nvd.iter_cpe_matches(raw):
        try:
            c = CPE.parse(m.get("criteria", ""))
        except ValueError:
            continue
        if m.get("vulnerable") and c.part == "o" and c.vendor == "microsoft" and c.product.startswith("windows"):
            wins.add(c.product)
    return bool(wins) and not any(w.startswith(p) for w in wins for p in mine)


def _lead_finding(cid: str, component: str, *, offline: bool, evidence: str) -> Optional[CveFinding]:
    """An unverified finding built from a CVE id that reached us by a route
    other than product+version matching (a port's default modules, an
    Exploit-DB title). The evidence line says which route."""
    raw = nvd.fetch_one(cid, offline=offline)
    if not raw:
        return None
    f = CveFinding(cve_id=cid)
    f.description = nvd.description(raw)
    met = nvd.metric(raw)
    f.cvss_score, f.cvss_severity = met["score"], met["severity"]
    f.cvss_vector, f.cvss_version = met["vector"], met["version"]
    f.no_auth_any = nvd.no_auth_anywhere(raw)
    f.kev, f.kev_date = nvd.kev_inline(raw)
    if not f.kev and cisa.is_kev(cid):
        f.kev = True
    f.cwe = nvd.cwes(raw)
    f.confidence = Confidence.POSSIBLE
    f.component = component
    f.evidence = [evidence]
    f.missing_evidence = ["confirm the product and its exact version"]
    f.exploits = list(msf.by_cve(cid))
    if exploitdb.available():
        _attach_exploits(f, exploitdb.by_cve(cid))
    _attach_vulncheck(f)
    return f


def _attach_vulncheck(f: CveFinding) -> None:
    from . import vulncheck
    have = {e.url for e in f.exploits}
    for e in vulncheck.exploits(f.cve_id):
        if e.url not in have:
            f.exploits.append(e)
            have.add(e.url)


_T_RANGE = re.compile(r"(?<![\d.])(\d+(?:\.\d+)+)\s*(-|<=|<|to)\s*(\d+(?:\.\d+)+)(?![\d.])")
_T_BELOW = re.compile(r"(?<![\d.]\s)(?<![\d.])(<=|<)\s*(\d+(?:\.\d+)+)(?![\d.])")


def title_covers(title: str, ver: str) -> bool:
    """Does an exploit TITLE state a version range that holds *ver*?
    'PostgreSQL 9.3-11.7 - ...' holds 11.3; 'Foo < 2.4.1' holds 2.3."""
    from ..core.versioning import compare, InvalidVersion
    try:
        for lo, op, hi in _T_RANGE.findall(title):
            if compare(lo, hi) < 0 and compare(ver, lo) >= 0 and \
                    (compare(ver, hi) < 0 or (op != "<" and compare(ver, hi) == 0)):
                return True
        if not _T_RANGE.search(title):
            for op, hi in _T_BELOW.findall(title):
                if compare(ver, hi) < 0 or (op == "<=" and compare(ver, hi) == 0):
                    return True
    except InvalidVersion:
        return False
    return False


_T_EXACT = re.compile(r"(?<![\w.<>=])(\d+(?:\.(?:\d+|x))+)")


def title_fits(title: str, ver: str) -> bool:
    """Is an exploit title about this version? A range must hold it, an exact
    version ('2.3.4', '2.3.x') must match it, and a title with no version at
    all ('DistCC Daemon - Command Execution') is kept. 'Apache HTTP Server
    2.4.49' is not about 2.4.41."""
    if not ver:
        return True
    if _T_RANGE.search(title) or _T_BELOW.search(title):
        return title_covers(title, ver)
    exact = _T_EXACT.findall(title)
    if not exact:
        return True
    have = [m.group(0) for m in (re.match(r"\d+", x) for x in ver.split(".")) if m]
    for t in exact:
        parts = t.split(".")
        if all(p == "x" or (i < len(have) and p == have[i]) for i, p in enumerate(parts)):
            return True
    return False


def _range_title_leads(svc: Service, ver: str, *, offline: bool) -> None:
    """Exploit-DB titles that give a version RANGE holding the detected
    version. They are checked even when NVD matched other CVEs: the exploit
    author's range and NVD's often differ (PostgreSQL COPY FROM PROGRAM)."""
    variants = nvd._query_variants(svc.product)
    name = variants[min(1, len(variants) - 1)]          # banner words (httpd, daemon) removed
    words = [w for w in re.findall(r"[a-z0-9]+", name.lower()) if len(w) > 2]
    if not words:
        return
    seen = {f.cve_id for f in svc.findings}
    added = 0
    for e in exploitdb.by_query(" ".join(words)):
        low = e.title.lower()
        if added >= 3 or not all(w in low for w in words):
            continue
        # the range must be stated for THIS product: it follows the product
        # name directly ('PostgreSQL 9.3-11.7'), not another one's
        # ('Apache + PHP < 5.3.12' is about PHP)
        m = re.search(re.escape(words[-1]) + r"\w*\s+(?:versions?\s+|v)?((?:<=?\s*)?\d[\d.]*(?:\s*(?:-|<=?|to)\s*\d[\d.]*)?)", low)
        if not m or not title_covers(m.group(1), ver):
            continue
        if re.search(r"denial of service|\bdos\b|\(poc\)|cross[- ]site|local privilege", low):
            continue
        for cid in e.cves:
            if cid in seen or not cid.upper().startswith("CVE-"):
                continue
            seen.add(cid)
            f = _lead_finding(cid, "exploit title", offline=offline, evidence=(
                f"Exploit-DB entry '{e.title}' states a version range that holds {ver}"))
            if f:
                # the exploit's author names this version as affected: one
                # source says yes, so it is 'likely', not 'version unknown'
                f.confidence = Confidence.PROBABLE
                f.missing_evidence = ["NVD's own range does not include this version; test to settle it"]
                svc.findings.append(f)
                added += 1


_SAME_PRODUCT_WORDS = {"http", "httpd", "server", "web", "webserver", "daemon", "service",
                       "remote", "multiple", "server's", "-", "–"}


def other_product(title: str, product: str) -> bool:
    """An Exploit-DB title for a different product of the same vendor: the
    query 'Apache httpd 2.4.41' also returns 'Apache Tomcat', 'Apache + PHP',
    'Apache CXF' and 'Webfroot Shoutbox (Apache)'. A title that continues with
    a version, a range, a module or one of the product's own words is kept."""
    ptoks = re.findall(r"[a-z0-9_]+", (product or "").lower())
    if not ptoks:
        return False
    vendor = ptoks[0]
    t = (title or "").lower()
    words = re.findall(r"\+|[a-z0-9_.'-]+|[<>=]", t)
    if not words:
        return False
    if words[0] != vendor:
        # the vendor named only in brackets: "Webfroot Shoutbox < 2.32 (Apache)"
        return any(vendor in grp.split() for grp in re.findall(r"\(([^)]*)\)", t)) and vendor not in t.split("(")[0]
    nxt = words[1] if len(words) > 1 else ""
    if nxt == "+":
        return True                                   # bundled with another product
    if not nxt or nxt in ptoks or nxt in _SAME_PRODUCT_WORDS or nxt.startswith("mod_"):
        return False
    if re.match(r"^[<>=\d]|^v\d|^\d", nxt) or re.match(r"^\d+\.x$", nxt):
        return False
    return bool(re.match(r"^[a-z][a-z0-9_']*$", nxt))  # another product's name


def _word_at(title: str, head: str) -> bool:
    """head (lowercase, alphanumeric) is in the title as whole words: spaces
    and punctuation inside it are ignored, so 'HTTP File Server' holds
    'httpfileserver' and 'TVT NVMS 1000' holds 'nvms', but the letters either
    side must not continue a word: 'EGREGIOUSBLUNDER' does not hold 'blunder',
    'OpenVms' not 'nvms', 'phpMyAdmin' not 'php'. Digits may touch ('Tomcat7')."""
    low = (title or "").lower()
    pos = [i for i, c in enumerate(low) if c.isalnum()]
    flat = "".join(low[i] for i in pos)
    at = flat.find(head)
    while at != -1:
        a, b = pos[at], pos[at + len(head) - 1]
        if (a == 0 or not low[a - 1].isalpha()) and (b + 1 >= len(low) or not low[b + 1].isalpha()):
            return True
        at = flat.find(head, at + 1)
    return False


def names_product(title: str, product: str) -> bool:
    """The title names this product at all: 'OpenSMTPD 2.0.0' also returned
    OpenCart, OpenSLP 2.0.0 and Openads. The product's first word, or its
    stem without a daemon 'd' (distccd -> 'DistCC Daemon'), must appear as
    a word of its own (see _word_at)."""
    ptoks = re.findall(r"[a-z0-9]+", (product or "").lower())
    if not ptoks:
        return True
    head = ptoks[0]
    return _word_at(title, head) or (len(head) > 4 and head.endswith("d") and _word_at(title, head[:-1]))


def _exploit_title_leads(svc: Service, *, offline: bool) -> None:
    """Exploit-DB as the bridge when NVD's dictionary cannot name the product:
    search exploit TITLES for the banner's product words plus its version.
    A title that carries both is about this software; its CVEs become
    unverified findings. ('HttpFileServer httpd 2.3' -> 'HFS (HTTP File
    Server) 2.3.x - Remote Command Execution', CVE-2014-6287.)"""
    from ..core.versioning import clean_version
    ver = clean_version(svc.version)
    if not (svc.product and ver and exploitdb.available()):
        return
    line = ".".join(ver.split(".")[:2])
    had_findings = bool(svc.findings)
    _range_title_leads(svc, ver, offline=offline)
    hits = [e for e in svc.exploits if line in e.title]
    if not hits:
        for q in nvd._query_variants(svc.product):
            hits = [e for e in exploitdb.by_query(f"{q} {ver}") or exploitdb.by_query(f"{q} {line}")
                    if line in e.title and names_product(e.title, svc.product)
                    and not other_product(e.title, svc.product)]
            if hits:
                break
    if not hits:
        return
    have = {e.edb_id for e in svc.exploits}
    svc.exploits = svc.exploits + [e for e in hits if e.edb_id not in have][:8]
    seen = {f.cve_id for f in svc.findings}
    known_edb = {e.edb_id for f in svc.findings for e in f.exploits}
    n_plain = 0
    for e in hits:
        if not e.cves:
            # An exploit with no CVE number is still an exploit (Apache James
            # 2.3.2 RCE, most Windows buffer overflows on Exploit-DB). It gets
            # a row of its own, keyed by its EDB id.
            if (e.edb_id in known_edb or n_plain >= 3
                    or re.search(r"denial of service|\bdos\b|\(poc\)|cross[- ]site", e.title, re.I)):
                continue
            n_plain += 1
            f = CveFinding(cve_id=f"EDB-{e.edb_id}")
            f.description = e.title
            f.confidence = Confidence.POSSIBLE
            f.component = "exploit title"
            f.evidence = [f"Exploit-DB entry names this product and version {line}; it has no CVE id"]
            f.missing_evidence = ["read the exploit: confirm it targets this exact version and service"]
            f.exploits = [e]
            svc.findings.append(f)
            continue
        if had_findings:
            continue                      # CVE-bearing leads only when NVD matching found nothing
        for cid in e.cves:
            if cid in seen or len(seen) >= MAX_LEAD_CVES:
                continue
            seen.add(cid)
            f = _lead_finding(cid, "exploit title", offline=offline, evidence=(
                f"Exploit-DB entry '{e.title}' names this product and version; NVD has no "
                f"product match for the banner"))
            if f:
                svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


_NSE_VULN = re.compile(r"State:\s*(LIKELY\s+)?VULNERABLE|^\s*VULNERABLE:", re.M)


def _script_findings(svc: Service, *, offline: bool) -> None:
    """An nmap vuln script that reports VULNERABLE has TESTED the service, so
    its CVE is a finding in its own right - the only way SMB bugs such as
    MS17-010 or MS09-050 show up, since no banner carries them. Scripts that
    merely list CVEs for a version (vulners) are not read here."""
    by_id = {f.cve_id: f for f in svc.findings}
    for sid, out in (svc.scripts or {}).items():
        if not _NSE_VULN.search(out or "") or re.search(r"NOT VULNERABLE", out):
            continue
        cves = list(dict.fromkeys(c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", sid + " " + out, re.I)))
        for cid in cves[:4]:
            f = by_id.get(cid) or _lead_finding(cid, "nmap script", offline=offline, evidence="")
            if not f:
                continue
            tool = "nxc module" if sid.startswith("nxc-") else "nmap script"
            likely = bool(re.search(r"State:\s*LIKELY", out))
            f.confidence = Confidence.PROBABLE if likely else Confidence.CONFIRMED
            f.weak = ""
            f.component = tool
            f.evidence = [f"{tool} {sid} tested this service and reports "
                          f"{'LIKELY ' if likely else ''}VULNERABLE"]
            f.missing_evidence = []
            if cid not in by_id:
                by_id[cid] = f
                svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


def _port_leads(svc: Service, *, offline: bool) -> None:
    """The product could not be mapped to anything with CVE data. Ask the
    Metasploit index which exploits target this port BY DEFAULT and turn
    their CVEs into unverified findings, so a port nmap can only describe by
    transport still surfaces what is known to attack it. Nothing is assumed
    about the product: the evidence line says where the lead came from."""
    mods = msf.by_port(svc.port)
    # a module for the other OS is not a lead: OMIGOD (exploit/linux/...) on a
    # Windows WinRM port, a D-Link router module on a Windows RPC port
    wrong = {"windows": "exploit/linux/", "linux": "exploit/windows/"}.get(svc.os_family)
    if wrong:
        mods = [m for m in mods if not m["module"].startswith(wrong)]
    # nmap NAMED the application: a module for a different product that merely
    # defaults to the same port is not about it (a Cleo exploit on FreeSWITCH's
    # 5080). Transports and OS services (ZeroMQ under Salt, Windows RDP/RPC)
    # name a layer, not the app, so their leads stay.
    if svc.product and not _TRANSPORT.search(f"{svc.product} {svc.name}"):
        own = _stems(" ".join([svc.product, svc.extrainfo or ""] + [a["product"] for a in svc.apps]))
        mods = [m for m in mods if own & _stems(f"{m.get('name', '')} {m['module'].rsplit('/', 1)[-1]}")]
    if not mods:
        return
    # how many exploit modules claim this port: one (Mobile Mouse on 9099) is
    # a sharp lead, five unrelated products on 9999 are a guess
    n_exploits = len({m["module"] for m in mods if m["module"].startswith("exploit/") and m["cves"]})
    # the product the port's modules share has other modules that default to
    # a different port: ColdFusion 8's traversal and FCKeditor upload (80)
    # join the 8500 leads, after the port's own (msf.siblings)
    mods = mods + msf.siblings(mods)
    svc.port_leads = mods
    have = {f.cve_id for f in svc.findings}
    cands: list[tuple[str, dict]] = []
    seen: set[str] = set()
    for m in mods:
        if not m["module"].startswith("exploit/"):
            continue        # a scanner or login module (winrm_login, CVE-1999-0502) is not an exploit
        for cid in m["cves"]:
            if cid not in seen and cid not in have:
                seen.add(cid)
                cands.append((cid, m))
    # within the cap, a CVE on CISA's exploited list before one that is not;
    # otherwise the port's own modules first, in index order
    cands.sort(key=lambda c: 0 if cisa.is_kev(c[0]) else 1)
    for cid, m in cands[:MAX_LEAD_CVES]:
        if svc.os_build and _other_windows(cid, svc.os_build, offline=offline):
            continue        # BlueKeep (7 / 2008 R2 and older) on a Windows 10 build
        route = (f"Metasploit module {m['module']} is for {m['implied']}, which the modules defaulting to "
                 f"port {svc.port} share" if m.get("implied") else
                 f"Metasploit module {m['module']} targets port {svc.port} by default")
        f = _lead_finding(cid, "port lead", offline=offline,
                          evidence=f"{route}; the product on this port is not identified")
        if not f:
            continue
        _settle_with_version(svc, f, offline=offline)
        f.pool = n_exploits * 10 if n_exploits > 1 else 1     # see models.LEAD_POOL_MAX
        svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


# Apps looked up per port. The web brute force adds the apps it finds under
# other paths (TWiki at /twiki on Metasploitable 2 was 5th and went unread at 4).
MAX_APPS = 8


# A runtime named with no version (X-Powered-By: ASP.NET, PHP, Express) sits
# under every site on the server: every CVE it ever had becomes a candidate
# (ASP.NET 1.x from 2004 topped an IIS 10 box) and its "exploits" are other
# products that mention it. With a version it is checked like any app.
_RUNTIMES = {"asp.net", "php", "express", "servlet", "jsp", "java", "node.js", "nodejs", "perl",
             "python", "ruby", "mono", "phusion passenger", "next.js", "openresty"}


def _bare_runtime(app: dict) -> bool:
    return (app.get("product") or "").lower().strip() in _RUNTIMES and not app.get("version")


def _enrich_apps(svc: Service, *, offline: bool, include_not_applicable: bool) -> None:
    """CVE + exploit lookup for each application found on the port. A
    candidate NVD does not know by that exact name is kept as 'seen' only."""
    have = {f.cve_id for f in svc.findings}
    for app in [a for a in svc.apps if not a.get("client")][:MAX_APPS]:
        if _bare_runtime(app):
            app["known"] = False
            continue
        if app.get("described"):
            # free-text product from extrainfo: looser match, and the banner's
            # version is this application's when the banner product itself
            # led nowhere (an embedded server such as Indy)
            cpe = nvd.resolve_described(app["product"], offline=offline)
            if cpe and not app["version"] and svc.version and \
                    (not svc.findings or not nvd.exact_match(svc.product, offline=offline)):
                # the banner's version is the described application's: the
                # server product led nowhere, or NVD knows it only by a word
                # ('Indy httpd' -> Hyperledger indy-node, not the library)
                app["version"] = svc.version
                if svc.findings:
                    own = [f for f in svc.findings if not f.component]
                    svc.findings = [f for f in svc.findings if f.component]
                    svc.resolved_cpe = ""
                    svc.notes.append(f"{svc.product} is the server {cpe.product.replace('_', ' ')} embeds "
                                     f"(nmap's extrainfo); {svc.version} is that application's version, and "
                                     f"{len(own)} CVE(s) NVD files under another product sharing the server's "
                                     f"name are dropped")
            if cpe:
                app["product"] = cpe.product.replace("_", " ")
        elif app.get("cpe"):
            # the fingerprint database named the NVD product itself (Wappalyzer)
            try:
                c = CPE.parse(app["cpe"])
                cpe = CPE(c.part, c.vendor, c.product, "*")
            except ValueError:
                cpe = nvd.resolve_app_cpe(app["product"], offline=offline)
        else:
            cpe = nvd.resolve_app_cpe(app["product"], offline=offline)
            # the page named the vendor (CODOLOGIC): look exploits up by the
            # product NVD files under it (CodoForum)
            if cpe and cpe.product != cpe.vendor and \
                    re.sub(r"[\s-]+", "_", app["product"].strip().lower()) == cpe.vendor:
                app["vendor_name"] = app["product"]
                app["product"] = cpe.product.replace("_", " ")
        app["known"] = bool(cpe)
        if not cpe:
            # NVD does not know the name, Exploit-DB may (Simple PHP Photo
            # Gallery, from a page title): its remote exploits become leads
            _app_exploit_leads(svc, app, offline=offline)
            continue
        # A product that numbers releases as whole numbers (Salt 3000, then
        # 3000.1) reports a bare '3000'. Long bare numbers are otherwise read
        # as build numbers, so look it up as 3000.0, which is the same release.
        look = app["version"] + ".0" if re.fullmatch(r"\d{4,}", app["version"] or "") else app["version"]
        found, _ = discover_cves(app["product"], look, offline=offline,
                                 include_not_applicable=True, resolved=cpe)
        judged = frozenset(f.cve_id for f in found)
        if not include_not_applicable:
            found = [f for f in found if f.confidence != Confidence.NOT_APPLICABLE]
        for f in found:
            if f.cve_id not in have:
                f.component = app["product"]
                svc.findings.append(f)
                have.add(f.cve_id)
        if exploitdb.available():
            _app_exploit_leads(svc, app, offline=offline, judged=judged | have)
            q = f'{app["product"]} {app["version"]}'.strip()
            seen = {e.edb_id for e in svc.exploits}
            app_ex = [e for e in exploitdb.by_query(q) if e.edb_id not in seen][:5]
            app["exploits"] = app_ex
    svc.findings.sort(key=lambda f: f.priority)


# Windows SMB banners ("Windows 7 Professional 7601 Service Pack 1 microsoft-ds")
# name an OS, not a product: NVD's free-text match turned them into a Sharp
# printer driver and Symantec Veritas. The build number is what Microsoft's
# bulletins key on, so it maps straight to the remote SMB bugs for that build.
_SMB_CHECK = {
    "CVE-2017-0144": "nmap -p445 --script smb-vuln-ms17-010 {ip}   (safe check)",
    "CVE-2008-4250": "msfconsole -q -x 'use exploit/windows/smb/ms08_067_netapi; set RHOSTS {ip}; check; exit'"
                     "   (nmap's smb-vuln-ms08-067 can crash the host; msf counts as your one Metasploit target)",
    "CVE-2009-3103": "nmap -p445 --script smb-protocols {ip}   (needs SMB 2.02 on; nmap's smb-vuln-cve2009-3103 crashes the host)",
    "CVE-2020-0796": "nxc smb {ip} -M smbghost",
}
_SMB_BUILDS = [
    ({2195, 2600, 3790}, "2000 / XP / Server 2003", ["CVE-2008-4250", "CVE-2017-0144"]),
    ({6000, 6001, 6002}, "Vista / Server 2008", ["CVE-2009-3103", "CVE-2017-0144"]),
    ({7600, 7601}, "7 / Server 2008 R2", ["CVE-2017-0144"]),
    ({9200, 9600}, "8 / 8.1 / Server 2012", ["CVE-2017-0144"]),
    ({10240, 10586, 14393}, "10 (1507-1607) / Server 2016", ["CVE-2017-0144"]),
    ({18362, 18363}, "10 1903 / 1909", ["CVE-2020-0796"]),
]
_SMB_NAMES = [(re.compile(r"\b(?:XP|2000|2003)\b", re.I), 2600), (re.compile(r"\bVista\b|\b2008(?! R2)\b", re.I), 6001),
              (re.compile(r"\bWindows 7\b|2008 R2", re.I), 7601)]


def windows_smb_banner(svc: Service) -> bool:
    return (svc.port in (139, 445) or svc.name in ("microsoft-ds", "netbios-ssn")) and \
        bool(re.match(r"(?:Microsoft )?Windows\b", svc.product or ""))


def _smb_os_leads(svc: Service, *, offline: bool) -> None:
    # the build is in nmap's product ("Windows Server 2016 Standard 14393") or,
    # read from an NTLM answer, in the version ("10.0.18362", ntlm.py)
    builds = [int(b) for b in re.findall(r"(?<![\d.])(\d{4,5})\b", svc.product)] + \
             [int(b) for b in re.findall(r"^\d+\.\d+\.(\d{4,5})$", svc.version or "")]
    build = next((b for b in builds if any(b in bs for bs, _, _ in _SMB_BUILDS)), None)
    if build is None:
        build = next((b for rx, b in _SMB_NAMES if rx.search(svc.product)), None)
    row = next((r for r in _SMB_BUILDS if build in r[0]), None)
    if not row:
        return
    _, family, cves = row
    for cid in cves:
        f = _lead_finding(cid, "SMB by OS build", offline=offline,
                          evidence=f"Windows {family} (build {build}) is in this bug's affected range; "
                                   f"the patch level is not in the banner")
        if not f:
            continue
        f.missing_evidence = ["patch level: " + _SMB_CHECK[cid].format(ip=svc.host_ip or "<ip>")]
        svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


_DISTRO = [(re.compile(p, re.I), name) for p, name in (
    (r"ubuntu", "Ubuntu"), (r"debian|\+deb\d|deb\d+u\d", "Debian"),
    (r"red ?hat|rhel|centos|\bel[5-9]\b", "Red Hat/CentOS"), (r"fedora|\bfc\d\d\b", "Fedora"),
    (r"suse", "SUSE"))]


def distro_of(svc: Service) -> str:
    """The distro whose package this is, from nmap's version/extrainfo
    ('8.2p1 Ubuntu 4ubuntu0.13', '(Ubuntu)', '3.0.20-Debian'), else ''."""
    text = f"{svc.version} {svc.extrainfo} {svc.guess_basis}"
    return next((name for rx, name in _DISTRO if rx.search(text)), "")


_HOT_TITLE = re.compile(r"(?i)remote code|\brce\b|code execution|command execution|command injection|"
                        r"remote file inclusion|\brfi\b|arbitrary file upload|file upload|unauth|sql injection|"
                        r"authentication bypass|backdoor|local file inclusion|\blfi\b|file inclusion|"
                        r"directory traversal|path traversal|arbitrary file (?:read|download|disclosure)")
# within the hot titles, what to show first: code execution, then a way past
# the login, then reading files (an LFI is often the way in, but after an RCE)
_TITLE_TIER = [re.compile(r"(?i)remote code|\brce\b|code execution|command execution|command injection|"
                          r"remote file inclusion|\brfi\b|file upload|backdoor"),
               re.compile(r"(?i)unauth|sql injection|authentication bypass")]


def _title_tier(title: str) -> int:
    return next((i for i, rx in enumerate(_TITLE_TIER) if rx.search(title or "")), len(_TITLE_TIER))


_CAMEL = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|[A-Z]+|\d+")


def _title_product(title: str) -> str:
    """The product part of an Exploit-DB title: 'SimplePHPGal 0.7 - Remote
    File Inclusion' -> 'SimplePHPGal'."""
    head = re.split(r"\s+-\s+", title or "", maxsplit=1)[0]
    return re.split(r"\s+(?:v?\d[\w.]*|<=?|>=?|\(|\[)", head, maxsplit=1)[0].strip()


_LOOSE_WORDS = {"plus", "pro", "server", "suite", "edition", "enterprise", "community", "free", "the",
                "and", "for", "of", "web"}


def names_every_word(title: str, name: str) -> bool:
    """A page-title name of several words must be named whole: searchsploit
    matched 'Simple PHP Photo Gallery' to the WordPress plugin 'Simple Photo
    Gallery' and the Joomla component 'com_simplephotogallery' (no PHP), which
    are other products."""
    t = re.sub(r"[^a-z0-9]+", "", (title or "").lower())
    words = [w for w in re.findall(r"[a-z0-9]+", (name or "").lower()) if len(w) >= 3 and w not in _LOOSE_WORDS]
    return all(w in t for w in words)


def abbreviates(title: str, name: str) -> bool:
    """Is the exploit's product an in-order abbreviation of the name we saw?
    A page titled 'Simple PHP Photo Gallery' is SimplePHPGal (Simple, PHP,
    Gal-lery); 'Simple PHP Blog' is not (Blog). The first word must match
    whole, every later part must start a later word, words may be skipped."""
    toks = [t.lower() for t in _CAMEL.findall(_title_product(title))]
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", name or "")]
    if len(toks) < 2 or not words or toks[0] != words[0]:
        return False
    i = 0
    for t in toks:
        while i < len(words) and not words[i].startswith(t):
            i += 1
        if i == len(words):
            return False
        i += 1
    return True


def _app_exploit_leads(svc: Service, app: dict, *, offline: bool, judged: frozenset = frozenset()) -> None:
    """Remote exploits whose title names the app become leads. judged: the
    CVEs NVD already assessed for this app and version (kept or ruled out);
    an exploit for one of those adds nothing, so a CVE NVD ruled out is not
    brought back. Exploits with no CVE id (PHP 8.1.0-dev 'User-Agentt'
    backdoor) and CVEs filed under another product (FreePBX / Elastix 2.2.0
    RCE) still become leads."""
    if not exploitdb.available():
        return
    name, ver = app["product"], app.get("version") or ""
    keep = lambda e: _HOT_TITLE.search(e.title) and not _DOS_RX.search(e.title) and \
        (not ver or title_fits(e.title, ver))
    exs = [e for e in exploitdb.by_query(f"{name} {ver}".strip())
           if names_product(e.title, name) and not other_product(e.title, name) and keep(e)
           and names_every_word(e.title, name)]
    if not exs and len(name.split()) >= 2:
        # Exploit-DB may spell it as one word: the page says 'Simple PHP Photo
        # Gallery', the exploit 'SimplePHPGal 0.7 - Remote File Inclusion'
        exs = [e for e in exploitdb.by_query(name.split()[0]) if abbreviates(e.title, name) and keep(e)]
    app["exploits"] = exs[:5]
    have = {f.cve_id for f in svc.findings}
    # a title that begins with the name is about this product ('Voting System
    # 1.0 - ...'), one that embeds it is about another ('Online Voting System')
    exs.sort(key=lambda e: (_title_tier(e.title), 0 if e.title.lower().startswith(name.lower()) else 1))
    for e in exs[:3]:
        ids = e.cves or []
        if ids and all(c in judged for c in ids):
            continue
        if ids:
            for cid in ids[:2]:
                if cid in have:
                    continue
                f = _lead_finding(cid, name, offline=offline,
                                  evidence=f"Exploit-DB entry '{e.title}' names {name}, found on this port")
                if f:
                    svc.findings.append(f)
                    have.add(cid)
            continue
        f = CveFinding(cve_id=f"EDB-{e.edb_id}")
        if f.cve_id in have:
            continue
        f.description, f.confidence, f.component = e.title, Confidence.POSSIBLE, name
        f.evidence = [f"Exploit-DB entry names {name}, found on this port; it has no CVE id"]
        f.missing_evidence = [f"read the exploit: confirm {name}{' ' + ver if ver else ''} and its version"]
        f.exploits = [e]
        svc.findings.append(f)
        have.add(f.cve_id)


_DOS_RX = re.compile(r"(?i)denial of service|\(dos\)|\bdos\b|\(poc\)")


def _settle_with_version(svc: Service, f: CveFinding, *, offline: bool) -> None:
    """A lead that came by port or title, on a service whose product and
    version ARE known: check the version against the CVE's own NVD range.
    Elasticsearch 1.1.1 and CVE-2014-3120 ('before 1.2.0') came in as a port
    lead, 'unverified', with the version sitting right there."""
    if not (svc.resolved_cpe and svc.version):
        return
    try:
        cpe = CPE.parse(svc.resolved_cpe)
    except ValueError:
        return
    raw = nvd.fetch_one(f.cve_id, offline=offline)
    a = assess(raw, cpe) if raw else None
    if a and a.confidence in (Confidence.CONFIRMED, Confidence.PROBABLE):
        f.confidence, f.weak = a.confidence, ""
        f.evidence = (a.evidence or []) + f.evidence
        f.missing_evidence = a.missing_evidence


_ON_LINUX = re.compile(r"\bon (?:Linux|Unix|macOS|FreeBSD|OpenBSD)\b|\bmusl\b|\bglibc\b", re.I)
_ON_WINDOWS = re.compile(r"\bon (?:Microsoft )?Windows\b", re.I)


def _mark_wrong_os(svc: Service) -> None:
    """A CVE whose description pins another OS than the host's: 'sshd ... on
    Linux, when musl libc is used' on OpenSSH for Windows."""
    for f in svc.findings:
        d = f.description or ""
        if (svc.os_family == "windows" and _ON_LINUX.search(d)) or \
           (svc.os_family == "linux" and _ON_WINDOWS.search(d)):
            f.wrong_os = True


def _mark_pools(svc: Service) -> None:
    """Size of each product's unverified candidate set on this port."""
    from collections import Counter
    # only the candidates that compete for promotion: unverified, in the
    # default view, with an exploit on disk or a module
    unv = [f for f in svc.findings if f.confidence == Confidence.POSSIBLE and not f.weak and f.headline
           and not f.is_dos and any(e.runnable for e in f.exploits)
           and f.component != "port lead"]          # port leads are sized by their port in _port_leads
    sizes = Counter(f.component for f in unv)
    for f in unv:
        f.pool = sizes[f.component]
    svc.findings.sort(key=lambda f: f.priority)


# nmap labels for Windows plumbing name the OS, not a product: NVD's free-text
# match gave "Microsoft Windows RPC" a 2007 CVE. No version, no product: no CVEs.
_WINDOWS_PLUMBING = re.compile(r"^Microsoft Windows (?:RPC|RPC over HTTP|netbios-ssn|Kerberos|Active Directory LDAP)\b")


def _distro_fixed(svc: Service, *, offline: bool, include_not_applicable: bool) -> None:
    """CVEs the distro's own advisories say this package revision has fixed
    (osv.py): not applicable, whatever the upstream version says."""
    from . import osv
    done, label = osv.fixed(svc, offline=offline)
    never, label2 = osv.not_affected(svc)
    verdicts = [(done, f"fixed in {label}", f"the distro fixed it in this package revision: {label}",
                 f"are fixed in this package revision ({label}, per the distro's tracker)"),
                (never - done, f"not affected: {label2}", f"the distro's tracker marks this release's package not affected: {label2}",
                 f"are ones the distro's tracker marks not affected for {label2}")]
    for ids, backport, evidence, phrase in verdicts:
        hit = [f for f in svc.findings if f.cve_id in ids and f.component in ("", None)]
        if not hit:
            continue
        for f in hit:
            f.confidence = Confidence.NOT_APPLICABLE
            f.backport = backport
            f.evidence.append(evidence)
        if not include_not_applicable:
            svc.findings = [f for f in svc.findings if f not in hit]
        svc.notes.append(f"{len(hit)} CVE(s) matching the upstream version {phrase}: "
                         f"{', '.join(sorted(f.cve_id for f in hit)[:6])}"
                         + (" ..." if len(hit) > 6 else "") + (" (hidden)" if not include_not_applicable else ""))


def _mark_backports(svc: Service) -> None:
    """A distro package keeps the upstream version and backports the fix, so
    a version-only match with nothing to run is probably already patched. One
    with an exploit on disk or a module stays: that is worth the test."""
    distro = distro_of(svc)
    if not distro:
        return
    for f in svc.findings:
        if f.confidence not in (Confidence.CONFIRMED, Confidence.PROBABLE) or f.source != "NVD":
            continue
        if any(e.runnable for e in f.exploits):
            continue
        f.backport = distro


def _promote_by_guess(svc: Service, *, offline: bool, resolved) -> None:
    """The service's version is only a guess (distro.py): the findings stay
    the ones a versionless banner gets, and each CVE whose range takes the
    guessed version rises to "likely" and says so. A guess never rules a CVE
    out: a box built from source makes it wrong (Metasploitable 2's Samba is
    3.0.20, its distro's package 3.0.28a)."""
    guessed, _ = discover_cves(svc.product, svc.guess_version, offline=offline,
                               include_not_applicable=True, resolved=resolved)
    fits = {g.cve_id: g for g in guessed if g.confidence in (Confidence.CONFIRMED, Confidence.PROBABLE)}
    for f in svc.findings:
        g = fits.get(f.cve_id)
        if g and f.confidence.rank > Confidence.PROBABLE.rank:
            f.confidence = Confidence.PROBABLE
            f.weak = ""
            f.evidence = [f"guessed version {svc.guess_version} ({svc.guess_basis}): "
                          + (g.evidence[0] if g.evidence else "in the affected range")] + f.evidence
            f.missing_evidence = ["the real version (the guess assumes the distro's own package)"] + \
                [m for m in f.missing_evidence if not m.startswith("exact service version")]
    svc.findings.sort(key=lambda f: f.priority)


def _addon_title_leads(svc: Service, *, offline: bool) -> None:
    """Exploits for this product WITH an add-on the banner cannot show:
    'Sendmail with clamav-milter < 0.91.2 - Remote Command Execution'. The
    version in such a title is the add-on's, so the usual version and
    other-product filters drop it; it is kept as a lead that says what to
    check (the PG box ClamAV: Sendmail 8.13.4, the milter behind it)."""
    if not exploitdb.available() or not svc.product:
        return
    variants = nvd._query_variants(svc.product)
    head = next(iter(re.findall(r"[a-z0-9]{3,}", variants[min(1, len(variants) - 1)].lower())), "")
    if not head:
        return
    rx = re.compile(rf"^{re.escape(head)}\w*(?:\s+[\d.]+)?\s+with\s+([a-z][\w.-]+)", re.I)
    have = {f.cve_id for f in svc.findings}
    added = 0
    for e in exploitdb.by_query(head):
        m = rx.match(e.title or "")
        if added >= 2 or not m or not _HOT_TITLE.search(e.title) or _DOS_RX.search(e.title):
            continue
        addon = m.group(1)
        check = (f"is {addon} running behind {svc.product}? It does not show in the banner: look for it in "
                 f"the SNMP process list (snmpwalk -v2c -c public {svc.host_ip or '<ip>'} 1.3.6.1.2.1.25.4.2.1.2), "
                 f"the web pages, or the server's replies")
        ev = f"Exploit-DB entry '{e.title}' works on {svc.product} when {addon} is behind it"
        ids = [c for c in (e.cves or []) if c.upper().startswith("CVE-") and c not in have][:1]
        f = _lead_finding(ids[0], f"{head} + {addon}", offline=offline, evidence=ev) if ids else None
        if f is None:
            f = CveFinding(cve_id=f"EDB-{e.edb_id}")
            if f.cve_id in have:
                continue
            f.description, f.confidence, f.component = e.title, Confidence.POSSIBLE, f"{head} + {addon}"
            f.evidence = [ev]
            f.exploits = [e]
        f.missing_evidence = [check]
        svc.findings.append(f)
        have.add(f.cve_id)
        added += 1
    if added:
        svc.findings.sort(key=lambda f: f.priority)


def enrich_service(svc: Service, *, offline: bool = False,
                   include_not_applicable: bool = False) -> None:
    """Populate svc.findings (CVEs, ranked) and svc.exploits (product-level
    Exploit-DB hits that may predate CVE tagging, e.g. vsftpd backdoor)."""
    from . import creds
    # No product fingerprint (nmap said just "mysql" or "ms-sql-s"): the
    # service name still names the software, and its defaults still apply.
    # Set before the early return so a bare service still shows its creds.
    apply_pairings(svc)
    # nmap names every open-shell banner "bindshell" (sh, bash, cmd.exe, root
    # shells); its "backdoor" trojans often ask for a password, so not those
    if svc.name == "bindshell":
        svc.access = "open shell, no login (nmap matched a bind-shell banner)"
    svc.default_creds, svc.default_creds_source = creds.for_service(
        svc.product, svc.name, tuple(a["product"] for a in svc.apps if not a.get("client")))
    # a login prompt that names its account (nmap's http-auth realm, the
    # WWW-Authenticate header the fingerprint saw): that account goes first
    prompt = " ".join([svc.scripts.get("http-auth", "")] +
                      [str(fp.get("www-authenticate", "")) for fp in svc.fingerprints])
    user = creds.prompt_user(prompt)
    if user:
        svc.default_creds, svc.default_creds_source = creds.lead_with_user(
            svc.default_creds, svc.default_creds_source, user)
    if _WINDOWS_PLUMBING.match(svc.product or "") and not windows_smb_banner(svc):
        svc.findings = []
        _script_findings(svc, offline=offline)
        return
    if windows_smb_banner(svc):
        svc.findings = []
        _smb_os_leads(svc, offline=offline)
        _script_findings(svc, offline=offline)       # a smb-vuln-* VULNERABLE confirms the lead
        return
    if not svc.product:
        _enrich_apps(svc, offline=offline, include_not_applicable=include_not_applicable)
        _script_findings(svc, offline=offline)
        if not svc.findings:
            _port_leads(svc, offline=offline)
        return
    resolved = None
    if svc.resolved_cpe:
        try:
            cand = CPE.parse(svc.resolved_cpe)
            # ignore a malformed/stale stored CPE (e.g. a version with spaces
            # from before version-cleaning) so we re-resolve cleanly
            resolved = cand if " " not in cand.version else None
        except ValueError:
            resolved = None
    findings, cpe = discover_cves(svc.product, svc.version, offline=offline,
                                  include_not_applicable=include_not_applicable,
                                  resolved=resolved)
    svc.findings = findings
    if svc.guess_version:
        _promote_by_guess(svc, offline=offline, resolved=cpe or resolved)
    if cpe:
        svc.resolved_cpe = cpe.to_string()
        svc.cpe_source = svc.cpe_source if svc.cpe_source in ("operator --set", "port/banner pairing") else "alias/NVD"
    _enrich_apps(svc, offline=offline, include_not_applicable=include_not_applicable)
    # Leads from the port's default exploits are added unless the product was
    # matched with certainty; a transport banner (ZeroMQ) resolves to the
    # library and would otherwise hide what actually listens there.
    if not any(f.confidence == Confidence.CONFIRMED for f in svc.findings):
        _port_leads(svc, offline=offline)
    # product-level exploit sweep (not every exploit carries a CVE). Pin to the
    # version only when it's a real version; for a build number, search the
    # product name so build-adjacent exploits (e.g. 14700 RCE) still surface.
    # Sort code-exec / auth-bypass / metasploit first so the foothold is visible.
    if exploitdb.available():
        from ..core.versioning import clean_version, looks_like_version
        cv = clean_version(svc.version)
        q = f"{svc.product} {cv}" if (cv and looks_like_version(cv)) else svc.product
        hot = re.compile(r"(?i)remote code|\brce\b|code execution|auth\w*[\s-]*bypass|unauth")
        exs = exploitdb.by_query(q)
        if not exs:
            # the banner's own words found nothing: retry with the daemon
            # words removed and CamelCase split ('HttpFileServer httpd 2.3')
            ver_part = q[len(svc.product):]
            for variant in nvd._query_variants(svc.product)[1:]:
                # a split name ('Open SMTPD') matches any title with 'Open' and
                # the version (OpenCart, OpenSLP 2.0.0): keep titles that carry
                # every word of the variant
                words = re.findall(r"[a-z]{3,}", variant.lower())
                exs = [e for e in exploitdb.by_query(variant + ver_part)
                       if all(w in (e.title or "").lower() for w in words)]
                if exs:
                    break
        exs = [e for e in exs if names_product(e.title, svc.product) and not other_product(e.title, svc.product)
               and (not (cv and looks_like_version(cv)) or title_fits(e.title, cv))]
        gv = svc.guess_version
        exs.sort(key=lambda e: (0 if (gv and title_fits(e.title, gv)) else 1,
                                0 if hot.search(e.title) else 1, 0 if e.is_metasploit else 1))
        svc.exploits = exs[:10]
    _exploit_title_leads(svc, offline=offline)
    _addon_title_leads(svc, offline=offline)
    _script_findings(svc, offline=offline)
    _distro_fixed(svc, offline=offline, include_not_applicable=include_not_applicable)
    _mark_backports(svc)
    _mark_wrong_os(svc)
    _mark_pools(svc)
