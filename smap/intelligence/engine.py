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

    raw = nvd.fetch_cves(cpe, offline=offline)
    # The same product under ANY vendor: NVD accepts a wildcard vendor in the
    # match string, which covers vendor renames without a table of them. Only
    # for a distinctive product name - 'server' or 'manager' under every
    # vendor would be other people's software.
    any_vendor = len(cpe.product) >= 5 and cpe.product not in _GENERIC_PRODUCT_NAMES
    if any_vendor:
        from ..core.cpe import CPE as _CPE
        ids = {c.get("id") for c in raw}
        raw = raw + [c for c in nvd.fetch_cves(_CPE(cpe.part, "*", cpe.product, cpe.version), offline=offline)
                     if c.get("id") not in ids]
    # NVD's version match is exact: a CVE pinned to the release line "6.6"
    # is not returned for 6.6.1. Ask again for the line and merge.
    parts = match_version.split(".")
    extra = []
    if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
        extra.append(".".join(parts[:2]))                      # the release line
    m = re.fullmatch(r"(\d+(?:\.\d+)+)[a-z]\d?", match_version)
    if m:
        extra.append(m.group(1))                               # 1.3.3c -> 1.3.3 (+ update c)
    if match_version and re.search(r"\.\d+$", match_version):
        extra.append(match_version + ".0")                     # 10.3.6.0 -> 10.3.6.0.0
    if re.search(r"(\.0)+$", match_version) and match_version.count(".") >= 2:
        extra.append(re.sub(r"(\.0)+$", "", match_version))    # 11.2.0.2.0 -> 11.2.0.2
    for v in dict.fromkeys(extra):
        seen_ids = {c.get("id") for c in raw}
        raw = raw + [c for c in nvd.fetch_cves(cpe.with_version(v), offline=offline)
                     if c.get("id") not in seen_ids]
        if any_vendor:
            seen_ids = {c.get("id") for c in raw}
            raw = raw + [c for c in nvd.fetch_cves(_CPE(cpe.part, "*", cpe.product, v), offline=offline)
                         if c.get("id") not in seen_ids]
    findings: list[CveFinding] = []
    for cve in raw:
        f = assess(cve, cpe, build_label=build_label, any_vendor=any_vendor)
        if f is None:
            continue
        if f.confidence == Confidence.NOT_APPLICABLE and not include_not_applicable:
            continue
        findings.append(f)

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


def share_versions(services: list) -> None:
    """One program often listens on two ports and only one banner carries
    the version (Tomcat: HTTP on 8080 says 9.0.30, AJP on 8009 says nothing).
    Without it the silent port lists every CVE the product ever had. Give a
    versionless service the version of the same product on the same host."""
    for s in services:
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


MAX_LEAD_CVES = 6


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
    return f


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
                    if line in e.title]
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
    if not mods:
        return
    svc.port_leads = mods
    have = {f.cve_id for f in svc.findings}
    seen: set[str] = set()
    for m in mods:
        for cid in m["cves"]:
            if cid in seen or cid in have or len(seen) >= MAX_LEAD_CVES:
                continue
            seen.add(cid)
            f = _lead_finding(cid, "port lead", offline=offline, evidence=(
                f"Metasploit module {m['module']} targets port {svc.port} by default; "
                f"the product on this port is not identified"))
            if not f:
                continue
            svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


MAX_APPS = 4


def _enrich_apps(svc: Service, *, offline: bool, include_not_applicable: bool) -> None:
    """CVE + exploit lookup for each application found on the port. A
    candidate NVD does not know by that exact name is kept as 'seen' only."""
    have = {f.cve_id for f in svc.findings}
    for app in [a for a in svc.apps if not a.get("client")][:MAX_APPS]:
        if app.get("described"):
            # free-text product from extrainfo: looser match, and the banner's
            # version is this application's when the banner product itself
            # led nowhere (an embedded server such as Indy)
            cpe = nvd.resolve_described(app["product"], offline=offline)
            if cpe and not app["version"] and not svc.findings:
                app["version"] = svc.version
            if cpe:
                app["product"] = cpe.product.replace("_", " ")
        else:
            cpe = nvd.resolve_app_cpe(app["product"], offline=offline)
        app["known"] = bool(cpe)
        if not cpe:
            continue
        # A product that numbers releases as whole numbers (Salt 3000, then
        # 3000.1) reports a bare '3000'. Long bare numbers are otherwise read
        # as build numbers, so look it up as 3000.0, which is the same release.
        look = app["version"] + ".0" if re.fullmatch(r"\d{4,}", app["version"] or "") else app["version"]
        found, _ = discover_cves(app["product"], look, offline=offline,
                                 include_not_applicable=include_not_applicable, resolved=cpe)
        for f in found:
            if f.cve_id not in have:
                f.component = app["product"]
                svc.findings.append(f)
                have.add(f.cve_id)
        if exploitdb.available():
            q = f'{app["product"]} {app["version"]}'.strip()
            seen = {e.edb_id for e in svc.exploits}
            app_ex = [e for e in exploitdb.by_query(q) if e.edb_id not in seen][:5]
            app["exploits"] = app_ex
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
                exs = exploitdb.by_query(variant + ver_part)
                if exs:
                    break
        exs.sort(key=lambda e: (0 if hot.search(e.title) else 1, 0 if e.is_metasploit else 1))
        svc.exploits = exs[:10]
    _exploit_title_leads(svc, offline=offline)
    _script_findings(svc, offline=offline)
