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
                  with_exploits: bool = True) -> tuple[list[CveFinding], Optional[CPE]]:
    from ..core.versioning import clean_version, looks_like_version
    cv = clean_version(version)            # '10.3.24 or later' -> '10.3.24'
    match_version = cv if (cv and looks_like_version(cv)) else ""
    cpe = resolved or nvd.resolve_cpe(product, match_version, offline=offline)
    if cpe is None:
        return [], None
    if match_version and not cpe.has_version:
        cpe = cpe.with_version(match_version)

    # if the detected version is a build number we couldn't match, pass it as a
    # label so findings say "detected build 14710, not comparable" not "unknown"
    build_label = version.strip() if (version and not match_version) else ""

    raw = nvd.fetch_cves(cpe, offline=offline)
    # NVD's version match is exact: a CVE pinned to the release line "6.6"
    # is not returned for 6.6.1. Ask again for the line and merge.
    parts = match_version.split(".")
    if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
        seen_ids = {c.get("id") for c in raw}
        line = nvd.fetch_cves(cpe.with_version(".".join(parts[:2])), offline=offline)
        raw = raw + [c for c in line if c.get("id") not in seen_ids]
    findings: list[CveFinding] = []
    for cve in raw:
        f = assess(cve, cpe, build_label=build_label)
        if f is None:
            continue
        if f.confidence == Confidence.NOT_APPLICABLE and not include_not_applicable:
            continue
        findings.append(f)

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


MAX_LEAD_CVES = 6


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
    seen: set[str] = set()
    for m in mods:
        for cid in m["cves"]:
            if cid in seen or len(seen) >= MAX_LEAD_CVES:
                continue
            seen.add(cid)
            raw = nvd.fetch_one(cid, offline=offline)
            if not raw:
                continue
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
            f.component = "port lead"
            f.evidence = [f"Metasploit module {m['module']} targets port {svc.port} by default; "
                          f"the product on this port is not identified"]
            f.missing_evidence = ["what application is listening, and its version"]
            f.exploits = list(msf.by_cve(cid))
            if exploitdb.available():
                _attach_exploits(f, exploitdb.by_cve(cid))
            svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


MAX_APPS = 4


def _enrich_apps(svc: Service, *, offline: bool, include_not_applicable: bool) -> None:
    """CVE + exploit lookup for each application found on the port. A
    candidate NVD does not know by that exact name is kept as 'seen' only."""
    have = {f.cve_id for f in svc.findings}
    for app in [a for a in svc.apps if not a.get("client")][:MAX_APPS]:
        cpe = nvd.resolve_app_cpe(app["product"], offline=offline)
        app["known"] = bool(cpe)
        if not cpe:
            continue
        found, _ = discover_cves(app["product"], app["version"], offline=offline,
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
    svc.default_creds = creds.defaults_for(svc.product or svc.name)
    if not svc.product:
        _enrich_apps(svc, offline=offline, include_not_applicable=include_not_applicable)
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
    if not cpe and not svc.findings:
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
        exs.sort(key=lambda e: (0 if hot.search(e.title) else 1, 0 if e.is_metasploit else 1))
        svc.exploits = exs[:10]
