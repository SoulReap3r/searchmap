"""CVE records into findings: the NVD/Grype discovery for a product+version, a single CVE fetched as a lead, exploit and VulnCheck references attached."""
from __future__ import annotations
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from ..core.cpe import CPE
from ..correlation.applicability import assess
from ..core.models import Confidence, CveFinding, ExploitRef, Service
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
    applicable = 0
    for cve, judge in pairs:
        f = assess(cve, judge, build_label=build_label, any_vendor=any_vendor)
        if f is None:
            continue
        if f.confidence != Confidence.NOT_APPLICABLE:
            applicable += 1
        if f.confidence == Confidence.NOT_APPLICABLE and not include_not_applicable:
            continue
        findings.append(f)
    # and the reverse of the short-name read: the short name resolved
    # (atlassian:confluence, 19 old CVEs) while this version's CVEs sit under
    # the vendor's longer names (confluence_server, confluence_data_center).
    # Walked only when nothing under the short name applies to the version:
    # oracle:mysql holds its own hundreds, and mysql_workbench is another
    # program. Each record is judged under the name it is filed by.
    if match_version and not applicable and "_" not in cpe.product and cpe.vendor != "*" and not use_only:
        have_ids = {c.get("id") for c, _ in pairs}
        for sib in nvd.sibling_products(cpe, offline=offline):
            long = _CPE(cpe.part, cpe.vendor, sib, cpe.version)
            for cve in nvd.fetch_cves(long.with_version("*"), offline=offline):
                if cve.get("id") in have_ids:
                    continue
                have_ids.add(cve.get("id"))
                f = assess(cve, long, build_label=build_label, any_vendor=any_vendor)
                if f is None or (f.confidence == Confidence.NOT_APPLICABLE and not include_not_applicable):
                    continue
                pairs.append((cve, long))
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


_GENERIC_PRODUCT_NAMES = {
    "server", "client", "manager", "agent", "proxy", "gateway", "portal", "console", "framework",
    "library", "toolkit", "viewer", "player", "reader", "editor", "browser", "office", "database",
    "application", "platform", "service", "services", "system", "connector", "monitor", "firewall",
    "router", "switch", "camera", "printer", "firmware", "kernel", "linux", "windows", "plugin",
    "module", "extension", "driver", "utility", "utilities", "tools", "suite", "enterprise", "http_server",
    "ftp_server", "web_server", "mail_server", "file_server", "http_file_server",
}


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
