"""Vulnerability-intelligence orchestrator.

product+version  ->  CPE  ->  NVD CVEs  ->  applicability/confidence
             ->  + EPSS  + KEV  + Exploit-DB/PoC references
All source-traceable, all cached.
"""
from __future__ import annotations
import re

from ..core.cpe import CPE
from ..core.models import Confidence, CveFinding, Service
from . import exploitdb, nvd
from . import leads, windows, verdicts
from . import cves as _cves
from .titles import names_product, other_product, title_fits
from .titles import (  # noqa: F401 - the engine's passes keep their engine.<name> addresses
    _CAMEL,
    _DOS_RX,
    _HOT_TITLE,
    _LOOSE_WORDS,
    _SAME_PRODUCT_WORDS,
    _TITLE_TIER,
    _T_BELOW,
    _T_EXACT,
    _T_RANGE,
    _cve_about,
    _title_product,
    _title_tier,
    _word_at,
    abbreviates,
    names_every_word,
    names_product,
    other_product,
    title_covers,
    title_fits,
)
from .cves import (  # noqa: F401 - the engine's passes keep their engine.<name> addresses
    MAX_EXPLOIT_LOOKUPS,
    _GENERIC_PRODUCT_NAMES,
    _attach_exploits,
    _attach_vulncheck,
    _lead_finding,
    _settle_with_version,
    discover_cves,
)
from .windows import (  # noqa: F401 - the engine's passes keep their engine.<name> addresses
    _LINUX_BANNER,
    _SMB_BUILDS,
    _SMB_CHECK,
    _SMB_NAMES,
    _WINDOWS_PLUMBING,
    _WIN_BANNER,
    _WIN_FAMILY,
    _host_build,
    _other_windows,
    _windows_products,
    mark_os_family,
    windows_smb_banner,
)
from .leads import (  # noqa: F401 - the engine's passes keep their engine.<name> addresses
    MAX_APPS,
    MAX_LEAD_CVES,
    _NSE_VULN,
    _RUNTIMES,
    _STEM_SKIP,
    _TRANSPORT,
    _addon_title_leads,
    _app_exploit_leads,
    _bare_runtime,
    _enrich_apps,
    _exploit_title_leads,
    _port_leads,
    _range_title_leads,
    _script_findings,
    _smb_os_leads,
    _stems,
    _unversioned_title_leads,
)
from .verdicts import (  # noqa: F401 - the engine's passes keep their engine.<name> addresses
    _DISTRO,
    _ON_LINUX,
    _ON_WINDOWS,
    _distro_fixed,
    _mark_backports,
    _mark_pools,
    _mark_wrong_os,
    _promote_by_guess,
    distro_of,
)


# Banner corrections. nmap names what answered its probe; for these the banner
# is a connector or embedded server whose name or VERSION is not the product's,
# so CVE lookup would run against the wrong thing. (What listens on a port
# nobody can name is NOT handled here - see leads._port_leads, which reads the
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
    windows.mark_os_family(services)


def _tag(svc: Service, made_by: str) -> None:
    """Name the pass that produced every finding not yet claimed by one."""
    for f in svc.findings:
        if not f.made_by:
            f.made_by = made_by


def enrich_service(svc: Service, *, offline: bool = False,
                   include_not_applicable: bool = False) -> None:
    """Populate svc.findings (CVEs, ranked) and svc.exploits (product-level
    Exploit-DB hits that may predate CVE tagging, e.g. vsftpd backdoor).
    Runs the passes in a fixed order and tags each finding with the pass
    that made it (CveFinding.made_by)."""
    _enrich_service(svc, offline=offline, include_not_applicable=include_not_applicable)
    _mark_modules_seen(svc)


def _mark_modules_seen(svc: Service) -> None:
    """A CVE in an optional module ranks lower unless the scan saw the module
    loaded: 'Apache/1.3.20 (Unix) mod_ssl/2.8.4' names mod_ssl in the banner,
    so its CVEs are judged like the core's (models.priority, _MODULE)."""
    from ..core.models import _MODULE
    seen = " ".join([svc.product or "", svc.version or "", svc.extrainfo or "", svc.reply or ""]
                    + [str(v) for v in svc.scripts.values()]
                    + [str(fp.get("line", "")) + " " + str(fp.get("server", "")) for fp in svc.fingerprints]).lower()
    if not seen:
        return
    for f in svc.findings:
        if f.module_seen:
            continue
        mods = {m.lower() for m in _MODULE.findall(f.description or "")}
        if mods and any(m in seen for m in mods):
            f.module_seen = True


def _enrich_service(svc: Service, *, offline: bool = False,
                    include_not_applicable: bool = False) -> None:
    from . import creds
    from ..fingerprint import evidence
    # what nmap itself carried beyond product and version, and the replies it
    # kept: mined like a page, then every candidate judged once
    evidence.mine(svc, svc.extrainfo or "", "nmap extrainfo")
    evidence.mine(svc, svc.reply or "", "the service's reply")
    evidence.mine(svc, "\n".join(f"{k}: {v}" for k, v in svc.scripts.items() if k != "fingerprint-strings"), "nmap scripts")
    for line in evidence.apply(svc, offline=offline):
        svc.fingerprints.append({"source": "evidence miner", "line": line})
    # No product fingerprint (nmap said just "mysql" or "ms-sql-s"): the
    # service name still names the software, and its defaults still apply.
    # Set before the early return so a bare service still shows its creds.
    apply_pairings(svc)
    # nmap names every open-shell banner "bindshell" (sh, bash, cmd.exe, root
    # shells); its "backdoor" trojans often ask for a password, so not those
    if svc.name == "bindshell":
        svc.access = "open shell, no login (nmap matched a bind-shell banner)"
    dead = tuple(svc.no_login)
    gone = lambda n: any(k in (n or "").lower() for k in dead)
    if gone(svc.product):
        svc.default_creds, svc.default_creds_source = [], ""
    else:
        svc.default_creds, svc.default_creds_source = creds.for_service(
            svc.product, svc.name, tuple(a["product"] for a in svc.apps if not a.get("client") and not gone(a["product"])))
    # a login prompt that names its account (nmap's http-auth realm, the
    # WWW-Authenticate header the fingerprint saw): that account goes first
    prompt = " ".join([svc.scripts.get("http-auth", "")] +
                      [str(fp.get("www-authenticate", "")) for fp in svc.fingerprints])
    user = creds.prompt_user(prompt)
    if user:
        svc.default_creds, svc.default_creds_source = creds.lead_with_user(
            svc.default_creds, svc.default_creds_source, user)
    if windows._WINDOWS_PLUMBING.match(svc.product or "") and not windows.windows_smb_banner(svc):
        svc.findings = []
        leads._script_findings(svc, offline=offline)
        _tag(svc, "nse")
        return
    if windows.windows_smb_banner(svc):
        svc.findings = []
        leads._smb_os_leads(svc, offline=offline)
        _tag(svc, "smb-os")
        leads._script_findings(svc, offline=offline)       # a smb-vuln-* VULNERABLE confirms the lead
        _tag(svc, "nse")
        return
    if not svc.product:
        leads._enrich_apps(svc, offline=offline, include_not_applicable=include_not_applicable)
        _tag(svc, "app")
        leads._script_findings(svc, offline=offline)
        _tag(svc, "nse")
        if not svc.findings:
            leads._port_leads(svc, offline=offline)
            _tag(svc, "port")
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
    findings, cpe = _cves.discover_cves(svc.product, svc.version, offline=offline,
                                  include_not_applicable=include_not_applicable,
                                  resolved=resolved)
    svc.findings = findings
    for f in findings:
        f.made_by = "grype" if f.source == "Grype" else "nvd"
    if svc.guess_version:
        verdicts._promote_by_guess(svc, offline=offline, resolved=cpe or resolved)
        _tag(svc, "guess")
    if cpe:
        svc.resolved_cpe = cpe.to_string()
        svc.cpe_source = svc.cpe_source if svc.cpe_source in ("operator --set", "port/banner pairing") else "alias/NVD"
    leads._enrich_apps(svc, offline=offline, include_not_applicable=include_not_applicable)
    _tag(svc, "app")
    # Leads from the port's default exploits are added unless the product was
    # matched with certainty; a transport banner (ZeroMQ) resolves to the
    # library and would otherwise hide what actually listens there.
    if not any(f.confidence == Confidence.CONFIRMED for f in svc.findings):
        leads._port_leads(svc, offline=offline)
        _tag(svc, "port")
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
        if not (cv and looks_like_version(cv)):
            leads._unversioned_title_leads(svc, exs, offline=offline)
    leads._exploit_title_leads(svc, offline=offline)
    _tag(svc, "title")
    leads._addon_title_leads(svc, offline=offline)
    _tag(svc, "addon")
    leads._script_findings(svc, offline=offline)
    _tag(svc, "nse")
    # a known default login on this port makes its authenticated bugs reachable
    if svc.default_creds and svc.default_creds_source != creds.GENERIC_SOURCE:
        for f in svc.findings:
            f.login_listed = True
    verdicts._distro_fixed(svc, offline=offline, include_not_applicable=include_not_applicable)
    verdicts._mark_backports(svc)
    verdicts._mark_wrong_os(svc)
    verdicts._mark_pools(svc)
