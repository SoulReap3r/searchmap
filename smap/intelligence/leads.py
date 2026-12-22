"""The lead passes: findings made without a version match - exploit titles, the port's default Metasploit modules, the applications found on the port, NSE results, add-ons. Each pass is one function; engine.enrich_service runs them in order and tags what they made."""
from __future__ import annotations
import re

from ..core.cpe import CPE
from ..core.models import Confidence, CveFinding, Service
from . import cisa, exploitdb, msf, nvd
from . import windows
from . import cves as _cves
from .titles import (_DOS_RX, _HOT_TITLE, _cve_about, _title_tier, abbreviates, names_every_word, names_product,
                     other_product, title_covers, title_fits, versioned_title)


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
            f = _cves._lead_finding(cid, "exploit title", offline=offline, evidence=(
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
    # the title names our release line ('Redis 4.0'), or a wildcard or range
    # that holds it ('Redis 4.x/5.x', 'Foo 2.1-2.4'); a title with no version
    # at all is not about ours in particular
    about = lambda e: line in e.title or (versioned_title(e.title) and title_fits(e.title, ver))
    hits = [e for e in svc.exploits if about(e)]
    if not hits:
        for q in nvd._query_variants(svc.product):
            hits = [e for e in exploitdb.by_query(f"{q} {ver}") or exploitdb.by_query(f"{q} {line}")
                    if about(e) and names_product(e.title, svc.product)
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
            f = _cves._lead_finding(cid, "exploit title", offline=offline, evidence=(
                f"Exploit-DB entry '{e.title}' names this product and version; NVD has no "
                f"product match for the banner"))
            if f:
                svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


def _unversioned_title_leads(svc: Service, exs: list, *, offline: bool) -> None:
    """The banner names the product but no version ('AChat chat system'), and
    Exploit-DB holds a few remote exploits whose titles name exactly that
    product. When they are few, they are the leads: a product with a handful
    of exploits in total is probably the one they were written for. A product
    with many (a crowd of old PHP apps) stays a list under the port."""
    if not svc.product or svc.product.lower() in _cves._GENERIC_PRODUCT_NAMES or len(svc.product) < 4:
        return
    hot = [e for e in exs if _HOT_TITLE.search(e.title) and not _DOS_RX.search(e.title)
           and not re.search(r"(?i)cross[- ]site|\bxss\b|csrf|local privilege|\(local\)", e.title)]
    stems = {re.sub(r"\s*\(metasploit\)\s*$", "", e.title.lower().split(" - ")[0]) for e in hot}
    if not hot or len(stems) > 4:
        return
    have = {f.cve_id for f in svc.findings}
    known_edb = {e.edb_id for f in svc.findings for e in f.exploits}
    stem = lambda e: re.sub(r"\s*\(metasploit\)\s*$", "", e.title.lower().split(" - ")[0])
    added = 0
    # one row per exploit family: the Python exploit and its Metasploit port
    # of the same bug ('Achat 0.150 beta7 - Remote Buffer Overflow' twice)
    for st in dict.fromkeys(stem(e) for e in sorted(hot, key=lambda e: (_title_tier(e.title), 0 if e.cves else 1))):
        group = [e for e in hot if stem(e) == st and e.edb_id not in known_edb]
        if added >= 3 or not group:
            continue
        lead = next((e for e in group if e.cves), group[0])
        why = (f"Exploit-DB entry '{lead.title}' names this product; the banner carries no version, "
               f"so whether this build is the one it targets is unverified")
        fs = [f for cid in lead.cves[:2] if cid not in have
              for f in [_cves._lead_finding(cid, "exploit title", offline=offline, evidence=why)] if f and _cve_about(f, svc.product)]
        if not fs:
            f = CveFinding(cve_id=f"EDB-{lead.edb_id}", description=lead.title, confidence=Confidence.POSSIBLE,
                           component="exploit title")
            f.evidence = [why + ("; it has no CVE id" if not lead.cves else f"; its CVE ({', '.join(lead.cves[:2])}) could not be fetched")]
            f.missing_evidence = ["read the exploit: confirm it targets this product's version"]
            fs = [f]
        for f in fs:
            f.pool = len(hot)
            f.exploits = f.exploits + [e for e in group if e.edb_id not in {x.edb_id for x in f.exploits}]
            svc.findings.append(f)
            have.add(f.cve_id)
        added += 1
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
            f = by_id.get(cid) or _cves._lead_finding(cid, "nmap script", offline=offline, evidence="")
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
    mods = msf.by_port(svc.port, svc.name)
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
    # a port whose modules are all auxiliary still has leads when they carry
    # a CVE and take something (IPMI's RAKP hash dump on 623, cipher zero);
    # version scanners, login brute-forcers and DoS stay out
    aux_ok = (not n_exploits and
              [m for m in mods if m["module"].startswith("auxiliary/") and m["cves"]
               and not re.search(r"_version$|_login$|/dos/|_enum$|_scanner$", m["module"])])
    if aux_ok:
        n_exploits = len({m["module"] for m in aux_ok})
    # the product the port's modules share has other modules that default to
    # a different port: ColdFusion 8's traversal and FCKeditor upload (80)
    # join the 8500 leads, after the port's own (msf.siblings)
    mods = mods + msf.siblings(mods)
    svc.port_leads = mods
    have = {f.cve_id for f in svc.findings}
    cands: list[tuple[str, dict]] = []
    seen: set[str] = set()
    for m in mods:
        if not m["module"].startswith("exploit/") and m not in (aux_ok or []):
            continue        # a scanner or login module (winrm_login, CVE-1999-0502) is not an exploit
        for cid in m["cves"]:
            if cid not in seen and cid not in have:
                seen.add(cid)
                cands.append((cid, m))
    # within the cap, a CVE on CISA's exploited list before one that is not;
    # otherwise the port's own modules first, in index order
    cands.sort(key=lambda c: 0 if cisa.is_kev(c[0]) else 1)
    for cid, m in cands[:MAX_LEAD_CVES]:
        if svc.os_build and windows._other_windows(cid, svc.os_build, offline=offline):
            continue        # BlueKeep (7 / 2008 R2 and older) on a Windows 10 build
        route = (f"Metasploit module {m['module']} is for {m['implied']}, which the modules defaulting to "
                 f"port {svc.port} share" if m.get("implied") else
                 f"Metasploit module {m['module']} targets port {svc.port} by default")
        f = _cves._lead_finding(cid, "port lead", offline=offline,
                          evidence=f"{route}; the product on this port is not identified")
        if not f:
            continue
        _cves._settle_with_version(svc, f, offline=offline)
        # modules of the port's own protocol (IPMI's hash dump and cipher zero
        # on 623) are one lead, not a crowd of unrelated products
        f.pool = 1 if msf.PROTOCOL_DIRS.get(svc.name.lower()) else (n_exploits * 10 if n_exploits > 1 else 1)     # see models.LEAD_POOL_MAX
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


def _described_cve_leads(svc: Service, app: dict, *, offline: bool) -> None:
    """An application NVD has no CPE for may still be named in CVE text:
    htmLawed's RCE is filed under GLPI. The exact-phrase search gives the
    records that name it; each becomes an unverified lead (KEV first, the
    cap of MAX_LEAD_CVES), the version unjudged because there is no CPE to
    judge it under. Brand-like names only: a plain word finds prose."""
    name = (app.get("product") or "").strip()
    if len(name) < 5 or not re.search(r"[A-Z0-9]|\s|[_-]", name) or re.fullmatch(r"[A-Za-z]+", name) and name.lower() in _cves._GENERIC_PRODUCT_NAMES:
        return
    recs = nvd.search_cves(name, offline=offline)
    if not recs or len(recs) > 40:
        return                          # nothing, or a word that is everywhere
    have = {f.cve_id for f in svc.findings}
    ids = [r.get("id") for r in recs if r.get("id") and r.get("id") not in have]
    ids.sort(key=lambda c: 0 if cisa.is_kev(c) else 1)
    added = 0
    for cid in ids:
        if added >= MAX_LEAD_CVES:
            break
        f = _cves._lead_finding(cid, name, offline=offline,
                                evidence=f"NVD's text names {name}, which it files under another product; "
                                         f"found on this port, version unjudged")
        if f:
            f.pool = len(ids)
            svc.findings.append(f)
            have.add(cid)
            added += 1
    if added:
        app["known"] = "by description"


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
            _described_cve_leads(svc, app, offline=offline)
            continue
        # A product that numbers releases as whole numbers (Salt 3000, then
        # 3000.1) reports a bare '3000'. Long bare numbers are otherwise read
        # as build numbers, so look it up as 3000.0, which is the same release.
        look = app["version"] + ".0" if re.fullmatch(r"\d{4,}", app["version"] or "") else app["version"]
        found, _ = _cves.discover_cves(app["product"], look, offline=offline,
                                 include_not_applicable=True, resolved=cpe)
        judged = frozenset(f.cve_id for f in found)
        if not any(f.confidence != Confidence.NOT_APPLICABLE for f in found):
            # a CPE with no CVEs of its own: NVD may still name the product in
            # another product's record (htmLawed's RCE sits under GLPI)
            _described_cve_leads(svc, app, offline=offline)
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


def _smb_os_leads(svc: Service, *, offline: bool) -> None:
    # the build is in nmap's product ("Windows Server 2016 Standard 14393") or,
    # read from an NTLM answer, in the version ("10.0.18362", ntlm.py)
    builds = [int(b) for b in re.findall(r"(?<![\d.])(\d{4,5})\b", svc.product)] + \
             [int(b) for b in re.findall(r"^\d+\.\d+\.(\d{4,5})$", svc.version or "")]
    build = next((b for b in builds if any(b in bs for bs, _, _ in windows._SMB_BUILDS)), None)
    if build is None:
        build = next((b for rx, b in windows._SMB_NAMES if rx.search(svc.product)), None)
    row = next((r for r in windows._SMB_BUILDS if build in r[0]), None)
    if not row:
        return
    _, family, cves = row
    for cid in cves:
        f = _cves._lead_finding(cid, "SMB by OS build", offline=offline,
                          evidence=f"Windows {family} (build {build}) is in this bug's affected range; "
                                   f"the patch level is not in the banner")
        if not f:
            continue
        f.missing_evidence = ["patch level: " + windows._SMB_CHECK[cid].format(ip=svc.host_ip or "<ip>")]
        svc.findings.append(f)
    svc.findings.sort(key=lambda f: f.priority)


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
                f = _cves._lead_finding(cid, name, offline=offline,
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
        f = _cves._lead_finding(ids[0], f"{head} + {addon}", offline=offline, evidence=ev) if ids else None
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
