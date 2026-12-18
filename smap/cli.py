"""searchmap command-line interface.

    searchmap <target>                 scan (exam profile, default)
    searchmap <target> --cve           + nmap vuln NSE
    searchmap <target> --deep-enum     + credentialed enum suggestions
    searchmap <target> --profile lab   enable lab-only engines
    searchmap <target> --no-udp        skip the default UDP 161 SNMP check
    searchmap <target> --quick         faster version detection (intensity 5), can miss Java RMI / GlassFish admin
    searchmap --xml scan.xml           ingest an existing nmap -oX
    searchmap <target> -p 80 8000      scan only these ports (target goes before -p)
    searchmap --xml scan.xml --html    also save searchmap-<target>.html and open it
    searchmap --xml scan.xml --nxc nxc.txt          add saved nxc check-module verdicts as findings
    searchmap --xml scan.xml --set 4506='SaltStack Salt 3000.1'   you know what the port runs: re-check as that
    searchmap --xml scan.xml --app 80='Mezzanine 4.2.0'           add an app you know runs on the port
    searchmap cve CVE-2021-41773       look up one CVE
    searchmap research "Apache 2.4.49" ad-hoc product research
    searchmap creds tomcat             default creds: curated table + DefaultCreds db
    searchmap creds tomcat -e loot/    + write tomcat-userpass.txt (hydra -C), -users, -passwords
    searchmap doctor                   dependency / connectivity / policy check
    searchmap update-db                refresh CISA KEV feed + caches
    searchmap report scan.json --format html
    searchmap --xml scan.xml --format atlas -o box.atlas.json   OSCP Atlas import (ports + top CVE per port)
"""
from __future__ import annotations
import argparse
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .core.models import Host, ScanResult, Service
from .policies.exam import Policy


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")



def _note_text(line: str):
    """A live scan line, coloured by what it says: done green, warning
    yellow, a found port cyan."""
    from rich.text import Text
    style = {"[✓]": "green", "[!]": "yellow", "[+]": "cyan"}.get(line[:3], "")
    return Text(line, style=style)


def _status(msg: str):
    """A live spinner line on stderr while a slow stage runs; nothing when
    stderr is not a terminal (piped or saved output stays clean)."""
    from contextlib import nullcontext
    if not sys.stderr.isatty():
        return nullcontext(None)
    from rich.console import Console
    return Console(stderr=True).status(msg, spinner="dots")

def split_host_port(target: str) -> tuple[str, str | None]:
    """Accept 'host:port' (e.g. 192.168.1.5:8443) and split it. Leaves CIDRs,
    bare hosts, and anything with multiple colons (IPv6) untouched."""
    if ":" in target and "/" not in target and target.count(":") == 1:
        host, _, port = target.rpartition(":")
        if host and port.isdigit() and 0 < int(port) <= 65535:
            return host, port
    return target, None


def apply_overrides(services, overrides: list[str]) -> list[str]:
    """--set PORT=PRODUCT VERSION (or IP:PORT=...). The trailing token is the
    version when it starts with a digit. Marks the service so the report says
    the identity came from the operator, and clears any stale CPE."""
    import re
    log = []
    for ov in overrides:
        where, _, what = ov.partition("=")
        what = what.strip()
        ip, _, port = where.strip().rpartition(":")
        if not port.isdigit() or not what:
            log.append(f"[!] --set {ov!r} ignored: use PORT=PRODUCT VERSION")
            continue
        toks = what.split()
        version = toks.pop() if len(toks) > 1 and re.match(r"\d", toks[-1]) else ""
        product = " ".join(toks)
        hits = [s for s in services if s.port == int(port) and (not ip or s.host_ip == ip)]
        if not hits:
            log.append(f"[!] --set {ov!r}: no open port {port} in this scan")
        for s in hits:
            was = f"{s.product} {s.version}".strip() or s.name or "?"
            s.product, s.version, s.resolved_cpe = product, version, ""
            s.cpe_source = "operator --set"
            s.notes.append(f"identity set by operator (nmap said: {was})")
            log.append(f"[i] {s.host_ip}:{s.port} set to {product} {version}".rstrip() + f" (was {was})")
    return log


# ---------------------------------------------------------------- scan --------
def cmd_scan(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="searchmap", description="scan + map a target")
    p.add_argument("target", nargs="?", help="IP / host / CIDR, or a file of them")
    p.add_argument("--xml", metavar="FILE", help="ingest an existing nmap -oX file")
    p.add_argument("--nxc", metavar="FILE",
                   help="saved nxc output from its check modules (-M ms17-010, zerologon, nopac, "
                        "printnightmare, smbghost): a VULNERABLE verdict becomes a finding")
    p.add_argument("--full", action="store_true", help="scan all 65535 ports (this is the default now)")
    p.add_argument("--top", type=int, metavar="N", help="quick scan: only nmap's top N ports (can miss services)")
    p.add_argument("-p", "--ports", metavar="PORTS", nargs="+",
                   help="scan only these ports: 8443, 80,443 or 80 443 (put the target before -p)")
    p.add_argument("--cve", action="store_true", help="add nmap vuln/vulners NSE")
    p.add_argument("--deep-enum", action="store_true", help="include credentialed enum steps")
    p.add_argument("--no-fp", action="store_true", help="skip active web fingerprinting")
    p.add_argument("--quick", action="store_true",
                   help="version detection at intensity 5: about half the time; on Metasploitable 3 it missed "
                        "Java RMI on 1617 and GlassFish admin on 4848, so not the default")
    p.add_argument("--single-pass", action="store_true",
                   help="one nmap -sV -p- pass instead of the fast sweep then -sV per host")
    p.add_argument("--no-udp", action="store_true",
                   help="skip the default UDP 161 check (one SNMP GET, community 'public', no root needed)")
    p.add_argument("--set", dest="overrides", action="append", default=[], metavar="PORT=PRODUCT VERSION",
                   help="you know what a port really runs: override nmap and re-check against that "
                        "(e.g. --set 53='NSD 4.1.10', --set 10.0.0.5:4506='SaltStack Salt 3000.1'). Repeatable")
    p.add_argument("--app", dest="apps", action="append", default=[], metavar="PORT=APP VERSION",
                   help="add an application you know runs ON a port, keeping the server product "
                        "(e.g. --app 80='Mezzanine 4.2.0'). Repeatable")
    p.add_argument("--profile", choices=["exam", "lab"], default="exam")
    p.add_argument("--creds-test", action="store_true",
                   help="LAB ONLY — actively test default creds against web logins (wraps changeme)")
    p.add_argument("--offline", action="store_true", help="use only cached intel (no network)")
    p.add_argument("--all", dest="show_all", action="store_true", help="include NOT_APPLICABLE CVEs")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="deep results: show medium/low severity and low-confidence IDs too "
                        "(default hides them to cut exam noise)")
    p.add_argument("--format", choices=["terminal", "json", "markdown", "html", "atlas"], default="terminal")
    p.add_argument("-o", "--output", metavar="FILE", help="write report to a file")
    p.add_argument("--html", nargs="?", const="", metavar="FILE",
                   help="also save an HTML report (default name: searchmap-<target>.html) and print how to open it")
    p.add_argument("-w", "--workers", type=int, default=8)
    p.add_argument("--no-color", action="store_true")
    a = p.parse_args(argv)
    # 'searchmap -p 80 443 10.1.1.1': the last word is the target, not a port
    if a.ports and not a.target and not a.xml and not re.fullmatch(r"[\d,\-TU:]+", a.ports[-1]):
        a.target = a.ports.pop()
    if not a.target and not a.xml:
        p.error("a target or --xml is required")

    from .discovery import nmap
    from .fingerprint import web
    from .intelligence import engine
    from .recommendations import recommend
    from .reporting import reports, terminal

    policy = Policy(a.profile)
    result = ScanResult(profile=a.profile, started=_now(), tool_version=__version__)
    sources: list[str] = []

    # stage 1 — discovery
    import time as _time
    T: dict = {}
    t_run = _time.time()
    if a.xml:
        print(f"[*] ingesting {a.xml}", file=sys.stderr)
        result.hosts = nmap.ingest(a.xml)
        sources.append("nmap-xml")
    else:
        ports = ",".join(x.strip(",") for x in a.ports if x.strip(",")) if a.ports else None
        targets = [a.target]
        if os.path.isfile(a.target):
            targets = [l.strip() for l in open(a.target) if l.strip() and not l.startswith("#")]
        else:
            host, port = split_host_port(a.target)
            if port:
                targets = [host]
                ports = ports or port
                print(f"[i] target {a.target} -> host {host}, port {port}", file=sys.stderr)
        if not nmap.available():
            print("[!] nmap not found; use --xml to ingest a scan", file=sys.stderr)
            return 2
        use_cve = a.cve and policy.allows("nmap_cve_scripts")
        if a.cve and not use_cve:
            print("[!] --cve blocked by profile policy; skipping NSE", file=sys.stderr)
        elif use_cve and policy.check("nmap_cve_scripts").flagged:
            print("[!] nmap vuln NSE: permitted but intrusive — confirm it's exam-legal for you", file=sys.stderr)
        import tempfile
        fd, xml = tempfile.mkstemp(prefix="searchmap_", suffix=".xml")
        os.close(fd)   # unique per run: concurrent scans never clobber each other
        scope = f"port {ports}" if ports else (f"top {a.top} ports - can miss services" if a.top else "all 65535 ports, -p-")
        how = ("nmap -sV" if (ports or a.single_pass)
               else "nmap port sweep, then -sV per host in parallel")
        print(f"[*] {how}{' + NSE vuln' if use_cve else ''} ({scope}) on {targets[0] if len(targets) == 1 else str(len(targets)) + ' targets'}"
              f"{'' if a.verbose else ' — output hidden, -v to show'}", file=sys.stderr)
        with _status("nmap: starting") as st:
            prog = (lambda msg: st.update(msg)) if st else None
            note = (lambda line: st.console.print(_note_text(line), highlight=False)) if st else None
            if ports or a.single_pass:
                nmap.run(targets, xml, full=not a.top, top=a.top, cve=use_cve, ports=ports, quiet=not a.verbose,
                         progress=prog, note=note)
            else:
                nmap.run_two_phase(targets, xml, cve=use_cve, top=a.top, quiet=not a.verbose,
                                   progress=prog, note=note, workers=a.workers, timings=T, quick=a.quick)
        result.hosts = nmap.ingest(xml)
        print(f"[i] nmap XML: {xml}", file=sys.stderr)
        sources.append("nmap")

    if "sweep" not in T and not a.xml:
        T["nmap"] = _time.time() - t_run
    t0 = _time.time()
    # stage 1c — UDP 161: the TCP scan never sees SNMP, so check it by default
    if not a.no_udp and policy.allows("snmp_probe"):
        from .discovery import snmp
        todo = [h for h in result.hosts
                if not any(s.proto == "udp" and s.port == 161 for s in h.services)]
        if todo:
            print(f"[*] SNMP check: UDP 161 on {len(todo)} host(s), community 'public'", file=sys.stderr)
            with ThreadPoolExecutor(max_workers=a.workers) as pool:
                verdicts = list(pool.map(lambda h: snmp.probe(h.ip), todo))
            for h, (state, descr) in zip(todo, verdicts):
                print(f"[i] {h.ip} udp/161: {state}" + (f" - {descr[:70]}" if descr else ""), file=sys.stderr)
                svc = snmp.to_service(h.ip, state, descr)
                if svc:
                    h.services.append(svc)
            sources.append("snmp-check")

    T["snmp"] = _time.time() - t0
    t0 = _time.time()
    # stage 1d — Samba that -sV only ranged ("3.X - 4.X"): smb-os-discovery
    # (safe) names the exact version; a saved scan may already carry it
    for h in result.hosts:
        smbs = [s for s in h.services if nmap.samba_range(s)]
        if not smbs:
            continue
        text = next((s.scripts.get("smb-os-discovery", "") for s in h.services if s.scripts.get("smb-os-discovery")), "")
        if not text and not a.no_fp and policy.allows("nmap_service_scan"):
            print(f"[*] Samba version: -sV gave a range on {h.ip}, asking smb-os-discovery", file=sys.stderr)
            text = nmap.smb_os_discovery(h.ip, ",".join(str(s.port) for s in smbs))
        ver = nmap.samba_version(text)
        if ver:
            print(f"[i] {h.ip} Samba {ver} (smb-os-discovery)", file=sys.stderr)
            for s in smbs:
                s.notes.append(f"version {ver} from nmap smb-os-discovery; -sV only gave '{s.version}'")
                s.version = ver

    if a.nxc:
        from .discovery import nxc as nxc_out
        got = nxc_out.apply(result.hosts, open(a.nxc, errors="replace").read())
        print(f"[*] nxc: {got} VULNERABLE verdict(s) read from {a.nxc}", file=sys.stderr)
    services = result.all_services
    print(f"[*] {len(result.hosts)} host(s), {len(services)} open service(s)", file=sys.stderr)
    if not services and not a.xml:
        asked = f"port {ports}" if ports else "any port"
        print(f"[!] nothing open on {asked}. Check the port numbers, then the target: nmap reports a host as "
              f"down when it ignores ping, so try  nmap -Pn -p {ports or '-'} {a.target}", file=sys.stderr)

    # stage 1b — evidence nmap already collected (-sC): page title, generator
    from .fingerprint import apps as _apps
    for s_ in services:
        _apps.from_nmap_scripts(s_)
        _apps.from_extrainfo(s_)
    for ov in a.apps:
        port, _, what = ov.partition("=")
        toks = what.split()
        import re as _re
        ver = toks.pop() if len(toks) > 1 and _re.match(r"\d", toks[-1]) else ""
        for s_ in services:
            if port.strip().isdigit() and s_.port == int(port):
                _apps.add_app(s_, " ".join(toks), ver, "operator --app")

    T["samba"] = _time.time() - t0
    t0 = _time.time()
    # stage 2 — active fingerprint
    if not a.no_fp and policy.allows("active_fingerprint"):
        webs = [s for s in services if web.is_web(s)]
        if webs:
            print(f"[*] fingerprinting {len(webs)} web service(s)", file=sys.stderr)
            with _status(f"fingerprinting {len(webs)} web service(s)"), ThreadPoolExecutor(max_workers=a.workers) as pool:
                list(pool.map(web.fingerprint, webs))
            sources.append("active-fingerprint")

    # operator overrides: the version you read off the box beats the banner
    for line in apply_overrides(services, a.overrides):
        print(line, file=sys.stderr)

    T["fingerprint"] = _time.time() - t0
    t0 = _time.time()
    # stage 3 — intelligence
    print(f"[*] correlating CVEs/exploits via NVD+KEV+Exploit-DB"
          f"{' (offline cache)' if a.offline else ''}", file=sys.stderr)
    from .protocols import registry
    engine.share_versions(services)
    # services are independent: look them up side by side. NVD stays inside
    # its rate limit (core/http throttles per host under a lock); searchsploit
    # and cache reads are what this saves time on.
    import threading as _threading
    done_n, lock = [0], _threading.Lock()
    with _status("correlating") as st:
        def one(svc):
            engine.enrich_service(svc, offline=a.offline, include_not_applicable=a.show_all)
            recommend.for_service(svc)
            svc.enum_steps = registry.build_steps(svc, has_creds=a.deep_enum, lab=(a.profile == "lab"))
            with lock:
                done_n[0] += 1
                if st:
                    st.update(f"correlating {done_n[0]}/{len(services)} services · last: {svc.host_ip} "
                              f"{svc.port}/{svc.proto} {(svc.product or svc.name)[:30]}")
        with ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
            list(pool.map(one, services))
    for src in ("NVD", "CISA-KEV", "Exploit-DB"):
        sources.append(src)
    T["correlate"] = _time.time() - t0

    # optional lab-only stage — actively test default creds (wraps changeme)
    if a.creds_test:
        if a.profile != "lab":
            print("[!] --creds-test is LAB ONLY — re-run with --profile lab", file=sys.stderr)
        else:
            from .intelligence import creds
            webs = [s for s in services if web.is_web(s) and s.default_creds]
            print(f"[!] LAB MODE — actively testing default creds on {len(webs)} web login(s) "
                  f"via changeme", file=sys.stderr)
            for s in webs:
                s.creds_tested = creds.test_login(f"{'https' if web.is_tls(s) else 'http'}://{s.host_ip}:{s.port}")
            sources.append("creds-test")

    result.sources_used = list(dict.fromkeys(sources))
    result.finished = _now()

    # stage 4 — report
    out = _render(result, policy, a, terminal, reports)
    if a.html is not None:
        _save_html(result, reports, a.html)
    if a.output and out is not None:
        open(a.output, "w").write(out)
        print(f"[+] report written to {a.output}", file=sys.stderr)
    # debug timer: where the minutes went, one line on stderr
    total = _time.time() - t_run
    fmt = lambda x: f"{int(x) // 60}:{int(x) % 60:02d}" if x >= 60 else f"{x:.0f}s"
    parts = [f"{k} {fmt(v)}" for k, v in T.items() if v >= 0.5]
    print(f"[t] {' · '.join(parts)} · total {fmt(total)}", file=sys.stderr)
    return 0


def _save_html(result, reports, path: str = "") -> str:
    """Write the HTML report as a page and open it in the browser when there
    is a display to open it on. Returns the path."""
    import re as _re
    import shutil
    import subprocess
    first = result.hosts[0].ip if result.hosts else "scan"
    path = path or f"searchmap-{_re.sub(r'[^A-Za-z0-9_.-]', '_', first)}.html"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(reports.html_report(result))
    full = os.path.abspath(path)
    opened = False
    if os.environ.get("DISPLAY") and shutil.which("xdg-open") and sys.stderr.isatty():
        try:
            subprocess.Popen(["xdg-open", full], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
            opened = True
        except OSError:
            pass
    print(f"[+] HTML report: {full}" + ("   (opened in your browser)" if opened else f"   open it:  xdg-open {full}"),
          file=sys.stderr)
    return full


def _render(result, policy, a, terminal, reports):
    if a.format == "terminal":
        terminal.render(result, policy, show_all=a.show_all, no_color=a.no_color,
                        verbose=a.verbose)
        return None
    out = {"json": reports.json_report, "markdown": reports.markdown_report,
           "html": reports.html_report, "atlas": reports.atlas_report}[a.format](result)
    if not a.output:
        if a.format == "html" and sys.stdout.isatty():
            # a page of markup in the terminal helps nobody: save it as a file
            if a.html is None:
                _save_html(result, reports)
        else:
            print(out)
    return out


# ---------------------------------------------------------------- cve ---------
def cmd_cve(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="searchmap cve", description="look up a single CVE")
    p.add_argument("cve_id")
    p.add_argument("--offline", action="store_true")
    a = p.parse_args(argv)
    from .intelligence import nvd, cisa, exploitdb
    cve = nvd.fetch_one(a.cve_id.upper(), offline=a.offline)
    if not cve:
        print(f"[!] {a.cve_id}: not found (or offline with no cache)")
        return 1
    met = nvd.metric(cve)
    kev, kdate = nvd.kev_inline(cve)
    if not kev and cisa.is_kev(a.cve_id.upper()):
        kev = True
    print(f"\n{a.cve_id.upper()}   {cve.get('published','')[:10]}")
    print("=" * 66)
    print(nvd.description(cve))
    print(f"\nCVSS: {met['score']} {met['severity']} ({met['version']})  {met['vector']}")
    print(f"CISA KEV: {'YES — actively exploited' + (' ('+kdate+')' if kdate else '') if kev else 'no'}")
    if nvd.cwes(cve):
        print(f"CWE: {', '.join(nvd.cwes(cve))}")
    from .core.models import classify_impact
    print(f"Impact: {classify_impact(nvd.cwes(cve), met['vector'], nvd.description(cve))}"
          f"  (what you get if it fires - from CWE + CVSS vector)")
    print("\nAffected (configurations):")
    seen = set()
    for m, op, node in nvd.iter_cpe_matches(cve):
        if not m.get("vulnerable"):
            continue
        b = {k: v for k, v in m.items() if "version" in k}
        line = f"  {m['criteria']}  {b if b else ''}".rstrip()
        if line not in seen:
            seen.add(line)
            print(line)
    exs = exploitdb.by_cve(a.cve_id.upper())
    print(f"\nPublic exploits (Exploit-DB): {len(exs) or 'none found locally'}")
    for x in exs[:8]:
        print(f"  EDB-{x.edb_id}  {x.title}")
        print(f"    inspect: searchsploit -x {x.edb_id}   copy: searchsploit -m {x.edb_id}")
    from .intelligence import msf
    mods = msf.by_cve(a.cve_id.upper())
    if mods:
        print("Metasploit modules (lookup only):")
        for m in mods[:6]:
            print(f"  {m.path}  - {m.title}")
    exploit_refs = [r for r in nvd.references(cve) if any("exploit" in t.lower() for t in r["tags"])]
    if exploit_refs:
        print("PoC / exploit references (NVD):")
        for url in list(dict.fromkeys(r["url"] for r in exploit_refs))[:8]:
            print(f"  {url}")
    print(f"\nNVD: https://nvd.nist.gov/vuln/detail/{a.cve_id.upper()}")
    return 0


# ------------------------------------------------------------- research -------
def cmd_research(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="searchmap research", description="ad-hoc product CVE research")
    p.add_argument("query", help='e.g. "Apache httpd 2.4.49" or "OpenSSH 7.2p2"')
    p.add_argument("--offline", action="store_true")
    p.add_argument("--all", dest="show_all", action="store_true")
    a = p.parse_args(argv)
    from .intelligence import engine, cisa
    import re
    m = re.search(r"\d[\w.]*$", a.query.strip())
    version = m.group(0) if m else ""
    product = a.query[:m.start()].strip() if m else a.query.strip()
    findings, cpe = engine.discover_cves(product, version, offline=a.offline,
                                         include_not_applicable=a.show_all)
    print(f"\nquery: product={product!r} version={version!r}")
    print(f"resolved CPE: {cpe.to_string() if cpe else 'UNRESOLVED (no CVE lookup possible)'}")
    if not cpe:
        print("  try a more specific product name, or `searchmap cve <id>` directly")
        return 1
    likely = [f for f in findings if f.confidence.value in ("CONFIRMED", "PROBABLE")]
    print(f"{len(likely)} likely applicable CVE(s):\n")
    for f in findings[:20]:
        kev = " KEV" if f.kev else ""
        exs = f" [{len(f.exploits)} exploit]" if f.exploits else ""
        print(f"  [{f.confidence.value:9}] {f.cve_id}  CVSS {f.cvss_score} "
              f"{kev}{exs}")
        print(f"             {f.evidence[0] if f.evidence else ''}")
    return 0


# -------------------------------------------------------------- doctor --------
def cmd_doctor(argv: list[str]) -> int:
    from .doctor import run_doctor
    return run_doctor(argv)


# ------------------------------------------------------------ update-db -------
def cmd_update(argv: list[str]) -> int:
    from .intelligence import cisa
    from .core import cache
    print("[*] refreshing CISA KEV catalogue ...")
    try:
        info = cisa.update()
        print(f"[+] CISA KEV: {info['count']} entries (catalog {info['version']}, {info['bytes']} bytes)")
    except Exception as ex:
        print(f"[!] KEV update failed: {ex}")
    from .intelligence import creds
    print("[*] refreshing default-creds fallback (DefaultCreds cheat-sheet) ...")
    try:
        info = creds.update()
        print(f"[+] default creds: {info['rows']} creds across {info['vendors']} vendors ({info['bytes']} bytes)")
    except Exception as ex:
        print(f"[!] default-creds update failed: {ex}")
    import shutil
    import subprocess
    if shutil.which("creds"):
        try:
            subprocess.run(["creds", "update"], capture_output=True, timeout=120)
            print("[+] creds CLI database refreshed (creds update)")
        except (subprocess.SubprocessError, OSError) as ex:
            print(f"[!] creds update failed: {ex}")
    st = cache.stats()
    print(f"[*] intel cache: {st['entries']} entries, {st['bytes']//1024} KiB at {st['dir']}")
    print("[i] NVD is queried on demand and cached per-item; searchsploit DB: run `searchsploit -u`")
    return 0


# --------------------------------------------------------------- creds --------
def cmd_creds(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="searchmap creds",
                                description="default creds for a product (curated table, then the DefaultCreds db)")
    p.add_argument("keyword", nargs="+", help="product or vendor, matched as a substring")
    p.add_argument("-e", "--export", nargs="?", const=".", metavar="DIR",
                   help="write <kw>-userpass.txt (hydra -C), <kw>-users.txt, <kw>-passwords.txt (default: .)")
    a = p.parse_args(argv)
    from rich.console import Console
    from rich.table import Table
    from .intelligence import creds
    from .reporting.terminal import _fmt_cred
    kw = " ".join(a.keyword)
    rows = creds.search(kw)
    c = Console()
    if not rows:
        where = creds.feed_location() or "no DefaultCreds db (run: searchmap update-db)"
        c.print(f"[-] no default creds for '{kw}'  [dim]· searched curated + {where}[/]")
        return 1
    t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    for col in ("source", "product", "creds"):
        t.add_column(col)
    for src, prod, cred in rows:
        t.add_row(f"[green]{src}[/]" if src == "curated" else f"[dim]{src}[/]", prod, _fmt_cred(cred))
    c.print(t)
    c.print(f"[dim]{len(rows)} rows · fallback db: {creds.feed_location() or 'absent'}[/]")
    if a.export:
        for path in creds.export(rows, kw, a.export):
            c.print(f"[+] {path}")
    return 0


# -------------------------------------------------------------- report --------
def cmd_report(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="searchmap report", description="re-render a saved JSON scan")
    p.add_argument("input", help="a scan JSON produced by --format json")
    p.add_argument("--format", choices=["markdown", "html", "json", "atlas"], default="html")
    p.add_argument("-o", "--output")
    a = p.parse_args(argv)
    import json
    from .reporting import reports, serialize
    result = serialize.from_dict(json.load(open(a.input)))
    out = {"markdown": reports.markdown_report, "html": reports.html_report,
           "json": reports.json_report, "atlas": reports.atlas_report}[a.format](result)
    if a.output:
        open(a.output, "w").write(out)
        print(f"[+] written to {a.output}")
    elif a.format == "html" and sys.stdout.isatty():
        _save_html(result, reports)
    else:
        print(out)
    return 0


SUBCOMMANDS = {"cve": cmd_cve, "research": cmd_research, "doctor": cmd_doctor,
               "update-db": cmd_update, "report": cmd_report, "creds": cmd_creds}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-V", "--version"):
        print(f"searchmap {__version__}")
        return 0
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__)
        from .reporting import terminal
        terminal.print_key()
        return 0
    if argv and argv[0] in SUBCOMMANDS:
        return SUBCOMMANDS[argv[0]](argv[1:])
    return cmd_scan(argv)


if __name__ == "__main__":
    sys.exit(main())
