"""searchmap command-line interface.

    searchmap <target>                 scan (exam profile, default)
    searchmap <target> --cve           + nmap vuln NSE
    searchmap <target> --deep-enum     + credentialed enum suggestions
    searchmap <target> --profile lab   enable lab-only engines
    searchmap <target> --no-udp        skip the default UDP 161 SNMP check
    searchmap <target> --no-web-enum   skip the default web brute force (ffuf vhosts + feroxbuster)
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


def apply_overrides(services, overrides: list[str], hits: set | None = None) -> list[str]:
    """--set PORT=PRODUCT VERSION (or IP:PORT=...). The trailing token is the
    version when it starts with a digit. Marks the service so the report says
    the identity came from the operator, and clears any stale CPE. With
    *hits* (one host at a time), an override that matched is added to it and
    misses are not logged: the caller reports what matched no host at the end."""
    import re
    log = []
    for ov in overrides:
        where, _, what = ov.partition("=")
        what = what.strip()
        ip, _, port = where.strip().rpartition(":")
        if not port.isdigit() or not what:
            if hits is None:
                log.append(f"[!] --set {ov!r} ignored: use PORT=PRODUCT VERSION")
            continue
        toks = what.split()
        version = toks.pop() if len(toks) > 1 and re.match(r"\d", toks[-1]) else ""
        product = " ".join(toks)
        matched = [s for s in services if s.port == int(port) and (not ip or s.host_ip == ip)]
        if not matched and hits is None:
            log.append(f"[!] --set {ov!r}: no open port {port} in this scan")
        if matched and hits is not None:
            hits.add(ov)
        for s in matched:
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
    p.add_argument("--no-web-enum", action="store_true",
                   help="skip the web brute force that runs by default on every open web port (ffuf subdomains "
                        "of any name the port gives away, feroxbuster one level of common.txt, each hit "
                        "fingerprinted); saves a few minutes per web port")
    p.add_argument("--web-enum", action="store_true", help=argparse.SUPPRESS)   # the default since 2026-12-20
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
    from .reporting import reports, terminal

    policy = Policy(a.profile)
    result = ScanResult(profile=a.profile, started=_now(), tool_version=__version__)
    T: dict = {}
    t_run = time.time()
    if a.creds_test and a.profile != "lab":
        print("[!] --creds-test is LAB ONLY — re-run with --profile lab", file=sys.stderr)
    # The terminal report is printed one host at a time, each as soon as it
    # is analysed: on a live scan the fast hosts are readable while the slow
    # one is still being version-scanned. Other formats are written at the end.
    stream = a.format == "terminal"
    run = _Run(a, policy, result, terminal.make_console(a.no_color) if stream else None, terminal)
    # VulnCheck KEV (needs VULNCHECK_API_TOKEN): refreshed at most daily, then offline lookups
    from .intelligence import vulncheck as _vc
    _vc_line = _vc.ensure(offline=a.offline)
    if _vc_line:
        print(f"[i] {_vc_line}", file=sys.stderr)
    # Wappalyzer fingerprints: fetched on first online run, refreshed weekly
    from .fingerprint import wappalyzer as _wap
    _wap_line = _wap.ensure(offline=a.offline)
    if _wap_line:
        print(f"[i] {_wap_line}", file=sys.stderr)
    result.sources_used = run.planned_sources()
    if a.nxc:
        run.nxc_text = open(a.nxc, errors="replace").read()

    # stage 1 — discovery; stages 1c-3 run per host as each one comes in
    if a.xml:
        print(f"[*] ingesting {a.xml}", file=sys.stderr)
        with _status("analysing") as st:
            run.st = st
            for h in nmap.ingest(a.xml):
                run.submit(h)
            run.wait()
        T["analysis"] = time.time() - t_run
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
            run.st = st
            prog = run.progress if st else None
            note = run.say if st else None
            if ports or a.single_pass:
                nmap.run(targets, xml, full=not a.top, top=a.top, cve=use_cve, ports=ports, quiet=not a.verbose,
                         progress=prog, note=note)
                T["nmap"] = time.time() - t_run
                for h in nmap.ingest(xml):
                    run.submit(h)
            else:
                run.ordered = False          # print each host the moment it is ready
                nmap.run_two_phase(targets, xml, cve=use_cve, top=a.top, quiet=not a.verbose,
                                   progress=prog, note=note, workers=a.workers, timings=T, quick=a.quick,
                                   on_host=lambda ip, path: [run.submit(h) for h in nmap.ingest(path)])
            run.scan_done()
            t_tail = time.time()
            run.wait()
            # the analysis that the scan could not hide: what came after the last -sV
            T["after scan"] = time.time() - t_tail
        print(f"[i] nmap XML: {xml}", file=sys.stderr)

    result.hosts.sort(key=lambda h: _ip_key(h.ip))
    result.sources_used = run.used_sources()
    for line in apply_overrides([], [ov for ov in a.overrides if ov not in run.hits]):
        print(line, file=sys.stderr)
    if a.nxc:
        print(f"[*] nxc: {run.nxc_n} VULNERABLE verdict(s) read from {a.nxc}", file=sys.stderr)
    services = result.all_services
    print(f"[*] {len(result.hosts)} host(s), {len(services)} open service(s)", file=sys.stderr)
    if not services and not a.xml:
        asked = f"port {ports}" if ports else "any port"
        print(f"[!] nothing open on {asked}. Check the port numbers, then the target: nmap reports a host as "
              f"down when it ignores ping, so try  nmap -Pn -p {ports or '-'} {a.target}", file=sys.stderr)
    result.finished = _now()

    # stage 4 — report
    if stream:
        run.finish()
        out = None
    else:
        out = _render(result, policy, a, terminal, reports)
    if a.html is not None:
        _save_html(result, reports, a.html)
    if a.output and out is not None:
        open(a.output, "w").write(out)
        print(f"[+] report written to {a.output}", file=sys.stderr)
    # debug timer: where the minutes went, one line on stderr
    total = time.time() - t_run
    fmt = lambda x: f"{int(x) // 60}:{int(x) % 60:02d}" if x >= 60 else f"{x:.0f}s"
    parts = [f"{k} {fmt(v)}" for k, v in T.items() if v >= 0.5] + [f"total {fmt(total)}"]
    print(f"[t] {' · '.join(parts)}", file=sys.stderr)
    return 1 if run.failed else 0


def _ip_key(ip: str):
    import ipaddress
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


class _Run:
    """One scan's analysis, host by host. Each host goes through stages 1c-3
    (SNMP, Samba version, nmap script evidence, web fingerprint, operator
    overrides, CVEs/exploits/creds) as soon as its nmap results are in, on a
    small pool so hosts overlap; services share one pool so the box is not
    swamped with searchsploit processes. One lock keeps the status line, the
    log lines and the printed report sections from landing inside each other."""

    def __init__(self, a, policy, result, console, terminal):
        import threading
        self.a, self.policy, self.result, self.c, self.terminal = a, policy, result, console, terminal
        self.st = None
        self.ordered = True             # --xml / single pass: print in scan order
        self.lock = threading.RLock()
        self.scan_msg, self.work = "", {}
        self.used: set = set()
        self.hits: set = set()
        self.nxc_text, self.nxc_n = "", 0
        self.failed: list = []
        self.headed = self.announced = False
        self.futs: list = []
        self.hosts_pool = ThreadPoolExecutor(max_workers=max(1, min(4, a.workers)))
        self.svc_pool = ThreadPoolExecutor(max_workers=max(1, a.workers))
        self.snmp = not a.no_udp and policy.allows("snmp_probe")
        self.ipmi = not a.no_udp and policy.allows("ipmi_probe")
        self.fp = not a.no_fp and policy.allows("active_fingerprint")
        self.web_enum = self.fp and not getattr(a, "no_web_enum", False) and policy.allows("web_enum")

    # -- what the report says it used --------------------------------------
    def _sources(self, snmp: bool, fp: bool) -> list[str]:
        out = ["nmap-xml" if self.a.xml else "nmap"]
        out += ["snmp-check"] if snmp else []
        out += ["active-fingerprint"] if fp else []
        from .intelligence import grype
        out += ["NVD", "CISA-KEV", "Exploit-DB"] + (["Grype"] if grype.available() else [])
        out += ["creds-test"] if "creds-test" in self.used else []
        return out

    def planned_sources(self) -> list[str]:
        return self._sources(self.snmp, self.fp)

    def used_sources(self) -> list[str]:
        return self._sources("snmp-check" in self.used, "active-fingerprint" in self.used)

    # -- the status line and log lines -------------------------------------
    def _show(self) -> None:
        if not self.st:
            return
        parts = [self.scan_msg] if self.scan_msg else []
        if self.work:
            parts.append("analysing " + ", ".join(f"{ip} ({w})" for ip, w in sorted(self.work.items())))
        self.st.update(" · ".join(parts) or "analysing")

    def progress(self, msg: str) -> None:
        with self.lock:
            self.scan_msg = msg
            self._show()

    def scan_done(self) -> None:
        self.progress("")

    def doing(self, ip: str, what: str | None) -> None:
        with self.lock:
            if what:
                self.work[ip] = what
            else:
                self.work.pop(ip, None)
            self._show()

    def say(self, line: str) -> None:
        with self.lock:
            if self.st:
                self.st.console.print(_note_text(line), highlight=False)
            else:
                print(line, file=sys.stderr)

    # -- hosts in, sections out --------------------------------------------
    def submit(self, h) -> None:
        with self.lock:
            if not self.announced:
                self.announced = True
                when = "each host as its scan finishes" if not self.ordered else "host by host"
                self.say(f"[*] analysing {when}: CVEs/exploits via NVD+KEV+Exploit-DB"
                         f"{' (offline cache)' if self.a.offline else ''}, default creds")
            self.result.hosts.append(h)
            self.futs.append((h, self.hosts_pool.submit(self._one, h)))

    def _one(self, h) -> None:
        try:
            _analyse_host(h, self)
        except Exception as e:
            import traceback
            self.failed.append(h.ip)
            with self.lock:
                self.say(f"[!] {h.ip}: analysis failed - {type(e).__name__}: {e}")
                traceback.print_exc()
            return
        finally:
            self.doing(h.ip, None)
        if not self.ordered:
            self.section(h)

    def wait(self) -> None:
        for h, fut in self.futs:
            fut.result()
            if self.ordered and h.ip not in self.failed:
                self.section(h)
        self.hosts_pool.shutdown()
        self.svc_pool.shutdown()

    def _print(self, draw) -> None:
        """Print to stdout with the spinner stopped: it would otherwise redraw
        inside the table, and while it runs stdout is routed to stderr."""
        with self.lock:
            if self.st:
                self.st.stop()
            try:
                if not self.headed:
                    self.headed = True
                    self.terminal.header(self.c, self.result, self.policy)
                draw()
                sys.stdout.flush()
            finally:
                if self.st:
                    self.st.start()

    def section(self, h) -> None:
        if self.c is None:
            return
        self._print(lambda: self.terminal.host_section(self.c, h, self.policy, verbose=self.a.verbose))

    def finish(self) -> None:
        """The attack surface across every host, after the last section."""
        if self.c is None:
            return
        self.st = None
        self._print(lambda: self.terminal.summary(self.c, self.result, verbose=self.a.verbose))


def _analyse_host(h, run: _Run) -> None:
    """Stages 1c-3 for one host, in the order the whole-scan pipeline ran them."""
    from .discovery import nmap, ntlm
    from .fingerprint import apps as _apps, web
    from .intelligence import distro, engine
    from .protocols import registry
    from .recommendations import recommend
    a, policy = run.a, run.policy
    t0, took = time.time(), {}

    def lap(name):
        nonlocal t0
        took[name] = took.get(name, 0) + time.time() - t0
        t0 = time.time()

    # stage 1c — UDP 161: the TCP scan never sees SNMP, so check it by default
    if run.snmp and not any(s.proto == "udp" and s.port == 161 for s in h.services):
        from .discovery import snmp
        run.doing(h.ip, "SNMP")
        state, descr = snmp.probe(h.ip)
        run.say(f"[i] {h.ip} udp/161 SNMP 'public': {state}" + (f" - {descr[:70]}" if descr else ""))
        svc = snmp.to_service(h.ip, state, descr)
        if svc:
            h.services.append(svc)
            if state == "open":
                # the process list is where lab boxes keep their hints
                procs = snmp.walk_processes(h.ip)
                if procs:
                    from .discovery import loot as _loot
                    from .fingerprint import evidence as _evidence
                    notable = snmp.notable_processes(procs)
                    svc.notes.append(f"SNMP lists {len(procs)} processes (hrSWRun)" +
                                     (": " + " · ".join(n[:60] for n in notable[:8]) if notable else ""))
                    _evidence.mine(svc, "\n".join(procs), "SNMP process list")
                    h._proc_brands = snmp.brands_from_processes(procs)
                    for ln in notable:
                        if re.search(r"/home/|/opt/|/srv/|/tmp/|C:\\\\Users", ln):
                            h.loot.append({"where": f"snmp://{h.ip} hrSWRun", "kind": "process path", "note": ln[:120]})
                    for u in _loot.users_from_text("\n".join(procs)):
                        h.users.setdefault(u, "SNMP process list")
                    run.say(f"[i] {h.ip} SNMP process list: {len(procs)} processes, {len(notable)} notable")
        run.used.add("snmp-check")
    lap("snmp")
    # stage 1c' — UDP 623: a BMC answers an RMCP ping and leaks its hashes
    if run.ipmi and not any(s.proto == "udp" and s.port == 623 for s in h.services):
        from .discovery import ipmi
        run.doing(h.ip, "IPMI")
        svc = ipmi.to_service(h.ip, ipmi.probe(h.ip))
        if svc:
            run.say(f"[i] {h.ip} udp/623 IPMI answered the RMCP ping")
            h.services.append(svc)
        run.used.add("ipmi-check")
    lap("ipmi")
    # stage 1d — Samba that -sV only ranged ("3.X - 4.X"): smb-os-discovery
    # (safe) names the exact version; a saved scan may already carry it
    smbs = [s for s in h.services if nmap.samba_range(s)]
    if smbs:
        text = next((s.scripts.get("smb-os-discovery", "") for s in h.services if s.scripts.get("smb-os-discovery")), "")
        if not text and not a.no_fp and policy.allows("nmap_service_scan"):
            run.doing(h.ip, "Samba version")
            run.say(f"[*] Samba version: -sV gave a range on {h.ip}, asking smb-os-discovery")
            text = nmap.smb_os_discovery(h.ip, ",".join(str(s.port) for s in smbs))
        ver = nmap.samba_version(text)
        if ver:
            run.say(f"[i] {h.ip} Samba {ver} (smb-os-discovery)")
            for s in smbs:
                s.notes.append(f"version {ver} from nmap smb-os-discovery; -sV only gave '{s.version}'")
                s.version = ver
    lap("samba")
    # stage 1e — the Windows build and names from any NTLM answer the version
    # pass collected (SMB2, RDP, WinRM, MSSQL, mail): -sV alone never names it
    line = ntlm.apply(h)
    if line:
        run.say(f"[i] {h.ip} {line}")
    if run.nxc_text:
        from .discovery import nxc as nxc_out
        got = nxc_out.apply([h], run.nxc_text)
        with run.lock:
            run.nxc_n += got
    services = list(h.services)

    # stage 1b — evidence nmap already collected (-sC): page title, generator
    for s_ in services:
        _apps.from_nmap_scripts(s_)
        _apps.from_extrainfo(s_)
        _apps.from_reply(s_)
    for ov in a.apps:
        port, _, what = ov.partition("=")
        toks = what.split()
        ver = toks.pop() if len(toks) > 1 and re.match(r"\d", toks[-1]) else ""
        for s_ in services:
            if port.strip().isdigit() and s_.port == int(port):
                _apps.add_app(s_, " ".join(toks), ver, "operator --app")

    # stage 2 — active fingerprint. First, a port nmap only named from its
    # port table gets one GET: if it answers HTTP it is a web port too
    if run.fp:
        maybe = [s for s in services if not web.is_web(s) and s.proto == "tcp" and not s.product and s.state == "open"]
        if maybe:
            run.doing(h.ip, f"HTTP check on {len(maybe)} unnamed")
            was = {s.port: (s.name or "unknown") for s in maybe}
            for s_, hit in zip(maybe, run.svc_pool.map(web.probe_http, maybe)):
                if hit:
                    run.say(f"[i] {h.ip}:{s_.port} answers HTTP (nmap called it '{was[s_.port]}')")
        webs = [s for s in services if web.is_web(s)]
        if webs:
            run.doing(h.ip, f"fingerprinting {len(webs)} web")
            list(run.svc_pool.map(web.fingerprint, webs))
            run.used.add("active-fingerprint")
        if webs and run.web_enum:
            from .discovery import webenum
            run.doing(h.ip, f"brute-forcing {len(webs)} web")
            for s_, lines in zip(webs, run.svc_pool.map(webenum.enumerate_port, webs)):
                for ln in lines:
                    run.say(f"[i] {h.ip}:{s_.port} found {ln}")
            run.used.add("web-enum")
        elif webs:
            # the landing page named nothing: say what would look further
            for s_ in webs:
                if not s_.apps and (s_.fingerprints or s_.scripts.get("http-title")):
                    hint = ("nothing on the landing page names an app: rerun without --no-web-enum, or "
                            f"feroxbuster -u {web._url(s_)} -w /usr/share/seclists/Discovery/Web-Content/"
                            "raft-medium-directories.txt")
                    if hint not in s_.notes:
                        s_.notes.append(hint)
    # software the process list named (SNMP hrSWRun) that no port's page did:
    # Desktop Central behind an Apache that answers 503. Judged by name against
    # Exploit-DB / NVD; attached to the web ports that name only their server,
    # else to the SNMP port that saw it.
    brands = getattr(h, "_proc_brands", [])
    # what a port already names (Elasticsearch on 9200) needs no second home
    named = {w for s_ in h.services for n_ in [s_.product or ""] + [x["product"] for x in s_.apps]
             for w in re.findall(r"[a-z0-9]+", n_.lower()) if len(w) >= 4}
    brands = [b for b in brands if not set(re.findall(r"[a-z0-9]+", b.lower())) <= named]
    if brands:
        from .fingerprint import evidence as _evidence
        from .fingerprint import apps as _apps
        _server = re.compile(r"(?i)^(?:apache(?: httpd)?|httpd|nginx|microsoft (?:iis|httpapi)(?: httpd)?|iis|"
                             r"lighttpd|https?|http|jetty|apache tomcat(?:/coyote)?(?: jsp engine)?|tomcat|node\.js|"
                             r"gunicorn|werkzeug|uvicorn|golang net/http|indy httpd)\s*[\d.]*$")
        generic = [s_ for s_ in h.services if web.is_web(s_) and not s_.apps and _server.match(s_.product or "")]
        # the ports that answer with an error page (503 while the app is down)
        # are where a product nobody could fingerprint lives; take those alone
        # when there are any
        errs = [s_ for s_ in generic if re.search(r"^\s*(?:5\d\d|40[03])\b|service unavailable|bad request|forbidden",
                                                  (s_.scripts.get("http-title", "") or "").lower())]
        generic = errs or generic
        targets = generic or [s_ for s_ in h.services if s_.port == 161 and s_.proto == "udp"]
        kept = []
        for t in targets[:4]:
            kept = _evidence.mine_names(t, brands, "seen running in the SNMP process list", offline=a.offline) or kept
            if kept and t is targets[0]:
                t.notes.append("runs on this host per SNMP hrSWRun, port not confirmed: " + ", ".join(kept))
        if kept:
            run.say(f"[i] {h.ip} SNMP process list names software: {', '.join(kept)}")
    lap("web")

    # stage 2b — loot a scan can reach without a password: robots-named files,
    # directory listings, HTML comments, anonymous FTP, null-session SMB
    if run.fp and policy.allows("anon_listing"):
        from .discovery import loot as _loot
        run.doing(h.ip, "loot")
        for s_ in services:
            if web.is_web(s_) and getattr(s_, "_pages", None) is not None:
                vh = next((f.get("host") for f in s_.fingerprints if f.get("source") == "vhost"), "")
                _loot.http_loot(h, s_, lambda p, s_=s_, vh=vh: web.fetch(s_, p, vh)[:3], s_._pages,
                                getattr(s_, "_robots", ""), web._url(s_))
        for s_ in services:
            if (s_.name or "").lower() == "ftp" and s_.proto == "tcp":
                before = len(h.loot)
                if _loot.ftp_anon(h, h.ip, s_.port):
                    s_.notes.append("anonymous FTP login works; what it holds is in the LOOT section"
                                    if len(h.loot) > before else
                                    "anonymous FTP login works but lists nothing worth reading (empty, or only plain files)")
        if any(s_.port == 445 and s_.proto == "tcp" for s_ in services):
            _loot.smb_null(h, h.ip)
        if h.loot or h.users:
            run.say(f"[i] {h.ip} loot: {len(h.loot)} item(s), users seen: {', '.join(sorted(h.users)[:8]) or 'none'}")
        run.used.add("loot")
    lap("loot")

    # operator overrides: the version you read off the box beats the banner
    for line in apply_overrides(services, a.overrides, hits=run.hits):
        run.say(line)

    # stage 3 — intelligence. Services are independent: look them up side by
    # side. NVD stays inside its rate limit (core/http throttles per host
    # under a lock); searchsploit and cache reads are what this saves time on.
    engine.share_versions(services)
    # a version the banner hides (Dovecot, Postfix, Samba over SMB2), guessed
    # from the distro release the host's other banners name; marked as a guess
    for line in distro.infer(services):
        run.say(f"[i] {h.ip} {line}")
    n = [0]

    def one(svc):
        engine.enrich_service(svc, offline=a.offline, include_not_applicable=a.show_all)
        recommend.for_service(svc)
        svc.enum_steps = registry.build_steps(svc, has_creds=a.deep_enum, lab=(a.profile == "lab"))
        with run.lock:
            n[0] += 1
            run.doing(h.ip, f"correlating {n[0]}/{len(services)}")
    run.doing(h.ip, f"correlating 0/{len(services)}")
    list(run.svc_pool.map(one, services))
    lap("correlate")

    # stage 3b — existence checks: one browse-class request per top candidate
    # (is the manager there, does OPTIONS allow PUT, is AJP open) so a row the
    # host can answer for ranks on that answer, not on inference
    if run.fp:
        from .correlation import checks
        run.doing(h.ip, "existence checks")
        n_marked = checks.run_host(services, get=lambda url, method="GET": web._http_get(url, method=method, timeout=checks.TIMEOUT))
        if n_marked:
            marks = [f for s in services for f in s.findings if f.check]
            run.say(f"[i] {h.ip} existence checks: " + ", ".join(
                f"{f.cve_id} {f.check}" for f in marks[:6]) + (f" (+{len(marks) - 6} more)" if len(marks) > 6 else ""))
            for f in marks:
                if f.check_evidence and f.check_evidence not in f.evidence:
                    f.evidence.insert(0, ("checked: " if f.check == "present" else "checked, absent: " if f.check == "absent"
                                          else "checked, behind a login: ") + f.check_evidence)
        run.used.add("existence-checks")
        lap("checks")
    # stage 3c' — lab profile: one try of the documented default login per database
    if policy.allows("default_logins"):
        from .discovery import logins
        from .intelligence import creds as _creds
        for s_ in services:
            hits = logins.for_service(s_)
            notes = [x for x in hits if x.startswith("BLOCKED:")]
            hits = [x for x in hits if not x.startswith("BLOCKED:")]
            for n_ in notes:
                s_.notes.append(n_[len("BLOCKED: "):])
                run.say(f"[!] {h.ip}:{s_.port} {n_}")
            if hits:
                s_.creds_tested = hits + s_.creds_tested
                run.say(f"[i] {h.ip}:{s_.port} default login works: {hits[0]}")
        if not a.creds_test:
            webs = [s_ for s_ in services if web.is_web(s_) and s_.default_creds and s_.default_creds_source != _creds.GENERIC_SOURCE]
            for s_ in webs[:6]:
                run.doing(h.ip, f"changeme {s_.port}")
                got = _creds.test_login(f"{'https' if web.is_tls(s_) else 'http'}://{s_.host_ip}:{s_.port}")
                if got:
                    s_.creds_tested = got + s_.creds_tested
                    run.say(f"[i] {h.ip}:{s_.port} changeme: {got[0][:80]}")
        lap("default logins")

    # stage 3c — lab profile: Metasploit check methods on what is still open
    if policy.allows("msf_check"):
        from .correlation import msfcheck
        if msfcheck.available():
            run.doing(h.ip, "msf check methods")
            done = msfcheck.run_host(services)
            if done:
                run.say(f"[i] {h.ip} msf check: " + ", ".join(f"{c} {v}" for c, v, _ in done[:6])
                        + (f" (+{len(done) - 6} more)" if len(done) > 6 else ""))
                for f in (f for s in services for f in s.findings if f.check_evidence.startswith("msf check")):
                    if f.check_evidence not in f.evidence:
                        f.evidence.insert(0, f.check_evidence)
            run.used.add("msf-check")
            lap("msf check")

    # optional lab-only stage — actively test default creds (wraps changeme)
    if a.creds_test and a.profile == "lab":
        from .intelligence import creds
        webs = [s for s in services if web.is_web(s) and s.default_creds]
        if webs:
            run.say(f"[!] LAB MODE — actively testing default creds on {len(webs)} web login(s) on {h.ip} "
                    f"via changeme")
            run.doing(h.ip, "testing creds")
            for s in webs:
                s.creds_tested = creds.test_login(f"{'https' if web.is_tls(s) else 'http'}://{s.host_ip}:{s.port}")
        run.used.add("creds-test")
        lap("creds test")

    fmt = " · ".join(f"{k} {v:.0f}s" for k, v in took.items() if v >= 0.5)
    run.say(f"[✓] {h.ip:<16} analysed: {len(services)} service(s){' · ' + fmt if fmt else ''}")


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
    from .intelligence import vulncheck
    if vulncheck.token():
        print("[*] refreshing VulnCheck KEV ...")
        try:
            info = vulncheck.update()
            print(f"[+] VulnCheck KEV: {info['count']} CVEs, {info['with_exploits']} with exploit links")
        except Exception as ex:
            print(f"[!] VulnCheck KEV update failed: {ex}")
    from .intelligence import grype
    if grype.binary():
        print("[*] refreshing Grype's vulnerability database (grype db update) ...")
        try:
            print(f"[+] Grype: {grype.update()}")
        except Exception as ex:
            print(f"[!] Grype db update failed: {ex}")
    from .fingerprint import wappalyzer
    print("[*] refreshing Wappalyzer fingerprints (enthec/webappanalyzer) ...")
    try:
        info = wappalyzer.update()
        print(f"[+] Wappalyzer: {info['kept']} server-side technologies of {info['count']} ({info['bytes']} bytes)")
    except Exception as ex:
        print(f"[!] Wappalyzer update failed: {ex}")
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
    try:
        return cmd_scan(argv)
    except KeyboardInterrupt:
        # nmap got the Ctrl-C too and has stopped. Hosts still being analysed
        # would hold the exit for up to a minute and then print over the
        # prompt, so leave at once.
        sys.stdout.flush()
        print("\n[!] interrupted", file=sys.stderr, flush=True)
        os._exit(130)


if __name__ == "__main__":
    sys.exit(main())
