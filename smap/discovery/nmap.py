"""Service discovery: run nmap -sV, or ingest an existing -oX file.

XML is parsed with defusedxml (untrusted input: an nmap XML may come from
anywhere). CVE strings found in NSE script output (``--cve`` / vulners) are
harvested so they can be cross-referenced with the intelligence engine.
"""
from __future__ import annotations
import re
import shutil
import os
import subprocess
from typing import Iterable

from defusedxml import ElementTree as ET

from ..core.models import Host, Service
from . import servicefp

TOP_PORTS = 4000
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def available() -> bool:
    return shutil.which("nmap") is not None


_STATS = re.compile(r"Stats: ([\d:]+) elapsed; (\d+) hosts? completed \((\d+) up\), (\d+) undergoing (.+)")
_TIMING = re.compile(r"^(.+?) Timing: About ([\d.]+)% done(?:; ETC: (\S+) \(([\d:]+) remaining\))?")


_OPEN = re.compile(r"Discovered open port (\d+)/(tcp|udp) on (\S+)")
_DONE = re.compile(r"Completed (.+?) against (\S+) in ([\d.]+)s(?: \((\d+) hosts? left\))?")


def event_line(line: str) -> str | None:
    """A line worth keeping on screen from nmap -v: an open port as it is
    found, or a host finishing a phase (which shows who is holding the rest)."""
    m = _OPEN.search(line)
    if m:
        return f"[+] {m.group(3):<16} {m.group(1)}/{m.group(2)} open"
    m = _DONE.search(line)
    if m and m.group(1) in ("SYN Stealth Scan", "Connect Scan", "Service scan"):
        what = "port sweep" if "Scan" in m.group(1) and m.group(1) != "Service scan" else "service scan"
        left = f" · {m.group(4)} host(s) left" if m.group(4) else ""
        return f"[✓] {m.group(2):<16} {what} done in {float(m.group(3)):.0f}s{left}"
    return None


def progress_line(state: dict, line: str) -> str | None:
    """Fold one line of nmap's --stats-every output into *state* and return
    the progress text to show, or None if the line says nothing new."""
    m = _STATS.search(line)
    if m:
        state.update(elapsed=m.group(1), done=int(m.group(2)), up=int(m.group(3)),
                     busy=int(m.group(4)), phase=m.group(5).strip())
        return _progress_text(state)
    m = _TIMING.search(line.strip())
    if m:
        state.update(phase=m.group(1), pct=float(m.group(2)), etc=m.group(3) or "", left=m.group(4) or "")
        return _progress_text(state)
    return None


def _progress_text(st: dict) -> str:
    bits = [f"nmap: {st.get('phase', 'scanning')}"]
    if "pct" in st:
        bits.append(f"{st['pct']:.0f}%")
    if st.get("left"):
        bits.append(f"nmap guesses {st['left']} left")
    if st.get("up"):
        bits.append(f"{st['up']} host(s) up, {st.get('busy', 0)} still scanning")
    if st.get("t0"):
        import time
        e = int(time.time() - st["t0"])
        bits.append(f"{e // 60}:{e % 60:02d} elapsed")
    elif st.get("elapsed"):
        bits.append(f"{st['elapsed']} elapsed")
    return " · ".join(bits)


NSE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nse")

# Scripts that run alongside -sV, each only on the ports it is for, none with
# a login. They fill in what -sV leaves out:
#   rpcinfo           names the RPC programs behind 111's high ports
#   *-ntlm-info       the Windows build and names, from the NTLM challenge
#                     (RDP, IIS sites with Windows auth, MSSQL, SMTP, IMAP,
#                     POP3, telnet)
#   smap-smb-ntlm-info  the same over SMB2/3 (smb-os-discovery needs SMB1,
#                     which current Windows has turned off)
#   smap-winrm-ntlm-info  the same from WinRM (5985/5986), which only answers
#                     a POST in the Negotiate scheme, so http-ntlm-info gets nothing
#   smap-irc-version  signs on as an IRC client and reads the server version
#                     (-sV names UnrealIRCd but not 3.2.8.1, the backdoored one)
VERSION_SCRIPTS = ["rpcinfo", "rdp-ntlm-info", "http-ntlm-info", "ms-sql-ntlm-info", "smtp-ntlm-info",
                   "imap-ntlm-info", "pop3-ntlm-info", "telnet-ntlm-info",
                   os.path.join(NSE_DIR, "smap-smb-ntlm-info.nse"),
                   os.path.join(NSE_DIR, "smap-winrm-ntlm-info.nse"),
                   os.path.join(NSE_DIR, "smap-irc-version.nse"),
                   # a safe, single-handshake test on TLS ports: Heartbleed is a
                   # library bug no banner shows (Valentine's Apache 2.2.22)
                   "ssl-heartbleed",
                   # safe info scripts that ask a service for its own version
                   # or contents where -sV stops short (trick 5, 2026-12-20)
                   "redis-info", "memcached-info", "couchdb-stats", "ajp-headers",
                   "rsync-list-modules", "nfs-showmount", "ldap-rootdse",
                   os.path.join(NSE_DIR, "smap-memcached-version.nse")]


def version_scripts(cve: bool = False) -> list[str]:
    """The --script arguments for a version pass (plus nmap's vuln and
    vulners scripts with --cve)."""
    names = (["vuln", "vulners"] if cve else []) + VERSION_SCRIPTS
    return ["--script", ",".join(names)]


def run(targets: Iterable[str], xml_out: str, *, full: bool = False,
        cve: bool = False, timeout: int = 1800, extra: list[str] | None = None,
        ports: str | None = None, quiet: bool = False,
        top: int | None = None, progress=None, note=None) -> str:
    cmd = ["nmap", "--open", "-sV", "-T4", "-oX", xml_out]
    if ports:
        cmd += ["-p", ports]
    elif top:
        cmd += ["--top-ports", str(top)]
    else:
        # Default is every port. Top 1000 and then top 4000 both missed
        # 4505/4506 on a real box; a missed port is a missed finding.
        cmd += ["-p-"]
    cmd += version_scripts(cve)
    cmd += (extra or [])
    cmd += list(targets)
    # quiet: suppress nmap's own stdout/stderr (incl. the SF-Port fingerprint
    # wall) — we parse the XML anyway. -v restores it.
    sink = subprocess.DEVNULL if quiet else None
    if quiet and progress:
        # read nmap's own progress lines instead of throwing stdout away
        _run_with_progress(cmd[:1] + ["-v", "--stats-every", "5s"] + cmd[1:], timeout, progress, note)
        return xml_out
    try:
        subprocess.run(cmd, timeout=timeout, check=False, stdout=sink, stderr=sink)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        pass
    return xml_out


def run_two_phase(targets: Iterable[str], xml_out: str, *, cve: bool = False, top: int | None = None,
                  timeout: int = 1800, rate: int = 0, workers: int = 4, quiet: bool = True,
                  progress=None, note=None, timings: dict | None = None, quick: bool = False,
                  on_host=None) -> str:
    """Port sweep (-p-, nmap's adaptive -T4 timing) over the live hosts, then -sV on each
    live host's open ports only, hosts in parallel: a slow host delays only
    itself. Writes one merged nmap XML to *xml_out*, like run(). *on_host(ip,
    xml)* is called as each host's -sV finishes, from that host's thread, so
    its results can be used while the others are still being scanned."""
    import tempfile
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    import xml.etree.ElementTree as StdET
    targets = list(targets)
    work = tempfile.mkdtemp(prefix="searchmap_2p_")
    # phase 0: which hosts are up, said at once. The sweep would use the same
    # discovery anyway, so scanning only these loses nothing; a single target
    # that ignores discovery (no ping on lab boxes) is swept with -Pn instead.
    if progress:
        progress("nmap: host discovery")
    t_disc = time.time()
    ping = os.path.join(work, "ping.xml")
    try:
        subprocess.run(["nmap", "-sn", "-n", "-T4", "-oX", ping] + targets, timeout=300, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        pass
    up = [h.ip for h in ingest(ping)]
    if timings is not None:
        timings["discovery"] = time.time() - t_disc
    single = len(targets) == 1 and not re.search(r"[-/,*]", targets[0])
    if up:
        if note:
            note(f"[*] {len(up)} host(s) up: {', '.join(up)}")
        sweep_targets = up
    elif single:
        if note:
            note(f"[!] {targets[0]} did not answer host discovery (ping blocked?): sweeping it anyway with -Pn")
        sweep_targets = targets
    else:
        if note:
            note("[!] no host answered discovery")
        sweep_targets = []
    # One combined sweep. Measured over the VPN on .153/.155, 3 runs each:
    # combined 82-88s, one nmap per host in parallel 88-95s, same ports. The
    # slow host is slow on its own; it does not hold the others back.
    t_sweep = time.time()
    sweep = os.path.join(work, "sweep.xml")
    cmd = ["nmap", "--open", "-T4", "-n", "-Pn", "-oX", sweep] + (["--min-rate", str(rate)] if rate else [])
    cmd += (["--top-ports", str(top)] if top else ["-p-"]) + sweep_targets
    if not sweep_targets:
        cmd = []
    if cmd and quiet and progress:
        _run_with_progress(cmd[:1] + ["-v", "--stats-every", "5s"] + cmd[1:], timeout, progress, note)
    elif cmd:
        try:
            subprocess.run(cmd, timeout=timeout, check=False,
                           stdout=subprocess.DEVNULL if quiet else None, stderr=subprocess.DEVNULL if quiet else None)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            pass
    if timings is not None:
        timings["sweep"] = time.time() - t_sweep
    found = {h.ip: sorted({s.port for s in h.services if s.proto == "tcp"}) for h in ingest(sweep)} if cmd else {}
    found = {ip: ports for ip, ports in found.items() if ports}
    done = [0]
    running: dict = {}
    import threading
    stop = threading.Event()
    t_start = time.time()

    def tick():
        while not stop.wait(1):
            if progress and running:
                slow = ", ".join(f"{ip} ({int(time.time() - t)}s)" for ip, t in sorted(running.items()))
                e = int(time.time() - t_start)
                progress(f"nmap: version scan · {done[0]}/{len(found)} host(s) done · still on {slow} · "
                         f"{e // 60}:{e % 60:02d} elapsed")
    threading.Thread(target=tick, daemon=True).start()

    def versions(ip: str) -> str:
        out = os.path.join(work, f"sv-{ip.replace(':', '_')}.xml")
        # rpcinfo always (names RPC programs from 111 in one query). Intensity
        # 5 only with --quick: it halves -sV time (MS2 143->76s, MS3 175->76s,
        # lab 165->78s, 177->91s) but on MS3 lost Java RMI on 1617 (the JMX
        # way in) and GlassFish admin on 4848; rarity-7 probes are skipped
        c = ["nmap", "-sV", "-T4", "-n", "-Pn", "-p", ",".join(map(str, found[ip])), "-oX", out]
        if quick:
            c[2:2] = ["--version-intensity", "5"]
        c += version_scripts(cve)
        t0 = time.time()
        running[ip] = t0
        try:
            subprocess.run(c + [ip], timeout=timeout, check=False,
                           stdout=subprocess.DEVNULL if quiet else None, stderr=subprocess.DEVNULL if quiet else None)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            pass
        done[0] += 1
        running.pop(ip, None)
        finished = _xml_complete(out)
        if note:
            note(f"[✓] {ip:<16} version scan done in {time.time() - t0:.0f}s ({len(found[ip])} port(s))"
                 if finished else
                 f"[!] {ip:<16} version scan stopped after {time.time() - t0:.0f}s (timeout or Ctrl-C): "
                 f"its {len(found[ip])} port(s) are left out")
        if progress:
            progress(f"nmap: version scan · {done[0]}/{len(found)} host(s) done")
        if on_host and finished:
            try:
                on_host(ip, out)
            except Exception as e:      # the scan of the other hosts goes on
                if note:
                    note(f"[!] {ip}: could not hand over its results ({e})")
        return out

    if progress:
        progress(f"nmap: version scan on {len(found)} host(s), {sum(map(len, found.values()))} port(s)")
    t_ver = time.time()
    try:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(found) or 1))) as pool:
            outs = list(pool.map(versions, list(found)))
    finally:
        stop.set()
    if timings is not None:
        timings["version"] = time.time() - t_ver
    # merge: one nmaprun document holding every host, so --xml reuse still works
    merged = None
    for path in outs:
        try:
            root = ET.parse(path).getroot()
        except Exception:
            continue
        if merged is None:
            merged = root
        else:
            for h in root.findall("host"):
                merged.append(h)
    if merged is None:
        merged = StdET.Element("nmaprun")
    StdET.ElementTree(merged).write(xml_out, encoding="unicode")
    return xml_out


# nmap info scripts that ask the service its own version ('Version: 5.0.9'
# from Redis INFO): read when -sV named the product but not the version
_SCRIPT_VERSION = {
    "redis-info": r"^\s*Version:\s*(\d+\.\d+[\w.-]*)",
    "memcached-info": r"^\s*Version:\s*(\d+\.\d+[\w.-]*)",
    "mongodb-info": r"\bversion\s*=\s*(\d+\.\d+[\w.-]*)",
    "cassandra-info": r"Release version:\s*(\d+\.\d+[\w.-]*)",
    "couchdb-stats": r"Version:\s*(\d+\.\d+[\w.-]*)",
    "mysql-info": r"^\s*Version:\s*(\d+\.\d+[\w.-]*)",
    "amqp-info": r"^\s*version:\s*(\d+\.\d+[\w.-]*)",
    "docker-version": r"^\s*Version:\s*(\d+\.\d+[\w.-]*)",
    "epmd-info": r"(\d+\.\d+[\w.-]*)",
}


def script_version(svc) -> None:
    if svc.version:
        return
    for sid, rx in _SCRIPT_VERSION.items():
        m = re.search(rx, svc.scripts.get(sid, ""), re.M | re.I)
        if m:
            svc.version = m.group(1)
            svc.notes.append(f"version {svc.version} from nmap {sid} (-sV named no version)")
            return


def _xml_complete(path: str) -> bool:
    """nmap writes the closing </nmaprun> only when the scan ran to the end;
    a killed or timed-out scan leaves the file cut short."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 256))
            return b"</nmaprun>" in fh.read()
    except OSError:
        return False


def _run_with_progress(cmd: list[str], timeout: int, progress, note=None) -> None:
    import threading
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    import time
    state: dict = {"t0": time.time()}
    stop = threading.Event()

    def tick():                    # keep the clock moving between nmap's stats lines
        while not stop.wait(1):
            progress(_progress_text(state))
    threading.Thread(target=tick, daemon=True).start()
    try:
        for line in proc.stdout:
            ev = event_line(line) if note else None
            if ev:
                note(ev)
            msg = progress_line(state, line)
            if msg:
                progress(msg)
        proc.wait()
    except KeyboardInterrupt:
        proc.kill()
    finally:
        stop.set()
        timer.cancel()


_SAMBA_VER = re.compile(r"Samba (\d+\.\d+(?:\.\d+)?[\w.~+-]*)")


def samba_range(svc) -> bool:
    """-sV gave Samba a range ('3.X - 4.X'), not a version: every CVE for it is
    then a guess, and the real one (usermap_script on 3.0.20) sinks."""
    return "samba" in (svc.product or "").lower() and not re.match(r"^\d+\.\d+\.\d+", svc.version or "")


def samba_version(text: str) -> str:
    m = _SAMBA_VER.search(text or "")
    return m.group(1) if m else ""


def smb_os_discovery(ip: str, ports: str = "139,445", timeout: int = 120) -> str:
    """nmap's smb-os-discovery (default/discovery/safe) for one host: its
    output text, which names the exact Samba version."""
    import tempfile
    fd, xml = tempfile.mkstemp(prefix="searchmap_smb_", suffix=".xml")
    os.close(fd)
    try:
        subprocess.run(["nmap", "-Pn", "-n", "-p", ports, "--script", "smb-os-discovery", "-oX", xml, ip],
                       timeout=timeout, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for h in ingest(xml):
            for s in h.services:
                if s.scripts.get("smb-os-discovery"):
                    return s.scripts["smb-os-discovery"]
    except (subprocess.TimeoutExpired, OSError):
        pass
    finally:
        os.unlink(xml)
    return ""


_RPCINFO = re.compile(r"^\s*(\d{6})\s+([\d,]+)\s+(\d+)/(tcp|udp)\s+(\S+)", re.M)


def apply_rpcinfo(host: Host) -> None:
    """rpcinfo (on 111) maps RPC programs to ports: name the ports -sV left
    as plain 'rpcbind' (nfs on 2049, mountd, nlockmgr, status on high ports)."""
    text = next((s.scripts.get("rpcinfo", "") for s in host.services if s.scripts.get("rpcinfo")), "")
    if not text:
        return
    by_port = {}
    for prog, vers, port, proto, name in _RPCINFO.findall(text):
        v = sorted(int(x) for x in vers.split(",") if x)
        by_port.setdefault((int(port), proto), (name, prog, f"{v[0]}-{v[-1]}" if len(v) > 1 else str(v[0])))
    for s in host.services:
        hit = by_port.get((s.port, s.proto))
        if hit and s.port != 111 and s.name in ("rpcbind", "", "unknown"):
            s.name, s.version, s.extrainfo = hit[0], hit[2], f"RPC #{hit[1]}"


def ingest(path: str) -> list[Host]:
    import sys
    try:
        root = ET.parse(path).getroot()
    except FileNotFoundError:
        print(f"[!] scan file not found: {path}", file=sys.stderr)
        return []
    except ET.ParseError as e:
        print(f"[!] nmap XML at {path} is malformed ({e}).", file=sys.stderr)
        print("    Likely a concurrent scan writing the same file, or an interrupted scan. "
              "Re-run (each run now uses its own file), or pass a clean --xml.", file=sys.stderr)
        return []
    except Exception as e:
        print(f"[!] could not read {path}: {e}", file=sys.stderr)
        return []
    hosts: list[Host] = []
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") == "down":
            continue
        ip = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr", "")
                break
        if not ip:
            continue
        host = Host(ip=ip)
        hn = h.find("./hostnames/hostname")
        if hn is not None:
            host.hostname = hn.get("name", "")
        osmatch = h.find("./os/osmatch")
        if osmatch is not None:
            host.os = osmatch.get("name", "")
        for p in h.findall("./ports/port"):
            state = p.find("state")
            st = state.get("state") if state is not None else None
            # SNMP rarely answers nmap's probe without a valid community
            # string, so on UDP 161 "no reply" is still worth a community check.
            maybe_snmp = st == "open|filtered" and p.get("protocol") == "udp" and p.get("portid") == "161"
            if st != "open" and not maybe_snmp:
                continue
            s = p.find("service")
            svc = Service(
                port=int(p.get("portid", "0") or 0),
                proto=p.get("protocol", "tcp"),
                name=(s.get("name", "") if s is not None else ""),
                product=(s.get("product", "") if s is not None else ""),
                version=(s.get("version", "") if s is not None else ""),
                extrainfo=(s.get("extrainfo", "") if s is not None else ""),
                tunnel=(s.get("tunnel", "") if s is not None else ""),
                host_ip=ip,
                state=st,
                named_by=(s.get("method", "") if s is not None else ""),
            )
            if maybe_snmp:
                svc.name = svc.name or "snmp"
                svc.notes.append("UDP open|filtered: nmap got no reply, so not confirmed open. SNMP often "
                                 "stays silent without a valid community string: run onesixtyone below")
            if s is not None:
                for c in s.findall("cpe"):
                    if c.text:
                        svc.nmap_cpes.append(c.text)
                if s.get("servicefp") and not svc.product:
                    # nmap could not name it but kept what it said: often the name itself
                    svc.reply_probe, svc.reply = servicefp.best(s.get("servicefp"))
            cves: set[str] = set()
            for scr in p.findall("script"):
                cves.update(CVE_RE.findall(scr.get("output", "") or ""))
                if scr.get("id"):
                    svc.scripts[scr.get("id")] = (scr.get("output", "") or "").strip()
            if cves:
                svc.notes.append("nmap NSE flagged: " + ", ".join(sorted(cves)))
            script_version(svc)
            host.services.append(svc)
        # Host scripts (smb-vuln-*, smb-os-discovery) hang off the host, not a
        # port. Give them to the service they tested so they are read like
        # any other script: SMB scripts to 445/139, the rest to the first port.
        for scr in h.findall("./hostscript/script"):
            sid, out = scr.get("id") or "", (scr.get("output", "") or "").strip()
            if not sid or not host.services:
                continue
            smb = [s for s in host.services if s.port in (445, 139)]
            target = (smb if sid.startswith(("smb", "samba")) and smb else host.services)[0]
            target.scripts.setdefault(sid, out)
            found = sorted(set(CVE_RE.findall(out)))
            if found:
                target.notes.append("nmap NSE flagged: " + ", ".join(found))
        apply_rpcinfo(host)
        hosts.append(host)
    return hosts
