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

TOP_PORTS = 4000
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def available() -> bool:
    return shutil.which("nmap") is not None


def run(targets: Iterable[str], xml_out: str, *, full: bool = False,
        cve: bool = False, timeout: int = 1800, extra: list[str] | None = None,
        ports: str | None = None, quiet: bool = False,
        top: int | None = None) -> str:
    cmd = ["nmap", "--open", "-sV", "-T4", "-oX", xml_out]
    if ports:
        cmd += ["-p", ports]
    elif top:
        cmd += ["--top-ports", str(top)]
    else:
        # Default is every port. Top 1000 and then top 4000 both missed
        # 4505/4506 on a real box; a missed port is a missed finding.
        cmd += ["-p-"]
    if cve:
        scripts = "vuln,vulners"
        cmd += ["--script", scripts]
    cmd += (extra or [])
    cmd += list(targets)
    # quiet: suppress nmap's own stdout/stderr (incl. the SF-Port fingerprint
    # wall) — we parse the XML anyway. -v restores it.
    sink = subprocess.DEVNULL if quiet else None
    try:
        subprocess.run(cmd, timeout=timeout, check=False, stdout=sink, stderr=sink)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        pass
    return xml_out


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
            )
            if maybe_snmp:
                svc.name = svc.name or "snmp"
                svc.notes.append("UDP open|filtered: nmap got no reply, so not confirmed open. SNMP often "
                                 "stays silent without a valid community string: run onesixtyone below")
            if s is not None:
                for c in s.findall("cpe"):
                    if c.text:
                        svc.nmap_cpes.append(c.text)
            cves: set[str] = set()
            for scr in p.findall("script"):
                cves.update(CVE_RE.findall(scr.get("output", "") or ""))
                if scr.get("id"):
                    svc.scripts[scr.get("id")] = (scr.get("output", "") or "").strip()
            if cves:
                svc.notes.append("nmap NSE flagged: " + ", ".join(sorted(cves)))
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
        hosts.append(host)
    return hosts
