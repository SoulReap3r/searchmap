"""The Windows build and names from an NTLM challenge.

Any Windows service that speaks NTLM hands out its OS build and its computer
and domain names before a login: SMB and WinRM (searchmap's smap-smb-ntlm-info and smap-winrm-ntlm-info),
RDP, MSSQL, SMTP, IMAP, POP3, telnet and IIS (nmap's *-ntlm-info scripts).
nmap -sV alone never names the build on current Windows: SMB1 is off, so
smb-os-discovery has nothing to read. The build says which Windows it is and
puts it in or out of the OS-wide bugs (EternalBlue on 7601, SMBGhost on 18362).
"""
from __future__ import annotations

import re

from ..core.models import Host

# scripts whose output carries "Product_Version: 10.0.17763" (rdp-ntlm-info's
# field names; smap-smb-ntlm-info uses the same ones)
NTLM_SCRIPTS = ("smap-smb-ntlm-info", "smap-winrm-ntlm-info", "rdp-ntlm-info", "http-ntlm-info", "ms-sql-ntlm-info",
                "smtp-ntlm-info", "imap-ntlm-info", "pop3-ntlm-info", "telnet-ntlm-info", "nntp-ntlm-info")

# NTLM's ProductBuild. Windows 10 2004..22H2 all answer 19041 and Windows 11
# 22H2/23H2 both answer 22621 (the later ones are enablement packages on the
# same base build), so those name the family, not one release.
_BUILDS = {
    2195: "Windows 2000", 2600: "Windows XP", 3790: "Windows Server 2003 / XP x64",
    6000: "Windows Vista", 6001: "Windows Vista SP1 / Server 2008", 6002: "Windows Vista SP2 / Server 2008 SP2",
    6003: "Windows Server 2008 SP2",
    7600: "Windows 7 / Server 2008 R2", 7601: "Windows 7 SP1 / Server 2008 R2 SP1",
    9200: "Windows 8 / Server 2012", 9600: "Windows 8.1 / Server 2012 R2",
    10240: "Windows 10 1507", 10586: "Windows 10 1511", 14393: "Windows 10 1607 / Server 2016",
    15063: "Windows 10 1703", 16299: "Windows 10 1709", 17134: "Windows 10 1803",
    17763: "Windows 10 1809 / Server 2019", 18362: "Windows 10 1903", 18363: "Windows 10 1909",
    19041: "Windows 10 2004-22H2", 20348: "Windows Server 2022", 22000: "Windows 11 21H2",
    22621: "Windows 11 22H2/23H2", 25398: "Windows Server 23H2", 26100: "Windows 11 24H2 / Server 2025",
    26200: "Windows 11 25H2",
}

_PV = re.compile(r"Product_Version:\s*(\d+)\.(\d+)\.(\d+)")
_FIELD = re.compile(r"^\s*(NetBIOS_Domain_Name|NetBIOS_Computer_Name|DNS_Domain_Name|DNS_Computer_Name|"
                    r"DNS_Tree_Name):\s*(\S+)", re.M)
# smb-os-discovery (SMB1): "OS: Windows Server 2008 R2 Standard 7601 Service Pack 1 (Windows ...)"
_SMB1_OS = re.compile(r"^\s*OS:\s*(Windows[^\n(]*?)\s*(?:\(|$)", re.M)


def windows_name(build: int, hint: str = "") -> str:
    """'Windows 7 SP1 / Server 2008 R2 SP1' for 7601; narrowed to the server
    or the client half when the host's other banners say which ('Windows
    Server 2008 R2 - 2012 microsoft-ds', an AD domain controller)."""
    name = _BUILDS.get(build, "")
    if not name:
        return f"Windows (build {build})"
    if " / " in name and hint:
        client, server = name.split(" / ", 1)
        server = server if server.startswith("Windows") else "Windows " + server
        if re.search(r"\bServer\b", hint):
            return server
        if re.search(r"\bWindows (?:XP|Vista|7|8|10|11)\b", hint) and not re.search(r"Server", hint):
            return client
    return name


def read(host: Host) -> dict:
    """{'build': (6, 1, 7601), 'source': script id, 'names': {...}} from the
    first NTLM answer on the host; {} when none names a real build. Samba
    answers NTLM with build 0: that is not a Windows build and is skipped."""
    names: dict = {}
    found = None
    for s in host.services:
        for sid in NTLM_SCRIPTS:
            out = s.scripts.get(sid, "")
            if not out:
                continue
            for k, v in _FIELD.findall(out):
                names.setdefault(k, v)
            m = _PV.search(out)
            if m and int(m.group(3)) > 0 and found is None:
                found = ((int(m.group(1)), int(m.group(2)), int(m.group(3))), f"{sid} on {s.port}")
    if found is None:
        for s in host.services:
            out = s.scripts.get("smb-os-discovery", "")
            m = _SMB1_OS.search(out)
            b = re.search(r"\b(\d{4,5})\b", m.group(1)) if m else None
            if b and int(b.group(1)) in _BUILDS:
                found = ((0, 0, int(b.group(1))), f"smb-os-discovery on {s.port}")
                break
    if found is None:
        return {"names": names} if names else {}
    return {"build": found[0], "source": found[1], "names": names}


def apply(host: Host) -> str:
    """Name the host's Windows build from its NTLM answers: the host's OS
    line, its hostname when nmap had none, and the SMB service's product so
    the OS-build leads (EternalBlue, SMBGhost) key off the real build rather
    than nmap's range ('Windows Server 2008 R2 - 2012'). Returns a one-line
    summary for the run log, or ''."""
    info = read(host)
    names = info.get("names", {})
    if not host.hostname:
        host.hostname = names.get("DNS_Computer_Name") or names.get("NetBIOS_Computer_Name") or ""
    if "build" not in info:
        return ""
    major, minor, build = info["build"]
    hint = " ".join(f"{s.product} {s.extrainfo}" for s in host.services)
    if any(s.port in (88, 389, 3268) for s in host.services) or names.get("DNS_Tree_Name"):
        hint += " Server"                       # a domain controller is a server
    name = windows_name(build, hint)
    ver = f"{major}.{minor}.{build}" if major else str(build)
    host.os = f"{name} (build {ver})"
    domain = names.get("DNS_Domain_Name") or names.get("NetBIOS_Domain_Name") or ""
    # the SMB service carries the OS-build leads: 445, or 139 when 445 is shut
    smb = [s for s in host.services if s.port == 445 or s.name == "microsoft-ds"] or \
          [s for s in host.services if s.port == 139 or s.name == "netbios-ssn"]
    for s in smb[:1]:
        prod = s.product or ""
        if prod and not re.match(r"(?:Microsoft )?Windows\b", prod):
            continue                                      # Samba, not Windows
        was = " ".join(x for x in (prod or s.name or "?", s.version) if x)
        s.product, s.version = f"Microsoft {name}", ver
        s.notes.insert(0, f"Windows build {ver} from {info['source']} (nmap said: {was})"
                          + (f"; domain {domain}" if domain else ""))
    return f"{name}, build {ver} ({info['source']})" + (f", domain {domain}" if domain else "")
