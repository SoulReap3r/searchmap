"""Windows knowledge: the host's build from its banners, which Windows products a build is, SMB banners that name an OS rather than a product."""
from __future__ import annotations
import re

from ..core.cpe import CPE
from ..core.models import Service
from . import nvd


_WIN_BANNER = re.compile(r"\bMicrosoft\b|Windows|\bIIS\b|HTTPAPI", re.I)      # "OpenSSH for_Windows_8.1"


_LINUX_BANNER = re.compile(r"\b(?:Linux|Ubuntu|Debian|CentOS|Red Hat|Fedora|SUSE|FreeBSD|OpenBSD)\b|\bel\d\b", re.I)


def mark_os_family(services: list) -> None:
    """Which OS a host runs, from its own banners: Windows if any service is
    a Microsoft one, Linux/Unix if any names a distro and none is Microsoft.
    Left empty when the banners do not say (a lone nginx)."""
    by_host: dict = {}
    for s in services:
        by_host.setdefault(s.host_ip, []).append(s)
    for svcs in by_host.values():
        text = [f"{s.product} {s.version} {s.extrainfo}" for s in svcs]
        fam = "windows" if any(_WIN_BANNER.search(t) for t in text) else \
              "linux" if any(_LINUX_BANNER.search(t) for t in text) else ""
        build = _host_build(svcs) if fam == "windows" else 0
        for s in svcs:
            s.os_family = fam
            s.os_build = build


def _host_build(svcs: list) -> int:
    """The host's Windows build: the SMB service's version after the NTLM
    answer named it ('10.0.19041'), or a build number in an SMB banner
    ('Windows 7 Professional 7601 Service Pack 1')."""
    for s in svcs:
        m = re.fullmatch(r"\d+\.\d+\.(\d{4,5})", s.version or "")
        if m and (s.port in (139, 445) or "windows" in (s.product or "").lower()):
            return int(m.group(1))
    for s in svcs:
        m = re.search(r"\b(2600|3790|600[012]|760[01]|9200|9600|1\d{4}|2\d{4})\b", f"{s.product} {s.version}")
        if m and s.port in (139, 445):
            return int(m.group(1))
    return 0


# NVD names each Windows release as its own product; a build belongs to one family
_WIN_FAMILY = [((2195, 2600, 3790), ("windows_2000", "windows_xp", "windows_server_2003")),
               ((6000, 6001, 6002), ("windows_vista", "windows_server_2008")),
               ((7600, 7601), ("windows_7", "windows_server_2008")),
               ((9200,), ("windows_8", "windows_server_2012", "windows_rt")),
               ((9600,), ("windows_8.1", "windows_server_2012", "windows_rt_8.1"))]


def _windows_products(build: int) -> tuple:
    for builds, prods in _WIN_FAMILY:
        if build in builds:
            return prods
    if build >= 10240:
        return ("windows_10", "windows_11", "windows_server_2016", "windows_server_2019", "windows_server_2022",
                "windows_server_2025", "windows_server_20h2", "windows_server_1", "windows_server_23h2")
    return ()


def _other_windows(cid: str, build: int, *, offline: bool) -> bool:
    """The CVE's NVD record lists Windows releases, and none is the host's:
    a lead for another Windows generation."""
    mine = _windows_products(build)
    if not mine:
        return False
    raw = nvd.fetch_one(cid, offline=offline)
    if not raw:
        return False
    wins = set()
    for m, _op, _node in nvd.iter_cpe_matches(raw):
        try:
            c = CPE.parse(m.get("criteria", ""))
        except ValueError:
            continue
        if m.get("vulnerable") and c.part == "o" and c.vendor == "microsoft" and c.product.startswith("windows"):
            wins.add(c.product)
    return bool(wins) and not any(w.startswith(p) for w in wins for p in mine)


# Windows SMB banners ("Windows 7 Professional 7601 Service Pack 1 microsoft-ds")
# name an OS, not a product: NVD's free-text match turned them into a Sharp
# printer driver and Symantec Veritas. The build number is what Microsoft's
# bulletins key on, so it maps straight to the remote SMB bugs for that build.
_SMB_CHECK = {
    "CVE-2017-0144": "nmap -p445 --script smb-vuln-ms17-010 {ip}   (safe check)",
    "CVE-2008-4250": "msfconsole -q -x 'use exploit/windows/smb/ms08_067_netapi; set RHOSTS {ip}; check; exit'"
                     "   (nmap's smb-vuln-ms08-067 can crash the host; msf counts as your one Metasploit target)",
    "CVE-2009-3103": "nmap -p445 --script smb-protocols {ip}   (needs SMB 2.02 on; nmap's smb-vuln-cve2009-3103 crashes the host)",
    "CVE-2020-0796": "nxc smb {ip} -M smbghost",
}


_SMB_BUILDS = [
    ({2195, 2600, 3790}, "2000 / XP / Server 2003", ["CVE-2008-4250", "CVE-2017-0144"]),
    ({6000, 6001, 6002}, "Vista / Server 2008", ["CVE-2009-3103", "CVE-2017-0144"]),
    ({7600, 7601}, "7 / Server 2008 R2", ["CVE-2017-0144"]),
    ({9200, 9600}, "8 / 8.1 / Server 2012", ["CVE-2017-0144"]),
    ({10240, 10586, 14393}, "10 (1507-1607) / Server 2016", ["CVE-2017-0144"]),
    ({18362, 18363}, "10 1903 / 1909", ["CVE-2020-0796"]),
]


_SMB_NAMES = [(re.compile(r"\b(?:XP|2000|2003)\b", re.I), 2600), (re.compile(r"\bVista\b|\b2008(?! R2)\b", re.I), 6001),
              (re.compile(r"\bWindows 7\b|2008 R2", re.I), 7601)]


def windows_smb_banner(svc: Service) -> bool:
    return (svc.port in (139, 445) or svc.name in ("microsoft-ds", "netbios-ssn")) and \
        bool(re.match(r"(?:Microsoft )?Windows\b", svc.product or ""))


# nmap labels for Windows plumbing name the OS, not a product: NVD's free-text
# match gave "Microsoft Windows RPC" a 2007 CVE. No version, no product: no CVEs.
_WINDOWS_PLUMBING = re.compile(r"^Microsoft Windows (?:RPC|RPC over HTTP|netbios-ssn|Kerberos|Active Directory LDAP)\b")
