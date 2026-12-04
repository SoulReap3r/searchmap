"""Read saved NetExec (nxc) output for its vulnerability-check modules.

searchmap cannot see Windows SMB bugs in a banner. nxc's check modules test
for a handful of them and print VULNERABLE; this reads that verdict from a
saved output file (``nxc smb IP -u '' -p '' -M ms17-010 | tee nxc.txt``) and
hands it to the service as a tested result, the same way an nmap vuln script
is handled. Nothing is run here: the operator runs nxc.

The table is nxc's own module names and the CVE each one checks.
"""
from __future__ import annotations
import re

MODULE_CVES = {
    "ms17-010": ["CVE-2017-0144"],
    "zerologon": ["CVE-2020-1472"],
    "nopac": ["CVE-2021-42278", "CVE-2021-42287"],
    "printnightmare": ["CVE-2021-34527"],
    "smbghost": ["CVE-2020-0796"],
}
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_NEG = re.compile(r"not vulnerable|probably patched|attack failed", re.I)


def parse(text: str) -> dict[str, dict[str, str]]:
    """{ip: {module: the line that says vulnerable}}"""
    out: dict[str, dict[str, str]] = {}
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        first = line.split(None, 1)[0].lower() if line else ""
        if first not in MODULE_CVES or not re.search(r"vulnerable", line, re.I) or _NEG.search(line):
            continue
        ip = _IP.search(line)
        if ip:
            out.setdefault(ip.group(1), {})[first] = line
    return out


def apply(hosts: list, text: str) -> int:
    """Attach each verdict to the host's SMB service. Returns how many."""
    n = 0
    verdicts = parse(text)
    for h in hosts:
        smb = [s for s in h.services if s.port in (445, 139)] or h.services
        if not smb:
            continue
        for mod, line in verdicts.get(h.ip, {}).items():
            # 'likely'/'potentially' in nxc's own words stays a lead, not a tested yes
            state = "LIKELY VULNERABLE" if re.search(r"likely|potential", line, re.I) else "VULNERABLE"
            smb[0].scripts[f"nxc-{mod}"] = (f"State: {state}\nIDs: " + " ".join(MODULE_CVES[mod]) + f"\n{line}")
            n += 1
    return n
