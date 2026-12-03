"""Metasploit module lookup - LOOKUP ONLY, nothing is run.

searchsploit covers Exploit-DB; many working exploits exist only as
Metasploit modules. The framework ships a metadata index
(db/modules_metadata_base.json) listing every module's references, so a CVE
can be mapped to its modules with one file read and no msfconsole.

A hit means "a module exists for this CVE". Whether you may USE Metasploit is
your call under the rules you are working to; the module source is also a
readable reference for a manual exploit.
"""
from __future__ import annotations
import json
import os
from functools import lru_cache

from ..core.models import ExploitRef

INDEX = "/usr/share/metasploit-framework/db/modules_metadata_base.json"


@lru_cache(maxsize=1)
def _by_cve(index: str = INDEX) -> dict:
    out: dict[str, list[tuple[str, str]]] = {}
    try:
        data = json.load(open(index, encoding="utf-8"))
    except (OSError, ValueError):
        return out
    for mod in data.values():
        if mod.get("type") not in ("exploit", "auxiliary"):
            continue
        for ref in mod.get("references") or []:
            if isinstance(ref, str) and ref.upper().startswith("CVE-"):
                out.setdefault(ref.upper(), []).append((mod.get("fullname", ""), mod.get("name", "")))
    return out


def available() -> bool:
    return os.path.exists(INDEX)


def by_cve(cve_id: str) -> list[ExploitRef]:
    mods = sorted(_by_cve().get(cve_id.upper(), []), key=lambda m: (not m[0].startswith("exploit"), m[0]))
    return [ExploitRef(title=name or full, source="Metasploit", path=full,
                       cves=[cve_id.upper()], is_metasploit=True) for full, name in mods]
