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
                out.setdefault(ref.upper(), []).append(
                    (mod.get("fullname", ""), mod.get("name", ""), int(mod.get("rank") or 0)))
    return out


# A port this many modules target by default is a generic port (80, 443, 445):
# the list says nothing about what is listening, so it is not offered.
CROWDED = 15


@lru_cache(maxsize=1)
def _by_port(index: str = INDEX) -> dict:
    out: dict[int, list[dict]] = {}
    try:
        data = json.load(open(index, encoding="utf-8"))
    except (OSError, ValueError):
        return out
    for mod in data.values():
        if mod.get("type") not in ("exploit", "auxiliary") or not mod.get("rport"):
            continue
        if (mod.get("fullname") or "").startswith("auxiliary/dos/"):
            continue
        try:
            port = int(mod["rport"])
        except (TypeError, ValueError):
            continue
        out.setdefault(port, []).append({
            "module": mod.get("fullname", ""), "name": mod.get("name", ""),
            "cves": [r.upper() for r in (mod.get("references") or [])
                     if isinstance(r, str) and r.upper().startswith("CVE-")]})
    return out


def by_port(port: int) -> list[dict]:
    """Modules whose DEFAULT target port is this one. The framework's index is
    maintained upstream and updated with the package, so this is a port ->
    known-exploit database nobody here has to keep by hand. Empty for crowded
    generic ports."""
    # Well-known ports (<1024) carry standard protocols that many products
    # implement; a module that defaults to 110 or 139 targets one old product,
    # not "whatever speaks POP3". Registered ports usually mean one application.
    if int(port) < 1024:
        return []
    mods = _by_port().get(int(port), [])
    if not mods or len(mods) > CROWDED:
        return []
    return sorted(mods, key=lambda m: (not m["module"].startswith("exploit"), m["module"]))


def available() -> bool:
    return os.path.exists(INDEX)


def by_cve(cve_id: str) -> list[ExploitRef]:
    mods = sorted(_by_cve().get(cve_id.upper(), []), key=lambda m: (not m[0].startswith("exploit"), -m[2], m[0]))
    # the framework's own reliability rank: 600 excellent, 500 great, 400 good...
    return [ExploitRef(title=name or full, source="Metasploit", path=full, cves=[cve_id.upper()],
                       is_metasploit=True, verified=rank >= 600) for full, name, rank in mods]
