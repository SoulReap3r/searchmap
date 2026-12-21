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
import re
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


# nmap's name for a well-known port whose Metasploit modules live in a
# directory of the protocol's own name: those modules attack the protocol
# (IPMI 2.0's RAKP hash leak), not one product that happens to use the port
PROTOCOL_DIRS = {"asf-rmcp": "ipmi", "ipmi": "ipmi", "snmp": "snmp", "tftp": "tftp", "ntp": "ntp"}


def by_port(port: int, name: str = "") -> list[dict]:
    """Modules whose DEFAULT target port is this one. The framework's index is
    maintained upstream and updated with the package, so this is a port ->
    known-exploit database nobody here has to keep by hand. Empty for crowded
    generic ports."""
    # Well-known ports (<1024) carry standard protocols that many products
    # implement; a module that defaults to 110 or 139 targets one old product,
    # not "whatever speaks POP3". Registered ports usually mean one application.
    # The exception is a protocol with modules of its own (PROTOCOL_DIRS).
    if int(port) < 1024:
        proto = PROTOCOL_DIRS.get((name or "").lower())
        if not proto:
            return []
        mods = [m for m in _by_port().get(int(port), []) if f"/{proto}/" in m["module"]]
        return sorted(mods, key=lambda m: (not m["module"].startswith("exploit"), m["module"]))
    mods = _by_port().get(int(port), [])
    if not mods or len(mods) > CROWDED:
        return []
    return sorted(mods, key=lambda m: (not m["module"].startswith("exploit"), m["module"]))


def _words(module: str) -> list[str]:
    """The words of a module's file name, in order: the framework names a
    module product first ('coldfusion_fckeditor', 'manageengine_desktop_
    central_upload'). Five letters or more, not a number."""
    base = (module or "").rsplit("/", 1)[-1]
    return [w for w in base.lower().split("_") if len(w) >= 5 and not w.isdigit()]


@lru_cache(maxsize=1)
def _exploits(index: str = INDEX) -> list[dict]:
    """Every exploit module, with the words of its file name."""
    try:
        data = json.load(open(index, encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for mod in data.values():
        if mod.get("type") != "exploit":
            continue
        full = mod.get("fullname", "")
        out.append({"module": full, "name": mod.get("name", ""),
                    "cves": [r.upper() for r in (mod.get("references") or [])
                             if isinstance(r, str) and r.upper().startswith("CVE-")],
                    "words": frozenset(_words(full))})
    return out


@lru_cache(maxsize=1)
def _word_count() -> dict:
    count: dict[str, int] = {}
    for m in _exploits():
        for w in m["words"]:
            count[w] = count.get(w, 0) + 1
    return count


# A file-name word this many exploit modules carry names a vendor ('adobe',
# 'microsoft', 'apache') or a verb ('upload', 'exec'), not one product
# ('coldfusion', 'consul', 'manageengine'). Measured on the index, 2026-12-20.
RARE = 30


def siblings(mods: list[dict]) -> list[dict]:
    """The modules that default to a port name the product the port is for:
    a file-name word two or more of them share, that leads at least one of
    those names, and that few modules in the whole framework carry, is that
    product ('coldfusion' on 8500: coldfusion_ckeditor_file_upload and
    adobe_coldfusion_rce_cve_2023_26360 default there, ColdFusion 8's
    FCKeditor upload defaults to 80). The framework's other exploit modules
    named for that word are leads for the port too; each carries 'implied':
    the word, so the evidence can say why it is here."""
    shared: dict[str, int] = {}
    leads: set[str] = set()
    for m in mods:
        if not m["module"].startswith("exploit/"):
            continue
        words = _words(m["module"])
        if words:
            leads.add(words[0])
        for w in set(words):
            shared[w] = shared.get(w, 0) + 1
    words = sorted(w for w, n in shared.items() if n >= 2 and w in leads and _word_count().get(w, 0) <= RARE)
    if not words:
        return []
    have = {m["module"] for m in mods}
    out = []
    for m in _exploits():
        if m["module"] in have or not m["cves"]:
            continue
        hit = next((w for w in words if w in m["words"]), None)
        if hit:
            out.append({"module": m["module"], "name": m["name"], "cves": m["cves"], "implied": hit})
    return sorted(out, key=lambda m: m["module"])


def available() -> bool:
    return os.path.exists(INDEX)


def by_cve(cve_id: str) -> list[ExploitRef]:
    mods = sorted(_by_cve().get(cve_id.upper(), []), key=lambda m: (not m[0].startswith("exploit"), -m[2], m[0]))
    # the framework's own reliability rank: 600 excellent, 500 great, 400 good...
    return [ExploitRef(title=name or full, source="Metasploit", path=full, cves=[cve_id.upper()],
                       is_metasploit=True, verified=rank >= 600) for full, name, rank in mods]
