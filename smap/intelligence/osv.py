"""Distro backports read from the package revision a banner gives away.

"OpenSSH 8.9p1 Ubuntu 3ubuntu0.10" is not just upstream 8.9p1: it is the
Ubuntu 22.04 package 1:8.9p1-3ubuntu0.10, and Ubuntu backports security
fixes into such revisions without changing the upstream number. NVD matches
the upstream number, so a fixed CVE (regreSSHion, CVE-2024-6387, fixed in
3ubuntu0.10) still looks applicable.

OSV.dev (Ubuntu's and Debian's own advisories) answers which CVEs affect a
package version in a release. Only positive evidence is used: the CVEs OSV
lists for the release's first package (1:8.9p1-3) and no longer lists for
the installed revision were fixed between the two. A CVE OSV never listed
(Debian leaves out the ones it calls minor) is left alone, and an empty or
failed answer changes nothing.

Queries carry the package name, release and version, nothing about the
target. Cached for a week; --offline uses the cache only.
"""
from __future__ import annotations

import os
import re
from typing import Optional

from ..core import cache, http

API = "https://api.osv.dev/v1/query"
TTL = 7 * 24 * 3600
MODE = os.environ.get("SMAP_OSV", "on")          # "off" for measurement

# nmap product -> (source package, epoch, how the version field reads)
_PKGS = [
    (re.compile(r"^OpenSSH$", re.I), "openssh", "1:",
     re.compile(r"^(\d[\w.]*) (Ubuntu|Debian) (\S+)$")),
]


def _lts(rel: str) -> bool:
    y, _, m = rel.partition(".")
    return m == "04" and y.isdigit() and int(y) % 2 == 0


def _ubuntu_releases(pkg: str, upstream: str) -> list[str]:
    from .distro import table
    rels = [r for r, pkgs in table().get("ubuntu", {}).items() if upstream in pkgs.get(pkg, [])]
    lts = [r for r in rels if _lts(r)]
    return lts or rels


def package(svc) -> Optional[dict]:
    """{name, installed, base, releases: [[ecosystem, ...], ...]} or None."""
    for rx, name, epoch, ver_rx in _PKGS:
        if not rx.match(svc.product or ""):
            continue
        m = ver_rx.match((svc.version or "").strip())
        if not m:
            return None
        up, fam, rev = m.groups()
        if "ubuntu" in rev:
            fam = "Ubuntu"                       # 12.04 says 'Debian 5ubuntu1.10'
        installed = f"{epoch}{up}-{rev}"
        if fam == "Debian":
            d = re.search(r"\+deb(\d+)u\d+", rev)
            if not d:
                return None                     # the release's own build: nothing backported yet
            base = f"{epoch}{up}-{rev.split('+', 1)[0]}"
            releases = [[f"Debian:{d.group(1)}"]]
        else:
            if "ubuntu" not in rev:
                return None
            base = f"{epoch}{up}-{rev.split('ubuntu', 1)[0]}"
            rels = _ubuntu_releases(name, up)
            if not rels:
                return None
            releases = [[f"Ubuntu:{r}:LTS", f"Ubuntu:Pro:{r}:LTS"] if _lts(r) else [f"Ubuntu:{r}"]
                        for r in rels]
        if base == installed:
            return None
        return {"name": name, "installed": installed, "base": base, "releases": releases}
    return None


_DOWN = False                                     # one failed query: no more this run


def _cves(eco: str, name: str, version: str, offline: bool) -> Optional[set]:
    global _DOWN
    key = f"{eco}|{name}|{version}"
    hit = cache.get("osv", key, TTL, offline=offline)
    if hit is None:
        if offline or _DOWN:
            return None
        ids: set = set()
        body = {"package": {"name": name, "ecosystem": eco}, "version": version}
        try:
            for _ in range(10):
                data = http.post_json(API, json_body=body, timeout=10, retries=1)
                for v in data.get("vulns", []):
                    for a in [v.get("id", "")] + v.get("aliases", []) + v.get("upstream", []):
                        if a.startswith("CVE-"):
                            ids.add(a)
                tok = data.get("next_page_token")
                if not tok:
                    break
                body["page_token"] = tok
        except http.HttpError:
            _DOWN = True
            return None
        hit = sorted(ids)
        cache.put("osv", key, hit)
    return set(hit)


def fixed(svc, *, offline: bool = False) -> tuple[set, str]:
    """(CVEs the installed revision has fixed, 'Ubuntu:22.04:LTS openssh 1:8.9p1-3ubuntu0.10')."""
    p = package(svc) if MODE != "off" else None
    if not p:
        return set(), ""
    per_release = []
    label = ""
    for ecos in p["releases"]:
        got: set = set()
        for eco in ecos:
            before = _cves(eco, p["name"], p["base"], offline)
            now = _cves(eco, p["name"], p["installed"], offline)
            if before and now is not None:
                got |= before - now
                label = label or f"{eco} {p['name']} {p['installed']}"
        per_release.append(got)
    # several candidate releases: only what every one of them fixed
    out = set.intersection(*per_release) if per_release else set()
    return out, label if out else ""
