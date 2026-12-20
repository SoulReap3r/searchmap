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

Local source (2026-12-21): when Grype's database is on the box (see
grype.py) the same Ubuntu/Debian tracker data is read from it, offline, for
every package, and nothing is asked of OSV. It also holds the releases'
"not-affected" verdicts, which need no package revision: a CVE Ubuntu says
22.04's apache2 never had is dropped on a host whose banners name 22.04 and
whose Apache is the distro's (not_affected).
"""
from __future__ import annotations

import json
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
    local = _local_cves(eco, name, version)
    if local is not None:
        return local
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


# ------------------------------------------------------------ local source --
def _dpkg_order(ch: str) -> int:
    """dpkg's character order: '~' sorts before everything, letters before
    other non-digits, the end of the string before non-'~' characters."""
    if ch == "~":
        return -1
    if not ch:
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _verrevcmp(a: str, b: str) -> int:
    """dpkg's comparison of one part (upstream or revision)."""
    i = j = 0
    while i < len(a) or j < len(b):
        first = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            cb = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ca != cb:
                return ca - cb
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first:
                first = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


def dpkg_cmp(a: str, b: str) -> int:
    """Compare two Debian package versions ('1:8.9p1-3ubuntu0.10'): <0, 0, >0."""
    def split(v):
        epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return int(epoch or 0), up, rev
    ea, ua, ra = split(a.strip())
    eb, ub, rb = split(b.strip())
    if ea != eb:
        return ea - eb
    c = _verrevcmp(ua, ub)
    return c if c else _verrevcmp(ra, rb)


def _db_path() -> str:
    from . import grype
    if grype.MODE == "off":
        return ""
    p = grype.status().get("path") or ""
    if p and os.path.exists(p):
        return p
    import glob
    hits = sorted(glob.glob(os.path.expanduser("~/.cache/grype/db/*/vulnerability.db")))
    return hits[-1] if hits else ""


def _os_ids(con, eco: str) -> list:
    """Grype's operating_systems rows for an OSV ecosystem name: Ubuntu:22.04:LTS
    and Ubuntu:Pro:22.04:LTS are jammy and its esm channel; Debian:11 is 11."""
    parts = eco.split(":")
    fam = parts[0].lower()
    if fam == "ubuntu":
        rel = next((x for x in parts[1:] if re.fullmatch(r"\d+\.\d+", x)), "")
        if not rel:
            return []
        major, minor = rel.split(".")
        # Ubuntu:X:LTS is the release's own archive; Ubuntu:Pro:X:LTS adds the
        # esm channel, as OSV splits them
        chan = "" if "Pro" in parts else " and (channel is null or channel = '')"
        rows = con.execute("select id from operating_systems where name='ubuntu' and major_version=? and minor_version=?" + chan,
                           (major, str(int(minor)))).fetchall()
    elif fam == "debian":
        rows = con.execute("select id from operating_systems where name='debian' and major_version=? and (minor_version is null or minor_version='')",
                           (parts[1],)).fetchall()
    else:
        return []
    return [r[0] for r in rows]


def _connect(path: str):
    import sqlite3
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)


def _local_cves(eco: str, name: str, version: str) -> Optional[set]:
    """The CVEs the distro's tracker (in Grype's database) says affect this
    package version in this release: fixed in a later revision, or open /
    won't-fix. None when the database is not there."""
    path = _db_path()
    if not path:
        return None
    try:
        con = _connect(path)
        ids = _os_ids(con, eco)
        if not ids:
            return set()
        q = f"""select v.name, b.value from affected_package_handles a
                join vulnerability_handles v on v.id = a.vulnerability_id
                join packages p on p.id = a.package_id
                left join blobs b on b.id = a.blob_id
                where p.name = ? and a.operating_system_id in ({",".join("?" * len(ids))})"""
        out: set = set()
        for cve, blob in con.execute(q, (name, *ids)):
            if not cve.startswith("CVE-"):
                continue
            try:
                ranges = (json.loads(blob) if blob else {}).get("ranges") or []
            except ValueError:
                ranges = []
            if not ranges:
                out.add(cve)
                continue
            for r in ranges:
                constraint = ((r.get("version") or {}).get("constraint") or "").strip()
                m = re.match(r"^<\s*(\S+)$", constraint)
                if m:
                    if dpkg_cmp(version, m.group(1)) < 0:
                        out.add(cve)
                elif (r.get("fix") or {}).get("state") != "fixed":
                    out.add(cve)                      # open or won't-fix: every version
        con.close()
        return out
    except Exception:
        return None


def not_affected(svc) -> tuple[set, str]:
    """CVEs the distro's tracker marks 'not-affected' for every release the
    host's banners point at and this product's package: positive evidence
    that needs no package revision. Only for a product the banner says is
    the distro's own package ('(Ubuntu)'), the host's release being known."""
    from .distro import package_of
    from .engine import distro_of
    path = _db_path()
    if MODE == "off" or not path or not getattr(svc, "distro_releases", None) or not distro_of(svc):
        return set(), ""
    pkg = _SOURCE_PKG.get(package_of(svc.product, svc.version), "")
    if not pkg:
        return set(), ""
    fam = svc.distro_family
    try:
        con = _connect(path)
        per_release = []
        for rel in svc.distro_releases:
            eco = f"Ubuntu:{rel}:LTS" if fam == "ubuntu" else f"Debian:{rel}"
            ids = _os_ids(con, eco)
            if not ids:
                per_release.append(set())
                continue
            q = f"""select v.name from unaffected_package_handles a
                    join vulnerability_handles v on v.id = a.vulnerability_id
                    join packages p on p.id = a.package_id
                    where p.name = ? and a.operating_system_id in ({",".join("?" * len(ids))})"""
            per_release.append({r[0] for r in con.execute(q, (pkg, *ids)) if r[0].startswith("CVE-")})
        con.close()
    except Exception:
        return set(), ""
    out = set.intersection(*per_release) if per_release else set()
    label = f"{'Ubuntu' if fam == 'ubuntu' else 'Debian'} {' / '.join(svc.distro_releases)} {pkg}"
    return out, (label if out else "")


# distro.py package key -> the source package name Ubuntu's and Debian's
# trackers use (the versioned ones, mysql-8.0 / postgresql-14, are release
# specific and left out)
_SOURCE_PKG = {"openssh": "openssh", "apache2": "apache2", "nginx": "nginx", "samba": "samba", "vsftpd": "vsftpd",
               "proftpd": "proftpd-dfsg", "exim4": "exim4", "postfix": "postfix", "dovecot": "dovecot",
               "bind9": "bind9", "squid": "squid", "cups": "cups", "lighttpd": "lighttpd", "pure-ftpd": "pure-ftpd"}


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
