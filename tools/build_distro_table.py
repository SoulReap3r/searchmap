#!/usr/bin/env python3
"""Build smap/data/distro_versions.json: which upstream version of a server
package each Ubuntu and Debian release shipped, and every upstream version its
security/updates pockets later moved it to.

searchmap reads it to (1) tell the release from banners that carry a version
(OpenSSH 7.6p1 Ubuntu 4ubuntu0.7 -> Ubuntu 18.04) and (2) name the stock
version of a daemon whose banner hides it (Dovecot, Postfix), marked as a
guess. A package whose upstream version changed inside a release is kept with
all its versions, so searchmap can refuse to guess it.

Sources (public package archives, queried by package name only):
  Ubuntu  Launchpad getPublishedSources, pockets Release + Security + Updates
          (in Release only the non-superseded entry: earlier Release uploads
          were development snapshots, never in a shipped release)
  Debian  sources.debian.org (latest version per suite) and snapshot.debian.org
          (every version ever uploaded, placed in a release by its +debNuM /
          +squeezeN / etchN marker)

Run it again to refresh: python3 tools/build_distro_table.py
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import requests

OUT = Path(__file__).resolve().parent.parent / "smap" / "data" / "distro_versions.json"
UA = {"User-Agent": "searchmap-distro-table/1.0"}

UBUNTU = {
    "hardy": "8.04", "intrepid": "8.10", "jaunty": "9.04", "karmic": "9.10", "lucid": "10.04",
    "maverick": "10.10", "natty": "11.04", "oneiric": "11.10", "precise": "12.04", "quantal": "12.10",
    "raring": "13.04", "saucy": "13.10", "trusty": "14.04", "utopic": "14.10", "vivid": "15.04",
    "wily": "15.10", "xenial": "16.04", "yakkety": "16.10", "zesty": "17.04", "artful": "17.10",
    "bionic": "18.04", "cosmic": "18.10", "disco": "19.04", "eoan": "19.10", "focal": "20.04",
    "groovy": "20.10", "hirsute": "21.04", "impish": "21.10", "jammy": "22.04", "kinetic": "22.10",
    "lunar": "23.04", "mantic": "23.10", "noble": "24.04", "oracular": "24.10", "plucky": "25.04",
    "questing": "25.10",
}
DEBIAN = {"etch": "4", "lenny": "5", "squeeze": "6", "wheezy": "7", "jessie": "8", "stretch": "9",
          "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13"}

# package key -> source package names (several where the name carries the
# branch: mysql-5.7, postgresql-12). Keys are what smap/intelligence/distro.py
# maps nmap product names to.
PACKAGES = {
    "openssh": ["openssh"],
    "apache2": ["apache2"],
    "nginx": ["nginx"],
    "lighttpd": ["lighttpd"],
    "dovecot": ["dovecot"],
    "postfix": ["postfix"],
    "exim4": ["exim4"],
    "proftpd": ["proftpd-dfsg"],
    "vsftpd": ["vsftpd"],
    "pure-ftpd": ["pure-ftpd"],
    "samba": ["samba", "samba4"],
    "bind9": ["bind9"],
    "squid": ["squid", "squid3"],
    "cups": ["cups"],
    "mysql": ["mysql-dfsg-5.0", "mysql-dfsg-5.1", "mysql-5.1", "mysql-5.5", "mysql-5.6", "mysql-5.7",
              "mysql-8.0", "mysql-8.4"],
    "mariadb": ["mariadb-5.5", "mariadb-10.0", "mariadb-10.1", "mariadb-10.3", "mariadb-10.5",
                "mariadb-10.6", "mariadb"],
    "postgresql": ["postgresql-8.1", "postgresql-8.3", "postgresql-8.4", "postgresql-9.1", "postgresql-9.3",
                   "postgresql-9.4", "postgresql-9.5", "postgresql-9.6", "postgresql-10", "postgresql-11",
                   "postgresql-12", "postgresql-13", "postgresql-14", "postgresql-15", "postgresql-16",
                   "postgresql-17"],
}


def upstream(v: str) -> str:
    """'1:2.2.33.2-1ubuntu4' -> '2.2.33.2'; '2:4.7.6+dfsg~ubuntu-0ubuntu2' -> '4.7.6';
    '1:9.11.3+dfsg-1ubuntu1' -> '9.11.3'; '4.90.1-1ubuntu1' -> '4.90.1'."""
    v = v.split(":", 1)[-1]
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    v = re.split(r"[+~]", v)[0]
    v = re.sub(r"\.dfsg\d*$|\.orig$", "", v)
    return v


def get(url: str, **params):
    for attempt in range(4):
        try:
            r = requests.get(url, params=params or None, headers=UA, timeout=60)
            if r.status_code == 404:
                return None
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError) as e:
            if attempt == 3:
                print(f"  ! {url}: {e}", file=sys.stderr)
                return None
            time.sleep(3 * (attempt + 1))


def ubuntu(src: str) -> dict[str, list[str]]:
    """{release: [upstream versions, release version first]} for one source package."""
    url = "https://api.launchpad.net/1.0/ubuntu/+archive/primary"
    data = get(url, **{"ws.op": "getPublishedSources", "source_name": src, "exact_match": "true",
                       "ws.size": "300"})
    entries = []
    while data:
        entries += data.get("entries", [])
        nxt = data.get("next_collection_link")
        data = get(nxt) if nxt else None
    rel_ver: dict[str, str] = {}
    later: dict[str, list[tuple[str, str]]] = {}
    for e in entries:
        series = e["distro_series_link"].rsplit("/", 1)[-1]
        if series not in UBUNTU:
            continue
        rel = UBUNTU[series]
        up = upstream(e["source_package_version"])
        if e["pocket"] == "Release":
            if e["status"] != "Superseded":
                rel_ver[rel] = up
        elif e["pocket"] in ("Security", "Updates"):
            later.setdefault(rel, []).append((e.get("date_published") or "", up))
    out: dict[str, list[str]] = {}
    for rel in set(rel_ver) | set(later):
        seq = ([rel_ver[rel]] if rel in rel_ver else []) + [u for _, u in sorted(later.get(rel, []))]
        out[rel] = list(dict.fromkeys(seq))
    return out


_DEB_MARK = [(re.compile(r"[+~]deb(\d+)u\d+"), None), (re.compile(r"\+squeeze\d"), "6"),
             (re.compile(r"\+lenny\d"), "5"), (re.compile(r"etch\d"), "4"), (re.compile(r"\+wheezy\d"), "7")]


def debian(src: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    data = get(f"https://sources.debian.org/api/src/{src}/") or {}
    for v in data.get("versions", []):
        for suite in v.get("suites", []):
            if suite in DEBIAN:
                out.setdefault(DEBIAN[suite], []).append(upstream(v["version"]))
    snap = get(f"https://snapshot.debian.org/mr/package/{src}/") or {}
    for v in reversed(snap.get("result", [])):          # oldest first
        ver = v["version"]
        if "bpo" in ver:
            continue
        for rx, rel in _DEB_MARK:
            m = rx.search(ver)
            if m:
                rel = rel or m.group(1)
                if rel in DEBIAN.values():
                    out.setdefault(rel, []).append(upstream(ver))
                break
    return {rel: list(dict.fromkeys(vs)) for rel, vs in out.items()}


def merge(into: dict, add: dict) -> None:
    for rel, vs in add.items():
        into[rel] = list(dict.fromkeys(into.get(rel, []) + vs))


def main() -> int:
    table: dict = {"ubuntu": {}, "debian": {}, "_built": time.strftime("%Y-%m-%d"),
                   "_sources": "Launchpad (Ubuntu), sources.debian.org + snapshot.debian.org (Debian)"}
    for key, srcs in PACKAGES.items():
        u: dict = {}
        d: dict = {}
        for src in srcs:
            print(f"[*] {key}: {src}", file=sys.stderr)
            merge(u, ubuntu(src))
            merge(d, debian(src))
        for rel, vs in u.items():
            table["ubuntu"].setdefault(rel, {})[key] = vs
        for rel, vs in d.items():
            table["debian"].setdefault(rel, {})[key] = vs
    for fam in ("ubuntu", "debian"):
        table[fam] = dict(sorted(table[fam].items(), key=lambda kv: [int(x) for x in kv[0].split(".")]))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(table, indent=1, sort_keys=False) + "\n")
    print(f"[✓] wrote {OUT}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
