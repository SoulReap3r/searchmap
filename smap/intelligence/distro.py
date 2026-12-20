"""Name a hidden version from the distro release the host's banners give away.

Some daemons hide their version in their stock configuration: Dovecot greets
with "Dovecot (Ubuntu) ready.", Postfix with "ESMTP Postfix (Ubuntu)", Samba
says nothing over SMB2. The same host's other banners often do name a
version, and a distro release ships one version of each package: OpenSSH
7.6p1 Ubuntu 4ubuntu0.7 and Apache 2.4.29 (Ubuntu) are only in Ubuntu 18.04,
whose Dovecot is 2.2.33.2. That is a guess, not a reading: it assumes the
daemon came from the distro's own archive, so it is marked as one, keeps the
service below HIGH id and caps its CVE matches at "likely".

It refuses to guess when:
  * the host's banners name no Ubuntu/Debian package (family unknown),
  * the banners that carry versions point at no release, or the candidate
    releases disagree about the hidden package's version,
  * the release's updates moved the package to a new upstream version
    (Ubuntu 20.04's Samba went 4.11.6 -> 4.15.13): it then only says so,
  * the product is often installed from its own vendor's repository instead
    of the distro (nginx): it then only notes the stock version.

The table (smap/data/distro_versions.json) comes from Launchpad and the Debian
archives; tools/build_distro_table.py rebuilds it.
"""
from __future__ import annotations

import json
import re
from functools import cmp_to_key, lru_cache
from pathlib import Path

from ..core import versioning

TABLE = Path(__file__).resolve().parent.parent / "data" / "distro_versions.json"

# nmap product -> package key in the table
_PRODUCTS = [
    (re.compile(r"^OpenSSH\b"), "openssh"), (re.compile(r"^Apache httpd\b"), "apache2"),
    (re.compile(r"^nginx\b"), "nginx"), (re.compile(r"^lighttpd\b"), "lighttpd"),
    (re.compile(r"^Dovecot\b"), "dovecot"), (re.compile(r"^Postfix\b"), "postfix"),
    (re.compile(r"^Exim\b"), "exim4"), (re.compile(r"^ProFTPD\b"), "proftpd"),
    (re.compile(r"^vsftpd\b"), "vsftpd"), (re.compile(r"^Pure-FTPd\b"), "pure-ftpd"),
    (re.compile(r"^Samba\b"), "samba"), (re.compile(r"^ISC BIND\b"), "bind9"),
    (re.compile(r"^Squid\b"), "squid"), (re.compile(r"^CUPS\b"), "cups"),
    (re.compile(r"^MariaDB\b"), "mariadb"), (re.compile(r"^MySQL\b"), "mysql"),
    (re.compile(r"^PostgreSQL\b"), "postgresql"),
]
# noted, never guessed: nginx is often installed from nginx.org rather than the
# distro; vulnerable Samba is often built from source (Metasploitable 2 runs
# 3.0.20 on an Ubuntu 8.04 whose own package is 3.0.28a)
NOTE_ONLY = {"nginx": "is often installed from its vendor's repository",
             "samba": "is often built from source on purpose-built boxes"}
_LABEL = {"ubuntu": "Ubuntu", "debian": "Debian"}
_UPSTREAM = re.compile(r"(\d+(?:[._]\d+)+(?:p\d+)?[a-z]?)")


@lru_cache(maxsize=1)
def table() -> dict:
    try:
        return json.loads(TABLE.read_text())
    except (OSError, ValueError):
        return {}


def norm(v: str) -> str:
    """'4.90_1' -> '4.90.1', '7.6p1 Ubuntu 4ubuntu0.7' -> '7.6p1', '9.11.3-1ubuntu1.18' -> '9.11.3'."""
    m = _UPSTREAM.match((v or "").strip())
    return m.group(1).replace("_", ".") if m else ""


def package_of(product: str, version: str = "") -> str:
    if re.search(r"MariaDB", f"{product} {version}"):
        return "mariadb"
    return next((key for rx, key in _PRODUCTS if rx.search(product or "")), "")


def banner_version(svc) -> str:
    """The upstream version a banner states, '' when it states none (or only
    a range such as Samba '3.X - 4.X')."""
    v = svc.version or ""
    m = re.search(r"5\.5\.5-(\d+\.\d+\.\d+)-MariaDB", v)
    if m:
        return m.group(1)
    if re.search(r"\bX\b|\d\.X| - ", v):
        return ""
    return norm(v)


def _family(services) -> str:
    text = " ".join(f"{s.product} {s.version} {s.extrainfo}" for s in services)
    if re.search(r"ubuntu", text, re.I):
        return "ubuntu"
    if re.search(r"debian|[+~]deb\d+u\d", text, re.I):
        return "debian"
    return ""


_MARKS = [(re.compile(r"ubuntu0\.(\d\d\.\d\d)\b"), "ubuntu"), (re.compile(r"[+~]deb(\d+)u\d+"), "debian"),
          (re.compile(r"\+squeeze\d"), "debian:6"), (re.compile(r"\+lenny\d"), "debian:5"),
          (re.compile(r"\+wheezy\d"), "debian:7")]


def _marked(services, fam: str) -> set:
    """Releases a package suffix names outright ('5.7.40-0ubuntu0.18.04.1',
    '7.4p1 Debian 10+deb9u7')."""
    out = set()
    for s in services:
        text = f"{s.version} {s.extrainfo}"
        for rx, kind in _MARKS:
            for m in rx.finditer(text):
                f, _, rel = kind.partition(":")
                if f == fam:
                    out.add(rel or m.group(1))
    return out


def release(services) -> tuple[str, list[str], list[str]]:
    """(family, candidate releases, the banners they rest on) for one host."""
    fam = _family(services)
    rels = table().get(fam, {})
    if not rels:
        return "", [], []
    votes: dict[str, list[str]] = {}
    for s in services:
        pkg = package_of(s.product, s.version)
        ver = banner_version(s)
        if not pkg or not ver:
            continue
        for rel, pkgs in rels.items():
            if ver in {norm(x) for x in pkgs.get(pkg, [])}:
                votes.setdefault(rel, []).append(f"{s.product} {ver}")
    marked = _marked(services, fam) & set(rels)
    if marked:
        cands = sorted(marked)
        basis = sorted({b for r in cands for b in votes.get(r, [])}) or ["package suffix"]
        return fam, cands, basis
    if not votes:
        return fam, [], []
    best = max(len(v) for v in votes.values())
    cands = [r for r, v in votes.items() if len(v) == best]
    basis = sorted({b for r in cands for b in votes[r]})
    return fam, cands, basis


def _in_range(guess: str, rng: str) -> bool:
    """Does a guessed '3.0.28a' fit nmap's range '3.X - 4.X' / '8.3.0 - 8.3.7'?"""
    m = re.match(r"^\s*(\d+)\.X\s*-\s*(\d+)\.X\s*$", rng)
    if m:
        major = int(guess.split(".")[0])
        return int(m.group(1)) <= major <= int(m.group(2))
    m = re.match(r"^\s*(\S+)\s*-\s*(\S+)\s*$", rng)
    if m:
        try:
            return versioning.compare(m.group(1), guess) <= 0 <= versioning.compare(m.group(2), guess)
        except Exception:                                    # noqa: BLE001 - unparseable range
            return False
    return False


def _sorted(vs: list[str]) -> list[str]:
    """Oldest first (the Debian lists come latest-first from the archive)."""
    def cmp(a, b):
        try:
            return versioning.compare(a, b)
        except Exception:                                    # noqa: BLE001 - odd version string
            return (a > b) - (a < b)
    return sorted(vs, key=cmp_to_key(cmp))


def _rel_name(fam: str, rels: list[str]) -> str:
    return f"{_LABEL[fam]} {' / '.join(rels)}"


def infer(services) -> list[str]:
    """Fill hidden versions on one host's services from its distro release.
    Returns run-log lines (one per guess or refusal worth saying)."""
    if any(getattr(s, "os_family", "") == "windows" for s in services):
        return []
    fam, rels, basis = release(services)
    if not rels:
        return []
    for s in services:
        s.distro_family, s.distro_releases = fam, list(rels)
    said = []
    where = _rel_name(fam, rels)
    from_ = ", ".join(basis[:3])
    for s in services:
        pkg = package_of(s.product, s.version)
        if not pkg or s.guess_version:
            continue
        rng = s.version if (s.version and not banner_version(s)) else ""
        if s.version and not rng:
            continue                                    # the banner already names it
        seen: list[str] = []
        for r in rels:
            for v in table()[fam].get(r, {}).get(pkg, []):
                n = norm(v)
                if n and n not in seen:
                    seen.append(n)
        if not seen:
            continue
        seen = _sorted(seen)
        name = s.product.split()[0]
        if pkg in NOTE_ONLY:
            s.notes.append(f"{where}'s own {name} package is {' / '.join(seen)}, but {name} {NOTE_ONLY[pkg]}: "
                           f"version not assumed")
            continue
        if len(seen) > 1:
            s.notes.append(f"{where}'s own {name} packages run from {seen[0]} to {seen[-1]} (updates or "
                           f"several branches): version not assumed")
            continue
        guess = seen[0]
        if rng and not _in_range(guess, rng):
            continue
        s.guess_version = guess
        s.guess_basis = f"{where} stock package"
        s.notes.insert(0, f"version {guess} is a GUESS: {where}'s own {name} package; the release is read "
                          f"from {from_}" + (f"; nmap said '{rng}'" if rng else "") +
                          ". CVEs it fits show as likely; none is ruled out by it")
        said.append(f"{name} {guess} (guess: {where} stock)")
    return said
