"""Verdicts applied after the passes: the distro says it is fixed or not affected, the description pins another OS, a crowd of unverified candidates is a pool, a guessed version promotes what it fits."""
from __future__ import annotations
import re

from ..core.models import Confidence, Service
from . import leads
from . import cves as _cves


_DISTRO = [(re.compile(p, re.I), name) for p, name in (
    (r"ubuntu", "Ubuntu"), (r"debian|\+deb\d|deb\d+u\d", "Debian"),
    (r"red ?hat|rhel|centos|\bel[5-9]\b", "Red Hat/CentOS"), (r"fedora|\bfc\d\d\b", "Fedora"),
    (r"suse", "SUSE"))]


def distro_of(svc: Service) -> str:
    """The distro whose package this is, from nmap's version/extrainfo
    ('8.2p1 Ubuntu 4ubuntu0.13', '(Ubuntu)', '3.0.20-Debian'), else ''."""
    text = f"{svc.version} {svc.extrainfo} {svc.guess_basis}"
    return next((name for rx, name in _DISTRO if rx.search(text)), "")


_ON_LINUX = re.compile(r"\bon (?:Linux|Unix|macOS|FreeBSD|OpenBSD)\b|\bmusl\b|\bglibc\b", re.I)


_ON_WINDOWS = re.compile(r"\bon (?:Microsoft )?Windows\b", re.I)


def _mark_wrong_os(svc: Service) -> None:
    """A CVE whose description pins another OS than the host's: 'sshd ... on
    Linux, when musl libc is used' on OpenSSH for Windows."""
    for f in svc.findings:
        d = f.description or ""
        if (svc.os_family == "windows" and _ON_LINUX.search(d)) or \
           (svc.os_family == "linux" and _ON_WINDOWS.search(d)):
            f.wrong_os = True


def _mark_pools(svc: Service) -> None:
    """Size of each product's unverified candidate set on this port."""
    from collections import Counter
    # only the candidates that compete for promotion: unverified, in the
    # default view, with an exploit on disk or a module
    unv = [f for f in svc.findings if f.confidence == Confidence.POSSIBLE and not f.weak and f.headline
           and not f.is_dos and any(e.runnable for e in f.exploits)
           and f.component != "port lead"]          # port leads are sized by their port in leads._port_leads
    sizes = Counter(f.component for f in unv)
    for f in unv:
        f.pool = sizes[f.component]
    svc.findings.sort(key=lambda f: f.priority)


def _distro_fixed(svc: Service, *, offline: bool, include_not_applicable: bool) -> None:
    """CVEs the distro's own advisories say this package revision has fixed
    (osv.py): not applicable, whatever the upstream version says."""
    from . import osv
    done, label = osv.fixed(svc, offline=offline)
    never, label2 = osv.not_affected(svc)
    verdicts = [(done, f"fixed in {label}", f"the distro fixed it in this package revision: {label}",
                 f"are fixed in this package revision ({label}, per the distro's tracker)"),
                (never - done, f"not affected: {label2}", f"the distro's tracker marks this release's package not affected: {label2}",
                 f"are ones the distro's tracker marks not affected for {label2}")]
    for ids, backport, evidence, phrase in verdicts:
        hit = [f for f in svc.findings if f.cve_id in ids and f.component in ("", None)]
        if not hit:
            continue
        for f in hit:
            f.confidence = Confidence.NOT_APPLICABLE
            f.backport = backport
            f.evidence.append(evidence)
        if not include_not_applicable:
            svc.findings = [f for f in svc.findings if f not in hit]
        svc.notes.append(f"{len(hit)} CVE(s) matching the upstream version {phrase}: "
                         f"{', '.join(sorted(f.cve_id for f in hit)[:6])}"
                         + (" ..." if len(hit) > 6 else "") + (" (hidden)" if not include_not_applicable else ""))


def _mark_backports(svc: Service) -> None:
    """A distro package keeps the upstream version and backports the fix, so
    a version-only match with nothing to run is probably already patched. One
    with an exploit on disk or a module stays: that is worth the test."""
    distro = distro_of(svc)
    if not distro:
        return
    for f in svc.findings:
        if f.confidence not in (Confidence.CONFIRMED, Confidence.PROBABLE) or f.source != "NVD":
            continue
        if f.component:
            continue            # an application found on the port (SQLPad behind nginx) is not the distro's package
        if any(e.runnable for e in f.exploits):
            continue
        f.backport = distro


def _promote_by_guess(svc: Service, *, offline: bool, resolved) -> None:
    """The service's version is only a guess (distro.py): the findings stay
    the ones a versionless banner gets, and each CVE whose range takes the
    guessed version rises to "likely" and says so. A guess never rules a CVE
    out: a box built from source makes it wrong (Metasploitable 2's Samba is
    3.0.20, its distro's package 3.0.28a)."""
    guessed, _ = _cves.discover_cves(svc.product, svc.guess_version, offline=offline,
                               include_not_applicable=True, resolved=resolved)
    fits = {g.cve_id: g for g in guessed if g.confidence in (Confidence.CONFIRMED, Confidence.PROBABLE)}
    for f in svc.findings:
        g = fits.get(f.cve_id)
        if g and f.confidence.rank > Confidence.PROBABLE.rank:
            f.confidence = Confidence.PROBABLE
            f.weak = ""
            f.evidence = [f"guessed version {svc.guess_version} ({svc.guess_basis}): "
                          + (g.evidence[0] if g.evidence else "in the affected range")] + f.evidence
            f.missing_evidence = ["the real version (the guess assumes the distro's own package)"] + \
                [m for m in f.missing_evidence if not m.startswith("exact service version")]
    svc.findings.sort(key=lambda f: f.priority)
