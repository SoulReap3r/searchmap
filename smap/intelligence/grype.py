"""Grype as an offline CVE source: the same NVD ranges, matched locally.

Grype (Anchore, Apache-2.0) ships a vulnerability database built from NVD,
the distros' security trackers, CISA KEV and EPSS, and matches a CPE against
it without any network. searchmap hands it the CPEs it resolved, one process
per distinct CPE+version (cached for the run), and reads back every CVE with
its ranges, CVSS, KEV flag, fix versions and description. Measured
2026-12-21: for PRTG 18.1.37.13946, Webmin 1.890, Tomcat 9.0.30, Nostromo
1.9.6 and OpenSSH 8.9p1 it returned, offline in four seconds, every CVE
NVD's own version-aware search had dropped.

Optional, like searchsploit and whatweb: used when the `grype` binary and
its database are present, silent otherwise. `grype db update` refreshes the
database (about 4 GB on disk); `searchmap update-db` runs it when grype is
installed.

MODE (SMAP_GRYPE overrides):
  "fill"  default: Grype answers when the NVD route has nothing for the
          product (offline with an empty cache, NVD down, a CPE its search
          cannot find); when NVD answered, nothing changes
  "on"    CVEs Grype matches that the NVD route did not return are added
  "only"  Grype replaces the NVD list fetch when it is available
  "off"   not used

Measured 2026-12-21 (offline corpus, 104 boxes + lab): "on" made the
ranking worse (top-3 62 -> 59, +12 min): it adds in-range server CVEs the
NVD route lacks (eight 2026 nginx CVEs for 1.18.0, filed under
f5:nginx_open_source) and they crowd the application foothold. Hence
"fill": the same data, only where there was none.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from typing import Optional

MODE = os.environ.get("SMAP_GRYPE", "fill")
TIMEOUT = 120
CACHE_TTL = 24 * 3600                       # a day: the database itself changes daily
_ENV = {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_EXTERNAL_SOURCES_ENABLE": "false"}

_STATUS: Optional[dict] = None
_CACHE: dict[str, list[dict]] = {}
_LOCKS: dict[str, threading.Lock] = {}
_LOCK = threading.Lock()


def binary() -> str:
    return os.environ.get("SMAP_GRYPE_BIN") or shutil.which("grype") or ""


def status() -> dict:
    """{'binary': path, 'db': bool, 'built': str, 'schema': str}, checked once."""
    global _STATUS
    if _STATUS is not None:
        return _STATUS
    out = {"binary": binary(), "db": False, "built": "", "schema": "", "path": ""}
    if out["binary"]:
        try:
            r = subprocess.run([out["binary"], "db", "status", "-o", "json"], capture_output=True, text=True,
                               timeout=30, env={**os.environ, **_ENV})
            d = json.loads(r.stdout or "{}")
            out["db"] = (d.get("valid") is True) or (str(d.get("status", "")).lower() == "valid") or \
                bool(d.get("built") and not d.get("error"))
            out["built"], out["schema"] = str(d.get("built", ""))[:10], str(d.get("schemaVersion", ""))
            out["path"] = str(d.get("path") or (d.get("location") or {}).get("path") or "")
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    _STATUS = out
    return out


def available() -> bool:
    return MODE != "off" and bool(status()["binary"]) and status()["db"]


def update() -> str:
    """Refresh the database (a download of about 1 GB)."""
    r = subprocess.run([binary(), "db", "update"], capture_output=True, text=True, timeout=1800,
                       env={**os.environ, "GRYPE_CHECK_FOR_APP_UPDATE": "false"})
    global _STATUS
    _STATUS = None
    return (r.stdout or r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr).strip() else "done"


def _run(cpe_string: str, name: str, version: str) -> list[dict]:
    """One grype run for one CPE: the raw matches."""
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1,
           "components": [{"type": "application", "name": name or "component", "version": version or "0",
                           "cpe": cpe_string, "bom-ref": "c0"}]}
    fd, path = tempfile.mkstemp(prefix="smap_grype_", suffix=".json")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(bom, fh)
        r = subprocess.run([binary(), f"sbom:{path}", "--by-cve", "-o", "json", "-q"],
                           capture_output=True, text=True, timeout=TIMEOUT, env={**os.environ, **_ENV})
        if r.returncode not in (0, 1) or not r.stdout.strip():
            return []
        return json.loads(r.stdout).get("matches", [])
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def matches(cpe_string: str, name: str = "", version: str = "") -> list[dict]:
    """Grype's matches for one CPE string, cached for the run; threads asking
    for the same CPE wait for the first run instead of starting their own."""
    if not available():
        return []
    with _LOCK:
        if cpe_string in _CACHE:
            return _CACHE[cpe_string]
        lock = _LOCKS.setdefault(cpe_string, threading.Lock())
    with lock:
        if cpe_string not in _CACHE:
            from ..core import cache
            kept = cache.get("grype", cpe_string, CACHE_TTL, offline=False)
            if kept is None:
                kept = _run(cpe_string, name, version)
                cache.put("grype", cpe_string, kept)
            _CACHE[cpe_string] = kept
        return _CACHE[cpe_string]


_OP = re.compile(r"(>=|<=|>|<|=)\s*([^\s,]+)")


def holding(constraint: str, version: str) -> tuple[bool, bool]:
    """(an alternative of Grype's constraint holds the version, it is closed
    on both ends or exact). '< 18.2.39||> 19.3.52, < 21.2.68' for 18.1.37 ->
    (True, False): the first alternative holds it and is open below, so the
    finding is 'likely', as assess() would say; for 20.1 -> (True, True).
    When our comparator cannot place the version in any alternative the
    match is still Grype's: (False, False)."""
    from ..core import versioning
    for alt in (constraint or "").split("||"):
        ops = _OP.findall(alt.replace("(unknown)", ""))
        if not ops:
            continue
        try:
            ok = all({">": lambda c: c > 0, ">=": lambda c: c >= 0, "<": lambda c: c < 0,
                      "<=": lambda c: c <= 0, "=": lambda c: c == 0}[op](versioning.compare(version, v))
                     for op, v in ops)
        except Exception:
            continue
        if ok:
            closed = any(op == "=" for op, _ in ops) or \
                (any(op in (">", ">=") for op, _ in ops) and any(op in ("<", "<=") for op, _ in ops))
            return True, closed
    return False, False


def cvss_pick(v: dict) -> tuple[Optional[float], str, str]:
    """(score, vector, version): a 3.x metric first, then whatever is there."""
    best = None
    for c in v.get("cvss") or []:
        ver = str(c.get("version", ""))
        score = (c.get("metrics") or {}).get("baseScore")
        rank = 0 if ver.startswith("3") else 1 if ver.startswith("4") else 2
        if score is not None and (best is None or rank < best[0]):
            best = (rank, float(score), c.get("vector") or "", ver)
    return (best[1], best[2], best[3]) if best else (None, "", "")


def findings(cpe_string: str, product: str, version: str, *, exclude: set) -> list:
    """CveFindings for the CVEs Grype matches on this CPE, except `exclude`
    (the ids another route already produced). Confidence from the matched
    constraint; CVSS, KEV, CWE, references and description from Grype's
    record. Evidence names the route."""
    from ..core.models import Confidence, CveFinding, Reference
    out = []
    seen: set[str] = set()
    for m in matches(cpe_string, product, version):
        v = m.get("vulnerability") or {}
        cid = str(v.get("id", ""))
        if not cid.startswith("CVE-") or cid in exclude or cid in seen:
            continue
        seen.add(cid)
        constraint = ""
        for d in m.get("matchDetails") or []:
            constraint = (d.get("found") or {}).get("versionConstraint") or constraint
        f = CveFinding(cve_id=cid)
        f.source = "Grype"
        f.description = v.get("description") or ""
        f.cvss_score, f.cvss_vector, f.cvss_version = cvss_pick(v)
        f.cvss_severity = str(v.get("severity") or "")
        f.kev = bool(v.get("knownExploited"))
        if f.kev:
            k = (v.get("knownExploited") or [{}])[0]
            f.kev_date = str(k.get("dateAdded", ""))
        f.cwe = [str(c) for c in (v.get("cwes") or [])]
        f.references = [Reference(url=u, tags=[], source="Grype") for u in (v.get("urls") or [])[:12]]
        held, closed = holding(constraint, version)
        f.confidence = Confidence.CONFIRMED if (held and closed) else Confidence.PROBABLE
        f.affected = [constraint.replace("(unknown)", "").strip()] if constraint else []
        fix = (v.get("fix") or {}).get("versions") or []
        f.evidence = [f"Grype (offline NVD data): version {version} matches {constraint or 'the affected range'}"
                      + (f"; fixed in {', '.join(fix[:3])}" if fix else "")]
        out.append(f)
    return out
