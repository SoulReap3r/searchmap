"""VulnCheck KEV (community tier): a known-exploited list about 4x the size of
CISA's, with links to public exploit code (VulnCheck XDB, mostly GitHub).

Needs a free community token in VULNCHECK_API_TOKEN. The whole list comes as
one backup download (about 6.5 MB zipped), refreshed at most once a day and
kept as a small index (CVE -> exploit links) next to the CISA feed, so lookups
are offline and instant. With no token, nothing changes.

Measured on the corpus's 105 foothold CVEs (2026-12-20): CISA KEV flags 38,
VulnCheck KEV 61 (every CISA one included), 58 with exploit links.

MODE picks what is used, for measurement and to revert:
  "off"       CISA only (the behaviour before 2026-12-20)
  "links"     the exploit links are shown on findings; the ranking is untouched
  "kev"       a VulnCheck KEV entry counts as KEV in the ranking
  "kev+xdb"   and its exploit links count as a runnable public exploit
SMAP_VULNCHECK in the environment overrides it.

Measured 2026-12-20 on all seven corpus batches (127 boxes, offline, same
cache), top-3 / #1 summed: off 58 / 47, kev 58 / 44, kev+xdb 55 / 39. A list
of 6,500 "exploited" CVEs no longer tells the way in from the rest, so its
flag does not rank; the links are worth showing. Default: "links".
"""
from __future__ import annotations
import io
import json
import os
import time
import zipfile
from typing import Optional

from ..core import cache, http

API_BACKUP = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
FEED_FILE = "vulncheck_kev.json"
MAX_AGE = 24 * 3600
MODE = os.environ.get("SMAP_VULNCHECK", "links")


def token() -> str:
    return (os.environ.get("VULNCHECK_API_TOKEN") or "").strip()


def enabled() -> bool:
    return MODE != "off" and bool(_index())


def update() -> dict:
    """Download the backup and keep CVE -> [(exploit url, type)]."""
    import urllib.request
    tok = token()
    if not tok:
        raise RuntimeError("no VULNCHECK_API_TOKEN")
    meta = http.get_json(API_BACKUP, headers={"Authorization": f"Bearer {tok}"}, timeout=30)
    url = meta["data"][0]["url"]
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "searchmap"}),
                                timeout=180) as r:
        blob = r.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        name = next(n for n in z.namelist() if n.endswith(".json"))
        rows = json.loads(z.read(name))
    index = {}
    for row in rows:
        links = []
        for x in row.get("vulncheck_xdb") or []:
            git = x.get("clone_ssh_url") or ""
            web = ("https://github.com/" + git.split(":", 1)[1].removesuffix(".git")) if git.startswith("git@github.com:") \
                else (x.get("xdb_url") or "")
            if web:
                links.append([web, x.get("exploit_type") or ""])
        for cve in row.get("cve") or []:
            index[cve] = {"added": row.get("date_added", ""), "xdb": links[:5]}
    dest = cache.feed_path(FEED_FILE)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(index))
    global _INDEX
    _INDEX = None
    return {"bytes": len(blob), "count": len(index), "with_exploits": sum(1 for v in index.values() if v["xdb"])}


def ensure(offline: bool = False) -> Optional[str]:
    """Refresh the index when a token is set, we are online and it is a day
    old or missing. Returns a log line, or None."""
    dest = cache.feed_path(FEED_FILE)
    if offline or not token():
        return None
    if dest.exists() and time.time() - dest.stat().st_mtime < MAX_AGE:
        return None
    try:
        info = update()
        return f"VulnCheck KEV: {info['count']} CVEs, {info['with_exploits']} with exploit links"
    except Exception as ex:                       # a failed refresh keeps the old copy
        return f"VulnCheck KEV refresh failed ({type(ex).__name__}); using the copy on disk" if dest.exists() else None


_INDEX: Optional[dict] = None


def _index() -> dict:
    global _INDEX
    if _INDEX is None:
        try:
            _INDEX = json.loads(cache.feed_path(FEED_FILE).read_text())
        except (OSError, ValueError):
            _INDEX = {}
    return _INDEX


def is_kev(cve_id: str) -> bool:
    return MODE in ("kev", "kev+xdb") and cve_id in _index()


def exploits(cve_id: str) -> list:
    """Public exploit code VulnCheck links for this CVE, as ExploitRefs."""
    from ..core.models import ExploitRef
    if MODE not in ("links", "kev+xdb"):
        return []
    rec = _index().get(cve_id) or {}
    return [ExploitRef(title=f"public exploit code ({kind or 'PoC'})", source="VulnCheck XDB", url=url,
                       cves=[cve_id]) for url, kind in rec.get("xdb", [])]
