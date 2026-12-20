"""Wappalyzer technology fingerprints, matched natively against the pages the
web fingerprint has already fetched: no extra requests, no browser, nothing
to install.

Data: the community-kept Wappalyzer database (github.com/enthec/webappanalyzer,
GPL-3.0). searchmap is MIT, so the data is not shipped in this repository:
it is downloaded into searchmap's feed directory the first time a scan runs
online, refreshed weekly at scan start and by `searchmap update-db`. Offline
with no copy, this step does nothing.

Matched: response headers, cookies, <meta>, <script src>, inline scripts, the
HTML and the URL. Not matched: the `js` and `dom` rules (they need a browser).

Reported: what runs on the server and can have a CVE or an Exploit-DB entry:
applications (CMS, forums, wikis, webmail, CI, admin panels, devices ...),
anything NVD knows by CPE that is not a browser library or infrastructure,
and WordPress plugins (their ?ver= gives the version). The CPE travels with
the app, so its CVE lookup does not have to guess the NVD name.

MODE: "on" (default) or "off", for measurement. SMAP_WAPPALYZER overrides.
"""
from __future__ import annotations
import json
import os
import re
import time
from typing import Optional

from ..core import cache

BASE = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src"
FEED_FILE = "wappalyzer.json"
MAX_AGE = 7 * 24 * 3600
MODE = os.environ.get("SMAP_WAPPALYZER", "on")
FIELDS = ("headers", "cookies", "meta", "scriptSrc", "scripts", "html", "url", "text")
KEEP_KEYS = FIELDS + ("cats", "cpe", "implies", "requires", "requiresCategory", "excludes")

# categories that are server-side applications: reported with or without a CPE
APP_CATS = {1, 2, 3, 4, 6, 7, 8, 9, 11, 13, 20, 21, 30, 37, 38, 39, 44, 45, 46, 47, 48, 49, 50,
            53, 55, 60, 87, 95}
# browser-side code and infrastructure: never reported on their own (the
# server and language come from the banner, X-Powered-By and the error page)
NOT_APPS = {5, 12, 14, 17, 22, 23, 25, 27, 28, 31, 33, 34, 35, 36, 41, 42, 59, 62, 63, 64, 65, 66,
            67, 68, 70, 74, 88}


def update() -> dict:
    """Download every technology file and keep only the fields matched here."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(8) as pool:
        raws = list(pool.map(_get, [f"{BASE}/technologies/{c}.json" for c in "_abcdefghijklmnopqrstuvwxyz"]))
    techs: dict = {}
    total = 0
    for raw in raws:
        total += len(raw)
        for name, t in json.loads(raw).items():
            if t.get("saas") and not t.get("oss"):
                continue                          # a cloud service is not on the box (WordPress is both)
            slim = {k: t[k] for k in KEEP_KEYS if k in t}
            if any(k in slim for k in FIELDS):
                techs[name] = slim
    if len(techs) < 1000:
        raise RuntimeError(f"only {len(techs)} technologies: the source changed shape")
    dest = cache.feed_path(FEED_FILE)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(techs, separators=(",", ":")))
    global _DB
    _DB = None
    return {"bytes": total, "count": len(techs), "kept": len(_db())}


def _get(url: str) -> str:
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "searchmap"}),
                                timeout=30) as r:
        return r.read().decode("utf-8")


def have_feed() -> bool:
    return cache.feed_path(FEED_FILE).exists()


def ensure(offline: bool = False) -> Optional[str]:
    """Fetch the database when missing, refresh it when a week old."""
    if MODE == "off" or offline:
        return None
    dest = cache.feed_path(FEED_FILE)
    if dest.exists() and time.time() - dest.stat().st_mtime < MAX_AGE:
        return None
    try:
        info = update()
        return f"Wappalyzer fingerprints: {info['kept']} server-side technologies"
    except Exception as ex:
        return (f"Wappalyzer refresh failed ({type(ex).__name__}); using the copy on disk"
                if dest.exists() else f"Wappalyzer fingerprints unavailable ({type(ex).__name__})")


# ------------------------------------------------------------------ matching --
class _Pat:
    __slots__ = ("rx", "version", "confidence")

    def __init__(self, rx, version, confidence):
        self.rx, self.version, self.confidence = rx, version, confidence


_NAMED = re.compile(r"\(\?<(?![=!])")


def _pattern(raw) -> Optional[_Pat]:
    if not isinstance(raw, str):
        return None
    parts = raw.split("\\;")
    version, confidence = "", 100
    for p in parts[1:]:
        k, _, v = p.partition(":")
        if k == "version":
            version = v
        elif k == "confidence":
            try:
                confidence = int(v)
            except ValueError:
                pass
    try:
        rx = re.compile(_NAMED.sub("(?P<", parts[0]), re.I)
    except (re.error, OverflowError):
        return None
    return _Pat(rx, version, confidence)


def _pats(val) -> list:
    vals = val if isinstance(val, list) else [val]
    return [p for p in (_pattern(v) for v in vals) if p]


def _reportable(t: dict) -> bool:
    cats = set(t.get("cats") or [])
    if cats & APP_CATS:
        return True
    return bool(t.get("cpe")) and not cats <= NOT_APPS


_DB: Optional[dict] = None


def _db() -> dict:
    """name -> compiled rules, for the reportable technologies and those they
    require (a WordPress plugin is only a plugin where WordPress is)."""
    global _DB
    if _DB is not None:
        return _DB
    try:
        raw = json.loads(cache.feed_path(FEED_FILE).read_text())
    except (OSError, ValueError):
        _DB = {}
        return _DB
    want = {n for n, t in raw.items() if _reportable(t)}
    for n in list(want):
        for r in _as_list(raw[n].get("requires")):
            if r in raw:
                want.add(r)
    db = {}
    for n in want:
        t = raw[n]
        rules = {}
        for f in FIELDS:
            v = t.get(f)
            if v is None:
                continue
            if isinstance(v, dict):
                rules[f] = {k.lower().strip(): _pats(p) for k, p in v.items()}
            else:
                rules[f] = _pats(v)
        db[n] = {"rules": rules, "cats": set(t.get("cats") or []), "cpe": t.get("cpe", ""),
                 "requires": _as_list(t.get("requires")), "reqcat": set(_as_list(t.get("requiresCategory"))),
                 "excludes": _as_list(t.get("excludes")), "implies": _as_list(t.get("implies")),
                 "report": _reportable(t)}
    _DB = db
    return db


def _as_list(v) -> list:
    return [] if v is None else (v if isinstance(v, list) else [v])


def _version(p: _Pat, m: re.Match) -> str:
    """'\\1', '\\1?\\1:\\2' (ternary), literal text: Wappalyzer's version rule."""
    if not p.version:
        return ""
    groups = [m.group(0)] + list(m.groups())

    def sub(s):
        return re.sub(r"\\(\d)", lambda x: (groups[int(x.group(1))] or "")
                      if int(x.group(1)) < len(groups) else "", s)
    tmpl = p.version
    t = re.fullmatch(r"(.*?)\?(.*?):(.*)", tmpl)
    if t:
        tmpl = t.group(2) if sub(t.group(1)) else t.group(3)
    v = sub(tmpl).strip()
    return v if re.match(r"\d", v) and len(v) <= 24 else ""


_META = re.compile(r"<meta\s[^>]*>", re.I)
_ATTR = re.compile(r"""([a-z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.I | re.S)
_SRC = re.compile(r"""\bsrc\s*=\s*["']?([^"'\s>]+)""", re.I)


def page_inputs(headers: dict, body: bytes, url: str) -> dict:
    html = body.decode("utf-8", "replace") if body else ""
    hdrs: dict = {}
    for k, v in (headers or {}).items():
        hdrs[str(k).lower()] = (hdrs[str(k).lower()] + ", " + str(v)) if str(k).lower() in hdrs else str(v)
    cookies: dict = {}
    for part in re.split(r",\s*(?=[^;,=\s]+=)", hdrs.get("set-cookie", "")):
        name, _, val = part.split(";", 1)[0].partition("=")
        if name.strip():
            cookies[name.strip().lower()] = val.strip()
    meta: dict = {}
    for tag in _META.findall(html):
        attrs = {a.lower(): (b or c or d) for a, b, c, d in _ATTR.findall(tag)}
        key = (attrs.get("name") or attrs.get("property") or attrs.get("http-equiv") or "").lower()
        if key and "content" in attrs:
            meta.setdefault(key, []).append(attrs["content"])
    srcs, inline = [], []
    for attrs, content in _SCRIPT.findall(html):
        m = _SRC.search(attrs)
        if m:
            srcs.append(m.group(1))
        elif content.strip():
            inline.append(content[:20000])
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", html)))
    return {"headers": hdrs, "cookies": cookies, "meta": meta, "scriptSrc": srcs, "scripts": inline,
            "html": html, "url": [url], "text": [text]}


def _hits(rules: dict, inp: dict):
    """Yield (confidence, version) for every rule of a technology that matches."""
    for field, rule in rules.items():
        have = inp.get(field)
        if not have:
            continue
        if isinstance(rule, dict):                       # headers, cookies, meta
            for key, pats in rule.items():
                if key not in have:
                    continue
                vals = have[key] if isinstance(have[key], list) else [have[key]]
                for p in pats:
                    for v in vals:
                        m = p.rx.search(v)
                        if m:
                            yield p.confidence, _version(p, m)
                            break
        else:
            hay = [have] if isinstance(have, str) else have
            for p in rule:
                for h in hay:
                    m = p.rx.search(h)
                    if m:
                        yield p.confidence, _version(p, m)
                        break


def detect(headers: dict, body: bytes, url: str = "") -> list[dict]:
    """[{name, version, cpe, cats}] for the reportable technologies the page shows."""
    if MODE == "off":
        return []
    db = _db()
    if not db:
        return []
    inp = page_inputs(headers, body, url)
    found: dict = {}
    for name, t in db.items():
        conf, ver = 0, ""
        for c, v in _hits(t["rules"], inp):
            conf += c
            if len(v) > len(ver):
                ver = v
        if conf >= 50:
            found[name] = ver
    present = set(found)
    for name in list(found):
        for imp in db[name]["implies"]:
            present.add(imp.split("\\;")[0])
    cats_present = {c for n in present if n in db for c in db[n]["cats"]}
    out = []
    for name, ver in found.items():
        t = db[name]
        if t["requires"] and not any(r in present for r in t["requires"]):
            continue
        if t["reqcat"] and not (t["reqcat"] & cats_present):
            continue
        if any(x in present for x in t["excludes"]):
            continue
        if t["report"]:
            out.append({"name": name, "version": ver, "cpe": t["cpe"], "cats": sorted(t["cats"])})
    return out
