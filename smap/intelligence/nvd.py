"""NIST NVD 2.0 API client — CVE discovery by CPE, and product->CPE resolution.

Rate limits: 5 requests / 30s anonymous, 50 / 30s with an API key in the
``NVD_API_KEY`` env var. We cache aggressively so a re-scan is instant and the
offline profile works. We do NOT trust NVD's CPE match blindly: this module
only *fetches*; ``correlation.applicability`` decides whether a CVE truly
applies to the detected version.
"""
from __future__ import annotations
import os
import re
from typing import Optional

from ..core import cache, http
from ..core.cpe import CPE, alias_lookup, normalize_product

API_CVE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_CPE = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
CVE_TTL = 24 * 3600
CPE_TTL = 30 * 24 * 3600

# NVD keys look like a UUID. Anything else (a placeholder such as "...",
# "YOUR-KEY") is ignored so a bad value can't silently break lookups — we just
# fall back to anonymous (slower) instead of sending a key NVD will reject.
_KEY_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def api_key() -> str:
    k = (os.environ.get("NVD_API_KEY") or "").strip()
    return k if _KEY_RE.match(k) else ""


def _headers() -> dict:
    k = api_key()
    return {"apiKey": k} if k else {}


def _interval() -> float:
    return 0.7 if api_key() else 6.2


def resolve_cpe(product: str, version: str = "", *, offline: bool = False) -> Optional[CPE]:
    """Map a product string to a canonical CPE (part,vendor,product). Alias map
    first (no network), then the NVD CPE dictionary (cached). In offline mode
    only the alias map and existing cache are consulted."""
    hit = alias_lookup(product)
    if hit:
        part, vendor, prod = hit
        return CPE(part, vendor, prod, version or "*")

    # nmap product strings carry protocol and daemon words that are not in
    # NVD's product names ("CouchDB httpd", "JAMES smtpd", "Redis key-value
    # store", "HttpFileServer httpd"). Try the string as given, then with
    # those words removed, then with CamelCase split.
    for query in _query_variants(product):
        hit = _dictionary_lookup(query, version, offline=offline)
        if hit:
            return hit
    return None


_BANNER_WORDS = re.compile(
    r"\b(httpd|smtpd|pop3d|imapd|ftpd|sshd|ircd|nntpd|telnetd|snmpd|rpcbind|daemon|"
    r"key value store|remote admin|rest api|protocol|transport)\b")


def _query_variants(product: str) -> list[str]:
    norm = normalize_product(product)
    out = [norm]
    stripped = " ".join(_BANNER_WORDS.sub(" ", norm).split())
    out.append(stripped)
    # HttpFileServer -> http file server
    camel = normalize_product(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", product or ""))
    out.append(camel)
    out.append(" ".join(_BANNER_WORDS.sub(" ", camel).split()))
    # Descriptive tails ("Icecast streaming media server") and names NVD
    # writes as one word ("Sync Breeze" -> syncbreeze): try the leading words,
    # then the first two joined. A lone leading word must be distinctive.
    words = stripped.split()
    for n in range(len(words) - 1, 0, -1):
        if n == 1 and (len(words[0]) < 4 or words[0] in _VENDOR_WORDS):
            break
        out.append(" ".join(words[:n]))
    if len(words) >= 2 and words[0] not in _VENDOR_WORDS:
        out.append(words[0] + words[1])
    return [q for q in dict.fromkeys(out) if q and len(q) >= 3]


_VENDOR_WORDS = {"microsoft", "apache", "oracle", "ibm", "cisco", "google", "adobe", "hp", "sun", "gnu",
                 "open", "linux", "windows", "the", "simple", "easy", "free", "web", "http", "ftp"}


def _dictionary_candidates(norm: str, *, offline: bool) -> list[CPE]:
    """Application CPEs from NVD's dictionary for a keyword, best first:
    most words shared with the query, then the shorter product name. Distinct
    (vendor, product) pairs only."""
    cached = cache.get("cperesolve100", norm, CPE_TTL, offline=offline)
    if cached is None:
        if offline:
            return []
        try:
            data = http.get_json(API_CPE, params={"keywordSearch": norm, "resultsPerPage": 200},
                                 headers=_headers(), min_interval=_interval(), timeout=30)
            cached = sorted({":".join(p["cpe"]["cpeName"].split(":")[:5]) for p in data.get("products", [])})
            cache.put("cperesolve100", norm, cached)
        except http.HttpError:
            return []
    toks = set(norm.split())
    scored = {}
    for name in cached:
        try:
            c = CPE.parse(name + ":*:*:*:*:*:*:*:*") if name.count(":") < 12 else CPE.parse(name)
        except ValueError:
            continue
        if c.part != "a":
            continue
        prodtoks = set(c.product.replace("_", " ").replace("-", " ").split())
        overlap = len(toks & prodtoks)
        if overlap:
            scored[(c.vendor, c.product)] = ((overlap, -len(prodtoks)), c)
    return [c for _, c in sorted(scored.values(), key=lambda kc: kc[0], reverse=True)]


def _dictionary_lookup(norm: str, version: str, *, offline: bool) -> Optional[CPE]:
    cands = _dictionary_candidates(norm, offline=offline)
    return cands[0].with_version(version or "*") if cands else None


def resolve_candidates(product: str, version: str = "", *, offline: bool = False, limit: int = 3) -> list[CPE]:
    """Every plausible CPE for a product string, best first. An alias is
    final; otherwise the dictionary may offer several products that fit the
    name equally (apache:james and apache:james_server) and only their CVE
    data can tell which one the banner means."""
    hit = alias_lookup(product)
    if hit:
        return [CPE(hit[0], hit[1], hit[2], version or "*")]
    out, seen = [], set()
    for query in _query_variants(product):
        cands = _dictionary_candidates(query, offline=offline)
        if not cands:
            continue
        best = None
        for c in cands:
            if not _named_by(c, query):
                continue
            ptoks = set(c.product.replace("_", " ").replace("-", " ").split())
            ov = len(set(query.split()) & ptoks)
            best = ov if best is None else best
            if ov < best or (c.vendor, c.product) in seen:
                continue
            seen.add((c.vendor, c.product))
            out.append(c.with_version(version or "*"))
            if len(out) >= limit:
                return out
        if out:
            break
    return out


def exact_match(product: str, *, offline: bool = False) -> bool:
    """The banner's product is known under that whole name: an alias, or a
    dictionary product whose words are all among the banner's ('Apache
    James' -> apache:james). Not one that merely shares a word: 'Indy httpd'
    (nmap's name for the Delphi library under PRTG) -> linuxfoundation:
    indy-node is Hyperledger. Used to decide whose version the banner's is."""
    if alias_lookup(product):
        return True
    q = normalize_product(product)
    words = set(q.split())
    queries = [q]
    raw = product.strip().lower()
    # 'mod_ssl' is one word to the dictionary: 'mod ssl' finds SSL modules
    if re.fullmatch(r"[a-z0-9]+[_-][a-z0-9_-]+", raw) and raw != q:
        queries.append(raw)
    for query in queries:
        for c in _dictionary_candidates(query, offline=offline):
            ptoks = set(c.product.replace("_", " ").replace("-", " ").split())
            if ptoks and ptoks <= words | {c.vendor}:
                return True
    return False


def _named_by(c: CPE, query: str) -> bool:
    """A banner names a product by its name: the CPE product's first word
    must be a word of the query, or share a stem with one ('distccd' names
    distcc, 'HP Power Manager' names hp:power_manager). The dictionary's
    keyword search also returns products that merely CONTAIN a word: 'Indy
    httpd' (the library under PRTG) came back as hmtalk:daview_indy, a media
    player, which then took the banner's version from PRTG."""
    words = set(query.split())
    head = c.product.replace("-", "_").split("_")[0]
    if not head:
        return False
    return head in words or any(len(head) >= 4 and (w.startswith(head) or head.startswith(w)) and len(w) >= 4
                                for w in words)


def resolve_described(text: str, *, offline: bool = False) -> Optional[CPE]:
    """A product named in free text (nmap's extrainfo: 'Paessler PRTG
    bandwidth monitor'). Looser than resolve_app_cpe, so it needs more
    proof: at least two words of the text must appear in the CPE's vendor
    and product together."""
    words = normalize_product(text).split()
    for n in range(min(len(words), 4), 1, -1):
        q = " ".join(words[:n])
        cached = cache.get("cperesolve100", q, CPE_TTL, offline=offline)
        _dictionary_candidates(q, offline=offline) if cached is None else None
        cached = cache.get("cperesolve100", q, CPE_TTL, offline=offline) or []
        best = None
        for name in cached:
            try:
                c = CPE.parse(name + ":*:*:*:*:*:*:*:*") if name.count(":") < 12 else CPE.parse(name)
            except ValueError:
                continue
            if c.part != "a":
                continue
            toks = set((c.vendor + " " + c.product).replace("_", " ").replace("-", " ").split())
            ov = len(set(words) & toks)
            if ov >= 2 and (best is None or (ov, -len(toks)) > best[0]):
                best = ((ov, -len(toks)), c)
        if best:
            return CPE(best[1].part, best[1].vendor, best[1].product, "*")
    return None


def resolve_app_cpe(name: str, version: str = "", *, offline: bool = False) -> Optional[CPE]:
    """Strict resolution for an application NAME seen in a page title or a
    whatweb plugin. resolve_cpe() accepts any token overlap, which is right
    for an nmap product string and wrong for a word off a web page ('Home'
    would match something). Here the NVD product must BE the name: alias hit,
    or a CPE whose product (or vendor) equals the normalised name."""
    # 'Exhibitor for ZooKeeper': the application is what stands before 'for'
    head = re.split(r"\s+for\s+", name.strip(), maxsplit=1, flags=re.I)[0]
    if head and head != name.strip() and len(head) >= 4:
        return (_resolve_app_exact(name, version, offline=offline)
                or _resolve_app_exact(head, version, offline=offline))
    hit = _resolve_app_exact(name, version, offline=offline)
    if hit:
        return hit
    # 'salt-api', 'gitlab-workhorse', 'foo-server': a component names itself
    # after the product. Try the product part when the full name is unknown.
    base = re.sub(r"[-_ ](api|server|web|webui|ui|admin|http|httpd|daemon|workhorse|proxy|gateway)$", "",
                  name.strip(), flags=re.I)
    if base != name.strip() and len(base) >= 4:
        return _resolve_app_exact(base, version, offline=offline)
    return None


def _resolve_app_exact(name: str, version: str = "", *, offline: bool = False) -> Optional[CPE]:
    hit = alias_lookup(name) if normalize_product(name) in __import__(
        "smap.core.cpe", fromlist=["ALIASES"]).ALIASES else None
    if hit:
        return CPE(hit[0], hit[1], hit[2], version or "*")
    norm = normalize_product(name)
    if not norm or len(norm) < 3:
        return None
    raw = name.strip().lower()
    # 'mod_ssl' is one word to the dictionary ('mod ssl' finds SSL modules):
    # ask with the token as written when it is one joined word
    query = raw if (re.fullmatch(r"[a-z0-9]+[_-][a-z0-9_-]+", raw) and raw != norm) else norm
    cached = cache.get("cperesolve", query, CPE_TTL, offline=offline)
    if cached is None:
        if offline:
            return None
        try:
            data = http.get_json(API_CPE, params={"keywordSearch": query, "resultsPerPage": 20},
                                 headers=_headers(), min_interval=_interval(), timeout=30)
            cached = [p["cpe"]["cpeName"] for p in data.get("products", [])]
            cache.put("cperesolve", query, cached)
        except http.HttpError:
            return None
    want = {norm.replace(" ", "_"), norm.replace(" ", "-"), norm.replace(" ", ""), raw}
    for cname in cached:
        try:
            c = CPE.parse(cname)
        except ValueError:
            continue
        # 'HP Power Manager' is vendor hp, product power_manager
        if c.part == "a" and (c.product in want or f"{c.vendor}_{c.product}" in want
                              or (c.vendor in want and c.product.startswith(c.vendor))):
            return CPE(c.part, c.vendor, c.product, version or "*")
    # The page names the VENDOR ('All topics | CODOLOGIC' is Codologic's
    # CodoForum): when the name is a vendor in NVD and one product holds at
    # least two thirds of that vendor's entries, that product is meant.
    by_vendor: dict = {}
    for cname in cached:
        try:
            c = CPE.parse(cname)
        except ValueError:
            continue
        if c.part == "a" and c.vendor in want:
            by_vendor[c.product] = by_vendor.get(c.product, 0) + 1
    if by_vendor:
        top, n = max(by_vendor.items(), key=lambda kv: kv[1])
        if n * 3 >= sum(by_vendor.values()) * 2:
            v = next(c for c in (CPE.parse(x) for x in cached) if c.product == top)
            return CPE("a", v.vendor, top, version or "*")
    # NVD's dictionary is incomplete: some products exist only inside CVE
    # records (hp:power_manager). Read the name as '<vendor> <product>' and
    # keep the guess only if NVD has CVEs filed under exactly that pair.
    words = norm.split()
    if len(words) >= 2:
        # offline, fetch_cves answers from the cache only: a guess an online
        # run already checked keeps working without the network
        guess = CPE("a", words[0], "_".join(words[1:]), "*")
        if fetch_cves(guess, offline=offline, max_pages=1):
            return CPE(guess.part, guess.vendor, guess.product, version or "*")
    return None


def sibling_products(cpe: CPE, *, offline: bool = False, limit: int = 4) -> list[str]:
    """The vendor's longer product names that start with this one: NVD files
    Confluence's CVEs under atlassian:confluence_server and
    confluence_data_center while the dictionary resolves 'Confluence' to
    atlassian:confluence (one 2005 CVE). Two sources, each one request,
    cached a month: the dictionary's prefix match (first page) and the
    products named in the configurations of CVEs that mention the name."""
    if cpe.vendor in ("", "*") or "_" in cpe.product or len(cpe.product) < 4:
        return []
    key = f"{cpe.part}:{cpe.vendor}:{cpe.product}"
    cached = cache.get("cpesiblings", key, CPE_TTL, offline=offline)
    if cached is not None:
        return cached
    if offline:
        return []
    found: dict[str, int] = {}
    prefix = f"{cpe.part}:{cpe.vendor}:{cpe.product}_"
    try:
        data = http.get_json(API_CPE, params={"cpeMatchString": f"cpe:2.3:{prefix}*", "resultsPerPage": 200},
                             headers=_headers(), min_interval=_interval(), timeout=30)
        for p in data.get("products", []):
            parts = p["cpe"]["cpeName"].split(":")
            if len(parts) > 4 and parts[3] == cpe.vendor and parts[4].startswith(cpe.product + "_"):
                found[parts[4]] = found.get(parts[4], 0) + 1
    except (http.HttpError, KeyError, TypeError):
        pass
    try:
        data = http.get_json(API_CVE, params={"keywordSearch": cpe.product.replace("_", " "), "resultsPerPage": 100},
                             headers=_headers(), min_interval=_interval(), timeout=40)
        for v in data.get("vulnerabilities", []):
            for conf in v.get("cve", {}).get("configurations", []):
                for node in conf.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        parts = m.get("criteria", "").split(":")
                        if len(parts) > 4 and parts[2] == cpe.part and parts[3] == cpe.vendor \
                                and parts[4].startswith(cpe.product + "_"):
                            found[parts[4]] = found.get(parts[4], 0) + 1
    except (http.HttpError, KeyError, TypeError):
        pass
    out = [p for p, _ in sorted(found.items(), key=lambda kv: -kv[1])][:limit]
    cache.put("cpesiblings", key, out)
    return out


def fetch_cves(cpe: CPE, *, offline: bool = False, ttl: int = CVE_TTL,
               max_pages: int = 4) -> list[dict]:
    """Return raw NVD CVE objects whose configurations reference this
    product+version (NVD's own version-aware match — we re-verify downstream)."""
    vmatch = cpe.to_string()
    cached = cache.get("nvdcve", vmatch, ttl, offline=offline)
    if cached is not None:
        return cached
    if offline:
        return []
    results: list[dict] = []
    start = 0
    per = 2000
    for _ in range(max_pages):
        try:
            data = http.get_json(API_CVE, headers=_headers(), min_interval=_interval(),
                                 timeout=40,
                                 params={"virtualMatchString": vmatch,
                                         "resultsPerPage": per, "startIndex": start})
        except http.HttpError:
            break
        vulns = data.get("vulnerabilities", [])
        results.extend(v["cve"] for v in vulns)
        total = data.get("totalResults", 0)
        start += per
        if start >= total or not vulns:
            break
    cache.put("nvdcve", vmatch, results)
    return results


def search_cves(name: str, *, offline: bool = False) -> list[dict]:
    """CVE records whose text names a product NVD's dictionary has no CPE
    for (htmLawed lives inside GLPI's CVE-2022-35914): the API's exact-phrase
    keyword search, kept to records that name it as a whole word. Cached."""
    q = " ".join(name.split()).strip()
    if len(q) < 4:
        return []
    cached = cache.get("nvdkw", q.lower(), CVE_TTL, offline=offline)
    if cached is None:
        if offline:
            return []
        try:
            data = http.get_json(API_CVE, params={"keywordSearch": q, "keywordExactMatch": "", "resultsPerPage": 50},
                                 headers=_headers(), min_interval=_interval(), timeout=40)
        except http.HttpError:
            return []
        cached = [v["cve"] for v in data.get("vulnerabilities", [])]
        cache.put("nvdkw", q.lower(), cached)
    rx = re.compile(r"(?<![\w])" + re.escape(q) + r"(?![\w])", re.I)
    return [c for c in cached if rx.search(description(c) or "")]


def fetch_one(cve_id: str, *, offline: bool = False) -> Optional[dict]:
    cached = cache.get("nvdone", cve_id, CVE_TTL, offline=offline)
    if cached is not None:
        return cached
    if offline:
        return None
    try:
        data = http.get_json(API_CVE, params={"cveId": cve_id}, headers=_headers(),
                             min_interval=_interval(), timeout=30)
    except http.HttpError:
        return None
    vulns = data.get("vulnerabilities", [])
    obj = vulns[0]["cve"] if vulns else None
    if obj:
        cache.put("nvdone", cve_id, obj)
    return obj


# ---- parsing helpers (pure, unit-testable) ----

def description(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def metric(cve: dict) -> dict:
    """Best available CVSS metric as {score, severity, vector, version}."""
    m = cve.get("metrics", {})
    for fam in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if fam in m and m[fam]:
            e = m[fam][0]
            d = e.get("cvssData", {})
            return {
                "score": d.get("baseScore"),
                "severity": d.get("baseSeverity") or e.get("baseSeverity", ""),
                "vector": d.get("vectorString", ""),
                "version": d.get("version", fam.replace("cvssMetric", "")),
            }
    return {"score": None, "severity": "", "vector": "", "version": ""}


def no_auth_anywhere(cve: dict) -> bool:
    """Network-reachable with no login in ANY of NVD's CVSS versions. Later
    re-scores mark classics PR:L (EternalBlue, Elasticsearch MVEL RCE) where
    the original v2 vector, and practice, say Au:N."""
    for fam, rows in cve.get("metrics", {}).items():
        for e in rows or []:
            v = e.get("cvssData", {}).get("vectorString", "")
            if "AV:N" in v and ("PR:N" in v or "Au:N" in v):
                return True
    return False


def references(cve: dict) -> list[dict]:
    return [{"url": r.get("url", ""), "tags": r.get("tags", [])}
            for r in cve.get("references", [])]


def cwes(cve: dict) -> list[str]:
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def kev_inline(cve: dict) -> tuple[bool, str]:
    """NVD embeds CISA KEV status directly."""
    if cve.get("cisaExploitAdd"):
        return True, cve.get("cisaExploitAdd", "")
    return False, ""


def iter_cpe_matches(cve: dict):
    """Yield (cpeMatch dict, node_operator) for every cpeMatch in the CVE's
    configurations, so applicability can reason about version ranges and AND
    conditions."""
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            op = node.get("operator", "OR")
            for m in node.get("cpeMatch", []):
                yield m, op, node
