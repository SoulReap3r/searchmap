"""The confidence engine.

Given a raw NVD CVE and the detected (product, version), decide whether the CVE
*actually* applies, with evidence. This is the module that separates searchmap
from a keyword grep: it reads every ``cpeMatch`` for our product, checks the
detected version against the real version bounds, and refuses to call an
unbounded wildcard match a confirmed vulnerability.

Confidence:
  CONFIRMED  exact version pin == detected, or a fully-bounded range includes it
  PROBABLE   a single-bounded range includes it
  POSSIBLE   product matches but version is unbounded / unknown, or our product
             is only a secondary condition behind another vulnerable product
  UNKNOWN    no version to reason about and no bounds to lean on
  NOT_APPLICABLE  detected version is explicitly outside every range -> dropped
"""
from __future__ import annotations
import re
from typing import Optional

from ..core.cpe import CPE
from ..core.models import Confidence, CveFinding, Reference
from ..core.versioning import eq, satisfies, has_any_bound, InvalidVersion, compare
from ..intelligence import nvd


_BUILD_AFFECTED = [
    r"\b{b}\b\s*(?:and|or)\s*(?:before|earlier|prior|below|older)",
    r"(?:through|thru|up\s*to|upto|<=)\s*(?:build\s*)?\b{b}\b",
]
_BUILD_FIXED = [
    r"(?:before|prior\s*to|earlier\s*than|older\s*than|<)\s*(?:build\s*)?\b{b}\b",
    r"(?:fixed|patched|resolved|addressed)\s+in\s+(?:build\s*)?\b{b}\b",
]


_DESC_RANGE = [
    re.compile(r"v?(\d+(?:\.\d+)*)\s*(?:to|through|thru|-)\s*v?(\d+(?:\.\d+)*)", re.I),
    re.compile(r"(?:before|prior to|earlier than|below)\s+v?(\d+(?:\.\d+)+)", re.I),
    re.compile(r"v?(\d+(?:\.\d+)+)\s+and\s+(?:earlier|before|prior|below)", re.I),
]


def desc_range_holds(desc: str, product: str, version: str) -> str:
    """The version range a CVE description gives right after the product's
    name, if it holds *version*: ('ServiceDesk Plus MSP v5 to v9.0 v9030',
    'manageengine_servicedesk_plus', '7.6.0') -> 'ServiceDesk Plus MSP v5 to
    v9.0'. '' when there is none or it does not hold the version."""
    loose = {"server", "plus", "http", "httpd", "daemon", "service", "enterprise", "edition", "suite", "web"}
    words = sorted({w for w in re.split(r"[_\s]+", (product or "").lower()) if len(w) >= 4 and w not in loose},
                   key=len, reverse=True)
    key = next((w for w in words if re.search(re.escape(w), desc or "", re.I)), "")
    if not key:
        return ""
    for m in re.finditer(re.escape(key), desc, re.I):
        tail = desc[m.start():m.start() + len(key) + 40]
        try:
            r = _DESC_RANGE[0].search(tail, len(key))
            if r and compare(r.group(1), version) <= 0 <= compare(r.group(2), version):
                return tail[:r.end()].strip()
            r = _DESC_RANGE[1].search(tail, len(key))
            if r and compare(version, r.group(1)) < 0:
                return tail[:r.end()].strip()
            r = _DESC_RANGE[2].search(tail, len(key))
            if r and compare(version, r.group(1)) <= 0:
                return tail[:r.end()].strip()
        except InvalidVersion:
            continue
    return ""


def build_verdict(build: str, desc: str):
    """Does the CVE *description text* say our build is affected? This is what a
    Google search does, and it beats NVD's structured range when that range is
    wrong (ManageEngine CVE-2020-14008 says '14710 and before' in prose but
    '<=13.0' in the CPE). Returns 'affected' / 'fixed' / None."""
    d = (desc or "").lower()
    b = re.escape(build) + r"(?![.\d])"      # '7' is not the build in '7.58'
    if any(re.search(p.format(b=b), d) for p in _BUILD_AFFECTED):
        return "affected"
    if any(re.search(p.format(b=b), d) for p in _BUILD_FIXED):
        return "fixed"          # our build IS the fix -> not affected
    if re.search(rf"\b{b}\b", d):
        return "affected"       # bare mention in this product's CVE -> affected
    return None


# RANKING CHANGE 2026-11-29 (revertable): build-number majors.
# Some vendors (ManageEngine) version by build number, and NVD itself writes
# those builds into the CPE `update` field: 14.9:build14900, 14.0:build14000.
# That is a convention we can read back: the first N digits of the build are
# the marketing major. Learned per product from the CPEs we see, seeded for
# zohocorp because the wildcard-range CVEs tend to be processed first.
_BUILD_MAJOR_DIGITS: dict[tuple[str, str], int] = {}
_BUILD_MAJOR_SEED = {"zohocorp": 2}


def _learn_build_convention(crit: CPE) -> None:
    u = (crit.update or "")
    if not (crit.has_version and u.startswith("build") and u[5:].isdigit()):
        return
    major = crit.version.split(".")[0]
    if major.isdigit() and u[5:].startswith(major):
        _BUILD_MAJOR_DIGITS[(crit.vendor, crit.product)] = len(major)


def _build_major_digits(detected: CPE) -> int:
    return _BUILD_MAJOR_DIGITS.get((detected.vendor, detected.product)) \
        or _BUILD_MAJOR_SEED.get(detected.vendor, 0)


def build_major_weakness(build: str, b: dict, digits: int) -> str:
    """Why a bounded range is a weak match for this build, or ''. Pure: a
    range that ends below the build's major, or starts above it, cannot
    contain it whatever the minor turns out to be."""
    if not (digits and build.isdigit() and len(build) > digits):
        return ""
    bmaj = int(build[:digits])
    def major(v):
        h = (v or "").split(".")[0]
        return int(h) if h.isdigit() else None
    for key in ("end_including", "end_excluding"):
        e = major(b.get(key))
        if e is not None and e < bmaj:
            return f"range ends at {b[key]}; build {build} is {bmaj}.x"
    for key in ("start_including", "start_excluding"):
        st = major(b.get(key))
        if st is not None and st > bmaj:
            return f"range starts at {b[key]}; build {build} is {bmaj}.x"
    return ""


def _pin_text(crit: CPE) -> str:
    u = crit.update or ""
    return crit.version + (u if re.fullmatch(r"[a-z]\d?|rc\d+|p\d+", u) else "")


def _same_pin(crit: CPE, detected: str) -> bool:
    """Two spellings NVD and banners disagree on, both meaning the same
    release: a letter suffix NVD keeps in the CPE update field (1.3.3 + c vs
    '1.3.3c'), and trailing zero components (10.3.6.0.0 vs '10.3.6.0')."""
    d = (detected or "").strip().lower()
    if not d:
        return False
    if _pin_text(crit).lower() == d and _pin_text(crit) != crit.version:
        return True
    strip0 = lambda v: re.sub(r"(\.0)+$", "", v)
    return strip0(crit.version.lower()) == strip0(d) and crit.version.lower() != d


def _release_line(pin: str, detected: str) -> bool:
    """pin '6.6' vs detected '6.6.1' -> True. The pin must have at least two
    numeric parts (a bare major is too broad) and the detected version must
    extend it by a further numeric part."""
    p, d = (pin or "").split("."), re.split(r"[.p-]", detected or "")
    return (len(p) >= 2 and len(d) > len(p) and all(x.isdigit() for x in p)
            and d[:len(p)] == p and d[len(p)].isdigit())


def _bounds(m: dict) -> dict:
    return {
        "start_including": m.get("versionStartIncluding"),
        "start_excluding": m.get("versionStartExcluding"),
        "end_including": m.get("versionEndIncluding"),
        "end_excluding": m.get("versionEndExcluding"),
    }


def _major(v: str) -> str:
    m = re.match(r"\d+", v or "")
    return m.group(0) if m else ""


def _line_meets(line: str, b: dict) -> bool:
    """Does an NVD range reach any release on the line ('7' = 7.0 up to, not
    including, 8)?"""
    from ..core.versioning import compare as _cmp, InvalidVersion

    def pad(v: str) -> str:               # '7' and '7.0' are the same point here
        return v + ".0" * max(0, 2 - v.count(".")) if re.fullmatch(r"\d+(?:\.\d+)*", v) else v

    def compare(a: str, b2: str) -> int:
        return _cmp(pad(a), pad(b2))
    nxt = str(int(line) + 1)
    try:
        lo_in, lo_ex = b["start_including"], b["start_excluding"]
        hi_in, hi_ex = b["end_including"], b["end_excluding"]
        if lo_in and compare(lo_in, nxt) >= 0:
            return False
        if lo_ex and compare(lo_ex, nxt) >= 0:
            return False
        if hi_ex and compare(hi_ex, line) <= 0:
            return False
        if hi_in and compare(hi_in, line) < 0:
            return False
    except InvalidVersion:
        return True
    return True


def _range_text(crit: CPE, b: dict) -> str:
    if crit.has_version:
        return f"= {crit.version}"
    parts = []
    if b["start_including"]:
        parts.append(f">= {b['start_including']}")
    if b["start_excluding"]:
        parts.append(f"> {b['start_excluding']}")
    if b["end_including"]:
        parts.append(f"<= {b['end_including']}")
    if b["end_excluding"]:
        parts.append(f"< {b['end_excluding']}")
    return " and ".join(parts) if parts else "all versions (no bound)"


def assess(cve_raw: dict, detected: CPE, build_label: str = "", any_vendor: bool = False) -> Optional[CveFinding]:
    """Return a CveFinding, or None if the CVE never references our product as a
    vulnerable component.

    ``build_label`` is the detected version when it's a build number that can't be
    compared to NVD's (marketing-version) ranges — used so the evidence says
    "detected build 14710, not comparable" rather than the false "version unknown"."""
    # honest phrase for the "can't compare" case
    unk = (f"detected build {build_label}, but NVD lists this product by marketing "
           f"version — build not directly comparable" if build_label else "target version unknown")
    desc = nvd.description(cve_raw)
    version = detected.version if detected.has_version else None
    our: list[tuple[dict, CPE, str]] = []
    other_products: set[tuple[str, str]] = set()
    multi_condition = False
    # Which configuration each node sits in. Another product only argues that
    # ours is a side condition when it is in the SAME configuration; separate
    # configurations are separate products with the same bug (CVE-2014-5301
    # lists ServiceDesk Plus, AssetExplorer, SupportCenter, IT360 that way).
    cfg_of = {id(node): i for i, cfg in enumerate(cve_raw.get("configurations", []))
              for node in cfg.get("nodes", [])}
    ours_in: set = set()
    others_in: list[tuple[int, tuple[str, str]]] = []

    for m, op, node in nvd.iter_cpe_matches(cve_raw):
        try:
            crit = CPE.parse(m["criteria"])
        except (ValueError, KeyError):
            continue
        if not m.get("vulnerable", False):
            continue
        # NVD files one product under several vendors over time (icecast:
        # icecast / xiph:icecast, webmin / gentoo:webmin, three for nginx).
        # A distinctive product name is the same software whoever the vendor.
        if crit.same_product(detected) or crit.same_renamed(detected) or \
                (any_vendor and crit.part == detected.part and crit.product == detected.product):
            _learn_build_convention(crit)                   # RANKING CHANGE 2026-11-29
            our.append((m, crit, op))
            ours_in.add(cfg_of.get(id(node)))
            if op == "AND" or len(node.get("cpeMatch", [])) > 1:
                multi_condition = True
        else:
            others_in.append((cfg_of.get(id(node)), (crit.vendor, crit.product)))

    if not our:
        return None
    other_products = {prod for cfg, prod in others_in if cfg in ours_in}

    best_conf = Confidence.NOT_APPLICABLE
    evidence: list[str] = []
    affected: list[str] = []
    applicable_any = False
    # RANKING CHANGE 2026-11-29 (revertable): is the winning verdict weak -
    # a wildcard node, or a range the build's major already rules out?
    # Tracked per verdict below; a solid match at the same confidence clears it.
    best_weak = ""
    digits = _build_major_digits(detected)
    # 'Drupal 7' (a generator tag, a title): the release line, not release 7.0
    line = version if version and re.fullmatch(r"\d{1,2}", version) else ""

    for m, crit, op in our:
        b = _bounds(m)
        rng = _range_text(crit, b)
        affected.append(rng)
        # RANKING CHANGE 2026-11-29: why this verdict would be weak, if it is
        weak = ""
        if not crit.has_version and not has_any_bound(**b):
            weak = "no version bound in NVD"
        elif build_label and not crit.has_version:
            weak = build_major_weakness(build_label, b, digits)

        if line and crit.has_version:              # a release line against a pin
            if _major(crit.version) == line:
                conf, ev = Confidence.PROBABLE, (f"NVD pins {crit.version}; the target is on the {line}.x line, "
                                                 f"exact release unknown")
            else:
                conf, ev = Confidence.NOT_APPLICABLE, f"affects only {crit.version}, target is {line}.x"
        elif line and has_any_bound(**b):          # a release line against a range
            if _line_meets(line, b):
                conf, ev = Confidence.PROBABLE, (f"affects {rng}, which reaches the {line}.x line; "
                                                 f"exact release unknown")
            else:
                conf, ev = Confidence.NOT_APPLICABLE, f"affects {rng}; the target is on the {line}.x line"
        elif crit.has_version:                     # exact version pin
            if version is None:
                conf, ev = Confidence.POSSIBLE, f"CVE pins version {crit.version}; {unk}"
            elif eq(version, crit.version) or _same_pin(crit, version):
                conf, ev = Confidence.CONFIRMED, f"exact version match ({_pin_text(crit)})"
            elif _release_line(crit.version, version):
                # NVD often pins a release line ("6.6") for a bug in every
                # patch release of it. A longer detected version on that line
                # is likely affected; the advisory says which patch fixed it.
                conf, ev = Confidence.PROBABLE, (f"NVD pins {crit.version}; detected {version} is on that "
                                                 f"release line - check which patch release fixed it")
            else:
                conf, ev = Confidence.NOT_APPLICABLE, f"affects only {crit.version}, target is {version}"
        elif has_any_bound(**b):                    # bounded range
            if version is None:
                conf, ev = Confidence.POSSIBLE, f"affects {rng}; {unk}"
            elif satisfies(version, **b):
                two_sided = (b["start_including"] or b["start_excluding"]) and \
                            (b["end_including"] or b["end_excluding"])
                conf = Confidence.CONFIRMED if two_sided else Confidence.PROBABLE
                ev = f"version {version} is within affected range {rng}"
            else:
                conf, ev = Confidence.NOT_APPLICABLE, f"version {version} is outside affected range {rng}"
        else:                                       # unbounded wildcard
            if other_products:
                conf = Confidence.POSSIBLE
                ex = sorted(other_products)[0]
                ev = (f"this product is listed with no version bound; the primary "
                      f"vulnerable component is {ex[0]}:{ex[1]} — likely not this service")
            elif version is None:
                conf, ev = Confidence.UNKNOWN, f"product matches, no version bound; {unk}"
            else:
                conf, ev = Confidence.POSSIBLE, ("NVD lists this product with no version bound "
                                                 "(nominally all versions) — verify against vendor advisory")

        if conf != Confidence.NOT_APPLICABLE:
            applicable_any = True
        if conf.rank < best_conf.rank:
            best_conf, evidence = conf, [ev]
            best_weak = weak                            # RANKING CHANGE 2026-11-29
        elif conf == best_conf:
            if ev not in evidence:
                evidence.append(ev)
            best_weak = best_weak and weak              # a solid match at the same level wins

    if not applicable_any:
        best_conf = Confidence.NOT_APPLICABLE  # every match excluded the version

    # description-text verdict for build numbers (what Google does) — authoritative
    # when NVD's structured range disagrees with its own prose
    if build_label:
        verdict = build_verdict(build_label, desc)
        if verdict == "affected" and best_conf.rank > Confidence.PROBABLE.rank:
            best_conf = Confidence.PROBABLE
            evidence = [f"NVD description names build {build_label} as affected"] + evidence
        elif verdict == "fixed":
            best_conf = Confidence.NOT_APPLICABLE
            evidence = [f"NVD description: build {build_label} is the fixed version — not affected"]

    # NVD's record names our product with no version at all ('-', no bounds),
    # but its own description states a range ('ServiceDesk Plus MSP v5 to
    # v9.0'): when that range holds the detected version, one source says yes.
    # Only ever raises a weak match; it never rules one out.
    if version and best_conf == Confidence.POSSIBLE and best_weak == "no version bound in NVD":
        said = desc_range_holds(desc, detected.product, version)
        if said:
            best_conf, best_weak = Confidence.PROBABLE, ""
            evidence = [f"NVD's description says '{said}', which holds {version} "
                        f"(its structured record gives no version)"]

    f = CveFinding(cve_id=cve_raw.get("id", ""))
    f.description = desc
    met = nvd.metric(cve_raw)
    f.cvss_score, f.cvss_severity = met["score"], met["severity"]
    f.cvss_vector, f.cvss_version = met["vector"], met["version"]
    f.no_auth_any = nvd.no_auth_anywhere(cve_raw)
    f.kev, f.kev_date = nvd.kev_inline(cve_raw)
    f.cwe = nvd.cwes(cve_raw)
    f.published = cve_raw.get("published", "")[:10]
    f.confidence = best_conf
    f.evidence = evidence
    # RANKING CHANGE 2026-11-29: a weak POSSIBLE sinks a tier and says why
    f.weak = best_weak if best_conf == Confidence.POSSIBLE else ""
    if f.weak:
        f.evidence = f.evidence + [f"weak: {f.weak}"]
    f.affected = sorted(set(a for a in affected if a))
    f.references = [Reference(url=r["url"], tags=r["tags"], source="NVD")
                    for r in nvd.references(cve_raw)]

    # missing-evidence prompts (what the operator still has to confirm)
    if version is None:
        if build_label:
            f.missing_evidence.append(
                f"map build {build_label} to a marketing version to compare against NVD's range "
                f"(check the vendor advisory / changelog)")
        else:
            f.missing_evidence.append("exact service version (re-fingerprint or banner-grab)")
    if multi_condition:
        f.missing_evidence.append("additional config/platform condition in the NVD node (see configurations)")
    if best_conf in (Confidence.CONFIRMED, Confidence.PROBABLE):
        f.missing_evidence.append("vulnerable configuration actually enabled, and no backported vendor patch")
    return f
