"""What an exploit TITLE says: does it name this product, does its version range cover ours, is it a way in. Pure text rules shared by the lead passes."""
from __future__ import annotations
import re

from ..core.models import CveFinding


_T_RANGE = re.compile(r"(?<![\d.])(\d+(?:\.\d+)+)\s*(-|<=|<|to)\s*(\d+(?:\.\d+)+)(?![\d.])")


_T_BELOW = re.compile(r"(?<![\d.]\s)(?<![\d.])(<=|<)\s*(\d+(?:\.\d+)+)(?![\d.])")


def title_covers(title: str, ver: str) -> bool:
    """Does an exploit TITLE state a version range that holds *ver*?
    'PostgreSQL 9.3-11.7 - ...' holds 11.3; 'Foo < 2.4.1' holds 2.3 and 2.4.1
    too: an exploit title's '<' is loose, the version it names is usually the
    one the exploit was written against (Xdebug '< 2.5.5' ran on 2.5.5)."""
    from ..core.versioning import compare, InvalidVersion
    try:
        for lo, op, hi in _T_RANGE.findall(title):
            if compare(lo, hi) < 0 and compare(ver, lo) >= 0 and compare(ver, hi) <= 0:
                return True
        if not _T_RANGE.search(title):
            for op, hi in _T_BELOW.findall(title):
                if compare(ver, hi) <= 0:
                    return True
    except InvalidVersion:
        return False
    return False


_T_EXACT = re.compile(r"(?<![\w.<>=])(\d+(?:\.(?:\d+|x))+)")


def versioned_title(title: str) -> bool:
    """Does the title name a version, a wildcard ('4.x') or a range at all?"""
    return bool(_T_RANGE.search(title) or _T_BELOW.search(title) or _T_EXACT.search(title))


def title_fits(title: str, ver: str) -> bool:
    """Is an exploit title about this version? A range must hold it, an exact
    version ('2.3.4', '2.3.x') must match it, and a title with no version at
    all ('DistCC Daemon - Command Execution') is kept. 'Apache HTTP Server
    2.4.49' is not about 2.4.41."""
    if not ver:
        return True
    if _T_RANGE.search(title) or _T_BELOW.search(title):
        return title_covers(title, ver)
    exact = _T_EXACT.findall(title)
    if not exact:
        return True
    have = [m.group(0) for m in (re.match(r"\d+", x) for x in ver.split(".")) if m]
    for t in exact:
        parts = t.split(".")
        if all(p == "x" or (i < len(have) and p == have[i]) for i, p in enumerate(parts)):
            return True
    return False


_SAME_PRODUCT_WORDS = {"http", "httpd", "server", "web", "webserver", "daemon", "service",
                       "remote", "multiple", "server's", "-", "–"}


def other_product(title: str, product: str) -> bool:
    """An Exploit-DB title for a different product of the same vendor: the
    query 'Apache httpd 2.4.41' also returns 'Apache Tomcat', 'Apache + PHP',
    'Apache CXF' and 'Webfroot Shoutbox (Apache)'. A title that continues with
    a version, a range, a module or one of the product's own words is kept."""
    ptoks = re.findall(r"[a-z0-9_]+", (product or "").lower())
    if not ptoks:
        return False
    vendor = ptoks[0]
    t = (title or "").lower()
    words = re.findall(r"\+|[a-z0-9_.'-]+|[<>=]", t)
    if not words:
        return False
    if words[0] != vendor:
        # the vendor named only in brackets: "Webfroot Shoutbox < 2.32 (Apache)"
        return any(vendor in grp.split() for grp in re.findall(r"\(([^)]*)\)", t)) and vendor not in t.split("(")[0]
    nxt = words[1] if len(words) > 1 else ""
    if nxt == "+":
        return True                                   # bundled with another product
    if not nxt or nxt in ptoks or nxt in _SAME_PRODUCT_WORDS or nxt.startswith("mod_"):
        return False
    if re.match(r"^[<>=\d]|^v\d|^\d", nxt) or re.match(r"^\d+\.x$", nxt):
        return False
    return bool(re.match(r"^[a-z][a-z0-9_']*$", nxt))  # another product's name


def _word_at(title: str, head: str) -> bool:
    """head (lowercase, alphanumeric) is in the title as whole words: spaces
    and punctuation inside it are ignored, so 'HTTP File Server' holds
    'httpfileserver' and 'TVT NVMS 1000' holds 'nvms', but the letters either
    side must not continue a word: 'EGREGIOUSBLUNDER' does not hold 'blunder',
    'OpenVms' not 'nvms', 'phpMyAdmin' not 'php'. Digits may touch ('Tomcat7')."""
    low = (title or "").lower()
    pos = [i for i, c in enumerate(low) if c.isalnum()]
    flat = "".join(low[i] for i in pos)
    at = flat.find(head)
    while at != -1:
        a, b = pos[at], pos[at + len(head) - 1]
        if (a == 0 or not low[a - 1].isalpha()) and (b + 1 >= len(low) or not low[b + 1].isalpha()):
            return True
        at = flat.find(head, at + 1)
    return False


def names_product(title: str, product: str) -> bool:
    """The title names this product at all: 'OpenSMTPD 2.0.0' also returned
    OpenCart, OpenSLP 2.0.0 and Openads. The product's first word, or its
    stem without a daemon 'd' (distccd -> 'DistCC Daemon'), must appear as
    a word of its own (see _word_at)."""
    ptoks = re.findall(r"[a-z0-9]+", (product or "").lower())
    if not ptoks:
        return True
    head = ptoks[0]
    return _word_at(title, head) or (len(head) > 4 and head.endswith("d") and _word_at(title, head[:-1]))


def _cve_about(f: CveFinding, product: str) -> bool:
    """Exploit-DB's CVE tag can be wrong (Achat's buffer overflow carries two
    u5CMS CVEs): the CVE is about this product only when its description
    names a word of the product."""
    words = [w for w in re.findall(r"[a-z][a-z0-9]{3,}", (product or "").lower()) if w not in _SAME_PRODUCT_WORDS]
    d = (f.description or "").lower()
    return not words or any(w in d for w in words)


_HOT_TITLE = re.compile(r"(?i)remote code|\brce\b|code execution|command execution|command injection|"
                        r"remote file inclusion|\brfi\b|arbitrary file upload|file upload|unauth|sql injection|"
                        r"authentication bypass|backdoor|local file inclusion|\blfi\b|file inclusion|"
                        r"directory traversal|path traversal|arbitrary file (?:read|download|disclosure)|"
                        # a remote memory-corruption exploit is a shell when it is not marked (DoS)/(PoC)
                        r"remote (?:stack |heap |seh |buffer )*overflow|remote overflow|\bbof\b|"
                        r"(?:stack|heap|buffer) overflow(?! \(dos\))|"
                        # a grab-bag advisory usually holds an upload or an injection
                        r"multiple vulnerabilities|"
                        # a read of files on the box (Cassandra Web 'Remote File Read')
                        r"(?:remote|local|arbitrary) file (?:read|disclosure|download)|file read")


# within the hot titles, what to show first: code execution, then a way past
# the login, then reading files (an LFI is often the way in, but after an RCE)
_TITLE_TIER = [re.compile(r"(?i)remote code|\brce\b|code execution|command execution|command injection|"
                          r"remote file inclusion|\brfi\b|file upload|backdoor"),
               re.compile(r"(?i)unauth|sql injection|authentication bypass|remote (?:stack |heap |seh |buffer )*overflow")]


def _title_tier(title: str) -> int:
    return next((i for i, rx in enumerate(_TITLE_TIER) if rx.search(title or "")), len(_TITLE_TIER))


_CAMEL = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|[A-Z]+|\d+")


def _title_product(title: str) -> str:
    """The product part of an Exploit-DB title: 'SimplePHPGal 0.7 - Remote
    File Inclusion' -> 'SimplePHPGal'."""
    head = re.split(r"\s+-\s+", title or "", maxsplit=1)[0]
    return re.split(r"\s+(?:v?\d[\w.]*|<=?|>=?|\(|\[)", head, maxsplit=1)[0].strip()


_LOOSE_WORDS = {"plus", "pro", "server", "suite", "edition", "enterprise", "community", "free", "the",
                "and", "for", "of", "web"}


def names_every_word(title: str, name: str) -> bool:
    """A page-title name of several words must be named whole: searchsploit
    matched 'Simple PHP Photo Gallery' to the WordPress plugin 'Simple Photo
    Gallery' and the Joomla component 'com_simplephotogallery' (no PHP), which
    are other products."""
    t = re.sub(r"[^a-z0-9]+", "", (title or "").lower())
    words = [w for w in re.findall(r"[a-z0-9]+", (name or "").lower()) if len(w) >= 3 and w not in _LOOSE_WORDS]
    return all(w in t for w in words)


def abbreviates(title: str, name: str) -> bool:
    """Is the exploit's product an in-order abbreviation of the name we saw?
    A page titled 'Simple PHP Photo Gallery' is SimplePHPGal (Simple, PHP,
    Gal-lery); 'Simple PHP Blog' is not (Blog). The first word must match
    whole, every later part must start a later word, words may be skipped."""
    toks = [t.lower() for t in _CAMEL.findall(_title_product(title))]
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", name or "")]
    if len(toks) < 2 or not words or toks[0] != words[0]:
        return False
    i = 0
    for t in toks:
        while i < len(words) and not words[i].startswith(t):
            i += 1
        if i == len(words):
            return False
        i += 1
    return True


_DOS_RX = re.compile(r"(?i)denial of service|\(dos\)|\bdos\b|\(poc\)")
