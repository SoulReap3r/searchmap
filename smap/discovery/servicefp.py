"""What an unidentified service said back.

When nmap cannot name a service it still keeps every reply it got, in the
XML's `servicefp` attribute (the SF-Port block it prints and asks you to
submit). A bespoke service often names itself in that reply ("220 CorpBackup
Agent v2.1 ready"), which is how you identify it on a box. This reads the
replies back out, picks the most readable one, and pulls out a product name
and version if the reply carries one.
"""
from __future__ import annotations

import re

_PROBE = re.compile(r'r\(([A-Za-z0-9_-]+),([0-9A-Fa-f]+),"(.*?)"\)(?=%r\(|;|%?$)', re.S)
_ESC = re.compile(r"\\x([0-9A-Fa-f]{2})|\\(.)", re.S)
_SIMPLE = {"0": b"\0", "r": b"\r", "n": b"\n", "t": b"\t"}


def _decode(data: str) -> bytes:
    """nmap's escaping: \\xHH, \\0 \\r \\n \\t, and a backslash before any
    other character (\\. \\| \\\\) stands for that character."""
    out = bytearray()
    pos = 0
    for m in _ESC.finditer(data):
        out += data[pos:m.start()].encode("latin-1", "replace")
        if m.group(1):
            out.append(int(m.group(1), 16))
        else:
            out += _SIMPLE.get(m.group(2), m.group(2).encode("latin-1", "replace"))
        pos = m.end()
    out += data[pos:].encode("latin-1", "replace")
    return bytes(out)


def replies(servicefp: str) -> list[tuple[str, bytes]]:
    """[(probe name, reply bytes)] in the order nmap sent the probes."""
    text = (servicefp or "").replace("\nSF:", "").replace("\nSF-", "")
    return [(name, _decode(data)) for name, _, data in _PROBE.findall(text)]


def readable(data: bytes, limit: int = 140) -> str:
    """One line a person can read: printable ASCII kept, line breaks as ' ⏎ ',
    other bytes as '·', runs squeezed."""
    s = data.decode("latin-1")
    s = re.sub(r"\r?\n", " ⏎ ", s)
    s = "".join(ch if (32 <= ord(ch) < 127 or ch == "⏎") else "·" for ch in s)
    s = re.sub(r"·{2,}", "··", re.sub(r"\s{2,}", " ", s)).strip(" ⏎·")
    return s[:limit] + ("…" if len(s) > limit else "")


def best(servicefp: str) -> tuple[str, str]:
    """(probe, readable reply) with the most letters in it; ('', '') if none."""
    scored = []
    for probe, data in replies(servicefp):
        letters = sum(1 for b in data if 65 <= b <= 90 or 97 <= b <= 122)
        if letters >= 3:
            scored.append((letters, probe, data))
    if not scored:
        return "", ""
    scored.sort(key=lambda x: -x[0])
    _, probe, data = scored[0]
    return probe, readable(data)


# words that name a protocol or a status, not a product
_NOT_PRODUCT = {
    "http", "https", "ssh", "rtsp", "sip", "rfb", "smtp", "esmtp", "ftp", "imap", "pop3", "tls", "ssl",
    "amqp", "mqtt", "giop", "ldap", "kerberos", "json", "xml", "utf", "iso", "tcp", "udp", "version",
    "protocol", "error", "bad", "request", "server", "welcome", "ready", "service", "ok", "unknown",
    "content-length", "content-type", "date", "build", "release", "copyright", "rev", "revision",
    "websocket", "sec-websocket-version", "connection", "host", "dns",
}
_NAME_VER = re.compile(
    r"(?<![\w.])([A-Za-z][A-Za-z0-9+._-]{2,}(?:[ _][A-Za-z][A-Za-z0-9+._-]{2,}){0,2})"
    r"[ /_-]v?(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?![\w.])")


_SERVER_HDR = re.compile(r"(?:^|⏎ )Server: ([^⏎]+?)(?: ⏎|$)", re.I)


def name_version(text: str) -> tuple[str, str]:
    """('CorpBackup Agent', '2.1') from '220 CorpBackup Agent v2.1 ready';
    ('Mobile Mouse Server', '') from an HTTP reply's 'Server: Mobile Mouse
    Server' header; ('', '') when the reply names only a protocol
    ('HTTP/1.1 400 Bad Request')."""
    m = _SERVER_HDR.search(text or "")
    if m:
        hdr = m.group(1).strip()
        nm = _NAME_VER.search(hdr)
        if nm and nm.group(1).lower() not in _NOT_PRODUCT:
            return nm.group(1), nm.group(2)
        if re.search(r"[A-Za-z]{3}", hdr):
            return re.sub(r"\s*/\s*$", "", hdr)[:60], ""
    for m in _NAME_VER.finditer(text or ""):
        words = [w for w in re.split(r"[ _]", m.group(1)) if w.lower() not in _NOT_PRODUCT]
        # drop leading filler such as 'Welcome to', keep the product words
        while words and words[0].lower() in {"to", "the", "this", "is", "on", "at", "for"}:
            words.pop(0)
        if words and re.search(r"[A-Za-z]{3}", words[0]):
            return " ".join(words), m.group(2)
    return _bare_name(text or ""), ""


_NAME_WORD = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")


def _bare_name(text: str) -> str:
    """A device or daemon that names itself without a number ('HP JetDirect'
    then a password prompt): the reply's first line, when that line is a short
    name and nothing else - two to four words, one of them capitalised past the
    first letter or all capitals ('JetDirect', 'HP'), none a protocol word."""
    first = next((l.strip() for l in text.split("⏎") if l.strip()), "")
    if not first or first.upper().startswith(("HTTP/", "SSH-", "RTSP/", "SIP/")):
        return ""
    words = first.split()
    if not 2 <= len(words) <= 4 or not all(_NAME_WORD.match(w) for w in words):
        return ""
    if any(w.lower() in _NOT_PRODUCT for w in words):
        return ""
    if not any(re.search(r"[a-z][A-Z]|^[A-Z]{2,}$", w) for w in words):
        return ""                         # 'Access denied', 'Please wait': plain words, not a name
    return first
