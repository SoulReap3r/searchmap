"""Loot a scan can reach without a password: the one artefact the box's
owner left for a careful first look.

On the lab boxes the user has worked, a fifth of all footholds began with
a file that one more request would have shown: a key or wordlist that
robots.txt names, a zip or .bak on anonymous FTP (often in a hidden
directory), a note on a null-session SMB share, an archive in a directory
listing, a username in an HTML comment. This module asks for exactly that
- GET, LIST, RETR of small files, a null-session share listing - and
classifies what it gets: private keys, archives, backups, logs, password
files, hashes, credential-shaped lines, base64 blobs that decode to any of
those, and usernames. Nothing is written, nothing is guessed, no wordlist
is used. Results go on Host.loot and Host.users for the LOOT section and
the ready-made hydra line."""
from __future__ import annotations
import base64
import ftplib
import io
import re
import shutil
import subprocess
from typing import Callable

MAX_FILE = 256 * 1024
MAX_FETCH = 8           # files pulled per source
MAX_ENTRIES = 300       # listing entries read per source
FTP_DEPTH = 2

_INTERESTING = re.compile(
    r"(?i)(?:\.(?:bak|old|orig|save|swp|zip|tar|tgz|gz|7z|rar|sql|db|sqlite3?|kdbx|pem|key|ppk|pub|txt|log|conf|cfg|"
    r"ini|yml|yaml|json|xml|dic|lst|wordlist|csv|docx?|xlsx?|pdf|php~|md)$"
    r"|^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|passwd|shadow|\.htpasswd|\.htaccess|"
    r"wp-config\.php|config(?:uration)?\.php|\.bash_history|\.mysql_history|\.git|\.env|\.ssh)$"
    r"|(?:backup|secret|passw|creds?|credential|note|readme|todo|private|dump|hidden|flag))")
_SKIP_NAMES = {".", "..", "index.html", "index.htm", "favicon.ico", "robots.txt", "changelog.txt", "license.txt",
               "readme.html", ".ice-unix", ".x11-unix", ".font-unix", ".xim-unix", ".gitkeep", ".ds_store"}
_SKIP_RX = re.compile(r"(?i)^\.x\d+-lock$|^\d+\.jsvc_up$|^orbit-|^pulse-|^gconfd-|^keyring-|^ssh-[A-Za-z0-9]{8,}$")
_STATIC = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|mp3)$", re.I)

_KEY = re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_PASSWD = re.compile(r"^(?:root|daemon|bin|sys):x?:\d+:\d+:", re.M)
_SHADOW = re.compile(r"^\w+:\$(?:1|2[aby]|5|6|y)\$[^:]+:", re.M)
_HASH = re.compile(r"\$(?:1|2[aby]|5|6|y)\$[./A-Za-z0-9$]{16,}|\b[a-f0-9]{32}:[a-f0-9]{32}\b|\b[A-Fa-f0-9]{32}\b(?=.*(?:hash|ntlm|md5))")
_CRED_LINE = re.compile(r"(?im)^\s*(?:[\w.@-]{2,40}\s*[:=]\s*\S{3,40}\s*$|"
                        r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]?\S{3,80}|"
                        r"(?:user(?:name)?|login|uname)\s*[:=]\s*['\"]?[\w.@-]{2,40})")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{4}){15,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])")
_EMAIL = re.compile(r"\b([a-z][a-z0-9._-]{1,30})@([a-z0-9.-]+\.[a-z]{2,})\b", re.I)
# mailing lists and vendors' own addresses in bundled docs are not people on this host
_LIST_NAMES = {"users", "user", "dev", "devel", "announce", "commits", "issues", "bugs", "list", "lists", "noreply",
               "no-reply", "sales", "contact", "help", "security", "press", "marketing", "hello", "team", "jobs",
               "careers", "abuse", "postmaster", "hostmaster", "privacy", "legal", "billing", "newsletter", "office",
               "general", "discuss", "taglib-user", "someone", "somebody", "you", "me", "email", "e-mail", "username"}
_VENDOR_DOMAINS = re.compile(r"(?i)(?:^|\.)(?:apache\.org|php\.net|mysql\.com|oracle\.com|w3\.org|example\.(?:com|org|net)|"
                             r"microsoft\.com|jquery\.com|github\.com|google\.com|mozilla\.org|gnu\.org|debian\.org|"
                             r"ubuntu\.com|redhat\.com|centos\.org|python\.org|ruby-lang\.org|nginx\.(?:org|com)|"
                             r"jenkins(?:-ci)?\.(?:io|org)|sun\.com|ibm\.com|adobe\.com|fsf\.org|sourceforge\.net|ietf\.org|"
                             r"wordpress\.org|drupal\.org|joomla\.org|elastic\.co|openssl\.org|isc\.org|samba\.org|"
                             r"domain\.com|yourdomain\.com|mail\.com|email\.com|site\.com|company\.com|test\.com|localhost)$")
_HOME = re.compile(r"(?:/home/|/Users/|C:\\Users\\)([a-zA-Z][\w.-]{1,30})")
# only an explicit 'user: name' / 'logged in as name' - 'User Guide' and form
# field names are not people
_USER_HINT = re.compile(r"(?i)\b(?:(?:user(?:name)?|login|uname|account)\s*[:=]|logged in as)\s*['\"]?([a-z][a-z0-9_-]{2,20})\b")
_NOT_USERS = {"root", "admin", "administrator", "user", "guest", "nobody", "www-data", "daemon", "name", "login",
              "username", "password", "the", "this", "your", "null", "true", "false", "none", "test", "default",
              "public", "anonymous", "ftp", "mail", "info", "support", "webmaster", "example", "localhost",
              "author", "owner", "system", "service", "node_modules", "wp-content", "assets", "static", "images",
              "whatever", "there", "here", "please", "page", "home", "index", "about", "contact"}


def classify_name(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    low = base.lower()
    if low in _SKIP_NAMES or _STATIC.search(low) or _SKIP_RX.search(base):
        return ""
    if re.match(r"(?i)^(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.bak)?$", base) or low.endswith((".pem", ".key", ".ppk")):
        return "private key?"
    if low in ("authorized_keys", "known_hosts") or low.endswith(".pub"):
        return "ssh file"
    if low in ("passwd", "shadow", ".htpasswd"):
        return "password file"
    if low.endswith((".zip", ".tar", ".tgz", ".gz", ".7z", ".rar")):
        return "archive"
    if low.endswith((".bak", ".old", ".orig", ".save", ".swp", "~")) or low.endswith(".php~"):
        return "backup"
    if low.endswith((".sql", ".db", ".sqlite", ".sqlite3", ".kdbx")):
        return "database"
    if low.endswith((".log",)):
        return "log"
    if low in ("wp-config.php", "config.php", "configuration.php", ".env", ".bash_history", ".mysql_history") or low.endswith((".conf", ".cfg", ".ini", ".yml", ".yaml")):
        return "config"
    if low.endswith((".dic", ".lst", ".wordlist")) or "wordlist" in low:
        return "wordlist"
    if re.search(r"(?i)secret|passw|creds?|credential|private|backup|dump|flag", low):
        return "named like a secret"
    if low.endswith((".txt", ".md", ".csv", ".docx", ".doc", ".pdf", ".xlsx", ".xls", ".json", ".xml")) or re.search(r"(?i)note|readme|todo", low):
        return "note"
    if base.startswith(".") and len(base) > 1:
        return "hidden"
    return ""


def classify_content(text: str) -> list[str]:
    """What a small text file contains that matters."""
    out = []
    if _KEY.search(text):
        out.append("PRIVATE KEY" + (" (encrypted)" if "ENCRYPTED" in text or "Proc-Type: 4,ENCRYPTED" in text else ""))
    if _PASSWD.search(text):
        out.append("/etc/passwd contents")
    if _SHADOW.search(text):
        out.append("shadow hashes")
    elif _HASH.search(text):
        out.append("password hashes")
    creds = [m.group(0).strip() for m in _CRED_LINE.finditer(text)][:5]
    if creds and not _PASSWD.search(text):
        out.append("credential-shaped lines: " + "; ".join(c[:60] for c in creds))
    for blob in _B64.findall(text)[:5]:
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
        except Exception:
            continue
        if _KEY.search(dec):
            out.append("base64 blob decodes to a PRIVATE KEY")
        elif dec.isprintable() and (_CRED_LINE.search(dec) or re.search(r"(?i)pass|user|flag", dec)) and len(dec) < 400:
            out.append(f"base64 blob decodes to text: {dec.strip()[:60]!r}")
    return out


def users_from_text(text: str) -> set:
    found = set()
    plain = re.sub(r"<!--|-->", " ", text or "")              # comment text is where people leave notes
    plain = re.sub(r"<[^>]{1,200}>", " ", plain)              # tags carry attribute names, not people
    for rx in (_EMAIL, _HOME, _USER_HINT):
        for m in rx.finditer(plain):
            u = m.group(1)
            if rx is _EMAIL and (u.lower() in _LIST_NAMES or _VENDOR_DOMAINS.search(m.group(2))):
                continue
            if (u.lower() not in _NOT_USERS and not u.isdigit() and len(u) >= 3
                    and not re.search(r"(?i)\.(?:js|css|png|gif|jpg|xml|html?|txt)$", u)):
                found.add(u)
    return found


def _add(host, where: str, kind: str, note: str = "") -> None:
    row = {"where": where, "kind": kind, "note": note}
    if row not in host.loot:
        host.loot.append(row)


def comment_worth(cm: str) -> bool:
    """An HTML comment worth reading: it says something about a secret
    ('the database password is set to blank', 'TODO remove test login:
    bob'), not a template's own layout notes ('Login form', 'username
    password prompts fields layout')."""
    cm = " ".join((cm or "").split())
    if len(cm) < 12:
        return False
    secret = r"(?i)\b(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_ ]?key|private key|cred(?:ential)?s?|hash)\b"
    if re.search(secret + r"\s*(?:is|are|was|were|=|:|set to|should|must|still|remains|for|of|to)\b", cm):
        return True
    if re.search(r"(?i)\b(?:todo|fixme|hack|xxx|temp(?:orary)?|remove|backup|debug|default|old|test|disable[d]?|hidden)\b", cm) \
            and re.search(r"(?i)pass|user|login|cred|key|account|admin|auth", cm):
        return True
    if re.search(r"(?i)\b(?:user(?:name)?|login|account|uname)\s*[:=]\s*\S", cm):
        return True
    if re.search(r"(?i)\bflag\b|\b(?:OSCP|HTB|FLAG|THM)\{", cm):
        return True
    return False


def _note_users(host, users: set, where: str) -> None:
    for u in users:
        host.users.setdefault(u, where)


# ── HTTP ────────────────────────────────────────────────────────────────
def robots_files(text: str) -> list[str]:
    """Files robots.txt names (not directories): /secret.txt, /hidden_text/secret.dic."""
    out = []
    for m in re.finditer(r"(?im)^\s*(?:(?:dis)?allow:\s*)?(/[^\s*?$]+)\s*$", text or ""):
        p = m.group(1)
        if not p.endswith("/") and "." in p.rsplit("/", 1)[-1] and p not in out:
            out.append(p)
    return out[:MAX_FETCH]


_LISTING = re.compile(r"(?i)<title>\s*Index of\s|Parent Directory|<h1>\s*Index of\s")
_HREF = re.compile(r"""<a\s[^>]*?href\s*=\s*['"]([^'"?#]{1,200})['"]""", re.I)


def is_listing(html: str) -> bool:
    return bool(_LISTING.search(html or ""))


def listing_entries(html: str) -> list[str]:
    out = []
    for h in _HREF.findall(html or ""):
        if h.startswith(("/", "http:", "https:", "mailto:")) or h in ("../", "./"):
            continue
        if h not in out:
            out.append(h)
    return out[:MAX_ENTRIES]


def http_loot(host, svc, get: Callable, pages: dict, robots: str, base: str) -> None:
    """pages: {path: html} already fetched for this port (landing, redirect,
    robots dirs, linked pages). get(path) -> (headers, body, status)."""
    fetched = 0
    for path in robots_files(robots):
        if fetched >= MAX_FETCH:
            break
        h, b, c = get(path)
        fetched += 1
        if c != 200 or not b:
            continue
        kind = classify_name(path) or "robots-named file"
        text = b[:MAX_FILE].decode("utf-8", "replace")
        what = classify_content(text)
        _add(host, f"{base}{path}", kind, "; ".join(what) if what else f"{len(b)} bytes, robots.txt names it")
        _note_users(host, users_from_text(text), f"{base}{path}")
    for path, html in list(pages.items()):
        _note_users(host, users_from_text(html), f"{base}{path}")
        for cm in re.findall(r"<!--(.*?)-->", html or "", re.S):
            if comment_worth(cm):
                _add(host, f"{base}{path}", "HTML comment", " ".join(cm.split())[:120])
        if not is_listing(html):
            continue
        entries = listing_entries(html)
        for e in entries:
            kind = classify_name(e)
            if not kind or e.endswith("/"):
                continue
            where = f"{base}{path.rstrip('/')}/{e}"
            note = ""
            if fetched < MAX_FETCH and kind not in ("archive", "database") :
                h, b, c = get(f"{path.rstrip('/')}/{e}")
                fetched += 1
                if c == 200 and b:
                    what = classify_content(b[:MAX_FILE].decode("utf-8", "replace"))
                    note = "; ".join(what) or f"{len(b)} bytes"
                    _note_users(host, users_from_text(b[:MAX_FILE].decode("utf-8", "replace")), where)
            _add(host, where, kind, note or "in a directory listing")


# ── FTP ─────────────────────────────────────────────────────────────────
def _parse_list(lines: list[str]) -> list[tuple[str, bool, int]]:
    """(name, is_dir, size) from LIST output, unix or DOS style."""
    out = []
    for ln in lines:
        parts = ln.split(None, 8)
        if len(parts) >= 9 and parts[0][:1] in "-dl":
            name = parts[8].split(" -> ")[0]
            try:
                size = int(parts[4])
            except ValueError:
                size = 0
            out.append((name, parts[0].startswith("d"), size))
        elif len(parts) >= 4 and re.match(r"\d\d-\d\d-\d\d", parts[0]):      # DOS: 02-25-19 09:15PM <DIR> name
            out.append((" ".join(parts[3:]), parts[2] == "<DIR>", int(parts[2]) if parts[2].isdigit() else 0))
    return out


def ftp_anon(host, ip: str, port: int = 21, timeout: float = 8.0) -> bool:
    """Anonymous login, a listing two levels deep with hidden files, and the
    small interesting files read. Returns whether anonymous worked."""
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=timeout)
        ftp.login("anonymous", "anonymous@")
    except Exception:
        return False
    seen, fetched = 0, 0
    queue = [("", 0)]
    try:
        while queue and seen < MAX_ENTRIES:
            d, depth = queue.pop(0)
            lines: list[str] = []
            try:
                ftp.retrlines(f"LIST -a {d}" if d else "LIST -a", lines.append)
            except Exception:
                try:
                    ftp.retrlines(f"LIST {d}" if d else "LIST", lines.append)
                except Exception:
                    continue
            for name, is_dir, size in _parse_list(lines):
                if name in (".", ".."):
                    continue
                seen += 1
                path = f"{d}/{name}" if d else f"/{name}"
                if is_dir:
                    if depth < FTP_DEPTH:
                        queue.append((path, depth + 1))
                    if name.startswith("."):
                        _add(host, f"ftp://{ip}:{port}{path}/", "hidden directory", "anonymous can list it")
                    continue
                kind = classify_name(name)
                if not kind:
                    continue
                note = f"{size} bytes"
                if fetched < MAX_FETCH and 0 < size <= MAX_FILE and kind not in ("archive", "database"):
                    buf = io.BytesIO()
                    try:
                        ftp.retrbinary(f"RETR {path}", buf.write)
                        fetched += 1
                        text = buf.getvalue().decode("utf-8", "replace")
                        what = classify_content(text)
                        if what:
                            note = "; ".join(what)
                        _note_users(host, users_from_text(text), f"ftp://{ip}:{port}{path}")
                    except Exception:
                        pass
                _add(host, f"ftp://{ip}:{port}{path}", kind, note)
                # a zip named after a person names a user (FunboxRookie's tom.zip)
                if kind == "archive":
                    stem = name.rsplit(".", 1)[0]
                    if re.fullmatch(r"[a-zA-Z][a-z]{2,15}", stem) and stem.lower() not in _NOT_USERS:
                        host.users.setdefault(stem, f"ftp://{ip}:{port}{path}")
    finally:
        try:
            ftp.quit()
        except Exception:
            pass
    return True


# ── SMB ─────────────────────────────────────────────────────────────────
def _smb(args: list[str], timeout: int = 25) -> str:
    try:
        p = subprocess.run(["smbclient", "-N", *args], capture_output=True, text=True, timeout=timeout)
        return p.stdout + p.stderr
    except (OSError, subprocess.SubprocessError):
        return ""


def smb_shares(out: str) -> list[tuple[str, str]]:
    """(share, comment) for Disk shares from `smbclient -L -g` output."""
    shares = []
    for ln in out.splitlines():
        if ln.startswith("Disk|"):
            _, name, comment = (ln.split("|", 2) + ["", ""])[:3]
            shares.append((name, comment))
    return shares


def smb_null(host, ip: str) -> bool:
    if not shutil.which("smbclient"):
        return False
    out = _smb(["-L", f"//{ip}", "-g"])
    shares = smb_shares(out)
    if not shares:
        return False
    fetched = 0
    for name, comment in shares[:8]:
        if name.upper() in ("IPC$", "ADMIN$", "C$", "PRINT$") or name.endswith("$"):
            continue
        ls = _smb([f"//{ip}/{name}", "-c", "ls"])
        if "NT_STATUS" in ls and "blocks" not in ls:
            continue
        entries = []
        for ln in ls.splitlines():
            m = re.match(r"\s{2}(\S.*?)\s{2,}([DAHSRN]*)\s+(\d+)\s+\w{3} \w{3}", ln)
            if m and m.group(1).lower() not in _SKIP_NAMES and not _SKIP_RX.search(m.group(1)):
                entries.append((m.group(1), "D" in m.group(2), int(m.group(3))))
        shown = [e[0] for e in entries if classify_name(e[0]) or e[1]][:6] or [e[0] for e in entries[:6]]
        _add(host, f"smb://{ip}/{name}", "share readable without a login",
             (comment + "; " if comment else "") + (f"{len(entries)} entries: " + ", ".join(shown) + (" ..." if len(entries) > len(shown) else "")
                                                   if entries else "listable, nothing in it worth reading"))
        for fname, is_dir, size in entries:
            kind = classify_name(fname)
            if is_dir or not kind:
                continue
            note = f"{size} bytes"
            if fetched < 4 and 0 < size <= MAX_FILE and kind not in ("archive", "database"):
                import tempfile, os
                with tempfile.NamedTemporaryFile(delete=False, prefix="smap-smb-") as fh:
                    tmp = fh.name
                _smb([f"//{ip}/{name}", "-c", f'get "{fname}" {tmp}'])
                fetched += 1
                try:
                    text = open(tmp, "rb").read(MAX_FILE).decode("utf-8", "replace")
                    what = classify_content(text)
                    if what:
                        note = "; ".join(what)
                    _note_users(host, users_from_text(text), f"smb://{ip}/{name}/{fname}")
                except OSError:
                    pass
                finally:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
            _add(host, f"smb://{ip}/{name}/{fname}", kind, note)
    return True


def hydra_line(host) -> str:
    users = sorted(host.users)
    if not users:
        return ""
    svcs = {s.port: s for s in host.services}
    targets = []
    for s in host.services:
        n = (s.name or "").lower()
        if n in ("ssh", "ftp", "mysql", "postgresql", "smb", "microsoft-ds", "rdp", "ms-wbt-server", "vnc"):
            proto = {"microsoft-ds": "smb", "ms-wbt-server": "rdp"}.get(n, n)
            targets.append(f"{proto}://{s.host_ip}:{s.port}")
    if not targets:
        return ""
    return (f"printf '%s\\n' {' '.join(users[:12])} > users.txt && hydra -L users.txt -e nsr -t 4 " + targets[0]
            + (f"   # also: {' '.join(targets[1:3])}" if len(targets) > 1 else ""))
