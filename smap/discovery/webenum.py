"""Web brute force (default; --no-web-enum skips it): the bounded brute force a tester runs next, fed back into the
fingerprint.

A service scan reads what each port answers at "/". On many boxes the app is
somewhere that answer never names: another site on the same IP (a subdomain of
the name the IP redirects to: dev.devvortex.htb) or a directory only a wordlist
finds (/ona, /support). This stage runs ffuf over subdomains of every name the
port gave away and feroxbuster one level deep, then reads each hit's page the
way the landing page is read (title, generator, realm, footer, version), so a
found app gets its CVE, exploit and creds lookup like any other.

Bounded on purpose: a 5,000-name subdomain list, a 4,700-word directory list,
one level, a time limit per tool. It runs on every open web port by default
(the user wants one scan to do everything); --no-web-enum skips it. Directory and vhost brute force is
the ordinary enumeration the exam allows (gobuster, feroxbuster, ffuf); nothing
here sends credentials or exploits.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
import tempfile

from ..core.models import Service
from ..fingerprint import web

SUBDOMAINS = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
DIRS = "/usr/share/seclists/Discovery/Web-Content/common.txt"
VHOST_SECONDS = 150
DIR_SECONDS = "3m"
MAX_VHOSTS = 5
MAX_PATHS = 8


def available() -> dict:
    return {"ffuf": bool(shutil.which("ffuf")) and os.path.exists(SUBDOMAINS),
            "feroxbuster": bool(shutil.which("feroxbuster")) and os.path.exists(DIRS)}


_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def vhost_names(svc: Service) -> list[str]:
    """Names this port gave away without a wordlist: the host its redirect
    names, nmap's 'Did not follow redirect to http://box.htb/', the TLS
    certificate's names."""
    names: list[str] = []
    for fp in svc.fingerprints:
        if fp.get("source") == "vhost" and fp.get("host"):
            names.append(fp["host"])
        if fp.get("source") == "tls-cert" and fp.get("cn"):
            names.append(fp["cn"])
    m = re.search(r"redirect to https?://([^/:\s]+)", svc.scripts.get("http-title", ""), re.I)
    if m:
        names.append(m.group(1))
    cert = svc.scripts.get("ssl-cert", "")
    names += re.findall(r"commonName=([A-Za-z0-9.-]+)", cert) + re.findall(r"DNS:([A-Za-z0-9.-]+)", cert)
    out = []
    for n in names:
        n = n.lower().strip(".")
        if n and "." in n and not _IP.match(n) and n not in ("localhost", "localhost.localdomain") \
                and not n.startswith("*") and n not in out:
            out.append(n)
    return out


def _run(cmd: list[str], timeout: int) -> None:
    try:
        subprocess.run(cmd, timeout=timeout, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError):
        pass


def fuzz_vhosts(svc: Service, domain: str) -> list[str]:
    """Other sites on this IP: Host: FUZZ.<domain>, wildcard answers filtered
    by ffuf's auto-calibration."""
    if not available()["ffuf"]:
        return []
    fd, out = tempfile.mkstemp(prefix="smap_ffuf_", suffix=".json")
    os.close(fd)
    try:
        _run(["ffuf", "-u", f"{web._url(svc)}/", "-H", f"Host: FUZZ.{domain}", "-w", SUBDOMAINS,
              "-ac", "-t", "40", "-timeout", "5", "-maxtime", str(VHOST_SECONDS), "-s",
              "-of", "json", "-o", out], VHOST_SECONDS + 30)
        try:
            data = json.load(open(out, encoding="utf-8", errors="replace"))
        except ValueError:
            return []
        hits = []
        for r in data.get("results", []):
            word = (r.get("input") or {}).get("FUZZ", "")
            if word and r.get("status") not in (400, 421):
                hits.append(f"{word}.{domain}")
        return list(dict.fromkeys(hits))[:MAX_VHOSTS]
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def brute_dirs(svc: Service, host: str = "") -> list[str]:
    """Paths one level down that answer: 200/301/302/401 (403 is usually the
    server's own refusal, not an app)."""
    if not available()["feroxbuster"]:
        return []
    fd, out = tempfile.mkstemp(prefix="smap_ferox_", suffix=".json")
    os.close(fd)
    try:
        cmd = ["feroxbuster", "-u", f"{web._url(svc)}/", "-w", DIRS, "-d", "1", "-t", "40", "-T", "5", "-k", "--no-state",
               "--silent", "--json", "-o", out, "--time-limit", DIR_SECONDS, "--dont-extract-links",
               "-s", "200", "301", "302", "401"]
        if host:
            cmd += ["-H", f"Host: {host}"]
        _run(cmd, 240)
        paths = []
        for line in open(out, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("type") != "response":
                continue
            m = re.match(r"https?://[^/]+(/[^?#]*)", r.get("url", ""))
            if m and m.group(1) not in ("/", "") and not re.search(r"\.(?:png|jpe?g|gif|ico|css|js|svg|woff2?)$",
                                                                    m.group(1), re.I):
                paths.append(m.group(1))
        # directories first: an app lives in /ona/, not in /favicon.ico
        paths.sort(key=lambda p: (0 if p.endswith("/") or "." not in p.rsplit("/", 1)[-1] else 1, len(p)))
        return list(dict.fromkeys(paths))[:MAX_PATHS]
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def enumerate_port(svc: Service) -> list[str]:
    """Run both, read every hit's page into the service. Returns log lines."""
    log = []
    names = vhost_names(svc)
    host = next((fp["host"] for fp in svc.fingerprints if fp.get("source") == "vhost"), "")
    domain = web._domain(names[0]) if names else ""
    if domain:
        for sub in fuzz_vhosts(svc, domain):
            h, b, c, url, _ = web.fetch(svc, "/", sub)
            if not b:
                continue
            title, _ = web.read_page(svc, h, b, f" on {sub} (vhost fuzz)")
            web.wappalyze(svc, h, b, url)
            svc.fingerprints.append({k: v for k, v in {"source": "vhost fuzz", "host": sub, "status": c,
                                                        "title": title}.items() if v})
            note = f"another site on this IP: {sub} - add '{svc.host_ip} {sub}' to /etc/hosts"
            if note not in svc.notes:
                svc.notes.append(note)
            log.append(f"vhost {sub}" + (f" ({title})" if title else ""))
    for path in brute_dirs(svc, host):
        h, b, c, url, _ = web.fetch(svc, path, host)
        if c != 200 or not b:
            continue
        title, _ = web.read_page(svc, h, b, f" at {path} (brute force)")
        web.wappalyze(svc, h, b, url)
        svc.fingerprints.append({k: v for k, v in {"source": "brute force", "url": url, "title": title}.items() if v})
        log.append(f"{path}" + (f" ({title})" if title else ""))
    web.wordpress_note(svc)
    return log
