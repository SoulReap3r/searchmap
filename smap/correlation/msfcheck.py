"""Metasploit `check` methods on the lab profile: the framework's own
detection logic for a module, run without a payload, against the top
candidates the existence checks could not settle.

About 1,750 modules implement `check`. One msfconsole process runs them all
for a host from a resource script (starting msfconsole costs more than the
checks), with a marker printed around each so the answers can be read
back. Verdicts: 'vulnerable' (the module is sure), 'present' ('appears to
be vulnerable'), 'absent' (not vulnerable / not exploitable), or nothing
(cannot reliably check, wrong options, timeout). Lab profile only: some
checks send malformed requests the exam rules would not allow a tool to
send on its own."""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
import tempfile
from functools import lru_cache
from typing import Callable

from ..core.models import Service
from ..intelligence import msf

MAX_PER_HOST = 12
TIMEOUT = 420          # one msfconsole for the host's checks


def available() -> bool:
    return shutil.which("msfconsole") is not None and os.path.exists(msf.INDEX)


@lru_cache(maxsize=1)
def _with_check() -> frozenset:
    try:
        data = json.load(open(msf.INDEX, encoding="utf-8"))
    except (OSError, ValueError):
        return frozenset()
    return frozenset(v.get("fullname", "") for v in data.values() if v.get("check"))


def has_check(module: str) -> bool:
    return module in _with_check()


def plan(services: list, per_host: int = MAX_PER_HOST) -> list:
    """[(finding, service, module)] for the host's top candidates that carry
    a Metasploit module with a check, best module first; a row an existence
    check already found absent is left alone, one module per (module, port)."""
    cands = [(s, f) for s in services for f in s.findings]
    cands.sort(key=lambda sf: sf[1].priority)
    out, seen = [], set()
    for s, f in cands:
        if len(out) >= per_host:
            break
        if f.check == "absent" or s.proto != "tcp":
            continue
        mods = [e.path for e in f.exploits if e.is_metasploit and e.path and has_check(e.path)]
        mods.sort(key=lambda m: (not m.startswith("exploit/"), m))
        if not mods:
            continue
        key = (mods[0], s.port)
        if key in seen:
            continue
        seen.add(key)
        out.append((f, s, mods[0]))
    return out


def resource(ip: str, items: list) -> str:
    """The msfconsole resource script: a marker, the module, its options, check."""
    from ..fingerprint import web
    lines = ["setg RHOSTS " + ip]
    for n, (f, s, module) in enumerate(items):
        # msfconsole's resource parser wants <ruby> and </ruby> on lines of their own
        lines += ["<ruby>", f'print_line("SMAPCHK {n} START {module}")', "</ruby>",
                  f"use {module}", f"set RHOSTS {ip}", f"set RPORT {s.port}"]
        if module.startswith(("exploit/multi/http", "exploit/linux/http", "exploit/windows/http", "exploit/unix/webapp",
                              "auxiliary/scanner/http", "exploit/multi/misc", "auxiliary/admin/http")):
            lines.append(f"set SSL {'true' if web.is_tls(s) else 'false'}")
        lines += ["check", "<ruby>", f'print_line("SMAPCHK {n} END")', "</ruby>"]
    lines.append("exit -y")
    return "\n".join(lines) + "\n"


_VULN = re.compile(r"The target is vulnerable", re.I)
_APPEARS = re.compile(r"appears to be vulnerable|target is likely vulnerable", re.I)
_SAFE = re.compile(r"is not vulnerable|is not exploitable|does not appear to be vulnerable|target is safe", re.I)


def parse(output: str) -> dict:
    """{n: (verdict, line)} from the console transcript."""
    out = {}
    for m in re.finditer(r"SMAPCHK (\d+) START (\S+)\n(.*?)SMAPCHK \1 END", output, re.S):
        n, module, body = int(m.group(1)), m.group(2), m.group(3)
        verdict, line = "", ""
        for ln in body.splitlines():
            ln = re.sub(r"\x1b\[[0-9;]*m", "", ln).strip()
            if _VULN.search(ln):
                verdict, line = "vulnerable", ln
                break
            if _APPEARS.search(ln):
                verdict, line = "present", ln
                break
            if _SAFE.search(ln):
                verdict, line = "absent", ln
                break
        out[n] = (verdict, f"msf check {module}: {line}" if line else f"msf check {module}: no verdict")
    return out


def _run_console(rc_text: str, timeout: int = TIMEOUT) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".rc", delete=False, prefix="smap-msf-") as fh:
        fh.write(rc_text)
        path = fh.name
    try:
        p = subprocess.run(["msfconsole", "-q", "-n", "-r", path], capture_output=True, text=True, timeout=timeout)
        return p.stdout + "\n" + p.stderr
    except subprocess.TimeoutExpired as e:
        return (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    except OSError:
        return ""
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def run_host(services: list, *, runner: Callable = _run_console, per_host: int = MAX_PER_HOST) -> list:
    """Run the host's checks; mark findings in place. Returns [(cve, verdict, module)]."""
    ip = next((s.host_ip for s in services if s.host_ip), "")
    items = plan(services, per_host)
    if not ip or not items:
        return []
    results = parse(runner(resource(ip, items)))
    done = []
    for n, (f, s, module) in enumerate(items):
        verdict, line = results.get(n, ("", ""))
        if not verdict:
            continue
        # a module's own answer beats a path's existence either way; a positive
        # from the framework is the strongest evidence a scan can hold
        f.check, f.check_evidence = verdict, line
        done.append((f.cve_id, verdict, module))
    for s in services:
        s.findings.sort(key=lambda f: f.priority)
    return done
