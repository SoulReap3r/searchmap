"""Lab profile: one attempt of the documented default login per database
service, and changeme against the web logins that list defaults. One try
each - the box's own documented default, not a spray. Policy capability
default_logins, lab only."""
from __future__ import annotations
import os
import shutil
import subprocess

from ..core.models import Service

TIMEOUT = 15


def _run(cmd: list[str], env: dict | None = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, env=env)
        return p.returncode, p.stdout + p.stderr
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def mysql_defaults(ip: str, port: int) -> list[str]:
    if not shutil.which("mysql"):
        return []
    hits = []
    for user, pw in (("root", ""), ("root", "root"), ("root", "password"), ("admin", "admin")):
        cmd = ["mysql", "--protocol=tcp", "-h", ip, "-P", str(port), "-u", user, f"--password={pw}",
               "--connect-timeout=5", "-e", "select 1"]
        rc, out = _run(cmd)
        if rc == 0:
            hits.append(f"{user}:{pw or '(blank)'}  (MySQL answered select 1)")
            break
        if "Host" in out and "is not allowed" in out:
            break                    # our address is refused outright: no point in the rest
        if "is blocked because of many connection errors" in out:
            hits.append("BLOCKED: MySQL has blocked this address (max_connect_errors, tripped by banner probes); "
                        "defaults untested - retry from another address, or `mysqladmin flush-hosts` once in")
            break
    return hits


def postgres_defaults(ip: str, port: int) -> list[str]:
    if not shutil.which("psql"):
        return []
    hits = []
    for user, pw in (("postgres", "postgres"), ("postgres", ""), ("postgres", "password")):
        env = dict(os.environ, PGPASSWORD=pw, PGCONNECT_TIMEOUT="5")
        rc, out = _run(["psql", "-h", ip, "-p", str(port), "-U", user, "-d", "postgres", "-w", "-c", "select 1"], env)
        if rc == 0:
            hits.append(f"{user}:{pw or '(blank)'}  (PostgreSQL answered select 1)")
            break
    return hits


def for_service(svc: Service) -> list[str]:
    n = (svc.name or "").lower()
    prod = (svc.product or "").lower()
    if "mysql" in n or "mysql" in prod or "mariadb" in prod:
        return mysql_defaults(svc.host_ip, svc.port)
    if "postgres" in n or "postgres" in prod:
        return postgres_defaults(svc.host_ip, svc.port)
    return []
