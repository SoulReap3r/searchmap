#!/usr/bin/env python3
"""Version bench: real apps in Docker at known versions, scanned the way a
live run scans them. The corpus (tools/eval_corpus.py) feeds banners and can
not answer a request; this bench can, so it measures the live tricks (version
endpoints, error pages, nmap info scripts, fingerprint databases).

  sudo needed for docker on this box; containers bind to 127.0.0.1 only and
  are named smapbench-*; they are removed after each app.

  python3 tools/bench_versions.py                # every app
  python3 tools/bench_versions.py grafana redis  # some
  python3 tools/bench_versions.py --keep         # leave containers running

Scored per app: did searchmap end with the right product and the exact
version (on the service or as an app on it)?
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# name, image, container port, extra docker args, product word, exact version
APPS = [
    ("grafana", "grafana/grafana:8.3.0", 3000, [], "grafana", "8.3.0"),
    ("tomcat", "tomcat:9.0.30-jdk11-openjdk", 8080, [], "tomcat", "9.0.30"),
    ("couchdb", "couchdb:2.3.1", 5984, ["-e", "COUCHDB_USER=admin", "-e", "COUCHDB_PASSWORD=admin"], "couchdb", "2.3.1"),
    ("redis", "redis:5.0.9-alpine", 6379, [], "redis", "5.0.9"),
    ("gitea", "gitea/gitea:1.13.0", 3000, [], "gitea", "1.13.0"),
    ("prometheus", "prom/prometheus:v2.22.0", 9090, [], "prometheus", "2.22.0"),
    ("consul", "consul:1.9.0", 8500, [], "consul", "1.9.0"),
    ("jetty", "jetty:9.4.18-jre8", 8080, [], "jetty", "9.4.18"),
    ("httpd", "httpd:2.4.49-alpine", 80, [], "apache", "2.4.49"),
    ("memcached", "memcached:1.6.9-alpine", 11211, [], "memcached", "1.6.9"),
    # Tomcat behind an nginx reverse proxy: the headers say nginx, the
    # backend's own pages (its error page) say Tomcat
    ("tomcat-proxied", "nginx:1.18-alpine", 80, ["--network", "smapbench",
     "-v", "{proxy_conf}:/etc/nginx/conf.d/default.conf:ro"], "tomcat", "9.0.30"),
]
PROXY_CONF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench_proxy.conf")
# the backend serves its own app at '/' (a custom ROOT page), as a real
# deployment does, so only its error pages show what it is
BACKENDS = {"tomcat-proxied": ("smapbench-backend", "tomcat:9.0.30-jdk11-openjdk",
                               ["sh", "-c", "mkdir -p webapps/ROOT && echo '<html><head><title>Acme Partner "
                                "Portal</title></head><body>Welcome</body></html>' > webapps/ROOT/index.html "
                                "&& catalina.sh run"])}
BASE_PORT = 18000


def docker(*args, check=False):
    return subprocess.run(["sudo", "-n", "docker", *args], capture_output=True, text=True, check=check)


def wait_port(port, seconds=120):
    end = time.time() + seconds
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.settimeout(2)
                time.sleep(3)              # listening is not ready: give the app a moment more
                return True
        except OSError:
            time.sleep(2)
    return False


def found(svc, word, ver):
    pairs = [(svc.get("product") or "", svc.get("version") or "")]
    pairs += [(a.get("product", ""), a.get("version", "")) for a in svc.get("apps", []) if not a.get("client")]
    named = any(word in p.lower() for p, _ in pairs)
    exact = any(word in p.lower() and v.split(" ")[0].lstrip("v").startswith(ver) for p, v in pairs)
    return named, exact, "; ".join(f"{p} {v}".strip() for p, v in pairs if p)[:110]


def bench(app, keep=False):
    name, image, cport, extra, word, ver = app
    hport = BASE_PORT + APPS.index(app)
    cname = f"smapbench-{name}"
    docker("rm", "-f", cname)
    extra = [x.replace("{proxy_conf}", PROXY_CONF) for x in extra]
    backend = BACKENDS.get(name)
    if backend:
        docker("network", "create", "smapbench")
        docker("rm", "-f", backend[0])
        docker("run", "-d", "--name", backend[0], "--network", "smapbench", backend[1], *backend[2])
        time.sleep(15)
    r = docker("run", "-d", "--name", cname, "-p", f"127.0.0.1:{hport}:{cport}", *extra, image)
    if r.returncode:
        return name, False, False, f"docker run failed: {r.stderr.strip()[:80]}"
    try:
        if not wait_port(hport):
            return name, False, False, "never listened"
        time.sleep(8 if name in ("tomcat", "jetty", "couchdb", "gitea", "grafana") else 2)
        fd, out = tempfile.mkstemp(prefix="smapbench_", suffix=".json")
        os.close(fd)
        subprocess.run([sys.executable, os.path.join(ROOT, "searchmap.py"), "127.0.0.1", "-p", str(hport),
                        "--no-udp", "--no-web-enum", "--offline", "--format", "json", "-o", out],
                       capture_output=True, text=True, timeout=600)
        try:
            data = json.load(open(out))
        except ValueError:
            return name, False, False, "no report"
        finally:
            os.unlink(out)
        svcs = [s for h in data.get("hosts", []) for s in h.get("services", []) if s.get("port") == hport]
        if not svcs:
            return name, False, False, "port not in report"
        named, exact, what = found(svcs[0], word, ver)
        return name, named, exact, what
    finally:
        if not keep:
            docker("rm", "-f", cname)
            if backend:
                docker("rm", "-f", backend[0])


def main():
    keep = "--keep" in sys.argv
    pick = [a for a in sys.argv[1:] if not a.startswith("--")]
    apps = [a for a in APPS if not pick or a[0] in pick]
    rows = [bench(a, keep) for a in apps]
    for name, named, exact, what in rows:
        print(f"{'EXACT' if exact else ('name ' if named else 'MISS ')}  {name:11} want {dict((a[0], a[5]) for a in APPS)[name]:8} got: {what}")
    print(f"\nproduct named {sum(r[1] for r in rows)}/{len(rows)}   exact version {sum(r[2] for r in rows)}/{len(rows)}")


if __name__ == "__main__":
    main()
