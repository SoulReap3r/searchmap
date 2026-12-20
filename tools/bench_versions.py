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
    # web applications (added 2026-12-20 for the fingerprint-database trick;
    # their results before it are the baseline)
    ("adminer", "adminer:4.6.2", 8080, [], "adminer", "4.6.2"),
    ("phpmyadmin", "phpmyadmin/phpmyadmin:4.8.1", 80, ["-e", "PMA_ARBITRARY=1"], "phpmyadmin", "4.8.1"),
    ("jenkins", "jenkins/jenkins:2.150.3", 8080, [], "jenkins", "2.150.3"),
    ("ghost", "ghost:3.0.0-alpine", 2368, [], "ghost", "3.0.0"),
    ("drupal", "drupal:8.5.0-apache", 80, [], "drupal", "8.5.0"),
    ("mediawiki", "mediawiki:1.31.0", 80, [], "mediawiki", "1.31.0"),
    ("roundcube", "roundcube/roundcubemail:1.4.1-apache", 80,
     ["-e", "ROUNDCUBEMAIL_DB_TYPE=sqlite", "-e", "ROUNDCUBEMAIL_DEFAULT_HOST=localhost"], "roundcube", "1.4.1"),
    ("nextcloud", "nextcloud:18.0.0-apache", 80, [], "nextcloud", "18.0.0"),
    ("wordpress", "wordpress:5.0.0-apache", 80, ["--network", "smapbench", "-e", "WORDPRESS_DB_HOST=smapbench-backend",
     "-e", "WORDPRESS_DB_USER=root", "-e", "WORDPRESS_DB_PASSWORD=bench", "-e", "WORDPRESS_DB_NAME=wp"],
     "wordpress", "5.0"),
]
# more to check on the same app: (product word, version)
ALSO = {"wordpress": [("contact form 7", "5.0.3")]}
# run inside the container once it listens (an installed site, a plugin)
_WP_SETUP = (
    "sleep 20; curl -s -o /dev/null -d 'weblog_title=Bench&user_name=admin&admin_password=Bench-pass-1&admin_password2=Bench-pass-1"
    "&pw_weak=1&admin_email=a@example.com&blog_public=0' -H 'Host: 127.0.0.1:{hport}' "
    "'http://localhost/wp-admin/install.php?step=2' && "
    "curl -s -o /tmp/cf7.zip https://downloads.wordpress.org/plugin/contact-form-7.5.0.3.zip && "
    "cd wp-content/plugins && php -r '$z=new ZipArchive;$z->open(\"/tmp/cf7.zip\");$z->extractTo(\".\");' && "
    "chown -R www-data: contact-form-7 && "
    "php -r 'require \"/var/www/html/wp-load.php\"; require_once ABSPATH.\"wp-admin/includes/plugin.php\";"
    " var_dump(activate_plugin(\"contact-form-7/wp-contact-form-7.php\"));'")
SETUP = {"wordpress": _WP_SETUP}
PROXY_CONF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench_proxy.conf")
# the backend serves its own app at '/' (a custom ROOT page), as a real
# deployment does, so only its error pages show what it is
BACKENDS = {"tomcat-proxied": ("smapbench-backend", "tomcat:9.0.30-jdk11-openjdk",
                               ["sh", "-c", "mkdir -p webapps/ROOT && echo '<html><head><title>Acme Partner "
                                "Portal</title></head><body>Welcome</body></html>' > webapps/ROOT/index.html "
                                "&& catalina.sh run"]),
            "wordpress": ("smapbench-backend", "-e", "MYSQL_ROOT_PASSWORD=bench", "-e", "MYSQL_DATABASE=wp",
                          "mariadb:10.3", [])}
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
        docker("run", "-d", "--name", backend[0], "--network", "smapbench", *backend[1:-1], *backend[-1])
        time.sleep(15)
    r = docker("run", "-d", "--name", cname, "-p", f"127.0.0.1:{hport}:{cport}", *extra, image)
    if r.returncode:
        return name, False, False, f"docker run failed: {r.stderr.strip()[:80]}"
    try:
        if not wait_port(hport):
            return name, False, False, "never listened"
        time.sleep(8 if name in ("tomcat", "jetty", "couchdb", "gitea", "grafana") else
                   40 if name == "jenkins" else 2)
        if name in SETUP:
            r = docker("exec", cname, "sh", "-c", SETUP[name].replace("{hport}", str(hport)))
            if "bool(true)" not in r.stdout and "NULL" not in r.stdout:
                return name, False, False, f"setup failed: {(r.stdout + r.stderr).strip()[-120:]}"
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
        for w2, v2 in ALSO.get(name, []):
            n2, e2, _ = found(svcs[0], w2, v2)
            exact = exact and e2
            what += f"  [{w2} {v2}: {'exact' if e2 else ('named' if n2 else 'missing')}]"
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
        print(f"{'EXACT' if exact else ('name ' if named else 'MISS ')}  {name:14} want {dict((a[0], a[5]) for a in APPS)[name]:8} got: {what}")
    print(f"\nproduct named {sum(r[1] for r in rows)}/{len(rows)}   exact version {sum(r[2] for r in rows)}/{len(rows)}")


if __name__ == "__main__":
    main()
