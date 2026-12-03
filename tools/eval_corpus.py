#!/usr/bin/env python3
"""Known-answer evaluation: where does the real way in land?

Each box below is a set of service banners exactly as nmap prints them, built
from publicly documented vulnerable versions, with the CVE that is the known
foothold. Nothing is scanned: the banners are fed to the same pipeline a real
scan uses (pairings, CPE resolution, NVD, KEV, Exploit-DB, Metasploit index)
and the attack-surface order is computed the way the terminal report does.

  python3 tools/eval_corpus.py            # table: rank of the known answer per box
  python3 tools/eval_corpus.py --tops     # also print each box's top 3

Reported per box: the rank of the expected CVE in the default attack surface,
with the "unverified + KEV + exploit" promotion ON and OFF. 'absent' means the
finding exists but the default view filters it; 'not found' means searchmap
never produced it. Boxes with expect=None have no CVE foothold: they are there
to see what gets promoted when nothing should be.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from smap.core import models                                     # noqa: E402
from smap.core.models import Confidence, Service                 # noqa: E402
from smap.intelligence import engine                             # noqa: E402

S = lambda port, name, product="", version="", **kw: dict(port=port, name=name, product=product, version=version, **kw)

BOXES = [
    ("apache-2.4.49 path traversal", ["CVE-2021-41773"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(80, "http", "Apache httpd", "2.4.49")]),
    ("apache-2.4.50 path traversal", ["CVE-2021-42013"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(80, "http", "Apache httpd", "2.4.50")]),
    ("vsftpd 2.3.4 backdoor + samba 3.0.20", ["CVE-2011-2523", "CVE-2007-2447"],
     [S(21, "ftp", "vsftpd", "2.3.4"), S(22, "ssh", "OpenSSH", "4.7p1"),
      S(445, "netbios-ssn", "Samba smbd", "3.0.20")]),
    ("proftpd 1.3.5 mod_copy", ["CVE-2015-3306"],
     [S(21, "ftp", "ProFTPD", "1.3.5"), S(22, "ssh", "OpenSSH", "6.6.1p1"), S(80, "http", "Apache httpd", "2.4.7")]),
    ("webmin 1.890 (MiniServ banner)", ["CVE-2019-15107"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(10000, "http", "MiniServ", "1.890")]),
    ("tomcat ghostcat via AJP", ["CVE-2020-1938"],
     [S(22, "ssh", "OpenSSH", "7.6p1"), S(8009, "ajp13", "Apache Jserv", "1.3"),
      S(8080, "http", "Apache Tomcat", "9.0.30")]),
    ("nostromo 1.9.6 RCE", ["CVE-2019-16278"],
     [S(22, "ssh", "OpenSSH", "7.9p1"), S(80, "http", "nostromo", "1.9.6")]),
    ("exim 4.87 RCE", ["CVE-2019-10149"],
     [S(22, "ssh", "OpenSSH", "7.4p1"), S(25, "smtp", "Exim smtpd", "4.87"), S(80, "http", "Apache httpd", "2.4.25")]),
    ("elasticsearch 1.4.2 groovy", ["CVE-2015-1427"],
     [S(22, "ssh", "OpenSSH", "6.6.1p1"), S(9200, "http", "Elasticsearch REST API", "1.4.2")]),
    ("grafana 8.3.0 file read", ["CVE-2021-43798"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(3000, "http", "Grafana", "8.3.0")]),
    ("salt master (ZeroMQ banner, no version)", ["CVE-2020-11651"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(80, "http", "nginx", "1.16.1"),
      S(4505, "zmtp", "ZeroMQ ZMTP", "2.0"), S(4506, "zmtp", "ZeroMQ ZMTP", "2.0")]),
    ("activemq 5.15.15 openwire", ["CVE-2023-46604"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(61616, "apachemq", "ActiveMQ OpenWire transport", "5.15.15")]),
    ("distccd", ["CVE-2004-2687"],
     [S(22, "ssh", "OpenSSH", "4.7p1"), S(3632, "distccd", "distccd", "v1")]),
    ("unrealircd 3.2.8.1 backdoor", ["CVE-2010-2075"],
     [S(22, "ssh", "OpenSSH", "5.9p1"), S(6667, "irc", "UnrealIRCd", "3.2.8.1")]),
    ("opensmtpd 6.6.1 RCE", ["CVE-2020-7247"],
     [S(22, "ssh", "OpenSSH", "8.1"), S(25, "smtp", "OpenSMTPD", "6.6.1")]),
    ("drupal 7 behind apache (generator tag)", ["CVE-2018-7600"],
     [S(22, "ssh", "OpenSSH", "7.2p2"),
      S(80, "http", "Apache httpd", "2.4.18", scripts={"http-generator": "Drupal 7 (http://drupal.org)"})]),
    # ---- no CVE foothold: what gets promoted when nothing should be?
    ("CONTROL modern linux web", None,
     [S(22, "ssh", "OpenSSH", "8.9p1"), S(80, "http", "Apache httpd", "2.4.52"), S(3306, "mysql", "MySQL", "8.0.30")]),
    ("CONTROL windows iis + mssql", None,
     [S(80, "http", "Microsoft IIS httpd", "10.0"), S(1433, "ms-sql-s", "Microsoft SQL Server 2019", "15.00.2000")]),
    ("CONTROL unknown service on a module's default port", None,
     [S(22, "ssh", "OpenSSH", "8.9p1"), S(3632, "unknown", "", "")]),
]


def hi(f):
    return f.cvss_severity in ("CRITICAL", "HIGH") or (f.cvss_score or 0) >= 7.0


def attack_surface(services):
    """Same admission rules as reporting/terminal._summary, default view."""
    out = []
    for s in services:
        lead_only = s.confidence != "HIGH"
        for f in s.findings:
            if f.confidence == Confidence.NOT_APPLICABLE or not hi(f) or f.is_dos:
                continue
            if lead_only and not (f.kev or any(e.edb_id or e.is_metasploit for e in f.exploits)):
                continue
            out.append((s, f))
    out.sort(key=lambda sf: sf[1].priority)
    return out


def rank_of(surface, all_findings, cves):
    for n, (_, f) in enumerate(surface, 1):
        if f.cve_id in cves:
            return n, f
    hit = next((f for f in all_findings if f.cve_id in cves), None)
    return ("absent" if hit else "not found"), hit


def main():
    show_tops = "--tops" in sys.argv
    from smap.fingerprint import apps
    rows = []
    for name, expect, svcs in BOXES:
        services = []
        for d in svcs:
            scripts = d.pop("scripts", {})
            s = Service(d["port"], "tcp", d["name"], product=d["product"], version=d["version"], host_ip="10.9.9.9")
            s.scripts = scripts
            apps.from_nmap_scripts(s)
            engine.enrich_service(s)
            services.append(s)
        allf = [f for s in services for f in s.findings]
        res = {}
        for flag in (True, False):
            # "off" = the ranking as it stood before the four measured rules
            models.EXPLOIT_KIND_WEIGHT = models.DEMOTE_CONDITIONAL = models.PROMOTE_EXPLOIT_LEADS = models.DEMOTE_LOCAL = flag
            surf = attack_surface(services)
            res[flag] = (rank_of(surface=surf, all_findings=allf, cves=expect or []), surf[:3], len(surf))
        models.EXPLOIT_KIND_WEIGHT = models.DEMOTE_CONDITIONAL = models.PROMOTE_EXPLOIT_LEADS = models.DEMOTE_LOCAL = True
        (r_on, f), top, n = res[True]
        (r_off, _), top_off, _ = res[False]
        why = ""
        if f is not None:
            why = f"{f.confidence.word_for(f.weak)}, {f.impact}, kev={'y' if f.kev else 'n'}, exp={len(f.exploits)}"
        rows.append((name, expect, r_on, r_off, n, why, top, top_off))
        print(f".", end="", flush=True, file=sys.stderr)
    print(file=sys.stderr)
    print(f"{'box':48} {'expected':16} {'rank':>9} {'rules off':>9} {'of':>4}  detail")
    for name, expect, r_on, r_off, n, why, top, top_off in rows:
        exp = (expect or ["(none)"])[0]
        print(f"{name:48} {exp:16} {str(r_on) if expect else '-':>9} {str(r_off) if expect else '-':>9} {n:>4}  {why}")
        if show_tops or not expect:
            for k, (s, f) in enumerate(top, 1):
                print(f"      top{k}: {s.port:<6}{f.cve_id:16} {f.confidence.word_for(f.weak):10} {f.impact:11} "
                      f"cvss {f.cvss_score} kev={'y' if f.kev else 'n'} exp={len(f.exploits)}"
                      f"{' [' + f.component + ']' if f.component else ''}")
    scored = [r for r in rows if r[1]]
    top1 = sum(1 for r in scored if r[2] == 1)
    top3 = sum(1 for r in scored if isinstance(r[2], int) and r[2] <= 3)
    top3_off = sum(1 for r in scored if isinstance(r[3], int) and r[3] <= 3)
    print(f"\nknown answer ranked #1: {top1}/{len(scored)}   in top 3: {top3}/{len(scored)}   "
          f"(top 3 with the four measured rules off: {top3_off}/{len(scored)})")


if __name__ == "__main__":
    main()
