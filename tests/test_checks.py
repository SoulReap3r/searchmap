"""Existence checks: the answer a host gives for its top candidates."""
from smap.core.models import Confidence, CveFinding, ExploitRef, Service
from smap.correlation import checks


def _svc(port, product, cves, name="http"):
    s = Service(port, "tcp", name, product=product, version="9.0.30", host_ip="10.0.0.1")
    for c in cves:
        s.findings.append(CveFinding(cve_id=c, confidence=Confidence.POSSIBLE, cvss_score=9.8,
                                     cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe=["CWE-94"],
                                     exploits=[ExploitRef(edb_id="1", title="x", source="exploit-db")]))
    return s


def _get(answers):
    def get(url, method="GET"):
        for k, v in answers.items():
            if url.endswith(k) and (v[0] == method or v[0] == "*"):
                return v[1], v[2], v[3]
        return {}, b"", 404
    return get


def test_options_put_and_manager_and_ajp():
    tomcat = _svc(8080, "Apache Tomcat", ["CVE-2017-12617", "CVE-2009-3548", "CVE-2020-1938"])
    get = _get({":8080/": ("OPTIONS", {"Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"}, b"", 200),
                "/manager/html": ("GET", {}, b"", 401)})
    n = checks.run_host([tomcat], get=get, tcp=lambda ip, port: port == 8009)
    by = {f.cve_id: f for f in tomcat.findings}
    assert by["CVE-2017-12617"].check == "present" and "PUT" in by["CVE-2017-12617"].check_evidence
    assert by["CVE-2009-3548"].check == "login"
    assert by["CVE-2020-1938"].check == "present" and n == 3
    assert tomcat.findings[0].cve_id in ("CVE-2017-12617", "CVE-2020-1938")


def test_absent_sinks_and_present_rises():
    web = _svc(80, "Apache httpd", ["CVE-2009-1151", "CVE-2012-1823"])
    web.apps.append({"product": "phpMyAdmin", "version": "3.1.1", "source": "t"})
    get = _get({"/cgi-bin/php": ("GET", {}, b"", 200)})
    checks.run_host([web], get=get, tcp=lambda ip, port: False)
    by = {f.cve_id: f for f in web.findings}
    assert by["CVE-2009-1151"].check == "absent" and by["CVE-2009-1151"].priority[0] == 3
    assert by["CVE-2012-1823"].check == "present" and by["CVE-2012-1823"].priority[0] == 0
    assert web.findings[0].cve_id == "CVE-2012-1823"


def test_ftp_and_redis_exchanges():
    ftp = _svc(21, "ProFTPD", ["CVE-2015-3306"], name="ftp")
    redis = _svc(6379, "Redis key-value store", ["EDB-47195"], name="redis")
    def exchange(ip, port, send):
        return "214-The following SITE commands are recognized\n CPFR\n CPTO\n214 end" if port == 21 else "+PONG\r\n"
    checks.run_host([ftp, redis], get=_get({}), tcp=lambda ip, port: False, exchange=exchange)
    assert ftp.findings[0].check == "present" and redis.findings[0].check == "present"


def test_checks_only_run_on_matching_products_and_web_ports():
    ssh = _svc(22, "OpenSSH", ["CVE-2017-12617"], name="ssh")
    checks.run_host([ssh], get=_get({":22/": ("OPTIONS", {"Allow": "PUT"}, b"", 200)}), tcp=lambda ip, port: False)
    assert ssh.findings[0].check == ""


def test_an_absent_check_takes_the_go_first_mark_away():
    f = CveFinding(cve_id="CVE-2017-12617", confidence=Confidence.CONFIRMED, cvss_score=8.1, kev=True, cwe=["CWE-434"],
                   cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                   exploits=[ExploitRef(edb_id="42966", title="x", source="exploit-db", is_metasploit=True)])
    assert f.go_first and f.priority[0] == -1
    f.check = "absent"
    assert not f.go_first and f.priority[0] == 3



def test_module_cve_leaves_top_tier_unless_shipped_or_seen():
    from smap.core.models import CveFinding, Confidence, ExploitRef
    def row(desc, **kw):
        f = CveFinding(cve_id="CVE-2024-38475", confidence=Confidence.CONFIRMED, cvss_score=9.1,
                       cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", description=desc)
        for k, v in kw.items():
            setattr(f, k, v)
        return f
    core = row("Out-of-bounds write in Apache HTTP Server core allows remote code execution")
    mod = row("Improper escaping of output in mod_rewrite in Apache HTTP Server 2.4.59 and earlier allows code execution")
    assert core.priority[0] == 0 and mod.priority[0] == 1
    shipped = row(mod.description, exploits=[ExploitRef(title="x", source="Metasploit", is_metasploit=True, verified=True,
                                                        path="exploit/multi/http/x")])
    assert shipped.priority[0] <= 0
    seen = row(mod.description, module_seen=True)
    assert seen.priority[0] == 0
    present = row(mod.description, check="present")
    assert present.priority[0] <= 0
