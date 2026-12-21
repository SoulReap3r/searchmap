from smap.core.models import Confidence, CveFinding, ExploitRef, Service
from smap.correlation import msfcheck


def _svc(port, product, cve, module):
    s = Service(port, "tcp", "http", product=product, version="1.0", host_ip="10.0.0.1")
    f = CveFinding(cve_id=cve, confidence=Confidence.POSSIBLE, cvss_score=9.8, cwe=["CWE-94"],
                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                   exploits=[ExploitRef(title="m", source="Metasploit", path=module, is_metasploit=True)])
    s.findings.append(f)
    return s, f


def test_plan_resource_and_parse(monkeypatch):
    monkeypatch.setattr(msfcheck, "has_check", lambda m: m != "exploit/no/check")
    j, fj = _svc(8484, "Jetty", "CVE-2017-1000353", "exploit/multi/http/jenkins_script_console")
    t, ft = _svc(8080, "Apache Tomcat", "CVE-2017-12617", "exploit/multi/http/tomcat_jsp_upload_bypass")
    n, fn = _svc(81, "x", "CVE-2000-0001", "exploit/no/check")
    ft.check = "absent"                    # the existence check already settled it
    items = msfcheck.plan([j, t, n])
    assert [(m, s.port) for _, s, m in items] == [("exploit/multi/http/jenkins_script_console", 8484)]
    rc = msfcheck.resource("10.0.0.1", items)
    assert "use exploit/multi/http/jenkins_script_console" in rc and "set RPORT 8484" in rc and "check" in rc
    transcript = ('SMAPCHK 0 START exploit/multi/http/jenkins_script_console\n'
                  '[*] 10.0.0.1:8484 - Checking...\n[+] 10.0.0.1:8484 - The target is vulnerable.\nSMAPCHK 0 END\n')
    done = msfcheck.run_host([j, t, n], runner=lambda rc: transcript)
    assert done == [("CVE-2017-1000353", "vulnerable", "exploit/multi/http/jenkins_script_console")]
    assert fj.check == "vulnerable" and fj.priority[0] == -1 and "vulnerable" in fj.check_evidence


def test_parse_verdicts():
    out = msfcheck.parse("SMAPCHK 0 START a\n[*] The target appears to be vulnerable.\nSMAPCHK 0 END\n"
                         "SMAPCHK 1 START b\n[-] The target is not exploitable.\nSMAPCHK 1 END\n"
                         "SMAPCHK 2 START c\n[*] Cannot reliably check exploitability.\nSMAPCHK 2 END\n")
    assert [out[i][0] for i in range(3)] == ["present", "absent", ""]
