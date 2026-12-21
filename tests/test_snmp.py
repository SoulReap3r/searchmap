import socket
import threading

from smap.intelligence import cves as _cves
from smap.discovery import snmp


def _reply(descr: bytes) -> bytes:
    # a GetResponse as a real agent sends it: the request echoed with a value
    vb = snmp._tlv(0x30, snmp._tlv(0x06, snmp.SYSDESCR_OID) + snmp._tlv(0x04, descr))
    pdu = snmp._tlv(0xA2, snmp._int(7) + snmp._int(0) + snmp._int(0) + snmp._tlv(0x30, vb))
    return snmp._tlv(0x30, snmp._int(0) + snmp._tlv(0x04, b"public") + pdu)


def test_request_is_a_v1_get_for_sysdescr_with_public():
    pkt = snmp.get_request("public", 7)
    assert pkt[0] == 0x30 and b"\x04\x06public" in pkt and b"\xa0" in pkt
    assert snmp.SYSDESCR_OID in pkt


def test_parse_sysdescr_short_and_long():
    assert snmp.parse_sysdescr(_reply(b"Linux metasploitable 2.6.24")) == "Linux metasploitable 2.6.24"
    long = b"Hardware: x86 Family 6 " * 10          # >127 bytes: long-form length
    assert snmp.parse_sysdescr(_reply(long)) == long.decode().strip()
    assert snmp.parse_sysdescr(b"\x30\x00") == ""


def _agent(answer: bool):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)

    def run():
        try:
            data, peer = s.recvfrom(2048)
            if answer and b"public" in data:
                s.sendto(_reply(b"Test agent"), peer)
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return s


def test_probe_open_silent_and_closed():
    a = _agent(True)
    assert snmp.probe("127.0.0.1", a.getsockname()[1], timeout=1, tries=1) == ("open", "Test agent")
    q = _agent(False)
    assert snmp.probe("127.0.0.1", q.getsockname()[1], timeout=0.5, tries=1) == ("open|filtered", "")
    a.close(); q.close()
    free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    free.bind(("127.0.0.1", 0)); port = free.getsockname()[1]; free.close()
    assert snmp.probe("127.0.0.1", port, timeout=1, tries=1)[0] == "closed"


def test_to_service():
    assert snmp.to_service("10.0.0.1", "closed", "") is None
    s = snmp.to_service("10.0.0.1", "open", "Linux box")
    assert (s.port, s.proto, s.name, s.state) == (161, "udp", "snmp", "open") and s.creds_tested
    u = snmp.to_service("10.0.0.1", "open|filtered", "")
    assert u.state == "open|filtered" and "onesixtyone" in u.notes[0]


def test_bindshell_is_access_with_no_login():
    from smap.core.models import Service
    from smap.intelligence import engine
    for prod, extra in (("Metasploitable root shell", ""), ("bind shell", "**BACKDOOR**"),
                        ("Microsoft Windows cmd.exe", "**BACKDOOR**")):
        s = Service(1524, "tcp", "bindshell", product=prod, extrainfo=extra, host_ip="10.0.0.9")
        engine.enrich_service(s, offline=True)
        assert s.access.startswith("open shell"), prod
    rsh = Service(514, "tcp", "shell", product="Netkit rshd", host_ip="10.0.0.9")
    engine.enrich_service(rsh, offline=True)
    assert rsh.access == ""                     # rsh wants trust or a password
    trojan = Service(1243, "tcp", "backdoor", product="Subseven backdoor", extrainfo="**BACKDOOR**")
    engine.enrich_service(trojan, offline=True)
    assert trojan.access == ""                  # many ask for a password


def test_auth_bypass_that_only_reads_is_a_file_read():
    from smap.core.models import classify_impact
    desc = ("file/edit_html.cgi in Webmin 1.590 and earlier does not perform an authorization check before "
            "showing a file's unedited contents, which allows remote attackers to read arbitrary files")
    assert classify_impact(["CWE-287"], "AV:N/AC:L/Au:N/C:P/I:N/A:N", desc) == "file read"
    # a real bypass that lets you change things stays a bypass
    assert classify_impact(["CWE-287"], "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "authentication bypass") == "auth bypass"


def test_client_side_and_distro_backports_are_held_back():
    from smap.core.models import CveFinding, Confidence, ExploitRef, Service
    from smap.intelligence import engine
    client = CveFinding("CVE-2020-12062", description="The scp client in OpenSSH 8.2 incorrectly sends duplicate responses")
    agent = CveFinding("CVE-2023-38408", description="The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2")
    server = CveFinding("CVE-2018-10933", description="A vulnerability was found in libssh's server-side state machine")
    assert client.client_side and agent.client_side and not server.client_side
    svc = Service(22, "tcp", "ssh", product="OpenSSH", version="8.2p1 Ubuntu 4ubuntu0.13")
    bare = CveFinding("CVE-2026-123158", confidence=Confidence.PROBABLE)
    armed = CveFinding("CVE-2016-10010", confidence=Confidence.PROBABLE,
                       exploits=[ExploitRef(title="x", edb_id="40962", source="exploit-db")])
    svc.findings = [bare, armed]
    engine._mark_backports(svc)
    assert bare.backport == "Ubuntu" and armed.backport == ""          # an exploit on disk is worth the test
    assert engine.distro_of(Service(445, "tcp", "netbios-ssn", product="Samba smbd", version="3.0.20-Debian")) == "Debian"
    assert engine.distro_of(Service(80, "tcp", "http", product="Apache httpd", version="2.4.41", extrainfo="(Ubuntu)")) == "Ubuntu"
    assert engine.distro_of(Service(22, "tcp", "ssh", product="OpenSSH", version="7.4")) == ""


def test_exploit_titles_for_other_products_of_the_vendor_are_dropped():
    from smap.intelligence.engine import other_product as o
    assert o("Apache + PHP < 5.3.12 / < 5.4.2 - cgi-bin Remote Code Execution (RCE)", "Apache httpd")
    assert o("Apache Tomcat < 9.0.1 (Beta) / < 8.5.23 - JSP Upload Bypass", "Apache httpd")
    assert o("Webfroot Shoutbox < 2.32 (Apache) - Local File Inclusion", "Apache httpd")
    assert o("Apache Struts 2.3 - RCE", "Apache Tomcat/Coyote JSP engine")
    for title, product in (("Apache HTTP Server 2.4.49 - Path Traversal", "Apache httpd"),
                           ("Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuck.c' Remote Buffer Overflow", "Apache httpd"),
                           ("Rejetto HttpFileServer 2.3.x - Remote Command Execution (3)", "HttpFileServer httpd"),
                           ("Samba 3.0.20 < 3.0.25rc3 - 'Username' map script' Command Execution", "Samba smbd"),
                           ("OpenSSH 2.3 < 7.7 - Username Enumeration", "OpenSSH"),
                           ("ProFTPd 1.3.5 - 'mod_copy' Command Execution (Metasploit)", "ProFTPD")):
        assert not o(title, product), title


def test_windows_smb_banner_maps_build_to_smb_bugs(monkeypatch):
    from smap.core.models import Service, CveFinding
    from smap.intelligence import engine
    monkeypatch.setattr(_cves, "_lead_finding",
                        lambda cid, comp, offline, evidence: CveFinding(cid, evidence=[evidence]))
    def leads(prod, port=445, name="microsoft-ds"):
        s = Service(port, "tcp", name, product=prod, host_ip="10.0.0.7")
        engine.enrich_service(s, offline=True)
        return [f.cve_id for f in s.findings], s
    assert leads("Windows 7 Professional 7601 Service Pack 1 microsoft-ds")[0] == ["CVE-2017-0144"]
    assert set(leads("Windows Server (R) 2008 Standard 6001 Service Pack 1 microsoft-ds")[0]) == {"CVE-2009-3103", "CVE-2017-0144"}
    assert set(leads("Windows XP microsoft-ds")[0]) == {"CVE-2008-4250", "CVE-2017-0144"}
    assert leads("Windows Server 2019 Standard 17763 microsoft-ds")[0] == []       # patched line
    assert leads("Microsoft Windows netbios-ssn", 139, "netbios-ssn")[0] == []    # no build: nothing, not junk
    ids, s = leads("Windows Server 2016 Standard 14393 microsoft-ds")
    assert ids == ["CVE-2017-0144"] and "smb-vuln-ms17-010 10.0.0.7" in s.findings[0].missing_evidence[0]


def test_title_fits_version():
    from smap.intelligence.engine import title_fits as tf
    assert not tf("Apache HTTP Server 2.4.49 - Path Traversal", "2.4.41")
    assert tf("Apache HTTP Server 2.4.49 - Path Traversal", "2.4.49")
    assert not tf("OpenSSH 2.3 < 7.7 - Username Enumeration", "8.2p1")
    assert tf("OpenSSH 2.3 < 7.7 - Username Enumeration", "4.7p1")
    assert tf("vsftpd 2.3.4 - Backdoor Command Execution", "2.3.4")
    assert not tf("vsftpd 2.3.4 - Backdoor Command Execution", "3.0.3")
    assert tf("Rejetto HttpFileServer 2.3.x - Remote Command Execution", "2.3")
    assert tf("DistCC Daemon - Command Execution", "1")          # no version: kept


def test_no_exploits_header_without_exploits():
    from rich.console import Console
    from smap.core.models import Service, ExploitRef
    from smap.policies.exam import Policy
    from smap.reporting import terminal
    c = Console(record=True, width=120)
    s = Service(22, "tcp", "ssh", product="OpenSSH", version="8.2p1", host_ip="10.0.0.1")
    terminal._render_service(c, s, Policy("exam"), 6)
    assert "EXPLOITS" not in c.export_text()
    s.exploits = [ExploitRef(title="OpenSSH 2.3 < 7.7 - Username Enumeration", edb_id="45233", source="exploit-db")]
    terminal._render_service(c, s, Policy("exam"), 6)
    assert "EXPLOITS" in c.export_text()


def test_samba_range_and_smb_os_discovery_version():
    from smap.core.models import Service
    from smap.discovery import nmap
    assert nmap.samba_range(Service(445, "tcp", "netbios-ssn", product="Samba smbd", version="3.X - 4.X"))
    assert not nmap.samba_range(Service(445, "tcp", "netbios-ssn", product="Samba smbd", version="3.0.20-Debian"))
    assert not nmap.samba_range(Service(445, "tcp", "microsoft-ds", product="Windows 7 Professional 7601 microsoft-ds"))
    out = "\n  OS: Unix (Samba 3.0.20-Debian)\n  Computer name: metasploitable\n"
    assert nmap.samba_version(out) == "3.0.20-Debian"
    assert nmap.samba_version("OS: Windows 6.1 (Windows 7 Professional)") == ""


def test_nmap_progress_lines():
    from smap.discovery.nmap import progress_line
    st = {}
    assert progress_line(st, "Starting Nmap 7.95 ( https://nmap.org )") is None
    msg = progress_line(st, "Stats: 0:00:35 elapsed; 2 hosts completed (6 up), 4 undergoing SYN Stealth Scan")
    assert "SYN Stealth Scan" in msg and "6 host(s) up, 4 still scanning" in msg
    msg = progress_line(st, "SYN Stealth Scan Timing: About 42.17% done; ETC: 03:59 (0:01:06 remaining)")
    assert "42%" in msg and "nmap guesses 0:01:06 left" in msg
    msg = progress_line(st, "Service scan Timing: About 85.00% done; ETC: 04:02 (0:00:09 remaining)")
    assert msg.startswith("nmap: Service scan") and "85%" in msg


def test_nmap_verbose_events():
    from smap.discovery.nmap import event_line
    assert event_line("Discovered open port 22/tcp on 192.168.178.151").startswith("[+] 192.168.178.151")
    assert "22/tcp open" in event_line("Discovered open port 22/tcp on 192.168.178.151")
    ev = event_line("Completed SYN Stealth Scan against 192.168.178.151 in 14.20s (1 host left)")
    assert ev.startswith("[✓] 192.168.178.151") and "port sweep done in 14s" in ev and "1 host(s) left" in ev
    assert event_line("Initiating SYN Stealth Scan at 03:55") is None


def test_replay_fixes_from_lab_150_155():
    from smap.core.models import Service, CveFinding
    from smap.fingerprint import apps
    from smap.intelligence import creds, engine
    # a page title that only names the server is not an app
    iis = Service(80, "tcp", "http", product="Microsoft IIS httpd", version="10.0")
    apps.add_app(iis, "IIS Windows", "", "page title")
    assert iis.apps == []
    # nmap's placeholder name gives no creds
    assert creds.for_service("", "unknown") == ([], "")
    # OpenSSH for Windows counts as a Windows host, and a Linux-only CVE is held back
    ssh = Service(22, "tcp", "ssh", product="OpenSSH", version="for_Windows_8.1", host_ip="10.0.0.3")
    engine.mark_os_family([ssh])
    assert ssh.os_family == "windows"
    ssh.findings = [CveFinding("CVE-2026-123158", description="sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used")]
    engine._mark_wrong_os(ssh)
    assert ssh.findings[0].wrong_os


def test_bare_runtime_is_not_searched():
    from smap.intelligence.engine import _bare_runtime
    assert _bare_runtime({"product": "ASP.NET", "version": ""})
    assert not _bare_runtime({"product": "PHP", "version": "5.4.16"})
    assert not _bare_runtime({"product": "Drupal", "version": ""})


def test_rpcinfo_names_rpc_ports():
    from smap.core.models import Host, Service
    from smap.discovery.nmap import apply_rpcinfo
    h = Host(ip="10.0.0.2")
    rpc = Service(111, "tcp", "rpcbind", version="2")
    rpc.scripts["rpcinfo"] = ("\n  program version    port/proto  service\n  100000  2            111/tcp   rpcbind\n"
                              "  100003  2,3,4       2049/tcp   nfs\n  100005  1,2,3      42655/tcp   mountd\n")
    nfs, mnt = Service(2049, "tcp", "rpcbind"), Service(42655, "tcp", "rpcbind")
    h.services = [rpc, nfs, mnt]
    apply_rpcinfo(h)
    assert (nfs.name, nfs.version) == ("nfs", "2-4") and (mnt.name, mnt.version) == ("mountd", "1-3")
    assert rpc.name == "rpcbind"
