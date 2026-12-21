"""Version accuracy past nmap -sV: the Windows build from NTLM answers, the
version a banner hides guessed from the distro release, and the nmap scripts
that collect both."""
import os

from smap.intelligence import cves as _cves
from smap.core.models import Confidence, CveFinding, Host, Service
from smap.discovery import nmap, ntlm
from smap.intelligence import distro, engine

SMB_NTLM = """
  Target_Name: VAGRANT-2008R2
  NetBIOS_Domain_Name: VAGRANT-2008R2
  NetBIOS_Computer_Name: VAGRANT-2008R2
  DNS_Domain_Name: vagrant-2008R2
  DNS_Computer_Name: vagrant-2008R2
  Product_Version: 6.1.7601
  System_Time: 2026-12-19T23:41:33+00:00"""


def _host(*svcs, ip="10.0.0.5"):
    h = Host(ip=ip)
    for s in svcs:
        s.host_ip = ip
        h.services.append(s)
    return h


# --- Windows build from NTLM ---------------------------------------------

def test_smb2_ntlm_names_the_build_host_and_smb_service():
    smb = Service(port=445, name="microsoft-ds", product="Microsoft Windows Server 2008 R2 - 2012 microsoft-ds",
                  scripts={"smap-smb-ntlm-info": SMB_NTLM})
    nb = Service(port=139, name="netbios-ssn", product="Microsoft Windows netbios-ssn")
    h = _host(smb, nb)
    line = ntlm.apply(h)
    assert "build 6.1.7601" in line and "smap-smb-ntlm-info" in line
    assert h.os == "Windows Server 2008 R2 SP1 (build 6.1.7601)"     # nmap's range said Server
    assert h.hostname == "vagrant-2008R2"
    assert (smb.product, smb.version) == ("Microsoft Windows Server 2008 R2 SP1", "6.1.7601")
    assert smb.confidence == "HIGH"
    assert nb.product == "Microsoft Windows netbios-ssn"                # the lead lives on 445 only
    assert "nmap said: Microsoft Windows Server 2008 R2 - 2012" in smb.notes[0]


def test_build_from_rdp_on_a_domain_controller_reads_as_server():
    rdp = Service(port=3389, name="ms-wbt-server", product="Microsoft Terminal Services",
                  scripts={"rdp-ntlm-info": "  Product_Version: 10.0.17763\n  DNS_Tree_Name: corp.local"})
    smb = Service(port=445, name="microsoft-ds")
    h = _host(rdp, smb, Service(port=88, name="kerberos-sec"))
    ntlm.apply(h)
    assert h.os == "Windows Server 2019 (build 10.0.17763)"
    assert smb.product == "Microsoft Windows Server 2019" and smb.version == "10.0.17763"


def test_build_alone_keeps_both_names():
    assert ntlm.windows_name(14393) == "Windows 10 1607 / Server 2016"
    assert ntlm.windows_name(14393, "Microsoft Windows 10 microsoft-ds") == "Windows 10 1607"
    assert ntlm.windows_name(99999) == "Windows (build 99999)"


def test_samba_answers_build_zero_and_is_not_windows():
    smb = Service(port=445, name="netbios-ssn", product="Samba smbd", version="4.X",
                  scripts={"smap-smb-ntlm-info": "  NetBIOS_Computer_Name: FILES\n  Product_Version: 6.1.0"})
    h = _host(smb)
    assert ntlm.apply(h) == ""
    assert h.os == "" and smb.product == "Samba smbd" and h.hostname == "FILES"


def test_smb_build_lead_reads_the_version_field():
    # SMBGhost keys off 18362/18363: from an NTLM answer the build is in the version
    svc = Service(port=445, name="microsoft-ds", product="Microsoft Windows 10 1903", version="10.0.18362")
    builds = []
    orig = _cves._lead_finding
    _cves._lead_finding = lambda cid, *a, **k: builds.append(cid) or None
    try:
        engine._smb_os_leads(svc, offline=True)
    finally:
        _cves._lead_finding = orig
    assert builds == ["CVE-2020-0796"]


# --- distro release and hidden versions ------------------------------------

def _ubuntu_1804(*extra):
    return [Service(port=22, product="OpenSSH", version="7.6p1 Ubuntu 4ubuntu0.7"),
            Service(port=8080, product="Apache httpd", version="2.4.29", extrainfo="(Ubuntu)"),
            *extra]


def test_release_from_banners_and_dovecot_guess():
    dov = Service(port=110, name="pop3", product="Dovecot pop3d")
    svcs = _ubuntu_1804(dov)
    fam, rels, basis = distro.release(svcs)
    assert (fam, rels) == ("ubuntu", ["18.04"])
    assert "OpenSSH 7.6p1" in basis and "Apache httpd 2.4.29" in basis
    said = distro.infer(svcs)
    assert dov.version == ""                                 # the real version stays unread
    assert dov.guess_version == "2.2.33.2" and dov.guess_basis == "Ubuntu 18.04 stock package"
    assert dov.confidence == "GUESS"
    assert any("Dovecot 2.2.33.2" in x for x in said)
    assert "GUESS" in dov.notes[0]


def test_samba_and_nginx_are_noted_never_guessed():
    smb = Service(port=445, product="Samba smbd", version="3.X - 4.X")
    ngx = Service(port=80, product="nginx")
    distro.infer(_ubuntu_1804(smb, ngx))
    assert smb.guess_version == "" and smb.version == "3.X - 4.X"
    assert any("4.7.6" in n and "built from source" in n for n in smb.notes)
    assert ngx.guess_version == "" and any("1.14.0" in n and "not assumed" in n for n in ngx.notes)


def test_a_package_updates_moved_is_not_guessed():
    my = Service(port=3306, product="MySQL", extrainfo="unauthorized")
    distro.infer(_ubuntu_1804(my))
    assert my.guess_version == ""
    assert any("run from 5.7.21 to" in n for n in my.notes)


def test_package_suffix_names_the_release_outright():
    svcs = [Service(port=22, product="OpenSSH", version="7.4p1 Debian 10+deb9u7"),
            Service(port=143, product="Dovecot imapd")]
    assert distro.release(svcs)[:2] == ("debian", ["9"])
    distro.infer(svcs)
    assert svcs[1].guess_version == "2.2.27"


def test_no_guess_without_a_distro_or_on_windows():
    lone = [Service(port=80, product="Apache httpd", version="2.4.29"), Service(port=25, product="Postfix smtpd")]
    assert distro.infer(lone) == [] and lone[1].guess_version == ""
    win = _ubuntu_1804(Service(port=25, product="Postfix smtpd"))
    for s in win:
        s.os_family = "windows"
    assert distro.infer(win) == []


def test_a_version_the_banner_gives_is_never_replaced():
    ftp = Service(port=21, product="vsftpd", version="2.3.4")
    distro.infer(_ubuntu_1804(ftp))
    assert ftp.version == "2.3.4" and ftp.guess_version == ""


def test_norm_handles_exim_bind_and_mariadb():
    assert distro.norm("4.90_1") == "4.90.1"
    assert distro.norm("9.11.3-1ubuntu1.18-Ubuntu") == "9.11.3"
    assert distro.banner_version(Service(port=3306, product="MySQL",
                                         version="5.5.5-10.1.48-MariaDB-0+deb9u2")) == "10.1.48"
    assert distro.banner_version(Service(port=445, product="Samba smbd", version="3.X - 4.X")) == ""


def test_a_guess_promotes_matching_cves_and_drops_none(monkeypatch):
    svc = Service(port=110, product="Dovecot pop3d", guess_version="2.2.33.2",
                  guess_basis="Ubuntu 18.04 stock package")
    a = CveFinding(cve_id="CVE-A", confidence=Confidence.POSSIBLE)
    b = CveFinding(cve_id="CVE-B", confidence=Confidence.POSSIBLE)
    svc.findings = [a, b]

    def fake(product, version, **kw):
        assert version == "2.2.33.2" and kw.get("include_not_applicable")
        return [CveFinding(cve_id="CVE-A", confidence=Confidence.CONFIRMED, evidence=["in range 2.2.0-2.2.36"]),
                CveFinding(cve_id="CVE-B", confidence=Confidence.NOT_APPLICABLE)], None
    monkeypatch.setattr(_cves, "discover_cves", fake)
    engine._promote_by_guess(svc, offline=True, resolved=None)
    assert [f.cve_id for f in svc.findings] == ["CVE-A", "CVE-B"]      # B stays
    assert a.confidence == Confidence.PROBABLE                          # capped below confirmed
    assert "guessed version 2.2.33.2" in a.evidence[0]
    assert b.confidence == Confidence.POSSIBLE


# --- the scripts the version pass runs ---------------------------------------

def test_version_scripts_exist_and_ride_every_version_pass():
    args = nmap.version_scripts()
    assert args[0] == "--script"
    names = args[1].split(",")
    assert "rpcinfo" in names and "rdp-ntlm-info" in names
    ours = [n for n in names if n.endswith(".nse")]
    assert len(ours) == 4 and all(os.path.isfile(n) for n in ours)   # irc, smb, winrm, memcached
    assert nmap.version_scripts(cve=True)[1].startswith("vuln,vulners,")


# --- what an unidentified service said ----------------------------------------

from smap.discovery import servicefp                                    # noqa: E402
from smap.fingerprint import apps                                        # noqa: E402

FP_CUSTOM = ('SF-Port9999-TCP:V=7.94SVN%I=7%D=12/19%Time=6765%P=x86_64-pc-linux-gnu%r(NULL,22,"220\\x20Corp'
             'Backup\\x20Agent\\x20v2\\.1\\x20ready\\r\\n")%r(GenericLines,2,"\\r\\n");')
FP_WS = ('SF-Port8081-TCP:V=7.94SVN%I=7%r(GetRequest,4E,"HTTP/1\\.1\\x20400\\x20Bad\\x20Request\\r\\nSec-WebSo'
         'cket-Version:\\x2013\\r\\n\\r\\n");')


def test_replies_are_decoded_from_nmaps_escapes():
    (probe, data), _ = servicefp.replies(FP_CUSTOM)
    assert probe == "NULL" and data == b"220 CorpBackup Agent v2.1 ready\r\n"
    assert servicefp.best(FP_CUSTOM) == ("NULL", "220 CorpBackup Agent v2.1 ready")
    assert servicefp.best('SF:r(NULL,4,"\\x01\\x02\\x03\\x04");') == ("", "")      # nothing readable


def test_name_and_version_from_a_reply_but_not_a_protocol():
    assert servicefp.name_version("220 CorpBackup Agent v2.1 ready") == ("CorpBackup Agent", "2.1")
    assert servicefp.name_version("Welcome to nostromo 1.9.6") == ("nostromo", "1.9.6")
    assert servicefp.name_version("HTTP/1.1 400 Bad Request ⏎ Sec-WebSocket-Version: 13") == ("", "")
    assert servicefp.name_version("SSH-2.0-dropbear") == ("", "")
    # the OSCP-lab case: nmap said "unknown" on 9099, the reply's Server header names it
    assert servicefp.name_version("HTTP/1.0 200 OK ⏎ Server: Mobile Mouse Server ⏎ Content-Type: text/html") == \
        ("Mobile Mouse Server", "")
    assert servicefp.name_version("HTTP/1.1 200 OK ⏎ Server: Foo-Agent/3.4.1 ⏎ X: y") == ("Foo-Agent", "3.4.1")


def test_ingest_keeps_the_reply_of_an_unnamed_service_only(tmp_path):
    from html import escape
    xml = tmp_path / "s.xml"
    xml.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/>'
        '<ports>'
        f'<port protocol="tcp" portid="9999"><state state="open"/><service name="abyss" servicefp="{escape(FP_CUSTOM)}"/></port>'
        f'<port protocol="tcp" portid="8081"><state state="open"/><service name="websocket" product="" servicefp="{escape(FP_WS)}"/></port>'
        '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"/></port>'
        '</ports></host></nmaprun>')
    (h,) = nmap.ingest(str(xml))
    by = {s.port: s for s in h.services}
    assert by[9999].reply == "220 CorpBackup Agent v2.1 ready" and by[9999].reply_probe == "NULL"
    assert by[8081].reply.startswith("HTTP/1.1 400 Bad Request")
    assert by[22].reply == ""
    apps.from_reply(by[9999])
    apps.from_reply(by[8081])
    assert [(a["product"], a["version"]) for a in by[9999].apps] == [("CorpBackup Agent", "2.1")]
    assert by[8081].apps == []


# --- the four corpus misses: general patterns behind them -----------------------

from smap.core.cpe import CPE                                             # noqa: E402
from smap.core.models import ExploitRef, classify_impact                  # noqa: E402
from smap.correlation import applicability                                # noqa: E402


def test_a_product_name_title_of_four_words_is_a_candidate_prose_is_not():
    assert apps.title_candidates("Simple PHP Photo Gallery") == [("Simple PHP Photo Gallery", "")]
    assert apps.title_candidates("Welcome to our new web site") == []
    assert apps.title_candidates("Login Page Admin Panel") == []


def test_exploit_spelled_as_one_word_is_found_by_abbreviation():
    assert engine.abbreviates("SimplePHPGal 0.7 - Remote File Inclusion (RFI)", "Simple PHP Photo Gallery")
    assert not engine.abbreviates("Simple PHP Blog 0.4.0 - Multiple Remote Command", "Simple PHP Photo Gallery")
    assert not engine.abbreviates("WordPress Plugin Simple Photo Gallery 1.7.8 - SQLi", "Simple PHP Photo Gallery")
    # other products that share words are not this one
    assert not engine.names_every_word("WordPress Plugin Simple Photo Gallery 1.7.8", "Simple PHP Photo Gallery")
    assert engine.names_every_word("ManageEngine ServiceDesk 9.0 - Upload", "ManageEngine ServiceDesk Plus")


def test_rfi_is_code_execution():
    assert classify_impact([], "", "SimplePHPGal 0.7 - Remote File Inclusion (RFI)") == "RCE"


def test_smtp_status_code_is_not_a_version():
    smtp = Service(port=25, name="smtp", product="OpenSMTPD", version="2.0.0")
    engine.drop_status_code_version(smtp)
    assert smtp.version == "" and "status code" in smtp.notes[0]
    real = Service(port=25, name="smtp", product="Postfix smtpd", version="2.5.1")
    engine.drop_status_code_version(real)
    assert real.version == "2.5.1"
    web = Service(port=80, name="http", product="Foo httpd", version="2.0.0")
    engine.drop_status_code_version(web)
    assert web.version == "2.0.0"


def test_exploit_for_the_product_with_an_add_on_is_a_lead_that_says_what_to_check(monkeypatch):
    svc = Service(port=25, name="smtp", product="Sendmail", version="8.13.4/8.13.4/Debian-3sarge3",
                  host_ip="10.0.0.7")
    edb = ExploitRef(title="Sendmail with clamav-milter < 0.91.2 - Remote Command Execution",
                     source="Exploit-DB", edb_id="4761", cves=["CVE-2007-4560"])
    other = ExploitRef(title="Sendmail 8.12.8 - Prescan Remote Buffer Overflow", source="Exploit-DB", edb_id="1")
    monkeypatch.setattr(engine.exploitdb, "available", lambda: True)
    monkeypatch.setattr(engine.exploitdb, "by_query", lambda q: [edb, other])
    monkeypatch.setattr(_cves, "_lead_finding",
                        lambda cid, comp, **kw: CveFinding(cve_id=cid, confidence=Confidence.POSSIBLE,
                                                           component=comp, evidence=[kw["evidence"]]))
    engine._addon_title_leads(svc, offline=True)
    (f,) = svc.findings
    assert f.cve_id == "CVE-2007-4560" and f.component == "sendmail + clamav-milter"
    assert "clamav-milter is behind it" in f.evidence[0]
    assert "snmpwalk" in f.missing_evidence[0] and "10.0.0.7" in f.missing_evidence[0]


def test_vendor_rename_links_old_and_new_cpe_names():
    new = CPE("a", "zohocorp", "manageengine_servicedesk_plus")
    old = CPE("a", "manageengine", "servicedesk_plus")
    assert new.renamed() == CPE("a", "manageengine", "servicedesk_plus", new.version)
    assert new.same_renamed(old) and old.same_renamed(new)
    assert CPE("a", "apache", "http_server").renamed() is None


def _cve(configs, desc="", cid="CVE-X"):
    return {"id": cid, "descriptions": [{"lang": "en", "value": desc}], "configurations": configs, "metrics": {}}


def _cfg(*criteria):
    return {"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": c} for c in criteria]}]}


def test_sibling_products_in_separate_configurations_do_not_demote_ours():
    raw = _cve([_cfg("cpe:2.3:a:manageengine:servicedesk_plus:-:*:*:*:*:*:*:*"),
                _cfg("cpe:2.3:a:manageengine:assetexplorer:-:*:*:*:*:*:*:*")],
               desc="Directory traversal vulnerability in ServiceDesk Plus MSP v5 to v9.0 v9030; AssetExplorer v4 to v6.1.")
    f = applicability.assess(raw, CPE("a", "zohocorp", "manageengine_servicedesk_plus", "7.6.0"))
    assert f is not None and f.confidence == Confidence.PROBABLE         # the description's range holds 7.6.0
    assert "v5 to v9.0" in f.evidence[0]
    assert not any("primary vulnerable component" in e for e in f.evidence)
    newer = applicability.assess(raw, CPE("a", "zohocorp", "manageengine_servicedesk_plus", "10.0"))
    assert newer.confidence == Confidence.POSSIBLE                       # outside it: stays weak, not dropped


def test_description_range_reader():
    d = applicability.desc_range_holds
    assert d("Widget Pro 3.2 and earlier allows", "acme_widget", "3.1") == "Widget Pro 3.2 and earlier"
    assert d("Widget Pro 3.2 and earlier allows", "acme_widget", "3.3") == ""
    assert d("in Widget before 2.4.1, a crafted", "acme_widget", "2.3") == "Widget before 2.4.1"
    assert d("a bug in Server before 2.0", "foo_server", "1.0") == ""        # 'server' alone names nothing


def test_write_capable_traversal_is_possible_code_execution():
    assert classify_impact(["CWE-22"], "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Directory traversal") == "RCE?"
    assert classify_impact(["CWE-22"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "read arbitrary files") == "file read"
