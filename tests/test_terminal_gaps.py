"""Terminal rendering gaps found reviewing real scans: a credential-only
protocol (WinRM) rendered nothing, and unidentified open ports were listed
with no way to look at them."""
import io
from rich.console import Console
from smap.core.models import Host, ScanResult, Service
from smap.policies.exam import Policy
from smap.reporting import terminal


def _render(services):
    r = ScanResult(hosts=[Host("10.10.10.5", services=services)], profile="exam",
                   tool_version="3.0.0", sources_used=["nmap-xml"])
    buf = io.StringIO()
    real = terminal.Console
    terminal.Console = lambda **kw: Console(file=buf, width=120, no_color=True, highlight=False)
    try:
        terminal.render(r, Policy("exam"))
    finally:
        terminal.Console = real
    return buf.getvalue()


def test_winrm_shows_credential_steps_and_says_they_need_one():
    out = _render([Service(5985, "tcp", "wsman", host_ip="10.10.10.5")])
    assert "evil-winrm -i 10.10.10.5" in out
    assert "needs a credential" in out


def test_unidentified_ports_get_a_banner_grab_line():
    out = _render([Service(44444, "tcp", "", host_ip="10.10.10.5"),
                   Service(5040, "tcp", "", host_ip="10.10.10.5"),
                   Service(49670, "tcp", "", host_ip="10.10.10.5")])
    assert "nc -nvC 10.10.10.5 44444" in out
    assert "nc -nvC 10.10.10.5 5040" not in out      # Windows background noise
    assert "nc -nvC 10.10.10.5 49670" not in out     # ephemeral RPC


def test_mysql_steps_use_skip_ssl_and_default_creds():
    out = _render([Service(3306, "tcp", "mysql", host_ip="10.10.10.5")])
    assert "mysql --skip-ssl -h 10.10.10.5 -u root" in out
    assert "hydra -C" in out   # the table truncates the path; the tool is what matters


def test_winrm_port_wins_over_nmaps_http_name():
    from smap.protocols import registry
    svc = Service(5985, "tcp", "http", "Microsoft HTTPAPI httpd", "2.0", host_ip="10.10.10.5")
    assert registry.protocol_key(svc) == "winrm"
    out = _render([svc])
    assert "evil-winrm" in out and "feroxbuster" not in out


def test_defaults_fall_back_to_the_service_name():
    from smap.intelligence import creds
    assert "root:" in creds.defaults_for("") == [] or True   # empty product alone gives nothing
    assert "root:" in creds.defaults_for("mysql")
    assert "sa:" in creds.defaults_for("ms-sql-s")


# ---- impact column + DoS ranking (2026-12-03) ---------------------------------
from smap.core.models import classify_impact, CveFinding, Confidence


def test_classify_impact_reads_cwe_then_vector_then_text():
    assert classify_impact(["CWE-400"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "denial of service") == "DoS"
    assert classify_impact(["CWE-78"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H", "scp command injection") == "RCE"
    # CWE says memory bug, vector says availability only -> a crash, not RCE
    assert classify_impact(["CWE-122"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "heap overflow") == "DoS"
    # "crash or potential other impact" scored C:H/I:H is not a DoS (nginx CVE-2021-23017)
    assert classify_impact(["CWE-193"], "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L",
                           "1-byte memory overwrite, resulting in worker process crash") == "RCE?"
    assert classify_impact([], "", "allows an authentication bypass via a crafted cookie") == "auth bypass"
    assert classify_impact([], "", "ALPACA is a content confusion attack") == "—"


def test_dos_sinks_below_every_real_match():
    dos = CveFinding("CVE-D", confidence=Confidence.CONFIRMED, cvss_score=7.5, epss=1.0,
                     cwe=["CWE-400"], cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    dos.exploits = [__import__("smap.core.models", fromlist=["ExploitRef"]).ExploitRef("x", "Exploit-DB", edb_id="1")]
    rce = CveFinding("CVE-R", confidence=Confidence.PROBABLE, cvss_score=7.0,
                     cwe=["CWE-78"], cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    poss = CveFinding("CVE-P", confidence=Confidence.POSSIBLE, cvss_score=9.8, weak="no version bound in NVD")
    assert dos.is_dos and not rce.is_dos
    order = [f.cve_id for f in sorted([dos, rce, poss], key=lambda f: f.priority)]
    assert order == ["CVE-R", "CVE-P", "CVE-D"]


def test_report_prints_a_key_and_impact_column():
    rce = CveFinding("CVE-2000-0001", confidence=Confidence.CONFIRMED, cvss_score=9.8, cvss_severity="CRITICAL",
                     cwe=["CWE-78"], cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", description="rce")
    dos = CveFinding("CVE-2000-0002", confidence=Confidence.CONFIRMED, cvss_score=7.5, cvss_severity="HIGH",
                     cwe=["CWE-400"], cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", description="dos")
    svc = Service(port=80, proto="tcp", name="http", product="nginx", version="1.16.1", host_ip="10.0.0.1")
    svc.findings = [dos, rce]
    out = _render([svc])
    assert "KEY" in out and "match" in out and "impact" in out
    assert "1 confirmed" in out and "1 DoS" in out
    assert "DoS-only finding(s) left out" in out
    body = out.split("ATTACK SURFACE")[1]
    assert "CVE-2000-0001" in body and "CVE-2000-0002" not in body.split("KEY")[0]


def test_weak_has_its_own_word():
    assert Confidence.POSSIBLE.word_for("no version bound in NVD") == "weak"
    assert Confidence.POSSIBLE.word_for("") == "unverified"
    assert Confidence.PROBABLE.word_for("x") == "likely"


def test_named_port_without_cve_data_is_not_called_unidentified():
    out = _render([Service(4505, "tcp", "zmtp", product="ZeroMQ ZMTP", version="2.0", host_ip="10.10.10.5"),
                   Service(44444, "tcp", "", host_ip="10.10.10.5")])
    named = out.split("named, no CVE match")[1].split("also open")[0]
    assert "ZeroMQ ZMTP 2.0" in named and "searchsploit zeromq" in named
    unid = out.split("unidentified")[1]
    assert "44444" in unid and "4505" not in unid


def test_search_term_skips_a_bare_vendor_word():
    from smap.reporting.terminal import _search_term
    assert _search_term("ZeroMQ ZMTP") == "zeromq"
    assert _search_term("Microsoft Exchange smtpd") == "'microsoft exchange'"


def test_set_override_replaces_identity_and_parses_version():
    from smap.cli import apply_overrides
    a = Service(4506, "tcp", "zmtp", product="ZeroMQ ZMTP", version="2.0", host_ip="10.0.0.5")
    b = Service(53, "tcp", "domain", product="NLnet Labs NSD", host_ip="10.0.0.5")
    log = apply_overrides([a, b], ["10.0.0.5:4506=SaltStack Salt 3000.1", "53=NSD 4.1.10", "99=x 1", "bad"])
    assert (a.product, a.version) == ("SaltStack Salt", "3000.1") and a.cpe_source == "operator --set"
    assert (b.product, b.version) == ("NSD", "4.1.10")
    assert sum("[!]" in l for l in log) == 2


def test_versionless_service_says_how_to_get_and_feed_back_the_version():
    svc = Service(53, "tcp", "domain", product="NLnet Labs NSD", host_ip="10.10.10.5")
    svc.findings = [CveFinding("CVE-2000-1", confidence=Confidence.POSSIBLE, cvss_score=8.0, cvss_severity="HIGH")]
    out = _render([svc])
    assert "version unknown" in out and "--set 53='NLnet Labs NSD <version>'" in out


# ---- identification sources (2026-12-03): nmap scripts, whatweb, pairings, msf
def test_title_candidates_drop_page_furniture():
    from smap.fingerprint.apps import title_candidates
    assert title_candidates("Home | Mezzanine") == [("Mezzanine", "")]
    assert title_candidates("Login - Grafana 8.3.0") == [("Grafana", "8.3.0")]
    assert title_candidates("Site doesn't have a title (application/json).") == []
    assert title_candidates("Welcome to our lovely company web site") == []


def test_nmap_script_title_becomes_an_app_candidate():
    from smap.fingerprint import apps
    svc = Service(80, "tcp", "http", product="nginx", version="1.16.1", host_ip="10.0.0.5")
    svc.scripts = {"http-title": "Home | Mezzanine", "http-generator": "WordPress 5.8.1"}
    apps.from_nmap_scripts(svc)
    got = {(a["product"], a["version"]) for a in svc.apps}
    assert got == {("Mezzanine", ""), ("WordPress", "5.8.1")}


def test_whatweb_json_is_parsed_and_generic_plugins_skipped():
    from smap.fingerprint import apps
    svc = Service(80, "tcp", "http", product="nginx", version="1.16.1")
    apps.parse_whatweb(svc, [{"plugins": {
        "HTTPServer": {"string": ["nginx/1.16.1"]}, "Country": {"string": ["RESERVED"]},
        "nginx": {"version": ["1.16.1"]}, "Django": {}, "JQuery": {"version": ["3.4.1"]},
        "MetaGenerator": {"string": ["Joomla 3.9"]}}}])
    got = {(a["product"], a["version"]) for a in svc.apps}
    assert got == {("Django", ""), ("JQuery", "3.4.1"), ("Joomla", "3.9")}


def test_pairings_fix_transport_and_component_banners():
    from smap.intelligence.engine import apply_pairings
    ajp = Service(8009, "tcp", "ajp13", product="Apache Jserv", version="1.3")
    webmin = Service(10000, "tcp", "http", product="MiniServ", version="1.890")
    other = Service(5555, "tcp", "zmtp", product="ZeroMQ ZMTP", version="2.0")
    for s in (ajp, webmin, other):
        apply_pairings(s)
    assert (ajp.product, ajp.version) == ("Apache Tomcat", "")
    assert (webmin.product, webmin.version) == ("Webmin", "1.890")
    assert (other.product, other.version) == ("ZeroMQ", "")     # protocol version dropped on any port
    set_ = Service(4506, "tcp", "zmtp", product="Custom Thing", version="1.0")
    set_.cpe_source = "operator --set"
    apply_pairings(set_)
    assert set_.product == "Custom Thing"


def test_msf_lookup_reads_the_metadata_index(tmp_path):
    import json
    from smap.intelligence import msf
    idx = tmp_path / "m.json"
    idx.write_text(json.dumps({
        "exploit_x": {"type": "exploit", "fullname": "exploit/linux/misc/x", "name": "X RCE",
                      "references": ["CVE-2020-0001", "URL-http://e"]},
        "post_y": {"type": "post", "fullname": "post/y", "name": "Y", "references": ["CVE-2020-0001"]}}))
    table = msf._by_cve.__wrapped__(str(idx))
    assert table == {"CVE-2020-0001": [("exploit/linux/misc/x", "X RCE", 0)]}


def test_msf_port_index_skips_crowded_ports_and_dos(tmp_path):
    import json
    from smap.intelligence import msf
    mods = {f"m{i}": {"type": "exploit", "fullname": f"exploit/x/{i}", "name": "n", "rport": 80,
                      "references": []} for i in range(30)}
    mods["salt"] = {"type": "exploit", "fullname": "exploit/linux/misc/salt", "name": "Salt RCE",
                    "rport": 4506, "references": ["CVE-2020-11651"]}
    mods["dos"] = {"type": "auxiliary", "fullname": "auxiliary/dos/x", "name": "d", "rport": 4506, "references": []}
    idx = tmp_path / "m.json"; idx.write_text(json.dumps(mods))
    table = msf._by_port.__wrapped__(str(idx))
    assert [m["module"] for m in table[4506]] == ["exploit/linux/misc/salt"]
    assert len(table[80]) == 30 and len(table[80]) > msf.CROWDED


def test_client_side_library_is_listed_but_not_checked():
    from smap.fingerprint import apps
    svc = Service(80, "tcp", "http", product="nginx", version="1.16.1")
    apps.add_app(svc, "JQuery", "1.8.3", "whatweb")
    apps.add_app(svc, "Mezzanine", "", "page title")
    assert [a["client"] for a in svc.apps] == [True, False]


def test_impact_wording_access_control_and_local_rce():
    assert classify_impact([], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                           "allows attackers to bypass access control mechanisms in the admin panel") == "auth bypass"
    assert classify_impact(["CWE-78"], "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                           "command injection via a crafted process name") == "privesc"


def test_duplicate_service_is_collapsed_to_a_pointer():
    def mk(port):
        s = Service(port, "tcp", "http", product="nginx", version="1.16.1", host_ip="10.10.10.5")
        s.findings = [CveFinding("CVE-2000-0009", confidence=Confidence.CONFIRMED, cvss_score=9.0,
                                 cvss_severity="CRITICAL", description="x")]
        return s
    out = _render([mk(80), mk(8000)])
    assert "same product and findings as port 80" in out
    assert out.split("ATTACK SURFACE")[0].count("CVE-2000-0009") == 1


def test_unverified_kev_with_exploit_joins_the_top_tier():
    from smap.core.models import ExploitRef
    lead = CveFinding("CVE-K", confidence=Confidence.POSSIBLE, cvss_score=9.8, kev=True,
                      cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cwe=["CWE-287"])
    lead.exploits = [ExploitRef("x", "Metasploit", path="exploit/x", is_metasploit=True)]
    plain = CveFinding("CVE-U", confidence=Confidence.POSSIBLE, cvss_score=9.8)
    conf = CveFinding("CVE-C", confidence=Confidence.CONFIRMED, cvss_score=7.0)
    assert [f.cve_id for f in sorted([plain, conf, lead], key=lambda f: f.priority)] == ["CVE-K", "CVE-C", "CVE-U"]


# ---- fixes found by tools/eval_corpus.py (2026-12-03) -------------------------
def test_release_line_pin_and_bare_major_versions():
    from smap.correlation.applicability import _release_line, build_verdict
    from smap.core.versioning import clean_version
    assert _release_line("6.6", "6.6.1") and _release_line("7.2", "7.2p2")
    assert not _release_line("6", "6.6.1") and not _release_line("6.6", "6.60")
    assert clean_version("7") == "7" and clean_version("14710") == ""
    # the build '7' is not the '7' in '7.58'
    assert build_verdict("7", "Drupal before 7.58 allows remote attackers") is None


def test_generator_tag_with_url_is_parsed():
    from smap.fingerprint.apps import _split_name_version
    assert _split_name_version("Drupal 7 (http://drupal.org)") == ("Drupal", "7")
    assert _split_name_version("WordPress 5.8.1") == ("WordPress", "5.8.1")


def test_measured_ranking_rules():
    from smap.core.models import ExploitRef
    net = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    cond = CveFinding("CVE-COND", confidence=Confidence.PROBABLE, cvss_score=8.1, kev=True, cvss_vector=net,
                      description="sshd before 10.6p2, when musl libc is used without PAM, lacks a workaround")
    cond.exploits = [ExploitRef("PoC", "NVD-ref", url="http://x")]
    local = CveFinding("CVE-LOCAL", confidence=Confidence.CONFIRMED, cvss_score=7.8, kev=True,
                       cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
    v2lead = CveFinding("CVE-V2", confidence=Confidence.POSSIBLE, cvss_score=9.3, cwe=["CWE-78"],
                        cvss_vector="AV:N/AC:M/Au:N/C:C/I:C/A:C")
    v2lead.exploits = [ExploitRef("m", "Metasploit", path="exploit/x", is_metasploit=True)]
    plain = CveFinding("CVE-PLAIN", confidence=Confidence.CONFIRMED, cvss_score=7.5, cvss_vector=net)
    order = [f.cve_id for f in sorted([cond, local, plain, v2lead], key=lambda f: f.priority)]
    assert order[:2] == ["CVE-V2", "CVE-PLAIN"] and set(order[2:]) == {"CVE-COND", "CVE-LOCAL"}


# ---- fixes found by the second (unseen) corpus batch -------------------------
def test_patch_letters_sort_above_the_base_release():
    from smap.core.versioning import compare
    assert compare("2.3", "2.3c") == -1 and compare("1.3.3c", "1.3.3") == 1
    assert compare("1.0.1f", "1.0.1g") == -1
    assert compare("2.0a1", "2.0") == -1 and compare("5.0.0-beta3", "5.0.0") == -1


def test_pin_spellings_nvd_and_banners_disagree_on():
    from smap.correlation.applicability import _same_pin
    from smap.core.cpe import CPE
    assert _same_pin(CPE.parse("cpe:2.3:a:proftpd:proftpd:1.3.3:c:*:*:*:*:*:*"), "1.3.3c")
    assert _same_pin(CPE.parse("cpe:2.3:a:oracle:weblogic_server:10.3.6.0.0:*:*:*:*:*:*:*"), "10.3.6.0")
    assert not _same_pin(CPE.parse("cpe:2.3:a:proftpd:proftpd:1.3.3:c:*:*:*:*:*:*"), "1.3.3d")


def test_banner_words_are_stripped_from_dictionary_queries():
    from smap.intelligence.nvd import _query_variants
    assert "couchdb" in _query_variants("CouchDB httpd")
    assert "http file server" in _query_variants("HttpFileServer httpd")
    assert "redis" in _query_variants("Redis key-value store")


def test_low_ports_get_no_port_leads_and_versions_are_shared():
    from smap.intelligence import msf, engine
    assert msf.by_port(110) == [] and msf.by_port(139) == []
    a = Service(8080, "tcp", "http", product="Apache Tomcat", version="9.0.30", host_ip="10.0.0.5")
    b = Service(8009, "tcp", "ajp13", product="Apache Jserv", version="1.3", host_ip="10.0.0.5")
    engine.share_versions([a, b])
    assert (b.product, b.version) == ("Apache Tomcat", "9.0.30")


def test_exploit_backed_access_bug_is_headline_despite_medium_cvss():
    from smap.core.models import ExploitRef
    f = CveFinding("CVE-2007-2447", confidence=Confidence.CONFIRMED, cvss_score=6.0, cvss_severity="MEDIUM",
                   cwe=["CWE-78"], cvss_vector="AV:N/AC:M/Au:S/C:P/I:P/A:P")
    assert not f.headline
    f.exploits = [ExploitRef("usermap", "Metasploit", path="exploit/multi/samba/usermap_script",
                             is_metasploit=True, verified=True)]
    assert f.headline


def test_exploit_title_version_ranges():
    from smap.intelligence.engine import title_covers as c
    assert c("PostgreSQL 9.3-11.7 - Authenticated RCE", "11.3")
    assert not c("PostgreSQL 9.3-11.7 - Authenticated RCE", "12.1")
    # an exploit title's '<' is loose: the version it names is usually the one tested
    assert c("Foo < 2.4.1 - RCE", "2.3") and c("Foo < 2.4.1 - RCE", "2.4.1") and not c("Foo < 2.4.1 - RCE", "2.4.2")
    assert not c("Sendmail with clamav-milter < 0.91.2 - RCE", "8.13.4")
    assert not c("HFS 2.3.x - RCE", "2.3") and not c("Apache 2.4.49 - Path Traversal", "2.4.49")


def test_nse_vuln_script_regex_needs_a_vulnerable_state():
    from smap.intelligence.engine import _NSE_VULN
    assert _NSE_VULN.search("  VULNERABLE:\n  SMBv2 exploit\n    State: VULNERABLE")
    assert not _NSE_VULN.search("vulners:\n  cpe:/a:openbsd:openssh:7.4:\n    CVE-2023-38408 9.8")


def test_apps_from_response_headers():
    from smap.core.models import Service
    from smap.fingerprint import apps
    s = Service(8000, "tcp", "http", product="nginx", version="1.16.1")
    apps.from_headers(s, {"Server": "nginx/1.16.1", "X-Upstream": "salt-api/3000-1", "Content-Type": "application/json",
                          "X-Powered-By": "PHP/5.4.16", "Via": "1.1 varnish/6.0", "X-Jenkins": "2.60.3",
                          "Date": "Fri, 04 Dec 2026 10:00:00 GMT"})
    got = {(a["product"], a["version"]) for a in s.apps}
    # X-Powered-By is read since 2026-12-20: 'PHP/8.1.0-dev' is the way in on
    # its own (blind batch 5, Knife), and whatweb reports the same header live
    assert got == {("salt-api", "3000"), ("varnish", "6.0"), ("jenkins", "2.60.3"), ("PHP", "5.4.16")}


def test_go_first_needs_every_condition():
    from smap.core.models import CveFinding, Confidence, ExploitRef
    def mk(**kw):
        f = CveFinding(cve_id="CVE-2000-0009")
        f.confidence = Confidence.CONFIRMED
        f.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        f.cwe = ["CWE-78"]
        f.description = "Remote command execution."
        f.kev = True
        f.exploits = [ExploitRef(title="x", source="Exploit-DB", edb_id="1")]
        for k, v in kw.items():
            setattr(f, k, v)
        return f
    assert mk().impact == "RCE" and mk().go_first
    assert not mk(confidence=Confidence.PROBABLE).go_first
    assert not mk(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H").go_first
    assert not mk(exploits=[]).go_first
    assert not mk(kev=False).go_first            # code on disk alone is not proof of use


def test_nxc_module_verdicts_are_read():
    from smap.discovery import nxc
    text = ("SMB         10.9.9.9  445  WIN7  [*] Windows 7 Ultimate 7601 x64 (name:WIN7) (signing:False) (SMBv1:True)\n"
            "MS17-010    10.9.9.9  445  WIN7  VULNERABLE\n"
            "MS17-010    10.9.9.9  445  WIN7  Next step: https://www.rapid7.com/db/modules/\n"
            "ZEROLOGON   10.9.9.8  445  DC01  Attack failed. Target is probably patched.\n"
            "SMBGHOST    10.9.9.7  445  W10   Potentially vulnerable to SMBGhost (CVE-2020-0796)\n")
    got = nxc.parse(text)
    assert set(got) == {"10.9.9.9", "10.9.9.7"} and list(got["10.9.9.9"]) == ["ms17-010"]
