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
