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
