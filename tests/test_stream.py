"""A live scan prints each host as soon as it is analysed: the banner once,
then one section per host in the order hosts finish, then the attack
surface over all of them. --xml and single-pass runs keep scan order."""
import io
import re
import threading
import time
from types import SimpleNamespace

from rich.console import Console

from smap import cli
from smap.core.models import Host, ScanResult, Service
from smap.discovery import nmap
from smap.policies.exam import Policy
from smap.reporting import terminal


def _args(**kw):
    a = dict(workers=4, no_udp=True, no_fp=True, xml="saved.xml", offline=True, verbose=False, nxc=None,
             apps=[], overrides=[], show_all=False, deep_enum=False, profile="exam", creds_test=False)
    a.update(kw)
    return SimpleNamespace(**a)


def _run(monkeypatch, delays, ordered, fail=()):
    """Feed hosts through _Run with a stand-in analysis that takes *delays*
    seconds per host; returns the printed text and the run."""
    def fake(h, run):
        time.sleep(delays[h.ip])
        if h.ip in fail:
            raise RuntimeError("boom")
    monkeypatch.setattr(cli, "_analyse_host", fake)
    buf = io.StringIO()
    c = Console(file=buf, width=120, no_color=True, highlight=False)
    result = ScanResult(profile="exam", tool_version="3.0.0")
    run = cli._Run(_args(), Policy("exam"), result, c, terminal)
    run.ordered = ordered
    for ip in delays:
        run.submit(Host(ip, services=[Service(80, "tcp", "http", host_ip=ip)]))
    run.wait()
    run.finish()
    return buf.getvalue(), run


def _order(out):
    return re.findall(r"─ (10\.0\.0\.\d) ─", out)


def test_live_scan_prints_hosts_in_the_order_they_finish(monkeypatch):
    out, _ = _run(monkeypatch, {"10.0.0.1": 0.4, "10.0.0.2": 0.0}, ordered=False)
    assert _order(out) == ["10.0.0.2", "10.0.0.1"]
    assert out.count(" searchmap ") == 1                     # banner once, before the first host
    assert out.index(" searchmap ") < out.index("10.0.0.2")
    assert out.index("ATTACK SURFACE") > out.index("10.0.0.1")


def test_saved_scan_keeps_scan_order(monkeypatch):
    out, _ = _run(monkeypatch, {"10.0.0.1": 0.4, "10.0.0.2": 0.0}, ordered=True)
    assert _order(out) == ["10.0.0.1", "10.0.0.2"]


def test_a_host_that_fails_analysis_does_not_stop_the_others(monkeypatch):
    out, run = _run(monkeypatch, {"10.0.0.1": 0.0, "10.0.0.2": 0.1}, ordered=False, fail={"10.0.0.1"})
    assert run.failed == ["10.0.0.1"]
    assert _order(out) == ["10.0.0.2"]
    assert "ATTACK SURFACE" in out


def test_overrides_applied_per_host_report_misses_once():
    hits: set = set()
    a = [Service(4506, "tcp", "", host_ip="10.0.0.1")]
    b = [Service(80, "tcp", "http", host_ip="10.0.0.2")]
    sets = ["4506=SaltStack Salt 3000.1", "10.0.0.9:22=OpenSSH 7.2", "nonsense"]
    log = cli.apply_overrides(a, sets, hits=hits) + cli.apply_overrides(b, sets, hits=hits)
    assert not any("no open port" in l or "ignored" in l for l in log)   # not one warning per host
    assert a[0].product == "SaltStack Salt" and a[0].version == "3000.1"
    left = cli.apply_overrides([], [ov for ov in sets if ov not in hits])
    assert len(left) == 2 and "no open port 22" in left[0] and "ignored" in left[1]


def _fake_nmap(calls, slow_ip):
    """Stand-in for subprocess.run: writes the XML nmap would have written."""
    def run(cmd, **kw):
        out = cmd[cmd.index("-oX") + 1]
        ips = [c for c in cmd if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", c)]
        calls.append(cmd)
        if "-sV" in cmd and ips[-1] == slow_ip:
            time.sleep(0.3)
        port = '' if "-sn" in cmd else (
            '<ports><port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http" product="Apache httpd" version="2.4.49"/></port></ports>')
        hosts = "".join(f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>{port}</host>'
                        for ip in ips)
        open(out, "w").write(f"<nmaprun>{hosts}</nmaprun>")
        return SimpleNamespace(returncode=0)
    return run


def test_two_phase_hands_over_each_host_when_its_version_scan_ends(monkeypatch, tmp_path):
    calls, got = [], []
    lock = threading.Lock()
    monkeypatch.setattr(nmap.subprocess, "run", _fake_nmap(calls, slow_ip="10.0.0.1"))

    def on_host(ip, path):
        with lock:
            got.append((ip, [h.ip for h in nmap.ingest(path)], [s.port for h in nmap.ingest(path) for s in h.services]))
    merged = str(tmp_path / "all.xml")
    nmap.run_two_phase(["10.0.0.1", "10.0.0.2"], merged, on_host=on_host)
    assert [g[0] for g in got] == ["10.0.0.2", "10.0.0.1"]        # the fast host first
    assert got[0][1:] == (["10.0.0.2"], [80])
    assert {h.ip for h in nmap.ingest(merged)} == {"10.0.0.1", "10.0.0.2"}   # merged XML still whole


def test_two_phase_survives_a_failing_handover(monkeypatch, tmp_path):
    monkeypatch.setattr(nmap.subprocess, "run", _fake_nmap([], slow_ip=""))
    notes = []

    def bad(ip, path):
        raise ValueError("nope")
    merged = str(tmp_path / "all.xml")
    nmap.run_two_phase(["10.0.0.1"], merged, on_host=bad, note=notes.append)
    assert any("could not hand over" in n for n in notes)
    assert [h.ip for h in nmap.ingest(merged)] == ["10.0.0.1"]


def test_a_version_scan_cut_short_is_not_handed_over(monkeypatch, tmp_path):
    good = _fake_nmap([], slow_ip="")

    def run(cmd, **kw):
        r = good(cmd, **kw)
        if "-sV" in cmd:                       # killed mid-scan: no closing tag
            out = cmd[cmd.index("-oX") + 1]
            open(out, "w").write(open(out).read().replace("</nmaprun>", ""))
        return r
    monkeypatch.setattr(nmap.subprocess, "run", run)
    got, notes = [], []
    nmap.run_two_phase(["10.0.0.1"], str(tmp_path / "all.xml"), on_host=lambda ip, p: got.append(ip),
                       note=notes.append)
    assert got == []
    assert any("stopped" in n and "left out" in n for n in notes)
