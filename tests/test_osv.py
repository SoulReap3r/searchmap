"""Distro backports from the package revision (osv.py), with OSV's answers stubbed."""
from smap.core.models import Confidence, CveFinding, Service
from smap.intelligence import engine, osv

ANSWERS = {  # (ecosystem, version) -> CVEs OSV lists as affecting it
    ("Ubuntu:22.04:LTS", "1:8.9p1-3"): {"CVE-2024-6387", "CVE-2023-48795", "CVE-2016-20012"},
    ("Ubuntu:22.04:LTS", "1:8.9p1-3ubuntu0.10"): {"CVE-2016-20012"},
    ("Ubuntu:Pro:22.04:LTS", "1:8.9p1-3"): set(),
    ("Ubuntu:Pro:22.04:LTS", "1:8.9p1-3ubuntu0.10"): set(),
    ("Debian:11", "1:8.4p1-5"): {"CVE-2021-41617"},
    ("Debian:11", "1:8.4p1-5+deb11u3"): set(),
}


def ssh(version):
    return Service(host_ip="10.0.0.1", port=22, proto="tcp", name="ssh", product="OpenSSH", version=version)


def stub(monkeypatch):
    monkeypatch.setattr(osv, "MODE", "on")
    monkeypatch.setattr(osv, "_cves", lambda eco, name, ver, offline: ANSWERS.get((eco, ver)))


def test_package_reading():
    p = osv.package(ssh("8.9p1 Ubuntu 3ubuntu0.10"))
    assert (p["installed"], p["base"]) == ("1:8.9p1-3ubuntu0.10", "1:8.9p1-3")
    assert p["releases"] == [["Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS"]]
    d = osv.package(ssh("8.4p1 Debian 5+deb11u3"))
    assert (d["base"], d["releases"]) == ("1:8.4p1-5", [["Debian:11"]])
    assert osv.package(ssh("8.4p1 Debian 5")) is None          # the release's own build
    assert osv.package(ssh("8.9p1")) is None                    # no distro revision
    assert osv.package(ssh("5.9p1 Debian 5ubuntu1.10"))["releases"][0][0] == "Ubuntu:12.04:LTS"


def test_fixed_is_positive_evidence_only(monkeypatch):
    stub(monkeypatch)
    done, label = osv.fixed(ssh("8.9p1 Ubuntu 3ubuntu0.10"))
    assert done == {"CVE-2024-6387", "CVE-2023-48795"}         # listed before, gone now
    assert label == "Ubuntu:22.04:LTS openssh 1:8.9p1-3ubuntu0.10"
    assert osv.fixed(ssh("8.4p1 Debian 5+deb11u3"))[0] == {"CVE-2021-41617"}
    # no answer (offline, no data): nothing is called fixed
    monkeypatch.setattr(osv, "_cves", lambda *a: None)
    assert osv.fixed(ssh("8.9p1 Ubuntu 3ubuntu0.10")) == (set(), "")


def test_engine_drops_fixed_cves(monkeypatch):
    stub(monkeypatch)
    s = ssh("8.9p1 Ubuntu 3ubuntu0.10")
    s.findings = [CveFinding("CVE-2024-6387", confidence=Confidence.CONFIRMED),
                  CveFinding("CVE-2020-15778", confidence=Confidence.CONFIRMED),   # OSV never listed: stays
                  CveFinding("CVE-2023-48795", confidence=Confidence.CONFIRMED, component="Some App")]
    engine._distro_fixed(s, offline=True, include_not_applicable=False)
    assert [f.cve_id for f in s.findings] == ["CVE-2020-15778", "CVE-2023-48795"]
    assert any("CVE-2024-6387" in n and "package revision" in n for n in s.notes)
    s2 = ssh("8.9p1 Ubuntu 3ubuntu0.10")
    s2.findings = [CveFinding("CVE-2024-6387", confidence=Confidence.CONFIRMED)]
    engine._distro_fixed(s2, offline=True, include_not_applicable=True)
    assert s2.findings[0].confidence == Confidence.NOT_APPLICABLE and s2.findings[0].backport.startswith("fixed in")
