"""Grype as an offline CVE source, with its output stubbed."""
from smap.core.models import Confidence, Service
from smap.intelligence import engine, grype

MATCH = {"vulnerability": {"id": "CVE-2018-9276", "severity": "High", "description": "PRTG before 18.2.39 OS command injection",
                           "cvss": [{"version": "2.0", "metrics": {"baseScore": 9.0}, "vector": "AV:N/AC:L/Au:S/C:C/I:C/A:C"},
                                    {"version": "3.1", "metrics": {"baseScore": 7.2}, "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
                           "knownExploited": [{"cve": "CVE-2018-9276", "dateAdded": "2025-02-04"}],
                           "cwes": ["CWE-78"], "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2018-9276"],
                           "fix": {"versions": ["18.2.39"], "state": "fixed"}},
         "matchDetails": [{"found": {"versionConstraint": "< 18.2.39||> 19.3.52, < 21.2.68 (unknown)"}}]}
GHSA = {"vulnerability": {"id": "GHSA-xxxx", "severity": "Low"}, "matchDetails": []}


def on(monkeypatch, rows):
    monkeypatch.setattr(grype, "MODE", "on")
    monkeypatch.setattr(grype, "available", lambda: True)
    monkeypatch.setattr(grype, "matches", lambda cpe, name="", version="": rows)


def test_constraint_reading():
    c = "< 18.2.39||> 19.3.52, < 21.2.68 (unknown)"
    assert grype.holding(c, "18.1.37.13946") == (True, False)     # in the open-ended alternative: likely
    assert grype.holding(c, "20.1.1") == (True, True)             # in the closed one: confirmed
    assert grype.holding(c, "21.3") == (False, False)
    assert grype.holding("= 1.2.3", "1.2.3") == (True, True)
    assert grype.holding("< 9.4.57", "9.4.18.v20190429") == (True, False)


def test_findings_carry_grypes_record(monkeypatch):
    on(monkeypatch, [MATCH, GHSA])
    out = grype.findings("cpe:2.3:a:paessler:prtg_network_monitor:18.1.37:*:*:*:*:*:*:*", "prtg", "18.1.37", exclude=set())
    assert [f.cve_id for f in out] == ["CVE-2018-9276"]           # a GHSA id without a CVE is not a finding
    f = out[0]
    assert f.confidence == Confidence.PROBABLE                      # 18.1.37 sits in the open-ended alternative
    assert (f.cvss_score, f.cvss_version) == (7.2, "3.1") and f.kev and f.cwe == ["CWE-78"] and f.source == "Grype"
    assert "fixed in 18.2.39" in f.evidence[0]
    assert grype.findings("x", "prtg", "18.1.37", exclude={"CVE-2018-9276"}) == []


def test_fill_mode_only_answers_where_nvd_had_nothing(monkeypatch):
    from smap.intelligence import nvd
    from smap.core.cpe import CPE
    on(monkeypatch, [MATCH])
    monkeypatch.setattr(grype, "MODE", "fill")
    monkeypatch.setattr(engine.exploitdb, "available", lambda: False)
    other = {"id": "CVE-2000-0001", "descriptions": [{"lang": "en", "value": "x"}],
             "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                 {"vulnerable": True, "criteria": "cpe:2.3:a:paessler:prtg_network_monitor:*:*:*:*:*:*:*:*",
                  "versionEndExcluding": "99"}]}]}]}
    monkeypatch.setattr(nvd, "fetch_cves", lambda cpe, offline=False, **kw: [other])   # NVD answered
    found, _ = engine.discover_cves("prtg network monitor", "18.1.37.13946", offline=True,
                                    resolved=CPE("a", "paessler", "prtg_network_monitor", "*"))
    assert [f.cve_id for f in found] == ["CVE-2000-0001"]                           # Grype not consulted
    monkeypatch.setattr(nvd, "fetch_cves", lambda cpe, offline=False, **kw: [])        # NVD had nothing
    found, _ = engine.discover_cves("prtg network monitor", "18.1.37.13946", offline=True,
                                    resolved=CPE("a", "paessler", "prtg_network_monitor", "*"))
    assert [f.cve_id for f in found] == ["CVE-2018-9276"]


def test_engine_adds_what_nvd_did_not_return(monkeypatch):
    from smap.intelligence import nvd
    from smap.core.cpe import CPE
    on(monkeypatch, [MATCH])
    monkeypatch.setattr(nvd, "fetch_cves", lambda cpe, offline=False, **kw: [])    # NVD's route returns nothing
    monkeypatch.setattr(engine.exploitdb, "available", lambda: False)
    found, _ = engine.discover_cves("prtg network monitor", "18.1.37.13946", offline=True,
                                    resolved=CPE("a", "paessler", "prtg_network_monitor", "*"))
    assert [f.cve_id for f in found] == ["CVE-2018-9276"]
    # no version: Grype is not asked (every CVE of the product would match)
    found, _ = engine.discover_cves("prtg network monitor", "", offline=True,
                                    resolved=CPE("a", "paessler", "prtg_network_monitor", "*"))
    assert found == []


def test_off_and_unavailable_change_nothing(monkeypatch):
    monkeypatch.setattr(grype, "MODE", "off")
    assert grype.findings("x", "p", "1", exclude=set()) == []
    monkeypatch.setattr(grype, "MODE", "on")
    monkeypatch.setattr(grype, "status", lambda: {"binary": "", "db": False, "built": "", "schema": ""})
    assert not grype.available() and grype.matches("x") == []
