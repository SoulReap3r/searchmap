import sys, pathlib
# make the repo root importable so `import smap...` works without install
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pytest


@pytest.fixture(autouse=True)
def _no_vulncheck(monkeypatch):
    """Tests do not depend on the VulnCheck index a token may have put on disk."""
    from smap.intelligence import vulncheck
    monkeypatch.setattr(vulncheck, "MODE", "off")


@pytest.fixture(autouse=True)
def _no_wappalyzer(monkeypatch):
    """Nor on the Wappalyzer database a scan may have downloaded."""
    from smap.fingerprint import wappalyzer
    monkeypatch.setattr(wappalyzer, "MODE", "off")


@pytest.fixture(autouse=True)
def _no_osv(monkeypatch):
    """Nor on OSV.dev answers (network, cache)."""
    from smap.intelligence import osv
    monkeypatch.setattr(osv, "MODE", "off")


@pytest.fixture(autouse=True)
def _no_grype(monkeypatch):
    """Nor on a Grype binary and database the box may have."""
    from smap.intelligence import grype
    monkeypatch.setattr(grype, "MODE", "off")
