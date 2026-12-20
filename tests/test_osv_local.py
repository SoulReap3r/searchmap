"""The distro tracker read from Grype's database (osv.py local source), on a
miniature copy of its schema."""
import json
import sqlite3

from smap.core.models import Service
from smap.intelligence import osv


def test_dpkg_compare():
    c = osv.dpkg_cmp
    assert c("1:8.9p1-3ubuntu0.4", "1:8.9p1-3ubuntu0.10") < 0
    assert c("1:8.9p1-3ubuntu0.10", "1:8.9p1-3ubuntu0.10") == 0
    assert c("1:8.9p1-3", "1:8.9p1-3ubuntu0.1") < 0
    assert c("2.4.52-1ubuntu4.16", "2.4.52-1ubuntu4.9") > 0
    assert c("2.4.7-1ubuntu4.22+esm10", "2.4.7-1ubuntu4.22") > 0
    assert c("1.0~rc1", "1.0") < 0                       # ~ sorts first
    assert c("1:1.0", "2.0") > 0                          # epoch wins
    assert c("7.4p1-10+deb9u6", "7.4p1-10+deb9u1") > 0


def mini_db(path):
    con = sqlite3.connect(path)
    con.executescript("""
    create table operating_systems(id integer primary key, name text, release_id text, major_version text, minor_version text, label_version text, codename text, channel text);
    create table packages(id integer primary key, ecosystem text, name text);
    create table vulnerability_handles(id integer primary key, name text, status text);
    create table blobs(id integer primary key, value text);
    create table affected_package_handles(id integer primary key, vulnerability_id integer, operating_system_id integer, package_id integer, blob_id integer);
    create table unaffected_package_handles(id integer primary key, vulnerability_id integer, operating_system_id integer, package_id integer, blob_id integer);
    insert into operating_systems values (1,'ubuntu','ubuntu','22','4',null,'jammy',null), (2,'ubuntu','ubuntu','22','4',null,'jammy','esm'), (3,'debian','debian','11',null,null,'bullseye',null);
    insert into packages values (1,'deb','openssh'), (2,'deb','apache2');
    insert into vulnerability_handles values (1,'CVE-2024-6387','active'), (2,'CVE-2016-20012','active'), (3,'CVE-2023-48795','active'), (4,'CVE-2009-3560','active'), (5,'CVE-2026-1','active');
    """)
    blobs = [json.dumps({"ranges": [{"version": {"type": "dpkg", "constraint": "< 1:8.9p1-3ubuntu0.10"}, "fix": {"state": "fixed", "version": "1:8.9p1-3ubuntu0.10"}}]}),
             json.dumps({"ranges": [{"version": {"type": "dpkg"}, "fix": {"state": "wont-fix"}}]}),
             json.dumps({"ranges": [{"version": {"type": "dpkg", "constraint": "< 1:8.9p1-3ubuntu0.6"}, "fix": {"state": "fixed"}}]}),
             json.dumps({"ranges": [{"version": {"type": "dpkg"}, "fix": {"state": "not-affected"}}]}),
             json.dumps({"ranges": [{"version": {"type": "dpkg", "constraint": "< 1:8.9p1-3ubuntu0.13+esm1"}, "fix": {"state": "fixed"}}]})]
    for i, b in enumerate(blobs, 1):
        con.execute("insert into blobs values (?,?)", (i, b))
    con.executemany("insert into affected_package_handles values (?,?,?,?,?)",
                    [(1, 1, 1, 1, 1), (2, 2, 1, 1, 2), (3, 3, 1, 1, 3), (4, 5, 2, 1, 5)])   # esm row for 2026-1
    con.executemany("insert into unaffected_package_handles values (?,?,?,?,?)", [(1, 4, 1, 2, 4)])
    con.commit(); con.close()


def test_local_affecting_sets_and_fixed(tmp_path, monkeypatch):
    db = tmp_path / "v.db"; mini_db(str(db))
    monkeypatch.setattr(osv, "_db_path", lambda: str(db))
    monkeypatch.setattr(osv, "MODE", "on")
    # the release's first package: everything listed affects it
    assert osv._local_cves("Ubuntu:22.04:LTS", "openssh", "1:8.9p1-3") == {"CVE-2024-6387", "CVE-2016-20012", "CVE-2023-48795"}
    # the installed revision: the two fixed below it are gone, won't-fix stays
    assert osv._local_cves("Ubuntu:22.04:LTS", "openssh", "1:8.9p1-3ubuntu0.10") == {"CVE-2016-20012"}
    # Pro reaches the esm channel rows too
    assert "CVE-2026-1" in osv._local_cves("Ubuntu:Pro:22.04:LTS", "openssh", "1:8.9p1-3")
    assert osv._local_cves("Ubuntu:24.04:LTS", "openssh", "1:9.6p1-3") == set()       # release unknown to the db
    s = Service(22, "tcp", "ssh", product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.10", host_ip="10.0.0.1")
    done, label = osv.fixed(s, offline=True)
    assert done == {"CVE-2024-6387", "CVE-2023-48795"} and "openssh" in label


def test_not_affected_needs_release_and_distro_package(tmp_path, monkeypatch):
    db = tmp_path / "v.db"; mini_db(str(db))
    monkeypatch.setattr(osv, "_db_path", lambda: str(db))
    monkeypatch.setattr(osv, "MODE", "on")
    s = Service(80, "tcp", "http", product="Apache httpd", version="2.4.52", extrainfo="(Ubuntu)", host_ip="10.0.0.1")
    assert osv.not_affected(s) == (set(), "")                     # no release read from the host
    s.distro_family, s.distro_releases = "ubuntu", ["22.04"]
    never, label = osv.not_affected(s)
    assert never == {"CVE-2009-3560"} and label.startswith("Ubuntu 22.04 apache2")
    s2 = Service(80, "tcp", "http", product="Apache httpd", version="2.4.52", host_ip="10.0.0.1")  # not the distro's build
    s2.distro_family, s2.distro_releases = "ubuntu", ["22.04"]
    assert osv.not_affected(s2) == (set(), "")
