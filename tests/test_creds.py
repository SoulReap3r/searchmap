import json
import os

from smap.intelligence import creds


def test_defaults_known_products():
    assert "admin:admin" in creds.defaults_for("ManageEngine Applications Manager")
    assert "tomcat:tomcat" in creds.defaults_for("Apache Tomcat")
    assert "admin:admin" in creds.defaults_for("Jenkins")
    assert creds.defaults_for("nginx") == []        # no known web default
    assert creds.defaults_for("") == []


def test_defaults_specific_before_generic():
    # the AppManager-specific entry resolves even though "manageengine" also matches
    out = creds.defaults_for("ManageEngine Applications Manager")
    assert out and out[0] == "admin:admin"


def test_defaults_freeswitch_cluecon():
    # The EDB-47799 exploit path hinges on the shipped event-socket default,
    # so a FreeSWITCH banner must surface ClueCon inline.
    for banner in ("FreeSWITCH mod_sofia 1.10.1", "freeswitch"):
        assert ":ClueCon" in creds.defaults_for(banner), banner


def test_lookup_cmd():
    assert creds.lookup_cmd("Apache Tomcat") == 'searchmap creds "apache tomcat"'
    assert creds.lookup_cmd("FreeSWITCH mod_sofia 1.10.1") == "searchmap creds freeswitch"
    assert "searchmap creds" in creds.lookup_cmd("")


FEED_CSV = """productvendor,username,password
FreeSWITCH,<blank>,ClueCon
Redis (general),<blank>,<blank>
Apache,admin,jboss4
Apache Solr (web),solr,SolrRocks
ActiveMQ (general),admin,admin
Microsoft,sa,<blank>
Samba,Any,Any
"""


def _no_feed(tmp_path, monkeypatch):
    monkeypatch.setattr(creds.cache, "feed_path", lambda name: tmp_path / name)
    monkeypatch.setattr(creds, "CREDS_DB_GLOBS", ())
    monkeypatch.setattr(creds, "_ROWS", None)
    monkeypatch.setattr(creds, "_FEED", None)


def _with_feed(tmp_path, monkeypatch):
    (tmp_path / creds.FEED_FILE).write_text(FEED_CSV)
    _no_feed(tmp_path, monkeypatch)


def test_lookup_curated_wins_over_feed(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup("Apache Tomcat")[1] == "curated"


def test_lookup_falls_back_to_feed(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup("Redis key-value store") == ([":"], creds.FEED_SOURCE)
    # most specific vendor only: "Apache Solr" beats the umbrella "Apache"
    assert creds.lookup("Apache Solr") == (["solr:SolrRocks"], creds.FEED_SOURCE)
    assert creds.lookup("Apache ActiveMQ")[0] == ["admin:admin"]


def test_feed_skips_umbrella_vendors_and_partial_words(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup("Microsoft IIS httpd") == ([], "")
    assert creds.lookup("Apache httpd") == ([], "")
    assert creds.feed_defaults("Redistribution proxy") == []
    assert creds.lookup("Samba smbd") == ([], "")    # placeholder row, not a cred


def test_lookup_without_feed_is_curated_only(tmp_path, monkeypatch):
    _no_feed(tmp_path, monkeypatch)
    assert creds.lookup("Redis key-value store") == ([], "")


def test_curated_matches_whole_words_only():
    # nmap's guessed service name for FreeSWITCH WSS on 7443 is not Oracle
    assert creds.defaults_for("oracleas-https") == []
    assert "system:manager" in creds.defaults_for("oracle-tns")
    assert "sa:" in creds.defaults_for("ms-sql-s")
    assert creds.defaults_for("Splunkd httpd") == ["admin:changeme"]


def test_search_term_skips_umbrella_vendor(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup_cmd("Apache Solr") == 'searchmap creds "apache solr"'
    assert creds.lookup_cmd("Apache Struts 2") == "searchmap creds struts"


def test_falls_back_to_creds_cli_db(tmp_path, monkeypatch):
    # no searchmap feed, but the `creds` CLI's TinyDB is installed
    _no_feed(tmp_path, monkeypatch)
    db = tmp_path / "DefaultCreds_db.json"
    db.write_text(json.dumps({"_default": {
        "1": {"product": "productvendor", "username": "username", "password": "password"},
        "2": {"product": "couchdb", "username": "admin", "password": "password"}}}))
    monkeypatch.setattr(creds, "CREDS_DB_GLOBS", (str(db),))
    assert creds.feed_location() == str(db)
    assert creds.lookup("Apache CouchDB") == (["admin:password"], creds.FEED_SOURCE)


def test_search_curated_first_and_keeps_umbrella_vendors(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    rows = creds.search("apache")
    assert rows[0][0] == "curated"
    assert ("defaultcreds", "Apache", "admin:jboss4") in rows
    assert creds.search("freeswitch") == [("curated", "freeswitch", ":ClueCon"),
                                          ("defaultcreds", "FreeSWITCH", ":ClueCon")]


def test_export_writes_hydra_lists(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    out = creds.export(creds.search("tomcat"), "apache tomcat", str(tmp_path / "loot"))
    names = [os.path.basename(x) for x in out]
    assert names == ["apache-tomcat-userpass.txt", "apache-tomcat-users.txt", "apache-tomcat-passwords.txt"]
    pairs = open(out[0]).read().split()
    assert pairs[0] == "tomcat:tomcat" and len(pairs) == len(set(pairs))


def test_cli_creds_subcommand(tmp_path, monkeypatch, capsys):
    from smap import cli
    _with_feed(tmp_path, monkeypatch)
    assert cli.main(["creds", "solr", "-e", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "SolrRocks" in out and "solr-userpass.txt" in out
    assert cli.main(["creds", "nosuchproductxyz"]) == 1
