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
    assert creds.lookup_cmd("Apache Tomcat") == 'creds search "apache tomcat"'
    assert creds.lookup_cmd("FreeSWITCH mod_sofia 1.10.1") == "creds search freeswitch"
    assert "creds search" in creds.lookup_cmd("")


FEED_CSV = """productvendor,username,password
FreeSWITCH,<blank>,ClueCon
Redis (general),<blank>,<blank>
Apache,admin,jboss4
Apache Solr (web),solr,SolrRocks
ActiveMQ (general),admin,admin
Microsoft,sa,<blank>
Samba,Any,Any
"""


def _with_feed(tmp_path, monkeypatch):
    (tmp_path / creds.FEED_FILE).write_text(FEED_CSV)
    monkeypatch.setattr(creds.cache, "feed_path", lambda name: tmp_path / name)
    monkeypatch.setattr(creds, "_FEED", None)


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
    monkeypatch.setattr(creds.cache, "feed_path", lambda name: tmp_path / name)
    monkeypatch.setattr(creds, "_FEED", None)
    assert creds.lookup("Redis key-value store") == ([], "")


def test_curated_matches_whole_words_only():
    # nmap's guessed service name for FreeSWITCH WSS on 7443 is not Oracle
    assert creds.defaults_for("oracleas-https") == []
    assert "system:manager" in creds.defaults_for("oracle-tns")
    assert "sa:" in creds.defaults_for("ms-sql-s")
    assert creds.defaults_for("Splunkd httpd") == ["admin:changeme"]


def test_search_term_skips_umbrella_vendor(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup_cmd("Apache Solr") == 'creds search "apache solr"'
    assert creds.lookup_cmd("Apache Struts 2") == "creds search struts"
