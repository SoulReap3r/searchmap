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
Microsoft,Administrator,<blank>
Samba,Any,Any
Apache Tomcat Host Manager (web),admin,tomcat
Apache Tomcat Host Manager (web),tomcat,tomcat
MySQL,superdba,admin
VNC,<blank>,password
VNC,<blank>,admin
Generic Router,<blank>,admin
LDAP Account Manager (web),lam,lam
"""


def _no_feed(tmp_path, monkeypatch):
    monkeypatch.setattr(creds.cache, "feed_path", lambda name: tmp_path / name)
    monkeypatch.setattr(creds, "CREDS_DB_GLOBS", ())
    monkeypatch.setattr(creds, "_ROWS", None)
    monkeypatch.setattr(creds, "_FEED", None)
    monkeypatch.setattr(creds, "_RANK", None)


def _with_feed(tmp_path, monkeypatch):
    (tmp_path / creds.FEED_FILE).write_text(FEED_CSV)
    _no_feed(tmp_path, monkeypatch)


def test_lookup_merges_curated_then_feed_extras(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    out, src = creds.lookup("MySQL")
    assert src == "curated+defaultcreds"
    assert out[:2] == creds.defaults_for("MySQL") and out[2:] == ["superdba:admin"]
    # curated-only when the feed adds nothing new
    assert creds.lookup("FreeSWITCH mod_sofia 1.10.1") == ([":ClueCon"], "curated")


def test_feed_vendor_that_extends_the_product_is_found(tmp_path, monkeypatch):
    # "Apache Tomcat Host Manager" is longer than nmap's "Apache Tomcat"; it
    # still belongs to it, via the curated key it extends. Dupes are not repeated.
    _with_feed(tmp_path, monkeypatch)
    out, src = creds.lookup("Apache Tomcat/Coyote JSP engine")
    assert src == "curated+defaultcreds" and "admin:tomcat" in out
    assert out.count("tomcat:tomcat") == 1


def test_lookup_falls_back_to_feed(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup("Redis key-value store") == ([":"], creds.FEED_SOURCE)
    # most specific vendor only: "Apache Solr" beats the umbrella "Apache"
    assert creds.lookup("Apache Solr") == (["solr:SolrRocks"], creds.FEED_SOURCE)
    assert creds.lookup("Apache ActiveMQ")[0] == ["admin:admin"]


def test_umbrella_vendors_only_as_generic_last_resort(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    out, src = creds.lookup("Microsoft IIS httpd")
    assert src == creds.GENERIC_SOURCE and set(out) == {"sa:", "Administrator:"}
    assert creds.lookup("Apache httpd") == (["admin:jboss4"], creds.GENERIC_SOURCE)
    assert creds.lookup("vnc")[1] == creds.GENERIC_SOURCE
    # never mixed in when something specific matched
    assert "admin:jboss4" not in creds.lookup("Apache Solr")[0]
    assert "admin:jboss4" not in creds.lookup("Apache Tomcat")[0]


def test_feed_skips_partial_words_and_placeholders(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.feed_defaults("Redistribution proxy") == []
    assert "Any:Any" not in creds.feed_defaults("Samba smbd")    # placeholder row, not a cred
    for ftp in ("vsftpd", "ProFTPD", "Microsoft ftpd", "Pure-FTPd"):
        assert creds.lookup(ftp)[0][0] == "anonymous:", ftp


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
    # Struts has no creds of its own; the port shows the Apache rows, so the hint does too
    assert creds.lookup_cmd("Apache Struts 2") == "searchmap creds apache"
    assert creds.lookup_cmd("Werkzeug httpd") == "searchmap creds werkzeug"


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


def test_bare_service_name_must_match_exactly(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup("ftp", exact=True)[0][:1] == ["anonymous:"]
    assert creds.lookup("ftp-proxy", exact=True) == ([], "")      # nmap's port guess for 8021
    assert creds.lookup("microsoft-ds", exact=True) == ([":", "guest:"], "curated")
    assert creds.lookup("Windows Server 2016 Standard 14393 microsoft-ds")[0] == [":", "guest:"]
    assert "system:manager" in creds.lookup("oracle-tns", exact=True)[0]
    assert creds.lookup("vnc", exact=True)[1] == creds.GENERIC_SOURCE


def test_no_generic_creds_on_windows_plumbing(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    for prod in ("Microsoft Windows RPC", "Microsoft Windows Kerberos", "Simple DNS Plus"):
        assert creds.lookup(prod) == ([], ""), prod
    assert creds.lookup("Microsoft Windows Active Directory LDAP") == ([":"], "curated")
    # a one-word key does not drag in longer, unrelated product names
    assert creds.lookup("Microsoft Terminal Services")[1] == creds.GENERIC_SOURCE


def test_no_creds_reason_says_it_was_checked(tmp_path, monkeypatch):
    _no_feed(tmp_path, monkeypatch)
    assert "update-db" in creds.no_creds_reason("OpenSSH")
    _with_feed(tmp_path, monkeypatch)
    assert creds.no_creds_reason("OpenSSH") == "none known · checked curated + DefaultCreds"
    assert creds.no_creds_reason("Microsoft Windows RPC").startswith("n/a")


def test_for_service_uses_apps_found_on_the_port(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    # Jenkins only known from its X-Jenkins header, Jetty in the banner
    out, src = creds.for_service("Jetty", "http", ("jenkins", "hudson"))
    assert out[:2] == ["admin:admin", "admin:password"] and src == "curated"
    # HP Power Manager only known from the page title (Kevin)
    assert creds.for_service("GoAhead WebServer", "http", ("HP Power Manager",))[0] == ["admin:admin"]
    # a page title that names nothing adds nothing
    assert creds.for_service("nginx", "http", ("Access The Event",)) == ([], "")


def test_for_service_adds_protocol_defaults_from_the_service_name(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.for_service("zFTPServer", "ftp")[0][0] == "anonymous:"
    assert creds.for_service("zFTPServer", "ftp-proxy") == ([], "")


def test_for_service_generic_only_when_nothing_specific(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.for_service("Apache httpd", "http") == (["admin:jboss4"], creds.GENERIC_SOURCE)
    assert creds.for_service("Apache httpd", "http", ("Drupal",)) == (["admin:admin"], "curated")


def test_oracle_db_creds_stay_on_the_database():
    assert "scott:tiger" in creds.defaults_for("Oracle TNS listener")
    assert "scott:tiger" in creds.defaults_for("Oracle Database Server")
    assert "scott:tiger" not in creds.defaults_for("Oracle GlassFish")
    assert "scott:tiger" not in creds.defaults_for("Oracle WebLogic Server")
    assert creds.defaults_for("Oracle GlassFish")[0] == "admin:"


def test_jenkins_page_title_names_the_app():
    from smap.fingerprint.apps import title_candidates
    assert ("Jenkins", "") in title_candidates("Dashboard [Jenkins]")
    assert ("Jenkins", "") in title_candidates("Sign in [Jenkins]")


def test_anonymous_bind_on_every_ldap_port():
    for name in ("ldap", "ldapssl", "globalcatLDAP", "globalcatLDAPssl"):
        assert creds.for_service("", name)[0] == [":"], name


def test_hint_points_at_the_app_that_has_creds(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    subj = creds.hint_subject("Apache httpd", "http", ("ManageEngine Desktop Central",))
    assert creds.lookup_cmd(subj) == "searchmap creds manageengine"
    assert creds.hint_subject("Apache httpd", "http", ("Access The Event",)) == "Apache httpd"


UDP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="udp" portid="69"><state state="open|filtered" reason="no-response"/><service name="tftp" method="table" conf="3"/></port>
<port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/><service name="snmp" method="table" conf="3"/></port>
<port protocol="udp" portid="123"><state state="closed" reason="port-unreach"/><service name="ntp" method="table" conf="3"/></port>
</ports></host></nmaprun>"""


def test_open_filtered_snmp_is_kept_as_unconfirmed(tmp_path):
    from smap.discovery import nmap
    from smap.intelligence import engine
    from smap.protocols import registry
    f = tmp_path / "udp.xml"
    f.write_text(UDP_XML)
    svcs = nmap.ingest(str(f))[0].services
    assert [(s.port, s.state) for s in svcs] == [(161, "open|filtered")]   # tftp/ntp still dropped
    snmp = svcs[0]
    assert "not confirmed" in snmp.notes[0]
    engine.enrich_service(snmp, offline=True)
    assert snmp.default_creds == [":public", ":private"]
    assert any("onesixtyone" in st.command for st in registry.build_steps(snmp))


def test_hint_for_generic_creds_names_the_vendor(tmp_path, monkeypatch):
    _with_feed(tmp_path, monkeypatch)
    assert creds.lookup_cmd("Apache httpd") == "searchmap creds apache"
    assert creds.lookup_cmd("nginx") == "searchmap creds nginx"


def test_feed_tables_are_safe_to_load_from_many_threads(tmp_path, monkeypatch):
    # correlation runs services in threads; a half-built table read as "no creds"
    import threading
    _with_feed(tmp_path, monkeypatch)
    results, start = [], threading.Barrier(16)
    def go():
        start.wait()
        results.append(creds.lookup("Microsoft IIS httpd"))
    ts_ = [threading.Thread(target=go) for _ in range(16)]
    for t_ in ts_:
        t_.start()
    for t_ in ts_:
        t_.join()
    assert len({tuple(r[0]) for r in results}) == 1 and results[0][0]
