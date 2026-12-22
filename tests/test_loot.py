from smap.core.models import Host, Service
from smap.discovery import loot, snmp


def test_classify_names_and_content():
    assert loot.classify_name("/hidden_text/secret.dic") == "wordlist"
    assert loot.classify_name("id_rsa") == "private key?"
    assert loot.classify_name("tom.zip") == "archive"
    assert loot.classify_name("index.php.bak") == "backup"
    assert loot.classify_name("management.log") == "log"
    assert loot.classify_name(".hannah") == "hidden"
    assert loot.classify_name("style.css") == "" and loot.classify_name("index.html") == ""
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n-----END OPENSSH PRIVATE KEY-----"
    assert loot.classify_content(key) == ["PRIVATE KEY"]
    import base64
    b64 = base64.b64encode(key.encode()).decode()
    assert "base64 blob decodes to a PRIVATE KEY" in loot.classify_content("secret:\n" + b64)
    assert "/etc/passwd contents" in loot.classify_content("root:x:0:0:root:/root:/bin/bash\nhannah:x:1000:1000::/home/hannah:/bin/bash")
    got = loot.classify_content("db_user = mantis\ndb_password = Tr3Pass!\n")
    assert any("credential-shaped" in g for g in got)


def test_users_from_text_robots_files_and_listings():
    text = "<!-- user: itsskv -->  contact bob.smith@corp.local  path /home/geisha/.ssh  <a class=\"Button\">User Guide</a> logged in as remm"
    assert loot.users_from_text(text) == {"itsskv", "bob.smith", "geisha", "remm"}
    assert loot.robots_files("User-agent: *\nDisallow: /secret.txt\nDisallow: /hidden_text/secret.dic\nDisallow: /admin/") == ["/secret.txt", "/hidden_text/secret.dic"]
    html = '<title>Index of /logs</title><a href="../">Parent Directory</a><a href="save.zip">save.zip</a><a href="management.log">management.log</a><a href="sub/">sub/</a>'
    assert loot.is_listing(html) and loot.listing_entries(html) == ["save.zip", "management.log", "sub/"]
    rows = loot._parse_list(["drwxr-xr-x    2 0 0 4096 Jul 29  2020 .hannah", "-rw-r--r--    1 0 0 1823 Jul 29  2020 id_rsa",
                             "02-25-19  09:15PM       <DIR>          inetpub", "02-02-19  11:18PM                 1024 .rnd"])
    assert [(n, d) for n, d, _ in rows] == [(".hannah", True), ("id_rsa", False), ("inetpub", True), (".rnd", False)] and rows[1][2] == 1823
    assert loot.smb_shares("Disk|ITDEPT|Dawn Share\nDisk|print$|Printer Drivers\nIPC|IPC$|IPC Service") == [("ITDEPT", "Dawn Share"), ("print$", "Printer Drivers")]


def test_http_loot_reads_robots_named_files_listings_and_comments():
    h = Host("10.0.0.1")
    s = Service(80, "tcp", "http", product="Apache httpd", host_ip="10.0.0.1")
    files = {"/secret.txt": (200, b"LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0KYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5Cg=="),
             "/logs/management.log": (200, b"cron: running /home/dawn/ITDEPT/product-control every minute")}
    get = lambda p: ({}, files.get(p, (404, b""))[1], files.get(p, (404, b""))[0])
    pages = {"/": "<html><!-- TODO: remove test login: itsskv / password before go-live --><body>hi</body>",
             "/logs/": '<title>Index of /logs</title><a href="management.log">management.log</a>'}
    loot.http_loot(h, s, get, pages, "User-agent: *\nDisallow: /secret.txt\n", "http://10.0.0.1:80")
    kinds = {r["where"]: r for r in h.loot}
    assert "base64 blob decodes to a PRIVATE KEY" in kinds["http://10.0.0.1:80/secret.txt"]["note"]
    assert kinds["http://10.0.0.1:80/logs/management.log"]["kind"] == "log"
    assert any(r["kind"] == "HTML comment" for r in h.loot)
    assert "dawn" in h.users and "itsskv" in h.users
    h.services.append(Service(22, "tcp", "ssh", host_ip="10.0.0.1"))
    assert "hydra -L users.txt -e nsr" in loot.hydra_line(h) and "ssh://10.0.0.1:22" in loot.hydra_line(h)


def test_snmp_notable_processes():
    procs = ["init", "sshd", "apache2 -k start", "clamav-milter --black-hole-mode", "RESET_PASSWD /home/john/RESET_PASSWD",
             "kworker/0:1", "snmpd -Lsd", "python3 /opt/app/run.py"]
    n = snmp.notable_processes(procs)
    assert "clamav-milter --black-hole-mode" in n and any("RESET_PASSWD" in x for x in n) and any("/opt/app" in x for x in n)
    assert not any(x.startswith(("init", "sshd", "kworker", "apache2")) for x in n)


def test_users_skip_mailing_lists_and_vendor_docs():
    text = ("Users Mailing List users@tomcat.apache.org dev@tomcat.apache.org "
            "noreply@corp.local  real one: jane.doe@corp.local  info@example.com")
    assert loot.users_from_text(text) == {"jane.doe"}


def test_comment_worth_keeps_secrets_drops_layout():
    assert loot.comment_worth("I think the database password is set to blank or password")
    assert loot.comment_worth("TODO: remove test login: itsskv / password before go-live")
    assert loot.comment_worth(" user: itsskv ")
    assert loot.comment_worth("flag is in /root")
    for noise in ("Login form", "Login", "username password prompts fields layout",
                  "login reset buttons layout", 'document.forms["loginForm"].elements["j_username"].focus()'):
        assert not loot.comment_worth(noise), noise


def test_snmp_brands_from_process_paths():
    procs = ["dcserverhttpd.exe -d C:/ManageEngine/DesktopCentral_Server/apache -f conf/httpd.conf",
             "java -jar /opt/elasticsearch/lib/elasticsearch-1.1.1.jar",
             "svchost.exe -k netsvcs", "w3wp.exe -ap \"DefaultAppPool\" C:\\Windows\\system32\\x",
             "wrapper.exe -s C:/Program Files/Java/jre7/bin/x"]
    b = snmp.brands_from_processes(procs)
    assert b[0] == "ManageEngine DesktopCentral" and "ManageEngine Desktop Central" in b
    assert "ManageEngine" in b and "Desktop Central" in b
    assert any(x.lower() == "elasticsearch" for x in b)
    assert not any("Windows" in x or "Program Files" in x or "Java" in x for x in b)


def test_mine_names_keeps_only_judged_products(monkeypatch):
    from smap.fingerprint import evidence
    from smap.core.models import Service
    monkeypatch.setattr(evidence, "_known_names", lambda: set())
    monkeypatch.setattr(evidence, "_exploit_titles_name", lambda n: n == "ManageEngine Desktop Central")
    monkeypatch.setattr("smap.intelligence.nvd.exact_match", lambda n, offline=False: False)
    svc = Service(host_ip="10.0.0.1", port=161, proto="udp", name="snmp", product="snmp")
    kept = evidence.mine_names(svc, ["ManageEngine Desktop Central", "ManageEngine", "Wrapper"], "SNMP process list")
    assert kept == ["ManageEngine Desktop Central"]
    assert svc.apps and svc.apps[0]["product"] == "ManageEngine Desktop Central" and svc.apps[0]["version"] == ""


def test_extrainfo_error_text_is_not_an_app():
    from smap.fingerprint import apps
    svc = Service(host_ip="10.0.0.1", port=3306, proto="tcp", name="mysql", product="MySQL",
                  extrainfo="blocked - too many connection errors")
    apps.from_extrainfo(svc)
    assert svc.apps == []
