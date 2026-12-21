"""Batch 11 hold-out (built 2026-12-21): 16 boxes with a known CVE/EDB/default-cred foothold plus 4 CONTROL boxes whose way in is neither, transcribed from public write-ups (0xdf.gitlab.io where it exists; the Proving Grounds / VulnHub boxes come from the write-ups cited above each entry). Built blind: no searchmap run, no engine data read, nothing under smap/ opened. Same shape as corpus_b9/b10: (name, expected ids or None, [services], {"version", "creds", "visible"}); "visible" = where the vulnerable product+version (or cred) first becomes readable to an unauthenticated scan, judged from the write-up alone (banner / page / brute / manual). pages={} holds only what the write-up shows an unauthenticated browser/curl seeing without a wordlist (/, redirect target, robots.txt and its dirs, nav-linked pages, linked vhosts); wordlist-only paths and fuzzed vhosts are left out on purpose. Lines marked "reconstructed" carry text the write-up only showed as a screenshot or described in prose; everything else is quoted."""
S = lambda port, name, product="", version="", **kw: dict(port=port, name=name, product=product, version=version, **kw)

BOXES_B11 = [
    # https://0bfxgh0st.github.io/vulnhub/noontide  (VulnHub / PG Play Sunset: Noontide; -sV lines from this write-up, the j-info write-up below shows the same three lines and the backdoor shell)
    # https://j-info.github.io/ctfsite/walkthroughs/2022-06-20-SunsetNoontide.html
    ("B11 noontide: Debian box with nothing but UnrealIRCd on 6667/6697/8067 (nmap names the product, no version; Service Info Host irc.foonet.com); the 3.2.8.1 backdoor (AB; command) gives a shell as server", ["CVE-2010-2075"],
     [S(6667, "irc", "UnrealIRCd"),
      S(6697, "irc", "UnrealIRCd"),
      S(8067, "irc", "UnrealIRCd")],
     {"version": [(6667, "unrealircd", "")], "visible": "banner"}),

    # https://jasons-organization-25.gitbook.io/security-stuff/writeups/proving-ground-practice/linux/clue  (PG Practice Clue; -sCV lines from this write-up)
    # https://4ykh4ncyb3r.github.io/posts/clue  (confirms the Cassandra Web 0.5.0 file-read exploit and the FreeSWITCH event-socket password it reads)
    ("B11 clue: Debian with Apache 403 on 80, Samba 4.9.5, a Thin-served 'Cassandra Web' UI on 3000 and FreeSWITCH mod_event_socket on 8021; Cassandra Web 0.5.0 directory traversal reads /etc/freeswitch/autoload_configs/event_socket.conf.xml for the ESL password, FreeSWITCH then runs system commands", ["EDB-49362"],
     [S(22, "ssh", "OpenSSH", "7.9p1 Debian 10+deb10u2", extrainfo="protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.38",
        scripts={"http-title": "403 Forbidden",
                 "http-server-header": "Apache/2.4.38 (Debian)"},
        pages={"/": {"status": 403, "headers": {"Server": "Apache/2.4.38 (Debian)", "Content-Type": "text/html; charset=iso-8859-1"},
                     "body": "<title>403 Forbidden</title>\nForbidden\nYou don't have permission to access this resource."}}),  # reconstructed: write-up only says the web server is forbidden
      S(139, "netbios-ssn", "Samba smbd", "3.X - 4.X", extrainfo="workgroup: WORKGROUP"),
      S(445, "netbios-ssn", "Samba smbd", "4.9.5-Debian", extrainfo="workgroup: WORKGROUP"),
      S(3000, "http", "Thin httpd",
        scripts={"http-server-header": "thin",
                 "http-title": "Cassandra Web"},
        pages={"/": {"status": 200, "headers": {"Server": "thin", "Content-Type": "text/html;charset=utf-8"},
                     "body": "<title>Cassandra Web</title>\nCassandra Web\nKeyspaces\nsystem\nsystem_auth\nsystem_schema"}}),  # reconstructed: the write-ups show the UI as a screenshot
      S(8021, "freeswitch-event", "FreeSWITCH mod_event_socket")],
     {"version": [(3000, "cassandra web", "0.5.0"), (8021, "freeswitch", "")], "visible": "banner"}),

    # https://sec-fortress.github.io/posts/pg/posts/Hub.html  (PG Practice Hub; -sCV lines from this write-up; the FuguHub 8.4 version string is only on the About page after the first visitor sets the admin password)
    ("B11 hub: Debian with nginx 403 on 80 and a Barracuda Embedded Web Server on 8082 / 9999 whose TLS cert is issued to FuguHub (Real Time Logic); FuguHub 8.4 lets the first visitor create the admin account and then runs uploaded Lua (.lsp) via the WebDAV file server", ["CVE-2023-24078"],
     [S(22, "ssh", "OpenSSH", "8.4p1 Debian 5+deb11u1", extrainfo="protocol 2.0"),
      S(80, "http", "nginx", "1.18.0",
        scripts={"http-server-header": "nginx/1.18.0",
                 "http-methods": "Supported Methods: GET HEAD POST",
                 "http-title": "403 Forbidden"},
        pages={"/": {"status": 403, "headers": {"Server": "nginx/1.18.0", "Content-Type": "text/html"},
                     "body": "<title>403 Forbidden</title>\n403 Forbidden\nnginx/1.18.0"}}),  # reconstructed: write-up only says 403 Forbidden from nginx
      S(8082, "http", "Barracuda Embedded Web Server",
        scripts={"http-server-header": "BarracudaServer.com (Posix)",
                 "http-methods": "Supported Methods: OPTIONS GET HEAD PROPFIND PATCH POST PUT COPY DELETE MOVE MKCOL PROPPATCH LOCK UNLOCK\nPotentially risky methods: PROPFIND PATCH PUT COPY DELETE MOVE MKCOL PROPPATCH LOCK UNLOCK",
                 "http-webdav-scan": "WebDAV type: Unknown\nServer Date: Wed, 28 Feb 2024 05:35:21 GMT\nAllowed Methods: OPTIONS, GET, HEAD, PROPFIND, PATCH, POST, PUT, COPY, DELETE, MOVE, MKCOL, PROPFIND, PROPPATCH, LOCK, UNLOCK\nServer Type: BarracudaServer.com (Posix)",
                 "http-favicon": "Unknown favicon MD5: FDF624762222B41E2767954032B6F1FF",
                 "http-title": "Home"},
        pages={"/": {"status": 200, "headers": {"Server": "BarracudaServer.com (Posix)", "Content-Type": "text/html"},
                     "body": "<title>Home</title>\nFuguHub\nSet Administrator Password\nYou must set an administrator password before using FuguHub"}}),  # reconstructed: write-up says the page asks you to set an administrator password first
      S(9999, "ssl/http", "Barracuda Embedded Web Server",
        scripts={"http-webdav-scan": "WebDAV type: Unknown\nServer Date: Wed, 28 Feb 2024 05:35:22 GMT\nAllowed Methods: OPTIONS, GET, HEAD, PROPFIND, PATCH, POST, PUT, COPY, DELETE, MOVE, MKCOL, PROPFIND, PROPPATCH, LOCK, UNLOCK\nServer Type: BarracudaServer.com (Posix)",
                 "http-server-header": "BarracudaServer.com (Posix)",
                 "http-favicon": "Unknown favicon MD5: FDF624762222B41E2767954032B6F1FF",
                 "http-methods": "Supported Methods: OPTIONS GET HEAD PROPFIND PATCH POST PUT COPY DELETE MOVE MKCOL PROPPATCH LOCK UNLOCK\nPotentially risky methods: PROPFIND PATCH PUT COPY DELETE MOVE MKCOL PROPPATCH LOCK UNLOCK",
                 "http-title": "Home",
                 "ssl-cert": "Subject: commonName=FuguHub/stateOrProvinceName=California/countryName=US\nSubject Alternative Name: DNS:FuguHub, DNS:FuguHub.local, DNS:localhost\nIssuer: commonName=Real Time Logic Root CA/organizationName=Real Time Logic LLC/countryName=US\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: 2019-07-16T19:15:09\nNot valid after:  2074-04-18T19:15:09\nMD5:   6320:2067:19be:be32:18ce:3a61:e872:cc3f\nSHA-1: 503c:a62d:8a8c:f8c1:6555:ec50:77d1:73cc:0865:ec62"})],
     {"version": [(8082, "fuguhub", "8.4"), (9999, "fuguhub", "8.4")], "visible": "banner"}),

    # https://0xdf.gitlab.io/2019/08/17/htb-helpline.html  (the 8080 fingerprint carries the build number as ?9309 on every asset; the page's bottom-right corner shows 9.3)
    ("B11 helpline: Windows with SMB/WinRM and an http-proxy on 8080 nmap cannot name (Server: -) whose fingerprint is the ManageEngine ServiceDesk Plus login page with ?9309 asset versions; default guest/guest login then CVE-2017-9362 XXE and CVE-2017-11511 arbitrary file download (fosagent/repl/download-file) leak the backup and admin creds", ["CVE-2017-9362", "CVE-2017-11511"],
     [S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", ""),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-server-header": "Microsoft-HTTPAPI/2.0",
                 "http-title": "Not Found"}),
      S(8080, "http-proxy", "",
        scripts={"fingerprint-strings": "GetRequest:\n  HTTP/1.1 200 OK\n  Set-Cookie: JSESSIONID=0B502E6026AA7DC4F4CCE78354D49A53; Path=/; HttpOnly\n  Cache-Control: private\n  Expires: Thu, 01 Jan 1970 01:00:00 GMT\n  Content-Type: text/html;charset=UTF-8\n  Vary: Accept-Encoding\n  Date: Tue, 09 Apr 2019 20:41:02 GMT\n  Connection: close\n  Server: -\n  <!DOCTYPE html>\n  <html>\n  <head>\n  <meta http-equiv=\"X-UA-Compatible\" content=\"IE=Edge\">\n  <script language='JavaScript' type=\"text/javascript\" src='/scripts/Login.js?9309'></script>\n  <script language='JavaScript' type=\"text/javascript\" src='/scripts/jquery-1.8.3.min.js'></script>\n  <link href=\"/style/loginstyle.css?9309\" type=\"text/css\" rel=\"stylesheet\"/>\n  <link href=\"/style/new-classes.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n  <link href=\"/style/new-classes-sdp.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n  <link href=\"/style/conflict-fix.css?9309\" type=\"text/css\" rel=\"stylesheet\">\nHTTPOptions:\n  HTTP/1.1 200 OK\n  Set-Cookie: JSESSIONID=E52D8377CC41529A04AB536770FA44A7; Path=/; HttpOnly\n  Cache-Control: private\n  Expires: Thu, 01 Jan 1970 01:00:00 GMT\n  Content-Type: text/html;charset=UTF-8\n  Vary: Accept-Encoding\n  Date: Tue, 09 Apr 2019 20:41:03 GMT\n  Connection: close\n  Server: -\n  <!DOCTYPE html>\n  <html>\n  <head>\n  <meta http-equiv=\"X-UA-Compatible\" content=\"IE=Edge\">\n  <script language='JavaScript' type=\"text/javascript\" src='/scripts/Login.js?9309'></script>\n  <script language='JavaScript' type=\"text/javascript\" src='/scripts/jquery-1.8.3.min.js'></script>\n  <link href=\"/style/loginstyle.css?9309\" type=\"text/css\" rel=\"stylesheet\"/>\n  <link href=\"/style/new-classes.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n  <link href=\"/style/new-classes-sdp.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n  <link href=\"/style/conflict-fix.css?9309\" type=\"text/css\" rel=\"stylesheet\">",
                 "http-open-proxy": "Proxy might be redirecting requests",
                 "http-server-header": "-",
                 "http-title": "ManageEngine ServiceDesk Plus"},
        reply="HTTP/1.1 200 OK",
        pages={"/": {"status": 200,
                     "headers": {"Set-Cookie": "JSESSIONID=0B502E6026AA7DC4F4CCE78354D49A53; Path=/; HttpOnly", "Cache-Control": "private",
                                 "Expires": "Thu, 01 Jan 1970 01:00:00 GMT", "Content-Type": "text/html;charset=UTF-8", "Vary": "Accept-Encoding",
                                 "Date": "Tue, 09 Apr 2019 20:41:02 GMT", "Connection": "close", "Server": "-"},
                     "body": "<!DOCTYPE html>\n<html>\n<head>\n<meta http-equiv=\"X-UA-Compatible\" content=\"IE=Edge\">\n<script language='JavaScript' type=\"text/javascript\" src='/scripts/Login.js?9309'></script>\n<script language='JavaScript' type=\"text/javascript\" src='/scripts/jquery-1.8.3.min.js'></script>\n<link href=\"/style/loginstyle.css?9309\" type=\"text/css\" rel=\"stylesheet\"/>\n<link href=\"/style/new-classes.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n<link href=\"/style/new-classes-sdp.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n<link href=\"/style/conflict-fix.css?9309\" type=\"text/css\" rel=\"stylesheet\">\n<title>ManageEngine ServiceDesk Plus</title>\nUsername\nPassword\nLogin\n9.3"}})],  # body tail (title, form, the 9.3 in the bottom-right corner) reconstructed from the screenshot
     {"version": [(8080, "manageengine servicedesk plus", "9.3")], "creds": [(8080, "guest:guest")], "visible": "banner"}),

    # https://n16hth4wk07.github.io/posts/OSCP/Law.html  (PG Practice Law; -sCV lines from this write-up)
    # https://website-cn4.pages.dev/posts/offsec/pg_practice/law  (same ports; confirms the htmLawed 1.2.5 test page and the curl-based CVE-2022-35914 exploit)
    ("B11 law: Debian with only SSH and Apache 2.4.56 serving the htmLawed test page, whose title is 'htmLawed (1.2.5) test'; the sid/hhook PHP code injection in htmLawedTest.php gives www-data", ["CVE-2022-35914"],
     [S(22, "ssh", "OpenSSH", "8.4p1 Debian 5+deb11u1", extrainfo="protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.56", extrainfo="(Debian)",
        scripts={"http-server-header": "Apache/2.4.56 (Debian)",
                 "http-title": "htmLawed (1.2.5) test"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.56 (Debian)", "Content-Type": "text/html; charset=utf-8"},
                     "body": "<title>htmLawed (1.2.5) test</title>\nhtmLawed (1.2.5) test\nInput\n<textarea name=\"text\">\nProcess\nSettings\nhtmLawed is a PHP script to make text secure, HTML standards-compliant and against desired standards"}})],  # body reconstructed: the write-ups show the test page as a screenshot
     {"version": [(80, "htmlawed", "1.2.5")], "visible": "page"}),

    # https://ikuamike.github.io/posts/2021/sar1/  (VulnHub / PG Play Sar: 1; -sCV lines from this write-up)
    # https://emvee-nl.github.io/posts/Vulnhub-Writeup-Sar1  (curl of robots.txt and the /sar2HTML 301 quoted from here; version 3.2.1 read off the sar2HTML page)
    ("B11 sar: Ubuntu with only Apache 2.4.29 showing the default page; robots.txt is the single word sar2HTML and /sar2HTML/ is sar2HTML 3.2.1 whose plot parameter runs commands", ["EDB-49344"],
     [S(80, "http", "Apache httpd", "2.4.29", extrainfo="(Ubuntu)",
        scripts={"http-enum": "/robots.txt: Robots file\n/phpinfo.php: Possible information file",
                 "http-server-header": "Apache/2.4.29 (Ubuntu)",
                 "http-title": "Apache2 Ubuntu Default Page: It works"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.29 (Ubuntu)", "Content-Type": "text/html"},
                     "body": "<title>Apache2 Ubuntu Default Page: It works</title>\nApache2 Ubuntu Default Page\nIt works!\nThis is the default welcome page used to test the correct operation of the Apache2 server after installation on Ubuntu systems."},
               "/robots.txt": {"status": 200, "headers": {"Server": "Apache/2.4.29 (Ubuntu)", "Content-Type": "text/plain", "Content-Length": "9"},
                               "body": "sar2HTML"},
               "/sar2HTML": {"status": 301, "headers": {"Server": "Apache/2.4.29 (Ubuntu)", "Location": "http://10.0.2.22/sar2HTML/", "Content-Type": "text/html; charset=iso-8859-1"},
                             "body": "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>301 Moved Permanently</title>\n</head><body>\n<h1>Moved Permanently</h1>\n<p>The document has moved <a href=\"http://10.0.2.22/sar2HTML/\">here</a>.</p>\n<hr>\n<address>Apache/2.4.29 (Ubuntu) Server at 10.0.2.22 Port 80</address>\n</body></html>"},
               "/sar2HTML/": {"status": 200, "headers": {"Server": "Apache/2.4.29 (Ubuntu)", "Content-Type": "text/html; charset=UTF-8"},
                              "body": "<title>sar2HTML</title>\nsar2HTML Ver 3.2.1\nSelect Host\nPlease Select\nindex.php?plot="}})],  # body reconstructed: write-ups show the page as a screenshot and quote 'sar2HTML version 3.2.1'
     {"version": [(80, "sar2html", "3.2.1")], "visible": "page"}),

    # https://j0zack.gitbook.io/writeups/readme/0.readme-1/lampiao  (VulnHub Lampiao: 1; -sV -O lines from this write-up: 80 is 'http?' with no product, Drupal is on 1898)
    # https://wjmccann.github.io/blog/2018/08/15/Lampiao-Walkthrough  (robots.txt 'familiar Drupal entries' and CHANGELOG.txt = 7.54 noted here; the CHANGELOG itself is a guessed path)
    ("B11 lampiao: Ubuntu 14.04 with SSH, an unidentified 'http?' on 80 and Apache 2.4.7 on 1898 serving a Drupal 7.54 blog (generator meta and robots.txt name Drupal 7); Drupalgeddon2 on 1898 gives www-data", ["CVE-2018-7600"],
     [S(22, "ssh", "OpenSSH", "6.6.1p1 Ubuntu 2ubuntu2.7", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", ""),  # nmap printed 'http?' (unrecognized service, no product)
      S(1898, "http", "Apache httpd", "2.4.7", extrainfo="(Ubuntu)",
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "X-Powered-By": "PHP/5.5.9-1ubuntu4.24", "X-Generator": "Drupal 7 (http://drupal.org)", "Content-Type": "text/html; charset=utf-8"},
                     "body": "<meta name=\"Generator\" content=\"Drupal 7 (http://drupal.org)\" />\n<title>Lampião</title>\nLampião\nVirgulino Ferreira da Silva\n/?q=node/1\n/?q=node/2\n/?q=user/login\n/misc/drupal.js?v=7.54\n/sites/default/files/"},
               "/robots.txt": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/plain"},
                               "body": "#\n# robots.txt\n#\nUser-agent: *\nCrawl-delay: 10\n# CSS, JS, Images\nAllow: /misc/*.css$\nAllow: /misc/*.js$\n# Directories\nDisallow: /includes/\nDisallow: /misc/\nDisallow: /modules/\nDisallow: /profiles/\nDisallow: /scripts/\nDisallow: /themes/\n# Files\nDisallow: /CHANGELOG.txt\nDisallow: /cron.php\nDisallow: /INSTALL.mysql.txt\nDisallow: /INSTALL.pgsql.txt\nDisallow: /INSTALL.sqlite.txt\nDisallow: /install.php\nDisallow: /INSTALL.txt\nDisallow: /LICENSE.txt\nDisallow: /MAINTAINERS.txt\nDisallow: /update.php\nDisallow: /UPGRADE.txt\nDisallow: /xmlrpc.php\n# Paths (clean URLs)\nDisallow: /admin/\nDisallow: /comment/reply/\nDisallow: /filter/tips/\nDisallow: /node/add/\nDisallow: /search/\nDisallow: /user/register/\nDisallow: /user/password/\nDisallow: /user/login/\nDisallow: /user/logout/\n# Paths (no clean URLs)\nDisallow: /?q=admin/\nDisallow: /?q=comment/reply/\nDisallow: /?q=filter/tips/\nDisallow: /?q=node/add/\nDisallow: /?q=search/\nDisallow: /?q=user/password/\nDisallow: /?q=user/register/\nDisallow: /?q=user/login/\nDisallow: /?q=user/logout/"},
               "/CHANGELOG.txt": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/plain"},
                                  "body": "Drupal 7.54, 2017-02-01\n-----------------------"}})],  # the three 1898 pages are reconstructed: the write-ups describe a Drupal blog, 'familiar' Drupal robots.txt entries and CHANGELOG 7.54 but show them as screenshots; the headers are the standard Drupal 7 ones; robots.txt is a robots-listed path, CHANGELOG.txt is named by robots.txt
     {"version": [(1898, "drupal", "7")], "visible": "page"}),

    # https://j-info.github.io/ctfsite/walkthroughs/2023-02-13-DriftingBlues6.html  (VulnHub / PG Play DriftingBlues: 6; -sCV line, robots.txt and the gobuster listings quoted from this write-up)
    ("B11 driftingblues6: Debian 7 with only Apache 2.2.22 serving a one-image 'driftingblues' page; robots.txt disallows /textpattern/textpattern (the Textpattern CMS admin login) and hints at .zip dir-busting; cracked spammer.zip gives mayer:lionheart, and the authenticated Textpattern 4.8.3 file upload (Content > Files) drops a PHP shell", ["EDB-48943"],
     [S(80, "http", "Apache httpd", "2.2.22", extrainfo="(Debian)",
        scripts={"http-title": "driftingblues",
                 "http-robots.txt": "1 disallowed entry \n/textpattern/textpattern"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.2.22 (Debian)", "Content-Type": "text/html", "Content-Length": "750"},
                     "body": "<title>driftingblues</title>\n<img src=\"db.png\">"},  # body reconstructed: write-up shows a page with a single image; size 750 is from its gobuster line
               "/robots.txt": {"status": 200, "headers": {"Server": "Apache/2.2.22 (Debian)", "Content-Type": "text/plain", "Content-Length": "110"},
                               "body": "User-agent: *\nDisallow: /textpattern/textpattern\n\ndont forget to add .zip extension to your dir-brute\n;)"},
               "/textpattern/": {"status": 200, "headers": {"Server": "Apache/2.2.22 (Debian)", "Content-Type": "text/html; charset=utf-8"},
                                 "body": "<title>My Site</title>\n<meta name=\"generator\" content=\"Textpattern CMS\">\nMy Site\nWelcome to your site\nSite powered by Textpattern CMS\n/textpattern/textpattern"},  # reconstructed: write-up says the Textpattern site's links lead to /textpattern/textpattern
               "/textpattern/textpattern/": {"status": 200, "headers": {"Server": "Apache/2.2.22 (Debian)", "Content-Type": "text/html; charset=utf-8"},
                                             "body": "<title>Login | Textpattern CMS</title>\nTextpattern CMS\nName\nPassword\nLog in\nTextpattern CMS v4.8.3"}})],  # reconstructed: the login page is a screenshot in the write-up; 4.8.3 is the version the EDB-48943 exploit targets
     {"version": [(80, "textpattern", "4.8"), (80, "apache", "2.2.22")], "creds": [(80, "mayer:lionheart")], "visible": "page"}),

    # https://www.aldeid.com/wiki/VulnHub-Monitoring-1  (VulnHub / PG Play Monitoring: 1; -sCV lines from this write-up; nagiosadmin:admin guessed there)
    # https://thevillagehacker-security.gitbook.io/ctf-writeups/writeups/2023-09-25-proving_grounds_play-monitoring  (names the version, Nagios XI 5.6.0)
    ("B11 monitoring: Ubuntu 16.04 with Postfix, OpenLDAP and Apache 2.4.18 on 80/443 titled 'Nagios XI' (landing page's 'Access Nagios XI' button goes to /nagiosxi/login.php); default nagiosadmin:admin then the authenticated Nagios XI 5.6.0 RCE (Metasploit nagios_xi_authenticated_rce) lands root", ["CVE-2019-15949"],
     [S(22, "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(25, "smtp", "Postfix smtpd",
        scripts={"smtp-commands": "ubuntu, PIPELINING, SIZE 10240000, VRFY, ETRN, STARTTLS, ENHANCEDSTATUSCODES, 8BITMIME, DSN, ",
                 "ssl-cert": "Subject: commonName=ubuntu\nNot valid before: 2020-09-08T17:59:00\nNot valid after:  2030-09-06T17:59:00",
                 "ssl-date": "TLS randomness does not represent time"}),
      S(80, "http", "Apache httpd", "2.4.18", extrainfo="(Ubuntu)",
        scripts={"http-server-header": "Apache/2.4.18 (Ubuntu)",
                 "http-title": "Nagios XI"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.18 (Ubuntu)", "Content-Type": "text/html"},
                     "body": "<title>Nagios XI</title>\nNagios XI\nAccess Nagios XI\n/nagiosxi/"}}),  # reconstructed: write-up describes the landing page's 'Access Nagios XI' button
      S(389, "ldap", "OpenLDAP", "2.2.X - 2.3.X"),
      S(443, "ssl/ssl", "Apache httpd", extrainfo="SSL-only mode",
        scripts={"http-server-header": "Apache/2.4.18 (Ubuntu)",
                 "http-title": "Nagios XI",
                 "ssl-cert": "Subject: commonName=192.168.1.6/organizationName=Nagios Enterprises/stateOrProvinceName=Minnesota/countryName=US\nNot valid before: 2020-09-08T18:28:08\nNot valid after:  2030-09-06T18:28:08",
                 "ssl-date": "TLS randomness does not represent time",
                 "tls-alpn": "http/1.1"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.18 (Ubuntu)", "Content-Type": "text/html"},
                     "body": "<title>Nagios XI</title>\nNagios XI\nAccess Nagios XI\n/nagiosxi/"},  # reconstructed as above
               "/nagiosxi/": {"status": 302, "headers": {"Server": "Apache/2.4.18 (Ubuntu)", "Location": "https://monitoring.box/nagiosxi/login.php?redirect=/nagiosxi/index.php%3f&noauth=1"}, "body": ""},
               "/nagiosxi/login.php": {"status": 200, "headers": {"Server": "Apache/2.4.18 (Ubuntu)", "Content-Type": "text/html; charset=utf-8"},
                                       "body": "<title>Nagios XI</title>\nNagios XI\nLogin\nUsername\nPassword\nLogin\nNagios XI 5.6.0\nNagios Enterprises, LLC"}}),  # reconstructed: the login page is a screenshot; the 5.6.0 footer string is from the second write-up's prose
      S(5667, "tcpwrapped", "")],
     {"version": [(443, "nagios xi", "5.6.0"), (80, "nagios xi", "5.6.0")], "creds": [(443, "nagiosadmin:admin"), (80, "nagiosadmin:admin")], "visible": "page"}),

    # https://0xdf.gitlab.io/2026/01/31/htb-codetwo.html  (the landing page's 'Download App' button serves app.zip whose requirements.txt pins js2py==0.74; the response headers for / are quoted)
    ("B11 codetwo: Ubuntu 20.04 with SSH and Gunicorn 20.0.4 on 8000 serving 'Welcome to CodeTwo', a JavaScript sandbox whose landing page links app.zip (Flask source, requirements.txt pins js2py==0.74); the js2py sandbox escape after registering gives RCE as app", ["CVE-2024-28397"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.13", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(8000, "http", "Gunicorn", "20.0.4",
        scripts={"http-title": "Welcome to CodeTwo",
                 "http-server-header": "gunicorn/20.0.4"},
        pages={"/": {"status": 200,
                     "headers": {"Server": "gunicorn/20.0.4", "Date": "Sun, 17 Aug 2025 18:22:56 GMT", "Connection": "close",
                                 "Content-Type": "text/html; charset=utf-8", "Content-Length": "2184"},
                     "body": "<title>Welcome to CodeTwo</title>\nCodeTwo\nWelcome to CodeTwo\nA developer sandbox where you can run JavaScript code\n<a href=\"/login\">Login</a>\n<a href=\"/register\">Register</a>\n<a href=\"/download\">Download App</a>"},  # body reconstructed from the screenshot and the route list in app.py
               "/download": {"status": 200, "headers": {"Server": "gunicorn/20.0.4", "Content-Type": "application/zip", "Content-Disposition": "attachment; filename=app.zip"},
                             "body": "app.zip: app.py instance/ requirements.txt static/ templates/\nrequirements.txt:\nflask==3.0.3\nflask-sqlalchemy==3.1.1\njs2py==0.74"},  # the zip listing and requirements.txt contents are quoted from the write-up; headers reconstructed
               "/login": {"status": 200, "headers": {"Server": "gunicorn/20.0.4", "Content-Type": "text/html; charset=utf-8"},
                          "body": "<title>Login - CodeTwo</title>\nUsername\nPassword\nLogin"},  # reconstructed
               "/register": {"status": 200, "headers": {"Server": "gunicorn/20.0.4", "Content-Type": "text/html; charset=utf-8"},
                             "body": "<title>Register - CodeTwo</title>\nUsername\nPassword\nRegister"}})],  # reconstructed
     {"version": [(8000, "js2py", "0.74"), (8000, "gunicorn", "20.0.4"), (8000, "flask", "3.0.3")], "visible": "page"}),

    # https://thevillagehacker-security.gitbook.io/ctf-writeups/writeups/2023-10-19-proving_grounds_practice-payday  (PG Practice Payday; -sV lines from this write-up; admin:admin on /admin.php from here)
    # https://rouvin.gitbook.io/ibreakstuff/writeups/proving-grounds-practice/linux/payday  (same port list; searchsploit cs-cart and the EDB-48891 .phtml upload to /skins/)
    ("B11 payday: Ubuntu 7.10 with OpenSSH 4.6p1, Apache 2.2.4 PHP/5.2.3 serving a CS-Cart 1.3.3 shop (title names CS-Cart), Dovecot POP3/IMAP and Samba; default admin:admin on the CS-Cart admin then the authenticated file-manager upload of a .phtml shell into /skins/", ["EDB-48891"],
     [S(22, "ssh", "OpenSSH", "4.6p1 Debian 5build1", extrainfo="protocol 2.0"),
      S(80, "http", "Apache httpd", "2.2.4", extrainfo="(Ubuntu) PHP/5.2.3-1ubuntu6",
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.2.4 (Ubuntu) PHP/5.2.3-1ubuntu6", "X-Powered-By": "PHP/5.2.3-1ubuntu6", "Content-Type": "text/html; charset=utf-8"},
                     "body": "<title>CS-Cart. Powerful PHP shopping cart software</title>\nCS-Cart\nShopping cart software\nindex.php?target=auth&mode=login_form\nindex.php?target=categories\nskins/basic/customer/\nPowered by CS-Cart - Shopping Cart Software"},  # reconstructed: the write-ups show the storefront as a screenshot; the title is the one the infosecwriteups write-up names
               "/admin.php": {"status": 200, "headers": {"Server": "Apache/2.2.4 (Ubuntu) PHP/5.2.3-1ubuntu6", "Content-Type": "text/html; charset=utf-8"},
                              "body": "<title>CS-Cart. Powerful PHP shopping cart software</title>\nAdministration panel\nUsername\nPassword\nLogin"}}),  # reconstructed; /admin was found by directory search in the write-up, not linked from the storefront
      S(110, "pop3", "Dovecot pop3d"),
      S(139, "netbios-ssn", "Samba smbd", "3.X - 4.X", extrainfo="workgroup: MSHOME"),
      S(143, "imap", "Dovecot imapd"),
      S(445, "netbios-ssn", "Samba smbd", "3.X - 4.X", extrainfo="workgroup: MSHOME"),
      S(993, "ssl/imap", "Dovecot imapd"),
      S(995, "ssl/pop3", "Dovecot pop3d")],
     {"version": [(80, "cs-cart", "1.3.3"), (80, "php", "5.2.3"), (80, "apache", "2.2.4")], "creds": [(80, "admin:admin")], "visible": "page"}),

    # https://geobour98.github.io/posts/blogger  (PG Play Blogger = the VulnHub Blogger: 1 image; -A -sC lines from this write-up; WordPress found under /assets/fonts/blog via gobuster on /assets)
    # https://nepcodex.pages.dev/2021/06/blogger-1-walkthrough-vulnhub-writeup  (wpDiscuz 7.0.4 image-attachment upload to wp-content/uploads)
    ("B11 blogger: Ubuntu 16.04 with SSH and Apache 2.4.18 serving a static 'Blogger | Home' template; gobuster on /assets finds /assets/fonts/blog, a WordPress 4.9.8 blog (links to blogger.thm) with the wpDiscuz 7.0.4 comment plugin whose unauthenticated image upload takes a PHP file", ["CVE-2020-24186"],
     [S(22, "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.18", extrainfo="(Ubuntu)",
        scripts={"http-title": "Blogger | Home",
                 "http-methods": "Supported Methods: HEAD POST OPTIONS",
                 "http-server-header": "Apache/2.4.18 (Ubuntu)"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.18 (Ubuntu)", "Content-Type": "text/html"},
                     "body": "<title>Blogger | Home</title>\nBlogger\nHome\nAbout\nBlog\nContact\nassets/css/\nassets/js/\nassets/images/"}})],  # body reconstructed: the write-up shows a static template whose /assets directory is what leads to the WordPress install
     {"version": [(80, "wpdiscuz", "7.0.4"), (80, "wordpress", "4.9.8")], "visible": "brute"}),

    # https://0xdf.gitlab.io/2020/09/03/htb-mantis.html  (1337 is an IIS 7.5 default page; /secure_notes is gobuster-found and holds the Orchard/MSSQL creds; james's password comes from the DB; MS14-068 forges the golden ticket)
    ("B11 mantis: Server 2008 R2 SP1 DC (mantis.htb.local) with IIS 7.5 default page on 1337, an Orchard CMS blog 'Tossed Salad' on 8080 and MSSQL 2014 on 1433/50255; a listable /secure_notes (gobuster) gives admin creds for MSSQL, the Orchard users table gives james, and MS14-068 (PAC forgery) makes james a domain admin", ["CVE-2014-6324"],
     [S(53, "domain", "Microsoft DNS", "6.1.7601 (1DB15CD4)", extrainfo="Windows Server 2008 R2 SP1",
        scripts={"dns-nsid": "bind.version: Microsoft DNS 6.1.7601 (1DB15CD4)"}),
      S(88, "tcpwrapped", ""),
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(389, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: htb.local, Site: Default-First-Site-Name"),
      S(445, "microsoft-ds", "Windows Server 2008 R2 Standard 7601 Service Pack 1 microsoft-ds", extrainfo="workgroup: HTB",
        scripts={"smb-os-discovery": "OS: Windows Server 2008 R2 Standard 7601 Service Pack 1 (Windows Server 2008 R2 Standard 6.1)\nOS CPE: cpe:/o:microsoft:windows_server_2008::sp1\nComputer name: mantis\nNetBIOS computer name: MANTIS\\x00\nDomain name: htb.local\nForest name: htb.local\nFQDN: mantis.htb.local\nSystem time: 2020-08-29T07:05:20-04:00",
                 "smb-security-mode": "account_used: <blank>\nauthentication_level: user\nchallenge_response: supported\nmessage_signing: required",
                 "smb2-security-mode": "2.02: \nMessage signing enabled and required"}),
      S(464, "tcpwrapped", ""),
      S(593, "ncacn_http", "Microsoft Windows RPC over HTTP", "1.0"),
      S(636, "tcpwrapped", ""),
      S(1337, "http", "Microsoft IIS httpd", "7.5",
        scripts={"http-methods": "Potentially risky methods: TRACE",
                 "http-server-header": "Microsoft-IIS/7.5",
                 "http-title": "IIS7"},
        pages={"/": {"status": 200, "headers": {"Server": "Microsoft-IIS/7.5", "X-Powered-By": "ASP.NET", "Content-Type": "text/html"},
                     "body": "<title>IIS7</title>\n<img src=\"welcome.png\" alt=\"IIS7\" width=\"571\" height=\"411\" />"}}),  # reconstructed: write-up says it is the IIS default starting image
      S(1433, "ms-sql-s", "Microsoft SQL Server 2014", "12.00.2000.00; RTM",
        scripts={"ms-sql-ntlm-info": "Target_Name: HTB\nNetBIOS_Domain_Name: HTB\nNetBIOS_Computer_Name: MANTIS\nDNS_Domain_Name: htb.local\nDNS_Computer_Name: mantis.htb.local\nProduct_Version: 6.1.7601",
                 "ssl-cert": "Subject: commonName=SSL_Self_Signed_Fallback\nNot valid before: 2020-08-29T11:00:57\nNot valid after:  2050-08-29T11:00:57",
                 "ssl-date": "2020-08-29T11:05:29+00:00; +1m46s from scanner time."}),
      S(3268, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: htb.local, Site: Default-First-Site-Name"),
      S(3269, "tcpwrapped", ""),
      S(5722, "msrpc", "Microsoft Windows RPC"),
      S(8080, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-open-proxy": "Proxy might be redirecting requests",
                 "http-server-header": "Microsoft-IIS/7.5",
                 "http-title": "Tossed Salad - Blog"},
        pages={"/": {"status": 200, "headers": {"Server": "Microsoft-IIS/7.5", "X-Powered-By": "ASP.NET", "X-AspNet-Version": "4.0.30319", "X-AspNetMvc-Version": "5.2", "Content-Type": "text/html; charset=utf-8"},
                     "body": "<title>Tossed Salad - Blog</title>\n<meta name=\"generator\" content=\"Orchard\" />\nTossed Salad\nBlog\nWelcome to Orchard!\n/Users/Account/LogOn\n/Themes/TheThemeMachine/"}}),  # reconstructed: write-up shows the blog as a screenshot and says the first post is the stock Orchard CMS post; the 404 page links Sign In at /Users/Account/LogOn
      S(9389, "mc-nmf", ".NET Message Framing"),
      S(49152, "msrpc", "Microsoft Windows RPC"), S(49153, "msrpc", "Microsoft Windows RPC"), S(49154, "msrpc", "Microsoft Windows RPC"),
      S(49155, "msrpc", "Microsoft Windows RPC"), S(49157, "ncacn_http", "Microsoft Windows RPC over HTTP", "1.0"), S(49158, "msrpc", "Microsoft Windows RPC"),
      S(49164, "msrpc", "Microsoft Windows RPC"), S(49165, "msrpc", "Microsoft Windows RPC"), S(49171, "msrpc", "Microsoft Windows RPC"),
      S(50255, "ms-sql-s", "Microsoft SQL Server 2014", "12.00.2000",
        scripts={"ms-sql-ntlm-info": "Target_Name: HTB\nNetBIOS_Domain_Name: HTB\nNetBIOS_Computer_Name: MANTIS\nDNS_Domain_Name: htb.local\nDNS_Computer_Name: mantis.htb.local\nProduct_Version: 6.1.7601",
                 "ssl-cert": "Subject: commonName=SSL_Self_Signed_Fallback\nNot valid before: 2020-08-29T11:00:57\nNot valid after:  2050-08-29T11:00:57",
                 "ssl-date": "2020-08-29T11:05:29+00:00; +1m46s from scanner time."})],
     {"version": [(445, "windows server 2008 r2", "7601"), (88, "kerberos", ""), (8080, "orchard", "")],
      "creds": [(1433, "admin:@dm!n_P@ssW0rd!"), (8080, "admin:@dm!n_P@ssW0rd!"), (88, "james:J@m3s_P@ssW0rd!")], "visible": "brute"}),

    # https://j-info.github.io/ctfsite/walkthroughs/2023-03-02-SoSimple.html  (VulnHub / PG Play So Simple: 1; -sCV lines, the gobuster hit for /wordpress and the wpscan Social Warfare finding quoted from this write-up)
    ("B11 sosimple: Ubuntu 20.04 with SSH and Apache 2.4.41 serving a one-image 'So Simple' page; gobuster finds /wordpress (WordPress 5.4.2) and wpscan flags Social Warfare <= 3.5.2, whose unauthenticated swp_debug=load_options RFI evals a hosted <pre> payload", ["CVE-2019-9978"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.1", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.41", extrainfo="(Ubuntu)",
        scripts={"http-title": "So Simple"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.41 (Ubuntu)", "Content-Type": "text/html", "Content-Length": "495"},
                     "body": "<title>So Simple</title>\n<img src=\"image.jpg\">"}})],  # body reconstructed: the write-up shows a page with a single image; size 495 is from its gobuster line
     {"version": [(80, "social-warfare", "3.5"), (80, "wordpress", "5.4.2")], "visible": "brute"}),

    # https://0xdf.gitlab.io/2018/11/10/htb-reel.html  (only 21/22/25 open on TCP; the readme in the anonymous FTP 'documents' dir asks for RTF procedures by email, the docx metadata gives nico@megabank.com, SMTP RCPT confirms it)
    ("B11 reel: Windows (REEL) with anonymous Microsoft ftpd exposing documents/ (AppLocker.docx, readme.txt asking for RTF procedures by email, Windows Event Forwarding.docx with nico@megabank.com in its metadata), OpenSSH 7.6 and an unidentified SMTP ('220 Mail Service ready') that accepts RCPT for nico; a CVE-2017-0199 RTF mailed to nico launches an HTA and gives a shell as nico", ["CVE-2017-0199"],
     [S(21, "ftp", "Microsoft ftpd",
        scripts={"ftp-anon": "Anonymous FTP login allowed (FTP code 230)\n05-29-18  12:19AM       <DIR>          documents",
                 "ftp-syst": "SYST: Windows_NT"}),
      S(22, "ssh", "OpenSSH", "7.6", extrainfo="protocol 2.0"),
      S(25, "smtp", "",
        scripts={"fingerprint-strings": "DNSStatusRequestTCP, DNSVersionBindReqTCP, Kerberos, LDAPBindReq, LDAPSearchReq, LPDString, NULL, RPCCheck, SMBProgNeg, SSLSessionReq, TLSSessionReq, X11Probe:\n  220 Mail Service ready\nFourOhFourRequest, GenericLines, GetRequest, HTTPOptions, RTSPRequest:\n  220 Mail Service ready\n  sequence of commands\n  sequence of commands\nHello:\n  220 Mail Service ready\n  EHLO Invalid domain address.\nHelp:\n  220 Mail Service ready\n  DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY\nSIPOptions:\n  220 Mail Service ready\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands\n  sequence of commands",
                 "smtp-commands": "REEL, SIZE 20480000, AUTH LOGIN PLAIN, HELP, \n 211 DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY"},
        reply="220 Mail Service ready")],  # nmap printed 'smtp?' for this port
     {"version": [(25, "microsoft office", ""), (21, "microsoft ftpd", "")], "creds": [(21, "anonymous:")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2022/12/10/htb-outdated.html  (null-session 'Shares' share holds NOC_Reminder.pdf naming itsupport@outdated.htb and five CVEs incl. Follina; a swaks mail with the MSDT link gets a shell as btables)
    ("B11 outdated: Server 2019 DC (DC.outdated.htb) with hMailServer SMTP on 25/587, AD ports, WSUS IIS on 8530/8531 and a null-session readable 'Shares' share holding NOC_Reminder.pdf (asks staff to mail web-app links to itsupport@outdated.htb and lists CVE-2022-30190 among unpatched CVEs); mailing a Follina link gives a shell as btables on the client VM", ["CVE-2022-30190"],
     [S(25, "smtp", "hMailServer smtpd",
        scripts={"smtp-commands": "mail.outdated.htb, SIZE 20480000, AUTH LOGIN, HELP, \n 211 DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY "}),
      S(53, "domain", "",
        scripts={"fingerprint-strings": "DNSVersionBindReqTCP:\n  version\n  bind"},
        reply="version bind"),
      S(88, "kerberos-sec", "Microsoft Windows Kerberos", extrainfo="server time: 2022-07-22 07:00:49Z"),
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(143, "tcpwrapped", ""),
      S(389, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: outdated.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: \nSubject Alternative Name: DNS:DC.outdated.htb, DNS:outdated.htb, DNS:OUTDATED\nNot valid before: 2022-06-18T05:50:24\nNot valid after:  2024-06-18T06:00:24",
                 "ssl-date": "2022-07-22T07:03:39+00:00; +8h20m04s from scanner time."}),
      S(445, "microsoft-ds", ""),
      S(464, "kpasswd5", ""),
      S(587, "smtp", "hMailServer smtpd",
        scripts={"smtp-commands": "mail.outdated.htb, SIZE 20480000, AUTH LOGIN, HELP, \n 211 DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY "}),
      S(593, "ncacn_http", "Microsoft Windows RPC over HTTP", "1.0"),
      S(636, "ssl/ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: outdated.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: \nSubject Alternative Name: DNS:DC.outdated.htb, DNS:outdated.htb, DNS:OUTDATED\nNot valid before: 2022-06-18T05:50:24\nNot valid after:  2024-06-18T06:00:24",
                 "ssl-date": "2022-07-22T07:03:38+00:00; +8h20m03s from scanner time."}),
      S(2179, "vmrdp", ""),
      S(3268, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: outdated.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: \nSubject Alternative Name: DNS:DC.outdated.htb, DNS:outdated.htb, DNS:OUTDATED\nNot valid before: 2022-06-18T05:50:24\nNot valid after:  2024-06-18T06:00:24",
                 "ssl-date": "2022-07-22T07:03:40+00:00; +8h20m04s from scanner time."}),
      S(3269, "ssl/ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: outdated.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: \nSubject Alternative Name: DNS:DC.outdated.htb, DNS:outdated.htb, DNS:OUTDATED\nNot valid before: 2022-06-18T05:50:24\nNot valid after:  2024-06-18T06:00:24",
                 "ssl-date": "2022-07-22T07:03:38+00:00; +8h20m03s from scanner time."}),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-server-header": "Microsoft-HTTPAPI/2.0",
                 "http-title": "Not Found"}),
      S(8530, "http", "Microsoft IIS httpd", "10.0",
        scripts={"http-methods": "Potentially risky methods: TRACE",
                 "http-server-header": "Microsoft-IIS/10.0",
                 "http-title": "Site doesn't have a title."},
        pages={"/": {"status": 403, "headers": {"Server": "Microsoft-IIS/10.0", "Content-Type": "text/html"}, "body": ""}}),  # reconstructed: write-up does not browse 8530 (a WSUS IIS site)
      S(8531, "unknown", ""),
      S(9389, "mc-nmf", ".NET Message Framing")],
     {"version": [(445, "windows 10", "17763"), (25, "hmailserver", ""), (8530, "wsus", "")], "creds": [(445, ":")], "visible": "manual"}),

    # https://rouvin.gitbook.io/ibreakstuff/writeups/proving-grounds-practice/windows/hutch  (PG Practice Hutch; -p- table plus the -sCV pass on 80 only, so every other port is recorded by nmap table name alone; anonymous LDAP bind dumps the directory and the last entry carries fmcsorley's password in its description, then davtest PUTs an .aspx shell)
    ("B11 CONTROL hutch: Server 2019 DC (hutch.offsec) with IIS 10 'IIS Windows Server' default page that answers PROPFIND/PUT behind Basic auth, plus DNS/Kerberos/LDAP/SMB/WinRM; way in is an anonymous LDAP bind whose dump holds fmcsorley's cleartext password, then a WebDAV .aspx upload (no CVE); LAPS ms-Mcs-AdmPwd readable by that user for root", None,
     [S(53, "domain", ""),
      S(80, "http", "Microsoft IIS httpd", "10.0",
        scripts={"http-methods": "Potentially risky methods: TRACE COPY PROPFIND DELETE MOVE PROPPATCH MKCOL LOCK UNLOCK PUT",
                 "http-webdav-scan": "Public Options: OPTIONS, TRACE, GET, HEAD, POST, PROPFIND, PROPPATCH, MKCOL, PUT, DELETE, COPY, MOVE, LOCK, UNLOCK\nServer Date: Wed, 05 Jul 2023 16:34:31 GMT\nServer Type: Microsoft-IIS/10.0\nWebDAV type: Unknown\nAllowed Methods: OPTIONS, TRACE, GET, HEAD, POST, COPY, PROPFIND, DELETE, MOVE, PROPPATCH, MKCOL, LOCK, UNLOCK",
                 "http-server-header": "Microsoft-IIS/10.0",
                 "http-title": "IIS Windows Server"},
        pages={"/": {"status": 200, "headers": {"Server": "Microsoft-IIS/10.0", "Content-Type": "text/html", "Accept-Ranges": "bytes"},
                     "body": "<title>IIS Windows Server</title>\n<img src=\"iisstart.png\" alt=\"IIS\" width=\"960\" height=\"600\" />"}}),  # reconstructed: write-up says it is the default IIS server page
      S(88, "kerberos-sec", ""),
      S(135, "msrpc", ""),
      S(139, "netbios-ssn", ""),
      S(389, "ldap", ""),
      S(445, "microsoft-ds", ""),
      S(464, "kpasswd5", ""),
      S(593, "http-rpc-epmap", ""),
      S(636, "ldapssl", ""),
      S(3268, "globalcatLDAP", ""),
      S(3269, "globalcatLDAPssl", ""),
      S(5985, "wsman", ""),
      S(9389, "adws", ""),
      S(49666, "unknown", ""), S(49667, "unknown", ""), S(49671, "unknown", ""), S(49672, "unknown", ""), S(49674, "unknown", ""), S(49687, "unknown", "")],
     {"version": [(80, "iis", "10.0"), (389, "active directory", "")], "creds": [(389, ":"), (80, "fmcsorley:CrabSharkJellyfish192"), (5985, "fmcsorley:CrabSharkJellyfish192")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2019/11/30/htb-heist.html  (the 'Login as guest' link on the login page opens an issues page whose Attachment link is a Cisco config with type 7 / type 5 hashes; cracked passwords + RID brute give chase, then WinRM)
    ("B11 CONTROL heist: Windows 10 with IIS 10 whose / lands on login.php 'Support Login Page' offering 'Login as guest' -> issues page -> an attached Cisco IOS config (type 7 and type 5 hashes), SMB and WinRM; way in is cracking those hashes, RID-cycling users with hazard's password and spraying to find chase for evil-winrm (no CVE)", None,
     [S(80, "http", "Microsoft IIS httpd", "10.0",
        scripts={"http-cookie-flags": "/:\n  PHPSESSID:\n    httponly flag not set",
                 "http-methods": "Potentially risky methods: TRACE",
                 "http-server-header": "Microsoft-IIS/10.0",
                 "http-title": "Support Login Page\nRequested resource was login.php"},
        pages={"/": {"status": 302, "headers": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "PHP/7.3.1", "Location": "login.php", "Set-Cookie": "PHPSESSID=; path=/"}, "body": ""},  # reconstructed: nmap's 'Requested resource was login.php' is the only evidence of the redirect
               "/login.php": {"status": 200, "headers": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "PHP/7.3.1", "Content-Type": "text/html; charset=UTF-8"},
                              "body": "<title>Support Login Page</title>\nSupport Login\nUsername\nPassword\nLogin\n<a href=\"login.php?guest=true\">Login as guest</a>"},  # reconstructed from the screenshot and prose
               "/issues.php": {"status": 200, "headers": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "PHP/7.3.1", "Content-Type": "text/html; charset=UTF-8"},
                               "body": "<title>Issues</title>\nIssues\nHazard\nHi Chase, I am having issues with my Cisco router... Attachment\n<a href=\"attachments/config.txt\">Attachment</a>"},  # reconstructed: write-up shows the issues page as a screenshot (user hazard asking about a Cisco router, an Attachment link)
               "/attachments/config.txt": {"status": 200, "headers": {"Server": "Microsoft-IIS/10.0", "Content-Type": "text/plain"},
                                           "body": "version 12.2\nno service pad\nservice password-encryption\n!\nisdn switch-type basic-5ess\n!\nhostname ios-1\n!\nsecurity passwords min-length 12\nenable secret 5 $1$pdQG$o8nrSzsGXeaduXrjlvKc91\n!\nusername rout3r password 7 0242114B0E143F015F5D1E161713\nusername admin privilege 15 password 7 02375012182C1A1D751618034F36415408\n!\n!\nip ssh authentication-retries 5\nip ssh version 2\n!\n!\nrouter bgp 100\n synchronization\n bgp log-neighbor-changes\n bgp dampening\n network 192.168.0.0 mask 300.255.255.0\n timers bgp 3 9\n redistribute connected\n!\nip classless\nip route 0.0.0.0 0.0.0.0 192.168.0.1\n!\n!\naccess-list 101 permit ip any any\ndialer-list 1 protocol ip list 101\n!\nno ip http server\nno ip http secure-server\n!\nline vty 0 4\n session-timeout 600"}}),  # config body quoted (attachment path reconstructed)
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", ""),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-server-header": "Microsoft-HTTPAPI/2.0",
                 "http-title": "Not Found"}),
      S(49669, "msrpc", "Microsoft Windows RPC")],
     {"version": [(80, "iis", "10.0"), (80, "php", "7.3.1")], "creds": [(445, "hazard:stealth1agent"), (5985, "chase:Q4)sJu\\Y8qz*A3?d")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2021/10/02/htb-cap.html  (gunicorn with no version; the fingerprint-strings carry the / and 404 responses; /capture redirects to /data/<n> and /download/<n> is an IDOR down to /data/0 whose PCAP has nathan's FTP password)
    ("B11 CONTROL cap: Ubuntu 20.04 with vsftpd 3.0.3, OpenSSH 8.2p1 and a versionless gunicorn 'Security Dashboard' on 80 (nav: Security Snapshot /capture -> /data/N, IP Config /ip, Network Status /netstat, download at /download/N); way in is the IDOR to /download/0 whose PCAP holds nathan's FTP/SSH password (no CVE); cap_setuid on python3 for root", None,
     [S(21, "ftp", "vsftpd", "3.0.3"),
      S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.1", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "gunicorn",
        scripts={"fingerprint-strings": "FourOhFourRequest:\n  HTTP/1.0 404 NOT FOUND\n  Server: gunicorn\n  Date: Sat, 22 May 2021 10:51:48 GMT\n  Connection: close\n  Content-Type: text/html; charset=utf-8\n  Content-Length: 232\n  <!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n  <title>404 Not Found</title>\n  <h1>Not Found</h1>\n  <p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\nGetRequest:\n  HTTP/1.0 200 OK\n  Server: gunicorn\n  Date: Sat, 22 May 2021 10:51:42 GMT\n  Connection: close\n  Content-Type: text/html; charset=utf-8\n  Content-Length: 19386\n  <!DOCTYPE html>\n  <html class=\"no-js\" lang=\"en\">\n  <head>"},
        reply="HTTP/1.0 200 OK",
        pages={"/": {"status": 200,
                     "headers": {"Server": "gunicorn", "Date": "Sat, 22 May 2021 10:51:42 GMT", "Connection": "close", "Content-Type": "text/html; charset=utf-8", "Content-Length": "19386"},
                     "body": "<!DOCTYPE html>\n<html class=\"no-js\" lang=\"en\">\n<head>\n<title>Security Dashboard</title>\nSecurity Dashboard\nNathan\nDashboard\n<a href=\"/capture\">Security Snapshot (5 Second PCAP + Analysis)</a>\n<a href=\"/ip\">IP Config</a>\n<a href=\"/netstat\">Network Status</a>\n/static/"},  # body after <head> reconstructed from the screenshots (Nathan logged in, three nav pages)
               "/capture": {"status": 302, "headers": {"Server": "gunicorn", "Location": "http://10.10.10.245/data/5", "Content-Type": "text/html; charset=utf-8", "Content-Length": "220"}, "body": ""},  # redirect target number varies per visit
               "/data/5": {"status": 200, "headers": {"Server": "gunicorn", "Content-Type": "text/html; charset=utf-8"},
                           "body": "<title>Security Dashboard</title>\nSecurity Dashboard\nPacket Capture\n<a href=\"/download/5\">Download</a>\nNumber of Packets\nIP Packets\nTCP Packets\nUDP Packets"},  # reconstructed
               "/ip": {"status": 200, "headers": {"Server": "gunicorn", "Content-Type": "text/html; charset=utf-8", "Content-Length": "17447"},
                       "body": "<title>Security Dashboard</title>\nIP Config\neth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\ninet 10.10.10.245  netmask 255.255.255.0  broadcast 10.10.10.255"},  # reconstructed: prints ifconfig; size 17447 is from feroxbuster
               "/netstat": {"status": 200, "headers": {"Server": "gunicorn", "Content-Type": "text/html; charset=utf-8"},
                            "body": "<title>Security Dashboard</title>\nNetwork Status\nActive Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State"}})],  # reconstructed: prints netstat
     {"version": [(80, "gunicorn", ""), (21, "vsftpd", "3.0.3")], "creds": [(21, "nathan:Buck3tH4TF0RM3!"), (22, "nathan:Buck3tH4TF0RM3!")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2023/02/11/htb-photobomb.html  (80 redirects to photobomb.htb; the landing page's 'click here!' goes to /printer behind Basic auth and the page's photobomb.js carries pH0t0:b0Mb!; /printer's filetype parameter is command-injectable)
    ("B11 CONTROL photobomb: Ubuntu 20.04 with nginx 1.18.0 redirecting to photobomb.htb, a Sinatra photo-printing page whose 'click here!' link is /printer (HTTP Basic auth) and whose linked photobomb.js hard-codes pH0t0:b0Mb! in a comment for tech support; way in is command injection in /printer's filetype parameter (no CVE); sudo cleanup.sh PATH hijack for root", None,
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "nginx", "1.18.0", extrainfo="Ubuntu",
        scripts={"http-server-header": "nginx/1.18.0 (Ubuntu)",
                 "http-title": "Did not follow redirect to http://photobomb.htb/"},
        pages={"/": {"status": 302, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Location": "http://photobomb.htb/", "Content-Type": "text/html", "Content-Length": "154"}, "body": ""},
               "http://photobomb.htb/": {"status": 200,
                                         "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Date": "Sat, 04 Feb 2023 20:10:36 GMT", "Content-Type": "text/html;charset=utf-8", "Connection": "close",
                                                     "X-Xss-Protection": "1; mode=block", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Content-Length": "843"},
                                         "body": "<title>Photobomb</title>\n<script src=\"photobomb.js\"></script>\nPhotobomb\nWelcome to your new Photobomb franchise!\nYou will soon be making an amazing income selling premium photographic gifts.\nTo get started, <a class=\"creds\" href=\"/printer\">click here!</a> to go to the printer page. The credentials are in the welcome pack."},  # body reconstructed from the screenshot and prose; headers quoted
               "http://photobomb.htb/photobomb.js": {"status": 200, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Content-Type": "application/javascript"},
                                                     "body": "function init() {\n  // Jameson: pre-populate creds for tech support as they keep forgetting them and emailing me\n  if (document.cookie.match(/^(.*;)?\\s*isPhotoBombTechSupport\\s*=\\s*[^;]+(.*)?$/)) {\n    document.getElementsByClassName('creds')[0].setAttribute('href','http://pH0t0:b0Mb!@photobomb.htb/printer');\n  }\n}\nwindow.onload = init;"},
               "http://photobomb.htb/printer": {"status": 401, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "WWW-Authenticate": "Basic realm=\"Admin Area\"", "Content-Type": "text/html;charset=utf-8"},
                                                "body": "Unauthorized"}})],  # reconstructed: write-up shows the Basic auth prompt
     {"version": [(80, "nginx", "1.18.0"), (80, "sinatra", "")], "creds": [(80, "pH0t0:b0Mb!")], "visible": "page"}),
]
