"""Batch 12 hold-out (built 2026-12-21): 16 boxes with a known CVE/EDB/default-cred foothold plus 4 CONTROL boxes whose way in is neither, transcribed from public write-ups (0xdf.gitlab.io where it exists; the Proving Grounds / VulnHub boxes come from the write-ups cited above each entry). Built blind: no searchmap run, no engine data read, nothing under smap/ opened. Same shape as corpus_b9/b10/b11: (name, expected ids or None, [services], {"version", "creds", "visible"}); "visible" = where the vulnerable product+version (or cred) first becomes readable to an unauthenticated scan, judged from the write-up alone (banner / page / brute / manual). pages={} holds only what the write-up shows an unauthenticated browser/curl seeing without a wordlist (/, redirect target, robots.txt and its dirs, nav-linked pages, linked vhosts); wordlist-only paths and fuzzed vhosts are left out on purpose. Lines marked "reconstructed" carry text the write-up only showed as a screenshot or described in prose; everything else is quoted."""
S = lambda port, name, product="", version="", **kw: dict(port=port, name=name, product=product, version=version, **kw)

BOXES_B12 = [
    # https://0xdf.gitlab.io/2024/07/27/htb-wifinetictwo.html  (the 8080 fingerprint is the Flask redirect to /login; the login page is OpenPLC whose docs give openplc/openplc; the Hardware page's C editor is CVE-2021-31630)
    ("B12 wifinetictwo: Ubuntu 20.04 with SSH and a Werkzeug/1.0.1 Python/2.7.18 http-proxy on 8080 that redirects to /login, an OpenPLC Runtime login; the documented default openplc:openplc works and the authenticated 'Hardware Layer Code Box' command injection (CVE-2021-31630) compiles a C reverse shell into the PLC program", ["CVE-2021-31630"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.11", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(8080, "http-proxy", "Werkzeug", "1.0.1", extrainfo="Python/2.7.18",  # nmap printed the fingerprint 'Werkzeug/1.0.1 Python/2.7.18' in the VERSION column
        scripts={"fingerprint-strings": "FourOhFourRequest:\n  HTTP/1.0 404 NOT FOUND\n  content-type: text/html; charset=utf-8\n  content-length: 232\n  vary: Cookie\n  set-cookie: session=eyJfcGVybWFuZW50Ijp0cnVlfQ.ZpLPLA.voc5RR14gKmA91BVPCrgM8HY4T0; Expires=Sat, 13-Jul-2024 19:07:04 GMT; HttpOnly; Path=/\n  server: Werkzeug/1.0.1 Python/2.7.18\n  date: Sat, 13 Jul 2024 19:02:04 GMT\n  <!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n  <title>404 Not Found</title>\n  <h1>Not Found</h1>\n  <p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\nGetRequest:\n  HTTP/1.0 302 FOUND\n  content-type: text/html; charset=utf-8\n  content-length: 219\n  location: http://0.0.0.0:8080/login\n  vary: Cookie\n  set-cookie: session=eyJfZnJlc2giOmZhbHNlLCJfcGVybWFuZW50Ijp0cnVlfQ.ZpLPLA.dkJBbhNDkmNpHHZoLh5B180Z-Nc; Expires=Sat, 13-Jul-2024 19:07:04 GMT; HttpOnly; Path=/\n  server: Werkzeug/1.0.1 Python/2.7.18\n  date: Sat, 13 Jul 2024 19:02:04 GMT\n  <!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n  <title>Redirecting...</title>\n  <h1>Redirecting...</h1>\n  <p>You should be redirected automatically to target URL: <a href=\"/login\">/login</a>. If not click the link.\nHTTPOptions:\n  HTTP/1.0 200 OK\n  content-type: text/html; charset=utf-8\n  allow: HEAD, OPTIONS, GET\n  vary: Cookie\n  set-cookie: session=eyJfcGVybWFuZW50Ijp0cnVlfQ.ZpLPLA.voc5RR14gKmA91BVPCrgM8HY4T0; Expires=Sat, 13-Jul-2024 19:07:04 GMT; HttpOnly; Path=/\n  content-length: 0\n  server: Werkzeug/1.0.1 Python/2.7.18\n  date: Sat, 13 Jul 2024 19:02:04 GMT\nRTSPRequest:\n  HTTP/1.1 400 Bad request\n  content-length: 90\n  cache-control: no-cache\n  content-type: text/html\n  connection: close\n  <html><body><h1>400 Bad request</h1>\n  Your browser sent an invalid request.\n  </body></html>",
                 "http-server-header": "Werkzeug/1.0.1 Python/2.7.18",
                 "http-title": "Site doesn't have a title (text/html; charset=utf-8).\nRequested resource was http://10.10.11.7:8080/login"},
        reply="HTTP/1.0 302 FOUND",
        pages={"/": {"status": 302, "headers": {"content-type": "text/html; charset=utf-8", "content-length": "219", "location": "http://0.0.0.0:8080/login", "vary": "Cookie",
                                                 "set-cookie": "session=eyJfZnJlc2giOmZhbHNlLCJfcGVybWFuZW50Ijp0cnVlfQ.ZpLPLA.dkJBbhNDkmNpHHZoLh5B180Z-Nc; Expires=Sat, 13-Jul-2024 19:07:04 GMT; HttpOnly; Path=/",
                                                 "server": "Werkzeug/1.0.1 Python/2.7.18", "date": "Sat, 13 Jul 2024 19:02:04 GMT"},
                     "body": "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<title>Redirecting...</title>\n<h1>Redirecting...</h1>\n<p>You should be redirected automatically to target URL: <a href=\"/login\">/login</a>.  If not click the link."},
               "/login": {"status": 200, "headers": {"content-type": "text/html; charset=utf-8", "content-length": "4550", "vary": "Cookie",
                                                     "set-cookie": "session=eyJfZnJlc2giOmZhbHNlLCJfcGVybWFuZW50Ijp0cnVlfQ.ZpLP5Q.PjCKk3t7hzmXdbSW6FqZ8dJH6e8; Expires=Sat, 13-Jul-2024 19:10:09 GMT; HttpOnly; Path=/",
                                                     "server": "Werkzeug/1.0.1 Python/2.7.18", "date": "Sat, 13 Jul 2024 19:05:09 GMT"},
                          "body": "<title>OpenPLC</title>\nOpenPLC\nOpenPLC Runtime\nUsername\nPassword\nLogin\n/static/openplc_logo.png"}})],  # headers quoted from the write-up's curl; body reconstructed from the screenshot (write-up only says 'a login page for OpenPLC')
     {"version": [(8080, "openplc", ""), (8080, "werkzeug", "1.0.1")], "creds": [(8080, "openplc:openplc")], "visible": "page"}),

    # https://n16hth4wk07.github.io/posts/OSCP/quakerjack.html  (PG Practice QuackerJack; -sCV lines from this write-up, whose plain-HTTP probe of 8081 got '400 Bad Request' because the port is TLS)
    # https://jayngng.github.io/blog/quackerjack-ospg  (same ports with 8081 as ssl/http; the rConfig login page shows 'Version 3.9.4'; default admin:admin is documented but does not work here)
    ("B12 quackerjack: CentOS 7 with anonymous vsftpd 3.0.2, Apache 2.4.6 CentOS test page on 80, Samba 4.10.4, MariaDB and an HTTPS Apache on 8081 serving an rConfig login whose page prints Version 3.9.4; the unauthenticated commands.inc.php SQLi (EDB-48261) dumps admin's MD5 (abgrtyu) and the authenticated search.crud.php command injection (EDB-48241) gives a shell as apache", ["EDB-48241", "EDB-48261"],
     [S(21, "ftp", "vsftpd", "3.0.2",
        scripts={"ftp-syst": "STAT: \nFTP server status:\n     Connected to ::ffff:192.168.45.205\n     Logged in as ftp\n     TYPE: ASCII\n     No session bandwidth limit\n     Session timeout in seconds is 300\n     Control connection is plain text\n     Data connections will be plain text\n     At session startup, client count was 3\n     vsFTPd 3.0.2 - secure, fast, stable\nEnd of status",
                 "ftp-anon": "Anonymous FTP login allowed (FTP code 230)\nCan't get directory listing: TIMEOUT"}),
      S(22, "ssh", "OpenSSH", "7.4", extrainfo="protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.6", extrainfo="(CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
        scripts={"http-server-header": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
                 "http-methods": "Potentially risky methods: TRACE",
                 "http-title": "Apache HTTP Server Test Page powered by CentOS"},
        pages={"/": {"status": 403, "headers": {"Server": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16", "Content-Type": "text/html; charset=UTF-8"},
                     "body": "<title>Apache HTTP Server Test Page powered by CentOS</title>\nTesting 123..\nThis page is used to test the proper operation of the Apache HTTP server after it has been installed."}}),  # reconstructed: the stock CentOS test page nmap titled
      S(111, "rpcbind", "", "2-4", extrainfo="RPC #100000",
        scripts={"rpcinfo": "program version    port/proto  service\n100000  2,3,4        111/tcp   rpcbind\n100000  2,3,4        111/udp   rpcbind\n100000  3,4          111/tcp6  rpcbind\n100000  3,4          111/udp6  rpcbind"}),
      S(139, "netbios-ssn", "Samba smbd", "3.X - 4.X", extrainfo="workgroup: SAMBA"),
      S(445, "netbios-ssn", "Samba smbd", "4.10.4", extrainfo="workgroup: SAMBA",
        scripts={"smb-os-discovery": "OS: Windows 6.1 (Samba 4.10.4)\nComputer name: quackerjack\nNetBIOS computer name: QUACKERJACK\\x00\nDomain name: \\x00\nFQDN: quackerjack\nSystem time: 2024-03-08T09:35:43-05:00",
                 "smb-security-mode": "account_used: guest\nauthentication_level: user\nchallenge_response: supported\nmessage_signing: disabled (dangerous, but default)",
                 "smb2-security-mode": "3:1:1: \nMessage signing enabled but not required"}),
      S(3306, "mysql", "MariaDB", extrainfo="unauthorized"),
      S(8081, "ssl/http", "Apache httpd", "2.4.6", extrainfo="(CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
        scripts={"http-server-header": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
                 "http-title": "400 Bad Request"},  # the n16hth4wk07 scan probed 8081 as plain http and got Apache's 'speaking plain HTTP to an SSL-enabled server port' 400; jayngng's scan names it ssl/http
        pages={"/": {"status": 400, "headers": {"Server": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16", "Content-Type": "text/html; charset=iso-8859-1"},
                     "body": "<title>400 Bad Request</title>\nBad Request\nYour browser sent a request that this server could not understand.\nReason: You're speaking plain HTTP to an SSL-enabled server port.\nInstead use the HTTPS scheme to access this URL, please."},  # reconstructed: Apache's standard plain-HTTP-on-TLS error behind nmap's '400 Bad Request' title
               "https://192.168.185.57:8081/": {"status": 302, "headers": {"Server": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16", "Location": "https://192.168.185.57:8081/login.php", "Content-Type": "text/html; charset=UTF-8"}, "body": ""},  # reconstructed: write-ups say the root 'redirected to a login page'
               "https://192.168.185.57:8081/login.php": {"status": 200, "headers": {"Server": "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16", "Content-Type": "text/html; charset=UTF-8"},
                                                          "body": "<title>rConfig - Configuration Management</title>\nrConfig\nRunning rConfig - Configuration Management.\nVersion 3.9.4\nUsername\nPassword\nLogin\nrConfig is a free open source network device configuration management utility"}})],  # reconstructed from the jayngng screenshot ('Running rConfig - Configuration Management. Version 3.9.4')
     {"version": [(8081, "rconfig", "3.9.4"), (80, "php", "5.4.16"), (80, "apache", "2.4.6")], "creds": [(8081, "admin:abgrtyu"), (21, "anonymous:")], "visible": "page"}),

    # https://crazyeights225.github.io/sunrise  (VulnHub / PG Play Sunset: Sunrise; -A -p- lines from this write-up; its 8080 fingerprint-strings block is cut off after the header line, so the body below is reconstructed from how Weborf answers GET /)
    # https://laf3r.github.io/sunset-sunrise-walkthrough  (same chain: Weborf 0.12.2 traversal reads .mysql_history for weborf:iheartrainbows44, then SSH)
    ("B12 sunrise: Debian 10 with SSH, a default 'Welcome to nginx!' on 80, a MariaDB that refuses remote hosts and a Weborf (GNU/Linux) http-proxy on 8080 whose directory listing footer reads 'Generated by Weborf/0.12.2'; the Weborf 0.12.2 ..%2f directory traversal (EDB-14925) reads /etc/passwd and weborf's .mysql_history password, reused over SSH", ["EDB-14925"],
     [S(22, "ssh", "OpenSSH", "7.9p1 Debian 10+deb10u1", extrainfo="protocol 2.0"),
      S(80, "http", "nginx", "1.14.2",
        scripts={"http-server-header": "nginx/1.14.2",
                 "http-title": "Welcome to nginx!"},
        pages={"/": {"status": 200, "headers": {"Server": "nginx/1.14.2", "Content-Type": "text/html"},
                     "body": "<title>Welcome to nginx!</title>\nWelcome to nginx!\nIf you see this page, the nginx web server is successfully installed and working. Further configuration is required."}}),  # reconstructed: write-up says 80 shows the default nginx page
      S(3306, "mysql", "",
        scripts={"fingerprint-strings": "NULL:\n  Host '192.168.56.1' is not allowed to connect to this MariaDB server"},
        reply="Host '192.168.56.1' is not allowed to connect to this MariaDB server"),  # nmap printed 'mysql?'
      S(8080, "http-proxy", "Weborf", extrainfo="GNU/Linux",
        scripts={"fingerprint-strings": "GetRequest:\n  HTTP/1.1 200 OK\n  Server: Weborf (GNU/Linux)\n  Content-Type: text/html\n  Connection: close\n  <html><head><title>Index of /</title></head><body><h1>Index of /</h1><table>\n  </table><p>Generated by Weborf/0.12.2 (GNU/Linux)</p></body></html>",  # reconstructed: the write-up shows '| fingerprint-strings:' for 8080 and then cuts the block; this is Weborf 0.12.2's listing response
                 "http-server-header": "Weborf (GNU/Linux)"},  # reconstructed
        reply="HTTP/1.1 200 OK",
        pages={"/": {"status": 200, "headers": {"Server": "Weborf (GNU/Linux)", "Content-Type": "text/html"},
                     "body": "<title>Index of /</title>\nIndex of /\nGenerated by Weborf/0.12.2 (GNU/Linux)"}})],  # reconstructed: write-up shows the 8080 listing as a screenshot and prose ('we find weborf running' with its version)
     {"version": [(8080, "weborf", "0.12.2")], "creds": [(22, "weborf:iheartrainbows44")], "visible": "banner"}),

    # https://0xdf.gitlab.io/2021/02/13/htb-jewel.html  (8000 redirects to /gitweb/ whose single project 'BLOG!' is the Rails source; its Gemfile pins rails = 5.2.2.1; the redis-cached username is the deserialization sink)
    ("B12 jewel: Debian 10 with SSH, Apache 2.4.38 on 8000 redirecting to /gitweb/ (gitweb/2.20.1, one project BL0G! whose Gemfile pins rails '= 5.2.2.1') and nginx 1.14.2 + Phusion Passenger 6.0.6 on 8080 serving that Rails blog with sign-up; the Rails 5.2.2.1 MemCacheStore/RedisCacheStore deserialization (CVE-2020-8165) via the profile username gives a shell as bill", ["CVE-2020-8165"],
     [S(22, "ssh", "OpenSSH", "7.9p1 Debian 10+deb10u2", extrainfo="protocol 2.0"),
      S(8000, "http", "Apache httpd", "2.4.38",
        scripts={"http-generator": "gitweb/2.20.1 git/2.20.1",
                 "http-open-proxy": "Potentially OPEN proxy.\nMethods supported:CONNECTION",
                 "http-server-header": "Apache/2.4.38 (Debian)",
                 "http-title": "10.10.10.211 Git\nRequested resource was http://10.10.10.211:8000/gitweb/"},
        pages={"/": {"status": 302, "headers": {"Server": "Apache/2.4.38 (Debian)", "Location": "http://10.10.10.211:8000/gitweb/", "Content-Type": "text/html; charset=iso-8859-1"}, "body": ""},  # reconstructed: nmap's 'Requested resource was .../gitweb/' is the evidence of the redirect
               "/gitweb/": {"status": 200, "headers": {"Server": "Apache/2.4.38 (Debian)", "Content-Type": "text/html; charset=utf-8"},
                            "body": "<meta name=\"generator\" content=\"gitweb/2.20.1 git/2.20.1\"/>\n<title>10.10.10.211 Git</title>\nprojects\n<a href=\"/gitweb/?p=.git;a=summary\">.git</a>\nBLOG!\nsummary | shortlog | log | commit | commitdiff | tree | snapshot"},  # reconstructed: write-up shows gitweb with the single 'BLOG!' project, its log/commit/snapshot links
               "/gitweb/?p=.git;a=blob_plain;f=Gemfile": {"status": 200, "headers": {"Server": "Apache/2.4.38 (Debian)", "Content-Type": "text/plain; charset=utf-8"},
                                                           "body": "source 'https://rubygems.org'\ngit_source(:github) { |repo| \"https://github.com/#{repo}.git\" }\n\nruby '2.5.5'\n\n# Bundle edge Rails instead: gem 'rails', github: 'rails/rails'\ngem 'rails', '= 5.2.2.1'\n# Use postgresql as the database for Active Record\ngem 'pg', '>= 0.18', '< 2.0'\n# Use Puma as the app server\ngem 'puma', '~> 3.11'\ngem 'redis', '~> 4.0'\ngem 'bcrypt', '~> 3.1.7'\ngem 'jquery-rails', '= 4.3.3'\ngem 'bootstrap', '~> 4.5.0'\ngem 'popper_js', '1.16.0'\ngem 'will_paginate', '3.3.0'\ngem 'bootstrap-will_paginate', '1.0.0'"}}),  # Gemfile text quoted from the write-up (abridged); it is reached by clicking tree -> Gemfile inside gitweb, URL form reconstructed
      S(8080, "http", "nginx", "1.14.2", extrainfo="Phusion Passenger 6.0.6",
        scripts={"http-server-header": "nginx/1.14.2 + Phusion Passenger 6.0.6",
                 "http-title": "BL0G!"},
        pages={"/": {"status": 200,
                     "headers": {"Content-Type": "text/html; charset=utf-8", "Connection": "close", "Status": "200 OK", "Cache-Control": "max-age=0, private, must-revalidate",
                                 "Referrer-Policy": "strict-origin-when-cross-origin", "X-Permitted-Cross-Domain-Policies": "none", "X-XSS-Protection": "1; mode=block",
                                 "X-Request-Id": "064f5951-ebea-414b-adf8-2e19ea28e0cd", "X-Download-Options": "noopen", "ETag": "W/\"6aa2da211c9effebaaf199d9cdce2145\"",
                                 "X-Frame-Options": "SAMEORIGIN", "X-Runtime": "0.006701", "X-Content-Type-Options": "nosniff", "Date": "Sat, 07 Nov 2020 21:17:18 GMT",
                                 "Set-Cookie": "_session_id=b41cd847588d73f52283a1a0261424c0; path=/; expires=Sat, 07 Nov 2020 21:22:18 GMT; HttpOnly",
                                 "X-Powered-By": "Phusion Passenger 6.0.6", "Server": "nginx/1.14.2 + Phusion Passenger 6.0.6", "Content-Length": "2088"},
                     "body": "<title>BL0G!</title>\nBL0G!\n<a href=\"/articles\">Articles</a>\n<a href=\"/signup\">Sign up</a>\n<a href=\"/login\">Log in</a>\nbill\njennifer"}})],  # headers quoted; body reconstructed from the screenshot (generic blog, Articles / Sign up / Log in links, authors bill and jennifer)
     {"version": [(8080, "rails", "5.2.2.1"), (8080, "phusion passenger", "6.0.6"), (8000, "gitweb", "2.20.1")], "visible": "page"}),

    # https://0xdf.gitlab.io/2025/04/12/htb-linkvortex.html  (Apache hides its version; nmap on the linkvortex.htb vhost prints http-generator Ghost 5.58 and Ghost's standard robots.txt; the dev vhost with the .git repo is ffuf-found, so it is left out of pages; the password comes from a modified unit test in that repo)
    ("B12 linkvortex: Ubuntu 22.04 with SSH and a versionless Apache redirecting to linkvortex.htb, a Ghost blog 'BitByBit Hardware' (X-Powered-By: Express, generator meta Ghost 5.58, Ghost robots.txt with /ghost/ the login); admin@linkvortex.htb's password sits in a staged unit-test diff in the ffuf-found dev vhost's .git, then the authenticated symlink-in-zip import (CVE-2023-40028) reads arbitrary files incl. config.production.json", ["CVE-2023-40028"],
     [S(22, "ssh", "OpenSSH", "8.9p1 Ubuntu 3ubuntu0.10", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd",
        scripts={"http-server-header": "Apache",
                 "http-title": "Did not follow redirect to http://linkvortex.htb/"},
        pages={"/": {"status": 301, "headers": {"Server": "Apache", "Location": "http://linkvortex.htb/", "Content-Type": "text/html; charset=iso-8859-1"}, "body": ""},  # reconstructed: nmap only records the unfollowed redirect
               "http://linkvortex.htb/": {"status": 200,
                                          "headers": {"Date": "Mon, 07 Apr 2025 14:51:02 GMT", "Server": "Apache", "X-Powered-By": "Express", "Cache-Control": "public, max-age=0",
                                                      "Content-Type": "text/html; charset=utf-8", "ETag": "W/\"2f74-JxNFE2kxjbSyp56dTnXV2ZFbE3w\"", "Vary": "Accept-Encoding",
                                                      "Keep-Alive": "timeout=5, max=100", "Connection": "Keep-Alive", "Content-Length": "12148"},
                                          "body": "<title>BitByBit Hardware</title>\n<meta name=\"generator\" content=\"Ghost 5.58\" />\n<link rel=\"alternate\" type=\"application/rss+xml\" title=\"BitByBit Hardware\" href=\"http://linkvortex.htb/rss/\">\nBitByBit Hardware\nadmin\n/assets/built/screen.css?v=\nPowered by Ghost"},  # headers quoted; body reconstructed from the screenshot and prose (posts by 'admin', footer 'powered by Ghost', generator meta is what nmap's http-generator read)
               "http://linkvortex.htb/robots.txt": {"status": 200, "headers": {"Server": "Apache", "X-Powered-By": "Express", "Content-Type": "text/plain; charset=utf-8"},
                                                    "body": "User-agent: *\nSitemap: http://linkvortex.htb/sitemap.xml\nDisallow: /ghost/\nDisallow: /p/\nDisallow: /email/\nDisallow: /r/"},  # reconstructed: write-up says it is 'the standard Ghost CMS robots.txt'; nmap listed the four disallows
               "http://linkvortex.htb/ghost/": {"status": 200, "headers": {"Server": "Apache", "X-Powered-By": "Express", "Content-Type": "text/html; charset=utf-8"},
                                                "body": "<title>Ghost Admin</title>\nSign in\nEmail address\nPassword\nSign in\nForgot?"}})],  # reconstructed: write-up shows the /ghost sign-in form as a screenshot
     {"version": [(80, "ghost", "5.58")], "creds": [(80, "admin@linkvortex.htb:OctopiFociPilfer45")], "visible": "page"}),

    # https://0xdf.gitlab.io/2025/07/12/htb-dog.html  (nmap's -sC pass itself shows the Backdrop generator, robots.txt and the exposed .git; /core/ is a robots-listed dir with listing enabled and its profiles/testing/testing.info prints version = 1.27.1; settings.php in the dumped repo holds the DB password that tiffany reuses)
    ("B12 dog: Ubuntu 20.04 with SSH and Apache 2.4.41 serving a Backdrop CMS dog blog 'Home | Dog' (X-Generator: Backdrop CMS 1, 22-entry robots.txt, listable /core/ whose profiles/testing/testing.info says 1.27.1) with an exposed .git nmap flags; the repo's settings.php password works for tiffany (named in a config JSON) and the authenticated module upload (EDB-52021, Backdrop 1.27.1) drops a webshell", ["EDB-52021"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.11", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.41", extrainfo="(Ubuntu)",
        scripts={"http-title": "Home | Dog",
                 "http-robots.txt": "22 disallowed entries (15 shown)\n/core/ /profiles/ /README.md /web.config /admin \n/comment/reply /filter/tips /node/add /search /user/register \n/user/password /user/login /user/logout /?q=admin /?q=comment/reply",
                 "http-server-header": "Apache/2.4.41 (Ubuntu)",
                 "http-generator": "Backdrop CMS 1 (https://backdropcms.org)",
                 "http-git": "10.10.11.58:80/.git/\n  Git repository found!\n  Repository description: Unnamed repository; edit this file 'description' to name the...\n  Last commit message: todo: customize url aliases.  reference:https://docs.backdro..."},
        pages={"/": {"status": 200,
                     "headers": {"Date": "Wed, 19 Feb 2025 21:14:03 GMT", "Server": "Apache/2.4.41 (Ubuntu)", "X-Backdrop-Cache": "HIT", "Etag": "\"1739999544-gzip\"", "Content-Language": "en",
                                 "X-Frame-Options": "SAMEORIGIN", "X-Generator": "Backdrop CMS 1 (https://backdropcms.org)", "Cache-Control": "public, max-age=300",
                                 "Last-Modified": "Wed, 19 Feb 2025 21:12:24 +0000", "Expires": "Fri, 16 Jan 2015 07:50:00 GMT", "Vary": "Cookie,Accept-Encoding",
                                 "Content-Length": "13332", "Content-Range": "0-3638/3639", "Keep-Alive": "timeout=5, max=100", "Connection": "Keep-Alive", "Content-Type": "text/html; charset=utf-8"},
                     "body": "<meta name=\"Generator\" content=\"Backdrop CMS 1 (https://backdropcms.org)\" />\n<title>Home | Dog</title>\nDog\nHome\nAbout\n<a href=\"/user/login\">Log in</a>\nsupport@dog.htb\n/core/misc/\n/files/\nPowered by Backdrop CMS"},  # headers quoted; body reconstructed from the screenshots and prose (dog blog, About page with support@dog.htb, footer 'running in Backdrop CMS')
               "/robots.txt": {"status": 200, "headers": {"Server": "Apache/2.4.41 (Ubuntu)", "Content-Type": "text/plain"},
                               "body": "#\n# robots.txt\n#\nUser-agent: *\nCrawl-delay: 10\n# Directories\nDisallow: /core/\nDisallow: /profiles/\n# Files\nDisallow: /README.md\nDisallow: /web.config\n# Paths (clean URLs)\nDisallow: /admin\nDisallow: /comment/reply\nDisallow: /filter/tips\nDisallow: /node/add\nDisallow: /search\nDisallow: /user/register\nDisallow: /user/password\nDisallow: /user/login\nDisallow: /user/logout\n# Paths (no clean URLs)\nDisallow: /?q=admin\nDisallow: /?q=comment/reply\nDisallow: /?q=filter/tips\nDisallow: /?q=node/add\nDisallow: /?q=search\nDisallow: /?q=user/password\nDisallow: /?q=user/register\nDisallow: /?q=user/login\nDisallow: /?q=user/logout"},  # reconstructed: the stock Backdrop robots.txt whose first 15 entries nmap printed
               "/core/": {"status": 200, "headers": {"Server": "Apache/2.4.41 (Ubuntu)", "Content-Type": "text/html;charset=UTF-8"},
                          "body": "<title>Index of /core</title>\nIndex of /core\nincludes/\nlayouts/\nmisc/\nmodules/\nprofiles/\nscripts/\nthemes/\nauthorize.php\ncron.php\ninstall.php\nupdate.php"},  # reconstructed: write-up says every directory without an index.php has listing enabled
               "/core/profiles/testing/testing.info": {"status": 200, "headers": {"Server": "Apache/2.4.41 (Ubuntu)", "Content-Type": "application/octet-stream"},
                                                        "body": "name = Testing\ndescription = Minimal profile for running tests. Includes absolutely required modules only.\nversion = BACKDROP_VERSION\nbackdrop = 1.x\ntype = profile\nhidden = TRUE\n\ndependencies[] = layout\n\n; Added by Backdrop CMS packaging script on 2024-03-07\nproject = backdrop\nversion = 1.27.1\ntimestamp = 1709862662"},  # body quoted; reached by clicking through the /core/ listing
               "/.git/": {"status": 200, "headers": {"Server": "Apache/2.4.41 (Ubuntu)", "Content-Type": "text/html;charset=UTF-8"},
                          "body": "<title>Index of /.git</title>\nIndex of /.git\nHEAD\nconfig\ndescription\nhooks/\nindex\ninfo/\nlogs/\nobjects/\nrefs/"},  # reconstructed: nmap's http-git found the repo and git-dumper fetched these paths
               "/user/login": {"status": 200, "headers": {"Server": "Apache/2.4.41 (Ubuntu)", "X-Generator": "Backdrop CMS 1 (https://backdropcms.org)", "Content-Type": "text/html; charset=utf-8"},
                               "body": "<title>Log in | Dog</title>\nLog in\nUsername or email address\nPassword\nLog in\nReset password"}})],  # reconstructed: write-up says the login takes username or email and the reset tab leaks valid usernames
     {"version": [(80, "backdrop cms", "1.27.1")], "creds": [(80, "tiffany:BackDropJ2024DS2024")], "visible": "page"}),

    # https://0xdf.gitlab.io/2025/01/28/htb-strutted.html  (the landing page's Download button serves strutted.zip: Dockerfile, tomcat-users.xml and the app source whose pom.xml pins struts2.version 6.3.0.1; a 404 path returns the main page with 200)
    ("B12 strutted: Ubuntu 22.04 with SSH and nginx 1.18.0 redirecting to strutted.htb, a Java image-sharing site (JSESSIONID on /) whose 'Download' button serves strutted.zip with the Dockerfile (tomcat:9.0), tomcat-users.xml (admin:skqKY6360z!Y) and pom.xml pinning Struts 6.3.0.1; the Struts file-upload path traversal (CVE-2024-53677, top.UploadFileName) drops a JSP webshell", ["CVE-2024-53677"],
     [S(22, "ssh", "OpenSSH", "8.9p1 Ubuntu 3ubuntu0.10", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "nginx", "1.18.0", extrainfo="Ubuntu",
        scripts={"http-title": "Did not follow redirect to http://strutted.htb/",
                 "http-server-header": "nginx/1.18.0 (Ubuntu)"},
        pages={"/": {"status": 301, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Location": "http://strutted.htb/", "Content-Type": "text/html"}, "body": ""},  # reconstructed: nmap only records the unfollowed redirect
               "http://strutted.htb/": {"status": 200,
                                        "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Date": "Sat, 25 Jan 2025 11:45:47 GMT", "Content-Type": "text/html;charset=UTF-8", "Connection": "keep-alive",
                                                    "Vary": "Sec-Fetch-Dest,Sec-Fetch-Mode,Sec-Fetch-Site,Sec-Fetch-User", "Cross-Origin-Embedder-Policy-Report-Only": "require-corp",
                                                    "Cross-Origin-Opener-Policy": "same-origin", "Set-Cookie": "JSESSIONID=050FF7206B1F82DE392418CADE3D3ADA; Path=/; HttpOnly",
                                                    "Content-Language": "en-US", "Content-Length": "5197"},
                                        "body": "<title>Strutted</title>\nStrutted\n<a href=\"/about.action\">About</a>\n<a href=\"/download.action\">Download</a>\nUpload an image\n<form action=\"/upload.action\" method=\"post\" enctype=\"multipart/form-data\">\nDownload our Docker image to see how the platform is configured"},  # headers quoted; body reconstructed from the screenshots and the .class names (AboutAction, DownloadAction, upload.action) in the write-up
               "http://strutted.htb/download.action": {"status": 200, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Content-Type": "application/zip", "Content-Disposition": "attachment; filename=\"strutted.zip\""},
                                                       "body": "strutted.zip: context.xml  Dockerfile  README.md  strutted/  tomcat-users.xml\nDockerfile:\nFROM --platform=linux/amd64 openjdk:17-jdk-alpine\nRUN apk add --no-cache maven\nCOPY strutted /tmp/strutted\nRUN mvn clean package\nFROM tomcat:9.0\nCOPY --from=0 /tmp/strutted/target/strutted-1.0.0.war /usr/local/tomcat/webapps/ROOT.war\nCOPY ./tomcat-users.xml /usr/local/tomcat/conf/tomcat-users.xml\nEXPOSE 8080\ntomcat-users.xml:\n<user username=\"admin\" password=\"skqKY6360z!Y\" roles=\"manager-gui,admin-gui\"/>\nstrutted/pom.xml:\n<struts2.version>6.3.0.1</struts2.version>\n<artifactId>struts2-core</artifactId>\n<version>${struts2.version}</version>"}})],  # zip listing, Dockerfile, tomcat-users.xml and pom.xml lines quoted from the write-up; the URL and headers of the download are reconstructed (write-up: 'Clicking Download at the top right downloads strutted.zip')
     {"version": [(80, "struts", "6.3.0.1"), (80, "tomcat", "9.0")], "creds": [(80, "admin:skqKY6360z!Y")], "visible": "page"}),

    # https://jhalon.github.io/vulnhub-kioptrix5  (VulnHub Kioptrix: 2014 (#5); -sS -A lines, the / source with the pChart comment, httpd.conf and the phptax module from this write-up; 22 is closed)
    ("B12 kioptrix2014: FreeBSD 9 with only Apache 2.2.21 (mod_ssl/2.2.21 OpenSSL/0.9.8q DAV/2 PHP/5.3.8) on 80 and 8080; / is 'It works!' with an HTML comment pointing at pChart2.1.3/index.php, whose directory traversal (EDB-31173) reads httpd.conf showing 8080 only answers User-Agent Mozilla/4.0 and serves /phptax/, exploited with the PhpTax 0.8 RCE (EDB-25849)", ["EDB-31173", "EDB-25849"],
     [S(80, "http", "Apache httpd", "2.2.21", extrainfo="(FreeBSD) mod_ssl/2.2.21 OpenSSL/0.9.8q DAV/2 PHP/5.3.8",
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.2.21 (FreeBSD) mod_ssl/2.2.21 OpenSSL/0.9.8q DAV/2 PHP/5.3.8", "Content-Type": "text/html", "Content-Length": "152", "ETag": "\"105c6-98-4f5b9f4fc0d00\""},
                     "body": "<html>\n <head>\n  <!--\n  <META HTTP-EQUIV=\"refresh\" CONTENT=\"5;URL=pChart2.1.3/index.php\">\n  -->\n </head>\n\n <body>\n  <h1>It works!</h1>\n </body>\n</html>"},  # body quoted; Server/size from the nikto lines, ETag reconstructed
               "/pChart2.1.3/index.php": {"status": 200, "headers": {"Server": "Apache/2.2.21 (FreeBSD) mod_ssl/2.2.21 OpenSSL/0.9.8q DAV/2 PHP/5.3.8", "Content-Type": "text/html"},
                                          "body": "<title>pChart 2.x - Welcome</title>\npChart 2.1.3\nthe PHP charting library\nexamples/index.php\n/pChart2.1.3/examples/index.php?Action=View&Script="}}),  # reconstructed: write-up shows the pChart page as a screenshot and reads 2.1.3 off the URL
      S(8080, "http", "Apache httpd", "2.2.21", extrainfo="(FreeBSD) mod_ssl/2.2.21 OpenSSL/0.9.8q DAV/2 PHP/5.3.8",
        scripts={"http-title": "403 Forbidden"},
        pages={"/": {"status": 403, "headers": {"Server": "Apache/2.2.21 (FreeBSD) mod_ssl/2.2.21 OpenSSL/0.9.8q DAV/2 PHP/5.3.8", "Content-Type": "text/html; charset=iso-8859-1"},
                     "body": "<title>403 Forbidden</title>\nForbidden\nYou don't have permission to access / on this server."}})],  # reconstructed: write-up confirms 8080 is forbidden until the User-Agent starts with Mozilla/4.0
     {"version": [(80, "pchart", "2.1.3"), (8080, "phptax", "0.8"), (80, "apache", "2.2.21"), (80, "php", "5.3.8")], "visible": "page"}),

    # https://kir0sploit.github.io/raven2-vulnhub  (VulnHub Raven: 2; -sC -sV -p- lines from this write-up; /vendor is dirsearch-found and its VERSION file reads 5.2.16; the anarcoder PHPMailer PoC against contact.php)
    ("B12 raven2: Debian 8 with SSH, Apache 2.4.10 serving the static 'Raven Security' site (nav links a WordPress blog at /wordpress/ and contact.php) and rpcbind; dirsearch finds /vendor/ whose VERSION file says PHPMailer 5.2.16, and the contact form's PHPMailer mail() injection (CVE-2016-10033 / EDB-40974) writes a PHP backdoor into the web root", ["CVE-2016-10033", "EDB-40974"],
     [S(22, "ssh", "OpenSSH", "6.7p1 Debian 5+deb8u4", extrainfo="protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.10", extrainfo="(Debian)",
        scripts={"http-title": "Raven Security",
                 "http-methods": "Supported Methods: POST OPTIONS GET HEAD",
                 "http-server-header": "Apache/2.4.10 (Debian)"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.10 (Debian)", "Content-Type": "text/html"},
                     "body": "<title>Raven Security</title>\nRaven Security\n<a href=\"index.html\">Home</a>\n<a href=\"about.html\">About Us</a>\n<a href=\"service.html\">Services</a>\n<a href=\"team.html\">Team</a>\n<a href=\"wordpress/\">Blog</a>\n<a href=\"contact.php\">Contact</a>\nSecurity Services\n/css/\n/js/\n/img/"},  # reconstructed: write-up says it is 'the same static web page and WordPress blog' as Raven 1 (Home / About Us / Services / Team / Blog / Contact nav)
               "/contact.php": {"status": 200, "headers": {"Server": "Apache/2.4.10 (Debian)", "Content-Type": "text/html; charset=UTF-8"},
                                "body": "<title>Raven Security</title>\nContact Us\nName\nEmail\nMessage\nSend"},  # reconstructed: the PHPMailer-backed contact form named in the exploit output
               "/wordpress/": {"status": 200, "headers": {"Server": "Apache/2.4.10 (Debian)", "Link": "<http://raven.local/wordpress/wp-json/>; rel=\"https://api.w.org/\"", "Content-Type": "text/html; charset=UTF-8"},
                               "body": "<title>Raven Security &#8211; Just another WordPress site</title>\n<meta name=\"generator\" content=\"WordPress 4.8.19\" />\nRaven Security\nhttp://raven.local/wordpress/\n/wordpress/wp-content/themes/twentyseventeen/\n/wordpress/wp-includes/js/wp-embed.min.js?ver=4.8.19"}}),  # reconstructed: write-up says the blog is WordPress 4.8.19 and its links resolve to raven.local; version string per the write-up's prose
      S(111, "rpcbind", "", "2-4", extrainfo="RPC #100000",
        scripts={"rpcinfo": "program version    port/proto  service\n100000  2,3,4        111/tcp   rpcbind\n100000  2,3,4        111/udp   rpcbind\n100000  3,4          111/tcp6  rpcbind\n100000  3,4          111/udp6  rpcbind\n100024  1          39132/tcp6  status\n100024  1          39454/udp   status\n100024  1          44237/udp6  status\n100024  1          53163/tcp   status"}),
      S(53163, "status", "", "1", extrainfo="RPC #100024")],
     {"version": [(80, "phpmailer", "5.2.16"), (80, "wordpress", "4.8")], "visible": "brute"}),

    # https://chousensha.github.io/blog/2019/05/19/derpnstink  (VulnHub DerpNStink: 1; -sV lines, robots.txt entries, the gobuster /weblog hit and the wpscan Slideshow Gallery finding from this write-up; admin:admin on wp-admin)
    # https://navisk13.github.io/blog/2024/derpnstink  (the / source holds flag1 and a link to a note for stinky; /webnotes gives the derpnstink.local name)
    ("B12 derpnstink: Ubuntu 14.04 with vsftpd 3.0.2, SSH and Apache 2.4.7 serving a one-image 'DeRPnStiNK' page (flag1 and a /webnotes link in HTML comments), robots.txt disallowing /php/ and /temporary/; gobuster finds /weblog, a WordPress blog on derpnstink.local with the Slideshow Gallery 1.4.6 plugin, admin:admin logs in and the authenticated plugin upload (EDB-34681 / CVE-2014-5460) drops a PHP shell", ["EDB-34681"],
     [S(21, "ftp", "vsftpd", "3.0.2"),
      S(22, "ssh", "OpenSSH", "6.6.1p1 Ubuntu 2ubuntu2.8", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.7", extrainfo="(Ubuntu)",
        scripts={"http-robots.txt": "2 disallowed entries\n/php/ /temporary/",
                 "http-server-header": "Apache/2.4.7 (Ubuntu)",
                 "http-title": "DeRPnStiNK"},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/html"},
                     "body": "<title>DeRPnStiNK</title>\n<!-- flag1(52E37291AEDF6A46D7D0BB8A6312F4F9F1AA4975C248C3F0E008CBA09D6E9166) -->\n<!-- <a href=\"/webnotes/info.txt\">info.txt</a> -->\n<img src=\"/css/derp.png\">\n/js/\n/css/"},  # reconstructed: write-ups say the page is a single image whose source carries flag1 and a link to a webnotes page; flag text quoted from 0xkirito
               "/robots.txt": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/plain", "Content-Length": "53"},
                               "body": "User-agent: *\nDisallow: /php/\nDisallow: /temporary/"},  # reconstructed from nmap's two entries; size 53 is from the gobuster line
               "/php/": {"status": 403, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/html; charset=iso-8859-1"},
                         "body": "<title>403 Forbidden</title>\nForbidden\nYou don't have permission to access /php/ on this server."},  # write-up: 'The php folder gives a Forbidden error'
               "/temporary/": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/html"},
                               "body": "try harder!"},  # write-up: 'the temporary one just displays a try harder! message'
               "/webnotes/info.txt": {"status": 200, "headers": {"Server": "Apache/2.4.7 (Ubuntu)", "Content-Type": "text/plain"},
                                      "body": "@stinky: Hey Mr Derp, I made a few changes to the site. I decided to configure a virtual host... you need to add derpnstink.local to your hosts file to reach the blog."}})],  # reconstructed: navisk13 describes a note to stinky and says /webnotes gives the derpnstink.local name
     {"version": [(80, "slideshow-gallery", "1.4.6"), (80, "wordpress", "")], "creds": [(80, "admin:admin")], "visible": "brute"}),

    # https://www.aldeid.com/wiki/VulnHub-five86-1  (VulnHub Five86: 1; -sV lines, the quoted robots.txt and the ONA About version from this write-up; Webmin 1.920 on 10000 is present but not the way in)
    ("B12 five86-1: Debian 10 with SSH, Apache 2.4.38 serving an untitled blank page whose robots.txt disallows /ona (OpenNetAdmin login; Menu > ONA > About reads v18.1.1), and MiniServ 1.920 (Webmin) on 10000; the unauthenticated OpenNetAdmin 18.1.1 ping command injection (EDB-47691 / opennetadmin_ping_cmd_injection) gives www-data", ["EDB-47691"],
     [S(22, "ssh", "OpenSSH", "7.9p1 Debian 10+deb10u1", extrainfo="protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.38", extrainfo="(Debian)",
        scripts={"http-robots.txt": "1 disallowed entry \n/ona",
                 "http-server-header": "Apache/2.4.38 (Debian)",
                 "http-title": "Site doesn't have a title (text/html)."},
        pages={"/": {"status": 200, "headers": {"Server": "Apache/2.4.38 (Debian)", "Content-Type": "text/html"}, "body": ""},  # reconstructed: nmap says no title; the write-up goes straight to robots.txt
               "/robots.txt": {"status": 200, "headers": {"Server": "Apache/2.4.38 (Debian)", "Content-Type": "text/plain"},
                               "body": "User-agent: *\nDisallow: /ona"},
               "/ona": {"status": 301, "headers": {"Server": "Apache/2.4.38 (Debian)", "Location": "http://five86.box/ona/", "Content-Type": "text/html; charset=iso-8859-1"}, "body": ""},  # reconstructed
               "/ona/": {"status": 200, "headers": {"Server": "Apache/2.4.38 (Debian)", "Content-Type": "text/html; charset=UTF-8"},
                         "body": "<title>OpenNetAdmin :: Open Network Administration</title>\nOpenNetAdmin\nONA\nMENU\nLogin\nUsername\nPassword\nYou are NOT on the latest release version\n/ona/login.php\n/ona/include/js/"}}),  # reconstructed: write-up shows the ONA page as a screenshot and reads 'OpenNetAdmin - v18.1.1' from Menu > ONA > About
      S(10000, "http", "MiniServ", "1.920", extrainfo="Webmin httpd",
        scripts={"http-title": "Site doesn't have a title (text/html; Charset=iso-8859-1)."},
        pages={"/": {"status": 200, "headers": {"Server": "MiniServ/1.920", "Content-Type": "text/html; Charset=iso-8859-1"},
                     "body": "This web server is running in SSL mode. Try the URL <a href='https://five86:10000/'>https://five86:10000/</a> instead."}})],  # reconstructed: Webmin's plain-HTTP answer on an SSL-mode port
     {"version": [(80, "opennetadmin", "18.1.1"), (10000, "webmin", "1.920")], "visible": "page"}),

    # https://0xdf.gitlab.io/2024/12/07/htb-greenhorn.html  (the landing page footer links 'admin' -> /login.php whose footer shows pluck 4.7.18; the Gitea on 3000 lets anyone Explore the GreenHorn repo and read data/settings/pass.php; CrackStation breaks the SHA512; the cracked value is not printed in the post, iloveyou1 is the widely published crack)
    ("B12 greenhorn: Ubuntu 22.04 with SSH, nginx 1.18.0 redirecting to greenhorn.htb then to /?file=welcome-to-greenhorn (a Pluck CMS site whose footer 'admin' link is /login.php, footer 'pluck 4.7.18', password-only form) and a Gitea on 3000 (fingerprint 'GreenHorn') whose public GreenHorn repo holds data/settings/pass.php; the cracked SHA512 logs into Pluck and the authenticated module ZIP upload (CVE-2023-50564) drops a webshell", ["CVE-2023-50564"],
     [S(22, "ssh", "OpenSSH", "8.9p1 Ubuntu 3ubuntu0.10", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "nginx", "1.18.0", extrainfo="Ubuntu",
        scripts={"http-server-header": "nginx/1.18.0 (Ubuntu)",
                 "http-title": "Did not follow redirect to http://greenhorn.htb/",
                 "https-redirect": "ERROR: Script execution failed (use -d to debug)"},
        pages={"/": {"status": 301, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Location": "http://greenhorn.htb/", "Content-Type": "text/html"}, "body": ""},  # reconstructed: nmap only records the unfollowed redirect
               "http://greenhorn.htb/": {"status": 302,
                                         "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Date": "Mon, 22 Jul 2024 19:24:50 GMT", "Content-Type": "text/html;charset=utf-8", "Connection": "close",
                                                     "Set-Cookie": "PHPSESSID=74vclo8iuejb6nsfu6dufbuvek; path=/", "Expires": "Thu, 19 Nov 1981 08:52:00 GMT",
                                                     "Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache", "Location": "http://greenhorn.htb/?file=welcome-to-greenhorn", "Content-Length": "0"},
                                         "body": ""},
               "http://greenhorn.htb/?file=welcome-to-greenhorn": {"status": 200, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Content-Type": "text/html;charset=utf-8", "Set-Cookie": "PHPSESSID=74vclo8iuejb6nsfu6dufbuvek; path=/"},
                                                                   "body": "<title>Welcome to GreenHorn ! - GreenHorn</title>\n<meta name=\"generator\" content=\"pluck\" />\nGreenHorn\nWelcome to GreenHorn !\nA community of junior web developers\n<a href=\"/?file=welcome-to-greenhorn\">Welcome to GreenHorn !</a>\n<a href=\"/login.php\">admin</a>\n<a href=\"http://www.pluck-cms.org\">Powered by pluck</a>\n/data/themes/\n/data/inc/"},  # reconstructed from the screenshot and prose (site for junior web developers, footer links 'admin' and pluck)
               "http://greenhorn.htb/login.php": {"status": 200, "headers": {"Server": "nginx/1.18.0 (Ubuntu)", "Content-Type": "text/html;charset=utf-8"},
                                                  "body": "<title>Log in - GreenHorn</title>\nLog in\nPassword\n<input type=\"password\" name=\"cont1\">\nLog in\n<a href=\"http://www.pluck-cms.org\">pluck 4.7.18</a>\nPluck is © 2005-2024"}}),  # reconstructed: write-up says the /login footer shows 4.7.18 and the form takes only a password (POST cont1)
      S(3000, "ppp", "",
        scripts={"fingerprint-strings": "GenericLines, Help, RTSPRequest:\n  HTTP/1.1 400 Bad Request\n  Content-Type: text/plain; charset=utf-8\n  Connection: close\n  Request\nGetRequest:\n  HTTP/1.0 200 OK\n  Cache-Control: max-age=0, private, must-revalidate, no-transform\n  Content-Type: text/html; charset=utf-8\n  Set-Cookie: i_like_gitea=2f501491b20c0d87; Path=/; HttpOnly; SameSite=Lax\n  Set-Cookie: _csrf=CeHyP4HDfU0ic2cWqo3NzF1ww3E6MTcyMTY3NTc2NjE0MTU1MTM5Mg; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax\n  X-Frame-Options: SAMEORIGIN\n  Date: Mon, 22 Jul 2024 19:16:06 GMT\n  <!DOCTYPE html>\n  <html lang=\"en-US\" class=\"theme-auto\">\n  <head>\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>GreenHorn</title>\n  <link rel=\"manifest\" href=\"data:application/json;base64,eyJuYW1lIjoiR3JlZW5Ib3JuIiwic2hvcnRfbmFtZSI6IkdyZWVuSG9ybiIsInN0YXJ0X3VybCI6Imh0dHA6Ly9ncmVlbmhvcm4uaHRiOjMwMDAvIiwiaWNvbnMiOlt7InNyYyI6Imh0dHA6Ly9ncmVlbmhvcm4uaHRiOjMwMDAvYXNzZXRzL2ltZy9sb2dvLnBuZyIsInR5cGUiOiJpbWFnZS9wbmciLCJzaXplcyI6Ij\nHTTPOptions:\n  HTTP/1.0 405 Method Not Allowed\n  Allow: HEAD\n  Allow: GET\n  Cache-Control: max-age=0, private, must-revalidate, no-transform\n  Set-Cookie: i_like_gitea=b4543591ce6bd2a3; Path=/; HttpOnly; SameSite=Lax\n  Set-Cookie: _csrf=awMcsyMX7BpAcOmIKMMRXeMdzzE6MTcyMTY3NTc3MTU5ODUyOTU2OQ; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax\n  X-Frame-Options: SAMEORIGIN\n  Date: Mon, 22 Jul 2024 19:16:11 GMT\n  Content-Length: 0"},
        reply="HTTP/1.0 200 OK",
        pages={"/": {"status": 200, "headers": {"Cache-Control": "max-age=0, private, must-revalidate, no-transform", "Content-Type": "text/html; charset=utf-8",
                                                 "Set-Cookie": "i_like_gitea=2f501491b20c0d87; Path=/; HttpOnly; SameSite=Lax", "X-Frame-Options": "SAMEORIGIN", "Date": "Mon, 22 Jul 2024 19:16:06 GMT"},
                     "body": "<!DOCTYPE html>\n<html lang=\"en-US\" class=\"theme-auto\">\n<head>\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>GreenHorn</title>\nGitea\n<a href=\"/explore/repos\">Explore</a>\n<a href=\"/user/sign_up\">Register</a>\n<a href=\"/user/login\">Sign In</a>\nPowered by Gitea"},  # head quoted from the fingerprint; the rest reconstructed (write-up: registration open, Explore shows the GreenHorn repo without logging in)
               "/explore/repos": {"status": 200, "headers": {"Content-Type": "text/html; charset=utf-8"},
                                  "body": "<title>Explore - GreenHorn</title>\n<a href=\"/GreenAdmin/GreenHorn\">GreenAdmin/GreenHorn</a>\nPluck CMS"},  # reconstructed: the repo is the Pluck site's code
               "/GreenAdmin/GreenHorn/raw/branch/main/data/settings/pass.php": {"status": 200, "headers": {"Content-Type": "text/plain; charset=utf-8"},
                                                                                "body": "<?php\n$ww = 'd5443aef1b64544f3685bf112f6c405218c573c7279a831b1fe9612e3a4d770486743c5580556c0d838b51749de15530f87fb793afdcc689b6c39...';\n?>"}})],  # reconstructed: write-up shows pass.php holding a single $ww SHA512 hash (screenshot); hash truncated here
     {"version": [(80, "pluck", "4.7.18"), (3000, "gitea", "")], "creds": [(80, "admin:iloveyou1")], "visible": "page"}),

    # https://0xdf.gitlab.io/2025/09/20/htb-fluffy.html  (assume-breach: HTB hands out j.fleischman / J0elTHEM4n1990!; the IT share is read/write and holds Upgrade_Notice.pdf listing the unpatched CVEs; a zip with a .library-ms dropped there leaks p.agila's NetNTLMv2 to Responder)
    ("B12 fluffy: Server 2019 DC (DC01.fluffy.htb, ADCS fluffy-DC01-CA) with only AD ports and WinRM; HTB gives j.fleischman:J0elTHEM4n1990!, who can write the IT share (KeePass-2.58.zip, Everything zip, Upgrade_Notice.pdf naming the open CVEs); a zip holding a crafted .library-ms (CVE-2025-24071 / CVE-2025-24054) dropped there makes a client authenticate to Responder, p.agila's NetNTLMv2 cracks and GenericWrite leads to WinRM", ["CVE-2025-24071", "CVE-2025-24054"],
     [S(53, "domain", "Simple DNS Plus"),
      S(88, "kerberos-sec", "Microsoft Windows Kerberos", extrainfo="server time: 2025-05-22 02:12:37Z"),
      S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(389, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: fluffy.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: commonName=DC01.fluffy.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:DC01.fluffy.htb\nIssuer: commonName=fluffy-DC01-CA/domainComponent=fluffy\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: 2025-04-17T16:04:17\nNot valid after:  2026-04-17T16:04:17\nMD5:   2765:a68f:4883:dc6d:0969:5d0d:3666:c880\nSHA-1: 72f3:1d5f:e6f3:b8ab:6b0e:dd77:5414:0d0c:abfe:e681",
                 "ssl-date": "2025-05-22T02:14:01+00:00; 0s from scanner time."}),
      S(445, "microsoft-ds", ""),  # nmap printed 'microsoft-ds?'
      S(464, "kpasswd5", ""),  # nmap printed 'kpasswd5?'
      S(593, "ncacn_http", "Microsoft Windows RPC over HTTP", "1.0"),
      S(636, "ssl/ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: fluffy.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-date": "2025-05-22T02:14:01+00:00; 0s from scanner time.",
                 "ssl-cert": "Subject: commonName=DC01.fluffy.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:DC01.fluffy.htb\nIssuer: commonName=fluffy-DC01-CA/domainComponent=fluffy\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: 2025-04-17T16:04:17\nNot valid after:  2026-04-17T16:04:17\nMD5:   2765:a68f:4883:dc6d:0969:5d0d:3666:c880\nSHA-1: 72f3:1d5f:e6f3:b8ab:6b0e:dd77:5414:0d0c:abfe:e681"}),
      S(3268, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: fluffy.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: commonName=DC01.fluffy.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:DC01.fluffy.htb\nIssuer: commonName=fluffy-DC01-CA/domainComponent=fluffy\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: 2025-04-17T16:04:17\nNot valid after:  2026-04-17T16:04:17\nMD5:   2765:a68f:4883:dc6d:0969:5d0d:3666:c880\nSHA-1: 72f3:1d5f:e6f3:b8ab:6b0e:dd77:5414:0d0c:abfe:e681",
                 "ssl-date": "2025-05-22T02:14:01+00:00; 0s from scanner time."}),
      S(3269, "ssl/ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: fluffy.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-date": "2025-05-22T02:14:01+00:00; 0s from scanner time.",
                 "ssl-cert": "Subject: commonName=DC01.fluffy.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:DC01.fluffy.htb\nIssuer: commonName=fluffy-DC01-CA/domainComponent=fluffy\nPublic Key type: rsa\nPublic Key bits: 2048\nSignature Algorithm: sha256WithRSAEncryption\nNot valid before: 2025-04-17T16:04:17\nNot valid after:  2026-04-17T16:04:17\nMD5:   2765:a68f:4883:dc6d:0969:5d0d:3666:c880\nSHA-1: 72f3:1d5f:e6f3:b8ab:6b0e:dd77:5414:0d0c:abfe:e681"}),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-server-header": "Microsoft-HTTPAPI/2.0",
                 "http-title": "Not Found"}),
      S(9389, "adws", ""),
      S(49667, "unknown", ""), S(49669, "unknown", ""), S(49670, "unknown", ""), S(49672, "unknown", ""), S(49685, "unknown", ""), S(49701, "unknown", "")],  # 9389 and the high ports were only in the -p- table (the -sCV pass skipped them)
     {"version": [(445, "windows server 2019", "17763"), (389, "active directory certificate services", "")], "creds": [(445, "j.fleischman:J0elTHEM4n1990!"), (389, "j.fleischman:J0elTHEM4n1990!")], "visible": "manual"}),

    # https://thevillagehacker-security.gitbook.io/ctf-writeups/writeups/2023-08-20-proving_grounds_practice-squid  (PG Practice Squid; -sV lines for 3128 from this write-up; the WAMP page behind the proxy on 8080 links phpinfo() and phpmyadmin, root with no password)
    # https://rouvin.gitbook.io/ibreakstuff/writeups/proving-grounds-practice/windows/squid  (same path: proxy 3128 -> localhost:8080 WampServer -> phpMyAdmin root/blank -> SELECT ... INTO OUTFILE webshell in C:\wamp\www)
    ("B12 squid: Windows with nothing but a Squid 4.14 http-proxy on 3128 (its error page names the version); browsing through the proxy to localhost:8080 shows the WampServer homepage (phpinfo, phpmyadmin, adminer), phpMyAdmin takes root with an empty password and a SELECT INTO OUTFILE writes a PHP webshell into C:/wamp/www (no CVE)", None,
     [S(3128, "http-proxy", "Squid http proxy", "4.14",
        scripts={"http-server-header": "squid/4.14",
                 "http-title": "ERROR: The requested URL could not be retrieved"},
        pages={"/": {"status": 400, "headers": {"Server": "squid/4.14", "Mime-Version": "1.0", "Content-Type": "text/html;charset=utf-8", "X-Squid-Error": "ERR_INVALID_URL 0", "Via": "1.1 squid (squid/4.14)", "X-Cache": "MISS from squid"},
                     "body": "<title>ERROR: The requested URL could not be retrieved</title>\nERROR\nThe requested URL could not be retrieved\nThe following error was encountered while trying to retrieve the URL: /\nInvalid URL\nGenerated by squid (squid/4.14)"},  # reconstructed: write-ups show Squid's standard error page as a screenshot; nmap titled it
               "http://127.0.0.1:8080/": {"status": 200, "headers": {"Server": "Apache/2.4.46 (Win64) PHP/7.3.21", "X-Powered-By": "PHP/7.3.21", "Content-Type": "text/html; charset=utf-8", "Via": "1.1 squid (squid/4.14)"},
                                          "body": "<title>WAMPSERVER Homepage</title>\nWampServer\nVersion 3.2.3 - 64bit\nServer Configuration\nApache Version: 2.4.46\nPHP Version: 7.3.21\nTools\n<a href=\"?phpinfo=1\">phpinfo()</a>\n<a href=\"phpmyadmin/\">phpmyadmin</a>\n<a href=\"adminer/\">adminer</a>\nYour Projects\nYour Aliases"},  # reconstructed: write-ups show the WampServer page (System Information, PHPMyadmin link) as screenshots; the Apache/PHP build numbers are from that screenshot's usual layout, not quoted text
               "http://127.0.0.1:8080/phpmyadmin/": {"status": 200, "headers": {"Server": "Apache/2.4.46 (Win64) PHP/7.3.21", "Content-Type": "text/html; charset=utf-8", "Via": "1.1 squid (squid/4.14)"},
                                                     "body": "<title>phpMyAdmin</title>\nphpMyAdmin\nWelcome to phpMyAdmin\nUsername\nPassword\nGo"}})],  # reconstructed: the login that accepts root with no password
     {"version": [(3128, "squid", "4.14"), (8080, "phpmyadmin", ""), (8080, "wampserver", "")], "creds": [(8080, "root:")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2024/09/07/htb-mailing.html  (the landing page's 'Download Instructions' button is /download.php?file=instructions.pdf, a file read that pulls hMailServer.ini; the cracked AdministratorPassword works for SMTP auth as administrator@mailing.htb; a CVE-2024-21413 mail to maya leaks her NetNTLMv2)
    ("B12 mailing: Windows 10 (MAILING) with hMailServer SMTP/POP3/IMAP (25/110/143/465/587/993), IIS 10 PHP/8.3.3 on 80 redirecting to mailing.htb (mail-hosting site whose 'Download Instructions' button is download.php?file=instructions.pdf, a path-traversal file read), SMB and WinRM; the read leaks hMailServer.ini, the cracked admin MD5 authenticates to SMTP and a Windows Mail / Outlook MonikerLink mail (CVE-2024-21413) to maya captures her NetNTLMv2 for WinRM", ["CVE-2024-21413"],
     [S(25, "smtp", "hMailServer smtpd",
        scripts={"smtp-commands": "mailing.htb, SIZE 20480000, AUTH LOGIN PLAIN, HELP,\n 211 DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY"}),
      S(80, "http", "Microsoft IIS httpd", "10.0",
        scripts={"http-methods": "Potentially risky methods: TRACE",
                 "http-server-header": "Microsoft-IIS/10.0",
                 "http-title": "Mailing"},
        pages={"/": {"status": 200,
                     "headers": {"Content-Type": "text/html; charset=UTF-8", "Server": "Microsoft-IIS/10.0", "X-Powered-By": "PHP/8.3.3, ASP.NET", "Date": "Sat, 04 May 2024 21:15:19 GMT", "Connection": "close", "Content-Length": "4681"},
                     "body": "<title>Mailing</title>\nMailing\nWe provide a secure and reliable mail server\nRuy Alonso\nMaya Bendito\nGregory Smith\n<a href=\"download.php?file=instructions.pdf\">Download Instructions</a>\n/assets/"},  # headers quoted (the two X-Powered-By lines joined); body reconstructed from the screenshot and prose (three staff names, Download Instructions button)
               "/download.php?file=instructions.pdf": {"status": 200, "headers": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "PHP/8.3.3", "Content-Description": "File Transfer", "Content-Type": "application/octet-stream", "Content-Disposition": "attachment; filename=\"instructions.pdf\"", "Cache-Control": "must-revalidate", "Pragma": "public"},
                                                       "body": "instructions.pdf: 16-page guide to configuring Windows Mail and Thunderbird for maya@mailing.htb"}}),  # headers from the quoted download.php source; body summarised from the write-up's description of the PDF
      S(110, "pop3", "hMailServer pop3d",
        scripts={"pop3-capabilities": "UIDL TOP USER"}),
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(143, "imap", "hMailServer imapd",
        scripts={"imap-capabilities": "IDLE OK CHILDREN IMAP4rev1 SORT CAPABILITY RIGHTS=texkA0001 IMAP4 NAMESPACE ACL completed QUOTA"}),
      S(445, "microsoft-ds", ""),  # nmap printed 'microsoft-ds?'
      S(465, "ssl/smtp", "hMailServer smtpd",
        scripts={"smtp-commands": "mailing.htb, SIZE 20480000, AUTH LOGIN PLAIN, HELP,\n 211 DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY",
                 "ssl-cert": "Subject: commonName=mailing.htb/organizationName=Mailing Ltd/stateOrProvinceName=EU\\Spain/countryName=EU\nNot valid before: 2024-02-27T18:24:10\nNot valid after:  2029-10-06T18:24:10",
                 "ssl-date": "TLS randomness does not represent time"}),
      S(587, "smtp", "hMailServer smtpd",
        scripts={"smtp-commands": "mailing.htb, SIZE 20480000, STARTTLS, AUTH LOGIN PLAIN, HELP,\n 211 DATA HELO EHLO MAIL NOOP QUIT RCPT RSET SAML TURN VRFY",
                 "ssl-cert": "Subject: commonName=mailing.htb/organizationName=Mailing Ltd/stateOrProvinceName=EU\\Spain/countryName=EU\nNot valid before: 2024-02-27T18:24:10\nNot valid after:  2029-10-06T18:24:10",
                 "ssl-date": "TLS randomness does not represent time"}),
      S(993, "ssl/imap", "hMailServer imapd",
        scripts={"imap-capabilities": "IDLE OK CHILDREN IMAP4rev1 SORT CAPABILITY RIGHTS=texkA0001 IMAP4 NAMESPACE ACL completed QUOTA",
                 "ssl-cert": "Subject: commonName=mailing.htb/organizationName=Mailing Ltd/stateOrProvinceName=EU\\Spain/countryName=EU\nNot valid before: 2024-02-27T18:24:10\nNot valid after:  2029-10-06T18:24:10",
                 "ssl-date": "TLS randomness does not represent time"}),
      S(5040, "unknown", ""),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-server-header": "Microsoft-HTTPAPI/2.0",
                 "http-title": "Not Found"}),
      S(7680, "pando-pub", ""),  # nmap printed 'pando-pub?'
      S(47001, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-server-header": "Microsoft-HTTPAPI/2.0",
                 "http-title": "Not Found"}),
      S(49664, "msrpc", "Microsoft Windows RPC"), S(49665, "msrpc", "Microsoft Windows RPC"), S(49666, "msrpc", "Microsoft Windows RPC"),
      S(49667, "msrpc", "Microsoft Windows RPC"), S(49668, "msrpc", "Microsoft Windows RPC"), S(64959, "msrpc", "Microsoft Windows RPC")],
     {"version": [(25, "hmailserver", ""), (80, "php", "8.3.3"), (80, "iis", "10.0"), (445, "windows 10", "19041")], "creds": [(587, "administrator@mailing.htb:homenetworkingadministrator"), (5985, "maya:m4y4ngs4ri")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2020/04/04/htb-registry.html  (the TLS cert on 443 is for docker.registry.htb; both ports serve the nginx default page; /v2/ on the docker vhost prompts Basic auth and admin:admin gets the Docker-Distribution-Api-Version: registry/2.0 JSON; the pulled bolt-image holds bolt's SSH key and passphrase)
    ("B12 registry: Ubuntu 18.04 with SSH and nginx 1.14.0 on 80/443 showing 'Welcome to nginx!', the 443 cert naming docker.registry.htb; that vhost's /v2/ is a private Docker registry behind Basic auth that accepts admin:admin (Docker-Distribution-Api-Version: registry/2.0), its bolt-image blobs contain bolt's SSH key and passphrase (no CVE, default credential)", None,
     [S(22, "ssh", "OpenSSH", "7.6p1 Ubuntu 4ubuntu0.3", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "nginx", "1.14.0", extrainfo="Ubuntu",
        scripts={"http-server-header": "nginx/1.14.0 (Ubuntu)",
                 "http-title": "Welcome to nginx!"},
        pages={"/": {"status": 200, "headers": {"Server": "nginx/1.14.0 (Ubuntu)", "Content-Type": "text/html", "Content-Length": "612"},
                     "body": "<title>Welcome to nginx!</title>\nWelcome to nginx!\nIf you see this page, the nginx web server is successfully installed and working. Further configuration is required."}}),  # reconstructed: write-up says both ports return the default nginx page; 612 is the size wfuzz filtered on
      S(443, "ssl/http", "nginx", "1.14.0", extrainfo="Ubuntu",
        scripts={"http-server-header": "nginx/1.14.0 (Ubuntu)",
                 "http-title": "Welcome to nginx!",
                 "ssl-cert": "Subject: commonName=docker.registry.htb\nNot valid before: 2019-05-06T21:14:35\nNot valid after:  2029-05-03T21:14:35"},
        pages={"/": {"status": 200, "headers": {"Server": "nginx/1.14.0 (Ubuntu)", "Content-Type": "text/html", "Content-Length": "612"},
                     "body": "<title>Welcome to nginx!</title>\nWelcome to nginx!\nIf you see this page, the nginx web server is successfully installed and working. Further configuration is required."},  # reconstructed as above
               "https://docker.registry.htb/": {"status": 200, "headers": {"Server": "nginx/1.14.0 (Ubuntu)", "Content-Type": "text/html", "Content-Length": "0"}, "body": ""},  # wfuzz showed the docker vhost answering 200 with 0 chars
               "https://docker.registry.htb/v2/": {"status": 401, "headers": {"Server": "nginx/1.14.0 (Ubuntu)", "Content-Type": "application/json; charset=utf-8", "Docker-Distribution-Api-Version": "registry/2.0", "WWW-Authenticate": "Basic realm=\"Registry\"", "X-Content-Type-Options": "nosniff"},
                                                   "body": "{\"errors\":[{\"code\":\"UNAUTHORIZED\",\"message\":\"authentication required\",\"detail\":null}]}"}})],  # reconstructed: write-up says /v2 'prompts for HTTP basic auth'; the authenticated 200 (quoted in the post) carried Docker-Distribution-Api-Version: registry/2.0 and {}
     {"version": [(443, "docker registry", "2.0"), (80, "nginx", "1.14.0")], "creds": [(443, "admin:admin")], "visible": "manual"}),

    # https://0xdf.gitlab.io/2025/02/15/htb-cicada.html  (guest can read the HR share's 'Notice from HR.txt' with the default password; RID cycling + spray finds michael.wrightson; LDAP description leaks david.orelious; the DEV share's Backup_script.ps1 holds emily.oscars, a Backup Operator)
    ("B12 CONTROL cicada: Server 2022 DC (CICADA-DC.cicada.htb) with only the standard AD ports, SMB signing required and WinRM; way in is the guest-readable HR share's new-hire note with the default password Cicada$M6Corpb*@Lp#nZp!8, RID-cycling and spraying it onto michael.wrightson, david.orelious's password in his LDAP description, then emily.oscars's from Backup_script.ps1 on DEV for WinRM (no CVE); SeBackupPrivilege dumps the hives for root", None,
     [S(53, "domain", "Simple DNS Plus"),
      S(88, "kerberos-sec", "Microsoft Windows Kerberos", extrainfo="server time: 2024-09-27 01:58:30Z"),
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(389, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: cicada.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-date": "TLS randomness does not represent time",
                 "ssl-cert": "Subject: commonName=CICADA-DC.cicada.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:CICADA-DC.cicada.htb\nNot valid before: 2024-08-22T20:24:16\nNot valid after:  2025-08-22T20:24:16"}),
      S(445, "microsoft-ds", ""),  # nmap printed 'microsoft-ds?'
      S(464, "kpasswd5", ""),  # nmap printed 'kpasswd5?'
      S(593, "ncacn_http", "Microsoft Windows RPC over HTTP", "1.0"),
      S(636, "ssl/ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: cicada.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-date": "TLS randomness does not represent time",
                 "ssl-cert": "Subject: commonName=CICADA-DC.cicada.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:CICADA-DC.cicada.htb\nNot valid before: 2024-08-22T20:24:16\nNot valid after:  2025-08-22T20:24:16"}),
      S(3268, "ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: cicada.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-date": "TLS randomness does not represent time",
                 "ssl-cert": "Subject: commonName=CICADA-DC.cicada.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:CICADA-DC.cicada.htb\nNot valid before: 2024-08-22T20:24:16\nNot valid after:  2025-08-22T20:24:16"}),
      S(3269, "ssl/ldap", "Microsoft Windows Active Directory LDAP", extrainfo="Domain: cicada.htb0., Site: Default-First-Site-Name",
        scripts={"ssl-cert": "Subject: commonName=CICADA-DC.cicada.htb\nSubject Alternative Name: othername: 1.3.6.1.4.1.311.25.1::<unsupported>, DNS:CICADA-DC.cicada.htb\nNot valid before: 2024-08-22T20:24:16\nNot valid after:  2025-08-22T20:24:16",
                 "ssl-date": "TLS randomness does not represent time"}),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP",
        scripts={"http-title": "Not Found",
                 "http-server-header": "Microsoft-HTTPAPI/2.0"}),
      S(54296, "msrpc", "Microsoft Windows RPC")],
     {"version": [(445, "windows server 2022", "20348")], "creds": [(445, "guest:"), (445, "michael.wrightson:Cicada$M6Corpb*@Lp#nZp!8"), (389, "david.orelious:aRt$Lp#7t*VQ!3"), (5985, "emily.oscars:Q!3@Lp#M6b*7t*Vt")], "visible": "manual"}),

    # https://0xkirito.github.io/posts/PG-Slort  (PG Practice Slort; -sCV lines from this write-up: 4443 and 8080 are the same XAMPP Apache redirecting to /dashboard/; /site is gobuster-found and its index.php?page= is a remote file include)
    # https://rouvin.gitbook.io/ibreakstuff/writeups/proving-grounds-practice/windows/slort  (same port list; the RFI curl and the C:\Backup\TFTP.EXE scheduled-task privesc)
    ("B12 CONTROL slort: Windows 10 with FileZilla ftpd 0.9.41 beta (no anonymous), SMB, a MariaDB that refuses remote hosts and the same XAMPP Apache 2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6 on 4443 and 8080 redirecting to the XAMPP dashboard; way in is gobuster's /site whose index.php?page= includes a remote PHP shell (no CVE); a writable C:\\Backup\\TFTP.EXE run every five minutes gives SYSTEM", None,
     [S(21, "ftp", "FileZilla ftpd", "0.9.41 beta",
        scripts={"ftp-syst": "SYST: UNIX emulated by FileZilla"}),
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(445, "microsoft-ds", ""),  # nmap printed 'microsoft-ds?'
      S(3306, "mysql", "",
        scripts={"fingerprint-strings": "DNSStatusRequestTCP, DNSVersionBindReqTCP, Kerberos, NULL, TerminalServerCookie, WMSRequest, X11Probe:\n  Host '192.168.49.174' is not allowed to connect to this MariaDB server"},
        reply="Host '192.168.49.174' is not allowed to connect to this MariaDB server"),  # nmap printed 'mysql?'
      S(4443, "http", "Apache httpd", "2.4.43", extrainfo="(Win64) OpenSSL/1.1.1g PHP/7.4.6",
        scripts={"http-server-header": "Apache/2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6",
                 "http-title": "Welcome to XAMPP\nRequested resource was http://192.168.174.53:4443/dashboard/"},
        pages={"/": {"status": 302, "headers": {"Server": "Apache/2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6", "Location": "http://192.168.174.53:4443/dashboard/", "Content-Type": "text/html; charset=UTF-8"}, "body": ""},  # reconstructed: nmap's 'Requested resource was .../dashboard/' is the evidence
               "/dashboard/": {"status": 200, "headers": {"Server": "Apache/2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6", "Content-Type": "text/html; charset=UTF-8"},
                               "body": "<title>Welcome to XAMPP</title>\nXAMPP Apache + MariaDB + PHP + Perl\nWelcome to XAMPP for Windows 7.4.6\n<a href=\"/dashboard/phpinfo.php\">PHPInfo</a>\n<a href=\"/phpmyadmin/\">phpMyAdmin</a>"}}),  # reconstructed: the stock XAMPP dashboard nmap titled
      S(5040, "unknown", ""),
      S(7680, "pando-pub", ""),  # nmap printed 'pando-pub?'
      S(8080, "http", "Apache httpd", "2.4.43", extrainfo="(Win64) OpenSSL/1.1.1g PHP/7.4.6",
        scripts={"http-open-proxy": "Proxy might be redirecting requests",
                 "http-server-header": "Apache/2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6",
                 "http-title": "Welcome to XAMPP\nRequested resource was http://192.168.174.53:8080/dashboard/"},
        pages={"/": {"status": 302, "headers": {"Server": "Apache/2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6", "Location": "http://192.168.174.53:8080/dashboard/", "Content-Type": "text/html; charset=UTF-8"}, "body": ""},  # reconstructed as above
               "/dashboard/": {"status": 200, "headers": {"Server": "Apache/2.4.43 (Win64) OpenSSL/1.1.1g PHP/7.4.6", "Content-Type": "text/html; charset=UTF-8"},
                               "body": "<title>Welcome to XAMPP</title>\nXAMPP Apache + MariaDB + PHP + Perl\nWelcome to XAMPP for Windows 7.4.6\n<a href=\"/dashboard/phpinfo.php\">PHPInfo</a>\n<a href=\"/phpmyadmin/\">phpMyAdmin</a>"}}),  # reconstructed
      S(49664, "unknown", ""), S(49665, "unknown", ""), S(49667, "unknown", ""), S(49668, "unknown", ""), S(49669, "unknown", "")],
     {"version": [(8080, "php", "7.4.6"), (8080, "apache", "2.4.43"), (21, "filezilla ftpd", "0.9.41")], "visible": "brute"}),

    # https://0xdf.gitlab.io/2021/03/27/htb-luanne.html  (robots.txt names /weather; the 401 body on 80 points at 127.0.0.1:3000 (bozohttpd behind nginx); supervisord on 9001 takes the docs' example user/123 and its process list shows weather.lua; /weather/forecast is feroxbuster-found and its city parameter is Lua-injectable)
    ("B12 CONTROL luanne: NetBSD with OpenSSH 8.0, nginx 1.19.0 on 80 answering 401 Basic realm '.' (robots.txt disallows /weather, the 401 body links 127.0.0.1:3000) and Medusa 1.12 Supervisor process manager on 9001 behind Basic auth; way in is supervisord's example-config creds user/123 revealing a weather.lua handler, then Lua os.execute injection in the feroxbuster-found /weather/forecast?city= (no CVE); a readable .htpasswd and doas for root", None,
     [S(22, "ssh", "OpenSSH", "8.0", extrainfo="NetBSD 20190418-hpn13v14-lpk; protocol 2.0"),
      S(80, "http", "nginx", "1.19.0",
        scripts={"http-auth": "HTTP/1.1 401 Unauthorized\\x0D\n  Basic realm=.",
                 "http-robots.txt": "1 disallowed entry \n/weather",
                 "http-server-header": "nginx/1.19.0",
                 "http-title": "401 Unauthorized"},
        pages={"/": {"status": 401,
                     "headers": {"Server": "nginx/1.19.0", "Date": "Thu, 25 Mar 2021 15:40:47 GMT", "Content-Type": "text/html", "Content-Length": "209", "Connection": "close", "WWW-Authenticate": "Basic realm=\".\""},
                     "body": "<html><head><title>401 Unauthorized</title></head>\n<body><h1>401 Unauthorized</h1>\n/index.html: <pre>No authorization</pre>\n<hr><address><a href=\"//127.0.0.1:3000/\">127.0.0.1:3000</a></address>\n</body></html>"},
               "/robots.txt": {"status": 200, "headers": {"Server": "nginx/1.19.0", "Content-Type": "text/plain"},
                               "body": "User-agent: *\nDisallow: /weather"},  # reconstructed from nmap's single entry
               "/weather": {"status": 404, "headers": {"Server": "nginx/1.19.0", "Content-Type": "text/html"},
                            "body": "<title>404 Not Found</title>\n404 Not Found\n/weather: <pre>This item has not been found</pre>\n<address><a href=\"//127.0.0.1:3000/\">127.0.0.1:3000</a></address>"}}),  # reconstructed: write-up says just visiting /weather returns a 404 (bozohttpd's format as in the 401 above)
      S(9001, "http", "Medusa httpd", "1.12", extrainfo="Supervisor process manager",
        scripts={"http-auth": "HTTP/1.1 401 Unauthorized\\x0D\n  Basic realm=default",
                 "http-server-header": "Medusa/1.12",
                 "http-title": "Error response"},
        pages={"/": {"status": 401, "headers": {"Server": "Medusa/1.12", "WWW-Authenticate": "Basic realm=\"default\"", "Content-Type": "text/html"},
                     "body": "<title>Error response</title>\nError response\nError code 401.\nMessage: Unauthorized."}})],  # reconstructed: write-up shows the auth prompt and nmap's 'Error response' title
     {"version": [(9001, "supervisor", ""), (80, "nginx", "1.19.0"), (80, "bozohttpd", "")], "creds": [(9001, "user:123")], "visible": "brute"}),

    # https://dev-angelist.gitbook.io/writeups-and-walkthroughs/vulnhub/brainpain-bof  (VulnHub / PG Play Brainpan: 1; -sCV lines with the 9999 banner fingerprint from this write-up; /bin is gobuster-found and serves brainpan.exe)
    # https://0x3n0.github.io/thm-brainpan  (same two -sV lines; the 32-bit Windows binary runs under wine on the Linux box)
    ("B12 CONTROL brainpan: Linux running a Windows binary under wine: a password prompt banner on 9999 ('WELCOME TO BRAINPAN / ENTER THE PASSWORD', nmap calls it abyss?) and a Python 2.7.3 SimpleHTTPServer 0.6 on 10000 serving a single image page; way in is a classic stack overflow in brainpan.exe (served from gobuster-found /bin/) with a jmp esp, no CVE; sudo anansi_util for root", None,
     [S(9999, "abyss", "",
        scripts={"fingerprint-strings": "NULL:\n  _| _| \n  _|_|_| _| _|_| _|_|_| _|_|_| _|_|_| _|_|_| _|_|_| \n  _|_| _| _| _| _| _| _| _| _| _| _| _|\n  _|_|_| _| _|_|_| _| _| _| _|_|_| _|_|_| _| _|\n  [________________________ WELCOME TO BRAINPAN _________________________]\n  ENTER THE PASSWORD"},
        reply="[________________________ WELCOME TO BRAINPAN _________________________]"),  # nmap printed 'abyss?' (table name only)
      S(10000, "http", "SimpleHTTPServer", "0.6", extrainfo="Python 2.7.3",
        scripts={"http-server-header": "SimpleHTTP/0.6 Python/2.7.3",
                 "http-title": "Site doesn't have a title (text/html)."},
        pages={"/": {"status": 200, "headers": {"Server": "SimpleHTTP/0.6 Python/2.7.3", "Content-type": "text/html"},
                     "body": "<img src=\"soss.png\" alt=\"Safe Software Development Lifecycle\">"}})],  # reconstructed: write-ups show a page that is just one 'safe coding' image
     {"version": [(9999, "brainpan.exe", ""), (10000, "simplehttpserver", "0.6")], "visible": "manual"}),
]
