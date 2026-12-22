#!/usr/bin/env python3
"""Known-answer evaluation: where does the real way in land?

Each box below is a set of service banners exactly as nmap prints them, built
from publicly documented vulnerable versions, with the CVE that is the known
foothold. Nothing is scanned: the banners are fed to the same pipeline a real
scan uses (pairings, CPE resolution, NVD, KEV, Exploit-DB, Metasploit index)
and the attack-surface order is computed the way the terminal report does.

  python3 tools/eval_corpus.py            # table: rank of the known answer per box
  python3 tools/eval_corpus.py --tops     # also print each box's top 3
  python3 tools/eval_corpus.py --offline  # cache only: fast, for before/after on one cache
  python3 tools/eval_corpus.py --with-b6  # also the batch 6 hold-out (tools/corpus_b6.py)
  python3 tools/eval_corpus.py --with-b7  # also the batch 7 hold-out (tools/corpus_b7.py)

Reported per box: the rank of the expected CVE in the default attack surface,
with the "unverified + KEV + exploit" promotion ON and OFF. 'absent' means the
finding exists but the default view filters it; 'not found' means searchmap
never produced it. Boxes with expect=None have no CVE foothold: they are there
to see what gets promoted when nothing should be.
"""
import collections
import copy
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from smap.core import models                                     # noqa: E402
from smap.core.models import Confidence, Service                 # noqa: E402
from smap.intelligence import distro, engine                     # noqa: E402

S = lambda port, name, product="", version="", **kw: dict(port=port, name=name, product=product, version=version, **kw)

BOXES = [
    ("apache-2.4.49 path traversal", ["CVE-2021-41773"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(80, "http", "Apache httpd", "2.4.49")]),
    ("apache-2.4.50 path traversal", ["CVE-2021-42013"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(80, "http", "Apache httpd", "2.4.50")]),
    ("vsftpd 2.3.4 backdoor + samba 3.0.20", ["CVE-2011-2523", "CVE-2007-2447"],
     [S(21, "ftp", "vsftpd", "2.3.4"), S(22, "ssh", "OpenSSH", "4.7p1"),
      S(445, "netbios-ssn", "Samba smbd", "3.0.20")]),
    ("proftpd 1.3.5 mod_copy", ["CVE-2015-3306"],
     [S(21, "ftp", "ProFTPD", "1.3.5"), S(22, "ssh", "OpenSSH", "6.6.1p1"), S(80, "http", "Apache httpd", "2.4.7")]),
    ("webmin 1.890 (MiniServ banner)", ["CVE-2019-15107"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(10000, "http", "MiniServ", "1.890")]),
    ("tomcat ghostcat via AJP", ["CVE-2020-1938"],
     [S(22, "ssh", "OpenSSH", "7.6p1"), S(8009, "ajp13", "Apache Jserv", "1.3"),
      S(8080, "http", "Apache Tomcat", "9.0.30")]),
    ("nostromo 1.9.6 RCE", ["CVE-2019-16278"],
     [S(22, "ssh", "OpenSSH", "7.9p1"), S(80, "http", "nostromo", "1.9.6")]),
    ("exim 4.87 RCE", ["CVE-2019-10149"],
     [S(22, "ssh", "OpenSSH", "7.4p1"), S(25, "smtp", "Exim smtpd", "4.87"), S(80, "http", "Apache httpd", "2.4.25")]),
    ("elasticsearch 1.4.2 groovy", ["CVE-2015-1427"],
     [S(22, "ssh", "OpenSSH", "6.6.1p1"), S(9200, "http", "Elasticsearch REST API", "1.4.2")]),
    ("grafana 8.3.0 file read", ["CVE-2021-43798"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(3000, "http", "Grafana", "8.3.0")]),
    ("salt master (ZeroMQ banner, no version)", ["CVE-2020-11651"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(80, "http", "nginx", "1.16.1"),
      S(4505, "zmtp", "ZeroMQ ZMTP", "2.0"), S(4506, "zmtp", "ZeroMQ ZMTP", "2.0")]),
    ("activemq 5.15.15 openwire", ["CVE-2023-46604"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(61616, "apachemq", "ActiveMQ OpenWire transport", "5.15.15")]),
    ("distccd", ["CVE-2004-2687"],
     [S(22, "ssh", "OpenSSH", "4.7p1"), S(3632, "distccd", "distccd", "v1")]),
    ("unrealircd 3.2.8.1 backdoor", ["CVE-2010-2075"],
     [S(22, "ssh", "OpenSSH", "5.9p1"), S(6667, "irc", "UnrealIRCd", "3.2.8.1")]),
    ("opensmtpd 6.6.1 RCE", ["CVE-2020-7247"],
     [S(22, "ssh", "OpenSSH", "8.1"), S(25, "smtp", "OpenSMTPD", "6.6.1")]),
    ("drupal 7 behind apache (generator tag)", ["CVE-2018-7600"],
     [S(22, "ssh", "OpenSSH", "7.2p2"),
      S(80, "http", "Apache httpd", "2.4.18", scripts={"http-generator": "Drupal 7 (http://drupal.org)"})]),
    # ---- batch 2 (2026-12-03): software common on OSCP-style boxes. Added AFTER
    # the ranking rules were written and first run with no changes, so its
    # first result is an unseen test of them, not a fit.
    ("B2 rejetto HFS 2.3", ["CVE-2014-6287"],
     [S(80, "http", "HttpFileServer httpd", "2.3"), S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", "")]),
    ("B2 apache james 2.3.2", ["CVE-2015-7611", "EDB-35513"],
     [S(22, "ssh", "OpenSSH", "7.4p1"), S(25, "smtp", "JAMES smtpd", "2.3.2"),
      S(110, "pop3", "JAMES pop3d", "2.3.2"), S(4555, "james-admin", "JAMES Remote Admin", "2.3.2")]),
    ("B2 webmin 1.920 (MiniServ banner)", ["CVE-2019-15107"],
     [S(22, "ssh", "OpenSSH", "7.6p1"), S(80, "http", "Apache httpd", "2.4.29"), S(10000, "http", "MiniServ", "1.920")]),
    ("B2 proftpd 1.3.3c backdoor", ["CVE-2010-20103", "CVE-2010-4221"],
     [S(21, "ftp", "ProFTPD", "1.3.3c"), S(22, "ssh", "OpenSSH", "7.2p2"), S(80, "http", "Apache httpd", "2.4.18")]),
    ("B2 couchdb 2.0.0 admin bypass", ["CVE-2017-12635", "CVE-2017-12636"],
     [S(22, "ssh", "OpenSSH", "7.4p1"), S(5984, "http", "CouchDB httpd", "2.0.0")]),
    ("B2 exim 4.90 base64 overflow", ["CVE-2018-6789"],
     [S(22, "ssh", "OpenSSH", "7.6p1"), S(25, "smtp", "Exim smtpd", "4.90"), S(80, "http", "nginx", "1.14.0")]),
    ("B2 samba 3.0.24 usermap", ["CVE-2007-2447"],
     [S(22, "ssh", "OpenSSH", "4.7p1"), S(139, "netbios-ssn", "Samba smbd", "3.0.24"),
      S(445, "netbios-ssn", "Samba smbd", "3.0.24")]),
    ("B2 IIS 6.0 webdav", ["CVE-2017-7269"],
     [S(80, "http", "Microsoft IIS httpd", "6.0"), S(135, "msrpc", "Microsoft Windows RPC")]),
    ("B2 tomcat 8.5.19 PUT jsp", ["CVE-2017-12617", "CVE-2017-12615"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(8080, "http", "Apache Tomcat", "8.5.19")]),
    ("B2 weblogic 10.3.6.0", ["CVE-2017-10271", "CVE-2019-2725", "CVE-2020-14882", "CVE-2018-2628"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(7001, "http", "Oracle WebLogic Server", "10.3.6.0")]),
    ("B2 windows smb ms17-010 (OS banner only)", ["CVE-2017-0144", "CVE-2017-0143"],
     [S(135, "msrpc", "Microsoft Windows RPC"), S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(445, "microsoft-ds", "Windows 7 Professional 7601 Service Pack 1 microsoft-ds")]),
    ("B2 CONTROL redis (way in is config, not a CVE)", None,
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(6379, "redis", "Redis key-value store", "5.0.7")]),
    ("B2 CONTROL current ftp + ssh", None,
     [S(21, "ftp", "vsftpd", "3.0.3"), S(22, "ssh", "OpenSSH", "8.2p1")]),
    # ---- batch 3 (2026-12-04): unseen again. First run made with no code change.
    ("B3 glassfish 4.1 traversal", ["CVE-2017-1000028"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(4848, "http", "Oracle GlassFish", "4.1"), S(8080, "http", "Oracle GlassFish", "4.1")]),
    ("B3 samba 4.5.9 sambacry", ["CVE-2017-7494"],
     [S(22, "ssh", "OpenSSH", "7.4p1"), S(139, "netbios-ssn", "Samba smbd", "4.5.9"), S(445, "netbios-ssn", "Samba smbd", "4.5.9")]),
    ("B3 icecast 2.0.1 header overflow", ["CVE-2004-1561"],
     [S(135, "msrpc", "Microsoft Windows RPC"), S(3389, "ms-wbt-server", "Microsoft Terminal Service"),
      S(8000, "http", "Icecast streaming media server", "2.0.1")]),
    ("B3 sync breeze 10.0.28", ["CVE-2017-14980", "EDB-42928", "EDB-42341"],   # same overflow, EDB rows carry no CVE
     [S(80, "http", "Sync Breeze Enterprise", "10.0.28"), S(135, "msrpc", "Microsoft Windows RPC"), S(445, "microsoft-ds", "")]),
    ("B3 easy file sharing web server 7.2", ["CVE-2018-9059", "CVE-2014-3791"],
     [S(80, "http", "Easy File Sharing Web Server httpd", "7.2"), S(135, "msrpc", "Microsoft Windows RPC")]),
    ("B3 badblue 2.7", ["CVE-2007-6377"],
     [S(80, "http", "BadBlue httpd", "2.7"), S(135, "msrpc", "Microsoft Windows RPC"), S(445, "microsoft-ds", "")]),
    ("B3 oracle tns listener 11.2.0.2.0", ["CVE-2012-1675"],
     [S(22, "ssh", "OpenSSH", "5.3"), S(1521, "oracle-tns", "Oracle TNS listener", "11.2.0.2.0")]),
    ("B3 PRTG behind an Indy banner (product in extrainfo)", ["CVE-2018-9276"],
     [S(80, "http", "Indy httpd", "18.1.37.13946", extrainfo="Paessler PRTG bandwidth monitor"),
      S(135, "msrpc", "Microsoft Windows RPC"), S(445, "microsoft-ds", "")]),
    ("B3 webmin 1.580 (authenticated RCE)", ["CVE-2012-2982"],
     [S(22, "ssh", "OpenSSH", "5.9p1"), S(80, "http", "Apache httpd", "2.2.22"), S(10000, "http", "MiniServ", "1.580")]),
    ("B3 proftpd 1.3.3a telnet IAC", ["CVE-2010-4221"],
     [S(21, "ftp", "ProFTPD", "1.3.3a"), S(22, "ssh", "OpenSSH", "5.5p1"), S(80, "http", "Apache httpd", "2.2.16")]),
    ("B3 exim 4.69 heap overflow", ["CVE-2010-4344", "CVE-2010-4345"],
     [S(22, "ssh", "OpenSSH", "5.5p1"), S(25, "smtp", "Exim smtpd", "4.69")]),
    ("B3 libssh 0.8.1 auth bypass", ["CVE-2018-10933"],
     [S(22, "ssh", "libssh", "0.8.1"), S(80, "http", "nginx", "1.14.0")]),
    ("B3 CONTROL iis 7.5 + mssql", None,
     [S(80, "http", "Microsoft IIS httpd", "7.5"), S(1433, "ms-sql-s", "Microsoft SQL Server 2012", "11.00.2100")]),
    ("B3 CONTROL current nginx + ssh", None,
     [S(22, "ssh", "OpenSSH", "8.4p1"), S(80, "http", "nginx", "1.18.0")]),
    # ---- batch 4 (2026-12-04): taken from one published write-up set (Proving
    # Grounds Practice, rahuldhawan.gitbook.io/braindump). Only what each
    # write-up shows of the scan is used: nmap lines where quoted, the
    # author's own port summary otherwise. Expected ids are the Exploit-DB
    # id the write-up cites plus the CVE Exploit-DB records for it.
    ("B4 snookums: simple php photo gallery (page title)", ["EDB-48424", "EDB-7786", "CVE-2009-0423"],
     [S(21, "ftp", "vsftpd", "3.0.2"), S(22, "ssh", "OpenSSH", "7.4"),
      S(80, "http", "Apache httpd", "2.4.6", extrainfo="(CentOS) PHP/5.4.16", scripts={"http-title": "Simple PHP Photo Gallery"}),
      S(445, "netbios-ssn", "Samba smbd", "4.10.4"), S(3306, "mysql", "MySQL")]),
    ("B4 jacko: H2 console, no version", ["EDB-49384", "EDB-45506", "CVE-2018-10054"],
     [S(80, "http", "Microsoft IIS httpd", "10.0", scripts={"http-title": "H2 Database Engine (redirect)"}),
      S(8082, "http", "H2 database http console", scripts={"http-title": "H2 Console"})]),
    ("B4 kevin: HP Power Manager (page title)", ["CVE-2009-2685", "CVE-2009-3999"],
     [S(80, "http", "GoAhead WebServer", scripts={"http-title": "HP Power Manager"}),
      S(445, "microsoft-ds", "Windows 7 Ultimate N 7600 microsoft-ds")]),
    ("B4 internal: windows smb (OS banner only)", ["CVE-2009-3103"],
     [S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", "Windows Server (R) 2008 Standard 6001 Service Pack 1 microsoft-ds"),
      S(3389, "ms-wbt-server", "Microsoft Terminal Service")]),
    ("B4 internal, second pass: the smb-vuln script result is in the scan", ["CVE-2009-3103"],
     [S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", "Windows Server (R) 2008 Standard 6001 Service Pack 1 microsoft-ds",
        scripts={"smb-vuln-cve2009-3103": "\n  VULNERABLE:\n  SMBv2 exploit (CVE-2009-3103, Microsoft Security Advisory 975497)\n"
                 "    State: VULNERABLE\n    IDs:  CVE:CVE-2009-3103"})]),
    ("B4 clamav: sendmail 8.13.4 + milter", ["CVE-2007-4560"],
     [S(22, "ssh", "OpenSSH", "3.8.1p1"), S(25, "smtp", "Sendmail", "8.13.4/8.13.4/Debian-3sarge3")]),
    ("B4 bratarina: OpenSMTPD banner says 2.0.0", ["CVE-2020-7247"],
     [S(22, "ssh", "OpenSSH", "7.6p1"), S(25, "smtp", "OpenSMTPD", "2.0.0"), S(80, "http", "nginx", "1.14.0"),
      S(445, "netbios-ssn", "Samba smbd", "4.7.6")]),
    ("B4 nibbles: postgresql 11.3 on 5437", ["CVE-2019-9193", "EDB-50847"],
     [S(21, "ftp", "vsftpd", "3.0.3"), S(22, "ssh", "OpenSSH", "7.9p1"), S(80, "http", "Apache httpd", "2.4.38"),
      S(5437, "postgresql", "PostgreSQL DB", "11.3")]),
    ("B4 fanatastic: grafana, no version", ["CVE-2021-43798"],
     [S(22, "ssh", "OpenSSH", "8.2p1"), S(3000, "http", "Grafana http"), S(9090, "http", "Golang net/http server", extrainfo="Go-IPFS json-rpc or InfluxDB API")]),
    ("B4 levram: gerapy (page title)", ["CVE-2021-43857", "CVE-2021-32849"],
     [S(22, "ssh", "OpenSSH", "8.9p1"),
      S(8000, "http", "WSGIServer", "0.2", extrainfo="Python 3.10.6", scripts={"http-title": "Gerapy"})]),
    ("B4 pelican: exhibitor for zookeeper (page title)", ["CVE-2019-5029", "EDB-48654"],
     [S(22, "ssh", "OpenSSH", "7.9p1"), S(2181, "zookeeper", "Zookeeper", "3.4.6-1569965"),
      S(8080, "http", "Jetty", "1.0", scripts={"http-title": "Exhibitor for ZooKeeper"})]),
    ("B4 helpdesk: manageengine behind a tomcat banner", ["CVE-2014-5301"],
     [S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", "Windows Server (R) 2008 Standard 6001 Service Pack 1 microsoft-ds"),
      S(8080, "http", "Apache Tomcat/Coyote JSP engine", "1.1")]),
    ("B4 helpdesk, second pass: the page title the web fingerprint reads", ["CVE-2014-5301"],
     [S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", "Windows Server (R) 2008 Standard 6001 Service Pack 1 microsoft-ds"),
      S(8080, "http", "Apache Tomcat/Coyote JSP engine", "1.1", scripts={"http-title": "ManageEngine ServiceDesk Plus"})]),
    ("B4 algernon: smartermail behind an IIS banner", ["CVE-2019-7214", "EDB-49216"],
     [S(21, "ftp", "Microsoft ftpd"), S(80, "http", "Microsoft IIS httpd", "10.0", scripts={"http-title": "IIS Windows"}),
      S(9998, "http", "Microsoft IIS httpd", "10.0")]),
    ("B4 CONTROL authby: zftpserver + apache 2.2.21 (way in is passwords)", None,
     [S(21, "ftp", "zFTPServer", "6.0"), S(242, "http", "Apache httpd", "2.2.21", extrainfo="(Win32) PHP/5.3.8"),
      S(3145, "zftp-admin", "zFTPServer admin")]),
    ("B4 CONTROL wombo: redis 5.0.9 (way in is config)", None,
     [S(22, "ssh", "OpenSSH", "7.4p1"), S(80, "http", "nginx", "1.10.3"), S(6379, "redis", "Redis key-value store", "5.0.9"),
      S(27017, "mongodb", "MongoDB", "4.0.18")]),
    ("B4 CONTROL access: apache 2.4.48 (way in is an upload bug)", None,
     [S(80, "http", "Apache httpd", "2.4.48", extrainfo="(Win64) OpenSSL/1.1.1k PHP/8.0.7", scripts={"http-title": "Access The Event"})]),
    # ---- batch 5 (2026-12-20), BLIND: built and scored before any code change
    # it might prompt. Taken from 0xdf's public Hack The Box write-ups
    # (0xdf.gitlab.io): nmap lines copied from each write-up's -sCV output,
    # headers only where he quotes the response to "/", replies from his SF-
    # fingerprint blocks run through discovery/servicefp.best as a scan would.
    # Expected ids are the ones the write-up uses for the foothold. A 4th field
    # checks the version and default creds the box needs, where the evidence
    # exists without logging in; a CONTROL box's way in is creds, not a CVE.
    ("B5 legacy: windows xp smb (OS banner only)", ["CVE-2008-4250", "CVE-2017-0143", "CVE-2017-0144"],
     [S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(445, "microsoft-ds", "Windows XP microsoft-ds")],
     {"version": [(445, "windows xp", "")]}),
    ("B5 arctic: coldfusion 8 on 8500, nmap says fmtp?", ["EDB-16788", "CVE-2009-2265", "EDB-14641", "CVE-2010-2861"],
     [S(135, "msrpc", "Microsoft Windows RPC"), S(8500, "fmtp"), S(49154, "msrpc", "Microsoft Windows RPC")],
     {"version": [(8500, "coldfusion", "8")]}),
    ("B5 arctic, second pass: what a GET of / on 8500 returns", ["EDB-16788", "CVE-2009-2265", "EDB-14641", "CVE-2010-2861"],
     [S(135, "msrpc", "Microsoft Windows RPC"),
      S(8500, "http", headers={"Server": "JRun Web Server", "Content-Type": "text/html; charset=utf-8"},
        scripts={"http-title": "Index of /"}),
      S(49154, "msrpc", "Microsoft Windows RPC")],
     {"version": [(8500, "coldfusion", "8")]}),
    ("B5 bastard: drupal 7 generator on IIS 7.5", ["EDB-41564", "CVE-2018-7600", "EDB-44449"],
     [S(80, "http", "Microsoft IIS httpd", "7.5",
        scripts={"http-generator": "Drupal 7 (http://drupal.org)", "http-title": "Welcome to 10.10.10.9 | 10.10.10.9",
                 "http-robots.txt": "36 disallowed entries (15 shown)\n/includes/ /misc/ /modules/ /profiles/ /scripts/ \n"
                                    "/themes/ /CHANGELOG.txt /cron.php /INSTALL.mysql.txt"}),
      S(135, "msrpc", "Microsoft Windows RPC"), S(49154, "msrpc", "Microsoft Windows RPC")],
     {"version": [(80, "drupal", "7.54")]}),
    ("B5 knife: PHP/8.1.0-dev in X-Powered-By", ["EDB-49933"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.2", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.41", extrainfo="(Ubuntu)", scripts={"http-title": " Emergent Medical Idea"},
        headers={"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/8.1.0-dev"})],
     {"version": [(80, "php", "8.1.0-dev")]}),
    ("B5 servmon: NVMS-1000 behind a JS redirect, anonymous ftp", ["EDB-47774", "CVE-2019-20085"],
     [S(21, "ftp", "Microsoft ftpd", scripts={"ftp-anon": "Anonymous FTP login allowed (FTP code 230)\n01-18-20  12:05PM       <DIR>          Users"}),
      S(22, "ssh", "OpenSSH", "for_Windows_7.7", extrainfo="protocol 2.0"),
      S(80, "http", scripts={"http-title": "Site doesn't have a title (text/html)."},
        reply='HTTP/1.1 200 OK ⏎ Content-type: text/html ⏎ Content-Length: 340 ⏎ Connection: close ⏎ AuthInfo: ⏎ ⏎ ··<!DOCTYPE html PUBLIC "-//W3C//DTD XHT…'),
      S(135, "msrpc", "Microsoft Windows RPC"), S(139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
      S(445, "microsoft-ds"), S(5666, "tcpwrapped"),
      S(8443, "https-alt", scripts={"http-title": "NSClient++\nRequested resource was /index.html"},
        reply="HTTP/1.1 302 ⏎ Content-Length: 0 ⏎ Location: /index.html ⏎ ⏎ ··ss not a host name. Leaving t")],
     {"version": [(80, "nvms", "")], "creds": [(21, "anonymous:*")]}),
    ("B5 beep: elastix login on 443 among 16 ports", ["EDB-37637", "EDB-18650", "CVE-2012-4869"],
     [S(22, "ssh", "OpenSSH", "4.3", extrainfo="protocol 2.0"), S(25, "smtp", "Postfix smtpd"),
      S(80, "http", "Apache httpd", "2.2.3", scripts={"http-title": "Did not follow redirect to https://10.10.10.7/"}),
      S(110, "pop3", "Cyrus pop3d", "2.3.7-Invoca-RPM-2.3.7-7.el5_6.4"), S(111, "rpcbind", "", "2", extrainfo="RPC #100000"),
      S(143, "imap", "Cyrus imapd", "2.3.7-Invoca-RPM-2.3.7-7.el5_6.4"),
      S(443, "https", "Apache httpd", "2.2.3", extrainfo="(CentOS)", scripts={"http-title": "Elastix - Login page"}),
      S(993, "imaps", "Cyrus imapd"), S(995, "pop3", "Cyrus pop3d"), S(3306, "mysql", "MySQL", extrainfo="unauthorized"),
      S(4190, "sieve", "Cyrus timsieved", "2.3.7-Invoca-RPM-2.3.7-7.el5_6.4", extrainfo="included w/cyrus imap"),
      S(4559, "hylafax", "HylaFAX", "4.3.10"), S(5038, "asterisk", "Asterisk Call Manager", "1.1"),
      S(10000, "http", "MiniServ", "1.570", extrainfo="Webmin httpd")],
     {"version": [(443, "elastix", "")]}),
    ("B5 monitorstwo: cacti login page (version only in its footer)", ["CVE-2022-46169"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "nginx", "1.18.0", extrainfo="(Ubuntu)", scripts={"http-title": "Login to Cacti"})],
     {"version": [(80, "cacti", "1.2.22")]}),
    ("B5 sau: request-baskets on 55555, nmap says unknown", ["CVE-2023-27163"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4ubuntu0.7", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(55555, "unknown", reply="HTTP/1.0 400 Bad Request ⏎ Content-Type: text/plain; charset=utf-8 ⏎ "
                                "X-Content-Type-Options: nosniff ⏎ Date: Thu, 04 Jan 2024 15:29:49 GMT ⏎…")],
     {"version": [(55555, "request-baskets", "1.2.1")]}),
    ("B5 ready: gitlab sign-in page on 5080", ["CVE-2018-19571", "CVE-2018-19585"],
     [S(22, "ssh", "OpenSSH", "8.2p1 Ubuntu 4", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(5080, "http", "nginx", scripts={"http-title": "Sign in · GitLab\nRequested resource was http://10.10.10.220:5080/users/sign_in"})],
     {"version": [(5080, "gitlab", "")]}),
    ("B5 explore: ES File Explorer on android", ["CVE-2019-6447"],
     [S(2222, "ssh", extrainfo="protocol 2.0", reply="SSH-2.0-SSH Server - Banana Studio"),
      S(38925, "unknown"),
      S(42135, "http", "ES File Explorer Name Response httpd"),
      S(59777, "http", "Bukkit JSONAPI httpd for Minecraft game server", "3.6.0 or older")],
     {"version": [(42135, "es file explorer", "")]}),
    ("B5 solidstate: james 2.3.2, root/root on the admin port", ["CVE-2015-7611", "EDB-35513"],
     [S(22, "ssh", "OpenSSH", "7.4p1 Debian 10+deb9u1", extrainfo="protocol 2.0"),
      S(25, "smtp", "JAMES smtpd", "2.3.2"),
      S(80, "http", "Apache httpd", "2.4.25", extrainfo="(Debian)", scripts={"http-title": "Home - Solid State Security"}),
      S(110, "pop3", "JAMES pop3d", "2.3.2"), S(119, "nntp", "JAMES nntpd", extrainfo="posting ok"),
      S(4555, "james-admin", "JAMES Remote Admin", "2.3.2")],
     {"creds": [(4555, "root:root")]}),
    ("B5 CONTROL jerry: tomcat manager (way in is tomcat/s3cret)", None,
     [S(8080, "http", "Apache Tomcat/Coyote JSP engine", "1.1", scripts={"http-title": "Site doesn't have a title."})],
     {"creds": [(8080, "tomcat:s3cret")]}),
    ("B5 CONTROL mirai: raspberry pi (way in is pi/raspberry on ssh)", None,
     [S(22, "ssh", "OpenSSH", "6.7p1 Debian 5+deb8u3", extrainfo="protocol 2.0"), S(53, "domain", "dnsmasq", "2.76"),
      S(80, "http", "lighttpd", "1.4.35", headers={"Server": "lighttpd/1.4.35", "X-Pi-hole": "A black hole for Internet advertisements."}),
      S(1877, "upnp", "Platinum UPnP", "1.0.5.13", extrainfo="UPnP/1.0 DLNADOC/1.50"),
      S(32400, "http", "Plex Media Server httpd", scripts={"http-title": "Unauthorized"}),
      S(32469, "upnp", "Platinum UPnP", "1.0.5.13", extrainfo="UPnP/1.0 DLNADOC/1.50")],
     {"creds": [(22, "pi:raspberry")]}),
    ("B5 CONTROL postman: redis 4.0.9 (way in is no auth)", None,
     [S(22, "ssh", "OpenSSH", "7.6p1 Ubuntu 4ubuntu0.3", extrainfo="Ubuntu Linux; protocol 2.0"),
      S(80, "http", "Apache httpd", "2.4.29", extrainfo="(Ubuntu)", scripts={"http-title": "The Cyber Geek's Personal Website"}),
      S(6379, "redis", "Redis key-value store", "4.0.9"), S(10000, "http", "MiniServ", "1.910", extrainfo="Webmin httpd")],
     {"creds": [(6379, ":")]}),
    ("B5 CONTROL driver: basic auth realm names admin (way in is admin/admin)", None,
     [S(80, "http", "Microsoft IIS httpd", "10.0",
        scripts={"http-auth": "HTTP/1.1 401 Unauthorized\x0D\n  Basic realm=MFP Firmware Update Center. Please enter password for admin"},
        headers={"Server": "Microsoft-IIS/10.0", "X-Powered-By": "PHP/7.3.25",
                 "WWW-Authenticate": 'Basic realm="MFP Firmware Update Center. Please enter password for admin"'}),
      S(135, "msrpc", "Microsoft Windows RPC"),
      S(445, "microsoft-ds", "Microsoft Windows 7 - 10 microsoft-ds", extrainfo="workgroup: WORKGROUP"),
      S(5985, "http", "Microsoft HTTPAPI httpd", "2.0", extrainfo="SSDP/UPnP")],
     {"creds": [(80, "admin:admin")]}),
    ("B5 CONTROL devel: anonymous ftp into the IIS web root", None,
     [S(21, "ftp", "Microsoft ftpd", scripts={"ftp-anon": "Anonymous FTP login allowed (FTP code 230)\n03-18-17  01:06AM       <DIR>          aspnet_client\n"
                                                         "03-17-17  04:37PM                  689 iisstart.htm"}),
      S(80, "http", "Microsoft IIS httpd", "7.5", scripts={"http-title": "IIS7"})],
     {"creds": [(21, "anonymous:*")]}),
    ("B5 CONTROL antique: HP JetDirect telnet + SNMP public", None,
     [S(23, "telnet", reply="HP JetDirect"),
      S(161, "snmp", "SNMPv1 server", extrainfo="public", proto="udp")],
     {"version": [(23, "jetdirect", "")], "creds": [(161, "*public*")]}),
    ("B5 blunder: bludit (generator names the site, not the CMS)", ["CVE-2019-16113", "EDB-47699"],
     [S(80, "http", "Apache httpd", "2.4.41", extrainfo="(Ubuntu)",
        scripts={"http-generator": "Blunder", "http-title": "Blunder | A blunder of interesting facts"})],
     {"version": [(80, "bludit", "3.9.2")]}),
    # ---- header boxes (2026-12-04): the response headers searchmap's own GET
    # sees, as curl -v shows them. Salt's is quoted from the user's lab output;
    # Jenkins sends X-Jenkins on every response.
    ("H salt master, X-Upstream header on 8000", ["CVE-2020-11651"],
     [S(22, "ssh", "OpenSSH", "7.4"), S(80, "http", "nginx", "1.16.1"),
      S(4505, "zmtp", "ZeroMQ ZMTP", "2.0"), S(4506, "zmtp", "ZeroMQ ZMTP", "2.0"),
      S(8000, "http", "nginx", "1.16.1", headers={"Server": "nginx/1.16.1", "X-Upstream": "salt-api/3000-1"})]),
    ("H jenkins 2.137 behind a Jetty banner, X-Jenkins header", ["CVE-2018-1000861", "CVE-2019-1003000"],
     [S(22, "ssh", "OpenSSH", "7.6p1"),
      S(8080, "http", "Jetty", "9.4.z-SNAPSHOT", headers={"Server": "Jetty(9.4.z-SNAPSHOT)", "X-Jenkins": "2.137",
                                                          "X-Hudson": "1.395", "X-Content-Type-Options": "nosniff"})]),
    ("H CONTROL headers that name no application", None,
     [S(80, "http", "nginx", "1.18.0", headers={"Server": "nginx/1.18.0", "Via": "1.1 google", "X-Request-Id": "8f1c2a",
                                                "X-Frame-Options": "DENY", "Content-Type": "text/html; charset=utf-8"})]),
    # ---- real scan (2026-12-18): Metasploitable 2 on the user's Proxmox,
    # nmap -sV -sC -p- as searchmap runs it. 30 services: the size where the
    # !! vsftpd backdoor sank to #7 under unverified leads. Any of its four
    # unauthenticated backdoor CVEs is a correct way in.
    ("R metasploitable2 (real scan, 30 services)", ["CVE-2011-2523", "CVE-2010-2075", "CVE-2004-2687", "CVE-2007-2447"],
     [S(21, 'ftp', 'vsftpd', '2.3.4'),
      S(22, 'ssh', 'OpenSSH', '4.7p1 Debian 8ubuntu1', extrainfo='protocol 2.0'),
      S(23, 'telnet', 'Linux telnetd', ''),
      S(25, 'smtp', 'Postfix smtpd', ''),
      S(53, 'domain', 'ISC BIND', '9.4.2'),
      S(80, 'http', 'Apache httpd', '2.2.8', extrainfo='(Ubuntu) DAV/2'),
      S(111, 'rpcbind', '', '2', extrainfo='RPC #100000'),
      S(139, 'netbios-ssn', 'Samba smbd', '3.X - 4.X', extrainfo='workgroup: WORKGROUP'),
      S(445, 'netbios-ssn', 'Samba smbd', '3.X - 4.X', extrainfo='workgroup: WORKGROUP'),
      S(512, 'exec', 'netkit-rsh rexecd', ''),
      S(513, 'login', '', ''),
      S(514, 'shell', 'Netkit rshd', ''),
      S(1099, 'java-rmi', 'GNU Classpath grmiregistry', ''),
      S(1524, 'bindshell', 'Metasploitable root shell', ''),
      S(2049, 'nfs', '', '2-4', extrainfo='RPC #100003'),
      S(2121, 'ftp', 'ProFTPD', '1.3.1'),
      S(3306, 'mysql', 'MySQL', '5.0.51a-3ubuntu5'),
      S(3632, 'distccd', 'distccd', 'v1', extrainfo='(GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4)'),
      S(5432, 'postgresql', 'PostgreSQL DB', '8.3.0 - 8.3.7'),
      S(5900, 'vnc', 'VNC', '', extrainfo='protocol 3.3'),
      S(6000, 'X11', '', '', extrainfo='access denied'),
      S(6667, 'irc', 'UnrealIRCd', ''),
      S(6697, 'irc', 'UnrealIRCd', ''),
      S(8009, 'ajp13', 'Apache Jserv', '', extrainfo='Protocol v1.3'),
      S(8180, 'http', 'Apache Tomcat/Coyote JSP engine', '1.1'),
      S(8787, 'drb', 'Ruby DRb RMI', '', extrainfo='Ruby 1.8; path /usr/lib/ruby/1.8/drb'),
      S(40384, 'nlockmgr', '', '1-4', extrainfo='RPC #100021'),
      S(42655, 'mountd', '', '1-3', extrainfo='RPC #100005'),
      S(44691, 'status', '', '1', extrainfo='RPC #100024'),
      S(57848, 'java-rmi', 'GNU Classpath grmiregistry', '')]),
    # real scan (2026-12-18): Metasploitable 3 (Windows 2008 R2) on the user's
    # Proxmox, 42 services. 8484's Jenkins comes from its X-Jenkins header, as
    # searchmap's own fingerprint read it. Any documented way in counts:
    # EternalBlue, Elasticsearch 1.1.1 MVEL/Groovy, ManageEngine, Jenkins,
    # Struts, Axis2.
    ("R metasploitable3 (real scan, 42 services)", ["CVE-2017-0144", "CVE-2014-3120", "CVE-2015-1427", "CVE-2015-8249",
                                                   "CVE-2015-8103", "CVE-2016-3087", "CVE-2010-0219"],
     [S(21, 'ftp', 'Microsoft ftpd', ''),
      S(22, 'ssh', 'OpenSSH', '7.1', extrainfo='protocol 2.0'),
      S(80, 'http', 'Microsoft IIS httpd', '7.5'),
      S(135, 'msrpc', 'Microsoft Windows RPC', ''),
      S(139, 'netbios-ssn', 'Microsoft Windows netbios-ssn', ''),
      S(445, 'microsoft-ds', 'Microsoft Windows Server 2008 R2 - 2012 microsoft-ds', ''),
      S(1617, 'java-rmi', 'Java RMI', ''),
      S(3306, 'mysql', 'MySQL', '5.5.20-log'),
      S(3700, 'giop', '', ''),
      S(3820, 'giop', '', ''),
      S(3920, 'exasoftport1', '', ''),
      S(4848, 'http', 'Oracle GlassFish', '4.0', extrainfo='Servlet 3.1; JSP 2.3; Java 1.8'),
      S(5985, 'http', 'Microsoft HTTPAPI httpd', '2.0', extrainfo='SSDP/UPnP'),
      S(7676, 'java-message-service', 'Java Message Service', '301'),
      S(8009, 'ajp13', 'Apache Jserv', '', extrainfo='Protocol v1.3'),
      S(8020, 'http', 'Apache httpd', ''),
      S(8027, 'papachi-p2p-srv', '', ''),
      S(8080, 'http', 'Oracle GlassFish', '4.0', extrainfo='Servlet 3.1; JSP 2.3; Java 1.8'),
      S(8181, 'http', 'Oracle GlassFish', '4.0', extrainfo='Servlet 3.1; JSP 2.3; Java 1.8'),
      S(8282, 'http', 'Apache Tomcat/Coyote JSP engine', '1.1'),
      S(8383, 'http', 'Apache httpd', ''),
      S(8484, 'http', 'Jetty', 'winstone-2.8', headers={"X-Jenkins": "1.637", "X-Hudson": "1.395"}),
      S(8585, 'http', 'Apache httpd', '2.2.21', extrainfo='(Win64) PHP/5.3.10 DAV/2'),
      S(8686, 'java-rmi', 'Java RMI', ''),
      S(9200, 'http', 'Elasticsearch REST API', '1.1.1', extrainfo='name: Prototype; Lucene 4.7'),
      S(9300, 'vrace', '', ''),
      S(47001, 'http', 'Microsoft HTTPAPI httpd', '2.0', extrainfo='SSDP/UPnP'),
      S(49152, 'msrpc', 'Microsoft Windows RPC', ''),
      S(49153, 'msrpc', 'Microsoft Windows RPC', ''),
      S(49154, 'msrpc', 'Microsoft Windows RPC', ''),
      S(49175, 'msrpc', 'Microsoft Windows RPC', ''),
      S(49176, 'java-rmi', 'Java RMI', ''),
      S(49177, 'tcpwrapped', '', ''),
      S(49178, 'msrpc', 'Microsoft Windows RPC', ''),
      S(49238, 'msrpc', 'Microsoft Windows RPC', ''),
      S(49255, 'ssh', 'Apache Mina sshd', '0.8.0', extrainfo='protocol 2.0'),
      S(49256, 'jenkins-listener', 'Jenkins TcpSlaveAgentListener', ''),
      S(49274, 'java-rmi', 'Java RMI', ''),
      S(49278, '', '', ''),
      S(49279, '', '', ''),
      S(49280, '', '', '')]),
    # ---- no CVE foothold: what gets promoted when nothing should be?
    ("CONTROL modern linux web", None,
     [S(22, "ssh", "OpenSSH", "8.9p1"), S(80, "http", "Apache httpd", "2.4.52"), S(3306, "mysql", "MySQL", "8.0.30")]),
    ("CONTROL windows iis + mssql", None,
     [S(80, "http", "Microsoft IIS httpd", "10.0"), S(1433, "ms-sql-s", "Microsoft SQL Server 2019", "15.00.2000")]),
    ("CONTROL unknown service on a module's default port", None,
     [S(22, "ssh", "OpenSSH", "8.9p1"), S(3632, "unknown", "", "")]),
]

# Batch 6 is a hold-out: built by someone who never ran searchmap on it, kept
# in its own file and scored only with --with-b6, so the engine fixes made from
# batch 5 can be checked against boxes they were not shaped by.
if "--with-b6" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b6 import BOXES_B6                               # noqa: E402
    BOXES = BOXES + BOXES_B6
# Batch 7: the same kind of hold-out, built after the batch 6 fixes; it may
# quote pages a GET returns (pages=), which the live fingerprint reads.
if "--with-b7" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b7 import BOXES_B7                               # noqa: E402
    BOXES = BOXES + BOXES_B7
# Batch 8: hold-out built after the version tricks (Wappalyzer, OSV, version
# URLs, error pages); each box carries visible= (banner/page/brute/manual),
# set blind by its builder, so the summary can say how the tool does on
# the footholds a scan can see versus those it cannot.
if "--with-b12" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b12 import BOXES_B12                             # noqa: E402
    BOXES = BOXES + BOXES_B12
if "--with-b13" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b13 import BOXES_B13                             # noqa: E402
    BOXES = BOXES + BOXES_B13
if "--with-b11" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b11 import BOXES_B11                             # noqa: E402
    BOXES = BOXES + BOXES_B11
if "--with-b10" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b10 import BOXES_B10                             # noqa: E402
    BOXES = BOXES + BOXES_B10
if "--with-b9" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b9 import BOXES_B9                               # noqa: E402
    BOXES = BOXES + BOXES_B9
if "--with-b8" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from corpus_b8 import BOXES_B8                               # noqa: E402
    BOXES = BOXES + BOXES_B8

# The user's own lab scans (real nmap XML + the way in from their notes). They
# live OUTSIDE the repo (OffSec lab content; the repo is pushed): --with-lab
# reads ~/lab-archive/corpus_lab.py, or --with-lab=PATH.
_lab = next((a for a in sys.argv if a.startswith("--with-lab")), "")
if _lab:
    import importlib.util
    _path = _lab.split("=", 1)[1] if "=" in _lab else os.path.expanduser("~/lab-archive/corpus_lab.py")
    _spec = importlib.util.spec_from_file_location("corpus_lab", _path)
    _mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    BOXES = BOXES + _mod.BOXES_LAB


def _services_from_xml(spec):
    """A real scan: nmap's XML through searchmap's own ingest, as --xml does."""
    from smap.discovery import nmap as _nmap
    from smap.discovery import ntlm
    host = next(h for h in _nmap.ingest(spec["xml"]) if h.ip == spec["ip"])
    ntlm.apply(host)                                  # the Windows build, as the scan pipeline does
    return host.services


def hi(f):
    return f.headline


def attack_surface(services):
    """Same admission rules as reporting/terminal._summary, default view."""
    out = []
    for s in services:
        lead_only = s.confidence != "HIGH"
        for f in s.findings:
            if (f.confidence == Confidence.NOT_APPLICABLE or not hi(f) or f.is_dos or f.weak
                    or f.client_side or f.backport or f.wrong_os):
                continue
            if lead_only and not (f.kev or any(e.runnable for e in f.exploits)):
                continue
            out.append((s, f))
    out.sort(key=lambda sf: sf[1].priority)
    seen, uniq = set(), []
    for s, f in out:
        if f.cve_id not in seen:
            seen.add(f.cve_id)
            uniq.append((s, f))
    return uniq


def names(f, cves):
    """The row is the expected answer: its id, or an expected EDB id among
    the exploits the row shows (an exploit whose CVEs the row is keyed by)."""
    return f.cve_id in cves or any(f"EDB-{e.edb_id}" in cves for e in f.exploits)


def rank_of(surface, all_findings, cves):
    for n, (_, f) in enumerate(surface, 1):
        if names(f, cves):
            return n, f
    hit = next((f for f in all_findings if names(f, cves)), None)
    return ("absent" if hit else "not found"), hit


def main():
    show_tops = "--tops" in sys.argv
    from smap.fingerprint import apps
    rows = []
    only = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--only=")), "")
    offline = "--offline" in sys.argv
    checks_out = []
    # findings produced per engine pass, [blind boxes, tuned boxes]
    fired: dict = collections.defaultdict(lambda: [0, 0])
    blind = lambda n: n.startswith(("B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B13", "H ", "R ", "L "))
    for box in BOXES:
        name, expect, svcs = box[:3]
        check = box[3] if len(box) > 3 else {}
        if only and not name.startswith(only):
            continue
        services = []
        if isinstance(svcs, dict):                    # a lab box: real XML
            services = _services_from_xml(svcs)
            for s in services:
                apps.from_nmap_scripts(s)
                apps.from_reply(s)
                apps.from_extrainfo(s)
            svcs = []
        for d in copy.deepcopy(svcs):
            scripts = d.pop("scripts", {})
            headers = d.pop("headers", {})
            s = Service(d["port"], d.pop("proto", "tcp"), d["name"], product=d["product"], version=d["version"],
                        extrainfo=d.pop("extrainfo", ""), host_ip="10.9.9.9")
            s.scripts = scripts
            s.reply = d.pop("reply", "")
            apps.from_headers(s, headers)
            apps.from_nmap_scripts(s)
            apps.from_reply(s)
            apps.from_extrainfo(s)
            pages = d.pop("pages", None)
            if pages:
                _fingerprint_from_pages(s, pages, headers)
            services.append(s)
        engine.share_versions(services)
        distro.infer(services)
        for s in services:
            engine.enrich_service(s, offline=offline)
        if check:
            checks_out.append((name, score_checks(services, check)))
        allf = [f for s in services for f in s.findings]
        surf = attack_surface(services)
        (r_on, f), top, n = rank_of(surface=surf, all_findings=allf, cves=expect or []), surf[:3], len(surf)
        made = f.made_by if f is not None else ""
        why = ""
        if f is not None:
            why = f"{f.confidence.word_for(f.weak)}, {f.impact}, kev={'y' if f.kev else 'n'}, exp={len(f.exploits)}"
        rows.append((name, expect, r_on, made, n, why, top, check.get("visible", "")))
        for fd in allf:
            fired[fd.made_by or "?"][0 if blind(name) else 1] += 1
        print(f".", end="", flush=True, file=sys.stderr)
    print(file=sys.stderr)
    print(f"{'box':48} {'expected':16} {'rank':>9} {'pass':>7} {'of':>4}  detail")
    for name, expect, r_on, made, n, why, top, _vis in rows:
        exp = (expect or ["(none)"])[0]
        print(f"{name:48} {exp:16} {str(r_on) if expect else '-':>9} {made if expect else '-':>7} {n:>4}  {why}")
        if show_tops or not expect:
            for k, (s, f) in enumerate(top, 1):
                print(f"      top{k}: {s.port:<6}{f.cve_id:16} {f.confidence.word_for(f.weak):10} {f.impact:11} "
                      f"cvss {f.cvss_score} kev={'y' if f.kev else 'n'} exp={len(f.exploits)}"
                      f"{' [' + f.component + ']' if f.component else ''}")
    for label, pick in (("batch 1 (rules were tuned on these)", lambda n: not n.startswith(("B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "H ", "R ", "L "))),
                        ("batch 2 (added after)", lambda n: n.startswith("B2")),
                        ("batch 3 (added after)", lambda n: n.startswith("B3")),
                        ("batch 4 (added after)", lambda n: n.startswith("B4")),
                        ("batch 5 (blind: scored before any change)", lambda n: n.startswith("B5")),
                        ("batch 6 (hold-out: scored once, after the batch 5 fixes)", lambda n: n.startswith("B6")),
                        ("batch 7 (hold-out: scored once, after the batch 6 fixes)", lambda n: n.startswith("B7")),
                        ("batch 8 (hold-out: scored once, after the version tricks)", lambda n: n.startswith("B8")),
                        ("batch 9 (hold-out: scored once, after the V2 round)", lambda n: n.startswith("B9")),
                        ("batch 10 (hold-out: scored once, after the evidence miner)", lambda n: n.startswith("B10")),
                        ("batch 11 (hold-out: scored once, after the matching round)", lambda n: n.startswith("B11")),
                        ("batch 12 (hold-out: scored once, after the reading-and-chain round)", lambda n: n.startswith("B12")),
                        ("batch 13 (hold-out: scored once, after the loot round)", lambda n: n.startswith("B13")),
                        ("your lab scans (local, real XML)", lambda n: n.startswith("L ")),
                        ("header boxes", lambda n: n.startswith("H ")),
                        ("real scans", lambda n: n.startswith("R "))):
        scored = [r for r in rows if r[1] and pick(r[0])]
        if not scored:
            continue
        top1 = sum(1 for r in scored if r[2] == 1)
        top3 = sum(1 for r in scored if isinstance(r[2], int) and r[2] <= 3)
        nf = sum(1 for r in scored if r[2] == "not found")
        print(f"\n{label}: #1 {top1}/{len(scored)}   top 3 {top3}/{len(scored)}   not found {nf}")

    # which pass found the foothold, and how much each pass produces: a pass
    # that fires a lot and never finds a foothold on blind boxes is dead weight
    print("\nper engine pass (blind = B5-B13, H, R, L boxes; tuned = B1-B4):")
    print(f"  {'pass':8} {'foothold top3 blind':>20} {'any rank blind':>15} {'top3 tuned':>11} {'findings blind':>15} {'tuned':>7}")
    passes = sorted(set(list(fired) + [r[3] for r in rows if r[3]]))
    for ps in passes:
        mine = [r for r in rows if r[1] and r[3] == ps]
        bl = [r for r in mine if blind(r[0])]
        tu = [r for r in mine if not blind(r[0])]
        t3 = lambda rs: sum(1 for r in rs if isinstance(r[2], int) and r[2] <= 3)
        print(f"  {ps:8} {t3(bl):>20} {len(bl):>15} {t3(tu):>11} {fired[ps][0]:>15} {fired[ps][1]:>7}")

    # by how visible the foothold is (visible= set blind by the batch builder):
    # a scan tool is judged on what a scan can see; the rest says how often
    # the way in was never reachable from here
    tagged = [r for r in rows if r[1] and r[7]]
    if tagged:
        print("\nby foothold visibility (builder's blind tag):")
        for cls, meaning in (("banner", "product and version in nmap -sV itself"),
                             ("page", "named on /, robots.txt, the redirect target or a robots path"),
                             ("brute", "only at a path or vhost a wordlist has to find"),
                             ("manual", "needs source, a login, a chain or custom code")):
            part = [r for r in tagged if r[7] == cls]
            if not part:
                continue
            top3 = sum(1 for r in part if isinstance(r[2], int) and r[2] <= 3)
            top1 = sum(1 for r in part if r[2] == 1)
            print(f"  {cls:7} {top3}/{len(part)} in top 3 (#1 {top1})   - {meaning}")
        seen = [r for r in tagged if r[7] in ("banner", "page")]
        if seen:
            print(f"  scan-visible (banner + page): {sum(1 for r in seen if isinstance(r[2], int) and r[2] <= 3)}"
                  f"/{len(seen)} in top 3")

    if checks_out:
        print("\nversion and default-creds checks (port: expected -> what searchmap ended with)")
        tally = {"version": [0, 0], "creds": [0, 0]}
        for name, results in checks_out:
            for kind, ok, line in results:
                tally[kind][1] += 1
                tally[kind][0] += ok
                print(f"  {'ok  ' if ok else 'MISS'} {kind:7} {name[:40]:40} {line}")
        for kind, (ok, n) in tally.items():
            if n:
                print(f"{kind}: {ok}/{n}")


def _fingerprint_from_pages(s, pages, headers):
    """Run the live web fingerprint against the pages a write-up quotes
    instead of the network: key '/path' is a request to the box's IP,
    'http://vhost/path' one with that Host header. A '/' the box has no entry
    for is what nmap saw: its 'Did not follow redirect to X' or its title.
    Pages nobody quoted answer nothing. whatweb and the TLS certificate are
    not modelled."""
    import urllib.parse
    from smap.fingerprint import web
    from smap.fingerprint import apps as _apps

    def fake(url, host="", **_kw):
        u = urllib.parse.urlsplit(url)
        path = u.path + ("?" + u.query if u.query else "")
        keys = ([f"{u.scheme}://{host}{path}", f"http://{host}{path}", f"https://{host}{path}",
                 f"{u.scheme}://{host}:{u.port}{path}"] if host else [path])
        for k in keys:
            if k in pages:
                pg = pages[k]
                return dict(pg.get("headers", {})), pg.get("body", "").encode("latin-1", "replace"), pg.get("status", 200)
        if not host and path == "/":
            title = s.scripts.get("http-title", "")
            m = re.search(r"redirect to (\S+)", title)
            if m:
                return {"Location": m.group(1)}, b"", 302
            if headers or title:
                first = title.splitlines()[0] if title else ""
                return dict(headers), f"<title>{first}</title>".encode(), 200
        return {}, b"", 0

    saved = (web._http_get, web._tls_cert_cn, _apps.available)
    web._http_get, web._tls_cert_cn, _apps.available = fake, (lambda *a: ""), (lambda: False)
    try:
        if not web.is_web(s):
            web.probe_http(s)
        web.fingerprint(s)
    finally:
        web._http_get, web._tls_cert_cn, _apps.available = saved


def _found_versions(s):
    """Every (product, version) searchmap ends with for a service: nmap's own,
    a guessed version, and each app the fingerprints named."""
    out = [(s.product or s.name or "", s.version or "")]
    if s.guess_version:
        out.append((s.product or "", s.guess_version + " (guess)"))
    out += [(a.get("product", ""), a.get("version", "")) for a in s.apps if not a.get("client")]
    return out


def score_checks(services, check):
    """check = {"version": [(port, product word, version prefix)], "creds": [(port, "user:pass")]}.
    A cred counts as on screen when it falls inside what the terminal prints
    for that port (6 known defaults, 3 from the generic long-shot list)."""
    from smap.intelligence import creds as _creds
    by_port = {s.port: s for s in services}
    res = []
    for port, word, ver in check.get("version", []):
        s = by_port.get(port)
        if s is None:
            res.append(("version", False, f"{port}: {word} {ver} -> port not in the scan"))
            continue
        found = _found_versions(s)
        ok = any(word.lower() in p.lower() and (v.replace(" (guess)", "").startswith(ver) if ver else True)
                 for p, v in found)
        res.append(("version", ok, f"{port}: {word} {ver} -> " + "; ".join(f"{p} {v}".strip() for p, v in found if p or v)[:90]))
    for port, cred in check.get("creds", []):
        s = by_port.get(port)
        if s is None:
            res.append(("creds", False, f"{port}: {cred} -> port not in the scan"))
            continue
        lst = s.default_creds
        n = 3 if s.default_creds_source == _creds.GENERIC_SOURCE else 6
        def hit(c):
            if cred.startswith("*") and cred.endswith("*"):
                return cred.strip("*") in c
            if cred.endswith("*"):
                return c.startswith(cred[:-1])
            return c == cred
        pos = next((i for i, c in enumerate(lst, 1) if hit(c)), 0)
        ok = 0 < pos <= n
        where = (f"#{pos} of {len(lst)} [{s.default_creds_source}]" if pos else
                 f"not listed ({len(lst)} listed [{s.default_creds_source}])" if lst else "no creds listed")
        res.append(("creds", ok, f"{port}: {cred} -> {where}"))
    return res


if __name__ == "__main__":
    main()
