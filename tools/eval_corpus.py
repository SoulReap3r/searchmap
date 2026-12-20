#!/usr/bin/env python3
"""Known-answer evaluation: where does the real way in land?

Each box below is a set of service banners exactly as nmap prints them, built
from publicly documented vulnerable versions, with the CVE that is the known
foothold. Nothing is scanned: the banners are fed to the same pipeline a real
scan uses (pairings, CPE resolution, NVD, KEV, Exploit-DB, Metasploit index)
and the attack-surface order is computed the way the terminal report does.

  python3 tools/eval_corpus.py            # table: rank of the known answer per box
  python3 tools/eval_corpus.py --tops     # also print each box's top 3

Reported per box: the rank of the expected CVE in the default attack surface,
with the "unverified + KEV + exploit" promotion ON and OFF. 'absent' means the
finding exists but the default view filters it; 'not found' means searchmap
never produced it. Boxes with expect=None have no CVE foothold: they are there
to see what gets promoted when nothing should be.
"""
import os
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
            if lead_only and not (f.kev or any(e.edb_id or e.is_metasploit for e in f.exploits)):
                continue
            out.append((s, f))
    out.sort(key=lambda sf: sf[1].priority)
    seen, uniq = set(), []
    for s, f in out:
        if f.cve_id not in seen:
            seen.add(f.cve_id)
            uniq.append((s, f))
    return uniq


def rank_of(surface, all_findings, cves):
    for n, (_, f) in enumerate(surface, 1):
        if f.cve_id in cves:
            return n, f
    hit = next((f for f in all_findings if f.cve_id in cves), None)
    return ("absent" if hit else "not found"), hit


def main():
    show_tops = "--tops" in sys.argv
    from smap.fingerprint import apps
    rows = []
    only = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--only=")), "")
    for name, expect, svcs in BOXES:
        if only and not name.startswith(only):
            continue
        services = []
        for d in svcs:
            scripts = d.pop("scripts", {})
            headers = d.pop("headers", {})
            s = Service(d["port"], "tcp", d["name"], product=d["product"], version=d["version"],
                        extrainfo=d.pop("extrainfo", ""), host_ip="10.9.9.9")
            s.scripts = scripts
            apps.from_headers(s, headers)
            apps.from_nmap_scripts(s)
            apps.from_extrainfo(s)
            services.append(s)
        engine.share_versions(services)
        distro.infer(services)
        for s in services:
            engine.enrich_service(s)
        allf = [f for s in services for f in s.findings]
        res = {}
        for flag in (True, False):
            # "off" = the ranking as it stood before the measured rules
            models.EXPLOIT_KIND_WEIGHT = models.DEMOTE_CONDITIONAL = models.PROMOTE_EXPLOIT_LEADS = models.DEMOTE_LOCAL = models.MSF_RANK_BONUS = models.PROMOTE_GO_FIRST = models.PROMOTE_NEEDS_FEW = models.DEMOTE_NEEDS_LOGIN = flag
            surf = attack_surface(services)
            res[flag] = (rank_of(surface=surf, all_findings=allf, cves=expect or []), surf[:3], len(surf))
        models.EXPLOIT_KIND_WEIGHT = models.DEMOTE_CONDITIONAL = models.PROMOTE_EXPLOIT_LEADS = models.DEMOTE_LOCAL = models.MSF_RANK_BONUS = models.PROMOTE_GO_FIRST = models.PROMOTE_NEEDS_FEW = models.DEMOTE_NEEDS_LOGIN = True
        (r_on, f), top, n = res[True]
        (r_off, _), top_off, _ = res[False]
        why = ""
        if f is not None:
            why = f"{f.confidence.word_for(f.weak)}, {f.impact}, kev={'y' if f.kev else 'n'}, exp={len(f.exploits)}"
        rows.append((name, expect, r_on, r_off, n, why, top, top_off))
        print(f".", end="", flush=True, file=sys.stderr)
    print(file=sys.stderr)
    print(f"{'box':48} {'expected':16} {'rank':>9} {'rules off':>9} {'of':>4}  detail")
    for name, expect, r_on, r_off, n, why, top, top_off in rows:
        exp = (expect or ["(none)"])[0]
        print(f"{name:48} {exp:16} {str(r_on) if expect else '-':>9} {str(r_off) if expect else '-':>9} {n:>4}  {why}")
        if show_tops or not expect:
            for k, (s, f) in enumerate(top, 1):
                print(f"      top{k}: {s.port:<6}{f.cve_id:16} {f.confidence.word_for(f.weak):10} {f.impact:11} "
                      f"cvss {f.cvss_score} kev={'y' if f.kev else 'n'} exp={len(f.exploits)}"
                      f"{' [' + f.component + ']' if f.component else ''}")
    for label, pick in (("batch 1 (rules were tuned on these)", lambda n: not n.startswith(("B2", "B3", "B4", "H ", "R "))),
                        ("batch 2 (added after)", lambda n: n.startswith("B2")),
                        ("batch 3 (added after)", lambda n: n.startswith("B3")),
                        ("batch 4 (added last)", lambda n: n.startswith("B4")),
                        ("header boxes", lambda n: n.startswith("H ")),
                        ("real scans", lambda n: n.startswith("R "))):
        scored = [r for r in rows if r[1] and pick(r[0])]
        if not scored:
            continue
        top1 = sum(1 for r in scored if r[2] == 1)
        top3 = sum(1 for r in scored if isinstance(r[2], int) and r[2] <= 3)
        top3_off = sum(1 for r in scored if isinstance(r[3], int) and r[3] <= 3)
        nf = sum(1 for r in scored if r[2] == "not found")
        print(f"\n{label}: #1 {top1}/{len(scored)}   top 3 {top3}/{len(scored)}   not found {nf}   "
              f"(top 3 with the measured rules off: {top3_off}/{len(scored)})")


if __name__ == "__main__":
    main()
