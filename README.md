# searchmap v3.0

A reconnaissance, **vulnerability-intelligence** and manual-exploitation
*recommendation* framework for OSCP-style engagements. It takes an imperfect
service fingerprint, identifies the real software, discovers **applicable real
CVEs** from live intelligence sources, finds relevant public exploits, and
recommends accurate manual investigation steps — **without producing misleading
results, and without ever launching an exploit itself.**

The point is not "nmap piped into searchsploit". The point is the
**applicability engine**: for every CVE, it checks the detected version against
the real affected-version ranges in NVD and labels each finding
`CONFIRMED / PROBABLE / POSSIBLE`, with evidence. A 2007 Ragnarok bug that lists
Apache as an unbounded wildcard does **not** get reported against your
Apache 2.4.49.

```bash
searchmap 10.10.10.5                     # scan + map (exam profile, default)
searchmap 10.10.10.5 --cve               # + nmap vuln/vulners NSE
searchmap 10.10.10.5 --deep-enum         # + credentialed enum suggestions
searchmap --xml scan.xml                 # ingest an existing nmap -oX
searchmap 10.10.10.5 --profile lab       # enable lab-only engines (nuclei, nikto)
searchmap 10.10.10.5 --format html -o report.html
searchmap --xml scan.xml --format atlas -o box.atlas.json   # OSCP Atlas import: ports + top CVE per port
searchmap cve CVE-2021-41773             # look up one CVE (full detail)
searchmap research "Apache httpd 2.4.49" # ad-hoc product research
searchmap update-db                      # refresh CISA KEV feed + caches
searchmap doctor                         # dependencies / connectivity / policy
```

## How it works (4 stages)

1. **DISCOVER** — `nmap -sV` (or ingest `--xml`). NSE CVE strings are harvested.
   The version pass also runs a few login-free nmap scripts, each only on its
   own ports, for what `-sV` leaves out (see *Version accuracy* below).
2. **FINGERPRINT** — actively probes web services (HTTP headers, title, body
   signatures, TLS cert CN) to recover the product+version nmap misses, e.g.
   *Apache Tomcat 9.0.16* behind a *ManageEngine* console. Conflicting signals
   are preserved, not silently overwritten.
3. **CORRELATE** — the intelligence engine:
   - resolves product → **CPE** (curated alias map + NVD CPE dictionary),
   - pulls CVEs from **NVD 2.0**, then **re-verifies each against the detected
     version** (semantic version comparison, affected ranges, wildcard
     detection) to assign a confidence + evidence,
   - enriches with **FIRST EPSS** (exploit probability), **CISA KEV** (actively
     exploited), and **Exploit-DB / PoC references** (searchsploit + NVD
     exploit-tagged refs).
4. **RECOMMEND** — per finding: prerequisites (parsed from the CVSS vector),
   research commands (all *inspect/copy*, never a fabricated run line), a manual
   test process, and a validation step that warns about distro backports.
   Plus an **ATTACK SURFACE — start here (ranked)** summary scored on real
   evidence (KEV, exploit existence, EPSS, CVSS) — not description keywords.

Stages 2–4 run host by host. On a live scan each host is analysed and its
section printed as soon as its own version scan finishes, so the fast hosts
are readable while the slow one is still being scanned; the ranked attack
surface across every host comes last. A saved `--xml` scan prints in scan order.

## Intelligence sources

| Source | Use | Online | Offline |
|---|---|---|---|
| NIST **NVD 2.0** | CVEs, CPE match, CVSS, CWE, refs | API (cached) | from cache |
| FIRST **EPSS** | exploitation probability | API (cached) | from cache |
| CISA **KEV** | actively-exploited flag | feed + NVD inline | `update-db` feed |
| **Exploit-DB** | public exploits / PoCs | local `searchsploit` | local |
| **VulnCheck KEV** (optional, free token) | exploit repositories for known-exploited CVEs, shown on findings | daily backup download | local index |
| **nmap NSE** | version-less protocol bugs (MS17-010) | `--cve` | n/a |
| **Grype** database (optional: `grype` + `grype db update`, ~4 GB) | offline CVE matching where NVD had nothing; Ubuntu/Debian per-release fixed / not-affected verdicts | `grype db update` | local, SQLite |
| **Wappalyzer** fingerprints ([enthec/webappanalyzer](https://github.com/enthec/webappanalyzer), GPL-3.0) | web apps, WordPress plugins and their versions from headers, cookies, meta, script paths, HTML | fetched on the first online scan, weekly refresh | local copy (not shipped in this repo) |

Everything is cached under `~/.local/share/searchmap/`. `--offline` serves only
cached intel. **Privacy:** queries carry only public product ids / CVE ids — the
target IP and your identity never leave the box. Set `NVD_API_KEY` to lift the
anonymous 5-req/30s rate limit to 50; set `VULNCHECK_API_TOKEN` (free community
account) for VulnCheck's exploit links.

## Exam vs lab

Two profiles, declared in [smap/policies/policy.yaml](smap/policies/policy.yaml)
and enforced positively (a capability runs only if the active profile lists it).

- **EXAM (default)** — enumeration + external research only; you run every
  exploit by hand. `nuclei`, `nikto`, credential spraying and any auto-exploit
  are **blocked**. `--cve` (nmap vuln NSE) is *permitted but flagged* as
  intrusive — confirm it is exam-legal for you.
- **LAB (`--profile lab`)** — adds automated scanners against explicitly
  authorized targets. Even here, searchmap **never launches an exploit itself.**

> The policy is based on PEN-200 / OSCP guidance. **Verify against the current
> official OffSec exam guide** — the manifest is deliberately conservative where
> eligibility is uncertain.

## Install

```bash
# option A: just run it (keeps ~/.local/bin/searchmap on PATH)
ln -sf "$PWD/searchmap.py" ~/.local/bin/searchmap

# option B: packaged install
pipx install .        # or: pip install --user .
```

Requires Python ≥3.10 and `nmap` + `searchsploit`. Optional tools (nxc, whatweb, grype,
nuclei, …) are used when present and never fatal if missing — run
`searchmap doctor` to see what's available.

## Version accuracy

`nmap -sV` is the engine: nothing else comes close on old software (it has
about 12,000 version signatures). searchmap adds to it where it falls short:

- **IRC server version.** `-sV` names UnrealIRCd but not *3.2.8.1* (the
  backdoored release). `smap-irc-version.nse` signs on as an ordinary client
  and reads the version from the welcome lines, waiting up to 30 s for servers
  that first try a reverse-DNS lookup (nmap's `irc-info` gives up at 6 s). It
  signs on once per host and waits out a reconnect throttle once.
- **Windows build.** `-sV` never names it on current Windows (SMB1 is off, so
  `smb-os-discovery` has nothing to read). The build comes from the NTLM
  challenge, which needs no login: `smap-smb-ntlm-info.nse` (SMB2/3),
  `smap-winrm-ntlm-info.nse` (WinRM answers only a POST in the Negotiate
  scheme, so nmap's `http-ntlm-info` gets nothing) and nmap's own
  `rdp-ntlm-info`, `ms-sql-ntlm-info`, `smtp-/imap-/pop3-/telnet-ntlm-info`.
  It names the host's OS line and hostname, and the SMB service's build drives
  the OS-build leads (EternalBlue on 7601, SMBGhost on 18362/18363).
- **Versions a stock config hides** (Dovecot, Postfix): guessed from the
  distro release the host's other banners name (OpenSSH *7.6p1 Ubuntu
  4ubuntu0.7* + Apache *2.4.29 (Ubuntu)* = Ubuntu 18.04, whose Dovecot is
  2.2.33.2). A guess is marked `(version guessed)` / `GUESS id`, kept apart
  from the real version, and only **promotes** the CVEs it fits to "likely":
  it never rules one out. It is not made when the release's updates moved the
  package (MySQL, PostgreSQL), and Samba and nginx are only noted (vulnerable
  Samba is often built from source: Metasploitable 2 runs 3.0.20 on an Ubuntu
  8.04 whose package is 3.0.28a). The table is `smap/data/distro_versions.json`,
  built from Launchpad and the Debian archives by `tools/build_distro_table.py`.

- **Services nmap cannot name.** nmap still keeps what they answered (the
  `servicefp` block it asks you to submit). searchmap shows it under the port
  as `said …`, decoded, and a product name in it (`220 CorpBackup Agent v2.1`,
  or an HTTP `Server:` header) gets the CVE and Exploit-DB lookup an app gets.
  On the OSCP lab's .155, nmap's "unknown" 9099 said `Server: Mobile Mouse
  Server`, which now leads straight to EDB-51010.

- **Landing-page reads (live).** A port nmap calls "unknown" that answered
  in HTTP is fingerprinted like any web port; a page that only redirects by
  script or meta refresh is followed (ServMon's `/` -> NVMS-1000 login); a
  "Powered by X | Version Y" footer and the version printed beside an
  identified app are read; changelog or version files nmap's
  `http-robots.txt` lists are fetched (Drupal's `/CHANGELOG.txt`). A
  generator tag's bare release line ("Drupal 7") is matched against every NVD
  range that reaches 7.x, as likely.

- **The site behind a name (live).** Redirects are followed by hand and stay
  on the box: a redirect to `http://bizness.htb/` is read with that Host
  header against the same IP, so the real site is fingerprinted with no
  /etc/hosts entry, and the port notes which line to add and the ffuf command
  for other sites on the IP. Directories robots.txt lists are opened and read
  the same way (Writeup's `/writeup/`); generator tags and login realms name
  products (`Basic realm=RaspAP`). nmap's safe `ssl-heartbleed` rides the
  version pass.
- **Web brute force (on by default; `--no-web-enum` skips it).** The brute force a tester runs next, bounded and
  fed back in: ffuf over 5,000 subdomains of any name the port gave away
  (redirect, nmap's title, the TLS certificate) and feroxbuster one level of
  `common.txt`, each time-limited; every hit's page is read like the landing
  page, so an app found at `/twiki` or on `dev.box.htb` gets its CVE, exploit
  and creds lookup. It costs a few minutes per web port and runs on every
  open web port unless `--no-web-enum` (or `--no-fp`) is given; then a web
  port whose landing page names nothing says to run it.

What stays unknown: services that give no version before a login (MySQL that
refuses your address, PostgreSQL's exact minor, Java RMI, custom apps). They
are left unversioned rather than guessed.

## Architecture

```
smap/
  core/          versioning, cpe, models, cache, http
  discovery/     nmap run + XML ingest, NTLM build reader, snmp (+ process walk) + ipmi UDP checks, loot (anonymous FTP / null SMB / robots-named files / listings / HTML comments), logins (lab default logins), nse/ (our nmap scripts)
  data/          distro_versions.json (stock package versions per Ubuntu/Debian release)
  fingerprint/   active HTTP/TLS probing + product signatures, Wappalyzer, web (pages, probes),
                 evidence (the miner: every name+version pair in fetched text, judged)
  intelligence/  engine (the pass order) and its passes: cves (NVD/Grype into findings),
                 leads (exploit titles, port modules, apps, NSE), titles (what a title says),
                 windows (builds, SMB banners), verdicts (distro fixed, wrong OS, pools);
                 sources nvd, grype, osv, epss, cisa, exploitdb, msf, vulncheck, creds, distro
  correlation/   applicability (the confidence engine), checks (existence checks the host answers), msfcheck (Metasploit check methods, lab)
  recommendations/
  protocols/     per-service enumeration knowledge (nxc-pointed)
  policies/      exam/lab manifest + enforcement
  reporting/     terminal (rich), json, markdown, html
tests/           308 tests inc. real NVD fixtures for false-positive resistance
```

## Tests

```bash
python3 -m pytest tests/ -q      # 319 tests
```

Covers version ordering, **applicability against frozen real NVD records**
(exact match → CONFIRMED, patched version → NOT_APPLICABLE, wildcard FP →
dropped, ranges → PROBABLE), CPE resolution, XML ingest, exam/lab isolation,
serialize round-trip, report generation, and the CLI (offline).

## Ranking

`CveFinding.priority` in `core/models.py` is one documented table, sort key
`(tier, -actionability)`:

| tier | what sits there |
|---|---|
| -1 | `!!` go-first: confirmed, unauth network, access impact, a Metasploit module or KEV entry |
| 0 | confirmed / likely matches, plus unverified leads that look like the classic foothold (unauth network RCE-class, something to run, few sibling candidates) |
| 1 | unverified (a real range that could not be compared), and the top tier's demotions: needs a shell first, needs a login with nothing to run, likely-on-a-precondition |
| 2 | weak unverified: a bare wildcard range, or a range below the build's major |
| 3 | unknown, and any pure denial of service whatever its match |
| 4 | not applicable |

Actionability inside a tier: +1.5 confirmed, +5 KEV, +4 an exploit on disk or
a module (+2 a write-up link only), +2 an `excellent`-ranked Metasploit
exploit, +0.6 x CVSS. Every row was measured on the corpus before it stayed;
the notes below carry the dates and the boxes. The eight on/off switches
those measurements used were removed in the V2 round: the table above is the
ranking.

## Ranking notes (changes you may want to revert)

- **2026-11-29 — weak POSSIBLE sinks a tier.** Two kinds of POSSIBLE used to
  rank level with each other: a CVE whose NVD node has no version bound at
  all, or whose bounded range is already ruled out by the detected build's
  major, versus one whose range is real and merely could not be compared
  against a build number. On ManageEngine Applications Manager 14710 the first
  kind filled rows 2-8 above the one authenticated RCE that matched. The build
  major is read from NVD's own CPEs (`14.9:build14900` says the first two
  digits are the major; seeded for zohocorp, learned for anyone else). Such
  findings carry `weak="<reason>"`, print as `possible*`, add a `weak:` line to
  their evidence, and sort below the rest in both the per-service table and
  the attack surface. Nothing is dropped - confidence stays POSSIBLE. Every
  line is marked `RANKING CHANGE 2026-11-29` in `core/models.py`,
  `correlation/applicability.py` and `reporting/terminal.py`; revert by
  restoring the four-tier `priority` table and dropping the `weak` field.

- **2026-12-20 — four corpus misses, fixed by the pattern behind each.**
  Measured on `tools/eval_corpus.py` (offline, same cache, before/after):
  batch 4 went from top-3 8/14 and not-found 6 to top-3 10/14 and not-found 2;
  nothing else moved except two impact labels (below).
  - *OpenSMTPD "2.0.0"* (Bratarina): a mail server's `2.0.0` is the SMTP
    status code in its replies, not a version; it is dropped
    (`engine.drop_status_code_version`), so the 6.6-pinned CVE-2020-7247 is no
    longer ruled out. #1.
  - *"Sendmail with clamav-milter"* (ClamAV): an Exploit-DB title for the
    product **with** an add-on the banner cannot show is kept as a lead that
    names the add-on and how to check for it (`engine._addon_title_leads`). #1.
  - *"Simple PHP Photo Gallery"* (Snookums): a four- or five-word Title Case
    page title is a product name; Exploit-DB's one-word spelling
    (`SimplePHPGal`) is matched as an in-order abbreviation; multi-word names
    must be named whole (no more WordPress/Joomla look-alikes); "remote file
    inclusion" reads as RCE. #4.
  - *ManageEngine* (Helpdesk): NVD files older ServiceDesk Plus CVEs under the
    pre-rename `manageengine:servicedesk_plus`, now looked up too
    (`core/cpe.VENDOR_RENAMES`); other products count against ours only in the
    same NVD configuration; a description range ("v5 to v9.0") lifts a
    version-less NVD match to likely when it holds the version. Found from the
    page title (#19 of 20 with no version, #5 with 7.6.0); the banner-only box
    stays unknowable without the live web fingerprint.
  - Impact labels: a path traversal with I:H (it can write) reads `RCE?` (or
    `RCE` when NVD says it executes) instead of `file read`. Impact is display
    and the default-view filter only, never the score.

- **2026-12-20 — blind batches 5 and 6: the corpus had been tuned to fit.**
  Batch 5 (19 Hack The Box boxes from 0xdf's write-ups) was added and scored
  before any change: right way in top-3 on 3 of 13, version on 4 of 13,
  default creds on screen on 5 of 8 (the older batches score 50 of 57). The
  fixes that followed are general rules, not entries for those boxes (no
  per-product data was added): X-Powered-By read as the runtime's version;
  title furniture ("Login to", "Welcome to", an IP, "Index of /") dropped;
  a reply naming a device with no number names it; a bare release line
  ("Drupal 7") matched against NVD ranges that reach it, as likely; Exploit-DB
  titles for an NVD-known app kept when NVD never judged their CVE or they
  have none, file inclusion/traversal titles counted after RCE; a login prompt
  that names its account puts it first; and live, an HTTP-speaking "unknown"
  port is fingerprinted, script/meta redirects followed, footer versions and
  robots-listed changelogs read. Batch 5 after: top-3 6/13, versions 6/13,
  creds 6/8 (the live web reads are unit-tested; the corpus cannot feed them).
  Batches 1-4, header and real-scan boxes did not move except batch 1's
  Drupal 7 box (found now); saved-scan replays byte-identical.
  Batch 6 (`tools/corpus_b6.py`, 20 boxes, built by someone who never ran
  searchmap, scored once after the fixes): top-3 1/15 (0/15 on the code
  before them), versions 0/15, creds 2/7. Its misses are a different class:
  the way in is not on any port a service scan reads - a vhost the IP
  redirects to, a subdomain, a directory robots.txt or a brute force finds, a
  WordPress plugin. Any change made from batch 6 makes it tuned too.

- **2026-12-20 — web discovery, then blind batch 7.** After the batch 6
  fixes (site behind a redirect, robots.txt directories, generator/realm
  names, ssl-heartbleed, `--web-enum`), batch 7 (`tools/corpus_b7.py`, 20
  boxes built by someone who never ran searchmap) was scored once: top-3
  0/17, versions 3/5, creds 5/6. Where the app shows itself (SuiteCRM,
  PluXml, CodoForum's page) it is named and its default creds come first;
  the CVE foothold still ranks low or misses. Most of the 17 keep the
  vulnerable thing where no unauthenticated, non-brute-force read reaches it
  (a robots.txt path's page, a vhost from the certificate, an upload handler,
  a library behind the app). The corpus cannot model `--web-enum` or pages a
  write-up did not quote, so that stage is measured live, not here.

- **2026-12-20 — VulnCheck KEV: shown, not ranked (measured).** With a free
  community token (`VULNCHECK_API_TOKEN`) searchmap keeps a daily copy of
  VulnCheck's KEV list (6,489 CVEs, 2,150 with exploit repositories). On the
  corpus's 105 foothold CVEs CISA KEV flags 38 and VulnCheck 61 (every CISA
  one included). Ranked by it, all seven batches (127 boxes, offline, same
  cache), top-3 / #1 summed: CISA only 58 / 47; VulnCheck KEV as KEV 58 / 44;
  plus its exploit links as runnable 55 / 39. A 6,500-entry list stops
  telling the way in from the rest, so the default (`vulncheck.MODE =
  "links"`) shows its exploit repositories on findings (`poc` in the exploit
  column, the GitHub URL as the command) and leaves the ranking to CISA KEV.
  `SMAP_VULNCHECK=kev` or `kev+xdb` turns the ranking variants back on.

- **2026-12-20 — reading versions the banner leaves out (benched).** A
  Docker bench (`tools/bench_versions.py`: real apps at pinned versions on
  127.0.0.1, scanned the way a live run scans) measures each trick before it
  is kept. Kept: (1) version URLs an app answers at (Grafana /api/health,
  Prometheus buildinfo, Consul, CouchDB, Gitea, Joomla manifest, Drupal
  changelog ...), accepted only on their structure; (2) a deliberate 404,
  whose error page names the server behind a proxy (Tomcat behind nginx);
  (5) nmap's info scripts on the version pass (redis-info, couchdb-stats,
  ajp-headers, rsync, NFS, LDAP rootDSE) plus our own memcached version
  probe, no slower on Metasploitable 2 (189 s either way); (3) the
  Wappalyzer database, matched in Python against pages already fetched (no
  extra requests, ~50 ms a page). Servers bench 5/10 -> 11/11 exact
  versions over 1, 2, 5. Web apps (9, added for 3) 4/9 -> 5/9: the gain is
  WordPress plugins (Contact Form 7 5.0.3 from its `?ver=`), which nothing
  else read; the corpus is unchanged by it (write-ups rarely quote raw
  HTML). Still short of the exact version: Ghost and Drupal (the generator
  says 3.0 / 8), Roundcube and Nextcloud (named only). (6) The distro package
  revision in an OpenSSH banner (`8.9p1 Ubuntu 3ubuntu0.10`) is checked
  against Ubuntu's and Debian's own advisories (OSV.dev): a CVE they list for
  the release's first package and no longer for the installed revision was
  backported and is dropped (positive evidence only; no data changes
  nothing). On the corpus it removes a false #1 (regreSSHion, patched in
  3ubuntu0.10) on PermX and UnderPass, nothing else moves. Left out: (4)
  favicon hashes (nuclei's 694) named 4 of 16 bench apps, all already
  named, and never a version.

- **2026-12-21 — NVD's version ranges are judged here, not by its search
  (measured).** NVD's version-aware query drops records its own data says
  are in range (PRTG 18.1.37.13946 against `versionEndExcluding 18.2.39`;
  the Webmin 1.890, Tomcat Ghostcat and Nostromo banners had been "not
  found" for the same reason, and the committed build had only passed on a
  stale cache). `discover_cves` now fetches a product's whole CVE list once
  and `assess()` judges every record; the vendor's short-named sibling
  product is read too (sonatype:nexus holds CVE-2020-10199,
  nexus_repository_manager the other 66). A dictionary candidate must be
  named by the banner (Indy httpd had become a media player), the banner's
  version goes to the application nmap's extrainfo describes unless the
  server is known by its whole name, and a Server header naming an
  application (Nexus/3.21.0-05 on Jetty) is an app with a version. From the
  batch-5 misses: exploit titles must name the app as a whole word
  (EGREGIOUSBLUNDER is not Blunder), and a port's leads include the implied
  product's sibling Metasploit modules with KEV CVEs first (Arctic's 8500
  lists ColdFusion 8's CVE-2009-2265). Same 104 corpus boxes, online: top-3
  60 -> 62, #1 49 -> 49, not found 37 -> 30, versions 12 -> 13; batch 1
  16/16. Costs: Nibbles #1 -> #4 and Beep #6 -> #18 behind KEV Apache and a
  loose Webmin range, Metasploitable 3 #1 -> #3 behind Jenkins 1.637 (a real
  way in).

- **2026-12-21 — batch 8 (`tools/corpus_b8.py`, 19 HTB boxes, built blind,
  scored once).** Each box carries `visible=`, set by the builder from the
  write-up alone: is the vulnerable product and version in `nmap -sV`
  (banner), on a page an unauthenticated GET returns (page), only at a path
  or vhost a wordlist must find (brute), or behind source, a login or a
  chain (manual)? Scored on the build above: top-3 4/15 (#1 3), versions
  13/27, creds 3/4, four controls clean. By visibility: **banner 4/6**
  (Blue, Netmon, Broker #1; Armageddon #2), **page 0/2**, brute 0/4, manual
  0/3 - so 4/8 of the footholds a scan can see, half of the bar. The four
  visible misses each name a general gap: Chatterbox's AChat exploit is a
  remote buffer overflow, which the exploit-title rules do not count as a
  way in; Shibboleth's IPMI on UDP 623 has only auxiliary (hash-dump)
  modules, which are not offered as leads; Ambassador's Grafana login sits
  on a port nmap calls `ppp`, which is never fetched; MetaTwo's
  BookingPress plugin is only a `/wp-content/plugins/<slug>/` path in the
  HTML, read for no plugin Wappalyzer lacks. Those are the next round; any
  fix after this makes batch 8 a tuned set, so the number after them comes
  from a batch 9.

- **2026-12-21 — Grype as an offline source (measured three ways).** Grype's
  database (NVD ranges, the distros' security trackers, KEV, EPSS, ~4 GB)
  matches a CPE locally in about a second. Handed the CPEs searchmap
  resolves, it returned offline every CVE NVD's search had dropped (PRTG,
  Webmin 1.890, Ghostcat, Nostromo, regreSSHion). Measured on the offline
  corpus: as a *supplement* to every lookup it made ranking worse (top-3 62
  -> 59, +12 min): it adds in-range server CVEs the NVD route lacks (eight
  2026 nginx CVEs for 1.18.0, filed under f5:nginx_open_source) and they
  crowd the application foothold. *Replacing* NVD with it was far worse
  (top-3 41, not found 30 -> 50): the resolver, aliases, sibling names,
  described apps and exploit-title leads do most of the work and bare CPE
  matching cannot. So it runs in **fill** mode: Grype answers only where the
  NVD route had nothing for a product (empty offline cache, NVD down, a CPE
  NVD's search cannot find) - ranks identical to the baseline, +3 min on the
  corpus, and on a live Metasploitable 2 scan it added PHP-CGI argument
  injection (CVE-2012-1823, a real way in) at +20 s of analysis (cached a
  day per CPE). Its Ubuntu/Debian tracker data replaces the OSV calls:
  `fixed in <revision>` for every package offline, plus the releases'
  **not-affected** verdicts, which need no revision (UnderPass's Apache
  2.4.52 "(Ubuntu)" on 22.04 drops 7; PermX's Apache, whose banner does not
  say Ubuntu, keeps them). Auto-detected: `grype` on PATH plus a database;
  `searchmap update-db` refreshes it; `doctor` shows it; `SMAP_GRYPE=off|on|only`
  for measurement.

- **2026-12-21 — V2: the engine review, acted on.** Asked whether the tool
  was built the right way, the answer was: the pipeline (nmap, fingerprint,
  CPE, sources, judge the range ourselves, rank) is right; the engine had
  grown into one 1,200-line file of rules, each added for one corpus miss,
  and the blind batches (50%, 0/17, 4/15) against the tuned ones (16/16)
  said so. What changed, every step measured on the same cache
  (offline baseline from a `git archive` snapshot, V2 online then offline
  from an rsync snapshot - never from a tree being edited):
  - **Provenance.** Every finding carries `made_by` (nvd, grype, app, port,
    title, addon, nse, smb-os, guess). `tools/eval_corpus.py` prints a
    per-pass table: footholds found per pass on blind and tuned boxes, and
    how many findings each pass produces. First reading: `app` finds 10
    blind footholds from 3,543 findings, `nvd` 6 from 17,181, `port` 0 in
    the top 3 from 65, `addon` 0 from 6, `grype`/`guess`/`nse` produced
    nothing on this corpus. That is the list to prune from next.
  - **One ranking table.** The eight permanently-true switches in
    `core/models.py` are gone; `priority` is the table under *Ranking*
    above. Offline corpus ranks: identical.
  - **The engine split.** `engine.py` is the pass order (`enrich_service`)
    plus `share_versions`; the passes live in `cves.py` (NVD/Grype records
    into findings), `leads.py` (exploit titles, port modules, apps, NSE,
    add-ons), `titles.py` (what a title says), `windows.py` (builds, SMB
    banners), `verdicts.py` (distro fixed, wrong OS, pools, guesses).
    `engine.<name>` still resolves for every one of them. Batch 5 before
    and after the move: byte-identical.
  - **Probes, not rules** (the blind misses were all probe gaps):
    a GET on every open port nmap named only from its port table
    (`Service.named_by`; Grafana on 3000 as `ppp`); Spring Boot's JSON 404
    names the framework and `/actuator` is read (env, heapdump, jolokia,
    gateway spelled out); the admin app a default login belongs to is
    looked for first (`creds.LOGIN_SURFACE`: a Tomcat whose `/manager/html`
    is 404 offers no `tomcat:s3cret`, one that answers 401 says so);
    WordPress plugin paths on any page name the plugin, `readme.txt`'s
    `Stable tag` gives its version; the landing page's own same-site links
    (five, shortest first) are read like pages; UDP 623 gets one RMCP ping
    (`discovery/ipmi.py`, policy `ipmi_probe`), and `msf.by_port` lets a
    protocol's own module directory through the <1024 rule
    (`PROTOCOL_DIRS`), with auxiliary modules that carry a CVE as leads
    when a port has no exploit module (IPMI's RAKP hash dump); a new
    impact class **creds** (hashes or passwords handed out) ranks with the
    footholds; remote overflow titles are hot; a versioned-less banner with
    a handful of exploits naming it gets them as leads
    (`_unversioned_title_leads`, one row per exploit family, and an
    exploit's CVE tag is dropped when the CVE's text never names the
    product - Achat's overflow carries two u5CMS CVEs on Exploit-DB).
  - **Result.** 151 corpus boxes, per-box ranks against the baseline: no
    regressions, three gains - Chatterbox not found -> 2, Shibboleth not
    found -> 6, Kevin not found -> 5 (the last needed the vendor-product
    guess in `nvd._resolve_app_exact` to read its cache offline). Batch 8
    top-3 4/15 -> 5/15, not found 10 -> 8, scan-visible 4/8 -> 5/8.
    Versions 26 -> 27 of 60. Docker bench unchanged at 20/20 named, 16/20
    exact. Live: Metasploitable 2's attack surface identical; on
    Metasploitable 3 Jenkins 1.637 (CVE-2017-1000353) moved to #1 with the
    PHP-CGI and Elasticsearch rows behind it, and every Tomcat row now says
    where its manager answers. 286 tests.
  - **Blind batch 9, scored once after all of the above** (`tools/corpus_b9.py`,
    20 boxes built by a subagent that never ran the tool): top-3 2/16,
    #1 2/16 (lacasadepapel's vsftpd backdoor, Twiggy's Salt), scan-visible
    2/10, versions 10/35, creds 2/8, controls clean. Honest and poor. The
    page-visible misses are again probe gaps, each general: a module and
    version inside nmap's extrainfo (`mod_ssl/2.8.4`) never becomes an app;
    a response header whose *name* is the product (`Xdebug: 2.5.5`) is not
    read; a footer naming two products ("Powered by Flask and Searchor
    2.4.0") becomes one app; a version inside an XML/Atom `<generator
    version=...>` (Splunk on 8089) is not read; a product named only in an
    HTML comment (dompdf) is stripped with the comment; a second vhost
    linked from the page is not followed. Feline's Tomcat CVE-2020-9484 is
    found and confirmed but NVD scores it AV:L, so it sits at 37 - a limit
    of trusting the vector, kept on purpose. Batch 9 is now a seen set; the
    number after those fixes needs a batch 10.

- **2026-12-21 — the evidence miner (`fingerprint/evidence.py`).** nmap
  reports one product and one version per port; every page reader looked
  in one place. Batch 9's page misses were all a product and version that
  sat in bytes we had already fetched, where no reader looked. The miner
  runs over everything the scan holds for a port - nmap's extrainfo and
  reply, every response header *including its name*, the raw HTML with its
  comments, XML and JSON bodies, the error page - with a handful of shapes
  (`Name/1.2.3`, `Name: 1.2.3`, `Name 1.2.3`, `<generator version=...>`,
  `name="X" version="Y"`, JSON `"X": {"version": ...}`, and names inside
  HTML comments). A pair is kept only when the name is a real product: the
  port's own (then it is the port's version), one Wappalyzer lists, one
  Exploit-DB has titles for, or one NVD's dictionary resolves under that
  whole name (`mod_ssl` is asked as one word; `splunkd` is an alias of
  Splunk). With it: `Powered by Flask and Searchor 2.4.0` is two products;
  a sister vhost the page links to (`sqlpad.box.htb`) is fetched with a Host
  header; an application found on a port is never marked distro-backported;
  an information-disclosure CWE whose text reads files is a file read; an
  exploit title's `< 2.5.5` holds 2.5.5 (Xdebug's title names the version
  it ran on); a labelled extrainfo (`Domain: ..., Site: ...`) and an editor's
  generator tag (`Mozilla/4.61`) are not apps.
  Measured: corpus 151 boxes, per-box ranks vs the V2 baseline: no change
  except Knife 2 -> 3, where two new 2026 PHP KEV entries arrived in NVD
  between the runs (its apps and mined text are unchanged). Bench 20/20
  named, 16/20 exact. Metasploitable 2: Tomcat 5.5 is now read off a linked
  page, so CVE-2009-3548 (the manager's default login) is confirmed, with
  correlate at 41 s. Batch 9, now a seen set: top-3 2/16 -> 5/16,
  scan-visible 2/10 -> 5/10, versions 10 -> 14 of 35 (kioptrix mod_ssl 7,
  olympus Xdebug 1, busqueda Searchor 6, sightless SQLPad 2, inception
  dompdf 5, haze Splunk 2).
  **Blind batch 10, scored once after it** (`tools/corpus_b10.py`): top-3
  2/16, scan-visible 2/10, versions 13/28, controls clean. The miner now
  reads the versions (Gibbon 25.0.00, buddyforms 2.7.7, site editor 1.1.1,
  Craft CMS, October CMS, Minecraft 1.16.5, Redis 4.0.14 are all on the
  page) and the misses moved from reading to ranking and matching: the
  plugin or CMS foothold sits at 4, 6, 13 and 60 under WordPress/PHP core
  CVEs that NVD and KEV list as confirmed for that version; an exploit
  title's `4.x / 5.x` is not matched by the `4.0` substring test in
  `_exploit_title_leads` (Redis EDB-47195); `Multiple Vulnerabilities`
  titles are not hot (October CMS); Log4Shell is not filed under Minecraft
  anywhere we look; a vhost named only in a response header
  (`X-Backend-Server`) is not followed. Those are the next round, and the
  number after them needs a batch 11.

- **2026-12-21 — the matching round, and blind batch 11.** The batch-10
  misses were matching and ranking, so: a title's `4.x / 5.x` or a range now
  counts as naming our release line in `_exploit_title_leads`
  (`versioned_title` + `title_fits`; the `4.0` substring test stays as the
  first door); `Multiple Vulnerabilities` titles are hot; a hostname a
  response header states as its whole value (`X-Backend-Server:
  office.paper`) is fetched with a Host header like a linked vhost; the
  miner takes only brand-like names for its Exploit-DB and vendor=product
  checks and plain lowercase words only through the dictionary (`class`,
  `frame`, `Oracle` and `Foundation` had got through on Metasploitable 3).
  The plugin-under-core ranking was tried two ways and **rejected by
  measurement**: demoting high-complexity vectors (AC:H, AT:P) out of the
  top tier cost James, Tomcat PUT, sendmail and SolidState their #1 for one
  gain; a 6-point actionability penalty cost the same four for metatwo
  7 -> 2; keeping AC:H out of the `!!` row alone cost Tomcat PUT its #1.
  None stayed. Corpus 151 boxes: ranks identical to the pre-round run.
  Bench 20/20, 16/20. MS2 surface unchanged; MS3 unchanged with Jenkins
  and the Tomcat PUT at the top. 297 tests.
  **Blind batch 11, scored once** (`tools/corpus_b11.py`): top-3 2/16,
  scan-visible 2/11, versions 17/39, creds 4/18, controls clean. Found and
  high: noontide 1, lampiao 2, driftingblues6 4. The visible misses, each
  general: a `Remote File Read` title is not hot (Cassandra Web, clue); a
  title `htmLawed (1.2.5) test` keeps its parenthesised version in the name
  (law); a bare word in robots.txt (`sar2HTML`) is not read as a path (sar);
  an authenticated RCE on a product whose default login is listed
  (Nagios XI nagiosadmin:admin, CS-Cart admin:admin, ServiceDesk guest:guest)
  sits in tier 1 as 'needs a login' although the login is on the same
  screen - the cred-chain rule is the next thing to measure; a version
  inside a downloadable zip (codetwo) and one shown only after first-run
  setup (hub) are out of a scan's reach. Batch 11 is now a seen set.

- **2026-12-22 — the reading-and-chain round, and blind batch 12.** From
  the batch-11 misses: `Remote File Read` titles are hot; a title's
  bracketed version (`htmLawed (1.2.5) test`) is the version; a short
  plain-text robots.txt with no `Disallow` is still read and a bare entry
  (`sar2HTML`) is a path; an application NVD's dictionary cannot place, or
  places under a CPE with no applicable CVEs, is looked up by NVD's
  exact-phrase keyword search and the records that name it as a word become
  leads (`nvd.search_cves`, `_described_cve_leads`: htmLawed's RCE is filed
  under GLPI, OpenPLC's under openplc_v3); the **cred chain**: a port that
  lists a curated default login for its product (`Service.default_creds`,
  not the generic long-shot list) marks its findings `login_listed`, and a
  login-needing bug there (PR:L, or an Exploit-DB title saying
  'authenticated') counts as reachable for the top tier; CISA's KEV entry
  waives the crowd guard for an application's own candidates (Nagios XI's
  19) but not for port-default modules (60 on 9090 sank Grafana when it
  did). Measured: corpus 151 boxes vs the pre-round run: one change,
  MonitorsTwo 2 -> 1. Bench 20/20, 16/20. MS2 gained phpMyAdmin's setup.php
  injection (CVE-2009-1151, real on 3.1.1) at #3, nothing lost. Batch 11,
  now seen: top-3 2/16 -> 5/16, scan-visible 2/11 -> 5/11 (sar 1, law 1,
  monitoring 1, clue 7). 301 tests.
  **Blind batch 12, scored once** (`tools/corpus_b12.py`; the evaluator now
  tolerates a check on a port the scan lacks): top-3 2/14, scan-visible
  2/10, versions 25/45, creds 4/20, controls clean. Found: sunrise 2,
  linkvortex 3, five86 7, greenhorn 9, jewel 57. Causes, general: a coarse
  version (`Backdrop CMS 1`, `pChart 2.x`) makes `title_fits` reject every
  exploit title with a fuller one (dog, kioptrix2014); `search_cves`'s
  word boundary treats `_` as a letter so `OpenPLC_v3` records are dropped
  (wifinetictwo); rConfig's TLS login page on 8081 is not read
  (quackerjack); Rails' version in a Gemfile behind gitweb and Struts' in a
  zip are beyond a scan; Pluck's authenticated upload needs a cracked
  password, not a default. Across batches 9-12 the blind scan-visible rate
  has stayed at 2 in 10 before each round's fixes while versions read rose
  from 10/35 to 25/45: the reading now mostly works, and what is left is
  ranking against genuine newer CVEs on the same port, and chains that
  need a password the scan does not have.

- **2026-12-22 — existence checks (`correlation/checks.py`).** The ranking
  had run out of evidence a scan can read, so the next kind of evidence is
  a question the host answers. After ranking, each of a host's top
  candidates with a row in the check table gets one browse-class request:
  OPTIONS for PUT (Tomcat PUT), GET /manager/html (Tomcat manager), a TCP
  connect to 8009 (Ghostcat), GET /script (Jenkins script console),
  /jnlpJars/jenkins-cli.jar (Jenkins CLI), phpMyAdmin's setup.php,
  /cgi-bin/php* (PHP-CGI), Drupal's /user/register form (Drupalgeddon 2),
  Elasticsearch's /_nodes, Axis2's admin console, PROPFIND in OPTIONS
  (IIS 6 WebDAV), FTP `SITE HELP` for CPFR/CPTO (ProFTPD mod_copy), Redis
  `PING` for no password, /cgi-bin/ (Shellshock), PHPUnit's eval-stdin,
  Webmin's password_change.cgi. Sixteen rows, every one a GET, OPTIONS,
  HEAD-class fetch or a client's first line; nothing fires a bug. The
  answer is `present` (the row moves to the top tier with a `✓`), `absent`
  (it sinks below everything that might be, `✗`, and loses any `!!`) or
  `login` (there, behind a login, `✓🔒`); the evidence line says what was
  asked. Answers are cached per check and port, so a host costs a few
  requests: Metasploitable 3's 36 services took 1 s of checks.
  Live: Metasploitable 2 - PHP-CGI (CVE-2012-1823) `present` and up to #3,
  phpMyAdmin's setup.php `absent` and gone from the top ten, Ghostcat
  `present` (AJP is open); Metasploitable 3 - the Jenkins script console
  `present` at #1 and #2, Elasticsearch's open API `present`, Axis2's admin
  console `present`, and the Tomcat PUT row that had been `!!` on version
  alone is `absent` (OPTIONS does not allow PUT) and sinks. The corpus
  cannot measure this: its fixtures never saw these requests, so the proof
  is live boxes only. 306 tests.

- **2026-12-22 — Metasploit check methods, lab profile
  (`correlation/msfcheck.py`).** About 1,750 modules implement `check`:
  the framework's own detection logic for the bug, run without a payload.
  On `--profile lab` the host's top candidates that carry such a module
  and that no existence check already settled as absent are checked in
  one msfconsole run from a resource script (markers printed in `<ruby>`
  blocks around each `check`, read back into verdicts). `The target is
  vulnerable` ranks above everything inferred (`✓✓`); `appears to be
  vulnerable` counts as present; `not exploitable` sinks the row; `cannot
  reliably check` leaves it alone. Policy capability `msf_check`, lab
  only: some checks send malformed requests the exam rules would not let a
  tool send on its own. Live: Metasploitable 2 - PHP-CGI and distcc
  `vulnerable` at #1 and #4, the Tomcat 11 partial-PUT CVE `absent` on
  5.5, 26 s for eleven checks; Metasploitable 3 - Elasticsearch
  CVE-2014-3120 `vulnerable` at #1, Jenkins present, the Groovy sandbox
  bypass (CVE-2015-1427) `absent` on 1.1.1, Tomcat PUT `absent`, 4 s for
  ten checks on 42 services. 308 tests.

- **2026-12-22 — the loot round: what the lab notes said the tool never
  looked at.** Sixty-four Proving Grounds write-ups, classified by what the
  foothold actually was: a known CVE 21, a default or guessable login 19,
  **loot reachable with no password 13**, a wordlist-only path 12, a custom
  injection 10. The tool went after the first two and never the third, so
  (`discovery/loot.py`, capability `anon_listing`, exam and lab): anonymous
  FTP with hidden files two levels deep and the small interesting files
  read; null-session SMB shares listed and small files pulled; files
  robots.txt names fetched; directory listings read; HTML comments kept
  only when they say something about a secret (`the database password is
  set to blank`, `TODO remove test login: bob`), not a template's layout
  notes. Each item is classified by name and content (private key, passwd,
  hashes, credential-shaped lines, base64 that decodes to one) and lands in
  a **LOOT** block under the host with the users it named and a ready
  hydra line. Users come only from emails (mailing lists and vendors' own
  addresses in bundled docs skipped: `users@tomcat.apache.org`,
  `craigmcc@apache.org`), `/home/<name>` paths, explicit `user: name` /
  `logged in as name`, and a zip named after a person. **SNMP process
  walk** (`hrSWRunName` + parameters): the notable processes are noted,
  paths under /home, /opt or a profile become loot rows, and the product a
  path states (`C:/ManageEngine/DesktopCentral_Server/...`) is judged by
  name against Exploit-DB / NVD (`evidence.mine_names`) and attached to the
  web ports that answer only an error page - Desktop Central on
  Metasploitable 3 sits behind an Apache that serves 503, so no page could
  ever name it; now 8020 carries its exploits and its default login. A
  `/robots.txt` that returns nothing is asked once more as Googlebot.
  **Default logins** (`discovery/logins.py`, lab only): one try each of the
  documented defaults on MySQL and PostgreSQL, changeme's web logins on
  ports with curated creds; a MySQL that has blocked our address
  (`max_connect_errors`, which banner probes trip) is reported as such
  rather than silently untested, and nmap's `blocked - too many connection
  errors` extrainfo is no longer taken as an application. Credential-gated
  rows carry the cred inline (`→ try tomcat:tomcat`). Live: MS2 - the
  one HTML comment worth reading (the blank database password hint), the
  anonymous FTP that holds nothing says so; MS3 - 40 processes, Desktop
  Central named from the process list and put on the 503 port 8020, MySQL
  `root:(blank)` answered `select 1` (and, after enough scans, the blocked
  note instead). Corpus ranks
  unchanged. 317 tests.
  **Blind batch 13, scored once** (`tools/corpus_b13.py`, 16 boxes + 4
  controls, HTB 2019-2026, PG Practice, VulnHub): top-3 3/13 (#1 2:
  dc-1, dc-3; outbound #3), scan-visible 3/9, versions 28/42, creds 0/22
  (box-specific passwords, as expected). Three of the misses the corpus
  could never score: zino, active and spectra get their creds from a null
  SMB share or a directory listing, which the loot stage reads live but the
  offline evaluator cannot replay. The scan-visible misses, each general:
  Confluence 7.13.6 is read on flu but CVE-2022-26134 sits at 8 as
  `unverified` - the version never reached a CPE NVD files Confluence
  under; Roundcube's `rcversion 10610` (= 1.6.10) and a Next.js chunk's
  `15.2.2` are version encodings the readers do not know; Grav with no
  version shown ranks Apache's 2024 mod_rewrite CVEs over the Grav
  scheduler write (astronaut 47). Seen batches are now B8-B13.

- **2026-12-22 — the two B13 lessons, measured.** (1) **The sibling walk**
  (`nvd.sibling_products`, `cves.discover_cves`): 'Confluence' resolves to
  `atlassian:confluence`, 19 old CVEs, while 7.13.6's CVEs are filed under
  `confluence_server` and `confluence_data_center`. When nothing under the
  resolved short name applies to the read version, the vendor's longer
  names that start with it (dictionary prefix match plus the products the
  keyword CVEs name, one request each, cached a month) are fetched and each
  record judged under the name it is filed by. Not walked when the short
  name holds applicable records itself: `oracle:mysql` keeps its hundreds
  and `mysql_workbench` stays another program. flu: CVE-2022-26134 from 8
  `unverified` to #1 `!!`. (2) **Optional-module CVEs** (`models._MODULE`):
  a bug in `mod_rewrite`, `mod_proxy` or the nginx resolver depends on
  configuration a banner does not show, so it leaves the top tier and the
  `!!` row - unless a Metasploit exploit module ships for it (ProFTPD
  `mod_copy` fell 1 -> 24 without this), the module is named in the
  service's own banner, scripts or fingerprints (Kioptrix 1's
  `mod_ssl/2.8.4` fell 7 -> 35 without this), or an existence check said
  present. Corpus 251 boxes against the pre-change run: 17 rank changes,
  all up - flu 8 -> 1, nibbles 4 -> 1, sunrise 2 -> 1, shibboleth 6 -> 2,
  clue 6 -> 2, kioptrix1 7 -> 5, busqueda and driftingblues6 6 -> 4, beep
  18 -> 13, astronaut 46 -> 21, love 49 -> 22, jewel 56 -> 34, zino 59 ->
  35, thefrizz 59 -> 41, three one-place moves. B13 top-3 3/13 -> 4/13,
  scan-visible across the blind batches 22/58 -> 25/58, versions and creds
  unchanged. B13 is seen from here. 319 tests.

## Limitations / honesty

- Confidence is **evidence about applicability, not proof of exploitability** —
  a CONFIRMED version match can still be a backported-patched distro build. The
  tool says so and tells you how to verify.
- CPE resolution covers the common OSCP products out of the box (alias map) and
  falls back to NVD's CPE dictionary; an exotic product may resolve weakly or
  not at all (then you get research links, not false CVEs).
- EPSS/KEV/NVD require network on first lookup; after that, cache + `--offline`.
- It **finds and recommends**. It does not exploit. By design.
