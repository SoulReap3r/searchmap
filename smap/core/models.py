"""Shared data model. Everything downstream (intelligence, correlation,
recommendations, reporting) speaks these dataclasses."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# A finding whose unverified candidates on one port outnumber this is one of
# a crowd (88 version-unknown Tomcat CVEs), not a lead; see CveFinding.pool.
LEAD_POOL_MAX = 5

# a bug in an optional module of the server (mod_rewrite, mod_proxy, the
# nginx resolver): whether it is loaded and how it is configured is not in
# a banner, so the version fitting proves less than it does for the core
_MODULE = re.compile(r"\bmod_[a-z0-9_]+\b|\bnginx resolver\b", re.I)

_CONDITION = re.compile(
    r"\bwhen\b[^.]{0,80}\b(?:is|are)\s+(?:used|enabled|configured|set)|non-default|not the default|"
    r"only (?:when|if|on)\b|\bif\b[^.]{0,60}\b(?:is|are)\s+(?:enabled|configured|forwarded|used)|"
    r"certain (?:non-default )?configurations|client side", re.I)


class Confidence(str, Enum):
    CONFIRMED = "CONFIRMED"      # exact version, or fully-bounded range includes it
    PROBABLE = "PROBABLE"        # single-bounded range, or bounded but loose parse
    POSSIBLE = "POSSIBLE"        # product matches but version unbounded/unknown
    UNKNOWN = "UNKNOWN"          # no version to reason about
    NOT_APPLICABLE = "NOT_APPLICABLE"  # version explicitly outside every range

    @property
    def rank(self) -> int:
        return {"CONFIRMED": 0, "PROBABLE": 1, "POSSIBLE": 2,
                "UNKNOWN": 3, "NOT_APPLICABLE": 4}[self.value]

    @property
    def word(self) -> str:
        """The word the reports print. The enum names stayed (JSON, tests)
        but 'probable' and 'possible' read as near-synonyms, so the display
        says what each one is: the version is confirmed in range, likely in
        range (one-sided bound), or unverified (product only)."""
        return {"CONFIRMED": "confirmed", "PROBABLE": "likely", "POSSIBLE": "unverified",
                "UNKNOWN": "unverified", "NOT_APPLICABLE": "not affected"}[self.value]

    def word_for(self, weak: str = "") -> str:
        """A weak POSSIBLE (NVD gives no version bound) gets its own word,
        not a starred copy of 'unverified'."""
        return "weak" if (weak and self == Confidence.POSSIBLE) else self.word


# CWE -> impact word. NVD tags most CVEs with one or two CWEs; these are the
# ones that say what an attacker gets. Order matters where a CVE has several:
# the first hit in this list wins, so code execution outranks the file-read
# that led to it.
_CWE_IMPACT = [
    ({"CWE-78", "CWE-77", "CWE-94", "CWE-95", "CWE-502", "CWE-917", "CWE-1336", "CWE-98"}, "RCE"),
    ({"CWE-434"}, "upload"),
    ({"CWE-89", "CWE-564", "CWE-943"}, "SQLi"),
    ({"CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-302", "CWE-305", "CWE-306", "CWE-307",
      "CWE-308", "CWE-384", "CWE-521", "CWE-798", "CWE-1390", "CWE-1391"}, "auth bypass"),
    ({"CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-610", "CWE-611", "CWE-918"}, "file read"),
    # credentials handed out: a password hash to anyone who asks (IPMI RAKP),
    # plaintext passwords stored or sent in the clear - a login is a way in
    ({"CWE-522", "CWE-256", "CWE-257", "CWE-260", "CWE-261", "CWE-523", "CWE-549", "CWE-916"}, "creds"),
    ({"CWE-269", "CWE-250", "CWE-266", "CWE-267", "CWE-268", "CWE-270", "CWE-271", "CWE-272",
      "CWE-273", "CWE-274", "CWE-276", "CWE-281", "CWE-59", "CWE-61", "CWE-732"}, "privesc"),
    ({"CWE-79", "CWE-80"}, "XSS"),
    ({"CWE-352"}, "CSRF"),
    ({"CWE-200", "CWE-201", "CWE-203", "CWE-209", "CWE-212", "CWE-215", "CWE-312", "CWE-319",
      "CWE-326", "CWE-327", "CWE-330", "CWE-338", "CWE-359", "CWE-532", "CWE-538", "CWE-548"}, "info leak"),
    ({"CWE-400", "CWE-404", "CWE-405", "CWE-406", "CWE-407", "CWE-409", "CWE-410", "CWE-674",
      "CWE-770", "CWE-771", "CWE-772", "CWE-773", "CWE-774", "CWE-775", "CWE-776", "CWE-834",
      "CWE-835", "CWE-1050", "CWE-1333"}, "DoS"),
    # memory-safety classes: usually RCE on paper, often a crash in practice -
    # the CVSS vector below decides between the two
    ({"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-416", "CWE-415", "CWE-787",
      "CWE-190", "CWE-191", "CWE-476", "CWE-824", "CWE-908"}, "memory"),
]
_DESC_IMPACT = [
    (r"remote code execution|remote command execution|execute arbitrary (?:code|commands?|files?|programs?)|"
     r"command injection|command execution|arbitrary command|\(rce\)|"
     r"remote file inclusion|\(rfi\)", "RCE"),          # RFI runs the attacker's PHP (CWE-98 is RCE too)
    (r"buffer overflow|stack overflow|heap overflow|\bseh\b|remote overflow", "RCE?"),
    (r"authentication bypass|bypass authentication|without authentication|"
     r"bypass access control|access control bypass|improper access control", "auth bypass"),
    (r"sql injection", "SQLi"),
    (r"(?:directory|path) traversal|arbitrary file (?:read|disclosure)|local file inclusion", "file read"),
    (r"arbitrary file upload|unrestricted (?:file )?upload|\bfile upload\b", "upload"),
    (r"password hash|obtain (?:the |a |an )?(?:plaintext |cleartext |encrypted |hashed )?(?:passwords?|credentials?)|"
     r"(?:passwords?|credentials?) (?:disclosure|leak|exposure)|retrieve [^.]{0,50}(?:password|hash)|dump [^.]{0,30}hash", "creds"),
    (r"escalat\w+ privileges?|privilege escalation|gain (?:root|SYSTEM|administrator)", "privesc"),
    (r"cross[- ]site scripting|\bXSS\b", "XSS"),
    (r"denial of service|\bDoS\b|crash|infinite loop|resource (?:consumption|exhaustion)", "DoS"),
    (r"information disclosure|sensitive information|leak", "info leak"),
]


_CLIENT_SIDE = re.compile(
    r"\b(?:scp|sftp|ssh|ftp|smb|rdp) client\b|\bssh-agent\b|\bssh-add\b|\bssh-keygen\b|"
    r"\bmalicious (?:ssh |sftp |smb |ftp |rdp |remote |rogue )?server\b|\bconnects? to an? (?:malicious|rogue|attacker)",
    re.I)


def classify_impact(cwes, vector: str, description: str) -> str:
    """One word for what the attacker gets. CWE first, CVSS vector second,
    description phrases last. Returns '—' when nothing says."""
    v = vector or ""
    def vec(k):
        m = re.search(rf"/{k}:([A-Z])", v)
        return m.group(1) if m else ""
    c, i, a = vec("C"), vec("I"), vec("A")
    scope_dos = c in ("N", "L") and i in ("N", "L") and a == "H"   # only availability suffers

    local = bool(re.search(r"/AV:[LP]", v))        # needs a shell already
    word = _impact_word(cwes, c, i, a, scope_dos, description)
    # code execution that needs local access is privilege escalation in practice
    return "privesc" if (local and word in ("RCE", "RCE?")) else word


def _impact_word(cwes, c, i, a, scope_dos, description) -> str:
    word = ""
    for cws, w in _CWE_IMPACT:
        if any(x in cws for x in (cwes or [])):
            word = w
            break
    if word == "memory":
        word = "DoS" if scope_dos else ("RCE" if (c == "H" and i == "H") else "crash/RCE?")
    if word:
        # a CWE that says RCE but a vector that says availability-only is a
        # crash: trust the vector, it is the scored outcome
        if scope_dos and word in ("RCE", "crash/RCE?"):
            return "DoS"
        # an access-control CWE whose vector changes nothing (I:N, A:N) is a
        # read, not a way in: Webmin CVE-2012-2983 "does not perform an
        # authorization check ... read arbitrary files" was ranked !! #1
        if word == "auth bypass" and i == "N" and a == "N" and c in ("L", "P", "H"):
            if re.search(_DESC_IMPACT[6][0], description or "", re.I):
                return "creds"          # what it reads is a password or its hash (IPMI RAKP)
            return "file read" if re.search(r"\bfiles?\b|read arbitrary|traversal",
                                            description or "", re.I) else "info leak"
        # A traversal that can WRITE (I:H) is a file write, and a file write
        # into a served or executed path is how it ends in code execution
        # (CVE-2014-5301, '..' in an upload's filename): RCE when the text
        # says so, RCE? otherwise. A read-only traversal (I:N) stays a read.
        if word == "file read" and i == "H":
            return "RCE" if re.search(_DESC_IMPACT[0][0], description or "", re.I) else "RCE?"
        # CWE-200 'information disclosure' whose text says it reads files
        # (dompdf CVE-2014-2383 'read arbitrary files') is a file read
        if word == "info leak" and re.search(r"read arbitrary files?|arbitrary file read|read (?:any|local) files?|"
                                             r"file disclosure|(?:directory|path) traversal", description or "", re.I):
            return "file read"
        return word
    if scope_dos:
        return "DoS"
    d = (description or "").lower()
    for pat, w in _DESC_IMPACT:
        if w == "DoS" and (c == "H" or i == "H"):
            continue        # "crash or potential other impact" scored C:H/I:H is not a DoS
        if re.search(pat, d, re.I):
            return w
    if c == "H" and i == "H":
        return "RCE?"
    if c == "H":
        return "info leak"
    return "—"


@dataclass
class Reference:
    url: str
    tags: list[str] = field(default_factory=list)
    source: str = ""

    @property
    def is_exploit(self) -> bool:
        return any("exploit" in t.lower() for t in self.tags)


@dataclass
class ExploitRef:
    """A concrete public exploit/PoC, traceable to a source."""
    title: str
    source: str                 # "Exploit-DB", "NVD-ref", "GitHub", "Metasploit"
    url: str = ""
    edb_id: str = ""
    path: str = ""              # local searchsploit path, if any
    cves: list[str] = field(default_factory=list)
    is_metasploit: bool = False
    verified: bool = False      # ExploitDB "verified" flag / KEV-backed

    @property
    def runnable(self) -> bool:
        """Code you can run: Exploit-DB, Metasploit, or (VulnCheck mode
        'kev+xdb') the exploit repositories VulnCheck links for a KEV CVE."""
        if self.edb_id or self.is_metasploit:
            return True
        if self.source == "VulnCheck XDB":
            from ..intelligence import vulncheck
            return vulncheck.MODE == "kev+xdb"
        return False

    @property
    def scored(self) -> bool:
        """Counts in the ranking at all. VulnCheck's links are shown, but in
        its default 'links' mode they move nothing (measured: see vulncheck)."""
        if self.source == "VulnCheck XDB":
            from ..intelligence import vulncheck
            return vulncheck.MODE == "kev+xdb"
        return True


@dataclass
class CveFinding:
    cve_id: str
    description: str = ""
    cvss_score: Optional[float] = None
    cvss_severity: str = ""
    cvss_vector: str = ""
    cvss_version: str = ""
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev: bool = False
    kev_date: str = ""
    confidence: Confidence = Confidence.UNKNOWN
    evidence: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    affected: list[str] = field(default_factory=list)   # human-readable ranges
    cwe: list[str] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    exploits: list[ExploitRef] = field(default_factory=list)
    published: str = ""
    source: str = "NVD"
    # RANKING CHANGE 2026-11-29 (revertable): non-empty when a POSSIBLE
    # verdict rests on weak evidence - an NVD node with no version bound, or a
    # bounded range whose major version is already below the detected build's
    # major (ManageEngine 14710 is 14.x; a range ending at 13.6 cannot hold
    # it). The string is the reason, shown in evidence. Set by
    # correlation/applicability.py; read by `priority` and the terminal.
    weak: str = ""
    # The application this finding belongs to when it is not the port's main
    # product (a CMS found behind nginx). Empty = the port's own product.
    component: str = ""
    # Set when the port runs a distro package (Ubuntu/Debian/RHEL...) and this
    # is a version-only match with nothing to run: distros backport fixes
    # without changing the upstream version, so it is probably patched.
    backport: str = ""
    # how many unverified candidates the same product produced on this port:
    # the only distccd CVE is a lead, one of 88 version-unknown Tomcat CVEs is not
    pool: int = 0
    # some CVSS version NVD holds says network + no login (see nvd.no_auth_anywhere)
    no_auth_any: bool = False
    # the description pins an OS the host is not running (set by the engine)
    wrong_os: bool = False
    # the port lists a known default login for its product (set by the
    # engine): an authenticated bug there is a chain the operator will try
    login_listed: bool = False
    # an existence check's answer (correlation/checks.py): 'present' - the
    # vulnerable component answered, 'absent' - it is not there, 'login' -
    # there behind a login; 'vulnerable' - a Metasploit check method said so
    # (correlation/msfcheck.py, lab profile); '' - no check, or it could not tell
    check: str = ""
    check_evidence: str = ""
    # which engine pass produced it ('nvd', 'grype', 'app', 'port', 'title',
    # 'addon', 'nse', 'smb-os', 'guess'): tools/eval_corpus.py counts hits per
    # pass so a rule that never fires on blind data can be seen and removed
    made_by: str = ""
    module_seen: bool = False     # the optional module the CVE names is in the banner (mod_ssl/2.8.4)

    @property
    def client_side(self) -> bool:
        """The bug is in a client (scp/ssh/sftp client, ssh-agent) or needs you
        to connect to a malicious server: scanning the server cannot reach it."""
        return bool(_CLIENT_SIDE.search(self.description or ""))

    @property
    def nvd_url(self) -> str:
        if self.cve_id.startswith("EDB-"):          # an exploit with no CVE id
            return f"https://www.exploit-db.com/exploits/{self.cve_id[4:]}"
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"

    @property
    def impact(self) -> str:
        """What you get if the bug fires, as one short word for the table.
        Read from the CWE first (NVD's own classification), then the CVSS
        vector (A:H alone = DoS; C:H+I:H = full compromise), then a few
        unambiguous description phrases as the last fallback. Used for the
        `impact` column and to sink DoS in the ranking - never for the
        actionability score itself."""
        return classify_impact(self.cwe, self.cvss_vector, self.description)

    @property
    def headline(self) -> bool:
        """Belongs in the default view: high or critical severity, OR a real
        exploit for a bug that gives access. Classic footholds carry old
        CVSS v2 'medium' scores (Samba usermap script is 6.0 with a
        Metasploit module); the number must not hide them."""
        if self.cvss_severity in ("CRITICAL", "HIGH") or (self.cvss_score or 0.0) >= 7.0:
            return True
        return (any(e.runnable for e in self.exploits)
                and self.impact in ("RCE", "RCE?", "upload", "SQLi", "auth bypass", "file read", "creds"))

    @property
    def is_dos(self) -> bool:
        return self.impact == "DoS"

    @property
    def actionability(self) -> float:
        """Evidence-based score (higher = act on it first). Uses exploit
        *existence* + KEV + severity — never description keywords.

        Weighted for foothold-finding: a public exploit and raw impact (CVSS)
        dominate, so a 9.8 RCE with a PoC ranks above a 5.4 XSS. (EPSS was a
        tie-breaker here until 2026-12-03; removed, see intelligence/engine.py.)"""
        s = 0.0
        if self.confidence == Confidence.CONFIRMED:
            s += 1.5
        if self.kev:
            s += 5.0
        usable = any(e.runnable for e in self.exploits)
        counted = [e for e in self.exploits if e.scored]
        if usable:
            s += 4.0
        elif counted:
            s += 2.0                             # a link to a write-up, nothing to run
        # Metasploit ranks a module 'excellent' when it is reliable and cannot
        # crash the service (command injection, not memory corruption). That is
        # the upstream maintainers' judgement of which exploit actually works.
        if any(e.is_metasploit and e.verified and e.path.startswith("exploit")
                                  for e in self.exploits):
            s += 2.0
        s += 0.6 * (self.cvss_score or 0.0)     # impact dominates (9.8 -> +5.9)
        return s

    @property
    def go_first(self) -> bool:
        """Everything we can know from a scan lines up: the version is inside
        the affected range (or an nmap script tested it), it needs no login
        and no user to click, it gives access, and a ready exploit exists.
        It ranks first (tier -1) and is marked !!. It is not a
        guarantee: patches, config and firewalls are not in a banner."""
        v = self.cvss_vector or ""
        if self.check == "absent":
            return False            # the host said the component is not there
        return (self.confidence == Confidence.CONFIRMED and not self.weak and not self.is_dos
                and "AV:N" in v and ("PR:N" in v or "Au:N" in v) and "UI:R" not in v
                and self.impact in ("RCE", "upload", "auth bypass")
                # proof it is used in practice, not only that code exists:
                # a Metasploit exploit module, or the KEV list
                and any(e.runnable for e in self.exploits)
                and (self.kev or any(e.is_metasploit for e in self.exploits))
                and not _CONDITION.search(self.description or "")
                and (self.check in ("present", "vulnerable") or self.module_seen or not _MODULE.search(self.description or "")
                     or any(e.is_metasploit and e.path.startswith("exploit") for e in self.exploits)))

    @property
    def priority(self) -> tuple:
        """Sort key (ascending = most important first): (tier, -actionability).

        Tier table, every row measured on tools/eval_corpus.py before it
        stayed (the README's ranking notes carry the dates and the boxes):

          -1  go_first: confirmed, unauth network, access impact, a module or
              KEV entry - the !! row ranks above everything
           0  CONFIRMED / PROBABLE, and POSSIBLE leads that look like the
              classic foothold: unauth network RCE-class with something to run
              and few sibling candidates (pool <= LEAD_POOL_MAX); 'unauth'
              includes a login-needing bug on a port that lists a default login
           1  POSSIBLE (a real range that could not be compared), and the top
              tier's demotions: needs a shell first (AV:L/P), needs a login
              with nothing to run, or PROBABLE on a stated precondition.
              (Measured and rejected, 2026-12-21: demoting or penalising a
              high-complexity vector, AC:H or CVSS 4's AT:P, cost four classic
              footholds their #1 - James, Tomcat PUT, sendmail, SolidState -
              for one gain, and keeping it out of the !! row alone cost Tomcat
              PUT its #1. The vector's complexity is not read by the ranking.)
           2  weak POSSIBLE (bare wildcard range, or a range below the build's major)
           3  UNKNOWN, and any pure denial of service whatever its match
           4  NOT_APPLICABLE
        """
        if self.confidence == Confidence.POSSIBLE:
            tier = 2 if self.weak else 1
        else:
            tier = {"CONFIRMED": 0, "PROBABLE": 0,
                    "UNKNOWN": 3, "NOT_APPLICABLE": 4}[self.confidence.value]
        usable = any(e.runnable for e in self.exploits)
        v = self.cvss_vector or ""
        if tier == 0 and re.search(r"AV:[LP]", v):
            tier = 1                       # needs a shell already: not a way in
        if tier == 0 and not usable and not self.no_auth_any and re.search(r"PR:[LH]|Au:[SM]", v):
            tier = 1                       # needs a login and there is nothing to run
        if tier == 0 and self.confidence == Confidence.PROBABLE and not usable and _CONDITION.search(self.description or ""):
            tier = 1                       # one-ended range plus a stated precondition
        # an optional server module (mod_rewrite, mod_proxy): whether it is
        # loaded and how it is configured is not in a banner. A Metasploit
        # exploit module is the exemption - mod_copy's RCE ships one, the
        # 2024 mod_rewrite CVEs do not (measured 2026-12-22: without the
        # exemption ProFTPD 1.3.5 fell 1 -> 24; with it nibbles 4 -> 1,
        # shibboleth 6 -> 2, love 50 -> 22, beep 18 -> 13 and nothing lost)
        # exemption - mod_copy's RCE ships one, the 2024 mod_rewrite CVEs do
        # not - and so is the module named in the banner itself
        # (Apache 1.3.20 mod_ssl/2.8.4: the scan saw it loaded).
        msf_exploit = any(e.is_metasploit and e.path.startswith("exploit") for e in self.exploits)
        if tier == 0 and self.check not in ("present", "vulnerable") and not msf_exploit and not self.module_seen \
                and _MODULE.search(self.description or ""):
            tier = 1
        if (tier == 1 and self.confidence == Confidence.POSSIBLE and not self.weak and usable
                # one of a crowd of candidates is not a lead - unless CISA singled it
                # out AND it is an application's own candidate (Nagios XI's 19); a
                # crowd of port-default modules (60 on 9090) stays a guess
                and (self.pool <= LEAD_POOL_MAX
                     or (self.kev and self.component and self.component not in ("port lead", "exploit title")))
                and (("AV:N" in v and ("PR:N" in v or "Au:N" in v
                                       # needs a login, and the port lists a default one (Nagios XI
                                       # nagiosadmin:admin): the login is on the same screen
                                       or (self.login_listed and re.search(r"PR:L|Au:S", v))))
                     or self.no_auth_any
                     # a CVE-less Exploit-DB row has no vector: its title says 'remote'
                     or (self.cve_id.startswith("EDB-") and re.search(r"remote|unauth", self.description, re.I))
                     or (self.cve_id.startswith("EDB-") and self.login_listed
                         and re.search(r"authenticated", self.description, re.I)))
                and self.impact in ("RCE", "RCE?", "upload", "SQLi", "auth bypass", "file read", "creds")):
            tier = 0                       # the classic foothold, version unread
        if self.is_dos:
            tier = max(tier, 3)
        if tier == 0 and self.go_first:
            tier = -1
        # an existence check outranks inference: the component answered, or it
        # is not there at all (the row stays, under everything that might be)
        if self.check == "vulnerable":
            tier = -1                   # the framework's own check said so: above everything inferred
        elif self.check == "present" and tier > -1:
            tier = min(tier, 0)
        elif self.check == "absent":
            tier = max(tier, 3)
        return (tier, -self.actionability - (6.0 if self.check in ("present", "vulnerable") else 0.0))


@dataclass
class Recommendation:
    title: str
    rationale: str = ""
    research: list[str] = field(default_factory=list)      # commands to investigate
    manual_test: list[str] = field(default_factory=list)   # operator-driven steps
    validation: str = ""                                    # how to confirm present
    prerequisites: str = ""
    exam_safe: bool = True


@dataclass
class EnumStep:
    """A protocol-specific investigation step."""
    what: str
    command: str
    why: str = ""
    look_for: str = ""
    needs_creds: bool = False
    exam_safe: bool = True


@dataclass
class Service:
    port: int
    proto: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    nmap_cpes: list[str] = field(default_factory=list)
    tunnel: str = ""
    state: str = "open"                       # or "open|filtered": UDP that never replied
    host_ip: str = ""
    # enrichment
    fingerprints: list[dict] = field(default_factory=list)   # evidence from active probing
    resolved_cpe: str = ""
    cpe_source: str = ""
    findings: list[CveFinding] = field(default_factory=list)
    exploits: list[ExploitRef] = field(default_factory=list)
    enum_steps: list[EnumStep] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    default_creds: list[str] = field(default_factory=list)   # known defaults to try
    default_creds_source: str = ""                            # 'curated' or the fallback feed
    creds_tested: list[str] = field(default_factory=list)     # lab-only --creds-test hits
    access: str = ""                                          # access with no login at all (nmap 'bindshell')
    os_family: str = ""                                       # 'windows' / 'linux' from the host's other banners
    os_build: int = 0                                         # the host's Windows build when a banner or NTLM names it
    # a version inferred from the distro release, never read off the service
    # (smap/intelligence/distro.py). Kept apart from `version` on purpose: it
    # only promotes the CVEs and exploits it fits, it never rules one out.
    guess_version: str = ""
    guess_basis: str = ""                                     # why: 'Ubuntu 18.04 stock package (...)'
    # the host's distro release as distro.release() read it from its banners:
    # family ('ubuntu'/'debian') and the candidate releases ('22.04'); empty
    # when no banner named one. Read by osv.not_affected.
    distro_family: str = ""
    distro_releases: list = field(default_factory=list)
    # how nmap chose the name: 'probed' (a probe matched) or 'table' (the
    # port number alone - 'ppp' for 3000); searchmap's own HTTP probe writes
    # 'searchmap http probe' when such a port turns out to speak HTTP
    named_by: str = ""
    # products whose login surface was looked for and is not there (a Tomcat
    # with no manager app): their default logins have nowhere to go
    no_login: list = field(default_factory=list)
    # product-and-version pairs the evidence miner found in fetched text,
    # judged once in the engine (fingerprint/evidence.py)
    mined: list = field(default_factory=list)
    # what an unidentified service answered (nmap's servicefp), readable, and the probe that got it
    reply: str = ""
    reply_probe: str = ""
    notes: list[str] = field(default_factory=list)
    # nmap NSE script output for this port, {script id: output}
    scripts: dict = field(default_factory=dict)
    # applications found ON this port besides the server software:
    # [{"product", "version", "source"}] - each gets its own CVE lookup
    apps: list[dict] = field(default_factory=list)
    # Metasploit modules whose default port is this one, when the product
    # itself could not be identified: [{"module", "name", "cves"}]
    port_leads: list[dict] = field(default_factory=list)

    @property
    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version) if x).strip()

    @property
    def confidence(self) -> str:
        """Confidence in the product+version identification itself.
        HIGH = we have product AND a version (from nmap or fingerprint);
        GUESS = the version is inferred (smap/intelligence/distro.py)."""
        if not self.product:
            return "NONE"
        if self.guess_version and (not self.version or not re.match(r"^\d+(?:\.\d+)+[a-z]?$", self.version)):
            return "GUESS"          # inferred from the distro release, not read off the service
        if self.version:
            return "HIGH"
        if self.fingerprints:
            return "MEDIUM"
        return "LOW"


@dataclass
class Host:
    ip: str
    hostname: str = ""
    os: str = ""
    services: list[Service] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # discovery/loot.py: files and shares reachable without a password, and
    # the usernames read off pages, listings, shares and SNMP
    loot: list = field(default_factory=list)
    users: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    hosts: list[Host] = field(default_factory=list)
    profile: str = "exam"
    started: str = ""
    finished: str = ""
    sources_used: list[str] = field(default_factory=list)
    tool_version: str = ""

    @property
    def all_services(self) -> list[Service]:
        return [s for h in self.hosts for s in h.services]
