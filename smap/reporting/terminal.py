"""Rich terminal report — built for scanning by eye: aligned CVE tables, clear
section headers, and generous spacing instead of a wall of text."""
from __future__ import annotations
import re
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from ..core.cpe import CPE
from ..core.models import Confidence, ScanResult, Service
from ..policies.exam import Policy
from ..protocols import registry

# Table header underline is dotted; the solid rule is kept for separating ports.
_DOT_HEAD = box.Box("    \n    \n ·· \n    \n    \n ·· \n    \n    \n")

_CONF_STYLE = {"CONFIRMED": "bold red", "PROBABLE": "dark_orange3", "POSSIBLE": "yellow",
               "UNKNOWN": "dim", "NOT_APPLICABLE": "dim"}
_SEV_STYLE = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}
_ID_STYLE = {"HIGH": "bold green", "MEDIUM": "green", "GUESS": "yellow", "LOW": "yellow", "NONE": "dim"}


def _svc_rank(svc: Service) -> float:
    # access that already works (open shell, login that answered) prints first
    if svc.access or svc.creds_tested:
        return float("inf")
    return max((f.actionability for f in svc.findings), default=0.0)


def _hi_sev(f) -> bool:
    """The default 'signal' threshold: see CveFinding.headline."""
    return f.headline


def _short_prereq(f) -> str:
    """What you need to fire it, from the CVSS vector. The auth requirement is
    the actionable part; 'local' is flagged because you can't hit it remotely."""
    v = f.cvss_vector or ""
    if "AV:L" in v or "AV:P" in v:
        base = "local (need shell)"
    elif "PR:N" in v or "Au:N" in v:    # CVSS v3 / v2 spelling
        base = "unauth"                 # no creds needed — the good case
    elif "PR:L" in v:
        base = "needs creds (user)"
    elif "PR:H" in v:
        base = "needs creds (admin)"
    else:
        base = "—"
    if "UI:R" in v and base != "—":
        base += " + user-interaction"
    return base


MAX_WIDTH = 150


def _short(text: str, limit: int = 88) -> str:
    """First sentence of an NVD description, trimmed. The full text is one
    `searchmap cve <ID>` away; the table only needs enough to recognise it."""
    t = " ".join((text or "").split())
    m = re.search(r"(?<=[a-z0-9)\]])\. (?=[A-Z])", t)
    if m and m.start() > 30:
        t = t[:m.start() + 1]
    return t if len(t) <= limit else t[:limit - 1].rstrip() + "…"


def _label(c: Console, name: str, rest: str = "") -> None:
    """One consistent block heading inside a port section."""
    c.print(f"\n  [bold white on grey23] {name} [/]  {rest}".rstrip())


def _exp_cell(f) -> Text:
    """Count plus the best kind: edb (on disk) > msf (module) > link."""
    if not f.exploits:
        return Text("0", style="dim")
    kind = ("edb" if any(e.edb_id for e in f.exploits) else
            "msf" if any(e.is_metasploit for e in f.exploits) else
            "poc" if any(e.source == "VulnCheck XDB" for e in f.exploits) else "link")
    return Text(f"{len(f.exploits)} {kind}", style="green" if kind != "link" else "dim green")


def _exploit_cmd(f) -> str:
    ex = next((e for e in f.exploits if e.edb_id), None)
    if ex:
        return f"searchsploit -x {ex.edb_id}"
    m = next((e for e in f.exploits if e.is_metasploit), None)
    if m:
        return f"msf {m.path}"
    # exploit code VulnCheck links (mostly a GitHub repository): the repo itself
    poc = next((e for e in f.exploits if e.source == "VulnCheck XDB"), None)
    if poc:
        return poc.url
    # a reference link only: print the real command that lists the links
    return f"links: searchmap cve {f.cve_id}" if f.exploits else "—"


def _fmt_cred(c: str) -> str:
    """Make empty halves readable: 'root:' -> 'root:(blank)', ':ClueCon' ->
    '(no user):ClueCon' (e.g. FreeSWITCH event socket, password-only auth)."""
    if c == ":":
        return "(no auth)"
    if c.endswith(":"):
        return c[:-1] + ":(blank)"
    if c.startswith(":"):
        return "(no user):" + c[1:]
    return c


def _say(c: Console, markup: str, indent: int = 4) -> None:
    """A long sentence that wraps under itself, not back to column 0."""
    c.print(Padding(Text.from_markup(markup), (0, 0, 0, indent)))


def _off_by_default(f) -> bool:
    """Rows the default view leaves out (-v shows them): no affected versions
    in NVD, DoS, a client-side bug, a distro package's probable backport."""
    return bool(f.weak or f.is_dos or f.client_side or f.backport or f.wrong_os)


_TRACKER = {"Ubuntu": "https://ubuntu.com/security/{cve}",
            "Debian": "https://security-tracker.debian.org/tracker/{cve}",
            "Red Hat/CentOS": "https://access.redhat.com/security/cve/{cve}"}


def _field(c: Console, label: str, value: str, label_style: str = "dim") -> None:
    """One labelled line of a port block. A long value wraps under itself,
    not back to the left edge (a 200-char sysDescr used to run to column 0)."""
    g = Table.grid(padding=(0, 1))
    g.add_column(width=9, no_wrap=True)
    g.add_column(ratio=1, overflow="fold")
    g.add_row(Text(label, style=label_style), Text.from_markup(value))
    c.print(Padding(g, (0, 0, 0, 4)))


_DOS_TITLE = re.compile(r"denial of service|\(dos\)|\bdos\b|crash", re.I)


def _cred_label(svc: Service, c: str) -> str:
    """'user:pass' as a person reads it; SNMP has community strings, not logins."""
    if svc.name == "snmp" and c.startswith(":"):
        return f"community '{c[1:]}'"
    return _fmt_cred(c)


def _creds_lines(c: Console, svc: Service) -> None:
    """Per-port creds: the creds on one line, where they came from and the
    lookup for more on the next. Generic vendor rows read as a long shot."""
    from ..intelligence import creds as _creds
    valid = {x.split("  ")[0] for x in svc.creds_tested}
    todo = [x for x in svc.default_creds if x not in valid]
    apps = tuple(a["product"] for a in svc.apps if not a.get("client"))
    more = _creds.lookup_cmd(_creds.hint_subject(svc.product, svc.name, apps))
    if not todo:
        if not svc.creds_tested:
            _field(c, "creds", f"[dim]{escape(_creds.no_creds_reason(svc.product or svc.name))}[/]")
        return
    src = svc.default_creds_source
    generic = src == _creds.GENERIC_SOURCE
    n = 3 if generic else 6
    joined = "  ·  ".join(escape(_cred_label(svc, x)) for x in todo[:n])
    extra = f"  [dim]+{len(todo) - n}[/]" if len(todo) > n else ""
    if generic:
        where = "generic vendor/protocol list, not specific to this product"
        _field(c, "creds", f"[dim]long shot  {joined}{extra}\n{where} · more: {escape(more)}[/]")
    else:
        lead = "also try" if svc.creds_tested else "try"
        where = _creds_where(src)
        _field(c, "creds", f"[grey62]{lead}[/]  [bold bright_red]{joined}[/]{extra}\n[dim]{where} · more: {escape(more)}[/]",
               "bold bright_red")


def _conf_label(f) -> Text:
    """RANKING CHANGE 2026-11-29 (revertable): a POSSIBLE from a wildcard NVD
    range is labelled 'weak' so the reader can tell it from a real range that
    merely could not be compared. Revert: return the plain lower-cased value."""
    lab = f.confidence.word_for(getattr(f, "weak", ""))
    t = Text(lab, style=_CONF_STYLE[f.confidence.value])
    mark = {"present": (" ✓", "bold green"), "vulnerable": (" ✓✓", "bold green"), "absent": (" ✗", "bold red"),
            "login": (" ✓🔒", "yellow")}.get(getattr(f, "check", ""))
    if mark:
        t.append(mark[0], style=mark[1])
    return t


_IMPACT_STYLE = {"RCE": "bold red", "upload": "bold red", "SQLi": "red", "auth bypass": "red",
                 "privesc": "red", "file read": "dark_orange3", "RCE?": "dark_orange3", "creds": "red",
                 "crash/RCE?": "dark_orange3", "info leak": "yellow", "XSS": "yellow",
                 "CSRF": "yellow", "DoS": "dim", "—": "dim"}


def _impact_label(f) -> Text:
    return Text(f.impact, style=_IMPACT_STYLE.get(f.impact, "white"))


def _need_col(f, svc) -> str:
    """Prereq + the default creds to try when the finding needs them."""
    base = _short_prereq(f)
    if svc is not None and svc.default_creds and (
            "needs creds" in base
            # the bug IS the default login, or sits behind one the port lists
            # (FreeSWITCH's ClueCon, H2's blank sa): say the cred on the row
            or (getattr(f, "login_listed", False) and re.search(
                r"(?i)default (?:password|credential|login)|password|authenticat|login|credential|event socket",
                (f.description or "") + " " + " ".join(e.title for e in f.exploits[:3])))):
        base += f"  → try {_fmt_cred(svc.default_creds[0])}"
    return base


# Windows background services on fixed ports: real, but rarely a way in. They
# are named in the report so a bare "7680/pando-pub" (nmap's port-table guess)
# does not read as an unidentified service being ignored.
_NOISE_PORTS = {
    5040: "Windows Connected Devices Platform (CDP) service",
    7680: "Windows Delivery Optimization (peer-to-peer update sharing)",
}


_GENERIC_WORDS = {"microsoft", "apache", "oracle", "ibm", "the", "gnu", "open", "linux"}


def _search_term(product: str) -> str:
    """A searchsploit term broad enough to hit: the first distinctive word of
    the product ('ZeroMQ ZMTP' -> zeromq), or the first two when the first is
    a vendor ('Microsoft Exchange smtpd' -> 'microsoft exchange')."""
    words = re.sub(r"[^A-Za-z0-9.+-]+", " ", product or "").split()
    if not words:
        return "<product>"
    if words[0].lower() in _GENERIC_WORDS and len(words) > 1:
        return f"'{words[0].lower()} {words[1].lower()}'"
    return words[0].lower()


def _is_bare(svc: Service) -> bool:
    """Service with nothing interesting — no findings, exploits, enum, or identity."""
    if svc.findings or svc.exploits or svc.default_creds or svc.apps or svc.port_leads or svc.access:
        return False
    if svc.fingerprints or svc.notes or svc.resolved_cpe:
        return False
    return not registry.protocol_key(svc)


def make_console(no_color: bool = False) -> Console:
    """The console a report prints on, sized for the terminal it runs in."""
    c = Console(no_color=no_color, highlight=False)
    # Some terminals and multiplexer panes report a few more columns than
    # they draw, and every full-width row then wraps by two or three
    # characters. Leave a small margin on a real terminal; piped output and
    # an explicit width are left alone.
    # ...and cap it: on a 300-column pane a table stretched edge to edge is
    # mostly empty space and long descriptions, which is what made it hard to read.
    if c.is_terminal and c.width > 60:
        c = Console(no_color=no_color, highlight=False, width=min(c.width - 4, MAX_WIDTH))
    return c


def header(c: Console, result: ScanResult, policy: Policy) -> None:
    """The banner: tool, profile, engines and sources."""
    c.print()
    c.print(Text(" searchmap ", style="bold white on blue") +
            Text(f" v{result.tool_version}", style="bold") +
            Text("   discover · fingerprint · correlate · recommend", style="dim"))
    c.print(f"[bold]profile[/]  [cyan]{policy.profile.upper()}[/] — {policy.description}")
    c.print(f"[dim]engines  {policy.enabled_summary()}[/]")
    c.print(f"[dim]sources  {', '.join(result.sources_used) or '—'}[/]")


def host_section(c: Console, host, policy: Policy, *, max_cves: int = 6, verbose: bool = False) -> None:
    """One host's ports, findings and next steps. Printed on its own so a
    live scan can show each host as soon as it is analysed."""
    if not host.services:
        return
    label = host.ip + (f"  {host.hostname}" if host.hostname else "") + (f"  ·  {host.os}" if host.os else "")
    c.print()
    c.rule(f"[bold bright_white]{label}[/]", style="blue")
    seen_enum: set[str] = set()
    sorted_svcs = sorted(host.services, key=_svc_rank, reverse=True)
    bare = [s for s in sorted_svcs if _is_bare(s)]
    rich_svcs = [s for s in sorted_svcs if not _is_bare(s)]
    shown_sig: dict = {}
    for svc in rich_svcs:
        # The same product with the same findings on a second port (nginx
        # on 80 and 8000) is printed once; the repeat is a pointer.
        sig = (svc.product, svc.version, tuple(sorted(f.cve_id for f in svc.findings)),
               tuple(a["product"] for a in svc.apps))
        if svc.findings and sig in shown_sig:
            c.print()
            c.rule(f"[bold bright_white]PORT {svc.port}[/]", style="blue")
            c.print(Text("▶ ", style="bold blue") + Text(f"{svc.port}/{svc.proto}", style="bold cyan")
                    + Text(f"   {svc.product} {svc.version}".rstrip(), style="bold bright_white"))
            c.print(f"    [dim]same product and findings as port {shown_sig[sig]} - see above[/]")
            continue
        if svc.findings:
            shown_sig[sig] = svc.port
        _render_service(c, svc, policy, max_cves, verbose, seen_enum)
    # A port nmap NAMED (product string) but searchmap could not map to a
    # CPE is not "unidentified": nmap told us what it is, we just have no
    # CVE data for it. Show what nmap said and how to search it, and keep
    # the banner-grab advice for ports nmap really could not name.
    named = [s for s in bare if s.product]
    unnamed = [s for s in bare if not s.product]
    if named or unnamed:
        c.print("\n")
        c.rule("[bold bright_white]OTHER OPEN PORTS[/]", style="blue")
        c.print()
    if named:
        c.print("    [bold]named, no CVE match[/] [dim]· nmap identified these; searchmap has no CVE data "
                "for the product - search it by hand[/]")
        for s in named:
            what = f"{s.product} {s.version}".strip()
            c.print(f"    [cyan]{s.port:<6}[/] [bright_white]{what}[/] [dim]({s.name or '?'})[/]   ·   "
                    f"searchsploit {_search_term(s.product)}")
        c.print("    [dim]if you know the real application behind a port:[/] "
                "searchmap <same target or --xml> --set <port>='<product> <version>'")
    if unnamed:
        ports = " · ".join(f"[cyan]{s.port}[/]/{s.name or '?'}" for s in unnamed)
        c.print(f"\n    [dim]also open  {ports}[/]")
        # An unnamed port is not nothing: it is the one nmap could not
        # identify, and on a lab box that is often the way in. Say how to
        # look at it. Ephemeral RPC ports and Windows background noise
        # (5040 CDP, 7680 Delivery Optimisation) are skipped.
        windows = any(s.os_family == "windows" for s in host.services)
        known = [s for s in unnamed if windows and s.port in _NOISE_PORTS]
        for s in known:
            guess = f" · nmap's '{s.name}' is only its port-table guess" if s.name else ""
            c.print(f"    [cyan]{s.port:<6}[/] {_NOISE_PORTS[s.port]}: background service, "
                    f"rarely a way in[dim]{guess}[/]")
        odd = [s for s in unnamed if (s.port < 49152 or s.reply) and s.port not in _NOISE_PORTS]
        if odd:
            c.print("    [bold]unidentified[/] [dim]· what nmap got back, else banner-grab it; "
                    "then searchsploit the product[/]")
            for s in odd[:8]:
                if s.reply:
                    c.print(f"    [cyan]{s.port:<6}[/] said [bright_white]{escape(s.reply)}[/] "
                            f"[dim](to nmap's {escape(s.reply_probe)} probe)[/]")
                else:
                    c.print(f"    [cyan]{s.port:<6}[/] echo '' | nc -nvC {host.ip} {s.port}   ·   "
                            f"curl -skL -m 5 http://{host.ip}:{s.port}/ | head -20")


def summary(c: Console, result: ScanResult, verbose: bool = False) -> None:
    """The ranked attack surface across every host, then the key."""
    _summary(c, result, verbose=verbose)


def render(result: ScanResult, policy: Policy, *, show_all: bool = False,
           max_cves: int = 6, no_color: bool = False, verbose: bool = False) -> None:
    c = make_console(no_color)
    header(c, result, policy)
    for host in result.hosts:
        host_section(c, host, policy, max_cves=max_cves, verbose=verbose)
    summary(c, result, verbose=verbose)


def _render_service(c: Console, svc: Service, policy: Policy, max_cves: int,
                    verbose: bool = False, seen_enum: set | None = None) -> None:
    seen_enum = seen_enum if seen_enum is not None else set()
    idc = svc.confidence
    c.print()
    c.rule(f"[bold bright_white]PORT {svc.port}[/]", style="blue")
    head = Text("▶ ", style="bold blue")
    head.append(f"{svc.port}/{svc.proto}", style="bold cyan")
    head.append("   ")
    shown_ver = svc.guess_version if (svc.guess_version and idc == "GUESS") else svc.version
    head.append(f"{svc.product or svc.name} {shown_ver}".strip(), style="bold bright_white")
    if svc.guess_version and idc == "GUESS":
        head.append(" (version guessed)", style="yellow")
    if svc.state != "open":
        head.append(f"   {svc.state} (unconfirmed)", style="yellow")
    if svc.access:
        head.append("   !! go here first: open shell, no login", style="bold magenta")
    elif svc.creds_tested:
        head.append("   !! go here first: login works", style="bold magenta")
    if (svc.creds_tested or svc.access) and idc in ("NONE", "LOW"):
        head.append("   ● answered", style="magenta")
    else:
        head.append(f"   ● {idc} id", style=_ID_STYLE.get(idc, "dim"))
    c.print(head)

    # identity block — condensed, aligned labels
    if svc.resolved_cpe:
        try:
            cc = CPE.parse(svc.resolved_cpe)
            cpe_short = f"{cc.vendor}:{cc.product}"
        except ValueError:
            cpe_short = svc.resolved_cpe
        if verbose or svc.cpe_source not in ("alias/NVD", ""):
            _field(c, "cpe", f"[dim]{escape(cpe_short)}  ·  {escape(svc.cpe_source)}[/]")
    seen = []
    for fp in svc.fingerprints:
        if fp.get("url"):
            seen.append(re.sub(r"^https?://[^/]+", "", fp["url"]) or "/")
        elif fp.get("cn"):
            seen.append(f"cert:{fp['cn']}")
    seen = [x for x in dict.fromkeys(seen) if x != "/"]
    if seen:
        _field(c, "seen", f"[dim]{escape(' · '.join(seen))}[/]")
    if svc.apps:
        bits = []
        for a in svc.apps:
            lab = f"{a['product']} {a['version']}".strip()
            if a.get("client"):
                bits.append(f"[dim]{lab} (browser-side library, not checked)[/]")
                continue
            tail = a["source"] + ("" if a.get("known", True) else ", no CVE data by that name")
            bits.append(f"[bold bright_white]{lab}[/] [dim]({tail})[/]")
        _field(c, "app", '  ·  '.join(bits), "bold magenta")
    if svc.reply and not svc.product:
        _field(c, "said", f"[bright_white]{escape(svc.reply)}[/] [dim](to nmap's {escape(svc.reply_probe)} probe)[/]")
    for n in svc.notes[:2]:
        _field(c, "note", f"[grey70]{escape(n)}[/]")
    if svc.creds_tested:
        shown = [escape(_valid_label(svc, x)) + ("[/][grey62]  " + escape(x.split("  ", 1)[1]) + "[/][bold magenta]"
                                                  if "  " in x else "")
                 for x in svc.creds_tested[:4]]
        _field(c, "VALID !!", f"[bold magenta]{' · '.join(shown)}[/]", "bold magenta")
    if svc.access:
        _field(c, "shell", f"[magenta]{escape(svc.access)}[/]  [bold]nc -nv {svc.host_ip} {svc.port}[/]", "bold magenta")
    else:
        _creds_lines(c, svc)

    if svc.port_leads:
        _label(c, "PORT LEAD", f"[yellow]exploits that target port {svc.port} by default[/] "
                                 f"[dim]· from the port number, not the banner (Metasploit index, lookup only)[/]")
        for m in svc.port_leads[:5]:
            c.print(f"    [green]{m['module']}[/]")
            c.print(f"      [dim]{m['name']} · {' '.join(m['cves'][:3])}[/]")
    applicable = [f for f in svc.findings if f.confidence != Confidence.NOT_APPLICABLE]
    # default view = high/critical only; -v reveals medium/low ("deep results")
    # weak (no affected versions in NVD) and DoS (no shell, off-limits on the
    # exam) stay behind -v, as they already do in the attack surface
    shown = applicable if verbose else [f for f in applicable if _hi_sev(f) and not _off_by_default(f)]
    if applicable:
        _cve_table(c, svc, applicable, shown, max_cves, verbose)
        if svc.port_leads:
            c.print(f"    [yellow]⚠ a lead from the port number, not an identification[/] [dim]· once you know "
                    f"what it is:[/] --set {svc.port}='<product> <version>'")
        elif svc.product and not svc.version:
            _version_hint(c, svc)
    elif svc.product and not svc.access:
        c.print("\n    [dim]no CVEs apply to this exact version[/]")
    for a in svc.apps:
        if a.get("known") and not a["version"]:
            c.print(f"    [yellow]⚠ {a['product']} version unknown[/] [dim]· its CVEs are per product · re-check:[/] "
                    f"--app {svc.port}='{a['product']} <version>'")

    # one exploit list: the application's first, then the server product's
    exs = [e for a in svc.apps for e in a.get("exploits", [])] + list(svc.exploits)
    if not verbose:
        exs = [e for e in exs if not _DOS_TITLE.search(e.title or "")]
    if exs:
        _label(c, "EXPLOITS", "[dim]Exploit-DB, by product name · inspect with searchsploit -x <id>[/]")
        for e in exs[:6]:
            c.print(f"    [green]{e.edb_id:<6}[/] {_short(e.title, 100)}")

    # enumeration — show each protocol's steps once per host (SMB on 139 & 445 is identical)
    steps = svc.enum_steps or registry.build_steps(svc, has_creds=False, lab=(policy.profile == "lab"))
    # A protocol whose every step needs a credential (WinRM, RDP) used to render
    # nothing at all, which read as "nothing to do here". Show those steps and
    # say what they need - the credential is the next thing to find.
    cred_only = False
    if not steps and not svc.enum_steps:
        steps = registry.build_steps(svc, has_creds=True, lab=(policy.profile == "lab"))
        cred_only = bool(steps)
    if steps:
        key = registry.protocol_key(svc) or "generic"
        if key in seen_enum:
            c.print(f"\n    [dim]next steps: {key} - same commands as the earlier {key} port[/]")
        else:
            seen_enum.add(key)
            tag = "  [yellow](needs a credential - find one elsewhere first)[/]" if cred_only else ""
            _label(c, "NEXT STEPS", f"[dim]{key}[/]{tag}")
            # plain lines, never truncated: these are for copying
            for st in steps[:4]:
                c.print(f"    [bright_white]{st.what}[/]" + (f"  [dim]· {st.look_for}[/]" if verbose and st.look_for else ""))
                c.print(Text("      " + st.command, style="cyan"), soft_wrap=True)


_VERSION_PROBES = {
    "dns": "dig @{ip} version.bind chaos txt +short",
    "ssh": "nc -nv {ip} {port} </dev/null",
    "smtp": "nc -nv {ip} {port} </dev/null",
    "ftp": "nc -nv {ip} {port} </dev/null",
    "http": "curl -skI http://{ip}:{port}/ | grep -i '^server'",
}


def _version_hint(c: Console, svc: Service) -> None:
    """No version = every finding is 'unverified'. Say how to get the version
    and how to feed it back, so the list becomes confirmed / not affected."""
    key = registry.protocol_key(svc) or ""
    probe = _VERSION_PROBES.get(key, "").format(ip=svc.host_ip, port=svc.port)
    deep = f"nmap -sV --version-all -p {svc.port} {svc.host_ip}"
    c.print(f"    [yellow]⚠ version unknown[/] [dim]· these are every CVE for the product, not for your build[/]")
    c.print(f"      [dim]get it:[/]   {probe or deep}")
    c.print(f"      [dim]re-check:[/] --set {svc.port}='{svc.product} <version>'")


def _backport_note(c: Console, applicable: list, verbose: bool) -> None:
    """Say once per port why distro-package matches were held back, and how
    to check one: the distro tracker, not the upstream version."""
    bp = [f for f in applicable if f.backport]
    if not bp:
        return
    distro = bp[0].backport
    url = _TRACKER.get(distro, "")
    ex = url.format(cve=bp[0].cve_id) if url else f"{distro}'s security tracker"
    _say(c, f"[yellow]⚠ {distro} package:[/] [dim]{distro} backports fixes without changing the upstream "
            f"version, so {len(bp)} version-only match(es) with nothing to run are probably patched"
            f"{'' if verbose else ' (-v lists them)'}. Check one: {ex}[/]")


def _cve_table(c: Console, svc: Service, applicable: list, shown: list,
               max_cves: int, verbose: bool) -> None:
    # count what the table shows (-v: everything), so "2 confirmed" never
    # heads a table with no confirmed row in it
    pool = applicable if verbose else shown
    n = lambda conf, w=None: sum(1 for f in pool if f.confidence == conf and not f.is_dos
                                 and (w is None or bool(f.weak) == w))
    dos = sum(1 for f in pool if f.is_dos)
    hidden = len(applicable) - len(shown)
    parts = [f"[bold red]{n(Confidence.CONFIRMED)} confirmed[/]",
             f"[dark_orange3]{n(Confidence.PROBABLE)} likely[/]",
             f"[yellow]{n(Confidence.POSSIBLE, False) + n(Confidence.UNKNOWN)} unverified[/]"]
    parts = [x for x in parts if not x.split("]", 1)[1].startswith("0 ")] or parts[:1]
    if n(Confidence.POSSIBLE, True):
        parts.append(f"[dim yellow]{n(Confidence.POSSIBLE, True)} weak[/]")
    if dos:
        parts.append(f"[dim]{dos} DoS[/]")
    if not shown:
        # nothing left after the default filter: one line, not a header and an apology
        _label(c, "CVES", f"[dim]none usable · {len(applicable)} hidden: medium/low, weak, DoS, client-side, distro-patched (-v)[/]")
        _backport_note(c, applicable, verbose)
        return
    tail = f"  [dim]· {hidden} more hidden: medium/low, weak, DoS, client-side, distro-patched (-v)[/]" if hidden and not verbose else ""
    _label(c, "CVES", f"{' · '.join(parts)}{tail}")

    # if the version couldn't be matched (build number), say it ONCE, not per row
    note = next((f.evidence[0] for f in shown if f.evidence and "not directly comparable" in f.evidence[0]), "")
    if note:
        c.print(f"    [yellow]⚠ {note.split(';',1)[-1].strip()} — treat these as leads, verify per advisory[/]")

    # full-width table; "what it is" fills the remaining space (KEV dropped to
    # give the description room)
    t = Table(box=_DOT_HEAD, padding=(0, 1), expand=False, show_edge=False, pad_edge=False)
    # fixed columns keep their width; only the description gives way
    t.add_column("CVE", style="cyan", no_wrap=True, min_width=18)
    t.add_column("match", no_wrap=True, min_width=13)
    t.add_column("impact", no_wrap=True, min_width=11)
    t.add_column("CVSS", justify="right", no_wrap=True, min_width=4)
    # KEV only in -v: half the eval corpus' real ways in (vsftpd backdoor,
    # distccd, Samba usermap) are not on it, and the badge lent weight to
    # findings that do not apply. It still feeds the ranking.
    if verbose:
        t.add_column("KEV", no_wrap=True, min_width=3)
    t.add_column("exp", no_wrap=True, min_width=6)
    t.add_column("what it is", no_wrap=True, overflow="ellipsis", max_width=max(30, c.width - (75 if verbose else 69)))
    # RANKING CHANGE 2026-11-29 (revertable): the per-service table follows
    # the same order as the attack surface, so wildcard possibles sink here too.
    shown = sorted(shown, key=lambda f: f.priority)
    for f in shown[:max_cves]:
        cvss = Text(f"{f.cvss_score:.1f}" if f.cvss_score is not None else "—",
                    style=_SEV_STYLE.get(f.cvss_severity, "white"))
        kev = [Text("KEV", style="bold red") if f.kev else Text("", style="dim")] if verbose else []
        t.add_row(
            Text(f.cve_id + " !!", style="bold magenta") if f.go_first else f.cve_id,
            _conf_label(f) + (Text(" distro?", style="yellow") if f.backport else Text("")),
            _impact_label(f) if not f.client_side else Text("client-side", style="dim"),
            cvss,
            *kev,
            _exp_cell(f),
            Text((f"[{f.component}] " if f.component else "") + _short(f.description), style="grey70"),
        )
    c.print(Padding(t, (0, 0, 0, 4)))
    _backport_note(c, applicable, verbose)
    if len(shown) > max_cves:
        c.print(f"    [dim]… +{len(shown)-max_cves} more high/critical (--format html for all)[/]")

    # surface the single best exploit inline (the foothold)
    # the inline "top exploit" is the foothold hint: never a DoS, by finding or by title
    _dos_t = re.compile(r"denial of service|\(dos\)|\bdos\b|crash", re.I)
    pick = next(((f, e) for f in shown if not f.is_dos for e in f.exploits
                 if e.edb_id and not _dos_t.search(e.title or "")), None)
    if pick:
        best, e = pick
        c.print(f"    [green]→ top exploit[/] EDB-{e.edb_id}  {e.title[:52]}  [dim]searchsploit -x {e.edb_id}[/]")


_CONF_RANK = {"CONFIRMED": 0, "PROBABLE": 1, "POSSIBLE": 2, "UNKNOWN": 3}


def _creds_where(src: str) -> str:
    from ..intelligence import creds as _creds
    if src.startswith(_creds.PROMPT_SOURCE):
        return "the login prompt names this account"
    return {"curated": "known default", _creds.FEED_SOURCE: "DefaultCreds"}.get(src, "known default + DefaultCreds")


def _creds_tier(svc: Service) -> int:
    src = svc.default_creds_source
    if svc.creds_tested:
        return 0                                  # answered / tested valid
    if "curated" in src or src.startswith("login prompt"):
        return 1
    if src == "defaultcreds":
        return 2
    return 3                                      # generic umbrella rows


_LOOT_STYLE = {"private key?": "bold red", "PRIVATE KEY": "bold red", "password file": "bold red", "database": "red",
               "archive": "dark_orange3", "backup": "dark_orange3", "config": "dark_orange3", "wordlist": "yellow",
               "log": "yellow", "note": "yellow", "hidden directory": "yellow", "hidden": "yellow",
               "share readable without a login": "cyan", "HTML comment": "yellow", "process path": "yellow"}


def _loot_block(c: Console, h, max_rows: int = 14) -> None:
    """Per host: what a scan reached without a password, and the users it read."""
    if not getattr(h, "loot", None) and not getattr(h, "users", None):
        return
    from ..discovery import loot as _loot
    _label(c, "LOOT", "[dim]files and shares reachable with no password · read these before any exploit[/]")
    rows = list(h.loot)
    hot = lambda r: 0 if re.search(r"(?i)private key|password file|shadow|credential|decodes|hash", r["kind"] + " " + r["note"]) else 1
    rows.sort(key=hot)
    if rows:
        t = Table(box=_DOT_HEAD, padding=(0, 1), expand=False, show_edge=False, pad_edge=False)
        t.add_column("where", style="cyan", no_wrap=True, overflow="ellipsis", max_width=56)
        t.add_column("kind", no_wrap=True)
        t.add_column("what it holds", overflow="ellipsis", no_wrap=True, max_width=72)
        for r in rows[:max_rows]:
            style = "bold red" if hot(r) == 0 else _LOOT_STYLE.get(r["kind"], "white")
            t.add_row(r["where"], Text(r["kind"], style=style), r["note"])
        c.print(Padding(t, (0, 0, 0, 4)))
        if len(rows) > max_rows:
            c.print(f"      [dim]+{len(rows) - max_rows} more (--format html / json)[/]")
    if h.users:
        users = sorted(h.users)
        c.print(f"    [bold]users seen[/]  {', '.join(users[:12])}{' …' if len(users) > 12 else ''}"
                f"  [dim]({'; '.join(f'{u}: {h.users[u]}' for u in users[:3])})[/]")
        line = _loot.hydra_line(h)
        if line:
            c.print(f"    [bold]try[/]  {line}")


def _creds_block(c: Console, h, max_rows: int = 8) -> None:
    """Per host: which ports have creds to try, strongest first, so the
    "work credentials next" advice has the list right under it."""
    from ..intelligence import creds as _creds
    svcs = [s for s in h.services if s.default_creds or s.creds_tested]
    if not svcs:
        return
    svcs.sort(key=lambda s: (_creds_tier(s), s.port))
    specific, seen = [], {}
    for s in svcs:
        if _creds_tier(s) == 3:
            continue
        key = (s.product or s.name, s.version, tuple(s.default_creds), tuple(s.creds_tested))
        if key in seen:
            seen[key][1].append(s.port)
            continue
        seen[key] = (s, [s.port])
        specific.append(s)
    ports_of = {id(s): ports for s, ports in seen.values()}
    generic = [s for s in svcs if _creds_tier(s) == 3]
    _label(c, "CREDS TO TRY", "[dim]working first, then known defaults · full list and lookup under each port[/]")
    if specific:
        t = Table(box=_DOT_HEAD, padding=(0, 1), expand=False, show_edge=False, pad_edge=False)
        t.add_column("port", style="cyan", no_wrap=True)
        t.add_column("service", no_wrap=True, max_width=26, overflow="ellipsis")
        t.add_column("creds", no_wrap=True, overflow="ellipsis")
        t.add_column("from", style="dim", no_wrap=True)
        for s in specific[:max_rows]:
            port = ",".join(str(x) for x in ports_of[id(s)]) + ("/udp" if s.proto == "udp" else "")
            label = f"{s.product} {s.version}".strip() or s.name
            if s.state != "open":
                label += " (unconfirmed)"
            if s.creds_tested:
                what = Text("VALID !!  " + "  ·  ".join(_valid_label(s, x) for x in s.creds_tested[:2]),
                            style="bold magenta")
                src = "answered"
            else:
                todo = s.default_creds
                what = Text("  ·  ".join(_cred_label(s, x) for x in todo[:3]), style="bold bright_red")
                if len(todo) > 3:
                    what.append(f"  +{len(todo) - 3}", style="dim")
                src = _creds_where(s.default_creds_source)
            t.add_row(port, label, what, src)
        c.print(Padding(t, (0, 0, 0, 4)))
    if len(specific) > max_rows:
        c.print(f"      [dim]+{len(specific) - max_rows} more port(s) with creds above[/]")
    if generic:
        where = ", ".join(f"{s.port} {(s.product or s.name)[:18]}" for s in generic[:5])
        c.print(f"    [dim]long shots (generic vendor lists): {where}{' …' if len(generic) > 5 else ''}[/]")


def _valid_label(s: Service, raw: str) -> str:
    cred = raw.split("  ")[0]
    return f"community '{cred.split(':', 1)[1]}'" if s.name == "snmp" else _fmt_cred(cred)


def _go_first_cmd(s: Service) -> str:
    """The command that uses access that already works."""
    if s.access:
        return f"nc -nv {s.host_ip} {s.port}"
    cred = s.creds_tested[0].split("  ")[0]
    if s.name == "snmp":
        return f"snmpwalk -v2c -c {cred.split(':', 1)[1]} {s.host_ip}"
    steps = registry.build_steps(s, has_creds=True)
    return steps[0].command if steps else ""


def _go_first_creds(c: Console, h) -> bool:
    """A login that already answered beats every version-matched CVE: say so
    above the CVE table, in the !! colour."""
    valid = sorted((s for s in h.services if s.creds_tested or s.access), key=lambda s: (not s.access, s.port))
    for s in valid:
        port = f"{s.port}/{s.proto}"
        what = "open shell, no login" if s.access else f"{_valid_label(s, s.creds_tested[0])} works"
        c.print(f"    [bold magenta]!! go here first[/]  [magenta]{port} {s.product or s.name}: "
                f"{what}[/]  [bold]{_go_first_cmd(s)}[/]")
    return bool(valid)


def _summary(c: Console, result: ScanResult, per_host: int = 10, verbose: bool = False) -> None:
    c.print("\n\n")
    title = "ATTACK SURFACE — start here (ranked per host)"
    c.rule(f"[bold bright_white]{title}{'  [deep results]' if verbose else ''}[/]", style="red")
    if not verbose:
        c.print("  [dim]high/critical severity · versioned services, plus unversioned ones with a known-exploited "
                "or exploit-backed CVE — add -v for the rest[/]")

    # one ranked block per host; hosts ordered by their best finding.
    # default view: only HIGH-id services and high/critical findings (cut exam noise)
    host_blocks = []
    dos_hidden = 0
    for h in result.hosts:
        finds, port_of, svc_of = [], {}, {}
        for s in h.services:
            # RANKING CHANGE 2026-12-03 (revertable): a service without a
            # version used to be left out of this table altogether. Its
            # findings are admitted when there is hard evidence the bug is
            # used: on the KEV list, or an exploit on disk / a Metasploit
            # module. Revert: restore the plain `continue` for non-HIGH ids.
            lead_only = not verbose and s.confidence != "HIGH"
            for f in s.findings:
                if lead_only and not (f.kev or any(e.runnable for e in f.exploits)):
                    continue
                if f.confidence == Confidence.NOT_APPLICABLE:
                    continue
                if not verbose and f.weak:      # no version bound in NVD: not a lead
                    continue
                # a client-side bug cannot be reached by attacking this port, and
                # a distro package's version-only match is probably backported
                if not verbose and (f.client_side or f.backport or f.wrong_os):
                    continue
                if not verbose and not _hi_sev(f):
                    continue
                # RANKING CHANGE 2026-12-03 (revertable): a DoS cannot give a
                # shell and is off-limits on the exam, so it leaves the default
                # attack surface (-v shows it, at the bottom). Revert: drop this if.
                if not verbose and f.is_dos:
                    dos_hidden += 1
                    continue
                finds.append(f)
                port_of[id(f)] = s.port
                svc_of[id(f)] = s
        finds.sort(key=lambda f: f.priority)
        # the same CVE on two ports of one host (nginx on 80 and 8000, Samba
        # on 139 and 445) is one finding: one row, both ports
        merged, first = [], {}
        for f in finds:
            if f.cve_id in first:
                keep = first[f.cve_id]
                ports = f"{port_of[id(keep)]},{port_of[id(f)]}"
                # one port may know the version and the other not (a header
                # on 8000, a bare port lead on 4506): show the stronger match
                if _CONF_RANK.get(f.confidence.name, 9) < _CONF_RANK.get(keep.confidence.name, 9):
                    merged[merged.index(keep)] = first[f.cve_id] = keep = f
                port_of[id(keep)] = ports
                continue
            first[f.cve_id] = f
            merged.append(f)
        finds = merged
        best = -finds[0].actionability if finds else 0.0
        host_blocks.append((best, h, finds, port_of, svc_of))
    host_blocks.sort(key=lambda x: x[0])

    any_cve = any(finds for _, _, finds, _, _ in host_blocks)
    if not any_cve:
        leads = [f"{h.ip}:{s.port} ({s.product or s.name})"
                 for h in result.hosts for s in h.services if s.exploits or s.enum_steps]
        _say(c, "[dim]no version-matched CVEs — work enumeration on:[/] " + ", ".join(leads[:10])
             if leads else "[dim]no high-signal findings — work the enumeration steps above[/]", 2)
        for h in result.hosts:
            if any(s.default_creds or s.creds_tested or s.access for s in h.services):
                c.print(f"\n  [bold cyan]{h.ip}[/]")
                _go_first_creds(c, h)
                _creds_block(c, h)
                _loot_block(c, h)
        c.print()
        return

    for _, h, finds, port_of, svc_of in host_blocks:
        if not finds:
            svcs = ", ".join(f"{s.port}/{s.name}" for s in h.services)
            c.print(f"\n  [bold cyan]{h.ip}[/]  [dim]— no version-matched CVEs; enumerate {svcs}[/]")
            _go_first_creds(c, h)
            _creds_block(c, h)
            _loot_block(c, h)
            continue
        top = finds[0]
        shell = next((s for s in h.services if s.access), None)
        login = next((s for s in h.services if s.creds_tested), None)
        c.print(f"\n  [bold cyan]{h.ip}[/]  " + (
            f"[magenta]top: open shell on {shell.port}/{shell.proto}[/]" if shell else
            f"[magenta]top: working login on {login.port}/{login.proto} {login.name}[/]" if login else
            f"[dim]top: {top.cve_id} CVSS {top.cvss_score} ({top.confidence.word})[/]"))
        _go_first_creds(c, h)
        # full-width action table: what to run + what you need (incl. default creds)
        t = Table(box=_DOT_HEAD, padding=(0, 1), expand=False, show_edge=False, pad_edge=False)
        t.add_column("#", justify="right", style="dim", no_wrap=True)
        t.add_column("port", style="cyan", no_wrap=True)
        # the id and the match word are what the row is for: they keep their
        # full width and the two free-text columns give way instead
        t.add_column("CVE", style="bold", no_wrap=True, min_width=19)
        t.add_column("match", no_wrap=True, min_width=13)
        t.add_column("impact", no_wrap=True, min_width=11)
        t.add_column("CVSS", justify="right", no_wrap=True, min_width=4)
        t.add_column("exploit", style="green", no_wrap=True, overflow="ellipsis", max_width=46)
        t.add_column("need", overflow="ellipsis", no_wrap=True, max_width=30)
        for i, f in enumerate(finds[:per_host], 1):
            t.add_row(
                str(i), str(port_of.get(id(f), "")),
                Text(f.cve_id + " !!", style="bold magenta") if f.go_first else f.cve_id,
                _conf_label(f),
                _impact_label(f),
                Text(f"{f.cvss_score:.1f}" if f.cvss_score is not None else "—",
                     style=_SEV_STYLE.get(f.cvss_severity, "white")),
                _exploit_cmd(f),
                _need_col(f, svc_of.get(id(f))),
            )
        c.print(Padding(t, (0, 0, 0, 2)))
        if any(f.go_first for f in finds[:per_host]):
            c.print("    [bold magenta]!![/] [magenta]go here first[/]: version confirmed in range, no login needed, "
                    "gives access, exploit ready.  [dim]Strong, not guaranteed - read the exploit.[/]")
        if not any(e.runnable for f in finds[:per_host] for e in f.exploits):
            # version matches with nothing to run: on the corpus this is
            # mostly a box whose way in is not a CVE at all
            _say(c, "[bold yellow]no ready exploit for any of these[/] (no Exploit-DB file, no Metasploit module). "
                    "A CVE is probably not the way in here: [yellow]work misconfiguration and credentials next[/] "
                    "- the NEXT STEPS under each port.")
        if len(finds) > per_host:
            c.print(f"    [dim]… +{len(finds)-per_host} more on this host (-v / --format html)[/]")
        _creds_block(c, h)
        _loot_block(c, h)
    if dos_hidden:
        c.print(f"\n  [dim]{dos_hidden} DoS-only finding(s) left out - no shell in them and off-limits on the exam (-v lists them last)[/]")
    _key(c)


def _key(c: Console, full: bool = False) -> None:
    """The legend. Printed once, at the end, so every label in the report has
    a definition on the same screen. 'match' is the word that needs it most:
    it is about the VERSION fitting NVD's affected range, and says nothing
    about whether the bug is reachable or exploitable on this box. Plain
    lines, not a Table - Rich drops columns when the terminal is narrow."""
    C = _CONF_STYLE
    c.print("\n")
    c.rule("[bold light_goldenrod1]KEY[/]", style="light_goldenrod1")
    c.print("  [bold]✓ / ✗[/]  an existence check asked the host (one GET, OPTIONS or PING): [green]✓[/] the vulnerable "
            "component answered, [red]✗[/] it is not there (row sinks), [yellow]✓🔒[/] there behind a login; "
            "[green]✓✓[/] a Metasploit check method (lab profile) said the target is vulnerable")
    c.print()
    c.print("  [bold]match[/]   is the detected version inside NVD's affected range?  "
            "[bold yellow]Not proof it is exploitable[/] - testing shows that.")
    rows = [(f"[{C['CONFIRMED']}]confirmed[/]  ", "yes: exact version pin, or a range with both ends", "test these first"),
            (f"[{C['PROBABLE']}]likely[/]     ", "yes, but the range has one end only, e.g. '< 1.23.2'", "check the advisory for the condition"),
            (f"[{C['POSSIBLE']}]unverified[/] ", "can't say: NVD has a range, but our version is unknown", "a lead; get the exact version"),
            (f"[dim {C['POSSIBLE']}]weak[/]       ", "can't say: NVD lists no affected versions at all", "ranked last; usually noise")]
    w = max(len(r[1]) for r in rows)
    for lab, what, todo in rows:
        c.print(f"          {lab}  {what:<{w}}  [dim]-> {todo}[/]")
    c.print("  [bold]impact[/]  what you get if it fires:  "
            "[bold red]RCE[/] · [bold red]upload[/] · [red]SQLi[/] · [red]auth bypass[/] · [red]privesc[/] · "
            "[dark_orange3]file read[/] · [yellow]info leak[/] · [yellow]XSS[/] · [dim]DoS[/]")
    c.print("          [dim]? = CWE and vector disagree, read the advisory.  DoS = no shell, off-limits on the exam[/]")
    if not full:
        _field(c, "!!", "[magenta]go here first[/]: access that already works (an open shell, SNMP 'public' "
               "answered), or a CVE with version confirmed, no login, gives access, proven exploit", "bold magenta")
        c.print("  [dim]full key (need, exp, exploit, KEV, ranking): searchmap --help[/]")
        c.print()
        return
    c.print("  [bold]need[/]    what you must already have:  "
            "unauth · creds (user/admin) · local (need shell) · + user-interaction")
    c.print("  [bold]exp[/]     how many public exploits, and the best kind: edb = on disk in Exploit-DB · msf = Metasploit module · links = web references only, listed by that command")
    c.print("  [bold]exploit[/] searchsploit -x <id> = on disk in Exploit-DB  ·  msf <module> = a Metasploit module exists "
            "[dim](lookup only)[/]  ·  links = web references only, listed by that command")
    c.print("  [bold]KEV[/]     on CISA's Known Exploited Vulnerabilities list: attackers really use it.  [dim]ranks it up; column shown with -v[/]")
    c.print("  [bold]ranked[/]  top tier: remote confirmed/likely, plus unverified unauth leads that have a real exploit or are KEV.")
    c.print("          [dim]below: local-only, 'likely' with a precondition and nothing to run, other unverified; weak and DoS last.[/]")
    c.print("          [dim]within a tier: KEV, exploit on disk or module (a link counts half), then CVSS[/]")
    c.print("  [bold]detail[/]  [dim]searchmap cve <ID>  ·  nvd.nist.gov/vuln/detail/<ID>[/]")
    c.print()


def print_key() -> None:
    """The whole legend, for `searchmap --help`."""
    _key(Console(width=min(MAX_WIDTH, Console().width)), full=True)
