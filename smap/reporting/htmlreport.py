"""Self-contained HTML report: one file, no network, opens in any browser.

Same reading order as a triage: the ranked attack surface first, then one
card per port (what it is, CVEs, exploits, next steps), then the key. Every
command sits in a click-to-copy box. Light and dark follow the browser.
"""
from __future__ import annotations
import html
import re

from ..core.models import Confidence, ScanResult

e = html.escape

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2330;--dim:#6b7686;--line:#dfe3ea;--code:#f0f2f6;
--red:#c62828;--orange:#c75b00;--yellow:#8a6d00;--green:#1b7a3a;--blue:#1f5fbf;--chip:#e9edf3}
@media(prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161b22;--ink:#d7dde6;--dim:#8b96a5;
--line:#2a313c;--code:#0e1116;--red:#ff7b72;--orange:#ffa657;--yellow:#e3b341;--green:#56d364;
--blue:#79b8ff;--chip:#222a35}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:20px 16px 60px}
h1{font-size:22px;margin:0 0 2px} .meta{color:var(--dim);font-size:13px}
h2{font-size:17px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--blue)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:14px 0}
.card h3{margin:0;font-size:16px} .card h3 .port{color:var(--blue);font-family:ui-monospace,monospace}
.sub{color:var(--dim);font-size:13px;margin:2px 0 0}
.lab{display:inline-block;background:var(--chip);border-radius:5px;padding:1px 8px;font-size:11px;
font-weight:700;letter-spacing:.06em;margin:16px 8px 6px 0}
.tw{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--dim);text-align:left;
padding:5px 8px;border-bottom:1px dotted var(--dim);white-space:nowrap}
td{padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
td.n{white-space:nowrap;border-bottom:0;padding-bottom:0}
tr.d td{color:var(--dim);padding-top:1px;padding-bottom:8px;font-size:12.5px}
tr:last-child td{border-bottom:0}
a{color:var(--blue);text-decoration:none} a:hover{text-decoration:underline}
.confirmed{color:var(--red);font-weight:700}.likely{color:var(--orange);font-weight:600}
.unverified{color:var(--yellow)}.weak{color:var(--dim)}
.i-hi{color:var(--red);font-weight:600}.i-mid{color:var(--orange)}.i-lo{color:var(--dim)}
.kev{background:var(--red);color:#fff;border-radius:4px;padding:0 6px;font-size:11px;font-weight:700}
.pill{background:var(--chip);border-radius:10px;padding:0 8px;font-size:12px;white-space:nowrap}
.warn{color:var(--yellow);margin:8px 0 0;font-size:13px}
code,.cmd{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.cmd{display:block;background:var(--code);border:1px solid var(--line);border-radius:6px;padding:6px 10px;
margin:3px 0 9px;white-space:pre-wrap;word-break:break-all;cursor:pointer;position:relative}
.cmd:hover{border-color:var(--blue)} .cmd.ok::after{content:"copied";position:absolute;right:8px;top:5px;
color:var(--green);font-size:11px}
.step{font-weight:600;font-size:13px;margin-top:6px}
.counts span{margin-right:12px}
dl.key{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;font-size:13px;margin:0}
dl.key dt{font-weight:700} dl.key dd{margin:0;color:var(--dim)}
details{margin-top:8px} summary{cursor:pointer;color:var(--blue);font-size:13px}
@media(max-width:700px){tr.d td{white-space:normal;min-width:300px}}
"""

JS = """
document.addEventListener('click',function(ev){var c=ev.target.closest('.cmd');if(!c)return;
navigator.clipboard&&navigator.clipboard.writeText(c.textContent).then(function(){
c.classList.add('ok');setTimeout(function(){c.classList.remove('ok')},900)})});
"""

_HI = {"RCE", "upload", "SQLi", "auth bypass", "privesc", "creds"}
_MID = {"file read", "RCE?", "crash/RCE?"}


_GO = ("<b style='color:#c678dd;white-space:nowrap' title='version confirmed, no login, "
       "gives access, proven exploit'> !! go first</b>")

def _short(text: str, limit: int = 170) -> str:
    t = " ".join((text or "").split())
    m = re.search(r"(?<=[a-z0-9)\]])\. (?=[A-Z])", t)
    if m and m.start() > 30:
        t = t[:m.start() + 1]
    return t if len(t) <= limit else t[:limit - 1].rstrip() + "…"


def _need(f) -> str:
    v = f.cvss_vector or ""
    if "AV:L" in v or "AV:P" in v:
        base = "local (need shell)"
    elif "PR:N" in v or "Au:N" in v:
        base = "unauth"
    elif "PR:L" in v:
        base = "needs creds (user)"
    elif "PR:H" in v:
        base = "needs creds (admin)"
    else:
        return "—"
    return base + (" + user-interaction" if "UI:R" in v else "")


def _match(f) -> str:
    w = f.confidence.word_for(f.weak)
    return f"<span class='{w.split()[0]}'>{w}</span>"


def _impact(f) -> str:
    i = f.impact
    cls = "i-hi" if i in _HI else "i-mid" if i in _MID else "i-lo"
    return f"<span class='{cls}'>{e(i)}</span>"


def _exploit(f) -> str:
    edb = next((x for x in f.exploits if x.edb_id), None)
    if edb:
        return (f"<a href='https://www.exploit-db.com/exploits/{e(edb.edb_id)}'>EDB-{e(edb.edb_id)}</a> "
                f"<span class='pill'>searchsploit -x {e(edb.edb_id)}</span>")
    m = next((x for x in f.exploits if x.is_metasploit), None)
    if m:
        return f"<span class='pill'>msf {e(m.path)}</span>"
    link = next((x for x in f.exploits if x.url), None)
    return f"<a href='{e(link.url)}'>reference link</a>" if link else "—"


def _cve_rows(findings, with_port=None) -> str:
    rows = []
    for n, f in enumerate(findings, 1):
        port = f"<td class='n'>{n}</td><td class='n'>{with_port[id(f)]}</td>" if with_port else ""
        comp = f"<b>[{e(f.component)}]</b> " if f.component else ""
        rows.append(
            f"<tr>{port}<td class='n'><a href='{f.nvd_url}'>{e(f.cve_id)}</a>{_GO if f.go_first else ""}</td><td class='n'>{_match(f)}</td>"
            f"<td class='n'>{_impact(f)}</td><td class='n'>{f.cvss_score if f.cvss_score is not None else '—'}</td>"
            f"<td class='n'>{'<span class=kev>KEV</span>' if f.kev else ''}</td>"
            f"<td class='n'>{_exploit(f)}</td><td class='n'>{e(_need(f))}</td></tr>"
            f"<tr class='d'><td colspan='{9 if with_port else 7}'>{comp}{e(_short(f.description))}</td></tr>")
    return "".join(rows)


_HEAD = ("<th>CVE</th><th>match</th><th>impact</th><th>CVSS</th><th>KEV</th>"
         "<th>exploit</th><th>need</th>")


def _hi(f) -> bool:
    return f.headline


def html_report(result: ScanResult) -> str:
    o = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>searchmap report</title><style>{CSS}</style></head><body><div class='wrap'>",
         "<h1>searchmap report</h1>",
         f"<div class='meta'>profile {e(result.profile)} · {e(result.started)} → {e(result.finished)} · "
         f"sources: {e(', '.join(result.sources_used) or '—')} · searchmap {e(result.tool_version)}</div>"]

    for h in result.hosts:
        if not h.services:
            continue
        o.append(f"<h2>{e(h.ip)} <span class='meta'>{e(h.hostname)} {e(h.os)}</span></h2>")

        # ---- attack surface first: the ranked answer
        finds, port_of = [], {}
        for s in h.services:
            lead_only = s.confidence != "HIGH"
            for f in s.findings:
                if f.confidence == Confidence.NOT_APPLICABLE or not _hi(f) or f.is_dos or f.weak:
                    continue
                if lead_only and not (f.kev or any(x.edb_id or x.is_metasploit for x in f.exploits)):
                    continue
                finds.append(f)
                port_of[id(f)] = s.port
        finds.sort(key=lambda f: f.priority)
        merged, first = [], {}
        for f in finds:
            if f.cve_id in first:
                k = first[f.cve_id]
                port_of[id(k)] = f"{port_of[id(k)]},{port_of[id(f)]}"
                continue
            first[f.cve_id] = f
            merged.append(f)
        finds = merged
        o.append("<div class='card'><h3>Attack surface — start here</h3>"
                 "<p class='sub'>High and critical findings, ranked. Denial-of-service left out.</p>")
        if finds:
            o.append(f"<div class='tw'><table><tr><th>#</th><th>port</th>{_HEAD}</tr>"
                     f"{_cve_rows(finds[:15], port_of)}</table></div>")
            if len(finds) > 15:
                o.append(f"<p class='sub'>+{len(finds) - 15} more in the port sections below.</p>")
        else:
            o.append("<p class='sub'>No ranked findings. Work the next steps on each port.</p>")
        o.append("</div>")

        # ---- one card per port
        for s in sorted(h.services, key=lambda s: -max((f.actionability for f in s.findings), default=0)):
            name = f"{s.product or s.name or 'unknown'} {s.version}".strip()
            if s.state != "open":
                name += f"  ({s.state}, unconfirmed)"
            o.append(f"<div class='card' id='p{s.port}'><h3><span class='port'>{s.port}/{e(s.proto)}</span> "
                     f"&nbsp;{e(name)}</h3>")
            sub = []
            for a in s.apps:
                lab = f"{a['product']} {a['version']}".strip()
                sub.append(f"{e(lab)} <span class='meta'>(browser-side library, not checked)</span>"
                           if a.get("client") else f"app: <b>{e(lab)}</b> <span class='meta'>({e(a['source'])})</span>")
            if s.default_creds:
                sub.append("default creds to try: <b>" + e(", ".join(s.default_creds[:6])) + "</b>")
            elif s.product or s.name:
                from ..intelligence import creds as _creds
                sub.append("<span class='meta'>default creds: " + e(_creds.no_creds_reason(s.product or s.name)) + "</span>")
            if sub:
                o.append("<p class='sub'>" + " · ".join(sub) + "</p>")
            for n in s.notes[:2]:
                o.append(f"<p class='sub'>{e(n)}</p>")

            if s.port_leads:
                o.append("<div><span class='lab'>PORT LEAD</span><span class='meta'>product not identified · "
                         f"exploits that target port {s.port} by default (Metasploit index, lookup only)</span></div>")
                for m in s.port_leads[:5]:
                    o.append(f"<div><code>{e(m['module'])}</code> <span class='meta'>{e(m['name'])} · "
                             f"{e(' '.join(m['cves'][:3]))}</span></div>")

            apps_ = [f for f in s.findings if f.confidence != Confidence.NOT_APPLICABLE]
            if apps_:
                cnt = lambda w: sum(1 for f in apps_ if f.confidence.word_for(f.weak) == w and not f.is_dos)
                hi = [f for f in apps_ if _hi(f)]
                rest = [f for f in apps_ if not _hi(f)]
                o.append("<div><span class='lab'>CVES</span><span class='counts'>"
                         f"<span class='confirmed'>{cnt('confirmed')} confirmed</span>"
                         f"<span class='likely'>{cnt('likely')} likely</span>"
                         f"<span class='unverified'>{cnt('unverified')} unverified</span>"
                         f"<span class='meta'>{sum(1 for f in apps_ if f.is_dos)} DoS</span></span></div>")
                if hi:
                    o.append(f"<div class='tw'><table><tr>{_HEAD}</tr>{_cve_rows(hi[:12])}</table></div>")
                more = hi[12:] + rest
                if more:
                    o.append(f"<details><summary>{len(more)} more (lower severity or further down the list)</summary>"
                             f"<div class='tw'><table><tr>{_HEAD}</tr>{_cve_rows(more[:60])}</table></div></details>")
                if s.port_leads:
                    o.append("<p class='warn'>⚠ A lead from the port number, not an identification. Once you know "
                             f"what is listening: <code>--set {s.port}='&lt;product&gt; &lt;version&gt;'</code></p>")
                elif s.product and not s.version:
                    o.append("<p class='warn'>⚠ Version unknown: these are every CVE for the product, not for your "
                             f"build. Re-check with <code>--set {s.port}='{e(s.product)} &lt;version&gt;'</code></p>")
            for a in s.apps:
                if a.get("known") and not a["version"]:
                    o.append(f"<p class='warn'>⚠ {e(a['product'])} version unknown. Re-check with "
                             f"<code>--app {s.port}='{e(a['product'])} &lt;version&gt;'</code></p>")

            exs = [x for a in s.apps for x in a.get("exploits", [])] + list(s.exploits)
            if exs:
                o.append("<div><span class='lab'>EXPLOITS</span><span class='meta'>Exploit-DB, by product name</span></div>")
                for x in exs[:8]:
                    o.append(f"<div><a href='https://www.exploit-db.com/exploits/{e(x.edb_id)}'>EDB-{e(x.edb_id)}</a> "
                             f"{e(x.title)}</div>")

            if s.enum_steps:
                o.append("<div><span class='lab'>NEXT STEPS</span><span class='meta'>click a command to copy</span></div>")
                for st in s.enum_steps[:6]:
                    o.append(f"<div class='step'>{e(st.what)}</div><code class='cmd'>{e(st.command)}</code>")
            o.append("</div>")

    o.append("""<h2>Key</h2><div class='card'><dl class='key'>
<dt>match</dt><dd>Is the detected version inside NVD's affected range? Not proof it is exploitable; testing shows that.</dd>
<dt><span class='confirmed'>confirmed</span></dt><dd>Exact version pin, or a range with both ends. Test these first.</dd>
<dt><span class='likely'>likely</span></dt><dd>Inside a range with one end only, such as "before 1.23.2". Check the advisory for the condition.</dd>
<dt><span class='unverified'>unverified</span></dt><dd>NVD has a range but the version is unknown. A lead; get the exact version.</dd>
<dt><span class='weak'>weak</span></dt><dd>NVD lists no affected versions at all. Usually noise.</dd>
<dt>impact</dt><dd>What you get if it fires, from the CWE and CVSS vector. A "?" means they disagree.</dd>
<dt>KEV</dt><dd>On CISA's Known Exploited Vulnerabilities list: attackers really use it.</dd>
<dt>exploit</dt><dd>EDB = on disk in Exploit-DB. msf = a Metasploit module exists (lookup only). Link = reference only.</dd>
<dt>need</dt><dd>What you must already have, from the CVSS vector.</dd>
</dl></div>""")
    o.append(f"</div><script>{JS}</script></body></html>")
    return "\n".join(o)
