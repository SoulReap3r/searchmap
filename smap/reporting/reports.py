"""JSON / Markdown / HTML reports off the same ScanResult."""
from __future__ import annotations
import html

from ..core.models import Confidence, ScanResult
from .serialize import to_json


def json_report(result: ScanResult) -> str:
    return to_json(result)


def _applicable(svc):
    return [f for f in svc.findings if f.confidence != Confidence.NOT_APPLICABLE]


_CONF_RANK = {Confidence.CONFIRMED: 0, Confidence.PROBABLE: 1, Confidence.POSSIBLE: 2}


def _top_finding(svc):
    """The one CVE worth naming on a port: best confidence first, then a public
    exploit, then CVSS. Mirrors the attack-surface ranking."""
    apps = _applicable(svc)
    if not apps:
        return None
    return sorted(apps, key=lambda f: (_CONF_RANK.get(f.confidence, 3),
                                       0 if f.exploits else 1,
                                       -(f.cvss_score or 0.0)))[0]


def atlas_report(result: ScanResult) -> str:
    """OSCP Atlas scan import. Atlas reads nmap XML to fill a machine's ports;
    this is the same shape with the research folded into each port's note -
    product and version first (Atlas keys service detection off the note), then
    the top CVE with its confidence and the searchsploit line, then default
    credentials. One line per port, short enough to read in the port chip."""
    import json
    hosts = []
    for h in result.hosts:
        ports = []
        for s in h.services:
            # service name first: Atlas decides "is this a web server" from
            # the note, the same way it reads an nmap label
            ident = " ".join(x for x in (s.name, s.product, s.version) if x).strip()
            bits = [ident] if ident else []
            if s.state != "open":
                bits.append(f"{s.state} (unconfirmed)")
            f = _top_finding(s)
            if f:
                ex = next((e.edb_id for e in f.exploits if e.edb_id), "")
                bits.append(f"{f.cve_id} {f.confidence.value.lower()}"
                            + (f" CVSS {f.cvss_score}" if f.cvss_score else "")
                            + (f" searchsploit -x {ex}" if ex else "")
                            + (" KEV" if f.kev else ""))
            elif s.exploits:
                bits.append(f"EDB {s.exploits[0].edb_id} {s.exploits[0].title[:40]}")
            if s.default_creds:
                bits.append("try " + ", ".join(s.default_creds[:3]))
            ports.append({"port": s.port, "proto": s.proto or "tcp", "service": s.name,
                          "product": s.product, "version": s.version,
                          "note": " | ".join(bits)[:160]})
        hosts.append({"ip": h.ip, "hostname": h.hostname, "os": h.os, "ports": ports})
    return json.dumps({"atlas": 1, "searchmap": result.tool_version, "profile": result.profile,
                       "hosts": hosts}, indent=2)


def markdown_report(result: ScanResult) -> str:
    L = [f"# searchmap report (v{result.tool_version})",
         "", f"- **Profile:** {result.profile}",
         f"- **Scanned:** {result.started} → {result.finished}",
         f"- **Sources:** {', '.join(result.sources_used) or '—'}", ""]
    for h in result.hosts:
        L.append(f"## {h.ip}" + (f" ({h.hostname})" if h.hostname else ""))
        if h.os:
            L.append(f"*OS:* {h.os}")
        for s in h.services:
            L.append(f"\n### {s.port}/{s.proto} — {s.product or s.name} {s.version}".rstrip())
            if s.resolved_cpe:
                L.append(f"`{s.resolved_cpe}`")
            apps = _applicable(s)
            if apps:
                L.append("\n| CVE | Match | Impact | CVSS | KEV | Exploit | Evidence |")
                L.append("|---|---|---|---|---|---|---|")
                for f in apps[:25]:
                    L.append(f"| [{f.cve_id}]({f.nvd_url}) | {f.confidence.word_for(f.weak)} | {f.impact} | "
                             f"{f.cvss_score or ''} {f.cvss_severity} | "
                             f"{'yes' if f.kev else ''} | "
                             f"{'yes' if f.exploits else ''} | {(f.evidence[0] if f.evidence else '')} |")
            if s.exploits:
                L.append("\n*Exploit-DB (product-level):* " +
                         ", ".join(f"EDB-{e.edb_id}" for e in s.exploits[:6]))
            if s.enum_steps:
                L.append("\n**Enumeration**")
                for st in s.enum_steps[:6]:
                    L.append(f"- {st.what}: `{st.command}`" +
                             (f"  \n  _{st.why}_" if st.why else ""))
            for r in s.recommendations[:3]:
                L.append(f"\n**{r.title}**  ")
                L.append(f"*{r.rationale}* — prereq: {r.prerequisites}  ")
                for cmd in r.research[:4]:
                    L.append(f"    $ {cmd}")
                L.append(f"*validate:* {r.validation}")
    return "\n".join(L)


_HTML_HEAD = """<!doctype html><html><head><meta charset="utf-8">
<title>searchmap report</title><style>
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0d1117;color:#c9d1d9}
.wrap{max-width:1100px;margin:0 auto;padding:24px}
h1{color:#58a6ff} h2{border-bottom:1px solid #30363d;padding-bottom:4px;margin-top:32px}
h3{color:#79c0ff;margin-top:22px}
code,.cpe{background:#161b22;padding:1px 5px;border-radius:4px;font-family:ui-monospace,monospace}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}
th,td{border:1px solid #30363d;padding:5px 8px;text-align:left}
th{background:#161b22}
.CONFIRMED{color:#ff7b72;font-weight:700}.PROBABLE{color:#ffa657}.POSSIBLE{color:#d29922}
.kev{background:#da3633;color:#fff;border-radius:3px;padding:0 5px;font-size:11px}
.rec{background:#161b22;border-left:3px solid #58a6ff;padding:8px 12px;margin:8px 0;border-radius:4px}
.enum{margin:6px 0 10px 0}.enum li{margin:3px 0}
.meta{color:#8b949e}.cmd{color:#7ee787}.cmd code{color:#7ee787;background:#0d1117}
</style></head><body><div class="wrap">"""


def html_report(result: ScanResult) -> str:
    """The HTML report lives in its own module (reporting/htmlreport.py)."""
    from .htmlreport import html_report as _h
    return _h(result)
