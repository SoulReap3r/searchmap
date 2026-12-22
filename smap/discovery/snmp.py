"""Default UDP 161 check: one SNMPv1 GET for sysDescr.0 with community
"public", the same packet nmap -sU -sV sends to identify SNMP. A plain UDP
socket, so no root and no raw scan. One string only: guessing more is the
operator's onesixtyone step, not a default."""
from __future__ import annotations
import os
import socket

import re

from ..core.models import Service

SYSDESCR_OID = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])     # 1.3.6.1.2.1.1.1.0


def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def _int(v: int) -> bytes:
    return _tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def get_request(community: str = "public", request_id: int = 0) -> bytes:
    varbind = _tlv(0x30, _tlv(0x06, SYSDESCR_OID) + b"\x05\x00")
    pdu = _tlv(0xA0, _int(request_id) + _int(0) + _int(0) + _tlv(0x30, varbind))
    return _tlv(0x30, _int(0) + _tlv(0x04, community.encode()) + pdu)


def _read(buf: bytes, i: int) -> tuple[int, int, int]:
    """(tag, value start, value end) of the TLV at i."""
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, i, i + ln


def parse_sysdescr(resp: bytes) -> str:
    """sysDescr text from a GetResponse, '' if the reply carries none."""
    try:
        at = resp.index(b"\x06" + bytes([len(SYSDESCR_OID)]) + SYSDESCR_OID)
        tag, s, e = _read(resp, at + 2 + len(SYSDESCR_OID))
        return resp[s:e].decode("utf-8", "replace").strip() if tag == 0x04 else ""
    except (ValueError, IndexError):
        return ""


def probe(ip: str, port: int = 161, timeout: float = 2.0, tries: int = 2) -> tuple[str, str]:
    """('open', sysDescr) on a reply, ('closed', '') on ICMP port unreachable,
    ('open|filtered', '') on silence."""
    req_id = int.from_bytes(os.urandom(2), "big")
    try:
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            for _ in range(tries):
                try:
                    s.send(get_request("public", req_id))
                    return "open", parse_sysdescr(s.recv(65535))
                except socket.timeout:
                    continue
    except ConnectionRefusedError:
        return "closed", ""
    except OSError:
        return "open|filtered", ""
    return "open|filtered", ""


def walk_processes(ip: str, community: str = "public", timeout: int = 40) -> list[str]:
    """hrSWRunName + hrSWRunParameters over net-snmp's snmpwalk: 'name args'
    per process, de-duplicated. The process list is where the lab boxes keep
    their hints (clamav-milter, a SUID binary's path under /home)."""
    import shutil
    import subprocess
    if not shutil.which("snmpwalk"):
        return []
    def walk(oid):
        try:
            p = subprocess.run(["snmpwalk", "-v2c", "-c", community, "-On", "-t", "2", "-r", "1", ip, oid],
                               capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.SubprocessError):
            return {}
        out = {}
        for ln in p.stdout.splitlines():
            m = re.match(r"\.?([\d.]+)\s*=\s*(?:STRING|OCTET STRING):\s*\"?(.*?)\"?\s*$", ln)
            if m:
                out[m.group(1).rsplit(".", 1)[-1]] = m.group(2)
        return out
    names = walk("1.3.6.1.2.1.25.4.2.1.2")
    if not names:
        return []
    params = walk("1.3.6.1.2.1.25.4.2.1.5")
    seen, out = set(), []
    for pid, name in names.items():
        line = f"{name} {params.get(pid, '')}".strip().replace('\\"', '"')
        if line and line not in seen:
            seen.add(line)
            out.append(line)
    return out[:400]


_BORING = {"init", "systemd", "kthreadd", "ksoftirqd", "migration", "rcu_sched", "rcu_bh", "watchdog", "kworker",
           "cron", "crond", "rsyslogd", "dbus-daemon", "sshd", "getty", "agetty", "bash", "sh", "dhclient", "snmpd",
           "systemd-logind", "systemd-udevd", "systemd-journald", "systemd-resolved", "systemd-timesyncd", "polkitd",
           "accounts-daemon", "atd", "irqbalance", "lvmetad", "multipathd", "networkd-dispatcher", "unattended-upgr",
           "svchost.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "smss.exe",
           "system idle process", "system", "explorer.exe", "spoolsv.exe", "conhost.exe", "dwm.exe", "taskhostw.exe",
           "apache2", "httpd", "nginx", "mysqld", "postgres", "php-fpm", "vsftpd", "proftpd", "smbd", "nmbd", "exim4",
           "master", "pickup", "qmgr", "dovecot", "named", "java", "python", "python3", "perl", "ruby", "node"}


# directories every install has: not a product name
_PLAIN_DIRS = {"windows", "program files", "program files (x86)", "programdata", "users", "system32", "syswow64",
               "bin", "sbin", "lib", "lib64", "libexec", "share", "local", "usr", "opt", "srv", "var", "etc", "home",
               "jre", "jdk", "java", "tomcat", "apache", "conf", "logs", "log", "tmp", "temp", "data", "server",
               "service", "services", "common files", "microsoft", "inetpub", "wwwroot", "perflogs", "system",
               "public", "default", "all users", "appdata", "roaming", "x86", "x64", "win32", "win64"}


def _brand_words(seg: str) -> list[str]:
    """Spellings of one path segment: 'DesktopCentral_Server' -> ['DesktopCentral',
    'Desktop Central']; 'ManageEngine' -> ['ManageEngine', 'Manage Engine'].
    Exploit-DB writes a brand either way, so both are tried."""
    seg = re.sub(r"(?i)[_-]?(?:server|service|svc)\d*$", "", seg)
    raw = " ".join(w for w in seg.replace("_", " ").replace("-", " ").split() if not w.isdigit())
    split = " ".join(w for w in re.sub(r"([a-z])([A-Z])", r"\1 \2", raw).split() if not w.isdigit())
    return [v for v in dict.fromkeys([raw, split]) if len(v) >= 4]


def brands_from_processes(lines: list[str]) -> list[str]:
    """Product names a process path states: `C:/ManageEngine/DesktopCentral_Server/...`
    names ManageEngine Desktop Central, `/opt/elasticsearch/bin/...` names
    Elasticsearch. The usual directories are skipped; what is left is judged
    later against Exploit-DB and NVD (evidence.mine_names), so a guess here
    costs nothing but a lookup."""
    out = []
    for ln in lines:
        for m in re.finditer(r"(?:[A-Za-z]:|/opt|/usr/local|/srv|/var/www)[\\/]((?:[^\\/\s\"']+[\\/]){1,3})", ln):
            segs = [s for s in re.split(r"[\\/]", m.group(1)) if s]
            segs = [s for s in segs if s.lower() not in _PLAIN_DIRS and not re.fullmatch(r"[\d.]+|v\d+", s)]
            variants = [[v for v in _brand_words(s) if v.lower() not in _PLAIN_DIRS] for s in segs[:2]]
            variants = [v for v in variants if v]
            if not variants:
                continue
            cands = []
            if len(variants) > 1:
                cands += [f"{p} {c}" for p in variants[0] for c in variants[1]]
            cands += [v for vs in variants for v in vs]
            for c in cands:
                if c not in out and len(out) < 12:
                    out.append(c)
    return out


def notable_processes(lines: list[str]) -> list[str]:
    """Processes worth a look: not the usual daemons, or carrying a path
    under /home, /opt, /srv, /tmp or a user profile in their arguments."""
    out = []
    for ln in lines:
        name = ln.split()[0] if ln.split() else ""
        # 'kworker/0:1' is kworker; '/usr/sbin/sshd' is sshd
        base = (name.rsplit("/", 1)[-1] if name.startswith("/") else name.split("/")[0]).lower()
        if re.search(r"(?i)(?:/home/|/opt/|/srv/|/tmp/|/var/www/|C:\\Users\\)", ln) or (base and base not in _BORING
                and not base.startswith(("kworker", "rcu", "migration", "ksoftirq", "scsi", "jbd2", "ext4", "xfs", "kswapd",
                                         "watchdog", "cpuhp", "ata_", "edac", "md", "nfsd", "lockd", "rpc", "ipv6", "crypto",
                                         "charger", "devfreq", "kblockd", "kintegrity", "ksmd", "khuge", "kcompact",
                                         "writeback", "kauditd", "oom", "kdevtmpfs", "netns", "khungtask", "ecryptfs",
                                         "kthrotld", "acpi", "kstrp", "loop", "vmstat", "fsnotify", "ttm", "deferwq",
                                         "bioset", "ib", "iprt", "vmware", "vmtoolsd", "cfg80211", "raid", "scsi_eh",
                                         "ipmi", "ext4-rsv", "sync_super", "tpm", "zswap", "kthreadd", "khelper",
                                         "irq/", "led", "mm_percpu", "ksm", "khugepaged", "migration", "cpuhp"))):
            out.append(ln[:160])
    return out[:40]


def to_service(ip: str, state: str, descr: str) -> Service | None:
    if state == "closed":
        return None
    svc = Service(161, "udp", "snmp", host_ip=ip, state=state)
    if state == "open":
        svc.creds_tested = [":public  (answered searchmap's default SNMP check)"]
        svc.notes.append(f"SNMP answered community 'public'. sysDescr: {descr or '(empty)'}")
    else:
        svc.notes.append("UDP 161 sent no reply to searchmap's SNMP check (open|filtered): "
                         "SNMP often stays silent without a valid community string, run onesixtyone below")
    return svc
