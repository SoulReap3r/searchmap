"""Default UDP 623 check: one RMCP presence ping (ASF, the packet nmap -sU
sends to see IPMI). A plain UDP socket, no root. A reply means a BMC/IPMI
service is listening - the classic hash leak (RAKP, CVE-2013-4786) and
cipher zero (CVE-2013-4782) are then the Metasploit leads for the port.
Silence says nothing (most BMCs answer only IPMI sessions), so an
open|filtered 623 is not reported."""
from __future__ import annotations
import socket

from ..core.models import Service

# RMCP header (version 6, class ASF) + ASF presence ping, message tag 0x80
PING = bytes([0x06, 0x00, 0xFF, 0x06, 0x00, 0x00, 0x11, 0xBE, 0x80, 0x00, 0x00, 0x00])


def is_pong(resp: bytes) -> bool:
    """An RMCP reply of class ASF (0x06): presence pong (type 0x40) or any
    other ASF answer from a BMC."""
    return len(resp) >= 8 and resp[0] == 0x06 and resp[3] in (0x06, 0x07)


def probe(ip: str, port: int = 623, timeout: float = 2.0, tries: int = 2) -> str:
    """'open' on a reply, 'closed' on ICMP port unreachable, 'open|filtered' on silence."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            for _ in range(tries):
                try:
                    s.send(PING)
                    return "open" if is_pong(s.recv(1024)) else "open|filtered"
                except socket.timeout:
                    continue
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "open|filtered"
    return "open|filtered"


def to_service(ip: str, state: str) -> Service | None:
    if state != "open":
        return None
    svc = Service(623, "udp", "ipmi", host_ip=ip, state=state)
    svc.notes.append("IPMI (RMCP) answered searchmap's presence ping on UDP 623. IPMI 2.0 leaks every "
                     "user's password hash to anyone who asks (RAKP, CVE-2013-4786): "
                     "msf auxiliary/scanner/ipmi/ipmi_dumphashes, then hashcat -m 7300; cipher suite 0 "
                     "logs in with any password (CVE-2013-4782): ipmitool -I lanplus -C 0 -H "
                     f"{ip} -U ADMIN -P x user list")
    return svc
