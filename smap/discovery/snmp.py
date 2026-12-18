"""Default UDP 161 check: one SNMPv1 GET for sysDescr.0 with community
"public", the same packet nmap -sU -sV sends to identify SNMP. A plain UDP
socket, so no root and no raw scan. One string only: guessing more is the
operator's onesixtyone step, not a default."""
from __future__ import annotations
import os
import socket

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
