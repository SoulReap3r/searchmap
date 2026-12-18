import socket
import threading

from smap.discovery import snmp


def _reply(descr: bytes) -> bytes:
    # a GetResponse as a real agent sends it: the request echoed with a value
    vb = snmp._tlv(0x30, snmp._tlv(0x06, snmp.SYSDESCR_OID) + snmp._tlv(0x04, descr))
    pdu = snmp._tlv(0xA2, snmp._int(7) + snmp._int(0) + snmp._int(0) + snmp._tlv(0x30, vb))
    return snmp._tlv(0x30, snmp._int(0) + snmp._tlv(0x04, b"public") + pdu)


def test_request_is_a_v1_get_for_sysdescr_with_public():
    pkt = snmp.get_request("public", 7)
    assert pkt[0] == 0x30 and b"\x04\x06public" in pkt and b"\xa0" in pkt
    assert snmp.SYSDESCR_OID in pkt


def test_parse_sysdescr_short_and_long():
    assert snmp.parse_sysdescr(_reply(b"Linux metasploitable 2.6.24")) == "Linux metasploitable 2.6.24"
    long = b"Hardware: x86 Family 6 " * 10          # >127 bytes: long-form length
    assert snmp.parse_sysdescr(_reply(long)) == long.decode().strip()
    assert snmp.parse_sysdescr(b"\x30\x00") == ""


def _agent(answer: bool):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)

    def run():
        try:
            data, peer = s.recvfrom(2048)
            if answer and b"public" in data:
                s.sendto(_reply(b"Test agent"), peer)
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return s


def test_probe_open_silent_and_closed():
    a = _agent(True)
    assert snmp.probe("127.0.0.1", a.getsockname()[1], timeout=1, tries=1) == ("open", "Test agent")
    q = _agent(False)
    assert snmp.probe("127.0.0.1", q.getsockname()[1], timeout=0.5, tries=1) == ("open|filtered", "")
    a.close(); q.close()
    free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    free.bind(("127.0.0.1", 0)); port = free.getsockname()[1]; free.close()
    assert snmp.probe("127.0.0.1", port, timeout=1, tries=1)[0] == "closed"


def test_to_service():
    assert snmp.to_service("10.0.0.1", "closed", "") is None
    s = snmp.to_service("10.0.0.1", "open", "Linux box")
    assert (s.port, s.proto, s.name, s.state) == (161, "udp", "snmp", "open") and s.creds_tested
    u = snmp.to_service("10.0.0.1", "open|filtered", "")
    assert u.state == "open|filtered" and "onesixtyone" in u.notes[0]


def test_bindshell_is_access_with_no_login():
    from smap.core.models import Service
    from smap.intelligence import engine
    for prod, extra in (("Metasploitable root shell", ""), ("bind shell", "**BACKDOOR**"),
                        ("Microsoft Windows cmd.exe", "**BACKDOOR**")):
        s = Service(1524, "tcp", "bindshell", product=prod, extrainfo=extra, host_ip="10.0.0.9")
        engine.enrich_service(s, offline=True)
        assert s.access.startswith("open shell"), prod
    rsh = Service(514, "tcp", "shell", product="Netkit rshd", host_ip="10.0.0.9")
    engine.enrich_service(rsh, offline=True)
    assert rsh.access == ""                     # rsh wants trust or a password
    trojan = Service(1243, "tcp", "backdoor", product="Subseven backdoor", extrainfo="**BACKDOOR**")
    engine.enrich_service(trojan, offline=True)
    assert trojan.access == ""                  # many ask for a password


def test_auth_bypass_that_only_reads_is_a_file_read():
    from smap.core.models import classify_impact
    desc = ("file/edit_html.cgi in Webmin 1.590 and earlier does not perform an authorization check before "
            "showing a file's unedited contents, which allows remote attackers to read arbitrary files")
    assert classify_impact(["CWE-287"], "AV:N/AC:L/Au:N/C:P/I:N/A:N", desc) == "file read"
    # a real bypass that lets you change things stays a bypass
    assert classify_impact(["CWE-287"], "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "authentication bypass") == "auth bypass"
