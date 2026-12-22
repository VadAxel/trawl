"""Protocols named from the payload: what is one, what only looks like one, and messages longer than a segment."""

import os
import random
import struct

import pytest

from py_func import engine_py
from py_func.proto import APPS
from tests import synth
from tests import test_features as feat
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp
from tests.test_engines import CORE, _mutate, _store, same

pytestmark = pytest.mark.skipif(not os.path.exists(CORE), reason="Rust core not built")

CLIENT, SERVER = ip4("10.0.0.5"), ip4("192.0.2.9")
SEGMENT = 1400


def _capture(path, talks):
    """talks: (protocol, server port, [(from the client, payload)]); talk n has the client port 30000 + n."""
    w = CaptureWriter(str(path))
    t = 1700000000.0
    for n, (proto, port, packets) in enumerate(talks):
        cport = 30000 + n
        seq = [1000, 5000]
        if proto == 6:
            w.write(t, eth(ipv4(CLIENT, SERVER, 6, tcp(cport, port, 0x02, seq=999))))
            w.write(t, eth(ipv4(SERVER, CLIENT, 6, tcp(port, cport, 0x12, seq=4999, ack=1000))))
            w.write(t, eth(ipv4(CLIENT, SERVER, 6, tcp(cport, port, 0x10, seq=1000, ack=5000))))
        for up, data in packets:
            t += 0.001
            src, dst, sp, dp = (CLIENT, SERVER, cport, port) if up else (SERVER, CLIENT, port, cport)
            if proto == 6:
                l4 = tcp(sp, dp, 0x18, data, seq=seq[not up], ack=seq[up])
                seq[not up] += len(data)
            else:
                l4 = udp(sp, dp, data)
            w.write(t, eth(ipv4(src, dst, proto, l4)))
        t += 1
    w.close()


def _flows(st):
    """{client port: flow}"""
    return {port: i for i in range(st.n) for port in (st.ap[i], st.bp[i]) if port >= 30000}


def _dns(qid, flags, counts, body):
    return struct.pack("!HHHHHH", qid, flags, *counts) + body


def _framed(message):
    return struct.pack("!H", len(message)) + message


def _pieces(up, data):
    return [(up, data[at:at + SEGMENT]) for at in range(0, len(data), SEGMENT)]


def _question(name, qtype=1, qclass=1):
    return synth.dns_name(name) + struct.pack("!HH", qtype, qclass)


def _radius(code, attributes):
    return bytes([code, 7]) + struct.pack("!H", 20 + len(attributes)) + bytes(range(16)) + attributes


def _kerberos_request(size):
    body = b"\x30\x82" + struct.pack("!H", size - 12) + b"\xa1\x03\x02\x01\x05" + bytes(size - 17)
    return struct.pack("!I", size - 4) + b"\x6a\x82" + struct.pack("!H", size - 8) + body


def _ldap_sasl_bind(size):
    token = b"\x04\x0aGSS-SPNEGO\x04\x82" + struct.pack("!H", size) + bytes(size)
    bind = b"\x02\x01\x03\x04\x00\xa3\x82" + struct.pack("!H", len(token)) + token
    message = b"\x02\x01\x01\x60\x82" + struct.pack("!H", len(bind)) + bind
    return b"\x30\x82" + struct.pack("!H", len(message)) + message


def _mongo_msg(size, flag_bits=0):
    return struct.pack("<IIIII", size, 1, 0, 2013, flag_bits) + b"\x00" + struct.pack("<I", size - 21) + bytes(size - 25)


QUERY = synth.dns_query("www.example.com")
ANSWER = synth.dns_response("www.example.com", [ip4("93.184.216.34")])
MANY = _dns(9, 0x8180, (1, 100, 0, 0), _question("many.example.net") + b"".join(
    b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip4("198.51.100.%d" % n) for n in range(100)))
ZONE = _question("stratolab.org", 6)
UPDATE = _dns(7, 0x2800, (1, 0, 1, 0), ZONE + synth.dns_name("host.stratolab.org") + struct.pack("!HHIH", 1, 1, 300, 4)
              + ip4("10.0.0.5"))
BROWSE = _dns(0, 0, (19, 0, 0, 0), b"".join(_question("_svc%d._tcp.local" % n, 12) for n in range(19)))
NAS = b"\x01\x06axel\x04\x06\x0a\x00\x00\x01"
SESSION = bytes(range(1, 9))
STAMP = struct.pack("!II", 1, 1700000000)
RESET = b"\x38" + SESSION + bytes(5)
SMALL_INITIAL = b"\xc0\x00\x00\x00\x01\x00\x08" + SESSION + b"\x00\x18" + bytes(24)


def _dnp3(header):
    crc = 0
    for x in header:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return header + struct.pack("<H", crc ^ 0xFFFF)


def _ssl2(version, ciphers=6, challenge=16):
    body = b"\x01" + struct.pack("!HHHH", version, ciphers, 0, challenge) + bytes(range(1, 1 + ciphers + challenge))
    return struct.pack("!H", 0x8000 | len(body)) + body


def _enip(command, data=b"", session=0, options=0):
    return struct.pack("<HHII8sI", command, len(data), session, 0, b"context1", options) + data


def _sflow(samples, size, version=5):
    head = struct.pack("!II4sIII", version, 1, ip4("10.0.0.1"), 0, 1, 1000)
    return head + struct.pack("!III", samples, 1, size) + bytes(range(40))


COTP_REQUEST = bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102")
COTP_CONFIRM = bytes.fromhex("0300001611d00001000200c0010ac1020100c2020102")
S7_SETUP = bytes.fromhex("0300001902f08032010000000100080000f0000001000101e0")
MMS_SETUP = bytes.fromhex("0300001902f0800d010000000100080000f0000001000101e0")
READ_REGISTERS = bytes.fromhex("0001000000060103006b0003")
DNP3_LINK = _dnp3(b"\x05\x64\x05\xc0\x01\x00\x00\x04")
START_TRANSFER = bytes.fromhex("680407000000")
INTERROGATION = bytes.fromhex("680e0000000064010600010000000014")
WHO_IS = bytes.fromhex("810b000c0120ffff00ff1008")
RDP_SYN = bytes.fromhex("ffffffff00401801ee4071dc04d004d0") + bytes(1216)
RTMP_HELLO = b"\x03\x00\x02\x0b\x0e" + bytes(4) + bytes(x & 0xFF for x in range(1528))
MONLIST = b"\x17\x00\x03\x2a" + bytes(4)
READ_VARIABLES = b"\x16\x02\x00\x01" + bytes(8)
PRINT_JOB = b"\x1b%-12345X@PJL JOB NAME = \"report\"\r\n"
SAID = b":axel!axel@host.example.net PRIVMSG #trawl :hello\r\n"

TALKS = [
    ("dns", "www.example.com", 17, 5300, [(True, QUERY), (False, ANSWER)]),
    ("dns", "www.example.com", 17, 443, [(True, QUERY)]),
    ("dns", "www.example.com", 17, 5301, [(False, ANSWER)]),
    ("dns", "www.example.com", 6, 5300, [(True, _framed(QUERY)), (False, _framed(ANSWER))]),
    ("dns", "first.example.net", 6, 53, [(True, _framed(synth.dns_query("first.example.net"))
                                          + _framed(synth.dns_query("second.example.net")))]),
    ("dns", "many.example.net", 6, 53, _pieces(False, _framed(MANY))),
    ("dns", "many.example.net", 6, 5353, _pieces(False, _framed(MANY) + _framed(synth.dns_query("after.example.net")))),
    ("dns", "stratolab.org", 17, 53, [(True, UPDATE)]),
    ("dns", "stratolab.org", 17, 5300, [(True, _dns(8, 0x2400, (1, 0, 0, 0), ZONE))]),
    ("mdns", "_svc0._tcp.local", 17, 5353, [(True, BROWSE)]),
    ("", "", 17, 5300, [(True, QUERY[:-1] + b"\x02")]),
    ("", "", 17, 5300, [(True, QUERY + b"abc")]),
    ("", "", 17, 5300, [(True, _dns(1, 0x0100, (5, 0, 0, 0), _question("five.example.net") * 5))]),
    ("", "", 17, 5300, [(True, _dns(1, 0x0100, (1, 0, 0, 0), b"\x03a\x07b\x00" + struct.pack("!HH", 1, 1)))]),
    ("", "", 17, 5300, [(True, _dns(1, 0x1000, (1, 0, 0, 0), _question("status.example.net")))]),
    ("", "", 17, 53, [(True, _dns(1, 0x1000, (1, 0, 0, 0), _question("status.example.net")))]),
    ("", "", 6, 5300, [(True, _framed(QUERY) + b"abc")]),
    ("radius", None, 17, 1812, [(True, _radius(1, NAS))]),
    ("radius", None, 17, 9999, [(True, _radius(1, NAS)), (False, _radius(2, b""))]),
    ("radius", None, 17, 9999, [(True, _radius(4, NAS + (b"\x4f\xff" + bytes(253)) * 3))]),
    ("radius", None, 17, 1813, [(False, _radius(5, b""))]),
    ("", None, 17, 9999, [(True, _radius(1, b"\x01\x06axel"))]),
    ("", None, 17, 9999, [(False, _radius(2, NAS))]),
    ("", None, 17, 1812, [(True, _radius(1, b"\x01\x09axel"))]),
    ("", None, 17, 1967, [(True, b"\x01\x62\x00\x34" + bytes(48))]),
    ("openvpn", None, 17, 5000, [(True, RESET)]),
    ("openvpn", None, 17, 5000, [(True, b"\x38" + SESSION + b"\xaa" * 20 + STAMP + bytes(5))]),
    ("openvpn", None, 17, 5000, [(True, b"\x38" + SESSION + STAMP + b"\x5a" * 37)]),
    ("openvpn", None, 17, 5000, [(False, b"\x40" + SESSION + b"\x01" + bytes(4) + SESSION + bytes(4))]),
    ("openvpn", None, 17, 1194, [(True, b"\x38" + bytes(range(1, 30)))]),
    ("openvpn", None, 6, 5000, [(True, _framed(RESET))]),
    ("", None, 17, 5000, [(True, b"\x38" + bytes(range(1, 42)))]),
    ("", None, 17, 5000, [(True, b"\x40" + bytes(range(1, 54)))]),
    ("", None, 6, 5000, [(True, _framed(b"\x38" + bytes(range(1, 30))))]),
    ("kerberos", None, 6, 88, _pieces(True, _kerberos_request(3000))),
    ("kerberos", None, 6, 8888, _pieces(True, _kerberos_request(1471))),
    ("ldap", None, 6, 389, _pieces(True, _ldap_sasl_bind(2000))),
    ("mongodb", None, 6, 27017, _pieces(True, _mongo_msg(3000))),
    ("", None, 6, 27017, _pieces(True, _mongo_msg(3000, 0xFF00))),
    ("redis", None, 6, 6379, [(True, b"SET a b\r\n"), (False, b"+OK\r\n")]),
    ("", None, 6, 9000, [(True, b"SET a b\r\n"), (False, b"+OK\r\n")]),
    ("pop3", None, 6, 9110, [(False, b"+OK POP3 ready\r\n")]),
    ("irc", None, 6, 6667, [(True, b"USER axel host server Axel\r\n")]),
    ("irc", None, 6, 6667, [(True, b"PASS hunter2\r\nNICK axel\r\n")]),
    ("irc", None, 6, 7000, [(False, b":irc.example.net 020 * :Please wait\r\n")]),
    ("irc", None, 6, 7000, [(False, b":irc.example.net NOTICE AUTH :*** Looking up your hostname\r\n")]),
    ("ftp", None, 6, 21, [(True, b"USER anonymous\r\n")]),
    ("nbns", "FILESERVER", 17, 137, [(True, feat._nbns())]),
    ("", "", 17, 137, [(True, b"\x11" * 60)]),
    ("", None, 17, 4433, [(True, b"\xcc\x00\x00\x00\x01" + bytes(range(60)))]),
    ("", None, 17, 4433, [(True, SMALL_INITIAL + bytes(40))]),
    ("quic", None, 17, 4433, [(False, SMALL_INITIAL)]),
    ("quic", None, 17, 4433, [(False, SMALL_INITIAL + b"\xe0\x00\x00\x00\x01\x00\x00\x18" + bytes(24))]),
    ("ftp", None, 6, 2100, [(True, b"PASV\r\n")]),
    ("ftp", None, 6, 2100, [(False, b"227 Entering Passive Mode (192,0,2,9,156,68).\r\n")]),
    ("", None, 6, 2100, [(False, b"227 bottles\r\n")]),
    ("tftp", None, 17, 9999, [(True, b"\x00\x01boot.txt\x00netascii\x00tsize\x000\x00")]),
    ("", None, 17, 9999, [(True, b"\x00\x01boot.txt\x00mail\x00tsize\x000\x00")]),
    ("modbus", None, 6, 502, [(True, READ_REGISTERS)]),
    ("modbus", None, 6, 9999, [(True, READ_REGISTERS)]),
    ("modbus", None, 6, 9999, [(False, bytes.fromhex("000100000009010306022b00000064"))]),
    ("modbus", None, 6, 9999, [(False, bytes.fromhex("000100000003018302"))]),
    ("modbus", None, 6, 9999, [(True, bytes.fromhex("00010000000b0110000100020400010002"))]),
    ("modbus", None, 6, 502, [(True, READ_REGISTERS + READ_REGISTERS)]),
    ("", None, 6, 9999, [(True, READ_REGISTERS + READ_REGISTERS)]),
    ("", None, 6, 9999, [(True, bytes.fromhex("0001000100060103006b0003"))]),
    ("", None, 6, 9999, [(True, bytes.fromhex("0001000000060129006b0003"))]),
    ("", None, 6, 502, [(True, bytes.fromhex("000000000006011d00000000"))]),
    ("dnp3", None, 6, 20000, [(True, DNP3_LINK)]),
    ("dnp3", None, 17, 9999, [(True, DNP3_LINK)]),
    ("", None, 6, 20000, [(True, DNP3_LINK[:-1] + b"\x00")]),
    ("s7comm", None, 6, 102, [(True, COTP_REQUEST), (False, COTP_CONFIRM), (True, S7_SETUP)]),
    ("s7comm", None, 6, 9999, [(True, COTP_REQUEST), (False, COTP_CONFIRM), (True, S7_SETUP)]),
    ("s7comm", None, 6, 9999, [(True, S7_SETUP)]),
    ("", None, 6, 102, [(True, COTP_REQUEST), (False, COTP_CONFIRM), (True, MMS_SETUP), (True, S7_SETUP)]),
    ("", None, 6, 102, [(True, COTP_REQUEST), (False, COTP_CONFIRM)]),
    ("rdp", None, 6, 3389, [(True, COTP_REQUEST), (False, COTP_CONFIRM), (True, S7_SETUP)]),
    ("iec104", None, 6, 9999, [(True, START_TRANSFER)]),
    ("iec104", None, 6, 2404, [(True, INTERROGATION)]),
    ("", None, 6, 9999, [(True, INTERROGATION)]),
    ("", None, 6, 9999, [(True, b"\x68\x04\x07\x00\x00\x01")]),
    ("", None, 6, 2404, [(True, b"hello\r\n")]),
    ("enip", None, 6, 44818, [(True, _enip(0x65, b"\x01\x00\x00\x00"))]),
    ("enip", None, 6, 9999, [(True, _enip(0x65, b"\x01\x00\x00\x00"))]),
    ("enip", None, 6, 9999, [(True, _enip(0x6F, bytes(16), 7))]),
    ("enip", None, 17, 44818, [(True, _enip(0x63))]),
    ("", None, 6, 9999, [(True, _enip(0x63))]),
    ("", None, 6, 9999, [(True, _enip(0x6F, bytes(16)))]),
    ("", None, 6, 44818, [(True, _enip(0x65, b"\x01\x00\x00\x00", 0, 1))]),
    ("bacnet", None, 17, 47808, [(True, WHO_IS)]),
    ("bacnet", None, 17, 9999, [(True, WHO_IS)]),
    ("bacnet", None, 17, 47808, [(True, b"\x81\x05\x00\x06\x00\x3c")]),
    ("", None, 17, 9999, [(True, b"\x81\x05\x00\x06\x00\x3c")]),
    ("", None, 17, 47808, [(True, WHO_IS + b"\x00")]),
    ("rdp", None, 17, 3389, [(True, RDP_SYN)]),
    ("", None, 17, 9999, [(True, RDP_SYN)]),
    ("", None, 17, 3389, [(True, b"\xff" * 64)]),
    ("irc", None, 6, 9999, [(False, SAID)]),
    ("irc", None, 6, 9999, [(True, b"PRIVMSG #trawl :hello\r\n")]),
    ("irc", None, 6, 6667, [(True, b"JOIN #trawl\r\n")]),
    ("", None, 6, 9999, [(True, b"JOIN #trawl\r\n")]),
    ("", None, 6, 9999, [(False, b":axel PRIVMSG #trawl :hello\r\n")]),
    ("redis", None, 6, 6379, [(True, b"ping\r\n")]),
    ("redis", None, 6, 6379, [(True, b"AUTH hunter2\r\n")]),
    ("", None, 6, 9999, [(True, b"PING\r\n")]),
    ("", None, 6, 6379, [(True, b"PINGS\r\n")]),
    ("ntp", None, 17, 123, [(True, MONLIST)]),
    ("ntp", None, 17, 123, [(True, READ_VARIABLES)]),
    ("", None, 17, 9999, [(True, MONLIST)]),
    ("", None, 17, 123, [(True, b"\x17\x00\x09\x2a" + bytes(4))]),
    ("", None, 17, 123, [(True, b"\x16\x02\x00\x01" + bytes(6) + b"\x00\x09")]),
    ("tls", None, 6, 9999, [(True, _ssl2(2))]),
    ("tls", None, 6, 443, [(True, _ssl2(0x0301))]),
    ("", None, 6, 443, [(True, _ssl2(0x0201))]),
    ("", None, 6, 443, [(True, _ssl2(2, 7))]),
    ("", None, 6, 443, [(True, _ssl2(2) + b"\x00")]),
    ("sflow", None, 17, 6343, [(True, _sflow(1, 40))]),
    ("sflow", None, 17, 9999, [(True, _sflow(1, 40))]),
    ("", None, 17, 6343, [(True, _sflow(1, 44))]),
    ("", None, 17, 6343, [(True, _sflow(1, 40, 6))]),
    ("rtmp", None, 6, 1935, [(True, RTMP_HELLO[:1460]), (True, RTMP_HELLO[1460:])]),
    ("rtmp", None, 6, 9999, [(True, RTMP_HELLO)]),
    ("", None, 6, 9999, [(True, RTMP_HELLO[:1460])]),
    ("", None, 6, 1935, [(True, RTMP_HELLO[:100])]),
    ("pjl", None, 6, 9100, [(True, PRINT_JOB)]),
    ("pjl", None, 6, 9999, [(True, b"@PJL INFO STATUS\r\n")]),
    ("", None, 6, 9100, [(True, b"\x1b%-12345X%!PS-Adobe-3.0\r\n")]),
]


def test_payloads_are_named_for_what_they_are(tmp_path):
    path = tmp_path / "talks.pcap"
    _capture(path, [t[2:] for t in TALKS])
    st = _store(path, tmp_path)
    flows = _flows(st)
    for n, (app, name, proto, port, _) in enumerate(TALKS):
        i = flows[30000 + n]
        assert APPS[st.app[i]] == app, (n, proto, port, APPS[st.app[i]])
        if name is not None:
            assert st.strings[st.name[i]] == name, (n, proto, port)
    with open(os.path.join(st.folder, "dns.tsv"), encoding="ascii") as fh:
        lines = fh.read().split("\n")
    asked = {line.split("\t")[1]: int(line.split("\t")[2]) for line in lines if line.startswith("Q\t")}
    assert asked["www.example.com"] == 3 and asked["second.example.net"] == 1 and asked["after.example.net"] == 1
    assert "stratolab.org" not in asked and "status.example.net" not in asked
    named = [line for line in lines if line.startswith("A\t") and "\tmany.example.net\t" in line]
    assert len(named) == 64 and all(line.endswith("\t2") for line in named)


def test_payload_names_fuzzed(tmp_path):
    """Changed and cut payloads of every kind above: the engines still agree."""
    rnd = random.Random(20261220)
    talks = []
    for _ in range(12):
        for _, _, proto, port, packets in TALKS:
            talks.append((proto, rnd.choice((port, port, 9999)), [(up, _mutate(rnd, data) or b"\x00") for up, data in packets]))
    path = tmp_path / "fuzzed.pcap"
    _capture(path, talks)
    assert same(path, tmp_path)["flows"] > 400


def test_a_full_name_table_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_py, "MAX_NAMED_IPS", 3)
    path = tmp_path / "names.pcap"
    _capture(path, [(17, 53, [(False, synth.dns_response("host%d.example.net" % n, [ip4("198.51.100.%d" % n)]))])
                    for n in range(5)])
    out = str(tmp_path / "py")
    engine_py.scan(str(path), out)
    with open(os.path.join(out, "dns.tsv"), encoding="ascii") as fh:
        assert fh.read().count("A\t") == 3
    with open(os.path.join(out, "meta.json"), encoding="utf-8") as fh:
        assert '"names kept for 3 addresses only"' in fh.read()
    monkeypatch.undo()


def test_the_names_of_addresses_are_bounded_by_their_bytes_too(tmp_path, monkeypatch):
    name = "h" * 60 + ".example.net"
    monkeypatch.setattr(engine_py, "MAX_NAME_BYTES", 3 * len(name) + 5)
    path = tmp_path / "names.pcap"
    _capture(path, [(17, 53, [(False, synth.dns_response(name, [ip4("198.51.100.%d" % n) for n in range(1, 9)]))]),
                    (17, 53, [(False, synth.dns_response("a.net", [ip4("198.51.100.1"), ip4("198.51.100.200")]))]),
                    (17, 53, [(False, synth.dns_response(name, [ip4("198.51.100.2"), ip4("198.51.100.5")]))])])
    out = str(tmp_path / "py")
    engine_py.scan(str(path), out)
    with open(os.path.join(out, "dns.tsv"), encoding="ascii") as fh:
        kept = sorted(line.split("\t")[1:] for line in fh.read().split("\n") if line.startswith("A\t"))
    address = lambda n: (b"\x04" + ip4("198.51.100.%d" % n) + bytes(12)).hex()
    assert kept == sorted([[address(1), name, "1"], [address(2), name, "2"], [address(3), name, "1"],
                           [address(1), "a.net", "1"]])
    with open(os.path.join(out, "meta.json"), encoding="utf-8") as fh:
        assert '"names kept for 3 addresses only"' in fh.read()
    monkeypatch.undo()
    assert same(path, tmp_path)["warnings"] == []
