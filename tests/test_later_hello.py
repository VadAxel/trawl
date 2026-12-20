"""TLS that begins after another protocol's opening is read like TLS from the start, in both engines."""

import os
import struct

import pytest

from py_func import engine_py
from py_func.proto import APPS
from py_func.store import Store
from tests import synth
from tests.test_engines import CORE, Talk

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")

HELLO = synth.tls_client_hello("inner.example", profile=synth.PROFILES[0])
FLIGHT13 = synth.tls_server_flight()
OWN = synth.certificate("inner.example", issuer="inner.example", self_signed=True)
FLIGHT12 = synth.tls_server_flight(tls13=False, cipher=0xC02F, cert=OWN)
TLS_COLUMNS = ("tlsv", "name", "ja3", "ja3s", "ja4", "ja4s", "ja4x", "own")
STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"
MYSQL_GREETING = b"\x0a8.0.36\x00" + bytes(40)
SMTP = [(False, b"220 mail.example ESMTP ready\r\n"), (True, b"EHLO client.example\r\n"),
        (False, b"250-mail.example\r\n250 STARTTLS\r\n"), (True, b"STARTTLS\r\n"), (False, b"220 go ahead\r\n")]
OPENINGS = [
    ("smtp", 25, SMTP),
    ("imap", 143, [(False, b"* OK IMAP4rev1 ready\r\n"), (True, b"a1 STARTTLS\r\n"), (False, b"a1 OK begin\r\n")]),
    ("pop3", 110, [(False, b"+OK POP3 ready\r\n"), (True, b"STLS\r\n"), (False, b"+OK begin\r\n")]),
    ("ftp", 21, [(False, b"220 files ready\r\n"), (True, b"AUTH TLS\r\n"), (False, b"234 begin\r\n")]),
    ("ldap", 389, [(True, b"\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + STARTTLS_OID),
                   (False, b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00")]),
    ("xmpp", 5222, [(True, b"<?xml version='1.0'?><stream:stream to='chat.example' xmlns='jabber:client'>"),
                    (False, b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"),
                    (True, b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
                    (False, b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")]),
    ("irc", 6667, [(True, b"CAP LS 302\r\n"), (False, b":irc.example CAP * LS :tls\r\n"), (True, b"STARTTLS\r\n"),
                   (False, b":irc.example 670 * :STARTTLS successful\r\n")]),
    ("postgres", 5432, [(True, b"\x00\x00\x00\x08\x04\xd2\x16\x2f"), (False, b"S")]),
    ("mysql", 3306, [(False, struct.pack("<I", len(MYSQL_GREETING))[:3] + b"\x00" + MYSQL_GREETING),
                     (True, b"\x20\x00\x00\x01\x05\xae\x03\x00" + bytes(28))]),
    ("rdp", 3389, [(True, bytes.fromhex("030000130ee000000000000100080003000000")),
                   (False, bytes.fromhex("030000130ed000001234000201080001000000"))]),
    ("http", 8080, [(True, b"CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\n\r\n"),
                    (False, b"HTTP/1.1 200 Connection established\r\n\r\n")]),
    ("socks", 1080, [(True, b"\x05\x01\x00"), (False, b"\x05\x00"),
                     (True, b"\x05\x01\x00\x03\x0dinner.example\x01\xbb"), (False, b"\x05\x00\x00\x01" + bytes(6))]),
]


def _columns(tmp_path, tag, said, dport):
    """One connection of (to the server, bytes) in turn -> what both engines wrote about it."""
    talk = Talk(str(tmp_path / (tag + ".pcap")), dport=dport)
    t = 1700000000.0
    talk.tcp(t, True, 0x02, syn=synth._SYN_WIN11)
    talk.tcp(t + 0.001, False, 0x12, syn=synth._SYN_LINUX)
    seq = {True: 1, False: 1}
    for to_server, data in said:
        t += 0.01
        talk.tcp(t, to_server, 0x18, data, seq=seq[to_server])
        seq[to_server] += len(data)
    talk.check(tmp_path, tag=tag)
    st = Store(os.path.join(str(tmp_path), tag + "-py"))
    row = {name: st.strings[getattr(st, name)[0]] for name in ("name", "ja3", "ja3s", "ja4", "ja4s", "ja4x")}
    row.update(app=APPS[st.app[0]], tlsv=st.tlsv[0], own=bool(st.mark[0] & engine_py.SELFSIGNED))
    return row


def _tls(row):
    return {name: row[name] for name in TLS_COLUMNS}


@pytest.fixture(scope="module")
def from_the_start(tmp_path_factory):
    """The TLS columns of the same hellos when they open the stream: TLS 1.3, and 1.2 with its certificate."""
    tmp = tmp_path_factory.mktemp("start")
    rows = [_columns(tmp, tag, [(True, HELLO), (False, flight)], 443) for tag, flight in (("v13", FLIGHT13), ("v12", FLIGHT12))]
    assert [row["app"] for row in rows] == ["tls", "tls"] and all(row["ja3"] and row["ja3s"] for row in rows)
    assert rows[0]["tlsv"] == 0x0304 and rows[1]["tlsv"] == 0x0303 and rows[1]["own"] and rows[1]["ja4x"]
    return [_tls(row) for row in rows]


@pytest.mark.parametrize("app, dport, opening", OPENINGS, ids=[case[0] for case in OPENINGS])
def test_hellos_after_an_opening_fill_the_tls_columns(tmp_path, from_the_start, app, dport, opening):
    row = _columns(tmp_path, "v13", opening + [(True, HELLO), (False, FLIGHT13)], dport)
    assert row["app"] == app and _tls(row) == from_the_start[0]
    row = _columns(tmp_path, "v12", opening + [(True, HELLO), (False, FLIGHT12)], dport)
    assert row["app"] == app and _tls(row) == from_the_start[1]


def test_hellos_cut_into_segments_are_put_together(tmp_path, from_the_start):
    said = SMTP + [(True, HELLO[:90]), (True, HELLO[90:]), (False, FLIGHT12[:70]), (False, FLIGHT12[70:300]),
                   (False, FLIGHT12[300:])]
    row = _columns(tmp_path, "cut", said, 25)
    assert row["app"] == "smtp" and _tls(row) == from_the_start[1]


@pytest.mark.parametrize("before, read", [(39, True), (40, False)])
def test_the_hello_is_looked_for_in_the_first_forty_payload_packets(tmp_path, before, read):
    chatter = [(False, b"250 ok\r\n") if i % 2 else (True, b"NOOP\r\n") for i in range(before - len(SMTP))]
    row = _columns(tmp_path, "late", SMTP + chatter + [(True, HELLO), (False, FLIGHT13)], 25)
    assert row["app"] == "smtp" and bool(row["ja3"]) is read and row["name"] == ("inner.example" if read else "")


def test_only_the_first_hello_of_each_side_counts(tmp_path, from_the_start):
    other = synth.tls_client_hello("second.example", profile=synth.PROFILES[2])
    said = SMTP + [(True, HELLO), (False, FLIGHT13), (True, other), (False, synth.tls_server_flight(cipher=0x1302))]
    row = _columns(tmp_path, "twice", said, 25)
    assert row["app"] == "smtp" and _tls(row) == from_the_start[0]


@pytest.mark.parametrize("tag, dport, opening", [
    ("telnet", 23, [(False, b"\xff\xfd\x18\xff\xfd\x20"), (True, b"\xff\xfb\x18\xff\xfb\x1f")]),
    ("http", 80, [(True, synth.http_request("plain.example")), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]),
])
def test_other_protocols_are_not_searched(tmp_path, tag, dport, opening):
    row = _columns(tmp_path, tag, opening + [(True, HELLO), (False, FLIGHT13)], dport)
    assert row["app"] == tag and not (row["ja3"] or row["ja3s"] or row["tlsv"])
