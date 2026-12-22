"""The facts of a stream in fact.u8, each with cases that set it and near misses that do not, in both engines."""

import os
import random
import struct

import pytest

from py_func import detect
from py_func.proto import APPS
from py_func.store import Store
from tests import synth
from tests.synth import _der
from tests.test_engines import A, B, CORE, Talk, same

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")

EXE, MISFIT, CERTNAME, EXPIRED, NXDOMAIN, ROAST, DENIED = 1, 2, 4, 8, 16, 32, 64
START = 1700000000.0
PE = b"MZ" + bytes(58) + struct.pack("<I", 128) + bytes(64) + b"PE\0\0" + bytes(200)
DOS = b"MZ" + bytes(58) + struct.pack("<I", 128) + bytes(300)
FILLER = b"MZ this text only pretends " * 9
GET = b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"


def _talk(tmp_path, said, dport, proto=6, start=START):
    """One conversation of (to the server, bytes) in turn -> the facts, the name and the protocol of its stream."""
    talk = Talk(str(tmp_path / "t.pcap"), dport=dport, proto=proto)
    t = start
    seq = {True: 1, False: 1}
    if proto == 6:
        talk.tcp(t, True, 0x02, syn=synth._SYN_WIN11)
        talk.tcp(t + 0.001, False, 0x12, syn=synth._SYN_LINUX)
    for to_server, data in said:
        t += 0.01
        if proto == 6:
            talk.tcp(t, to_server, 0x18, data, seq=seq[to_server])
            seq[to_server] += len(data)
        else:
            talk.udp(t, to_server, data)
    flows = talk.check(tmp_path)
    assert len(flows) == 1
    st = Store(str(tmp_path / "x-py"))
    return st.fact[0], st.strings[st.name[0]], APPS[st.app[0]]


def _facts(tmp_path, said, dport, proto=6, start=START):
    return _talk(tmp_path, said, dport, proto, start)[0]


def _ids(cases):
    return [case[0] for case in cases]


def _answer(kind, body, *more, status="200 OK", eol="\r\n"):
    lines = ["HTTP/1.1 " + status, "Server: x"] + (["Content-Type: " + kind] if kind else []) + list(more)
    return (eol.join(lines) + eol * 2).encode() + body


TEXT, OCTETS = "text/plain; charset=utf-8", "application/octet-stream"
JAVA = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(40)
FAT = b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + bytes(40)
BODIES = [
    ("pe", "application/zip", PE, EXE),
    ("pe-no-type", None, PE, EXE),
    ("pe-as-text", TEXT, PE, EXE | MISFIT),
    ("pe-as-image", "Image/PNG", PE, EXE | MISFIT),
    ("mz-as-text", TEXT, FILLER, MISFIT),
    ("mz-as-program", "application/x-msdownload", FILLER, EXE),
    ("mz-as-octets", OCTETS, FILLER, EXE),
    ("mz-other-type", "application/json", FILLER, 0),
    ("mz-no-pe", "application/zip", DOS, 0),
    ("mz-short", "application/zip", b"MZ", 0),
    ("elf", OCTETS, b"\x7fELF" + bytes(60), EXE),
    ("elf-as-audio", "audio/mpeg", b"\x7fELF" + bytes(60), EXE | MISFIT),
    ("macho-32", OCTETS, b"\xfe\xed\xfa\xce" + bytes(30), EXE),
    ("macho-64", OCTETS, b"\xfe\xed\xfa\xcf" + bytes(30), EXE),
    ("macho-32-le", OCTETS, b"\xce\xfa\xed\xfe" + bytes(30), EXE),
    ("macho-64-le", OCTETS, b"\xcf\xfa\xed\xfe" + bytes(30), EXE),
    ("macho-fat", OCTETS, FAT, EXE),
    ("java", OCTETS, JAVA, 0),
    ("script", OCTETS, b"#!/bin/sh\nid\n", EXE),
    ("script-spaced", OCTETS, b"#! /usr/bin/env python3\n", EXE),
    ("script-as-text", TEXT, b"#!/bin/sh\nid\n", EXE),
    ("amr", "audio/amr", b"#!AMR\n" + bytes(30), 0),
    ("zip-as-text", "text/html", b"PK\x03\x04" + bytes(30), MISFIT),
    ("7z-as-video", "video/mp4", b"7z\xbc\xaf\x27\x1c" + bytes(30), MISFIT),
    ("rar-as-image", "image/gif", b"Rar!\x1a\x07\x00" + bytes(30), MISFIT),
    ("cab-as-text", TEXT, b"MSCF\0\0\0\0" + bytes(30), MISFIT),
    ("gzip-as-text", TEXT, b"\x1f\x8b\x08" + bytes(30), MISFIT),
    ("zip-as-zip", "application/zip", b"PK\x03\x04" + bytes(30), 0),
    ("gzip-as-gzip", "application/gzip", b"\x1f\x8b\x08" + bytes(30), 0),
    ("text", TEXT, b"hello MZ PK\x03\x04", 0),
    ("png", "image/png", b"\x89PNG\r\n\x1a\n" + bytes(30), 0),
]


@pytest.mark.parametrize("tag, kind, body, want", BODIES, ids=_ids(BODIES))
def test_body_of_an_answer(tmp_path, tag, kind, body, want):
    assert _facts(tmp_path, [(True, GET), (False, _answer(kind, body))], 80) == want


WAYS = [
    ("encoded", [_answer(TEXT, b"\x1f\x8b\x08" + bytes(30), "Content-Encoding: gzip")], 0),
    ("identity", [_answer(TEXT, b"\x1f\x8b\x08" + bytes(30), "Content-Encoding: identity")], MISFIT),
    ("encoded-next", [_answer(TEXT, b"", "Content-Encoding: gzip"), b"\x1f\x8b\x08" + bytes(30)], 0),
    ("next-segment", [_answer(OCTETS, b""), PE], EXE),
    ("second-next-segment", [_answer(OCTETS, b""), b"plain", PE], 0),
    ("middle", [_answer(OCTETS, b"x" * 20), PE], 0),
    ("chunked", [_answer(TEXT, b"1a4\r\n" + PE, "Transfer-Encoding: chunked")], EXE | MISFIT),
    ("chunked-next", [_answer(TEXT, b"", "Transfer-Encoding: chunked"), b"1a4\r\n", PE], EXE | MISFIT),
    ("chunk-size-only-if-chunked", [_answer(OCTETS, b"1a4\r\n" + PE)], 0),
    ("bare-lf", [_answer(OCTETS, PE, eol="\n")], EXE),
    ("not-modified", [_answer(OCTETS, b"", status="304 Not Modified"), PE], 0),
    ("continue", [b"HTTP/1.1 100 Continue\r\n\r\n", _answer(OCTETS, PE)], EXE),
    ("head-goes-on", [b"HTTP/1.1 200 OK\r\nServer: x\r\n", b"Content-Type: text/plain\r\n\r\n" + PE], 0),
]


@pytest.mark.parametrize("tag, parts, want", WAYS, ids=_ids(WAYS))
def test_way_an_answer_is_sent(tmp_path, tag, parts, want):
    assert _facts(tmp_path, [(True, GET)] + [(False, part) for part in parts], 80) == want


def test_an_uploaded_program_is_not_an_answer(tmp_path):
    post = b"POST /up HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/octet-stream\r\n\r\n" + PE
    assert _facts(tmp_path, [(True, post), (False, _answer(TEXT, b"ok"))], 80) == 0


def _smb2(command, body, status=0, reply=False, ahead=0):
    return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 1, status, command, 1, int(reply), ahead, 5, 0, 1, 9, b"") + body


def _smb2_write(data, offset=0):
    return _smb2(9, struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), offset, b"\x07" * 16, 0, 0, 0, 0, 0) + data)


def _smb1(command, words, data=b"", status=0, reply=False):
    head = b"\xffSMB" + bytes([command]) + struct.pack("<IBH", status, 0x80 if reply else 0, 0xC801) + bytes(20)
    return head + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data


def _write_andx(data, offset=0, high=None):
    words = struct.pack("<BBHHIIHHHHH", 0xFF, 0, 0, 1, offset, 0, 0, 0, 0, len(data), 32 + 1 + (24 if high is None else 28) + 2)
    return _smb1(0x2F, words + (b"" if high is None else struct.pack("<I", high)), data)


def _write1(data, offset=0):
    return _smb1(0x0B, struct.pack("<HHIH", 1, len(data), offset, 0), b"\x01" + struct.pack("<H", len(data)) + data)


def _nbss(message):
    return struct.pack("!I", len(message)) + message


CREATE = _smb2(5, bytes(56), ahead=120)
SMB = [
    ("smb2", True, _smb2_write(FILLER), EXE),
    ("smb2-later-part", True, _smb2_write(FILLER, 65536), 0),
    ("smb2-other-data", True, _smb2_write(b"ZM" + FILLER), 0),
    ("smb2-compound", True, CREATE + _smb2_write(PE), EXE),
    ("smb2-read-answer", False, _smb2(8, bytes(16) + PE, reply=True), 0),
    ("smb2-cut", True, _smb2_write(b""), 0),
    ("smb1-andx", True, _write_andx(PE), EXE),
    ("smb1-andx-64", True, _write_andx(PE, high=0), EXE),
    ("smb1-andx-far", True, _write_andx(PE, high=1), 0),
    ("smb1-andx-later", True, _write_andx(PE, 4096), 0),
    ("smb1-write", True, _write1(PE), EXE),
    ("smb1-write-later", True, _write1(PE, 9), 0),
    ("smb2-refused", False, _smb2(1, bytes(9), 0xC000006D, True), DENIED),
    ("smb2-more-wanted", False, _smb2(1, bytes(9), 0xC0000016, True), 0),
    ("smb2-other-command", False, _smb2(3, bytes(9), 0xC000006D, True), 0),
    ("smb2-request", True, _smb2(1, bytes(9), 0xC000006D), 0),
    ("smb1-refused", False, _smb1(0x73, b"", status=0xC000006D, reply=True), DENIED),
    ("smb1-more-wanted", False, _smb1(0x73, b"", status=0xC0000016, reply=True), 0),
]


@pytest.mark.parametrize("tag, to_server, message, want", SMB, ids=_ids(SMB))
def test_smb(tmp_path, tag, to_server, message, want):
    said = [(True, _nbss(_smb2(0, bytes(36)))), (False, _nbss(_smb2(0, bytes(64), reply=True))), (to_server, _nbss(message))]
    assert _talk(tmp_path, said, 445) == (want, "", "smb")


def _oid(text):
    return _der(0x06, bytes.fromhex(text))


def _cert(cn="other.example", alt=(), start=b"230101000000Z", stop=b"250101000000Z", kinds=(0x17, 0x17)):
    sig = _der(0x30, _oid("2a864886f70d01010b") + b"\x05\x00")
    subject = _der(0x30, _der(0x31, _der(0x30, _oid("550403") + _der(0x0C, cn.encode()))) if cn else b"")
    listed = _der(0x30, b"".join(_der(tag, name) for tag, name in alt))
    exts = _der(0xA3, _der(0x30, _der(0x30, _oid("551d11") + _der(0x01, b"\xff") + _der(0x04, listed)))) if alt else b""
    tbs = _der(0x30, _der(0xA0, b"\x02\x01\x02") + _der(0x02, b"\x01") + sig + synth._name([("550403", "CA")])
               + _der(0x30, _der(kinds[0], start) + _der(kinds[1], stop)) + subject
               + _der(0x30, sig + _der(0x03, bytes(140))) + exts)
    return _der(0x30, tbs + sig + _der(0x03, bytes(257)))


def _dns_names(*names):
    return [(0x82, name) for name in names]


NAMES = [
    ("alt", "www.a.example", _cert(alt=_dns_names(b"b.example", b"WWW.A.example")), 0),
    ("alt-over-common", "www.a.example", _cert("www.a.example", _dns_names(b"b.example")), CERTNAME),
    ("wildcard", "www.a.example", _cert(alt=_dns_names(b"*.a.example")), 0),
    ("wildcard-parent", "a.example", _cert(alt=_dns_names(b"*.a.example")), CERTNAME),
    ("wildcard-deeper", "x.www.a.example", _cert(alt=_dns_names(b"*.a.example")), CERTNAME),
    ("wildcard-inside", "www.a.example", _cert(alt=_dns_names(b"www.*.example")), CERTNAME),
    ("wildcard-part", "www.a.example", _cert(alt=_dns_names(b"w*.a.example")), CERTNAME),
    ("common", "www.a.example", _cert("www.a.example"), 0),
    ("common-wildcard", "www.a.example", _cert("*.a.example"), 0),
    ("common-other", "www.a.example", _cert(), CERTNAME),
    ("only-addresses", "www.a.example", _cert("www.a.example", [(0x87, b"\x0a\0\0\1")]), 0),
    ("nameless", "www.a.example", _cert(""), CERTNAME),
    ("no-sni", "", _cert(), 0),
    ("address-as-sni", "10.0.0.1", _cert(), 0),
]


def _tls(host, cert, tls13=False):
    hello = synth.tls_client_hello(host or "x.example")
    if not host:
        hello = hello.replace(b"\x00\x00" + struct.pack("!HHBH", 14, 12, 0, 9) + b"x.example",
                              b"\xfa\xfa" + struct.pack("!HHBH", 14, 12, 0, 9) + b"x.example")
    return [(True, hello), (False, synth.tls_server_flight(tls13, 0xC02F, cert=cert))]


@pytest.mark.parametrize("tag, host, cert, want", NAMES, ids=_ids(NAMES))
def test_certificate_names(tmp_path, tag, host, cert, want):
    facts, name, app = _talk(tmp_path, _tls(host, cert), 443)
    assert (facts, name, app) == (want, host, "tls")


LONG = (0x18, 0x18)
TIMES = [
    ("inside", {}, 0),
    ("over", {"stop": b"231114221319Z"}, EXPIRED),
    ("last-second", {"stop": b"231114221321Z"}, 0),
    ("not-yet", {"start": b"231114221321Z"}, EXPIRED),
    ("long-form", {"start": b"20200229000000Z", "stop": b"20230101000000Z", "kinds": LONG}, EXPIRED),
    ("for-ever", {"start": b"00000101000000Z", "stop": b"99991231235959Z", "kinds": LONG}, 0),
    ("last-century", {"start": b"500101000000Z", "stop": b"491231235959Z"}, 0),
    ("no-seconds", {"stop": b"2311142213Z"}, EXPIRED),
    ("unreadable", {"stop": b"221399000000Z"}, 0),
    ("with-offset", {"stop": b"220101000000+0000"}, 0),
]


@pytest.mark.parametrize("tag, dates, want", TIMES, ids=_ids(TIMES))
def test_certificate_validity(tmp_path, tag, dates, want):
    assert _facts(tmp_path, _tls("a.example", _cert("a.example", **dates)), 443) == want


def test_certificate_without_a_verdict(tmp_path):
    assert _facts(tmp_path, _tls("a.example", _cert(stop=b"230201000000Z"), tls13=True), 443) == 0


def test_a_clock_that_was_never_set_expires_nothing(tmp_path):
    assert _facts(tmp_path, _tls("a.example", _cert("a.example")), 443, start=1000.0) == 0


BLOCKED6 = ".".join("0123456789abcdef" * 2)
FAILED = [
    ("name", "qzkfw.example", 3, NXDOMAIN),
    ("found", "qzkfw.example", 0, 0),
    ("server-failed", "qzkfw.example", 2, 0),
    ("one-label", "wpad", 3, 0),
    ("reverse-4", "1.0.0.10.in-addr.arpa", 3, 0),
    ("reverse-6", "1.0.0.0.ip6.arpa", 3, 0),
    ("block-list", "4.3.2.1.zen.example", 3, 0),
    ("block-list-6", BLOCKED6 + ".zen.example", 3, 0),
    ("nearly-block-list", "x4.3.2.1.zen.example", 3, NXDOMAIN),
]


@pytest.mark.parametrize("proto", (6, 17))
@pytest.mark.parametrize("tag, name, rcode, want", FAILED, ids=_ids(FAILED))
def test_failed_names(tmp_path, tag, name, rcode, want, proto):
    asked, told = synth.dns_query(name), synth.dns_response(name, [], rcode=rcode)
    if proto == 6:
        asked, told = (struct.pack("!H", len(m)) + m for m in (asked, told))
    assert _talk(tmp_path, [(True, asked), (False, told)], 53, proto) == (want, name, "dns")


def test_a_failed_multicast_name_is_not_marked(tmp_path):
    assert _facts(tmp_path, [(True, synth.dns_response("host.example", [], rcode=3))], 5355, 17) == 0


def _number(value):
    return _der(0x02, bytes([value]))


def _tgs(etypes=(23,), service=("MSSQLSvc", "db.example:1433"), padding=40, outer=0x6C):
    body = _der(0xA0, _der(0x03, bytes(5))) + _der(0xA2, _der(0x1B, b"A.EXAMPLE"))
    if service:
        body += _der(0xA3, _der(0x30, _der(0xA0, _number(2)) + _der(0xA1, _der(0x30, b"".join(
            _der(0x1B, part.encode()) for part in service)))))
    body += _der(0xA5, _der(0x18, b"20370913024805Z")) + _der(0xA7, _number(9)) \
        + _der(0xA8, _der(0x30, b"".join(_number(kind) for kind in etypes)))
    return _der(outer, _der(0x30, _der(0xA1, _number(5)) + _der(0xA2, _number(12))
                            + _der(0xA3, _der(0x30, bytes(padding))) + _der(0xA4, _der(0x30, body))))


def _krb_error(code):
    return _der(0x7E, _der(0x30, _der(0xA0, _number(5)) + _der(0xA1, _number(30)) + _der(0xA4, _der(0x18, b"20231114221320Z"))
                           + _der(0xA5, _number(1)) + _der(0xA6, _number(code)) + _der(0xA9, _der(0x1B, b"A.EXAMPLE"))))


SPN = "MSSQLSvc/db.example:1433"
KERBEROS = [
    ("rc4-alone", _tgs(), ROAST, SPN),
    ("rc4-and-des", _tgs((23, 3, 1)), ROAST, SPN),
    ("rc4-and-aes", _tgs((18, 17, 23)), 0, ""),
    ("rc4-and-aes-sha2", _tgs((23, 20)), 0, ""),
    ("aes", _tgs((18,)), 0, ""),
    ("krbtgt", _tgs(service=("krbtgt", "B.EXAMPLE")), 0, ""),
    ("no-service", _tgs(service=()), 0, ""),
    ("first-ticket", _tgs(outer=0x6A), 0, ""),
    ("wrong-password", _krb_error(24), DENIED, ""),
    ("password-wanted", _krb_error(25), 0, ""),
]


@pytest.mark.parametrize("proto", (6, 17))
@pytest.mark.parametrize("tag, message, want, name", KERBEROS, ids=_ids(KERBEROS))
def test_kerberos(tmp_path, tag, message, want, name, proto):
    said = [(message[0] != 0x7E, _nbss(message) if proto == 6 else message)]
    assert _talk(tmp_path, said, 88, proto) == (want, name, "kerberos")


@pytest.mark.parametrize("gap, want", ((0, ROAST), (7, 0)))
def test_a_ticket_request_in_pieces(tmp_path, gap, want):
    whole = _nbss(_tgs(padding=3000))
    talk = Talk(str(tmp_path / "t.pcap"), dport=88)
    talk.tcp(START, True, 0x02, syn=synth._SYN_WIN11)
    for i, at in enumerate((0, 1400, 0, 2800)):
        talk.tcp(START + 0.01 * i, True, 0x18, whole[at:at + 1400], seq=1 + at + (gap if at == 2800 else 0))
    talk.check(tmp_path)
    assert Store(str(tmp_path / "x-py")).fact[0] == want


def _asks(*headers):
    return (True, ("GET /a HTTP/1.1\r\nHost: a.example\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n").encode())


def _refuses(*headers, status="401 Unauthorized"):
    return (False, _answer(None, b"", *headers, status=status))


BASIC, NTLM = "Authorization: Basic YTpi", "Authorization: NTLM TlRMTVNTUAAD"
HTTP = [
    ("basic", [_asks(BASIC), _refuses('WWW-Authenticate: Basic realm="x"')], DENIED),
    ("proxy", [_asks("proxy-" + BASIC), _refuses(status="407 Denied")], DENIED),
    ("second-request", [_asks(), _refuses(), _asks(BASIC), _refuses()], DENIED),
    ("no-credentials", [_asks(), _refuses('WWW-Authenticate: Basic realm="x"')], 0),
    ("accepted", [_asks(BASIC), (False, _answer(TEXT, b"ok"))], 0),
    ("forbidden", [_asks(BASIC), _refuses(status="403 Forbidden")], 0),
    ("request-after-login", [_asks(BASIC), (False, _answer(TEXT, b"ok")), _asks(), _refuses()], 0),
    ("ntlm-challenge", [_asks(NTLM), _refuses("WWW-Authenticate: NTLM TlRMTVNTUAAC")], 0),
    ("negotiate-challenge", [_asks("Authorization: Negotiate YII="), _refuses("Server: y", "WWW-Authenticate: Negotiate oYI=")], 0),
    ("ntlm-refused", [_asks(NTLM), _refuses("WWW-Authenticate: Negotiate", "WWW-Authenticate: NTLM")], DENIED),
    ("digest-stale", [_asks("Authorization: Digest a=b"), _refuses("WWW-Authenticate: Digest nonce=a, stale=TRUE")], 0),
    ("digest-refused", [_asks("Authorization: Digest a=b"), _refuses("WWW-Authenticate: Digest nonce=a, stale=false")], DENIED),
    ("after-continue", [_asks(BASIC), (False, b"HTTP/1.1 100 Continue\r\n\r\n"), _refuses()], DENIED),
    ("later-head-in-two", [_asks(), (False, _answer(TEXT, b"ok")), (True, b"GET /b HTTP/1.1\r\nHost: a.example\r\n"),
                           (True, b"Cookie: a\r\nAuthorization: Bearer x\r\n\r\n"), _refuses()], DENIED),
]


@pytest.mark.parametrize("tag, said, want", HTTP, ids=_ids(HTTP))
def test_http_login_refused(tmp_path, tag, said, want):
    assert _facts(tmp_path, said, 80) == want


def _lines(text):
    """'C: ' and 'S: ' lines -> the segments of a conversation."""
    return [(line.startswith("C"), line[3:].encode() + b"\r\n") for line in text.split("|")]


MAIL = [
    ("ftp", 21, "S: 220 FTP ready|C: USER a|S: 331 more|C: PASS b|S: 530 Login incorrect.", DENIED),
    ("ftp-user", 21, "S: 220 FTP ready|C: user a|S: 530-No such user", DENIED),
    ("ftp-accepted", 21, "S: 220 FTP ready|C: USER a|S: 331 more|C: PASS b|S: 230 in|C: SITE x|S: 530 no", 0),
    ("ftp-before-login", 21, "S: 220 FTP ready|C: PWD|S: 530 Please log in", 0),
    ("ftp-between", 21, "S: 220 FTP ready|C: USER a|S: 331 more|C: PWD|S: 530 Please log in", 0),
    ("pop3", 110, "S: +OK ready|C: USER a|S: +OK|C: PASS b|S: -ERR no", DENIED),
    ("pop3-auth", 110, "S: +OK ready|C: AUTH PLAIN|S: + |C: YTpi|S: -ERR [AUTH] no", DENIED),
    ("pop3-in-use", 110, "S: +OK ready|C: USER a|S: +OK|C: PASS b|S: -ERR [IN-USE] busy", 0),
    ("pop3-accepted", 110, "S: +OK ready|C: USER a|S: +OK|C: PASS b|S: +OK in|C: RETR 9|S: -ERR none", 0),
    ("pop3-user", 110, "S: +OK ready|C: USER a|S: -ERR no", 0),
    ("imap", 143, "S: * OK ready|C: a1 LOGIN a b|S: a1 NO [AUTHENTICATIONFAILED] no", DENIED),
    ("imap-auth", 143, "S: * OK ready|C: a1 authenticate PLAIN|S: + |C: YTpi|S: * CAPABILITY X\r\na1 NO no", DENIED),
    ("imap-accepted", 143, "S: * OK ready|C: a1 LOGIN a b|S: a1 OK in|C: a2 SELECT x|S: a2 NO none", 0),
    ("imap-malformed", 143, "S: * OK ready|C: a1 LOGIN a|S: a1 BAD what|C: a2 SELECT x|S: a2 NO none", 0),
    ("smtp", 25, "S: 220 smtp ready|C: EHLO a|S: 250 ok|C: AUTH PLAIN YTpi|S: 535 5.7.8 no", DENIED),
    ("smtp-accepted", 25, "S: 220 smtp ready|C: EHLO a|S: 250 ok|C: AUTH PLAIN YTpi|S: 235 in", 0),
    ("smtp-other", 25, "S: 220 smtp ready|C: EHLO a|S: 250 ok|C: MAIL FROM:<a>|S: 530 log in first", 0),
    ("smtp-number", 25, "S: 220 smtp ready|C: EHLO a|S: 250 ok|C: DATA|S: 354 go|C: 5350 boxes", 0),
]


@pytest.mark.parametrize("tag, port, text, want", MAIL, ids=_ids(MAIL))
def test_mail_and_ftp_login_refused(tmp_path, tag, port, text, want):
    assert _facts(tmp_path, _lines(text), port) == want


def _dcerpc4(order=0x10, length=20, kind=0, auth=0, body=20, version=4):
    size = struct.pack("<H" if order else ">H", length)
    return bytes([version, kind, 0x28, 0, order, 0, 0, 0]) + bytes(50) + bytes(16) + size + bytes([0, 0, auth, 0]) + bytes(body)


def _bind(order=0x10, kind=11, size=72):
    return bytes([5, 0, kind, 3, order, 0, 0, 0]) + struct.pack("<H" if order else ">H", size) + bytes(62)


RPC = [
    ("udp", 17, _dcerpc4(), "dcerpc"),
    ("udp-like-wireguard", 17, _dcerpc4(length=16, body=16).replace(b"\x28", b"\x00", 1), "dcerpc"),
    ("udp-big-endian", 17, _dcerpc4(0), "dcerpc"),
    ("udp-answer", 17, _dcerpc4(kind=2), "dcerpc"),
    ("udp-signed", 17, _dcerpc4(auth=10, body=36), "dcerpc"),
    ("udp-length", 17, _dcerpc4(length=21), ""),
    ("udp-kind", 17, _dcerpc4(kind=11), ""),
    ("udp-version", 17, _dcerpc4(version=6), ""),
    ("tcp", 6, _bind(), "dcerpc"),
    ("tcp-big-endian", 6, _bind(0), "dcerpc"),
    ("tcp-big-endian-length", 6, _bind(0, size=0x4800), ""),
    ("tcp-kind", 6, _bind(0, kind=9), ""),
]


@pytest.mark.parametrize("tag, proto, data, want", RPC, ids=_ids(RPC))
def test_dcerpc_away_from_its_port(tmp_path, tag, proto, data, want):
    assert _talk(tmp_path, [(True, data)], 49155, proto) == (0, "", want)


def test_cut_and_changed_messages_are_read_alike(tmp_path):
    rnd = random.Random(11)
    kinds = [(445, 6, _nbss(message)) for _, _, message, _ in SMB] + [(88, 17, message) for _, message, _, _ in KERBEROS] \
        + [(80, 6, _answer(kind, body)) for _, kind, body, _ in BODIES] \
        + [(443, 6, synth.tls_server_flight(False, 0xC02F, cert=cert)) for _, _, cert, _ in NAMES] \
        + [(443, 6, synth.tls_server_flight(False, 0xC02F, cert=_cert(**dates))) for _, dates, _ in TIMES]
    path = str(tmp_path / "fuzz.pcap")
    w = synth.CaptureWriter(path)
    for n in range(3000):
        port, proto, data = kinds[n % len(kinds)]
        data = bytearray(data)
        for _ in range(rnd.randrange(4)):
            data[rnd.randrange(len(data))] = rnd.choice((0, 1, 0x30, 0x7F, 0x80, 0x84, 0xFF, rnd.randrange(256)))
        data = bytes(data[:rnd.randrange(3, len(data) + 1)] if n % 3 == 0 else data)[:1440]
        sport = 1024 + n
        if proto == 6:
            if port == 443:
                w.write(START, synth.eth(synth.ipv4(A, B, 6, synth.tcp(
                    sport, port, 0x18, synth.tls_client_hello("www.a.example")))))
            segment = synth.tcp(port, sport, 0x18, data)
        else:
            segment = synth.udp(port, sport, data)
        w.write(START, synth.eth(synth.ipv4(B, A, proto, segment)))
    w.close()
    same(path, tmp_path)
    seen = Store(str(tmp_path / "x-py")).fact
    assert all(any(fact & bit for fact in seen) for bit in (EXE, MISFIT, CERTNAME, EXPIRED, ROAST, DENIED))


def test_bits_are_the_ones_the_scan_writes():
    assert (detect.EXECUTABLE, detect.MISFIT, detect.CERTNAME, detect.EXPIRED, detect.NXDOMAIN, detect.ROAST,
            detect.DENIED) == (EXE, MISFIT, CERTNAME, EXPIRED, NXDOMAIN, ROAST, DENIED)
