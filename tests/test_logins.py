"""Logins without a clear-text password: digests, challenge and response, tokens; which ones the server refused."""

import base64
import io
import json
import struct
import wave

from py_func import extract
from tests.synth import CaptureWriter, eth, ip4, ipv4, udp
from tests.test_extract import Conn, by_kind, got, opened


def shown(items):
    return [(i["text"], i["info"]) for i in by_kind(items, "login")]


def capture(tmp_path, port, turns, server="203.0.113.9"):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", server, 40000, port)
    for side, data in turns:
        c.say(side, data)
    c.close()
    w.close()
    return opened(tmp_path / "c.pcap", tmp_path)


DIGEST = ('Digest username="alice", realm="corpus", nonce="a7c4", uri="/d/x.txt", algorithm=MD5, '
          'response="3048d792", qop=auth, nc=00000001, cnonce="fWVf"')


def test_http_digest_and_bearer(tmp_path):
    claims = base64.urlsafe_b64encode(json.dumps({"sub": "42", "email": "pat@example.test"}).encode()).rstrip(b"=")
    jwt = b"eyJhbGciOiJIUzI1NiJ9." + claims + b".c2ln"
    s, reader = capture(tmp_path, 80, [
        (0, b"GET /d/x.txt HTTP/1.1\r\nHost: h\r\nAuthorization: " + DIGEST.encode() + b"\r\n\r\n"),
        (1, b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"),
        (0, b"GET /d/x.txt HTTP/1.1\r\nHost: h\r\nAuthorization: " + DIGEST.replace("3048", "9999").encode() + b"\r\n\r\n"),
        (1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        (0, b"GET /api HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer " + jwt + b"\r\n\r\n"),
        (1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
    items, _ = got(s, reader, 80)
    assert shown(items) == [("alice / digest response", "HTTP Digest h refused"), ("alice / digest response", "HTTP Digest h"),
                            ("pat@example.test / bearer token", "HTTP Bearer h")]
    first = dict(by_kind(items, "login")[0]["fields"])
    assert (first["nonce"], first["response"], first["cnonce"], first["method"]) == ("a7c4", "3048d792", "fWVf", "GET")
    assert dict(by_kind(items, "login")[2]["fields"])["token"] == jwt.decode()


def _ntlm2(challenge):
    return b"NTLMSSP\x00" + struct.pack("<I", 2) + bytes(8) + struct.pack("<I", 1) + challenge + bytes(16)


def _ntlm3(domain, user, host, nt):
    parts = [bytes(24), nt, domain.encode("utf-16-le"), user.encode("utf-16-le"), host.encode("utf-16-le")]
    off, fields = 64, b""
    for p in parts:
        fields += struct.pack("<HHI", len(p), len(p), off)
        off += len(p)
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + bytes(8) + struct.pack("<I", 1) + b"".join(parts)


def test_http_ntlmv2(tmp_path):
    nt = bytes(range(16)) + b"\x01\x01" + bytes(30)
    hello = base64.b64encode(b"NTLMSSP\x00\x01\x00\x00\x00" + bytes(32))
    s, reader = capture(tmp_path, 80, [
        (0, b"GET / HTTP/1.1\r\nHost: h\r\nAuthorization: NTLM " + hello + b"\r\n\r\n"),
        (1, b"HTTP/1.1 401 x\r\nWWW-Authenticate: NTLM " + base64.b64encode(_ntlm2(b"\x11" * 8)) + b"\r\nContent-Length: 0\r\n\r\n"),
        (0, b"GET / HTTP/1.1\r\nHost: h\r\nAuthorization: NTLM " + base64.b64encode(_ntlm3("CORP", "axel", "LAPTOP7", nt)) + b"\r\n\r\n"),
        (1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
    items, _ = got(s, reader, 80)
    assert shown(items) == [("CORP\\axel / NTLMv2 response", "NTLM from LAPTOP7")]
    assert dict(by_kind(items, "login")[0]["fields"])["hash"] == "axel::CORP:%s:%s:%s" % ("11" * 8, nt[:16].hex(), nt[16:].hex())


def test_pop3_apop_cram_refused(tmp_path):
    cram = base64.b64encode(b"alice 8b6d52f0")
    s, reader = capture(tmp_path, 110, [
        (1, b"+OK ready <52076.17@mail.test>\r\n"),
        (0, b"APOP alice 7b4524aa\r\n"), (1, b"+OK\r\n"),
        (0, b"AUTH CRAM-MD5\r\n"), (1, b"+ " + base64.b64encode(b"<52077.17@mail.test>") + b"\r\n"),
        (0, cram + b"\r\n"), (1, b"+OK\r\n"),
        (0, b"USER bob\r\n"), (1, b"+OK\r\n"),
        (0, b"PASS nope\r\n"), (1, b"-ERR no\r\n")], server="203.0.113.20")
    items, _ = got(s, reader, 110)
    where = "POP3 203.0.113.20"
    assert shown(items) == [("alice / APOP digest", where), ("alice / CRAM-MD5 digest", where), ("bob / nope", where + " refused")]
    assert [dict(i["fields"])["challenge"] for i in by_kind(items, "login")[:2]] == ["<52076.17@mail.test>", "<52077.17@mail.test>"]
    assert dict(by_kind(items, "login")[1]["fields"])["digest"] == "8b6d52f0"


def test_smtp_xoauth2(tmp_path):
    said = base64.b64encode(b"user=grace@example.test\x01auth=Bearer ya29.tok\x01\x01")
    s, reader = capture(tmp_path, 587, [
        (1, b"220 mx\r\n"), (0, b"EHLO me\r\n"), (1, b"250 AUTH XOAUTH2\r\n"),
        (0, b"AUTH XOAUTH2 " + said + b"\r\n"), (1, b"235 ok\r\n")], server="203.0.113.20")
    items, _ = got(s, reader, 587)
    assert shown(items) == [("grace@example.test / XOAUTH2 token", "SMTP 203.0.113.20")]
    assert dict(by_kind(items, "login")[0]["fields"])["token"] == "ya29.tok"


def _pg(kind, body):
    return kind + struct.pack("!I", len(body) + 4) + body


def _pg_start(user):
    body = b"\x00\x03\x00\x00user\x00" + user + b"\x00database\x00sales\x00\x00"
    return struct.pack("!I", len(body) + 4) + body


def test_postgres_password_md5_and_queries(tmp_path):
    s, reader = capture(tmp_path, 5432, [
        (0, _pg_start(b"report")), (1, _pg(b"R", struct.pack("!I", 3))),
        (0, _pg(b"p", b"pg-R3port\x00")), (1, _pg(b"R", struct.pack("!I", 0)) + _pg(b"Z", b"I")),
        (0, _pg(b"Q", b"SELECT usename FROM pg_user;\x00")), (1, _pg(b"Z", b"I"))], server="203.0.113.30")
    items, _ = got(s, reader, 5432)
    assert shown(items) == [("report / pg-R3port", "PostgreSQL 203.0.113.30")]
    assert [(i["text"], i["info"]) for i in by_kind(items, "sql")][1:] == [("SELECT usename FROM pg_user;", "query")]


def test_postgres_md5_refused(tmp_path):
    s, reader = capture(tmp_path, 5432, [
        (0, _pg_start(b"postgres")), (1, _pg(b"R", struct.pack("!I", 5) + b"\xde\xad\xbe\xef")),
        (0, _pg(b"p", b"md5" + b"a" * 32 + b"\x00")), (1, _pg(b"E", b"SFATAL\x00\x00"))], server="203.0.113.30")
    items, _ = got(s, reader, 5432)
    assert shown(items) == [("postgres / MD5 hash", "PostgreSQL 203.0.113.30 refused")]
    assert dict(by_kind(items, "login")[0]["fields"])["salt"] == "deadbeef"


def _der(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else b"\x81" + bytes([n])) + body


def _name(*parts):
    return _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + _der(0xA1, _der(0x30, b"".join(_der(0x1B, p) for p in parts))))


def _tgs_req(service, etypes):
    body = (_der(0xA2, _der(0x1B, b"CORP.EXAMPLE")) + _der(0xA3, _name(*service)) +
            _der(0xA8, _der(0x30, b"".join(_der(0x02, struct.pack("!b", e)) for e in etypes))))
    return _der(0x6C, _der(0x30, _der(0xA1, _der(0x02, b"\x05")) + _der(0xA4, _der(0x30, body))))


def _tgs_rep(user, etype):
    ticket = _der(0x61, _der(0x30, _der(0xA3, _der(0x30, _der(0xA0, _der(0x02, bytes([etype]))) + _der(0xA2, _der(0x04, b"x"))))))
    return _der(0x6D, _der(0x30, _der(0xA3, _der(0x1B, b"CORP.EXAMPLE")) + _der(0xA4, _name(user)) + _der(0xA5, ticket)))


def test_kerberos_etypes(tmp_path):
    ask, answer = _tgs_req([b"MSSQLSvc", b"db01"], [23]), _tgs_rep(b"anna", 23)
    s, reader = capture(tmp_path, 88, [(0, struct.pack("!I", len(ask)) + ask), (1, struct.pack("!I", len(answer)) + answer)],
                        server="10.0.0.10")
    items, _ = got(s, reader, 88)
    krb = by_kind(items, "krb")
    assert [(i["text"], i["info"]) for i in krb] == [("MSSQLSvc/db01", "TGS-REQ MSSQLSvc/db01 RC4 only"), ("anna@CORP.EXAMPLE", "TGS-REP")]
    assert dict(krb[0]["fields"])["etypes"] == "23 rc4" and dict(krb[1]["fields"])["ticket etype"] == "23 rc4"


def test_rtsp_requests_logins_and_audio(tmp_path):
    cred = b"Authorization: Basic " + base64.b64encode(b"viewer:cam-V1ewer") + b"\r\n"
    body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.9\r\nc=IN IP4 0.0.0.0\r\nm=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "10.0.0.9", 40000, 554)
    url = b"rtsp://10.0.0.9:554/cam2"
    c.c2s(b"DESCRIBE " + url + b" RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic " + base64.b64encode(b"viewer:12345") + b"\r\n\r\n")
    c.s2c(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n")
    c.c2s(b"DESCRIBE " + url + b" RTSP/1.0\r\nCSeq: 2\r\n" + cred + b"\r\n")
    c.s2c(b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    c.c2s(b"SETUP " + url + b"/track1 RTSP/1.0\r\nCSeq: 3\r\n" + cred + b"Transport: RTP/AVP;unicast;client_port=6000-6001\r\n\r\n")
    c.s2c(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nTransport: RTP/AVP;unicast;client_port=6000-6001;server_port=7000-7001\r\n"
          b"Session: 5EED\r\n\r\n")
    c.c2s(b"PLAY " + url + b" RTSP/1.0\r\nCSeq: 4\r\nSession: 5EED\r\n" + cred + b"\r\n")
    c.s2c(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\n\r\n")
    for k in range(20):
        rtp = struct.pack("!BBHII", 0x80, 0, 1000 + k, 160 * k, 0xC0FFEE) + bytes([0x7F]) * 160
        w.write(c.t + 0.02 * k, eth(ipv4(ip4("10.0.0.9"), ip4("10.0.0.5"), 17, udp(7000, 6000, rtp))))
    c.t += 1
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 554)
    assert [(i["text"], i["info"]) for i in by_kind(items, "rtsp")] == [
        ("DESCRIBE rtsp://10.0.0.9:554/cam2", "401 Unauthorized"), ("DESCRIBE rtsp://10.0.0.9:554/cam2", "200 OK"),
        ("SETUP rtsp://10.0.0.9:554/cam2/track1", "200 OK"), ("PLAY rtsp://10.0.0.9:554/cam2", "200 OK")]
    assert dict(by_kind(items, "rtsp")[0]["fields"])["media"] == "audio 0.0.0.0:0 PCMU"
    assert shown(items) == [("viewer / 12345", "RTSP Basic 10.0.0.9:554 refused"), ("viewer / cam-V1ewer", "RTSP Basic 10.0.0.9:554")]
    audio = by_kind(items, "audio")
    assert len(audio) == 1 and audio[0]["name"].endswith(".wav")
    sound = wave.open(io.BytesIO(extract.payload(s, reader, audio[0])))
    assert (sound.getnchannels(), sound.getnframes()) == (1, 3200)
