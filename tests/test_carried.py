"""What travels inside something else: HTTP/2 without TLS, what a proxy passes on, the files of a form,
WebSocket messages and the TLS a protocol turns to on the way."""

import struct
import zlib

import pytest

from py_func import extract
from tests import synth
from tests.test_extract import by_kind, got, opened
from tests.test_http import Wire, blob, capture, ok
from tests.test_tlsdec import Fake13

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 280


def items_of(tmp_path, w, where=80, keys=None):
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    if keys is not None:
        s.keys = keys
    return got(s, reader, where)[0]


def shown(items):
    return [(i["kind"], i["text"], i["info"]) for i in items]


def files(items):
    return {f["name"]: f["data"] for f in by_kind(items, "file")}


def frame(kind, flags, stream, body=b""):
    return len(body).to_bytes(3, "big") + bytes((kind, flags)) + struct.pack(">I", stream) + body


def headers(stream, pairs, last=False):
    block = b"".join(b"\x00" + bytes((len(k),)) + k + bytes((len(v),)) + v for k, v in pairs)
    return frame(1, 5 if last else 4, stream, block)


def h2_get(stream, path, scheme=b"http"):
    return headers(stream, ((b":method", b"GET"), (b":scheme", scheme), (b":authority", b"files.example"),
                            (b":path", path)), True)


def h2_ok(stream, body):
    return headers(stream, ((b":status", b"200"), (b"content-type", b"application/octet-stream"))) + frame(0, 1, stream, body)


def test_http2_without_tls(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(PREFACE + SETTINGS + h2_get(1, b"/a.bin") + h2_get(3, b"/b.bin"))
    c.answer(SETTINGS + h2_ok(1, blob(1)) + h2_ok(3, blob(2)))
    items = items_of(tmp_path, w)
    assert [(i["text"], i["info"].split(" ")[0]) for i in by_kind(items, "http")] == [
        ("GET http://files.example/a.bin", "200"), ("GET http://files.example/b.bin", "200")]
    assert files(items) == {"a.bin": blob(1), "b.bin": blob(2)}


def test_http2_after_an_upgrade(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(b"GET /a.bin HTTP/1.1\r\nHost: files.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
          b"HTTP2-Settings: AAMAAABkAAQAAQAAAAIAAAAA\r\n\r\n")
    c.answer(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n" + SETTINGS + h2_ok(1, blob(1)))
    c.ask(PREFACE + SETTINGS + h2_get(3, b"/b.bin"))
    c.answer(h2_ok(3, blob(2)))
    items = items_of(tmp_path, w)
    assert [(i["text"], i["info"].split(" ")[0]) for i in by_kind(items, "http")] == [
        ("GET http://files.example/a.bin", "101"), ("GET http://files.example/a.bin", "200"),
        ("GET http://files.example/b.bin", "200")]
    assert files(items) == {"a.bin": blob(1), "b.bin": blob(2)}


CONNECT = b"CONNECT files.example:443 HTTP/1.1\r\nHost: files.example:443\r\nProxy-Authorization: Basic cGF0OnNlY3JldA==\r\n\r\n"
BARE_GET = b"GET /a.bin HTTP/1.1\r\n\r\n"


def test_what_a_connect_tunnel_carries(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, sport=3128)
    c.ask(CONNECT)
    c.answer(b"HTTP/1.1 200 Connection established\r\n\r\n")
    c.ask(BARE_GET)
    c.answer(ok(blob(1)))
    items = items_of(tmp_path, w, 3128)
    assert shown(items)[:3] == [("http", "CONNECT files.example:443", "200"), ("login", "pat / secret", "HTTP proxy 203.0.113.9"),
                                ("http", "GET http://files.example/a.bin", "200 310 B")]
    assert files(items) == {"a.bin": blob(1)}


def sealed_session():
    f = Fake13()
    f.server_flight()
    f.client_finished()
    f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, PREFACE + SETTINGS + h2_get(1, b"/a.bin", b"https"))
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, SETTINGS + h2_ok(1, blob(1)))
    return f


def said(c, f):
    at = [0, 0]
    for side, n in f.order:
        c.say(side, bytes(f.raw[side][at[side]:at[side] + n]))
        at[side] += n


@pytest.mark.parametrize("with_keys", (False, True))
def test_tls_in_a_connect_tunnel(tmp_path, with_keys):
    f = sealed_session()
    w = capture(tmp_path)
    c = Wire(w, sport=3128)
    c.ask(CONNECT)
    c.answer(b"HTTP/1.1 200 Connection established\r\n\r\n")
    said(c, f)
    items = items_of(tmp_path, w, 3128, f.log() if with_keys else None)
    assert shown(items)[0] == ("http", "CONNECT files.example:443", "200")
    assert [i["text"] for i in by_kind(items, "tls")][-2:] == ["client hello example.test", "server hello TLS 1.3"]
    if with_keys:
        assert by_kind(items, "tls")[0]["text"] == "decrypted"
        assert by_kind(items, "http")[1]["text"] == "GET https://files.example/a.bin" and files(items) == {"a.bin": blob(1)}
    else:
        assert files(items) == {} and len(by_kind(items, "http")) == 1


def test_tunnels_in_tunnels_end_somewhere(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, sport=3128)
    for _ in range(12):
        c.ask(CONNECT)
        c.answer(b"HTTP/1.1 200 Connection established\r\n\r\n")
    c.ask(BARE_GET)
    c.answer(ok(blob(1)))
    items = items_of(tmp_path, w, 3128)
    assert len(by_kind(items, "http")) == 1 + extract.NESTING and not by_kind(items, "note")


def test_socks5_with_a_login_and_what_it_carries(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, sport=1080)
    for ask, answer in ((b"\x05\x02\x00\x02", b"\x05\x02"), (b"\x01\x03pat\x06secret", b"\x01\x00"),
                        (b"\x05\x01\x00\x03\x0dfiles.example\x00\x50", b"\x05\x00\x00\x01" + bytes(6)),
                        (BARE_GET, ok(blob(1)))):
        c.ask(ask)
        c.answer(answer)
    refused = Wire(w, cport=40001, sport=1081)
    for ask, answer in ((b"\x05\x02\x00\x02", b"\x05\x02"), (b"\x01\x03pat\x04nope", b"\x01\x01")):
        refused.ask(ask)
        refused.answer(answer)
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items = got(s, reader, 1080)[0]
    assert shown(items)[:3] == [("proxy", "files.example:80", "SOCKS5"), ("login", "pat / secret", "SOCKS5 203.0.113.9"),
                                ("http", "GET http://files.example/a.bin", "200 310 B")]
    assert files(items) == {"a.bin": blob(1)}
    assert shown(got(s, reader, 1081)[0]) == [("login", "pat / nope", "SOCKS5 203.0.113.9 refused")]


def test_socks4_and_what_it_carries(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, sport=1080)
    c.ask(b"\x04\x01\x00\x50" + bytes((203, 0, 113, 7)) + b"pat\x00")
    c.answer(b"\x00\x5a" + bytes(6))
    c.ask(BARE_GET)
    c.answer(ok(blob(1)))
    items = items_of(tmp_path, w, 1080)
    assert shown(items)[:2] == [("proxy", "203.0.113.7:80", "SOCKS4"), ("http", "GET http://203.0.113.7/a.bin", "200 310 B")]
    assert files(items) == {"a.bin": blob(1)}


def test_socks4a_names_its_target():
    talk = extract.Talk()
    talk.chunks = [[0, bytearray(b"\x04\x01\x00\x50\x00\x00\x00\x01\x00files.example\x00")]]
    assert shown(extract.socks(talk, None)) == [("proxy", "files.example:80", "SOCKS4")]


def part(field, content, name=None, kind=None):
    head = b'Content-Disposition: form-data; name="%s"' % field + (b'; filename="%s"' % name if name else b"")
    return b"--XyZ\r\n" + head + (b"\r\nContent-Type: " + kind if kind else b"") + b"\r\n\r\n" + content + b"\r\n"


NOTE = b"line one\r\n--XyZish is no boundary\r\n-- nor is this\r\n"
FORM = part(b"comment", b"quarterly numbers") + part(b"note", NOTE, b"note.txt", b"text/plain") \
    + part(b"scan", PNG, b"scan.png", b"image/png") + b"--XyZ--\r\n"


def upload(body, stated):
    return b"POST /post/upload HTTP/1.1\r\nHost: files.example\r\nContent-Type: multipart/form-data; boundary=XyZ\r\n" \
        b"Content-Length: %d\r\n\r\n" % stated + body


def test_the_files_of_a_form_upload(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(upload(FORM, len(FORM)))
    c.answer(ok(b"saved"))
    items = items_of(tmp_path, w)
    form = by_kind(items, "form")[0]
    assert (form["text"], form["fields"]) == ("http://files.example/post/upload", [["comment", "quarterly numbers"]])
    assert files(items) == {"note.txt": NOTE, "scan.png": PNG, "upload": b"saved"}
    assert all(["complete", "no"] not in f["fields"] for f in by_kind(items, "file"))
    assert ["field", "scan"] in by_kind(items, "file")[1]["fields"]


def test_a_form_upload_that_was_cut_short(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(upload(FORM[:-5000], len(FORM)))
    note, scan = by_kind(items_of(tmp_path, w), "file")
    assert note["data"] == NOTE and ["complete", "no"] not in note["fields"]
    assert PNG.startswith(scan["data"]) and scan["name"] == "scan.png" and ["complete", "no"] in scan["fields"]


def ws(kind, payload, fin=True, mask=b"", packed=False):
    n = len(payload)
    size = bytes((n,)) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n)
    if mask:
        size = bytes((size[0] | 0x80,)) + size[1:] + mask
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(((0x80 if fin else 0) | (0x40 if packed else 0) | kind,)) + size + payload


def test_websocket_messages(tmp_path):
    packer = zlib.compressobj(wbits=-15)
    packed = [(packer.compress(text) + packer.flush(zlib.Z_SYNC_FLUSH))[:-4] for text in (b"tick tock tick tock", b"tick tock again")]
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(b"GET /feed HTTP/1.1\r\nHost: files.example\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
    c.answer(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
    c.ask(ws(1, b"hello server", mask=b"\x11\x22\x33\x44"))
    c.answer(ws(1, b"in ", fin=False) + ws(9, b"ping") + ws(0, b"three ", fin=False) + ws(0, b"parts"))
    c.ask(ws(10, b"ping", mask=b"abcd") + ws(2, PNG, mask=b"\xff\x00\x80\x01"))
    c.answer(ws(1, packed[0], packed=True) + ws(2, b"\x00\x01\x02") + ws(1, packed[1], packed=True))
    c.ask(ws(8, b"\x03\xe8bye", mask=b"wxyz"))
    items = items_of(tmp_path, w)
    assert shown(items) == [
        ("http", "GET http://files.example/feed", "101"), ("ws", "> hello server", "text 12 B"),
        ("ws", "< in three parts", "text 14 B"), ("file", "message-3.png", "websocket png %s" % extract.size(len(PNG))),
        ("ws", "< tick tock tick tock", "text 19 B"), ("ws", "< binary", "3 B"), ("ws", "< tick tock again", "text 15 B"),
        ("ws", "> close 1000", "bye")]
    assert files(items) == {"message-3.png": PNG} and ["hex", "000102"] in items[5]["fields"]


def test_only_so_many_websocket_frames_are_read(tmp_path, monkeypatch):
    monkeypatch.setattr(extract, "WS_FRAMES", 10)
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(b"GET /feed HTTP/1.1\r\nHost: files.example\r\nUpgrade: websocket\r\n\r\n")
    c.answer(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
    c.answer(ws(9, b"") * 7 + ws(1, b"tick") * 20)
    assert shown(items_of(tmp_path, w))[1:] == [("ws", "< tick", "text 4 B")] * 3


STARTS = {
    "ftp": (21, [(1, b"220 ready\r\n"), (0, b"AUTH TLS\r\n"), (1, b"234 go ahead\r\n")]),
    "postgres": (5432, [(0, b"\x00\x00\x00\x08\x04\xd2\x16\x2f"), (1, b"S")]),
    "xmpp": (5222, [(0, b"<?xml version='1.0'?><stream:stream to='chat.example' xmlns='jabber:client' "
                        b"xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"),
                    (1, b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"),
                    (0, b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
                    (1, b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")]),
    "rdp": (3389, [(0, b"\x03\x00\x00\x29\x24\xe0\x00\x00\x00\x00\x00Cookie: mstshash=pat\r\n\x01\x00\x08\x00\x03\x00\x00\x00"),
                   (1, b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x01\x00\x00\x00")]),
    "irc": (6667, [(0, b"CAP LS 302\r\nNICK pat\r\nSTARTTLS\r\n"), (1, b":irc.example 670 pat :STARTTLS successful\r\n")]),
    "ldap": (389, [(0, b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"),
                   (1, b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00")]),
}


@pytest.mark.parametrize("name", sorted(STARTS))
def test_the_handshake_of_tls_begun_on_the_way(tmp_path, name):
    port, start = STARTS[name]
    w = capture(tmp_path)
    c = Wire(w, sport=port)
    for side, data in start:
        c.say(side, data)
    c.ask(synth.tls_client_hello("%s.example" % name))
    c.answer(synth.tls_server_flight(tls13=False, cert=synth.certificate("%s.example" % name)))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items = got(s, reader, port)[0]
    assert [i["text"] for i in by_kind(items, "tls")] == ["client hello %s.example" % name, "server hello TLS 1.2"]
    assert [i["text"] for i in by_kind(items, "cert")] == ["%s.example" % name]
    assert extract.worth(s, s.match("port:%d" % port))
