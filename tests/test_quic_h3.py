"""HTTP/3 and QPACK: the examples of RFC 9204, exchanges on their streams, gaps, and what a user is shown."""

import gzip
import hashlib
import random

import pytest

from py_func import h3
from py_func.quic import put_varint
from py_func.quicdec import Stream
from tests.test_extract import by_kind
from tests.test_quic_decrypt import Peers, seen, stream_frame


def stream(*pieces, fin=True):
    """A Stream of (offset, bytes, datagram) or of plain bytes."""
    s = Stream()
    at = 0
    for n, piece in enumerate(pieces):
        off, body, seq = piece if isinstance(piece, tuple) else (at, piece, n)
        s.add(off, body, seq)
        at = off + len(body)
    if fin:
        s.ended(at)
    s.finish()
    return s


def frame(kind, body):
    return put_varint(kind) + put_varint(len(body)) + body


def literal(name, value):
    return bytes((0x27, len(name) - 7)) + name + bytes((len(value),)) + value if len(name) >= 7 else \
        bytes((0x20 | len(name),)) + name + bytes((len(value),)) + value


def block(*fields):
    return b"\x00\x00" + b"".join(f if isinstance(f, bytes) else literal(*f) for f in fields)


def get(path):
    return frame(1, block(b"\xd1\xd7", b"\x50\x07" + b"a.quic!", b"\x51" + bytes((len(path),)) + path))


def ok(body, *fields):
    return frame(1, block(b"\xd9", *fields)) + frame(0, body)


def settings(capacity):
    return b"\x00" + frame(4, b"\x01" + put_varint(capacity))


def test_static_and_dynamic_table_of_rfc_9204():
    table = h3.Table(220)
    assert table.decode(bytes.fromhex("0000510b2f696e6465782e68746d6c"), 0) == ([(":path", "/index.html")], True)
    table.feed(stream(bytes.fromhex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"),
                      bytes.fromhex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"), b"\x02"))
    assert table.when == [0, 0, 1, 2]
    assert table.decode(bytes.fromhex("03811011"), 0) == ([(":authority", "www.example.com"), (":path", "/sample/path")], True)
    assert table.decode(bytes.fromhex("050080c181"), 2) == (
        [(":authority", "www.example.com"), (":path", "/"), ("custom-key", "custom-value")], True)


def test_static_table():
    assert len(h3.STATIC) == 99 and h3.STATIC[17] == (":method", "GET") and h3.STATIC[25] == (":status", "200")
    assert h3.STATIC[63] == (":status", "100") and h3.STATIC[98] == ("x-frame-options", "sameorigin")


def test_insert_count_wraps_where_the_block_arrived():
    """With room for 6 entries the coded count repeats every 12: only the moment of arrival tells which one is meant."""
    inserts = [b"\x41n\x02%02d" % n for n in range(40)]
    table = h3.Table(200)
    table.feed(stream(*inserts))
    for need in (1, 6, 13, 25, 40):
        assert table.decode(bytes((need % 12 + 1, 0, 0x80)), need - 1) == ([("n", "%02d" % (need - 1))], True)
    assert table.decode(bytes((15 % 12 + 1, 0, 0x80)), 9) == ([("n", "14")], True)


def test_entries_behind_a_gap_are_not_guessed():
    table = h3.Table(4096)
    table.feed(stream((0, b"\x41a\x011", 0), (8, b"\x41c\x013", 2)))
    assert table.decode(b"\x02\x00\x80" + literal(b"k", b"v"), 1) == ([("a", "1"), ("k", "v")], True)
    assert table.decode(b"\x02\x00\x80" + literal(b"k", b"v"), 2) == ([("k", "v")], False)


@pytest.mark.parametrize("bad", ("", "00", "0000ff", "0000ff40", "00002f", "02", "020080", "000051ff", "0000ffffffffffffffffffffff"))
def test_blocks_that_cannot_be_read(bad):
    with pytest.raises((IndexError, ValueError)):
        h3.Table(0).decode(bytes.fromhex(bad), 0)


def test_headers_that_grow_out_of_all_proportion():
    table = h3.Table(1 << 20)
    table.feed(stream(b"\x41a" + b"\x7f" + b"\x81\xfe\x03" + b"v" * 65536))
    assert len(table.entries) == 1
    with pytest.raises(ValueError):
        table.decode(b"\x02\x00" + b"\x80" * 5000, 0)


def test_exchanges():
    streams = {
        2: (stream(settings(4096), fin=False), stream()),
        3: (stream(), stream(settings(0), fin=False)),
        0: (stream(get(b"/one")), stream(frame(1, block(literal(b":status", b"103"))) + frame(0x21, b"grease") + ok(b"first")
                                         + frame(0, b" part") + frame(1, block((b"trailer", b"yes"))))),
        4: (stream(frame(1, block(b"\xd4\xd7", b"\x50\x01h", b"\xc1")) + frame(0, b"sent")), stream()),
        -1: (stream(b"datagram"), stream())}
    assert h3.speaks("h3", {}) and h3.speaks("", streams) and not h3.speaks("doq", streams) and not h3.speaks("", {})
    (one, two), unread = h3.messages(streams)
    assert unread == 0
    assert (one["method"], one["scheme"], one["authority"], one["path"], one["status"]) == ("GET", "https", "a.quic!", "/one", 200)
    assert one["response_body"] == b"first part" and one["response_headers"] == [(":status", "200"), ("trailer", "yes")]
    assert not one["response_torn"] and (two["method"], two["status"], two["request_body"]) == ("POST", 0, b"sent")


def test_pushed_answer():
    promise = frame(5, b"\x07" + block(b"\xd1\xd7", b"\x50\x01h", b"\x51\x06/style"))
    streams = {0: (stream(get(b"/")), stream(promise + ok(b"page"))), 15: (stream(), stream(b"\x01\x07" + ok(b"css")))}
    page, pushed = h3.messages(streams)[0]
    assert (page["path"], pushed["path"], pushed["response_body"], pushed["status"]) == ("/", "/style", b"css", 200)


def test_gaps_in_an_answer():
    answer = ok(b"0123456789" * 10) + frame(0, b"after")
    at = answer.index(b"0123")
    inside = stream((0, answer[:at + 20], 0), (at + 30, answer[at + 30:], 1))
    beyond = stream((0, answer[:at + 20], 0), (at + 101, answer[at + 101:], 1))
    for torn, body in ((inside, b"0123456789" * 9 + b"after"), (beyond, b"0123456789" * 2)):
        message = h3.messages({0: (stream(get(b"/")), torn)})[0][0]
        assert message["response_body"] == body and message["response_torn"]
    unfinished = h3.messages({0: (stream(get(b"/")), stream(ok(b"abc"), fin=False))})[0][0]
    assert unfinished["response_torn"]
    stated = stream(ok(b"abc", b"\x54\x013"), fin=False)
    assert not h3.messages({0: (stream(get(b"/")), stated)})[0][0]["response_torn"]


def test_bodies_stay_below_the_limit():
    streams = {sid: (stream(get(b"/")), stream(ok(b"x" * 100))) for sid in (0, 4, 8)}
    assert sum(len(m["response_body"]) for m in h3.messages(streams, limit=250)[0]) == 200


def test_damaged_streams_never_raise():
    rnd = random.Random(3)
    whole = [settings(100), b"\x02" + b"\x3f\x45" + b"\x41a\x011" * 4, get(b"/a"), ok(b"body")]
    for _ in range(2000):
        parts = [bytearray(p) for p in whole]
        part = rnd.choice(parts)
        for _ in range(3):
            part[rnd.randrange(len(part))] = rnd.randrange(256)
        cut = rnd.randrange(len(part))
        torn = stream((0, bytes(part[:cut]), 0), (cut + rnd.randrange(3), bytes(part[cut:]), 1))
        streams = {2: (stream(bytes(parts[0])), stream()), 6: (stream(bytes(parts[1])), stream()),
                   3: (stream(), stream(bytes(parts[0]))), 7: (stream(), torn), 4: (torn, torn),
                   0: (stream(bytes(parts[2])), stream(bytes(parts[3])))}
        h3.messages(streams)


def test_what_the_user_gets(tmp_path):
    body = b"<html>" + b"quic " * 200
    p = Peers().shake()
    p.app(0, stream_frame(2, settings(4096)))
    p.app(1, stream_frame(3, settings(4096)) + stream_frame(7, b"\x02\x3f\xe1\x1f" + b"\x41x\x06tabled"))
    p.app(0, stream_frame(0, get(b"/page.html"), fin=True))
    packed = ok(gzip.compress(body, mtime=0), b"\xeb", b"\xf4")
    packed = frame(1, b"\x02\x00\x80\xd9\xeb\xf4") + packed[packed.index(b"\x1f\x8b") - 2:]
    p.app(1, stream_frame(0, packed[40:], 40, True))
    p.app(1, stream_frame(0, packed[:40]))
    p.app(0, stream_frame(4, get(b"/none"), fin=True))
    _, _, items = seen(tmp_path, p, p.keys())
    assert items[0]["info"] == "QUIC v1 · TLS_AES_128_GCM_SHA256 · h3"
    page, none = by_kind(items, "http")
    assert page["text"] == "GET https://a.quic!/page.html" and page["info"].startswith("200 text/html")
    assert ["< x", "tabled"] in page["fields"] and none["info"] == "no answer"
    saved, = by_kind(items, "file")
    fields = dict(saved["fields"])
    assert saved["name"] == "page.html" and saved["data"] == body and "complete" not in fields
    assert fields["sha256"] == hashlib.sha256(body).hexdigest()


def test_a_torn_file_says_so(tmp_path):
    p = Peers().shake()
    p.app(0, stream_frame(0, get(b"/f.bin"), fin=True))
    answer = ok(b"z" * 300)
    p.app(1, stream_frame(0, answer[:100]))
    p.app(1, stream_frame(0, answer[150:], 150, True))
    _, _, items = seen(tmp_path, p, p.keys())
    saved, = by_kind(items, "file")
    assert len(saved["data"]) == 250 and dict(saved["fields"])["complete"] == "no"
    assert [i["text"] for i in by_kind(items, "note")] == ["50 B missing from the capture"]
