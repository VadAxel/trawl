"""QUIC with a key log: the protection of its packets, the streams put together, what a user is shown."""

import random
import struct

import pytest

from py_func import decode, extract, quic, quicdec, tlsdec
from py_func.quic import put_varint
from py_func.tlsdec import KeyLog
from tests import synth
from tests.test_extract import by_kind, got, opened
from tests.test_http import capture

SERVER_FLIGHT = bytes.fromhex(
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d"
    "00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304")
RANDOM = bytes(range(32))
V2 = 0x6B3343CF
CODE = {0x1301: 32, 0x1302: 48, 0x1303: 32, 0x1304: 32}
LABELS = {(1, 0): "CLIENT_EARLY_TRAFFIC_SECRET", (2, 0): "CLIENT_HANDSHAKE_TRAFFIC_SECRET", (2, 1): "SERVER_HANDSHAKE_TRAFFIC_SECRET",
          (3, 0): "CLIENT_TRAFFIC_SECRET_0", (3, 1): "SERVER_TRAFFIC_SECRET_0"}


def vector(key, iv, guard):
    assert guard._label(b"key", len(key) // 2).hex() == key
    assert guard.iv.to_bytes(12, "big").hex() == iv


def test_initial_keys_of_rfc_9001():
    dcid = bytes.fromhex("8394c8f03e515708")
    vector("1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", quicdec.initial_guard(1, dcid, 0))
    server = quicdec.initial_guard(1, dcid, 1)
    vector("cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", server)
    assert server._label(b"hp", 16).hex() == "c206b8d9b9f0f37644430b490eeaa314"


@pytest.mark.parametrize("version, packet", [
    (1, "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2"
        "493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbd"
        "ca3d20398c276456cbc42158407dd074ee"),
    (V2, "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945"
         "d88965cf17f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6"
         "fe1a3e2c43edd9ce7ca84bed8521e2e140")])
def test_server_initial_of_the_rfcs(version, packet):
    packet = bytes.fromhex(packet)
    kind, found, _, scid, pn_at, end = quicdec._long(packet, 0)
    assert (kind, found, scid.hex(), end) == (quic.INITIAL, version, "f067a5502a4262b5", len(packet))
    guard = quicdec.initial_guard(version, bytes.fromhex("8394c8f03e515708"), 1)
    assert guard.open(packet, 0, pn_at, end, guard.bare(packet, 0, pn_at), -1) == (1, SERVER_FLIGHT)
    damaged = packet[:-1] + b"\x00"
    assert guard.open(damaged, 0, pn_at, end, guard.bare(damaged, 0, pn_at), -1) is None


@pytest.mark.parametrize("prefix, packet", [(b"quic ", "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"),
                                            (b"quicv2 ", "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba")])
def test_chacha_packet_of_the_rfcs(prefix, packet):
    secret = bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
    guard = quicdec.Guard(0x1303, secret, prefix)
    packet = bytes.fromhex(packet)
    assert guard.open(packet, 0, 1, len(packet), guard.bare(packet, 0, 1), 654360563) == (654360564, b"\x01")
    if prefix == b"quic ":
        vector("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8", "e0459b3474bdd0e44a41c144", guard)
        assert guard.next().secret.hex() == "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"


def test_packet_numbers():
    assert quicdec.packet_number(0xA82F30EA, 0x9B32, 16) == 0xA82F9B32
    assert quicdec.packet_number(-1, 0, 8) == 0 and quicdec.packet_number(254, 0, 8) == 256
    assert quicdec.packet_number(256, 255, 8) == 255 and quicdec.packet_number(1 << 40, 3, 32) == (1 << 40) + 3


def stream_frame(sid, body, off=0, fin=False):
    return bytes((0x0E | fin,)) + put_varint(sid) + put_varint(off) + put_varint(len(body)) + body


class Peers:
    """A QUIC connection that writes its own datagrams: [(side, bytes)], 0 is the client."""

    def __init__(self, suite=0x1301, version=1, alpn=b"h3", seed=1, sni="quic.example", ids=(b"\xc1" * 5, b"\x5e" * 8)):
        self.suite, self.version, self.alpn = suite, version, alpn
        self.dcid, self.ids = bytes(range(1, 9)), list(ids)
        rnd = random.Random(seed)
        self.secrets = {key: rnd.randbytes(CODE[suite]) for key in LABELS}
        self.random = RANDOM
        self.hello = synth.quic_client_hello(sni, (alpn,))
        self.guards = {}
        self.turn = [0, 0]
        self.next = {}
        self.sent = []

    def log(self, *without):
        return "\n".join("%s %s %s" % (LABELS[key], self.random.hex(), secret.hex())
                         for key, secret in self.secrets.items() if key not in without)

    def keys(self, *without):
        return KeyLog(self.log(*without))

    def guard(self, level, who):
        key = (level, who, self.turn[who] if level == 3 else 0)
        if key not in self.guards:
            prefix = quic.VERSIONS[self.version][1]
            guard = quicdec.initial_guard(self.version, self.dcid, who) if not level else \
                quicdec.Guard(self.suite, self.secrets[level, who], prefix)
            for _ in range(key[2]):
                guard = guard.next()
            self.guards[key] = guard
        return self.guards[key]

    def packet(self, level, who, frames, pn=None, size=2, to=None):
        guard = self.guard(level, who)
        space = (3 if level == 1 else level, who)
        pn = self.next.get(space, 0) if pn is None else pn
        self.next[space] = pn + 1
        frames += bytes(max(0, 20 - len(frames)))
        to = to if to is not None else self.ids[1 - who] if who or level > 1 else self.dcid
        low = (pn & (1 << 8 * size) - 1).to_bytes(size, "big")
        if level == 3:
            head = bytes((0x40 | (self.turn[who] & 1) << 2 | size - 1,)) + to
        else:
            code = quic.VERSIONS[self.version][2][level]
            head = bytes((0xC0 | code << 4 | size - 1,)) + self.version.to_bytes(4, "big") + bytes((len(to),)) + to \
                + bytes((len(self.ids[who]),)) + self.ids[who] + (b"\x00" if not level else b"") \
                + struct.pack(">H", 0x4000 | len(frames) + size + 16)
        sealed = guard.aead.seal((guard.iv ^ pn).to_bytes(12, "big"), head + low, frames)
        packet = bytearray(head + low + sealed)
        at = len(head)
        mask = guard.hide(bytes(packet[at + 4:at + 20]))
        packet[0] ^= mask[0] & (0x1F if level == 3 else 0x0F)
        for i in range(size):
            packet[at + i] ^= mask[1 + i]
        return bytes(packet)

    def send(self, who, *packets):
        self.sent.append((who, b"".join(packets)))

    def app(self, who, frames, **how):
        self.send(who, self.packet(3, who, frames, **how))

    def server_flight(self, cert=None):
        alpn = struct.pack(">HB", len(self.alpn) + 1, len(self.alpn)) + self.alpn
        ext = struct.pack(">HH", 16, len(alpn)) + alpn
        said = synth._handshake(8, struct.pack(">H", len(ext)) + ext)
        if cert:
            entry = len(cert).to_bytes(3, "big") + cert + b"\x00\x00"
            said += synth._handshake(11, b"\x00" + len(entry).to_bytes(3, "big") + entry)
        return said + synth._handshake(20, bytes(32))

    def shake(self, cert=None):
        self.send(0, self.packet(0, 0, synth.quic_crypto(self.hello)))
        said = self.server_flight(cert)
        self.send(1, self.packet(0, 1, synth.quic_crypto(synth.quic_server_hello(self.suite))),
                  self.packet(2, 1, synth.quic_crypto(said[50:], 50)))
        self.send(1, self.packet(2, 1, synth.quic_crypto(said[:50])))
        self.send(0, self.packet(2, 0, synth.quic_crypto(synth._handshake(20, bytes(32)))))
        return self

    def read(self, keys=None, **how):
        return quicdec.decrypt(self.sent, self.keys() if keys is None else keys, **how)


def carried(r, sid=0):
    return [bytes(s.data) for s in r.conns[0].streams[sid]]


@pytest.mark.parametrize("version", (1, V2, 0xFF00001D))
@pytest.mark.parametrize("suite", (0x1301, 0x1302, 0x1303, 0x1304))
def test_every_suite_and_version(suite, version):
    p = Peers(suite, version).shake(synth.certificate("quic.example"))
    p.app(0, stream_frame(0, b"question", fin=True))
    p.app(1, stream_frame(0, b"answer" * 300, fin=True))
    r = p.read()
    assert (r.ok, r.why, r.alpn, r.sni, r.suite) == (True, "", "h3", "quic.example", suite)
    assert r.certs == [synth.certificate("quic.example")]
    assert carried(r) == [b"question", b"answer" * 300]
    assert r.chunks == [(0, bytearray(b"question")), (1, bytearray(b"answer" * 300))]


def test_frames_of_every_kind_are_stepped_over():
    p = Peers().shake()
    frames = b"\x01" + b"\x02\x05\x00\x00\x02" + b"\x03\x09\x00\x01\x02\x01\x01\x04\x05\x06" + b"\x04\x04\x00\x09" + b"\x05\x04\x00" \
        + b"\x07\x02ab" + b"\x10\x09" + b"\x11\x04\x09" + b"\x12\x09" + b"\x13\x09" + b"\x14\x09" + b"\x15\x04\x09" + b"\x16\x09" \
        + b"\x17\x09" + b"\x18\x01\x00\x03new" + bytes(16) + b"\x19\x00" + b"\x1a" + bytes(8) + b"\x1b" + bytes(8) \
        + b"\x1d\x00\x01x" + b"\x1e" + b"\x31\x04gram" + bytes(3) + b"\x40\xaf\x01\x01\x01\x01"
    p.app(0, frames + stream_frame(0, b"end"))
    r = p.read()
    assert r.why == "" and carried(r) == [b"end", b""]
    assert carried(r, quicdec.DATAGRAMS) == [b"gram", b""]
    p.app(0, b"\x40\x77" + stream_frame(0, b"unseen", 3))
    r = p.read()
    assert r.ok and r.why == "1 packet not read to the end" and carried(r)[0] == b"end"


def test_key_updates_and_late_packets():
    p = Peers().shake()
    p.app(0, stream_frame(0, b"a"))
    late = p.packet(3, 0, stream_frame(0, b"b", 1))
    p.turn = [1, 1]
    p.app(0, stream_frame(0, b"c", 2))
    p.send(0, late)
    p.app(1, stream_frame(0, b"x"))
    p.turn = [2, 2]
    p.app(0, stream_frame(0, b"d", 3))
    p.turn = [4, 3]
    p.app(0, stream_frame(0, b"e", 4))
    p.app(1, stream_frame(0, b"y", 1))
    r = p.read()
    assert r.why == "" and carried(r) == [b"abcde", b"xy"]


def test_connection_ids_change():
    p = Peers().shake()
    p.app(1, b"\x18\x01\x00\x0c" + b"another-id-0" + bytes(16))
    p.app(0, stream_frame(0, b"old "))
    p.app(0, stream_frame(0, b"new", 4), to=b"another-id-0")
    assert carried(p.read())[0] == b"old new"


def test_empty_connection_ids():
    p = Peers(ids=(b"", b"")).shake()
    p.app(0, stream_frame(0, b"q"))
    p.app(1, stream_frame(0, b"a"))
    r = p.read()
    assert r.why == "" and carried(r) == [b"q", b"a"]


def test_early_data_that_overtakes_the_hello():
    p = Peers()
    cut = 60
    first = p.packet(0, 0, synth.quic_crypto(p.hello[:cut]))
    early = p.packet(1, 0, stream_frame(0, b"early "))
    p.send(0, first)
    p.send(0, early)
    p.send(0, p.packet(0, 0, synth.quic_crypto(p.hello[cut:], cut)))
    p.send(1, p.packet(0, 1, synth.quic_crypto(synth.quic_server_hello())))
    p.app(0, stream_frame(0, b"late", 6))
    r = p.read()
    assert (r.why, r.early, carried(r)[0]) == ("", 6, b"early late")


def test_retry_changes_the_initial_keys():
    p = Peers()
    p.send(0, p.packet(0, 0, synth.quic_crypto(p.hello)))
    token_id = b"retried!"
    p.send(1, bytes((0xF0,)) + b"\x00\x00\x00\x01" + bytes((5,)) + p.ids[0] + bytes((8,)) + token_id + b"token" + bytes(16))
    p.dcid, p.guards = token_id, {}
    p.shake()
    p.app(0, stream_frame(0, b"q"))
    r = p.read()
    assert (r.why, len(r.conns), carried(r)[0]) == ("", 1, b"q")


def test_the_server_picks_version_2():
    p = Peers()
    p.send(0, p.packet(0, 0, synth.quic_crypto(p.hello)))
    p.version, p.guards = V2, {}
    p.send(1, p.packet(0, 1, synth.quic_crypto(synth.quic_server_hello())), p.packet(2, 1, synth.quic_crypto(p.server_flight())))
    p.app(0, stream_frame(0, b"q"))
    r = p.read()
    assert (r.why, r.version_name, carried(r)[0]) == ("", "QUIC v2", b"q")


def test_two_connections_in_one_flow():
    one, two = Peers(seed=1).shake(), Peers(seed=2, ids=(b"\xaa" * 5, b"\xbb" * 8))
    two.dcid, two.random = b"another!", bytes(range(1, 33))
    two.hello = two.hello.replace(RANDOM, two.random)
    two.shake()
    one.app(0, stream_frame(0, b"first"))
    two.app(0, stream_frame(0, b"second"))
    r = quicdec.decrypt(one.sent + two.sent, KeyLog(one.log() + "\n" + two.log()))
    assert r.why == "" and [bytes(c.streams[0][0].data) for c in r.conns] == [b"first", b"second"]


def test_streams_out_of_order_twice_and_with_gaps():
    p = Peers().shake()
    for off, body in ((4, b"efgh"), (0, b"abcd"), (2, b"cdef"), (20, b"uvw"), (12, b"mn"), (12, b"mnop"), (20, b"uv")):
        p.app(0, stream_frame(0, body, off))
    p.app(0, stream_frame(0, b"", 30, True))
    r = p.read(times=list(range(100, 100 + len(p.sent))))
    s = r.conns[0].streams[0][0]
    assert bytes(s.data) == b"abcdefghmnopuvw" and s.gaps == [(8, 4), (12, 4), (15, 7)] and s.fin
    assert r.gaps == ([[8, 4], [12, 4], [15, 7]], []) and r.lost == 15
    assert list(r.at[0][0]) == sorted(r.at[0][0]) and r.times == [r.at[0][1][0]]


def test_streams_follow_each_other():
    p = Peers().shake()
    p.app(0, stream_frame(0, b"q0") + stream_frame(4, b"q4"))
    p.app(1, stream_frame(4, b"a4"))
    p.app(1, stream_frame(0, b"a0"))
    p.app(0, stream_frame(0, b"+", 2))
    r = p.read()
    assert [(side, bytes(body)) for side, body in r.chunks] == [(0, b"q0"), (1, b"a0"), (0, b"+"), (0, b"q4"), (1, b"a4")]
    assert r.data == (b"q0+q4", b"a0a4")


def test_the_capture_may_begin_with_the_server():
    p = Peers().shake()
    p.app(0, stream_frame(0, b"q"))
    r = quicdec.decrypt([(1 - side, body) for side, body in p.sent], p.keys())
    assert r.ok and r.conns[0].client == 1 and [(side, bytes(b)) for side, b in r.chunks] == [(1, b"q")]


def test_why_it_was_not_decrypted():
    p = Peers().shake()
    p.app(0, stream_frame(0, b"q"))
    p.app(1, stream_frame(0, b"a"))
    assert p.read(KeyLog()).why == "no keys for this session"
    assert [who for who, _ in p.read(KeyLog()).hellos] == [0, 1]
    assert p.read(Peers(seed=9).keys()).why == "keys do not fit"
    assert quicdec.decrypt(p.sent[1:], p.keys()).why == "no client hello in the capture"
    assert quicdec.decrypt([], p.keys()).why == "no client hello in the capture"
    assert quicdec.decrypt([(0, b"\xc0\x1a\x2a\x3a\x4a" + bytes(40))], p.keys()).why == "QUIC version 0x1a2a3a4a not supported"
    r = p.read(p.keys((3, 1)))
    assert r.ok and r.why == "no keys for the rest of what the server sent" and carried(r) == [b"q", b""]
    p.sent[-1] = (1, p.sent[-1][1][:-1] + b"\x00")
    r = p.read()
    assert r.ok and r.why == "1 of 7 packets did not open"
    r = p.read(limit=100)
    assert r.cut and not r.ok


def test_a_suite_that_is_not_supported():
    p = Peers()
    p.send(0, p.packet(0, 0, synth.quic_crypto(p.hello)))
    p.send(1, p.packet(0, 1, synth.quic_crypto(synth.quic_server_hello(0x1306))), p.packet(2, 1, synth.quic_crypto(p.server_flight())))
    assert p.read().why == "suite 0x1306 not supported"


def test_damage_never_raises():
    p = Peers().shake()
    p.app(0, stream_frame(0, b"q" * 200))
    keys = p.keys()
    rnd = random.Random(5)
    for _ in range(150):
        sent = [(side, bytearray(body)) for side, body in p.sent]
        for _ in range(rnd.randrange(1, 6)):
            side, body = sent[rnd.randrange(len(sent))]
            if body and rnd.random() < 0.3:
                del body[rnd.randrange(len(body)):]
            elif body:
                body[rnd.randrange(min(len(body), 40))] = rnd.randrange(256)
        assert "damaged" not in quicdec.decrypt(sent, keys).why
    conn = quicdec.Conn(0, 1, b"", None, keys)
    for _ in range(3000):
        try:
            conn._frames(quicdec.APP, 0, rnd.randbytes(rnd.randrange(60)), 0)
        except (IndexError, ValueError):
            pass


def test_padding_between_pings_is_quick():
    conn = quicdec.Conn(0, 1, b"", None, KeyLog())
    conn._frames(quicdec.APP, 0, b"\x00\x01" * 32000, 0)


def test_secrets_that_a_text_editor_broke():
    line = "CLIENT_RANDOM %s %s" % ("ab" * 32, "cd" * 48)
    assert KeyLog(line + "\\\n").get(b"\xab" * 32, "CLIENT_RANDOM") == b"\xcd" * 48


def test_huffman_is_read_in_one_pass():
    assert tlsdec._unhuff(bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")) == b"www.example.com"
    assert tlsdec._unhuff(b"\x18\xc6\x31\x8c\x63" * 40000) == b"a" * 320000
    with pytest.raises(ValueError):
        tlsdec._unhuff(b"\xff\xff\xff\xff")


def seen(tmp_path, p, keys=None):
    """The session of a capture that holds the datagrams, and the items of its flow."""
    w = capture(tmp_path)
    for n, (side, body) in enumerate(p.sent):
        ends = ("10.0.0.1", "10.0.0.2", 50000, 443) if side == 0 else ("10.0.0.2", "10.0.0.1", 443, 50000)
        w.write(100 + n, synth.eth(synth.ipv4(synth.ip4(ends[0]), synth.ip4(ends[1]), 17, synth.udp(ends[2], ends[3], body))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    s.keys = keys
    return s, reader, got(s, reader, 443)[0]


def test_what_the_user_gets(tmp_path):
    p = Peers(alpn=b"doq").shake(synth.certificate("quic.example"))
    query, answer = (struct.pack(">H", len(m)) + m for m in (synth.dns_query("inside.example"),
                                                             synth.dns_response("inside.example", [synth.ip4("10.9.8.7")])))
    p.app(0, stream_frame(0, query, fin=True))
    p.app(1, stream_frame(0, answer, fin=True))
    p.app(1, stream_frame(1, b"ab", 4, True))
    s, reader, items = seen(tmp_path, p, p.keys())
    assert (items[0]["text"], items[0]["info"]) == ("decrypted", "QUIC v1 · TLS_AES_128_GCM_SHA256 · doq")
    assert [i["text"] for i in items[1:5]] == ["version 1", "client hello quic.example", "server hello TLS 1.3", "quic.example"]
    assert dict(items[2]["fields"])["ja4"].startswith("q13d")
    assert [i["text"] for i in by_kind(items, "note")] == ["4 B missing from the capture"]
    assert "inside.example" in " ".join(i["text"] for i in by_kind(items, "dns"))
    shown = decode.stream(s, reader, 0)
    assert shown["chunks"] == [[True, query.hex()], [False, answer.hex()], [False, b"ab".hex()]]
    assert shown["tls"]["ok"] and shown["tls"]["version"] == "QUIC v1" and shown["lost"] == 4
    raw = decode.stream(s, reader, 0, raw=True)
    assert raw["chunks"][0] == [True, p.sent[0][1].hex()] and raw["tls"]["raw"]
    talk, _ = extract.clear(s, reader, 0)
    assert talk.time(0, 0) == 104 and talk.time(1, 0) == 105
    assert extract.worth(s, [0]) == [0]
    s.keys = KeyLog()
    assert extract.worth(s, [0]) == []


def test_what_the_user_gets_without_keys(tmp_path):
    p = Peers().shake()
    s, reader, items = seen(tmp_path, p)
    assert [i["text"] for i in items] == ["version 1", "client hello quic.example", "server hello TLS 1.3"]
    assert "tls" not in decode.stream(s, reader, 0)
    s.keys = Peers(seed=3).keys()
    items = got(s, reader, 443)[0]
    assert (items[-1]["text"], items[-1]["info"]) == ("not decrypted", "keys do not fit")
    shown = decode.stream(s, reader, 0)
    assert shown["tls"]["why"] == "keys do not fit" and shown["chunks"][0][1] == p.sent[0][1].hex()
