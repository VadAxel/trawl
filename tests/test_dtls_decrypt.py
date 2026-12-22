"""DTLS decryption: CCM against published answers, associations written here record by record, and tshark."""

import hmac
import os
import random
import shutil
import struct
import subprocess
import time

import pytest

from py_func import extract, tlsdec
from py_func.tlsdec import SUITES, KeyLog, decrypt_dtls
from tests.synth import CaptureWriter, _ext, certificate, eth, ip4, ipv4, udp
from tests.test_extract import opened

H = bytes.fromhex
TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"
MASTER = bytes(range(48))
KINDS = [0xC02F, 0xC030, 0xCCA8, 0xC013, 0xC028, 0xC0AC, 0xC0AE, 0xC0AF, 0xC0A8]


def test_ccm_known_answers():
    key = H("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF")
    for number, size, aad, end, want in (
            ("00000003020100", 8, 8, 0x1F, "588C979A61C663D2F066D0C2C0F989806D5F6B61DAC38417E8D12CFDF926E0"),
            ("00000004030201", 8, 8, 0x20, "72C91A36E135F8CF291CA894085C87E3CC15C439C9E43A3BA091D56E10400916"),
            ("00000009080706", 10, 8, 0x1F, "0135D1B2C95F41D5D1D4FEC185D166B8094E999DFED96C048C56602C97ACBB7490")):
        nonce = H(number) + H("A0A1A2A3A4A5")
        head, plain = bytes(range(aad)), bytes(range(aad, end))
        ccm = tlsdec._Ccm(key, size)
        sealed = ccm.seal(nonce, head, plain)
        assert sealed.hex().upper() == want
        assert ccm.open(nonce, head, sealed, True) == ccm.open(nonce, head, sealed, False) == plain
        assert ccm.open(nonce, head + b"x", sealed, True) is None and ccm.open(nonce, head, sealed[:-1] + b"\0", True) is None
    assert ccm.open(nonce, b"", b"short", True) is None


def test_ccm_of_any_length():
    rnd = random.Random(2)
    for size in (16, 24, 32):
        aes = tlsdec._Aes(bytes(rnd.randrange(256) for _ in range(size)))
        data = bytes(rnd.randrange(256) for _ in range(160))
        last = bytes(16)
        for i in range(0, 160, 16):
            last = aes.encrypt(tlsdec._xor(data[i:i + 16], last))
        assert aes.cbc_mac(data) == last
    ccm = tlsdec._Ccm(bytes(32), 16)
    for size in (0, 1, 15, 16, 17, 1400, 16384):
        sealed = ccm.seal(bytes(range(12)), b"head", bytes(size))
        assert len(sealed) == size + 16 and ccm.open(bytes(range(12)), b"head", sealed, True) == bytes(size)


def message(kind, body, number, size=0):
    """A handshake message as fragments of up to ``size`` bytes."""
    size = size or len(body) or 1
    return [bytes((kind,)) + len(body).to_bytes(3, "big") + struct.pack(">H", number) + at.to_bytes(3, "big")
            + len(body[at:at + size]).to_bytes(3, "big") + body[at:at + size] for at in range(0, len(body) or 1, size)]


def certificates(*ders):
    chain = b"".join(len(der).to_bytes(3, "big") + der for der in ders)
    return len(chain).to_bytes(3, "big") + chain


class Dtls:
    """A DTLS association that writes its own datagrams: [(side, bytes)], 0 is the client."""

    def __init__(self, suite=0xC02F, version=0xFEFD, mark=1, master=MASTER, sid=b"", etm=False):
        self.suite, self.version, self.master, self.sid, self.etm = suite, version, master, sid, etm
        self.randoms = [bytes((mark + who,)) * 32 for who in (0, 128)]
        self.epoch = [0, 0]
        self.next = {}
        self.pairs = {}
        self.sent = []
        self.turn = 1

    def log(self):
        return "CLIENT_RANDOM %s %s\n" % (self.randoms[0].hex(), self.master.hex())

    def hello(self, who, cookie=b"", more=b""):
        lead = struct.pack(">H", self.version) + self.randoms[who] + bytes((len(self.sid),)) + self.sid
        ext = _ext(22) * self.etm + more
        if who:
            return lead + struct.pack(">HBH", self.suite, 0, len(ext)) + ext
        name = _ext(0, struct.pack(">HBH", 15, 0, 12) + b"dtls.example")
        return lead + bytes((len(cookie),)) + cookie + struct.pack(">HHBBH", 2, self.suite, 1, 0, len(name + ext)) + name + ext

    def agree(self):
        """The keys that the hellos so far lead to."""
        self.pairs[self.turn] = tlsdec._keys12(tlsdec._AS_TLS[self.version], self.suite, self.master, *self.randoms, self.etm)
        self.turn += 1

    def record(self, who, kind, body, epoch=None):
        epoch = self.epoch[who] if epoch is None else epoch
        number = self.next.get((who, epoch), 0)
        self.next[who, epoch] = number + 1
        number |= epoch << 48
        if epoch:
            body = self.seal(self.pairs[epoch][who], number, kind, body)
        return struct.pack(">BHQH", kind, self.version, number, len(body)) + body

    def seal(self, key, number, kind, body):
        head = struct.pack(">QBH", number, kind, self.version)
        cipher = SUITES[self.suite][1]
        if cipher == "cbc":
            def tag(data):
                return hmac.new(key.mac_key, head + struct.pack(">H", len(data)) + data, key.mac).digest()
            inside = body if self.etm else body + tag(body)
            pad = 15 - len(inside) % 16
            inside += bytes((pad,)) * (pad + 1)
            out = [struct.pack(">QQ", number, 7)]
            for at in range(0, len(inside), 16):
                out.append(key.aes.encrypt(tlsdec._xor(inside[at:at + 16], out[-1])))
            sealed = b"".join(out)
            return sealed + tag(sealed) if self.etm else sealed
        head += struct.pack(">H", len(body))
        if cipher == "chacha":
            return key.aead.seal((key.iv ^ number).to_bytes(12, "big"), head, body)
        nonce = number.to_bytes(8, "big")
        return nonce + key.aead.seal(key.salt + nonce, head, body)

    def send(self, who, *records):
        self.sent.append((who, b"".join(records)))

    def shake(self, cert=None, size=0, exchange=b"\x20" + bytes(32)):
        """The whole handshake, with a cookie round before it; ``size`` cuts its messages into fragments."""
        self.send(0, self.record(0, 22, *message(1, self.hello(0), 0)))
        self.send(1, self.record(1, 22, *message(3, b"\xfe\xff\x04abcd", 0)))
        for part in message(1, self.hello(0, b"abcd"), 1, size):
            self.send(0, self.record(0, 22, part))
        for number, (kind, body) in enumerate(((2, self.hello(1)), (11, certificates(cert or certificate("dtls.example"))), (14, b"")), 1):
            for part in message(kind, body, number, size):
                self.send(1, self.record(1, 22, part))
        self.agree()
        self.finish(message(16, exchange, 2))
        return self

    def finish(self, before=()):
        for who in (0, 1):
            clear = [self.record(who, 22, part) for part in (before if who == 0 else ())] + [self.record(who, 20, b"\x01")]
            self.epoch[who] += 1
            self.send(who, *clear, self.record(who, 22, message(20, bytes(12), 3 + who)[0]))

    def say(self, *said):
        for who, body in said:
            self.send(who, self.record(who, 23, body))
        return self


SAID = [(0, b"ping one"), (1, b"pong one"), (0, b"ping two" * 100), (1, b"")]
READ = SAID[:3]


@pytest.mark.parametrize("suite,version", [(k, 0xFEFD) for k in KINDS] + [(0xC013, 0xFEFF)])
def test_suites(suite, version):
    for etm in (False, True)[:1 + (SUITES[suite][1] == "cbc")]:
        d = Dtls(suite, version, etm=etm).shake().say(*SAID)
        r = decrypt_dtls(d.sent, KeyLog(d.log()), list(range(len(d.sent))))
        assert r.ok and not r.why and r.chunks == READ and r.records == 6 and r.suite == suite
        assert r.version_name == {0xFEFD: "DTLS 1.2", 0xFEFF: "DTLS 1.0"}[version] and r.sni == "dtls.example" and not r.resumed
        assert r.data == (b"ping one" + b"ping two" * 100, b"pong one") and r.times == [len(d.sent) - 4 + k for k in range(3)]
        assert [kind for kind, _ in r.hellos] == [1, 2, 11] and r.certs == [certificate("dtls.example")]


def test_fragments_in_any_order():
    d = Dtls().shake(size=40).say(*SAID)
    keys = KeyLog(d.log())
    first = d.sent[:2]
    rest = d.sent[2:-4]
    for seed in range(20):
        random.Random(seed).shuffle(rest)
        r = decrypt_dtls(first + rest + rest[:9] + d.sent[-4:], keys)
        assert r.ok and not r.why and r.chunks == READ and r.certs == [certificate("dtls.example")]


def test_records_late_twice_and_lost():
    d = Dtls().shake()
    start = len(d.sent)
    d.say(*((k & 1, b"%d" % k) for k in range(8)))
    keys = KeyLog(d.log())
    tail = d.sent[start:]
    mixed = d.sent[:start] + [tail[k] for k in (3, 0, 0, 1, 7, 3, 5, 4)]
    r = decrypt_dtls(mixed, keys)
    assert r.ok and not r.why and [body for _, body in r.chunks] == [b"3", b"0", b"1", b"7", b"5", b"4"]
    early = d.sent[:start - 2] + tail[:1] + d.sent[start - 2:start] + tail[1:]
    assert [body for _, body in decrypt_dtls(early, keys).chunks] == [b"%d" % k for k in range(8)]
    bad = bytearray(tail[2][1])
    bad[-1] ^= 1
    r = decrypt_dtls(d.sent[:start] + [tail[0], (0, bytes(bad)), tail[4], (0, tail[6][1][:-3]), (1, b"\x80stun?")], keys)
    assert r.ok and r.why == "1 record did not open" and [body for _, body in r.chunks] == [b"0", b"4"]
    r = decrypt_dtls(d.sent, keys, limit=1)
    assert r.ok and r.cut and r.why == "stopped at 1 bytes" and [body for _, body in r.chunks] == [b"0", b"1", b"2", b"3"]


def test_two_associations_and_one_resumed():
    a = Dtls(mark=1, sid=b"s" * 32).shake().say((0, b"first"), (0, b"late"))
    b = Dtls(mark=2, sid=b"s" * 32)
    b.send(0, b.record(0, 22, *message(1, b.hello(0), 0)))
    b.send(1, b.record(1, 22, *message(2, b.hello(1), 0)))
    b.agree()
    b.finish()
    b.say((1, b"second"))
    keys = KeyLog(a.log())
    r = decrypt_dtls(a.sent[:-1] + b.sent[:1] + a.sent[-1:] + b.sent[1:], keys)
    assert r.ok and not r.why and r.chunks == [(0, b"first"), (0, b"late"), (1, b"second")]
    r = decrypt_dtls(b.sent, keys)
    assert r.ok and r.resumed and r.chunks == [(1, b"second")]
    assert decrypt_dtls(b.sent, KeyLog(a.log())).why == "no keys for this session"


def test_renegotiation():
    d = Dtls().shake().say((0, b"before"))
    old = d.log()
    d.randoms = [b"\x55" * 32, b"\x66" * 32]
    d.master = bytes(48)
    d.send(0, d.record(0, 22, *message(1, d.hello(0), 0)))
    for number, (kind, body) in enumerate(((2, d.hello(1)), (14, b""))):
        d.send(1, d.record(1, 22, *message(kind, body, number)))
    d.agree()
    for who in (0, 1):
        d.epoch[who] = 2
        d.say((who, b"after"))
    r = decrypt_dtls(d.sent, KeyLog(old + d.log()))
    assert r.ok and not r.why and r.chunks == [(0, b"before"), (0, b"after"), (1, b"after")] and len(r.hellos) == 5
    r = decrypt_dtls(d.sent, KeyLog(old))
    assert r.ok and r.why == "no keys after the renegotiation" and r.chunks == [(0, b"before")]


def test_why_not():
    d = Dtls().shake().say(*SAID)
    keys = KeyLog(d.log())
    assert decrypt_dtls(d.sent, KeyLog()).why == "no keys for this session"
    assert decrypt_dtls(d.sent, KeyLog(Dtls(master=bytes(48)).log())).why == "keys do not fit"
    assert decrypt_dtls(d.sent[8:], keys).why == decrypt_dtls([], keys).why == "no DTLS handshake in this stream"
    assert decrypt_dtls(d.sent[:3], keys).why == "no answer from the server"
    assert decrypt_dtls(d.sent[:6], keys).why == "nothing encrypted in this stream"
    odd = Dtls()
    odd.suite = 0x000A
    odd.send(0, odd.record(0, 22, *message(1, odd.hello(0), 0)))
    odd.send(1, odd.record(1, 22, *message(2, odd.hello(1), 0)))
    assert decrypt_dtls(odd.sent, KeyLog(odd.log())).why == "TLS_RSA_WITH_3DES_EDE_CBC_SHA (0x000a) not supported"
    new = Dtls(0x1301)
    new.send(0, new.record(0, 22, *message(1, new.hello(0), 0)))
    new.send(1, new.record(1, 22, *message(2, new.hello(1, more=_ext(43, b"\xfe\xfc")), 0)))
    assert decrypt_dtls(new.sent, KeyLog(new.log())).why == "DTLS 1.3 not supported"
    named = d.sent[:-6] + [(0, b"\x19\xfe\xfd" + bytes(7) + b"\x01id\x00\x10" + bytes(16))]
    assert decrypt_dtls(named, keys).why == "records with a connection ID are not read"


def test_damage_never_raises():
    d = Dtls().shake(size=60).say(*SAID)
    keys = KeyLog(d.log())
    rnd = random.Random(3)
    for _ in range(400):
        sent = [(who, bytearray(body)) for who, body in d.sent]
        for _ in range(rnd.randrange(1, 8)):
            body = rnd.choice(sent)[1]
            if body:
                at = rnd.randrange(len(body))
                if rnd.random() < 0.3:
                    del body[at:]
                else:
                    body[at] = rnd.choice((0, 255, rnd.randrange(256)))
        r = tlsdec._decrypt_dtls(sent, keys, None, 1 << 20)
        assert r.ok or r.why


def test_hostile_fragments_take_no_time():
    d = Dtls()
    hello = d.hello(0)
    sent = [(0, d.record(0, 22, *message(1, hello, 0)))]
    whole = 1 << 20
    for number in range(30000):
        at = whole - 1 - number * 2
        sent.append((1, d.record(1, 22, b"\x0b" + whole.to_bytes(3, "big") + b"\0\1" + at.to_bytes(3, "big") + b"\0\0\1x")))
        sent.append((1, d.record(1, 22, *message(11, certificates(b"%d" % number), number))))
    start = time.time()
    assert not decrypt_dtls(sent, KeyLog(d.log())).ok
    assert time.time() - start < 10


def written(tmp_path, sent, name="d"):
    path = tmp_path / (name + ".pcap")
    w = CaptureWriter(str(path))
    ends = (("10.0.0.5", 40000), ("203.0.113.9", 4433))
    for n, (who, body) in enumerate(sent):
        (src, sport), (dst, dport) = ends[who], ends[1 - who]
        w.write(1700000000 + n, eth(ipv4(ip4(src), ip4(dst), 17, udp(sport, dport, body))))
    w.close()
    s, reader = opened(path, tmp_path / name)
    return path, s, reader


def test_items_and_the_stream_of_a_capture(tmp_path):
    ask = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07private\x04test\x00\x00\x01\x00\x01"
    d = Dtls().shake(size=300).say((0, ask), (0, ask))
    _, s, reader = written(tmp_path, d.sent)
    found, _ = extract.items(s, reader, 0)
    assert [i["kind"] for i in found] == ["tls", "tls", "cert"] and dict(found[0]["fields"])["ja4"].startswith("dd2d0101")
    assert found[1]["text"] == "server hello DTLS 1.2" and extract.worth(s, [0]) == [0]
    s.keys = KeyLog(Dtls(master=bytes(48)).log())
    found, _ = extract.items(s, reader, 0)
    assert found[-1]["text"] == "not decrypted" and found[-1]["info"] == "keys do not fit"
    s.keys = KeyLog(d.log())
    found, _ = extract.items(s, reader, 0)
    assert found[0]["text"] == "decrypted" and found[0]["info"].startswith("DTLS 1.2 · TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    assert [i["kind"] for i in found].count("cert") == 1
    talk, r = extract.clear(s, reader, 0)
    assert r.ok and talk.chunks == [[0, ask], [0, ask]] and talk.time(0, len(ask)) > talk.time(0, 0)


@pytest.mark.skipif(not os.path.isfile(TSHARK), reason="no tshark")
@pytest.mark.parametrize("suite", KINDS[:2] + KINDS[3:-1])
def test_tshark_reads_the_same(tmp_path, suite):
    d = Dtls(suite).shake(size=200).say(*READ)
    log = tmp_path / "keys.log"
    log.write_text(d.log())
    path, _, _ = written(tmp_path, d.sent)
    got = subprocess.run([TSHARK, "-r", str(path), "-o", "tls.keylog_file:%s" % log, "-Y", "dtls.app_data", "-T", "fields", "-e", "data.data"],
                         capture_output=True, text=True).stdout.split()
    assert [H(line) for line in got] == [body for _, body in decrypt_dtls(d.sent, KeyLog(d.log())).chunks] == [body for _, body in READ]
