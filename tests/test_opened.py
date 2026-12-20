"""What a key log opens: when the plaintext arrived, which protocol it is, and how much of it was opened."""

import random
import ssl

import pytest

from py_func import decode, extract
from py_func.tlsdec import KeyLog
from tests import test_tlsdec
from tests.synth import CaptureWriter, eth, ipv4, tcp
from tests.test_extract import EXE, Conn, by_kind, got, opened
from tests.test_tlsdec import Fake13, connect

pki = test_tlsdec.pki

CLIENT, SERVER = "10.0.0.5", "203.0.113.9"
SECRET = ("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")


class Sealed:
    """A TLS 1.3 session that names no protocol, written to a conversation record by record."""

    def __init__(self, c):
        self.c, self.f = c, Fake13()
        self.written, self.at = 0, [0, 0]
        self.f.seal(1, "SERVER_HANDSHAKE_TRAFFIC_SECRET", 22, self.f.message(8, b"\x00\x00") + self.f.message(20, bytes(self.f.size)))
        self.f.client_finished()
        self.flush()

    def flush(self):
        for side, n in self.f.order[self.written:]:
            self.c.say(side, bytes(self.f.raw[side][self.at[side]:self.at[side] + n]))
            self.at[side] += n
        self.written = len(self.f.order)

    def say(self, side, text):
        self.f.seal(side, SECRET[side], 23, text)
        self.flush()
        return self.c.t


def imap_on_its_own_port(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, CLIENT, SERVER, 40000, 21993)
    tls = Sealed(c)
    for side, line in ((1, b"* OK IMAP4rev1 ready\r\n"), (0, b"a1 LOGIN axel hunter2\r\n"), (1, b"a1 OK logged in\r\n")):
        tls.say(side, line)
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    return s, reader, tls.f


def test_ftp_inside_tls_finds_its_data_connections_by_time(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, CLIENT, SERVER, 40000, 21)
    c.s2c(b"220 ready\r\n")
    c.c2s(b"AUTH TLS\r\n")
    asked = c.t
    c.s2c(b"234 Proceed\r\n")
    tls = Sealed(c)
    for side, line in ((0, b"USER axel\r\n"), (1, b"331 Password required\r\n"), (0, b"PASS hunter2\r\n"), (1, b"230 Logged in\r\n")):
        tls.say(side, line)
    for name, data in ((b"lost.bin", b""), (b"kept.bin", EXE)):
        tls.say(0, b"PASV\r\n")
        tls.say(1, b"227 Entering Passive Mode (203,0,113,9,195,80)\r\n")
        tls.say(0, b"RETR " + name + b"\r\n")
        tls.say(1, b"150 Opening\r\n")
        if data:
            d = Conn(w, CLIENT, SERVER, 40002, 50000, t=c.t + 0.1)
            d.s2c(data)
            d.close()
            c.t = d.t
        c.t += 30
        done = tls.say(1, b"226 Transfer complete\r\n")
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    s.keys = tls.f.log()
    items = got(s, reader, 21)[0]
    assert [i["text"] for i in by_kind(items, "login")] == ["axel / hunter2"]
    assert [(f["text"], f["info"]) for f in by_kind(items, "file")] == [
        ("lost.bin", "download, data not captured"), ("kept.bin", "download, 3.0 kB")]
    plain = extract.clear(s, reader, s.match("port:21")[0])[0]
    assert plain.time(0, 0) == pytest.approx(asked) and plain.time(1, plain.data[1].rindex(b"226 ")) == pytest.approx(done)
    for side in (0, 1):
        where, when = plain.at[side]
        assert len(where) == len(when) > 4 and list(where) == sorted(where) and list(when) == sorted(when)


def test_the_server_may_say_what_is_inside_tls(tmp_path):
    s, reader, f = imap_on_its_own_port(tmp_path)
    s.keys = f.log()
    items = got(s, reader, 21993)[0]
    assert items[0]["text"] == "decrypted" and [i["text"] for i in by_kind(items, "login")] == ["axel / hunter2"]


def test_a_session_opened_on_one_side_only_is_partly_decrypted(tmp_path):
    s, reader, f = imap_on_its_own_port(tmp_path)
    s.keys = f.log(without=SECRET[:1])
    items = got(s, reader, 21993)[0]
    assert items[0]["kind"] == "tls" and items[0]["text"] == "partly decrypted" and "no keys" in items[0]["info"]
    assert not by_kind(items, "login")


class Shuffled:
    """A capture whose packets change places within a short window; the times stay those of the order they were sent in."""

    def __init__(self, path, window, seed=7):
        self.w, self.window, self.shuffle = CaptureWriter(str(path)), window, random.Random(seed).shuffle
        self.times, self.frames = [], []

    def write(self, t, frame):
        self.times.append(t)
        self.frames.append(frame)

    def close(self):
        for i in range(0, len(self.frames), self.window):
            near = self.frames[i:i + self.window]
            self.shuffle(near)
            self.frames[i:i + self.window] = near
        for t, frame in zip(self.times, self.frames):
            self.w.write(t, frame)
        self.w.close()


class Acking(Conn):
    """A conversation whose segments acknowledge what the other side had sent by then, as real ones do."""

    def _frame(self, side, flags, data, seq):
        ends = ((self.c, self.cp), (self.s, self.sp))
        (src, sport), (dst, dport) = ends[side], ends[1 - side]
        return eth(ipv4(src, dst, 6, tcp(sport, dport, flags, data, seq=seq, ack=self.seq[1 - side])))


def shown(s, reader, flow):
    """What the items and the stream of a flow say: kinds and texts, the bytes of each direction, whose turn it was."""
    plain = extract.clear(s, reader, flow)[0]
    return ([(i["kind"], i["text"], i["info"]) for i in extract.items(s, reader, flow)[0]],
            [bytes(d) for d in plain.data], [(side, len(body)) for side, body in plain.chunks])


def as_captured(tmp_path, name, window, port, write, keys):
    folder = tmp_path / ("%s-%d" % (name, window))
    folder.mkdir()
    w = Shuffled(folder / "c.pcap", window)
    c = Acking(w, CLIENT, SERVER, 40000, port, mss=300)
    write(c)
    c.close()
    w.close()
    s, reader = opened(folder / "c.pcap", folder)
    s.keys = keys
    return s, reader, s.match("port:%d" % port)[0]


@pytest.mark.parametrize("kw", [{}, {"hi": ssl.TLSVersion.TLSv1_2}], ids=["tls13", "tls12"])
def test_shuffled_segments_decrypt_the_same(pki, tmp_path, kw):
    peer = connect(pki, **kw).talk()

    def write(c):
        at = [0, 0]
        for side, n in peer.order:
            c.say(side, bytes(peer.raw[side][at[side]:at[side] + n]))
            at[side] += n

    straight = shown(*as_captured(tmp_path, "web", 1, 443, write, KeyLog.load(pki["log"])))
    assert straight[0][0][1] == "decrypted" and straight[1] == [b"".join(d for side, d in peer.said if side == who) for who in (0, 1)]
    for window in (3, 6):
        assert shown(*as_captured(tmp_path, "web", window, 443, write, KeyLog.load(pki["log"]))) == straight


def test_a_session_the_scan_could_not_name_is_opened_in_the_stream_as_well(tmp_path):
    sealed = []

    def write(c):
        c.s2c(b"* OK IMAP4rev1 ready\r\n")
        c.c2s(b"a1 STARTTLS\r\n")
        c.s2c(b"a1 OK begin TLS\r\n")
        tls = Sealed(c)
        for side, line in ((0, b"a2 LOGIN axel hunter2\r\n"), (1, b"a2 OK logged in\r\n"), (0, b"a3 LOGOUT\r\n"), (1, b"* BYE\r\n")):
            tls.say(side, line)
        sealed.append(tls.f)

    s, reader, flow = as_captured(tmp_path, "mail", 1, 21143, write, None)
    s.keys = sealed[0].log()
    straight = shown(s, reader, flow)
    assert extract.APPS[s.store.app[flow]] == "imap" and ("login", "axel / hunter2", "IMAP " + SERVER) in straight[0]
    for window, scanned in ((3, ""), (4, "tls")):
        s, reader, flow = as_captured(tmp_path, "mail", window, 21143, write, None)
        s.keys = sealed[-1].log()
        s.store.app[flow] = extract.APPS.index(scanned)
        assert shown(s, reader, flow) == straight
        assert decode.stream(s, reader, flow)["tls"]["ok"]
