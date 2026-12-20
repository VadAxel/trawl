"""A stream read out of its packets: what is data, what is missing and in which order it came."""

import random
import time

import pytest

from py_func import extract
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp
from tests.test_extract import opened

A, B = ip4("10.0.0.1"), ip4("10.0.0.2")
SYN, ACK, PUSH = 0x02, 0x10, 0x18
ASK = [b"GET /file%d HTTP/1.1\r\nHost: test.example\r\n\r\n" % i for i in range(4)]
ANSWER = [b"HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n" + bytes([65 + i]) * 300 for i in range(4)]


class Wire:
    """One TCP conversation written segment by segment; each segment acknowledges what the other end has sent."""

    def __init__(self, path, handshake=True, start=(1000, 5000), snaplen=262144, carry=None):
        self.path = str(path)
        self.w = CaptureWriter(self.path, snaplen=snaplen)
        self.carry = carry or (lambda packet: [packet])
        self.t = 100.0
        self.first = list(start)
        self.seq = list(start)
        if handshake:
            self.seg(0, flags=SYN)
            self.seg(1, flags=SYN | ACK)
            self.seg(0, flags=ACK)

    def frame(self, side, data, seq, flags):
        ends, ports = ((A, B), (40000, 80)) if side == 0 else ((B, A), (80, 40000))
        return ipv4(ends[0], ends[1], 6, tcp(ports[0], ports[1], flags, data, seq=seq & 0xFFFFFFFF,
                                             ack=self.seq[1 - side] & 0xFFFFFFFF))

    def put(self, packet):
        for carried in self.carry(packet):
            self.t += 0.01
            self.w.write(self.t, eth(carried))

    def seg(self, side, data=b"", at=None, flags=PUSH):
        """A segment at the next sequence number, or a stray one ``at`` another that moves nothing."""
        self.put(self.frame(side, data, self.seq[side] if at is None else at, flags))
        if at is None:
            self.seq[side] += len(data) + (1 if flags & SYN else 0)

    def unseen(self, side, size):
        """Bytes that crossed the wire and are not in the capture."""
        self.seq[side] += size

    def session(self, tmp_path):
        self.w.close()
        return opened(self.path, tmp_path)

    def talk(self, tmp_path, cap=extract.CAP):
        s, reader = self.session(tmp_path)
        assert s.n == 1
        return extract.read(s, reader, 0, cap)


class Shuffled(Wire):
    """The same conversation as it is captured where packets overtake each other: after the handshake each one
    lands up to ``window`` places late."""

    def __init__(self, path, window, seed):
        self.window, self.rnd, self.sent = window, random.Random(seed), []
        super().__init__(path)

    def put(self, packet):
        self.sent.append(packet)

    def session(self, tmp_path):
        places = [n + (self.rnd.uniform(0, self.window) if n > 2 else 0) for n in range(len(self.sent))]
        for _, packet in sorted(zip(places, self.sent), key=lambda placed: placed[0]):
            Wire.put(self, packet)
        return super().session(tmp_path)


def said(t):
    return [(side, bytes(body)) for side, body in t.chunks]


def exchanges(c):
    """Four requests, each answered in segments of 100 bytes and acknowledged."""
    for ask, answer in zip(ASK, ANSWER):
        c.seg(0, ask)
        for at in range(0, len(answer), 100):
            c.seg(1, answer[at:at + 100])
        c.seg(0, flags=ACK)
    return c


def listed(c, folder):
    folder.mkdir()
    s, reader = c.session(folder)
    assert s.n == 1
    found, t = extract.items(s, reader, 0)
    return [(i["kind"], i["text"], i["info"], i.get("data")) for i in found], t


@pytest.mark.parametrize("window", [2, 9, 40])
@pytest.mark.parametrize("seed", range(4))
def test_packets_captured_out_of_order_give_the_same_items(tmp_path, window, seed):
    items, t = listed(exchanges(Wire(tmp_path / "sent.pcap")), tmp_path / "sent")
    shuffled, late = listed(exchanges(Shuffled(tmp_path / "seen.pcap", window, seed)), tmp_path / "seen")
    assert len([i for i in items if i[0] == "file"]) == 4
    assert shuffled == items and said(late) == said(t)
    assert not late.lost and late.gaps == [[], []]


def test_data_acknowledged_before_it_is_captured_is_not_lost(tmp_path):
    c = Wire(tmp_path / "ack.pcap")
    c.seg(0, ASK[0])
    answer = c.frame(1, ANSWER[0], c.seq[1], PUSH)
    c.unseen(1, len(ANSWER[0]))
    c.seg(0, flags=ACK)
    c.seg(0, ASK[1])
    c.put(answer)
    c.seg(1, ANSWER[1])
    t = c.talk(tmp_path)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0]), (0, ASK[1]), (1, ANSWER[1])] and not t.lost and t.gaps == [[], []]


def test_a_segment_fills_its_hole_however_late_it_comes(tmp_path):
    c = Wire(tmp_path / "fill.pcap")
    c.seg(0, ASK[0])
    start = c.frame(1, ANSWER[0][:100], c.seq[1], PUSH)
    c.unseen(1, 100)
    c.seg(1, ANSWER[0][100:])
    c.seg(0, flags=ACK)
    for ask, answer in zip(ASK[1:], ANSWER[1:]):
        c.seg(0, ask)
        c.seg(1, answer)
    c.put(start)
    t = c.talk(tmp_path)
    assert said(t) == [(side, body) for pair in zip(ASK, ANSWER) for side, body in enumerate(pair)]
    assert not t.lost and t.gaps == [[], []]


class Unacknowledged(Wire):
    """A conversation written by something that numbers no acknowledgements."""

    def frame(self, side, data, seq, flags):
        ends, ports = ((A, B), (40000, 80)) if side == 0 else ((B, A), (80, 40000))
        return ipv4(ends[0], ends[1], 6, tcp(ports[0], ports[1], flags, data, seq=seq & 0xFFFFFFFF, ack=1))


@pytest.mark.parametrize("start", [(1000, 3000000000), (3000000000, 1000), (0, 0)])
def test_acknowledgements_that_say_nothing_change_no_order(tmp_path, start):
    c = Unacknowledged(tmp_path / "deaf.pcap", start=start)
    for ask, answer in zip(ASK, ANSWER):
        c.seg(0, ask)
        c.seg(1, answer[:150])
        c.seg(1, answer[150:])
    t = c.talk(tmp_path)
    assert said(t) == [(side, body) for pair in zip(ASK, ANSWER) for side, body in enumerate(pair)] and not t.lost


def test_of_two_copies_with_other_bytes_the_first_captured_counts(tmp_path):
    c = Wire(tmp_path / "twice.pcap")
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    c.seg(0, b"x" * len(ASK[0]) + ASK[1], at=c.seq[0] - len(ASK[0]))
    c.unseen(0, len(ASK[1]))
    c.seg(1, ANSWER[1])
    assert said(c.talk(tmp_path)) == [(0, ASK[0]), (1, ANSWER[0]), (0, ASK[1]), (1, ANSWER[1])]


def test_an_answer_captured_before_its_request_comes_after_it(tmp_path):
    c = Wire(tmp_path / "early.pcap")
    ask = c.frame(0, ASK[0], c.seq[0], PUSH)
    c.unseen(0, len(ASK[0]))
    c.unseen(0, 1)
    c.seg(1, ANSWER[0][:200])
    c.put(ask)
    c.put(c.frame(0, b"", c.seq[0] - 1, ACK | 0x01))
    c.seg(1, ANSWER[0][200:])
    assert said(c.talk(tmp_path)) == [(0, ASK[0]), (1, ANSWER[0])]


def test_the_start_of_a_stream_may_be_captured_after_what_follows_it(tmp_path):
    c = Wire(tmp_path / "start.pcap", handshake=False, start=(1001, 5001))
    c.seg(0, ASK[0])
    c.seg(0, at=1000, flags=SYN)
    c.seg(1, at=5000, flags=SYN | ACK)
    c.seg(1, ANSWER[0][100:], at=5101)
    c.seg(1, ANSWER[0][:100])
    c.unseen(1, len(ANSWER[0]) - 100)
    c.seg(0, ASK[1])
    c.seg(1, ANSWER[1])
    t = c.talk(tmp_path)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0]), (0, ASK[1]), (1, ANSWER[1])] and not t.lost and t.gaps == [[], []]


def test_a_stream_first_seen_in_the_middle_takes_what_comes_from_before(tmp_path):
    c = Wire(tmp_path / "middle.pcap", handshake=False)
    c.seg(0, ASK[0])
    first = c.seq[1]
    c.seg(1, ANSWER[0][100:], at=first + 100)
    c.seg(1, ANSWER[0][:100], at=first)
    t = c.talk(tmp_path)
    assert bytes(t.data[1]) == ANSWER[0] and not t.lost and t.gaps == [[], []]


def test_a_keep_alive_after_the_handshake_is_no_data(tmp_path):
    c = Wire(tmp_path / "k.pcap")
    for _ in range(2):
        c.seg(0, b"\x00", at=c.seq[0] - 1, flags=ACK)
        c.seg(1, flags=ACK)
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    t = c.talk(tmp_path)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0])] and not t.lost


def test_a_keep_alive_at_the_start_of_the_capture_is_no_data(tmp_path):
    c = Wire(tmp_path / "k.pcap", handshake=False)
    for side in (0, 0):
        c.seg(side, b"\x00", at=c.seq[side] - 1, flags=ACK)
        c.seg(1 - side, flags=ACK)
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    c.seg(0, b"\x00", at=c.seq[0] - 1, flags=ACK)
    s, reader = c.session(tmp_path)
    found, t = extract.items(s, reader, 0)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0])] and not t.lost
    assert [i["text"] for i in found if i["kind"] == "http"] == ["GET http://test.example/file0"]


def test_one_typed_byte_at_the_start_of_the_capture_is_data(tmp_path):
    c = Wire(tmp_path / "k.pcap", handshake=False)
    c.seg(0, b"l")
    c.seg(1, b"l")
    c.seg(0, b"s\r\n")
    assert said(c.talk(tmp_path)) == [(0, b"l"), (1, b"l"), (0, b"s\r\n")]


def test_what_follows_a_hole_comes_in_the_order_it_was_captured(tmp_path):
    c = Wire(tmp_path / "g.pcap")
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    c.unseen(0, len(ASK[1]))
    c.seg(1, ANSWER[1])
    c.seg(0, ASK[2])
    c.seg(1, ANSWER[2][:100])
    c.unseen(1, 150)
    c.seg(1, ANSWER[2][250:])
    c.seg(0, ASK[3])
    c.seg(1, ANSWER[3])
    t = c.talk(tmp_path)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0] + ANSWER[1]), (0, ASK[2]), (1, ANSWER[2][:100] + ANSWER[2][250:]),
                       (0, ASK[3]), (1, ANSWER[3])]
    assert t.gaps == [[[len(ASK[0]), len(ASK[1])]], [[len(ANSWER[0] + ANSWER[1]) + 100, 150]]] and t.lost == len(ASK[1]) + 150
    assert t.time(0, len(ASK[0])) < t.time(1, len(ANSWER[0] + ANSWER[1]) + 100) < t.time(0, len(ASK[0] + ASK[2]))


def test_a_segment_that_comes_megabytes_late_leaves_no_hole(tmp_path):
    body = bytes(range(256)) * (6 << 12)
    size = 60000
    c = Wire(tmp_path / "late.pcap")
    c.seg(0, ASK[0])
    start = c.seq[1]
    for at in range(0, len(body), size):
        if at != size:
            c.seg(1, body[at:at + size], at=start + at)
    c.seg(1, body[size:2 * size], at=start + size)
    t = c.talk(tmp_path)
    assert not t.lost and t.gaps == [[], []] and t.data[1] == body


def test_a_first_segment_that_comes_after_thousands_leaves_no_hole(tmp_path):
    parts = [b"%09d|" % i for i in range(5000)]
    c = Wire(tmp_path / "first.pcap")
    c.seg(0, ASK[0])
    start = c.seq[1]
    for i in list(range(1, len(parts))) + [0]:
        c.seg(1, parts[i], at=start + 10 * i)
    t = c.talk(tmp_path)
    assert not t.lost and t.data[1] == b"".join(parts)


@pytest.mark.parametrize("ahead", [1500000000, extract.WINDOW + 1])
def test_a_segment_far_outside_the_window_makes_no_hole(tmp_path, ahead):
    c = Wire(tmp_path / "stray.pcap")
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    c.seg(0, b"a segment with a wild sequence number", at=c.seq[0] + ahead)
    c.seg(0, ASK[1])
    c.seg(1, ANSWER[1])
    t = c.talk(tmp_path)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0]), (0, ASK[1]), (1, ANSWER[1])] and not t.lost and t.gaps == [[], []]


def test_a_late_copy_of_the_syn_makes_no_hole(tmp_path):
    c = Wire(tmp_path / "syn.pcap")
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    c.seg(0, at=c.first[0], flags=SYN)
    c.seg(1, at=c.first[1], flags=SYN | ACK)
    c.seg(0, ASK[1])
    c.seg(1, ANSWER[1])
    t = c.talk(tmp_path)
    assert said(t) == [(0, ASK[0]), (1, ANSWER[0]), (0, ASK[1]), (1, ANSWER[1])] and not t.lost and t.gaps == [[], []]


def test_a_new_connection_on_the_same_ports_starts_over(tmp_path):
    c = Wire(tmp_path / "again.pcap")
    c.seg(0, ASK[0])
    c.seg(1, ANSWER[0])
    c.seq = [77000, 400]
    c.seg(0, flags=SYN)
    c.seg(1, flags=SYN | ACK)
    c.seg(0, ASK[1])
    c.seg(1, ANSWER[1])
    s, reader = c.session(tmp_path)
    assert s.n == 2
    for i in range(2):
        t = extract.read(s, reader, i, extract.CAP)
        assert said(t) == [(0, ASK[i]), (1, ANSWER[i])] and not t.lost


def test_segments_cut_short_one_way_are_read_in_linear_time(tmp_path):
    count = 40000
    c = Wire(tmp_path / "cut.pcap", handshake=False, snaplen=94)
    for i in range(count):
        c.seg(1, b"%040d" % i + bytes(1420))
    s, reader = c.session(tmp_path)
    began = time.time()
    t = extract.read(s, reader, 0)
    assert time.time() - began < 4
    assert t.bytes == 40 * count and len(t.gaps[1]) == count - 1 and t.lost == 1420 * (count - 1)
    assert t.time(1, 40 * 20000) == pytest.approx(100.0 + 0.01 * 20001)


def test_what_waits_for_a_hole_is_bounded_by_the_cap(tmp_path):
    c = Wire(tmp_path / "hold.pcap", handshake=False)
    c.seg(1, b"begin")
    c.unseen(1, 10)
    start = c.seq[1]
    for i in range(40):
        c.seg(1, bytes([i]) * 1000, at=start + 1000 * i)
    t = c.talk(tmp_path, cap=20000)
    assert t.cut and t.lost == 10 and t.bytes == 20005


def fragments(src, dst, proto, payload, ident, size, options=b""):
    return [ipv4(src, dst, proto, payload[at:at + size], frag=(0x2000 if at + size < len(payload) else 0) | (at >> 3),
                 ident=ident, options=options) for at in range(0, len(payload), size)]


def test_a_fragment_cut_anywhere_is_skipped(tmp_path):
    path = str(tmp_path / "cut.pcap")
    w = CaptureWriter(path)
    body = bytes(range(200)) * 4
    whole = fragments(A, B, 17, udp(40000, 9999, body), 5, 400, options=bytes(40))
    for at, frame in enumerate(eth(p) for p in whole):
        w.write(1.0 + at, frame)
    late = eth(fragments(A, B, 17, udp(40000, 9999, body), 6, 400, options=bytes(40))[1])
    for cut in range(14, len(late), 3):
        w.write(10.0 + cut, late[:cut], len(late))
    w.close()
    s, reader = opened(path, tmp_path)
    talks = [extract.read(s, reader, flow) for flow in range(s.n)]
    assert [bytes(t.data[0]) for t in talks if t.bytes] == [body]
    for flow in range(s.n):
        extract.items(s, reader, flow)
    for cut in range(len(late)):
        assert extract._piece(late[:cut], b"\x04" + A + B + b"\x11\x00\x06") is None or cut >= 14 + 60


TUNNELS = {
    "vxlan": lambda inner: (17, synth.vxlan(eth(inner), 77)),
    "gre": lambda inner: (47, synth.gre(inner)),
    "gtp": lambda inner: (17, synth.gtpu(inner, 9)),
}


@pytest.mark.parametrize("tunnel", sorted(TUNNELS))
@pytest.mark.parametrize("backwards", [False, True])
def test_a_tunnel_packet_that_came_in_fragments_is_read(tmp_path, tunnel, backwards):
    """The stream inside a tunnel whose own packets were fragmented on the way is whole."""
    x, y = ip4("192.0.2.1"), ip4("192.0.2.2")
    body = b"".join(b"%07d " % i for i in range(400))
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    datagram = b"<" + bytes(range(250)) * 10 + b">"
    idents = iter(range(1, 1000))

    def through(packet):
        proto, outer = TUNNELS[tunnel](packet)
        ends = (x, y) if packet[12:16] == A else (y, x)
        parts = fragments(ends[0], ends[1], proto, outer, next(idents), 1000)
        return parts[::-1] if backwards else parts

    c = Wire(tmp_path / "t.pcap", carry=through)
    c.seg(0, ASK[0])
    for at in range(0, len(answer), 1400):
        c.seg(1, answer[at:at + 1400])
    c.put(ipv4(A, B, 17, udp(40001, 9999, datagram)))
    s, reader = c.session(tmp_path)
    assert s.n == 2
    t = extract.read(s, reader, s.match("proto:tcp")[0])
    assert said(t) == [(0, ASK[0]), (1, answer)] and not t.lost
    assert said(extract.read(s, reader, s.match("proto:udp")[0])) == [(0, datagram)]
    files = [i for i in extract.items(s, reader, s.match("proto:tcp")[0])[0] if i["kind"] == "file"]
    assert [f["data"] for f in files] == [body]
