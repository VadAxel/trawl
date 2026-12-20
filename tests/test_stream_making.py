"""How packets become streams, and what the scan says about input it cannot read."""

import random
import struct

import pytest

from py_func.proto import SERVER_PORTS
from tests import synth
from tests import test_engines as engines
from tests.synth import CaptureWriter, eth, ip4, ip6, ipv4, ipv6, tcp, udp
from tests.test_engines import _many_flows, _real_frames, _store, same

pytestmark = engines.pytestmark

OUT_A, OUT_B = ip4("192.0.2.1"), ip4("192.0.2.2")
CLIENT, SERVER = ip4("10.0.0.1"), ip4("10.0.0.2")


def _numbers(flags, back):
    """Sequence and acknowledgement number of a segment of a talk opened by SYN 1000 and SYN-ACK 5000."""
    mine, theirs = (5000, 1000) if back else (1000, 5000)
    return mine + (not flags & 0x02), theirs + 1 if flags & 0x10 else 0


class Tunnelled:
    """A capture of TCP segments between CLIENT and SERVER:80, each inside a tunnel with an id."""

    def __init__(self, path):
        self.w = CaptureWriter(str(path))
        self.t = 1000.0

    def seg(self, port, kind, tid, flags, back=False, wait=0.01, payload=b"", seq=None, ack=None):
        self.t += wait
        numbers = _numbers(flags, back)
        l4 = tcp(*((80, port) if back else (port, 80)), flags, payload,
                 numbers[0] if seq is None else seq, numbers[1] if ack is None else ack)
        inner = ipv4(SERVER, CLIENT, 6, l4) if back else ipv4(CLIENT, SERVER, 6, l4)
        src, dst = (OUT_B, OUT_A) if back else (OUT_A, OUT_B)
        if kind == "gre":
            outer = ipv4(src, dst, 47, synth.gre(inner, key=tid))
        elif kind == "geneve":
            outer = ipv4(src, dst, 17, synth.geneve(eth(inner), tid))
        else:
            outer = ipv4(src, dst, 17, synth.vxlan(eth(inner), tid))
        self.w.write(self.t, eth(outer))


def _rows(st):
    return sorted((st.ap[i], st.tid[i], st.pka[i], st.pkb[i]) for i in range(st.n))


@pytest.mark.parametrize("kind, out_id, back_id", [
    ("gre", 1, 2), ("gre", 0x123411, 0x123477), ("gre", 0, 0x2000000), ("vxlan", 20, 10), ("geneve", 5, 6)])
def test_a_conversation_under_two_tunnel_ids_is_one_stream(tmp_path, kind, out_id, back_id):
    path = tmp_path / "t.pcap"
    net = Tunnelled(path)
    talk = ((0x02, False), (0x12, True), (0x10, False), (0x18, False), (0x18, True), (0x11, False), (0x11, True))
    for flags, back in talk + talk[:3]:
        net.seg(40000, kind, back_id if back else out_id, flags, back)
    for flags, back in ((0x12, True), (0x02, False), (0x10, False)) * 2:
        net.seg(40001, kind, back_id if back else out_id, flags, back, wait=1.0)
    net.w.close()
    st = _store(path, tmp_path)
    assert _rows(st) == [(40000, out_id + 1, 2, 1), (40000, out_id + 1, 4, 3), (40001, back_id + 1, 4, 2)]
    assert list(st.syn) == [1, 1, 1]


def test_tunnel_ids_still_keep_what_is_not_one_conversation_apart(tmp_path):
    path = tmp_path / "t.pcap"
    net = Tunnelled(path)
    net.seg(40000, "vxlan", 100, 0x02), net.seg(40000, "vxlan", 200, 0x02)
    net.seg(40000, "vxlan", 200, 0x12, True), net.seg(40000, "vxlan", 100, 0x12, True)
    net.seg(40001, "vxlan", 100, 0x02), net.seg(40001, "vxlan", 200, 0x12, True, wait=200.0)
    net.seg(40002, "gre", 1, 0x10), net.seg(40002, "gre", 2, 0x10)
    net.seg(40003, "vxlan", 7, 0x02), net.seg(40003, "geneve", 8, 0x12, True)
    net.w.close()
    assert _rows(_store(path, tmp_path)) == [
        (40000, 101, 1, 1), (40000, 201, 1, 1), (40001, 101, 1, 0), (40001, 201, 0, 1),
        (40002, 2, 1, 0), (40002, 3, 1, 0), (40003, 8, 1, 0), (40003, 9, 0, 1)]


class Tagged:
    """A capture of TCP segments between CLIENT and SERVER:80, each under the VLAN tags it is given."""

    def __init__(self, path):
        self.w = CaptureWriter(str(path))
        self.t = 1000.0

    def seg(self, port, tags, flags, back=False, wait=0.01, payload=b"", seq=None, cut=None, ack=None):
        self.t += wait
        numbers = _numbers(flags, back)
        seq, ack = numbers[0] if seq is None else seq, numbers[1] if ack is None else ack
        if back:
            packet = ipv4(SERVER, CLIENT, 6, tcp(80, port, flags, payload, seq, ack))
        else:
            packet = ipv4(CLIENT, SERVER, 6, tcp(port, 80, flags, payload, seq, ack))
        frame = eth(packet, vlan=tags)
        self.w.write(self.t, frame if cut is None else frame[:14 + 20 + cut], len(frame))


def _tagged_rows(st):
    return sorted((st.ap[i], st.vlan[i], st.pka[i], st.pkb[i]) for i in range(st.n))


TALK = ((0x02, False), (0x12, True), (0x10, False), (0x18, False), (0x18, True), (0x11, False), (0x11, True))


def test_the_same_addresses_and_ports_under_two_vlans_are_two_streams(tmp_path):
    path = tmp_path / "v.pcap"
    net = Tagged(path)
    worlds = (None, (10,), (20,), (100, 200), (100, 201))
    for flags, back in TALK[:5]:
        for tags in worlds:
            net.seg(40000, tags, flags, back, payload=b"x" * (flags == 0x18))
    net.w.close()
    st = _store(path, tmp_path)
    assert _tagged_rows(st) == [(40000, vlan, 3, 2) for vlan in (0, 10, 20, 100, 100)]
    assert list(st.syn) == [1] * 5


@pytest.mark.parametrize("out_tags, back_tags", [
    ((5,), (6,)), (None, (7,)), ((7,), None), ((100, 200), (100,)), ((100, 200), (100, 201))])
def test_a_conversation_whose_directions_carry_different_vlans_is_one_stream(tmp_path, out_tags, back_tags):
    path = tmp_path / "v.pcap"
    net = Tagged(path)
    for flags, back in TALK + TALK[:3]:
        net.seg(40000, back_tags if back else out_tags, flags, back)
    for flags, back in ((0x12, True), (0x02, False), (0x10, False)) * 2:
        net.seg(40001, back_tags if back else out_tags, flags, back, wait=1.0)
    net.w.close()
    st = _store(path, tmp_path)
    out_vlan, back_vlan = (out_tags or (0,))[0], (back_tags or (0,))[0]
    assert _tagged_rows(st) == [(40000, out_vlan, 2, 1), (40000, out_vlan, 4, 3), (40001, back_vlan, 4, 2)]
    assert list(st.syn) == [1, 1, 1]


def test_vlans_still_keep_what_is_not_one_conversation_apart(tmp_path):
    path = tmp_path / "v.pcap"
    net = Tagged(path)
    net.seg(40000, (100,), 0x02), net.seg(40000, (200,), 0x02)
    net.seg(40000, (200,), 0x12, True), net.seg(40000, (100,), 0x12, True)
    net.seg(40001, (100,), 0x02), net.seg(40001, (200,), 0x12, True, wait=200.0)
    net.seg(40002, (1,), 0x10), net.seg(40002, (2,), 0x10), net.seg(40002, None, 0x10)
    net.seg(40003, None, 0x02), net.seg(40003, (9,), 0x12, True, wait=200.0)
    inner = eth(ipv4(CLIENT, SERVER, 6, tcp(40004, 80, 0x02)))
    net.w.write(net.t + 0.01, eth(ipv4(OUT_A, OUT_B, 17, synth.vxlan(inner, 7))))
    net.seg(40004, (8,), 0x12, True, wait=0.02)
    net.w.close()
    assert _tagged_rows(_store(path, tmp_path)) == [
        (40000, 100, 1, 1), (40000, 200, 1, 1), (40001, 100, 1, 0), (40001, 200, 0, 1),
        (40002, 0, 1, 0), (40002, 1, 1, 0), (40002, 2, 1, 0), (40003, 0, 1, 0), (40003, 9, 0, 1),
        (40004, 0, 1, 0), (40004, 8, 0, 1)]


def test_a_syn_with_another_sequence_number_after_data_is_a_new_stream(tmp_path):
    path = tmp_path / "s.pcap"
    net = Tagged(path)
    for isn in (1000, 5000):
        net.seg(40000, None, 0x02, seq=isn), net.seg(40000, None, 0x12, True, seq=70)
        net.seg(40000, None, 0x18, payload=b"GET /%d HTTP/1.1\r\nHost: h%d\r\n\r\n" % (isn, isn), seq=isn + 1)
        net.seg(40000, None, 0x18, True, payload=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", seq=71)
    net.seg(40000, None, 0x02, seq=5000)
    for isn in range(20):
        net.seg(40001, None, 0x02, seq=isn * 1000)
    net.seg(40002, None, 0x02, seq=1), net.seg(40002, None, 0x12, True), net.seg(40002, None, 0x10, seq=2)
    net.seg(40002, None, 0x02, seq=900)
    net.seg(40003, None, 0x18, payload=b"late", seq=50), net.seg(40003, None, 0x02, seq=9000)
    net.seg(40004, (5,), 0x02, seq=10), net.seg(40004, (6,), 0x18, True, payload=b"hello", ack=11)
    net.seg(40004, (5,), 0x02, seq=20), net.seg(40004, (6,), 0x12, True)
    net.w.close()
    st = _store(path, tmp_path)
    assert _tagged_rows(st) == [
        (40000, 0, 2, 2), (40000, 0, 3, 2), (40001, 0, 20, 0), (40002, 0, 3, 1), (40003, 0, 1, 0), (40003, 0, 1, 0),
        (40004, 5, 1, 1), (40004, 5, 1, 1)]
    names = sorted(st.strings[st.name[i]] for i in range(st.n) if st.ap[i] == 40000)
    assert names == ["h1000", "h5000"]


def test_a_syn_captured_after_packets_of_its_connection_starts_no_new_stream(tmp_path):
    path = tmp_path / "late.pcap"
    net = Tagged(path)
    net.seg(40000, None, 0x18, payload=b"early", seq=50), net.seg(40000, None, 0x02, seq=49)
    net.seg(40001, None, 0x14, True, seq=0, ack=778), net.seg(40001, None, 0x02, seq=777)
    net.seg(40002, None, 0x10, True, seq=9001, ack=323)
    net.seg(40002, None, 0x18, True, payload=b"banner", seq=9001, ack=323)
    net.seg(40002, None, 0x10, seq=323, ack=9007)
    net.seg(40002, None, 0x02, seq=300), net.seg(40002, None, 0x12, True, seq=9000, ack=301)
    net.seg(40002, None, 0x18, payload=b"q" * 22, seq=301, ack=9001)
    net.seg(40003, None, 0x18, payload=b"second", seq=2000), net.seg(40003, None, 0x18, payload=b"first", seq=1995)
    net.seg(40003, None, 0x02, seq=1994)
    net.seg(40004, None, 0x11, True, seq=600, ack=41), net.seg(40004, None, 0x02, seq=40)
    net.seg(40004, None, 0x11, seq=41, ack=601), net.seg(40004, None, 0x02, seq=40)
    net.seg(40005, None, 0x14, True, seq=0, ack=778), net.seg(40005, None, 0x02, seq=5 << 20)
    net.w.close()
    st = _store(path, tmp_path)
    assert _tagged_rows(st) == [
        (40000, 0, 2, 0), (40001, 0, 1, 1), (40002, 0, 3, 3), (40003, 0, 3, 0), (40004, 0, 1, 0), (40004, 0, 2, 1),
        (40005, 0, 0, 1), (40005, 0, 1, 0)]
    assert list(st.syn) == [1, 1, 1, 1, 1, 1, 0, 1]


def _in_vxlan(vni, back, proto, l4, flip=False):
    """A packet between CLIENT and SERVER under a VXLAN id, the tunnel running the other way if ``flip``."""
    inner = ipv4(SERVER, CLIENT, proto, l4) if back else ipv4(CLIENT, SERVER, proto, l4)
    out = (OUT_B, OUT_A) if back != flip else (OUT_A, OUT_B)
    return eth(ipv4(out[0], out[1], 17, synth.vxlan(eth(inner), vni)))


def _frame_streams(path, tmp_path, frames):
    w = CaptureWriter(str(path))
    for i, frame in enumerate(frames):
        w.write(1000.0 + i / 10, frame)
    w.close()
    return list(_store(path, tmp_path).pkt_flow())


def test_two_tenants_with_the_same_inner_addresses_are_never_one_stream(tmp_path):
    ping, pong = b"\x08\x00\xf7\xff\x00\x00\x00\x00", b"\x00\x00\xff\xff\x00\x00\x00\x00"
    ntp = udp(123, 123, b"\x23" + bytes(47))
    assert _frame_streams(tmp_path / "icmp.pcap", tmp_path, [
        _in_vxlan(100, False, 1, ping), _in_vxlan(200, True, 1, ping), _in_vxlan(200, False, 1, pong),
        _in_vxlan(100, False, 1, ping)]) == [0, 1, 1, 0]
    assert _frame_streams(tmp_path / "ntp.pcap", tmp_path, [
        _in_vxlan(100, False, 17, ntp), _in_vxlan(200, True, 17, ntp), _in_vxlan(100, True, 17, ntp),
        _in_vxlan(200, False, 17, ntp)]) == [0, 1, 0, 1]
    answer = b"HTTP/1.1 200 OK\r\nServer: other\r\n\r\n"
    assert _frame_streams(tmp_path / "tcp.pcap", tmp_path, [
        _in_vxlan(100, False, 6, tcp(40000, 80, 0x02, seq=100)),
        _in_vxlan(200, True, 6, tcp(80, 40000, 0x18, answer, seq=9000, ack=7000)),
        _in_vxlan(200, False, 6, tcp(40000, 80, 0x10, seq=7000, ack=9000 + len(answer)))]) == [0, 1, 1]


@pytest.mark.parametrize("first, then, joined", [
    ((0x02, b"", 100, 0), (0x12, b"", 9000, 101), True),
    ((0x02, b"", 100, 0), (0x12, b"", 9000, 102), False),
    ((0x02, b"", 100, 0), (0x14, b"", 0, 101), True),
    ((0x02, b"", 100, 0), (0x02, b"", 9000, 0), False),
    ((0x18, b"asked", 100, 9000), (0x10, b"", 9000, 105), True),
    ((0x18, b"asked", 100, 9000), (0x10, b"", 9000, 103), True),
    ((0x18, b"asked", 100, 9000), (0x10, b"", 9000, 106), False),
    ((0x18, b"asked", 100, 9000), (0x10, b"", 9000, 99), False),
    ((0x10, b"", 100, 9000), (0x18, b"sent", 9000, 100), True),
    ((0x10, b"", 100, 9000), (0x18, b"sent", 9000 + (1 << 20), 100), True),
    ((0x10, b"", 100, 9000), (0x18, b"sent", 9001 + (1 << 20), 100), False),
    ((0x10, b"", 100, 9000), (0x18, b"sent", (8999 - (1 << 20)) & 0xFFFFFFFF, 100), False),
    ((0x00, b"", 100, 0), (0x10, b"", 9000, 100), False)])
def test_the_other_direction_under_another_id_joins_only_what_it_acknowledges(tmp_path, first, then, joined):
    frames = [_in_vxlan(100, False, 6, tcp(40000, 80, *first)), _in_vxlan(200, True, 6, tcp(80, 40000, *then)),
              _in_vxlan(100, False, 6, tcp(40000, 80, 0x10, b"", 100, 9000)),
              _in_vxlan(200, True, 6, tcp(80, 40000, 0x10, b"", 9000, 100))]
    assert _frame_streams(tmp_path / "j.pcap", tmp_path, frames) == ([0, 0, 0, 0] if joined else [0, 1, 0, 1])
    tagged = [eth(ipv4(CLIENT, SERVER, 6, tcp(40000, 80, *first)), vlan=(5,)),
              eth(ipv4(SERVER, CLIENT, 6, tcp(80, 40000, *then)))]
    assert _frame_streams(tmp_path / "v.pcap", tmp_path, tagged) == ([0, 0] if joined else [0, 1])


@pytest.mark.parametrize("cut", [14, 19])
def test_a_tcp_header_cut_short_still_gives_its_flags(tmp_path, cut):
    path = tmp_path / "c.pcap"
    net = Tagged(path)
    for flags, back in TALK:
        net.seg(40000, None, flags, back, cut=cut)
    net.seg(40000, None, 0x02, seq=9, cut=cut)
    net.seg(40001, None, 0x02, cut=cut), net.seg(40001, None, 0x10, wait=300.0, cut=cut)
    net.seg(40002, None, 0x10, cut=8), net.seg(40002, None, 0x10, wait=300.0, cut=8)
    net.w.close()
    st = _store(path, tmp_path)
    assert _tagged_rows(st) == [(40000, 0, 1, 0), (40000, 0, 4, 3), (40001, 0, 2, 0), (40002, 0, 2, 0)]
    assert sorted(zip(st.ap, st.fla, st.flb, st.syn, st.mark, st.ja4t)) == [
        (40000, 0x02, 0, 1, 0, 0), (40000, 0x1B, 0x1B, 1, 0, 0), (40001, 0x12, 0, 1, 0, 0), (40002, 0, 0, 0, 0, 0)]


GATE = ip4("10.0.0.254")


def _route(kind, pointer, *hops):
    option = bytes((kind, 3 + 4 * len(hops), pointer)) + b"".join(hops)
    return option + b"\x00" * (-len(option) % 4)


@pytest.mark.parametrize("kind", [131, 137])
def test_a_source_routed_packet_belongs_to_the_stream_of_its_last_hop(tmp_path, kind):
    path = tmp_path / "r.pcap"
    w = CaptureWriter(str(path))
    ask = udp(47002, 47001, b"ask")
    w.write(100.0, eth(ipv4(CLIENT, GATE, 17, ask, options=_route(kind, 4, SERVER))))
    w.write(100.1, eth(ipv4(CLIENT, GATE, 17, ask, options=b"\x01" + _route(kind, 4, ip4("10.0.0.253"), SERVER)[:11])))
    w.write(100.2, eth(ipv4(CLIENT, SERVER, 17, ask, options=_route(kind, 8, GATE))))
    w.write(100.3, eth(ipv4(CLIENT, SERVER, 17, ask)))
    w.write(100.4, eth(ipv4(SERVER, CLIENT, 17, udp(47001, 47002, b"answer"))))
    w.write(100.5, eth(ipv4(CLIENT, SERVER, 17, ask, options=bytes((kind, 40, 4, 1)))))
    w.write(100.6, eth(ipv4(CLIENT, SERVER, 17, ask, options=bytes((7, 7, 4)) + GATE + b"\x00")))
    w.close()
    st = _store(path, tmp_path)
    assert (st.n, st.pka[0], st.pkb[0]) == (1, 6, 1)
    assert (st.ips[st.a[0]], st.ips[st.b[0]]) == (CLIENT, SERVER)


@pytest.mark.parametrize("tunnelled", [False, True])
def test_a_later_piece_of_a_udp_conversation_keeps_its_client(tmp_path, tunnelled):
    assert 47001 not in SERVER_PORTS and 47002 not in SERVER_PORTS
    path = tmp_path / "u.pcap"
    w = CaptureWriter(str(path))

    def say(ts, back):
        p = ipv4(SERVER, CLIENT, 17, udp(47001, 47002, b"pong")) if back else ipv4(CLIENT, SERVER, 17, udp(47002, 47001, b"p"))
        if tunnelled:
            p = ipv4(OUT_B, OUT_A, 17, synth.vxlan(eth(p), 5)) if back else ipv4(OUT_A, OUT_B, 17, synth.vxlan(eth(p), 5))
        w.write(ts, eth(p))

    say(100.0, False), say(100.1, True)
    say(400.0, True), say(400.1, True), say(400.2, False)
    say(700.0, False)
    say(1000.0, True)
    w.close()
    st = _store(path, tmp_path)
    assert [(st.ap[i], st.bp[i], st.pka[i], st.pkb[i]) for i in range(st.n)] == [
        (47002, 47001, 1, 1), (47002, 47001, 1, 2), (47002, 47001, 1, 0), (47002, 47001, 0, 1)]
    assert {(st.ips[st.a[i]], st.ips[st.b[i]]) for i in range(st.n)} == {(CLIENT, SERVER)}
    if tunnelled:
        assert {(st.ips[st.ta[i]], st.ips[st.tb[i]]) for i in range(st.n)} == {(OUT_A, OUT_B)}


def test_a_stream_met_under_a_third_vlan_is_renewed_under_the_same_two_in_both_engines(tmp_path):
    path = tmp_path / "t.pcap"
    net = Tagged(path)
    net.seg(40000, (5,), 0x02), net.seg(40000, None, 0x12, True), net.seg(40000, (5,), 0x11)
    net.seg(40000, (5,), 0x02), net.seg(40000, (6,), 0x12, True), net.seg(40000, (6,), 0x11, True)
    net.seg(40000, (6,), 0x02), net.seg(40000, None, 0x10)
    net.w.close()
    assert _tagged_rows(_store(path, tmp_path)) == [(40000, 5, 1, 2), (40000, 5, 2, 1), (40000, 6, 2, 0)]


@pytest.mark.parametrize("seed", range(12))
def test_both_engines_agree_on_streams_under_mixed_tags_and_ids(tmp_path, seed):
    rnd = random.Random(seed)
    path = tmp_path / "m.pcap"
    w = CaptureWriter(str(path))
    t = 1000.0
    for _ in range(600):
        t += rnd.choice((0.001, 0.01, 1.0, 130.0))
        port = 40000 + rnd.randrange(3)
        back = rnd.random() < 0.5
        if rnd.random() < 0.2:
            l4, proto = udp(80, port, b"u") if back else udp(port, 80, b"u"), 17
        else:
            flags = rnd.choice((0x02, 0x02, 0x12, 0x10, 0x18, 0x18, 0x11, 0x04))
            data = b"d" * rnd.randrange(1, 9) if flags == 0x18 else b""
            seq, ack = rnd.randrange(4), rnd.randrange(6)
            l4, proto = tcp(80, port, flags, data, seq, ack) if back else tcp(port, 80, flags, data, seq, ack), 6
        options = rnd.choice((b"", b"", b"", _route(131, 4, CLIENT if back else SERVER)))
        hop = GATE if options else CLIENT if back else SERVER
        packet = ipv4(SERVER if back else CLIENT, hop, proto, l4, options=options)
        wire = None
        if rnd.random() < 0.15:
            wire = len(packet)
            packet = packet[:len(packet) - len(l4) + rnd.choice((4, 8, 13, 14, 19))]
        kind = rnd.choice((None, None, None, "vxlan", "geneve"))
        if kind:
            wrap = synth.vxlan if kind == "vxlan" else synth.geneve
            packet = ipv4(OUT_B if back else OUT_A, OUT_A if back else OUT_B, 17, wrap(eth(packet), rnd.choice((1, 2))))
        frame = eth(packet, vlan=rnd.choice((None, None, (1,), (2,), (1, 2), (2, 1))))
        w.write(t, frame, None if wire is None else len(frame) + 40)
    w.close()
    assert same(path, tmp_path)["packets"] == 600


@pytest.mark.parametrize("server, client", [("10.0.0.2", "10.0.0.9"), ("10.0.0.9", "10.0.0.2")])
def test_a_stream_that_opens_with_a_syn_ack_is_listed_from_its_receiver(tmp_path, server, client):
    s, c = ip4(server), ip4(client)
    assert 47001 not in SERVER_PORTS and 47002 not in SERVER_PORTS
    path = tmp_path / "s.pcap"
    w = CaptureWriter(str(path))
    w.write(100.0, eth(ipv4(s, c, 6, tcp(47001, 47002, 0x12))))
    w.write(100.1, eth(ipv4(s, c, 6, tcp(47001, 47002, 0x18, b"hello"))))
    w.write(100.2, eth(ipv4(c, s, 6, tcp(47002, 47001, 0x10))))
    w.close()
    st = _store(path, tmp_path)
    assert (st.n, st.ap[0], st.bp[0], st.pka[0], st.pkb[0], st.syn[0]) == (1, 47002, 47001, 1, 2, 0)


def test_a_broadcast_or_multicast_address_is_never_the_client(tmp_path):
    path = tmp_path / "b.pcap"
    w = CaptureWriter(str(path))
    w.write(100.0, eth(ipv4(ip4("128.2.6.152"), ip4("255.255.255.255"), 17, udp(67, 68, bytes(240)))))
    w.write(101.0, eth(ipv4(ip4("10.0.0.1"), ip4("224.0.0.251"), 17, udp(53, 40000, b"x" * 30))))
    w.write(102.0, eth(ipv6(ip6("fe80::1"), ip6("ff02::1:2"), 17, udp(546, 547, b"x" * 30)), ethertype=0x86DD))
    w.write(103.0, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.7"), 17, udp(53, 40001, b"x" * 30))))
    w.write(104.0, eth(ipv4(ip4("224.0.0.5"), ip4("224.0.0.6"), 17, udp(53, 40002, b"x" * 30))))
    w.close()
    st = _store(path, tmp_path)
    assert sorted((st.ap[i], st.bp[i], st.pka[i]) for i in range(st.n)) == [
        (53, 40000, 1), (67, 68, 1), (546, 547, 1), (40001, 53, 0), (40002, 53, 0)]


def test_the_stream_limit_is_a_warning_with_numbers(tmp_path):
    path = str(tmp_path / "many.pcap")
    _many_flows(path, 100)
    meta = same(path, tmp_path, max_flows=16)
    assert meta["overflow_packets"] > 80
    assert meta["warnings"] == [
        "stream limit 16 reached: %d packets outside streams" % meta["overflow_packets"]]
    assert same(path, tmp_path, max_flows=1000, tag="y")["warnings"] == []


def _pktap(dlt, frame):
    return struct.pack("<III", 108, 1, dlt) + bytes(96) + frame


def _nflog(p):
    fields = struct.pack("<HH", 8, 1) + bytes(4) + struct.pack("<HH", 6, 10) + b"ab\x00\x00"
    return b"\x02\x00\x00\x00" + fields + struct.pack("<HH", 4 + len(p), 9) + p


RARE_LINKS = [
    (9, lambda p: b"\xff\x03\x00\x21" + p),
    (9, lambda p: b"\x21" + p),
    (50, lambda p: b"\xff\x03\x00\x21" + p),
    (204, lambda p: b"\x01\xff\x03\x00\x21" + p),
    (104, lambda p: b"\x0f\x00\x08\x00" + p),
    (242, lambda p: b"\x08\x00\x00\x00" + p),
    (10, lambda p: b"\x50" + bytes(12) + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + p),
    (240, lambda p: bytes(4) + eth(p)),
    (109, lambda p: struct.pack("<III", 2, 0x1000, 0) + p),
    (226, lambda p: bytes(24) + p),
    (117, lambda p: b"\x3d" + bytes(63) + p),
    (239, _nflog),
    (258, lambda p: _pktap(1, eth(p))),
    (258, lambda p: _pktap(12, p)),
    (258, lambda p: _pktap(0, struct.pack("<I", 2) + p)),
]


@pytest.mark.parametrize("index", range(len(RARE_LINKS)))
def test_ip_inside_the_less_common_link_types(tmp_path, index):
    linktype, wrap = RARE_LINKS[index]
    frame = wrap(engines._ip_frame())
    path = str(tmp_path / "lt.pcap")
    w = CaptureWriter(path, linktype=linktype)
    for i in range(5):
        w.write(1700000000 + i, frame)
        w.write(1700000000 + i + 0.5, frame[:i * 5])
        w.write(1700000000 + i + 0.7, frame[:len(frame) - 60 + i])
    w.close()
    st = _store(path, tmp_path)
    assert st.meta["warnings"] == []
    assert [(st.ap[i], st.bp[i], st.pka[i]) for i in range(st.n) if st.proto[i] == 17 and st.bp[i]] == [(1234, 5678, 5)]


@pytest.mark.parametrize("kinds, said", [
    ((189,), "2 packets of link type 189 (USB) not read"),
    ((189, 147, 258), "9 packets of 3 link types not read: 4 of 258 (PKTAP), 3 of 147, 2 of 189 (USB)"),
    ((189, 147, 258, 1000), "14 packets of 4 link types not read: 5 of 1000, 4 of 258 (PKTAP), 3 of 147, 2 of 189 (USB)"),
    (tuple(range(1000, 1300)), "600 packets of 300 link types not read: "
                               "2 of 1000, 2 of 1001, 2 of 1002, 2 of 1003, 592 of others")])
def test_link_types_that_are_not_read_are_one_warning(tmp_path, kinds, said):
    path = str(tmp_path / "u.pcapng")
    w = CaptureWriter(path, fmt="pcapng", linktype=kinds[0])
    for kind in kinds[1:]:
        w.add_interface(kind)
    more = len(kinds) if len(kinds) < 5 else 0
    packets = list(range(len(kinds))) * 2
    packets += [(iface + 1) % len(kinds) for iface in range(more) for _ in range((iface + 1) % more)]
    for i, iface in enumerate(packets):
        w.write(100.0 + i, _pktap(105, bytes(40)), iface=iface)
    w.close()
    assert same(path, tmp_path)["warnings"] == [said]


def _pcap_bytes(tmp_path, frames, **kw):
    path = str(tmp_path / "base.pcap")
    w = CaptureWriter(path, **kw)
    for i, frame in enumerate(frames):
        w.write(1700000000.25 + i, frame)
    w.close()
    with open(path, "rb") as fh:
        return fh.read()


def _block(btype, body):
    total = len(body) + 12
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def test_packets_on_an_interface_nobody_described_are_counted(tmp_path):
    frame = eth(engines._ip_frame())
    frame += bytes(-len(frame) % 4)
    path = tmp_path / "bad.pcapng"
    w = CaptureWriter(str(path), fmt="pcapng")
    w.write(1.0, frame)
    w.write(2.0, frame, iface=5)
    w.write(3.0, frame, iface=6)
    w.close()
    meta = same(path, tmp_path)
    assert meta["packets"] == 1 and meta["warnings"] == ["2 packets on an undescribed interface skipped"]
    size = len(frame)
    blocks = [_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
              _block(6, struct.pack("<IIIII", 0, 0, 1000, size, size) + frame),
              _block(3, struct.pack("<I", size) + frame),
              _block(2, struct.pack("<HHIIII", 0, 0, 0, 1000, size, size) + frame)]
    bare = tmp_path / "bare.pcapng"
    bare.write_bytes(b"".join(blocks[:2]))
    assert same(bare, tmp_path, tag="one")["warnings"] == ["1 packet on an undescribed interface skipped"]
    bare.write_bytes(b"".join(blocks))
    meta = same(bare, tmp_path, tag="all")
    assert meta["packets"] == 0 and meta["warnings"] == ["3 packets on an undescribed interface skipped"]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_a_second_file_header_is_not_a_packet(tmp_path, endian):
    raw = _pcap_bytes(tmp_path, _real_frames(20), endian=endian)
    path = tmp_path / "joined.pcap"
    path.write_bytes(raw * 3)
    meta = same(path, tmp_path)
    assert meta["packets"] == 60 and meta["warnings"] == [
        "3 captures in one file, all read", "2 packets out of time order, largest step back 19 s"]
    assert meta["last_ts"] == 1700000019.25 and not meta["damaged"] and not meta["truncated"]
    path.write_bytes(raw * 2)
    assert same(path, tmp_path, tag="two")["warnings"] == [
        "2 captures in one file, all read", "1 packet out of time order, largest step back 19 s"]
    other = bytearray(raw)
    other[20:24] = struct.pack(endian + "I", 101)
    path.write_bytes(raw + bytes(other))
    meta = same(path, tmp_path, tag="other")
    assert meta["packets"] == 20 and meta["truncated"] and meta["last_ts"] == 1700000019.25
    assert meta["warnings"] == ["a capture of another link type follows packet 20"]


@pytest.mark.parametrize("extra", [b"\x07", b"\x00", b"\x07\x07\x07\x07", b"\x00\x00\x00\x00"])
@pytest.mark.parametrize("nanos", [False, True])
def test_bytes_between_two_records_cost_no_packet(tmp_path, extra, nanos):
    frames = _real_frames()
    raw = _pcap_bytes(tmp_path, frames, nanos=nanos)
    for k in (1, 100, 298):
        at = 24 + sum(16 + len(frame) for frame in frames[:k])
        path = tmp_path / ("in%d.pcap" % k)
        path.write_bytes(raw[:at] + extra + raw[at:])
        meta = same(path, tmp_path, tag="k%d" % k)
        assert (meta["packets"], meta["damaged"], meta["skipped"]) == (300, 1, len(extra)), (k, meta["warnings"])
        assert meta["first_ts"] == 1700000000.25 and meta["last_ts"] == 1700000299.25


class Datagrams:
    """A capture of UDP datagrams between CLIENT and SERVER:53, each under its own tags or tunnel id."""

    def __init__(self, path):
        self.w = CaptureWriter(str(path))
        self.t = 1000.0

    def put(self, port, tags, back=False, wait=0.01, vni=None, name="one.example"):
        self.t += wait
        said = synth.dns_response(name, [ip4("192.0.2.9")]) if back else synth.dns_query(name)
        packet = ipv4(SERVER, CLIENT, 17, udp(53, port, said)) if back else ipv4(CLIENT, SERVER, 17, udp(port, 53, said))
        if vni is None:
            self.w.write(self.t, eth(packet, vlan=tags))
        else:
            ends = (OUT_B, OUT_A) if back else (OUT_A, OUT_B)
            self.w.write(self.t, eth(ipv4(*ends, 17, synth.vxlan(eth(packet, vlan=tags), vni))))


@pytest.mark.parametrize("out_tags, back_tags", [((34,), (47,)), (None, (7,)), ((7,), None), ((100, 200), (100, 201))])
def test_an_exchange_without_sequence_numbers_under_two_vlans_is_one_stream(tmp_path, out_tags, back_tags):
    path = tmp_path / "u.pcap"
    net = Datagrams(path)
    net.put(40000, out_tags), net.put(40000, back_tags, True)
    net.put(40000, out_tags, wait=181.0, name="two.example"), net.put(40000, back_tags, True, name="two.example")
    net.put(40001, back_tags, True), net.put(40001, out_tags), net.put(40001, out_tags), net.put(40001, back_tags, True)
    net.w.close()
    st = _store(path, tmp_path)
    out_vlan, back_vlan = (out_tags or (0,))[0], (back_tags or (0,))[0]
    assert _tagged_rows(st) == [(40000, out_vlan, 1, 1), (40000, out_vlan, 1, 1), (40001, back_vlan, 2, 2)]
    assert [st.strings[i] for i in st.name] == ["one.example", "two.example", "one.example"]


def test_datagrams_under_two_vlans_that_are_not_one_exchange_stay_apart(tmp_path):
    path = tmp_path / "u.pcap"
    net = Datagrams(path)
    net.put(40000, (1,)), net.put(40000, (2,)), net.put(40000, None)
    net.put(40001, (1,)), net.put(40001, (2,), True, wait=121.0)
    net.put(40002, (1,)), net.put(40002, (1,), True), net.put(40002, (2,), True)
    net.put(40003, (1,), vni=7), net.put(40003, (1,), True, vni=8)
    net.put(40004, (1,), vni=7), net.put(40004, (2,), True, vni=7)
    net.put(40005, None, vni=7), net.put(40005, (2,), True)
    net.w.close()
    st = _store(path, tmp_path)
    assert sorted((st.ap[i], st.tid[i], st.vlan[i], st.pka[i], st.pkb[i]) for i in range(st.n)) == [
        (40000, 0, 0, 1, 0), (40000, 0, 1, 1, 0), (40000, 0, 2, 1, 0), (40001, 0, 1, 1, 0), (40001, 0, 2, 0, 1),
        (40002, 0, 1, 1, 1), (40002, 0, 2, 0, 1), (40003, 8, 1, 1, 0), (40003, 9, 1, 0, 1), (40004, 8, 1, 1, 1),
        (40005, 0, 2, 0, 1), (40005, 8, 0, 1, 0)]


def test_pings_under_two_vlans_are_one_stream(tmp_path):
    path = tmp_path / "i.pcap"
    w = CaptureWriter(str(path))
    for i, (src, dst, kind, tag) in enumerate(((CLIENT, SERVER, b"\x08", 5), (SERVER, CLIENT, b"\x00", 6)) * 2):
        w.write(1000.0 + i, eth(ipv4(src, dst, 1, kind + bytes(63)), vlan=(tag,)))
    w.close()
    st = _store(path, tmp_path)
    assert [(st.proto[i], st.vlan[i], st.pka[i], st.pkb[i]) for i in range(st.n)] == [(1, 5, 2, 2)]
