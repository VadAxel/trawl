"""Search over the borders of packets: IP fragments, and TCP payloads in the order of their sequence numbers."""

import os
import random
import re
import struct

import pytest

from py_func import content
from tests.synth import CaptureWriter, eth, gre, ip4, ip6, ipv4, ipv6, tcp, udp
from tests.test_content import alts, digested, searched

A, B = ip4("10.7.0.1"), ip4("203.0.113.7")
A6, B6 = ip6("2001:db8::1"), ip6("2001:db8::2")
FF = b"\xff"


def fragments(proto, payload, size, ident=7, v6=False, wrap=None):
    """The frames of one IP datagram in fragments of ``size`` bytes (a multiple of 8) -> [(place, frame), ...]"""
    out = []
    for at in range(0, len(payload), size):
        part, more = payload[at:at + size], at + size < len(payload)
        if v6:
            packet = ipv6(A6, B6, 44, struct.pack("!BBHI", proto, 0, at | more, ident) + part)
        else:
            packet = ipv4(A, B, proto, part, frag=(at >> 3) | (0x2000 if more else 0), ident=ident)
        if wrap is not None:
            packet = wrap(packet)
        out.append((at, eth(packet, ethertype=0x86DD if v6 and wrap is None else 0x0800)))
    return out


def write(frames):
    def build(w):
        for n, frame in enumerate(frames):
            w.write(1.0 + n * 0.001, frame)
    return build


def segment(data, seq, sport=40000, flags=0x18):
    return eth(ipv4(A, B, 6, tcp(sport, 80, flags, data, seq=seq & 0xFFFFFFFF)))


def across(tmp_path, frames, term, regexes=(), **kw):
    """-> [(frame, what that frame holds of the match), ...] of the hits that go on in other packets, and the others"""
    hits, _, _, _ = searched(tmp_path, write(frames), alts("text", "=" + term)[:1] if term else [], regexes=regexes, **kw)
    named = [(h[0], frames[h[0]][h[1]:h[1] + h[3]]) for h in hits]
    return [n for n, h in zip(named, hits) if h[4]], [n for n, h in zip(named, hits) if not h[4]]


@pytest.mark.parametrize("v6", [False, True])
@pytest.mark.parametrize("order", [(0, 1, 2), (2, 1, 0), (1, 2, 0), (0, 2, 1), (1, 1, 0, 0, 2)])
def test_a_datagram_is_put_together(tmp_path, order, v6):
    data = b"." * 10 + b"FIRST-BORDER" + b"." * 16 + b"SECOND" + b"." * 4
    pieces = [f for _, f in fragments(17, udp(5000, 6000, data), 24, v6=v6)]
    assert len(pieces) == 3 and [k for k in range(3) if b"FIRST-BORDER" in pieces[k] or b"SECOND" in pieces[k]] == []
    frames = [pieces[k] for k in order]
    assert across(tmp_path, frames, "FIRST-BORDER") == ([(order.index(0), b"FIRST-")], [])
    assert across(tmp_path, frames, "SECOND") == ([(order.index(1), b"SE")], [])
    assert across(tmp_path, frames, None, [re.compile(rb"[A-Z]+-[A-Z]+|SE\w+")])[0] == sorted(
        [(order.index(0), b"FIRST-"), (order.index(1), b"SE")])


def test_a_match_over_three_fragments_and_what_is_whole_in_one(tmp_path):
    data = b"." * 14 + b"xx0123456789abcdef" + b"yy" + b"WHOLE" + b"." * 9
    frames = [f for _, f in fragments(17, udp(5000, 6000, data), 8)]
    assert across(tmp_path, frames, "xx0123456789abcdefyy") == ([(2, b"xx")], [])
    assert across(tmp_path, frames, None, [re.compile(rb"xx\w+")]) == ([(2, b"xx")], [])
    frames = [f for _, f in fragments(17, udp(5000, 6000, b"WHOLE" * 9), 40)]
    crossing, whole = across(tmp_path, frames, "WHOLE")
    assert len(crossing) == 1 and len(whole) == 8


def test_a_lost_fragment_joins_nothing_over_the_hole(tmp_path):
    pieces = [f for _, f in fragments(17, udp(5000, 6000, b"." * 12 + b"HALF" + b"." * 28 + b"DONE" + b"PAST" + b"." * 9), 8)]
    lost = pieces[:3] + pieces[4:]
    assert across(tmp_path, lost, "HALF" + "." * 20 + "DONE") == ([], [])
    assert across(tmp_path, lost, "DONEPAST") == ([(5, b"DONE")], [])


def test_a_fragmented_segment_goes_on_in_the_stream(tmp_path):
    said = b"." * 20 + b"INTO-THE-FRAGMENTS" + b"." * 30 + b"OUT-OF-THEM" + b"." * 20
    for wrap in (None, lambda p: ipv4(ip4("192.0.2.1"), ip4("192.0.2.2"), 47, gre(p))):
        plain = lambda data, seq: eth((wrap or bytes)(ipv4(A, B, 6, tcp(40000, 80, 0x18, data, seq=seq))))
        middle = [f for _, f in fragments(6, tcp(40000, 80, 0x18, said[25:75], seq=125), 24, wrap=wrap)]
        frames = [plain(said[:25], 100)] + middle[::-1] + [plain(said[75:], 175)]
        assert across(tmp_path, frames, "INTO-THE-FRAGMENTS") == ([(0, b"INTO-")], [])
        assert across(tmp_path, frames, "OUT-OF-THEM") == ([(1, b"OUT-OF-")], [])


def test_a_fragmented_tunnel_packet_is_opened(tmp_path):
    inner = lambda data, seq: ipv4(A, B, 6, tcp(40000, 80, 0x18, data, seq=seq))
    frames = [f for _, f in fragments(47, gre(inner(b"." * 40 + b"ONE-", 1)), 48)] + [eth(inner(b"TWO.", 45))]
    assert across(tmp_path, frames, "ONE-TWO") == ([(1, b"ONE-")], [])


def test_open_datagrams_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(content, "DATAGRAMS", 3)
    pairs = [[f for _, f in fragments(17, udp(5000, 6000, b"." * 12 + b"SPLIT" + b"." * 7), 24, ident=k)] for k in range(4)]
    frames = [p[0] for p in pairs] + [p[1] for p in pairs[1:] + pairs[:1]]
    assert [f for f, _ in across(tmp_path, frames, "SPLIT")[0]] == [1, 2, 3]
    monkeypatch.setattr(content, "DATAGRAM_BYTES", 60)
    assert [f for f, _ in across(tmp_path, frames, "SPLIT")[0]] == [2, 3]


def test_segments_join_by_sequence_number(tmp_path):
    first, second = b"the pass", b"word tail"
    for start in (1000, 0xFFFFFFFC):
        a, b = segment(first, start), segment(second, start + len(first))
        assert across(tmp_path, [a, b], "password") == ([(0, b"pass")], [])
        assert across(tmp_path, [b, a], "password") == ([(1, b"pass")], [])
        gap = segment(second, start + len(first) + 1460)
        assert across(tmp_path, [a, gap], "password") == ([], [])
        assert across(tmp_path, [a, a, b, b], "password") == ([(0, b"pass")], [])
        probe = segment(b"\0", start + len(first) - 1, flags=0x10)
        assert across(tmp_path, [a, probe, b], "password") == ([(0, b"pass")], [])
        assert across(tmp_path, [a, segment(b"pass" + second, start + 4)], "password") == ([], [(1, b"password")])
        assert across(tmp_path, [a, segment(b"ss" + second, start + 6)], "password") == ([(0, b"pass")], [])
        opening = segment(b"", start - 1, flags=0x02)
        parts = [segment(first[:2], start), segment(first[2:6], start + 2), segment(first[6:] + second, start + 6)]
        assert across(tmp_path, [opening] + parts[::-1], "password") == ([(2, b"pa")], [])


def test_a_lost_segment_is_waited_for_only_so_long(tmp_path):
    late = [segment(b"%04d " % k, 5 * k) for k in range(80)]
    for hold, joined in ((content.HOLD, True), (content.HOLD + 1, False)):
        frames = [late[0]] + late[2:hold + 2] + [late[1]] + late[hold + 2:]
        got = across(tmp_path, frames, "0000 0001")[0]
        assert got == ([(0, b"0000 ")] if joined else [])
        assert across(tmp_path, frames, "0044 0045")[0] == [(frames.index(late[44]), b"0044 ")]


def test_a_cut_packet_joins_nothing_after_it(tmp_path):
    a, b = segment(b"the pass", 100), segment(b"word tail", 108)

    def build(w):
        w.write(1.0, a[:-2], wire_len=len(a))
        w.write(1.1, b)
    assert searched(tmp_path, build, alts("text", "=pass")[:1] + alts("text", "=paword")[:1])[0] == []


def test_an_expression_across_packets(tmp_path):
    said = b"GET /a HTTP/1.1\r\nUser-Agent: some/1.0 thing\r\nHost: x\r\n\r\n"
    term = [re.compile(rb"user-agent: [^\r\n]*", re.I | re.DOTALL)]
    for cut in range(17, 45):
        frames = [segment(said[:cut], 1), segment(said[cut:], 1 + cut)]
        crossing, whole = across(tmp_path, frames, None, term)
        assert crossing == ([(0, said[17:cut])] if 17 < cut < 43 else [])
        assert whole == ([] if 17 < cut < 43 else [(int(cut <= 17), said[17:43])])
    tiny = [segment(said[k:k + 1], 1 + k) for k in range(len(said))]
    assert across(tmp_path, tiny, None, term) == ([(17, b"U")], [])
    backwards = [re.compile(rb"(\w)\1{2}-(?<=o-)\w+", re.DOTALL)]
    assert across(tmp_path, [segment(b"..foo", 1), segment(b"o-bar..", 6)], None, backwards) == ([(0, b"oo")], [])


def test_what_stands_before_a_match_counts_across_packets(tmp_path):
    frames = [segment(b"a line\n", 1), segment(b"next: wor", 8), segment(b"ds here", 17)]
    for source, want in ((rb"(?m)^next: \w+", [(1, b"next: wor")]), (rb"\bwor\w+", [(1, b"wor")]), (rb"\Bwor\w+", []),
                         (rb"^next: \w+", []), (rb"words here$", [(1, b"wor")]), (rb"wor(?!ds)", [])):
        assert across(tmp_path, frames, None, [re.compile(source, re.DOTALL)])[0] == want, source


def test_an_expression_looks_back_only_so_far(tmp_path):
    reach = content.RX_REACH
    for size, joined in ((reach, True), (reach + 1, False)):
        frames = [segment(b"--<" + b"x" * (size - 1), 1), segment(b"x>--", 3 + size)]
        assert bool(across(tmp_path, frames, None, [re.compile(rb"<x+>")])[0]) == joined


def test_hits_past_the_limit_name_the_flow_across_packets(tmp_path):
    frames = [segment(b"mark mark", 1)] + [f for k in range(3) for f in (
        segment(b"the ma", 1, 50000 + k), segment(b"rk", 7, 50000 + k))]
    _, _, store, path = searched(tmp_path, write(frames), alts("text", "=mark")[:1])
    out = os.path.join(store.folder, "few")
    assert content.search(path, store.folder, alts("text", "=mark")[:1], out, limit=2) == (2, True)
    raw = content._array(out, "I")
    assert list(raw[0::3]) == [0, 0] + [content.BEYOND] * 3 and list(raw[7::3]) == [1, 2, 3]


def test_the_digest_takes_datagrams_whole(tmp_path):
    data = b"\x01" * 12 + b"a run of words over the border\x00" + bytes(range(60))
    pieces = [f for _, f in fragments(17, udp(5000, 6000, data), 32)]
    whole = digested(tmp_path, write([eth(ipv4(A, B, 17, udp(5000, 6000, data)))]))[0]
    for order in (pieces, pieces[::-1]):
        got = digested(tmp_path, write(order))[0]
        for kind in ("payload", "prefix", "head", "string"):
            assert {k: v[0] for k, v in got[kind].items()} == {k: v[0] for k, v in whole[kind].items()}, kind
        first = order.index(pieces[0])
        key = content._h8(b"a run of words over the border")
        assert got["payload"][content._h8(struct.pack("<I", len(data)) + data)] == (1, first, 42, len(data))
        assert got["string"][key] == (1, first, 54, 30) and pieces[0][54:].startswith(b"a run of wor")


def conversations(path, rnd, flows=20, lossy=True, fmt="pcap", **kw):
    """Streams cut into segments, some of them into fragments; packets come late, twice, overlapping or (``lossy``) not.

    -> {frame: (flow, place in what was said, offset of the payload)} for whole segments, what was said by flow
    """
    said, frames, where = [], [], {}
    for flow in range(flows):
        text = b"".join(b"<%d:%s>" % (k, bytes(rnd.choice(b"abcXYZ \n") for _ in range(rnd.randrange(1, 30))))
                        for k in range(rnd.randrange(1, 40)))
        said.append(text)
        seq = rnd.choice((1, 1000, 0xFFFFFFF0, 0x7FFFFFF0, rnd.randrange(1 << 32)))
        own, at = [], 0
        if rnd.random() < 0.6:
            own.append((None, segment(b"", seq - 1, 20000 + flow, 0x02)))
        first = len(own)
        while at < len(text):
            size = rnd.choice((1, 3, 8, 20, 60, 200))
            back = min(at, rnd.choice((0, 0, 0, 0, 1, 5, 30)))
            data = text[at - back:at + size]
            body = tcp(20000 + flow, 80, 0x18, data, seq=(seq + at - back) & 0xFFFFFFFF)
            roll = rnd.random()
            if roll < 0.2:
                parts = [(None, f) for _, f in fragments(6, body, rnd.choice((8, 24, 64)), ident=rnd.randrange(1 << 16))]
                rnd.shuffle(parts)
                if lossy and rnd.random() < 0.3:
                    del parts[rnd.randrange(len(parts))]
                own += parts
            elif not (lossy and roll < 0.25):
                own.append(((flow, at - back), eth(ipv4(A, B, 6, body))))
            if rnd.random() < 0.1 and own:
                own.append(rnd.choice(own))
            at += size
        if lossy or first:
            for k in range(first, len(own) - 1):
                if rnd.random() < 0.15:
                    j = min(len(own) - 1, k + rnd.randrange(1, 5))
                    own[k], own[j] = own[j], own[k]
        frames.append(own)
    for k in range(flows // 3):
        body = udp(6000 + k, 9999, said[k][:rnd.choice((30, 100, 900))])
        parts = [(None, f) for _, f in fragments(17, body, rnd.choice((8, 40)), ident=k, v6=k % 2 == 1)]
        rnd.shuffle(parts)
        frames.append(parts)
    w, n = CaptureWriter(str(path), fmt=fmt, **kw), 0
    while frames:
        own = rnd.choice(frames)
        if not own:
            frames.remove(own)
            continue
        what, frame = own.pop(0)
        w.write(1.0 + n * 0.001, frame)
        if what is not None:
            where[n] = what + (54,)
        n += 1
    w.close()
    return where, said


@pytest.mark.parametrize("seed", range(8))
def test_every_token_is_found_where_it_is(tmp_path, seed):
    """Nothing is lost here: every token of every stream is found, and nothing that is not one."""
    capture, out = str(tmp_path / "c.pcap"), str(tmp_path / "out")
    where, said = conversations(capture, random.Random(900 + seed), lossy=False)
    content.engine_py.scan(capture, out)
    flow_of = content._array(os.path.join(out, "pkt_flow.u32"), "I")
    token = re.compile(rb"<\d+:[^>]*>", re.DOTALL)
    needles = [t for text in said[:4] for t in token.findall(text)[:3]]
    path = os.path.join(out, "h")
    content.search(capture, out, [(t, FF * len(t)) for t in needles], path, regexes=[token])
    raw = content._array(path, "I")
    flows = {}
    for n, (flow, _, _) in where.items():
        flows[flow_of[n]] = flow
    found = {}
    for k in range(0, len(raw), 3):
        n, off, what = raw[k:k + 3]
        if n in where:
            flow, at, pay = where[n]
            place = at + off - pay
            m = token.match(said[flow], place)
            assert m is not None and (what & 0x8000 or m.end() - m.start() == what & 0x7FFF), (n, off)
            found.setdefault((what >> 16, flow), set()).add(place)
        elif flow_of[n] in flows:
            found.setdefault((what >> 16, flows[flow_of[n]]), set()).add(None)
    for flow in flows.values():
        want = {m.start() for m in token.finditer(said[flow])}
        have = found.get((len(needles), flow), set())
        assert have - {None} <= want and (None in have or have == want), flow
        for idx, needle in enumerate(needles):
            assert (needle in said[flow]) == bool(found.get((idx, flow))), (flow, needle)
