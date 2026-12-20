"""Facts the scan keeps per stream (retr.u16, ending.u8) and what it takes from a pcapng file; both engines."""

import os
import struct
from array import array

import pytest

from tests.synth import CaptureWriter, dns_response, eth, ip4, ip6, ipv4, tcp, udp
from tests.test_engines import same

pytestmark = pytest.mark.skipif(same is None, reason="Rust core not built")

CLIENT, SERVER = ip4("10.0.0.9"), ip4("10.0.0.2")
SYN, SYNACK, ACK, PUSH, FIN, RST, RSTACK = 0x02, 0x12, 0x10, 0x18, 0x11, 0x04, 0x14
NOT_TCP, OPEN, CLOSED, CLIENT_RESET, SERVER_RESET, REFUSED, UNANSWERED = range(7)
HELLO = [(True, SYN, 100), (False, SYNACK, 500), (True, ACK, 101)]


def segment(up, flags, seq=0, data=b"", sport=40000, client=CLIENT):
    src, dst, sp, dp = (client, SERVER, sport, 80) if up else (SERVER, client, 80, sport)
    return eth(ipv4(src, dst, 6, tcp(sp, dp, flags, data, seq=seq)))


def scanned(tmp_path, frames, fmt="pcap", snaplen=262144, tag="x"):
    """Write the frames, run both engines, -> ([(retr, ending) per stream], meta)."""
    path = str(tmp_path / (tag + "." + fmt))
    w = CaptureWriter(path, fmt=fmt, snaplen=snaplen)
    for i, frame in enumerate(frames):
        w.write(1700000000 + i * 0.01, frame[:snaplen], wire_len=len(frame))
    w.close()
    return columns(tmp_path, path, tag)


def columns(tmp_path, path, tag="x"):
    meta = same(path, tmp_path, tag=tag)
    out = os.path.join(str(tmp_path), tag + "-py")
    retr, ending = array("H"), array("B")
    with open(os.path.join(out, "retr.u16"), "rb") as fh:
        retr.frombytes(fh.read())
    with open(os.path.join(out, "ending.u8"), "rb") as fh:
        ending.frombytes(fh.read())
    assert len(retr) == len(ending) == meta["flows"]
    return list(zip(retr, ending)), meta


def one(tmp_path, steps, **kw):
    rows, _ = scanned(tmp_path, [segment(*step) for step in steps], **kw)
    assert len(rows) == 1
    return rows[0]


def test_data_in_order_counts_nothing(tmp_path):
    steps = HELLO + [(True, PUSH, 101, b"a" * 300), (False, PUSH, 501, b"b" * 1000), (False, PUSH, 1501, b"c" * 1000),
                     (True, PUSH, 401, b"d" * 10)]
    assert one(tmp_path, steps) == (0, OPEN)


def test_segment_seen_again_is_counted(tmp_path):
    again = (False, PUSH, 501, b"b" * 1000)
    steps = HELLO + [(True, PUSH, 101, b"a" * 300), again, again, (False, PUSH, 1501, b"c" * 200),
                     (False, PUSH, 1401, b"b" * 100 + b"c" * 50), (True, PUSH, 101, b"a" * 300)]
    assert one(tmp_path, steps) == (3, OPEN)


def test_gap_never_filled_is_counted_once(tmp_path):
    steps = HELLO + [(False, PUSH, 501, b"b" * 1000), (False, PUSH, 3501, b"d" * 1000),
                     (False, PUSH, 4501, b"e" * 1000)]
    assert one(tmp_path, steps) == (1, OPEN)


def test_gap_filled_later_counts_nothing(tmp_path):
    steps = HELLO + [(False, PUSH, 501, b"b" * 1000), (False, PUSH, 3501, b"d" * 1000),
                     (False, PUSH, 1501, b"c" * 1000), (False, PUSH, 2501, b"c" * 1000), (False, PUSH, 4501, b"e" * 1000)]
    assert one(tmp_path, steps) == (0, OPEN)


def test_gap_before_the_first_data_is_counted(tmp_path):
    assert one(tmp_path, HELLO + [(False, PUSH, 1501, b"c" * 1000)]) == (1, OPEN)
    midstream = [(False, PUSH, 1501, b"c" * 1000), (False, PUSH, 2501, b"c" * 1000)]
    assert one(tmp_path, midstream, tag="mid") == (0, OPEN)


def test_two_gaps_and_a_late_segment(tmp_path):
    steps = HELLO + [(False, PUSH, 501, b"b" * 100), (False, PUSH, 701, b"d" * 100), (False, PUSH, 901, b"f" * 100),
                     (False, PUSH, 801, b"e" * 100), (False, PUSH, 601, b"c" * 100)]
    assert one(tmp_path, steps) == (2, OPEN)


def test_keepalive_is_not_a_repeat(tmp_path):
    steps = HELLO + [(True, PUSH, 101, b"a" * 300), (True, ACK, 400, b"\x00"), (True, ACK, 400, b"\x00"),
                     (True, PUSH, 401, b"b" * 10)]
    assert one(tmp_path, steps) == (0, OPEN)


def test_sequence_numbers_wrap(tmp_path):
    steps = [(True, SYN, 0xFFFFFF00), (True, PUSH, 0xFFFFFF01, b"a" * 200), (True, PUSH, 0xFFFFFFC9, b"b" * 200),
             (True, PUSH, 0x91, b"c" * 10), (True, PUSH, 0xFFFFFFC9, b"b" * 200)]
    assert one(tmp_path, steps) == (1, OPEN)


def test_data_in_a_syn_is_numbered_after_it(tmp_path):
    steps = [(True, SYN, 100, b"early"), (False, SYNACK, 500), (True, PUSH, 106, b"next")]
    assert one(tmp_path, steps) == (0, OPEN)


def test_packets_cut_by_the_snap_length_are_measured_on_the_wire(tmp_path):
    steps = HELLO + [(False, PUSH, 501 + i * 1400, b"b" * 1400) for i in range(6)]
    assert one(tmp_path, steps, snaplen=60) == (0, OPEN)
    assert one(tmp_path, steps + [(False, PUSH, 501 + 9 * 1400, b"b" * 1400)], snaplen=50, tag="gap") == (1, OPEN)


def test_a_cut_trailer_is_not_payload(tmp_path):
    path = str(tmp_path / "trailer.pcap")
    w = CaptureWriter(path)
    for i, step in enumerate(HELLO + [(False, PUSH, 501 + i * 100, b"b" * 100) for i in range(5)]):
        frame = segment(*step)
        w.write(1700000000 + i, frame, wire_len=len(frame) + 4)
    w.close()
    assert columns(tmp_path, path)[0] == [(0, OPEN)]


def test_fragmented_segments_are_not_counted(tmp_path):
    whole = ipv4(SERVER, CLIENT, 6, tcp(80, 40000, PUSH, b"b" * 1000, seq=501))[20:]
    frames = [segment(*step) for step in HELLO]
    frames.append(eth(ipv4(SERVER, CLIENT, 6, whole[:520], frag=0x2000, ident=7)))
    frames.append(eth(ipv4(SERVER, CLIENT, 6, whole[520:], frag=65, ident=7)))
    frames.append(segment(False, PUSH, 1501, b"c" * 100))
    rows, _ = scanned(tmp_path, frames)
    assert rows == [(0, OPEN)]


def test_count_stops_at_the_column_width(tmp_path):
    steps = HELLO + [(True, PUSH, 101, b"a" * 20)] * 65600
    assert one(tmp_path, steps) == (65535, OPEN)


@pytest.mark.parametrize("steps,ending", [
    (HELLO + [(True, PUSH, 101, b"a"), (True, FIN, 102), (False, FIN, 501), (True, ACK, 103)], CLOSED),
    (HELLO + [(True, FIN, 101), (False, FIN, 501), (True, RST, 102)], CLOSED),
    (HELLO + [(True, PUSH, 101, b"a"), (True, FIN, 102)], OPEN),
    (HELLO + [(True, FIN, 101), (False, RSTACK, 501)], SERVER_RESET),
    (HELLO + [(True, PUSH, 101, b"a"), (True, RSTACK, 102)], CLIENT_RESET),
    (HELLO + [(False, PUSH, 501, b"b"), (False, RST, 502), (True, RST, 101)], SERVER_RESET),
    ([(True, SYN, 100), (False, SYNACK, 500), (True, RST, 101)], CLIENT_RESET),
    ([(True, SYN, 100), (False, SYNACK, 500), (False, RST, 501)], SERVER_RESET),
    ([(True, SYN, 100), (False, RSTACK, 0)], REFUSED),
    ([(True, SYN, 100), (True, SYN, 100), (False, RSTACK, 0)], REFUSED),
    ([(True, SYN, 100), (True, SYN, 100), (True, SYN, 100)], UNANSWERED),
    ([(True, SYN, 100), (True, RST, 101)], CLIENT_RESET),
    ([(True, SYN, 100), (True, ACK, 101), (True, PUSH, 101, b"one side only")], OPEN),
    ([(True, PUSH, 101, b"a"), (False, PUSH, 501, b"b")], OPEN),
    ([(False, RSTACK, 501), (True, PUSH, 101, b"a")], SERVER_RESET),
])
def test_how_a_tcp_stream_ended(tmp_path, steps, ending):
    assert one(tmp_path, steps)[1] == ending
    low = [segment(*step, client=ip4("10.0.0.1")) for step in steps]
    rows, _ = scanned(tmp_path, low, tag="low")
    assert [row[1] for row in rows] == [ending]


def test_ending_of_each_stream_of_a_scan(tmp_path):
    frames = [segment(True, SYN, 100, sport=41000), segment(False, RSTACK, 0, sport=41000),
              segment(True, SYN, 100, sport=41001),
              segment(True, SYN, 100, sport=41002), segment(False, SYNACK, 500, sport=41002),
              segment(True, RST, 101, sport=41002),
              eth(ipv4(CLIENT, SERVER, 17, udp(41003, 9999, b"not tcp"))),
              eth(b"\x00" * 28, ethertype=0x0806),
              segment(True, SYN, 100, sport=41000), segment(False, SYNACK, 900, sport=41000)]
    rows, _ = scanned(tmp_path, frames, fmt="pcapng")
    assert rows == [(0, REFUSED), (0, UNANSWERED), (0, CLIENT_RESET), (0, NOT_TCP), (0, NOT_TCP), (0, OPEN)]


def block(btype, body, e="<"):
    body += bytes(-len(body) % 4)
    return struct.pack(e + "II", btype, len(body) + 12) + body + struct.pack(e + "I", len(body) + 12)


def option(code, value, e="<"):
    return struct.pack(e + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def section(options=b"", e="<"):
    return block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1) + options, e) \
        + block(1, struct.pack(e + "HHI", 1, 0, 65535), e)


def packet(frame, options=b"", e="<", second=1700000000):
    units = second * 1000000
    head = struct.pack(e + "IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(frame), len(frame))
    return block(6, head + frame + bytes(-len(frame) % 4) + options, e)


def statistics(options, e="<"):
    return block(5, struct.pack(e + "III", 0, 0, 0) + options, e)


def ng(tmp_path, tag, *parts):
    path = str(tmp_path / (tag + ".pcapng"))
    with open(path, "wb") as fh:
        fh.write(b"".join(parts))
    return same(path, tmp_path, tag=tag), os.path.join(str(tmp_path), tag + "-py")


def names(out):
    with open(os.path.join(out, "dns.tsv"), encoding="ascii") as fh:
        rows = [line.split("\t") for line in fh.read().split("\n") if line.startswith("A\t")]
    return {(row[1], row[2]): int(row[3]) for row in rows}


@pytest.mark.parametrize("e", ["<", ">"])
def test_names_of_a_name_resolution_block_join_the_dns_names(tmp_path, e):
    v4, v6 = ip4("10.0.0.2"), ip6("2001:db8::7")
    records = option(1, v4 + b"FileServer.corp.example.\x00fs\x00", e) + option(2, v6 + b"six.example\x00", e) \
        + option(1, v4 + b"bad name!\x00\x00", e) + option(1, v4, e) + option(2, v6[:12], e) \
        + option(9, b"ignored.example\x00", e) + option(1, ip4("10.0.0.3") + b"x" * 300 + b"\x00", e) \
        + option(0, b"", e) + option(1, ip4("10.0.0.4") + b"after.the.end\x00", e)
    answer = eth(ipv4(ip4("10.0.0.53"), CLIENT, 17, udp(53, 5353, dns_response("fs", [v4]))))
    meta, out = ng(tmp_path, "nrb" + ("le" if e == "<" else "be"), section(e=e), block(4, records, e),
                   packet(answer, e=e), block(4, b"", e), block(4, struct.pack(e + "HH", 1, 400), e))
    key4, key6 = "04" + v4.hex() + "00" * 12, "06" + v6.hex()
    assert names(out) == {(key4, "fileserver.corp.example"): 1, (key4, "fs"): 2, (key6, "six.example"): 1}
    assert meta["packets"] == 1 and meta["warnings"] == []


def test_dropped_packets_give_one_warning(tmp_path):
    frame = segment(True, SYN, 100)
    told = statistics(option(4, struct.pack("<Q", 9000)) + option(5, struct.pack("<Q", 250))
                      + option(7, struct.pack("<Q", 3)) + option(5, b"\x01\x00"))
    seen = packet(frame, option(2, struct.pack("<I", 1)) + option(4, struct.pack("<Q", 7)) + option(0, b""))
    meta, _ = ng(tmp_path, "both", section(), packet(frame), seen, told)
    assert meta["dropped"] == 253 and meta["warnings"] == ["253 packets dropped by the capture interface"]
    meta, _ = ng(tmp_path, "seen", section(), seen, seen, statistics(option(5, struct.pack("<Q", 3))), packet(frame))
    assert meta["dropped"] == 14 and meta["warnings"] == ["14 packets dropped by the capture interface"]
    big = packet(frame, option(4, struct.pack(">Q", 1), ">"), ">")
    meta, _ = ng(tmp_path, "one", section(e=">"), big, statistics(b"", ">"), block(5, b"", ">"))
    assert meta["dropped"] == 1 and meta["warnings"] == ["1 packet dropped by the capture interface"]
    full = statistics(option(5, struct.pack("<Q", 2 ** 64 - 1)) + option(7, struct.pack("<Q", 5)))
    meta, _ = ng(tmp_path, "full", section(), packet(frame), full, full)
    assert meta["dropped"] == 2 ** 64 - 1
    meta, _ = ng(tmp_path, "none", section(), packet(frame), statistics(option(5, struct.pack("<Q", 0))))
    assert meta["dropped"] == 0 and meta["warnings"] == [] and meta["packets"] == 1


@pytest.mark.parametrize("raw,text", [
    (b"this is the beacon", "this is the beacon"),
    ("f\u00e5ngst i k\u00e4llaren \u2713".encode("utf-8") + b"\x00", "f\u00e5ngst i k\u00e4llaren \u2713"),
    (b"  two\r\nlines\tand \"quotes\" \\ \x7f ", "two  lines and \"quotes\" \\"),
    (b"latin \xe5\x85 one", "latin \u00e5  one"),
    (b"x" * 499 + b" " + b"y" * 50, "x" * 499),
    ("\u00e9".encode("utf-8") * 600, "\u00e9" * 500),
    (b" \x00\x00", None),
    (b"", None),
])
def test_capture_comment_is_kept(tmp_path, raw, text):
    frame = segment(True, SYN, 100)
    first = section(option(1, raw) + option(4, b"tool") + option(1, b"second comment") + option(0, b""))
    later = section(option(1, b"later section", ">"), ">")
    meta, _ = ng(tmp_path, "c", first, packet(frame), later, packet(frame, e=">"))
    assert meta["comment"] == (text if text is not None else "second comment")
    assert meta["app"] == "tool" and meta["packets"] == 2


def test_pcap_has_no_comment_and_no_drops(tmp_path):
    _, meta = scanned(tmp_path, [segment(True, SYN, 100)])
    assert meta["comment"] is None and meta["dropped"] == 0
