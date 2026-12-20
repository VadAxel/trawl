"""The packet decode: field trees of single frames."""

import struct

from py_func import decode, engine_py
from py_func.store import Store
from tests import synth

A, B = synth.ip4("10.0.0.1"), synth.ip4("10.0.0.2")


def node(tree, label):
    return next(n for n in tree if n[0] == label)


def fields(n):
    return {c[0]: c[1] for c in n[4]}


def quic_long(first, version):
    return bytes([first]) + struct.pack(">I", version) + b"\x08" + b"\x11" * 8 + b"\x00" + b"\x00" * 40


def test_quic_v2_long_header_types():
    names = {}
    for bits in range(4):
        for version in (1, 0x6B3343CF):
            f = decode.Frame(synth.eth(synth.ipv4(A, B, 17, synth.udp(50000, 443, quic_long(0xC0 | bits << 4, version)))),
                             1, app="quic")
            names[bits, version] = fields(node(f.tree, "QUIC"))["Type"]
    assert [names[b, 1] for b in range(4)] == ["Initial", "0-RTT", "Handshake", "Retry"]
    assert [names[b, 0x6B3343CF] for b in range(4)] == ["Retry", "Initial", "0-RTT", "Handshake"]


def strings(tree):
    for n in tree:
        yield n[0]
        yield n[1]
        yield from strings(n[4])


def tcp_frame(sport, dport, payload):
    return synth.eth(synth.ipv4(A, B, 6, synth.tcp(sport, dport, 0x18, payload)))


def test_control_characters_from_the_capture_are_not_shown():
    evil = "\x1b[2J\x1b]0;owned\x07\x9b"
    frames = [tcp_frame(50000, 80, b"GET / HTTP/1.1\r\nX-Note: " + evil.encode("latin-1") + b"\r\n\r\n"),
              tcp_frame(50000, 80, b"GET /\x1b[2J HTTP/1.1\r\nX\x07: 1\r\n\r\n"),
              tcp_frame(50000, 22, b"SSH-2.0-" + evil.encode("latin-1") + b"\r\n"),
              tcp_frame(50000, 22, synth.ssh_kexinit([b"curve25519\x1b[2J"] * 10)),
              tcp_frame(443, 50000, synth.tls_server_flight(False, cert=synth.certificate(evil)))]
    for data in frames:
        f = decode.Frame(data, 1)
        assert len(f.tree) > 3
        text = "".join(strings(f.tree)) + f.info
        assert not any(not c.isprintable() for c in text), text
    http = decode.Frame(frames[0], 1)
    assert fields(node(http.tree, "HTTP"))["X-Note"] == "X-Note: .[2J.]0;owned.."
    assert ".[2J.]0;owned.." in strings(decode.Frame(frames[4], 1).tree)


def icmp(kind, code, rest, body=b""):
    return bytes([kind, code, 0, 0]) + rest + body


def icmp_frames():
    udp = synth.ipv4(B, A, 17, synth.udp(53000, 53, b"\x12\x34" + bytes(30)))
    tcp = synth.ipv4(B, A, 6, synth.tcp(41000, 443, 0x02))
    v6 = synth.ipv6(synth.ip6("2001:db8::2"), synth.ip6("2001:db8::1"), 17, synth.udp(5000, 6000, bytes(1400)))
    return [synth.eth(synth.ipv4(A, B, 1, icmp(8, 0, b"\x9b\x3c\x00\x07", b"exfil" * 10))),
            synth.eth(synth.ipv4(A, B, 1, icmp(3, 3, bytes(4), udp[:28]))),
            synth.eth(synth.ipv4(A, B, 1, icmp(11, 0, bytes(4), tcp[:28]))),
            synth.eth(synth.ipv4(A, B, 1, icmp(5, 1, synth.ip4("10.0.0.254"), udp[:28]))),
            synth.eth(synth.ipv6(synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2"), 58,
                                 icmp(2, 0, b"\x00\x00\x05\x00", v6[:1232])), 0x86DD),
            synth.eth(synth.ipv6(synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2"), 58,
                                 icmp(129, 0, b"\x00\x01\x00\x02", b"x" * 8)), 0x86DD)]


def test_icmp_echo_and_quoted_packets():
    echo, unreach, ttl, redirect, too_big, echo6 = [decode.Frame(f, 1) for f in icmp_frames()]
    e = fields(node(echo.tree, "ICMP"))
    assert (e["Identifier"], e["Sequence"], e["Data"]) == ("0x9b3c", "7", "50 bytes")
    assert echo.info == "Echo request id=0x9b3c seq=7"
    quoted = node(unreach.tree, "ICMP")[4]
    assert [n[0] for n in quoted[3:]] == ["IPv4", "UDP"]
    assert fields(quoted[3])["Source"] == "10.0.0.2" and quoted[4][1] == "53000 → 53"
    assert (unreach.src, unreach.dst, unreach.sport) == ("10.0.0.1", "10.0.0.2", 0)
    quoted = node(ttl.tree, "ICMP")[4]
    assert fields(quoted[4]) == {"Source port": "41000", "Destination port": "443", "Sequence": "1"}
    assert fields(node(redirect.tree, "ICMP"))["Gateway"] == "10.0.0.254"
    big = node(too_big.tree, "ICMPv6")[4]
    assert big[3] == ["MTU", "1280", 58, 4, []] and [n[0] for n in big[4:6]] == ["IPv6", "UDP"]
    assert big[5][2] == 62 + 40
    assert echo6.info == "Echo reply id=0x0001 seq=2"


def stamps(tmp_path, times, **kw):
    path = str(tmp_path / "t.cap")
    w = synth.CaptureWriter(path, **kw)
    frame = synth.eth(synth.ipv4(A, B, 17, synth.udp(5000, 53, bytes(20))))
    for ts in times:
        w.write(ts, frame)
    w.f.close()
    return stamps_of(tmp_path, path)


def stamps_of(tmp_path, path):
    out = str(tmp_path / "out")
    engine_py.scan(path, out)
    store = Store(out)
    reader = decode.PacketReader(path, store.meta)
    got = [reader.stamp(off) for off in store.offsets(list(range(store.meta["packets"])))]
    reader.close()
    return got


def test_time_stamps_keep_the_digits_of_the_capture(tmp_path):
    frame = synth.eth(synth.ipv4(A, B, 17, synth.udp(5000, 53, bytes(20))))
    path = tmp_path / "ns.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
                     + b"".join(struct.pack("<IIII", 1797674400, ns, len(frame), len(frame)) + frame
                                for ns in (459209677, 1)))
    assert stamps_of(tmp_path, str(path)) == ["1797674400.459209677", "1797674400.000000001"]
    assert stamps(tmp_path, [1797674400.25, 1797674401.5]) == ["1797674400.250000", "1797674401.500000"]
    assert stamps(tmp_path, [1000.123456789], fmt="pcapng", tsresol=9) == ["1000.123456789"]
    assert stamps(tmp_path, [1000.5], fmt="pcapng", endian=">") == ["1000.500000"]


def test_fragments_of_a_tunnel_packet_take_the_side_of_their_first_fragment(tmp_path):
    from py_func.session import Session
    sgsn, ggsn = synth.ip4("192.168.0.1"), synth.ip4("192.168.0.2")

    def tunnel(src, dst, packet):
        return synth.ipv4(src, dst, 17, synth.gtpu(packet, 7))

    def fragments(src, dst, packet, ident):
        udp = synth.gtpu(packet, 7)
        head, tail = udp[:1000], udp[1000:]
        return [synth.ipv4(src, dst, 17, head, frag=0x2000, ident=ident),
                synth.ipv4(src, dst, 17, tail, frag=1000 // 8, ident=ident)]

    up = [tunnel(sgsn, ggsn, synth.ipv4(A, B, 6, synth.tcp(40000, 80, 0x02))),
          tunnel(ggsn, sgsn, synth.ipv4(B, A, 6, synth.tcp(80, 40000, 0x12))),
          *fragments(sgsn, ggsn, synth.ipv4(A, B, 6, synth.tcp(40000, 80, 0x18, synth.http_request("a.example") + bytes(1500))), 9),
          *fragments(ggsn, sgsn, synth.ipv4(B, A, 6, synth.tcp(80, 40000, 0x18, b"HTTP/1.1 200 OK\r\n\r\n" + bytes(1500))), 10)]
    path = str(tmp_path / "gtp.pcap")
    w = synth.CaptureWriter(path)
    for i, packet in enumerate(up):
        w.write(1.0 + i, synth.eth(packet))
    w.f.close()
    engine_py.scan(path, str(tmp_path / "out"))
    store = Store(str(tmp_path / "out"))
    se = Session(store, path)
    flow = store.flow_of(0)
    rows = decode.packet_rows(se, decode.PacketReader(path, store.meta), flow)["rows"]
    assert [r[0] for r in rows] == [0, 1, 2, 3, 4, 5]
    assert [r[2] for r in rows] == [True, False, True, True, False, False]
    assert rows[2][4] == "HTTP" and rows[2][5].startswith("GET /")


def test_rare_link_types_are_read_as_the_scan_reads_them():
    packet = synth.ipv4(A, B, 17, synth.udp(5000, 53, synth.dns_query("a.example")))
    for lt, head in ((9, b"\xff\x03\x00\x21"), (50, b"\x00\x21"), (104, b"\x0f\x00\x08\x00"),
                     (242, b"\x08\x00\x00\x00"), (10, bytes(13) + b"\xaa\xaa\x03\x00\x00\x00\x08\x00"),
                     (109, bytes(12)), (226, bytes(24))):
        f = decode.Frame(head + packet, lt)
        assert [n[0] for n in f.tree] == [decode.LINKTYPES[lt], "IPv4", "UDP", "DNS"], lt
        assert f.tree[0][3] == len(head) and f.info == "A a.example" and f.src == "10.0.0.1"
    assert decode.Frame(b"\xff\x03\xc0\x21" + bytes(10), 9).info == "PPP control"
    assert decode.Frame(bytes(30), 147).info == "link type 147"
