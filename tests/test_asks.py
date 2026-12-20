"""asks.tsv: every question name of a stream, once, in order of first appearance, in both engines."""

import os
import struct

import pytest

from py_func import engine_py
from py_func.store import Store
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp
from tests.test_engines import CORE, same

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")

CLIENT, RESOLVER, UPSTREAM = ip4("10.0.0.5"), ip4("10.0.0.53"), ip4("192.0.2.53")
ADDRESS = ip4("198.51.100.7")
WARNING = "%d DNS question name%s left out (64 a stream, 2000000 in all)"


def _scan(tmp_path, packets, tag="x"):
    """Write (source, destination, protocol, segment) packets, scan with both engines -> (asks, names, warnings)."""
    path = str(tmp_path / (tag + ".pcap"))
    w = CaptureWriter(path)
    for i, (src, dst, proto, segment) in enumerate(packets):
        w.write(1700000000.0 + i * 0.01, eth(ipv4(src, dst, proto, segment)))
    w.close()
    meta = same(path, tmp_path, tag=tag)
    folder = os.path.join(str(tmp_path), tag + "-py")
    with open(os.path.join(folder, "asks.tsv"), "rb") as fh:
        text = fh.read().decode("ascii")
    asks = [tuple(line.split("\t")) for line in text.split("\n")] if text else []
    st = Store(folder)
    return asks, [st.strings[i] for i in st.name], meta["warnings"]


def _asked(src, dst, sport, name, answered=True, qid=7):
    """A question over UDP and, if wanted, its answer."""
    packets = [(src, dst, 17, udp(sport, 53, synth.dns_query(name, qid=qid)))]
    if answered:
        packets.append((dst, src, 17, udp(53, sport, synth.dns_response(name, [ADDRESS], qid=qid))))
    return packets


def test_a_forwarder_socket_lists_every_name_once_in_order(tmp_path):
    packets = _asked(CLIENT, RESOLVER, 40001, "first.example")
    for name in ("www.Example.ORG", "evil-c2.example", "www.example.org", "third.example"):
        packets += _asked(RESOLVER, UPSTREAM, 53, name)
    packets += _asked(CLIENT, RESOLVER, 40002, "evil-c2.example", answered=False)
    asks, names, warnings = _scan(tmp_path, packets)
    assert asks == [("0", "first.example"), ("1", "www.example.org"), ("1", "evil-c2.example"), ("1", "third.example"),
                    ("2", "evil-c2.example")]
    assert names == ["first.example", "www.example.org", "evil-c2.example"] and warnings == []


def test_answers_alone_and_other_name_services_count(tmp_path):
    mdns = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + synth.dns_name("printer.local") + struct.pack("!HH", 12, 1)
    llmnr = synth.dns_query("fileserver")
    packets = [(RESOLVER, CLIENT, 17, udp(53, 40001, synth.dns_response("only-answer.example", [ADDRESS]))),
               (CLIENT, ip4("224.0.0.251"), 17, udp(5353, 5353, mdns)),
               (CLIENT, ip4("224.0.0.252"), 17, udp(50000, 5355, llmnr))]
    asks, _, warnings = _scan(tmp_path, packets)
    assert asks == [("0", "only-answer.example"), ("1", "printer.local"), ("2", "fileserver")] and warnings == []


def test_questions_over_tcp_count(tmp_path):
    def framed(message):
        return struct.pack("!H", len(message)) + message

    both = framed(synth.dns_query("one.example", qid=1)) + framed(synth.dns_query("two.example", qid=2))
    packets = [(CLIENT, RESOLVER, 6, tcp(40001, 53, 0x02)), (RESOLVER, CLIENT, 6, tcp(53, 40001, 0x12)),
               (CLIENT, RESOLVER, 6, tcp(40001, 53, 0x18, both)),
               (CLIENT, RESOLVER, 6, tcp(40001, 53, 0x18, framed(synth.dns_query("three.example", qid=3)), seq=1 + len(both)))]
    asks, names, _ = _scan(tmp_path, packets)
    assert asks == [("0", "one.example"), ("0", "two.example"), ("0", "three.example")] and names == ["one.example"]


def test_a_capture_without_questions_writes_an_empty_file(tmp_path):
    asks, _, warnings = _scan(tmp_path, [(CLIENT, RESOLVER, 17, udp(40001, 9999, b"x" * 30))])
    assert asks == [] and warnings == []


@pytest.mark.parametrize("names, left_out", [(64, 0), (65, 1), (300, 236)])
def test_a_stream_keeps_sixty_four_names_and_says_how_many_it_left_out(tmp_path, names, left_out):
    packets = []
    for i in range(names):
        packets += _asked(RESOLVER, UPSTREAM, 53, "%04x.tunnel.example" % i, qid=i)
    packets += _asked(RESOLVER, UPSTREAM, 53, "0000.tunnel.example") + _asked(CLIENT, RESOLVER, 40001, "after.example")
    asks, _, warnings = _scan(tmp_path, packets)
    kept = min(names, 64)
    assert asks == [("0", "%04x.tunnel.example" % i) for i in range(kept)] + [("1", "after.example")]
    assert warnings == ([WARNING % (left_out, "" if left_out == 1 else "s")] if left_out else [])


def test_the_whole_table_has_a_limit_too(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_py, "MAX_ASKS", 3)
    path = str(tmp_path / "many.pcap")
    w = CaptureWriter(path)
    for i in range(5):
        for step, (src, dst, _, segment) in enumerate(_asked(CLIENT, RESOLVER, 40000 + i, "n%d.example" % i)):
            w.write(1700000000.0 + i + step * 0.01, eth(ipv4(src, dst, 17, segment)))
    w.close()
    out = str(tmp_path / "out")
    engine_py.scan(path, out)
    with open(os.path.join(out, "asks.tsv"), "rb") as fh:
        assert fh.read() == b"0\tn0.example\n1\tn1.example\n2\tn2.example"
    assert Store(out).meta["warnings"] == ["4 DNS question names left out (64 a stream, 3 in all)"]


def test_the_whole_table_is_bounded_by_its_bytes_too(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_py, "MAX_ASK_BYTES", 2 * len("n0.example") + 3)
    path = str(tmp_path / "bytes.pcap")
    w = CaptureWriter(path)
    for i, name in enumerate(("n0.example", "n1.example", "n2.example", "n0.example", "x.y")):
        for step, (src, dst, _, segment) in enumerate(_asked(CLIENT, RESOLVER, 40000 + i, name)):
            w.write(1700000000.0 + i + step * 0.01, eth(ipv4(src, dst, 17, segment)))
    w.close()
    out = str(tmp_path / "out")
    engine_py.scan(path, out)
    with open(os.path.join(out, "asks.tsv"), "rb") as fh:
        assert fh.read() == b"0\tn0.example\n1\tn1.example\n4\tx.y"
    assert Store(out).meta["warnings"] == [WARNING % (4, "s")]
