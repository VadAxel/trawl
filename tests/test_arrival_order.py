"""What a TCP stream is called and what its hellos say does not depend on the order its packets come in."""

import os

import pytest

from py_func import engine_py
from py_func.proto import APPS
from py_func.store import Store
from tests import synth
from tests.test_engines import BANNER, CORE, LISTS, Talk, same

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")

HELLO = synth.tls_client_hello("order.example", profile=synth.PROFILES[0])
FLIGHT = synth.tls_server_flight(tls13=False, cipher=0xC02F, cert=synth.certificate("order.example"))
RECORD = b"\x17\x03\x03\x00\x20" + bytes(32)
TLS = [(True, HELLO[:90]), (True, HELLO[90:]), (False, FLIGHT[:70]), (False, FLIGHT[70:300]), (False, FLIGHT[300:]),
       (True, RECORD), (False, RECORD)]
SMTP = [(False, b"220 mail.example ESMTP ready\r\n"), (True, b"EHLO client.example\r\n"),
        (False, b"250-mail.example\r\n250 STARTTLS\r\n"), (True, b"STARTTLS\r\n"), (False, b"220 go ahead\r\n"),
        (True, HELLO), (False, FLIGHT), (True, RECORD), (False, RECORD)]
SSH = [(True, BANNER[0]), (False, BANNER[1]), (True, synth.ssh_kexinit(LISTS)), (False, synth.ssh_kexinit(LISTS[::-1])),
       (True, synth.ssh_packet(b"\x1e" + bytes(32))), (False, synth.ssh_packet(b"\x1f" + bytes(64)))]
REQUEST = synth.http_request("order.example", "/first")
FACTS = ("name", "ja3", "ja3s", "ja4", "ja4s", "ja4h", "ja4x", "hassh", "hasshs")
SETUP = 3


def _packets(said, isn=(1000, 70000)):
    """(to the server, flags, payload, sequence number) of one connection: the handshake, then ``said`` in turn."""
    packets = [(True, 0x02, b"", isn[0]), (False, 0x12, b"", isn[1]), (True, 0x10, b"", isn[0] + 1)]
    seq = {True: isn[0] + 1, False: isn[1] + 1}
    for to_server, data in said:
        packets.append((to_server, 0x18, data, seq[to_server]))
        seq[to_server] += len(data)
        packets.append((not to_server, 0x10, b"", seq[not to_server]))
    return packets


def _facts(tmp_path, tag, packets, dport):
    """Both engines scan the packets in this order and agree -> what they say about the one stream."""
    talk = Talk(str(tmp_path / (tag + ".pcap")), dport=dport)
    for i, (to_server, flags, payload, seq) in enumerate(packets):
        talk.tcp(1700000000.0 + i * 0.001, to_server, flags, payload, seq=seq)
    talk.w.close()
    same(tmp_path / (tag + ".pcap"), tmp_path, tag=tag)
    st = Store(os.path.join(str(tmp_path), tag + "-py"))
    assert st.n == 1
    row = {name: st.strings[getattr(st, name)[0]] for name in FACTS}
    row.update(app=APPS[st.app[0]], tlsv=st.tlsv[0])
    return row


def _blocks_swapped(packets, size=5):
    blocks = [packets[i:i + size] for i in range(0, len(packets), size)]
    return [packet for i in range(0, len(blocks), 2) for block in reversed(blocks[i:i + 2]) for packet in block]


def _pairs_swapped(packets):
    return [packet for i in range(0, len(packets), 2) for packet in reversed(packets[i:i + 2])]


@pytest.mark.parametrize("said, dport, app", [(TLS, 443, "tls"), (SMTP, 25, "smtp"), (SSH, 22, "ssh")],
                         ids=["tls", "smtp", "ssh"])
def test_segments_that_come_before_the_first_wait_for_it(tmp_path, said, dport, app):
    packets = _packets(said)
    told = _facts(tmp_path, "told", packets, dport)
    assert told["app"] == app and (told["hassh"] and told["hasshs"] if app == "ssh" else told["ja3"] and told["ja3s"])
    after = packets[SETUP:]
    assert _facts(tmp_path, "back", packets[:SETUP] + after[::-1], dport) == told
    assert _facts(tmp_path, "pairs", packets[:SETUP] + _pairs_swapped(after), dport) == told
    assert _facts(tmp_path, "late", packets[:2] + after[2:4] + after[:2] + after[4:], dport) == told


@pytest.mark.parametrize("said, dport", [(SMTP, 25), ([(True, HELLO), (False, FLIGHT), (True, RECORD)], 443)],
                         ids=["smtp", "tls"])
def test_a_syn_that_comes_after_payload_still_says_where_the_stream_starts(tmp_path, said, dport):
    packets = _packets(said)
    told = _facts(tmp_path, "told", packets, dport)
    assert _facts(tmp_path, "swapped", _blocks_swapped(packets), dport) == told and told["ja3"] and told["ja3s"]


def test_the_request_is_read_when_its_body_comes_first(tmp_path):
    said = [(True, REQUEST), (True, b"a" * 1400), (True, b"b" * 1400), (False, b"HTTP/1.1 200 OK\r\n\r\n")]
    packets = _packets(said)
    told = _facts(tmp_path, "told", packets, 8080)
    assert told["app"] == "http" and told["name"] == "order.example" and told["ja4h"]
    order = packets[:SETUP] + [packets[7], packets[5], packets[3], packets[9]]
    assert _facts(tmp_path, "body", order, 8080) == told


@pytest.mark.parametrize("later", [2, engine_py.AHEAD_SEGMENTS + 3])
def test_a_first_segment_that_never_comes_is_not_waited_for_for_ever(tmp_path, later):
    said = [(True, b"x" * 100), (True, REQUEST)] + [(True, b"c" * 500)] * later
    packets = [p for p in _packets(said) if p[2] != b"x" * 100]
    row = _facts(tmp_path, "lost", packets, 8080)
    assert row["app"] == "http" and row["name"] == "order.example" and row["ja4h"]


def test_more_bytes_than_may_wait_are_read_as_they_are(tmp_path):
    size = engine_py.AHEAD_BYTES // 2
    said = [(True, b"x" * 100), (True, REQUEST + b"d" * size), (True, b"e" * size), (True, b"f" * size)]
    packets = [p for p in _packets(said) if p[2] != b"x" * 100]
    row = _facts(tmp_path, "big", packets, 8080)
    assert row["app"] == "http" and row["name"] == "order.example"


def test_segments_numbered_like_their_syn_are_read_as_they_come(tmp_path):
    packets = [(True, 0x02, b"", 1), (False, 0x12, b"", 1), (True, 0x18, HELLO, 1), (False, 0x18, FLIGHT, 1)]
    row = _facts(tmp_path, "flat", packets, 443)
    assert row["app"] == "tls" and row["name"] == "order.example" and row["ja3"] and row["ja3s"]
