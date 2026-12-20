"""The name a stream itself carries is kept when it is not a host name: '?' stands for what cannot be shown."""

import os

import pytest

from tests import synth
from tests.test_engines import CORE, Talk

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")

CARRIED = [
    ("plain.example", "plain.example"),
    ("Mixed.Example.", "mixed.example"),
    ("<img src=x onerror=window.pwn=5>", "<img?src=x?onerror=window.pwn=5>"),
    ("C2<IMG>.Bad.Test", "c2<img>.bad.test"),
    ("caf\u00e9.example", "caf??.example"),
    ("a\tb\x7f.example", "a?b?.example"),
    ("x" * 300, "x" * 253),
    ("?" * 260, "?" * 253),
]
HOSTS = CARRIED + [
    ("host.example:8080", "host.example"),
    ("[2001:db8::1]:8080", "[2001:db8::1]"),
    ("[2001:db8::1]", "[2001:db8::1]"),
    ("[2001:db8::1", "[2001:db8::1"),
    ("bad host.example:80", "bad?host.example"),
]


def _row(tmp_path, tag, dport, said):
    talk = Talk(str(tmp_path / (tag + ".pcap")), dport=dport)
    t = 1700000000.0
    talk.tcp(t, True, 0x02, syn=synth._SYN_WIN11)
    talk.tcp(t + 0.001, False, 0x12, syn=synth._SYN_LINUX)
    talk.tcp(t + 0.01, True, 0x18, said)
    return talk.check(tmp_path, tag=tag)[0]


@pytest.mark.parametrize("n", range(len(CARRIED)))
def test_a_server_name_that_is_not_a_host_name_is_still_the_name(tmp_path, n):
    sent, shown = CARRIED[n]
    usual = _row(tmp_path, "usual", 443, synth.tls_client_hello("a" * len(sent.encode()), profile=synth.PROFILES[0]))
    row = _row(tmp_path, "odd", 443, synth.tls_client_hello(sent, profile=synth.PROFILES[0]))
    assert row["name"] == shown and (row["ja3"], row["ja4"]) == (usual["ja3"], usual["ja4"]) and row["ja4"][3] == "d"


@pytest.mark.parametrize("n", range(len(HOSTS)))
def test_a_host_header_that_is_not_a_host_name_is_still_the_name(tmp_path, n):
    sent, shown = HOSTS[n]
    assert _row(tmp_path, "host", 80, synth.http_request(sent))["name"] == shown


def test_no_name_is_carried_by_an_empty_one(tmp_path):
    assert _row(tmp_path, "dots", 80, synth.http_request("..."))["name"] == ""
    assert _row(tmp_path, "none", 80, b"GET / HTTP/1.1\r\nHost:\r\n\r\n")["name"] == ""
