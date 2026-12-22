"""Streams named after the stream that announced them, and names that need the ports or a later payload."""

import os
import random
import struct

import pytest

from py_func import engine_py
from py_func.proto import APPS, HOME, shown
from tests.synth import CaptureWriter, eth, ip4, ip6, ipv4, ipv6, tcp, udp
from tests.test_engines import CORE, _mutate, _store, same
from tests.test_payload_names import _ssl2

pytestmark = pytest.mark.skipif(not os.path.exists(CORE), reason="Rust core not built")

CLIENT, SERVER, OTHER = ip4("10.0.0.5"), ip4("192.0.2.9"), ip4("192.0.2.77")
CLIENT6, SERVER6 = ip6("2001:db8::5"), ip6("2001:db8::9")
SOUND = b"\x80\x00\x00\x01" + bytes(range(168))
REPORT = b"\x80\xc8\x00\x06" + bytes(24)
INVITE = b"INVITE sip:b@example.net SIP/2.0\r\nContent-Type: application/sdp\r\n\r\n"
OK = b"SIP/2.0 200 OK\r\nContent-Type: application/sdp\r\n\r\n"


class Talk:
    """A capture written one packet at a time."""

    def __init__(self, path):
        self.w = CaptureWriter(str(path))
        self.t = 1700000000.0
        self.seq = {}

    def _write(self, src, dst, proto, l4):
        self.t += 0.01
        packet = ipv4(src, dst, proto, l4) if len(src) == 4 else ipv6(src, dst, proto, l4)
        self.w.write(self.t, eth(packet, 0x0800 if len(src) == 4 else 0x86DD))

    def udp(self, src, sport, dst, dport, data):
        self._write(src, dst, 17, udp(sport, dport, data))

    def tcp(self, src, sport, dst, dport, data=b"", flags=0x18):
        at = self.seq.get((src, sport, dst, dport), 1000)
        self._write(src, dst, 6, tcp(sport, dport, flags, data, seq=at, ack=self.seq.get((dst, dport, src, sport), 0)))
        self.seq[(src, sport, dst, dport)] = at + len(data) + (flags & 2) // 2

    def connect(self, src, sport, dst, dport):
        self.tcp(src, sport, dst, dport, flags=0x02)
        self.tcp(dst, dport, src, sport, flags=0x12)

    def control(self, *lines, client=CLIENT, server=SERVER, port=21):
        """An FTP control connection; lines: (from the client, text)."""
        self.connect(client, 40000, server, port)
        self.tcp(server, port, client, 40000, b"220 FTP ready\r\n")
        for up, line in lines:
            ends = (client, 40000, server, port) if up else (server, port, client, 40000)
            self.tcp(*ends, line + b"\r\n")


def _sdp(ip, port, media=b"m=audio %d RTP/AVP 0"):
    return b"v=0\r\ns=-\r\nc=IN IP4 " + ip + b"\r\nt=0 0\r\n" + media % port + b"\r\n"


def _names(tmp_path, build):
    """{(port a, port b): app} as both engines name the streams of what ``build`` sends."""
    path = tmp_path / "talk.pcap"
    talk = Talk(path)
    build(talk)
    talk.w.close()
    st = _store(path, tmp_path)
    return {tuple(sorted((st.ap[i], st.bp[i]))): APPS[st.app[i]] for i in range(st.n)}


@pytest.mark.parametrize("up, line, src, sport, dst, dport", [
    (True, b"PORT 10,0,0,5,156,68", SERVER, 20, CLIENT, 40004),
    (True, b"port 10,0,0,5,156,68", SERVER, 45000, CLIENT, 40004),
    (True, b"PORT 192,168,1,5,156,68", SERVER, 20, CLIENT, 40004),
    (True, b"EPRT |1|10.0.0.5|40004|", SERVER, 20, CLIENT, 40004),
    (False, b"227 Entering Passive Mode (192,0,2,9,156,68).", CLIENT, 41000, SERVER, 40004),
    (False, b"227 Entering Passive Mode 192,0,2,77,156,68", CLIENT, 41000, OTHER, 40004),
    (False, b"226 Done\r\n227 Entering Passive Mode (192,0,2,9,156,68)", CLIENT, 41000, SERVER, 40004),
    (False, b"229 Entering Extended Passive Mode (|||40004|)", CLIENT, 41000, SERVER, 40004),
])
def test_ftp_data(tmp_path, up, line, src, sport, dst, dport):
    def build(talk):
        talk.control((up, line))
        talk.connect(src, sport, dst, dport)
        talk.tcp(src, sport, dst, dport, b"anything at all")
        talk.connect(src, sport + 1, dst, dport)
    names = _names(tmp_path, build)
    assert names[(21, 40000)] == "ftp"
    assert names[tuple(sorted((sport, dport)))] == "ftp-data"
    assert names[tuple(sorted((sport + 1, dport)))] == ""


@pytest.mark.parametrize("line", [
    b"227 Entering Passive Mode (192,0,2,9,156)", b"227 Entering Passive Mode (192,0,2,9,256,68)",
    b"229 Entering Extended Passive Mode (||40004|)", b"229 Entering Extended Passive Mode (|||40004)",
    b"200 PORT 192,0,2,9,156,68", b"227 Entering Passive Mode (192,0,2,9,156,69)"])
def test_other_ftp_lines_announce_nothing(tmp_path, line):
    def build(talk):
        talk.control((False, line))
        talk.connect(CLIENT, 41000, SERVER, 40004)
    assert _names(tmp_path, build)[(40004, 41000)] == ""


def test_ftp_data_over_ipv6(tmp_path):
    def build(talk):
        talk.control((True, b"EPRT |2|2001:db8::5|40004|"), client=CLIENT6, server=SERVER6)
        talk.connect(SERVER6, 20, CLIENT6, 40004)
    assert _names(tmp_path, build)[(20, 40004)] == "ftp-data"


def test_ftp_data_of_a_control_stream_joined_late(tmp_path):
    def build(talk):
        talk.tcp(SERVER, 21, CLIENT, 40000, b"227 Entering Passive Mode (192,0,2,9,156,68).\r\n")
        talk.connect(CLIENT, 41000, SERVER, 40004)
    assert _names(tmp_path, build) == {(21, 40000): "ftp", (40004, 41000): "ftp-data"}


def test_an_announcement_expires(tmp_path):
    def build(talk):
        talk.control((False, b"229 Entering Extended Passive Mode (|||40004|)"))
        talk.t += engine_py.TOLD_TIME + 1
        talk.connect(CLIENT, 41000, SERVER, 40004)
    assert _names(tmp_path, build)[(40004, 41000)] == ""


def test_tftp_data_comes_from_a_new_port(tmp_path):
    def build(talk):
        talk.udp(CLIENT, 41000, SERVER, 69, b"\x00\x01boot.cfg\x00octet\x00")
        talk.udp(SERVER, 42000, CLIENT, 41000, b"\x00\x03\x00\x01" + bytes(512))
        talk.udp(CLIENT, 41000, SERVER, 42000, b"\x00\x04\x00\x01")
        talk.udp(CLIENT, 41000, SERVER, 69, b"\x00\x02log.txt\x00octet\x00")
        talk.udp(SERVER, 42001, CLIENT, 41000, b"\x00\x04\x00\x00")
        talk.udp(SERVER, 42002, CLIENT, 41000, b"\x00\x09\x00\x00")
        talk.udp(SERVER, 42003, CLIENT, 41001, b"\x00\x03\x00\x01" + bytes(512))
    names = _names(tmp_path, build)
    assert names[(69, 41000)] == names[(41000, 42000)] == names[(41000, 42001)] == "tftp"
    assert names[(41000, 42002)] == names[(41001, 42003)] == ""


def test_rtp_announced_by_sip(tmp_path):
    def build(talk):
        talk.udp(CLIENT, 5060, SERVER, 5060, INVITE + _sdp(b"10.0.0.5", 30000))
        talk.udp(SERVER, 5060, CLIENT, 5060, OK + _sdp(b"192.0.2.77", 30002))
        talk.udp(CLIENT, 30000, OTHER, 30002, SOUND)
        talk.udp(CLIENT, 30001, OTHER, 30003, REPORT)
        talk.udp(CLIENT, 30010, OTHER, 30012, SOUND)
        talk.udp(OTHER, 30014, CLIENT, 30000, b"\x00" * 40)
    names = _names(tmp_path, build)
    assert names[(5060, 5060)] == "sip" and names[(30000, 30002)] == "rtp"
    assert names[(30001, 30003)] == names[(30010, 30012)] == names[(30000, 30014)] == ""


@pytest.mark.parametrize("body, app", [
    (b"v=0\r\nc=IN IP4 10.0.0.1\r\nm=video 30000 RTP/SAVP 96\r\nc=IN IP4 192.0.2.9/127\r\n", "rtp"),
    (b"v=0\r\nm=audio 30000/2 RTP/AVP 0\r\nc=IN IP4 192.0.2.9\r\n", "rtp"),
    (b"v=0\r\nc=IN IP4 192.0.2.9\r\nm=image 30000 udptl t38\r\n", ""),
    (b"v=0\r\nc=IN IP4 192.0.2.9\r\nm=audio 0 RTP/AVP 0\r\n", ""),
    (b"v=0\r\nc=IN IP4 192.0.2.9.1\r\nm=audio 30000 RTP/AVP 0\r\n", ""),
    (b"v=0\r\nm=audio 30000 RTP/AVP 0\r\n", ""),
    (b"c=IN IP4 192.0.2.9\r\nm=audio 30000 RTP/AVP 0\r\n", "")])
def test_session_descriptions(tmp_path, body, app):
    def build(talk):
        talk.connect(CLIENT, 41000, SERVER, 5060)
        talk.tcp(CLIENT, 41000, SERVER, 5060, INVITE)
        talk.tcp(SERVER, 5060, CLIENT, 41000, OK + body)
        talk.udp(CLIENT, 45000, SERVER, 30000, SOUND)
    assert _names(tmp_path, build)[(30000, 45000)] == app


def test_rtp_announced_by_sip_over_ipv6(tmp_path):
    def build(talk):
        talk.udp(CLIENT6, 5060, SERVER6, 5060, INVITE + b"v=0\r\nc=IN IP6 2001:db8::5\r\nm=audio 30000 RTP/AVP 0\r\n")
        talk.udp(SERVER6, 30002, CLIENT6, 30000, SOUND)
    assert _names(tmp_path, build)[(30000, 30002)] == "rtp"


def test_rtp_announced_by_rtsp(tmp_path):
    def build(talk):
        talk.connect(CLIENT, 41000, SERVER, 554)
        talk.tcp(CLIENT, 41000, SERVER, 554, b"SETUP rtsp://s/1 RTSP/1.0\r\nTransport: RTP/AVP;unicast;client_port=5000-5001\r\n\r\n")
        talk.udp(OTHER, 6000, CLIENT, 5000, SOUND)
        talk.tcp(SERVER, 554, CLIENT, 41000,
                 b"RTSP/1.0 200 OK\r\nTransport: RTP/AVP;client_port=5002-5003;server_port=6970-6971\r\n\r\n")
        talk.udp(SERVER, 6972, CLIENT, 5002, SOUND)
        talk.udp(SERVER, 6970, CLIENT, 5010, SOUND)
        talk.udp(SERVER, 6980, CLIENT, 5012, SOUND)
    names = _names(tmp_path, build)
    assert names[(554, 41000)] == "rtsp" and names[(5012, 6980)] == ""
    assert names[(5000, 6000)] == names[(5002, 6972)] == names[(5010, 6970)] == "rtp"


def test_dhcpv6(tmp_path):
    client_id = struct.pack("!HH", 1, 10) + bytes(range(10))
    solicit = b"\x01\xab\xcd\xef" + client_id + b"\x00\x08\x00\x02\x00\x00"

    def build(talk):
        talk.udp(CLIENT6, 546, SERVER6, 547, solicit)
        talk.udp(SERVER6, 547, SERVER6, 547, b"\x0c\x00" + CLIENT6 + SERVER6 + struct.pack("!HH", 9, len(solicit)) + solicit)
        talk.udp(CLIENT6, 546, SERVER6, 9999, solicit)
    names = _names(tmp_path, build)
    assert names == {(546, 547): "dhcpv6", (547, 547): "dhcpv6", (546, 9999): ""}


def test_a_dhcpv6_message_with_a_cut_option_has_no_name(tmp_path):
    assert _names(tmp_path, lambda talk: talk.udp(CLIENT6, 546, SERVER6, 547, b"\x01\xab\xcd\xef\x00\x01\x00\x09ab")) \
        == {(546, 547): ""}


def test_the_version_of_an_ssl2_hello(tmp_path):
    path = tmp_path / "ssl2.pcap"
    talk = Talk(path)
    for n, version in enumerate((2, 0x0301)):
        talk.connect(CLIENT, 41000 + n, SERVER, 443)
        talk.tcp(CLIENT, 41000 + n, SERVER, 443, _ssl2(version))
    talk.w.close()
    st = _store(path, tmp_path)
    assert {st.ap[i]: (APPS[st.app[i]], st.tlsv[i]) for i in range(st.n)} == {41000: ("tls", 2), 41001: ("tls", 0)}


def test_the_table_of_announcements_is_bounded(tmp_path):
    path = tmp_path / "many.pcap"
    talk = Talk(path)
    talk.control()
    for block in range(180):
        talk.t -= 0.009
        talk.tcp(SERVER, 21, CLIENT, 40000, b"".join(
            b"229 x (|||%d|)\r\n" % (1024 + block * 100 + n) for n in range(100)))
    talk.connect(CLIENT, 41000, SERVER, 1024 + 5)
    talk.connect(CLIENT, 41001, SERVER, 1024 + 17950)
    talk.w.close()
    st = _store(path, tmp_path)
    names = {st.ap[i]: APPS[st.app[i]] for i in range(st.n)}
    assert names[41000] == "" and names[41001] == "ftp-data"


def test_announcements_fuzzed(tmp_path):
    """Changed and cut announcements: the engines still agree."""
    rnd = random.Random(20261222)
    lines = [b"PORT 10,0,0,5,156,68", b"EPRT |1|10.0.0.5|40004|", b"EPRT |2|2001:db8::5|40004|",
             b"227 Entering Passive Mode (192,0,2,9,156,68).", b"229 Extended (|||40004|)"]
    bodies = [_sdp(b"10.0.0.5", 40004), b"v=0\r\nc=IN IP6 2001:db8::5\r\nm=audio 40004 RTP/AVP 0\r\n",
              b"Transport: RTP/AVP;client_port=40004-40005;server_port=40004\r\n\r\n"]
    for turn in range(150):
        path = tmp_path / "fuzz.pcap"
        talk = Talk(path)
        talk.control(*((rnd.random() < 0.5, _mutate(rnd, rnd.choice(lines))) for _ in range(3)))
        talk.udp(CLIENT, 5060, SERVER, 5060, INVITE + _mutate(rnd, rnd.choice(bodies)))
        talk.connect(CLIENT, 41000, SERVER, 554)
        talk.tcp(CLIENT, 41000, SERVER, 554, b"SETUP rtsp://s/1 RTSP/1.0\r\n" + _mutate(rnd, rnd.choice(bodies)))
        for a, b in ((CLIENT, SERVER), (SERVER, CLIENT), (SERVER6, CLIENT6)):
            talk.connect(a, 42000, b, 40004)
            talk.udp(a, 42000, b, 40004, _mutate(rnd, SOUND) or b"\x00")
        talk.w.close()
        same(path, tmp_path)


def test_announced_streams_are_not_on_a_wrong_port():
    for name in ("ftp-data", "rtp", "tftp"):
        assert name not in HOME
    assert shown(17, 42000, 41000, APPS.index("tftp")) == ("TFTP", False)
    assert shown(6, 20, 40004, APPS.index("ftp-data")) == ("FTP data", False)
    assert shown(6, 9999, 41000, APPS.index("modbus")) == ("Modbus", True)
    assert shown(17, 1853, 41000, 0) == ("GoTo media", False)
