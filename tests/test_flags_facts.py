"""The flags made from the facts of the scan, the wider guess and lead, and what each says for itself."""

import os

import pytest

from py_func import decode, engine_py
from py_func.session import FLAGS, NXDOMAIN_NAMES, Session
from py_func.store import Store
from tests import synth
from tests.test_marks_facts import FILLER, GET, PE, _answer, _cert, _nbss, _smb2_write, _tgs
from tests.test_session import T0, _tcp, _udp

HOME, DC, WEB = "10.0.0.7", "10.0.0.10", "198.51.100.77"
BASIC = b"GET /a HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic YTpi\r\n\r\n"
REFUSED = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
TORRENT = b"\x13BitTorrent protocol" + bytes(48)


class Capture:
    """Conversations written one after the other, then opened with a reader."""

    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.frames = []
        self.port = 40000

    def tcp(self, at, client, server, port, hello=b"hi", reply=b"ok", lasting=0.0):
        self.port += 1
        for wait, src, dst, sport, dport, flags, data in (
                (0, client, server, self.port, port, 0x02, b""), (0.001, server, client, port, self.port, 0x12, b""),
                (0.002, client, server, self.port, port, 0x18, hello),
                (0.003 + lasting, server, client, port, self.port, 0x18, reply)):
            self.frames.append((T0 + at + wait, _tcp(src, dst, sport, dport, flags, data)))

    def lookup(self, at, client, name, rcode=3, port=None):
        self.port += 1
        port = port or self.port
        self.frames.append((T0 + at, _udp(client, DC, port, 53, synth.dns_query(name))))
        self.frames.append((T0 + at + 0.01, _udp(DC, client, 53, port, synth.dns_response(name, [], rcode=rcode))))

    def open(self):
        path = str(self.tmp_path / "t.pcap")
        w = synth.CaptureWriter(path)
        for at, frame in sorted(self.frames, key=lambda f: f[0]):
            w.write(at, frame)
        w.close()
        engine_py.scan(path, str(self.tmp_path / "out"))
        se = Session(Store(str(self.tmp_path / "out")), path)
        se.reader = decode.PacketReader(path, se.store.meta)
        return se


@pytest.fixture
def cap(tmp_path):
    return Capture(tmp_path)


def _said(se, flag):
    """What the first stream with the flag says about it."""
    return [line for line in se.evidence(se.match("is:" + flag)[0]) if line.startswith(flag + ": ")]


def test_new_flags_take_the_next_bits():
    assert [FLAGS[name] for name in ("lead", "drop", "certname", "expired", "nxdomain", "roast", "long")] \
        == [1 << bit for bit in range(23, 30)]
    assert sorted(FLAGS.values()) == [1 << bit for bit in range(30)]


@pytest.mark.parametrize("server, port, hello, reply, said", (
    (DC, 80, GET, _answer("text/plain; charset=utf-8", PE), "program sent as text/plain"),
    (WEB, 80, GET, _answer("application/octet-stream", PE), "program sent as application/octet-stream"),
    (WEB, 80, GET, _answer("text/plain", FILLER), "MZ sent as text/plain"),
    (WEB, 80, GET, _answer("image/png", b"PK\x03\x04" + bytes(30)), "archive sent as image/png"),
    (WEB, 80, GET, _answer("text/plain", b"1a4\r\n" + PE, "Transfer-Encoding: chunked"), "program sent as text/plain"),
    (DC, 445, _nbss(_smb2_write(FILLER)), b"ok", "program written over SMB"),
    (DC, 80, GET, _answer("text/plain", FILLER), None),
    (WEB, 80, GET, _answer("text/plain", b"hello"), None)))
def test_drop(cap, server, port, hello, reply, said):
    cap.tcp(0, HOME, server, port, hello, reply)
    se = cap.open()
    assert len(se.match("is:drop is:lead")) == len(se.match("is:drop")) == (said is not None)
    if said:
        assert _said(se, "drop") == ["drop: " + said]
        se.reader = None
        assert len(_said(se, "drop")) == 1


def test_a_certificate_for_another_name_or_out_of_date_is_a_lead_from_outside_only(cap):
    hello = synth.tls_client_hello("www.a.example")
    for server in (DC, WEB):
        cap.tcp(0, HOME, server, 443, hello, synth.tls_server_flight(False, 0xC02F, cert=_cert(stop=b"400101000000Z")))
        cap.tcp(1, HOME, server, 443, hello,
                synth.tls_server_flight(False, 0xC02F, cert=_cert("www.a.example", stop=b"230201000000Z")))
    se = cap.open()
    for flag, said in (("certname", "asked for www.a.example, certificate for another"),
                       ("expired", "certificate outside its dates")):
        assert len(se.match("is:" + flag)) == 2 and _said(se, flag) == ["%s: %s" % (flag, said)]
        assert [se.row(i)[4] for i in se.match("is:lead is:" + flag)] == [WEB]


@pytest.mark.parametrize("names, step, marked", ((NXDOMAIN_NAMES, 12, True), (NXDOMAIN_NAMES - 1, 12, False),
                                                 (NXDOMAIN_NAMES, 12.5, False)))
def test_nxdomain(cap, names, step, marked):
    for k in range(names):
        cap.lookup(k * step, HOME, "x%d.gone.example" % k)
        cap.lookup(k * step, "10.0.0.8", "same.gone.example")
    se = cap.open()
    assert len(se.match("is:nxdomain")) == (names if marked else 0)
    if marked:
        assert set(se.match("is:nxdomain")) == set(se.match("client:" + HOME)) == set(se.match("is:lead"))
        assert _said(se, "nxdomain") == ["nxdomain: 50 names failed in 10 min"]


def test_names_that_failed_behind_a_search_domain_do_not_count(cap):
    for k in range(60):
        cap.lookup(k, HOME, "www.site%d.example" % k, rcode=0)
        cap.lookup(k, HOME, "www.site%d.example.corp.example" % k)
    assert not len(cap.open().match("is:nxdomain"))


@pytest.mark.parametrize("step, marked", ((1, True), (60, False)))
def test_one_socket_that_asks_for_every_name(cap, step, marked):
    for k in range(60):
        cap.lookup(k * step, HOME, "x%d.gone.example" % k, port=5353 + 1000)
    se = cap.open()
    assert se.n == 1 and len(se.match("is:nxdomain")) == marked


@pytest.mark.parametrize("services, step, marked", ((5, 150, True), (4, 1, False), (5, 151, False)))
def test_roast(cap, services, step, marked):
    for k in range(services):
        cap.tcp(k * step, HOME, DC, 88, _nbss(_tgs(service=("HTTP", "s%d.example" % k))))
        cap.tcp(k * step, "10.0.0.8", DC, 88, _nbss(_tgs(service=("HTTP", "s0.example"))))
    se = cap.open()
    assert len(se.match("is:roast")) == len(se.match("is:roast is:lead client:" + HOME)) == (services if marked else 0)
    if marked:
        assert _said(se, "roast") == ["roast: 5 services asked with RC4 in 10 min"]


@pytest.mark.parametrize("server, lasting, marked", ((WEB, 3600, True), (WEB, 3590, False), (DC, 4000, False)))
def test_long(cap, server, lasting, marked):
    cap.tcp(0, HOME, server, 443, lasting=lasting)
    se = cap.open()
    assert len(se.match("is:long")) == marked
    if marked:
        assert _said(se, "long") == ["long: open 60 min, 4 packets"]


@pytest.mark.parametrize("servers, sessions, port, marked", ((10, 1, 22, True), (10, 3, 3389, True), (9, 1, 22, False),
                                                             (10, 4, 22, False), (12, 1, 25, False)))
def test_a_login_tried_on_many_servers_is_guessing(cap, servers, sessions, port, marked):
    for k in range(servers):
        for n in range(sessions):
            cap.tcp(600 * k + n, HOME, "10.0.1.%d" % (1 + k), port)
    se = cap.open()
    assert len(se.match("is:guess")) == (servers * sessions if marked else 0)
    if marked:
        assert _said(se, "guess") == ["guess: 10 servers tried on %s in 90 min" % {22: "SSH", 3389: "RDP"}[port]]


@pytest.mark.parametrize("times, step, marked", ((10, 33, True), (9, 1, False), (10, 34, False)))
def test_logins_refused_are_guessing(cap, times, step, marked):
    for k in range(times):
        cap.tcp(k * step, HOME, DC, 80, BASIC, REFUSED)
        cap.tcp(k * step, HOME, "10.0.2.%d" % (1 + k), 80, BASIC, REFUSED)
    se = cap.open()
    assert len(se.match("is:guess")) == len(se.match("is:guess server:" + DC)) == (times if marked else 0)
    if marked:
        assert _said(se, "guess") == ["guess: 10 logins refused in 5 min"]


def test_a_policy_protocol_to_outside_is_a_lead_and_says_so(cap):
    cap.tcp(0, HOME, WEB, 6881, TORRENT)
    cap.tcp(0, HOME, DC, 6881, TORRENT)
    se = cap.open()
    assert [se.row(i)[4] for i in se.match("is:lead")] == [WEB]
    assert _said(se, "lead") == ["lead: BitTorrent to outside"]


def test_login_says_where(cap):
    cap.tcp(0, HOME, WEB, 8443, BASIC, _answer("text/plain", b"ok"))
    cap.tcp(1, HOME, DC, 80, BASIC, _answer("text/plain", b"ok"))
    se = cap.open()
    assert _said(se, "login") == ["login: HTTP, off its port, to outside"]
    assert se.evidence(se.match("server:" + DC)[0]) == ["login: HTTP"]


def test_every_flag_is_on_the_page():
    with open(os.path.join(os.path.dirname(decode.__file__), "web", "app.js"), encoding="utf-8") as fh:
        page = fh.read()
    for name in ("drop", "certname", "expired", "nxdomain", "roast", "long"):
        assert "[%d, '%s']" % (FLAGS[name], name) in page and page.count("'%s'" % name) >= 2
