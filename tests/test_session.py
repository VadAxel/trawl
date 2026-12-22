"""Engine output -> session: totals, orientation, fingerprints, lenses, filters, queries, packets."""

import json
import os
import subprocess

import pytest

from py_func import compare, decode, engine_py, export
from py_func.proto import APPS, classify, shown
from py_func.session import (CONV_SORTS, FLAGS, GROUPS, KEYS, NOISE, NUMERIC, SCAN_TARGETS, FilterError, Session, _domain,
                             _host_kinds, load_badfp)
from py_func.search import Hits
from py_func.store import Store
from tests import synth

BAD = "185.234.217.222"


class Blocklist:
    def __contains__(self, ip):
        return ip == synth.ip4(BAD)


@pytest.fixture(scope="module")
def cap(tmp_path_factory):
    folder = tmp_path_factory.mktemp("cap")
    path = str(folder / "office.pcap")
    w = synth.office_capture(path, packets=16000, tail_hosts=150, bad_ips=[BAD])
    engine_py.scan(path, str(folder / "out"))
    store = Store(str(folder / "out"))
    badfp = folder / "badfp.txt"
    badfp.write_text("# test\nt12i030400_870ad31196fc_6544370ae379 implant\n")
    se = Session(store, path, None, Blocklist(), load_badfp(str(badfp)))
    return w, se, decode.PacketReader(path, store.meta)


def test_totals_and_direction(cap):
    w, se, _ = cap
    s = se.store
    assert s.meta["packets"] == w.packets and s.meta["bytes"] == w.wire_bytes
    assert sum(se.pk) == w.packets and sum(se.tot) == w.wire_bytes
    assert s.flow_ix[-1] == w.packets
    for i in se.match("port:443,53,80,23,22"):
        assert s.bp[i] in (443, 53, 80, 23, 22) or s.ap[i] in (443, 53, 80, 23, 22)
    assert all(s.bp[i] == 443 for i in se.match("svc:=https"))
    got = {}
    for i in se.match("-proto:arp"):
        for key, pk, by in (((s.proto[i], s.ips[s.a[i]], s.ap[i], s.ips[s.b[i]], s.bp[i]), s.pka[i], s.bya[i]),
                            ((s.proto[i], s.ips[s.b[i]], s.bp[i], s.ips[s.a[i]], s.ap[i]), s.pkb[i], s.byb[i])):
            if pk:
                t = got.setdefault(key, [0, 0])
                t[0] += pk
                t[1] += by
    assert got == w.truth


def test_fingerprints_reach_the_flows(cap):
    _, se, _ = cap
    s = se.store
    st = s.strings
    assert {st[v] for v in s.ja4 if v} >= {"t13d1516h2_8daaf6152771_e5627efa2ab1", "t12i030400_870ad31196fc_6544370ae379"}
    assert "t130200_1301_a56c5b993250" in {st[v] for v in s.ja4s if v}
    assert "64240_2-1-3-1-1-4_1460_8" in {st[v] for v in s.ja4t if v}
    assert {st[v] for v in s.ja4ssh if v} == {"c36s36_c100s100_c99s0"}
    assert any(st[v].startswith("po11cr04svse_") for v in s.ja4h if v)
    assert len({st[v] for v in s.ja4x if v}) == 2
    split = se.flows("name:split.hello.example")["rows"][0]
    assert split[15].startswith("t13d") and split[6] == "split.hello.example"
    assert se.flows("ip:2001:db8:1::10 app:tls")["rows"][0][6] == "ipv6.cloudflare.com"
    assert all(se.store.tlsv[i] == 0x0303 for i in se.match("tls:1.2")) and len(se.match("tls:1.2")) > 0


def test_lenses(cap):
    _, se, _ = cap
    beacon = se.flows("is:beacon")
    assert beacon["total"] == 14 and all(r[4] == "203.0.113.77" and 59 < r[25] < 61 for r in beacon["rows"])
    thin = se.flows("is:thin")["rows"]
    assert [r[4] for r in thin] == ["198.51.100.23"]
    assert {r[4] for r in se.flows("is:rarefp", limit=500)["rows"]} >= {"203.0.113.77"}
    assert {r[2] for r in se.flows("is:scan", limit=1000)["rows"]} == {"45.155.205.233", "192.168.1.16"}
    assert {r[4] for r in se.flows("is:bad")["rows"]} == {BAD}
    assert {r[4] for r in se.flows("is:badfp", limit=100)["rows"]} == {"203.0.113.77"}
    assert "203.0.113.77" in {r[4] for r in se.flows("is:rare", limit=1000)["rows"]}
    assert not any(r[6] == "www.google.com" for r in se.flows("is:rare", limit=1000)["rows"])
    noise = se.flows("is:noise", limit=1000)["rows"]
    assert noise and all(r[8] in ("mDNS", "ARP", "IGMP", "ICMPv6") or r[4].endswith(".255") or r[4].startswith(("224.", "ff02"))
                         for r in noise)
    assert se.summary()["lenses"]["beacon"] == 14


def test_filter_language(cap):
    _, se, _ = cap
    n = se.n
    count = lambda q: len(se.match(q))
    assert count("") == n and count("is:noise") + count("-is:noise") == n
    assert count("port:443") == count("port:443 or port:99999999"[:8])
    assert count("(port:22 or port:23)") == count("port:22,23") == count("port:22-23")
    assert count("ip:192.168.1.0/24") >= count("ip:192.168.1.14") > 0
    assert count("client:192.168.1.14") + count("server:192.168.1.14") >= count("ip:192.168.1.14")
    assert count("name:google") > count("name:=www.google.com") > 0 and count("name:*.google.com") > 0
    assert count("google") >= count("name:google")
    assert count("bytes>100k") + count("bytes<=100k") == n
    assert count("dur>10m") == 1 and count("up>10k down<1k") >= 0
    assert count("ja4:t13d1516h2") == count("fp:t13d1516h2_8daaf6152771")
    assert count("not is:noise") == count("-is:noise") == count("!is:noise")
    assert count("t:0-5") < n and count("t:0-999999") == n
    assert count('name:"www.google.com"') == count("name:www.google.com")
    assert count("proto:udp") + count("proto:tcp") < n and count("proto:arp") == 1
    assert count("app:ssh") == 1 and count("is:tls") == count("app:tls")
    assert count("flow:0,1,2") == 3
    for bad in ("bogus:1", "port:abc", "(port:1", "bytes>x", "tls:9", "is:nothing", "not", "port:1 )"):
        with pytest.raises(FilterError):
            se.match(bad)
    with pytest.raises(FilterError):
        se.match("__import__('os'):1")
    assert count("__import__('os').system('x')") == 0


def test_sorting_and_paging(cap):
    _, se, _ = cap
    rows = se.flows("", "bytes", True, 0, 50)["rows"]
    assert [r[10] + r[11] for r in rows] == sorted((r[10] + r[11] for r in rows), reverse=True)
    rows = se.flows("-is:noise", "time", False, 0, 50)["rows"]
    assert [r[1] for r in rows] == sorted(r[1] for r in rows)
    a = se.flows("", "bytes", True, 0, 10)["rows"] + se.flows("", "bytes", True, 10, 10)["rows"]
    assert a == se.flows("", "bytes", True, 0, 20)["rows"]


def test_groups(cap):
    _, se, _ = cap
    g = se.groups("-is:noise", "ja4", "clients", False)
    assert g["rows"][0][0] in ("t12i030400_870ad31196fc_6544370ae379", "t13d1517h2_8daaf6152771_5fb3489db586")
    assert g["rows"][0][4] == 1
    implant = [r for r in g["rows"] if r[0].startswith("t12i0304")][0]
    assert implant[7] == "implant" and implant[1] == 14
    g = se.groups("", "svc")
    assert sum(r[2] for r in g["rows"]) == sum(se.tot) and sum(r[1] for r in g["rows"]) == se.n
    assert se.groups("", "server")["rows"][0][7] or True
    with pytest.raises(FilterError):
        se.groups("", "nonsense")


@pytest.mark.parametrize("nodes", [1, 5, 40, 1000])
def test_graph_keeps_every_byte(cap, nodes):
    _, se, _ = cap
    for q in ("", "-is:noise", "is:beacon"):
        g = se.graph(q, nodes)
        ids = [i for i in se.match(q) if se.store.a[i]]
        total = sum(se.tot[i] for i in ids)
        same_group = total - sum(e[2] + e[3] for e in g["edges"])
        assert 0 <= same_group <= total
        if nodes >= 1000:
            assert same_group == sum(se.tot[i] for i in ids if se.store.a[i] == se.store.b[i])
        shown = sum(1 for n in g["nodes"] if "other" not in n) + sum(n.get("other", 0) for n in g["nodes"])
        assert shown == g["hosts"]
    assert BAD in {n["id"] for n in se.graph("", 3)["nodes"]}


def test_timeline(cap):
    w, se, _ = cap
    tl = se.timeline("", 100)
    assert sum(tl["all"]) == w.wire_bytes and tl["match"] is None and len(tl["all"]) <= 101
    tl = se.timeline("is:beacon", 100)
    assert abs(sum(tl["match"]) - se.totals("is:beacon")["bytes"]) < 1


def test_packets_tree_and_stream(cap):
    w, se, rd = cap
    flow = se.flows("is:beacon")["rows"][0][0]
    pk = decode.packet_rows(se, rd, flow)
    assert pk["total"] == len(pk["rows"]) == se.pk[flow]
    assert [r[5] for r in pk["rows"]][3:5] == ["ClientHello", "ServerHello, Certificate, ServerHelloDone"]
    assert pk["rows"][0][2] is True and pk["rows"][1][2] is False and "[SYN]" in pk["rows"][0][5]
    p = decode.packet(se, rd, pk["rows"][3][0])
    assert [n[0] for n in p["tree"]] == ["Ethernet", "IPv4", "TCP", "TLS record"]
    hello = p["tree"][3][4][3]
    fields = {c[0]: c[1] for c in hello[4]}
    assert fields["JA4"] == "t12i030400_870ad31196fc_6544370ae379" and fields["JA3 string"].startswith("771,")
    assert hello[5] == p["tree"][3][5] == p["tree"][3][4][0][5] == ["ja4:t12", "ja3:" + fields["JA3"], 'hex:"16 03 ?? ?? ?? 01"']
    assert se.flows("ja4:t12")["total"] >= 1 and se.flows(hello[5][1])["total"] >= 1
    raw = bytes.fromhex(p["hex"])
    for node in p["tree"]:
        stack = [node]
        while stack:
            n = stack.pop()
            assert 0 <= n[2] and n[2] + n[3] <= len(raw), n[:4]
            stack.extend(n[4])
    tcp = p["tree"][2]
    sport = [c for c in tcp[4] if c[0] == "Source port"][0]
    assert int.from_bytes(raw[sport[2]:sport[2] + sport[3]], "big") == int(sport[1])
    http = se.flows("app:http", "bytes", False)["rows"][0][0]
    st = decode.stream(se, rd, http)
    assert st["chunks"][0][0] is True and bytes.fromhex(st["chunks"][0][1]).startswith(b"POST /login HTTP/1.1\r\n")
    dns = decode.packet_rows(se, rd, se.flows("app:dns")["rows"][0][0])["rows"]
    assert dns[0][4] == "DNS" and dns[0][5].startswith("A ")
    arp = decode.packet_rows(se, rd, se.flows("proto:arp")["rows"][0][0])["rows"]
    assert arp[0][5].startswith("who has 192.168.1.1")


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_every_frame_decodes(tmp_path, fmt):
    """Random access by offset gives back exactly the frames the scan saw, in both formats."""
    path = str(tmp_path / "c.cap")
    w = synth.office_capture(path, packets=1500, fmt=fmt, scan_ports=40, sweep_hosts=30)
    engine_py.scan(path, str(tmp_path / "out"))
    store = Store(str(tmp_path / "out"))
    se = Session(store, path)
    rd = decode.PacketReader(path, store.meta)
    seen = wire = 0
    for flow in range(se.n):
        for row in decode.packet_rows(se, rd, flow, 0, 1000)["rows"]:
            seen += 1
            wire += row[3]
    assert seen == w.packets and wire == w.wire_bytes
    for n in range(0, w.packets, 97):
        decode.packet(se, rd, n)


def test_damaged_frames_decode_without_errors():
    import random
    rnd = random.Random(5)
    frame = synth.eth(synth.ipv4(synth.ip4("10.0.0.1"), synth.ip4("10.0.0.2"), 6,
                                 synth.tcp(50000, 443, 0x18, synth.tls_client_hello("a.example", profile=synth.PROFILES[0]))))
    for _ in range(3000):
        data = bytearray(frame[:rnd.randrange(1, len(frame))])
        for _ in range(rnd.randrange(4)):
            data[rnd.randrange(len(data))] = rnd.randrange(256)
        for lt in (1, 101, 113, 127, 0, 276):
            decode.Frame(bytes(data), lt)


def test_comparisons_and_quoted_values(cap):
    _, se, _ = cap
    n = se.n
    count = lambda q: len(se.match(q))
    s = se.store
    assert count("port>1023") == sum(1 for i in range(n) if s.bp[i] > 1023 or s.ap[i] > 1023)
    assert count("port=443") == count("port:443") and count("dport=443") == sum(1 for i in range(n) if s.bp[i] == 443)
    assert count("cport<1024") == sum(1 for i in range(n) if s.ap[i] < 1024)
    assert count("-port=443") == n - count("port=443")
    assert count("t>5") + count("-t>5") == n and count("t<5") == count("t:0-5")
    assert count("t>5 t<6") == count("t:5-6")
    assert count('svc:"=HTTPS alt"') == sum(1 for i in range(n) if se.svcs[se.svc[i]] == "HTTPS alt") > 0
    assert count('svc:"=HTTPS alt" or svc:=Telnet') == count('svc:"=HTTPS alt"') + count("svc:=Telnet")
    assert count("up>=1000 up<=1000") == sum(1 for i in range(n) if s.bya[i] == 1000)
    assert count("tls>1.2") == count("tls:1.3") and count("dur>=0") == n
    assert count("name:*.google.com") == count("name:=www.google.com") + count("name:=mail.google.com")
    assert count("ja4:t13d1516h2_") == count("ja4:t13d1516h2_8daaf6152771_e5627efa2ab1")


def test_alternatives_and_sorting(cap):
    _, se, _ = cap
    n = se.n
    count = lambda q: len(se.match(q))
    assert count("server:142.250.74.10,185.199.108.10") == count("server:142.250.74.10") + count("server:185.199.108.10") > 0
    assert count("ip:192.168.1.10,192.168.1.11") == len({*se.match("ip:192.168.1.10"), *se.match("ip:192.168.1.11")})
    assert count("name:=www.google.com,=github.com") == count("name:=www.google.com") + count("name:=github.com")
    assert count('svc:"=HTTPS alt,=Telnet"') == count('svc:"=HTTPS alt"') + count("svc:=Telnet")
    assert count("tls:1.2,1.3") == count("tls:1.2") + count("tls:1.3") and count("app:tls,http") == count("app:tls") + count("app:http")
    assert count("cc:US,SE") == count("cc:US") + count("cc:SE")
    assert count("-(server:142.250.74.10 port:443)") == n - count("server:142.250.74.10 port:443")
    assert count("ja4:t13d1516h2_,t12i030400_") == count("ja4:t13d1516h2_") + count("ja4:t12i030400_")
    for bad in ("tls:1.2,9", "app:tls,nope"):
        with pytest.raises(FilterError):
            se.match(bad)

    def column(sort, desc, pick, q="-is:noise"):
        return [pick(r) for r in se.flows(q, sort, desc, 0, 3000)["rows"]]

    for sort, pick in (("name", lambda r: r[6].lower()), ("svc", lambda r: r[8].lower()), ("cc", lambda r: r[9]),
                       ("ja4", lambda r: r[15])):
        for desc in (False, True):
            vals = column(sort, desc, pick)
            filled = [v for v in vals if v]
            assert filled == sorted(filled, reverse=desc), sort
            assert vals[:len(filled)] == filled
    import ipaddress
    addrs = [ipaddress.ip_address(v) for v in column("server", False, lambda r: r[4])]
    assert addrs == sorted(addrs, key=lambda a: (a.version, int(a)))
    tls = [v for v in column("tls", True, lambda r: r[14]) if v]
    assert tls == sorted(tls, reverse=True) and len(set(tls)) == 2
    ports = column("port", False, lambda r: r[5], "")
    assert [v for v in ports if v] == sorted(v for v in ports if v) and ports[0] > 0 and ports[-1] == 0
    assert len(se.match("", "server", False)) == n
    assert se.flows("", "nonsense")["rows"] == se.flows("", "bytes")["rows"]
    g = se.groups("", "port", "value", False)["rows"]
    ports = [int(r[0]) for r in g]
    assert ports == sorted(ports)
    for desc in (False, True):
        names = [r[0].lower() for r in se.groups("-is:noise", "name", "value", desc)["rows"]]
        assert names[-1] == "" and names[:-1] == sorted(names[:-1], reverse=desc)
    ips = [r[0] for r in se.groups("", "client", "value", False)["rows"] if "." in r[0]]
    assert ips == sorted(ips, key=lambda t: [int(x) for x in t.split(".")])


def test_filter_corners(cap):
    w, se, rd = cap
    n = se.n

    def count(q):
        return len(se.match(q))

    for bad in ("bytes>", "tls<", "t>", "name:", "is:", "port:", "flow:x", "dur=", "- )", '""', '"open', "flow:²",
                "flow:" + "9" * 5000, "tls:9", "not or x", "(" * 60 + "port:1" + ")" * 60, "t:99:99:99:99", "nmae:x"):
        with pytest.raises(FilterError):
            se.match(bad)
    assert count(" or ".join("port:%d" % p for p in range(600))) == count("port:0-599")
    assert count("- " * 30 + "port:443") == count("port:443")
    assert count("proto:6") == count("proto:tcp") and count("proto:6,17") == count("proto:tcp,udp")
    assert count("2001:db8::1") == 0 and count("fe80::/10") >= 0
    row = se.row(se.match("app:tls")[0])
    assert count("sport:%d client:%s" % (row[3], row[2])) >= 1 and count("dport:%d" % row[5]) == count("dport>=%d dport<=%d" % (row[5], row[5]))
    assert count('name:"=www.google.com"') == count("name:=www.google.com") > 0
    assert count('name:"=www.google.com,=github.com"') == count("name:=www.google.com") + count("name:=github.com")
    assert count(r'name:"=no\,such\"name"') == 0
    tcp = count("svc:=TCP")
    assert tcp > 0 and tcp == sum(1 for i in range(n) if se.row(i)[8] == "TCP")
    ja4 = se.row(se.match("app:tls")[0])[15]
    assert count("ja4:=" + ja4) == sum(1 for i in range(n) if se.row(i)[15] == ja4)
    assert count("ja4:%s*" % ja4[:8]) >= count("ja4:=" + ja4)
    assert count("tls:0x0303") == count("tls:1.2") and count("tls<0x0304") == count("tls<1.3")
    assert _same_spacing(se)
    from py_func.session import _glob
    for pat, text, want in (("*", "", True), ("a*", "abc", True), ("*c", "abc", True), ("a*c", "ac", True), ("a*c", "abd", False),
                            ("*b*", "abc", True), ("a**c", "abbbc", True), ("ab*ba", "aba", False), ("*a*a*a", "aa", False),
                            ("*.example.com", "x.example.com", True), ("*.example.com", "example.com", False)):
        assert _glob(pat)(text) is want, (pat, text)
    import time
    t = time.time()
    assert count("name:" + "*a" * 3000 + "*b") == 0 and count("name:" + "*" * 20000 + "zz") == 0
    assert time.time() - t < 2


def _same_spacing(se):
    """Spaces inside quotes are part of the value; outside they only separate."""
    return se.match('port:443   is:tls') is se.match("port:443 is:tls") and se.match('name:"a  b"') is not se.match('name:"a b"')


def test_empty_capture_opens(tmp_path):
    path = str(tmp_path / "empty.pcap")
    synth.CaptureWriter(path).close()
    engine_py.scan(path, str(tmp_path / "out"))
    se = Session(Store(str(tmp_path / "out")), path)
    assert se.flows("")["total"] == 0 and se.flows("port:443", "name", False)["rows"] == []
    assert se.graph("")["nodes"] == [] and se.totals("")["packets"] == 0
    assert se.timeline("")["all"] == [] and se.groups("", "server")["rows"] == []
    assert se.summary()["flows"] == 0


def test_stray_timestamps_do_not_stretch_the_capture(tmp_path):
    path = str(tmp_path / "t.pcap")
    w = synth.CaptureWriter(path)
    frame = synth.eth(synth.ipv4(synth.ip4("10.0.0.1"), synth.ip4("10.0.0.2"), 17, synth.udp(1000, 2000, bytes(50))))
    for i in range(3000):
        w.write(1700000000 + i * 0.1, frame)
    w.write(0.0, synth.eth(synth.ipv4(synth.ip4("10.0.0.3"), synth.ip4("10.0.0.2"), 17, synth.udp(1, 2, bytes(50)))))
    w.write(4000000000.0, synth.eth(synth.ipv4(synth.ip4("10.0.0.4"), synth.ip4("10.0.0.2"), 17, synth.udp(1, 2, bytes(50)))))
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    se = Session(Store(str(tmp_path / "out")), path)
    su = se.summary()
    assert 1699999999 < su["first"] < 1700000001 and 299 < su["last"] - su["first"] < 302
    assert any("2 packets with timestamps outside" in w_ for w_ in su["warnings"])
    tl = se.timeline("", 100)
    assert sum(tl["all"]) == 3000 * len(frame) and len(tl["all"]) <= 101 and min(tl["all"]) > 0
    assert len(se.match("t:0-400")) == 1 and se.n == 3
    clean = Session(Store(str(tmp_path / "out")), path)
    assert clean.t_start == su["first"]


def test_dns_lookups_are_found_by_name(cap):
    _, se, _ = cap
    rows = se.flows("app:dns name:no-such-host.invalid")["rows"]
    assert len(rows) == 1 and rows[0][6] == "no-such-host.invalid" and rows[0][5] == 53
    lookups = se.groups("app:dns", "name")["rows"]
    assert lookups[0][0] and sum(r[1] for r in lookups) == len(se.match("app:dns"))
    assert len(se.match("name:=www.google.com app:dns")) > 0 and len(se.match("name:=www.google.com app:tls")) > 0


def test_bad_time_is_a_filter_error(cap):
    _, se, _ = cap
    for bad in ("t:ab:cd", "t>x:y", "t:1:2:3:4", "t:12:3x-12:40"):
        with pytest.raises(FilterError):
            se.match(bad)
    assert len(se.match("t:00:00-23:59:59")) >= 0


def test_missing_databases_are_reported(cap, monkeypatch):
    from py_func import enrich, session
    _, se, _ = cap
    monkeypatch.setattr(enrich, "DEFAULT_GEO_DB", "/nonexistent/db.mmdb")
    monkeypatch.setattr(enrich.GeoIP, "__init__", lambda self, path="/nonexistent/db.mmdb": (_ for _ in ()).throw(OSError("no db")))
    monkeypatch.setattr(enrich.Blocklist, "__init__", lambda self, path="x": (_ for _ in ()).throw(OSError("no list")))
    warned = session.open_session(se.store, se.path).summary()["warnings"]
    assert any("no country lookup" in w for w in warned) and any("no bad-IP check" in w for w in warned)


class Geo:
    PLACES = {"8.8.8.8": ("US", "United States"), "77.88.8.8": ("RU", "Russia"), "130.237.72.201": ("SE", "Sweden")}

    def country(self, ip):
        return self.PLACES.get(".".join(map(str, ip)), ("", ""))


def _small(tmp_path, packets, geo=None):
    """A capture of (time, frame) pairs, scanned and opened."""
    path = str(tmp_path / "s.pcap")
    w = synth.CaptureWriter(path)
    for ts, frame in packets:
        w.write(ts, frame)
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    return Session(Store(str(tmp_path / "out")), path, geo)


def _syn(client, server, sport, dport):
    return synth.eth(synth.ipv4(synth.ip4(client), synth.ip4(server), 6, synth.tcp(sport, dport, 0x02)))


def test_comparisons_mean_what_they_say(cap):
    _, se, _ = cap
    s, n = se.store, se.n
    count = lambda q: len(se.match(q))
    assert count("dport>1023") == sum(1 for i in range(n) if s.bp[i] > 1023) > 0
    assert count("sport<1024") == sum(1 for i in range(n) if s.ap[i] < 1024)
    assert count("port>1023") == sum(1 for i in range(n) if s.bp[i] > 1023 or s.ap[i] > 1023)
    assert count("vlan<100") == sum(1 for i in range(n) if s.vlan[i] < 100)
    assert count("BYTES>1000") == count("bytes>1000") and count("Port:443") == count("port:443")
    assert count("port:443 and app:tls") == count("port:443 app:tls") == count("port:443 AND app:tls") > 0
    assert count("port:1000-") == count("port>=1000")
    assert count("stream:0-3") == 4 and count("stream:0-3,7") == 5 and count("stream<4") == 4
    for q, hint in (("port:443 && app:tls", "use and"), ("port:22 || port:23", "use or"),
                    ("ip.addr==192.168.1.14", "use ip:192.168.1.14"), ("tcp.port == 443", "use port=443"),
                    ("ip.src==192.168.1.14", "use client:192.168.1.14"), ("host 192.168.1.14", "use ip:192.168.1.14"),
                    ("port 80", "use port:80"), ("dst port 53", "use dport:53"), ("name=google", "use name:google"),
                    ("name!=google", "use -name:google"), ("bytes > 1000", "use bytes>1000"), ("port==443", "use port=443"),
                    ("proto:https", "use svc:https"), ("proto:tls", "use app:tls"), ("proto:dns", "use app:dns"),
                    ("stream:x", "0-3"), ("cc:usa", "two letters"), ("t:10-5", "end before start"),
                    ("start>5", "unknown key"), ("proto:ipv6", "ip:::/0"), ("ip:example.com", "an address"),
                    ("port :443", "use port:443$"), ("port eq 443", "use port=443"), ("bytes ge 1000", "use bytes>=1000"),
                    ("bytes:1000", "use bytes=1000"), ("bytes:>1000", "use bytes>1000"), ("port:>1023", "use port>1023"),
                    ("dur:5-10", "use dur>=5 dur<=10"), ("stream:9-3", "end before start")):
        with pytest.raises(FilterError, match=hint):
            se.match(q)
    for q in ("and port:443", "port:443 and", "port:443 and or port:80"):
        with pytest.raises(FilterError):
            se.match(q)


def test_bare_protocol_words_find_their_streams(cap):
    _, se, _ = cap
    tls = set(se.match("tls"))
    assert tls >= set(se.match("app:tls")) and set(se.match("tcp")) >= set(se.match("proto:tcp")) > set()


def test_inbound_and_both_countries(tmp_path):
    se = _small(tmp_path, [(1700000000.0, _syn("8.8.8.8", "10.0.0.5", 40000, 22)),
                           (1700000001.0, _syn("10.0.0.5", "77.88.8.8", 40001, 443)),
                           (1700000002.0, _syn("130.237.72.201", "8.8.8.8", 40002, 53)),
                           (1700000003.0, _syn("10.0.0.6", "10.0.0.5", 40003, 445))], Geo())
    rows = {se.row(i)[2]: i for i in range(se.n)}
    assert list(se.match("is:inbound")) == [rows["8.8.8.8"]]
    assert set(se.match("is:external")) == {rows["10.0.0.5"], rows["130.237.72.201"]}
    assert se.summary()["lenses"]["inbound"] == 1
    assert set(se.match("cc:US")) == {rows["8.8.8.8"], rows["130.237.72.201"]}
    assert list(se.match("cc:SE")) == [rows["130.237.72.201"]] and len(se.match("cc:*")) == 3


def test_conversation_filter_with_a_space(tmp_path):
    nonext = synth.eth(synth.ipv6(synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2"), 59, b""), 0x86DD)
    se = _small(tmp_path, [(1700000000.0 + k, nonext) for k in range(3)])
    for row in se.conversations("")["rows"]:
        assert len(se.match(row[-1])) == row[5] > 0


@pytest.mark.parametrize("bulk,step,strays", [(600, 0.1, (1700000000.0 - 315360000, 1700000000.0 + 157680000)),
                                              (30, 1.0, (5.0,)), (1000, 0.05, tuple(5.0 + k for k in range(15)))])
def test_a_few_far_off_packets_do_not_stretch_the_window(tmp_path, bulk, step, strays):
    frame = _syn("10.0.0.1", "10.0.0.2", 1000, 2000)
    stray = _syn("10.0.0.3", "10.0.0.2", 1, 2)
    strays = list(strays)
    se = _small(tmp_path, [(ts, stray) for ts in strays] + [(1700000000.0 + k * step, frame) for k in range(bulk)])
    su = se.summary()
    assert 1699999999 < su["first"] and su["last"] - su["first"] < bulk * step + 2
    assert sum("%d packets with timestamps outside" % len(strays) in w_ for w_ in su["warnings"]) == 1
    tl = se.timeline("", 60)
    assert sum(tl["all"]) == bulk * len(frame) and tl["step"] < bulk * step


def _opened(tmp_path, frames, **limits):
    """[(time, frame)] written, scanned and opened."""
    path = str(tmp_path / "t.pcap")
    w = synth.CaptureWriter(path)
    for ts, frame in frames:
        w.write(ts, frame)
    w.close()
    engine_py.scan(path, str(tmp_path / "out"), **limits)
    return Session(Store(str(tmp_path / "out")), path)


def _tcp(src, dst, sport, dport, flags=0x02, payload=b""):
    return synth.eth(synth.ipv4(synth.ip4(src), synth.ip4(dst), 6, synth.tcp(sport, dport, flags, payload)))


def _udp(src, dst, sport, dport, payload=bytes(40)):
    return synth.eth(synth.ipv4(synth.ip4(src), synth.ip4(dst), 17, synth.udp(sport, dport, payload)))


def test_host_kinds_are_what_classify_gives():
    v4 = ("10.1.2.3", "10.1.2.255", "127.0.0.1", "192.168.1.1", "192.169.1.1", "172.16.0.1", "172.31.9.255", "172.32.0.1",
          "169.254.1.1", "100.64.0.1", "100.128.0.1", "224.0.0.251", "0.0.0.0", "255.255.255.255", "8.8.8.8", "8.8.8.255",
          "198.51.100.77", "192.1.168.1", "11.0.0.1")
    v6 = ("::", "::1", "::2", "fe80::1", "fec0::1", "fe00::1", "fc00::1", "fd12::1", "ff02::fb", "2001:db8::1", "a00::1")
    ips = [b""] + [synth.ip4(ip) for ip in v4] + [synth.ip6(ip) for ip in v6]
    kind, link_local = _host_kinds(ips)
    assert [("", "internal", "external", "special")[k] for k in kind] == [""] + [classify(ip) for ip in ips[1:]]
    assert [h for h, v in enumerate(link_local) if v] == [ips.index(synth.ip6("fe80::1"))]
    assert _host_kinds([b""]) == (bytearray(1), bytearray(1))


class Countries:
    """A country lookup that counts how often it is asked."""

    def __init__(self):
        self.asked = 0

    def country(self, packed):
        self.asked += 1
        return ("SE", "Sweden") if packed[0] & 1 else ("US", "United States")


def test_countries_and_address_texts_are_made_when_asked(cap):
    _, plain, _ = cap
    geo = Countries()
    se = Session(plain.store, plain.path, geo)
    assert geo.asked == 0 and se.names == {}
    assert [plain.labels[v] for v in plain.label] == [se.labels[v] for v in se.label]
    outside = [h for h in range(len(se.kind)) if se.kind[h] == 2]
    rows = se.flows("is:external", limit=5)["rows"]
    assert 0 < geo.asked <= 4 * len(rows) and all(r[9] in ("SE", "US") for r in rows)
    want = {i for i in range(se.n) if se.kind[se.store.a[i]] == 2 and se.store.ips[se.store.a[i]][0] & 1
            or se.kind[se.store.b[i]] == 2 and se.store.ips[se.store.b[i]][0] & 1}
    assert set(se.match("cc:SE")) == want and want
    assert geo.asked <= 4 * len(rows) + len(outside)
    by_country = se.groups("", "cc")["rows"]
    assert {r[0]: r[7] for r in by_country if r[0]} == {"SE": "Sweden", "US": "United States"}
    assert sum(r[1] for r in by_country) == se.n and se.summary()["hosts"] == plain.summary()["hosts"]
    assert se.ip_text[se.store.b[0]] == plain.row(0)[4] and len(se.ip_text) == len(se.store.ips)


def test_overflow_row_is_not_noise(tmp_path):
    se = _opened(tmp_path, [(1700000000 + k, _udp("10.0.0.1", "10.0.1.%d" % k, 4000, 9000 + k)) for k in range(60)], max_flows=16)
    rows = se.flows('svc:"=flow limit"')["rows"]
    assert len(rows) == 1 and not rows[0][24] & NOISE and rows[0][12] == se.summary()["overflow"] > 0
    assert rows[0][0] in se.match("-is:noise") and se.lens_counts["noise"] == 0


def test_arp_rows_stay_noise(tmp_path):
    se = _opened(tmp_path, [(1700000000, synth.arp_request(synth.ip4("10.0.0.1"), synth.ip4("10.0.0.2"))),
                            (1700000001, _udp("10.0.0.1", "10.0.0.2", 4000, 9000))])
    assert [bool(se.flags[i] & NOISE) for i in range(se.n)] == [not se.store.a[i] for i in range(se.n)] and se.n == 2


def test_scan_lens_sees_host_and_port_changing_together(tmp_path):
    frames = [(1700000000 + k, _tcp("198.51.100.77", "10.%d.%d.9" % (k // 20, k % 20), 40000 + k, 1000 + k))
              for k in range(SCAN_TARGETS)]
    frames += [(1700000100 + k, _tcp("198.51.100.78", "10.9.%d.9" % k, 41000 + k, 2000 + k)) for k in range(SCAN_TARGETS - 1)]
    se = _opened(tmp_path, frames)
    assert len(se.match("client:198.51.100.77 is:scan")) == SCAN_TARGETS == len(se.match("client:198.51.100.77"))
    assert len(se.match("client:198.51.100.78 is:syn")) == SCAN_TARGETS - 1 and not len(se.match("client:198.51.100.78 is:scan"))


def test_resolver_is_not_a_client_of_the_names_it_resolves(tmp_path):
    frames = []
    for k, (client, server, name) in enumerate([("10.4.20.51", "203.0.113.40", "sync-cdn.example"),
                                                ("10.4.20.52", "203.0.113.40", "sync-cdn.example"),
                                                ("10.4.20.53", "203.0.113.50", "busy.example"),
                                                ("10.4.20.54", "203.0.113.50", "busy.example"),
                                                ("10.4.20.55", "203.0.113.50", "busy.example")]):
        frames.append((1700000000 + k, _tcp(client, server, 50000 + k, 443)))
        frames.append((1700000000.5 + k, _tcp(client, server, 50000 + k, 443, 0x18, synth.tls_client_hello(name))))
        frames.append((1700000010 + k, _udp("10.4.20.10", "1.1.1.1", 42000 + k, 53, synth.dns_query(name, qid=k))))
    se = _opened(tmp_path, frames)
    rare = set(se.match("is:rare"))
    assert set(se.match("name:=sync-cdn.example app:tls")) <= rare and len(se.match("name:=sync-cdn.example app:tls")) == 2
    assert not rare & set(se.match("name:=busy.example")) and len(se.match("name:=busy.example app:dns")) == 3


def test_group_lists_and_conversations_are_what_a_plain_walk_gives(cap):
    _, se, _ = cap
    s = se.store
    for q in ("", "-is:noise", "port:443", "no-such-thing"):
        ids = list(se.match(q))
        for by, col in (("server", s.b), ("port", s.bp), ("name", se.label), ("svc", se.svc), ("ja4", s.ja4)):
            walked = {}
            for i in ids:
                walked.setdefault(col[i], []).append(i)
            plain = sorted([len(g), sum(se.tot[i] for i in g), sum(se.pk[i] for i in g), len({s.a[i] for i in g}),
                            min(s.t0[i] for i in g), max(s.t1[i] for i in g), len({s.b[i] for i in g})] for g in walked.values())
            for sort, at in (("bytes", 2), ("flows", 1), ("pkts", 3), ("clients", 4), ("servers", 9), ("time", 5), ("value", None)):
                for desc in (True, False):
                    got = se.groups(q, by, sort, desc, 0, 10 ** 6)
                    assert sorted(r[1:7] + r[9:] for r in got["rows"]) == plain and got["total"] == len(plain)
                    keys = [(r[at], r[2]) for r in got["rows"]] if at else []
                    assert keys == sorted(keys, reverse=desc)
                    assert [r for off in range(0, len(plain), 7) for r in se.groups(q, by, sort, desc, off, 7)["rows"]] == got["rows"]
        walked = {}
        for i in ids:
            walked.setdefault((s.a[i], s.b[i], s.bp[i], s.proto[i], s.l2[i]), []).append(i)
        plain = sorted([len(g), sum(s.bya[i] for i in g), sum(s.byb[i] for i in g), sum(se.pk[i] for i in g),
                        min(s.t0[i] for i in g), max(s.t1[i] for i in g)] for g in walked.values())
        for sort in ["bytes"] + sorted(CONV_SORTS):
            for desc in (True, False):
                got = se.conversations(q, sort, desc, 0, 10 ** 6)
                assert sorted(r[5:11] for r in got["rows"]) == plain and got["total"] == len(plain)
                at = CONV_SORTS.get(sort)
                keys = [(r[6] + r[7], r[5]) if at is None else r[at].lower() if at in (3, 4) else (r[at], r[6] + r[7])
                        for r in got["rows"] if at not in (0, 1, 3, 4) or r[at]]
                assert at in (0, 1) or keys == sorted(keys, reverse=desc)
                assert [r for off in range(0, len(plain), 9) for r in se.conversations(q, sort, desc, off, 9)["rows"]] == got["rows"]


def test_timeline_of_a_filter_says_when_it_is_an_estimate(tmp_path):
    slow, burst = _udp("10.0.0.1", "10.0.0.2", 4000, 9000), _udp("10.0.0.3", "10.0.0.9", 4001, 9001, bytes(200))
    frames = [(1700000000 + 60 * k, slow) for k in range(40)] + [(1700000100 + k / 100, burst) for k in range(50)]
    se = _opened(tmp_path, sorted(frames, key=lambda f: f[0]))
    whole = se.timeline("", 100)
    assert whole["match"] is None and whole["estimate"] is False
    one = se.timeline("server:10.0.0.9", 100)
    assert one["estimate"] is False and sorted(one["match"])[-2:] == [0, 50 * len(burst)]
    spread = se.timeline("server:10.0.0.2", 100)
    assert spread["estimate"] is True and all(m <= a for m, a in zip(spread["match"], spread["all"]))
    assert abs(sum(spread["match"]) - 40 * len(slow)) <= len(spread["match"])
    assert sum(1 for m in spread["match"] if m) <= 41 < len(spread["match"])


def _borrowing(tmp_path):
    """Five inside clients: three name popular.example themselves at one address, DNS gives that name to a second
    address which one client reaches without naming it, and one stream goes to an address nobody named."""
    frames = [(1700000000.0, _udp("10.4.20.50", "10.4.20.10", 42000, 53, synth.dns_query("popular.example"))),
              (1700000000.1, _udp("10.4.20.10", "10.4.20.50", 53, 42000,
                                  synth.dns_response("popular.example", [synth.ip4("203.0.113.9")])))]
    for k in range(3):
        client = "10.4.20.%d" % (51 + k)
        frames.append((1700000001.0 + k, _tcp(client, "203.0.113.40", 50000 + k, 443)))
        frames.append((1700000001.5 + k, _tcp(client, "203.0.113.40", 50000 + k, 443, 0x18, synth.tls_client_hello("popular.example"))))
    frames.append((1700000010.0, _tcp("10.4.20.54", "203.0.113.9", 50010, 4444)))
    frames.append((1700000011.0, _tcp("10.4.20.55", "203.0.113.77", 50011, 4444)))
    return _opened(tmp_path, frames)


def test_a_borrowed_name_is_told_from_the_streams_own(tmp_path):
    se = _borrowing(tmp_path)
    rows = {(r[4], r[5]): r for r in se.flows("")["rows"]}
    borrowed, named, bare, lookup = (rows[k] for k in (("203.0.113.9", 4444), ("203.0.113.40", 443), ("203.0.113.77", 4444),
                                                      ("10.4.20.10", 53)))
    assert [r[6] for r in (borrowed, named, bare, lookup)] == ["popular.example", "popular.example", "", "popular.example"]
    assert [r[40] for r in (borrowed, named, bare, lookup)] == [2, 1, 0, 1] and len(named) == 45
    assert [export.flow_row(r)[export.FLOW_FIELDS.index("name_source")] for r in (borrowed, named, bare)] == ["dns", "own", ""]
    assert len(se.match("name:popular")) == 5 and borrowed[0] in se.match("name:popular") and borrowed[0] in se.match("popular")
    for key in ("sni", "host"):
        assert len(se.match("%s:popular" % key)) == 4 and borrowed[0] not in se.match("%s:popular" % key)
    assert borrowed[0] in se.match("is:rare") and named[0] not in se.match("is:rare")


def test_the_core_leaves_borrowed_names_out_of_rare_as_python_does(tmp_path, monkeypatch):
    from py_func import engine
    if not engine.core_path():
        pytest.skip("no core")
    by_python = _borrowing(tmp_path)
    monkeypatch.setattr(Session, "lens_core", 0)
    monkeypatch.setattr(Session, "_lenses_py", lambda self: pytest.fail("the core did not do the lens pass"))
    by_core = Session(by_python.store, by_python.path)
    assert by_core.flags.tobytes() == by_python.flags.tobytes() and by_core.lens_counts["rare"] == 2


def _at_eight(tmp_path, tz, last=3000.0):
    """Streams 1.9, 600 and `last` seconds after 2023-11-15 08:00:00 UTC."""
    eight = 1700035200.0
    frames = [(eight + after, _udp("10.0.0.1", "10.0.0.%d" % (2 + k), 4000, 9000)) for k, after in enumerate((1.9, 600.0, last))]
    path = str(tmp_path / "t.pcap")
    w = synth.CaptureWriter(path)
    for ts, frame in frames:
        w.write(ts, frame)
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    return Session(Store(str(tmp_path / "out")), path, tz=tz)


def test_a_clock_range_from_the_first_second_is_that_day(tmp_path):
    se = _at_eight(tmp_path, "utc")
    for q, streams in (("t:08:00-09:00", 3), ("time:08:00-09:00", 3), ("t:08:00-08:00:05", 1), ("t:08:00:02-09:00", 2),
                       ("t>08:00", 3), ("t>=07:00", 3), ("t<08:00", 0), ("t<08:05", 1), ("t:08:10", 1), ("t:08:09-", 2),
                       ("t:07:00-07:30", 0), ("t:22:00-08:05", 1), ("t:300-900", 1), ("t>5m", 2)):
        assert len(se.match(q)) == streams, q


def test_a_clock_time_before_the_start_is_the_next_day_when_the_capture_gets_there(tmp_path):
    se = _at_eight(tmp_path, "utc", last=20 * 3600.0)
    for q, streams in (("t:03:00-05:00", 1), ("t>03:00", 1), ("t<03:00", 2), ("t:03:59-", 1), ("t:08:00-09:00", 2)):
        assert len(se.match(q)) == streams, q


def test_clock_times_carry_a_zone_or_take_the_sessions(tmp_path, monkeypatch):
    import time
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    time.tzset()
    try:
        utc = _at_eight(tmp_path, "utc")
        local = Session(utc.store, utc.path)
        assert local.tz == "local" == Session(utc.store, utc.path, tz="nowhere").tz
        for q, by_utc, by_local in (("t:08:09-08:11", 1, 0), ("t:17:09-17:11", 0, 1), ("t:08:09Z-08:11Z", 1, 1),
                                    ("t:08:09utc-08:11", 1, 1), ("t:08:09-08:11Z", 1, 1), ("t:17:09+09:00-17:11+09:00", 1, 1),
                                    ("t:03:09-05:00-03:11-05:00", 1, 1), ("t:09:09+0100-09:11", 1, 1), ("t>08:09Z", 2, 2),
                                    ("t<03:09-05:00", 1, 1), ("t:08:10z", 1, 1), ("t>=17:09+9", 2, 2)):
            assert (len(utc.match(q)), len(local.match(q))) == (by_utc, by_local), q
        for bad in ("t:08:61", "t:24:00", "t:08:00+15:00", "t:08:00x", "t:08:00Z-", "t:900-300", "t:08:00:60"):
            if bad == "t:08:00Z-":
                assert len(utc.match(bad)) == 3
                continue
            with pytest.raises(FilterError):
                utc.match(bad)
    finally:
        monkeypatch.undo()
        time.tzset()


def test_grouping_by_country_counts_both_ends(tmp_path):
    se = _small(tmp_path, [(1700000000.0, _syn("8.8.8.8", "77.88.8.8", 40000, 22)),
                           (1700000001.0, _syn("130.237.72.201", "8.8.8.8", 40002, 53)),
                           (1700000002.0, _syn("10.0.0.5", "8.8.8.8", 40001, 443)),
                           (1700000003.0, _syn("8.8.8.8", "10.0.0.5", 40004, 25)),
                           (1700000004.0, _syn("10.0.0.6", "10.0.0.5", 40003, 445))], Geo())
    by_time = se.groups("", "cc", "time", False)
    assert sorted((r[0], r[1], r[4], r[9], r[5]) for r in by_time["rows"]) == [
        ("", 1, 1, 1, 1700000004.0), ("RU", 1, 1, 1, 1700000000.0), ("SE", 1, 1, 1, 1700000001.0), ("US", 4, 3, 3, 1700000000.0)]
    assert [r[5] for r in by_time["rows"]] == sorted(r[5] for r in by_time["rows"])
    assert [(r[0], r[1]) for r in se.groups("", "cc", "flows", True)["rows"]][0] == ("US", 4) and by_time["total"] == 4
    for r in by_time["rows"]:
        assert r[1] == len(se.match("cc:%s" % r[0])) if r[0] else r[1] == len(se.match("-cc:*"))
    assert [(r[0], r[9]) for r in se.groups("", "client", "servers", True)["rows"]][0] == ("8.8.8.8", 2)


def test_rows_of_what_was_not_read_are_not_noise(tmp_path):
    path = str(tmp_path / "u.pcap")
    w = synth.CaptureWriter(path, linktype=147)
    for k in range(3):
        w.write(1700000000 + k, bytes(60))
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    se = Session(Store(str(tmp_path / "out")), path)
    assert [r[8] for r in se.flows("-is:noise")["rows"]] == ["Link type 147"] and se.lens_counts["noise"] == 0


def _free(lock):
    """Whether another thread can take the lock now."""
    import threading
    took = []
    other = threading.Thread(target=lambda: took.append(lock.acquire(timeout=2)) or took[0] and lock.release())
    other.start()
    other.join()
    return took[0]


def test_map_totals_and_timeline_are_made_outside_the_lock(cap, monkeypatch):
    _, se, _ = cap
    q = "-is:noise bytes>1"
    asked = []
    assert se.graph(q, 7, lambda: asked.append(_free(se._lock)) or True) is None and asked == [True]
    drawn = se.graph(q, 7, lambda: asked.append(_free(se._lock)))
    assert drawn["nodes"] and asked == [True] * (2 + (len(se.match(q)) - 1) // 4096)
    assert se.graph(q, 7, lambda: True) is drawn
    for name, call in (("_totals", lambda: se.totals(q)), ("_timeline", lambda: se.timeline(q, 50))):
        made = getattr(se, name)
        monkeypatch.setattr(se, name, lambda *a, made=made: asked.append(_free(se._lock)) or made(*a))
        assert call() is call() and asked.pop() is True
    assert se.totals(q)["flows"] == len(se.match(q))


def test_filter_errors_say_what_would_be_right(cap):
    _, se, _ = cap
    for q, says in (("prot:tcp", "unknown key: prot, closest: proto"), ("upload>10MB", "unknown key: upload, closest: up"),
                    ("porr:1", "closest: port"), ("zzzz:1", "unknown key: zzzz$"), ("is:beacn", "is:beacn: closest: beacon$"),
                    ("is:uplaod", "closest: upload"), ("is:zzzz", "is:zzzz: one of lead noise bad .* guess fanout drop .* long$"),
                    ("is:", "is: one of lead noise bad .* guess fanout drop .* long$"), ("ip:10.0.0.300", "not an address: 10.0.0.300"),
                    ("client:1.2.3.4.5", "not an address"), ("server:10.0.0.0/40", "not an address: 10.0.0.0/40"),
                    ("ip:10.0.0.1,dead.beef", "not an address: dead.beef"), ("src:12345", "not an address"),
                    ("client:ws-050", "client: takes an address.* name:"), ("server:dc01.corp.example", "name:"),
                    ("ip:" + "9" * 500, "not an address: 9{48}$"), ("x" * 500 + ":1", "unknown key: x{24}$")):
        with pytest.raises(FilterError, match=says):
            se.match(q)
    for q in ("ip:10.0.", "ip:10.0.*", "ip:192.168.1.*,10.0.0.0/8", "client:fe80", "ip:fe80::*", "server:::1", "10.0.0.300",
              "ws-050", "ip:2001:db8:"):
        assert len(se.match(q)) >= 0


def _session(client, server, sport, dport, at, hello=None):
    """An answered TCP session: [(time, frame)]"""
    frames = [(at, _tcp(client, server, sport, dport)), (at + 0.01, _tcp(server, client, dport, sport, 0x12)),
              (at + 0.02, _tcp(client, server, sport, dport, 0x10))]
    if hello:
        frames.append((at + 0.03, _tcp(client, server, sport, dport, 0x18, hello)))
    return frames


def _ping(src, dst, at):
    return at, synth.eth(synth.ipv4(synth.ip4(src), synth.ip4(dst), 1, b"\x08\x00\x00\x00" + bytes(60)))


UNEVEN = (60, 70, 50, 62, 48, 72, 58, 66, 54, 60, 71)
T0 = 1700000000.0


def _week_frames():
    """An office with an implant that checks in unevenly, one behind two addresses of a name, a timer three clients
    share, the clock, the resolver, a long quiet session and a long ping, hash lookups and a DNS tunnel, password
    guessing from outside and one workstation on the admin ports of three others."""
    import hashlib
    frames, at = [], T0
    for k, gap in enumerate((0,) + UNEVEN):
        at += gap
        frames += _session("10.4.20.51", "203.0.113.80", 40000 + k, 443, at)
    chrome, firefox = (dict(profile=p) for p in synth.PROFILES[:2])
    for k in range(12):
        frames += _session("10.4.20.52", "203.0.113.%d" % (81 + k % 2), 41000 + k, 443, T0 + 60 * k,
                           synth.tls_client_hello("cdn-sync.example", **firefox))
        frames.append((T0 + 50 * k, _udp("10.4.20.56", "203.0.113.123", 123, 123, b"\x23" + bytes(47))))
        frames.append((T0 + 3 * k * k, _udp("10.4.20.10", "1.1.1.1", 42000 + k, 53, synth.dns_query("site%d.example" % k, qid=k))))
    frames += _session("10.4.20.52", "10.4.20.20", 41900, 443, T0 + 5, synth.tls_client_hello("intranet.example", **firefox))
    for c in (53, 54, 55):
        for k in range(8):
            frames += _session("10.4.20.%d" % c, "203.0.113.90", 42000 + 100 * c + k, 443, T0 + c + 60 * k,
                               synth.tls_client_hello("agent.example", **chrome))
        frames += _session("10.4.20.%d" % c, "10.4.20.20", 43000 + c, 445, T0 + 300 + c)
    frames += _session("10.4.20.51", "203.0.113.70", 44000, 4443, T0)
    frames.append((T0 + 700, _tcp("10.4.20.51", "203.0.113.70", 44000, 4443, 0x10)))
    frames += [_ping("10.4.20.51", "1.1.1.1", T0 + 10 * k) for k in range(72)]
    for k in range(20):
        digest = hashlib.md5(b"%d" % k).hexdigest()
        carried = "".join("abcdefghijklmnopqrstuvwxyz0123456789"[(7 * k + 11 * j) % 36] for j in range(50))
        frames.append((T0 + k * k, _udp("10.4.20.53", "10.4.20.10", 45000 + k, 53, synth.dns_query(digest + ".0a1.avqs.rep.example", qid=k))))
        frames.append((T0 + k * k, _udp("10.4.20.54", "10.4.20.10", 46000 + k, 53, synth.dns_query(carried + ".t.dns-sync.example", qid=k))))
        frames += _session("198.51.100.45", "10.4.20.14", 47000 + k, 22, T0 + 2 * k)
        frames += _session("198.51.100.46", "10.4.20.14", 48000 + k, 22, T0 + 25 * k)
    for k in range(19):
        frames += _session("198.51.100.47", "10.4.20.14", 49000 + k, 22, T0 + 2 * k)
    for k, (server, port) in enumerate((("10.4.20.61", 445), ("10.4.20.62", 445), ("10.4.20.63", 3389), ("10.4.20.20", 445))):
        frames += _session("10.4.20.50", server, 50000 + k, port, T0 + 400 * k)
    for k, server in enumerate(("10.4.20.61", "10.4.20.62")):
        frames += _session("10.4.20.57", server, 51000 + k, 5985, T0 + 10 * k)
    return sorted(frames, key=lambda frame: frame[0])


@pytest.fixture(scope="module")
def week(tmp_path_factory):
    return _opened(tmp_path_factory.mktemp("week"), _week_frames())


def test_a_beacon_may_be_uneven_and_behind_several_addresses_but_not_shared_or_the_clock(week):
    uneven, named = week.match("server:203.0.113.80 is:beacon"), week.match("name:=cdn-sync.example is:beacon")
    assert len(uneven) == 12 and len(named) == 12 and {week.row(i)[4] for i in named} == {"203.0.113.81", "203.0.113.82"}
    assert 59 < week.row(uneven[0])[25] < 61 and week.row(named[0])[25] == 60
    assert len(week.match("server:203.0.113.90")) == 24 and not len(week.match("server:203.0.113.90 is:beacon"))
    assert len(week.match("port:123 app:ntp")) == 1 and not len(week.match("port:123 is:beacon"))
    assert len(week.match("is:beacon")) == 24


def test_lookups_and_the_clock_are_not_rare_and_a_ping_is_not_thin(week):
    assert len(week.match("server:1.1.1.1 port:53")) == 12 and not len(week.match("is:rare port:53"))
    assert not len(week.match("is:rare port:123")) and len(week.match("is:rare server:203.0.113.80")) == 12
    assert len(week.match("proto:icmp dur>600")) == 1
    assert [week.row(i)[5] for i in week.match("is:thin")] == [4443]


def _small_office(tmp_path):
    """Four inside clients: one calls an outside server every minute; three visit a server of their own and one name
    behind three addresses."""
    frames = _session("10.0.0.7", "203.0.113.30", 43000, 443, T0 + 20)
    for k in range(30):
        frames += _session("10.0.0.7", "198.51.100.77", 40000 + k, 443, T0 + 60 * k)
    for k in range(3):
        client = "10.0.0.%d" % (8 + k)
        frames += _session(client, "203.0.113.%d" % (20 + k), 41000 + k, 443, T0 + 5 + k)
        frames += _session(client, "203.0.113.%d" % (40 + k), 42000 + k, 443, T0 + 9 + k, synth.tls_client_hello("shared.example"))
    return _opened(tmp_path, sorted(frames, key=lambda frame: frame[0]))


def test_rare_counts_clients_in_a_small_capture_too(tmp_path):
    se = _small_office(tmp_path)
    calls = se.match("server:198.51.100.77")
    assert len(calls) == 30 and set(calls) == set(se.match("is:beacon")) == set(se.match("is:lead"))
    assert set(calls) < set(se.match("is:rare")) and len(se.match("is:rare")) == 30 + 1 + 3
    assert len(se.match("name:=shared.example")) == 3 and not len(se.match("name:=shared.example is:rare"))
    assert se.evidence(calls[0]) == ["beacon: every 60 s, 30 times, jitter 0 %, 1 client", "rare: reached by 1 client"]


def test_one_machine_alone_has_its_steady_calls_as_leads(tmp_path):
    frames = [frame for k in range(7) for frame in _session("10.0.0.7", "198.51.100.77", 40000 + k, 443, T0 + 60 * k)]
    se = _opened(tmp_path, frames)
    assert len(se.match("is:beacon is:rare is:lead")) == 7 == se.n
    assert se.evidence(0) == ["beacon: every 60 s, 7 times, jitter 0 %, 1 client", "rare: reached by 1 client"]


def test_the_core_counts_clients_for_rare_in_a_small_capture_as_python_does(tmp_path, monkeypatch):
    from py_func import engine
    if not engine.core_path():
        pytest.skip("no core")
    by_python = _small_office(tmp_path)
    monkeypatch.setattr(Session, "lens_core", 0)
    monkeypatch.setattr(Session, "_lenses_py", lambda self: pytest.fail("the core did not do the lens pass"))
    by_core = Session(by_python.store, by_python.path)
    assert by_core.flags.tobytes() == by_python.flags.tobytes() and by_core.lens_counts["rare"] == 34


def test_a_rare_fingerprint_is_one_on_its_way_out(week):
    assert len(week.match("name:=intranet.example")) == 1 and not len(week.match("name:=intranet.example is:rarefp"))
    assert set(week.match("is:rarefp")) == set(week.match("name:=cdn-sync.example"))


def test_hash_lookups_are_no_tunnel(week):
    assert len(week.match("name:rep.example")) == 20 and not len(week.match("name:rep.example is:dnstun"))
    assert set(week.match("is:dnstun")) == set(week.match("name:dns-sync.example")) and len(week.match("is:dnstun")) == 20


def test_many_answered_sessions_to_a_login_port_are_guessing(week):
    assert set(week.match("is:guess")) == set(week.match("client:198.51.100.45")) and len(week.match("is:guess")) == 20
    assert len(week.match("client:198.51.100.46")) == 20 and len(week.match("client:198.51.100.47")) == 19


def test_admin_ports_of_several_hosts_few_reach_are_a_fanout(week):
    fanout = [week.row(i) for i in week.match("is:fanout")]
    assert {(r[2], r[4], r[5]) for r in fanout} == {("10.4.20.50", "10.4.20.61", 445), ("10.4.20.50", "10.4.20.62", 445),
                                                    ("10.4.20.50", "10.4.20.63", 3389)}
    assert len(week.match("client:10.4.20.57 port:5985")) == 2 and len(week.match("server:10.4.20.20 port:445")) == 4


def test_leads_are_the_flags_that_say_enough_alone_or_together(week):
    lead = set(week.match("is:lead"))
    assert lead == set(week.match("is:beacon is:rare or is:thin is:rare or is:offport is:external or is:dnstun or is:guess or is:fanout"))
    assert len(lead) == 24 + 1 + 20 + 20 + 3 and week.summary()["lenses"]["lead"] == len(lead)
    assert len(week.match("is:rare")) > len(week.match("is:rare is:lead")) and next(iter(FLAGS)) == "lead"


def test_every_flag_says_why(week):
    def why(q):
        return week.evidence(week.match(q)[0])

    assert why("server:203.0.113.80") == ["beacon: every 60 s, 12 times, jitter 18 %, 1 client", "rare: reached by 1 client"]
    assert why("name:=cdn-sync.example") == ["beacon: every 60 s, 12 times, jitter 0 %, 1 client",
                                             "rare: reached by 1 client (name by 1)", "rarefp: fingerprint used by 1 client"]
    assert why("is:thin") == ["rare: reached by 1 client", "thin: open 12 min, 4 packets, 0 B/s"]
    assert why("is:dnstun") == ["dnstun: 20 names under dns-sync.example, 52 chars each, 32 B a name, 1 client"]
    assert why("is:guess") == ["guess: 20 sessions to SSH in 38 s"]
    assert why("is:fanout") == ["fanout: 3 hosts on SMB, RDP in 13 min"]
    assert why("server:203.0.113.90") == [] and why("port:123") == []


def test_the_core_marks_the_week_as_python_does(week, monkeypatch):
    from py_func import engine
    if not engine.core_path():
        pytest.skip("no core")
    monkeypatch.setattr(Session, "lens_core", 0)
    monkeypatch.setattr(Session, "_lenses_py", lambda self: pytest.fail("the core did not do the lens pass"))
    by_core = Session(week.store, week.path)
    assert by_core.flags.tobytes() == week.flags.tobytes() and by_core.period.tobytes() == week.period.tobytes()
    assert all(by_core.lens_counts[name] for name in ("beacon", "rare", "rarefp", "thin", "dnstun", "guess", "fanout", "lead"))


def _lookup(client, resolver, sport, name, at, qid=7):
    return [(at, _udp(client, resolver, sport, 53, synth.dns_query(name, qid=qid))),
            (at + 0.01, _udp(resolver, client, 53, sport, synth.dns_response(name, [synth.ip4("198.51.100.7")], qid=qid)))]


def _carrying(k):
    """A long name under tunnel.example whose labels differ from those of every other k."""
    turned = "abcdefghijklmnopqrstuvwxyz234567"[k:] + "abcdefghijklmnopqrstuvwxyz234567"[:k]
    return "%s.%s%02d.tunnel.example" % (turned[:30], turned[2:20], k)


def _forwarder(tmp_path, names=25):
    """A client that asks its resolver for one name, and the resolver's one socket to its upstream that asks for an
    ordinary name and then for many long ones under tunnel.example."""
    frames = _lookup("10.0.0.5", "10.0.0.53", 40001, "first.example", 1700000000.0)
    frames += _lookup("10.0.0.53", "192.0.2.53", 53, "www.example.org", 1700000001.0)
    for k in range(names):
        frames += _lookup("10.0.0.53", "192.0.2.53", 53, _carrying(k), 1700000002.0 + k, k)
    return _opened(tmp_path, frames)


def test_names_asked_on_one_socket_are_found_and_counted(tmp_path):
    se = _forwarder(tmp_path)
    client, upstream = se.match("server:10.0.0.53")[0], se.match("server:192.0.2.53")[0]
    assert se.n == 2 and se.row(upstream)[6] == "www.example.org"
    for q in ("name:tunnel.example", "tunnel.example", "name:=" + _carrying(7), "is:dnstun"):
        assert list(se.match(q)) == [upstream], q
    assert list(se.match("name:example")) == [upstream, client] and list(se.match("name:first")) == [client]
    assert not len(se.match("sni:tunnel.example")) and not len(se.match("name:nowhere.example"))
    assert se.evidence(upstream) == ["dnstun: 25 names under tunnel.example, 51 chars each, 32 B a name, 1 client"]
    assert se.lens_counts["dnstun"] == 1 and se.lens_counts["lead"] == 1
    for name, streams in compare.facts(se)["name"].items():
        assert streams == len(se.match("name:" + compare.quote("=" + name))), name


def test_few_names_on_one_socket_are_no_tunnel(tmp_path):
    se = _forwarder(tmp_path, 19)
    assert not se.lens_counts["dnstun"] and len(se.match("name:tunnel.example")) == 1


@pytest.mark.parametrize("written", [None, b"0\tfirst.example\n9\tbeyond.example", b"first.example\n1", b"0\ta\tb\n1\tc"])
def test_a_scan_without_a_sound_table_of_asked_names_opens_by_the_streams_own(tmp_path, written):
    se = _forwarder(tmp_path)
    path = os.path.join(se.store.folder, "asks.tsv")
    if written is None:
        os.remove(path)
    else:
        with open(path, "wb") as fh:
            fh.write(written)
    again = Session(Store(se.store.folder), se.path)
    assert not len(again.ask_stream) and not again.lens_counts["dnstun"] and not len(again.match("name:tunnel.example"))
    assert len(again.match("name:www.example.org")) == 1


def test_the_core_gets_the_tunnel_flag_of_one_socket_as_python_sets_it(tmp_path, monkeypatch):
    from py_func import engine
    if not engine.core_path():
        pytest.skip("no core")
    by_python = _forwarder(tmp_path)
    monkeypatch.setattr(Session, "lens_core", 0)
    monkeypatch.setattr(Session, "_lenses_py", lambda self: pytest.fail("the core did not do the lens pass"))
    by_core = Session(by_python.store, by_python.path)
    assert by_core.flags.tobytes() == by_python.flags.tobytes() and by_core.lens_counts["dnstun"] == 1


def test_the_lens_work_folder_is_known_to_the_clean_up(tmp_path, monkeypatch):
    from py_func import engine
    if not engine.core_path():
        pytest.skip("no core")
    left = []
    run = subprocess.run

    def watched(args, **kw):
        if args[1] == "lenses":
            left.extend(os.listdir(args[3]))
        return run(args, **kw)

    monkeypatch.setattr(engine, "CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(Session, "lens_core", 0)
    monkeypatch.setattr(subprocess, "run", watched)
    _forwarder(tmp_path)
    assert "name.u32" in left and set(left) <= engine._LENS_FILES


@pytest.mark.parametrize("name, domain", [
    ("www.example.com", "example.com"), ("example.com", "example.com"), ("a.b.News.BBC.co.uk", "bbc.co.uk"),
    ("bbc.co.uk", "bbc.co.uk"), ("co.uk", "co.uk"), ("x.y.com.au", "y.com.au"), ("x.co.example", "co.example"),
    ("localhost", "localhost"), ("mail.example.org.", "example.org"), ("192.0.2.7", "192.0.2.7"),
    ("host.example:8443", "host.example:8443"), ("2001:db8::1", "2001:db8::1"), ("", ""),
    ("7.2.0.192.in-addr.arpa", "in-addr.arpa")])
def test_the_registered_domain_of_a_name(name, domain):
    assert _domain(name) == domain


def test_streams_group_by_the_domain_of_their_name(tmp_path):
    names = ("www.example.com", "cdn.Example.com", "example.com", "news.bbc.co.uk", "www.bbc.co.uk", "single")
    frames = []
    for k, name in enumerate(names):
        frames.append((1700000000.0 + k, _tcp("10.0.0.5", "203.0.113.%d" % (10 + k), 50000 + k, 443)))
        frames.append((1700000000.5 + k, _tcp("10.0.0.5", "203.0.113.%d" % (10 + k), 50000 + k, 443, 0x18, synth.tls_client_hello(name))))
    frames.append((1700000009.0, _tcp("10.0.0.6", "203.0.113.99", 50009, 4444)))
    se = _opened(tmp_path, frames)
    got = se.groups("", "domain", "flows")
    assert "domain" in GROUPS and "domain" in KEYS and got["by"] == "domain" and got["total"] == 4
    assert [(r[0], r[1], r[4], r[9]) for r in got["rows"]] == [("example.com", 3, 1, 3), ("bbc.co.uk", 2, 1, 2)] \
        + [(r[0], 1, 1, 1) for r in got["rows"][2:]] and {r[0] for r in got["rows"][2:]} == {"single", ""}
    assert len(got["rows"][0]) == len(export.GROUP_FIELDS) and export.GROUP_FIELDS[9] == "servers"
    assert len(se.match("domain:example.com")) == 3 and len(se.match("domain:BBC.co.uk,single")) == 3
    assert len(se.match("-domain:example.com")) == 4 and not len(se.match("domain:com")) and not len(se.match("domain:www.example.com"))
    assert [r[0] for r in se.groups("", "domain", "value", False)["rows"]] == ["bbc.co.uk", "example.com", "single", ""]


def _endings(tmp_path):
    """TCP streams from 10.0.0.5 by client port: 1 closed by both, 2 refused, 3 unanswered, 4 reset by the client,
    5 reset by the server, 6 left open after a segment sent twice; and one of UDP."""
    def stream(port, *steps):
        for up, flags, payload, seq in steps:
            ends = ("10.0.0.5", "203.0.113.9", 50000 + port, 443) if up else ("203.0.113.9", "10.0.0.5", 443, 50000 + port)
            yield synth.eth(synth.ipv4(synth.ip4(ends[0]), synth.ip4(ends[1]), 6, synth.tcp(ends[2], ends[3], flags, payload, seq=seq)))

    shake = [(True, 0x02, b"", 0), (False, 0x12, b"", 0), (True, 0x10, b"", 1)]
    frames = list(stream(1, *shake, (True, 0x18, b"hello", 1), (True, 0x11, b"", 6), (False, 0x11, b"", 1)))
    frames += stream(2, (True, 0x02, b"", 0), (False, 0x14, b"", 0))
    frames += stream(3, (True, 0x02, b"", 0))
    frames += stream(4, *shake, (True, 0x14, b"", 1))
    frames += stream(5, *shake, (False, 0x14, b"", 1))
    frames += stream(6, *shake, (True, 0x18, b"hello", 1), (True, 0x18, b"hello", 1), (True, 0x18, b"again", 6))
    frames.append(_udp("10.0.0.5", "203.0.113.9", 50007, 9999))
    return _opened(tmp_path, [(1700000000.0 + k * 0.01, frame) for k, frame in enumerate(frames)])


def test_streams_are_found_by_how_they_ended_and_by_what_was_sent_again(tmp_path):
    se = _endings(tmp_path)
    s = se.store

    def ports(q):
        return sorted(s.ap[i] - 50000 for i in se.match(q))

    assert "end" in KEYS and "retr" in NUMERIC
    assert [ports("end:" + word) for word in ("closed", "refused", "unanswered", "reset", "open")] == [[1], [2], [3], [4, 5], [6]]
    assert ports("end:Reset,refused") == [2, 4, 5] and ports("-end:open") == [1, 2, 3, 4, 5, 7] and ports("end:open retr>0") == [6]
    assert ports("retr>0") == [6] and ports("retr=0") == [1, 2, 3, 4, 5, 7] and ports("retr>=1 or end:closed") == [1, 6]
    assert [s.ap[i] - 50000 for i in se.match("", "retr")][0] == 6
    rows = {r[3] - 50000: r for r in se.flows("")["rows"]}
    assert [rows[k][44] for k in range(1, 8)] == ["closed", "refused", "unanswered", "reset", "reset", "open", ""]
    assert [rows[k][41:44] for k in (1, 2, 6, 7)] == [[4, 2, 0], [1, 1, 0], [5, 1, 1], [1, 0, 0]]
    assert all(r[41] + r[42] == r[12] and (not r[44] or list(se.match("end:" + r[44])).count(r[0]) == 1) for r in rows.values())
    for q, said in (("end:shut", "end: one of open closed reset refused unanswered"), ("end:", "nothing after end:"),
                    ("end:open,x", "end: one of open closed reset refused unanswered"), ("retr:1", "retr:1: use retr=1"),
                    ("retr>x", "bad number: x"), ("ending:open", "unknown key: ending, closest: end")):
        with pytest.raises(FilterError) as err:
            se.match(q)
        assert str(err.value) == said, q
    assert se.summary()["retr"] == 1 and se.summary()["dropped"] == 0 and se.summary()["comment"] == ""


def test_exports_say_how_a_stream_ended_and_what_was_sent_again(tmp_path):
    se = _endings(tmp_path)
    fields, rows = export.table(se, None, "flows", "end:open or end:refused", "stream", False)
    lines = b"".join(export.csv(fields, rows)).decode().split("\r\n")
    at = [lines[0].split(",").index(name) for name in ("client_port", "name_source", "retr", "ending")]
    assert lines[0].endswith(",tunnel_id,name_source,retr,ending") and len(fields) == len(lines[1].split(","))
    assert [[line.split(",")[k] for k in at] for line in lines[1:3]] == [["50002", "", "0", "refused"], ["50006", "", "1", "open"]]
    listed = json.loads(b"".join(export.as_json(*export.table(se, None, "flows", "", "stream", False))))
    assert [(r["client_port"] - 50000, r.get("ending"), r["retr"]) for r in listed][5:] == [(6, "open", 1), (7, None, 0)]
    fields, rows = export.table(se, None, "group", "", "bytes", True, "server")
    assert b"".join(export.csv(fields, rows)).decode().split("\r\n")[:2][0].endswith(",note,country,servers")
    assert len(next(export.table(se, None, "group", "", "bytes", True, "server")[1])) == len(fields)


class _Found(Hits):
    flows, by_flow, frame, off, what, cut, flow_of = frozenset((0,)), {0: [0]}, [0], [5], [3], False, [0]

    def __init__(self, warning):
        self.warning = warning


def test_what_went_wrong_with_a_search_is_passed_on(tmp_path, monkeypatch):
    se = _endings(tmp_path)
    said = "core failed, searched by the Python engine"
    monkeypatch.setattr(se.searcher, "hits", lambda spec, block=False: _Found(said if spec.text == "find:abc" else ""))
    assert se.hits("find:abc") == {"total": 1, "rows": [[0, 5, 3, 0, 0]], "cut": False, "warning": said}
    assert se.hits("find:xyz or find:abc")["warning"] == said and se.hits("find:xyz")["warning"] == ""
    assert se.flows("find:abc")["warning"] == said and se.flows("find:xyz")["warning"] == "" and se.flows("")["warning"] == ""
    assert se.hits("port:443") == {"total": 0, "rows": [], "cut": False, "warning": ""}


def test_google_push_is_tls_on_its_own_port():
    assert shown(6, 5228, 50000, APPS.index("tls")) == ("Google push", False)
    assert shown(6, 5229, 50000, APPS.index("tls"))[1]


def test_link_local_icmp6_is_noise_and_a_listed_host_marks_either_side(tmp_path):
    def ping6(src, dst):
        echo = bytes([128, 0, 0, 0, 0, 1, 0, 1]) + bytes(8)
        return synth.eth(synth.ipv6(synth.ip6(src), synth.ip6(dst), 58, echo), ethertype=0x86DD)

    frames = [ping6("fe80::1", "fe80::2"), ping6("2001:db8::1", "2001:db8::2"), ping6("2001:db8::3", "fe80::2"),
              _tcp(BAD, "10.0.0.5", 50000, 443), _tcp("10.0.0.5", BAD, 50001, 443), _tcp("10.0.0.5", "203.0.113.9", 50002, 443)]
    plain = _opened(tmp_path, [(1700000000.0 + k, frame) for k, frame in enumerate(frames)])
    se = Session(plain.store, plain.path, None, Blocklist())
    assert sorted(se.match("is:noise")) == [0, 2] and sorted(se.match("is:bad")) == [3, 4]
    assert se.lens_counts["noise"] == 2 and se.lens_counts["bad"] == 2 and not plain.lens_counts["bad"]
    assert se.lens_counts == {name: len(se.match("is:" + name)) for name in FLAGS}
    assert list(se.tot) == [a + b for a, b in zip(se.store.bya, se.store.byb)] and sum(se.pk) == 6


def _matching_by_hand(se, q, bins):
    whole = se.timeline("", bins)
    total, start, step = whole["all"], whole["t0"], whole["step"]
    last = len(total) - 1
    sizes = {}
    for i in se.match(q):
        span = tuple(min(last, max(0, int((t - start) / step))) for t in (se.store.t0[i], se.store.t1[i]))
        sizes[span] = sizes.get(span, 0) + se.tot[i]
    run = [0]
    for v in total:
        run.append(run[-1] + v)
    within, share = [0] * len(total), [0.0] * (len(total) + 1)
    for (b0, b1), size in sorted(sizes.items()):
        seen = run[b1 + 1] - run[b0]
        if b0 == b1 or not seen:
            within[b0] += size
        else:
            share[b0] += size / seen
            share[b1 + 1] -= size / seen
    part, out = 0.0, []
    for all_, here, more in zip(total, within, share):
        part += more
        out.append(min(all_, round(here + all_ * part)))
    return out


def test_timeline_of_a_filter_is_made_a_piece_at_a_time(cap, monkeypatch):
    import py_func.session as module
    _, se, _ = cap
    folded = []

    class Counted(module._Fold):
        def __init__(self, ids, *rest):
            folded.append(len(ids))
            super().__init__(ids, *rest)

    monkeypatch.setattr(module, "_Fold", Counted)
    for step, bins in ((7, 37), (1000, 211), (module.TIMELINE_STEP, 1999)):
        monkeypatch.setattr(module, "TIMELINE_STEP", step)
        for q in ("-is:noise", "port:443", "bytes>2000 -port:53", "port:1"):
            del folded[:]
            assert se.timeline(q, bins)["match"] == _matching_by_hand(se, q, bins), (step, q)
            assert sum(folded) == len(se.match(q)) and max(folded, default=0) <= step
    assert len(se.match("-is:noise")) > 1000
