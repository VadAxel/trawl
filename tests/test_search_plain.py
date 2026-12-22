"""Search in decrypted bytes: TLS, a session that turns to TLS, DTLS and QUIC, with keys from the start or added later."""

import json
import threading
import time

import pytest

from py_func import extract, mcp, opened, pattern, search, tlsdec
from py_func.search import FilterError, Pending
from py_func.server import App, serve
from tests import synth, test_tlswire
from tests.test_dtls_decrypt import Dtls, written
from tests.test_extract import opened as session_of
from tests.test_http import capture
from tests.test_quic_decrypt import Peers, stream_frame
from tests.test_server import call, wait_ready
from tests.test_tlsdec import BIG, REQUEST

pki = test_tlswire.pki
world = test_tlswire.world

HOST = REQUEST.split(b"Host: ")[1].split(b"\r\n")[0].decode()
FIND = 'find:"Host: %s"' % HOST


def finish(call_):
    until = time.time() + 60
    while time.time() < until:
        try:
            return call_()
        except Pending:
            time.sleep(0.02)
    raise AssertionError("never came to an end")


def rows(s, reader, q, offset=0, limit=1000):
    got = finish(lambda: s.hits(q, offset, limit, True))
    return opened.hit_rows(s, reader, got["rows"]), got


@pytest.fixture()
def tls(world, tmp_path):
    path, keylog, folder, peers = world
    s, reader = session_of(path, tmp_path)
    s.keys = tlsdec.KeyLog.load(keylog)
    return s, reader


def port_of(s, row):
    return s.store.bp[row[10]]


def test_a_term_is_found_inside_tls(tls):
    s, reader = tls
    found, got = rows(s, reader, FIND)
    assert sorted(port_of(s, r) for r in found) == [443, 8443] and got["total"] == 2 and not got["cut"] and not got["warning"]
    for row in found:
        assert len(row) == 13 and row[11:] == [True, 0]
        flow, off = row[10], row[4]
        talk, r = extract.clear(s, reader, flow)
        assert r.ok and talk.data[0][off:off + row[5]].decode() == row[8] == "Host: " + HOST
        assert row[7].endswith("..") and row[9].startswith("..")
        assert row[0] in s.store.frames(flow) and reader.read(s.store.offsets([row[0]])[0])[0] == row[1] == talk.time(0, off)
    assert sorted(s.store.bp[i] for i in finish(lambda: s.match(FIND))) == [443, 8443]
    assert sorted(s.store.bp[i] for i in finish(lambda: s.match("-" + FIND))) == [25, 9443]
    assert rows(s, reader, "-" + FIND)[0] == []


def test_nothing_is_found_without_keys(tls):
    s, reader = tls
    s.keys = tlsdec.KeyLog()
    assert rows(s, reader, FIND)[1] == {"total": 0, "rows": [], "cut": False, "warning": ""}
    del s.keys
    assert rows(s, reader, FIND)[1]["total"] == 0


@pytest.mark.parametrize("q", ['text:"=Host: %s"' % HOST, "hex:" + HOST.encode().hex(), 'b64:"AUTH"', "bits:" + "01001000" + "x1101111" + "01110011",
                               r're:"/^host: [a-z.]+/im"', r'find:"/Host: \w+/"'])
def test_every_kind_of_term(tls, q):
    s, reader = tls
    found = rows(s, reader, q)[0]
    if q.startswith("b64"):
        assert found == []
    else:
        assert {443, 8443} <= {port_of(s, r) for r in found if len(r) == 13}


def test_what_came_before_starttls_is_a_packet_hit(tls):
    s, reader = tls
    before = rows(s, reader, 'find:"EHLO laptop"')[0]
    assert [len(r) for r in before] == [11] and port_of(s, before[0]) == 25
    inside = rows(s, reader, 'find:"EHLO again"')[0]
    assert [r[11:] for r in inside] == [[True, 0]] and port_of(s, inside[0]) == 25
    talk, _ = extract.clear(s, reader, inside[0][10])
    assert talk.data[0][inside[0][4]:].startswith(b"EHLO again")
    both, got = rows(s, reader, "find:EHLO")
    assert [len(r) for r in both] == [11, 13] and [r[0] for r in both] == sorted(r[0] for r in both)
    assert rows(s, reader, "find:EHLO", 1, 1)[0] == both[1:] and rows(s, reader, "find:EHLO", 0, 1)[0] == both[:1]
    assert rows(s, reader, "find:EHLO", 2, 5)[0] == []
    assert finish(lambda: s.hits("find:EHLO"))["total"] == 1


def test_two_terms_and_other_terms_beside_them(tls):
    s, reader = tls
    both = rows(s, reader, '(%s or find:"EHLO again" or find:"220 mail")' % FIND)[0]
    assert sorted((port_of(s, r), len(r)) for r in both) == [(25, 11), (25, 13), (443, 13), (8443, 13)]
    assert [port_of(s, r) for r in rows(s, reader, FIND + " port:443")[0]] == [443]
    twice = rows(s, reader, '(%s or text:"Host: %s")' % (FIND, HOST))[0]
    assert len(twice) == 2


def test_keys_that_come_later(world, tmp_path, monkeypatch):
    path, keylog, folder, peers = world
    s, reader = session_of(path, tmp_path)
    s.keys = tlsdec.KeyLog()
    assert finish(lambda: list(s.match(FIND))) == [] and s.totals(FIND)["flows"] == 0
    real, asked = opened.search, []

    def watched(session, spec, todo, *rest):
        asked.append([s.store.bp[f] for f in todo])
        return real(session, spec, todo, *rest)
    monkeypatch.setattr(opened, "search", watched)
    s.keys.add(open(str(folder / "web13.keys"), "rb").read())
    assert [port_of(s, r) for r in rows(s, reader, FIND)[0]] == [443]
    assert finish(lambda: s.totals(FIND))["flows"] == 1
    assert [port_of(s, r) for r in rows(s, reader, 'find:"GET /"')[0]] == [443]
    s.keys.add(open(str(folder / "web12.keys"), "rb").read())
    assert [port_of(s, r) for r in rows(s, reader, FIND)[0]] == [443, 8443]
    assert finish(lambda: s.totals(FIND))["flows"] == 2 and s.groups(FIND, "port")["total"] == 2
    assert asked == [[443, 8443, 25, 9443], [443], [8443, 25, 9443]]


def test_the_flows_of_a_server_as_resumption_asks_for_them(tmp_path):
    _, s, reader = written(tmp_path, Dtls().shake().sent)
    light = opened._Light(s.store, tlsdec.KeyLog())
    assert light.match("ip:203.0.113.9 proto:udp", "time", False) == [0]
    assert light.match("ip:203.0.113.9 proto:tcp") == [] and light.ip_text[s.store.a[0]] == "10.0.0.5"


def test_dtls_records_stay_apart(tmp_path):
    d = Dtls().shake().say((0, b"alpha one"), (0, b"two beta"), (1, b"answer"))
    _, s, reader = written(tmp_path, d.sent)
    s.keys = tlsdec.KeyLog(d.log())
    found = rows(s, reader, 'find:"two beta"')[0]
    assert [r[4:6] + r[7:10] + r[11:] for r in found] == [[9, 8, "", "two beta", "", True, 0]]
    assert found[0][0] == len(d.sent) - 2 and found[0][1] == 1700000000 + len(d.sent) - 2
    assert rows(s, reader, "find:onetwo")[0] == [] and rows(s, reader, "find:answer")[0][0][11:] == [True, 1]


def test_quic_streams_stay_apart(tmp_path):
    p = Peers().shake()
    p.app(0, stream_frame(0, b"first question") + stream_frame(4, b"other question"))
    p.app(1, stream_frame(4, b"an answer") + stream_frame(4, b"after a hole", 20))
    w = capture(tmp_path)
    for n, (side, body) in enumerate(p.sent):
        ends = ("10.0.0.1", "10.0.0.2", 50000, 443) if side == 0 else ("10.0.0.2", "10.0.0.1", 443, 50000)
        w.write(100, synth.eth(synth.ipv4(synth.ip4(ends[0]), synth.ip4(ends[1]), 17, synth.udp(ends[2], ends[3], body))))
    w.close()
    s, reader = session_of(tmp_path / "c.pcap", tmp_path)
    s.keys = p.keys()
    found = rows(s, reader, "find:question")[0]
    assert [r[4] for r in found] == [6, 20] and [r[7] for r in found] == ["first ", "other "] and {r[12] for r in found} == {0}
    assert rows(s, reader, "find:questionother")[0] == [] and rows(s, reader, "find:answerafter")[0] == []
    answer = rows(s, reader, 'find:"an answer"')[0]
    assert [r[12] for r in answer] == [1] and p.sent[answer[0][0]][0] == 1 and p.sent[found[0][0]][0] == 0


def test_more_matches_than_are_kept(tls, monkeypatch):
    s, reader = tls
    monkeypatch.setattr(opened, "LIMIT", 3)
    found, got = rows(s, reader, "hex:0a")
    assert got["cut"] and sum(len(r) == 13 for r in found) == 3
    assert {25, 443, 8443} <= {s.store.bp[i] for i in finish(lambda: s.match("hex:0a"))}


def test_a_long_stream_is_said_to_be_read_in_part():
    found = opened.Found((1,))
    found.take(4, True, True, True, [[0, 1.0, 2, 3, "", "abc", "", 0]])
    found.failed.add(9)
    assert found.warning == "decrypted streams not searched: 1, decrypted streams of which only the first 64 MB were searched: 1"
    later = opened.Found((2,), found)
    assert later.flows == {4} and later.rows == {4: [(0, 1.0, 2, 3, "", "abc", "", 0)]} and not later.failed and later.short == {4}


def test_a_child_that_dies_leaves_the_packet_hits(tls, monkeypatch):
    s, reader = tls
    monkeypatch.setattr(opened, "_CHILD", "raise SystemExit(3)")
    found, got = rows(s, reader, "find:EHLO")
    assert [len(r) for r in found] == [11] and got["warning"] == "decrypted bytes not searched"
    assert s.flows("find:EHLO")["warning"] == "decrypted bytes not searched"


SLEEPS = opened._CHILD.replace("_serve()", "json.dumps") + """
import json, time
print(json.dumps(["P", 1, 3]), flush=True)
%s
time.sleep(60)
"""


def test_a_running_pass_is_pending_and_can_be_stopped(tls, monkeypatch):
    s, reader = tls
    monkeypatch.setattr(opened, "_CHILD", SLEEPS % "")
    monkeypatch.setattr(search, "SYNC_SECONDS_AT_MOST", 0.05)
    until = time.time() + 20
    while True:
        with pytest.raises(Pending) as waits:
            s.match(FIND)
        if waits.value.done or time.time() > until:
            break
    assert (waits.value.what, waits.value.done, waits.value.total) == ("decrypted", 1, 3)
    job = next(iter(s.searcher.jobs.values()))
    s.searcher.stop()
    job.thread.join(10)
    assert not job.thread.is_alive()
    with pytest.raises(FilterError, match="decrypted: stopped"):
        s.match(FIND)
    monkeypatch.undo()
    assert len(finish(lambda: s.match(FIND))) == 2


def test_an_expression_that_takes_too_long(tls, monkeypatch):
    s, reader = tls
    monkeypatch.setattr(opened, "_CHILD", SLEEPS % 'print(json.dumps(["M", 0]), flush=True)')
    monkeypatch.setattr(opened, "MATCH_SECONDS", 0.2)
    with pytest.raises(FilterError, match="took too long"):
        finish(lambda: s.match(FIND))


def test_the_plaintext_is_not_written_to_disk(tls, tmp_path):
    s, reader = tls
    assert len(rows(s, reader, FIND)[0]) == 2
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert b"Host: " not in path.read_bytes() and BIG[:64] not in path.read_bytes()


def test_the_page_and_the_tool_get_them(world, tmp_path, monkeypatch):
    path, keylog, folder, peers = world
    monkeypatch.setattr("py_func.engine.CACHE", str(tmp_path / "cache"))
    app = App("python", None, str(folder))
    server, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = url.split("/#")[0]
    try:
        call(base, "open", app.token, post={"path": path})
        wait_ready(app, base)
        assert call(base, "hits", app.token, q=FIND, wait=1)[1]["total"] == 0
        app.add_keys(keylog)
        got = call(base, "hits", app.token, q=FIND, wait=1)[1]
        assert got["total"] == 2 and all(r[11:] == [True, 0] for r in got["rows"])
    finally:
        server.shutdown()

    tools = mcp.Server("python")

    def tool(name, **args):
        out = tools.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        return json.loads(out["result"]["content"][0]["text"])
    tool("open_capture", path=path, keylog=keylog)
    hit = tool("hits", filter=FIND + " port:443")["hits"][0]
    assert hit["decrypted"] is True and hit["from"] == "client" and hit["match"] == "Host: " + HOST
    plain = tool("hits", filter='find:"EHLO laptop"')["hits"][0]
    assert "decrypted" not in plain and "from" not in plain
    listed = tools.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
    assert "decrypted" in next(t for t in listed if t["name"] == "hits")["description"]


def test_packets_of_one_time_are_told_apart(tls):
    s, reader = tls
    flow = finish(lambda: s.match("port:443"))[0]
    frames = s.store.frames(flow)
    carriers = opened._Carriers(s.store, reader, flow, [5.0] * len(frames))
    for side in (0, 1):
        frame, ts = carriers.find(side, 5.0)
        _, wlen, lt, data = reader.read(s.store.offsets([frame])[0])
        assert ts == 5.0 and data[34:36] == (s.store.bp if side else s.store.ap)[flow].to_bytes(2, "big") and len(data) > 54
    assert carriers.find(0, 7.0) == carriers.find(0, None) == (frames[0], s.store.t0[flow])


def test_the_expression_runs_on_each_part_alone():
    finders, lowers = opened._finders(pattern.parse("re", "b"))
    assert not lowers and finders[0](b"abcabc", None, 2, 6) == [(4, 5)]
