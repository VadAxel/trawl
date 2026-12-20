"""HTTP items: which answer belongs to which request, and what is shown where the capture has holes."""

import gzip
import time

from py_func import extract
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp
from tests.test_extract import by_kind, got, opened


class Wire:
    """One TCP conversation with true acknowledgements; the capture may miss segments or a whole direction."""

    def __init__(self, w, cport=40000, sport=80, handshake=True, heard=(True, True), mss=1000):
        self.w, self.mss, self.heard, self.t = w, mss, heard, 1000.0
        self.ends = ((ip4("10.0.0.5"), cport), (ip4("203.0.113.9"), sport))
        self.seq = [1000, 5000]
        if handshake:
            for side, flags in ((0, 0x02), (1, 0x12)):
                self._packet(side, flags)
                self.seq[side] += 1
            self._packet(0, 0x10)

    def _packet(self, side, flags, body=b"", seen=True):
        (src, sport), (dst, dport) = self.ends[side], self.ends[1 - side]
        self.t += 0.001
        if seen and self.heard[side]:
            segment = tcp(sport, dport, flags, body, seq=self.seq[side], ack=self.seq[1 - side])
            self.w.write(self.t, eth(ipv4(src, dst, 6, segment)))
        self.seq[side] += len(body)

    def say(self, side, data, lost=()):
        """Send ``data`` and have it acknowledged; the segments numbered in ``lost`` are not in the capture."""
        for n, at in enumerate(range(0, len(data), self.mss)):
            self._packet(side, 0x18, data[at:at + self.mss], n not in lost)
        self._packet(1 - side, 0x10)

    def ask(self, data, **kw):
        self.say(0, data, **kw)

    def answer(self, data, **kw):
        self.say(1, data, **kw)


def blob(n):
    return bytes((n * 7 + i) % 251 for i in range(300 + 10 * n))


def get(path):
    return b"GET %s HTTP/1.1\r\nHost: files.example\r\n\r\n" % path


def ok(body, extra=b"", status=b"200 OK"):
    return b"HTTP/1.1 %s\r\nContent-Length: %d\r\n%s\r\n" % (status, len(body), extra) + body


def capture(tmp_path):
    return CaptureWriter(str(tmp_path / "c.pcap"))


def listed(tmp_path, w, where=80):
    """-> ([(request, answer)] of the exchanges, {file name: its bytes}, all items, the talk)"""
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, where)
    exchanges = [(i["text"].replace("http://files.example", ""), i["info"].split(" ")[0]) for i in by_kind(items, "http")]
    return exchanges, {f["name"]: f["data"] for f in by_kind(items, "file")}, items, talk


def test_an_interim_answer_is_not_the_answer(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    sent = blob(1) * 4
    c.ask(b"PUT /in/report.csv HTTP/1.1\r\nHost: files.example\r\nExpect: 100-continue\r\n"
          b"Content-Length: %d\r\n\r\n" % len(sent))
    c.answer(b"HTTP/1.1 100 Continue\r\n\r\n")
    c.ask(sent)
    c.answer(ok(b'{"saved": true}', status=b"201 Created"))
    c.ask(get(b"/a.bin"))
    c.answer(b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n" + ok(blob(2)))
    c.ask(get(b"/b.bin"))
    c.answer(b"HTTP/1.1 102 Processing\r\n\r\n")
    c.answer(ok(blob(3)))
    exchanges, files, _, _ = listed(tmp_path, w)
    assert exchanges == [("PUT /in/report.csv", "201"), ("GET /a.bin", "200"), ("GET /b.bin", "200")]
    assert files == {"upload-report.csv": sent, "report.csv": b'{"saved": true}', "a.bin": blob(2), "b.bin": blob(3)}


def test_nothing_is_read_as_http_after_a_101(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(b"GET /chat HTTP/1.1\r\nHost: files.example\r\nUpgrade: websocket\r\n\r\n")
    c.answer(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
    c.ask(b"\x81\x7e" + get(b"/not-a-request"))
    c.answer(b"\x81\x7e" + ok(blob(1)))
    exchanges, files, _, _ = listed(tmp_path, w)
    assert exchanges == [("GET /chat", "101")] and files == {}


def test_an_answer_is_never_given_to_a_later_request(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    for n, path in enumerate((b"/one", b"/two", b"/three", b"/four", b"/five")):
        c.ask(get(path), lost=(0,) if n == 2 else ())
        c.answer(ok(blob(n)))
    exchanges, files, items, talk = listed(tmp_path, w)
    assert exchanges == [("GET /one", "200"), ("GET /two", "200"), ("answer without request", "200"),
                         ("GET /four", "200"), ("GET /five", "200")]
    assert files == {"one": blob(0), "two": blob(1), "answer": blob(2), "four": blob(3), "five": blob(4)}
    assert talk.lost == len(get(b"/three"))


def test_pipelined_requests_get_their_answers_in_turn(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(get(b"/one") + b"HEAD /two HTTP/1.1\r\nHost: files.example\r\n\r\n" + get(b"/three"))
    c.answer(ok(blob(0)) + b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n" + ok(blob(2)))
    c.ask(get(b"/four"))
    exchanges, files, _, _ = listed(tmp_path, w)
    assert exchanges == [("GET /one", "200"), ("HEAD /two", "200"), ("GET /three", "200"), ("GET /four", "no")]
    assert files == {"one": blob(0), "three": blob(2)}


def test_answers_are_listed_when_only_the_server_was_captured(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, heard=(False, True))
    c.ask(get(b"/one"))
    c.answer(ok(blob(0), b"Content-Disposition: attachment; filename=\"set up.exe\"\r\n"))
    c.ask(get(b"/two"))
    c.answer(ok(blob(1), b"Content-Type: image/png\r\n"))
    c.ask(get(b"/three"))
    c.answer(ok(b"", status=b"404 Not Found"))
    exchanges, files, items, _ = listed(tmp_path, w)
    assert exchanges == [("answer without request", "200"), ("answer without request", "200"),
                         ("answer without request", "404")]
    assert files == {"set_up.exe": blob(0), "answer.png": blob(1)}
    assert by_kind(items, "http")[1]["info"] == "200 image/png %s" % extract.size(len(blob(1)))


def test_requests_are_listed_when_only_the_client_was_captured(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, heard=(True, False))
    for path in (b"/one", b"/two"):
        c.ask(get(path))
        c.answer(ok(blob(0)))
    exchanges, files, _, _ = listed(tmp_path, w)
    assert exchanges == [("GET /one", "no"), ("GET /two", "no")] and files == {}


def test_a_conversation_first_seen_in_the_middle(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, cport=51516, sport=21080, handshake=False)
    c.answer(blob(9)[40:] + ok(blob(0)))
    c.ask(get(b"/two"))
    c.answer(ok(blob(1)))
    c.ask(get(b"/three"))
    c.answer(ok(blob(2)))
    exchanges, files, _, _ = listed(tmp_path, w, 21080)
    assert exchanges == [("answer without request", "200"), ("GET /two", "200"), ("GET /three", "200")]
    assert files == {"answer": blob(0), "two": blob(1), "three": blob(2)}


def test_a_lost_segment_costs_one_body_and_no_more(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, mss=500)
    big = blob(5) * 6
    head = len(ok(big)) - len(big)
    for n, path in enumerate((b"/one", b"/two", b"/three", b"/four")):
        c.ask(get(path))
        c.answer(ok(big if n == 1 else blob(n)), lost=(2,) if n == 1 else ())
    exchanges, files, items, talk = listed(tmp_path, w)
    assert [side for side, _ in talk.chunks] == [0, 1] * 4 and talk.lost == 500
    assert exchanges == [("GET /one", "200"), ("GET /two", "200"), ("GET /three", "200"), ("GET /four", "200")]
    assert files == {"one": blob(0), "two": big[:1000 - head], "three": blob(2), "four": blob(3)}
    whole = [["complete", "no"] not in f["fields"] for f in by_kind(items, "file")]
    assert whole == [True, False, True, True]


def test_after_a_lost_head_reading_starts_at_the_next_message(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, mss=500)
    c.ask(get(b"/one") + get(b"/two") + get(b"/three"))
    c.answer(ok(blob(40)) + ok(blob(1)) + ok(blob(2)), lost=(1,))
    exchanges, files, items, _ = listed(tmp_path, w)
    cut = by_kind(items, "file")[0]
    assert cut["name"] == "one" and blob(40).startswith(cut["data"]) and ["complete", "no"] in cut["fields"]
    assert exchanges[0] == ("GET /one", "200") and ("answer without request", "200") in exchanges
    assert blob(2) in files.values() and blob(1) not in files.values()
    assert all(data == blob(2) or name == "one" for name, data in files.items())


def test_a_chunked_body_with_a_hole_is_not_spliced(tmp_path):
    w = capture(tmp_path)
    c = Wire(w, mss=500)
    parts = [blob(n) for n in range(4)]
    chunked = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n"
    c.ask(get(b"/stream"))
    c.answer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunked, lost=(1,))
    c.ask(get(b"/next"))
    c.answer(ok(blob(7)))
    exchanges, files, items, _ = listed(tmp_path, w)
    assert exchanges == [("GET /stream", "200"), ("GET /next", "200")]
    assert b"".join(parts).startswith(files["stream"]) and 0 < len(files["stream"]) < 500
    assert ["complete", "no"] in by_kind(items, "file")[0]["fields"] and files["next"] == blob(7)


def test_bare_line_feeds_and_methods_with_a_hyphen(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(b"OPTIONS * HTTP/1.1\nHost: files.example\n\n")
    c.answer(b"HTTP/1.1 200 OK\nAllow: GET\nContent-Length: 0\n\n")
    c.ask(b"GET /lf HTTP/1.0\nHost: files.example\nAuthorization: Basic YXhlbDpodW50ZXIy\n\n")
    c.answer(b"HTTP/1.0 200 OK\nContent-Length: 5\n\nhello")
    c.ask(b"M-SEARCH /find HTTP/1.1\r\nHost: files.example\r\n\r\n")
    c.answer(ok(blob(1)))
    exchanges, files, items, _ = listed(tmp_path, w)
    assert exchanges == [("OPTIONS *", "200"), ("GET /lf", "200"), ("M-SEARCH /find", "200")]
    assert files == {"lf": b"hello", "find": blob(1)}
    assert ["< Allow", "GET"] in by_kind(items, "http")[0]["fields"]
    assert [i["text"] for i in by_kind(items, "login")] == ["axel / hunter2"]


def test_a_body_that_cannot_be_decoded_says_so(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    page = b"<html>hello</html>" * 40
    two = gzip.compress(page[:300]) + gzip.compress(page[300:])
    for path, coding, body in ((b"/page.html", b"br", blob(1)), (b"/app.js", b"zstd", b"\x28\xb5\x2f\xfd" + blob(2)),
                               (b"/two", b"gzip", two), (b"/cut", b"gzip", gzip.compress(blob(3))[:200]),
                               (b"/not", b"gzip", blob(4)), (b"/plain", b"identity", blob(5))):
        c.ask(get(path))
        c.answer(ok(body, b"Content-Type: text/html\r\nContent-Encoding: %s\r\n" % coding))
    _, files, items, _ = listed(tmp_path, w)
    assert files["page.html.br"] == blob(1) and files["app.js.zst"] == b"\x28\xb5\x2f\xfd" + blob(2)
    assert files["two"] == page and files["not.gz"] == blob(4) and files["plain"] == blob(5)
    assert blob(3).startswith(files["cut"]) and files["cut"]
    by_name = {f["name"]: f for f in by_kind(items, "file")}
    assert by_name["page.html.br"]["info"].startswith("br not decoded") and "html" not in by_name["page.html.br"]["info"]
    assert ["encoded", "br"] in by_name["page.html.br"]["fields"] and ["encoded", "zstd"] in by_name["app.js.zst"]["fields"]
    assert ["complete", "no"] in by_name["cut"]["fields"] and ["complete", "no"] not in by_name["two"]["fields"]
    assert by_kind(items, "http")[0]["info"] == "200 text/html br not decoded %s" % extract.size(len(blob(1)))


def test_a_body_packed_for_the_transfer_is_unpacked(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    page = b"<html>hello</html>" * 40
    for path, packed, head in ((b"/page.html", gzip.compress(page), b"Transfer-Encoding: gzip, chunked\r\n"),
                               (b"/twice.html", gzip.compress(gzip.compress(page)),
                                b"Content-Encoding: gzip\r\nTransfer-Encoding: gzip, chunked\r\n")):
        parts = [packed[at:at + 100] for at in range(0, len(packed), 100)]
        c.ask(get(path))
        c.answer(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n" + b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n")
    _, files, _, _ = listed(tmp_path, w)
    assert files == {"page.html": page, "twice.html": page}


def test_an_upload_that_was_cut_short_is_marked(tmp_path):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(b"POST /upload/secret.db HTTP/1.1\r\nHost: files.example\r\nContent-Length: 5000\r\n\r\n" + blob(1))
    c.answer(ok(b"no", status=b"413 Too Large"))
    exchanges, files, items, _ = listed(tmp_path, w)
    assert exchanges == [("POST /upload/secret.db", "413")] and files["upload-secret.db"] == blob(1)
    assert ["complete", "no"] in by_kind(items, "file")[0]["fields"]


def test_a_large_head_is_read_and_a_cut_list_says_so(tmp_path, monkeypatch):
    w = capture(tmp_path)
    c = Wire(w, mss=1400)
    c.ask(b"GET /big-cookie HTTP/1.1\r\nHost: files.example\r\nCookie: %s\r\n\r\n" % (b"c" * 70000))
    c.answer(ok(blob(0)))
    for n in range(1, 6):
        c.ask(get(b"/%d" % n))
        c.answer(ok(blob(n)))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 80)
    assert [f["name"] for f in by_kind(items, "file")] == ["big-cookie", "1", "2", "3", "4", "5"]
    assert not by_kind(items, "note")
    monkeypatch.setattr(extract, "MAX_ITEMS", 6)
    items, _ = got(s, reader, 80)
    assert len(items) == 7 and items[-1]["kind"] == "note" and items[-1]["text"] == "only the first 6 items are shown"


def test_what_a_reader_found_stays_when_it_fails(tmp_path, monkeypatch):
    w = capture(tmp_path)
    c = Wire(w)
    c.ask(get(b"/odd"))
    c.answer(b"HTTP/1.1 200 OK\r\nContent-Length: \xb254\r\n\r\n" + blob(0))
    for n in (1, 2, 3):
        c.ask(get(b"/%d" % n))
        c.answer(ok(blob(n)))
    w.write(2000.0, eth(ipv4(ip4("10.0.0.5"), ip4("10.0.0.1"), 17, udp(40000, 53, synth.dns_query("www.example.com")))))
    w.write(2000.1, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.5"), 17, udp(53, 40000, synth.dns_response(
        "www.example.com", [ip4("93.184.216.34")], cname="edge.example.net")[:-2]))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 80)
    assert not by_kind(items, "note") and len(by_kind(items, "http")) == 4
    assert [i["text"] for i in got(s, reader, 53)[0]] == ["www.example.com CNAME edge.example.net"]
    exchange = extract._exchange
    calls = []

    def fails_at_the_third(*args):
        calls.append(1)
        if len(calls) == 3:
            raise ValueError("unexpected")
        return exchange(*args)

    monkeypatch.setattr(extract, "_exchange", fails_at_the_third)
    items, _ = got(s, reader, 80)
    assert len(by_kind(items, "http")) == 2
    note = by_kind(items, "note")[0]
    assert (note["text"], note["info"]) == ("could not read this http session", "shown is what was read before")
    assert not [i for i in items if "Error" in i["text"] + i["info"]]


def test_a_cut_socks_address_is_no_failure():
    talk = extract.Talk()
    talk.chunks = [[0, bytearray(b"\x05\x01\x00\x05\x01\x00\x04" + bytes(6))]]
    assert extract.socks(talk, None) == []


def test_finding_message_starts_takes_linear_time():
    for hostile in (b"GET " * (1 << 19), b"HTTP/1.1 200 " * (1 << 17), (b"GET " * 8000 + b" HTTP/1.1\n") * 40):
        data = bytearray(hostile)
        began = time.time()
        extract._request_line(data, 0, False)
        extract._status_line(data, 0, False)
        assert time.time() - began < 2
