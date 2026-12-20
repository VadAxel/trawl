"""Things that went wrong once: the cache, damaged archives, requests nobody should be able to make."""

import gzip
import http.client
import io
import json
import lzma
import bz2
import collections
import os
import shutil
import tarfile
import threading
import time
import zlib

import pytest

from py_func import content, engine, engine_py, pattern, server
from py_func.server import App, serve
from py_func.store import Store
from tests import synth


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "CACHE", str(tmp_path / "cache"))
    return str(tmp_path / "cache")


def capture(tmp_path, packets=3000):
    path = str(tmp_path / "office.pcap")
    synth.office_capture(path, packets=packets)
    return path


def test_cache_only_touches_what_it_wrote(tmp_path, cache):
    """TRAWL_CACHE may point at a folder that holds other things."""
    os.makedirs(os.path.join(cache, "my_project"))
    os.makedirs(os.path.join(cache, "0123456789abcdef0123"))
    with open(os.path.join(cache, "0123456789abcdef0123", "thesis.docx"), "w") as fh:
        fh.write("x")
    with open(os.path.join(cache, "notes.txt"), "w") as fh:
        fh.write("x")
    old = time.time() - 7200
    for name in os.listdir(cache):
        os.utime(os.path.join(cache, name), (old, old))
    path = capture(tmp_path)
    out, _ = engine.prepare(path, engine="python")
    stale = os.path.join(cache, "f" * 20)
    os.makedirs(stale)
    os.utime(stale, (old, old))
    engine.prune()
    assert sorted(os.listdir(cache)) == sorted(["my_project", "0123456789abcdef0123", "notes.txt", os.path.basename(out)])
    engine.clear()
    assert sorted(os.listdir(cache)) == ["0123456789abcdef0123", "my_project", "notes.txt"]
    assert os.path.isfile(os.path.join(cache, "0123456789abcdef0123", "thesis.docx"))


def test_a_scan_appears_whole_or_not_at_all(tmp_path, cache):
    path = capture(tmp_path)
    seen = []

    def progress(stage, done, total, packets):
        seen.append(sorted(n for n in os.listdir(cache) if ".tmp-" not in n))

    out, _ = engine.prepare(path, progress, engine="python")
    assert seen and all(names == [] for names in seen)
    assert os.listdir(cache) == [os.path.basename(out)] and os.path.isfile(os.path.join(out, "done"))
    with pytest.raises(engine.Cancelled):
        engine.prepare(capture(tmp_path, 3100), cancel=lambda: True, engine="python")
    assert os.listdir(cache) == [os.path.basename(out)]
    os.remove(os.path.join(out, "flow_pk.u32"))
    with pytest.raises(FileNotFoundError):
        Store(out)


def test_damaged_archives_give_what_they_hold(tmp_path, cache):
    path = capture(tmp_path, 20000)
    raw = gzip.compress(open(path, "rb").read(), 1)
    whole = engine_meta(engine.prepare(path, engine="python")[0])
    for name, blob in (("cut.pcap.gz", raw[:int(len(raw) * 0.6)]), ("crc.pcap.gz", raw[:-8] + bytes(8)),
                       ("tail.pcap.gz", raw + b"garbage after the end" * 10)):
        p = str(tmp_path / name)
        with open(p, "wb") as fh:
            fh.write(blob)
        out, plain = engine.prepare(p, engine="python")
        m = engine_meta(out)
        assert m["warnings"][0].startswith("compressed file damaged after"), (name, m["warnings"])
        share = 0.5 if name.startswith("cut") else 0.97
        assert whole["packets"] * share <= m["packets"] <= whole["packets"], (name, m["packets"])
    with open(str(tmp_path / "junk.gz"), "wb") as fh:
        fh.write(b"\x1f\x8b" + b"not gzip at all" * 20)
    with pytest.raises(engine.CaptureError):
        engine.prepare(str(tmp_path / "junk.gz"), engine="python")


def write(tmp_path, name, blob):
    path = str(tmp_path / name)
    with open(path, "wb") as fh:
        fh.write(blob)
    return path


def packets_of(path):
    return engine_meta(engine.prepare(path, engine="python")[0])["packets"]


@pytest.mark.parametrize("pack,unpack", [(gzip.compress, lambda b: zlib.decompressobj(31).decompress(b)),
                                         (lzma.compress, lambda b: lzma.LZMADecompressor().decompress(b))])
def test_a_cut_archive_gives_every_packet_before_the_cut(tmp_path, cache, pack, unpack):
    plain = open(capture(tmp_path, 400), "rb").read()
    raw = pack(plain)
    for tenth in range(1, 10):
        cut = raw[:len(raw) * tenth // 10]
        prefix = unpack(cut)
        path = write(tmp_path, "cut%d.pcap.x" % tenth, cut)
        if len(prefix) < 24:
            with pytest.raises(engine.CaptureError):
                engine.prepare(path, engine="python")
            continue
        m = engine_meta(engine.prepare(path, engine="python")[0])
        assert m["warnings"][0].startswith("compressed file damaged after"), (tenth, m["warnings"])
        assert m["packets"] == packets_of(write(tmp_path, "prefix%d.pcap" % tenth, prefix)), tenth


def test_archives_with_more_members_or_a_bad_end(tmp_path, cache):
    path = capture(tmp_path, 2000)
    plain = open(path, "rb").read()
    whole = packets_of(path)
    raw = gzip.compress(plain, 1)
    flipped = bytearray(raw)
    flipped[len(raw) * 6 // 10] ^= 0xFF
    cases = (("two.gz", gzip.compress(plain[:5000], 1) + gzip.compress(plain[5000:], 1), False),
             ("two.xz", lzma.compress(plain[:5000]) + lzma.compress(plain[5000:]), False),
             ("two.bz2", bz2.compress(plain[:5000]) + bz2.compress(plain[5000:]), False),
             ("crc.gz", raw[:-8] + bytes(8), True), ("tail.gz", raw + b"x" * 30, True),
             ("tail.xz", lzma.compress(plain) + b"x" * 30, True))
    for name, blob, damaged in cases:
        m = engine_meta(engine.prepare(write(tmp_path, name, blob), engine="python")[0])
        assert m["packets"] == whole, name
        assert any(w.startswith("compressed file damaged after") for w in m["warnings"]) == damaged, name
    m = engine_meta(engine.prepare(write(tmp_path, "flip.gz", bytes(flipped)), engine="python")[0])
    assert m["packets"] and m["warnings"][0].startswith("compressed file damaged after")


def tar_of(blob):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("a.pcap")
        info.size = len(blob)
        tar.addfile(info, io.BytesIO(blob))
    return buf.getvalue()


@pytest.mark.parametrize("blob,message", [
    (b"\x1f\x8b\x08\x00" + bytes(6) + b"\xff" * 64, "damaged gzip file"),
    (b"\xfd7zXZ\x00" + bytes(60), "damaged xz file"),
    (b"BZh9" + bytes(100), "damaged bz2 file"),
    (gzip.compress(b""), "empty file"),
    (gzip.compress(tar_of(bytes(3000))), "tar archive: unpack it first"),
    (tar_of(bytes(3000)), "tar archive: unpack it first"),
    (b"snoop\0\0\0\0\0\0\x02" + bytes(20), "snoop capture: convert with editcap -F pcapng"),
    (b"PK\x03\x04" + bytes(40), "zip archive: unpack it first"),
    (b"\x04\x22\x4d\x18" + bytes(40), "lz4 file: decompress it first"),
    (b"\x0d\x0a\x0d\x0d\x0d\x0a" + bytes(40), "pcapng damaged in transfer (line ends converted)"),
    (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "text, not a pcap or pcapng file"),
    (bytes(64), "not a pcap or pcapng file"),
])
def test_what_is_no_capture_is_named(tmp_path, cache, blob, message):
    with pytest.raises(engine.CaptureError) as err:
        engine.prepare(write(tmp_path, "x.pcap", blob))
    assert str(err.value) == message


def test_a_big_archive_that_is_no_capture_is_refused_at_once(tmp_path, cache):
    z = zlib.compressobj(1, wbits=31)
    blob = b"".join(z.compress(bytes(1 << 20)) for _ in range(256)) + z.flush()
    seen = []
    with pytest.raises(engine.CaptureError) as err:
        engine.prepare(write(tmp_path, "zeros.gz", blob), lambda stage, done, total, n: seen.append(done))
    assert str(err.value) == "not a pcap or pcapng file" and max(seen, default=0) <= 1 << 21


@pytest.mark.skipif(os.name == "nt", reason="the stand-in core is a shell script")
def test_a_core_that_dies_leaves_the_scan_to_python(tmp_path, cache, monkeypatch):
    fake = tmp_path / "trawl-core"
    fake.write_text('#!/bin/sh\nif [ "$1" = version ]; then echo %d; exit 0; fi\nexit 101\n' % engine_py.VERSION)
    fake.chmod(0o755)
    path = capture(tmp_path, 500)
    gz = write(tmp_path, "office.pcap.gz", gzip.compress(open(path, "rb").read(), 1))
    whole = packets_of(path)
    monkeypatch.setenv("TRAWL_CORE", str(fake))
    for name in (path, gz):
        out, plain = engine.prepare(name)
        m = engine_meta(out)
        assert m["packets"] == whole and m["warnings"][0] == "core failed, read by the Python engine"
        assert os.path.isfile(plain)
    with pytest.raises(engine.CaptureError) as err:
        engine.prepare(capture(tmp_path, 501), engine="rust")
    assert str(err.value) == "core failed (101)"


def engine_meta(out):
    with open(os.path.join(out, "meta.json")) as fh:
        return json.load(fh)


@pytest.fixture()
def live(tmp_path, cache):
    path = capture(tmp_path, 4000)
    app = App("python", None, str(tmp_path))
    srv, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    app.open(path)
    for _ in range(400):
        if app.state != "loading":
            break
        time.sleep(0.02)
    assert app.state == "ready" and not app.error
    yield app, srv.server_address[1], path
    srv.shutdown()


def raw(port, method, target, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
    for k, v in (headers or {"Host": "127.0.0.1"}).items():
        conn.putheader(k, v)
    conn.endheaders(body)
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return r.status, data


def test_requests_from_outside_get_an_answer_and_nothing_else(live):
    app, port, _ = live
    ok = {"Host": "127.0.0.1", "X-Trawl": app.token}
    assert raw(port, "GET", "/api/status", ok)[0] == 200
    assert raw(port, "GET", "/api/status", {"Host": "127.0.0.1", "X-Trawl": "t\xe9st"})[0] == 403
    assert raw(port, "GET", "/api/status", {"Host": "evil.example", "X-Trawl": app.token})[0] == 403
    assert raw(port, "GET", "http://[::1", ok)[0] == 400
    deep = b"[" * 60000
    assert raw(port, "POST", "/api/cancel", {"Host": "127.0.0.1", "Content-Length": str(len(deep))}, deep)[0] == 403
    assert raw(port, "POST", "/api/wide_cancel", dict(ok, **{"Content-Length": str(len(deep))}), deep)[0] == 200
    assert raw(port, "POST", "/api/wide_cancel", dict(ok, **{"Content-Length": "-1"}))[0] == 200
    assert raw(port, "GET", "/api/status", {"Host": "[::1]", "X-Trawl": app.token})[0] == 200
    for q in ("flow:%C2%B2", "flow:" + "9" * 5000, "(" * 400 + "port:1" + ")" * 400, "-%20" * 2000 + "port:1", "t%3E10:00:00:00"):
        assert raw(port, "GET", "/api/flows?q=" + q, ok)[0] == 400, q[:30]
    long_or = "%20or%20".join("port:%d" % p for p in range(300))
    assert raw(port, "GET", "/api/flows?q=" + long_or, ok)[0] == 200
    flow = json.loads(raw(port, "GET", "/api/flows?q=pkts>3&limit=1", ok)[1])["rows"][0][0]
    want = json.loads(raw(port, "GET", "/api/packets?flow=%d&limit=3" % flow, ok)[1])
    for off in (-1, -3, -100000):
        assert json.loads(raw(port, "GET", "/api/packets?flow=%d&offset=%d&limit=3" % (flow, off), ok)[1]) == want
    assert json.loads(raw(port, "GET", "/api/status", ok)[1])["state"] == "ready"


def test_opening_while_loading_and_switching_under_requests(live, tmp_path):
    app, port, path = live
    other = str(tmp_path / "other.pcap")
    synth.office_capture(other, packets=2500, seed=3)
    errors = []
    stop = threading.Event()

    def hammer():
        while not stop.is_set():
            try:
                s = app.session
                rows = app.api("flows", {"limit": "5"})["rows"]
                app.api("packets", {"flow": str(rows[0][0])})
                app.api("stream", {"flow": str(rows[0][0])})
                app.api("items", {"flow": str(rows[0][0])})
                assert s.reader is not None
            except server.FilterError:
                pass
            except Exception as exc:
                errors.append(repr(exc))

    threads = [threading.Thread(target=hammer) for _ in range(4)]
    for t in threads:
        t.start()
    loads = app.loads
    for target in (other, path, other, path):
        app.open(target)
        app.open(target)
        for _ in range(600):
            if app.state != "loading":
                break
            time.sleep(0.01)
        assert app.state == "ready" and app.session.path == target, (app.state, app.error)
    stop.set()
    for t in threads:
        t.join()
    assert not errors, errors[:3]
    assert app.loads > loads


def test_ipv6_listen(cache):
    try:
        srv, url = serve(App("python"), "::1", 0)
    except OSError:
        pytest.skip("no IPv6 loopback here")
    assert url.startswith("http://[::1]:")
    srv.server_close()


def disk(free, total=5 << 30):
    return collections.namedtuple("usage", "total used free")(total, total - free, free)


def leftovers(cache):
    return [n for n in os.listdir(cache) if n != "drop"] if os.path.isdir(cache) else []


def test_unpacking_stops_before_the_disk_fills(tmp_path, cache, monkeypatch):
    gz = write(tmp_path, "office.pcap.gz", gzip.compress(open(capture(tmp_path, 2000), "rb").read(), 1))
    monkeypatch.setattr(shutil, "disk_usage", lambda folder: disk(400 << 20))
    with pytest.raises(engine.CaptureError) as err:
        engine.prepare(gz)
    assert str(err.value) == "not enough disk space to unpack" and leftovers(cache) == []
    left = iter([600 << 20, 600 << 20, 300 << 20])
    monkeypatch.setattr(shutil, "disk_usage", lambda folder: disk(next(left, 300 << 20)))
    monkeypatch.setattr(engine, "_ROOM_EVERY", 1 << 16)
    with pytest.raises(engine.CaptureError) as err:
        engine.prepare(gz)
    assert str(err.value) == "not enough disk space to unpack" and leftovers(cache) == []
    monkeypatch.setattr(shutil, "disk_usage", lambda folder: disk(600 << 20))
    out, plain = engine.prepare(gz, engine="python")
    assert os.path.getsize(plain) == os.path.getsize(str(tmp_path / "office.pcap"))


def test_zeros_after_the_last_xz_stream_are_padding(tmp_path, cache):
    path = capture(tmp_path, 400)
    blob = open(path, "rb").read()
    half = len(blob) // 2
    xz = write(tmp_path, "office.pcap.xz", lzma.compress(blob[:half]) + bytes(8) + lzma.compress(blob[half:]) + bytes(12))
    out, plain = engine.prepare(xz, engine="python")
    assert not any("damaged" in w for w in engine_meta(out)["warnings"]) and open(plain, "rb").read() == blob


def test_unpack_progress_stays_within_the_file(tmp_path, cache):
    gz = write(tmp_path, "office.pcap.gz", gzip.compress(open(capture(tmp_path, 3000), "rb").read(), 9))
    seen = []
    engine.prepare(gz, lambda stage, done, total, n: stage == "unpack" and seen.append((done, total)), engine="python")
    assert seen and all(done <= total for done, total in seen) and seen[-1][0] == seen[-1][1]


def fake_core(tmp_path, body, name="trawl-core"):
    fake = tmp_path / name
    fake.write_text('#!/bin/sh\nif [ "$1" = version ]; then echo %d; exit 0; fi\n%s\n' % (engine_py.VERSION, body))
    fake.chmod(0o755)
    return str(fake)


@pytest.mark.skipif(os.name == "nt", reason="the stand-in core is a shell script")
def test_a_cancelled_core_search_stops_at_once(tmp_path, cache, monkeypatch):
    monkeypatch.setenv("TRAWL_CORE", fake_core(tmp_path, "exec sleep 30"))
    path = capture(tmp_path, 200)
    out, plain = engine.prepare(path, engine="python")
    start = time.monotonic()
    with pytest.raises(engine.Cancelled):
        engine.search(plain, out, pattern.parse("text", "google"), os.path.join(out, "s_x.u32"),
                      cancel=lambda: time.monotonic() - start > 0.2)
    assert time.monotonic() - start < 3


@pytest.mark.skipif(os.name == "nt", reason="the stand-in core is a shell script")
def test_a_core_that_dies_leaves_a_plain_search_to_python(tmp_path, cache, monkeypatch):
    path = capture(tmp_path, 500)
    out, plain = engine.prepare(path, engine="python")
    spec = pattern.parse("text", "google")
    want = os.path.join(str(tmp_path), "want.u32")
    content.search(plain, out, spec.alts, want)
    monkeypatch.setenv("TRAWL_CORE", fake_core(tmp_path, "exit 101"))
    got = os.path.join(str(tmp_path), "got.u32")
    assert engine.search(plain, out, spec, got) == "core failed, searched by the Python engine"
    assert open(got, "rb").read() == open(want, "rb").read()
    monkeypatch.setenv("TRAWL_CORE", fake_core(tmp_path, "echo ERR capture changed; exit 2", "refusing"))
    with pytest.raises(engine.CaptureError) as err:
        engine.search(plain, out, spec, got)
    assert str(err.value) == "capture changed"


@pytest.mark.skipif(os.name == "nt", reason="the stand-in core is a shell script")
def test_a_python_scan_in_place_of_the_core_is_redone_by_a_new_core(tmp_path, cache, monkeypatch):
    runs = tmp_path / "runs"
    fake = fake_core(tmp_path, "echo x >> %s; exit 101" % runs)
    monkeypatch.setenv("TRAWL_CORE", fake)
    path = capture(tmp_path, 300)
    first, _ = engine.prepare(path)
    assert engine.prepare(path)[0] == first and len(runs.read_text().split()) == 1
    st = os.stat(fake)
    os.utime(fake, ns=(st.st_atime_ns, st.st_mtime_ns + 10 ** 9))
    assert engine.prepare(path)[0] == first and len(runs.read_text().split()) == 2


@pytest.mark.skipif(engine.fcntl is None, reason="no flock")
def test_the_unpacked_copy_goes_when_trawl_ends_and_the_scan_stays(tmp_path, cache, monkeypatch):
    path = capture(tmp_path, 500)
    gz = write(tmp_path, "office.pcap.gz", gzip.compress(open(path, "rb").read(), 1))
    out, plain = engine.prepare(gz, engine="python")
    other = open(plain, "rb")
    engine.fcntl.flock(other, engine.fcntl.LOCK_SH)
    engine._let_go()
    assert os.path.isfile(plain)
    other.close()
    engine.prepare(gz, engine="python")
    engine._let_go()
    assert not os.path.exists(plain) and os.path.isfile(os.path.join(out, "done"))
    monkeypatch.setattr(engine_py, "scan", lambda *a, **k: pytest.fail("scanned again"))
    assert engine.prepare(gz, engine="python") == (out, plain)
    assert open(plain, "rb").read() == open(path, "rb").read()
    engine._held.pop(plain).close()
    engine.prune()
    assert not os.path.exists(plain) and os.path.isfile(os.path.join(out, "done"))


def _unfinished_in(cache):
    return [name for _, dirs, names in os.walk(cache) for name in dirs + names if ".tmp-" in name]


@pytest.mark.parametrize("scanned", [False, True])
def test_ending_trawl_while_it_unpacks_leaves_no_partial_copy(tmp_path, cache, monkeypatch, scanned):
    path = capture(tmp_path, 500)
    gz = write(tmp_path, "office.pcap.gz", gzip.compress(open(path, "rb").read(), 1))
    if scanned:
        engine.prepare(gz, engine="python")
        engine._let_go()
    real, started, outcome = engine._inflate, threading.Event(), []

    def slow(*args):
        for piece in real(*args):
            for at in range(0, len(piece), 1024):
                started.set()
                time.sleep(0.01)
                yield piece[at:at + 1024]

    def load():
        try:
            engine.prepare(gz, engine="python")
            outcome.append("done")
        except engine.Cancelled:
            outcome.append("cancelled")

    monkeypatch.setattr(engine, "_inflate", slow)
    monkeypatch.setattr(engine, "_ending", threading.Event())
    worker = threading.Thread(target=load, daemon=True)
    worker.start()
    assert started.wait(10)
    assert _unfinished_in(cache)
    engine._end()
    worker.join(10)
    assert outcome == ["cancelled"] and _unfinished_in(cache) == [] and not engine._unfinished


def test_only_a_cache_folder_trawl_makes_is_made_private(tmp_path, cache, monkeypatch):
    path = capture(tmp_path, 100)
    engine.prepare(path, engine="python")
    assert os.stat(cache).st_mode & 0o777 == 0o700
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    monkeypatch.setattr(engine, "CACHE", str(shared))
    engine.prepare(path, engine="python")
    engine.drop_path("x.pcap")
    assert os.stat(str(shared)).st_mode & 0o777 == 0o755


def test_the_core_is_not_looked_up_on_path(tmp_path, monkeypatch):
    fake = fake_core(tmp_path, "exit 0")
    monkeypatch.delenv("TRAWL_CORE", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert fake not in list(engine._candidates())
