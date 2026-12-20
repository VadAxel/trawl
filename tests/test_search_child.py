"""The process that runs slow regular expressions: what it may import, when it ends, how many there are."""

import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from py_func import content, engine, pattern
from py_func.engine_py import Cancelled
from py_func.search import Pending
from tests.test_search import EXPLODES, build, costly, first, port

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COSTS_TOO_MUCH = "/(?<=x)(a+)+$/"
ONLY_PYTHON_RUNS_IT = r're:"/x(a+)\1!/"'
IMPORTED_BY_THE_CHILD = ("struct", "json", "bisect", "threading", "subprocess", "contextlib", "importlib")
SERVER = """
import subprocess, sys, threading
from py_func import content, pattern
real = subprocess.Popen
def popen(*args, **kw):
    proc = real(*args, **kw)
    print(proc.pid, flush=True)
    return proc
subprocess.Popen = popen
capture, folder, out, term = sys.argv[1:]
threading.Thread(target=content.search, args=(capture, folder, [], out),
                 kwargs={"regexes": [pattern.parse("re", term).regex]}, daemon=True).start()
sys.stdin.readline()
"""


@pytest.fixture
def children(monkeypatch):
    """Every process started while the test runs."""
    started = []
    real = subprocess.Popen

    def popen(*args, **kw):
        started.append(real(*args, **kw))
        return started[-1]

    monkeypatch.setattr(subprocess, "Popen", popen)
    yield started
    for proc in started:
        if proc.poll() is None:
            proc.kill()


def soon(true, within):
    until = time.monotonic() + within
    while not true() and time.monotonic() < until:
        time.sleep(0.02)
    return true()


def running(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def answer(s, q):
    until = time.monotonic() + 20
    while True:
        try:
            return [port(s, i) for i in s.match(q)]
        except Pending:
            assert time.monotonic() < until


def test_the_child_imports_nothing_from_where_trawl_was_started(tmp_path, monkeypatch):
    s = build(tmp_path, "costly", costly)
    planted = tmp_path / "planted"
    planted.mkdir()
    for name in IMPORTED_BY_THE_CHILD:
        (planted / (name + ".py")).write_text("open(__file__ + '.ran', 'w').close()\nraise ImportError(__name__)\n")
    monkeypatch.chdir(planted)
    monkeypatch.setenv("PYTHONPATH", str(planted))
    monkeypatch.setenv("PYTHONHOME", str(planted))
    assert answer(s, ONLY_PYTHON_RUNS_IT) == [80]
    assert sorted(os.listdir(planted)) == sorted(name + ".py" for name in IMPORTED_BY_THE_CHILD)


@pytest.mark.skipif(os.name != "posix", reason="signals")
@pytest.mark.parametrize("end", ("exit", "terminate", "kill"))
def test_no_child_outlives_its_server(tmp_path, end):
    s = build(tmp_path, "costly", costly)
    server = subprocess.Popen([sys.executable, "-c", SERVER, s.capture, s.store.folder, str(tmp_path / "out.u32"),
                               COSTS_TOO_MUCH], cwd=REPO, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    child = int(server.stdout.readline())
    try:
        time.sleep(0.5)
        assert running(child) and server.poll() is None
        if end == "exit":
            server.stdin.close()
        else:
            getattr(server, end)()
        server.wait(5)
        assert soon(lambda: not running(child), 1)
    finally:
        server.kill()
        server.stdout.close()
        if running(child):
            os.kill(child, signal.SIGKILL)


def test_two_children_at_a_time(tmp_path, children):
    s = build(tmp_path, "costly", costly)
    stop = [threading.Event() for _ in range(3)]
    stopped = []

    def search(k):
        try:
            content.search(s.capture, s.store.folder, [], str(tmp_path / ("%d.u32" % k)), cancel=stop[k].is_set,
                           regexes=[pattern.parse("re", COSTS_TOO_MUCH).regex])
        except Cancelled:
            stopped.append(k)

    asked = [threading.Thread(target=search, args=(k,), daemon=True) for k in range(3)]
    for thread in asked:
        thread.start()
    time.sleep(0.6)
    assert [proc.poll() for proc in children] == [None, None]
    stop[0].set()
    assert soon(lambda: len(children) == 3, 2)
    assert sum(proc.poll() is None for proc in children) == 2
    for event in stop:
        event.set()
    for thread in asked:
        thread.join(5)
    assert sorted(stopped) == [0, 1, 2] and all(proc.poll() is not None for proc in children)


def test_a_new_search_replaces_the_running_one_and_stop_ends_it(tmp_path, children):
    s = build(tmp_path, "costly", costly)
    for term in (EXPLODES, EXPLODES.replace("a+", "a+a*")):
        with pytest.raises(Pending):
            s.match(term)
    assert len(children) == 2 and children[0].poll() is not None and children[1].poll() is None
    assert len(s.searcher.jobs) == 1
    s.searcher.stop()
    assert soon(lambda: children[1].poll() is not None, 0.5)


def test_what_the_engine_warns_of_stays_with_the_hits(tmp_path, monkeypatch):
    fine = build(tmp_path, "fine", first)
    assert answer(fine, "find:example") and fine.searcher.hits(fine.content_specs("find:example")[0]).warning == ""
    real = engine.search

    def warned(*args, **kw):
        real(*args, **kw)
        return "core failed, searched by the Python engine"

    monkeypatch.setattr(engine, "search", warned)
    s = build(tmp_path, "warned", first)
    assert answer(s, "find:example") == answer(fine, "find:example")
    assert s.searcher.hits(s.content_specs("find:example")[0]).warning == "core failed, searched by the Python engine"
