"""What every newer reader owes: it survives cut and damaged talks, stays quick on long ones and is run capture-wide."""

import random
import time
from types import SimpleNamespace

import pytest

from py_func import extract
from tests import test_readers_control as control
from tests import test_readers_files as files
from tests import test_readers_names as names
from tests import test_readers_rpc as rpc
from tests import test_readers_sql as sql

TALKS = {**sql.TALKS, **names.TALKS, **rpc.TALKS, **files.TALKS, **control.TALKS}


@pytest.mark.parametrize("app", sorted(TALKS))
def test_reader_is_listed_and_run_over_the_whole_capture(app):
    assert app in extract.READERS and app in extract.WIDE


@pytest.mark.parametrize("app", sorted(TALKS))
def test_reader_survives_damage(app):
    rnd = random.Random(5)
    tcp, turns = TALKS[app]
    for n in range(200):
        t = extract.Talk()
        t.tcp = tcp
        for side, body in turns:
            body = bytearray(body)
            if n % 3 == 0:
                body = body[:rnd.randrange(len(body) + 1)]
            else:
                for _ in range(rnd.randint(1, 4)):
                    body[rnd.randrange(len(body))] = rnd.choice((0, 1, 127, 128, 255))
            if body:
                t.chunks.append([side, body])
        if n % 5 == 0 and len(t.data[0]) > 2:
            t.gaps[0] = [[rnd.randrange(len(t.data[0])), 3000]]
        ctx = SimpleNamespace(server="10.0.0.9", room=1 << 20, found=[], assemble=lambda pieces: extract.assemble(pieces, 1 << 20))
        assert isinstance(extract.READERS[app](t, ctx), list)


@pytest.mark.parametrize("app", sorted(TALKS))
@pytest.mark.parametrize("filler", [b"\x00", b"\x05\x00\x00\x03\x10\x00\x00\x00", b" ", b"\xff", b"\x1b%-12345X@PJL ", b"\x03\x00\x00\x07\x02\xf0\x80"])
def test_reader_is_quick_on_long_nonsense(app, filler):
    tcp, turns = TALKS[app]
    t = extract.Talk()
    t.tcp = tcp
    body = bytearray(filler * ((2 << 20) // len(filler)))
    t.chunks = [[side, bytearray(part)] for side, part in turns] + [[0, body], [1, body]]
    ctx = SimpleNamespace(server="10.0.0.9", room=1 << 20, found=[], assemble=lambda pieces: extract.assemble(pieces, 1 << 20))
    began = time.process_time()
    extract.READERS[app](t, ctx)
    assert time.process_time() - began < 8
