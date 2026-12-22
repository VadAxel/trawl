"""Search in what the keys of a session open: the decrypted bytes of its TLS, DTLS and QUIC streams.

A process of its own reads the streams, so that a search can be ended at once and holds up nobody.  The decrypted
bytes stay in that process; what comes back are the hits, each with a few bytes around it.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pickle
import queue
import subprocess
import sys
import threading
import time
from bisect import bisect_left
from contextlib import suppress
from itertools import compress

from . import content, decode, engine_py, extract, tlsdec
from .proto import APPS
from .store import Store

LIMIT = 100_000
BEFORE, MATCH, AFTER = 16, 64, 24
MATCH_SECONDS = 30
MATCH_BYTES_A_SECOND_MORE = 1 << 22
PACKETS = 400_000
SAME_TIME = 64
OPENS = frozenset(APPS.index(name) for name in extract.STARTTLS + ("tls", "dtls", "quic") if name in APPS)
_CHILD = content._CHILD.replace('".content"', '".opened"')


class Found:
    """What a term matched in decrypted bytes.

    rows    {flow: [(frame, ts, offset, length, before, match, after, side), ...]}
    flows   the streams with a match;  whole: those read to their end, which more keys cannot change
    cut     more matches than are kept;  short: streams longer than what is read;  failed: streams that could not be read
    """

    def __init__(self, keys=(), before=None):
        self.keys = keys
        self.whole = set(before.whole) if before else set()
        self.short = before.short & self.whole if before else set()
        self.failed = set()
        self.rows = {f: rows for f, rows in before.rows.items() if f in self.whole} if before else {}
        self.flows = frozenset(before.flows & self.whole) if before else frozenset()
        self.cut = before.cut if before else False
        self.opens = set()
        self.died = False

    @property
    def warning(self):
        said = []
        if self.died:
            said.append("decrypted bytes not searched")
        if self.failed:
            said.append("decrypted streams not searched: %d" % len(self.failed))
        if self.short:
            said.append("decrypted streams of which only the first %d MB were searched: %d" % (extract.CAP >> 20, len(self.short)))
        return ", ".join(said)

    def take(self, flow, whole, short, matched, rows):
        self.opens.add(flow)
        if whole:
            self.whole.add(flow)
        if short:
            self.short.add(flow)
        if matched:
            self.flows |= {flow}
        if rows:
            self.rows[flow] = [tuple(row) for row in rows]

    def count(self):
        return sum(map(len, self.rows.values()))


NOTHING = Found()


def state(keys):
    """What tells one set of keys from the next; empty without keys."""
    if keys is None or not len(keys):
        return ()
    return id(keys), len(keys.rsa), len(keys.secrets), sum(map(len, list(keys.secrets.values())))


def candidates(store):
    """The streams that keys may open."""
    return list(compress(range(store.n), map(OPENS.__contains__, store.app)))


def listed(session, founds, flows):
    """The rows of some hit lists within some flows, as decode.hit_rows gives those of packets, with two more at the
    end: True for decrypted and the side that sent the bytes (0 client, 1 server).  The offset counts in what that
    side sent, decrypted.  By frame."""
    within = set(flows)
    st = session.store
    rows = {(flow, row) for found in founds for flow in found.flows & within for row in found.rows.get(flow, ())}
    return [[frame, ts, session.ip_text[st.a[flow]], session.ip_text[st.b[flow]], off, size, False, before, match, after, flow,
             True, side]
            for flow, (frame, ts, off, size, before, match, after, side)
            in sorted(rows, key=lambda one: (one[1][0], one[0], one[1][7], one[1][2], one[1][3]))]


class Merged:
    """Packet hits and decrypted hits as one list by frame; a slice of it makes the rows."""

    def __init__(self, packets, opened, upto):
        self.packets, self.opened = packets, opened
        self.at = [upto(row[0]) + k for k, row in enumerate(opened)]

    def __len__(self):
        return len(self.packets) + len(self.opened)

    def __getitem__(self, page):
        start, stop, _ = page.indices(len(self))
        stop = max(start, stop)
        a, b = bisect_left(self.at, start), bisect_left(self.at, stop)
        rows = [list(row) for row in self.packets[start - a:stop - b]]
        for k in range(a, b):
            rows.insert(self.at[k] - start, self.opened[k])
        return rows


def hit_rows(session, reader, rows):
    """decode.hit_rows for a page of Merged: the rows of decrypted hits are there already."""
    packets = iter(decode.hit_rows(session, reader, [row for row in rows if len(row) == 5]))
    return [next(packets) if len(row) == 5 else row for row in rows]


def _command(job):
    package = os.path.dirname(os.path.abspath(__file__))
    proc = subprocess.Popen([sys.executable, "-I", "-S", "-c", _CHILD, package, __package__], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    lines = queue.Queue()

    def relay():
        for line in proc.stdout:
            lines.put(line)
        lines.put(b"")

    thread = threading.Thread(target=relay, daemon=True)
    thread.start()
    with suppress(OSError):
        pickle.dump(job, proc.stdin)
        proc.stdin.flush()
    return proc, lines, thread


def search(session, spec, todo, found, progress, cancel):
    """Look for a pattern.Spec in the streams of ``todo`` that the keys open and put what matches into ``found``."""
    keys = tlsdec.KeyLog()
    keys.secrets = {random: dict(labels) for random, labels in list(session.keys.secrets.items())}
    keys.rsa = list(session.keys.rsa)
    keys.sessions = dict(session.keys.sessions)
    job = {"parent": os.getpid(), "folder": os.path.abspath(session.store.folder), "path": os.path.abspath(session.capture),
           "keys": keys, "spec": spec, "flows": todo, "limit": max(0, LIMIT - found.count()), "cut": found.cut}
    progress(0, len(todo))
    while not content._places.acquire(timeout=0.05):
        if cancel():
            raise engine_py.Cancelled()
    try:
        found.died = not _heard(job, found, progress, cancel)
    finally:
        content._places.release()


def _heard(job, found, progress, cancel):
    """Run the job in a process that is gone when this returns.  -> whether it came to its end"""
    proc, lines, thread = _command(job)
    until = None
    try:
        while True:
            if cancel():
                raise engine_py.Cancelled()
            if until is not None and time.monotonic() > until:
                raise content.TooSlow("took too long")
            try:
                line = lines.get(timeout=0.05)
            except queue.Empty:
                continue
            if not line:
                return False
            until = None
            word, *rest = json.loads(line)
            if word == "P":
                progress(*rest)
            elif word == "M":
                until = time.monotonic() + MATCH_SECONDS + rest[0] / MATCH_BYTES_A_SECOND_MORE
            elif word == "F":
                found.take(*rest)
            elif word == "ERR":
                found.failed.add(rest[0])
            elif word == "OK":
                found.cut = bool(rest[0])
                return True
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        thread.join()
        proc.stdout.close()
        with suppress(OSError):
            proc.stdin.close()


class _Light:
    """As much of a session as decryption asks for."""

    def __init__(self, store, keys):
        self.store, self.keys = store, keys
        self.ip_text = _Texts(store.ips)
        self.labels, self.label = ("",), bytes(store.n)

    def match(self, q, *_):
        """The flows of "ip:ADDRESS proto:tcp" or udp, oldest first."""
        s = self.store
        ip, proto = (part.split(":", 1)[1] for part in q.split())
        raw = ipaddress.ip_address(ip).packed
        hosts = {h for h, one in enumerate(s.ips) if one == raw}
        number = 17 if proto == "udp" else 6
        return sorted((i for i in range(s.n) if s.proto[i] == number and (s.a[i] in hosts or s.b[i] in hosts)), key=s.t0.__getitem__)


class _Texts:
    def __init__(self, ips):
        self.ips = ips

    def __getitem__(self, h):
        return str(ipaddress.ip_address(self.ips[h])) if self.ips[h] else ""


class _Noted:
    """A reader that keeps the time of every packet it reads."""

    def __init__(self, reader):
        self.reader, self.times = reader, []

    def read(self, off):
        self.times.append(None)
        got = self.reader.read(off)
        self.times[-1] = got[0]
        return got


class _Carriers:
    """Finds the packet of a flow that brought the bytes which arrived at some time."""

    def __init__(self, store, reader, flow, times):
        self.store, self.reader, self.flow = store, reader, flow
        self.frames = store.frames(flow, 0, PACKETS)
        self.at = {}
        self.known = {}
        for n, ts in enumerate(times):
            if ts is not None:
                self.at.setdefault(ts, []).append(n)

    def find(self, side, ts):
        """-> (frame, time); the first packet of the flow where the time is not known."""
        if (side, ts) not in self.known:
            same = self.at.get(ts, ())
            n = same[0] if len(same) == 1 else next((n for n in same[:SAME_TIME] if self._sent(side, n)), same[0] if same else -1)
            self.known[side, ts] = (self.frames[n], ts) if n >= 0 else (self.frames[0], self.store.t0[self.flow])
        return self.known[side, ts]

    def _sent(self, side, n):
        """Did the side send this packet, with something in it?"""
        s = self.store
        _, wlen, lt, data = self.reader.read(s.offsets([self.frames[n]])[0])
        try:
            hit = engine_py.Scanner(16).dissect(data, 0, len(data), lt, len(data) < wlen)
        except IndexError:
            return False
        if type(hit) is str:
            return False
        proto, _, src, _, sport, _, l4, end, tcp = hit
        ip = s.ips[s.a[self.flow]]
        client = ip + bytes(12) if len(ip) == 4 else ip
        sender = 0 if bytes(src) == client and (sport[0] << 8 | sport[1]) == s.ap[self.flow] else 1
        head = (data[l4 + 12] >> 4) << 2 if tcp and len(data) > l4 + 12 else 8
        return sender == side and end - l4 > head


def _borders(app, talk, r):
    """Per side the parts of the decrypted bytes that belong together: a match does not reach from one QUIC stream or
    DTLS record into the next, nor over missing bytes.  What was said before TLS is left to the packet search."""
    cuts = [{0, len(talk.data[0])}, {0, len(talk.data[1])}]
    if app == "quic":
        size = [0, 0]
        for conn in r.conns:
            for pair in conn.streams.values():
                for who, stream in enumerate(pair):
                    side = who ^ conn.client
                    size[side] += len(stream.data)
                    cuts[side].add(size[side])
        for side in (0, 1):
            cuts[side].update(pos for pos, _ in r.gaps[side])
    elif not talk.tcp:
        for side in (0, 1):
            cuts[side].update(talk.at[side][0])
    else:
        cuts = [{len(r.prefix[side]), len(talk.data[side])} for side in (0, 1)]
    out = []
    for side in (0, 1):
        ends = sorted(cuts[side])
        out.append(list(zip(ends, ends[1:])))
    return out


def _finders(spec):
    """-> (functions (data, lowered, start, end) -> [(start, end), ...], whether they need the lowered bytes)"""
    out = []
    lowers = False

    def plain(needle, low):
        def find(data, lowered, start, end):
            hay, spans = lowered if low else data, []
            at = hay.find(needle, start, end)
            while at >= 0:
                spans.append((at, at + len(needle)))
                at = hay.find(needle, at + len(needle), end)
            return spans
        return find

    def expression(regex):
        def find(data, _, start, end):
            part = data if end - start == len(data) else data[start:end]
            return [(start + m.start(), start + m.end()) for m in regex.finditer(part) if m.end() > m.start()]
        return find

    for pat, mask in spec.alts:
        literal = content._literal(pat, mask)
        lowers = lowers or bool(literal and literal[1])
        out.append(expression(content._regex(pat, mask)) if literal is None else plain(*literal))
    if spec.regex is not None:
        out.append(expression(spec.regex))
    return out, lowers


def _shown(raw):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in raw)


class _Search:
    def __init__(self, job, say):
        self.say = say
        self.store = Store(job["folder"])
        self.reader = decode.PacketReader(job["path"], self.store.meta)
        self.session = _Light(self.store, job["keys"])
        self.finders, self.lowers = _finders(job["spec"])
        self.timed = job["spec"].regex is not None
        self.left, self.cut = job["limit"], job["cut"]

    def flow(self, flow):
        noted = _Noted(self.reader)
        talk = extract.read(self.session, noted, flow)
        cut = talk.cut
        talk, r = extract.clear(self.session, self.reader, flow, extract.CAP, talk)
        if r is None or not r.ok:
            return
        app = "quic" if hasattr(r, "conns") else ""
        parts = _borders(app, talk, r)
        if self.timed:
            self.say("M", talk.bytes)
        spans = [(side, span, border) for side in (0, 1) for span, border in self._spans(talk.data[side], parts[side])]
        if len(spans) > self.left:
            self.cut = True
        rows = []
        if spans and self.left:
            carriers = _Carriers(self.store, self.reader, flow, noted.times)
            for side, (start, end), border in spans[:self.left]:
                rows.append(self._row(talk, side, start, end, border, carriers))
        self.left -= len(rows)
        short = cut or talk.cut
        self.say("F", flow, not r.why or short, short, bool(spans), rows)

    def _spans(self, data, parts):
        """[((start, end), the part it lies in), ...] in order, none twice."""
        lowered = data.lower() if self.lowers else data
        return [(span, part) for part in parts
                for span in sorted({span for find in self.finders for span in find(data, lowered, *part)})]

    @staticmethod
    def _row(talk, side, start, end, border, carriers):
        data = talk.data[side]
        frame, ts = carriers.find(side, talk.time(side, start))
        return [frame, ts, start, end - start, _shown(data[max(border[0], start - BEFORE):start]),
                _shown(data[start:min(end, start + MATCH)]), _shown(data[end:min(border[1], end + AFTER)]), side]


def _serve():
    """The child: the job comes pickled on stdin from the process that started it, JSON lines go to stdout."""
    job = pickle.load(sys.stdin.buffer)
    content._end_with(job["parent"])

    def say(*what):
        sys.stdout.write(json.dumps(what, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    run = _Search(job, say)
    for n, flow in enumerate(job["flows"]):
        say("P", n, len(job["flows"]))
        try:
            run.flow(flow)
        except Exception:
            say("ERR", flow)
    say("OK", run.cut)
