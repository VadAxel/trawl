"""Second passes over a scanned capture: pattern search, and the digest two captures are compared by.

Both read every packet in file order through the index the scan wrote (pkt_off.u64, pkt_flow.u32).
core/src/content.rs mirrors this file; tests/test_engines.py checks that both write the same bytes.

search   patterns are (bytes, mask) pairs: byte i matches when ``data[i] & mask[i] == pat[i]``.
         A match lies inside one packet, or runs over the fragments of an IP datagram, or over the payloads
         that follow each other in the sequence numbers of one direction of a TCP flow.
         Output: u32 triples (frame, offset, index << 16 | length), sorted.  They name the packet a match
         starts in; when it goes on in others, length is what the first one holds of it, with 0x8000 set.
         Segments captured early wait for the ones before them (HOLD of them a direction); past a lost one
         nothing is joined, and bytes that were there already are passed over.
         Across packets an expression looks back RX_REACH bytes, starts at most one match for each border, and
         not inside a match it has already; its matches wholly inside one that goes on are left out.
         ^ is the start of a packet and $ the end of one.
         Past the limit of hits only flows are noted: the file ends with one triple (0xFFFFFFFF, flow, 0)
         for every flow that has a hit but none among the stored ones.

digest   for every packet (or IP datagram put together from its fragments) with a TCP or UDP payload, 64-bit keys (first 8 bytes of MD5) of
           payload  the payload (its length and first 4096 bytes), 24 bytes or longer
           prefix   its first 16 bytes
           head     the first 32 bytes each direction of a flow sends
           string   every run of 8 or more printable characters (first 64 of them)
           shape    the sizes and directions of the first 8 payloads of a flow, e.g. "+517 -1380 -1380 +126"
         Bytes that are one value repeated (padding, zero fill) say nothing and are left out of the first four.
         Output per kind: d_<kind>.u64, four values per key, sorted by key: key, count, example frame
         (shape: flow), offset << 32 | length.  d_flow.u64 has the shape key of every flow (0: none),
         d_shape.txt the shapes as text, d_meta.json which kinds ran into the limit.
         d_sim.u8 has the similarity signature of every flow (simsig.py), 32 bytes each, zeros for none: made
         of the first 128 payload bytes its client and its server sent, in the order the packets lie in the
         capture.  A flow without addresses (the one over the flow limit) has no client: all of it is the other's.
"""

from __future__ import annotations

import bisect
import hashlib
import itertools
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time
from array import array
from collections import deque
from contextlib import suppress

from . import engine_py, rxprog, simsig
from .engine_py import Cancelled

CHUNK = 1 << 22
MAX_FRAME = 1 << 18
MAX_HITS = 2_000_000
MAX_PATTERN = 256
BEYOND = 0xFFFFFFFF
RX_SECONDS = 30
RX_PACKETS_A_SECOND_MORE = 20_000
CHILDREN = 2
SEAMS = 1 << 18
RX_REACH = 1024
HOLD = 32
HOLD_BYTES = 1 << 18
HELD_BYTES = 1 << 26
FAR = 1 << 24
DATAGRAMS = 1024
DATAGRAM_BYTES = 1 << 24
FRAGMENTS = 512
DISTINCT = 1 << 20
SIMS = 1 << 17
KINDS = ("payload", "prefix", "head", "string", "shape")
DIGEST_VERSION = 3
SEARCH_VERSION = 2
_STRINGS = re.compile(rb"[\x20-\x7e]{8,}")


def _array(path, code):
    arr = array(code)
    with open(path, "rb") as fh:
        arr.frombytes(fh.read())
    if sys.byteorder == "big":
        arr.byteswap()
    return arr


def _dump(path, arr):
    if sys.byteorder == "big":
        arr = array(arr.typecode, arr)
        arr.byteswap()
    with open(path, "wb") as fh:
        arr.tofile(fh)


def frames(path, folder, meta):
    """Every indexed packet in file order -> (frame, linktype, data, wire length)."""
    offs = _array(os.path.join(folder, "pkt_off.u64"), "Q")
    pcapng = meta["format"] == "pcapng"
    if pcapng:
        sec_off = [s[0] for s in meta["sections"]]
        sec_end = [s[1] for s in meta["sections"]]
        sec_if = [[] for _ in meta["sections"]]
        for sec, lt, _, _ in meta["ifaces"]:
            sec_if[sec].append(lt)
    else:
        unpack = struct.Struct(meta["endian"] + "IIII").unpack_from
        hdr = meta["hdr"]
        lt0 = meta["linktypes"][0]
    with open(path, "rb") as f:
        base = 0
        buf = b""

        def at(off, n):
            """Position in buf of file offset ``off`` with n bytes behind it (fewer at the end of the file)."""
            nonlocal base, buf
            p = off - base
            if p < 0 or p + n > len(buf):
                f.seek(off)
                buf = f.read(max(CHUNK, n))
                base = off
                p = 0
            return p

        for n, off in enumerate(offs):
            if not pcapng:
                p = at(off, 16)
                if len(buf) - p < 16:
                    yield n, lt0, b"", 0
                    continue
                _, _, incl, wlen = unpack(buf, p)
                take = min(incl, MAX_FRAME)
                p = at(off, hdr + take)
                yield n, lt0, buf[p + hdr:p + hdr + take], max(wlen, incl)
                continue
            p = at(off, 28)
            if len(buf) - p < 28:
                yield n, 0, b"", 0
                continue
            sec = max(0, bisect.bisect_right(sec_off, off) - 1)
            e = sec_end[sec]
            ifs = sec_if[sec]
            btype, blen, a, _, _, cap, wl = struct.unpack_from(e + "IIIIIII", buf, p)
            if btype == 3:
                take = max(0, min(a, blen - 16, MAX_FRAME))
                p = at(off, 12 + take)
                yield n, ifs[0] if ifs else 0, buf[p + 12:p + 12 + take], a
                continue
            if btype != 6:
                a, _, _, _, cap, wl = struct.unpack_from(e + "HHIIII", buf, p + 8)
            take = max(0, min(cap, blen - 32, MAX_FRAME))
            p = at(off, 28 + take)
            yield n, ifs[a] if a < len(ifs) else 0, buf[p + 28:p + 28 + take], max(wl, cap)


def _regex(pat, mask):
    """The pattern as a regular expression, so that Python searches at C speed."""
    parts = []
    for b, m in zip(pat, mask):
        if m == 0xFF:
            parts.append(re.escape(bytes((b,))))
        elif m == 0:
            parts.append(b".")
        else:
            parts.append(b"[" + b"".join(b"\\x%02x" % v for v in range(256) if v & m == b) + b"]")
    return re.compile(b"".join(parts), re.DOTALL)


def _literal(pat, mask):
    """What bytes.find can look for in place of the pattern -> (bytes, in the packet with its letters lowered);
    None when the mask leaves open more than the case of letters."""
    if mask.count(0xFF) == len(mask):
        return pat, False
    if all(m == 0xDF and 65 <= b <= 90 or m == 0xFF and not (65 <= b <= 90 or 97 <= b <= 122) for b, m in zip(pat, mask)):
        return pat.lower(), True
    return None


class TooSlow(ValueError):
    pass


_places = threading.BoundedSemaphore(CHILDREN)


def search(path, folder, patterns, out, progress=None, cancel=None, limit=MAX_HITS, regexes=()):
    """Find ``patterns`` [(bytes, mask), ...] and write the hits to ``out``.  -> (hits, cut short)

    ``regexes`` are compiled expressions (searched by Python only); their index follows the patterns'.
    With them the search runs in a process of its own, ended on ``cancel`` or when its time is up (TooSlow).
    """
    if regexes:
        return _apart(path, folder, patterns, out, progress, cancel, limit, regexes)
    return _search(path, folder, patterns, out, progress, cancel, limit, ())


def _apart(path, folder, patterns, out, progress, cancel, limit, regexes):
    """search() in a child process that can be ended whatever an expression costs; CHILDREN of them at a time."""
    folder = os.path.abspath(folder)
    seconds = RX_SECONDS + os.path.getsize(os.path.join(folder, "pkt_flow.u32")) / 4 / RX_PACKETS_A_SECOND_MORE
    job = {"path": os.path.abspath(path), "folder": folder, "out": os.path.abspath(out), "limit": limit,
           "seconds": seconds, "parent": os.getpid(), "regexes": [[r.pattern.hex(), r.flags] for r in regexes],
           "patterns": [[bytes(p).hex(), bytes(m).hex()] for p, m in patterns]}
    while not _places.acquire(timeout=0.05):
        if cancel is not None and cancel():
            raise Cancelled()
    try:
        said, ended = _child(job, seconds, progress, cancel)
    finally:
        _places.release()
    if "OK" not in said:
        raise TooSlow("took too long") if ended < 0 else ValueError(said.get("ERR") or "search failed")
    hits, cut = said["OK"].split()
    return int(hits), cut == "1"


def _child(job, seconds, progress, cancel):
    """Run the job in a process that is gone when this returns.  -> (what it said, how it ended)"""
    package = os.path.dirname(os.path.abspath(__file__))
    proc = subprocess.Popen([sys.executable, "-I", "-S", "-c", _CHILD, package, __package__], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    said = {}
    relay = threading.Thread(target=_relay, args=(proc.stdout, progress, said), daemon=True)
    relay.start()
    until = time.monotonic() + seconds
    try:
        with suppress(OSError):
            proc.stdin.write(json.dumps(job) + "\n")
            proc.stdin.flush()
        while True:
            try:
                proc.wait(0.05)
                break
            except subprocess.TimeoutExpired:
                pass
            if cancel is not None and cancel():
                raise Cancelled()
            if time.monotonic() > until:
                raise TooSlow("took too long")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        relay.join()
        proc.stdout.close()
        with suppress(OSError):
            proc.stdin.close()
    return said, proc.returncode


_CHILD = """
import sys
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
folder, name = sys.argv[1:]
package = spec_from_file_location(name, folder + "/__init__.py", submodule_search_locations=[folder])
sys.modules[name] = module_from_spec(package)
package.loader.exec_module(sys.modules[name])
import_module(name + ".content")._serve()
"""


def _relay(lines, progress, said):
    """What the child says: P lines go to ``progress``, the last OK or ERR line is kept."""
    for line in lines:
        word, _, rest = line.strip().partition(" ")
        if word == "P" and progress is not None:
            progress(*[int(x) for x in rest.split()])
        elif word in ("OK", "ERR"):
            said[word] = rest


def _end_with(parent):
    """The child leaves within a second of its parent, also in the middle of one costly match."""
    def look(*_):
        if os.getppid() != parent:
            os._exit(1)

    if hasattr(signal, "setitimer"):
        signal.signal(signal.SIGPROF, look)
        signal.setitimer(signal.ITIMER_PROF, 0.2, 0.2)
    else:
        threading.Thread(target=lambda: sys.stdin.read() or os._exit(1), daemon=True).start()


def _serve():
    """The child of _apart: the job comes as a line on stdin, progress and the outcome go to stdout."""
    job = json.loads(sys.stdin.readline())
    _end_with(job["parent"])
    if hasattr(signal, "alarm"):
        signal.alarm(int(job["seconds"]) + 2)

    def say(word, *numbers):
        sys.stdout.write("%s %s\n" % (word, " ".join(str(int(v)) for v in numbers)))
        sys.stdout.flush()

    try:
        hits, cut = _search(job["path"], job["folder"], [(bytes.fromhex(p), bytes.fromhex(m)) for p, m in job["patterns"]],
                            job["out"], lambda *numbers: say("P", *numbers), None, job["limit"],
                            [re.compile(bytes.fromhex(p), flags) for p, flags in job["regexes"]])
    except (OSError, ValueError, KeyError, re.error) as exc:
        sys.stdout.write("ERR %s\n" % (str(exc) or "search failed").splitlines()[0])
        raise SystemExit(1)
    say("OK", hits, cut)


class _Piece:
    """The payload of one packet: ``data`` lies at ``off`` in ``frame``, after the byte ``before``.

    ``mark``: where the TCP payload starts in it.  ``spans``: what each crossing expression matched in the packet.
    """

    __slots__ = ("frame", "off", "data", "before", "mark", "spans")

    def __init__(self, frame, packet, start, end, mark, matched):
        self.frame, self.off, self.data = frame, start, packet[start:end]
        self.before = packet[start - 1]
        self.mark = mark
        near = end - RX_REACH
        self.spans = [[(a - start, b - start) for a, b in spans if b > near] for spans in matched]


class _Run:
    """The end of a stretch of bytes without a gap: ``tail`` after the byte ``before``, and the packets it lies in."""

    __slots__ = ("tail", "before", "places", "inside")

    def __init__(self, expressions):
        self.inside = [[] for _ in range(expressions)]
        self.clear()

    def clear(self):
        self.tail = b""
        self.before = 0
        self.places = []
        for spans in self.inside:
            del spans[:]


class _Side:
    """One direction of a TCP flow: ``next`` is the sequence number it goes on at, None until that is known."""

    __slots__ = ("next", "run", "held", "bytes")

    def __init__(self, run):
        self.next, self.run, self.held, self.bytes = None, run, [], 0


class _Segment:
    """``wire`` bytes from ``seq`` on, in parts of pieces [(piece, from, to), ...]; ``torn``: not all were captured."""

    __slots__ = ("seq", "wire", "torn", "parts", "bytes")

    def __init__(self, seq, wire, torn, parts):
        self.seq, self.wire, self.torn, self.parts = seq, wire, torn, parts
        self.bytes = sum(len(piece.data) for piece, _, _ in parts)


def _ahead(a, b):
    """How far sequence number a is after b, negative when before."""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


class _Borders:
    """Finds what runs over the borders of packets: ``found`` [(frame, offset, what), ...], and ``covered``
    [(frame, index, from, to), ...], where shorter matches of an expression say nothing new."""

    def __init__(self, masked, expressions, limit):
        self.masked = [(idx, r, size) for idx, r, size in masked if size > 1]
        self.expressions = [(idx, r, reach) for idx, r, reach in expressions if reach]
        self.keep = max([size - 1 for _, _, size in self.masked] + [reach for _, _, reach in self.expressions] + [0])
        self.limit = limit
        self.sides = {}
        self.waiting = deque()
        self.bytes = 0
        self.found = []
        self.covered = []

    def run(self):
        return _Run(len(self.expressions))

    def extend(self, run, piece, start, over, end):
        """Go on with piece.data[start:end], whose first ``over`` bytes were there already."""
        at = start + over
        data = piece.data[at:end]
        if not data:
            return
        had = len(run.tail)
        before = piece.data[at - 1] if at else piece.before
        if had:
            self._across(run, piece, at, data, over)
            if self.expressions and at and at != piece.mark and before != run.tail[-1]:
                for spans in run.inside:
                    spans.append((had - 1, had + 1))
        else:
            run.before = before
        for spans, more in zip(run.inside, piece.spans):
            spans.extend((max(a, at - 1) - at + had, b - at + had) for a, b in more if b > at)
        self._keep(run, piece.frame, piece.off + at, data)

    def _keep(self, run, frame, off, data):
        tail, size = run.tail + data, len(data)
        drop = len(tail) - self.keep
        if drop <= 0:
            run.tail = tail
            run.places.append((frame, off, size))
            return
        run.tail, run.before = tail[drop:], tail[drop - 1]
        for k, spans in enumerate(run.inside):
            if spans:
                run.inside[k] = [(a - drop, b - drop) for a, b in spans if b > drop]
        if size >= self.keep:
            run.places = [(frame, off + size - self.keep, self.keep)]
            return
        places = run.places
        gone = 0
        while drop >= places[gone][2]:
            drop -= places[gone][2]
            gone += 1
        first, begin, held = places[gone]
        places[:gone + 1] = [(first, begin + drop, held - drop)]
        places.append((frame, off, size))

    def _across(self, run, piece, at, data, over):
        tail, had = run.tail, len(run.tail)
        for idx, r, size in self.masked:
            back = min(had, size - 1)
            if back <= over:
                continue
            m = r.search(tail[had - back:] + data[:size - 1])
            if m is not None and m.start() < back - over:
                self._report(run, idx, had - back + m.start())
        if not self.expressions:
            return
        joined = bytes((run.before,)) + tail + data
        stop = had + 1 - over
        for (idx, r, reach), inside in zip(self.expressions, run.inside):
            q = max(0, had - reach) + 1
            while q < stop:
                m = r.search(joined, q)
                if m is None or m.start() >= stop:
                    break
                start, end = m.start() - 1, m.end() - 1
                known = max((b for a, b in inside if a < start < b), default=0)
                if known:
                    q = known + 1
                elif end > had:
                    frame, off, left = self._report(run, idx, start)
                    self.covered.append((frame, idx, off, off + left))
                    self.covered.append((piece.frame, idx, piece.off + at, piece.off + at + end - had))
                    inside.append((start, end))
                    break
                else:
                    q = start + 2

    def _report(self, run, idx, pos):
        for frame, off, size in run.places:
            if pos < size:
                break
            pos -= size
        self.found.append((frame, off + pos, (idx << 16) | 0x8000 | min(size - pos, 0x7FFF)))
        return frame, off + pos, size - pos

    def _side(self, key):
        side = self.sides.get(key)
        if side is None:
            if len(self.sides) >= self.limit:
                self.finish()
            side = self.sides[key] = _Side(self.run())
        return side

    def opened(self, key, seq):
        """A SYN says where this direction starts."""
        side = self._side(key)
        if side.next is None:
            if not side.held or 0 <= _ahead(side.held[0].seq, seq) <= FAR:
                side.next = seq
                self._drain(side)
        elif abs(_ahead(seq, side.next)) > FAR:
            self._flush(side)
            side.run.clear()
            side.next = seq

    def segment(self, key, seg):
        side = self._side(key)
        if side.next is None:
            if not side.held:
                self._hold(side, 0, seg)
                self.waiting.append(side)
                self._relieve(side)
                return
            first = side.held[0]
            ahead = _ahead(seg.seq, first.seq)
            if ahead == 0 and seg.wire <= first.wire:
                return
            side.next = seg.seq if -FAR <= ahead < 0 else first.seq
            self._drain(side)
        ahead = _ahead(seg.seq, side.next)
        if abs(ahead) > FAR:
            self._flush(side)
            side.run.clear()
            side.next = seg.seq
            ahead = 0
        if ahead <= 0:
            self._take(side, seg, -ahead)
            self._drain(side)
            return
        held = side.held
        if any(h.seq == seg.seq and h.wire >= seg.wire for h in held):
            return
        at = len(held)
        while at and _ahead(held[at - 1].seq, side.next) > ahead:
            at -= 1
        self._hold(side, at, seg)
        while len(held) > HOLD or side.bytes > HOLD_BYTES:
            self._skip(side)
        self._relieve(side)

    def _hold(self, side, at, seg):
        side.held.insert(at, seg)
        side.bytes += seg.bytes
        self.bytes += seg.bytes

    def _take(self, side, seg, over):
        """The segment goes on the stream; its first ``over`` bytes were there."""
        if over >= seg.wire:
            return
        for piece, start, end in seg.parts:
            if over >= end - start:
                over -= end - start
                continue
            self.extend(side.run, piece, start, over, end)
            over = 0
        side.next = (seg.seq + seg.wire) & 0xFFFFFFFF
        if seg.torn:
            side.run.clear()

    def _drain(self, side):
        while side.held:
            seg = side.held[0]
            ahead = _ahead(seg.seq, side.next)
            if ahead > 0:
                return
            del side.held[0]
            side.bytes -= seg.bytes
            self.bytes -= seg.bytes
            self._take(side, seg, -ahead)

    def _skip(self, side):
        """What is missing does not come any more: go on at the first held segment."""
        side.run.clear()
        side.next = side.held[0].seq
        self._drain(side)

    def _flush(self, side):
        while side.held:
            self._skip(side)

    def _relieve(self, side):
        while self.bytes > HELD_BYTES and self.waiting:
            other = self.waiting.popleft()
            if other.next is None:
                self._skip(other)
        if self.bytes > HELD_BYTES:
            self._flush(side)

    def finish(self):
        for side in self.sides.values():
            self._flush(side)
        self.sides.clear()
        self.waiting.clear()

    def datagram(self, gram, whole, flow_of):
        """Fragments that are next to each other are one stretch; a whole datagram may be a TCP segment."""
        run, pos = self.run(), 0
        for start, piece in gram.pieces:
            if start > pos:
                run.clear()
                pos = start
            over = pos - start
            if over < len(piece.data):
                self.extend(run, piece, 0, over, len(piece.data))
                pos = start + len(piece.data)
        if not whole:
            return
        packet, parts = gram.packet()
        sc = engine_py.Scanner(16)
        hit = sc.dissect(packet, 0, len(packet), gram.linktype, True)
        if type(hit) is str or not hit[8] or sc.x is not None and sc.x[6] is not None:
            return
        head = len(gram.head)
        got = _tcp_payload(packet, hit)
        if got is None or got[0] < head:
            return
        pay, pend, seq, syn = got
        key = _direction(hit, flow_of[parts[0][1].frame])
        if syn:
            self.opened(key, seq)
        if pay < pend:
            cut = [(piece, max(over, over + pay - head - pos), min(len(piece.data), over + pend - head - pos))
                   for pos, piece, over in parts]
            self.segment(key, _Segment(seq, pend - pay, pend < len(packet), [c for c in cut if c[1] < c[2]]))


def _direction(hit, flow):
    return (flow << 1) | (0 if hit[2] + hit[4] <= hit[3] + hit[5] else 1)


def _tcp_payload(data, hit):
    """-> (first byte, end, its sequence number, it opens the connection), or None when there is nothing to it"""
    l4, pend = hit[6], hit[7]
    pay = l4 + ((data[l4 + 12] >> 4) << 2)
    syn = data[l4 + 13] >> 1 & 1
    if pay < l4 + 20 or pay > pend or pay == pend and not syn:
        return None
    return pay, pend, (int.from_bytes(data[l4 + 4:l4 + 8], "big") + syn) & 0xFFFFFFFF, syn


class _Fragment:
    """Where a fragment lies in its packet: the header fields to clear, the payload, its place in the datagram."""

    __slots__ = ("clear", "start", "end", "at", "more", "beyond")

    def __init__(self, clear, start, end, wire_end, at, more):
        self.clear, self.start, self.end, self.at, self.more = clear, start, end, at, more
        self.beyond = max(0, wire_end - end)


def _fragment(data, key):
    """The fragment that ``key`` (Scanner.x[6]) names in a packet -> _Fragment or None"""
    size = len(data)
    addresses = key[1:9] if key[0] == 4 else key[1:33]
    at = data.find(addresses)
    while at >= 0:
        got = _fragment_v4(data, at - 12, key, size) if key[0] == 4 else _fragment_v6(data, at - 8, key, size)
        if got is not None:
            return got if got.start < got.end else None
        at = data.find(addresses, at + 1)
    return None


def _fragment_v4(data, p, key, size):
    if p < 0 or data[p] >> 4 != 4 or data[p] & 15 < 5 or data[p + 9] != key[9] or data[p + 4:p + 6] != key[10:12]:
        return None
    place = (data[p + 6] << 8) | data[p + 7]
    if not place & 0x3FFF:
        return None
    ihl = (data[p] & 15) << 2
    total = (data[p + 2] << 8) | data[p + 3]
    wire_end = p + total if total >= ihl else size
    return _Fragment((p + 2, p + 6), p + ihl, min(size, wire_end), wire_end, (place & 0x1FFF) << 3, place & 0x2000)


def _fragment_v6(data, p, key, size):
    if p < 0 or data[p] >> 4 != 6:
        return None
    length = (data[p + 4] << 8) | data[p + 5]
    wire_end = p + 40 + length if length else size
    proto, q = data[p + 6], p + 40
    for _ in range(12):
        if size - q < 8:
            return None
        if proto == 44:
            place = (data[q + 2] << 8) | data[q + 3]
            if place & 0xFFF9 and data[q] == key[33] and data[q + 4:q + 8] == key[34:38]:
                return _Fragment((p + 4, q + 2), q + 8, min(size, wire_end), wire_end, place & 0xFFF8, place & 1)
            proto, q = data[q], q + 8
        elif proto in (0, 43, 60, 135, 139, 140):
            proto, q = data[q], q + ((data[q + 1] + 1) << 3)
        elif proto == 51:
            proto, q = data[q], q + ((data[q + 1] + 2) << 2)
        else:
            return None
    return None


class _Datagram:
    __slots__ = ("linktype", "head", "pieces", "total", "bytes")

    def __init__(self):
        self.linktype, self.head, self.pieces, self.total, self.bytes = 0, None, [], None, 0

    def is_whole(self):
        if self.head is None or self.total is None or self.bytes < self.total:
            return False
        pos = 0
        for start, piece in self.pieces:
            if start > pos:
                break
            pos = max(pos, start + len(piece.data))
        return pos >= self.total

    def packet(self):
        """The datagram as one packet, as far as it goes without a gap -> (bytes, [(place, piece, bytes there already)])"""
        out, parts, pos = bytearray(self.head), [], 0
        for start, piece in self.pieces:
            if start > pos:
                break
            over = pos - start
            if over < len(piece.data):
                parts.append((pos, piece, over))
                out += piece.data[over:]
                pos = start + len(piece.data)
        return bytes(out), parts


class _Datagrams:
    """IP datagrams whose fragments are being gathered, the oldest first."""

    def __init__(self):
        self.open = {}
        self.bytes = 0

    def add(self, key, linktype, packet, frag, piece):
        """-> [(datagram, all of it is there), ...] that nothing more is waited for"""
        gram = self.open.get(key)
        if gram is None:
            gram = self.open[key] = _Datagram()
        size = len(piece.data)
        if any(start == frag.at and len(other.data) == size for start, other in gram.pieces):
            return []
        if not frag.at and gram.head is None:
            head = bytearray(packet[:frag.start])
            for at in frag.clear:
                head[at:at + 2] = b"\0\0"
            gram.head, gram.linktype = bytes(head), linktype
        if not frag.more:
            gram.total = frag.at + size + frag.beyond
        gram.pieces.insert(bisect.bisect_right([start for start, _ in gram.pieces], frag.at), (frag.at, piece))
        gram.bytes += size
        self.bytes += size
        if gram.is_whole():
            return [(self._close(key), True)]
        out = []
        if len(gram.pieces) >= FRAGMENTS:
            out.append((self._close(key), False))
        while len(self.open) > DATAGRAMS or self.bytes > DATAGRAM_BYTES:
            out.append((self._close(next(iter(self.open))), False))
        return out

    def _close(self, key):
        gram = self.open.pop(key)
        self.bytes -= gram.bytes
        return gram

    def rest(self):
        return [(self._close(key), False) for key in list(self.open)]


def _widest(regex):
    """The bytes a match of the expression can have at most."""
    try:
        return rxprog.widest(regex)
    except (RecursionError, ValueError, TypeError, re.error):
        return RX_REACH + 1


def _uncovered(keys, covered):
    """Without the matches of an expression that lie wholly inside one of its matches that goes on."""
    if not covered:
        return keys
    wide = {}
    for frame, idx, start, end in set(covered):
        wide.setdefault((frame, idx), []).append((start, end))
    out = []
    for key in keys:
        what = key & 0xFFFFFFFF
        if not what & 0x8000:
            off = key >> 32 & 0xFFFFFFFF
            end = off + (what & 0x7FFF)
            if any(a <= off and end <= b for a, b in wide.get((key >> 64, what >> 16), ())):
                continue
        out.append(key)
    return out


def _search(path, folder, patterns, out, progress, cancel, limit, regexes):
    with open(os.path.join(folder, "meta.json"), "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    flow_of = _array(os.path.join(folder, "pkt_flow.u32"), "I")
    total = len(flow_of)
    beyond = bytearray(meta["flows"])
    rx = [_regex(bytes(p), bytes(m)) for p, m in patterns]
    lens = [len(p) for p, _ in patterns]
    if not all(1 <= n <= MAX_PATTERN for n in lens):
        raise ValueError("pattern length")
    literal = [_literal(bytes(p), bytes(m)) for p, m in patterns]
    needles = [(idx, lens[idx]) + one for idx, one in enumerate(literal) if one is not None]
    lowered = any(low for _, _, _, low in needles)
    extra = [(idx, r, lens[idx]) for idx, r in enumerate(rx) if literal[idx] is None]
    borders = _Borders([(idx, r, lens[idx]) for idx, r in enumerate(rx)],
                       [(len(rx) + i, r, min(RX_REACH, max(0, _widest(r) - 1))) for i, r in enumerate(regexes)],
                       SEAMS >> 2 if regexes else SEAMS)
    matched = [[] for _ in borders.expressions]
    note = {idx: matched[k] for k, (idx, _, _) in enumerate(borders.expressions)}
    whole = [(len(rx) + i, r, note.get(len(rx) + i)) for i, r in enumerate(regexes)]
    sc = engine_py.Scanner(16)
    grams = _Datagrams()
    rec = array("I")
    covered = []
    cut = False

    def settle(kept):
        """Take over what was found across borders; past the limit only the flows of what came after ``kept``."""
        nonlocal cut
        for hit in borders.found:
            rec.extend(hit)
        if not cut:
            covered.extend(borders.covered)
            if len(rec) >= 3 * limit:
                cut = True
                for i in range(0, len(rec), 3):
                    beyond[flow_of[rec[i]]] = 1
        elif len(rec) > kept:
            for i in range(kept, len(rec), 3):
                flow = flow_of[rec[i]]
                beyond[flow] = beyond[flow] or 2
            del rec[kept:]
        del borders.found[:], borders.covered[:]

    for n, lt, data, wlen in frames(path, folder, meta):
        if not n & 0x3FFF:
            if cancel is not None and cancel():
                raise Cancelled()
            if progress is not None:
                progress(n, total, len(rec) // 3)
        if cut and beyond[flow_of[n]]:
            continue
        kept = len(rec)
        low = data.lower() if lowered else data
        for idx, size, needle, in_low in needles:
            hay = low if in_low else data
            at = hay.find(needle)
            while at >= 0:
                rec.extend((n, at, (idx << 16) | size))
                at = hay.find(needle, at + size)
        for idx, r, size in extra:
            for m in r.finditer(data):
                rec.extend((n, m.start(), (idx << 16) | size))
        for idx, r, spans in whole:
            if spans is not None:
                del spans[:]
            for m in r.finditer(data):
                start, end = m.span()
                if end > start:
                    rec.extend((n, start, (idx << 16) | min(end - start, 0x7FFF)))
                    if spans is not None:
                        spans.append((start, end))
        if borders.keep:
            sc.beyond = 0
            hit = sc.dissect(data, 0, len(data), lt, len(data) < wlen)
            x, sc.x = sc.x, None
            if type(hit) is str:
                pass
            elif x is not None and x[6] is not None:
                frag = _fragment(data, x[6])
                if frag is not None:
                    got = _tcp_payload(data, hit) if hit[8] else None
                    mark = got[0] - frag.start if got is not None and frag.start <= got[0] else -1
                    piece = _Piece(n, data, frag.start, frag.end, mark, matched)
                    for gram, all_there in grams.add(x[6], lt, data, frag, piece):
                        borders.datagram(gram, all_there, flow_of)
            elif hit[8]:
                got = _tcp_payload(data, hit)
                if got is not None:
                    pay, pend, seq, syn = got
                    key = _direction(hit, flow_of[n])
                    if syn:
                        borders.opened(key, seq)
                    if pay < pend:
                        lost = sc.beyond if pend == len(data) else 0
                        piece = _Piece(n, data, pay, pend, 0, matched)
                        borders.segment(key, _Segment(seq, pend - pay + lost, lost > 0, [(piece, 0, pend - pay)]))
        settle(kept)
    kept = len(rec)
    for gram, _ in grams.rest():
        borders.datagram(gram, False, flow_of)
    borders.finish()
    if borders.found:
        settle(kept)
    keys = sorted({(rec[i] << 64) | (rec[i + 1] << 32) | rec[i + 2] for i in range(0, len(rec), 3)})
    keys = _uncovered(keys, covered)
    flat = array("I")
    for k in keys:
        flat.extend((k >> 64, (k >> 32) & 0xFFFFFFFF, k & 0xFFFFFFFF))
    for f in range(len(beyond) if cut else 0):
        if beyond[f] == 2:
            flat.extend((BEYOND, f, 0))
    _dump(out, flat)
    if progress is not None:
        progress(total, total, len(keys))
    return len(keys), cut


def _h8(data):
    return int.from_bytes(hashlib.md5(data).digest()[:8], "little") or 1


def digest(path, folder, progress=None, cancel=None):
    """Write the d_* files of ``folder`` (see the module text)."""
    with open(os.path.join(folder, "meta.json"), "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    flow_of = _array(os.path.join(folder, "pkt_flow.u32"), "I")
    total = len(flow_of)
    flows = meta["flows"]
    tables = {kind: {} for kind in KINDS}
    full = set()
    spoke = bytearray(2 * flows)
    ends = [_array(os.path.join(folder, name), code) for name, code in (("a.u32", "I"), ("ap.u16", "H"), ("b.u32", "I"), ("bp.u16", "H"))]
    with open(os.path.join(folder, "ips.bin"), "rb") as fh:
        ips = fh.read()
    known = ends[0]
    sims = bytearray(simsig.BINS * flows)
    gather = {}
    window = simsig.WINDOW
    first = bytearray(flows)
    count = bytearray(flows)
    sizes = array("H", bytes(16 * flows))
    sides = bytearray(8 * flows)
    sc = engine_py.Scanner(16)

    def add(kind, key, frame, off, ln):
        table = tables[kind]
        e = table.get(key)
        if e is not None:
            e[0] += 1
        elif len(table) < DISTINCT:
            table[key] = [1, frame, off, ln]
        else:
            full.add(kind)

    def close(f):
        """The signature of what was gathered of this flow; nothing more is."""
        low, high = gather.pop(f)
        spoke[2 * f] |= 2
        spoke[2 * f + 1] |= 2
        if known[f]:
            a, ap, b, bp = (col[f] for col in ends)
            if ips[17 * a + 1:17 * a + 17] + ap.to_bytes(2, "big") > ips[17 * b + 1:17 * b + 17] + bp.to_bytes(2, "big"):
                low, high = high, low
        sims[simsig.BINS * f:simsig.BINS * (f + 1)] = simsig.signature(low, high)

    def spoken(f, d, body, place):
        """One payload of a flow; ``place`` says for a position in it which frame and offset that is."""
        size = len(body)
        one = body[:1]
        if size >= 24:
            part = body[:4096]
            if part.count(one) != len(part):
                add("payload", _h8(struct.pack("<I", size) + part), *place(0), len(part))
        if size >= 16 and body.count(one, 0, 16) != 16:
            add("prefix", _h8(body[:16]), *place(0), 16)
        if not spoke[2 * f + d] & 1:
            spoke[2 * f + d] |= 1
            ln = min(size, 32)
            if size >= 8 and body.count(one, 0, ln) != ln:
                add("head", _h8(body[:ln]), *place(0), ln)
        k = 0
        for m in _STRINGS.finditer(body):
            ln = min(m.end() - m.start(), 64)
            run = body[m.start():m.start() + ln]
            if run.count(run[:1]) != ln:
                add("string", _h8(run), *place(m.start()), ln)
            k += 1
            if k == 32:
                break
        c = count[f]
        if c < 8:
            if not c:
                first[f] = d + 1
            sides[8 * f + c] = 0 if first[f] == d + 1 else 1
            sizes[8 * f + c] = min(size, 65535)
            count[f] = c + 1
        if not spoke[2 * f + d] & 2:
            g = gather.get(f)
            if g is None:
                if len(gather) >= SIMS:
                    for old in list(itertools.islice(gather, SIMS // 2)):
                        close(old)
                g = gather[f] = [bytearray(), bytearray()]
            if known[f]:
                side = g[d]
                side += body[:window - len(side)]
                if len(side) == window:
                    spoke[2 * f + d] |= 2
                    if len(g[1 - d]) == window:
                        close(f)
            else:
                side = g[1]
                side += body[:window - len(side)]
                if len(side) == window:
                    close(f)
    def assembled(gram):
        if gram.head is None:
            return
        packet, parts = gram.packet()
        hit = sc.dissect(packet, 0, len(packet), gram.linktype, True)
        x, sc.x = sc.x, None
        got = None if type(hit) is str or x is not None and x[6] is not None else said(packet, hit)
        head = len(gram.head)
        if got is None or got[0] < head:
            return

        def place(at):
            pos, piece, over = parts[bisect.bisect_right(starts, got[0] - head + at) - 1]
            return piece.frame, piece.off + over + got[0] - head + at - pos

        starts = [part[0] for part in parts]
        spoken(flow_of[parts[0][1].frame], got[2], packet[got[0]:got[1]], place)

    def said(data, hit):
        """-> (first byte, end, direction) of a TCP or UDP payload"""
        proto, _, src, dst, sport, dport, l4, pend, tcp = hit
        if tcp:
            pay = l4 + ((data[l4 + 12] >> 4) << 2)
            if not l4 + 20 <= pay < pend:
                return None
        elif proto == 17 and sport is not engine_py._Z2 and pend - l4 > 8:
            pay = l4 + 8
        else:
            return None
        return pay, pend, 0 if src + sport <= dst + dport else 1

    grams = _Datagrams()
    for n, lt, data, wlen in frames(path, folder, meta):
        if not n & 0x3FFF:
            if cancel is not None and cancel():
                raise Cancelled()
            if progress is not None:
                progress(n, total)
        hit = sc.dissect(data, 0, len(data), lt, len(data) < wlen)
        x, sc.x = sc.x, None
        if type(hit) is str:
            continue
        if x is not None and x[6] is not None:
            frag = _fragment(data, x[6])
            if frag is not None:
                for gram, _ in grams.add(x[6], lt, data, frag, _Piece(n, data, frag.start, frag.end, -1, ())):
                    assembled(gram)
            continue
        got = said(data, hit)
        if got is not None:
            pay, pend, d = got
            spoken(flow_of[n], d, bytes(data[pay:pend]), lambda at, n=n, pay=pay: (n, pay + at))
    for gram, _ in grams.rest():
        assembled(gram)
    for f in list(gather):
        close(f)

    per_flow = array("Q", bytes(8 * flows))
    texts = {}
    for f in range(flows):
        c = count[f]
        if c < 3:
            continue
        text = " ".join(("-" if sides[8 * f + i] else "+") + str(sizes[8 * f + i]) for i in range(c))
        key = _h8(text.encode("ascii"))
        per_flow[f] = key
        texts[key] = text
        add("shape", key, f, 0, c)
    for kind in KINDS:
        table = tables[kind]
        flat = array("Q")
        for key in sorted(table):
            cnt, frame, off, ln = table[key]
            flat.extend((key, cnt, frame, (off << 32) | ln))
        _dump(os.path.join(folder, "d_%s.u64" % kind), flat)
    _dump(os.path.join(folder, "d_flow.u64"), per_flow)
    with open(os.path.join(folder, "d_sim.u8"), "wb") as fh:
        fh.write(sims)
    with open(os.path.join(folder, "d_shape.txt"), "wb") as fh:
        fh.write("".join("%016x %s\n" % (key, texts[key]) for key in sorted(texts) if key in tables["shape"]).encode("ascii"))
    with open(os.path.join(folder, "d_meta.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": DIGEST_VERSION, "full": sorted(full)}, fh)
    if progress is not None:
        progress(total, total)
