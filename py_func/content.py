"""Second passes over a scanned capture: pattern search, and the digest two captures are compared by.

Both read every packet in file order through the index the scan wrote (pkt_off.u64, pkt_flow.u32).
core/src/content.rs mirrors this file; tests/test_engines.py checks that both write the same bytes.

search   patterns are (bytes, mask) pairs: byte i matches when ``data[i] & mask[i] == pat[i]``.
         A match lies inside one packet, or runs over the payloads of packets that follow each other
         in one direction of a TCP flow.  Output: u32 triples (frame, offset, index << 16 | length),
         sorted.  For a match that began in earlier packets the triple names the packet it ends in:
         offset is where that payload starts, length what it holds of the match, with 0x8000 set.
         Past the limit of hits only flows are noted: the file ends with one triple (0xFFFFFFFF, flow, 0)
         for every flow that has a hit but none among the stored ones.

digest   for every packet with a TCP or UDP payload, 64-bit keys (first 8 bytes of MD5) of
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
from contextlib import suppress

from . import engine_py, simsig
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
DISTINCT = 1 << 20
SIMS = 1 << 17
KINDS = ("payload", "prefix", "head", "string", "shape")
DIGEST_VERSION = 2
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

    ``regexes`` are compiled expressions searched per packet (Python only); their index follows the patterns'.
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
    tail_n = max(lens) - 1 if lens else 0
    literal = [_literal(bytes(p), bytes(m)) for p, m in patterns]
    needles = [(idx, lens[idx]) + one for idx, one in enumerate(literal) if one is not None]
    lowered = any(low for _, _, _, low in needles)
    extra = [(idx, r, lens[idx]) for idx, r in enumerate(rx) if literal[idx] is None]
    extra += [(len(rx) + i, r, None) for i, r in enumerate(regexes)]
    sc = engine_py.Scanner(16)
    seams = {}
    rec = array("I")
    cut = False
    for n, lt, data, wlen in frames(path, folder, meta):
        if not n & 0x3FFF:
            if cancel is not None and cancel():
                raise Cancelled()
            if progress is not None:
                progress(n, total, len(rec) // 3)
        if cut:
            if beyond[flow_of[n]]:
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
                if m.end() > m.start():
                    rec.extend((n, m.start(), (idx << 16) | (size or min(m.end() - m.start(), 0x7FFF))))
        if tail_n:
            hit = sc.dissect(data, 0, len(data), lt, len(data) < wlen)
            sc.x = None
            if type(hit) is not str and hit[8]:
                l4, pend = hit[6], hit[7]
                pay = l4 + ((data[l4 + 12] >> 4) << 2)
                if l4 + 20 <= pay < pend:
                    key = (flow_of[n] << 1) | (0 if hit[2] + hit[4] <= hit[3] + hit[5] else 1)
                    last = bytes(data[max(pay, pend - tail_n):pend])
                    prev = seams.get(key)
                    if prev is None:
                        if len(seams) >= SEAMS:
                            seams.clear()
                        seams[key] = last
                    else:
                        for idx, r in enumerate(rx):
                            size = lens[idx]
                            t = min(len(prev), size - 1)
                            if not t:
                                continue
                            m = r.search(prev[len(prev) - t:] + data[pay:min(pend, pay + size - 1)])
                            if m is not None:
                                rec.extend((n, pay, (idx << 16) | 0x8000 | (m.start() + size - t)))
                        seams[key] = (prev + last)[-tail_n:]
        if cut:
            if len(rec) > kept:
                del rec[kept:]
                beyond[flow_of[n]] = 2
        elif len(rec) >= 3 * limit:
            cut = True
            for i in range(0, len(rec), 3):
                beyond[flow_of[rec[i]]] = 1
    keys = sorted({(rec[i] << 64) | (rec[i + 1] << 32) | rec[i + 2] for i in range(0, len(rec), 3)})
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

    for n, lt, data, wlen in frames(path, folder, meta):
        if not n & 0x3FFF:
            if cancel is not None and cancel():
                raise Cancelled()
            if progress is not None:
                progress(n, total)
        hit = sc.dissect(data, 0, len(data), lt, len(data) < wlen)
        sc.x = None
        if type(hit) is str:
            continue
        proto, _, src, dst, sport, dport, l4, pend, tcp = hit
        if tcp:
            pay = l4 + ((data[l4 + 12] >> 4) << 2)
            if not l4 + 20 <= pay < pend:
                continue
        elif proto == 17 and sport is not engine_py._Z2 and pend - l4 > 8:
            pay = l4 + 8
        else:
            continue
        size = pend - pay
        f = flow_of[n]
        d = 0 if src + sport <= dst + dport else 1
        body = bytes(data[pay:pend])
        one = body[:1]
        if size >= 24:
            part = body[:4096]
            if part.count(one) != len(part):
                add("payload", _h8(struct.pack("<I", size) + part), n, pay, len(part))
        if size >= 16 and body.count(one, 0, 16) != 16:
            add("prefix", _h8(body[:16]), n, pay, 16)
        if not spoke[2 * f + d] & 1:
            spoke[2 * f + d] |= 1
            ln = min(size, 32)
            if size >= 8 and body.count(one, 0, ln) != ln:
                add("head", _h8(body[:ln]), n, pay, ln)
        k = 0
        for m in _STRINGS.finditer(body):
            ln = min(m.end() - m.start(), 64)
            run = body[m.start():m.start() + ln]
            if run.count(run[:1]) != ln:
                add("string", _h8(run), n, pay + m.start(), ln)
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
