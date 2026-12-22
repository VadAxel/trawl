"""QUIC connections back to what their streams carried, with the secrets of a key log.

    r = decrypt(chunks, keys, times)     # the datagrams of one flow: [(side, bytes), ...] and when each arrived
    r.ok, r.why, r.chunks, r.hellos, r.certs, r.gaps     # see Result
    r.conns[0].streams                   # {stream id: (client's Stream, server's Stream)}

Versions 1 (RFC 9000, 9001), 2 (RFC 9369) and draft-29: Initial, 0-RTT, handshake and 1-RTT packets, coalesced packets,
key updates, retries, connection IDs that change.  The ciphers and the key schedule are those of tlsdec.
The tag of every packet is verified.

Not done: a flow whose ClientHello is not in the capture, a connection that moved to other addresses.
"""

from __future__ import annotations

import hmac
import re
from array import array
from bisect import bisect_right
from heapq import heappop, heappush

from . import quic, tlsdec
from .quic import varint

__all__ = ["Result", "Stream", "decrypt"]

INITIAL, EARLY, HANDSHAKE, APP = range(4)
MAX_CONNS = 64
MAX_IDS = 4096
MAX_STREAMS = 1 << 16
MAX_PENDING = 4096
MAX_GUESSES = 64
MAX_FAILS = 64
DATAGRAMS = -1
_LABELS = {(EARLY, 0): "CLIENT_EARLY_TRAFFIC_SECRET", (HANDSHAKE, 0): "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
           (HANDSHAKE, 1): "SERVER_HANDSHAKE_TRAFFIC_SECRET", (APP, 0): "CLIENT_TRAFFIC_SECRET_0",
           (APP, 1): "SERVER_TRAFFIC_SECRET_0"}
_PADDING = re.compile(rb"\x00*")
_SUITES_OF = {32: (0x1301, 0x1303, 0x1304), 48: (0x1302,)}
_VERSION_NAMES = {1: "QUIC v1", 0x6B3343CF: "QUIC v2", 0xFF00001D: "QUIC draft-29"}
_INTEGERS = {0x04: 3, 0x05: 2, 0x10: 1, 0x11: 2, 0x12: 1, 0x13: 1, 0x14: 1, 0x15: 2, 0x16: 1, 0x17: 1, 0x19: 1, 0x24: 4,
             0xAF: 4}


class Guard:
    """The packet protection that one secret gives."""

    def __init__(self, suite, secret, prefix, hide=None):
        _, cipher, size, _, self.hash = tlsdec.SUITES[suite]
        self.suite, self.secret, self.prefix = suite, secret, prefix
        key = self._label(b"key", size)
        self.iv = int.from_bytes(self._label(b"iv", 12), "big")
        self.aead = tlsdec._aead(cipher, key)
        self.hide = hide or self._hider(cipher, self._label(b"hp", size))

    def _label(self, what, size):
        return tlsdec._expand_label(self.hash, self.secret, self.prefix + what, size)

    @staticmethod
    def _hider(cipher, key):
        if cipher == "chacha":
            return lambda sample: bytes(tlsdec._chacha(key, sample[4:], int.from_bytes(sample[:4], "little"), 1))
        return tlsdec._Aes(key).encrypt

    def next(self):
        """The keys after a key update; the header protection stays."""
        return Guard(self.suite, self._label(b"ku", len(self.secret)), self.prefix, self.hide)

    def bare(self, data, start, pn_at):
        """-> (first byte, bytes of the packet number, its low bits) without the header protection"""
        mask = self.hide(data[pn_at + 4:pn_at + 20])
        first = data[start] ^ (mask[0] & (0x0F if data[start] & 0x80 else 0x1F))
        size = (first & 3) + 1
        return first, size, int.from_bytes(data[pn_at:pn_at + size], "big") ^ int.from_bytes(mask[1:1 + size], "big")

    def open(self, data, start, pn_at, end, head, largest):
        """-> (packet number, frames), or None when the tag does not fit"""
        first, size, low = head
        number = packet_number(largest, low, 8 * size)
        aad = bytes((first,)) + data[start + 1:pn_at] + low.to_bytes(size, "big")
        plain = self.aead.open((self.iv ^ number).to_bytes(12, "big"), aad, data[pn_at + size:end], True)
        return None if plain is None else (number, bytes(plain))


def packet_number(largest, low, bits):
    """The packet number nearest to the one expected next that ends in ``low`` (RFC 9000, A.3)."""
    want, window = largest + 1, 1 << bits
    got = (want & ~(window - 1)) | low
    if got + window // 2 <= want and got + window < 1 << 62:
        return got + window
    return got - window if got > want + window // 2 and got >= window else got


def initial_guard(version, dcid, server):
    salt, prefix, _ = quic.VERSIONS[version]
    secret = hmac.new(salt, dcid, "sha256").digest()
    return Guard(0x1301, tlsdec._expand_label("sha256", secret, b"server in" if server else b"client in", 32), prefix)


class _Reader:
    """The packets of one direction under one secret, which may be of more than one suite until a packet opens."""

    def __init__(self, guards):
        self.guards = guards
        self.now = None
        self.turn = 0
        self.turns = {}
        self.fails = 0

    def _candidates(self, first):
        """Which key updates a packet can be of, the likely ones first."""
        if first & 0x80:
            return (0,)
        phase = first >> 2 & 1
        if self.now is None:
            return (phase, phase + 2) if self.fails < MAX_FAILS else (phase,)
        n = self.turn
        near = (n, n + 2) if n & 1 == phase else (n + 1, n - 1, n + 3) if n else (1, 3)
        return near if self.fails < MAX_FAILS else near[:2]

    def _guard(self, base, n):
        if self.now is None:
            for _ in range(n):
                base = base.next()
            return base
        last = max(self.turns)
        while last < n:
            self.turns[last + 1] = self.turns[last].next()
            last += 1
        return self.turns.get(n)

    def open(self, data, start, pn_at, end, largest):
        for base in (self.now,) if self.now else self.guards:
            head = base.bare(data, start, pn_at)
            for n in self._candidates(head[0]):
                guard = self._guard(base, n)
                got = guard.open(data, start, pn_at, end, head, largest) if guard else None
                if got is not None:
                    if self.now is None or n > self.turn:
                        self.turns.setdefault(n, guard)
                        self.turns = {k: g for k, g in self.turns.items() if k >= n - 1}
                        self.turn = n
                        self.now = guard
                    self.fails = 0
                    return got
        self.fails += 1
        return None


class Stream:
    """One direction of a stream: its bytes in order.

    data    what was captured of it;  gaps  [(position in data, bytes missing there)]
    at      (positions in data, number of the datagram that made the bytes from there on readable)
    fin     its end was seen
    """

    __slots__ = ("data", "gaps", "at", "fin", "size", "next", "later", "order")

    def __init__(self):
        self.data = bytearray()
        self.gaps = []
        self.at = (array("Q"), array("Q"))
        self.fin = False
        self.size = -1
        self.next = 0
        self.later = {}
        self.order = []

    def add(self, off, body, seq):
        if off > self.next:
            held = self.later.get(off)
            if held is None:
                heappush(self.order, off)
            if held is None or len(held[0]) < len(body):
                self.later[off] = (body, seq)
            return
        self._take(off, body, seq)
        while self.order and self.order[0] <= self.next:
            off = heappop(self.order)
            self._take(off, self.later.pop(off)[0], seq)

    def _take(self, off, body, seq):
        if off + len(body) > self.next:
            if not self.at[1] or self.at[1][-1] != seq:
                self.at[0].append(len(self.data))
                self.at[1].append(seq)
            self.data += body[self.next - off:] if off < self.next else body
            self.next = off + len(body)

    def ended(self, size):
        self.fin = True
        self.size = max(self.size, size)

    def finish(self):
        """Put what is left behind the gaps."""
        last = self.at[1][-1] if self.at[1] else 0
        while self.order:
            off = heappop(self.order)
            body, seq = self.later.pop(off)
            if off > self.next:
                self.gaps.append((len(self.data), off - self.next))
                self.next = off
            last = max(last, seq)
            self._take(off, body, last)
        if self.size > self.next:
            self.gaps.append((len(self.data), self.size - self.next))
            self.next = self.size

    def seq(self, pos):
        """The datagram that delivered the byte at ``pos``."""
        at = bisect_right(self.at[0], pos)
        return self.at[1][at - 1] if at else 0


class Conn:
    """One connection of a flow.  ``client`` is the side of the flow that opened it."""

    def __init__(self, client, version, dcid, guard, keys):
        self.client = client
        self.version = version
        self.keys = keys
        self.random = None
        self.suite = 0
        self.sni = self.alpn = ""
        self.resumed = self.answered = False
        self.hellos = []
        self.certs = []
        self.streams = {}
        self.early = self.opened = self.odd = 0
        self.unlocked = [False, False]
        self.lacking = [False, False]
        self.crypto = {}
        self.readers = {}
        self.largest = {}
        self.new_ids = []
        self.rebase(version, dcid, guard)

    def rebase(self, version, dcid, guard):
        """The Initial keys follow the destination ID of the client's first packet, and again after a retry."""
        self.base = dcid
        self.initial = {(version, 0): _Reader([guard])}

    def reader(self, level, who, version):
        """-> what opens these packets; None when it is not known yet or there are no keys (``ready`` tells)"""
        if level == INITIAL:
            got = self.initial.get((version, who))
            if got is None:
                got = self.initial[version, who] = _Reader([initial_guard(version, self.base, who)])
            return got
        key = (level, who, version)
        if key not in self.readers:
            secret = self.keys.get(self.random, _LABELS.get((level, who), ""))
            suites = _SUITES_OF.get(len(secret), ()) if secret else ()
            if level != EARLY and self.suite:
                suites = [s for s in suites if s == self.suite]
            prefix = quic.VERSIONS[version][1]
            self.readers[key] = _Reader([Guard(s, secret, prefix) for s in suites]) if suites else None
        return self.readers[key]

    @property
    def ready(self):
        return self.random is not None

    def open(self, level, who, version, data, start, pn_at, end, seq):
        """Open a packet and take what is in it -> whether that went well."""
        reader = self.reader(level, who, version)
        if reader is None:
            self.lacking[who] = True
            return False
        space = (APP if level == EARLY else level, who)
        got = reader.open(data, start, pn_at, end, self.largest.get(space, -1))
        if got is None:
            return False
        self.largest[space] = max(self.largest.get(space, -1), got[0])
        if level != INITIAL:
            self.opened += 1
            self.unlocked[who] = True
            if level != EARLY:
                self.suite = self.suite or reader.now.suite
        if level == HANDSHAKE or level == INITIAL and who:
            self.version = version
        try:
            self._frames(level, who, got[1], seq)
        except (IndexError, ValueError):
            self.odd += 1
        return True

    def _frames(self, level, who, b, seq):
        """The frames of a packet.  ValueError at one that cannot be read."""
        p, n = 0, len(b)

        def number():
            nonlocal p
            v, p = varint(b, p, n)
            if p < 0:
                raise ValueError("frame")
            return v

        def take(size):
            nonlocal p
            if size > n - p:
                raise ValueError("frame")
            p += size
            return b[p - size:p]

        while p < n:
            if not b[p]:
                p = _PADDING.match(b, p).end()
                continue
            kind = number()
            if kind == 1 or kind == 0x1E or kind == 0x1F:
                continue
            if kind == 2 or kind == 3:
                number(), number()
                count = number()
                for _ in range(2 * count + (4 if kind == 3 else 1)):
                    number()
            elif kind == 6:
                off = number()
                self._crypto(level, who, off, take(number()), seq)
            elif 8 <= kind < 16:
                sid = number()
                off = number() if kind & 4 else 0
                body = take(number() if kind & 2 else n - p)
                s = self._stream(sid, who)
                s.add(off, body, seq)
                if kind & 1:
                    s.ended(off + len(body))
                if level == EARLY:
                    self.early += len(body)
            elif kind == 0x07:
                take(number())
            elif kind == 0x18:
                number(), number()
                self.new_ids.append((who, take(take(1)[0])))
                take(16)
            elif kind == 0x1A or kind == 0x1B:
                take(8)
            elif kind == 0x1C or kind == 0x1D:
                number()
                if kind == 0x1C:
                    number()
                take(number())
            elif kind == 0x30 or kind == 0x31:
                body = take(number() if kind & 1 else n - p)
                s = self._stream(DATAGRAMS, who)
                s.add(s.next, body, seq)
            elif kind in _INTEGERS:
                for _ in range(_INTEGERS[kind]):
                    number()
            else:
                raise ValueError("frame")

    def _stream(self, sid, who):
        pair = self.streams.get(sid)
        if pair is None:
            if len(self.streams) >= MAX_STREAMS:
                raise ValueError("streams")
            pair = self.streams[sid] = (Stream(), Stream())
        return pair[who]

    def _crypto(self, level, who, off, body, seq):
        if level == APP or off > tlsdec._MAX_HANDSHAKE:
            return
        s, buf = self.crypto.setdefault((level, who), (Stream(), bytearray()))
        had = len(s.data)
        s.add(off, body, seq)
        if len(s.data) == had:
            return
        buf += s.data[had:]
        for kind, said in tlsdec._messages(buf):
            self._said(who, kind, said)

    def _said(self, who, kind, body):
        if kind == 1 + who and len(self.hellos) < 4:
            hello = tlsdec._hello(body, who == 1)
            if hello is None:
                return
            self.hellos.append((who, body))
            _, rnd, _, suite, ext = hello
            if not who:
                if self.random is None:
                    self.random, self.sni = rnd, tlsdec._sni(ext.get(0))
            elif rnd != tlsdec._HRR:
                self.suite, self.resumed, self.answered = suite, 41 in ext, True
        elif kind == 8 and who:
            self.alpn = self.alpn or tlsdec._alpn(tlsdec._extensions(body, 0).get(16))
        elif kind == 11:
            self.certs += tlsdec._cert_list(body, True)


def _long(b, p):
    """The long header at p -> (kind, version, destination ID, source ID, position of the packet number, end of the packet);
    None if it cannot be followed.  The version stands alone where it is not one of quic.VERSIONS."""
    n = len(b)
    if n - p < 7:
        return None
    version = int.from_bytes(b[p + 1:p + 5], "big")
    known = quic.VERSIONS.get(version)
    if known is None:
        return None, version, b"", b"", n, n
    q = p + 6 + b[p + 5]
    if b[p + 5] > 20 or q >= n or b[q] > 20 or q + 1 + b[q] > n:
        return None
    dcid, scid = b[p + 6:q], b[q + 1:q + 1 + b[q]]
    q += 1 + b[q]
    kind = known[2].index(b[p] >> 4 & 3)
    if kind == quic.RETRY:
        return kind, version, dcid, scid, n, n
    if kind == INITIAL:
        size, q = varint(b, q, n)
        if q < 0 or size > n - q:
            return None
        q += size
    size, q = varint(b, q, n)
    if q < 0 or size > n - q or size < 20:
        return None
    return kind, version, dcid, scid, q, q + size


class _Flow:
    def __init__(self, keys):
        self.keys = keys
        self.conns = []
        self.ids = ({}, {})
        self.sizes = (set(), set())
        self.pending = []
        self.guesses = 0
        self.seen = self.shut = 0
        self.unknown = None

    def know(self, side, cid, conn):
        """Packets that ``side`` sends to ``cid`` belong to ``conn``."""
        if len(self.ids[side]) < MAX_IDS or cid in self.ids[side]:
            self.ids[side][cid] = conn
            self.sizes[side].add(len(cid))

    def datagram(self, seq, side, data):
        p, n = 0, len(data)
        while p < n:
            if not data[p] & 0x80:
                if p and not data[p:].strip(b"\x00"):
                    return
                self.packet((APP, 0, b"", b"", side, data, p, 0, n, seq))
                return
            head = _long(data, p)
            if head is None:
                self.seen += 1
                self.shut += 1
                return
            kind, version, dcid, scid, pn_at, end = head
            if kind is None:
                if version and not p:
                    self.unknown = version
                return
            if kind == quic.RETRY:
                conn = self.ids[side].get(dcid)
                if conn is not None and side != conn.client:
                    self.know(1 - side, scid, conn)
                return
            self.packet((kind, version, dcid, scid, side, data, p, pn_at, end, seq))
            p = end

    def packet(self, packet, again=False):
        """Open one packet; what has to wait for the client's hello is kept for later."""
        if not again:
            self.seen += 1
        before = self._stage()
        done = self._initial(packet) if packet[0] == INITIAL else self._protected(packet)
        if done is None and len(self.pending) < MAX_PENDING:
            self.pending.append(packet)
        elif not done:
            self.shut += 1
        if not again and self.pending and before != self._stage():
            waiting, self.pending = self.pending, []
            for held in waiting:
                self.packet(held, True)

    def _stage(self):
        return len(self.conns), sum(c.ready for c in self.conns)

    def _initial(self, packet):
        _, version, dcid, scid, side, data, start, pn_at, end, seq = packet
        conn = self.ids[side].get(dcid)
        if conn is not None:
            who = side ^ conn.client
            if conn.open(INITIAL, who, version, data, start, pn_at, end, seq):
                self.know(1 - side, scid, conn)
                self._new_ids(conn)
                return True
            if who:
                return False
        if self.guesses >= MAX_GUESSES or len(self.conns) >= MAX_CONNS:
            return False
        guard = initial_guard(version, dcid, 0)
        if guard.open(data, start, pn_at, end, guard.bare(data, start, pn_at), -1) is None:
            self.guesses += 1
            return None if not self.conns else False
        if conn is None or conn.answered:
            conn = Conn(side, version, dcid, guard, self.keys)
            self.conns.append(conn)
        else:
            conn.rebase(version, dcid, guard)
        self.know(side, dcid, conn)
        self.know(1 - side, scid, conn)
        return conn.open(INITIAL, 0, version, data, start, pn_at, end, seq)

    def _protected(self, packet):
        level, version, dcid, scid, side, data, start, pn_at, end, seq = packet
        if level == APP:
            for size in sorted(self.sizes[side], reverse=True):
                conn = self.ids[side].get(data[start + 1:start + 1 + size])
                if conn is not None:
                    pn_at = start + 1 + size
                    break
            else:
                return None
            version = conn.version
        else:
            conn = self.ids[side].get(dcid)
        if conn is None or not conn.ready:
            return None
        if end - pn_at < 20:
            return False
        done = conn.open(level, side ^ conn.client, version, data, start, pn_at, end, seq)
        if done:
            if level != APP:
                self.know(1 - side, scid, conn)
            self._new_ids(conn)
        return done

    def _new_ids(self, conn):
        for who, cid in conn.new_ids:
            self.know(1 - who ^ conn.client, cid, conn)
        del conn.new_ids[:]


class Result(tlsdec.Result):
    """What decrypt() found: a tlsdec.Result, where data and chunks go stream by stream, and

    hellos      [(0 client or 1 server, body)] of the first connection: these need no keys
    conns       the connections of the flow: their streams, alpn, client side
    gaps        per side [[position in its data, bytes missing there]];  lost: how many are missing
    """

    def __init__(self):
        tlsdec.Result.__init__(self)
        self.quic_version = 0
        self.hellos = []
        self.conns = []
        self.gaps = ([], [])
        self.lost = 0

    @property
    def version_name(self):
        return _VERSION_NAMES.get(self.quic_version, "")


def _woven(pair, client):
    """Both directions of a stream in the order their bytes arrived: [(side, bytes, datagram)]"""
    parts = []
    for who, s in enumerate(pair):
        where, seqs = s.at
        for k, start in enumerate(where):
            stop = where[k + 1] if k + 1 < len(where) else len(s.data)
            parts.append((seqs[k], who, start, stop))
    parts.sort()
    out = []
    for seq, who, start, stop in parts:
        if out and out[-1][0] == who ^ client:
            out[-1][1] += pair[who].data[start:stop]
        else:
            out.append([who ^ client, bytearray(pair[who].data[start:stop]), seq])
    return out


def _lay_out(res, times):
    """Fill in chunks, data, gaps and times from the streams, in the order the streams began."""
    size = [0, 0]
    for conn in res.conns:
        for pair in list(conn.streams.values()):
            for who, s in enumerate(pair):
                side = who ^ conn.client
                for pos, n in s.gaps:
                    res.gaps[side].append([size[side] + pos, n])
                    res.lost += n
                for pos, seq in zip(*s.at):
                    if times:
                        res.at[side][0].append(size[side] + pos)
                        res.at[side][1].append(times[seq])
                size[side] += len(s.data)
            for side, body, seq in _woven(pair, conn.client):
                res.chunks.append((side, body))
                res.times.append(times[seq] if times else None)
    res.data = tuple(b"".join(body for side, body in res.chunks if side == who) for who in (0, 1))


def _why(flow, res, limit):
    """Why nothing opened, or what is missing from what did."""
    if not flow.conns:
        if flow.unknown is not None:
            return "QUIC version 0x%08x not supported" % flow.unknown
        return "no client hello in the capture"
    first = flow.conns[0]
    if not res.ok:
        if first.suite and first.suite not in tlsdec.SUITES:
            return tlsdec._unsupported(first.suite)
        if not first.ready:
            return "no client hello in the capture"
        if not any(flow.keys.get(c.random, label) for c in flow.conns if c.ready for label in _LABELS.values()):
            return "no keys for this session"
        return "keys do not fit" if flow.shut else "nothing encrypted in this stream"
    for conn in flow.conns:
        for who in (0, 1):
            if conn.lacking[who]:
                return "no keys for %s the %s sent" % ("the rest of what" if conn.unlocked[who] else "what", ("client", "server")[who])
    if flow.shut:
        return "%d of %d packets did not open" % (flow.shut, flow.seen)
    if res.cut:
        return "stopped at %d bytes" % limit
    odd = sum(c.odd for c in flow.conns)
    return "%d packet%s not read to the end" % (odd, "s"[:odd > 1]) if odd else ""


def decrypt(chunks, keys, times=None, limit=64 << 20):
    """Decrypt the QUIC connections of one flow.

    chunks      [(side, bytes), ...]: its datagrams in the order they were captured
    keys        a KeyLog; with an empty one only the hellos are read
    times       when each datagram arrived
    limit       stop after this many bytes of datagrams

    -> Result.  Never raises on what the datagrams hold.
    """
    try:
        return _decrypt(chunks, keys, times, limit)
    except Exception as exc:
        res = Result()
        res.why = "session damaged (%s)" % type(exc).__name__
        return res


def _decrypt(chunks, keys, times, limit):
    res = Result()
    flow = _Flow(keys)
    total = 0
    for seq, (side, body) in enumerate(chunks):
        if total >= limit:
            res.cut = True
            break
        total += len(body)
        flow.datagram(seq, side, bytes(body))
        if not len(keys) and flow.conns and (flow.conns[0].answered or seq > MAX_GUESSES):
            break
    flow.shut += len(flow.pending)
    conns = res.conns = [c for c in flow.conns if c.opened] or flow.conns[:1]
    for conn in conns:
        for pair in conn.streams.values():
            for s in pair:
                s.finish()
    if conns:
        first = conns[0]
        res.quic_version, res.suite, res.sni, res.alpn = first.version, first.suite, first.sni, first.alpn
        known = tlsdec.SUITES.get(first.suite)
        res.suite_name = known[0] if known else tlsdec._OTHER_SUITES.get(first.suite, "")
        res.version = 0x0304
        res.hellos, res.resumed = first.hellos, first.resumed
        res.certs = [der for c in conns for der in c.certs]
        res.early = sum(c.early for c in conns)
    res.records = sum(c.opened for c in conns)
    res.ok = res.records > 0
    _lay_out(res, times)
    res.why = _why(flow, res, limit)
    return res
