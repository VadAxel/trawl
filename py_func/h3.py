"""HTTP/3 (RFC 9114) in the streams of a decrypted QUIC connection, with QPACK (RFC 9204).

    speaks(alpn, streams)                # is it HTTP/3?
    messages(streams)                    # -> (exchanges in the form of tlsdec.h2_messages, header blocks not read)

``streams`` is {stream id: (client's, server's)}, each a quicdec.Stream.
"""

from __future__ import annotations

from bisect import bisect_right

from .quic import varint
from .tlsdec import _Hpack, _unhuff, add_headers, exchange

__all__ = ["speaks", "messages", "Table"]

DATA, HEADERS, SETTINGS, PUSH_PROMISE, WEBTRANSPORT = 0, 1, 4, 5, 0x41
CONTROL, PUSH, ENCODER = 0, 1, 2
TABLE_SETTING = 1
MAX_HEADERS = 1 << 20
MAX_ENTRIES = 1 << 20
MAX_CAPACITY = 1 << 24
STATIC = (
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"), ("cookie", ""),
    ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""), ("last-modified", ""), ("link", ""),
    ("location", ""), ("referer", ""), ("set-cookie", ""), (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"),
    (":method", "HEAD"), (":method", "OPTIONS"), (":method", "POST"), (":method", "PUT"), (":scheme", "http"),
    (":scheme", "https"), (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"), (":status", "503"),
    ("accept", "*/*"), ("accept", "application/dns-message"), ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"), ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"), ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"), ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"), ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"), ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"), ("content-type", "image/gif"), ("content-type", "image/jpeg"),
    ("content-type", "image/png"), ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"), ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"), ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"), ("vary", "accept-encoding"), ("vary", "origin"),
    ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"),
    (":status", "206"), (":status", "302"), (":status", "400"), (":status", "403"), (":status", "421"), (":status", "425"),
    (":status", "500"), ("accept-language", ""), ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"), ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"), ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"), ("access-control-request-method", "post"), ("alt-svc", "clear"), ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"), ("early-data", "1"), ("expect-ct", ""),
    ("forwarded", ""), ("if-range", ""), ("origin", ""), ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""), ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"))
_int = _Hpack._int


def _text(b, p, bits):
    """A string whose length has a prefix of ``bits`` bits, with the Huffman flag before it."""
    huff = b[p] >> bits & 1
    size, p = _int(b, p, bits)
    if size > len(b) - p:
        raise IndexError("string")
    raw = bytes(b[p:p + size])
    if huff:
        raw = _unhuff(raw)
    try:
        return raw.decode("utf-8"), p + size
    except UnicodeDecodeError:
        return raw.decode("latin-1"), p + size


class Table:
    """The dynamic table of one direction.  Entries are never dropped, so that a header block can be read after
    everything the encoder stream held; ``when`` is the datagram that completed each of them."""

    def __init__(self, capacity=None):
        self.capacity = capacity
        self.used = 0
        self.entries = []
        self.when = []
        self.broken = None

    def feed(self, stream, p=0):
        """Take the instructions of an encoder stream, up to its first gap."""
        b = stream.data
        if stream.gaps:
            at = stream.gaps[0][0]
            self.broken = stream.seq(at) if at < len(b) else stream.at[1][-1] + 1
            b = b[:at]
        n = len(b)
        try:
            while p < n and len(self.entries) < MAX_ENTRIES:
                entry, p = self._instruction(b, p)
                if entry is not None:
                    self.entries.append(entry)
                    self.when.append(stream.seq(p - 1))
        except IndexError:
            pass
        except ValueError:
            self.broken = stream.seq(p)

    def _instruction(self, b, p):
        c = b[p]
        if c & 0x80:
            i, p = _int(b, p, 6)
            name = STATIC[i][0] if c & 0x40 else self._back(i)[0]
        elif c & 0x40:
            name, p = _text(b, p, 5)
        elif c & 0x20:
            size, p = _int(b, p, 5)
            if size > MAX_CAPACITY:
                raise ValueError("capacity")
            self.used = max(self.used, size)
            return None, p
        else:
            i, p = _int(b, p, 5)
            return self._back(i), p
        value, p = _text(b, p, 7)
        return (name, value), p

    def _back(self, i):
        if i >= len(self.entries):
            raise ValueError("entry")
        return self.entries[-1 - i]

    def _required(self, coded, seq):
        """The insert count a header block needs, from its coded form and what had arrived when it did."""
        if not coded:
            return 0
        most = (self.used if self.capacity is None else self.capacity) // 32
        top = bisect_right(self.when, seq) + most
        if not most or coded > 2 * most:
            raise ValueError("insert count")
        count = top // (2 * most) * 2 * most + coded - 1
        if count > top:
            count -= 2 * most
        if count <= 0:
            raise ValueError("insert count")
        return count

    def decode(self, block, seq):
        """A header block that arrived with datagram ``seq`` -> ([(name, value)], whether all of it was known).
        Raises ValueError / IndexError when it cannot be followed."""
        out = []
        whole = True
        coded, p = _int(block, 0, 8)
        need = self._required(coded, seq)
        lost = self.broken is not None and seq >= self.broken and need
        below = block[p] & 0x80
        delta, p = _int(block, p, 7)
        base = need - delta - 1 if below else need + delta
        room = MAX_HEADERS
        n = len(block)
        while p < n:
            c = block[p]
            fixed = value = None
            if c & 0x80:
                i, p = _int(block, p, 6)
                fixed, at = c & 0x40, base - i - 1
            elif c & 0x40:
                i, p = _int(block, p, 4)
                fixed, at = c & 0x10, base - i - 1
                value, p = _text(block, p, 7)
            elif c & 0x20:
                name, p = _text(block, p, 3)
                value, p = _text(block, p, 7)
                at = None
            elif c & 0x10:
                i, p = _int(block, p, 4)
                at = base + i
            else:
                i, p = _int(block, p, 3)
                at = base + i
                value, p = _text(block, p, 7)
            if at is not None:
                if fixed:
                    entry = STATIC[i]
                elif lost or not 0 <= at < len(self.entries):
                    whole = False
                    continue
                else:
                    entry = self.entries[at]
                name = entry[0]
                value = entry[1] if value is None else value
            room -= len(name) + len(value) + 32
            if room < 0:
                raise ValueError("headers")
            out.append((name, value))
        return out, whole


def frames(stream, p=0):
    """The frames of a stream from ``p`` on -> (type, body, whether all of it was captured, position of its end).
    Ends where a frame cannot be found."""
    b, gaps = stream.data, stream.gaps
    n = len(b)
    g = 0
    while p < n:
        while g < len(gaps) and gaps[g][0] < p:
            g += 1
        edge = gaps[g][0] if g < len(gaps) else n
        kind, p = varint(b, p, edge)
        if p < 0 or kind == WEBTRANSPORT:
            return
        left, p = varint(b, p, edge)
        if p < 0:
            return
        parts = []
        whole = True
        while left:
            edge = gaps[g][0] if g < len(gaps) else n
            size = min(left, edge - p)
            parts.append(b[p:p + size])
            p += size
            left -= size
            if left:
                whole = False
                missing = gaps[g][1] if g < len(gaps) else left + 1
                if missing > left:
                    yield kind, b"".join(parts), False, p
                    return
                left -= missing
                g += 1
        yield kind, b"".join(parts), whole, p
        if g < len(gaps) and gaps[g][0] == p:
            return


def _kind(stream):
    """The type of a one-way stream and where its content starts; (-1, 0) if it is not known."""
    if not stream.data or stream.gaps and not stream.gaps[0][0]:
        return -1, 0
    kind, p = varint(stream.data, 0, stream.gaps[0][0] if stream.gaps else len(stream.data))
    return (kind, p) if p > 0 else (-1, 0)


def _one_way(streams):
    for sid in sorted(streams):
        if sid >= 0 and sid & 2:
            stream = streams[sid][sid & 1]
            kind, p = _kind(stream)
            yield sid, sid & 1, kind, stream, p


def speaks(alpn, streams):
    if alpn:
        return alpn == "h3" or alpn.startswith("h3-")
    return any(kind == CONTROL and s.data[p:p + 1] == b"\x04" for _, _, kind, s, p in _one_way(streams))


def _capacity(stream, p):
    """The size of the dynamic table that the SETTINGS of a control stream allow."""
    for kind, body, whole, _ in frames(stream, p):
        if kind == SETTINGS and whole:
            q, n = 0, len(body)
            while q < n:
                name, q = varint(body, q, n)
                value, q = varint(body, q, n) if q > 0 else (0, -1)
                if q < 0:
                    break
                if name == TABLE_SETTING:
                    return min(value, MAX_CAPACITY)
            return 0
        break
    return None


class _Reader:
    def __init__(self, streams, limit):
        self.room = limit
        self.header_room = limit
        self.unread = 0
        self.promised = {}
        self.pushes = {}
        capacity = [None, None]
        encoders = [None, None]
        for sid, who, kind, stream, p in _one_way(streams):
            if kind == CONTROL and capacity[who] is None:
                capacity[who] = _capacity(stream, p)
            elif kind == ENCODER and encoders[who] is None:
                encoders[who] = stream, p
            elif kind == PUSH and who:
                push, p = varint(stream.data, p, len(stream.data))
                if p > 0:
                    self.pushes[push] = sid, stream, p
        self.tables = (Table(capacity[1]), Table(capacity[0]))
        for table, encoder in zip(self.tables, encoders):
            if encoder is not None:
                table.feed(*encoder)

    def _headers(self, block, who, whole, seq):
        """The fields of a header block; None if it cannot be read."""
        try:
            fields, known = self.tables[who].decode(block, seq) if whole else (None, False)
        except (IndexError, ValueError):
            fields, known = None, False
        if fields:
            self.header_room -= sum(len(name) + len(value) for name, value in fields)
            if self.header_room < 0:
                fields, known = None, False
        self.unread += not known
        return fields

    def side(self, message, who, stream, p=0):
        """Read what one end sent on a request stream (or a push stream) into its exchange."""
        body = message["response_body" if who else "request_body"]
        torn = bool(stream.gaps)
        for kind, part, whole, end in frames(stream, p):
            if kind == DATA:
                torn = torn or not whole
                self.room -= len(part)
                if self.room < 0:
                    torn = True
                    break
                body += part
            elif kind == HEADERS:
                fields = self._headers(part, who, whole, stream.seq(end - 1))
                if fields:
                    add_headers(message, who, fields)
            elif kind == PUSH_PROMISE and who and whole:
                push, q = varint(part, 0, len(part))
                fields = self._headers(part[q:], 1, True, stream.seq(end - 1)) if q > 0 else None
                if fields:
                    self.promised[push] = fields
        stated = any(name == "content-length" for name, _ in message["response_headers" if who else "request_headers"])
        message["response_torn" if who else "request_torn"] = torn or not (stream.fin or stated)


def messages(streams, limit=64 << 20):
    """The HTTP/3 exchanges of a connection, by stream -> (exchanges, how many header blocks could not be read).

    An exchange is a dict as tlsdec.h2_messages gives, with ``request_torn`` and ``response_torn``: a body that
    is not all there.  Never raises on what the streams hold.
    """
    reader = _Reader(streams, limit)
    out = []
    for sid in sorted(streams):
        if sid >= 0 and not sid & 3:
            message = exchange(sid)
            for who in (0, 1):
                reader.side(message, who, streams[sid][who])
            out.append(message)
    for push, (sid, stream, p) in sorted(reader.pushes.items()):
        message = exchange(sid)
        add_headers(message, 0, reader.promised.get(push, []))
        reader.side(message, 1, stream, p)
        message["request_torn"] = False
        out.append(message)
    out = [m for m in out if m["request_headers"] or m["response_headers"]]
    for message in out:
        for body in ("request_body", "response_body"):
            message[body] = bytes(message[body])
    return out, reader.unread
