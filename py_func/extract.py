"""What a session carried: files, certificates, keys, logins, mail, calls, names.

``read`` puts one flow back together (TCP in order, both directions); ``items`` runs the reader
for its protocol over it.  An item is a dict: kind, text, info, fields [[label, value], ...] and
optionally data (bytes to save) with a name, or ref (another flow that holds the data).  An item
with ``rtp`` is a call's audio: ``payload`` makes the file when it is asked for.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import email
import email.header
import hashlib
import io
import ipaddress
import json
import math
import re
import socket
import struct
import time
import wave
import zlib
from array import array
from urllib.parse import parse_qsl, unquote

import copy

from . import detect, engine_py, h3, quicdec, tlsdec, x509
from . import fingerprint as fp
from .proto import APPS

CAP = 64 << 20
WINDOW = 1 << 30
LATE_SYN = 1 << 20
RAW_IP = 101
FILL = 16 << 20
MAX_ITEMS = 4000
DATA_LOOK = 1 << 16
TLS = APPS.index("tls")
_SC = engine_py.Scanner(16)

_MAGIC = ((b"MZ", "exe"), (b"\x7fELF", "elf"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"\x89PNG", "png"),
          (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"\x1f\x8b", "gzip"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"),
          (b"\xd0\xcf\x11\xe0", "ole"), (b"#!", "script"), (b"\xcf\xfa\xed\xfe", "mach-o"), (b"\xca\xfe\xba\xbe", "class"),
          (b"BZh", "bzip2"), (b"\xfd7zXZ", "xz"), (b"SQLite format 3", "sqlite"), (b"-----BEGIN", "pem"))
_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE_ECDSA_AES128_GCM_SHA256", 0xC02F: "ECDHE_RSA_AES128_GCM_SHA256",
    0xC02C: "ECDHE_ECDSA_AES256_GCM_SHA384", 0xC030: "ECDHE_RSA_AES256_GCM_SHA384",
    0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305", 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305",
    0xC013: "ECDHE_RSA_AES128_CBC_SHA", 0xC014: "ECDHE_RSA_AES256_CBC_SHA", 0xC009: "ECDHE_ECDSA_AES128_CBC_SHA",
    0xC00A: "ECDHE_ECDSA_AES256_CBC_SHA", 0xC027: "ECDHE_RSA_AES128_CBC_SHA256", 0xC028: "ECDHE_RSA_AES256_CBC_SHA384",
    0x009C: "RSA_AES128_GCM_SHA256", 0x009D: "RSA_AES256_GCM_SHA384", 0x002F: "RSA_AES128_CBC_SHA",
    0x0035: "RSA_AES256_CBC_SHA", 0x003C: "RSA_AES128_CBC_SHA256", 0x003D: "RSA_AES256_CBC_SHA256",
    0x000A: "RSA_3DES_EDE_CBC_SHA", 0x0005: "RSA_RC4_128_SHA", 0x0004: "RSA_RC4_128_MD5",
    0x009E: "DHE_RSA_AES128_GCM_SHA256", 0x009F: "DHE_RSA_AES256_GCM_SHA384", 0x0033: "DHE_RSA_AES128_CBC_SHA",
    0x0039: "DHE_RSA_AES256_CBC_SHA",
}
_TLS_VER = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
            0xFEFF: "DTLS 1.0", 0xFEFD: "DTLS 1.2", 0xFEFC: "DTLS 1.3", 0x0100: "DTLS 1.0 before its RFC"}
_JA4_DTLS = {0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA",
              33: "SRV", 35: "NAPTR", 39: "DNAME", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 50: "NSEC3",
              52: "TLSA", 64: "SVCB", 65: "HTTPS", 99: "SPF", 257: "CAA"}
_DNS_ERRORS = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
DNS_PER_MESSAGE = 100
DNS_PER_FLOW = 500
LDAP_MESSAGES = 4096
_DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
_SMB_DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1", 0x02FF: "2.?"}


def txt(raw, limit=400, multi=False):
    """Bytes as text that is safe to show: nothing unprintable, one line unless ``multi``."""
    s = bytes(raw[:limit * 4]).decode("utf-8", "replace") if not isinstance(raw, str) else raw
    if multi:
        s = "\n".join(map(_shown, s.replace("\r\n", "\n").split("\n")))
    else:
        s = _shown(s)
    s = s.strip()
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _shown(line):
    """One line with a blank for every character that cannot be printed."""
    return line if line.isprintable() else "".join(c if c.isprintable() else " " for c in line)


def size(n):
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
        n /= 1000.0


def sniff(data):
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    return ""


def clean_name(name, fallback="file"):
    """A safe file name: no folders, plain letters, at most 80 characters, the extension kept."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    stem, dot, ext = name.rpartition(".")
    if not stem.strip(" ._") or not re.fullmatch(r"[A-Za-z0-9]{1,10}", ext):
        stem, ext = name, ""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")[:79 - len(ext) if ext else 80].rstrip("._")
    return "%s.%s" % (stem or fallback or "file", ext) if ext else stem or fallback


def said_name(raw):
    """A file name as a header or a URL gives it, made readable: UTF-8 sent as such, percent-encoding,
    mail encoded-words."""
    if "=?" in raw:
        try:
            raw = str(email.header.make_header(email.header.decode_header(raw)))
        except Exception:
            pass
    try:
        raw = raw.encode("latin-1").decode("utf-8")
    except UnicodeError:
        pass
    return unquote(raw, errors="replace") if re.search(r"%[0-9A-Fa-f]{2}", raw) else raw


def disposition_name(value):
    """The file name of a Content-Disposition header, '' if it names none."""
    found = list(_FILENAME.finditer(value[:4096]))
    m = next((f for f in found if f.group(1)), found[0] if found else None)
    if not m:
        return ""
    if m.group(1) and m.group(1).count("'") >= 2:
        charset, _, coded = m.group(1).partition("'")
        try:
            return unquote(coded.partition("'")[2], encoding=charset or "utf-8", errors="replace")
        except LookupError:
            return unquote(coded.partition("'")[2], errors="replace")
    return said_name(next(g for g in m.groups() if g is not None))


def item(kind, text, info="", fields=(), data=None, name="", ref=None):
    out = {"kind": kind, "text": txt(text), "info": txt(info, 200),
           "fields": [[txt(k, 60), txt(v, 4000, True)] for k, v in fields if v not in ("", None)]}
    if data is not None:
        out["data"] = bytes(data)
        out["name"] = clean_name(name or text)
    if ref is not None:
        out["ref"] = ref
        out["name"] = clean_name(name or text)
    return out


def file_item(name, data, kind="", fields=()):
    data = bytes(data)
    what = sniff(data)
    return item("file", name, " ".join(x for x in (kind, what if what and what not in kind else "", size(len(data))) if x),
                list(fields) + [["sha256", hashlib.sha256(data).hexdigest()], ["md5", hashlib.md5(data, usedforsecurity=False).hexdigest()],
                                ["looks like", what]], data=data, name=name)


def refused(out, start):
    """Marks the logins from ``start`` on as refused by the server."""
    for found in out[start:]:
        if found["kind"] == "login" and not found["info"].endswith(" refused"):
            found["info"] = txt(found["info"] + " refused", 200)


def login(user, password, where):
    return item("login", "%s / %s" % (user if user not in (None, "") else "?", password), where,
                [["user", user], ["password", password]])


def b64(raw):
    try:
        return base64.b64decode(bytes(raw).strip() + b"=" * (-len(bytes(raw).strip()) % 4))
    except (binascii.Error, ValueError):
        return b""


def lines(data, limit=20000):
    for line in bytes(data).split(b"\n", limit)[:limit]:
        line = line.rstrip(b"\r")
        if line:
            yield line


class Talk:
    def __init__(self):
        self.tcp = False
        self.chunks = []
        self.bytes = 0
        self.lost = 0
        self.cut = False
        self.gaps = [[], []]
        self.at = [(array("Q"), array("d")), (array("Q"), array("d"))]
        self.opened = False
        self._data = None

    def time(self, side, pos):
        """When the byte at ``pos`` of a side arrived; None if that is not known."""
        where, when = self.at[side]
        k = bisect.bisect_right(where, pos) - 1
        return when[k] if k >= 0 else None

    @property
    def data(self):
        if self._data is None:
            self._data = [b"".join(c for s, c in self.chunks if s == side) for side in (0, 1)]
        return self._data


def _piece4(data, p, key):
    if p < 0 or len(data) < p + 20 or data[p] >> 4 != 4 or data[p + 9] != key[9] or data[p + 4:p + 6] != key[10:12]:
        return None
    header = (data[p] & 15) << 2
    total = (data[p + 2] << 8) | data[p + 3]
    end = p + total if total >= header and p + total <= len(data) else len(data)
    if header < 20 or p + header > end:
        return None
    field = (data[p + 6] << 8) | data[p + 7]
    if not field & 0x3FFF:
        return None
    whole_header = data[p:p + 6] + bytes(2) + data[p + 8:p + header]
    return whole_header, data[p + header:end], (field & 0x1FFF) << 3, bool(field & 0x2000)


def _piece6(data, p, key):
    if p < 0 or len(data) < p + 40 or data[p] >> 4 != 6:
        return None
    stated = (data[p + 4] << 8) | data[p + 5]
    end = p + 40 + stated if stated and p + 40 + stated <= len(data) else len(data)
    following, q = data[p + 6], p + 40
    while following != 44:
        if following not in (0, 43, 60, 135, 139, 140) or q + 8 > end:
            return None
        following, q = data[q], q + ((data[q + 1] + 1) << 3)
    if q + 8 > end or data[q:q + 1] != key[33:34] or data[q + 4:q + 8] != key[34:38]:
        return None
    field = (data[q + 2] << 8) | data[q + 3]
    return data[p:p + 6] + data[q:q + 1] + data[p + 7:p + 40], data[q + 8:end], field & 0xFFF8, bool(field & 1)


def _piece(data, key):
    """The fragment of datagram ``key`` in a frame -> (its IP header as that of a whole packet, the piece, its offset
    in the datagram, more follow); None if it is not there.  ``key`` is the engine's name for the datagram."""
    headed, addresses, lead = (_piece4, key[1:9], 12) if key[0] == 4 else (_piece6, key[1:33], 8)
    at = data.find(addresses, lead)
    while at >= 0:
        found = headed(data, at - lead, key)
        if found is not None:
            return found
        at = data.find(addresses, at + 1)
    return None


def _rejoined(pieces, frame, key):
    """A fragment's frame -> (its datagram as a packet, what the scanner reads in it) once all of it is in."""
    part = _piece(frame, key)
    if part is None:
        return None
    header, body, offset, more = part
    whole = pieces.add(key, offset, more, body)
    if whole is None:
        return None
    packet = bytearray(header) + whole
    v6 = header[0] >> 4 == 6
    size = len(whole) if v6 else len(packet)
    struct.pack_into(">H", packet, 4 if v6 else 2, size if size < 65536 else 0)
    packet = bytes(packet)
    hit = _SC.dissect(packet, 0, len(packet), RAW_IP, False)
    inside, _SC.x = _SC.x, None
    if type(hit) is str or (inside is not None and inside[6] is not None):
        return None
    return packet, hit


class _Pieces:
    """IP datagrams that came in fragments, put together again."""

    def __init__(self):
        self.open = {}

    def add(self, key, offset, more, body):
        """-> the whole datagram's payload once its last piece is in, else None."""
        got = self.open.get(key)
        if got is None:
            if len(self.open) >= 64:
                self.open.pop(next(iter(self.open)))
            got = self.open[key] = [{}, None]
        got[0][offset] = bytes(body)
        if not more:
            got[1] = offset + len(body)
        if got[1] is None:
            return None
        out = bytearray()
        for off in sorted(got[0]):
            if off > len(out):
                return None
            out += got[0][off][len(out) - off:]
        if len(out) < got[1]:
            return None
        del self.open[key]
        return bytes(out[:got[1]])


class _End:
    """One direction of a TCP conversation while its segments come in: all of them are kept but what came twice."""

    def __init__(self):
        self.top = None
        self.low = None
        self.syn = None
        self.fresh = False
        self.epoch = 0
        self.floors = {}
        self.seen = {}
        self.segments = []
        self.reach = {}

    def place(self, seq):
        """A sequence number as a position that never wraps, the one nearest to the furthest byte so far."""
        return self.top + ((seq - self.top + 0x80000000) & 0xFFFFFFFF) - 0x80000000

    def opened(self, seq):
        """A SYN: one seen before, the late one of what is being read, or a new connection on the same ports."""
        if seq == self.syn:
            return
        first = (seq + 1) & 0xFFFFFFFF
        late = self.syn is None and self.top is not None and 0 <= self.low - self.place(first) < LATE_SYN
        self.syn = seq
        if late:
            self.floors[self.epoch] = self.place(first)
            return
        if self.top is not None:
            self.epoch += 1
            self.seen = {}
        self.top = self.low = self.floors[self.epoch] = first
        self.fresh = True

    def fitted(self, body, at):
        """A segment that does not begin where the furthest one ended -> (what of it is kept, where that begins)."""
        floor = self.floors.get(self.epoch)
        if at == self.top - 1:
            if len(body) == 1:
                return b"", at
            if self.fresh:
                floor = self.floors[self.epoch] = at
        self.fresh = False
        if abs(at - self.top) >= WINDOW:
            return b"", at
        if floor is not None and at < floor:
            body, at = body[floor - at:], floor
        return (body, at) if len(body) > self.seen.get(at, 0) else (b"", at)

    def take(self, data, l4, pend, other, order, when):
        """Keeps what one segment carries -> how many bytes that were."""
        pay = l4 + ((data[l4 + 12] >> 4) << 2)
        if pay < l4 + 20:
            return 0
        seq = int.from_bytes(data[l4 + 4:l4 + 8], "big")
        flags = data[l4 + 13]
        if flags & 0x02:
            self.opened(seq)
            seq = (seq + 1) & 0xFFFFFFFF
        if pay >= pend:
            return 0
        body = data[pay:pend]
        if self.top is None:
            self.top = self.low = seq
            if len(body) == 1 and not flags & 0x08:
                self.top = self.low = seq + 1
                return 0
        at = self.place(seq)
        if at != self.top:
            body, at = self.fitted(body, at)
            if not body:
                return 0
        self.fresh = False
        self.seen[at] = len(body)
        ack = int.from_bytes(data[l4 + 8:l4 + 12], "big") if flags & 0x10 else None
        self.segments.append((self.epoch, at, order, ack, other.epoch, body, when))
        self.top = max(self.top, at + len(body))
        self.low = min(self.low, at)
        return len(body)

    def said(self, t, side):
        """The segments in the order of their sequence numbers -> [(order of capture, position, connection,
        acknowledged, connection that is acknowledged, new bytes), ...]; what no segment holds is a gap of ``t``.
        Where two hold the same bytes, those of the one that begins first count, then of the one captured first."""
        self.segments.sort()
        where, times = t.at[side]
        out = []
        epoch = end = None
        sent = 0
        for of, at, order, ack, acked, body, when in self.segments:
            if of != epoch:
                epoch, end = of, min(at, self.floors.get(of, at))
            if at < end:
                body, at = body[end - at:], end
                if not body:
                    continue
            elif at > end:
                t.lost += at - end
                t.gaps[side].append([sent, at - end])
            where.append(sent)
            times.append(when)
            sent += len(body)
            end = self.reach[of] = at + len(body)
            out.append((order, at, of, ack, acked, body))
        t.bytes += sent
        return out


def _answers(one, other, reach):
    """Whether delivery ``one`` acknowledges bytes of ``other``, the next delivery of the other side, whose
    connections end at ``reach``: a number past what that side sent and its FIN acknowledges nothing that is known."""
    ack, epoch = one[3], one[4]
    if ack is None or other[2] != epoch:
        return ack is not None and other[2] < epoch
    return 0 < (ack - other[1]) & 0xFFFFFFFF <= reach[epoch] + 1 - other[1]


def _turns(mine, theirs, reach):
    """Which side says each delivery: its own order kept, a segment after the bytes it acknowledges, else as
    captured."""
    i = j = 0
    while i < len(mine) and j < len(theirs):
        x, y = mine[i], theirs[j]
        waits, waited = _answers(x, y, reach[1]), _answers(y, x, reach[0])
        if (x[0] < y[0]) if waits == waited else waited:
            yield 0, x[5]
            i += 1
        else:
            yield 1, y[5]
            j += 1
    for x in mine[i:]:
        yield 0, x[5]
    for y in theirs[j:]:
        yield 1, y[5]


def _woven(t, ends):
    """What both ends of a conversation kept -> the chunks of its talk."""
    mine, theirs = ends[0].said(t, 0), ends[1].said(t, 1)
    chunks = []
    last = None
    for side, body in _turns(mine, theirs, (ends[0].reach, ends[1].reach)):
        if side == last:
            chunks[-1][1] += body
        else:
            chunks.append([side, bytearray(body)])
            last = side
    return chunks


_ECHO = {1: (8, 0), 58: (128, 129)}


def read(session, reader, flow, cap=CAP, max_packets=400000):
    """The talk of a flow: TCP put back together, UDP datagrams, the payloads of ICMP echoes."""
    s = session.store
    t = Talk()
    pieces = _Pieces()
    frames = s.frames(flow, 0, max_packets)
    t.cut = len(frames) < s.flow_ix[flow + 1] - s.flow_ix[flow]
    ip = s.ips[s.a[flow]]
    client = ip + bytes(12) if len(ip) == 4 else ip
    cport = s.ap[flow]
    ends = (_End(), _End())
    sent = [0, 0]
    kept = 0
    now = s.t0[flow]

    def datagram(side, body, when):
        t.chunks.append([side, bytearray(body)])
        where, times = t.at[side]
        where.append(sent[side])
        times.append(when)
        sent[side] += len(body)
        t.bytes += len(body)

    for order, off in enumerate(s.offsets(frames)):
        try:
            ts, wlen, lt, data = reader.read(off)
            hit = _SC.dissect(data, 0, len(data), lt, len(data) < wlen)
        except (IndexError, struct.error, OSError):
            continue
        if ts is not None:
            now = ts
        x = _SC.x
        _SC.x = None
        if type(hit) is str:
            continue
        if x is not None and len(x) > 6 and x[6] is not None:
            try:
                whole = _rejoined(pieces, data, x[6])
            except (IndexError, struct.error):
                whole = None
            if whole is None:
                continue
            data, hit = whole
        proto, _, src, _, sport, _, l4, pend, tcp = hit
        side = 0 if bytes(src) == client and ((sport[0] << 8) | sport[1]) == cport else 1
        if proto == 6 and tcp:
            t.tcp = True
            kept += ends[side].take(data, l4, pend, ends[1 - side], order, now)
        elif pend - l4 > 8 and (proto == 17 or data[l4] in _ECHO.get(proto, ())):
            datagram(side, data[l4 + 8:pend], now)
            kept += pend - l4 - 8
        if kept >= cap:
            t.cut = True
            break
    if t.tcp:
        t.chunks = _woven(t, ends)
    return t


class Side:
    """One direction of a talk with the lost bytes held open as zeros, so that the lengths a
    protocol states stay true.  ``holes`` says where they are; nothing in them is data."""

    def __init__(self, t, side):
        data = bytearray()
        holes = []
        self.ends = []
        self.rank = []
        gaps = t.gaps[side]
        gi = pos = filled = 0
        for n, (who, body) in enumerate(t.chunks):
            if who != side:
                continue
            start = 0
            while gi < len(gaps) and gaps[gi][0] < pos + len(body):
                cut = max(start, gaps[gi][0] - pos)
                data += body[start:cut]
                fill = min(gaps[gi][1], FILL, max(0, CAP - filled))
                if fill:
                    holes.append((len(data), len(data) + fill))
                    data += bytes(fill)
                    filled += fill
                start = cut
                gi += 1
            data += body[start:]
            pos += len(body)
            self.ends.append(len(data))
            self.rank.append(n)
        self.t, self.side, self.data, self.holes = t, side, data, holes
        self._starts = [h[0] for h in holes]

    def real(self, a, b):
        """The parts of [a, b) that were captured -> [(start, end), ...]"""
        if not self.holes:
            return [(a, b)] if b > a else []
        out = []
        k = max(0, bisect.bisect_right(self._starts, a) - 1)
        while a < b:
            while k < len(self.holes) and self.holes[k][1] <= a:
                k += 1
            if k == len(self.holes) or self.holes[k][0] >= b:
                out.append((a, b))
                break
            lo, hi = self.holes[k]
            if lo > a:
                out.append((a, lo))
            a = hi
        return out

    def whole(self, a, b):
        return self.real(a, b) == [(a, b)] if b > a else True

    def hole(self, pos):
        """Where the first hole at or after ``pos`` starts; the end of the data if there is none."""
        k = bisect.bisect_left(self._starts, pos)
        if k and self.holes[k - 1][1] > pos:
            return pos
        return self._starts[k] if k < len(self._starts) else len(self.data)

    def order(self, pos):
        """A number that grows with the moment the byte before ``pos`` was delivered."""
        k = min(bisect.bisect_left(self.ends, pos), len(self.rank) - 1)
        return self.rank[k] if k >= 0 else 0

    def sent(self, pos):
        """How many bytes of the talk itself come before ``pos``."""
        k = bisect.bisect_right(self._starts, pos)
        return pos - sum(min(h[1], pos) - h[0] for h in self.holes[:k])

    def time(self, pos):
        return self.t.time(self.side, self.sent(pos))


def _after(t, starts, client=0):
    """What a talk carries after the first ``starts`` bytes of each direction, as a talk of its own in which
    side ``client`` is the client."""
    rest = Talk()
    rest.tcp, rest.opened, rest.cut = t.tcp, t.opened, t.cut
    left = list(starts)
    for side, body in t.chunks:
        skip = min(left[side], len(body))
        left[side] -= skip
        if skip < len(body):
            rest.chunks.append([side ^ client, body[skip:]])
    for side, start in enumerate(starts):
        where, when = t.at[side]
        k = max(0, bisect.bisect_right(where, start) - 1)
        rest.at[side ^ client] = (array("Q", (max(0, w - start) for w in where[k:])), when[k:])
        rest.gaps[side ^ client] = [[at - start, n] for at, n in t.gaps[side] if at >= start]
    rest.bytes = sum(len(body) for _, body in rest.chunks)
    rest.lost = sum(n for gaps in rest.gaps for _, n in gaps)
    return rest


def covered(pieces):
    """How many different bytes the pieces hold."""
    total = at = 0
    for off, stop in sorted((off, off + len(body)) for off, body in pieces):
        total += max(0, stop - max(at, off))
        at = max(at, stop)
    return total


def assemble(pieces, limit=CAP):
    """[(offset, bytes), ...] in the order they were seen -> (data, holes [(start, end)], cut).
    Later pieces win where they overlap; what was never seen stays zero and is listed.  The data ends with the
    last byte that was seen below ``limit``."""
    end = max((min(limit, off + len(body)) for off, body in pieces if off < limit), default=0)
    cut = any(off + len(body) > end for off, body in pieces)
    data = bytearray(end)
    for off, body in pieces:
        if off < end:
            data[off:off + len(body)] = body[:end - off]
    holes = []
    at = 0
    for off, stop in sorted((off, min(end, off + len(body))) for off, body in pieces if off < end):
        if off > at:
            holes.append((at, off))
        at = max(at, stop)
    return bytes(data), holes, cut


def holes_text(holes):
    return "%s: %s%s" % (size(sum(b - a for a, b in holes)), ", ".join("%d-%d" % (a, b - 1) for a, b in holes[:8]),
                        " …" if len(holes) > 8 else "") if holes else ""


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + ".%03d UTC" % (int(ts * 1000) % 1000) if ts else ""


class Ctx:
    """What a reader may want to know about the flow besides its bytes."""

    def __init__(self, session, flow, cap=CAP, reader=None):
        s = session.store
        self.session = session
        self.reader = reader
        self.flow = flow
        self.cap = cap
        self.room = cap
        self.client = session.ip_text[s.a[flow]]
        self.server = session.ip_text[s.b[flow]]
        self.cport, self.port = s.ap[flow], s.bp[flow]
        self.t0 = s.t0[flow]
        self.app = APPS[s.app[flow]] if s.app[flow] < len(APPS) else ""
        self.name = session.labels[session.label[flow]]
        self.found = []
        self.nested = 0

    def assemble(self, pieces):
        """``assemble`` in what is left of the room that the files of one session share."""
        data, holes, cut = assemble(pieces, max(0, self.room))
        self.room -= len(data)
        return data, holes, cut

    def flows_at(self, ends, proto="tcp"):
        """{(address, port): [flow, ...] oldest first}: the other flows with one of ``ends`` as an end."""
        s = self.session.store
        out = {}
        for ip in sorted({ip for ip, _ in ends}):
            try:
                ids = self.session.match("ip:%s proto:%s" % (ipaddress.ip_address(ip), proto), "time", False)
            except ValueError:
                continue
            for i in ids:
                for port in {s.ap[i], s.bp[i]}:
                    if (ip, port) in ends and i != self.flow:
                        out.setdefault((ip, port), []).append(i)
        return out


HEAD_MAX = 1 << 20
HEAD_ROWS = 512
URL_MAX = 16384
REASON_MAX = 1024
_HTTP_VERSION = rb"(HTTP/\d\.\d|RTSP/\d\.\d|SIP/2\.0)"
_HTTP_STATUS = re.compile(_HTTP_VERSION + rb" (\d{3})(?=[ \t\r\n])")
_HTTP_ASK = rb"(%%s) ([^\r\n]{1,%d}) " % URL_MAX + _HTTP_VERSION + rb"\r?\n"
_HTTP_ASKED = re.compile(_HTTP_ASK % rb"[A-Za-z][A-Za-z0-9_.-]{0,31}")
_HTTP_ASKED_INSIDE = re.compile(_HTTP_ASK % rb"GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND")
_HTTP_ASK_END = re.compile(rb" " + _HTTP_VERSION + rb"\r?\n")
_HEAD_END = re.compile(rb"\n\r?\n")
_EOL = re.compile(rb"\r?\n")
_CHUNK = re.compile(rb"[ \t]*([0-9A-Fa-f]{1,15})[ \t]*(?:;[^\n]{0,4096})?\r?\n")
_ZLIB = {"gzip": 31, "x-gzip": 31, "deflate": 15}
_PACKED = {"zstd": "zst", "gzip": "gz", "x-gzip": "gz"}
_FILENAME = re.compile(r'filename\*\s*=\s*([^;\s]+)|filename\s*=\s*(?:"([^"]{0,1000})"|([^;\s]+))', re.I)
_BOUNDARY = re.compile(r'boundary="?([^";,]{1,200})', re.I)
_FORM_FIELD = re.compile(r'\b(name|filename)="([^"]{0,1000})"', re.I)
FORM_PARTS = 1000
H2_STARTS = b"PRI * HTTP/2.0"
NESTING = 3
WS_FILE = 1024
WS_FRAMES = 64 * MAX_ITEMS


def _dechunk(data, p, stop):
    """A chunked body at ``p``, read up to ``stop`` -> (body, where it ended, whole)"""
    out = bytearray()
    while True:
        counted = _CHUNK.match(data, p, stop)
        if counted is None:
            return bytes(out), p, False
        ln = int(counted.group(1), 16)
        p = counted.end()
        if ln == 0:
            end = _HEAD_END.search(data, p - 1, stop)
            return bytes(out), (end.end() if end else stop), True
        out += data[p:min(p + ln, stop)]
        if p + ln > stop:
            return bytes(out), stop, False
        eol = _EOL.match(data, p + ln, stop)
        p = eol.end() if eol else p + ln


def _inflate(body, wbits, room):
    """-> (bytes, whole): every member of a gzip body, bare deflate where zlib's wrapping is missing."""
    out = bytearray()
    while True:
        d = zlib.decompressobj(wbits)
        try:
            out += d.decompress(body, max(1, room - len(out)))
        except zlib.error:
            if wbits == 15 and not out:
                wbits = -15
                continue
            if not out:
                raise
            return bytes(out), False
        body = d.unused_data
        if not d.eof or wbits != 31 or body[:2] != b"\x1f\x8b" or len(out) >= room:
            return bytes(out), d.eof


def _unpack(body, encoding, room=CAP):
    """A body without its Content-Encoding, ``room`` bytes at most -> (bytes, the encoding they still have, whole)"""
    codings = [x for x in (x.strip().lower() for x in encoding.split(",")) if x not in ("", "identity")]
    whole = True
    while codings and whole and room > 0:
        wbits = _ZLIB.get(codings[-1])
        if wbits is None:
            break
        try:
            body, whole = _inflate(body, wbits, room)
        except zlib.error:
            break
        codings.pop()
    return body, ", ".join(codings), whole


def _http_heads(block):
    heads = []
    for row in block.split(b"\n", HEAD_ROWS)[:HEAD_ROWS]:
        k, sep, v = row.partition(b":")
        if sep:
            heads.append((k.strip().decode("latin-1"), v.strip().decode("latin-1")))
    return heads


def _status_line(data, at, here):
    """The first status line at or after ``at``, with ``here`` only one right at ``at`` -> (start, end, parts)"""
    while True:
        hit = _HTTP_STATUS.match(data, at) if here else _HTTP_STATUS.search(data, at)
        if hit is None:
            return None
        eol = data.find(b"\n", hit.end(), hit.end() + REASON_MAX)
        if eol >= 0:
            return hit.start(), eol + 1, [hit.group(1), hit.group(2), bytes(data[hit.end():eol]).strip()]
        if here:
            return None
        at = hit.end()


def _request_line(data, at, here):
    """The first request line at or after ``at``, with ``here`` only one right at ``at`` -> (start, end, parts).
    Past ``at`` one is found at the start of a line, or inside a line by one of the usual methods."""
    hit = _HTTP_ASKED.match(data, at) if here else None
    while hit is None and not here:
        tail = _HTTP_ASK_END.search(data, at)
        if tail is None:
            return None
        low = max(at, tail.end() - URL_MAX - 64)
        line = max(low, data.rfind(b"\n", low, tail.start()) + 1)
        hit = _HTTP_ASKED.match(data, line, tail.end()) or _HTTP_ASKED_INSIDE.search(data, line, tail.end())
        at = tail.end()
    return hit and (hit.start(), hit.end(), list(hit.groups()))


_HTTP_LINE = (_status_line, _request_line)


def _http_head(v, p, request):
    """The next message head at or after ``p`` -> the message without its body, or None.  Its ``after`` is the
    place in the talk of the last byte that was passed over to reach it, -1 if none was."""
    data = v.data
    line = _HTTP_LINE[request]
    got = line(data, p, True)
    end = None
    at = p
    while True:
        got = got or line(data, at, False)
        if got is None:
            return None
        s, a, first = got
        if end is None or end.start() < a - 1:
            end = _HEAD_END.search(data, a - 1)
            if end is None:
                return None
        if end.end() - s <= HEAD_MAX and v.whole(s, end.end()):
            break
        at, got = a, None
    heads = _http_heads(bytes(data[a:end.start()]))
    passed = s - p > 4 or bytes(data[p:s]).strip()
    return {"first": [x.decode("latin-1") for x in first], "heads": heads,
            "low": {k.lower(): x for k, x in heads}, "end": end.end(), "rank": v.order(s + 1),
            "after": v.order(s) if passed else -1, "body": b"", "whole": True, "coded": ""}


def _stated(low):
    """The Content-Length of a message, None if it gives none that can be read."""
    length = low.get("content-length", "")
    return int(length[:4000]) if length.isascii() and length.isdigit() else None


def _http_body(v, m, request):
    """Reads the body of ``m`` as far as it was captured in one piece -> where the next message is expected."""
    data, p = v.data, m["end"]
    stop = v.hole(p)
    length = _stated(m["low"])
    if "chunked" in m["low"].get("transfer-encoding", "").lower():
        m["body"], p, m["whole"] = _dechunk(data, p, stop)
    elif length is not None:
        m["body"] = bytes(memoryview(data)[p:min(p + length, stop)])
        m["whole"] = p + length <= stop
        p = min(p + length, len(data))
    elif not request:
        m["body"] = bytes(memoryview(data)[p:stop])
        m["whole"] = stop == len(data)
        p = len(data)
    return p


def _bodiless(answer, ask):
    code = answer["first"][1]
    method = ask["first"][0].upper() if ask else ""
    return code[:1] == "1" or code in ("204", "304") or method == "HEAD" or (method == "CONNECT" and code[:1] == "2")


def _hands_over(answer, ask):
    """Whether an answer ends the HTTP of its connection: it switches protocols or opens a tunnel."""
    code = answer["first"][1]
    return code == "101" or (code[:1] == "2" and ask is not None and ask["first"][0].upper() == "CONNECT")


def http_messages(v, request, pair=None):
    """The messages of one direction (a Side) in order.  ``pair`` is called with the head of each answer and
    gives the request it answers, or None.  Interim answers are left out; nothing is read after an answer
    that hands the connection over."""
    out = []
    p = 0
    for _ in range(MAX_ITEMS + 1):
        m = _http_head(v, p, request)
        if m is None:
            break
        code = "" if request else m["first"][1]
        ask = pair(m) if pair and not request else None
        p = m["next"] = m["end"] if not request and _bodiless(m, ask) else _http_body(v, m, request)
        if code[:1] != "1" or code == "101":
            out.append(m)
        if not request and _hands_over(m, ask):
            break
    return out


class _Pairs:
    """Gives each answer its request: the earliest one still open that was sent before the answer began.
    Where bytes were passed over nobody knows what was in them, so requests from before are closed."""

    def __init__(self, asks):
        self.asks = asks
        self.open = 0
        self.answered = -1
        self.end = float("inf")
        self.handed = None
        self.lone = []

    def _close(self, rank):
        while self.open < len(self.asks) and self.asks[self.open]["rank"] < rank:
            self.open += 1

    def take(self, answer):
        self._close(answer["after"])
        rank, code = answer["rank"], answer["first"][1]
        ask = self.asks[self.open] if self.open < len(self.asks) else None
        if ask is not None and ask["rank"] > rank:
            ask = None
        if ask is not None and ask["after"] >= 0 and ask["rank"] < self.answered:
            self._close(rank)
            ask = None
        if _hands_over(answer, ask):
            self.end = rank
            self.handed = (ask, answer)
        elif code[:1] == "1":
            return ask
        self.answered = rank
        if ask is None:
            self.lone.append(answer)
        else:
            ask["answer"] = answer
            self.open += 1
        return ask


def _http_sides(t):
    """(the side that asks, the side that answers): told from the bytes where the flow's own direction does not fit."""
    c, s = Side(t, 0), Side(t, 1)
    if _request_line(c.data, 0, False) is None and (_request_line(s.data, 0, False) or _status_line(c.data, 0, False)):
        return s, c
    return c, s


def _codings(low):
    """The codings on a body in the order they were put on: those of the content, then those of the transfer
    without its chunking."""
    passed = [x.strip() for x in low.get("transfer-encoding", "").split(",") if x.strip().lower() != "chunked"]
    return ", ".join(x for x in [low.get("content-encoding", "")] + passed if x)


def _decode(messages, room):
    """Takes the codings off the bodies, ``room`` bytes in all -> what is left of the room."""
    for m in messages:
        coded = _codings(m["low"]) if m["body"] else ""
        if coded:
            m["body"], m["coded"], whole = _unpack(m["body"], coded, room)
            m["whole"] = m["whole"] and whole
            room -= len(m["body"])
    return room


def _http_file(name, body, kind, url, whole, coded=""):
    """A body as a file; one that still has its Content-Encoding says so in its name and type."""
    if coded:
        outer = coded.rsplit(", ", 1)[-1]
        name = "%s.%s" % (name, _PACKED.get(outer, outer))
        kind = "%s not decoded" % coded
    return file_item(name, body, kind, [["url", url], ["complete", "" if whole else "no"], ["encoded", coded]])


def digest_login(rest, method, where):
    """A Digest answer to a challenge -> a login item with what a password guess is checked against, or None."""
    kv = {k.lower(): q or v for k, q, v in _SIP_PARAM.findall(rest)}
    if not kv.get("response"):
        return None
    return item("login", "%s / digest response" % (kv.get("username") or "?"), where,
                [["user", kv.get("username", "")], ["realm", kv.get("realm", "")], ["method", method],
                 ["uri", kv.get("uri", "")], ["nonce", kv.get("nonce", "")], ["response", kv["response"]],
                 ["algorithm", kv.get("algorithm", "")], ["qop", kv.get("qop", "")],
                 ["cnonce", kv.get("cnonce", "")], ["nc", kv.get("nc", "")]])


def token_user(token):
    """The user a JSON Web Token names, '' if it is not one."""
    parts = token.split(".")
    if len(parts) != 3 or len(parts[1]) > 16384:
        return ""
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, binascii.Error):
        return ""
    if not isinstance(claims, dict):
        return ""
    return str(next((claims[k] for k in ("preferred_username", "upn", "email", "unique_name", "sub") if claims.get(k)), ""))


def token_login(user, token, scheme, where):
    return item("login", "%s / %s token" % (user or token_user(token) or "?", scheme), where,
                [["user", user or token_user(token)], ["token", token]])


def _http_logins(low, host, proxy="", method="", status="", proto="HTTP"):
    out = []
    for key, proxied, no in (("authorization", "", "401"), ("proxy-authorization", proxy or host, "407")):
        scheme, _, cred = low.get(key, "").partition(" ")
        scheme, cred = scheme.lower(), cred.strip()
        said = "%s %s %s%s" % (proto, "proxy" if proxied else scheme.capitalize(), proxied or host, " refused" if status == no else "")
        if scheme == "basic":
            user, _, pw = b64(cred.encode("latin-1")).decode("latin-1").partition(":")
            out.append(login(user, pw, said))
        elif scheme == "digest":
            out += [x for x in (digest_login(cred, method, said),) if x]
        elif scheme == "bearer" and cred:
            out.append(token_login("", cred, "bearer", said))
    return out


def _form(url, host, pairs):
    """The fields of a form, with the login they hold."""
    out = [item("form", url, "%d fields" % len(pairs), pairs)]
    pw = [v for k, v in pairs if re.search(r"pass|pwd", k, re.I)]
    if pw:
        user = [v for k, v in pairs if re.search(r"user|login|mail|name|^log$", k, re.I)]
        out.append(login(user[0] if user else "", pw[0], "HTTP form %s" % host))
    return out


def _form_parts(body, kind, whole):
    """The parts of a multipart/form-data body -> [(field, file name, type, content, whether all of it is there)]"""
    mark = _BOUNDARY.search(kind)
    if mark is None:
        return []
    edge = re.compile(rb"\r\n--" + re.escape(mark.group(1).strip().encode("latin-1")) + rb"(?=--|[ \t]*\r\n)")
    pieces = edge.split(b"\r\n" + body, FORM_PARTS + 1)[1:]
    out = []
    for n, piece in enumerate(pieces[:FORM_PARTS]):
        head, split, content = piece.partition(b"\r\n\r\n")
        if piece[:2] == b"--" or not split:
            break
        low = {k.lower(): v for k, v in _http_heads(head)}
        said = dict((k.lower(), v) for k, v in _FORM_FIELD.findall(low.get("content-disposition", "")))
        named = disposition_name(low.get("content-disposition", "")) if "filename" in said else None
        out.append((said.get("name", ""), named, low.get("content-type", "").split(";")[0], content,
                    whole or n + 1 < len(pieces)))
    return out


def _uploaded(parts, url, host):
    """A multipart form: each file it carried by its name, the other fields as the form."""
    pairs = [(field, txt(content, 4000, True)) for field, name, _, content, _ in parts if name is None]
    out = _form(url, host, pairs) if pairs else []
    for field, name, kind, content, whole in parts:
        if name is not None:
            out.append(file_item(name or field or "upload", content, kind,
                                 [["url", url], ["field", field], ["complete", "" if whole else "no"]]))
    return out


def _http_sent(url, host, path, low, body, whole, coded=""):
    """The items of a request's body: a form with its login and its files, or the upload as a file."""
    if not body:
        return []
    kind = low.get("content-type", "")
    parts = _form_parts(body, kind, whole) if "multipart/form-data" in kind.lower() and not coded else []
    if parts:
        return _uploaded(parts, url, host)
    if "x-www-form-urlencoded" not in kind or len(body) >= 65536 or coded:
        return [_http_file("upload-" + clean_name(path.split("?")[0], "body"), body, kind.split(";")[0], url, whole, coded)]
    return _form(url, host, parse_qsl(body.decode("latin-1"), keep_blank_values=True))


def _http_got(name, url, low, kind, body, whole, coded):
    """The file an answer carried, named by the answer itself where it gives a name."""
    if not body:
        return []
    return [_http_file(disposition_name(low.get("content-disposition", "")) or name, body, kind, url, whole, coded)]


def _exchange(ask, answer, fallback, peer=""):
    """The items of one request and its answer; either may be missing from the capture.  ``peer`` is who
    was asked: the proxy, if a login is meant for one."""
    low = ask["low"] if ask else {}
    host = low.get("host", "") or fallback
    path = ask["first"][1] if ask else ""
    url = "http://%s%s" % (host, path) if path.startswith("/") else path
    back = answer["low"] if answer else {}
    kind = back.get("content-type", "").split(";")[0]
    info = "no answer"
    if answer:
        info = " ".join(x for x in (answer["first"][1], kind, answer["coded"] and "%s not decoded" % answer["coded"],
                                    size(len(answer["body"])) if answer["body"] else "",
                                    "" if answer["body"] or answer["whole"] else "body missing") if x)
    fields = ([["> " + k, v] for k, v in ask["heads"]] if ask else []) + \
        ([["< " + k, v] for k, v in answer["heads"]] if answer else [])
    out = [item("http", "%s %s" % (ask["first"][0], url) if ask else "answer without request", info, fields)]
    if ask:
        out += _http_logins(low, host, peer, ask["first"][0], answer["first"][1] if answer else "")
        out += _http_sent(url, host, path, low, ask["body"], ask["whole"], ask["coded"])
        name = said_name(path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]) or host
    else:
        name = ".".join(x for x in ("answer", clean_name(kind.rsplit("/", 1)[-1].split("+")[0], "")) if x)
    if answer:
        out += _http_got(name, url, back, kind, answer["body"], answer["whole"], answer["coded"])
    return out


def _unmasked(body, key):
    pad = (key * (len(body) // 4 + 1))[:len(body)]
    return (int.from_bytes(body, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(body), "big")


def _ws_frames(v):
    """The whole frames of one direction up to its first hole -> (place, first byte, payload without its mask)"""
    data, p, n = v.data, 0, v.hole(0)
    for _ in range(WS_FRAMES):
        if p + 2 > n:
            return
        ln, q = data[p + 1] & 0x7F, p + 2
        if ln > 125:
            wide = 2 if ln == 126 else 8
            ln, q = int.from_bytes(data[q:q + wide], "big"), q + wide
        key = bytes(data[q:q + 4]) if data[p + 1] & 0x80 else b""
        q += len(key)
        if q + ln > n:
            return
        body = bytes(data[q:q + ln])
        yield p, data[p], _unmasked(body, key) if key else body
        p = q + ln


def _ws_messages(v, deflated, fresh, room):
    """The messages of one direction and its close -> [(order, opcode, payload), ...]; fragments are joined
    and a deflated message is inflated, with a new window for each if ``fresh``."""
    out, parts, kind, packed, start = [], [], 0, False, 0
    unpack = zlib.decompressobj(-15) if deflated else None
    for at, first, body in _ws_frames(v):
        code = first & 0x0F
        if code == 8:
            out.append((v.order(at + 1), code, body))
            break
        if code > 8:
            continue
        if code:
            parts, kind, packed, start = [], code, bool(first & 0x40) and deflated, at
        parts.append(body)
        if not first & 0x80 or not kind:
            continue
        whole = b"".join(parts)
        if packed:
            try:
                whole = unpack.decompress(whole + b"\x00\x00\xff\xff", max(1, room))
            except zlib.error:
                break
            unpack = zlib.decompressobj(-15) if fresh else unpack
        out.append((v.order(start + 1), kind, whole))
        room -= len(whole)
        parts, kind = [], 0
        if len(out) > MAX_ITEMS or room <= 0:
            break
    return out


def _ws_item(n, kind, body, side):
    said = "<" if side else ">"
    if kind == 8:
        return item("ws", "%s close %s" % (said, int.from_bytes(body[:2], "big") if len(body) >= 2 else ""), body[2:])
    if kind == 1:
        text = body.decode("utf-8", "replace")
        return item("ws", "%s %s" % (said, text), "text %s" % size(len(body)), [["text", text]],
                    data=body if len(text) > 4000 else None, name="message-%d.txt" % n)
    if len(body) < WS_FILE:
        return item("ws", "%s binary" % said, size(len(body)), [["hex", body.hex()]])
    return file_item("message-%d.%s" % (n, sniff(body) or "bin"), body, "websocket",
                     [["from", "server" if side else "client"]])


def websocket(t, extensions, ctx):
    """The messages that follow a WebSocket handshake: text as it reads, binary to save when it is large."""
    deflated = "permessage-deflate" in extensions
    rows = []
    for side, who in enumerate(("client", "server")):
        fresh = who + "_no_context_takeover" in extensions
        rows += [(row, side) for row in _ws_messages(Side(t, side), deflated, fresh, ctx.room)]
    rows.sort(key=lambda found: found[0][0])
    out = []
    for n, ((_, kind, body), side) in enumerate(rows[:MAX_ITEMS], 1):
        out.append(_ws_item(n, kind, body, side))
        ctx.room -= len(body)
    return out


def _h2_upgraded(t, ask, ctx):
    """HTTP/2 after ``Upgrade: h2c``: the request that asked for it is stream 1."""
    msgs = tlsdec.h2_messages(t.data[0], t.data[1])
    for m in msgs:
        if m["stream"] == 1 and not m["request_headers"]:
            m.update(method=ask["first"][0], path=ask["first"][1], scheme="http", request_body=ask["body"],
                     authority=ask["low"].get("host", ""), request_headers=[(k.lower(), v) for k, v in ask["heads"]])
    inner = copy.copy(ctx)
    out = h2(msgs, inner)
    ctx.room = inner.room
    return out


def _handed(c, s, ask, answer, ctx):
    """Items of what a connection carries once HTTP has handed it over: a tunnel, WebSocket or HTTP/2."""
    if ask is None:
        return []
    starts = [0, 0]
    starts[c.side], starts[s.side] = c.sent(ask["next"]), s.sent(answer["next"])
    rest = _after(c.t, starts, c.side)
    if answer["first"][1] != "101":
        return _carried(rest, ctx, ask["first"][1])
    switched = answer["low"].get("upgrade", "").lower()
    if switched == "websocket":
        return websocket(rest, answer["low"].get("sec-websocket-extensions", "").lower(), ctx)
    return _h2_upgraded(rest, ask, ctx) if switched == "h2c" else []


def http(t, ctx):
    out = ctx.found = []
    c, s = _http_sides(t)
    if c.data.startswith(H2_STARTS):
        return h2(tlsdec.h2_messages(c.data, s.data), ctx)
    asks = http_messages(c, True)
    pairs = _Pairs(asks)
    answers = http_messages(s, False, pairs.take)
    ctx.room = _decode(answers, _decode(asks, ctx.room))
    rows = [(m["rank"], m, m.get("answer")) for m in asks if m["rank"] < pairs.end] + \
        [(m["rank"], None, m) for m in pairs.lone]
    peer = ctx.client if c.side else ctx.server
    for _, ask, answer in sorted(rows, key=lambda row: row[0]):
        out += _exchange(ask, answer, ctx.name or peer, peer)
        if len(out) > MAX_ITEMS:
            break
    if pairs.handed:
        out += _handed(c, s, *pairs.handed, ctx)
    out += ntlm_items(*(_http_ntlm(side.data) for side in (c, s)))
    return out


def _http_ntlm(data):
    """The NTLM messages in the Authorization and WWW-Authenticate headers of one side."""
    found = (b64(raw) for raw in re.findall(rb"(?:NTLM|Negotiate) ([A-Za-z0-9+/=]{40,})", bytes(data[:1 << 20]))[:50])
    return [blob[blob.find(b"NTLMSSP\x00"):] for blob in found if b"NTLMSSP\x00" in blob]


def tls_handshakes(data):
    """Handshake messages of one direction, up to where encryption starts -> [(type, body)]"""
    m = re.search(rb"\x16\x03[\x00-\x04]..[\x01\x02\x0b]", data[:65536], re.S)
    if not m:
        return []
    p, n = m.start(), len(data)
    hs = bytearray()
    while p + 5 <= n and data[p + 1] == 3:
        ln = (data[p + 3] << 8) | data[p + 4]
        if data[p] == 22:
            hs += data[p + 5:p + 5 + ln]
        elif data[p] != 21:
            break
        p += 5 + ln
    out = []
    q = 0
    while q + 4 <= len(hs):
        ln = int.from_bytes(hs[q + 1:q + 4], "big")
        if q + 4 + ln > len(hs):
            break
        out.append((hs[q], bytes(hs[q + 4:q + 4 + ln])))
        q += 4 + ln
    return out


def _hello_extras(b, client):
    """ALPN names, offered versions and cipher list of a hello body."""
    alpn, vers, ciphers = [], [], []
    try:
        p = 35 + b[34]
        if client:
            cl = (b[p] << 8) | b[p + 1]
            ciphers = [(b[i] << 8) | b[i + 1] for i in range(p + 2, p + 2 + cl, 2)]
            p += 2 + cl
            p += 1 + b[p]
        else:
            ciphers = [(b[p] << 8) | b[p + 1]]
            p += 3
        end = min(len(b), p + 2 + ((b[p] << 8) | b[p + 1]))
        p += 2
        while p + 4 <= end:
            kind, ln = (b[p] << 8) | b[p + 1], (b[p + 2] << 8) | b[p + 3]
            d = b[p + 4:p + 4 + ln]
            p += 4 + ln
            if kind == 16 and ln >= 3:
                q = 2
                while q < len(d):
                    alpn.append(d[q + 1:q + 1 + d[q]].decode("latin-1"))
                    q += 1 + d[q]
            elif kind == 43:
                start = 1 if client else 0
                vers = [(d[i] << 8) | d[i + 1] for i in range(start, len(d) - 1, 2)]
    except IndexError:
        pass
    return alpn, [v for v in vers if not fp.grease(v)], [c for c in ciphers if not fp.grease(c)]


def cert_item(der, when):
    c = x509.parse(der)
    if c is None:
        return None
    notes = []
    if c["self_signed"]:
        notes.append("self-signed")
    if c["t1"] is not None and when > c["t1"]:
        notes.append("expired")
    if c["t0"] is not None and when < c["t0"]:
        notes.append("not yet valid")
    if c["signature"] in x509.WEAK:
        notes.append("weak signature")
    return item("cert", c["cn"], " · ".join(x for x in (
        (c["issuer_cn"] or c["issuer"]) if not c["self_signed"] else "", "%s – %s" % (c["not_before"][:10], c["not_after"][:10]),
        c["key"], ", ".join(notes)) if x), [
        ["subject", c["subject"]], ["issuer", c["issuer"]], ["names", ", ".join(c["san"])],
        ["valid from", c["not_before"]], ["valid to", c["not_after"]], ["key", c["key"]],
        ["signature", c["signature"]], ["serial", c["serial"]], ["ca", "yes" if c["ca"] else ""],
        ["sha256", c["sha256"]], ["sha1", c["sha1"]], ["note", ", ".join(notes)]],
        data=x509.pem(c["der"]), name=clean_name(c["cn"].replace("\\", ""), "cert") + ".pem")


def tls(t, ctx):
    return _handshake([message for side in (0, 1) for message in tls_handshakes(t.data[side])], ctx)


def _over_dtls(h, version, *names):
    """JA4 begins with the transport and its version: fingerprints of a hello that came in DTLS."""
    for name in names:
        h[name] = "d" + _JA4_DTLS.get(version, "00") + h[name][3:]


def _handshake(messages, ctx, quic=False, dtls=False):
    """The items of the hellos and certificates among handshake messages."""
    out = []
    for kind, body in messages:
        if kind == 1:
            h = fp.client_hello(body, quic)
            if h:
                alpn, vers, ciphers = _hello_extras(body, True)
                if dtls:
                    _over_dtls(h, min([v for v in vers if v in _JA4_DTLS] or [int.from_bytes(body[:2], "big")]), "ja4", "ja4_raw")
                out.append(item("tls", "client hello " + (h["sni"] or ""), h["ja4"], [
                    ["sni", h["sni"]], ["alpn", ", ".join(alpn)],
                    ["versions", ", ".join(_TLS_VER.get(v, "%04x" % v) for v in vers)],
                    ["ciphers", " ".join(_CIPHERS.get(c, "%04x" % c) for c in ciphers)],
                    ["ja4", h["ja4"]], ["ja4 string", h["ja4_raw"]], ["ja3", h["ja3"]], ["ja3 string", h["ja3_raw"]]]))
        elif kind == 2:
            h = fp.server_hello(body, quic)
            if h:
                alpn, _, ciphers = _hello_extras(body, False)
                if dtls:
                    _over_dtls(h, h["version"], "ja4s", "ja4s_raw")
                name = _CIPHERS.get(ciphers[0], "%04x" % ciphers[0]) if ciphers else ""
                out.append(item("tls", "server hello " + _TLS_VER.get(h["version"], "%04x" % h["version"]), name, [
                    ["version", _TLS_VER.get(h["version"], "%04x" % h["version"])], ["cipher", name],
                    ["alpn", ", ".join(alpn)], ["ja4s", h["ja4s"]], ["ja4s string", h["ja4s_raw"]],
                    ["ja3s", h["ja3s"]], ["ja3s string", h["ja3s_raw"]]]))
        elif kind == 11 and len(body) >= 3:
            p, end = 3, min(len(body), 3 + int.from_bytes(body[0:3], "big"))
            while p + 3 <= end and len(out) < 40:
                ln = int.from_bytes(body[p:p + 3], "big")
                got = cert_item(body[p + 3:p + 3 + ln], ctx.t0)
                if got:
                    out.append(got)
                p += 3 + ln
    return out


def _ssh_side(data):
    """-> (banner, {message number: payload}) for what is sent before encryption starts."""
    e = data.find(b"\n")
    if e < 0 or not data.startswith(b"SSH-"):
        return "", {}
    banner = txt(data[:e])
    p, n = e + 1, len(data)
    msgs = {}
    for _ in range(16):
        if p + 6 > n:
            break
        ln = int.from_bytes(data[p:p + 4], "big")
        pad = data[p + 4]
        if not 2 <= ln <= 65536 or pad + 1 >= ln or p + 4 + ln > n:
            break
        payload = bytes(data[p + 5:p + 4 + ln - pad])
        msgs.setdefault(payload[0], payload)
        p += 4 + ln
        if payload[0] == 21:
            break
    return banner, msgs


def _name_lists(payload):
    out = []
    p = 17
    for _ in range(10):
        if p + 4 > len(payload):
            break
        ln = int.from_bytes(payload[p:p + 4], "big")
        out.append(payload[p + 4:p + 4 + ln].decode("latin-1"))
        p += 4 + ln
    return out


_SSH_KEY_TYPE = re.compile(rb"(ssh|ecdsa-sha2|sk-ssh|sk-ecdsa-sha2|rsa-sha2|x509v3|pgp)-[-0-9A-Za-z@._]{1,56}\Z")


_CERT_KEY_FIELDS = {"ssh-rsa": 2, "ssh-dss": 4, "ssh-ed25519": 1, "sk-ssh-ed25519@openssh.com": 2,
                    "sk-ecdsa-sha2-nistp256@openssh.com": 3}
_CERT = "-cert-v01@openssh.com"


def _ssh_strings(blob, p, n):
    """Up to ``n`` SSH strings from ``p`` on -> ([string, ...], where they end)"""
    out = []
    while len(out) < n and p + 4 <= len(blob):
        ln = int.from_bytes(blob[p:p + 4], "big")
        out.append(blob[p + 4:p + 4 + ln])
        p += 4 + ln
    return out, p


def _cert_key(blob, base):
    """An OpenSSH certificate -> (the blob of the key it certifies, its fields)."""
    head, start = _ssh_strings(blob, 0, 2)
    parts, end = _ssh_strings(blob, start, _CERT_KEY_FIELDS.get(base, 2))
    names, _ = _ssh_strings(blob, end + 12, 2)
    principals = _ssh_strings(names[1], 0, 256)[0] if len(names) > 1 else []
    key = len(base).to_bytes(4, "big") + base.encode("latin-1") + bytes(blob[start:end])
    return key, [base.encode("latin-1")] + parts, [
        ["key id", names[0].decode("latin-1") if names else ""], ["principals", ", ".join(x.decode("latin-1") for x in principals)]]


def host_key(blob):
    """SSH public key blob -> item; None for what does not begin with the name of a key type.  A certificate
    is shown by the fingerprint of the key it certifies."""
    parts, _ = _ssh_strings(blob, 0, 8)
    if not parts or not _SSH_KEY_TYPE.match(parts[0]):
        return None
    kind = parts[0].decode("latin-1")
    key, extra = blob, []
    if kind.endswith(_CERT):
        key, parts, extra = _cert_key(blob, kind[:-len(_CERT)])
    bits = ""
    if parts[0] == b"ssh-rsa" and len(parts) >= 3:
        bits = " %d" % (len(parts[2].lstrip(b"\x00")) * 8)
    sha = "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode("ascii").rstrip("=")
    md5 = hashlib.md5(key, usedforsecurity=False).hexdigest()
    line = "%s %s\n" % (kind, base64.b64encode(blob).decode("ascii"))
    return item("key", "%s%s %s" % (kind, bits, sha), "host certificate" if extra else "host key", [
        ["type", kind + bits], ["sha256", sha], ["md5", ":".join(md5[i:i + 2] for i in range(0, 32, 2))]] + extra +
        [["public key", line.strip()]], data=line.encode("ascii"), name="host_cert.pub" if extra else "host_key.pub")


def ssh(t, ctx):
    out = []
    sides = [_ssh_side(t.data[0]), _ssh_side(t.data[1])]
    lists = [_name_lists(m[20]) if 20 in m else [] for _, m in sides]
    for side, who in ((0, "client"), (1, "server")):
        banner, msgs = sides[side]
        if not banner:
            continue
        fields = []
        ls = lists[side]
        if len(ls) >= 8:
            pick = (0, 2, 4, 6) if side == 0 else (0, 3, 5, 7)
            fields.append(["hassh" if side == 0 else "hassh server",
                           hashlib.md5(";".join(ls[i] for i in pick).encode("latin-1")).hexdigest()])
            for label, i in (("kex", 0), ("host key types", 1), ("ciphers", 2 + side), ("macs", 4 + side),
                             ("compression", 6 + side)):
                fields.append([label, ls[i]])
        out.append(item("ssh", "%s %s" % (who, banner), fields[0][1] if fields else "", fields))
    if len(lists[0]) >= 8 and len(lists[1]) >= 8:
        chosen = []
        for label, i, j in (("kex", 0, 0), ("host key", 1, 1), ("cipher", 2, 2), ("mac", 4, 4)):
            theirs = lists[1][j].split(",")
            got = [a for a in lists[0][i].split(",") if a in theirs]
            chosen.append([label, got[0] if got else ""])
        out.append(item("ssh", "agreed " + chosen[2][1], chosen[0][1], chosen))
    for number in (31, 33):
        payload = sides[1][1].get(number)
        if payload and len(payload) > 5:
            ln = int.from_bytes(payload[1:5], "big")
            key = host_key(payload[5:5 + ln]) if 0 < ln <= len(payload) - 5 else None
            if key:
                out.append(key)
                break
    return out


_FTP_MOVES = {"RETR": "download", "STOR": "upload", "APPE": "upload", "STOU": "upload", "LIST": "listing",
              "NLST": "listing", "MLSD": "listing"}


_HOSTPORT = re.compile(r"(?<!\d)" + ",".join([r"(\d{1,3})"] * 6) + r"(?!\d)")


def _hostport(text):
    m = _HOSTPORT.search(text)
    if not m:
        return None
    v = [int(x) for x in m.groups()]
    if max(v) > 255:
        return None
    return "%d.%d.%d.%d" % tuple(v[:4]), v[4] * 256 + v[5]


def _said(t):
    """(side, line, when it arrived if that is known) for the lines of a talk, in the order they were said."""
    at = [0, 0]
    for side, chunk in t.chunks:
        p = at[side]
        at[side] += len(chunk)
        for raw in bytes(chunk).split(b"\n", 20000)[:20000]:
            line = raw.rstrip(b"\r")
            if line:
                yield side, line, t.time(side, p)
            p += len(raw) + 1


def _ftp_moves(t, ctx, out):
    """The transfers of an FTP session -> ([command, argument, announcement, offset], when each announcement was
    made, notes); logins go to ``out``.  An announcement is (address, port, the peer's address, its number)."""
    user = where = None
    rest = 0
    moves, times, notes = [], [], []

    def announced(end, peer, when):
        if end is None:
            return None
        times.append(when)
        return end + (peer, len(times) - 1)

    for side, raw, when in _said(t):
        line = raw.decode("latin-1")
        if side == 0:
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
            elif cmd == "PASS":
                out.append(login(user, arg, "FTP %s" % ctx.server))
            elif cmd == "PORT":
                where = announced(_hostport(arg), ctx.client, when)
            elif cmd == "EPRT":
                part = arg.split(arg[:1]) if arg else []
                where = announced((part[2], int(part[3])) if len(part) >= 4 and part[3].isdigit() and
                                  len(part[3]) < 6 else None, ctx.client, when)
            elif cmd == "REST":
                rest = int(arg) if arg.isdigit() and len(arg) < 20 else 0
            elif cmd in _FTP_MOVES:
                moves.append((cmd, arg, where, rest))
                where, rest = None, 0
            elif cmd in ("CWD", "MKD", "RMD", "DELE", "RNFR", "RNTO", "SITE", "TYPE"):
                notes.append(line)
        elif line[:3] == "227":
            where = announced(_hostport(line), ctx.server, when)
        elif line[:3] == "229":
            m = re.search(r"\|\|\|(\d{1,5})\|", line)
            where = announced((ctx.server, int(m.group(1))) if m else None, ctx.server, when)
        elif line[:3] in ("220", "215") and len(notes) < 40:
            notes.append(line)
    return moves, times, notes


def _ftp_flows(ctx, moves, times):
    """The data connection of each transfer: the first one to the announced end, or to that port at the peer,
    that starts between its announcement and the next; none is given twice.  -> [flow or None, ...]"""
    wanted = {(end[i], end[1]) for _, _, end, _ in moves if end for i in (0, 2)}
    known = ctx.flows_at(wanted) if wanted else {}
    t0 = ctx.session.store.t0
    taken, start, out = set(), {}, []
    for _, _, end, _ in moves:
        flow = None
        if end:
            since = times[end[3]] if times[end[3]] is not None else ctx.t0
            until = next((w for w in times[end[3] + 1:end[3] + 2] if w is not None), math.inf)
            for key in ((end[0], end[1]), (end[2], end[1])):
                flows = known.get(key, ())
                k = start.get(key, 0)
                while k < len(flows) and (t0[flows[k]] < since or flows[k] in taken):
                    k += 1
                start[key] = k
                if k < len(flows) and t0[flows[k]] <= until:
                    flow = flows[k]
                    taken.add(flow)
                    break
        out.append(flow)
    return out


def _ftp_data(ctx, flow, room):
    """What an FTP data connection carried, looked at up to ``room`` bytes -> (words for the item, fields, whether
    it can be saved, bytes looked at).  A TLS connection counts only when the keys open it."""
    session = ctx.session
    sealed = session.store.app[flow] == TLS
    if sealed and not len(getattr(session, "keys", None) or ()):
        return ["data connection encrypted"], [], False, 0
    cap = min(CAP, max(room, DATA_LOOK))
    t, r = clear(session, ctx.reader, flow, cap)
    if sealed and (r is None or not r.ok):
        return ["data connection encrypted"], [], False, t.bytes
    opened = [["data connection", "decrypted"]] if sealed else []
    stopped = r.why if sealed else ""
    if t.cut and cap < CAP and not stopped:
        return [], opened, True, t.bytes
    data = max(t.data, key=len)
    flaws = [w for w in ("%s missing" % size(t.lost) if t.lost else "", "decryption stopped" if stopped else "") if w]
    whole = not (flaws or t.cut)
    return [("first %s only" if t.cut else "%s") % size(len(data))] + flaws, opened + [
        ["bytes seen", str(len(data))], ["missing", size(t.lost) if t.lost else ""], ["complete", "" if whole else "no"],
        ["sha256", hashlib.sha256(data).hexdigest() if whole else ""]], True, t.bytes


def ftp(t, ctx):
    out = []
    moves, times, notes = _ftp_moves(t, ctx, out)
    if notes:
        out.append(item("ftp", notes[0], "", [["", n] for n in notes[1:200]]))
    moves = moves[:MAX_ITEMS]
    room = ctx.cap
    for (cmd, arg, end, rest), flow in zip(moves, _ftp_flows(ctx, moves, times)):
        kind = "file" if _FTP_MOVES[cmd] != "listing" else "ftp"
        text = arg if kind == "file" else ("%s %s" % (cmd, arg)).strip()
        words, fields, kept, looked = (["data not captured"], [], False, 0) if flow is None else _ftp_data(ctx, flow, room)
        room -= looked
        if rest:
            words.append("from byte %d" % rest)
            fields = [f for f in fields if f[0] not in ("complete", "sha256")] + [["starts at byte", str(rest)], ["complete", "no"]]
        out.append(item(kind, text or cmd, ", ".join([_FTP_MOVES[cmd]] + words),
                        [["command", "%s %s" % (cmd, arg)], ["data at", "%s:%d" % end[:2] if end else ""],
                         ["data flow", str(flow) if flow is not None else ""]] + fields,
                        name=arg or cmd.lower(), ref=flow if kept else None))
    return out


class _Turns:
    """What the server had last said each time the client took the word."""

    def __init__(self, t):
        self.heard = {}
        sent = 0
        for n, (side, chunk) in enumerate(t.chunks):
            if side:
                continue
            if n and t.chunks[n - 1][0]:
                self.heard[sent] = bytes(t.chunks[n - 1][1][-1024:]).rstrip(b"\r\n").rsplit(b"\n", 1)[-1]
            sent += len(chunk)

    def before(self, pos):
        """The server's last line if the client's byte at ``pos`` is the first it sent after listening, else None."""
        return self.heard.get(pos)


def _b64_strict(raw):
    try:
        return base64.b64decode(bytes(raw).strip(), validate=True)
    except (binascii.Error, ValueError):
        return None


class _Sasl:
    """A PLAIN or LOGIN exchange as the client says it.  ``more`` matches the line with which the server asks
    for the next one; the logins go to ``out``."""

    def __init__(self, more, where, out):
        self.more, self.where, self.out = more, where, out
        self.open = False
        self.how = b""
        self.said = []
        self.challenge = ""

    def begin(self, how, first=b"", cut=False):
        """The command that names the mechanism, with the answer it may carry along."""
        self.how = how.upper()
        self.open, self.said, self.challenge = self.how in _SASL_READ, [], ""
        if self.open and first and first != b"=":
            self._add(first, cut)

    def took(self, line, answer, cut=False):
        """A client line while the exchange is open: was it part of it?  ``answer`` is what the server said
        before it, None if that is not known; ``cut`` says that a hole of the capture ends the line."""
        if answer is not None and not self.more.match(answer):
            self.open = False
            return False
        if answer is not None:
            asked = _b64_strict(answer[self.more.match(answer).end():].strip())
            self.challenge = asked.decode("latin-1") if asked else ""
        if line.strip() == b"*":
            self.open = False
            return True
        return self._add(line, cut)

    def _add(self, line, cut):
        """One line of the exchange.  A cut one counts as far as it goes and is marked, unless its padding shows
        that it is whole."""
        sent = line.strip()
        mark = "…" if cut and not sent.endswith(b"=") else ""
        raw = _b64_strict(sent[:len(sent) & -4] if mark else sent)
        self.open = raw is not None
        if not self.open:
            return False
        self.said.append(raw.decode("latin-1") + mark)
        if self.how == b"LOGIN":
            if len(self.said) == 2:
                self.open = False
                self.out.append(login(self.said[0], self.said[1], self.where))
            return True
        self.open = False
        found = self._found(self.said[-1])
        if found:
            self.out.append(found)
        return found is not None

    def _found(self, said):
        """The login of a one-step mechanism, None if ``said`` is not one."""
        if self.how == b"PLAIN":
            part = said.split("\x00")
            return login(part[1], part[2], self.where) if len(part) == 3 else None
        if self.how == b"CRAM-MD5":
            user, _, digest = said.rpartition(" ")
            return item("login", "%s / CRAM-MD5 digest" % (user or "?"), self.where,
                        [["user", user], ["challenge", self.challenge], ["digest", digest]]) if user else None
        pairs = dict(p.partition("=")[::2] for p in said.split("\x01") if "=" in p)
        user = pairs.get("user") or (re.findall(r"(?:^|,)a=([^,]*)", said.split("\x01")[0]) or [""])[0]
        token = pairs.get("auth", "").partition(" ")[2]
        return token_login(user, token, self.how.decode("ascii"), self.where) if token else None


_SASL_READ = (b"PLAIN", b"LOGIN", b"CRAM-MD5", b"XOAUTH2", b"OAUTHBEARER")
_SMTP_MORE = re.compile(rb"334")
_PLUS_MORE = re.compile(rb"\+(?!OK)")
_BDAT = re.compile(rb"BDAT +(\d{1,12})( +LAST)?\s*\Z", re.I)


def mail_items(raw, where, stuffed=True):
    raw = bytes(raw).replace(b"\r\n..", b"\r\n.") if stuffed else bytes(raw)
    out = []
    try:
        m = email.message_from_bytes(raw)

        def head(key):
            try:
                return str(email.header.make_header(email.header.decode_header(m.get(key, ""))))
            except Exception:
                return str(m.get(key, ""))

        text = ""
        files = []
        for part in m.walk():
            if part.is_multipart():
                continue
            body = part.get_payload(decode=True) or b""
            name = said_name(part.get_filename() or "")
            if name or "attachment" in str(part.get("Content-Disposition", "")):
                files.append(file_item(name or "attachment", body, part.get_content_type(),
                                       [["mail", head("Subject")]]))
            elif not text and part.get_content_type() == "text/plain":
                text = body.decode(part.get_content_charset() or "utf-8", "replace")
        subject = head("Subject")
        out.append(item("mail", subject or "(no subject)", "%s → %s" % (head("From"), head("To")), [
            ["from", head("From")], ["to", head("To")], ["cc", head("Cc")], ["subject", subject],
            ["date", head("Date")], ["message id", head("Message-ID")],
            ["agent", head("User-Agent") or head("X-Mailer")], ["size", size(len(raw))], ["text", text[:2000]]],
            data=raw, name=clean_name(subject, "mail") + ".eml"))
        out += files
    except Exception:
        out.append(item("mail", "message", where, [["size", size(len(raw))]], data=raw, name="mail.eml"))
    return out


def smtp(t, ctx):
    out = []
    c = t.data[0]
    p, n = 0, len(c)
    frm, to = "", []
    pieces = []
    turns = _Turns(t)
    holes = [at for at, _ in t.gaps[0]]
    sasl = _Sasl(_SMTP_MORE, "SMTP %s" % ctx.server, out)

    def mail(body, stuffed):
        got = mail_items(body, "SMTP", stuffed)
        if got:
            got[0]["fields"] = [["envelope from", frm], ["envelope to", ", ".join(to)]] + got[0]["fields"]
        return got

    while p < n and len(out) < MAX_ITEMS:
        e = c.find(b"\r\n", p)
        hole = bisect.bisect_right(holes, p)
        cut = hole < len(holes) and (e < 0 or holes[hole] <= e)
        if cut:
            e = holes[hole]
        elif e < 0:
            break
        start, line = p, bytes(c[p:e])
        p = e if cut else e + 2
        up = line.upper()
        chunked = _BDAT.match(line)
        if sasl.open and sasl.took(line, turns.before(start), cut):
            continue
        if up.startswith(b"AUTH "):
            word = line.split()
            sasl.begin(word[1], word[2] if len(word) > 2 else b"", cut)
        elif up.startswith(b"MAIL FROM:"):
            frm, to = txt(line[10:]), []
        elif up.startswith(b"RCPT TO:"):
            to.append(txt(line[8:]))
        elif up == b"DATA":
            e = c.find(b"\r\n.\r\n", p)
            body = c[p:e + 2 if e >= 0 else n]
            p = e + 5 if e >= 0 else n
            out += mail(body, True)
        elif chunked:
            pieces.append(bytes(c[p:p + int(chunked.group(1))]))
            p += int(chunked.group(1))
            if chunked.group(2) or p >= n:
                out += mail(b"".join(pieces), False)
                pieces = []
        elif up.startswith(b"STARTTLS") and not t.opened:
            break
    return out + tls(t, ctx)


def pop3(t, ctx):
    out = []
    user = None
    srv = t.data[1]
    sp = srv.find(b"\r\n") + 2
    where = "POP3 %s" % ctx.server
    sasl = _Sasl(_PLUS_MORE, where, out)
    answer = None
    greeting = re.search(rb"<[^<>\s]{1,200}>", bytes(srv[:sp]))
    for raw in lines(t.data[0]):
        before = len(out)
        cmd, _, arg = raw.decode("latin-1").partition(" ")
        cmd = cmd.upper()
        if sasl.open and sasl.took(raw, answer):
            cmd = ""
        elif cmd == "USER":
            user = arg
        elif cmd == "PASS":
            out.append(login(user, arg, where))
        elif cmd == "APOP":
            who, _, digest = arg.rpartition(" ")
            out.append(item("login", "%s / APOP digest" % (who or "?"), where,
                            [["user", who], ["challenge", txt(greeting.group(0) if greeting else "")], ["digest", digest]]))
        elif cmd == "AUTH" and arg:
            how, _, first = arg.encode("latin-1").partition(b" ")
            sasl.begin(how, first)
        elif cmd == "STLS" and not t.opened:
            break
        e = srv.find(b"\r\n", sp)
        if e < 0:
            break
        answer = bytes(srv[sp:e])
        ok = answer[:3] == b"+OK"
        sp = e + 2
        if answer[:4] == b"-ERR":
            refused(out, before)
        if ok and (cmd in ("RETR", "TOP", "CAPA") or (cmd in ("LIST", "UIDL", "AUTH") and not arg)):
            e = srv.find(b"\r\n.\r\n", sp - 2)
            body = srv[sp:e + 2 if e >= 0 else len(srv)]
            sp = e + 5 if e >= 0 else len(srv)
            if cmd == "RETR":
                out += mail_items(body, "POP3")
        if len(out) > MAX_ITEMS:
            break
    return out + tls(t, ctx)


_IMAP_LITERAL = re.compile(rb"\{(\d{1,12})\+?\}$")
_IMAP_SECTION = re.compile(rb"(?:BODY(?:\.PEEK)?\[([^\[\]]*)\](?:<(\d+)(?:\.\d+)?>)?|(RFC822(?:\.HEADER|\.TEXT)?))\s*$", re.I)
_IMAP_WORD = re.compile(rb'"((?:[^"\\]|\\.?)*)(?:"|\Z)|([^\s"]+)')


def imap_units(side, limit=50000, starts=None):
    """One direction as commands or responses.  Each is [text, (start, end, stated length), text, ...]:
    what is on the line, then a literal as a place in ``side.data``, then the line going on.  Where each
    begins is added to ``starts``."""
    d = side.data
    p, n = 0, len(d)
    out = []
    while p < n and len(out) < limit:
        unit = []
        if starts is not None:
            starts.append(p)
        while True:
            e = d.find(b"\r\n", p, p + (1 << 20))
            if e < 0:
                unit.append(bytes(d[p:p + 4096]))
                p = n
                break
            line = bytes(d[p:e])
            p = e + 2
            m = _IMAP_LITERAL.search(line)
            if not m:
                unit.append(line)
                break
            ln = int(m.group(1))
            unit.append(line[:m.start()])
            unit.append((p, min(n, p + ln), ln))
            p += ln
            if p >= n:
                unit.append(b"")
                break
        out.append(unit)
    return out


def _imap_words(unit, d):
    """The words of a command; a quoted string or a literal is one word."""
    out = []
    for part in unit:
        if isinstance(part, tuple):
            out.append(bytes(d[part[0]:part[1]]))
        else:
            out += [re.sub(rb"\\(.)", rb"\1", q) if q or not w else w for q, w in _IMAP_WORD.findall(part)]
    return out


def imap(t, ctx):
    """Logins, and the messages that were fetched or uploaded."""
    out = []
    c, s = Side(t, 0), Side(t, 1)
    where = "IMAP %s" % ctx.server
    secure = None
    starts = []
    turns = _Turns(t)
    sasl = _Sasl(_PLUS_MORE, where, out)
    for unit, start in zip(imap_units(c, starts=starts), starts):
        if sasl.open and sasl.took(unit[0], turns.before(start)):
            continue
        words = _imap_words(unit, c.data)
        if len(words) < 2:
            continue
        cmd = words[1].upper()
        if cmd == b"LOGIN" and len(words) >= 4:
            out.append(login(words[2].decode("latin-1"), words[3].decode("latin-1"), where))
        elif cmd == b"AUTHENTICATE" and len(words) >= 3:
            sasl.begin(words[2], words[3] if len(words) > 3 else b"")
        elif cmd == b"APPEND":
            box = txt(words[2]) if len(words) > 2 else ""
            for part in unit:
                if isinstance(part, tuple) and len(out) < MAX_ITEMS:
                    got = mail_items(c.data[part[0]:part[1]], "IMAP", False)
                    whole = part[1] - part[0] == part[2] and c.whole(part[0], part[1])
                    got[0]["fields"] = [["imap", "uploaded to %s" % box], ["complete", "" if whole else "no"]] + got[0]["fields"]
                    got[0]["fields"] = [f for f in got[0]["fields"] if f[1]]
                    out += got
        elif cmd == b"STARTTLS" and not t.opened:
            secure = words[0]
            break

    order, found = [], {}
    epoch = 0
    for unit in imap_units(s):
        head = unit[0]
        if secure and head.startswith(secure + b" "):
            break
        if head[:2] != b"* ":
            continue
        if b"[UIDVALIDITY" in head[:60].upper() or head.upper().endswith(b" EXPUNGE"):
            epoch += 1
        m = re.match(rb"\* (\d+) FETCH ", head, re.I)
        if not m:
            continue
        seq = int(m.group(1))
        uid = re.search(rb"\bUID (\d+)", b" ".join(x for x in unit if not isinstance(x, tuple)), re.I)
        key = (epoch, seq)
        for k in range(1, len(unit), 2):
            a, b, stated = unit[k]
            sec = _IMAP_SECTION.search(unit[k - 1])
            if not sec:
                continue
            name = (sec.group(1) or b"").upper() if sec.group(3) is None else sec.group(3).upper()[7:]
            name = "FIELDS" if name.startswith(b"HEADER.FIELDS") else name.decode("latin-1")
            if key not in found:
                order.append(key)
                found[key] = {"uid": None, "short": False}
            msg = found[key]
            msg["uid"] = int(uid.group(1)) if uid else msg["uid"]
            msg["short"] = msg["short"] or b - a < stated or not s.whole(a, b)
            runs = msg.setdefault(name, [])
            at = int(sec.group(2)) if sec.group(2) else 0
            if not runs or at == 0:
                runs.append([])
            runs[-1].append((at, bytes(s.data[a:b])))

    listed = 0
    for key in order:
        msg = found[key]
        tag = "message %d" % key[1] + (", uid %d" % msg["uid"] if msg["uid"] is not None else "")
        bodies, part = [], "no" if msg["short"] else ""
        seen = set()
        for run in msg.get("", ()):
            data, holes, cut = ctx.assemble(run)
            if hashlib.sha1(data).digest() not in seen:
                seen.add(hashlib.sha1(data).digest())
                bodies.append((data, "no" if holes or cut else part, ""))
        if not bodies:
            head = ctx.assemble((msg.get("HEADER") or msg.get("FIELDS") or [[]])[-1])[0]
            text, holes, cut = ctx.assemble((msg.get("TEXT") or [[]])[-1])
            if head and text:
                bodies.append((head + text, "no" if holes or cut else part, ""))
            elif head:
                listed += 1
                if listed <= 200:
                    bodies.append((head, part, "headers only"))
            elif text:
                out.append(item("mail", tag, "text only", [["imap", tag], ["size", size(len(text))], ["complete", part]],
                                data=text, name="message-%d.txt" % key[1]))
        for data, short, how in bodies:
            if len(out) >= MAX_ITEMS:
                break
            got = mail_items(data, "IMAP", False)
            got[0]["fields"] = [f for f in [["imap", tag], ["fetched", how], ["complete", short]] if f[1]] + got[0]["fields"]
            out += got
        for name in msg:
            if name not in ("", "HEADER", "TEXT", "FIELDS", "uid", "short") and len(out) < MAX_ITEMS:
                data = ctx.assemble(msg[name][-1])[0]
                out.append(file_item("message-%d-part-%s" % (key[1], name.lower()), data, "mail part", [["imap", tag]]))
    if listed > 200:
        out.append(item("note", "%d more messages listed by their headers" % (listed - 200), ""))
    return out + tls(t, ctx)


_TELNET_COMMAND = rb"\xff[\xfb-\xfe].|\xff."
_TELNET_ASIDE = re.compile(rb"\xff\xfa.*?\xff\xf0|" + _TELNET_COMMAND, re.S)
_TELNET_COMMAND = re.compile(_TELNET_COMMAND, re.S)


def _telnet_text(raw):
    """What is left without the commands and the option talk: that ends where the last one closes, so that
    one never closed is not looked for again from every one that opens after it."""
    raw = bytes(raw)
    closed = raw.rfind(b"\xff\xf0")
    closed = closed + 2 if closed >= 0 else 0
    return _TELNET_ASIDE.sub(b"", raw[:closed]) + _TELNET_COMMAND.sub(b"", raw[closed:])


TYPED = 1 << 14


def _as_typed(raw):
    """What a terminal was told, with the erased letters taken back; '' if it is no text."""
    out = []
    for c in bytes(raw).replace(b"\r\n", b"\n").replace(b"\r\x00", b"\n").replace(b"\r", b"\n").decode("utf-8", "replace"):
        if c in "\b\x7f":
            if out and out[-1] != "\n":
                out.pop()
        else:
            out.append(c)
    said = "".join(out).strip("\n\x00 ")
    odd = sum(not (c.isprintable() or c in "\n\t\x1b\x03\x04\x00") or c == "\ufffd" for c in said)
    return said if odd * 10 <= len(said) else ""


def telnet(t, ctx):
    """What was typed after a login and a password prompt, and what was typed besides."""
    out = []
    want = None
    typed = bytearray()
    user = None
    shown = bytearray()
    rest = bytearray()
    for side, chunk in t.chunks:
        text = _telnet_text(chunk)
        if side == 1:
            shown += text
            tail = bytes(shown[-40:]).lower().rstrip()
            if tail.endswith((b"login:", b"username:", b"user:")):
                want, typed = "user", bytearray()
            elif tail.endswith(b"password:"):
                want, typed = "pass", bytearray()
        elif want:
            typed += text[:TYPED - len(typed)]
            if b"\r" in typed or b"\n" in typed:
                said, after = re.fullmatch(rb"([^\r\n]*)(?:\r\n|\r\x00|\r|\n)(.*)", bytes(typed), re.S).groups()
                value = said.decode("latin-1")
                if want == "user":
                    user = value
                else:
                    out.append(login(user, value, "Telnet %s" % ctx.server))
                want = None
                rest += after[:TYPED]
        elif len(rest) < TYPED:
            rest += text[:TYPED]
    banner = txt(bytes(shown[:300]))
    if banner:
        out.insert(0, item("telnet", banner, "server text"))
    said = _as_typed(rest)
    if said:
        out.append(item("telnet", "; ".join(filter(None, (x.strip() for x in said.split("\n")))), "typed by the user",
                        [["typed", said]]))
    return out


def _dns_name(b, p, depth=0):
    parts = []
    nxt = None
    while p < len(b) and depth < 20:
        ln = b[p]
        if ln == 0:
            p += 1
            break
        if ln & 0xC0 == 0xC0:
            if p + 1 >= len(b):
                break
            if nxt is None:
                nxt = p + 2
            p = ((ln & 0x3F) << 8) | b[p + 1]
            depth += 1
            continue
        parts.append(fp.printable(b[p + 1:p + 1 + ln]))
        p += 1 + ln
    return ".".join(parts) or ".", (nxt if nxt is not None else p)


def _dns_strings(raw):
    """The character strings of a TXT record, joined."""
    out, p = [], 0
    while p < len(raw):
        out.append(raw[p + 1:p + 1 + raw[p]])
        p += 1 + raw[p]
    return txt(b"".join(out), 4000)


def _dns_value(b, kind, rd, ln):
    raw = b[rd:rd + ln]
    if kind == 1 and ln == 4:
        return socket.inet_ntoa(raw)
    if kind == 28 and ln == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    if kind in (2, 5, 12, 39):
        return _dns_name(b, rd)[0]
    if kind == 15 and ln > 2:
        return _dns_name(b, rd + 2)[0]
    if kind == 33 and ln > 6:
        return "%s:%d" % (_dns_name(b, rd + 6)[0], (raw[4] << 8) | raw[5])
    if kind in (16, 99):
        return _dns_strings(raw)
    if kind == 6:
        mname, p = _dns_name(b, rd)
        rname, p = _dns_name(b, p)
        return "%s %s %d" % (mname, rname, int.from_bytes(b[p:p + 4], "big")) if p + 4 <= rd + ln else mname
    if kind in (64, 65) and ln > 2:
        return "%d %s" % ((raw[0] << 8) | raw[1], _dns_name(b, rd + 2)[0])
    if kind == 257 and ln > 2:
        return "%d %s %s" % (raw[0], txt(raw[2:2 + raw[1]]), txt(raw[2 + raw[1]:]))
    return "%d bytes" % ln


def dns_answers(b):
    """One DNS message -> (query name, [(name, type, value)], records left out).  The records are those of the
    answer, the authority and the additional section."""
    if len(b) < 12:
        return "", [], 0
    qd, an, ns, ar = ((b[i] << 8) | b[i + 1] for i in (4, 6, 8, 10))
    p = 12
    first = ""
    for _ in range(min(qd, 8)):
        name, p = _dns_name(b, p)
        first = first or name
        p += 4
    out = []
    left = 0
    for _ in range(an + ns + ar):
        if p + 10 > len(b):
            break
        name, p = _dns_name(b, p)
        if p + 10 > len(b):
            break
        kind, ln = (b[p] << 8) | b[p + 1], (b[p + 8] << 8) | b[p + 9]
        rd = p + 10
        if rd + ln > len(b):
            break
        p = rd + ln
        if kind == 41:
            continue
        if len(out) >= DNS_PER_MESSAGE:
            left += 1
            continue
        out.append((name, _DNS_TYPES.get(kind, str(kind)), _dns_value(b, kind, rd, ln)))
    return first, out, left


def dns(t, ctx):
    out = ctx.found = []
    seen = set()
    left = 0
    for side, chunk in t.chunks:
        b = bytes(chunk)
        if t.tcp:
            b = b[2:]
        if len(b) < 12 or not b[2] & 0x80:
            continue
        name, answers, more = dns_answers(b)
        left += more
        if b[3] & 15:
            answers.insert(0, (name, "", _DNS_ERRORS.get(b[3] & 15, "error %d" % (b[3] & 15))))
        for key in answers:
            if len(out) >= DNS_PER_FLOW:
                left += 1
            elif key not in seen:
                seen.add(key)
                out.append(item("dns", " ".join(x for x in key if x), "", zip(("name", "type", "value"), key)))
    if left:
        out.append(item("note", "%d more records not listed" % left, ""))
    return out


def dhcp(t, ctx):
    out = []
    seen = set()
    for _, chunk in t.chunks:
        b = bytes(chunk)
        if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63":
            continue
        opts = {}
        p = 240
        while p + 2 <= len(b) and b[p] != 255:
            if b[p] == 0:
                p += 1
                continue
            opts[b[p]] = b[p + 2:p + 2 + b[p + 1]]
            p += 2 + b[p + 1]

        def ip(raw):
            return ", ".join(socket.inet_ntoa(raw[i:i + 4]) for i in range(0, len(raw) - 3, 4))

        kind = _DHCP_TYPES.get((opts.get(53) or b"\x00")[0], "BOOTP")
        mac = ":".join("%02x" % x for x in b[28:34])
        host = txt(opts.get(12, b""))
        addr = ip(opts[50]) if 50 in opts else socket.inet_ntoa(b[16:20]) if b[16:20] != bytes(4) else ""
        key = (kind, mac, host, addr)
        if key in seen or len(out) >= 500:
            continue
        seen.add(key)
        out.append(item("dhcp", " ".join(x for x in (kind, host, addr) if x), mac, [
            ["type", kind], ["client mac", mac], ["host name", host], ["requested", ip(opts.get(50, b""))],
            ["offered", socket.inet_ntoa(b[16:20]) if b[16:20] != bytes(4) else ""],
            ["server", ip(opts.get(54, b""))], ["router", ip(opts.get(3, b""))], ["dns", ip(opts.get(6, b""))],
            ["domain", txt(opts.get(15, b""))], ["vendor class", txt(opts.get(60, b""))],
            ["lease", "%d s" % int.from_bytes(opts[51], "big") if 51 in opts else ""],
            ["parameter list", " ".join(str(x) for x in opts.get(55, b""))]]))
    return out


def _ntlm_hash(user, domain, lm, nt, challenge):
    """The NTLM answer in the form password crackers take, with its name."""
    if len(nt) > 24:
        return "NTLMv2 response", "%s::%s:%s:%s:%s" % (user, domain, challenge, nt[:16].hex(), nt[16:].hex())
    if len(nt) == 24:
        return "NTLMv1 response", "%s::%s:%s:%s:%s" % (user, domain, lm.hex(), nt.hex(), challenge)
    return "", ""


def ntlm_blob(b, challenge=""):
    out = []
    if not b.startswith(b"NTLMSSP\x00") or len(b) < 32:
        return out
    kind = int.from_bytes(b[8:12], "little")

    def field(at, wide=None):
        ln, off = int.from_bytes(b[at:at + 2], "little"), int.from_bytes(b[at + 4:at + 8], "little")
        raw = b[off:off + ln]
        return raw if wide is None else raw.decode("utf-16-le", "replace") if wide else raw.decode("latin-1")

    try:
        if kind == 3 and len(b) >= 64:
            wide = bool(int.from_bytes(b[60:64], "little") & 1)
            domain, user, host = field(28, wide), field(36, wide), field(44, wide)
            secret, line = _ntlm_hash(user, domain, field(12), field(20), challenge or "?")
            who = "%s\\%s" % (domain, user) if domain else user
            if user and secret:
                out.append(item("login", "%s / %s" % (who, secret), "NTLM from %s" % host if host else "NTLM",
                                [["domain", domain], ["user", user], ["workstation", host], ["challenge", challenge],
                                 ["hash", line]]))
            elif user:
                out.append(item("ntlm", who, "from %s" % host if host else "",
                                [["domain", domain], ["user", user], ["workstation", host]]))
        elif kind == 2 and len(b) >= 48:
            wide = bool(int.from_bytes(b[20:24], "little") & 1)
            ln, off = int.from_bytes(b[40:42], "little"), int.from_bytes(b[44:48], "little")
            av = {}
            p = off
            while p + 4 <= min(len(b), off + ln):
                k, n = int.from_bytes(b[p:p + 2], "little"), int.from_bytes(b[p + 2:p + 4], "little")
                if k == 0:
                    break
                av[k] = b[p + 4:p + 4 + n].decode("utf-16-le", "replace")
                p += 4 + n
            name = av.get(3) or av.get(1) or field(12, wide)
            if name:
                out.append(item("ntlm", "server %s" % name, av.get(4) or av.get(2, ""), [
                    ["computer", av.get(1, "")], ["domain", av.get(2, "")], ["dns computer", av.get(3, "")],
                    ["dns domain", av.get(4, "")], ["challenge", b[24:32].hex()]]))
    except (IndexError, ValueError):
        pass
    return out


def ntlm_items(asked, answered):
    """The NTLM messages of the client and of the server -> items; each answer of the client goes with the
    server's challenge of the same turn."""
    challenges = [b[24:32].hex() for b in answered if b[8:12] == b"\x02\x00\x00\x00" and len(b) >= 32]
    out, n = [], 0
    for blob in asked:
        mine = challenges[min(n, len(challenges) - 1)] if challenges else ""
        n += blob[8:12] == b"\x03\x00\x00\x00"
        out += ntlm_blob(blob, mine)
    for blob in answered:
        out += ntlm_blob(blob)
    seen = set()
    return [i for i in out if not (i["text"] in seen or seen.add(i["text"]))]


def ntlm(t):
    blobs = ([], [])
    for side in (0, 1):
        d = t.data[side]
        p = d.find(b"NTLMSSP\x00")
        while p >= 0 and len(blobs[side]) < 50:
            blobs[side].append(bytes(d[p:p + 4096]))
            p = d.find(b"NTLMSSP\x00", p + 8)
    return ntlm_items(*blobs)


_SMB_START = re.compile(rb"\x00[\x00-\xff]{3}[\xfc-\xff]SMB", re.S)
_SMB1_ANDX = frozenset((0x24, 0x2D, 0x2E, 0x2F, 0x73, 0x74, 0x75, 0xA2))


def _le(d, p, n):
    return int.from_bytes(d[p:p + n], "little")


def smb_frames(side):
    """(start, end) of every SMB message of one direction.  After damage the next one is found again."""
    d = side.data
    p, n = 0, len(d)
    while p + 8 <= n:
        ln = int.from_bytes(d[p + 1:p + 4], "big")
        if d[p] == 0 and d[p + 5:p + 8] == b"SMB" and d[p + 4] >= 0xFC and side.whole(p, p + 8):
            yield p + 4, min(n, p + 4 + ln)
            p += 4 + ln
        elif 0x81 <= d[p] <= 0x85 and ln < 0x20000 and side.whole(p, p + 4):
            p += 4 + ln
        else:
            m = _SMB_START.search(d, p + 1)
            if not m:
                return
            p = m.start()


def _smb1_blocks(d, h, end):
    """The commands chained in one SMB1 message -> [(command, words, word count, bytes, end of bytes)]"""
    out = []
    cmd = d[h + 4]
    p = h + 32
    while p < end and len(out) < 8:
        wc = d[p]
        w = p + 1
        if w + 2 * wc + 2 > end:
            break
        out.append((cmd, w, wc, w + 2 * wc + 2, min(end, w + 2 * wc + 2 + _le(d, w + 2 * wc, 2))))
        if cmd not in _SMB1_ANDX or wc < 2:
            break
        nxt, off = d[w], _le(d, w + 2, 2)
        if nxt == 0xFF or h + off <= p or h + off >= end:
            break
        cmd, p = nxt, h + off
    return out


def _smb1_text(d, h, p, end, wide, n=None):
    """A name in an SMB1 message: UTF-16 on an even offset, or bytes; up to its zero or ``n`` bytes."""
    if wide:
        p += (p - h) & 1
        raw = bytes(d[p:end if n is None else min(end, p + n)])
        for k in range(0, len(raw) - 1, 2):
            if raw[k] == 0 and raw[k + 1] == 0:
                raw = raw[:k]
                break
        return raw[:len(raw) & ~1].decode("utf-16-le", "replace")
    raw = bytes(d[p:end if n is None else min(end, p + n)])
    return raw.split(b"\x00")[0].decode("latin-1")


def smb(t, ctx):
    """Names, logins (NTLM), and the files that were read or written, put together by offset."""
    out = ntlm(t)
    seen = set()
    sides = (Side(t, 0), Side(t, 1))
    sealed = packed = 0
    reqs, resps = {}, {}
    old = []
    trees = {}
    files = []
    held = {}

    def note(text, info):
        if text and (text, info) not in seen and len(seen) < MAX_ITEMS:
            seen.add((text, info))
            out.append(item("smb", text, info))

    def opened(key, name, tree, known, pipe=False):
        f = held[key] = {"name": name, "tree": tree, "size": known, "pipe": pipe, "read": [], "written": [], "key": key}
        files.append(f)
        return f

    def file_of(key, tree):
        return held.get(key) or opened(key, "", tree, None)

    def take(f, way, at, side, a, b):
        for x, y in side.real(a, b):
            f[way].append((at + x - a, bytes(side.data[x:y])))

    for side in sides:
        d = side.data
        for a, b in smb_frames(side):
            if d[a] == 0xFD:
                sealed += 1
                continue
            if d[a] == 0xFC:
                packed += 1
                continue
            if d[a] == 0xFF:
                if b - a >= 35 and side.whole(a, a + 35):
                    old.append((side.order(b), a, b, side))
                continue
            h = a
            first = None
            while h + 64 <= b and d[h:h + 4] == b"\xfeSMB" and side.whole(h, h + 64):
                cmd, flags, nxt, mid = _le(d, h + 12, 2), _le(d, h + 16, 4), _le(d, h + 20, 4), _le(d, h + 24, 8)
                end = h + nxt if 64 <= nxt <= b - h else b
                body = h + 64
                if flags & 1:
                    status = _le(d, h + 8, 4)
                    if not (status == 0x103 and flags & 2):
                        resps[mid] = (side, h, end, cmd, status)
                elif cmd != 12:
                    fid = info = None
                    if cmd == 0 and body + 36 <= end:
                        ds = [_le(d, body + 36 + 2 * i, 2) for i in range(min(_le(d, body + 2, 2), 16)) if body + 38 + 2 * i <= end]
                        note("dialects " + " ".join(_SMB_DIALECTS.get(x, "%04x" % x) for x in ds), "negotiate")
                    elif cmd == 3 and body + 8 <= end:
                        off, ln = _le(d, body + 4, 2), _le(d, body + 6, 2)
                        info = bytes(d[h + off:min(end, h + off + ln)]).decode("utf-16-le", "replace")
                        note(info, "share")
                    elif cmd == 5 and body + 48 <= end:
                        off, ln = _le(d, body + 44, 2), _le(d, body + 46, 2)
                        info = bytes(d[h + off:min(end, h + off + ln)]).decode("utf-16-le", "replace")
                        note(info, "open")
                        first = mid
                    elif cmd == 6 and body + 24 <= end:
                        fid = bytes(d[body + 8:body + 24])
                    elif cmd == 8 and body + 32 <= end:
                        fid, info = bytes(d[body + 16:body + 32]), _le(d, body + 8, 8)
                    elif cmd == 9 and body + 32 <= end:
                        at = h + _le(d, body + 2, 2)
                        fid, info = bytes(d[body + 16:body + 32]), (_le(d, body + 8, 8), at, min(end, at + _le(d, body + 4, 4)))
                    if fid == b"\xff" * 16:
                        fid = ("after", first)
                    reqs[mid] = (side, cmd, fid, info, _le(d, h + 36, 4))
                if not 64 <= nxt <= b - h:
                    break
                h += nxt

    made = {}
    for mid in sorted(reqs):
        side, cmd, fid, info, tree = reqs[mid]
        r = resps.get(mid)
        if r is not None and r[3] != cmd:
            r = None
        rs, rh, rend, status = (r[0], r[1], r[2], r[4]) if r else (None, 0, 0, None)
        rb = rh + 64
        if isinstance(fid, tuple):
            fid = made.get(fid[1])
        if cmd == 3 and status == 0:
            trees[_le(rs.data, rh + 36, 4)] = (info or "", rb + 3 <= rend and rs.data[rb + 2] == 2)
        elif cmd == 5 and status == 0 and rb + 80 <= rend and rs.whole(rb, rb + 80):
            fid = made[mid] = bytes(rs.data[rb + 64:rb + 80])
            opened(fid, info or "", tree if tree not in (0, 0xFFFFFFFF) else _le(rs.data, rh + 36, 4), _le(rs.data, rb + 48, 8))
        elif cmd == 8 and status in (0, 0x80000005) and rb + 16 <= rend and info is not None:
            at = rh + rs.data[rb + 2]
            take(file_of(fid, tree), "read", info, rs, at, min(rend, at + _le(rs.data, rb + 4, 4)))
        elif cmd == 9 and status in (0, None) and info is not None:
            take(file_of(fid, tree), "written", info[0], side, info[1], info[2])
        elif cmd == 6:
            f = held.pop(fid, None)
            if f is not None and status == 0 and rb + 60 <= rend and _le(rs.data, rb + 2, 2) & 1:
                f["final"] = _le(rs.data, rb + 48, 8)

    waiting = {}
    for _, h, end, side in sorted(old, key=lambda m: m[:2]):
        d = side.data
        wide = bool(_le(d, h + 10, 2) & 0x8000)
        tid, key = _le(d, h + 24, 2), (_le(d, h + 26, 2), _le(d, h + 30, 2))
        blocks = _smb1_blocks(d, h, end)
        if not d[h + 9] & 0x80:
            asked = []
            for cmd, w, wc, bs, be in blocks:
                if cmd == 0x72:
                    names = [x[1:].decode("latin-1") for x in bytes(d[bs:be]).split(b"\x00") if x[:1] == b"\x02"]
                    note("dialects " + ", ".join(names[:16]), "negotiate")
                    asked.append(None)
                elif cmd == 0x75 and wc >= 4:
                    path = _smb1_text(d, h, bs + _le(d, w + 6, 2), be, wide)
                    note(path, "share")
                    asked.append(("tree", path))
                elif cmd == 0xA2 and wc >= 24:
                    name = _smb1_text(d, h, bs, be, wide, _le(d, w + 5, 2))
                    note(name, "open")
                    asked.append(("open", name))
                elif cmd == 0x2E and wc >= 10:
                    asked.append(("read", _le(d, w + 4, 2), _le(d, w + 6, 4) | (_le(d, w + 20, 4) << 32 if wc >= 12 else 0)))
                elif cmd == 0x2F and wc >= 12:
                    at = h + _le(d, w + 22, 2)
                    asked.append(("write", _le(d, w + 4, 2), _le(d, w + 6, 4) | (_le(d, w + 24, 4) << 32 if wc >= 14 else 0),
                                  at, min(end, at + (_le(d, w + 20, 2) | _le(d, w + 18, 2) << 16)), side))
                elif cmd == 0x04 and wc >= 3:
                    asked.append(("close", _le(d, w, 2)))
                else:
                    asked.append(None)
            waiting[key] = (tid, asked)
            continue
        req = waiting.pop(key, None)
        if req is None or _le(d, h + 5, 4) not in (0, 0x80000005):
            continue
        for (cmd, w, wc, bs, be), ask in zip(blocks, req[1]):
            if ask is None:
                continue
            if ask[0] == "tree":
                trees[("1", tid)] = (ask[1], bytes(d[bs:bs + 3]) == b"IPC")
            elif ask[0] == "open" and wc >= 34:
                opened(("1", _le(d, w + 5, 2)), ask[1], ("1", tid), _le(d, w + 55, 8), _le(d, w + 63, 2) != 0)
            elif ask[0] == "read" and wc >= 12:
                at = h + _le(d, w + 12, 2)
                take(file_of(("1", ask[1]), ("1", tid)), "read", ask[2], side, at, min(end, at + (_le(d, w + 10, 2) | _le(d, w + 14, 2) << 16)))
            elif ask[0] == "write":
                take(file_of(("1", ask[1]), ("1", tid)), "written", ask[2], ask[5], ask[3], ask[4])
            elif ask[0] == "close":
                held.pop(("1", ask[1]), None)
    for tid, asked in waiting.values():
        for ask in asked:
            if ask and ask[0] == "write":
                take(file_of(("1", ask[1]), ("1", tid)), "written", ask[2], ask[5], ask[3], ask[4])

    merged = {}
    for f in files:
        share, pipe = trees.get(f["tree"], ("", False))
        if pipe or f["pipe"] or share.upper().endswith("IPC$") or not (f["read"] or f["written"]):
            continue
        g = merged.setdefault((f["tree"], f["name"].lower()) if f["name"] else f["key"], f)
        if g is not f:
            g["read"] += f["read"]
            g["written"] += f["written"]
            g["size"] = f["size"] if f["size"] is not None else g["size"]
            if "final" in f:
                g["final"] = f["final"]
    for f in merged.values():
        share = trees.get(f["tree"], ("", False))[0]
        key = f["key"]
        name = f["name"] or "handle-%s" % (key.hex()[16:] if isinstance(key, bytes) else "%04x" % key[1] if key else "unknown")
        for way, label, known in (("read", "download", f["size"]), ("written", "upload", f.get("final"))):
            if not f[way] or len(out) >= MAX_ITEMS:
                continue
            data, holes, cut = ctx.assemble(f[way])
            if known is not None and known > len(data):
                holes = holes + [(len(data), known)]
            out.append(file_item(name, data, label, [
                ["share", share], ["path", f["name"]],
                ["direction", "read from the server" if way == "read" else "written to the server"],
                ["size on the server", str(known) if known else ""], ["bytes seen", str(covered(f[way]))],
                ["complete", "no" if holes or cut else ""], ["missing", holes_text(holes)]]))
    say = _Lines(out)
    for pipe in _smb_pipes(sides):
        _rpc_talk(pipe, say)
    if sealed:
        out.append(item("note", "encrypted SMB3 session", "%d messages that cannot be read" % sealed))
    if packed:
        out.append(item("note", "compressed SMB messages", "%d messages that are not unpacked" % packed))
    return out


def _tagged(b, e):
    """Context-tagged children of a SEQUENCE -> {number: inner element}"""
    seq = x509.tlv(b, e[1], e[2]) if e[0] != 0x30 else e
    out = {}
    for c in x509.children(b, seq[1], seq[2]) if seq else []:
        if c[0] & 0xE0 == 0xA0:
            inner = x509.tlv(b, c[1], c[2])
            if inner:
                out[c[0] & 0x1F] = inner
    return out


def _principal(b, e):
    parts = _tagged(b, e)
    names = x509.children(b, parts[1][1], parts[1][2]) if 1 in parts else []
    return "/".join(bytes(b[n[1]:n[2]]).decode("latin-1") for n in names)


_ETYPES = {1: "des-cbc-crc", 3: "des-cbc-md5", 17: "aes128", 18: "aes256", 19: "aes128-sha256", 20: "aes256-sha384",
           23: "rc4", 24: "rc4-exp", -135: "rc4-old"}


def _etype(b, e):
    n = int.from_bytes(b[e[1]:e[2]], "big", signed=True)
    return ("%d %s" % (n, _ETYPES.get(n, ""))).strip()


def _etypes(b, body):
    """The encryption types a KDC request asks for -> ('18 aes256, 23 rc4', whether all of them are RC4)"""
    found = [_etype(b, c) for c in x509.children(b, body[8][1], body[8][2])[:20]] if 8 in body else []
    return ", ".join(found), bool(found) and all("rc4" in x for x in found)


def _ticket_etype(b, f):
    """The encryption type of the ticket a KDC answer carries, '' if none."""
    ticket = _tagged(b, f[5]) if 5 in f else {}
    enc = _tagged(b, ticket[3]) if 3 in ticket else {}
    return _etype(b, enc[0]) if 0 in enc else ""


def kerberos(t, ctx):
    out = []
    seen = set()
    for side, chunk in t.chunks:
        b = bytes(chunk)
        if t.tcp:
            b = b[4:]
        try:
            top = x509.tlv(b, 0, len(b))
            if top is None or top[0] not in (0x6A, 0x6B, 0x6C, 0x6D, 0x7E):
                continue
            f = _tagged(b, top)
            what = {0x6A: "AS-REQ", 0x6B: "AS-REP", 0x6C: "TGS-REQ", 0x6D: "TGS-REP", 0x7E: "error"}[top[0]]
            etypes, rc4, ticket = "", False, ""
            if top[0] in (0x6A, 0x6C) and 4 in f:
                body = _tagged(b, f[4])
                realm = bytes(b[body[2][1]:body[2][2]]).decode("latin-1") if 2 in body else ""
                user = _principal(b, body[1]) if 1 in body else ""
                service = _principal(b, body[3]) if 3 in body else ""
                etypes, rc4 = _etypes(b, body)
            elif top[0] in (0x6B, 0x6D):
                realm = bytes(b[f[3][1]:f[3][2]]).decode("latin-1") if 3 in f else ""
                user, service = (_principal(b, f[4]) if 4 in f else ""), ""
                ticket = _ticket_etype(b, f)
            else:
                realm = bytes(b[f[9][1]:f[9][2]]).decode("latin-1") if 9 in f else ""
                user, service = (_principal(b, f[8]) if 8 in f else ""), (_principal(b, f[10]) if 10 in f else "")
                code = int.from_bytes(b[f[6][1]:f[6][2]], "big") if 6 in f else 0
                what = "error %d" % code
            key = (what, user, realm, service, etypes, ticket)
            if key not in seen and (user or service) and len(out) < 200:
                seen.add(key)
                out.append(item("krb", "%s@%s" % (user, realm) if user else service,
                                " ".join(x for x in (what, service, rc4 and "RC4 only") if x),
                                [["message", what], ["user", user], ["realm", realm], ["service", service],
                                 ["etypes", etypes], ["ticket etype", ticket]]))
        except (IndexError, KeyError, TypeError):
            continue
    return out


def ldap(t, ctx):
    """Every simple bind of the connection, each once."""
    out = ntlm(t)
    b = t.data[0]
    seen = set()
    p = 0
    try:
        for _ in range(LDAP_MESSAGES):
            top = x509.tlv(b, p, len(b))
            if not top or top[0] != 0x30:
                break
            p = top[2]
            kids = x509.children(b, top[1], top[2])
            if len(kids) < 2 or kids[1][0] != 0x60:
                continue
            bind = x509.children(b, kids[1][1], kids[1][2])
            if len(bind) >= 3 and bind[2][0] == 0x80:
                dn = bytes(b[bind[1][1]:bind[1][2]]).decode("utf-8", "replace")
                pw = bytes(b[bind[2][1]:bind[2][2]]).decode("utf-8", "replace")
                if (dn or pw) and (dn, pw) not in seen:
                    seen.add((dn, pw))
                    out.append(login(dn, pw, "LDAP simple bind %s" % ctx.server))
    except (IndexError, TypeError):
        pass
    return out


FRAMES = 1 << 18
MESSAGE = 1 << 16
STATEMENT = 4000


class _Bytes:
    """A cursor over a message; reading past its end raises IndexError."""

    __slots__ = ("data", "p", "end", "order")

    def __init__(self, data, p=0, end=None, order="big"):
        self.data, self.p, self.order = data, p, order
        self.end = len(data) if end is None else min(end, len(data))

    def skip(self, n):
        at = self.p
        if n < 0 or at + n > self.end:
            raise IndexError
        self.p = at + n
        return at

    def num(self, n):
        at = self.skip(n)
        return int.from_bytes(self.data[at:at + n], self.order)

    def raw(self, n):
        at = self.skip(n)
        return bytes(self.data[at:at + n])

    def left(self):
        return self.end - self.p

    def until_zero(self):
        at = self.data.find(b"\x00", self.p, self.end)
        if at < 0:
            raise IndexError
        out = bytes(self.data[self.p:at])
        self.p = at + 1
        return out


class _Lines:
    """Items of which each is listed once, with how often it came."""

    def __init__(self, out):
        self.out = out
        self.have = {}

    def add(self, kind, text, info="", fields=(), key=None):
        """The item that stands for this line; None if the list is full."""
        key = (kind, text, info) if key is None else key
        have = self.have.get(key)
        if have is None:
            if len(self.out) >= MAX_ITEMS:
                return None
            have = self.have[key] = [item(kind, text, info, fields), 0]
            self.out.append(have[0])
        have[1] += 1
        if have[1] == 2:
            have[0]["fields"].append(["times", "2"])
        elif have[1] > 2:
            next(f for f in have[0]["fields"] if f[0] == "times")[1] = str(have[1])
        return have[0]


def _framed(side, head, measure, start=0):
    """(start, end) of every message of one direction, ``measure`` telling the length of the one at a place.
    After a gap or bytes that begin none it goes on with the next turn."""
    d, p = side.data, start
    for _ in range(FRAMES):
        if p + head > len(d):
            return
        n = measure(d, p) if side.whole(p, p + head) else 0
        if n >= head:
            yield p, min(len(d), p + n)
            p += n
            continue
        k = bisect.bisect_right(side.ends, p)
        if k == len(side.ends):
            return
        p = side.ends[k]


def _in_turn(told):
    """Rows (moment, ...) of both sides in the order they were said."""
    return sorted(told, key=lambda row: row[0])


def _count(n, what):
    return "%d %s%s" % (n, what, "" if n == 1 else "s")


def _hex(raw, limit=64):
    return bytes(raw[:limit]).hex() + ("…" if len(raw) > limit else "")


def _text_or_hex(raw):
    """A value of unknown type: as text if it is one."""
    raw = bytes(raw[:MESSAGE])
    try:
        s = raw.rstrip(b"\x00").decode("utf-8")
    except UnicodeDecodeError:
        return _hex(raw)
    return s if all(c.isprintable() or c in "\r\n\t" for c in s) else _hex(raw)


def _statement(say, raw, info):
    said = txt(raw, STATEMENT, True)
    if said:
        say.add("sql", said, info, [["statement", said if len(said) > 400 else ""]])


_SNMP_ASKS = {0xA0: "get", 0xA1: "getnext", 0xA2: "response", 0xA3: "set", 0xA4: "trap", 0xA5: "getbulk", 0xA6: "inform",
              0xA7: "trap", 0xA8: "report"}
_SNMP_LEVELS = ("no authentication", "authenticated", "encrypted", "authenticated, encrypted")
_SNMP_SYSTEM = {"1.3.6.1.2.1.1.%d.0" % n: name for n, name in enumerate(
    ("sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "sysServices"), 1)}
SNMP_NAMES = 200


def _oid(b, e):
    raw = bytes(b[e[1]:e[2]])
    if len(raw) > 128:
        return _hex(raw)
    name = x509.oid(raw)
    return "%s (%s)" % (name, _SNMP_SYSTEM[name]) if name in _SNMP_SYSTEM else name


def _snmp_value(b, e):
    tag, raw = e[0], bytes(b[e[1]:e[2]])
    if tag in (0x02, 0x41, 0x42, 0x43, 0x46):
        return str(int.from_bytes(raw[:16], "big", signed=tag == 2))
    if tag == 0x06:
        return _oid(b, e)
    if tag == 0x40 and len(raw) == 4:
        return ".".join(map(str, raw))
    return {0x05: "", 0x80: "no such object", 0x81: "no such instance", 0x82: "end of view"}.get(tag) \
        if tag in (0x05, 0x80, 0x81, 0x82) else _text_or_hex(raw)


def _snmp_pairs(b, pdu):
    """(request id, [(OID, value), ...]) of a PDU."""
    kids = x509.children(b, pdu[1], pdu[2])
    if not kids or kids[-1][0] != 0x30:
        return 0, []
    pairs = []
    for row in x509.children(b, kids[-1][1], kids[-1][2]):
        two = x509.children(b, row[1], row[2])
        if len(two) == 2 and two[0][0] == 6:
            pairs.append((_oid(b, two[0]), _snmp_value(b, two[1])))
    return bytes(b[kids[0][1]:kids[0][2]]), pairs


def _snmp_v3(b, kids, say):
    """The user of a version 3 message -> the message inside, if it can be read."""
    head = x509.children(b, kids[1][1], kids[1][2])
    told = x509.tlv(b, kids[2][1], kids[2][2])
    who = x509.children(b, told[1], told[2]) if told and told[0] == 0x30 else []
    if len(head) >= 3 and head[2][2] > head[2][1] and len(who) >= 4:
        user = txt(b[who[3][1]:who[3][2]])
        if user:
            say.add("snmp", "user %s" % user, "v3, %s" % _SNMP_LEVELS[b[head[2][1]] & 3],
                    [["user", user], ["engine id", _hex(b[who[0][1]:who[0][2]])]])
    inner = x509.children(b, kids[3][1], kids[3][2]) if kids[3][0] == 0x30 else []
    return inner[2] if len(inner) >= 3 else None


def _snmp_told(polls, version, name, pairs, asked):
    """Adds what one message asks or answers to the line of its kind."""
    poll = polls.setdefault((name, version), {"n": 0, "asked": {}, "answered": {}})
    poll["n"] += asked
    rows = poll["asked" if asked else "answered"]
    for oid, value in pairs:
        if len(rows) < SNMP_NAMES or oid in rows:
            rows[oid] = value


def snmp(t, ctx):
    """The community or the user, what is asked and answered, every set and trap on a line of its own."""
    out = ctx.found = []
    say = _Lines(out)
    polls, waiting = {}, {}
    for _, chunk in t.chunks:
        b = bytes(chunk)
        top = x509.tlv(b, 0, len(b))
        kids = x509.children(b, top[1], top[2]) if top and top[0] == 0x30 else []
        if len(kids) < 2 or kids[0][0] != 2 or kids[0][2] - kids[0][1] != 1 or b[kids[0][1]] not in (0, 1, 3):
            continue
        version = {0: "v1", 1: "v2c", 3: "v3"}[b[kids[0][1]]]
        pdu = None
        if version == "v3":
            pdu = _snmp_v3(b, kids, say) if len(kids) >= 4 else None
        elif kids[1][0] == 4:
            community = txt(b[kids[1][1]:kids[1][2]])
            say.add("snmp", "community %s" % community, version, [["community", community]])
            pdu = kids[2] if len(kids) >= 3 else None
        name = _SNMP_ASKS.get(pdu[0]) if pdu else None
        if name is None:
            continue
        ident, pairs = _snmp_pairs(b, pdu)
        if name in ("set", "trap", "inform"):
            for oid, value in pairs:
                say.add("snmp", "%s %s = %s" % (name, oid, value), version, [["oid", oid], ["value", value]])
        elif name in ("response", "report"):
            asked = waiting.pop(ident, "")
            if asked != "set":
                _snmp_told(polls, version, asked or name, pairs, 0)
        else:
            _snmp_told(polls, version, name, pairs, 1)
        if name in ("get", "getnext", "getbulk", "set"):
            waiting[ident] = name
    for (name, version), poll in polls.items():
        asked, answered = list(poll["asked"]), ["%s = %s" % pair for pair in poll["answered"].items()]
        if not asked and not answered:
            continue
        say.add("snmp", "%s %s" % (name, ", ".join(asked or list(poll["answered"]))),
                "%s, %s" % (version, _count(poll["n"], "request")) if poll["n"] else version,
                [["asked", "\n".join(asked)], ["answered", "\n".join(answered)]])
    return out


_RADIUS_CODES = {1: "asked", 2: "accepted", 3: "rejected", 4: "accounting", 5: "accounting answered", 11: "challenged",
                 12: "status asked", 40: "disconnect asked", 41: "disconnected", 42: "disconnect refused",
                 43: "change asked", 44: "changed", 45: "change refused"}
_RADIUS_ANSWERS = frozenset((2, 3, 5, 11, 41, 42, 44, 45))
_RADIUS_RESULTS = frozenset(_RADIUS_CODES[code] for code in _RADIUS_ANSWERS)
_RADIUS_TEXTS = {1: "user", 11: "filter", 18: "message", 30: "called station", 31: "calling station", 32: "NAS", 87: "port"}
_RADIUS_ADDRESSES = {4: "NAS address", 8: "address"}
_RADIUS_ACCOUNTING = {1: "start", 2: "stop", 3: "update", 7: "on", 8: "off"}


def _radius_told(b):
    """The attributes of a message that say who and where -> {label: value}"""
    told = {}
    cur = _Bytes(b, 20, int.from_bytes(b[2:4], "big"))
    while cur.left() >= 2:
        kind, n = cur.num(1), cur.num(1)
        if n < 2 or n - 2 > cur.left():
            break
        raw = cur.raw(n - 2)
        if kind in _RADIUS_TEXTS:
            told.setdefault(_RADIUS_TEXTS[kind], txt(raw))
        elif kind in _RADIUS_ADDRESSES and len(raw) == 4:
            told.setdefault(_RADIUS_ADDRESSES[kind], ".".join(map(str, raw)))
        elif kind == 95 and len(raw) == 16:
            told.setdefault("NAS address", str(ipaddress.ip_address(raw)))
        elif kind == 40 and len(raw) == 4:
            told["accounting"] = _RADIUS_ACCOUNTING.get(raw[3], str(raw[3]))
    return told


def radius(t, ctx):
    """Who asks to be let in, from where, and what the server answers; every user and place once."""
    out = ctx.found = []
    say = _Lines(out)
    waiting = {}
    for side, chunk in t.chunks:
        b = bytes(chunk)
        if len(b) < 20 or b[0] not in _RADIUS_CODES or not 20 <= int.from_bytes(b[2:4], "big") <= len(b):
            continue
        told = _radius_told(b)
        answer = b[0] in _RADIUS_ANSWERS
        asked = waiting.pop((1 - side, b[1]), None) if answer else None
        if asked:
            result = _RADIUS_CODES[b[0]]
            before = asked["info"].split(", ")
            if b[0] != 5 and result not in before:
                asked["info"] = ", ".join([x for x in before if x in _RADIUS_RESULTS] + [result])
            have = {k for k, _ in asked["fields"]}
            asked["fields"] += [[k, v] for k, v in told.items() if k not in have]
            continue
        info = _RADIUS_CODES[b[0]] + (" " + told["accounting"] if "accounting" in told else "")
        user = told.get("user", "")
        found = say.add("radius", "user %s" % user if user else "no user named", info, list(told.items()),
                        (b[0], *(told.get(k) for k in ("user", "NAS", "NAS address", "calling station", "accounting"))))
        if found and not answer:
            waiting[side, b[1]] = found
    return out


_NTP_CONTROL = {1: "read status", 2: "read variables", 3: "write variables", 4: "read clock", 5: "write clock", 6: "set trap",
                8: "configure", 9: "save configuration", 10: "read monitored hosts", 11: "read lists", 12: "ask for a nonce",
                31: "unset trap"}
_NTP_PRIVATE = {0: "peer list", 1: "peer list", 4: "system info", 16: "system stats", 20: "monlist", 42: "monlist"}


def ntp(t, ctx):
    """Control and private messages, by which a server is questioned or made to flood another."""
    asked = {}
    for _, chunk in t.chunks:
        b = bytes(chunk[:8])
        mode = b[0] & 7 if b else 0
        if len(b) < 8 or mode not in (6, 7):
            continue
        if mode == 6:
            name = "control query, %s" % _NTP_CONTROL.get(b[1] & 31, "operation %d" % (b[1] & 31))
            answer = b[1] & 0x80
        else:
            name = _NTP_PRIVATE.get(b[3], "request %d" % b[3])
            name = name if name == "monlist" else "private query, %s" % name
            answer = b[0] & 0x80
        tally = asked.setdefault(name, [0, 0, 0, 0])
        at = 2 if answer else 0
        tally[at] += 1
        tally[at + 1] += len(chunk)
    return [item("ntp", name, "%s, %s; %s, %s" % (_count(n, "request"), size(told), _count(back, "answer"), size(got)))
            for name, (n, told, back, got) in asked.items()]


_MQTT_PROPERTY = {**dict.fromkeys((0x01, 0x17, 0x19, 0x24, 0x25, 0x28, 0x29, 0x2A), 1),
                  **dict.fromkeys((0x13, 0x21, 0x22, 0x23), 2), **dict.fromkeys((0x02, 0x11, 0x18, 0x27), 4)}
_MQTT_TEXTS = {0x03: 1, 0x08: 1, 0x09: 1, 0x12: 1, 0x15: 1, 0x16: 1, 0x1A: 1, 0x1C: 1, 0x1F: 1, 0x26: 2}
MQTT_FILE = 256
MQTT_NAME = 1024


def _mqtt_size(d, p):
    """The length of the packet at ``p`` with its head, 0 if none begins there."""
    n = 0
    for k in range(4):
        if p + 1 + k >= len(d):
            return 0
        n |= (d[p + 1 + k] & 0x7F) << 7 * k
        if not d[p + 1 + k] & 0x80:
            return n + 2 + k if d[p] >> 4 else 0
    return 0


def _varint(cur):
    n = 0
    for k in range(4):
        c = cur.num(1)
        n |= (c & 0x7F) << 7 * k
        if not c & 0x80:
            return n
    raise IndexError


def _mqtt_text(cur):
    return cur.raw(cur.num(2)).decode("utf-8", "replace")[:MQTT_NAME]


def _mqtt_alias(cur):
    """Steps over the properties of a version 5 packet -> the topic alias among them, or 0."""
    size_ = _varint(cur)
    inner = _Bytes(cur.data, cur.skip(size_), cur.p)
    alias = 0
    while inner.left():
        kind = inner.num(1)
        if kind in _MQTT_PROPERTY:
            value = inner.num(_MQTT_PROPERTY[kind])
            alias = value if kind == 0x23 else alias
        elif kind in _MQTT_TEXTS:
            for _ in range(_MQTT_TEXTS[kind]):
                inner.skip(inner.num(2))
        elif kind == 0x0B:
            _varint(inner)
        else:
            break
    return alias


def _mqtt_connect(cur, out, ctx):
    """The CONNECT packet -> the protocol level."""
    cur.skip(cur.num(2))
    level, flags = cur.num(1) & 0x7F, cur.num(1)
    cur.skip(2)
    if level == 5:
        _mqtt_alias(cur)
    client = _mqtt_text(cur)
    will = ""
    if flags & 0x04:
        if level == 5:
            _mqtt_alias(cur)
        will = _mqtt_text(cur)
        cur.skip(cur.num(2))
    user = _mqtt_text(cur) if flags & 0x80 else ""
    password = _mqtt_text(cur) if flags & 0x40 else ""
    out.append(item("mqtt", "client %s" % client, user, [["client id", client], ["user", user], ["last will", will]]))
    if flags & 0x40:
        out.append(login(user, password, "MQTT %s" % ctx.server))
    return level


def _mqtt_publish(side, cur, first, v5, topics, say, ctx):
    topic = _mqtt_text(cur)
    if first >> 1 & 3:
        cur.skip(2)
    alias = _mqtt_alias(cur) if v5 else 0
    if alias and topic:
        topics[alias] = topic
    topic = topic or topics.get(alias, "")
    way = "published by the server" if side.side else "published by the client"
    n = cur.left()
    if n <= MQTT_FILE:
        body = _text_or_hex(cur.raw(n)) if side.whole(cur.p, cur.end) else ""
        say.add("mqtt", "topic %s" % topic, way, [["topic", topic], ["first payload", body]])
    elif n <= ctx.room and len(say.out) < MAX_ITEMS:
        ctx.room -= n
        whole = side.whole(cur.p, cur.end)
        say.out.append(file_item(topic, cur.raw(n), way, [["topic", topic], ["complete", "" if whole else "no"]]))


def mqtt(t, ctx):
    """The client and its login, the topics it subscribes to, what is published; larger payloads are files."""
    out = ctx.found = []
    say = _Lines(out)
    sides = (Side(t, 0), Side(t, 1))
    level = 4
    topics = ({}, {})
    told = [(side.order(b), side.side, a, b) for side in sides for a, b in _framed(side, 2, _mqtt_size)]
    for _, who, a, b in _in_turn(told):
        side = sides[who]
        kind = side.data[a] >> 4
        cur = _Bytes(side.data, a + 1, b)
        try:
            _varint(cur)
            if kind == 1 and not who:
                level = _mqtt_connect(cur, out, ctx)
            elif kind == 2 and who:
                cur.skip(1)
                if cur.num(1):
                    refused(out, 0)
            elif kind == 3:
                _mqtt_publish(side, cur, side.data[a], level == 5, topics[who], say, ctx)
            elif kind == 8:
                cur.skip(2)
                if level == 5:
                    _mqtt_alias(cur)
                while cur.left():
                    topic = _mqtt_text(cur)
                    cur.skip(1)
                    say.add("mqtt", "topic %s" % topic, "subscribed", [["topic", topic]])
        except IndexError:
            continue
    return out


def redis(t, ctx):
    m = re.search(rb"\*[23]\r\n\$4\r\nAUTH\r\n(?:\$\d+\r\n([^\r]*)\r\n)?\$\d+\r\n([^\r]*)\r\n", t.data[0][:65536], re.I)
    if not m:
        return []
    return [login((m.group(1) or b"").decode("latin-1"), m.group(2).decode("latin-1"), "Redis %s" % ctx.server)]


_MYSQL_WIDTH = {1: 1, 2: 2, 13: 2, 3: 4, 9: 4, 4: 4, 5: 8, 8: 8, 6: 0}


def _mysql_size(d, p):
    return 4 + _le(d, p, 3)


def _mysql_number(cur):
    """A length-encoded integer."""
    first = cur.num(1)
    return first if first < 0xFB else cur.num({0xFC: 2, 0xFD: 3, 0xFE: 8}.get(first, 1 << 30))


def _mysql_greeting(cur):
    """The first packet of the server -> (version, capabilities)"""
    cur.skip(1)
    version = txt(cur.until_zero())
    able = 0
    if cur.left() >= 15:
        cur.skip(13)
        able = cur.num(2)
        if cur.left() >= 5:
            cur.skip(3)
            able |= cur.num(2) << 16
    return version, able


def _mysql_login(cur):
    """The login packet -> (user, database, capabilities)"""
    able = cur.num(2)
    if able & 0x200:
        able |= cur.num(2) << 16
        cur.skip(28)
    else:
        cur.skip(3)
    user = txt(cur.until_zero())
    base = ""
    if able & 8:
        try:
            if able & 0x200000:
                cur.skip(_mysql_number(cur))
            elif able & 0x8000:
                cur.skip(cur.num(1))
            else:
                cur.until_zero()
            base = txt(bytes(cur.data[cur.p:cur.end][:256]).split(b"\x00")[0])
        except IndexError:
            pass
    return user, base, able


def _mysql_attributes(cur):
    """Steps over the query attributes that may stand before a statement."""
    count = _mysql_number(cur)
    _mysql_number(cur)
    if not count:
        return
    nulls = cur.raw((count + 7) // 8)
    if cur.num(1) != 1:
        return
    kinds = []
    for _ in range(count):
        kinds.append(cur.num(2) & 0xFF)
        cur.skip(_mysql_number(cur))
    for n, kind in enumerate(kinds):
        if nulls[n >> 3] >> (n & 7) & 1:
            continue
        cur.skip(_MYSQL_WIDTH[kind] if kind in _MYSQL_WIDTH else cur.num(1) if kind in (7, 10, 11, 12) else _mysql_number(cur))


def _mysql_command(cur, say, attributes):
    command = cur.num(1)
    if command in (3, 0x16):
        if command == 3 and attributes:
            _mysql_attributes(cur)
        _statement(say, cur.raw(min(cur.left(), MESSAGE)), "query" if command == 3 else "prepared")
    elif command in (2, 5, 6, 0x11):
        name = txt(cur.raw(min(cur.left(), 256)).split(b"\x00")[0])
        said = {2: "use %s", 5: "create database %s", 6: "drop database %s", 0x11: "change user %s"}[command]
        say.add("sql", said % name, "command")
    elif command in (1, 7, 8, 9, 10, 12, 13, 0x12, 0x1E):
        say.add("sql", {1: "quit", 7: "refresh", 8: "shutdown", 9: "statistics", 10: "list processes", 12: "kill process",
                        13: "debug", 0x12: "send binary log", 0x1E: "send binary log"}[command], "command")


def _mysql_error(cur):
    cur.skip(1)
    code = cur.num(2)
    said = cur.raw(min(cur.left(), 1024))
    return "error %d: %s" % (code, txt(said[6:] if said[:1] == b"#" else said))


def mysql(t, ctx):
    """The user and the database, the statements and commands of the client, the errors that answer them."""
    out = ctx.found = []
    say = _Lines(out)
    sides = (Side(t, 0), Side(t, 1))
    told = []
    for a, b in _framed(sides[0], 4, _mysql_size):
        if sides[0].data[a + 3] == 0 or len(told) < 2:
            told.append((sides[0].order(b), 0, a, b))
    greeted = False
    for a, b in _framed(sides[1], 4, _mysql_size):
        if b - a > 6 and (sides[1].data[a + 4] == 0xFF or not greeted and sides[1].data[a + 4] == 10):
            told.append((sides[1].order(b), 1, a, b))
        greeted = True
    version = user = base = ""
    known = theirs = None
    mine = 0
    for _, who, a, b in _in_turn(told):
        d = sides[who].data
        cur = _Bytes(d, a + 4, b, "little")
        try:
            if who and d[a + 4] == 10:
                version, theirs = _mysql_greeting(cur)
            elif who:
                say.add("sql", _mysql_error(cur), "error")
            elif d[a + 3] == 0:
                _mysql_command(cur, say, mine & (theirs if theirs is not None else mine) & 1 << 27)
            elif known is None and d[a + 3] <= 2 and cur.left() > 32:
                user, base, mine = _mysql_login(cur)
                known = say.add("sql", "mysql %s" % (user or "?"), version,
                                [["server", version], ["user", user], ["database", base]])
                if mine & (theirs if theirs is not None else mine) & (0x20 | 1 << 26):
                    out.append(item("note", "compressed MySQL session", "statements cannot be read"))
                    break
        except IndexError:
            continue
    if known is None and version:
        out.insert(0, item("sql", "mysql ?", version, [["server", version]]))
    return out


_PG_ASKS_FIRST = (b"\x00\x00\x00\x08\x04\xd2\x16\x2f", b"\x00\x00\x00\x08\x04\xd2\x16\x30")


def postgres(t, ctx):
    """The startup message, behind a request for TLS or GSS that was turned down; a password sent in the clear;
    the statements and the errors that answer them."""
    out = ctx.found = []
    say = _Lines(out)
    c, s = t.data[0], t.data[1]
    p = 0
    while bytes(c[p:p + 8]) in _PG_ASKS_FIRST:
        p += 8
    answers = p >> 3
    if len(c) >= p + 9 and c[p + 4:p + 8] == b"\x00\x03\x00\x00":
        end = p + int.from_bytes(c[p:p + 4], "big")
        part = bytes(c[p + 8:min(end, p + MESSAGE)]).split(b"\x00")
        pairs = [[txt(part[i]), txt(part[i + 1])] for i in range(0, len(part) - 1, 2) if part[i]]
        kv = dict((k, v) for k, v in pairs)
        out.append(item("sql", "postgres %s" % kv.get("user", "?"), kv.get("database", ""), pairs))
        told = _pg_messages(s, answers)
        asks = [body for kind, body in told if kind == b"R" and len(body) >= 4 and body[:4] != b"\x00\x00\x00\x00"]
        said = next((body for kind, body in _pg_messages(c, end) if kind == b"p"), None)
        if said is not None and asks:
            out += _pg_login(kv.get("user"), said.rstrip(b"\x00"), asks[0], "PostgreSQL %s" % ctx.server)
            if (b"R", b"\x00\x00\x00\x00") not in told and any(k == b"E" for k, _ in told):
                refused(out, 1)
        p = end
    elif t.opened or p:
        return out
    _pg_talk(t, (p, answers), say)
    return out


def _pg_size(d, p):
    n = int.from_bytes(d[p + 1:p + 5], "big")
    return 1 + n if n >= 4 and (0x41 <= d[p] <= 0x7A or 0x31 <= d[p] <= 0x33) else 0


def _pg_talk(t, starts, say):
    """The statements of the client and the errors of the server from ``starts`` on."""
    sides = (Side(t, 0), Side(t, 1))
    told = []
    for side, start, wanted in zip(sides, starts, (b"QPF", b"E")):
        told += [(side.order(b), side.side, a, b) for a, b in _framed(side, 5, _pg_size, start) if side.data[a] in wanted]
    for _, who, a, b in _in_turn(told):
        d = sides[who].data
        body = bytes(d[a + 5:min(b, a + 5 + MESSAGE)])
        if who:
            parts = {x[:1]: txt(x[1:]) for x in body.split(b"\x00", 40)[:40]}
            if b"M" in parts:
                say.add("sql", "error %s: %s" % (parts.get(b"C", "?"), parts[b"M"]), "error")
        elif d[a] == 0x51:
            _statement(say, body.rstrip(b"\x00"), "query")
        elif d[a] == 0x50:
            _statement(say, (body.split(b"\x00", 2) + [b""])[1], "prepared")


def _pg_messages(data, p, limit=4000):
    """Typed PostgreSQL messages from ``p`` on -> [(type, body)], bodies cut at 64 KiB."""
    out = []
    while p + 5 <= len(data) and len(out) < limit:
        n = int.from_bytes(data[p + 1:p + 5], "big")
        if n < 4:
            break
        out.append((bytes(data[p:p + 1]), bytes(data[p + 5:p + 1 + min(n, 1 << 16)])))
        p += 1 + n
    return out


def _pg_login(user, said, asked, where):
    """The password message of a client against what the server asked for: clear text, or an MD5 hash with its salt."""
    how = asked[:4]
    if how == b"\x00\x00\x00\x03":
        return [login(user, txt(said), where)]
    if how == b"\x00\x00\x00\x05" and said.startswith(b"md5"):
        return [item("login", "%s / MD5 hash" % (user or "?"), where,
                     [["user", user], ["salt", asked[4:8].hex()], ["hash", txt(said)]])]
    return []


_TDS_CALLS = {1: "sp_cursor", 2: "sp_cursoropen", 3: "sp_cursorprepare", 4: "sp_cursorexecute", 5: "sp_cursorprepexec",
              6: "sp_cursorunprepare", 7: "sp_cursorfetch", 8: "sp_cursoroption", 9: "sp_cursorclose", 10: "sp_executesql",
              11: "sp_prepare", 12: "sp_execute", 13: "sp_prepexec", 14: "sp_prepexecrpc", 15: "sp_unprepare"}
_TDS_STATEMENT = {2: 0, 3: 1, 5: 1, 10: 0, 11: 1, 13: 1}


def _tds_size(d, p):
    n = int.from_bytes(d[p + 2:p + 4], "big")
    return n if n >= 8 and 1 <= d[p] <= 0x12 and d[p + 1] < 0x20 else 0


def _tds_messages(side):
    """(moment, side, type, body) of every message, its packets joined and cut at 64 KiB."""
    out = []
    body, kind = bytearray(), None
    for a, b in _framed(side, 8, _tds_size):
        if kind != side.data[a]:
            body, kind = bytearray(), side.data[a]
        if side.whole(a, b):
            body += side.data[a + 8:min(b, a + 8 + max(0, MESSAGE - len(body)))]
        if side.data[a + 1] & 1:
            if kind != 7:
                out.append((side.order(b), side.side, kind, bytes(body)))
            kind = None
    if kind is not None and body:
        out.append((side.order(len(side.data)), side.side, kind, bytes(body)))
    return out


def _utf16(raw):
    return bytes(raw[:len(raw) & ~1]).decode("utf-16-le", "replace")


def _tds_body(body):
    """A cursor on a request, behind the headers that newer versions put first."""
    cur = _Bytes(body, 0, None, "little")
    total = _le(body, 0, 4)
    if 4 < total <= len(body) and 6 <= _le(body, 4, 4) <= total - 4:
        cur.skip(total)
    return cur


def _tds_parameter(cur):
    """The value of one parameter of a call if it is text, None if it is not."""
    cur.skip(2 * cur.num(1) + 1)
    kind = cur.num(1)
    if kind in (0x26, 0x68, 0x6D, 0x6E, 0x6F):
        cur.skip(1)
        cur.skip(cur.num(1))
        return None
    if kind == 0x63:
        cur.skip(9)
        return _utf16(cur.raw(cur.num(4)))
    if kind != 0xE7:
        raise IndexError
    most = cur.num(2)
    cur.skip(5)
    if most != 0xFFFF:
        n = cur.num(2)
        return "" if n == 0xFFFF else _utf16(cur.raw(n))
    if cur.num(8) == (1 << 64) - 1:
        return ""
    parts = []
    while cur.left() >= 4:
        n = cur.num(4)
        if not n:
            break
        parts.append(cur.raw(min(n, cur.left())))
    return _utf16(b"".join(parts))


def _tds_call(body, say):
    """A remote procedure call: its name, and the statement where it carries one."""
    cur = _tds_body(body)
    n = cur.num(2)
    number = cur.num(2) if n == 0xFFFF else 0
    name = _TDS_CALLS.get(number, "procedure %d" % number) if n == 0xFFFF else _utf16(cur.raw(2 * n))
    cur.skip(2)
    place = _TDS_STATEMENT.get(next((k for k, v in _TDS_CALLS.items() if v == name.lower()), 0))
    texts = []
    try:
        while cur.left() and (place is None or len(texts) <= place) and len(texts) < 20:
            value = _tds_parameter(cur)
            if value is not None:
                texts.append(value)
    except IndexError:
        pass
    if place is not None and len(texts) > place:
        _statement(say, texts[place], name)
    else:
        say.add("sql", "exec %s %s" % (name, ", ".join("'%s'" % x for x in texts)), "call")


def _tds_login(body, out, ctx):
    """The login record -> whether numbers in answers are of the longer kind."""
    def text(at):
        start, n = _le(body, at, 2), _le(body, at + 2, 2)
        return body[start:start + 2 * n]

    if len(body) < 72:
        return True
    host, user, secret, program, server, base = (text(at) for at in (36, 40, 44, 48, 52, 68))
    user, base = _utf16(user), _utf16(base)
    out.append(item("sql", "mssql %s" % (user or "?"), base,
                    [["user", user], ["database", base], ["client", _utf16(host)], ["program", _utf16(program)],
                     ["server", _utf16(server)]]))
    if user:
        clear = bytes((c ^ 0xA5) >> 4 | (c ^ 0xA5) << 4 & 0xF0 for c in secret)
        out.append(login(user, _utf16(clear), "MS SQL %s" % ctx.server))
    return body[7] >= 0x72


def _tds_errors(body, long):
    """The error texts at the head of an answer, up to the first rows."""
    out = []
    cur = _Bytes(body, 0, None, "little")
    try:
        while cur.left():
            token = cur.num(1)
            if token in (0xFD, 0xFE, 0xFF):
                cur.skip(12 if long else 8)
            elif token == 0x79:
                cur.skip(4)
            elif token in (0xA9, 0xAA, 0xAB, 0xAD, 0xE3):
                one = _Bytes(cur.raw(cur.num(2)), 0, None, "little")
                if token == 0xAA:
                    number = one.num(4)
                    one.skip(2)
                    out.append((number, _utf16(one.raw(2 * one.num(2)))))
            else:
                break
    except IndexError:
        pass
    return out


def mssql(t, ctx):
    """The login, the statements and calls of the client, the errors that answer them."""
    out = ctx.found = ntlm(t)
    say = _Lines(out)
    long = True
    for _, who, kind, body in _in_turn(_tds_messages(Side(t, 0)) + _tds_messages(Side(t, 1))):
        try:
            if not who and kind == 1:
                cur = _tds_body(body)
                _statement(say, _utf16(cur.raw(cur.left())), "query")
            elif not who and kind == 3:
                _tds_call(body, say)
            elif not who and kind == 0x10:
                long = _tds_login(body, out, ctx)
            elif who and kind == 4:
                for number, said in _tds_errors(body, long):
                    say.add("sql", "error %d: %s" % (number, said), "error")
                    if number == 18456:
                        refused(out, 0)
        except IndexError:
            continue
    return out


_RPC_NAMES = {
    "e1af8308-5d1f-11c9-91a4-08002b14a0fa": "epm", "367abb81-9844-35f1-ad32-98f038001003": "svcctl",
    "1ff70682-0a51-30e8-076d-740be8cee98b": "atsvc", "86d35949-83c9-4044-b424-db363231fd0c": "taskscheduler",
    "12345778-1234-abcd-ef00-0123456789ac": "samr", "12345778-1234-abcd-ef00-0123456789ab": "lsarpc",
    "3919286a-b10c-11d0-9ba8-00c04fd92ef5": "dssetup", "e3514235-4b06-11d1-ab04-00c04fc2dcd2": "drsuapi",
    "4b324fc8-1670-01d3-1278-5a47bf6ee188": "srvsvc", "6bffd098-a112-3610-9833-46c3f87e345a": "wkssvc",
    "338cd001-2244-31f1-aaaa-900038001003": "winreg", "12345678-1234-abcd-ef00-01234567cffb": "netlogon",
    "12345678-1234-abcd-ef00-0123456789ab": "spoolss", "76f03f96-cdfd-44fc-a22c-64950a001209": "winspool",
    "82273fdc-e32a-18c3-3f78-827929dc23ea": "eventlog", "c681d488-d850-11d0-8c52-00c04fd90f7e": "efsrpc",
    "df1941c5-fe89-4e79-bf10-463657acf44d": "efsrpc", "6bffd098-a112-3610-9833-012892020162": "browser",
    "4fc742e0-4a10-11cf-8273-00aa004ae673": "netdfs", "50abc2a4-574d-40b3-9d66-ee4fd5fba076": "dnsserver",
    "894de0c0-0d55-11d3-a322-00c04fa321a1": "initshutdown", "a8e0653c-2744-4389-a61d-7373df8b2292": "fsrvp",
    "5a7b91f8-ff00-11d0-a9b2-00c04fb6e6fc": "messenger", "8d9f4e40-a03d-11ce-8f69-08003e30051b": "pnp",
    "afa8bd80-7d8a-11c9-bef4-08002b102989": "mgmt", "99fcfec4-5260-101b-bbcb-00aa0021347a": "IOXIDResolver",
    "4d9f4ab8-7d1c-11cf-861e-0020af6e7c57": "IActivation", "000001a0-0000-0000-c000-000000000046": "ISystemActivator",
    "00000131-0000-0000-c000-000000000046": "IRemUnknown", "00000143-0000-0000-c000-000000000046": "IRemUnknown2",
    "00020400-0000-0000-c000-000000000046": "IDispatch", "9556dc99-828c-11cf-a37e-00aa003240c7": "IWbemServices",
    "f309ad18-d86a-11d0-a075-00c04fb68820": "IWbemLevel1Login", "d4781cd6-e5d3-44df-ad94-930efe48a887": "IWbemLoginClientID",
    "f5cc5a18-4264-101a-8c59-08002b2f8426": "nspi", "1544f5e0-613c-11d1-93df-00c04fd7bd09": "rfr",
    "a4f1db00-ca47-1067-b31f-00dd010662da": "mapi", "f5cc59b4-4264-101a-8c59-08002b2f8426": "frsrpc",
    "897e2e5f-93f3-4376-9c9c-fd2277495c27": "frstrans", "b97db8b2-4c63-11cf-bff6-08002be23f2f": "clusapi",
    "ccd8c074-d0e5-4a40-92b4-d074faa6ba28": "witness", "3dde7c30-165d-11d1-ab8f-00805f14db40": "backupkey",
    "2f5f6520-ca46-1067-b319-00dd010662da": "tapi", "91ae6020-9e3c-11cf-8d7c-00aa00c091be": "icertpassage"}
_RPC_NDR64 = "71710533-beba-4937-8319-b5dbef9ccc36"
_RPC_FAULTS = {0x5: "access denied", 0x1C010002: "no such operation", 0x1C010003: "no such interface",
               0x1C00001A: "context mismatch", 0x6F7: "bad data"}
_RPC_OPS = {name: ops.split() for name, ops in {
    "svcctl": (
        "CloseServiceHandle ControlService DeleteService LockServiceDatabase QueryServiceObjectSecurity "
        "SetServiceObjectSecurity QueryServiceStatus SetServiceStatus UnlockServiceDatabase "
        "NotifyBootConfigStatus SCSetServiceBitsW ChangeServiceConfigW CreateServiceW EnumDependentServicesW "
        "EnumServicesStatusW OpenSCManagerW OpenServiceW QueryServiceConfigW QueryServiceLockStatusW "
        "StartServiceW GetServiceDisplayNameW GetServiceKeyNameW SCSetServiceBitsA ChangeServiceConfigA "
        "CreateServiceA EnumDependentServicesA EnumServicesStatusA OpenSCManagerA OpenServiceA "
        "QueryServiceConfigA QueryServiceLockStatusA StartServiceA GetServiceDisplayNameA GetServiceKeyNameA "
        "GetCurrentGroupStateW EnumServiceGroupW ChangeServiceConfig2A ChangeServiceConfig2W "
        "QueryServiceConfig2A QueryServiceConfig2W QueryServiceStatusEx EnumServicesStatusExA "
        "EnumServicesStatusExW ScBroadcastServiceControlMessage CreateServiceWOW64A CreateServiceWOW64W "
        "ScQueryServiceTagInfo NotifyServiceStatusChange GetNotifyResults CloseNotifyHandle ControlServiceExA "
        "ControlServiceExW ScSendPnPMessage ScValidatePnPService ScOpenServiceStatusHandle "
        "ScQueryServiceConfig QueryServiceConfigEx ScRegisterPreshutdownRestart ScReparseServiceDatabase "
        "QueryUserServiceName CreateWowService"),
    "atsvc": (
        "JobAdd JobDel JobEnum JobGetInfo"),
    "samr": (
        "Connect Close SetSecurity QuerySecurity Shutdown LookupDomain EnumDomains OpenDomain QueryDomainInfo "
        "SetDomainInfo CreateDomainGroup EnumDomainGroups CreateUser EnumDomainUsers CreateDomAlias "
        "EnumDomainAliases GetAliasMembership LookupNames LookupRids OpenGroup QueryGroupInfo SetGroupInfo "
        "AddGroupMember DeleteDomainGroup DeleteGroupMember QueryGroupMember SetMemberAttributesOfGroup "
        "OpenAlias QueryAliasInfo SetAliasInfo DeleteDomAlias AddAliasMember DeleteAliasMember "
        "GetMembersInAlias OpenUser DeleteUser QueryUserInfo SetUserInfo ChangePasswordUser GetGroupsForUser "
        "QueryDisplayInfo GetDisplayEnumerationIndex TestPrivateFunctionsDomain TestPrivateFunctionsUser "
        "GetUserPwInfo RemoveMemberFromForeignDomain QueryDomainInfo2 QueryUserInfo2 QueryDisplayInfo2 "
        "GetDisplayEnumerationIndex2 CreateUser2 QueryDisplayInfo3 AddMultipleMembersToAlias "
        "RemoveMultipleMembersFromAlias OemChangePasswordUser2 ChangePasswordUser2 GetDomPwInfo Connect2 "
        "SetUserInfo2 SetBootKeyInformation GetBootKeyInformation Connect3 Connect4 ChangePasswordUser3 "
        "Connect5 RidToSid SetDsrmPassword ValidatePassword"),
    "lsarpc": (
        "Close Delete EnumPrivs QuerySecurity SetSecObj ChangePassword OpenPolicy QueryInfoPolicy "
        "SetInfoPolicy ClearAuditLog CreateAccount EnumAccounts CreateTrustedDomain EnumTrustDom LookupNames "
        "LookupSids CreateSecret OpenAccount EnumPrivsAccount AddPrivilegesToAccount "
        "RemovePrivilegesFromAccount GetQuotasForAccount SetQuotasForAccount GetSystemAccessAccount "
        "SetSystemAccessAccount OpenTrustedDomain QueryTrustedDomainInfo SetInformationTrustedDomain "
        "OpenSecret SetSecret QuerySecret LookupPrivValue LookupPrivName LookupPrivDisplayName DeleteObject "
        "EnumAccountsWithUserRight EnumAccountRights AddAccountRights RemoveAccountRights "
        "QueryTrustedDomainInfoBySid SetTrustedDomainInfo DeleteTrustedDomain StorePrivateData "
        "RetrievePrivateData OpenPolicy2 GetUserName QueryInfoPolicy2 SetInfoPolicy2 "
        "QueryTrustedDomainInfoByName SetTrustedDomainInfoByName EnumTrustedDomainsEx CreateTrustedDomainEx "
        "CloseTrustedDomainEx QueryDomainInformationPolicy SetDomainInformationPolicy OpenTrustedDomainByName "
        "TestCall LookupSids2 LookupNames2 CreateTrustedDomainEx2 - - - - - - - - LookupNames3 - - - - "
        "QueryForestTrustInformation SetForestTrustInformation - LookupSids3 LookupNames4"),
    "srvsvc": (
        "NetCharDevEnum NetCharDevGetInfo NetCharDevControl NetCharDevQEnum NetCharDevQGetInfo "
        "NetCharDevQSetInfo NetCharDevQPurge NetCharDevQPurgeSelf NetConnEnum NetFileEnum NetFileGetInfo "
        "NetFileClose NetSessEnum NetSessDel NetShareAdd NetShareEnumAll NetShareGetInfo NetShareSetInfo "
        "NetShareDel NetShareDelSticky NetShareCheck NetSrvGetInfo NetSrvSetInfo NetDiskEnum "
        "NetServerStatisticsGet NetTransportAdd NetTransportEnum NetTransportDel NetRemoteTOD "
        "NetSetServiceBits NetPathType NetPathCanonicalize NetPathCompare NetNameValidate "
        "NETRPRNAMECANONICALIZE NetPRNameCompare NetShareEnum"),
    "wkssvc": (
        "NetWkstaGetInfo NetWkstaSetInfo NetWkstaEnumUsers NetrWkstaUserGetInfo NetrWkstaUserSetInfo "
        "NetWkstaTransportEnum NetrWkstaTransportAdd NetrWkstaTransportDel NetrUseAdd NetrUseGetInfo "
        "NetrUseDel NetrUseEnum NetrMessageBufferSend NetrWorkstationStatisticsGet NetrLogonDomainNameAdd "
        "NetrLogonDomainNameDel NetrJoinDomain NetrUnjoinDomain NetrRenameMachineInDomain NetrValidateName "
        "NetrGetJoinInformation NetrGetJoinableOus NetrJoinDomain2 NetrUnjoinDomain2 "
        "NetrRenameMachineInDomain2 NetrValidateName2 NetrGetJoinableOus2 NetrAddAlternateComputerName "
        "NetrRemoveAlternateComputerName NetrSetPrimaryComputername NetrEnumerateComputerNames"),
    "winreg": (
        "OpenHKCR OpenHKCU OpenHKLM OpenHKPD OpenHKU CloseKey CreateKey DeleteKey DeleteValue EnumKey "
        "EnumValue FlushKey GetKeySecurity LoadKey NotifyChangeKeyValue OpenKey QueryInfoKey QueryValue "
        "ReplaceKey RestoreKey SaveKey SetKeySecurity SetValue UnLoadKey InitiateSystemShutdown "
        "AbortSystemShutdown GetVersion OpenHKCC OpenHKDD QueryMultipleValues InitiateSystemShutdownEx "
        "SaveKeyEx OpenHKPT OpenHKPN QueryMultipleValues2 DeleteKeyEx"),
    "epm": (
        "Insert Delete Lookup Map LookupHandleFree InqObject MgmtDelete"),
    "netlogon": (
        "NetrLogonUasLogon NetrLogonUasLogoff NetrLogonSamLogon NetrLogonSamLogoff NetrServerReqChallenge "
        "NetrServerAuthenticate NetrServerPasswordSet NetrDatabaseDeltas NetrDatabaseSync NetrAccountDeltas "
        "NetrAccountSync NetrGetDCName NetrLogonControl NetrGetAnyDCName NetrLogonControl2 "
        "NetrServerAuthenticate2 NetrDatabaseSync2 NetrDatabaseRedo NetrLogonControl2Ex "
        "NetrEnumerateTrustedDomains DsrGetDcName NetrLogonGetCapabilities NetrLogonSetServiceBits "
        "NetrLogonGetTrustRid NetrLogonComputeServerDigest NetrLogonComputeClientDigest "
        "NetrServerAuthenticate3 DsrGetDcNameEx DsrGetSiteName NetrLogonGetDomainInfo NetrServerPasswordSet2 "
        "NetrServerPasswordGet NetrLogonSendToSam DsrAddressToSiteNamesW DsrGetDcNameEx2 "
        "NetrLogonGetTimeServiceParentDomain NetrEnumerateTrustedDomainsEx DsrAddressToSiteNamesExW "
        "DsrGetDcSiteCoverageW NetrLogonSamLogonEx DsrEnumerateDomainTrusts DsrDeregisterDnsHostRecords "
        "NetrServerTrustPasswordsGet DsrGetForestTrustInformation NetrGetForestTrustInformation "
        "NetrLogonSamLogonWithFlags NetrServerGetTrustInfo"),
    "efsrpc": (
        "EfsRpcOpenFileRaw EfsRpcReadFileRaw EfsRpcWriteFileRaw EfsRpcCloseRaw EfsRpcEncryptFileSrv "
        "EfsRpcDecryptFileSrv EfsRpcQueryUsersOnFile EfsRpcQueryRecoveryAgents EfsRpcRemoveUsersFromFile "
        "EfsRpcAddUsersToFile EfsRpcSetFileEncryptionKey EfsRpcNotSupported EfsRpcFileKeyInfo "
        "EfsRpcDuplicateEncryptionInfoFile"),
    "spoolss": (
        "EnumPrinters OpenPrinter SetJob GetJob EnumJobs AddPrinter DeletePrinter SetPrinter GetPrinter "
        "AddPrinterDriver EnumPrinterDrivers GetPrinterDriver GetPrinterDriverDirectory DeletePrinterDriver "
        "AddPrintProcessor EnumPrintProcessor GetPrintProcessorDirectory StartDocPrinter StartPagePrinter "
        "WritePrinter EndPagePrinter AbortPrinter ReadPrinter EndDocPrinter AddJob ScheduleJob GetPrinterData "
        "SetPrinterData WaitForPrinterChange ClosePrinter AddForm DeleteForm GetForm SetForm EnumForms "
        "EnumPorts EnumMonitors AddPort ConfigurePort DeletePort CreatePrinterIC PlayDiscriptOnPrinterIC "
        "DeletePrinterIC AddPrinterConnection DeletePrinterConnection PrinterMessageBox AddMonitor "
        "DeleteMonitor DeletePrintProcessor AddPrintProvider DeletePrintProvider EnumPrintProcDataTypes "
        "ResetPrinter GetPrinterDriver2 FindFirstPrinterChangeNotification FindNextPrinterChangeNotification "
        "FCPN RouterFindFirstPrinterNotificationOld ReplyOpenPrinter RouterReplyPrinter ReplyClosePrinter "
        "AddPortEx RemoteFindFirstPrinterChangeNotification SpoolerInit ResetPrinterEx RFFPCNEX RRPCN "
        "RFNPCNEX - OpenPrinterEx AddPrinterEx - EnumPrinterData DeletePrinterData - - - SetPrinterDataEx "
        "GetPrinterDataEx EnumPrinterDataEx EnumPrinterKey DeletePrinterDataEx - - DeletePrinterDriverEx - - "
        "- - AddPrinterDriverEx"),
    "initshutdown": (
        "Init Abort InitEx"),
    "eventlog": (
        "ClearEventLogW BackupEventLogW CloseEventLog DeregisterEventSource GetNumRecords GetOldestRecord "
        "ChangeNotify OpenEventLogW RegisterEventSourceW OpenBackupEventLogW ReadEventLogW ReportEventW "
        "ClearEventLogA BackupEventLogA OpenEventLogA RegisterEventSourceA OpenBackupEventLogA ReadEventLogA "
        "ReportEventA RegisterClusterSvc DeregisterClusterSvc WriteClusterEvents GetLogInformation"),
    "drsuapi": (
        "Bind Unbind ReplicaSync GetNCChanges UpdateRefs ReplicaAdd ReplicaDel ReplicaModify VerifyNames "
        "GetMemberships InterDomainMove GetNT4ChangeLog CrackNames WriteSPN RemoveDsServer RemoveDsDomain "
        "DomainControllerInfo AddEntry ExecuteKCC GetReplInfo AddSidHistory GetMemberships2 "
        "ReplicaVerifyObjects GetObjectExistence QuerySitesByCost"),
    "taskscheduler": (
        "HighestVersion RegisterTask RetrieveTask CreateFolder SetSecurity GetSecurity EnumFolders EnumTasks "
        "EnumInstances GetInstanceInfo StopInstance Stop Run Delete Rename"),
    "IActivation": "RemoteActivation",
    "ISystemActivator": "- - - RemoteGetClassObject RemoteCreateInstance",
    "IWbemServices": (
        "- - - OpenNamespace CancelAsyncCall QueryObjectSink GetObject GetObjectAsync PutClass PutClassAsync "
        "DeleteClass DeleteClassAsync CreateClassEnum CreateClassEnumAsync PutInstance PutInstanceAsync "
        "DeleteInstance DeleteInstanceAsync CreateInstanceEnum CreateInstanceEnumAsync ExecQuery ExecQueryAsync "
        "ExecNotificationQuery ExecNotificationQueryAsync ExecMethod ExecMethodAsync"),
}.items()}
RPC_STUB = 1 << 14
RPC_LOOK = 4 << 20
PIPE_ROOM = 16 << 20


def _uuid(raw):
    """A UUID as it is written; ``raw`` has its first three parts little-endian."""
    return "%s-%s-%s-%s-%s" % (raw[3::-1].hex(), raw[5:3:-1].hex(), raw[7:5:-1].hex(), raw[8:10].hex(), raw[10:16].hex())


def _rpc_uuid(cur):
    raw = cur.raw(16)
    return _uuid(raw) if cur.order == "little" else _uuid(raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:])


def _rpc_order(d, at):
    return "little" if d[at] & 0x10 else "big"


def _rpc_size(d, p):
    if d[p] != 5 or d[p + 1] > 1 or d[p + 2] > 19 or d[p + 4] & 0xEF:
        return 0
    return int.from_bytes(d[p + 8:p + 10], _rpc_order(d, p + 4))


def _rpc_texts(stub, order, step=4):
    """The wide strings of a request, each found by the three counts that stand before it."""
    out = []
    p = 0
    while p + 3 * step < len(stub) and len(out) < 32:
        most, offset, n = (int.from_bytes(stub[p + k * step:p + (k + 1) * step], order) for k in range(3))
        start = p + 3 * step
        if 2 <= n <= most < 1 << 20 and (offset == 0 or offset == 2 * n == 2 * most) and start + 2 * n <= len(stub):
            said = stub[start:start + 2 * n].decode("utf-16-le" if order == "little" else "utf-16-be", "replace").rstrip("\x00")
            if said and all(c.isprintable() and c != "\ufffd" or c in "\r\n\t" for c in said):
                out.append(said)
                p = start + 2 * n + (-2 * n) % step
                continue
        p += step
    return out


def _rpc_answers(side):
    """{call id: what a bind or a request was told}: the results of a bind, 'refused', or the text of a fault."""
    d = side.data
    out = {}
    for a, b in _framed(side, 16, _rpc_size):
        kind = d[a + 2]
        if kind not in (3, 12, 13, 15):
            continue
        cur = _Bytes(d, a + 12, b, _rpc_order(d, a + 4))
        try:
            call = cur.num(4)
            if kind == 13:
                out[call] = "refused"
            elif kind == 3:
                cur.skip(8)
                code = cur.num(4)
                out[call] = _RPC_FAULTS.get(code, "fault 0x%08x" % code)
            else:
                cur.skip(8)
                cur.skip(cur.num(2))
                cur.skip((a - cur.p) % 4)
                count = cur.num(1)
                cur.skip(3)
                results = []
                for _ in range(count):
                    results.append(cur.num(2))
                    cur.skip(22)
                out[call] = results
        except IndexError:
            continue
    return out


def _rpc_bind(cur, answer, contexts, say):
    """The interfaces a bind asks for; ``contexts`` learns what each number stands for."""
    cur.skip(8)
    count = cur.num(1)
    cur.skip(3)
    asked = {}
    for n in range(count):
        ident, ways = cur.num(2), cur.num(1)
        cur.skip(1)
        name, version = _rpc_uuid(cur), cur.num(4)
        syntaxes = [(_rpc_uuid(cur), cur.num(4))[0] for _ in range(ways)]
        taken = answer is None or answer != "refused" and (n >= len(answer) or answer[n] == 0)
        asked[name] = (version, asked.get(name, (0, False))[1] or taken)
        contexts[ident] = (name, 8 if _RPC_NDR64 in syntaxes[:1] else 4)
    for name, (version, taken) in asked.items():
        say.add("rpc", _RPC_NAMES.get(name, name), "bind" if taken else "bind refused",
                [["interface", name], ["version", "%d.%d" % (version & 0xFFFF, version >> 16)]])


def _rpc_ask(name, op, stub, order, step, sealed, fault, say):
    """One line for a request: the operation by name, with the texts it carries."""
    short = _RPC_NAMES.get(name, name)
    names = _RPC_OPS.get(short, ())
    said = names[op] if op < len(names) and names[op] != "-" else "operation %d" % op
    texts = [] if sealed else _rpc_texts(stub, order, step)
    if short == "epm" and op == 3 and not sealed:
        at = stub.find(b"\x13\x00\x0d")
        wanted = _uuid(stub[at + 3:at + 19]) if 0 <= at <= len(stub) - 19 else ""
        texts = [_RPC_NAMES.get(wanted, wanted)] if wanted else []
    info = " ".join(texts) or ("encrypted" if sealed else "")
    say.add("rpc", "%s %s" % (short, said), "%s, %s" % (info, fault) if info and fault else info or fault,
            [["interface", name], ["operation", str(op)], ["texts", "\n".join(texts)], ["answer", fault]])


def _rpc_talk(t, say):
    """The binds and the requests of either end of a connection or a pipe."""
    sides = (Side(t, 0), Side(t, 1))
    for side, other in (sides, sides[::-1]):
        d = side.data
        contexts = {}
        answers = None
        look = RPC_LOOK
        for a, b in _framed(side, 16, _rpc_size):
            kind, flags = d[a + 2], d[a + 3]
            if kind not in (0, 11, 14) or not flags & 1:
                continue
            if answers is None:
                answers = _rpc_answers(other)
            cur = _Bytes(d, a + 10, b, _rpc_order(d, a + 4))
            try:
                auth, answer = cur.num(2), answers.get(cur.num(4))
                if kind:
                    _rpc_bind(cur, answer if isinstance(answer, (list, str)) else None, contexts, say)
                    continue
                cur.skip(4)
                name, step = contexts.get(cur.num(2), ("unknown interface", 4))
                op = cur.num(2)
                if flags & 0x80:
                    cur.skip(16)
                tail = b - auth - 8 if auth and b - auth - 8 >= cur.p else b
                sealed = tail < b and d[tail + 1] == 6
                stub = bytes(d[cur.p:min(tail, cur.p + min(look, RPC_STUB))])
                look -= len(stub)
                _rpc_ask(name, op, stub, cur.order, step, sealed,
                         answer if isinstance(answer, str) else "", say)
            except IndexError:
                continue


def _rpc_datagrams(t, say):
    """The requests of the connectionless kind, each of which names its interface."""
    look = RPC_LOOK
    for _, chunk in t.chunks:
        b = bytes(chunk)
        if len(b) < 80 or b[0] != 4 or b[1] != 0 or int.from_bytes(b[76:78], _rpc_order(b, 4)):
            continue
        cur = _Bytes(b, 24, None, _rpc_order(b, 4))
        name = _rpc_uuid(cur)
        cur.skip(28)
        stub = b[80:80 + min(look, RPC_STUB)]
        look -= len(stub)
        _rpc_ask(name, cur.num(2), stub, cur.order, 4, b[78] > 0, "", say)


def dcerpc(t, ctx):
    """NTLM logins, the interfaces that are bound and the operations that are asked for."""
    out = ctx.found = ntlm(t)
    say = _Lines(out)
    if t.tcp:
        _rpc_talk(t, say)
    else:
        _rpc_datagrams(t, say)
    return out


def _smb2_pipe_parts(d, h, b, asked):
    """(handle, start, end) of what an SMB2 message carries to or from a handle, for every command in it."""
    while h + 64 <= b and d[h:h + 4] == b"\xfeSMB":
        cmd, flags, nxt, mid = _le(d, h + 12, 2), _le(d, h + 16, 4), _le(d, h + 20, 4), _le(d, h + 24, 8)
        end = h + nxt if 64 <= nxt <= b - h else b
        body = h + 64
        if body + 48 <= end and cmd == 11 and _le(d, body + 4, 4) == 0x11C017:
            at = body + (32 if flags & 1 else 24)
            yield bytes(d[body + 8:body + 24]), h + _le(d, at, 4), min(end, h + _le(d, at, 4) + _le(d, at + 4, 4))
        elif cmd == 9 and not flags & 1 and body + 32 <= end:
            at = h + _le(d, body + 2, 2)
            yield bytes(d[body + 16:body + 32]), at, min(end, at + _le(d, body + 4, 4))
        elif cmd == 8 and not flags & 1 and body + 32 <= end:
            asked[mid] = bytes(d[body + 16:body + 32])
        elif cmd == 8 and body + 16 <= end and mid in asked:
            if _le(d, h + 8, 4) != 0x103:
                at = h + d[body + 2]
                yield asked.pop(mid), at, min(end, at + _le(d, body + 4, 4))
        if not 64 <= nxt <= b - h:
            return
        h += nxt


def _smb1_pipe_parts(d, h, b, asked):
    """The same of an SMB1 message: writes, reads and transactions on a pipe."""
    key = (_le(d, h + 26, 2), _le(d, h + 30, 2))
    answer = d[h + 9] & 0x80
    for cmd, w, wc, _, _ in _smb1_blocks(d, h, b):
        if cmd == 0x2F and not answer and wc >= 12:
            at = h + _le(d, w + 22, 2)
            yield _le(d, w + 4, 2), at, min(b, at + _le(d, w + 20, 2))
        elif cmd == 0x2E and not answer and wc >= 3:
            asked[key] = _le(d, w + 4, 2)
        elif cmd == 0x25 and not answer and wc >= 16 and _le(d, w + 28, 2) == 0x26:
            asked[key] = _le(d, w + 30, 2)
            at = h + _le(d, w + 24, 2)
            yield asked[key], at, min(b, at + _le(d, w + 22, 2))
        elif cmd == 0x2E and answer and wc >= 12 and key in asked:
            at = h + _le(d, w + 12, 2)
            yield asked.pop(key), at, min(b, at + _le(d, w + 10, 2))
        elif cmd == 0x25 and answer and wc >= 10 and key in asked:
            at = h + _le(d, w + 14, 2)
            yield asked.pop(key), at, min(b, at + _le(d, w + 12, 2))


def _smb_pipes(sides):
    """The talk on every handle of an SMB session that begins as DCE/RPC does."""
    pipes, asked = {}, {}
    room = PIPE_ROOM
    told = [(side.order(b), side.side, a, b) for side in sides for a, b in smb_frames(side) if side.data[a] in (0xFE, 0xFF)]
    for _, who, a, b in _in_turn(told):
        d = sides[who].data
        parts = _smb2_pipe_parts if d[a] == 0xFE else _smb1_pipe_parts
        for key, start, end in parts(d, a, b, asked) if b - a >= 35 else ():
            if key not in pipes:
                pipes[key] = Talk() if start + 16 <= end and _rpc_size(d, start) >= 16 else None
            pipe = pipes[key]
            if pipe is None or start >= end or end - start > room or not sides[who].whole(start, end):
                continue
            room -= end - start
            pipe.chunks.append([who, bytearray(d[start:end])])
    return [pipe for pipe in pipes.values() if pipe is not None]


_SUNRPC = {100000: "portmap", 100001: "rstat", 100002: "rusers", 100003: "nfs", 100004: "ypserv", 100005: "mount",
           100007: "ypbind", 100009: "yppasswd", 100011: "rquota", 100021: "nlm", 100024: "status", 100227: "nfsacl",
           100232: "sadmind", 100068: "cmsd", 100083: "ttdbserver", 1073741824: "nfs callback"}
_NFS_ERRORS = {1: "not permitted", 2: "no such file", 5: "input or output error", 13: "access denied", 17: "exists already",
               20: "no directory", 21: "is a directory", 27: "too large", 28: "no space left", 30: "read-only", 63: "name too long",
               66: "not empty", 69: "over quota", 70: "stale handle"}
_NFS3 = {3: "lookup", 6: "read", 7: "write", 8: "create", 9: "make directory", 10: "symbolic link", 11: "make node",
         12: "remove", 13: "remove directory", 14: "rename", 15: "link"}
_NFS2 = {4: "lookup", 6: "read", 8: "write", 9: "create", 10: "remove", 11: "rename", 12: "link", 13: "symbolic link",
         14: "make directory", 15: "remove directory"}
_NFS_MAKES = frozenset(("lookup", "create", "make directory", "symbolic link", "make node"))
_NFS4_ASKS = {3: 4, 4: 20, 5: 12, 7: 8, 8: 16, 10: 0, 16: 0, 19: 4, 20: 20, 21: 28, 23: 0, 24: 0, 27: 0, 30: 8, 31: 0, 32: 0,
              52: 4, 53: 32}
_NFS4_ANSWERS = {3: 8, 4: 16, 5: 8, 7: 0, 8: 0, 11: 20, 15: 0, 16: 0, 17: 0, 19: 0, 20: 16, 21: 16, 22: 0, 23: 0, 24: 0,
                 28: 20, 29: 40, 30: 0, 31: 0, 32: 0, 37: 0, 38: 16, 53: 36}
_NFS4_NAMED = {11: "link", 15: "lookup", 28: "remove", 29: "rename", 33: "security of"}
RPC_RECORD = 1 << 25
NFS_HANDLES = 50000
NFS_PATH = 1024


def _joined(folder, name):
    return "%s/%s" % (folder.rstrip("/"), name) if folder and len(folder) < NFS_PATH else name


def _opaque(cur, most=RPC_RECORD):
    """(start, end) of a counted run of bytes, its padding passed over."""
    n = cur.num(4)
    if n > most:
        raise IndexError
    at = cur.skip(n)
    cur.skip(min(cur.left(), -n % 4))
    return at, at + n


def _xdr_text(cur, most=NFS_PATH):
    a, b = _opaque(cur, most)
    return bytes(cur.data[a:b]).decode("utf-8", "replace")


def _handle(cur, version):
    if version == 2:
        return cur.raw(32)
    a, b = _opaque(cur, 128)
    return bytes(cur.data[a:b])


def _record_size(d, p):
    n = int.from_bytes(d[p:p + 4], "big") & 0x7FFFFFFF
    return 4 + n if 0 < n <= RPC_RECORD else 0


def _rpc_records(t, side):
    """(moment, side, bytes, start, end, side again if the bytes are its own) of every message of ONC RPC."""
    if not t.tcp:
        start = 0
        for end in side.ends:
            yield side.order(end), side.side, side.data, start, end, side
            start = end
        return
    parts = []
    for a, b in _framed(side, 4, _record_size):
        parts.append((a + 4, b))
        if not side.data[a] & 0x80:
            continue
        if len(parts) == 1:
            yield side.order(b), side.side, side.data, a + 4, b, side
        elif all(side.whole(x, y) for x, y in parts):
            joined = b"".join(side.data[x:y] for x, y in parts)
            yield side.order(b), side.side, joined, 0, len(joined), None
        parts = []


class _Nfs:
    """What a session told about files: the names of handles, the pieces read and written."""

    def __init__(self, say):
        self.say = say
        self.names = {}
        self.files = {}

    def below(self, folder, name):
        """The path of ``name`` in the folder with this handle, as far as it is known."""
        return _joined(self.names.get(folder, ""), name)

    def learn(self, handle, path):
        if path and (handle in self.names or len(self.names) < NFS_HANDLES):
            self.names[handle] = path

    def file(self, handle, path=""):
        return self.files.setdefault(handle, {"path": path, "size": None, "read": [], "written": []})

    def take(self, f, way, at, source):
        """Keeps the bytes of ``source`` (data, start, end, side) as the piece at ``at``."""
        data, a, b, side = source
        for x, y in side.real(a, b) if side else [(a, b)]:
            f[way].append((at + x - a, bytes(data[x:y])))

    def note(self, what, path, status=None):
        if path:
            self.say.add("nfs", path, what if not status else "%s, %s" % (what, _NFS_ERRORS.get(status, "error %d" % status)))

    def list_files(self, ctx):
        for handle, f in self.files.items():
            path = f["path"] or self.names.get(handle, "") or "handle-%s" % handle.hex()[-16:]
            for way, label in (("read", "download"), ("written", "upload")):
                if not f[way] or len(self.say.out) >= MAX_ITEMS:
                    continue
                data, holes, cut = ctx.assemble(f[way])
                known = f["size"] if way == "read" else None
                if known is not None and known > len(data):
                    holes = holes + [(len(data), known)]
                self.say.out.append(file_item(path, data, label, [
                    ["path", path], ["direction", "read from the server" if way == "read" else "written to the server"],
                    ["size on the server", str(known) if known else ""], ["bytes seen", str(covered(f[way]))],
                    ["complete", "no" if holes or cut else ""], ["missing", holes_text(holes)]]))


def _nfs_ask(nfs, version, proc, cur, side):
    """A call of version 2 or 3 -> what its answer needs: (what, path, handle, offset, source)"""
    what = (_NFS2 if version == 2 else _NFS3).get(proc)
    if what is None:
        return None
    handle = _handle(cur, version)
    if what in ("read", "write"):
        if version == 2 and what == "write":
            cur.skip(4)
        at = cur.num(4 if version == 2 else 8)
        source = None
        if what == "write":
            cur.skip(4 if version == 2 else 8)
            source = (cur.data, *_opaque(cur), side)
        return what, nfs.names.get(handle, ""), handle, at, source
    if what == "link":
        handle = _handle(cur, version)
    path = nfs.below(handle, _xdr_text(cur))
    if what == "rename":
        path += " > " + nfs.below(_handle(cur, version), _xdr_text(cur))
    return what, path, handle, 0, None


def _nfs_size(cur, version):
    """The size of a file from the attributes that stand here."""
    if version == 3 and not cur.num(4):
        return None
    cur.skip(20)
    size_ = cur.num(4 if version == 2 else 8)
    cur.skip(44 if version == 2 else 56)
    return size_


def _nfs_answer(nfs, version, call, cur, side):
    """What an answer adds; ``cur`` is None for a call that was never answered."""
    what, path, handle, at, source = call
    status = cur.num(4) if cur else None
    if what == "write":
        if status:
            nfs.note(what, path or "a file", status)
        else:
            nfs.take(nfs.file(handle), "written", at, source)
        return
    if what == "read":
        if status:
            nfs.note(what, path or "a file", status)
        elif cur:
            f = nfs.file(handle)
            known = _nfs_size(cur, version)
            f["size"] = known if known is not None else f["size"]
            if version == 3:
                cur.skip(8)
            nfs.take(f, "read", at, (cur.data, *_opaque(cur), side))
        return
    nfs.note(what, path, status)
    if status == 0 and what in _NFS_MAKES and (version != 3 or what == "lookup" or cur.num(4)) \
            and not (version == 2 and what == "symbolic link"):
        nfs.learn(_handle(cur, version), path)


def _nfs4_attributes(cur):
    cur.skip(4 * min(cur.num(4), 1 << 16))
    _opaque(cur)


def _nfs4_open(cur):
    """The arguments of OPEN -> (whether it creates, the name)"""
    cur.skip(20)
    _opaque(cur)
    creates = cur.num(4) == 1
    if creates:
        how = cur.num(4)
        if how in (2, 3):
            cur.skip(8)
        if how != 2:
            _nfs4_attributes(cur)
    claim = cur.num(4)
    if claim == 1:
        cur.skip(4)
    elif claim in (2, 5):
        cur.skip(16)
    return creates, _xdr_text(cur) if claim in (0, 2, 3) else ""


def _nfs4_ask(cur, side):
    """The operations of a compound call, up to the first that is not known -> [(number, what it needs), ...]"""
    _opaque(cur)
    cur.skip(4)
    out = []
    for _ in range(min(cur.num(4), 256)):
        op = cur.num(4)
        told = None
        if op in _NFS4_ASKS:
            cur.skip(_NFS4_ASKS[op])
        elif op == 22:
            told = _handle(cur, 4)
        elif op in _NFS4_NAMED:
            told = _xdr_text(cur)
            if op == 29:
                told = (told, _xdr_text(cur))
        elif op == 9:
            cur.skip(4 * min(cur.num(4), 1 << 16))
        elif op in (17, 34, 37):
            cur.skip(16 if op == 34 else 0)
            _nfs4_attributes(cur)
        elif op == 6:
            kind = cur.num(4)
            if kind == 5:
                _opaque(cur)
            elif kind in (3, 4):
                cur.skip(8)
            told = _xdr_text(cur)
            _nfs4_attributes(cur)
        elif op == 18:
            told = _nfs4_open(cur)
        elif op == 25:
            cur.skip(16)
            told = cur.num(8)
            cur.skip(4)
        elif op == 26:
            cur.skip(24)
            cur.skip(4 * min(cur.num(4), 1 << 16))
        elif op == 38:
            cur.skip(16)
            at = cur.num(8)
            cur.skip(4)
            told = (at, (cur.data, *_opaque(cur), side))
        else:
            break
        out.append((op, told))
    return out


def _nfs4_opened(cur):
    """Steps over the result of OPEN."""
    cur.skip(40)
    cur.skip(4 * min(cur.num(4), 1 << 16))
    kind = cur.num(4)
    if kind in (1, 2):
        cur.skip(20)
        if kind == 2:
            cur.skip(12)
        cur.skip(12)
        _opaque(cur)
    elif kind == 3 and cur.num(4) in (1, 2):
        cur.skip(4)


def _nfs4_result(op, cur):
    """Steps over the result of an operation whose content is not used."""
    if op in _NFS4_ANSWERS:
        cur.skip(_NFS4_ANSWERS[op])
    elif op == 9:
        _nfs4_attributes(cur)
    elif op == 6:
        cur.skip(20)
        cur.skip(4 * min(cur.num(4), 1 << 16))
    elif op == 18:
        _nfs4_opened(cur)
    elif op == 27:
        _opaque(cur)
    elif op == 26:
        cur.skip(8)
        while cur.num(4):
            cur.skip(8)
            _opaque(cur)
            _nfs4_attributes(cur)
        cur.skip(4)
    else:
        raise IndexError


def _nfs4_answer(nfs, asked, cur, side):
    """Follows the operations of a compound call and their results; without an answer only what was asked is told."""
    if cur:
        cur.skip(4)
        _opaque(cur)
        cur.skip(4)
    handle, path, saved = None, "", (None, "")
    for op, told in asked:
        status = None
        if cur:
            if cur.num(4) != op:
                return
            status = cur.num(4)
        name = told[1] if op == 18 else told if op in (6, 11, 15, 28, 33) else ""
        folder = path
        if name:
            path = _joined(folder, name)
            what = _NFS4_NAMED.get(op) or ("create" if op == 6 or told[0] else "open")
            nfs.note(what, path, status)
            handle = None
        elif op == 29:
            nfs.note("rename", "%s > %s" % (_joined(saved[1], told[0]), _joined(folder, told[1])), status)
        if status:
            if op in (25, 38):
                nfs.note("read" if op == 25 else "write", path or "a file", status)
            return
        if op == 22:
            handle, path = told, nfs.names.get(told, "")
        elif op == 24:
            handle, path = None, "/"
        elif op == 32:
            saved = handle, path
        elif op == 31:
            handle, path = saved
        elif op in (11, 28):
            path = folder
        elif op == 38:
            nfs.take(nfs.file(handle or path.encode(), path), "written", *told)
        if not cur:
            continue
        if op == 10:
            handle = _handle(cur, 4)
            nfs.learn(handle, path)
        elif op == 25:
            last = cur.num(4)
            a, b = _opaque(cur)
            f = nfs.file(handle or path.encode(), path)
            nfs.take(f, "read", told, (cur.data, a, b, side))
            f["size"] = told + b - a if last else f["size"]
        else:
            _nfs4_result(op, cur)


def _mount_ask(proc, cur):
    return (proc, _xdr_text(cur) if proc in (1, 3) else "")


def _mount_answer(nfs, version, call, cur):
    proc, path = call
    if proc == 1:
        status = cur.num(4) if cur else None
        nfs.note("mount", path, status)
        if status == 0:
            nfs.learn(_handle(cur, 3 if version == 3 else 2), path)
    elif proc == 3:
        nfs.note("unmount", path)
    elif proc == 5 and cur:
        while cur.num(4):
            path, hosts = _xdr_text(cur), []
            while cur.num(4):
                hosts.append(_xdr_text(cur))
            nfs.say.add("nfs", path, "exported to %s" % (", ".join(hosts[:50]) or "all"))


def _program(number):
    return _SUNRPC.get(number, "program %d" % number)


def _portmap_ask(version, proc, cur):
    if proc != 3:
        return (proc, "")
    number, wanted = cur.num(4), cur.num(4)
    way = {6: "tcp", 17: "udp"}.get(cur.num(4), "") if version == 2 else txt(_xdr_text(cur))
    return (proc, "%s v%d %s" % (_program(number), wanted, way))


def _portmap_answer(say, version, call, cur):
    proc, wanted = call
    if proc == 3:
        where = "" if not cur else "port %d" % cur.num(4) if version == 2 else txt(_xdr_text(cur))
        say.add("rpc", "portmap where is %s" % wanted, "not there" if where == "port 0" else where)
    elif proc == 4:
        rows = []
        while cur and cur.num(4) and len(rows) < 500:
            number, there = cur.num(4), cur.num(4)
            way, port = (cur.num(4), cur.num(4)) if version == 2 else (_xdr_text(cur), _xdr_text(cur))
            if version != 2:
                _xdr_text(cur)
            rows.append("%s v%d %s %s" % (_program(number), there, {6: "tcp", 17: "udp"}.get(way, way), port))
        say.add("rpc", "portmap list", _count(len(rows), "program"), [["programs", "\n".join(rows)]])


def _rpc_call(cur, say):
    """The head of a call -> (program, version, procedure, bytes that stand before its arguments), or None"""
    if cur.num(4) != 2:
        return None
    program, version, proc, flavor = (cur.num(4) for _ in range(4))
    a, b = _opaque(cur, 400)
    before = 0
    if flavor == 1:
        who = _Bytes(cur.data, a + 4, b)
        host = txt(_xdr_text(who, 255))
        user, group = who.num(4), who.num(4)
        say.add("rpc", "user %d on %s" % (user, host or "?"), "group %d" % group, [["host", host], ["uid", str(user)]],
                ("rpc", "user", host, user))
    elif flavor == 6:
        who = _Bytes(cur.data, a + 4, b)
        control, _, service = who.num(4), who.num(4), who.num(4)
        if control or service == 3:
            say.add("rpc", "%s v%d" % (_program(program), version), "encrypted" if not control else "Kerberos")
            return None
        before = 8 if service == 2 else 0
    cur.skip(4)
    _opaque(cur, 400)
    return program, version, proc, before


def _sunrpc_ask(nfs, call, cur, side):
    program, version, proc, before = call
    cur.skip(before)
    if program == 100003:
        return _nfs4_ask(cur, side) if version == 4 and proc == 1 else _nfs_ask(nfs, version, proc, cur, side) \
            if version in (2, 3) else None
    if program == 100005:
        return _mount_ask(proc, cur)
    if program == 100000:
        return _portmap_ask(version, proc, cur)
    if proc:
        nfs.say.add("rpc", "%s v%d" % (_program(program), version), "procedure %d" % proc)
    return None


def _sunrpc_answer(nfs, call, asked, cur, side):
    program, version, _, before = call
    if cur:
        cur.skip(before)
    if program == 100003 and version == 4:
        _nfs4_answer(nfs, asked, cur, side)
    elif program == 100003:
        _nfs_answer(nfs, version, asked, cur, side)
    elif program == 100005:
        _mount_answer(nfs, version, asked, cur)
    elif program == 100000:
        _portmap_answer(nfs.say, version, asked, cur)


def sunrpc(t, ctx):
    """Who calls, what is mounted, the files looked up and changed; what was read and written as files."""
    out = ctx.found = []
    nfs = _Nfs(_Lines(out))
    waiting = {}
    told = [row for side in (Side(t, 0), Side(t, 1)) for row in _rpc_records(t, side)]
    for _, who, data, a, b, side in _in_turn(told):
        cur = _Bytes(data, a, b)
        try:
            key, answer = (cur.num(4), who), cur.num(4)
            if not answer:
                call = _rpc_call(cur, nfs.say)
                asked = _sunrpc_ask(nfs, call, cur, side) if call else None
                if asked:
                    waiting[key] = (call, asked)
            elif answer == 1:
                call, asked = waiting.pop((key[0], 1 - who), (None, None))
                if call is None or cur.num(4):
                    continue
                cur.skip(4)
                _opaque(cur, 400)
                if cur.num(4) == 0:
                    _sunrpc_answer(nfs, call, asked, cur, side)
        except IndexError:
            continue
    for call, asked in waiting.values():
        _sunrpc_answer(nfs, call, asked, None, None)
    nfs.list_files(ctx)
    return out


_PJL_HEAD = re.compile(rb"\x1b%-12345X@PJL")
_PJL_LINE = re.compile(rb"@PJL\s+(SET|JOB|COMMENT|ENTER|FS\w+|RD\w+|INFO|INQUIRE|DINQUIRE|DEFAULT|INITIALIZE|RESET|OPMSG|RDYMSG|"
                       rb"STMSG|DM\w+|PASSWORD)\b[ \t]*(.{0,1024})", re.I)
_PJL_VALUE = re.compile(r"[=:]")
_PJL_NAMES = {"username": "user", "user": "user", "user name": "user", "jobname": "job", "name": "job", "job name": "job",
              "language": "language", "computername": "computer", "copies": "copies", "qty": "copies",
              "app filename": "job", "drivername": "driver"}
_PJL_LOUD = re.compile(rb"FS|RD[^Y]|DEFAULT|INITIALIZE|RESET|DM|PASSWORD|INFO|INQUIRE|DINQUIRE|RDYMSG|OPMSG|STMSG", re.I)
PJL_JOBS = 500
PJL_HEAD = 1 << 14


def pjl(t, ctx):
    """The name and the user of every print job, and the commands that are no part of printing."""
    out = ctx.found = []
    say = _Lines(out)
    d = t.data[0]
    at = 0
    for _ in range(PJL_JOBS):
        m = _PJL_HEAD.search(d, at)
        if not m:
            break
        at = m.end()
        told = {}
        for line in lines(d[m.start():m.start() + PJL_HEAD], 200):
            line = line.removeprefix(b"\x1b%-12345X")
            if not line.startswith(b"@PJL"):
                break
            said = _PJL_LINE.match(line)
            if not said:
                continue
            if _PJL_LOUD.match(said.group(1)):
                say.add("print", "%s %s" % (txt(said.group(1)).upper(), txt(said.group(2))), "printer command")
                continue
            for part in said.group(2).decode("utf-8", "replace").strip('" ').split(";"):
                pair = _PJL_VALUE.split(part, 1)
                name = _PJL_NAMES.get(pair[0].strip(' "').lower())
                value = pair[-1].strip(' "').split('"')[0]
                if name and value and len(pair) == 2:
                    told.setdefault(name, value)
        if told.get("job") or told.get("user"):
            say.add("print", "job %s" % told.get("job", "?"), "user %s" % told["user"] if "user" in told else "", list(told.items()))
    return out


_MODBUS = {1: "read coils", 2: "read discrete inputs", 3: "read holding registers", 4: "read input registers",
           5: "write coil", 6: "write register", 7: "read exception status", 8: "diagnostics", 11: "read event counter",
           12: "read event log", 15: "write coils", 16: "write registers", 17: "report server id", 20: "read file record",
           21: "write file record", 22: "mask write register", 23: "read and write registers", 24: "read FIFO queue",
           43: "read device identification", 90: "UMAS"}
_MODBUS_ERRORS = {1: "illegal function", 2: "illegal data address", 3: "illegal data value", 4: "device failure",
                  5: "acknowledged", 6: "device busy", 8: "memory parity error", 10: "gateway path unavailable",
                  11: "gateway target did not respond"}
_MODBUS_DIAGNOSTICS = {0: "return query data", 1: "restart communications", 2: "return diagnostic register", 4: "force listen only",
                       10: "clear counters"}
READ_PLACES = 100


def _modbus_size(d, p):
    n = int.from_bytes(d[p + 4:p + 6], "big")
    return 6 + n if d[p + 2:p + 4] == b"\x00\x00" and 2 <= n <= 260 else 0


def _span(start, n):
    return "%d-%d" % (start, start + n - 1) if n > 1 else str(start)


def _words(raw):
    return " ".join(str(int.from_bytes(raw[k:k + 2], "big")) for k in range(0, len(raw) - 1, 2))


def _modbus_write(function, cur):
    """What a request changes, in words; '' if it changes nothing."""
    if function == 5:
        at, value = cur.num(2), cur.num(2)
        return "write coil %d = %s" % (at, {0: "off", 0xFF00: "on"}.get(value, "0x%04x" % value))
    if function == 6:
        return "write register %d = %d" % (cur.num(2), cur.num(2))
    if function == 15:
        at, n = cur.num(2), cur.num(2)
        raw = cur.raw(cur.num(1))
        return "write coils %s = %s" % (_span(at, n), "".join(str(raw[k >> 3] >> (k & 7) & 1) for k in range(min(n, 8 * len(raw)))))
    if function == 16:
        at, n = cur.num(2), cur.num(2)
        return "write registers %s = %s" % (_span(at, n), _words(cur.raw(cur.num(1))))
    if function == 21:
        return "write file record"
    if function == 22:
        return "mask write register %d and 0x%04x or 0x%04x" % (cur.num(2), cur.num(2), cur.num(2))
    if function == 23:
        cur.skip(4)
        at, n = cur.num(2), cur.num(2)
        return "write registers %s = %s" % (_span(at, n), _words(cur.raw(cur.num(1))))
    if function == 8:
        code = cur.num(2)
        return "diagnostics, %s" % _MODBUS_DIAGNOSTICS.get(code, "function %d" % code)
    return ""


class _Places:
    """The places read by each kind of request, gathered in one field of its line."""

    def __init__(self):
        self.have = {}

    def add(self, found, place):
        if found is None:
            return
        places = self.have.setdefault(id(found), [])
        if place not in places and len(places) < READ_PLACES:
            places.append(place)
            fields = [f for f in found["fields"] if f[0] != "places"]
            found["fields"][:] = fields + [["places", ", ".join(places)]]


def modbus(t, ctx):
    """The functions asked for by name; every write and restart on a line of its own, and what was refused."""
    out = ctx.found = []
    say, read_ = _Lines(out), _Places()
    sides = (Side(t, 0), Side(t, 1))
    told = [(side.order(b), side.side, a, b) for side in sides for a, b in _framed(side, 8, _modbus_size)]
    for _, who, a, b in _in_turn(told):
        cur = _Bytes(sides[who].data, a + 6, b)
        try:
            unit, function = "unit %d" % cur.num(1), cur.num(1)
            name = _MODBUS.get(function & 0x7F, "function %d" % (function & 0x7F))
            if who:
                if function & 0x80:
                    code = cur.num(1)
                    say.add("modbus", "%s refused" % name, "%s, %s" % (unit, _MODBUS_ERRORS.get(code, "error %d" % code)))
                continue
            changed = _modbus_write(function, cur)
            if changed:
                say.add("modbus", changed, unit, [["function", "%d %s" % (function, name)]])
                continue
            found = say.add("modbus", name, unit, [["function", str(function)]])
            if 1 <= function <= 4:
                read_.add(found, _span(cur.num(2), cur.num(2)))
        except IndexError:
            continue
    return out


_DNP3 = {0: "confirm", 1: "read", 2: "write", 3: "select", 4: "operate", 5: "direct operate", 6: "direct operate, no answer",
         7: "freeze", 8: "freeze, no answer", 9: "freeze and clear", 10: "freeze and clear, no answer", 11: "freeze at time",
         12: "freeze at time, no answer", 13: "cold restart", 14: "warm restart", 15: "initialize data",
         16: "initialize application", 17: "start application", 18: "stop application", 19: "save configuration",
         20: "enable unsolicited answers", 21: "disable unsolicited answers", 22: "assign class", 23: "measure delay",
         24: "record time", 25: "open file", 26: "close file", 27: "delete file", 28: "read file info",
         29: "authenticate file", 30: "abort file", 31: "activate configuration", 32: "authenticate",
         33: "authenticate, no answer", 129: "answer", 130: "unsolicited answer", 131: "authentication answer"}
_DNP3_LOUD = frozenset((2, 3, 4, 5, 6, 9, 10, 13, 14, 15, 16, 17, 18, 19, 21, 25, 27, 31))
_DNP3_CONTROL = {0: "nul", 1: "pulse on", 2: "pulse off", 3: "latch on", 4: "latch off"}
_DNP3_TRIP = {0: "", 1: ", close", 2: ", trip", 3: ""}
_DNP3_ANALOG = {1: 4, 2: 2, 3: 4, 4: 8}


def _dnp3_size(d, p):
    if d[p] != 5 or d[p + 1] != 0x64 or d[p + 2] < 5:
        return 0
    n = d[p + 2] - 5
    return 10 + n + 2 * ((n + 15) // 16)


def _dnp3_user_data(d, a, b):
    """The bytes of a link frame without the check sums between them."""
    out = bytearray()
    n = d[a + 2] - 5
    p = a + 10
    while n > 0 and p < b:
        out += d[p:min(b, p + min(n, 16))]
        n -= 16
        p += 18
    return bytes(out)


def _dnp3_object(cur):
    """The first object of a request in words: its kind, and for a command the point and what is to happen."""
    group, variation, how = cur.num(1), cur.num(1), cur.num(1)
    said = "g%dv%d" % (group, variation)
    if how in (0x17, 0x28):
        wide = 1 if how == 0x17 else 2
        count, point = cur.num(wide), cur.num(wide)
        said += " point %d" % point
        if group == 12 and variation == 1:
            code = cur.num(1)
            said += ", %s%s" % (_DNP3_CONTROL.get(code & 15, "code %d" % (code & 15)), _DNP3_TRIP[code >> 6])
        elif group == 41 and variation in _DNP3_ANALOG:
            raw = cur.raw(_DNP3_ANALOG[variation])
            said += " = %g" % struct.unpack({1: "<i", 2: "<h", 3: "<f", 4: "<d"}[variation], raw)[0]
        said += ", %d points" % count if count > 1 else ""
    elif how in (0, 1):
        wide = how + 1
        first, last = cur.num(wide), cur.num(wide)
        said += " points %s" % _span(first, last - first + 1)
    elif how == 6:
        said += " all"
    return said


def dnp3(t, ctx):
    """The functions asked for by name; every command, write, stop and restart on a line of its own."""
    out = ctx.found = []
    say, read_ = _Lines(out), _Places()
    sides = (Side(t, 0), Side(t, 1))
    told = [(side.order(b), side.side, a, b) for side in sides for a, b in _framed(side, 10, _dnp3_size)]
    for _, who, a, b in _in_turn(told):
        d = sides[who].data
        data = _dnp3_user_data(d, a, b)
        if len(data) < 3 or not data[0] & 0x40:
            continue
        function = data[2]
        name = _DNP3.get(function, "function %d" % function)
        way = "%d > %d" % (_le(d, a + 6, 2), _le(d, a + 4, 2))
        said = ""
        if function not in (0, 129, 130, 131):
            try:
                said = _dnp3_object(_Bytes(data, 3, None, "little"))
            except IndexError:
                pass
        if function in _DNP3_LOUD:
            say.add("dnp3", "%s %s" % (name, said) if said else name, way, [["function", str(function)]])
            continue
        found = say.add("dnp3", name, way, [["function", str(function)]])
        if said:
            read_.add(found, said)
    return out


_S7 = {0x00: "CPU services", 0x04: "read", 0x05: "write", 0x1A: "request download", 0x1B: "send block",
       0x1C: "end download", 0x1D: "start upload", 0x1E: "upload", 0x1F: "end upload", 0x28: "program control",
       0x29: "stop", 0xF0: "set up communication"}
_S7_LOUD = frozenset((0x05, 0x1A, 0x1B, 0x1C, 0x1D, 0x28, 0x29))
_S7_GROUPS = {0: "mode change", 1: "programmer command", 2: "cyclic data", 3: "block function", 4: "CPU function",
              5: "security", 6: "send or receive", 7: "time function"}
_S7_SERVICES = {(3, 1): "list blocks", (3, 2): "list blocks of a type", (3, 3): "block info", (4, 1): "read system status",
                (4, 2): "subscribe to messages", (5, 1): "PLC password", (5, 2): "clear PLC password", (7, 1): "read clock",
                (7, 2): "set clock", (7, 3): "read clock", (7, 4): "set clock"}
_S7_AREAS = {0x81: "I", 0x82: "Q", 0x83: "M", 0x84: "DB", 0x85: "DI", 0x86: "L", 0x1C: "C", 0x1D: "T"}
_S7_TYPES = {1: "bit", 2: "byte", 3: "char", 4: "word", 5: "int", 6: "dword", 7: "dint", 8: "real", 28: "counter", 29: "timer"}
_S7_CONTROL = {"P_PROGRAM": "start", "_INSE": "activate block", "_DELE": "delete block", "_MODU": "copy RAM to ROM", "_GARB": "compress memory"}


def _tpkt_size(d, p):
    n = int.from_bytes(d[p + 2:p + 4], "big")
    return n if d[p] == 3 and d[p + 1] == 0 and n >= 7 else 0


def _s7_place(cur):
    """One item of a read or write request as it is written in a program: DB1.10.0 4 x word."""
    if cur.num(1) != 0x12:
        raise IndexError
    n = cur.num(1)
    inner = _Bytes(cur.data, cur.skip(n), cur.p)
    if inner.num(1) != 0x10 or n < 10:
        return "a symbol"
    kind, count, base, area, at = inner.num(1), inner.num(2), inner.num(2), inner.num(1), inner.num(3)
    name = _S7_AREAS.get(area, "area 0x%02x " % area)
    place = str(at) if area in (0x1C, 0x1D) else "%d.%d" % (at >> 3, at & 7)
    return "%s%s, %d x %s" % ("%s%d." % (name, base) if area in (0x84, 0x85) else name, place, count,
                              _S7_TYPES.get(kind, "type %d" % kind))


def _s7_values(cur, count):
    """The values of a write request, in hexadecimal."""
    out = []
    for _ in range(count):
        cur.skip(1)
        kind, n = cur.num(1), cur.num(2)
        n = (n + 7) // 8 if kind in (3, 4, 5) else n
        out.append(_hex(cur.raw(n)))
        cur.skip(min(cur.left(), n & 1))
    return out


def _s7_ask(function, cur, data):
    """The rest of a request in words."""
    if function in (4, 5):
        count = cur.num(1)
        places = [_s7_place(cur) for _ in range(min(count, 32))]
        if function == 5:
            values = _s7_values(data, len(places))
            places = ["%s = %s" % pair for pair in zip(places, values)]
        return "; ".join(places)
    if function in (0x1A, 0x1B, 0x1C, 0x1D):
        cur.skip(7)
        name = txt(cur.raw(cur.num(1)))
        return name
    if function == 0x28:
        cur.skip(7)
        block = txt(cur.raw(cur.num(2)))
        name = txt(cur.raw(cur.num(1)))
        return " ".join(x for x in (_S7_CONTROL.get(name, name), block) if x)
    return ""


def _s7_request(d, p, end, say, read_, who):
    head = _Bytes(d, p, end)
    if head.num(1) != 0x32:
        return
    kind = head.num(1)
    head.skip(4)
    n, more = head.num(2), head.num(2)
    if kind in (2, 3):
        fault = head.num(2)
        if fault and n:
            say.add("s7comm", "%s refused" % _S7.get(head.num(1), "request"), "error 0x%04x" % fault)
        return
    at = head.skip(n)
    cur, data = _Bytes(d, at, at + n), _Bytes(d, at + n, min(end, at + n + more))
    if kind == 7:
        cur.skip(5)
        what, service = cur.num(1), cur.num(1)
        if what >> 4 == 4 or not what >> 4 and not who:
            group = _S7_GROUPS.get(what & 15, "group %d" % (what & 15))
            say.add("s7comm", _S7_SERVICES.get((what & 15, service), "%s %d" % (group, service)), group)
        return
    if kind != 1:
        return
    function = cur.num(1)
    name = _S7.get(function, "function 0x%02x" % function)
    try:
        said = _s7_ask(function, cur, data)
    except IndexError:
        said = ""
    if function in _S7_LOUD:
        say.add("s7comm", "%s %s" % (name, said) if said else name, "", [["function", "0x%02x" % function]])
    else:
        found = say.add("s7comm", name, "", [["function", "0x%02x" % function]])
        if said:
            read_.add(found, said)


def s7comm(t, ctx):
    """The functions asked for by name; every write, stop, start and block sent on a line of its own."""
    out = ctx.found = []
    say, read_ = _Lines(out), _Places()
    sides = (Side(t, 0), Side(t, 1))
    told = [(side.order(b), side.side, a, b) for side in sides for a, b in _framed(side, 7, _tpkt_size)]
    for _, who, a, b in _in_turn(told):
        d = sides[who].data
        start = a + 5 + d[a + 4]
        if d[a + 5] & 0xF0 != 0xF0 or start >= b:
            continue
        try:
            _s7_request(d, start, b, say, read_, who)
        except IndexError:
            continue
    return out


def rdp(t, ctx):
    m = re.search(rb"Cookie: mstshash=([^\r\n]+)", t.data[0][:512])
    return [item("rdp", "user %s" % txt(m.group(1)), "connection cookie")] if m else []


def _socks_end(b, p):
    """The address and port of a SOCKS5 message, its address type at ``p`` -> ("host:port", where it ends)"""
    if b[p] == 3:
        host, q = b[p + 2:p + 2 + b[p + 1]].decode("latin-1"), p + 2 + b[p + 1]
    elif b[p] == 1:
        host, q = socket.inet_ntoa(b[p + 1:p + 5]), p + 5
    else:
        host, q = socket.inet_ntop(socket.AF_INET6, b[p + 1:p + 17]), p + 17
    return "%s:%d" % (host, (b[q] << 8) | b[q + 1]), q + 2


def _socks5(t, ctx, out):
    c, s = t.data
    p, q = 2 + c[1], 2
    if c[p] == 1:
        user = c[p + 2:p + 2 + c[p + 1]]
        p += 2 + c[p + 1]
        word, p = c[p + 1:p + 1 + c[p]], p + 1 + c[p]
        refused = s[q:q + 2][1:] not in (b"", b"\x00")
        if c[p - 1:p]:
            out.append(login(txt(user), txt(word), "SOCKS5 %s%s" % (ctx.server, " refused" if refused else "")))
        q += 2
    if c[p] != 5:
        return
    target, p = _socks_end(c, p + 3)
    out.insert(0, item("proxy", target, "SOCKS5"))
    if s[q:q + 2] == b"\x05\x00":
        out += _carried(_after(t, [p, _socks_end(s, q + 3)[1]]), ctx, target)


def _socks4(t, ctx, out):
    c, s = t.data
    host = socket.inet_ntoa(c[4:8])
    part = bytes(c[8:520]).split(b"\x00")
    named = host.startswith("0.0.0.") and len(part) > 1
    target = "%s:%d" % (part[1].decode("latin-1") if named else host, (c[2] << 8) | c[3])
    out.append(item("proxy", target, "SOCKS4", [["user", txt(part[0])]]))
    if len(part) > 1 + named and s[:2] == b"\x00\x5a" and len(s) >= 8:
        out += _carried(_after(t, [9 + len(part[0]) + (len(part[1]) + 1 if named else 0), 8]), ctx, target)


def socks(t, ctx):
    """The target a SOCKS client asks for, its login, and what the proxy then carries."""
    out = []
    try:
        if t.data[0][:1] == b"\x05":
            _socks5(t, ctx, out)
        elif t.data[0][:1] == b"\x04":
            _socks4(t, ctx, out)
    except (IndexError, OSError, ValueError):
        pass
    return out


def irc(t, ctx):
    nick, user, chans, out = "", "", [], []
    for raw in lines(t.data[0], 2000):
        cmd, _, arg = raw.decode("latin-1").partition(" ")
        cmd = cmd.upper()
        if cmd == "NICK":
            nick = nick or arg
        elif cmd == "USER":
            user = user or arg
        elif cmd == "JOIN" and arg not in chans:
            chans.append(arg)
        elif cmd == "PASS":
            out.append(login(nick, arg.lstrip(":"), "IRC %s" % ctx.server))
    if nick or user:
        out.insert(0, item("irc", "nick %s" % nick, " ".join(chans[:8]), [["nick", nick], ["user", user], ["channels", " ".join(chans)]]))
    return out


_SIP_SHORT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact", "c": "content-type",
              "l": "content-length", "k": "supported", "s": "subject", "e": "content-encoding"}
_RTP_NAMES = {0: "PCMU", 3: "GSM", 4: "G723", 5: "DVI4", 7: "LPC", 8: "PCMA", 9: "G722", 10: "L16", 11: "L16", 12: "QCELP",
              13: "CN", 14: "MPA", 15: "G728", 18: "G729", 25: "CelB", 26: "JPEG", 31: "H261", 32: "MPV", 33: "MP2T", 34: "H263"}
_SIP_PARAM = re.compile(r'\b(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')
_SIP_START = re.compile(rb"\r\n(?:[A-Z]{3,12} \S+ SIP/2\.0|SIP/2\.0 \d{3} )")
CALLS_WITH_AUDIO = 40
AUDIO_SECONDS = 1800


def _g711(table):
    return [table(b) for b in range(256)]


def _ulaw(b):
    b = ~b & 0xFF
    v = ((((b & 0x0F) << 3) + 0x84) << ((b >> 4) & 7)) - 0x84
    return -v if b & 0x80 else v


def _alaw(b):
    b ^= 0x55
    e, m = (b >> 4) & 7, b & 0x0F
    v = (m << 4) + 8 if e == 0 else ((m << 4) + 0x108) << (e - 1)
    return v if b & 0x80 else -v


_G711 = {0: _g711(_ulaw), 8: _g711(_alaw)}


def sip_messages(t):
    """Every SIP message of a talk, in the order it was sent ->
    [(side, when, first line, {header: first value}, [(header, value), ...], body)]"""
    out = []

    def one(d, p, n, datagram):
        e = d.find(b"\r\n\r\n", p, p + 65536)
        if e < 0:
            if not datagram:
                return None
            e = n
        rows = bytes(d[p:e]).split(b"\r\n")
        first = rows[0].decode("latin-1").strip()
        if not (first.endswith(" SIP/2.0") or first.startswith("SIP/2.0 ")):
            return None
        heads = []
        for row in rows[1:200]:
            if row[:1] in (b" ", b"\t") and heads:
                heads[-1] = (heads[-1][0], heads[-1][1] + " " + row.strip().decode("latin-1"))
                continue
            k, sep, v = row.partition(b":")
            if sep:
                heads.append((k.strip().decode("latin-1"), v.strip().decode("latin-1")))
        low = {}
        for k, v in heads:
            k = k.lower()
            low.setdefault(_SIP_SHORT.get(k, k), v)
        ln = low.get("content-length", "")
        stop = min(n, e + 4 + int(ln)) if ln.isdigit() and len(ln) < 9 else (n if datagram else min(n, e + 4))
        return first, low, heads, bytes(d[min(n, e + 4):stop]), stop

    if not t.tcp:
        sent = [0, 0]
        for side, chunk in t.chunks:
            got = one(chunk, 0, len(chunk), True)
            if got:
                out.append((side, t.time(side, sent[side])) + got[:4])
            sent[side] += len(chunk)
        return out
    found = []
    for side in (0, 1):
        v = Side(t, side)
        d = v.data
        p, n = 0, len(d)
        while p < n and len(found) < 20000:
            if d[p:p + 2] == b"\r\n":
                p += 2
                continue
            got = one(d, p, n, False)
            if not got:
                m = _SIP_START.search(d, p)
                if not m:
                    break
                p = m.start() + 2
                continue
            found.append((v.order(got[4]), p, side, v.time(p)) + got[:4])
            p = got[4]
    return [m[2:] for m in sorted(found, key=lambda m: m[:2])]


def sdp(body):
    """The media a session description offers -> [(kind, address, port, [codec, ...])]; encrypted media
    (SRTP) has "SRTP" in front of its codecs."""
    addr, media, cur = "", [], None
    for row in bytes(body[:16384]).split(b"\n"):
        line = row.strip().decode("latin-1")
        if line.startswith("c="):
            part = line[2:].split()
            if len(part) >= 3:
                if cur is None:
                    addr = part[2].split("/")[0]
                else:
                    cur[1] = part[2].split("/")[0]
        elif line.startswith("m="):
            part = line[2:].split()
            if len(part) >= 3 and part[1].split("/")[0].isdigit():
                cur = [part[0], addr, int(part[1].split("/")[0]), part[3:], {}, "SAVP" in part[2].upper()]
                media.append(cur)
        elif line.startswith("a=rtpmap:") and cur is not None:
            pt, _, name = line[9:].partition(" ")
            cur[4][pt.strip()] = name.split("/")[0]
    return [(kind, a, port, ["SRTP"] * sealed + [names.get(pt) or _RTP_NAMES.get(int(pt) if pt.isdigit() else -1, pt) for pt in pts])
            for kind, a, port, pts, names, sealed in media]


def rtp_streams(t, keep=False):
    """The RTP streams of a UDP talk -> {(side, ssrc): stream}.  A stream counts its packets and what its
    sequence numbers say is missing; with ``keep`` it also holds [(timestamp, payload type, payload)]."""
    out = {}
    sent = [0, 0]
    for side, b in t.chunks:
        at = sent[side]
        sent[side] += len(b)
        n = len(b)
        if n < 12 or b[0] >> 6 != 2 or 192 <= b[1] <= 223:
            continue
        p = 12 + 4 * (b[0] & 15)
        if b[0] & 0x10:
            if p + 4 > n:
                continue
            p += 4 + 4 * ((b[p + 2] << 8) | b[p + 3])
        end = n - b[n - 1] if b[0] & 0x20 else n
        if p > end:
            continue
        seq = (b[2] << 8) | b[3]
        key = (side, bytes(b[8:12]))
        r = out.get(key)
        when = t.time(side, at)
        if r is None:
            r = out[key] = {"side": side, "ssrc": key[1].hex(), "packets": 0, "types": {}, "base": seq, "top": seq, "seen": set(),
                            "t0": when, "t1": when, "bytes": 0, "parts": []}
        d = (seq - r["top"]) & 0xFFFF
        ext = r["top"] + d if d < 0x8000 else r["top"] - ((r["top"] - seq) & 0xFFFF)
        if ext > r["top"]:
            r["top"] = ext
        r["packets"] += 1
        r["seen"].add(ext)
        r["bytes"] += end - p
        pt = b[1] & 0x7F
        r["types"][pt] = r["types"].get(pt, 0) + 1
        if when is not None:
            r["t1"] = when
        if keep:
            r["parts"].append((int.from_bytes(b[4:8], "big"), pt, bytes(b[p:end]), when))
    for r in out.values():
        r["lost"] = max(0, r["top"] - r["base"] + 1 - len(r["seen"]))
        r["again"] = r["packets"] - len(r["seen"])
        r["type"] = max(r["types"], key=r["types"].get)
        del r["seen"]
    return out


def rtp_audio(session, reader, how):
    """A call's audio as a WAV file (G.711: one channel per direction), or the bare payload of its
    largest stream when the codec is something else."""
    streams = []
    for flow in how["flows"]:
        t = read(session, reader, flow)
        s = session.store
        for r in rtp_streams(t, True).values():
            r["from"] = (session.ip_text[s.a[flow] if r["side"] == 0 else s.b[flow]], s.ap[flow] if r["side"] == 0 else s.bp[flow])
            streams.append(r)
    if not streams:
        return b""
    voice = [r for r in streams if r["type"] in _G711]
    if not voice:
        r = max(streams, key=lambda r: r["bytes"])
        return b"".join(part[2] for part in r["parts"])
    caller = tuple(how.get("caller") or ())
    first = [r for r in voice if r["from"] == caller] or [r for r in voice if r["from"][0] == (caller or ("",))[0]]
    first = max(first or voice, key=lambda r: r["packets"])
    sides = [[r for r in voice if r["from"][0] == first["from"][0]], [r for r in voice if r["from"][0] != first["from"][0]]]
    known = [r["t0"] for r in voice if r["t0"] is not None]
    start = min(known) if known else 0
    limit = 8000 * AUDIO_SECONDS
    tracks = []
    for chan in sides:
        if not chan:
            continue
        laid = []
        for r in chan:
            lead = int(round(((r["t0"] if r["t0"] is not None else start) - start) * 8000))
            base = r["parts"][0][0]
            rel = [((ts - base + 0x80000000) & 0xFFFFFFFF) - 0x80000000 for ts, _, _, _ in r["parts"]]
            lead -= min(0, min(rel[:64]))
            laid.append((lead, rel, r["parts"]))
        size_ = min(limit, max((lead + at + len(part[2]) for lead, rel, parts in laid for at, part in zip(rel, parts)
                               if 0 <= lead + at < limit), default=0))
        track = array("h", bytes(2 * size_))
        for lead, rel, parts in laid:
            for at, (_, pt, body, _) in zip(rel, parts):
                table = _G711.get(pt)
                at += lead
                if table is None or not 0 <= at < size_:
                    continue
                body = body[:size_ - at]
                track[at:at + len(body)] = array("h", [table[x] for x in body])
        tracks.append(track)
    n = max(len(x) for x in tracks)
    if len(tracks) == 2:
        both = array("h", bytes(4 * n))
        for k, track in enumerate(tracks):
            both[k:2 * len(track):2] = track
        frames = both
    else:
        frames = tracks[0]
    if array("h", [1]).tobytes() != b"\x01\x00":
        frames.byteswap()
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(len(tracks))
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(frames.tobytes())
    return out.getvalue()


def _sip_who(value):
    """'"Alice" <sip:alice@example.com>;tag=1' -> 'alice@example.com'"""
    m = re.search(r"(?:sips?|tel):([^>;\s]+)", value)
    return m.group(1).split(";")[0] if m else value.split(";")[0].strip()


def sip(t, ctx):
    """One item per call, with its audio; registrations and their credentials; what else was said."""
    out, logins = [], []
    calls, order = {}, []
    loose, said = [], set()
    for side, when, first, low, heads, body in sip_messages(t):
        reply = first.startswith("SIP/2.0 ")
        method = low.get("cseq", "").split(" ")[-1].upper() if reply else first.split(" ", 1)[0].upper()
        for key in ("authorization", "proxy-authorization"):
            scheme, _, rest = low.get(key, "").partition(" ")
            if scheme.lower() == "digest" and not reply:
                kv = {k.lower(): q or v for k, q, v in _SIP_PARAM.findall(rest)}
                mark = (kv.get("username"), kv.get("realm"), kv.get("nonce"), kv.get("response"))
                found = digest_login(rest, method, "SIP %s %s" % (method, kv.get("realm", "")))
                if mark not in said and found:
                    said.add(mark)
                    logins.append(found)
        cid = low.get("call-id")
        if not cid:
            if first not in said and len(loose) < 200:
                said.add(first)
                who = [low.get("from", ""), low.get("to", "")]
                loose.append(item("sip", first, " → ".join(who) if any(who) else "", heads))
            continue
        c = calls.get(cid)
        if c is None:
            if reply:
                continue
            c = calls[cid] = {"kind": method, "side": side, "t": when, "from": low.get("from", ""), "to": low.get("to", ""),
                              "first": first, "agent": ["", ""], "sdp": [[], []], "marks": {}, "status": "", "heads": heads,
                              "contact": low.get("contact", ""), "expires": low.get("expires", "")}
            order.append(cid)
        who = 0 if side == c["side"] else 1
        agent = low.get("user-agent") or low.get("server") or ""
        c["agent"][who] = c["agent"][who] or agent
        if body and ("sdp" in low.get("content-type", "").lower() or body[:2] == b"v="):
            for m in sdp(body):
                if m not in c["sdp"][who]:
                    c["sdp"][who].append(m)
        marks = c["marks"]
        if reply:
            code = first[8:11]
            if method == c["kind"]:
                if code in ("180", "183"):
                    marks.setdefault("ringing", when)
                elif code[:1] == "2":
                    marks.setdefault("answered", when)
                    c["expires"] = low.get("expires", "") or c["expires"]
                if code[:1] != "1":
                    c["status"] = first[8:]
                    if code[:1] != "2" and code not in ("401", "407"):
                        marks.setdefault("failed", when)
        elif method == "CANCEL":
            marks.setdefault("cancelled", when)
        elif method == "BYE":
            marks.setdefault("ended", when)
            c.setdefault("ended by", "caller" if who == 0 else "callee")

    def since(c, key):
        when = c["marks"].get(key)
        return "" if when is None or c["t"] is None else "+%.3f s" % (when - c["t"])

    for n, cid in enumerate(order):
        if len(out) >= MAX_ITEMS:
            break
        c = calls[cid]
        marks = c["marks"]
        pair = "%s → %s" % (_sip_who(c["from"]), _sip_who(c["to"]))
        if c["kind"] != "INVITE":
            what = "%s %s" % (c["kind"], _sip_who(c["to"])) if c["kind"] == "REGISTER" else c["first"]
            out.append(item("sip", what, " · ".join(x for x in (c["status"], c["agent"][0]) if x),
                            [["call id", cid], ["from", c["from"]], ["to", c["to"]], ["contact", c["contact"]],
                             ["expires", c["expires"]], ["agent", c["agent"][0]], ["server", c["agent"][1]],
                             ["status", c["status"]], ["when", stamp(c["t"])]]))
            continue
        talk = ""
        if "answered" in marks:
            how = "answered"
            if "ended" in marks and marks["ended"] is not None and marks["answered"] is not None:
                talk = "%.1f s" % (marks["ended"] - marks["answered"])
        elif "cancelled" in marks:
            how = "cancelled"
        elif "failed" in marks:
            how = c["status"]
        else:
            how = "ringing, no answer seen" if "ringing" in marks else "no answer seen"
        ends = [[(a, port) for kind, a, port, _ in side if port] for side in c["sdp"]]
        flows = _rtp_flows(ctx, ends, c["t"], marks.get("ended")) if n < CALLS_WITH_AUDIO else []
        media = [", ".join("%s %s:%d %s" % (kind, a, port, " ".join(names)) for kind, a, port, names in side) for side in c["sdp"]]
        fields = [["call id", cid], ["from", c["from"]], ["to", c["to"]], ["caller agent", c["agent"][0]],
                  ["callee agent", c["agent"][1]], ["invited", stamp(c["t"])], ["ringing", since(c, "ringing")],
                  ["answered", since(c, "answered")], ["cancelled", since(c, "cancelled")],
                  ["refused", since(c, "failed") and "%s %s" % (since(c, "failed"), c["status"])],
                  ["ended", since(c, "ended") and "%s by the %s" % (since(c, "ended"), c.get("ended by", "?"))],
                  ["talk time", talk], ["caller media", media[0]], ["callee media", media[1]]]
        codec, heard = "", []
        caller = next(((a, port) for kind, a, port, _ in c["sdp"][0] if kind == "audio" and port), None)
        for flow in flows:
            heard_t = read(ctx.session, ctx.reader, flow, ctx.cap)
            got = rtp_streams(heard_t)
            st = ctx.session.store
            for r in sorted(got.values(), key=lambda r: r["side"]):
                src = (ctx.session.ip_text[st.a[flow] if r["side"] == 0 else st.b[flow]], st.ap[flow] if r["side"] == 0 else st.bp[flow])
                name = _RTP_NAMES.get(r["type"]) or next((nm for sd in c["sdp"] for _, _, _, names in sd for nm in names
                                                         if nm and not nm.isdigit() and nm not in _RTP_NAMES.values()), str(r["type"]))
                span = r["t1"] - r["t0"] if r["t0"] is not None and r["t1"] is not None else 0
                fields.append(["rtp flow %d" % flow, "%s:%d %s %d packets, ssrc 0x%s, %d lost%s, %.1f s%s" % (
                    src[0], src[1], name, r["packets"], r["ssrc"], r["lost"],
                    ", %d repeated" % r["again"] if r["again"] else "", span,
                    ", of the first %s" % size(heard_t.bytes) if heard_t.cut else "")])
                codec = codec or name
                if r["type"] in _G711:
                    heard.append((flow, r["side"]))
        out.append(item("call", pair, " ".join(x for x in (how, talk, codec) if x), fields))
        if flows:
            sealed = any("SRTP" in names for side in c["sdp"] for _, _, _, names in side)
            wav = bool(heard) and not sealed
            it = item("audio", "audio %s" % pair,
                      ("WAV, %s" % ("caller left, callee right" if len(set(heard)) > 1 else "one side only")) if wav
                      else "%s payload as sent" % ("encrypted (SRTP)" if sealed else codec),
                      [["rtp flows", " ".join(str(f) for f in flows)], ["call id", cid]],
                      name="call-%s.%s" % (clean_name(_sip_who(c["from"]).split("@")[0], "call"), "wav" if wav else "rtp"),
                      ref=flows[0])
            it["rtp"] = {"flows": sorted(set(f for f, _ in heard)) if wav else flows[:1], "caller": caller}
            out.append(it)
    return out + logins + loose


def _rtp_flows(ctx, ends, start, end):
    """The UDP flows at the addresses a call's SDP names, near the call in time.  ``ends`` holds the
    (address, port) pairs of the caller and of the callee; behind a NAT only the ports are true."""
    st = ctx.session.store
    found = []

    def look(query):
        try:
            ids = ctx.session.match(query)
        except ValueError:
            return
        for i in ids:
            if i == ctx.flow or i in found or st.app[i] < len(APPS) and APPS[st.app[i]] == "sip":
                continue
            if start is not None and (st.t1[i] < start - 1 or st.t0[i] > (end if end is not None else start + 86400) + 5):
                continue
            found.append(i)

    for ip, port in ends[0] + ends[1]:
        if re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", ip):
            look("ip:%s port:%d proto:udp" % (ip, port))
    if not found:
        for _, here in ends[0][:2]:
            for _, there in ends[1][:2]:
                look("cport:%d dport:%d proto:udp or cport:%d dport:%d proto:udp" % (here, there, there, here))
    return sorted(found, key=lambda i: st.t0[i])[:4]


_RTSP_START = re.compile(rb"\$|[A-Z_]{3,20} \S{1,4000} RTSP/\d\.\d\r\n|RTSP/\d\.\d \d{3} ")
_RTSP_PORTS = re.compile(r"(client_port|server_port)=(\d{1,5})")


def rtsp_messages(data, limit=2000):
    """The RTSP messages of one side, RTP frames sent in between left out -> [(first line, {header: value}, body)]"""
    out, p, n = [], 0, len(data)
    while p < n and len(out) < limit:
        if data[p:p + 1] == b"$":
            p += 4 + int.from_bytes(data[p + 2:p + 4], "big")
            continue
        e = data.find(b"\r\n\r\n", p, p + 65536)
        first = bytes(data[p:data.find(b"\r\n", p, p + 4096)]).decode("latin-1")
        if e < 0 or "RTSP/" not in first:
            m = _RTSP_START.search(data, p + 1)
            if not m:
                break
            p = m.start()
            continue
        low = {k.lower(): v for k, v in reversed(_http_heads(bytes(data[p + len(first) + 2:e])))}
        stated = low.get("content-length", "")
        stop = min(n, e + 4 + (int(stated) if stated.isdigit() and len(stated) < 9 else 0))
        out.append((first, low, bytes(data[e + 4:stop])))
        p = stop
    return out


def rtsp(t, ctx):
    """Each request with its answer, the logins, the media a DESCRIBE offers, the RTP a SETUP opens."""
    answers = {low.get("cseq"): (first, low, body) for first, low, body in rtsp_messages(t.data[1]) if first.startswith("RTSP/")}
    out, logins, media, ends = [], [], [], [[], []]
    for first, low, body in rtsp_messages(t.data[0]):
        if len(out) >= MAX_ITEMS or first.startswith("RTSP/"):
            continue
        method, _, rest = first.partition(" ")
        url = rest.rsplit(" ", 1)[0]
        said, back, sent = answers.get(low.get("cseq"), ("", {}, b""))
        status = said.split(" ", 2)[1:]
        if back.get("content-type", "").startswith("application/sdp") or sent[:2] == b"v=":
            media += [m for m in sdp(sent) if m not in media]
        ports = dict(_RTSP_PORTS.findall(back.get("transport", "")))
        if "client_port" in ports and "server_port" in ports:
            ends[0].append((ctx.client, int(ports["client_port"])))
            ends[1].append((ctx.server, int(ports["server_port"])))
        out.append(item("rtsp", "%s %s" % (method, url), " ".join(status) or "no answer", [
            ["cseq", low.get("cseq", "")], ["session", back.get("session", "") or low.get("session", "")],
            ["transport", back.get("transport", "") or low.get("transport", "")], ["agent", low.get("user-agent", "")],
            ["server", back.get("server", "")], ["sdp", txt(sent, 4000, True) if sent[:2] == b"v=" else ""]]))
        for found in _http_logins(low, url.split("/")[2] if url.count("/") > 2 else ctx.server, "", method,
                                  status[0] if status else "", "RTSP"):
            same = [x for x in logins if x["text"] == found["text"]]
            if not same:
                logins.append(found)
            elif found["info"].endswith(" refused"):
                same[0]["info"] = found["info"]
    if media and out:
        out[0]["fields"].append(["media", ", ".join("%s %s:%d %s" % (k, a, port, " ".join(names)) for k, a, port, names in media)])
    return out + logins + _rtsp_audio(ctx, ends, media)


def _rtsp_audio(ctx, ends, media):
    """The audio item of the RTP flows the SETUP answers opened."""
    st = ctx.session.store
    flows = _rtp_flows(ctx, ends, st.t0[ctx.flow], st.t1[ctx.flow]) if ends[0] else []
    if not flows:
        return []
    wav = any(name in ("PCMU", "PCMA") for _, _, _, names in media for name in names) or not media
    it = item("audio", "audio %s" % ctx.server, "WAV, one side only" if wav else "payload as sent",
              [["rtp flows", " ".join(str(f) for f in flows)]], name="rtsp-%s.%s" % (ctx.server, "wav" if wav else "rtp"),
              ref=flows[0])
    it["rtp"] = {"flows": flows, "caller": ends[1][0]}
    return [it]


def stratum(t, ctx):
    out = []
    for raw in lines(t.data[0], 200):
        try:
            msg = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        method = str(msg.get("method", "")) if isinstance(msg, dict) else ""
        params = msg.get("params") if isinstance(msg, dict) else None
        if method == "login" and isinstance(params, dict):
            out.append(item("miner", str(params.get("login", "")), str(params.get("agent", "")),
                            [[str(k), str(v)] for k, v in params.items()]))
        elif method in ("mining.authorize", "mining.subscribe") and isinstance(params, list) and params:
            out.append(item("miner", str(params[0]), method, [["params", json.dumps(params)]]))
    return out[:20]


def bittorrent(t, ctx):
    c = t.data[0] if t.data[0].startswith(b"\x13BitTorrent protocol") else t.data[1]
    if not c.startswith(b"\x13BitTorrent protocol") or len(c) < 68:
        return []
    return [item("torrent", c[28:48].hex(), "info hash", [["info hash", c[28:48].hex()], ["peer id", txt(c[48:68])]])]


def _tftp_file(t):
    """The DATA blocks of a TFTP transfer in the order of their numbers, which wrap -> (file, whether its last
    block was seen)."""
    blocks = {}
    top = 1
    for _, chunk in t.chunks:
        if len(chunk) < 4 or chunk[1] != 3:
            continue
        number = top + ((((chunk[2] << 8) | chunk[3]) - top + 0x8000) & 0xFFFF) - 0x8000
        if number > 0 and number not in blocks:
            blocks[number] = chunk
            top = max(top, number)
    out = bytearray()
    full = len(blocks.get(1, b""))
    for number in range(1, len(blocks) + 1):
        chunk = blocks.get(number)
        if chunk is None:
            break
        out += chunk[4:]
        if len(chunk) < full or full == 4:
            return out, True
    return out, False


def tftp(t, ctx):
    """The request, and the file from the flow that answers it from another port of the server."""
    b = t.data[0]
    part = bytes(b[2:]).split(b"\x00")
    if len(b) < 4 or b[1] not in (1, 2) or len(part) < 2:
        return []
    out = [item("tftp", "%s %s" % ("read" if b[1] == 1 else "write", txt(part[0])), txt(part[1]))]
    end = (ctx.client, ctx.cport)
    t0 = ctx.session.store.t0
    flow = next((i for i in ctx.flows_at({end}, "udp").get(end, ()) if t0[i] >= ctx.t0), None)
    if flow is not None:
        data, whole = _tftp_file(read(ctx.session, ctx.reader, flow, ctx.cap))
        if data or whole:
            out.append(file_item(txt(part[0]), data, "download" if b[1] == 1 else "upload",
                                 [["data flow", str(flow)], ["complete", "" if whole else "no"]]))
    return out


def nbns(t, ctx):
    out = []
    seen = set()
    for _, chunk in t.chunks:
        b = bytes(chunk)
        if len(b) < 50 or b[12] != 32:
            continue
        raw = bytes(((b[13 + 2 * i] - 0x41) << 4 | (b[14 + 2 * i] - 0x41)) & 0xFF for i in range(16))
        name = "%s <%02x>" % (txt(raw[:15]), raw[15])
        if name not in seen and len(out) < 200:
            seen.add(name)
            out.append(item("name", name, "NetBIOS"))
    return out


def quic(t, ctx):
    keys = _keys(ctx.session)
    plain, r = _quic_opened(t, keys, ctx.cap)
    out = _quic_version(t.data[0]) + _handshake([(who + 1, body) for who, body in r.hellos], ctx, True)
    if not r.ok:
        return out + ([item("note", "not decrypted", r.why)] if len(keys) else [])
    ctx.found = out = _opened_note(r) + out + [got for got in (cert_item(der, ctx.t0) for der in r.certs[:20]) if got]
    if r.lost:
        out.append(item("note", "%s missing from the capture" % size(r.lost), "gaps in the stream"))
    return out + _quic_inside(plain, r, ctx)


def _quic_version(b):
    if len(b) < 7 or not b[0] & 0x80:
        return []
    ver = int.from_bytes(b[1:5], "big")
    return [item("quic", "version %s" % {1: "1", 0x6B3343CF: "2"}.get(ver, "%08x" % ver), "", [
        ["destination id", bytes(b[6:6 + b[5]]).hex()]])]


def dtls(t, ctx):
    keys = _keys(ctx.session)
    plain, r = _dtls_opened(t, keys, ctx.cap, ctx)
    out = _handshake(r.hellos, ctx, dtls=True)
    if not r.ok:
        return out + ([item("note", "not decrypted", r.why)] if len(keys) else [])
    ctx.found = out = _opened_note(r) + out
    return out + _inside(plain, r, ctx)


def _opened_note(r):
    said = " · ".join(x for x in (r.version_name, r.suite_name, r.alpn, r.why) if x)
    return [item("tls", "partly decrypted" if r.why and not r.cut else "decrypted", said, [
        ["version", r.version_name], ["cipher", r.suite_name], ["alpn", r.alpn], ["sni", r.sni],
        ["resumed", "yes" if r.resumed else ""], ["early data", size(r.early) if r.early else ""], ["stopped", r.why]])]


def _quic_inside(plain, r, ctx):
    """Items of what the streams of a QUIC session carried."""
    said, unread, other = [], 0, True
    for conn in r.conns:
        if h3.speaks(conn.alpn, conn.streams):
            other = False
            messages, missed = h3.messages(conn.streams, ctx.cap)
            said += messages
            unread += missed
    if other:
        return _inside(plain, r, ctx)
    before = ctx.found
    out = h2(said, ctx)
    ctx.found = before + out
    return out + ([item("note", "%d header block%s not decoded" % (unread, "s"[:unread > 1]), "")] if unread else [])


def _keys(session):
    keys = getattr(session, "keys", None)
    return tlsdec.KeyLog() if keys is None else keys


def _datagram_times(t):
    """When each chunk of a UDP talk arrived."""
    times = [None] * len(t.chunks)
    seen = [0, 0]
    for n, (side, _) in enumerate(t.chunks):
        times[n] = t.at[side][1][seen[side]]
        seen[side] += 1
    return times


def _dtls_opened(t, keys, cap, ctx):
    """-> (talk, tlsdec.Result): with keys that fit, the talk is the application data, one chunk for each record."""
    times = _datagram_times(t)
    r = _resuming(ctx, keys, lambda: tlsdec.decrypt_dtls(t.chunks, keys, times, cap))
    if not r.ok:
        return t, r
    p = Talk()
    p.opened = True
    p.chunks = [[side, body] for side, body in r.chunks]
    p.at = list(r.at)
    p.bytes = sum(len(body) for _, body in p.chunks)
    p.lost, p.cut = t.lost, t.cut or r.cut
    return p, r


RESUMED_LOOK = 16


def _resuming(ctx, keys, run):
    """What ``run`` decrypts; a session that resumes one not opened yet gets the handshakes with the same server before it."""
    r = run()
    if r.why != tlsdec.RESUMED:
        return r
    st = ctx.session.store
    udp = ctx.app == "dtls"
    end = (ctx.server, ctx.port)
    if (end, udp) not in keys.peers:
        flows = ctx.flows_at({end}, "udp" if udp else "tcp").get(end, [])
        keys.peers[end, udp] = [st.t0[i] for i in flows], flows
    starts, flows = keys.peers[end, udp]
    upto = bisect.bisect_right(starts, ctx.t0)
    for flow in flows[max(0, upto - RESUMED_LOOK):upto]:
        if flow == ctx.flow or flow in keys.looked:
            continue
        keys.looked.add(flow)
        t = read(ctx.session, ctx.reader, flow, tlsdec.HANDSHAKE_LOOK)
        if udp:
            tlsdec.decrypt_dtls(t.chunks, keys, limit=0)
        else:
            tlsdec.decrypt(t.data[0], t.data[1], keys, limit=0)
    return run()


def _quic_opened(t, keys, cap):
    """-> (talk, quicdec.Result): with keys that fit, the talk is what the streams carried, one after the other."""
    r = quicdec.decrypt(t.chunks, keys, _datagram_times(t), cap)
    if not r.ok:
        return t, r
    p = Talk()
    p.tcp = p.opened = True
    p.chunks = [[side, body] for side, body in r.chunks]
    p.at, p.gaps, p.lost = list(r.at), list(r.gaps), r.lost
    p.bytes = sum(len(body) for _, body in p.chunks)
    p.cut = t.cut or r.cut
    return p, r


READERS = {"http": http, "tls": tls, "ssh": ssh, "ftp": ftp, "smtp": smtp, "pop3": pop3, "imap": imap,
           "telnet": telnet, "dns": dns, "mdns": dns, "llmnr": dns, "dhcp": dhcp, "smb": smb, "kerberos": kerberos,
           "ldap": ldap, "snmp": snmp, "mqtt": mqtt, "redis": redis, "mysql": mysql, "postgres": postgres,
           "rdp": rdp, "socks": socks, "irc": irc, "sip": sip, "rtsp": rtsp, "stratum": stratum, "bittorrent": bittorrent,
           "tftp": tftp, "nbns": nbns, "quic": quic, "dtls": dtls, "dcerpc": dcerpc, "netbios": smb,
           "mssql": mssql, "radius": radius, "ntp": ntp, "sunrpc": sunrpc, "pjl": pjl, "modbus": modbus,
           "dnp3": dnp3, "s7comm": s7comm}
WIDE = (frozenset(READERS) | {"xmpp"}) - {"dns", "mdns", "llmnr", "nbns", "quic", "dhcp"}


STARTTLS = ("smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "irc", "rdp")
_INSIDE = {993: "imap", 995: "pop3", 465: "smtp", 990: "ftp", 636: "ldap", 853: "dns", 6697: "irc", 8883: "mqtt",
           5061: "sip", 992: "telnet"}


def clear(session, reader, flow, cap=CAP, t=None):
    """-> (talk, tls).  With keys that fit, the talk is what was said inside TLS, after whatever was said in the
    clear before it, or inside QUIC or DTLS.  tls is the result of tlsdec or quicdec, or None when there was nothing to try."""
    if t is None:
        t = read(session, reader, flow, cap)
    ctx = Ctx(session, flow, cap, reader)
    ctx.app = _named(t, ctx)
    keys = _keys(session)
    if ctx.app in ("quic", "dtls"):
        if not len(keys):
            return t, None
        return _quic_opened(t, keys, cap) if ctx.app == "quic" else _dtls_opened(t, keys, cap, ctx)
    return _cleared(t, keys, ctx)


def _timed(before, inside, start):
    """When the bytes of a side that turned to TLS after ``start`` bytes arrived: (positions, times)."""
    k = bisect.bisect_left(before[0], start)
    return before[0][:k] + array("Q", (start + w for w in inside[0])), before[1][:k] + inside[1]


def _cleared(t, keys, ctx):
    """``clear`` for a talk over TCP."""
    if not len(keys) or not t.tcp or (ctx.app != "tls" and ctx.app not in STARTTLS):
        return t, None
    r = _resuming(ctx, keys, lambda: tlsdec.decrypt(t.data[0], t.data[1], keys, t.chunks, limit=ctx.cap, at=t.at))
    if not r.ok:
        return t, (r if ctx.app == "tls" else None)
    p = Talk()
    p.tcp = p.opened = True
    left = [len(r.prefix[0]), len(r.prefix[1])]
    for side, body in t.chunks:
        if left[side] > 0:
            part = bytes(body[:left[side]])
            left[side] -= len(part)
            p.chunks.append([side, bytearray(part)])
    for side, body in r.chunks:
        if p.chunks and p.chunks[-1][0] == side:
            p.chunks[-1][1] += body
        else:
            p.chunks.append([side, bytearray(body)])
    p.at = [_timed(t.at[side], r.at[side], len(r.prefix[side])) for side in (0, 1)]
    p.bytes = sum(len(c) for _, c in p.chunks)
    p.lost, p.cut = t.lost, t.cut or bool(r.cut)
    return p, r


def h2(msgs, ctx):
    """HTTP/2 and HTTP/3 exchanges (tlsdec.h2_messages, h3.messages) as the same items HTTP/1 gives."""
    out = ctx.found = []
    for m in msgs:
        req, resp = dict(m["request_headers"]), dict(m["response_headers"])
        host = m["authority"] or ctx.name or ctx.server
        path = m["path"] or ""
        url = "%s://%s%s" % (m["scheme"] or "https", host, path)
        raw, sent = m["response_body"], m["request_body"]
        body, coded, whole = _unpack(raw, resp.get("content-encoding", ""), ctx.room) if raw else (b"", "", True)
        ctx.room -= len(body)
        kind = resp.get("content-type", "").split(";")[0]
        info = " ".join(x for x in (str(m["status"] or ""), kind, coded and "%s not decoded" % coded,
                                    size(len(body)) if body else "") if x) or "no answer"
        out.append(item("http", "%s %s" % (m["method"] or "?", url), info,
                        [["> " + k, v] for k, v in m["request_headers"]] + [["< " + k, v] for k, v in m["response_headers"]]))
        out += _http_logins({"authorization": req.get("authorization", "")}, host)
        out += _http_sent(url, host, path, req, sent, len(sent) >= (_stated(req) or 0) and not m.get("request_torn"))
        out += _http_got(path.split("?")[0].rstrip("/").rsplit("/", 1)[-1] or host, url, resp, kind, body,
                         whole and len(raw) >= (_stated(resp) or 0) and not m.get("response_torn"), coded)
        if len(out) > MAX_ITEMS:
            break
    return out


def _spoken(plain, ctx):
    """The protocol a decrypted session carries: what the client's first bytes begin, else the server's, else
    what its port is known for."""
    for side, ports in ((0, (ctx.cport, ctx.port)), (1, (ctx.port, ctx.cport))):
        head = plain.data[side][:detect.HEAD]
        code = (detect.tcp if plain.tcp else detect.udp)(head, len(head), *ports) & 0xFF
        name = APPS[code] if code < len(APPS) else ""
        if name in READERS and name != "tls":
            return name
    return _INSIDE.get(ctx.port, "")


def _inside(plain, r, ctx):
    """Items of what a decrypted TLS session carried."""
    if r.alpn == "h2" or plain.data[0].startswith(H2_STARTS):
        return h2(tlsdec.h2_messages(plain.data[0], plain.data[1]), ctx)
    name = _spoken(plain, ctx)
    if name not in READERS or name == "tls":
        return []
    inner = copy.copy(ctx)
    inner.app = name
    out = _found(READERS[name], plain, inner)
    if name == "http":
        for it in out:
            it["text"] = it["text"].replace(" http://", " https://", 1) if it["kind"] == "http" else \
                it["text"].replace("http://", "https://", 1) if it["kind"] == "form" else it["text"]
            for f in it["fields"]:
                if f[0] == "url" and f[1].startswith("http://"):
                    f[1] = "https://" + f[1][7:]
    return out


def _decrypted(out, plain, r, ctx):
    """The items of a session whose TLS could be opened: what the handshake showed, then what was inside."""
    said = " · ".join(x for x in (r.version_name, r.suite_name, r.alpn) if x)
    note = item("tls", "partly decrypted" if r.why and not r.cut else "decrypted", said + (" · " + r.why if r.why else ""), [
        ["version", r.version_name], ["cipher", r.suite_name], ["alpn", r.alpn], ["sni", r.sni],
        ["resumed", "yes" if r.resumed else ""], ["early data", size(r.early) if r.early else ""], ["stopped", r.why]])
    shown = [i for i in out if i["kind"] in ("tls", "cert")]
    if ctx.app != "tls":
        again = _found(READERS[ctx.app], plain, ctx) if ctx.app in READERS else []
        out = [i for i in again if i["kind"] not in ("tls", "cert")] + shown
    if not any(i["kind"] == "cert" for i in out):
        for der in r.certs[:20]:
            got = cert_item(der, ctx.t0)
            if got:
                out.append(got)
    return [note] + out + (_inside(plain, r, ctx) if ctx.app == "tls" else [])


def worth(session, ids):
    """The flows of ``ids`` that a capture-wide run reads: those of a protocol with something to show.
    TLS 1.3 and QUIC show nothing worth it unless there are keys."""
    st = session.store
    keys = len(getattr(session, "keys", None) or ())
    wide = WIDE | {"quic"} if keys else WIDE
    return [i for i in ids if APPS[st.app[i]] in wide and (st.app[i] != 1 or keys or 0 < st.tlsv[i] < 0x0304)]


def _found(run, t, ctx):
    """What a reader finds in a talk; if it fails, what it had put into ``ctx.found`` until then and a note."""
    ctx.found = []
    try:
        return run(t, ctx)
    except Exception:
        return ctx.found + [item("note", "could not read this %s session" % ctx.app,
                                 "shown is what was read before" if ctx.found else "")]


_OLD_DTLS = re.compile(rb"\x16\x01\x00\x00\x00.{8}\x01", re.S)


def _begun(t, ctx):
    """What the first bytes of each direction of a TCP talk begin.  The scan saw the segments as they were captured,
    which need not be the order they were sent in.  Of UDP only the DTLS from before its RFC is told here."""
    app = detect.NONE
    if not t.tcp and t.chunks and _OLD_DTLS.match(t.chunks[0][1]):
        return "dtls"
    for side, chunk in t.chunks[:2] if t.tcp else ():
        ports = (ctx.port, ctx.cport) if side else (ctx.cport, ctx.port)
        head = bytes(chunk[:detect.HEAD])
        code = detect.SSH if head[:4] == b"SSH-" else detect.tcp(head, len(chunk), *ports) & 0xFF
        if code and (not app or {code, app} == {detect.SMTP, detect.FTP}):
            app = code
    return APPS[app] if app < len(APPS) else ""


def _named(t, ctx):
    """The protocol a talk is read as: the scan's name for it, or what its bytes begin where the scan named nothing
    or met TLS first in a session that begins in the clear."""
    if ctx.app and ctx.app != "tls":
        return ctx.app
    begun = _begun(t, ctx)
    return begun if begun in STARTTLS or not ctx.app else ctx.app


def _told(t, ctx):
    """The items of a talk: what the reader of its protocol finds, the TLS handshake of a protocol that turned
    to TLS on the way, and what the key log opens."""
    run = READERS.get(ctx.app)
    out = _found(run, t, ctx) if run is not None else []
    if t.tcp and ctx.app in STARTTLS and not any(i["kind"] == "tls" for i in out):
        out += _found(tls, t, ctx)
    try:
        plain, r = _cleared(t, _keys(ctx.session), ctx)
        if r is not None and r.ok:
            out = _decrypted(out, plain, r, ctx)
        elif r is not None:
            out.append(item("note", "not decrypted", r.why))
    except Exception:
        out.append(item("note", "could not read the decrypted session", ""))
    return out


def _carried(t, ctx, target=""):
    """The items of a talk of its own that a proxy passes on to ``target`` ("host:port")."""
    if not t.bytes or ctx.nested >= NESTING:
        return []
    inner = copy.copy(ctx)
    inner.nested += 1
    host, _, port = target.rpartition(":")
    if host and port.isascii() and port.isdigit() and len(port) < 6:
        inner.name, inner.port = host.strip("[]"), int(port)
    inner.app = _begun(t, inner)
    out = _told(t, inner)
    ctx.room = inner.room
    return out


def items(session, reader, flow, cap=CAP):
    """-> (items, talk).  Never raises on what a capture holds."""
    ctx = Ctx(session, flow, cap, reader)
    t = read(session, reader, flow, cap)
    ctx.app = _named(t, ctx)
    out = _told(t, ctx)
    if len(out) > MAX_ITEMS:
        out = out[:MAX_ITEMS] + [item("note", "only the first %d items are shown" % MAX_ITEMS, "")]
    if t.lost:
        out.append(item("note", "%s missing from the capture" % size(t.lost), "gaps in the stream"))
    if t.cut:
        out.append(item("note", "only the first %s were read" % size(t.bytes), ""))
    return out, t


def payload(session, reader, it):
    """Bytes behind an item: its own, or the larger direction of the flow it points at, decrypted if it was TLS."""
    if "data" in it:
        return it["data"]
    if it.get("rtp"):
        return rtp_audio(session, reader, it["rtp"])
    if it.get("ref") is not None:
        return max(clear(session, reader, it["ref"])[0].data, key=len)
    return b""
