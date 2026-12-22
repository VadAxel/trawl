"""Reference engine in pure Python (the fallback when the Rust core is not built).

One pass over the capture; writes a directory of flat little-endian arrays:

    proto.u8 a.u32 b.u32 ap.u16 bp.u16 pka.u64 pkb.u64 bya.u64 byb.u64 t0.f64 t1.f64
    fla.u8 flb.u8 syn.u8 app.u8 tlsv.u16 name.u32 ja3.u32 ja3s.u32 ja4.u32 ja4s.u32
    ja4h.u32 ja4x.u32 ja4t.u32 ja4ts.u32 ja4ssh.u32 l2.u32
    mark.u8 tun.u32 ta.u32 tb.u32 vlan.u16 hassh.u32 hasshs.u32 tid.u32
    retr.u16 (segments that repeat bytes of their direction + gaps not filled from their start)
    ending.u8 (0 not TCP, 1 open, 2 FIN both ways, 3 client reset, 4 server reset, 5 refused, 6 unanswered)
                                                                  one entry per flow, a = client
    fact.u8 (1 executable or script, 2 content does not fit its type, 4 certificate for another name,
             8 certificate outside its validity, 16 no such name, 32 ticket asked for with RC4 alone, 64 login refused)
    ips.bin (17 bytes each: family + address)   strings.txt (one per line, id = line)
    pkt_off.u64 pkt_flow.u32 (per frame)   flow_pk.u32 flow_ix.u64 (frames grouped by flow)
    tl_k.i64 tl_pk.u64 tl_by.u64 (timeline)   dns.tsv   asks.tsv   meta.json

core/src/main.rs must write byte-identical files; tests/test_engines.py checks that.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import struct
import sys
from array import array

from . import detect
from . import fingerprint as fp
from . import quic
from .proto import ETHERTYPES, LINKTYPES, PORT_PROTOCOLS, SERVER_PORTS

VERSION = 11
CHUNK = 1 << 24
MAX_PACKET = 1 << 18
MAX_BLOCK = 1 << 28
MAX_NAMED_IPS = 2_000_000
MAX_NAME_BYTES = 1 << 26
MAX_DNS_NAMES = 100_000
COMMENT_MAX = 500
ASKS_A_STREAM = 64
MAX_ASKS = 2_000_000
MAX_ASK_BYTES = 1 << 26
UNREAD_SHOWN = 4
LATER_PACKETS = 40
TIMELINE_MAX = 100_000
STREAM_CAP = 32768
HTTP_CAP = 8192
MAX_STREAMS = 65536
HELD_SEGMENTS = 4
AHEAD_SEGMENTS = 8
AHEAD_BYTES = 1 << 16
MAX_AHEAD = 1024
MAX_TICKETS = 1024
PRELUDE_RECORDS = 4
METHOD_LEN = 16
LOGIN_HEAD = 2048
TELNET_WINDOW = 200
NO_LOGIN, HAS_LOGIN, FORM_AWAITED = 0, 1, 2
MIDSTREAM_LOOKS = 8
LOOKING = 4
UNDECIDED, TLS_HELLO, HTTP_HEAD, NEITHER, DNS_CUT, TLS_LATER = 0, 1, 2, 5, 6, 7
DNS_NEXT = LOOKING + MIDSTREAM_LOOKS
COTP_NEXT = DNS_NEXT + 1
SSH_WINDOW = 200
DEFAULT_MAX_FLOWS = 1_000_000
IDLE = 120.0
TUNNEL_DEPTH = 8
LOGIN_WINDOW = 24
RESYNC_SPAN = 1 << 26
RESYNC_STEP = 1 << 20
RESYNC_BLOCK = 1 << 19
RESYNC_RECORD = 1 << 20
MAX_WIRE = 1 << 24
QUIC_PACKETS = 16
MAX_QUIC = 4096
FRAG_MAX = 1 << 16
FRAG_WAIT = 4096
FRAG_TIME = 60.0
HALF_MAX = 1 << 16
MAX_TOLD = 1 << 14
TOLD_TIME = 120.0
TOLD_HEAD = 4096
BARE = 38
NFLOG_FIELDS = 32
NEAR_BEFORE = 86400
NEAR_AFTER = 2592000
WAITING = 0xFFFFFFFF
_TL_LIMIT = 1 << 62

(PK0, PK1, BY0, BY1, T0, T1, FL0, FL1, SYN, FIRST, W0, W1, APP, NAME, TLSV, JA3, JA3S, JA4, JA4S,
 JA4H, JA4X, JA4T, JA4TS, ACK0, ACK1, FID, IPA, IPB, MARK, TUN, TA, TB, VLAN, LOG, TID, QN,
 ISN0, ISN1, LATER, ASKED, NXT0, NXT1, GAP0, GAP1, GAPEND0, GAPEND1, TRACK, RETR, END,
 BASE0, BASE1, ACKED0, ACKED1, FACT, WEB) = range(55)
NEXT_KNOWN, GAP_OPEN, DATA_SEEN, ACK_KNOWN = 1, 4, 16, 64
SEQ_NEAR = 1 << 20
NOT_TCP, OPEN, CLOSED, CLIENT_RESET, SERVER_RESET, REFUSED, UNANSWERED = range(7)
DAMAGED, LOGIN, SELFSIGNED, FRAGMENTED = 1, 2, 4, 8
TRIED, HEAD_OPEN, KIND_SHIFT, KIND, CHUNKED, ENCODED, BODY_FROM_1, BODY, NAMED = 1, 2, 2, 12, 16, 32, 64, 124, 128

_Z12 = b"\x00" * 12
_Z2 = b"\x00\x00"
_SEQ = 0xFFFFFFFF
_SEQ_HALF = 0x80000000
_U64 = 0xFFFFFFFFFFFFFFFF
_NRB_ADDRESS = {1: 4, 2: 16}
_EPB_DROPS = frozenset((4,))
_ISB_DROPS = frozenset((5, 7))
_SCOPE = struct.Struct(">IHH").pack
_VLAN = frozenset((0x8100, 0x88A8, 0x9100, 0x9200))
_RAW_IP = frozenset((12, 14, 101, 228, 229))
_PPP_AT = {9: 0, 50: 0, 204: 1}
_TYPE_AT = {104: 2, 242: 0}
_IP_BEHIND = {109: 12, 226: 24}
_UNREAD = "Link type "
_TELL = frozenset((detect.FTP, detect.SIP, detect.RTSP))
_HTTP = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
_UDP_TUN = {4789: 1, 8472: 1, 4790: 2, 6081: 3, 2152: 4, 3544: 5, 1701: 6, 6635: 7, 5247: 8}
_IP_TUN = frozenset((4, 41, 47, 97, 137))
_NG_TYPES = (1, 2, 3, 4, 5, 6, 10)
_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
           b"\x34\xcd\xb2\xa1", b"\xa1\xb2\xcd\x34")


class CaptureError(Exception):
    pass


class Cancelled(Exception):
    pass


def _to_all(ip):
    """Whether this is a broadcast or multicast address (family, then the address)."""
    if ip[0] == 6:
        return ip[1] == 0xFF
    return 224 <= ip[1] <= 239 or ip[1:5] == b"\xff\xff\xff\xff"


def _linktype(network):
    lt = network & 0x0FFFFFFF
    return lt & 0xFFFF if lt > 0xFFFF else lt


def _dns_name(buf, pos, base, end):
    labels = []
    nxt = -1
    jumps = total = 0
    while True:
        if pos >= end:
            return None, -1
        ln = buf[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= end:
                return None, -1
            if nxt < 0:
                nxt = pos + 2
            pos = base + (((ln & 0x3F) << 8) | buf[pos + 1])
            jumps += 1
            if jumps > 16:
                return None, -1
            continue
        if ln & 0xC0:
            return None, -1
        pos += 1
        if pos + ln > end:
            return None, -1
        total += ln + 1
        if total > 255:
            return None, -1
        labels.append(buf[pos:pos + ln])
        pos += ln
    return b".".join(labels), (nxt if nxt >= 0 else pos)


def _prelude(kind, length):
    """An alert or change-cipher-spec record as it is sent in the clear."""
    return (kind == 21 and length == 2) or (kind == 20 and length == 1)


def _tls_opening(buf, p, end):
    n = end - p
    if n > 1 and buf[p + 1] != 3:
        return NEITHER
    if n < 6:
        return UNDECIDED
    length = (buf[p + 3] << 8) | buf[p + 4]
    if buf[p] != 0x16:
        return TLS_HELLO if _prelude(buf[p], length) else NEITHER
    return TLS_HELLO if 0 < length <= 16640 and (buf[p + 5] == 1 or buf[p + 5] == 2) else NEITHER


def _hello_at(buf, p, end):
    """1 or 2 where a TLS record with a ClientHello or a ServerHello starts, else 0."""
    if end - p < 6 or buf[p] != 0x16 or buf[p + 1] != 3:
        return 0
    kind = buf[p + 5]
    return kind if 0 < ((buf[p + 3] << 8) | buf[p + 4]) <= 16640 and (kind == 1 or kind == 2) else 0


def _http_opening(buf, p, end):
    """A request line by its shape: method, target, HTTP/1.x."""
    if buf[p:min(end, p + 8)].startswith(_HTTP):
        return HTTP_HEAD
    q = p
    stop = min(end, p + METHOD_LEN + 1)
    while q < stop and (65 <= buf[q] <= 90 or buf[q] == 95):
        q += 1
    if q - p > METHOD_LEN:
        return NEITHER
    if q == end:
        return UNDECIDED
    if q == p or buf[q] != 32:
        return NEITHER
    e = buf.find(b"\n", q, min(end, p + HTTP_CAP))
    if e < 0:
        return UNDECIDED if end - p < HTTP_CAP else NEITHER
    if buf[e - 1] == 13:
        e -= 1
    return HTTP_HEAD if e - q >= 11 and buf[e - 9:e] in (b" HTTP/1.0", b" HTTP/1.1") else NEITHER


def _opening(buf, p, end):
    """What the first bytes of a direction begin: TLS_HELLO, HTTP_HEAD, NEITHER, or UNDECIDED while too few."""
    c = buf[p]
    if 0x14 <= c <= 0x16:
        return _tls_opening(buf, p, end)
    if 65 <= c <= 90:
        return _http_opening(buf, p, end)
    return NEITHER


def _head_end(data):
    """Where the request line and headers end, -1 while the blank line has not come; lines end in LF or CR LF."""
    i = data.find(b"\n\n")
    j = data.find(b"\n\r\n")
    if i < 0 or 0 <= j < i:
        i = j
    return i - 1 if i > 0 and data[i - 1] == 13 else i


def _span(seconds):
    """A length of time in a few plain words."""
    if seconds < 0.001:
        return "under 1 ms"
    if seconds < 1:
        return "%d ms" % int(seconds * 1000)
    for unit, size, below in (("s", 1, 120), ("min", 60, 7200), ("h", 3600, 172800), ("days", 86400, 63072000)):
        if seconds < below:
            return "%d %s" % (int(seconds / size), unit)
    return "%d years" % int(seconds / 31536000)


def _password_field(body):
    """A form body that has a field named for a password."""
    for field in body.lower().split(b"&"):
        key = field.split(b"=", 1)[0]
        if b"pass" in key or b"pwd" in key:
            return True
    return False


def _request_login(data, i):
    """A request and where its head ends: Basic credentials or a form with a password field, sent or awaited."""
    head = bytes(data[:i] if i >= 0 else data).lower()
    if b"\nauthorization: basic " in head or b"\nproxy-authorization: basic " in head:
        return HAS_LOGIN
    k = head.find(b"\ncontent-type:")
    if i < 0 or k < 0:
        return NO_LOGIN
    stop = head.find(b"\n", k + 1)
    if b"x-www-form-urlencoded" not in head[k:stop if stop > 0 else len(head)]:
        return NO_LOGIN
    body = bytes(data[i:i + LOGIN_HEAD]).lstrip(b"\r\n")
    if not body:
        return FORM_AWAITED
    return HAS_LOGIN if _password_field(body) else NO_LOGIN


def _comment(raw):
    """A capture comment as text: control characters as spaces, the first COMMENT_MAX characters."""
    raw = bytes(raw)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    text = "".join(" " if c < " " or "\x7f" <= c < "\xa0" else c for c in text)
    return text.strip(" ")[:COMMENT_MAX].strip(" ")


def _route_end(buf, q, stop, dst):
    """The last hop of a source route still in use among the IPv4 options in [q, stop), else ``dst``."""
    while q + 1 < stop:
        kind = buf[q]
        if kind == 0:
            break
        if kind == 1:
            q += 1
            continue
        size = buf[q + 1]
        if size < 2 or q + size > stop:
            break
        if (kind == 131 or kind == 137) and size >= 7 and size & 3 == 3 and buf[q + 2] <= size:
            return buf[q + size - 4:q + size] + _Z12
        q += size
    return dst


def _unread_said(unread):
    """One line for the packets of all link types that are not read, those with most packets by number."""
    unread.sort(key=lambda kind: (-kind[0], kind[1]))
    said = []
    for packets, lt in unread[:UNREAD_SHOWN]:
        name = LINKTYPES.get(lt)
        said.append((packets, "%d (%s)" % (lt, name) if name else str(lt)))
    total = sum(packets for packets, _ in unread)
    if len(unread) == 1:
        return "%d packet%s of link type %s not read" % (total, "" if total == 1 else "s", said[0][1])
    parts = ["%d of %s" % kind for kind in said]
    if len(unread) > UNREAD_SHOWN:
        parts.append("%d of others" % (total - sum(packets for packets, _ in said)))
    return "%d packets of %d link types not read: %s" % (total, len(unread), ", ".join(parts))


def _join_held(st):
    """Append the kept segments that now follow on, drop those that lie behind."""
    held = st[3]
    moved = True
    while held and moved:
        moved = False
        for i, (seq, seg) in enumerate(held):
            diff = (seq - st[0]) & 0xFFFFFFFF
            if diff == 0:
                st[1] += seg
                st[0] = (seq + len(seg)) & 0xFFFFFFFF
            if diff == 0 or diff >= 0x80000000:
                del held[i]
                moved = True
                break


class Scanner:
    def __init__(self, max_flows):
        self.max_flows = max_flows
        self.flows = {}
        self.recs = []
        self.keys = []
        self.ips = {}
        self.ip_list = [b"\x00" * 17]
        self.strings = {"": 0}
        self.string_list = [""]
        self.pkt_off = array("Q")
        self.pkt_flow = array("I")
        self.timeline = {}
        self.tl_scale = 1000.0
        self.streams = {}
        self.ahead = {}
        self.tickets = {}
        self.certs = {}
        self.ssh = {}
        self.names = {}
        self.names_full = False
        self.name_bytes = 0
        self.ask_bytes = 0
        self.queries = {}
        self.nx = {}
        self.asks = []
        self.asks_cut = 0
        self.overflow = None
        self.overflow_packets = 0
        self.warnings = []
        self.truncated = False
        self.damaged = 0
        self.skipped = 0
        self.x = None
        self.quics = {}
        self.frags = {}
        self.wait = {}
        self.waiting = 0
        self.halves = {}
        self.pairs = {}
        self.told = {}
        self.undescribed = 0
        self.appended = 0
        self.linktypes = []
        self.sections = []
        self.ifaces = []
        self.interfaces = []
        self.meta = {"format": "", "snaplen": 0, "app": None, "os": None, "hw": None, "comment": None}
        self.drops = [0, 0]
        self.beyond = 0
        self.bytes = 0
        self.first_ts = None
        self.last_ts = None
        self.prev_ts = float("-inf")
        self.backwards = 0
        self.back_step = 0.0


    def sid(self, s):
        i = self.strings.get(s)
        if i is None:
            i = self.strings[s] = len(self.string_list)
            self.string_list.append(s)
        return i

    def ipid(self, key):
        i = self.ips.get(key)
        if i is None:
            i = self.ips[key] = len(self.ip_list)
            self.ip_list.append(key)
        return i

    def new(self, key, ts, d, a=0, b=0, x=None):
        r = [0, 0, 0, 0, ts, ts, 0, 0, 0, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len(self.recs), a, b,
             0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        if x is not None:
            r[VLAN] = x[0]
            if x[1] is not None:
                r[TUN] = self.sid("/".join(x[1]))
            if x[2] is not None:
                r[TA] = self.ipid(x[2])
                r[TB] = self.ipid(x[3])
            r[TID] = x[5]
        self.recs.append(r)
        self.keys.append(key)
        return r

    def lone(self, key, kind, r):
        """A new stream under a tunnel id or a VLAN: its other direction may come under another one."""
        if len(self.halves) >= HALF_MAX:
            self.halves.clear()
        self.halves[self.half(key, kind)] = r

    @staticmethod
    def half(key, kind):
        """What the two directions of a stream share: TCP proves the rest, other traffic has the same tunnel id."""
        return key[:BARE], kind, 0 if key[0] == 6 else int.from_bytes(key[BARE:BARE + 4], "big")

    @staticmethod
    def answers(r, d, ts, buf, l4, tcp):
        """The live one-way stream ``r`` lacks direction ``d``; a TCP segment of it and ``r`` acknowledge each other."""
        if r[PK0 + d] or ts - r[T1] > IDLE:
            return False
        if not tcp:
            return True
        track = r[TRACK]
        if buf[l4 + 13] & 0x10 and track & (NEXT_KNOWN << (1 - d)):
            nxt = r[NXT1 - d]
            return (nxt - int.from_bytes(buf[l4 + 8:l4 + 12], "big")) & _SEQ <= (nxt - r[BASE1 - d]) & _SEQ
        if track & (ACK_KNOWN << (1 - d)):
            return (int.from_bytes(buf[l4 + 4:l4 + 8], "big") - r[ACKED1 - d] + SEQ_NEAR) & _SEQ <= 2 * SEQ_NEAR
        return False

    def other_half(self, key, kind, d, ts, buf, l4, tcp):
        """The live stream under another VLAN, for TCP also another tunnel id, that this packet answers, or None."""
        half = self.half(key, kind)
        r = self.halves.get(half)
        if r is not None and self.answers(r, d, ts, buf, l4, tcp):
            del self.halves[half]
            own = self.keys[r[FID]]
        else:
            own = half[0]
            r = self.flows.get(own) if kind is None and len(key) > BARE else None
            if r is None or not self.answers(r, d, ts, buf, l4, tcp):
                return None
        self.flows[key] = r
        self.pairs[r[FID]] = (key, own)
        return r

    def met(self, key, kind, r):
        """A stream under a tunnel id or a VLAN got its other direction under the same one."""
        half = self.half(key, kind)
        if self.halves.get(half) is r:
            del self.halves[half]

    def renew(self, key, kind, was, r):
        """The stream that follows ``was`` is listed under every tunnel id and VLAN ``was`` had."""
        both = self.pairs.pop(was, None)
        if both is not None:
            self.flows[both[0]] = self.flows[both[1]] = r
            self.pairs[r[FID]] = both
        elif len(key) > BARE:
            self.lone(key, kind, r)

    @staticmethod
    def reopened(r, d, buf, l4):
        """A SYN on a stream that has ended or carried data, when it is not the late start of what this side sent."""
        ended = (r[FL0] | r[FL1]) & 0x05
        if not (ended or r[W0] or r[W1]):
            return False
        seq = int.from_bytes(buf[l4 + 4:l4 + 8], "big")
        if (r[SYN] >> d) & 1:
            return ended != 0 or r[ISN0 + d] != seq
        track = r[TRACK]
        if track & (NEXT_KNOWN << d):
            lowest = r[BASE0 + d]
        elif track & (ACK_KNOWN << (1 - d)):
            lowest = r[ACKED1 - d]
        else:
            return True
        return (lowest - seq - 1) & _SEQ >= SEQ_NEAR

    @staticmethod
    def sequence(r, d, seq, n):
        """Count a segment that repeats bytes of its direction, and a gap until it is filled from its start."""
        end = (seq + n) & _SEQ
        state = r[TRACK]
        if not state & (DATA_SEEN << d):
            r[TRACK] = state | ((DATA_SEEN | NEXT_KNOWN) << d)
            if not state & (NEXT_KNOWN << d):
                r[NXT0 + d] = end
                r[BASE0 + d] = seq
                return
        nxt = r[NXT0 + d]
        ahead = (seq - nxt) & _SEQ
        if ahead == 0:
            r[NXT0 + d] = end
            return
        if ahead < _SEQ_HALF:
            r[GAP0 + d] = nxt
            r[GAPEND0 + d] = seq
            r[TRACK] |= GAP_OPEN << d
            r[RETR] += 1
            r[NXT0 + d] = end
            return
        if (seq - r[BASE0 + d]) & _SEQ >= _SEQ_HALF:
            r[BASE0 + d] = seq
        new = False
        if r[TRACK] & (GAP_OPEN << d):
            gap, gap_end = r[GAP0 + d], r[GAPEND0 + d]
            if seq != gap:
                new = (seq - gap) & _SEQ < (gap_end - gap) & _SEQ
            elif (end - gap_end) & _SEQ < _SEQ_HALF:
                new = True
                r[TRACK] &= ~(GAP_OPEN << d)
                r[RETR] -= 1
            else:
                new = True
                r[GAP0 + d] = end
        if not new and (n > 1 or ahead != _SEQ):
            r[RETR] += 1
        if 0 < (end - nxt) & _SEQ < _SEQ_HALF:
            r[NXT0 + d] = end

    @staticmethod
    def ending(r, proto, x, y):
        """How a TCP stream listed from direction ``x`` ended, as written to ending.u8."""
        if proto != 6 or not r[FL0] | r[FL1]:
            return NOT_TCP
        asked = (r[SYN] >> x) & 1 and not r[FL0 + x] & 0x10
        end = r[END]
        if not end:
            return UNANSWERED if asked and not r[PK0 + y] else OPEN
        if end == CLOSED:
            return CLOSED
        if end - CLIENT_RESET == x:
            return CLIENT_RESET
        return REFUSED if asked and not (r[SYN] >> (2 + y)) & 1 else SERVER_RESET

    def l2(self, label, ts):
        key = b"L" + label.encode("ascii")
        r = self.flows.get(key)
        if r is None:
            r = self.flows[key] = self.new(key, ts, 0)
        return r

    def add_name(self, ip, name):
        d = self.names.get(ip)
        if d is not None and name in d:
            d[name] += 1
        elif d is not None and len(d) >= 8:
            return
        elif (d is None and len(self.names) >= MAX_NAMED_IPS) or self.name_bytes + len(name) > MAX_NAME_BYTES:
            self.names_full = True
        else:
            self.name_bytes += len(name)
            if d is None:
                self.names[ip] = {name: 1}
            else:
                d[name] = 1


    def packet(self, buf, off, end, wlen, ts, lt, file_off):
        k = math.floor(ts * self.tl_scale)
        if not -_TL_LIMIT <= k <= _TL_LIMIT:
            k = _TL_LIMIT if k > 0 else -_TL_LIMIT
        b = self.timeline.get(k)
        if b is None:
            self.timeline[k] = [1, wlen]
            if len(self.timeline) > TIMELINE_MAX:
                self.coarsen()
        else:
            b[0] += 1
            b[1] += wlen
        self.bytes += wlen
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts
        if ts < self.prev_ts:
            self.backwards += 1
            if self.prev_ts - ts > self.back_step:
                self.back_step = self.prev_ts - ts
        self.prev_ts = ts
        snap = end - off < wlen
        if snap:
            self.beyond = 0
        hit = self.dissect(buf, off, end, lt, snap)
        x = self.x
        if x is not None:
            self.x = None
        d = 0
        if type(hit) is str:
            r = self.l2(hit, ts)
            hit = None
        elif x is not None and x[7]:
            e = self.frags.get(x[6])
            if e is None or not -FRAG_TIME <= ts - e[2] <= FRAG_TIME:
                if self.waiting >= FRAG_WAIT:
                    self.give_up(next(iter(self.wait)))
                w = self.wait.get(x[6])
                if w is None:
                    w = self.wait[x[6]] = []
                w.append((len(self.pkt_flow), wlen, ts, hit, x))
                self.waiting += 1
                self.pkt_off.append(file_off)
                self.pkt_flow.append(WAITING)
                return
            r, d = e[0], e[1]
            r[MARK] |= FRAGMENTED | DAMAGED if x[4] else FRAGMENTED
            hit = None
        else:
            proto, fam, src, dst, sport, dport, l4, pend, tcp = hit
            a = src + sport
            c = dst + dport
            if a <= c:
                key = bytes((proto, fam)) + a + c
            else:
                key = bytes((proto, fam)) + c + a
                d = 1
            scope, kind = (x[9], x[8]) if x is not None else (b"", None)
            if scope:
                key += scope
            r = self.flows.get(key)
            if r is None and (tcp or proto != 6) and (scope or self.halves):
                r = self.other_half(key, kind, d, ts, buf, l4, tcp)
            if r is None:
                if len(self.recs) >= self.max_flows:
                    r = self.l2("flow limit", ts)
                    self.overflow_packets += 1
                    hit = None
                    d = 0
                else:
                    ia = self.ipid(bytes((fam,)) + src)
                    ic = self.ipid(bytes((fam,)) + dst)
                    r = self.flows[key] = self.new(key, ts, d, ic if d else ia, ia if d else ic, x)
                    if scope and (tcp or proto != 6):
                        self.lone(key, kind, r)
                    if x is not None and x[4]:
                        r[MARK] |= DAMAGED
            else:
                if scope and not r[PK0 + d]:
                    self.met(key, kind, r)
                first = d
                if tcp:
                    again = buf[l4 + 13] & 0x12 == 0x02 and (ts - r[T1] > IDLE or self.reopened(r, d, buf, l4))
                elif proto == 6:
                    again = False
                else:
                    again = ts - r[T1] > IDLE
                    first = r[FIRST]
                if again and len(self.recs) < self.max_flows:
                    was = r[FID]
                    r = self.flows[key] = self.new(key, ts, first, r[IPA], r[IPB], x)
                    if first != d:
                        r[TA], r[TB] = r[TB], r[TA]
                    self.renew(key, kind, was, r)
                if x is not None and x[4]:
                    r[MARK] |= DAMAGED
            if x is not None and x[6] is not None:
                r[MARK] |= FRAGMENTED
                if len(self.frags) >= FRAG_MAX:
                    self.frags.clear()
                self.frags[x[6]] = (r, d, ts)
                w = self.wait.pop(x[6], None)
                if w is not None:
                    self.waiting -= len(w)
                    for frame, wl, t, _, y in w:
                        r[PK0 + d] += 1
                        r[BY0 + d] += wl
                        if t < r[T0]:
                            r[T0] = t
                        if t > r[T1]:
                            r[T1] = t
                        if y[4]:
                            r[MARK] |= DAMAGED
                        self.pkt_flow[frame] = r[FID]
        r[PK0 + d] += 1
        r[BY0 + d] += wlen
        if ts < r[T0]:
            r[T0] = ts
        if ts > r[T1]:
            r[T1] = ts
        self.pkt_off.append(file_off)
        self.pkt_flow.append(r[FID])
        if hit is None:
            return
        if tcp:
            if self.told and r[PK0] + r[PK1] == 1:
                self.announced(r, d, 6, sport, dport)
            flags = buf[l4 + 13]
            r[FL0 + d] |= flags
            if flags & 0x10 and not r[TRACK] & (NEXT_KNOWN << (1 - d)):
                r[ACKED0 + d] = int.from_bytes(buf[l4 + 8:l4 + 12], "big")
                r[TRACK] |= ACK_KNOWN << d
            if flags & 0x05 and not r[END]:
                if flags & 0x04:
                    r[END] = CLIENT_RESET + d
                elif r[FL1 - d] & 0x01:
                    r[END] = CLOSED
            if flags & 0x02:
                isn = int.from_bytes(buf[l4 + 4:l4 + 8], "big")
                if not r[TRACK] & (DATA_SEEN << d):
                    r[TRACK] |= NEXT_KNOWN << d
                    r[NXT0 + d] = r[BASE0 + d] = (isn + 1) & _SEQ
                if not r[SYN] & (5 << d):
                    self.late_start(r, d, isn)
                if not flags & 0x10:
                    if not r[SYN] & 3:
                        self.syn_seen(r)
                    r[SYN] |= 1 << d
                    r[ISN0 + d] = isn
                    if not r[JA4T] and end - l4 >= 20:
                        t = fp.ja4t(buf, l4, end)
                        if t:
                            r[JA4T] = self.sid(t)
                else:
                    if not (r[SYN] >> d) & 1:
                        r[ISN0 + d] = isn
                    r[SYN] |= 4 << d
                    if not r[JA4TS] and end - l4 >= 20:
                        t = fp.ja4t(buf, l4, end)
                        if t:
                            r[JA4TS] = self.sid(t)
            pay = l4 + ((buf[l4 + 12] >> 4) << 2)
            if pay >= l4 + 20 and pay <= pend:
                n = pend - pay
            else:
                n = 0
                if pay < l4 + 20 or not snap:
                    r[MARK] |= DAMAGED
            wire = end + self.beyond - pay if snap and self.beyond and pend == end and pay >= l4 + 20 else n
            if wire > 0:
                seq = (buf[l4 + 4] << 24) | (buf[l4 + 5] << 16) | (buf[l4 + 6] << 8) | buf[l4 + 7]
                if flags & 0x02:
                    seq = (seq + 1) & _SEQ
                if x is not None and x[6] is not None:
                    r[TRACK] &= ~((NEXT_KNOWN | GAP_OPEN | DATA_SEEN) << d)
                else:
                    self.sequence(r, d, seq, wire)
            if n > 0:
                self.segment(r, d, buf, pay, pend, seq, sport, dport)
            elif flags == 0x10:
                if r[APP] != 3:
                    if r[W0] == 0 and r[W1] == 0:
                        r[ACK0 + d] += 1
                else:
                    s = self.ssh.get(r[FID])
                    if s is not None and s[6] == 0:
                        s[4 + d] += 1
        elif proto == 17 and end - l4 >= 8 and sport is not _Z2:
            sp = (sport[0] << 8) | sport[1]
            dp = (dport[0] << 8) | dport[1]
            u = l4 + 8
            if sp == 53 or dp == 53:
                self.dns(r, buf, u, pend, 0)
            elif sp == 5353 or dp == 5353:
                self.dns(r, buf, u, pend, 1)
            elif sp == 5355 or dp == 5355:
                self.dns(r, buf, u, pend, 2)
            elif (sp == 67 or sp == 68) and (dp == 67 or dp == 68):
                self.dhcp(r, buf, u, pend)
            elif r[APP] == detect.DNS:
                self.dns(r, buf, u, pend, 0)
            elif r[W0 + d] == 0:
                r[W0 + d] = 2
                if sp == 137 or dp == 137:
                    self.nbns(r, buf, u, pend)
                if not r[APP] and pend > u:
                    a = detect.udp(bytes(buf[u:min(pend, u + detect.HEAD)]), pend - u, sp, dp)
                    if a == detect.DNS:
                        self.dns(r, buf, u, pend, 0)
                    else:
                        r[APP] = a
                        if a == detect.QUIC:
                            r[QN] = QUIC_PACKETS
                        elif not a and self.told:
                            self.announced(r, d, 17, sport, dport, bytes(buf[u:min(pend, u + 2)]), pend - u)
            if (r[APP] == detect.SIP or r[APP] == detect.TFTP) and pend > u:
                self.tell(r, d, bytes(buf[u:min(pend, u + TOLD_HEAD)]), sport)
            if r[APP] == detect.KERBEROS and pend > u:
                self.kerberos(r, bytes(buf[u:pend]))
            if r[QN]:
                self.quic(r, d, buf, u, pend)

    def expect(self, proto, ip, port, app):
        """Remember an endpoint of a stream that is about to start."""
        if len(self.told) >= MAX_TOLD:
            now = self.prev_ts
            self.told = {key: told for key, told in self.told.items() if abs(now - told[1]) <= TOLD_TIME}
            if len(self.told) >= MAX_TOLD:
                self.told.clear()
        self.told[bytes((proto,)) + ip + port.to_bytes(2, "big")] = (app, self.prev_ts)

    def tell(self, r, d, data, sport):
        """A payload of a stream that announces others: FTP, TFTP, or SIP and RTSP with their media."""
        app = r[APP]
        sender = self.ip_list[r[IPA + d]]
        if app == detect.FTP:
            for ip, port in detect.ftp_told(data):
                self.expect(6, sender, port, detect.FTP_DATA)
                if ip is not None and ip != sender:
                    self.expect(6, ip, port, detect.FTP_DATA)
            return
        if app == detect.TFTP:
            if data[:2] == b"\x00\x01" or data[:2] == b"\x00\x02":
                self.expect(17, sender, int.from_bytes(sport, "big"), app)
            return
        if not 65 <= data[0] <= 90 and data[0] != 0x76:
            return
        for ip, port in detect.sdp_told(data):
            self.expect(17, ip, port, detect.RTP)
        if app == detect.RTSP:
            port = detect.rtsp_port(data, b"client_port=")
            if port:
                self.expect(17, self.ip_list[r[IPB - d]] if data.startswith(b"RTSP/") else sender, port, detect.RTP)
            port = detect.rtsp_port(data, b"server_port=")
            if port:
                self.expect(17, sender, port, detect.RTP)

    def announced(self, r, d, proto, sport, dport, head=b"", n=0):
        """Name a stream that starts at an endpoint another stream announced; a TCP one uses it up."""
        for ip, port in ((r[IPB - d], dport), (r[IPA + d], sport)):
            key = bytes((proto,)) + self.ip_list[ip] + port
            told = self.told.get(key)
            if told is None or abs(self.prev_ts - told[1]) > TOLD_TIME:
                continue
            if proto == 6:
                del self.told[key]
            elif not detect.fits(told[0], head, n):
                continue
            r[APP] = told[0]
            return

    def give_up(self, fk):
        """The first fragment of this datagram is not coming: its other fragments are a flow without ports."""
        w = self.wait.pop(fk)
        self.waiting -= len(w)
        for frame, wl, t, hit, x in w:
            proto, fam, src, dst = hit[:4]
            a = src + _Z2
            c = dst + _Z2
            d = 0
            if a <= c:
                key = bytes((proto, fam)) + a + c
            else:
                key = bytes((proto, fam)) + c + a
                d = 1
            key += x[9]
            r = self.flows.get(key)
            if r is None:
                if len(self.recs) >= self.max_flows:
                    r = self.l2("flow limit", t)
                    self.overflow_packets += 1
                    d = 0
                else:
                    ia = self.ipid(bytes((fam,)) + src)
                    ic = self.ipid(bytes((fam,)) + dst)
                    r = self.flows[key] = self.new(key, t, d, ic if d else ia, ia if d else ic, x)
            r[PK0 + d] += 1
            r[BY0 + d] += wl
            if t < r[T0]:
                r[T0] = t
            if t > r[T1]:
                r[T1] = t
            r[MARK] |= FRAGMENTED | DAMAGED if x[4] else FRAGMENTED
            self.pkt_flow[frame] = r[FID]


    def dissect(self, buf, off, end, lt, snap):
        """-> label (str) for non-IP frames, else (proto, fam, src, dst, sport, dport, l4, pend, tcp).

        Tunnels are opened, so the flow is the innermost one; what was around it goes to self.x.
        """
        n = end - off
        if lt == 1:
            if n < 14:
                return "Truncated frame"
            et = (buf[off + 12] << 8) | buf[off + 13]
            p = off + 14
        elif lt == 113:
            if n < 16:
                return "Truncated frame"
            et = (buf[off + 14] << 8) | buf[off + 15]
            p = off + 16
        elif lt == 276:
            if n < 20:
                return "Truncated frame"
            et = (buf[off] << 8) | buf[off + 1]
            p = off + 20
        elif lt in _RAW_IP:
            if n < 1:
                return "Truncated frame"
            v = buf[off] >> 4
            et = 0x0800 if v == 4 else 0x86DD if v == 6 else 0
            p = off
        elif lt == 0 or lt == 108:
            if n < 5:
                return "Truncated frame"
            v = buf[off + 4] >> 4
            et = 0x0800 if v == 4 else 0x86DD if v == 6 else 0
            p = off + 4
        elif lt == 127 or lt == 105:
            w = off
            if lt == 127:
                if n < 4:
                    return "Truncated frame"
                w = off + (buf[off + 2] | (buf[off + 3] << 8))
            got = self.wlan(buf, w, end)
            if type(got) is str:
                return got
            et, p = got
        else:
            got = self.rare_link(buf, off, end, lt)
            if type(got) is str:
                return got
            et, p = got

        vlan = inner = tid = 0
        tun = osrc = odst = fk = kind = None
        bad = later = False
        depth = 0
        while True:
            while et != 0x0800 and et != 0x86DD:
                if et in _VLAN:
                    if end - p < 4:
                        return "Truncated frame"
                    tag = ((buf[p] << 8) | buf[p + 1]) & 0x0FFF
                    if not vlan:
                        vlan = tag
                    elif not inner:
                        inner = tag
                    et = (buf[p + 2] << 8) | buf[p + 3]
                    p += 4
                elif et == 0x8864:
                    if end - p < 8:
                        return "Truncated frame"
                    ppp = (buf[p + 6] << 8) | buf[p + 7]
                    p += 8
                    if ppp == 0x0021:
                        et = 0x0800
                    elif ppp == 0x0057:
                        et = 0x86DD
                    else:
                        return "PPP control"
                    if tun is None:
                        tun = ["pppoe"]
                    elif len(tun) < TUNNEL_DEPTH:
                        tun = tun + ["pppoe"]
                elif et == 0x8847 or et == 0x8848:
                    while True:
                        if end - p < 4:
                            return "Truncated frame"
                        bottom = buf[p + 2] & 1
                        p += 4
                        if bottom:
                            break
                    v = (buf[p] >> 4) if p < end else 0
                    if v == 4:
                        et = 0x0800
                    elif v == 6:
                        et = 0x86DD
                    else:
                        return "MPLS"
                    if tun is None:
                        tun = ["mpls"]
                    elif len(tun) < TUNNEL_DEPTH:
                        tun = tun + ["mpls"]
                elif et == 0x88E7:
                    if end - p < 18:
                        return "Truncated frame"
                    et = (buf[p + 16] << 8) | buf[p + 17]
                    p += 18
                    if tun is None:
                        tun = ["pbb"]
                    elif len(tun) < TUNNEL_DEPTH:
                        tun = tun + ["pbb"]
                else:
                    label = ETHERTYPES.get(et)
                    if label is None:
                        label = "LLC" if et < 0x0600 else "EtherType 0x%04x" % et
                    return label

            if et == 0x0800:
                if end - p < 20:
                    return "IPv4 truncated"
                ihl = (buf[p] & 15) << 2
                if buf[p] >> 4 != 4 or ihl < 20:
                    return "IPv4 malformed"
                proto = buf[p + 9]
                tot = (buf[p + 2] << 8) | buf[p + 3]
                if tot >= ihl and p + tot <= end:
                    pend = p + tot
                else:
                    pend = end
                    if tot >= ihl:
                        self.beyond = p + tot - end
                    if tot and (tot < ihl or not snap):
                        bad = True
                mf = buf[p + 6] & 0x20
                first = not (((buf[p + 6] & 0x1F) << 8) | buf[p + 7])
                if (mf or not first) and fk is None:
                    fk = b"\x04" + buf[p + 12:p + 20] + buf[p + 9:p + 10] + buf[p + 4:p + 6]
                    later = not first
                l4 = p + ihl
                src = buf[p + 12:p + 16] + _Z12
                dst = buf[p + 16:p + 20] + _Z12
                if ihl > 20:
                    dst = _route_end(buf, p + 20, min(l4, end), dst)
                fam = 4
                if proto == 51 and first and end - l4 >= 12:
                    proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 2) << 2)
            else:
                if end - p < 40:
                    return "IPv6 truncated"
                if buf[p] >> 4 != 6:
                    return "IPv6 malformed"
                proto = buf[p + 6]
                plen = (buf[p + 4] << 8) | buf[p + 5]
                if plen and p + 40 + plen <= end:
                    pend = p + 40 + plen
                else:
                    pend = end
                    if plen:
                        self.beyond = p + 40 + plen - end
                    if plen and not snap:
                        bad = True
                src = buf[p + 8:p + 24]
                dst = buf[p + 24:p + 40]
                l4 = p + 40
                first = True
                mf = 0
                for _ in range(12):
                    if proto in (0, 43, 60, 135, 139, 140):
                        if end - l4 < 8:
                            break
                        proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 1) << 3)
                    elif proto == 44:
                        if end - l4 < 8:
                            break
                        fo = (buf[l4 + 2] << 8) | buf[l4 + 3]
                        if fo >> 3:
                            first = False
                        if fo & 1:
                            mf = 1
                        if (fo >> 3 or fo & 1) and fk is None:
                            fk = b"\x06" + src + dst + buf[l4:l4 + 1] + buf[l4 + 4:l4 + 8]
                            later = fo >> 3 != 0
                        proto, l4 = buf[l4], l4 + 8
                    elif proto == 51:
                        if end - l4 < 8:
                            break
                        proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 2) << 2)
                    else:
                        break
                fam = 6
            if l4 > pend:
                pend = end

            if proto == 6 or not first:
                break
            if proto == 17:
                if end - l4 < 8:
                    break
                ul = (buf[l4 + 4] << 8) | buf[l4 + 5]
                if ul and (ul < 8 or (l4 + ul > pend and not snap and not mf)):
                    bad = True
                dp = (buf[l4 + 2] << 8) | buf[l4 + 3]
                k = _UDP_TUN.get(dp)
                to = True
                if k is None:
                    k = _UDP_TUN.get((buf[l4] << 8) | buf[l4 + 1])
                    to = False
                    if k is None:
                        break
                if depth >= TUNNEL_DEPTH:
                    break
                got = self.udp_tunnel(k, to, buf, l4 + 8, end)
            elif proto in _IP_TUN:
                if depth >= TUNNEL_DEPTH:
                    break
                got = self.ip_tunnel(proto, fam, buf, l4, end)
            else:
                break
            if got is None:
                break
            if mf:
                snap = True
            et2, p2, text = got
            if et2 == 0x0800:
                if end - p2 < 20 or buf[p2] >> 4 != 4 or buf[p2] & 15 < 5:
                    break
                tot = (buf[p2 + 2] << 8) | buf[p2 + 3]
                if tot and not snap and (tot < 20 or tot > end - p2):
                    break
            elif et2 == 0x86DD:
                if end - p2 < 40 or buf[p2] >> 4 != 6:
                    break
                if not snap and ((buf[p2 + 4] << 8) | buf[p2 + 5]) > end - p2 - 40:
                    break
            if osrc is None:
                osrc = bytes((fam,)) + src
                odst = bytes((fam,)) + dst
            if text:
                tun = [text] if tun is None else tun + [text]
                layer, _, num = text.partition(" ")
                if num and (layer == "vxlan" or layer == "geneve" or layer == "gre"):
                    tid = min(int(num) + 1, 0xFFFFFFFF)
                    kind = layer
            et = et2
            p = p2
            depth += 1

        if vlan or bad or tun is not None or osrc is not None or fk is not None:
            self.x = (vlan, tun, osrc, odst, bad, tid, fk, later, kind,
                      _SCOPE(tid, vlan, inner) if tid or vlan else b"")
        if first and proto in PORT_PROTOCOLS and end - l4 >= 4:
            sport = buf[l4:l4 + 2]
            dport = buf[l4 + 2:l4 + 4]
        else:
            sport = dport = _Z2
        return proto, fam, src, dst, sport, dport, l4, pend, proto == 6 and first and end - l4 >= 14

    def rare_link(self, buf, off, end, lt):
        """The less common link types -> (ethertype, offset of what it names), or a label."""
        n = end - off
        at = _PPP_AT.get(lt)
        if at is not None:
            got = self._ppp(buf, off + at, end, None)
            return "PPP control" if got is None else got[:2]
        at = _TYPE_AT.get(lt)
        if at is not None:
            if n < 4:
                return "Truncated frame"
            return (buf[off + at] << 8) | buf[off + at + 1], off + 4
        if lt == 10:
            if n < 21:
                return "Truncated frame"
            if buf[off + 13] != 0xAA or buf[off + 14] != 0xAA or buf[off + 15] != 0x03:
                return "LLC"
            return (buf[off + 19] << 8) | buf[off + 20], off + 21
        if lt == 240:
            return "Truncated frame" if n < 18 else ((buf[off + 16] << 8) | buf[off + 17], off + 18)
        skip = _IP_BEHIND.get(lt)
        if lt == 117:
            skip = (buf[off] + 3) & ~3 if n else 0
        elif lt == 239:
            skip = self._nflog(buf, off, end)
        elif lt == 258:
            return self._pktap(buf, off, end)
        if skip is None:
            return _UNREAD + str(lt)
        return self._ip_at(buf, off + skip, end)

    @staticmethod
    def _ip_at(buf, q, end):
        if q >= end:
            return "Truncated frame"
        v = buf[q] >> 4
        return 0x0800 if v == 4 else 0x86DD if v == 6 else 0, q

    @staticmethod
    def _nflog(buf, off, end):
        """How far into an NFLOG record its packet begins; the length of the record without one."""
        q = off + 4
        for _ in range(NFLOG_FIELDS):
            if end - q < 4:
                break
            size = buf[q] | (buf[q + 1] << 8)
            if size < 4:
                break
            if buf[q + 2] | (buf[q + 3] << 8) == 9:
                return q + 4 - off
            q += (size + 3) & ~3
        return end - off

    def _pktap(self, buf, off, end):
        """Apple's PKTAP: its own header, then a frame of the link type it names."""
        if end - off < 12:
            return "Truncated frame"
        q = off + int.from_bytes(buf[off:off + 4], "little")
        inner = int.from_bytes(buf[off + 8:off + 12], "little")
        if inner == 1:
            return "Truncated frame" if end - q < 14 else ((buf[q + 12] << 8) | buf[q + 13], q + 14)
        if inner == 0:
            return self._ip_at(buf, q + 4, end)
        if inner == 12:
            return self._ip_at(buf, q, end)
        return _UNREAD + "258"

    @staticmethod
    def wlan(buf, w, end):
        """802.11 frame at w -> (ethertype, payload offset) or a label."""
        if end - w < 24:
            return "802.11 control"
        fc0 = buf[w]
        fc1 = buf[w + 1]
        if (fc0 >> 2) & 3 != 2:
            return "802.11 management"
        sub = fc0 >> 4
        if sub & 4:
            return "802.11 null data"
        if fc1 & 0x40:
            return "802.11 encrypted"
        hl = 24
        if fc1 & 3 == 3:
            hl += 6
        if sub & 8:
            hl += 2
            if fc1 & 0x80:
                hl += 4
        q = w + hl
        if end - q < 8 or buf[q:q + 3] != b"\xaa\xaa\x03":
            return "802.11 data"
        return (buf[q + 6] << 8) | buf[q + 7], q + 8

    @staticmethod
    def _eth(buf, q, end, text):
        if end - q < 14:
            return None
        return (buf[q + 12] << 8) | buf[q + 13], q + 14, text

    @staticmethod
    def _ppp(buf, q, end, text):
        if end - q >= 2 and buf[q] == 0xFF and buf[q + 1] == 0x03:
            q += 2
        if end - q < 1:
            return None
        pp = buf[q]
        if pp & 1:
            q += 1
        else:
            if end - q < 2:
                return None
            pp = (pp << 8) | buf[q + 1]
            q += 2
        if pp == 0x21:
            return 0x0800, q, text
        if pp == 0x57:
            return 0x86DD, q, text
        return None

    def ip_tunnel(self, proto, fam, buf, l4, end):
        """IP protocol that carries frames -> (ethertype, offset, name) or None."""
        if proto == 4:
            return 0x0800, l4, "ipip" if fam == 4 else "4in6"
        if proto == 41:
            return 0x86DD, l4, "6in4" if fam == 4 else "6in6"
        if proto == 97:
            if end - l4 < 2 or buf[l4] >> 4 != 3:
                return None
            return self._eth(buf, l4 + 2, end, "etherip")
        if proto == 137:
            return (0x8847, l4, "") if end - l4 >= 4 else None
        if end - l4 < 4:
            return None
        g0 = buf[l4]
        g1 = buf[l4 + 1]
        gp = (buf[l4 + 2] << 8) | buf[l4 + 3]
        if g1 & 7 == 0:
            if g0 & 0x40:
                return None
            q = l4 + 4
            if g0 & 0x80:
                q += 4
            text = "gre"
            if g0 & 0x20:
                if end - q < 4:
                    return None
                text = "gre %d" % ((buf[q] << 24) | (buf[q + 1] << 16) | (buf[q + 2] << 8) | buf[q + 3])
                q += 4
            if g0 & 0x10:
                q += 4
            if gp == 0x0800 or gp == 0x86DD or gp == 0x8847 or gp == 0x8848:
                return gp, q, text
            if gp == 0x6558:
                return self._eth(buf, q, end, text)
            if gp == 0x88BE:
                text = "erspan"
                if g0 & 0x10:
                    if end - q < 8:
                        return None
                    text = "erspan %d" % (((buf[q + 2] << 8) | buf[q + 3]) & 0x3FF)
                    q += 8
                return self._eth(buf, q, end, text)
            if gp == 0x22EB:
                if end - q < 12:
                    return None
                text = "erspan %d" % (((buf[q + 2] << 8) | buf[q + 3]) & 0x3FF)
                return self._eth(buf, q + (20 if buf[q + 11] & 1 else 12), end, text)
            if gp == 0x880B:
                return self._ppp(buf, q, end, text)
            return None
        if g1 & 7 == 1 and gp == 0x880B and g0 & 0x20 and g0 & 0x10:
            return self._ppp(buf, l4 + (16 if g1 & 0x80 else 12), end, "pptp")
        return None

    def udp_tunnel(self, k, to, buf, u, end):
        """UDP payload at u on a tunnel port (``to``: it is the destination port) -> like ip_tunnel."""
        m = end - u
        if k <= 3:
            if not to or m < 8:
                return None
            vni = (buf[u + 4] << 16) | (buf[u + 5] << 8) | buf[u + 6]
            if k == 1:
                return self._eth(buf, u + 8, end, "vxlan %d" % vni) if buf[u] & 0x08 else None
            if k == 2:
                if not buf[u] & 0x08:
                    return None
                nxt = buf[u + 3]
                if nxt == 1:
                    return 0x0800, u + 8, "vxlan %d" % vni
                if nxt == 2:
                    return 0x86DD, u + 8, "vxlan %d" % vni
                return self._eth(buf, u + 8, end, "vxlan %d" % vni) if nxt == 3 else None
            if buf[u] >> 6:
                return None
            q = u + 8 + ((buf[u] & 0x3F) << 2)
            gp = (buf[u + 2] << 8) | buf[u + 3]
            if gp == 0x6558:
                return self._eth(buf, q, end, "geneve %d" % vni)
            return (gp, q, "geneve %d" % vni) if gp == 0x0800 or gp == 0x86DD else None
        if k == 4:
            if m < 8:
                return None
            f = buf[u]
            if f >> 5 != 1 or not f & 0x10 or buf[u + 1] != 0xFF:
                return None
            q = u + 8
            if f & 7:
                q += 4
                if f & 4:
                    if q > end:
                        return None
                    nxt = buf[q - 1]
                    while nxt:
                        if end - q < 4:
                            return None
                        ln = buf[q] << 2
                        if not ln or q + ln > end:
                            return None
                        nxt = buf[q + ln - 1]
                        q += ln
            if q >= end:
                return None
            v = buf[q] >> 4
            if v != 4 and v != 6:
                return None
            teid = (buf[u + 4] << 24) | (buf[u + 5] << 16) | (buf[u + 6] << 8) | buf[u + 7]
            return 0x0800 if v == 4 else 0x86DD, q, "gtp %08x" % teid
        if k == 5:
            q = u
            for _ in range(2):
                if end - q < 4 or buf[q]:
                    break
                if buf[q + 1] == 1:
                    q += 13 + buf[q + 2] + buf[q + 3]
                elif buf[q + 1] == 0:
                    q += 8
                else:
                    break
            return 0x86DD, q, "teredo"
        if k == 6:
            if m < 6:
                return None
            f = (buf[u] << 8) | buf[u + 1]
            if f & 0x8000 or f & 0x000F != 2:
                return None
            q = u + 2
            if f & 0x4000:
                q += 2
            if end - q < 4:
                return None
            text = "l2tp %d.%d" % ((buf[q] << 8) | buf[q + 1], (buf[q + 2] << 8) | buf[q + 3])
            q += 4
            if f & 0x0800:
                q += 4
            if f & 0x0200:
                if end - q < 2:
                    return None
                q += 2 + ((buf[q] << 8) | buf[q + 1])
            return self._ppp(buf, q, end, text)
        if k == 7:
            return (0x8847, u, "") if to and m >= 4 else None
        if m < 8 or buf[u] or buf[u + 3] & 0x80:
            return None
        q = u + ((buf[u + 1] >> 3) << 2)
        if buf[u + 2] & 1:
            if (buf[u + 2] >> 1) & 0x1F != 1:
                return None
            got = self.wlan(buf, q, end)
            return None if type(got) is str else (got[0], got[1], "capwap")
        return self._eth(buf, q, end, "capwap")


    def late_start(self, r, d, isn):
        """The first SYN of a direction: what was read from bytes that are not its first is read again."""
        if r[W0 + d] and r[ISN0 + d] != isn:
            r[W0 + d] = 0
            self.streams.pop((r[FID] << 1) | d, None)

    @staticmethod
    def syn_seen(r):
        """A stream that was taken to begin before the capture has its SYN after all."""
        for e in (W0, W1):
            if LOOKING <= r[e] < DNS_NEXT:
                r[e] = 2

    def segment(self, r, d, buf, pay, pend, seq, sport, dport):
        """A TCP payload: one that lies behind the bytes its direction is read from next waits for them."""
        w = r[W0 + d]
        if w != 0 and w != 3:
            self.take(r, d, buf, pay, pend, seq, sport, dport)
            return
        if w == 3:
            awaited = self.ssh[r[FID]][9 + d]
        elif r[SYN] & (5 << d):
            awaited = r[ISN0 + d] + 1
        else:
            r[ISN0 + d] = (seq - 1) & _SEQ
            awaited = seq
        sk = (r[FID] << 1) | d
        if 0 < (seq - awaited) & _SEQ < _SEQ_HALF:
            self.hold(sk, (seq, bytes(buf[pay:pend]), sport, dport))
            return
        self.take(r, d, buf, pay, pend, seq, sport, dport)
        self.release(sk, self.segment)

    def take(self, r, d, buf, pay, pend, seq, sport, dport):
        """A TCP payload whose turn it is."""
        opened = r[W0 + d] == 2
        if not opened:
            self.payload(r, d, buf, pay, pend, seq, sport, dport)
        elif r[APP] == 2 and not r[MARK] & LOGIN:
            self.later_request(r, d, buf, pay, min(pend, pay + LOGIN_HEAD))
        if r[APP] in _TELL:
            self.tell(r, d, bytes(buf[pay:min(pend, pay + TOLD_HEAD)]), sport)
        if r[LOG] and r[APP] != 2:
            self.login(r, buf, pay, pend)
        if r[LATER]:
            self.later_hello(r, d, buf, pay, pend, seq)
        app = r[APP]
        if app == 2:
            if r[WEB] & (HEAD_OPEN | KIND) or 65 <= buf[pay] <= 90:
                self.web(r, d, buf, pay, pend, opened)
        elif 5 <= app <= 8:
            tried, refused = detect.mail_login(app, buf[pay:min(pend, pay + 512)], bool(r[WEB] & TRIED))
            r[WEB] = r[WEB] | TRIED if tried else r[WEB] & ~TRIED
            if refused:
                r[FACT] |= detect.DENIED
        elif app == detect.SMB or app == detect.NETBIOS:
            if buf[pay] == 0 and buf[pay + 5:min(pend, pay + 8)] == b"SMB":
                r[FACT] |= detect.smb_facts(bytes(buf[pay:pend]))
        elif app == detect.KERBEROS:
            self.ticket(r, d, bytes(buf[pay:pend]), seq)
        if r[APP] == 3:
            s = self.ssh.get(r[FID])
            if s is not None and s[6] == 0:
                h = s[d]
                h[pend - pay] = h.get(pend - pay, 0) + 1
                s[2 + d] += 1
                if s[2] + s[3] >= SSH_WINDOW:
                    s[6] = 1

    def web(self, r, d, buf, pay, pend, opened):
        """A payload of an HTTP stream: an answer, the body it announced, a request or the rest of its head."""
        state = r[WEB]
        if pend - pay >= 12 and buf[pay:pay + 7] == b"HTTP/1.":
            self.answer(r, d, bytes(buf[pay:pend]))
        elif state & KIND and (state & BODY_FROM_1 != 0) == (d == 1):
            self.body(r, d, bytes(buf[pay:pend]), (state & KIND) >> KIND_SHIFT, state & ENCODED, state & CHUNKED)
        elif opened and (state & HEAD_OPEN or buf[pay:min(pend, pay + 8)].startswith(_HTTP)):
            head = bytes(buf[pay:min(pend, pay + HTTP_CAP)])
            if head.startswith(_HTTP):
                state &= ~(TRIED | HEAD_OPEN | BODY)
            i = _head_end(head)
            if detect.credentials((head if i < 0 else head[:i]).lower()):
                state |= TRIED
            r[WEB] = state | HEAD_OPEN if i < 0 else state & ~HEAD_OPEN

    def answer(self, r, d, data):
        """The head of an HTTP answer: a login refused, and what its body has to be."""
        r[WEB] &= ~(BODY | HEAD_OPEN)
        status = data[9:12]
        if not b"200" <= status <= b"599":
            return
        i = _head_end(data[:HTTP_CAP])
        low = data[:i if i >= 0 else HTTP_CAP].lower()
        if (status == b"401" or status == b"407") and r[WEB] & TRIED and not detect.login_goes_on(low):
            r[FACT] |= detect.DENIED
        r[WEB] &= ~TRIED
        if i < 0 or status == b"204" or status == b"304":
            return
        i = data.find(b"\n", data.find(b"\n", i) + 1) + 1
        kind, encoded, chunked = detect.body_kind(low)
        self.body(r, d, data[i:], kind, encoded, chunked)

    @staticmethod
    def body(r, d, data, kind, encoded, chunked):
        """The start of an HTTP body, awaited in the next payload while nothing of it is here."""
        r[WEB] &= ~BODY
        if chunked and data:
            data = detect.after_chunk_size(data)
            chunked = False
        if data:
            r[FACT] |= detect.body_facts(data, kind, bool(encoded))
        else:
            r[WEB] |= kind << KIND_SHIFT | (CHUNKED if chunked else 0) | (ENCODED if encoded else 0) \
                | (BODY_FROM_1 if d else 0)

    def ticket(self, r, d, data, seq):
        """Kerberos over TCP: a message after its length, a cut request is kept until the rest comes."""
        sk = (r[FID] << 1) | d
        kept = self.tickets.pop(sk, None)
        nxt = (seq + len(data)) & _SEQ
        if kept is not None:
            ahead = (seq - kept[0]) & _SEQ
            if ahead >= _SEQ_HALF:
                self.tickets[sk] = kept
                return
            if ahead == 0:
                data = kept[1] + data
        if len(data) < 6 or (data[4] != 0x6C and data[4] != 0x7E):
            return
        size = 4 + int.from_bytes(data[:4], "big")
        if size <= len(data):
            self.kerberos(r, data[4:size])
        elif size <= STREAM_CAP:
            if len(self.tickets) >= MAX_TICKETS:
                self.tickets.clear()
            self.tickets[sk] = (nxt, data)

    def kerberos(self, r, message):
        got, service = detect.kerberos_facts(message)
        r[FACT] |= got
        if service and not r[NAME]:
            r[NAME] = self.sid(fp.printable(service))

    def certificate(self, r, der):
        """The leaf certificate a server sent in the clear, against the name asked for and the time."""
        der = bytes(der)
        cert = self.certs.get(der)
        if cert is None:
            cert = detect.certificate(der)
            if cert is None:
                return
            if len(self.certs) < 4096 and len(der) <= 16384:
                self.certs[der] = cert
        host = self.string_list[r[NAME]].encode("ascii", "replace") if r[WEB] & NAMED else b""
        r[FACT] |= detect.certificate_facts(cert, host, self.prev_ts)

    def hold(self, sk, segment):
        held = self.ahead.get(sk)
        if held is None:
            if len(self.ahead) >= MAX_AHEAD:
                self.release_all()
            held = self.ahead[sk] = []
        held.append(segment)
        if len(held) > AHEAD_SEGMENTS or sum(len(waiting[1]) for waiting in held) > AHEAD_BYTES:
            self.release(sk, self.take)

    def release(self, sk, read):
        """The segments that waited go on in the order of the stream: to wait again, or to be read as they are."""
        held = self.ahead.pop(sk, None)
        if not held:
            return
        r = self.recs[sk >> 1]
        start = r[ISN0 + (sk & 1)] + 1
        held.sort(key=lambda waiting: (waiting[0] - start) & _SEQ)
        for seq, data, sport, dport in held:
            read(r, sk & 1, data, 0, len(data), seq, sport, dport)

    def release_all(self):
        for sk in sorted(self.ahead):
            self.release(sk, self.take)

    def payload(self, r, d, buf, pay, pend, seq, sport, dport):
        n = pend - pay
        sk = (r[FID] << 1) | d
        w = r[W0 + d]
        nxt = (seq + n) & 0xFFFFFFFF
        if w == 0:
            kind = _opening(buf, pay, pend)
            if kind == NEITHER:
                self.plain(r, d, buf, pay, pend, nxt, sport, dport)
                return
            st = self.keep(sk, nxt, bytearray(buf[pay:pend]), kind)
            r[W0 + d] = 1
        elif w == 3:
            if n >= 4 and buf[pay:pay + 4] == b"SSH-":
                return
            r[W0 + d] = 2
            data = bytearray(buf[pay:pend])
            if not self.kexinit(self.ssh[r[FID]], d, data, False) and n <= STREAM_CAP:
                self.keep(sk, nxt, data, 4)
                r[W0 + d] = 1
            return
        elif w == DNS_NEXT:
            self.dns_tcp(r, d, buf, pay, pend, nxt)
            return
        elif w == COTP_NEXT:
            r[W0 + d] = 2
            if not r[APP]:
                self.named(r, d, buf, pay, pend, nxt, sport, dport)
            return
        elif w >= LOOKING:
            if not 65 <= buf[pay] <= 90 or _http_opening(buf, pay, pend) != HTTP_HEAD:
                r[W0 + d] = w + 1 if w + 1 < LOOKING + MIDSTREAM_LOOKS else 2
                return
            st = self.keep(sk, nxt, bytearray(buf[pay:pend]), HTTP_HEAD)
            r[W0 + d] = 1
        else:
            st = self.streams.get(sk)
            if st is None:
                r[W0 + d] = 2
                return
            diff = (seq - st[0]) & 0xFFFFFFFF
            if diff >= 0x80000000:
                return
            if diff:
                if len(st[3]) >= HELD_SEGMENTS or diff + n + len(st[1]) > STREAM_CAP:
                    del self.streams[sk]
                    r[W0 + d] = 2
                else:
                    st[3].append((seq, bytes(buf[pay:pend])))
                return
            st[1] += buf[pay:pend]
            st[0] = nxt
            _join_held(st)
            if st[2] == DNS_CUT:
                self.dns_grown(r, d, sk, st)
                return
            if st[2] == UNDECIDED:
                st[2] = _opening(st[1], 0, len(st[1]))
                if st[2] == NEITHER:
                    del self.streams[sk]
                    self.plain(r, d, st[1], 0, len(st[1]), st[0], sport, dport)
                    return
        if st[2] == UNDECIDED:
            return
        if st[2] == TLS_LATER:
            done = self.tls(r, st[1], r[APP])
        elif st[2] >= 3:
            done = self.kexinit(self.ssh[r[FID]], d, st[1], st[2] == 3)
        elif st[2] == TLS_HELLO:
            if r[APP] == 0:
                r[APP] = 1
            done = self.tls(r, st[1])
        else:
            done = self.http(r, d, st[1])
        if done or len(st[1]) > STREAM_CAP:
            del self.streams[sk]
            r[W0 + d] = 2

    def keep(self, sk, nxt, data, kind):
        """Remember the bytes of one direction until what they begin is read."""
        if len(self.streams) >= MAX_STREAMS:
            self.streams.clear()
        st = self.streams[sk] = [nxt, data, kind, []]
        return st

    def plain(self, r, d, buf, pay, pend, nxt, sport, dport):
        """The first bytes of a direction that open neither a TLS hello nor an HTTP request."""
        r[W0 + d] = 2
        self.named(r, d, buf, pay, pend, nxt, sport, dport)
        if r[W0 + d] == 2 and r[SYN] & 3 == 0 and (r[APP] == 0 or r[APP] == 2):
            r[W0 + d] = LOOKING

    def named(self, r, d, buf, pay, pend, nxt, sport, dport):
        n = pend - pay
        c = buf[pay]
        if n >= 4 and buf[pay:pay + 4] == b"SSH-":
            r[APP] = 3
            s = self.ssh.get(r[FID])
            if s is None:
                s = self.ssh[r[FID]] = [{}, {}, 0, 0, r[ACK0], r[ACK1], 0, None, None, 0, 0]
            if buf.find(b"\n", pay, pend) == pend - 1:
                r[W0 + d] = 3
                s[9 + d] = nxt
                return
            data = bytearray(buf[pay:pend])
            if not self.kexinit(s, d, data) and n <= STREAM_CAP:
                self.keep((r[FID] << 1) | d, nxt, data, 3)
                r[W0 + d] = 1
            return
        sp = (sport[0] << 8) | sport[1]
        dp = (dport[0] << 8) | dport[1]
        if (sp == 53 or dp == 53 or r[APP] == detect.DNS) and n >= 14 and 12 <= ((c << 8) | buf[pay + 1]) <= n - 2:
            self.dns_tcp(r, d, buf, pay, pend, nxt)
            if r[APP]:
                return
        a = detect.tcp(bytes(buf[pay:min(pend, pay + detect.HEAD)]), n, sp, dp)
        if a == detect.DNS:
            if not r[APP] or r[APP] == detect.DNS:
                self.dns_tcp(r, d, buf, pay, pend, nxt)
        elif a:
            if a & detect.LOGIN:
                r[MARK] |= LOGIN
            if a & detect.SSL2 and not r[APP]:
                r[TLSV] = 2
            a &= 0xFF
            if not r[APP] or ((a == 5 or a == 6) and (r[APP] == 5 or r[APP] == 6)):
                if not r[APP] and a in detect.HANDS_OVER:
                    r[LATER] = LATER_PACKETS
                r[APP] = a
                if 5 <= a <= 8:
                    r[LOG] = LOGIN_WINDOW
                elif a == detect.TELNET:
                    r[LOG] = TELNET_WINDOW
        elif not r[APP] and detect.cotp_opens(bytes(buf[pay:min(pend, pay + 8)]), n):
            r[W0 + d] = COTP_NEXT

    def later_hello(self, r, d, buf, pay, pend, seq):
        """A payload packet after an opening that may hand over to TLS: a hello that starts it is read."""
        r[LATER] -= 1
        if r[W0 + d] != 2:
            return
        kind = _hello_at(buf, pay, pend)
        if not kind or r[JA3S if kind == 2 else JA3]:
            return
        data = bytearray(buf[pay:pend])
        if not self.tls(r, data, r[APP]) and pend - pay <= STREAM_CAP:
            self.keep((r[FID] << 1) | d, (seq + pend - pay) & 0xFFFFFFFF, data, TLS_LATER)
            r[W0 + d] = 1

    def tls(self, r, data, app=1):
        """Feed the bytes seen so far; True when nothing more is wanted.  ``app`` names a stream with a hello."""
        n = len(data)
        p = 0
        hs = bytearray()
        more = True
        skipped = 0
        while n - p >= 5:
            kind = data[p]
            rl = (data[p + 3] << 8) | data[p + 4]
            if data[p + 1] != 3 or rl > 16640:
                more = False
                break
            if kind != 22:
                if hs or skipped == PRELUDE_RECORDS or not _prelude(kind, rl):
                    more = False
                    break
                if n - p - 5 < rl:
                    break
                skipped += 1
            elif n - p - 5 < rl:
                hs += data[p + 5:n]
                break
            else:
                hs += data[p + 5:p + 5 + rl]
            p += 5 + rl
        q = 0
        m = len(hs)
        if m and hs[0] != 1 and hs[0] != 2:
            return True
        while q + 4 <= m:
            t = hs[q]
            ln = (hs[q + 1] << 16) | (hs[q + 2] << 8) | hs[q + 3]
            if q + 4 + ln > m:
                break
            body = hs[q + 4:q + 4 + ln]
            q += 4 + ln
            if t == 1:
                h = fp.client_hello(body)
                if h is not None:
                    r[JA3] = self.sid(h["ja3"])
                    r[JA4] = self.sid(h["ja4"])
                    r[WEB] &= ~NAMED
                    if h["sni"]:
                        r[NAME] = self.sid(h["sni"])
                        r[WEB] |= NAMED
                    r[APP] = app
                return True
            if t == 2:
                h = fp.server_hello(body)
                if h is None:
                    return True
                r[JA3S] = self.sid(h["ja3s"])
                r[JA4S] = self.sid(h["ja4s"])
                r[TLSV] = h["version"]
                r[APP] = app
                if h["version"] == 0x0304:
                    return True
            elif t == 11:
                if ln >= 6:
                    cl = (body[3] << 16) | (body[4] << 8) | body[5]
                    if cl and 6 + cl <= ln:
                        x = fp.ja4x(body[6:6 + cl])
                        if x:
                            r[JA4X] = self.sid(x)
                        if fp.self_issued(body[6:6 + cl]):
                            r[MARK] |= SELFSIGNED
                        self.certificate(r, body[6:6 + cl])
                return True
            elif t == 14:
                return True
        return not more

    def http(self, r, d, data):
        i = _head_end(data)
        if i < 0:
            return len(data) > HTTP_CAP
        e = data.find(b"\n")
        if e and data[e - 1] == 13:
            e -= 1
        rtsp = data.endswith(b" RTSP/1.0", 0, e)
        if rtsp or data.endswith(b" SIP/2.0", 0, e):
            if r[APP] == 0:
                r[APP] = detect.RTSP if rtsp else detect.SIP
            return True
        h = fp.http_request(data[:i])
        if h is not None:
            r[JA4H] = self.sid(h["ja4h"])
            if h["host"] and not r[NAME]:
                r[NAME] = self.sid(h["host"])
            if r[APP] == 0:
                r[APP] = 2
            if r[APP] == 2 and data.startswith(b"CONNECT "):
                r[LATER] = LATER_PACKETS
            self.request_login(r, d, data, i)
            if r[APP] == 2:
                tried = detect.credentials(bytes(data[:i]).lower())
                r[WEB] = r[WEB] | TRIED if tried else r[WEB] & ~TRIED
        return True

    def request_login(self, r, d, data, i):
        found = _request_login(data, i)
        if found == HAS_LOGIN:
            r[MARK] |= LOGIN
        elif found == FORM_AWAITED and r[APP] == 2:
            r[LOG] = 1 + d

    def later_request(self, r, d, buf, pay, stop):
        """A payload of an HTTP stream after its first request: the form that was awaited, or another request."""
        if r[LOG]:
            if r[LOG] == 1 + d:
                r[LOG] = 0
                if _password_field(bytes(buf[pay:stop])):
                    r[MARK] |= LOGIN
        elif 65 <= buf[pay] <= 90 and _http_opening(buf, pay, stop) == HTTP_HEAD:
            data = buf[pay:stop]
            self.request_login(r, d, data, _head_end(data))

    @staticmethod
    def kexinit(s, d, data, banner=True):
        """SSH bytes of one direction so far, from the banner on or from after it; True when the key
        exchange was read or cannot be.

        HASSH is the MD5 of four of its name lists; which four depends on who sent it, known at the end.
        """
        p = 0
        if banner:
            p = data.find(b"\n") + 1
            if not p:
                return len(data) > 512
        for _ in range(4):
            if len(data) - p < 6:
                return False
            ln = int.from_bytes(data[p:p + 4], "big")
            if ln < 2 or ln > 35000:
                return True
            if len(data) - p < 4 + ln:
                return False
            kind = data[p + 5]
            stop = p + 4 + ln - data[p + 4]
            if kind == 20:
                q = p + 22
                lists = []
                for _ in range(8):
                    if q + 4 > stop:
                        return True
                    k = int.from_bytes(data[q:q + 4], "big")
                    q += 4
                    if q + k > stop:
                        return True
                    lists.append(bytes(data[q:q + k]))
                    q += k
                s[7 + d] = (hashlib.md5(b";".join((lists[0], lists[2], lists[4], lists[6]))).hexdigest(),
                            hashlib.md5(b";".join((lists[0], lists[3], lists[5], lists[7]))).hexdigest())
                return True
            if kind != 2 and kind != 3 and kind != 4:
                return True
            p += 4 + ln
        return True

    def login(self, r, buf, pay, pend):
        """A password sent in the clear by a mail or FTP client, or asked for by a Telnet server."""
        r[LOG] -= 1
        head = bytes(buf[pay:min(pend, pay + 64)]).upper()
        app = r[APP]
        if app == detect.TELNET:
            hit = b"PASSWORD:" in bytes(buf[max(pay, pend - 64):pend]).upper()
        elif app == 6 or app == 7:
            hit = head.startswith(b"PASS ")
        elif app == 5:
            hit = head.startswith(b"AUTH PLAIN") or head.startswith(b"AUTH LOGIN")
        elif app == 8:
            hit = b" LOGIN " in head or b" AUTHENTICATE PLAIN" in head or b" AUTHENTICATE LOGIN" in head
        else:
            r[LOG] = 0
            return
        if hit:
            r[MARK] |= LOGIN
            r[LOG] = 0

    def dns_messages(self, r, buf, p, end):
        """The whole DNS messages of a TCP stream from p on -> where a cut one begins, -1 if one is not DNS."""
        while end - p >= 2:
            stop = p + 2 + ((buf[p] << 8) | buf[p + 1])
            if stop > end:
                break
            if not self.dns(r, buf, p + 2, stop, 0):
                return -1
            p = stop
        return p

    def dns_tcp(self, r, d, buf, p, end, nxt):
        """DNS over TCP at the start of a message: read the whole ones, keep a cut one until the rest comes."""
        q = self.dns_messages(r, buf, p, end)
        if q < 0 or end - q > STREAM_CAP:
            r[W0 + d] = 2
        elif q == end:
            r[W0 + d] = DNS_NEXT
        else:
            self.keep((r[FID] << 1) | d, nxt, bytearray(buf[q:end]), DNS_CUT)
            r[W0 + d] = 1

    def dns_grown(self, r, d, sk, st):
        """A cut DNS message has grown: read what is whole now."""
        data = st[1]
        q = self.dns_messages(r, data, 0, len(data))
        if q < 0 or len(data) - q > STREAM_CAP:
            del self.streams[sk]
            r[W0 + d] = 2
        elif q == len(data) and not st[3]:
            del self.streams[sk]
            r[W0 + d] = DNS_NEXT
        else:
            del data[:q]

    def dns(self, r, buf, p, end, mode):
        """mode 0: DNS, 1: mDNS, 2: LLMNR -> whether it was read as one."""
        mdns = mode == 1
        if end - p < 12:
            return False
        flags = (buf[p + 2] << 8) | buf[p + 3]
        qd = (buf[p + 4] << 8) | buf[p + 5]
        an = (buf[p + 6] << 8) | buf[p + 7]
        op = flags & 0x7800
        if (op and (mode or (op != 0x2000 and op != 0x2800))) or qd > (64 if mdns else 16):
            return False
        if mdns:
            an += ((buf[p + 8] << 8) | buf[p + 9]) + ((buf[p + 10] << 8) | buf[p + 11])
        pos = p + 12
        qname = None
        for i in range(qd):
            raw, pos = _dns_name(buf, pos, p, end)
            if pos < 0 or pos + 4 > end:
                return False
            pos += 4
            if i == 0 and raw:
                qname = raw.lower()
        r[APP] = 4 if mode == 0 else detect.MDNS if mdns else detect.LLMNR
        text = fp.printable(qname) if qname else ""
        if text:
            if not r[NAME]:
                r[NAME] = self.sid(text)
            self.ask(r, text)
        if op:
            return True
        if not flags & 0x8000:
            if text and mode == 0:
                if text in self.queries:
                    self.queries[text] += 1
                elif len(self.queries) < MAX_DNS_NAMES:
                    self.queries[text] = 1
            return True
        if flags & 0x000F == 3 and text and mode == 0:
            if detect.failed_name(text):
                r[FACT] |= detect.NXDOMAIN
            if text in self.nx:
                self.nx[text] += 1
            elif len(self.nx) < MAX_DNS_NAMES:
                self.nx[text] = 1
            return True
        if an > 64:
            an = 64
        for _ in range(an):
            owner, pos = _dns_name(buf, pos, p, end)
            if pos < 0 or pos + 10 > end:
                return True
            rtype = (buf[pos] << 8) | buf[pos + 1]
            rdlen = (buf[pos + 8] << 8) | buf[pos + 9]
            pos += 10
            if pos + rdlen > end:
                return True
            if (rtype == 1 and rdlen == 4) or (rtype == 28 and rdlen == 16):
                label = owner if (mdns or not qname) else qname
                name = fp.hostname(label) if label else ""
                if name:
                    if rdlen == 4:
                        self.add_name(b"\x04" + buf[pos:pos + 4] + _Z12, name)
                    else:
                        self.add_name(b"\x06" + buf[pos:pos + 16], name)
            pos += rdlen
        return True

    def ask(self, r, name):
        """Note once that the stream asked for the name: ASKS_A_STREAM a stream are kept, MAX_ASKS in all told apart."""
        had = r[ASKED]
        if not had:
            count = 0
        elif had.__class__ is set:
            if name in had:
                return
            count = len(had)
        elif had == name:
            return
        else:
            count = 1
        if len(self.asks) + self.asks_cut >= MAX_ASKS or self.ask_bytes + len(name) > MAX_ASK_BYTES:
            self.asks_cut += 1
            return
        self.ask_bytes += len(name)
        if count == 0:
            r[ASKED] = name
        elif count == 1:
            r[ASKED] = {had, name}
        else:
            had.add(name)
        if count < ASKS_A_STREAM:
            self.asks.append((r[FID], name))
        else:
            self.asks_cut += 1

    def quic(self, r, d, buf, p, end):
        """A datagram of a QUIC flow: its Initial packets can be opened, and the hellos in them say who it is."""
        r[QN] -= 1
        q = self.quics.get(r[FID])
        if q is None:
            if len(self.quics) >= MAX_QUIC:
                self.quics.clear()
            q = self.quics[r[FID]] = quic.Hello()
        for who, body in q.datagram(d, bytes(buf[p:end])):
            if who == 0:
                h = fp.client_hello(body, True)
                if h is not None:
                    r[JA3] = self.sid(h["ja3"])
                    r[JA4] = self.sid(h["ja4"])
                    if h["sni"]:
                        r[NAME] = self.sid(h["sni"])
                    r[TLSV] = 0x0304
            else:
                h = fp.server_hello(body, True)
                if h is not None:
                    r[JA3S] = self.sid(h["ja3s"])
                    r[JA4S] = self.sid(h["ja4s"])
                    r[TLSV] = 0x0304
        if q.done:
            r[QN] = 0
        if not r[QN]:
            del self.quics[r[FID]]

    def nbns(self, r, buf, p, end):
        """NetBIOS name service: the name asked for becomes the flow's name."""
        if end - p < 12 + 38 or buf[p + 12] != 32:
            return
        op = (buf[p + 2] >> 3) & 15
        qd = (buf[p + 4] << 8) | buf[p + 5]
        if 1 <= op <= 4 or op > 9 or qd > 1 or not (qd or (buf[p + 6] << 8) | buf[p + 7]):
            return
        r[APP] = detect.NBNS
        if r[NAME] or not qd:
            return
        raw = bytearray()
        q = p + 13
        for i in range(15):
            hi = buf[q + 2 * i] - 0x41
            lo = buf[q + 2 * i + 1] - 0x41
            if not (0 <= hi <= 15 and 0 <= lo <= 15):
                return
            raw.append((hi << 4) | lo)
        text = fp.printable(raw.rstrip(b" \x00"))
        if text:
            r[NAME] = self.sid(text)

    def dhcp(self, r, buf, p, end):
        """The host name a DHCP client gives is a name for its address."""
        if end - p < 240 or buf[p + 236:p + 240] != b"\x63\x82\x53\x63":
            return
        r[APP] = detect.DHCP
        ip = buf[p + 12:p + 16]
        name = b""
        q = p + 240
        while q + 2 <= end:
            code = buf[q]
            if code == 255:
                break
            if code == 0:
                q += 1
                continue
            ln = buf[q + 1]
            q += 2
            if q + ln > end:
                break
            if code == 12:
                name = buf[q:q + ln]
            elif code == 50 and ln == 4:
                ip = buf[q:q + 4]
            q += ln
        if buf[p] == 1 and name and ip != b"\x00\x00\x00\x00":
            host = fp.hostname(name.rstrip(b"\x00"))
            if host:
                self.add_name(b"\x04" + ip + _Z12, host)

    def coarsen(self):
        old = self.timeline
        self.timeline = {}
        for k, v in old.items():
            k //= 10
            b = self.timeline.get(k)
            if b is None:
                self.timeline[k] = v
            else:
                b[0] += v[0]
                b[1] += v[1]
        self.tl_scale /= 10.0


    def read_pcap(self, f, head, tick, size):
        magic = head[:4]
        endian = "<" if magic in (_MAGICS[0], _MAGICS[2], _MAGICS[4]) else ">"
        nanos = magic in (_MAGICS[2], _MAGICS[3])
        hdr = 24 if magic in (_MAGICS[4], _MAGICS[5]) else 16
        snaplen, network = struct.unpack_from(endian + "II", head, 16)
        lt = _linktype(network)
        self.meta.update(format="pcap", snaplen=snaplen, endian=endian, nanos=nanos, hdr=hdr)
        self.linktypes.append(lt)
        unpack = struct.Struct(endian + "IIII").unpack_from
        scale = 1e-9 if nanos else 1e-6
        max_incl = max(snaplen if snaplen < (1 << 28) else 0, MAX_PACKET)
        frac_max = 1_000_000_000 if nanos else 1_000_000
        file_magic = unpack(head, 0)[0]
        version = 0x00040002 if endian == "<" else 0x00020004
        buf = head[24:] + f.read(CHUNK)
        base = 24
        pos = 0
        n = len(buf)
        before = None
        while True:
            limit = n - hdr
            bad = other = False
            while pos <= limit:
                sec, frac, incl, wlen = unpack(buf, pos)
                if sec == file_magic and frac == version:
                    if n - pos < 24:
                        break
                    if _linktype(unpack(buf, pos + 8)[3]) != lt:
                        other = True
                        break
                    self.appended += 1
                    pos += 24
                    continue
                start = pos + hdr
                end = start + incl
                odd = incl > wlen or incl > max_incl or frac >= frac_max or (
                    before is not None and not -NEAR_BEFORE <= sec - before <= NEAR_AFTER)
                if end > n:
                    bad = incl > max_incl or odd and base + end > size
                    break
                if wlen > MAX_WIRE or (not incl and not sec and not wlen):
                    bad = True
                    break
                if odd:
                    if end + hdr <= n:
                        sec2, _, incl2, wlen2 = unpack(buf, end)
                        if incl2 > max_incl or wlen2 > MAX_WIRE or not (incl2 or sec2 or wlen2):
                            bad = True
                            break
                    elif base + end + hdr <= size:
                        break
                before = sec
                self.packet(buf, start, end, wlen if wlen >= incl else incl, sec + frac * scale, lt, base + pos)
                pos = end
            if other:
                self.truncated = True
                self.warnings.append("a capture of another link type follows packet %d" % len(self.pkt_off))
                break
            if bad:
                before = None
                at = base + pos
                found = self.resync_pcap(f, at, size, endian, hdr, max_incl, nanos)
                if found < 0:
                    self.truncated = True
                    self.warnings.append("damaged after packet %d" % len(self.pkt_off))
                    break
                self.damaged += 1
                self.skipped += found - at
                f.seek(found)
                buf = f.read(CHUNK)
                base = found
                pos = 0
                n = len(buf)
                continue
            tick(base + pos)
            more = f.read(CHUNK)
            if not more:
                if n - pos >= hdr:
                    sec, frac, incl, wlen = unpack(buf, pos)
                    if wlen <= MAX_WIRE:
                        self.packet(buf, pos + hdr, n, wlen if wlen >= incl else incl, sec + frac * scale, lt,
                                    base + pos)
                if n - pos > 0:
                    self.truncated = True
                    self.warnings.append("cut off mid-packet")
                break
            buf = buf[pos:] + more
            base += pos
            pos = 0
            n = len(buf)

    def resync_pcap(self, f, at, size, endian, hdr, max_incl, nanos):
        """Offset of the first record after ``at`` that is followed by two more sane ones, or -1."""
        unpack = struct.Struct(endian + "IIII").unpack_from
        frac_max = 1_000_000_000 if nanos else 1_000_000
        cap = min(max_incl, RESYNC_RECORD)
        top = b"[\\x00-\\x%02x]" % (cap >> 24)
        frac = b"[\\x00-\\x3b]" if nanos else b"\\x00"
        if endian == "<":
            pat = b"(?s)(?=.{7}" + frac + b".{3}" + top + b".{3}" + top + b")(?!.{8}\\x00{4})"
        else:
            pat = b"(?s)(?=.{4}" + frac + b".{3}" + top + b".{3}" + top + b")(?!.{8}\\x00{4})"
        pat = re.compile(pat)
        slack = 3 * hdr + 2 * cap

        def sane(win, p, ref):
            sec, fr, incl, wlen = unpack(win, p)
            if not 0 < incl <= cap or not incl <= wlen <= cap or fr >= frac_max:
                return -1, 0
            if ref is not None and not ref - 3600 <= sec <= ref + 2592000:
                return -1, 0
            return p + hdr + incl, sec

        lo = at + 1
        stop = min(size, at + 1 + RESYNC_SPAN)
        while lo < stop:
            f.seek(lo)
            win = f.read(RESYNC_STEP + slack)
            m = len(win)
            limit = min(stop - lo, RESYNC_STEP, max(0, m - hdr + 1))
            for hit in pat.finditer(win):
                p = hit.start()
                if p >= limit:
                    break
                q, ref = sane(win, p, None)
                for _ in range(2):
                    if q < 0 or lo + q == size:
                        break
                    if q + hdr > m:
                        q = -1
                        break
                    q, ref = sane(win, q, ref)
                if q >= 0:
                    return lo + p
            lo += RESYNC_STEP
        return -1

    def read_pcapng(self, f, head, tick, size):
        self.meta["format"] = "pcapng"
        endian = "<"
        epb = struct.Struct("<IIIIIII").unpack_from
        cur = []
        pad = b"\x00" * 32
        buf = head + f.read(CHUNK)
        base = 0
        pos = 0
        avail = len(buf)
        need = 28
        final = False
        ts = None
        problem = False
        while True:
            while avail - pos >= need:
                btype, blen, iface, t_hi, t_lo, cap, wlen = epb(buf, pos)
                if btype == 0x0A0D0D0A:
                    bom = buf[pos + 8:pos + 12]
                    if bom == b"\x4d\x3c\x2b\x1a":
                        e = "<"
                    elif bom == b"\x1a\x2b\x3c\x4d":
                        e = ">"
                    else:
                        problem = True
                        break
                    blen = struct.unpack_from(e + "I", buf, pos + 4)[0]
                    if blen < 28 or blen & 3 or blen > MAX_BLOCK:
                        problem = True
                        break
                    if pos + blen > avail:
                        break
                    if buf[pos + blen - 4:pos + blen] != buf[pos + 4:pos + 8]:
                        problem = True
                        break
                    endian = e
                    epb = struct.Struct(endian + "IIIIIII").unpack_from
                    cur = []
                    self.sections.append([base + pos, endian])
                    for code, val in self.options(buf, pos + 24, pos + blen - 4, endian):
                        text = fp.printable(val.rstrip(b"\x00")).replace("?", " ").strip() if code in (2, 3, 4) else ""
                        if code == 1 and self.meta["comment"] is None:
                            self.meta["comment"] = _comment(val.rstrip(b"\x00")) or None
                        elif code == 2:
                            self.meta["hw"] = text
                        elif code == 3:
                            self.meta["os"] = text
                        elif code == 4:
                            self.meta["app"] = text
                    pos += blen
                    continue
                if blen < 12 or blen & 3 or blen > MAX_BLOCK:
                    problem = True
                    break
                if pos + blen > avail:
                    break
                if buf[pos + blen - 4:pos + blen] != buf[pos + 4:pos + 8]:
                    problem = True
                    break
                if btype == 6:
                    if blen >= 32 and iface >= len(cur):
                        self.undescribed += 1
                    elif blen >= 32:
                        if cap > blen - 32:
                            cap = blen - 32
                        lt, mult, offs = cur[iface]
                        ts = ((t_hi << 32) | t_lo) * mult + offs
                        self.packet(buf, pos + 28, pos + 28 + cap, wlen if wlen >= cap else cap, ts, lt, base + pos)
                        tail = pos + 28 + ((cap + 3) & ~3)
                        if tail + 8 <= pos + blen:
                            self.dropped(0, buf, tail, pos + blen - 4, endian, _EPB_DROPS)
                elif btype == 4:
                    self.resolved(self.options(buf, pos + 8, pos + blen - 4, endian))
                elif btype == 5:
                    self.dropped(1, buf, pos + 20, pos + blen - 4, endian, _ISB_DROPS)
                elif btype == 1:
                    lt, _, snaplen = struct.unpack_from(endian + "HHI", buf, pos + 8)
                    mult = 1e-6
                    offs = 0.0
                    for code, val in self.options(buf, pos + 16, pos + blen - 4, endian):
                        if code == 9 and val:
                            v = val[0]
                            if v & 0x80:
                                mult = 1.0 / float(1 << (v & 0x7F)) if (v & 0x7F) <= 62 else 1e-6
                            else:
                                mult = 1.0 / float(10 ** v) if v <= 18 else 1e-6
                        elif code == 14 and len(val) >= 8:
                            offs = float(struct.unpack_from(endian + "q", val, 0)[0])
                        elif code == 2 and len(self.interfaces) < 32:
                            name = fp.printable(val.rstrip(b"\x00"))
                            if name and name not in self.interfaces:
                                self.interfaces.append(name)
                    cur.append((lt, mult, offs))
                    self.ifaces.append([len(self.sections) - 1, lt, mult, offs])
                    if lt not in self.linktypes:
                        self.linktypes.append(lt)
                    if snaplen > self.meta["snaplen"]:
                        self.meta["snaplen"] = snaplen
                elif btype == 3:
                    if blen >= 16 and not cur:
                        self.undescribed += 1
                    elif blen >= 16:
                        wl = struct.unpack_from(endian + "I", buf, pos + 8)[0]
                        cap = min(wl, blen - 16)
                        if ts is None:
                            ts = 0.0
                        self.packet(buf, pos + 12, pos + 12 + cap, wl, ts, cur[0][0], base + pos)
                elif btype == 2:
                    if blen >= 32:
                        ifid, _, t_hi, t_lo, cap, wl = struct.unpack_from(endian + "HHIIII", buf, pos + 8)
                        if ifid >= len(cur):
                            self.undescribed += 1
                        else:
                            if cap > blen - 32:
                                cap = blen - 32
                            lt, mult, offs = cur[ifid]
                            ts = ((t_hi << 32) | t_lo) * mult + offs
                            self.packet(buf, pos + 28, pos + 28 + cap, wl if wl >= cap else cap, ts, lt, base + pos)
                pos += blen
            if problem:
                at = base + pos
                found = self.resync_pcapng(f, at, size, endian) if self.sections else -1
                if found < 0:
                    self.truncated = True
                    self.warnings.append("damaged after packet %d" % len(self.pkt_off))
                    break
                self.damaged += 1
                self.skipped += found - at
                f.seek(found)
                buf = f.read(CHUNK)
                base = found
                pos = 0
                avail = len(buf)
                need = 28
                final = problem = False
                continue
            if final:
                if avail - pos > 0:
                    if avail - pos >= 28:
                        btype, blen, iface, t_hi, t_lo, cap, wlen = epb(buf, pos)
                        if btype == 6 and blen >= 32 and iface < len(cur):
                            if cap > blen - 32:
                                cap = blen - 32
                            lt, mult, offs = cur[iface]
                            ts = ((t_hi << 32) | t_lo) * mult + offs
                            self.packet(buf, pos + 28, min(avail, pos + 28 + cap), wlen if wlen >= cap else cap, ts,
                                        lt, base + pos)
                    self.truncated = True
                    self.warnings.append("cut off mid-packet")
                break
            tick(base + pos)
            more = f.read(CHUNK)
            if more:
                buf = buf[pos:avail] + more
                avail = len(buf)
            else:
                buf = buf[pos:avail] + pad
                avail = len(buf) - len(pad)
                need = 12
                final = True
            base += pos
            pos = 0

    def resync_pcapng(self, f, at, size, endian):
        """Offset of the first block after ``at`` that is followed by another sane one, or -1."""
        order = "little" if endian == "<" else "big"
        pat = re.compile(b"(?s)(?=" + b"|".join(
            re.escape(t.to_bytes(4, order)) for t in _NG_TYPES) + b"|\\n\\r\\r\\n)")
        slack = 2 * RESYNC_BLOCK + 16

        def sane(win, p, m, order):
            """-> (end of the block, byte order after it) or (-1, order)."""
            if p + 12 > m:
                return -1, order
            low = 12
            if win[p:p + 4] == b"\n\r\r\n":
                bom = win[p + 8:p + 12]
                if bom != b"\x4d\x3c\x2b\x1a" and bom != b"\x1a\x2b\x3c\x4d":
                    return -1, order
                order = "little" if bom == b"\x4d\x3c\x2b\x1a" else "big"
                low = 28
            elif int.from_bytes(win[p:p + 4], order) not in _NG_TYPES:
                return -1, order
            blen = int.from_bytes(win[p + 4:p + 8], order)
            if blen < low or blen & 3 or blen > RESYNC_BLOCK or p + blen > m \
                    or win[p + blen - 4:p + blen] != win[p + 4:p + 8]:
                return -1, order
            return p + blen, order

        lo = at + 1
        stop = min(size, at + 1 + RESYNC_SPAN)
        while lo < stop:
            f.seek(lo)
            win = f.read(RESYNC_STEP + slack)
            m = len(win)
            limit = min(stop - lo, RESYNC_STEP, m)
            for hit in pat.finditer(win):
                p = hit.start()
                if p >= limit:
                    break
                q, o = sane(win, p, m, order)
                if q >= 0 and (lo + q == size or sane(win, q, m, o)[0] >= 0):
                    return lo + p
            lo += RESYNC_STEP
        return -1

    def dropped(self, told, buf, pos, end, endian, codes):
        """Add the dropped-packet counters among a block's options: 0 as packets tell it, 1 as the statistics do."""
        for code, val in self.options(buf, pos, end, endian):
            if code in codes and len(val) >= 8:
                self.drops[told] = min(self.drops[told] + struct.unpack_from(endian + "Q", val)[0], _U64)

    def resolved(self, records):
        """Names that the records of a Name Resolution Block give to addresses."""
        for kind, val in records:
            size = _NRB_ADDRESS.get(kind)
            if size is None or len(val) <= size:
                continue
            ip = b"\x04" + val[:4] + _Z12 if size == 4 else b"\x06" + val[:16]
            for raw in val[size:].split(b"\x00"):
                name = fp.hostname(raw)
                if name:
                    self.add_name(ip, name)

    @staticmethod
    def options(buf, pos, end, endian):
        while pos + 4 <= end:
            code, ln = struct.unpack_from(endian + "HH", buf, pos)
            pos += 4
            if code == 0 or pos + ln > end:
                return
            yield code, buf[pos:pos + ln]
            pos += (ln + 3) & ~3


    def client_is_high(self, r, proto, plo, phi):
        """Whether the stream is listed from its side with the higher address and port."""
        syn = r[SYN]
        if syn & 3 == 1 or syn == 8:
            return False
        if syn & 3 == 2 or syn == 4:
            return True
        low_to_all = _to_all(self.ip_list[r[IPA]])
        if low_to_all != _to_all(self.ip_list[r[IPB]]):
            return low_to_all
        lo_known = plo in SERVER_PORTS
        hi_known = phi in SERVER_PORTS
        if proto not in PORT_PROTOCOLS or lo_known == hi_known and (not lo_known or plo == phi):
            return r[FIRST] == 1
        if lo_known and hi_known:
            return plo < phi
        return lo_known

    def write(self, out):
        for fk in list(self.wait):
            self.give_up(fk)
        self.release_all()
        recs = self.recs
        nf = len(recs)
        cols = {name: array(code) for name, code in (
            ("proto", "B"), ("a", "I"), ("b", "I"), ("ap", "H"), ("bp", "H"), ("pka", "Q"), ("pkb", "Q"),
            ("bya", "Q"), ("byb", "Q"), ("t0", "d"), ("t1", "d"), ("fla", "B"), ("flb", "B"), ("syn", "B"),
            ("app", "B"), ("tlsv", "H"), ("name", "I"), ("ja3", "I"), ("ja3s", "I"), ("ja4", "I"),
            ("ja4s", "I"), ("ja4h", "I"), ("ja4x", "I"), ("ja4t", "I"), ("ja4ts", "I"), ("ja4ssh", "I"),
            ("l2", "I"), ("mark", "B"), ("tun", "I"), ("ta", "I"), ("tb", "I"), ("vlan", "H"),
            ("hassh", "I"), ("hasshs", "I"), ("tid", "I"), ("retr", "H"), ("ending", "B"),
            ("fact", "B"))}
        unread = []
        for r, key in zip(recs, self.keys):
            if not r[IPA]:
                proto = plo = phi = 0
                swap = False
                label = key[1:].decode("ascii")
                l2 = self.sid(label)
                if label.startswith(_UNREAD):
                    unread.append((r[PK0], int(label[len(_UNREAD):])))
            else:
                proto = key[0]
                plo = (key[18] << 8) | key[19]
                phi = (key[36] << 8) | key[37]
                l2 = 0
                swap = self.client_is_high(r, proto, plo, phi)
            s = self.ssh.get(r[FID])
            ssh = hassh = hasshs = 0
            if s is not None:
                c, v = (1, 0) if swap else (0, 1)
                ssh = self.sid(fp.ja4ssh(s[c], s[v], s[2 + c], s[2 + v], s[4 + c], s[4 + v]))
                if s[7 + c] is not None:
                    hassh = self.sid(s[7 + c][0])
                if s[7 + v] is not None:
                    hasshs = self.sid(s[7 + v][1])
            x, y = (1, 0) if swap else (0, 1)
            cols["proto"].append(proto)
            cols["a"].append(r[IPA + x])
            cols["b"].append(r[IPA + y])
            cols["ap"].append(phi if swap else plo)
            cols["bp"].append(plo if swap else phi)
            cols["pka"].append(r[PK0 + x])
            cols["pkb"].append(r[PK0 + y])
            cols["bya"].append(r[BY0 + x])
            cols["byb"].append(r[BY0 + y])
            cols["t0"].append(r[T0])
            cols["t1"].append(r[T1])
            cols["fla"].append(r[FL0 + x])
            cols["flb"].append(r[FL0 + y])
            cols["syn"].append(((r[SYN] >> x) & 1) | (((r[SYN] >> y) & 1) << 1))
            cols["app"].append(r[APP])
            cols["tlsv"].append(r[TLSV])
            cols["name"].append(r[NAME])
            for i, name in ((JA3, "ja3"), (JA3S, "ja3s"), (JA4, "ja4"), (JA4S, "ja4s"), (JA4H, "ja4h"),
                            (JA4X, "ja4x"), (JA4T, "ja4t"), (JA4TS, "ja4ts")):
                cols[name].append(r[i])
            cols["ja4ssh"].append(ssh)
            cols["l2"].append(l2)
            cols["mark"].append(r[MARK])
            cols["tun"].append(r[TUN])
            t = r[FIRST] != x
            cols["ta"].append(r[TB] if t else r[TA])
            cols["tb"].append(r[TA] if t else r[TB])
            cols["vlan"].append(r[VLAN])
            cols["hassh"].append(hassh)
            cols["hasshs"].append(hasshs)
            cols["tid"].append(r[TID])
            cols["retr"].append(min(r[RETR], 0xFFFF))
            cols["ending"].append(self.ending(r, proto, x, y))
            cols["fact"].append(r[FACT])

        def dump(name, arr):
            if sys.byteorder == "big":
                arr = array(arr.typecode, arr)
                arr.byteswap()
            with open(os.path.join(out, name), "wb") as fh:
                arr.tofile(fh)

        ext = {"B": "u8", "H": "u16", "I": "u32", "Q": "u64", "d": "f64", "q": "i64"}
        for name, arr in cols.items():
            dump("%s.%s" % (name, ext[arr.typecode]), arr)
        with open(os.path.join(out, "ips.bin"), "wb") as fh:
            fh.write(b"".join(self.ip_list))
        with open(os.path.join(out, "strings.txt"), "wb") as fh:
            fh.write("\n".join(self.string_list).encode("ascii", "replace"))

        n = len(self.pkt_off)
        dump("pkt_off.u64", self.pkt_off)
        dump("pkt_flow.u32", self.pkt_flow)
        ix = array("Q", bytes(8 * (nf + 1)))
        for r in recs:
            ix[r[FID] + 1] = r[PK0] + r[PK1]
        for i in range(nf):
            ix[i + 1] += ix[i]
        cursor = array("Q", ix[:nf]) if nf else array("Q")
        grouped = array("I", bytes(4 * n))
        pkt_flow = self.pkt_flow
        for frame in range(n):
            f = pkt_flow[frame]
            grouped[cursor[f]] = frame
            cursor[f] += 1
        dump("flow_pk.u32", grouped)
        dump("flow_ix.u64", ix)

        keys = sorted(self.timeline)
        dump("tl_k.i64", array("q", keys))
        dump("tl_pk.u64", array("Q", [self.timeline[k][0] for k in keys]))
        dump("tl_by.u64", array("Q", [self.timeline[k][1] for k in keys]))

        lines = []
        for ip, names in self.names.items():
            for name, hits in names.items():
                lines.append("A\t%s\t%s\t%d" % (ip.hex(), name, hits))
        for name in set(self.queries) | set(self.nx):
            lines.append("Q\t%s\t%d\t%d" % (name, self.queries.get(name, 0), self.nx.get(name, 0)))
        lines.sort()
        with open(os.path.join(out, "dns.tsv"), "wb") as fh:
            fh.write("\n".join(lines).encode("ascii", "replace"))
        with open(os.path.join(out, "asks.tsv"), "wb") as fh:
            fh.write("\n".join("%d\t%s" % ask for ask in self.asks).encode("ascii", "replace"))

        if self.asks_cut:
            self.warnings.append("%d DNS question name%s left out (%d a stream, %d in all)" % (
                self.asks_cut, "" if self.asks_cut == 1 else "s", ASKS_A_STREAM, MAX_ASKS))
        if self.names_full:
            self.warnings.append("names kept for %d addresses only" % len(self.names))
        if self.appended:
            self.warnings.append("%d captures in one file, all read" % (self.appended + 1))
        if self.undescribed:
            self.warnings.append("%d packet%s on an undescribed interface skipped" % (
                self.undescribed, "" if self.undescribed == 1 else "s"))
        dropped = max(self.drops)
        if dropped:
            self.warnings.append("%d packet%s dropped by the capture interface" % (
                dropped, "" if dropped == 1 else "s"))
        if unread:
            self.warnings.append(_unread_said(unread))
        if self.overflow_packets:
            self.warnings.append("stream limit %d reached: %d packet%s outside streams" % (
                self.max_flows, self.overflow_packets, "" if self.overflow_packets == 1 else "s"))
        if self.backwards:
            self.warnings.append("%d packet%s out of time order, largest step back %s" % (
                self.backwards, "" if self.backwards == 1 else "s", _span(self.back_step)))
        if self.damaged:
            self.warnings.insert(0, "%d damaged spot%s, %d bytes skipped" % (
                self.damaged, "" if self.damaged == 1 else "s", self.skipped))
        meta = dict(self.meta)
        meta.update(damaged=self.damaged, skipped=self.skipped, dropped=dropped)
        meta.update(
            engine="python", version=VERSION, packets=n, bytes=self.bytes, flows=nf, ips=len(self.ip_list),
            first_ts=self.first_ts or 0.0, last_ts=self.last_ts or 0.0, truncated=self.truncated,
            warnings=self.warnings, linktypes=self.linktypes, sections=self.sections, ifaces=self.ifaces,
            interfaces=self.interfaces, tl_scale=self.tl_scale, overflow_packets=self.overflow_packets,
            backwards=self.backwards, back_step=self.back_step)
        with open(os.path.join(out, "meta.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh)


def scan(path, out, progress=None, cancel=None, max_flows=DEFAULT_MAX_FLOWS):
    """Read ``path`` and write the result files into the directory ``out``."""
    size = os.path.getsize(path)
    if size == 0:
        raise CaptureError("empty file")
    sc = Scanner(max(16, int(max_flows)))

    def tick(done):
        if cancel is not None and cancel():
            raise Cancelled()
        if progress is not None:
            progress(done, size, len(sc.pkt_off))

    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            sc.read_pcapng(f, head, tick, size)
        elif len(head) == 24 and head[:4] in _MAGICS:
            sc.read_pcap(f, head, tick, size)
        else:
            raise CaptureError("not a pcap or pcapng file")
    os.makedirs(out, exist_ok=True)
    sc.write(out)
    if progress is not None:
        progress(size, size, len(sc.pkt_off))
