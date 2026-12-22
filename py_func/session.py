"""An opened capture: enrichment, lenses, the filter language and every query the app makes."""

from __future__ import annotations

import difflib
import ipaddress
import math
import operator
import os
import re
import socket
import sys
import threading
import time
from array import array
from bisect import bisect_left
from collections import Counter
from collections.abc import Sequence
from itertools import accumulate, chain, compress, count, islice, repeat

from . import detect, enrich, opened, pattern, simsig
from .proto import (APP_NAMES, APPS, ETHERTYPES, HOME, IP_PROTOCOLS, NOISE_IP_PROTOCOLS, NOISE_PORTS, PORT_PROTOCOLS,
                    SERVICES, shown)
from .search import FilterError, Searcher
from .store import FINGERPRINTS

(NOISE, BAD, BADFP, RARE, BEACON, RAREFP, THIN, SCAN, UNANSWERED, EXTERNAL, INTERNAL, OFFPORT, LOGIN, DAMAGED,
 SELFSIGNED, TUNNEL, DNSTUN, ICMPTUN, UPLOAD, FRAGMENT, INBOUND, GUESS, FANOUT, LEAD, DROP, CERTNAME, EXPIRED,
 NXDOMAIN, ROAST, LONG) = (1 << i for i in range(30))
FLAGS = {"lead": LEAD, "noise": NOISE, "bad": BAD, "badfp": BADFP, "rare": RARE, "beacon": BEACON, "rarefp": RAREFP,
         "thin": THIN, "scan": SCAN, "syn": UNANSWERED, "external": EXTERNAL, "internal": INTERNAL,
         "offport": OFFPORT, "login": LOGIN, "damaged": DAMAGED, "selfsigned": SELFSIGNED, "tunnel": TUNNEL,
         "dnstun": DNSTUN, "icmptun": ICMPTUN, "upload": UPLOAD, "frag": FRAGMENT, "inbound": INBOUND,
         "guess": GUESS, "fanout": FANOUT, "drop": DROP, "certname": CERTNAME, "expired": EXPIRED,
         "nxdomain": NXDOMAIN, "roast": ROAST, "long": LONG}
LEAD_ALONE = LOGIN | UPLOAD | SCAN | DNSTUN | ICMPTUN | SELFSIGNED | BAD | BADFP | GUESS | FANOUT \
    | DROP | NXDOMAIN | ROAST
LEAD_PAIRS = (BEACON | RARE, THIN | RARE, OFFPORT | EXTERNAL, CERTNAME | EXTERNAL, EXPIRED | EXTERNAL)
LEAD_APPS = tuple(map(APPS.index, ("bittorrent", "stratum", "socks", "irc", "vnc", "rdp", "telnet")))
EVIDENCE = ("beacon", "rare", "rarefp", "thin", "scan", "upload", "dnstun", "icmptun", "guess", "fanout",
            "drop", "certname", "expired", "nxdomain", "roast", "long", "login", "lead")
KINDS = ("", "internal", "external", "special")
TLS = {"1.0": 0x0301, "1.1": 0x0302, "1.2": 0x0303, "1.3": 0x0304, "ssl3": 0x0300}
NUMERIC = {"bytes": "tot", "up": "bya", "down": "byb", "pkts": "pk", "dur": "dur", "period": "period",
           "port": "bp", "cport": "ap", "sport": "ap", "dport": "bp", "vlan": "vlan", "retr": "retr", "stream": "",
           "flow": ""}
UNITS = {"": 1, "b": 1, "k": 1e3, "kb": 1e3, "m": 1e6, "mb": 1e6, "g": 1e9, "gb": 1e9, "t": 1e12, "tb": 1e12}
TIME_UNITS = {"": 1, "s": 1, "ms": 1e-3, "m": 60, "min": 60, "h": 3600, "d": 86400}
SORTS = {"time": "t0", "bytes": "tot", "up": "bya", "down": "byb", "pkts": "pk", "dur": "dur", "port": "bp",
         "cport": "ap", "period": "period", "vlan": "vlan", "tid": "tid", "retr": "retr", "stream": ""}
TEXT_SORTS = ("client", "server", "name", "svc", "cc", "tls", "tun") + FINGERPRINTS
GROUPS = ("client", "server", "name", "domain", "svc", "port", "cc", "proto", "app", "tls", "tun", "tid", "vlan") \
    + FINGERPRINTS
ENDINGS = ("", "open", "closed", "reset", "reset", "refused", "unanswered")

SCAN_TARGETS = 50
SCAN_PORTS = 40
SWEEP_HOSTS = 25
BEACON_MIN = 7
BEACON_JITTER = 0.35
BEACON_SHARED = 2
RARE_FANIN = 2
STRAY_SHARE = 0.02
STRAY_PACKETS = 10
STRAY_GAP = 86400.0
STRAY_SPAN = 20
THIN_SECONDS = 600.0
THIN_RATE = 200.0
LONG_SECONDS = 3600.0
UPLOAD_BYTES = 1_000_000
UPLOAD_RATIO = 4
DNSTUN_NAMES = 20
DNSTUN_LENGTH = 24
DNSTUN_INFO = 24
GUESS_MIN = 20
GUESS_WINDOW = 300.0
GUESS_PORTS = (21, 22, 23, 25, 110, 143, 389, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 5900)
SPRAY_SERVERS = 10
SPRAY_SESSIONS = 3
SPRAY_PORTS = tuple(port for port in GUESS_PORTS if port != 25)
DENIED_MIN = 10
DENIED_WINDOW = 300.0
ROAST_SERVICES = 5
ROAST_WINDOW = 600.0
NXDOMAIN_NAMES = 50
NXDOMAIN_WINDOW = 600.0
READ_FOR_TYPE = 1 << 20
FANOUT_HOSTS = 3
FANOUT_FANIN = 2
FANOUT_PORTS = (22, 23, 135, 139, 445, 3389, 5900, 5985, 5986)
ICMPTUN_PACKETS = 20
ICMPTUN_SIZE = 300
ICMPTUN_BYTES = 20000
_SECOND_LEVEL = frozenset(("co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go"))
GROUP_SORTS = ("flows", "pkts", "clients", "servers", "time")
CONV_SORTS = {"client": 0, "server": 1, "port": 2, "svc": 3, "name": 4, "streams": 5, "up": 6, "down": 7, "pkts": 8,
              "time": 9}


def ip_text(ip):
    if len(ip) == 4:
        return socket.inet_ntoa(ip)
    return socket.inet_ntop(socket.AF_INET6, ip) if len(ip) == 16 else ""


def _number(text, units):
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*([a-z]*)", text.lower())
    if not m or m.group(2) not in units:
        raise FilterError("bad number: %s" % text)
    return float(m.group(1)) * units[m.group(2)]


_TOKEN = re.compile(r'\s*(\(|\)|(?:[^\s()"]+|"(?:[^"\\]|\\.)*")+)')
KEYS = frozenset(("ip", "client", "server", "src", "dst", "port", "cport", "sport", "dport", "proto", "svc", "app",
                  "name", "sni", "host", "domain", "cc", "tls", "t", "time", "flow", "stream", "fp", "fpname", "is", "tun", "tid",
                  "vlan", "end", "shape", "sim")
                 + FINGERPRINTS + pattern.KINDS)
MAX_TERMS = 4000
MAP_STEP = 4096
TIMELINE_STEP = 16384
CLOSEST = 3
LABEL_LENGTH = 120
TYPED = 24
OVERFLOW = "flow limit"
UNREAD = "Link type "
NAMED_PORTS = sorted({k if isinstance(k, int) else k[1] for k in SERVICES}.union(*HOME.values()))
PORT_OF_CLASS = [next(p for p in range(65536) if p not in NAMED_PORTS)] + NAMED_PORTS
CLASS_OF_PORT = array("H", map({p: c for c, p in enumerate(PORT_OF_CLASS)}.get, range(65536), repeat(0)))
NOISY_PORT = bytes(p in NOISE_PORTS for p in range(65536))
TOP_BYTE = 3 if sys.byteorder == "little" else 0
_HAS_BIT = [bytes(value >> at & 1 for value in range(256)) for at in range(8)]
_KIND_OF_TAG = bytes(value & 3 for value in range(256))
MAX_DEPTH = 40
TRANSPORTS = dict({name.lower(): p for p, name in IP_PROTOCOLS.items()}, icmp6=58, **{"ipv6-icmp": 58})
SERVICE_NAMES = frozenset(name.lower() for name in SERVICES.values())
PROTO_HINTS = {"ip": "use ip:0.0.0.0/0", "ipv4": "use ip:0.0.0.0/0", "ip4": "use ip:0.0.0.0/0",
               "ipv6": "use ip:::/0", "ip6": "use ip:::/0"}
FOREIGN = {"ip.addr": "ip", "ipv6.addr": "ip", "ip.src": "client", "ipv6.src": "client", "ip.dst": "server",
           "ipv6.dst": "server", "tcp.port": "port", "udp.port": "port", "tcp.srcport": "cport", "udp.srcport": "cport",
           "tcp.dstport": "dport", "udp.dstport": "dport", "id.orig_h": "client", "id.resp_h": "server",
           "id.orig_p": "cport", "id.resp_p": "dport", "src_ip": "client", "dest_ip": "server", "dst_ip": "server",
           "src_port": "cport", "dest_port": "dport", "dst_port": "dport", "http.host": "host",
           "tls.handshake.extensions_server_name": "sni"}
_COMPARISON = re.compile(r"([a-z0-9_.]+)(==|!=|>=|<=|=|>|<)(.*)$", re.I)
_OPERATORS = ("==", "!=", ">=", "<=", "=", ">", "<")
_CLOCK = re.compile(r"(\d{1,2}):(\d{1,2})(?::(\d{1,2}(?:\.\d{1,9})?))?(z|utc|[+-]\d{1,2}(?::?\d{2})?)?", re.I)
ZONES = ("local", "utc")
DAY = 86400
_WORD_OPERATORS = {"eq": "=", "ne": "!=", "gt": ">", "lt": "<", "ge": ">=", "le": "<="}
_BPF = {"host": ("ip", "client", "server"), "net": ("ip", "client", "server"), "port": ("port", "cport", "dport"),
        "portrange": ("port", "cport", "dport")}


def _east(zone):
    """Seconds east of UTC of a zone as written after a time: Z, utc or an offset; None for none."""
    if not zone:
        return None
    if zone[0] not in "+-":
        return 0
    digits = zone[1:].replace(":", "")
    hours, minutes = (int(digits), 0) if len(digits) < 3 else (int(digits[:-2]), int(digits[-2:]))
    if hours > 14 or minutes > 59:
        raise ValueError(zone)
    return (hours * 3600 + minutes * 60) * (-1 if zone[0] == "-" else 1)


def _tokens(q):
    """Terms and parentheses.  Inside quotes anything goes; \\ escapes a quote, a comma or itself."""
    out = []
    pos = 0
    q = q.rstrip()
    while pos < len(q):
        m = _TOKEN.match(q, pos)
        if not m:
            raise FilterError('missing "')
        out.append(m.group(1))
        pos = m.end()
    if len(out) > MAX_TERMS:
        raise FilterError("too many terms")
    return out


def _norm(q):
    return " ".join(_tokens(q))


def _bare(tok):
    """A term without the quotes that held it together (escapes stay: they still protect commas)."""
    return re.sub(r'\\.|"', lambda m: "" if m.group(0) == '"' else m.group(0), tok)


def _alts(val):
    """The comma-separated alternatives of a value, unescaped."""
    return [re.sub(r"\\(.)", r"\1", part) for part in re.findall(r"(?:[^,\\]|\\.)+", val)]


def _quoted(v):
    """A value as it must be written in a term: escaped, and in quotes when it needs them."""
    v = v.replace("\\", "\\\\").replace('"', '\\"').replace(",", "\\,")
    return '"%s"' % v if any(c in v for c in ' ()"\\\t') else v


def _glob(pat):
    """Matcher for a pattern where * stands for anything.  No regex: its time must not depend on the pattern."""
    parts = pat.split("*")
    first, last = parts[0], parts[-1]
    middle = [p for p in parts[1:-1] if p]
    least = len(first) + len(last)

    def match(text):
        if len(text) < least or not text.startswith(first) or not text.endswith(last):
            return False
        pos, end = len(first), len(text) - len(last)
        for part in middle:
            pos = text.find(part, pos, end)
            if pos < 0:
                return False
            pos += len(part)
        return True
    return match


def _bulk(keys, pk, limit, least_gap):
    """First and last timeline key of the bulk: what lies beyond a long gap and holds at most limit packets is left out."""
    n = len(keys)
    lo = low = 0
    while lo < n - 1 and low + pk[lo] <= limit:
        low += pk[lo]
        lo += 1
    hi, high = n - 1, 0
    while hi > lo and high + pk[hi] <= limit:
        high += pk[hi]
        hi -= 1
    gap = max(least_gap, STRAY_SPAN * (keys[hi] - keys[lo] + 1))
    first = max((j for j in range(1, lo + 1) if keys[j] - keys[j - 1] >= gap), default=0)
    last = min((j for j in range(hi, n - 1) if keys[j + 1] - keys[j] >= gap), default=n - 1)
    return first, last


def _pace(starts):
    """-> (the median gap of sorted start times, the share of it 4 in 5 gaps stay within), None under a second."""
    gaps = sorted(starts[k + 1] - starts[k] for k in range(len(starts) - 1))
    mid = gaps[len(gaps) // 2]
    if mid < 1.0:
        return None
    return mid, sorted(abs(g - mid) for g in gaps)[int(0.8 * (len(gaps) - 1) + 0.5)] / mid


def _windows(events, seconds):
    """Sorted events (key, time, what, stream) -> for each of them as the last: (the first of the same key within the
    seconds before it, its own place, how many different whats there are between)."""
    seen = Counter()
    first = 0
    for last, (key, at, what, _) in enumerate(events):
        seen[what] += 1
        while events[first][0] != key or at - events[first][1] > seconds:
            gone = events[first][2]
            seen[gone] -= 1
            if not seen[gone]:
                del seen[gone]
            first += 1
        yield first, last, len(seen)


def _crowded(events, least, seconds):
    """The streams of every window of one key with at least so many different whats."""
    events.sort()
    out = set()
    done = 0
    for first, last, different in _windows(events, seconds):
        if different >= least:
            out.update(event[3] for event in events[max(first, done):last + 1])
            done = last + 1
    return out


def _fullest(events, seconds, stream):
    """-> (the most different whats in a window the stream is in, how long that window lasts)"""
    events.sort()
    best, latest = (0, 0.0), -1
    for first, last, different in _windows(events, seconds):
        if events[last][3] == stream:
            latest = last
        if latest >= first and different > best[0]:
            best = different, events[last][1] - events[first][1]
    return best


def _carried(prefixes):
    """Bytes a name carries: the mean length of what differs between the prefixes, at the bits its characters hold."""
    backwards = [text[::-1] for text in prefixes]
    low, high = min(backwards), max(backwards)
    shared = next((at for at, pair in enumerate(zip(low, high)) if pair[0] != pair[1]), min(len(low), len(high)))
    cores = [text[:len(text) - shared].replace(".", "") for text in prefixes]
    return sum(map(len, cores)) / len(cores) * math.log2(len(set().union(*cores)) or 1) / 8


def _places(column, value):
    """Every position of a value in an array, found without a pass in Python."""
    size = column.itemsize
    raw, word = column.tobytes(), array(column.typecode, (value,)).tobytes()
    out, at = [], raw.find(word)
    while at >= 0:
        if at % size == 0:
            out.append(at // size)
        at = raw.find(word, at + (size if at % size == 0 else 1))
    return out


def _many(count, noun):
    return "%s %s" % (format(count, ","), noun if count == 1 else noun + "s")


def _lasting(seconds):
    whole = int(seconds + 0.5)
    if whole < 120:
        return "%d s" % whole
    if whole < 7200:
        return "%d min" % ((whole + 30) // 60)
    return "%d h %d min" % (whole // 3600, whole % 3600 // 60)


def _size(count):
    for unit, step in (("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if count >= step:
            return "%.1f %s" % (count / step, unit)
    return "%d B" % count


def _registered(parts):
    """How many of a name's last labels are its registered domain: three under a public second level of a country."""
    return 3 if len(parts[-1]) == 2 and len(parts) > 2 and parts[-2] in _SECOND_LEVEL else 2


def _domain(name):
    """The registered domain of a name, in lower case; an address, or a name with a port, whole."""
    name = name.lower().rstrip(".")
    parts = name.split(".")
    return name if ":" in name or parts[-1].isdigit() else ".".join(parts[-_registered(parts):])


def _tunnelled(subs):
    """Whether what stands before one domain in the names asked for is many, long and more than a hash each."""
    return len(subs) >= DNSTUN_NAMES and sum(map(len, subs)) >= DNSTUN_LENGTH * len(subs) and _carried(subs) >= DNSTUN_INFO


def _parted(name):
    """-> (the registered domain of a name, what stands before it), or () when nothing does."""
    name = name.lower().rstrip(".")
    parts = name.split(".")
    keep = _registered(parts)
    if len(parts) <= keep or parts[-1] == "arpa":
        return ()
    dom = ".".join(parts[-keep:])
    return dom, name[:-len(dom) - 1]


def _leads(flags):
    """True for the flags of a stream worth a first look: one that says enough alone, or a pair that does together."""
    return bool(flags & LEAD_ALONE) or any(flags & pair == pair for pair in LEAD_PAIRS)


class _Asked(Sequence):
    """A list whose items are made when they are asked for."""

    def __init__(self, size, make):
        self.size = size
        self.make = make

    def __len__(self):
        return self.size

    def __getitem__(self, at):
        if not -self.size <= at < self.size:
            raise IndexError(at)
        return self.make(at % self.size)


class _Once(dict):
    """A table that asks for the value of a key the first time it is looked up."""

    def __init__(self, make):
        super().__init__()
        self.make = make

    def __missing__(self, key):
        got = self[key] = self.make(key)
        return got


def _where(column, test):
    """A whole number with a 1 in the byte of every item of a byte column that passes the test."""
    return int.from_bytes(column.translate(bytes(map(test, range(256)))), "little")


def _having(column, bit):
    """The same for the items of a byte column that have a bit."""
    return _where(column, lambda v: v & bit > 0)


def _picked(table, column):
    """The same for a column of ids: 1 where the table has something at the id."""
    return int.from_bytes(bytes(map(table.__getitem__, column)), "little")


def _whole(arr):
    return int.from_bytes(arr.tobytes(), sys.byteorder)


def _sums(first, second):
    """Item by item the sum of two arrays of one type, where no sum is beyond what the type holds."""
    out = array(first.typecode)
    out.frombytes((_whole(first) + _whole(second)).to_bytes(len(first) * first.itemsize, sys.byteorder))
    return out


def _first_set(first, second):
    """Item by item what first has and, where that is 0, what second has (two arrays of one type)."""
    taken = _whole(array(first.typecode, map(bool, first))) * ((1 << 8 * first.itemsize) - 1)
    out = array(first.typecode)
    out.frombytes((_whole(first) | _whole(second) & ~taken).to_bytes(len(first) * first.itemsize, sys.byteorder))
    return out


def _flag_counts(flags):
    """{flag: how many streams have it}"""
    raw = flags.tobytes()
    planes = [raw[at::4] for at in (range(4) if sys.byteorder == "little" else range(3, -1, -1))]
    places = ((name, bit.bit_length() - 1) for name, bit in FLAGS.items())
    return {name: planes[at // 8].translate(_HAS_BIT[at % 8]).count(1) for name, at in places}


def _flag_column(masks, n):
    """{flag: a 1 in the byte of every stream that has it} -> the flags of every stream."""
    planes = [0, 0, 0, 0]
    for flag, mask in masks.items():
        at = flag.bit_length() - 1
        planes[at // 8] |= mask << at % 8
    raw = bytearray(4 * n)
    for at, plane in enumerate(planes):
        raw[(at if sys.byteorder == "little" else 3 - at)::4] = plane.to_bytes(n, "little")
    out = array("I")
    out.frombytes(raw)
    return out


def _host_kinds(ips):
    """One byte per host: 1 internal, 2 external, 3 special (as proto.classify has it), and 1 for a link-local one."""
    rest = len(ips) - 1
    size = bytes(map(len, islice(ips, 1, None)))
    first, second, last = (bytes(map(operator.itemgetter(at), islice(ips, 1, None))) for at in (0, 1, 3))
    v4, v6 = _where(size, (4).__eq__), _where(size, (16).__eq__)
    ours = _where(first, (10, 127).__contains__) | _where(first, (192).__eq__) & _where(second, (168).__eq__) \
        | _where(first, (172).__eq__) & _where(second, range(16, 32).__contains__) \
        | _where(first, (169).__eq__) & _where(second, (254).__eq__) \
        | _where(first, (100).__eq__) & _where(second, range(64, 128).__contains__)
    link_local = v6 & _where(first, (0xFE).__eq__) & _where(second, lambda v: v & 0xC0 == 0x80)
    inner = v4 & ours & ~_where(last, (255).__eq__) | link_local | v6 & _where(first, (0xFC, 0xFD).__contains__)
    special = v4 & (ours & ~inner | ~ours & _where(first, lambda v: v >= 224 or v == 0)) | v6 & _where(first, (0xFF).__eq__)
    for ip, internal in ((bytes(16), False), (bytes(15) + b"\x01", True)):
        if ip in ips:
            at = 1 << 8 * (ips.index(ip) - 1)
            inner, special = (inner | at, special & ~at) if internal else (inner & ~at, special | at)
    outer = (v4 | v6) & ~inner & ~special
    kind = inner | outer << 1 | special | special << 1
    return bytearray(1) + kind.to_bytes(rest, "little"), bytearray(1) + link_local.to_bytes(rest, "little")


class _Fold:
    """Streams folded by a key: the streams of every group side by side.  A row is made of a group when it is shown."""

    def __init__(self, ids, keys, keep=False):
        spots = sorted(range(len(ids)), key=keys.__getitem__)
        ranked = list(map(keys.__getitem__, spots))
        cuts = compress(range(1, len(ids)), map(operator.ne, ranked, islice(ranked, 1, None)))
        self.flows = array("I", map(ids.__getitem__, spots))
        self.starts = array("I", chain((0,), cuts, (len(ids),)) if len(ids) else (0,))
        self.keys = list(map(ranked.__getitem__, islice(self.starts, len(self)))) if keep else None

    def __len__(self):
        return len(self.starts) - 1

    def members(self, group):
        return self.flows[self.starts[group]:self.starts[group + 1]]

    def heads(self):
        """The first stream of every group."""
        return map(self.flows.__getitem__, islice(self.starts, len(self)))

    def sizes(self):
        return array("I", map(operator.sub, islice(self.starts, 1, None), self.starts))

    def sums(self, column):
        run = array("Q", accumulate(map(column.__getitem__, self.flows), initial=0))
        return array("Q", map(operator.sub, map(run.__getitem__, islice(self.starts, 1, None)), map(run.__getitem__, self.starts)))

    def first_set(self, column):
        """What the column has for the first stream of every group that has something there, else 0."""
        marked = array("I", compress(self.flows, map(column.__getitem__, self.flows)))
        marked.append(0)
        run = array("I", accumulate(map(bool, map(column.__getitem__, self.flows)), initial=0))
        before, after = map(run.__getitem__, self.starts), map(run.__getitem__, islice(self.starts, 1, None))
        found = map(column.__getitem__, map(marked.__getitem__, map(run.__getitem__, self.starts)))
        return list(map(operator.mul, found, map(operator.ne, before, after)))


def _by_text(marks, table, desc):
    """Groups in the order of the text their mark stands for in the table, ignoring case; those without text last."""
    places = {text: at for at, text in enumerate(sorted({text.lower() for text in table}))}
    rank = [places[text.lower()] for text in table]
    texts = list(map(table.__getitem__, marks))
    have = sorted(compress(range(len(marks)), texts), key=list(map(rank.__getitem__, marks)).__getitem__, reverse=desc)
    return have + list(compress(range(len(marks)), map(operator.not_, texts)))


def _by_address(ips, hosts, desc):
    """Groups in the order of the address of their host; those without a host last."""
    packed = list(map(ips.__getitem__, hosts))
    have = sorted(compress(range(len(hosts)), hosts), key=packed.__getitem__, reverse=desc)
    have.sort(key=list(map(len, packed)).__getitem__, reverse=desc)
    return have + list(compress(range(len(hosts)), map(operator.not_, hosts)))


def _shown_key(table, k):
    if table is None:
        return str(k)
    if isinstance(table, dict):
        return table.get(k, str(k) if k else "")
    return table[k] if k < len(table) else ""


def _listed(ips, blocklist):
    """One byte per host: 1 for an address the blocklist has."""
    if blocklist is None:
        return bytearray(len(ips))
    single = getattr(blocklist, "addresses", None)
    has = single.__contains__ if single is not None and not blocklist.networks else blocklist.__contains__
    return bytearray(map(has, ips))


def _closest(word, known):
    """The few known words nearest to one that is not: those it begins or that begin it first, then those alike."""
    word = word[:TYPED].lower()
    begun = [k for k in sorted(known) if len(k) > 1 and word and (k.startswith(word) or word.startswith(k))]
    alike = difflib.get_close_matches(word, sorted(known), CLOSEST)
    return list(dict.fromkeys(begun + alike))[:CLOSEST]


def _unknown_key(key):
    near = _closest(key, KEYS.union(NUMERIC))
    return "unknown key: %s" % key[:TYPED] + (", closest: %s" % " ".join(near) if near else "")


def _unknown_flag(val):
    near = _closest(val, FLAGS)
    return "is:%s: %s" % (val[:TYPED], "closest: " + " ".join(near) if near else "one of " + " ".join(FLAGS))


def _address_like(part):
    """Whether a text that is no address can be the beginning of one or a pattern for one."""
    if ":" in part or "." not in part:
        pieces = part.split(":")
        return len(pieces) <= 8 and all(len(piece.replace("*", "")) <= 4 or "." in piece for piece in pieces)
    pieces = part.split(".")
    return len(pieces) <= 4 and all(not piece or "*" in piece or piece.isdigit() and int(piece) <= 255 for piece in pieces)


def _hint(tok, key, op, val):
    """What to write instead of a comparison in the way of another tool."""
    key = FOREIGN.get(key, key)
    if key not in KEYS and key not in NUMERIC:
        return _unknown_key(key)
    if op in ("<", ">", "<=", ">=") and key not in NUMERIC:
        return "%s: %s takes %s:" % (tok, key, key)
    sep = ":" if key not in NUMERIC else "=" if op in ("==", "!=") else op
    return "%s: use %s%s%s%s" % (tok, "-" if op == "!=" else "", key, sep, val or "...")


def _colon_hint(tok, key, val):
    """What to write for a number key given with a colon."""
    if val.startswith(_OPERATORS):
        return "%s: use %s%s" % (tok, key, val)
    lo, dash, hi = val.partition("-")
    if dash and lo and hi:
        return "%s: use %s>=%s %s<=%s" % (tok, key, lo, key, hi)
    return "%s: use %s=%s" % (tok, key, val or "...")


def _foreign(toks):
    """Operators and word orders of other tools, caught before they turn into bare words."""
    for j, tok in enumerate(toks):
        low = tok.lower()
        after = toks[j + 1] if j + 1 < len(toks) else ""
        before = toks[j - 1].lower() if j else ""
        if low in ("&&", "&"):
            raise FilterError("%s: use and" % tok)
        if low in ("||", "|"):
            raise FilterError("%s: use or" % tok)
        if low in _OPERATORS:
            raise FilterError(_hint("%s %s %s" % (before, tok, after), before, low, after) if before and after
                              else "%s: no spaces around it, as bytes>1000" % tok)
        if low in _WORD_OPERATORS and after and (before in NUMERIC or before in FOREIGN or before in KEYS):
            raise FilterError(_hint("%s %s %s" % (before, tok, after), before, _WORD_OPERATORS[low], after))
        if low.startswith(_OPERATORS) and (before in NUMERIC or before in FOREIGN):
            raise FilterError("%s %s: use %s%s" % (before, tok, FOREIGN.get(before, before), tok))
        if low in _BPF and after and re.fullmatch(r"[0-9a-fA-F.:/-]+", after) and any(c.isdigit() for c in after):
            key = _BPF[low][1 if before == "src" else 2 if before == "dst" else 0]
            value = after.lstrip(":") if key.endswith("port") else after
            raise FilterError("%s %s: use %s:%s" % (tok, after, key, value))


def _tls_version(text):
    v = TLS.get(text.lower())
    if v is None:
        if not re.fullmatch(r"0x[0-9a-f]{1,4}", text.lower()):
            raise FilterError("tls version: %s" % text)
        v = int(text, 16)
    return v


class Session:
    def __init__(self, store, path, geo=None, blocklist=None, badfp=None, notes=(), tz="local", known=None):
        self.store = s = store
        self.path = path
        self.tz = tz if tz in ZONES else "local"
        self.reader = None
        self.capture = path
        self.searcher = Searcher(self)
        self.meta = s.meta
        self.notes = list(notes)
        n = self.n = s.n
        hosts = len(s.ips)
        self.geo = geo
        self.ip_text = _Asked(hosts, lambda h: ip_text(s.ips[h]))
        self.kind, self.link_local = _host_kinds(s.ips)
        self.host_bad = _listed(s.ips, blocklist)
        self.cc = _Asked(hosts, self._country)
        self.names = {}
        self._host_cc = None
        self._flow_cc = None
        self._host_count = None
        self.tot = _sums(s.bya, s.byb)
        self.pk = _sums(s.pka, s.pkb)
        self.dur = array("d", map(operator.sub, s.t1, s.t0))
        self.period = array("f", bytes(4 * n))
        self.badfp_labels = badfp or {}
        self.known_labels = known or {}
        self.fp_names = sorted({label for table in (self.badfp_labels, self.known_labels) for kinds in table.values()
                                for label in kinds.values()})
        resolved, self.queries = s.dns()
        self._name_streams(resolved)
        self.host_name = _Asked(hosts, lambda h: self.labels[self.host_label[h]])
        self.flags = self._first_flags()
        self._lenses()
        self.lens_counts = _flag_counts(self.flags)
        self.t_start = self.meta.get("first_ts") or 0.0
        self.t_end = self.meta.get("last_ts") or self.t_start
        self._window()
        self._orders = {}
        self._matches = {}
        self._memo = {}
        self._grouped = (None, None)
        self._convs = (None, None)
        self._hits = (None, [], False, "")
        self._keys_known = ()
        self._shapes = None
        self._sims = None
        self._exact = {}
        self._hosts = None
        self._lock = threading.RLock()

    def _country(self, h):
        """Country code of a host, looked up when it is asked for."""
        if self.geo is None or self.kind[h] != 2:
            return ""
        iso, name = self.geo.country(self.store.ips[h])
        if not iso:
            return ""
        self.names[iso] = name
        return iso

    def _host_countries(self):
        """-> (country of every host as an id, the countries): what cc: and the country column need of all hosts."""
        if self._host_cc is None:
            ids = {"": 0}
            of_host = array("H", bytes(2 * len(self.kind)))
            h = self.kind.find(2)
            while h >= 0:
                of_host[h] = ids.setdefault(self._country(h), len(ids))
                h = self.kind.find(2, h + 1)
            self._host_cc = of_host, list(ids)
        return self._host_cc

    def _flow_countries(self):
        """-> (country of every stream as an id, the countries): the server's, else the client's."""
        if self._flow_cc is None:
            of_host, countries = self._host_countries()
            s = self.store
            self._flow_cc = _first_set(array("H", map(of_host.__getitem__, s.b)),
                                       array("H", map(of_host.__getitem__, s.a))), countries
        return self._flow_cc

    def _name_streams(self, resolved):
        """labels, label: the name of every stream (SNI, Host, DNS query, else what DNS said of the server);
        own_label: the same without the names borrowed from DNS; host_label: the name DNS gave most often to every host;
        ask_stream, ask_label: every other name a stream asked DNS for, a line each."""
        s = self.store
        self.labels = [""]

        def named(text):
            self.labels.append(text)
            return len(self.labels) - 1

        label = _Once(named)
        label[""] = 0
        of_string = array("I", bytes(4 * len(s.strings)))
        for at in sorted(set(s.name) - {0}):
            of_string[at] = label[s.strings[at]]
        self.label = self.own_label = array("I", map(of_string.__getitem__, s.name))
        self.host_label = array("I", bytes(4 * len(s.ips)))
        if resolved:
            best = {ip: label[min(known.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))[0]]
                    for ip, known in resolved.items() if ip}
            self.host_label = array("I", map(best.get, s.ips, repeat(0)))
            self.label = _first_set(self.own_label, array("I", map(self.host_label.__getitem__, s.b)))
        self._name_asked(label)

    def _name_asked(self, label):
        """ask_stream, ask_label: every name a stream asked DNS for besides its own, a line each."""
        streams, names = self.store.asks()
        try:
            own = map(self.own_label.__getitem__, map(int, streams))
            other = list(compress(range(len(names)), map(operator.ne, map(label.__getitem__, names), own)))
            self.ask_stream = array("I", (int(streams[at]) for at in other))
            self.ask_label = array("I", (label[names[at]] for at in other))
        except (ValueError, IndexError, OverflowError):
            self.ask_stream = self.ask_label = array("I")

    def _name_services(self, between):
        """svcs, svc: the service of every stream.  -> a 1 for every stream on a port that is not its service's"""
        s, n = self.store, self.n
        ids = {"": 0}

        def service(key):
            ip, p, port, cport, app = key
            got = ("", False)
            if ip:
                got = shown(p, PORT_OF_CLASS[port], PORT_OF_CLASS[cport], app) if p in PORT_PROTOCOLS \
                    else (IP_PROTOCOLS.get(p, "ip/%d" % p), False)
                if not got[0]:
                    got = (IP_PROTOCOLS.get(p, str(p)), False)
            return ids.setdefault(got[0], len(ids)) | got[1] << 24

        ports, cports = (map(CLASS_OF_PORT.__getitem__, col) for col in (s.bp, s.ap))
        raw = bytearray(array("I", map(_Once(service).__getitem__, zip(between, s.proto, ports, cports, s.app))).tobytes())
        offport = int.from_bytes(raw[TOP_BYTE::4], "little")
        raw[TOP_BYTE::4] = bytes(n)
        self.svc = array("I")
        self.svc.frombytes(raw)
        self.frames = set()
        at = between.find(0)
        while at >= 0:
            text = s.strings[s.l2[at]]
            self.frames.add(text)
            self.svc[at] = ids.setdefault(text, len(ids))
            at = between.find(0, at + 1)
        self.svcs = list(ids)
        return offport

    def _first_flags(self):
        """The flags a stream has by itself; those that need the whole capture are the lenses'."""
        s, n = self.store, self.n
        tags = (int.from_bytes(self.kind, "little") | int.from_bytes(self.link_local, "little") << 2
                | int.from_bytes(self.host_bad, "little") << 3).to_bytes(len(self.kind), "little")
        of_client, of_server = (bytes(map(tags.__getitem__, col)) for col in (s.a, s.b))
        to_client, to_server = (tagged.translate(_KIND_OF_TAG) for tagged in (of_client, of_server))
        link_local, on_list = (_where(of_client, test) | _where(of_server, test)
                               for test in (lambda v: v & 4 > 0, lambda v: v & 8 > 0))
        between = to_client.translate(bytes(map(bool, range(256))))
        ip = self._ip = int.from_bytes(between, "little")
        proto, mark, fact = s.proto.tobytes(), s.mark.tobytes(), s.fact.tobytes()
        tcp, udp, icmp6 = (_where(proto, p.__eq__) for p in (6, 17, 58))
        to_special, to_outside = _where(to_server, (3).__eq__), _where(to_server, (2).__eq__)
        to_inside = ip & _where(to_server, (1).__eq__)
        noise = to_special & ~tcp | _where(proto, NOISE_IP_PROTOCOLS.__contains__)
        if udp:
            noise |= udp & (_picked(NOISY_PORT, s.bp) | _picked(NOISY_PORT, s.ap))
        masks = {
            BAD: ip & on_list,
            NOISE: ip & (noise | icmp6 & link_local) | ip ^ int.from_bytes(bytes([1]) * n, "little"),
            OFFPORT: self._name_services(between),
            EXTERNAL: ip & to_outside,
            INTERNAL: to_inside & _where(to_client, (1).__eq__),
            INBOUND: to_inside & _where(to_client, (2).__eq__),
            UNANSWERED: ip & tcp & _where(s.syn.tobytes(), lambda v: v & 1) & _where(s.fla.tobytes(), lambda v: not v & 0x10),
            DAMAGED: ip & _where(mark, lambda v: v & 1),
            LOGIN: ip & _where(mark, lambda v: v & 2 > 0),
            SELFSIGNED: ip & _where(mark, lambda v: v & 4 > 0),
            DROP: ip & (_having(fact, detect.EXECUTABLE) | _having(fact, detect.MISFIT) & to_outside),
            CERTNAME: ip & _having(fact, detect.CERTNAME),
            EXPIRED: ip & _having(fact, detect.EXPIRED),
            FRAGMENT: ip & _where(mark, lambda v: v & 8 > 0),
            TUNNEL: ip & int.from_bytes(bytes(map(bool, s.tun)), "little"),
        }
        found = _labelled(s.strings, self.badfp_labels)
        for name in FINGERPRINTS if found else ():
            column = getattr(s, name)
            listed = {i for i, text in found if _label(self.badfp_labels, name, text) is not None}
            if not listed.isdisjoint(column):
                masks[BADFP] = masks.get(BADFP, 0) | int.from_bytes(bytes(map(listed.__contains__, column)), "little")
        flags = _flag_column(masks, n)
        for text in self.frames:
            if text == OVERFLOW or text.startswith(UNREAD):
                flags[s.l2.index(s.strings.index(text))] &= ~NOISE
        return flags

    def host_count(self):
        """How many addresses the streams are between."""
        if self._host_count is None:
            seen = set(self.store.a)
            seen.update(self.store.b)
            self._host_count = len(seen - {0})
        return self._host_count

    def _window(self):
        """Timeline range that holds the bulk of the packets; a few stamped far off it are strays."""
        s = self.store
        keys, pk = s.tl_k, s.tl_pk
        self.tl_lo = self.tl_hi = 0
        if not len(keys):
            return
        total = sum(pk)
        scale = self.meta["tl_scale"]
        first, last = _bulk(keys, pk, max(total * STRAY_SHARE, min(STRAY_PACKETS, total // 10)), STRAY_GAP * scale)
        lo, hi = keys[first], keys[last]
        strays = sum(pk[:first]) + sum(pk[last + 1:])
        if strays:
            self.t_start, self.t_end = lo / scale, (hi + 1) / scale
            self.notes.append("%d packets with timestamps outside the capture window" % strays)
        self.tl_lo, self.tl_hi = lo, hi


    lens_core = 20000

    def _lenses(self):
        """Flags that need the whole capture: the slow part of opening.  dnstun and nxdomain, which need the names, are
        done here first; the rest by the core when it is there and there are enough flows (core/src/lens.rs gives what
        _lenses_py gives).  Whatever goes wrong with the core, the pass is done here."""
        self._dnstun()
        self._nxdomain()
        if self.n < self.lens_core or not self._lenses_core():
            self._lenses_py()

    def _lenses_core(self):
        """thin, rare, long, beacon, rare fingerprint, scan, upload, guess, roast, fanout, icmptun and lead by the core.
        -> it did them"""
        import shutil
        import subprocess
        import sys
        import tempfile
        from . import engine
        whole = dict(SCAN_PORTS=SCAN_PORTS, SWEEP_HOSTS=SWEEP_HOSTS, SCAN_TARGETS=SCAN_TARGETS, BEACON_MIN=BEACON_MIN,
                     BEACON_SHARED=BEACON_SHARED, RARE_FANIN=RARE_FANIN, DNS=APPS.index("dns"), NTP=APPS.index("ntp"),
                     UPLOAD_BYTES=UPLOAD_BYTES, UPLOAD_RATIO=UPLOAD_RATIO, ICMPTUN_PACKETS=ICMPTUN_PACKETS,
                     ICMPTUN_SIZE=ICMPTUN_SIZE, ICMPTUN_BYTES=ICMPTUN_BYTES, GUESS_MIN=GUESS_MIN,
                     FANOUT_HOSTS=FANOUT_HOSTS, FANOUT_FANIN=FANOUT_FANIN, SPRAY_SERVERS=SPRAY_SERVERS,
                     SPRAY_SESSIONS=SPRAY_SESSIONS, DENIED_MIN=DENIED_MIN, ROAST_SERVICES=ROAST_SERVICES)
        real = dict(BEACON_JITTER=BEACON_JITTER, THIN_SECONDS=THIN_SECONDS, THIN_RATE=THIN_RATE, GUESS_WINDOW=GUESS_WINDOW,
                    LONG_SECONDS=LONG_SECONDS, DENIED_WINDOW=DENIED_WINDOW, ROAST_WINDOW=ROAST_WINDOW)
        bits = dict(NOISE=NOISE, RARE=RARE, BEACON=BEACON, RAREFP=RAREFP, THIN=THIN, SCAN=SCAN, UNANSWERED=UNANSWERED,
                    EXTERNAL=EXTERNAL, UPLOAD=UPLOAD, ICMPTUN=ICMPTUN, INTERNAL=INTERNAL, GUESS=GUESS, FANOUT=FANOUT,
                    LEAD=LEAD, LEAD_ALONE=LEAD_ALONE, ROAST=ROAST, LONG=LONG, FACT_ROAST=detect.ROAST,
                    FACT_DENIED=detect.DENIED)
        lists = dict(PORT_PROTOCOLS=sorted(PORT_PROTOCOLS), GUESS_PORTS=GUESS_PORTS, FANOUT_PORTS=FANOUT_PORTS,
                     LEAD_PAIRS=LEAD_PAIRS, LEAD_APPS=LEAD_APPS, SPRAY_PORTS=SPRAY_PORTS)
        if not all(type(v) is int and 0 <= v < 1 << 62 for v in whole.values()) or BEACON_MIN < 2 or GUESS_MIN < 1 \
                or not all(type(v) in (int, float) and abs(v) < 1 << 53 for v in real.values()):
            return False
        work = None
        try:
            core = engine.core_path()
            if not core:
                return False
            os.makedirs(engine.CACHE, mode=0o700, exist_ok=True)
            work = tempfile.mkdtemp(prefix="lens-", dir=engine.CACHE)

            def dump(name, arr):
                if sys.byteorder == "big" and arr.itemsize > 1:
                    arr = array(arr.typecode, arr)
                    arr.byteswap()
                with open(os.path.join(work, name), "wb") as fh:
                    fh.write(arr.tobytes() if isinstance(arr, array) else bytes(arr))

            def load(name, code):
                arr = array(code)
                with open(os.path.join(work, name), "rb") as fh:
                    arr.frombytes(fh.read())
                if sys.byteorder == "big":
                    arr.byteswap()
                return arr

            dump("flags.u32", self.flags)
            dump("label.u32", self.own_label)
            dump("name.u32", self.label)
            dump("kind.u8", self.kind)
            lines = ["%s %d" % kv for kv in list(whole.items()) + list(bits.items())]
            lines += ["%s %r" % (k, float(v)) for k, v in real.items()]
            lines += ["%s %s" % (k, " ".join(map(str, v))) for k, v in lists.items()]
            with open(os.path.join(work, "limits.txt"), "w", encoding="ascii") as fh:
                fh.write("\n".join(lines) + "\n")
            res = subprocess.run([core, "lenses", self.store.folder, work], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 text=True, timeout=600)
            if res.returncode != 0 or res.stdout.strip().splitlines()[-1:] != ["OK"]:
                return False
            flags, period = load("lensed.u32", "I"), load("period.f32", "f")
            if len(flags) != self.n or len(period) != self.n:
                return False
            self.flags[:] = flags
            self.period[:] = period
            return True
        except Exception:
            return False
        finally:
            if work:
                shutil.rmtree(work, ignore_errors=True)

    def _lenses_py(self):
        """The whole pass here.  Written as passes over id lists."""
        s, n, flags = self.store, self.n, self.flags
        A, B, BP, P = s.a, s.b, s.bp, s.proto
        kind, label = self.kind, self.own_label
        ip = [i for i in range(n) if A[i]]
        quiet = [i for i in ip if not flags[i] & NOISE]
        ext = [i for i in quiet if flags[i] & EXTERNAL]
        port = [i for i in quiet if P[i] in PORT_PROTOCOLS]
        app, dns, ntp = s.app, APPS.index("dns"), APPS.index("ntp")

        dur, pk, tot = self.dur, self.pk, self.tot
        for i in port:
            if dur[i] >= THIN_SECONDS and pk[i] >= 4 and tot[i] / dur[i] < THIN_RATE:
                flags[i] |= THIN

        visits = [i for i in ext if not (app[i] == dns and BP[i] == 53 or app[i] == ntp and BP[i] == 123)]
        fan_ip = Counter(p >> 32 for p in {(B[i] << 32) | A[i] for i in ext})
        fan_name = Counter(p >> 32 for p in {(label[i] << 32) | A[i] for i in ext if label[i] and app[i] != dns})
        for i in visits:
            lab = label[i]
            if fan_ip[B[i]] <= RARE_FANIN and (not lab or fan_name[lab] <= RARE_FANIN):
                flags[i] |= RARE
                if P[i] in PORT_PROTOCOLS and dur[i] >= LONG_SECONDS:
                    flags[i] |= LONG

        t0, name, hosts = s.t0, self.label, len(s.ips)
        targets = hosts + len(self.labels)
        keys = [((A[i] * targets + (hosts + name[i] if name[i] and app[i] != dns else B[i])) << 24) | (BP[i] << 8) | P[i]
                for i in port]
        often = {k for k, c in Counter(keys).items() if c >= BEACON_MIN}
        if often:
            groups = {}
            for i, k in zip(port, keys):
                if k in often:
                    groups.setdefault(k, []).append(i)
            steady = {}
            for k, ids in groups.items():
                pace = _pace(sorted(t0[i] for i in ids))
                if pace and pace[1] <= BEACON_JITTER:
                    steady[k] = pace[0]
            clients = Counter(k % (targets << 24) for k in steady)
            for k, mid in steady.items():
                if clients[k % (targets << 24)] <= BEACON_SHARED:
                    for i in groups[k]:
                        if app[i] != ntp or BP[i] != 123:
                            flags[i] |= BEACON
                            self.period[i] = mid

        ja4, ja3 = s.ja4, s.ja3
        fps = [ja4[i] or ja3[i] for i in ip]
        pairs = {(f << 32) | A[i] for i, f in zip(ip, fps) if f}
        if len({p & 0xFFFFFFFF for p in pairs}) >= 3:
            users = Counter(p >> 32 for p in pairs)
            for i, f in zip(ip, fps):
                if f and users[f] == 1 and flags[i] & EXTERNAL:
                    flags[i] |= RAREFP

        fails_pair, fails_port, fails_client = {}, {}, {}
        for i in ip:
            if flags[i] & UNANSWERED:
                fails_pair.setdefault((A[i], B[i]), []).append(i)
                fails_port.setdefault((A[i], BP[i]), []).append(i)
                fails_client.setdefault(A[i], []).append(i)
        for ids in fails_client.values():
            if len({(B[i], BP[i]) for i in ids}) >= SCAN_TARGETS:
                for i in ids:
                    flags[i] |= SCAN
        for ids in fails_pair.values():
            if len({BP[i] for i in ids}) >= SCAN_PORTS:
                for i in ids:
                    flags[i] |= SCAN
        for ids in fails_port.values():
            if len({B[i] for i in ids}) >= SWEEP_HOSTS:
                for i in ids:
                    flags[i] |= SCAN

        bya, byb = s.bya, s.byb
        out = {}
        for i in quiet:
            a, b = A[i], B[i]
            if kind[b] == 2 and kind[a] == 1:
                k, up, down = (a, b), bya[i], byb[i]
            elif kind[a] == 2 and kind[b] == 1:
                k, up, down = (b, a), byb[i], bya[i]
            else:
                continue
            g = out.get(k)
            if g is None:
                out[k] = [up, down, [i]]
            else:
                g[0] += up
                g[1] += down
                g[2].append(i)
        for (inside, _), (up, down, ids) in out.items():
            if up >= UPLOAD_BYTES and up >= UPLOAD_RATIO * down:
                for i in ids:
                    if (bya[i] > byb[i]) == (A[i] == inside):
                        flags[i] |= UPLOAD

        pka, pkb = s.pka, s.pkb
        answered = [i for i in ip if P[i] == 6 and pkb[i] and not flags[i] & UNANSWERED]
        tries = {}
        for i in answered:
            if BP[i] in GUESS_PORTS:
                tries.setdefault((A[i], B[i], BP[i]), []).append(i)
        for ids in tries.values():
            if len(ids) >= GUESS_MIN:
                starts = sorted(t0[i] for i in ids)
                if any(starts[k + GUESS_MIN - 1] - starts[k] <= GUESS_WINDOW for k in range(len(starts) - GUESS_MIN + 1)):
                    for i in ids:
                        flags[i] |= GUESS
        spread = {}
        for (a, _, p), ids in tries.items():
            if p in SPRAY_PORTS and len(ids) <= SPRAY_SESSIONS:
                spread.setdefault((a, p), []).append(ids)
        for servers in spread.values():
            if len(servers) >= SPRAY_SERVERS:
                for i in chain.from_iterable(servers):
                    flags[i] |= GUESS
        for i in _crowded(self._refusals(ip), DENIED_MIN, DENIED_WINDOW):
            flags[i] |= GUESS
        for i in _crowded(self._tickets(ip), ROAST_SERVICES, ROAST_WINDOW):
            flags[i] |= ROAST

        admin = [i for i in answered if BP[i] in FANOUT_PORTS and flags[i] & INTERNAL]
        fan_in = Counter(served[:2] for served in {(B[i], BP[i], A[i]) for i in admin})
        few = [i for i in admin if fan_in[(B[i], BP[i])] <= FANOUT_FANIN]
        reach = Counter(p >> 32 for p in {(A[i] << 32) | B[i] for i in few})
        for i in few:
            if reach[A[i]] >= FANOUT_HOSTS:
                flags[i] |= FANOUT

        for i in quiet:
            if P[i] in (1, 58) and pk[i] >= ICMPTUN_PACKETS:
                lopsided = False
                if pka[i] >= 5 and pkb[i] >= 5:
                    ma, mb = bya[i] / pka[i], byb[i] / pkb[i]
                    lopsided = abs(ma - mb) > 0.25 * max(ma, mb) and tot[i] >= ICMPTUN_BYTES
                if tot[i] >= ICMPTUN_SIZE * pk[i] or lopsided:
                    flags[i] |= ICMPTUN

        lead = _Once(_leads)
        for i in quiet:
            if lead[flags[i]] or flags[i] & EXTERNAL and app[i] in LEAD_APPS:
                flags[i] |= LEAD

    def _dnstun(self):
        """dnstun: many long, different names asked for under one domain, each carrying more than a hash."""
        flags = self.flags
        lookups, domains = self._asked_names()
        tunnels = set()
        for subs in filter(_tunnelled, domains.values()):
            tunnels.update(chain.from_iterable(subs.values()))
        for streams, names in lookups if tunnels else ():
            for i in compress(streams, map(tunnels.__contains__, names)):
                flags[i] |= DNSTUN

    def _refusals(self, streams):
        """Those of the streams a login was refused in: ((client, server), time, stream, stream)"""
        s = self.store
        return [((s.a[i], s.b[i]), s.t0[i], i, i) for i in streams if s.fact[i] & detect.DENIED]

    def _tickets(self, streams):
        """Those of the streams that asked for a ticket with RC4 alone: (client, time, service, stream)"""
        s, service = self.store, self.own_label
        return [(s.a[i], s.t0[i], service[i], i) for i in streams if s.fact[i] & detect.ROAST and service[i]]

    def _nxdomain(self):
        """nxdomain: many different names one client asked for that do not exist, within a short while."""
        for i in _crowded(self._failures(), NXDOMAIN_NAMES, NXDOMAIN_WINDOW):
            self.flags[i] |= NXDOMAIN

    def _failures(self, client=None):
        """The names that failed, of one client or of all: (client, time, name, stream).  A stream that asked for
        several is taken to have done so evenly while it lasted."""
        s = self.store
        failing = (_having(s.fact.tobytes(), detect.NXDOMAIN) & self._ip).to_bytes(self.n, "little")
        asked = {i: [self.own_label[i]] for i in compress(range(self.n), failing) if client is None or s.a[i] == client}
        for at in compress(range(len(self.ask_stream)), map(asked.__contains__, self.ask_stream)) if asked else ():
            asked[self.ask_stream[at]].append(self.ask_label[at])
        failed = _Once(self._name_failed)
        return [(s.a[i], s.t0[i] + self.dur[i] * k / len(names), name, i) for i, names in asked.items()
                for k, name in enumerate(names) if failed[name]]

    def _name_failed(self, label):
        """A name that does not exist and is not another one tried with a search domain behind it."""
        name = self.labels[label]
        if not self.queries.get(name, (0, 0))[1] or not detect.failed_name(name):
            return False
        parts = name.split(".")
        return not any(".".join(parts[:k]) in self.queries for k in range(2, len(parts)))

    def _lookups(self):
        """-> (the DNS streams between addresses, the name of each), (those that asked for more, another name of each)"""
        dns = (_where(self.store.app.tobytes(), APPS.index("dns").__eq__) & self._ip).to_bytes(self.n, "little")
        streams = array("I", compress(range(self.n), dns))
        more = bytes(map(dns.__getitem__, self.ask_stream))
        return (streams, array("I", map(self.own_label.__getitem__, streams))), \
            (array("I", compress(self.ask_stream, more)), array("I", compress(self.ask_label, more)))

    def _asked_names(self):
        """-> (what _lookups gives, {domain: {what stands before it in a name DNS was asked for: the names}})"""
        lookups = self._lookups()
        domains = {}
        for name in set(lookups[0][1]).union(lookups[1][1]) - {0}:
            got = _parted(self.labels[name])
            if got:
                domains.setdefault(got[0], {}).setdefault(got[1], []).append(name)
        return lookups, domains

    def _askers(self, names):
        """The streams that asked DNS for one of the names (labels) besides their own."""
        return frozenset(compress(self.ask_stream, map(names.__contains__, self.ask_label)))

    def evidence(self, i):
        """Why stream i has its flags, a short line for each that can say: worked out for this stream when asked."""
        flags = self.flags[i]
        lines = ((name, getattr(self, "_why_" + name)(i)) for name in EVIDENCE if flags & FLAGS[name])
        return ["%s: %s" % line for line in lines if line[1]] + self._labels_of(i)

    def _labels_of(self, i):
        """What the lists say about the fingerprints of stream i, the bad ones first."""
        s = self.store
        bad, known = [], []
        for kind in FINGERPRINTS:
            text = s.strings[getattr(s, kind)[i]]
            if not text:
                continue
            short = "%s %s" % (kind, text if len(text) < 10 else text[:8] + "…")
            label = _label(self.badfp_labels, kind, text)
            if label is not None:
                bad.append(("badfp: %s %s" % (short, label)).rstrip())
            label = _label(self.known_labels, kind, text)
            if label:
                known.append("%s: %s" % (short, label))
        return bad + known

    def _fp_named(self, value):
        """The string ids of each kind of fingerprint whose label matches.  -> [(kind, ids)]"""
        tables = (self.badfp_labels, self.known_labels)
        names = set(map(self.fp_names.__getitem__, self._text_ids(self.fp_names, value)))
        found = self._cached("labelled", lambda: _labelled(self.store.strings, *tables)) if names else ()
        wanted = ((kind, frozenset(i for i, text in found if any(_label(table, kind, text) in names for table in tables)))
                  for kind in FINGERPRINTS)
        return [(kind, ids) for kind, ids in wanted if ids]

    def _mates(self, i, bit):
        """The streams of the same client that have the flag."""
        flags = self.flags
        return [j for j in _places(self.store.a, self.store.a[i]) if flags[j] & bit]

    def _why_beacon(self, i):
        s, name, flags, dns = self.store, self.label, self.flags, APPS.index("dns")
        def named(j):
            return 0 if s.app[j] == dns else name[j]

        to_target = _places(name, name[i]) if named(i) else _places(s.b, s.b[i])
        same = [j for j in to_target if named(j) == named(i) and flags[j] & BEACON and s.bp[j] == s.bp[i]
                and s.proto[j] == s.proto[i]]
        own = sorted(s.t0[j] for j in same if s.a[j] == s.a[i])
        pace = _pace(own) if len(own) > 1 else None
        if not pace:
            return ""
        every = format(round(pace[0]), ",") if pace[0] >= 10 else "%.1f" % pace[0]
        return "every %s s, %s, jitter %d %%, %s" % (every, _many(len(own), "time"), round(100 * pace[1]),
                                                     _many(len({s.a[j] for j in same}), "client"))

    def _why_rare(self, i):
        s, flags, lab = self.store, self.flags, self.own_label[i]
        visits = [j for j in _places(s.b, s.b[i]) if flags[j] & (EXTERNAL | NOISE) == EXTERNAL]
        text = "reached by " + _many(len({s.a[j] for j in visits}), "client")
        if lab:
            dns = APPS.index("dns")
            named = [j for j in _places(self.own_label, lab) if flags[j] & (EXTERNAL | NOISE) == EXTERNAL and s.app[j] != dns]
            text += " (name by %d)" % len({s.a[j] for j in named})
        return text

    def _why_rarefp(self, i):
        return "fingerprint used by 1 client"

    def _why_thin(self, i):
        return "open %s, %s, %d B/s" % (_lasting(self.dur[i]), _many(self.pk[i], "packet"), self.tot[i] / self.dur[i])

    def _why_scan(self, i):
        s = self.store
        fails = self._mates(i, UNANSWERED)
        ports = len({s.bp[j] for j in fails if s.b[j] == s.b[i]})
        hosts = len({s.b[j] for j in fails if s.bp[j] == s.bp[i]})
        if ports >= SCAN_PORTS:
            return "%s on 1 host unanswered" % _many(ports, "port")
        if hosts >= SWEEP_HOSTS:
            return "%s on port %d unanswered" % (_many(hosts, "host"), s.bp[i])
        return "%s unanswered" % _many(len({(s.b[j], s.bp[j]) for j in fails}), "target")

    def _why_upload(self, i):
        s = self.store
        a, b = s.a[i], s.b[i]
        inside = a if self.kind[a] == 1 else b
        up = down = streams = 0
        for j in _places(s.a, a) + _places(s.a, b):
            if (s.a[j], s.b[j]) in ((a, b), (b, a)) and not self.flags[j] & NOISE:
                up += s.bya[j] if s.a[j] == inside else s.byb[j]
                down += s.byb[j] if s.a[j] == inside else s.bya[j]
                streams += 1
        return "sent %s, got %s (%dx), %s" % (_size(up), _size(down), up // max(down, 1), _many(streams, "stream"))

    def _why_dnstun(self, i):
        lookups, domains = self._cached("asked names", self._asked_names)
        names = [self.own_label[i]] + [self.ask_label[at] for at in _places(self.ask_stream, i)]
        parts = filter(None, map(_parted, map(self.labels.__getitem__, names)))
        got = next((got for got in parts if _tunnelled(domains.get(got[0], ()))), None)
        if not got:
            return ""
        subs = domains[got[0]]
        under = set(chain.from_iterable(subs.values()))
        clients = {self.store.a[j] for streams, asked in lookups for j in compress(streams, map(under.__contains__, asked))}
        return "%s under %s, %d chars each, %d B a name, %s" % (
            _many(len(subs), "name"), got[0], round(sum(map(len, subs)) / len(subs)), round(_carried(subs)),
            _many(len(clients), "client"))

    def _why_icmptun(self, i):
        s = self.store
        out, back = (format(by // pk if pk else 0, ",") for by, pk in ((s.bya[i], s.pka[i]), (s.byb[i], s.pkb[i])))
        return "%s, %s B a packet out, %s B back" % (_many(self.pk[i], "packet"), out, back)

    def _why_guess(self, i):
        s = self.store
        mates = self._mates(i, GUESS)
        refused, lasted = _fullest(self._refusals(j for j in mates if s.b[j] == s.b[i]), DENIED_WINDOW, i)
        if refused >= DENIED_MIN:
            return "%s refused in %s" % (_many(refused, "login"), _lasting(lasted))
        starts = sorted(s.t0[j] for j in mates if s.b[j] == s.b[i] and s.bp[j] == s.bp[i])
        if len(starts) <= SPRAY_SESSIONS:
            return self._why_spray(i, mates)
        text = "%s to %s" % (_many(len(starts), "session"), self.svcs[self.svc[i]] or "port %d" % s.bp[i])
        if starts[-1] - starts[0] <= GUESS_WINDOW or len(starts) < GUESS_MIN:
            return "%s in %s" % (text, _lasting(starts[-1] - starts[0]))
        least = min(starts[k + GUESS_MIN - 1] - starts[k] for k in range(len(starts) - GUESS_MIN + 1))
        return "%s, %d of them in %s" % (text, GUESS_MIN, _lasting(least))

    def _why_spray(self, i, mates):
        s = self.store
        tries = Counter(s.b[j] for j in mates if s.bp[j] == s.bp[i])
        few = [s.t0[j] for j in mates if s.bp[j] == s.bp[i] and tries[s.b[j]] <= SPRAY_SESSIONS]
        servers = sum(1 for times in tries.values() if times <= SPRAY_SESSIONS)
        return "%s tried on %s in %s" % (_many(servers, "server"), self.svcs[self.svc[i]] or "port %d" % s.bp[i],
                                         _lasting(max(few) - min(few)))

    def _why_drop(self, i):
        s = self.store
        program = s.fact[i] & detect.EXECUTABLE
        if APPS[s.app[i]] in ("smb", "netbios"):
            return "program written over SMB"
        magic, kind = self._sent_as(i)
        what = "program" if program else "MZ" if magic == b"MZ" else "archive" if magic else "other content"
        if not kind:
            kind = "text or media" if s.fact[i] & detect.MISFIT else ""
        return "%s sent%s" % (what, " as " + kind if kind else "")

    def _sent_as(self, i):
        """-> (the first two bytes, the stated type) of the first answer of stream i that made it a drop"""
        if self.reader is None:
            return b"", ""
        from . import extract
        said = extract.read(self, self.reader, i, READ_FOR_TYPE).data[1]
        for head in re.finditer(rb"HTTP/1\.[01] [2-5][0-9]{2}.*?\r?\n\r?\n", said, re.DOTALL):
            kind, encoded, chunked = detect.body_kind(head.group().lower())
            at = said.find(b"\n", head.end()) + 1 if chunked else head.end()
            if detect.body_facts(said[at:at + 4096], kind, encoded):
                stated = re.search(rb"(?i)\ncontent-type:[ \t]*([!-:<-~]+)", head.group())
                return said[at:at + 2], stated.group(1).decode("ascii")[:TYPED] if stated else ""
        return b"", ""

    def _why_certname(self, i):
        return "asked for %s, certificate for another" % self.labels[self.own_label[i]]

    def _why_expired(self, i):
        return "certificate outside its dates"

    def _why_nxdomain(self, i):
        names, lasted = _fullest(self._failures(self.store.a[i]), NXDOMAIN_WINDOW, i)
        return "%s failed in %s" % (_many(names, "name"), _lasting(lasted))

    def _why_roast(self, i):
        services, lasted = _fullest(self._tickets(self._mates(i, ROAST)), ROAST_WINDOW, i)
        return "%s asked with RC4 in %s" % (_many(services, "service"), _lasting(lasted))

    def _why_long(self, i):
        return "open %s, %s" % (_lasting(self.dur[i]), _many(self.pk[i], "packet"))

    def _why_login(self, i):
        flags = self.flags[i]
        where = [text for flag, text in ((OFFPORT, "off its port"), (EXTERNAL, "to outside")) if flags & flag]
        return ", ".join([self.svcs[self.svc[i]] or "port %d" % self.store.bp[i]] + where)

    def _why_lead(self, i):
        app = self.store.app[i]
        return "%s to outside" % APP_NAMES[APPS[app]] if app in LEAD_APPS and self.flags[i] & EXTERNAL else ""

    def _why_fanout(self, i):
        s = self.store
        mates = self._mates(i, FANOUT)
        services = dict.fromkeys(self.svcs[self.svc[j]] or str(s.bp[j]) for j in sorted(mates, key=s.bp.__getitem__))
        starts = [s.t0[j] for j in mates]
        return "%s on %s in %s" % (_many(len({s.b[j] for j in mates}), "host"), ", ".join(services),
                                   _lasting(max(starts) - min(starts)))


    def _ip_ids(self, value, strict=False):
        """Hosts whose address a value names: addresses, networks, beginnings and patterns, with commas between.
        Strict, a part that can be none of them is an error."""
        out = set()
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                if "/" in part:
                    net = ipaddress.ip_network(part, strict=False)
                    size = 4 if net.version == 4 else 16
                    out.update(h for h, ip in enumerate(self.store.ips)
                               if len(ip) == size and ipaddress.ip_address(ip) in net)
                else:
                    if self._hosts is None:
                        self._hosts = {ip: h for h, ip in enumerate(self.store.ips) if ip}
                    h = self._hosts.get(ipaddress.ip_address(part).packed)
                    if h is not None:
                        out.add(h)
                continue
            except ValueError:
                if strict and ("/" in part or not _address_like(part)):
                    raise FilterError("not an address: %s" % part[:2 * TYPED])
            pat = part.lower()
            texts = map(ip_text, self.store.ips)
            fits = map(_glob(pat), texts) if "*" in pat else map(operator.methodcaller("startswith", pat), texts)
            out.update(compress(range(1, len(self.store.ips)), islice(fits, 1, None)))
        return frozenset(out)

    def _text_ids(self, table, value):
        """Ids of the texts that match: ``=x`` exactly, ``a*b`` as a pattern, anything else as a part."""
        out = set()
        for raw in _alts(value):
            pat = raw.lower()
            if pat.startswith("="):
                index = self._exact.get(id(table))
                if index is None:
                    index = self._exact[id(table)] = {}
                    for i, text in enumerate(table):
                        if text:
                            index.setdefault(text.lower(), []).append(i)
                ids = index.get(pat[1:], ())
                same = [i for i in ids if table[i] == raw[1:]]
                out.update(same or ids)
            elif "*" in pat:
                glob = _glob(pat)
                out.update(i for i, text in enumerate(table) if text and glob(text.lower()))
            elif pat:
                out.update(i for i, text in enumerate(table) if text and pat in text.lower())
        return frozenset(out)

    def _ports(self, value):
        out = set()
        for part in value.split(","):
            lo, dash, hi = part.partition("-")
            try:
                lo = int(lo)
                hi = int(hi) if hi else 65535 if dash else lo
            except ValueError:
                raise FilterError("bad port: %s" % part)
            if not 0 <= lo <= hi <= 65535:
                raise FilterError("bad port: %s" % part)
            out.update(range(lo, hi + 1))
        return frozenset(out)

    def _midnight(self, east):
        """When the capture's first day began in a zone (seconds east of UTC; None: the session's own)."""
        if east is None and self.tz != "utc":
            day = time.localtime(self.t_start)
            return time.mktime((day.tm_year, day.tm_mon, day.tm_mday, 0, 0, 0, 0, 0, -1))
        east = east or 0
        return (self.t_start + east) // DAY * DAY - east

    def _clock(self, text, east=None):
        """A moment as written: seconds into the capture, or a time of its first day in the zone it names, else in
        the one given, else in the session's.  -> (seconds since 1970, the zone it named)"""
        if ":" not in text:
            return self.t_start + _number(text, TIME_UNITS), None
        m = _CLOCK.fullmatch(text)
        try:
            hour, minute, second = (float(part or 0) for part in m.groups()[:3]) if m else (24, 0, 0)
            named = _east(m.group(4)) if m else None
            if hour > 23 or minute > 59 or second >= 60:
                raise ValueError(text)
            return self._midnight(east if named is None else named) + hour * 3600 + minute * 60 + second, named
        except (ValueError, OverflowError, OSError):
            raise FilterError("bad time: %s" % text)

    def _on_its_day(self, lo, hi):
        """Times of day that end before the capture begins mean the day after, when the capture gets that far;
        a range that begins after its end and comes from the night before means that night."""
        last = lo if hi == float("inf") else hi
        shift = 0
        if last < self.t_start and lo + DAY <= self.t_end:
            shift = DAY
        elif lo > self.t_end and last - DAY >= self.t_start:
            shift = -DAY
        return lo + shift, hi + shift

    def _two_moments(self, first, last):
        """The ends of a range, a zone named at one end being that of both; None when they are not two moments."""
        try:
            lo, zone = self._clock(first)
            hi, named = self._clock(last, zone) if last else (float("inf"), None)
            if zone is None and named is not None:
                lo = self._clock(first, named)[0]
        except FilterError:
            return None
        return lo, hi + DAY if hi < lo and ":" in last else hi

    def _span(self, val):
        """What t: asks for: one moment, or two around a - (not one that belongs to a zone).  -> (first, last)"""
        ends = None
        for at in islice((at for at, c in enumerate(val) if c == "-"), 3):
            ends = ends or self._two_moments(val[:at], val[at + 1:])
        if ends is None:
            lo = self._clock(val)[0]
            ends = lo, lo + 1.0
        if ends[1] < ends[0]:
            raise FilterError("t:%s: end before start" % val)
        return self._on_its_day(*ends)

    def _term(self, tok, ns):
        def const(v):
            name = "c%d" % len(ns)
            ns[name] = v
            return name

        tok = _bare(tok)
        if not tok:
            raise FilterError("empty term")
        m = _COMPARISON.match(tok)
        if m:
            key, op, val = m.group(1).lower(), m.group(2), m.group(3)
            if op in ("==", "!=") or not (key in NUMERIC or key in ("tls", "t", "time")):
                raise FilterError(_hint(tok, key, op, val))
            if not val:
                raise FilterError("nothing after %s%s" % (key, op))
            op = "==" if op == "=" else op
            if key in ("t", "time"):
                moment = self._clock(val)[0]
                c = const(self._on_its_day(moment, moment)[0])
                if op == "==":
                    return "(t0[i] <= %s and t1[i] >= %s)" % (c, c)
                return "(t1[i] >= %s)" % c if op[0] == ">" else "(t0[i] <= %s)" % c
            if key == "tls":
                return "(tlsv[i] and tlsv[i] %s %d)" % (op, _tls_version(val))
            num = const(_number(val, TIME_UNITS if key in ("dur", "period") else UNITS))
            if key == "port":
                return "(bp[i] %s %s or ap[i] %s %s)" % (op, num, op, num)
            return "(%s %s %s)" % ("%s[i]" % NUMERIC[key] if NUMERIC[key] else "i", op, num)
        key, sep, val = tok.partition(":")
        key = key.lower()
        if sep and key not in KEYS:
            if key in NUMERIC:
                raise FilterError(_colon_hint(tok, key, val))
            try:
                ipaddress.ip_network(tok, strict=False)
            except ValueError:
                raise FilterError(_unknown_key(key))
            sep = ""
        if not sep:
            if key in FOREIGN:
                raise FilterError("%s: use %s:" % (tok, FOREIGN[key]))
            ips, labels, strs, svcs = self._ip_ids(tok), self._text_ids(self.labels, tok), \
                self._text_ids(self.store.strings, tok), self._text_ids(self.svcs, tok)
            parts = []
            if key in APPS[1:]:
                parts.append("app[i] == %d" % APPS.index(key))
            if key in TRANSPORTS:
                parts.append("(a[i] and proto[i] == %d)" % TRANSPORTS[key])
            if ips:
                c = const(ips)
                parts.append("a[i] in %s or b[i] in %s" % (c, c))
            if labels:
                parts.append("label[i] in %s" % const(labels))
            askers = self._askers(labels)
            if askers:
                parts.append("i in %s" % const(askers))
            if svcs:
                parts.append("svc[i] in %s" % const(svcs))
            if strs:
                c = const(strs)
                parts.append(" or ".join("%s[i] in %s" % (col, c) for col in FINGERPRINTS + ("tun",)))
            return "(%s)" % " or ".join(parts) if parts else "False"
        if not val:
            raise FilterError("is: one of " + " ".join(FLAGS) if key == "is" else "nothing after %s:" % key)
        if key in pattern.KINDS:
            try:
                spec = pattern.parse(key, val)
            except pattern.PatternError as exc:
                raise FilterError(str(exc))
            return "(i in %s)" % const(self.searcher.flows(spec))
        if key == "shape":
            want = set()
            for v in val.split(","):
                if not re.fullmatch(r"[0-9a-fA-F]{1,16}", v):
                    raise FilterError("shape: %s" % v)
                want.add(int(v, 16))
            return "(i in %s)" % const(frozenset(i for i, v in enumerate(self.shapes()) if v in want))
        if key == "sim":
            if not re.fullmatch(r"[0-9a-fA-F]{%d}" % (2 * simsig.BINS), val):
                raise FilterError("sim: %s" % val)
            want = bytes.fromhex(val)
            index = self.sims()
            return "(i in %s)" % const(frozenset(i for sig in simsig.near([want], index).get(want, ()) for i in index[sig]))
        if key in ("ip", "client", "server", "src", "dst"):
            if not re.fullmatch(r"[0-9a-fA-F.:*/,]+", val):
                raise FilterError("%s: takes an address, as 10.0.0.1 10.0.0.0/8 10.0.*; a name goes in name:" % key)
            c = const(self._ip_ids(val, True))
            if key == "ip":
                return "(a[i] in %s or b[i] in %s)" % (c, c)
            return "(%s[i] in %s)" % ("a" if key in ("client", "src") else "b", c)
        if key == "tun":
            c = const(self._ip_ids(val))
            return "(tun[i] in %s or ta[i] in %s or tb[i] in %s)" % (const(self._text_ids(self.store.strings, val)), c, c)
        if key == "vlan":
            return "(vlan[i] in %s)" % const(self._ports(val))
        if key == "tid":
            ids = val.split(",")
            if not all(v.isascii() and v.isdigit() and len(v) <= 10 for v in ids):
                raise FilterError("tid: %s" % val)
            return "(tid[i] in %s)" % const(frozenset(int(v) + 1 for v in ids))
        if key in ("port", "cport", "sport", "dport"):
            if val.startswith(_OPERATORS):
                raise FilterError(_colon_hint(tok, key, val))
            c = const(self._ports(val))
            if key == "port":
                return "(bp[i] in %s or ap[i] in %s)" % (c, c)
            return "(%s[i] in %s)" % ("ap" if key in ("cport", "sport") else "bp", c)
        if key == "proto":
            wanted = {v.lower() for v in val.split(",") if v}
            nums = frozenset([TRANSPORTS[v] for v in wanted if v in TRANSPORTS]
                             + [int(v) for v in wanted if v.isascii() and v.isdigit() and len(v) <= 3])
            l2 = frozenset(i for i, text in enumerate(self.store.strings)
                           if text and any(w in text.lower() for w in wanted))
            self._check_proto(wanted)
            return "((a[i] and proto[i] in %s) or (not a[i] and l2[i] in %s))" % (const(nums), const(l2))
        if key == "svc":
            return "(svc[i] in %s)" % const(self._text_ids(self.svcs, val))
        if key == "app":
            wanted = [v for v in val.lower().split(",") if v]
            if not wanted or not all(v in APPS[1:] for v in wanted):
                raise FilterError("app: %s" % val)
            return "(app[i] in %s)" % const(frozenset(APPS.index(v) for v in wanted))
        if key in ("name", "sni", "host"):
            names = self._text_ids(self.labels, val)
            askers = self._askers(names) if key == "name" else ()
            return "(%s[i] in %s%s)" % ("label" if key == "name" else "own", const(names),
                                        " or i in %s" % const(askers) if askers else "")
        if key == "domain":
            wanted = {v.lower().lstrip("=") for v in _alts(val)}
            return "(label[i] in %s)" % const(frozenset(compress(count(), map(wanted.__contains__, map(_domain, self.labels)))))
        if key == "end":
            wanted = {v for v in val.lower().split(",") if v}
            if not wanted or not wanted.issubset(ENDINGS[1:]):
                raise FilterError("end: one of " + " ".join(dict.fromkeys(ENDINGS[1:])))
            return "(ending[i] in %s)" % const(frozenset(compress(count(), map(wanted.__contains__, ENDINGS))))
        if key == "cc":
            wanted = {v.upper() for v in val.split(",") if v}
            if not all(v == "*" or re.fullmatch("[A-Z]{2}", v) for v in wanted):
                raise FilterError("cc: two letters, as cc:SE")
            of_host, countries = self._host_countries()
            asked = {j for j, v in enumerate(countries) if v and (v in wanted or "*" in wanted)}
            c = const(frozenset(compress(range(len(of_host)), map(asked.__contains__, of_host))))
            return "(a[i] in %s or b[i] in %s)" % (c, c)
        if key in FINGERPRINTS:
            return "(%s[i] in %s)" % (key, const(self._text_ids(self.store.strings, val)))
        if key == "fp":
            c = const(self._text_ids(self.store.strings, val))
            return "(%s)" % " or ".join("%s[i] in %s" % (col, c) for col in FINGERPRINTS)
        if key == "fpname":
            parts = ["%s[i] in %s" % (kind, const(ids)) for kind, ids in self._fp_named(val)]
            return "(%s)" % " or ".join(parts) if parts else "False"
        if key == "tls":
            return "(tlsv[i] in %s)" % const(frozenset(_tls_version(v) for v in val.split(",") if v))
        if key == "is":
            if val.lower() in FLAGS:
                return "(flags[i] & %d)" % FLAGS[val.lower()]
            if val.lower() in APPS[1:]:
                return "(app[i] == %d)" % APPS.index(val.lower())
            raise FilterError(_unknown_flag(val))
        if key in ("t", "time"):
            lo, hi = self._span(val)
            return "(t1[i] >= %s and t0[i] <= %s)" % (const(lo), const(hi))
        return self._rows(key, val, const)

    def _rows(self, key, val, const):
        """stream: and flow: a list of row numbers and ranges of them."""
        ones, spans = set(), []
        for part in val.split(","):
            lo, dash, hi = part.partition("-")
            if not all(v.isascii() and v.isdigit() and len(v) <= 12 for v in (lo, hi) if v or dash) or not lo:
                raise FilterError("%s: numbers as 3,5,9 or 0-3" % key)
            if dash and int(hi) < int(lo):
                raise FilterError("%s:%s: end before start" % (key, part))
            if dash:
                spans.append("%s <= i <= %s" % (const(int(lo)), const(int(hi))))
            else:
                ones.add(int(lo))
        return "(%s)" % " or ".join(["i in %s" % const(frozenset(ones))] + spans)

    def _check_proto(self, wanted):
        """proto: names a transport or a frame type; a service or a payload name is told where it belongs."""
        for v in wanted:
            if v in TRANSPORTS or (v.isascii() and v.isdigit() and len(v) <= 3) \
                    or any(v in name.lower() for name in self.frames.union(ETHERTYPES.values(), ("LLC",))):
                continue
            if v in APPS[1:]:
                raise FilterError("proto:%s: use app:%s" % (v, v))
            if any(v == name.lower() for name in self.svcs) or v in SERVICE_NAMES:
                raise FilterError("proto:%s: use svc:%s" % (v, v))
            raise FilterError("proto:%s: %s" % (v, PROTO_HINTS.get(v, "tcp, udp, icmp or a number")))

    def _compile(self, q):
        """Filter text -> Python expression over ``i`` plus its constants."""
        toks = _tokens(q)
        _foreign(toks)
        ns = {}
        pos = 0

        def parse_or(depth):
            nonlocal pos
            parts = [parse_and(depth)]
            while pos < len(toks) and toks[pos].lower() == "or":
                pos += 1
                parts.append(parse_and(depth))
            return parts[0] if len(parts) == 1 else "(%s)" % " or ".join(parts)

        def parse_and(depth):
            nonlocal pos
            parts = []
            while pos < len(toks) and toks[pos] != ")" and toks[pos].lower() != "or":
                if toks[pos].lower() == "and":
                    pos += 1
                    if not parts or pos >= len(toks) or toks[pos] == ")" or toks[pos].lower() in ("or", "and"):
                        raise FilterError("and: a term on each side")
                    continue
                parts.append(parse_unary(depth))
            if not parts:
                raise FilterError("empty expression")
            return "(%s)" % " and ".join(parts)

        def parse_unary(depth):
            nonlocal pos
            if depth > MAX_DEPTH:
                raise FilterError("too deeply nested")
            tok = toks[pos]
            if tok == "(":
                pos += 1
                inner = parse_or(depth + 1)
                if pos >= len(toks) or toks[pos] != ")":
                    raise FilterError("missing )")
                pos += 1
                return inner
            if tok.lower() == "not" or tok in ("-", "!"):
                pos += 1
                if pos >= len(toks) or toks[pos] == ")" or toks[pos].lower() == "or":
                    raise FilterError("nothing after not")
                return "(not %s)" % parse_unary(depth + 1)
            if tok[0] in "-!" and len(tok) > 1:
                toks[pos] = tok[1:]
                return "(not %s)" % parse_unary(depth + 1)
            pos += 1
            return self._term(tok, ns)

        expr = parse_or(0)
        if pos < len(toks):
            raise FilterError("unexpected %s" % toks[pos])
        return expr, ns


    def shapes(self):
        """The shape key of every flow (the digest pass writes it)."""
        if self._shapes is None:
            self.searcher.digest()
            self._shapes = self.store.shapes()
        return self._shapes

    def sims(self):
        """{signature: flow ids} for the flows whose beginning has one (the digest pass writes them)."""
        if self._sims is None:
            self.searcher.digest()
            raw, n, index = self.store.sims(), simsig.BINS, {}
            for i in range(len(raw) // n):
                sig = raw[i * n:(i + 1) * n]
                if sig != simsig.NONE:
                    index.setdefault(sig, []).append(i)
            self._sims = index
        return self._sims

    def content_specs(self, q):
        """The search terms of a filter that are not negated."""
        out = []
        depth = 0
        neg_at = None
        negate = False
        for tok in _tokens(q):
            low = tok.lower()
            if tok == "(":
                depth += 1
                if negate and neg_at is None:
                    neg_at = depth
                negate = False
            elif tok == ")":
                if neg_at == depth:
                    neg_at = None
                depth -= 1
            elif low == "not" or tok in ("-", "!"):
                negate = True
            else:
                off = negate or neg_at is not None or (tok[0] in "-!" and len(tok) > 1)
                negate = False
                key, sep, val = _bare(tok).partition(":")
                if not off and sep and val and key.lower() in pattern.KINDS:
                    try:
                        out.append(pattern.parse(key.lower(), val))
                    except pattern.PatternError:
                        pass
        return out

    def search_warning(self, q):
        """What went wrong on the way to the hits of the filter's search terms, "" when nothing did."""
        return next(filter(None, (part(spec).warning for spec in self.content_specs(q)
                                  for part in (self.searcher.hits, self.searcher.opened))), "")

    def _renew(self):
        """Forget the answers from before keys were added: a search term finds more now.  -> the keys of now"""
        keys = self.searcher.keys()
        if keys != self._keys_known:
            with self._lock:
                self._keys_known = keys
                self._matches.clear()
                self._memo.clear()
                self._grouped = self._convs = (None, None)
                self._hits = (None, [], False, "")
        return keys

    def hits(self, q="", offset=0, limit=200, decrypted=False):
        """Where the filter's search terms matched, within the matching flows:
        [frame, offset, length, began in earlier packets, flow], by frame.
        ``decrypted``: also the hits in decrypted bytes, as whole rows (opened.listed); opened.hit_rows shows both."""
        key = (_norm(q), decrypted)
        self._renew()
        with self._lock:
            if self._hits[0] != key:
                matched = self.match(q)
                specs = self.content_specs(q)
                found = [self.searcher.hits(spec) for spec in specs]
                listed = [h.listed(matched) for h in found]
                rows = listed[0] if len(listed) == 1 else sorted(set(chain.from_iterable(one[:] for one in listed)))
                if decrypted:
                    inside = [self.searcher.opened(spec) for spec in specs]
                    upto = rows.upto if len(listed) == 1 else lambda frame: bisect_left(rows, (frame + 1,))
                    rows = opened.Merged(rows, opened.listed(self, inside, matched), upto)
                    found += inside
                self._hits = (key, rows, any(h.cut for h in found), self.search_warning(q))
            _, rows, cut, warning = self._hits
        return {"total": len(rows), "rows": [list(r) for r in rows[offset:offset + limit]], "cut": cut, "warning": warning}

    def marks(self, q, flow):
        """frame -> [[offset, length, began earlier], ...] for the filter's search terms in one flow."""
        out = {}
        for spec in self.content_specs(q):
            h = self.searcher.hits(spec)
            for k in h.by_flow.get(flow, ()):
                out.setdefault(h.frame[k], []).append([h.off[k], h.what[k] & 0x7FFF, bool(h.what[k] & 0x8000)])
        return out

    def order(self, sort="bytes", desc=True):
        key = (sort, desc)
        got = self._orders.get(key)
        if got is None:
            if sort == "stream":
                got = array("I", range(self.n - 1, -1, -1) if desc else range(self.n))
            elif sort in SORTS and sort not in ("port", "cport", "vlan", "tid"):
                col = getattr(self, SORTS[sort], None)
                if col is None:
                    col = getattr(self.store, SORTS[sort])
                got = array("I", sorted(range(self.n), key=col.__getitem__, reverse=desc))
            else:
                got = self._text_order(sort, desc)
            self._orders[key] = got
        return got

    def _text_order(self, sort, desc):
        """Order by a text column; flows without a value go last either way, ties stay biggest first."""
        s = self.store
        if sort in ("client", "server"):
            col = s.a if sort == "client" else s.b
            by_addr = sorted(range(1, len(s.ips)), key=lambda h: (len(s.ips[h]), s.ips[h]))
            rank = [-1] * len(s.ips)
            for pos, h in enumerate(by_addr):
                rank[h] = pos
        elif sort in ("tls", "port", "cport", "vlan", "tid"):
            col = {"tls": s.tlsv, "port": s.bp, "cport": s.ap, "vlan": s.vlan, "tid": s.tid}[sort]
            rank = {v: (v or -1) for v in set(col)}
        else:
            col, table = (self.label, self.labels) if sort == "name" else (self.svc, self.svcs) if sort == "svc" \
                else self._flow_countries() if sort == "cc" else (getattr(s, sort), s.strings)
            rank = [-1] * len(table)
            for pos, j in enumerate(sorted((j for j, t in enumerate(table) if t), key=lambda j: table[j].lower())):
                rank[j] = pos
        base = self.order("bytes", True)
        have = sorted((i for i in base if rank[col[i]] >= 0), key=lambda i: rank[col[i]], reverse=desc)
        return array("I", have + [i for i in base if rank[col[i]] < 0])

    def match(self, q="", sort="bytes", desc=True):
        """Flow ids that pass the filter, in the requested order."""
        if sort not in SORTS and sort not in TEXT_SORTS:
            sort = "bytes"
        q = _norm(q)
        key = (q, sort, desc)
        self._renew()
        with self._lock:
            return self._match(q, key, sort, desc)

    def _match(self, q, key, sort, desc):
        got = self._matches.get(key)
        if got is not None:
            return got
        order = self.order(sort, desc)
        if not q:
            got = order
        else:
            expr, ns = self._compile(q)
            s = self.store
            ns.update(order=order, a=s.a, b=s.b, ap=s.ap, bp=s.bp, proto=s.proto, app=s.app, tlsv=s.tlsv, l2=s.l2,
                      tun=s.tun, ta=s.ta, tb=s.tb, vlan=s.vlan, tid=s.tid, retr=s.retr, ending=s.ending,
                      t0=s.t0, t1=s.t1, bya=s.bya, byb=s.byb, tot=self.tot, pk=self.pk, dur=self.dur,
                      period=self.period, flags=self.flags, label=self.label, own=self.own_label, svc=self.svc,
                      **{c: getattr(s, c) for c in FINGERPRINTS})
            ns["__builtins__"] = {}
            try:
                got = array("I", eval("[i for i in order if %s]" % expr, ns))
            except (SyntaxError, RecursionError, MemoryError, OverflowError):
                raise FilterError("filter too complex")
        if len(self._matches) > 12:
            self._matches.pop(next(iter(self._matches)))
        self._matches[key] = got
        return got


    def _cached(self, key, make):
        """What make gives, kept under the key.  Made outside the lock: a long one holds up nobody.  None is not kept."""
        keys = self._renew()
        with self._lock:
            got = self._memo.get(key)
        if got is None:
            got = make()
            with self._lock:
                if got is not None and key not in self._memo and keys == self._keys_known:
                    if len(self._memo) > 24:
                        self._memo.pop(next(iter(self._memo)))
                    self._memo[key] = got
        return got

    def row(self, i):
        """One stream as the page reads it, by position.  After 39: where the name is from (0 none, 1 its own, 2 DNS),
        packets from the client, from the server, retr, how it ended (a word of ENDINGS)."""
        s = self.store
        st = s.strings
        a, b = s.a[i], s.b[i]
        return [i, s.t0[i], self.ip_text[a], s.ap[i], self.ip_text[b], s.bp[i], self.labels[self.label[i]],
                IP_PROTOCOLS.get(s.proto[i], str(s.proto[i])) if a else "", self.svcs[self.svc[i]],
                self.cc[b] or self.cc[a], s.bya[i], s.byb[i], self.pk[i], self.dur[i],
                s.tlsv[i], st[s.ja4[i]], st[s.ja3[i]], st[s.ja4s[i]], st[s.ja3s[i]], st[s.ja4h[i]], st[s.ja4x[i]],
                st[s.ja4t[i]], st[s.ja4ts[i]], st[s.ja4ssh[i]], self.flags[i], round(self.period[i], 2),
                s.fla[i], s.flb[i], self.kind[a], self.kind[b], APPS[s.app[i]] if s.app[i] < len(APPS) else "",
                st[s.tun[i]], s.vlan[i], self.ip_text[s.ta[i]], self.ip_text[s.tb[i]], self.cc[a], self.cc[b],
                st[s.hassh[i]], st[s.hasshs[i]], s.tid[i], 1 if self.own_label[i] else 2 if self.label[i] else 0,
                s.pka[i], s.pkb[i], s.retr[i], ENDINGS[s.ending[i]] if s.ending[i] < len(ENDINGS) else ""]

    def flows(self, q="", sort="bytes", desc=True, offset=0, limit=200):
        ids = self.match(q, sort, desc)
        return {"total": len(ids), "rows": [self.row(i) for i in ids[offset:offset + limit]], "warning": self.search_warning(q)}

    def totals(self, q=""):
        return self._cached(("totals", _norm(q)), lambda: self._totals(q))

    def _totals(self, q):
        ids = self.match(q)
        tot, pk = self.tot, self.pk
        return {"flows": len(ids), "bytes": sum(tot[i] for i in ids), "packets": sum(pk[i] for i in ids)}

    def _group_key(self, by):
        s = self.store
        st = s.strings
        if by == "client":
            return s.a, self.ip_text
        if by == "server":
            return s.b, self.ip_text
        if by == "name":
            return self.label, self.labels
        if by == "domain":
            return self._cached("domains", self._domains)
        if by == "svc":
            return self.svc, self.svcs
        if by == "port":
            return s.bp, None
        if by == "cc":
            return self._flow_countries()
        if by == "proto":
            return s.proto, IP_PROTOCOLS
        if by == "app":
            return s.app, APPS
        if by == "tls":
            names = {v: k for k, v in TLS.items()}
            return s.tlsv, {v: names.get(v, "0x%04x" % v) for v in set(s.tlsv) if v}
        if by == "tun":
            return s.tun, st
        if by == "vlan":
            return s.vlan, {}
        if by == "tid":
            return s.tid, {v: str(v - 1) for v in set(s.tid) if v}
        if by in FINGERPRINTS:
            return getattr(s, by), st
        raise FilterError("group: %s" % by)

    def _domains(self):
        """-> (the registered domain of every stream's name as an id, the domains)"""
        ids = {"": 0}
        of_label = array("I", (ids.setdefault(_domain(text), len(ids)) for text in self.labels))
        return array("I", map(of_label.__getitem__, self.label)), list(ids)

    def groups(self, q="", by="server", sort="bytes", desc=True, offset=0, limit=200):
        """Matching flows grouped by one column: [value, flows, bytes, packets, clients, first, last, note, country,
        servers].  By country a stream counts for each end that has one."""
        key = (_norm(q), by, sort, desc)
        self._renew()
        with self._lock:
            if self._grouped[0] != key:
                self._grouped = (key, self._groups(q, by, sort, desc))
            fold, order, table = self._grouped[1]
            rows = [self._group_row(fold.members(g), fold.keys[g], by, table) for g in order[offset:offset + limit]]
        return {"total": len(order), "rows": rows, "by": by}

    def _groups(self, q, by, sort, desc):
        col, table = self._group_key(by)
        ids = self.match(q, "time", False) if sort == "time" else self.match(q)
        ids, keys = self._by_country(ids) if by == "cc" else (ids, array(col.typecode, map(col.__getitem__, ids)))
        fold = _Fold(ids, keys, True)
        if sort == "value":
            return fold, self._by_value(fold.keys, by, table, desc), table
        order = sorted(range(len(fold)), key=fold.sums(self.tot).__getitem__, reverse=desc)
        if sort in GROUP_SORTS:
            order.sort(key=self._group_numbers(fold, sort).__getitem__, reverse=desc)
        return fold, order, table

    def _by_country(self, ids):
        """Every stream once for each country an end of it is in, and once when none is.  -> (streams, countries)"""
        of_host, _ = self._host_countries()
        s, n = self.store, len(ids)
        there, here = (list(map(of_host.__getitem__, map(col.__getitem__, ids))) for col in (s.b, s.a))
        also = list(map(operator.and_, map(bool, here), map(operator.ne, here, there)))
        first = map(operator.or_, map(bool, there), map(operator.not_, also))
        turns = sorted(chain(compress(range(0, 2 * n, 2), first), compress(range(1, 2 * n, 2), also)))
        ends = list(chain.from_iterable(zip(there, here)))
        return array("I", map(ids.__getitem__, map(operator.rshift, turns, repeat(1)))), list(map(ends.__getitem__, turns))

    def _group_numbers(self, fold, sort):
        """What the groups are sorted by, for every group."""
        s = self.store
        if sort == "flows":
            return fold.sizes()
        if sort == "pkts":
            return fold.sums(self.pk)
        if sort == "time":
            return array("d", map(s.t0.__getitem__, fold.heads()))
        hosts = len(s.ips)
        group_of = chain.from_iterable(map(repeat, range(len(fold)), fold.sizes()))
        ends = map((s.a if sort == "clients" else s.b).__getitem__, fold.flows)
        different = Counter(map(operator.floordiv, set(map(operator.add, map(operator.mul, group_of, repeat(hosts)), ends)),
                                repeat(hosts)))
        return list(map(different.__getitem__, range(len(fold))))

    def _by_value(self, keys, by, table, desc):
        """Groups in the order of their value: addresses and numbers by value, text ignoring case, none last."""
        if by in ("client", "server"):
            return _by_address(self.store.ips, keys, desc)
        texts = [_shown_key(table, k) for k in keys]
        rank = [(0, int(text), "") if text.isascii() and text.isdigit() else (1, 0, text.lower()) for text in texts]
        have = sorted(compress(range(len(keys)), texts), key=rank.__getitem__, reverse=desc)
        return have + list(compress(range(len(keys)), map(operator.not_, texts)))

    def _group_row(self, members, k, by, table):
        s = self.store
        text = _shown_key(table, k)
        extra = cc = ""
        if by in ("client", "server") and k:
            extra, cc = self.host_name[k], self.cc[k]
        elif by == "cc" and k:
            extra, cc = self.names.get(text, ""), text
        elif by in FINGERPRINTS:
            extra = _label(self.badfp_labels, by, text) or ""
        return [text, len(members), sum(map(self.tot.__getitem__, members)), sum(map(self.pk.__getitem__, members)),
                len(set(map(s.a.__getitem__, members))), min(map(s.t0.__getitem__, members)),
                max(map(s.t1.__getitem__, members)), extra, cc, len(set(map(s.b.__getitem__, members)))]

    def conversations(self, q="", sort="bytes", desc=True, offset=0, limit=200):
        """Matching streams folded by who talks to whom on which port:
        [client, server, port, proto, name, streams, up, down, packets, first, last, client cc, server cc, filter]."""
        key = (_norm(q), sort, desc)
        self._renew()
        with self._lock:
            if self._convs[0] != key:
                self._convs = (key, self._conversations(q, sort, desc))
            fold, order = self._convs[1]
            rows = [self._conversation(fold.members(g)) for g in order[offset:offset + limit]]
        return {"total": len(order), "rows": rows}

    def _conversations(self, q, sort, desc):
        s = self.store
        ids = self.match(q, "time", False)

        def of(column):
            return map(column.__getitem__, ids)

        ends = map(operator.add, map(operator.mul, of(s.a), repeat(len(s.ips))), of(s.b))
        service = map(operator.add, map(operator.mul, of(s.bp), repeat(1 << 40)), map(operator.mul, of(s.proto), repeat(1 << 32)))
        fold = _Fold(ids, list(map(operator.add, map(operator.mul, ends, repeat(1 << 56)), map(operator.add, service, of(s.l2)))))
        heads = array("I", fold.heads())
        if sort in ("client", "server"):
            return fold, _by_address(s.ips, list(map((s.a if sort == "client" else s.b).__getitem__, heads)), desc)
        if sort == "name":
            return fold, _by_text(fold.first_set(self.label), self.labels, desc)
        if sort == "svc":
            return fold, _by_text(list(map(self.svc.__getitem__, heads)), self.svcs, desc)
        size = array("Q", map(operator.add, fold.sums(s.bya), fold.sums(s.byb)))
        if sort not in CONV_SORTS:
            order = sorted(range(len(fold)), key=fold.sizes().__getitem__, reverse=desc)
            order.sort(key=size.__getitem__, reverse=desc)
            return fold, order
        ported = bytes(p in PORT_PROTOCOLS for p in range(256))
        column = fold.sizes() if sort == "streams" else fold.sums(s.bya) if sort == "up" else fold.sums(s.byb) if sort == "down" \
            else fold.sums(self.pk) if sort == "pkts" else array("d", map(s.t0.__getitem__, heads)) if sort == "time" \
            else list(map(operator.mul, map(s.bp.__getitem__, heads), map(ported.__getitem__, map(s.proto.__getitem__, heads))))
        order = sorted(range(len(fold)), key=size.__getitem__, reverse=desc)
        order.sort(key=column.__getitem__, reverse=desc)
        return fold, order

    def _conversation(self, members):
        """The row of the streams of one conversation, the earliest first."""
        s = self.store
        i = members[0]
        a, b, p = s.a[i], s.b[i], s.proto[i]
        up, down = sum(map(s.bya.__getitem__, members)), sum(map(s.byb.__getitem__, members))
        numbers = [len(members), up, down, sum(map(self.pk.__getitem__, members)), s.t0[i], max(map(s.t1.__getitem__, members))]
        name = self.svcs[self.svc[i]]
        if not a:
            return ["", "", 0, name, ""] + numbers + ["", "", "svc:%s" % _quoted("=" + name)]
        text = self.ip_text
        proto = IP_PROTOCOLS.get(p, str(p))
        port = s.bp[i] if p in PORT_PROTOCOLS else 0
        term = "client:%s server:%s " % (text[a], text[b]) + ("dport:%d " % port if p in PORT_PROTOCOLS else "") \
            + "proto:%s" % (_quoted(proto.lower()) if p in IP_PROTOCOLS else p)
        label = next(filter(None, map(self.label.__getitem__, members)), 0)
        return [text[a], text[b], port, name or proto, self.labels[label]] + numbers + [self.cc[a], self.cc[b], term]

    def graph(self, q="", max_nodes=40, stop=None):
        """Hosts and links of the matching flows; the tail is folded into one node per kind.  The session is not
        locked while it is drawn; stop is asked every few thousand streams, and when it says so the answer is None."""
        return self._cached(("graph", _norm(q), max_nodes), lambda: self._graph(q, max_nodes, stop))

    def _talks(self, ids, stop):
        """client * hosts + server -> [bytes up, bytes down, flags] of some streams; None when stopped."""
        s = self.store
        A, B, bya, byb, flags = s.a, s.b, s.bya, s.byb, self.flags
        hosts = len(s.ips)
        talks = {}
        for start in range(0, len(ids), MAP_STEP):
            if stop is not None and stop():
                return None
            for i in ids[start:start + MAP_STEP]:
                a = A[i]
                if not a:
                    continue
                k = a * hosts + B[i]
                t = talks.get(k)
                if t is None:
                    talks[k] = [bya[i], byb[i], flags[i]]
                else:
                    t[0] += bya[i]
                    t[1] += byb[i]
                    t[2] |= flags[i]
        return talks

    def _graph(self, q, max_nodes, stop=None):
        hosts = len(self.store.ips)
        talks = self._talks(self.match(q), stop)
        if talks is None:
            return None
        vol = {}
        pair = {}
        flagged = {}
        for k, (x, y, f) in talks.items():
            a, b = divmod(k, hosts)
            v = vol.get(a)
            if v is None:
                vol[a] = [x, y]
            else:
                v[0] += x
                v[1] += y
            v = vol.get(b)
            if v is None:
                vol[b] = [y, x]
            else:
                v[0] += y
                v[1] += x
            key = (a, b) if a < b else (b, a)
            p = pair.get(key)
            if p is None:
                p = pair[key] = [0, 0]
            if a < b:
                p[0] += x
                p[1] += y
            else:
                p[0] += y
                p[1] += x
            f &= BAD | SCAN | BEACON | RARE | BADFP
            if f:
                flagged[a] = flagged.get(a, 0) | f
                flagged[b] = flagged.get(b, 0) | (f & ~(SCAN | BEACON))
        ranked = sorted(vol, key=lambda h: vol[h][0] + vol[h][1], reverse=True)
        keep = ranked[:max_nodes]
        chosen = set(keep)
        for h in ranked[max_nodes:]:
            if len(keep) >= max_nodes + 25:
                break
            if self.host_bad[h] or flagged.get(h, 0) & (BAD | BADFP):
                keep.append(h)
                chosen.add(h)
        index = {h: n for n, h in enumerate(keep)}
        nodes = [{"id": self.ip_text[h], "name": self.host_name[h], "kind": KINDS[self.kind[h]], "cc": self.cc[h],
                  "tx": vol[h][0], "rx": vol[h][1], "bad": bool(self.host_bad[h]), "flags": flagged.get(h, 0)}
                 for h in keep]
        other = {}
        counts = {}
        for h in ranked:
            if h not in chosen:
                counts[self.kind[h]] = counts.get(self.kind[h], 0) + 1
        for k, cnt in sorted(counts.items()):
            other[k] = len(nodes)
            nodes.append({"id": "other:" + KINDS[k], "name": "", "kind": KINDS[k], "cc": "", "tx": 0, "rx": 0,
                          "bad": False, "flags": 0, "other": cnt})
        edges = {}
        for (a, b), (ab, ba) in pair.items():
            ia = index[a] if a in index else other[self.kind[a]]
            ib = index[b] if b in index else other[self.kind[b]]
            if ia == ib:
                continue
            if ia > ib:
                ia, ib, ab, ba = ib, ia, ba, ab
            e = edges.get((ia, ib))
            if e is None:
                edges[(ia, ib)] = [ab, ba]
            else:
                e[0] += ab
                e[1] += ba
        for (ia, ib), (ab, ba) in edges.items():
            for n_, tx, rx in ((ia, ab, ba), (ib, ba, ab)):
                if "other" in nodes[n_]:
                    nodes[n_]["tx"] += tx
                    nodes[n_]["rx"] += rx
        out = sorted(([ia, ib, ab, ba] for (ia, ib), (ab, ba) in edges.items()), key=lambda e: -(e[2] + e[3]))
        return {"nodes": nodes, "edges": out[:4000], "hosts": len(vol)}

    def timeline(self, q="", bins=600):
        """All traffic per bin (exact) and, with a filter, the bytes of the matching streams: "estimate" says
        whether some of them had to be spread over their lifetime."""
        return self._cached(("timeline", _norm(q), bins), lambda: self._timeline(q, bins))

    def _timeline(self, q, bins):
        s = self.store
        if not len(s.tl_k):
            return {"t0": 0, "step": 1, "all": [], "match": None}
        scale = self.meta["tl_scale"]
        lo, hi = self.tl_lo, self.tl_hi
        per = max(1, -(-(hi - lo + 1) // bins))
        nb = (hi - lo) // per + 1
        total = [0] * nb
        for k, v in zip(s.tl_k, s.tl_by):
            if lo <= k <= hi:
                total[(k - lo) // per] += v
        step = per / scale
        start = lo / scale
        match, estimate = self._matching_bytes(q, total, start, step) if q.strip() else (None, False)
        return {"t0": start, "step": step, "all": total, "match": match, "estimate": estimate}

    def _matching_bytes(self, q, total, start, step):
        """Bytes of the matching streams per bin.  -> (the bins, whether they are an estimate)
        A stream within one bin is counted there.  One over several bins is spread as all traffic in its lifetime
        is: that is an estimate, and never above all traffic.  Made a piece of the streams at a time, so that
        no single step holds up the other requests."""
        s, nb = self.store, len(total)
        ids = self.match(q)

        def places(times, some):
            at = map(operator.truediv, map(operator.sub, map(times.__getitem__, some), repeat(start)), repeat(step))
            return map(min, repeat(nb - 1), map(max, repeat(0), map(int, at)))

        sizes = {}
        for first in range(0, len(ids), TIMELINE_STEP):
            some = ids[first:first + TIMELINE_STEP]
            spans = list(map(operator.add, map(operator.mul, places(s.t0, some), repeat(nb)), places(s.t1, some)))
            fold = _Fold(some, spans, True)
            for span, size in zip(fold.keys, fold.sums(self.tot)):
                sizes[span] = sizes.get(span, 0) + size
        run = list(accumulate(total, initial=0))
        within, share = [0] * nb, [0.0] * (nb + 1)
        estimate = False
        for span in sorted(sizes):
            b0, b1 = divmod(span, nb)
            size = sizes[span]
            seen = run[b1 + 1] - run[b0]
            if b0 == b1 or not seen:
                within[b0] += size
            else:
                estimate = True
                share[b0] += size / seen
                share[b1 + 1] -= size / seen
        spread = accumulate(share)
        return [min(all_, round(here + all_ * part)) for all_, here, part in zip(total, within, spread)], estimate

    def summary(self):
        m, s = self.meta, self.store
        return {
            "file": self.path, "format": m["format"], "engine": m["engine"], "packets": m["packets"],
            "bytes": m["bytes"], "flows": self.n, "hosts": self.host_count(), "first": self.t_start, "last": self.t_end,
            "warnings": m["warnings"] + self.notes, "overflow": m.get("overflow_packets", 0),
            "lenses": self.lens_counts, "comment": m.get("comment") or "", "dropped": m.get("dropped", 0),
            "retr": self.n - s.retr.count(0),
            "linktypes": m["linktypes"], "groups": list(GROUPS),
        }


def _label(table, kind, text):
    """The label a list has for a fingerprint of this kind; None when it is not listed."""
    kinds = table.get(text.lower(), {})
    return kinds.get(kind, kinds.get(""))


def _labelled(strings, *tables):
    """The strings that are in one of the lists.  -> [(id, text)]"""
    values = set().union(*tables)
    return [(i, text) for i, text in enumerate(strings) if text and text.lower() in values] if values else []


def _read_labels(path):
    out = {}
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                part = line.split("#", 1)[0].split(None, 1)
                if part:
                    kind, _, value = part[0].lower().rpartition(":")
                    out.setdefault(value, {})[kind] = part[1].strip()[:LABEL_LENGTH] if len(part) > 1 else ""
    except OSError:
        pass
    return out


def load_badfp(*paths):
    """Lists of fingerprints, a later one wins -> {fingerprint: {its kind, or nothing for any: label}}"""
    out = {}
    for path in paths:
        for value, kinds in _read_labels(path).items():
            out[value] = kinds if "" in kinds else dict(out.get(value, {}), **kinds)
    return out


def open_session(store, path, tz="local"):
    geo = blocklist = None
    notes = []
    try:
        geo = enrich.GeoIP()
    except Exception as exc:
        notes.append("no country lookup (%s)" % exc)
    try:
        blocklist = enrich.Blocklist()
    except Exception as exc:
        notes.append("no bad-IP check (%s)" % exc)
    if store.meta.get("engine") == "python":
        from . import engine
        if engine.core_stale():
            notes.append("Rust core out of date, rebuild with --build")
    bad, known = (load_badfp(os.path.join(enrich.DATABASE_DIR, name), os.path.join(enrich.config_dir(), name))
                  for name in ("badfp.txt", "fp.txt"))
    return Session(store, path, geo, blocklist, bad, notes, tz, known)
