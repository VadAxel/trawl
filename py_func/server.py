"""The local app: a small HTTP server on 127.0.0.1 that answers the workbench's queries."""

from __future__ import annotations

import bisect
import json
import os
import re
import secrets
import shutil
import socket
import stat
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from . import compare, decode, engine, engine_py, export, extract, opened, tlsdec
from .engine_py import Cancelled, CaptureError
from .search import FilterError, Pending
from .session import FLAGS, open_session
from .store import Store

_WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
_STATIC = {name: os.path.join(_WEB, name) for name in sorted(os.listdir(_WEB)) if os.path.isfile(os.path.join(_WEB, name))}
_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml"}
_CAPTURE = re.compile(r"\.(pcap|pcapng|cap|dmp)\d*(\.|$)|\.(gz|bz2|xz|zst)$", re.I)
_KEYLOG = re.compile(r"key.?log|sslkey|\.(keys?|pem|p8)$", re.I)
_KEYLINE = re.compile(rb"^(CLIENT_RANDOM|(CLIENT|SERVER)_(EARLY_|HANDSHAKE_)?TRAFFIC_SECRET(_\d)?|(EARLY_)?EXPORTER_SECRET)"
                      rb" [0-9a-fA-F]{64} [0-9a-fA-F]{32,}\s*$", re.M)
KEYLOG_BYTES = 256 << 20
WIDE_PACKETS = 300_000
WIDE_FLOWS = 20_000
WIDE_ROWS = 200_000
MAPS_KEPT = 8
ITEMS_KEPT = 6
ITEMS_KEPT_BYTES = 128 << 20
RAW_BYTES = 1 << 28
DROP_SPARE = 64 << 20
_WIDE_SORT = {"kind": 0, "item": 1, "detail": 2, "time": 4, "client": 5, "server": 6}
IDLE_SECONDS = 30
STRANGERS = 32
REFUSED_SECONDS = 0.5
REFUSED_BYTES = 1 << 20
_GENERAL = ("status", "ls", "open", "close", "cancel", "room", "help")
_FORBIDDEN = b'{"error":"forbidden"}'
_HOST = re.compile(r"(\[[0-9a-f:.]+\]|[^\s:@/\[\]]+)(:\d{1,5})?")
_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
           "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

_FINGERPRINT_HELP = (
    ("ja3", "TLS client fingerprint, JA3"),
    ("ja3s", "TLS server fingerprint, JA3S"),
    ("ja4", "TLS client fingerprint: ja4:t13d1516h2_* or ja4:=<all of it>"),
    ("ja4s", "TLS server fingerprint, JA4S"),
    ("ja4h", "HTTP client fingerprint"),
    ("ja4x", "certificate fingerprint"),
    ("ja4t", "TCP fingerprint of the client"),
    ("ja4ts", "TCP fingerprint of the server"),
    ("ja4ssh", "SSH traffic fingerprint"),
    ("hassh", "SSH client fingerprint"),
    ("hasshs", "SSH server fingerprint"),
)
HELP_KEYS = (
    ("ip", "either address; a network or a pattern: ip:192.168.1.5 ip:10.0.0.0/8 ip:10.1.*"),
    ("client", "address of the side that opened the stream: client:10.1.1.1 (also src:)"),
    ("server", "address of the other side: server:8.8.8.8 (also dst:)"),
    ("port", "either port: port:443,80 port:8000-8100; port>1023 looks at either port too"),
    ("dport", "server port: dport:443"),
    ("sport", "client port: sport:50000 (also cport:)"),
    ("name", "a stream's own name or the one DNS gave its server: name:google contains, name:=www.google.com exact, "
             "name:*.example.com"),
    ("domain", "registered domain of the name: domain:example.com"),
    ("sni", "the name the stream itself carries: sni:example.com (also host:)"),
    ("app", "protocol recognised in the bytes: app:tls,http"),
    ("svc", "service label, a name as the list shows it: svc:HTTPS"),
    ("proto", "transport: proto:tcp proto:udp proto:icmp or a number"),
    ("cc", "country of either end: cc:SE,DE"),
    ("tls", "TLS version: tls:1.2 tls<1.3"),
) + _FINGERPRINT_HELP + (
    ("fp", "any fingerprint: fp:<value>"),
    ("fpname", 'label of a known fingerprint: fpname:curl fpname:"cobalt strike"'),
    ("bytes", "bytes both ways: bytes>1MB"),
    ("up", "bytes from the client: up>10k"),
    ("down", "bytes from the server: down<500"),
    ("pkts", "packets: pkts>=100"),
    ("dur", "duration: dur>10m"),
    ("retr", "segments sent again or never seen: retr>0"),
    ("end", "how a TCP stream ended: end:refused (open closed reset refused unanswered)"),
    ("period", "interval of a beacon: period>30s"),
    ("t", "time: t>120 (seconds into the capture) t:10:00-10:05; a zone may follow: t>10:00Z t<10:00+01:00 "
          "(also time:)"),
    ("stream", "row numbers and ranges of them: stream:12,15 stream:0-3 (also flow:)"),
    ("is", "a flag: is:beacon -is:noise"),
    ("tun", "tunnel type or endpoint: tun:vxlan tun:gre tun:192.0.2.1"),
    ("tid", "VNI or GRE key: tid:5001"),
    ("vlan", "VLAN id: vlan:10"),
    ("shape", "streams of one shape; the value comes from the shared list"),
    ("sim", "streams that begin alike; the value comes from the shared list"),
    ("find", 'text in any case, also as UTF-16, and as bytes if it reads as hex: find:"login failed"'),
    ("text", 'text in any case, also as UTF-16: text:"User-Agent" text:=Exact; C escapes: text:"\\r\\n\\r\\n" '
             'text:"\\x00\\x01"'),
    ("hex", 'bytes: hex:deadbeef hex:"de ad ?? ef" hex:"de [2-4] ef" hex:"|16 03|GET|0d 0a|"'),
    ("bits", 'bit by bit, x for either: bits:"1101xxxx 10101101"'),
    ("b64", "the text inside base64, not across a line break: b64:secret"),
    ("re", 'regular expression over a packet and on into the next: re:"/pass(word)?=\\w+/i"'),
)
_FLAG_HELP = {
    "lead": "worth a look first: one strong flag, or two weak ones that fit together",
    "noise": "broadcast, multicast and discovery chatter",
    "rare": "an outside server at most two clients reach",
    "beacon": "connections at a steady interval",
    "rarefp": "a fingerprint one client only has",
    "thin": "long and slow: ten minutes or more, a trickle of bytes",
    "scan": "unanswered connections to many hosts or ports",
    "syn": "a TCP connection nobody answered",
    "bad": "an address on the list of known bad ones",
    "badfp": "a fingerprint on the list of known bad ones",
    "internal": "inside to inside",
    "external": "to an outside address",
    "inbound": "from an outside address to an inside one",
    "offport": "a protocol on a port that is not its own",
    "login": "carries a login",
    "selfsigned": "a self-signed certificate",
    "damaged": "packets that are cut or broken",
    "tunnel": "inside a tunnel",
    "upload": "far more sent out than came back",
    "dnstun": "many different names under one domain",
    "icmptun": "ICMP that carries data",
    "frag": "IP fragments",
    "guess": "a login service tried many times, refusing many times, or tried on many servers",
    "fanout": "one client to several hosts on remote-admin ports",
    "drop": "a program sent over HTTP or SMB, or a body from outside that is not the type it claims",
    "certname": "a certificate that does not cover the name asked for",
    "expired": "a certificate used outside its dates",
    "nxdomain": "one client asking for many names that do not exist",
    "roast": "one client asking for RC4 tickets of several services",
    "long": "open for an hour or more to a rare outside server",
}
HELP_FLAGS = tuple((flag, _FLAG_HELP.get(flag, "")) for flag in FLAGS)
HELP_GROUPS = (
    ("client", "client address"),
    ("server", "server address"),
    ("name", "SNI, HTTP host or DNS name"),
    ("domain", "registered domain of the name"),
    ("svc", "service label"),
    ("port", "server port"),
    ("cc", "country, of either end"),
    ("proto", "transport"),
    ("app", "protocol"),
    ("tls", "TLS version"),
    ("tun", "tunnel"),
    ("tid", "VNI or GRE key"),
    ("vlan", "VLAN id"),
) + tuple((key, line.split(":")[0]) for key, line in _FINGERPRINT_HELP)


class Changed(FilterError):
    """A request named a capture that is not open any more."""

    def __init__(self, cap):
        super().__init__("capture changed")
        self.cap = cap


def regular(path):
    """Open a file for reading only if it is a regular one: a pipe or a device is never waited for."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _disposition(name):
    """The header that has a file saved under its name; letters outside ASCII go in the form made for them."""
    plain = name.encode("ascii", "replace").decode("ascii").replace("?", "_")
    return 'attachment; filename="%s"' % plain + ("" if plain == name else "; filename*=UTF-8''" + quote(name, safe=""))


def _is_capture(head):
    """Do these first bytes of a file start a capture, packed or not?"""
    return head[:2] in engine._PACKED or head[:4] == engine._NG or head[:4] in engine_py._MAGICS or b"\0" in head[:4096]


class File:
    """Bytes the page saves instead of showing."""

    def __init__(self, name, data=b"", chunks=None):
        self.name, self.data, self.chunks = name, data, chunks


def wide_items(session, reader, flow):
    """Items of one session for a capture-wide list; a cut read is said, its sizes are partial, its hashes left out."""
    try:
        items, t = extract.items(session, reader, flow)
    except Exception:
        return []
    out = [dict(it, n=n) for n, it in enumerate(items) if it["kind"] != "note"]
    if not t.cut:
        return out
    out = [_partial(it) if "data" in it else it for it in out]
    return out + [extract.item("note", "only the first %s were read" % extract.size(t.bytes))]


def _partial(it):
    return dict(it, partial=True, info=("%s (partial)" % it["info"]).strip(),
                fields=[f for f in it["fields"] if f[0] not in ("sha256", "md5")])


def _held(found):
    """Bytes the items of a stream keep in memory: what was read of it and what was cut out of that."""
    items, talk = found
    return talk.bytes + sum(len(it["data"]) for it in items if "data" in it)


def _outgrown(kept):
    """The oldest streams of the items cache that no longer fit: too many, or too many bytes."""
    keys = list(kept)
    room, stay = ITEMS_KEPT_BYTES, 0
    for key in reversed(keys[-ITEMS_KEPT:]):
        room -= _held(kept[key])
        if stay and room < 0:
            break
        stay += 1
    return keys[:len(keys) - stay]


class Map:
    """The map of one capture: drawn one at a time outside the query lock; of those waiting only the newest is drawn."""

    def __init__(self):
        self.turn = threading.Condition()
        self.drawing = False
        self.asked = 0
        self.wanted = None
        self.kept = {}

    def get(self, key, draw):
        """draw(stop) -> the map, or None once stop() says that another map is wanted now."""
        with self.turn:
            self.asked += 1
            mine = self.asked
            self.wanted = key
            self.turn.notify_all()
            while self.drawing and mine == self.asked and key not in self.kept:
                self.turn.wait()
            if key in self.kept:
                return self.kept[key]
            if mine != self.asked:
                raise FilterError("map replaced")
            self.drawing = True
        got = None
        try:
            got = draw(lambda: self.wanted != key)
        finally:
            with self.turn:
                self.drawing = False
                if got is not None:
                    if len(self.kept) >= MAPS_KEPT:
                        self.kept.pop(next(iter(self.kept)))
                    self.kept[key] = got
                self.turn.notify_all()
        if got is None:
            raise FilterError("map replaced")
        return got


class Wide:
    """Items of every session that matches a filter, gathered in the background."""

    def __init__(self, app, session, reader, q, ids):
        self.q, self.ids = q, ids
        self.state = "run"
        self.done = 0
        self.cut = False
        self.rows = []
        self.sorted = {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(session, reader), daemon=True)
        self.thread.start()

    def _run(self, session, reader):
        s = session.store
        for i in self.ids:
            if self.stop.is_set():
                break
            if len(self.rows) >= WIDE_ROWS:
                self.cut = True
                break
            a, b = session.ip_text[s.a[i]], session.ip_text[s.b[i]]
            for it in wide_items(session, reader, i):
                self.rows.append([it["kind"], it["text"], it["info"], i, s.t0[i], a, b,
                                  len(it["data"]) if "data" in it else 0,
                                  it.get("n", -1) if "data" in it or it.get("ref") is not None else -1])
            self.done += 1
        self.state = "done"

    def page(self, sort, desc, offset, limit, kind=""):
        """-> (rows of the kind, those of one page); a kind after a minus sign is left out instead."""
        key = (sort, desc, kind)
        rows = self.sorted.get(key)
        if rows is None:
            col = _WIDE_SORT.get(sort, 4)
            without, name = kind.startswith("-"), kind.lstrip("-")
            rows = sorted((r for r in self.rows if not name or (r[0] == name) != without),
                          key=lambda r: (r[col].lower() if isinstance(r[col], str) else r[col], r[4]), reverse=desc)
            self.sorted = {key: rows}
        return len(rows), rows[offset:offset + limit]


class App:
    def __init__(self, engine_name="auto", max_flows=None, root=None, tz="local"):
        self.token = secrets.token_urlsafe(18)
        self.engine = engine_name
        self.max_flows = max_flows
        self.tz = tz
        self.root = root
        self.lock = threading.Lock()
        self.state = "idle"
        self.error = ""
        self.progress = {}
        self.slots = [None, None]
        self.loads = 0
        self.next = None
        self.cancel = threading.Event()
        self.worker = None
        self.cache = {}
        self.shared = None
        self.drops = set()
        self.keylog = b""

    @property
    def session(self):
        return self.slots[0]

    def open(self, path, slot=0):
        path = os.path.abspath(os.path.expanduser(path))
        with self.lock:
            if self.state == "loading":
                self.next = (path, slot)
                self.cancel.set()
                return
            self.state = "loading"
            self.error = ""
            self.progress = {"stage": "read", "done": 0, "total": 0, "packets": 0}
            self.cancel.clear()
        self.worker = threading.Thread(target=self._load, args=(path, slot), daemon=True)
        self.worker.start()

    @staticmethod
    def is_keylog(path):
        """Does the file hold TLS keys (an NSS key log or an RSA private key in PEM) rather than packets?  A capture never does."""
        try:
            with regular(path) as fh:
                head = fh.read(1 << 16)
        except OSError:
            return False
        return not _is_capture(head) and bool(_KEYLINE.search(head) or tlsdec.rsa_keys(head))

    def add_keys(self, path):
        """Take the TLS keys of a key log or private key file.  -> how many sessions the open capture now has keys for."""
        with regular(path) as fh:
            text = fh.read(KEYLOG_BYTES)
        with self.lock:
            self.keylog += text if text.endswith(b"\n") else text + b"\n"
            self.cache = {}
            for s in self.slots:
                if s is not None:
                    s.keys.add(text)
                    self._drop_wide(s)
                    s.map = Map()
            return len(self.session.keys) if self.session is not None else 0

    @staticmethod
    def room(size):
        """Is there disk space for a copy of a dropped capture?"""
        engine._private()
        if shutil.disk_usage(engine.CACHE).free < size + DROP_SPARE:
            raise FilterError("not enough disk space for a copy of %d MB; open it by path instead" % (size >> 20))

    def _forget(self, path):
        """Delete the copy of a dropped capture that no slot shows any more."""
        with self.lock:
            if path not in self.drops or any(s is not None and s.path == path for s in self.slots) \
                    or (self.next is not None and self.next[0] == path):
                return
            self.drops.discard(path)
        engine.forget(path)

    def close(self):
        """The app ends: nothing that was dropped on it stays behind."""
        for path in list(self.drops):
            engine.forget(path)
        self.drops.clear()

    def _drop(self, s):
        """Stop what runs in the background for a session that is going away."""
        if s is not None:
            s.searcher.stop()
            self._drop_wide(s)

    @staticmethod
    def _drop_wide(s):
        """The capture-wide list of a session is no longer true: stop it, the next request reads again."""
        if getattr(s, "wide", None) is not None:
            s.wide.stop.set()
            s.wide = None

    def _load(self, path, slot=0):
        def progress(stage, done, total, packets):
            self.progress = {"stage": stage, "done": done, "total": total, "packets": packets}

        error = ""
        try:
            folder, plain = engine.prepare(path, progress, self.cancel.is_set, self.engine, self.max_flows)
            self.progress = dict(self.progress, stage="index")
            try:
                store = Store(folder)
            except (OSError, ValueError, KeyError):
                shutil.rmtree(folder, ignore_errors=True)
                folder, plain = engine.prepare(path, progress, self.cancel.is_set, self.engine, self.max_flows)
                self.progress = dict(self.progress, stage="index")
                store = Store(folder)
            session = open_session(store, path, self.tz)
            session.reader = decode.PacketReader(plain, store.meta)
            session.capture = plain
            session.wide = None
            session.map = Map()
            session.cap = secrets.token_hex(4)
            session.keys = tlsdec.KeyLog(tlsdec.secrets_of_pcapng(plain))
            session.keys.add(self.keylog)
            if self.cancel.is_set():
                raise Cancelled()
            with self.lock:
                old = self.slots[slot]
                self._drop(old)
                self.cache, self.shared = {}, None
                self.slots[slot] = session
                self.loads += 1
            if old is not None:
                self._forget(old.path)
        except Cancelled:
            pass
        except (CaptureError, OSError) as exc:
            error = str(exc)
        except Exception as exc:
            error = "%s: %s" % (type(exc).__name__, exc)
        self._forget(path)
        with self.lock:
            nxt, self.next = self.next, None
            if nxt is None:
                self.state, self.error = ("ready" if self.session else "idle"), error
                return
            self.progress = {"stage": "read", "done": 0, "total": 0, "packets": 0}
            self.cancel.clear()
        self._load(*nxt)

    def status(self):
        out = {"state": self.state, "error": self.error, "progress": self.progress, "loads": self.loads,
               "core": bool(engine.core_path()), "root": self.root or os.path.expanduser("~")}
        if self.session is not None:
            out["summary"], out["other"] = (None if s is None else dict(s.summary(), keys=len(s.keys), cap=s.cap)
                                            for s in self.slots)
        return out

    def _asked(self, a):
        """The capture a request is about: 0 or 1 for a slot, or the id of the capture it expects there."""
        want = a.get("cap", "0")
        found = [s for n, s in enumerate(self.slots) if want == str(n) or (s is not None and s.cap == want)]
        if not found:
            raise Changed(self.session.cap if self.session is not None else "")
        if found[0] is None:
            raise FilterError("no capture open")
        return found[0]

    def ls(self, folder):
        folder = os.path.abspath(os.path.expanduser(folder or self.root or "~"))
        if not os.path.isdir(folder):
            folder = os.path.dirname(folder)
        entries = []
        try:
            for name in sorted(os.listdir(folder), key=str.lower):
                if name.startswith("."):
                    continue
                full = os.path.join(folder, name)
                try:
                    if os.path.isdir(full):
                        entries.append({"name": name, "dir": True})
                    elif (_CAPTURE.search(name) or _KEYLOG.search(name)) and os.path.isfile(full):
                        entries.append({"name": name, "dir": False, "size": os.path.getsize(full)})
                except OSError:
                    continue
        except OSError as exc:
            return {"dir": folder, "parent": os.path.dirname(folder), "entries": [], "error": str(exc)}
        return {"dir": folder, "parent": os.path.dirname(folder), "entries": entries}

    def api(self, name, a):
        """One query.  ``a`` maps parameter names to strings."""
        return self.answer(name, a)[1]

    def answer(self, name, a):
        """One query.  -> (the id of the capture it is about or "", the answer)"""
        if name in _GENERAL:
            return "", self._answer(name, a, None)
        s = self._asked(a)
        return s.cap, self._answer(name, a, s)

    def _answer(self, name, a, s):
        def num(key, default):
            try:
                return int(a.get(key, default))
            except ValueError:
                return default

        if name == "status":
            return self.status()
        if name == "ls":
            return self.ls(a.get("dir", ""))
        if name == "open":
            path = os.path.abspath(os.path.expanduser(a.get("path", "")))
            if self.is_keylog(path):
                return {"ok": True, "keys": self.add_keys(path)}
            self.open(path, 1 if a.get("slot") == "1" and self.session is not None else 0)
            return {"ok": True}
        if name == "close":
            with self.lock:
                gone = self.slots[1]
                self._drop(gone)
                self.slots[1], self.shared = None, None
                self.loads += 1
            if gone is not None:
                self._forget(gone.path)
            return {"ok": True}
        if name == "cancel":
            with self.lock:
                self.next = None
                searching = [one.searcher for one in self.slots if one is not None]
            self.cancel.set()
            for searcher in searching:
                searcher.stop()
            return {"ok": True}
        if name == "help":
            return {"keys": HELP_KEYS, "flags": HELP_FLAGS, "groups": HELP_GROUPS}
        if name == "room":
            self.room(num("size", 0))
            return {"ok": True}
        reader = s.reader
        q = a.get("q", "")
        desc = a.get("desc", "1") != "0"
        limit = max(1, min(1000, num("limit", 200)))
        offset = max(0, num("offset", 0))
        if name == "flows":
            with self.lock:
                return s.flows(q, a.get("sort", "bytes"), desc, offset, limit)
        if name == "groups":
            with self.lock:
                return s.groups(q, a.get("by", "server"), a.get("sort", "bytes"), desc, offset, limit)
        if name == "graph":
            nodes = max(1, min(400, num("nodes", 40)))
            return s.map.get((" ".join(q.split()), nodes), lambda stop: s.graph(q, nodes, stop))
        if name == "timeline":
            return s.timeline(q, max(10, min(2000, num("bins", 600))))
        if name == "totals":
            return s.totals(q)
        if name == "packets":
            flow = self._flow(s, num("flow", -1))
            out = decode.packet_rows(s, reader, flow, offset, limit, self._marks(s, q, flow))
            if num("frame", -1) >= 0:
                out["at"] = bisect.bisect_left(s.store.frames(flow), num("frame", -1))
            return out
        if name == "packet":
            n = num("n", -1)
            if not 0 <= n < s.meta["packets"]:
                raise FilterError("no such packet")
            out = decode.packet(s, reader, n)
            out["hits"] = self._marks(s, q, s.store.flow_of(n)).get(n, [])
            return out
        if name == "hits":
            with self.lock:
                got = s.hits(q, offset, limit, True)
            got["rows"] = opened.hit_rows(s, reader, got["rows"])
            if not got.get("warning"):
                got.pop("warning", None)
            return got
        if name == "shared":
            a_, b_ = self.slots
            if b_ is None:
                return {"state": "none", "total": 0, "rows": []}
            sh = self.shared
            if sh is None or sh.a is not a_ or sh.b is not b_:
                sh = self.shared = compare.Shared(a_, b_)
            sort = a.get("sort", "kind")
            got = sh.page(sort, a.get("desc", "0") != "0", offset, limit, a.get("kind", ""))
            got["state"] = "done"
            return got
        if name == "convs":
            with self.lock:
                return s.conversations(q, a.get("sort", "bytes"), desc, offset, limit)
        if name == "export":
            return self._export(s, a, q, desc)
        if name == "raw":
            flow = self._flow(s, num("flow", -1))
            side = 1 if a.get("side") == "1" else 0
            t = extract.read(s, reader, flow, RAW_BYTES)
            if a.get("raw") != "1":
                t = extract.clear(s, reader, flow, RAW_BYTES, t)[0]
            return File("stream-%d-%s.bin" % (flow, "server" if side else "client"), bytes(t.data[side]))
        if name == "stream":
            return decode.stream(s, reader, self._flow(s, num("flow", -1)), raw=a.get("raw") == "1")
        if name == "flow":
            return {"row": s.row(self._flow(s, num("id", -1)))}
        if name == "evidence":
            return s.evidence(self._flow(s, num("stream", -1), "stream"))
        if name == "items":
            got, t = self._items(s, self._flow(s, num("flow", -1)))
            return {"items": [{"kind": it["kind"], "text": it["text"], "info": it["info"], "fields": it["fields"],
                               "save": "data" in it or it.get("ref") is not None, "name": it.get("name", ""),
                               "size": len(it["data"]) if "data" in it else 0} for it in got],
                    "bytes": t.bytes, "lost": t.lost, "cut": t.cut}
        if name == "item":
            got, _ = self._items(s, self._flow(s, num("flow", -1)))
            n = num("n", -1)
            if not 0 <= n < len(got) or not ("data" in got[n] or got[n].get("ref") is not None):
                raise FilterError("no such item")
            return File(got[n].get("name") or "item", extract.payload(s, reader, got[n]))
        if name == "wide":
            return self._wide(s, q, a.get("go") == "1", a.get("sort", "time"), desc, offset, limit, a.get("kind", ""))
        if name == "wide_cancel":
            w = s.wide
            if w is not None:
                w.stop.set()
            return {"ok": True}
        raise FilterError("unknown call")

    def _export(self, s, a, q, desc):
        """The packets of the filter as a capture, or the list on screen as CSV or JSON."""
        kind = a.get("kind", "pcap")
        base = re.sub(r"\.(pcapng|pcap|cap|dmp)(\.\w+)?$", "", os.path.basename(s.path), flags=re.I) or "capture"
        if kind == "pcap":
            with self.lock:
                ids = s.match(q, "time", False)
            if not len(ids):
                raise FilterError("nothing to save")
            ext = "pcap" if len(set(s.meta["linktypes"])) <= 1 else "pcapng"
            return File("%s-part.%s" % (base, ext), chunks=export.pcap(s, s.reader, ids))
        if kind not in ("csv", "json"):
            raise FilterError("export: %s" % kind)
        view = a.get("view", "flows")
        if view == "shared":
            sh = self.shared
            if sh is None:
                raise FilterError("nothing to save")
            rows = sh.page(a.get("sort", "kind"), a.get("desc", "0") != "0", 0, 1 << 30, a.get("by", ""))["rows"]
            fields = export.SHARED_FIELDS
        else:
            with self.lock:
                fields, rows = export.table(s, s.reader, view, q, a.get("sort", "bytes"), desc, a.get("by", ""))
        make = export.csv if kind == "csv" else export.as_json
        return File("%s-%s.%s" % (base, view if view != "group" else a.get("by", "group"), kind), chunks=make(fields, rows))

    @staticmethod
    def _marks(s, q, flow):
        """Search hits per frame of a flow; nothing while a search is still running."""
        if not q:
            return {}
        try:
            return s.marks(q, flow)
        except FilterError:
            return {}

    def _items(self, s, flow):
        key = (id(s), flow)
        with self.lock:
            got = self.cache.get(key)
        if got is None:
            got = extract.items(s, s.reader, flow)
            with self.lock:
                self.cache.pop(key, None)
                self.cache[key] = got
                for old in _outgrown(self.cache):
                    del self.cache[old]
        return got

    def _wide(self, s, q, go, sort, desc, offset, limit, kind=""):
        q = " ".join(q.split())
        w = s.wide
        if w is None or w.q != q or (go and w.stop.is_set()):
            with self.lock:
                ids = extract.worth(s, s.match(q, "time", False))
            packets = sum(s.pk[i] for i in ids)
            if not go and (packets > WIDE_PACKETS or len(ids) > WIDE_FLOWS):
                return {"state": "ask", "flows": len(ids), "packets": packets, "total": 0, "rows": []}
            if w is not None:
                w.stop.set()
            w = s.wide = Wide(self, s, s.reader, q, ids)
        if w.state == "run":
            return {"state": "run", "done": w.done, "flows": len(w.ids), "total": 0, "rows": []}
        total, rows = w.page(sort, desc, offset, limit, kind)
        return {"state": "done", "flows": len(w.ids), "stopped": w.stop.is_set() or w.cut, "cut": w.cut,
                "total": total, "rows": rows}

    @staticmethod
    def _flow(s, i, called="flow"):
        if not 0 <= i < s.n:
            raise FilterError("no such %s" % called)
        return i


def make_handler(app, hosts):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = IDLE_SECONDS

        def log_message(self, *args):
            pass

        def version_string(self):
            return "trawl"

        def send_error(self, code, message=None, explain=None):
            """Also a request too broken to have a version is answered with headers."""
            self.request_version = self.protocol_version
            super().send_error(code, message, explain)

        def end_headers(self):
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy", _POLICY)
            super().end_headers()

        def _send(self, code, body, ctype="application/json", name=None, cap=""):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if name is not None:
                self.send_header("Content-Disposition", _disposition(name))
            if cap:
                self.send_header("X-Trawl-Cap", cap)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _stream(self, chunks, name, cap):
            """A file of unknown length, sent piece by piece."""
            try:
                first = next(chunks, b"")
            except FilterError as exc:
                return self._send(400, json.dumps({"error": str(exc)}).encode())
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", _disposition(name))
            self.send_header("X-Trawl-Cap", cap)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                piece = first
                while piece:
                    self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                    piece = next(chunks, b"")
                self.wfile.write(b"0\r\n\r\n")
            except (OSError, ValueError, KeyError, IndexError, struct.error):
                self.close_connection = True

        def _ours(self):
            """Is the whole Host header one of this server's names, with a port or without?  Another one is DNS rebinding."""
            found = _HOST.fullmatch((self.headers.get("Host") or "").strip().lower())
            return not hosts or (found is not None and found.group(1) in hosts)

        def _trusted(self):
            token = (self.headers.get("X-Trawl") or "").encode("latin-1", "replace")
            if not secrets.compare_digest(token, app.token.encode("ascii")):
                return False
            self.server.trust(self.connection)
            return True

        def _refuse(self):
            """403 before any of the body is read; what still arrives is thrown away so that the answer gets through."""
            self.close_connection = True
            self._send(403, _FORBIDDEN)
            until, left = time.time() + REFUSED_SECONDS, REFUSED_BYTES
            try:
                self.connection.shutdown(socket.SHUT_WR)
                while left > 0 and time.time() < until:
                    self.connection.settimeout(max(0.01, until - time.time()))
                    piece = self.connection.recv(min(left, 1 << 16))
                    if not piece:
                        break
                    left -= len(piece)
            except OSError:
                pass

        def _static(self, path):
            name = "index.html" if path in ("/", "") else os.path.basename(path)
            full = _STATIC.get(name)
            if full is None:
                return self._send(404, b"not found", "text/plain")
            with open(full, "rb") as fh:
                self._send(200, fh.read(), _TYPES.get(os.path.splitext(name)[1], "application/octet-stream"))

        def _api(self, url, body=None):
            args = {k: v[0] for k, v in parse_qs(url.query).items()}
            if body:
                try:
                    params = json.loads(body)
                except (ValueError, RecursionError):
                    params = None
                if isinstance(params, dict):
                    args.update({k: str(v) for k, v in params.items()})
            try:
                until = time.time() + 900
                while True:
                    try:
                        cap, got = app.answer(url.path[5:], args)
                        break
                    except Pending as exc:
                        if args.get("wait") != "1" or time.time() > until:
                            return self._send(202, json.dumps({"pending": {
                                "what": exc.what, "done": exc.done, "total": exc.total}}).encode())
                        time.sleep(0.2)
                if isinstance(got, File):
                    if got.chunks is not None:
                        return self._stream(got.chunks, extract.clean_name(got.name), cap)
                    return self._send(200, got.data, "application/octet-stream", extract.clean_name(got.name), cap)
                self._send(200, json.dumps(got, separators=(",", ":")).encode(), cap=cap)
            except Changed as exc:
                self._send(409, json.dumps({"error": str(exc), "cap": exc.cap}).encode())
            except FilterError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
            except Exception as exc:
                self._send(500, json.dumps({"error": "%s: %s" % (type(exc).__name__, exc)}).encode())

        def _url(self):
            try:
                return urlparse(self.path)
            except ValueError:
                self._send(400, b'{"error":"bad request"}')

        def do_GET(self):
            url = self._url()
            if url is None:
                return
            if not self._ours():
                return self._send(403, _FORBIDDEN)
            if not url.path.startswith("/api/"):
                return self._static(url.path)
            if not self._trusted():
                return self._send(403, _FORBIDDEN)
            self._api(url)

        def _upload(self, url):
            """A capture dropped on the page: its bytes are the body.  Kept in the cache folder, then opened."""
            self.close_connection = True
            try:
                args = {k: v[0] for k, v in parse_qs(url.query).items()}
                size = int(self.headers.get("Content-Length") or "")
            except ValueError:
                return self._send(411, b'{"error":"no length"}')
            if size <= 0:
                return self._send(400, b'{"error":"empty file"}')
            path = None
            try:
                app.room(size)
            except FilterError as exc:
                if size <= 1 << 20:
                    self.rfile.read(size)
                return self._send(400, json.dumps({"error": str(exc)}).encode())
            try:
                path = engine.drop_path(extract.clean_name(args.get("name", ""), "capture.pcap"))
                left = size
                with open(path, "wb") as fh:
                    while left:
                        piece = self.rfile.read(min(left, 1 << 20))
                        if not piece:
                            raise OSError("the file did not arrive whole")
                        fh.write(piece)
                        left -= len(piece)
            except OSError as exc:
                if path is not None:
                    engine.forget(path)
                return self._send(400, json.dumps({"error": str(exc)}).encode())
            if app.is_keylog(path):
                try:
                    known = app.add_keys(path)
                finally:
                    engine.forget(path)
                return self._send(200, json.dumps({"ok": True, "keys": known}).encode())
            with app.lock:
                app.drops.add(path)
            app.open(path, 1 if args.get("slot") == "1" and app.session is not None else 0)
            self._send(200, b'{"ok":true}')

        def do_POST(self):
            if not (self._ours() and self._trusted()):
                return self._refuse()
            url = self._url()
            if url is None:
                return
            if url.path == "/api/upload":
                return self._upload(url)
            try:
                n = max(0, min(int(self.headers.get("Content-Length") or 0), 1 << 16))
            except ValueError:
                n = 0
            body = self.rfile.read(n)
            if not url.path.startswith("/api/"):
                return self._static(url.path)
            self._api(url, body)

    return Handler


class Server(ThreadingHTTPServer):
    """Connections that never showed the token are strangers: only so many of them stay open."""

    daemon_threads = True

    def __init__(self, *args):
        self.open = {}
        self.turn = threading.Lock()
        super().__init__(*args)

    def process_request(self, request, client_address):
        with self.turn:
            self.open[request] = False
            strangers = [c for c, trusted in self.open.items() if not trusted]
        for oldest in strangers[:max(0, len(strangers) - STRANGERS)]:
            try:
                oldest.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        super().process_request(request, client_address)

    def trust(self, request):
        with self.turn:
            if request in self.open:
                self.open[request] = True

    def shutdown_request(self, request):
        with self.turn:
            self.open.pop(request, None)
        super().shutdown_request(request)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


class Server6(Server):
    address_family = socket.AF_INET6


def serve(app, host="127.0.0.1", port=0):
    """-> (server, url).  Call server.serve_forever()."""
    allowed = {"127.0.0.1", "localhost", "[::1]"} if host in ("127.0.0.1", "localhost", "::1") else set()
    server = (Server6 if ":" in host else Server)((host, port), make_handler(app, allowed))
    shown = "127.0.0.1" if host == "0.0.0.0" else "::1" if host == "::" else host
    return server, "http://%s:%d/#%s" % ("[%s]" % shown if ":" in shown else shown, server.server_address[1], app.token)
