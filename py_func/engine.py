"""Pick an engine (Rust core if built, else Python), run it, keep the result in the cache folder."""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
import zlib

try:
    import fcntl
except ImportError:
    fcntl = None

from . import content, engine_py
from .engine_py import Cancelled, CaptureError

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.environ.get("TRAWL_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "trawl")
_PACKED = {b"\x1f\x8b": "gzip", b"BZ": "bz2", b"\xfd7": "xz", b"\x28\xb5": "zstd"}
_MAGIC_OF = {kind: magic for magic, kind in _PACKED.items()}
_OURS = re.compile(r"[0-9a-f]{20}(\.tmp-[0-9a-z]+)?")
_RESULT = re.compile(r"[a-z0-9_]+\.(u8|u16|u32|u64|i64|f64)|ips\.bin|strings\.txt|dns\.tsv|asks\.tsv|meta\.json|done|capture"
                     r"|capture\.tmp-[0-9a-z]+|s_[0-9a-f]{20}\.(u32|cut|pat)(\.tmp-[0-9a-z]+)?|d_[a-z]+\.(txt|json)")


_LENS = re.compile(r"lens-[a-z0-9_]{6,12}")
_LENS_FILES = frozenset(("flags.u32", "label.u32", "name.u32", "kind.u8", "limits.txt", "lensed.u32", "period.f32"))
DROPS = "drop"
_DROP = re.compile(r"[0-9a-f]{12}")
DROP_AGE = 86400

_versions = {}


def _candidates():
    exe = "trawl-core.exe" if os.name == "nt" else "trawl-core"
    for cand in (os.environ.get("TRAWL_CORE"), os.path.join(_ROOT, "core", "target", "release", exe)):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            yield cand


def _version(path):
    """What ``trawl-core version`` prints; -1 for a core too old to know the question."""
    try:
        key = (path, os.stat(path).st_mtime_ns)
    except OSError:
        return -1
    if key not in _versions:
        try:
            out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10).stdout
            _versions[key] = int(out.strip())
        except (OSError, ValueError, subprocess.SubprocessError):
            _versions[key] = -1
    return _versions[key]


def core_path():
    """The Rust core binary that writes what this version reads, or None."""
    for cand in _candidates():
        if _version(cand) == engine_py.VERSION:
            return cand
    return None


def core_stale():
    """True if a core is there but was built from other sources (rebuild it: --build)."""
    return core_path() is None and any(True for _ in _candidates())


CORE_MAX_FLOWS = 4_000_000


def cache_dir(path, max_flows=0):
    st = os.stat(path)
    key = "%s|%d|%d|%d|%d" % (os.path.abspath(path), st.st_size, st.st_mtime_ns, engine_py.VERSION, max_flows)
    return os.path.join(CACHE, hashlib.sha1(key.encode()).hexdigest()[:20])


_IN = 1 << 16
_OUT = 1 << 18
_ROOM_EVERY = 1 << 25
UNPACK_FLOOR = 1 << 30
_HEAD = 512
_NG = b"\x0a\x0d\x0d\x0a"
_CONVERT = "%s capture: convert with editcap -F pcapng"
_FOREIGN = ((b"snoop\0\0\0", _CONVERT % "snoop"), (b"RTSS", _CONVERT % "NetMon"), (b"GMBU", _CONVERT % "NetMon"),
            (b"TRSNIFF data", _CONVERT % "Sniffer"), (b"XCP\0", _CONVERT % "Sniffer"),
            (b"btsnoop\0", _CONVERT % "btsnoop"), (b"LOGG", _CONVERT % "BLF"),
            (b"ObserverPktBuffer", _CONVERT % "Observer"), (b"\x54\x52\x00\x64\x00", _CONVERT % "nettl"),
            (b"\x0d\x0a\x0d\x0d\x0d\x0a", "pcapng damaged in transfer (line ends converted)"),
            (b"\x0a\x0d\x0a", "pcapng damaged in transfer (line ends converted)"),
            (b"PK\x03\x04", "zip archive: unpack it first"), (b"7z\xbc\xaf\x27\x1c", "7z archive: unpack it first"),
            (b"Rar!\x1a\x07", "rar archive: unpack it first"), (b"\x04\x22\x4d\x18", "lz4 file: decompress it first"),
            (b"\x1f\x9d", ".Z file: decompress it first"), (b"\x1f\x8b", "gzip file: decompress it first"),
            (b"BZh", "bz2 file: decompress it first"), (b"\xfd7zXZ", "xz file: decompress it first"))
_TEXT = bytes(range(32, 256)) + b"\t\n\r\f"


def _what(head):
    """A few words on what a file that is no capture is, from its first bytes."""
    if not head:
        return "empty file"
    for magic, text in _FOREIGN:
        if head.startswith(magic):
            return text
    if head[257:262] == b"ustar":
        return "tar archive: unpack it first"
    if not head.translate(None, _TEXT):
        return "text, not a pcap or pcapng file"
    return "not a pcap or pcapng file"


def _must_be_capture(head):
    if head[:4] != _NG and head[:4] not in engine_py._MAGICS:
        raise CaptureError(_what(head))


def _decoder(kind):
    if kind == "gzip":
        return zlib.decompressobj(31)
    if kind == "bz2":
        import bz2
        return bz2.BZ2Decompressor()
    if kind == "xz":
        import lzma
        return lzma.LZMADecompressor()
    try:
        from compression import zstd
    except ImportError:
        raise CaptureError("zstd needs Python 3.14+; decompress the file first")
    return zstd.ZstdDecompressor()


def _salvage(dec, data):
    """What ``dec`` gives of ``data`` before the error, fed byte by byte."""
    try:
        for at in range(len(data)):
            piece = dec.decompress(data[at:at + 1])
            if piece:
                yield piece
    except zlib.error:
        return


def _past_padding(src, data):
    """``data`` and what follows in ``src`` from the first byte that is not zero."""
    data = data.lstrip(b"\0")
    while not data:
        data = src.read(_IN)
        if not data:
            return b""
        data = data.lstrip(b"\0")
    return data


def _room(folder):
    """Refuse to unpack further when the cache volume is about to fill."""
    use = shutil.disk_usage(folder)
    if use.free < min(UNPACK_FLOOR, use.total // 10):
        raise CaptureError("not enough disk space to unpack")


def _inflate(src, kind, dec):
    """The decompressed bytes of ``src`` piece by piece, member after member."""
    data, full = b"", False
    while True:
        if not data and getattr(dec, "needs_input", not full):
            data = src.read(_IN)
            if not data:
                raise EOFError("cut short")
        saved = dec.copy() if kind == "gzip" else None
        try:
            piece = dec.decompress(data, _OUT)
        except zlib.error:
            yield from _salvage(saved, data)
            raise
        data, full = getattr(dec, "unconsumed_tail", b""), len(piece) == _OUT
        if piece:
            yield piece
        if dec.eof:
            data = dec.unused_data + data
            if kind == "xz":
                data = _past_padding(src, data)
            if len(data) < len(_MAGIC_OF[kind]):
                data += src.read(_IN)
            if not data:
                return
            if not data.startswith(_MAGIC_OF[kind]):
                raise EOFError("bytes after the end")
            dec, full = _decoder(kind), False


def _unpack(path, kind, dest, progress, cancel):
    """-> None, or what went wrong part way (what was read before that is kept)."""
    dec = _decoder(kind)
    size = os.path.getsize(path)
    done, head, note, checked = 0, b"", None, 0
    folder = os.path.dirname(dest)
    _room(folder)
    with open(path, "rb") as src, open(dest, "wb") as out:
        pieces = _inflate(src, kind, dec)
        while True:
            if cancel is not None and cancel():
                raise Cancelled()
            try:
                piece = next(pieces, b"")
            except Exception:
                note, piece = "compressed file damaged after %.1f MB" % (done / 1e6), b""
            if not piece:
                break
            out.write(piece)
            done += len(piece)
            if done - checked >= _ROOM_EVERY:
                out.flush()
                _room(folder)
                checked = done
            if len(head) < _HEAD:
                head = (head + piece)[:_HEAD]
                if len(head) == _HEAD:
                    _must_be_capture(head)
            if progress is not None:
                progress("unpack", min(src.tell(), size), size, 0)
    if note and done < 24:
        raise CaptureError("damaged %s file" % kind)
    if len(head) < _HEAD:
        _must_be_capture(head)
    return note


def _ours(folder):
    """True if everything in ``folder`` is something a scan writes."""
    try:
        return all(_RESULT.fullmatch(name) for name in os.listdir(folder))
    except OSError:
        return False


class CoreDied(CaptureError):
    """The core ended without saying why."""

    def __init__(self, code):
        super().__init__("core failed (%d)" % code)
        self.code = code


class _Watch(threading.Thread):
    """Kill a core as soon as ``cancel`` says so, not at its next line."""

    def __init__(self, proc, cancel):
        super().__init__(daemon=True)
        self.proc, self.cancel, self.over, self.killed = proc, cancel, threading.Event(), False
        if cancel is not None:
            self.start()

    def run(self):
        while not self.over.wait(0.05):
            if self.cancel():
                self.killed = True
                self.proc.kill()
                return


def _run(args, cancel, handle):
    """Run the core and hand the words of each line to ``handle``.  -> its ERR text"""
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    watch = _Watch(proc, cancel)
    err = ""
    try:
        for line in proc.stdout:
            part = line.split()
            if part and part[0] == "ERR":
                err = line[4:].strip()
            elif part:
                handle(part)
    finally:
        watch.over.set()
        proc.stdout.close()
        code = proc.wait()
    if watch.killed or (cancel is not None and cancel()):
        raise Cancelled()
    if code != 0:
        raise CaptureError(err) if err else CoreDied(code)


def _core_scan(core, plain, work, limit, progress, cancel):
    """Scan with the core.  -> its exit code when it died without saying why."""
    def handle(part):
        if part[0] == "P" and progress is not None:
            progress("read", int(part[1]), int(part[2]), int(part[3]))

    try:
        _run([core, "scan", plain, work, "--max-flows", str(limit)], cancel, handle)
    except CoreDied as exc:
        return exc.code
    return 0


def _empty(work, keep):
    """Delete what a failed scan left in ``work``, all but ``keep``."""
    for name in os.listdir(work):
        item = os.path.join(work, name)
        if item != keep:
            if os.path.isdir(item):
                shutil.rmtree(item)
            else:
                os.remove(item)


def _stamp_of(out):
    try:
        with open(os.path.join(out, "done")) as fh:
            stamp = json.load(fh)
    except (OSError, ValueError):
        return None
    return stamp if isinstance(stamp, dict) else None


def _core_id(core):
    """Which build of the core this is."""
    try:
        return "%s|%d" % (core, os.stat(core).st_mtime_ns)
    except OSError:
        return core


def _fresh(out, core):
    """A finished scan in ``out`` that does not stand in for what a working core would write now."""
    stamp = _stamp_of(out)
    if stamp is None:
        return False
    fallback = stamp.get("fallback")
    return fallback is None or core is None or fallback == _core_id(core)


_held = {}


def _hold(plain):
    """Keep an unpacked copy open and share-locked while this process may read it.  -> it is there"""
    try:
        fh = open(plain, "rb")
    except OSError:
        return False
    try:
        if fcntl is not None:
            fcntl.flock(fh, fcntl.LOCK_SH)
        there = os.fstat(fh.fileno()).st_nlink > 0
    except OSError:
        there = True
    if not there:
        fh.close()
        return False
    old = _held.pop(plain, None)
    if old is not None:
        old.close()
    _held[plain] = fh
    return True


def _drop_copy(plain):
    """Delete an unpacked copy unless some trawl still holds it."""
    try:
        if fcntl is None:
            os.remove(plain)
            return
        with open(plain, "rb") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.remove(plain)
    except OSError:
        pass


def _let_go():
    """trawl ends: the unpacked copies it read go, their scans stay."""
    for plain, fh in list(_held.items()):
        fh.close()
        _drop_copy(plain)
    _held.clear()


_ending = threading.Event()
_unfinished = set()
_END_WAIT = 5.0


def _stops(cancel):
    """``cancel``, or trawl is ending."""
    return lambda: _ending.is_set() or (cancel is not None and cancel())


def _remove(path):
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            os.remove(path)
        except OSError:
            pass


def _end():
    """trawl ends: stop the unpack or scan that runs, so that nothing it was writing stays."""
    _ending.set()
    deadline = time.monotonic() + _END_WAIT
    while _unfinished and time.monotonic() < deadline:
        time.sleep(0.02)
    for path in list(_unfinished):
        _remove(path)
    _let_go()


atexit.register(_end)


def _ready(path, kind, plain, progress, cancel):
    """Make sure the unpacked copy next to a cached scan is there and held."""
    if _hold(plain):
        return
    tmp = "%s.tmp-%s" % (plain, secrets.token_hex(6))
    _unfinished.add(tmp)
    try:
        _unpack(path, kind, tmp, progress, _stops(cancel))
        if not os.path.isfile(plain):
            os.replace(tmp, plain)
    finally:
        _remove(tmp)
        _unfinished.discard(tmp)
    _hold(plain)


def prepare(path, progress=None, cancel=None, engine="auto", max_flows=None):
    """Scan ``path`` (or reuse the cached scan).  -> (result folder, path of the plain capture)"""
    if not os.path.isfile(path):
        raise CaptureError("no such file: %s" % path)
    if os.path.getsize(path) == 0:
        raise CaptureError("empty file")
    core = core_path() if engine in ("auto", "rust") else None
    if engine == "rust" and core is None:
        raise CaptureError("Rust core %s (python trawl.py --build)" % ("out of date" if core_stale() else "not built"))
    limit = max(16, int(max_flows)) if max_flows else (CORE_MAX_FLOWS if core else engine_py.DEFAULT_MAX_FLOWS)
    out = cache_dir(path, limit)
    with open(path, "rb") as fh:
        head = fh.read(_HEAD)
    kind = _PACKED.get(head[:2])
    if not kind:
        _must_be_capture(head)
    _private()
    copy = os.path.join(out, "capture")
    if _fresh(out, core):
        if kind:
            _ready(path, kind, copy, progress, cancel)
        return out, copy if kind else path
    work = "%s.tmp-%s" % (out, secrets.token_hex(6))
    os.makedirs(work, mode=0o700)
    _unfinished.add(work)
    plain = os.path.join(work, "capture") if kind else path
    cancel = _stops(cancel)
    try:
        notes = [_unpack(path, kind, plain, progress, cancel)] if kind else []
        code = _core_scan(core, plain, work, limit, progress, cancel) if core else 0
        if code and engine == "rust":
            raise CaptureError("core failed (%d)" % code)
        if code:
            _empty(work, plain)
            notes.append("core failed, read by the Python engine")
            limit = max(16, int(max_flows)) if max_flows else engine_py.DEFAULT_MAX_FLOWS
        if code or not core:
            engine_py.scan(plain, work, lambda d, t, p: progress and progress("read", d, t, p), cancel, limit)
        notes = [n for n in notes if n]
        if notes:
            with open(os.path.join(work, "meta.json"), "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            meta["warnings"][:0] = notes
            with open(os.path.join(work, "meta.json"), "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
        st = os.stat(path)
        stamp = {"path": os.path.abspath(path), "size": st.st_size, "mtime": st.st_mtime_ns, "version": engine_py.VERSION}
        if code:
            stamp["fallback"] = _core_id(core)
        with open(os.path.join(work, "done"), "w") as fh:
            json.dump(stamp, fh)
        try:
            os.rename(work, out)
        except OSError:
            if _fresh(out, core) and (not kind or os.path.isfile(copy)):
                shutil.rmtree(work, ignore_errors=True)
            else:
                shutil.rmtree(out, ignore_errors=True)
                os.rename(work, out)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    finally:
        _unfinished.discard(work)
    if kind:
        _ready(path, kind, copy, progress, cancel)
    return out, copy if kind else path


def _private():
    """Make the cache folder owner only; a folder that is there already keeps its permissions."""
    try:
        os.makedirs(CACHE, mode=0o700)
    except FileExistsError:
        return
    try:
        os.chmod(CACHE, 0o700)
    except OSError:
        pass


def drop_path(name):
    """Where a capture that was dropped on the page is kept: its own folder, so it keeps its name."""
    _private()
    folder = os.path.join(CACHE, DROPS, secrets.token_hex(6))
    os.makedirs(folder, mode=0o700)
    return os.path.join(folder, name)


def _drops():
    base = os.path.join(CACHE, DROPS)
    try:
        return [os.path.join(base, name) for name in os.listdir(base) if _DROP.fullmatch(name)]
    except OSError:
        return []


def forget(path):
    """Delete a dropped capture.  Anything that drop_path did not make is left alone."""
    folder = os.path.dirname(os.path.abspath(path))
    if folder in (os.path.abspath(f) for f in _drops()):
        shutil.rmtree(folder, ignore_errors=True)


def _lens_folders():
    """Work folders a lens pass left behind (a process that was killed half way)."""
    try:
        names = os.listdir(CACHE)
    except OSError:
        return []
    out = []
    for name in names:
        folder = os.path.join(CACHE, name)
        try:
            if _LENS.fullmatch(name) and os.path.isdir(folder) and set(os.listdir(folder)) <= _LENS_FILES:
                out.append(folder)
        except OSError:
            pass
    return out


def prune():
    """Drop cached scans whose capture is gone or changed, or that another version wrote."""
    for folder in _lens_folders():
        try:
            if time.time() - os.path.getmtime(folder) > 3600:
                shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            pass
    for folder in _drops():
        try:
            if time.time() - os.path.getmtime(folder) > DROP_AGE:
                shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            pass
    try:
        names = os.listdir(CACHE)
    except OSError:
        return
    for name in names:
        folder = os.path.join(CACHE, name)
        if not _OURS.fullmatch(name) or not os.path.isdir(folder) or not _ours(folder):
            continue
        try:
            with open(os.path.join(folder, "done")) as fh:
                stamp = json.load(fh)
            st = os.stat(stamp["path"])
            keep = "." not in name and stamp["version"] == engine_py.VERSION and st.st_size == stamp["size"] \
                and st.st_mtime_ns == stamp["mtime"]
            if keep:
                _drop_copy(os.path.join(folder, "capture"))
        except (OSError, ValueError, KeyError, TypeError):
            try:
                keep = time.time() - os.path.getmtime(folder) < 3600 and not os.path.isfile(os.path.join(folder, "done"))
            except OSError:
                keep = False
        if not keep:
            shutil.rmtree(folder, ignore_errors=True)


def clear():
    """Delete every cached scan (and nothing else that may live in CACHE)."""
    try:
        names = os.listdir(CACHE)
    except OSError:
        return
    for name in names:
        folder = os.path.join(CACHE, name)
        if _OURS.fullmatch(name) and os.path.isdir(folder) and _ours(folder):
            shutil.rmtree(folder, ignore_errors=True)
    for folder in _drops() + _lens_folders():
        shutil.rmtree(folder, ignore_errors=True)
    try:
        os.rmdir(os.path.join(CACHE, DROPS))
    except OSError:
        pass
    try:
        os.rmdir(CACHE)
    except OSError:
        pass


def _core(args, progress, cancel):
    """Run the core with ``args``; hand its P lines to ``progress``.  -> the words of its OK line"""
    ok = []

    def handle(part):
        if part[0] == "P" and progress is not None:
            progress(*[int(x) for x in part[1:]])
        elif part[0] == "OK":
            ok[:] = part[1:]

    _run(args, cancel, handle)
    return ok


def search(plain, folder, spec, out, progress=None, cancel=None, limit=content.MAX_HITS):
    """Find a pattern.Spec in a scanned capture; the hits land in ``out`` (see content.search).  -> a warning or None"""
    from . import rxprog
    work = "%s.tmp-%s" % (out, secrets.token_hex(6))
    core = core_path()
    program = note = None
    if core and spec.regex is not None:
        program = rxprog.compile(spec.regex)
        if program is None:
            core = None
    try:
        cut = None
        if core:
            pat = work + ".pat"
            with open(pat, "wb") as fh:
                fh.write((len(spec.alts) + (program is not None)).to_bytes(4, "little"))
                for p, m in spec.alts:
                    fh.write(len(p).to_bytes(4, "little") + p + m)
                if program is not None:
                    fh.write((0x80000000 | len(program)).to_bytes(4, "little") + program)
            try:
                ok = _core([core, "search", plain, folder, pat, work, "--limit", str(limit)], progress, cancel)
                cut = len(ok) > 1 and ok[1] == "1"
            except CoreDied:
                note = "core failed, searched by the Python engine"
            except CaptureError:
                if program is None:
                    raise
            finally:
                os.remove(pat)
        if cut is None:
            _, cut = content.search(plain, folder, spec.alts, work, progress, cancel, limit,
                                    [spec.regex] if spec.regex is not None else ())
        if cut:
            with open(out[:-4] + ".cut", "w"):
                pass
        os.replace(work, out)
    except BaseException:
        try:
            os.remove(work)
        except OSError:
            pass
        raise
    return note


def digest(plain, folder, progress=None, cancel=None):
    """Write the d_* files of a scanned capture (see content.digest)."""
    core = core_path()
    if core:
        _core([core, "digest", plain, folder], progress, cancel)
    else:
        content.digest(plain, folder, progress, cancel)
