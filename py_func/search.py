"""Search terms and the digest of a capture, run in the background and kept beside the scan.

A filter that needs a search which is still running raises Pending; ask again a moment later.
"""

from __future__ import annotations

import json
import operator
import os
import threading
from array import array
from bisect import bisect_left, bisect_right
from itertools import compress, islice

from . import content, engine, opened
from .engine_py import Cancelled, CaptureError

SYNC_PACKETS = 300_000
SYNC_SECONDS_AT_MOST = 0.5


class FilterError(ValueError):
    pass


class Pending(FilterError):
    def __init__(self, what, done, total):
        super().__init__("searching")
        self.what, self.done, self.total = what, done, total


class Hits:
    """Where one search term matched: parallel arrays sorted by frame."""

    def __init__(self, path, flow_of):
        raw = content._array(path, "I")
        stored = len(raw)
        while stored and raw[stored - 3] == content.BEYOND:
            stored -= 3
        beyond = raw[stored + 1::3]
        del raw[stored:]
        self.frame = raw[0::3]
        self.off = raw[1::3]
        self.what = raw[2::3]
        self.cut = os.path.isfile(path[:-4] + ".cut")
        self.warning = ""
        by_flow = {}
        for k, flow in enumerate(map(flow_of.__getitem__, self.frame)):
            try:
                by_flow[flow].append(k)
            except KeyError:
                by_flow[flow] = array("I", (k,))
        for flow in beyond:
            by_flow.setdefault(flow, array("I"))
        self.by_flow = by_flow
        self.flows = frozenset(by_flow)
        self.flow_of = flow_of

    def row(self, k):
        """One hit as a list shows it: (frame, offset, length, goes on in later packets, flow)."""
        frame, what = self.frame[k], self.what[k]
        return (frame, self.off[k], what & 0x7FFF, what >> 15 & 1, self.flow_of[frame])

    def listed(self, flows):
        """The hits within some flows, in the order of their rows and none twice, read from the arrays a page at a time."""
        keep = self.flows.intersection(flows)
        at = _row_order(self.frame, self.off, self.what)
        if len(keep) < len(self.flows):
            within = map(keep.__contains__, map(self.flow_of.__getitem__, map(self.frame.__getitem__, at)))
            at = array("I", compress(at, within))
        return Listed(self, at)

    def of_frame(self, flow, frame):
        return [[self.off[k], self.what[k] & 0x7FFF, bool(self.what[k] & 0x8000)]
                for k in self.by_flow.get(flow, ()) if self.frame[k] == frame]


class Listed:
    """Rows of the hits at some places of a term's arrays; a slice of it makes the rows."""

    def __init__(self, hits, at):
        self.hits, self.at = hits, at

    def upto(self, frame):
        """How many rows there are up to and with a frame."""
        return bisect_left(self.at, bisect_right(self.hits.frame, frame))

    def __len__(self):
        return len(self.at)

    def __getitem__(self, page):
        return [self.hits.row(k) for k in self.at[page]]


def _row_order(frame, off, what):
    """Places of a term's hits ordered as their rows are.  They are stored by frame, offset and pattern: only hits
    at one offset of one frame can be out of order, or give the same row twice."""
    n = len(frame)
    same = map(operator.and_, map(operator.eq, frame, islice(frame, 1, None)), map(operator.eq, off, islice(off, 1, None)))
    shared = list(compress(range(n), same))
    if not shared:
        return range(n)
    at, done, k = array("I"), 0, 0
    while k < len(shared):
        first = shared[k]
        while k + 1 < len(shared) and shared[k + 1] == shared[k] + 1:
            k += 1
        end = shared[k] + 2
        k += 1
        at.extend(range(done, first))
        at.extend(j for _, j in sorted({(what[j] & 0x7FFF, what[j] >> 15 & 1): j for j in range(first, end)}.items()))
        done = end
    at.extend(range(done, n))
    return at


class _Job:
    def __init__(self, what, run):
        self.what = what
        self.done = self.total = 0
        self.error = self.warning = ""
        self.final = False
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(run,), daemon=True)
        self.thread.start()

    def progress(self, done, total, *_):
        self.done, self.total = done, total

    def _run(self, run):
        try:
            self.warning = run(self) or ""
        except Cancelled:
            self.error = "stopped"
        except (CaptureError, OSError, ValueError) as exc:
            self.error = str(exc) or type(exc).__name__
            self.final = isinstance(exc, content.TooSlow)


def _digested(folder):
    """Is the digest there, and written by this version?"""
    try:
        with open(os.path.join(folder, "d_meta.json"), "r", encoding="utf-8") as fh:
            return json.load(fh).get("version", 0) >= content.DIGEST_VERSION
    except (OSError, ValueError, AttributeError):
        return False


class Searcher:
    def __init__(self, session):
        self.session = session
        self.lock = threading.Lock()
        self.found = {}
        self.jobs = {}
        self.digesting = None
        self.decrypted = {}
        self.closed = ((), frozenset())
        self.may_open = None

    def _wait(self, job, block, forget):
        """A job that failed says so to who asks next; after that it is run anew, unless that is no use."""
        small = self.session.meta["packets"] <= SYNC_PACKETS
        job.thread.join(None if block else SYNC_SECONDS_AT_MOST if small else 0.05)
        if job.thread.is_alive():
            raise Pending(job.what, job.done, job.total)
        if job.error:
            if not job.final:
                with self.lock:
                    forget(job)
            raise FilterError("%s: %s" % (job.what, job.error))

    def _forget_search(self, key):
        def forget(job):
            if self.jobs.get(key) is job:
                del self.jobs[key]
        return forget

    def _forget_digest(self, job):
        if self.digesting is job:
            self.digesting = None

    def _make_way(self):
        """One search at a time for a capture: what still runs for another term is ended."""
        for key, job in list(self.jobs.items()):
            if job.thread.is_alive():
                job.stop.set()
                del self.jobs[key]

    def hits(self, spec, block=False):
        """-> Hits for a pattern.Spec.  Raises Pending while the capture is still being read.

        Hits.warning says what went wrong on the way to them ("" when nothing did).
        """
        s = self.session
        path = os.path.join(s.store.folder, "s%d_%s.u32" % (content.SEARCH_VERSION, spec.key))
        with self.lock:
            got = self.found.get(spec.key)
            if got is not None:
                return got
            job = self.jobs.get(spec.key)
            if job is None and os.path.isfile(path):
                got = self.found[spec.key] = Hits(path, s.store.pkt_flow())
                return got
            if job is None:
                def run(j):
                    return engine.search(s.capture, s.store.folder, spec, path, j.progress, j.stop.is_set)
                self._make_way()
                job = self.jobs[spec.key] = _Job(spec.text, run)
        self._wait(job, block, self._forget_search(spec.key))
        with self.lock:
            self.jobs.pop(spec.key, None)
            got = self.found.get(spec.key)
            if got is None:
                got = self.found[spec.key] = Hits(path, s.store.pkt_flow())
                got.warning = job.warning
            return got

    def keys(self):
        """What tells the keys of now from those of before; empty without keys."""
        return opened.state(getattr(self.session, "keys", None))

    def flows(self, spec, block=False):
        """The streams a term matches in, in their packets or in what the keys open."""
        return self.hits(spec, block).flows | self.opened(spec, block).flows

    def _unread(self, keys, before):
        """The streams that these keys may open and that were not read to their end before."""
        if self.may_open is None:
            self.may_open = opened.candidates(self.session.store)
        closed = self.closed[1] if self.closed[0] == keys else ()
        whole = before.whole if before else ()
        return [f for f in self.may_open if f not in whole and f not in closed]

    def opened(self, spec, block=False):
        """-> opened.Found for a pattern.Spec: where it matched in decrypted bytes.  Raises Pending like hits.

        Keys added since the last time are used for the streams that were not read to their end with those before.
        """
        keys = self.keys()
        if not keys:
            return opened.NOTHING
        with self.lock:
            before = self.decrypted.get(spec.key)
            if before is not None and before.keys == keys:
                return before
            job = self.jobs.get((spec.key, keys))
            if job is None:
                todo = self._unread(keys, before)
                found = opened.Found(keys, before)
                if not todo:
                    self.decrypted[spec.key] = found
                    return found

                def run(j):
                    opened.search(self.session, spec, todo, found, j.progress, j.stop.is_set)
                    j.found, j.shut = found, set() if found.died else set(todo) - found.opens - found.failed
                self._make_way()
                job = self.jobs[spec.key, keys] = _Job("decrypted", run)
        self._wait(job, block, self._forget_search((spec.key, keys)))
        with self.lock:
            if self.jobs.pop((spec.key, keys), None) is job:
                self.decrypted[spec.key] = job.found
                kept = self.closed[1] if self.closed[0] == keys else frozenset()
                self.closed = (keys, kept | job.shut)
            return job.found

    def digest(self, block=False):
        """Make sure the d_* files exist.  Raises Pending while they are being written."""
        s = self.session
        if _digested(s.store.folder):
            return
        with self.lock:
            job = self.digesting
            if job is None:
                def run(j):
                    return engine.digest(s.capture, s.store.folder, j.progress, j.stop.is_set)
                job = self.digesting = _Job("comparing", run)
        self._wait(job, block, self._forget_digest)

    def stop(self):
        with self.lock:
            for job in list(self.jobs.values()) + ([self.digesting] if self.digesting else []):
                job.stop.set()
