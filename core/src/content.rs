//! Second passes over a scanned capture: pattern search, and the digest two captures are compared by.
//! Mirrors py_func/content.py (the module text there explains the outputs); tests/test_engines.py
//! checks that both write the same bytes.
//!
//! The capture is read once, front to back, a window at a time.  What depends only on a packet
//! (matching, hashing) is done by several threads; what depends on the packets before it (the
//! seams of a flow, first-come tables, the limit) is then applied in file order.

use crate::hash::md5_key;
use crate::rx;
use crate::{dissect, frag_key, rd16, rd32, Fk, FxMap, Hit, Ip, Part as Layer};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

const MAX_FRAME: usize = 1 << 18;
pub const MAX_HITS: usize = 2_000_000;
const MAX_PATTERN: usize = 256;
const SEAMS: usize = 1 << 18;
const RX_REACH: usize = 1024;
const HOLD: usize = 32;
const HOLD_BYTES: usize = 1 << 18;
const HELD_BYTES: usize = 1 << 26;
const FAR: i64 = 1 << 24;
const DATAGRAMS: usize = 1024;
const DATAGRAM_BYTES: usize = 1 << 24;
const FRAGMENTS: usize = 512;
const DISTINCT: usize = 1 << 20;
const KINDS: [&str; 5] = ["payload", "prefix", "head", "string", "shape"];
const DIGEST_VERSION: u32 = 3;
const SIMS: usize = 1 << 17;
const SIM_WINDOW: usize = 128;
const SIM_BINS: usize = 32;
const SIM_LEAST: usize = 32;
const WINDOW: usize = 1 << 23;
const SHARE: usize = 64;

fn bad(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_string())
}

enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn at(&self, i: usize) -> Option<&Json> {
        match self {
            Json::Arr(items) => items.get(i),
            _ => None,
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            Json::Num(v) => Some(*v),
            _ => None,
        }
    }
    fn text(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn items(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonText<'a> {
    b: &'a [u8],
    p: usize,
}

impl JsonText<'_> {
    fn space(&mut self) {
        while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\n' | b'\r' | b'\t') {
            self.p += 1;
        }
    }

    fn word(&mut self, word: &[u8], value: Json) -> Option<Json> {
        if self.b[self.p..].starts_with(word) {
            self.p += word.len();
            Some(value)
        } else {
            None
        }
    }

    fn string(&mut self) -> Option<String> {
        self.p += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.p)?;
            self.p += 1;
            match c {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let e = *self.b.get(self.p)?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = std::str::from_utf8(self.b.get(self.p..self.p + 4)?).ok()?;
                            self.p += 4;
                            let ch = char::from_u32(u32::from_str_radix(hex, 16).ok()?).unwrap_or('?');
                            out.extend_from_slice(ch.encode_utf8(&mut [0u8; 4]).as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > 64 {
            return None;
        }
        self.space();
        match *self.b.get(self.p)? {
            b'n' => self.word(b"null", Json::Null),
            b'N' => self.word(b"NaN", Json::Num(f64::NAN)),
            b'I' => self.word(b"Infinity", Json::Num(f64::INFINITY)),
            b'-' if self.b[self.p..].starts_with(b"-Infinity") => self.word(b"-Infinity", Json::Num(f64::NEG_INFINITY)),
            b't' => self.word(b"true", Json::Bool(true)),
            b'f' => self.word(b"false", Json::Bool(false)),
            b'"' => self.string().map(Json::Str),
            b'[' => {
                self.p += 1;
                let mut items = Vec::new();
                loop {
                    self.space();
                    if *self.b.get(self.p)? == b']' {
                        self.p += 1;
                        return Some(Json::Arr(items));
                    }
                    if !items.is_empty() {
                        if self.b[self.p] != b',' {
                            return None;
                        }
                        self.p += 1;
                    }
                    items.push(self.value(depth + 1)?);
                }
            }
            b'{' => {
                self.p += 1;
                let mut items = Vec::new();
                loop {
                    self.space();
                    if *self.b.get(self.p)? == b'}' {
                        self.p += 1;
                        return Some(Json::Obj(items));
                    }
                    if !items.is_empty() {
                        if self.b[self.p] != b',' {
                            return None;
                        }
                        self.p += 1;
                        self.space();
                    }
                    if *self.b.get(self.p)? != b'"' {
                        return None;
                    }
                    let key = self.string()?;
                    self.space();
                    if *self.b.get(self.p)? != b':' {
                        return None;
                    }
                    self.p += 1;
                    items.push((key, self.value(depth + 1)?));
                }
            }
            _ => {
                let start = self.p;
                while self.p < self.b.len() && matches!(self.b[self.p], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    self.p += 1;
                }
                std::str::from_utf8(&self.b[start..self.p]).ok()?.parse::<f64>().ok().map(Json::Num)
            }
        }
    }
}

/// What the passes need to know of meta.json.
struct Meta {
    pcapng: bool,
    le: bool,
    hdr: usize,
    lt0: u32,
    sec_off: Vec<u64>,
    sec_le: Vec<bool>,
    sec_if: Vec<Vec<u32>>,
    flows: usize,
}

fn read_meta(folder: &Path) -> io::Result<Meta> {
    let raw = fs::read(folder.join("meta.json"))?;
    let json = JsonText { b: &raw, p: 0 }.value(0).ok_or_else(|| bad("bad meta.json"))?;
    let missing = || bad("bad meta.json");
    let pcapng = json.get("format").and_then(Json::text).ok_or_else(missing)? == "pcapng";
    let flows = json.get("flows").and_then(Json::num).ok_or_else(missing)? as usize;
    let mut meta =
        Meta { pcapng, le: true, hdr: 16, lt0: 0, sec_off: Vec::new(), sec_le: Vec::new(), sec_if: Vec::new(), flows };
    if pcapng {
        for s in json.get("sections").and_then(Json::items).ok_or_else(missing)? {
            meta.sec_off.push(s.at(0).and_then(Json::num).ok_or_else(missing)? as u64);
            meta.sec_le.push(s.at(1).and_then(Json::text).ok_or_else(missing)? == "<");
            meta.sec_if.push(Vec::new());
        }
        for i in json.get("ifaces").and_then(Json::items).ok_or_else(missing)? {
            let sec = i.at(0).and_then(Json::num).ok_or_else(missing)? as usize;
            let lt = i.at(1).and_then(Json::num).ok_or_else(missing)? as u32;
            meta.sec_if.get_mut(sec).ok_or_else(missing)?.push(lt);
        }
    } else {
        meta.le = json.get("endian").and_then(Json::text).ok_or_else(missing)? == "<";
        meta.hdr = json.get("hdr").and_then(Json::num).ok_or_else(missing)? as usize;
        meta.lt0 = json.get("linktypes").and_then(|v| v.at(0)).and_then(Json::num).ok_or_else(missing)? as u32;
    }
    Ok(meta)
}

/// One indexed packet: where its captured bytes lie in the window.
#[derive(Clone, Copy)]
struct Desc {
    n: u32,
    flow: u32,
    lt: u32,
    start: u32,
    len: u32,
    wire: u64,
}

struct Frames {
    f: File,
    size: u64,
    buf: Vec<u8>,
    base: u64,
    len: usize,
    offs: BufReader<File>,
    flows: BufReader<File>,
    total: u64,
    n: u64,
    next: Option<(u64, u32)>,
    descs: Vec<Desc>,
    meta: Meta,
}

impl Frames {
    fn open(path: &str, folder: &Path) -> io::Result<Frames> {
        let meta = read_meta(folder)?;
        let f = File::open(path)?;
        let size = f.metadata()?.len();
        let offs = File::open(folder.join("pkt_off.u64"))?;
        let total = offs.metadata()?.len() / 8;
        let flows = File::open(folder.join("pkt_flow.u32"))?;
        if flows.metadata()?.len() / 4 < total {
            return Err(bad("pkt_flow.u32 is shorter than pkt_off.u64"));
        }
        Ok(Frames {
            f,
            size,
            buf: Vec::new(),
            base: 0,
            len: 0,
            offs: BufReader::with_capacity(1 << 16, offs),
            flows: BufReader::with_capacity(1 << 16, flows),
            total,
            n: 0,
            next: None,
            descs: Vec::new(),
            meta,
        })
    }

    fn index(&mut self) -> io::Result<Option<(u64, u32)>> {
        if let Some(e) = self.next.take() {
            return Ok(Some(e));
        }
        if self.n >= self.total {
            return Ok(None);
        }
        let (mut a, mut b) = ([0u8; 8], [0u8; 4]);
        self.offs.read_exact(&mut a)?;
        self.flows.read_exact(&mut b)?;
        Ok(Some((u64::from_le_bytes(a), u32::from_le_bytes(b))))
    }

    /// Make buf hold the file from `off` on: WINDOW bytes, fewer at its end.
    fn window(&mut self, off: u64) -> io::Result<()> {
        let want = (WINDOW as u64).min(self.size.saturating_sub(off)) as usize;
        if self.buf.len() < WINDOW {
            self.buf.resize(WINDOW, 0);
        }
        if off >= self.base && off < self.base + self.len as u64 {
            let skip = (off - self.base) as usize;
            self.buf.copy_within(skip..self.len, 0);
            self.len -= skip;
        } else {
            self.f.seek(SeekFrom::Start(off))?;
            self.len = 0;
        }
        self.base = off;
        while self.len < want {
            match self.f.read(&mut self.buf[self.len..want]) {
                Ok(0) => break,
                Ok(k) => self.len += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Where the packet at file offset `off` lies in the window; None if it reaches past it.
    fn describe(&self, off: u64) -> io::Result<Option<(u32, usize, usize, u64)>> {
        let m = &self.meta;
        let end_of_file = self.base + self.len as u64 >= self.size;
        if off < self.base {
            return Ok(None);
        }
        let rel = off - self.base;
        if rel > self.len as u64 {
            return Ok(if end_of_file { Some((if m.pcapng { 0 } else { m.lt0 }, self.len, 0, 0)) } else { None });
        }
        let rel = rel as usize;
        let avail = self.len - rel;
        let win = &self.buf[..self.len];
        if !m.pcapng {
            if avail < 16 {
                return Ok(if end_of_file { Some((m.lt0, self.len, 0, 0)) } else { None });
            }
            let incl = rd32(win, rel + 8, m.le) as usize;
            let wlen = rd32(win, rel + 12, m.le) as u64;
            let take = incl.min(MAX_FRAME);
            if avail < m.hdr + take && !end_of_file {
                return Ok(None);
            }
            let start = rel + m.hdr.min(avail);
            return Ok(Some((m.lt0, start, take.min(self.len - start), wlen.max(incl as u64))));
        }
        if avail < 28 {
            return Ok(if end_of_file { Some((0, self.len, 0, 0)) } else { None });
        }
        let sec = m.sec_off.partition_point(|&o| o <= off).max(1) - 1;
        let (le, ifs) = match (m.sec_le.get(sec), m.sec_if.get(sec)) {
            (Some(le), Some(ifs)) => (*le, ifs),
            _ => return Err(bad("bad meta.json")),
        };
        let btype = rd32(win, rel, le);
        let blen = rd32(win, rel + 4, le) as usize;
        let mut a = rd32(win, rel + 8, le) as usize;
        let cap = rd32(win, rel + 20, le) as usize;
        let wl = rd32(win, rel + 24, le) as usize;
        if btype == 3 {
            let take = a.min(blen.saturating_sub(16)).min(MAX_FRAME);
            if avail < 12 + take && !end_of_file {
                return Ok(None);
            }
            let lt = ifs.first().copied().unwrap_or(0);
            return Ok(Some((lt, rel + 12, take.min(avail - 12), a as u64)));
        }
        if btype != 6 {
            a = rd16(win, rel + 8, le) as usize;
        }
        let take = cap.min(blen.saturating_sub(32)).min(MAX_FRAME);
        if avail < 28 + take && !end_of_file {
            return Ok(None);
        }
        let lt = ifs.get(a).copied().unwrap_or(0);
        Ok(Some((lt, rel + 28, take.min(avail - 28), wl.max(cap) as u64)))
    }

    /// The next run of packets that fit in one window: fills `descs`; false when there are no more.
    fn batch(&mut self) -> io::Result<bool> {
        self.descs.clear();
        let Some((first, flow)) = self.index()? else { return Ok(false) };
        self.window(first)?;
        let mut cur = (first, flow);
        loop {
            match self.describe(cur.0)? {
                Some((lt, start, len, wire)) => {
                    self.descs.push(Desc {
                        n: self.n as u32,
                        flow: cur.1,
                        lt,
                        start: start as u32,
                        len: len as u32,
                        wire,
                    });
                    self.n += 1;
                }
                None => {
                    self.next = Some(cur);
                    break;
                }
            }
            match self.index()? {
                Some(e) => cur = e,
                None => break,
            }
        }
        Ok(true)
    }
}

fn threads() -> usize {
    if let Ok(v) = std::env::var("TRAWL_THREADS") {
        if let Ok(n) = v.parse::<usize>() {
            return n.clamp(1, 64);
        }
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8)
}

/// Run `work` over `descs` in shares of `per` packets (returned), taken by whichever thread is free:
/// `outs[i]` gets what the i-th share gave.
#[allow(clippy::type_complexity)]
fn spread<O: Send + Default>(
    descs: &[Desc],
    win: &[u8],
    threads: usize,
    outs: &mut Vec<Mutex<O>>,
    work: &(dyn Fn(&[Desc], &[u8], &mut O) + Sync),
) -> usize {
    let per = if threads <= 1 { descs.len().max(1) } else { (descs.len() / (threads * 6)).clamp(SHARE, 8192) };
    let shares = (descs.len() + per - 1) / per;
    while outs.len() < shares {
        outs.push(Mutex::new(O::default()));
    }
    let run = |i: usize| {
        let mut out = outs[i].lock().unwrap_or_else(|e| e.into_inner());
        work(&descs[i * per..descs.len().min((i + 1) * per)], win, &mut out);
    };
    if shares <= 1 || threads <= 1 {
        (0..shares).for_each(run);
        return per;
    }
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads.min(shares) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= shares {
                    break;
                }
                run(i);
            });
        }
    });
    per
}

fn tick(done: u64, total: u64, hits: Option<usize>) {
    let out = io::stdout();
    let mut lock = out.lock();
    let _ = match hits {
        Some(h) => writeln!(lock, "P {} {} {}", done, total, h),
        None => writeln!(lock, "P {} {}", done, total),
    };
    let _ = lock.flush();
}

/// TCP or UDP payload of a packet: (first byte, end, direction as the scan orders it).
fn payload(data: &[u8], h: &Ip) -> Option<(usize, usize, u8)> {
    let pay = if h.tcp {
        let pay = h.l4 + (((data[h.l4 + 12] >> 4) as usize) << 2);
        if pay < h.l4 + 20 || pay >= h.pend {
            return None;
        }
        pay
    } else if h.proto == 17 && h.ports && h.pend > h.l4 + 8 {
        h.l4 + 8
    } else {
        return None;
    };
    Some((pay, h.pend, direction(h)))
}

struct Pattern {
    pat: Vec<u8>,
    mask: Vec<u8>,
    anchor: usize,
}

impl Pattern {
    #[inline]
    fn at(&self, data: &[u8]) -> bool {
        data.iter().zip(self.pat.iter().zip(self.mask.iter())).all(|(d, (p, m))| d & m == *p)
    }
}

/// What is searched for: byte patterns under masks and regular expressions, each with its number.
struct Wanted {
    masked: Vec<(u32, Pattern)>,
    programs: Vec<(u32, rx::Program)>,
}

/// The patterns file: a count, then for every pattern its length, its bytes and its mask, or, with the
/// top bit of the length set, a regular expression as a program (py_func/rxprog.py).
fn read_patterns(path: &str) -> io::Result<Wanted> {
    let raw = fs::read(path)?;
    let short = || bad("bad patterns file");
    let word =
        |p: usize| raw.get(p..p + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or_else(short);
    let count = word(0)?;
    if count > 0xFFFF {
        return Err(bad("too many patterns"));
    }
    let mut p = 4;
    let mut out = Wanted { masked: Vec::new(), programs: Vec::new() };
    for index in 0..count as u32 {
        let len = word(p)?;
        p += 4;
        if len & 0x8000_0000 != 0 {
            let len = len & 0x7FFF_FFFF;
            let program = raw.get(p..p + len).and_then(rx::Program::read).ok_or_else(|| bad("bad regex program"))?;
            out.programs.push((index, program));
            p += len;
            continue;
        }
        if !(1..=MAX_PATTERN).contains(&len) {
            return Err(bad("pattern length"));
        }
        let mask = raw.get(p + len..p + 2 * len).ok_or_else(short)?.to_vec();
        let pat: Vec<u8> = raw[p..p + len].iter().zip(mask.iter()).map(|(b, m)| if *m == 0 { 0 } else { *b }).collect();
        p += 2 * len;
        if pat.iter().zip(mask.iter()).any(|(b, m)| b & !m != 0) {
            return Err(bad("pattern not normalised"));
        }
        let weight = |i: usize| {
            let common = match pat[i] {
                0x00 => 200,
                0xFF => 120,
                b' ' | b'e' | b't' | b'a' | b'o' | b'E' | b'T' | b'A' | b'O' => 60,
                0x21..=0x7E => 30,
                _ => 0,
            };
            (mask[i].count_ones() as i32) * 256 - common
        };
        let anchor = (0..len).max_by_key(|&i| (weight(i), std::cmp::Reverse(i))).unwrap_or(0);
        out.masked.push((index, Pattern { pat, mask, anchor }));
    }
    if p != raw.len() {
        return Err(short());
    }
    Ok(out)
}

/// Leftmost matches of `p` in `data` that do not overlap.
fn matches(data: &[u8], p: &Pattern, mut found: impl FnMut(usize)) {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let len = p.pat.len();
    if data.len() < len {
        return;
    }
    let k = p.anchor;
    let (ab, am) = (p.pat[k], p.mask[k]);
    let (wb, wm) = (LO * ab as u64, LO * am as u64);
    let stop = data.len() - len + k + 1;
    let mut j = k;
    while j < stop {
        if j + 8 <= stop {
            let w = u64::from_le_bytes([
                data[j],
                data[j + 1],
                data[j + 2],
                data[j + 3],
                data[j + 4],
                data[j + 5],
                data[j + 6],
                data[j + 7],
            ]);
            let x = (w & wm) ^ wb;
            let t = x.wrapping_sub(LO) & !x & HI;
            if t == 0 {
                j += 8;
                continue;
            }
            j += (t.trailing_zeros() / 8) as usize;
        } else if data[j] & am != ab {
            j += 1;
            continue;
        }
        let start = j - k;
        if p.at(&data[start..start + len]) {
            found(start);
            j = start + len + k;
        } else {
            j += 1;
        }
    }
}

/// A fragment or a TCP payload: `data` lies at `off` in `frame`, after the byte `before`.  `cands`: where a
/// match that goes on in the next payload may start (which pattern, where).  `mark`: where TCP's payload starts.
#[derive(Clone, Copy)]
struct Piece<'a> {
    frame: u32,
    flow: u32,
    off: u32,
    data: &'a [u8],
    before: u8,
    mark: u32,
    cands: &'a [(u32, u32)],
}

/// A piece that outlives the window it was read in.
struct Kept {
    frame: u32,
    flow: u32,
    off: u32,
    data: Vec<u8>,
    before: u8,
    mark: u32,
    cands: Vec<(u32, u32)>,
}

impl Kept {
    fn of(p: &Piece) -> Kept {
        Kept {
            frame: p.frame,
            flow: p.flow,
            off: p.off,
            data: p.data.to_vec(),
            before: p.before,
            mark: p.mark,
            cands: p.cands.to_vec(),
        }
    }
    fn piece(&self) -> Piece<'_> {
        Piece {
            frame: self.frame,
            flow: self.flow,
            off: self.off,
            data: &self.data,
            before: self.before,
            mark: self.mark,
            cands: &self.cands,
        }
    }
}

/// Part of a piece: the bytes from the first number up to the second.
type Part<'a> = (Piece<'a>, usize, usize);

/// Where bytes of a tail lie: frame, its flow, offset, how many.
type Place = (u32, u32, u32, u32);

/// The end of a stretch of bytes without a gap, from the first place on where a match may have begun.
#[derive(Default)]
struct Run {
    last: Option<u8>,
    before: u8,
    tail: Vec<u8>,
    places: Vec<Place>,
    cands: Vec<(u32, u32)>,
}

impl Run {
    fn clear(&mut self) {
        self.last = None;
        self.forget();
    }
    fn forget(&mut self) {
        self.tail.clear();
        self.places.clear();
        self.cands.clear();
    }
}

struct Held {
    seq: u32,
    wire: usize,
    torn: bool,
    bytes: usize,
    parts: Vec<(Kept, usize, usize)>,
}

/// One direction of a TCP flow: `next` is the sequence number it goes on at, None until that is known.
#[derive(Default)]
struct Side {
    next: Option<u32>,
    run: Run,
    held: Vec<Held>,
    bytes: usize,
}

struct Segment<'a> {
    seq: u32,
    wire: usize,
    torn: bool,
    parts: &'a [Part<'a>],
}

/// How far sequence number `a` is after `b`, negative when before.
fn ahead(a: u32, b: u32) -> i64 {
    a.wrapping_sub(b) as i32 as i64
}

/// What runs over the borders of packets: `found` (each with its flow), and `covered` (frame, index, from, to),
/// where shorter matches of an expression say nothing new.
struct Seams<'a> {
    pats: &'a Wanted,
    machine: rx::Machine,
    joined: Vec<u8>,
    inside: Vec<(u32, u32)>,
    found: Vec<([u32; 3], u32)>,
    covered: Vec<[u32; 4]>,
    failed: bool,
}

impl Seams<'_> {
    /// Go on with the bytes [start, end) of a piece, the first `over` of which were there already.
    fn extend(&mut self, run: &mut Run, piece: &Piece, start: usize, over: usize, end: usize) {
        let at = start + over;
        if at >= end {
            return;
        }
        let data = &piece.data[at..end];
        self.inside.clear();
        if !run.cands.is_empty() {
            self.across(run, piece, at, data, over);
        }
        if run.cands.is_empty() {
            run.forget();
        }
        let had = run.tail.len();
        let before = if at > 0 { piece.data[at - 1] } else { piece.before };
        if !piece.cands.is_empty() {
            let other = at > 0 && at as u32 != piece.mark && run.last.map_or(false, |last| last != before);
            let literals = self.pats.masked.len() as u32;
            for &(which, pos) in piece.cands {
                let pos = pos as usize;
                if pos < at || pos >= end || (other && pos == at && which >= literals) {
                    continue;
                }
                let new = pos - at;
                if self.inside.iter().any(|&(w, to)| w == which && new < to as usize) {
                    continue;
                }
                run.cands.push((which, (new + had) as u32));
            }
        }
        let last = run.last.replace(data[data.len() - 1]);
        if run.cands.is_empty() {
            run.forget();
            return;
        }
        let mut skip = 0;
        if had == 0 {
            skip = run.cands.iter().map(|c| c.1 as usize).min().unwrap_or(0);
            run.before = if skip > 0 { data[skip - 1] } else { last.unwrap_or(before) };
            run.cands.iter_mut().for_each(|c| c.1 -= skip as u32);
        }
        run.tail.extend_from_slice(&data[skip..]);
        run.places.push((piece.frame, piece.flow, piece.off + (at + skip) as u32, (data.len() - skip) as u32));
        self.shorten(run);
    }

    /// Drop what lies before the first place a match may start at.
    fn shorten(&self, run: &mut Run) {
        let literals = self.pats.masked.len() as u32;
        let far = run.tail.len().saturating_sub(RX_REACH) as u32;
        run.cands.retain(|&(which, pos)| which < literals || pos >= far);
        let Some(first) = run.cands.iter().map(|c| c.1).min() else {
            run.forget();
            return;
        };
        if first == 0 {
            return;
        }
        run.before = run.tail[first as usize - 1];
        run.tail.drain(..first as usize);
        run.cands.iter_mut().for_each(|c| c.1 -= first);
        let mut drop = first;
        let gone = run.places.iter().take_while(|p| {
            let whole = drop >= p.3;
            if whole {
                drop -= p.3;
            }
            whole
        });
        let gone = gone.count();
        run.places.drain(..gone);
        run.places[0].2 += drop;
        run.places[0].3 -= drop;
    }

    fn across(&mut self, run: &mut Run, piece: &Piece, at: usize, data: &[u8], over: usize) {
        let pats = self.pats;
        let literals = pats.masked.len();
        let had = run.tail.len();
        run.cands.sort_unstable();
        self.joined.clear();
        self.joined.push(run.before);
        self.joined.extend_from_slice(&run.tail);
        self.joined.extend_from_slice(&data[..data.len().min(MAX_PATTERN)]);
        let mut cands = std::mem::take(&mut run.cands);
        let mut done: Option<(u32, usize, usize)> = None;
        let mut ready = None;
        let mut barren = (0, 0, false);
        cands.retain(|&(which, pos)| {
            let start = pos as usize;
            let known = done.filter(|d| d.0 == which);
            if (which as usize) < literals {
                let (idx, p) = &pats.masked[which as usize];
                let size = p.pat.len();
                if start + over >= had {
                    return true;
                }
                if start + size <= had {
                    return false;
                }
                let have = &self.joined[start + 1..];
                if have.len() < size {
                    return p.at(have);
                }
                if known.is_none() && p.at(&have[..size]) {
                    report(&run.places, *idx, start, &mut self.found);
                    done = Some((which, start, 0));
                }
                return false;
            }
            if let Some((_, from, to)) = known {
                return start == from || start >= to;
            }
            if start + over >= had {
                return true;
            }
            let (idx, program) = &pats.programs[which as usize - literals];
            if ready.replace(which) != Some(which) {
                program.ready(&mut self.machine);
            } else if barren.0 == which && start < barren.1 {
                return barren.2;
            }
            let mut got = program.at(&self.joined, start + 1, &mut self.machine);
            let short = had + 1 + data.len() - self.joined.len();
            if short > 0 && matches!(got, Ok((_, true))) {
                self.joined.extend_from_slice(&data[data.len() - short..]);
                got = program.at(&self.joined, start + 1, &mut self.machine);
            }
            let Ok((end, open)) = got else {
                self.failed = true;
                return false;
            };
            if end.is_none() {
                barren = (which, program.barren(&self.joined, start + 1), open);
            }
            if let Some(end) = end.map(|e| e - 1).filter(|&e| e > had) {
                let (frame, off, left) = report(&run.places, *idx, start, &mut self.found);
                self.covered.push([frame, *idx, off, off + left]);
                let from = piece.off + at as u32;
                self.covered.push([piece.frame, *idx, from, from + (end - had) as u32]);
                self.inside.push((which, (end - had) as u32));
                done = Some((which, start, end));
            }
            open
        });
        run.cands = cands;
    }
}

/// Note a match that starts at `pos` of the tail and goes on after it -> (frame, offset, what the frame has of it).
fn report(places: &[Place], idx: u32, pos: usize, found: &mut Vec<([u32; 3], u32)>) -> (u32, u32, u32) {
    let mut pos = pos as u32;
    let mut k = 0;
    while pos >= places[k].3 {
        pos -= places[k].3;
        k += 1;
    }
    let (frame, flow, off, size) = places[k];
    let left = size - pos;
    found.push(([frame, off + pos, (idx << 16) | 0x8000 | left.min(0x7FFF)], flow));
    (frame, off + pos, left)
}

/// The directions of TCP flows, and the segments that wait for the ones before them.
struct Streams<'a> {
    seams: Seams<'a>,
    slots: Vec<u32>,
    sides: Vec<Side>,
    waiting: VecDeque<u32>,
    bytes: usize,
    limit: usize,
}

impl<'a> Streams<'a> {
    fn new(pats: &'a Wanted, flows: usize) -> Streams<'a> {
        Streams {
            seams: Seams {
                pats,
                machine: rx::Machine::default(),
                joined: Vec::new(),
                inside: Vec::new(),
                found: Vec::new(),
                covered: Vec::new(),
                failed: false,
            },
            slots: vec![0; 2 * flows],
            sides: Vec::new(),
            waiting: VecDeque::new(),
            bytes: 0,
            limit: if pats.programs.is_empty() { SEAMS } else { SEAMS >> 2 },
        }
    }

    fn side(&mut self, flow: u32, dir: u8) -> usize {
        let key = 2 * flow as usize + dir as usize;
        if key >= self.slots.len() {
            self.slots.resize(key + 2, 0);
        }
        if self.slots[key] == 0 {
            if self.sides.len() >= self.limit {
                self.finish();
            }
            self.sides.push(Side::default());
            self.slots[key] = self.sides.len() as u32;
        }
        self.slots[key] as usize - 1
    }

    /// A SYN says where this direction starts.
    fn opened(&mut self, flow: u32, dir: u8, seq: u32) {
        let k = self.side(flow, dir);
        match self.sides[k].next {
            None => {
                if self.sides[k].held.first().map_or(true, |h| (0..=FAR).contains(&ahead(h.seq, seq))) {
                    self.sides[k].next = Some(seq);
                    self.drain(k);
                }
            }
            Some(next) if ahead(seq, next).abs() > FAR => {
                self.flush(k);
                self.sides[k].run.clear();
                self.sides[k].next = Some(seq);
            }
            _ => {}
        }
    }

    fn segment(&mut self, flow: u32, dir: u8, seg: &Segment) {
        let k = self.side(flow, dir);
        if self.sides[k].next.is_none() {
            let Some(first) = self.sides[k].held.first() else {
                self.hold(k, 0, seg);
                self.waiting.push_back(k as u32);
                self.relieve(k);
                return;
            };
            let (from, wire) = (first.seq, first.wire);
            let by = ahead(seg.seq, from);
            if by == 0 && seg.wire <= wire {
                return;
            }
            self.sides[k].next = Some(if (-FAR..0).contains(&by) { seg.seq } else { from });
            self.drain(k);
        }
        let next = self.sides[k].next.unwrap_or(seg.seq);
        let mut by = ahead(seg.seq, next);
        if by.abs() > FAR {
            self.flush(k);
            self.sides[k].run.clear();
            self.sides[k].next = Some(seg.seq);
            by = 0;
        }
        if by <= 0 {
            take(&mut self.seams, &mut self.sides[k], seg, -by as usize);
            if !self.sides[k].held.is_empty() {
                self.drain(k);
            }
            return;
        }
        let held = &self.sides[k].held;
        if held.iter().any(|h| h.seq == seg.seq && h.wire >= seg.wire) {
            return;
        }
        let at = held.iter().rposition(|h| ahead(h.seq, next) <= by).map_or(0, |i| i + 1);
        self.hold(k, at, seg);
        while self.sides[k].held.len() > HOLD || self.sides[k].bytes > HOLD_BYTES {
            self.skip(k);
        }
        self.relieve(k);
    }

    /// The plain case, done without a look at the bytes: the next segment, and no match that may have begun.
    #[inline]
    fn goes_on(&mut self, flow: u32, s: &Seg, cands: &[(u32, u32)]) -> bool {
        if s.syn || s.lost != 0 || !cands.is_empty() {
            return false;
        }
        let Some(k) = self.slots.get(2 * flow as usize + s.dir as usize).and_then(|k| k.checked_sub(1)) else {
            return false;
        };
        let side = &mut self.sides[k as usize];
        if side.next != Some(s.seq) || !side.run.cands.is_empty() || !side.held.is_empty() {
            return false;
        }
        side.next = Some(s.seq.wrapping_add(s.pend - s.pay));
        side.run.last = Some(s.last);
        true
    }

    fn packet(&mut self, piece: &Piece, s: &Seg) {
        if s.syn {
            self.opened(piece.flow, s.dir, s.seq);
        }
        let size = piece.data.len();
        if size > 0 {
            let seg =
                Segment { seq: s.seq, wire: size + s.lost as usize, torn: s.lost > 0, parts: &[(*piece, 0, size)] };
            self.segment(piece.flow, s.dir, &seg);
        }
    }

    fn hold(&mut self, k: usize, at: usize, seg: &Segment) {
        let bytes = seg.parts.iter().map(|p| p.0.data.len()).sum();
        let parts = seg.parts.iter().map(|(p, from, to)| (Kept::of(p), *from, *to)).collect();
        self.sides[k].held.insert(at, Held { seq: seg.seq, wire: seg.wire, torn: seg.torn, bytes, parts });
        self.sides[k].bytes += bytes;
        self.bytes += bytes;
    }

    fn drain(&mut self, k: usize) {
        let side = &mut self.sides[k];
        while let (Some(first), Some(next)) = (side.held.first(), side.next) {
            let by = ahead(first.seq, next);
            if by > 0 {
                return;
            }
            let held = side.held.remove(0);
            side.bytes -= held.bytes;
            self.bytes -= held.bytes;
            let parts: Vec<Part> = held.parts.iter().map(|(p, from, to)| (p.piece(), *from, *to)).collect();
            let seg = Segment { seq: held.seq, wire: held.wire, torn: held.torn, parts: &parts };
            take(&mut self.seams, side, &seg, -by as usize);
        }
    }

    /// What is missing does not come any more: go on at the first held segment.
    fn skip(&mut self, k: usize) {
        self.sides[k].run.clear();
        self.sides[k].next = self.sides[k].held.first().map(|h| h.seq);
        self.drain(k);
    }

    fn flush(&mut self, k: usize) {
        while !self.sides[k].held.is_empty() {
            self.skip(k);
        }
    }

    fn relieve(&mut self, k: usize) {
        while self.bytes > HELD_BYTES {
            let Some(other) = self.waiting.pop_front() else { break };
            if self.sides[other as usize].next.is_none() {
                self.skip(other as usize);
            }
        }
        if self.bytes > HELD_BYTES {
            self.flush(k);
        }
    }

    fn finish(&mut self) {
        (0..self.sides.len()).for_each(|k| self.flush(k));
        self.sides.clear();
        self.waiting.clear();
        self.slots.fill(0);
    }

    /// Fragments that are next to each other are one stretch; a whole datagram may be a TCP segment.
    fn datagram(&mut self, gram: &Datagram, whole: bool) {
        let (mut run, mut pos) = (Run::default(), 0);
        for (start, kept) in &gram.pieces {
            if *start > pos {
                run.clear();
                pos = *start;
            }
            let over = pos - start;
            if over < kept.data.len() {
                self.seams.extend(&mut run, &kept.piece(), 0, over, kept.data.len());
                pos = start + kept.data.len();
            }
        }
        if !whole {
            return;
        }
        let (packet, parts) = gram.packet();
        let Hit::Ip(h) = dissect(&packet, 0, packet.len(), gram.lt, true, &mut Vec::new()) else { return };
        if !h.tcp || h.frag {
            return;
        }
        let Some((pay, pend, seq, syn)) = tcp_payload(&packet, &h) else { return };
        let head = gram.head.as_ref().map_or(0, Vec::len);
        if pay < head {
            return;
        }
        let (flow, dir) = (gram.pieces[parts[0].1].1.flow, direction(&h));
        if syn {
            self.opened(flow, dir, seq);
        }
        if pay == pend {
            return;
        }
        let mut cut: Vec<Part> = Vec::new();
        for (pos, k, over) in parts {
            let piece = gram.pieces[k].1.piece();
            let from = (over + pay - head).saturating_sub(pos).max(over);
            let to = (over + pend - head).saturating_sub(pos).min(piece.data.len());
            if from < to {
                cut.push((piece, from, to));
            }
        }
        self.segment(flow, dir, &Segment { seq, wire: pend - pay, torn: pend < packet.len(), parts: &cut });
    }
}

/// The segment goes on the stream; its first `over` bytes were there.
fn take(seams: &mut Seams, side: &mut Side, seg: &Segment, mut over: usize) {
    if over >= seg.wire {
        return;
    }
    for (piece, from, to) in seg.parts {
        if over >= to - from {
            over -= to - from;
            continue;
        }
        seams.extend(&mut side.run, piece, *from, over, *to);
        over = 0;
    }
    side.next = Some(seg.seq.wrapping_add(seg.wire as u32));
    if seg.torn {
        side.run.clear();
    }
}

fn direction(h: &Ip) -> u8 {
    ((h.src, h.sport) > (h.dst, h.dport)) as u8
}

/// First byte, end and sequence number of a TCP payload, and whether it opens the connection; None: nothing to it.
fn tcp_payload(data: &[u8], h: &Ip) -> Option<(usize, usize, u32, bool)> {
    let pay = h.l4 + (((data[h.l4 + 12] >> 4) as usize) << 2);
    let syn = data[h.l4 + 13] & 2 != 0;
    if pay < h.l4 + 20 || pay > h.pend || (pay == h.pend && !syn) {
        return None;
    }
    Some((pay, h.pend, rd32(data, h.l4 + 4, false).wrapping_add(syn as u32), syn))
}

/// Where a fragment lies in its packet: the header fields to clear, the payload, its place in the datagram.
#[derive(Clone, Copy)]
struct Fragment {
    clear: [usize; 2],
    start: usize,
    end: usize,
    at: usize,
    more: bool,
    beyond: usize,
}

/// The fragment that `key` (its first byte is the IP version) names in a packet.
fn fragment(data: &[u8], key: &Fk) -> Option<Fragment> {
    let v4 = key[0] == 4;
    let (addresses, before) = if v4 { (&key[1..9], 12) } else { (&key[1..33], 8) };
    let mut from = 0;
    while let Some(at) = data[from..].windows(addresses.len()).position(|w| w == addresses) {
        let at = from + at;
        if let Some(p) = at.checked_sub(before) {
            let got = if v4 { fragment_v4(data, p, key) } else { fragment_v6(data, p, key) };
            if got.is_some() {
                return got.filter(|f| f.start < f.end);
            }
        }
        from = at + 1;
    }
    None
}

fn fragment_v4(data: &[u8], p: usize, key: &Fk) -> Option<Fragment> {
    if data[p] >> 4 != 4 || data[p] & 15 < 5 || data[p + 9] != key[9] || data[p + 4..p + 6] != key[10..12] {
        return None;
    }
    let place = rd16(data, p + 6, false) as usize;
    if place & 0x3FFF == 0 {
        return None;
    }
    let ihl = ((data[p] & 15) as usize) << 2;
    let total = rd16(data, p + 2, false) as usize;
    let wire_end = if total >= ihl { p + total } else { data.len() };
    let end = wire_end.min(data.len());
    Some(Fragment {
        clear: [p + 2, p + 6],
        start: p + ihl,
        end,
        at: (place & 0x1FFF) << 3,
        more: place & 0x2000 != 0,
        beyond: wire_end - end,
    })
}

fn fragment_v6(data: &[u8], p: usize, key: &Fk) -> Option<Fragment> {
    if data[p] >> 4 != 6 {
        return None;
    }
    let length = rd16(data, p + 4, false) as usize;
    let wire_end = if length > 0 { p + 40 + length } else { data.len() };
    let end = wire_end.min(data.len());
    let (mut proto, mut q) = (data[p + 6], p + 40);
    for _ in 0..12 {
        if data.len() < q + 8 {
            return None;
        }
        let step = match proto {
            44 => {
                let place = rd16(data, q + 2, false) as usize;
                if place & 0xFFF9 != 0 && data[q] == key[33] && data[q + 4..q + 8] == key[34..38] {
                    return Some(Fragment {
                        clear: [p + 4, q + 2],
                        start: q + 8,
                        end,
                        at: place & 0xFFF8,
                        more: place & 1 != 0,
                        beyond: wire_end - end,
                    });
                }
                8
            }
            0 | 43 | 60 | 135 | 139 | 140 => (data[q + 1] as usize + 1) << 3,
            51 => (data[q + 1] as usize + 2) << 2,
            _ => return None,
        };
        proto = data[q];
        q += step;
    }
    None
}

#[derive(Default)]
struct Datagram {
    lt: u32,
    head: Option<Vec<u8>>,
    pieces: Vec<(usize, Kept)>,
    total: Option<usize>,
    bytes: usize,
}

impl Datagram {
    fn is_whole(&self) -> bool {
        let Some(total) = self.total else { return false };
        if self.head.is_none() || self.bytes < total {
            return false;
        }
        let mut pos = 0;
        for (start, kept) in &self.pieces {
            if *start > pos {
                break;
            }
            pos = pos.max(start + kept.data.len());
        }
        pos >= total
    }

    /// The datagram as one packet, as far as it goes without a gap -> (bytes, [(place, piece, bytes there already)])
    fn packet(&self) -> (Vec<u8>, Vec<(usize, usize, usize)>) {
        let (mut out, mut parts, mut pos) = (self.head.clone().unwrap_or_default(), Vec::new(), 0);
        for (k, (start, kept)) in self.pieces.iter().enumerate() {
            if *start > pos {
                break;
            }
            let over = pos - start;
            if over < kept.data.len() {
                parts.push((pos, k, over));
                out.extend_from_slice(&kept.data[over..]);
                pos = start + kept.data.len();
            }
        }
        (out, parts)
    }
}

/// IP datagrams whose fragments are being gathered, by age.
#[derive(Default)]
struct Datagrams {
    ages: FxMap<Fk, u64>,
    open: BTreeMap<u64, (Fk, Datagram)>,
    age: u64,
    bytes: usize,
}

impl Datagrams {
    /// The datagrams that nothing more is waited for go to `done`, with whether all of it is there.
    fn add(
        &mut self,
        key: &Fk,
        lt: u32,
        packet: &[u8],
        frag: &Fragment,
        piece: &Piece,
        done: &mut Vec<(Datagram, bool)>,
    ) {
        let age = *self.ages.entry(*key).or_insert_with(|| {
            self.age += 1;
            self.age
        });
        let (_, gram) = self.open.entry(age).or_insert_with(|| (*key, Datagram::default()));
        let size = piece.data.len();
        if gram.pieces.iter().any(|(start, kept)| *start == frag.at && kept.data.len() == size) {
            return;
        }
        if frag.at == 0 && gram.head.is_none() {
            let mut head = packet[..frag.start].to_vec();
            for at in frag.clear {
                head[at..at + 2].fill(0);
            }
            gram.head = Some(head);
            gram.lt = lt;
        }
        if !frag.more {
            gram.total = Some(frag.at + size + frag.beyond);
        }
        let place = gram.pieces.partition_point(|(start, _)| *start <= frag.at);
        gram.pieces.insert(place, (frag.at, Kept::of(piece)));
        gram.bytes += size;
        self.bytes += size;
        if gram.is_whole() {
            self.close(age, true, done);
            return;
        }
        if gram.pieces.len() >= FRAGMENTS {
            self.close(age, false, done);
        }
        while self.open.len() > DATAGRAMS || self.bytes > DATAGRAM_BYTES {
            let Some(&oldest) = self.open.keys().next() else { break };
            self.close(oldest, false, done);
        }
    }

    fn close(&mut self, age: u64, whole: bool, done: &mut Vec<(Datagram, bool)>) {
        if let Some((key, gram)) = self.open.remove(&age) {
            self.ages.remove(&key);
            self.bytes -= gram.bytes;
            done.push((gram, whole));
        }
    }

    fn rest(&mut self, done: &mut Vec<(Datagram, bool)>) {
        for age in self.open.keys().copied().collect::<Vec<u64>>() {
            self.close(age, false, done);
        }
    }
}

const BEYOND: u32 = 0xFFFF_FFFF;

/// A TCP payload or a fragment in the packet `i` of a share; its candidates end at `cands`.
#[derive(Clone, Copy)]
struct Seg {
    i: u32,
    pay: u32,
    pend: u32,
    seq: u32,
    lost: u32,
    mark: u32,
    cands: u32,
    dir: u8,
    syn: bool,
    last: u8,
    frag: bool,
}

#[derive(Default)]
struct Found {
    hits: Vec<[u32; 3]>,
    ends: Vec<u32>,
    segs: Vec<Seg>,
    cands: Vec<(u32, u32)>,
    frags: Vec<(Fk, Fragment)>,
    machine: rx::Machine,
}

fn flagged(flags: &[u8], flow: u32) -> u8 {
    flags.get(flow as usize).copied().unwrap_or(0)
}

fn flag(flags: &mut Vec<u8>, flow: u32, value: u8) {
    if flags.len() <= flow as usize {
        flags.resize(flow as usize + 1, 0);
    }
    flags[flow as usize] = value;
}

/// The part of a packet that others may go on from: a TCP payload or a fragment.
fn stretch(data: &[u8], d: &Desc, i: u32, parts: &mut Vec<Layer>, frags: &mut Vec<(Fk, Fragment)>) -> Option<Seg> {
    let Hit::Ip(h) = dissect(data, 0, data.len(), d.lt, (data.len() as u64) < d.wire, parts) else { return None };
    if !h.frag && !h.tcp {
        return None;
    }
    let tcp = if h.tcp { tcp_payload(data, &h) } else { None };
    let mut seg =
        Seg { i, pay: 0, pend: 0, seq: 0, lost: 0, mark: 0, cands: 0, dir: 0, syn: false, last: 0, frag: h.frag };
    if h.frag {
        let key = frag_key(data, &h);
        let frag = fragment(data, &key)?;
        seg.pay = frag.start as u32;
        seg.pend = frag.end as u32;
        seg.mark = tcp.filter(|t| t.0 >= frag.start).map_or(u32::MAX, |t| (t.0 - frag.start) as u32);
        frags.push((key, frag));
        return Some(seg);
    }
    let (pay, pend, seq, syn) = tcp?;
    seg.pay = pay as u32;
    seg.pend = pend as u32;
    seg.seq = seq;
    seg.syn = syn;
    seg.dir = direction(&h);
    seg.lost = if pend == data.len() { h.beyond as u32 } else { 0 };
    seg.last = data[pend - 1];
    Some(seg)
}

/// Where a match of `p` may start that is not over at the end of data[from..].
fn begins(data: &[u8], from: usize, p: &Pattern, mut found: impl FnMut(usize)) {
    let (first, mask) = (p.pat[0], p.mask[0]);
    for q in from.max((data.len() + 1).saturating_sub(p.pat.len()))..data.len() {
        if data[q] & mask == first && p.at(&data[q..]) {
            found(q - from);
        }
    }
}

/// `settled`: flows whose packets are not looked at any more.  `too_costly`: set by the share an expression gave up in.
fn search_frames(
    descs: &[Desc],
    win: &[u8],
    pats: &Wanted,
    seams: bool,
    settled: Option<&[u8]>,
    too_costly: &AtomicBool,
    out: &mut Found,
) {
    out.hits.clear();
    out.ends.clear();
    out.segs.clear();
    out.cands.clear();
    out.frags.clear();
    let literals = pats.masked.len() as u32;
    let mut parts: Vec<Layer> = Vec::new();
    for (i, d) in descs.iter().enumerate() {
        if too_costly.load(Ordering::Relaxed) {
            return;
        }
        if settled.map_or(false, |flags| flagged(flags, d.flow) != 0) {
            out.ends.push(out.hits.len() as u32);
            continue;
        }
        let data = &win[d.start as usize..(d.start + d.len) as usize];
        let seg = if seams { stretch(data, d, i as u32, &mut parts, &mut out.frags) } else { None };
        let open = seg.filter(|s| s.pay < s.pend);
        for (which, (idx, p)) in pats.masked.iter().enumerate() {
            let value = (idx << 16) | p.pat.len() as u32;
            matches(data, p, |at| out.hits.push([d.n, at as u32, value]));
            if let Some(s) = open {
                begins(&data[..s.pend as usize], s.pay as usize, p, |q| out.cands.push((which as u32, q as u32)));
            }
        }
        let watch = open.map(|s| rx::Watch {
            start: s.pay as usize,
            near: (s.pay as usize).max((s.pend as usize).saturating_sub(RX_REACH)),
            end: s.pend as usize,
            mark: s.pay.saturating_add(s.mark) as usize,
        });
        for (which, (idx, program)) in pats.programs.iter().enumerate() {
            let hits = &mut out.hits;
            let found = |at: usize, len: usize| hits.push([d.n, at as u32, (idx << 16) | len.min(0x7FFF) as u32]);
            let (cands, start) = (&mut out.cands, watch.as_ref().map_or(0, |w| w.start));
            let open = |q: usize| cands.push((literals + which as u32, (q - start) as u32));
            if program.find(data, &mut out.machine, watch.as_ref(), found, open).is_err() {
                too_costly.store(true, Ordering::Relaxed);
                return;
            }
        }
        out.ends.push(out.hits.len() as u32);
        if let Some(mut s) = seg {
            s.cands = out.cands.len() as u32;
            out.segs.push(s);
        }
    }
}

/// Without the matches of an expression that lie wholly inside one of its matches that goes on.
fn uncovered(rec: &mut Vec<[u32; 3]>, covered: &mut Vec<[u32; 4]>) {
    covered.sort_unstable();
    covered.dedup();
    if covered.is_empty() {
        return;
    }
    rec.retain(|&[frame, off, what]| {
        let end = off + (what & 0x7FFF);
        let from = covered.partition_point(|c| (c[0], c[1]) < (frame, what >> 16));
        what & 0x8000 != 0
            || !covered[from..]
                .iter()
                .take_while(|c| (c[0], c[1]) == (frame, what >> 16) && c[2] <= off)
                .any(|c| end <= c[3])
    });
}

/// Hits in the order they are come upon; after `limit` of them only the flows of the others are noted.
struct Record {
    hits: Vec<[u32; 3]>,
    covered: Vec<[u32; 4]>,
    beyond: Vec<u8>,
    limit: usize,
    cut: bool,
}

impl Record {
    fn note(&mut self, flow: u32) {
        if flagged(&self.beyond, flow) == 0 {
            flag(&mut self.beyond, flow, if self.cut { 2 } else { 1 });
        }
    }

    /// The hits of one packet, and the ones over borders that came to light with it.
    fn settle(&mut self, flow: u32, hits: &[[u32; 3]], seams: &mut Seams) {
        if !hits.is_empty() {
            self.note(flow);
        }
        for &(_, flow) in &seams.found {
            self.note(flow);
        }
        if !self.cut {
            self.hits.extend_from_slice(hits);
            self.hits.extend(seams.found.iter().map(|f| f.0));
            self.covered.extend_from_slice(&seams.covered);
            self.cut = self.hits.len() >= self.limit;
        }
        seams.found.clear();
        seams.covered.clear();
    }
}

/// Find the patterns of `pattern_file` and write the hits to `out`.  -> (hits, cut short)
/// After `limit` hits only flows are noted: one triple (BEYOND, flow, 0) at the end for each without a stored hit.
pub fn search(path: &str, folder: &str, pattern_file: &str, out: &str, limit: usize) -> io::Result<(usize, bool)> {
    let pats = read_patterns(pattern_file)?;
    let mut frames = Frames::open(path, Path::new(folder))?;
    let seams = !pats.programs.is_empty() || pats.masked.iter().any(|(_, p)| p.pat.len() > 1);
    let threads = threads();
    let mut found: Vec<Mutex<Found>> = Vec::new();
    let mut streams = Streams::new(&pats, frames.meta.flows);
    let mut grams = Datagrams::default();
    let mut done: Vec<(Datagram, bool)> = Vec::new();
    let mut rec = Record { hits: Vec::new(), covered: Vec::new(), beyond: Vec::new(), limit, cut: false };
    let too_costly = AtomicBool::new(false);
    let costly = || bad("regex: more steps than a packet may cost");
    while frames.batch()? {
        let descs = &frames.descs;
        let win = &frames.buf[..frames.len];
        tick(descs[0].n as u64, frames.total, Some(rec.hits.len()));
        let settled = if rec.cut { Some(&rec.beyond[..]) } else { None };
        let work = |d: &[Desc], w: &[u8], o: &mut Found| search_frames(d, w, &pats, seams, settled, &too_costly, o);
        let per = spread(descs, win, threads, &mut found, &work);
        if too_costly.load(Ordering::Relaxed) {
            return Err(costly());
        }
        for (part, share) in descs.chunks(per).zip(found.iter_mut()) {
            let share = share.get_mut().unwrap_or_else(|e| e.into_inner());
            let (mut taken, mut cands) = (0usize, 0usize);
            let mut segs = share.segs.iter().peekable();
            let mut frags = share.frags.iter();
            for (i, d) in part.iter().enumerate() {
                let hits = &share.hits[taken..share.ends[i] as usize];
                taken = share.ends[i] as usize;
                let seg = segs.next_if(|s| s.i == i as u32);
                let near = seg.map_or(&[][..], |s| &share.cands[cands..s.cands as usize]);
                cands += near.len();
                let frag = seg.filter(|s| s.frag).and_then(|_| frags.next());
                if rec.cut && flagged(&rec.beyond, d.flow) != 0 {
                    continue;
                }
                if let Some(s) = seg {
                    if frag.is_some() || !streams.goes_on(d.flow, s, near) {
                        let data = &win[d.start as usize..(d.start + d.len) as usize];
                        let piece = Piece {
                            frame: d.n,
                            flow: d.flow,
                            off: s.pay,
                            data: &data[s.pay as usize..s.pend as usize],
                            before: data[s.pay as usize - 1],
                            mark: s.mark,
                            cands: near,
                        };
                        if let Some((key, frag)) = frag {
                            grams.add(key, d.lt, data, frag, &piece, &mut done);
                            done.drain(..).for_each(|(gram, whole)| streams.datagram(&gram, whole));
                        } else {
                            streams.packet(&piece, s);
                        }
                    }
                }
                if !hits.is_empty() || !streams.seams.found.is_empty() || limit == 0 {
                    rec.settle(d.flow, hits, &mut streams.seams);
                }
            }
        }
        if streams.seams.failed {
            return Err(costly());
        }
    }
    grams.rest(&mut done);
    done.drain(..).for_each(|(gram, _)| streams.datagram(&gram, false));
    streams.finish();
    if streams.seams.failed {
        return Err(costly());
    }
    if !streams.seams.found.is_empty() {
        rec.settle(0, &[], &mut streams.seams);
    }
    let Record { hits: mut rec, mut covered, beyond, cut, .. } = rec;
    rec.sort_unstable();
    rec.dedup();
    uncovered(&mut rec, &mut covered);
    let mut raw: Vec<u8> = Vec::with_capacity(rec.len() * 12);
    for r in &rec {
        for v in r {
            raw.extend_from_slice(&v.to_le_bytes());
        }
    }
    if cut {
        for (flow, _) in beyond.iter().enumerate().filter(|(_, v)| **v == 2) {
            for v in [BEYOND, flow as u32, 0] {
                raw.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    fs::write(out, &raw)?;
    tick(frames.total, frames.total, Some(rec.len()));
    Ok((rec.len(), cut))
}

/// What one packet with a payload adds, as far as it can be told from the packet alone.
#[derive(Clone, Copy)]
struct Packet {
    n: u32,
    flow: u32,
    dir: u8,
    pay: u32,
    at: u32,
    size: u32,
    payload: u64,
    prefix: u64,
    head: u64,
    strings: u32,
}

#[derive(Default)]
struct Digested {
    packets: Vec<Packet>,
    strings: Vec<(u64, u32, u32)>,
    frags: Vec<(u32, Fk, Fragment)>,
}

#[inline]
fn printable(b: u8) -> bool {
    b.wrapping_sub(0x20) < 0x5F
}

/// Filler: the same byte all the way.
#[inline]
fn filler(b: &[u8]) -> bool {
    b.iter().all(|&x| x == b[0])
}

fn digest_frames(descs: &[Desc], win: &[u8], out: &mut Digested) {
    out.packets.clear();
    out.strings.clear();
    out.frags.clear();
    let mut parts: Vec<Layer> = Vec::new();
    for (i, d) in descs.iter().enumerate() {
        let data = &win[d.start as usize..(d.start + d.len) as usize];
        let hit = dissect(data, 0, data.len(), d.lt, (data.len() as u64) < d.wire, &mut parts);
        let Hit::Ip(h) = hit else { continue };
        if h.frag {
            let key = frag_key(data, &h);
            if let Some(frag) = fragment(data, &key) {
                out.frags.push((i as u32, key, frag));
            }
        } else if let Some((pay, pend, dir)) = payload(data, &h) {
            digest_payload(data, d, pay, pend, dir, out);
        }
    }
}

/// What the payload [pay, pend) of a packet adds.
fn digest_payload(data: &[u8], d: &Desc, pay: usize, pend: usize, dir: u8, out: &mut Digested) {
    let body = &data[pay..pend];
    let size = body.len();
    let at = d.start + pay as u32;
    let mut p = Packet {
        n: d.n,
        flow: d.flow,
        dir,
        pay: pay as u32,
        at,
        size: size as u32,
        payload: 0,
        prefix: 0,
        head: 0,
        strings: 0,
    };
    if size >= 24 && !filler(&body[..size.min(4096)]) {
        p.payload = md5_key(&(size as u32).to_le_bytes(), &body[..size.min(4096)]);
    }
    if size >= 16 && !filler(&body[..16]) {
        p.prefix = md5_key(&[], &body[..16]);
    }
    if size >= 8 && !filler(&body[..size.min(32)]) {
        p.head = md5_key(&[], &body[..size.min(32)]);
    }
    let mut runs = 0;
    let mut at = 7;
    while at < size && runs < 32 {
        if !printable(body[at]) {
            at += 8;
            continue;
        }
        let mut s = at;
        while s > 0 && printable(body[s - 1]) {
            s -= 1;
        }
        let mut e = at + 1;
        while e < size && printable(body[e]) {
            e += 1;
        }
        if e - s >= 8 {
            let ln = (e - s).min(64);
            if !filler(&body[s..s + ln]) {
                out.strings.push((md5_key(&[], &body[s..s + ln]), (pay + s) as u32, ln as u32));
                p.strings += 1;
            }
            runs += 1;
        }
        at = e + 8;
    }
    out.packets.push(p);
}

struct Table {
    seen: FxMap<u64, (u64, u32, u32, u32)>,
    full: bool,
}

impl Table {
    #[inline]
    fn add(&mut self, key: u64, frame: u32, off: u32, ln: u32) {
        if let Some(e) = self.seen.get_mut(&key) {
            e.0 += 1;
        } else if self.seen.len() < DISTINCT {
            self.seen.insert(key, (1, frame, off, ln));
        } else {
            self.full = true;
        }
    }
}

/// The similarity signature of how a stream begins, as py_func/simsig.py makes it: every 4-byte piece
/// of the first bytes each side sent is hashed, the top five bits of the hash pick one of 32 bins, a bin
/// keeps its smallest hash and gives one byte.  `out` (32 zero bytes) stays as it is when there is too
/// little to go by; bytes that are one value repeated count as nothing.
fn signature(client: &[u8], server: &[u8], out: &mut [u8]) {
    let mut mins = [u64::MAX; SIM_BINS];
    let mut pieces = 0;
    for (tag, data) in [(0u64, client), (1u64 << 32, server)] {
        let data = &data[..data.len().min(SIM_WINDOW)];
        if data.len() < 4 || filler(data) {
            continue;
        }
        for piece in data.windows(4) {
            let v = u32::from_le_bytes([piece[0], piece[1], piece[2], piece[3]]) as u64 | tag;
            let mut h = v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            h = (h ^ (h >> 32)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
            h ^= h >> 32;
            let bin = (h >> 59) as usize;
            let low = h & ((1 << 59) - 1);
            if low < mins[bin] {
                mins[bin] = low;
            }
        }
        pieces += data.len() - 3;
    }
    if pieces < SIM_LEAST {
        return;
    }
    for (bin, byte) in out.iter_mut().enumerate() {
        let mut j = bin;
        while mins[j] == u64::MAX {
            j = (j + 1) & (SIM_BINS - 1);
        }
        *byte = (mins[j] % 255 + 1) as u8;
    }
}

/// For every flow, which of its ends is the client as the scan has it: 0 the lower one (the direction
/// called 0 here), 1 the higher one, 2 for a flow without addresses.
fn clients(dir: &Path, flows: usize) -> io::Result<Vec<u8>> {
    let column = |name: &str, width: usize| -> io::Result<Vec<u8>> {
        let raw = fs::read(dir.join(name))?;
        if raw.len() < width * flows {
            return Err(bad("the scan has fewer flows than meta.json says"));
        }
        Ok(raw)
    };
    let (a, ap, b, bp) = (column("a.u32", 4)?, column("ap.u16", 2)?, column("b.u32", 4)?, column("bp.u16", 2)?);
    let ips = fs::read(dir.join("ips.bin"))?;
    let end = |ids: &[u8], ports: &[u8], f: usize| -> ([u8; 18], usize) {
        let id = u32::from_le_bytes([ids[4 * f], ids[4 * f + 1], ids[4 * f + 2], ids[4 * f + 3]]) as usize;
        let from = (17 * id + 1).min(ips.len());
        let addr = &ips[from..(17 * id + 17).min(ips.len())];
        let mut out = [0u8; 18];
        out[..addr.len()].copy_from_slice(addr);
        out[addr.len()] = ports[2 * f + 1];
        out[addr.len() + 1] = ports[2 * f];
        (out, addr.len() + 2)
    };
    let mut out = vec![0u8; flows];
    for (f, who) in out.iter_mut().enumerate() {
        if a[4 * f..4 * f + 4] == [0, 0, 0, 0] {
            *who = 2;
            continue;
        }
        let ((x, xn), (y, yn)) = (end(&a, &ap, f), end(&b, &bp, f));
        *who = (x[..xn] > y[..yn]) as u8;
    }
    Ok(out)
}

/// What the two ends of one flow sent first, as far as it is known.
struct Begin {
    flow: u32,
    len: [u8; 2],
    data: [[u8; SIM_WINDOW]; 2],
}

const NOWHERE: u32 = u32::MAX;
const SIM_BATCH: usize = 4096;

/// The beginnings of the flows, gathered for their signatures.
struct Sims {
    client: Vec<u8>,
    slot: Vec<u32>,
    begins: Vec<Begin>,
    free: Vec<u32>,
    open: usize,
    order: VecDeque<u32>,
    closed: Vec<u32>,
    out: Vec<u8>,
    threads: usize,
}

impl Sims {
    fn new(client: Vec<u8>, threads: usize) -> Sims {
        let flows = client.len();
        Sims {
            client,
            slot: vec![NOWHERE; flows],
            begins: Vec::new(),
            free: Vec::new(),
            open: 0,
            order: VecDeque::new(),
            closed: Vec::new(),
            out: vec![0u8; SIM_BINS * flows],
            threads,
        }
    }

    /// Nothing more is gathered of this flow; its signature is made of what there is.
    fn close(&mut self, flow: u32, spoke: &mut [u8]) {
        let f = flow as usize;
        self.closed.push(self.slot[f]);
        self.slot[f] = NOWHERE;
        self.open -= 1;
        spoke[2 * f] |= 2;
        spoke[2 * f + 1] |= 2;
        if self.closed.len() >= SIM_BATCH {
            self.sign();
        }
    }

    /// The signatures of the closed flows, by as many threads as there are.
    fn sign(&mut self) {
        let (begins, client) = (&self.begins, &self.client);
        let work = |places: &[u32]| -> Vec<u8> {
            let mut out = vec![0u8; SIM_BINS * places.len()];
            for (place, sig) in places.iter().zip(out.chunks_mut(SIM_BINS)) {
                let b = &begins[*place as usize];
                let (low, high) = (&b.data[0][..b.len[0] as usize], &b.data[1][..b.len[1] as usize]);
                if client[b.flow as usize] == 1 {
                    signature(high, low, sig);
                } else {
                    signature(low, high, sig);
                }
            }
            out
        };
        let per = ((self.closed.len() + self.threads - 1) / self.threads).max(SIM_BATCH / 8);
        let done: Vec<Vec<u8>> = if self.threads <= 1 || self.closed.len() <= per {
            vec![work(&self.closed)]
        } else {
            std::thread::scope(|s| {
                let hands: Vec<_> = self.closed.chunks(per).map(|places| s.spawn(move || work(places))).collect();
                hands.into_iter().map(|h| h.join().expect("a signing thread")).collect()
            })
        };
        for (places, sigs) in self.closed.chunks(per.max(1)).zip(done.iter()) {
            for (place, sig) in places.iter().zip(sigs.chunks(SIM_BINS)) {
                let f = self.begins[*place as usize].flow as usize;
                self.out[SIM_BINS * f..SIM_BINS * (f + 1)].copy_from_slice(sig);
            }
        }
        self.free.append(&mut self.closed);
    }

    /// A payload of a flow that is still being gathered, sent in direction `dir`.
    fn add(&mut self, flow: u32, dir: usize, body: &[u8], spoke: &mut [u8]) {
        let f = flow as usize;
        if self.slot[f] == NOWHERE {
            if self.open >= SIMS {
                let mut left = SIMS / 2;
                while left > 0 {
                    let Some(old) = self.order.pop_front() else { break };
                    if self.slot[old as usize] != NOWHERE {
                        self.close(old, spoke);
                        left -= 1;
                    }
                }
                self.sign();
            }
            let place = match self.free.pop() {
                Some(place) => place,
                None => {
                    self.begins.push(Begin { flow, len: [0, 0], data: [[0u8; SIM_WINDOW]; 2] });
                    self.begins.len() as u32 - 1
                }
            };
            let b = &mut self.begins[place as usize];
            b.flow = flow;
            b.len = [0, 0];
            self.slot[f] = place;
            self.open += 1;
            self.order.push_back(flow);
        }
        let known = self.client[f] != 2;
        let b = &mut self.begins[self.slot[f] as usize];
        let side = if known { dir } else { 1 };
        let have = b.len[side] as usize;
        let take = body.len().min(SIM_WINDOW - have);
        b.data[side][have..have + take].copy_from_slice(&body[..take]);
        b.len[side] = (have + take) as u8;
        if have + take < SIM_WINDOW {
            return;
        }
        if known {
            spoke[2 * f + dir] |= 2;
            if (b.len[1 - dir] as usize) < SIM_WINDOW {
                return;
            }
        }
        self.close(flow, spoke);
    }

    /// The end of the capture: every flow is closed as it is.
    fn finish(&mut self, spoke: &mut [u8]) {
        while let Some(flow) = self.order.pop_front() {
            if self.slot[flow as usize] != NOWHERE {
                self.close(flow, spoke);
            }
        }
        self.sign();
    }
}

fn write_u64s(path: &Path, values: &[u64]) -> io::Result<()> {
    let mut raw: Vec<u8> = Vec::with_capacity(values.len() * 8);
    for v in values {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    fs::write(path, &raw)
}

/// Write the d_* files of `folder`.
/// What the payloads add to, in the order of the capture.
struct Digest {
    tables: Vec<Table>,
    spoke: Vec<u8>,
    first: Vec<u8>,
    count: Vec<u8>,
    sizes: Vec<u16>,
    sides: Vec<u8>,
    sims: Sims,
}

impl Digest {
    /// One payload with its strings; `place` says for a position in its packet which frame and offset that is.
    fn add(&mut self, p: &Packet, strings: &[(u64, u32, u32)], body: &[u8], place: impl Fn(u32) -> (u32, u32)) {
        let f = p.flow as usize;
        let (n, pay) = place(p.pay);
        if p.payload != 0 {
            self.tables[0].add(p.payload, n, pay, p.size.min(4096));
        }
        if p.prefix != 0 {
            self.tables[1].add(p.prefix, n, pay, 16);
        }
        let who = 2 * f + p.dir as usize;
        if self.spoke[who] & 1 == 0 {
            self.spoke[who] |= 1;
            if p.head != 0 {
                self.tables[2].add(p.head, n, pay, p.size.min(32));
            }
        }
        for &(key, off, ln) in strings {
            let (n, off) = place(off);
            self.tables[3].add(key, n, off, ln);
        }
        let c = self.count[f] as usize;
        if c < 8 {
            if c == 0 {
                self.first[f] = p.dir + 1;
            }
            self.sides[8 * f + c] = (self.first[f] != p.dir + 1) as u8;
            self.sizes[8 * f + c] = p.size.min(65535) as u16;
            self.count[f] = c as u8 + 1;
        }
        if self.spoke[who] & 2 == 0 {
            self.sims.add(p.flow, p.dir as usize, body, &mut self.spoke);
        }
    }

    /// A datagram put together from its fragments, as far as it is there.
    fn datagram(&mut self, gram: &Datagram) {
        let Some(head) = gram.head.as_ref().map(Vec::len) else { return };
        let (packet, parts) = gram.packet();
        let Hit::Ip(h) = dissect(&packet, 0, packet.len(), gram.lt, true, &mut Vec::new()) else { return };
        let Some((pay, pend, dir)) = payload(&packet, &h).filter(|p| !h.frag && p.0 >= head) else { return };
        let flow = gram.pieces[parts[0].1].1.flow;
        let whole = Desc { n: 0, flow, lt: gram.lt, start: 0, len: packet.len() as u32, wire: 0 };
        let mut out = Digested::default();
        digest_payload(&packet, &whole, pay, pend, dir, &mut out);
        let place = |at: u32| {
            let at = at as usize - head;
            let (pos, k, over) = parts[parts.partition_point(|p| p.0 <= at) - 1];
            let kept = &gram.pieces[k].1;
            (kept.frame, kept.off + (over + at - pos) as u32)
        };
        for p in &out.packets {
            self.add(p, &out.strings, &packet[pay..pend], place);
        }
    }
}

pub fn digest(path: &str, folder: &str) -> io::Result<()> {
    let dir = Path::new(folder);
    let mut frames = Frames::open(path, dir)?;
    let flows = frames.meta.flows;
    let threads = threads();
    let mut all = Digest {
        tables: KINDS.iter().map(|_| Table { seen: FxMap::default(), full: false }).collect(),
        spoke: vec![0u8; 2 * flows],
        first: vec![0u8; flows],
        count: vec![0u8; flows],
        sizes: vec![0u16; 8 * flows],
        sides: vec![0u8; 8 * flows],
        sims: Sims::new(clients(dir, flows)?, threads),
    };
    let mut shares: Vec<Mutex<Digested>> = Vec::new();
    let mut grams = Datagrams::default();
    let mut done: Vec<(Datagram, bool)> = Vec::new();
    while frames.batch()? {
        let descs = &frames.descs;
        tick(descs[0].n as u64, frames.total, None);
        let win = &frames.buf[..frames.len];
        let per = spread(descs, win, threads, &mut shares, &digest_frames);
        if descs.iter().any(|d| d.flow as usize >= flows) {
            return Err(bad("pkt_flow.u32 names a flow meta.json does not have"));
        }
        for (part, share) in descs.chunks(per).zip(shares.iter_mut()) {
            let share = share.get_mut().unwrap_or_else(|e| e.into_inner());
            let mut frags = share.frags.iter().peekable();
            let mut string = 0usize;
            let mut gather = |all: &mut Digest, before: u32| {
                while let Some((i, key, frag)) = frags.next_if(|f| part[f.0 as usize].n < before) {
                    let d = &part[*i as usize];
                    let data = &win[d.start as usize..(d.start + d.len) as usize];
                    let piece = Piece {
                        frame: d.n,
                        flow: d.flow,
                        off: frag.start as u32,
                        data: &data[frag.start..frag.end],
                        before: 0,
                        mark: 0,
                        cands: &[],
                    };
                    grams.add(key, d.lt, data, frag, &piece, &mut done);
                    done.drain(..).for_each(|(gram, _)| all.datagram(&gram));
                }
            };
            for p in &share.packets {
                gather(&mut all, p.n);
                let strings = &share.strings[string..string + p.strings as usize];
                string += p.strings as usize;
                all.add(p, strings, &win[p.at as usize..(p.at + p.size) as usize], |at| (p.n, at));
            }
            gather(&mut all, u32::MAX);
        }
    }
    grams.rest(&mut done);
    done.iter().for_each(|(gram, _)| all.datagram(gram));
    let Digest { mut tables, mut spoke, count, sizes, sides, mut sims, .. } = all;
    sims.finish(&mut spoke);

    let mut per_flow = vec![0u64; flows];
    let mut texts: FxMap<u64, String> = FxMap::default();
    let mut text = String::new();
    for f in 0..flows {
        let c = count[f] as usize;
        if c < 3 {
            continue;
        }
        text.clear();
        for i in 0..c {
            use std::fmt::Write;
            if i > 0 {
                text.push(' ');
            }
            let _ = write!(text, "{}{}", if sides[8 * f + i] != 0 { '-' } else { '+' }, sizes[8 * f + i]);
        }
        let key = md5_key(&[], text.as_bytes());
        per_flow[f] = key;
        match texts.get_mut(&key) {
            Some(known) if *known == text => {}
            Some(known) => known.clone_from(&text),
            None => {
                texts.insert(key, text.clone());
            }
        }
        tables[4].add(key, f as u32, 0, c as u32);
    }
    let mut flat: Vec<u64> = Vec::new();
    for (kind, table) in KINDS.iter().zip(tables.iter()) {
        let mut keys: Vec<u64> = table.seen.keys().copied().collect();
        keys.sort_unstable();
        flat.clear();
        for key in keys {
            let (cnt, frame, off, ln) = table.seen[&key];
            flat.extend_from_slice(&[key, cnt, frame as u64, ((off as u64) << 32) | ln as u64]);
        }
        write_u64s(&dir.join(format!("d_{}.u64", kind)), &flat)?;
    }
    write_u64s(&dir.join("d_flow.u64"), &per_flow)?;
    fs::write(dir.join("d_sim.u8"), &sims.out)?;
    let mut keys: Vec<u64> = texts.keys().copied().filter(|k| tables[4].seen.contains_key(k)).collect();
    keys.sort_unstable();
    let mut shapes = String::new();
    for key in keys {
        shapes.push_str(&format!("{:016x} {}\n", key, texts[&key]));
    }
    fs::write(dir.join("d_shape.txt"), shapes)?;
    let mut full: Vec<&str> = KINDS.iter().zip(tables.iter()).filter(|(_, t)| t.full).map(|(k, _)| *k).collect();
    full.sort_unstable();
    let list: Vec<String> = full.iter().map(|k| format!("\"{}\"", k)).collect();
    fs::write(
        dir.join("d_meta.json"),
        format!("{{\"version\": {}, \"full\": [{}]}}", DIGEST_VERSION, list.join(", ")),
    )?;
    tick(frames.total, frames.total, None);
    Ok(())
}
