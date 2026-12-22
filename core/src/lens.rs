//! The lens pass: flags that need the whole capture.
//!
//! Mirrors Session._lenses_py in py_func/session.py for thin, rare, long, beacon (with its period), rare
//! fingerprint, scan, upload, guess, roast, fanout, icmptun and lead, and must give the same flags and periods
//! bit for bit (tests/test_engines.py compares them).  Python writes what only it knows into the work
//! folder: the flags so far (flags.u32), the own label of every flow (label.u32) and its name with
//! what DNS lent it (name.u32), the kind of every host (kind.u8) and the limits and flag bits by name
//! (limits.txt).  The answer goes back into it:
//! the flags after the pass (lensed.u32) and the beacon periods (period.f32).

use crate::FxMap;
use std::fs;
use std::io;
use std::path::Path;

fn bad(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_string())
}

fn u32s(path: &Path) -> io::Result<Vec<u32>> {
    Ok(fs::read(path)?.chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect())
}

fn u16s(path: &Path) -> io::Result<Vec<u16>> {
    Ok(fs::read(path)?.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect())
}

fn u64s(path: &Path) -> io::Result<Vec<u64>> {
    Ok(fs::read(path)?
        .chunks_exact(8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .collect())
}

fn f64s(path: &Path) -> io::Result<Vec<f64>> {
    Ok(u64s(path)?.into_iter().map(f64::from_bits).collect())
}

/// limits.txt: a name and its value on every line.
struct Limits(FxMap<String, String>);

impl Limits {
    fn read(path: &Path) -> io::Result<Limits> {
        let text = fs::read_to_string(path)?;
        Ok(Limits(
            text.lines()
                .filter_map(|l| l.split_once(' '))
                .map(|(k, v)| (k.to_string(), v.trim().to_string()))
                .collect(),
        ))
    }

    fn text(&self, name: &str) -> io::Result<&str> {
        self.0.get(name).map(|s| s.as_str()).ok_or_else(|| bad("limits.txt lacks a name"))
    }

    fn int(&self, name: &str) -> io::Result<u64> {
        self.text(name)?.parse().map_err(|_| bad("limits.txt: not a whole number"))
    }

    fn bit(&self, name: &str) -> io::Result<u32> {
        self.text(name)?.parse().map_err(|_| bad("limits.txt: not a flag"))
    }

    fn float(&self, name: &str) -> io::Result<f64> {
        self.text(name)?.parse().map_err(|_| bad("limits.txt: not a number"))
    }

    fn list<T: std::str::FromStr>(&self, name: &str) -> io::Result<Vec<T>> {
        self.text(name)?
            .split_whitespace()
            .map(|word| word.parse().map_err(|_| bad("limits.txt: not a list")))
            .collect()
    }
}

struct Scan {
    n: usize,
    hosts: usize,
    a: Vec<u32>,
    b: Vec<u32>,
    bp: Vec<u16>,
    proto: Vec<u8>,
    app: Vec<u8>,
    fact: Vec<u8>,
    t0: Vec<f64>,
    t1: Vec<f64>,
    pka: Vec<u64>,
    pkb: Vec<u64>,
    bya: Vec<u64>,
    byb: Vec<u64>,
    ja3: Vec<u32>,
    ja4: Vec<u32>,
    flags: Vec<u32>,
    label: Vec<u32>,
    name: Vec<u32>,
    kind: Vec<u8>,
    noise: u32,
    external: u32,
    internal: u32,
    unanswered: u32,
    dns: u64,
    ntp: u64,
}

impl Scan {
    /// A flow between addresses.
    #[inline]
    fn ip(&self, i: usize) -> bool {
        self.a[i] != 0
    }

    /// ... that is not noise.
    #[inline]
    fn quiet(&self, i: usize) -> bool {
        self.a[i] != 0 && self.flags[i] & self.noise == 0
    }

    /// ... and goes to an outside address.
    #[inline]
    fn ext(&self, i: usize) -> bool {
        self.quiet(i) && self.flags[i] & self.external != 0
    }

    /// A lookup at the resolver's port.
    #[inline]
    fn lookup(&self, i: usize) -> bool {
        self.app[i] as u64 == self.dns && self.bp[i] == 53
    }

    /// The clock asked at its port.
    #[inline]
    fn timekeeping(&self, i: usize) -> bool {
        self.app[i] as u64 == self.ntp && self.bp[i] == 123
    }

    /// A TCP flow the server spoke in.
    #[inline]
    fn answered(&self, i: usize) -> bool {
        self.a[i] != 0 && self.proto[i] == 6 && self.pkb[i] != 0 && self.flags[i] & self.unanswered == 0
    }
}

/// How many different low halves there are for every high half of the values.
fn fan(mut pairs: Vec<u64>) -> FxMap<u32, u32> {
    pairs.sort_unstable();
    pairs.dedup();
    let mut out: FxMap<u32, u32> = FxMap::default();
    for p in pairs {
        *out.entry((p >> 32) as u32).or_insert(0) += 1;
    }
    out
}

/// thin: long, and next to nothing sent.
fn thin(s: &Scan, ports: &[bool; 256], seconds: f64, rate: f64) -> Vec<u32> {
    let mut out = Vec::new();
    for i in 0..s.n {
        if s.quiet(i) && ports[s.proto[i] as usize] {
            let dur = s.t1[i] - s.t0[i];
            let (pk, tot) = (s.pka[i].wrapping_add(s.pkb[i]), s.bya[i].wrapping_add(s.byb[i]));
            if dur >= seconds && pk >= 4 && (tot as f64) / dur < rate {
                out.push(i as u32);
            }
        }
    }
    out
}

/// rare: at most `fanin` clients visit the address and the name; a lookup or the clock asked is no visit.
fn rare(s: &Scan, fanin: u64) -> Vec<u32> {
    let ext: Vec<usize> = (0..s.n).filter(|&i| s.ext(i)).collect();
    let by_ip = fan(ext.iter().map(|&i| ((s.b[i] as u64) << 32) | s.a[i] as u64).collect());
    let named = ext.iter().filter(|&&i| s.label[i] != 0 && s.app[i] as u64 != s.dns);
    let by_name = fan(named.map(|&i| ((s.label[i] as u64) << 32) | s.a[i] as u64).collect());
    let visit = |i: usize| !s.lookup(i) && !s.timekeeping(i);
    let few = |i: usize| {
        let lab = s.label[i];
        by_ip[&s.b[i]] as u64 <= fanin && (lab == 0 || by_name.get(&lab).map_or(0, |&c| c as u64) <= fanin)
    };
    ext.into_iter().filter(|&i| visit(i) && few(i)).map(|i| i as u32).collect()
}

/// beacon: the same client, name (a lookup has none; else server) and port again and again at a steady
/// pace, by at most `shared` clients, and not the clock -> (flow, the pace).
fn beacon(s: &Scan, ports: &[bool; 256], least: u64, jitter: f64, shared: u64) -> Vec<(u32, f64)> {
    const FLOW: u32 = 32;
    const TARGET: u32 = 57;
    let named = |i: usize| s.name[i] != 0 && s.app[i] as u64 != s.dns;
    let target = |i: usize| if named(i) { s.hosts as u128 + s.name[i] as u128 } else { s.b[i] as u128 };
    let to = |i: usize| (target(i) << 24) | ((s.bp[i] as u128) << 8) | s.proto[i] as u128;
    let mut keyed: Vec<u128> = (0..s.n)
        .filter(|&i| s.quiet(i) && ports[s.proto[i] as usize])
        .map(|i| ((((s.a[i] as u128) << TARGET) | to(i)) << FLOW) | i as u128)
        .collect();
    keyed.sort_unstable();
    let flow = |key: u128| key as u32;
    let aim = |key: u128| (key >> FLOW) & ((1 << TARGET) - 1);
    let mut steady: Vec<(usize, usize, f64)> = Vec::new();
    let mut clients: FxMap<u128, u64> = FxMap::default();
    let (mut starts, mut gaps, mut devs): (Vec<f64>, Vec<f64>, Vec<f64>) = (Vec::new(), Vec::new(), Vec::new());
    let mut from = 0;
    while from < keyed.len() {
        let mut to = from + 1;
        while to < keyed.len() && keyed[to] >> FLOW == keyed[from] >> FLOW {
            to += 1;
        }
        let group = &keyed[from..to];
        let first = from;
        from = to;
        if (group.len() as u64) < least || group.len() < 2 {
            continue;
        }
        starts.clear();
        starts.extend(group.iter().map(|&key| s.t0[flow(key) as usize]));
        starts.sort_unstable_by(|x, y| x.total_cmp(y));
        gaps.clear();
        gaps.extend(starts.windows(2).map(|w| w[1] - w[0]));
        gaps.sort_unstable_by(|x, y| x.total_cmp(y));
        let mid = gaps[gaps.len() / 2];
        if mid < 1.0 {
            continue;
        }
        devs.clear();
        devs.extend(gaps.iter().map(|g| (g - mid).abs()));
        devs.sort_unstable_by(|x, y| x.total_cmp(y));
        let dev = devs[(0.8 * (gaps.len() - 1) as f64 + 0.5) as usize];
        if dev / mid <= jitter {
            steady.push((first, to, mid));
            *clients.entry(aim(group[0])).or_insert(0) += 1;
        }
    }
    let mut out = Vec::new();
    for (first, to, mid) in steady {
        if clients[&aim(keyed[first])] <= shared {
            out.extend(
                keyed[first..to].iter().map(|&key| flow(key)).filter(|&i| !s.timekeeping(i as usize)).map(|i| (i, mid)),
            );
        }
    }
    out
}

/// rare fingerprint: one client only, on its way out.
fn rarefp(s: &Scan) -> Vec<u32> {
    let print = |i: usize| if s.ja4[i] != 0 { s.ja4[i] } else { s.ja3[i] };
    let pairs: Vec<u64> =
        (0..s.n).filter(|&i| s.ip(i) && print(i) != 0).map(|i| ((print(i) as u64) << 32) | s.a[i] as u64).collect();
    let mut seen = vec![false; s.hosts];
    let mut clients = 0;
    for p in &pairs {
        if !std::mem::replace(&mut seen[(p & 0xFFFF_FFFF) as usize], true) {
            clients += 1;
        }
    }
    if clients < 3 {
        return Vec::new();
    }
    let users = fan(pairs);
    let alone = |i: usize| s.ip(i) && print(i) != 0 && users[&print(i)] == 1;
    (0..s.n).filter(|&i| alone(i) && s.flags[i] & s.external != 0).map(|i| i as u32).collect()
}

/// (client, what the group is by, what is counted in it, flow)
type Fail = (u32, u32, u32, u32);

/// The flows of every run of sorted fails that are `same` and differ at least `least` times in what is counted.
fn busy(fails: &[Fail], same: impl Fn(&Fail, &Fail) -> bool, least: u64, out: &mut Vec<u32>) {
    let counted = |f: &Fail| (f.0, f.1, f.2);
    let mut from = 0;
    while from < fails.len() {
        let (mut to, mut different) = (from + 1, 1u64);
        while to < fails.len() && same(&fails[to], &fails[from]) {
            different += (counted(&fails[to]) != counted(&fails[to - 1])) as u64;
            to += 1;
        }
        if different >= least {
            out.extend(fails[from..to].iter().map(|f| f.3));
        }
        from = to;
    }
}

/// scan: many unanswered ports on one host, or one port on many hosts, or many hosts and ports together.
fn scan(s: &Scan, ports: u64, hosts: u64, targets: u64) -> Vec<u32> {
    let mut out = Vec::new();
    let mut fails: Vec<Fail> = (0..s.n)
        .filter(|&i| s.ip(i) && s.flags[i] & s.unanswered != 0)
        .map(|i| (s.a[i], s.b[i], s.bp[i] as u32, i as u32))
        .collect();
    fails.sort_unstable();
    busy(&fails, |x, y| x.0 == y.0, targets, &mut out);
    busy(&fails, |x, y| (x.0, x.1) == (y.0, y.1), ports, &mut out);
    for f in fails.iter_mut() {
        *f = (f.0, f.2, f.1, f.3);
    }
    fails.sort_unstable();
    busy(&fails, |x, y| (x.0, x.1) == (y.0, y.1), hosts, &mut out);
    out
}

/// upload: far more went out to one outside host than came back, over all streams with it.
fn upload(s: &Scan, bytes: u64, ratio: u64) -> Vec<u32> {
    let side = |i: usize| -> Option<((u32, u32), u64, u64)> {
        let (a, b) = (s.a[i], s.b[i]);
        if s.kind[b as usize] == 2 && s.kind[a as usize] == 1 {
            Some(((a, b), s.bya[i], s.byb[i]))
        } else if s.kind[a as usize] == 2 && s.kind[b as usize] == 1 {
            Some(((b, a), s.byb[i], s.bya[i]))
        } else {
            None
        }
    };
    let mut sums: FxMap<(u32, u32), (u128, u128)> = FxMap::default();
    for i in (0..s.n).filter(|&i| s.quiet(i)) {
        if let Some((key, up, down)) = side(i) {
            let e = sums.entry(key).or_insert((0, 0));
            e.0 += up as u128;
            e.1 += down as u128;
        }
    }
    let mut out = Vec::new();
    for i in (0..s.n).filter(|&i| s.quiet(i)) {
        if let Some((key, _, _)) = side(i) {
            let (up, down) = sums[&key];
            if up >= bytes as u128 && up >= ratio as u128 * down && (s.bya[i] > s.byb[i]) == (s.a[i] == key.0) {
                out.push(i as u32);
            }
        }
    }
    out
}

/// (the client and more, when, what is counted, flow)
type Event = ((u32, u32), f64, u32, u32);

/// The flows of every window of one key with at least `least` different things counted.
fn crowded(mut events: Vec<Event>, least: u64, window: f64) -> Vec<u32> {
    events.sort_unstable_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)).then((x.2, x.3).cmp(&(y.2, y.3))));
    let mut out = Vec::new();
    let mut seen: FxMap<u32, u32> = FxMap::default();
    let (mut first, mut done) = (0, 0);
    for last in 0..events.len() {
        let (key, at, what, _) = events[last];
        *seen.entry(what).or_insert(0) += 1;
        while events[first].0 != key || at - events[first].1 > window {
            let gone = events[first].2;
            let left = seen[&gone] - 1;
            if left == 0 {
                seen.remove(&gone);
            } else {
                seen.insert(gone, left);
            }
            first += 1;
        }
        if seen.len() as u64 >= least {
            out.extend(events[first.max(done)..=last].iter().map(|e| e.3));
            done = last + 1;
        }
    }
    out
}

/// guess: many logins one server refused one client within a short while.
fn refused(s: &Scan, denied: u8, least: u64, window: f64) -> Vec<u32> {
    let event = |i: usize| ((s.a[i], s.b[i]), s.t0[i], i as u32, i as u32);
    crowded((0..s.n).filter(|&i| s.ip(i) && s.fact[i] & denied != 0).map(event).collect(), least, window)
}

/// roast: tickets with RC4 alone for several services, asked for by one client within a short while.
fn roast(s: &Scan, asked: u8, least: u64, window: f64) -> Vec<u32> {
    let event = |i: usize| ((s.a[i], 0), s.t0[i], s.label[i], i as u32);
    let ticket = |i: &usize| s.ip(*i) && s.fact[*i] & asked != 0 && s.label[*i] != 0;
    crowded((0..s.n).filter(ticket).map(event).collect(), least, window)
}

/// guess: one login port of many servers tried by one client, a few times each.
fn spray(s: &Scan, ports: &[u16], servers: usize, sessions: usize) -> Vec<u32> {
    let mut tries: Vec<(u32, u16, u32, u32)> = (0..s.n)
        .filter(|&i| s.answered(i) && ports.contains(&s.bp[i]))
        .map(|i| (s.a[i], s.bp[i], s.b[i], i as u32))
        .collect();
    tries.sort_unstable();
    let mut out = Vec::new();
    let mut few: Vec<&[(u32, u16, u32, u32)]> = Vec::new();
    let mut from = 0;
    while from < tries.len() {
        let (client, port, server, _) = tries[from];
        let size = tries[from..].iter().take_while(|t| (t.0, t.1, t.2) == (client, port, server)).count();
        if size <= sessions {
            few.push(&tries[from..from + size]);
        }
        from += size;
        if from == tries.len() || (tries[from].0, tries[from].1) != (client, port) {
            if few.len() >= servers {
                out.extend(few.iter().flat_map(|group| group.iter().map(|t| t.3)));
            }
            few.clear();
        }
    }
    out
}

/// guess: many answered sessions of one client with one login port of a server within a short while.
fn guess(s: &Scan, ports: &[u16], least: usize, window: f64) -> Vec<u32> {
    let mut tries: Vec<(u32, u32, u16, u32)> = (0..s.n)
        .filter(|&i| s.answered(i) && ports.contains(&s.bp[i]))
        .map(|i| (s.a[i], s.b[i], s.bp[i], i as u32))
        .collect();
    tries.sort_unstable();
    let mut out = Vec::new();
    let mut starts: Vec<f64> = Vec::new();
    let mut from = 0;
    while from < tries.len() {
        let mut to = from + 1;
        while to < tries.len()
            && (tries[to].0, tries[to].1, tries[to].2) == (tries[from].0, tries[from].1, tries[from].2)
        {
            to += 1;
        }
        let group = &tries[from..to];
        from = to;
        if group.len() < least {
            continue;
        }
        starts.clear();
        starts.extend(group.iter().map(|g| s.t0[g.3 as usize]));
        starts.sort_unstable_by(|x, y| x.total_cmp(y));
        if starts.windows(least).any(|w| w[least - 1] - w[0] <= window) {
            out.extend(group.iter().map(|g| g.3));
        }
    }
    out
}

/// fanout: one inside client on the admin ports of several inside servers that few clients reach.
fn fanout(s: &Scan, ports: &[u16], hosts: u64, fanin: u64) -> Vec<u32> {
    let admin: Vec<usize> =
        (0..s.n).filter(|&i| s.answered(i) && ports.contains(&s.bp[i]) && s.flags[i] & s.internal != 0).collect();
    let mut served: Vec<(u32, u16, u32)> = admin.iter().map(|&i| (s.b[i], s.bp[i], s.a[i])).collect();
    served.sort_unstable();
    served.dedup();
    let mut fan_in: FxMap<(u32, u16), u64> = FxMap::default();
    for &(server, port, _) in &served {
        *fan_in.entry((server, port)).or_insert(0) += 1;
    }
    let few: Vec<usize> = admin.into_iter().filter(|&i| fan_in[&(s.b[i], s.bp[i])] <= fanin).collect();
    let reach = fan(few.iter().map(|&i| ((s.a[i] as u64) << 32) | s.b[i] as u64).collect());
    few.into_iter().filter(|&i| reach[&s.a[i]] as u64 >= hosts).map(|i| i as u32).collect()
}

/// icmptun: ping that carries a lot, or whose answers are not echoes.
fn icmptun(s: &Scan, packets: u64, size: u64, bytes: u64) -> io::Result<Vec<u32>> {
    const EXACT: u64 = 1 << 53;
    let mut out = Vec::new();
    for i in (0..s.n).filter(|&i| s.quiet(i)) {
        let (pk, tot) = (s.pka[i].wrapping_add(s.pkb[i]), s.bya[i].wrapping_add(s.byb[i]));
        if (s.proto[i] == 1 || s.proto[i] == 58) && pk >= packets {
            let mut lopsided = false;
            if s.pka[i] >= 5 && s.pkb[i] >= 5 {
                if s.bya[i] >= EXACT || s.byb[i] >= EXACT || s.pka[i] >= EXACT || s.pkb[i] >= EXACT {
                    return Err(bad("numbers too large to divide as Python does"));
                }
                let (ma, mb) = (s.bya[i] as f64 / s.pka[i] as f64, s.byb[i] as f64 / s.pkb[i] as f64);
                lopsided = (ma - mb).abs() > 0.25 * ma.max(mb) && tot >= bytes;
            }
            if tot as u128 >= size as u128 * pk as u128 || lopsided {
                out.push(i as u32);
            }
        }
    }
    Ok(out)
}

/// Read the scan in `scan` and what Python left in `work`; write the flags and periods there.
pub fn lenses(scan_dir: &str, work: &str) -> io::Result<()> {
    let (dir, work) = (Path::new(scan_dir), Path::new(work));
    let limits = Limits::read(&work.join("limits.txt"))?;
    let proto = fs::read(dir.join("proto.u8"))?;
    let n = proto.len();
    let hosts = fs::metadata(dir.join("ips.bin"))?.len() as usize / 17;
    let s = Scan {
        n,
        hosts,
        a: u32s(&dir.join("a.u32"))?,
        b: u32s(&dir.join("b.u32"))?,
        bp: u16s(&dir.join("bp.u16"))?,
        proto,
        app: fs::read(dir.join("app.u8"))?,
        fact: fs::read(dir.join("fact.u8"))?,
        t0: f64s(&dir.join("t0.f64"))?,
        t1: f64s(&dir.join("t1.f64"))?,
        pka: u64s(&dir.join("pka.u64"))?,
        pkb: u64s(&dir.join("pkb.u64"))?,
        bya: u64s(&dir.join("bya.u64"))?,
        byb: u64s(&dir.join("byb.u64"))?,
        ja3: u32s(&dir.join("ja3.u32"))?,
        ja4: u32s(&dir.join("ja4.u32"))?,
        flags: u32s(&work.join("flags.u32"))?,
        label: u32s(&work.join("label.u32"))?,
        name: u32s(&work.join("name.u32"))?,
        kind: fs::read(work.join("kind.u8"))?,
        noise: limits.bit("NOISE")?,
        external: limits.bit("EXTERNAL")?,
        internal: limits.bit("INTERNAL")?,
        unanswered: limits.bit("UNANSWERED")?,
        dns: limits.int("DNS")?,
        ntp: limits.int("NTP")?,
    };
    let sizes = [
        s.a.len(),
        s.b.len(),
        s.bp.len(),
        s.app.len(),
        s.fact.len(),
        s.t0.len(),
        s.t1.len(),
        s.pka.len(),
        s.pkb.len(),
        s.bya.len(),
        s.byb.len(),
        s.ja3.len(),
        s.ja4.len(),
        s.flags.len(),
        s.label.len(),
        s.name.len(),
    ];
    if sizes.iter().any(|&len| len != n) || s.kind.len() != hosts {
        return Err(bad("the columns are not of one length"));
    }
    if s.a.iter().chain(s.b.iter()).any(|&h| h as usize >= hosts) {
        return Err(bad("a flow names a host ips.bin does not have"));
    }
    let mut ports = [false; 256];
    for p in limits.list::<u8>("PORT_PROTOCOLS")? {
        ports[p as usize] = true;
    }
    let ports = &ports;
    let (thin_seconds, thin_rate) = (limits.float("THIN_SECONDS")?, limits.float("THIN_RATE")?);
    let rare_fanin = limits.int("RARE_FANIN")?;
    let (beacon_min, beacon_jitter, beacon_shared) =
        (limits.int("BEACON_MIN")?, limits.float("BEACON_JITTER")?, limits.int("BEACON_SHARED")?);
    let (scan_ports, sweep_hosts, scan_targets) =
        (limits.int("SCAN_PORTS")?, limits.int("SWEEP_HOSTS")?, limits.int("SCAN_TARGETS")?);
    let (upload_bytes, upload_ratio) = (limits.int("UPLOAD_BYTES")?, limits.int("UPLOAD_RATIO")?);
    let (ping_packets, ping_size, ping_bytes) =
        (limits.int("ICMPTUN_PACKETS")?, limits.int("ICMPTUN_SIZE")?, limits.int("ICMPTUN_BYTES")?);
    let (guess_ports, fanout_ports) = (limits.list::<u16>("GUESS_PORTS")?, limits.list::<u16>("FANOUT_PORTS")?);
    let (guess_ports, fanout_ports) = (&guess_ports[..], &fanout_ports[..]);
    let (guess_min, guess_window) = (limits.int("GUESS_MIN")?.max(1) as usize, limits.float("GUESS_WINDOW")?);
    let long_seconds = limits.float("LONG_SECONDS")?;
    let spray_ports = limits.list::<u16>("SPRAY_PORTS")?;
    let spray_ports = &spray_ports[..];
    let (spray_servers, spray_sessions) =
        (limits.int("SPRAY_SERVERS")? as usize, limits.int("SPRAY_SESSIONS")? as usize);
    let (denied, denied_min, denied_window) =
        (limits.bit("FACT_DENIED")? as u8, limits.int("DENIED_MIN")?, limits.float("DENIED_WINDOW")?);
    let (asked, roast_services, roast_window) =
        (limits.bit("FACT_ROAST")? as u8, limits.int("ROAST_SERVICES")?, limits.float("ROAST_WINDOW")?);
    let (fanout_hosts, fanout_fanin) = (limits.int("FANOUT_HOSTS")?, limits.int("FANOUT_FANIN")?);
    let bits = [
        limits.bit("THIN")?,
        limits.bit("RARE")?,
        limits.bit("RAREFP")?,
        limits.bit("SCAN")?,
        limits.bit("UPLOAD")?,
        limits.bit("GUESS")?,
        limits.bit("FANOUT")?,
        limits.bit("GUESS")?,
        limits.bit("GUESS")?,
        limits.bit("ROAST")?,
        limits.bit("ICMPTUN")?,
    ];
    let (beacon_bit, rare_bit, long_bit) = (limits.bit("BEACON")?, limits.bit("RARE")?, limits.bit("LONG")?);
    let mut lead_app = [false; 256];
    for app in limits.list::<u8>("LEAD_APPS")? {
        lead_app[app as usize] = true;
    }
    let (lead, lead_alone, lead_pairs) =
        (limits.bit("LEAD")?, limits.bit("LEAD_ALONE")?, limits.list::<u32>("LEAD_PAIRS")?);

    let s = &s;
    let (marked, paced, pings) = std::thread::scope(|t| {
        let hands = [
            t.spawn(move || thin(s, ports, thin_seconds, thin_rate)),
            t.spawn(move || rare(s, rare_fanin)),
            t.spawn(move || rarefp(s)),
            t.spawn(move || scan(s, scan_ports, sweep_hosts, scan_targets)),
            t.spawn(move || upload(s, upload_bytes, upload_ratio)),
            t.spawn(move || guess(s, guess_ports, guess_min, guess_window)),
            t.spawn(move || fanout(s, fanout_ports, fanout_hosts, fanout_fanin)),
            t.spawn(move || spray(s, spray_ports, spray_servers, spray_sessions)),
            t.spawn(move || refused(s, denied, denied_min, denied_window)),
            t.spawn(move || roast(s, asked, roast_services, roast_window)),
        ];
        let pings = t.spawn(move || icmptun(s, ping_packets, ping_size, ping_bytes));
        let paced = beacon(s, ports, beacon_min, beacon_jitter, beacon_shared);
        let marked: Vec<Vec<u32>> = hands.into_iter().map(|h| h.join().expect("a lens")).collect();
        (marked, paced, pings.join().expect("a lens"))
    });
    let mut flags = s.flags.clone();
    for (ids, bit) in marked.iter().chain(std::iter::once(&pings?)).zip(bits) {
        for &i in ids {
            flags[i as usize] |= bit;
        }
    }
    let mut period = vec![0f32; n];
    for (i, mid) in paced {
        flags[i as usize] |= beacon_bit;
        period[i as usize] = mid as f32;
    }
    for i in (0..n).filter(|&i| s.quiet(i)) {
        if flags[i] & rare_bit != 0 && ports[s.proto[i] as usize] && s.t1[i] - s.t0[i] >= long_seconds {
            flags[i] |= long_bit;
        }
        let policy = s.ext(i) && lead_app[s.app[i] as usize];
        if policy || flags[i] & lead_alone != 0 || lead_pairs.iter().any(|&pair| flags[i] & pair == pair) {
            flags[i] |= lead;
        }
    }
    let mut raw = Vec::with_capacity(4 * n);
    flags.iter().for_each(|v| raw.extend_from_slice(&v.to_le_bytes()));
    fs::write(work.join("lensed.u32"), &raw)?;
    raw.clear();
    period.iter().for_each(|v| raw.extend_from_slice(&v.to_le_bytes()));
    fs::write(work.join("period.f32"), &raw)
}
