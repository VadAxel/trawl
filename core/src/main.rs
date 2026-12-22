//! trawl-core: one pass over a capture, flat arrays out.
//!
//! This is a port of py_func/engine_py.py and must write the same files byte
//! for byte (tests/test_engines.py compares them).  When a rule changes,
//! change both.

mod content;
mod detect;
mod fp;
mod hash;
mod lens;
mod quic;
mod rx;

use hash::Fx;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

const VERSION: u32 = 11;
const CHUNK: usize = 1 << 24;
const MAX_PACKET: u64 = 1 << 18;
const MAX_BLOCK: u64 = 1 << 28;
const MAX_NAMED_IPS: usize = 2_000_000;
const MAX_NAME_BYTES: usize = 1 << 26;
const MAX_ASK_BYTES: usize = 1 << 26;
const UNREAD_SHOWN: usize = 4;
const MAX_DNS_NAMES: usize = 100_000;
const COMMENT_MAX: usize = 500;
const NEXT_KNOWN: u8 = 1;
const GAP_OPEN: u8 = 4;
const DATA_SEEN: u8 = 16;
const ACK_KNOWN: u8 = 64;
const SEQ_NEAR: u32 = 1 << 20;
const NOT_TCP: u8 = 0;
const OPEN: u8 = 1;
const CLOSED: u8 = 2;
const CLIENT_RESET: u8 = 3;
const SERVER_RESET: u8 = 4;
const REFUSED: u8 = 5;
const UNANSWERED: u8 = 6;
const SEQ_HALF: u32 = 0x8000_0000;
const EPB_DROPS: [u16; 1] = [4];
const ISB_DROPS: [u16; 2] = [5, 7];
const ASKS_A_STREAM: u8 = 64;
const MAX_ASKS: u64 = 2_000_000;
const LATER_PACKETS: u8 = 40;
const TIMELINE_MAX: usize = 100_000;
const STREAM_CAP: usize = 32768;
const HTTP_CAP: usize = 8192;
const MAX_STREAMS: usize = 65536;
const HELD_SEGMENTS: usize = 4;
const AHEAD_SEGMENTS: usize = 8;
const AHEAD_BYTES: usize = 1 << 16;
const MAX_AHEAD: usize = 1024;
const MAX_TICKETS: usize = 1024;
const PRELUDE_RECORDS: usize = 4;
const METHOD_LEN: usize = 16;
const LOGIN_HEAD: usize = 2048;
const TELNET_WINDOW: u8 = 200;
const NO_LOGIN: u8 = 0;
const HAS_LOGIN: u8 = 1;
const FORM_AWAITED: u8 = 2;
const MIDSTREAM_LOOKS: u8 = 8;
const LOOKING: u8 = 4;
const UNDECIDED: u8 = 0;
const TLS_HELLO: u8 = 1;
const HTTP_HEAD: u8 = 2;
const NEITHER: u8 = 5;
const DNS_CUT: u8 = 6;
const TLS_LATER: u8 = 7;
const DNS_NEXT: u8 = LOOKING + MIDSTREAM_LOOKS;
const COTP_NEXT: u8 = DNS_NEXT + 1;
const SSH_WINDOW: u64 = 200;
const DEFAULT_MAX_FLOWS: usize = 4_000_000;
const TL_LIMIT: i64 = 1 << 62;
const IDLE: f64 = 120.0;
const TUNNEL_DEPTH: usize = 8;
const LOGIN_WINDOW: u8 = 24;
const RESYNC_SPAN: u64 = 1 << 26;
const RESYNC_STEP: usize = 1 << 20;
const RESYNC_BLOCK: usize = 1 << 19;
const RESYNC_RECORD: usize = 1 << 20;
const MAX_WIRE: u64 = 1 << 24;
const DAMAGED: u8 = 1;
const LOGIN: u8 = 2;
const SELFSIGNED: u8 = 4;
const FRAGMENTED: u8 = 8;
const TRIED: u8 = 1;
const HEAD_OPEN: u8 = 2;
const KIND_SHIFT: u8 = 2;
const KIND: u8 = 12;
const CHUNKED: u8 = 16;
const ENCODED: u8 = 32;
const BODY_FROM_1: u8 = 64;
const BODY: u8 = 124;
const NAMED: u8 = 128;
const QUIC_PACKETS: u8 = 16;
const MAX_QUIC: usize = 4096;
const FRAG_MAX: usize = 1 << 16;
const FRAG_WAIT: usize = 4096;
const FRAG_TIME: f64 = 60.0;
const HALF_MAX: usize = 1 << 16;
const MAX_TOLD: usize = 1 << 14;
const TOLD_TIME: f64 = 120.0;
const TOLD_HEAD: usize = 4096;
const NFLOG_FIELDS: usize = 32;
const NEAR_BEFORE: i64 = 86400;
const NEAR_AFTER: i64 = 2_592_000;
const UNREAD: &str = "Link type ";
const WAITING: u32 = 0xFFFF_FFFF;
const STEP: usize = 1 << 20;
const MEMO_MAX: usize = 1 << 16;

const SERVER_PORTS: [u16; 128] = [
    20, 21, 22, 23, 25, 37, 43, 53, 67, 68, 69, 79, 80, 88, 102, 110, 111, 113, 119, 123, 135, 137, 138, 139, 143, 161,
    162, 179, 389, 427, 443, 445, 464, 465, 500, 502, 512, 513, 514, 515, 520, 546, 547, 548, 554, 587, 631, 636, 853,
    873, 989, 990, 993, 995, 1080, 1194, 1433, 1521, 1645, 1646, 1701, 1723, 1812, 1813, 1883, 1900, 1935, 2049, 2123,
    2152, 2181, 2375, 2376, 2404, 3128, 3260, 3268, 3306, 3389, 3478, 3544, 3702, 4500, 4789, 5060, 5061, 5222, 5228,
    5246, 5247, 5353, 5355, 5432, 5672, 5683, 5900, 5938, 5985, 5986, 6081, 6379, 6443, 6667, 6697, 6881, 8000, 8008,
    8080, 8088, 8443, 8883, 8888, 9000, 9042, 9050, 9090, 9092, 9100, 9200, 9418, 11211, 17500, 20000, 27017, 44818,
    47808, 51820, 57621,
];

type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;
type FxSet<K> = HashSet<K, BuildHasherDefault<Fx>>;

#[inline]
fn be16(b: &[u8], i: usize) -> usize {
    ((b[i] as usize) << 8) | b[i + 1] as usize
}

#[inline]
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[inline]
fn port_protocol(p: u8) -> bool {
    p == 6 || p == 17 || p == 33 || p == 132 || p == 136
}

/// Name of a frame that carries no IP packet we can use.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Label {
    S(&'static str),
    LinkType(u32),
    EtherType(u16),
}

impl Label {
    fn text(&self) -> String {
        match self {
            Label::S(s) => (*s).to_string(),
            Label::LinkType(lt) => format!("{}{}", UNREAD, lt),
            Label::EtherType(et) => format!("EtherType 0x{:04x}", et),
        }
    }
}

fn ethertype_label(et: usize) -> Label {
    Label::S(match et {
        0x0806 => "ARP",
        0x8035 => "RARP",
        0x88CC => "LLDP",
        0x888E => "EAPOL",
        0x8863 => "PPPoE discovery",
        0x88E5 => "MACsec",
        0x88F7 => "PTP",
        0x8809 => "LACP",
        0x88A2 => "ATA over Ethernet",
        0x8899 => "Realtek RRCP",
        0x9000 => "Loopback test",
        0x88B5 => "Local experimental",
        0x88E1 => "HomePlug AV",
        0x893A => "IEEE 1905",
        0x2000 => "CDP",
        0x8100 => "VLAN",
        0x8847 => "MPLS",
        0x8864 => "PPPoE",
        0x88E7 => "PBB",
        0x6558 => "Ethernet in GRE",
        0x88BE | 0x22EB => "ERSPAN",
        0x880B => "PPP",
        _ if et < 0x0600 => "LLC",
        _ => return Label::EtherType(et as u16),
    })
}

struct Ip {
    proto: u8,
    fam: u8,
    src: [u8; 16],
    dst: [u8; 16],
    sport: [u8; 2],
    dport: [u8; 2],
    l4: usize,
    pend: usize,
    beyond: usize,
    tcp: bool,
    ports: bool,
    vlan: u16,
    inner: u16,
    bad: bool,
    outer: bool,
    osrc: [u8; 17],
    odst: [u8; 17],
    tid: u32,
    tkind: u8,
    frag: bool,
    later: bool,
    fat: usize,
    fext: usize,
}

/// What tells flows apart: protocol, family, the lower address and port, the higher, tunnel id, two VLAN tags.
type Key = [u8; 46];
const BARE: usize = 38;

/// What names a fragmented datagram: family, addresses, protocol, id (IPv4 ones are shorter; zeros follow).
type Fk = [u8; 38];

fn frag_key(buf: &[u8], h: &Ip) -> Fk {
    let mut fk = [0u8; 38];
    let p = h.fat;
    if h.fext == 0 {
        fk[0] = 4;
        fk[1..9].copy_from_slice(&buf[p + 12..p + 20]);
        fk[9] = buf[p + 9];
        fk[10..12].copy_from_slice(&buf[p + 4..p + 6]);
    } else {
        fk[0] = 6;
        fk[1..33].copy_from_slice(&buf[p + 8..p + 40]);
        fk[33] = buf[h.fext];
        fk[34..38].copy_from_slice(&buf[h.fext + 4..h.fext + 8]);
    }
    fk
}

/// The last hop of a source route still in use among the IPv4 options in [q, stop).
fn route_end(buf: &[u8], mut q: usize, stop: usize) -> Option<usize> {
    while q + 1 < stop {
        let kind = buf[q];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            q += 1;
            continue;
        }
        let size = buf[q + 1] as usize;
        if size < 2 || q + size > stop {
            break;
        }
        if (kind == 131 || kind == 137) && size >= 7 && size & 3 == 3 && buf[q + 2] as usize <= size {
            return Some(q + size - 4);
        }
        q += size;
    }
    None
}

enum Hit {
    L2(Label),
    Ip(Ip),
}

const TRUNCATED: Hit = Hit::L2(Label::S("Truncated frame"));

/// One layer of what a packet was wrapped in.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    S(&'static str),
    N(&'static str, u32),
    Gtp(u32),
    L2tp(usize, usize),
}

fn tun_text(parts: &[Part]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        let _ = match part {
            Part::S(s) => out.write_str(s),
            Part::N(s, v) => write!(out, "{} {}", s, v),
            Part::Gtp(v) => write!(out, "gtp {:08x}", v),
            Part::L2tp(t, s) => write!(out, "l2tp {}.{}", t, s),
        };
    }
    out
}

/// What a tunnel header leads to: (ethertype, offset, name of the layer).
type Inner = Option<(usize, usize, Option<Part>)>;

/// 802.11 frame at w -> (ethertype, payload offset) or a label.
fn wlan(buf: &[u8], w: usize, end: usize) -> Result<(usize, usize), Label> {
    if end < w + 24 {
        return Err(Label::S("802.11 control"));
    }
    let fc0 = buf[w];
    let fc1 = buf[w + 1];
    if (fc0 >> 2) & 3 != 2 {
        return Err(Label::S("802.11 management"));
    }
    let sub = fc0 >> 4;
    if sub & 4 != 0 {
        return Err(Label::S("802.11 null data"));
    }
    if fc1 & 0x40 != 0 {
        return Err(Label::S("802.11 encrypted"));
    }
    let mut hl = 24;
    if fc1 & 3 == 3 {
        hl += 6;
    }
    if sub & 8 != 0 {
        hl += 2;
        if fc1 & 0x80 != 0 {
            hl += 4;
        }
    }
    let q = w + hl;
    if end < q + 8 || buf[q..q + 3] != [0xAA, 0xAA, 0x03] {
        return Err(Label::S("802.11 data"));
    }
    Ok((be16(buf, q + 6), q + 8))
}

fn eth_inner(buf: &[u8], q: usize, end: usize, part: Part) -> Inner {
    if end < q + 14 {
        return None;
    }
    Some((be16(buf, q + 12), q + 14, Some(part)))
}

fn ppp_inner(buf: &[u8], mut q: usize, end: usize, part: Part) -> Inner {
    if end >= q + 2 && buf[q] == 0xFF && buf[q + 1] == 0x03 {
        q += 2;
    }
    if end < q + 1 {
        return None;
    }
    let mut pp = buf[q] as usize;
    if pp & 1 != 0 {
        q += 1;
    } else {
        if end < q + 2 {
            return None;
        }
        pp = (pp << 8) | buf[q + 1] as usize;
        q += 2;
    }
    if pp == 0x21 {
        return Some((0x0800, q, Some(part)));
    }
    if pp == 0x57 {
        return Some((0x86DD, q, Some(part)));
    }
    None
}

/// IP protocol that carries frames.
fn ip_tunnel(proto: u8, fam: u8, buf: &[u8], l4: usize, end: usize) -> Inner {
    if proto == 4 {
        return Some((0x0800, l4, Some(Part::S(if fam == 4 { "ipip" } else { "4in6" }))));
    }
    if proto == 41 {
        return Some((0x86DD, l4, Some(Part::S(if fam == 4 { "6in4" } else { "6in6" }))));
    }
    if proto == 97 {
        if end < l4 + 2 || buf[l4] >> 4 != 3 {
            return None;
        }
        return eth_inner(buf, l4 + 2, end, Part::S("etherip"));
    }
    if proto == 137 {
        return if end >= l4 + 4 { Some((0x8847, l4, None)) } else { None };
    }
    if end < l4 + 4 {
        return None;
    }
    let g0 = buf[l4];
    let g1 = buf[l4 + 1];
    let gp = be16(buf, l4 + 2);
    if g1 & 7 == 0 {
        if g0 & 0x40 != 0 {
            return None;
        }
        let mut q = l4 + 4;
        if g0 & 0x80 != 0 {
            q += 4;
        }
        let mut part = Part::S("gre");
        if g0 & 0x20 != 0 {
            if end < q + 4 {
                return None;
            }
            part = Part::N("gre", u32::from_be_bytes([buf[q], buf[q + 1], buf[q + 2], buf[q + 3]]));
            q += 4;
        }
        if g0 & 0x10 != 0 {
            q += 4;
        }
        if gp == 0x0800 || gp == 0x86DD || gp == 0x8847 || gp == 0x8848 {
            return Some((gp, q, Some(part)));
        }
        if gp == 0x6558 {
            return eth_inner(buf, q, end, part);
        }
        if gp == 0x88BE {
            part = Part::S("erspan");
            if g0 & 0x10 != 0 {
                if end < q + 8 {
                    return None;
                }
                part = Part::N("erspan", (be16(buf, q + 2) & 0x3FF) as u32);
                q += 8;
            }
            return eth_inner(buf, q, end, part);
        }
        if gp == 0x22EB {
            if end < q + 12 {
                return None;
            }
            part = Part::N("erspan", (be16(buf, q + 2) & 0x3FF) as u32);
            return eth_inner(buf, q + if buf[q + 11] & 1 != 0 { 20 } else { 12 }, end, part);
        }
        if gp == 0x880B {
            return ppp_inner(buf, q, end, part);
        }
        return None;
    }
    if g1 & 7 == 1 && gp == 0x880B && g0 & 0x20 != 0 && g0 & 0x10 != 0 {
        return ppp_inner(buf, l4 + if g1 & 0x80 != 0 { 16 } else { 12 }, end, Part::S("pptp"));
    }
    None
}

/// UDP payload at u on a tunnel port (`to`: it is the destination port).
fn udp_tunnel(k: u8, to: bool, buf: &[u8], u: usize, end: usize) -> Inner {
    let m = end - u;
    if k <= 3 {
        if !to || m < 8 {
            return None;
        }
        let vni = ((buf[u + 4] as u32) << 16) | ((buf[u + 5] as u32) << 8) | buf[u + 6] as u32;
        if k == 1 {
            return if buf[u] & 0x08 != 0 { eth_inner(buf, u + 8, end, Part::N("vxlan", vni)) } else { None };
        }
        if k == 2 {
            if buf[u] & 0x08 == 0 {
                return None;
            }
            return match buf[u + 3] {
                1 => Some((0x0800, u + 8, Some(Part::N("vxlan", vni)))),
                2 => Some((0x86DD, u + 8, Some(Part::N("vxlan", vni)))),
                3 => eth_inner(buf, u + 8, end, Part::N("vxlan", vni)),
                _ => None,
            };
        }
        if buf[u] >> 6 != 0 {
            return None;
        }
        let q = u + 8 + (((buf[u] & 0x3F) as usize) << 2);
        let gp = be16(buf, u + 2);
        if gp == 0x6558 {
            return eth_inner(buf, q, end, Part::N("geneve", vni));
        }
        return if gp == 0x0800 || gp == 0x86DD { Some((gp, q, Some(Part::N("geneve", vni)))) } else { None };
    }
    if k == 4 {
        if m < 8 {
            return None;
        }
        let f = buf[u];
        if f >> 5 != 1 || f & 0x10 == 0 || buf[u + 1] != 0xFF {
            return None;
        }
        let mut q = u + 8;
        if f & 7 != 0 {
            q += 4;
            if f & 4 != 0 {
                if q > end {
                    return None;
                }
                let mut nxt = buf[q - 1];
                while nxt != 0 {
                    if end < q + 4 {
                        return None;
                    }
                    let ln = (buf[q] as usize) << 2;
                    if ln == 0 || q + ln > end {
                        return None;
                    }
                    nxt = buf[q + ln - 1];
                    q += ln;
                }
            }
        }
        if q >= end {
            return None;
        }
        let v = buf[q] >> 4;
        if v != 4 && v != 6 {
            return None;
        }
        let teid = u32::from_be_bytes([buf[u + 4], buf[u + 5], buf[u + 6], buf[u + 7]]);
        return Some((if v == 4 { 0x0800 } else { 0x86DD }, q, Some(Part::Gtp(teid))));
    }
    if k == 5 {
        let mut q = u;
        for _ in 0..2 {
            if end < q + 4 || buf[q] != 0 {
                break;
            }
            if buf[q + 1] == 1 {
                q += 13 + buf[q + 2] as usize + buf[q + 3] as usize;
            } else if buf[q + 1] == 0 {
                q += 8;
            } else {
                break;
            }
        }
        return Some((0x86DD, q, Some(Part::S("teredo"))));
    }
    if k == 6 {
        if m < 6 {
            return None;
        }
        let f = be16(buf, u);
        if f & 0x8000 != 0 || f & 0x000F != 2 {
            return None;
        }
        let mut q = u + 2;
        if f & 0x4000 != 0 {
            q += 2;
        }
        if end < q + 4 {
            return None;
        }
        let part = Part::L2tp(be16(buf, q), be16(buf, q + 2));
        q += 4;
        if f & 0x0800 != 0 {
            q += 4;
        }
        if f & 0x0200 != 0 {
            if end < q + 2 {
                return None;
            }
            q += 2 + be16(buf, q);
        }
        return ppp_inner(buf, q, end, part);
    }
    if k == 7 {
        return if to && m >= 4 { Some((0x8847, u, None)) } else { None };
    }
    if m < 8 || buf[u] != 0 || buf[u + 3] & 0x80 != 0 {
        return None;
    }
    let q = u + (((buf[u + 1] >> 3) as usize) << 2);
    if buf[u + 2] & 1 != 0 {
        if (buf[u + 2] >> 1) & 0x1F != 1 {
            return None;
        }
        return match wlan(buf, q, end) {
            Ok((et, p)) => Some((et, p, Some(Part::S("capwap")))),
            Err(_) => None,
        };
    }
    eth_inner(buf, q, end, Part::S("capwap"))
}

#[inline]
fn udp_tun_kind(port: usize) -> u8 {
    match port {
        4789 | 8472 => 1,
        4790 => 2,
        6081 => 3,
        2152 => 4,
        3544 => 5,
        1701 => 6,
        6635 => 7,
        5247 => 8,
        _ => 0,
    }
}

fn ip_at(buf: &[u8], q: usize, end: usize) -> Result<(usize, usize), Label> {
    if q >= end {
        return Err(Label::S("Truncated frame"));
    }
    let v = buf[q] >> 4;
    Ok((
        if v == 4 {
            0x0800
        } else if v == 6 {
            0x86DD
        } else {
            0
        },
        q,
    ))
}

/// How far into an NFLOG record its packet begins; the length of the record without one.
fn nflog(buf: &[u8], off: usize, end: usize) -> usize {
    let mut q = off + 4;
    for _ in 0..NFLOG_FIELDS {
        if end < q + 4 {
            break;
        }
        let size = buf[q] as usize | ((buf[q + 1] as usize) << 8);
        if size < 4 {
            break;
        }
        if buf[q + 2] as usize | ((buf[q + 3] as usize) << 8) == 9 {
            return q + 4 - off;
        }
        q += (size + 3) & !3;
    }
    end - off
}

/// Apple's PKTAP: its own header, then a frame of the link type it names.
fn pktap(buf: &[u8], off: usize, end: usize) -> Result<(usize, usize), Label> {
    if end - off < 12 {
        return Err(Label::S("Truncated frame"));
    }
    let q = off + rd32(buf, off, true) as usize;
    match rd32(buf, off + 8, true) {
        1 if end < q + 14 => Err(Label::S("Truncated frame")),
        1 => Ok((be16(buf, q + 12), q + 14)),
        0 => ip_at(buf, q + 4, end),
        12 => ip_at(buf, q, end),
        _ => Err(Label::LinkType(258)),
    }
}

/// The less common link types -> (ethertype, offset of what it names), or a label.
fn rare_link(buf: &[u8], off: usize, end: usize, lt: u32) -> Result<(usize, usize), Label> {
    let n = end - off;
    let skip = match lt {
        9 | 50 | 204 => {
            return match ppp_inner(buf, off + (lt == 204) as usize, end, Part::S("")) {
                Some((et, p, _)) => Ok((et, p)),
                None => Err(Label::S("PPP control")),
            };
        }
        104 | 242 if n < 4 => return Err(Label::S("Truncated frame")),
        104 => return Ok((be16(buf, off + 2), off + 4)),
        242 => return Ok((be16(buf, off), off + 4)),
        10 if n < 21 => return Err(Label::S("Truncated frame")),
        10 if buf[off + 13..off + 16] != [0xAA, 0xAA, 0x03] => return Err(Label::S("LLC")),
        10 => return Ok((be16(buf, off + 19), off + 21)),
        240 if n < 18 => return Err(Label::S("Truncated frame")),
        240 => return Ok((be16(buf, off + 16), off + 18)),
        109 => 12,
        226 => 24,
        117 if n == 0 => 0,
        117 => (buf[off] as usize + 3) & !3,
        239 => nflog(buf, off, end),
        258 => return pktap(buf, off, end),
        _ => return Err(Label::LinkType(lt)),
    };
    ip_at(buf, off + skip, end)
}

/// Whether this is a broadcast or multicast address (family, then the address).
fn to_all(ip: &[u8; 17]) -> bool {
    if ip[0] == 6 {
        return ip[1] == 0xFF;
    }
    (224..=239).contains(&ip[1]) || ip[1..5] == [0xFF; 4]
}

fn plural(count: u64) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

fn linktype(network: u32) -> u32 {
    let lt = network & 0x0FFF_FFFF;
    if lt > 0xFFFF {
        lt & 0xFFFF
    } else {
        lt
    }
}

/// One line for the packets of all link types that are not read, those with most packets by number.
fn unread_said(mut unread: Vec<(u64, u32)>) -> String {
    unread.sort_by_key(|&(packets, lt)| (std::cmp::Reverse(packets), lt));
    let said: Vec<(u64, String)> = unread
        .iter()
        .take(UNREAD_SHOWN)
        .map(|&(packets, lt)| (packets, link_name(lt).map_or(lt.to_string(), |name| format!("{} ({})", lt, name))))
        .collect();
    let total: u64 = unread.iter().map(|kind| kind.0).sum();
    if unread.len() == 1 {
        return format!("{} packet{} of link type {} not read", total, plural(total), said[0].1);
    }
    let mut parts: Vec<String> = said.iter().map(|(packets, kind)| format!("{} of {}", packets, kind)).collect();
    if unread.len() > UNREAD_SHOWN {
        parts.push(format!("{} of others", total - said.iter().map(|kind| kind.0).sum::<u64>()));
    }
    format!("{} packets of {} link types not read: {}", total, unread.len(), parts.join(", "))
}

fn link_name(lt: u32) -> Option<&'static str> {
    Some(match lt {
        0 => "BSD loopback",
        1 => "Ethernet",
        12 | 14 | 101 => "Raw IP",
        105 => "802.11",
        108 => "OpenBSD loopback",
        113 => "Linux cooked",
        127 => "802.11 radiotap",
        228 => "Raw IPv4",
        229 => "Raw IPv6",
        276 => "Linux cooked v2",
        9 | 50 | 204 => "PPP",
        104 => "Cisco HDLC",
        242 => "IP over InfiniBand",
        10 => "FDDI",
        240 => "netANALYZER",
        109 => "OpenBSD enc",
        226 => "Solaris ipnet",
        117 => "pflog",
        239 => "NFLOG",
        258 => "PKTAP",
        6 => "Token Ring",
        107 => "Frame Relay",
        119 => "Prism",
        163 => "AVS",
        192 => "PPI",
        187 | 201 | 254 => "Bluetooth",
        251 | 256 => "Bluetooth LE",
        189 | 220 | 249 => "USB",
        195 | 230 => "802.15.4",
        227 => "CAN",
        252 => "Wireshark upper PDU",
        253 => "Netlink",
        140 => "MTP2",
        141 => "MTP3",
        142 => "SCCP",
        143 => "DOCSIS",
        _ => return None,
    })
}

/// Link and network layers.  Every read is checked against `end`.  Tunnels are opened, so the
/// flow is the innermost one; the layers around it are left in `parts`.
fn dissect(buf: &[u8], off: usize, end: usize, lt: u32, mut snap: bool, parts: &mut Vec<Part>) -> Hit {
    parts.clear();
    let n = end - off;
    let mut et: usize;
    let mut p: usize;
    if lt == 1 {
        if n < 14 {
            return TRUNCATED;
        }
        et = be16(buf, off + 12);
        p = off + 14;
    } else if lt == 113 {
        if n < 16 {
            return TRUNCATED;
        }
        et = be16(buf, off + 14);
        p = off + 16;
    } else if lt == 276 {
        if n < 20 {
            return TRUNCATED;
        }
        et = be16(buf, off);
        p = off + 20;
    } else if lt == 12 || lt == 14 || lt == 101 || lt == 228 || lt == 229 {
        if n < 1 {
            return TRUNCATED;
        }
        let v = buf[off] >> 4;
        et = if v == 4 {
            0x0800
        } else if v == 6 {
            0x86DD
        } else {
            0
        };
        p = off;
    } else if lt == 0 || lt == 108 {
        if n < 5 {
            return TRUNCATED;
        }
        let v = buf[off + 4] >> 4;
        et = if v == 4 {
            0x0800
        } else if v == 6 {
            0x86DD
        } else {
            0
        };
        p = off + 4;
    } else if lt == 127 || lt == 105 {
        let mut w = off;
        if lt == 127 {
            if n < 4 {
                return TRUNCATED;
            }
            w = off + (buf[off + 2] as usize | ((buf[off + 3] as usize) << 8));
        }
        match wlan(buf, w, end) {
            Ok((e, q)) => {
                et = e;
                p = q;
            }
            Err(label) => return Hit::L2(label),
        }
    } else {
        match rare_link(buf, off, end, lt) {
            Ok((e, q)) => {
                et = e;
                p = q;
            }
            Err(label) => return Hit::L2(label),
        }
    }

    let mut vlan: u16 = 0;
    let mut inner: u16 = 0;
    let mut bad = false;
    let mut outer = false;
    let mut osrc = [0u8; 17];
    let mut odst = [0u8; 17];
    let mut depth = 0usize;
    let mut tid = 0u32;
    let mut tkind = 0u8;
    let mut frag = false;
    let mut later = false;
    let (mut fat, mut fext) = (0usize, 0usize);
    let mut proto: u8;
    let mut fam: u8;
    let mut pend: usize;
    let mut beyond = 0usize;
    let mut l4: usize;
    let mut first: bool;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    loop {
        while et != 0x0800 && et != 0x86DD {
            if et == 0x8100 || et == 0x88A8 || et == 0x9100 || et == 0x9200 {
                if end < p + 4 {
                    return TRUNCATED;
                }
                let tag = (be16(buf, p) & 0x0FFF) as u16;
                if vlan == 0 {
                    vlan = tag;
                } else if inner == 0 {
                    inner = tag;
                }
                et = be16(buf, p + 2);
                p += 4;
            } else if et == 0x8864 {
                if end < p + 8 {
                    return TRUNCATED;
                }
                let ppp = be16(buf, p + 6);
                p += 8;
                if ppp == 0x0021 {
                    et = 0x0800;
                } else if ppp == 0x0057 {
                    et = 0x86DD;
                } else {
                    return Hit::L2(Label::S("PPP control"));
                }
                if parts.len() < TUNNEL_DEPTH {
                    parts.push(Part::S("pppoe"));
                }
            } else if et == 0x8847 || et == 0x8848 {
                loop {
                    if end < p + 4 {
                        return TRUNCATED;
                    }
                    let bottom = buf[p + 2] & 1;
                    p += 4;
                    if bottom != 0 {
                        break;
                    }
                }
                let v = if p < end { buf[p] >> 4 } else { 0 };
                if v == 4 {
                    et = 0x0800;
                } else if v == 6 {
                    et = 0x86DD;
                } else {
                    return Hit::L2(Label::S("MPLS"));
                }
                if parts.len() < TUNNEL_DEPTH {
                    parts.push(Part::S("mpls"));
                }
            } else if et == 0x88E7 {
                if end < p + 18 {
                    return TRUNCATED;
                }
                et = be16(buf, p + 16);
                p += 18;
                if parts.len() < TUNNEL_DEPTH {
                    parts.push(Part::S("pbb"));
                }
            } else {
                return Hit::L2(ethertype_label(et));
            }
        }

        let mf: bool;
        if et == 0x0800 {
            if end < p + 20 {
                return Hit::L2(Label::S("IPv4 truncated"));
            }
            let ihl = ((buf[p] & 15) as usize) << 2;
            if buf[p] >> 4 != 4 || ihl < 20 {
                return Hit::L2(Label::S("IPv4 malformed"));
            }
            proto = buf[p + 9];
            let tot = be16(buf, p + 2);
            if tot >= ihl && p + tot <= end {
                pend = p + tot;
            } else {
                pend = end;
                if tot >= ihl {
                    beyond = p + tot - end;
                }
                if tot != 0 && (tot < ihl || !snap) {
                    bad = true;
                }
            }
            mf = buf[p + 6] & 0x20 != 0;
            first = ((((buf[p + 6] & 0x1F) as usize) << 8) | buf[p + 7] as usize) == 0;
            if (mf || !first) && !frag {
                frag = true;
                fat = p;
                later = !first;
            }
            l4 = p + ihl;
            src = [0u8; 16];
            dst = [0u8; 16];
            src[..4].copy_from_slice(&buf[p + 12..p + 16]);
            let to = if ihl > 20 { route_end(buf, p + 20, l4.min(end)).unwrap_or(p + 16) } else { p + 16 };
            dst[..4].copy_from_slice(&buf[to..to + 4]);
            fam = 4;
            if proto == 51 && first && end >= l4 + 12 {
                let next = buf[l4];
                l4 += (buf[l4 + 1] as usize + 2) << 2;
                proto = next;
            }
        } else {
            if end < p + 40 {
                return Hit::L2(Label::S("IPv6 truncated"));
            }
            if buf[p] >> 4 != 6 {
                return Hit::L2(Label::S("IPv6 malformed"));
            }
            proto = buf[p + 6];
            let plen = be16(buf, p + 4);
            if plen != 0 && p + 40 + plen <= end {
                pend = p + 40 + plen;
            } else {
                pend = end;
                if plen != 0 {
                    beyond = p + 40 + plen - end;
                }
                if plen != 0 && !snap {
                    bad = true;
                }
            }
            src.copy_from_slice(&buf[p + 8..p + 24]);
            dst.copy_from_slice(&buf[p + 24..p + 40]);
            l4 = p + 40;
            first = true;
            let mut more = false;
            for _ in 0..12 {
                if proto == 0 || proto == 43 || proto == 60 || proto == 135 || proto == 139 || proto == 140 {
                    if end < l4 + 8 {
                        break;
                    }
                    let next = buf[l4];
                    l4 += (buf[l4 + 1] as usize + 1) << 3;
                    proto = next;
                } else if proto == 44 {
                    if end < l4 + 8 {
                        break;
                    }
                    let fo = be16(buf, l4 + 2);
                    if fo >> 3 != 0 {
                        first = false;
                    }
                    if fo & 1 != 0 {
                        more = true;
                    }
                    if (fo >> 3 != 0 || fo & 1 != 0) && !frag {
                        frag = true;
                        fat = p;
                        fext = l4;
                        later = fo >> 3 != 0;
                    }
                    proto = buf[l4];
                    l4 += 8;
                } else if proto == 51 {
                    if end < l4 + 8 {
                        break;
                    }
                    let next = buf[l4];
                    l4 += (buf[l4 + 1] as usize + 2) << 2;
                    proto = next;
                } else {
                    break;
                }
            }
            mf = more;
            fam = 6;
        }
        if l4 > pend {
            pend = end;
        }

        if proto == 6 || !first {
            break;
        }
        let got: Inner;
        if proto == 17 {
            if end < l4 + 8 {
                break;
            }
            let ul = be16(buf, l4 + 4);
            if ul != 0 && (ul < 8 || (l4 + ul > pend && !snap && !mf)) {
                bad = true;
            }
            let mut k = udp_tun_kind(be16(buf, l4 + 2));
            let mut to = true;
            if k == 0 {
                k = udp_tun_kind(be16(buf, l4));
                to = false;
                if k == 0 {
                    break;
                }
            }
            if depth >= TUNNEL_DEPTH {
                break;
            }
            got = udp_tunnel(k, to, buf, l4 + 8, end);
        } else if proto == 4 || proto == 41 || proto == 47 || proto == 97 || proto == 137 {
            if depth >= TUNNEL_DEPTH {
                break;
            }
            got = ip_tunnel(proto, fam, buf, l4, end);
        } else {
            break;
        }
        let Some((et2, p2, part)) = got else { break };
        if mf {
            snap = true;
        }
        if et2 == 0x0800 {
            if end < p2 + 20 || buf[p2] >> 4 != 4 || buf[p2] & 15 < 5 {
                break;
            }
            let tot = be16(buf, p2 + 2);
            if tot != 0 && !snap && (tot < 20 || tot > end - p2) {
                break;
            }
        } else if et2 == 0x86DD {
            if end < p2 + 40 || buf[p2] >> 4 != 6 {
                break;
            }
            if !snap && be16(buf, p2 + 4) > end - p2 - 40 {
                break;
            }
        }
        if !outer {
            outer = true;
            osrc[0] = fam;
            osrc[1..].copy_from_slice(&src);
            odst[0] = fam;
            odst[1..].copy_from_slice(&dst);
        }
        if let Some(part) = part {
            if let Part::N(kind, id) = part {
                if kind == "vxlan" || kind == "geneve" || kind == "gre" {
                    tid = id.saturating_add(1);
                    tkind = match kind {
                        "vxlan" => 1,
                        "geneve" => 2,
                        _ => 3,
                    };
                }
            }
            parts.push(part);
        }
        et = et2;
        p = p2;
        depth += 1;
    }

    let (mut sport, mut dport) = ([0u8; 2], [0u8; 2]);
    let ports = first && port_protocol(proto) && end >= l4 + 4;
    if ports {
        sport.copy_from_slice(&buf[l4..l4 + 2]);
        dport.copy_from_slice(&buf[l4 + 2..l4 + 4]);
    }
    let tcp = proto == 6 && first && end >= l4 + 14;
    Hit::Ip(Ip {
        proto,
        fam,
        src,
        dst,
        sport,
        dport,
        l4,
        pend,
        beyond,
        tcp,
        ports,
        vlan,
        inner,
        bad,
        outer,
        osrc,
        odst,
        tid,
        tkind,
        frag,
        later,
        fat,
        fext,
    })
}

/// Decoded DNS name, its labels joined by '.', into `out` -> position after the name.
fn dns_name(buf: &[u8], mut pos: usize, base: usize, end: usize, out: &mut Vec<u8>) -> Option<usize> {
    out.clear();
    let mut labels = 0;
    let mut nxt: Option<usize> = None;
    let (mut jumps, mut total) = (0, 0usize);
    loop {
        if pos >= end {
            return None;
        }
        let ln = buf[pos] as usize;
        if ln == 0 {
            pos += 1;
            break;
        }
        if ln & 0xC0 == 0xC0 {
            if pos + 1 >= end {
                return None;
            }
            if nxt.is_none() {
                nxt = Some(pos + 2);
            }
            pos = base + (((ln & 0x3F) << 8) | buf[pos + 1] as usize);
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        if ln & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if pos + ln > end {
            return None;
        }
        total += ln + 1;
        if total > 255 {
            return None;
        }
        if labels > 0 {
            out.push(b'.');
        }
        out.extend_from_slice(&buf[pos..pos + ln]);
        labels += 1;
        pos += ln;
    }
    Some(nxt.unwrap_or(pos))
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    if data.len() < needle.len() {
        return None;
    }
    (0..=data.len() - needle.len()).find(|&i| &data[i..i + needle.len()] == needle)
}

fn has(data: &[u8], needle: &[u8]) -> bool {
    find(data, needle).is_some()
}

fn span(seconds: f64) -> String {
    if seconds < 0.001 {
        return "under 1 ms".to_string();
    }
    if seconds < 1.0 {
        return format!("{} ms", (seconds * 1000.0) as u64);
    }
    for (unit, size, below) in
        [("s", 1.0, 120.0), ("min", 60.0, 7200.0), ("h", 3600.0, 172800.0), ("days", 86400.0, 63072000.0)]
    {
        if seconds < below {
            return format!("{} {}", (seconds / size) as u64, unit);
        }
    }
    format!("{} years", (seconds / 31536000.0) as u64)
}

fn password_field(body: &[u8]) -> bool {
    body.split(|&c| c == b'&').any(|field| {
        let key = field.split(|&c| c == b'=').next().unwrap_or(field).to_ascii_lowercase();
        has(&key, b"pass") || has(&key, b"pwd")
    })
}

fn starts_lower(line: &[u8], start: &[u8]) -> bool {
    line.len() >= start.len() && line[..start.len()].eq_ignore_ascii_case(start)
}

fn form_type(line: &[u8]) -> bool {
    let stop = line.iter().position(|&c| c == b'\n').unwrap_or(line.len());
    has(&line[..stop].to_ascii_lowercase(), b"x-www-form-urlencoded")
}

fn request_login(data: &[u8], head: Option<usize>) -> u8 {
    let lines = &data[..head.unwrap_or(data.len())];
    let mut form = None;
    let mut from = 0;
    while let Some(i) = detect::byte_at(lines, b'\n', from) {
        from = i + 1;
        let line = &lines[from..];
        if starts_lower(line, b"authorization: basic ") || starts_lower(line, b"proxy-authorization: basic ") {
            return HAS_LOGIN;
        }
        if form.is_none() && starts_lower(line, b"content-type:") {
            form = Some(form_type(line));
        }
    }
    let Some(i) = head else { return NO_LOGIN };
    if form != Some(true) {
        return NO_LOGIN;
    }
    let body = &data[i..data.len().min(i + LOGIN_HEAD)];
    let body = &body[body.iter().take_while(|&&c| c == b'\r' || c == b'\n').count()..];
    if body.is_empty() {
        FORM_AWAITED
    } else if password_field(body) {
        HAS_LOGIN
    } else {
        NO_LOGIN
    }
}

fn http_start(p: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] =
        [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];
    METHODS.iter().any(|m| p.starts_with(m))
}

/// An alert or change-cipher-spec record as it is sent in the clear.
fn prelude(kind: u8, length: usize) -> bool {
    (kind == 21 && length == 2) || (kind == 20 && length == 1)
}

/// 1 or 2 where a TLS record with a ClientHello or a ServerHello starts, else 0.
fn hello_at(p: &[u8]) -> u8 {
    if p.len() < 6 || p[0] != 0x16 || p[1] != 3 {
        return 0;
    }
    let kind = p[5];
    if (1..=16640).contains(&be16(p, 3)) && (kind == 1 || kind == 2) {
        kind
    } else {
        0
    }
}

fn tls_opening(p: &[u8]) -> u8 {
    let n = p.len();
    if n > 1 && p[1] != 3 {
        return NEITHER;
    }
    if n < 6 {
        return UNDECIDED;
    }
    let length = be16(p, 3);
    let hello =
        if p[0] != 0x16 { prelude(p[0], length) } else { 0 < length && length <= 16640 && (p[5] == 1 || p[5] == 2) };
    if hello {
        TLS_HELLO
    } else {
        NEITHER
    }
}

/// A request line by its shape: method, target, HTTP/1.x.
fn http_opening(p: &[u8]) -> u8 {
    if http_start(p) {
        return HTTP_HEAD;
    }
    let end = p.len();
    let q = p.iter().take(METHOD_LEN + 1).take_while(|&&c| c.is_ascii_uppercase() || c == b'_').count();
    if q > METHOD_LEN {
        return NEITHER;
    }
    if q == end {
        return UNDECIDED;
    }
    if q == 0 || p[q] != b' ' {
        return NEITHER;
    }
    let Some(at) = p[q..end.min(HTTP_CAP)].iter().position(|&c| c == b'\n') else {
        return if end < HTTP_CAP { UNDECIDED } else { NEITHER };
    };
    let mut e = q + at;
    if p[e - 1] == b'\r' {
        e -= 1;
    }
    if e - q >= 11 && (&p[e - 9..e] == b" HTTP/1.0" || &p[e - 9..e] == b" HTTP/1.1") {
        HTTP_HEAD
    } else {
        NEITHER
    }
}

/// What the first bytes of a direction begin: TLS_HELLO, HTTP_HEAD, NEITHER, or UNDECIDED while too few.
fn opening(p: &[u8]) -> u8 {
    match p[0] {
        0x14..=0x16 => tls_opening(p),
        b'A'..=b'Z' => http_opening(p),
        _ => NEITHER,
    }
}

/// Where the request line and headers end, None while the blank line has not come; lines end in LF or CR LF.
fn head_end(data: &[u8]) -> Option<usize> {
    let mut from = 0;
    loop {
        let i = detect::byte_at(data, b'\n', from)?;
        from = i + 1;
        if data[from..].starts_with(b"\n") || data[from..].starts_with(b"\r\n") {
            return Some(if i > 0 && data[i - 1] == b'\r' { i - 1 } else { i });
        }
    }
}

/// One flow.  What every packet touches comes first, so it sits in one cache line.
#[repr(C)]
struct Rec {
    pk: [u64; 2],
    by: [u64; 2],
    t0: f64,
    t1: f64,
    fl: [u8; 2],
    w: [u8; 2],
    syn: u8,
    first: u8,
    app: u8,
    proto: u8,
    mark: u8,
    log: u8,
    l2: bool,
    qn: u8,
    plo: u16,
    phi: u16,
    tlsv: u16,
    vlan: u16,
    ip: [u32; 2],
    name: u32,
    ja3: u32,
    ja3s: u32,
    ja4: u32,
    ja4s: u32,
    ja4h: u32,
    ja4x: u32,
    ja4t: u32,
    ja4ts: u32,
    label: u32,
    tun: u32,
    ta: u32,
    tb: u32,
    tid: u32,
    ack: [u64; 2],
    isn: [u32; 2],
    later: u8,
    asks: u8,
    fact: u8,
    web: u8,
    asked: u32,
    nxt: [u32; 2],
    gap: [u32; 2],
    gap_end: [u32; 2],
    track: u8,
    end: u8,
    retr: u64,
    base: [u32; 2],
    acked: [u32; 2],
}

impl Rec {
    /// Count a segment that repeats bytes of its direction, and a gap until it is filled from its start.
    #[inline]
    fn sequence(&mut self, d: usize, seq: u32, n: u32) {
        let end = seq.wrapping_add(n);
        let state = self.track;
        if state & (DATA_SEEN << d) == 0 {
            self.track = state | ((DATA_SEEN | NEXT_KNOWN) << d);
            if state & (NEXT_KNOWN << d) == 0 {
                self.nxt[d] = end;
                self.base[d] = seq;
                return;
            }
        }
        let nxt = self.nxt[d];
        let ahead = seq.wrapping_sub(nxt);
        if ahead == 0 {
            self.nxt[d] = end;
            return;
        }
        if ahead < SEQ_HALF {
            self.gap[d] = nxt;
            self.gap_end[d] = seq;
            self.track |= GAP_OPEN << d;
            self.retr += 1;
            self.nxt[d] = end;
            return;
        }
        if seq.wrapping_sub(self.base[d]) >= SEQ_HALF {
            self.base[d] = seq;
        }
        let mut new = false;
        if self.track & (GAP_OPEN << d) != 0 {
            let (gap, gap_end) = (self.gap[d], self.gap_end[d]);
            if seq != gap {
                new = seq.wrapping_sub(gap) < gap_end.wrapping_sub(gap);
            } else if end.wrapping_sub(gap_end) < SEQ_HALF {
                new = true;
                self.track &= !(GAP_OPEN << d);
                self.retr -= 1;
            } else {
                new = true;
                self.gap[d] = end;
            }
        }
        if !new && (n > 1 || ahead != u32::MAX) {
            self.retr += 1;
        }
        let past = end.wrapping_sub(nxt);
        if past != 0 && past < SEQ_HALF {
            self.nxt[d] = end;
        }
    }

    /// A stream that was taken to begin before the capture has its SYN after all.
    fn syn_seen(&mut self) {
        for w in self.w.iter_mut() {
            if (LOOKING..DNS_NEXT).contains(w) {
                *w = 2;
            }
        }
    }

    /// The head of an HTTP answer: a login refused, and what its body has to be.
    fn answer(&mut self, d: usize, data: &[u8]) {
        self.web &= !(BODY | HEAD_OPEN);
        let status = &data[9..12];
        if !(&b"200"[..]..=&b"599"[..]).contains(&status) {
            return;
        }
        let head = &data[..data.len().min(HTTP_CAP)];
        let end = head_end(head);
        let low = head[..end.unwrap_or(head.len())].to_ascii_lowercase();
        if (status == b"401" || status == b"407") && self.web & TRIED != 0 && !detect::login_goes_on(&low) {
            self.fact |= detect::DENIED;
        }
        self.web &= !TRIED;
        let Some(i) = end else { return };
        if status == b"204" || status == b"304" {
            return;
        }
        let blank = i + if data[i] == b'\r' { 2 } else { 1 };
        let start = blank + if data[blank] == b'\r' { 2 } else { 1 };
        let (kind, encoded, chunked) = detect::body_kind(&low);
        self.body(d, &data[start..], kind, encoded, chunked);
    }

    /// The start of an HTTP body, awaited in the next payload while nothing of it is here.
    fn body(&mut self, d: usize, mut data: &[u8], kind: u8, encoded: bool, mut chunked: bool) {
        self.web &= !BODY;
        if chunked && !data.is_empty() {
            data = detect::after_chunk_size(data);
            chunked = false;
        }
        if data.is_empty() {
            self.web |= kind << KIND_SHIFT
                | if chunked { CHUNKED } else { 0 }
                | if encoded { ENCODED } else { 0 }
                | if d == 1 { BODY_FROM_1 } else { 0 };
        } else {
            self.fact |= detect::body_facts(data, kind, encoded);
        }
    }

    /// How a TCP stream listed from direction `x` ended, as written to ending.u8.
    fn ending(&self, x: usize, y: usize) -> u8 {
        if self.proto != 6 || self.fl[0] | self.fl[1] == 0 {
            return NOT_TCP;
        }
        let asked = (self.syn >> x) & 1 != 0 && self.fl[x] & 0x10 == 0;
        if self.end == 0 {
            return if asked && self.pk[y] == 0 { UNANSWERED } else { OPEN };
        }
        if self.end == CLOSED {
            return CLOSED;
        }
        if (self.end - CLIENT_RESET) as usize == x {
            return CLIENT_RESET;
        }
        if asked && (self.syn >> (2 + y)) & 1 == 0 {
            REFUSED
        } else {
            SERVER_RESET
        }
    }
}

struct Stream {
    next: u32,
    data: Vec<u8>,
    kind: u8,
    held: Vec<(u32, Vec<u8>)>,
}

struct Ahead {
    seq: u32,
    data: Vec<u8>,
    sp: usize,
    dp: usize,
}

impl Stream {
    /// Append the kept segments that now follow on, drop those that lie behind.
    fn join_held(&mut self) {
        let mut moved = true;
        while moved && !self.held.is_empty() {
            moved = false;
            for i in 0..self.held.len() {
                let diff = self.held[i].0.wrapping_sub(self.next);
                if diff == 0 || diff >= 0x8000_0000 {
                    let (seq, seg) = self.held.remove(i);
                    if diff == 0 {
                        self.data.extend_from_slice(&seg);
                        self.next = seq.wrapping_add(seg.len() as u32);
                    }
                    moved = true;
                    break;
                }
            }
        }
    }
}

#[derive(Default)]
struct Ssh {
    hist: [Vec<(u32, u32)>; 2],
    n: [u64; 2],
    ack: [u64; 2],
    frozen: bool,
    kex: [Kex; 2],
    after_banner: [u32; 2],
}

/// MD5 of the name lists of a key exchange message, as a client's and as a server's.
type Kex = Option<Box<([u8; 16], [u8; 16])>>;

/// A fragment that came before the first one of its datagram.
struct Waiting {
    frame: usize,
    wlen: u64,
    ts: f64,
    ip: Ip,
    parts: Vec<Part>,
}

/// SSH bytes of one direction so far, from the banner on or from after it; true when the key
/// exchange was read or cannot be.
/// HASSH is the MD5 of four of its name lists; which four depends on who sent it, known at the end.
fn kexinit(s: &mut Ssh, d: usize, data: &[u8], banner: bool) -> bool {
    let n = data.len();
    let mut p = 0;
    if banner {
        let Some(at) = data.iter().position(|&c| c == b'\n') else { return n > 512 };
        p = at + 1;
    }
    for _ in 0..4 {
        if n - p < 6 {
            return false;
        }
        let ln = u32::from_be_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
        if !(2..=35000).contains(&ln) {
            return true;
        }
        if n - p < 4 + ln {
            return false;
        }
        let kind = data[p + 5];
        let stop = (p + 4 + ln).saturating_sub(data[p + 4] as usize);
        if kind == 20 {
            let mut q = p + 22;
            let mut lists: [&[u8]; 8] = [&[]; 8];
            for list in lists.iter_mut() {
                if q + 4 > stop {
                    return true;
                }
                let k = u32::from_be_bytes([data[q], data[q + 1], data[q + 2], data[q + 3]]) as usize;
                q += 4;
                if q + k > stop {
                    return true;
                }
                *list = &data[q..q + k];
                q += k;
            }
            let join = |which: [usize; 4]| {
                let mut text = Vec::new();
                for (i, w) in which.iter().enumerate() {
                    if i > 0 {
                        text.push(b';');
                    }
                    text.extend_from_slice(lists[*w]);
                }
                hash::md5(&text)
            };
            s.kex[d] = Some(Box::new((join([0, 2, 4, 6]), join([0, 3, 5, 7]))));
            return true;
        }
        if kind != 2 && kind != 3 && kind != 4 {
            return true;
        }
        p += 4 + ln;
    }
    true
}

struct Scanner {
    max_flows: usize,
    flows: FxMap<Key, u32>,
    l2: HashMap<Label, u32>,
    recs: Vec<Rec>,
    labels: Vec<String>,
    ips: FxMap<[u8; 17], u32>,
    ip_list: Vec<[u8; 17]>,
    strings: FxMap<String, u32>,
    string_list: Vec<String>,
    memo_ch: FxMap<Vec<u8>, (u32, u32)>,
    memo_sh: FxMap<Vec<u8>, (u32, u32)>,
    memo_x: FxMap<Vec<u8>, (u32, bool)>,
    certs: FxMap<Vec<u8>, detect::Certificate>,
    tickets: FxMap<u64, (u32, Vec<u8>)>,
    memo_t: FxMap<[u8; 43], u32>,
    memo_h: Vec<(Vec<u8>, String)>,
    scratch: Vec<u8>,
    parts: Vec<Part>,
    last_parts: Vec<Part>,
    last_tun: u32,
    last_ends: ([u8; 17], [u8; 17]),
    last_end_ids: (u32, u32),
    last_t: [u8; 43],
    last_t_id: u32,
    hs: Vec<u8>,
    qname: Vec<u8>,
    owner: Vec<u8>,
    text: String,
    damaged: u64,
    skipped: u64,
    path: String,
    aux: Option<File>,
    pkt_off: BufWriter<File>,
    pkt_flow: Vec<u32>,
    timeline: FxMap<i64, [u64; 2]>,
    tl_scale: f64,
    tl_key: i64,
    tl_cur: [u64; 2],
    tl_valid: bool,
    streams: FxMap<u64, Stream>,
    ahead: FxMap<u64, Vec<Ahead>>,
    ssh: FxMap<u32, Ssh>,
    quics: FxMap<u32, Box<quic::Hello>>,
    frags: FxMap<Fk, (u32, u8, f64)>,
    wait: FxMap<Fk, (u64, Vec<Waiting>)>,
    wait_order: VecDeque<(Fk, u64)>,
    wait_serial: u64,
    waiting: usize,
    halves: FxMap<[u8; 43], (u32, Key)>,
    pairs: FxMap<u32, [Key; 2]>,
    told: FxMap<[u8; 20], (u32, f64)>,
    undescribed: u64,
    appended: u64,
    names: FxMap<[u8; 17], Vec<(String, u64)>>,
    names_full: bool,
    name_bytes: usize,
    ask_bytes: usize,
    queries: FxMap<String, u64>,
    nx: FxMap<String, u64>,
    ask_ids: FxMap<String, u32>,
    ask_names: Vec<String>,
    asked: FxSet<(u32, u32)>,
    asks: Vec<(u32, u32)>,
    asks_cut: u64,
    overflow_packets: u64,
    warnings: Vec<String>,
    truncated: bool,
    linktypes: Vec<u32>,
    sections: Vec<(u64, bool)>,
    ifaces: Vec<(usize, u32, f64, f64)>,
    interfaces: Vec<String>,
    format: &'static str,
    snaplen: u32,
    app: Option<String>,
    os: Option<String>,
    hw: Option<String>,
    comment: Option<String>,
    drops: [u64; 2],
    pcap: Option<(bool, bool, usize)>,
    bytes: u64,
    first_ts: Option<f64>,
    last_ts: Option<f64>,
    prev_ts: f64,
    backwards: u64,
    back_step: f64,
    last_key: Key,
    last_fid: u32,
    last_valid: bool,
    size: u64,
}

impl Scanner {
    fn new(max_flows: usize, pkt_off: File, size: u64, path: &str) -> Scanner {
        let mut strings: FxMap<String, u32> = FxMap::default();
        strings.insert(String::new(), 0);
        Scanner {
            max_flows,
            flows: FxMap::default(),
            l2: HashMap::new(),
            recs: Vec::new(),
            labels: Vec::new(),
            ips: FxMap::default(),
            ip_list: vec![[0u8; 17]],
            strings,
            string_list: vec![String::new()],
            memo_ch: FxMap::default(),
            memo_sh: FxMap::default(),
            memo_x: FxMap::default(),
            certs: FxMap::default(),
            tickets: FxMap::default(),
            memo_t: FxMap::default(),
            memo_h: Vec::new(),
            scratch: Vec::new(),
            parts: Vec::new(),
            last_parts: Vec::new(),
            last_tun: 0,
            last_ends: ([0u8; 17], [0u8; 17]),
            last_end_ids: (0, 0),
            last_t: [0xFF; 43],
            last_t_id: 0,
            hs: Vec::new(),
            qname: Vec::new(),
            owner: Vec::new(),
            text: String::new(),
            damaged: 0,
            skipped: 0,
            path: path.to_string(),
            aux: None,
            pkt_off: BufWriter::with_capacity(1 << 20, pkt_off),
            pkt_flow: Vec::new(),
            timeline: FxMap::default(),
            tl_scale: 1000.0,
            tl_key: 0,
            tl_cur: [0, 0],
            tl_valid: false,
            streams: FxMap::default(),
            ahead: FxMap::default(),
            ssh: FxMap::default(),
            quics: FxMap::default(),
            frags: FxMap::default(),
            wait: FxMap::default(),
            wait_order: VecDeque::new(),
            wait_serial: 0,
            waiting: 0,
            halves: FxMap::default(),
            pairs: FxMap::default(),
            told: FxMap::default(),
            undescribed: 0,
            appended: 0,
            names: FxMap::default(),
            names_full: false,
            name_bytes: 0,
            ask_bytes: 0,
            queries: FxMap::default(),
            nx: FxMap::default(),
            ask_ids: FxMap::default(),
            ask_names: Vec::new(),
            asked: FxSet::default(),
            asks: Vec::new(),
            asks_cut: 0,
            overflow_packets: 0,
            warnings: Vec::new(),
            truncated: false,
            linktypes: Vec::new(),
            sections: Vec::new(),
            ifaces: Vec::new(),
            interfaces: Vec::new(),
            format: "",
            snaplen: 0,
            app: None,
            os: None,
            hw: None,
            comment: None,
            drops: [0; 2],
            pcap: None,
            bytes: 0,
            first_ts: None,
            last_ts: None,
            prev_ts: f64::NEG_INFINITY,
            backwards: 0,
            back_step: 0.0,
            last_key: [0u8; 46],
            last_fid: 0,
            last_valid: false,
            size,
        }
    }

    fn sid(&mut self, s: &str) -> u32 {
        if let Some(i) = self.strings.get(s) {
            return *i;
        }
        let i = self.string_list.len() as u32;
        self.strings.insert(s.to_string(), i);
        self.string_list.push(s.to_string());
        i
    }

    fn ipid(&mut self, key: [u8; 17]) -> u32 {
        if let Some(i) = self.ips.get(&key) {
            return *i;
        }
        let i = self.ip_list.len() as u32;
        self.ips.insert(key, i);
        self.ip_list.push(key);
        i
    }

    fn new_rec(&mut self, ts: f64, d: u8) -> u32 {
        let fid = self.recs.len() as u32;
        self.recs.push(Rec {
            pk: [0; 2],
            by: [0; 2],
            t0: ts,
            t1: ts,
            fl: [0; 2],
            w: [0; 2],
            syn: 0,
            first: d,
            app: 0,
            proto: 0,
            mark: 0,
            log: 0,
            l2: false,
            qn: 0,
            plo: 0,
            phi: 0,
            tlsv: 0,
            vlan: 0,
            ip: [0; 2],
            name: 0,
            ja3: 0,
            ja3s: 0,
            ja4: 0,
            ja4s: 0,
            ja4h: 0,
            ja4x: 0,
            ja4t: 0,
            ja4ts: 0,
            label: 0,
            tun: 0,
            ta: 0,
            tb: 0,
            tid: 0,
            ack: [0; 2],
            isn: [0; 2],
            later: 0,
            asks: 0,
            fact: 0,
            web: 0,
            asked: 0,
            nxt: [0; 2],
            gap: [0; 2],
            gap_end: [0; 2],
            track: 0,
            end: 0,
            retr: 0,
            base: [0; 2],
            acked: [0; 2],
        });
        fid
    }

    /// What a new flow's first packet was wrapped in.
    fn tag(&mut self, fid: u32, h: &Ip, parts: &[Part]) {
        if h.vlan == 0 && parts.is_empty() && !h.outer {
            return;
        }
        let tun = if parts.is_empty() {
            0
        } else if self.last_parts.as_slice() == parts {
            self.last_tun
        } else {
            let id = self.sid(&tun_text(parts));
            self.last_parts.clear();
            self.last_parts.extend_from_slice(parts);
            self.last_tun = id;
            id
        };
        let (ta, tb) = if !h.outer {
            (0, 0)
        } else if self.last_ends == (h.osrc, h.odst) {
            self.last_end_ids
        } else {
            let ids = (self.ipid(h.osrc), self.ipid(h.odst));
            self.last_ends = (h.osrc, h.odst);
            self.last_end_ids = ids;
            ids
        };
        let r = &mut self.recs[fid as usize];
        r.vlan = h.vlan;
        r.tun = tun;
        r.ta = ta;
        r.tb = tb;
        r.tid = h.tid;
    }

    /// -> (key, the packet goes from the higher to the lower)
    fn key(h: &Ip) -> (Key, usize) {
        let mut key = [0u8; 46];
        key[0] = h.proto;
        key[1] = h.fam;
        let d = if (h.src, h.sport) <= (h.dst, h.dport) {
            key[2..18].copy_from_slice(&h.src);
            key[18..20].copy_from_slice(&h.sport);
            key[20..36].copy_from_slice(&h.dst);
            key[36..38].copy_from_slice(&h.dport);
            0
        } else {
            key[2..18].copy_from_slice(&h.dst);
            key[18..20].copy_from_slice(&h.dport);
            key[20..36].copy_from_slice(&h.src);
            key[36..38].copy_from_slice(&h.sport);
            1
        };
        key[38..42].copy_from_slice(&h.tid.to_be_bytes());
        key[42..44].copy_from_slice(&h.vlan.to_be_bytes());
        key[44..].copy_from_slice(&h.inner.to_be_bytes());
        (key, d)
    }

    /// A flow for the addresses and ports of `h`, which is known not to have one.
    fn open(&mut self, key: Key, h: &Ip, parts: &[Part], ts: f64, d: usize) -> u32 {
        let mut a = [0u8; 17];
        a[0] = h.fam;
        a[1..].copy_from_slice(&h.src);
        let ia = self.ipid(a);
        a[1..].copy_from_slice(&h.dst);
        let ic = self.ipid(a);
        let fid = self.new_rec(ts, d as u8);
        let r = &mut self.recs[fid as usize];
        r.ip = if d == 1 { [ic, ia] } else { [ia, ic] };
        r.proto = h.proto;
        r.plo = ((key[18] as u16) << 8) | key[19] as u16;
        r.phi = ((key[36] as u16) << 8) | key[37] as u16;
        self.tag(fid, h, parts);
        self.flows.insert(key, fid);
        fid
    }

    /// What the two directions of a stream share: TCP proves the rest, other traffic has the same tunnel id.
    fn half(key: &Key, h: &Ip) -> [u8; 43] {
        let mut half = [0u8; 43];
        half[..BARE].copy_from_slice(&key[..BARE]);
        half[BARE] = h.tkind;
        if h.proto != 6 {
            half[BARE + 1..].copy_from_slice(&key[BARE..BARE + 4]);
        }
        half
    }

    fn scoped(key: &Key) -> bool {
        key[BARE..] != [0u8; 8]
    }

    /// A new stream under a tunnel id or a VLAN: its other direction may come under another one.
    fn lone(&mut self, key: &Key, h: &Ip, fid: u32) {
        if self.halves.len() >= HALF_MAX {
            self.halves.clear();
        }
        self.halves.insert(Scanner::half(key, h), (fid, *key));
    }

    /// The live one-way stream lacks direction `d`; a TCP segment of it and the stream acknowledge each other.
    fn answers(&self, fid: u32, d: usize, ts: f64, buf: &[u8], l4: usize, tcp: bool) -> bool {
        let r = &self.recs[fid as usize];
        if r.pk[d] != 0 || ts - r.t1 > IDLE {
            return false;
        }
        if !tcp {
            return true;
        }
        let e = 1 - d;
        if buf[l4 + 13] & 0x10 != 0 && r.track & (NEXT_KNOWN << e) != 0 {
            return r.nxt[e].wrapping_sub(be32(buf, l4 + 8)) <= r.nxt[e].wrapping_sub(r.base[e]);
        }
        if r.track & (ACK_KNOWN << e) != 0 {
            return be32(buf, l4 + 4).wrapping_sub(r.acked[e]).wrapping_add(SEQ_NEAR) <= 2 * SEQ_NEAR;
        }
        false
    }

    /// The live stream under another VLAN, for TCP also another tunnel id, that this packet answers.
    fn other_half(&mut self, key: Key, h: &Ip, d: usize, ts: f64, buf: &[u8]) -> Option<u32> {
        let half = Scanner::half(&key, h);
        let (fid, own) = match self.halves.get(&half) {
            Some(&(fid, own)) if self.answers(fid, d, ts, buf, h.l4, h.tcp) => {
                self.halves.remove(&half);
                (fid, own)
            }
            _ if h.tkind == 0 && Scanner::scoped(&key) => {
                let mut bare = key;
                bare[BARE..].fill(0);
                let fid = *self.flows.get(&bare)?;
                if !self.answers(fid, d, ts, buf, h.l4, h.tcp) {
                    return None;
                }
                (fid, bare)
            }
            _ => return None,
        };
        self.flows.insert(key, fid);
        self.pairs.insert(fid, [key, own]);
        Some(fid)
    }

    /// A stream under a tunnel id or a VLAN got its other direction under the same one.
    fn met(&mut self, key: &Key, h: &Ip, fid: u32) {
        let half = Scanner::half(key, h);
        if self.halves.get(&half).map_or(false, |e| e.0 == fid) {
            self.halves.remove(&half);
        }
    }

    /// The stream that follows `was` is listed under every tunnel id and VLAN `was` had.
    fn renew(&mut self, key: &Key, h: &Ip, was: u32, fid: u32) {
        match self.pairs.remove(&was) {
            Some(both) => {
                self.flows.insert(both[0], fid);
                self.flows.insert(both[1], fid);
                self.pairs.insert(fid, both);
            }
            None if Scanner::scoped(key) => self.lone(key, h, fid),
            None => {}
        }
    }

    /// A SYN on a stream that has ended or carried data, when it is not the late start of what this side sent.
    fn reopened(r: &Rec, d: usize, buf: &[u8], l4: usize) -> bool {
        let ended = (r.fl[0] | r.fl[1]) & 0x05 != 0;
        if !ended && r.w[0] == 0 && r.w[1] == 0 {
            return false;
        }
        let seq = be32(buf, l4 + 4);
        if (r.syn >> d) & 1 != 0 {
            return ended || r.isn[d] != seq;
        }
        let lowest = if r.track & (NEXT_KNOWN << d) != 0 {
            r.base[d]
        } else if r.track & (ACK_KNOWN << (1 - d)) != 0 {
            r.acked[1 - d]
        } else {
            return true;
        };
        lowest.wrapping_sub(seq).wrapping_sub(1) >= SEQ_NEAR
    }

    /// The first fragment of this datagram is not coming: its other fragments are a flow without ports.
    fn give_up(&mut self, fk: &Fk) {
        let Some((_, w)) = self.wait.remove(fk) else { return };
        self.waiting -= w.len();
        for item in w {
            let h = &item.ip;
            let (key, mut d) = Scanner::key(h);
            let fid = match self.flows.get(&key) {
                Some(fid) => *fid,
                None if self.recs.len() >= self.max_flows => {
                    self.overflow_packets += 1;
                    d = 0;
                    self.l2_flow(Label::S("flow limit"), item.ts)
                }
                None => self.open(key, h, &item.parts, item.ts, d),
            };
            let r = &mut self.recs[fid as usize];
            r.pk[d] += 1;
            r.by[d] += item.wlen;
            if item.ts < r.t0 {
                r.t0 = item.ts;
            }
            if item.ts > r.t1 {
                r.t1 = item.ts;
            }
            r.mark |= if h.bad { FRAGMENTED | DAMAGED } else { FRAGMENTED };
            self.pkt_flow[item.frame] = fid;
        }
    }

    fn l2_flow(&mut self, label: Label, ts: f64) -> u32 {
        if let Some(fid) = self.l2.get(&label) {
            return *fid;
        }
        let fid = self.new_rec(ts, 0);
        let r = &mut self.recs[fid as usize];
        r.l2 = true;
        r.label = self.labels.len() as u32;
        self.labels.push(label.text());
        self.l2.insert(label, fid);
        fid
    }

    fn add_name(&mut self, ip: [u8; 17], name: String) {
        let room = self.name_bytes + name.len() <= MAX_NAME_BYTES;
        let named = self.names.len();
        match self.names.get_mut(&ip) {
            None if named < MAX_NAMED_IPS && room => {
                self.name_bytes += name.len();
                self.names.insert(ip, vec![(name, 1)]);
            }
            None => self.names_full = true,
            Some(d) => {
                if let Some(e) = d.iter_mut().find(|e| e.0 == name) {
                    e.1 += 1;
                } else if d.len() < 8 && room {
                    self.name_bytes += name.len();
                    d.push((name, 1));
                } else if d.len() < 8 {
                    self.names_full = true;
                }
            }
        }
    }

    fn tl_flush(&mut self) {
        if self.tl_valid {
            let e = self.timeline.get_mut(&self.tl_key).expect("timeline bucket");
            e[0] += self.tl_cur[0];
            e[1] += self.tl_cur[1];
            self.tl_cur = [0, 0];
        }
    }

    #[inline]
    fn tl_add(&mut self, ts: f64, wlen: u64) {
        let x = (ts * self.tl_scale).floor();
        let k = if x > TL_LIMIT as f64 {
            TL_LIMIT
        } else if x < -(TL_LIMIT as f64) {
            -TL_LIMIT
        } else {
            x as i64
        };
        if self.tl_valid && k == self.tl_key {
            self.tl_cur[0] += 1;
            self.tl_cur[1] += wlen;
            return;
        }
        self.tl_flush();
        self.tl_key = k;
        if let Entry::Vacant(slot) = self.timeline.entry(k) {
            slot.insert([0, 0]);
            if self.timeline.len() > TIMELINE_MAX {
                self.coarsen();
                self.tl_key = k.div_euclid(10);
            }
        }
        self.tl_cur = [1, wlen];
        self.tl_valid = true;
    }

    fn coarsen(&mut self) {
        let old = std::mem::take(&mut self.timeline);
        for (k, v) in old {
            let e = self.timeline.entry(k.div_euclid(10)).or_insert([0, 0]);
            e[0] += v[0];
            e[1] += v[1];
        }
        self.tl_scale /= 10.0;
    }

    fn packet(
        &mut self,
        buf: &[u8],
        frame: Range<usize>,
        wlen: u64,
        ts: f64,
        lt: u32,
        file_off: u64,
    ) -> io::Result<()> {
        let (off, end) = (frame.start, frame.end);
        self.tl_add(ts, wlen);
        self.bytes += wlen;
        if self.first_ts.map_or(true, |v| ts < v) {
            self.first_ts = Some(ts);
        }
        if self.last_ts.map_or(true, |v| ts > v) {
            self.last_ts = Some(ts);
        }
        if ts < self.prev_ts {
            self.backwards += 1;
            if self.prev_ts - ts > self.back_step {
                self.back_step = self.prev_ts - ts;
            }
        }
        self.prev_ts = ts;
        let snap = ((end - off) as u64) < wlen;
        let mut d = 0usize;
        let mut ip: Option<Ip> = None;
        let mut parts = std::mem::take(&mut self.parts);
        let hit = dissect(buf, off, end, lt, snap, &mut parts);
        let fid = match hit {
            Hit::L2(label) => self.l2_flow(label, ts),
            Hit::Ip(h) if h.later => {
                let fk = frag_key(buf, &h);
                match self.frags.get(&fk) {
                    Some(&(fid, dir, t)) if ts - t >= -FRAG_TIME && ts - t <= FRAG_TIME => {
                        d = dir as usize;
                        self.recs[fid as usize].mark |= if h.bad { FRAGMENTED | DAMAGED } else { FRAGMENTED };
                        fid
                    }
                    _ => {
                        if self.waiting >= FRAG_WAIT {
                            while let Some((fk, serial)) = self.wait_order.pop_front() {
                                if self.wait.get(&fk).map_or(false, |e| e.0 == serial) {
                                    self.give_up(&fk);
                                    break;
                                }
                            }
                        }
                        let item = Waiting { frame: self.pkt_flow.len(), wlen, ts, ip: h, parts: parts.clone() };
                        match self.wait.get_mut(&fk) {
                            Some(e) => e.1.push(item),
                            None => {
                                self.wait_serial += 1;
                                self.wait.insert(fk, (self.wait_serial, vec![item]));
                                if self.wait_order.len() > 2 * self.wait.len() + 1024 {
                                    let wait = &self.wait;
                                    self.wait_order
                                        .retain(|(fk, serial)| wait.get(fk).map_or(false, |e| e.0 == *serial));
                                }
                                self.wait_order.push_back((fk, self.wait_serial));
                            }
                        }
                        self.waiting += 1;
                        self.parts = parts;
                        self.pkt_off.write_all(&file_off.to_le_bytes())?;
                        self.pkt_flow.push(WAITING);
                        return Ok(());
                    }
                }
            }
            Hit::Ip(h) => {
                let (key, dir) = Scanner::key(&h);
                d = dir;
                let found = if self.last_valid && key == self.last_key {
                    Some(self.last_fid)
                } else {
                    self.flows.get(&key).copied()
                };
                let scoped = Scanner::scoped(&key);
                let found = match found {
                    None if (h.tcp || h.proto != 6) && (scoped || !self.halves.is_empty()) => {
                        self.other_half(key, &h, d, ts, buf)
                    }
                    found => found,
                };
                let mut known = true;
                let fid = match found {
                    Some(mut fid) => {
                        if scoped && self.recs[fid as usize].pk[d] == 0 {
                            self.met(&key, &h, fid);
                        }
                        let r = &self.recs[fid as usize];
                        let mut first = d as u8;
                        let again = if h.tcp {
                            buf[h.l4 + 13] & 0x12 == 0x02 && (ts - r.t1 > IDLE || Scanner::reopened(r, d, buf, h.l4))
                        } else if h.proto == 6 {
                            false
                        } else {
                            first = r.first;
                            ts - r.t1 > IDLE
                        };
                        if again && self.recs.len() < self.max_flows {
                            let (ip, proto, plo, phi) = (r.ip, r.proto, r.plo, r.phi);
                            let was = fid;
                            fid = self.new_rec(ts, first);
                            let n = &mut self.recs[fid as usize];
                            n.ip = ip;
                            n.proto = proto;
                            n.plo = plo;
                            n.phi = phi;
                            self.tag(fid, &h, &parts);
                            if first as usize != d {
                                let n = &mut self.recs[fid as usize];
                                std::mem::swap(&mut n.ta, &mut n.tb);
                            }
                            self.flows.insert(key, fid);
                            self.renew(&key, &h, was, fid);
                        }
                        if h.bad {
                            self.recs[fid as usize].mark |= DAMAGED;
                        }
                        fid
                    }
                    None if self.recs.len() >= self.max_flows => {
                        self.overflow_packets += 1;
                        d = 0;
                        known = false;
                        self.l2_flow(Label::S("flow limit"), ts)
                    }
                    None => {
                        let fid = self.open(key, &h, &parts, ts, d);
                        if scoped && (h.tcp || h.proto != 6) {
                            self.lone(&key, &h, fid);
                        }
                        if h.bad {
                            self.recs[fid as usize].mark |= DAMAGED;
                        }
                        fid
                    }
                };
                if h.frag {
                    self.recs[fid as usize].mark |= FRAGMENTED;
                    if self.frags.len() >= FRAG_MAX {
                        self.frags.clear();
                    }
                    let fk = frag_key(buf, &h);
                    self.frags.insert(fk, (fid, d as u8, ts));
                    if self.waiting != 0 {
                        if let Some((_, w)) = self.wait.remove(&fk) {
                            self.waiting -= w.len();
                            let r = &mut self.recs[fid as usize];
                            for item in w {
                                r.pk[d] += 1;
                                r.by[d] += item.wlen;
                                if item.ts < r.t0 {
                                    r.t0 = item.ts;
                                }
                                if item.ts > r.t1 {
                                    r.t1 = item.ts;
                                }
                                if item.ip.bad {
                                    r.mark |= DAMAGED;
                                }
                                self.pkt_flow[item.frame] = fid;
                            }
                        }
                    }
                }
                if known {
                    self.last_key = key;
                    self.last_fid = fid;
                    self.last_valid = true;
                    ip = Some(h);
                }
                fid
            }
        };
        self.parts = parts;
        let fi = fid as usize;
        {
            let r = &mut self.recs[fi];
            r.pk[d] += 1;
            r.by[d] += wlen;
            if ts < r.t0 {
                r.t0 = ts;
            }
            if ts > r.t1 {
                r.t1 = ts;
            }
        }
        self.pkt_off.write_all(&file_off.to_le_bytes())?;
        self.pkt_flow.push(fid);
        let Some(h) = ip else { return Ok(()) };
        let l4 = h.l4;
        if h.tcp {
            if !self.told.is_empty() && self.recs[fi].pk[0] + self.recs[fi].pk[1] == 1 {
                self.announced(fi, d, 6, (h.sport, h.dport), &[]);
            }
            let flags = buf[l4 + 13];
            self.recs[fi].fl[d] |= flags;
            if flags & 0x10 != 0 && self.recs[fi].track & (NEXT_KNOWN << (1 - d)) == 0 {
                let r = &mut self.recs[fi];
                r.acked[d] = be32(buf, l4 + 8);
                r.track |= ACK_KNOWN << d;
            }
            if flags & 0x05 != 0 && self.recs[fi].end == 0 {
                let r = &mut self.recs[fi];
                if flags & 0x04 != 0 {
                    r.end = CLIENT_RESET + d as u8;
                } else if r.fl[1 - d] & 0x01 != 0 {
                    r.end = CLOSED;
                }
            }
            if flags & 0x02 != 0 {
                let isn = be32(buf, l4 + 4);
                let r = &mut self.recs[fi];
                if r.track & (DATA_SEEN << d) == 0 {
                    r.track |= NEXT_KNOWN << d;
                    r.nxt[d] = isn.wrapping_add(1);
                    r.base[d] = r.nxt[d];
                }
                if r.syn & (5 << d) == 0 {
                    self.late_start(fi, d, isn);
                }
                let r = &mut self.recs[fi];
                if flags & 0x10 == 0 {
                    if r.syn & 3 == 0 {
                        r.syn_seen();
                    }
                    r.syn |= 1 << d;
                    r.isn[d] = isn;
                    if self.recs[fi].ja4t == 0 && end >= l4 + 20 {
                        self.recs[fi].ja4t = self.ja4t(buf, l4, end);
                    }
                } else {
                    if (r.syn >> d) & 1 == 0 {
                        r.isn[d] = isn;
                    }
                    r.syn |= 4 << d;
                    if self.recs[fi].ja4ts == 0 && end >= l4 + 20 {
                        self.recs[fi].ja4ts = self.ja4t(buf, l4, end);
                    }
                }
            }
            let pay = l4 + (((buf[l4 + 12] >> 4) as usize) << 2);
            let n = if pay >= l4 + 20 && pay <= h.pend {
                h.pend - pay
            } else {
                if pay < l4 + 20 || !snap {
                    self.recs[fi].mark |= DAMAGED;
                }
                0
            };
            let wire = if snap && h.beyond != 0 && h.pend == end && pay >= l4 + 20 {
                (end + h.beyond).saturating_sub(pay)
            } else {
                n
            };
            let seq = if flags & 0x02 != 0 { be32(buf, l4 + 4).wrapping_add(1) } else { be32(buf, l4 + 4) };
            if wire > 0 {
                let r = &mut self.recs[fi];
                if h.frag {
                    r.track &= !((NEXT_KNOWN | GAP_OPEN | DATA_SEEN) << d);
                } else {
                    r.sequence(d, seq, wire as u32);
                }
            }
            if n > 0 {
                let sp = ((h.sport[0] as usize) << 8) | h.sport[1] as usize;
                let dp = ((h.dport[0] as usize) << 8) | h.dport[1] as usize;
                self.segment(fi, d, &buf[pay..h.pend], seq, sp, dp);
            } else if flags == 0x10 {
                let r = &mut self.recs[fi];
                if r.app != 3 {
                    if r.w[0] == 0 && r.w[1] == 0 {
                        r.ack[d] += 1;
                    }
                } else if let Some(s) = self.ssh.get_mut(&fid) {
                    if !s.frozen {
                        s.ack[d] += 1;
                    }
                }
            }
        } else if h.proto == 17 && end >= l4 + 8 && h.ports {
            let sp = ((h.sport[0] as usize) << 8) | h.sport[1] as usize;
            let dp = ((h.dport[0] as usize) << 8) | h.dport[1] as usize;
            let u = l4 + 8;
            if sp == 53 || dp == 53 {
                self.dns(fi, buf, u, h.pend, 0);
            } else if sp == 5353 || dp == 5353 {
                self.dns(fi, buf, u, h.pend, 1);
            } else if sp == 5355 || dp == 5355 {
                self.dns(fi, buf, u, h.pend, 2);
            } else if (sp == 67 || sp == 68) && (dp == 67 || dp == 68) {
                self.dhcp(fi, buf, u, h.pend);
            } else if self.recs[fi].app == detect::DNS as u8 {
                self.dns(fi, buf, u, h.pend, 0);
            } else if self.recs[fi].w[d] == 0 {
                self.recs[fi].w[d] = 2;
                if sp == 137 || dp == 137 {
                    self.nbns(fi, buf, u, h.pend);
                }
                if self.recs[fi].app == 0 && h.pend > u {
                    let a = detect::udp(&buf[u..h.pend.min(u + detect::HEAD)], h.pend - u, sp, dp);
                    if a == detect::DNS {
                        self.dns(fi, buf, u, h.pend, 0);
                    } else {
                        self.recs[fi].app = a as u8;
                        if a == detect::QUIC {
                            self.recs[fi].qn = QUIC_PACKETS;
                        } else if a == 0 && !self.told.is_empty() {
                            self.announced(fi, d, 17, (h.sport, h.dport), &buf[u..h.pend]);
                        }
                    }
                }
            }
            if matches!(self.recs[fi].app as u32, detect::SIP | detect::TFTP) && h.pend > u {
                self.tell(fi, d, &buf[u..h.pend.min(u + TOLD_HEAD)], sp);
            }
            if self.recs[fi].app as u32 == detect::KERBEROS && h.pend > u {
                self.kerberos(fi, &buf[u..h.pend]);
            }
            if self.recs[fi].qn != 0 {
                self.quic(fi, d, &buf[u..h.pend.max(u)]);
            }
        }
        Ok(())
    }

    fn told_key(proto: u8, ip: &[u8; 17], port: [u8; 2]) -> [u8; 20] {
        let mut key = [0u8; 20];
        key[0] = proto;
        key[1..18].copy_from_slice(ip);
        key[18..].copy_from_slice(&port);
        key
    }

    /// Remember an endpoint of a stream that is about to start.
    fn expect(&mut self, proto: u8, ip: &[u8; 17], port: usize, app: u32) {
        let now = self.prev_ts;
        if self.told.len() >= MAX_TOLD {
            self.told.retain(|_, told| (now - told.1).abs() <= TOLD_TIME);
            if self.told.len() >= MAX_TOLD {
                self.told.clear();
            }
        }
        self.told.insert(Scanner::told_key(proto, ip, (port as u16).to_be_bytes()), (app, now));
    }

    /// A payload of a stream that announces others: FTP, TFTP, or SIP and RTSP with their media.
    fn tell(&mut self, fi: usize, d: usize, data: &[u8], sp: usize) {
        let r = &self.recs[fi];
        let app = r.app as u32;
        let sender = self.ip_list[r.ip[d] as usize];
        let receiver = self.ip_list[r.ip[1 - d] as usize];
        if app == detect::FTP {
            for (ip, port) in detect::ftp_told(data) {
                self.expect(6, &sender, port, detect::FTP_DATA);
                if let Some(ip) = ip.filter(|ip| *ip != sender) {
                    self.expect(6, &ip, port, detect::FTP_DATA);
                }
            }
            return;
        }
        if app == detect::TFTP {
            if data.starts_with(b"\x00\x01") || data.starts_with(b"\x00\x02") {
                self.expect(17, &sender, sp, app);
            }
            return;
        }
        if !data[0].is_ascii_uppercase() && data[0] != b'v' {
            return;
        }
        for (ip, port) in detect::sdp_told(data) {
            self.expect(17, &ip, port, detect::RTP);
        }
        if app == detect::RTSP {
            if let Some(port) = detect::rtsp_port(data, b"client_port=") {
                let client = if data.starts_with(b"RTSP/") { receiver } else { sender };
                self.expect(17, &client, port, detect::RTP);
            }
            if let Some(port) = detect::rtsp_port(data, b"server_port=") {
                self.expect(17, &sender, port, detect::RTP);
            }
        }
    }

    /// Name a stream that starts at an endpoint another stream announced; a TCP one uses it up.
    fn announced(&mut self, fi: usize, d: usize, proto: u8, ports: ([u8; 2], [u8; 2]), data: &[u8]) {
        let ip = self.recs[fi].ip;
        for (ip, port) in [(ip[1 - d], ports.1), (ip[d], ports.0)] {
            let key = Scanner::told_key(proto, &self.ip_list[ip as usize], port);
            let Some(&(app, at)) = self.told.get(&key) else { continue };
            if (self.prev_ts - at).abs() > TOLD_TIME {
                continue;
            }
            if proto == 6 {
                self.told.remove(&key);
            } else if !detect::fits(app, data, data.len()) {
                continue;
            }
            self.recs[fi].app = app as u8;
            return;
        }
    }

    /// A datagram of a QUIC flow: its Initial packets can be opened, and the hellos in them say who it is.
    fn quic(&mut self, fi: usize, d: usize, data: &[u8]) {
        self.recs[fi].qn -= 1;
        let fid = fi as u32;
        if !self.quics.contains_key(&fid) {
            if self.quics.len() >= MAX_QUIC {
                self.quics.clear();
            }
            self.quics.insert(fid, Box::new(quic::Hello::new()));
        }
        let q = self.quics.get_mut(&fid).expect("hello");
        let got = q.datagram(d, data);
        let done = q.done();
        for (who, body) in got {
            if who == 0 {
                if let Some(h) = fp::client_hello(&body) {
                    let (ja3, ja4) = self.hello_ids(&h, true);
                    let name = if h.sni.is_empty() { 0 } else { self.sid(&h.sni) };
                    let r = &mut self.recs[fi];
                    r.ja3 = ja3;
                    r.ja4 = ja4;
                    if name != 0 {
                        r.name = name;
                    }
                    r.tlsv = 0x0304;
                }
            } else if let Some(h) = fp::server_hello(&body) {
                let (ja3s, ja4s) = self.server_ids(&h, true);
                let r = &mut self.recs[fi];
                r.ja3s = ja3s;
                r.ja4s = ja4s;
                r.tlsv = 0x0304;
            }
        }
        if done {
            self.recs[fi].qn = 0;
        }
        if self.recs[fi].qn == 0 {
            self.quics.remove(&fid);
        }
    }

    /// String ids of (JA3, JA4) of a ClientHello; hellos of one shape are worked out once.
    fn hello_ids(&mut self, h: &fp::ClientHello, quic: bool) -> (u32, u32) {
        let mut key = std::mem::take(&mut self.scratch);
        h.key(quic, &mut key);
        let ids = match self.memo_ch.get(&key) {
            Some(ids) => *ids,
            None => {
                let (a, b) = h.prints(quic);
                let ids = (self.sid(&a), self.sid(&b));
                if self.memo_ch.len() < MEMO_MAX {
                    self.memo_ch.insert(key.clone(), ids);
                }
                ids
            }
        };
        self.scratch = key;
        ids
    }

    /// String ids of (JA3S, JA4S) of a ServerHello.
    fn server_ids(&mut self, h: &fp::ServerHello, quic: bool) -> (u32, u32) {
        let mut key = std::mem::take(&mut self.scratch);
        h.key(quic, &mut key);
        let ids = match self.memo_sh.get(&key) {
            Some(ids) => *ids,
            None => {
                let (a, b) = h.prints(quic);
                let ids = (self.sid(&a), self.sid(&b));
                if self.memo_sh.len() < MEMO_MAX {
                    self.memo_sh.insert(key.clone(), ids);
                }
                ids
            }
        };
        self.scratch = key;
        ids
    }

    /// String id of the JA4T / JA4TS of the TCP header at l4 (0 if there is none).
    /// The result depends only on the window and the option bytes, so it is remembered.
    fn ja4t(&mut self, buf: &[u8], l4: usize, end: usize) -> u32 {
        let stop = end.min(l4 + (((buf[l4 + 12] >> 4) as usize) << 2));
        let opts = if stop > l4 + 20 { &buf[l4 + 20..stop] } else { &buf[0..0] };
        let mut key = [0u8; 43];
        key[0] = opts.len() as u8;
        key[1] = buf[l4 + 14];
        key[2] = buf[l4 + 15];
        key[3..3 + opts.len()].copy_from_slice(opts);
        if key == self.last_t {
            return self.last_t_id;
        }
        let id = match self.memo_t.get(&key) {
            Some(id) => *id,
            None => {
                let t = fp::ja4t(buf, l4, end);
                let id = if t.is_empty() { 0 } else { self.sid(&t) };
                if self.memo_t.len() < MEMO_MAX {
                    self.memo_t.insert(key, id);
                }
                id
            }
        };
        self.last_t = key;
        self.last_t_id = id;
        id
    }

    /// The first SYN of a direction: what was read from bytes that are not its first is read again.
    fn late_start(&mut self, fi: usize, d: usize, isn: u32) {
        let r = &mut self.recs[fi];
        if r.w[d] != 0 && r.isn[d] != isn {
            r.w[d] = 0;
            self.streams.remove(&(((fi as u64) << 1) | d as u64));
        }
    }

    /// A TCP payload: one that lies behind the bytes its direction is read from next waits for them.
    fn segment(&mut self, fi: usize, d: usize, data: &[u8], seq: u32, sp: usize, dp: usize) {
        let r = &mut self.recs[fi];
        let w = r.w[d];
        if w != 0 && w != 3 {
            self.take(fi, d, data, seq, sp, dp);
            return;
        }
        let awaited = if w == 3 {
            self.ssh.get(&(fi as u32)).expect("ssh").after_banner[d]
        } else if r.syn & (5 << d) != 0 {
            r.isn[d].wrapping_add(1)
        } else {
            r.isn[d] = seq.wrapping_sub(1);
            seq
        };
        let sk = ((fi as u64) << 1) | d as u64;
        let ahead = seq.wrapping_sub(awaited);
        if ahead != 0 && ahead < SEQ_HALF {
            self.hold(sk, Ahead { seq, data: data.to_vec(), sp, dp });
            return;
        }
        self.take(fi, d, data, seq, sp, dp);
        self.release(sk, true);
    }

    /// A TCP payload whose turn it is.
    fn take(&mut self, fi: usize, d: usize, data: &[u8], seq: u32, sp: usize, dp: usize) {
        let opened = self.recs[fi].w[d] == 2;
        if !opened {
            self.payload(fi, d, data, seq, sp, dp);
        } else if self.recs[fi].app == 2 && self.recs[fi].mark & LOGIN == 0 {
            self.later_request(fi, d, &data[..data.len().min(LOGIN_HEAD)]);
        }
        if matches!(self.recs[fi].app as u32, detect::FTP | detect::SIP | detect::RTSP) {
            self.tell(fi, d, &data[..data.len().min(TOLD_HEAD)], sp);
        }
        if self.recs[fi].log != 0 && self.recs[fi].app != 2 {
            self.login(fi, data, 0, data.len());
        }
        if self.recs[fi].later != 0 {
            self.later_hello(fi, d, data, seq);
        }
        self.facts(fi, d, data, seq, opened);
        if self.recs[fi].app != 3 {
            return;
        }
        if let Some(s) = self.ssh.get_mut(&(fi as u32)) {
            if !s.frozen {
                let n = data.len() as u32;
                match s.hist[d].iter_mut().find(|e| e.0 == n) {
                    Some(e) => e.1 += 1,
                    None => s.hist[d].push((n, 1)),
                }
                s.n[d] += 1;
                if s.n[0] + s.n[1] >= SSH_WINDOW {
                    s.frozen = true;
                }
            }
        }
    }

    /// What a payload says of its stream beyond its name.
    #[inline]
    fn facts(&mut self, fi: usize, d: usize, data: &[u8], seq: u32, opened: bool) {
        let r = &mut self.recs[fi];
        match r.app as u32 {
            detect::HTTP => {
                if r.web & (HEAD_OPEN | KIND) != 0 || data[0].is_ascii_uppercase() {
                    self.web(fi, d, data, opened);
                }
            }
            app @ detect::SMTP..=detect::IMAP => {
                let (tried, refused) = detect::mail_login(app, data, r.web & TRIED != 0);
                r.web = if tried { r.web | TRIED } else { r.web & !TRIED };
                if refused {
                    r.fact |= detect::DENIED;
                }
            }
            detect::SMB | detect::NETBIOS => r.fact |= detect::smb_facts(data),
            detect::KERBEROS => self.ticket(fi, d, data, seq),
            _ => {}
        }
    }

    /// A payload of an HTTP stream: an answer, the body it announced, a request or the rest of its head.
    fn web(&mut self, fi: usize, d: usize, data: &[u8], opened: bool) {
        let r = &mut self.recs[fi];
        let mut state = r.web;
        if data.len() >= 12 && data.starts_with(b"HTTP/1.") {
            r.answer(d, data);
        } else if state & KIND != 0 && (state & BODY_FROM_1 != 0) == (d == 1) {
            r.body(d, data, (state & KIND) >> KIND_SHIFT, state & ENCODED != 0, state & CHUNKED != 0);
        } else if opened && (state & HEAD_OPEN != 0 || http_start(data)) {
            let head = &data[..data.len().min(HTTP_CAP)];
            if http_start(head) {
                state &= !(TRIED | HEAD_OPEN | BODY);
            }
            let end = head_end(head);
            if detect::credentials(&head[..end.unwrap_or(head.len())]) {
                state |= TRIED;
            }
            r.web = if end.is_none() { state | HEAD_OPEN } else { state & !HEAD_OPEN };
        }
    }

    /// Kerberos over TCP: a message after its length, a cut request is kept until the rest comes.
    fn ticket(&mut self, fi: usize, d: usize, data: &[u8], seq: u32) {
        let sk = ((fi as u64) << 1) | d as u64;
        let next = seq.wrapping_add(data.len() as u32);
        let mut whole = Vec::new();
        if let Some(kept) = self.tickets.remove(&sk) {
            let ahead = seq.wrapping_sub(kept.0);
            if ahead >= SEQ_HALF {
                self.tickets.insert(sk, kept);
                return;
            }
            if ahead == 0 {
                whole = kept.1;
            }
        }
        let data = if whole.is_empty() {
            data
        } else {
            whole.extend_from_slice(data);
            &whole
        };
        if data.len() < 6 || (data[4] != 0x6C && data[4] != 0x7E) {
            return;
        }
        let size = 4 + be32(data, 0) as usize;
        if size <= data.len() {
            self.kerberos(fi, &data[4..size]);
        } else if size <= STREAM_CAP {
            if self.tickets.len() >= MAX_TICKETS {
                self.tickets.clear();
            }
            self.tickets.insert(sk, (next, data.to_vec()));
        }
    }

    fn kerberos(&mut self, fi: usize, message: &[u8]) {
        let (got, service) = detect::kerberos_facts(message);
        self.recs[fi].fact |= got;
        if !service.is_empty() && self.recs[fi].name == 0 {
            self.recs[fi].name = self.sid(&fp::printable(&service));
        }
    }

    /// The leaf certificate a server sent in the clear, against the name asked for and the time.
    fn certificate(&mut self, fi: usize, der: &[u8]) {
        let fresh;
        let cert = match self.certs.get(der) {
            Some(cert) => cert,
            None => {
                let Some(cert) = detect::certificate(der) else { return };
                if self.certs.len() < 4096 && der.len() <= 16384 {
                    self.certs.entry(der.to_vec()).or_insert(cert)
                } else {
                    fresh = cert;
                    &fresh
                }
            }
        };
        let r = &mut self.recs[fi];
        let host = if r.web & NAMED != 0 { self.string_list[r.name as usize].as_str() } else { "" };
        r.fact |= detect::certificate_facts(cert, host.as_bytes(), self.prev_ts);
    }

    fn hold(&mut self, sk: u64, segment: Ahead) {
        if self.ahead.len() >= MAX_AHEAD && !self.ahead.contains_key(&sk) {
            self.release_all();
        }
        let held = self.ahead.entry(sk).or_default();
        held.push(segment);
        if held.len() > AHEAD_SEGMENTS || held.iter().map(|waiting| waiting.data.len()).sum::<usize>() > AHEAD_BYTES {
            self.release(sk, false);
        }
    }

    /// The segments that waited go on in the order of the stream: to wait again, or to be read as they are.
    fn release(&mut self, sk: u64, may_wait: bool) {
        let Some(mut held) = self.ahead.remove(&sk) else { return };
        let (fi, d) = ((sk >> 1) as usize, (sk & 1) as usize);
        let start = self.recs[fi].isn[d].wrapping_add(1);
        held.sort_by_key(|waiting| waiting.seq.wrapping_sub(start));
        for waiting in held {
            if may_wait {
                self.segment(fi, d, &waiting.data, waiting.seq, waiting.sp, waiting.dp);
            } else {
                self.take(fi, d, &waiting.data, waiting.seq, waiting.sp, waiting.dp);
            }
        }
    }

    fn release_all(&mut self) {
        let mut waiting: Vec<u64> = self.ahead.keys().copied().collect();
        waiting.sort_unstable();
        for sk in waiting {
            self.release(sk, false);
        }
    }

    fn payload(&mut self, fi: usize, d: usize, data: &[u8], seq: u32, sp: usize, dp: usize) {
        let n = data.len();
        let sk = ((fi as u64) << 1) | d as u64;
        let next = seq.wrapping_add(n as u32);
        let w = self.recs[fi].w[d];
        if w == DNS_NEXT {
            self.dns_tcp(fi, d, data, next);
            return;
        }
        if w == COTP_NEXT {
            self.recs[fi].w[d] = 2;
            if self.recs[fi].app == 0 {
                self.named(fi, d, data, next, sp, dp);
            }
            return;
        }
        if w == 0 || w >= LOOKING {
            let kind = if w == 0 { opening(data) } else { http_opening(data) };
            if w >= LOOKING && kind != HTTP_HEAD {
                self.recs[fi].w[d] = if w + 1 < LOOKING + MIDSTREAM_LOOKS { w + 1 } else { 2 };
                return;
            }
            if kind == NEITHER {
                self.plain(fi, d, data, next, sp, dp);
                return;
            }
            self.room();
            let done = kind != UNDECIDED && self.read(fi, d, kind, data);
            if done || n > STREAM_CAP {
                self.recs[fi].w[d] = 2;
            } else {
                self.streams.insert(sk, Stream { next, data: data.to_vec(), kind, held: Vec::new() });
                self.recs[fi].w[d] = 1;
            }
            return;
        }
        if w == 3 {
            if data.starts_with(b"SSH-") {
                return;
            }
            self.recs[fi].w[d] = 2;
            if !kexinit(self.ssh.get_mut(&(fi as u32)).expect("ssh"), d, data, false) && n <= STREAM_CAP {
                self.room();
                self.streams.insert(sk, Stream { next, data: data.to_vec(), kind: 4, held: Vec::new() });
                self.recs[fi].w[d] = 1;
            }
            return;
        }
        let Some(mut st) = self.streams.remove(&sk) else {
            self.recs[fi].w[d] = 2;
            return;
        };
        let diff = seq.wrapping_sub(st.next);
        if diff >= 0x8000_0000 {
            self.streams.insert(sk, st);
            return;
        }
        if diff != 0 {
            if st.held.len() >= HELD_SEGMENTS || diff as usize + n + st.data.len() > STREAM_CAP {
                self.recs[fi].w[d] = 2;
            } else {
                st.held.push((seq, data.to_vec()));
                self.streams.insert(sk, st);
            }
            return;
        }
        st.data.extend_from_slice(data);
        st.next = next;
        st.join_held();
        if st.kind == DNS_CUT {
            match self.dns_messages(fi, &st.data) {
                Some(q) if st.data.len() - q <= STREAM_CAP => {
                    if q == st.data.len() && st.held.is_empty() {
                        self.recs[fi].w[d] = DNS_NEXT;
                    } else {
                        st.data.drain(..q);
                        self.streams.insert(sk, st);
                    }
                }
                _ => self.recs[fi].w[d] = 2,
            }
            return;
        }
        if st.kind == UNDECIDED {
            st.kind = opening(&st.data);
            if st.kind == NEITHER {
                self.plain(fi, d, &st.data, st.next, sp, dp);
                return;
            }
        }
        let done = st.kind != UNDECIDED && self.read(fi, d, st.kind, &st.data);
        if done || st.data.len() > STREAM_CAP {
            self.recs[fi].w[d] = 2;
        } else {
            self.streams.insert(sk, st);
        }
    }

    fn room(&mut self) {
        if self.streams.len() >= MAX_STREAMS {
            self.streams.clear();
        }
    }

    /// What one direction has sent so far, to the reader of its kind; true when nothing more is wanted.
    fn read(&mut self, fi: usize, d: usize, kind: u8, data: &[u8]) -> bool {
        if kind == TLS_LATER {
            return self.tls(fi, data, self.recs[fi].app);
        }
        if kind >= 3 {
            return kexinit(self.ssh.get_mut(&(fi as u32)).expect("ssh"), d, data, kind == 3);
        }
        if kind == HTTP_HEAD {
            return self.http(fi, d, data);
        }
        if self.recs[fi].app == 0 {
            self.recs[fi].app = 1;
        }
        self.tls(fi, data, 1)
    }

    /// The first bytes of a direction that open neither a TLS hello nor an HTTP request.
    fn plain(&mut self, fi: usize, d: usize, data: &[u8], next: u32, sp: usize, dp: usize) {
        self.recs[fi].w[d] = 2;
        self.named(fi, d, data, next, sp, dp);
        let r = &mut self.recs[fi];
        if r.w[d] == 2 && r.syn & 3 == 0 && (r.app == 0 || r.app == 2) {
            r.w[d] = LOOKING;
        }
    }

    fn named(&mut self, fi: usize, d: usize, data: &[u8], next: u32, sp: usize, dp: usize) {
        let n = data.len();
        if data.starts_with(b"SSH-") {
            let r = &mut self.recs[fi];
            r.app = 3;
            let ack = r.ack;
            let s = self.ssh.entry(fi as u32).or_insert_with(|| Ssh { ack, ..Default::default() });
            if data.iter().position(|&c| c == b'\n') == Some(n - 1) {
                s.after_banner[d] = next;
                self.recs[fi].w[d] = 3;
                return;
            }
            if !kexinit(s, d, data, true) && n <= STREAM_CAP {
                self.room();
                let sk = ((fi as u64) << 1) | d as u64;
                self.streams.insert(sk, Stream { next, data: data.to_vec(), kind: 3, held: Vec::new() });
                self.recs[fi].w[d] = 1;
            }
            return;
        }
        if (sp == 53 || dp == 53 || self.recs[fi].app == detect::DNS as u8)
            && n >= 14
            && (12..=n - 2).contains(&be16(data, 0))
        {
            self.dns_tcp(fi, d, data, next);
            if self.recs[fi].app != 0 {
                return;
            }
        }
        let a = detect::tcp(&data[..n.min(detect::HEAD)], n, sp, dp);
        if a == detect::DNS {
            if self.recs[fi].app == 0 || self.recs[fi].app == detect::DNS as u8 {
                self.dns_tcp(fi, d, data, next);
            }
        } else if a != 0 {
            let r = &mut self.recs[fi];
            if a & detect::LOGIN != 0 {
                r.mark |= LOGIN;
            }
            if a & detect::SSL2 != 0 && r.app == 0 {
                r.tlsv = 2;
            }
            let a = (a & 0xFF) as u8;
            if r.app == 0 || ((a == 5 || a == 6) && (r.app == 5 || r.app == 6)) {
                if r.app == 0 && detect::hands_over(a as u32) {
                    r.later = LATER_PACKETS;
                }
                r.app = a;
                if (5..=8).contains(&a) {
                    r.log = LOGIN_WINDOW;
                } else if a as u32 == detect::TELNET {
                    r.log = TELNET_WINDOW;
                }
            }
        } else if self.recs[fi].app == 0 && detect::cotp_opens(&data[..n.min(8)], n) {
            self.recs[fi].w[d] = COTP_NEXT;
        }
    }

    /// A payload packet after an opening that may hand over to TLS: a hello that starts it is read.
    fn later_hello(&mut self, fi: usize, d: usize, data: &[u8], seq: u32) {
        let r = &mut self.recs[fi];
        r.later -= 1;
        if r.w[d] != 2 {
            return;
        }
        let kind = hello_at(data);
        if kind == 0 || (if kind == 2 { r.ja3s } else { r.ja3 }) != 0 {
            return;
        }
        let app = r.app;
        if !self.tls(fi, data, app) && data.len() <= STREAM_CAP {
            let next = seq.wrapping_add(data.len() as u32);
            self.room();
            let sk = ((fi as u64) << 1) | d as u64;
            self.streams.insert(sk, Stream { next, data: data.to_vec(), kind: TLS_LATER, held: Vec::new() });
            self.recs[fi].w[d] = 1;
        }
    }

    /// Feed the bytes seen so far; true when nothing more is wanted.  `app` names a stream with a hello.
    fn tls(&mut self, fi: usize, data: &[u8], app: u8) -> bool {
        let mut hs = std::mem::take(&mut self.hs);
        let done = self.tls_walk(fi, data, &mut hs, app);
        self.hs = hs;
        done
    }

    fn tls_walk(&mut self, fi: usize, data: &[u8], hs: &mut Vec<u8>, app: u8) -> bool {
        hs.clear();
        let n = data.len();
        let mut p = 0;
        let mut more = true;
        let mut skipped = 0;
        while n - p >= 5 {
            let kind = data[p];
            let rl = be16(data, p + 3);
            if data[p + 1] != 3 || rl > 16640 {
                more = false;
                break;
            }
            if kind != 22 {
                if !hs.is_empty() || skipped == PRELUDE_RECORDS || !prelude(kind, rl) {
                    more = false;
                    break;
                }
                if n - p - 5 < rl {
                    break;
                }
                skipped += 1;
            } else if n - p - 5 < rl {
                hs.extend_from_slice(&data[p + 5..n]);
                break;
            } else {
                hs.extend_from_slice(&data[p + 5..p + 5 + rl]);
            }
            p += 5 + rl;
        }
        let hs: &[u8] = hs;
        let mut q = 0;
        let m = hs.len();
        if m != 0 && hs[0] != 1 && hs[0] != 2 {
            return true;
        }
        while q + 4 <= m {
            let t = hs[q];
            let ln = ((hs[q + 1] as usize) << 16) | ((hs[q + 2] as usize) << 8) | hs[q + 3] as usize;
            if q + 4 + ln > m {
                break;
            }
            let body = &hs[q + 4..q + 4 + ln];
            q += 4 + ln;
            if t == 1 {
                if let Some(h) = fp::client_hello(body) {
                    let (ja3, ja4) = self.hello_ids(&h, false);
                    let name = if h.sni.is_empty() { 0 } else { self.sid(&h.sni) };
                    let r = &mut self.recs[fi];
                    r.ja3 = ja3;
                    r.ja4 = ja4;
                    r.web &= !NAMED;
                    if name != 0 {
                        r.name = name;
                        r.web |= NAMED;
                    }
                    r.app = app;
                }
                return true;
            }
            if t == 2 {
                let Some(h) = fp::server_hello(body) else { return true };
                let (ja3s, ja4s) = self.server_ids(&h, false);
                let r = &mut self.recs[fi];
                r.ja3s = ja3s;
                r.ja4s = ja4s;
                r.tlsv = h.version;
                r.app = app;
                if h.version == 0x0304 {
                    return true;
                }
            } else if t == 11 {
                if ln >= 6 {
                    let cl = ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | body[5] as usize;
                    if cl != 0 && 6 + cl <= ln {
                        let der = &body[6..6 + cl];
                        let (id, own) = match self.memo_x.get(der) {
                            Some(got) => *got,
                            None => {
                                let (x, own) = fp::ja4x(der);
                                let id = if x.is_empty() { 0 } else { self.sid(&x) };
                                if self.memo_x.len() < 4096 && der.len() <= 16384 {
                                    self.memo_x.insert(der.to_vec(), (id, own));
                                }
                                (id, own)
                            }
                        };
                        if id != 0 {
                            self.recs[fi].ja4x = id;
                        }
                        if own {
                            self.recs[fi].mark |= SELFSIGNED;
                        }
                        self.certificate(fi, der);
                    }
                }
                return true;
            } else if t == 14 {
                return true;
            }
        }
        !more
    }

    fn http(&mut self, fi: usize, d: usize, data: &[u8]) -> bool {
        let Some(i) = head_end(data) else { return data.len() > HTTP_CAP };
        let mut e = find(data, b"\n").unwrap_or(i);
        if e > 0 && data[e - 1] == b'\r' {
            e -= 1;
        }
        let rtsp = data[..e].ends_with(b" RTSP/1.0");
        if rtsp || data[..e].ends_with(b" SIP/2.0") {
            if self.recs[fi].app == 0 {
                self.recs[fi].app = if rtsp { detect::RTSP } else { detect::SIP } as u8;
            }
            return true;
        }
        if let Some(h) = fp::http_request(&data[..i], &mut self.memo_h) {
            let id = self.sid(&h.ja4h);
            self.recs[fi].ja4h = id;
            if !h.host.is_empty() && self.recs[fi].name == 0 {
                self.recs[fi].name = self.sid(&h.host);
            }
            if self.recs[fi].app == 0 {
                self.recs[fi].app = 2;
            }
            if self.recs[fi].app == 2 && data.starts_with(b"CONNECT ") {
                self.recs[fi].later = LATER_PACKETS;
            }
            self.request_login(fi, d, data, Some(i));
            let r = &mut self.recs[fi];
            if r.app == 2 {
                let tried = detect::credentials(&data[..i]);
                r.web = if tried { r.web | TRIED } else { r.web & !TRIED };
            }
        }
        true
    }

    fn request_login(&mut self, fi: usize, d: usize, data: &[u8], head: Option<usize>) {
        let r = &mut self.recs[fi];
        match request_login(data, head) {
            HAS_LOGIN => r.mark |= LOGIN,
            FORM_AWAITED if r.app == 2 => r.log = 1 + d as u8,
            _ => {}
        }
    }

    fn later_request(&mut self, fi: usize, d: usize, data: &[u8]) {
        let r = &mut self.recs[fi];
        if r.log != 0 {
            if r.log == 1 + d as u8 {
                r.log = 0;
                if password_field(data) {
                    r.mark |= LOGIN;
                }
            }
        } else if data[0].is_ascii_uppercase() && http_opening(data) == HTTP_HEAD {
            self.request_login(fi, d, data, head_end(data));
        }
    }

    /// A password sent in the clear by a mail or FTP client.
    fn login(&mut self, fi: usize, buf: &[u8], pay: usize, pend: usize) {
        let r = &mut self.recs[fi];
        r.log -= 1;
        let head = buf[pay..pend.min(pay + 64)].to_ascii_uppercase();
        let hit = if r.app as u32 == detect::TELNET {
            has(&buf[pay.max(pend.saturating_sub(64))..pend].to_ascii_uppercase(), b"PASSWORD:")
        } else if r.app == 6 || r.app == 7 {
            head.starts_with(b"PASS ")
        } else if r.app == 5 {
            head.starts_with(b"AUTH PLAIN") || head.starts_with(b"AUTH LOGIN")
        } else if r.app == 8 {
            has(&head, b" LOGIN ") || has(&head, b" AUTHENTICATE PLAIN") || has(&head, b" AUTHENTICATE LOGIN")
        } else {
            r.log = 0;
            return;
        };
        if hit {
            r.mark |= LOGIN;
            r.log = 0;
        }
    }

    /// The whole DNS messages of a TCP stream -> where a cut one begins, None if one is not DNS.
    fn dns_messages(&mut self, fi: usize, buf: &[u8]) -> Option<usize> {
        let end = buf.len();
        let mut p = 0;
        while end - p >= 2 {
            let stop = p + 2 + be16(buf, p);
            if stop > end {
                break;
            }
            if !self.dns(fi, buf, p + 2, stop, 0) {
                return None;
            }
            p = stop;
        }
        Some(p)
    }

    /// DNS over TCP at the start of a message: read the whole ones, keep a cut one until the rest comes.
    fn dns_tcp(&mut self, fi: usize, d: usize, data: &[u8], next: u32) {
        let w = match self.dns_messages(fi, data) {
            Some(q) if data.len() - q <= STREAM_CAP => {
                if q == data.len() {
                    DNS_NEXT
                } else {
                    self.room();
                    let sk = ((fi as u64) << 1) | d as u64;
                    self.streams.insert(sk, Stream { next, data: data[q..].to_vec(), kind: DNS_CUT, held: Vec::new() });
                    1
                }
            }
            _ => 2,
        };
        self.recs[fi].w[d] = w;
    }

    /// mode 0: DNS, 1: mDNS, 2: LLMNR -> whether it was read as one.
    fn dns(&mut self, fi: usize, buf: &[u8], p: usize, end: usize, mode: u8) -> bool {
        let mut qname = std::mem::take(&mut self.qname);
        let mut owner = std::mem::take(&mut self.owner);
        let mut text = std::mem::take(&mut self.text);
        let read = self.dns_walk(fi, buf, p, end, mode, &mut qname, &mut owner, &mut text);
        self.qname = qname;
        self.owner = owner;
        self.text = text;
        read
    }

    #[allow(clippy::too_many_arguments)]
    fn dns_walk(
        &mut self,
        fi: usize,
        buf: &[u8],
        p: usize,
        end: usize,
        mode: u8,
        qname: &mut Vec<u8>,
        owner: &mut Vec<u8>,
        text: &mut String,
    ) -> bool {
        let mdns = mode == 1;
        if end < p + 12 {
            return false;
        }
        let flags = be16(buf, p + 2);
        let qd = be16(buf, p + 4);
        let mut an = be16(buf, p + 6);
        let op = flags & 0x7800;
        if (op != 0 && (mode != 0 || (op != 0x2000 && op != 0x2800))) || qd > if mdns { 64 } else { 16 } {
            return false;
        }
        if mdns {
            an += be16(buf, p + 8) + be16(buf, p + 10);
        }
        let mut pos = p + 12;
        qname.clear();
        for i in 0..qd {
            let Some(next) = dns_name(buf, pos, p, end, owner) else { return false };
            pos = next;
            if pos + 4 > end {
                return false;
            }
            pos += 4;
            if i == 0 && !owner.is_empty() {
                qname.extend(owner.iter().map(|c| c.to_ascii_lowercase()));
            }
        }
        self.recs[fi].app = if mode == 0 {
            4
        } else if mdns {
            detect::MDNS as u8
        } else {
            detect::LLMNR as u8
        };
        text.clear();
        text.extend(qname.iter().map(|&c| if (0x21..=0x7E).contains(&c) { c as char } else { '?' }));
        if !text.is_empty() {
            if self.recs[fi].name == 0 {
                self.recs[fi].name = self.sid(text);
            }
            self.ask(fi, text);
        }
        if op != 0 {
            return true;
        }
        if flags & 0x8000 == 0 {
            if !text.is_empty() && mode == 0 {
                if let Some(v) = self.queries.get_mut(text.as_str()) {
                    *v += 1;
                } else if self.queries.len() < MAX_DNS_NAMES {
                    self.queries.insert(text.clone(), 1);
                }
            }
            return true;
        }
        if flags & 0x000F == 3 && !text.is_empty() && mode == 0 {
            if detect::failed_name(text) {
                self.recs[fi].fact |= detect::NXDOMAIN;
            }
            if let Some(v) = self.nx.get_mut(text.as_str()) {
                *v += 1;
            } else if self.nx.len() < MAX_DNS_NAMES {
                self.nx.insert(text.clone(), 1);
            }
            return true;
        }
        if an > 64 {
            an = 64;
        }
        for _ in 0..an {
            let Some(next) = dns_name(buf, pos, p, end, owner) else { return true };
            pos = next;
            if pos + 10 > end {
                return true;
            }
            let rtype = be16(buf, pos);
            let rdlen = be16(buf, pos + 8);
            pos += 10;
            if pos + rdlen > end {
                return true;
            }
            if (rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16) {
                let label: &[u8] = if mdns || qname.is_empty() { owner } else { qname };
                let name = if label.is_empty() { String::new() } else { fp::hostname(label) };
                if !name.is_empty() {
                    let mut key = [0u8; 17];
                    key[0] = if rdlen == 4 { 4 } else { 6 };
                    key[1..1 + rdlen].copy_from_slice(&buf[pos..pos + rdlen]);
                    self.add_name(key, name);
                }
            }
            pos += rdlen;
        }
        true
    }

    /// Note once that the stream asked for the name: ASKS_A_STREAM a stream are kept, MAX_ASKS in all told apart.
    fn ask(&mut self, fi: usize, name: &str) {
        let known = self.ask_ids.get(name).copied();
        let r = &mut self.recs[fi];
        if let Some(id) = known {
            if r.asked == id || self.asked.contains(&(fi as u32, id)) {
                return;
            }
        }
        if self.asks.len() as u64 + self.asks_cut >= MAX_ASKS || self.ask_bytes + name.len() > MAX_ASK_BYTES {
            self.asks_cut += 1;
            return;
        }
        self.ask_bytes += name.len();
        let id = known.unwrap_or_else(|| {
            self.ask_names.push(name.to_string());
            let id = self.ask_names.len() as u32;
            self.ask_ids.insert(name.to_string(), id);
            id
        });
        if r.asks == 0 {
            r.asked = id;
        } else {
            self.asked.insert((fi as u32, id));
        }
        if r.asks < ASKS_A_STREAM {
            r.asks += 1;
            self.asks.push((fi as u32, id));
        } else {
            self.asks_cut += 1;
        }
    }

    /// NetBIOS name service: the name asked for becomes the flow's name.
    fn nbns(&mut self, fi: usize, buf: &[u8], p: usize, end: usize) {
        if end < p + 12 + 38 || buf[p + 12] != 32 {
            return;
        }
        let op = (buf[p + 2] >> 3) & 15;
        let qd = be16(buf, p + 4);
        if (1..=4).contains(&op) || op > 9 || qd > 1 || (qd == 0 && be16(buf, p + 6) == 0) {
            return;
        }
        self.recs[fi].app = detect::NBNS as u8;
        if self.recs[fi].name != 0 || qd == 0 {
            return;
        }
        let mut raw = [0u8; 15];
        let q = p + 13;
        for (i, out) in raw.iter_mut().enumerate() {
            let hi = buf[q + 2 * i].wrapping_sub(0x41);
            let lo = buf[q + 2 * i + 1].wrapping_sub(0x41);
            if hi > 15 || lo > 15 {
                return;
            }
            *out = (hi << 4) | lo;
        }
        let mut len = 15;
        while len > 0 && (raw[len - 1] == b' ' || raw[len - 1] == 0) {
            len -= 1;
        }
        if len > 0 {
            self.recs[fi].name = self.sid(&fp::printable(&raw[..len]));
        }
    }

    /// The host name a DHCP client gives is a name for its address.
    fn dhcp(&mut self, fi: usize, buf: &[u8], p: usize, end: usize) {
        if end < p + 240 || buf[p + 236..p + 240] != [0x63, 0x82, 0x53, 0x63] {
            return;
        }
        self.recs[fi].app = detect::DHCP as u8;
        let mut ip = [buf[p + 12], buf[p + 13], buf[p + 14], buf[p + 15]];
        let mut name: &[u8] = &[];
        let mut q = p + 240;
        while q + 2 <= end {
            let code = buf[q];
            if code == 255 {
                break;
            }
            if code == 0 {
                q += 1;
                continue;
            }
            let ln = buf[q + 1] as usize;
            q += 2;
            if q + ln > end {
                break;
            }
            if code == 12 {
                name = &buf[q..q + ln];
            } else if code == 50 && ln == 4 {
                ip.copy_from_slice(&buf[q..q + 4]);
            }
            q += ln;
        }
        if buf[p] == 1 && !name.is_empty() && ip != [0, 0, 0, 0] {
            let host = fp::hostname(rstrip0(name));
            if !host.is_empty() {
                let mut key = [0u8; 17];
                key[0] = 4;
                key[1..5].copy_from_slice(&ip);
                self.add_name(key, host);
            }
        }
    }

    fn tick(&self, done: u64) {
        let out = io::stdout();
        let mut lock = out.lock();
        let _ = writeln!(lock, "P {} {} {}", done, self.size, self.pkt_flow.len());
        let _ = lock.flush();
    }

    /// Classic pcap.  `n`, `base` and `pos` follow the Python reader's 16 MiB buffers exactly
    /// (they decide where a damaged record is noticed); the bytes come through `win`.
    fn read_pcap(&mut self, win: &mut Window, head: &[u8]) -> io::Result<()> {
        let magic = &head[..4];
        let le =
            magic == [0xd4, 0xc3, 0xb2, 0xa1] || magic == [0x4d, 0x3c, 0xb2, 0xa1] || magic == [0x34, 0xcd, 0xb2, 0xa1];
        let nanos = magic == [0x4d, 0x3c, 0xb2, 0xa1] || magic == [0xa1, 0xb2, 0x3c, 0x4d];
        let hdr: u64 = if magic == [0x34, 0xcd, 0xb2, 0xa1] || magic == [0xa1, 0xb2, 0xcd, 0x34] { 24 } else { 16 };
        let snaplen = rd32(head, 16, le);
        let lt = linktype(rd32(head, 20, le));
        self.format = "pcap";
        self.snaplen = snaplen;
        self.pcap = Some((le, nanos, hdr as usize));
        self.linktypes.push(lt);
        let scale = if nanos { 1e-9 } else { 1e-6 };
        let max_incl = (if (snaplen as u64) < (1 << 28) { snaplen as u64 } else { 0 }).max(MAX_PACKET);
        let size = self.size;
        let mut base: u64 = 24;
        let mut n: u64 = (CHUNK as u64).min(size - 24);
        let mut pos: u64 = 0;
        let frac_max: u32 = if nanos { 1_000_000_000 } else { 1_000_000 };
        let file_magic = rd32(head, 0, le);
        let version: u32 = if le { 0x0004_0002 } else { 0x0002_0004 };
        let mut before: Option<i64> = None;
        loop {
            let mut bad = false;
            let mut other = false;
            while pos + hdr <= n {
                let h = win.get(base + pos, base + pos + 16)?;
                let sec = rd32(h, 0, le);
                let frac = rd32(h, 4, le);
                let incl = rd32(h, 8, le) as u64;
                let wlen = rd32(h, 12, le) as u64;
                if sec == file_magic && frac == version {
                    if n - pos < 24 {
                        break;
                    }
                    let header = win.get(base + pos, base + pos + 24)?;
                    if linktype(rd32(header, 20, le)) != lt {
                        other = true;
                        break;
                    }
                    self.appended += 1;
                    pos += 24;
                    continue;
                }
                let end = pos + hdr + incl;
                let far = |b: i64| sec as i64 - b < -NEAR_BEFORE || sec as i64 - b > NEAR_AFTER;
                let odd = incl > wlen || incl > max_incl || frac >= frac_max || before.map_or(false, far);
                if end > n {
                    bad = incl > max_incl || (odd && base + end > size);
                    break;
                }
                if wlen > MAX_WIRE || (incl == 0 && sec == 0 && wlen == 0) {
                    bad = true;
                    break;
                }
                if odd {
                    if end + hdr <= n {
                        let next = &win.get(base + pos, base + end + 16)?[(end - pos) as usize..];
                        let (sec2, incl2, wlen2) =
                            (rd32(next, 0, le), rd32(next, 8, le) as u64, rd32(next, 12, le) as u64);
                        if incl2 > max_incl || wlen2 > MAX_WIRE || (incl2 == 0 && sec2 == 0 && wlen2 == 0) {
                            bad = true;
                            break;
                        }
                    } else if base + end + hdr <= size {
                        break;
                    }
                }
                before = Some(sec as i64);
                let ts = sec as f64 + frac as f64 * scale;
                let rec = win.get(base + pos, base + end)?;
                self.packet(rec, hdr as usize..rec.len(), wlen.max(incl), ts, lt, base + pos)?;
                pos = end;
            }
            if other {
                self.truncated = true;
                self.warnings.push(format!("a capture of another link type follows packet {}", self.pkt_flow.len()));
                break;
            }
            if bad {
                before = None;
                let at = base + pos;
                let Some(found) = self.resync_pcap(at, le, hdr as usize, max_incl as usize, nanos)? else {
                    self.truncated = true;
                    self.warnings.push(format!("damaged after packet {}", self.pkt_flow.len()));
                    break;
                };
                self.damaged += 1;
                self.skipped += found - at;
                base = found;
                pos = 0;
                n = (CHUNK as u64).min(size - found);
                continue;
            }
            self.tick(base + pos);
            let more = (CHUNK as u64).min(size - (base + n));
            if more == 0 {
                if n - pos >= hdr {
                    let h = win.get(base + pos, base + pos + 16)?;
                    let sec = rd32(h, 0, le);
                    let frac = rd32(h, 4, le);
                    let incl = rd32(h, 8, le) as u64;
                    let wlen = rd32(h, 12, le) as u64;
                    if wlen <= MAX_WIRE {
                        let ts = sec as f64 + frac as f64 * scale;
                        let rec = win.get(base + pos, base + n)?;
                        self.packet(rec, hdr as usize..rec.len(), wlen.max(incl), ts, lt, base + pos)?;
                    }
                }
                if n - pos > 0 {
                    self.truncated = true;
                    self.warnings.push("cut off mid-packet".to_string());
                }
                break;
            }
            n = n - pos + more;
            base += pos;
            pos = 0;
        }
        Ok(())
    }

    /// Bytes [lo, lo + count) of the file (fewer at its end), read apart from the main window.
    fn read_at(&mut self, lo: u64, count: usize, out: &mut Vec<u8>) -> io::Result<()> {
        if self.aux.is_none() {
            self.aux = Some(File::open(&self.path)?);
        }
        let f = self.aux.as_mut().expect("aux file");
        f.seek(SeekFrom::Start(lo))?;
        out.clear();
        f.take(count as u64).read_to_end(out)?;
        Ok(())
    }

    /// Offset of the first record after `at` that is followed by two more sane ones.
    fn resync_pcap(&mut self, at: u64, le: bool, hdr: usize, max_incl: usize, nanos: bool) -> io::Result<Option<u64>> {
        let frac_max: u32 = if nanos { 1_000_000_000 } else { 1_000_000 };
        let cap = max_incl.min(RESYNC_RECORD);
        let slack = 3 * hdr + 2 * cap;
        let sane = |win: &[u8], p: usize, reference: Option<i64>| -> Option<(usize, i64)> {
            let sec = rd32(win, p, le) as i64;
            let fr = rd32(win, p + 4, le);
            let incl = rd32(win, p + 8, le) as usize;
            let wlen = rd32(win, p + 12, le) as usize;
            if incl == 0 || incl > cap || wlen < incl || wlen > cap || fr >= frac_max {
                return None;
            }
            if let Some(r) = reference {
                if sec < r - 3600 || sec > r + 2_592_000 {
                    return None;
                }
            }
            Some((p + hdr + incl, sec))
        };
        let size = self.size;
        let mut lo = at + 1;
        let stop = size.min(at + 1 + RESYNC_SPAN);
        let mut win: Vec<u8> = Vec::new();
        while lo < stop {
            self.read_at(lo, RESYNC_STEP + slack, &mut win)?;
            let m = win.len();
            let limit = ((stop - lo) as usize).min(RESYNC_STEP).min((m + 1).saturating_sub(hdr));
            'spot: for p in 0..limit {
                let Some((mut q, mut reference)) = sane(&win, p, None) else { continue };
                for _ in 0..2 {
                    if lo + q as u64 == size {
                        break;
                    }
                    if q + hdr > m {
                        continue 'spot;
                    }
                    match sane(&win, q, Some(reference)) {
                        Some(next) => (q, reference) = next,
                        None => continue 'spot,
                    }
                }
                return Ok(Some(lo + p as u64));
            }
            lo += RESYNC_STEP as u64;
        }
        Ok(None)
    }

    /// Offset of the first block after `at` that is followed by another sane one.
    fn resync_pcapng(&mut self, at: u64, le: bool) -> io::Result<Option<u64>> {
        fn sane(win: &[u8], p: usize, m: usize, mut le: bool) -> Option<(usize, bool)> {
            if p + 12 > m {
                return None;
            }
            let mut low = 12;
            if win[p..p + 4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                if win[p + 8..p + 12] == [0x4d, 0x3c, 0x2b, 0x1a] {
                    le = true;
                } else if win[p + 8..p + 12] == [0x1a, 0x2b, 0x3c, 0x4d] {
                    le = false;
                } else {
                    return None;
                }
                low = 28;
            } else if !matches!(rd32(win, p, le), 1 | 2 | 3 | 4 | 5 | 6 | 10) {
                return None;
            }
            let blen = rd32(win, p + 4, le) as usize;
            if blen < low
                || blen & 3 != 0
                || blen > RESYNC_BLOCK
                || p + blen > m
                || win[p + blen - 4..p + blen] != win[p + 4..p + 8]
            {
                return None;
            }
            Some((p + blen, le))
        }
        let slack = 2 * RESYNC_BLOCK + 16;
        let size = self.size;
        let mut lo = at + 1;
        let stop = size.min(at + 1 + RESYNC_SPAN);
        let mut win: Vec<u8> = Vec::new();
        while lo < stop {
            self.read_at(lo, RESYNC_STEP + slack, &mut win)?;
            let m = win.len();
            let limit = ((stop - lo) as usize).min(RESYNC_STEP).min(m);
            for p in 0..limit {
                if let Some((q, order)) = sane(&win, p, m, le) {
                    if lo + q as u64 == size || sane(&win, q, m, order).is_some() {
                        return Ok(Some(lo + p as u64));
                    }
                }
            }
            lo += RESYNC_STEP as u64;
        }
        Ok(None)
    }

    /// pcapng.  `avail`, `base`, `pos`, `need` and `fin` follow the Python reader exactly.
    fn read_pcapng(&mut self, win: &mut Window, head_len: u64) -> io::Result<()> {
        self.format = "pcapng";
        let size = self.size;
        let mut le = true;
        let mut cur: Vec<(u32, f64, f64)> = Vec::new();
        let mut base: u64 = 0;
        let mut pos: u64 = 0;
        let mut avail: u64 = head_len + (CHUNK as u64).min(size - head_len);
        let mut need: u64 = 28;
        let mut fin = false;
        let mut ts: Option<f64> = None;
        let mut problem = false;
        loop {
            while avail - pos >= need {
                let mut h = [0u8; 28];
                let have = 28.min(avail - pos);
                h[..have as usize].copy_from_slice(win.get(base + pos, base + pos + have)?);
                let btype = rd32(&h, 0, le);
                let mut blen = rd32(&h, 4, le) as u64;
                if btype == 0x0A0D_0D0A {
                    let e = if h[8..12] == [0x4d, 0x3c, 0x2b, 0x1a] {
                        true
                    } else if h[8..12] == [0x1a, 0x2b, 0x3c, 0x4d] {
                        false
                    } else {
                        problem = true;
                        break;
                    };
                    blen = rd32(&h, 4, e) as u64;
                    if blen < 28 || blen & 3 != 0 || blen > MAX_BLOCK {
                        problem = true;
                        break;
                    }
                    if pos + blen > avail {
                        break;
                    }
                    let blk = win.get(base + pos, base + pos + blen)?;
                    if blk[blen as usize - 4..] != blk[4..8] {
                        problem = true;
                        break;
                    }
                    le = e;
                    cur.clear();
                    self.sections.push((base + pos, le));
                    for (code, val) in options(blk, 24, blen as usize - 4, le) {
                        if code == 1 && self.comment.is_none() {
                            self.comment = Some(comment(rstrip0(val))).filter(|text| !text.is_empty());
                        } else if code == 2 || code == 3 || code == 4 {
                            let text = fp::printable(rstrip0(val)).replace('?', " ").trim_matches(' ').to_string();
                            match code {
                                2 => self.hw = Some(text),
                                3 => self.os = Some(text),
                                _ => self.app = Some(text),
                            }
                        }
                    }
                    pos += blen;
                    continue;
                }
                if blen < 12 || blen & 3 != 0 || blen > MAX_BLOCK {
                    problem = true;
                    break;
                }
                if pos + blen > avail {
                    break;
                }
                let block = blen as usize;
                {
                    let blk = win.get(base + pos, base + pos + blen)?;
                    if blk[block - 4..] != blk[4..8] {
                        problem = true;
                        break;
                    }
                }
                if btype == 6 {
                    let iface = rd32(&h, 8, le) as usize;
                    if block >= 32 && iface >= cur.len() {
                        self.undescribed += 1;
                    } else if block >= 32 {
                        let t_hi = rd32(&h, 12, le) as u64;
                        let t_lo = rd32(&h, 16, le) as u64;
                        let cap = (rd32(&h, 20, le) as usize).min(block - 32);
                        let wlen = rd32(&h, 24, le) as usize;
                        let (lt, mult, offs) = cur[iface];
                        let t = ((t_hi << 32) | t_lo) as f64 * mult + offs;
                        ts = Some(t);
                        let blk = win.get(base + pos, base + pos + blen)?;
                        self.packet(blk, 28..28 + cap, wlen.max(cap) as u64, t, lt, base + pos)?;
                        let tail = 28 + ((cap + 3) & !3);
                        if tail + 8 <= block {
                            let blk = win.get(base + pos, base + pos + blen)?;
                            self.dropped(0, blk, tail, block - 4, le, &EPB_DROPS);
                        }
                    }
                } else if btype == 4 {
                    let blk = win.get(base + pos, base + pos + blen)?;
                    for (kind, val) in options(blk, 8, block - 4, le) {
                        self.resolved(kind, val);
                    }
                } else if btype == 5 {
                    let blk = win.get(base + pos, base + pos + blen)?;
                    self.dropped(1, blk, 20, block - 4, le, &ISB_DROPS);
                } else if btype == 1 {
                    let lt = rd16(&h, 8, le) as u32;
                    let snaplen = rd32(&h, 12, le);
                    let mut mult = 1e-6;
                    let mut offs = 0.0f64;
                    let blk = win.get(base + pos, base + pos + blen)?;
                    for (code, val) in options(blk, 16, block - 4, le) {
                        if code == 9 && !val.is_empty() {
                            let v = val[0];
                            if v & 0x80 != 0 {
                                let e = (v & 0x7F) as u32;
                                mult = if e <= 62 { 1.0 / (1u64 << e) as f64 } else { 1e-6 };
                            } else {
                                mult = if v <= 18 { 1.0 / 10u64.pow(v as u32) as f64 } else { 1e-6 };
                            }
                        } else if code == 14 && val.len() >= 8 {
                            let raw = [val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]];
                            offs = (if le { i64::from_le_bytes(raw) } else { i64::from_be_bytes(raw) }) as f64;
                        } else if code == 2 && self.interfaces.len() < 32 {
                            let name = fp::printable(rstrip0(val));
                            if !name.is_empty() && !self.interfaces.contains(&name) {
                                self.interfaces.push(name);
                            }
                        }
                    }
                    cur.push((lt, mult, offs));
                    self.ifaces.push((self.sections.len() - 1, lt, mult, offs));
                    if !self.linktypes.contains(&lt) {
                        self.linktypes.push(lt);
                    }
                    if snaplen > self.snaplen {
                        self.snaplen = snaplen;
                    }
                } else if btype == 3 {
                    if block >= 16 && cur.is_empty() {
                        self.undescribed += 1;
                    } else if block >= 16 {
                        let wl = rd32(&h, 8, le) as usize;
                        let cap = wl.min(block - 16);
                        let t = *ts.get_or_insert(0.0);
                        let blk = win.get(base + pos, base + pos + blen)?;
                        self.packet(blk, 12..12 + cap, wl as u64, t, cur[0].0, base + pos)?;
                    }
                } else if btype == 2 && block >= 32 {
                    let ifid = rd16(&h, 8, le) as usize;
                    if ifid >= cur.len() {
                        self.undescribed += 1;
                    } else {
                        let t_hi = rd32(&h, 12, le) as u64;
                        let t_lo = rd32(&h, 16, le) as u64;
                        let cap = (rd32(&h, 20, le) as usize).min(block - 32);
                        let wl = rd32(&h, 24, le) as usize;
                        let (lt, mult, offs) = cur[ifid];
                        let t = ((t_hi << 32) | t_lo) as f64 * mult + offs;
                        ts = Some(t);
                        let blk = win.get(base + pos, base + pos + blen)?;
                        self.packet(blk, 28..28 + cap, wl.max(cap) as u64, t, lt, base + pos)?;
                    }
                }
                pos += blen;
            }
            if problem {
                let at = base + pos;
                let found = if self.sections.is_empty() { None } else { self.resync_pcapng(at, le)? };
                let Some(found) = found else {
                    self.truncated = true;
                    self.warnings.push(format!("damaged after packet {}", self.pkt_flow.len()));
                    break;
                };
                self.damaged += 1;
                self.skipped += found - at;
                base = found;
                pos = 0;
                avail = (CHUNK as u64).min(size - found);
                need = 28;
                fin = false;
                problem = false;
                continue;
            }
            if fin {
                if avail - pos > 0 {
                    if avail - pos >= 28 {
                        let h = win.get(base + pos, base + pos + 28)?;
                        let btype = rd32(h, 0, le);
                        let blen = rd32(h, 4, le) as u64;
                        let iface = rd32(h, 8, le) as usize;
                        if btype == 6 && blen >= 32 && iface < cur.len() {
                            let t_hi = rd32(h, 12, le) as u64;
                            let t_lo = rd32(h, 16, le) as u64;
                            let cap = (rd32(h, 20, le) as u64).min(blen - 32);
                            let wlen = rd32(h, 24, le) as u64;
                            let (lt, mult, offs) = cur[iface];
                            let t = ((t_hi << 32) | t_lo) as f64 * mult + offs;
                            let blk = win.get(base + pos, base + avail.min(pos + 28 + cap))?;
                            self.packet(blk, 28..blk.len(), wlen.max(cap), t, lt, base + pos)?;
                        }
                    }
                    self.truncated = true;
                    self.warnings.push("cut off mid-packet".to_string());
                }
                break;
            }
            self.tick(base + pos);
            let more = (CHUNK as u64).min(size - (base + avail));
            if more == 0 {
                need = 12;
                fin = true;
            }
            avail = avail - pos + more;
            base += pos;
            pos = 0;
        }
        Ok(())
    }

    /// Add the dropped-packet counters among a block's options: 0 as packets tell it, 1 as the statistics do.
    fn dropped(&mut self, told: usize, blk: &[u8], pos: usize, end: usize, le: bool, codes: &[u16]) {
        for (code, val) in options(blk, pos, end, le) {
            if codes.contains(&code) && val.len() >= 8 {
                let raw = [val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]];
                let count = if le { u64::from_le_bytes(raw) } else { u64::from_be_bytes(raw) };
                self.drops[told] = self.drops[told].saturating_add(count);
            }
        }
    }

    /// Names that a record of a Name Resolution Block gives to an address.
    fn resolved(&mut self, kind: u16, val: &[u8]) {
        let size = match kind {
            1 => 4,
            2 => 16,
            _ => return,
        };
        if val.len() <= size {
            return;
        }
        let mut ip = [0u8; 17];
        ip[0] = if size == 4 { 4 } else { 6 };
        ip[1..1 + size].copy_from_slice(&val[..size]);
        for raw in val[size..].split(|&c| c == 0) {
            let name = fp::hostname(raw);
            if !name.is_empty() {
                self.add_name(ip, name);
            }
        }
    }

    fn write(&mut self, out: &Path) -> io::Result<()> {
        self.tl_flush();
        self.pkt_off.flush()?;
        while let Some((fk, serial)) = self.wait_order.pop_front() {
            if self.wait.get(&fk).map_or(false, |e| e.0 == serial) {
                self.give_up(&fk);
            }
        }
        self.release_all();
        let nf = self.recs.len();
        const COLUMNS: [&str; 38] = [
            "proto.u8",
            "fla.u8",
            "flb.u8",
            "syn.u8",
            "app.u8",
            "mark.u8",
            "ending.u8",
            "fact.u8",
            "ap.u16",
            "bp.u16",
            "tlsv.u16",
            "vlan.u16",
            "retr.u16",
            "a.u32",
            "b.u32",
            "name.u32",
            "ja3.u32",
            "ja3s.u32",
            "ja4.u32",
            "ja4s.u32",
            "ja4h.u32",
            "ja4x.u32",
            "ja4t.u32",
            "ja4ts.u32",
            "ja4ssh.u32",
            "l2.u32",
            "tun.u32",
            "ta.u32",
            "tb.u32",
            "hassh.u32",
            "hasshs.u32",
            "tid.u32",
            "pka.u64",
            "pkb.u64",
            "bya.u64",
            "byb.u64",
            "t0.f64",
            "t1.f64",
        ];
        const BLOCK: usize = 1 << 14;
        let mut files = Vec::with_capacity(COLUMNS.len());
        for name in COLUMNS {
            files.push(File::create(out.join(name))?);
        }
        let mut cols: Vec<Vec<u8>> = (0..COLUMNS.len()).map(|_| Vec::with_capacity(BLOCK * 8)).collect();
        let mut ports = vec![false; 65536];
        for p in SERVER_PORTS {
            ports[p as usize] = true;
        }
        let recs = std::mem::take(&mut self.recs);
        let labels = std::mem::take(&mut self.labels);
        let ssh_flows = std::mem::take(&mut self.ssh);
        let mut ssh_seen: FxMap<(u32, u32, [u64; 4]), u32> = FxMap::default();
        let mut unread: Vec<(u64, u32)> = Vec::new();
        for (fid, r) in recs.iter().enumerate() {
            let mut l2 = 0;
            let swap = if r.l2 {
                let label = &labels[r.label as usize];
                l2 = self.sid(label);
                if let Some(Ok(lt)) = label.strip_prefix(UNREAD).map(|number| number.parse()) {
                    unread.push((r.pk[0], lt));
                }
                false
            } else if r.syn & 3 == 1 || r.syn == 8 {
                false
            } else if r.syn & 3 == 2 || r.syn == 4 {
                true
            } else if to_all(&self.ip_list[r.ip[0] as usize]) != to_all(&self.ip_list[r.ip[1] as usize]) {
                to_all(&self.ip_list[r.ip[0] as usize])
            } else {
                let lo_known = ports[r.plo as usize];
                let hi_known = ports[r.phi as usize];
                if !port_protocol(r.proto) || (lo_known == hi_known && (!lo_known || r.plo == r.phi)) {
                    r.first == 1
                } else if lo_known && hi_known {
                    r.plo < r.phi
                } else {
                    lo_known
                }
            };
            let (x, y) = if swap { (1, 0) } else { (0, 1) };
            let (mut ssh, mut hassh, mut hasshs) = (0, 0, 0);
            if !ssh_flows.is_empty() {
                if let Some(s) = ssh_flows.get(&(fid as u32)) {
                    let key = (fp::mode(&s.hist[x]), fp::mode(&s.hist[y]), [s.n[x], s.n[y], s.ack[x], s.ack[y]]);
                    ssh = match ssh_seen.get(&key) {
                        Some(id) => *id,
                        None => {
                            let id = self.sid(&fp::ja4ssh(&s.hist[x], &s.hist[y], s.n[x], s.n[y], s.ack[x], s.ack[y]));
                            if ssh_seen.len() < MEMO_MAX {
                                ssh_seen.insert(key, id);
                            }
                            id
                        }
                    };
                    if let Some(k) = &s.kex[x] {
                        hassh = self.sid(&hash::hex(&k.0));
                    }
                    if let Some(k) = &s.kex[y] {
                        hasshs = self.sid(&hash::hex(&k.1));
                    }
                }
            }
            let syn = ((r.syn >> x) & 1) | (((r.syn >> y) & 1) << 1);
            let small = [r.proto, r.fl[x], r.fl[y], syn, r.app, r.mark, r.ending(x, y), r.fact];
            for (col, v) in cols[..8].iter_mut().zip(small) {
                col.push(v);
            }
            let (ap, bp) = if swap { (r.phi, r.plo) } else { (r.plo, r.phi) };
            let retr = r.retr.min(0xFFFF) as u16;
            for (col, v) in cols[8..13].iter_mut().zip([ap, bp, r.tlsv, r.vlan, retr]) {
                col.extend_from_slice(&v.to_le_bytes());
            }
            let (ta, tb) = if r.first as usize != x { (r.tb, r.ta) } else { (r.ta, r.tb) };
            let ids = [
                r.ip[x], r.ip[y], r.name, r.ja3, r.ja3s, r.ja4, r.ja4s, r.ja4h, r.ja4x, r.ja4t, r.ja4ts, ssh, l2,
                r.tun, ta, tb, hassh, hasshs, r.tid,
            ];
            for (col, v) in cols[13..32].iter_mut().zip(ids) {
                col.extend_from_slice(&v.to_le_bytes());
            }
            for (col, v) in cols[32..36].iter_mut().zip([r.pk[x], r.pk[y], r.by[x], r.by[y]]) {
                col.extend_from_slice(&v.to_le_bytes());
            }
            cols[36].extend_from_slice(&r.t0.to_le_bytes());
            cols[37].extend_from_slice(&r.t1.to_le_bytes());
            if fid % BLOCK == BLOCK - 1 {
                for (f, col) in files.iter_mut().zip(cols.iter_mut()) {
                    f.write_all(col)?;
                    col.clear();
                }
            }
        }
        for (f, col) in files.iter_mut().zip(cols.iter()) {
            f.write_all(col)?;
        }
        drop(files);
        drop(cols);
        self.recs = recs;

        let mut ips = Vec::with_capacity(self.ip_list.len() * 17);
        for ip in &self.ip_list {
            ips.extend_from_slice(ip);
        }
        fs::write(out.join("ips.bin"), &ips)?;
        fs::write(out.join("strings.txt"), self.string_list.join("\n"))?;

        let n = self.pkt_flow.len();
        write_u32s(&out.join("pkt_flow.u32"), &self.pkt_flow)?;
        let mut ix = vec![0u64; nf + 1];
        for (fid, r) in self.recs.iter().enumerate() {
            ix[fid + 1] = r.pk[0] + r.pk[1];
        }
        for i in 0..nf {
            ix[i + 1] += ix[i];
        }
        let mut cursor: Vec<u64> = ix[..nf].to_vec();
        let mut grouped = vec![0u32; n];
        for (frame, f) in self.pkt_flow.iter().enumerate() {
            let c = &mut cursor[*f as usize];
            grouped[*c as usize] = frame as u32;
            *c += 1;
        }
        write_u32s(&out.join("flow_pk.u32"), &grouped)?;
        let mut raw = Vec::with_capacity(ix.len() * 8);
        for v in &ix {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        fs::write(out.join("flow_ix.u64"), &raw)?;

        let mut keys: Vec<i64> = self.timeline.keys().copied().collect();
        keys.sort_unstable();
        let (mut tk, mut tp, mut tb) = (Vec::new(), Vec::new(), Vec::new());
        for k in &keys {
            let v = self.timeline[k];
            tk.extend_from_slice(&k.to_le_bytes());
            tp.extend_from_slice(&v[0].to_le_bytes());
            tb.extend_from_slice(&v[1].to_le_bytes());
        }
        fs::write(out.join("tl_k.i64"), &tk)?;
        fs::write(out.join("tl_pk.u64"), &tp)?;
        fs::write(out.join("tl_by.u64"), &tb)?;

        let mut lines: Vec<String> = Vec::new();
        for (ip, names) in &self.names {
            for (name, hits) in names {
                lines.push(format!("A\t{}\t{}\t{}", hash::hex(ip), name, hits));
            }
        }
        for (name, q) in &self.queries {
            lines.push(format!("Q\t{}\t{}\t{}", name, q, self.nx.get(name).copied().unwrap_or(0)));
        }
        for (name, x) in &self.nx {
            if !self.queries.contains_key(name) {
                lines.push(format!("Q\t{}\t0\t{}", name, x));
            }
        }
        lines.sort_unstable();
        fs::write(out.join("dns.tsv"), lines.join("\n"))?;
        let names = &self.ask_names;
        let asks: Vec<String> =
            self.asks.iter().map(|&(fid, id)| format!("{}\t{}", fid, names[id as usize - 1])).collect();
        fs::write(out.join("asks.tsv"), asks.join("\n"))?;

        if self.asks_cut != 0 {
            let cut = self.asks_cut;
            self.warnings.push(format!(
                "{} DNS question name{} left out ({} a stream, {} in all)",
                cut,
                plural(cut),
                ASKS_A_STREAM,
                MAX_ASKS
            ));
        }
        if self.names_full {
            self.warnings.push(format!("names kept for {} addresses only", self.names.len()));
        }
        if self.appended != 0 {
            self.warnings.push(format!("{} captures in one file, all read", self.appended + 1));
        }
        if self.undescribed != 0 {
            let count = self.undescribed;
            self.warnings.push(format!("{} packet{} on an undescribed interface skipped", count, plural(count)));
        }
        let dropped = self.drops[0].max(self.drops[1]);
        if dropped != 0 {
            self.warnings.push(format!("{} packet{} dropped by the capture interface", dropped, plural(dropped)));
        }
        if !unread.is_empty() {
            self.warnings.push(unread_said(unread));
        }
        if self.overflow_packets != 0 {
            let (limit, outside) = (self.max_flows, self.overflow_packets);
            self.warnings.push(format!(
                "stream limit {} reached: {} packet{} outside streams",
                limit,
                outside,
                plural(outside)
            ));
        }
        if self.backwards != 0 {
            let (count, step) = (self.backwards, span(self.back_step));
            self.warnings.push(format!(
                "{} packet{} out of time order, largest step back {}",
                count,
                plural(count),
                step
            ));
        }
        if self.damaged != 0 {
            let s = if self.damaged == 1 { "" } else { "s" };
            self.warnings.insert(0, format!("{} damaged spot{}, {} bytes skipped", self.damaged, s, self.skipped));
        }
        fs::write(out.join("meta.json"), self.meta(n, nf))?;
        Ok(())
    }

    fn meta(&self, n: usize, nf: usize) -> String {
        let opt = |v: &Option<String>| v.as_ref().map_or("null".to_string(), |s| json_str(s));
        let mut m = String::from("{");
        m.push_str(&format!("\"format\": {}, \"snaplen\": {}", json_str(self.format), self.snaplen));
        m.push_str(&format!(", \"app\": {}, \"os\": {}, \"hw\": {}", opt(&self.app), opt(&self.os), opt(&self.hw)));
        m.push_str(&format!(", \"comment\": {}", opt(&self.comment)));
        if let Some((le, nanos, hdr)) = self.pcap {
            m.push_str(&format!(
                ", \"endian\": \"{}\", \"nanos\": {}, \"hdr\": {}",
                if le { "<" } else { ">" },
                nanos,
                hdr
            ));
        }
        m.push_str(&format!(", \"damaged\": {}, \"skipped\": {}", self.damaged, self.skipped));
        m.push_str(&format!(", \"dropped\": {}", self.drops[0].max(self.drops[1])));
        m.push_str(&format!(", \"engine\": \"rust\", \"version\": {}", VERSION));
        m.push_str(&format!(
            ", \"packets\": {}, \"bytes\": {}, \"flows\": {}, \"ips\": {}",
            n,
            self.bytes,
            nf,
            self.ip_list.len()
        ));
        m.push_str(&format!(
            ", \"first_ts\": {:?}, \"last_ts\": {:?}, \"truncated\": {}",
            self.first_ts.unwrap_or(0.0),
            self.last_ts.unwrap_or(0.0),
            self.truncated
        ));
        let list = |items: Vec<String>| format!("[{}]", items.join(", "));
        m.push_str(&format!(", \"warnings\": {}", list(self.warnings.iter().map(|w| json_str(w)).collect())));
        m.push_str(&format!(", \"linktypes\": {}", list(self.linktypes.iter().map(|v| v.to_string()).collect())));
        m.push_str(&format!(
            ", \"sections\": {}",
            list(self.sections.iter().map(|(o, le)| format!("[{}, \"{}\"]", o, if *le { "<" } else { ">" })).collect())
        ));
        m.push_str(&format!(
            ", \"ifaces\": {}",
            list(
                self.ifaces
                    .iter()
                    .map(|(s, lt, mult, offs)| format!("[{}, {}, {:?}, {:?}]", s, lt, mult, offs))
                    .collect()
            )
        ));
        m.push_str(&format!(", \"interfaces\": {}", list(self.interfaces.iter().map(|w| json_str(w)).collect())));
        m.push_str(&format!(", \"tl_scale\": {:?}, \"overflow_packets\": {}", self.tl_scale, self.overflow_packets));
        m.push_str(&format!(", \"backwards\": {}, \"back_step\": {:?}}}", self.backwards, self.back_step));
        m
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A capture comment as text: control characters as spaces, the first COMMENT_MAX characters.
fn comment(raw: &[u8]) -> String {
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text.to_string(),
        Err(_) => raw.iter().map(|&c| c as char).collect(),
    };
    let plain: String =
        text.chars().map(|c| if c < ' ' || ('\x7f'..'\u{a0}').contains(&c) { ' ' } else { c }).collect();
    let kept: String = plain.trim_matches(' ').chars().take(COMMENT_MAX).collect();
    kept.trim_matches(' ').to_string()
}

fn rstrip0(mut v: &[u8]) -> &[u8] {
    while let [rest @ .., 0] = v {
        v = rest;
    }
    v
}

/// pcapng option list in [pos, end) -> (code, value) pairs.
fn options(buf: &[u8], mut pos: usize, end: usize, le: bool) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while pos + 4 <= end {
        let (a, b) = ([buf[pos], buf[pos + 1]], [buf[pos + 2], buf[pos + 3]]);
        let (code, ln) = if le {
            (u16::from_le_bytes(a), u16::from_le_bytes(b) as usize)
        } else {
            (u16::from_be_bytes(a), u16::from_be_bytes(b) as usize)
        };
        pos += 4;
        if code == 0 || pos + ln > end {
            break;
        }
        out.push((code, &buf[pos..pos + ln]));
        pos += (ln + 3) & !3;
    }
    out
}

#[inline]
fn rd32(b: &[u8], i: usize, le: bool) -> u32 {
    let v = [b[i], b[i + 1], b[i + 2], b[i + 3]];
    if le {
        u32::from_le_bytes(v)
    } else {
        u32::from_be_bytes(v)
    }
}

#[inline]
fn rd16(b: &[u8], i: usize, le: bool) -> u16 {
    if le {
        u16::from_le_bytes([b[i], b[i + 1]])
    } else {
        u16::from_be_bytes([b[i], b[i + 1]])
    }
}

/// A forward-only window on the file, filled in small steps so that a packet
/// is looked at while its bytes are still in the CPU cache.
struct Window {
    f: File,
    buf: Vec<u8>,
    off: u64,
    len: usize,
    eof: bool,
}

impl Window {
    fn new(f: File) -> Window {
        Window { f, buf: vec![0u8; 2 * STEP], off: 0, len: 0, eof: false }
    }

    /// Bytes [from, to) of the file.  `from` never goes backwards.
    #[inline]
    fn get(&mut self, from: u64, to: u64) -> io::Result<&[u8]> {
        let b = to.wrapping_sub(self.off);
        if from < self.off || b > self.len as u64 {
            return self.refill(from, to);
        }
        Ok(&self.buf[(from - self.off) as usize..b as usize])
    }

    #[cold]
    fn refill(&mut self, from: u64, to: u64) -> io::Result<&[u8]> {
        if from < self.off {
            return Err(io::Error::new(io::ErrorKind::Other, "window moved backwards"));
        }
        let drop = ((from - self.off) as usize).min(self.len);
        let mut skip = from - self.off - drop as u64;
        self.buf.copy_within(drop..self.len, 0);
        self.len -= drop;
        self.off = from - skip;
        if skip > 0 {
            self.f.seek(SeekFrom::Start(from))?;
            self.off = from;
            skip = 0;
        }
        let want = (to - from) as usize;
        while (skip > 0 || self.len < want) && !self.eof {
            if self.buf.len() < self.len + STEP {
                self.buf.resize(self.len + STEP, 0);
            }
            match self.f.read(&mut self.buf[self.len..self.len + STEP]) {
                Ok(0) => self.eof = true,
                Ok(k) => {
                    self.len += k;
                    if skip > 0 {
                        let cut = (skip as usize).min(self.len);
                        self.buf.copy_within(cut..self.len, 0);
                        self.len -= cut;
                        self.off += cut as u64;
                        skip -= cut as u64;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if skip > 0 || self.len < want {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "file shrank while reading"));
        }
        Ok(&self.buf[..want])
    }
}

fn write_u32s(path: &Path, values: &[u32]) -> io::Result<()> {
    let mut f = File::create(path)?;
    let mut raw: Vec<u8> = Vec::with_capacity(1 << 20);
    for part in values.chunks(1 << 18) {
        raw.clear();
        raw.extend(part.iter().flat_map(|v| v.to_le_bytes()));
        f.write_all(&raw)?;
    }
    Ok(())
}

fn scan(path: &str, out: &str, max_flows: usize) -> Result<(), String> {
    let io_err = |e: io::Error| e.to_string();
    let size = fs::metadata(path).map_err(io_err)?.len();
    if size == 0 {
        return Err("empty file".to_string());
    }
    let mut win = Window::new(File::open(path).map_err(io_err)?);
    let head = win.get(0, size.min(24)).map_err(io_err)?.to_vec();
    const MAGICS: [[u8; 4]; 6] = [
        [0xd4, 0xc3, 0xb2, 0xa1],
        [0xa1, 0xb2, 0xc3, 0xd4],
        [0x4d, 0x3c, 0xb2, 0xa1],
        [0xa1, 0xb2, 0x3c, 0x4d],
        [0x34, 0xcd, 0xb2, 0xa1],
        [0xa1, 0xb2, 0xcd, 0x34],
    ];
    let ng = head.len() >= 4 && head[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
    if !(ng || head.len() == 24 && MAGICS.iter().any(|m| head[..4] == *m)) {
        return Err("not a pcap or pcapng file".to_string());
    }
    let dir = PathBuf::from(out);
    fs::create_dir_all(&dir).map_err(io_err)?;
    let pkt_off = File::create(dir.join("pkt_off.u64")).map_err(io_err)?;
    let mut sc = Scanner::new(max_flows.max(16), pkt_off, size, path);
    if ng {
        sc.read_pcapng(&mut win, head.len() as u64).map_err(io_err)?;
    } else {
        sc.read_pcap(&mut win, &head).map_err(io_err)?;
    }
    sc.write(&dir).map_err(io_err)?;
    sc.tick(size);
    std::mem::forget(sc);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: trawl-core scan <capture> <outdir> [--max-flows N]\n       trawl-core search <capture> <scandir> <patterns-file> <out-file> [--limit N]\n       trawl-core digest <capture> <scandir>\n       trawl-core lenses <scandir> <workdir>\n       trawl-core version";
    match args.get(1).map(|s| s.as_str()) {
        Some("scan") if args.len() >= 4 => {
            let mut max_flows = DEFAULT_MAX_FLOWS;
            let mut i = 4;
            while i < args.len() {
                if args[i] == "--max-flows" && i + 1 < args.len() {
                    match args[i + 1].parse::<usize>() {
                        Ok(v) => max_flows = v,
                        Err(_) => {
                            println!("ERR bad --max-flows value");
                            std::process::exit(2);
                        }
                    }
                    i += 2;
                } else {
                    println!("ERR {}", usage);
                    std::process::exit(2);
                }
            }
            match scan(&args[2], &args[3], max_flows) {
                Ok(()) => println!("OK"),
                Err(e) => {
                    println!("ERR {}", e);
                    std::process::exit(2);
                }
            }
        }
        Some("search") if args.len() == 6 || (args.len() == 8 && args[6] == "--limit") => {
            let limit = match args.get(7).map(|v| v.parse::<usize>()) {
                None => content::MAX_HITS,
                Some(Ok(v)) => v,
                Some(Err(_)) => {
                    println!("ERR bad --limit value");
                    std::process::exit(2);
                }
            };
            match content::search(&args[2], &args[3], &args[4], &args[5], limit) {
                Ok((hits, cut)) => println!("OK {} {}", hits, cut as u8),
                Err(e) => {
                    println!("ERR {}", e);
                    std::process::exit(2);
                }
            }
        }
        Some("digest") if args.len() == 4 => match content::digest(&args[2], &args[3]) {
            Ok(()) => println!("OK"),
            Err(e) => {
                println!("ERR {}", e);
                std::process::exit(2);
            }
        },
        Some("lenses") if args.len() == 4 => match lens::lenses(&args[2], &args[3]) {
            Ok(()) => println!("OK"),
            Err(e) => {
                println!("ERR {}", e);
                std::process::exit(2);
            }
        },
        Some("version") => println!("{}", VERSION),
        Some("md5") if args.len() == 3 => println!("{}", hash::md5_hex(&unhex(&args[2]))),
        Some("sha256") if args.len() == 3 => println!("{}", hash::sha256_hex(&unhex(&args[2]))),
        _ => {
            eprintln!("{}", usage);
            std::process::exit(2);
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let digits = |pair: &[u8]| std::str::from_utf8(pair).ok().and_then(|text| u8::from_str_radix(text, 16).ok());
    s.as_bytes().chunks_exact(2).map(|pair| digits(pair).unwrap_or(0)).collect()
}
