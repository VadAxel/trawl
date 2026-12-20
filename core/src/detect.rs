//! Name the application protocol from the first payload of each direction.
//! Mirrors py_func/detect.py line for line; keep the two in step.

pub const HEAD: usize = 320;
pub const LOGIN: u32 = 0x100;

pub const NONE: u32 = 0;
pub const TLS: u32 = 1;
pub const HTTP: u32 = 2;
pub const DNS: u32 = 4;
pub const SMTP: u32 = 5;
pub const FTP: u32 = 6;
pub const POP3: u32 = 7;
pub const IMAP: u32 = 8;
pub const TELNET: u32 = 9;
pub const SMB: u32 = 10;
pub const RDP: u32 = 11;
pub const MYSQL: u32 = 12;
pub const POSTGRES: u32 = 13;
pub const MSSQL: u32 = 14;
pub const LDAP: u32 = 15;
pub const KERBEROS: u32 = 16;
pub const DCERPC: u32 = 17;
pub const VNC: u32 = 18;
pub const REDIS: u32 = 19;
pub const MQTT: u32 = 20;
pub const IRC: u32 = 21;
pub const RTSP: u32 = 22;
pub const SIP: u32 = 23;
pub const SOCKS: u32 = 24;
pub const BITTORRENT: u32 = 25;
pub const RSYNC: u32 = 26;
pub const GIT: u32 = 27;
pub const XMPP: u32 = 28;
pub const AMQP: u32 = 29;
pub const MONGODB: u32 = 30;
pub const X11: u32 = 31;
pub const SUNRPC: u32 = 32;
pub const BGP: u32 = 33;
pub const TNS: u32 = 34;
pub const PPTP: u32 = 35;
pub const STRATUM: u32 = 36;
pub const NETBIOS: u32 = 37;
pub const MDNS: u32 = 38;
pub const LLMNR: u32 = 39;
pub const NBNS: u32 = 40;
pub const NTP: u32 = 41;
pub const DHCP: u32 = 42;
pub const SNMP: u32 = 43;
pub const QUIC: u32 = 44;
pub const STUN: u32 = 45;
pub const DTLS: u32 = 46;
pub const WIREGUARD: u32 = 47;
pub const OPENVPN: u32 = 48;
pub const IKE: u32 = 49;
pub const TFTP: u32 = 50;
pub const SYSLOG: u32 = 51;
pub const SSDP: u32 = 52;
pub const RADIUS: u32 = 53;
pub const NETFLOW: u32 = 54;

const SMTP_PORTS: [usize; 4] = [25, 465, 587, 2525];

/// Protocols whose opening may hand the stream over to TLS.
pub fn hands_over(app: u32) -> bool {
    matches!(app, SMTP | FTP | POP3 | IMAP | RDP | MYSQL | POSTGRES | LDAP | IRC | SOCKS | XMPP)
}
const FTP_PORTS: [usize; 2] = [21, 2121];
const LDAP_OPS: [u8; 11] = [0x42, 0x4A, 0x60, 0x61, 0x63, 0x64, 0x65, 0x66, 0x68, 0x77, 0x78];
const KRB: [u8; 5] = [0x6A, 0x6B, 0x6C, 0x6D, 0x7E];
const NETFLOW_PORTS: [usize; 5] = [2055, 4739, 6343, 9995, 9996];
const RADIUS_PORTS: [usize; 5] = [1645, 1646, 1812, 1813, 3799];
const OPENVPN_RESETS: [u8; 3] = [0x38, 0x40, 0x50];
const MONGO_MAX: usize = 48_000_000;

#[inline]
fn u16be(b: &[u8], p: usize) -> usize {
    ((b[p] as usize) << 8) | b[p + 1] as usize
}

#[inline]
fn u32be(b: &[u8], p: usize) -> usize {
    ((b[p] as usize) << 24) | ((b[p + 1] as usize) << 16) | ((b[p + 2] as usize) << 8) | b[p + 3] as usize
}

#[inline]
fn u32le(b: &[u8], p: usize) -> usize {
    b[p] as usize | ((b[p + 1] as usize) << 8) | ((b[p + 2] as usize) << 16) | ((b[p + 3] as usize) << 24)
}

fn has(b: &[u8], needle: &[u8]) -> bool {
    b.len() >= needle.len() && b.windows(needle.len()).any(|w| w == needle)
}

fn upper(b: &[u8]) -> Vec<u8> {
    b.to_ascii_uppercase()
}

/// The first line, without its line end.
fn line(b: &[u8]) -> &[u8] {
    match b.iter().position(|&x| x == b'\n') {
        None => b,
        Some(i) => {
            if i > 0 && b[i - 1] == 13 {
                &b[..i - 1]
            } else {
                &b[..i]
            }
        }
    }
}

/// Outer BER element at 0 -> (header length, content length) or (0, 0).
fn ber(b: &[u8], m: usize) -> (usize, usize) {
    if m < 2 {
        return (0, 0);
    }
    let k = b[1];
    if k < 0x80 {
        return (2, k as usize);
    }
    if k == 0x81 && m >= 3 {
        return (3, b[2] as usize);
    }
    if k == 0x82 && m >= 4 {
        return (4, u16be(b, 2));
    }
    if k == 0x84 && m >= 6 {
        return (6, u32be(b, 2));
    }
    (0, 0)
}

/// RTSP, SIP or HTTP if the first line is a request or status line of one of them.
fn request_line(b: &[u8]) -> u32 {
    let l = line(b);
    if l.starts_with(b"HTTP/1.") || l.starts_with(b"PRI * HTTP/2") {
        return HTTP;
    }
    if l.starts_with(b"RTSP/1.") {
        return RTSP;
    }
    if l.starts_with(b"SIP/2.0 ") {
        return SIP;
    }
    if l.len() < 12 || !(65..=90).contains(&l[0]) {
        return NONE;
    }
    if l.ends_with(b" HTTP/1.1") || l.ends_with(b" HTTP/1.0") {
        return HTTP;
    }
    if l.ends_with(b" RTSP/1.0") {
        return RTSP;
    }
    if l.ends_with(b" SIP/2.0") {
        return SIP;
    }
    NONE
}

/// A DNS message of n bytes by its content: sane flags, 1 to 4 questions, a first name up to type and class.
fn dns(b: &[u8], m: usize, n: usize) -> bool {
    if m < 17 {
        return false;
    }
    let flags = u16be(b, 2);
    let op = flags & 0x7800;
    let qd = u16be(b, 4);
    if flags & 0x0040 != 0 || flags & 0x000F > 10 || (op != 0 && op != 0x2000 && op != 0x2800) || !(1..=4).contains(&qd)
    {
        return false;
    }
    if flags & 0x8000 == 0 {
        if flags & 0x028F != 0 {
            return false;
        }
        if op == 0 && (flags & 0x0400 != 0 || u16be(b, 6) != 0 || u16be(b, 8) != 0 || u16be(b, 10) > 2) {
            return false;
        }
    }
    let mut p = 12;
    while b[p] != 0 {
        let ln = b[p] as usize;
        if ln > 63 || p + ln > 265 || p + ln + 6 > m || !b[p + 1..p + 1 + ln].iter().all(|x| (0x21..=0x7E).contains(x))
        {
            return false;
        }
        p += ln + 1;
    }
    if u16be(b, p + 1) == 0 || ![1usize, 3, 255].contains(&u16be(b, p + 3)) {
        return false;
    }
    let records = u16be(b, 6) + u16be(b, 8) + u16be(b, 10);
    let need = p + 5 * qd + 11 * records;
    if qd == 1 && records == 0 {
        n == need
    } else {
        n >= need
    }
}

/// The BER element at q ends at or before stop.
fn within(b: &[u8], m: usize, q: usize, stop: usize) -> bool {
    let (h, ln) = ber(&b[q..], m - q);
    h > 0 && q + h + ln <= stop
}

/// An OP_MSG or OP_QUERY header of a message that is longer than its first segment.
fn mongo_goes_on(b: &[u8], m: usize) -> bool {
    let size = u32le(b, 0);
    if m < 25 || size > MONGO_MAX {
        return false;
    }
    let op = u32le(b, 12);
    if op == 2013 {
        return u32le(b, 16) & 0xFFFE_FFFC == 0 && b[20] == 0 && 5 <= u32le(b, 21) && u32le(b, 21) + 21 <= size;
    }
    op == 2004 && u32le(b, 16) < 256 && (97..=122).contains(&(b[20] | 0x20))
}

/// OpenVPN's replay protection at p: a packet id from 1 to 255, then a time between 2004 and 2038.
fn replay_stamp(b: &[u8], p: usize) -> bool {
    b[p] == 0 && b[p + 1] == 0 && b[p + 2] == 0 && b[p + 3] != 0 && (0x40..0x80).contains(&b[p + 4])
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

/// An OpenVPN hard reset of n bytes by its fields: plain, with tls-auth or with tls-crypt.
fn openvpn_reset(b: &[u8], m: usize, n: usize) -> bool {
    if m < 14 {
        return false;
    }
    let c = b[0];
    if c == 0x50 {
        return n > 54 && replay_stamp(b, 9);
    }
    if n > m {
        return false;
    }
    let (plain, tail) = if c == 0x38 {
        (14, zero(&b[n - 5..n]))
    } else {
        (26, n >= 26 && b[n - 17] == 1 && zero(&b[n - 16..n - 12]) && zero(&b[n - 4..n]))
    };
    if n == plain {
        return tail;
    }
    if tail && n >= plain + 8 && [20usize, 32, 64].contains(&(n - plain - 8)) && replay_stamp(b, n - plain + 1) {
        return true;
    }
    n == plain + 40 && replay_stamp(b, 9)
}

/// RADIUS attributes that end with the packet: 0 no, 1 yes, 2 yes and one of them names the NAS.
fn radius(b: &[u8], m: usize, n: usize) -> u8 {
    let mut p = 20;
    let mut got = 1;
    while p < n {
        if p + 2 > m {
            return if n > m { got } else { 0 };
        }
        let t = b[p];
        if t == 0 || b[p + 1] < 2 {
            return 0;
        }
        if t == 4 || t == 32 || t == 95 {
            got = 2;
        }
        p += b[p + 1] as usize;
    }
    if p == n {
        got
    } else {
        0
    }
}

/// QUIC variable-length integer at p -> (value, position after it), or None past the head.
fn varint(b: &[u8], m: usize, p: usize) -> Option<(usize, usize)> {
    if p >= m || p + (1 << (b[p] >> 6)) > m {
        return None;
    }
    let end = p + (1 << (b[p] >> 6));
    let mut v = (b[p] & 0x3F) as usize;
    for &x in &b[p + 1..end] {
        v = (v << 8) | x as usize;
    }
    Some((v, end))
}

/// Another long header of the same QUIC version begins at p.
fn long_again(b: &[u8], m: usize, p: usize) -> bool {
    p + 5 <= m && b[p] & 0x80 != 0 && b[p + 1..p + 5] == b[1..5]
}

/// A QUIC long header (0 Initial, 1 0-RTT, 2 Handshake, 3 Retry) whose lengths fit the datagram.
fn quic_long(b: &[u8], m: usize, n: usize, kind: u8) -> bool {
    let mut p = 6 + b[5] as usize;
    if p >= m || b[p] > 20 {
        return false;
    }
    p += 1 + b[p] as usize;
    if kind == 3 {
        return n >= p + 16;
    }
    if kind == 0 {
        let Some((token, next)) = varint(b, m, p) else { return n > m };
        p = next + token;
    }
    let Some((ln, p)) = varint(b, m, p) else { return n > m };
    let end = p + ln;
    ln >= 20 && end <= n && (kind != 0 || n >= 1200 || end == n || long_again(b, m, end))
}

/// An IRC server line: ':host NOTICE ...' or ':host 001 ...'.
fn irc_server(b: &[u8]) -> bool {
    let mut part = line(b).splitn(3, |&x| x == b' ');
    let (Some(host), Some(word), Some(_)) = (part.next(), part.next(), part.next()) else { return false };
    host.len() >= 2 && (word == b"NOTICE" || (word.len() == 3 && word.iter().all(u8::is_ascii_digit)))
}

/// First payload of one direction of a TCP flow: `b` is its first HEAD bytes, `n` its length.
pub fn tcp(b: &[u8], n: usize, sp: usize, dp: usize) -> u32 {
    let m = b.len();
    if m < 3 {
        return NONE;
    }
    let c = b[0];

    if b.starts_with(b"220 ") || b.starts_with(b"220-") {
        let l = line(b).to_ascii_lowercase();
        if has(&l, b"ftp") {
            return FTP;
        }
        if has(&l, b"smtp") {
            return SMTP;
        }
        if FTP_PORTS.contains(&sp) || FTP_PORTS.contains(&dp) {
            return FTP;
        }
        if SMTP_PORTS.contains(&sp) || SMTP_PORTS.contains(&dp) {
            return SMTP;
        }
        return NONE;
    }
    if b.starts_with(b"+OK") {
        if sp == 110 || dp == 110 {
            return POP3;
        }
        if sp == 6379 || dp == 6379 {
            return REDIS;
        }
        return if m > 4 && b[3] == 0x20 { POP3 } else { NONE };
    }
    if b.starts_with(b"* OK") || b.starts_with(b"* PREAUTH") || b.starts_with(b"* BYE") {
        return IMAP;
    }
    if c.is_ascii_alphabetic() {
        let up = upper(&b[..m.min(16)]);
        if up.starts_with(b"EHLO ") || up.starts_with(b"HELO ") || up.starts_with(b"LHLO ") {
            return SMTP;
        }
        if up.starts_with(b"USER ") {
            let l = line(b);
            if has(l, b" :") || l.split(|&x| x == b' ').filter(|word| !word.is_empty()).count() >= 5 {
                return IRC;
            }
            return if sp == 110 || dp == 110 { POP3 } else { FTP };
        }
        if up.starts_with(b"PASS ") {
            let lines = upper(b);
            if has(&lines, b"\nNICK ") || has(&lines, b"\nUSER ") {
                return IRC;
            }
        }
        if up.starts_with(b"AUTH TLS")
            || up.starts_with(b"AUTH SSL")
            || up.starts_with(b"FEAT\r")
            || up.starts_with(b"SYST\r")
        {
            return FTP;
        }
        if up.starts_with(b"CAPA\r") {
            return POP3;
        }
        if up.starts_with(b"NICK ") || up.starts_with(b"CAP LS") || up.starts_with(b"CAP REQ") {
            return IRC;
        }
        if b.starts_with(b"RFB 0") {
            return VNC;
        }
        if b.starts_with(b"AMQP") && m >= 8 && b[4] <= 3 {
            return AMQP;
        }
        let got = request_line(b);
        if got != NONE {
            return got;
        }
        if c == 0x6C && m >= 12 && b[1] == 0 && b[2] == 11 && b[3] == 0 {
            return X11;
        }
        if c == 0x42 && m >= 12 && b[1] == 0 && b[2] == 0 && b[3] == 11 {
            return X11;
        }
    }
    if c == 0x3A && irc_server(b) {
        return IRC;
    }
    if b.starts_with(b"@RSYNCD:") {
        return RSYNC;
    }
    if b.starts_with(b"\x13BitTorrent protocol") {
        return BITTORRENT;
    }
    if c == 0x3C
        && (b.starts_with(b"<?xml") || b.starts_with(b"<stream:stream"))
        && (has(b, b"jabber") || has(b, b"stream:stream"))
    {
        return XMPP;
    }
    if m >= 8 && &b[4..8] == b"git-" && b[..4].iter().all(|&x| (48..=57).contains(&x) || (97..=102).contains(&x)) {
        return GIT;
    }
    if c == 0x2A && (49..=57).contains(&b[1]) && has(&b[..m.min(8)], b"\r\n$") {
        return REDIS | if has(&upper(&b[..m.min(40)]), b"\r\nAUTH\r\n") { LOGIN } else { 0 };
    }
    if c == 0x7B && (has(b, b"\"mining.") || (has(b, b"\"method\"") && has(b, b"\"login\""))) {
        return STRATUM;
    }

    if m >= 19 && (u16be(b, 0) + 2 >= n || u16be(b, 0) + 16 <= n) && dns(&b[2..], m - 2, u16be(b, 0)) {
        return DNS;
    }
    if c == 0xFF && (0xFB..=0xFE).contains(&b[1]) && b[2] < 0x40 {
        return TELNET;
    }
    if (0x14..=0x17).contains(&c) && m >= 5 && b[1] == 3 && b[2] <= 4 && u16be(b, 3) > 0 && u16be(b, 3) <= 0x4800 {
        return TLS;
    }
    if m >= 8 && c == 0 && (&b[4..8] == b"\xffSMB" || &b[4..8] == b"\xfeSMB") {
        return SMB;
    }
    if c == 0x81 && n == 72 && b[1] == 0 {
        return NETBIOS;
    }
    if c == 3 && m >= 11 && b[1] == 0 && u16be(b, 2) == n && b[5] == 0xE0 && b[4] as usize + 5 == n {
        if has(b, b"Cookie: mstshash=")
            || sp == 3389
            || dp == 3389
            || (19 <= n && n <= m && b[n - 8] == 1 && b[n - 6] == 8 && b[n - 5] == 0)
        {
            return RDP;
        }
        return NONE;
    }
    if m >= 7
        && b[3] == 0
        && b[4] == 10
        && (48..=57).contains(&b[5])
        && (b[0] as usize | ((b[1] as usize) << 8) | ((b[2] as usize) << 16)) + 4 == n
    {
        return MYSQL;
    }
    if m >= 8
        && u32be(b, 0) == n
        && (&b[4..8] == b"\x00\x03\x00\x00" || &b[4..8] == b"\x04\xd2\x16\x2f" || &b[4..8] == b"\x04\xd2\x16\x30")
    {
        return POSTGRES;
    }
    if c == 0x12 && m >= 8 && b[1] == 1 && u16be(b, 2) == n && b[4] == 0 && b[5] == 0 {
        return MSSQL;
    }
    if c == 0x30 {
        let (h, ln) = ber(b, m);
        if h != 0 && h + ln >= n && m >= h + 3 && b[h] == 2 && (1..=4).contains(&b[h + 1]) {
            let q = h + 2 + b[h + 1] as usize;
            if q < m && LDAP_OPS.contains(&b[q]) && (h + ln == n || within(b, m, q, h + ln)) {
                return LDAP | if b[q] == 0x60 && simple_bind(b, m, q) { LOGIN } else { 0 };
            }
        }
    }
    if m >= 6 && KRB.contains(&b[4]) && u32be(b, 0) + 4 >= n {
        let (h, ln) = ber(&b[4..], m - 4);
        if h != 0 && h + ln == u32be(b, 0) && m > 4 + h && b[4 + h] == 0x30 {
            return KERBEROS;
        }
    }
    if c == 5
        && m >= 16
        && b[1] <= 1
        && [0u8, 2, 11, 12, 14, 15].contains(&b[2])
        && b[4] == 0x10
        && b[5] == 0
        && b[6] == 0
        && b[7] == 0
        && 16 <= (b[8] as usize | ((b[9] as usize) << 8))
        && (b[8] as usize | ((b[9] as usize) << 8)) <= n
    {
        return DCERPC;
    }
    if c == 5 && n == m && n == 2 + b[1] as usize && (1..=4).contains(&b[1]) && b[2..n].iter().all(|&x| x <= 2) {
        return SOCKS;
    }
    if c == 4
        && b[1] == 1
        && (9..=64).contains(&n)
        && n == m
        && b[n - 1] == 0
        && b[8..n - 1].iter().all(|&x| (0x20..=0x7E).contains(&x))
    {
        return SOCKS;
    }
    if c == 0x10 {
        let q = if b[1] & 0x80 != 0 { 3 } else { 2 };
        if m >= q + 10 && b[q] == 0 && b[q + 1] == 4 && &b[q + 2..q + 6] == b"MQTT" {
            return MQTT | if b[q + 7] & 0x40 != 0 { LOGIN } else { 0 };
        }
        if m >= q + 12 && b[q] == 0 && b[q + 1] == 6 && &b[q + 2..q + 8] == b"MQIsdp" {
            return MQTT | if b[q + 9] & 0x40 != 0 { LOGIN } else { 0 };
        }
    }
    if m >= 16
        && u32le(b, 0) >= n
        && [1usize, 2004, 2010, 2011, 2012, 2013].contains(&u32le(b, 12))
        && (u32le(b, 0) == n || mongo_goes_on(b, m))
    {
        return MONGODB;
    }
    if m >= 28
        && c & 0x80 != 0
        && (u32be(b, 0) & 0x7FFF_FFFF) + 4 == n
        && u32be(b, 8) == 0
        && u32be(b, 12) == 2
        && (100000..=100400).contains(&u32be(b, 16))
    {
        return SUNRPC;
    }
    if m >= 19 && b[..16].iter().all(|&x| x == 0xFF) && (1..=5).contains(&b[18]) && (19..=4096).contains(&u16be(b, 16))
    {
        return BGP;
    }
    if m >= 10
        && u16be(b, 0) == n
        && b[2] == 0
        && b[3] == 0
        && b[4] == 1
        && (has(b, b"(DESCRIPTION") || has(b, b"(CONNECT_DATA"))
    {
        return TNS;
    }
    if m >= 12 && u16be(b, 0) == n && u32be(b, 4) == 0x1A2B_3C4D {
        return PPTP;
    }
    if n >= 16
        && u16be(b, 0) + 2 == n
        && OPENVPN_RESETS.contains(&b[2])
        && (sp == 1194 || dp == 1194 || openvpn_reset(&b[2..], m - 2, n - 2))
    {
        return OPENVPN;
    }
    NONE
}

/// LDAP bindRequest at q with a name and a simple (cleartext) password.
fn simple_bind(b: &[u8], m: usize, mut q: usize) -> bool {
    q += 1;
    if q >= m {
        return false;
    }
    let k = b[q];
    q += if k < 0x80 { 1 } else { 1 + (k & 0x7F) as usize };
    if q + 5 > m || b[q] != 2 || b[q + 1] != 1 || b[q + 3] != 4 || b[q + 4] >= 0x80 {
        return false;
    }
    let dn = b[q + 4] as usize;
    q += 5 + dn;
    dn > 0 && q + 2 <= m && b[q] == 0x80 && b[q + 1] > 0
}

/// First payload of one direction of a UDP flow.
pub fn udp(b: &[u8], n: usize, sp: usize, dp: usize) -> u32 {
    let m = b.len();
    if m < 4 {
        return NONE;
    }
    let c = b[0];
    if dns(b, m, n) {
        return DNS;
    }
    if n >= 240 && m >= 240 && (c == 1 || c == 2) && b[1] == 1 && b[2] == 6 && &b[236..240] == b"\x63\x82\x53\x63" {
        return DHCP;
    }
    if m >= 8 && n >= 20 && c & 0xC0 == 0 && u32be(b, 4) == 0x2112_A442 && u16be(b, 2) + 20 == n {
        return STUN;
    }
    if c & 0xC0 == 0xC0 && m >= 6 && b[5] <= 20 {
        let v = u32be(b, 1);
        if v == 1 || v == 0x6B33_43CF {
            if quic_long(b, m, n, ((c >> 4) + if v == 1 { 0 } else { 3 }) & 3) {
                return QUIC;
            }
        } else if v >> 8 == 0xFF_0000 || v & 0xFFFF_FF00 == 0x5130_3000 || v & 0xFFFF_FFF0 == 0xFACE_B000 {
            return QUIC;
        }
    }
    if m >= 13
        && c & 0x09 == 0x09
        && c & 0x80 == 0
        && b[9] == 0x51
        && b[10] == 0x30
        && (48..=57).contains(&b[11])
        && (48..=57).contains(&b[12])
    {
        return QUIC;
    }
    if (20..=25).contains(&c) && m >= 13 && b[1] == 0xFE && (b[2] == 0xFF || b[2] == 0xFD || b[2] == 0xFC) {
        return DTLS;
    }
    if b[1] == 0
        && b[2] == 0
        && b[3] == 0
        && ((c == 1 && n == 148)
            || (c == 2 && n == 92)
            || (c == 3 && n == 64)
            || (c == 4 && n >= 32 && n % 16 == 0 && m >= 16 && b[12..16] == [0, 0, 0, 0]))
    {
        return WIREGUARD;
    }
    if (n == 48 || ((sp == 123 || dp == 123) && n >= 48))
        && (1..=4).contains(&((c >> 3) & 7))
        && (1..=5).contains(&(c & 7))
        && (sp == 123 || dp == 123 || (b[1] <= 16 && b[2] <= 17 && (b[3] == 0 || b[3] >= 0xE0)))
    {
        return NTP;
    }
    if c == 0x30 {
        let (h, ln) = ber(b, m);
        if h != 0
            && h + ln == n
            && m >= h + 4
            && b[h] == 2
            && b[h + 1] == 1
            && (b[h + 2] == 0 || b[h + 2] == 1 || b[h + 2] == 3)
            && (b[h + 3] == 4 || b[h + 3] == 0x30)
        {
            return SNMP;
        }
    }
    if (65..=90).contains(&c) {
        if b.starts_with(b"M-SEARCH ") || b.starts_with(b"NOTIFY * ") || b.starts_with(b"HTTP/1.1 ") {
            return SSDP;
        }
        if request_line(b) == SIP {
            return SIP;
        }
    }
    if c == 0x3C
        && m >= 5
        && (48..=57).contains(&b[1])
        && (b[2] == 0x3E
            || ((48..=57).contains(&b[2]) && (b[3] == 0x3E || ((48..=57).contains(&b[3]) && b[4] == 0x3E))))
    {
        return SYSLOG;
    }
    if c == 0x64
        && (b.starts_with(b"d1:ad2:id20:")
            || b.starts_with(b"d1:rd2:id20:")
            || b.starts_with(b"d2:ip")
            || (b.starts_with(b"d1:") && has(b, b"1:y1:")))
    {
        return BITTORRENT;
    }
    if n >= 28 && m >= 28 {
        let o = if (sp == 4500 || dp == 4500) && u32be(b, 0) == 0 && m >= 32 { 4 } else { 0 };
        if (b[o + 17] == 0x10 || b[o + 17] == 0x20) && u32be(b, o + 24) + o == n {
            return IKE;
        }
    }
    if OPENVPN_RESETS.contains(&c) && (sp == 1194 || dp == 1194 || openvpn_reset(b, m, n)) {
        return OPENVPN;
    }
    if c == 0 && (b[1] == 1 || b[1] == 2) && 6 <= n && n <= m && b[n - 1] == 0 {
        let low = b[..n].to_ascii_lowercase();
        if low.ends_with(b"\x00octet\x00") || low.ends_with(b"\x00netascii\x00") || has(&low, b"\x00octet\x00") {
            return TFTP;
        }
    }
    if n >= 20 && [1u8, 2, 3, 4, 5, 11, 12, 13].contains(&c) && u16be(b, 2) == n && n <= 4096 {
        let got = radius(b, m, n);
        if got != 0 && (RADIUS_PORTS.contains(&sp) || RADIUS_PORTS.contains(&dp) || (got == 2 && (c == 1 || c == 4))) {
            return RADIUS;
        }
    }
    if KRB.contains(&c) {
        let (h, ln) = ber(b, m);
        if h != 0 && h + ln == n && n >= 20 && m > h && b[h] == 0x30 {
            return KERBEROS;
        }
    }
    if c == 0 && n >= 20 {
        if b[1] == 5 && (1..=30).contains(&u16be(b, 2)) && n == 24 + 48 * u16be(b, 2) {
            return NETFLOW;
        }
        if b[1] == 10 && u16be(b, 2) == n {
            return NETFLOW;
        }
        if b[1] == 9 && u16be(b, 2) >= 1 && (NETFLOW_PORTS.contains(&sp) || NETFLOW_PORTS.contains(&dp)) {
            return NETFLOW;
        }
    }
    if n >= 24 && m >= 16 && u32be(b, 4) == 0 && u32be(b, 8) == 2 && (100000..=100400).contains(&u32be(b, 12)) {
        return SUNRPC;
    }
    NONE
}
