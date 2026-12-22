//! Name the application protocol from the first payload of each direction.
//! Mirrors py_func/detect.py line for line; keep the two in step.

pub const HEAD: usize = 320;
pub const LOGIN: u32 = 0x100;
pub const SSL2: u32 = 0x200;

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
pub const MODBUS: u32 = 55;
pub const DNP3: u32 = 56;
pub const S7COMM: u32 = 57;
pub const IEC104: u32 = 58;
pub const ENIP: u32 = 59;
pub const BACNET: u32 = 60;
pub const DHCPV6: u32 = 61;
pub const SFLOW: u32 = 62;
pub const RTMP: u32 = 63;
pub const PJL: u32 = 64;
pub const FTP_DATA: u32 = 65;
pub const RTP: u32 = 66;

const SMTP_PORTS: [usize; 4] = [25, 465, 587, 2525];

pub const EXECUTABLE: u8 = 1;
pub const MISFIT: u8 = 2;
pub const CERTNAME: u8 = 4;
pub const EXPIRED: u8 = 8;
pub const NXDOMAIN: u8 = 16;
pub const ROAST: u8 = 32;
pub const DENIED: u8 = 64;
pub const OTHER: u8 = 1;
pub const PROGRAM: u8 = 2;
pub const SHOWN: u8 = 3;
const LOGON_FAILURE: usize = 0xC000_006D;
const CLOCK_SET: f64 = 100_000_000.0;
const PROGRAM_TYPES: [&[u8]; 5] =
    [b"octet-stream", b"x-msdownload", b"x-msdos-program", b"x-dosexec", b"portable-executable"];
const SHOWN_TYPES: [&[u8]; 4] = [b"text/", b"image/", b"audio/", b"video/"];
const MACHO: [&[u8]; 4] = [b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"];
const ARCHIVES: [&[u8]; 4] = [b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MSCF\0\0\0\0"];
const ASKS_LOGIN: [&[u8]; 2] = [b"\nwww-authenticate:", b"\nproxy-authenticate:"];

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
const MODBUS_FUNCTIONS: [u8; 8] = [1, 2, 3, 4, 5, 6, 15, 16];
const MODBUS_KNOWN: [u8; 12] = [7, 8, 11, 12, 17, 20, 21, 22, 23, 24, 43, 90];
const IEC104_CONTROL: [u8; 6] = [0x07, 0x0B, 0x13, 0x23, 0x43, 0x83];
const ENIP_COMMANDS: [u8; 7] = [0x04, 0x63, 0x64, 0x65, 0x66, 0x6F, 0x70];
const ENIP_STATUS: [usize; 7] = [0, 1, 2, 3, 0x64, 0x65, 0x69];
const IRC_WORDS: [&[u8]; 9] = [b"PRIVMSG", b"NOTICE", b"JOIN", b"PART", b"QUIT", b"NICK", b"MODE", b"KICK", b"TOPIC"];
const REDIS_TYPED: [&[u8]; 31] = [
    b"PING",
    b"INFO",
    b"AUTH",
    b"SELECT",
    b"CONFIG",
    b"KEYS",
    b"SET",
    b"DEL",
    b"EXISTS",
    b"ECHO",
    b"DBSIZE",
    b"FLUSHALL",
    b"FLUSHDB",
    b"SAVE",
    b"MONITOR",
    b"CLIENT",
    b"COMMAND",
    b"QUIT",
    b"HELLO",
    b"MGET",
    b"EXPIRE",
    b"TTL",
    b"INCR",
    b"LPUSH",
    b"SLAVEOF",
    b"REPLICAOF",
    b"MODULE",
    b"EVAL",
    b"SCAN",
    b"TYPE",
    b"HGETALL",
];

#[inline]
fn u16be(b: &[u8], p: usize) -> usize {
    ((b[p] as usize) << 8) | b[p + 1] as usize
}

#[inline]
fn u32be(b: &[u8], p: usize) -> usize {
    ((b[p] as usize) << 24) | ((b[p + 1] as usize) << 16) | ((b[p + 2] as usize) << 8) | b[p + 3] as usize
}

#[inline]
fn u16le(b: &[u8], p: usize) -> usize {
    b[p] as usize | ((b[p + 1] as usize) << 8)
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

/// An IRC line with its sender: ':host NOTICE ...', ':host 001 ...' or ':nick!user@host JOIN ...'.
fn irc_server(b: &[u8]) -> bool {
    let mut part = line(b).splitn(3, |&x| x == b' ');
    let (Some(host), Some(word), Some(_)) = (part.next(), part.next(), part.next()) else { return false };
    host.len() >= 2
        && (word == b"NOTICE"
            || (word.len() == 3 && word.iter().all(u8::is_ascii_digit))
            || (IRC_WORDS.contains(&word) && host.contains(&b'!') && host.contains(&b'@')))
}

fn irc_port(port: usize) -> bool {
    (6660..=6669).contains(&port) || port == 7000
}

/// The first word of an upper-cased line.
fn first_word(up: &[u8]) -> &[u8] {
    let end = up.iter().position(|x| matches!(x, b' ' | b'\r' | b'\n')).unwrap_or(up.len());
    &up[..end]
}

/// An SSLv2 ClientHello whose three lengths add up to its record.
fn ssl2_hello(b: &[u8], m: usize, n: usize) -> bool {
    if m < 11 || b[0] & 0x80 == 0 || (u16be(b, 0) & 0x7FFF) + 2 != n || b[2] != 1 {
        return false;
    }
    let (version, ciphers, session, challenge) = (u16be(b, 3), u16be(b, 5), u16be(b, 7), u16be(b, 9));
    (version == 2 || (0x0300..=0x0303).contains(&version))
        && ciphers > 0
        && ciphers % 3 == 0
        && (session == 0 || session == 16)
        && (16..=32).contains(&challenge)
        && 11 + ciphers + session + challenge == n
}

/// A Modbus/TCP message: on its port by the header, elsewhere also by the size of its function.
fn modbus(b: &[u8], m: usize, n: usize, home: bool) -> bool {
    if m < 9 || b[2] != 0 || b[3] != 0 {
        return false;
    }
    let k = b[7];
    let size = u16be(b, 4) + 6;
    if home {
        let known = MODBUS_FUNCTIONS.contains(&(k & 0x7F)) || MODBUS_KNOWN.contains(&(k & 0x7F));
        return 9 <= size && size <= n && known && (k < 0x80 || size == 9);
    }
    if size != n || n > 260 {
        return false;
    }
    if k & 0x80 != 0 {
        return n == 9 && MODBUS_FUNCTIONS.contains(&(k & 0x7F)) && (1..=11).contains(&b[8]);
    }
    if (1..=4).contains(&k) {
        return n == 12 || (b[8] > 0 && b[8] as usize + 9 == n);
    }
    if k == 5 || k == 6 {
        return n == 12;
    }
    (k == 15 || k == 16) && (n == 12 || (m > 12 && b[12] > 0 && n == 13 + b[12] as usize))
}

/// A DNP3 link header with the right checksum.
fn dnp3(b: &[u8], m: usize) -> bool {
    if m < 10 || b[0] != 5 || b[1] != 0x64 || b[2] < 5 {
        return false;
    }
    let mut crc = 0u16;
    for &x in &b[..8] {
        crc ^= x as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA6BC } else { crc >> 1 };
        }
    }
    !crc == u16::from_le_bytes([b[8], b[9]])
}

/// An S7 job, acknowledgement or user data in a COTP data unit.
fn s7comm(b: &[u8], m: usize, n: usize) -> bool {
    m >= 17
        && b[0] == 3
        && b[1] == 0
        && (17..=n).contains(&u16be(b, 2))
        && b[4] == 2
        && b[5] == 0xF0
        && b[7] == 0x32
        && matches!(b[8], 1 | 2 | 3 | 7)
        && b[9] == 0
        && b[10] == 0
}

/// A COTP connect request or confirm: what runs over it is in the next payload.
pub fn cotp_opens(b: &[u8], n: usize) -> bool {
    b.len() >= 7 && b[0] == 3 && b[1] == 0 && u16be(b, 2) == n && b[4] as usize + 5 == n && matches!(b[5], 0xE0 | 0xD0)
}

/// An IEC 104 control frame that stands alone; on its port also numbered and data frames.
fn iec104(b: &[u8], m: usize, n: usize, home: bool) -> bool {
    if m < 6 || b[0] != 0x68 {
        return false;
    }
    if b[1] == 4 && IEC104_CONTROL.contains(&b[2]) && b[3] == 0 && b[4] == 0 && b[5] == 0 {
        return n == 6 || home;
    }
    if !home || b[4] & 1 != 0 {
        return false;
    }
    (b[1] == 4 && b[2] == 1 && b[3] == 0) || ((10..=253).contains(&b[1]) && b[2] & 1 == 0)
}

/// An EtherNet/IP encapsulation header with its exact length; elsewhere it opens a session or has one.
fn enip(b: &[u8], m: usize, n: usize, home: bool) -> bool {
    let header = m >= 24
        && b[1] == 0
        && ENIP_COMMANDS.contains(&b[0])
        && (b[2] as usize | ((b[3] as usize) << 8)) + 24 == n
        && ENIP_STATUS.contains(&u32le(b, 8))
        && u32be(b, 20) == 0;
    if !header || home {
        return header;
    }
    if b[0] == 0x65 {
        return n == 28 && m >= 28 && u32be(b, 24) == 0x0100_0000;
    }
    matches!(b[0], 0x6F | 0x70) && n > 24 && u32be(b, 4) != 0
}

/// A BACnet/IP message of n bytes that carries a network layer header, on its port any function.
fn bacnet(b: &[u8], m: usize, n: usize, home: bool) -> bool {
    if b[0] != 0x81 || b[1] > 11 || u16be(b, 2) != n {
        return false;
    }
    let at = if b[1] == 4 { 10 } else { 4 };
    if matches!(b[1], 4 | 9 | 10 | 11) {
        return m >= at + 2 && b[at] == 1 && b[at + 1] & 0x50 == 0;
    }
    home && n >= 4
}

/// A DHCPv6 message whose options end with the packet.
fn dhcpv6(b: &[u8], m: usize, n: usize) -> bool {
    if !(1..=13).contains(&b[0]) {
        return false;
    }
    let mut p = if b[0] >= 12 { 34 } else { 4 };
    while p < n {
        if p + 4 > m {
            return n > m;
        }
        p += 4 + u16be(b, p + 2);
    }
    p == n
}

/// An sFlow version 5 datagram up to its first sample.
fn sflow(b: &[u8], m: usize, n: usize) -> bool {
    if m < 28 || u32be(b, 0) != 5 || !(1..=2).contains(&u32be(b, 4)) {
        return false;
    }
    let p = if b[7] == 1 { 24 } else { 36 };
    if m < p + 4 || u32be(b, p) > 1024 {
        return false;
    }
    if u32be(b, p) == 0 {
        return n == p + 4;
    }
    m >= p + 12 && u32be(b, p + 8) % 4 == 0 && p + 12 + u32be(b, p + 8) <= n
}

/// An NTP control (mode 6) or private (mode 7) message.
fn ntp_control(b: &[u8], m: usize, n: usize) -> bool {
    if n < 8 || m < 8 || !(1..=4).contains(&((b[0] >> 3) & 7)) {
        return false;
    }
    if b[0] & 7 == 6 {
        return m >= 12 && b[0] & 0xC0 == 0 && 12 + u16be(b, 10) <= n;
    }
    b[0] & 7 == 7 && matches!(b[2], 0 | 2 | 3) && 8 + (u16be(b, 4) & 0xFFF) * (u16be(b, 6) & 0xFFF) <= n
}

/// Connectionless DCE/RPC: a header of 80 bytes that says how long its body is.
fn dcerpc4(b: &[u8], m: usize, n: usize) -> bool {
    if m < 80 || b[0] != 4 || b[1] > 10 || b[3] & 0xFD != 0 || b[4] & 0xEF != 0 || b[5] > 3 || b[6] != 0 {
        return false;
    }
    let size = 80 + if b[4] != 0 { u16le(b, 74) } else { u16be(b, 74) };
    if b[78] == 0 {
        size == n
    } else {
        size < n
    }
}

/// The decimal number of up to `most` digits at p -> (value if there is one, position after it).
fn digits(b: &[u8], p: usize, most: usize) -> (Option<usize>, usize) {
    let mut q = p;
    let mut v = 0;
    while q < b.len() && q - p < most && b[q].is_ascii_digit() {
        v = v * 10 + (b[q] - b'0') as usize;
        q += 1;
    }
    (if q > p { Some(v) } else { None }, q)
}

/// `N` numbers below 256 at p with `mark` between them -> (numbers, position after them).
fn small_numbers<const N: usize>(text: &[u8], mut p: usize, mark: u8) -> Option<([u8; N], usize)> {
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        if i > 0 {
            if text.get(p) != Some(&mark) {
                return None;
            }
            p += 1;
        }
        let (v, q) = digits(text, p, 3);
        *slot = u8::try_from(v?).ok()?;
        p = q;
    }
    Some((out, p))
}

/// Family and 16 bytes of an address.
pub type Address = [u8; 17];

fn address4(a: &[u8]) -> Address {
    let mut ip = [0u8; 17];
    ip[0] = 4;
    ip[1..5].copy_from_slice(&a[..4]);
    ip
}

/// A dotted address.
fn ip4(text: &[u8]) -> Option<Address> {
    let (a, p) = small_numbers::<4>(text, 0, b'.')?;
    (p == text.len()).then(|| address4(&a))
}

/// Colon separated groups of an IPv6 address -> their bytes.
fn groups(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if text.is_empty() {
        return Some(out);
    }
    for group in text.split(|&x| x == b':') {
        if group.is_empty() || group.len() > 4 {
            return None;
        }
        let mut v = 0u16;
        for &x in group {
            v = (v << 4) | (x as char).to_digit(16)? as u16;
        }
        out.extend_from_slice(&v.to_be_bytes());
    }
    Some(out)
}

/// An IPv6 address without an embedded IPv4 one.
fn ip6(text: &[u8]) -> Option<Address> {
    let gap = text.windows(2).position(|w| w == b"::");
    let (head, tail) = match gap {
        Some(i) => (&text[..i], &text[i + 2..]),
        None => (text, &text[text.len()..]),
    };
    let (a, z) = (groups(head)?, groups(tail)?);
    if if gap.is_some() { a.len() + z.len() > 14 } else { a.len() != 16 } {
        return None;
    }
    let mut ip = [0u8; 17];
    ip[0] = 6;
    ip[1..1 + a.len()].copy_from_slice(&a);
    ip[17 - z.len()..].copy_from_slice(&z);
    Some(ip)
}

/// h1,h2,h3,h4,p1,p2 at p -> (address, port).
fn six(text: &[u8], p: usize) -> Option<(Option<Address>, usize)> {
    let (got, _) = small_numbers::<6>(text, p, b',')?;
    Some((Some(address4(&got)), u16be(&got, 4)))
}

/// The data endpoint one FTP line announces -> (address or None for the sender's, port).
fn ftp_line(line: &[u8]) -> Option<(Option<Address>, usize)> {
    let word = upper(&line[..line.len().min(5)]);
    if word == b"PORT " {
        return six(line, 5);
    }
    if word == b"EPRT " && line.len() > 5 {
        let mark = line[5];
        let mut part = line[5..].split(|&x| x == mark).skip(1);
        let (family, address, port) = (part.next()?, part.next()?, part.next()?);
        let ip = match family {
            b"1" => ip4(address)?,
            b"2" => ip6(address)?,
            _ => return None,
        };
        let (v, end) = digits(port, 0, 5);
        return if end == port.len() { Some((Some(ip), v?)) } else { None };
    }
    if word.starts_with(b"227 ") {
        let p = 4 + line[4..].iter().position(u8::is_ascii_digit)?;
        return six(line, p);
    }
    if word.starts_with(b"229 ") {
        let p = line.iter().position(|&x| x == b'(')? + 1;
        let mark = *line.get(p)?;
        if line.get(p + 1) != Some(&mark) || line.get(p + 2) != Some(&mark) {
            return None;
        }
        let (v, end) = digits(line, p + 3, 5);
        return if line.get(end) == Some(&mark) { Some((None, v?)) } else { None };
    }
    None
}

/// The data endpoints that FTP commands and answers announce.
pub fn ftp_told(b: &[u8]) -> Vec<(Option<Address>, usize)> {
    b.split(|&x| x == b'\n').filter_map(ftp_line).filter(|told| (1..65536).contains(&told.1)).collect()
}

/// The RTP endpoints of the session description in a message.
pub fn sdp_told(b: &[u8]) -> Vec<(Address, usize)> {
    let at = if b.starts_with(b"v=0") {
        0
    } else {
        match b.windows(4).position(|w| w == b"\nv=0") {
            Some(i) => i + 1,
            None => return Vec::new(),
        }
    };
    let mut usual = None;
    let mut media: Vec<(Option<Address>, usize)> = Vec::new();
    for line in b[at..].split(|&x| x == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b"c=IN IP") {
            let text = line.get(9..).unwrap_or(&[]).split(|&x| x == b'/').next().unwrap_or(&[]);
            let ip = match line.get(7..9) {
                Some(b"4 ") => ip4(text),
                Some(b"6 ") => ip6(text),
                _ => None,
            };
            match media.last_mut() {
                Some(last) => last.0 = ip,
                None => usual = ip,
            }
        } else if line.starts_with(b"m=") {
            let mut words = line.split(|&x| x == b' ').skip(1);
            let port = match (words.next(), words.next()) {
                (Some(port), Some(profile)) if has(profile, b"RTP/") => digits(port, 0, 5).0.unwrap_or(0),
                _ => 0,
            };
            media.push((usual, port));
        }
    }
    media.into_iter().filter(|m| (1..65536).contains(&m.1)).filter_map(|(ip, port)| Some((ip?, port))).collect()
}

/// The first port of a Transport header's `name=`.
pub fn rtsp_port(b: &[u8], name: &[u8]) -> Option<usize> {
    let at = b.windows(name.len()).position(|w| w == name)?;
    digits(b, at + name.len(), 5).0.filter(|port| (1..65536).contains(port))
}

/// Whether a datagram can open the announced stream of `app`.
pub fn fits(app: u32, b: &[u8], n: usize) -> bool {
    if app == TFTP {
        return n >= 4 && b[0] == 0 && (3..=6).contains(&b[1]);
    }
    n >= 12 && b[0] & 0xC0 == 0x80 && !(64..=95).contains(&(b[1] & 0x7F))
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
    if b.starts_with(b"227 Entering Passive Mode") || b.starts_with(b"229 Entering Extended Passive Mode") {
        return FTP;
    }
    if c.is_ascii_alphabetic() {
        let up = upper(&b[..m.min(16)]);
        if (sp == 6379 || dp == 6379) && b.contains(&b'\n') && REDIS_TYPED.contains(&first_word(&up)) {
            return REDIS | if up.starts_with(b"AUTH ") { LOGIN } else { 0 };
        }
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
            || up.starts_with(b"PASV\r")
            || up.starts_with(b"EPSV\r")
        {
            return FTP;
        }
        if up.starts_with(b"CAPA\r") {
            return POP3;
        }
        if up.starts_with(b"NICK ") || up.starts_with(b"CAP LS") || up.starts_with(b"CAP REQ") {
            return IRC;
        }
        if up.starts_with(b"PRIVMSG ") && has(line(b), b" :") {
            return IRC;
        }
        if (irc_port(sp) || irc_port(dp)) && b.contains(&b'\n') {
            let word = first_word(&up);
            if IRC_WORDS.contains(&word) || matches!(word, b"PING" | b"PONG" | b"WHO") {
                return IRC;
            }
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
    if b.starts_with(b"\x1b%-12345X@PJL") || b.starts_with(b"@PJL ") {
        return PJL;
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
        && b[4] & 0xEF == 0
        && b[5] == 0
        && b[6] == 0
        && b[7] == 0
        && (16..=n).contains(&if b[4] != 0 { u16le(b, 8) } else { u16be(b, 8) })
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
    if ssl2_hello(b, m, n) {
        return TLS | if b[3] == 0 { SSL2 } else { 0 };
    }
    if modbus(b, m, n, sp == 502 || dp == 502) {
        return MODBUS;
    }
    if dnp3(b, m) {
        return DNP3;
    }
    if s7comm(b, m, n) {
        return S7COMM;
    }
    if iec104(b, m, n, sp == 2404 || dp == 2404) {
        return IEC104;
    }
    if enip(b, m, n, sp == 44818 || dp == 44818) {
        return ENIP;
    }
    if c == 3 && m >= 9 && (((sp == 1935 || dp == 1935) && n >= 512) || (n == 1537 && b[6] == 0)) {
        return RTMP;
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
    if (sp == 546 || sp == 547) && (dp == 546 || dp == 547) && dhcpv6(b, m, n) {
        return DHCPV6;
    }
    if (sp == 3389 || dp == 3389)
        && n >= 16
        && m >= 16
        && b[..4] == [0xFF; 4]
        && b[7] & 1 != 0
        && b[6] < 0x20
        && (1132..=1232).contains(&u16be(b, 12))
        && (1132..=1232).contains(&u16be(b, 14))
    {
        return RDP;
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
    if dcerpc4(b, m, n) {
        return DCERPC;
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
    if (sp == 123 || dp == 123) && ntp_control(b, m, n) {
        return NTP;
    }
    if enip(b, m, n, sp == 44818 || dp == 44818) {
        return ENIP;
    }
    if bacnet(b, m, n, (47808..=47817).contains(&sp) || (47808..=47817).contains(&dp)) {
        return BACNET;
    }
    if dnp3(b, m) {
        return DNP3;
    }
    if sflow(b, m, n) {
        return SFLOW;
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
        if has(&low, b"\x00octet\x00") || has(&low, b"\x00netascii\x00") {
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

/// Where a byte is first found from `from` on, eight bytes at a time.
pub fn byte_at(b: &[u8], x: u8, from: usize) -> Option<usize> {
    const ONES: u64 = 0x0101_0101_0101_0101;
    let mut p = from;
    while let Some(eight) = b.get(p..p + 8) {
        let word = u64::from_le_bytes(eight.try_into().expect("eight bytes")) ^ (ONES * x as u64);
        let hit = word.wrapping_sub(ONES) & !word & (ONES << 7);
        if hit != 0 {
            return Some(p + hit.trailing_zeros() as usize / 8);
        }
        p += 8;
    }
    Some(p + b.get(p..)?.iter().position(|&c| c == x)?)
}

fn find(b: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let mut p = from;
    loop {
        p = byte_at(b, needle[0], p)?;
        if b[p..].starts_with(needle) {
            return Some(p);
        }
        p += 1;
    }
}

fn starts_any(b: &[u8], starts: &[&[u8]]) -> bool {
    starts.iter().any(|start| b.starts_with(start))
}

/// An ELF or Mach-O file; a fat Mach-O file shares its magic with Java classes, which start at version 45.
fn program(b: &[u8]) -> bool {
    starts_any(b, &MACHO)
        || b.starts_with(b"\x7fELF")
        || (b.starts_with(b"\xca\xfe\xba\xbe") && b.len() >= 8 && (1..45).contains(&u32be(b, 4)))
}

/// A PE header where an MZ file says it is.
fn portable(b: &[u8]) -> bool {
    b.len() >= 64 && b.get(u32le(b, 60)..).map_or(false, |rest| rest.starts_with(b"PE\0\0"))
}

/// The start of an HTTP body, its class of type and whether it is encoded -> EXECUTABLE and MISFIT.
pub fn body_facts(b: &[u8], kind: u8, encoded: bool) -> u8 {
    let misfit = if kind == SHOWN { MISFIT } else { 0 };
    if b.starts_with(b"MZ") {
        return misfit | if kind == PROGRAM || portable(b) { EXECUTABLE } else { 0 };
    }
    if program(b) {
        return EXECUTABLE | misfit;
    }
    if b.starts_with(b"#!") {
        let line = &b[2..b.len().min(34)];
        let first = line.iter().find(|&&x| x != b' ' && x != b'\t');
        return if first == Some(&b'/') { EXECUTABLE } else { 0 };
    }
    if starts_any(b, &ARCHIVES) || (!encoded && b.starts_with(b"\x1f\x8b\x08")) {
        return misfit;
    }
    0
}

/// The value of a header in a lower-case head, empty without it; `name` has its line end and colon.
fn header<'a>(low: &'a [u8], name: &[u8]) -> &'a [u8] {
    let Some(i) = find(low, name, 0) else { return b"" };
    let value = &low[i + name.len()..];
    let mut value = &value[..find(value, b"\n", 0).unwrap_or(value.len())];
    while let [b' ' | b'\t' | b'\r', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t' | b'\r'] = value {
        value = rest;
    }
    value
}

/// The lower-case head of an answer -> the class of its type, whether it is encoded, whether it is chunked.
pub fn body_kind(low: &[u8]) -> (u8, bool, bool) {
    let shown = header(low, b"\ncontent-type:");
    let kind = if starts_any(shown, &SHOWN_TYPES) {
        SHOWN
    } else if PROGRAM_TYPES.iter().any(|name| has(shown, name)) {
        PROGRAM
    } else {
        OTHER
    };
    let encoding = header(low, b"\ncontent-encoding:");
    let encoded = !encoding.is_empty() && encoding != b"identity";
    (kind, encoded, has(header(low, b"\ntransfer-encoding:"), b"chunked"))
}

/// The bytes behind the line that gives the size of a chunk.
pub fn after_chunk_size(b: &[u8]) -> &[u8] {
    find(&b[..b.len().min(64)], b"\n", 0).map_or(b, |i| &b[i + 1..])
}

/// Whether the head of a request carries credentials.
pub fn credentials(head: &[u8]) -> bool {
    let mut from = 0;
    while let Some(i) = byte_at(head, b'\n', from) {
        from = i + 1;
        let line = &head[from..];
        let start = line.first().map_or(0, u8::to_ascii_lowercase);
        if (start == b'a' && starts_lower(line, b"authorization:"))
            || (start == b'p' && starts_lower(line, b"proxy-authorization:"))
        {
            return true;
        }
    }
    false
}

fn starts_lower(line: &[u8], start: &[u8]) -> bool {
    line.len() >= start.len() && line[..start.len()].eq_ignore_ascii_case(start)
}

/// An answer 401 or 407 that is a step of the login: an NTLM or Negotiate challenge, a stale Digest nonce.
pub fn login_goes_on(low: &[u8]) -> bool {
    for name in ASKS_LOGIN {
        let mut from = 0;
        while let Some(i) = find(low, name, from) {
            let asked = header(&low[i..], name);
            if starts_any(asked, &[b"ntlm ", b"negotiate "])
                || has(asked, b"stale=true")
                || has(asked, b"stale=\"true\"")
            {
                return true;
            }
            from = i + 1;
        }
    }
    false
}

/// A line of FTP, POP3, IMAP or SMTP after a login was tried or not -> (whether one is open now, refused).
pub fn mail_login(app: u32, b: &[u8], tried: bool) -> (bool, bool) {
    let ends_code = b.len() > 3 && (b[3] == b' ' || b[3] == b'-');
    if app == SMTP {
        return (tried, ends_code && b.starts_with(b"535"));
    }
    if app == IMAP {
        return imap_login(&b[..b.len().min(512)], tried);
    }
    let word = &upper(&b[..b.len().min(5)])[..];
    if app == FTP {
        if word == b"USER " || word == b"PASS " {
            return (true, false);
        }
        if ends_code && b[..3].iter().all(u8::is_ascii_digit) {
            return (false, tried && b.starts_with(b"530"));
        }
        return (tried, false);
    }
    if word == b"PASS " || word == b"APOP " || word == b"AUTH " {
        return (true, false);
    }
    if word.starts_with(b"-ERR") {
        let told = &b[b.len().min(5)..b.len().min(11)];
        return (false, tried && (!told.starts_with(b"[") || told.eq_ignore_ascii_case(b"[AUTH]")));
    }
    (tried && !word.starts_with(b"+OK"), false)
}

fn imap_login(b: &[u8], tried: bool) -> (bool, bool) {
    let mut p = 0;
    for _ in 0..8 {
        let stop = find(b, b"\n", p);
        let line = &b[p..stop.unwrap_or(b.len())];
        let space = line.iter().take(32).position(|&x| x == b' ').unwrap_or(0);
        if space > 0 && line[0] != b'*' && line[0] != b'+' {
            let said = upper(&line[space + 1..line.len().min(space + 14)]);
            if said.starts_with(b"LOGIN ") || said == b"AUTHENTICATE " {
                return (true, false);
            }
            let mut word = &said[..said.len().min(3)];
            while let [rest @ .., b' ' | b'\r'] = word {
                word = rest;
            }
            if tried && (word == b"OK" || word == b"NO" || word == b"BAD") {
                return (false, word == b"NO");
            }
        }
        match stop {
            Some(i) if tried => p = i + 1,
            _ => break,
        }
    }
    (tried, false)
}

fn zeros(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

fn mz_at(b: &[u8], q: usize) -> bool {
    b.get(q..).map_or(false, |rest| rest.starts_with(b"MZ"))
}

/// An SMB message at the start of a segment: a file written from its start as MZ, a session setup refused.
pub fn smb_facts(b: &[u8]) -> u8 {
    let m = b.len();
    if m < 39 || b[0] != 0 || &b[5..8] != b"SMB" {
        return 0;
    }
    if b[4] == 0xFF {
        return smb1_facts(b, m);
    }
    if b[4] != 0xFE {
        return 0;
    }
    let mut p = 4;
    let mut got = 0;
    for _ in 0..4 {
        if p + 64 > m || &b[p..p + 4] != b"\xfeSMB" {
            break;
        }
        let command = u16le(b, p + 12);
        if b[p + 16] & 1 != 0 {
            if command == 1 && u32le(b, p + 8) == LOGON_FAILURE {
                got |= DENIED;
            }
        } else if command == 9 && p + 80 <= m && b[p + 64] == 49 && zeros(&b[p + 72..p + 80]) {
            let q = u16le(b, p + 66);
            if q >= 64 && mz_at(b, p + q) {
                got |= EXECUTABLE;
            }
        }
        let ahead = u32le(b, p + 20);
        if ahead == 0 {
            break;
        }
        p += ahead;
    }
    got
}

fn smb1_facts(b: &[u8], m: usize) -> u8 {
    let command = b[8];
    if b[13] & 0x80 != 0 {
        return if command == 0x73 && u32le(b, 9) == LOGON_FAILURE { DENIED } else { 0 };
    }
    let words = b[36];
    let q = if command == 0x2F && (words == 12 || words == 14) && m >= 65 {
        if !zeros(&b[43..47]) || (words == 14 && !zeros(&b[61..65])) {
            return 0;
        }
        4 + u16le(b, 59)
    } else if command == 0x0B && words == 5 && m >= 54 && zeros(&b[41..45]) {
        52
    } else {
        return 0;
    };
    if q >= 37 && mz_at(b, q) {
        EXECUTABLE
    } else {
        0
    }
}

/// A BER element: its tag, and where its content starts and ends.
type Element = (u8, usize, usize);

/// The BER element at p, None where it does not fit in `end`.
fn element(b: &[u8], p: usize, end: usize) -> Option<Element> {
    if p + 2 > end {
        return None;
    }
    let mut size = b[p + 1] as usize;
    let mut q = p + 2;
    if size & 0x80 != 0 {
        let k = size & 0x7F;
        if !(1..=4).contains(&k) || q + k > end {
            return None;
        }
        size = b[q..q + k].iter().fold(0, |v, &x| (v << 8) | x as usize);
        q += k;
    }
    if q + size <= end {
        Some((b[p], q, q + size))
    } else {
        None
    }
}

struct Elements<'a> {
    b: &'a [u8],
    p: usize,
    end: usize,
}

impl Iterator for Elements<'_> {
    type Item = Element;

    fn next(&mut self) -> Option<Element> {
        let e = element(self.b, self.p, self.end)?;
        self.p = e.2;
        Some(e)
    }
}

fn elements(b: &[u8], e: Element) -> Elements<'_> {
    Elements { b, p: e.1, end: e.2 }
}

/// The first element inside e, None unless it has the tag.
fn inside(b: &[u8], e: Element, tag: u8) -> Option<Element> {
    element(b, e.1, e.2).filter(|got| got.0 == tag)
}

fn tagged(b: &[u8], e: Element, tag: u8) -> Option<Element> {
    elements(b, e).find(|part| part.0 == tag)
}

/// A Kerberos message -> (DENIED for error 24 or ROAST for a ticket asked for with RC4 alone, the service).
pub fn kerberos_facts(b: &[u8]) -> (u8, Vec<u8>) {
    kerberos_read(b).unwrap_or_default()
}

fn kerberos_read(b: &[u8]) -> Option<(u8, Vec<u8>)> {
    let outer = element(b, 0, b.len()).filter(|e| e.0 == 0x6C || e.0 == 0x7E)?;
    let seq = inside(b, outer, 0x30)?;
    if outer.0 == 0x7E {
        let code = inside(b, tagged(b, seq, 0xA6)?, 0x02)?;
        return Some((if b[code.1..code.2] == [24] { DENIED } else { 0 }, Vec::new()));
    }
    let body = inside(b, tagged(b, seq, 0xA4)?, 0x30)?;
    let kinds = inside(b, tagged(b, body, 0xA8)?, 0x30)?;
    let name = inside(b, tagged(b, body, 0xA3)?, 0x30)?;
    let name = inside(b, tagged(b, name, 0xA1)?, 0x30)?;
    let asked: Vec<u8> = elements(b, kinds).filter(|e| e.0 == 0x02 && e.2 - e.1 == 1).map(|e| b[e.1]).collect();
    let parts: Vec<&[u8]> = elements(b, name).map(|e| &b[e.1..e.2]).collect();
    if !asked.contains(&23)
        || asked.iter().any(|kind| (17..=20).contains(kind))
        || parts.is_empty()
        || parts[0].eq_ignore_ascii_case(b"krbtgt")
    {
        return None;
    }
    let mut service = parts.join(&b'/');
    service.truncate(255);
    Some((ROAST, service))
}

/// UTCTime or GeneralizedTime in UTC -> Unix seconds, None if it is not one.
fn moment(b: &[u8], e: Element) -> Option<i64> {
    let long = e.0 == 0x18;
    if e.0 != 0x17 && !long {
        return None;
    }
    let text = b[e.1..e.2].strip_suffix(b"Z")?;
    let fits = if long { text.len() == 12 || text.len() == 14 } else { text.len() == 10 || text.len() == 12 };
    if !fits || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |part: &[u8]| part.iter().fold(0i64, |v, &x| v * 10 + (x - b'0') as i64);
    let (year, text) = text.split_at(if long { 4 } else { 2 });
    let mut year = number(year);
    if !long {
        year += if year >= 50 { 1900 } else { 2000 };
    }
    let part = |i: usize| text.get(i..i + 2).map_or(0, number);
    let (month, day, hour, minute, second) = (part(0), part(2), part(4), part(6), part(8));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let y = if month > 2 { year } else { year - 1 };
    let days =
        365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + (153 * ((month + 9) % 12) + 2) / 5 + day
            - 719_469;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// What a certificate says of itself: the host names it is for, not before, not after.
pub struct Certificate {
    names: Vec<Vec<u8>>,
    start: Option<i64>,
    stop: Option<i64>,
}

/// X.509 certificate (DER), None if it cannot be walked.
pub fn certificate(b: &[u8]) -> Option<Certificate> {
    let outer = element(b, 0, b.len()).filter(|e| e.0 == 0x30)?;
    let body = inside(b, outer, 0x30)?;
    let parts: Vec<Element> = elements(b, body).collect();
    let seqs: Vec<Element> = parts.iter().copied().filter(|e| e.0 == 0x30).collect();
    if seqs.len() < 4 {
        return None;
    }
    let mut names: Vec<&[u8]> = Vec::new();
    for part in parts.iter().filter(|e| e.0 == 0xA3) {
        let Some(listed) = inside(b, *part, 0x30) else { continue };
        for ext in elements(b, listed) {
            let fields: Vec<Element> = elements(b, ext).collect();
            let (Some(id), Some(value)) = (fields.first(), fields.last()) else { continue };
            if b[id.1..id.2] == [0x55, 0x1D, 0x11] && value.0 == 0x04 {
                if let Some(alt) = inside(b, *value, 0x30) {
                    names.extend(elements(b, alt).filter(|e| e.0 == 0x82).map(|e| &b[e.1..e.2]));
                }
            }
        }
    }
    if names.is_empty() {
        names.extend(common_name(b, seqs[3]));
    }
    let span: Vec<Element> = elements(b, seqs[2]).collect();
    let at = |i: usize| if span.len() == 2 { moment(b, span[i]) } else { None };
    Some(Certificate { names: names.into_iter().map(host_name).collect(), start: at(0), stop: at(1) })
}

/// The last common name of a subject.
fn common_name(b: &[u8], subject: Element) -> Option<&[u8]> {
    let mut found = None;
    for group in elements(b, subject) {
        for pair in elements(b, group) {
            let fields: Vec<Element> = elements(b, pair).collect();
            if fields.len() == 2 && b[fields[0].1..fields[0].2] == [0x55, 0x04, 0x03] {
                found = Some(&b[fields[1].1..fields[1].2]);
            }
        }
    }
    found
}

fn host_name(raw: &[u8]) -> Vec<u8> {
    let mut name = raw.to_ascii_lowercase();
    while name.last() == Some(&b'.') {
        name.pop();
    }
    name
}

/// What is wrong with a certificate for a host asked for (empty when none was) at a time.
pub fn certificate_facts(cert: &Certificate, host: &[u8], ts: f64) -> u8 {
    let outside = cert.start.map_or(false, |t| ts < t as f64) || cert.stop.map_or(false, |t| ts > t as f64);
    let got = if ts >= CLOCK_SET && outside { EXPIRED } else { 0 };
    let host = host_name(host);
    if host.is_empty() || host.contains(&b':') || host.iter().all(|&x| x == b'.' || x.is_ascii_digit()) {
        return got;
    }
    let parent = host.iter().position(|&x| x == b'.').filter(|&i| i > 0).map(|i| &host[i..]);
    let covers = |name: &Vec<u8>| {
        *name == host || (name.first() == Some(&b'*') && parent.map_or(false, |parent| &name[1..] == parent))
    };
    if cert.names.iter().any(covers) {
        got
    } else {
        got | CERTNAME
    }
}

/// An address asked for in a block list: its four numbers or 32 hex digits, reversed, before the name of the list.
fn block_list_name(name: &[u8]) -> bool {
    let mut parts = name.splitn(5, |&x| x == b'.');
    let number = |part: &[u8]| (1..=3).contains(&part.len()) && part.iter().all(u8::is_ascii_digit);
    if (0..4).all(|_| parts.next().map_or(false, number)) && parts.next().is_some() {
        return true;
    }
    let hex = |x: u8| x.is_ascii_digit() || (b'a'..=b'f').contains(&x);
    name.len() > 64 && name[..64].chunks_exact(2).all(|pair| hex(pair[0]) && pair[1] == b'.')
}

/// A name whose failure tells something: more than one label, no address reversed, for itself or for a block list.
pub fn failed_name(name: &str) -> bool {
    name.contains('.')
        && !name.ends_with("in-addr.arpa")
        && !name.ends_with("ip6.arpa")
        && !block_list_name(name.as_bytes())
}
