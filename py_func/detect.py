"""Name the application protocol from the first payload of each direction, whatever the port.

``tcp`` and ``udp`` get the first bytes of the payload (``b``, at most HEAD of them), its full
length ``n`` and both ports.  They return an index into proto.APPS, plus LOGIN if the payload
carries a cleartext password and SSL2 if it is a hello for SSL 2.  core/src/detect.rs mirrors this file line for line.
"""

from __future__ import annotations

HEAD = 320
LOGIN = 0x100
SSL2 = 0x200

(NONE, TLS, HTTP, SSH, DNS, SMTP, FTP, POP3, IMAP, TELNET, SMB, RDP, MYSQL, POSTGRES, MSSQL, LDAP, KERBEROS,
 DCERPC, VNC, REDIS, MQTT, IRC, RTSP, SIP, SOCKS, BITTORRENT, RSYNC, GIT, XMPP, AMQP, MONGODB, X11, SUNRPC,
 BGP, TNS, PPTP, STRATUM, NETBIOS, MDNS, LLMNR, NBNS, NTP, DHCP, SNMP, QUIC, STUN, DTLS, WIREGUARD, OPENVPN,
 IKE, TFTP, SYSLOG, SSDP, RADIUS, NETFLOW, MODBUS, DNP3, S7COMM, IEC104, ENIP, BACNET, DHCPV6, SFLOW, RTMP, PJL,
 FTP_DATA, RTP) = range(67)

EXECUTABLE, MISFIT, CERTNAME, EXPIRED, NXDOMAIN, ROAST, DENIED = 1, 2, 4, 8, 16, 32, 64
OTHER, PROGRAM, SHOWN = 1, 2, 3
LOGON_FAILURE = 0xC000006D
CLOCK_SET = 100000000
_PROGRAM_TYPES = (b"octet-stream", b"x-msdownload", b"x-msdos-program", b"x-dosexec", b"portable-executable")
_SHOWN_TYPES = (b"text/", b"image/", b"audio/", b"video/")
_MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
_ARCHIVES = (b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MSCF\x00\x00\x00\x00")
_ASKS_LOGIN = (b"\nwww-authenticate:", b"\nproxy-authenticate:")

HANDS_OVER = frozenset((SMTP, FTP, POP3, IMAP, RDP, MYSQL, POSTGRES, LDAP, IRC, SOCKS, XMPP))
_SMTP_PORTS = (25, 465, 587, 2525)
_FTP_PORTS = (21, 2121)
_LDAP_OPS = (0x42, 0x4A, 0x60, 0x61, 0x63, 0x64, 0x65, 0x66, 0x68, 0x77, 0x78)
_KRB = (0x6A, 0x6B, 0x6C, 0x6D, 0x7E)
_NETFLOW_PORTS = (2055, 4739, 6343, 9995, 9996)
_RADIUS_PORTS = (1645, 1646, 1812, 1813, 3799)
_OPENVPN_RESETS = (0x38, 0x40, 0x50)
_MONGO_MAX = 48000000
_MODBUS_FUNCTIONS = (1, 2, 3, 4, 5, 6, 15, 16)
_MODBUS_KNOWN = _MODBUS_FUNCTIONS + (7, 8, 11, 12, 17, 20, 21, 22, 23, 24, 43, 90)
_IEC104_CONTROL = (0x07, 0x0B, 0x13, 0x23, 0x43, 0x83)
_ENIP_COMMANDS = (0x04, 0x63, 0x64, 0x65, 0x66, 0x6F, 0x70)
_ENIP_STATUS = (0, 1, 2, 3, 0x64, 0x65, 0x69)
_IRC_WORDS = (b"PRIVMSG", b"NOTICE", b"JOIN", b"PART", b"QUIT", b"NICK", b"MODE", b"KICK", b"TOPIC")
_IRC_TYPED = _IRC_WORDS + (b"PING", b"PONG", b"WHO")
_REDIS_TYPED = (b"PING", b"INFO", b"AUTH", b"SELECT", b"CONFIG", b"KEYS", b"SET", b"DEL", b"EXISTS", b"ECHO", b"DBSIZE",
                b"FLUSHALL", b"FLUSHDB", b"SAVE", b"MONITOR", b"CLIENT", b"COMMAND", b"QUIT", b"HELLO", b"MGET",
                b"EXPIRE", b"TTL", b"INCR", b"LPUSH", b"SLAVEOF", b"REPLICAOF", b"MODULE", b"EVAL", b"SCAN", b"TYPE", b"HGETALL")


def _u16(b, p):
    return (b[p] << 8) | b[p + 1]


def _u32(b, p):
    return (b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]


def _u32le(b, p):
    return b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)


def _line(b):
    """The first line, without its line end."""
    i = b.find(b"\n")
    if i < 0:
        return b
    return b[:i - 1] if i > 0 and b[i - 1] == 13 else b[:i]


def _ber(b, m):
    """Outer BER element at 0 -> (header length, content length) or (0, 0)."""
    if m < 2:
        return 0, 0
    k = b[1]
    if k < 0x80:
        return 2, k
    if k == 0x81 and m >= 3:
        return 3, b[2]
    if k == 0x82 and m >= 4:
        return 4, _u16(b, 2)
    if k == 0x84 and m >= 6:
        return 6, _u32(b, 2)
    return 0, 0


def _request_line(b):
    """RTSP, SIP or HTTP if the first line is a request or status line of one of them."""
    line = _line(b)
    if line.startswith(b"HTTP/1.") or line.startswith(b"PRI * HTTP/2"):
        return HTTP
    if line.startswith(b"RTSP/1."):
        return RTSP
    if line.startswith(b"SIP/2.0 "):
        return SIP
    if len(line) < 12 or not 65 <= line[0] <= 90:
        return NONE
    if line.endswith(b" HTTP/1.1") or line.endswith(b" HTTP/1.0"):
        return HTTP
    if line.endswith(b" RTSP/1.0"):
        return RTSP
    if line.endswith(b" SIP/2.0"):
        return SIP
    return NONE


def _dns(b, m, n):
    """A DNS message of n bytes by its content: sane flags, 1 to 4 questions, a first name up to type and class."""
    if m < 17:
        return False
    flags = _u16(b, 2)
    op = flags & 0x7800
    qd = _u16(b, 4)
    if flags & 0x0040 or flags & 0x000F > 10 or (op and op != 0x2000 and op != 0x2800) or not 1 <= qd <= 4:
        return False
    if not flags & 0x8000:
        if flags & 0x028F:
            return False
        if not op and (flags & 0x0400 or _u16(b, 6) or _u16(b, 8) or _u16(b, 10) > 2):
            return False
    p = 12
    while b[p]:
        ln = b[p]
        if ln > 63 or p + ln > 265 or p + ln + 6 > m or not all(0x21 <= x <= 0x7E for x in b[p + 1:p + 1 + ln]):
            return False
        p += ln + 1
    if not _u16(b, p + 1) or _u16(b, p + 3) not in (1, 3, 255):
        return False
    records = _u16(b, 6) + _u16(b, 8) + _u16(b, 10)
    need = p + 5 * qd + 11 * records
    return n == need if qd == 1 and not records else n >= need


def _within(b, m, q, stop):
    """The BER element at q ends at or before stop."""
    h, ln = _ber(b[q:], m - q)
    return h > 0 and q + h + ln <= stop


def _mongo_goes_on(b, m):
    """An OP_MSG or OP_QUERY header of a message that is longer than its first segment."""
    size = _u32le(b, 0)
    if m < 25 or size > _MONGO_MAX:
        return False
    op = _u32le(b, 12)
    if op == 2013:
        return _u32le(b, 16) & 0xFFFEFFFC == 0 and b[20] == 0 and 5 <= _u32le(b, 21) <= size - 21
    return op == 2004 and _u32le(b, 16) < 256 and 97 <= b[20] | 0x20 <= 122


def _replay_stamp(b, p):
    """OpenVPN's replay protection at p: a packet id from 1 to 255, then a time between 2004 and 2038."""
    return b[p] == 0 and b[p + 1] == 0 and b[p + 2] == 0 and b[p + 3] != 0 and 0x40 <= b[p + 4] < 0x80


def _openvpn_reset(b, m, n):
    """An OpenVPN hard reset of n bytes by its fields: plain, with tls-auth or with tls-crypt."""
    if m < 14:
        return False
    c = b[0]
    if c == 0x50:
        return n > 54 and _replay_stamp(b, 9)
    if n > m:
        return False
    if c == 0x38:
        plain = 14
        tail = not any(b[n - 5:n])
    else:
        plain = 26
        tail = n >= 26 and b[n - 17] == 1 and not any(b[n - 16:n - 12]) and not any(b[n - 4:n])
    if n == plain:
        return tail
    if tail and n - plain - 8 in (20, 32, 64) and _replay_stamp(b, n - plain + 1):
        return True
    return n == plain + 40 and _replay_stamp(b, 9)


def _radius(b, m, n):
    """RADIUS attributes that end with the packet: 0 no, 1 yes, 2 yes and one of them names the NAS."""
    p = 20
    got = 1
    while p < n:
        if p + 2 > m:
            return got if n > m else 0
        t = b[p]
        if t == 0 or b[p + 1] < 2:
            return 0
        if t == 4 or t == 32 or t == 95:
            got = 2
        p += b[p + 1]
    return got if p == n else 0


def _varint(b, m, p):
    """QUIC variable-length integer at p -> (value, position after it), or (-1, p) past the head."""
    if p >= m or p + (1 << (b[p] >> 6)) > m:
        return -1, p
    v = b[p] & 0x3F
    for x in b[p + 1:p + (1 << (b[p] >> 6))]:
        v = (v << 8) | x
    return v, p + (1 << (b[p] >> 6))


def _long_again(b, m, p):
    """Another long header of the same QUIC version begins at p."""
    return p + 5 <= m and b[p] & 0x80 != 0 and b[p + 1:p + 5] == b[1:5]


def _quic_long(b, m, n, kind):
    """A QUIC long header (0 Initial, 1 0-RTT, 2 Handshake, 3 Retry) whose lengths fit the datagram."""
    p = 6 + b[5]
    if p >= m or b[p] > 20:
        return False
    p += 1 + b[p]
    if kind == 3:
        return n >= p + 16
    if kind == 0:
        token, p = _varint(b, m, p)
        if token < 0:
            return n > m
        p += token
    ln, p = _varint(b, m, p)
    if ln < 0:
        return n > m
    end = p + ln
    return ln >= 20 and end <= n and (kind != 0 or n >= 1200 or end == n or _long_again(b, m, end))


def _irc_server(b):
    """An IRC line with its sender: ':host NOTICE ...', ':host 001 ...' or ':nick!user@host JOIN ...'."""
    part = _line(b).split(b" ", 2)
    if len(part) < 3 or len(part[0]) < 2:
        return False
    word = part[1]
    return word == b"NOTICE" or (len(word) == 3 and word.isdigit()) \
        or (word in _IRC_WORDS and b"!" in part[0] and b"@" in part[0])


def _irc_port(port):
    return 6660 <= port <= 6669 or port == 7000


def _first_word(up):
    """The first word of an upper-cased line."""
    return up.replace(b"\r", b" ").replace(b"\n", b" ").split(b" ", 1)[0]


def _ssl2_hello(b, m, n):
    """An SSLv2 ClientHello whose three lengths add up to its record."""
    if m < 11 or not b[0] & 0x80 or _u16(b, 0) & 0x7FFF != n - 2 or b[2] != 1:
        return False
    version, ciphers, session, challenge = _u16(b, 3), _u16(b, 5), _u16(b, 7), _u16(b, 9)
    return (version == 2 or 0x0300 <= version <= 0x0303) and ciphers > 0 and ciphers % 3 == 0 \
        and session in (0, 16) and 16 <= challenge <= 32 and 11 + ciphers + session + challenge == n


def _modbus(b, m, n, home):
    """A Modbus/TCP message: on its port by the header, elsewhere also by the size of its function."""
    if m < 9 or b[2] or b[3]:
        return False
    k = b[7]
    size = _u16(b, 4) + 6
    if home:
        return 9 <= size <= n and k & 0x7F in _MODBUS_KNOWN and (k < 0x80 or size == 9)
    if size != n or n > 260:
        return False
    if k & 0x80:
        return n == 9 and k & 0x7F in _MODBUS_FUNCTIONS and 1 <= b[8] <= 11
    if 1 <= k <= 4:
        return n == 12 or (b[8] > 0 and b[8] == n - 9)
    if k == 5 or k == 6:
        return n == 12
    return (k == 15 or k == 16) and (n == 12 or (m > 12 and b[12] > 0 and n == 13 + b[12]))


def _dnp3(b, m):
    """A DNP3 link header with the right checksum."""
    if m < 10 or b[0] != 5 or b[1] != 0x64 or b[2] < 5:
        return False
    crc = 0
    for x in b[:8]:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return crc ^ 0xFFFF == b[8] | (b[9] << 8)


def _s7comm(b, m, n):
    """An S7 job, acknowledgement or user data in a COTP data unit."""
    return m >= 17 and b[0] == 3 and b[1] == 0 and 17 <= _u16(b, 2) <= n and b[4] == 2 and b[5] == 0xF0 \
        and b[7] == 0x32 and b[8] in (1, 2, 3, 7) and b[9] == 0 and b[10] == 0


def cotp_opens(b, n):
    """A COTP connect request or confirm: what runs over it is in the next payload."""
    return len(b) >= 7 and b[0] == 3 and b[1] == 0 and _u16(b, 2) == n and b[4] == n - 5 and b[5] in (0xE0, 0xD0)


def _iec104(b, m, n, home):
    """An IEC 104 control frame that stands alone; on its port also numbered and data frames."""
    if m < 6 or b[0] != 0x68:
        return False
    if b[1] == 4 and b[2] in _IEC104_CONTROL and b[3] == 0 and b[4] == 0 and b[5] == 0:
        return n == 6 or home
    if not home or b[4] & 1:
        return False
    return (b[1] == 4 and b[2] == 1 and b[3] == 0) or (10 <= b[1] <= 253 and b[2] & 1 == 0)


def _enip(b, m, n, home):
    """An EtherNet/IP encapsulation header with its exact length; elsewhere it opens a session or has one."""
    if m < 24 or b[1] or b[0] not in _ENIP_COMMANDS or b[2] | (b[3] << 8) != n - 24 \
            or _u32le(b, 8) not in _ENIP_STATUS or _u32(b, 20):
        return False
    if home:
        return True
    if b[0] == 0x65:
        return n == 28 and m >= 28 and _u32(b, 24) == 0x01000000
    return b[0] in (0x6F, 0x70) and n > 24 and _u32(b, 4) != 0


def _bacnet(b, m, n, home):
    """A BACnet/IP message of n bytes that carries a network layer header, on its port any function."""
    if b[0] != 0x81 or b[1] > 11 or _u16(b, 2) != n:
        return False
    at = 10 if b[1] == 4 else 4
    if b[1] in (4, 9, 10, 11):
        return m >= at + 2 and b[at] == 1 and b[at + 1] & 0x50 == 0
    return home and n >= 4


def _dhcpv6(b, m, n):
    """A DHCPv6 message whose options end with the packet."""
    if not 1 <= b[0] <= 13:
        return False
    p = 34 if b[0] >= 12 else 4
    while p < n:
        if p + 4 > m:
            return n > m
        p += 4 + _u16(b, p + 2)
    return p == n


def _sflow(b, m, n):
    """An sFlow version 5 datagram up to its first sample."""
    if m < 28 or _u32(b, 0) != 5 or _u32(b, 4) not in (1, 2):
        return False
    p = 24 if b[7] == 1 else 36
    if m < p + 4 or not _u32(b, p) <= 1024:
        return False
    if _u32(b, p) == 0:
        return n == p + 4
    return m >= p + 12 and _u32(b, p + 8) % 4 == 0 and p + 12 + _u32(b, p + 8) <= n


def _ntp_control(b, m, n):
    """An NTP control (mode 6) or private (mode 7) message."""
    if n < 8 or m < 8 or not 1 <= (b[0] >> 3) & 7 <= 4:
        return False
    if b[0] & 7 == 6:
        return m >= 12 and b[0] & 0xC0 == 0 and 12 + _u16(b, 10) <= n
    return b[0] & 7 == 7 and b[2] in (0, 2, 3) and 8 + (_u16(b, 4) & 0xFFF) * (_u16(b, 6) & 0xFFF) <= n


def _dcerpc4(b, m, n):
    """Connectionless DCE/RPC: a header of 80 bytes that says how long its body is."""
    if m < 80 or b[0] != 4 or b[1] > 10 or b[3] & 0xFD or b[4] & 0xEF or b[5] > 3 or b[6]:
        return False
    size = 80 + (b[74] | (b[75] << 8) if b[4] else _u16(b, 74))
    return size == n if b[78] == 0 else size < n


def _digits(b, p, most):
    """The decimal number of up to ``most`` digits at p -> (value or -1, position after it)."""
    q = p
    v = 0
    while q < len(b) and q - p < most and 48 <= b[q] <= 57:
        v = v * 10 + b[q] - 48
        q += 1
    return (v if q > p else -1), q


def _ip4(text):
    """A dotted address -> family and 16 bytes, or None."""
    p = 0
    ip = bytearray(b"\x04")
    for i in range(4):
        v, p = _digits(text, p, 3)
        if not 0 <= v <= 255 or (i < 3 and text[p:p + 1] != b"."):
            return None
        ip.append(v)
        p += 1
    return bytes(ip) + bytes(12) if p == len(text) + 1 else None


def _groups(text):
    """Colon separated groups of an IPv6 address -> their bytes, or None."""
    out = bytearray()
    for group in text.split(b":") if text else ():
        if not 1 <= len(group) <= 4 or not all(x in b"0123456789abcdefABCDEF" for x in group):
            return None
        out += int(group, 16).to_bytes(2, "big")
    return out


def _ip6(text):
    """An IPv6 address without an embedded IPv4 one -> family and 16 bytes, or None."""
    head, gap, tail = text.partition(b"::")
    a, z = _groups(head), _groups(tail)
    if a is None or z is None or (len(a) + len(z) > 14 if gap else len(a) != 16):
        return None
    return b"\x06" + bytes(a) + bytes(16 - len(a) - len(z)) + bytes(z)


def _six(text, p):
    """h1,h2,h3,h4,p1,p2 at p -> (address, port), or (None, 0)."""
    got = []
    for i in range(6):
        v, p = _digits(text, p, 3)
        if not 0 <= v <= 255 or (i < 5 and text[p:p + 1] != b","):
            return None, 0
        got.append(v)
        p += 1
    return b"\x04" + bytes(got[:4]) + bytes(12), (got[4] << 8) | got[5]


def _ftp_line(line):
    """The data endpoint one FTP line announces -> (address or None for the sender's, port or 0)."""
    word = line[:5].upper()
    if word == b"PORT ":
        return _six(line, 5)
    if word == b"EPRT " and len(line) > 5:
        part = line[5:].split(line[5:6])
        if len(part) < 4:
            return None, 0
        ip = _ip4(part[2]) if part[1] == b"1" else _ip6(part[2]) if part[1] == b"2" else None
        port, end = _digits(part[3], 0, 5)
        return ip, port if ip is not None and end == len(part[3]) else 0
    if word[:4] == b"227 ":
        p = 4
        while p < len(line) and not 48 <= line[p] <= 57:
            p += 1
        return _six(line, p)
    if word[:4] == b"229 ":
        p = line.find(b"(") + 1
        mark = line[p:p + 1]
        if p and mark and line[p:p + 3] == mark * 3:
            port, end = _digits(line, p + 3, 5)
            return None, port if line[end:end + 1] == mark else 0
    return None, 0


def ftp_told(b):
    """The data endpoints that FTP commands and answers announce."""
    return [(ip, port) for ip, port in map(_ftp_line, b.split(b"\n")) if 0 < port < 65536]


def sdp_told(b):
    """The RTP endpoints of the session description in a message."""
    at = 0 if b.startswith(b"v=0") else b.find(b"\nv=0") + 1
    if not at and not b.startswith(b"v=0"):
        return []
    usual = None
    media = []
    for line in b[at:].split(b"\n"):
        if line.endswith(b"\r"):
            line = line[:-1]
        if line.startswith(b"c=IN IP"):
            text = line[9:].split(b"/")[0]
            ip = _ip4(text) if line[7:9] == b"4 " else _ip6(text) if line[7:9] == b"6 " else None
            if media:
                media[-1][0] = ip
            else:
                usual = ip
        elif line.startswith(b"m="):
            words = line.split(b" ")
            rtp = len(words) >= 3 and b"RTP/" in words[2]
            media.append([usual, _digits(words[1], 0, 5)[0] if rtp else 0])
    return [(ip, port) for ip, port in media if ip is not None and 0 < port < 65536]


def rtsp_port(b, name):
    """The first port of a Transport header's ``name=``, or 0."""
    at = b.find(name)
    port = _digits(b, at + len(name), 5)[0] if at >= 0 else 0
    return port if 0 < port < 65536 else 0


def fits(app, b, n):
    """Whether a datagram can open the announced stream of ``app``."""
    if app == TFTP:
        return n >= 4 and b[0] == 0 and 3 <= b[1] <= 6
    return n >= 12 and b[0] & 0xC0 == 0x80 and not 64 <= b[1] & 0x7F <= 95


def tcp(b, n, sp, dp):
    m = len(b)
    if m < 3:
        return NONE
    c = b[0]

    if b.startswith(b"220 ") or b.startswith(b"220-"):
        line = _line(b).lower()
        if b"ftp" in line:
            return FTP
        if b"smtp" in line:
            return SMTP
        if sp in _FTP_PORTS or dp in _FTP_PORTS:
            return FTP
        if sp in _SMTP_PORTS or dp in _SMTP_PORTS:
            return SMTP
        return NONE
    if b.startswith(b"+OK"):
        if sp == 110 or dp == 110:
            return POP3
        if sp == 6379 or dp == 6379:
            return REDIS
        return POP3 if m > 4 and b[3] == 0x20 else NONE
    if b.startswith(b"* OK") or b.startswith(b"* PREAUTH") or b.startswith(b"* BYE"):
        return IMAP
    if b.startswith(b"227 Entering Passive Mode") or b.startswith(b"229 Entering Extended Passive Mode"):
        return FTP
    if 65 <= c <= 90 or 97 <= c <= 122:
        up = b[:16].upper()
        if (sp == 6379 or dp == 6379) and b"\n" in b and _first_word(up) in _REDIS_TYPED:
            return REDIS | (LOGIN if up.startswith(b"AUTH ") else 0)
        if up.startswith(b"EHLO ") or up.startswith(b"HELO ") or up.startswith(b"LHLO "):
            return SMTP
        if up.startswith(b"USER "):
            line = _line(b)
            if b" :" in line or sum(1 for word in line.split(b" ") if word) >= 5:
                return IRC
            return POP3 if sp == 110 or dp == 110 else FTP
        if up.startswith(b"PASS "):
            lines = b.upper()
            if b"\nNICK " in lines or b"\nUSER " in lines:
                return IRC
        if up.startswith(b"AUTH TLS") or up.startswith(b"AUTH SSL") or up.startswith(b"FEAT\r") \
                or up.startswith(b"SYST\r") or up.startswith(b"PASV\r") or up.startswith(b"EPSV\r"):
            return FTP
        if up.startswith(b"CAPA\r"):
            return POP3
        if up.startswith(b"NICK ") or up.startswith(b"CAP LS") or up.startswith(b"CAP REQ"):
            return IRC
        if up.startswith(b"PRIVMSG ") and b" :" in _line(b):
            return IRC
        if (_irc_port(sp) or _irc_port(dp)) and b"\n" in b and _first_word(up) in _IRC_TYPED:
            return IRC
        if b.startswith(b"RFB 0"):
            return VNC
        if b.startswith(b"AMQP") and m >= 8 and b[4] <= 3:
            return AMQP
        got = _request_line(b)
        if got:
            return got
        if c == 0x6C and m >= 12 and b[1] == 0 and b[2] == 11 and b[3] == 0:
            return X11
        if c == 0x42 and m >= 12 and b[1] == 0 and b[2] == 0 and b[3] == 11:
            return X11
    if c == 0x3A and _irc_server(b):
        return IRC
    if b.startswith(b"@RSYNCD:"):
        return RSYNC
    if b.startswith(b"\x1b%-12345X@PJL") or b.startswith(b"@PJL "):
        return PJL
    if b.startswith(b"\x13BitTorrent protocol"):
        return BITTORRENT
    if c == 0x3C and (b.startswith(b"<?xml") or b.startswith(b"<stream:stream")) \
            and (b"jabber" in b or b"stream:stream" in b):
        return XMPP
    if m >= 8 and b[4:8] == b"git-" and all(48 <= x <= 57 or 97 <= x <= 102 for x in b[:4]):
        return GIT
    if c == 0x2A and 49 <= b[1] <= 57 and b"\r\n$" in b[:8]:
        return REDIS | (LOGIN if b"\r\nAUTH\r\n" in b[:40].upper() else 0)
    if c == 0x7B and (b'"mining.' in b or (b'"method"' in b and b'"login"' in b)):
        return STRATUM

    if m >= 19 and not n - 16 < _u16(b, 0) < n - 2 and _dns(b[2:], m - 2, _u16(b, 0)):
        return DNS
    if c == 0xFF and 0xFB <= b[1] <= 0xFE and b[2] < 0x40:
        return TELNET
    if 0x14 <= c <= 0x17 and m >= 5 and b[1] == 3 and b[2] <= 4 and 0 < _u16(b, 3) <= 0x4800:
        return TLS
    if m >= 8 and c == 0 and (b[4:8] == b"\xffSMB" or b[4:8] == b"\xfeSMB"):
        return SMB
    if c == 0x81 and n == 72 and b[1] == 0:
        return NETBIOS
    if c == 3 and m >= 11 and b[1] == 0 and _u16(b, 2) == n and b[5] == 0xE0 and b[4] == n - 5:
        if b"Cookie: mstshash=" in b or sp == 3389 or dp == 3389 \
                or (19 <= n <= m and b[n - 8] == 1 and b[n - 6] == 8 and b[n - 5] == 0):
            return RDP
        return NONE
    if m >= 7 and b[3] == 0 and b[4] == 10 and 48 <= b[5] <= 57 and (b[0] | (b[1] << 8) | (b[2] << 16)) == n - 4:
        return MYSQL
    if m >= 8 and _u32(b, 0) == n and (b[4:8] == b"\x00\x03\x00\x00" or b[4:8] == b"\x04\xd2\x16\x2f"
                                       or b[4:8] == b"\x04\xd2\x16\x30"):
        return POSTGRES
    if c == 0x12 and m >= 8 and b[1] == 1 and _u16(b, 2) == n and b[4] == 0 and b[5] == 0:
        return MSSQL
    if c == 0x30:
        h, ln = _ber(b, m)
        if h and h + ln >= n and m >= h + 3 and b[h] == 2 and 1 <= b[h + 1] <= 4:
            q = h + 2 + b[h + 1]
            if q < m and b[q] in _LDAP_OPS and (h + ln == n or _within(b, m, q, h + ln)):
                return LDAP | (LOGIN if b[q] == 0x60 and _simple_bind(b, m, q) else 0)
    if m >= 6 and b[4] in _KRB and _u32(b, 0) >= n - 4:
        h, ln = _ber(b[4:], m - 4)
        if h and h + ln == _u32(b, 0) and m > 4 + h and b[4 + h] == 0x30:
            return KERBEROS
    if c == 5 and m >= 16 and b[1] <= 1 and b[2] in (0, 2, 11, 12, 14, 15) and b[4] & 0xEF == 0 and b[5] == 0 \
            and b[6] == 0 and b[7] == 0 and 16 <= (b[8] | (b[9] << 8) if b[4] else _u16(b, 8)) <= n:
        return DCERPC
    if c == 5 and n == m and n == 2 + b[1] and 1 <= b[1] <= 4 and all(x <= 2 for x in b[2:n]):
        return SOCKS
    if c == 4 and b[1] == 1 and 9 <= n <= 64 and n == m and b[n - 1] == 0 \
            and all(0x20 <= x <= 0x7E for x in b[8:n - 1]):
        return SOCKS
    if c == 0x10:
        q = 3 if b[1] & 0x80 else 2
        if m >= q + 10 and b[q] == 0 and b[q + 1] == 4 and b[q + 2:q + 6] == b"MQTT":
            return MQTT | (LOGIN if b[q + 7] & 0x40 else 0)
        if m >= q + 12 and b[q] == 0 and b[q + 1] == 6 and b[q + 2:q + 8] == b"MQIsdp":
            return MQTT | (LOGIN if b[q + 9] & 0x40 else 0)
    if m >= 16 and _u32le(b, 0) >= n and _u32le(b, 12) in (1, 2004, 2010, 2011, 2012, 2013) \
            and (_u32le(b, 0) == n or _mongo_goes_on(b, m)):
        return MONGODB
    if m >= 28 and c & 0x80 and (_u32(b, 0) & 0x7FFFFFFF) == n - 4 and _u32(b, 8) == 0 and _u32(b, 12) == 2 \
            and 100000 <= _u32(b, 16) <= 100400:
        return SUNRPC
    if m >= 19 and b[:16] == b"\xff" * 16 and 1 <= b[18] <= 5 and 19 <= _u16(b, 16) <= 4096:
        return BGP
    if m >= 10 and _u16(b, 0) == n and b[2] == 0 and b[3] == 0 and b[4] == 1 \
            and (b"(DESCRIPTION" in b or b"(CONNECT_DATA" in b):
        return TNS
    if m >= 12 and _u16(b, 0) == n and _u32(b, 4) == 0x1A2B3C4D:
        return PPTP
    if n >= 16 and _u16(b, 0) == n - 2 and b[2] in _OPENVPN_RESETS \
            and (sp == 1194 or dp == 1194 or _openvpn_reset(b[2:], m - 2, n - 2)):
        return OPENVPN
    if _ssl2_hello(b, m, n):
        return TLS | (SSL2 if b[3] == 0 else 0)
    if _modbus(b, m, n, sp == 502 or dp == 502):
        return MODBUS
    if _dnp3(b, m):
        return DNP3
    if _s7comm(b, m, n):
        return S7COMM
    if _iec104(b, m, n, sp == 2404 or dp == 2404):
        return IEC104
    if _enip(b, m, n, sp == 44818 or dp == 44818):
        return ENIP
    if c == 3 and m >= 9 and (((sp == 1935 or dp == 1935) and n >= 512) or (n == 1537 and b[6] == 0)):
        return RTMP
    return NONE


def _simple_bind(b, m, q):
    """LDAP bindRequest at q with a name and a simple (cleartext) password."""
    q += 1
    if q >= m:
        return False
    k = b[q]
    q += 1 if k < 0x80 else 1 + (k & 0x7F)
    if q + 5 > m or b[q] != 2 or b[q + 1] != 1 or b[q + 3] != 4 or b[q + 4] >= 0x80:
        return False
    dn = b[q + 4]
    q += 5 + dn
    return dn > 0 and q + 2 <= m and b[q] == 0x80 and b[q + 1] > 0


def udp(b, n, sp, dp):
    m = len(b)
    if m < 4:
        return NONE
    c = b[0]
    if _dns(b, m, n):
        return DNS
    if n >= 240 and m >= 240 and (c == 1 or c == 2) and b[1] == 1 and b[2] == 6 and b[236:240] == b"\x63\x82\x53\x63":
        return DHCP
    if (sp == 546 or sp == 547) and (dp == 546 or dp == 547) and _dhcpv6(b, m, n):
        return DHCPV6
    if (sp == 3389 or dp == 3389) and n >= 16 and m >= 16 and b[:4] == b"\xff\xff\xff\xff" and b[7] & 1 \
            and b[6] < 0x20 and 1132 <= _u16(b, 12) <= 1232 and 1132 <= _u16(b, 14) <= 1232:
        return RDP
    if m >= 8 and n >= 20 and c & 0xC0 == 0 and _u32(b, 4) == 0x2112A442 and _u16(b, 2) == n - 20:
        return STUN
    if c & 0xC0 == 0xC0 and m >= 6 and b[5] <= 20:
        v = _u32(b, 1)
        if v == 1 or v == 0x6B3343CF:
            if _quic_long(b, m, n, ((c >> 4) + (0 if v == 1 else 3)) & 3):
                return QUIC
        elif v >> 8 == 0xFF0000 or v & 0xFFFFFF00 == 0x51303000 or v & 0xFFFFFFF0 == 0xFACEB000:
            return QUIC
    if m >= 13 and c & 0x09 == 0x09 and c & 0x80 == 0 and b[9] == 0x51 and b[10] == 0x30 and 48 <= b[11] <= 57 \
            and 48 <= b[12] <= 57:
        return QUIC
    if 20 <= c <= 25 and m >= 13 and b[1] == 0xFE and (b[2] == 0xFF or b[2] == 0xFD or b[2] == 0xFC):
        return DTLS
    if _dcerpc4(b, m, n):
        return DCERPC
    if b[1] == 0 and b[2] == 0 and b[3] == 0 and (
            (c == 1 and n == 148) or (c == 2 and n == 92) or (c == 3 and n == 64)
            or (c == 4 and n >= 32 and n % 16 == 0 and m >= 16 and b[12:16] == b"\x00\x00\x00\x00")):
        return WIREGUARD
    if (n == 48 or ((sp == 123 or dp == 123) and n >= 48)) and 1 <= (c >> 3) & 7 <= 4 and 1 <= c & 7 <= 5 \
            and (sp == 123 or dp == 123 or (b[1] <= 16 and b[2] <= 17 and (b[3] == 0 or b[3] >= 0xE0))):
        return NTP
    if (sp == 123 or dp == 123) and _ntp_control(b, m, n):
        return NTP
    if _enip(b, m, n, sp == 44818 or dp == 44818):
        return ENIP
    if _bacnet(b, m, n, 47808 <= sp <= 47817 or 47808 <= dp <= 47817):
        return BACNET
    if _dnp3(b, m):
        return DNP3
    if _sflow(b, m, n):
        return SFLOW
    if c == 0x30:
        h, ln = _ber(b, m)
        if h and h + ln == n and m >= h + 4 and b[h] == 2 and b[h + 1] == 1 and b[h + 2] in (0, 1, 3) \
                and (b[h + 3] == 4 or b[h + 3] == 0x30):
            return SNMP
    if 65 <= c <= 90:
        if b.startswith(b"M-SEARCH ") or b.startswith(b"NOTIFY * ") or b.startswith(b"HTTP/1.1 "):
            return SSDP
        if _request_line(b) == SIP:
            return SIP
    if c == 0x3C and m >= 5 and 48 <= b[1] <= 57 and (b[2] == 0x3E or (48 <= b[2] <= 57 and (
            b[3] == 0x3E or (48 <= b[3] <= 57 and b[4] == 0x3E)))):
        return SYSLOG
    if c == 0x64 and (b.startswith(b"d1:ad2:id20:") or b.startswith(b"d1:rd2:id20:") or b.startswith(b"d2:ip")
                      or (b.startswith(b"d1:") and b"1:y1:" in b)):
        return BITTORRENT
    if n >= 28 and m >= 28:
        o = 4 if (sp == 4500 or dp == 4500) and _u32(b, 0) == 0 and m >= 32 else 0
        if (b[o + 17] == 0x10 or b[o + 17] == 0x20) and _u32(b, o + 24) == n - o:
            return IKE
    if c in _OPENVPN_RESETS and (sp == 1194 or dp == 1194 or _openvpn_reset(b, m, n)):
        return OPENVPN
    if c == 0 and (b[1] == 1 or b[1] == 2) and 6 <= n <= m and b[n - 1] == 0:
        low = b[:n].lower()
        if b"\x00octet\x00" in low or b"\x00netascii\x00" in low:
            return TFTP
    if n >= 20 and c in (1, 2, 3, 4, 5, 11, 12, 13) and _u16(b, 2) == n and n <= 4096:
        got = _radius(b, m, n)
        if got and (sp in _RADIUS_PORTS or dp in _RADIUS_PORTS or (got == 2 and (c == 1 or c == 4))):
            return RADIUS
    if c in _KRB:
        h, ln = _ber(b, m)
        if h and h + ln == n and n >= 20 and m > h and b[h] == 0x30:
            return KERBEROS
    if c == 0 and n >= 20:
        if b[1] == 5 and 1 <= _u16(b, 2) <= 30 and n == 24 + 48 * _u16(b, 2):
            return NETFLOW
        if b[1] == 10 and _u16(b, 2) == n:
            return NETFLOW
        if b[1] == 9 and _u16(b, 2) >= 1 and (sp in _NETFLOW_PORTS or dp in _NETFLOW_PORTS):
            return NETFLOW
    if n >= 24 and m >= 16 and _u32(b, 4) == 0 and _u32(b, 8) == 2 and 100000 <= _u32(b, 12) <= 100400:
        return SUNRPC
    return NONE


def _program(b):
    """An ELF or Mach-O file; a fat Mach-O file shares its magic with Java classes, which start at version 45."""
    return b[:4] in _MACHO or b.startswith(b"\x7fELF") \
        or (b.startswith(b"\xca\xfe\xba\xbe") and len(b) >= 8 and 1 <= _u32(b, 4) < 45)


def _portable(b):
    """A PE header where an MZ file says it is."""
    if len(b) < 64:
        return False
    at = _u32le(b, 60)
    return b[at:at + 4] == b"PE\x00\x00"


def body_facts(b, kind, encoded):
    """The start of an HTTP body, its class of type and whether it is encoded -> EXECUTABLE and MISFIT."""
    if b.startswith(b"MZ"):
        got = EXECUTABLE if kind == PROGRAM or _portable(b) else 0
        return got | MISFIT if kind == SHOWN else got
    if _program(b):
        return EXECUTABLE | MISFIT if kind == SHOWN else EXECUTABLE
    if b.startswith(b"#!"):
        return EXECUTABLE if b[2:34].lstrip(b" \t").startswith(b"/") else 0
    if kind == SHOWN and (b.startswith(_ARCHIVES) or (not encoded and b.startswith(b"\x1f\x8b\x08"))):
        return MISFIT
    return 0


def _header(low, name):
    """The value of a header in a lower-case head, b"" without it; ``name`` has its line end and colon."""
    i = low.find(name)
    if i < 0:
        return b""
    i += len(name)
    stop = low.find(b"\n", i)
    return low[i:stop if stop >= 0 else len(low)].strip(b" \t\r")


def body_kind(low):
    """The lower-case head of an answer -> the class of its type, whether it is encoded, whether it is chunked."""
    shown = _header(low, b"\ncontent-type:")
    if shown.startswith(_SHOWN_TYPES):
        kind = SHOWN
    else:
        kind = PROGRAM if any(name in shown for name in _PROGRAM_TYPES) else OTHER
    return (kind, _header(low, b"\ncontent-encoding:") not in (b"", b"identity"),
            b"chunked" in _header(low, b"\ntransfer-encoding:"))


def after_chunk_size(b):
    """The bytes behind the line that gives the size of a chunk."""
    i = b.find(b"\n", 0, 64)
    return b[i + 1:] if i >= 0 else b


def credentials(low):
    return b"\nauthorization:" in low or b"\nproxy-authorization:" in low


def login_goes_on(low):
    """An answer 401 or 407 that is a step of the login: an NTLM or Negotiate challenge, a stale Digest nonce."""
    for name in _ASKS_LOGIN:
        i = low.find(name)
        while i >= 0:
            asked = _header(low[i:], name)
            if asked.startswith((b"ntlm ", b"negotiate ")) or b"stale=true" in asked or b'stale="true"' in asked:
                return True
            i = low.find(name, i + 1)
    return False


def mail_login(app, b, tried):
    """A line of FTP, POP3, IMAP or SMTP after a login was tried or not -> (whether one is open now, refused)."""
    if app == SMTP:
        return tried, len(b) > 3 and b.startswith(b"535") and b[3] in b" -"
    if app == IMAP:
        return _imap_login(b, tried)
    word = bytes(b[:5]).upper()
    if app == FTP:
        if word == b"USER " or word == b"PASS ":
            return True, False
        if len(b) > 3 and all(48 <= x <= 57 for x in b[:3]) and b[3] in b" -":
            return False, tried and b.startswith(b"530")
        return tried, False
    if word == b"PASS " or word == b"APOP " or word == b"AUTH ":
        return True, False
    if word.startswith(b"-ERR"):
        return False, tried and (b[5:6] != b"[" or bytes(b[5:11]).upper() == b"[AUTH]")
    return tried and not word.startswith(b"+OK"), False


def _imap_login(b, tried):
    p = 0
    b = bytes(b[:512])
    for _ in range(8):
        stop = b.find(b"\n", p)
        line = b[p:stop if stop >= 0 else len(b)]
        i = line.find(b" ", 0, 32)
        if i > 0 and line[0] not in b"*+":
            said = line[i + 1:i + 14].upper()
            if said.startswith(b"LOGIN ") or said == b"AUTHENTICATE ":
                return True, False
            if tried and said[:3].rstrip(b" \r") in (b"OK", b"NO", b"BAD"):
                return False, said[:3].rstrip(b" \r") == b"NO"
        if stop < 0 or not tried:
            break
        p = stop + 1
    return tried, False


def smb_facts(b):
    """An SMB message at the start of a segment: a file written from its start as MZ, a session setup refused."""
    m = len(b)
    if m < 39 or b[0] or b[5:8] != b"SMB":
        return 0
    if b[4] == 0xFF:
        return _smb1_facts(b, m)
    if b[4] != 0xFE:
        return 0
    p = 4
    got = 0
    for _ in range(4):
        if p + 64 > m or b[p:p + 4] != b"\xfeSMB":
            break
        command = b[p + 12] | (b[p + 13] << 8)
        if b[p + 16] & 1:
            if command == 1 and _u32le(b, p + 8) == LOGON_FAILURE:
                got |= DENIED
        elif command == 9 and p + 80 <= m and b[p + 64] == 49 and not any(b[p + 72:p + 80]):
            q = p + (b[p + 66] | (b[p + 67] << 8))
            if q >= p + 64 and b[q:q + 2] == b"MZ":
                got |= EXECUTABLE
        ahead = _u32le(b, p + 20)
        if not ahead:
            break
        p += ahead
    return got


def _smb1_facts(b, m):
    command = b[8]
    if b[13] & 0x80:
        return DENIED if command == 0x73 and _u32le(b, 9) == LOGON_FAILURE else 0
    words = b[36]
    if command == 0x2F and (words == 12 or words == 14) and m >= 65:
        if any(b[43:47]) or (words == 14 and any(b[61:65])):
            return 0
        q = 4 + (b[59] | (b[60] << 8))
    elif command == 0x0B and words == 5 and m >= 54 and not any(b[41:45]):
        q = 52
    else:
        return 0
    return EXECUTABLE if q >= 37 and b[q:q + 2] == b"MZ" else 0


def _element(b, p, end):
    """The BER element at p -> (tag, start, end) of its content, None where it does not fit in ``end``."""
    if p + 2 > end:
        return None
    size = b[p + 1]
    q = p + 2
    if size & 0x80:
        k = size & 0x7F
        if not 1 <= k <= 4 or q + k > end:
            return None
        size = int.from_bytes(b[q:q + k], "big")
        q += k
    return (b[p], q, q + size) if q + size <= end else None


def _elements(b, p, end):
    got = []
    while p < end:
        e = _element(b, p, end)
        if e is None:
            break
        got.append(e)
        p = e[2]
    return got


def _inside(b, e, tag):
    """The content of the one element of ``tag`` inside e, None without it."""
    got = _element(b, e[1], e[2])
    return got if got is not None and got[0] == tag else None


def _tagged(b, e, tag):
    for part in _elements(b, e[1], e[2]):
        if part[0] == tag:
            return part
    return None


def kerberos_facts(b):
    """A Kerberos message -> (DENIED for error 24 or ROAST for a ticket asked for with RC4 alone, the service)."""
    outer = _element(b, 0, len(b))
    if outer is None or (outer[0] != 0x6C and outer[0] != 0x7E):
        return 0, b""
    seq = _inside(b, outer, 0x30)
    if seq is None:
        return 0, b""
    if outer[0] == 0x7E:
        code = _tagged(b, seq, 0xA6)
        code = code and _inside(b, code, 0x02)
        return (DENIED if code and b[code[1]:code[2]] == b"\x18" else 0), b""
    body = _tagged(b, seq, 0xA4)
    body = body and _inside(b, body, 0x30)
    if not body:
        return 0, b""
    kinds = _tagged(b, body, 0xA8)
    kinds = kinds and _inside(b, kinds, 0x30)
    name = _tagged(b, body, 0xA3)
    name = name and _inside(b, name, 0x30)
    name = name and _tagged(b, name, 0xA1)
    name = name and _inside(b, name, 0x30)
    if not kinds or not name:
        return 0, b""
    asked = [b[e[1]] for e in _elements(b, kinds[1], kinds[2]) if e[0] == 0x02 and e[2] - e[1] == 1]
    parts = [bytes(b[e[1]:e[2]]) for e in _elements(b, name[1], name[2])]
    if 23 not in asked or any(17 <= kind <= 20 for kind in asked) or not parts or parts[0].lower() == b"krbtgt":
        return 0, b""
    return ROAST, b"/".join(parts)[:255]


def _moment(b, e):
    """UTCTime or GeneralizedTime in UTC -> Unix seconds, None if it is not one."""
    text = b[e[1]:e[2]]
    long = e[0] == 0x18
    if (e[0] != 0x17 and not long) or text[-1:] != b"Z":
        return None
    text = text[:-1]
    if len(text) not in ((12, 14) if long else (10, 12)) or not all(48 <= x <= 57 for x in text):
        return None
    if long:
        year, text = int(text[:4]), text[4:]
    else:
        year, text = int(text[:2]), text[2:]
        year += 1900 if year >= 50 else 2000
    month, day, hour, minute = (int(text[i:i + 2]) for i in range(0, 8, 2))
    second = int(text[8:10]) if len(text) == 10 else 0
    if not 1 <= month <= 12 or not 1 <= day <= 31 or hour > 23 or minute > 59 or second > 60:
        return None
    y = year if month > 2 else year - 1
    days = 365 * y + y // 4 - y // 100 + y // 400 + (153 * ((month + 9) % 12) + 2) // 5 + day - 719469
    return days * 86400 + hour * 3600 + minute * 60 + second


def certificate(b):
    """X.509 certificate (DER) -> (the host names it is for, not before, not after), None if it cannot be walked."""
    outer = _element(b, 0, len(b))
    body = outer and outer[0] == 0x30 and _inside(b, outer, 0x30)
    if not body:
        return None
    parts = _elements(b, body[1], body[2])
    seqs = [e for e in parts if e[0] == 0x30]
    if len(seqs) < 4:
        return None
    names = []
    for part in parts:
        listed = _inside(b, part, 0x30) if part[0] == 0xA3 else None
        for ext in _elements(b, listed[1], listed[2]) if listed else ():
            fields = _elements(b, ext[1], ext[2])
            if fields and b[fields[0][1]:fields[0][2]] == b"\x55\x1d\x11" and fields[-1][0] == 0x04:
                alt = _inside(b, fields[-1], 0x30)
                names += [b[e[1]:e[2]] for e in (_elements(b, alt[1], alt[2]) if alt else ()) if e[0] == 0x82]
    if not names:
        names = _common_name(b, seqs[3])
    span = _elements(b, seqs[2][1], seqs[2][2])
    whole = len(span) == 2
    return ([bytes(name).lower().rstrip(b".") for name in names],
            _moment(b, span[0]) if whole else None, _moment(b, span[1]) if whole else None)


def _common_name(b, subject):
    """The last common name of a subject, in a list, empty without one."""
    found = []
    for group in _elements(b, subject[1], subject[2]):
        for pair in _elements(b, group[1], group[2]):
            fields = _elements(b, pair[1], pair[2])
            if len(fields) == 2 and b[fields[0][1]:fields[0][2]] == b"\x55\x04\x03":
                found = [b[fields[1][1]:fields[1][2]]]
    return found


def certificate_facts(cert, host, ts):
    """What is wrong with a certificate for a host asked for (b"" when none was) at a time."""
    names, start, stop = cert
    got = 0
    if ts >= CLOCK_SET and ((start is not None and ts < start) or (stop is not None and ts > stop)):
        got = EXPIRED
    host = host.lower().rstrip(b".")
    if not host or b":" in host or all(x == 46 or 48 <= x <= 57 for x in host):
        return got
    i = host.find(b".")
    wild = b"*" + host[i:] if i > 0 else host
    return got if host in names or wild in names else got | CERTNAME


def _block_list_name(name):
    """An address asked for in a block list: its four numbers or 32 hex digits, reversed, before the name of the list."""
    parts = name.split(".", 4)
    if len(parts) == 5 and all(part.isdigit() and len(part) <= 3 for part in parts[:4]):
        return True
    return len(name) > 64 and name[1:64:2] == "." * 32 and all(c in "0123456789abcdef" for c in name[0:64:2])


def failed_name(name):
    """A name whose failure tells something: more than one label, no address reversed, for itself or for a block list."""
    return "." in name and not name.endswith(("in-addr.arpa", "ip6.arpa")) and not _block_list_name(name)
