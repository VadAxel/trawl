"""FTP data connections, mail logins as the dialogue has them, and the smaller readers that carry files or logins."""

import base64
import hashlib
import os
import struct

from py_func import extract
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ipv4, udp
from tests.test_extract import BODY, EXE, MAIL, Conn, _ssh_packet, _string, by_kind, got, opened
from tests.test_tlsdec import Fake13

CLIENT, SERVER = "10.0.0.5", "203.0.113.9"


def ftp_start(w, server=SERVER):
    c = Conn(w, CLIENT, server, 40000, 21)
    c.s2c(b"220 ready\r\n")
    c.c2s(b"USER axel\r\n")
    c.s2c(b"331 Password required\r\n")
    c.c2s(b"PASS hunter2\r\n")
    c.s2c(b"230 Logged in\r\n")
    return c


def passive(c, w, command, data, cport, port=50000, said=None, captured=True, side=1, **how):
    """One transfer in passive mode: the announcement, the command and its data connection."""
    c.c2s(b"PASV\r\n")
    c.s2c(b"227 Entering Passive Mode (%s,%d,%d)\r\n" % ((said or SERVER).replace(".", ",").encode(), port >> 8, port & 255))
    c.c2s(command + b"\r\n")
    c.s2c(b"150 Opening\r\n")
    if captured:
        d = Conn(w, CLIENT, SERVER, cport, port, t=c.t + 0.1)
        d.say(side, data, **how)
        d.close()
        c.t = d.t
    c.t += 30
    c.s2c(b"226 Transfer complete\r\n")


def files_of(tmp_path, port=21):
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    return s, reader, by_kind(got(s, reader, port)[0], "file")


def test_ftp_transfers_take_their_own_data_connection(tmp_path):
    first, second, fourth, sent = b"first " * 300, b"second " * 500, b"fourth " * 100, b"sent " * 90
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = ftp_start(w)
    passive(c, w, b"RETR first.bin", first, 40001)
    passive(c, w, b"RETR second.bin", second, 40002)
    passive(c, w, b"RETR third.bin", b"", 40003, captured=False)
    passive(c, w, b"RETR fourth.bin", fourth, 40004)
    c.c2s(b"PORT 10,0,0,5,156,74\r\n")
    c.s2c(b"200 ok\r\n")
    c.c2s(b"STOR sent.bin\r\n")
    d = Conn(w, SERVER, CLIENT, 20, 40010, t=c.t + 0.1)
    d.s2c(sent)
    d.close()
    c.close()
    w.close()
    s, reader, files = files_of(tmp_path)
    assert [(f["text"], f["info"]) for f in files] == [
        ("first.bin", "download, 1.8 kB"), ("second.bin", "download, 3.5 kB"), ("third.bin", "download, data not captured"),
        ("fourth.bin", "download, 700 B"), ("sent.bin", "upload, 450 B")]
    assert [extract.payload(s, reader, f) for f in files] == [first, second, b"", fourth, sent]
    assert ["sha256", hashlib.sha256(second).hexdigest()] in files[1]["fields"]
    flows = [dict(f["fields"]).get("data flow") for f in files]
    assert flows[2] is None and len(set(flows)) == 5


def test_ftp_answer_that_names_another_address(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = ftp_start(w)
    passive(c, w, b"RETR tool.bin", EXE, 40001, said="192.168.1.9")
    c.close()
    w.close()
    s, reader, files = files_of(tmp_path)
    assert files[0]["info"] == "download, 3.0 kB" and extract.payload(s, reader, files[0]) == EXE


def test_ftp_items_say_what_the_file_lacks(tmp_path, monkeypatch):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = ftp_start(w)
    passive(c, w, b"RETR holed.bin", BODY, 40001, drop=3)
    c.c2s(b"REST 5000\r\n")
    c.s2c(b"350 Restarting\r\n")
    passive(c, w, b"RETR resumed.bin", BODY[5000:], 40002)
    passive(c, w, b"RETR whole.bin", BODY, 40003)
    c.close()
    w.close()
    s, reader, files = files_of(tmp_path)
    assert [f["info"] for f in files] == ["download, 9.5 kB, 700 B missing", "download, 5.2 kB, from byte 5000", "download, 10.2 kB"]
    assert [["complete", "no"] in f["fields"] for f in files] == [True, True, False]
    assert ["starts at byte", "5000"] in files[1]["fields"] and not any(k == "sha256" for f in files[:2] for k, _ in f["fields"])
    monkeypatch.setattr(extract, "CAP", 4096)
    cut = by_kind(got(s, reader, 21)[0], "file")[2]
    assert cut["info"] == "download, first 4.2 kB only" and ["complete", "no"] in cut["fields"]


def tls_data(w, f, cport, t):
    d = Conn(w, CLIENT, SERVER, cport, 50000, t=t)
    at = [0, 0]
    for side, n in f.order:
        d.say(side, bytes(f.raw[side][at[side]:at[side] + n]))
        at[side] += n
    d.close()
    return d.t


def test_ftp_data_inside_tls(tmp_path):
    f = Fake13()
    f.server_flight()
    f.client_finished()
    for i in range(0, len(EXE), 1000):
        f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, EXE[i:i + 1000])
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = ftp_start(w)
    c.c2s(b"PASV\r\n")
    c.s2c(b"227 Entering Passive Mode (203,0,113,9,195,80)\r\n")
    c.c2s(b"RETR tool.bin\r\n")
    c.t = tls_data(w, f, 40001, c.t + 0.1)
    c.s2c(b"226 Transfer complete\r\n")
    c.close()
    w.close()
    s, reader, files = files_of(tmp_path)
    assert files[0]["info"] == "download, data connection encrypted" and "ref" not in files[0] and "name" not in files[0]
    assert extract.payload(s, reader, files[0]) == b""
    s.keys = f.log()
    opened_file = by_kind(got(s, reader, 21)[0], "file")[0]
    assert opened_file["info"] == "download, 3.0 kB" and ["data connection", "decrypted"] in opened_file["fields"]
    assert extract.payload(s, reader, opened_file) == EXE
    assert ["sha256", hashlib.sha256(EXE).hexdigest()] in opened_file["fields"]


def b64line(raw):
    return base64.b64encode(raw) + b"\r\n"


def logins(s, reader, where):
    return [i["text"] for i in by_kind(got(s, reader, where)[0], "login")]


def test_a_login_line_cut_by_a_hole_keeps_what_was_captured(tmp_path):
    password = b"correct horse battery staple"
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    for port, asked in ((40000, ((b"AUTH LOGIN\r\n", b"334 VXNlcm5hbWU6\r\n"), (b64line(b"bob"), b"334 UGFzc3dvcmQ6\r\n"),
                                 (b64line(password), b"235 ok\r\n"))),
                        (40001, ((b"AUTH PLAIN\r\n", b"334 \r\n"), (b64line(b"\x00bob\x00" + password), b"235 ok\r\n")))):
        c = Conn(w, CLIENT, "203.0.113.25", port, 25, t=1000.0 + port, mss=40)
        c.s2c(b"220 mx ESMTP\r\n")
        for said, answer in asked:
            c.c2s(said, drop=1)
            c.s2c(answer)
        c.c2s(b"QUIT\r\n")
        c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    assert logins(s, reader, 40000) == ["bob / correct horse battery staple"]
    assert logins(s, reader, 40001) == ["bob / correct horse battery sta…"]


def test_mail_logins_follow_the_dialogue(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    refused = Conn(w, CLIENT, "203.0.113.25", 40000, 25)
    for said, answer in ((b"", b"220 mx ESMTP\r\n"), (b"EHLO laptop\r\n", b"250 ok\r\n"), (b"AUTH LOGIN\r\n", b"504 no such mechanism\r\n"),
                         (b"MAIL FROM:<axel@example.se>\r\n", b"250 ok\r\n"), (b"RCPT TO:<bob@example.org>\r\n", b"250 ok\r\n"),
                         (b"DATA\r\n", b"354 go\r\n"), (MAIL + b".\r\n", b"250 queued\r\n")):
        refused.c2s(said)
        refused.s2c(answer)
    refused.close()
    plain = Conn(w, CLIENT, "203.0.113.25", 40001, 25, t=1500.0)
    for said, answer in ((b"", b"220 mx ESMTP\r\n"), (b"EHLO laptop\r\n", b"250 ok\r\n"), (b"AUTH PLAIN\r\n", b"334 \r\n"),
                         (b64line(b"\x00bob\x00battery staple"), b"235 ok\r\n"), (b"QUIT\r\n", b"221 bye\r\n")):
        plain.c2s(said)
        plain.s2c(answer)
    plain.close()
    first = Conn(w, CLIENT, "203.0.113.143", 40002, 143, t=2000.0)
    first.s2c(b"* OK IMAP4rev1 SASL-IR\r\n")
    first.c2s(b"a1 AUTHENTICATE LOGIN " + b64line(b"alice"))
    first.s2c(b"+ UGFzc3dvcmQ6\r\n")
    first.c2s(b64line(b"Winter2026!"))
    first.s2c(b"a1 OK done\r\n")
    first.c2s(b"a2 SELECT INBOX\r\n")
    first.close()
    again = Conn(w, CLIENT, "203.0.113.143", 40003, 143, t=3000.0)
    again.s2c(b"* OK IMAP4rev1\r\n")
    again.c2s(b"a1 AUTHENTICATE PLAIN\r\n")
    again.s2c(b"a1 NO not offered\r\n")
    again.c2s(b'a2 LOGIN carol "s3cret pass"\r\n')
    again.s2c(b"a2 OK done\r\n")
    again.close()
    pop = Conn(w, CLIENT, "203.0.113.110", 40004, 110, t=4000.0)
    for said, answer in ((b"", b"+OK ready\r\n"), (b"AUTH PLAIN\r\n", b"+ \r\n"), (b64line(b"\x00erin\x00Erin-Pw"), b"+OK\r\n"),
                         (b"RETR 1\r\n", b"+OK 100 octets\r\n" + MAIL + b".\r\n"), (b"QUIT\r\n", b"+OK bye\r\n")):
        pop.c2s(said)
        pop.s2c(answer)
    pop.close()
    step = Conn(w, CLIENT, "203.0.113.110", 40005, 110, t=5000.0)
    for said, answer in ((b"", b"+OK ready\r\n"), (b"AUTH LOGIN\r\n", b"+ VXNlcm5hbWU6\r\n"), (b64line(b"frank"), b"+ UGFzc3dvcmQ6\r\n"),
                         (b64line(b"Frank-Pw"), b"+OK\r\n"), (b"QUIT\r\n", b"+OK bye\r\n")):
        step.c2s(said)
        step.s2c(answer)
    step.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    turned_down = got(s, reader, "port:25 cport:40000")[0]
    assert by_kind(turned_down, "login") == []
    assert ["envelope from", "<axel@example.se>"] in by_kind(turned_down, "mail")[0]["fields"]
    assert logins(s, reader, "port:25 cport:40001") == ["bob / battery staple"]
    assert logins(s, reader, "port:143 cport:40002") == ["alice / Winter2026!"]
    assert logins(s, reader, "port:143 cport:40003") == ["carol / s3cret pass"]
    assert logins(s, reader, "port:110 cport:40004") == ["erin / Erin-Pw"]
    assert by_kind(got(s, reader, "port:110 cport:40004")[0], "mail")[0]["text"] == "Räksmörgås"
    assert logins(s, reader, "port:110 cport:40005") == ["frank / Frank-Pw"]


def test_mail_sent_in_chunks(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, CLIENT, "203.0.113.25", 40000, 25)
    c.s2c(b"220 mx ESMTP\r\n")
    c.c2s(b"EHLO laptop\r\n")
    c.s2c(b"250-mx\r\n250 CHUNKING\r\n")
    c.c2s(b"MAIL FROM:<axel@example.se>\r\nRCPT TO:<bob@example.org>\r\nBDAT 300\r\n" + MAIL[:300]
          + b"BDAT %d LAST\r\n" % (len(MAIL) - 300) + MAIL[300:] + b"QUIT\r\n")
    c.s2c(b"250 ok\r\n250 ok\r\n250 ok\r\n250 queued\r\n221 bye\r\n")
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 25)
    mail = by_kind(items, "mail")
    assert len(mail) == 1 and mail[0]["data"] == MAIL and ["envelope to", "<bob@example.org>"] in mail[0]["fields"]
    assert by_kind(items, "file")[0]["data"] == EXE


def test_ssh_with_group_exchange(tmp_path):
    lists = [b"diffie-hellman-group-exchange-sha256", b"ssh-rsa", b"aes256-ctr", b"aes256-ctr", b"hmac-sha2-256",
             b"hmac-sha2-256", b"none", b"none", b"", b""]
    kexinit = _ssh_packet(b"\x14" + bytes(16) + b"".join(_string(x) for x in lists) + bytes(5))
    blob = _string(b"ssh-rsa") + _string(b"\x01\x00\x01") + _string(b"\x00" + bytes(range(1, 256)) + b"\x07")
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, CLIENT, SERVER, 40000, 22)
    c.c2s(b"SSH-2.0-OpenSSH_6.7\r\n" + kexinit)
    c.s2c(b"SSH-2.0-OpenSSH_6.7\r\n" + kexinit)
    c.c2s(_ssh_packet(b"\x22" + struct.pack("!III", 1024, 3072, 8192)))
    c.s2c(_ssh_packet(b"\x1f" + _string(b"\x00\xd3" + bytes(range(255))) + _string(b"\x02")))
    c.c2s(_ssh_packet(b"\x20" + _string(bytes(256))))
    c.s2c(_ssh_packet(b"\x21" + _string(blob) + _string(bytes(256)) + _string(bytes(271))) + _ssh_packet(b"\x15"))
    c.s2c(os.urandom(200))
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 22)
    assert by_kind(items, "note") == [] and len(by_kind(items, "ssh")) == 3
    key = by_kind(items, "key")
    assert len(key) == 1 and key[0]["text"].startswith("ssh-rsa 2048 SHA256:")
    assert extract.host_key(_string(b"\x00\xd3" + bytes(range(255)))) is None


def ldap_bind(number, dn, password):
    body = b"\x02\x01\x03\x04" + bytes([len(dn)]) + dn + b"\x80" + bytes([len(password)]) + password
    message = b"\x02\x01" + bytes([number]) + b"\x60" + bytes([len(body)]) + body
    return b"\x30" + bytes([len(message)]) + message


def test_every_ldap_bind_and_postgres_behind_a_tls_request(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, CLIENT, "10.0.0.20", 40000, 389)
    for n, (dn, password) in enumerate(((b"cn=service,dc=corp", b"svc-pw"), (b"cn=alice,dc=corp", b"alice-pw"),
                                        (b"cn=service,dc=corp", b"svc-pw"))):
        c.c2s(ldap_bind(n + 1, dn, password))
        c.s2c(b"\x30\x0c\x02\x01" + bytes([n + 1]) + b"\x61\x07\x0a\x01\x00\x04\x00\x04\x00")
    c.close()
    startup = b"\x00\x03\x00\x00user\x00axel\x00database\x00shop\x00\x00"
    p = Conn(w, CLIENT, "10.0.0.21", 40001, 5432, t=2000.0)
    p.c2s(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
    p.s2c(b"N")
    p.c2s(struct.pack("!I", len(startup) + 4) + startup)
    p.s2c(b"R\x00\x00\x00\x08\x00\x00\x00\x03")
    p.c2s(b"p" + struct.pack("!I", 4 + 8) + b"shop-pw\x00")
    p.s2c(b"R\x00\x00\x00\x08\x00\x00\x00\x00")
    p.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    assert logins(s, reader, 389) == ["cn=service,dc=corp / svc-pw", "cn=alice,dc=corp / alice-pw"]
    items, _ = got(s, reader, 5432)
    assert [(i["kind"], i["text"], i["info"]) for i in items] == [
        ("sql", "postgres axel", "shop"), ("login", "axel / shop-pw", "PostgreSQL 10.0.0.21")]


def tftp_data(number, body):
    return struct.pack("!HH", 3, number & 0xFFFF) + body


def test_tftp_file(tmp_path):
    content = BODY[:1124]
    blocks = [content[i:i + 512] for i in range(0, len(content), 512)]
    client, server = ip4(CLIENT), ip4("10.0.0.9")
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    w.write(1.0, eth(ipv4(client, server, 17, udp(40000, 69, b"\x00\x01boot.cfg\x00octet\x00"))))
    when = 1.0
    for n, block in enumerate(blocks):
        for _ in range(2 if n == 1 else 1):
            when += 0.01
            w.write(when, eth(ipv4(server, client, 17, udp(50001, 40000, tftp_data(n + 1, block)))))
        w.write(when + 0.001, eth(ipv4(client, server, 17, udp(40000, 50001, struct.pack("!HH", 4, n + 1)))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 69)
    assert [(i["kind"], i["text"]) for i in items] == [("tftp", "read boot.cfg"), ("file", "boot.cfg")]
    assert items[1]["data"] == content and not any(k == "complete" for k, _ in items[1]["fields"])


def test_tftp_block_numbers_wrap():
    t = extract.Talk()
    t.chunks = [[0, bytearray(tftp_data(n, bytes([n % 251])))] for n in range(1, 65540)] + [[0, bytearray(tftp_data(65540, b""))]]
    data, whole = extract._tftp_file(t)
    assert whole and data == bytes(n % 251 for n in range(1, 65540))
    t.chunks = t.chunks[:70000 - 65540]
    assert extract._tftp_file(t)[1] is False


def record(owner, kind, rdata):
    return synth.dns_name(owner) + struct.pack("!HHIH", kind, 1, 60, len(rdata)) + rdata


def dns_message(name, rcode=0, answers=(), authority=()):
    return struct.pack("!HHHHHH", 7, 0x8180 | rcode, 1, len(answers), len(authority), 0) + synth.dns_name(name) + \
        struct.pack("!HH", 1, 1) + b"".join(record(*r) for r in tuple(answers) + tuple(authority))


def test_dns_answers_and_what_is_not_one(tmp_path):
    soa = synth.dns_name("ns1.example.com") + synth.dns_name("host.example.com") + struct.pack("!IIIII", 2026, 1, 2, 3, 4)
    key = b"v=DKIM1; p=" + b"A" * 116, b"B" * 98
    replies = [dns_message("gone.example.com", 3, authority=[("example.com", 6, soa)]),
               dns_message("example.com", answers=[("example.com", 16, b"".join(bytes([len(k)]) + k for k in key)),
                                                   ("example.com", 6, soa),
                                                   ("example.com", 257, b"\x00\x05issueletsencrypt.org"),
                                                   ("example.com", 65, b"\x00\x01" + synth.dns_name("svc.example.com"))])]
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    w.write(1.0, eth(ipv4(ip4(CLIENT), ip4("10.0.0.1"), 17, udp(40000, 53, synth.dns_query("gone.example.com")))))
    for n, reply in enumerate(replies):
        w.write(1.1 + n, eth(ipv4(ip4("10.0.0.1"), ip4(CLIENT), 17, udp(53, 40000, reply))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 53)
    assert [i["text"] for i in items] == [
        "gone.example.com NXDOMAIN", "example.com SOA ns1.example.com host.example.com 2026",
        "example.com TXT " + (key[0] + key[1]).decode(), "example.com CAA 0 issue letsencrypt.org",
        "example.com HTTPS 1 svc.example.com"]
    many = dns_message("big.example.com", answers=[("big.example.com", 1, bytes([10, 0, n >> 8, n & 255])) for n in range(130)])
    name, records, left = extract.dns_answers(many)
    assert name == "big.example.com" and len(records) == extract.DNS_PER_MESSAGE and left == 30


def test_tftp_blocks_captured_out_of_order():
    blocks = [tftp_data(n, bytes([n]) * 512) for n in range(1, 9)] + [tftp_data(9, b"end")]
    t = extract.Talk()
    t.chunks = [[0, bytearray(blocks[n])] for n in (1, 0, 3, 2, 8, 5, 4, 7, 6, 6)]
    data, whole = extract._tftp_file(t)
    assert whole and data == b"".join(block[4:] for block in blocks)
    t.chunks = [chunk for chunk in t.chunks if chunk[1][3] != 5]
    assert extract._tftp_file(t) == (b"".join(block[4:] for block in blocks[:4]), False)


def test_dns_records_of_the_authority_section_are_listed(tmp_path):
    soa = synth.dns_name("ns1.example.com") + synth.dns_name("host.example.com") + struct.pack("!IIIII", 2026, 1, 2, 3, 4)
    referral = dns_message("www.example.com", authority=[("example.com", 2, synth.dns_name("ns1.example.com")),
                                                         ("example.com", 6, soa)])
    assert extract.dns_answers(referral) == ("www.example.com", [
        ("example.com", "NS", "ns1.example.com"), ("example.com", "SOA", "ns1.example.com host.example.com 2026")], 0)
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    w.write(1.0, eth(ipv4(ip4(CLIENT), ip4("10.0.0.1"), 17, udp(40000, 53, synth.dns_query("mail.example.com")))))
    nothing_of_that_type = dns_message("mail.example.com", authority=[("example.com", 6, soa)])
    w.write(1.1, eth(ipv4(ip4("10.0.0.1"), ip4(CLIENT), 17, udp(53, 40000, nothing_of_that_type))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    assert [i["text"] for i in got(s, reader, 53)[0]] == ["example.com SOA ns1.example.com host.example.com 2026"]


def test_ssh_host_certificate_fingerprint():
    pk = bytes(range(32))
    plain = _string(b"ssh-ed25519") + _string(pk)
    cert = (_string(b"ssh-ed25519-cert-v01@openssh.com") + _string(b"n" * 32) + _string(pk) + struct.pack("!QI", 7, 2) +
            _string(b"web01 host") + _string(_string(b"web01.example") + _string(b"web01")) + bytes(16) +
            _string(b"") + _string(b"") + _string(b"") + _string(plain) + _string(b"sig"))
    want, got = extract.host_key(plain), extract.host_key(cert)
    fields = dict(got["fields"])
    assert fields["sha256"] == dict(want["fields"])["sha256"] and fields["md5"] == dict(want["fields"])["md5"]
    assert got["info"] == "host certificate" and got["text"].startswith("ssh-ed25519-cert-v01@openssh.com SHA256:")
    assert (fields["key id"], fields["principals"]) == ("web01 host", "web01.example, web01")
