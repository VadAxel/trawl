"""Decryption with the server's RSA private key: the key file, real handshakes, sessions that resume, DTLS."""

import base64
import os
import random
import re
import ssl
import subprocess
import time

import pytest

from py_func import extract, tlsdec
from py_func.server import App
from py_func.tlsdec import KeyLog, decrypt, decrypt_dtls, rsa_keys
from tests import test_tlsdec as tls
from tests.test_dtls_decrypt import SAID, READ, Dtls, written
from tests.test_extract import opened

pki = tls.pki
KEY = b"""\
-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQC5ZafJUO04gd3wPlzraabL8lMWXI2WcYEzPT6//sX+53Hif/0f
Bd3pcYQHY0xWWYW696FWnYCIp32gipJLaIDcZbDrZ/RAtVYH+y1QIEHL5/EUZ1w1
jMilHdIS93qi3ab42tUPwd/Vwspg0f2TFmT9KYJI+Hch0SJqmBLdOK4fSwIDAQAB
AoGATf+Km5PEeaWJbe2Owivs1Jjag+nkV4rhRGFb6QKS4i8VJqmaIFcjiXcMiN8p
2ppHPOW5pusUjGmK3OPvsHIC4/6Z23GXPB12Dxn7e72DqEeL/UmVoz7koy7pzawy
iUV+sJHAbxBSmZluH8gpKB7+2rBiCn0qesiYZFU3Vkk7GyECQQDtQbq6jxKZ7EgL
TO7CHfano4Npmqo89lm8lLIzAhAt3oRP3q/2H2UB8XiaAVdnS69q2q+8O9AMqBoH
0V/mtFYnAkEAyAseTG/vQt8trsjkdaeWArlMmn49iZxsZpQhKq0JdREBhNM7pwr1
+Jh/IYHk7PHrqtpN0CXafDZz8TEnJvSoPQJAW+b8F8vX3rvB5G62hYbpxmH2Q2/f
xaF/fSb0KAIClmH9Sprt+h6LF8ebebxPSPnuRyvSqs1Yd66d9q1JwqnUPQJBAJ/J
6cjKvIZg+P+dbofgdn30f5EEd6k9LoV9m0SYdW5ySBFOHV8f7TxGq34bYL43u7R8
rh0ur2f6owAs8AY49U0CQQDn6ShiY2IlZgpiqHmEUxWZvvCvYN8278q8rvIateM9
nJ2R2ofHDkF+nixJeGqNnq9pNb7uVMVQCO7FeA9z+5GV
-----END RSA PRIVATE KEY-----
"""
PREMASTER = b"\xfe\xfd" + bytes(range(46))


def der(tag, body):
    size = bytes((len(body),)) if len(body) < 128 else b"\x82" + len(body).to_bytes(2, "big")
    return bytes((tag,)) + size + body


def number(value):
    return der(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def pem(body, kind=b"PRIVATE KEY"):
    return b"-----BEGIN " + kind + b"-----\n" + base64.encodebytes(body) + b"-----END " + kind + b"-----\n"


def inside():
    return base64.b64decode(b"".join(KEY.splitlines()[1:-1]))


def wrapped(body, oid="2a864886f70d010101"):
    return pem(der(0x30, number(0) + der(0x30, der(6, bytes.fromhex(oid)) + b"\x05\x00") + der(4, body)))


def sealed(key, secret, filler=b"\x5a"):
    block = b"\x00\x02" + filler * (key.size - 3 - len(secret)) + b"\x00" + secret
    return pow(int.from_bytes(block, "big"), 65537, key.n).to_bytes(key.size, "big")


def test_key_files():
    key, = rsa_keys(KEY)
    assert key.n.bit_length() == 1024 and key.p * key.q == key.n
    assert rsa_keys(wrapped(inside()))[0].n == key.n and rsa_keys(b"Bag Attributes\r\n" + KEY.replace(b"\n", b"\r\n") + b"more")[0].n == key.n
    keys = KeyLog(KEY + wrapped(inside()) + b"CLIENT_RANDOM " + b"11" * 32 + b" " + b"22" * 48 + b"\n")
    assert len(keys.rsa) == 1 and len(keys) == 2
    assert rsa_keys(wrapped(inside(), "2a8648ce3d0201")) == [] and rsa_keys(KEY[:200]) == []
    assert rsa_keys(KEY.replace(b"KEY-----\n", b"KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n", 1)) == []
    assert rsa_keys(pem(inside(), b"ENCRYPTED PRIVATE KEY")) == []


def test_padding():
    key, = rsa_keys(KEY)
    assert key.open(sealed(key, PREMASTER)) == PREMASTER
    assert key.open(sealed(key, PREMASTER[1:])) is None and key.open(sealed(key, PREMASTER, b"\0")) is None
    assert key.open(b"\xff" * key.size) is None and key.open(bytes(key.size + 1)) is None and key.open(b"") is None


def test_hostile_keys():
    rnd = random.Random(8)
    body = inside()
    start = time.time()
    for _ in range(3000):
        bad = bytearray(body)
        for _ in range(rnd.randrange(1, 4)):
            bad[rnd.randrange(len(bad))] = rnd.randrange(256)
        assert len(rsa_keys(pem(bytes(bad[:rnd.randrange(1, len(bad) + 1)]), b"RSA PRIVATE KEY"))) <= 1
    p, q = (1 << 4423) - 1, (1 << 4253) - 1
    huge = der(0x30, b"".join(map(number, (0, p * q, 3, 3, p, q, 3, 3, pow(q, -1, p)))))
    assert rsa_keys(pem(huge, b"RSA PRIVATE KEY")) == []
    even = der(0x30, b"".join(map(number, (0, 1 << 1024, 3, 3, 1 << 512, 1 << 512, 3, 3, 1))))
    assert rsa_keys(pem(even, b"RSA PRIVATE KEY")) == []
    rsa_keys(b"-----BEGIN PRIVATE KEY-----" * 40000)
    assert time.time() - start < 10


def key_of(pki, cert="rsa"):
    with open(pki[cert][1], "rb") as fh:
        return fh.read()


@pytest.mark.parametrize("name", ["AES128-SHA", "AES256-SHA256", "AES256-GCM-SHA384", "AES128-CCM8"])
def test_rsa_key_exchange(pki, name):
    peer = tls.connect(pki, ciphers=name, hi=ssl.TLSVersion.TLSv1_2).talk()
    r = tls.check(peer, KeyLog(key_of(pki)), 0x0303)
    assert len(r.certs) == 1 and not r.resumed
    c2s, s2c = peer.streams()
    assert decrypt(c2s, s2c, KeyLog(KEY)).why == "the private key is not that of the server's certificate"


@pytest.mark.parametrize("version,number", [(ssl.TLSVersion.TLSv1, 0x0301), (ssl.TLSVersion.TLSv1_1, 0x0302)])
def test_rsa_key_exchange_of_older_versions(pki, version, number):
    try:
        peer = tls.connect(pki, ciphers="AES128-SHA:@SECLEVEL=0", lo=version, hi=version).talk()
    except (ssl.SSLError, ValueError):
        pytest.skip("not in this OpenSSL")
    tls.check(peer, KeyLog(key_of(pki)), number)


def test_diffie_hellman_is_said_plainly(pki):
    keys = KeyLog(key_of(pki))
    peer = tls.connect(pki, ciphers="ECDHE-RSA-AES128-GCM-SHA256", hi=ssl.TLSVersion.TLSv1_2).talk()
    assert decrypt(*peer.streams(), keys).why == "Diffie-Hellman key exchange: needs a key log, a private key cannot open it"
    assert decrypt(*tls.connect(pki).talk().streams(), keys).why == "TLS 1.3: needs a key log, a private key cannot open it"


def exchange(body):
    return len(body).to_bytes(2, "big") + body


def test_dtls_and_sessions_without_the_extended_secret(tmp_path):
    key, = rsa_keys(KEY)
    cert = b"\x30\x82" + key.modulus
    d = Dtls(0x009C, sid=b"i" * 32)
    d.master = tlsdec._prf(0x0303, "sha256", PREMASTER, b"master secret", b"".join(d.randoms), 48)
    d.shake(cert, 150, exchange(sealed(key, PREMASTER))).say(*SAID)
    r = decrypt_dtls(d.sent, KeyLog(KEY))
    assert r.ok and not r.why and r.chunks == READ
    assert decrypt_dtls(Dtls(0xC02F).shake().sent, KeyLog(KEY)).why.startswith("Diffie-Hellman")
    wrong = Dtls(0x009C).shake(cert, 0, exchange(bytes(key.size)))
    assert decrypt_dtls(wrong.sent, KeyLog(KEY)).why == "the private key does not fit"
    _, s, reader = written(tmp_path, d.sent)
    s.keys = KeyLog(KEY)
    assert extract.items(s, reader, 0)[0][0]["text"] == "decrypted"


def resumed_pair(pki, tmp_path):
    """Two connections in one capture, the second one resuming the first."""
    from tests.synth import CaptureWriter
    from tests.test_extract import Conn
    pair = tls.contexts(pki, ciphers="AES128-SHA", hi=ssl.TLSVersion.TLSv1_2)
    first = tls.Peer(*pair).handshake().talk()
    second = tls.Peer(*pair, session=first.client.session).handshake().talk()
    assert second.client.session_reused
    path = tmp_path / "two.pcap"
    w = CaptureWriter(str(path))
    for port, peer in ((40000, first), (40001, second)):
        conn = Conn(w, "10.0.0.5", "203.0.113.9", port, 443, mss=1400)
        at = [0, 0]
        for side, n in peer.order:
            conn.say(side, bytes(peer.raw[side][at[side]:at[side] + n]))
            at[side] += n
        conn.close()
    w.close()
    return path, second


def test_a_resumed_session_opened_first(pki, tmp_path):
    path, second = resumed_pair(pki, tmp_path)
    s, reader = opened(path, tmp_path / "out")
    s.keys = KeyLog(key_of(pki))
    flow, = s.match("port:40001")
    talk, r = extract.clear(s, reader, flow)
    assert r.ok and r.resumed and tuple(talk.data) == tuple(b"".join(d for who, d in second.said if who == side) for side in (0, 1))
    c2s, s2c = second.streams()
    assert decrypt(c2s, s2c, KeyLog(key_of(pki))).why == tlsdec.RESUMED
    assert decrypt(c2s, s2c, KeyLog()).why == "no keys for this session"


def test_the_app_takes_a_key_file(pki, tmp_path):
    good = tmp_path / "server.key"
    good.write_bytes(KEY)
    locked = tmp_path / "locked.pem"
    locked.write_bytes(pem(inside(), b"ENCRYPTED PRIVATE KEY"))
    assert App.is_keylog(str(good)) and not App.is_keylog(str(locked)) and not App.is_keylog(pki["rsa"][0])
    app = App("python", None, str(tmp_path))
    assert {e["name"] for e in app.ls(str(tmp_path))["entries"]} == {"server.key", "locked.pem"}
    app.add_keys(str(good))
    assert len(KeyLog(app.keylog).rsa) == 1


def test_an_openssl_key_of_either_form(pki, tmp_path):
    if not tls.OPENSSL:
        pytest.skip("no openssl")
    source = pki["rsa"][1]
    for form in (["pkcs8", "-topk8", "-nocrypt"], ["rsa"]):
        got = subprocess.run([tls.OPENSSL, *form, "-in", source], capture_output=True).stdout
        assert re.search(rb"BEGIN (RSA )?PRIVATE KEY", got) and rsa_keys(got)[0].n == rsa_keys(key_of(pki))[0].n
    assert os.path.getsize(source) == len(key_of(pki))
