"""TLS back to plaintext, with the secrets of a key log (SSLKEYLOGFILE, or the ones a pcapng carries).

    keys = KeyLog.load("keys.log")                      # or KeyLog(secrets_of_pcapng(path)); keys.add(more)
    r = decrypt(c2s, s2c, keys, order)                  # the two reassembled byte streams of one connection
    r.ok, r.why, r.chunks, r.data, r.certs, r.prefix    # see Result; with at=, r.times and r.at say when
    h2_messages(*r.data)                                # the HTTP/2 exchanges in it, if that is what it carried

    r = decrypt_dtls(chunks, keys, times)               # the datagrams of one DTLS flow: [(side, bytes), ...]

TLS 1.3 (AES-GCM, AES-CCM, ChaCha20-Poly1305; 0-RTT data, key updates, a retried hello), TLS 1.0 - 1.2 and DTLS 1.0 and
1.2 (these and AES-CBC with the MAC inside or outside; resumed and renegotiated sessions).  A KeyLog also takes RSA
private keys (PEM): they open sessions of TLS 1.2 and before with RSA key exchange.  Nothing but the standard library: the ciphers are written here.  They work on a whole record at a time with byte tables and big
integers, so the time goes into C code and not into a loop over blocks.

What is checked: CBC records all carry a MAC and every one is verified.  GCM and ChaCha20 tags are
verified on the first record of each key (and on every record with ``full=True``): that tells wrong
keys from a damaged stream, and leaves the rest at the speed of the cipher.  Decryption stops at the
first record that fails; what came before it is kept.

Every record of DTLS is verified; one that fails is left out and the rest is read.

QUIC is opened by quicdec with the ciphers and the key schedule of this module.

Not done: SSL 3.0, DTLS 1.3, DTLS connection IDs, drafts of TLS 1.3, compression, suites outside SUITES
(Camellia, ARIA, 3DES, RC4, most of PSK), TLS 1.2 without a CLIENT_RANDOM line or the private key unless the
session it resumes was decrypted with the same KeyLog before.
"""

from __future__ import annotations

import binascii
import bisect
import hashlib
import hmac
import re
import struct
import sys
from array import array
from heapq import heappop, heappush

__all__ = ["KeyLog", "Result", "decrypt", "decrypt_dtls", "rsa_keys", "secrets_of_pcapng", "h2_messages", "SUITES"]

_fb = int.from_bytes
_LITTLE = sys.byteorder == "little"


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _sbox():
    box = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xtime(p)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for n in (1, 2, 3, 4):
            x ^= ((q << n) | (q >> (8 - n))) & 0xFF
        box[p] = x ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


_SBOX = _sbox()
_INV = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV[_v] = _i
_S1 = bytes(_SBOX)
_S2 = bytes(_xtime(v) for v in _SBOX)
_I1 = bytes(_INV)
_I9 = bytes(_gmul(v, 9) for v in _INV)
_I11 = bytes(_gmul(v, 11) for v in _INV)
_I13 = bytes(_gmul(v, 13) for v in _INV)
_I14 = bytes(_gmul(v, 14) for v in _INV)
_T0 = [(d << 24) | (v << 16) | (v << 8) | (v ^ d) for v, d in zip(_S1, _S2)]
_T1 = [(t >> 8) | ((t & 0xFF) << 24) for t in _T0]
_T2 = [(t >> 8) | ((t & 0xFF) << 24) for t in _T1]
_T3 = [(t >> 8) | ((t & 0xFF) << 24) for t in _T2]


class _Aes:
    """AES on n blocks at once.

    The state is kept as four rows, each the 4n bytes of that row (column 0 of every block, then
    column 1, ...).  SubBytes is a translate(), ShiftRows a rotation of the row by n bytes per step,
    MixColumns and AddRoundKey are XORs of big integers.
    """

    def __init__(self, key):
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key of %d bytes" % len(key))
        nk = len(key) // 4
        self.rounds = nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (self.rounds + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [_SBOX[t[1]] ^ rcon, _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
                rcon = _xtime(rcon)
            elif nk > 6 and i % nk == 4:
                t = [_SBOX[v] for v in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        self.rk = [bytes(sum(w[4 * r:4 * r + 4], [])) for r in range(self.rounds + 1)]
        self.dk = None
        self._ek = {}
        self._dk = {}

    def _turned(self):
        """The round keys of the way back."""
        dk = [self.rk[0]]
        for rk in self.rk[1:-1]:
            out = bytearray(16)
            for c in range(0, 16, 4):
                b = rk[c:c + 4]
                for r in range(4):
                    out[c + r] = _gmul(b[r], 14) ^ _gmul(b[(r + 1) & 3], 11) ^ _gmul(b[(r + 2) & 3], 13) ^ _gmul(b[(r + 3) & 3], 9)
            dk.append(bytes(out))
        dk.append(self.rk[-1])
        return dk

    @staticmethod
    def _spread(keys, n, cache):
        got = cache.get(n)
        if got is None:
            if len(cache) > 12:
                cache.clear()
            got = cache[n] = [[_fb(b"".join(bytes((k[4 * c + r],)) * n for c in range(4)), "big") for r in range(4)] for k in keys]
        return got

    def _enc(self, a0, a1, a2, a3, n):
        """Rows in (integers), rows out (bytes)."""
        ks = self._spread(self.rk, n, self._ek)
        w, n2, n3 = 4 * n, 2 * n, 3 * n
        S1, S2, fb = _S1, _S2, _fb
        k = ks[0]
        a0 ^= k[0]
        a1 ^= k[1]
        a2 ^= k[2]
        a3 ^= k[3]
        for k in ks[1:-1]:
            r0 = a0.to_bytes(w, "big")
            r1 = a1.to_bytes(w, "big")
            r1 = r1[n:] + r1[:n]
            r2 = a2.to_bytes(w, "big")
            r2 = r2[n2:] + r2[:n2]
            r3 = a3.to_bytes(w, "big")
            r3 = r3[n3:] + r3[:n3]
            s0 = fb(r0.translate(S1), "big")
            s1 = fb(r1.translate(S1), "big")
            s2 = fb(r2.translate(S1), "big")
            s3 = fb(r3.translate(S1), "big")
            d0 = fb(r0.translate(S2), "big")
            d1 = fb(r1.translate(S2), "big")
            d2 = fb(r2.translate(S2), "big")
            d3 = fb(r3.translate(S2), "big")
            t = s0 ^ s1 ^ s2 ^ s3
            a0 = t ^ s0 ^ d0 ^ d1 ^ k[0]
            a1 = t ^ s1 ^ d1 ^ d2 ^ k[1]
            a2 = t ^ s2 ^ d2 ^ d3 ^ k[2]
            a3 = t ^ s3 ^ d3 ^ d0 ^ k[3]
        k = ks[-1]
        r1 = a1.to_bytes(w, "big")
        r2 = a2.to_bytes(w, "big")
        r3 = a3.to_bytes(w, "big")
        return ((fb(a0.to_bytes(w, "big").translate(S1), "big") ^ k[0]).to_bytes(w, "big"),
                (fb((r1[n:] + r1[:n]).translate(S1), "big") ^ k[1]).to_bytes(w, "big"),
                (fb((r2[n2:] + r2[:n2]).translate(S1), "big") ^ k[2]).to_bytes(w, "big"),
                (fb((r3[n3:] + r3[:n3]).translate(S1), "big") ^ k[3]).to_bytes(w, "big"))

    def _dec(self, a0, a1, a2, a3, n):
        self.dk = self.dk or self._turned()
        ks = self._spread(self.dk, n, self._dk)
        w, n2, n3 = 4 * n, 2 * n, 3 * n
        fb = _fb
        k = ks[-1]
        a0 ^= k[0]
        a1 ^= k[1]
        a2 ^= k[2]
        a3 ^= k[3]
        for k in ks[-2:0:-1]:
            r0 = a0.to_bytes(w, "big")
            r1 = a1.to_bytes(w, "big")
            r1 = r1[n3:] + r1[:n3]
            r2 = a2.to_bytes(w, "big")
            r2 = r2[n2:] + r2[:n2]
            r3 = a3.to_bytes(w, "big")
            r3 = r3[n:] + r3[:n]
            a0 = fb(r0.translate(_I14), "big") ^ fb(r1.translate(_I11), "big") ^ fb(r2.translate(_I13), "big") ^ fb(r3.translate(_I9), "big") ^ k[0]
            a1 = fb(r1.translate(_I14), "big") ^ fb(r2.translate(_I11), "big") ^ fb(r3.translate(_I13), "big") ^ fb(r0.translate(_I9), "big") ^ k[1]
            a2 = fb(r2.translate(_I14), "big") ^ fb(r3.translate(_I11), "big") ^ fb(r0.translate(_I13), "big") ^ fb(r1.translate(_I9), "big") ^ k[2]
            a3 = fb(r3.translate(_I14), "big") ^ fb(r0.translate(_I11), "big") ^ fb(r1.translate(_I13), "big") ^ fb(r2.translate(_I9), "big") ^ k[3]
        k = ks[0]
        r1 = a1.to_bytes(w, "big")
        r2 = a2.to_bytes(w, "big")
        r3 = a3.to_bytes(w, "big")
        return ((fb(a0.to_bytes(w, "big").translate(_I1), "big") ^ k[0]).to_bytes(w, "big"),
                (fb((r1[n3:] + r1[:n3]).translate(_I1), "big") ^ k[1]).to_bytes(w, "big"),
                (fb((r2[n2:] + r2[:n2]).translate(_I1), "big") ^ k[2]).to_bytes(w, "big"),
                (fb((r3[n:] + r3[:n]).translate(_I1), "big") ^ k[3]).to_bytes(w, "big"))

    @staticmethod
    def _rows(data):
        return [_fb(data[r::16] + data[r + 4::16] + data[r + 8::16] + data[r + 12::16], "big") for r in range(4)]

    @staticmethod
    def _blocks(rows, n):
        out = bytearray(16 * n)
        for r in range(4):
            row = rows[r]
            for c in range(4):
                out[4 * c + r::16] = row[c * n:(c + 1) * n]
        return out

    def encrypt(self, data):
        """ECB over whole blocks."""
        n = len(data) // 16
        return bytes(self._blocks(self._enc(*self._rows(data), n), n)) if n else b""

    def decrypt(self, data):
        n = len(data) // 16
        return bytes(self._blocks(self._dec(*self._rows(data), n), n)) if n else b""

    def cbc_decrypt(self, iv, data):
        n = len(data) // 16
        if not n:
            return b""
        plain = _fb(self._blocks(self._dec(*self._rows(data), n), n), "big") ^ _fb(iv + data[:16 * n - 16], "big")
        return plain.to_bytes(16 * n, "big")

    def ctr(self, iv, first, n):
        """n blocks of key stream for the counter blocks iv (12 bytes) + first, first + 1, ..."""
        out = bytearray()
        while n:
            m = min(n, 4096)
            cnt = array("I", range(first, first + m))
            if _LITTLE:
                cnt.byteswap()
            cnt = cnt.tobytes()
            rows = [_fb(bytes((iv[r],)) * m + bytes((iv[r + 4],)) * m + bytes((iv[r + 8],)) * m + cnt[r::4], "big") for r in range(4)]
            out += self._blocks(self._enc(*rows, m), m)
            first += m
            n -= m
        return out

    def cbc_mac(self, data):
        """The last block of data in CBC mode from an IV of zeros: one block at a time, with word tables."""
        first, *middle, last = [struct.unpack(">4I", rk) for rk in self.rk]
        f0, f1, f2, f3 = first
        l0, l1, l2, l3 = last
        T0, T1, T2, T3, S = _T0, _T1, _T2, _T3, _SBOX
        a = b = c = d = 0
        for w0, w1, w2, w3 in struct.iter_unpack(">4I", data):
            a ^= w0 ^ f0
            b ^= w1 ^ f1
            c ^= w2 ^ f2
            d ^= w3 ^ f3
            for k0, k1, k2, k3 in middle:
                a, b, c, d = (T0[a >> 24] ^ T1[(b >> 16) & 255] ^ T2[(c >> 8) & 255] ^ T3[d & 255] ^ k0,
                              T0[b >> 24] ^ T1[(c >> 16) & 255] ^ T2[(d >> 8) & 255] ^ T3[a & 255] ^ k1,
                              T0[c >> 24] ^ T1[(d >> 16) & 255] ^ T2[(a >> 8) & 255] ^ T3[b & 255] ^ k2,
                              T0[d >> 24] ^ T1[(a >> 16) & 255] ^ T2[(b >> 8) & 255] ^ T3[c & 255] ^ k3)
            a, b, c, d = ((S[a >> 24] << 24 | S[(b >> 16) & 255] << 16 | S[(c >> 8) & 255] << 8 | S[d & 255]) ^ l0,
                          (S[b >> 24] << 24 | S[(c >> 16) & 255] << 16 | S[(d >> 8) & 255] << 8 | S[a & 255]) ^ l1,
                          (S[c >> 24] << 24 | S[(d >> 16) & 255] << 16 | S[(a >> 8) & 255] << 8 | S[b & 255]) ^ l2,
                          (S[d >> 24] << 24 | S[(a >> 16) & 255] << 16 | S[(b >> 8) & 255] << 8 | S[c & 255]) ^ l3)
        return struct.pack(">4I", a, b, c, d)


def _xor(a, b):
    """a XOR the first len(a) bytes of b."""
    n = len(a)
    if not n:
        return b""
    return (_fb(a, "big") ^ _fb(b[:n] if len(b) != n else b, "big")).to_bytes(n, "big")


class _Ghash:
    """The GCM tag: one multiplication in GF(2^128) per block, a byte of the block at a time."""

    def __init__(self, h):
        h = _fb(h, "big")
        red = 0xE1 << 120
        t = [0] * 256
        v = h
        bit = 0x80
        while bit:
            t[bit] = v
            v = (v >> 1) ^ red if v & 1 else v >> 1
            bit >>= 1
        r = [0] * 256
        for j in range(8):
            v = 1 << j
            for _ in range(8):
                v = (v >> 1) ^ red if v & 1 else v >> 1
            r[1 << j] = v
        for b in range(1, 256):
            low = b & -b
            if b != low:
                t[b] = t[low] ^ t[b ^ low]
                r[b] = r[low] ^ r[b ^ low]
        self.t, self.r = t, r

    def tag(self, aad, data):
        t, r = self.t, self.r
        y = 0
        for part in (aad, data):
            n = len(part)
            for i in range(0, n, 16):
                blk = part[i:i + 16]
                if len(blk) < 16:
                    blk = bytes(blk) + bytes(16 - len(blk))
                x = (y ^ _fb(blk, "big")).to_bytes(16, "big")
                y = 0
                for b in reversed(x):
                    y = (y >> 8) ^ r[y & 255] ^ t[b]
        x = (y ^ (len(aad) << 67) ^ (len(data) << 3)).to_bytes(16, "big")
        y = 0
        for b in reversed(x):
            y = (y >> 8) ^ r[y & 255] ^ t[b]
        return y


class _Gcm:
    size = 16

    def __init__(self, key):
        self.aes = _Aes(key)
        self.gh = None

    def open(self, nonce, aad, body, check):
        """Plaintext of ciphertext + tag; None if the tag was checked and is wrong."""
        if len(body) < 16:
            return None
        n = len(body) - 16
        blocks = (n + 15) // 16
        if check:
            if self.gh is None:
                self.gh = _Ghash(self.aes.encrypt(bytes(16)))
            ks = self.aes.ctr(nonce, 1, blocks + 1)
            tag = self.gh.tag(aad, body[:n]) ^ _fb(ks[:16], "big")
            if not hmac.compare_digest(tag.to_bytes(16, "big"), bytes(body[n:])):
                return None
            return _xor(body[:n], ks[16:])
        return _xor(body[:n], self.aes.ctr(nonce, 2, blocks))

    def seal(self, nonce, aad, plain):
        """The other way round (the tests build records with it)."""
        if self.gh is None:
            self.gh = _Ghash(self.aes.encrypt(bytes(16)))
        ks = self.aes.ctr(nonce, 1, (len(plain) + 15) // 16 + 1)
        ct = _xor(plain, ks[16:])
        return ct + (self.gh.tag(aad, ct) ^ _fb(ks[:16], "big")).to_bytes(16, "big")


def _chacha(key, nonce, first, n):
    """n blocks of ChaCha20 key stream, all of them at once: every word is a big integer, 64 bits a block."""
    out = bytearray()
    k = struct.unpack("<8I", key)
    v = struct.unpack("<3I", nonce)
    while n:
        m = min(n, 1024)
        ones = _fb(b"\x01\x00\x00\x00\x00\x00\x00\x00" * m, "little")
        M = ones * 0xFFFFFFFF
        cnt = array("Q", range(first, first + m))
        if not _LITTLE:
            cnt.byteswap()
        init = [c * ones for c in (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)] + [c * ones for c in k] \
            + [_fb(cnt.tobytes(), "little") & M] + [c * ones for c in v]
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15 = init
        for _ in range(10):
            x0 = (x0 + x4) & M; x12 ^= x0; x12 = ((x12 << 16) | (x12 >> 16)) & M
            x8 = (x8 + x12) & M; x4 ^= x8; x4 = ((x4 << 12) | (x4 >> 20)) & M
            x0 = (x0 + x4) & M; x12 ^= x0; x12 = ((x12 << 8) | (x12 >> 24)) & M
            x8 = (x8 + x12) & M; x4 ^= x8; x4 = ((x4 << 7) | (x4 >> 25)) & M
            x1 = (x1 + x5) & M; x13 ^= x1; x13 = ((x13 << 16) | (x13 >> 16)) & M
            x9 = (x9 + x13) & M; x5 ^= x9; x5 = ((x5 << 12) | (x5 >> 20)) & M
            x1 = (x1 + x5) & M; x13 ^= x1; x13 = ((x13 << 8) | (x13 >> 24)) & M
            x9 = (x9 + x13) & M; x5 ^= x9; x5 = ((x5 << 7) | (x5 >> 25)) & M
            x2 = (x2 + x6) & M; x14 ^= x2; x14 = ((x14 << 16) | (x14 >> 16)) & M
            x10 = (x10 + x14) & M; x6 ^= x10; x6 = ((x6 << 12) | (x6 >> 20)) & M
            x2 = (x2 + x6) & M; x14 ^= x2; x14 = ((x14 << 8) | (x14 >> 24)) & M
            x10 = (x10 + x14) & M; x6 ^= x10; x6 = ((x6 << 7) | (x6 >> 25)) & M
            x3 = (x3 + x7) & M; x15 ^= x3; x15 = ((x15 << 16) | (x15 >> 16)) & M
            x11 = (x11 + x15) & M; x7 ^= x11; x7 = ((x7 << 12) | (x7 >> 20)) & M
            x3 = (x3 + x7) & M; x15 ^= x3; x15 = ((x15 << 8) | (x15 >> 24)) & M
            x11 = (x11 + x15) & M; x7 ^= x11; x7 = ((x7 << 7) | (x7 >> 25)) & M
            x0 = (x0 + x5) & M; x15 ^= x0; x15 = ((x15 << 16) | (x15 >> 16)) & M
            x10 = (x10 + x15) & M; x5 ^= x10; x5 = ((x5 << 12) | (x5 >> 20)) & M
            x0 = (x0 + x5) & M; x15 ^= x0; x15 = ((x15 << 8) | (x15 >> 24)) & M
            x10 = (x10 + x15) & M; x5 ^= x10; x5 = ((x5 << 7) | (x5 >> 25)) & M
            x1 = (x1 + x6) & M; x12 ^= x1; x12 = ((x12 << 16) | (x12 >> 16)) & M
            x11 = (x11 + x12) & M; x6 ^= x11; x6 = ((x6 << 12) | (x6 >> 20)) & M
            x1 = (x1 + x6) & M; x12 ^= x1; x12 = ((x12 << 8) | (x12 >> 24)) & M
            x11 = (x11 + x12) & M; x6 ^= x11; x6 = ((x6 << 7) | (x6 >> 25)) & M
            x2 = (x2 + x7) & M; x13 ^= x2; x13 = ((x13 << 16) | (x13 >> 16)) & M
            x8 = (x8 + x13) & M; x7 ^= x8; x7 = ((x7 << 12) | (x7 >> 20)) & M
            x2 = (x2 + x7) & M; x13 ^= x2; x13 = ((x13 << 8) | (x13 >> 24)) & M
            x8 = (x8 + x13) & M; x7 ^= x8; x7 = ((x7 << 7) | (x7 >> 25)) & M
            x3 = (x3 + x4) & M; x14 ^= x3; x14 = ((x14 << 16) | (x14 >> 16)) & M
            x9 = (x9 + x14) & M; x4 ^= x9; x4 = ((x4 << 12) | (x4 >> 20)) & M
            x3 = (x3 + x4) & M; x14 ^= x3; x14 = ((x14 << 8) | (x14 >> 24)) & M
            x9 = (x9 + x14) & M; x4 ^= x9; x4 = ((x4 << 7) | (x4 >> 25)) & M
        part = bytearray(64 * m)
        w8 = 8 * m
        for i, (x, a) in enumerate(zip((x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15), init)):
            b = ((x + a) & M).to_bytes(w8, "little")
            part[4 * i::64] = b[0::8]
            part[4 * i + 1::64] = b[1::8]
            part[4 * i + 2::64] = b[2::8]
            part[4 * i + 3::64] = b[3::8]
        out += part
        first += m
        n -= m
    return out


def _poly1305(key, msg):
    r = _fb(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    p = (1 << 130) - 5
    acc = 0
    full = len(msg) & ~15
    hi = 1 << 128
    for i in range(0, full, 16):
        acc = (acc + _fb(msg[i:i + 16], "little") + hi) * r % p
    if full < len(msg):
        acc = (acc + _fb(msg[full:], "little") + (1 << (8 * (len(msg) - full)))) * r % p
    return ((acc + _fb(key[16:32], "little")) & (hi - 1)).to_bytes(16, "little")


def _poly_data(aad, ct):
    return bytes(aad) + bytes(-len(aad) & 15) + bytes(ct) + bytes(-len(ct) & 15) + struct.pack("<QQ", len(aad), len(ct))


class _Ccm:
    """CCM (RFC 3610) with a tag of ``size`` bytes and a nonce of 12 or 13."""

    def __init__(self, key, size=16):
        self.aes = _Aes(key)
        self.size = size

    def _stream(self, nonce, skip, blocks):
        lead = bytes((14 - len(nonce),)) + nonce
        return self.aes.ctr(lead[:12], (_fb(lead[12:], "big") << 8 * (16 - len(lead))) + skip, blocks)

    def _tag(self, nonce, aad, plain):
        width = 15 - len(nonce)
        head = bytes((64 * bool(aad) | (self.size - 2) << 2 | width - 1,)) + nonce + len(plain).to_bytes(width, "big")
        said = struct.pack(">H", len(aad)) + aad if aad else b""
        return self.aes.cbc_mac(b"".join((head, said, bytes(-len(said) & 15), plain, bytes(-len(plain) & 15))))[:self.size]

    def open(self, nonce, aad, body, check):
        n = len(body) - self.size
        if n < 0:
            return None
        blocks = (n + 15) // 16
        if not check:
            return _xor(body[:n], self._stream(nonce, 1, blocks))
        ks = self._stream(nonce, 0, blocks + 1)
        plain = _xor(body[:n], ks[16:])
        tag = _xor(self._tag(nonce, aad, plain), ks)
        return plain if hmac.compare_digest(tag, bytes(body[n:])) else None

    def seal(self, nonce, aad, plain):
        ks = self._stream(nonce, 0, (len(plain) + 15) // 16 + 1)
        return _xor(plain, ks[16:]) + _xor(self._tag(nonce, aad, plain), ks)


class _ChaCha:
    size = 16

    def __init__(self, key):
        self.key = bytes(key)

    def open(self, nonce, aad, body, check):
        if len(body) < 16:
            return None
        n = len(body) - 16
        blocks = (n + 63) // 64
        if check:
            ks = _chacha(self.key, nonce, 0, blocks + 1)
            if not hmac.compare_digest(_poly1305(ks[:32], _poly_data(aad, body[:n])), bytes(body[n:])):
                return None
            return _xor(body[:n], ks[64:])
        return _xor(body[:n], _chacha(self.key, nonce, 1, blocks))

    def seal(self, nonce, aad, plain):
        ks = _chacha(self.key, nonce, 0, (len(plain) + 63) // 64 + 1)
        ct = _xor(plain, ks[64:])
        return ct + _poly1305(ks[:32], _poly_data(aad, ct))


def _aead(cipher, key):
    return _Gcm(key) if cipher == "gcm" else _ChaCha(key) if cipher == "chacha" else _Ccm(key, 8 if cipher == "ccm8" else 16)


def _hmac(name, key, msg):
    return hmac.new(key, msg, name).digest()


def _p_hash(name, secret, seed, n):
    out = b""
    a = seed
    while len(out) < n:
        a = _hmac(name, secret, a)
        out += _hmac(name, secret, a + seed)
    return out[:n]


def _prf(version, name, secret, label, seed, n):
    """The TLS PRF: of the suite's hash in TLS 1.2, MD5 and SHA-1 together before that."""
    if version >= 0x0303:
        return _p_hash(name, secret, label + seed, n)
    half = (len(secret) + 1) // 2
    return _xor(_p_hash("md5", secret[:half], label + seed, n), _p_hash("sha1", secret[len(secret) - half:], label + seed, n))


def _hkdf_expand(name, prk, info, n):
    out = t = b""
    i = 1
    while len(out) < n:
        t = _hmac(name, prk, t + info + bytes((i,)))
        out += t
        i += 1
    return out[:n]


def _expand_label(name, secret, label, n):
    label = b"tls13 " + label
    return _hkdf_expand(name, secret, struct.pack(">HB", n, len(label)) + label + b"\x00", n)


_LABELS = ("CLIENT_RANDOM", "CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
           "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET",
           "EARLY_EXPORTER_SECRET")


_PEM = re.compile(rb"-----BEGIN (RSA )?PRIVATE KEY-----([A-Za-z0-9+/=\s]{1,16384})-----END (?:RSA )?PRIVATE KEY-----")
_RSA_OID = bytes.fromhex("2a864886f70d010101")
MAX_RSA_BITS = 8192
MAX_RSA_KEYS = 64


def _der(data, p, tag):
    """-> (start, end) of the contents of the DER element at ``p``, which has to be of type ``tag``."""
    if p + 2 > len(data) or data[p] != tag:
        raise ValueError("not DER")
    ln = data[p + 1]
    p += 2
    if ln & 0x80:
        width = ln & 0x7F
        if not 1 <= width <= 3 or p + width > len(data):
            raise ValueError("not DER")
        ln = _fb(data[p:p + width], "big")
        p += width
    if p + ln > len(data):
        raise ValueError("not DER")
    return p, p + ln


class RsaKey:
    """An RSA private key: the modulus, the primes, and what the Chinese remainder theorem needs."""

    def __init__(self, der, wrapped):
        p, end = _der(der, 0, 0x30)
        if wrapped:
            _, p = _der(der, p, 2)
            kind, p = _der(der, p, 0x30)
            a, b = _der(der, kind, 6)
            if der[a:b] != _RSA_OID:
                raise ValueError("not an RSA key")
            p, end = _der(der, p, 4)
            p, end = _der(der, p, 0x30)
        numbers = []
        for _ in range(9):
            a, p = _der(der, p, 2)
            numbers.append(_fb(der[a:p], "big", signed=True))
        version, self.n, _, _, self.p, self.q, self.dp, self.dq, self.qinv = numbers
        if p > end or version or min(numbers[1:]) < 1 or not 512 <= self.n.bit_length() <= MAX_RSA_BITS or self.p * self.q != self.n \
                or min(self.p, self.q) < 3 or self.dp >= self.p or self.dq >= self.q or self.q * self.qinv % self.p != 1:
            raise ValueError("not a sound RSA key")
        self.size = (self.n.bit_length() + 7) // 8
        self.modulus = self.n.to_bytes(self.size, "big")

    def open(self, data):
        """The 48 bytes that were encrypted with PKCS#1 v1.5 padding; None if this is not what comes out."""
        c = _fb(data, "big")
        if len(data) > self.size or c >= self.n:
            return None
        m = pow(c % self.q, self.dq, self.q)
        m += self.q * ((pow(c % self.p, self.dp, self.p) - m) * self.qinv % self.p)
        plain = m.to_bytes(self.size, "big")
        return plain[-48:] if plain[:2] == b"\x00\x02" and len(plain) >= 59 and plain.find(b"\x00", 2) == len(plain) - 49 else None


def rsa_keys(text):
    """The RSA private keys among the PEM blocks of ``text``: PKCS#1 or PKCS#8, not encrypted."""
    out = []
    for found in _PEM.finditer(text):
        try:
            out.append(RsaKey(binascii.a2b_base64(found.group(2)), not found.group(1)))
        except (ValueError, OverflowError):
            continue
        if len(out) >= MAX_RSA_KEYS:
            break
    return out


class KeyLog:
    """The lines of an NSS key log (what SSLKEYLOGFILE collects: label, client random, secret) and RSA private keys.

    sessions    {session id or ticket: master secret} of what was decrypted, for the sessions that resume it
    peers, looked    for the caller: the flows of each server, and those read to fill ``sessions``
    """

    def __init__(self, text=b""):
        self.secrets = {}
        self.sessions = {}
        self.rsa = []
        self.peers = {}
        self.looked = set()
        if text:
            self.add(text)

    def add(self, text):
        """Take the lines and the private keys of ``text`` (str or bytes); what is neither is passed over.  -> how many"""
        if isinstance(text, str):
            text = text.encode("ascii", "replace")
        text = bytes(text)
        self.peers, self.looked = {}, set()
        taken = 0
        if b"PRIVATE KEY-----" in text:
            known = {key.n for key in self.rsa}
            for key in rsa_keys(text):
                taken += 1
                if key.n not in known and len(self.rsa) < MAX_RSA_KEYS:
                    known.add(key.n)
                    self.rsa.append(key)
        for line in text.splitlines():
            part = line.split()
            if len(part) != 3 or part[0][:1] == b"#":
                continue
            label = part[0].decode("ascii", "replace").upper()
            if label not in _LABELS or len(part[1]) != 64:
                continue
            try:
                rnd, secret = bytes.fromhex(part[1].decode("ascii")), bytes.fromhex(part[2].rstrip(b"\\").decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not 16 <= len(secret) <= 64:
                continue
            self.secrets.setdefault(rnd, {})[label] = secret
            taken += 1
        return taken

    @classmethod
    def load(cls, path):
        with open(path, "rb") as fh:
            return cls(fh.read())

    def get(self, random, label):
        return self.secrets.get(bytes(random), {}).get(label)

    def __len__(self):
        return len(self.secrets) + len(self.rsa)

    def __bool__(self):
        return True


_SECTION = 0x0A0D0D0A
_BYTE_ORDERS = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}


def _secret_blocks(fh, step=1 << 22):
    """(byte order, offset, length) of each Decryption Secrets Block of a pcapng, stepping from block to block
    through one buffer: only the first bytes of a block are looked at."""
    buf = bytearray(step)
    order = "<"
    unpack = struct.Struct("<II").unpack_from
    at = 0
    while True:
        fh.seek(at)
        last = fh.readinto(buf) - 12
        if last < 0:
            return
        p = 0
        while p <= last:
            kind, ln = unpack(buf, p)
            if kind != 6:
                if kind == _SECTION:
                    order = _BYTE_ORDERS.get(bytes(buf[p + 8:p + 12]))
                    if order is None:
                        return
                    unpack = struct.Struct(order + "II").unpack_from
                    ln = unpack(buf, p)[1]
                elif kind == 10:
                    yield order, at + p, ln
            if ln < 12 or ln & 3:
                return
            p += ln
        at += p


def secrets_of_pcapng(path, limit=1 << 26):
    """Key log text a pcapng file carries in its Decryption Secrets Blocks; b"" if it has none.

    Never raises on what the file holds: a classic pcap, a damaged block or a file that cannot be
    read give what was found before that point.
    """
    out = []
    size = 0
    try:
        with open(path, "rb", buffering=0) as fh:
            if fh.read(4) != b"\x0a\x0d\x0d\x0a":
                return b""
            end = fh.seek(0, 2)
            for order, at, ln in _secret_blocks(fh):
                fh.seek(at + 8)
                what, slen = struct.unpack(order + "II", fh.read(8))
                if what == 0x544C534B and slen <= ln - 20 and at + ln <= end and size + slen <= limit:
                    out.append(fh.read(slen))
                    size += slen
    except (OSError, ValueError, struct.error):
        pass
    return b"\n".join(out)


SUITES = {
    0x1301: ("TLS_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0x1302: ("TLS_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0x009F: ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0xCCAA: ("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", "cbc", 32, "sha256", "sha256"),
    0x0033: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0x0039: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0x0067: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0x006B: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "cbc", 32, "sha256", "sha256"),
    0xC009: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0xC00A: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0xC023: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0xC024: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "cbc", 32, "sha384", "sha384"),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "cbc", 32, "sha384", "sha384"),
    0x1304: ("TLS_AES_128_CCM_SHA256", "ccm", 16, "", "sha256"),
    0x1305: ("TLS_AES_128_CCM_8_SHA256", "ccm8", 16, "", "sha256"),
    0xC09C: ("TLS_RSA_WITH_AES_128_CCM", "ccm", 16, "", "sha256"),
    0xC09D: ("TLS_RSA_WITH_AES_256_CCM", "ccm", 32, "", "sha256"),
    0xC09E: ("TLS_DHE_RSA_WITH_AES_128_CCM", "ccm", 16, "", "sha256"),
    0xC09F: ("TLS_DHE_RSA_WITH_AES_256_CCM", "ccm", 32, "", "sha256"),
    0xC0A0: ("TLS_RSA_WITH_AES_128_CCM_8", "ccm8", 16, "", "sha256"),
    0xC0A1: ("TLS_RSA_WITH_AES_256_CCM_8", "ccm8", 32, "", "sha256"),
    0xC0A2: ("TLS_DHE_RSA_WITH_AES_128_CCM_8", "ccm8", 16, "", "sha256"),
    0xC0A3: ("TLS_DHE_RSA_WITH_AES_256_CCM_8", "ccm8", 32, "", "sha256"),
    0xC0A4: ("TLS_PSK_WITH_AES_128_CCM", "ccm", 16, "", "sha256"),
    0xC0A5: ("TLS_PSK_WITH_AES_256_CCM", "ccm", 32, "", "sha256"),
    0xC0A6: ("TLS_DHE_PSK_WITH_AES_128_CCM", "ccm", 16, "", "sha256"),
    0xC0A7: ("TLS_DHE_PSK_WITH_AES_256_CCM", "ccm", 32, "", "sha256"),
    0xC0A8: ("TLS_PSK_WITH_AES_128_CCM_8", "ccm8", 16, "", "sha256"),
    0xC0A9: ("TLS_PSK_WITH_AES_256_CCM_8", "ccm8", 32, "", "sha256"),
    0xC0AA: ("TLS_PSK_DHE_WITH_AES_128_CCM_8", "ccm8", 16, "", "sha256"),
    0xC0AB: ("TLS_PSK_DHE_WITH_AES_256_CCM_8", "ccm8", 32, "", "sha256"),
    0xC0AC: ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ccm", 16, "", "sha256"),
    0xC0AD: ("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ccm", 32, "", "sha256"),
    0xC0AE: ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ccm8", 16, "", "sha256"),
    0xC0AF: ("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ccm8", 32, "", "sha256"),
}
_OTHER_SUITES = {
    0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", 0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
    0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", 0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
    0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", 0x008C: "TLS_PSK_WITH_AES_128_CBC_SHA",
    0x008D: "TLS_PSK_WITH_AES_256_CBC_SHA", 0x0090: "TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
    0x0091: "TLS_DHE_PSK_WITH_AES_256_CBC_SHA", 0x00A8: "TLS_PSK_WITH_AES_128_GCM_SHA256",
    0x00A9: "TLS_PSK_WITH_AES_256_GCM_SHA384", 0x00AA: "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
    0x00AB: "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", 0x00AE: "TLS_PSK_WITH_AES_128_CBC_SHA256",
    0x00AF: "TLS_PSK_WITH_AES_256_CBC_SHA384", 0x00B2: "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
    0x00B3: "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", 0x00BA: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
    0x00BE: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", 0x00C0: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
    0x00C4: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", 0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC035: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
    0xC036: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", 0xC037: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
    0xC038: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", 0xC03C: "TLS_RSA_WITH_ARIA_128_CBC_SHA256",
    0xC03D: "TLS_RSA_WITH_ARIA_256_CBC_SHA384", 0xC044: "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
    0xC045: "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384", 0xC048: "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
    0xC049: "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384", 0xC04C: "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
    0xC04D: "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384", 0xC050: "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
    0xC051: "TLS_RSA_WITH_ARIA_256_GCM_SHA384", 0xC052: "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
    0xC053: "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", 0xC05C: "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
    0xC05D: "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", 0xC060: "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
    0xC061: "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", 0xC072: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
    0xC073: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0xC076: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
    0xC077: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", 0xC07A: "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
    0xC07B: "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0xC07C: "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
    0xC07D: "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0xC086: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
    0xC087: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0xC08A: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
    0xC08B: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0xCCAB: "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAC: "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", 0xCCAD: "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
}
_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
             0xFEFF: "DTLS 1.0", 0xFEFD: "DTLS 1.2", 0xFEFC: "DTLS 1.3", 0x0100: "DTLS 1.0 before its RFC"}
_HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_MAX_RECORD = 16384 + 2048
_MAX_HANDSHAKE = 1 << 20
_SKIP = 64
HANDSHAKE_LOOK = 1 << 18
_SHA256 = (0x1301, 0x1303, 0x1304, 0x1305)
NO_KEYS = "no keys for this session"
RESUMED = "resumes a session that was not decrypted"


class Result:
    """What decrypt() found.

    ok          the keys fit and records were decrypted
    why         why not, or why it ended early: "no keys for this session", "TLS_..._CCM (0x....) not supported",
                "keys do not fit", "stream damaged at record N", ...
    version     0x0303, 0x0304, ...; suite, suite_name: the cipher suite; sni, alpn: as negotiated
    chunks      [(side, bytes), ...] application data in the order it was sent; 0 is the client
    data        (client bytes, server bytes): the same, per side
    times       when each chunk began to arrive: the capture time of its first record (None without ``at``)
    at          per side (positions in its data, times): when the plaintext of each record arrived
    records     records decrypted
    certs       certificates (DER) of the handshake, the server's chain first.  In TLS 1.3 these exist
                only here: the Certificate message is encrypted.
    prefix      (client bytes, server bytes) sent in the clear before TLS began (STARTTLS)
    hellos      DTLS only: [(type, body), ...] hellos and certificates as TLS would carry them
    cut         stopped at ``limit``;  resumed: an abbreviated handshake;  early: bytes of 0-RTT data
    """

    def __init__(self):
        self.ok = False
        self.why = ""
        self.version = 0
        self.suite = 0
        self.suite_name = ""
        self.sni = ""
        self.alpn = ""
        self.chunks = []
        self.data = (b"", b"")
        self.times = []
        self.at = ((array("Q"), array("d")), (array("Q"), array("d")))
        self.records = 0
        self.certs = []
        self.hellos = []
        self.prefix = (b"", b"")
        self.cut = False
        self.resumed = False
        self.early = 0

    @property
    def version_name(self):
        if self.version >> 8 == 0x7F:
            return "TLS 1.3 draft %d" % (self.version & 255)
        return _VERSIONS.get(self.version, "0x%04x" % self.version if self.version else "")

    def __repr__(self):
        return "<tls %s %s: %s, %d records, %d + %d bytes>" % (
            self.version_name, self.suite_name or "?", "ok" if self.ok else self.why, self.records, len(self.data[0]), len(self.data[1]))


def _start(data, first, p=0, major=3):
    """Where TLS begins in a stream, from ``p`` on: the record with a ClientHello (1) or a ServerHello (2); -1 if nowhere.
    ``major`` 0x7F finds the ServerHello of an early draft of TLS 1.3."""
    n = len(data)
    p = data.find(b"\x16\x03", p)
    while 0 <= p < 65536:
        if p + 11 <= n and data[p + 2] <= 4 and data[p + 5] == first and data[p + 9] == major:
            ln = (data[p + 3] << 8) | data[p + 4]
            body = (data[p + 6] << 16) | (data[p + 7] << 8) | data[p + 8]
            if 4 < ln <= _MAX_RECORD and 34 <= body <= _MAX_HANDSHAKE:
                return p
        p = data.find(b"\x16\x03", p + 1)
    return -1


def _records(data, p):
    """-> [(type, version, start of the fragment, its end)], whether the stream ended on a record's edge."""
    out = []
    n = len(data)
    while p + 5 <= n:
        ln = (data[p + 3] << 8) | data[p + 4]
        if not 20 <= data[p] <= 24 or data[p + 1] != 3 or data[p + 2] > 4 or ln > _MAX_RECORD:
            return out, False
        if p + 5 + ln > n:
            break
        out.append((data[p], (data[p + 1] << 8) | data[p + 2], p + 5, p + 5 + ln))
        p += 5 + ln
    return out, True


def _messages(buf):
    """Take the complete handshake messages off the front of ``buf`` (a bytearray): [(type, body)]."""
    out = []
    p = 0
    n = len(buf)
    while p + 4 <= n:
        ln = (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]
        if ln > _MAX_HANDSHAKE:
            del buf[:]
            return out
        if p + 4 + ln > n:
            break
        out.append((buf[p], bytes(buf[p + 4:p + 4 + ln])))
        p += 4 + ln
    del buf[:p]
    return out


def _extensions(body, p):
    out = {}
    if p + 2 > len(body):
        return out
    end = min(len(body), p + 2 + ((body[p] << 8) | body[p + 1]))
    p += 2
    while p + 4 <= end:
        kind = (body[p] << 8) | body[p + 1]
        ln = (body[p + 2] << 8) | body[p + 3]
        if p + 4 + ln > end:
            break
        out.setdefault(kind, body[p + 4:p + 4 + ln])
        p += 4 + ln
    return out


def _hello(body, server):
    """-> (version, random, session id, suite, extensions) of a hello; None if it is not one."""
    if len(body) < 35 or body[34] > 32:
        return None
    version = (body[0] << 8) | body[1]
    p = 35 + body[34]
    sid = body[35:p]
    suite = 0
    if server:
        if p + 3 > len(body):
            return None
        suite = (body[p] << 8) | body[p + 1]
        p += 3
    else:
        if p + 2 > len(body):
            return None
        suites = (body[p] << 8) | body[p + 1]
        if not suites or suites & 1:
            return None
        p += 2 + suites
        if p + 1 > len(body) or not body[p]:
            return None
        p += 1 + body[p]
    if p > len(body):
        return None
    return version, body[2:34], sid, suite, _extensions(body, p)


def _sni(ext):
    if ext is None or len(ext) < 5 or ext[2] != 0:
        return ""
    return ext[5:5 + ((ext[3] << 8) | ext[4])].decode("ascii", "replace")


def _alpn(ext):
    if ext is None or len(ext) < 4:
        return ""
    return ext[3:3 + ext[2]].decode("ascii", "replace")


def _cert_list(body, tls13):
    out = []
    p = 0
    if tls13:
        if not body:
            return out
        p = 1 + body[0]
    if p + 3 > len(body):
        return out
    end = min(len(body), p + 3 + _fb(body[p:p + 3], "big"))
    p += 3
    while p + 3 <= end:
        ln = _fb(body[p:p + 3], "big")
        if p + 3 + ln > end:
            break
        if ln:
            out.append(body[p + 3:p + 3 + ln])
        p += 3 + ln
        if tls13:
            if p + 2 > end:
                break
            p += 2 + ((body[p] << 8) | body[p + 1])
    return out


class _Key:
    """One key of one direction: decrypts its records in order."""

    def __init__(self, name):
        self.name = name
        self.seq = 0
        self.seen = 0

    def open(self, kind, version, frag, check):
        raise NotImplementedError


class _Key13(_Key):
    def __init__(self, name, suite, secret):
        _Key.__init__(self, name)
        _, cipher, klen, _, self.hash = SUITES[suite]
        self.suite = suite
        self.secret = secret
        key = _expand_label(self.hash, secret, b"key", klen)
        self.iv = _fb(_expand_label(self.hash, secret, b"iv", 12), "big")
        self.aead = _aead(cipher, key)

    def open(self, kind, version, frag, check):
        n = len(frag)
        return self.aead.open((self.iv ^ self.seq).to_bytes(12, "big"), bytes((23, 3, 3, n >> 8, n & 255)), frag, check)

    def next(self):
        return _Key13(self.name, self.suite, _expand_label(self.hash, self.secret, b"traffic upd", hashlib.new(self.hash).digest_size))


class _KeySalted12(_Key):
    """GCM and CCM: half of the nonce goes with the record."""

    def __init__(self, aead, iv):
        _Key.__init__(self, "app")
        self.aead = aead
        self.salt = iv
        self.over = 8 + aead.size

    def open(self, kind, version, frag, check):
        if len(frag) < self.over:
            return None
        aad = struct.pack(">QBHH", self.seq, kind, version, len(frag) - self.over)
        return self.aead.open(self.salt + frag[:8], aad, frag[8:], check)


class _KeyChaCha12(_Key):
    def __init__(self, key, iv):
        _Key.__init__(self, "app")
        self.aead = _ChaCha(key)
        self.iv = _fb(iv, "big")

    def open(self, kind, version, frag, check):
        if len(frag) < 16:
            return None
        aad = struct.pack(">QBHH", self.seq, kind, version, len(frag) - 16)
        return self.aead.open((self.iv ^ self.seq).to_bytes(12, "big"), aad, frag, check)


class _KeyCbc(_Key):
    def __init__(self, key, mac_key, mac, iv, etm):
        _Key.__init__(self, "app")
        self.aes = _Aes(key)
        self.mac_key, self.mac, self.iv, self.etm = mac_key, mac, iv, etm
        self.size = hashlib.new(mac).digest_size

    def open(self, kind, version, frag, check):
        size = self.size
        head = struct.pack(">QBH", self.seq, kind, version)
        if self.etm:
            if len(frag) < size + 16:
                return None
            tag, frag = frag[-size:], frag[:-size]
            if not hmac.compare_digest(_hmac(self.mac, self.mac_key, head + struct.pack(">H", len(frag)) + frag), tag):
                return None
        iv = self.iv
        if not iv:
            iv, frag = frag[:16], frag[16:]
        if not frag or len(frag) & 15 or len(iv) != 16:
            return None
        plain = self.aes.cbc_decrypt(iv, frag)
        pad = plain[-1] + 1
        if pad > len(plain) or plain[-pad:] != bytes((pad - 1,)) * pad:
            return None
        plain = plain[:-pad]
        if not self.etm:
            if len(plain) < size:
                return None
            plain, tag = plain[:-size], plain[-size:]
            if not hmac.compare_digest(_hmac(self.mac, self.mac_key, head + struct.pack(">H", len(plain)) + plain), tag):
                return None
        if self.iv:
            self.iv = frag[-16:]
        return plain


class _Side:
    def __init__(self, who, data, start):
        self.who = who
        self.data = data
        self.recs, self.whole = _records(data, start)
        self.hs = bytearray()
        self.out = []
        self.done = 0
        self.fail = ""
        self.total = 0
        self.said = []
        self.flight = []
        self.next_record = 0
        self.encrypted = False
        self.key_changes = 0
        self.rekeyed = False
        self.hello = None
        self.tickets = {}


def _plain_hellos(side, want):
    """The hello messages a side sent in the clear, in order (TLS 1.3 after a retry has two)."""
    out = []
    buf = bytearray()
    for kind, _, a, b in side.recs:
        if kind == 20:
            continue
        if kind != 22:
            break
        buf += side.data[a:b]
        for t, body in _messages(buf):
            if t != want:
                return out
            out.append(body)
        if len(out) >= 2:
            break
    return out


_UNFIT = {"app": "handshake decrypted, the keys for the data do not fit", "again": "keys do not fit after the renegotiation"}


def _fail(side, index, key):
    """Why a record did not open: a key that opened records before has met damage, one that never did is wrong."""
    if key.seen:
        side.fail = "stream damaged at record %d (%s)" % (index + 1, ("client", "server")[side.who])
    else:
        side.fail = _UNFIT.get(key.name, "keys do not fit") if side.done else "keys do not fit"


def _unsupported(suite):
    name = _OTHER_SUITES.get(suite)
    return "%s (0x%04x) not supported" % (name, suite) if name else "suite 0x%04x not supported" % suite


def _run13(side, keys, res, full, limit, may_skip):
    """The records of one direction of TLS 1.3.  ``keys`` are its keys in the order they come into use."""
    i = 0
    skipped = 0
    buf = side.hs
    for index, (kind, version, a, b) in enumerate(side.recs):
        if kind == 20 or kind == 22:
            continue
        if kind != 23:
            break
        if i >= len(keys):
            side.fail = "no keys for the rest of this session" if side.done else "no keys for what the %s sent" % ("client", "server")[side.who]
            break
        if side.total > limit:
            res.cut = True
            break
        frag = side.data[a:b]
        key = keys[i]
        check = full or not key.seen or key.name == "early"
        plain = key.open(23, version, frag, check)
        if plain is None:
            for j in range(i + 1, len(keys)):
                if not keys[j].seen:
                    plain = keys[j].open(23, version, frag, True)
                    if plain is not None:
                        i = j
                        key = keys[j]
                        break
        if plain is None:
            if not key.seen and may_skip and skipped < _SKIP:
                skipped += 1
                continue
            _fail(side, index, key)
            break
        end = len(plain)
        while end and not plain[end - 1]:
            end -= 1
        if not end:
            _fail(side, index, key)
            break
        inner = plain[end - 1]
        if inner not in (21, 22, 23):
            _fail(side, index, key)
            break
        key.seq += 1
        key.seen += 1
        side.done += 1
        if inner == 23:
            if end > 1:
                side.out.append((b, plain[:end - 1]))
                side.total += end - 1
                if key.name == "early":
                    res.early += end - 1
        elif inner == 22:
            buf += plain[:end - 1]
            for t, body in _messages(buf):
                if t == 8 and side.who:
                    res.alpn = res.alpn or _alpn(_extensions(body, 0).get(16))
                elif t == 11:
                    res.certs += _cert_list(body, True)
                elif t == 5 and key.name == "early":
                    i += 1
                elif t == 20 and key.name == "hs":
                    i += 1
                elif t == 24 and key.name == "app":
                    keys.insert(i + 1, key.next())
                    i += 1


def _said12(side, res, kind, body):
    """What a handshake message of TLS 1.0 - 1.2 leaves behind: its place in the handshake, certificates, a session
    ticket, the hello of a renegotiation."""
    if kind == 1 + side.who:
        side.flight = []
    side.flight.append((kind, body, b""))
    if kind == 11:
        res.certs += [der for der in _cert_list(body, False) if not side.encrypted or der not in res.certs]
    elif kind == 4 and len(body) >= 6:
        side.tickets[side.key_changes] = body[6:6 + ((body[4] << 8) | body[5])]
    elif kind == 1 + side.who and side.encrypted:
        side.hello = _hello(body, side.who == 1)


def _clear12(side, res):
    """The records of one direction of TLS 1.0 - 1.2 up to ChangeCipherSpec, or to an alert."""
    recs = side.recs
    side.next_record = len(recs)
    for index, (kind, _, a, b) in enumerate(recs):
        if kind == 20:
            side.encrypted = True
            side.key_changes += 1
            side.next_record = index + 1
            del side.hs[:]
            break
        if kind == 21:
            break
        if kind == 22:
            side.hs += side.data[a:b]
            for t, body in _messages(side.hs):
                side.said.append(t)
                _said12(side, res, t, body)


def _run12(side, key, res, full, limit):
    """The encrypted records of one direction of TLS 1.0 - 1.2 from where it stands, until the keys are changed
    again (a renegotiation) or the records end."""
    buf = side.hs
    recs = side.recs
    side.rekeyed = False
    for index in range(side.next_record, len(recs)):
        kind, version, a, b = recs[index]
        if side.total > limit:
            res.cut = True
            break
        plain = key.open(kind, version, side.data[a:b], full or not key.seen)
        if plain is None:
            _fail(side, index, key)
            break
        key.seq += 1
        key.seen += 1
        side.done += 1
        if kind == 23:
            if plain:
                side.out.append((b, plain))
                side.total += len(plain)
        elif kind == 22:
            buf += plain
            for t, body in _messages(buf):
                _said12(side, res, t, body)
        elif kind == 20:
            side.key_changes += 1
            side.next_record = index + 1
            side.rekeyed = True
            break


def _keys12(version, suite, master, random, srandom, mac_outside, name="app"):
    """The keys of both directions of TLS 1.0 - 1.2, the client's first.  ValueError where TLS 1.0 and 1.1 lack their MD5."""
    _, cipher, klen, mac, prf = SUITES[suite]
    mlen = hashlib.new(mac).digest_size if mac else 0
    ivlen = 12 if cipher == "chacha" else 4 if cipher != "cbc" else 16 if version == 0x0301 else 0
    block = _prf(version, prf, master, b"key expansion", srandom + random, 2 * (mlen + klen + ivlen))
    pair = []
    for who in (0, 1):
        mk = block[who * mlen:(who + 1) * mlen]
        key = block[2 * mlen + who * klen:2 * mlen + (who + 1) * klen]
        iv = block[2 * (mlen + klen) + who * ivlen:2 * (mlen + klen) + (who + 1) * ivlen]
        if cipher == "cbc":
            k = _KeyCbc(key, mk, mac, iv, mac_outside)
        elif cipher == "chacha":
            k = _KeyChaCha12(key, iv)
        else:
            k = _KeySalted12(_aead(cipher, key), iv)
        k.name = name
        pair.append(k)
    return pair


def _master(keys, random, csid, ssid, cext):
    """The master secret of a TLS 1.0 - 1.2 session: its line in the log, or that of the session it resumes."""
    master = keys.get(random, "CLIENT_RANDOM")
    if master is None and ssid and ssid == csid:
        master = keys.sessions.get(bytes(ssid))
    if master is None and cext.get(35):
        master = keys.sessions.get(bytes(cext[35]))
    return master if master is not None and len(master) == 48 else None


def _session_hash(version, name, client, server):
    """The hash of a handshake up to the client's key exchange (RFC 7627)."""
    ends = [next((k for k, message in enumerate(flight) if message[0] == last), len(flight)) + 1
            for flight, last in ((client, 16), (server, 14))]
    said = b"".join(bytes((kind,)) + len(body).to_bytes(3, "big") + more + body
                    for kind, body, more in client[:1] + server[:ends[1]] + client[1:ends[0]] if kind)
    if version >= 0x0303:
        return hashlib.new(name, said).digest()
    return hashlib.md5(said).digest() + hashlib.sha1(said).digest()


def _by_private_key(keys, version, ch, sh, client, server):
    """-> (the master secret of a session whose client encrypted it for an RSA key we have, ""), or (None, why)"""
    name, _, _, _, prf = SUITES[sh[3]]
    if not keys.rsa or "PSK" in name:
        return None, NO_KEYS
    if not name.startswith("TLS_RSA_"):
        return None, "Diffie-Hellman key exchange: needs a key log, a private key cannot open it"
    sent = next((body for kind, body, _ in client if kind == 16), None)
    if sent is None:
        return None, RESUMED if (sh[2] and sh[2] == ch[2]) or ch[4].get(35) else NO_KEYS
    if len(sent) > 2 and _fb(sent[:2], "big") == len(sent) - 2:
        sent = sent[2:]
    chain = next((_cert_list(body, False) for kind, body, _ in server if kind == 11), [])
    fit = [key for key in keys.rsa if key.modulus in chain[0]] if chain else keys.rsa
    if not fit:
        return None, "the private key is not that of the server's certificate"
    secret = next((got for got in (key.open(sent) for key in fit) if got), None)
    if secret is None:
        return None, "the private key does not fit"
    if 23 in ch[4] and 23 in sh[4]:
        return _prf(version, prf, secret, b"extended master secret", _session_hash(version, prf, client, server), 48), ""
    return _prf(version, prf, secret, b"master secret", ch[1] + sh[1], 48), ""


def _master_of(keys, version, ch, sh, client, server):
    """-> (the master secret of the handshake that these two flights of messages are, ""), or (None, why)"""
    master = _master(keys, ch[1], ch[2], sh[2], ch[4])
    return (master, "") if master is not None else _by_private_key(keys, version, ch, sh, client, server)


def _renegotiated(client, server, keys, version, sessions):
    """-> (the keys after a renegotiation, ""), or (None, why there are none).  Both hellos went under the keys before."""
    ch, sh = client.hello, server.hello
    client.hello = server.hello = None
    if not ch or not sh:
        return None, "renegotiated: the rest is not read"
    suite = sh[3]
    if suite not in SUITES or suite >> 8 == 0x13:
        return None, _unsupported(suite)
    master, why = _master_of(keys, version, ch, sh, client.flight, server.flight)
    if master is None:
        return None, "no keys after the renegotiation" if why == NO_KEYS else why
    sessions.append((sh[2], master))
    return _keys12(version, suite, master, ch[1], sh[1], 22 in sh[4], "again"), ""


def _arrivals(side, at):
    """-> when each piece of a side's plaintext arrived (the last byte of its record; None where ``at`` does not say),
    and the same as (positions in the plaintext, times)."""
    where, when = array("Q"), array("d")
    if not at:
        return [None] * len(side.out), (where, when)
    raw, seen = at[side.who]
    times = []
    p = 0
    for end, plain in side.out:
        k = bisect.bisect_right(raw, end - 1) - 1
        times.append(seen[k] if k >= 0 else None)
        if k >= 0:
            where.append(p)
            when.append(seen[k])
        p += len(plain)
    return times, (where, when)


def _interleave(sides, order, arrivals):
    """The plaintext of both directions in the order the records arrived: [(side, bytes)], and when each began."""
    chunks = []
    times = []

    def add(who, k):
        plain = sides[who].out[k][1]
        if chunks and chunks[-1][0] == who:
            chunks[-1][1] += plain
        else:
            chunks.append([who, bytearray(plain)])
            times.append(arrivals[who][k])

    at = [0, 0]
    seen = [0, 0]
    for item in order or ():
        try:
            who, n = item[0], item[1]
            n = n if isinstance(n, int) else len(n)
        except (TypeError, IndexError):
            continue
        if who not in (0, 1):
            continue
        seen[who] += n
        out = sides[who].out
        k = at[who]
        while k < len(out) and out[k][0] <= seen[who]:
            add(who, k)
            k += 1
        at[who] = k
    for who in (0, 1):
        for k in range(at[who], len(sides[who].out)):
            add(who, k)
    return [(who, bytes(plain)) for who, plain in chunks], times


def decrypt(c2s, s2c, keys, order=None, limit=8 << 20, full=False, at=None):
    """Decrypt one TLS connection.

    c2s, s2c    what the client and the server sent, as reassembled byte streams.  They may begin with
                bytes in the clear (STARTTLS); those come back as ``prefix``.
    keys        a KeyLog (or key log text)
    order       [(side, bytes), ...]: how the two streams interleave, as counts of raw bytes or as the
                chunks themselves; without it all of the client's data comes first
    limit       stop after this much plaintext per direction
    full        verify the tag of every record, not only of the first under each key
    at          per side (positions in its stream, times), both ascending: when the bytes from each position on
                arrived.  With it the plaintext is timed (Result.times, Result.at).

    -> Result.  Never raises on what the streams hold.
    """
    try:
        return _decrypt(bytes(c2s), bytes(s2c), keys if isinstance(keys, KeyLog) else KeyLog(keys or b""), order, limit, full, at)
    except Exception as exc:
        res = Result()
        res.why = "stream damaged (%s)" % type(exc).__name__
        return res


def _decrypt(c2s, s2c, keys, order, limit, full, at=None):
    res = Result()

    def begin(who, data, kind):
        """The side and its hellos, from the first place in the stream where one really is."""
        p = _start(data, kind)
        while p >= 0:
            side = _Side(who, data, p)
            hellos = [h for h in (_hello(body, who == 1) for body in _plain_hellos(side, kind)) if h]
            if hellos:
                return side, hellos, p
            p = _start(data, kind, p + 1)
        return None, [], 0

    client, chs, pc = begin(0, c2s, 1)
    if client is None:
        res.why = "no TLS handshake in this stream"
        return res
    random, cext = chs[0][1], chs[-1][4]
    res.sni = _sni(cext.get(0))
    server, shs, ps = begin(1, s2c, 2)
    res.prefix = (c2s[:pc], s2c[:ps])
    if shs and shs[0][1] == _HRR:
        shs = shs[1:]
    if not shs:
        draft = _start(s2c, 2, 0, 0x7F)
        if draft >= 0:
            res.version = 0x7F00 | s2c[draft + 10]
        res.why = "%s not supported" % res.version_name if draft >= 0 else "no answer from the server"
        return res
    version, srandom, ssid, suite, sext = shs[0]
    if sext.get(43) and len(sext[43]) == 2:
        version = (sext[43][0] << 8) | sext[43][1]
    res.version, res.suite = version, suite
    known = SUITES.get(suite)
    res.suite_name = known[0] if known else _OTHER_SUITES.get(suite, "")
    if version >> 8 == 0x7F:
        res.why = "%s not supported" % res.version_name
        return res
    if known is None or (version == 0x0304) != (suite >> 8 == 0x13):
        res.why = _unsupported(suite)
        return res
    if not 0x0301 <= version <= 0x0304:
        res.why = "%s not supported" % _VERSIONS.get(version, "version 0x%04x" % version)
        return res
    prf = known[4]
    sides = (client, server)

    if version == 0x0304:
        size = hashlib.new(prf).digest_size

        def chain(*labels):
            out = []
            for label, short in labels:
                secret = keys.get(random, label)
                if secret is None or len(secret) != size:
                    continue
                if short != "early":
                    out.append(_Key13(short, suite, secret))
                elif 42 in cext:
                    out += [_Key13(short, s, secret) for s in (_SHA256 if suite in _SHA256 else (suite,))]
            return out

        chains = ((server, chain(("SERVER_HANDSHAKE_TRAFFIC_SECRET", "hs"), ("SERVER_TRAFFIC_SECRET_0", "app"))),
                  (client, chain(("CLIENT_EARLY_TRAFFIC_SECRET", "early"), ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "hs"), ("CLIENT_TRAFFIC_SECRET_0", "app"))))
        if not any(c for _, c in chains):
            res.why = "TLS 1.3: needs a key log, a private key cannot open it" if keys.rsa else NO_KEYS
            return res
        for side, c in chains:
            _run13(side, c, res, full, limit, not c or c[0].name == "app" or (side is client and 42 in cext))
        res.resumed = 41 in sext
    else:
        for side in sides:
            _clear12(side, res)
        try:
            master, res.why = _master_of(keys, version, chs[0], shs[0], client.flight, server.flight)
        except ValueError:
            master, res.why = None, "%s not supported here" % _VERSIONS[version]
        if master is None:
            res.certs = []
            return res
        res.alpn = _alpn(sext.get(16))
        try:
            pair = _keys12(version, suite, master, random, srandom, 22 in sext)
        except ValueError:
            res.why = "%s not supported here" % _VERSIONS[version]
            return res
        sessions = [(ssid, master)]
        while True:
            for side, key in zip(sides, pair):
                _run12(side, key, res, full, limit)
            if not (client.rekeyed and server.rekeyed):
                why = "renegotiated: the rest is not read"
                break
            pair, why = _renegotiated(client, server, keys, version, sessions)
            if pair is None:
                break
        for side in sides:
            if side.rekeyed and side.next_record < len(side.recs):
                side.fail = side.fail or why
        res.resumed = 14 not in server.said and server.done > 0
        if client.done or server.done:
            for n, (sid, secret) in enumerate(sessions):
                for known in (sid, server.tickets.get(n)):
                    if known:
                        keys.sessions[bytes(known)] = secret

    res.records = client.done + server.done
    res.ok = res.records > 0
    arrivals = [_arrivals(side, at) for side in sides]
    res.chunks, res.times = _interleave(sides, order, [times for times, _ in arrivals])
    res.at = tuple(timed for _, timed in arrivals)
    res.data = (b"".join(p for _, p in client.out), b"".join(p for _, p in server.out))
    fails = [s.fail for s in sides if s.fail]
    if not res.ok:
        res.why = fails[0] if fails else "nothing encrypted in this stream"
    elif fails:
        res.why = fails[0]
    elif res.cut:
        res.why = "stopped at %d bytes" % limit
    elif not (client.whole and server.whole):
        res.why = "stream damaged after record %d" % res.records
    return res


_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_AS_TLS = {0xFEFF: 0x0302, 0x0100: 0x0302, 0xFEFD: 0x0303}
_MAX_OPEN = 64


class _Flight:
    """The handshake messages that one side of a DTLS association sent in one epoch, put together from fragments."""

    def __init__(self):
        self.open = {}
        self.done = {}

    def take(self, kind, total, number, offset, piece):
        """A fragment; what does not go with the ones before it is passed over."""
        name = (number, kind)
        if name in self.done or total > _MAX_HANDSHAKE or offset + len(piece) > total:
            return
        if len(piece) < total:
            if name not in self.open and len(self.open) >= _MAX_OPEN:
                return
            stated, body, waiting = self.open.setdefault(name, (total, bytearray(), []))
            if stated != total:
                return
            heappush(waiting, (offset, piece))
            while waiting and waiting[0][0] <= len(body):
                offset, piece = heappop(waiting)
                body += piece[len(body) - offset:]
            if len(body) < total:
                return
            del self.open[name]
            piece = bytes(body)
        self.done[name] = piece

    def since(self, first, which=-1):
        """The messages from the last one of type ``first`` on (or the one ``which`` says), in order, as _session_hash
        takes them."""
        names = sorted(self.done)
        starts = [k for k, (_, kind) in enumerate(names) if kind == first]
        start = starts[which] if starts else len(names)
        return [(kind, body, struct.pack(">HBH", number, 0, 0) + len(body).to_bytes(3, "big"))
                for number, kind, body in ((*name, self.done[name]) for name in names[start:])]


def _without_cookie(body):
    """A DTLS ClientHello as TLS writes it."""
    p = 35 + body[34] if len(body) > 34 else len(body)
    return body[:p] + body[p + 1 + body[p]:] if p < len(body) else body


class _Association:
    """One DTLS association of a flow: its handshakes, and its encrypted records by epoch."""

    def __init__(self, client):
        self.client = client
        self.flights = {}
        self.sealed = {}
        self.pairs = {}
        self.seen = (set(), set())
        self.opened = self.failed = self.named = 0
        self.version = self.suite = 0
        self.sni = self.alpn = self.why = ""
        self.resumed = False
        self.session = None

    def take(self, side, epoch, fragment):
        self.flights.setdefault(epoch, (_Flight(), _Flight()))[side ^ self.client].take(*fragment)

    def _handshake(self, epoch):
        """The flights that lead to the keys of ``epoch``, from the hellos on."""
        client, server = self.flights.get(epoch - 1) or (_Flight(), _Flight())
        found = client.since(1), server.since(2, 0 if epoch == 1 else -1)
        if epoch > 1 and not found[1]:
            client, server = self.flights[0]
            again = server.since(2)
            if again != server.since(2, 0):
                return client.since(1), again
        return found

    def agree(self, epoch, keys):
        """Find the keys of ``epoch`` in the handshake of the epoch before.  -> why there are none"""
        client, server = self._handshake(epoch)
        ch = _hello(_without_cookie(client[0][1]), False) if client else None
        sh = _hello(server[0][1], True) if server else None
        if epoch == 1:
            self.sni = _sni(ch[4].get(0)) if ch else ""
        if not ch or not sh:
            return "no answer from the server" if epoch == 1 else "renegotiated: the rest is not read"
        version, random, ssid, suite, ext = sh
        if len(ext.get(43, b"")) == 2:
            version = _fb(ext[43], "big")
        if epoch == 1:
            self.version, self.suite, self.alpn = version, suite, _alpn(ext.get(16))
        if version not in _AS_TLS:
            return "%s not supported" % _VERSIONS.get(version, "version 0x%04x" % version)
        if suite not in SUITES or suite >> 8 == 0x13:
            return _unsupported(suite)
        version = _AS_TLS[version]
        master, why = _master_of(keys, version, ch, sh, client, server)
        if master is None:
            return "no keys after the renegotiation" if epoch > 1 and why == NO_KEYS else why
        self.pairs[epoch] = _keys12(version, suite, master, ch[1], random, 22 in ext)
        self.resumed = self.resumed or not any(kind == 14 for kind, _, _ in server)
        self.session = [ssid] + [body[6:6 + _fb(body[4:6], "big")] for kind, body, _ in server if kind == 4], master
        return ""

    def open(self, record):
        """The plaintext of a record; None if it does not open, False if it was read before.  The DTLS from before
        its RFC has the MAC of TLS 1.0, which leaves out the epoch."""
        _, side, kind, version, number, body = record
        who = side ^ self.client
        pair = self.pairs.get(number >> 48)
        if pair is None:
            return None
        if number in self.seen[who]:
            return False
        key = pair[who]
        key.seq, version = (number, version) if version != 0x0100 else (number & 0xFFFFFFFFFFFF, 0x0301)
        plain = key.open(kind, version, body, True)
        if plain is not None:
            self.seen[who].add(number)
            self.opened += 1
        return plain

    def shown(self, epochs):
        """The hellos and certificates of the handshakes, as TLS messages."""
        out = []
        for epoch in epochs:
            client, server = self._handshake(epoch)
            for kind, body, _ in client[:1] + server + client[1:]:
                if kind in (1, 2, 11):
                    out.append((kind, _without_cookie(body) if kind == 1 else body))
        return out


def _dtls_records(data):
    """-> [(type, version, epoch and sequence number, body), ...] of a datagram, up to what is not a whole record"""
    out = []
    p, n = 0, len(data)
    while p + 13 <= n and 20 <= data[p] <= 25:
        version = (data[p + 1] << 8) | data[p + 2]
        end = p + 13 + ((data[p + 11] << 8) | data[p + 12])
        if version not in _AS_TLS or (end > n and data[p] != 25):
            break
        out.append((data[p], version, _fb(data[p + 3:p + 11], "big"), data[p + 13:end]))
        if data[p] == 25:
            break
        p = end
    return out


def _fragments(body):
    """-> [(type, length of the message, its number, offset, piece), ...] of a handshake record of DTLS"""
    out = []
    p = 0
    while p + 12 <= len(body):
        end = p + 12 + _fb(body[p + 9:p + 12], "big")
        if end > len(body):
            break
        out.append((body[p], _fb(body[p + 1:p + 4], "big"), _fb(body[p + 4:p + 6], "big"), _fb(body[p + 6:p + 9], "big"), body[p + 12:end]))
        p = end
    return out


def _associations(chunks):
    """The DTLS associations of a flow, in the order they began: each has a client random of its own."""
    known = {}
    now = None
    early = []
    for n, (side, data) in enumerate(chunks):
        for kind, version, number, body in _dtls_records(bytes(data)):
            if number >> 48 or kind == 25:
                if now is not None:
                    now.named += kind == 25
                    if kind != 25:
                        now.sealed.setdefault(number >> 48, []).append((n, side, kind, version, number, body))
                continue
            for fragment in _fragments(body) if kind == 22 else ():
                what, _, _, offset, piece = fragment
                to = now
                if what == 1 and not offset and len(piece) >= 34:
                    random = piece[2:34]
                    to = known.get(random)
                    if to is None and len(known) < _MAX_OPEN:
                        to = now = known[random] = _Association(side)
                        for before in early:
                            to.take(side, 0, before)
                        early = []
                elif what == 1 and len(early) < _MAX_OPEN:
                    early.append(fragment)
                if to is not None:
                    to.take(side, 0, fragment)
    return list(known.values())


def decrypt_dtls(chunks, keys, times=None, limit=8 << 20):
    """Decrypt the DTLS associations of one UDP flow.

    chunks      [(side, bytes), ...]: its datagrams as they were captured
    keys        a KeyLog;  times: when each datagram arrived;  limit: as for decrypt

    -> Result, with one chunk for each record of application data.  Never raises on what the datagrams hold.
    """
    try:
        return _decrypt_dtls(chunks, keys, times, limit)
    except Exception as exc:
        res = Result()
        res.why = "stream damaged (%s)" % type(exc).__name__
        return res


def _read_association(now, before, keys, res, out, limit):
    """Open the records of one association; what comes late from the one before it is opened with the keys of that."""
    total = [sum(len(plain) for _, side, plain in out if side == who) for who in (0, 1)]
    now.why = now.agree(1, keys)
    for epoch in sorted(now.sealed):
        if epoch > 1:
            now.why = now.why or now.agree(epoch, keys)
        opened = now.opened
        for record in now.sealed[epoch]:
            n, side, kind = record[:3]
            if total[side] > limit:
                res.cut = True
                break
            plain = now.open(record)
            if plain is None and before is not None:
                plain = before.open(record)
            if plain is None:
                now.failed += 1
            elif plain and kind == 23:
                out.append((n, side, plain))
                total[side] += len(plain)
            elif plain and kind == 22:
                for fragment in _fragments(plain):
                    now.take(side, epoch, fragment)
        if now.opened > opened and now.session:
            names, master = now.session
            keys.sessions.update((bytes(name), master) for name in names if name)


def _why_dtls(now):
    if now.why:
        return now.why
    if now.failed:
        return "%d record%s did not open" % (now.failed, "s"[:now.failed > 1]) if now.opened else "keys do not fit"
    if now.named:
        return "records with a connection ID are not read"
    return "" if now.opened else "nothing encrypted in this stream"


def _decrypt_dtls(chunks, keys, times, limit):
    res = Result()
    out = []
    shown = {}
    before = None
    all_of = _associations(chunks)
    for now in all_of:
        _read_association(now, before, keys, res, out, limit)
        before = now
        shown.update(dict.fromkeys(now.shown(sorted({1, *(epoch + 1 for epoch in now.pairs)}))))
    res.hellos = list(shown)
    if not all_of:
        res.why = "no DTLS handshake in this stream"
        return res
    first = next((now for now in all_of if now.opened), all_of[0])
    if not first.opened:
        first = next((now for now in all_of if now.sealed or now.named), first)
    res.version, res.suite, res.sni, res.alpn, res.resumed = first.version, first.suite, first.sni, first.alpn, first.resumed
    res.suite_name = SUITES[first.suite][0] if first.suite in SUITES else _OTHER_SUITES.get(first.suite, "")
    res.records = sum(now.opened for now in all_of)
    res.ok = res.records > 0
    whys = [_why_dtls(now) for now in ([now for now in all_of if now.sealed or now.named] or all_of)]
    res.why = next((why for why in whys if why), "") or ("stopped at %d bytes" % limit if res.cut else "")
    res.certs = list(dict.fromkeys(der for kind, body in res.hellos if kind == 11 for der in _cert_list(body, False)))
    out.sort(key=lambda piece: piece[0])
    data = (bytearray(), bytearray())
    for n, side, plain in out:
        when = times[n] if times else None
        if when is not None:
            res.at[side][0].append(len(data[side]))
            res.at[side][1].append(when)
        data[side].extend(plain)
        res.chunks.append((side, plain))
        res.times.append(when)
    res.data = (bytes(data[0]), bytes(data[1]))
    return res


_STATIC = (
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"), (":scheme", "http"),
    (":scheme", "https"), (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
    ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""), ("age", ""), ("allow", ""), ("authorization", ""),
    ("cache-control", ""), ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""),
    ("expires", ""), ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""),
    ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""), ("set-cookie", ""),
    ("strict-transport-security", ""), ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", ""))

_HUFF_LENGTHS = (
    (5, (48, 49, 50, 97, 99, 101, 105, 111, 115, 116)),
    (6, (32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57, 61, 65, 95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117)),
    (7, (58,) + tuple(range(66, 88)) + (89, 106, 107, 113, 118, 119, 120, 121, 122)),
    (8, (38, 42, 44, 59, 88, 90)),
    (10, (33, 34, 40, 41, 63)),
    (11, (39, 43, 124)),
    (12, (35, 62)),
    (13, (0, 36, 64, 91, 93, 126)),
    (14, (94, 125)),
    (15, (60, 96, 123)),
    (19, (92, 195, 208)),
    (20, (128, 130, 131, 162, 184, 194, 224, 226)),
    (21, (153, 161, 167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230)),
    (22, (129, 132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233)),
    (23, (1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191,
          197, 231, 239)),
    (24, (9, 142, 144, 145, 148, 159, 171, 206, 215, 225, 236, 237)),
    (25, (199, 207, 234, 235)),
    (26, (192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255)),
    (27, (203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254)),
    (28, (2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249)),
    (30, (10, 13, 22, 256)),
)


def _huffman():
    codes = {}
    code = last = 0
    for bits, symbols in _HUFF_LENGTHS:
        code <<= bits - last
        last = bits
        for sym in symbols:
            codes[(bits, code)] = sym
            code += 1
    return codes


_HUFF = _huffman()
_HUFF_BITS = tuple(bits for bits, _ in _HUFF_LENGTHS)


def _unhuff(data):
    out = bytearray()
    huff = _HUFF
    held = have = 0
    for byte in data:
        held = (held << 8) | byte
        have += 8
        while have >= 5:
            for bits in _HUFF_BITS:
                if bits > have:
                    break
                sym = huff.get((bits, held >> (have - bits)))
                if sym is not None:
                    break
            else:
                raise ValueError("huffman")
            if bits > have:
                break
            if sym == 256:
                raise ValueError("huffman")
            out.append(sym)
            have -= bits
            held &= (1 << have) - 1
    return bytes(out)


class _Hpack:
    """One direction's header decompression: the table both ends keep in step."""

    def __init__(self):
        self.table = []
        self.size = 0
        self.limit = 4096

    @staticmethod
    def _int(b, p, bits):
        mask = (1 << bits) - 1
        v = b[p] & mask
        p += 1
        if v == mask:
            shift = 0
            while True:
                c = b[p]
                p += 1
                v += (c & 127) << shift
                shift += 7
                if not c & 128:
                    break
                if shift > 56:
                    raise ValueError("integer")
        return v, p

    def _text(self, b, p):
        huff = b[p] & 0x80
        n, p = self._int(b, p, 7)
        if p + n > len(b):
            raise ValueError("string")
        raw = bytes(b[p:p + n])
        if huff:
            raw = _unhuff(raw)
        try:
            return raw.decode("utf-8"), p + n
        except UnicodeDecodeError:
            return raw.decode("latin-1"), p + n

    def _entry(self, i):
        if 1 <= i <= len(_STATIC):
            return _STATIC[i - 1]
        return self.table[i - len(_STATIC) - 1]

    def _shrink(self):
        while self.size > self.limit and self.table:
            name, value = self.table.pop()
            self.size -= len(name) + len(value) + 32

    def decode(self, block):
        """A header block -> [(name, value)].  Raises ValueError / IndexError when it cannot be followed."""
        out = []
        p = 0
        n = len(block)
        while p < n:
            c = block[p]
            if c & 0x80:
                i, p = self._int(block, p, 7)
                out.append(self._entry(i))
                continue
            if c & 0xE0 == 0x20:
                self.limit, p = self._int(block, p, 5)
                if self.limit > 1 << 24:
                    raise ValueError("table size")
                self._shrink()
                continue
            keep = c & 0x40
            i, p = self._int(block, p, 6 if keep else 4)
            if i:
                name = self._entry(i)[0]
            else:
                name, p = self._text(block, p)
            value, p = self._text(block, p)
            out.append((name, value))
            if keep:
                self.table.insert(0, (name, value))
                self.size += len(name) + len(value) + 32
                self._shrink()
        return out


def _h2_frames(data, p):
    n = len(data)
    while p + 9 <= n:
        ln = _fb(data[p:p + 3], "big")
        if p + 9 + ln > n or ln > 1 << 24:
            return
        yield data[p + 3], data[p + 4], _fb(data[p + 5:p + 9], "big") & 0x7FFFFFFF, data[p + 9:p + 9 + ln]
        p += 9 + ln


def exchange(sid):
    """An HTTP/2 or HTTP/3 exchange with nothing in it yet."""
    return {"stream": sid, "method": "", "scheme": "", "authority": "", "path": "", "status": 0,
            "request_headers": [], "response_headers": [], "request_body": bytearray(), "response_body": bytearray()}


def add_headers(s, who, fields):
    """Put the decoded headers that the client (0) or the server (1) sent into an exchange."""
    if who == 0:
        for name, value in fields:
            if name in (":method", ":scheme", ":authority", ":path"):
                s[name[1:]] = value
        s["request_headers"] += fields
        return
    for name, value in fields:
        if name == ":status" and value.isdigit():
            status = int(value)
            if status >= 200 or not s["status"]:
                s["status"] = status
    if s["status"] >= 200 and s["response_headers"] and not any(k == ":status" for k, _ in fields):
        s["response_headers"] += fields
    else:
        s["response_headers"] = [f for f in s["response_headers"] if s["status"] < 200] + fields


def h2_messages(c2s, s2c, limit=64 << 20):
    """HTTP/2 exchanges in the plaintext of the two directions of a connection.

    -> [{"stream", "method", "scheme", "authority", "path", "status", "request_headers", "response_headers",
         "request_body", "response_body"}], by stream.  Headers are (name, value) pairs as sent; bodies are
    the DATA frames as sent (still compressed if a content-encoding says so).  [] if this is not HTTP/2.
    Never raises on what the streams hold; what could be read before a fault is returned.
    """
    c2s, s2c = bytes(c2s), bytes(s2c)
    if not c2s.startswith(_H2_PREFACE):
        return []
    streams = {}
    total = 0

    def stream(sid):
        s = streams.get(sid)
        if s is None:
            s = streams[sid] = exchange(sid)
        return s

    def headers(sid, who, block, hpack):
        fields = hpack.decode(block)
        add_headers(stream(sid), who, fields)

    for who, data, start in ((0, c2s, len(_H2_PREFACE)), (1, s2c, 0)):
        hpack = _Hpack()
        pending = None
        try:
            for kind, flags, sid, body in _h2_frames(data, start):
                if pending is not None and kind != 9:
                    break
                if kind == 0:
                    if flags & 0x08:
                        if not body or body[0] >= len(body):
                            break
                        body = body[1:len(body) - body[0]]
                    total += len(body)
                    if total > limit:
                        break
                    stream(sid)["response_body" if who else "request_body"] += body
                elif kind in (1, 5):
                    if flags & 0x08:
                        if not body or body[0] >= len(body):
                            break
                        body = body[1:len(body) - body[0]]
                    if kind == 1 and flags & 0x20:
                        body = body[5:]
                    target, side = sid, who
                    if kind == 5:
                        if len(body) < 4:
                            break
                        target, body, side = _fb(body[:4], "big") & 0x7FFFFFFF, body[4:], 0
                    if flags & 0x04:
                        headers(target, side, body, hpack)
                    else:
                        pending = (sid, target, side, bytearray(body))
                elif kind == 9:
                    if pending is None or pending[0] != sid:
                        break
                    pending[3].extend(body)
                    if len(pending[3]) > 1 << 20:
                        break
                    if flags & 0x04:
                        headers(pending[1], pending[2], bytes(pending[3]), hpack)
                        pending = None
        except (ValueError, IndexError):
            pass
    out = []
    for sid in sorted(streams):
        s = streams[sid]
        if sid and (s["request_headers"] or s["response_headers"]):
            s["request_body"], s["response_body"] = bytes(s["request_body"]), bytes(s["response_body"])
            out.append(s)
    return out
