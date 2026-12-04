"""OpenStego "RandomLSB" extraction in pure Python (a port of the 0.8.x Java reader), so it works where Java
cannot run (the in-browser build) and can be cross-checked against the real jar.

Format, as implemented by OpenStego:
  * bit positions come from java.util.Random seeded with MD5(password)[:15 hex digits] (a constant if no password);
    every bit is (x, y, channel, bit) with the stream reading 8 such bits per byte, MSB first, never reusing a position
  * header: "OPENSTEGO", version 2, data length (LE32), channel bits, filename length, compress flag, encrypt flag,
    8-byte crypto algorithm name, filename
  * payload: [AES-encrypted (PBKDF2-HMAC-SHA256 + AES-CBC, parameters stored in front)] [gzip-compressed] file bytes
"""
from __future__ import annotations

import gzip
import hashlib
import io

from PIL import Image

STAMP = b"OPENSTEGO"
_MASK48 = (1 << 48) - 1


class OpenStegoError(Exception):
    pass


class JavaRandom:
    """java.util.Random (48-bit LCG)."""

    def __init__(self, seed: int):
        self.s = (seed ^ 0x5DEECE66D) & _MASK48

    def _next(self, bits: int) -> int:
        self.s = (self.s * 0x5DEECE66D + 0xB) & _MASK48
        return self.s >> (48 - bits)

    def next_int(self, bound: int) -> int:
        r = self._next(31)
        m = bound - 1
        if bound & m == 0:
            return (bound * r) >> 31
        u = r
        while True:
            r = u % bound
            if u - r + m < (1 << 31):          # Java detects int overflow here
                return r
            u = self._next(31)


def password_hash(password: str) -> int:
    if not password:
        return 98234782
    return int(hashlib.md5(password.encode("utf-8")).hexdigest()[:15], 16)


class _BitReader:
    def __init__(self, img: Image.Image, password: str):
        self.px = img.convert("RGB").load()
        self.w, self.h = img.size
        self.rand = JavaRandom(password_hash(password))
        self.bits_per_channel = 1
        self.used: set = set()

    def read_byte(self) -> int:
        v = 0
        for _ in range(8):
            while True:
                x = self.rand.next_int(self.w)
                y = self.rand.next_int(self.h)
                ch = self.rand.next_int(3)
                bit = self.rand.next_int(self.bits_per_channel)
                key = (x, y, ch, bit)
                if key not in self.used:
                    break
            self.used.add(key)
            r, g, b = self.px[x, y]
            argb = (r << 16) | (g << 8) | b            # channel 0 = blue, 1 = green, 2 = red
            v = (v << 1) | ((argb >> (ch * 8 + bit)) & 1)
        return v

    def read(self, n: int) -> bytes:
        return bytes(self.read_byte() for _ in range(n))


def _der(data: bytes, i: int = 0):
    """Tiny DER walker: yields (tag, value-bytes) of the items inside a sequence."""
    while i < len(data):
        tag = data[i]
        ln = data[i + 1]
        i += 2
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(data[i:i + k], "big")
            i += k
        yield tag, data[i:i + ln]
        i += ln


def _flatten(buf: bytes):
    for tag, val in _der(buf):
        if tag == 0x30:
            yield from _flatten(val)
        else:
            yield tag, val


_AES_CBC_OID = bytes.fromhex("608648016503040102")[:8]          # 2.16.840.1.101.3.4.1.x ; x = 2 (128) or 42 (256)


def pbkdf2_sha256(password: str, salt: bytes, iterations: int, length: int) -> bytes:
    """Via `cryptography`: the Pyodide build of hashlib has no pbkdf2_hmac."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    return PBKDF2HMAC(hashes.SHA256(), length, salt, iterations).derive(password.encode("utf-8"))


def _decrypt(blob: bytes, password: str) -> bytes:
    """blob = [len(params)] [DER PBES2 params: salt, iterations, AES oid, iv] [AES-CBC ciphertext]."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    plen = blob[0]
    params, body = blob[1:1 + plen], blob[1 + plen:]
    octets = [v for t, v in _flatten(params) if t == 0x04]
    ints = [int.from_bytes(v, "big") for t, v in _flatten(params) if t == 0x02]
    oids = [v for t, v in _flatten(params) if t == 0x06 and v.startswith(_AES_CBC_OID)]
    if len(octets) < 2 or not ints or not oids:
        raise OpenStegoError("unrecognised encryption parameters")
    salt, iv, iters = octets[0], octets[-1], ints[0]
    keylen = 32 if oids[0][-1] == 0x2A else 16
    key = pbkdf2_sha256(password, salt, iters, keylen)
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = dec.update(body) + dec.finalize()
    pad = plain[-1]
    if not 1 <= pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
        raise OpenStegoError("wrong password (padding check failed)")
    return plain[:-pad]


def extract(image_bytes: bytes, password: str = "") -> tuple[str, bytes]:
    """Return (embedded file name, file bytes) or raise OpenStegoError."""
    img = Image.open(io.BytesIO(image_bytes))
    img.load()
    rd = _BitReader(img, password)
    if rd.read(len(STAMP)) != STAMP:
        raise OpenStegoError("no OpenStego header at the positions given by this password")
    if rd.read(1) != b"\x02":
        raise OpenStegoError("unsupported OpenStego header version")
    hdr = rd.read(8)
    length = int.from_bytes(hdr[:4], "little")
    bits, name_len, compressed, encrypted = hdr[4], hdr[5], hdr[6] == 1, hdr[7] == 1
    algo = rd.read(8).rstrip(b"\x00").decode("latin-1").strip()
    if not 1 <= bits <= 8 or length > 64 * 1024 * 1024 or length > img.size[0] * img.size[1] * 3 * bits // 8:
        raise OpenStegoError("implausible OpenStego header")
    name = rd.read(name_len).decode("utf-8", "replace") if name_len else ""
    rd.bits_per_channel = bits
    data = rd.read(length)
    if encrypted:
        if not password:
            raise OpenStegoError("payload is encrypted: a password is needed")
        data = _decrypt(data, password)
    if compressed:
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError) as e:
            raise OpenStegoError(f"could not decompress payload ({e})") from e
    return name, data
