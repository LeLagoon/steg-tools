"""OpenStego "RandomLSB" embedding in pure Python: the inverse of openstego_py, readable by the real 0.8.x jar."""
from __future__ import annotations

import gzip
import io
import os

from PIL import Image

from .openstego_py import STAMP, JavaRandom, OpenStegoError, password_hash, pbkdf2_sha256

# DER "algorithm parameters" exactly as Java writes them for PBEWithHmacSHA256AndAES_128 (7 iterations, as OpenStego uses)
_DER_HEAD = bytes.fromhex("304c302b06092a864886f70d01050c301e0408")
_DER_MID = bytes.fromhex("020107020110300c06082a864886f70d02090500301d06096086480165030401020410")
_ITERATIONS = 7


def _encrypt(data: bytes, password: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    salt, iv = os.urandom(8), os.urandom(16)
    key = pbkdf2_sha256(password, salt, _ITERATIONS, 16)
    pad = 16 - len(data) % 16
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    params = _DER_HEAD + salt + _DER_MID + iv
    return bytes([len(params)]) + params + enc.update(data + bytes([pad]) * pad) + enc.finalize()


def embed(cover: bytes, payload: bytes, name: str, password: str = "") -> bytes:
    """Return a PNG carrying `payload` (gzip-compressed; AES-128 encrypted as well when a password is given)."""
    img = Image.open(io.BytesIO(cover)).convert("RGB")
    px = img.load()
    w, h = img.size
    data = gzip.compress(payload)
    if password:
        data = _encrypt(data, password)
    fname = name.encode("utf-8")[:255]
    head_len = len(STAMP) + 17 + len(fname)
    room = w * h * 3 - head_len * 8
    # stay at 1 bit per channel unless the payload needs more; leave slack so random placement stays fast
    bits = next((b for b in (1, 2, 3) if len(data) * 8 <= room * b * 0.9), None)
    if bits is None:
        raise OpenStegoError("the secret is too large for this cover image")
    header = (STAMP + b"\x02" + len(data).to_bytes(4, "little") + bytes([bits, len(fname), 1, 1 if password else 0])
              + b"AES128\x00\x00" + fname)
    rand = JavaRandom(password_hash(password))
    used: set = set()

    def write(chunk: bytes, per_channel: int) -> None:
        for byte in chunk:
            for i in range(7, -1, -1):
                while True:
                    x, y = rand.next_int(w), rand.next_int(h)
                    ch = rand.next_int(3)
                    bit = rand.next_int(per_channel)
                    if (x, y, ch, bit) not in used:
                        break
                used.add((x, y, ch, bit))
                rgb = list(px[x, y])
                c = 2 - ch                                   # channel 0 = blue
                rgb[c] = (rgb[c] & ~(1 << bit)) | (((byte >> i) & 1) << bit)
                px[x, y] = tuple(rgb)

    write(header, 1)
    write(data, bits)
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()
