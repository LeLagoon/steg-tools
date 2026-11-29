"""Decide whether a blob of extracted bytes looks like a real hidden payload.

False positives are the enemy here: a brute force over hundreds of bit/channel
combinations will hit short random matches, so magic numbers are long and plain
text must be a long printable prefix.
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass

_MAGICS = [
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"), (b"\xff\xd8\xff", "jpeg", "JPEG image"),
    (b"GIF87a", "gif", "GIF image"), (b"GIF89a", "gif", "GIF image"),
    (b"PK\x03\x04", "zip", "ZIP archive"), (b"%PDF-", "pdf", "PDF document"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"\x1f\x8b\x08", "gzip", "gzip stream"), (b"\xfd7zXZ\x00", "xz", "xz stream"),
    (b"\x7fELF", "elf", "ELF binary"), (b"SQLite format 3\x00", "sqlite", "SQLite database"),
    (b"OggS", "ogg", "Ogg container"), (b"fLaC", "flac", "FLAC audio"),
    (b"steganography", "hugohrban", "hugohrban/steg container"),
    (b"iSteg0", "isteg", "iSteg container"),
]
_PRINTABLE = set(range(32, 127)) | {9, 10, 13}
from .textscore import FLAG_RE, score_text   # noqa: E402  (strict flag matcher + text scorer)


@dataclass
class Hit:
    kind: str          # png, zip, text, zlib ...
    label: str
    confidence: str    # high | medium
    score: int
    text: str = ""     # decoded preview for text payloads


def printable_prefix(data: bytes) -> int:
    n = 0
    for b in data:
        if b not in _PRINTABLE:
            break
        n += 1
    return n


def identify(data: bytes, _depth: int = 0, bits: int | None = None) -> Hit | None:
    if len(data) < 4:
        return None
    for magic, kind, label in _MAGICS:
        if data.startswith(magic):
            return Hit(kind, label, "high", 100)
    if data[:4] == b"RIFF" and data[8:12] in (b"WAVE", b"WEBP"):
        return Hit("riff", "RIFF container (WAV/WebP)", "high", 100)
    if data[:3] == b"BZh" and data[3:4].isdigit() and data[4:10] == b"1AY&SY":
        return Hit("bzip2", "bzip2 stream", "high", 100)
    # zlib stream: header check, then it must actually inflate to something meaningful
    if _depth == 0 and data[0] == 0x78 and data[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            inner = zlib.decompressobj().decompress(data[:1 << 16], 1 << 16)
        except zlib.error:
            inner = b""
        if len(inner) >= 8:
            sub = identify(inner, 1)
            if sub:
                return Hit("zlib", f"zlib stream containing {sub.label}", "high", 95, sub.text)
    run = printable_prefix(data[:4096])
    head = data[:run]
    if run >= 6 and len(set(head)) >= 4:
        text = head[:400].decode("ascii", "replace")
        sc = score_text(text, bits=bits)
        if sc.readable and (run >= 16 or FLAG_RE.search(head)):
            return Hit("text", "ASCII text", "high" if sc.value >= 75 else "medium", sc.value, text)
        terminated = len(data) > run and data[run] == 0          # NUL-terminated short string, e.g. a bare password
        if sc.readable and run < 16 and terminated and sc.value >= 60 and (bits is None or bits <= 2):
            return Hit("text", "ASCII text (short, terminated)", "medium", 55 + run, text)
        if sc.readable and run >= 12 and sc.value >= 55:
            return Hit("text", "ASCII text (short)", "low", 40 + run, text)
    return None


def guess_extension(kind: str, data: bytes = b"") -> str:
    return {"png": "png", "jpeg": "jpg", "gif": "gif", "zip": "zip", "pdf": "pdf", "rar": "rar",
            "7z": "7z", "gzip": "gz", "xz": "xz", "elf": "elf", "sqlite": "sqlite", "ogg": "ogg",
            "flac": "flac", "bzip2": "bz2", "text": "txt", "zlib": "zlib", "riff": "wav"}.get(kind, "bin")
