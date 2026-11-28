"""Magic-byte file type sniffing."""
from __future__ import annotations

import unicodedata

from pathlib import Path

IMAGE_KINDS = {"png", "jpeg", "gif", "bmp", "webp", "tiff"}
AUDIO_KINDS = {"wav", "au", "flac", "mp3", "ogg"}

_MAGICS = [
    (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    (b"II*\x00", "tiff"), (b"MM\x00*", "tiff"), (b"fLaC", "flac"), (b"OggS", "ogg"),
    (b".snd", "au"), (b"PK\x03\x04", "zip"), (b"%PDF-", "pdf"), (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b\x08", "gzip"), (b"\xfd7zXZ\x00", "xz"),
    (b"\x7fELF", "elf"), (b"SQLite format 3\x00", "sqlite"),
]

MIME = {"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "bmp": "image/bmp",
        "webp": "image/webp", "tiff": "image/tiff", "wav": "audio/wav", "flac": "audio/flac",
        "mp3": "audio/mpeg", "ogg": "audio/ogg", "au": "audio/basic", "zip": "application/zip",
        "pdf": "application/pdf", "text": "text/plain"}


def sniff_bytes(head: bytes) -> str:
    for magic, kind in _MAGICS:
        if head.startswith(magic):
            return kind
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "wav"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[:2] == b"BM" and len(head) > 14 and head[6:10] == b"\x00\x00\x00\x00":
        return "bmp"
    if head[:3] == b"ID3" or (len(head) > 1 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0):
        return "mp3"
    if head:
        try:
            s = head.decode("utf-8")
            if sum(ch.isprintable() or ch in "\r\n\t" or unicodedata.category(ch) == "Cf" for ch in s) / len(s) > 0.95:
                return "text"
        except UnicodeDecodeError:
            pass
    return "unknown"


def sniff(path: Path) -> str:
    with open(path, "rb") as f:
        head = f.read(8192)
    # A UTF-8 sequence cut at the 8 KiB boundary must not make a text file look binary.
    for cut in range(0, 4):
        kind = sniff_bytes(head[: len(head) - cut] if cut else head)
        if kind != "unknown" or not head:
            return kind
    return "unknown"


def groups_for(kind: str) -> set[str]:
    g = {kind, "any"}
    if kind in IMAGE_KINDS:
        g.add("image")
    if kind in AUDIO_KINDS:
        g.add("audio")
    return g
