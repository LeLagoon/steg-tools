"""Trailing data, embedded-file carving and container-level checks (binwalk-lite)."""
from __future__ import annotations

import re
import struct
import zlib

from ..detect import identify
from ..model import FOUND, OK, Ctx, Result
from .base import Analyzer, register

UMAHMOOD_MAGIC = bytes([0x0C, 0x00, 0x0F, 0x0F, 0x0E, 0x0E])   # umahmood/steg marker before a ZIP


def png_end(data: bytes, start: int = 0) -> int | None:
    """Offset just past IEND for a PNG starting at `start`, walking chunk structure."""
    p = start + 8
    while p + 12 <= len(data):
        length, ctype = struct.unpack(">I4s", data[p:p + 8])
        if length > len(data):
            return None
        p += 12 + length
        if ctype == b"IEND":
            return p if p <= len(data) else None
    return None


def jpeg_end(data: bytes, start: int = 0) -> int | None:
    """Offset just past EOI of the top-level JPEG at `start` (marker walk, skips thumbnails)."""
    p = start + 2
    n = len(data)
    while p + 4 <= n:
        if data[p] != 0xFF:
            return None
        m = data[p + 1]
        if m == 0xFF:
            p += 1
            continue
        if m == 0xD9:
            return p + 2
        if 0xD0 <= m <= 0xD8 or m == 0x01:
            p += 2
            continue
        seglen = struct.unpack(">H", data[p + 2:p + 4])[0]
        p += 2 + seglen
        if m == 0xDA:   # entropy-coded data: skip to next real marker
            while p + 1 < n:
                if data[p] == 0xFF and data[p + 1] not in (0x00, 0xFF) and not (0xD0 <= data[p + 1] <= 0xD7):
                    break
                p += 1
    return None


def gif_end(data: bytes) -> int | None:
    if len(data) < 13:
        return None
    p = 13
    flags = data[10]
    if flags & 0x80:
        p += 3 * (2 << (flags & 7))
    while p < len(data):
        b = data[p]
        if b == 0x3B:
            return p + 1
        if b == 0x21:
            p += 2
        elif b == 0x2C:
            if p + 10 > len(data):
                return None
            lf = data[p + 9]
            p += 10 + (3 * (2 << (lf & 7)) if lf & 0x80 else 0) + 1
        else:
            return None
        while p < len(data) and data[p] != 0:
            p += data[p] + 1
        p += 1
    return None


def container_end(kind: str, data: bytes) -> int | None:
    if kind == "png":
        return png_end(data)
    if kind == "jpeg":
        return jpeg_end(data)
    if kind == "gif":
        return gif_end(data)
    if kind == "bmp" and len(data) > 6:
        return struct.unpack("<I", data[2:6])[0]
    if kind in ("wav", "riff") and len(data) > 8:
        return 8 + struct.unpack("<I", data[4:8])[0]
    if kind == "zip":
        i = data.rfind(b"PK\x05\x06")
        if i >= 0 and i + 22 <= len(data):
            return i + 22 + struct.unpack("<H", data[i + 20:i + 22])[0]
    return None


@register
class TrailingData(Analyzer):
    id, title, category = "trailing_data", "Data appended after the file ends", "Structure"

    def run(self, ctx: Ctx, res: Result) -> None:
        data = ctx.input_path.read_bytes()
        end = container_end(ctx.kind, data)
        if end is None:
            res.summary = "end of container could not be determined" if ctx.kind != "unknown" else "unknown format"
            res.status = OK
            res.write(f"No structural end marker is known/parseable for type '{ctx.kind}'.")
            return
        if ctx.kind == "wav" and end > len(data):
            res.finding("medium", f"RIFF header claims {end} bytes but the file is {len(data)} bytes (truncated or edited header).")
        tail = data[end:] if end < len(data) else b""
        if ctx.kind == "wav":
            tail = tail.rstrip(b"\x00") if len(tail) <= 1 else tail
        hit_umahmood = data.find(UMAHMOOD_MAGIC + b"PK\x03\x04")
        if not tail:
            res.write(f"File ends exactly where the {ctx.kind} structure ends (offset {end}).")
            res.summary = "no trailing data"
            res.status = OK
            if hit_umahmood >= 0:
                self._umahmood(ctx, res, data, hit_umahmood)
            return
        res.write(f"{ctx.kind} structure ends at offset {end}; {len(tail)} extra bytes follow.")
        hit = identify(tail)
        label = f" Looks like: {hit.label}." if hit else ""
        res.finding("high" if hit else "medium", f"{len(tail)} bytes appended after the end of the {ctx.kind} data (offset {end}).{label}")
        entry = res.save_bytes(ctx, "trailing_data.bin", tail, f"bytes after offset {end}")
        if tail.startswith(UMAHMOOD_MAGIC) or hit_umahmood >= 0:
            self._umahmood(ctx, res, data, hit_umahmood if hit_umahmood >= 0 else end)
        res.summary = f"{len(tail)} trailing bytes"
        res.status = FOUND

    @staticmethod
    def _umahmood(ctx: Ctx, res: Result, data: bytes, idx: int) -> None:
        zdata = data[idx + len(UMAHMOOD_MAGIC):]
        res.finding("high", "umahmood/steg marker (0C 00 0F 0F 0E 0E) followed by a ZIP archive.")
        res.save_bytes(ctx, "umahmood_hidden.zip", zdata, "ZIP hidden by umahmood/steg (marker + zip)")


# (regex, label, ext) – scanned past offset 0 only
_SIGS = [(re.compile(rb"\x89PNG\r\n\x1a\n"), "PNG image", "png"),
         (re.compile(rb"\xff\xd8\xff[\xe0\xe1\xdb\xee\xc0\xc4]"), "JPEG image", "jpg"),
         (re.compile(rb"GIF8[79]a"), "GIF image", "gif"),
         (re.compile(rb"PK\x03\x04"), "ZIP archive", "zip"),
         (re.compile(rb"%PDF-1\.\d"), "PDF document", "pdf"),
         (re.compile(rb"Rar!\x1a\x07"), "RAR archive", "rar"),
         (re.compile(rb"7z\xbc\xaf\x27\x1c"), "7-Zip archive", "7z"),
         (re.compile(rb"\x1f\x8b\x08\x00"), "gzip stream", "gz"),
         (re.compile(rb"\x7fELF[\x01\x02][\x01\x02]\x01"), "ELF binary", "elf"),
         (re.compile(rb"SQLite format 3\x00"), "SQLite database", "sqlite"),
         (re.compile(rb"OggS\x00\x02"), "Ogg stream", "ogg"),
         (re.compile(rb"RIFF....WAVEfmt ", re.S), "WAV audio", "wav")]


@register
class EmbeddedFiles(Analyzer):
    id, title, category = "embedded_files", "Embedded file signatures", "Structure"

    def run(self, ctx: Ctx, res: Result) -> None:
        data = ctx.input_path.read_bytes()
        hits: list[tuple[int, str, str]] = []
        for rx, label, ext in _SIGS:
            for m in rx.finditer(data):
                if m.start() == 0:
                    continue
                hits.append((m.start(), label, ext))
        hits.sort()
        # Drop signatures that sit inside an already-carved span (e.g. PNG inside a ZIP).
        carved_until, kept = 0, []
        for off, label, ext in hits[:200]:
            if off < carved_until:
                continue
            end = None
            blob = data[off:]
            if ext == "png":
                e = png_end(blob)
                end = e
            elif ext == "jpg":
                end = jpeg_end(blob)
            elif ext == "gif":
                end = gif_end(blob)
            elif ext == "zip":
                i = blob.find(b"PK\x05\x06")
                end = i + 22 + (struct.unpack("<H", blob[i + 20:i + 22])[0] if i >= 0 and i + 22 <= len(blob) else 0) if i >= 0 else None
            if end is None:
                nxt = [h[0] for h in hits if h[0] > off]
                end = (nxt[0] - off) if nxt else len(blob)
            kept.append((off, label, ext, end))
            carved_until = off + end
        if not kept:
            res.write("No embedded file signatures found past offset 0.")
            res.summary = "none"
            res.status = OK
            return
        for off, label, ext, end in kept[:40]:
            res.write(f"offset {off:#x} ({off}): {label}, {end} bytes")
            # ZIP/PNG/etc. near the start are usually structure of the format itself (e.g. JPEG thumbnails)
            conf = "high" if ext in ("zip", "rar", "7z", "pdf", "elf", "sqlite", "gz") else "medium"
            res.finding(conf, f"{label} at offset {off} ({end} bytes)")
            res.save_bytes(ctx, f"carved_{off:08x}.{ext}", data[off:off + end], f"carved at offset {off}")
        res.summary = f"{len(kept)} embedded signature(s)"
        res.status = FOUND
