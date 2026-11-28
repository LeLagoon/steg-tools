"""PNG structure analysis: CRCs, chunks, hidden rows, header repair, filter bytes, palette."""
from __future__ import annotations

import io
import struct
import zlib

import numpy as np
from PIL import Image

from .. import config
from ..detect import FLAG_RE, identify
from ..model import FOUND, OK, Ctx, Result
from .base import Analyzer, register

STANDARD = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT",
            b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"acTL",
            b"fcTL", b"fdAT", b"oFFs", b"sCAL", b"pCAL", b"sTER", b"gIFg", b"gIFx", b"cICP", b"mDCv", b"cLLi"}
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def parse_chunks(data: bytes):
    chunks, p = [], 8
    while p + 8 <= len(data):
        length = int.from_bytes(data[p:p + 4], "big")
        ctype = data[p + 4:p + 8]
        body = data[p + 8:p + 8 + length]
        crc_stored = data[p + 8 + length:p + 12 + length]
        truncated = p + 12 + length > len(data)
        crc_ok = (not truncated) and (zlib.crc32(ctype + body) & 0xFFFFFFFF) == int.from_bytes(crc_stored, "big")
        chunks.append({"off": p, "type": ctype, "body": body, "crc_ok": crc_ok, "truncated": truncated, "length": length})
        p += 12 + length
        if ctype == b"IEND" or truncated:
            break
    return chunks, p


def inflate_idat(parts: list[bytes]):
    d = zlib.decompressobj()
    out, error = [], ""
    total = 0
    for part in parts:
        for i in range(0, len(part), 65536):
            try:
                piece = d.decompress(part[i:i + 65536], max(0, config.MAX_EXTRACTED_BYTES - total))
            except zlib.error as e:
                error = str(e)
                return b"".join(out), d.unused_data, error
            out.append(piece)
            total += len(piece)
            if total >= config.MAX_EXTRACTED_BYTES:
                return b"".join(out), b"", "decompressed size cap reached"
    return b"".join(out), d.unused_data, error


def rebuild(data: bytes, ihdr_off: int, ihdr_body: bytes, w: int, h: int) -> bytes:
    body = struct.pack(">II", w, h) + ihdr_body[8:]
    crc = zlib.crc32(b"IHDR" + body) & 0xFFFFFFFF
    return data[:ihdr_off + 8] + body + struct.pack(">I", crc) + data[ihdr_off + 8 + len(ihdr_body) + 4:]


@register
class PngStructure(Analyzer):
    id, title, category = "png_structure", "PNG structure (chunks, CRC, hidden rows)", "Structure"
    accepts = {"png"}

    def run(self, ctx: Ctx, res: Result) -> None:
        data = ctx.input_path.read_bytes()
        chunks, end_off = parse_chunks(data)
        if not chunks or chunks[0]["type"] != b"IHDR" or len(chunks[0]["body"]) < 13:
            res.finding("high", "First chunk is not a valid IHDR.")
            res.status = FOUND
            return
        ihdr = chunks[0]
        w, h, depth, ctype, _comp, _filt, interlace = struct.unpack(">IIBBBBB", ihdr["body"][:13])
        lines = [f"IHDR: {w}x{h}, bit depth {depth}, colour type {ctype}, interlace {interlace}", ""]
        idat_parts, idat_sizes = [], []
        for c in chunks:
            t = c["type"].decode("latin-1")
            flag = "" if c["crc_ok"] else ("  [TRUNCATED]" if c["truncated"] else "  [BAD CRC]")
            lines.append(f"{c['off']:>8}  {t:<5} {c['length']:>9} bytes{flag}")
            if c["type"] == b"IDAT":
                idat_parts.append(c["body"])
                idat_sizes.append(c["length"])
            if not c["crc_ok"] and c["type"] != b"IHDR":
                res.finding("medium", f"CRC mismatch in {t} chunk at offset {c['off']}.")
            if c["type"] not in STANDARD and c["length"] > 0:
                res.finding("high", f"Non-standard chunk '{t}' ({c['length']} bytes) at offset {c['off']}.")
                res.save_bytes(ctx, f"chunk_{c['off']}_{t}.bin", c["body"], f"private chunk {t}")
            self._text_chunk(ctx, res, c)
        res.write("\n".join(lines))
        if chunks[-1]["type"] != b"IEND":
            res.finding("medium", "File has no IEND chunk (truncated, or data was spliced).")
        if len(idat_sizes) > 1 and any(s < max(idat_sizes[:-1]) for s in idat_sizes[:-2]):
            res.finding("low", f"IDAT chunk sizes are irregular ({idat_sizes[:12]}…): file may have been re-assembled by hand.")
        if end_off < len(data):
            res.finding("high", f"{len(data) - end_off} bytes after IEND (see 'Data appended' analyzer).")

        raw, unused, zerr = inflate_idat(idat_parts)
        if zerr:
            res.finding("medium", f"IDAT zlib stream error: {zerr}")
        if unused:
            res.finding("high", f"{len(unused)} bytes follow the zlib stream inside IDAT.")
            res.save_bytes(ctx, "idat_unused.bin", unused, "data after the zlib stream in IDAT")
        if interlace == 0 and ctype in CHANNELS and depth in (1, 2, 4, 8, 16) and raw:
            self._dimensions(ctx, res, data, ihdr, w, h, depth, ctype, raw)
        elif interlace:
            res.write("Interlaced image: dimension/filter-byte checks skipped.")
        self._palette(ctx, res)
        res.summary = f"{len(chunks)} chunks" + (f", {len(res.findings)} finding(s)" if res.findings else "")
        res.status = FOUND if res.findings else OK

    @staticmethod
    def _text_chunk(ctx, res, c) -> None:
        t, body = c["type"], c["body"]
        try:
            if t == b"tEXt":
                key, _, val = body.partition(b"\x00")
            elif t == b"zTXt":
                key, _, rest = body.partition(b"\x00")
                val = zlib.decompress(rest[1:])
            elif t == b"iTXt":
                key, _, rest = body.partition(b"\x00")
                comp_flag = rest[0]
                rest = rest[2:]
                _lang, _, rest = rest.partition(b"\x00")
                _tkey, _, val = rest.partition(b"\x00")
                if comp_flag:
                    val = zlib.decompress(val)
            else:
                return
        except Exception:  # noqa: BLE001
            res.finding("low", f"Could not decode {t.decode()} chunk at offset {c['off']}.")
            return
        k = key.decode("latin-1")
        text = val.decode("utf-8", "replace")
        res.write(f"{t.decode()} [{k}]: {text[:1000]}")
        hit = identify(val)
        if FLAG_RE.search(val) or (hit and hit.kind != "text") or len(val) > 200 or k not in (
                "Software", "Comment", "Title", "Author", "Description", "Copyright", "Creation Time", "Source", "Warning", "Disclaimer"):
            res.finding("high" if (FLAG_RE.search(val) or (hit and hit.kind != "text")) else "medium",
                        f"{t.decode()} chunk '{k}' ({len(val)} bytes): {text[:120]!r}")
            if hit and hit.kind != "text":
                res.save_bytes(ctx, f"text_chunk_{k}.bin", val, f"payload in {t.decode()} '{k}'")

    @staticmethod
    def _dimensions(ctx, res, data, ihdr, w, h, depth, ctype, raw) -> None:
        ch = CHANNELS[ctype]

        def row_len(width: int) -> int:
            return 1 + (width * depth * ch + 7) // 8

        row = row_len(w)
        arr = np.frombuffer(raw, dtype=np.uint8)
        # Hidden rows below the declared height (decoders stop after `h` rows).
        if ihdr["crc_ok"]:
            true_h = len(raw) // row if len(raw) % row == 0 else None
            if true_h and true_h != h:
                kind = "more" if true_h > h else "fewer"
                res.finding("high", f"IDAT holds {true_h} rows but IHDR declares height {h} ({kind} rows than declared).")
                PngStructure._save_repaired(ctx, res, data, ihdr, w, true_h, "height restored from IDAT size")
            elif not true_h:
                res.finding("low", f"Decompressed IDAT size ({len(raw)}) is not a whole number of {row}-byte rows.")
            filt_rows = arr[0:row * (true_h or h):row]
        else:
            # IHDR CRC is broken: the stored CRC pins down (w, h) together with the IDAT size.
            stored = int.from_bytes(data[ihdr["off"] + 8 + 13:ihdr["off"] + 8 + 17], "big")
            tail = ihdr["body"][8:13]
            cands = []
            for cw in range(1, 65536):
                rl = row_len(cw)
                if len(raw) % rl:
                    continue
                ch_h = len(raw) // rl
                if ch_h < 1:
                    continue
                if zlib.crc32(b"IHDR" + struct.pack(">II", cw, ch_h) + tail) & 0xFFFFFFFF == stored:
                    cands.append((cw, ch_h))
            res.finding("high", f"IHDR CRC is invalid (header edited). Candidate sizes matching CRC and IDAT: {cands[:5] or 'none'}.")
            for cw, chh in cands[:3]:
                PngStructure._save_repaired(ctx, res, data, ihdr, cw, chh, f"IHDR repaired to {cw}x{chh}")
            filt_rows = arr[0:row * h:row]
        bad = np.nonzero(filt_rows > 4)[0]
        if len(bad):
            vals = filt_rows[bad][:64].tolist()
            res.finding("high", f"{len(bad)} scanline(s) have an invalid filter byte (>4): possible covert channel; first values {vals}.")
            res.save_bytes(ctx, "filter_bytes.bin", bytes(filt_rows[bad].tolist()), "invalid scanline filter bytes")

    @staticmethod
    def _save_repaired(ctx, res, data, ihdr, w, h, note) -> None:
        fixed = rebuild(data, ihdr["off"], ihdr["body"], w, h)
        try:
            with Image.open(io.BytesIO(fixed)) as im:
                im.load()
        except Exception as e:  # noqa: BLE001
            note += f" (Pillow could not fully decode it: {type(e).__name__})"
        entry = res.save_bytes(ctx, f"repaired_{w}x{h}.png", fixed, note)
        if entry:
            res.images.append({"label": f"Repaired PNG {w}x{h}: {note}", "path": entry["path"]})

    @staticmethod
    def _palette(ctx, res) -> None:
        try:
            Image.MAX_IMAGE_PIXELS = config.MAX_PIXELS
            with Image.open(ctx.input_path) as im:
                if im.mode != "P":
                    return
                pal = im.getpalette() or []
                used = set(np.unique(np.array(im)).tolist())
                entries = len(pal) // 3
                unused = [i for i in range(entries) if i not in used]
                if unused:
                    blob = bytes(b for i in unused for b in pal[3 * i:3 * i + 3])
                    hit = identify(blob)
                    res.write(f"Palette has {entries} entries, {len(unused)} unused.")
                    if hit:
                        res.finding("high", f"Unused palette entries contain {hit.label}.")
                        res.save_bytes(ctx, "unused_palette.bin", blob, "unused palette entries")
                    elif len(unused) > 0 and entries - len(unused) > 0 and len(set(blob)) > 8:
                        res.finding("low", f"{len(unused)} unused palette entries with varied data (possible hiding spot).")
        except Exception:  # noqa: BLE001
            pass
