"""Text steganography: zero-width characters, Unicode tags, variation selectors, SNOW whitespace."""
from __future__ import annotations

import re
import unicodedata

from ..detect import identify
from ..model import FOUND, OK, Ctx, Result
from ..util import printable_ratio
from .base import Analyzer, register

ZERO_WIDTH = {"​": "ZWSP", "‌": "ZWNJ", "‍": "ZWJ", "⁠": "WJ", "﻿": "BOM/ZWNBSP", "᠎": "MVS"}
INVISIBLE_MATH = {"⁡", "⁢", "⁣", "⁤"}
BIDI = set("‪‫‬‭‮⁦⁧⁨⁩")


def _bits_to_bytes(bits: str, width: int = 8) -> bytes:
    bits = bits[: len(bits) // width * width]
    return bytes(int(bits[i:i + width], 2) for i in range(0, len(bits), width))


def _good(data: bytes) -> bool:
    return len(data) >= 4 and (printable_ratio(data) >= 0.85 or identify(data) is not None)


@register
class UnicodeText(Analyzer):
    id, title, category = "unicode_text", "Invisible Unicode / whitespace text steganography", "Text"
    accepts = {"text"}

    def run(self, ctx: Ctx, res: Result) -> None:
        text = ctx.input_path.read_bytes()[:8 * 1024 * 1024].decode("utf-8", "replace")
        counts: dict[str, int] = {}

        def bump(k: str) -> None:
            counts[k] = counts.get(k, 0) + 1

        for ch in text:
            cp = ord(ch)
            if ch in ZERO_WIDTH:
                bump(f"zero-width {ZERO_WIDTH[ch]}")
            elif 0xE0000 <= cp <= 0xE007F:
                bump("tag characters (U+E00xx)")
            elif 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
                bump("variation selectors")
            elif ch in INVISIBLE_MATH:
                bump("invisible math operators")
            elif ch in BIDI:
                bump("bidirectional controls")
            elif unicodedata.category(ch) == "Cf":
                bump(f"other format char U+{cp:04X}")
        res.write("Hidden-character inventory: " + (", ".join(f"{k}={v}" for k, v in counts.items()) or "none"))
        decoded: list[tuple[str, bytes]] = []

        tags = "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0000 <= ord(c) <= 0xE007F)
        if tags.strip("\x00"):
            decoded.append(("Unicode tag characters -> ASCII", tags.encode("latin-1", "replace")))
        vs = bytes((ord(c) - 0xFE00) if ord(c) <= 0xFE0F else (ord(c) - 0xE0100 + 16)
                   for c in text if 0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF)
        if vs:
            decoded.append(("Variation selectors -> bytes", vs))

        zw = [c for c in text if c in ZERO_WIDTH and c != "﻿"]
        distinct = sorted(set(zw))
        if len(zw) >= 8 and 2 <= len(distinct) <= 4:
            options = []
            if len(distinct) == 2:
                options.append((distinct, None))
            else:
                for sep in distinct:        # one character acts as separator/padding
                    options.append(([d for d in distinct if d != sep], sep))
            for pair, sep in options:
                for one, zero in ((pair[0], pair[1]), (pair[1], pair[0])):
                    seq = "".join("1" if c == one else "0" for c in zw if c in pair)
                    for width in (8, 7):
                        data = _bits_to_bytes(seq, width)
                        if _good(data):
                            decoded.append((f"zero-width binary ({ZERO_WIDTH[one]}=1, {ZERO_WIDTH[zero]}=0, {width}-bit)", data))
                            break
        math = [c for c in text if c in INVISIBLE_MATH]
        if len(math) >= 8 and len(set(math)) == 2:
            a, b = sorted(set(math))
            for one, zero in ((a, b), (b, a)):
                data = _bits_to_bytes("".join("1" if c == one else "0" for c in math))
                if _good(data):
                    decoded.append((f"invisible-math bits ({one!r}=1)", data))
        trail = [m.group() for m in re.finditer(r"[ \t]+(?=\r?\n|\Z)", text)]
        joined = "".join(trail)
        if len(joined) >= 8 and set(joined) <= {" ", "\t"}:
            for one, zero in (("\t", " "), (" ", "\t")):
                data = _bits_to_bytes("".join("1" if c == one else "0" for c in joined))
                if _good(data):
                    decoded.append((f"trailing whitespace ({one!r}=1)", data))
        for label, data in decoded:
            hit = identify(data)
            preview = data[:200].decode("utf-8", "replace") if printable_ratio(data) > 0.85 else (hit.label if hit else "binary")
            res.finding("high", f"{label}: {preview!r}")
            res.save_bytes(ctx, "decoded_" + re.sub(r"\W+", "_", label.lower())[:40] + ".bin", data, label)
        if counts.get("bidirectional controls"):
            res.finding("medium", "Bidirectional control characters present (display order differs from logical order).")
        if sum(v for k, v in counts.items() if k.startswith("zero-width")) and not decoded:
            res.finding("medium", "Zero-width characters present but no standard decoding produced readable text.")
        res.summary = f"{len(decoded)} decoding(s)" if decoded else ("hidden characters present" if counts else "nothing found")
        res.status = FOUND if res.findings else OK
