"""JPEG DCT-domain analysis: coefficient statistics and JSteg-family payload decoders."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict

import numpy as np
from scipy.stats import chi2

from .. import config, jpegcoef
from ..detect import guess_extension, identify
from ..model import FOUND, OK, Ctx, Result
from ..util import safe_name
from .base import Analyzer, register

_cache: "OrderedDict[str, dict]" = OrderedDict()
_cache_lock = threading.Lock()


def get_decoded(ctx: Ctx):
    key = str(ctx.input_path)
    with _cache_lock:
        ent = _cache.setdefault(key, {"lock": threading.Lock(), "val": None, "err": None})
        while len(_cache) > 4:
            _cache.popitem(last=False)
    with ent["lock"]:
        if ent["val"] is None and ent["err"] is None:
            try:
                ent["val"] = jpegcoef.decode(ctx.input_path.read_bytes(),
                                             deadline=time.monotonic() + config.ANALYZER_TIMEOUT - 30)
            except Exception as e:  # noqa: BLE001
                ent["err"] = e
    if ent["err"] is not None:
        raise ent["err"]
    return ent["val"]


@register
class JpegDct(Analyzer):
    id, title, category = "jpeg_dct", "JPEG DCT coefficients (JSteg-style statistics)", "JPEG"
    accepts = {"jpeg"}

    def run(self, ctx: Ctx, res: Result) -> None:
        try:
            d = get_decoded(ctx)
        except jpegcoef.JpegUnsupported as e:
            res.write(f"Coefficient analysis unavailable: {e}")
            res.summary = "not supported for this JPEG"
            res.status = OK
            return
        blocks = d.mcu_ordered()
        ac = blocks[:, 1:].astype(np.int32).reshape(-1)
        nz = ac[ac != 0]
        usable_jsteg = int((np.abs(ac) > 1).sum())
        lines = [f"{d.width}x{d.height}, {len(d.comps)} component(s), sampling " +
                 ", ".join(f"{c.h}x{c.v}" for c in d.comps),
                 f"{len(blocks)} blocks, {len(ac)} AC coefficients: {len(nz)} non-zero, {usable_jsteg} with |v|>1 (JSteg-usable)",
                 f"JSteg capacity ≈ {usable_jsteg // 8} bytes"]
        mag = np.abs(ac[np.abs(ac) >= 2])
        p = None
        if len(mag) > 2000:
            hist = np.bincount(mag, minlength=int(mag.max()) + 2).astype(np.float64)
            ks = np.arange(2, len(hist) - 1, 2)
            even, odd = hist[ks], hist[ks + 1]
            exp = (even + odd) / 2
            keep = exp >= 5
            if keep.sum() >= 4:
                stat = (((even - exp) ** 2)[keep] / exp[keep]).sum()
                p = float(chi2.sf(stat, keep.sum() - 1))
                lines.append(f"Chi-square pairs-of-values (|v|>=2): p(embedded) = {p:.4f}")
        res.write("\n".join(lines))
        if p is not None and p > 0.9:
            res.finding("medium", f"Coefficient histogram pairs are equalised (p={p:.3f}): typical of JSteg-style LSB embedding in the DCT domain.")
        res.summary = f"{usable_jsteg} usable coefficients" + (f", p={p:.3f}" if p is not None else "")
        res.status = FOUND if res.findings else OK


def _streams(blocks: np.ndarray):
    """Yield (label, bit_array) for the coefficient-selection rules used by known DCT-LSB tools."""
    ac = blocks[:, 1:].astype(np.int32).reshape(-1)
    full = blocks.astype(np.int32).reshape(-1)
    yield "AC |v|>1, magnitude LSB (hugohrban/steg)", (np.abs(ac[np.abs(ac) > 1]) & 1).astype(np.uint8)
    sel = ac[(ac != 0) & (ac != 1)]
    yield "AC v∉{0,1}, two's-complement LSB (classic JSteg)", (sel & 1).astype(np.uint8)
    sel = full[(full != 0) & (full != 1)]
    yield "all coefficients v∉{0,1}, two's-complement LSB", (sel & 1).astype(np.uint8)


def _parse_hugohrban(stream: bytes):
    if stream[:13] != b"steganography" or len(stream) < 19:
        return None
    nl = stream[14]
    name = stream[15:15 + nl].decode("utf-16-be", "replace")
    size = int.from_bytes(stream[15 + nl:19 + nl], "little")
    body = stream[19 + nl:19 + nl + size]
    return name, size, body


@register
class JpegDecoders(Analyzer):
    id, title, category = "jpeg_decoders", "JPEG DCT-LSB payload decoders (hugohrban jsteg, classic JSteg)", "JPEG"
    accepts = {"jpeg"}

    def run(self, ctx: Ctx, res: Result) -> None:
        try:
            d = get_decoded(ctx)
        except jpegcoef.JpegUnsupported as e:
            res.write(f"Not applicable: {e}")
            res.summary = "not supported for this JPEG"
            res.status = OK
            return
        blocks = d.mcu_ordered()
        tried, found = 0, 0
        for label, bits in _streams(blocks):
            for pack in ("little", "big"):
                tried += 1
                nbits = len(bits) // 8 * 8
                if nbits < 64:
                    continue
                data = np.packbits(bits[:nbits], bitorder=pack).tobytes()
                head = data[:4096]
                parsed = _parse_hugohrban(data)
                if parsed:
                    name, size, body = parsed
                    res.finding("high", f"hugohrban/steg JSteg container: '{name}', {size} bytes ({label}).")
                    res.save_bytes(ctx, safe_name(name or "hugohrban_jsteg"), body, "hugohrban/steg extract jsteg")
                    found += 1
                    continue
                hit = identify(head)
                if hit:
                    res.finding(hit.confidence, f"{label}, {pack}-endian bit packing: {hit.label}" + (f" {hit.text[:100]!r}" if hit.text else ""))
                    res.save_bytes(ctx, f"jpeg_lsb_{tried}.{guess_extension(hit.kind)}", data[:config.MAX_EXTRACTED_BYTES // 64], label)
                    found += 1
                    continue
                for order in ("big", "little"):          # 32-bit length-prefixed payloads
                    n = int.from_bytes(data[:4], order)
                    if 0 < n <= len(data) - 4:
                        hit = identify(data[4:4 + 4096])
                        if hit:
                            res.finding(hit.confidence, f"{label}: {order}-endian 32-bit length prefix ({n} bytes) then {hit.label}")
                            res.save_bytes(ctx, f"jpeg_lsb_len{tried}.{guess_extension(hit.kind)}", data[4:4 + n], label)
                            found += 1
                            break
        res.write(f"Tried {tried} coefficient-selection / bit-packing combinations on {len(blocks)} blocks.")
        res.summary = f"{found} payload(s)" if found else "nothing recognisable"
        res.status = FOUND if found else OK
