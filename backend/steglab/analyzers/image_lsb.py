"""Pixel-domain LSB analysis.

* `lsb_scan`        – zsteg-style brute force over bits/channels/orders/bit-orders.
* `lsb_known_tools` – strict decoders for the file formats of ragibson/Steganography,
                      jakekarnes42/steg, hugohrban/steg (lsb) and rafiibrahim8/iSteg.
* `lsb_statistics`  – chi-square pairs-of-values indicator (does the LSB plane look "used"?).
"""
from __future__ import annotations

import hashlib
import itertools
import math

import numpy as np
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from scipy.stats import chi2

from ..detect import Hit, guess_extension, identify, printable_prefix
from ..imgutil import load_array
from ..model import FOUND, OK, Ctx, Result, safe_stem
from ..util import safe_name
from .base import Analyzer, register

LOSSLESS = {"png", "bmp", "gif", "tiff", "webp"}
SCAN_BYTES = 1024
FULL_BYTES = 4 * 1024 * 1024


# ---------------------------------------------------------------- pixel streams
def pixel_prefix(arr: np.ndarray, order: str, n: int) -> np.ndarray:
    """First `n` pixels as (n, nch) in a zsteg-style order (first letter = fast axis; uppercase = descending)."""
    h, w, nch = arr.shape
    n = min(n, h * w)
    fast_is_y = order[0] in "yY"
    base = arr.transpose(1, 0, 2) if fast_is_y else arr
    fast_desc = order[0] in "XY"
    slow_desc = order[1] in "XY"
    width = base.shape[1]
    rows = -(-n // width)
    sub = base[::-1][:rows] if slow_desc else base[:rows]
    if fast_desc:
        sub = sub[:, ::-1]
    return sub.reshape(-1, nch)[:n]


def lsb_stream(arr: np.ndarray, chan_idx: list[int], bits: int, order: str, bit_order: str, max_bytes: int) -> bytes:
    n_pix = -(-max_bytes * 8 // (bits * len(chan_idx)))
    px = pixel_prefix(arr, order, n_pix)[:, chan_idx]
    shifts = np.arange(bits - 1, -1, -1, dtype=np.uint8)
    b = ((px[:, :, None] >> shifts) & 1).astype(np.uint8).reshape(-1)
    b = b[: len(b) // 8 * 8]
    return np.packbits(b, bitorder="big" if bit_order == "lsb" else "little").tobytes()


def channel_sets(names: list[str], deep: bool) -> list[str]:
    sets = list(names)
    if names[:3] == ["r", "g", "b"]:
        sets += ["rgb", "bgr"]
        if deep:
            sets += ["".join(p) for p in itertools.permutations("rgb") if "".join(p) not in ("rgb", "bgr")]
        if "a" in names:
            sets += ["rgba", "abgr"]
    elif len(names) > 1:
        sets += ["".join(names), "".join(reversed(names))]
    seen, out = set(), []
    for s in sets:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _bits_msb(carriers: np.ndarray, n: int) -> np.ndarray:
    shifts = np.arange(n - 1, -1, -1, dtype=np.uint8)
    return ((carriers[:, None] >> shifts) & 1).astype(np.uint8).reshape(-1)


def _save_payload(ctx: Ctx, res: Result, base: str, data: bytes, note: str, hit: Hit | None = None) -> None:
    hit = hit or identify(data[:4096])
    ext = guess_extension(hit.kind) if hit else "bin"
    res.save_bytes(ctx, f"{base}.{ext}", data, note)


# ---------------------------------------------------------------- zsteg-style scan
@register
class LsbScan(Analyzer):
    id, title, category = "lsb_scan", "LSB brute force (zsteg-style)", "LSB"
    accepts = LOSSLESS
    description = "Tries bits 1-4 (1-8 when deep) x channel orders x pixel orders x both bit orders."

    def run(self, ctx: Ctx, res: Result) -> None:
        arr, names, mode = load_array(ctx.input_path)
        bits_list = list(range(1, 9)) if ctx.deep else [1, 2, 3, 4]
        orders = ["xy", "yx", "XY", "YX", "Xy", "yX", "xY", "Yx"] if ctx.deep else ["xy", "xY", "yx"]
        hits, seen, tried = [], set(), 0
        for chan in channel_sets(names, ctx.deep):
            idx = [names.index(c) for c in chan]
            for bits in bits_list:
                for order in orders:
                    for bo in ("lsb", "msb"):
                        tried += 1
                        data = lsb_stream(arr, idx, bits, order, bo, SCAN_BYTES)
                        hit = identify(data)
                        if not hit:
                            continue
                        key = hashlib.sha1(data[:48]).hexdigest()
                        if key in seen:
                            continue
                        seen.add(key)
                        hits.append((hit, f"b{bits},{chan},{bo},{order}", idx, bits, order, bo))
        hits.sort(key=lambda h: -h[0].score)
        res.write(f"{mode} image, {arr.shape[1]}x{arr.shape[0]}: tried {tried} parameter combinations; {len(hits)} distinct hit(s).")
        for rank, (hit, tag, idx, bits, order, bo) in enumerate(hits[:20]):
            full = lsb_stream(arr, idx, bits, order, bo, FULL_BYTES).rstrip(b"\x00")
            preview = f" -> {hit.text[:120]!r}" if hit.text else ""
            res.finding(hit.confidence, f"[{tag}] {hit.label}{preview}", score=min(100, hit.score), key=("t:" + hit.text[:40]) if hit.kind == "text" else None)
            res.write(f"{tag}: {hit.label}{preview}")
            if hit.kind == "text":                      # keep just the readable run, not the rest of the image's LSBs
                full = full[:printable_prefix(full)]
            if hit.confidence != "low":
                _save_payload(ctx, res, f"lsb_{tag.replace(',', '_')}", full, f"zsteg-compatible tag {tag}", hit)
        if len(hits) > 20:
            res.write(f"… {len(hits) - 20} further hits not extracted.")
        if hits:
            res.write("Reproduce with: zsteg -E <tag> image")
        res.summary = f"{len(hits)} hit(s)" if hits else "nothing recognisable"
        res.status = FOUND if hits else OK


# ---------------------------------------------------------------- known tool formats
def _ragibson(arr, mode, res, ctx) -> int:
    if mode not in ("RGB", "RGBA"):
        return 0
    h, w, nch = arr.shape
    flat = arr.reshape(-1)
    found = 0
    for n in range(1, 9):
        cap = nch * w * h * n
        hdr = -(-cap.bit_length() // 8)
        need = -(-8 * hdr // n)
        if need > len(flat):
            continue
        size = int.from_bytes(np.packbits(_bits_msb(flat[:need], n))[:hdr].tobytes(), "little")
        if size == 0 or size > cap // 8 - hdr:
            continue
        carriers = -(-8 * (hdr + size) // n)
        payload = np.packbits(_bits_msb(flat[:carriers], n)).tobytes()[hdr:hdr + size]
        hit = identify(payload[:4096])
        if not hit:
            continue
        res.finding("high", f"ragibson/Steganography LSBSteg payload: {n} LSB(s), {size} bytes, {hit.label}"
                            + (f": {hit.text[:100]!r}" if hit.text else ""))
        _save_payload(ctx, res, f"ragibson_lsbsteg_n{n}", payload, f"stegolsb steglsb -r -n {n}", hit)
        found += 1
        break
    return found


def _jakekarnes(arr, mode, res, ctx) -> int:
    h, w, nch = arr.shape
    if nch < 2 or mode == "P":
        return 0
    bits = arr.reshape(-1) & 1
    if len(bits) < 72:
        return 0
    nbits = int.from_bytes(np.packbits(bits[:64], bitorder="little").tobytes(), "little")
    if nbits <= 0 or nbits % 8 or nbits > len(bits) - 64:
        return 0
    payload = np.packbits(bits[64:64 + nbits], bitorder="little").tobytes()
    hit = identify(payload[:4096])
    res.finding("high" if hit else "medium",
                f"jakekarnes42/steg container: {nbits // 8} bytes" + (f", {hit.label}" if hit else " (content unrecognised, maybe binary/encrypted)"))
    _save_payload(ctx, res, "jakekarnes42_steg", payload, "steg reveal", hit)
    return 1


def _hugohrban(arr, mode, res, ctx) -> int:
    if mode not in ("RGB", "RGBA"):
        return 0
    h, w, nch = arr.shape
    rgba = arr if nch == 4 else np.concatenate([arr, np.full((h, w, 1), 255, np.uint8)], axis=2)
    vals = rgba.reshape(-1, 4)[:, [2, 1, 0, 3]].reshape(-1)   # ARGB int bytes: B, G, R, A per pixel
    if len(vals) < 112:
        return 0
    head = np.packbits(vals[:112] & 1, bitorder="little").tobytes()
    if head[:13] != b"steganography":
        return 0
    bpb = head[13]
    if not 1 <= bpb <= 8:
        return 0
    rest_vals = vals[111:]    # last header bit lives in channel 111; its higher bits belong to the payload
    plane = ((rest_vals[:, None] >> np.arange(bpb, dtype=np.uint8)) & 1).astype(np.uint8)
    bits = plane.reshape(-1)[1:]
    data = np.packbits(bits[: len(bits) // 8 * 8], bitorder="little").tobytes()
    nl = data[0]
    name = data[1:1 + nl].decode("utf-16-be", "replace")
    size = int.from_bytes(data[1 + nl:5 + nl], "little")
    body = data[5 + nl:5 + nl + size]
    if len(body) < size:
        res.finding("medium", f"hugohrban/steg magic found (bitsPerByte={bpb}) but payload is truncated ({len(body)}/{size} bytes).")
    else:
        res.finding("high", f"hugohrban/steg LSB container: file '{name}', {size} bytes, bitsPerByte={bpb}")
    res.save_bytes(ctx, safe_name(name or "hugohrban_payload"), body, f"hugohrban/steg extract lsb (name stored: {name!r})")
    return 1


def _isteg(arr, mode, res, ctx) -> int:
    if mode not in ("RGB", "RGBA"):
        return 0
    h, w, _ = arr.shape
    px = arr[:, :, :3].reshape(-1, 3)
    if len(px) < 40:
        return 0
    bc = int(px[0, 0] & 1) + 1
    typ, enc = int(px[0, 1] & 1), int(px[0, 2] & 1)
    bits = _bits_msb(px[2:].reshape(-1), bc)            # == zsteg b{bc},rgb,lsb,xy from pixel 2
    if np.packbits(bits[:48]).tobytes() != b"iSteg0":
        return 0
    chunk = 3 * bc
    pos = 48

    def number(nbits: int) -> int:
        nonlocal pos
        v = int("".join(map(str, bits[pos:pos + nbits].tolist())), 2)
        pos += nbits
        return v

    def blob(n_chunks: int) -> bytes:
        nonlocal pos
        nb = n_chunks * chunk
        raw = np.packbits(bits[pos:pos + nb][: nb // 8 * 8]).tobytes()
        pos += nb
        return raw

    def decrypt(blob_: bytes, password: str) -> bytes | None:
        if len(blob_) < 48:
            return None
        iv, salt, ct = blob_[:16], blob_[16:32], blob_[32:]
        key = PBKDF2HMAC(hashes.SHA256(), 32, salt, 4096).derive(password.encode("utf-8"))
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        try:
            padded = dec.update(ct) + dec.finalize()
            un = padding.PKCS7(128).unpadder()
            return un.update(padded) + un.finalize()
        except ValueError:
            return None

    if typ == 0:
        n_file, n_name = number(30), number(12)
        file_blob, name_blob = blob(n_file), blob(n_name)
    else:
        n_text = number(18)
        file_blob, name_blob = blob(n_text), b""
    res.finding("high", f"iSteg container ({'file' if typ == 0 else 'text'}, {bc} bit(s)/channel, "
                        f"{'encrypted' if enc else 'not encrypted'}).")
    if enc:
        if not ctx.password:
            res.finding("high", "iSteg payload is AES-256 encrypted: supply the password and run again.")
            return 1
        content = decrypt(file_blob, ctx.password)
        if content is None:
            res.finding("high", "iSteg: the supplied password did not decrypt the payload.")
            return 1
        name_b = decrypt(name_blob, ctx.password) if name_blob else b""
    else:
        content, name_b = file_blob, name_blob
    name = (name_b or b"").decode("utf-8", "replace") if typ == 0 else "isteg_text.txt"
    res.save_bytes(ctx, safe_name(name or "isteg_payload"), content, "iSteg payload" + (" (decrypted)" if enc else ""))
    return 1


@register
class LsbKnownTools(Analyzer):
    id, title, category = "lsb_known_tools", "Known LSB tool formats (ragibson, jakekarnes42, hugohrban, iSteg)", "LSB"
    accepts = LOSSLESS
    needs_password = True

    def run(self, ctx: Ctx, res: Result) -> None:
        arr, _names, mode = load_array(ctx.input_path)
        found = 0
        for fn, label in ((_ragibson, "ragibson/Steganography LSBSteg"), (_jakekarnes, "jakekarnes42/steg"),
                          (_hugohrban, "hugohrban/steg lsb"), (_isteg, "rafiibrahim8/iSteg")):
            try:
                n = fn(arr, mode, res, ctx)
            except Exception as e:  # noqa: BLE001
                res.write(f"{label}: decoder error {type(e).__name__}: {e}")
                continue
            res.write(f"{label}: {'format matched' if n else 'no match'}")
            found += n
        res.summary = f"{found} format(s) matched" if found else "no known tool format matched"
        res.status = FOUND if found else OK


# ---------------------------------------------------------------- statistics
@register
class LsbStatistics(Analyzer):
    """Informational only. Both metrics depend heavily on the cover image (noisy photos already have
    random-looking LSBs), so they never raise findings; compare the prefix rows with the 100% row."""
    id, title, category = "lsb_statistics", "LSB plane statistics (informational)", "LSB"
    accepts = LOSSLESS

    @staticmethod
    def p_pairs(values: np.ndarray) -> float | None:
        hist = np.bincount(values.reshape(-1), minlength=256).astype(np.float64)
        even, odd = hist[0::2], hist[1::2]
        expected = (even + odd) / 2
        keep = expected >= 5
        if keep.sum() < 8:
            return None
        stat = (((even - expected) ** 2)[keep] / expected[keep]).sum()
        return float(chi2.sf(stat, keep.sum() - 1))

    @staticmethod
    def adjacent_agreement(values: np.ndarray) -> float:
        lsb = values.reshape(-1) & 1
        return float((lsb[1:] == lsb[:-1]).mean()) if len(lsb) > 1 else float("nan")

    def run(self, ctx: Ctx, res: Result) -> None:
        arr, names, mode = load_array(ctx.input_path)
        flat = arr.reshape(-1, arr.shape[2])
        fractions = [0.05, 0.1, 0.25, 0.5, 1.0]
        head = "".join(f"{int(f * 100):>7}%" for f in fractions)
        lines = ["Statistics over the first N% of pixels (row-major). Embedding in a clean cover typically makes the",
                 "early rows look more random than the 100% row. Noisy photos can look random everywhere, so treat",
                 "this as context only.", "",
                 "chi-square p (pairs of values; 1.0 = fully equalised):", f"  chan {head}"]
        agree = ["", "LSB neighbour agreement (0.5 = random, higher = structured):", f"  chan {head}"]
        for ci, name in enumerate(names):
            ps, ags = [], []
            for f in fractions:
                n = max(int(len(flat) * f), 2)
                p = self.p_pairs(flat[:n, ci])
                ps.append("    n/a" if p is None else f"{p:>7.3f}")
                ags.append(f"{self.adjacent_agreement(flat[:n, ci]):>7.3f}")
            lines.append(f"  {name:<5}" + " ".join(ps))
            agree.append(f"  {name:<5}" + " ".join(ags))
        res.write("\n".join(lines + agree))
        res.summary = "context table (no verdict)"
        res.status = OK
