"""Audio analyzers: RIFF structure, spectrograms (Coagula-style images), sample-LSB decoders."""
from __future__ import annotations

import struct
import wave
from dataclasses import dataclass

import numpy as np
from PIL import Image, ImageDraw

from .. import config
from ..detect import guess_extension, identify, printable_prefix
from ..filetype import AUDIO_KINDS
from ..imgutil import save_png
from ..model import FOUND, OK, Ctx, Result
from ..util import run_cmd, safe_name
from ..config import tool_path
from .base import Analyzer, register

MAX_SECONDS = 600
SCAN_BYTES = 1024
FULL_BYTES = 4 * 1024 * 1024


@dataclass
class Audio:
    raw: bytes           # interleaved PCM exactly as stored (little-endian for WAV)
    width: int
    channels: int
    rate: int
    native_wav: bool     # raw samples are the file's own samples (not transcoded)

    @property
    def frames(self) -> int:
        return len(self.raw) // (self.width * self.channels)

    def floats(self) -> np.ndarray:
        """(frames, channels) float32 in [-1, 1]."""
        n = self.frames * self.channels
        b = np.frombuffer(self.raw[: n * self.width], dtype=np.uint8)
        if self.width == 1:
            v = (b.astype(np.float32) - 128.0) / 128.0
        elif self.width == 2:
            v = b.view("<i2").astype(np.float32) / 32768.0
        elif self.width == 3:
            t = b.reshape(-1, 3).astype(np.int32)
            x = t[:, 0] | (t[:, 1] << 8) | (t[:, 2] << 16)
            v = (np.where(x & 0x800000, x - (1 << 24), x)).astype(np.float32) / 8388608.0
        else:
            v = b.view("<i4").astype(np.float32) / 2147483648.0
        return v.reshape(-1, self.channels)


def load_audio(ctx: Ctx, res: Result) -> Audio:
    try:
        with wave.open(str(ctx.input_path), "rb") as w:
            if 1 <= w.getsampwidth() <= 4:
                return Audio(w.readframes(w.getnframes()), w.getsampwidth(), w.getnchannels(), w.getframerate(), True)
    except (wave.Error, EOFError, struct.error):
        pass
    ff = tool_path("ffmpeg")
    if not ff:
        raise RuntimeError("Not a PCM WAV and ffmpeg is not installed to transcode it.")
    out = ctx.out_dir("audio_decoded") / "decoded.wav"
    r = run_cmd([ff, "-nostdin", "-y", "-v", "error", "-i", str(ctx.input_path), "-t", str(MAX_SECONDS),
                 "-c:a", "pcm_s16le", str(out)], timeout=config.TOOL_TIMEOUT)
    if r.returncode != 0 or not out.exists():
        raise RuntimeError("ffmpeg could not decode this audio: " + r.text[:300])
    with wave.open(str(out), "rb") as w:
        return Audio(w.readframes(w.getnframes()), w.getsampwidth(), w.getnchannels(), w.getframerate(), False)


# ------------------------------------------------------------------ structure
_KNOWN = {b"fmt ", b"data", b"LIST", b"fact", b"JUNK", b"PAD ", b"bext", b"cue ", b"smpl", b"inst",
          b"PEAK", b"id3 ", b"ID3 ", b"iXML", b"_PMX", b"minf", b"elm1", b"cart", b"plst", b"ltxt", b"labl", b"note", b"disp"}


@register
class WavStructure(Analyzer):
    id, title, category = "wav_structure", "WAV/RIFF chunk structure", "Audio"
    accepts = {"wav"}

    def run(self, ctx: Ctx, res: Result) -> None:
        data = ctx.input_path.read_bytes()
        if data[:4] != b"RIFF":
            res.status = OK
            res.summary = "not RIFF"
            return
        riff_size = struct.unpack("<I", data[4:8])[0]
        res.write(f"RIFF size field: {riff_size} (file is {len(data)} bytes, expected {len(data) - 8})")
        if riff_size + 8 < len(data):
            res.finding("medium", f"{len(data) - riff_size - 8} bytes lie beyond the end declared by the RIFF header.")
        p, count = 12, 0
        while p + 8 <= len(data):
            cid, size = data[p:p + 4], struct.unpack("<I", data[p + 4:p + 8])[0]
            body = data[p + 8:p + 8 + size]
            tag = cid.decode("latin-1")
            res.write(f"{p:>8}  {tag!r:<8} {size:>10} bytes" + ("  [truncated]" if len(body) < size else ""))
            if cid == b"fmt " and len(body) >= 16:
                fmt, ch, rate, _br, _ba, bits = struct.unpack("<HHIIHH", body[:16])
                res.write(f"          format={fmt} channels={ch} rate={rate} bits={bits}")
            elif cid == b"LIST":
                txt = body[4:].decode("latin-1", "replace")
                res.write("          " + "".join(c if c.isprintable() else "·" for c in txt)[:300])
            if cid not in _KNOWN and size:
                res.finding("high", f"Unknown RIFF chunk {tag!r} ({size} bytes) at offset {p}.")
                res.save_bytes(ctx, f"chunk_{p}_{safe_name(tag)}.bin", body, f"unknown RIFF chunk {tag!r}")
            elif cid in (b"JUNK", b"PAD ", b"bext", b"iXML", b"cue ") and body.strip(b"\x00"):
                hit = identify(body.lstrip(b"\x00"))
                if hit or cid in (b"JUNK", b"PAD "):
                    res.finding("high" if hit else "low", f"{tag!r} chunk is not empty padding ({size} bytes)" + (f": {hit.label}" if hit else ""))
                    res.save_bytes(ctx, f"chunk_{p}_{safe_name(tag)}.bin", body, f"non-empty {tag!r} chunk")
            p += 8 + size + (size & 1)
            count += 1
            if count > 5000:
                break
        res.summary = f"{count} chunks"
        res.status = FOUND if res.findings else OK


# ------------------------------------------------------------------ spectrograms
def _magma() -> np.ndarray:
    anchors = np.array([[0, 0, 4], [40, 11, 84], [101, 21, 110], [159, 42, 99], [212, 72, 66],
                        [245, 125, 21], [250, 193, 39], [252, 255, 164]], dtype=np.float64)
    xs = np.linspace(0, 255, len(anchors))
    return np.stack([np.interp(np.arange(256), xs, anchors[:, i]) for i in range(3)], 1).astype(np.uint8)


_LUT = _magma()


def _stft_magnitude(x: np.ndarray, nperseg: int, hop: int) -> np.ndarray:
    """Hann-windowed, mean-removed short-time FFT magnitudes (frequency x time).

    Same picture as scipy.signal.spectrogram(mode="magnitude") but frames are strided directly, so it also
    works in 32-bit WebAssembly where scipy's intermediate sliding-window view exceeds the address space.
    """
    x = np.ascontiguousarray(x, dtype=np.float64)
    if len(x) < nperseg:
        x = np.pad(x, (0, nperseg - len(x)))
    frames = (len(x) - nperseg) // hop + 1
    view = np.lib.stride_tricks.as_strided(x, shape=(frames, nperseg), strides=(hop * x.strides[0], x.strides[0]), writeable=False)
    win = 0.5 - 0.5 * np.cos(2 * np.pi * np.arange(nperseg) / nperseg)          # periodic Hann, as scipy uses
    seg = (view - view.mean(axis=1, keepdims=True)) * win
    return np.abs(np.fft.rfft(seg, axis=1)).T


def spectrogram_image(x: np.ndarray, fs: int, nperseg: int, max_cols: int = 4000) -> Image.Image:
    n = len(x)
    nperseg = min(nperseg, max(n, 16))
    hop = max(nperseg // 4, -(-n // max_cols))
    s = _stft_magnitude(x, nperseg, hop)
    if s.shape[1] > max_cols:
        k = -(-s.shape[1] // max_cols)
        trim = s.shape[1] // k * k
        s = s[:, :trim].reshape(s.shape[0], -1, k).max(axis=2)
    db = 20 * np.log10(s + 1e-10)
    top = db.max()
    img = np.clip((db - (top - 90)) / 90, 0, 1)
    idx = (img * 255).astype(np.uint8)[::-1]
    return Image.fromarray(_LUT[idx], "RGB")


def waveform_image(x: np.ndarray, width: int = 1600, height: int = 300) -> Image.Image:
    img = Image.new("RGB", (width, height), (16, 16, 24))
    d = ImageDraw.Draw(img)
    n = len(x)
    step = max(n // width, 1)
    mid = height // 2
    for i in range(min(width, n // step)):
        seg = x[i * step:(i + 1) * step]
        d.line([(i, mid - int(seg.max() * mid * 0.95)), (i, mid - int(seg.min() * mid * 0.95))], fill=(120, 200, 255))
    return img


@register
class Spectrogram(Analyzer):
    id, title, category = "spectrogram", "Spectrograms and waveform", "Audio"
    accepts = {"audio"}

    def run(self, ctx: Ctx, res: Result) -> None:
        a = load_audio(ctx, res)
        x = a.floats()
        limit = MAX_SECONDS * a.rate
        if len(x) > limit:
            x = x[:limit]
            res.write(f"Only the first {MAX_SECONDS}s were analysed.")
        dur = len(x) / a.rate
        out = ctx.out_dir(self.id)
        res.write(f"{a.channels} channel(s), {a.rate} Hz, {a.width * 8}-bit, {dur:.2f}s" + ("" if a.native_wav else " (transcoded via ffmpeg)"))
        specs = [(2048, "standard"), (512, "wideband (better time resolution)")]
        if dur <= 120:
            specs.append((8192, "narrowband (better frequency resolution)"))
        chans = [(i, f"channel {i + 1}") for i in range(min(a.channels, 2))]
        if a.channels == 2:
            chans = [(0, "left"), (1, "right")]
        for ci, cname in chans:
            for nperseg, sname in specs:
                p = out / f"spec_c{ci}_{nperseg}.png"
                save_png(spectrogram_image(x[:, ci], a.rate, nperseg), p)
                res.add_image(ctx, p, f"Spectrogram {cname}, {sname}")
        if a.channels == 2:
            diff = x[:, 0] - x[:, 1]
            if np.abs(diff).max() > 1e-4:
                p = out / "spec_diff.png"
                save_png(spectrogram_image(diff, a.rate, 2048), p)
                res.add_image(ctx, p, "Spectrogram of left − right (hidden stereo difference)")
        p = out / "waveform.png"
        save_png(waveform_image(x.mean(axis=1)), p)
        res.add_image(ctx, p, "Waveform")
        res.summary = f"{len(res.images)} images"
        res.status = OK


# ------------------------------------------------------------------ LSB decoders
def _sample_matrix(a: Audio, count: int | None = None) -> np.ndarray:
    n = a.frames * a.channels
    if count:
        n = min(n, count)
    return np.frombuffer(a.raw[: n * a.width], dtype=np.uint8).reshape(-1, a.width)


def _field_bits(vals: np.ndarray, n: int, msb_field: bool) -> np.ndarray:
    shifts = np.arange(n - 1, -1, -1, dtype=np.uint8) if msb_field else np.arange(n, dtype=np.uint8)
    return ((vals[:, None] >> shifts) & 1).astype(np.uint8).reshape(-1)


def _variants(a: Audio, n: int, max_bytes: int):
    """Yield (label, bytes) following known WAV-LSB tool layouts."""
    count = -(-max_bytes * 8 // n) + 8
    sm = _sample_matrix(a, count)
    low = sm[:, 0]                     # little-endian: first byte is the true LSB byte
    last = sm[:, -1]                   # last byte in memory order = high byte
    mask = (1 << n) - 1
    yield "true LSB, MSB-first fields (clean implementations, ragibson on 8-bit)", np.packbits(_field_bits(low & mask, n, True)).tobytes()
    yield "true LSB, LSB-first fields (jakekarnes42, bit-reversed)", np.packbits(_field_bits(low & mask, n, False), bitorder="little").tobytes()
    if a.width > 1:
        yield (f"low {n} bit(s) of the HIGH byte, MSB-first (ragibson/Steganography WavSteg on {a.width * 8}-bit)",
               np.packbits(_field_bits(last & mask, n, True)).tobytes())
    if a.width == 2:
        s = sm.view("<i2").reshape(-1).astype(np.int32)
        s = s[s != -32768]
        mag = (np.abs(s) & mask).astype(np.uint8)
        yield "sign-magnitude LSB, LSB-first (pavanchhatpar/wav-steg-py)", np.packbits(_field_bits(mag, n, False), bitorder="little").tobytes()


@register
class AudioLsb(Analyzer):
    id, title, category = "audio_lsb", "Audio sample LSB decoders (WavSteg, wav-steg-py, jakekarnes42)", "Audio"
    accepts = {"wav"}

    def run(self, ctx: Ctx, res: Result) -> None:
        a = load_audio(ctx, res)
        if not a.native_wav:
            res.status = OK
            res.summary = "needs a PCM WAV"
            return
        found, tried = 0, 0
        # jakekarnes42/steg: 64-bit little-endian bit count then message, LSB-first, 1 bit/sample
        sm = _sample_matrix(a)
        bits = (sm[:, 0] & 1).astype(np.uint8)
        if len(bits) > 72:
            nbits = int.from_bytes(np.packbits(bits[:64], bitorder="little").tobytes(), "little")
            if 0 < nbits <= len(bits) - 64 and nbits % 8 == 0:
                payload = np.packbits(bits[64:64 + nbits], bitorder="little").tobytes()
                hit = identify(payload[:4096])
                res.finding("high", f"jakekarnes42/steg audio container: {nbits // 8} bytes" + (f", {hit.label}" if hit else ""))
                res.save_bytes(ctx, f"jakekarnes42_audio.{guess_extension(hit.kind) if hit else 'bin'}", payload, "steg reveal")
                found += 1
        seen = set()
        for n in (range(1, 9) if ctx.deep else range(1, 5)):
            if n > a.width * 8:
                break
            for label, data in _variants(a, n, SCAN_BYTES):
                tried += 1
                hit = identify(data[:SCAN_BYTES])
                if not hit or data[:48] in seen:
                    continue
                seen.add(data[:48])
                full = dict(_variants(a, n, FULL_BYTES))[label]
                res.finding(hit.confidence, f"{n} LSB(s), {label}: {hit.label}" + (f" {hit.text[:100]!r}" if hit.text else ""))
                body = full.rstrip(b"\x00")
                if hit.kind == "text":
                    body = body[:printable_prefix(body)]
                res.save_bytes(ctx, f"audio_lsb_n{n}_{found}.{guess_extension(hit.kind)}", body, label)
                found += 1
        res.write(f"{a.width * 8}-bit, {a.channels} ch, {a.frames} frames. Tried {tried} layout/bit-count combinations.")
        res.summary = f"{found} payload(s)" if found else "nothing recognisable"
        res.status = FOUND if found else OK
