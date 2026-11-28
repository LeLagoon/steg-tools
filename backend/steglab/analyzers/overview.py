"""Overview analyzers: file info, native metadata, strings."""
from __future__ import annotations

import hashlib
import re

from PIL import Image, ExifTags

from .. import config
from ..detect import FLAG_RE
from ..filetype import AUDIO_KINDS, IMAGE_KINDS
from ..model import FOUND, OK, Ctx, Result
from ..util import entropy
from .base import Analyzer, register


@register
class FileInfo(Analyzer):
    id, title, category = "file_info", "File information", "Overview"

    def run(self, ctx: Ctx, res: Result) -> None:
        data = ctx.input_path.read_bytes()
        md5, sha1, sha256 = hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest()
        ent = entropy(data)
        lines = [f"Name:     {ctx.original_name}", f"Detected: {ctx.kind}", f"Size:     {len(data)} bytes",
                 f"MD5:      {md5}", f"SHA-1:    {sha1}", f"SHA-256:  {sha256}", f"Entropy:  {ent:.3f} bits/byte"]
        if ctx.kind in IMAGE_KINDS:
            try:
                Image.MAX_IMAGE_PIXELS = config.MAX_PIXELS
                with Image.open(ctx.input_path) as im:
                    lines.append(f"Image:    {im.format} {im.size[0]}x{im.size[1]} mode={im.mode}")
                    if getattr(im, "n_frames", 1) > 1:
                        res.finding("medium", f"Animated/multi-frame image ({im.n_frames} frames): inspect each frame.")
            except Exception as e:  # noqa: BLE001
                res.finding("medium", f"Pillow could not open this image ({type(e).__name__}); header may be damaged.")
        ext = ctx.original_name.rsplit(".", 1)[-1].lower() if "." in ctx.original_name else ""
        want = {"jpeg": {"jpg", "jpeg"}, "text": {"txt"}}.get(ctx.kind, {ctx.kind})
        if ext and ctx.kind != "unknown" and ext not in want and ctx.kind != "text":
            res.finding("medium", f"Extension .{ext} does not match detected type '{ctx.kind}'.")
        if ent > 7.9 and ctx.kind in ("unknown", "zip"):
            res.finding("low", "Very high entropy: encrypted or compressed content.")
        res.write("\n".join(lines))
        res.summary = f"{ctx.kind}, {len(data)} bytes"
        res.status = FOUND if res.findings else OK


@register
class Metadata(Analyzer):
    id, title, category = "metadata", "Image metadata (EXIF, comments, ICC)", "Overview"
    accepts = {"image"}

    def run(self, ctx: Ctx, res: Result) -> None:
        Image.MAX_IMAGE_PIXELS = config.MAX_PIXELS
        lines = []
        with Image.open(ctx.input_path) as im:
            for k, v in im.info.items():
                if k in ("icc_profile", "exif", "xmp"):
                    lines.append(f"{k}: {len(v)} bytes" if isinstance(v, (bytes, bytearray)) else f"{k}: {v}")
                    continue
                s = v.decode("latin-1") if isinstance(v, bytes) else str(v)
                lines.append(f"{k}: {s[:2000]}")
                if FLAG_RE.search(s.encode("latin-1", "replace")) or (isinstance(v, (str, bytes)) and len(s) > 40
                                                                      and k.lower() in ("comment", "description", "software", "author")):
                    res.finding("high" if FLAG_RE.search(s.encode("latin-1", "replace")) else "medium",
                                f"Metadata field '{k}' holds notable text: {s[:160]!r}")
            try:
                exif = im.getexif()
            except Exception:  # noqa: BLE001
                exif = {}
            for tag, val in exif.items():
                name = ExifTags.TAGS.get(tag, str(tag))
                s = val.decode("utf-8", "replace") if isinstance(val, bytes) else str(val)
                lines.append(f"EXIF {name}: {s[:500]}")
                if name in ("UserComment", "ImageDescription", "XPComment", "MakerNote", "Artist", "Copyright") and len(s.strip(" \x00")) > 3:
                    res.finding("medium", f"EXIF {name}: {s[:160]!r}")
        res.write("\n".join(lines) if lines else "No metadata found.")
        res.summary = f"{len(lines)} metadata entries"
        res.status = FOUND if res.findings else OK


_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
_U16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_INTEREST = [(re.compile(rb"https?://[^\s\"'<>]+"), "URL"),
             (re.compile(rb"(?i)(password|passwd|secret|passphrase|key)\s*[:=]\s*\S+"), "credential-like string"),
             (re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}"), "long base64-looking string")]


@register
class Strings(Analyzer):
    id, title, category = "strings", "Printable strings", "Overview"

    def run(self, ctx: Ctx, res: Result) -> None:
        data = ctx.input_path.read_bytes()
        found = [m.group().decode("ascii") for m in _STR_RE.finditer(data)]
        found += [m.group().decode("utf-16-le") for m in _U16_RE.finditer(data)]
        res.write("\n".join(found[:5000]) if found else "No strings of length 6+ found.")
        if len(found) > 5000:
            res.write(f"… {len(found) - 5000} more strings omitted")
        for m in (FLAG_RE.finditer(data) if ctx.kind not in AUDIO_KINDS else ()):   # raw PCM yields random matches
            body = m.group()[m.group().index(b"{") + 1:-1]
            if sum(c in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-! ." for c in body) < 0.8 * len(body):
                continue                                   # random binary that happens to contain { and }
            res.finding("high", f"Flag-like string: {m.group().decode('ascii', 'replace')}")
            if len(res.findings) > 10:
                break
        for rx, label in _INTEREST:
            ms = list(rx.finditer(data))
            for m in ms[:3]:
                res.finding("medium" if label != "long base64-looking string" else "low",
                            f"{label}: {m.group().decode('ascii', 'replace')[:160]}")
        res.summary = f"{len(found)} strings"
        res.status = FOUND if res.findings else OK
