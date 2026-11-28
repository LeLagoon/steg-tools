"""Visual analyzers: bit planes (Stegsolve/StegOnline style) and colour remapping."""
from __future__ import annotations

import hashlib

import numpy as np
from PIL import Image, ImageOps

from ..imgutil import load_array, load_visual_rgb, save_png
from ..model import OK, Ctx, Result
from .base import Analyzer, register

LABELS = {"r": "Red", "g": "Green", "b": "Blue", "a": "Alpha", "l": "Gray", "p": "Palette index",
          "c": "Cyan", "m": "Magenta", "y": "Yellow", "k": "Black"}


@register
class BitPlanes(Analyzer):
    id, title, category = "bitplanes", "Bit planes (every bit of every channel)", "Visual"
    accepts = {"image"}

    def run(self, ctx: Ctx, res: Result) -> None:
        arr, names, mode = load_array(ctx.input_path)
        out = ctx.out_dir(self.id)
        h, w, nch = arr.shape
        count = 0
        # Superimposed colour planes first: the quickest way to spot an LSB payload.
        if names[:3] == ["r", "g", "b"]:
            for bit in range(8):
                rgb = (((arr[:, :, :3] >> bit) & 1) * 255).astype(np.uint8)
                p = out / f"rgb_bit{bit}.png"
                save_png(Image.fromarray(rgb, "RGB"), p)
                res.add_image(ctx, p, f"RGB combined, bit {bit}" + (" (LSB)" if bit == 0 else " (MSB)" if bit == 7 else ""))
                count += 1
        for ci, name in enumerate(names):
            for bit in range(8):
                plane = (((arr[:, :, ci] >> bit) & 1) * 255).astype(np.uint8)
                p = out / f"{name}_bit{bit}.png"
                save_png(Image.fromarray(plane, "L"), p)
                res.add_image(ctx, p, f"{LABELS.get(name, name)}, bit {bit}" + (" (LSB)" if bit == 0 else " (MSB)" if bit == 7 else ""))
                count += 1
        lsb = arr[:, :, :].reshape(-1, nch)[:, :] & 1
        res.write(f"{w}x{h} {mode}: {count} bit-plane images. Mean LSB per channel: "
                  + ", ".join(f"{n}={lsb[:, i].mean():.3f}" for i, n in enumerate(names)))
        res.summary = f"{count} images"
        res.status = OK


@register
class ColorRemap(Analyzer):
    id, title, category = "color_remap", "Colour remapping and contrast variants", "Visual"
    accepts = {"image"}

    def run(self, ctx: Ctx, res: Result) -> None:
        out = ctx.out_dir(self.id)
        img = load_visual_rgb(ctx.input_path)
        arr = np.array(img)
        seed = int.from_bytes(hashlib.sha256(ctx.input_path.read_bytes()[:1 << 20]).digest()[:8], "big")
        rng = np.random.default_rng(seed)        # deterministic per file
        nch = 3
        for i in range(1, 9):
            luts = [rng.permutation(256).astype(np.uint8) for _ in range(nch)]
            mapped = arr.copy()
            for c in range(nch):
                mapped[:, :, c] = luts[c][arr[:, :, c]]
            p = out / f"remap_{i}.png"
            save_png(Image.fromarray(mapped), p)
            res.add_image(ctx, p, f"Random colour map {i}")
        rgb = img.convert("RGB")
        for name, im in (("inverted", ImageOps.invert(rgb)), ("equalized", ImageOps.equalize(rgb)),
                         ("autocontrast", ImageOps.autocontrast(rgb, cutoff=1)),
                         ("posterized_2bit", ImageOps.posterize(rgb, 2))):
            p = out / f"{name}.png"
            save_png(im, p)
            res.add_image(ctx, p, name.replace("_", " ").capitalize())
        res.summary = f"{len(res.images)} images"
        res.status = OK
