"""Image loading helpers shared by the pixel-domain analyzers."""
from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image

from . import config

Image.MAX_IMAGE_PIXELS = config.MAX_PIXELS

_NAMES = {"RGB": ["r", "g", "b"], "RGBA": ["r", "g", "b", "a"], "L": ["l"], "LA": ["l", "a"],
          "P": ["p"], "CMYK": ["c", "m", "y", "k"], "1": ["l"]}


def load_array(path: Path) -> tuple[np.ndarray, list[str], str]:
    """Return (h, w, nch) uint8 array, channel names, and the source mode.

    Palette images are returned as raw palette indices (that is where LSB tools hide data);
    exotic modes are converted to RGBA.
    """
    with Image.open(path) as im:
        im.load()
        mode = im.mode
        if mode not in _NAMES:
            im = im.convert("RGBA")
            mode = "RGBA"
        arr = np.array(im, dtype=np.uint8)
    if mode == "1":
        arr = arr.astype(np.uint8)
    if arr.ndim == 2:
        arr = arr[:, :, None]
    return arr, _NAMES[mode], mode


def load_visual_rgb(path: Path) -> Image.Image:
    with Image.open(path) as im:
        im.load()
        return im.convert("RGBA" if "A" in im.getbands() or "transparency" in im.info else "RGB")


def save_png(img: Image.Image, path: Path) -> None:
    img.save(path, format="PNG", compress_level=1)
