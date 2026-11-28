"""Analyzer registry. Importing this package registers every analyzer, in display order."""
from . import (archives, audio, carve, external, image_lsb, image_visual, jpeg_dct, overview,  # noqa: F401
               png_struct, text)
from .base import REGISTRY, Analyzer

# Display order of results in every job (stable, regardless of completion order).
ORDER = [
    "file_info", "metadata", "exiftool", "gm_identify", "strings",
    "png_structure", "pngcheck", "trailing_data", "embedded_files", "binwalk", "foremost",
    "bitplanes", "color_remap",
    "lsb_scan", "lsb_known_tools", "lsb_statistics", "zsteg",
    "jpeg_dct", "jpeg_decoders", "steghide", "stegseek", "outguess", "jsteg",
    "wav_structure", "spectrogram", "audio_lsb",
    "unicode_text",
    "openstego", "stegx",
    "archives",
]


def ordered() -> list[Analyzer]:
    rank = {k: i for i, k in enumerate(ORDER)}
    return sorted(REGISTRY, key=lambda a: rank.get(a.id, len(ORDER)))
