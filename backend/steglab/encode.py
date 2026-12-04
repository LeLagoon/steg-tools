"""Hide a file or message inside a cover image (the "Encode" tab). Shared by the server and the browser build."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import struct
import zipfile
import zlib
from pathlib import Path

import numpy as np
from PIL import Image

from . import config
from .util import run_cmd, safe_name

MAX_PIXELS = 40_000_000
MAX_SECRET = 5 * 1024 * 1024
MAX_PASSWORD = 1024

# id, title, password ("none" | "optional" | "required"), external tool, what the user should know
METHODS = [
    ("steghide", "steghide", "optional", "steghide", "Output is JPEG or BMP. Secret is compressed and encrypted."),
    ("outguess", "OutGuess", "optional", "outguess", "Output is JPEG. Small capacity."),
    ("jsteg", "jsteg", "none", "jsteg", "Output is JPEG. No password."),
    ("stegx", "StegX", "required", "stegx", "Output is PNG. Strong encryption; use a long password."),
    ("openstego", "OpenStego (RandomLSB)", "optional", "", "Output is PNG. A password scatters and encrypts the data."),
    ("lsb", "Plain LSB (text, zsteg b1,rgb,lsb,xy)", "none", "", "Output is PNG. Best for short text messages."),
    ("ragibson", "ragibson LSBSteg (stegolsb)", "none", "", "Output is PNG. Uses 1 to 4 bits per channel as needed."),
    ("append", "Append ZIP to the end of the file", "none", "", "Keeps your image's format. Not encrypted."),
    ("pngtext", "PNG text chunk (metadata)", "none", "", "Output is PNG. Visible to any metadata viewer."),
    ("jpegcomment", "JPEG comment (metadata)", "none", "", "Output is JPEG. Visible to any metadata viewer."),
]
_BY_ID = {m[0]: m for m in METHODS}


class EncodeError(Exception):
    pass


def methods() -> list[dict]:
    out = []
    for mid, title, pw, tool, note in METHODS:
        out.append({"id": mid, "title": title, "password": pw, "note": note,
                    "available": not tool or config.tool_path(tool) is not None})
    return out


async def _exec(tool: str, args: list, cwd: Path, stdin: bytes | None = None):
    if config.BROWSER:
        from . import browser
        res = await browser.run_tool(tool, [config.tool_path(tool), *args], cwd, stdin)
    else:
        res = run_cmd([config.tool_path(tool), *args], cwd=cwd, stdin=stdin)
    if res.timed_out:
        raise EncodeError(f"{tool} timed out")
    if res.returncode != 0:
        text = (res.stderr or res.stdout).decode("utf-8", "replace").replace(str(cwd.parents[1]), "<job>").strip()
        raise EncodeError(f"{tool} failed: {text[-400:] or 'no error message'}")
    return res


def _open(cover: bytes) -> Image.Image:
    try:
        img = Image.open(io.BytesIO(cover))
        if img.width * img.height > MAX_PIXELS:
            raise EncodeError(f"cover image is too large (limit {MAX_PIXELS // 1_000_000} megapixels)")
        img.load()
    except EncodeError:
        raise
    except Exception as e:
        raise EncodeError("the cover file is not an image that can be read") from e
    return img


def _save(img: Image.Image, fmt: str, **kw) -> bytes:
    out = io.BytesIO()
    img.save(out, fmt, **kw)
    return out.getvalue()


def _as_jpeg(img: Image.Image, cover: bytes, notes: list) -> bytes:
    if img.format == "JPEG" and img.mode in ("RGB", "L"):
        return cover
    notes.append("Cover was converted to JPEG (quality 92).")
    if img.mode in ("RGBA", "LA", "P"):
        rgba = img.convert("RGBA")
        img = Image.alpha_composite(Image.new("RGBA", rgba.size, "white"), rgba)
    return _save(img.convert("RGB"), "JPEG", quality=92)


def _rgb(img: Image.Image) -> Image.Image:
    return img if img.mode in ("RGB", "RGBA") else img.convert("RGBA" if "transparency" in img.info else "RGB")


def _lsb_write(img: Image.Image, data: bytes, bits_per: int) -> bytes:
    """Write `data` MSB-first into the low `bits_per` bits of each channel value, pixel by pixel."""
    arr = np.array(img)
    flat = arr.reshape(-1)
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    bits = np.concatenate([bits, np.zeros(-len(bits) % bits_per, dtype=np.uint8)]).reshape(-1, bits_per)
    values = np.zeros(len(bits), dtype=np.uint8)
    for i in range(bits_per):
        values = (values << 1) | bits[:, i]
    flat[:len(values)] = (flat[:len(values)] & (0xFF ^ ((1 << bits_per) - 1))) | values
    return _save(Image.fromarray(arr, img.mode), "PNG")


def _plain_lsb(img: Image.Image, secret: bytes) -> bytes:
    img = _rgb(img)
    arr = np.array(img)
    rgb = arr[:, :, :3].reshape(-1)
    bits = np.unpackbits(np.frombuffer(secret + b"\0", dtype=np.uint8))
    if len(bits) > len(rgb):
        raise EncodeError(f"the secret is too large: this image holds {len(rgb) // 8 - 1} bytes")
    rgb[:len(bits)] = (rgb[:len(bits)] & 0xFE) | bits
    arr[:, :, :3] = rgb.reshape(arr[:, :, :3].shape)
    return _save(Image.fromarray(arr, img.mode), "PNG")


def _ragibson(img: Image.Image, secret: bytes) -> tuple[bytes, int]:
    img = _rgb(img)
    values = img.width * img.height * len(img.getbands())
    for n in (1, 2, 3, 4):
        cap = values * n
        size_len = -(-cap.bit_length() // 8)
        data = len(secret).to_bytes(size_len, "little") + secret
        if len(data) * 8 <= cap:
            return _lsb_write(img, data, n), n
    raise EncodeError(f"the secret is too large: this image holds about {values // 2} bytes")


def _png_text(img: Image.Image, secret: bytes, notes: list) -> bytes:
    png = _save(_rgb(img), "PNG")
    try:
        text = secret.decode("utf-8")
        if "\0" in text:
            raise ValueError
        chunk, body = b"iTXt", b"Comment\0\0\0\0\0" + secret
    except ValueError:
        chunk, body = b"tEXt", b"Comment\0" + base64.b64encode(secret)
        notes.append("The secret is binary, so it is stored as base64.")
    block = struct.pack(">I", len(body)) + chunk + body + struct.pack(">I", zlib.crc32(chunk + body))
    return png[:-12] + block + png[-12:]              # before IEND


def _jpeg_comment(jpg: bytes, secret: bytes) -> bytes:
    if len(secret) > 65533:
        raise EncodeError("a JPEG comment holds at most 65533 bytes")
    return jpg[:2] + b"\xff\xfe" + struct.pack(">H", len(secret) + 2) + secret + jpg[2:]


async def encode(workdir: Path, method: str, cover: bytes, cover_name: str, secret: bytes, secret_name: str,
                 password: str = "") -> dict:
    """Return {name, data (bytes), notes}. `workdir` is a throw-away directory owned by the caller."""
    if method not in _BY_ID:
        raise EncodeError("unknown method")
    _, title, pw_mode, tool, _ = _BY_ID[method]
    if tool and config.tool_path(tool) is None:
        raise EncodeError(f"{title} is not installed")
    if not secret:
        raise EncodeError("there is nothing to hide")
    if len(secret) > MAX_SECRET:
        raise EncodeError("the secret is too large (limit 5 MB)")
    password = password if pw_mode != "none" else ""
    if len(password) > MAX_PASSWORD:
        raise EncodeError("password too long")
    if pw_mode == "required" and not password:
        raise EncodeError(f"{title} needs a password")

    img = _open(cover)
    notes: list = []
    secret_name = safe_name(secret_name, "secret.txt")
    stem = safe_name(Path(cover_name).stem, "image")[:60]
    cwd = workdir / "out" / "encode"
    indir = workdir / "input"
    cwd.mkdir(parents=True, exist_ok=True)
    indir.mkdir(parents=True, exist_ok=True)
    payload = indir / secret_name                     # steghide stores this name inside the image
    payload.write_bytes(secret)

    def cover_file(data: bytes, ext: str) -> Path:
        p = indir / f"cover-image.{ext}"
        if p == payload:
            raise EncodeError("please rename the secret file")
        p.write_bytes(data)
        return p

    def result(ext: str, data: bytes | None = None) -> dict:
        if data is None:
            out = cwd / f"encoded.{ext}"
            if not out.is_file() or not out.stat().st_size:
                raise EncodeError(f"{title} produced no output (is the secret too large for this image?)")
            data = out.read_bytes()
        return {"name": f"{stem}_{method}.{ext}", "data": data, "notes": notes}

    if method == "steghide":
        if img.format == "BMP":
            ext, data = "bmp", cover
        else:
            ext, data = "jpg", _as_jpeg(img, cover, notes)
        src = cover_file(data, ext)
        await _exec(tool, ["embed", "-cf", str(src), "-ef", str(payload), "-sf", str(cwd / f"encoded.{ext}"),
                           "-p", password, "-f"], cwd)
        return result(ext)
    if method == "outguess":
        src = cover_file(_as_jpeg(img, cover, notes), "jpg")
        key = ["-k", password] if password else []
        await _exec(tool, [*key, "-d", str(payload), str(src), str(cwd / "encoded.jpg")], cwd)
        return result("jpg")
    if method == "jsteg":
        src = cover_file(_as_jpeg(img, cover, notes), "jpg")
        await _exec(tool, ["hide", str(src), str(payload), str(cwd / "encoded.jpg")], cwd)
        return result("jpg")
    if method == "stegx":
        src = cover_file(_save(_rgb(img), "PNG"), "png")
        await _exec(tool, ["encode", "-i", str(src), "-f", str(payload), "-o", str(cwd / "encoded.png"),
                           "--password-stdin", "--allow-outside-cwd"], cwd, (password + "\n").encode())
        return result("png")
    if method == "openstego":
        from .openstego_embed import embed
        from .openstego_py import OpenStegoError
        try:
            return result("png", embed(cover, secret, secret_name, password))
        except OpenStegoError as e:
            raise EncodeError(str(e)) from e
    if method == "lsb":
        return result("png", _plain_lsb(img, secret))
    if method == "ragibson":
        data, n = _ragibson(img, secret)
        notes.append(f"Used {n} bit(s) per channel. Recover with: stegolsb steglsb -r -n {n}")
        return result("png", data)
    if method == "append":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(secret_name, secret)
        ext = {"JPEG": "jpg", "PNG": "png", "GIF": "gif", "BMP": "bmp", "WEBP": "webp"}.get(img.format or "", "bin")
        return result(ext, cover + buf.getvalue())
    if method == "pngtext":
        return result("png", _png_text(img, secret, notes))
    return result("jpg", _jpeg_comment(_as_jpeg(img, cover, notes), secret))


async def encode_json(workdir: Path, method: str, cover: bytes, cover_name: str, secret: bytes, secret_name: str,
                      password: str = "") -> str:
    """The wire format used by both the HTTP API and the browser worker."""
    try:
        r = await encode(workdir, method, cover, cover_name, secret, secret_name, password)
    except EncodeError as e:
        return json.dumps({"error": str(e)})
    except Exception as e:  # noqa: BLE001 - never show a traceback or server paths to the page
        logging.getLogger(__name__).exception("encoding failed")
        return json.dumps({"error": f"encoding failed ({type(e).__name__})"})
    return json.dumps({"name": r["name"], "notes": r["notes"], "data": base64.b64encode(r["data"]).decode()})


def encode_sync(workdir: Path, *args) -> str:
    return asyncio.run(encode_json(workdir, *args))
