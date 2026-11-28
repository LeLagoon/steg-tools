"""Generate test inputs for the backend.

Real tool code is used where it can run here (ragibson/stego-lsb, jakekarnes42/steg, iSteg, wav-steg-py);
formats that need .NET / Go (hugohrban, umahmood) are written from the algorithms read in their source.

Usage: python tests/make_samples.py <sources_dir> <scratch_dir>
"""
from __future__ import annotations

import importlib.util
import io
import struct
import subprocess
import sys
import wave
import zipfile
import zlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).parent
OUT = HERE / "samples"
SECRET = b"flag{steglab_sample_payload} - this text was hidden for testing.\n"
PASSWORD = "hunter2"


def cover(w=400, h=300, seed=1, mode="RGB") -> Image.Image:
    rng = np.random.default_rng(seed)
    x, y = np.meshgrid(np.linspace(0, 1, w), np.linspace(0, 1, h))
    base = np.stack([128 + 100 * np.sin(6 * x + y), 128 + 90 * np.cos(5 * y - x), 128 + 80 * np.sin(4 * (x + y))], 2)
    img = np.clip(base + rng.normal(0, 7, base.shape), 0, 255).astype(np.uint8)
    im = Image.fromarray(img, "RGB")
    ImageDraw.Draw(im).ellipse((w // 4, h // 4, 3 * w // 4, 3 * h // 4), outline=(255, 255, 255), width=3)
    return im.convert(mode) if mode != "RGB" else im


def png_chunks(data: bytes):
    p = 8
    while p < len(data):
        n = struct.unpack(">I", data[p:p + 4])[0]
        yield data[p + 4:p + 8], data[p + 8:p + 8 + n]
        p += 12 + n


def build_png(chunks) -> bytes:
    out = b"\x89PNG\r\n\x1a\n"
    for t, b in chunks:
        out += struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)
    return out


def main(src: Path, scratch: Path) -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "secret.txt").write_bytes(SECRET)
    secret = OUT / "secret.txt"
    cov = cover()
    cov_path = OUT / "00_cover_clean.png"
    cov.save(cov_path)

    # --- stylesuxx/steganography (algorithm from script.js): clear LSBs, 8 bits/char MSB-first into R,G,B
    arr = np.array(cov).astype(np.int32) & ~1
    bits = "".join(f"{b:08b}" for b in b"stylesuxx says: flag{browser_lsb}")
    flat = arr.reshape(-1)
    flat[:len(bits)] += np.array([int(c) for c in bits])
    Image.fromarray(flat.reshape(arr.shape).astype(np.uint8)).save(OUT / "01_stylesuxx.png")

    # --- ragibson/Steganography LSBSteg (real code from the stego-lsb package)
    from stego_lsb import LSBSteg, WavSteg
    LSBSteg.hide_data(str(cov_path), str(secret), str(OUT / "02_ragibson_lsb_n2.png"), 2, 1)

    # --- jakekarnes42/steg (real code: steg.py, reviewed in full)
    spec = importlib.util.spec_from_file_location("jk_steg", src / "jakekarnes42_steg/steg/steg.py")
    jk = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(jk)
    import bitarray as _ba

    class _BitArray(_ba.bitarray):          # steg.py calls .length(), removed in bitarray 3.x
        def length(self):
            return len(self)
    jk.bitarray = _BitArray
    with Image.open(cov_path) as im:
        im2 = im.copy()
        im2.putdata(jk.convert_to_stego_image(im, SECRET))
        im2.save(OUT / "03_jakekarnes.png", lossless=True)

    # --- hugohrban/steg lsb (from HiddenFile.cs / LSbImage.cs): ARGB int, bit 8*j+k, header at 1 bit/channel
    def hugo(path: Path, bpb: int, name: str, payload: bytes) -> None:
        nb = name.encode("utf-16-be")
        data = b"steganography" + bytes([bpb, len(nb)]) + nb + struct.pack("<I", len(payload)) + payload
        rgba = np.array(Image.open(cov_path).convert("RGBA"))
        h, w, _ = rgba.shape
        vals = rgba.reshape(-1, 4)[:, [2, 1, 0, 3]].reshape(-1).copy()     # B,G,R,A order
        bitlist = np.unpackbits(np.frombuffer(data, np.uint8), bitorder="little")
        hdr = bitlist[:112]
        vals[:112] = (vals[:112] & 0xFE) | hdr
        rest = bitlist[112:]
        # the last header bit sits in channel 111 at k=0; payload continues at k=1..bpb-1 of that channel
        k_slots = [(111, k) for k in range(1, bpb)] + [(c, k) for c in range(112, len(vals)) for k in range(bpb)]
        for bit, (c, k) in zip(rest, k_slots):
            vals[c] = (int(vals[c]) & ~(1 << k) & 0xFF) | (int(bit) << k)
        out = vals.reshape(-1, 4)[:, [2, 1, 0, 3]].reshape(h, w, 4)
        Image.fromarray(out, "RGBA").save(path)
    hugo(OUT / "04_hugohrban_lsb2.png", 2, "secret.txt", SECRET)

    # --- iSteg (real Java code, compiled from the cloned sources)
    jdir = scratch / "java"
    (jdir / "main").mkdir(parents=True, exist_ok=True)
    (jdir / "Main.java").write_text(
        "import isteg.Steg; import java.nio.file.*;\npublic class Main { public static void main(String[] a) throws Exception {\n"
        " int rc = Steg.write(Paths.get(a[0]), Paths.get(a[1]), Integer.parseInt(a[2]), a[3].toCharArray(), a[4]);\n"
        " System.out.println(rc); } }\n")
    isrc = src / "rafiibrahim8_iSteg"
    subprocess.run(["javac", "-d", str(jdir / "classes"), str(isrc / "Steg.java"), str(isrc / "Chunker.java"),
                    str(isrc / "OneDimMaker.java")], check=True, capture_output=True)
    subprocess.run(["javac", "-cp", str(jdir / "classes"), "-d", str(jdir / "main"), str(jdir / "Main.java")], check=True, capture_output=True)
    for name, bc, pw in (("05_isteg_plain_1bit.png", 1, ""), ("06_isteg_enc_2bit.png", 2, PASSWORD)):
        r = subprocess.run(["java", "-Djava.awt.headless=true", "-cp", f"{jdir / 'classes'}:{jdir / 'main'}", "Main",
                            str(cov_path), str(secret), str(bc), pw, str(OUT / name)], capture_output=True, text=True)
        assert r.stdout.strip() == "0", f"iSteg failed: {r.stdout} {r.stderr}"

    # --- umahmood/steg (main.go): cover bytes + 0C 00 0F 0F 0E 0E + ZIP(deflate)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("umahmood_secret.txt", SECRET)
        buf = io.BytesIO()
        cover(60, 40, 5).save(buf, "PNG")
        z.writestr("tiny_hidden_image.png", buf.getvalue())
    (OUT / "07_umahmood.png").write_bytes(cov_path.read_bytes() + bytes([0xC, 0, 0xF, 0xF, 0xE, 0xE]) + zbuf.getvalue())

    # --- PNG tampering
    raw = cov_path.read_bytes()
    chunks = list(png_chunks(raw))
    ihdr = chunks[0][1]
    w, h = struct.unpack(">II", ihdr[:8])
    short = build_png([(b"IHDR", struct.pack(">II", w, 150) + ihdr[8:])] + chunks[1:])      # valid CRC, rows hidden below
    (OUT / "08_png_hidden_rows.png").write_bytes(short)
    stale = bytearray(raw)
    stale[20:24] = struct.pack(">I", 120)                                                   # height edited, CRC left stale
    (OUT / "09_png_bad_ihdr_crc.png").write_bytes(bytes(stale))
    text = build_png(chunks[:1] + [(b"tEXt", b"Comment\x00flag{in_a_text_chunk}"), (b"prVt", b"private chunk payload " * 4)] + chunks[1:])
    (OUT / "10_png_text_private_chunk.png").write_bytes(text)

    # --- audio
    rng = np.random.default_rng(3)
    t = np.arange(44100 * 3) / 44100
    music = (0.35 * np.sin(2 * np.pi * 440 * t) + 0.2 * np.sin(2 * np.pi * 660 * t) + rng.normal(0, 0.02, len(t)))
    for width, name, dtype in ((1, "11_wav8", np.uint8), (2, "12_wav16", np.int16)):
        p = OUT / f"{name}_cover.wav"
        with wave.open(str(p), "wb") as wf:
            wf.setnchannels(1); wf.setsampwidth(width); wf.setframerate(44100)
            data = (music * 100 + 128).astype(np.uint8) if width == 1 else (music * 20000).astype(np.int16)
            wf.writeframes(data.tobytes())
    WavSteg.hide_data(str(OUT / "11_wav8_cover.wav"), str(secret), str(OUT / "11_wav8_ragibson_n2.wav"), 2)
    WavSteg.hide_data(str(OUT / "12_wav16_cover.wav"), str(secret), str(OUT / "12_wav16_ragibson_n2.wav"), 2)
    subprocess.run([sys.executable, "-I", str(src / "pavanchhatpar_wav-steg-py/wav-steg.py"), "-h", "-s", str(OUT / "12_wav16_cover.wav"),
                    "-d", str(secret), "-o", str(OUT / "13_wav16_wavsteg_py_n2.wav"), "-n", "2"], check=True, capture_output=True)

    # image hidden in the spectrogram (Coagula-style: one sine per image row, brightness = amplitude)
    msg = Image.new("L", (160, 40), 0)
    ImageDraw.Draw(msg).text((6, 8), "STEGLAB", fill=255, font=ImageFont.load_default(size=22))
    m = np.array(msg, dtype=np.float32) / 255
    sr, secs = 44100, 4
    tt = np.arange(sr * secs) / sr
    freqs = np.linspace(14000, 4000, m.shape[0])
    sig = np.zeros_like(tt)
    for row, f in zip(m, freqs):
        env = np.interp(np.linspace(0, len(row) - 1, len(tt)), np.arange(len(row)), row)
        sig += env * np.sin(2 * np.pi * f * tt)
    sig = sig / max(np.abs(sig).max(), 1) * 0.8
    with wave.open(str(OUT / "14_wav_spectrogram_text.wav"), "wb") as wf:
        wf.setnchannels(1); wf.setsampwidth(2); wf.setframerate(sr)
        wf.writeframes((sig * 32000).astype(np.int16).tobytes())

    # --- text with zero-width characters (ZWSP=0, ZWNJ=1)
    bits = "".join(f"{b:08b}" for b in b"flag{zero_width_ok}")
    zw = "".join("​" if c == "0" else "‌" for c in bits)
    (OUT / "15_zero_width.txt").write_text("Nothing to see here, just a normal sentence." + zw + " Move along.\n", encoding="utf-8")

    # --- clean controls
    buf = io.BytesIO(); cov.save(buf, "JPEG", quality=85)
    (OUT / "16_clean.jpg").write_bytes(buf.getvalue())
    print("samples written to", OUT)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
