"""Measure highlight quality: payloads found in stego samples vs false alarms on clean images.
Run: ./.venv/bin/python tests/eval_highlights.py"""
import sys, tempfile
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw, ImageFilter
sys.path.insert(0, str(Path(__file__).parent))
from harness import analyze

rng = np.random.default_rng(7)
clean = Path(tempfile.mkdtemp(prefix="clean-"))
def save(a, n): Image.fromarray(a.astype("uint8")).save(clean / n)
y, x = np.mgrid[0:300, 0:400]
save(np.stack([x * 255 / 400, y * 255 / 300, (x + y) * 255 / 700], -1), "gradient.png")
base = np.stack([128 + 90 * np.sin(x / 40.0), 128 + 90 * np.cos(y / 30.0), 128 + 60 * np.sin((x + y) / 50.0)], -1)
save(base + rng.normal(0, 6, base.shape), "photo_noise.png")
save(np.full((200, 300, 3), 200), "flat.png")
Image.fromarray((base + rng.normal(0, 10, base.shape)).clip(0, 255).astype("uint8")).filter(ImageFilter.GaussianBlur(1.2)).save(clean / "blur.jpg", quality=88)
im = Image.new("RGB", (400, 200), "white"); d = ImageDraw.Draw(im)
d.text((10, 10), "Quarterly report: nothing hidden here", fill="black"); d.rectangle((20, 60, 380, 180), outline="navy"); im.save(clean / "screenshot.png")
save(rng.integers(0, 256, (200, 200, 3)), "random.png")

def summarize(p):
    s = analyze(p)
    hl = [h for h in s["highlights"] if h["confidence"] != "low"]
    return hl

print("== clean images (want ~0 high/medium) ==")
tot = 0
for p in sorted(clean.iterdir()):
    hl = summarize(p); tot += len(hl)
    print(f"{p.name:16} {len(hl):3} findings", [(h['analyzer'], h['confidence']) for h in hl[:5]])
print("total false alarms:", tot)
print("== stego samples ==")
for p in sorted((Path(__file__).parent / "samples").glob("*")):
    if p.suffix not in (".png", ".jpg", ".wav", ".txt") or "cover" in p.name or p.name.startswith(("00", "11_wav8_cover")): continue
    hl = summarize(p)
    print(f"{p.name:28} {len(hl):3} | top:", (hl[0]["analyzer"] + ": " + hl[0]["text"][:70]) if hl else "NONE")
