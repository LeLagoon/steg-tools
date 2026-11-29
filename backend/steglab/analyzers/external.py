"""Wrappers around external command-line steganography / forensics tools.

Every wrapper: finds its binary (PATH or STEGLAB_BIN_<NAME>), runs without a shell and with a hard
timeout in the analyzer's own output directory, redacts passwords from displayed output, and
registers any files the tool produced. Missing tools are reported as `not_installed`.
"""
from __future__ import annotations

import os
import re
import shutil

from ..textscore import bigram_logprob, score_text
import shlex
from pathlib import Path

from .. import config
from ..config import tool_path
from ..detect import identify
from ..model import FOUND, OK, TIMEOUT, Ctx, Result
from ..util import CmdResult, printable_ratio, redact, run_cmd, safe_name
from .base import Analyzer, register


class External(Analyzer):
    def tool(self) -> str:
        p = tool_path(self.binary or "")
        if not p:
            raise RuntimeError(f"{self.binary} not found")
        return p

    async def exec(self, ctx: Ctx, res: Result, args: list, *, stdin: bytes | None = None,
             timeout: int | None = None, show: bool = True) -> CmdResult:
        out_dir = ctx.out_dir(self.id)
        if config.BROWSER:
            from .. import browser
            r = await browser.run_tool(self.binary, args, out_dir, stdin)
        else:
            r = run_cmd(args, cwd=out_dir, timeout=timeout, stdin=stdin)
        if show:
            secrets = [ctx.password] if ctx.password else []
            disp = " ".join(shlex.quote(os.path.basename(str(args[0])) if i == 0 else str(a)) for i, a in enumerate(args))
            disp = redact(disp.replace(str(ctx.input_path), "<input>").replace(str(out_dir), "<out>"), secrets)
            text = redact(r.text.replace(str(ctx.input_path), "<input>").replace(str(out_dir), "<out>"), secrets)
            res.write(f"$ {disp}\n{text if text else '(no output)'}" + (f"\n[exit {r.returncode}]" if r.returncode not in (0, None) else ""))
        if r.timed_out:
            res.finding("low", f"{self.binary}: command timed out after {timeout or config.TOOL_TIMEOUT}s")
            res.status = TIMEOUT
        return r

    def finish(self, ctx: Ctx, res: Result, directory: Path | None = None, note: str = "") -> int:
        n = res.collect_dir(ctx, directory or ctx.out_dir(self.id), note or f"extracted by {self.binary}")
        if n:
            res.finding("high", f"{self.binary} produced {n} file(s).")
        if res.status != TIMEOUT:
            res.status = FOUND if res.findings else OK
        res.summary = f"{n} file(s) extracted" if n else (res.summary or "nothing extracted")
        return n


# ------------------------------------------------------------------ metadata / structure
@register
class Exiftool(External):
    id, title, category, binary = "exiftool", "ExifTool (all metadata)", "Overview", "exiftool"

    async def run(self, ctx: Ctx, res: Result) -> None:
        r = await self.exec(ctx, res, [self.tool(), "-a", "-u", "-g1", str(ctx.input_path)])
        for line in r.text.splitlines():
            if "Warning" in line or "Trailer" in line:
                res.finding("medium", line.strip())
            elif re.search(r"(?i)\b(comment|user comment|xp comment|description|thumbnail|gps position)\b", line) and len(line) > 30:
                res.finding("low", line.strip()[:200])
        res.summary = f"{len(r.text.splitlines())} tag lines"
        res.status = FOUND if res.findings else OK


@register
class Pngcheck(External):
    id, title, category, binary = "pngcheck", "pngcheck (chunk and CRC validation)", "Structure", "pngcheck"
    accepts = {"png"}

    async def run(self, ctx: Ctx, res: Result) -> None:
        r = await self.exec(ctx, res, [self.tool(), "-vtp7", str(ctx.input_path)])
        for line in r.text.splitlines():
            if "ERROR" in line or "additional data" in line or "CRC error" in line:
                res.finding("high", line.strip()[:200])
        res.summary = "problems found" if res.findings else "structure valid"
        res.status = FOUND if res.findings else OK


@register
class Binwalk(External):
    id, title, category, binary = "binwalk", "binwalk (signature scan + extraction)", "Structure", "binwalk"

    async def run(self, ctx: Ctx, res: Result) -> None:
        out = ctx.out_dir(self.id) / "extracted"
        r = await self.exec(ctx, res, [self.tool(), "-e", "-C", str(out), str(ctx.input_path)], timeout=config.TOOL_TIMEOUT)
        sigs = [l for l in r.text.splitlines() if re.match(r"^\s*\d+\s+0x[0-9A-Fa-f]+", l)]
        # offset 0 is the file's own type; anything else is embedded data
        extra = [l for l in sigs if not re.match(r"^\s*0\s+0x0\b", l)]
        if extra:
            res.finding("medium", f"binwalk reports {len(extra)} signature(s) beyond offset 0.")
        n = self.finish(ctx, res, out if out.exists() else None)
        if not out.exists():
            res.summary = f"{len(sigs)} signature(s)"


@register
class Foremost(External):
    id, title, category, binary = "foremost", "foremost (file carving)", "Structure", "foremost"

    async def run(self, ctx: Ctx, res: Result) -> None:
        out = ctx.out_dir(self.id) / "carved"       # foremost needs a non-existent/empty directory
        await self.exec(ctx, res, [self.tool(), "-o", str(out), "-i", str(ctx.input_path)])
        if out.exists():
            audit = out / "audit.txt"
            if audit.exists():
                audit.unlink()
            res.status = OK
            n = res.collect_dir(ctx, out, "carved by foremost")
            # foremost always re-carves the file's own type; flag only when something else turns up
            others = [f for f in res.files if f["type"] != ctx.kind and f["type"] != "empty"]
            for f in others[:10]:
                res.finding("medium", f"foremost carved {f['name']} ({f['type']}, {f['size']} bytes)")
            res.summary = f"{n} carved file(s)"
            res.status = FOUND if res.findings else OK
        else:
            res.summary = "nothing carved"
            res.status = OK


# ------------------------------------------------------------------ LSB / DCT stego tools
@register
class Zsteg(External):
    id, title, category, binary = "zsteg", "zsteg -a (original Ruby scanner)", "LSB", "zsteg"
    accepts = {"png", "bmp"}

    async def run(self, ctx: Ctx, res: Result) -> None:
        r = await self.exec(ctx, res, [self.tool(), "-a", "--no-color", str(ctx.input_path)], timeout=config.TOOL_TIMEOUT * 2)
        for line in r.text.splitlines():
            m = re.match(r"^(\S+)\s+\.\.\s+(.*)$", line.strip())
            if not m or m.group(2).startswith("[") or "nothing" in line:
                continue
            tag, desc = m.group(1), m.group(2)
            bits = re.match(r"b(\d+)", tag)
            nbits = int(bits.group(1)) if bits else None
            conf, score, key = None, None, None
            if desc.startswith("<wbStego"):
                # zsteg's wbStego detector fires on nearly any image; require a sane extension and size
                w = re.match(r'<wbStego size=(0x[0-9a-f]+|\d+), ext="([^"]*)"', desc)
                ext = w.group(2) if w else ""
                if w and re.fullmatch(r"[A-Za-z0-9]{1,4}", ext) and 0 < int(w.group(1), 0) <= ctx.size * 8:
                    conf, score, key = "high", 70, "wbstego"
            elif desc.startswith("zlib:"):
                # random data often "inflates" to binary garbage; real payloads show readable text or a file type
                if desc.count("\\x") <= 3 and not desc.startswith('zlib: data="\\'):
                    conf, score, key = "high", 90, desc[:60]
            elif desc.startswith(("<OpenStego", "<Camouflage")):
                conf, score, key = "high", 90, desc[:60]
            elif desc.startswith("file:") and re.search(
                    r"(?i)\b(PNG image|JPEG image|GIF image|Zip archive|gzip compressed|PDF document|7-zip|RAR archive|bzip2|XZ compressed|ELF|SQLite|Ogg data|RIFF|PE32|TIFF image|BMP image)", desc):
                conf, score, key = "high", 90, desc[:60]
            elif desc.startswith("text:"):
                body = desc[5:].strip().strip('"')
                sc = score_text(body, bits=nbits)
                letters = sum(c.isalpha() for c in body)
                flips = sum(1 for a, b in zip(body, body[1:]) if a.isalpha() and b.isalpha() and a.islower() != b.islower())
                short_ok = (nbits is not None and nbits <= 2 and len(body) >= 5 and len(set(body)) >= 4   # e.g. a bare password in the low bit
                            and letters >= 0.9 * len(body) and flips <= 2 and bigram_logprob(body) > -3.2)
                if sc.readable and (len(body) >= 12 or short_ok):
                    conf = "high" if (sc.value >= 80 and len(body) >= 12) else "medium"
                    score, key = sc.value + (10 if short_ok and len(body) < 12 else 0), "text:" + body[:40]
            if conf:
                res.finding(conf, f"{tag}: {desc[:160]}", score=score, key=key)
        res.summary = f"{len(res.findings)} candidate line(s)"
        if res.status != TIMEOUT:
            res.status = FOUND if res.findings else OK


@register
class Steghide(External):
    id, title, category, binary = "steghide", "steghide (info + extract)", "JPEG / BMP / WAV / AU", "steghide"
    accepts = {"jpeg", "bmp", "wav", "au"}
    needs_password = True

    async def run(self, ctx: Ctx, res: Result) -> None:
        exe = self.tool()
        out = ctx.out_dir(self.id)
        for pw in ctx.passwords:
            label = "supplied password" if pw else "empty password"
            res.write(f"--- trying {label}")
            info = await self.exec(ctx, res, [exe, "info", str(ctx.input_path), "-p", pw], stdin=b"y\n")
            m = re.search(r'embedded file "([^"]*)"', info.text)
            if "could not extract" in info.text or not m and "embedded" not in info.text:
                continue
            name = safe_name(m.group(1), "steghide_payload") if m else "steghide_payload"
            target = out / name
            ex = await self.exec(ctx, res, [exe, "extract", "-sf", str(ctx.input_path), "-xf", str(target), "-p", pw, "-f"])
            if ex.returncode == 0 and target.exists():
                res.finding("high", f"steghide extracted '{name}' using the {label}.")
                break
        self.finish(ctx, res)


@register
class Stegseek(External):
    id, title, category, binary = "stegseek", "stegseek --seed (detect steghide, passwordless extract)", "JPEG / BMP / WAV / AU", "stegseek"
    accepts = {"jpeg", "bmp", "wav", "au"}

    async def run(self, ctx: Ctx, res: Result) -> None:
        out = ctx.out_dir(self.id) / "payload.bin"
        r = await self.exec(ctx, res, [self.tool(), "--seed", "-f", str(ctx.input_path), str(out)], timeout=config.TOOL_TIMEOUT * 2)
        if re.search(r"(?i)found|embedded|extracting", r.text) and r.returncode == 0:
            res.finding("high", "stegseek detected a steghide embedding (needs the passphrase to extract; see output).")
            res.summary = "steghide data detected"
        self.finish(ctx, res)


@register
class Outguess(External):
    id, title, category, binary = "outguess", "OutGuess extract", "JPEG / BMP / WAV / AU", "outguess"
    accepts = {"jpeg"}
    needs_password = True

    async def run(self, ctx: Ctx, res: Result) -> None:
        out_dir = ctx.out_dir(self.id)
        src = out_dir / "input.jpg"                 # outguess picks its handler from the file extension
        shutil.copyfile(ctx.input_path, src)
        for i, pw in enumerate([ctx.password, None] if ctx.password else [None]):
            target = out_dir / f"outguess_{i}.bin"
            args = [self.tool()] + (["-k", pw] if pw else []) + ["-r", str(src), str(target)]
            await self.exec(ctx, res, args)
            if target.exists() and target.stat().st_size:
                data = target.read_bytes()[:4096]
                if identify(data) or (len(data) >= 8 and printable_ratio(data) > 0.95):
                    res.finding("high", f"OutGuess output looks like real data ({'with key' if pw else 'no key'}).")
                else:
                    target.unlink()
            elif target.exists():
                target.unlink()
        src.unlink(missing_ok=True)
        self.finish(ctx, res)


@register
class Jsteg(External):
    id, title, category, binary = "jsteg", "jsteg reveal (lukechampine/jsteg)", "JPEG / BMP / WAV / AU", "jsteg"
    accepts = {"jpeg"}

    async def run(self, ctx: Ctx, res: Result) -> None:
        r = await self.exec(ctx, res, [self.tool(), "reveal", str(ctx.input_path)], show=False)
        if r.returncode == 0 and r.stdout:
            res.save_bytes(ctx, "jsteg_payload.bin", r.stdout, "jsteg reveal")
            res.finding("high", f"jsteg revealed {len(r.stdout)} bytes.")
            res.write(f"$ jsteg reveal <input>\n{len(r.stdout)} bytes recovered")
        else:
            res.write(f"$ jsteg reveal <input>\n{r.text[:500] or '(no output)'}")
        res.status = FOUND if res.findings else OK
        res.summary = "payload recovered" if res.findings else "nothing"


@register
class OpenStego(External):
    id, title, category, binary = "openstego", "OpenStego randomlsb extract", "Password tools", "openstego"
    accepts = {"image"}
    needs_password = True

    def availability(self):
        if tool_path("openstego"):
            return True, ""
        if config.OPENSTEGO_JAR and Path(config.OPENSTEGO_JAR).is_file() and tool_path("java"):
            return True, ""
        if config.BROWSER:
            return False, "OpenStego is not in the browser build yet - run the local server (see the README) to use it"
        return False, "OpenStego not found (put `openstego` on PATH or set STEGLAB_OPENSTEGO_JAR to openstego.jar; needs Java)"

    def base(self) -> list:
        return [tool_path("openstego")] if tool_path("openstego") else [tool_path("java"), "-jar", config.OPENSTEGO_JAR]

    async def run(self, ctx: Ctx, res: Result) -> None:
        out = ctx.out_dir(self.id) / "extracted"
        out.mkdir(exist_ok=True)
        attempts = [(ctx.password, "AES128"), (ctx.password, "AES256")] if ctx.password else []
        attempts.append(("", None))     # unencrypted payload
        for pw, algo in attempts:
            args = self.base() + ["extract", "-a", "randomlsb", "-sf", str(ctx.input_path), "-xd", str(out)]
            if pw:
                args += ["-p", pw]
            if algo:
                args += ["--cryptalgo", algo]
            r = await self.exec(ctx, res, args, timeout=60)
            if "Extracted file" in r.text or any(out.iterdir()):
                res.finding("high", "OpenStego extracted a file" + (f" ({algo})" if algo else "") + ".")
                break
        self.finish(ctx, res, out)


@register
class Stegx(External):
    id, title, category, binary = "stegx", "StegX decode (needs the password)", "Password tools", "stegx"
    accepts = {"png"}
    needs_password = True

    async def run(self, ctx: Ctx, res: Result) -> None:
        if not ctx.password:
            res.summary = "needs a password"
            res.write("StegX hides data at password-derived positions with authenticated encryption; "
                      "nothing can be tested without the password. Supply one and run again.")
            res.status = OK
            return
        out = ctx.out_dir(self.id) / "decoded"
        out.mkdir(exist_ok=True)
        r = await self.exec(ctx, res, [self.tool(), "decode", "-i", str(ctx.input_path), "-d", str(out), "--password-stdin"],
                      stdin=(ctx.password + "\n").encode("utf-8"))
        self.finish(ctx, res, out, "decoded by StegX")


@register
class GraphicsMagick(External):
    id, title, category, binary = "gm_identify", "GraphicsMagick identify -verbose", "Overview", "gm"
    accepts = {"image"}

    async def run(self, ctx: Ctx, res: Result) -> None:
        await self.exec(ctx, res, [self.tool(), "identify", "-verbose", str(ctx.input_path)])
        res.summary = "image properties"
        res.status = OK
