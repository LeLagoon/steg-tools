"""Post-processing: open ZIP archives that other analyzers recovered (tries the password), recursively."""
from __future__ import annotations

import bz2
import gzip
import lzma
import zipfile
from pathlib import Path

from .. import config
from ..model import FOUND, OK, Ctx, Result
from ..util import safe_name, unique_path
from .base import Analyzer, register


@register
class ArchiveExpander(Analyzer):
    id, title, category = "archives", "Recovered archives (ZIP / gzip / bz2 / xz)", "Recovered files"
    post = True

    def run(self, ctx: Ctx, res: Result) -> None:
        out = ctx.out_dir(self.id)
        seen_hashes = set()
        queue = []
        for r in ctx.siblings:
            for f in r.files:
                if f["type"] in ("zip", "gzip", "xz") or f["name"].endswith(".bz2"):
                    queue.append((f, 0))
        budget = config.MAX_EXTRACTED_BYTES
        while queue:
            entry, depth = queue.pop(0)
            if entry["sha256"] in seen_hashes or depth >= config.MAX_ARCHIVE_DEPTH:
                continue
            seen_hashes.add(entry["sha256"])
            src = ctx.job_dir / entry["path"]
            if not src.is_file() or src.is_symlink():
                continue
            try:
                new = (self._zip(ctx, res, src, entry, out, budget) if entry["type"] == "zip"
                       else self._stream(ctx, res, src, entry, out, budget))
            except Exception as e:  # noqa: BLE001
                res.write(f"{entry['name']}: could not be opened ({type(e).__name__}: {e})")
                continue
            for nf in new:
                budget -= nf["size"]
                if nf["type"] in ("zip", "gzip", "xz"):
                    queue.append((nf, depth + 1))
        res.summary = f"{len(res.files)} file(s) extracted from archives" if res.files else "no archives to open"
        res.status = FOUND if res.files else OK

    def _zip(self, ctx, res, src: Path, entry, out: Path, budget: int):
        new = []
        with zipfile.ZipFile(src) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()][:config.MAX_EXTRACTED_FILES]
            encrypted = [i for i in infos if i.flag_bits & 0x1]
            pwd = None
            if encrypted:
                for cand in ctx.passwords:
                    try:
                        zf.setpassword(cand.encode("utf-8") if cand else b"")
                        with zf.open(encrypted[0]) as fh:
                            fh.read(16)
                        pwd = cand
                        break
                    except (RuntimeError, zipfile.BadZipFile, NotImplementedError) as e:
                        if isinstance(e, NotImplementedError) or "compression method" in str(e):
                            res.finding("medium", f"{entry['name']}: uses an unsupported ZIP encryption (likely WinZip AES); extract it manually.")
                            return new
                else:
                    res.finding("high", f"{entry['name']} is password-protected and the supplied password"
                                        f"{'' if ctx.password else ' (none given)'} did not open it.")
                    return new
                res.write(f"{entry['name']}: opened with {'the supplied password' if pwd else 'an empty password'}.")
            total = 0
            for info in infos:
                if info.file_size > budget - total:
                    res.finding("low", f"{entry['name']}: member '{info.filename}' skipped (size cap).")
                    continue
                with zf.open(info) as fh:
                    data = fh.read(info.file_size + 1)
                if len(data) > info.file_size:
                    continue
                total += len(data)
                path = unique_path(out, safe_name(info.filename, "member"))
                path.write_bytes(data)
                f = res.add_file(ctx, path, f"from {entry['name']}", source=f"archive {entry['name']}")
                if f:
                    new.append(f)
        if new:
            res.finding("high", f"Extracted {len(new)} file(s) from {entry['name']}.")
        return new

    def _stream(self, ctx, res, src: Path, entry, out: Path, budget: int):
        opener = {"gzip": gzip.open, "xz": lzma.open}.get(entry["type"], bz2.open)
        with opener(src, "rb") as fh:
            data = fh.read(min(budget, 64 * 1024 * 1024) + 1)
        if len(data) > budget:
            res.finding("low", f"{entry['name']}: decompressed size exceeds the cap.")
            return []
        stem = entry["name"].rsplit(".", 1)[0] or "decompressed"
        path = unique_path(out, safe_name(stem + ".out"))
        path.write_bytes(data)
        f = res.add_file(ctx, path, f"decompressed {entry['name']}", source=f"decompressed {entry['name']}")
        if f:
            res.finding("high", f"Decompressed {entry['name']} ({len(data)} bytes).")
        return [f] if f else []
