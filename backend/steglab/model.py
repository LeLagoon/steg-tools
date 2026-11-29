"""Data model shared by all analyzers."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from . import config
from .filetype import IMAGE_KINDS, sniff
from .util import cap_text, safe_name, sha256_file, unique_path

# Result statuses
PENDING, RUNNING = "pending", "running"
FOUND = "found"                # something worth looking at
OK = "ok"                      # ran, nothing notable
SKIPPED = "skipped"            # not applicable to this file type
MISSING = "not_installed"      # external tool absent
ERROR, TIMEOUT = "error", "timeout"
FINISHED = {FOUND, OK, SKIPPED, MISSING, ERROR, TIMEOUT}


@dataclass
class Ctx:
    job_dir: Path
    input_path: Path
    original_name: str
    kind: str
    size: int
    password: str | None = None
    deep: bool = False
    siblings: list = field(default_factory=list)   # all Results, for post-processing analyzers

    def out_dir(self, analyzer_id: str) -> Path:
        d = self.job_dir / "out" / analyzer_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def rel(self, path: Path) -> str:
        return path.resolve().relative_to(self.job_dir.resolve()).as_posix()

    @property
    def passwords(self) -> list[str]:
        """Passwords to try, in order: the user's, then the empty password."""
        return [self.password, ""] if self.password else [""]


@dataclass
class Result:
    id: str
    title: str
    category: str
    order: int
    needs_password: bool = False
    status: str = PENDING
    summary: str = ""
    output: str = ""
    findings: list = field(default_factory=list)   # {confidence, text}
    images: list = field(default_factory=list)     # visual analysis output
    files: list = field(default_factory=list)      # recovered / carved files
    duration: float = 0.0
    error: str = ""
    final: bool = False     # set once the runner has published this result

    def finding(self, confidence: str, text: str, score: int | None = None, key: str | None = None) -> None:
        """score: 0-100 ranking within a confidence level. key: findings with the same key collapse into one."""
        f = {"confidence": confidence, "text": text}
        if score is not None:
            f["score"] = score
        if key:
            f["key"] = key
        self.findings.append(f)

    def write(self, text: str) -> None:
        self.output = cap_text((self.output + "\n" + text).strip() if self.output else text)

    def add_image(self, ctx: Ctx, path: Path, label: str) -> None:
        self.images.append({"label": label, "path": ctx.rel(path)})

    def add_file(self, ctx: Ctx, path: Path, note: str = "", source: str = "") -> dict | None:
        if path.is_symlink() or not path.is_file():
            return None
        if len(self.files) >= config.MAX_EXTRACTED_FILES:
            return None
        kind = sniff(path) if path.stat().st_size else "empty"
        entry = {"name": path.name, "path": ctx.rel(path), "size": path.stat().st_size,
                 "sha256": sha256_file(path), "type": kind, "is_image": kind in IMAGE_KINDS,
                 "note": note, "source": source or self.title, "analyzer": self.id}
        if kind == "text":
            entry["preview"] = path.read_bytes()[:400].decode("utf-8", "replace")
        self.files.append(entry)
        return entry

    def save_bytes(self, ctx: Ctx, name: str, data: bytes, note: str = "") -> dict | None:
        path = unique_path(ctx.out_dir(self.id), name)
        path.write_bytes(data)
        return self.add_file(ctx, path, note)

    def collect_dir(self, ctx: Ctx, directory: Path, note: str = "") -> int:
        """Register regular files produced by an external tool; ignore symlinks and escapes."""
        n, total = 0, 0
        root = directory.resolve()
        for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                try:
                    if p.is_symlink() or not p.resolve().is_relative_to(root):
                        continue
                    total += p.stat().st_size
                except OSError:
                    continue
                if total > config.MAX_EXTRACTED_BYTES:
                    self.finding("low", "Extraction output truncated (size cap reached).")
                    return n
                if self.add_file(ctx, p, note):
                    n += 1
        return n

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "category": self.category, "order": self.order,
                "needs_password": self.needs_password, "status": self.status, "summary": self.summary,
                "output": self.output, "findings": list(self.findings), "images": list(self.images),
                "files": list(self.files), "duration": round(self.duration, 2), "error": self.error}


def safe_stem(name: str) -> str:
    return safe_name(Path(name).stem, "payload")
