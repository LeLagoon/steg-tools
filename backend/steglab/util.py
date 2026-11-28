"""Shared helpers: safe names, hashing, entropy, and a hardened subprocess runner."""
from __future__ import annotations

import hashlib
import math
import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from . import config

_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def safe_name(name: str, default: str = "file") -> str:
    """Reduce an untrusted file name to a harmless basename."""
    name = os.path.basename(str(name).replace("\\", "/"))
    name = _SAFE_RE.sub("_", name).strip("._")
    return (name or default)[:96]


def unique_path(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    name = safe_name(name)
    p = directory / name
    if not p.exists():
        return p
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    for i in range(1, 10_000):
        cand = directory / (f"{stem}_{i}.{ext}" if ext else f"{stem}_{i}")
        if not cand.exists():
            return cand
    raise FileExistsError(name)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def cap_text(text: str, limit: int = config.MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [truncated, {len(text) - limit} more characters]"


@dataclass
class CmdResult:
    args: list
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    duration: float

    @property
    def text(self) -> str:
        return ANSI_RE.sub("", (self.stdout + b"\n" + self.stderr).decode("utf-8", "replace")).strip()


def run_cmd(args: list[str], cwd: Path | None = None, timeout: int | None = None,
            stdin: bytes | None = None, secrets: tuple[str, ...] = ()) -> CmdResult:
    """Run a command without a shell, in its own process group, with a hard timeout.

    `secrets` are only used by callers to redact; the runner itself never logs args.
    """
    timeout = timeout or config.TOOL_TIMEOUT
    start = time.monotonic()
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(cwd or Path.cwd()), "LANG": "C.UTF-8",
           "JAVA_TOOL_OPTIONS": "-Djava.awt.headless=true"}
    proc = subprocess.Popen(
        [str(a) for a in args], cwd=str(cwd) if cwd else None, env=env,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    timed_out = False
    try:
        out, err = proc.communicate(input=stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
    cap = 8 * 1024 * 1024
    return CmdResult(list(args), proc.returncode, out[:cap], err[:cap], timed_out,
                     time.monotonic() - start)


def redact(text: str, secrets) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "****")
    return text
