"""Glue for the serverless web build: runs inside Pyodide, inside a Web Worker.

JavaScript (worker.js) provides `steglabRunTool(name, args, files, cwd, stdin)` which executes a WebAssembly
tool and resolves to {code, stdout, stderr, files}. Everything here is plain Python so the analyzers are
exactly the ones the local server runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from . import config
from .util import CmdResult

_MAX_IN = 64 * 1024 * 1024


# ------------------------------------------------------------------ tools implemented in Python (run in this worker)
def _shims() -> None:
    """binwalk 2.x predates Python 3.12 (`imp`) and expects a Unix host (`pwd`, `grp`)."""
    import importlib.util
    import sys
    import types
    if "imp" not in sys.modules:
        imp = types.ModuleType("imp")

        def load_source(name, path):
            spec = importlib.util.spec_from_file_location(name, path)
            m = importlib.util.module_from_spec(spec)
            sys.modules[name] = m
            spec.loader.exec_module(m)
            return m
        imp.load_source = load_source
        sys.modules["imp"] = imp
    for n in ("pwd", "grp"):
        try:
            __import__(n)
        except ImportError:
            m = types.ModuleType(n)
            m.getpwuid = m.getpwnam = lambda *a: types.SimpleNamespace(pw_name="user", pw_uid=0, pw_gid=0, pw_dir="/tmp")
            sys.modules[n] = m


def _binwalk(args: list, cwd: Path, stdin: bytes | None) -> tuple[int, bytes, bytes]:
    """Signature scan with the real binwalk 2.3.4 engine. Extraction needs external unpackers, so it is skipped
    (the foremost / embedded-files analyzers carve instead)."""
    _shims()
    import binwalk
    path = str(args[-1])
    data = Path(path).read_bytes()
    inside: list = []                       # zlib data that PNG itself stores in these chunks is not "embedded" data
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 8 <= len(data):
            ln = int.from_bytes(data[pos:pos + 4], "big")
            if data[pos + 4:pos + 8] in (b"IDAT", b"zTXt", b"iTXt", b"iCCP"):
                inside.append((pos + 8, pos + 8 + ln))
            pos += 12 + ln
    rows = []
    for m in binwalk.scan(path, signature=True, quiet=True):
        for r in m.results:
            if getattr(r, "invalid", False):
                continue
            if r.description.startswith("Zlib") and any(a <= r.offset < b for a, b in inside):
                continue
            rows.append((r.offset, r.description))
    out = ["DECIMAL       HEXADECIMAL     DESCRIPTION", "-" * 80]
    out += [f"{off:<13d} 0x{off:<13X} {desc}" for off, desc in rows]
    return 0, ("\n".join(out) + "\n").encode(), b""


def _stegx(args: list, cwd: Path, stdin: bytes | None) -> tuple[int, bytes, bytes]:
    import contextlib
    import io
    import sys
    from stegx import cli, kdf
    import js
    from pyodide.ffi import to_js

    def _argon2(secret, salt, time_cost, memory_cost, parallelism, hash_len, type=None):
        return js.steglabArgon2(to_js(bytes(secret)), to_js(bytes(salt)), time_cost, memory_cost, parallelism, hash_len).to_py().tobytes()
    kdf.hash_secret_raw = _argon2
    out, err = io.StringIO(), io.StringIO()
    old_argv, old_in = sys.argv, sys.stdin
    sys.argv = ["stegx"] + [str(a) for a in args]
    sys.stdin = io.StringIO((stdin or b"").decode("utf-8", "replace"))
    code = 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main()
                code = rc if isinstance(rc, int) else 0
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    finally:
        sys.argv, sys.stdin = old_argv, old_in
    return code, out.getvalue().encode(), err.getvalue().encode()


def _openstego(args: list, cwd: Path, stdin: bytes | None) -> tuple[int, bytes, bytes]:
    """Stand-in for `openstego extract -a randomlsb -sf IMG -xd DIR [-p PW] [--cryptalgo A]` (pure-Python port)."""
    from . import openstego_py
    a = [str(x) for x in args]

    def opt(flag: str) -> str:
        return a[a.index(flag) + 1] if flag in a and a.index(flag) + 1 < len(a) else ""

    src, outdir, pw = opt("-sf"), opt("-xd"), opt("-p")
    try:
        name, data = openstego_py.extract(Path(src).read_bytes(), pw)
    except openstego_py.OpenStegoError as e:
        return 1, b"", f"OpenStego: {e}\n".encode()
    except Exception as e:  # unreadable image etc.
        return 1, b"", f"OpenStego: {e}\n".encode()
    name = Path(name).name or "extracted.bin"
    Path(outdir).mkdir(parents=True, exist_ok=True)
    (Path(outdir) / name).write_bytes(data)
    return 0, f"Extracted file: {name}\n".encode(), b""


PY_TOOLS = {"binwalk": _binwalk, "stegx": _stegx, "openstego": _openstego}


async def run_tool(name: str, args: list, cwd: Path, stdin: bytes | None) -> CmdResult:
    if name in PY_TOOLS:
        t0 = time.monotonic()
        try:
            code, out, err = PY_TOOLS[name](args[1:], cwd, stdin)
        except Exception as e:  # noqa: BLE001
            code, out, err = 1, b"", f"{name} failed: {type(e).__name__}: {e}".encode()
        return CmdResult(list(args), code, out, err, False, time.monotonic() - t0)
    import js
    from pyodide.ffi import to_js
    t0 = time.monotonic()
    files = {}
    for a in args[1:]:
        a = str(a)
        if a.startswith("/") and os.path.isfile(a) and os.path.getsize(a) <= _MAX_IN:
            files[a] = Path(a).read_bytes()
    payload = to_js({"args": [str(a) for a in args[1:]], "files": files, "cwd": str(cwd),
                     "stdin": stdin or b""}, dict_converter=js.Object.fromEntries, create_pyproxies=False)
    r = (await js.steglabRunTool(name, payload)).to_py()
    root = os.path.realpath(str(cwd.parents[1]))               # <job>/out/<id> -> <job>
    for path, data in (r.get("files") or {}).items():          # files the tool wrote
        real = os.path.realpath(path)
        if real.startswith(root + os.sep):
            os.makedirs(os.path.dirname(real), exist_ok=True)
            Path(real).write_bytes(bytes(data))
    return CmdResult(list(args), r.get("code"), bytes(r.get("stdout") or b""), bytes(r.get("stderr") or b""),
                     bool(r.get("timed_out")), time.monotonic() - t0)


# ------------------------------------------------------------------ job protocol (called from worker.js)
_JOBS: dict = {}


def begin(tools: list, job_id: str, name: str, data: bytes, password: str, deep: bool) -> str:
    """Create the job directory + context in this worker and return the plan (JSON)."""
    from .analyzers import ordered
    from .filetype import sniff
    from .model import Ctx
    from .util import safe_name
    if hasattr(data, "to_py"):
        data = data.to_py()
    data = bytes(data)
    _set_tools(tools)
    d = config.DATA_DIR / "jobs" / job_id
    (d / "input").mkdir(parents=True, exist_ok=True)
    inp = d / "input" / "original"
    inp.write_bytes(data)
    kind = sniff(inp)
    ctx = Ctx(job_dir=d, input_path=inp, original_name=safe_name(name, "upload"), kind=kind, size=len(data),
              password=password or None, deep=bool(deep))
    _JOBS[job_id] = ctx
    plan = []
    for order, an in enumerate(ordered()):
        applies = an.applies(kind) or an.post
        ok, why = an.availability() if applies else (True, "")
        plan.append({"id": an.id, "title": an.title, "category": an.category, "order": order,
                     "needs_password": an.needs_password, "applies": bool(applies), "available": ok, "why": why,
                     "post": bool(an.post)})
    return json.dumps({"kind": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                       "name": ctx.original_name, "plan": plan})


def encoders(tools: list) -> str:
    from .encode import methods
    _set_tools(tools)
    return json.dumps(methods())


def _set_tools(tools) -> None:
    config.BROWSER_TOOLS.clear()
    config.BROWSER_TOOLS.update(list(tools))
    config.BROWSER_TOOLS.update(PY_TOOLS)


async def encode(tools: list, method: str, cover, cover_name: str, secret, secret_name: str, password: str) -> str:
    import shutil
    import tempfile
    from .encode import encode_json
    _set_tools(tools)
    cover = bytes(cover.to_py() if hasattr(cover, "to_py") else cover)
    secret = bytes(secret.to_py() if hasattr(secret, "to_py") else secret)
    d = Path(os.path.realpath(tempfile.mkdtemp(prefix="steglab-enc-")))
    try:
        return await encode_json(d, method, cover, cover_name, secret, secret_name, password)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def adopt(job_id: str, name: str, data: bytes, password: str, deep: bool, tools: list) -> str:
    """Another worker joins an existing job (same input)."""
    return begin(tools, job_id, name, data, password, deep)


def sync_files(job_id: str, files: dict) -> None:
    """Write recovered files produced in other workers (needed by the post-processing analyzers)."""
    ctx = _JOBS[job_id]
    root = os.path.realpath(str(ctx.job_dir))
    if hasattr(files, "to_py"):
        files = files.to_py()
    for rel, data in files.items():
        p = os.path.realpath(os.path.join(root, rel))
        if p.startswith(root + os.sep):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            Path(p).write_bytes(bytes(data))


async def run_analyzer(job_id: str, analyzer_id: str, siblings_json: str) -> str:
    """Run one analyzer; return {result, files: [rel paths]} as JSON (file bytes are read by JS from the FS)."""
    import inspect
    import traceback
    from PIL import UnidentifiedImageError
    from .analyzers import ordered
    from .model import ERROR, FOUND, OK, PENDING, RUNNING, SKIPPED, Result
    ctx = _JOBS[job_id]
    an = next(a for a in ordered() if a.id == analyzer_id)
    res = Result(id=an.id, title=an.title, category=an.category, order=0, needs_password=an.needs_password)
    sibs = []
    for d in json.loads(siblings_json or "[]"):
        r = Result(id=d["id"], title=d["title"], category=d["category"], order=d["order"])
        r.files = d.get("files", [])
        sibs.append(r)
    ctx.siblings = sibs
    before = _listing(ctx.job_dir)
    t0 = time.monotonic()
    res.status = RUNNING
    try:
        out = an.run(ctx, res)
        if inspect.isawaitable(out):
            await out
        if res.status in (PENDING, RUNNING):
            res.status = FOUND if res.findings else OK
    except UnidentifiedImageError:
        res.status = SKIPPED
        res.summary = "Image could not be decoded (damaged header?) - see the PNG structure / repaired copies"
    except Exception as e:  # noqa: BLE001
        res.status = ERROR
        res.error = f"{type(e).__name__}: {e}".replace(str(ctx.job_dir), "<job>")[:500]
        res.summary = "analyzer failed"
        print(traceback.format_exc())
    res.duration = time.monotonic() - t0
    res.final = True
    new = sorted(p for p in _listing(ctx.job_dir) if p not in before)
    return json.dumps({"result": res.to_dict(), "files": new})


def _listing(root: Path) -> set:
    out = set()
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            out.add(os.path.relpath(os.path.join(dp, f), root))
    return out


def snapshot(job_id: str, status: str, created: float, finished: float | None, rows_json: str) -> str:
    """Build the same snapshot the server API returns. rows: per-analyzer result dicts collected by the page."""
    from .snapshot import build_snapshot
    from .util import sha256_file
    ctx = _JOBS[job_id]
    meta = {"job_id": job_id, "status": status, "created": created, "finished": finished, "name": ctx.original_name,
            "kind": ctx.kind, "size": ctx.size, "sha256": sha256_file(ctx.input_path),
            "password_provided": bool(ctx.password), "deep": ctx.deep, "job_dir": str(ctx.job_dir)}
    return json.dumps(build_snapshot(meta, json.loads(rows_json), lambda rel: "@f/" + rel))


def forget(job_id: str) -> None:
    ctx = _JOBS.pop(job_id, None)
    if ctx:
        ctx.password = None
        import shutil
        shutil.rmtree(ctx.job_dir, ignore_errors=True)
