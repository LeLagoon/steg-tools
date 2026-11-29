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


async def run_tool(name: str, args: list, cwd: Path, stdin: bytes | None) -> CmdResult:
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
    config.BROWSER_TOOLS.clear()
    config.BROWSER_TOOLS.update(list(tools))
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
