"""Job lifecycle: create, run analyzers in parallel, publish results progressively, compile output."""
from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
import shutil
import threading
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from PIL import UnidentifiedImageError

from . import config
from .analyzers import ordered
from .filetype import MIME, groups_for, sniff
from .model import (ERROR, FINISHED, FOUND, MISSING, OK, PENDING, RUNNING, SKIPPED, TIMEOUT, Ctx, Result)
from .snapshot import CONF_RANK, build_snapshot
from .util import safe_name, sha256_file

log = logging.getLogger("steglab")
JOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")


class Job:
    def __init__(self, job_id: str, directory: Path, ctx: Ctx, plan: list, input_sha: str):
        self.id = job_id
        self.dir = directory
        self.ctx = ctx
        self.plan = plan                      # [(analyzer, Result)] in display order
        self.results = [r for _, r in plan]
        self.status = "queued"
        self.created = time.time()
        self.finished: float | None = None
        self.input_sha = input_sha
        self.password_provided = bool(ctx.password)
        self.lock = threading.RLock()
        self.started: dict[str, float] = {}
        ctx.siblings = self.results


class JobManager:
    def __init__(self) -> None:
        self.root = config.DATA_DIR / "jobs"
        self.root.mkdir(parents=True, exist_ok=True)
        self.jobs: dict[str, Job] = {}
        self.pool = ThreadPoolExecutor(max_workers=config.MAX_CONCURRENT_JOBS, thread_name_prefix="job")
        self.lock = threading.Lock()

    # ------------------------------------------------------------ create
    def create(self, stream, filename: str, password: str | None, deep: bool) -> Job:
        self.cleanup()
        job_id = uuid.uuid4().hex
        directory = self.root / job_id
        (directory / "input").mkdir(parents=True)
        input_path = directory / "input" / "original"
        with open(input_path, "wb") as f:
            shutil.copyfileobj(stream, f, 1 << 20)
        size = input_path.stat().st_size
        if size == 0:
            shutil.rmtree(directory, ignore_errors=True)
            raise ValueError("The uploaded file is empty.")
        kind = sniff(input_path)
        ctx = Ctx(job_dir=directory, input_path=input_path, original_name=safe_name(filename, "upload"),
                  kind=kind, size=size, password=password or None, deep=deep)
        plan = []
        for order, an in enumerate(ordered()):
            res = Result(id=an.id, title=an.title, category=an.category, order=order, needs_password=an.needs_password)
            if not an.applies(kind) and not an.post:
                res.status, res.summary, res.final = SKIPPED, f"Not applicable to {kind} files", True
            else:
                ok, why = an.availability()
                if not ok:
                    res.status, res.summary, res.final = MISSING, why, True
            plan.append((an, res))
        job = Job(job_id, directory, ctx, plan, sha256_file(input_path))
        with self.lock:
            self.jobs[job_id] = job
        self.pool.submit(self._run_job, job)
        return job

    def get(self, job_id: str) -> Job | None:
        if not JOB_ID_RE.match(job_id):
            return None
        with self.lock:
            return self.jobs.get(job_id)

    def job_dir(self, job_id: str) -> Path | None:
        if not JOB_ID_RE.match(job_id):
            return None
        d = self.root / job_id
        return d if d.is_dir() else None

    # ------------------------------------------------------------ run
    def _run_job(self, job: Job) -> None:
        job.status = "running"
        try:
            runnable = [(a, r) for a, r in job.plan if not r.final and not a.post]
            pool = ThreadPoolExecutor(max_workers=config.WORKERS_PER_JOB, thread_name_prefix=f"an-{job.id[:6]}")
            for a, r in runnable:
                pool.submit(self._run_one, job, a, r)
            while not all(r.final for _, r in runnable):
                time.sleep(0.2)
                now = time.monotonic()
                for a, r in runnable:
                    t0 = job.started.get(r.id)
                    if not r.final and t0 and now - t0 > config.ANALYZER_TIMEOUT:
                        with job.lock:
                            if not r.final:
                                r.status, r.error, r.final = TIMEOUT, f"Exceeded {config.ANALYZER_TIMEOUT}s and was abandoned.", True
                                r.summary = "timed out"
                                r.duration = now - t0
            pool.shutdown(wait=False)
            for a, r in job.plan:
                if a.post and not r.final:
                    self._run_one(job, a, r)
        except Exception:  # noqa: BLE001
            log.exception("job %s failed", job.id)
        finally:
            job.ctx.password = None            # never keep the password around
            job.status = "done"
            job.finished = time.time()
            try:
                (job.dir / "result.json").write_text(json.dumps(self.snapshot(job)))
            except OSError:
                log.exception("could not persist result for %s", job.id)

    def _run_one(self, job: Job, analyzer, res: Result) -> None:
        res.status = RUNNING
        job.started[res.id] = t0 = time.monotonic()
        try:
            out = analyzer.run(job.ctx, res)
            if inspect.isawaitable(out):          # external-tool wrappers are coroutines (so the web build can await JS tools)
                asyncio.run(out)
            if res.status in (PENDING, RUNNING):
                res.status = FOUND if res.findings else OK
        except UnidentifiedImageError:
            res.status = SKIPPED
            res.summary = "Image could not be decoded (damaged header?) - see the PNG structure / repaired copies"
        except Exception as e:  # noqa: BLE001
            log.exception("analyzer %s crashed", analyzer.id)
            res.status = ERROR
            res.error = f"{type(e).__name__}: {e}".replace(str(job.dir), "<job>")[:500]
            res.summary = "analyzer failed"
        finally:
            with job.lock:
                if not res.final:         # the watchdog may already have published a timeout
                    res.duration = time.monotonic() - t0
                    res.final = True

    # ------------------------------------------------------------ output
    def url(self, job: Job, rel: str) -> str:
        return f"/api/jobs/{job.id}/files/" + "/".join(quote(p) for p in rel.split("/"))

    def snapshot(self, job: Job) -> dict:
        rows = []
        for r in job.results:
            rows.append(r.to_dict() | {"final": True} if r.final else
                        {"id": r.id, "title": r.title, "category": r.category, "order": r.order,
                         "needs_password": r.needs_password, "final": False,
                         "status": RUNNING if r.status == RUNNING else PENDING})
        meta = {"job_id": job.id, "status": job.status, "created": job.created, "finished": job.finished,
                "name": job.ctx.original_name, "kind": job.ctx.kind, "size": job.ctx.size, "sha256": job.input_sha,
                "password_provided": job.password_provided, "deep": job.ctx.deep, "job_dir": str(job.dir)}
        return build_snapshot(meta, rows, lambda rel: self.url(job, rel), input_url=f"/api/jobs/{job.id}/input")

    def build_zip(self, job: Job) -> Path:
        snap = self.snapshot(job)
        out = job.dir / "recovered_files.zip"
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for i, f in enumerate(snap["recovered_files"]):
                p = job.dir / f["path"]
                if p.is_file() and not p.is_symlink():
                    zf.write(p, f"{i:03d}_{safe_name(f['name'])}")
        return out

    # ------------------------------------------------------------ housekeeping
    def cleanup(self) -> None:
        cutoff = time.time() - config.JOB_TTL_MIN * 60
        for d in self.root.iterdir():
            try:
                if d.is_dir() and d.stat().st_mtime < cutoff:
                    with self.lock:
                        j = self.jobs.get(d.name)
                        if j and j.status != "done":
                            continue
                        self.jobs.pop(d.name, None)
                    shutil.rmtree(d, ignore_errors=True)
            except OSError:
                pass
