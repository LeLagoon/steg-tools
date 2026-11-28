"""Test helper: submit a file through the real Flask API and wait for the finished job."""
from __future__ import annotations

import io
import os
import tempfile
import time
from pathlib import Path

os.environ.setdefault("STEGLAB_DATA_DIR", tempfile.mkdtemp(prefix="steglab-test-"))

from steglab.app import create_app  # noqa: E402

_app = create_app()
client = _app.test_client()


def analyze(path: Path, password: str | None = None, deep: bool = False, timeout: float = 240) -> dict:
    data = {"file": (io.BytesIO(path.read_bytes()), path.name)}
    if password:
        data["password"] = password
    if deep:
        data["deep"] = "1"
    r = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert r.status_code == 202, r.get_data(as_text=True)
    job_id = r.get_json()["job_id"]
    t0 = time.time()
    while time.time() - t0 < timeout:
        snap = client.get(f"/api/jobs/{job_id}").get_json()
        if snap["status"] == "done":
            return snap
        time.sleep(0.2)
    raise TimeoutError(job_id)


def result(snap: dict, analyzer_id: str) -> dict:
    return next(r for r in snap["results"] if r["id"] == analyzer_id)


def fetch(snap: dict, url: str) -> bytes:
    r = client.get(url)
    assert r.status_code == 200, (url, r.status_code)
    return r.get_data()
