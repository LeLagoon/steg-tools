"""Flask application: upload, poll, fetch files."""
from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file, send_from_directory

from . import config, encode
from .analyzers import ordered
from .filetype import IMAGE_KINDS, MIME, sniff
from .jobs import JobManager

SAFE_INLINE = {"image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp", "audio/wav", "audio/mpeg",
               "audio/ogg", "audio/flac", "text/plain"}


def create_app() -> Flask:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_MB * 1024 * 1024
    manager = JobManager()
    static_dir = Path(__file__).parent / "static"

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        # the bookmarkable steglab.html is opened from file:// (Origin "null"); allow only that, never "*"
        if request.headers.get("Origin") == "null":
            resp.headers["Access-Control-Allow-Origin"] = "null"
            resp.headers["Vary"] = "Origin"
        return resp

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error=f"File too large (limit {config.MAX_UPLOAD_MB} MB)."), 413

    @app.errorhandler(404)
    def not_found(_e):
        return jsonify(error="Not found."), 404

    @app.get("/")
    def index():
        return send_from_directory(static_dir, "index.html")

    @app.get("/favicon.svg")
    @app.get("/favicon.ico")
    def favicon():
        return send_from_directory(static_dir, "favicon.svg", mimetype="image/svg+xml")

    @app.get("/api/health")
    def health():
        return jsonify(status="ok")

    @app.get("/api/analyzers")
    def analyzers():
        out = []
        for a in ordered():
            ok, why = a.availability()
            out.append({"id": a.id, "title": a.title, "category": a.category, "accepts": sorted(a.accepts),
                        "needs_password": a.needs_password, "available": ok, "unavailable_reason": why,
                        "post_processing": a.post})
        return jsonify(analyzers=out)

    @app.post("/api/analyze")
    def analyze():
        f = request.files.get("file")
        if f is None or not f.filename:
            return jsonify(error="Attach a file in the 'file' form field."), 400
        password = request.form.get("password") or None
        if password and len(password) > 1024:
            return jsonify(error="Password too long."), 400
        deep = request.form.get("deep", "").lower() in ("1", "true", "on", "yes")
        try:
            job = manager.create(f.stream, f.filename, password, deep)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        return jsonify(job_id=job.id, status_url=f"/api/jobs/{job.id}"), 202

    @app.get("/api/encoders")
    def encoders():
        return jsonify(methods=encode.methods())

    @app.post("/api/encode")
    def encode_image():
        cover, secret = request.files.get("cover"), request.files.get("secret")
        if cover is None or not cover.filename:
            return jsonify(error="Choose a cover image."), 400
        if secret is not None and secret.filename:
            data, name = secret.read(), secret.filename
        else:
            data, name = request.form.get("text", "").encode("utf-8"), "message.txt"
        with tempfile.TemporaryDirectory(prefix="steglab-enc-") as d:
            out = encode.encode_sync(Path(d).resolve(), request.form.get("method", ""), cover.read(), cover.filename,
                                     data, name, request.form.get("password", ""))
        return app.response_class(out, status=400 if out.startswith('{"error"') else 200, mimetype="application/json")

    @app.get("/api/jobs/<job_id>")
    def job_status(job_id: str):
        job = manager.get(job_id)
        if job:
            return jsonify(manager.snapshot(job))
        d = manager.job_dir(job_id)
        if d and (d / "result.json").is_file():           # finished job from before a restart
            return jsonify(json.loads((d / "result.json").read_text()))
        abort(404)

    def _safe_file(job_id: str, rel: str) -> Path:
        d = manager.job_dir(job_id)
        if d is None:
            abort(404)
        p = (d / rel)
        try:
            resolved = p.resolve(strict=True)
        except (OSError, RuntimeError):
            abort(404)
        root = d.resolve()
        if p.is_symlink() or not resolved.is_file() or not resolved.is_relative_to(root):
            abort(404)
        if resolved.relative_to(root).parts[0] not in ("out", "input"):
            abort(404)
        return resolved

    def _serve(path: Path, name: str):
        kind = sniff(path) if path.stat().st_size else "unknown"
        mime = MIME.get(kind, "application/octet-stream")
        inline = mime in SAFE_INLINE
        resp = send_file(path, mimetype=mime, as_attachment=not inline, download_name=name, conditional=True)
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; img-src 'self'; media-src 'self'"
        return resp

    @app.get("/api/jobs/<job_id>/files/<path:rel>")
    def job_file(job_id: str, rel: str):
        p = _safe_file(job_id, rel)
        return _serve(p, p.name)

    @app.get("/api/jobs/<job_id>/input")
    def job_input(job_id: str):
        p = _safe_file(job_id, "input/original")
        job = manager.get(job_id)
        return _serve(p, job.ctx.original_name if job else "input")

    @app.get("/api/jobs/<job_id>/download")
    def job_download(job_id: str):
        job = manager.get(job_id)
        if not job or job.status != "done":
            abort(404)
        z = manager.build_zip(job)
        return send_file(z, mimetype="application/zip", as_attachment=True, download_name="recovered_files.zip")

    return app
