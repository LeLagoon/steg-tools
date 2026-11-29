"""Turn per-analyzer results into the JSON the UI renders. Shared by the local server and the web build."""
from __future__ import annotations

from .filetype import MIME

CONF_RANK = {"high": 0, "medium": 1, "low": 2}
_STATUSES = ("found", "ok", "skipped", "not_installed", "error", "timeout")


def build_snapshot(meta: dict, rows: list, url, input_url: str = "@f/input/original") -> dict:
    """meta: job_id,status,created,finished,name,kind,size,sha256,password_provided,deep,job_dir.
    rows: one dict per analyzer (Result.to_dict() plus final=True, or a pending/running stub with final=False)."""
    results, highlights, recovered, analysis_images = [], [], [], []
    seen_hash = {meta["sha256"]}
    job_dir = meta["job_dir"]
    scrub = lambda t: t.replace(job_dir, "<job>") if isinstance(t, str) else t   # never leak local paths
    for d in rows:
        if not d.get("final"):
            results.append({k: d[k] for k in ("id", "title", "category", "order", "needs_password", "status")})
            continue
        d = {k: v for k, v in d.items() if k != "final"}
        d["output"] = scrub(d["output"])
        d["findings"] = [{**f, "text": scrub(f.get("text", ""))} for f in d["findings"]]
        for f in d["files"]:
            f["url"] = url(f["path"])
        for im in d["images"]:
            im["url"] = url(im["path"])
            analysis_images.append({**im, "analyzer": d["id"], "analyzer_title": d["title"]})
        results.append(d)
        groups: dict = {}
        for fnd in d["findings"]:
            k = fnd.get("key")
            if k and k in groups:                      # same payload seen on another bit/channel combination
                groups[k]["variants"] = groups[k].get("variants", 1) + 1
                continue
            item = {"analyzer": d["id"], "title": d["title"], "order": d["order"], **fnd}
            if k:
                groups[k] = item
            highlights.append(item)
        for f in d["files"]:
            if f["sha256"] in seen_hash or f["type"] == "empty":
                continue
            seen_hash.add(f["sha256"])
            recovered.append(f)
    highlights.sort(key=lambda h: (CONF_RANK.get(h["confidence"], 3), -h.get("score", 50), h["order"]))
    done = sum(1 for d in rows if d.get("final"))
    kind = meta["kind"]
    return {
        "job_id": meta["job_id"], "status": meta["status"], "created": meta["created"], "finished": meta["finished"],
        "input": {"name": meta["name"], "type": kind, "size": meta["size"], "sha256": meta["sha256"],
                  "mime": MIME.get(kind, "application/octet-stream"), "url": input_url},
        "options": {"password_provided": meta["password_provided"], "deep": meta["deep"]},
        "progress": {"done": done, "total": len(rows)},
        "counts": {s: sum(1 for d in rows if d.get("final") and d["status"] == s) for s in _STATUSES},
        "highlights": highlights,
        "gallery": {"recovered_images": [f for f in recovered if f["is_image"]], "analysis_images": analysis_images},
        "recovered_files": recovered,
        "results": results,
    }
