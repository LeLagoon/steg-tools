"""Print a compact report for one or more files: python tests/show.py FILE [--pw X] [--deep]"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import analyze  # noqa: E402

args = sys.argv[1:]
pw = args[args.index("--pw") + 1] if "--pw" in args else None
deep = "--deep" in args
for f in [a for a in args if not a.startswith("--") and a != pw]:
    t = time.time()
    snap = analyze(Path(f), pw, deep)
    print(f"\n=== {Path(f).name}  [{snap['input']['type']}]  {time.time() - t:.1f}s  counts={snap['counts']}")
    for r in snap["results"]:
        if r["status"] in ("skipped", "not_installed"):
            continue
        print(f"  {r['status']:<9} {r['id']:<16} {r['summary'][:70]}  ({r['duration']}s)" + (f"  ERROR {r['error']}" if r["error"] else ""))
    print("  -- highlights:")
    for h in snap["highlights"]:
        if h["confidence"] != "low":
            print(f"   [{h['confidence']}] {h['analyzer']}: {h['text'][:150]}")
    print("  -- recovered:", [(f['name'], f['type'], f['size']) for f in snap["recovered_files"]][:8])
    print("  -- gallery recovered images:", [f['name'] for f in snap["gallery"]["recovered_images"]],
          "analysis images:", len(snap["gallery"]["analysis_images"]))
