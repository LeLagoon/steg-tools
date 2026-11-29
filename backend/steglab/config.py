"""Runtime configuration, all overridable through environment variables."""
import os
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


import sys

BROWSER = sys.platform == "emscripten"                  # running inside Pyodide (the serverless web build)
BROWSER_TOOLS: set[str] = set()                         # tools the page's JS side provides (filled at startup)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("STEGLAB_DATA_DIR", "/tmp/steglab" if BROWSER else BASE_DIR / "data")).resolve()
MAX_UPLOAD_MB = _int("STEGLAB_MAX_UPLOAD_MB", 50)
JOB_TTL_MIN = _int("STEGLAB_JOB_TTL_MIN", 120)
TOOL_TIMEOUT = _int("STEGLAB_TOOL_TIMEOUT", 90)          # seconds per external command
ANALYZER_TIMEOUT = _int("STEGLAB_ANALYZER_TIMEOUT", 240)  # hard cap per analyzer
MAX_CONCURRENT_JOBS = _int("STEGLAB_MAX_JOBS", 2)
WORKERS_PER_JOB = _int("STEGLAB_WORKERS", 6)
MAX_PIXELS = _int("STEGLAB_MAX_PIXELS", 60_000_000)
MAX_OUTPUT_CHARS = 60_000          # text kept per analyzer
MAX_EXTRACTED_FILES = 400          # per analyzer
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 2

# Optional explicit paths to external tools, e.g. STEGLAB_BIN_STEGHIDE=/opt/bin/steghide
def tool_path(name: str) -> str | None:
    if BROWSER:
        return f"wasm:{name}" if name in BROWSER_TOOLS else None
    import shutil
    override = os.environ.get(f"STEGLAB_BIN_{name.upper().replace('-', '_')}")
    if override and os.path.isfile(override) and os.access(override, os.X_OK):
        return override
    import sys
    venv_bin = os.path.dirname(sys.executable)           # tools pip-installed into the backend venv
    local_bin = str(Path(__file__).resolve().parents[2] / "tools" / "prefix" / "bin")   # tools built into <repo>/tools/prefix
    import glob
    extra = ["/opt/homebrew/bin", "/usr/local/bin", os.path.expanduser("~/go/bin")] + sorted(glob.glob(os.path.expanduser("~/.gem/ruby/*/bin")))
    return shutil.which(name, path=os.pathsep.join([venv_bin, local_bin, "/opt/homebrew/opt/openjdk/bin", os.environ.get("PATH", os.defpath)] + extra))


# OpenStego is a jar, not a binary on PATH.
def _find_openstego_jar() -> str:
    env = os.environ.get("STEGLAB_OPENSTEGO_JAR")
    if env:
        return env
    root = Path(__file__).resolve().parents[2] / "tools" / "openstego"      # <repo>/tools/openstego/**/openstego.jar
    found = sorted(root.glob("**/openstego.jar")) if root.is_dir() else []
    return str(found[0]) if found else ""


OPENSTEGO_JAR = _find_openstego_jar()
