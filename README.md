# steglab

An AperiSolve-style steganography analyser: upload any image / WAV / file (plus an optional password) and ~30
analyzers run on it; recovered files and images are shown as soon as each analyzer finishes.
Everything runs locally on your machine.

## Option 1: use it in the browser (no setup)

**https://lelagoon.github.io/steg-tools/** runs the analyzers inside your browser tab (WebAssembly): nothing is
installed and your file never leaves your computer. The first visit downloads tens of MB of tools, which your
browser then caches.

Every analyzer runs in the browser build: the ~20 built-in Python checks (LSB scanners, PNG/WAV structure, audio and
spectrograms, DCT/JPEG, text, archives), **ExifTool**, **zsteg**, **pngcheck**, **foremost**, **binwalk** (signature
scan), **GraphicsMagick**, **steghide**, **stegseek**, **OutGuess**, **jsteg**, **OpenStego** and **StegX**. The
command-line tools are compiled to WebAssembly (`web/wasm/`, rebuilt with `scripts/build_wasm.sh`); OpenStego is
ported to Python. Differences from the local server: binwalk only scans (it cannot run external unpackers, foremost and
the archive analyzer carve instead), and stegseek scans on up to 4 background threads, so a clean JPEG takes about a
minute.

Finished analyses are kept in your browser (IndexedDB: the file, its results and every recovered file) so they are
still there after a reload; the last 15 are kept, up to ~600 MB. Nothing is sent anywhere, and the password is never
saved. The **Clear** button under History deletes it all (clearing the site's data in your browser does too).

It is built from this repo by `.github/workflows/pages.yml` (`cd web && npm ci && npm run build` produces `web/dist`).

### How the browser build works
| Part | Where | What it does |
| --- | --- | --- |
| Python analyzers | `backend/steglab/` | The same code as the local server, run by [Pyodide](https://pyodide.org) in Web Workers (`web/src/worker.js`). `backend/steglab/browser.py` is the glue. |
| Command-line tools | `web/wasm/` | pngcheck, foremost, outguess, steghide, stegseek, GraphicsMagick (Emscripten), jsteg (Go to WASI) and an Argon2 helper. Committed binaries; rebuild with `./scripts/build_wasm.sh` (downloads Emscripten, about 1 GB, into the git-ignored `tools/`). |
| Other runtimes | `web/build.mjs` | zsteg on ruby.wasm, ExifTool on zeroperl, binwalk 2.3.4 and StegX 2.0.1 as Python inside Pyodide, OpenStego as a Python port (`backend/steglab/openstego_py.py`). |
| Orchestration | `web/src/engine.js` | Worker pool, progressive results, 240 s watchdog per analyzer, IndexedDB storage (`store.js`). |

Local preview: `cd web && npm ci && npm run build && python3 -m http.server -d dist 8765`, then open
http://localhost:8765/. steghide and stegseek are GPL-licensed; their exact sources are pinned in `scripts/build_wasm.sh`
(stegseek also has a small patch, `scripts/wasm/stegseek-wasm.patch`).

## Encode tab: hide your own data

Pick a cover image, a method and a message or file (up to 5 MB), then download the result. "Analyze this" sends it
straight to the analyzer. It works in both the browser and the local version.

| Method | Output | Password |
|---|---|---|
| steghide | JPEG or BMP | optional |
| OutGuess | JPEG | optional |
| jsteg | JPEG | none |
| StegX | PNG | required |
| OpenStego (RandomLSB) | PNG | optional |
| Plain LSB, ragibson LSBSteg | PNG | none |
| Appended ZIP | same as the cover | none |
| PNG text chunk, JPEG comment | PNG / JPEG | none |

Share the downloaded file unchanged: re-saving, screenshots and most chat or social apps destroy hidden data. The
other bundled tools (zsteg, stegseek, binwalk, foremost, pngcheck, GraphicsMagick) are for finding data, not hiding it.

## Option 2: run it locally with every tool (macOS or Debian/Ubuntu)

```bash
git clone https://github.com/LeLagoon/steg-tools.git
cd steg-tools
./setup.sh
```

`setup.sh` is safe to re-run. It will:
1. find (or install) Python 3.12+ and create `backend/.venv` (it replaces a broken venv automatically),
2. install the Python packages,
3. install the external tools (Homebrew on macOS, apt on Linux): exiftool, graphicsmagick, pngcheck, binwalk,
   foremost, zsteg, Java, Go,
4. download/build the ones with no package into `tools/` (inside the repo, nothing system-wide): jsteg,
   OpenStego, steghide, stegseek, outguess, libmcrypt. The first run takes a few minutes.

Prerequisites: macOS needs [Homebrew](https://brew.sh) and the Xcode command line tools (`xcode-select --install`).
`./setup.sh --no-tools` sets up Python only; `./setup.sh --dev` adds test dependencies.

Check what is installed any time:
```bash
cd backend && ./.venv/bin/python doctor.py
```

## Using the site (and the bookmarkable `steglab.html`)

The site has two parts: a **server** (Python, does the analysis, listens only on `127.0.0.1:8000`) and a **web page**
(what you click on). The page comes in two forms; use whichever you like:

| Form | How you open it | Notes |
| --- | --- | --- |
| Served page | `http://127.0.0.1:8000/` (the server serves it) | Always matches the code in `backend/steglab/static/index.html` |
| **`steglab.html`** | Open the file straight from disk, or bookmark it | Same page, but talks to the server at `127.0.0.1:8000` |

Either way **the server must be running** - the page only shows results; it cannot analyse anything by itself.
If the server is off, the page shows "Backend not running" with the start command and reconnects on its own.

### One-time: make `steglab.html` a bookmark
1. Run `./setup.sh` once (see Setup above).
2. In Chrome, open the file: press `Cmd+O` (macOS) / `Ctrl+O`, choose `steglab.html` from the repo folder.
   Or type its address in the address bar, e.g. `file:///Users/<you>/steg-tools/steglab.html`
   (find the path with `cd steg-tools && echo "file://$PWD/steglab.html"`).
3. Bookmark it: `Cmd+D` (macOS) / `Ctrl+D`. To get it on the bookmarks bar, drag the tab's lock/page icon there.

### Every time you want to use it
1. Start the server - **either** double-click `start_steglab.command` (it also opens the served page; closing its
   window stops the server) **or** run it yourself:
   ```bash
   cd steg-tools/backend
   ./.venv/bin/python run.py
   ```
2. Open your `steglab.html` bookmark (or `http://127.0.0.1:8000/`).
3. Choose a file (or drag it in), type a password only if you have one, press **Analyze**.
4. Results appear as each analyzer finishes. Click any recovered file or image to open it in a popup (preview,
   **Copy text** for text files, **Download**). Press `Esc` to close, `<-`/`->` to move between files.
5. Stop the server with `Ctrl+C` in its terminal (or close the `start_steglab.command` window).

If you change the page (`backend/steglab/static/index.html`), refresh the bookmarked copy with:
```bash
cp backend/steglab/static/index.html steglab.html
```

## Command reference

Run all commands from the `steg-tools` folder unless a `cd` is shown.

| Command | What it does |
| --- | --- |
| `./setup.sh` | Full setup: finds/installs Python 3.12+, (re)creates `backend/.venv`, installs Python packages, installs tools with Homebrew/apt, builds the rest into `tools/`, then runs the tool check. Safe to re-run. |
| `./setup.sh --no-tools` | Python environment only; skips all external tools (many analyzers then show `not_installed`). |
| `./setup.sh --dev` | Also installs the test dependencies (pytest etc.). |
| `./scripts/build_tools.sh` | Builds/downloads only the tools with no package: jsteg, OpenStego, libmcrypt, steghide, stegseek, outguess (into `tools/`). Already-built ones are skipped. |
| `./scripts/build_wasm.sh` | Rebuilds the WebAssembly tools of the browser build into `web/wasm/` (only needed to change a tool). |
| `./scripts/build_tools.sh --force` | Rebuilds all of them from scratch. |
| `./start_steglab.command` | Starts the server (if not already running) and opens `http://127.0.0.1:8000/`. |
| `cd backend && ./.venv/bin/python run.py` | Starts the server only, in the foreground, with its log in the terminal. `PORT=9000` changes the port - but the bookmarked `steglab.html` expects 8000. |
| `cd backend && ./.venv/bin/python doctor.py` | Lists which of the 30 analyzers can run on this machine and what is missing. |
| `cd backend && ./.venv/bin/python -m pytest tests -q` | Runs the tests (needs `--dev` setup and the samples below; takes a few minutes because stegseek scans every JPEG). |
| `cd backend && ./.venv/bin/python tests/make_samples.py <sources_dir> <scratch_dir>` | Regenerates the test files in `backend/tests/samples/` (needs the original tool sources; mainly for development). |
| `cd backend && ./.venv/bin/python tests/show.py FILE [--pw SECRET] [--deep]` | Analyses one file from the command line and prints a compact report, no browser needed. |
| `curl -F file=@image.png -F password=SECRET http://127.0.0.1:8000/api/analyze` | Starts an analysis through the API; returns a `job_id` to poll at `/api/jobs/<job_id>`. |

### Settings (environment variables, all optional)
Put them before the start command, e.g. `STEGLAB_MAX_UPLOAD_MB=200 ./.venv/bin/python run.py`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8000` | Server port (the bookmarked `steglab.html` only knows 8000). |
| `STEGLAB_MAX_UPLOAD_MB` | `50` | Largest accepted upload. |
| `STEGLAB_DATA_DIR` | `backend/data` | Where jobs/results are stored. |
| `STEGLAB_JOB_TTL_MIN` | `120` | Minutes before old jobs are deleted. |
| `STEGLAB_TOOL_TIMEOUT` / `STEGLAB_ANALYZER_TIMEOUT` | `90` / `240` | Seconds allowed per external command / per analyzer. |
| `STEGLAB_MAX_JOBS` / `STEGLAB_WORKERS` | `2` / `6` | Jobs at once / parallel analyzers per job. |
| `STEGLAB_BIN_<NAME>` | - | Point to a specific tool, e.g. `STEGLAB_BIN_STEGHIDE=/path/to/steghide`. |
| `STEGLAB_OPENSTEGO_JAR` | auto (`tools/openstego`) | Path to `openstego.jar`. |

## Notes
- No password cracking: only the password you type, plus the empty password, is tried.
- Linux: the source builds in `scripts/build_tools.sh` are macOS-only; on Linux `setup.sh` installs steghide and
  outguess from apt. stegseek is not packaged for Ubuntu - get a release `.deb` from
  https://github.com/RickdeJager/stegseek/releases. The Linux path is untested.
- API and test details are in [backend/README.md](backend/README.md).
