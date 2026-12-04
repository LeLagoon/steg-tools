# steglab backend

AperiSolve-style steganography analysis API. Upload any file (image/WAV/anything), optionally a password;
~30 analyzers run in parallel, results are returned in a fixed order and appear progressively while slow ones run.

## Run
    python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
    ./.venv/bin/python run.py          # http://127.0.0.1:8000  (minimal UI at /)

The same analyzers also run serverless in the browser (see the top-level README, "How the browser build works"):
`steglab/browser.py` replaces the subprocess calls by WebAssembly/Python tools, so nothing here is browser-specific.

## API
- `POST /api/analyze` multipart: `file`, optional `password`, optional `deep=1` -> `202 {job_id}`
- `GET /api/jobs/<id>` progressive snapshot: `results` (ordered, each pending/running/found/ok/skipped/not_installed/error/timeout),
  `highlights`, `recovered_files`, `gallery.recovered_images` (show under the input image), `gallery.analysis_images`, `progress`
- `GET /api/jobs/<id>/files/<path>`, `/input`, `/download` (zip of recovered files)
- `GET /api/encoders`; `POST /api/encode` multipart: `method`, `cover`, `secret` file or `text`, optional `password`
  -> `{name, notes, data (base64)}` or `400 {error}`
- `GET /api/analyzers`, `/api/health` (lists which external tools are installed)

## External tools (optional; missing ones report `not_installed`)
    brew install exiftool graphicsmagick pngcheck binwalk foremost openjdk
    gem install zsteg
    # steghide, stegseek, outguess, jsteg, openstego have no reliable brew formula: build/download them,
    # then put them on PATH or set STEGLAB_BIN_<NAME> (e.g. STEGLAB_BIN_STEGHIDE) / STEGLAB_OPENSTEGO_JAR.

No wordlist cracking is done: only the supplied password and the empty password are tried.

## Tests
    ./.venv/bin/pip install -r requirements-dev.txt
    ./.venv/bin/python tests/make_samples.py <sources_dir> <scratch_dir>
    ./.venv/bin/python -m pytest tests
