# steglab

An AperiSolve-style steganography analyser: upload any image / WAV / file (plus an optional password) and ~30
analyzers run on it; recovered files and images are shown as soon as each analyzer finishes.
Everything runs locally on your machine (`127.0.0.1:8000`).

## Setup (macOS or Debian/Ubuntu)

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

## Run

```bash
./start_steglab.command          # starts the server and opens http://127.0.0.1:8000
# or:  cd backend && ./.venv/bin/python run.py
```

`steglab.html` is a bookmarkable copy of the page that talks to the same local server (start the server first).

## Notes
- No password cracking: only the password you type, plus the empty password, is tried.
- Linux: the source builds in `scripts/build_tools.sh` are macOS-only; on Linux `setup.sh` installs steghide and
  outguess from apt. stegseek is not packaged for Ubuntu - get a release `.deb` from
  https://github.com/RickdeJager/stegseek/releases. The Linux path is untested.
- API and test details are in [backend/README.md](backend/README.md).
