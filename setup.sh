#!/usr/bin/env bash
# One-shot setup for steglab:  ./setup.sh   (re-run any time; finished steps are skipped)
#   ./setup.sh --dev     also install test dependencies
#   ./setup.sh --no-tools  Python environment only (skip external tools)
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"; DEV=0; TOOLS=1
for a in "$@"; do case "$a" in --dev) DEV=1;; --no-tools) TOOLS=0;; *) echo "unknown option $a"; exit 2;; esac; done
log()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die()  { printf '\n\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
OS="$(uname -s)"

# ------------------------------------------------------------ 1. package manager
if [ "$OS" = "Darwin" ]; then
  command -v brew >/dev/null || die "Homebrew is required. Install it from https://brew.sh then re-run ./setup.sh"
  [ -x /usr/bin/clang ] || die "Xcode command line tools are required: run  xcode-select --install"
elif [ "$OS" = "Linux" ]; then
  command -v apt-get >/dev/null || die "Only macOS and Debian/Ubuntu are supported by this script."
else
  die "Unsupported OS: $OS"
fi

# ------------------------------------------------------------ 2. Python >= 3.12 (StegX needs it; macOS ships 3.9)
pick_python() {
  for c in python3.13 python3.12 python3.14 python3; do
    p="$(command -v "$c" 2>/dev/null || true)"; [ -n "$p" ] || continue
    "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3,12) else 1)' 2>/dev/null && { echo "$p"; return; }
  done
}
PY="$(pick_python || true)"
if [ -z "$PY" ]; then
  log "Python 3.12+ not found - installing python@3.12"
  if [ "$OS" = "Darwin" ]; then brew install python@3.12; PY="$(brew --prefix python@3.12)/bin/python3.12"
  else sudo apt-get update -y && sudo apt-get install -y python3 python3-venv python3-pip; PY="$(pick_python || true)"; fi
  [ -n "$PY" ] || die "Could not find a Python 3.12+ interpreter."
fi
log "Using $($PY -V) at $PY"

# ------------------------------------------------------------ 3. virtual environment
VENV="$ROOT/backend/.venv"
if [ -x "$VENV/bin/python" ] && "$VENV/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3,12) else 1)' 2>/dev/null; then
  log "Virtual environment already exists"
else
  log "Creating virtual environment (replacing any broken one)"
  rm -rf "$VENV"; "$PY" -m venv "$VENV"
fi
"$VENV/bin/python" -m pip install -q --upgrade pip
log "Installing Python packages"
"$VENV/bin/pip" install -q -r backend/requirements.txt stegx-cli
[ "$DEV" = 1 ] && "$VENV/bin/pip" install -q -r backend/requirements-dev.txt

# ------------------------------------------------------------ 4. external tools
if [ "$TOOLS" = 1 ]; then
  if [ "$OS" = "Darwin" ]; then
    log "Installing tools with Homebrew"
    brew install exiftool graphicsmagick pngcheck binwalk foremost go openjdk mhash jpeg-turbo cmake autoconf automake pkgconf
  else
    log "Installing tools with apt (needs sudo)"
    sudo apt-get update -y
    sudo apt-get install -y libimage-exiftool-perl graphicsmagick pngcheck binwalk foremost steghide outguess default-jre-headless golang ruby ruby-dev build-essential cmake libmhash-dev libmcrypt-dev libjpeg-dev zlib1g-dev
  fi
  log "Installing zsteg (Ruby gem, user install)"
  gem install --user-install --no-document zsteg || echo "zsteg install failed - the other analyzers still work"
  log "Building the remaining tools (jsteg, OpenStego, steghide, stegseek, outguess)"
  "$ROOT/scripts/build_tools.sh"
fi

# ------------------------------------------------------------ 5. report
log "Tool check"
( cd backend && "$VENV/bin/python" doctor.py )
cat <<MSG

Done. Start the site with:
    ./start_steglab.command        (opens http://127.0.0.1:8000)
or  cd backend && ./.venv/bin/python run.py
MSG
