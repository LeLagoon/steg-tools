#!/usr/bin/env bash
# Builds the steganography tools that have no package (steghide, stegseek, outguess), plus jsteg and the
# OpenStego jar, into <repo>/tools. Everything stays inside the repo folder; nothing is installed system-wide.
# Safe to re-run: finished steps are skipped (use --force to redo them).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$ROOT/tools"; P="$T/prefix"; B="$T/build"
FORCE=0; [ "${1:-}" = "--force" ] && FORCE=1
mkdir -p "$P/bin" "$P/lib" "$B"
OS="$(uname -s)"
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
have() { [ -x "$P/bin/$1" ] && [ "$FORCE" = 0 ]; }
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }                 # fetch URL DEST
clone() { # clone URL COMMIT DIR  (pinned, shallow)
  rm -rf "$3"; git init -q "$3"; git -C "$3" remote add origin "$1"
  git -C "$3" fetch -q --depth 1 origin "$2"; git -C "$3" checkout -q FETCH_HEAD
}
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 2)"

# ---------------------------------------------------------------- jsteg (Go)
if have jsteg; then log "jsteg: already built"; else
  log "jsteg"
  command -v go >/dev/null || { echo "Go is required for jsteg (macOS: brew install go)"; exit 1; }
  GOBIN="$P/bin" go install lukechampine.com/jsteg/cmd/jsteg@latest
fi

# ---------------------------------------------------------------- OpenStego (Java jar)
if [ -f "$(find "$T/openstego" -name openstego.jar 2>/dev/null | head -1)" ] && [ "$FORCE" = 0 ]; then log "openstego: already downloaded"; else
  log "OpenStego 0.8.6"
  mkdir -p "$T/openstego"
  fetch https://github.com/syvaidya/openstego/releases/download/openstego-0.8.6/openstego-0.8.6.zip "$T/openstego/openstego.zip"
  (cd "$T/openstego" && unzip -q -o openstego.zip)
fi

if [ "$OS" != "Darwin" ]; then
  log "On Linux install steghide/outguess/stegseek from your package manager (see README). Skipping source builds."
  exit 0
fi

BREW_JPEG="$(brew --prefix jpeg-turbo)"; BREW="$(brew --prefix)"
export CPPFLAGS="-I$P/include -I$BREW/include -I$BREW_JPEG/include"
export LDFLAGS="-L$P/lib -L$BREW/lib -L$BREW_JPEG/lib"
AM_DIR="$(ls -d "$BREW"/Cellar/automake/*/share/automake-*/ | tail -1)"       # modern config.sub/guess for arm64
fix_autotools() { for f in config.sub config.guess compile depcomp missing install-sh; do [ -e "$AM_DIR/$f" ] && cp "$AM_DIR/$f" . ; done; }

# ---------------------------------------------------------------- libmcrypt (steghide + stegseek need it; no brew formula)
if [ -f "$P/lib/libmcrypt.dylib" ] && [ "$FORCE" = 0 ]; then log "libmcrypt: already built"; else
  log "libmcrypt 2.5.8"
  rm -rf "$B/libmcrypt-2.5.8"; fetch "https://downloads.sourceforge.net/project/mcrypt/Libmcrypt/2.5.8/libmcrypt-2.5.8.tar.gz" "$B/libmcrypt.tar.gz"
  tar xzf "$B/libmcrypt.tar.gz" -C "$B"
  ( cd "$B/libmcrypt-2.5.8"; fix_autotools
    export CFLAGS="-O2 -Wno-implicit-function-declaration -Wno-error -std=gnu89"
    ./configure --prefix="$P" --disable-dependency-tracking >cfg.log 2>&1
    make -j"$JOBS" >make.log 2>&1; make install >inst.log 2>&1 )
fi

# ---------------------------------------------------------------- steghide
if have steghide; then log "steghide: already built"; else
  log "steghide 0.6.0"
  clone https://github.com/StefanoDeVuono/steghide.git baaea530b2b4004abf88ed7f4c17fab025d52772 "$B/steghide"
  ( cd "$B/steghide"; fix_autotools
    export CXXFLAGS="-O2 -std=gnu++98 -Wno-deprecated -Wno-error -fpermissive" CFLAGS="-O2 -Wno-implicit-function-declaration"
    ./configure --prefix="$P" --disable-dependency-tracking >cfg.log 2>&1
    make -j"$JOBS" >make.log 2>&1 || true            # compiles fine; the libtool link step fails on macOS, so link by hand
    cd src && g++ -O2 $LDFLAGS -o steghide *.o "$BREW/lib/libintl.dylib" -ljpeg -lmcrypt -lmhash -lz
    cp steghide "$P/bin/steghide" )
  install_name_tool -add_rpath "$P/lib" "$P/bin/steghide" 2>/dev/null || true
fi

# ---------------------------------------------------------------- stegseek
if have stegseek; then log "stegseek: already built"; else
  log "stegseek 0.6"
  clone https://github.com/RickdeJager/stegseek.git 58969789a5724701048d5d5510af84098cc1f1ea "$B/stegseek"
  ( cd "$B/stegseek"; mkdir -p build; cd build
    cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_PREFIX_PATH="$P;$BREW;$BREW_JPEG" \
      -DCMAKE_CXX_FLAGS="-I$P/include -I$BREW/include -I$BREW_JPEG/include -Wno-deprecated" \
      -DCMAKE_EXE_LINKER_FLAGS="-L$P/lib -L$BREW/lib -L$BREW_JPEG/lib" .. >cmake.log 2>&1
    cmake --build . --target stegseek -j"$JOBS" >make.log 2>&1
    cp src/stegseek "$P/bin/stegseek" )
  install_name_tool -add_rpath "$P/lib" "$P/bin/stegseek" 2>/dev/null || true
  install_name_tool -add_rpath "$BREW_JPEG/lib" "$P/bin/stegseek" 2>/dev/null || true
fi

# ---------------------------------------------------------------- outguess
if have outguess; then log "outguess: already built"; else
  log "outguess 0.2 (crorvick fork)"
  rm -rf "$B/outguess"; mkdir -p "$B/outguess"
  fetch https://github.com/crorvick/outguess/archive/refs/heads/master.tar.gz "$B/outguess.tar.gz"
  tar xzf "$B/outguess.tar.gz" -C "$B/outguess" --strip-components=1
  ( cd "$B/outguess"; for d in . jpeg-6b-steg; do cp "$AM_DIR/config.sub" "$AM_DIR/config.guess" "$d/"; done   # (outguess ships a ./missing directory, so no fix_autotools)
    unset CPPFLAGS LDFLAGS      # must use the bundled patched libjpeg 6b, not the Homebrew one
    export CFLAGS="-O2 -Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-error -std=gnu89"
    ./configure --prefix="$P" --with-generic-jpeg >cfg.log 2>&1
    make >make.log 2>&1
    cp outguess "$P/bin/outguess" )
fi

log "Built tools:"; ls -1 "$P/bin"
