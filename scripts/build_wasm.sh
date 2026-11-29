#!/usr/bin/env bash
# Rebuilds the WebAssembly command-line tools of the browser build into web/wasm/ (those files are committed, so
# the GitHub Action only copies them; run this only to change or update a tool). macOS or Linux, needs: git, curl,
# make, a native C compiler (outguess is configured natively first), cmake is NOT needed, Go 1.21+ (for jsteg),
# automake's config.sub/config.guess (brew install automake). The first run downloads Emscripten (~1 GB) into
# tools/emsdk and every source into tools/wsrc; both are git-ignored.
#
# Tools and where they come from (sources are pinned):
#   pngcheck 3.0.3 · foremost 1.5.7 · outguess (crorvick fork @9901e48) · steghide (StefanoDeVuono fork @baaea53, GPL)
#   stegseek 0.6 @5896978 (GPL, one-thread patch scripts/wasm/stegseek-wasm.patch) · GraphicsMagick 1.3.49 ·
#   jsteg 1.1.0 (Go -> WASI) · libmcrypt 2.5.8 · mhash 0.9.9.9
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$ROOT/tools"; W="$T/wsrc"; OUT="$ROOT/web/wasm"; P="$W/prefix"
mkdir -p "$W" "$P/lib" "$OUT"
log() { printf '\n==> %s\n' "$*"; }
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 2)"
AM_DIR="$(ls -d /opt/homebrew/Cellar/automake/*/share/automake-*/ /usr/share/automake-*/ 2>/dev/null | tail -1)"
fix_cfg() { for f in config.sub config.guess; do [ -n "$AM_DIR" ] && cp "$AM_DIR/$f" "$1/"; done; }

# ---- Emscripten
if [ ! -x "$T/emsdk/emsdk" ]; then
  log "Emscripten SDK"; git clone --depth 1 https://github.com/emscripten-core/emsdk.git "$T/emsdk"
  "$T/emsdk/emsdk" install 7.0.1 && "$T/emsdk/emsdk" activate 7.0.1
fi
# shellcheck disable=SC1091
source "$T/emsdk/emsdk_env.sh" >/dev/null 2>&1

# every tool is a "MODULARIZE + ES module" build run by web/src/tools/emscripten.js
LINK="-sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createModule -sFORCE_FILESYSTEM=1 -sEXPORTED_RUNTIME_METHODS=FS,callMain -sINVOKE_RUN=0 -sALLOW_MEMORY_GROWTH=1 -sEXIT_RUNTIME=1 -sENVIRONMENT=worker,node"
SYS="$(cd "$T/emsdk/upstream/emscripten/cache/sysroot" && pwd)"
# the Emscripten ports (zlib, libpng, libjpeg) are built on first use; touch them and copy the archives where autotools can find them
echo 'int main(){return 0;}' > "$W/ports.c"; emcc -sUSE_ZLIB=1 -sUSE_LIBPNG=1 -sUSE_LIBJPEG=1 "$W/ports.c" -o "$W/ports.js" >/dev/null 2>&1
cp "$SYS/lib/wasm32-emscripten/libjpeg.a" "$SYS/lib/wasm32-emscripten/libz.a" "$P/lib/"
cp "$SYS/lib/wasm32-emscripten/libpng.a" "$P/lib/libpng.a"; cp "$SYS/lib/wasm32-emscripten/libpng.a" "$P/lib/libpng16.a"

# ---- pngcheck
log pngcheck
cd "$W"; [ -d pngcheck-3.0.3 ] || { fetch https://www.libpng.org/pub/png/src/pngcheck-3.0.3.tar.gz pngcheck.tgz; tar xzf pngcheck.tgz; }
( cd pngcheck-3.0.3 && emcc -O2 -DUSE_ZLIB -sUSE_ZLIB=1 $LINK pngcheck.c -o "$OUT/pngcheck.mjs" )

# ---- foremost
log foremost
cd "$W"; [ -d foremost-1.5.7 ] || { fetch https://github.com/korczis/foremost/archive/refs/tags/v1.5.7.tar.gz foremost.tgz; tar xzf foremost.tgz; }
( cd foremost-1.5.7 && emcc -O2 -fcommon -D__UNIX -D__LINUX -DVERSION=\"1.5.7\" -Wno-everything -sSTACK_SIZE=1MB $LINK \
    api.c cli.c config.c dir.c engine.c extract.c helpers.c main.c state.c -o "$OUT/foremost.mjs" )

# ---- outguess (needs its own patched libjpeg 6b; configured natively, then built with emcc)
log outguess
cd "$W"; rm -rf outguess-w; mkdir outguess-w
fetch https://github.com/crorvick/outguess/archive/9901e486c506893f029fce654f21f59a76a4024d.tar.gz outguess.tgz
tar xzf outguess.tgz -C outguess-w --strip-components=1
( cd outguess-w; for d in . jpeg-6b-steg; do fix_cfg "$d"; done
  CFLAGS="-O2 -Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-error -std=gnu89" ./configure --with-generic-jpeg >cfg.log 2>&1
  find . -name '*.o' -delete
  sed -i.bak 's/^CC\t\t= gcc.*/CC\t\t= emcc -fcommon/' Makefile
  sed -i.bak 's/^CC= gcc/CC= emcc -fcommon/; s/^AR= ar rc/AR= emar rc/; s/^AR2= ranlib/AR2= emranlib/' jpeg-6b-steg/Makefile
  ( cd jpeg-6b-steg && make libjpeg.a -j"$JOBS" >../jp.log 2>&1 )
  make outguess LDFLAGS="$LINK" >mk.log 2>&1
  cp outguess "$OUT/outguess.mjs"; cp outguess.wasm "$OUT/outguess.wasm" )

# ---- libmcrypt + mhash (static, for steghide and stegseek)
log libmcrypt
cd "$W"; [ -f "$P/lib/libmcrypt.a" ] || {
  rm -rf libmcrypt-w; mkdir libmcrypt-w; fetch "https://downloads.sourceforge.net/project/mcrypt/Libmcrypt/2.5.8/libmcrypt-2.5.8.tar.gz" libmcrypt.tgz
  tar xzf libmcrypt.tgz -C libmcrypt-w --strip-components=1
  ( cd libmcrypt-w; fix_cfg .
    CFLAGS="-O2 -Wno-implicit-function-declaration -Wno-error -std=gnu89" emconfigure ./configure --prefix="$P" --disable-shared --enable-static --disable-dependency-tracking --disable-posix-threads --host=wasm32-unknown-none >cfg.log 2>&1
    emmake make -j"$JOBS" >make.log 2>&1; emmake make install >inst.log 2>&1 ); }
log mhash
[ -f "$P/lib/libmhash.a" ] || {
  rm -rf mhash-w; mkdir mhash-w; fetch "https://downloads.sourceforge.net/project/mhash/mhash/0.9.9.9/mhash-0.9.9.9.tar.gz" mhash.tgz
  tar xzf mhash.tgz -C mhash-w --strip-components=1
  ( cd mhash-w; fix_cfg .
    CFLAGS="-O2 -Wno-implicit-function-declaration -Wno-error -std=gnu89" emconfigure ./configure --prefix="$P" --disable-shared --enable-static --disable-dependency-tracking --host=wasm32-unknown-none >cfg.log 2>&1
    emmake make -j"$JOBS" >make.log 2>&1 || true; emmake make install >inst.log 2>&1 ); }

# ---- steghide (C++; exceptions on, function-pointer casts emulated because libmcrypt calls its modules through casts)
log steghide
cd "$W"; rm -rf steghide-w; git clone -q https://github.com/StefanoDeVuono/steghide.git steghide-w
( cd steghide-w; git checkout -q baaea530b2b4004abf88ed7f4c17fab025d52772; fix_cfg .
  CXXFLAGS="-O2 -std=gnu++14 -Wno-everything -fpermissive -I$P/include" CFLAGS="-O2 -I$P/include" LDFLAGS="-L$P/lib" \
    emconfigure ./configure --prefix="$P" --disable-dependency-tracking --host=wasm32-unknown-none --disable-nls --without-libintl-prefix >cfg.log 2>&1
  X="-O2 -fwasm-exceptions -std=gnu++14 -Wno-everything -fpermissive -I$P/include -sUSE_LIBJPEG=1 -sUSE_ZLIB=1 -D_LIBCPP_ENABLE_CXX17_REMOVED_UNARY_BINARY_FUNCTION"
  ( cd src && emmake make -j"$JOBS" -k CXXFLAGS="$X" CFLAGS="-O2 -I$P/include" >../mk.log 2>&1 || true
    em++ -O2 -fwasm-exceptions -sEMULATE_FUNCTION_POINTER_CASTS=1 *.o -L"$P/lib" -lmcrypt -lmhash -sUSE_LIBJPEG=1 -sUSE_ZLIB=1 $LINK -o "$OUT/steghide.mjs" ) )

# ---- stegseek (only the --seed mode is used; the page cannot run threads, so the seed scan is single-threaded)
log stegseek
cd "$W"; rm -rf stegseek-w; git clone -q https://github.com/RickdeJager/stegseek.git stegseek-w
( cd stegseek-w; git checkout -q 58969789a5724701048d5d5510af84098cc1f1ea; patch -p0 src/SeedCracker.cc < "$ROOT/scripts/wasm/stegseek-wasm.patch"
  cd src; mkdir -p obj
  X="-O2 -fwasm-exceptions -std=gnu++17 -Wno-everything -fpermissive -I$P/include -sUSE_LIBJPEG=1 -sUSE_ZLIB=1 -DHAVE_DEV_URANDOM -DHAVE_DEV_RANDOM -DSTEGSEEK_VERSION=\"0.6\" -DSTEGHIDE_VERSION=\"0.5.1\""
  for f in *.cc; do
    em++ $X -c "$f" -o "obj/${f%.cc}.o" &
    while [ "$(jobs -r | wc -l)" -ge "$JOBS" ]; do sleep 0.2; done
  done; wait
  em++ -O2 -fwasm-exceptions -sEMULATE_FUNCTION_POINTER_CASTS=1 obj/*.o -L"$P/lib" -lmcrypt -lmhash -sUSE_LIBJPEG=1 -sUSE_ZLIB=1 $LINK -sEXPORTED_RUNTIME_METHODS=FS,callMain,ENV -o "$OUT/stegseek.mjs" )

# ---- GraphicsMagick (identify only: PNG + JPEG readers, no delegates besides libpng/libjpeg/zlib)
log GraphicsMagick
cd "$W"; rm -rf gm-src; mkdir gm-src; fetch "https://downloads.sourceforge.net/project/graphicsmagick/graphicsmagick/1.3.49/GraphicsMagick-1.3.49.tar.xz" gm.tar.xz
tar xJf gm.tar.xz -C gm-src --strip-components=1
( cd gm-src; fix_cfg .
  CFLAGS="-O2" CPPFLAGS="-I$SYS/include" LDFLAGS="-L$P/lib" emconfigure ./configure --host=wasm32-unknown-none --disable-shared --enable-static \
    --without-modules --without-threads --disable-openmp --without-x --without-bzlib --without-lzma --without-zstd --without-tiff --without-webp \
    --without-xml --without-ttf --without-wmf --without-lcms --without-lcms2 --without-jbig --without-jp2 --without-jxl --without-heif --without-trio \
    --without-perl --without-magick-plus-plus --without-fontconfig --without-freetype --without-gslib --without-dps --without-fpx --without-umem \
    --without-libzip --disable-installed --with-quantum-depth=16 --without-ltdl >cfg.log 2>&1
  emmake make -j"$JOBS" -k >make.log 2>&1 || true      # the final libtool link of `gm` fails (no -ljpeg); link it by hand
  em++ -O2 utilities/gm.o magick/.libs/libGraphicsMagick.a "$P/lib/libjpeg.a" "$P/lib/libpng16.a" "$P/lib/libz.a" $LINK -o "$OUT/gm.mjs" )

# ---- jsteg (Go compiled to WASI; run through @bjorn3/browser_wasi_shim)
log jsteg
command -v go >/dev/null || { echo "Go is required for jsteg"; exit 1; }
G="$W/gomod"; rm -rf "$G"; mkdir -p "$G"
( cd "$G"; go mod init steglabjsteg >/dev/null 2>&1; go get lukechampine.com/jsteg/cmd/jsteg@v1.1.0 >/dev/null 2>&1
  GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$OUT/jsteg.wasm" lukechampine.com/jsteg/cmd/jsteg )

# ---- Argon2id for StegX (reference C code without threads, standalone wasm called from the page)
log argon2
cd "$W"; rm -rf argon2-src; mkdir argon2-src; fetch https://github.com/P-H-C/phc-winner-argon2/archive/refs/tags/20190702.tar.gz argon2.tgz
tar xzf argon2.tgz -C argon2-src --strip-components=1
( cd argon2-src; emcc -O3 -DARGON2_NO_THREADS -Iinclude -Isrc src/argon2.c src/core.c src/encoding.c src/ref.c src/blake2/blake2b.c --no-entry -sSTANDALONE_WASM \
    -sEXPORTED_FUNCTIONS=_argon2id_hash_raw,_malloc,_free -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=33554432 -sMAXIMUM_MEMORY=2147483648 -o "$OUT/argon2.wasm" )

log "done"; ls -l "$OUT"
