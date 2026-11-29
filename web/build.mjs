// Builds the serverless site into web/dist: UI + engine + Pyodide + the WebAssembly tools.
// Run `npm ci && npm run build` here; the GitHub Action does exactly that.
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const dist = path.join(here, "dist");
const nm = (p) => path.join(here, "node_modules", p);
const PY_PACKAGES = ["numpy", "pillow", "scipy", "cryptography", "lzma", "argon2-cffi", "tqdm", "ssl"];
const GEMS = [["zsteg", "0.2.14"], ["zpng", "0.4.6"], ["iostruct", "0.7.0"], ["rainbow", "3.1.1"]];

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(path.join(dist, "ruby"), { recursive: true });
fs.mkdirSync(path.join(dist, "perl"), { recursive: true });
fs.mkdirSync(path.join(dist, "pyodide"), { recursive: true });

// 1. JavaScript (worker + engine)
await build({ entryPoints: { worker: "src/worker.js", engine: "src/engine.js", toolworker: "src/tools/toolworker.js" }, outdir: dist, bundle: true, format: "esm",
  platform: "browser", external: ["node:*"], target: "es2022", minify: true, logLevel: "warning", legalComments: "none" });

// 2. UI (same file the local server serves) + icon
// every deploy gets its own id; it is appended to the engine/worker/steglab.zip URLs so a cached file from an
// older deploy is never mixed with the new page (GitHub Pages lets each file be cached for 10 minutes)
const buildId = process.env.GITHUB_SHA?.slice(0, 10) || Date.now().toString(36);
fs.writeFileSync(path.join(dist, "index.html"), fs.readFileSync(path.join(root, "backend/steglab/static/index.html"), "utf8").replaceAll("__BUILD__", buildId));
fs.copyFileSync(path.join(root, "backend/steglab/static/favicon.svg"), path.join(dist, "favicon.svg"));
fs.writeFileSync(path.join(dist, ".nojekyll"), "");

// 3. The Python analyzers (identical source to the local server)
const pyDir = path.join(here, ".build"); fs.rmSync(pyDir, { recursive: true, force: true }); fs.mkdirSync(pyDir, { recursive: true });
fs.cpSync(path.join(root, "backend/steglab"), path.join(pyDir, "steglab"), {
  recursive: true, filter: (s) => !/__pycache__|[\\/]static([\\/]|$)|app\.py$|\.pyc$/.test(s) });
execFileSync("python3", ["-m", "zipfile", "-c", path.join(dist, "steglab.zip"), "steglab"], { cwd: pyDir });

// 4. Pyodide runtime + exactly the packages the analyzers need (downloaded once, then served from this site)
const { loadPyodide } = await import("pyodide");
const py = await loadPyodide({ packageCacheDir: path.join(here, ".pycache") });
await py.loadPackage(PY_PACKAGES);
const lock = JSON.parse(fs.readFileSync(nm("pyodide/pyodide-lock.json"), "utf8"));
const need = new Set(), todo = [...PY_PACKAGES];
while (todo.length) { const n = todo.pop(); if (need.has(n)) continue; need.add(n); todo.push(...(lock.packages[n]?.depends ?? [])); }
for (const f of ["pyodide.mjs", "pyodide.asm.js", "pyodide.asm.wasm", "python_stdlib.zip"]) fs.copyFileSync(nm("pyodide/" + f), path.join(dist, "pyodide", f));
const slim = { info: lock.info, packages: Object.fromEntries([...need].map((n) => [n, lock.packages[n]])) };
fs.writeFileSync(path.join(dist, "pyodide/pyodide-lock.json"), JSON.stringify(slim));
for (const n of need) {
  const file = lock.packages[n].file_name;
  const candidates = [path.join(here, ".pycache", file), nm("pyodide/" + file)];
  const src = candidates.find((c) => fs.existsSync(c));
  if (!src) throw new Error(`package file missing: ${file}`);
  fs.copyFileSync(src, path.join(dist, "pyodide", file));
}

// 5. Ruby + zsteg gem sources
fs.copyFileSync(nm("@ruby/3.3-wasm-wasi/dist/ruby+stdlib.wasm"), path.join(dist, "ruby/ruby+stdlib.wasm"));
const gemTmp = path.join(here, ".build/gems"); fs.mkdirSync(gemTmp, { recursive: true });
const flat = {};
for (const [name, ver] of GEMS) {
  execFileSync("gem", ["unpack", name, "--version", ver, "--target", gemTmp], { stdio: "pipe" });
  const lib = path.join(gemTmp, `${name}-${ver}`, "lib");
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p); else if (e.name.endsWith(".rb")) flat[`${name}-${ver}/lib/${path.relative(lib, p)}`] = fs.readFileSync(p, "utf8"); } };
  walk(lib);
}
flat["filecmd_wasm.rb"] = fs.readFileSync(path.join(here, "src/tools/filecmd_wasm.rb"), "utf8");
fs.writeFileSync(path.join(dist, "ruby/rbgems.json"), JSON.stringify(flat));

// 6. Perl (ExifTool)
fs.copyFileSync(nm("@6over3/zeroperl-ts/dist/esm/zeroperl.wasm"), path.join(dist, "perl/zeroperl.wasm"));

// 7. Pure-Python third-party tools run inside Pyodide: binwalk 2.3.4 (signature scan) and StegX 2.0.1 (pinned downloads)
{
  const dl = path.join(here, ".build/pylib-dl"); fs.mkdirSync(dl, { recursive: true });
  const lib = path.join(here, ".build/pylib"); fs.rmSync(lib, { recursive: true, force: true }); fs.mkdirSync(lib, { recursive: true });
  const bwTgz = path.join(dl, "binwalk-2.3.4.tgz");
  if (!fs.existsSync(bwTgz)) fs.writeFileSync(bwTgz, Buffer.from(await (await fetch("https://github.com/ReFirmLabs/binwalk/archive/refs/tags/v2.3.4.tar.gz")).arrayBuffer()));
  execFileSync("tar", ["-xzf", bwTgz, "-C", dl]);
  fs.cpSync(path.join(dl, "binwalk-2.3.4/src/binwalk"), path.join(lib, "binwalk"), { recursive: true, filter: (x) => !/__pycache__/.test(x) });
  fs.writeFileSync(path.join(lib, "binwalk/core/version.py"), "__version__ = '2.3.4'\nget_version = lambda: __version__\n");
  execFileSync("python3", ["-m", "pip", "download", "stegx-cli==2.0.1", "--no-deps", "-d", dl], { stdio: "pipe" });
  execFileSync("python3", ["-m", "zipfile", "-e", path.join(dl, "stegx_cli-2.0.1-py3-none-any.whl"), lib]);
  fs.rmSync(path.join(lib, "stegx_cli-2.0.1.dist-info"), { recursive: true, force: true });
  execFileSync("python3", ["-m", "zipfile", "-c", path.join(dist, "pylib.zip"), "binwalk", "stegx"], { cwd: lib });
}

// 8. Command-line tools compiled to WebAssembly (committed in web/wasm; rebuild with scripts/build_wasm.sh)
fs.cpSync(path.join(here, "wasm"), path.join(dist, "wasm"), { recursive: true });

const size = (d) => { let t = 0; for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); t += e.isDirectory() ? size(p) : fs.statSync(p).size; } return t; };
console.log(`built ${dist}  (${(size(dist) / 1048576).toFixed(1)} MB)`);
