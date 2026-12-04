// One analysis worker: Pyodide (the same Python analyzers as the local server) plus the WebAssembly tools.
import { runZsteg } from "./tools/zsteg.js";
import { runExiftool } from "./tools/exiftool.js";
import { emscriptenTool } from "./tools/emscripten.js";
import { wasiTool } from "./tools/wasi.js";
import { runStegseek } from "./tools/stegseek.js";

const BASE = new URL("./", import.meta.url).href;
const V = new URL(import.meta.url).search;           // ?v=<build id>: keeps code and data from different deploys apart          // everything is served next to this file
const TOOLS = {
  zsteg: runZsteg, exiftool: runExiftool,
  pngcheck: emscriptenTool("pngcheck"), foremost: emscriptenTool("foremost"), outguess: emscriptenTool("outguess"),
  steghide: emscriptenTool("steghide"), stegseek: runStegseek, gm: emscriptenTool("gm"),
  jsteg: wasiTool("jsteg"),
};
const fetchFn = (url, init) => fetch(url, init);
let py = null, bridge = null;

// one tool at a time per worker (ExifTool briefly pretends to be a page, which other tools must not see)
let toolLock = Promise.resolve();
globalThis.steglabRunTool = (name, payload) => {
  const run = toolLock.then(() => runTool(name, payload));
  toolLock = run.catch(() => {});
  return run;
};

async function runTool(name, payload) {
  const fn = TOOLS[name];
  if (!fn) return { code: 127, stdout: new Uint8Array(), stderr: new TextEncoder().encode(`${name}: unavailable in the browser build`) };
  const files = Object.fromEntries(Object.entries(payload.files || {}).map(([k, v]) => [k, v instanceof Uint8Array ? v : new Uint8Array(v)]));
  try {
    return await fn(BASE, fetchFn, { args: payload.args, files, cwd: payload.cwd, stdin: payload.stdin }, V);
  } catch (e) {
    return { code: 1, stdout: new Uint8Array(), stderr: new TextEncoder().encode(`${name} failed: ${e && e.message || e}\n${e && e.stack ? String(e.stack).slice(0, 1500) : ""}`) };
  }
}

// Argon2id for StegX: the Pyodide build of argon2 cannot start threads, so the reference C code is used, compiled
// with ARGON2_NO_THREADS (lanes run one after another). Called synchronously from Python.
let argonMod = null, argonInst = null;
globalThis.steglabArgon2 = (pw, salt, t, m, p, len) => {
  if (!argonInst) {
    argonInst = new WebAssembly.Instance(argonMod, { wasi_snapshot_preview1: new Proxy({}, { get: () => () => 0 }), env: new Proxy({}, { get: () => () => 0 }) });
    argonInst.exports._initialize?.();
  }
  const x = argonInst.exports;
  const put = (b) => { const ptr = x.malloc(b.length || 1); new Uint8Array(x.memory.buffer, ptr, b.length).set(b); return ptr; };
  const pp = put(pw), sp = put(salt), out = x.malloc(len);
  const rc = x.argon2id_hash_raw(t, m, p, pp, pw.length, sp, salt.length, out, len);
  const r = new Uint8Array(x.memory.buffer, out, len).slice();
  x.free(pp); x.free(sp); x.free(out);
  if (rc !== 0) throw new Error("argon2 failed: " + rc);
  return r;
};

async function init() {
  const { loadPyodide } = await import(/* esbuild-ignore */ BASE + "pyodide/pyodide.mjs");
  argonMod = await WebAssembly.compile(await (await fetch(BASE + "wasm/argon2.wasm" + V)).arrayBuffer());
  py = await loadPyodide({ indexURL: BASE + "pyodide/" });
  await py.loadPackage(["numpy", "pillow", "scipy", "cryptography", "lzma", "argon2-cffi", "tqdm", "ssl"]);
  const zip = await (await fetch(BASE + "steglab.zip" + V)).arrayBuffer();
  py.unpackArchive(zip, "zip", { extractDir: "/home/pyodide" });
  const lib = await (await fetch(BASE + "pylib.zip" + V)).arrayBuffer();     // binwalk + StegX
  py.unpackArchive(lib, "zip", { extractDir: "/home/pyodide/pylib" });
  py.runPython("import sys; sys.path[:0] = ['/home/pyodide', '/home/pyodide/pylib']");
  bridge = py.pyimport("steglab.browser");
}

const handlers = {
  async init() { await (init.p ??= init()); return {}; },
  async begin({ job, name, data, password, deep }) {
    return JSON.parse(bridge.begin(Object.keys(TOOLS), job, name, data, password || "", !!deep));
  },
  async sync({ job, files }) { bridge.sync_files(job, py.toPy(files)); return {}; },
  async run({ job, id, siblings }) {
    const out = JSON.parse(await bridge.run_analyzer(job, id, siblings || "[]"));
    const base = `/tmp/steglab/jobs/${job}/`;
    const files = {};
    for (const rel of out.files) files[rel] = py.FS.readFile(base + rel);
    return { result: out.result, files };
  },
  async snapshot({ job, status, created, finished, rows }) {
    return JSON.parse(bridge.snapshot(job, status, created, finished ?? null, JSON.stringify(rows)));
  },
  async encoders() { return { methods: JSON.parse(bridge.encoders(Object.keys(TOOLS))) }; },
  async encode({ method, cover, coverName, secret, secretName, password }) {
    return JSON.parse(await bridge.encode(Object.keys(TOOLS), method, cover, coverName, secret, secretName, password || ""));
  },
  async forget({ job }) { bridge.forget(job); return {}; },
};

globalThis.steglabKids = new Map();                      // answers from helper workers started by the page
let kidSeq = 0;
globalThis.steglabSpawn = (url, msg) => {
  const sid = ++kidSeq;
  let resolve;
  const done = new Promise((r) => { resolve = r; });
  steglabKids.set(sid, resolve);
  self.postMessage({ spawn: { sid, url, msg } });
  return { done, stop: () => { steglabKids.delete(sid); self.postMessage({ spawn: { sid, stop: true } }); } };
};

self.onmessage = async (ev) => {
  if (ev.data.spawned) { steglabKids.get(ev.data.spawned)?.(ev.data); steglabKids.delete(ev.data.spawned); return; }
  const { rid, type, ...args } = ev.data;
  try {
    const out = await handlers[type](args);
    const transfer = out?.files ? Object.values(out.files).map((u) => u.buffer) : [];
    self.postMessage({ rid, ok: true, out }, transfer);
  } catch (e) {
    self.postMessage({ rid, ok: false, error: String(e && e.message || e) });
  }
};
