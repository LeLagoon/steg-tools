// One analysis worker: Pyodide (the same Python analyzers as the local server) plus the WebAssembly tools.
import { runZsteg } from "./tools/zsteg.js";
import { runExiftool } from "./tools/exiftool.js";

const BASE = new URL("./", import.meta.url).href;
const V = new URL(import.meta.url).search;           // ?v=<build id>: keeps code and data from different deploys apart          // everything is served next to this file
const TOOLS = { zsteg: runZsteg, exiftool: runExiftool };
const fetchFn = (url, init) => fetch(url, init);
let py = null, bridge = null;

globalThis.steglabRunTool = async (name, payload) => {
  const fn = TOOLS[name];
  if (!fn) return { code: 127, stdout: new Uint8Array(), stderr: new TextEncoder().encode(`${name}: unavailable in the browser build`) };
  const files = Object.fromEntries(Object.entries(payload.files || {}).map(([k, v]) => [k, v instanceof Uint8Array ? v : new Uint8Array(v)]));
  try {
    return await fn(BASE, fetchFn, { args: payload.args, files, cwd: payload.cwd, stdin: payload.stdin });
  } catch (e) {
    return { code: 1, stdout: new Uint8Array(), stderr: new TextEncoder().encode(`${name} failed: ${e && e.message || e}`) };
  }
};

async function init() {
  const { loadPyodide } = await import(/* esbuild-ignore */ BASE + "pyodide/pyodide.mjs");
  py = await loadPyodide({ indexURL: BASE + "pyodide/" });
  await py.loadPackage(["numpy", "pillow", "scipy", "cryptography", "lzma"]);
  const zip = await (await fetch(BASE + "steglab.zip" + V)).arrayBuffer();
  py.unpackArchive(zip, "zip", { extractDir: "/home/pyodide" });
  py.runPython("import sys; sys.path.insert(0, '/home/pyodide')");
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
  async forget({ job }) { bridge.forget(job); return {}; },
};

self.onmessage = async (ev) => {
  const { rid, type, ...args } = ev.data;
  try {
    const out = await handlers[type](args);
    const transfer = out?.files ? Object.values(out.files).map((u) => u.buffer) : [];
    self.postMessage({ rid, ok: true, out }, transfer);
  } catch (e) {
    self.postMessage({ rid, ok: false, error: String(e && e.message || e) });
  }
};
