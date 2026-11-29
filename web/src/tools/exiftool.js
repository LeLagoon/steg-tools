// ExifTool 13.x compiled to WebAssembly (zeroperl). Called with the same arguments the server passes to `exiftool`.
import { parseMetadata } from "@uswriting/exiftool";

export async function runExiftool(base, fetchFn, { args, files }) {
  const [path, bytes] = Object.entries(files)[0] || [];
  if (!path) return { code: 2, stdout: new Uint8Array(), stderr: new TextEncoder().encode("exiftool: no input file") };
  const opts = args.filter((a) => a !== path);
  const wasmFetch = (url, init) => fetchFn(String(url).endsWith(".wasm") ? base + "perl/zeroperl.wasm" : url, init);
  // zeroperl only fetches its wasm when it thinks it is on a page (window + document); in a worker it would try
  // node:fs, so present a page for the duration of the call
  const fake = typeof window === "undefined";
  if (fake) { globalThis.window = globalThis; globalThis.document = {}; }
  let r;
  try { r = await parseMetadata({ name: "input", data: bytes }, { args: opts, fetch: wasmFetch }); }
  finally { if (fake) { delete globalThis.window; delete globalThis.document; } }
  const te = new TextEncoder();
  return r.success
    ? { code: 0, stdout: te.encode(String(r.data)), stderr: new Uint8Array() }
    : { code: 1, stdout: new Uint8Array(), stderr: te.encode(String(r.error)) };
}
