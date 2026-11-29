// A tiny worker that runs one Emscripten tool; used to run several slices of a long job (stegseek) at the same time.
import { emscriptenTool } from "./emscripten.js";

self.onmessage = async (ev) => {
  const { name, base, v, payload } = ev.data;
  try {
    const out = await emscriptenTool(name)(base, (u, i) => fetch(u, i), payload, v);
    self.postMessage({ ok: true, out }, Object.values(out.files || {}).map((u) => u.buffer));
  } catch (e) {
    self.postMessage({ ok: false, error: String(e && e.message || e) });
  }
};
