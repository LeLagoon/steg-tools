// stegseek --seed scans all 2^32 seeds, which takes minutes on one thread. Each Web Worker scans one slice
// (STEGSEEK_PART=i/n), the first one that finds a seed wins and the others are stopped.
import { emscriptenTool } from "./emscripten.js";

const single = emscriptenTool("stegseek");

export async function runStegseek(base, fetchFn, payload, v = "") {
  const n = Math.max(1, Math.min(4, (self.navigator?.hardwareConcurrency || 2) - 1));
  if (n === 1 || typeof globalThis.steglabSpawn !== "function") return single(base, fetchFn, payload, v);
  const kids = [];
  const jobs = Array.from({ length: n }, (_, i) => {
    const files = Object.fromEntries(Object.entries(payload.files).map(([k, d]) => [k, d.slice()]));
    const kid = globalThis.steglabSpawn(`${base}toolworker.js${v}`,
      { name: "stegseek", base, v, payload: { ...payload, files, env: { STEGSEEK_PART: `${i}/${n}` } } });
    kids.push(kid);
    return kid.done.then((r) => (r.failed ? { failed: r.failed } : r.data.ok ? { out: r.data.out } : { failed: r.data.error }));
  });
  try {
    return await new Promise((resolve, reject) => {
      let pending = n, last = null, failure = "";
      for (const job of jobs) job.then((r) => {
        if (r.failed) failure = r.failed;
        else if (r.out.code === 0) return resolve(r.out);               // this slice found a seed
        else last = r.out;
        if (--pending === 0) last ? resolve(last) : single(base, fetchFn, payload, v).then(resolve, reject);
      });
    });
  } finally {
    for (const k of kids) k.stop();
  }
}
