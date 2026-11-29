// Saves finished analyses in this browser (IndexedDB) so they survive a reload. Nothing leaves the device.
// Cookies would not work here: ~4 KB each and re-sent with every request, versus hundreds of MB in IndexedDB.
// Two stores: `meta` (cheap to list: id, created, bytes) and `jobs` (the snapshot plus every recovered file).
const DB = "steglab", KEEP_JOBS = 15, KEEP_BYTES = 600 * 1048576, MAX_ONE = 250 * 1048576;
export const LIMITS = { jobs: KEEP_JOBS, bytes: KEEP_BYTES, oneJob: MAX_ONE };

let dbp = null;
function open() {
  dbp ??= new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) return reject(new Error("IndexedDB unavailable"));
    const rq = indexedDB.open(DB, 1);
    rq.onupgradeneeded = () => { rq.result.createObjectStore("meta", { keyPath: "id" }); rq.result.createObjectStore("jobs", { keyPath: "id" }); };
    rq.onsuccess = () => resolve(rq.result);
    rq.onerror = () => reject(rq.error);
  });
  return dbp;
}
const wrap = (rq) => new Promise((res, rej) => { rq.onsuccess = () => res(rq.result); rq.onerror = () => rej(rq.error); });
const done = (tx) => new Promise((res, rej) => { tx.oncomplete = () => res(); tx.onerror = tx.onabort = () => rej(tx.error); });

export async function saveJob(job) {
  try {
    const files = Object.fromEntries(job.files);
    const bytes = Object.values(files).reduce((n, b) => n + b.length, 0);
    if (bytes > MAX_ONE) return false;                      // too big to keep; it still works until the tab closes
    const db = await open();
    const tx = db.transaction(["meta", "jobs"], "readwrite");
    tx.objectStore("meta").put({ id: job.id, created: job.created, bytes });
    tx.objectStore("jobs").put({ id: job.id, created: job.created, name: job.name, snap: job.snap, files });
    await done(tx);
    await evict();
    navigator.storage?.persist?.().catch(() => {});         // ask the browser not to discard it under storage pressure
    return true;
  } catch { return false; }
}

async function evict() {
  const db = await open();
  const metas = (await wrap(db.transaction("meta").objectStore("meta").getAll())).sort((a, b) => b.created - a.created);
  let total = 0;
  const drop = [];
  metas.forEach((m, i) => { total += m.bytes; if (i >= KEEP_JOBS || total > KEEP_BYTES) drop.push(m.id); });
  if (!drop.length) return;
  const tx = db.transaction(["meta", "jobs"], "readwrite");
  for (const id of drop) { tx.objectStore("meta").delete(id); tx.objectStore("jobs").delete(id); }
  await done(tx);
}

export async function loadJob(id) {
  try { return (await wrap((await open()).transaction("jobs").objectStore("jobs").get(id))) || null; } catch { return null; }
}

export async function savedIds() {
  try { return new Set((await wrap((await open()).transaction("meta").objectStore("meta").getAllKeys()))); } catch { return new Set(); }
}

export async function removeJob(id) {
  try {
    const tx = (await open()).transaction(["meta", "jobs"], "readwrite");
    tx.objectStore("meta").delete(id); tx.objectStore("jobs").delete(id);
    await done(tx);
  } catch { /* nothing to remove */ }
}

export async function clearAll() {
  try {
    const tx = (await open()).transaction(["meta", "jobs"], "readwrite");
    tx.objectStore("meta").clear(); tx.objectStore("jobs").clear();
    await done(tx);
  } catch { /* nothing to clear */ }
}

export async function usage() {
  try {
    const metas = await wrap((await open()).transaction("meta").objectStore("meta").getAll());
    return { jobs: metas.length, bytes: metas.reduce((n, m) => n + m.bytes, 0) };
  } catch { return { jobs: 0, bytes: 0 }; }
}
