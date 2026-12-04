// Main-thread orchestrator: a small pool of analysis workers, progressive snapshots, watchdog timeouts.
import { LIMITS, clearAll, loadJob, removeJob, saveJob, savedIds, usage } from "./store.js";

const ANALYZER_TIMEOUT_MS = 240_000;
const MAGIC = [
  [[0x89, 0x50, 0x4e, 0x47], "image/png"], [[0xff, 0xd8, 0xff], "image/jpeg"], [[0x47, 0x49, 0x46, 0x38], "image/gif"],
  [[0x42, 0x4d], "image/bmp"], [[0x25, 0x50, 0x44, 0x46], "application/pdf"],
];

function mimeOf(bytes, rel) {
  for (const [sig, mime] of MAGIC) if (sig.every((b, i) => bytes[i] === b)) return mime;
  if (bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[8] === 0x57 && bytes[9] === 0x45) return bytes[10] === 0x42 ? "image/webp" : "audio/wav";
  return /\.(txt|log|md|json|csv)$/i.test(rel) ? "text/plain" : "application/octet-stream";
}

class Slot {
  constructor(url, index) {
    this.url = url; this.index = index;
    this.pending = new Map(); this.rid = 0; this.busy = false; this.ready = null;
    this.spawn();
  }
  spawn() {
    this.worker = new Worker(this.url, { type: "module" });
    this.kids = new Map();
    this.worker.onmessage = (ev) => {
      if (ev.data.spawn) return this.relay(ev.data.spawn);
      const { rid, ok, out, error } = ev.data;
      const p = this.pending.get(rid);
      if (!p) return;
      this.pending.delete(rid);
      ok ? p.resolve(out) : p.reject(new Error(error));
    };
    this.worker.onerror = (e) => { for (const p of this.pending.values()) p.reject(new Error(e.message || "worker error")); this.pending.clear(); };
    this.ready = this.call("init");
  }
  // The analysis worker cannot always start workers itself, so it asks the page to run a helper worker for it
  // (used to scan several slices of stegseek's seed space at once).
  relay({ sid, url, msg, stop }) {
    if (stop) { this.kids.get(sid)?.terminate(); this.kids.delete(sid); return; }
    const reply = (m, t = []) => this.worker.postMessage({ spawned: sid, ...m }, t);
    let k;
    try { k = new Worker(url, { type: "module" }); } catch (e) { reply({ failed: String(e) }); return; }
    this.kids.set(sid, k);
    k.onmessage = (ev) => reply({ data: ev.data }, ev.data.out ? Object.values(ev.data.out.files || {}).map((u) => u.buffer) : []);
    k.onerror = (ev) => reply({ failed: ev.message || "helper worker failed" });
    k.postMessage(msg);
  }
  call(type, args = {}, transfer = []) {
    return new Promise((resolve, reject) => {
      const rid = ++this.rid;
      this.pending.set(rid, { resolve, reject });
      this.worker.postMessage({ rid, type, ...args }, transfer);
    });
  }
  kill() { for (const k of this.kids.values()) k.terminate(); this.kids.clear(); this.worker.terminate(); for (const p of this.pending.values()) p.reject(new Error("terminated")); this.pending.clear(); }
}

export class Engine {
  constructor(workerUrl, n = Math.max(1, Math.min(3, (navigator.hardwareConcurrency || 4) - 1))) {
    this.slots = [new Slot(workerUrl, 0)];     // more workers start when the first analysis begins
    this.want = n;
    this.jobs = new Map();
    this.workerUrl = workerUrl;
  }
  grow() { while (this.slots.length < this.want) this.slots.push(new Slot(this.workerUrl, this.slots.length)); }
  warm() { return this.slots[0].ready; }

  async encoders() { await this.warm(); return (await this.slots[0].call("encoders")).methods; }

  async encode(args) {
    await this.warm();
    let timer;
    const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("__timeout__")), ANALYZER_TIMEOUT_MS); });
    try { return await Promise.race([this.slots[0].call("encode", args), timeout]); }
    catch (e) {
      if (e.message !== "__timeout__") throw e;
      this.slots[0].kill(); this.slots[0].spawn();
      throw new Error("Encoding took too long and was abandoned.");
    } finally { clearTimeout(timer); }
  }

  async analyze(file, password, deep) {
    const data = new Uint8Array(await file.arrayBuffer());
    const job = {
      id: crypto.randomUUID().replaceAll("-", ""), created: Date.now() / 1000, finished: null, status: "running",
      name: file.name, password: password || "", deep: !!deep, data, files: new Map([["input/original", data]]),
      urls: new Map(), rows: [], plan: [], snap: null, queue: [], running: new Map(), error: null,
    };
    this.jobs.set(job.id, job);
    this.grow();
    this.run(job).catch((e) => { job.error = String(e && e.message || e); job.status = "done"; });
    return { job_id: job.id };
  }

  async run(job) {
    await this.slots[0].ready;
    const info = await this.slots[0].call("begin", { job: job.id, name: job.name, data: job.data.slice(), password: job.password, deep: job.deep });
    job.plan = info.plan;
    job.kind = info.kind;
    job.rows = info.plan.map((p) => {
      const stub = { id: p.id, title: p.title, category: p.category, order: p.order, needs_password: p.needs_password };
      if (!p.applies) return { ...stub, final: true, status: "skipped", summary: `Not applicable to ${info.kind} files`, output: "", findings: [], images: [], files: [], duration: 0, error: "" };
      if (!p.available) return { ...stub, final: true, status: "not_installed", summary: p.why || "Not available in the browser build", output: "", findings: [], images: [], files: [], duration: 0, error: "" };
      return { ...stub, final: false, status: "pending" };
    });
    job.queue = info.plan.filter((p, i) => !job.rows[i].final && !p.post).map((p) => p.id);
    const post = info.plan.filter((p, i) => !job.rows[i].final && p.post).map((p) => p.id);
    await this.refresh(job, this.slots[0]);
    await Promise.all(this.slots.map((s) => this.work(job, s, s.index !== 0)));
    for (const id of post) await this.runOne(job, this.slots[0], id, true);   // post-processing sees every recovered file
    job.status = "done"; job.finished = Date.now() / 1000;
    job.password = "";
    await this.refresh(job, this.slots[0]);
    job.savePromise = saveJob(job).then((ok) => (job.saved = ok));   // survives a reload (IndexedDB, this browser only)
    await job.savePromise;
    for (const s of this.slots) s.call("forget", { job: job.id }).catch(() => {});
  }

  async work(job, slot, needsBegin) {
    if (needsBegin) {
      try { await slot.ready; await slot.call("begin", { job: job.id, name: job.name, data: job.data.slice(), password: job.password, deep: job.deep }); }
      catch { return; }
    }
    while (job.queue.length) await this.runOne(job, slot, job.queue.shift(), false);
  }

  async runOne(job, slot, id, isPost) {
    const row = job.rows.findIndex((r) => r.id === id);
    job.rows[row].status = "running";
    this.patch(job, row, "running");
    let timer;
    const siblings = isPost ? JSON.stringify(job.rows.filter((r) => r.final)) : "[]";
    try {
      if (isPost) {
        const files = {};
        for (const [rel, bytes] of job.files) if (rel !== "input/original") files[rel] = bytes.slice();
        await slot.call("sync", { job: job.id, files });
      }
      const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("__timeout__")), ANALYZER_TIMEOUT_MS); });
      const { result, files } = await Promise.race([slot.call("run", { job: job.id, id, siblings }), timeout]);
      for (const [rel, bytes] of Object.entries(files)) job.files.set(rel, bytes);
      job.rows[row] = { ...result, order: job.rows[row].order, final: true };
    } catch (e) {
      const timedOut = e.message === "__timeout__";
      job.rows[row] = { ...job.rows[row], final: true, status: timedOut ? "timeout" : "error", summary: timedOut ? "timed out" : "analyzer failed",
        output: "", findings: [], images: [], files: [], duration: 0, error: timedOut ? "Exceeded 240s and was abandoned." : String(e.message || e) };
      if (timedOut) {                          // a stuck WebAssembly tool cannot be interrupted: replace the worker
        slot.kill(); slot.spawn();
        try { await slot.ready; await slot.call("begin", { job: job.id, name: job.name, data: job.data.slice(), password: job.password, deep: job.deep }); } catch { /* slot unusable */ }
      }
    } finally { clearTimeout(timer); }
    await this.refresh(job, slot);
  }

  patch(job, row, status) {                    // show "running" instantly, without waiting for the next snapshot
    if (job.snap) job.snap.results[row] = { ...job.snap.results[row], status };
  }

  async refresh(job, slot) {
    const snap = await slot.call("snapshot", { job: job.id, status: job.status, created: job.created, finished: job.finished, rows: job.rows });
    job.rowsAtSnap = job.rows.map((r) => r.status);
    job.snap = snap;
    job.rows.forEach((r, i) => { if (r.status === "running") this.patch(job, i, "running"); });
  }

  snapshot(id) {
    const job = this.jobs.get(id);
    if (!job) throw new Error("unknown job");
    if (!job.snap) return { starting: true, job_id: id, status: "running", input: { name: job.name, type: "unknown", size: job.data.length, url: this.url(job, "input/original") },
      options: {}, progress: { done: 0, total: 1 }, counts: {}, highlights: [], gallery: { recovered_images: [], analysis_images: [] }, recovered_files: [], results: [] };
    const snap = JSON.parse(JSON.stringify(job.snap, (k, v) => (typeof v === "string" && v.startsWith("@f/") ? this.url(job, v.slice(3)) : v)));
    if (job.error) snap.status = "done";
    if (job.status === "done") snap.kept = job.restored ? true : job.saved !== false;
    return snap;
  }

  url(job, rel) {
    if (!job.urls.has(rel)) {
      const bytes = job.files.get(rel);
      if (!bytes) return "";
      job.urls.set(rel, URL.createObjectURL(new Blob([bytes], { type: mimeOf(bytes, rel) })));
    }
    return job.urls.get(rel);
  }

  has(id) { return this.jobs.has(id); }
  whenSaved(id) { return Promise.resolve(this.jobs.get(id)?.savePromise); }

  // ---- results kept across reloads
  async restore(id) {
    if (this.jobs.has(id)) return true;
    const rec = await loadJob(id);
    if (!rec || !rec.snap) return false;
    const files = new Map(Object.entries(rec.files || {}));
    this.jobs.set(id, { id, created: rec.created, name: rec.name, status: "done", snap: rec.snap, files, urls: new Map(), restored: true });
    return true;
  }
  savedIds() { return savedIds(); }
  usage() { return usage().then((u) => ({ ...u, limits: LIMITS })); }
  // remove one saved result; keepMemory=true when it is the one currently on screen
  async forget(id, keepMemory = false) {
    const j = this.jobs.get(id);
    if (j && !keepMemory) { j.urls?.forEach((u) => URL.revokeObjectURL(u)); this.jobs.delete(id); }
    if (j) j.saved = false;
    await removeJob(id);
  }
  async clearSaved() { for (const j of this.jobs.values()) j.urls?.forEach((u) => URL.revokeObjectURL(u)); this.jobs.clear(); await clearAll(); }

  // "download all": a store-only ZIP of the recovered files, built in the page
  zip(id) {
    const job = this.jobs.get(id);
    const list = (job?.snap?.recovered_files || []).filter((f) => job.files.has(f.path));
    if (!list.length) return null;
    const crcT = new Uint32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
    const crc = (b) => { let c = ~0; for (let i = 0; i < b.length; i++) c = crcT[(c ^ b[i]) & 255] ^ (c >>> 8); return ~c >>> 0; };
    const enc = new TextEncoder(), parts = [], central = [];
    let off = 0;
    list.forEach((f, i) => {
      const name = enc.encode(`${String(i).padStart(3, "0")}_${f.name.replace(/[^A-Za-z0-9._-]+/g, "_")}`);
      const data = job.files.get(f.path), c = crc(data);
      const h = new DataView(new ArrayBuffer(30));
      h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint32(14, c, true);
      h.setUint32(18, data.length, true); h.setUint32(22, data.length, true); h.setUint16(26, name.length, true);
      parts.push(new Uint8Array(h.buffer), name, data);
      const e = new DataView(new ArrayBuffer(46));
      e.setUint32(0, 0x02014b50, true); e.setUint16(4, 20, true); e.setUint16(6, 20, true); e.setUint32(16, c, true);
      e.setUint32(20, data.length, true); e.setUint32(24, data.length, true); e.setUint16(28, name.length, true); e.setUint32(42, off, true);
      central.push(new Uint8Array(e.buffer), name);
      off += 30 + name.length + data.length;
    });
    const csize = central.reduce((n, p) => n + p.length, 0);
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); end.setUint16(8, list.length, true); end.setUint16(10, list.length, true);
    end.setUint32(12, csize, true); end.setUint32(16, off, true);
    return URL.createObjectURL(new Blob([...parts, ...central, new Uint8Array(end.buffer)], { type: "application/zip" }));
  }
}
