// Runs a command-line tool compiled with Emscripten (wasm/<name>.mjs + wasm/<name>.wasm) on the same arguments the
// server passes to the native binary. Every run gets a fresh instance (these programs call exit() and keep globals),
// an in-memory file system holding the input files at their real paths, and returns every file the tool created
// or changed inside the job folder.
const te = new TextEncoder();
const cache = new Map();

async function load(base, fetchFn, name, v) {
  if (!cache.has(name)) {
    cache.set(name, (async () => {
      const [mod, wasm] = await Promise.all([
        import(/* @vite-ignore */ `${base}wasm/${name}.mjs${v}`),
        fetchFn(`${base}wasm/${name}.wasm${v}`).then((r) => { if (!r.ok) throw new Error(`${name}.wasm: HTTP ${r.status}`); return r.arrayBuffer(); }),
      ]);
      return { create: mod.default, wasm: new Uint8Array(wasm) };
    })());
  }
  return cache.get(name);
}

const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

export function emscriptenTool(name) {
  return async (base, fetchFn, { args, files, cwd, stdin, env }, v = "") => {
    const { create, wasm } = await load(base, fetchFn, name, v);
    let out = [], err = [];
    const input = stdin && stdin.length ? stdin : null;
    let pos = 0;
    const M = await create({
      noInitialRun: true, wasmBinary: wasm,
      print: (s) => out.push(s), printErr: (s) => err.push(s),
      stdin: () => (input && pos < input.length ? input[pos++] : null),
      preRun: [(m) => { if (env) Object.assign(m.ENV, env); }],
    });
    const FS = M.FS;
    const known = {};
    for (const [p, data] of Object.entries(files)) {
      FS.mkdirTree(p.slice(0, p.lastIndexOf("/")) || "/");
      FS.writeFile(p, data);
      known[p] = data;
    }
    FS.mkdirTree(cwd);
    FS.chdir(cwd);
    let code = 0;
    try {
      const r = M.callMain(args);
      code = typeof r === "number" ? r : 0;
    } catch (e) {
      if (e && typeof e.status === "number") code = e.status;           // exit(n)
      else { err.push(String(e && e.message || e)); code = 1; }
    }
    const root = cwd.split("/").slice(0, -2).join("/") || cwd;           // <job>/out/<id> -> <job>
    const res = {};
    const walk = (dir) => {
      let names;
      try { names = FS.readdir(dir); } catch { return; }
      for (const n of names) {
        if (n === "." || n === "..") continue;
        const p = dir + "/" + n;
        const st = FS.stat(p);
        if (FS.isDir(st.mode)) walk(p);
        else if (FS.isFile(st.mode)) {
          const data = FS.readFile(p);
          if (!(p in known) || !same(known[p], data)) res[p] = data;
        }
      }
    };
    walk(root);
    return { code, stdout: te.encode(out.join("\n") + (out.length ? "\n" : "")), stderr: te.encode(err.join("\n") + (err.length ? "\n" : "")), files: res };
  };
}
