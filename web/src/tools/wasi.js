// Runs a WASI command-line module (wasm/<name>.wasm, e.g. Go's GOOS=wasip1 builds) on the arguments the server passes
// to the native binary. The input files appear at their real absolute paths under a preopened "/"; stdout and stderr
// are captured as raw bytes (jsteg prints the recovered file on stdout).
import { WASI, File, OpenFile, PreopenDirectory, Directory, WASIProcExit } from "@bjorn3/browser_wasi_shim";

const cache = new Map();

function put(root, path, data) {
  const parts = path.split("/").filter(Boolean);
  let m = root;
  for (const d of parts.slice(0, -1)) {
    if (!m.has(d)) m.set(d, new Directory(new Map()));
    m = m.get(d).contents;
  }
  m.set(parts.at(-1), new File(data));
}

// files the tool created (inputs and the placeholder are not reported)
function created(tree, inputs, dir = "", found = {}) {
  for (const [name, node] of tree) {
    const path = `${dir}/${name}`;
    if (node instanceof Directory) created(node.contents, inputs, path, found);
    else if (!(path in inputs) && name !== ".keep") found[path] = node.data;
  }
  return found;
}

export function wasiTool(name) {
  return async (base, fetchFn, { args, files, cwd, stdin }, v = "") => {
    if (!cache.has(name)) cache.set(name, fetchFn(`${base}wasm/${name}.wasm${v}`).then((r) => { if (!r.ok) throw new Error(`${name}.wasm: HTTP ${r.status}`); return r.arrayBuffer(); }).then((b) => WebAssembly.compile(b)));
    const mod = await cache.get(name);
    const tree = new Map();
    for (const [p, data] of Object.entries(files)) put(tree, p, data);
    if (cwd) { put(tree, `${cwd}/.keep`, new Uint8Array()); }        // the output directory must exist
    const out = new File([]), err = new File([]);
    const fds = [new OpenFile(new File(stdin && stdin.length ? stdin : [])), new OpenFile(out), new OpenFile(err), new PreopenDirectory("/", tree)];
    const wasi = new WASI([name, ...args], [], fds);
    const inst = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi.wasiImport });
    let code = 0;
    try { code = wasi.start(inst); }
    catch (e) { if (e instanceof WASIProcExit || typeof e?.code === "number") code = e.code; else throw e; }
    return { code, stdout: out.data, stderr: err.data, files: created(tree, files) };
  };
}
