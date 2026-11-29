// zsteg (Ruby) running on ruby.wasm inside the page. The gem sources are shipped as rbgems.json
// ({"zsteg-0.2.14/lib/zsteg.rb": "...", ...}); the `file` command zsteg normally shells out to is replaced
// by filecmd_wasm.rb (magic-byte table), because a browser has no subprocesses.
import { WASI, File, OpenFile, ConsoleStdout, PreopenDirectory, Directory } from "@bjorn3/browser_wasi_shim";
import { RubyVM } from "@ruby/wasm-wasi";

const enc = new TextEncoder();
let ready = null;

function tree(flat) {
  const root = new Map();
  for (const [path, text] of Object.entries(flat)) {
    const parts = path.split("/");
    let m = root;
    for (const d of parts.slice(0, -1)) {
      if (!m.has(d)) m.set(d, new Directory(new Map()));
      m = m.get(d).contents;
    }
    m.set(parts.at(-1), new File(enc.encode(text)));
  }
  return root;
}

async function boot(base, fetchFn) {
  const [mod, gems] = await Promise.all([
    WebAssembly.compileStreaming(await fetchFn(base + "ruby/ruby+stdlib.wasm")),
    fetchFn(base + "ruby/rbgems.json").then((r) => r.json()),
  ]);
  const work = new Map();
  const workDir = new PreopenDirectory("/work", work);
  const fds = [new OpenFile(new File([])), ConsoleStdout.lineBuffered(() => {}), ConsoleStdout.lineBuffered(() => {}),
    new PreopenDirectory("/gems", tree(gems)), workDir];
  const wasi = new WASI(["ruby.wasm"], [], fds);
  const vm = new RubyVM();
  const imports = { wasi_snapshot_preview1: wasi.wasiImport };
  vm.addToImports(imports);
  const inst = await WebAssembly.instantiate(mod, imports);
  await vm.setInstance(inst);
  wasi.initialize(inst);
  vm.initialize();
  vm.eval(`
    %w[zsteg-0.2.14 zpng-0.4.6 iostruct-0.7.0 rainbow-3.1.1].each { |g| $LOAD_PATH.unshift "/gems/#{g}/lib" }
    require 'stringio'
    require 'zsteg'
    require 'zsteg/cli/cli'
    require '/gems/filecmd_wasm.rb'
  `);
  return { vm, work };
}

export async function runZsteg(base, fetchFn, req) {
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await runOnce(base, fetchFn, req);
    } catch (e) {
      last = e;
      // ruby.wasm now and then traps ("unreachable") or loses an object handle; a fresh VM runs the same scan fine
      if (!/handle index|unreachable|memory access|RuntimeError/.test(String(e && e.message || e))) throw e;
      ready = null;
    }
  }
  throw last;
}

async function runOnce(base, fetchFn, { args, files }) {
  ready ??= boot(base, fetchFn);
  const { vm, work } = await ready;
  const [src] = Object.values(files);
  if (!src) return { code: 2, stdout: new Uint8Array(), stderr: enc.encode("zsteg: no input file") };
  work.set("img", new File(src));
  const argv = args.map((a) => (files[a] ? "/work/img" : a));
  vm.eval(`$zsteg_out = StringIO.new; $zsteg_args = ${JSON.stringify(argv)}`);
  const text = vm.eval(`
    $stdout = $zsteg_out
    begin
      ZSteg::CLI::Cli.new($zsteg_args).run
    rescue SystemExit
    rescue Exception => e
      $zsteg_out.puts "zsteg error: #{e.class}: #{e.message}"
    ensure
      $stdout = STDOUT
    end
    $zsteg_out.string
  `).toString();
  work.delete("img");
  return { code: 0, stdout: enc.encode(text), stderr: new Uint8Array() };
}
