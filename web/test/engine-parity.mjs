// Checks that the WebAssembly engine (web/site/engine.js) gives exactly the
// same plain-language results as the native command line for every fixture.
// Usage: node web/test/engine-parity.mjs <path-to-drivergate-binary>
import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import vm from "node:vm";
import path from "node:path";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../..");
const bin = process.argv[2] ?? path.join(root, "target/release/drivergate");
const ctx = { window: {}, atob, WebAssembly, Uint8Array };
vm.createContext(ctx);
vm.runInContext(readFileSync(path.join(root, "web/site/engine.js"), "utf8"), ctx);
const e = await ctx.window.dgLoadEngine();
const enc = new TextEncoder();
const put = (slot, bytes) => {
  const p = e.dg_buffer(slot, bytes.length);
  new Uint8Array(e.memory.buffer, p, bytes.length).set(bytes);
};
const out = (len) => JSON.parse(new TextDecoder().decode(new Uint8Array(e.memory.buffer, e.dg_output_ptr(), len)));
const cli = (args) => JSON.parse(execFileSync(bin, ["check", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));
const LANGS = [["en", 0], ["uk", 1]];

const dir = path.join(root, "fixtures/bin");
const ref = "dg_sample_x64_O2.sys";
let failures = 0, runs = 0;
for (const [code, num] of LANGS) for (const f of readdirSync(dir).sort()) {
  const bytes = readFileSync(path.join(dir, f));
  put(0, bytes); put(1, enc.encode(f));
  const w1 = out(e.dg_check(num));
  const c1 = cli([path.join(dir, f), "--lang", code]);
  put(2, readFileSync(path.join(dir, ref))); put(3, enc.encode(ref));
  const w2 = out(e.dg_compare(num));
  const c2 = cli([path.join(dir, f), "--original", path.join(dir, ref), "--lang", code]);
  for (const [w, c, label] of [[w1, c1, code + " check " + f], [w2, c2, code + " compare " + f]]) {
    runs++;
    const same = JSON.stringify(w) === JSON.stringify(c);
    if (!same) failures++;
    console.log((same ? "same  " : "DIFF  ") + label.padEnd(52) + w.tone.padEnd(8) + w.headline);
  }
}
// malformed input must not crash the engine
put(0, enc.encode("definitely not a driver")); put(1, enc.encode("x.txt"));
console.log("text file -> " + out(e.dg_check(0)).headline + " / " + out(e.dg_check(1)).headline);
console.log(failures === 0 ? "OK: " + runs + " results identical" : "FAILED: " + failures + " differences");
process.exit(failures === 0 ? 0 : 1);
