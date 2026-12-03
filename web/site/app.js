// DriverGate page logic. The checking engine (engine.js, WebAssembly) runs
// entirely inside this page: files are read locally and never sent anywhere.
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const views = ["start", "checking", "result", "original", "unsupported"];
  let engine = null;
  let found = null;          // { name, bytes } of the file being checked
  let busy = false;

  const ICONS = {
    good: '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
    caution: '<svg viewBox="0 0 24 24"><path d="M12 8v5M12 16.5v.01"/><path d="M10.3 3.9 2.6 17.5A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>',
    unknown: '<svg viewBox="0 0 24 24"><path d="M9.2 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4.5M12 18v.01"/></svg>',
    stop: '<svg viewBox="0 0 24 24"><path d="M15 9l-6 6M9 9l6 6"/></svg>',
  };

  function show(name) {
    for (const v of views) $("view-" + v).hidden = v !== name;
    const heading = $("view-" + name).querySelector("h1, h2");
    if (heading) heading.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  async function startEngine() {
    try {
      engine = await window.dgLoadEngine();
      document.documentElement.dataset.engine = "ready";
    } catch (e) {
      engine = null;
      show("unsupported");
    }
  }

  function put(slot, bytes) {
    const ptr = engine.dg_buffer(slot, bytes.length);
    if (ptr === 0 && bytes.length > 0) return false;
    new Uint8Array(engine.memory.buffer, ptr, bytes.length).set(bytes);
    return true;
  }

  function output(len) {
    const ptr = engine.dg_output_ptr();
    return JSON.parse(new TextDecoder().decode(new Uint8Array(engine.memory.buffer, ptr, len)));
  }

  const enc = new TextEncoder();
  const tooBig = (name) => ({
    tone: "unknown", headline: "This file is too big to check", summary: "Drivers are normally much smaller than this.",
    points: [], next_step: "Make sure you picked the right file.", limits: "", file_name: name, original_file_name: null,
  });
  const failed = (name) => ({
    tone: "unknown", headline: "We couldn't check this file", summary: "Something went wrong while reading it.",
    points: [], next_step: "Try choosing the file again.", limits: "", file_name: name, original_file_name: null,
  });

  function runCheck(file) {
    if (!put(0, file.bytes)) return tooBig(file.name);
    put(1, enc.encode(file.name));
    return output(engine.dg_check());
  }

  function runCompare(file, original) {
    if (!put(0, file.bytes) || !put(2, original.bytes)) return tooBig(file.name);
    put(1, enc.encode(file.name));
    put(3, enc.encode(original.name));
    return output(engine.dg_compare());
  }

  async function readFile(f) {
    return { name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) };
  }

  // Keep the "checking" screen up briefly so the change of screens feels calm.
  const pause = (ms) => new Promise((r) => setTimeout(r, ms));

  const isDriverFile = (name) => /\.sys$/i.test(name || "");
  const MAX_BYTES = 64 * 1024 * 1024;

  // True when the file's contents are in the Windows program format ("MZ" header
  // pointing at a "PE" signature), whatever its name. Reads only the first bytes.
  async function looksLikeWindowsProgram(f) {
    if (f.size < 64) return false;
    const head = new Uint8Array(await f.slice(0, 4096).arrayBuffer());
    if (head[0] !== 0x4d || head[1] !== 0x5a) return false;
    const off = new DataView(head.buffer).getUint32(0x3c, true);
    if (off + 4 > f.size) return false;
    const sig = off + 4 <= head.length ? head.subarray(off, off + 4) : new Uint8Array(await f.slice(off, off + 4).arrayBuffer());
    return sig[0] === 0x50 && sig[1] === 0x45 && sig[2] === 0 && sig[3] === 0;
  }

  function showError(mode, message) {
    const el = $(mode === "check" ? "error-start" : "error-original");
    el.textContent = message;
    el.hidden = !message;
  }

  async function handle(fileObj, mode) {
    if (busy || !fileObj) return;
    busy = true;
    if (fileObj.size > MAX_BYTES) {
      showError(mode, "“" + fileObj.name + "” is too big to be a driver file.");
      busy = false;
      return;
    }
    if (!isDriverFile(fileObj.name) && !(await looksLikeWindowsProgram(fileObj))) {
      showError(mode, "“" + fileObj.name + "” isn't a driver file. Please choose a driver (usually a file ending in “.sys”).");
      busy = false;
      return;
    }
    showError(mode, "");
    try {
      const file = await readFile(fileObj);
      $("checking-title").textContent = "Checking “" + file.name + "”…";
      show("checking");
      await pause(650);
      if (!engine) await startEngine();
      if (!engine) return;
      let result;
      try {
        if (mode === "check") {
          found = file;
          result = runCheck(file);
        } else {
          result = runCompare(found, file);
        }
      } catch (e) {
        result = failed(mode === "check" ? file.name : found.name);
        engine = null;            // start a fresh engine next time
      }
      renderResult(result, mode);
      show("result");
    } finally {
      busy = false;
    }
  }

  function renderResult(r, mode) {
    const tone = ["good", "caution", "unknown", "stop"].includes(r.tone) ? r.tone : "unknown";
    $("result").className = "result tone-" + tone;
    $("result-badge").innerHTML = ICONS[tone];
    $("result-headline").textContent = r.headline;
    $("result-files").textContent = r.original_file_name
      ? "“" + r.file_name + "” compared with the original “" + r.original_file_name + "”"
      : "“" + r.file_name + "”";
    $("result-summary").textContent = r.summary;
    const list = $("result-points");
    list.replaceChildren();
    for (const p of r.points || []) {
      const li = document.createElement("li");
      li.className = p.tone;
      li.textContent = p.text;
      list.append(li);
    }
    $("result-points-wrap").hidden = list.children.length === 0;
    $("result-next").textContent = r.next_step;
    $("result-limits").textContent = r.limits || "";
    const isDriver = ["no_warning_signs", "unexpected_abilities", "powerful_abilities"].includes(r.technical_verdict);
    $("offer").hidden = !(mode === "check" && isDriver);
  }
  window.DriverGateRender = renderResult;   // used by the local preview page only

  // Used by the Mac app's automatic self-test: runs the normal flow on given bytes.
  window.DriverGateSelfTest = async function (name, b64, originalName, originalB64) {
    const toFile = (n, b) => new File([Uint8Array.from(atob(b), (c) => c.charCodeAt(0))], n);
    await handle(toFile(name, b64), "check");
    if (originalName) await handle(toFile(originalName, originalB64), "compare");
    const error = [$("error-start"), $("error-original")].find((el) => !el.hidden);
    return error ? "message: " + error.textContent : $("result-headline").textContent;
  };

  function wireDrop(zoneId, inputId, mode) {
    const zone = $(zoneId);
    const input = $(inputId);
    input.addEventListener("change", () => {
      const f = input.files && input.files[0];
      input.value = "";
      handle(f, mode);
    });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("over"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("over"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("over");
      handle(e.dataTransfer.files && e.dataTransfer.files[0], mode);
    });
  }

  function init() {
    if (!$("view-start")) return;
    wireDrop("drop-start", "file-start", "check");
    wireDrop("drop-original", "file-original", "compare");
    // A file dropped anywhere on the page counts, so nobody has to aim.
    document.addEventListener("dragover", (e) => e.preventDefault());
    document.addEventListener("drop", (e) => {
      e.preventDefault();
      const f = e.dataTransfer.files && e.dataTransfer.files[0];
      if (!$("view-start").hidden) handle(f, "check");
      else if (!$("view-original").hidden) handle(f, "compare");
    });
    $("btn-again").addEventListener("click", () => { found = null; showError("check", ""); show("start"); });
    $("btn-compare").addEventListener("click", () => {
      showError("compare", "");
      $("found-name").textContent = "“" + found.name + "”";
      show("original");
    });
    $("btn-back").addEventListener("click", () => show("result"));
    if (typeof window.dgLoadEngine === "function") startEngine();
  }

  init();
})();
