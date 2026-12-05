// DriverGate page logic. The checking engine (engine.js, WebAssembly) runs
// entirely inside this page: files are read locally and never sent anywhere.
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const views = ["start", "checking", "result", "original", "unsupported"];
  const TEXT = window.DG_TEXT;
  let lang = "en";
  let engine = null;
  let found = null;          // { name, bytes } of the file being checked
  let last = null;           // { mode, original } of the result on screen, to redo it in another language
  let busy = false;

  const ICONS = {
    good: '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
    caution: '<svg viewBox="0 0 24 24"><path d="M12 8v5M12 16.5v.01"/><path d="M10.3 3.9 2.6 17.5A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>',
    unknown: '<svg viewBox="0 0 24 24"><path d="M9.2 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4.5M12 18v.01"/></svg>',
    stop: '<svg viewBox="0 0 24 24"><path d="M15 9l-6 6M9 9l6 6"/></svg>',
  };

  // ---- language
  const t = (key, vars) => {
    let s = (TEXT[lang] && TEXT[lang][key]) || TEXT.en[key] || key;
    for (const [k, v] of Object.entries(vars || {})) s = s.split("{" + k + "}").join(v);
    return s;
  };
  const quote = (name) => t("quote", { x: name });

  function initialLanguage() {
    try {
      const saved = localStorage.getItem("drivergate-lang");
      if (saved === "en" || saved === "uk") return saved;
    } catch (e) { /* storage unavailable */ }
    const prefs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || "en"];
    return prefs.some((l) => /^(uk|ru-ua)\b/i.test(l)) ? "uk" : "en";
  }

  function applyLanguage() {
    document.documentElement.lang = lang;
    document.title = t("page.title");
    for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = t(el.dataset.i18n);
    for (const el of document.querySelectorAll("[data-i18n-aria]")) el.setAttribute("aria-label", t(el.dataset.i18nAria));
    for (const b of document.querySelectorAll(".lang button")) b.setAttribute("aria-pressed", String(b.dataset.lang === lang));
    for (const b of document.querySelectorAll(".ex-dl")) {
      const name = downloadName(b.dataset.download);
      if (name) b.setAttribute("aria-label", t("examples.downloadLabel", { name }));
    }
    if (found) renderOriginalLead();
    for (const id of ["error-start", "error-original"]) {
      const el = $(id);
      if (!el.hidden && el.dataset.key) el.textContent = t(el.dataset.key, { name: quote(el.dataset.name) });
    }
  }

  function setLanguage(next) {
    if (next === lang) return;
    lang = next;
    try { localStorage.setItem("drivergate-lang", lang); } catch (e) { /* ignore */ }
    applyLanguage();
    if (!$("view-result").hidden && last && engine) {
      renderResult(run(last.mode, found, last.original), last.mode);   // same files, new language
    }
  }

  function show(name) {
    for (const v of views) $("view-" + v).hidden = v !== name;
    const heading = $("view-" + name).querySelector("h1, h2");
    if (heading) heading.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  // ---- engine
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
  const fallback = (kind, name) => ({
    tone: "unknown",
    headline: t("fallback." + kind + ".headline"),
    summary: t("fallback." + kind + ".summary"),
    points: [],
    next_step: t("fallback." + kind + ".next"),
    limits: "",
    file_name: name,
    original_file_name: null,
  });

  function run(mode, file, original) {
    const code = lang === "uk" ? 1 : 0;
    if (!put(0, file.bytes) || (original && !put(2, original.bytes))) return fallback("tooBig", file.name);
    put(1, enc.encode(file.name));
    if (mode === "check") return output(engine.dg_check(code));
    put(3, enc.encode(original.name));
    return output(engine.dg_compare(code));
  }

  // ---- files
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

  function showError(mode, key, name) {
    const el = $(mode === "check" ? "error-start" : "error-original");
    el.dataset.key = key || "";
    el.dataset.name = name || "";
    el.textContent = key ? t(key, { name: quote(name) }) : "";
    el.hidden = !key;
  }

  const pause = (ms) => new Promise((r) => setTimeout(r, ms));

  // Shows the "checking" screen, runs the engine and shows the result.
  // mode "check": file is the driver; mode "compare": file is the trusted original
  // and the driver being checked is in found.
  async function present(mode, file) {
    $("checking-title").textContent = t("checking.title", { name: quote(mode === "check" ? file.name : found.name) });
    show("checking");
    await pause(650);   // keep the "checking" screen up briefly so the change feels calm
    if (!engine) await startEngine();
    if (!engine) return;
    let result;
    try {
      if (mode === "check") {
        found = file;
        last = { mode, original: null };
        result = run("check", file, null);
      } else {
        last = { mode, original: file };
        result = run("compare", found, file);
      }
    } catch (e) {
      result = fallback("failed", mode === "check" ? file.name : found.name);
      engine = null;            // start a fresh engine next time
    }
    renderResult(result, mode);
    show("result");
  }

  async function handle(fileObj, mode) {
    if (busy || !fileObj) return;
    busy = true;
    try {
      if (fileObj.size > MAX_BYTES) return showError(mode, "error.tooBig", fileObj.name);
      if (!isDriverFile(fileObj.name) && !(await looksLikeWindowsProgram(fileObj))) {
        return showError(mode, "error.notDriver", fileObj.name);
      }
      showError(mode, "");
      await present(mode, { name: fileObj.name, bytes: new Uint8Array(await fileObj.arrayBuffer()) });
    } finally {
      busy = false;
    }
  }

  // ---- built-in examples (harmless test drivers, embedded by web/build.sh)
  const EXAMPLE_FLOWS = {
    normal: { check: "original" },
    changed: { check: "changed" },
    compare: { check: "changed", original: "original" },
    rebuilt: { check: "rebuilt", original: "original" },
  };

  function exampleFile(key) {
    const ex = window.DG_EXAMPLES && window.DG_EXAMPLES[key];
    return ex ? { name: ex.name, bytes: Uint8Array.from(atob(ex.b64), (c) => c.charCodeAt(0)) } : null;
  }

  async function runExample(key) {
    const flow = EXAMPLE_FLOWS[key];
    const file = flow && exampleFile(flow.check);
    if (busy || !file) return;
    busy = true;
    try {
      showError("check", "");
      if (flow.original) {
        found = file;              // the copy being checked
        await present("compare", exampleFile(flow.original));
      } else {
        await present("check", file);
      }
    } finally {
      busy = false;
    }
  }

  // Examples that need two files download as one .zip holding both.
  const EXAMPLE_BUNDLES = {
    compare: { name: "example-compare-drivers.zip", files: ["original", "changed"] },
  };

  function downloadName(key) {
    if (EXAMPLE_BUNDLES[key]) return EXAMPLE_BUNDLES[key].name;
    const ex = window.DG_EXAMPLES && window.DG_EXAMPLES[key];
    return ex ? ex.name : null;
  }

  function downloadExample(key) {
    const bundle = EXAMPLE_BUNDLES[key];
    const file = bundle ? { name: bundle.name, bytes: zipStored(bundle.files.map(exampleFile)) } : exampleFile(key);
    if (!file || !file.bytes) return;
    const url = URL.createObjectURL(new Blob([file.bytes], { type: bundle ? "application/zip" : "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = file.name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // A minimal .zip writer (no compression) for a few small files with ASCII names.
  const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  function crc32(bytes) {
    let c = 0xffffffff;
    for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }
  // Little-endian record of the given byte size; fields are [offset, value, 2 | 4 bytes].
  function packLE(size, fields) {
    const v = new DataView(new ArrayBuffer(size));
    for (const [at, value, bytes] of fields) bytes === 4 ? v.setUint32(at, value, true) : v.setUint16(at, value, true);
    return new Uint8Array(v.buffer);
  }
  function zipStored(files) {
    if (files.some((f) => !f)) return null;
    const now = new Date();
    const time = (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
    const date = ((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();
    const enc = new TextEncoder();
    const locals = [], centrals = [];
    let offset = 0;
    for (const f of files) {
      const name = enc.encode(f.name), crc = crc32(f.bytes), size = f.bytes.length;
      const local = packLE(30, [[0, 0x04034b50, 4], [4, 20, 2], [10, time, 2], [12, date, 2], [14, crc, 4], [18, size, 4], [22, size, 4], [26, name.length, 2]]);
      const central = packLE(46, [[0, 0x02014b50, 4], [4, 20, 2], [6, 20, 2], [12, time, 2], [14, date, 2], [16, crc, 4], [20, size, 4], [24, size, 4], [28, name.length, 2], [42, offset, 4]]);
      locals.push(local, name, f.bytes);
      centrals.push(central, name);
      offset += local.length + name.length + size;
    }
    const cdSize = centrals.reduce((s, p) => s + p.length, 0);
    const end = packLE(22, [[0, 0x06054b50, 4], [8, files.length, 2], [10, files.length, 2], [12, cdSize, 4], [16, offset, 4]]);
    const parts = [...locals, ...centrals, end];
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  // ---- rendering
  function renderResult(r, mode) {
    const tone = ["good", "caution", "unknown", "stop"].includes(r.tone) ? r.tone : "unknown";
    $("result").className = "result tone-" + tone;
    $("result-badge").innerHTML = ICONS[tone];   // one of four fixed icons, never file data
    $("result-headline").textContent = r.headline;
    $("result-files").textContent = r.original_file_name
      ? t("result.compared", { file: quote(r.file_name), original: quote(r.original_file_name) })
      : quote(r.file_name);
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

  function renderOriginalLead() {
    const [before, after] = t("original.lead").split("{name}");
    const strong = document.createElement("strong");
    strong.textContent = quote(found.name);
    $("original-lead").replaceChildren(before, strong, after || "");
  }

  // Used by the Mac app's automatic self-test: runs the normal flow on given bytes.
  window.DriverGateSelfTest = async function (name, b64, originalName, originalB64, language) {
    if (language) setLanguage(language);
    const toFile = (n, b) => new File([Uint8Array.from(atob(b), (c) => c.charCodeAt(0))], n);
    await handle(toFile(name, b64), "check");
    if (originalName) await handle(toFile(originalName, originalB64), "compare");
    const error = [$("error-start"), $("error-original")].find((el) => !el.hidden);
    return error ? "message: " + error.textContent : $("result-headline").textContent;
  };
  window.DriverGateRunExample = async function (key, language) {
    if (language) setLanguage(language);
    await runExample(key);
    return $("result-headline").textContent;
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
      e.stopPropagation();
      zone.classList.remove("over");
      handle(e.dataTransfer.files && e.dataTransfer.files[0], mode);
    });
  }

  function init() {
    if (!$("view-start")) return;
    lang = initialLanguage();
    applyLanguage();
    for (const b of document.querySelectorAll(".lang button")) b.addEventListener("click", () => setLanguage(b.dataset.lang));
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
    $("btn-again").addEventListener("click", () => { found = null; last = null; showError("check", ""); show("start"); });
    $("btn-compare").addEventListener("click", () => {
      showError("compare", "");
      renderOriginalLead();
      show("original");
    });
    $("btn-back").addEventListener("click", () => show("result"));
    for (const b of document.querySelectorAll(".example")) b.addEventListener("click", () => runExample(b.dataset.example));
    for (const b of document.querySelectorAll(".ex-dl")) b.addEventListener("click", () => downloadExample(b.dataset.download));
    // Inside the Mac app downloads are not offered (the window cannot save files); the examples still run.
    if (window.DriverGateApp) document.documentElement.classList.add("in-app");
    if (!window.DG_EXAMPLES) for (const el of document.querySelectorAll(".examples")) el.hidden = true;
    if (typeof window.dgLoadEngine === "function") startEngine();
  }

  init();
})();
