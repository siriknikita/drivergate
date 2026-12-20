// DriverGate page logic. The checking engine (engine.js, WebAssembly) runs
// entirely inside this page: files are read locally and never sent anywhere.
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const views = ["start", "checking", "batch", "result", "original", "unsupported"];
  const TEXT = window.DG_TEXT;
  let lang = "en";
  let engine = null;
  // A file is { name, bytes } or, when its contents are read only once needed, { name, file }.
  let found = null;          // the file being checked
  let last = null;           // { mode, results } of the result on screen; results has one entry per language
  let batch = null;          // { items, open } when several files were chosen together; an item is a file plus { mode, results }
  let busy = false;

  const ICONS = {
    good: '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
    caution: '<svg viewBox="0 0 24 24"><path d="M12 8v5M12 16.5v.01"/><path d="M10.3 3.9 2.6 17.5A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>',
    unknown: '<svg viewBox="0 0 24 24"><path d="M9.2 9a3 3 0 0 1 5.8 1c0 2-3 2.5-3 4.5M12 18v.01"/></svg>',
    stop: '<svg viewBox="0 0 24 24"><path d="M15 9l-6 6M9 9l6 6"/></svg>',
  };

  // ---- language
  const t = (key, vars, language = lang) => {
    let s = (TEXT[language] && TEXT[language][key]) || TEXT.en[key] || key;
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
    if (last) renderResult(last.results[lang], last.mode);
    if (batch && !$("view-batch").hidden) renderBatch();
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
  const fallback = (kind, name, language) => ({
    tone: "unknown",
    headline: t("fallback." + kind + ".headline", {}, language),
    summary: t("fallback." + kind + ".summary", {}, language),
    points: [],
    next_step: t("fallback." + kind + ".next", {}, language),
    limits: "",
    file_name: name,
    original_file_name: null,
  });

  function run(mode, file, original, language) {
    const code = language === "uk" ? 1 : 0;
    if (!put(0, file.bytes) || (original && !put(2, original.bytes))) return fallback("tooBig", file.name, language);
    put(1, enc.encode(file.name));
    if (mode === "check") return output(engine.dg_check(code));
    put(3, enc.encode(original.name));
    return output(engine.dg_compare(code));
  }

  const inEveryLanguage = (make) => Object.fromEntries(Object.keys(TEXT).map((l) => [l, make(l)]));

  // Checks (or compares) a file and returns the result in every language, so
  // switching language never needs the file again. Never throws.
  async function evaluate(mode, file, original) {
    const giveUp = (kind) => inEveryLanguage((l) => fallback(kind, file.name, l));
    if (file.file && file.file.size > MAX_BYTES) return giveUp("tooBig");
    let bytes;
    try {
      bytes = file.bytes || new Uint8Array(await file.file.arrayBuffer());
    } catch (e) {
      return giveUp("failed");    // moved or changed since it was chosen, or a folder
    }
    try {
      return inEveryLanguage((l) => run(mode, { name: file.name, bytes }, original, l));
    } catch (e) {
      engine = null;              // start a fresh engine next time
      return giveUp("failed");
    }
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
  const CALM_PAUSE_MS = 650;   // keep the "checking" screen up briefly so the change feels calm

  // Shows the "checking" screen, runs the engine and shows the result.
  // mode "check": file is the driver; mode "compare": file is the trusted original
  // and the driver being checked is in found.
  async function present(mode, file) {
    if (mode === "check") found = file;
    $("checking-title").textContent = t("checking.title", { name: quote(found.name) });
    $("checking-progress").hidden = true;
    show("checking");
    await pause(CALM_PAUSE_MS);
    if (!engine) await startEngine();
    if (!engine) return;
    last = { mode, results: await evaluate(mode, found, mode === "check" ? null : file) };
    // In a list of files, a comparison that gave an answer replaces the row's earlier result.
    if (batch && toneOf(last.results[lang]) !== "unknown") Object.assign(batch.open, last);
    renderResult(last.results[lang], mode);
    show("result");
  }

  // Checks several files one after another, then lists the results. Files are read
  // one at a time, so a long list does not fill the memory.
  async function checkMany(files) {
    if (busy) return;
    busy = true;
    const mine = { items: [], open: null };   // "Cancel" clears batch, which ends the loop
    batch = mine;
    try {
      showError("check", "");
      $("checking-title").textContent = t("batch.checking", { n: files.length });
      $("progress-bar").max = files.length;
      renderProgress(0, files);
      $("checking-progress").hidden = false;
      show("checking");
      await pause(CALM_PAUSE_MS);
      for (const file of files) {
        renderProgress(mine.items.length, files);
        await pause(0);   // let the page draw and react to "Cancel"
        if (batch !== mine) return;
        if (!engine) await startEngine();
        if (!engine) { batch = null; return; }
        mine.items.push({ ...file, mode: "check", results: await evaluate("check", file, null) });
      }
      if (batch !== mine) return;
      renderBatch();
      show("batch");
    } finally {
      busy = false;
    }
  }

  function handleFiles(files) {
    if (files.length > 1) checkMany(files.map((f) => ({ name: f.name, file: f })));
    else handle(files[0], "check");
  }

  function startOver() {
    found = last = batch = null;
    showError("check", "");
    show("start");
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
  const SEVERAL_EXAMPLES = ["original", "changed", "rebuilt"];
  const EXAMPLE_FLOWS = {
    normal: { check: "original" },
    changed: { check: "changed" },
    compare: { check: "changed", original: "original" },
    rebuilt: { check: "rebuilt", original: "original" },
    several: { many: SEVERAL_EXAMPLES },
  };

  function exampleFile(key) {
    const ex = window.DG_EXAMPLES && window.DG_EXAMPLES[key];
    return ex ? { name: ex.name, bytes: Uint8Array.from(atob(ex.b64), (c) => c.charCodeAt(0)) } : null;
  }

  async function runExample(key) {
    const flow = EXAMPLE_FLOWS[key];
    if (flow && flow.many) return checkMany(flow.many.map(exampleFile));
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

  // Examples that need more than one file download as one .zip holding them all.
  const EXAMPLE_BUNDLES = {
    compare: { name: "example-compare-drivers.zip", files: ["original", "changed"] },
    several: { name: "example-several-drivers.zip", files: SEVERAL_EXAMPLES },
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
  const TONES = ["stop", "caution", "unknown", "good"];   // most worrying first
  const toneOf = (r) => (TONES.includes(r.tone) ? r.tone : "unknown");

  function element(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function renderProgress(done, files) {
    $("progress-bar").value = done;
    $("progress-text").textContent = t("batch.progress", { i: done + 1, n: files.length, name: quote(files[done].name) });
  }

  function renderBatch() {
    const rank = (item) => TONES.indexOf(toneOf(item.results[lang]));
    const items = [...batch.items].sort((a, b) => rank(a) - rank(b));
    $("batch-title").textContent = t("batch.title", { n: items.length });
    const count = (...tones) => items.filter((item) => tones.includes(toneOf(item.results[lang]))).length;
    const counts = [["caution", count("stop", "caution")], ["unknown", count("unknown")], ["good", count("good")]];
    $("batch-counts").replaceChildren(...counts.filter(([, n]) => n > 0).map(([tone, n]) => element("li", tone, t("batch.count." + tone, { n }))));
    $("batch-list").replaceChildren(...items.map((item) => {
      const r = item.results[lang];
      const text = element("span", "ex-text");
      text.append(element("span", "ex-title", item.name), element("span", "ex-desc", r.headline));
      const dot = element("span", "ex-dot " + toneOf(r));
      const arrow = element("span", "ex-go", "→");
      for (const el of [dot, arrow]) el.setAttribute("aria-hidden", "true");
      item.row = element("button", "example");
      item.row.type = "button";
      item.row.append(dot, text, arrow);
      item.row.addEventListener("click", () => openItem(item));
      const li = element("li");
      li.append(item.row);
      return li;
    }));
  }

  function openItem(item) {
    batch.open = item;
    found = item;
    last = { mode: item.mode, results: item.results };
    renderResult(last.results[lang], last.mode);
    show("result");
  }

  function backToBatch() {
    renderBatch();
    show("batch");
    batch.open.row.focus();   // back where the person was in the list
  }

  function renderResult(r, mode) {
    const tone = toneOf(r);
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
    $("btn-batch").hidden = !batch;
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
    return $($("view-batch").hidden ? "result-headline" : "batch-title").textContent;
  };

  // take receives the chosen files as an array (copied, because the browser empties its own list).
  const droppedFiles = (e) => Array.from(e.dataTransfer.files || []);
  const handleOriginal = (files) => handle(files[0], "compare");

  function wireDrop(zoneId, inputId, take) {
    const zone = $(zoneId);
    const input = $(inputId);
    input.addEventListener("change", () => {
      const files = Array.from(input.files || []);
      input.value = "";
      take(files);
    });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("over"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("over"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      e.stopPropagation();
      zone.classList.remove("over");
      take(droppedFiles(e));
    });
  }

  function init() {
    if (!$("view-start")) return;
    lang = initialLanguage();
    applyLanguage();
    for (const b of document.querySelectorAll(".lang button")) b.addEventListener("click", () => setLanguage(b.dataset.lang));
    wireDrop("drop-start", "file-start", handleFiles);
    wireDrop("drop-original", "file-original", handleOriginal);
    // A file dropped anywhere on the page counts, so nobody has to aim.
    document.addEventListener("dragover", (e) => e.preventDefault());
    document.addEventListener("drop", (e) => {
      e.preventDefault();
      if (!$("view-start").hidden) handleFiles(droppedFiles(e));
      else if (!$("view-original").hidden) handleOriginal(droppedFiles(e));
    });
    for (const id of ["btn-again", "btn-batch-again", "btn-cancel"]) $(id).addEventListener("click", startOver);
    $("btn-batch").addEventListener("click", backToBatch);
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
