# Architectural decisions

Each entry records the decision, the evidence behind it, and its limitation.
Library facts come from crates.io metadata queried on 2026-12-03 (`cargo info`).
"Verified on macOS ARM64" means built and exercised by the test suite on this
Apple-Silicon machine (Rust 1.91.1, aarch64-apple-darwin).

## D1: Rust core, minimal dependency set

**Decision.** A single Rust crate (library plus binary) with five direct
dependencies: `goblin` (PE parsing), `iced-x86` (x86/x64 decoding), `sha2`,
`serde` and `serde_json`. The CLI argument parser is hand-written (no `clap`).
There is no graph library (the graphs are small adjacency lists) and no TOML
(JSON is used for configuration).

**Evidence.** 29 packages in Cargo.lock (including DriverGate itself). Release build in ~21 s with 2 jobs.
The `target/` directory is ~0.6 GB including debug, test and release profiles.

**Limitation.** The hand-written CLI has no shell completion or fuzzy suggestions.

## D2: PE parsing with goblin, plus DriverGate's own bounded header validation

| Candidate | Version | Notes |
|---|---|---|
| **goblin** | 0.10.7, MIT, MSRV 1.85 | PE/ELF/Mach-O; imports with IAT slots, exports, exception (.pdata), debug data. **Selected.** Verified on macOS ARM64. |
| pelite | 0.10.0, MIT | PE-focused and capable, including resources; a single-purpose alternative. Not needed. |
| object | 0.41.0, Apache-2.0/MIT | read-oriented and maintained; thinner PE import/exception helpers. |

**Decision.** DriverGate validates DOS/COFF/optional headers and the section table
itself, with checked arithmetic and explicit limits, *before* calling goblin.
goblin runs under `catch_unwind` with certificate, resource and TLS parsing disabled.

**Why.** It gives precise, typed errors for malformed input and a second line
of defence if the third-party parser panics. Experiment E covers 22 corruptions
without a panic.

**Limitation.** Version resources are not parsed (manufacturer and version come from
reference metadata). Authenticode is not validated.

## D3: x86/x64 decoding with iced-x86

| Candidate | Version | Notes |
|---|---|---|
| **iced-x86** | 1.22.0, MIT | pure Rust, no C toolchain, instruction-info API (register read/write sets) used by the dataflow. **Selected.** Verified on macOS ARM64. |
| yaxpeax-x86 | 2.2.1, 0BSD | pure Rust, fast; smaller instruction-info surface. |
| capstone | 0.14.0, MIT | bindings to the C library; multi-architecture (including ARM64) but adds a C build. |

**Limitation.** Only x86/x64 are disassembled. ARM64 drivers get header-level
evidence only, and their comparisons are reported as `insufficient_evidence` (Experiment E).
Pure-Rust ARM64 decoders exist (`yaxpeax-arm` 0.5.0, `disarm64` 0.2.0;
`bad64` 0.13.0 wraps C code) and could be added behind the same function-recovery
interface. Real ARM64 driver support would also need ARM64 .pdata handling.

## D4: No Ghidra or Falcon in the POC

- **Ghidra headless** gives far better function recovery, data-type propagation
  and decompilation. On this machine it is not installed, current releases need
  JDK 21 (only OpenJDK 17 is present), and the distribution plus extracted install
  and project files would take on the order of 1 GB. That conflicts with the
  storage budget and the "no substantial download without approval" rule. It is
  not used and **not verified** here.
  The recommended integration is an adapter that runs `analyzeHeadless` in a
  separate, resource-limited process with a temporary project, exports functions,
  CFG and call graph to JSON, and feeds it into Layer A beside the native backend.
- **Falcon** (0.6.0, Apache-2.0) is a Rust binary-analysis framework with an IL.
  Its crate has seen little recent maintenance, it brings a large dependency tree,
  and its IL lifting is not needed for this POC's fingerprints. Not used.
- Writing a full disassembler or decompiler was explicitly out of scope.

## D5: Fixtures compiled with mingw-w64 from benign source

**Decision.** Compile genuine PE kernel-driver images from short benign C sources
with the cross-compiler already installed (mingw-w64, GCC 16.2). Commit the
binaries together with their source, build script, toolchain version and SHA-256 list.

**Why.** No Windows VM, no downloads of third-party drivers, and full knowledge
of ground truth: the exact source difference between the reference and each
variant is known.

**Limitation.** These are not MSVC/WDK builds and not production drivers. MSVC
emits different prologues, security cookies, CFG metadata, switch lowering and
import calls (`call [IAT]` without thunks). Results on real drivers may differ.

## D6: Canonical identity from normalised code, not addresses or names

Stable ids are `F-<exact_fp prefix>`. Addresses are kept only as traceability links.
This makes Experiment B1 (same code, different file) produce identical canonical
functions, at the price that a modified function gets a new id. Correspondence is
the matcher's job, not the id's.

## D7: Explainable staged matching instead of graph-edit distance

Role anchors, then exact fingerprints, then call-graph propagation, then global
greedy similarity. Each match records its method, similarity and certainty, so
every correspondence can be audited. See docs/ARCHITECTURE.md for complexity and
limits.

## D8: The IOCTL interface is a first-class comparison feature

While building Experiment C1, an added IOCTL was inlined by GCC into the existing
dispatch routine. It appeared only as "one changed function", and the first
scoring version rated it structurally consistent. For control-device drivers the
set of accepted IOCTL codes *is* the user-reachable attack surface. DriverGate
therefore extracts CTL_CODE-shaped constants from device-control handlers, diffs
them, scores them under "interface", and treats an interface deviation of 0.05 or
more as structurally anomalous. Limitation: codes hidden behind range arithmetic
or jump tables are not recovered.

## D9: Uncalibrated, component-wise scoring with explicit precedence

Components stay separate. The composite is a documented weighted sum.
Uncertainty is never folded into the composite. Instead it can override the
verdict to `insufficient_evidence`, so missing evidence can only reduce confidence,
never produce reassurance. Classification mismatch gives `unknown` before any
anomaly logic, so an unfamiliar driver is not called malicious.

## D10: Threat intelligence is metadata-only and kept separate

Hash records only (a LOLDrivers-format importer is provided; nothing is downloaded
automatically). A match changes the overall category, but the structural assessment
and all scores are computed and reported unchanged (Experiment G). The benchmark
uses synthetic records, so no detection-accuracy claim is made.

## D11: Project-local cargo home

Crates were fetched into `./.cargo-home` (gitignored, ~70 MB). This kept every
write for this task inside the project directory, including the dependency cache.
A normal `cargo build` with the user's own `CARGO_HOME` works as well.
