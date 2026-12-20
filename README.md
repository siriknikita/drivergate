# DriverGate (proof of concept)

DriverGate is a defensive **static-analysis** tool that compares a compiled
Windows kernel driver against a trusted reference implementation. It does this
through a canonical structural representation and an explainable anomaly score.
It runs natively on macOS (verified on an Apple-Silicon MacBook Pro, Rust 1.91).

> Research hypothesis: canonical structural and semantic representations of
> compiled drivers can expose security-relevant deviations from trusted
> implementations while reducing sensitivity to benign compiler- and
> implementation-dependent variation.

This repository is a small, reproducible feasibility experiment. **It is not a
production malware detector.** Its scores are uncalibrated and its conclusions
are qualified review guidance.

## For everyone (no technical knowledge needed)

- **Mac app:** `sh app/build.sh`, then open `app/build/DriverGate.app`.
- **Website:** `sh web/build.sh`, then open `web/site/index.html` (or host those files).

Both show one step at a time: choose one or more files, then read a plain-language result
for each, with an optional "compare with the original" step. Files never leave the computer.
See [web/README.md](web/README.md). `drivergate check FILE [--original FILE]` prints
the same plain result as JSON.

## Safety model

- Input binaries are untrusted data. They are parsed (goblin plus DriverGate's own
  bounded header checks) and decoded (iced-x86). They are never loaded,
  executed, emulated or installed. No VM, Wine or Rosetta is involved.
- Every parsing and recovery stage has explicit limits (file size, sections,
  imports, functions, instructions, strings). Malformed input produces a typed
  error, not a panic. This is tested in Experiment E.
- Strings and other text from binaries, and semantic annotations, are sanitised
  data. Annotation text is never interpreted as instructions (Experiment F).
- Nothing is sent over the network. The semantic layer uses a deterministic local
  mock provider or a local JSON file.
- Output files are written atomically. An existing file is replaced only if
  DriverGate created it.

## Build

Requirements: a Rust toolchain (tested with 1.91.1). No other system packages are
needed to build or run. mingw-w64 is only needed to *rebuild* the committed
fixtures.

```sh
cargo build --release -j 2        # ~21 s on an M4 Pro with 2 jobs
cargo test -j 2                   # unit + integration tests, including the full benchmark
cargo clippy --all-targets -- -D warnings
```

For this POC, dependencies were fetched into a project-local cargo home so that
nothing was written outside the project directory:
`CARGO_HOME=$PWD/.cargo-home cargo build -j 2`. That is optional.

## Usage

```sh
# single-binary analysis (JSON, or --format markdown)
drivergate analyze sample.sys --output analysis.json [--mock-annotations | --annotations ann.json]

# trusted reference repository (content-addressed, default ./dg-store)
drivergate reference add reference.sys --name reference-driver \
    --provenance "where it came from" --trust "why it is trusted" [--manufacturer M --product P --version V]
drivergate reference list
drivergate reference show reference-driver

# comparison: REFERENCE may be a file or a stored reference name (ref:NAME forces the store)
drivergate compare reference-driver sample.sys --output comparison.json [--intel intel.json] [--fail-on anomalous|concern]

# reports
drivergate report comparison.json --format markdown --output comparison.md
drivergate report analysis.json --format markdown

# metadata-only threat intelligence (LOLDrivers-format export -> DriverGate intel file)
drivergate intel import-loldrivers drivers.json --output intel.json

drivergate templates               # print the driver-category templates
drivergate benchmark               # run Experiments A-G on fixtures/bin, write results/
```

Exit codes: 0 ok · 2 usage · 3 I/O · 4 malformed / not PE / too large ·
5 unsupported · 6 JSON or schema · 7 reference store · 8 threat intel ·
10 verdict at or above `--fail-on` · 11 a benchmark expectation failed.

## Verdict categories

`structurally_consistent` · `structurally_anomalous` · `potential_security_concern` ·
`known_vulnerable` · `known_malicious` · `insufficient_evidence` · `unknown`.

The two `known_*` categories come **only** from hash matches against a supplied
metadata database, and they are reported separately from the structural
assessment. Every comparison also reports the structural assessment with threat
intelligence ignored. Being structurally consistent with a reference does not
establish that a driver is free of vulnerabilities.

## Results (summary)

`drivergate benchmark` met the expectation of all 7 experiments (A-G). It used
9 benign fixture binaries plus 22 in-memory malformed variants, and took 0.33 s
wall-clock on a cold first run (0.01 s warm) with 7.5 MB peak RSS (release build). See
[docs/EVALUATION.md](docs/EVALUATION.md) and [results/BENCHMARK.md](results/BENCHMARK.md).

**Scope of the evidence.** The fixtures are genuine PE kernel-driver images
compiled with mingw-w64 from small benign sources written for this POC. They are
not third-party production drivers, they are not MSVC/WDK builds, and they were never
loaded on Windows. The results therefore demonstrate the methodology on controlled
inputs. They do **not** measure detection accuracy on real-world drivers.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): pipeline, the three layers, matching algorithm, scoring, self-protection
- [docs/SCHEMAS.md](docs/SCHEMAS.md): JSON schemas and evidence identifiers
- [docs/DECISIONS.md](docs/DECISIONS.md): dependency evaluation and architectural decisions
- [docs/EVALUATION.md](docs/EVALUATION.md): experiments, results, what they do and do not establish
- [docs/DEMO.md](docs/DEMO.md): a short presentation script
- [fixtures/PROVENANCE.md](fixtures/PROVENANCE.md): how every fixture was produced

## Layout

```
src/pe.rs           bounded PE header validation + goblin extraction (Layer A)
src/disasm.rs       recursive-descent function recovery, CFG, register-value dataflow (Layer A)
src/evidence.rs     Layer A schema
src/canonical.rs    Layer B: normalisation, fingerprints, roles, dispatch/IOCTL interface
src/capabilities.rs import/instruction/string capability catalogue
src/classify.rs     hierarchical classification + category templates
src/annotate.rs     Layer C: annotation validation + deterministic mock provider
src/compare.rs      graph matching, diffs, findings
src/score.rs        component scores and verdicts
src/intel.rs        metadata-only known-threat records
src/store.rs        content-addressed reference repository
src/report.rs       Markdown reports (escaped)
src/benchmark.rs    Experiments A-G;  src/synthetic.rs malformed-input generator
fixtures/           benign sources, build script, compiled fixtures, provenance
results/            committed benchmark output (JSON + Markdown + per-comparison reports)
```

## Known limitations

- Supported architectures: x86 and x86-64. ARM64 and other machine types get
  header-level evidence only, and their comparisons are reported as `insufficient_evidence`.
- Function recovery is heuristic recursive descent. Jump tables and other indirect
  control flow are recorded as unresolved, not resolved. Overlapping or obfuscated
  code is not handled beyond being flagged.
- Normalisation abstracts register allocation and layout. It does not abstract
  instruction selection, inlining, or operand width. Different optimisation levels
  and architectures still produce large structural differences (Experiment B).
- IOCTL codes are recovered only when the compiler emits them as immediate
  comparisons in the device-control handler or its direct callees.
- Authenticode signatures are detected but not validated. Version resources
  (manufacturer, product, version) are not parsed; the reference metadata supplies them.
- Only one driver category template (WDM software-only control device) is
  implemented. The filter template is a schema stub.
- Scores, weights and thresholds are hand-set and uncalibrated.
