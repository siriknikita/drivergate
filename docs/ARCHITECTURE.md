# DriverGate architecture

## Pipeline

```text
driver binary
  └─ validation + SHA-256 + size limit ............ analysis.rs, util::read_bounded
  └─ PE/COFF metadata ............................. pe.rs (own bounded parser, then goblin under catch_unwind)
  └─ static disassembly + function recovery ....... disasm.rs (iced-x86, recursive descent, CFG, dataflow)
  └─ Layer A evidence ............................. evidence.rs
  └─ Layer B canonicalisation ..................... canonical.rs (+ capabilities.rs)
  └─ classification + template check .............. classify.rs
  └─ optional Layer C annotations ................. annotate.rs
  └─ reference selection .......................... store.rs (or a reference file)
  └─ structural + capability comparison ........... compare.rs
  └─ anomaly scoring + verdict .................... score.rs (+ intel.rs, kept separate)
  └─ report ....................................... report.rs (Markdown) / JSON
```

Each stage is a plain function with typed input and output. Errors are
`DgError` values with stable kinds and exit codes. There are no services,
databases or background processes. Concurrency is not used: each analysis is
single-threaded, and build/test parallelism is capped by the caller (`-j 2`).

## Three representation layers

| Layer | Type | Produced by | May change it |
|---|---|---|---|
| A: immutable evidence | `BinaryEvidence` | deterministic parsers/decoders | nothing (recomputed from the file) |
| B: canonical structure | `CanonicalRepr` | deterministic function of Layer A | nothing (recomputed) |
| C: semantic annotations | `AnnotationSet` | provider output, validated | provider; never feeds back into A or B |

The schema separates facts from inferences. Layer A holds only what was read or
decoded. Layer B holds normalised structure plus clearly labelled deterministic
heuristics: roles with `confidence` and `basis`, and classification with
`confidence` and `basis`. Layer C holds interpretations, each carrying evidence ids,
confidence, uncertainty and explanation. `Analysis::deterministic_json()` covers
A and B and is what the determinism tests compare. Annotations and `volatile`
(source path, timestamp) are excluded by construction.

### Layer A: evidence (`evidence.rs`)

- Identity: SHA-256 and size. Headers: machine, subsystem, characteristics, entry,
  image base, stored and recomputed checksum, link timestamp (recorded but never compared).
- Sections with flags, entropy and per-section SHA-256. Imports with IAT slot RVAs. Exports.
- Strings (ASCII and UTF-16LE, sanitised, bounded). Security directory presence (not validated).
  CodeView PDB path.
- Functions: start, discovery reasons (entry, export, pdata, call_target,
  tail_call_target, address_taken), basic blocks with terminators and successors,
  call sites (direct, import, via register, via thunk, indirect), address
  references, stores of function pointers to `[reg+disp]`, immediate constants,
  privileged instructions, and an import-thunk marker.
- Coverage: decoded vs executable bytes, unresolved indirect transfers, truncation.
- Unresolved regions: indirect calls and jumps, invalid instructions, overlapping
  code, analysis limits, uncovered executable runs, unsupported architecture.

**Function recovery.** Seeds come from the entry point, non-forwarded exports and
x64 `.pdata` entries. A worklist then adds direct call targets, tail-jump targets
and address-taken code pointers (`lea/mov/push` of an executable address). Within a
function, decoding follows the CFG. A jump is intra-function if it stays inside
the `.pdata` range, or (without `.pdata`) if it lands before the next known
function start. Calls to import routines that never return (e.g. `KeBugCheckEx`)
terminate blocks.

**Register-value dataflow.** A bounded forward dataflow over each function's CFG
tracks a few value kinds: register = import slot, register = function address, and
vector lanes holding function addresses. Its meet keeps only facts that agree on
every visited predecessor. This resolves `mov rsi,[IAT]; … call rsi` across blocks,
and finds the dispatch-table stores GCC emits as
`movq xmm0,[const]; punpcklqdq; movups [rcx+0x68],xmm0`.

### Layer B: canonical form (`canonical.rs`)

Normalisations, all listed in the output's `normalizations` field:

1. Addresses are replaced by reference kinds: `fn`, `loc`, `code`, `data`, `imp:<routine>`,
   or `str:<hash>`.
2. General-purpose registers are replaced by size class (`g8`, `g4`, …). The stack
   pointer stays distinct. Control, debug and segment registers keep their names
   (security relevant).
3. Blocks are ordered by DFS from the function entry, not by address.
4. Linker import thunks are collapsed into direct import edges and listed in `collapsed_thunks`.
5. Sign-extended 32-bit immediates are folded. Large displacements become a
   placeholder; struct offsets of 0x1000 or less are kept (e.g. `DRIVER_OBJECT+0x70`).
6. Link timestamp, checksum and section layout are excluded from fingerprints.

Per function: `exact_fp` (hash of the normalised token stream), `shape_fp` (CFG
topology plus import-call multiset), `raw_digest` (raw bytes, layout-sensitive),
and features (instruction, block and edge counts, cyclomatic number, back edges,
import calls, string references, constants, privileged-instruction categories,
table-store offsets). The stable id is `F-<first 12 hex of exact_fp>`, so it does
not depend on addresses.

**Roles** are deterministic heuristics:

- `entry_initialization` (entry point, high confidence).
- `dispatch:IRP_MJ_*` and `unload_routine` (medium): stores of a function address to
  `DRIVER_OBJECT` offsets in the entry function or its direct callees.
  x64: Unload `+0x68`, MajorFunction `+0x70+8·i`; x86: `+0x34` and `+0x38+4·i`.
- `add_device_candidate` (low).
- Import-based roles (low): request completion, forwarding, allocation, cleanup,
  device initialisation, callback registration.
- `registered_callback_candidate` (low).

**Interface:** dispatch table, unload, AddDevice candidate, and **IOCTL codes**.
IOCTL codes are CTL_CODE-shaped constants in the device-control handler and its
direct callees: function ≥ 0x800, plus a vendor device type ≥ 0x8000 or a small
Microsoft one. Each is decoded into device type, function, method and access.

**Capabilities** (`capabilities.rs`) map about 320 kernel routines in 30 groups, 13 privileged
instruction categories and `\Device\PhysicalMemory` references to capabilities
with low, medium or high sensitivity. Each capability lists its supporting
evidence ids. Routine-name variants are unified (Nt/Zw, Iof/Io, Obf/Ob).
Uncatalogued imports are kept under `cap:uncategorized_imports` and are never dropped.

`digest` is the SHA-256 of the canonical structure serialised with an empty
digest field. Two analyses of the same file with the same tool and configuration
produce the same digest. This is verified in Experiment A and by
`analysis_is_deterministic_for_every_fixture`.

### Layer C: annotations (`annotate.rs`)

The provider interface is "a list of JSON objects". Two providers exist: the
deterministic **mock** (names and responsibilities derived from roles) and a local
**file** (`drivergate.annotations/1`). A cloud provider is intentionally absent.
Validation per annotation:

- Rejected when: required fields are missing, the kind is not in
  `function_name / functional_role / parameter_types / return_type / driver_category /
  responsibility / security_observation`, confidence is outside [0, 1], the target or
  any evidence id is not in the evidence index, or no evidence is given.
- Flagged when: text was sanitised (control or bidi characters, length), text
  contains instruction-like phrases ("ignore previous", URLs, shell commands, "mark as
  safe", …), very high confidence rests on a single evidence item, two annotations
  for the same target and kind disagree, or a role claim conflicts with a
  medium/high-confidence deterministic role.

Annotations never alter evidence, fingerprints, scores or verdicts
(Experiment F checks all of these).

## Classification and templates (`classify.rs`)

Hierarchy: execution mode → framework → architectural role → functional category,
then manufacturer, product family and version. Every level is an `Inferred{value,
confidence, basis}`, and `unknown` is always allowed.

- Execution mode: native subsystem plus ntoskrnl/hal imports means kernel;
  GUI/CUI subsystem means user.
- Framework: a `WDFLDR.SYS` import means KMDF; any other kernel image is WDM
  (medium confidence); a user-mode DLL importing `WUDF*` means UMDF; anything else
  is not_a_driver.
- Role: FltRegisterFilter means minifilter; IoAttachDeviceToDeviceStack means
  filter; IoInvalidateDeviceRelations means bus (low); IoCreateDevice plus
  IoCreateSymbolicLink plus a DEVICE_CONTROL handler means control_device; a PnP
  handler alone means function (low).
- Functional category is inferred from class/port driver imports (NDIS, storport,
  portcls, USB, dxgkrnl, fltmgr, HID). A control device importing only ntoskrnl/hal
  is `software_only`.

Templates describe required and expected roles, expected capabilities, and
capabilities that are security-sensitive for the category. Only
`kernel/wdm/control-device` is implemented. It covers the class of small IOCTL
utility drivers that most "bring your own vulnerable driver" cases belong to.
`kernel/wdm/upper-filter` is a stub that demonstrates the schema. An unfamiliar
driver gets "no template" and comparisons against it end as `unknown`, not as
malicious.

## Structural comparison (`compare.rs`)

Each driver is an attributed directed graph G = (V, E, φ_V, φ_E). V is the
canonical functions (attributes: fingerprints, features, roles). E is the call
edges (attribute: call count). Import edges are attributes of V. Exact
graph-edit distance is not computed. A staged matcher builds a partial
correspondence instead:

1. **Role anchors.** A medium/high-confidence role held by exactly one function on
   each side (entry point, unload, each IRP_MJ handler). Both high gives certainty
   `confirmed`; otherwise `probable`.
2. **Exact fingerprints.** Identical `exact_fp` values that are unique on both sides.
3. **Call-graph propagation.** For each matched pair, mutual-best assignment among
   their unmatched callees, and among their unmatched callers. Repeated to a fixed point.
4. **Global greedy.** The remaining pairs, in descending similarity, accepted at
   similarity ≥ `min_match_similarity` (0.55). Then propagation runs once more.

Similarity is a weighted mean over the components that carry information:
import-call multiset Jaccard 0.30, constants 0.20, string references 0.15,
privileged instructions 0.10, roles 0.15, size closeness 0.10, CFG shape equality
0.05. Components where both sides are empty are dropped from the mean. A match
below `probable_match_similarity` (0.80), or whose runner-up candidate is within
0.05, is labelled `uncertain`.

**Complexity.** Stages 1-2 are O(n log n). Stage 3 is O(Σ d²) per round, where d is
the degree. Stage 4 is O(n·m·log(n·m)). The fixtures have a few dozen functions;
real drivers with 10³–10⁴ functions remain tractable for stages 1-3, while stage 4
is quadratic and would need blocking (e.g. by import signature) at scale.

**Outputs:** matched pairs (method, similarity, certainty, feature deltas),
added and removed functions with their best candidates, call-edge changes
(`confirmed` when both endpoints are confidently matched, `uncertain` otherwise),
import and export set differences, capability changes (marked
`unexpected_for_template` where applicable), dispatch and IOCTL changes,
privileged-instruction changes, coverage notes, and findings. Every finding states
what was observed, why it matters, and which evidence ids support it.

**Limitations.** Inlining, outlining and function splitting change V itself and
appear as added or removed functions (Experiment B2). Small, similar helpers can
be confused, which is why the `uncertain` label exists. Normalisation does not
make code produced by different optimisation levels identical.

## Scoring (`score.rs`)

These are experimental and uncalibrated. All weights and thresholds live in
`ScoringConfig` (see `examples/scoring-default.json`, override with `--scoring`), and
every component is reported with its formula and inputs.

| Component | Formula (default constants) |
|---|---|
| structural | min(1, (removed + added + 0.5·changed + 0.25·uncertain + 0.1·internal edge changes) / max(n_ref, n_sample)) |
| capability | min(1, (Σ w(added) + 0.5·Σ w(removed)) / 2.0), w = 0.25 / 0.6 / 1.0 for low / medium / high |
| interface | 0.4·(1−J(imports)) + 0.2·(1−J(dispatch majors)) + 0.1·(1−J(exports)) + 0.3·(1−J(IOCTL codes)) |
| provenance | 0.5 if the reference has a signature blob and the sample does not, + 0.25 if the sample checksum is invalid while the reference's is valid, + 0.25 if the sample has a W+X section and the reference does not |
| security | min(1, Σ over added medium/high or template-unexpected capabilities of w · (1 if unexpected for the template, else 0.5) / 1.0) |
| uncertainty | min(1, max(side_ref, side_sample) + 0.3·uncertain/matched); side = 1 if unsupported, else 0.4·(1−decoded) + 0.3·min(1, unresolved indirect / functions) + 0.3·truncated / functions |
| composite | 0.35·structural + 0.20·capability + 0.15·interface + 0.10·provenance + 0.20·security (uncertainty is reported, not added) |

**Verdict precedence:**

1. A threat-intel hash match gives `known_malicious` or `known_vulnerable` (the
   structural assessment is still reported).
2. uncertainty ≥ 0.60 gives `insufficient_evidence`.
3. An incompatible classification or no template gives `unknown`.
4. security ≥ 0.25 gives `potential_security_concern`.
5. composite ≥ 0.10, structural ≥ 0.20 or interface ≥ 0.05 gives `structurally_anomalous`.
   It is qualified as "consistent with build variation" when capability and interface are both 0.
6. Otherwise `structurally_consistent`.

Missing evidence raises uncertainty. It never lowers other components.

## Security of DriverGate itself

| Threat | Mitigation |
|---|---|
| Malformed PE, bad offsets, integer overflow | own header parser with checked arithmetic; raw section ranges validated against file size before goblin; goblin called under `catch_unwind` |
| Excessive allocation | file-size limit (64 MiB), section count (96), SizeOfImage (512 MiB), import/export/pdata/string limits |
| Unbounded analysis or recursion | iterative worklists only (no recursion over binary data); per-function and global instruction budgets; function limit; bounded dataflow iterations |
| Untrusted text / prompt injection | strings and annotation text sanitised (control, zero-width and bidi characters escaped; length bounded); Markdown/HTML escaped in reports; annotation text is data and has no code path to actions |
| Untrusted annotations | schema and evidence-index validation; reject or flag; no effect on A/B/scores |
| Path traversal | reference names restricted to `[A-Za-z0-9._-]`, no `..`; analysis object names validated on load; symlinked store directories refused |
| Clobbering user files | `write_output` refuses to overwrite files DriverGate did not produce, refuses symlinks, writes atomically |
| Tampered reference store | records are integrity-checked (SHA-256 and recomputed canonical digest) on load |
| Unsafe code | `#![forbid(unsafe_code)]` in library and binary |

No external analysis tool is spawned, so subprocess sandboxing is not needed.
A future Ghidra adapter should run in a separate, resource-limited process with a
temporary project directory.

## Storage

- Store (default `./dg-store`): `references/<name>.json` and
  `objects/<sha256>.<config-hash-16>.analysis.json`. Binaries are **not copied**:
  the record keeps the SHA-256 and the source path.
- Disassembly listings and intermediate representations are not retained. Layer B
  can be recomputed from the binary with the recorded tool versions and config.
- Cleanup: everything DriverGate creates lives in the store directory, the
  `--output` paths you choose, and `results/`. Removing a store directory deletes
  only DriverGate data. There is no hidden cache.
