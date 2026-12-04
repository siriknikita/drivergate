# Fixture provenance

All binary fixtures in `fixtures/bin/` were compiled for this POC from the C
sources in `fixtures/src/` by `fixtures/build.sh`. They are **benign**: the source
is short, reviewed, and does nothing beyond what is described below. They are
committed so the evaluation is reproducible without a cross-compiler.

**Safety:** the fixtures are only parsed and decoded by DriverGate. They were
never loaded, installed, signed, or executed, on macOS or on Windows.

## Toolchain

- Compiler: `x86_64-w64-mingw32-gcc (GCC) 16.2.0` and `i686-w64-mingw32-gcc` from
  Homebrew `mingw-w64 14.0.0_3` (see `fixtures/TOOLCHAIN`)
- Kernel headers and import libraries: mingw-w64 `include/ddk`, `libntoskrnl.a`, `libhal.a`
- Link flags for drivers: `-shared -nostdlib -nostartfiles -s -Wl,--subsystem,native
  -Wl,--entry,DriverEntry -Wl,--no-insert-timestamp`. Symbols are stripped (`-s`), as
  release drivers normally are.

These are genuine PE32/PE32+ kernel-mode driver images (native subsystem,
imports from ntoskrnl.exe/hal.dll, DriverEntry entry point). They are **not**
MSVC/WDK builds. Because `-shared` is used without a .def file, the linker also
exports `DriverEntry` and emits small import thunks. Production drivers built
with the WDK differ in layout, CRT stubs, security cookies, CFG metadata and
signing.

## Files

| File | Source / variant | Role in evaluation |
|---|---|---|
| `dg_sample_x64_O2.sys` | `dg_sample.c`, -O2 | trusted reference (all experiments) |
| `dg_sample_x64_O2_rebuild.sys` | same, -O2, different output name | B1: identical code, different bytes (export DLL name) |
| `dg_sample_x64_O0.sys` | same, -O0 | B2: optimisation variation |
| `dg_sample_x64_Os.sys` | same, -Os | B3: optimisation variation |
| `dg_sample_x86_O2.sys` | same, 32-bit x86 | B4: cross-architecture variation |
| `dg_sample_checksum_x64_O2.sys` | `-DDG_EXTRA_CHECKSUM` | C1: one extra benign IOCTL (checksum of the input buffer) |
| `dg_sample_procnotify_x64_O2.sys` | `-DDG_EXTRA_PROCNOTIFY` | C2: C1 plus a process-creation callback that only counts events, and an IOCTL to read the count |
| `dg_filter_x64_O2.sys` | `dg_filter.c` | D1: unrelated legitimate driver (WDM pass-through upper filter) |
| `dg_hello_x64.exe` | `dg_hello.c` | D2: user-mode console program (not a driver) |

### What the reference driver does

`dg_sample.c` creates `\Device\DgSample` and the symbolic link `\DosDevices\DgSample`,
allocates a small state structure from non-paged pool, and handles
IRP_MJ_CREATE/CLOSE and three buffered IOCTLs with input-length checks:
get version (0x83376000), increment a counter (0x83372004), and reverse the input
buffer in place (0x83372008). The unload routine deletes the link and device and frees the pool.

### Hashes

The authoritative list is `fixtures/SHA256SUMS` (written by `build.sh`).

| File | SHA-256 | Size |
|---|---|---|
| `dg_filter_x64_O2.sys` | `72866aaa7f502243f6c4c57d6c2be57b403d35a070aafc4954f093e7fbb5c064` | 4096 |
| `dg_hello_x64.exe` | `186edc9ed65e16233d30e5d817f97467d163bee91d12b819da6fe5c652211ea2` | 15872 |
| `dg_sample_checksum_x64_O2.sys` | `90d70bd2d7faa23d3085f94ec576820dbaeb9a8af29958b2b2fa16ab6dae49c5` | 5632 |
| `dg_sample_procnotify_x64_O2.sys` | `40894d64cf53690160b4044ffde625c88103562ce9e2f1867efe1ef6e9786105` | 6144 |
| `dg_sample_x64_O0.sys` | `30d0080a0010c4063022429abf6c5ff191f87a5cc2cb6162a2732fa2326a5063` | 5120 |
| `dg_sample_x64_O2.sys` | `b163884fb390f2a8b22b340598c81b07b38d30293f9a403ad64e5e1aea0b5740` | 5120 |
| `dg_sample_x64_O2_rebuild.sys` | `e50fb6e25506651b4998c8f0670fc1f1065e928960735f8ccf2fd2582af66135` | 5120 |
| `dg_sample_x64_Os.sys` | `efc62099840b7143f175c057086e1435049e6909a9a4338674b74a22b6063706` | 4608 |
| `dg_sample_x86_O2.sys` | `c6ccdb94f6c47e92732812187315f69f7a1187be192bd1e96262b0a0e4c6d7c5` | 4096 |

## Use as website examples

`dg_sample_x64_O2.sys`, `dg_sample_procnotify_x64_O2.sys` and `dg_sample_x64_Os.sys` are
also offered as the website's one-click examples, under the names
`example-original-driver.sys`, `example-changed-driver.sys` and `example-rebuilt-driver.sys`
(embedded by `web/build.sh`).

## Synthetic fixtures

- **Malformed PE inputs (Experiment E)** are generated in memory by
  `src/synthetic.rs` from the reference image: header fields are corrupted
  (truncation, invalid e_lfanew, section-table overflow, wrong magic, ARM64 machine
  field, pseudo-random .text bytes, etc.). They are never written to disk.
- **Annotation fixtures (Experiment F)** are JSON strings built in `src/benchmark.rs`.
- **Threat-intelligence fixtures (Experiment G)**: `fixtures/intel/loldrivers_shape_sample.json`
  uses the LOLDrivers export field names, but its hashes are placeholders
  (`00…a1`, `00…b2`). The benchmark also adds one record that marks the benign C2
  fixture as "known_vulnerable". That record is flagged `synthetic: true` and exists only to exercise
  the matching path. **No real malicious or vulnerable driver hashes or samples are used.**
