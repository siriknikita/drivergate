#!/bin/sh
# Runs the DriverGate demonstration (docs/DEMO.md) and records resource usage.
# Static analysis only: the fixture binaries are parsed, never executed.
set -eu
cd "$(dirname "$0")/.."
BIN=./target/release/drivergate
OUT=demo-out
[ -x "$BIN" ] || cargo build --release -j 2
mkdir -p "$OUT"

run() { echo; echo "\$ drivergate $*"; "$BIN" "$@"; }

run analyze fixtures/bin/dg_sample_x64_O2.sys --mock-annotations --format markdown --output "$OUT/reference-analysis.md"
run reference add fixtures/bin/dg_sample_x64_O2.sys --name dg-sample --store "$OUT/store" \
    --provenance "built from fixtures/src/dg_sample.c (mingw-w64 -O2)" --trust "benign POC source, reproducible build" --force >/dev/null
run compare dg-sample fixtures/bin/dg_sample_x64_O2_rebuild.sys --store "$OUT/store" --output "$OUT/b1.json"
run compare dg-sample fixtures/bin/dg_sample_x64_Os.sys --store "$OUT/store" --output "$OUT/b3.json"
run compare dg-sample fixtures/bin/dg_sample_procnotify_x64_O2.sys --store "$OUT/store" --format markdown --output "$OUT/c2.md"
run compare dg-sample fixtures/bin/dg_filter_x64_O2.sys --store "$OUT/store" --output "$OUT/d1.json"
echo
echo "\$ drivergate benchmark (with /usr/bin/time -l)"
/usr/bin/time -l "$BIN" benchmark --output-dir "$OUT/results" 2>&1 | grep -E "PASS|FAIL|experiments|real|maximum resident"
echo
echo "Reports written to $OUT/"
