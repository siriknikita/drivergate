# Demonstration procedure (about 10 minutes)

Prerequisite: `cargo build --release -j 2`. All commands run from the repository
root. Generated files go to `demo-out/` (gitignored). `scripts/demo.sh` runs the
same steps unattended.

1. **Safety framing (1 min).** Everything is static: the fixtures are parsed and
   decoded, never executed. Show `fixtures/src/dg_sample.c` and fixtures/PROVENANCE.md.

2. **Analyse the reference (2 min).**
   ```sh
   ./target/release/drivergate analyze fixtures/bin/dg_sample_x64_O2.sys --mock-annotations \
       --format markdown --output demo-out/reference-analysis.md
   ```
   Point out the classification path (`kernel/wdm/control_device/software_only`), the
   dispatch table (CREATE/CLOSE/DEVICE_CONTROL, unload) and IOCTL codes recovered
   from stripped code, the capabilities, and the annotations section, which is
   labelled as interpretation.

3. **Register a trusted reference (1 min).**
   ```sh
   ./target/release/drivergate reference add fixtures/bin/dg_sample_x64_O2.sys --name dg-sample \
       --store demo-out/store --provenance "built from fixtures/src/dg_sample.c" \
       --trust "benign POC source, reproducible build" --force
   ```

4. **Benign variation (2 min).**
   ```sh
   ./target/release/drivergate compare dg-sample fixtures/bin/dg_sample_x64_O2_rebuild.sys --store demo-out/store
   ./target/release/drivergate compare dg-sample fixtures/bin/dg_sample_x64_Os.sys --store demo-out/store
   ```
   The rebuild has a different file hash but an identical canonical form (all
   scores 0). The -Os build is structurally different, but no capability or
   interface changed, and the verdict says so.

5. **Controlled modification (2 min).**
   ```sh
   ./target/release/drivergate compare dg-sample fixtures/bin/dg_sample_procnotify_x64_O2.sys \
       --store demo-out/store --format markdown --output demo-out/c2.md
   ```
   Walk through the findings: the new process-callback capability (unexpected for the
   template), the new IOCTLs with decoded CTL_CODE fields, the added callback function,
   and the evidence ids. The verdict is `potential_security_concern`, not "malware".

6. **Wrong reference (1 min).**
   ```sh
   ./target/release/drivergate compare dg-sample fixtures/bin/dg_filter_x64_O2.sys --store demo-out/store
   ```
   The verdict is `unknown` (no applicable reference), despite large raw differences.

7. **Full evaluation (1 min).**
   ```sh
   ./target/release/drivergate benchmark --output-dir demo-out/results
   ```
   7/7 experiments, including 22 malformed inputs and hostile annotations. Close
   with "what this does not establish" from docs/EVALUATION.md.
