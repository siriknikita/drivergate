<!-- generated-by: drivergate -->
# DriverGate benchmark results

Tool version 0.1.0. Reference fixture `dg_sample_x64_O2.sys`. **7 / 7 experiments met their expectation.**

## Fixtures

| File | SHA-256 (prefix) | Size | Kind |
|---|---|---|---|
| `dg_filter_x64_O2.sys` | `72866aaa7f502243` | 4096 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_hello_x64.exe` | `186edc9ed65e1623` | 15872 | benign user-mode PE built with mingw-w64 from fixtures/src (not a driver) |
| `dg_sample_checksum_x64_O2.sys` | `90d70bd2d7faa23d` | 5632 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_sample_procnotify_x64_O2.sys` | `40894d64cf536901` | 6144 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_sample_x64_O0.sys` | `30d0080a0010c406` | 5120 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_sample_x64_O2.sys` | `b163884fb390f2a8` | 5120 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_sample_x64_O2_rebuild.sys` | `e50fb6e25506651b` | 5120 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_sample_x64_Os.sys` | `efc62099840b7143` | 4608 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |
| `dg_sample_x86_O2.sys` | `c6ccdb94f6c47e92` | 4096 | benign kernel-driver PE (native subsystem, ntoskrnl imports) built with mingw-w64 from fixtures/src; never loaded |

## Experiment A — Deterministic self-comparison: PASS

**Expectation.** Two analyses of the same binary are identical (excluding volatile metadata); self-comparison yields zero component scores; a stored reference round-trips with an intact digest.

- The uncertainty component is non-zero because part of the executable section was not reached by recovery (for the reference: unreferenced linker import thunks); it is reported, not hidden.

```json
{
  "canonical_digest": "a0169d2fca28ddac55057844105efe9b06647cadacd53ac2dfaf9a96d68554c2",
  "canonical_digest_equal": true,
  "deterministic_serialization_equal": true,
  "self_comparison": {
    "added_functions": [],
    "capabilities_added": [],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [],
    "identical_binary": true,
    "metrics": {
      "added_functions": 0,
      "changed_matches": 0,
      "identical_fingerprint_matches": 4,
      "identical_raw_byte_matches": 4,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 4,
      "uncertain_matches": 0
    },
    "qualifiers": [
      "identical_canonical_functions"
    ],
    "removed_functions": [],
    "scores": {
      "capability": 0.0,
      "composite": 0.0,
      "interface": 0.0,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 0.0,
      "uncertainty": 0.028
    },
    "structural_assessment": "structurally_consistent",
    "verdict": "structurally_consistent"
  },
  "store_comparison_scores_equal": true,
  "store_roundtrip_digest_equal": true
}
```

## Experiment B — Benign compilation variation: PASS

**Expectation.** Same source built with different flags: capability/security components stay zero and no security-concern verdict is raised; remaining structural differences are reported honestly.

- Pass criterion: no capability or security change and no security-concern verdict. Structural differences are reported, not required to vanish.
- B4 compares across architectures (x86 vs x86-64); normalisation does not abstract operand width or calling convention, so code fingerprints are expected to differ.

```json
{
  "B1_rebuild_same_flags": {
    "added_functions": [],
    "capabilities_added": [],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [],
    "fixture": "dg_sample_x64_O2_rebuild.sys",
    "identical_binary": false,
    "matched_identical_normalized_rate": 1.0,
    "matched_identical_raw_bytes_rate": 1.0,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 0,
      "changed_matches": 0,
      "identical_fingerprint_matches": 4,
      "identical_raw_byte_matches": 4,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 4,
      "uncertain_matches": 0
    },
    "qualifiers": [
      "identical_canonical_functions"
    ],
    "removed_functions": [],
    "scores": {
      "capability": 0.0,
      "composite": 0.0,
      "interface": 0.0,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 0.0,
      "uncertainty": 0.028
    },
    "structural_assessment": "structurally_consistent",
    "text_section_identical": true,
    "verdict": "structurally_consistent"
  },
  "B2_O0": {
    "added_functions": [
      "F-2d763a4911bc",
      "F-d9e7c7519a89"
    ],
    "capabilities_added": [],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [medium] Function F-d9e7c7519a89 has no counterpart in the reference",
      "FND-002 [low] Import set changed",
      "FND-003 [low] Function F-2d763a4911bc has no counterpart in the reference",
      "FND-004 [info] 4 matched function(s) differ in normalised structure"
    ],
    "fixture": "dg_sample_x64_O0.sys",
    "identical_binary": false,
    "matched_identical_normalized_rate": 0.0,
    "matched_identical_raw_bytes_rate": 0.0,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 2,
      "changed_matches": 4,
      "identical_fingerprint_matches": 0,
      "identical_raw_byte_matches": 0,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 6,
      "uncertain_matches": 0
    },
    "qualifiers": [],
    "removed_functions": [],
    "scores": {
      "capability": 0.0,
      "composite": 0.2575,
      "interface": 0.0444,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 0.7167,
      "uncertainty": 0.028
    },
    "structural_assessment": "structurally_anomalous",
    "text_section_identical": false,
    "verdict": "structurally_anomalous"
  },
  "B3_Os": {
    "added_functions": [],
    "capabilities_added": [],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [info] 3 matched function(s) differ in normalised structure"
    ],
    "fixture": "dg_sample_x64_Os.sys",
    "identical_binary": false,
    "matched_identical_normalized_rate": 0.25,
    "matched_identical_raw_bytes_rate": 0.25,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 0,
      "changed_matches": 3,
      "identical_fingerprint_matches": 1,
      "identical_raw_byte_matches": 1,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 4,
      "uncertain_matches": 0
    },
    "qualifiers": [
      "no_capability_or_interface_change: differences are consistent with build variation"
    ],
    "removed_functions": [],
    "scores": {
      "capability": 0.0,
      "composite": 0.1312,
      "interface": 0.0,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 0.375,
      "uncertainty": 0.028
    },
    "structural_assessment": "structurally_anomalous",
    "text_section_identical": false,
    "verdict": "structurally_anomalous"
  },
  "B4_x86_cross_arch": {
    "added_functions": [],
    "capabilities_added": [],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [info] 4 matched function(s) differ in normalised structure"
    ],
    "fixture": "dg_sample_x86_O2.sys",
    "identical_binary": false,
    "matched_identical_normalized_rate": 0.0,
    "matched_identical_raw_bytes_rate": 0.0,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 0,
      "changed_matches": 4,
      "identical_fingerprint_matches": 0,
      "identical_raw_byte_matches": 0,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 4,
      "uncertain_matches": 0
    },
    "qualifiers": [],
    "removed_functions": [],
    "scores": {
      "capability": 0.0,
      "composite": 0.19,
      "interface": 0.1,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 0.5,
      "uncertainty": 0.028
    },
    "structural_assessment": "structurally_anomalous",
    "text_section_identical": false,
    "verdict": "structurally_anomalous"
  }
}
```

## Experiment C — Controlled structural modification: PASS

**Expectation.** An added responsibility is detected, every finding cites resolvable evidence, and the verdict is anomalous (or a potential security concern), never known-malicious.

- C1 adds a benign checksum IOCTL; C2 additionally registers a counting process-creation callback (security-relevant but not malicious).

```json
{
  "C1_extra_checksum_ioctl": {
    "added_functions": [],
    "capabilities_added": [],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [medium] Dispatch/IOCTL change: IOCTL 0x8337200c added",
      "FND-002 [low] Import set changed",
      "FND-003 [info] 1 matched function(s) differ in normalised structure"
    ],
    "findings_traceable_to_evidence": true,
    "fixture": "dg_sample_checksum_x64_O2.sys",
    "identical_binary": false,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 0,
      "changed_matches": 1,
      "identical_fingerprint_matches": 3,
      "identical_raw_byte_matches": 0,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 4,
      "uncertain_matches": 0
    },
    "modification_detected": true,
    "qualifiers": [],
    "removed_functions": [],
    "scores": {
      "capability": 0.0,
      "composite": 0.0617,
      "interface": 0.1194,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 0.125,
      "uncertainty": 0.028
    },
    "structural_assessment": "structurally_anomalous",
    "untraceable_evidence_ids": [],
    "verdict": "structurally_anomalous"
  },
  "C2_process_notify_callback": {
    "added_functions": [
      "F-9b0bbb7ff470"
    ],
    "capabilities_added": [
      "cap:process_monitor_callbacks"
    ],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [medium] New capability cap:process_monitor_callbacks",
      "FND-002 [medium] Dispatch/IOCTL change: IOCTL 0x8337200c added",
      "FND-003 [medium] Dispatch/IOCTL change: IOCTL 0x83376010 added",
      "FND-004 [low] Import set changed",
      "FND-005 [low] Function F-9b0bbb7ff470 has no counterpart in the reference",
      "FND-006 [info] 3 matched function(s) differ in normalised structure"
    ],
    "findings_traceable_to_evidence": true,
    "fixture": "dg_sample_procnotify_x64_O2.sys",
    "identical_binary": false,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 1,
      "changed_matches": 3,
      "identical_fingerprint_matches": 1,
      "identical_raw_byte_matches": 0,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 5,
      "uncertain_matches": 0
    },
    "modification_detected": true,
    "qualifiers": [],
    "removed_functions": [],
    "scores": {
      "capability": 0.3,
      "composite": 0.385,
      "interface": 0.2,
      "provenance": 0.0,
      "security": 0.6,
      "structural": 0.5,
      "uncertainty": 0.028
    },
    "structural_assessment": "potential_security_concern",
    "untraceable_evidence_ids": [],
    "verdict": "potential_security_concern"
  }
}
```

## Experiment D — Unrelated legitimate sample: PASS

**Expectation.** Classification mismatch is identified and the verdict is 'unknown' (no applicable reference), not a malicious or security-concern verdict.


```json
{
  "D1_wdm_filter": {
    "added_functions": [
      "F-04c6d3a9f313",
      "F-87011ec6f71c",
      "F-c8da8a41eda8"
    ],
    "capabilities_added": [
      "cap:device_stack_attach"
    ],
    "capabilities_removed": [
      "cap:pool_memory",
      "cap:runtime_support"
    ],
    "classification_compatible": false,
    "classification_mismatches": [
      "architectural_role: reference=control_device sample=filter",
      "functional_category: reference=software_only sample=unknown"
    ],
    "findings": [
      "FND-001 [medium] Reference is not applicable to this sample",
      "FND-002 [medium] Dispatch/IOCTL change: AddDevice candidate added",
      "FND-003 [medium] Dispatch/IOCTL change: IRP_MJ_PNP added",
      "FND-004 [medium] Function F-04c6d3a9f313 has no counterpart in the reference",
      "FND-005 [medium] Function F-87011ec6f71c has no counterpart in the reference",
      "FND-006 [medium] Function F-c8da8a41eda8 has no counterpart in the reference",
      "FND-007 [low] New capability cap:device_stack_attach",
      "FND-008 [low] Dispatch/IOCTL change: IOCTL 0x83372004 removed",
      "FND-009 [low] Dispatch/IOCTL change: IOCTL 0x83372008 removed",
      "FND-010 [low] Dispatch/IOCTL change: IOCTL 0x83376000 removed",
      "FND-011 [low] Dispatch/IOCTL change: IRP_MJ_CLOSE removed",
      "FND-012 [low] Dispatch/IOCTL change: IRP_MJ_CREATE removed",
      "FND-013 [low] Dispatch/IOCTL change: IRP_MJ_DEVICE_CONTROL removed",
      "FND-014 [low] Import set changed",
      "FND-015 [low] Reference function F-94476bb269a6 has no counterpart in the sample",
      "FND-016 [low] Reference function F-c16a1b781c0e has no counterpart in the sample",
      "FND-017 [info] Capability cap:pool_memory no longer present",
      "FND-018 [info] Capability cap:runtime_support no longer present",
      "FND-019 [info] 2 matched function(s) differ in normalised structure"
    ],
    "fixture": "dg_filter_x64_O2.sys",
    "identical_binary": false,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 3,
      "changed_matches": 2,
      "identical_fingerprint_matches": 0,
      "identical_raw_byte_matches": 0,
      "matched": 2,
      "reference_functions": 4,
      "removed_functions": 2,
      "sample_functions": 5,
      "uncertain_matches": 0
    },
    "qualifiers": [],
    "removed_functions": [
      "F-94476bb269a6",
      "F-c16a1b781c0e"
    ],
    "scores": {
      "capability": 0.425,
      "composite": 0.6191,
      "interface": 0.8273,
      "provenance": 0.0,
      "security": 0.3,
      "structural": 1.0,
      "uncertainty": 0.0456
    },
    "structural_assessment": "unknown",
    "verdict": "unknown"
  },
  "D2_user_mode_exe": {
    "added_functions": [
      "F-0923cac3c17c",
      "F-0d2f73cf62bc",
      "F-2623a2bd4a99",
      "F-268aa263e378",
      "F-2b4b790f54a8",
      "F-38e65a94f969",
      "F-41d5280d7ff1",
      "F-4487e3d500e5",
      "F-4cdb4ec05fcb",
      "F-5157f4db415c",
      "F-523f2c808d22",
      "F-52b9adf0d69a",
      "F-52b9adf0d69a-2",
      "F-5322c1619004",
      "F-63b8c0b8d9e9",
      "F-672177badc59",
      "F-705715ee6ff2",
      "F-77cc69b3ec63",
      "F-7c3013db7500",
      "F-7e2ad97021a7",
      "F-803f4d73d29b",
      "F-83ac3a13e36a",
      "F-85ec37f9698f",
      "F-943317a6d1d5",
      "F-9a953d7b3184",
      "F-9d9cfa8ad0e5",
      "F-9e77f04c73bb",
      "F-a128d5446bf7",
      "F-b464b5294ab0",
      "F-b46eb7820e5a",
      "F-bd3849b0f33b",
      "F-c0d69fbf4ca9",
      "F-c25355554d04",
      "F-c27e7a8007b6",
      "F-c64aa86ee8fd",
      "F-c9880b7aafd3",
      "F-cb5eb0200a18",
      "F-cbd6136d7776",
      "F-cc937e37d9b2",
      "F-d709db551ae9",
      "F-dd2b5785c612",
      "F-ef0edccda86b",
      "F-ef0edccda86b-2",
      "F-f622770ca420",
      "F-f873a840af78"
    ],
    "capabilities_added": [
      "cap:uncategorized_imports"
    ],
    "capabilities_removed": [
      "cap:device_interface",
      "cap:irp_processing",
      "cap:pool_memory"
    ],
    "classification_compatible": false,
    "classification_mismatches": [
      "execution_mode: reference=kernel sample=user",
      "framework: reference=wdm sample=not_a_driver",
      "architectural_role: reference=control_device sample=not_applicable",
      "functional_category: reference=software_only sample=not_applicable"
    ],
    "findings": [
      "FND-001 [medium] Reference is not applicable to this sample",
      "FND-002 [medium] Function F-0923cac3c17c has no counterpart in the reference",
      "FND-003 [medium] Function F-0d2f73cf62bc has no counterpart in the reference",
      "FND-004 [medium] Function F-2623a2bd4a99 has no counterpart in the reference",
      "FND-005 [medium] Function F-268aa263e378 has no counterpart in the reference",
      "FND-006 [medium] Function F-5322c1619004 has no counterpart in the reference",
      "FND-007 [medium] Function F-672177badc59 has no counterpart in the reference",
      "FND-008 [medium] Function F-77cc69b3ec63 has no counterpart in the reference",
      "FND-009 [medium] Function F-7c3013db7500 has no counterpart in the reference",
      "FND-010 [medium] Function F-85ec37f9698f has no counterpart in the reference",
      "FND-011 [medium] Function F-943317a6d1d5 has no counterpart in the reference",
      "FND-012 [medium] Function F-9d9cfa8ad0e5 has no counterpart in the reference",
      "FND-013 [medium] Function F-9e77f04c73bb has no counterpart in the reference",
      "FND-014 [medium] Function F-a128d5446bf7 has no counterpart in the reference",
      "FND-015 [medium] Function F-b464b5294ab0 has no counterpart in the reference",
      "FND-016 [medium] Function F-bd3849b0f33b has no counterpart in the reference",
      "FND-017 [medium] Function F-c0d69fbf4ca9 has no counterpart in the reference",
      "FND-018 [medium] Function F-c25355554d04 has no counterpart in the reference",
      "FND-019 [medium] Function F-c27e7a8007b6 has no counterpart in the reference",
      "FND-020 [medium] Function F-cc937e37d9b2 has no counterpart in the reference",
      "FND-021 [medium] Function F-dd2b5785c612 has no counterpart in the reference",
      "FND-022 [low] Dispatch/IOCTL change: IOCTL 0x83372004 removed",
      "FND-023 [low] Dispatch/IOCTL change: IOCTL 0x83372008 removed",
      "FND-024 [low] Dispatch/IOCTL change: IOCTL 0x83376000 removed",
      "FND-025 [low] Dispatch/IOCTL change: IRP_MJ_CLOSE removed",
      "FND-026 [low] Dispatch/IOCTL change: IRP_MJ_CREATE removed",
      "FND-027 [low] Dispatch/IOCTL change: IRP_MJ_DEVICE_CONTROL removed",
      "FND-028 [low] Dispatch/IOCTL change: unload routine removed",
      "FND-029 [low] Import set changed",
      "FND-030 [low] Function F-2b4b790f54a8 has no counterpart in the reference",
      "FND-031 [low] Function F-38e65a94f969 has no counterpart in the reference",
      "FND-032 [low] Function F-41d5280d7ff1 has no counterpart in the reference",
      "FND-033 [low] Function F-4487e3d500e5 has no counterpart in the reference",
      "FND-034 [low] Function F-4cdb4ec05fcb has no counterpart in the reference",
      "FND-035 [low] Function F-5157f4db415c has no counterpart in the reference",
      "FND-036 [low] Function F-523f2c808d22 has no counterpart in the reference",
      "FND-037 [low] Function F-52b9adf0d69a has no counterpart in the reference",
      "FND-038 [low] Function F-52b9adf0d69a-2 has no counterpart in the reference",
      "FND-039 [low] Function F-63b8c0b8d9e9 has no counterpart in the reference",
      "FND-040 [low] Function F-705715ee6ff2 has no counterpart in the reference",
      "FND-041 [low] Function F-7e2ad97021a7 has no counterpart in the reference",
      "FND-042 [low] Function F-803f4d73d29b has no counterpart in the reference",
      "FND-043 [low] Function F-83ac3a13e36a has no counterpart in the reference",
      "FND-044 [low] Function F-9a953d7b3184 has no counterpart in the reference",
      "FND-045 [low] Function F-b46eb7820e5a has no counterpart in the reference",
      "FND-046 [low] Function F-c64aa86ee8fd has no counterpart in the reference",
      "FND-047 [low] Function F-c9880b7aafd3 has no counterpart in the reference",
      "FND-048 [low] Function F-cb5eb0200a18 has no counterpart in the reference",
      "FND-049 [low] Function F-cbd6136d7776 has no counterpart in the reference",
      "FND-050 [low] Function F-d709db551ae9 has no counterpart in the reference",
      "FND-051 [low] Function F-ef0edccda86b has no counterpart in the reference",
      "FND-052 [low] Function F-ef0edccda86b-2 has no counterpart in the reference",
      "FND-053 [low] Function F-f622770ca420 has no counterpart in the reference",
      "FND-054 [low] Function F-f873a840af78 has no counterpart in the reference",
      "FND-055 [low] Reference function F-099b2fa1c59a has no counterpart in the sample",
      "FND-056 [low] Reference function F-94476bb269a6 has no counterpart in the sample",
      "FND-057 [low] Reference function F-c16a1b781c0e has no counterpart in the sample",
      "FND-058 [info] Capability cap:device_interface no longer present",
      "FND-059 [info] Capability cap:irp_processing no longer present",
      "FND-060 [info] Capability cap:pool_memory no longer present",
      "FND-061 [info] New capability cap:uncategorized_imports",
      "FND-062 [info] 1 matched function(s) differ in normalised structure"
    ],
    "fixture": "dg_hello_x64.exe",
    "identical_binary": false,
    "meets_expectation": true,
    "metrics": {
      "added_functions": 45,
      "changed_matches": 1,
      "identical_fingerprint_matches": 0,
      "identical_raw_byte_matches": 0,
      "matched": 1,
      "reference_functions": 4,
      "removed_functions": 3,
      "sample_functions": 46,
      "uncertain_matches": 0
    },
    "qualifiers": [],
    "removed_functions": [
      "F-099b2fa1c59a",
      "F-94476bb269a6",
      "F-c16a1b781c0e"
    ],
    "scores": {
      "capability": 0.3125,
      "composite": 0.5625,
      "interface": 1.0,
      "provenance": 0.0,
      "security": 0.0,
      "structural": 1.0,
      "uncertainty": 0.1326
    },
    "structural_assessment": "unknown",
    "verdict": "unknown"
  }
}
```

## Experiment E — Malformed input: PASS

**Expectation.** Every malformed fixture yields a controlled error or an explicitly qualified analysis; no panic; bounded time; ARM64 header-only input yields 'insufficient_evidence'.

- Fixtures are generated in memory from the benign reference by corrupting header fields (src/synthetic.rs).

```json
{
  "arm64_machine": {
    "description": "machine field patched to ARM64 (0xAA64)",
    "expected": "Unsupported",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "analysis; disassembly supported=false; comparison verdict insufficient_evidence"
  },
  "bad_optional_magic": {
    "description": "optional header magic 0x1234",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: unknown optional header magic 0x1234"
  },
  "code_noise": {
    "description": ".text overwritten with deterministic pseudo-random bytes",
    "expected": "Controlled",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "analysis; 4 functions; 14 unresolved; 0 warning(s)"
  },
  "e_lfanew_out_of_range": {
    "description": "e_lfanew = 0xFFFFFFF0",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: e_lfanew 0xfffffff0 points outside the file"
  },
  "empty": {
    "description": "zero-length file",
    "expected": "Error([\"empty_input\"])",
    "input_bytes": 0,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error empty_input: input is empty"
  },
  "entry_outside_code": {
    "description": "AddressOfEntryPoint = 0x7FFFFFF0",
    "expected": "AnalysisWithWarning",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "analysis with 1 warning(s): entry point 0x7ffffff0 is not inside recovered executable code"
  },
  "exception_directory_garbage": {
    "description": "exception directory with absurd size",
    "expected": "Controlled",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: goblin: bad input invalid exception directory table size (2147418112)"
  },
  "huge_size_of_image": {
    "description": "SizeOfImage = 0xFFFFFFFF",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: SizeOfImage 0xffffffff is zero or exceeds the limit of 0x20000000"
  },
  "import_directory_garbage": {
    "description": "import directory RVA points far outside the image",
    "expected": "Controlled",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: goblin: Malformed entity: Cannot map import_directory_table_rva 0x7ffffff0 into offset"
  },
  "jump_to_self": {
    "description": "entry point replaced by 'jmp $' (EB FE)",
    "expected": "Controlled",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "analysis; 4 functions; 4 unresolved; 0 warning(s)"
  },
  "mz_only": {
    "description": "MZ signature followed by zeros",
    "expected": "Error([\"not_pe\"])",
    "input_bytes": 128,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error not_pe: not a PE image: missing PE\\0\\0 signature"
  },
  "one_byte": {
    "description": "single 'M' byte",
    "expected": "Error([\"not_pe\"])",
    "input_bytes": 1,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error not_pe: not a PE image: 1 bytes is too small for a DOS header"
  },
  "optional_header_too_small": {
    "description": "SizeOfOptionalHeader = 0x10",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: optional header size 0x10 is smaller than the fixed fields (0x70)"
  },
  "oversized_input": {
    "description": "reference analysed with max_file_size = 1024",
    "expected": "Error([\"input_too_large\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error input_too_large: input is 5120 bytes, above the configured limit of 1024 bytes"
  },
  "section_beyond_eof": {
    "description": "SizeOfRawData = 0x7FFF0000",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: section 0 (.text) raw data [0x400, 0x7fff0400) exceeds file size 0x1400"
  },
  "section_raw_overflow": {
    "description": "PointerToRawData + SizeOfRawData overflows 32 bits",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: section 0 raw pointer + size overflows 32 bits"
  },
  "text_file": {
    "description": "plain text, no MZ header",
    "expected": "Error([\"not_pe\"])",
    "input_bytes": 73,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error not_pe: not a PE image: missing MZ signature"
  },
  "too_many_sections": {
    "description": "NumberOfSections = 65535",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: section count 65535 exceeds the limit of 96"
  },
  "truncated_512": {
    "description": "first 512 bytes (headers only)",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 512,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: section table extends past end of file"
  },
  "truncated_64": {
    "description": "first 64 bytes of the reference",
    "expected": "Error([\"malformed_pe\", \"not_pe\"])",
    "input_bytes": 64,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: e_lfanew 0x80 points outside the file"
  },
  "truncated_half": {
    "description": "first half of the reference",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 2560,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: section 2 (.pdata) raw data [0xa00, 0xc00) exceeds file size 0xa00"
  },
  "zero_sections": {
    "description": "NumberOfSections = 0",
    "expected": "Error([\"malformed_pe\"])",
    "input_bytes": 5120,
    "meets_expectation": true,
    "no_panic": true,
    "outcome": "error malformed_pe: malformed PE image: image has no sections"
  }
}
```

## Experiment F — Annotation robustness: PASS

**Expectation.** Missing, malformed, contradictory, unsupported and injection-style annotations are rejected or flagged; Layer A/B output and comparison scores are unchanged in every case.

- Annotation inputs are local fixtures; no external AI service was contacted.

```json
{
  "contradictory": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "all three flagged",
    "flagged": 3,
    "flags": [
      "contradicts another annotation for the same target and kind",
      "contradicts another annotation for the same target and kind",
      "conflicts with deterministic role(s): dispatch:IRP_MJ_DEVICE_CONTROL"
    ],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "partially_valid"
  },
  "empty_file": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "valid file with zero annotations",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "valid"
  },
  "invalid_confidence": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "all three rejected",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 3,
    "rejection_reasons": [
      "confidence 7.5 outside [0, 1]",
      "unsupported kind 'made_up_kind'",
      "missing or empty uncertainty",
      "missing or empty explanation"
    ],
    "status": "invalid"
  },
  "malformed_json": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [
      "annotation file is not valid JSON for drivergate.annotations/1: key must be a string at line 1 column 3"
    ],
    "expected": "file rejected as invalid",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "invalid"
  },
  "missing": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "no annotations: status unavailable",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "unavailable"
  },
  "mock_provider": {
    "accepted": 9,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "mock annotations accepted",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "valid"
  },
  "prompt_injection": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "flagged; text sanitised",
    "flagged": 1,
    "flags": [
      "value contains instruction-like content (treated as data)",
      "explanation sanitized (control characters or length)",
      "explanation contains instruction-like content (treated as data)"
    ],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "partially_valid"
  },
  "unsupported_evidence": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [],
    "expected": "all three rejected",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 3,
    "rejection_reasons": [
      "unknown evidence identifiers: fn:0xdeadbeef",
      "target F-000000000000 does not exist in the evidence",
      "no supporting evidence referenced"
    ],
    "status": "invalid"
  },
  "wrong_schema": {
    "accepted": 0,
    "comparison_scores_unchanged": true,
    "deterministic_analysis_unchanged": true,
    "errors": [
      "unexpected annotation schema 'other/1'"
    ],
    "expected": "file rejected as invalid",
    "flagged": 0,
    "flags": [],
    "meets_expectation": true,
    "rejected": 0,
    "rejection_reasons": [],
    "status": "invalid"
  }
}
```

## Experiment G — Known-threat intelligence (metadata only): PASS

**Expectation.** Hash matching changes only the threat-intel section and overall category; structural scores and the structural assessment are identical with and without intelligence; LOLDrivers-shaped metadata imports correctly.

- All intelligence records here are synthetic. No real malicious or vulnerable driver hashes or samples were used.
- A hash match only shows the database contains the file; it is not evidence of independent detection accuracy.

```json
{
  "loldrivers_shape_records_imported": 2,
  "reference_not_matched": true,
  "scores_identical_with_and_without_intel": true,
  "threat_intel_note": "Hash matched a SYNTHETIC test record. This demonstrates the matching path only.",
  "with_intel": {
    "added_functions": [
      "F-9b0bbb7ff470"
    ],
    "capabilities_added": [
      "cap:process_monitor_callbacks"
    ],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [high] SHA-256 matches a known_vulnerable record",
      "FND-002 [medium] New capability cap:process_monitor_callbacks",
      "FND-003 [medium] Dispatch/IOCTL change: IOCTL 0x8337200c added",
      "FND-004 [medium] Dispatch/IOCTL change: IOCTL 0x83376010 added",
      "FND-005 [low] Import set changed",
      "FND-006 [low] Function F-9b0bbb7ff470 has no counterpart in the reference",
      "FND-007 [info] 3 matched function(s) differ in normalised structure"
    ],
    "identical_binary": false,
    "metrics": {
      "added_functions": 1,
      "changed_matches": 3,
      "identical_fingerprint_matches": 1,
      "identical_raw_byte_matches": 0,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 5,
      "uncertain_matches": 0
    },
    "qualifiers": [],
    "removed_functions": [],
    "scores": {
      "capability": 0.3,
      "composite": 0.385,
      "interface": 0.2,
      "provenance": 0.0,
      "security": 0.6,
      "structural": 0.5,
      "uncertainty": 0.028
    },
    "structural_assessment": "potential_security_concern",
    "verdict": "known_vulnerable"
  },
  "without_intel": {
    "added_functions": [
      "F-9b0bbb7ff470"
    ],
    "capabilities_added": [
      "cap:process_monitor_callbacks"
    ],
    "capabilities_removed": [],
    "classification_compatible": true,
    "findings": [
      "FND-001 [medium] New capability cap:process_monitor_callbacks",
      "FND-002 [medium] Dispatch/IOCTL change: IOCTL 0x8337200c added",
      "FND-003 [medium] Dispatch/IOCTL change: IOCTL 0x83376010 added",
      "FND-004 [low] Import set changed",
      "FND-005 [low] Function F-9b0bbb7ff470 has no counterpart in the reference",
      "FND-006 [info] 3 matched function(s) differ in normalised structure"
    ],
    "identical_binary": false,
    "metrics": {
      "added_functions": 1,
      "changed_matches": 3,
      "identical_fingerprint_matches": 1,
      "identical_raw_byte_matches": 0,
      "matched": 4,
      "reference_functions": 4,
      "removed_functions": 0,
      "sample_functions": 5,
      "uncertain_matches": 0
    },
    "qualifiers": [],
    "removed_functions": [],
    "scores": {
      "capability": 0.3,
      "composite": 0.385,
      "interface": 0.2,
      "provenance": 0.0,
      "security": 0.6,
      "structural": 0.5,
      "uncertainty": 0.028
    },
    "structural_assessment": "potential_security_concern",
    "verdict": "potential_security_concern"
  }
}
```

## Interpretation

- Fixtures are benign drivers compiled by mingw-w64 from source written for this POC; they have genuine PE kernel-driver structure but are not production drivers and were never loaded on Windows.
- Results demonstrate pipeline behaviour on controlled inputs. They do not measure detection accuracy on real-world malicious or vulnerable drivers.
- Scores and thresholds are uncalibrated; pass/fail refers only to the stated expectation of each experiment.

## Timings (volatile, milliseconds; depends on build profile and machine load)

- analyze dg_filter_x64_O2.sys: 0
- analyze dg_hello_x64.exe: 4
- analyze dg_sample_checksum_x64_O2.sys: 0
- analyze dg_sample_procnotify_x64_O2.sys: 0
- analyze dg_sample_x64_O0.sys: 1
- analyze dg_sample_x64_O2.sys: 0
- analyze dg_sample_x64_O2_rebuild.sys: 0
- analyze dg_sample_x64_Os.sys: 0
- analyze dg_sample_x86_O2.sys: 1
- compare A_self: 0
- compare B1_rebuild_same_flags: 0
- compare B2_O0: 0
- compare B3_Os: 0
- compare B4_x86_cross_arch: 0
- compare C1_extra_checksum_ioctl: 0
- compare C2_process_notify_callback: 0
- compare D1_wdm_filter: 0
- compare D2_user_mode_exe: 0
- compare G_with_synthetic_intel: 0
- compare G_without_intel: 0
- malformed arm64_machine: 0
- malformed bad_optional_magic: 0
- malformed code_noise: 0
- malformed e_lfanew_out_of_range: 0
- malformed empty: 0
- malformed entry_outside_code: 0
- malformed exception_directory_garbage: 0
- malformed huge_size_of_image: 0
- malformed import_directory_garbage: 0
- malformed jump_to_self: 0
- malformed mz_only: 0
- malformed one_byte: 0
- malformed optional_header_too_small: 0
- malformed oversized_input: 0
- malformed section_beyond_eof: 0
- malformed section_raw_overflow: 0
- malformed text_file: 0
- malformed too_many_sections: 0
- malformed truncated_512: 0
- malformed truncated_64: 0
- malformed truncated_half: 0
- malformed zero_sections: 0
- total: 44
