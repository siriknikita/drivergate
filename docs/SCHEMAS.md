# DriverGate data schemas

All machine-readable outputs are JSON objects whose first field is `schema`. The
schema names are versioned (`drivergate.<kind>/<major>`). Serialisation is
deterministic: struct fields have a fixed order, collections are sorted, scores
are rounded to 4 decimals, and entropy is stored in integer milli-bits. Fields
that may legitimately vary between runs are grouped under `volatile` or
`volatile_timings_ms` (benchmark Markdown only).

| Schema | Producer | Purpose |
|---|---|---|
| `drivergate.analysis/1` | `analyze`, store objects | one binary: provenance, Layer A, Layer B, template check, Layer C |
| `drivergate.evidence/1` | embedded in analysis | Layer A |
| `drivergate.canonical/1` | embedded in analysis | Layer B |
| `drivergate.annotations/1` | input from providers | Layer C provider output |
| `drivergate.comparison/1` | `compare` | reference vs sample |
| `drivergate.reference/1` | `reference add` | trusted reference record |
| `drivergate.intel/1` | `intel import-loldrivers`, hand-written | metadata-only known-threat records |
| `drivergate.benchmark/1` | `benchmark` | experiment results |

The Rust structs in `src/` are the normative definitions. This document
summarises them.

## Evidence identifiers

Findings, roles, capabilities and annotations refer to evidence with these ids:

| Prefix | Meaning | Example |
|---|---|---|
| `fn:` | recovered function (start RVA) | `fn:0x00001200` |
| `bb:` | basic block | `bb:0x00001226` |
| `ins:` | instruction-level fact (call site, store, constant, privileged instruction) | `ins:0x000012e4` |
| `imp:` | import, `<dll lowercased>!<name>` or `!#<ordinal>` | `imp:ntoskrnl.exe!IoCreateDevice` |
| `exp:` | export | `exp:DriverEntry` |
| `str:` | string, by file offset | `str:0x00000c00` |
| `sec:` | section index | `sec:0` |
| `unr:` | unresolved region, `<rva>:<kind>` | `unr:0x00001298:indirect_call` |
| `hdr:` | header field | `hdr:entry_rva`, `hdr:subsystem` |
| `F-` | canonical function (Layer B stable id) | `F-3bc931605ff7` |
| `cap:` | capability | `cap:physical_memory_access` |

## drivergate.analysis/1

```text
schema, provenance{tool, tool_version, backends[], capability_catalogue, config_hash, config},
evidence (Layer A), canonical (Layer B), template_check, annotations (Layer C),
limitations[], volatile{source_path, generated_unix_time}
```

### evidence (Layer A, facts only)

- `sha256, size, format (PE32|PE32+)`
- `header`: machine, machine_name, coff_characteristics/flags, timestamp,
  optional_magic, linker_version, os_version, subsystem/name,
  dll_characteristics/flags, image_base, entry_rva, size_of_image, size_of_headers,
  section/file alignment, header_checksum, computed_checksum, checksum_valid
- `sections[]`: id, index, name, virtual_address/size, raw_offset/size,
  characteristics, flags[], entropy_milli, sha256
- `imports[]`: id, dll, name?, ordinal?, iat_rva. `exports[]`: id, name?, rva, forwarder?
- `strings`: total_found, list_truncated, retained[]{id, offset, rva?, encoding, value (sanitised), sanitized}
- `signature`: security_directory_present, file_offset, size, within_file, validated (always false), note
- `debug`: pdb_path?. `disassembly`: backend, architecture, supported, note
- `functions[]`: id, rva, extent_end, discovery[], pdata_end?, instruction_count,
  byte_count, raw_digest, blocks[]{id, start, end, instruction_count, terminator,
  successors[]}, call_sites[]{id, site, kind, target?, via_thunk?},
  address_refs[]{id, site, target_rva, kind, target?}, table_stores[]{id, site,
  displacement, function}, constants[]{id, site, value},
  sensitive_instructions[]{id, site, mnemonic, category}, import_thunk?, truncated
- `coverage`: executable_bytes, decoded_bytes, uncovered_padding_bytes,
  uncovered_other_bytes, functions, truncated_functions, instructions,
  indirect_calls_unresolved, indirect_jumps_unresolved, invalid_instructions
- `unresolved[]`: id, rva, size, kind, detail. `warnings[]`

### canonical (Layer B, deterministic derivation)

- `binary_sha256, digest, architecture`
- `classification`: execution_mode, framework, architectural_role,
  functional_category, manufacturer, product_family, version (each
  `{value, confidence, basis[]}`), path, template?
- `functions[]`: stable_id, evidence (fn: id), original_rva (traceability only),
  roles[]{role, confidence, basis[]}, exact_fp, shape_fp, raw_digest,
  features{instructions, blocks, cfg_edges, cyclomatic, back_edges, returns,
  internal_calls, import_calls[], indirect_calls, string_refs[], constants[],
  sensitive[], table_store_offsets[], truncated}
- `collapsed_thunks[]` {evidence, import}. `call_graph[]` {from, to (F- id or import:dll!name), count}
- `imports[]`, `exports[]` (sorted names)
- `capabilities[]` {id, sensitivity, description, sources[], evidence[]}
- `dispatch` {entries[]{major, name, handler, evidence}, unload?, add_device_candidate?,
  ioctl_codes[]{value, device_type, function, method, access, evidence[]}}
- `security_relevant_instructions[]`, `coverage` (summary), `unresolved_by_kind{}`, `normalizations[]`

### template_check

template?, maturity?, missing_required_roles[], missing_expected_roles[],
missing_required_capabilities[], unexpected_capabilities_present[],
unlisted_capabilities[], conforms, notes[]

### annotations (Layer C)

provider (none|mock|file:<name>), status (unavailable|valid|partially_valid|invalid),
notice, annotations[]{annotation{id, target, kind, value, evidence[], confidence,
uncertainty, explanation}, status (accepted|flagged), flags[]},
rejected[]{index, excerpt, reasons[]}, errors[]

## drivergate.annotations/1 (provider input)

```json
{ "schema": "drivergate.annotations/1", "provider": "name",
  "annotations": [ { "target": "F-…|fn:…|imp:…|binary", "kind": "function_name",
                     "value": "…", "evidence": ["fn:…", "ins:…"], "confidence": 0.7,
                     "uncertainty": "…", "explanation": "…" } ] }
```

See `examples/annotations-example.json` and the validation rules in docs/ARCHITECTURE.md.

## drivergate.comparison/1

```text
schema, provenance{tool_version, analysis_config_hash, scoring_config_hash, scoring, matching},
reference / sample: SideSummary{sha256, size, architecture, canonical_digest,
    classification_path, template?, functions, imports, signature_blob_present,
    checksum_valid, source_path?, coverage, annotations, trust?{name, provenance,
    trust_justification, manufacturer?, product?, version?}},
identical_binary, classification{compatible, reference_path, sample_path, mismatches[], template?, template_maturity?},
metrics{reference_functions, sample_functions, matched, identical_fingerprint_matches,
    identical_raw_byte_matches, changed_matches, uncertain_matches, added_functions, removed_functions},
matches[]{reference, sample, method, similarity, certainty, identical, reference_rva,
    sample_rva, reference_evidence, sample_evidence, differences[]},
removed_functions[] / added_functions[]{stable_id, evidence, rva, roles[], import_calls[],
    sensitive[], instructions, best_candidate?, best_similarity},
call_graph_changes[]{change, from, to, certainty, note},
imports / exports / security_instruction_changes / ioctl_codes: {added[], removed[], unchanged},
capabilities[]{id, change, sensitivity, unexpected_for_template, evidence[]},
dispatch_changes[]{major, change, detail}, coverage_notes[],
findings[]{id, severity, category, title, observation, why_it_matters, evidence[]},
threat_intel{checked, database?, records_in_database, matches[], note},
scores{structural, capability, interface, provenance, security, uncertainty, composite,
    components[]{name, value, formula, inputs}, notice},
verdict{category, structural_assessment, qualifiers[], rationale[], disposition},
limitations[]
```

## drivergate.reference/1

name, sha256, canonical_digest, analysis_object, source_path?, provenance,
trust_justification, manufacturer?, product?, version?, build_configuration?,
classification_path, template?, expected_capabilities[], signature_blob_present,
tool_version, analysis_config_hash, trust_caveat.

## drivergate.intel/1

```json
{ "schema": "drivergate.intel/1", "name": "…", "description": "…",
  "records": [ { "sha256": "<64 hex>", "classification": "known_vulnerable|known_malicious",
                 "label": "…", "source": "…", "reference": "…", "synthetic": false } ] }
```
