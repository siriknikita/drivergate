//! Single-binary analysis pipeline:
//! validation and hashing -> PE metadata -> disassembly/function recovery ->
//! Layer A evidence -> Layer B canonical form -> classification -> template
//! check -> optional Layer C annotations.

use crate::annotate::{self, AnnotationSet};
use crate::canonical::{self, CanonicalRepr};
use crate::classify::{self, TemplateCheck};
use crate::config::AnalysisConfig;
use crate::disasm::{self, DisasmInput, ImportSlot, StringRef};
use crate::error::{DgError, Result};
use crate::evidence::*;
use crate::pe::{self, DIR_SECURITY, MACHINE_AMD64, MACHINE_I386, PeHeaders};
use crate::util::{entropy_milli, read_bounded, sanitize, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub const ANALYSIS_SCHEMA: &str = "drivergate.analysis/1";
pub const GOBLIN_VERSION: &str = "0.10.7";
pub const ICED_VERSION: &str = "1.22.0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Provenance {
    pub tool: String,
    pub tool_version: String,
    pub backends: Vec<String>,
    pub capability_catalogue: String,
    pub config_hash: String,
    pub config: AnalysisConfig,
}

/// Fields that legitimately differ between runs; excluded from determinism checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Volatile {
    pub source_path: Option<String>,
    pub generated_unix_time: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Analysis {
    pub schema: String,
    pub provenance: Provenance,
    /// Layer A
    pub evidence: BinaryEvidence,
    /// Layer B
    pub canonical: CanonicalRepr,
    pub template_check: TemplateCheck,
    /// Layer C
    pub annotations: AnnotationSet,
    pub limitations: Vec<String>,
    pub volatile: Volatile,
}

impl Analysis {
    /// Serialisation of the deterministic parts (everything except volatile
    /// metadata and annotations).
    pub fn deterministic_json(&self) -> String {
        serde_json::to_string(&(
            &self.schema,
            &self.provenance,
            &self.evidence,
            &self.canonical,
            &self.template_check,
            &self.limitations,
        ))
        .unwrap_or_default()
    }
}

pub fn provenance(cfg: &AnalysisConfig) -> Provenance {
    Provenance {
        tool: "drivergate".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        backends: vec![
            format!("goblin {GOBLIN_VERSION} (PE parsing)"),
            format!("iced-x86 {ICED_VERSION} (x86/x64 decoding)"),
        ],
        capability_catalogue: crate::capabilities::CATALOGUE_VERSION.into(),
        config_hash: cfg.hash(),
        config: cfg.clone(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Browsers give WebAssembly no clock through std; the timestamp is volatile metadata anyway.
#[cfg(target_arch = "wasm32")]
fn now_unix() -> u64 {
    0
}

pub fn analyze_file(path: &Path, cfg: &AnalysisConfig) -> Result<Analysis> {
    let bytes = read_bounded(path, cfg.max_file_size)?;
    let mut a = analyze_bytes(&bytes, cfg)?;
    a.volatile.source_path = Some(sanitize(&path.display().to_string(), 512).0);
    Ok(a)
}

fn extract_strings(bytes: &[u8], hdr: &PeHeaders, cfg: &AnalysisConfig) -> StringsEvidence {
    let mut found: Vec<StringEvidence> = Vec::new();
    let mut total = 0u32;
    let mut push = |off: usize, enc: &str, s: String, found: &mut Vec<StringEvidence>| {
        total = total.saturating_add(1);
        if found.len() < cfg.max_strings {
            let (value, sanitized) = sanitize(&s, cfg.max_string_len);
            found.push(StringEvidence {
                id: str_id(off as u32),
                offset: off as u32,
                rva: hdr.offset_to_rva(off),
                encoding: enc.into(),
                value,
                sanitized,
            });
        }
    };
    for sec in &hdr.sections {
        let data = sec.data(bytes);
        let base = sec.raw_ptr as usize;
        // ASCII
        let mut i = 0;
        while i < data.len() {
            let start = i;
            while i < data.len() && (0x20..0x7f).contains(&data[i]) {
                i += 1;
            }
            if i - start >= cfg.min_string_len {
                push(
                    base + start,
                    "ascii",
                    String::from_utf8_lossy(&data[start..i]).into_owned(),
                    &mut found,
                );
            }
            i += 1;
        }
        // UTF-16LE (ASCII range)
        let mut i = 0;
        while i + 1 < data.len() {
            let start = i;
            let mut s = String::new();
            while i + 1 < data.len() && (0x20..0x7f).contains(&data[i]) && data[i + 1] == 0 {
                s.push(data[i] as char);
                i += 2;
            }
            if s.len() >= cfg.min_string_len {
                push(base + start, "utf16le", s, &mut found);
            }
            i = if i == start { i + 1 } else { i };
        }
    }
    found.sort_by_key(|s| s.offset);
    StringsEvidence {
        total_found: total,
        list_truncated: total as usize > found.len(),
        retained: found,
    }
}

pub fn analyze_bytes(bytes: &[u8], cfg: &AnalysisConfig) -> Result<Analysis> {
    if bytes.is_empty() {
        return Err(DgError::EmptyInput);
    }
    if bytes.len() as u64 > cfg.max_file_size {
        return Err(DgError::InputTooLarge {
            size: bytes.len() as u64,
            limit: cfg.max_file_size,
        });
    }
    let hdr = pe::parse_headers(bytes, cfg)?;
    let gob = pe::goblin_extract(bytes, &hdr, cfg)?;
    let mut warnings = gob.warnings.clone();

    let computed_checksum = pe::compute_checksum(bytes, hdr.checksum_offset);
    let header = HeaderEvidence {
        machine: hdr.machine,
        machine_name: pe::machine_name(hdr.machine).into(),
        coff_characteristics: hdr.coff_characteristics,
        coff_flags: pe::coff_flags(hdr.coff_characteristics),
        timestamp: hdr.timestamp,
        optional_magic: hdr.magic,
        linker_version: format!("{}.{}", hdr.linker_major, hdr.linker_minor),
        os_version: format!("{}.{}", hdr.os_major, hdr.os_minor),
        subsystem: hdr.subsystem,
        subsystem_name: pe::subsystem_name(hdr.subsystem).into(),
        dll_characteristics: hdr.dll_characteristics,
        dll_flags: pe::dll_flags(hdr.dll_characteristics),
        image_base: hdr.image_base,
        entry_rva: hdr.entry_rva,
        size_of_image: hdr.size_of_image,
        size_of_headers: hdr.size_of_headers,
        section_alignment: hdr.section_alignment,
        file_alignment: hdr.file_alignment,
        header_checksum: hdr.checksum,
        computed_checksum,
        checksum_valid: hdr.checksum == computed_checksum,
    };
    let sections: Vec<SectionEvidence> = hdr
        .sections
        .iter()
        .map(|s| {
            let data = s.data(bytes);
            SectionEvidence {
                id: format!("sec:{}", s.index),
                index: s.index,
                name: s.name.clone(),
                virtual_address: s.virtual_address,
                virtual_size: s.virtual_size,
                raw_offset: s.raw_ptr,
                raw_size: s.raw_size,
                characteristics: s.characteristics,
                flags: pe::section_flags(s.characteristics),
                entropy_milli: entropy_milli(data),
                sha256: sha256_hex(data),
            }
        })
        .collect();
    for s in &hdr.sections {
        if s.characteristics & pe::IMAGE_SCN_MEM_WRITE != 0
            && s.characteristics & pe::IMAGE_SCN_MEM_EXECUTE != 0
        {
            warnings.push(format!(
                "section {} ({}) is both writable and executable",
                s.index, s.name
            ));
        }
    }
    let mut imports: Vec<ImportEvidence> = gob
        .imports
        .iter()
        .map(|(dll, name, ord, slot)| ImportEvidence {
            id: imp_id(dll, name.as_deref(), *ord),
            dll: dll.clone(),
            name: name.clone(),
            ordinal: *ord,
            iat_rva: *slot,
        })
        .collect();
    imports.sort_by(|a, b| (a.iat_rva, &a.id).cmp(&(b.iat_rva, &b.id)));
    let mut exports: Vec<ExportEvidence> = gob
        .exports
        .iter()
        .map(|(name, rva, fwd)| ExportEvidence {
            id: match name {
                Some(n) => format!("exp:{n}"),
                None => format!("exp:@{rva:#x}"),
            },
            name: name.clone(),
            rva: *rva,
            forwarder: fwd.clone(),
        })
        .collect();
    exports.sort_by(|a, b| (a.rva, &a.id).cmp(&(b.rva, &b.id)));
    let strings = extract_strings(bytes, &hdr, cfg);

    // Security directory: its RVA field is a file offset.
    let sd = hdr.data_dir(DIR_SECURITY);
    let present = sd.rva != 0 && sd.size != 0;
    let within = present && (sd.rva as u64 + sd.size as u64) <= bytes.len() as u64;
    let signature = SignatureEvidence {
        security_directory_present: present,
        file_offset: sd.rva,
        size: sd.size,
        within_file: within,
        validated: false,
        note: if present {
            "An attribute-certificate blob is present. Authenticode is NOT validated by this POC; presence is not trust.".into()
        } else {
            "No embedded signature blob (security directory empty). Catalog signing cannot be assessed statically here.".into()
        },
    };
    if present && !within {
        warnings.push("security directory points outside the file".into());
    }

    let bitness = match hdr.machine {
        MACHINE_AMD64 => Some(64),
        MACHINE_I386 => Some(32),
        _ => None,
    };
    let mut limitations = vec![
        "Static analysis only: the driver was not loaded, executed or emulated.".to_string(),
        "Authenticode signatures are not validated.".into(),
        "Function recovery is heuristic (recursive descent); indirect control flow is not resolved.".into(),
        "Roles are derived from heuristics (DRIVER_OBJECT offsets, imports) and may be incomplete.".into(),
    ];
    let (disassembly, functions, aux, coverage, unresolved) = match bitness {
        Some(b) => {
            let iat: HashMap<u32, ImportSlot> = imports
                .iter()
                .map(|i| {
                    let label = i
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("{}#{}", i.dll, i.ordinal.unwrap_or(0)));
                    (
                        i.iat_rva,
                        ImportSlot {
                            id: i.id.clone(),
                            label,
                        },
                    )
                })
                .collect();
            let string_map: HashMap<u32, StringRef> = strings
                .retained
                .iter()
                .filter_map(|s| {
                    s.rva.map(|r| {
                        (
                            r,
                            StringRef {
                                id: s.id.clone(),
                                value: s.value.clone(),
                            },
                        )
                    })
                })
                .collect();
            let mut seeds: Vec<(u32, &'static str)> = Vec::new();
            if hdr.entry_rva != 0 {
                seeds.push((hdr.entry_rva, "entry"));
            }
            for e in &exports {
                if e.forwarder.is_none() {
                    seeds.push((e.rva, "export"));
                }
            }
            let mut entries = gob.pdata.clone();
            pe::resolve_chains(&mut entries);
            let pdata: BTreeMap<u32, u32> = entries
                .iter()
                .filter(|e| e.0 == e.2)
                .map(|e| (e.0, e.1))
                .collect();
            let mut chunks: BTreeMap<u32, Vec<(u32, u32)>> = BTreeMap::new();
            for &(b, e, root) in entries.iter().filter(|e| e.0 != e.2) {
                chunks.entry(root).or_default().push((b, e));
            }
            let noreturn: BTreeSet<String> = imports
                .iter()
                .filter(|i| {
                    i.name
                        .as_deref()
                        .is_some_and(crate::capabilities::is_noreturn)
                })
                .map(|i| i.id.clone())
                .collect();
            let input = DisasmInput {
                bytes,
                hdr: &hdr,
                bitness: b,
                iat,
                strings: string_map,
                seeds,
                pdata,
                chunks,
                noreturn_imports: noreturn,
            };
            let out = disasm::recover_functions(&input, cfg);
            warnings.extend(out.warnings);
            (
                DisassemblyStatus {
                    backend: format!("iced-x86 {ICED_VERSION}"),
                    architecture: pe::machine_name(hdr.machine).into(),
                    supported: true,
                    note: format!(
                        "{}-bit recursive descent; seeds: entry, exports, .pdata, call/tail/address-taken targets",
                        b
                    ),
                },
                out.functions,
                out.aux,
                out.coverage,
                out.unresolved,
            )
        }
        None => {
            limitations.push(format!(
                "Machine type {:#06x} ({}) is not supported by the disassembly backend; only header-level evidence is available.",
                hdr.machine,
                pe::machine_name(hdr.machine)
            ));
            let exec: u64 = hdr
                .sections
                .iter()
                .filter(|s| s.is_executable())
                .map(|s| s.mapped_len() as u64)
                .sum();
            (
                DisassemblyStatus {
                    backend: "none".into(),
                    architecture: pe::machine_name(hdr.machine).into(),
                    supported: false,
                    note: "unsupported architecture: no functions recovered".into(),
                },
                vec![],
                vec![],
                CoverageEvidence {
                    executable_bytes: exec,
                    uncovered_other_bytes: exec,
                    ..Default::default()
                },
                vec![UnresolvedRegion {
                    id: unr_id(0, "unsupported_architecture"),
                    rva: 0,
                    size: 0,
                    kind: "unsupported_architecture".into(),
                    detail: format!("machine {:#06x}", hdr.machine),
                }],
            )
        }
    };
    if hdr.entry_rva != 0
        && !functions.iter().any(|f| f.rva == hdr.entry_rva)
        && disassembly.supported
    {
        warnings.push(format!(
            "entry point {:#x} is not inside recovered executable code",
            hdr.entry_rva
        ));
    }
    warnings.sort();
    warnings.dedup();

    let evidence = BinaryEvidence {
        schema: EVIDENCE_SCHEMA.into(),
        sha256: sha256_hex(bytes),
        size: bytes.len() as u64,
        format: if hdr.is_64 {
            "PE32+".into()
        } else {
            "PE32".into()
        },
        header,
        sections,
        imports,
        exports,
        strings,
        signature,
        debug: DebugEvidence {
            pdb_path: gob.pdb_path.clone(),
        },
        disassembly,
        functions,
        coverage,
        unresolved,
        warnings,
    };
    let mut canonical = canonical::build(&evidence, &aux);
    canonical.classification = Some(classify::classify(&evidence, &canonical));
    canonical.digest = canonical.compute_digest();
    let template_check = classify::check_template(&canonical);
    Ok(Analysis {
        schema: ANALYSIS_SCHEMA.into(),
        provenance: provenance(cfg),
        evidence,
        canonical,
        template_check,
        annotations: AnnotationSet::none(),
        limitations,
        volatile: Volatile {
            source_path: None,
            generated_unix_time: now_unix(),
        },
    })
}

/// Where annotations come from.
pub enum AnnotationSource<'a> {
    None,
    Mock,
    JsonText(&'a str),
}

/// Attaches Layer C. Never modifies evidence or canonical data.
pub fn attach_annotations(a: &mut Analysis, src: AnnotationSource<'_>) {
    a.annotations = match src {
        AnnotationSource::None => AnnotationSet::none(),
        AnnotationSource::Mock => {
            let raw = annotate::mock_annotations(&a.canonical);
            annotate::validate("mock", &raw, &a.evidence, &a.canonical)
        }
        AnnotationSource::JsonText(t) => annotate::from_json_text(t, &a.evidence, &a.canonical),
    };
}

#[cfg(test)]
mod tests {
    #[test]
    fn backend_versions_match_lockfile() {
        let lock = include_str!("../Cargo.lock");
        assert!(lock.contains(&format!(
            "name = \"goblin\"\nversion = \"{}\"",
            super::GOBLIN_VERSION
        )));
        assert!(lock.contains(&format!(
            "name = \"iced-x86\"\nversion = \"{}\"",
            super::ICED_VERSION
        )));
    }
}
