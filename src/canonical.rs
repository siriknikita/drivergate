//! Layer B: deterministic canonical structural representation derived from
//! Layer A evidence. Canonicalisation removes layout- and naming-dependent
//! detail (addresses, register allocation, symbol names, linker import
//! thunks) while keeping security-relevant content (imports, constants,
//! string references, privileged instructions, struct offsets, unresolved
//! regions). Nothing is dropped silently: every normalisation is listed in
//! "normalizations", and original addresses remain attached as evidence links.

use crate::capabilities::{self, CapabilityFinding};
use crate::classify::Classification;
use crate::disasm::FunctionAux;
use crate::evidence::*;
use crate::util::{sha256_hex, short_hash};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CANONICAL_SCHEMA: &str = "drivergate.canonical/1";

pub const IRP_MJ_NAMES: [&str; 28] = [
    "IRP_MJ_CREATE",
    "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE",
    "IRP_MJ_READ",
    "IRP_MJ_WRITE",
    "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION",
    "IRP_MJ_QUERY_EA",
    "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS",
    "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION",
    "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL",
    "IRP_MJ_CLEANUP",
    "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY",
    "IRP_MJ_SET_SECURITY",
    "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA",
    "IRP_MJ_SET_QUOTA",
    "IRP_MJ_PNP",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanonicalRepr {
    pub schema: String,
    pub binary_sha256: String,
    /// SHA-256 over this structure serialised with an empty digest field.
    pub digest: String,
    pub architecture: String,
    pub classification: Option<Classification>,
    pub functions: Vec<CanonicalFunction>,
    pub collapsed_thunks: Vec<CollapsedThunk>,
    pub call_graph: Vec<CanonicalEdge>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub capabilities: Vec<CapabilityFinding>,
    pub dispatch: DispatchSummary,
    pub security_relevant_instructions: Vec<String>,
    pub coverage: CoverageSummary,
    pub unresolved_by_kind: BTreeMap<String, u32>,
    pub normalizations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanonicalFunction {
    /// Address-independent identifier: "F-" + first 12 hex chars of exact_fp.
    pub stable_id: String,
    /// Layer A function this was derived from.
    pub evidence: String,
    /// Original RVA (layout-dependent, kept for traceability only).
    pub original_rva: u32,
    pub roles: Vec<RoleAssignment>,
    /// Hash of the normalised instruction stream in canonical block order.
    pub exact_fp: String,
    /// Hash of CFG topology plus the import-call multiset.
    pub shape_fp: String,
    /// Hash of raw instruction bytes (Layer A, sensitive to layout).
    pub raw_digest: String,
    pub features: FunctionFeatures,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FunctionFeatures {
    pub instructions: u32,
    pub blocks: u32,
    pub cfg_edges: u32,
    pub cyclomatic: i64,
    pub back_edges: u32,
    pub returns: u32,
    pub internal_calls: u32,
    pub import_calls: Vec<String>,
    pub indirect_calls: u32,
    pub string_refs: Vec<String>,
    pub constants: Vec<String>,
    pub sensitive: Vec<String>,
    pub table_store_offsets: Vec<i64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RoleAssignment {
    pub role: String,
    /// high | medium | low  (heuristic, deterministic)
    pub confidence: String,
    pub basis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CollapsedThunk {
    pub evidence: String,
    pub import: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalEdge {
    pub from: String,
    /// Stable id of an internal function, or "import:<dll>!<name>".
    pub to: String,
    pub count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DispatchSummary {
    pub entries: Vec<DispatchEntry>,
    pub unload: Option<String>,
    pub add_device_candidate: Option<String>,
    /// IOCTL codes compared in the (internal) device-control handler and its direct callees.
    pub ioctl_codes: Vec<IoctlCode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IoctlCode {
    pub value: String,
    pub device_type: u32,
    pub function: u32,
    /// METHOD_BUFFERED | METHOD_IN_DIRECT | METHOD_OUT_DIRECT | METHOD_NEITHER
    pub method: String,
    /// FILE_ANY_ACCESS | FILE_READ_ACCESS | FILE_WRITE_ACCESS | FILE_READ_WRITE_ACCESS
    pub access: String,
    pub evidence: Vec<String>,
}

/// CTL_CODE-shaped constant with a vendor-defined function number (>= 0x800) and
/// either a vendor device type (>= 0x8000) or a small Microsoft FILE_DEVICE_* type.
/// Pool tags and NTSTATUS values do not have this shape.
pub fn ioctl_like(v: u64) -> bool {
    if v > u32::MAX as u64 {
        return false;
    }
    let c = v as u32;
    let dev = c >> 16;
    let func = (c >> 2) & 0xfff;
    func >= 0x800 && (dev >= 0x8000 || (1..=0x7f).contains(&dev))
}

pub fn decode_ioctl(v: u32) -> (u32, u32, &'static str, &'static str) {
    let method = [
        "METHOD_BUFFERED",
        "METHOD_IN_DIRECT",
        "METHOD_OUT_DIRECT",
        "METHOD_NEITHER",
    ][(v & 3) as usize];
    let access = [
        "FILE_ANY_ACCESS",
        "FILE_READ_ACCESS",
        "FILE_WRITE_ACCESS",
        "FILE_READ_WRITE_ACCESS",
    ][((v >> 14) & 3) as usize];
    (v >> 16, (v >> 2) & 0xfff, method, access)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DispatchEntry {
    pub major: u32,
    pub name: String,
    pub handler: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CoverageSummary {
    pub disassembly_supported: bool,
    pub functions: u32,
    /// Decoded bytes / (executable bytes - padding bytes), in permille.
    pub decoded_permille: u32,
    pub truncated_functions: u32,
    pub unresolved_indirect_calls: u32,
    pub unresolved_indirect_jumps: u32,
    pub invalid_instructions: u32,
    pub uncovered_other_bytes: u64,
}

impl CanonicalRepr {
    pub fn function(&self, stable_id: &str) -> Option<&CanonicalFunction> {
        self.functions.iter().find(|f| f.stable_id == stable_id)
    }

    pub fn compute_digest(&self) -> String {
        let mut c = self.clone();
        c.digest = String::new();
        sha256_hex(&serde_json::to_vec(&c).unwrap_or_default())
    }

    pub fn capability_ids(&self) -> BTreeSet<String> {
        self.capabilities.iter().map(|c| c.id.clone()).collect()
    }

    pub fn role_set(&self) -> BTreeSet<String> {
        self.functions
            .iter()
            .flat_map(|f| f.roles.iter().map(|r| r.role.clone()))
            .collect()
    }
}

fn import_label(id: &str) -> String {
    id.strip_prefix("imp:").unwrap_or(id).to_string()
}

fn routine_name(label: &str) -> &str {
    label.rsplit('!').next().unwrap_or(label)
}

/// Builds Layer B. Classification is attached afterwards by the caller.
pub fn build(ev: &BinaryEvidence, aux: &[FunctionAux]) -> CanonicalRepr {
    let is_64 = ev.header.optional_magic == 0x20b;
    let thunks: BTreeMap<String, String> = ev
        .functions
        .iter()
        .filter_map(|f| f.import_thunk.as_ref().map(|i| (f.id.clone(), i.clone())))
        .collect();
    let strings: BTreeMap<&str, &str> = ev
        .strings
        .retained
        .iter()
        .map(|s| (s.id.as_str(), s.value.as_str()))
        .collect();

    // Resolve a call site to an import label or internal function id.
    let resolve = |cs: &CallSite| -> Option<Result<String, String>> {
        if let Some(v) = &cs.via_thunk {
            return Some(Ok(import_label(v)));
        }
        let t = cs.target.as_ref()?;
        if t.starts_with("imp:") {
            return Some(Ok(import_label(t)));
        }
        if let Some(i) = thunks.get(t) {
            return Some(Ok(import_label(i)));
        }
        Some(Err(t.clone()))
    };

    // ---- per-function features and fingerprints
    struct Pre {
        ev_id: String,
        rva: u32,
        exact: String,
        shape: String,
        raw: String,
        features: FunctionFeatures,
        internal_targets: Vec<String>,
        import_targets: Vec<String>,
    }
    let mut pres: Vec<Pre> = Vec::new();
    for (f, a) in ev.functions.iter().zip(aux.iter()) {
        if thunks.contains_key(&f.id) {
            continue;
        }
        let mut import_calls = Vec::new();
        let mut internal_targets = Vec::new();
        let mut indirect = 0u32;
        for cs in &f.call_sites {
            match resolve(cs) {
                Some(Ok(label)) => import_calls.push(label),
                Some(Err(fid)) => internal_targets.push(fid),
                None => {
                    if cs.kind == "indirect" {
                        indirect += 1;
                    }
                }
            }
        }
        import_calls.sort();
        let string_refs: BTreeSet<String> = f
            .address_refs
            .iter()
            .filter(|r| r.kind == "string")
            .filter_map(|r| {
                r.target
                    .as_deref()
                    .and_then(|t| strings.get(t))
                    .map(|s| s.to_string())
            })
            .collect();
        let constants: BTreeSet<String> = f
            .constants
            .iter()
            .map(|c| format!("{:#x}", c.value))
            .collect();
        let sensitive: BTreeSet<String> = f
            .sensitive_instructions
            .iter()
            .map(|s| s.category.clone())
            .collect();
        let mut offsets: Vec<i64> = f.table_stores.iter().map(|t| t.displacement).collect();
        offsets.sort_unstable();
        offsets.dedup();
        let edges = a.cfg_edges.len() as u32;
        let features = FunctionFeatures {
            instructions: f.instruction_count,
            blocks: a.block_count,
            cfg_edges: edges,
            cyclomatic: edges as i64 - a.block_count as i64 + 2,
            back_edges: a.back_edges,
            returns: a.returns,
            internal_calls: internal_targets.len() as u32,
            import_calls: import_calls.clone(),
            indirect_calls: indirect,
            string_refs: string_refs.into_iter().collect(),
            constants: constants.into_iter().collect(),
            sensitive: sensitive.into_iter().collect(),
            table_store_offsets: offsets,
            truncated: f.truncated,
        };
        let exact = short_hash(&a.tokens.join("\n"), 16);
        let shape = short_hash(
            &format!(
                "{}|{:?}|{}",
                a.block_count,
                a.cfg_edges,
                import_calls.join(",")
            ),
            16,
        );
        pres.push(Pre {
            ev_id: f.id.clone(),
            rva: f.rva,
            exact,
            shape,
            raw: f.raw_digest.clone(),
            features,
            internal_targets,
            import_targets: import_calls,
        });
    }

    // ---- stable ids (duplicates disambiguated in address order)
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut stable_of: BTreeMap<String, String> = BTreeMap::new();
    for p in &pres {
        let base = format!("F-{}", &p.exact[..12]);
        let n = seen.entry(base.clone()).or_insert(0);
        *n += 1;
        let id = if *n == 1 { base } else { format!("{base}-{n}") };
        stable_of.insert(p.ev_id.clone(), id);
    }

    // ---- call graph
    let mut edge_counts: BTreeMap<(String, String), u32> = BTreeMap::new();
    for p in &pres {
        let from = stable_of[&p.ev_id].clone();
        for t in &p.internal_targets {
            if let Some(to) = stable_of.get(t) {
                *edge_counts.entry((from.clone(), to.clone())).or_default() += 1;
            }
        }
        for i in &p.import_targets {
            *edge_counts
                .entry((from.clone(), format!("import:{i}")))
                .or_default() += 1;
        }
    }
    let call_graph: Vec<CanonicalEdge> = edge_counts
        .into_iter()
        .map(|((from, to), count)| CanonicalEdge { from, to, count })
        .collect();

    // ---- roles (deterministic heuristics)
    let mut roles: BTreeMap<String, Vec<RoleAssignment>> = BTreeMap::new();
    fn add_role(
        roles: &mut BTreeMap<String, Vec<RoleAssignment>>,
        fid: &str,
        role: &str,
        conf: &str,
        basis: Vec<String>,
    ) {
        let list = roles.entry(fid.to_string()).or_default();
        if !list.iter().any(|r| r.role == role) {
            list.push(RoleAssignment {
                role: role.into(),
                confidence: conf.into(),
                basis,
            });
        }
    }
    let entry_fn = ev
        .functions
        .iter()
        .find(|f| f.rva == ev.header.entry_rva && !thunks.contains_key(&f.id));
    let mut dispatch = DispatchSummary::default();
    let mut callback_candidates: Vec<(String, String)> = Vec::new();
    if let Some(entry) = entry_fn {
        add_role(
            &mut roles,
            &entry.id,
            "entry_initialization",
            "high",
            vec!["hdr:entry_rva".into(), entry.id.clone()],
        );
        // Stores performed by the entry function or its direct callees.
        // Stores performed by the entry function or code it calls (up to 3 calls deep,
        // e.g. a security-cookie stub that jumps to the real DriverEntry, which calls a setup helper).
        let targets: BTreeMap<&str, &Vec<String>> = pres
            .iter()
            .map(|p| (p.ev_id.as_str(), &p.internal_targets))
            .collect();
        let mut in_scope: BTreeSet<String> = BTreeSet::from([entry.id.clone()]);
        let mut frontier = vec![entry.id.clone()];
        for _ in 0..3 {
            let mut next = Vec::new();
            for id in &frontier {
                for t in targets.get(id.as_str()).into_iter().flat_map(|v| v.iter()) {
                    if in_scope.insert(t.clone()) {
                        next.push(t.clone());
                    }
                }
            }
            frontier = next;
        }
        let scope: Vec<&FunctionEvidence> = ev
            .functions
            .iter()
            .filter(|f| in_scope.contains(&f.id))
            .collect();
        let (unload_off, major_base, major_step, add_dev_off) = if is_64 {
            (0x68, 0x70, 8, 0x08)
        } else {
            (0x34, 0x38, 4, 0x04)
        };
        for f in scope {
            for ts in &f.table_stores {
                if thunks.contains_key(&ts.function) || !stable_of.contains_key(&ts.function) {
                    continue;
                }
                let d = ts.displacement;
                if d == unload_off {
                    add_role(
                        &mut roles,
                        &ts.function,
                        "unload_routine",
                        "medium",
                        vec![ts.id.clone(), ts.function.clone()],
                    );
                    dispatch
                        .unload
                        .get_or_insert_with(|| stable_of[&ts.function].clone());
                } else if d >= major_base
                    && d < major_base + 28 * major_step
                    && (d - major_base) % major_step == 0
                {
                    let major = ((d - major_base) / major_step) as usize;
                    let name = IRP_MJ_NAMES[major];
                    add_role(
                        &mut roles,
                        &ts.function,
                        &format!("dispatch:{name}"),
                        "medium",
                        vec![ts.id.clone(), ts.function.clone()],
                    );
                    if !dispatch.entries.iter().any(|e| e.major == major as u32) {
                        dispatch.entries.push(DispatchEntry {
                            major: major as u32,
                            name: name.into(),
                            handler: stable_of[&ts.function].clone(),
                            evidence: ts.id.clone(),
                        });
                    }
                } else if d == add_dev_off {
                    add_role(
                        &mut roles,
                        &ts.function,
                        "add_device_candidate",
                        "low",
                        vec![ts.id.clone(), ts.function.clone()],
                    );
                    dispatch
                        .add_device_candidate
                        .get_or_insert_with(|| stable_of[&ts.function].clone());
                }
            }
            // Address-taken functions in entry scope without a recognised slot.
            for r in f.address_refs.iter().filter(|r| r.kind == "code") {
                if let Some(t) = &r.target
                    && stable_of.contains_key(t)
                    && !thunks.contains_key(t)
                    && *t != entry.id
                {
                    callback_candidates.push((t.clone(), r.id.clone()));
                }
            }
        }
    }
    // IOCTL codes handled by device-control dispatch routines (and their direct callees).
    let ioctl_handlers: BTreeSet<String> = roles
        .iter()
        .filter(|(_, l)| {
            l.iter().any(|r| {
                r.role == "dispatch:IRP_MJ_DEVICE_CONTROL"
                    || r.role == "dispatch:IRP_MJ_INTERNAL_DEVICE_CONTROL"
            })
        })
        .map(|(f, _)| f.clone())
        .collect();
    let mut ioctl_scope: BTreeSet<String> = ioctl_handlers.clone();
    for p in pres.iter().filter(|p| ioctl_handlers.contains(&p.ev_id)) {
        ioctl_scope.extend(
            p.internal_targets
                .iter()
                .filter(|t| !thunks.contains_key(*t))
                .cloned(),
        );
    }
    let mut ioctls: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for f in ev.functions.iter().filter(|f| ioctl_scope.contains(&f.id)) {
        for c in f.constants.iter().filter(|c| ioctl_like(c.value)) {
            ioctls.entry(c.value as u32).or_default().push(c.id.clone());
        }
    }
    dispatch.ioctl_codes = ioctls
        .into_iter()
        .map(|(v, mut evid)| {
            evid.sort();
            evid.dedup();
            let (device_type, function, method, access) = decode_ioctl(v);
            IoctlCode {
                value: format!("{v:#010x}"),
                device_type,
                function,
                method: method.into(),
                access: access.into(),
                evidence: evid,
            }
        })
        .collect();
    for (t, site) in callback_candidates {
        let has_slot = roles
            .get(&t)
            .is_some_and(|l| l.iter().any(|r| r.confidence != "low"));
        if !has_slot {
            add_role(
                &mut roles,
                &t,
                "registered_callback_candidate",
                "low",
                vec![site],
            );
        }
    }
    dispatch.entries.sort_by_key(|e| e.major);
    for p in &pres {
        let call_basis = |pred: &dyn Fn(&str) -> bool| -> Vec<String> {
            p.import_targets
                .iter()
                .filter(|l| pred(routine_name(l)))
                .map(|l| format!("imp:{l}"))
                .collect()
        };
        type Rule<'r> = (&'r str, &'r dyn Fn(&str) -> bool);
        let rules: [Rule; 6] = [
            ("request_completion", &|n| {
                capabilities::normalize_routine(n) == "IoCompleteRequest"
            }),
            ("request_forwarding", &|n| {
                capabilities::normalize_routine(n) == "IoCallDriver"
            }),
            ("resource_allocation", &|n| {
                capabilities::import_has_capability(n, "pool_memory") && n.contains("Allocate")
            }),
            ("resource_cleanup", &|n| {
                n.starts_with("ExFreePool")
                    || n == "IoDeleteDevice"
                    || n == "IoDeleteSymbolicLink"
                    || n == "IoDetachDevice"
            }),
            ("device_initialization", &|n| {
                n.starts_with("IoCreateDevice")
                    || n == "IoCreateSymbolicLink"
                    || n.starts_with("IoAttachDevice")
            }),
            ("callback_registration", &|n| {
                capabilities::import_has_capability(n, "process_monitor_callbacks")
            }),
        ];
        for (role, pred) in rules {
            let basis = call_basis(pred);
            if !basis.is_empty() {
                add_role(&mut roles, &p.ev_id, role, "low", basis);
            }
        }
    }

    let mut functions: Vec<CanonicalFunction> = pres
        .into_iter()
        .map(|p| {
            let mut r = roles.remove(&p.ev_id).unwrap_or_default();
            r.sort_by(|a, b| a.role.cmp(&b.role));
            CanonicalFunction {
                stable_id: stable_of[&p.ev_id].clone(),
                evidence: p.ev_id,
                original_rva: p.rva,
                roles: r,
                exact_fp: p.exact,
                shape_fp: p.shape,
                raw_digest: p.raw,
                features: p.features,
            }
        })
        .collect();
    functions.sort_by(|a, b| a.stable_id.cmp(&b.stable_id));

    let collapsed_thunks = thunks
        .iter()
        .map(|(e, i)| CollapsedThunk {
            evidence: e.clone(),
            import: import_label(i),
        })
        .collect();
    let mut imports: Vec<String> = ev.imports.iter().map(|i| import_label(&i.id)).collect();
    imports.sort();
    imports.dedup();
    let mut exports: Vec<String> = ev
        .exports
        .iter()
        .map(|e| e.name.clone().unwrap_or_else(|| "#ordinal".into()))
        .collect();
    exports.sort();
    let sec: BTreeSet<String> = ev
        .functions
        .iter()
        .flat_map(|f| f.sensitive_instructions.iter().map(|s| s.category.clone()))
        .collect();
    let mut unresolved_by_kind: BTreeMap<String, u32> = BTreeMap::new();
    for u in &ev.unresolved {
        *unresolved_by_kind.entry(u.kind.clone()).or_default() += 1;
    }
    let c = &ev.coverage;
    let denom = c.executable_bytes.saturating_sub(c.uncovered_padding_bytes);
    let coverage = CoverageSummary {
        disassembly_supported: ev.disassembly.supported,
        functions: functions.len() as u32,
        decoded_permille: if denom == 0 {
            0
        } else {
            ((c.decoded_bytes * 1000) / denom).min(1000) as u32
        },
        truncated_functions: c.truncated_functions,
        unresolved_indirect_calls: c.indirect_calls_unresolved,
        unresolved_indirect_jumps: c.indirect_jumps_unresolved,
        invalid_instructions: c.invalid_instructions,
        uncovered_other_bytes: c.uncovered_other_bytes,
    };
    CanonicalRepr {
        schema: CANONICAL_SCHEMA.into(),
        binary_sha256: ev.sha256.clone(),
        digest: String::new(),
        architecture: ev.header.machine_name.clone(),
        classification: None,
        functions,
        collapsed_thunks,
        call_graph,
        imports,
        exports,
        capabilities: capabilities::derive(ev),
        dispatch,
        security_relevant_instructions: sec.into_iter().collect(),
        coverage,
        unresolved_by_kind,
        normalizations: vec![
            "addresses replaced by reference kinds (fn/code/loc/data/imp:<name>/str:<hash>)".into(),
            "general-purpose registers replaced by size class (g1..g8); stack pointer kept distinct".into(),
            "basic blocks ordered by depth-first traversal from the function entry, not by address".into(),
            "linker import thunks collapsed into direct import edges (listed in collapsed_thunks)".into(),
            "Nt/Zw and Iof/Io, Obf/Ob routine variants unified for capability lookup only".into(),
            "sign-extended 32-bit immediates folded to 32-bit values".into(),
            "large memory displacements (> 0x1000) replaced by a placeholder; small struct offsets kept".into(),
            "link timestamp, checksum and section layout excluded from fingerprints (kept in Layer A)".into(),
        ],
    }
}
