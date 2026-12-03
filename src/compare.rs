//! Structural and capability comparison of a sample against a trusted reference.
//!
//! Each driver is an attributed directed graph G = (V, E, phi_V, phi_E): V are
//! canonical functions (attributes: fingerprints, features, roles), E are
//! call edges (attribute: call count). Exact graph edit distance is not
//! computed. Instead a staged, explainable matcher builds a partial
//! correspondence:
//!
//! 1. role anchors: unique functions holding the same deterministic role
//!    (entry point, unload, IRP_MJ_* dispatch handler);
//! 2. exact fingerprint: unique functions with identical normalised code;
//! 3. propagation: mutual-best pairs among unmatched callees/callers of
//!    already matched pairs (repeated to a fixed point);
//! 4. global greedy: remaining pairs by descending feature similarity above
//!    a threshold.
//!
//! Complexity: stages 1-2 are O(n log n); stage 3 is O(k * d^2) per round for
//! d = max degree; stage 4 is O(n*m log(n*m)) for n, m unmatched functions.
//! Limitations: inlining, outlining and function splitting change V itself and
//! surface as added/removed functions; similar small helpers can be confused,
//! which is reported through the "uncertain" certainty level.

use crate::analysis::Analysis;
use crate::canonical::{CanonicalFunction, CanonicalRepr, CoverageSummary};
use crate::capabilities::Sensitivity;
use crate::classify::template_by_id;
use crate::config::ScoringConfig;
use crate::intel::{ThreatIntelDb, ThreatIntelResult};
use crate::score::{self, ScoreInputs, Scores, Verdict, VerdictInputs};
use crate::util::{jaccard, multiset_jaccard, round4};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const COMPARISON_SCHEMA: &str = "drivergate.comparison/1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrustInfo {
    pub name: String,
    pub provenance: String,
    pub trust_justification: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SideSummary {
    pub sha256: String,
    pub size: u64,
    pub architecture: String,
    pub canonical_digest: String,
    pub classification_path: String,
    pub template: Option<String>,
    pub functions: u32,
    pub imports: u32,
    pub signature_blob_present: bool,
    pub checksum_valid: bool,
    pub source_path: Option<String>,
    pub coverage: CoverageSummary,
    pub annotations: String,
    pub trust: Option<TrustInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FunctionMatch {
    pub reference: String,
    pub sample: String,
    /// role_anchor | exact_fingerprint | call_graph_propagation | feature_similarity
    pub method: String,
    pub similarity: f64,
    /// confirmed | probable | uncertain
    pub certainty: String,
    pub identical: bool,
    pub reference_rva: u32,
    pub sample_rva: u32,
    pub reference_evidence: String,
    pub sample_evidence: String,
    pub differences: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnmatchedFunction {
    pub stable_id: String,
    pub evidence: String,
    pub rva: u32,
    pub roles: Vec<String>,
    pub import_calls: Vec<String>,
    pub sensitive: Vec<String>,
    pub instructions: u32,
    pub best_candidate: Option<String>,
    pub best_similarity: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EdgeChange {
    pub change: String,
    pub from: String,
    pub to: String,
    pub certainty: String,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SetDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CapabilityChange {
    pub id: String,
    pub change: String,
    pub sensitivity: Sensitivity,
    pub unexpected_for_template: bool,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DispatchChange {
    pub major: String,
    pub change: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClassificationComparison {
    pub compatible: bool,
    pub reference_path: String,
    pub sample_path: String,
    pub mismatches: Vec<String>,
    pub template: Option<String>,
    pub template_maturity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: String,
    /// info | low | medium | high
    pub severity: String,
    pub category: String,
    pub title: String,
    pub observation: String,
    pub why_it_matters: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Metrics {
    pub reference_functions: usize,
    pub sample_functions: usize,
    pub matched: usize,
    pub identical_fingerprint_matches: usize,
    pub identical_raw_byte_matches: usize,
    pub changed_matches: usize,
    pub uncertain_matches: usize,
    pub added_functions: usize,
    pub removed_functions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompareProvenance {
    pub tool_version: String,
    pub analysis_config_hash: String,
    pub scoring_config_hash: String,
    pub scoring: ScoringConfig,
    pub matching: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Comparison {
    pub schema: String,
    pub provenance: CompareProvenance,
    pub reference: SideSummary,
    pub sample: SideSummary,
    pub identical_binary: bool,
    pub classification: ClassificationComparison,
    pub metrics: Metrics,
    pub matches: Vec<FunctionMatch>,
    pub removed_functions: Vec<UnmatchedFunction>,
    pub added_functions: Vec<UnmatchedFunction>,
    pub call_graph_changes: Vec<EdgeChange>,
    pub imports: SetDiff,
    pub exports: SetDiff,
    pub capabilities: Vec<CapabilityChange>,
    pub dispatch_changes: Vec<DispatchChange>,
    pub security_instruction_changes: SetDiff,
    pub ioctl_codes: SetDiff,
    pub coverage_notes: Vec<String>,
    pub findings: Vec<Finding>,
    pub threat_intel: ThreatIntelResult,
    pub scores: Scores,
    pub verdict: Verdict,
    pub limitations: Vec<String>,
}

fn set<T: Clone + Ord>(v: &[T]) -> BTreeSet<T> {
    v.iter().cloned().collect()
}

fn role_names(f: &CanonicalFunction) -> BTreeSet<String> {
    f.roles.iter().map(|r| r.role.clone()).collect()
}

/// Feature similarity in [0, 1]; 1.0 for identical normalised code.
pub fn similarity(a: &CanonicalFunction, b: &CanonicalFunction) -> f64 {
    if a.exact_fp == b.exact_fp {
        return 1.0;
    }
    let (fa, fb) = (&a.features, &b.features);
    let size = |x: u32, y: u32| {
        let r = ((x as f64 + 1.0) / (y as f64 + 1.0)).ln().abs() / 8f64.ln();
        1.0 - r.min(1.0)
    };
    let size_sim = 0.5 * size(fa.instructions, fb.instructions) + 0.5 * size(fa.blocks, fb.blocks);
    let parts: [(f64, Option<f64>); 7] = [
        (0.30, multiset_jaccard(&fa.import_calls, &fb.import_calls)),
        (0.20, jaccard(&set(&fa.constants), &set(&fb.constants))),
        (0.15, jaccard(&set(&fa.string_refs), &set(&fb.string_refs))),
        (0.10, jaccard(&set(&fa.sensitive), &set(&fb.sensitive))),
        (0.15, jaccard(&role_names(a), &role_names(b))),
        (0.10, Some(size_sim)),
        (0.05, Some(if a.shape_fp == b.shape_fp { 1.0 } else { 0.0 })),
    ];
    let (mut num, mut den) = (0.0, 0.0);
    for (w, v) in parts {
        if let Some(v) = v {
            num += w * v;
            den += w;
        }
    }
    if den == 0.0 { 0.0 } else { num / den }
}

fn feature_differences(a: &CanonicalFunction, b: &CanonicalFunction) -> Vec<String> {
    let mut d = Vec::new();
    let (fa, fb) = (&a.features, &b.features);
    let diff = |name: &str, x: &[String], y: &[String], d: &mut Vec<String>| {
        let (sx, sy) = (set(x), set(y));
        let added: Vec<&String> = sy.difference(&sx).collect();
        let removed: Vec<&String> = sx.difference(&sy).collect();
        if !added.is_empty() {
            d.push(format!(
                "{name} added: {}",
                added
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !removed.is_empty() {
            d.push(format!(
                "{name} removed: {}",
                removed
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    };
    diff("import calls", &fa.import_calls, &fb.import_calls, &mut d);
    if set(&fa.import_calls) == set(&fb.import_calls)
        && fa.import_calls.len() != fb.import_calls.len()
    {
        d.push(format!(
            "import call sites {} -> {}",
            fa.import_calls.len(),
            fb.import_calls.len()
        ));
    }
    diff("constants", &fa.constants, &fb.constants, &mut d);
    diff(
        "string references",
        &fa.string_refs,
        &fb.string_refs,
        &mut d,
    );
    diff(
        "privileged instructions",
        &fa.sensitive,
        &fb.sensitive,
        &mut d,
    );
    let ra: Vec<String> = role_names(a).into_iter().collect();
    let rb: Vec<String> = role_names(b).into_iter().collect();
    diff("roles", &ra, &rb, &mut d);
    for (name, x, y) in [
        ("instructions", fa.instructions, fb.instructions),
        ("blocks", fa.blocks, fb.blocks),
        ("cfg edges", fa.cfg_edges, fb.cfg_edges),
        ("internal calls", fa.internal_calls, fb.internal_calls),
        ("indirect calls", fa.indirect_calls, fb.indirect_calls),
    ] {
        if x != y {
            d.push(format!("{name} {x} -> {y}"));
        }
    }
    if a.exact_fp != b.exact_fp && d.is_empty() {
        d.push("normalised instruction stream differs (same feature summary)".into());
    }
    d
}

struct Matcher<'a> {
    r: &'a CanonicalRepr,
    s: &'a CanonicalRepr,
    r2s: BTreeMap<String, String>,
    s2r: BTreeMap<String, String>,
    out: Vec<FunctionMatch>,
    cfg: &'a ScoringConfig,
}

impl<'a> Matcher<'a> {
    fn add(
        &mut self,
        rid: &str,
        sid: &str,
        method: &str,
        certainty_hint: Option<&str>,
        ambiguous: bool,
    ) {
        let (Some(a), Some(b)) = (self.r.function(rid), self.s.function(sid)) else {
            return;
        };
        let sim = round4(similarity(a, b));
        let identical = a.exact_fp == b.exact_fp;
        let t = &self.cfg.thresholds;
        let certainty = if identical {
            "confirmed"
        } else if let Some(h) = certainty_hint {
            h
        } else if ambiguous || sim < t.probable_match_similarity {
            "uncertain"
        } else {
            "probable"
        };
        self.r2s.insert(rid.into(), sid.into());
        self.s2r.insert(sid.into(), rid.into());
        self.out.push(FunctionMatch {
            reference: rid.into(),
            sample: sid.into(),
            method: method.into(),
            similarity: sim,
            certainty: certainty.into(),
            identical,
            reference_rva: a.original_rva,
            sample_rva: b.original_rva,
            reference_evidence: a.evidence.clone(),
            sample_evidence: b.evidence.clone(),
            differences: if identical {
                vec![]
            } else {
                feature_differences(a, b)
            },
        });
    }

    fn unmatched_r(&self) -> Vec<&'a CanonicalFunction> {
        self.r
            .functions
            .iter()
            .filter(|f| !self.r2s.contains_key(&f.stable_id))
            .collect()
    }
    fn unmatched_s(&self) -> Vec<&'a CanonicalFunction> {
        self.s
            .functions
            .iter()
            .filter(|f| !self.s2r.contains_key(&f.stable_id))
            .collect()
    }

    fn role_anchors(&mut self) {
        let strong = |c: &'a CanonicalRepr| {
            let mut m: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
            for f in &c.functions {
                for r in f.roles.iter().filter(|r| r.confidence != "low") {
                    m.entry(r.role.clone())
                        .or_default()
                        .push((f.stable_id.clone(), r.confidence.clone()));
                }
            }
            m
        };
        let (rm, sm) = (strong(self.r), strong(self.s));
        for (role, rl) in &rm {
            let Some(sl) = sm.get(role) else { continue };
            if rl.len() != 1 || sl.len() != 1 {
                continue;
            }
            let (rid, rc) = &rl[0];
            let (sid, sc) = &sl[0];
            if self.r2s.contains_key(rid) || self.s2r.contains_key(sid) {
                continue;
            }
            let hint = if rc == "high" && sc == "high" {
                "confirmed"
            } else {
                "probable"
            };
            self.add(rid, sid, "role_anchor", Some(hint), false);
        }
    }

    fn exact(&mut self) {
        let group = |fs: Vec<&'a CanonicalFunction>| {
            let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for f in fs {
                m.entry(f.exact_fp.clone())
                    .or_default()
                    .push(f.stable_id.clone());
            }
            m
        };
        let (rg, sg) = (group(self.unmatched_r()), group(self.unmatched_s()));
        for (fp, rl) in rg {
            if let Some(sl) = sg.get(&fp)
                && rl.len() == 1
                && sl.len() == 1
            {
                self.add(&rl[0], &sl[0], "exact_fingerprint", None, false);
            }
        }
    }

    fn neighbours(c: &CanonicalRepr, id: &str) -> (Vec<String>, Vec<String>) {
        let callees = c
            .call_graph
            .iter()
            .filter(|e| e.from == id && e.to.starts_with("F-"))
            .map(|e| e.to.clone())
            .collect();
        let callers = c
            .call_graph
            .iter()
            .filter(|e| e.to == id)
            .map(|e| e.from.clone())
            .collect();
        (callees, callers)
    }

    /// Mutual-best assignment among candidate sets, above the threshold.
    fn assign(&mut self, rc: &[String], sc: &[String], method: &str) -> bool {
        let rc: Vec<&String> = rc.iter().filter(|x| !self.r2s.contains_key(*x)).collect();
        let sc: Vec<&String> = sc.iter().filter(|x| !self.s2r.contains_key(*x)).collect();
        let mut changed = false;
        let mut sims: Vec<(f64, String, String, bool)> = Vec::new();
        for r in &rc {
            let fr = self.r.function(r).unwrap();
            let mut row: Vec<(f64, &String)> = sc
                .iter()
                .map(|s| (similarity(fr, self.s.function(s).unwrap()), *s))
                .collect();
            row.sort_by(|a, b| {
                b.0.partial_cmp(&a.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.cmp(b.1))
            });
            if let Some(&(best, s)) = row.first() {
                let ambiguous = row.get(1).is_some_and(|(second, _)| best - second < 0.05);
                sims.push((best, (*r).clone(), s.clone(), ambiguous));
            }
        }
        sims.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        for (sim, r, s, ambiguous) in sims {
            if sim < self.cfg.thresholds.min_match_similarity
                || self.r2s.contains_key(&r)
                || self.s2r.contains_key(&s)
            {
                continue;
            }
            // mutual best: no other unmatched reference candidate is clearly better for s
            let fs = self.s.function(&s).unwrap();
            let better = rc
                .iter()
                .filter(|x| ***x != r && !self.r2s.contains_key(**x))
                .any(|x| similarity(self.r.function(x).unwrap(), fs) > sim + 1e-9);
            if better {
                continue;
            }
            self.add(&r, &s, method, None, ambiguous);
            changed = true;
        }
        changed
    }

    fn propagate(&mut self) {
        loop {
            let pairs: Vec<(String, String)> = self
                .r2s
                .iter()
                .map(|(a, b)| (a.clone(), b.clone()))
                .collect();
            let mut changed = false;
            for (r, s) in pairs {
                let (rcallees, rcallers) = Self::neighbours(self.r, &r);
                let (scallees, scallers) = Self::neighbours(self.s, &s);
                changed |= self.assign(&rcallees, &scallees, "call_graph_propagation");
                changed |= self.assign(&rcallers, &scallers, "call_graph_propagation");
            }
            if !changed {
                break;
            }
        }
    }

    fn global(&mut self) {
        let rc: Vec<String> = self
            .unmatched_r()
            .iter()
            .map(|f| f.stable_id.clone())
            .collect();
        let sc: Vec<String> = self
            .unmatched_s()
            .iter()
            .map(|f| f.stable_id.clone())
            .collect();
        self.assign(&rc, &sc, "feature_similarity");
    }
}

fn sens_weight(s: Sensitivity, cfg: &ScoringConfig) -> f64 {
    match s {
        Sensitivity::Low => cfg.sensitivity_weights.low,
        Sensitivity::Medium => cfg.sensitivity_weights.medium,
        Sensitivity::High => cfg.sensitivity_weights.high,
    }
}

fn side(a: &Analysis, trust: Option<TrustInfo>) -> SideSummary {
    let c = &a.canonical;
    let (acc, flagged, rej) = a.annotations.counts();
    SideSummary {
        sha256: a.evidence.sha256.clone(),
        size: a.evidence.size,
        architecture: a.evidence.header.machine_name.clone(),
        canonical_digest: c.digest.clone(),
        classification_path: c
            .classification
            .as_ref()
            .map(|x| x.path.clone())
            .unwrap_or_else(|| "unclassified".into()),
        template: c.classification.as_ref().and_then(|x| x.template.clone()),
        functions: c.functions.len() as u32,
        imports: a.evidence.imports.len() as u32,
        signature_blob_present: a.evidence.signature.security_directory_present,
        checksum_valid: a.evidence.header.checksum_valid,
        source_path: a.volatile.source_path.clone(),
        coverage: c.coverage.clone(),
        annotations: format!(
            "{} ({}): {acc} accepted, {flagged} flagged, {rej} rejected",
            a.annotations.provider, a.annotations.status
        ),
        trust,
    }
}

fn set_diff(a: &BTreeSet<String>, b: &BTreeSet<String>) -> SetDiff {
    SetDiff {
        added: b.difference(a).cloned().collect(),
        removed: a.difference(b).cloned().collect(),
        unchanged: a.intersection(b).count(),
    }
}

fn wx(a: &Analysis) -> bool {
    a.evidence
        .sections
        .iter()
        .any(|s| s.flags.iter().any(|f| f == "write") && s.flags.iter().any(|f| f == "execute"))
}

pub struct CompareOptions<'a> {
    pub scoring: &'a ScoringConfig,
    pub intel: Option<&'a ThreatIntelDb>,
    pub reference_trust: Option<TrustInfo>,
}

pub fn compare(reference: &Analysis, sample: &Analysis, opts: &CompareOptions<'_>) -> Comparison {
    let cfg = opts.scoring;
    let (r, s) = (&reference.canonical, &sample.canonical);
    let mut m = Matcher {
        r,
        s,
        r2s: BTreeMap::new(),
        s2r: BTreeMap::new(),
        out: Vec::new(),
        cfg,
    };
    m.role_anchors();
    m.exact();
    m.propagate();
    m.global();
    m.propagate();
    let mut matches = m.out.clone();
    matches.sort_by(|a, b| a.reference.cmp(&b.reference));

    let best_for = |f: &CanonicalFunction, others: &CanonicalRepr| -> (Option<String>, f64) {
        others
            .functions
            .iter()
            .map(|o| (o.stable_id.clone(), similarity(f, o)))
            .max_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.0.cmp(&a.0))
            })
            .map(|(id, v)| (Some(id), round4(v)))
            .unwrap_or((None, 0.0))
    };
    let unmatched = |f: &CanonicalFunction, others: &CanonicalRepr| {
        let (best, sim) = best_for(f, others);
        UnmatchedFunction {
            stable_id: f.stable_id.clone(),
            evidence: f.evidence.clone(),
            rva: f.original_rva,
            roles: f.roles.iter().map(|r| r.role.clone()).collect(),
            import_calls: set(&f.features.import_calls).into_iter().collect(),
            sensitive: f.features.sensitive.clone(),
            instructions: f.features.instructions,
            best_candidate: best,
            best_similarity: sim,
        }
    };
    let removed_functions: Vec<UnmatchedFunction> = r
        .functions
        .iter()
        .filter(|f| !m.r2s.contains_key(&f.stable_id))
        .map(|f| unmatched(f, s))
        .collect();
    let added_functions: Vec<UnmatchedFunction> = s
        .functions
        .iter()
        .filter(|f| !m.s2r.contains_key(&f.stable_id))
        .map(|f| unmatched(f, r))
        .collect();

    // ---- call-graph changes
    let certainty_of = |rid: &str| {
        matches
            .iter()
            .find(|x| x.reference == rid)
            .map(|x| x.certainty.clone())
            .unwrap_or_else(|| "uncertain".into())
    };
    let mut call_graph_changes = Vec::new();
    let internal = |c: &CanonicalRepr| -> BTreeSet<(String, String)> {
        c.call_graph
            .iter()
            .filter(|e| e.to.starts_with("F-"))
            .map(|e| (e.from.clone(), e.to.clone()))
            .collect()
    };
    let (re, se) = (internal(r), internal(s));
    let mapped_r: BTreeSet<(String, String)> = re
        .iter()
        .filter_map(|(a, b)| Some((m.r2s.get(a)?.clone(), m.r2s.get(b)?.clone())))
        .collect();
    for (a, b) in &re {
        match (m.r2s.get(a), m.r2s.get(b)) {
            (Some(sa), Some(sb)) if !se.contains(&(sa.clone(), sb.clone())) => {
                let cert = if certainty_of(a) == "uncertain" || certainty_of(b) == "uncertain" {
                    "uncertain"
                } else {
                    "confirmed"
                };
                call_graph_changes.push(EdgeChange {
                    change: "removed".into(),
                    from: a.clone(),
                    to: b.clone(),
                    certainty: cert.into(),
                    note: "edge between matched functions absent in sample".into(),
                });
            }
            (Some(_), Some(_)) => {}
            _ => call_graph_changes.push(EdgeChange {
                change: "removed".into(),
                from: a.clone(),
                to: b.clone(),
                certainty: "uncertain".into(),
                note: "endpoint has no counterpart in sample (inlining or removal)".into(),
            }),
        }
    }
    for (a, b) in &se {
        if mapped_r.contains(&(a.clone(), b.clone())) {
            continue;
        }
        let both = m.s2r.contains_key(a) && m.s2r.contains_key(b);
        let note = if both {
            "edge between matched functions absent in reference"
        } else {
            "endpoint has no counterpart in reference (added or outlined function)"
        };
        let cert = if both {
            let ra = &m.s2r[a];
            let rb = &m.s2r[b];
            if certainty_of(ra) == "uncertain" || certainty_of(rb) == "uncertain" {
                "uncertain"
            } else {
                "confirmed"
            }
        } else {
            "uncertain"
        };
        call_graph_changes.push(EdgeChange {
            change: "added".into(),
            from: a.clone(),
            to: b.clone(),
            certainty: cert.into(),
            note: note.into(),
        });
    }
    // import edges of matched functions
    for mt in &matches {
        let (fa, fb) = (
            r.function(&mt.reference).unwrap(),
            s.function(&mt.sample).unwrap(),
        );
        let (ia, ib) = (
            set(&fa.features.import_calls),
            set(&fb.features.import_calls),
        );
        for x in ib.difference(&ia) {
            call_graph_changes.push(EdgeChange {
                change: "added".into(),
                from: mt.sample.clone(),
                to: format!("import:{x}"),
                certainty: mt.certainty.clone(),
                note: format!("matched to reference {}", mt.reference),
            });
        }
        for x in ia.difference(&ib) {
            call_graph_changes.push(EdgeChange {
                change: "removed".into(),
                from: mt.reference.clone(),
                to: format!("import:{x}"),
                certainty: mt.certainty.clone(),
                note: format!("matched to sample {}", mt.sample),
            });
        }
    }

    // ---- interface and capability differences
    let imports = set_diff(&set(&r.imports), &set(&s.imports));
    let exports = set_diff(&set(&r.exports), &set(&s.exports));
    let template_id = s
        .classification
        .as_ref()
        .and_then(|c| c.template.clone())
        .or_else(|| r.classification.as_ref().and_then(|c| c.template.clone()));
    let template = template_id.as_deref().and_then(template_by_id);
    let rcaps: BTreeMap<&str, _> = r.capabilities.iter().map(|c| (c.id.as_str(), c)).collect();
    let scaps: BTreeMap<&str, _> = s.capabilities.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut capabilities = Vec::new();
    for (id, c) in &scaps {
        if !rcaps.contains_key(id) {
            capabilities.push(CapabilityChange {
                id: id.to_string(),
                change: "added".into(),
                sensitivity: c.sensitivity,
                unexpected_for_template: template
                    .is_some_and(|t| t.unexpected_capabilities.contains(id)),
                evidence: c.evidence.clone(),
            });
        }
    }
    for (id, c) in &rcaps {
        if !scaps.contains_key(id) {
            capabilities.push(CapabilityChange {
                id: id.to_string(),
                change: "removed".into(),
                sensitivity: c.sensitivity,
                unexpected_for_template: false,
                evidence: c.evidence.clone(),
            });
        }
    }
    // Uncategorised imports: compare the imports themselves, not just the label.
    if let (Some(a), Some(b)) = (
        rcaps.get("cap:uncategorized_imports"),
        scaps.get("cap:uncategorized_imports"),
    ) && set(&a.evidence) != set(&b.evidence)
    {
        capabilities.push(CapabilityChange {
            id: "cap:uncategorized_imports".into(),
            change: "changed".into(),
            sensitivity: Sensitivity::Low,
            unexpected_for_template: false,
            evidence: b.evidence.clone(),
        });
    }

    let mut dispatch_changes = Vec::new();
    let rmaj: BTreeMap<&str, &str> = r
        .dispatch
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.handler.as_str()))
        .collect();
    let smaj: BTreeMap<&str, &str> = s
        .dispatch
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.handler.as_str()))
        .collect();
    for (k, h) in &smaj {
        match rmaj.get(k) {
            None => dispatch_changes.push(DispatchChange {
                major: k.to_string(),
                change: "added".into(),
                detail: format!("handler {h}"),
            }),
            Some(rh) if m.r2s.get(*rh).map(|x| x.as_str()) != Some(*h) => {
                dispatch_changes.push(DispatchChange {
                    major: k.to_string(),
                    change: "handler_changed".into(),
                    detail: format!(
                        "reference handler {rh} does not correspond to sample handler {h}"
                    ),
                })
            }
            _ => {}
        }
    }
    for (k, h) in &rmaj {
        if !smaj.contains_key(k) {
            dispatch_changes.push(DispatchChange {
                major: k.to_string(),
                change: "removed".into(),
                detail: format!("reference handler {h}"),
            });
        }
    }
    for (name, a, b) in [
        ("unload routine", &r.dispatch.unload, &s.dispatch.unload),
        (
            "AddDevice candidate",
            &r.dispatch.add_device_candidate,
            &s.dispatch.add_device_candidate,
        ),
    ] {
        match (a, b) {
            (None, Some(x)) => dispatch_changes.push(DispatchChange {
                major: name.into(),
                change: "added".into(),
                detail: x.clone(),
            }),
            (Some(x), None) => dispatch_changes.push(DispatchChange {
                major: name.into(),
                change: "removed".into(),
                detail: x.clone(),
            }),
            _ => {}
        }
    }
    let security_instruction_changes = set_diff(
        &set(&r.security_relevant_instructions),
        &set(&s.security_relevant_instructions),
    );
    let ioctl_set = |c: &CanonicalRepr| -> BTreeSet<String> {
        c.dispatch
            .ioctl_codes
            .iter()
            .map(|x| x.value.clone())
            .collect()
    };
    let ioctl_codes = set_diff(&ioctl_set(r), &ioctl_set(s));
    for code in &ioctl_codes.added {
        let d = s.dispatch.ioctl_codes.iter().find(|x| &x.value == code);
        let detail = d
            .map(|d| {
                format!(
                    "device {:#06x}, function {:#05x}, {}, {}",
                    d.device_type, d.function, d.method, d.access
                )
            })
            .unwrap_or_default();
        dispatch_changes.push(DispatchChange {
            major: format!("IOCTL {code}"),
            change: "added".into(),
            detail,
        });
    }
    for code in &ioctl_codes.removed {
        dispatch_changes.push(DispatchChange {
            major: format!("IOCTL {code}"),
            change: "removed".into(),
            detail: "IOCTL code no longer handled".into(),
        });
    }

    // ---- classification compatibility
    let (rc, sc) = (r.classification.as_ref(), s.classification.as_ref());
    let mut mismatches = Vec::new();
    if let (Some(a), Some(b)) = (rc, sc) {
        for (name, x, y) in [
            (
                "execution_mode",
                &a.execution_mode.value,
                &b.execution_mode.value,
            ),
            ("framework", &a.framework.value, &b.framework.value),
            (
                "architectural_role",
                &a.architectural_role.value,
                &b.architectural_role.value,
            ),
            (
                "functional_category",
                &a.functional_category.value,
                &b.functional_category.value,
            ),
        ] {
            if x != y {
                mismatches.push(format!("{name}: reference={x} sample={y}"));
            }
        }
    } else {
        mismatches.push("classification missing".into());
    }
    let ref_template = rc.and_then(|c| c.template.clone());
    let compatible = mismatches.is_empty()
        && ref_template.is_some()
        && ref_template == sc.and_then(|c| c.template.clone());
    if mismatches.is_empty() && ref_template.is_none() {
        mismatches.push("no category template applies to the reference".into());
    }
    let classification = ClassificationComparison {
        compatible,
        reference_path: rc.map(|c| c.path.clone()).unwrap_or_default(),
        sample_path: sc.map(|c| c.path.clone()).unwrap_or_default(),
        mismatches: mismatches.clone(),
        template: ref_template.clone(),
        template_maturity: ref_template
            .as_deref()
            .and_then(template_by_id)
            .map(|t| t.maturity.to_string()),
    };

    // ---- coverage notes
    let mut coverage_notes = Vec::new();
    let (rcv, scv) = (&r.coverage, &s.coverage);
    if !scv.disassembly_supported {
        coverage_notes.push("sample architecture is not supported by the disassembler: structural comparison unavailable".into());
    }
    if !rcv.disassembly_supported {
        coverage_notes.push("reference architecture is not supported by the disassembler".into());
    }
    let (ri, si) = (
        rcv.unresolved_indirect_calls + rcv.unresolved_indirect_jumps,
        scv.unresolved_indirect_calls + scv.unresolved_indirect_jumps,
    );
    if si != ri {
        coverage_notes.push(format!(
            "unresolved indirect transfers: reference {ri}, sample {si}"
        ));
    }
    coverage_notes.push(format!(
        "decoded coverage: reference {}‰, sample {}‰",
        rcv.decoded_permille, scv.decoded_permille
    ));
    if scv.truncated_functions > 0 {
        coverage_notes.push(format!(
            "{} sample functions truncated by analysis limits",
            scv.truncated_functions
        ));
    }

    // ---- metrics and scoring
    let changed = matches.iter().filter(|x| !x.identical).count();
    let uncertain = matches
        .iter()
        .filter(|x| x.certainty == "uncertain")
        .count();
    let raw_identical = matches
        .iter()
        .filter(|x| {
            r.function(&x.reference).map(|f| &f.raw_digest)
                == s.function(&x.sample).map(|f| &f.raw_digest)
        })
        .count();
    let metrics = Metrics {
        reference_functions: r.functions.len(),
        sample_functions: s.functions.len(),
        matched: matches.len(),
        identical_fingerprint_matches: matches.len() - changed,
        identical_raw_byte_matches: raw_identical,
        changed_matches: changed,
        uncertain_matches: uncertain,
        added_functions: added_functions.len(),
        removed_functions: removed_functions.len(),
    };
    let internal_edge_changes = call_graph_changes
        .iter()
        .filter(|e| e.to.starts_with("F-"))
        .count();
    let majors = |c: &CanonicalRepr| -> BTreeSet<String> {
        c.dispatch.entries.iter().map(|e| e.name.clone()).collect()
    };
    let j1 = |a: &BTreeSet<String>, b: &BTreeSet<String>| jaccard(a, b).unwrap_or(1.0);
    let inputs = ScoreInputs {
        ref_functions: r.functions.len(),
        sample_functions: s.functions.len(),
        removed: removed_functions.len(),
        added: added_functions.len(),
        changed_matches: changed,
        uncertain_matches: uncertain,
        matched: matches.len(),
        internal_edge_changes,
        added_cap_weights: capabilities
            .iter()
            .filter(|c| c.change == "added")
            .map(|c| sens_weight(c.sensitivity, cfg))
            .collect(),
        removed_cap_weights: capabilities
            .iter()
            .filter(|c| c.change == "removed")
            .map(|c| sens_weight(c.sensitivity, cfg))
            .collect(),
        added_security: capabilities
            .iter()
            .filter(|c| {
                c.change == "added"
                    && (c.unexpected_for_template || c.sensitivity != Sensitivity::Low)
            })
            .map(|c| (sens_weight(c.sensitivity, cfg), c.unexpected_for_template))
            .collect(),
        import_jaccard: j1(&set(&r.imports), &set(&s.imports)),
        dispatch_jaccard: j1(&majors(r), &majors(s)),
        export_jaccard: j1(&set(&r.exports), &set(&s.exports)),
        ioctl_jaccard: j1(&ioctl_set(r), &ioctl_set(s)),
        ref_signed: reference.evidence.signature.security_directory_present,
        sample_signed: sample.evidence.signature.security_directory_present,
        ref_checksum_valid: reference.evidence.header.checksum_valid,
        sample_checksum_valid: sample.evidence.header.checksum_valid,
        ref_wx: wx(reference),
        sample_wx: wx(sample),
        side_uncertainty: [
            score::side_uncertainty(
                rcv.disassembly_supported,
                rcv.functions,
                rcv.decoded_permille,
                ri,
                rcv.truncated_functions,
            ),
            score::side_uncertainty(
                scv.disassembly_supported,
                scv.functions,
                scv.decoded_permille,
                si,
                scv.truncated_functions,
            ),
        ],
    };
    let scores = score::compute(&inputs, cfg);
    let threat_intel = match opts.intel {
        Some(db) => db.lookup(&sample.evidence.sha256),
        None => ThreatIntelResult::not_checked(),
    };
    let intel_classes: Vec<&str> = threat_intel
        .matches
        .iter()
        .map(|m| m.classification.as_str())
        .collect();
    let identical_fps = !r.functions.is_empty()
        && r.functions
            .iter()
            .map(|f| &f.exact_fp)
            .collect::<BTreeSet<_>>()
            == s.functions
                .iter()
                .map(|f| &f.exact_fp)
                .collect::<BTreeSet<_>>();
    let verdict = score::decide(
        &scores,
        &VerdictInputs {
            intel_classes,
            classification_compatible: compatible,
            classification_mismatches: &mismatches,
            no_capability_or_interface_change: scores.capability == 0.0 && scores.interface == 0.0,
            identical_fingerprints: identical_fps,
        },
        cfg,
    );

    let mut c = Comparison {
        schema: COMPARISON_SCHEMA.into(),
        provenance: CompareProvenance {
            tool_version: env!("CARGO_PKG_VERSION").into(),
            analysis_config_hash: sample.provenance.config_hash.clone(),
            scoring_config_hash: cfg.hash(),
            scoring: cfg.clone(),
            matching: "staged: role anchors -> unique exact fingerprints -> call-graph propagation -> global greedy feature similarity".into(),
        },
        reference: side(reference, opts.reference_trust.clone()),
        sample: side(sample, None),
        identical_binary: reference.evidence.sha256 == sample.evidence.sha256,
        classification,
        metrics,
        matches,
        removed_functions,
        added_functions,
        call_graph_changes,
        imports,
        exports,
        capabilities,
        dispatch_changes,
        security_instruction_changes,
        ioctl_codes,
        coverage_notes,
        findings: vec![],
        threat_intel,
        scores,
        verdict,
        limitations: vec![
            "Function correspondences are heuristic; 'uncertain' matches may pair unrelated functions.".into(),
            "Compiler inlining/outlining appears as added or removed functions even when behaviour is unchanged.".into(),
            "Capabilities reflect imported routines and decoded instructions; dynamically resolved routines are invisible except via MmGetSystemRoutineAddress usage.".into(),
            "Scores are uncalibrated heuristics derived from a handful of fixtures.".into(),
            "An exact structural match does not prove the absence of vulnerabilities in either binary.".into(),
        ],
    };
    if reference.evidence.disassembly.supported != sample.evidence.disassembly.supported
        || !sample.evidence.disassembly.supported
    {
        c.limitations
            .push("At least one binary could only be analysed at header level.".into());
    }
    c.findings = build_findings(&c, sample);
    c
}

fn build_findings(c: &Comparison, sample: &Analysis) -> Vec<Finding> {
    let mut f: Vec<Finding> = Vec::new();
    let mut push = |severity: &str,
                    category: &str,
                    title: String,
                    observation: String,
                    why: &str,
                    evidence: Vec<String>| {
        f.push(Finding {
            id: String::new(),
            severity: severity.into(),
            category: category.into(),
            title,
            observation,
            why_it_matters: why.into(),
            evidence,
        });
    };
    if !c.threat_intel.matches.is_empty() {
        let m = &c.threat_intel.matches[0];
        push(
            "high",
            "known_threat",
            format!("SHA-256 matches a {} record", m.classification),
            format!(
                "Record '{}' from {}{}",
                m.label,
                m.source,
                if m.synthetic {
                    " (SYNTHETIC test record)"
                } else {
                    ""
                }
            ),
            "Catalogued drivers should be handled per policy. This is a lookup, not an independent detection.",
            vec![format!("sha256:{}", c.sample.sha256)],
        );
    }
    if !c.classification.compatible {
        push(
            "medium",
            "classification",
            "Reference is not applicable to this sample".into(),
            format!(
                "Reference {} vs sample {}: {}",
                c.classification.reference_path,
                c.classification.sample_path,
                c.classification.mismatches.join("; ")
            ),
            "Structural differences against an unrelated reference are expected and not meaningful as anomaly evidence.",
            vec!["hdr:subsystem".into()],
        );
    }
    for cap in c.capabilities.iter().filter(|x| x.change == "added") {
        let sev = match (cap.sensitivity, cap.unexpected_for_template) {
            (Sensitivity::High, _) => "high",
            (Sensitivity::Medium, true) => "medium",
            (Sensitivity::Medium, false) | (Sensitivity::Low, true) => "low",
            _ => "info",
        };
        push(
            sev,
            "capability",
            format!("New capability {}", cap.id),
            format!(
                "{} ({}){}",
                crate::capabilities::capability_description(&cap.id),
                cap.sensitivity.as_str(),
                if cap.unexpected_for_template {
                    "; not expected for this driver category"
                } else {
                    ""
                }
            ),
            "New reachable kernel functionality widens what the driver can do and what an attacker could abuse.",
            cap.evidence.clone(),
        );
    }
    for cap in c.capabilities.iter().filter(|x| x.change == "removed") {
        push(
            "info",
            "capability",
            format!("Capability {} no longer present", cap.id),
            crate::capabilities::capability_description(&cap.id),
            "Removed functionality is usually benign but changes the expected behaviour profile.",
            cap.evidence.clone(),
        );
    }
    if !c.security_instruction_changes.added.is_empty() {
        push(
            "high",
            "privileged_instructions",
            "New privileged instruction categories".into(),
            c.security_instruction_changes.added.join(", "),
            "Privileged instructions (MSR, port I/O, control registers) are common primitives in abused drivers.",
            sample
                .evidence
                .functions
                .iter()
                .flat_map(|x| x.sensitive_instructions.iter().map(|s| s.id.clone()))
                .collect(),
        );
    }
    for a in &c.added_functions {
        let sev = if !a.sensitive.is_empty() {
            "high"
        } else if !a.import_calls.is_empty() {
            "medium"
        } else {
            "low"
        };
        let mut ev = vec![a.evidence.clone(), a.stable_id.clone()];
        ev.extend(a.import_calls.iter().map(|i| format!("imp:{i}")));
        push(
            sev,
            "structure",
            format!(
                "Function {} has no counterpart in the reference",
                a.stable_id
            ),
            format!(
                "{} instructions at RVA {:#x}; roles [{}]; imports [{}]; best candidate {} (similarity {:.2})",
                a.instructions,
                a.rva,
                a.roles.join(", "),
                a.import_calls.join(", "),
                a.best_candidate.clone().unwrap_or_else(|| "none".into()),
                a.best_similarity
            ),
            "Added code can implement additional responsibilities; it may also result from compiler outlining.",
            ev,
        );
    }
    for r in &c.removed_functions {
        push(
            "low",
            "structure",
            format!(
                "Reference function {} has no counterpart in the sample",
                r.stable_id
            ),
            format!(
                "{} instructions; roles [{}]; best candidate {} (similarity {:.2})",
                r.instructions,
                r.roles.join(", "),
                r.best_candidate.clone().unwrap_or_else(|| "none".into()),
                r.best_similarity
            ),
            "Removed functions are often inlined by the compiler; check whether their responsibilities moved elsewhere.",
            vec![r.evidence.clone(), r.stable_id.clone()],
        );
    }
    for d in &c.dispatch_changes {
        let evidence: Vec<String> = if let Some(code) = d.major.strip_prefix("IOCTL ") {
            sample
                .canonical
                .dispatch
                .ioctl_codes
                .iter()
                .filter(|x| x.value == code)
                .flat_map(|x| x.evidence.clone())
                .collect()
        } else {
            sample
                .canonical
                .dispatch
                .entries
                .iter()
                .filter(|e| e.name == d.major)
                .map(|e| e.evidence.clone())
                .collect()
        };
        let sev = if d.change == "removed" {
            "low"
        } else {
            "medium"
        };
        push(
            sev,
            "interface",
            format!("Dispatch/IOCTL change: {} {}", d.major, d.change),
            d.detail.clone(),
            "The IRP dispatch table and the IOCTL codes it accepts define the driver's attack surface reachable from user mode.",
            evidence,
        );
    }
    let changed: Vec<&FunctionMatch> = c.matches.iter().filter(|m| !m.identical).collect();
    if !changed.is_empty() {
        let lines: Vec<String> = changed
            .iter()
            .map(|m| {
                format!(
                    "{} -> {} [{} {}]: {}",
                    m.reference,
                    m.sample,
                    m.method,
                    m.certainty,
                    m.differences.join("; ")
                )
            })
            .collect();
        let ev: Vec<String> = changed
            .iter()
            .flat_map(|m| [m.reference_evidence.clone(), m.sample_evidence.clone()])
            .collect();
        push(
            "info",
            "structure",
            format!(
                "{} matched function(s) differ in normalised structure",
                changed.len()
            ),
            lines.join(" | "),
            "Changes inside corresponding functions may be compiler variation or modified logic; inspect the listed feature deltas.",
            ev,
        );
    }
    if !c.imports.added.is_empty() || !c.imports.removed.is_empty() {
        push(
            "low",
            "interface",
            "Import set changed".into(),
            format!(
                "added [{}]; removed [{}]",
                c.imports.added.join(", "),
                c.imports.removed.join(", ")
            ),
            "Imports define which kernel services the driver can call.",
            c.imports.added.iter().map(|i| format!("imp:{i}")).collect(),
        );
    }
    if c.reference.signature_blob_present && !c.sample.signature_blob_present {
        push(
            "medium",
            "provenance",
            "Sample lacks the embedded signature blob present in the reference".into(),
            "Security directory empty in sample".into(),
            "Signature status changed relative to the trusted build (signatures are not validated here).",
            vec!["hdr:security_directory".into()],
        );
    }
    if c.scores.uncertainty >= 0.3 {
        push(
            "info",
            "uncertainty",
            "Analysis coverage limits confidence".into(),
            c.coverage_notes.join("; "),
            "Missing evidence must not be read as reassurance.",
            sample
                .evidence
                .unresolved
                .iter()
                .take(20)
                .map(|u| u.id.clone())
                .collect(),
        );
    }
    let rank = |s: &str| match s {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    };
    f.sort_by(|a, b| {
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.title.cmp(&b.title))
    });
    for (i, x) in f.iter_mut().enumerate() {
        x.id = format!("FND-{:03}", i + 1);
    }
    f
}
