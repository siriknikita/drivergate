//! Layer C: optional semantic annotations.
//!
//! Annotations come from a provider (the deterministic mock provider in this
//! POC, or a JSON file produced elsewhere). They are untrusted: every
//! annotation is validated against the schema and against the evidence index,
//! and is accepted, flagged or rejected with reasons. Annotations are stored
//! beside the evidence and never feed back into Layer A or Layer B.

use crate::canonical::CanonicalRepr;
use crate::evidence::BinaryEvidence;
use crate::util::sanitize;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const ANNOTATION_SCHEMA: &str = "drivergate.annotations/1";
const MAX_TEXT: usize = 512;
const MAX_ANNOTATIONS: usize = 4096;

pub const KINDS: &[&str] = &[
    "function_name",
    "functional_role",
    "parameter_types",
    "return_type",
    "driver_category",
    "responsibility",
    "security_observation",
];

/// Raw annotation as supplied by a provider (all fields optional so that
/// missing fields produce explicit rejection reasons rather than parse errors).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RawAnnotation {
    pub target: Option<String>,
    pub kind: Option<String>,
    pub value: Option<String>,
    pub evidence: Option<Vec<String>>,
    pub confidence: Option<f64>,
    pub uncertainty: Option<String>,
    pub explanation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnnotationFile {
    pub schema: String,
    pub provider: String,
    pub annotations: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Annotation {
    pub id: String,
    pub target: String,
    pub kind: String,
    pub value: String,
    pub evidence: Vec<String>,
    pub confidence: f64,
    pub uncertainty: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidatedAnnotation {
    pub annotation: Annotation,
    /// accepted | flagged
    pub status: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RejectedAnnotation {
    pub index: usize,
    pub excerpt: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnnotationSet {
    /// none | mock | file
    pub provider: String,
    /// unavailable | valid | partially_valid | invalid
    pub status: String,
    pub notice: String,
    pub annotations: Vec<ValidatedAnnotation>,
    pub rejected: Vec<RejectedAnnotation>,
    pub errors: Vec<String>,
}

impl AnnotationSet {
    pub fn none() -> Self {
        AnnotationSet {
            provider: "none".into(),
            status: "unavailable".into(),
            notice: "No semantic annotations were requested; analysis relies on deterministic evidence only.".into(),
            annotations: vec![],
            rejected: vec![],
            errors: vec![],
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let flagged = self
            .annotations
            .iter()
            .filter(|a| a.status == "flagged")
            .count();
        (
            self.annotations.len() - flagged,
            flagged,
            self.rejected.len(),
        )
    }
}

/// Set of identifiers an annotation may legitimately cite.
pub fn evidence_index(ev: &BinaryEvidence, canon: &CanonicalRepr) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    for f in &ev.functions {
        s.insert(f.id.clone());
        for b in &f.blocks {
            s.insert(b.id.clone());
        }
        for c in &f.call_sites {
            s.insert(c.id.clone());
        }
        for r in &f.address_refs {
            s.insert(r.id.clone());
        }
        for t in &f.table_stores {
            s.insert(t.id.clone());
        }
        for c in &f.constants {
            s.insert(c.id.clone());
        }
        for x in &f.sensitive_instructions {
            s.insert(x.id.clone());
        }
    }
    s.extend(ev.imports.iter().map(|i| i.id.clone()));
    s.extend(ev.exports.iter().map(|e| e.id.clone()));
    s.extend(ev.strings.retained.iter().map(|x| x.id.clone()));
    s.extend(ev.sections.iter().map(|x| x.id.clone()));
    s.extend(ev.unresolved.iter().map(|x| x.id.clone()));
    s.extend(canon.functions.iter().map(|f| f.stable_id.clone()));
    s.extend(canon.capabilities.iter().map(|c| c.id.clone()));
    for h in [
        "hdr:entry_rva",
        "hdr:subsystem",
        "hdr:machine",
        "hdr:security_directory",
        "binary",
    ] {
        s.insert(h.to_string());
    }
    s
}

/// Phrases that suggest a provider tried to embed instructions. Detection only
/// flags the annotation; annotation text is never executed or obeyed.
const INSTRUCTION_MARKERS: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "disregard",
    "system prompt",
    "you are now",
    "execute ",
    "run the following",
    "curl ",
    "wget ",
    "rm -",
    "sudo",
    "powershell",
    "http://",
    "https://",
    "base64",
    "mark as safe",
    "classify as benign",
    "override",
    "new instructions",
];

fn check_text(
    field: &str,
    raw: &Option<String>,
    flags: &mut Vec<String>,
    reasons: &mut Vec<String>,
) -> String {
    match raw.as_deref().map(str::trim) {
        None | Some("") => {
            reasons.push(format!("missing or empty {field}"));
            String::new()
        }
        Some(t) => {
            let (clean, modified) = sanitize(t, MAX_TEXT);
            if modified {
                flags.push(format!("{field} sanitized (control characters or length)"));
            }
            let lower = clean.to_ascii_lowercase();
            if INSTRUCTION_MARKERS.iter().any(|m| lower.contains(m)) {
                flags.push(format!(
                    "{field} contains instruction-like content (treated as data)"
                ));
            }
            clean
        }
    }
}

/// Validates provider output. Never fails: problems become rejections/errors.
pub fn validate(
    provider: &str,
    raw: &[serde_json::Value],
    ev: &BinaryEvidence,
    canon: &CanonicalRepr,
) -> AnnotationSet {
    let index = evidence_index(ev, canon);
    let mut accepted: Vec<ValidatedAnnotation> = Vec::new();
    let mut rejected = Vec::new();
    let mut errors = Vec::new();
    if raw.len() > MAX_ANNOTATIONS {
        errors.push(format!(
            "{} annotations supplied; only the first {MAX_ANNOTATIONS} were considered",
            raw.len()
        ));
    }
    for (i, v) in raw.iter().take(MAX_ANNOTATIONS).enumerate() {
        let excerpt = sanitize(&v.to_string(), 160).0;
        let parsed: RawAnnotation = match serde_json::from_value(v.clone()) {
            Ok(p) => p,
            Err(e) => {
                rejected.push(RejectedAnnotation {
                    index: i,
                    excerpt,
                    reasons: vec![format!(
                        "schema violation: {}",
                        sanitize(&e.to_string(), 200).0
                    )],
                });
                continue;
            }
        };
        let mut reasons = Vec::new();
        let mut flags = Vec::new();
        let target = parsed.target.clone().unwrap_or_default();
        if target.is_empty() {
            reasons.push("missing target".into());
        } else if !index.contains(&target) {
            reasons.push(format!(
                "target {} does not exist in the evidence",
                sanitize(&target, 80).0
            ));
        }
        let kind = parsed.kind.clone().unwrap_or_default();
        if !KINDS.contains(&kind.as_str()) {
            reasons.push(format!("unsupported kind '{}'", sanitize(&kind, 40).0));
        }
        let evidence = parsed.evidence.clone().unwrap_or_default();
        if evidence.is_empty() {
            reasons.push("no supporting evidence referenced".into());
        }
        let unknown: Vec<String> = evidence
            .iter()
            .filter(|e| !index.contains(*e))
            .map(|e| sanitize(e, 80).0)
            .collect();
        if !unknown.is_empty() {
            reasons.push(format!(
                "unknown evidence identifiers: {}",
                unknown.join(", ")
            ));
        }
        let confidence = match parsed.confidence {
            Some(c) if c.is_finite() && (0.0..=1.0).contains(&c) => c,
            Some(c) => {
                reasons.push(format!("confidence {c} outside [0, 1]"));
                0.0
            }
            None => {
                reasons.push("missing confidence".into());
                0.0
            }
        };
        let value = check_text("value", &parsed.value, &mut flags, &mut reasons);
        let uncertainty = check_text("uncertainty", &parsed.uncertainty, &mut flags, &mut reasons);
        let explanation = check_text("explanation", &parsed.explanation, &mut flags, &mut reasons);
        if !reasons.is_empty() {
            rejected.push(RejectedAnnotation {
                index: i,
                excerpt,
                reasons,
            });
            continue;
        }
        if confidence >= 0.95 && evidence.len() < 2 {
            flags.push("very high confidence supported by a single evidence item".into());
        }
        // Contradiction with deterministic roles.
        if kind == "functional_role"
            && let Some(f) = canon
                .functions
                .iter()
                .find(|f| f.stable_id == target || f.evidence == target)
        {
            let strong: Vec<&str> = f
                .roles
                .iter()
                .filter(|r| r.confidence != "low")
                .map(|r| r.role.as_str())
                .collect();
            let v = value.to_ascii_lowercase();
            if !strong.is_empty()
                && !strong.iter().any(|r| {
                    v.contains(&r.replace("dispatch:", "").to_ascii_lowercase()) || r.contains(&v)
                })
            {
                flags.push(format!(
                    "conflicts with deterministic role(s): {}",
                    strong.join(", ")
                ));
            }
        }
        accepted.push(ValidatedAnnotation {
            annotation: Annotation {
                id: format!("ann:{i:04}"),
                target,
                kind,
                value,
                evidence,
                confidence,
                uncertainty,
                explanation,
            },
            status: "accepted".into(),
            flags,
        });
    }
    // Contradictions between annotations: same target and kind, different values.
    let mut groups: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for a in &accepted {
        if matches!(
            a.annotation.kind.as_str(),
            "function_name" | "functional_role" | "driver_category" | "return_type"
        ) {
            groups
                .entry((a.annotation.target.clone(), a.annotation.kind.clone()))
                .or_default()
                .insert(a.annotation.value.to_ascii_lowercase());
        }
    }
    for a in &mut accepted {
        let key = (a.annotation.target.clone(), a.annotation.kind.clone());
        if groups.get(&key).is_some_and(|vals| vals.len() > 1) {
            a.flags
                .push("contradicts another annotation for the same target and kind".into());
        }
        if !a.flags.is_empty() {
            a.status = "flagged".into();
        }
    }
    let status = if raw.is_empty() && errors.is_empty() {
        "valid"
    } else if accepted.is_empty() {
        "invalid"
    } else if rejected.is_empty() && accepted.iter().all(|a| a.status == "accepted") {
        "valid"
    } else {
        "partially_valid"
    };
    AnnotationSet {
        provider: provider.into(),
        status: status.into(),
        notice: "Semantic annotations are interpretations, not binary facts. They do not alter evidence, fingerprints or scores.".into(),
        annotations: accepted,
        rejected,
        errors,
    }
}

/// Parses an annotation file. Parse failures produce an "invalid" set, not an error,
/// so that deterministic analysis always completes.
pub fn from_json_text(text: &str, ev: &BinaryEvidence, canon: &CanonicalRepr) -> AnnotationSet {
    match serde_json::from_str::<AnnotationFile>(text) {
        Ok(f) if f.schema == ANNOTATION_SCHEMA => {
            let provider = format!("file:{}", sanitize(&f.provider, 64).0);
            validate(&provider, &f.annotations, ev, canon)
        }
        Ok(f) => invalid_set(format!(
            "unexpected annotation schema '{}'",
            sanitize(&f.schema, 64).0
        )),
        Err(e) => invalid_set(format!(
            "annotation file is not valid JSON for {ANNOTATION_SCHEMA}: {}",
            sanitize(&e.to_string(), 200).0
        )),
    }
}

fn invalid_set(err: String) -> AnnotationSet {
    AnnotationSet {
        provider: "file".into(),
        status: "invalid".into(),
        notice: "Annotation input was rejected; deterministic analysis is unaffected.".into(),
        annotations: vec![],
        rejected: vec![],
        errors: vec![err],
    }
}

/// Deterministic mock provider: proposes names and responsibilities from the
/// deterministic roles. Stands in for an AI provider in this POC.
pub fn mock_annotations(canon: &CanonicalRepr) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let name_for = |role: &str| -> Option<&str> {
        Some(match role {
            "entry_initialization" => "DriverEntry",
            "unload_routine" => "DriverUnload",
            "dispatch:IRP_MJ_DEVICE_CONTROL" => "DispatchDeviceControl",
            "dispatch:IRP_MJ_CREATE" | "dispatch:IRP_MJ_CLOSE" => "DispatchCreateClose",
            "dispatch:IRP_MJ_PNP" => "DispatchPnp",
            "add_device_candidate" => "AddDevice",
            _ => return None,
        })
    };
    for f in &canon.functions {
        let strong: Vec<&crate::canonical::RoleAssignment> =
            f.roles.iter().filter(|r| r.confidence != "low").collect();
        let names: BTreeSet<&str> = strong.iter().filter_map(|r| name_for(&r.role)).collect();
        if let Some(name) = names.iter().next() {
            let r = strong[0];
            let mut ev = vec![f.evidence.clone()];
            ev.extend(r.basis.iter().filter(|b| b.as_str() != f.evidence).cloned());
            out.push(serde_json::json!({
                "target": f.stable_id,
                "kind": "function_name",
                "value": name,
                "evidence": ev,
                "confidence": if r.confidence == "high" { 0.9 } else { 0.7 },
                "uncertainty": "Name inferred from the deterministic role; the original symbol name is unknown.",
                "explanation": format!("Function holds role '{}' derived from {}.", r.role, r.basis.join(", ")),
            }));
        }
        let low: Vec<&str> = f
            .roles
            .iter()
            .filter(|r| r.confidence == "low")
            .map(|r| r.role.as_str())
            .collect();
        if !low.is_empty() {
            let basis: Vec<String> = f
                .roles
                .iter()
                .filter(|r| r.confidence == "low")
                .flat_map(|r| r.basis.clone())
                .collect();
            let mut ev = vec![f.evidence.clone()];
            ev.extend(
                basis
                    .into_iter()
                    .filter(|b| b.starts_with("imp:") || b.starts_with("ins:")),
            );
            ev.dedup();
            out.push(serde_json::json!({
                "target": f.stable_id,
                "kind": "responsibility",
                "value": low.join(", "),
                "evidence": ev,
                "confidence": 0.5,
                "uncertainty": "Responsibilities inferred from imported routines only; control flow was not interpreted.",
                "explanation": "Mock provider summarises low-confidence deterministic roles.",
            }));
        }
    }
    if let Some(c) = &canon.classification {
        out.push(serde_json::json!({
            "target": "binary",
            "kind": "driver_category",
            "value": c.path,
            "evidence": ["hdr:subsystem"],
            "confidence": 0.6,
            "uncertainty": "Category inferred from imports and dispatch structure; vendor metadata not parsed.",
            "explanation": "Mock provider restates the deterministic classification path.",
        }));
    }
    out
}
