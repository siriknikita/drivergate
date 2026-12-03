//! Experimental, uncalibrated anomaly scoring. Components are kept separate
//! and every formula is reported with its inputs. Scores are NOT
//! probabilities of maliciousness.

use crate::config::ScoringConfig;
use crate::util::{clamp01, round4};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScoreComponent {
    pub name: String,
    pub value: f64,
    pub formula: String,
    pub inputs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Scores {
    pub structural: f64,
    pub capability: f64,
    pub interface: f64,
    pub provenance: f64,
    pub security: f64,
    pub uncertainty: f64,
    /// Weighted sum of the first five components (uncertainty is reported, not added).
    pub composite: f64,
    pub components: Vec<ScoreComponent>,
    pub notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Verdict {
    /// known_malicious | known_vulnerable | insufficient_evidence | unknown |
    /// potential_security_concern | structurally_anomalous | structurally_consistent
    pub category: String,
    /// The structural assessment ignoring threat-intelligence matches.
    pub structural_assessment: String,
    pub qualifiers: Vec<String>,
    pub rationale: Vec<String>,
    pub disposition: String,
}

/// Inputs gathered by the comparison stage.
#[derive(Debug, Clone, Default)]
pub struct ScoreInputs {
    pub ref_functions: usize,
    pub sample_functions: usize,
    pub removed: usize,
    pub added: usize,
    pub changed_matches: usize,
    pub uncertain_matches: usize,
    pub matched: usize,
    pub internal_edge_changes: usize,
    /// (sensitivity weight) of each added / removed capability
    pub added_cap_weights: Vec<f64>,
    pub removed_cap_weights: Vec<f64>,
    /// (sensitivity weight, unexpected for template) of each added capability
    pub added_security: Vec<(f64, bool)>,
    pub import_jaccard: f64,
    pub dispatch_jaccard: f64,
    pub export_jaccard: f64,
    pub ioctl_jaccard: f64,
    pub ref_signed: bool,
    pub sample_signed: bool,
    pub ref_checksum_valid: bool,
    pub sample_checksum_valid: bool,
    pub ref_wx: bool,
    pub sample_wx: bool,
    pub side_uncertainty: [f64; 2],
}

pub fn side_uncertainty(
    supported: bool,
    functions: u32,
    decoded_permille: u32,
    unresolved_indirect: u32,
    truncated: u32,
) -> f64 {
    if !supported || functions == 0 {
        return 1.0;
    }
    let f = functions as f64;
    clamp01(
        0.4 * (1.0 - decoded_permille as f64 / 1000.0)
            + 0.3 * (unresolved_indirect as f64 / f).min(1.0)
            + 0.3 * (truncated as f64 / f),
    )
}

pub fn compute(i: &ScoreInputs, cfg: &ScoringConfig) -> Scores {
    let n = i.ref_functions.max(i.sample_functions).max(1) as f64;
    let s_raw = (i.removed as f64
        + i.added as f64
        + 0.5 * i.changed_matches as f64
        + 0.25 * i.uncertain_matches as f64
        + 0.1 * i.internal_edge_changes as f64)
        / n;
    let structural = round4(clamp01(s_raw));

    let cap_sum: f64 =
        i.added_cap_weights.iter().sum::<f64>() + 0.5 * i.removed_cap_weights.iter().sum::<f64>();
    let capability = round4(clamp01(cap_sum / cfg.capability_normalizer));

    let interface = round4(clamp01(
        0.4 * (1.0 - i.import_jaccard)
            + 0.2 * (1.0 - i.dispatch_jaccard)
            + 0.1 * (1.0 - i.export_jaccard)
            + 0.3 * (1.0 - i.ioctl_jaccard),
    ));

    let mut p = 0.0;
    if i.ref_signed && !i.sample_signed {
        p += 0.5;
    }
    if i.ref_checksum_valid && !i.sample_checksum_valid {
        p += 0.25;
    }
    if i.sample_wx && !i.ref_wx {
        p += 0.25;
    }
    let provenance = round4(clamp01(p));

    let sec_sum: f64 = i
        .added_security
        .iter()
        .map(|(w, unexpected)| if *unexpected { *w } else { 0.5 * w })
        .sum();
    let security = round4(clamp01(sec_sum / cfg.security_normalizer));

    let match_unc = if i.matched == 0 {
        0.0
    } else {
        i.uncertain_matches as f64 / i.matched as f64
    };
    let uncertainty = round4(clamp01(
        i.side_uncertainty[0].max(i.side_uncertainty[1]) + 0.3 * match_unc,
    ));

    let w = &cfg.weights;
    let composite = round4(
        w.structural * structural
            + w.capability * capability
            + w.interface * interface
            + w.provenance * provenance
            + w.security * security,
    );
    let components = vec![
        ScoreComponent {
            name: "structural".into(),
            value: structural,
            formula: "min(1, (removed + added + 0.5*changed + 0.25*uncertain + 0.1*edge_changes) / max(n_ref, n_sample))".into(),
            inputs: format!(
                "removed={} added={} changed={} uncertain={} edge_changes={} n_ref={} n_sample={}",
                i.removed, i.added, i.changed_matches, i.uncertain_matches, i.internal_edge_changes, i.ref_functions, i.sample_functions
            ),
        },
        ScoreComponent {
            name: "capability".into(),
            value: capability,
            formula: format!("min(1, (sum w(added) + 0.5*sum w(removed)) / {})", cfg.capability_normalizer),
            inputs: format!("added={:?} removed={:?}", i.added_cap_weights, i.removed_cap_weights),
        },
        ScoreComponent {
            name: "interface".into(),
            value: interface,
            formula: "0.4*(1-J(imports)) + 0.2*(1-J(dispatch majors)) + 0.1*(1-J(exports)) + 0.3*(1-J(IOCTL codes)); J(empty, empty) = 1".into(),
            inputs: format!("J_imports={:.4} J_dispatch={:.4} J_exports={:.4} J_ioctl={:.4}", i.import_jaccard, i.dispatch_jaccard, i.export_jaccard, i.ioctl_jaccard),
        },
        ScoreComponent {
            name: "provenance".into(),
            value: provenance,
            formula: "0.5 [ref signed blob, sample none] + 0.25 [sample checksum invalid, ref valid] + 0.25 [sample W+X section, ref none]".into(),
            inputs: format!(
                "ref_signed={} sample_signed={} ref_checksum_ok={} sample_checksum_ok={} ref_wx={} sample_wx={}",
                i.ref_signed, i.sample_signed, i.ref_checksum_valid, i.sample_checksum_valid, i.ref_wx, i.sample_wx
            ),
        },
        ScoreComponent {
            name: "security".into(),
            value: security,
            formula: format!("min(1, sum over added sensitive capabilities of w * (1 if unexpected for template else 0.5) / {})", cfg.security_normalizer),
            inputs: format!("added_sensitive={:?}", i.added_security),
        },
        ScoreComponent {
            name: "uncertainty".into(),
            value: uncertainty,
            formula: "min(1, max(side_ref, side_sample) + 0.3*uncertain_matches/matched); side = 1 if unsupported, else 0.4*(1-decoded) + 0.3*min(1, unresolved_indirect/functions) + 0.3*truncated/functions".into(),
            inputs: format!("side_ref={:.4} side_sample={:.4} uncertain={} matched={}", i.side_uncertainty[0], i.side_uncertainty[1], i.uncertain_matches, i.matched),
        },
    ];
    Scores {
        structural,
        capability,
        interface,
        provenance,
        security,
        uncertainty,
        composite,
        components,
        notice: "Experimental, uncalibrated scores in [0, 1]. They rank review priority; they are not probabilities of maliciousness.".into(),
    }
}

pub struct VerdictInputs<'a> {
    pub intel_classes: Vec<&'a str>,
    pub classification_compatible: bool,
    pub classification_mismatches: &'a [String],
    pub no_capability_or_interface_change: bool,
    pub identical_fingerprints: bool,
}

pub fn decide(s: &Scores, v: &VerdictInputs<'_>, cfg: &ScoringConfig) -> Verdict {
    let t = &cfg.thresholds;
    let mut rationale = Vec::new();
    let mut qualifiers = Vec::new();
    let structural = if s.uncertainty >= t.insufficient_uncertainty {
        rationale.push(format!(
            "uncertainty {:.3} >= {:.2}: static evidence is insufficient for comparison",
            s.uncertainty, t.insufficient_uncertainty
        ));
        "insufficient_evidence"
    } else if !v.classification_compatible {
        rationale.push(format!(
            "reference not applicable: classification differs ({})",
            v.classification_mismatches.join("; ")
        ));
        "unknown"
    } else if s.security >= t.security_concern {
        rationale.push(format!(
            "security component {:.3} >= {:.2}: security-sensitive capabilities were added",
            s.security, t.security_concern
        ));
        "potential_security_concern"
    } else if s.composite >= t.anomalous_composite
        || s.structural >= t.anomalous_structural
        || s.interface >= t.anomalous_interface
    {
        rationale.push(format!(
            "composite {:.3} (threshold {:.2}) / structural {:.3} (threshold {:.2}) / interface {:.3} (threshold {:.2}) indicate deviation from the reference",
            s.composite, t.anomalous_composite, s.structural, t.anomalous_structural, s.interface, t.anomalous_interface
        ));
        "structurally_anomalous"
    } else {
        rationale.push(format!(
            "all components below thresholds (composite {:.3})",
            s.composite
        ));
        "structurally_consistent"
    };
    if structural == "structurally_anomalous" && v.no_capability_or_interface_change {
        qualifiers.push(
            "no_capability_or_interface_change: differences are consistent with build variation"
                .into(),
        );
    }
    if v.identical_fingerprints {
        qualifiers.push("identical_canonical_functions".into());
    }
    let category = if v.intel_classes.contains(&"known_malicious") {
        rationale.insert(
            0,
            "SHA-256 matches a known-malicious record (database lookup, not independent detection)"
                .into(),
        );
        "known_malicious"
    } else if v.intel_classes.contains(&"known_vulnerable") {
        rationale.insert(0, "SHA-256 matches a known-vulnerable record (database lookup, not independent detection)".into());
        "known_vulnerable"
    } else {
        structural
    };
    let disposition = match category {
        "known_malicious" => {
            "Block and escalate to incident response; verify the matching record's provenance."
        }
        "known_vulnerable" => {
            "Block unless an approved exception exists; the driver is catalogued as vulnerable."
        }
        "insufficient_evidence" => {
            "Manual reverse-engineering review required; automated comparison is not reliable here."
        }
        "unknown" => {
            "No applicable trusted reference: obtain a reference for this driver class before relying on comparison."
        }
        "potential_security_concern" => {
            "Prioritised manual review of the listed security-relevant differences."
        }
        "structurally_anomalous" => {
            "Review the listed structural differences; lower priority when capabilities and interfaces are unchanged."
        }
        _ => {
            "No significant deviation from the reference was detected. This does not establish that the driver is free of vulnerabilities."
        }
    };
    Verdict {
        category: category.into(),
        structural_assessment: structural.into(),
        qualifiers,
        rationale,
        disposition: disposition.into(),
    }
}
