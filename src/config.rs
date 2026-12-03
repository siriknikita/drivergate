//! Analysis limits and scoring configuration. Both are explicit, serializable
//! and hashed into the provenance of every result.

use crate::error::{DgError, Result};
use crate::util::{read_text_bounded, sha256_hex};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Resource limits that bound every stage of static analysis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AnalysisConfig {
    pub max_file_size: u64,
    pub max_sections: usize,
    pub max_size_of_image: u32,
    pub max_imports: usize,
    pub max_exports: usize,
    pub max_pdata_entries: usize,
    pub max_functions: usize,
    pub max_instructions_per_function: usize,
    pub max_total_instructions: usize,
    pub max_strings: usize,
    pub min_string_len: usize,
    pub max_string_len: usize,
    pub max_unresolved_records: usize,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        AnalysisConfig {
            max_file_size: 64 * 1024 * 1024,
            max_sections: 96,
            max_size_of_image: 512 * 1024 * 1024,
            max_imports: 8192,
            max_exports: 8192,
            max_pdata_entries: 65_536,
            max_functions: 8192,
            max_instructions_per_function: 50_000,
            max_total_instructions: 2_000_000,
            max_strings: 4096,
            min_string_len: 5,
            max_string_len: 256,
            max_unresolved_records: 2048,
        }
    }
}

impl AnalysisConfig {
    pub fn hash(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&json)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Weights {
    pub structural: f64,
    pub capability: f64,
    pub interface: f64,
    pub provenance: f64,
    pub security: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Thresholds {
    /// Composite score at or above which a sample is "structurally anomalous".
    pub anomalous_composite: f64,
    /// Structural component at or above which a sample is "structurally anomalous".
    pub anomalous_structural: f64,
    /// Interface component at or above which a sample is "structurally anomalous"
    /// (e.g. new IOCTL codes or dispatch routines expand the user-reachable surface).
    pub anomalous_interface: f64,
    /// Security component at or above which a sample is a "potential security concern".
    pub security_concern: f64,
    /// Uncertainty at or above which the verdict is "insufficient evidence".
    pub insufficient_uncertainty: f64,
    /// Minimum feature similarity for a function correspondence to be accepted.
    pub min_match_similarity: f64,
    /// Similarity below which an accepted correspondence is labelled "uncertain".
    pub probable_match_similarity: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SensitivityWeights {
    pub low: f64,
    pub medium: f64,
    pub high: f64,
}

/// Experimental, uncalibrated scoring configuration. See docs/SCORING.md.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScoringConfig {
    pub weights: Weights,
    pub thresholds: Thresholds,
    pub sensitivity_weights: SensitivityWeights,
    /// Sum of capability weights that saturates the capability component.
    pub capability_normalizer: f64,
    /// Sum of security weights that saturates the security component.
    pub security_normalizer: f64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        ScoringConfig {
            weights: Weights {
                structural: 0.35,
                capability: 0.20,
                interface: 0.15,
                provenance: 0.10,
                security: 0.20,
            },
            thresholds: Thresholds {
                anomalous_composite: 0.10,
                anomalous_structural: 0.20,
                anomalous_interface: 0.05,
                security_concern: 0.25,
                insufficient_uncertainty: 0.60,
                min_match_similarity: 0.55,
                probable_match_similarity: 0.80,
            },
            sensitivity_weights: SensitivityWeights {
                low: 0.25,
                medium: 0.60,
                high: 1.00,
            },
            capability_normalizer: 2.0,
            security_normalizer: 1.0,
        }
    }
}

impl ScoringConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = read_text_bounded(path, 1024 * 1024)?;
        let cfg: ScoringConfig = serde_json::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let w = &self.weights;
        let all = [
            w.structural,
            w.capability,
            w.interface,
            w.provenance,
            w.security,
        ];
        if all.iter().any(|x| !x.is_finite() || *x < 0.0) {
            return Err(DgError::Json(
                "scoring weights must be finite and non-negative".into(),
            ));
        }
        let sum: f64 = all.iter().sum();
        if (sum - 1.0).abs() > 1e-6 {
            return Err(DgError::Json(format!(
                "scoring weights must sum to 1.0 (got {sum})"
            )));
        }
        let t = &self.thresholds;
        let ts = [
            t.anomalous_composite,
            t.anomalous_structural,
            t.anomalous_interface,
            t.security_concern,
            t.insufficient_uncertainty,
            t.min_match_similarity,
            t.probable_match_similarity,
        ];
        if ts
            .iter()
            .any(|x| !x.is_finite() || !(0.0..=1.0).contains(x))
        {
            return Err(DgError::Json("thresholds must lie in [0, 1]".into()));
        }
        if self.capability_normalizer <= 0.0 || self.security_normalizer <= 0.0 {
            return Err(DgError::Json("normalizers must be positive".into()));
        }
        Ok(())
    }

    pub fn hash(&self) -> String {
        sha256_hex(&serde_json::to_vec(self).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scoring_is_valid() {
        ScoringConfig::default().validate().unwrap();
    }

    #[test]
    fn example_scoring_file_matches_defaults() {
        let p =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/scoring-default.json");
        assert_eq!(ScoringConfig::load(&p).unwrap(), ScoringConfig::default());
    }

    #[test]
    fn bad_weights_rejected() {
        let mut c = ScoringConfig::default();
        c.weights.structural = 0.9;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_hash_is_stable() {
        assert_eq!(
            AnalysisConfig::default().hash(),
            AnalysisConfig::default().hash()
        );
    }
}
