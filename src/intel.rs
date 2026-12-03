//! Metadata-only known-threat intelligence (hash records). Matching is kept
//! strictly separate from structural anomaly detection: a hash match says the
//! file is already catalogued, it is not an independent detection.

use crate::error::{DgError, Result};
use crate::util::{is_sha256_hex, read_text_bounded, sanitize_str};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const INTEL_SCHEMA: &str = "drivergate.intel/1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThreatRecord {
    pub sha256: String,
    /// known_malicious | known_vulnerable
    pub classification: String,
    pub label: String,
    pub source: String,
    pub reference: Option<String>,
    /// True for records fabricated for testing (never real intelligence).
    pub synthetic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThreatIntelDb {
    pub schema: String,
    pub name: String,
    pub description: String,
    pub records: Vec<ThreatRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThreatIntelResult {
    pub checked: bool,
    pub database: Option<String>,
    pub records_in_database: usize,
    pub matches: Vec<ThreatRecord>,
    pub note: String,
}

impl ThreatIntelResult {
    pub fn not_checked() -> Self {
        ThreatIntelResult {
            checked: false,
            database: None,
            records_in_database: 0,
            matches: vec![],
            note: "No threat-intelligence database supplied; known-threat status was not checked."
                .into(),
        }
    }
}

impl ThreatIntelDb {
    pub fn validate(mut self) -> Result<Self> {
        if self.schema != INTEL_SCHEMA {
            return Err(DgError::Intel(format!(
                "unexpected schema '{}'",
                sanitize_str(&self.schema, 64)
            )));
        }
        for (i, r) in self.records.iter_mut().enumerate() {
            r.sha256 = r.sha256.to_ascii_lowercase();
            if !is_sha256_hex(&r.sha256) {
                return Err(DgError::Intel(format!(
                    "record {i}: sha256 is not 64 hex characters"
                )));
            }
            if !matches!(
                r.classification.as_str(),
                "known_malicious" | "known_vulnerable"
            ) {
                return Err(DgError::Intel(format!(
                    "record {i}: classification must be known_malicious or known_vulnerable"
                )));
            }
            r.label = sanitize_str(&r.label, 200);
            r.source = sanitize_str(&r.source, 200);
            r.reference = r.reference.as_deref().map(|s| sanitize_str(s, 300));
        }
        self.name = sanitize_str(&self.name, 100);
        self.description = sanitize_str(&self.description, 500);
        Ok(self)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = read_text_bounded(path, 128 * 1024 * 1024)?;
        let db: ThreatIntelDb =
            serde_json::from_str(&text).map_err(|e| DgError::Intel(e.to_string()))?;
        db.validate()
    }

    pub fn lookup(&self, sha256: &str) -> ThreatIntelResult {
        let matches: Vec<ThreatRecord> = self
            .records
            .iter()
            .filter(|r| r.sha256 == sha256)
            .cloned()
            .collect();
        let note = if matches.is_empty() {
            "No matching hash record. Absence from the database is not evidence of safety.".into()
        } else if matches.iter().all(|m| m.synthetic) {
            "Hash matched a SYNTHETIC test record. This demonstrates the matching path only.".into()
        } else {
            "Hash matched a catalogued record. This is a database lookup, not an independent detection.".into()
        };
        ThreatIntelResult {
            checked: true,
            database: Some(self.name.clone()),
            records_in_database: self.records.len(),
            matches,
            note,
        }
    }
}

/// Converts a LOLDrivers-style JSON export (array of driver entries with
/// "Category" and "KnownVulnerableSamples[].SHA256") into DriverGate records.
/// Only hashes and labels are kept; no samples are downloaded.
pub fn import_loldrivers(text: &str, source_name: &str) -> Result<ThreatIntelDb> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| DgError::Intel(e.to_string()))?;
    let entries = v
        .as_array()
        .ok_or_else(|| DgError::Intel("expected a JSON array of driver entries".into()))?;
    let mut records = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let category = e
            .get("Category")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let classification = if category.contains("malicious") {
            "known_malicious"
        } else if category.contains("vulnerable") {
            "known_vulnerable"
        } else {
            continue;
        };
        let id = e
            .get("Id")
            .and_then(|x| x.as_str())
            .map(|s| sanitize_str(s, 80));
        let tag = e
            .get("Tags")
            .and_then(|t| t.as_array())
            .and_then(|t| t.first())
            .and_then(|t| t.as_str())
            .map(|s| sanitize_str(s, 120))
            .unwrap_or_else(|| format!("entry {i}"));
        let samples = e
            .get("KnownVulnerableSamples")
            .and_then(|s| s.as_array())
            .cloned()
            .unwrap_or_default();
        for s in samples {
            if let Some(h) = s.get("SHA256").and_then(|h| h.as_str()) {
                let h = h.trim().to_ascii_lowercase();
                if is_sha256_hex(&h) {
                    records.push(ThreatRecord {
                        sha256: h,
                        classification: classification.into(),
                        label: tag.clone(),
                        source: sanitize_str(source_name, 120),
                        reference: id.as_ref().map(|id| format!("loldrivers:{id}")),
                        synthetic: false,
                    });
                }
            }
        }
    }
    records.sort_by(|a, b| (&a.sha256, &a.classification).cmp(&(&b.sha256, &b.classification)));
    records.dedup_by(|a, b| a.sha256 == b.sha256 && a.classification == b.classification);
    ThreatIntelDb {
        schema: INTEL_SCHEMA.into(),
        name: format!("imported:{}", sanitize_str(source_name, 80)),
        description: "Imported from a LOLDrivers-format export (hash metadata only).".into(),
        records,
    }
    .validate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_hash() {
        let db = ThreatIntelDb {
            schema: INTEL_SCHEMA.into(),
            name: "t".into(),
            description: String::new(),
            records: vec![ThreatRecord {
                sha256: "zz".into(),
                classification: "known_malicious".into(),
                label: String::new(),
                source: String::new(),
                reference: None,
                synthetic: true,
            }],
        };
        assert!(db.validate().is_err());
    }

    #[test]
    fn imports_loldrivers_shape() {
        let text = r#"[{"Id":"x","Category":"vulnerable driver","Tags":["a.sys"],"KnownVulnerableSamples":[{"SHA256":"AA00000000000000000000000000000000000000000000000000000000000001"}]},
                      {"Category":"something else","KnownVulnerableSamples":[{"SHA256":"bb00000000000000000000000000000000000000000000000000000000000002"}]}]"#;
        let db = import_loldrivers(text, "test").unwrap();
        assert_eq!(db.records.len(), 1);
        assert_eq!(db.records[0].classification, "known_vulnerable");
        assert!(
            db.lookup("aa00000000000000000000000000000000000000000000000000000000000001")
                .matches
                .len()
                == 1
        );
    }
}
