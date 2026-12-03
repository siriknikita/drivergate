//! Content-addressed reference repository.
//!
//! Layout (all inside the chosen store directory):
//!   references/<name>.json                           reference record (metadata, trust justification)
//!   objects/<sha256>.<config-hash-16>.analysis.json  canonical analysis, content addressed
//!
//! Binaries are not copied: the record keeps the SHA-256 and the source path,
//! which avoids duplicate sample copies. Records are integrity-checked on load.

use crate::analysis::Analysis;
use crate::compare::TrustInfo;
use crate::error::{DgError, Result};
use crate::util::{read_text_bounded, sanitize_str, to_json_pretty, write_output};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const REFERENCE_SCHEMA: &str = "drivergate.reference/1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReferenceRecord {
    pub schema: String,
    pub name: String,
    pub sha256: String,
    pub canonical_digest: String,
    pub analysis_object: String,
    pub source_path: Option<String>,
    /// User-supplied statements; recorded verbatim (sanitised), not verified by the tool.
    pub provenance: String,
    pub trust_justification: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub build_configuration: Option<String>,
    pub classification_path: String,
    pub template: Option<String>,
    pub expected_capabilities: Vec<String>,
    pub signature_blob_present: bool,
    pub tool_version: String,
    pub analysis_config_hash: String,
    pub trust_caveat: String,
}

#[derive(Debug, Clone, Default)]
pub struct ReferenceMeta {
    pub name: String,
    pub provenance: String,
    pub trust_justification: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub build_configuration: Option<String>,
}

impl ReferenceRecord {
    pub fn trust_info(&self) -> TrustInfo {
        TrustInfo {
            name: self.name.clone(),
            provenance: self.provenance.clone(),
            trust_justification: self.trust_justification.clone(),
            manufacturer: self.manufacturer.clone(),
            product: self.product.clone(),
            version: self.version.clone(),
        }
    }
}

pub struct Store {
    root: PathBuf,
}

pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.contains("..");
    if ok {
        Ok(())
    } else {
        Err(DgError::InvalidArgument(format!(
            "reference name '{}' must be 1-64 chars of [A-Za-z0-9._-], start alphanumeric, no '..'",
            sanitize_str(name, 80)
        )))
    }
}

impl Store {
    pub fn open(root: &Path) -> Result<Store> {
        for sub in ["references", "objects"] {
            let d = root.join(sub);
            if let Ok(meta) = fs::symlink_metadata(&d)
                && meta.file_type().is_symlink()
            {
                return Err(DgError::Store(format!(
                    "{} is a symlink; refusing to use it",
                    d.display()
                )));
            }
            fs::create_dir_all(&d).map_err(|e| DgError::io(&d, e))?;
        }
        Ok(Store {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn record_path(&self, name: &str) -> PathBuf {
        self.root.join("references").join(format!("{name}.json"))
    }

    pub fn exists(&self, name: &str) -> bool {
        validate_name(name).is_ok() && self.record_path(name).is_file()
    }

    pub fn add(
        &self,
        analysis: &Analysis,
        meta: ReferenceMeta,
        force: bool,
    ) -> Result<ReferenceRecord> {
        validate_name(&meta.name)?;
        let rec_path = self.record_path(&meta.name);
        if rec_path.exists() && !force {
            return Err(DgError::Store(format!(
                "reference '{}' already exists (use --force to replace it)",
                meta.name
            )));
        }
        let object = format!(
            "{}.{}.analysis.json",
            analysis.evidence.sha256,
            &analysis.provenance.config_hash[..16]
        );
        write_output(
            &self.root.join("objects").join(&object),
            to_json_pretty(analysis)?.as_bytes(),
        )?;
        let clean = |s: Option<String>| s.map(|x| sanitize_str(&x, 200));
        let record = ReferenceRecord {
            schema: REFERENCE_SCHEMA.into(),
            name: meta.name.clone(),
            sha256: analysis.evidence.sha256.clone(),
            canonical_digest: analysis.canonical.digest.clone(),
            analysis_object: object,
            source_path: analysis.volatile.source_path.clone(),
            provenance: sanitize_str(&meta.provenance, 500),
            trust_justification: sanitize_str(&meta.trust_justification, 1000),
            manufacturer: clean(meta.manufacturer),
            product: clean(meta.product),
            version: clean(meta.version),
            build_configuration: clean(meta.build_configuration),
            classification_path: analysis.canonical.classification.as_ref().map(|c| c.path.clone()).unwrap_or_default(),
            template: analysis.canonical.classification.as_ref().and_then(|c| c.template.clone()),
            expected_capabilities: analysis.canonical.capabilities.iter().map(|c| c.id.clone()).collect(),
            signature_blob_present: analysis.evidence.signature.security_directory_present,
            tool_version: analysis.provenance.tool_version.clone(),
            analysis_config_hash: analysis.provenance.config_hash.clone(),
            trust_caveat: "Trust is asserted by the operator. Signing, vendor origin or a reference role do not imply the driver is free of vulnerabilities.".into(),
        };
        write_output(&rec_path, to_json_pretty(&record)?.as_bytes())?;
        Ok(record)
    }

    pub fn get(&self, name: &str) -> Result<(ReferenceRecord, Analysis)> {
        validate_name(name)?;
        let rec_path = self.record_path(name);
        if !rec_path.is_file() {
            return Err(DgError::Store(format!(
                "no reference named '{name}' in {}",
                self.root.display()
            )));
        }
        let record: ReferenceRecord =
            serde_json::from_str(&read_text_bounded(&rec_path, 4 * 1024 * 1024)?)?;
        if record.schema != REFERENCE_SCHEMA
            || record.analysis_object.contains('/')
            || record.analysis_object.contains("..")
        {
            return Err(DgError::Store(format!(
                "reference record {} is malformed",
                rec_path.display()
            )));
        }
        let obj = self.root.join("objects").join(&record.analysis_object);
        let analysis: Analysis =
            serde_json::from_str(&read_text_bounded(&obj, 512 * 1024 * 1024)?)?;
        if analysis.evidence.sha256 != record.sha256
            || analysis.canonical.digest != record.canonical_digest
            || analysis.canonical.compute_digest() != record.canonical_digest
        {
            return Err(DgError::Store(format!(
                "integrity check failed for reference '{name}'"
            )));
        }
        Ok((record, analysis))
    }

    pub fn list(&self) -> Result<Vec<ReferenceRecord>> {
        let dir = self.root.join("references");
        let mut out = Vec::new();
        for e in fs::read_dir(&dir).map_err(|e| DgError::io(&dir, e))? {
            let e = e.map_err(|e| DgError::io(&dir, e))?;
            let p = e.path();
            if p.extension().is_some_and(|x| x == "json")
                && let Ok(r) = serde_json::from_str::<ReferenceRecord>(&read_text_bounded(
                    &p,
                    4 * 1024 * 1024,
                )?)
            {
                out.push(r);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated() {
        assert!(validate_name("reference-driver_1.0").is_ok());
        let long = "x".repeat(65);
        for bad in ["", "../x", "a/b", ".hidden", "a..b", long.as_str(), "na me"] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }
}
