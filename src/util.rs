//! Small shared helpers: hashing, text sanitisation, set similarity, safe file IO.

use crate::error::{DgError, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest.iter() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// First n hex chars of the SHA-256 of a string.
pub fn short_hash(s: &str, n: usize) -> String {
    let mut h = sha256_hex(s.as_bytes());
    h.truncate(n);
    h
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Makes untrusted text safe to store and display: control, zero-width and
/// bidirectional-override characters are escaped and length is bounded.
/// Returns the sanitised text and whether anything was changed.
pub fn sanitize(s: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::with_capacity(s.len().min(max_chars * 2));
    let mut modified = false;
    for (n, c) in s.chars().enumerate() {
        if n >= max_chars {
            out.push_str("...");
            modified = true;
            break;
        }
        let invisible = matches!(c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
        if c.is_control() || invisible {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
            modified = true;
        } else {
            out.push(c);
        }
    }
    (out, modified)
}

pub fn sanitize_str(s: &str, max_chars: usize) -> String {
    sanitize(s, max_chars).0
}

/// Jaccard similarity of two sets; None when both are empty (no information).
pub fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> Option<f64> {
    if a.is_empty() && b.is_empty() {
        return None;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    Some(inter / union)
}

/// Jaccard similarity of two multisets given as (possibly repeated) items.
pub fn multiset_jaccard(a: &[String], b: &[String]) -> Option<f64> {
    if a.is_empty() && b.is_empty() {
        return None;
    }
    fn count(v: &[String]) -> BTreeMap<&str, usize> {
        let mut m: BTreeMap<&str, usize> = BTreeMap::new();
        for x in v {
            *m.entry(x.as_str()).or_default() += 1;
        }
        m
    }
    let (ca, cb) = (count(a), count(b));
    let keys: BTreeSet<&str> = ca.keys().chain(cb.keys()).copied().collect();
    let (mut inter, mut union) = (0usize, 0usize);
    for k in keys {
        let x = ca.get(k).copied().unwrap_or(0);
        let y = cb.get(k).copied().unwrap_or(0);
        inter += x.min(y);
        union += x.max(y);
    }
    Some(inter as f64 / union as f64)
}

/// Rounds to 4 decimals so serialized scores are stable and readable.
pub fn round4(x: f64) -> f64 {
    if !x.is_finite() {
        return 0.0;
    }
    // "+ 0.0" normalises negative zero (f64 sums of empty iterators are -0.0).
    (x * 10_000.0).round() / 10_000.0 + 0.0
}

pub fn clamp01(x: f64) -> f64 {
    if x.is_nan() { 0.0 } else { x.clamp(0.0, 1.0) }
}

/// Shannon entropy in bits per byte, scaled by 1000 and rounded (integer for
/// deterministic serialization).
pub fn entropy_milli(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0;
    for &c in counts.iter().filter(|&&c| c > 0) {
        let p = c as f64 / n;
        h -= p * p.log2();
    }
    (h * 1000.0).round() as u32
}

/// Reads a regular file, refusing anything larger than limit bytes.
pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::metadata(path).map_err(|e| DgError::io(path, e))?;
    if !meta.is_file() {
        return Err(DgError::InvalidArgument(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > limit {
        return Err(DgError::InputTooLarge {
            size: meta.len(),
            limit,
        });
    }
    let f = fs::File::open(path).map_err(|e| DgError::io(path, e))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| DgError::io(path, e))?;
    if buf.len() as u64 > limit {
        return Err(DgError::InputTooLarge {
            size: buf.len() as u64,
            limit,
        });
    }
    Ok(buf)
}

pub fn read_text_bounded(path: &Path, limit: u64) -> Result<String> {
    let bytes = read_bounded(path, limit)?;
    String::from_utf8(bytes)
        .map_err(|_| DgError::Json(format!("{} is not valid UTF-8", path.display())))
}

/// Marker placed at the top of every Markdown file DriverGate writes.
pub const MARKDOWN_MARKER: &str = "<!-- generated-by: drivergate -->";

/// Writes an output file. Existing files are only replaced when they were
/// produced by DriverGate (JSON with a "drivergate." schema, or Markdown with
/// the DriverGate marker); anything else is left untouched and reported.
/// Symlinks and directories are never written through.
pub fn write_output(path: &Path, contents: &[u8]) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DgError::InvalidArgument(format!(
                    "refusing to write {}: it is a symlink or not a regular file",
                    path.display()
                )));
            }
            let mut head = Vec::new();
            fs::File::open(path)
                .and_then(|f| f.take(4096).read_to_end(&mut head))
                .map_err(|e| DgError::io(path, e))?;
            let head = String::from_utf8_lossy(&head);
            let ours = head.starts_with(MARKDOWN_MARKER)
                || head.contains("\"schema\": \"drivergate.")
                || json_schema_is_ours(path, meta.len());
            if !ours {
                return Err(DgError::InvalidArgument(format!(
                    "refusing to overwrite {}: it was not produced by DriverGate",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DgError::io(path, e)),
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| DgError::InvalidArgument(format!("{} has no file name", path.display())))?;
    let tmp = path.with_file_name(format!(".{}.dg-tmp", file_name.to_string_lossy()));
    fs::write(&tmp, contents).map_err(|e| DgError::io(&tmp, e))?;
    fs::rename(&tmp, path).map_err(|e| DgError::io(path, e))
}

/// True when the file is a JSON object whose top-level "schema" names a DriverGate schema.
fn json_schema_is_ours(path: &Path, len: u64) -> bool {
    if len > 256 * 1024 * 1024 {
        return false;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| {
            v.get("schema")
                .and_then(|s| s.as_str())
                .map(|s| s.starts_with("drivergate."))
        })
        .unwrap_or(false)
}

pub fn to_json_pretty<T: serde::Serialize>(v: &T) -> Result<String> {
    let mut s = serde_json::to_string_pretty(v)?;
    s.push('\n');
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_controls_and_bidi() {
        let (s, m) = sanitize("ab\u{1b}[31m\u{202E}cd", 100);
        assert!(m);
        assert!(!s.contains('\u{1b}'));
        assert!(!s.contains('\u{202E}'));
        let (s, m) = sanitize("abcdef", 3);
        assert!(m);
        assert_eq!(s, "abc...");
    }

    #[test]
    fn jaccard_handles_empty_sets() {
        let e: BTreeSet<String> = BTreeSet::new();
        assert_eq!(jaccard(&e, &e), None);
        let a: BTreeSet<String> = ["x".to_string()].into();
        assert_eq!(jaccard(&a, &e), Some(0.0));
        assert_eq!(
            multiset_jaccard(&["a".into(), "a".into()], &["a".into()]),
            Some(0.5)
        );
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy_milli(&[0u8; 100]), 0);
        let all: Vec<u8> = (0..=255u8).collect();
        assert_eq!(entropy_milli(&all), 8000);
    }
}
