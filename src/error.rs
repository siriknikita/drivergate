//! Error types. Every failure path returns a typed error; nothing is silently ignored.

use std::fmt;
use std::path::Path;

#[derive(Debug)]
pub enum DgError {
    /// Command-line or API misuse.
    InvalidArgument(String),
    /// Filesystem error while reading or writing a named path.
    Io { path: String, message: String },
    /// Zero-length input.
    EmptyInput,
    /// Input exceeds the configured size limit.
    InputTooLarge { size: u64, limit: u64 },
    /// Input is not a PE image (bad signatures).
    NotPe(String),
    /// Input claims to be PE but violates structural constraints.
    MalformedPe(String),
    /// Input is valid but uses a feature this POC does not support.
    Unsupported(String),
    /// JSON (de)serialization or schema validation failure.
    Json(String),
    /// Reference store problem (missing reference, integrity failure, unsafe name).
    Store(String),
    /// Threat-intelligence file problem.
    Intel(String),
}

pub type Result<T> = std::result::Result<T, DgError>;

impl DgError {
    /// Process exit code used by the CLI. See README "Exit codes".
    pub fn exit_code(&self) -> i32 {
        match self {
            DgError::InvalidArgument(_) => 2,
            DgError::Io { .. } => 3,
            DgError::EmptyInput
            | DgError::InputTooLarge { .. }
            | DgError::NotPe(_)
            | DgError::MalformedPe(_) => 4,
            DgError::Unsupported(_) => 5,
            DgError::Json(_) => 6,
            DgError::Store(_) => 7,
            DgError::Intel(_) => 8,
        }
    }

    /// Stable machine-readable error kind.
    pub fn kind(&self) -> &'static str {
        match self {
            DgError::InvalidArgument(_) => "invalid_argument",
            DgError::Io { .. } => "io",
            DgError::EmptyInput => "empty_input",
            DgError::InputTooLarge { .. } => "input_too_large",
            DgError::NotPe(_) => "not_pe",
            DgError::MalformedPe(_) => "malformed_pe",
            DgError::Unsupported(_) => "unsupported",
            DgError::Json(_) => "json",
            DgError::Store(_) => "store",
            DgError::Intel(_) => "intel",
        }
    }

    pub fn io(path: &Path, err: std::io::Error) -> Self {
        DgError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for DgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DgError::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            DgError::Io { path, message } => write!(f, "I/O error on {path}: {message}"),
            DgError::EmptyInput => write!(f, "input is empty"),
            DgError::InputTooLarge { size, limit } => {
                write!(
                    f,
                    "input is {size} bytes, above the configured limit of {limit} bytes"
                )
            }
            DgError::NotPe(m) => write!(f, "not a PE image: {m}"),
            DgError::MalformedPe(m) => write!(f, "malformed PE image: {m}"),
            DgError::Unsupported(m) => write!(f, "unsupported: {m}"),
            DgError::Json(m) => write!(f, "JSON error: {m}"),
            DgError::Store(m) => write!(f, "reference store error: {m}"),
            DgError::Intel(m) => write!(f, "threat-intelligence error: {m}"),
        }
    }
}

impl std::error::Error for DgError {}

impl From<serde_json::Error> for DgError {
    fn from(e: serde_json::Error) -> Self {
        DgError::Json(e.to_string())
    }
}
