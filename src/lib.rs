//! DriverGate: static structural and semantic comparison of Windows kernel
//! drivers against trusted references. Proof of concept; see README.md.
//!
//! Safety: analysed binaries are treated as untrusted data. They are parsed and
//! decoded only; nothing is loaded, executed or emulated.

#![forbid(unsafe_code)]

pub mod analysis;
pub mod annotate;
pub mod benchmark;
pub mod canonical;
pub mod capabilities;
pub mod classify;
pub mod compare;
pub mod config;
pub mod disasm;
pub mod error;
pub mod evidence;
pub mod intel;
pub mod pe;
pub mod plain;
pub mod plain_uk;
pub mod report;
pub mod score;
pub mod store;
pub mod synthetic;
pub mod util;
