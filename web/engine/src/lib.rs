//! WebAssembly entry points for the browser version of DriverGate.
//!
//! The page asks for a buffer (dg_buffer), copies file bytes into it from
//! JavaScript, calls dg_check or dg_compare, then reads the JSON result at
//! dg_output_ptr (length = return value). Everything runs inside the visitor's
//! browser: no file is uploaded anywhere. No unsafe code is needed because
//! Rust only hands out pointers; JavaScript does the copying.

// Only the exported symbol names (no_mangle) need an allowance; there are no unsafe blocks.
#![deny(unsafe_code)]

use drivergate::config::{AnalysisConfig, ScoringConfig};
use drivergate::plain::{self, Lang, PlainResult};
use std::cell::RefCell;

/// Slots: 0 = file to check, 1 = its name, 2 = original file, 3 = original name.
const SLOTS: usize = 4;

thread_local! {
    static INPUT: RefCell<Vec<Vec<u8>>> = RefCell::new(vec![Vec::new(); SLOTS]);
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Prepares a slot for len bytes and returns where JavaScript should write them.
/// Returns null for an invalid slot or a length above the analysis size limit.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dg_buffer(slot: u32, len: u32) -> *mut u8 {
    let limit = AnalysisConfig::default().max_file_size;
    if slot as usize >= SLOTS || len as u64 > limit {
        return std::ptr::null_mut();
    }
    INPUT.with(|i| {
        let mut i = i.borrow_mut();
        i[slot as usize] = vec![0u8; len as usize];
        i[slot as usize].as_mut_ptr()
    })
}

fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

fn store(r: &PlainResult) -> u32 {
    let json = serde_json::to_vec(r).unwrap_or_default();
    OUTPUT.with(|o| {
        *o.borrow_mut() = json;
        o.borrow().len() as u32
    })
}

fn lang(code: u32) -> Lang {
    if code == 1 { Lang::Uk } else { Lang::En }
}

/// Checks the file in slots 0/1 (language: 0 = English, 1 = Ukrainian).
/// Returns the length of the JSON result.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dg_check(language: u32) -> u32 {
    let r = INPUT.with(|i| {
        let i = i.borrow();
        plain::check_bytes(
            &i[0],
            &text(&i[1]),
            &AnalysisConfig::default(),
            lang(language),
        )
    });
    store(&r)
}

/// Compares the file in slots 0/1 against the original in slots 2/3.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dg_compare(language: u32) -> u32 {
    let r = INPUT.with(|i| {
        let i = i.borrow();
        plain::compare_bytes(
            &i[2],
            &text(&i[3]),
            &i[0],
            &text(&i[1]),
            &AnalysisConfig::default(),
            &ScoringConfig::default(),
            lang(language),
        )
    });
    store(&r)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn dg_output_ptr() -> *const u8 {
    OUTPUT.with(|o| o.borrow().as_ptr())
}
