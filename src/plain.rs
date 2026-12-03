//! Plain-language results for people who know nothing about drivers.
//!
//! This turns an analysis or comparison into a short verdict with everyday
//! wording: a tone (good / caution / unknown / stop), one headline, one
//! sentence of explanation, a few findings and one recommended next step.
//! The wording never claims that a file is safe or malicious.

use crate::analysis::{self, Analysis};
use crate::compare::{self, CompareOptions, Comparison};
use crate::config::{AnalysisConfig, ScoringConfig};
use crate::error::DgError;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const PLAIN_SCHEMA: &str = "drivergate.plain/1";

/// Shown under every result.
const LIMITS_NOTE: &str = "We looked at the file without opening or installing it. A check like this can't promise that a file is safe.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    Good,
    Caution,
    Unknown,
    Stop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Point {
    pub text: String,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlainResult {
    pub schema: String,
    pub tone: Tone,
    pub headline: String,
    pub summary: String,
    /// Short facts, most important first (at most five).
    pub points: Vec<Point>,
    pub next_step: String,
    pub limits: String,
    pub file_name: String,
    pub original_file_name: Option<String>,
    /// Kept for experts who receive a saved report; the app does not show it.
    pub technical_verdict: String,
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| crate::util::sanitize_str(&n.to_string_lossy(), 120))
        .unwrap_or_default()
}

/// Everyday description of a capability, and whether it is a warning sign or
/// just something worth knowing. Low-impact capabilities return None.
fn ability(cap: &str) -> Option<(&'static str, Tone)> {
    let bare = cap.strip_prefix("cap:").unwrap_or(cap);
    Some(match bare {
        "physical_memory_access" => (
            "It can read and change any part of the computer's memory.",
            Tone::Caution,
        ),
        "mdl_memory_mapping" => (
            "It can hand protected memory to ordinary programs.",
            Tone::Caution,
        ),
        "cross_process_memory" => (
            "It can look inside other programs while they run.",
            Tone::Caution,
        ),
        "process_thread_control" => (
            "It can stop other programs or take control of them.",
            Tone::Caution,
        ),
        "apc_injection" => ("It can make other programs run its code.", Tone::Caution),
        "token_privilege" => (
            "It can change what programs are allowed to do.",
            Tone::Caution,
        ),
        "driver_loading" => (
            "It can load other drivers onto the computer.",
            Tone::Caution,
        ),
        "msr_access"
        | "control_register_access"
        | "debug_register_access"
        | "descriptor_table_access"
        | "privileged_transition"
        | "virtualization_instructions"
        | "xcr_write"
        | "syscall_instruction" => (
            "It can change the processor's built-in protection settings.",
            Tone::Caution,
        ),
        "hardware_port_io" | "port_io" | "bus_configuration_access" => (
            "It talks directly to the computer's hardware.",
            Tone::Caution,
        ),
        "dynamic_routine_resolution" => (
            "It looks up some parts of Windows only while running, so we can't see everything it uses.",
            Tone::Good,
        ),
        "process_monitor_callbacks" => (
            "It gets a message every time a program starts or stops.",
            Tone::Good,
        ),
        "file_system_access" => ("It can read and write files on its own.", Tone::Good),
        "registry_write" => ("It can change Windows settings.", Tone::Good),
        "system_information_query" => ("It collects information about the computer.", Tone::Good),
        "network_stack" => ("It can send or receive network traffic.", Tone::Good),
        "filesystem_minifilter" => ("It can see files as they are opened.", Tone::Good),
        "system_crash" => (
            "It can deliberately stop the computer (a \"blue screen\").",
            Tone::Good,
        ),
        _ => return None,
    })
}

fn what_it_is(a: &Analysis) -> Option<&'static str> {
    let c = a.canonical.classification.as_ref()?;
    if c.execution_mode.value != "kernel" {
        return None;
    }
    let by_kind = match c.functional_category.value.as_str() {
        "audio" => {
            Some("It's a sound driver. It lets Windows use speakers, headphones and microphones.")
        }
        "networking" => {
            Some("It's a network driver. It lets Windows send and receive data over a network.")
        }
        "storage" => Some("It's a storage driver. It lets Windows use disks and other storage."),
        "usb" => Some("It's a driver for USB devices."),
        "graphics" => {
            Some("It's a graphics driver. It lets Windows use the screen and graphics card.")
        }
        "hid_peripheral" => Some("It's a driver for keyboards, mice or other input devices."),
        "filesystem_filter" => {
            Some("It's a driver that watches files as they are opened and saved.")
        }
        _ => None,
    };
    by_kind.or(Some(match c.architectural_role.value.as_str() {
        "control_device" => {
            "It's a small helper driver that programs on the computer can send requests to."
        }
        "filter" | "minifilter" => {
            "It's a driver that sits between a device and Windows and passes messages along."
        }
        "bus" => "It's a driver that finds and manages other devices.",
        "function" => "It's a driver for a piece of hardware.",
        _ => "It's a Windows driver.",
    }))
}

/// Drivers for physical devices are expected to talk to hardware directly.
fn is_hardware_driver(a: &Analysis) -> bool {
    a.canonical.classification.as_ref().is_some_and(|c| {
        matches!(
            c.architectural_role.value.as_str(),
            "function" | "bus" | "filter"
        ) || matches!(
            c.functional_category.value.as_str(),
            "audio" | "networking" | "storage" | "usb" | "graphics" | "hid_peripheral"
        )
    })
}

#[allow(clippy::too_many_arguments)] // private constructor: one argument per output field
fn result(
    tone: Tone,
    headline: &str,
    summary: &str,
    points: Vec<Point>,
    next_step: &str,
    file: String,
    original: Option<String>,
    technical: &str,
) -> PlainResult {
    PlainResult {
        schema: PLAIN_SCHEMA.into(),
        tone,
        headline: headline.into(),
        summary: summary.into(),
        points: points.into_iter().take(5).collect(),
        next_step: next_step.into(),
        limits: LIMITS_NOTE.into(),
        file_name: file,
        original_file_name: original,
        technical_verdict: technical.into(),
    }
}

fn point(text: &str, tone: Tone) -> Point {
    Point {
        text: text.into(),
        tone,
    }
}

/// Plain result for a file that could not be analysed.
fn from_error(e: &DgError, file: String, original: Option<String>) -> PlainResult {
    let (headline, summary, next) = match e {
        DgError::EmptyInput => (
            "This file is empty",
            "There is nothing inside it to check.",
            "Download the driver again from where you got it.",
        ),
        DgError::NotPe(_) => (
            "This isn't a driver file",
            "Windows drivers have a specific format, and this file doesn't have it.",
            "Make sure you picked the right file. Driver files usually end in \".sys\".",
        ),
        DgError::MalformedPe(_) => (
            "This file looks damaged",
            "Parts of it are broken or missing, so it can't be checked properly.",
            "Don't install it. Download the driver again, ideally from the device maker's website.",
        ),
        DgError::InputTooLarge { .. } => (
            "This file is too big to check",
            "Drivers are normally much smaller than this.",
            "Make sure you picked the right file.",
        ),
        DgError::Io { .. } | DgError::InvalidArgument(_) => (
            "We couldn't open this file",
            "It may have been moved, or this app isn't allowed to read it.",
            "Try choosing the file again.",
        ),
        _ => (
            "We couldn't check this file",
            "Something went wrong while reading it.",
            "Try choosing the file again.",
        ),
    };
    result(
        Tone::Unknown,
        headline,
        summary,
        vec![],
        next,
        file,
        original,
        e.kind(),
    )
}

/// One file, no reference: describe what the driver can do.
pub fn check_file(path: &Path, cfg: &AnalysisConfig) -> PlainResult {
    match crate::util::read_bounded(path, cfg.max_file_size) {
        Ok(bytes) => check_bytes(&bytes, &file_name(path), cfg),
        Err(e) => from_error(&e, file_name(path), None),
    }
}

/// Same as check_file, for file contents already in memory (used by the web version).
pub fn check_bytes(bytes: &[u8], name: &str, cfg: &AnalysisConfig) -> PlainResult {
    let name = crate::util::sanitize_str(name, 120);
    match analysis::analyze_bytes(bytes, cfg) {
        Ok(a) => describe(&a, name),
        Err(e) => from_error(&e, name, None),
    }
}

pub fn describe(a: &Analysis, name: String) -> PlainResult {
    let c = a.canonical.classification.as_ref();
    let mode = c
        .map(|c| c.execution_mode.value.as_str())
        .unwrap_or("unknown");
    if mode == "user" {
        return result(
            Tone::Unknown,
            "This is a regular program, not a driver",
            "This app checks drivers only, so we didn't look further.",
            vec![],
            "If you expected a driver, make sure you picked the right file.",
            name,
            None,
            "not_a_driver",
        );
    }
    if !a.evidence.disassembly.supported {
        return result(
            Tone::Unknown,
            "We can't look inside this driver",
            "It was made for a different kind of processor, so we couldn't see what it does.",
            vec![],
            "Only install it if it came directly from the company that made your device.",
            name,
            None,
            "insufficient_evidence",
        );
    }
    if mode != "kernel" {
        return result(
            Tone::Unknown,
            "We're not sure this is a driver",
            "It is a Windows file, but it doesn't look like a normal driver.",
            vec![],
            "Make sure you picked the right file before going further.",
            name,
            None,
            "unknown",
        );
    }
    // Abilities the driver's own category doesn't normally need (from the category template).
    let unexpected_for_kind: std::collections::BTreeSet<&str> = a
        .template_check
        .unexpected_capabilities_present
        .iter()
        .map(String::as_str)
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut warnings = Vec::new();
    let mut unexpected = Vec::new();
    let mut notes = Vec::new();
    let mut caps: Vec<_> = a.canonical.capabilities.iter().collect();
    caps.sort_by_key(|c| std::cmp::Reverse(c.sensitivity));
    for cap in caps {
        if let Some((text, mut tone)) = ability(&cap.id)
            && seen.insert(text)
        {
            let hardware_access = matches!(
                cap.id.as_str(),
                "cap:hardware_port_io" | "cap:port_io" | "cap:bus_configuration_access"
            );
            if hardware_access && is_hardware_driver(a) {
                tone = Tone::Good;
            }
            if tone == Tone::Caution {
                warnings.push(point(text, Tone::Caution));
            } else if unexpected_for_kind.contains(cap.id.as_str()) {
                unexpected.push(point(text, Tone::Caution));
            } else {
                // Worth knowing, but not a reason for concern on its own: neutral, never green.
                notes.push(point(text, Tone::Unknown));
            }
        }
    }
    let mut points = Vec::new();
    if let Some(desc) = what_it_is(a) {
        points.push(point(desc, Tone::Good));
    }
    let partial = a.canonical.coverage.decoded_permille < 600;
    let (tone, headline, summary, next, verdict);
    if !warnings.is_empty() {
        tone = Tone::Caution;
        headline = "This driver has powerful abilities";
        summary = "Some of what it can do could be misused. That doesn't mean it's harmful, because many real drivers need these abilities, but it's worth being careful.";
        next = "Only install it if it came directly from the company that made your device. If you're not sure where it came from, don't install it.";
        verdict = "powerful_abilities";
    } else if !unexpected.is_empty() {
        tone = Tone::Caution;
        headline = "This driver does more than expected";
        summary = "Drivers like this one don't normally need some of the things it can do. That doesn't prove it's harmful, but it's a reason to be careful.";
        next = "Only install it if it came directly from the company that made your device. If you have their original copy, compare the two.";
        verdict = "unexpected_abilities";
    } else {
        tone = if partial { Tone::Unknown } else { Tone::Good };
        headline = if partial {
            "We could only check part of this driver"
        } else {
            "No warning signs found"
        };
        summary = if partial {
            "Much of the file couldn't be read, so this check may have missed things."
        } else {
            "We didn't find any abilities that are commonly misused, or anything unusual for a driver like this."
        };
        next = "If you have the original copy from the device maker's website, compare the two to make sure this one wasn't changed.";
        verdict = "no_warning_signs";
    }
    points.extend(warnings);
    points.extend(unexpected);
    points.extend(notes);
    if partial && tone != Tone::Unknown {
        points.push(point(
            "We could only see part of this driver, so this check may have missed things.",
            Tone::Unknown,
        ));
    }
    result(tone, headline, summary, points, next, name, None, verdict)
}

/// Two files: is the found file the same as the trusted original?
pub fn compare_files(
    original: &Path,
    found: &Path,
    cfg: &AnalysisConfig,
    scoring: &ScoringConfig,
) -> PlainResult {
    let (oname, fname) = (file_name(original), file_name(found));
    let read = |p: &Path| crate::util::read_bounded(p, cfg.max_file_size);
    match (read(original), read(found)) {
        (Ok(o), Ok(f)) => compare_bytes(&o, &oname, &f, &fname, cfg, scoring),
        (Err(e), _) => original_problem(from_error(&e, fname, Some(oname))),
        (_, Err(e)) => from_error(&e, fname, Some(oname)),
    }
}

fn original_problem(mut r: PlainResult) -> PlainResult {
    r.headline = format!(
        "Problem with the original file: {}",
        lower_first(&r.headline)
    );
    r
}

/// Same as compare_files, for file contents already in memory.
pub fn compare_bytes(
    original: &[u8],
    oname: &str,
    found: &[u8],
    fname: &str,
    cfg: &AnalysisConfig,
    scoring: &ScoringConfig,
) -> PlainResult {
    let (oname, fname) = (
        crate::util::sanitize_str(oname, 120),
        crate::util::sanitize_str(fname, 120),
    );
    let o = match analysis::analyze_bytes(original, cfg) {
        Ok(a) => a,
        Err(e) => return original_problem(from_error(&e, fname, Some(oname))),
    };
    let f = match analysis::analyze_bytes(found, cfg) {
        Ok(a) => a,
        Err(e) => return from_error(&e, fname, Some(oname)),
    };
    let c = compare::compare(
        &o,
        &f,
        &CompareOptions {
            scoring,
            intel: None,
            reference_trust: None,
        },
    );
    explain(&c, fname, oname)
}

pub fn explain(c: &Comparison, fname: String, oname: String) -> PlainResult {
    let tech = c.verdict.category.clone();
    let orig = Some(oname);
    if c.identical_binary {
        return result(
            Tone::Good,
            "These are exactly the same file",
            "Your file is identical to the original, byte for byte.",
            vec![],
            "If you trust where the original came from, this file is the same.",
            fname,
            orig,
            &tech,
        );
    }
    let mut points = Vec::new();
    let new_abilities: Vec<Point> = c
        .capabilities
        .iter()
        .filter(|x| x.change == "added")
        .filter_map(|x| ability(&x.id))
        .map(|(t, _)| point(&format!("New: {}", lower_first(t)), Tone::Caution))
        .collect();
    let new_requests = c.ioctl_codes.added.len();
    let has_new_code = !c.added_functions.is_empty();
    let missing = c.removed_functions.len()
        + c.capabilities
            .iter()
            .filter(|x| x.change == "removed")
            .count();
    match c.verdict.category.as_str() {
        "structurally_consistent" => result(
            Tone::Good,
            "It matches the original",
            "We found no meaningful differences from the copy you trust.",
            vec![point(
                "It can do the same things as the original, and nothing more.",
                Tone::Good,
            )],
            "If you trust where the original came from, this file is fine to use in the same way.",
            fname,
            orig,
            &tech,
        ),
        "structurally_anomalous" if c.scores.capability == 0.0 && c.scores.interface == 0.0 => {
            result(
                Tone::Good,
                "It does the same things as the original",
                "The files aren't identical inside, which often happens when the same driver is simply built again.",
                vec![
                    point("No new abilities.", Tone::Good),
                    point("No new ways for programs to talk to it.", Tone::Good),
                ],
                "If you trust where the original came from, this file looks like a different build of the same driver.",
                fname,
                orig,
                &tech,
            )
        }
        "structurally_anomalous" if !gained_anything(c) => result(
            Tone::Good,
            "Built differently, but no new abilities",
            "The inside is arranged differently from the original, which often happens when the same driver is built again with different settings.",
            vec![
                point("No new abilities.", Tone::Good),
                point("No new ways for programs to talk to it.", Tone::Good),
                point(
                    "Some of its code is arranged differently from the original.",
                    Tone::Unknown,
                ),
            ],
            "If you trust where the original came from, you can treat this as the same driver. If you have any doubt, use the original file instead.",
            fname,
            orig,
            &tech,
        ),
        "structurally_anomalous" | "potential_security_concern" => {
            let risky = c.verdict.category == "potential_security_concern";
            points.extend(new_abilities);
            if new_requests > 0 {
                let t = if new_requests == 1 {
                    "Programs can send it 1 new kind of request that the original doesn't accept."
                        .to_string()
                } else {
                    format!(
                        "Programs can send it {new_requests} new kinds of requests that the original doesn't accept."
                    )
                };
                points.push(point(&t, Tone::Caution));
            }
            if has_new_code {
                points.push(point(
                    "It contains code that isn't in the original.",
                    Tone::Caution,
                ));
            }
            if missing > 0 {
                points.push(point(
                    "Some parts of the original are missing or different.",
                    Tone::Unknown,
                ));
            }
            if points.is_empty() {
                points.push(point(
                    "Parts of it work differently from the original.",
                    Tone::Caution,
                ));
            }
            let (headline, summary) = if risky {
                (
                    "This file was changed in a risky way",
                    "It can do things the original can't, and some of them could be misused.",
                )
            } else {
                (
                    "This file was changed",
                    "It does more than the original. Nothing is clearly harmful, but it isn't the same driver the maker released.",
                )
            };
            result(
                Tone::Caution,
                headline,
                summary,
                points,
                "Don't install this file. Get the driver directly from the device maker's website instead.",
                fname,
                orig,
                &tech,
            )
        }
        "unknown" => result(
            Tone::Unknown,
            "These two files can't be compared",
            "They are different kinds of files, so comparing them wouldn't tell you anything.",
            vec![],
            "Make sure the second file is the original version of the same driver.",
            fname,
            orig,
            &tech,
        ),
        "insufficient_evidence" => result(
            Tone::Unknown,
            "We couldn't see enough to compare these files",
            "Too much of one of the files couldn't be read.",
            vec![],
            "Only install the driver if it came directly from the company that made your device.",
            fname,
            orig,
            &tech,
        ),
        "known_malicious" | "known_vulnerable" => result(
            Tone::Stop,
            "This file is known to be dangerous",
            "It appears on a list of drivers that are known to cause harm.",
            vec![],
            "Don't install it. If it's already installed, ask someone you trust for help removing it.",
            fname,
            orig,
            &tech,
        ),
        _ => result(
            Tone::Unknown,
            "We couldn't decide",
            "The result wasn't clear enough to explain simply.",
            vec![],
            "Ask someone with technical experience to look at the full report.",
            fname,
            orig,
            &tech,
        ),
    }
}

/// True when the file can do or accept anything the original couldn't: a new
/// ability worth mentioning, a new kind of request, a new entry point, or a
/// change to how it is signed or stored.
fn gained_anything(c: &Comparison) -> bool {
    c.capabilities
        .iter()
        .any(|x| x.change == "added" && ability(&x.id).is_some())
        || !c.ioctl_codes.added.is_empty()
        || c.dispatch_changes
            .iter()
            .any(|d| d.change == "added" || d.change == "handler_changed")
        || !c.security_instruction_changes.added.is_empty()
        || c.scores.security > 0.0
        || c.scores.provenance > 0.0
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Words that must not appear in any plain result. Used by tests.
pub const JARGON: &[&str] = &[
    "ioctl",
    "kernel",
    "dispatch",
    "irp",
    "pe ",
    "pe32",
    "canonical",
    "fingerprint",
    "heuristic",
    "structural",
    "capability",
    "import",
    "export",
    "disassembl",
    "binary",
    "anomal",
    "verdict",
    "evidence",
    "sha",
    "hash",
    "wdm",
    "kmdf",
    "rva",
    "callback",
    "privilege",
    "metadata",
    "static analysis",
];

pub fn contains_jargon(r: &PlainResult) -> Option<String> {
    let mut texts = vec![
        r.headline.clone(),
        r.summary.clone(),
        r.next_step.clone(),
        r.limits.clone(),
    ];
    texts.extend(r.points.iter().map(|p| p.text.clone()));
    for t in texts {
        let low = t.to_lowercase();
        if let Some(j) = JARGON.iter().find(|j| low.contains(*j)) {
            return Some(format!("'{j}' in: {t}"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fx(n: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/bin")
            .join(n)
    }
    fn chk(n: &str) -> PlainResult {
        check_file(&fx(n), &AnalysisConfig::default())
    }
    fn cmp(o: &str, f: &str) -> PlainResult {
        compare_files(
            &fx(o),
            &fx(f),
            &AnalysisConfig::default(),
            &ScoringConfig::default(),
        )
    }

    #[test]
    fn single_file_results() {
        let r = chk("dg_sample_x64_O2.sys");
        assert_eq!(r.tone, Tone::Good, "{r:?}");
        // A small helper driver that watches every program start is not "no warning signs".
        let m = chk("dg_sample_procnotify_x64_O2.sys");
        assert_eq!(
            (m.tone, m.headline.as_str()),
            (Tone::Caution, "This driver does more than expected")
        );
        assert!(
            m.points
                .iter()
                .any(|p| p.text.contains("a program starts") && p.tone == Tone::Caution)
        );
        // Only the plain description of what a driver is may carry a green dot.
        for f in [
            "dg_sample_x64_O2.sys",
            "dg_filter_x64_O2.sys",
            "dg_sample_procnotify_x64_O2.sys",
        ] {
            let r = chk(f);
            assert!(
                r.points.iter().skip(1).all(|p| p.tone != Tone::Good),
                "{f}: {:?}",
                r.points
            );
        }
        assert_eq!(chk("dg_hello_x64.exe").tone, Tone::Unknown);
        assert_eq!(
            check_file(Path::new("does/not/exist.sys"), &AnalysisConfig::default()).tone,
            Tone::Unknown
        );
    }

    #[test]
    fn comparison_results() {
        assert_eq!(
            cmp("dg_sample_x64_O2.sys", "dg_sample_x64_O2.sys").tone,
            Tone::Good
        );
        assert_eq!(
            cmp("dg_sample_x64_O2.sys", "dg_sample_x64_O2_rebuild.sys").tone,
            Tone::Good
        );
        assert_eq!(
            cmp("dg_sample_x64_O2.sys", "dg_sample_x64_Os.sys").tone,
            Tone::Good
        );
        let o0 = cmp("dg_sample_x64_O2.sys", "dg_sample_x64_O0.sys");
        assert_eq!(
            (o0.tone, o0.headline.as_str()),
            (Tone::Good, "Built differently, but no new abilities")
        );
        let risky = cmp("dg_sample_x64_O2.sys", "dg_sample_procnotify_x64_O2.sys");
        assert_eq!(risky.tone, Tone::Caution);
        assert_eq!(risky.headline, "This file was changed in a risky way");
        let changed = cmp("dg_sample_x64_O2.sys", "dg_sample_checksum_x64_O2.sys");
        assert_eq!(changed.headline, "This file was changed");
        assert_eq!(
            cmp("dg_sample_x64_O2.sys", "dg_filter_x64_O2.sys").tone,
            Tone::Unknown
        );
    }

    /// Runs only where a genuine Microsoft HdAudio.sys was downloaded (see real-drivers/README.md).
    #[test]
    fn real_microsoft_sound_driver_if_present() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("real-drivers/microsoft-hdaudio/HdAudio.sys");
        if !p.exists() {
            return;
        }
        let r = check_file(&p, &AnalysisConfig::default());
        assert_eq!(r.tone, Tone::Good, "{r:?}");
        assert!(r.points[0].text.starts_with("It's a sound driver"));
        assert!(contains_jargon(&r).is_none());
    }

    #[test]
    fn no_jargon_in_any_result() {
        let mut all = vec![];
        for e in
            std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/bin")).unwrap()
        {
            let p = e.unwrap().path();
            all.push(check_file(&p, &AnalysisConfig::default()));
            all.push(compare_files(
                &fx("dg_sample_x64_O2.sys"),
                &p,
                &AnalysisConfig::default(),
                &ScoringConfig::default(),
            ));
        }
        let cfg = AnalysisConfig::default();
        for bytes in [
            vec![],
            b"hello there, definitely not a driver file at all, really not".to_vec(),
        ] {
            match analysis::analyze_bytes(&bytes, &cfg) {
                Ok(a) => all.push(describe(&a, "x".into())),
                Err(e) => all.push(from_error(&e, "x".into(), None)),
            }
        }
        for r in &all {
            assert!(contains_jargon(r).is_none(), "{:?}", contains_jargon(r));
            assert!(r.points.len() <= 5);
        }
    }
}
