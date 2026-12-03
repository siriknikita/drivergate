//! Plain-language results for people who know nothing about drivers.
//!
//! This turns an analysis or comparison into a short verdict with everyday
//! wording: a tone (good / caution / unknown / stop), one headline, one
//! sentence of explanation, a few findings and one recommended next step.
//! The wording never claims that a file is safe or malicious.
//!
//! Every sentence goes through `tr(lang, …)` with the English text; Ukrainian versions
//! live in plain_uk.rs, and a test checks that none is missing.

use crate::analysis::{self, Analysis};
use crate::compare::{self, CompareOptions, Comparison};
use crate::config::{AnalysisConfig, ScoringConfig};
use crate::error::DgError;
use crate::plain_uk;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const PLAIN_SCHEMA: &str = "drivergate.plain/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    En,
    Uk,
}

impl Lang {
    pub fn parse(s: &str) -> Option<Lang> {
        match s.to_ascii_lowercase().as_str() {
            "en" | "english" => Some(Lang::En),
            "uk" | "ua" | "ukrainian" => Some(Lang::Uk),
            _ => None,
        }
    }
}

/// The sentence in the requested language (English is the key).
fn tr(lang: Lang, en: &str) -> String {
    match lang {
        Lang::En => en.to_string(),
        Lang::Uk => plain_uk::lookup(en).unwrap_or(en).to_string(),
    }
}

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
    pub lang: Lang,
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
fn ability(cap: &str, lang: Lang) -> Option<(String, Tone)> {
    let bare = cap.strip_prefix("cap:").unwrap_or(cap);
    Some(match bare {
        "physical_memory_access" => (
            tr(
                lang,
                "It can read and change any part of the computer's memory.",
            ),
            Tone::Caution,
        ),
        "mdl_memory_mapping" => (
            tr(lang, "It can hand protected memory to ordinary programs."),
            Tone::Caution,
        ),
        "cross_process_memory" => (
            tr(lang, "It can look inside other programs while they run."),
            Tone::Caution,
        ),
        "process_thread_control" => (
            tr(lang, "It can stop other programs or take control of them."),
            Tone::Caution,
        ),
        "apc_injection" => (
            tr(lang, "It can make other programs run its code."),
            Tone::Caution,
        ),
        "token_privilege" => (
            tr(lang, "It can change what programs are allowed to do."),
            Tone::Caution,
        ),
        "driver_loading" => (
            tr(lang, "It can load other drivers onto the computer."),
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
            tr(
                lang,
                "It can change the processor's built-in protection settings.",
            ),
            Tone::Caution,
        ),
        "hardware_port_io" | "port_io" | "bus_configuration_access" => (
            tr(lang, "It talks directly to the computer's hardware."),
            Tone::Caution,
        ),
        "dynamic_routine_resolution" => (
            tr(
                lang,
                "It looks up some parts of Windows only while running, so we can't see everything it uses.",
            ),
            Tone::Good,
        ),
        "process_monitor_callbacks" => (
            tr(
                lang,
                "It gets a message every time a program starts or stops.",
            ),
            Tone::Good,
        ),
        "file_system_access" => (
            tr(lang, "It can read and write files on its own."),
            Tone::Good,
        ),
        "registry_write" => (tr(lang, "It can change Windows settings."), Tone::Good),
        "system_information_query" => (
            tr(lang, "It collects information about the computer."),
            Tone::Good,
        ),
        "network_stack" => (
            tr(lang, "It can send or receive network traffic."),
            Tone::Good,
        ),
        "filesystem_minifilter" => (tr(lang, "It can see files as they are opened."), Tone::Good),
        "system_crash" => (
            tr(
                lang,
                "It can deliberately stop the computer (a \"blue screen\").",
            ),
            Tone::Good,
        ),
        _ => return None,
    })
}

fn what_it_is(a: &Analysis, lang: Lang) -> Option<String> {
    let c = a.canonical.classification.as_ref()?;
    if c.execution_mode.value != "kernel" {
        return None;
    }
    let by_kind = match c.functional_category.value.as_str() {
        "audio" => Some(tr(
            lang,
            "It's a sound driver. It lets Windows use speakers, headphones and microphones.",
        )),
        "networking" => Some(tr(
            lang,
            "It's a network driver. It lets Windows send and receive data over a network.",
        )),
        "storage" => Some(tr(
            lang,
            "It's a storage driver. It lets Windows use disks and other storage.",
        )),
        "usb" => Some(tr(lang, "It's a driver for USB devices.")),
        "graphics" => Some(tr(
            lang,
            "It's a graphics driver. It lets Windows use the screen and graphics card.",
        )),
        "hid_peripheral" => Some(tr(
            lang,
            "It's a driver for keyboards, mice or other input devices.",
        )),
        "filesystem_filter" => Some(tr(
            lang,
            "It's a driver that watches files as they are opened and saved.",
        )),
        _ => None,
    };
    by_kind.or(Some(match c.architectural_role.value.as_str() {
        "control_device" => tr(
            lang,
            "It's a small helper driver that programs on the computer can send requests to.",
        ),
        "filter" | "minifilter" => tr(
            lang,
            "It's a driver that sits between a device and Windows and passes messages along.",
        ),
        "bus" => tr(lang, "It's a driver that finds and manages other devices."),
        "function" => tr(lang, "It's a driver for a piece of hardware."),
        _ => tr(lang, "It's a Windows driver."),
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

/// Output fields shared by every result; built once per call.
struct Out {
    lang: Lang,
    file: String,
    original: Option<String>,
}

impl Out {
    fn make(
        &self,
        tone: Tone,
        headline: String,
        summary: String,
        points: Vec<Point>,
        next_step: String,
        technical: &str,
    ) -> PlainResult {
        PlainResult {
            schema: PLAIN_SCHEMA.into(),
            lang: self.lang,
            tone,
            headline,
            summary,
            points: points.into_iter().take(5).collect(),
            next_step,
            limits: tr(
                self.lang,
                "We looked at the file without opening or installing it. A check like this can't promise that a file is safe.",
            ),
            file_name: self.file.clone(),
            original_file_name: self.original.clone(),
            technical_verdict: technical.into(),
        }
    }
}

fn point(text: String, tone: Tone) -> Point {
    Point { text, tone }
}

/// Plain result for a file that could not be analysed.
fn from_error(e: &DgError, out: &Out) -> PlainResult {
    let lang = out.lang;
    let (headline, summary, next) = match e {
        DgError::EmptyInput => (
            tr(lang, "This file is empty"),
            tr(lang, "There is nothing inside it to check."),
            tr(lang, "Download the driver again from where you got it."),
        ),
        DgError::NotPe(_) => (
            tr(lang, "This isn't a driver file"),
            tr(
                lang,
                "Windows drivers have a specific format, and this file doesn't have it.",
            ),
            tr(
                lang,
                "Make sure you picked the right file. Driver files usually end in \".sys\".",
            ),
        ),
        DgError::MalformedPe(_) => (
            tr(lang, "This file looks damaged"),
            tr(
                lang,
                "Parts of it are broken or missing, so it can't be checked properly.",
            ),
            tr(
                lang,
                "Don't install it. Download the driver again, ideally from the device maker's website.",
            ),
        ),
        DgError::InputTooLarge { .. } => (
            tr(lang, "This file is too big to check"),
            tr(lang, "Drivers are normally much smaller than this."),
            tr(lang, "Make sure you picked the right file."),
        ),
        DgError::Io { .. } | DgError::InvalidArgument(_) => (
            tr(lang, "We couldn't open this file"),
            tr(
                lang,
                "It may have been moved, or this app isn't allowed to read it.",
            ),
            tr(lang, "Try choosing the file again."),
        ),
        _ => (
            tr(lang, "We couldn't check this file"),
            tr(lang, "Something went wrong while reading it."),
            tr(lang, "Try choosing the file again."),
        ),
    };
    out.make(Tone::Unknown, headline, summary, vec![], next, e.kind())
}

/// One file, no reference: describe what the driver can do.
pub fn check_file(path: &Path, cfg: &AnalysisConfig, lang: Lang) -> PlainResult {
    match crate::util::read_bounded(path, cfg.max_file_size) {
        Ok(bytes) => check_bytes(&bytes, &file_name(path), cfg, lang),
        Err(e) => from_error(
            &e,
            &Out {
                lang,
                file: file_name(path),
                original: None,
            },
        ),
    }
}

/// Same as check_file, for file contents already in memory (used by the web version).
pub fn check_bytes(bytes: &[u8], name: &str, cfg: &AnalysisConfig, lang: Lang) -> PlainResult {
    let name = crate::util::sanitize_str(name, 120);
    match analysis::analyze_bytes(bytes, cfg) {
        Ok(a) => describe(&a, name, lang),
        Err(e) => from_error(
            &e,
            &Out {
                lang,
                file: name,
                original: None,
            },
        ),
    }
}

pub fn describe(a: &Analysis, name: String, lang: Lang) -> PlainResult {
    let out = Out {
        lang,
        file: name,
        original: None,
    };
    let c = a.canonical.classification.as_ref();
    let mode = c
        .map(|c| c.execution_mode.value.as_str())
        .unwrap_or("unknown");
    if mode == "user" {
        return out.make(
            Tone::Unknown,
            tr(lang, "This is a regular program, not a driver"),
            tr(
                lang,
                "This app checks drivers only, so we didn't look further.",
            ),
            vec![],
            tr(
                lang,
                "If you expected a driver, make sure you picked the right file.",
            ),
            "not_a_driver",
        );
    }
    if !a.evidence.disassembly.supported {
        return out.make(
            Tone::Unknown,
            tr(lang, "We can't look inside this driver"),
            tr(
                lang,
                "It was made for a different kind of processor, so we couldn't see what it does.",
            ),
            vec![],
            tr(
                lang,
                "Only install it if it came directly from the company that made your device.",
            ),
            "insufficient_evidence",
        );
    }
    if mode != "kernel" {
        return out.make(
            Tone::Unknown,
            tr(lang, "We're not sure this is a driver"),
            tr(
                lang,
                "It is a Windows file, but it doesn't look like a normal driver.",
            ),
            vec![],
            tr(
                lang,
                "Make sure you picked the right file before going further.",
            ),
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
        if let Some((text, mut tone)) = ability(&cap.id, lang)
            && seen.insert(text.clone())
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
    if let Some(desc) = what_it_is(a, lang) {
        points.push(point(desc, Tone::Good));
    }
    let partial = a.canonical.coverage.decoded_permille < 600;
    let (tone, headline, summary, next, verdict);
    if !warnings.is_empty() {
        tone = Tone::Caution;
        headline = tr(lang, "This driver has powerful abilities");
        summary = tr(
            lang,
            "Some of what it can do could be misused. That doesn't mean it's harmful, because many real drivers need these abilities, but it's worth being careful.",
        );
        next = tr(
            lang,
            "Only install it if it came directly from the company that made your device. If you're not sure where it came from, don't install it.",
        );
        verdict = "powerful_abilities";
    } else if !unexpected.is_empty() {
        tone = Tone::Caution;
        headline = tr(lang, "This driver does more than expected");
        summary = tr(
            lang,
            "Drivers like this one don't normally need some of the things it can do. That doesn't prove it's harmful, but it's a reason to be careful.",
        );
        next = tr(
            lang,
            "Only install it if it came directly from the company that made your device. If you have their original copy, compare the two.",
        );
        verdict = "unexpected_abilities";
    } else if partial {
        tone = Tone::Unknown;
        headline = tr(lang, "We could only check part of this driver");
        summary = tr(
            lang,
            "Much of the file couldn't be read, so this check may have missed things.",
        );
        next = tr(
            lang,
            "If you have the original copy from the device maker's website, compare the two to make sure this one wasn't changed.",
        );
        verdict = "no_warning_signs";
    } else {
        tone = Tone::Good;
        headline = tr(lang, "No warning signs found");
        summary = tr(
            lang,
            "We didn't find any abilities that are commonly misused, or anything unusual for a driver like this.",
        );
        next = tr(
            lang,
            "If you have the original copy from the device maker's website, compare the two to make sure this one wasn't changed.",
        );
        verdict = "no_warning_signs";
    }
    points.extend(warnings);
    points.extend(unexpected);
    points.extend(notes);
    if partial && tone != Tone::Unknown {
        points.push(point(
            tr(
                lang,
                "We could only see part of this driver, so this check may have missed things.",
            ),
            Tone::Unknown,
        ));
    }
    out.make(tone, headline, summary, points, next, verdict)
}

/// Two files: is the found file the same as the trusted original?
pub fn compare_files(
    original: &Path,
    found: &Path,
    cfg: &AnalysisConfig,
    scoring: &ScoringConfig,
    lang: Lang,
) -> PlainResult {
    let (oname, fname) = (file_name(original), file_name(found));
    let out = Out {
        lang,
        file: fname.clone(),
        original: Some(oname.clone()),
    };
    let read = |p: &Path| crate::util::read_bounded(p, cfg.max_file_size);
    match (read(original), read(found)) {
        (Ok(o), Ok(f)) => compare_bytes(&o, &oname, &f, &fname, cfg, scoring, lang),
        (Err(e), _) => original_problem(from_error(&e, &out), lang),
        (_, Err(e)) => from_error(&e, &out),
    }
}

fn original_problem(mut r: PlainResult, lang: Lang) -> PlainResult {
    r.headline = tr(lang, "Problem with the original file: {problem}")
        .replace("{problem}", &lower_first(&r.headline));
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
    lang: Lang,
) -> PlainResult {
    let (oname, fname) = (
        crate::util::sanitize_str(oname, 120),
        crate::util::sanitize_str(fname, 120),
    );
    let out = Out {
        lang,
        file: fname.clone(),
        original: Some(oname.clone()),
    };
    let o = match analysis::analyze_bytes(original, cfg) {
        Ok(a) => a,
        Err(e) => return original_problem(from_error(&e, &out), lang),
    };
    let f = match analysis::analyze_bytes(found, cfg) {
        Ok(a) => a,
        Err(e) => return from_error(&e, &out),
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
    explain(&c, fname, oname, lang)
}

pub fn explain(c: &Comparison, fname: String, oname: String, lang: Lang) -> PlainResult {
    let out = Out {
        lang,
        file: fname,
        original: Some(oname),
    };
    let tech = c.verdict.category.as_str();
    if c.identical_binary {
        return out.make(
            Tone::Good,
            tr(lang, "These are exactly the same file"),
            tr(
                lang,
                "Your file is identical to the original, byte for byte.",
            ),
            vec![],
            tr(
                lang,
                "If you trust where the original came from, this file is the same.",
            ),
            tech,
        );
    }
    let no_new = || {
        vec![
            point(tr(lang, "No new abilities."), Tone::Good),
            point(
                tr(lang, "No new ways for programs to talk to it."),
                Tone::Good,
            ),
        ]
    };
    match c.verdict.category.as_str() {
        "structurally_consistent" => out.make(
            Tone::Good,
            tr(lang, "It matches the original"),
            tr(lang, "We found no meaningful differences from the copy you trust."),
            vec![point(tr(lang, "It can do the same things as the original, and nothing more."), Tone::Good)],
            tr(lang, "If you trust where the original came from, this file is fine to use in the same way."),
            tech,
        ),
        "structurally_anomalous" if c.scores.capability == 0.0 && c.scores.interface == 0.0 => out.make(
            Tone::Good,
            tr(lang, "It does the same things as the original"),
            tr(lang, "The files aren't identical inside, which often happens when the same driver is simply built again."),
            no_new(),
            tr(lang, "If you trust where the original came from, this file looks like a different build of the same driver."),
            tech,
        ),
        "structurally_anomalous" if !gained_anything(c) => {
            let mut points = no_new();
            points.push(point(tr(lang, "Some of its code is arranged differently from the original."), Tone::Unknown));
            out.make(
                Tone::Good,
                tr(lang, "Built differently, but no new abilities"),
                tr(lang, "The inside is arranged differently from the original, which often happens when the same driver is built again with different settings."),
                points,
                tr(lang, "If you trust where the original came from, you can treat this as the same driver. If you have any doubt, use the original file instead."),
                tech,
            )
        }
        "structurally_anomalous" | "potential_security_concern" => {
            let mut points: Vec<Point> = c
                .capabilities
                .iter()
                .filter(|x| x.change == "added")
                .filter_map(|x| ability(&x.id, lang))
                .map(|(t, _)| point(tr(lang, "New: {ability}").replace("{ability}", &lower_first(&t)), Tone::Caution))
                .collect();
            let new_requests = c.ioctl_codes.added.len();
            if new_requests > 0 {
                let text = match (lang, new_requests) {
                    (Lang::Uk, n) => plain_uk::new_requests(n),
                    (Lang::En, 1) => "Programs can send it 1 new kind of request that the original doesn't accept.".to_string(),
                    (Lang::En, n) => format!("Programs can send it {n} new kinds of requests that the original doesn't accept."),
                };
                points.push(point(text, Tone::Caution));
            }
            if !c.added_functions.is_empty() {
                points.push(point(tr(lang, "It contains code that isn't in the original."), Tone::Caution));
            }
            let missing = c.removed_functions.len() + c.capabilities.iter().filter(|x| x.change == "removed").count();
            if missing > 0 {
                points.push(point(tr(lang, "Some parts of the original are missing or different."), Tone::Unknown));
            }
            if points.is_empty() {
                points.push(point(tr(lang, "Parts of it work differently from the original."), Tone::Caution));
            }
            let (headline, summary) = if c.verdict.category == "potential_security_concern" {
                (
                    tr(lang, "This file was changed in a risky way"),
                    tr(lang, "It can do things the original can't, and some of them could be misused."),
                )
            } else {
                (
                    tr(lang, "This file was changed"),
                    tr(lang, "It does more than the original. Nothing is clearly harmful, but it isn't the same driver the maker released."),
                )
            };
            out.make(
                Tone::Caution,
                headline,
                summary,
                points,
                tr(lang, "Don't install this file. Get the driver directly from the device maker's website instead."),
                tech,
            )
        }
        "unknown" => out.make(
            Tone::Unknown,
            tr(lang, "These two files can't be compared"),
            tr(lang, "They are different kinds of files, so comparing them wouldn't tell you anything."),
            vec![],
            tr(lang, "Make sure the second file is the original version of the same driver."),
            tech,
        ),
        "insufficient_evidence" => out.make(
            Tone::Unknown,
            tr(lang, "We couldn't see enough to compare these files"),
            tr(lang, "Too much of one of the files couldn't be read."),
            vec![],
            tr(lang, "Only install the driver if it came directly from the company that made your device."),
            tech,
        ),
        "known_malicious" | "known_vulnerable" => out.make(
            Tone::Stop,
            tr(lang, "This file is known to be dangerous"),
            tr(lang, "It appears on a list of drivers that are known to cause harm."),
            vec![],
            tr(lang, "Don't install it. If it's already installed, ask someone you trust for help removing it."),
            tech,
        ),
        _ => out.make(
            Tone::Unknown,
            tr(lang, "We couldn't decide"),
            tr(lang, "The result wasn't clear enough to explain simply."),
            vec![],
            tr(lang, "Ask someone with technical experience to look at the full report."),
            tech,
        ),
    }
}

/// True when the file can do or accept anything the original couldn't: a new
/// ability worth mentioning, a new kind of request, a new entry point, or a
/// change to how it is signed or stored.
fn gained_anything(c: &Comparison) -> bool {
    c.capabilities
        .iter()
        .any(|x| x.change == "added" && ability(&x.id, Lang::En).is_some())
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

/// Words that must not appear in any plain result, in either language. Used by tests.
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
    // Ukrainian technical terms
    "ядр",
    "імпорт",
    "експорт",
    "бінарн",
    "хеш",
    "евристи",
    "канонічн",
    "аномал",
    "вердикт",
    "диспетчер",
    "колбек",
    "привіле",
    "метадан",
    "дизасембл",
    "сигнатур",
    "структурн",
];

fn texts(r: &PlainResult) -> Vec<String> {
    let mut t = vec![
        r.headline.clone(),
        r.summary.clone(),
        r.next_step.clone(),
        r.limits.clone(),
    ];
    t.extend(r.points.iter().map(|p| p.text.clone()));
    t
}

pub fn contains_jargon(r: &PlainResult) -> Option<String> {
    for t in texts(r) {
        let low = t.to_lowercase();
        if let Some(j) = JARGON.iter().find(|j| low.contains(*j)) {
            return Some(format!("'{j}' in: {t}"));
        }
    }
    None
}

/// For Ukrainian results: English words left over (an untranslated sentence).
/// Product names and file extensions are allowed.
pub fn leftover_english(r: &PlainResult) -> Option<String> {
    const ALLOWED: &[&str] = &["windows", "usb", "drivergate", "sys"];
    for t in texts(r) {
        for word in t
            .split(|ch: char| !ch.is_ascii_alphabetic())
            .filter(|w| w.len() >= 2)
        {
            if !ALLOWED.contains(&word.to_ascii_lowercase().as_str()) {
                return Some(format!("'{word}' in: {t}"));
            }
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
        check_file(&fx(n), &AnalysisConfig::default(), Lang::En)
    }
    fn cmp_in(o: &str, f: &str, lang: Lang) -> PlainResult {
        compare_files(
            &fx(o),
            &fx(f),
            &AnalysisConfig::default(),
            &ScoringConfig::default(),
            lang,
        )
    }
    fn cmp(o: &str, f: &str) -> PlainResult {
        cmp_in(o, f, Lang::En)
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
            check_file(
                Path::new("does/not/exist.sys"),
                &AnalysisConfig::default(),
                Lang::En
            )
            .tone,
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

    #[test]
    fn ukrainian_results_match_english_tone() {
        let uk = cmp_in(
            "dg_sample_x64_O2.sys",
            "dg_sample_procnotify_x64_O2.sys",
            Lang::Uk,
        );
        assert_eq!(uk.tone, Tone::Caution);
        assert_eq!(uk.headline, "Цей файл змінили небезпечним чином");
        assert!(
            uk.points
                .iter()
                .any(|p| p.text.contains("2 нові види запитів")),
            "{:?}",
            uk.points
        );
        let single = check_file(
            &fx("dg_sample_x64_O2.sys"),
            &AnalysisConfig::default(),
            Lang::Uk,
        );
        assert_eq!(single.headline, "Тривожних ознак не знайдено");
    }

    /// Every sentence passed to tr(lang, "...") in this file has a Ukrainian version.
    #[test]
    fn every_sentence_has_a_ukrainian_version() {
        let src = include_str!("plain.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        let mut missing = Vec::new();
        let mut count = 0;
        let mut rest = body;
        while let Some(i) = rest.find("tr(") {
            rest = &rest[i + 3..];
            let after = rest.trim_start();
            let Some(after) = after.strip_prefix("lang") else {
                continue;
            };
            let Some(after) = after.trim_start().strip_prefix(',') else {
                continue;
            };
            let Some(after) = after.trim_start().strip_prefix('"') else {
                continue;
            };
            let mut s = String::new();
            let mut chars = after.chars();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => s.push(chars.next().unwrap_or('\\')),
                    '"' => break,
                    c => s.push(c),
                }
            }
            count += 1;
            if plain_uk::lookup(&s).is_none() {
                missing.push(s);
            }
        }
        assert!(
            count > 90,
            "only {count} sentences found; parser out of date?"
        );
        assert!(
            missing.is_empty(),
            "missing Ukrainian versions: {missing:#?}"
        );
    }

    /// Runs only where a genuine Microsoft HdAudio.sys was downloaded (see docs/REAL_DRIVERS.md).
    #[test]
    fn real_microsoft_sound_driver_if_present() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("real-drivers/microsoft-hdaudio/HdAudio.sys");
        if !p.exists() {
            return;
        }
        let r = check_file(&p, &AnalysisConfig::default(), Lang::En);
        assert_eq!(r.tone, Tone::Good, "{r:?}");
        assert!(r.points[0].text.starts_with("It's a sound driver"));
        assert!(contains_jargon(&r).is_none());
    }

    #[test]
    fn no_jargon_or_leftover_english_in_any_result() {
        let cfg = AnalysisConfig::default();
        for lang in [Lang::En, Lang::Uk] {
            let mut all = vec![];
            for e in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/bin"))
                .unwrap()
            {
                let p = e.unwrap().path();
                all.push(check_file(&p, &cfg, lang));
                all.push(compare_files(
                    &fx("dg_sample_x64_O2.sys"),
                    &p,
                    &cfg,
                    &ScoringConfig::default(),
                    lang,
                ));
            }
            let reference = std::fs::read(fx("dg_sample_x64_O2.sys")).unwrap();
            for case in crate::synthetic::malformed_cases(&reference) {
                all.push(check_bytes(&case.bytes, case.name, &case.config, lang));
            }
            for r in &all {
                assert!(contains_jargon(r).is_none(), "{:?}", contains_jargon(r));
                assert!(r.points.len() <= 5);
                if lang == Lang::Uk {
                    assert!(leftover_english(r).is_none(), "{:?}", leftover_english(r));
                }
            }
        }
    }
}
