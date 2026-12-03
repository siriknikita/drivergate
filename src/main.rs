//! DriverGate command-line interface.

#![forbid(unsafe_code)]

use drivergate::analysis::{self, Analysis, AnnotationSource};
use drivergate::compare::{self, CompareOptions, Comparison};
use drivergate::config::{AnalysisConfig, ScoringConfig};
use drivergate::error::{DgError, Result};
use drivergate::intel::{self, ThreatIntelDb};
use drivergate::store::{ReferenceMeta, Store};
use drivergate::util::{read_text_bounded, to_json_pretty, write_output};
use drivergate::{benchmark, classify, report};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const USAGE: &str = "DriverGate - static structural comparison of Windows kernel drivers (POC)

USAGE:
  drivergate analyze <FILE> [--output F] [--format json|markdown] [--annotations F | --mock-annotations] [--config F]
  drivergate reference add <FILE> --name NAME [--provenance TEXT] [--trust TEXT] [--manufacturer M]
                           [--product P] [--version V] [--build TEXT] [--store DIR] [--force] [--config F]
  drivergate reference list [--store DIR]
  drivergate reference show <NAME> [--store DIR]
  drivergate compare <REFERENCE> <SAMPLE> [--output F] [--format json|markdown] [--store DIR] [--intel F]
                     [--scoring F] [--annotations F | --mock-annotations] [--fail-on anomalous|concern] [--config F]
        REFERENCE is a file path, or the name of a stored reference (prefix 'ref:' to force a store lookup)
  drivergate report <comparison.json|analysis.json> [--format markdown|json] [--output F]
  drivergate intel import-loldrivers <FILE> --output F
  drivergate check <FILE> [--original FILE]
        Plain-language result for non-experts (JSON). With --original, compares FILE against the trusted original.
        --lang en|uk selects English (default) or Ukrainian wording.
  drivergate templates
  drivergate benchmark [--fixtures DIR] [--output-dir DIR]
  drivergate --version | --help

Nothing is executed: input binaries are only parsed and decoded.
Exit codes: 0 ok, 2 usage, 3 I/O, 4 malformed/not PE/too large, 5 unsupported, 6 JSON/schema,
            7 reference store, 8 threat intel, 10 verdict at/above --fail-on, 11 benchmark expectation failed.";

const VALUE_FLAGS: &[&str] = &[
    "--output",
    "--format",
    "--annotations",
    "--config",
    "--name",
    "--provenance",
    "--trust",
    "--manufacturer",
    "--product",
    "--version",
    "--build",
    "--store",
    "--intel",
    "--scoring",
    "--fail-on",
    "--fixtures",
    "--output-dir",
    "--original",
    "--lang",
];
const BOOL_FLAGS: &[&str] = &["--force", "--mock-annotations", "--help"];

struct Args {
    pos: Vec<String>,
    flags: BTreeMap<String, String>,
}

impl Args {
    fn parse(raw: Vec<String>) -> Result<Args> {
        let mut pos = Vec::new();
        let mut flags = BTreeMap::new();
        let mut it = raw.into_iter();
        while let Some(a) = it.next() {
            if VALUE_FLAGS.contains(&a.as_str()) {
                let v = it
                    .next()
                    .ok_or_else(|| DgError::InvalidArgument(format!("{a} needs a value")))?;
                flags.insert(a, v);
            } else if BOOL_FLAGS.contains(&a.as_str()) {
                flags.insert(a, String::new());
            } else if a.starts_with("--") {
                return Err(DgError::InvalidArgument(format!("unknown option {a}")));
            } else {
                pos.push(a);
            }
        }
        Ok(Args { pos, flags })
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
    fn pos(&self, i: usize, what: &str) -> Result<&str> {
        self.pos
            .get(i)
            .map(String::as_str)
            .ok_or_else(|| DgError::InvalidArgument(format!("missing {what}")))
    }
    fn store(&self) -> PathBuf {
        PathBuf::from(self.get("--store").unwrap_or("dg-store"))
    }
}

fn analysis_config(args: &Args) -> Result<AnalysisConfig> {
    match args.get("--config") {
        Some(p) => Ok(serde_json::from_str(&read_text_bounded(
            Path::new(p),
            1024 * 1024,
        )?)?),
        None => Ok(AnalysisConfig::default()),
    }
}

fn annotation_text(args: &Args) -> Result<Option<String>> {
    if args.has("--annotations") && args.has("--mock-annotations") {
        return Err(DgError::InvalidArgument(
            "use either --annotations or --mock-annotations".into(),
        ));
    }
    args.get("--annotations")
        .map(|p| read_text_bounded(Path::new(p), 16 * 1024 * 1024))
        .transpose()
}

fn annotate(a: &mut Analysis, args: &Args, text: &Option<String>) {
    if let Some(t) = text {
        analysis::attach_annotations(a, AnnotationSource::JsonText(t));
    } else if args.has("--mock-annotations") {
        analysis::attach_annotations(a, AnnotationSource::Mock);
    }
}

fn emit(args: &Args, content: &str) -> Result<()> {
    match args.get("--output") {
        Some(p) => {
            write_output(Path::new(p), content.as_bytes())?;
            eprintln!("wrote {p}");
            Ok(())
        }
        None => {
            print!("{content}");
            Ok(())
        }
    }
}

fn format_is_markdown(args: &Args, default_md: bool) -> Result<bool> {
    match args.get("--format") {
        None => Ok(default_md),
        Some("markdown") | Some("md") => Ok(true),
        Some("json") => Ok(false),
        Some(f) => Err(DgError::InvalidArgument(format!(
            "unknown format '{f}' (json|markdown)"
        ))),
    }
}

fn verdict_rank(category: &str) -> u8 {
    match category {
        "structurally_consistent" => 0,
        "structurally_anomalous" => 1,
        "unknown" | "insufficient_evidence" => 2,
        "potential_security_concern" => 3,
        "known_vulnerable" => 4,
        "known_malicious" => 5,
        _ => 2,
    }
}

fn cmd_analyze(args: &Args) -> Result<i32> {
    let cfg = analysis_config(args)?;
    let text = annotation_text(args)?;
    let mut a = analysis::analyze_file(Path::new(args.pos(1, "<FILE>")?), &cfg)?;
    annotate(&mut a, args, &text);
    let out = if format_is_markdown(args, false)? {
        report::analysis_markdown(&a)
    } else {
        to_json_pretty(&a)?
    };
    emit(args, &out)?;
    let cl = a
        .canonical
        .classification
        .as_ref()
        .map(|c| c.path.clone())
        .unwrap_or_default();
    eprintln!(
        "analysed {} ({}): {} functions, classification {}, canonical digest {}",
        a.evidence.sha256,
        a.evidence.header.machine_name,
        a.canonical.functions.len(),
        cl,
        &a.canonical.digest[..16]
    );
    Ok(0)
}

fn cmd_reference(args: &Args) -> Result<i32> {
    let store = Store::open(&args.store())?;
    match args.pos(1, "reference subcommand (add|list|show)")? {
        "add" => {
            let cfg = analysis_config(args)?;
            let name = args
                .get("--name")
                .ok_or_else(|| DgError::InvalidArgument("--name is required".into()))?;
            let a = analysis::analyze_file(Path::new(args.pos(2, "<FILE>")?), &cfg)?;
            let rec = store.add(
                &a,
                ReferenceMeta {
                    name: name.into(),
                    provenance: args.get("--provenance").unwrap_or("not specified").into(),
                    trust_justification: args.get("--trust").unwrap_or("not specified").into(),
                    manufacturer: args.get("--manufacturer").map(Into::into),
                    product: args.get("--product").map(Into::into),
                    version: args.get("--version").map(Into::into),
                    build_configuration: args.get("--build").map(Into::into),
                },
                args.has("--force"),
            )?;
            println!("{}", to_json_pretty(&rec)?);
            eprintln!(
                "reference '{}' stored in {}",
                rec.name,
                store.root().display()
            );
            Ok(0)
        }
        "list" => {
            for r in store.list()? {
                println!(
                    "{}\t{}\t{}\t{}",
                    r.name, r.sha256, r.classification_path, r.provenance
                );
            }
            Ok(0)
        }
        "show" => {
            let (rec, _) = store.get(args.pos(2, "<NAME>")?)?;
            println!("{}", to_json_pretty(&rec)?);
            Ok(0)
        }
        other => Err(DgError::InvalidArgument(format!(
            "unknown reference subcommand '{other}'"
        ))),
    }
}

fn cmd_compare(args: &Args) -> Result<i32> {
    let cfg = analysis_config(args)?;
    let scoring = match args.get("--scoring") {
        Some(p) => ScoringConfig::load(Path::new(p))?,
        None => ScoringConfig::default(),
    };
    let intel_db: Option<ThreatIntelDb> = args
        .get("--intel")
        .map(|p| ThreatIntelDb::load(Path::new(p)))
        .transpose()?;
    let text = annotation_text(args)?;
    let ref_arg = args.pos(1, "<REFERENCE>")?;
    let (reference, trust) = if let Some(name) = ref_arg.strip_prefix("ref:") {
        let (rec, a) = Store::open(&args.store())?.get(name)?;
        (a, Some(rec.trust_info()))
    } else if Path::new(ref_arg).is_file() {
        (analysis::analyze_file(Path::new(ref_arg), &cfg)?, None)
    } else {
        let store = Store::open(&args.store())?;
        if !store.exists(ref_arg) {
            return Err(DgError::InvalidArgument(format!(
                "'{ref_arg}' is neither a file nor a stored reference"
            )));
        }
        let (rec, a) = store.get(ref_arg)?;
        (a, Some(rec.trust_info()))
    };
    let mut sample = analysis::analyze_file(Path::new(args.pos(2, "<SAMPLE>")?), &cfg)?;
    annotate(&mut sample, args, &text);
    let c = compare::compare(
        &reference,
        &sample,
        &CompareOptions {
            scoring: &scoring,
            intel: intel_db.as_ref(),
            reference_trust: trust,
        },
    );
    let out = if format_is_markdown(args, false)? {
        report::comparison_markdown(&c)
    } else {
        to_json_pretty(&c)?
    };
    emit(args, &out)?;
    eprintln!(
        "verdict: {} (structural: {}); composite {:.3}; structural {:.3} capability {:.3} interface {:.3} provenance {:.3} security {:.3} uncertainty {:.3}",
        c.verdict.category,
        c.verdict.structural_assessment,
        c.scores.composite,
        c.scores.structural,
        c.scores.capability,
        c.scores.interface,
        c.scores.provenance,
        c.scores.security,
        c.scores.uncertainty
    );
    if let Some(level) = args.get("--fail-on") {
        let threshold = match level {
            "anomalous" => 1,
            "concern" => 3,
            other => {
                return Err(DgError::InvalidArgument(format!(
                    "--fail-on must be anomalous or concern, got '{other}'"
                )));
            }
        };
        if verdict_rank(&c.verdict.category) >= threshold {
            return Ok(10);
        }
    }
    Ok(0)
}

fn cmd_report(args: &Args) -> Result<i32> {
    let p = Path::new(args.pos(1, "<JSON>")?);
    let text = read_text_bounded(p, 512 * 1024 * 1024)?;
    let v: serde_json::Value = serde_json::from_str(&text)?;
    let schema = v.get("schema").and_then(|s| s.as_str()).unwrap_or("");
    let md = format_is_markdown(args, true)?;
    let out = match schema {
        compare::COMPARISON_SCHEMA => {
            let c: Comparison = serde_json::from_value(v)?;
            if md {
                report::comparison_markdown(&c)
            } else {
                to_json_pretty(&c)?
            }
        }
        analysis::ANALYSIS_SCHEMA => {
            let a: Analysis = serde_json::from_value(v)?;
            if md {
                report::analysis_markdown(&a)
            } else {
                to_json_pretty(&a)?
            }
        }
        other => {
            return Err(DgError::Json(format!(
                "unsupported schema '{}'",
                drivergate::util::sanitize_str(other, 64)
            )));
        }
    };
    emit(args, &out)?;
    Ok(0)
}

fn cmd_intel(args: &Args) -> Result<i32> {
    match args.pos(1, "intel subcommand (import-loldrivers)")? {
        "import-loldrivers" => {
            let src = args.pos(2, "<FILE>")?;
            let out = args
                .get("--output")
                .ok_or_else(|| DgError::InvalidArgument("--output is required".into()))?;
            let name = Path::new(src)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let db = intel::import_loldrivers(
                &read_text_bounded(Path::new(src), 256 * 1024 * 1024)?,
                &name,
            )?;
            write_output(Path::new(out), to_json_pretty(&db)?.as_bytes())?;
            eprintln!("imported {} hash records into {out}", db.records.len());
            Ok(0)
        }
        other => Err(DgError::InvalidArgument(format!(
            "unknown intel subcommand '{other}'"
        ))),
    }
}

fn cmd_benchmark(args: &Args) -> Result<i32> {
    let fixtures = PathBuf::from(args.get("--fixtures").unwrap_or("fixtures/bin"));
    let out = PathBuf::from(args.get("--output-dir").unwrap_or("results"));
    let r = benchmark::run(&fixtures, &out)?;
    for e in &r.experiments {
        println!(
            "Experiment {} {:<45} {}",
            e.id,
            e.title,
            if e.passed { "PASS" } else { "FAIL" }
        );
    }
    println!(
        "{} / {} experiments met their expectation; results in {}",
        r.passed,
        r.total,
        out.display()
    );
    Ok(if r.passed == r.total { 0 } else { 11 })
}

fn run() -> Result<i32> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() || raw[0] == "--help" || raw[0] == "-h" || raw[0] == "help" {
        println!("{USAGE}");
        return Ok(if raw.is_empty() { 2 } else { 0 });
    }
    if raw[0] == "--version" || raw[0] == "-V" {
        println!("drivergate {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let args = Args::parse(raw)?;
    if args.has("--help") {
        println!("{USAGE}");
        return Ok(0);
    }
    match args.pos(0, "command")? {
        "analyze" => cmd_analyze(&args),
        "reference" => cmd_reference(&args),
        "compare" => cmd_compare(&args),
        "report" => cmd_report(&args),
        "intel" => cmd_intel(&args),
        "check" => {
            let cfg = analysis_config(&args)?;
            let found = Path::new(args.pos(1, "<FILE>")?);
            let lang = match args.get("--lang") {
                None => drivergate::plain::Lang::En,
                Some(l) => drivergate::plain::Lang::parse(l).ok_or_else(|| {
                    DgError::InvalidArgument(format!("unknown language '{l}' (en|uk)"))
                })?,
            };
            let r = match args.get("--original") {
                Some(o) => drivergate::plain::compare_files(
                    Path::new(o),
                    found,
                    &cfg,
                    &ScoringConfig::default(),
                    lang,
                ),
                None => drivergate::plain::check_file(found, &cfg, lang),
            };
            emit(&args, &to_json_pretty(&r)?)?;
            Ok(0)
        }
        "templates" => {
            println!("{}", to_json_pretty(&classify::TEMPLATES)?);
            Ok(0)
        }
        "benchmark" => cmd_benchmark(&args),
        other => Err(DgError::InvalidArgument(format!(
            "unknown command '{other}' (see --help)"
        ))),
    }
}

fn main() {
    let code = match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error [{}]: {e}", e.kind());
            if e.exit_code() == 2 {
                eprintln!("run 'drivergate --help' for usage");
            }
            e.exit_code()
        }
    };
    std::process::exit(code);
}
