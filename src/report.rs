//! Human-readable Markdown reports. All binary- or provider-derived text is
//! escaped so that it renders as inert data.

use crate::analysis::Analysis;
use crate::compare::Comparison;
use crate::util::{MARKDOWN_MARKER, sanitize_str};
use std::fmt::Write;

/// Escapes Markdown/HTML metacharacters in untrusted text.
pub fn md(s: &str) -> String {
    let clean = sanitize_str(s, 400);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '\\' | '\u{60}' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '!' | '~' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

fn code(s: &str) -> String {
    format!(
        "<code>{}</code>",
        sanitize_str(s, 200)
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('|', "&#124;")
    )
}

fn header(out: &mut String, title: &str) {
    let _ = writeln!(out, "{MARKDOWN_MARKER}\n# {title}\n");
    let _ = writeln!(
        out,
        "> Experimental static-analysis proof of concept. Conclusions are qualified review guidance, not statements that a driver is safe or malicious. Nothing was executed.\n"
    );
}

fn short(s: &str) -> &str {
    &s[..16.min(s.len())]
}

pub fn comparison_markdown(c: &Comparison) -> String {
    let mut o = String::new();
    header(&mut o, "DriverGate comparison report");
    let v = &c.verdict;
    let _ = writeln!(o, "## 1. Review disposition\n");
    let _ = writeln!(o, "- **Category:** {}", code(&v.category));
    let _ = writeln!(
        o,
        "- **Structural assessment (ignoring threat intel):** {}",
        code(&v.structural_assessment)
    );
    if !v.qualifiers.is_empty() {
        let _ = writeln!(
            o,
            "- **Qualifiers:** {}",
            v.qualifiers
                .iter()
                .map(|q| md(q))
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
    let _ = writeln!(o, "- **Recommended disposition:** {}", md(&v.disposition));
    let _ = writeln!(
        o,
        "- **Composite score:** {:.3} (uncalibrated; not a probability)",
        c.scores.composite
    );
    for r in &v.rationale {
        let _ = writeln!(o, "- Rationale: {}", md(r));
    }

    let _ = writeln!(o, "\n## 2. Binary identity\n");
    let _ = writeln!(o, "| | Reference | Sample |\n|---|---|---|");
    let (r, s) = (&c.reference, &c.sample);
    let rows: [(&str, String, String); 9] = [
        ("SHA-256", code(&r.sha256), code(&s.sha256)),
        ("Size (bytes)", r.size.to_string(), s.size.to_string()),
        ("Architecture", md(&r.architecture), md(&s.architecture)),
        (
            "Canonical digest (prefix)",
            code(short(&r.canonical_digest)),
            code(short(&s.canonical_digest)),
        ),
        (
            "Functions (canonical)",
            r.functions.to_string(),
            s.functions.to_string(),
        ),
        ("Imports", r.imports.to_string(), s.imports.to_string()),
        (
            "Signature blob present",
            r.signature_blob_present.to_string(),
            s.signature_blob_present.to_string(),
        ),
        (
            "Header checksum valid",
            r.checksum_valid.to_string(),
            s.checksum_valid.to_string(),
        ),
        (
            "Source",
            md(r.source_path.as_deref().unwrap_or("-")),
            md(s.source_path.as_deref().unwrap_or("-")),
        ),
    ];
    for (k, a, b) in rows {
        let _ = writeln!(o, "| {k} | {a} | {b} |");
    }
    let _ = writeln!(o, "\nIdentical binary: {}", c.identical_binary);

    let _ = writeln!(o, "\n## 3. Analysis toolchain\n");
    let _ = writeln!(
        o,
        "- DriverGate {}; matching: {}",
        md(&c.provenance.tool_version),
        md(&c.provenance.matching)
    );
    let _ = writeln!(
        o,
        "- Analysis config hash {}; scoring config hash {}",
        code(short(&c.provenance.analysis_config_hash)),
        code(short(&c.provenance.scoring_config_hash))
    );

    let _ = writeln!(o, "\n## 4. Driver classification\n");
    let cl = &c.classification;
    let _ = writeln!(
        o,
        "- Reference: {}\n- Sample: {}\n- Compatible: **{}**; template: {} ({})",
        code(&cl.reference_path),
        code(&cl.sample_path),
        cl.compatible,
        code(cl.template.as_deref().unwrap_or("none")),
        md(cl.template_maturity.as_deref().unwrap_or("-"))
    );
    for m in &cl.mismatches {
        let _ = writeln!(o, "- Mismatch: {}", md(m));
    }

    let _ = writeln!(o, "\n## 5. Reference identity and trust\n");
    match &r.trust {
        Some(t) => {
            let _ = writeln!(
                o,
                "- Name: {}\n- Provenance (operator-supplied): {}\n- Trust justification (operator-supplied): {}",
                code(&t.name),
                md(&t.provenance),
                md(&t.trust_justification)
            );
            let _ = writeln!(
                o,
                "- Manufacturer / product / version: {} / {} / {}",
                md(t.manufacturer.as_deref().unwrap_or("unknown")),
                md(t.product.as_deref().unwrap_or("unknown")),
                md(t.version.as_deref().unwrap_or("unknown"))
            );
        }
        None => {
            let _ = writeln!(
                o,
                "- Reference supplied as a file, not from the reference store; no trust metadata recorded."
            );
        }
    }
    let _ = writeln!(
        o,
        "- Trust in a reference does not imply it is free of vulnerabilities."
    );

    let _ = writeln!(o, "\n## 6. Analysis coverage\n");
    for n in &c.coverage_notes {
        let _ = writeln!(o, "- {}", md(n));
    }
    let _ = writeln!(
        o,
        "- Annotations: reference {}; sample {}",
        md(&r.annotations),
        md(&s.annotations)
    );

    let _ = writeln!(
        o,
        "\n## 7. Known-threat intelligence (separate from structural analysis)\n"
    );
    let ti = &c.threat_intel;
    let _ = writeln!(
        o,
        "- Checked: {}; database: {}; records: {}",
        ti.checked,
        md(ti.database.as_deref().unwrap_or("-")),
        ti.records_in_database
    );
    for m in &ti.matches {
        let _ = writeln!(
            o,
            "- Match: {} — {} (source: {}, synthetic: {})",
            code(&m.classification),
            md(&m.label),
            md(&m.source),
            m.synthetic
        );
    }
    let _ = writeln!(o, "- {}", md(&ti.note));

    let _ = writeln!(o, "\n## 8. Findings\n");
    if c.findings.is_empty() {
        let _ = writeln!(o, "No findings.");
    }
    for f in &c.findings {
        let _ = writeln!(o, "### {} [{}] {}\n", f.id, f.severity, md(&f.title));
        let _ = writeln!(o, "- **Observed:** {}", md(&f.observation));
        let _ = writeln!(o, "- **Why it matters:** {}", md(&f.why_it_matters));
        if !f.evidence.is_empty() {
            let ev: Vec<String> = f.evidence.iter().take(12).map(|e| code(e)).collect();
            let more = if f.evidence.len() > 12 {
                format!(" (+{} more)", f.evidence.len() - 12)
            } else {
                String::new()
            };
            let _ = writeln!(o, "- **Evidence:** {}{more}", ev.join(", "));
        }
        let _ = writeln!(o);
    }

    let _ = writeln!(o, "## 9. Structural differences\n");
    let mt = &c.metrics;
    let _ = writeln!(
        o,
        "Functions: reference {}, sample {}; matched {} (identical normalised code {}, identical raw bytes {}, changed {}, uncertain {}); added {}; removed {}.\n",
        mt.reference_functions,
        mt.sample_functions,
        mt.matched,
        mt.identical_fingerprint_matches,
        mt.identical_raw_byte_matches,
        mt.changed_matches,
        mt.uncertain_matches,
        mt.added_functions,
        mt.removed_functions
    );
    if !c.matches.is_empty() {
        let _ = writeln!(
            o,
            "| Reference | Sample | Method | Certainty | Similarity | Differences |\n|---|---|---|---|---|---|"
        );
        for m in &c.matches {
            let diff = if m.identical {
                "identical".to_string()
            } else {
                md(&m.differences.join("; "))
            };
            let _ = writeln!(
                o,
                "| {} @{:#x} | {} @{:#x} | {} | {} | {:.3} | {} |",
                code(&m.reference),
                m.reference_rva,
                code(&m.sample),
                m.sample_rva,
                m.method,
                m.certainty,
                m.similarity,
                diff
            );
        }
    }
    for (title, list) in [
        ("Added functions (sample only)", &c.added_functions),
        ("Removed functions (reference only)", &c.removed_functions),
    ] {
        if !list.is_empty() {
            let _ = writeln!(o, "\n**{title}:**\n");
            for u in list {
                let _ = writeln!(
                    o,
                    "- {} @{:#x}: {} instructions, roles [{}], imports [{}]",
                    code(&u.stable_id),
                    u.rva,
                    u.instructions,
                    md(&u.roles.join(", ")),
                    md(&u.import_calls.join(", "))
                );
            }
        }
    }
    if !c.call_graph_changes.is_empty() {
        let _ = writeln!(o, "\n**Call-graph changes:**\n");
        for e in &c.call_graph_changes {
            let _ = writeln!(
                o,
                "- {} {} -> {} ({}; {})",
                e.change,
                code(&e.from),
                code(&e.to),
                e.certainty,
                md(&e.note)
            );
        }
    }

    let _ = writeln!(o, "\n## 10. Capability differences\n");
    if c.capabilities.is_empty() {
        let _ = writeln!(o, "No capability differences.");
    }
    for cap in &c.capabilities {
        let _ = writeln!(
            o,
            "- {} {} ({}{})",
            cap.change,
            code(&cap.id),
            cap.sensitivity.as_str(),
            if cap.unexpected_for_template {
                ", unexpected for template"
            } else {
                ""
            }
        );
    }

    let _ = writeln!(o, "\n## 11. Interface differences\n");
    let _ = writeln!(o, "- Imports added: {}", md(&c.imports.added.join(", ")));
    let _ = writeln!(
        o,
        "- Imports removed: {}",
        md(&c.imports.removed.join(", "))
    );
    let _ = writeln!(
        o,
        "- Exports added/removed: {} / {}",
        md(&c.exports.added.join(", ")),
        md(&c.exports.removed.join(", "))
    );
    for d in &c.dispatch_changes {
        let _ = writeln!(
            o,
            "- Dispatch: {} {} ({})",
            md(&d.major),
            d.change,
            md(&d.detail)
        );
    }
    let _ = writeln!(
        o,
        "- IOCTL codes added/removed: {} / {}",
        md(&c.ioctl_codes.added.join(", ")),
        md(&c.ioctl_codes.removed.join(", "))
    );
    let _ = writeln!(
        o,
        "- Privileged instruction categories added/removed: {} / {}",
        md(&c.security_instruction_changes.added.join(", ")),
        md(&c.security_instruction_changes.removed.join(", "))
    );

    let _ = writeln!(o, "\n## 12. Component scores\n");
    let _ = writeln!(
        o,
        "| Component | Value | Formula | Inputs |\n|---|---|---|---|"
    );
    for sc in &c.scores.components {
        let _ = writeln!(
            o,
            "| {} | {:.3} | {} | {} |",
            sc.name,
            sc.value,
            md(&sc.formula),
            md(&sc.inputs)
        );
    }
    let w = &c.provenance.scoring.weights;
    let t = &c.provenance.scoring.thresholds;
    let _ = writeln!(
        o,
        "\nComposite = {:.2}·structural + {:.2}·capability + {:.2}·interface + {:.2}·provenance + {:.2}·security = **{:.3}**.",
        w.structural, w.capability, w.interface, w.provenance, w.security, c.scores.composite
    );
    let _ = writeln!(
        o,
        "Thresholds: anomalous composite {:.2}, anomalous structural {:.2}, security concern {:.2}, insufficient uncertainty {:.2}. {}",
        t.anomalous_composite,
        t.anomalous_structural,
        t.security_concern,
        t.insufficient_uncertainty,
        md(&c.scores.notice)
    );

    let _ = writeln!(o, "\n## 13. Uncertainty and limitations\n");
    let _ = writeln!(o, "- Uncertainty component: {:.3}", c.scores.uncertainty);
    for l in &c.limitations {
        let _ = writeln!(o, "- {}", md(l));
    }
    o
}

pub fn analysis_markdown(a: &Analysis) -> String {
    let mut o = String::new();
    header(&mut o, "DriverGate analysis report");
    let e = &a.evidence;
    let c = &a.canonical;
    let _ = writeln!(o, "## Binary identity\n");
    let _ = writeln!(
        o,
        "- SHA-256: {}\n- Size: {} bytes; format {}; machine {}; subsystem {}",
        code(&e.sha256),
        e.size,
        md(&e.format),
        md(&e.header.machine_name),
        md(&e.header.subsystem_name)
    );
    let _ = writeln!(
        o,
        "- Entry RVA {:#x}; image base {:#x}; checksum valid: {}",
        e.header.entry_rva, e.header.image_base, e.header.checksum_valid
    );
    let _ = writeln!(o, "- Signature: {}", md(&e.signature.note));
    let _ = writeln!(o, "- Canonical digest: {}", code(&c.digest));
    let _ = writeln!(o, "\n## Toolchain\n");
    let _ = writeln!(
        o,
        "- DriverGate {}; backends: {}; config hash {}",
        md(&a.provenance.tool_version),
        md(&a.provenance.backends.join(", ")),
        code(short(&a.provenance.config_hash))
    );
    let _ = writeln!(o, "\n## Classification\n");
    if let Some(cl) = &c.classification {
        for (k, v) in [
            ("Execution mode", &cl.execution_mode),
            ("Framework", &cl.framework),
            ("Architectural role", &cl.architectural_role),
            ("Functional category", &cl.functional_category),
            ("Manufacturer", &cl.manufacturer),
        ] {
            let _ = writeln!(
                o,
                "- {k}: {} (confidence {}; basis: {})",
                code(&v.value),
                v.confidence,
                md(&v.basis.join(", "))
            );
        }
        let _ = writeln!(
            o,
            "- Template: {}",
            code(cl.template.as_deref().unwrap_or("none"))
        );
    }
    let t = &a.template_check;
    let _ = writeln!(
        o,
        "- Template conformance: {}; missing required roles [{}]; missing expected roles [{}]; unexpected capabilities [{}]",
        t.conforms,
        md(&t.missing_required_roles.join(", ")),
        md(&t.missing_expected_roles.join(", ")),
        md(&t.unexpected_capabilities_present.join(", "))
    );
    let _ = writeln!(o, "\n## Coverage\n");
    let cv = &c.coverage;
    let _ = writeln!(
        o,
        "- Disassembly supported: {}; functions {}; decoded {}‰ of non-padding executable bytes; unresolved indirect calls {} / jumps {}; truncated functions {}",
        cv.disassembly_supported,
        cv.functions,
        cv.decoded_permille,
        cv.unresolved_indirect_calls,
        cv.unresolved_indirect_jumps,
        cv.truncated_functions
    );
    for (k, n) in &c.unresolved_by_kind {
        let _ = writeln!(o, "- Unresolved {}: {}", md(k), n);
    }
    let _ = writeln!(
        o,
        "\n## Functions\n\n| Stable id | RVA | Instr | Blocks | Roles | Imports called |\n|---|---|---|---|---|---|"
    );
    for f in &c.functions {
        let roles: Vec<String> = f
            .roles
            .iter()
            .map(|r| format!("{} ({})", r.role, r.confidence))
            .collect();
        let mut imps = f.features.import_calls.clone();
        imps.dedup();
        let _ = writeln!(
            o,
            "| {} | {:#x} | {} | {} | {} | {} |",
            code(&f.stable_id),
            f.original_rva,
            f.features.instructions,
            f.features.blocks,
            md(&roles.join(", ")),
            md(&imps.join(", "))
        );
    }
    let _ = writeln!(o, "\n## Dispatch interface\n");
    for d in &c.dispatch.entries {
        let _ = writeln!(o, "- {} -> {}", d.name, code(&d.handler));
    }
    let _ = writeln!(
        o,
        "- Unload: {}; AddDevice candidate: {}",
        code(c.dispatch.unload.as_deref().unwrap_or("none")),
        code(c.dispatch.add_device_candidate.as_deref().unwrap_or("none"))
    );
    for i in &c.dispatch.ioctl_codes {
        let _ = writeln!(
            o,
            "- IOCTL {} (device {:#06x}, function {:#05x}, {}, {})",
            code(&i.value),
            i.device_type,
            i.function,
            i.method,
            i.access
        );
    }
    let _ = writeln!(o, "\n## Capabilities\n");
    for cap in &c.capabilities {
        let _ = writeln!(
            o,
            "- {} ({}): {}",
            code(&cap.id),
            cap.sensitivity.as_str(),
            md(&cap.description)
        );
    }
    let _ = writeln!(
        o,
        "\n## Semantic annotations (interpretations, not facts)\n"
    );
    let (acc, fl, rej) = a.annotations.counts();
    let _ = writeln!(
        o,
        "- Provider {} status {}: {acc} accepted, {fl} flagged, {rej} rejected. {}",
        md(&a.annotations.provider),
        md(&a.annotations.status),
        md(&a.annotations.notice)
    );
    for v in &a.annotations.annotations {
        let x = &v.annotation;
        let _ = writeln!(
            o,
            "- [{}] {} {} = {} (confidence {:.2}; uncertainty: {}){}",
            v.status,
            code(&x.target),
            x.kind,
            md(&x.value),
            x.confidence,
            md(&x.uncertainty),
            if v.flags.is_empty() {
                String::new()
            } else {
                format!(" — flags: {}", md(&v.flags.join("; ")))
            }
        );
    }
    for r in &a.annotations.rejected {
        let _ = writeln!(o, "- [rejected #{}] {}", r.index, md(&r.reasons.join("; ")));
    }
    for err in &a.annotations.errors {
        let _ = writeln!(o, "- [error] {}", md(err));
    }
    let _ = writeln!(o, "\n## Warnings and limitations\n");
    for w in &e.warnings {
        let _ = writeln!(o, "- Warning: {}", md(w));
    }
    for l in &a.limitations {
        let _ = writeln!(o, "- {}", md(l));
    }
    o
}

#[cfg(test)]
mod tests {
    #[test]
    fn escapes_markdown_and_html() {
        let s = super::md("<script>|\u{60}x\u{60}|[link](http://a) # \u{1b}");
        assert!(!s.contains("<script>"));
        assert!(s.contains("\\<script\\>"));
        assert!(!s.contains('\u{1b}'));
    }
}
