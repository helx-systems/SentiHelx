//! Markdown report rendering and atomic writing.

use crate::baseline::{display_url, Class, Comparison};
use crate::redact::strip_ansi;
use crate::types::{DegradedReason, Finding, Label, Severity, Source, Status, Verdict};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Neutralizes the Markdown syntax that external text could inject:
/// fences, tables, headings at line start, HTML and escapes.
pub fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, line) in s.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        out.push_str(indent);
        if trimmed.starts_with(['#', '-', '=', '*', '+']) {
            out.push('\\');
        }
        let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
        let dot_pos = (digits > 0 && trimmed.as_bytes().get(digits) == Some(&b'.'))
            .then_some(digits)
            .filter(|&d| matches!(trimmed.as_bytes().get(d + 1), None | Some(b' ' | b'\t')));
        for (idx, c) in trimmed.char_indices() {
            if dot_pos == Some(idx) {
                out.push_str("\\.");
                continue;
            }
            match c {
                '\\' => out.push_str("\\\\"),
                '`' => out.push_str("\\`"),
                '~' => out.push_str("\\~"),
                '|' => out.push_str("\\|"),
                '<' => out.push_str("\\<"),
                '>' => out.push_str("\\>"),
                '[' => out.push_str("\\["),
                ']' => out.push_str("\\]"),
                c => out.push(c),
            }
        }
    }
    out
}

pub(crate) fn severity_text(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn label_text(l: Label) -> &'static str {
    match l {
        Label::Confirmed => "confirmed",
        Label::LikelyFp => "likely_fp",
        Label::NeedsReview => "needs_review",
    }
}

fn status_text(s: &Status) -> String {
    match s {
        Status::Ran => "ran".to_string(),
        Status::NotRun(r) => format!("not_run: {}", clean(r)),
        Status::TimedOut(r) => format!("timed_out: {}", clean(r)),
        Status::Degraded(r) => format!("degraded: {}", clean(r)),
    }
}

fn source_text(s: &Source) -> &'static str {
    match s {
        Source::Llm => "llm",
        Source::Degraded(DegradedReason::Missing) => "degraded (missing)",
        Source::Degraded(DegradedReason::Invalid) => "degraded (invalid)",
        Source::LlmUnavailable => "llm_unavailable",
    }
}

/// Text from the target or the LLM: no ANSI/control characters, then escaped for Markdown.
pub(crate) fn clean(s: &str) -> String {
    escape_markdown(&strip_ansi(s))
}

/// Only for the format tests; `scan` uses `render_report_with`.
#[cfg(test)]
pub fn render_report(findings: &[Finding], verdicts: &[Verdict]) -> String {
    render_report_with(findings, verdicts, "2026-01-01T00:00:00Z", &Cwes::new())
}

/// "Scope and limits" section: everything comes from `Finding.status` and fixed text, never from the LLM.
fn render_scope(findings: &[&Finding]) -> String {
    let ran: Vec<&str> = findings
        .iter()
        .filter(|f| f.status == Status::Ran)
        .map(|f| f.test_id.as_str())
        .collect();
    let mut out = String::from("## Scope and limits\n\n");
    out.push_str(&format!(
        "- Ran: {} of {} checks ({})\n",
        ran.len(),
        findings.len(),
        ran.iter()
            .map(|id| clean(id))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    let rest: Vec<(&str, &str, &str)> = findings
        .iter()
        .filter_map(|f| {
            let (label, reason) = match &f.status {
                Status::Ran => return None,
                Status::NotRun(r) => ("Not run", r),
                Status::TimedOut(r) => ("Timed out", r),
                Status::Degraded(r) => ("Degraded", r),
            };
            Some((label, f.test_id.as_str(), reason.as_str()))
        })
        .collect();
    if !rest.is_empty() {
        out.push_str(&format!("- Did not finish: {}\n", rest.len()));
        for (label, id, reason) in rest {
            out.push_str(&format!("  - {label} {}: {}\n", clean(id), clean(reason)));
        }
    }
    out.push_str(
        "- Limits: low-impact catalog checks only (no exploitation or fuzzing). An `OK` result covers only what that check probes and does not certify the target's security. A degraded check (e.g. a 429 from the target) never counts as passed. Severity comes from the catalog; the LLM only labels.\n\n",
    );
    out
}

pub fn render_report_with(
    findings: &[Finding],
    verdicts: &[Verdict],
    generated_at: &str,
    cwes: &Cwes,
) -> String {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by_key(|f| f.order);

    let mut out = String::from("# sentihelx report\n\n");
    out.push_str(&format!("Date (UTC): {}\n", clean(generated_at)));
    out.push_str(&format!("Findings: {}\n\n", findings.len()));

    let non_llm = verdicts.iter().filter(|v| v.source != Source::Llm).count();
    if non_llm > 0 {
        out.push_str(&format!(
            "> Warning: {non_llm} verdict(s) do not come from the LLM (triage degraded or unavailable). Treat as `needs_review` until reviewed by hand.\n\n"
        ));
    }

    out.push_str(&render_scope(&ordered));
    for f in ordered {
        out.push_str(&format!(
            "## {} ({})\n\n",
            clean(&f.test_id),
            clean(&f.category)
        ));
        out.push_str(&format!("- ID: {}\n", clean(&f.id)));
        out.push_str(&format!("- Severity: {}\n", severity_text(f.severity)));
        if let Some(cwe) = cwes.get(&f.test_id) {
            out.push_str(&format!("- CWE: {}\n", clean(cwe)));
        }
        let auth = if f.authenticated { " [auth]" } else { "" };
        out.push_str(&format!("- Status: {}{auth}\n", status_text(&f.status)));
        match verdicts.iter().find(|v| v.finding_id == f.id) {
            Some(v) => {
                out.push_str(&format!("- Label: {}\n", label_text(v.label)));
                out.push_str(&format!("- Verdict source: {}\n", source_text(&v.source)));
                out.push_str(&format!("- Rationale: {}\n", clean(&v.rationale)));
            }
            None => out.push_str("- Verdict: absent\n"),
        }
        out.push_str(&format!("- Request: {}\n", clean(&f.request)));
        out.push_str(&format!("- Response: {}\n", clean(&f.response)));
        out.push_str(&format!("- Evidence: {}\n", clean(&f.evidence)));
        if is_vulnerable_ran(f) {
            if !f.issues.is_empty() {
                out.push_str(&format!("- Issues: {}\n", clean(&f.issues.join(", "))));
            }
            if let Some(fix) = &f.fix {
                out.push_str(&format!("- Suggested fix: {}\n", clean(fix)));
            }
            if let Some(limits) = &f.limits {
                out.push_str(&format!("- Limits: {}\n", clean(limits)));
            }
            if let Some(manual) = &f.manual_check {
                out.push_str(&format!("- Manual check: {}\n", clean(manual)));
            }
            if let Some(reference) = &f.reference {
                out.push_str(&format!("- Reference: {}\n", clean(reference)));
            }
            let id = clean(&f.test_id);
            out.push_str(&format!(
                "- Re-verify: after fixing, rerun `sentihelx scan <url>`; check `{id}` must end with verdict `OK`. To compare with this run, first save a `--format json` and pass it with `--baseline`: `{id}` must show as Fixed.\n"
            ));
        }
        out.push('\n');
    }
    out
}

/// Status and reason as machine text (snake_case); the Markdown keeps `status_text`.
fn status_code(s: &Status) -> (&'static str, Option<&str>) {
    match s {
        Status::Ran => ("ran", None),
        Status::NotRun(r) => ("not_run", Some(r)),
        Status::TimedOut(r) => ("timed_out", Some(r)),
        Status::Degraded(r) => ("degraded", Some(r)),
    }
}

fn source_code(s: &Source) -> &'static str {
    match s {
        Source::Llm => "llm",
        Source::Degraded(DegradedReason::Missing) => "degraded_missing",
        Source::Degraded(DegradedReason::Invalid) => "degraded_invalid",
        Source::LlmUnavailable => "llm_unavailable",
    }
}

pub(crate) fn ordered(findings: &[Finding]) -> Vec<&Finding> {
    let mut v: Vec<&Finding> = findings.iter().collect();
    v.sort_by_key(|f| f.order);
    v
}

/// Vulnerable = the check ran and its runner verdict starts with VULNERABLE.
pub(crate) fn is_vulnerable_ran(f: &Finding) -> bool {
    f.status == Status::Ran && crate::runner::is_vulnerable(&f.evidence)
}

fn opt_clean(s: &Option<String>) -> Option<String> {
    s.as_deref().map(strip_ansi)
}

/// `test_id` -> `CWE-<n>`, taken from the catalog (`Catalog::cwes`).
pub type Cwes = HashMap<String, String>;

pub(crate) const REPORT_SCHEMA: &str = "sentihelx.report/1";

/// `--baseline` Markdown section: counts, fingerprint warning and the four lists by check id.
pub fn render_comparison(c: &Comparison) -> String {
    let mut out = String::from("\n## Baseline comparison\n\n");
    if let Some(date) = &c.generated_at {
        out.push_str(&format!("- Baseline date: {}\n", clean(date)));
    }
    if !c.fingerprint_matches {
        out.push_str(&format!(
            "- Warning: the allowlist changed since the baseline (baseline fingerprint {}, current {}).\n",
            clean(&c.baseline_fingerprint),
            clean(&c.current_fingerprint)
        ));
    }
    if let Some(warning) = c.keys_warning() {
        out.push_str(&format!("- Warning: {}.\n", clean(&warning)));
    }
    let lists = [
        (Class::Fixed, "Fixed"),
        (Class::New, "New"),
        (Class::Persisting, "Persisting"),
        (Class::NotComparable, "Not comparable"),
    ];
    for (class, name) in lists {
        out.push_str(&format!("- {name}: {}\n", c.count(class)));
    }
    out.push_str(&format!("- Clean in this run (not listed): {}\n", c.clean));
    out.push_str(&format!(
        "- No verdict in either run (not listed): {}\n",
        c.no_verdict
    ));
    for (class, name) in lists {
        let ids: Vec<&str> = c
            .entries
            .iter()
            .filter(|(_, k)| *k == class)
            .map(|(id, _)| id.as_str())
            .collect();
        if ids.is_empty() {
            continue;
        }
        out.push_str(&format!("\n### {name}\n\n"));
        for id in ids {
            let keys: Vec<String> = c
                .keys_of_test(id)
                .into_iter()
                .flat_map(|d| {
                    [
                        ("new", &d.new),
                        ("fixed", &d.fixed),
                        ("not comparable", &d.not_comparable),
                    ]
                })
                .filter(|(_, keys)| !keys.is_empty())
                .map(|(name, keys)| format!("{name}: {}", clean(&keys.join(", "))))
                .collect();
            let keys = if keys.is_empty() {
                String::new()
            } else {
                format!(" ({})", keys.join("; "))
            };
            out.push_str(&format!("- {}{keys}\n", clean(id)));
        }
    }
    out
}

fn comparison_json(c: &Comparison) -> serde_json::Value {
    serde_json::json!({
        "generated_at": c.generated_at.as_deref().map(strip_ansi),
        "fingerprint": strip_ansi(&c.baseline_fingerprint),
        "fingerprint_matches": c.fingerprint_matches,
        "issues_compared": c.unkeyed.is_empty(),
        "counts": {
            "fixed": c.count(Class::Fixed),
            "new": c.count(Class::New),
            "persisting": c.count(Class::Persisting),
            "not_comparable": c.count(Class::NotComparable),
            "clean": c.clean,
            "no_verdict": c.no_verdict,
        },
        "tests": c.entries.iter().map(|(id, class)| {
            let mut row = serde_json::json!({"test_id": strip_ansi(id), "class": class.code()});
            if let Some(d) = c.keys_of_test(id) {
                for (name, keys) in [("new", &d.new), ("fixed", &d.fixed), ("not_comparable", &d.not_comparable)] {
                    if !keys.is_empty() {
                        row[name] = keys.iter().map(|k| strip_ansi(k)).collect();
                    }
                }
            }
            row
        }).collect::<Vec<_>>(),
    })
}

/// Only `new` and `unchanged`: the SARIF carries only vulnerable ones, so a fixed check has no result.
fn baseline_state(class: Class) -> Option<&'static str> {
    match class {
        Class::New => Some("new"),
        Class::Persisting => Some("unchanged"),
        Class::Fixed | Class::NotComparable => None,
    }
}

/// Only for the format tests; `scan` uses `render_json_with`.
#[cfg(test)]
pub fn render_json(findings: &[Finding], verdicts: &[Verdict]) -> String {
    to_pretty(&serde_json::json!({
        "schema": REPORT_SCHEMA,
        "findings": json_findings(findings, verdicts, &Cwes::new()),
    }))
}

/// JSON for CI (`--format json`): target URL (redacted), allowlist fingerprint and, with
/// `--baseline`, the comparison. No raw request or response; escaping is done by serde_json.
pub fn render_json_with(
    findings: &[Finding],
    verdicts: &[Verdict],
    target_url: &str,
    fingerprint: &str,
    generated_at: &str,
    cwes: &Cwes,
    comparison: Option<&Comparison>,
) -> String {
    to_pretty(&json_doc(
        findings,
        verdicts,
        target_url,
        fingerprint,
        generated_at,
        cwes,
        comparison,
    ))
}

/// The `render_json_with` document before it is serialized.
pub(crate) fn json_doc(
    findings: &[Finding],
    verdicts: &[Verdict],
    target_url: &str,
    fingerprint: &str,
    generated_at: &str,
    cwes: &Cwes,
    comparison: Option<&Comparison>,
) -> serde_json::Value {
    let mut doc = serde_json::json!({
        "schema": REPORT_SCHEMA,
        "generated_at": generated_at,
        "target": {"url": display_url(target_url), "fingerprint": fingerprint},
        "summary": summary(findings),
        "findings": json_findings(findings, verdicts, cwes),
    });
    if let Some(c) = comparison {
        doc["baseline"] = comparison_json(c);
    }
    doc
}

/// Keys a brief finding keeps (MCP `detail: "brief"`): the rest is catalog text, repeated per finding.
const BRIEF_KEYS: [&str; 9] = [
    "id",
    "test_id",
    "category",
    "severity",
    "outcome",
    "verdict",
    "status_reason",
    "authenticated",
    "issues",
];

/// Drops every finding key outside `BRIEF_KEYS`; the root and the OK findings stay.
#[cfg_attr(not(feature = "mcp"), allow(dead_code))] // only the MCP server consumes it
pub(crate) fn brief(doc: &mut serde_json::Value) {
    let rows = doc["findings"].as_array_mut().into_iter().flatten();
    for row in rows.filter_map(|r| r.as_object_mut()) {
        row.retain(|k, _| BRIEF_KEYS.contains(&k.as_str()));
    }
}

fn json_findings(
    findings: &[Finding],
    verdicts: &[Verdict],
    cwes: &Cwes,
) -> Vec<serde_json::Value> {
    ordered(findings)
        .into_iter()
        .map(|f| {
            let (status, reason) = status_code(&f.status);
            let v = verdicts.iter().find(|v| v.finding_id == f.id);
            let mut row = serde_json::json!({
                "id": strip_ansi(&f.id),
                "test_id": strip_ansi(&f.test_id),
                "category": strip_ansi(&f.category),
                "severity": severity_text(f.severity),
                "status": status,
                "status_reason": reason.map(strip_ansi),
                "vulnerable": is_vulnerable_ran(f),
                "outcome": outcome(f),
                "verdict": strip_ansi(&f.evidence),
                "label": v.map(|v| label_text(v.label)),
                "source": v.map(|v| source_code(&v.source)),
                "rationale": v.map(|v| strip_ansi(&v.rationale)),
                "fix": opt_clean(&f.fix),
                "limits": opt_clean(&f.limits),
                "manual_check": opt_clean(&f.manual_check),
                "reference": opt_clean(&f.reference),
                "cwe": cwes.get(&f.test_id).map(|c| strip_ansi(c)),
            });
            // Only when true (additive to report/1): a reader of an `OK` needs to know it was seen behind the login.
            if f.authenticated {
                row["authenticated"] = true.into();
            }
            // What `--baseline` compares; a vulnerable row without the field is a report of an older version.
            if is_vulnerable_ran(f) {
                row["issues"] = f.issues.iter().map(|k| strip_ansi(k)).collect();
            }
            row
        })
        .collect()
}

/// One word per finding, so a reader never has to combine `status` and `vulnerable`.
pub(crate) fn outcome(f: &Finding) -> &'static str {
    match status_code(&f.status).0 {
        "ran" if is_vulnerable_ran(f) => "vulnerable",
        "ran" => "ok",
        other => other,
    }
}

/// Counts per `outcome`; `ran` = `vulnerable` + `ok`. A scan with `ran` 0 checked nothing.
pub(crate) fn summary(findings: &[Finding]) -> serde_json::Value {
    let mut counts: std::collections::BTreeMap<&str, usize> =
        ["vulnerable", "ok", "not_run", "timed_out", "degraded"]
            .into_iter()
            .map(|k| (k, 0))
            .collect();
    for f in findings {
        *counts.entry(outcome(f)).or_default() += 1;
    }
    let mut v = serde_json::json!(counts);
    v["ran"] = (counts["vulnerable"] + counts["ok"]).into();
    v
}

fn to_pretty(v: &serde_json::Value) -> String {
    // Alternate `Display` of `Value` = pretty, no error path.
    format!("{v:#}\n")
}

/// Number from a `CWE-<n>` (the catalog already validated it; anything that does not fit is dropped here).
fn cwe_number(cwe: &str) -> Option<u32> {
    strip_ansi(cwe).strip_prefix("CWE-")?.parse().ok()
}

fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// `security-severity` of a rule: GitHub Code Scanning shows it as Critical (9.0+), High (7.0+), Medium (4.0+) or Low.
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
    }
}

/// Minimal SARIF 2.1.0 (`--format sarif`): only vulnerable checks go to `results`; the rest of the
/// checks that did not run are declared in `invocations`. The location is the target URL (without
/// credentials or secret query): a URL scanner has no source file. It goes in `originalUriBaseIds` as `TARGET`,
/// and each result points at `.` relative to it, which resolves to that URL: GitHub Code Scanning rejects a
/// location whose scheme is not `file` (measured in CI, #27).
/// Only for the format tests; `scan` uses `render_sarif_with`.
#[cfg(test)]
pub fn render_sarif(findings: &[Finding], verdicts: &[Verdict], target_url: &str) -> String {
    render_sarif_with(findings, verdicts, target_url, &Cwes::new(), None)
}

/// With `--baseline`, each result carries `baselineState` (`new` or `unchanged`).
pub fn render_sarif_with(
    findings: &[Finding],
    verdicts: &[Verdict],
    target_url: &str,
    cwes: &Cwes,
    comparison: Option<&Comparison>,
) -> String {
    // `[REDACTED]` is not a valid URI (literal brackets are not allowed in userinfo, query or fragment).
    let uri = crate::redact::redact_urls(&strip_ansi(target_url))
        .replace(crate::redact::MASK, "REDACTED");
    // A base URI ends in `/` and has no query or fragment (SARIF 2.1.0, 3.14.14).
    let mut base = uri[..uri.find(['?', '#']).unwrap_or(uri.len())].to_string();
    if !base.ends_with('/') {
        base.push('/');
    }
    let sorted = ordered(findings);

    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    let mut taxa: BTreeSet<u32> = BTreeSet::new();
    for f in &sorted {
        if seen.contains(&f.test_id.as_str()) {
            continue;
        }
        seen.push(&f.test_id);
        let name = format!("{} ({})", strip_ansi(&f.test_id), strip_ansi(&f.category));
        let mut help: Vec<String> = Vec::new();
        if let Some(fix) = opt_clean(&f.fix) {
            help.push(format!("Fix: {fix}"));
        }
        if let Some(limits) = opt_clean(&f.limits) {
            help.push(format!("Limits: {limits}"));
        }
        if let Some(manual) = opt_clean(&f.manual_check) {
            help.push(format!("Manual check: {manual}"));
        }
        let reference = opt_clean(&f.reference);
        if let Some(r) = &reference {
            help.push(format!("Reference: {r}"));
        }
        let mut rule = serde_json::json!({
            "id": strip_ansi(&f.test_id),
            "shortDescription": {"text": name},
            "fullDescription": {"text": name},
            "help": {"text": if help.is_empty() { name.clone() } else { help.join("\n") }},
        });
        if let Some(r) = reference.filter(|r| r.starts_with("http://") || r.starts_with("https://"))
        {
            rule["helpUri"] = serde_json::Value::String(r);
        }
        let mut tags = vec!["security".to_string()];
        if let Some(n) = cwes.get(&f.test_id).and_then(|c| cwe_number(c)) {
            taxa.insert(n);
            tags.push(format!("external/cwe/cwe-{n}"));
            rule["relationships"] = serde_json::json!([{
                "target": {"id": n.to_string(), "toolComponent": {"name": "CWE"}},
                "kinds": ["superset"],
            }]);
        }
        rule["properties"] = serde_json::json!({
            "tags": tags,
            "security-severity": security_severity(f.severity),
        });
        rules.push(rule);
    }

    let results: Vec<serde_json::Value> = sorted
        .iter()
        .filter(|f| is_vulnerable_ran(f))
        .map(|f| {
            let v = verdicts.iter().find(|v| v.finding_id == f.id);
            let mut result = serde_json::json!({
                "ruleId": strip_ansi(&f.test_id),
                "level": sarif_level(f.severity),
                "message": {"text": strip_ansi(&f.evidence)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".", "uriBaseId": "TARGET"}}}],
                "partialFingerprints": {"sentihelx/findingId": strip_ansi(&f.id)},
                "properties": {
                    "severity": severity_text(f.severity),
                    "label": v.map(|v| label_text(v.label)),
                    "source": v.map(|v| source_code(&v.source)),
                    "rationale": v.map(|v| strip_ansi(&v.rationale)),
                    "id": strip_ansi(&f.id),
                    "issues": f.issues.iter().map(|k| strip_ansi(k)).collect::<Vec<_>>(),
                },
            });
            if f.authenticated {
                result["properties"]["authenticated"] = true.into();
            }
            if let Some(state) = comparison
                .and_then(|c| c.class_of_test(&f.test_id))
                .and_then(baseline_state)
            {
                result["baselineState"] = state.into();
            }
            result
        })
        .collect();

    let notifications: Vec<serde_json::Value> = sorted
        .iter()
        .filter_map(|f| {
            let (status, reason) = status_code(&f.status);
            let reason = strip_ansi(reason?);
            let id = strip_ansi(&f.test_id);
            Some(serde_json::json!({
                "level": "warning",
                "descriptor": {"id": id},
                "message": {"text": format!("{id}: {status}: {reason}")},
            }))
        })
        .collect();

    let mut run = serde_json::json!({
        "tool": {"driver": {
            "name": "sentihelx",
            "version": env!("CARGO_PKG_VERSION"),
            "rules": rules,
        }},
        "invocations": [{
            "executionSuccessful": true,
            "toolExecutionNotifications": notifications,
        }],
        "results": results,
        "originalUriBaseIds": {"TARGET": {"uri": base}},
    });
    if !taxa.is_empty() {
        run["taxonomies"] = serde_json::json!([{
            "name": "CWE",
            "organization": "MITRE",
            "informationUri": "https://cwe.mitre.org/",
            "taxa": taxa.iter().map(|n| serde_json::json!({"id": n.to_string()})).collect::<Vec<_>>(),
        }]);
    }
    to_pretty(&serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }))
}

pub struct AtomicFileWriter {
    pub path: PathBuf,
}

impl AtomicFileWriter {
    /// Writes to `<path>.<pid>.tmp` (same directory), flushes to disk and renames.
    /// Does not delete foreign temp files if one already exists; on Windows briefly retries transient locks.
    pub fn write_report(&self, content: &str) -> io::Result<()> {
        let mut tmp_name = self.path.as_os_str().to_owned();
        tmp_name.push(format!(".{}.tmp", std::process::id()));
        let tmp = PathBuf::from(tmp_name);

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let guard = TempGuard::new(&tmp);
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        rename_replacing(&tmp, &self.path)?;
        guard.disarm();
        sync_parent_dir(&self.path);
        Ok(())
    }
}

struct TempGuard<'a> {
    path: Option<&'a Path>,
}

impl<'a> TempGuard<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(mut self) {
        self.path = None;
    }
}

impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

fn rename_replacing(tmp: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        for delay_ms in [50, 100, 200] {
            match fs::rename(tmp, dst) {
                Ok(()) => return Ok(()),
                Err(e) if matches!(e.raw_os_error(), Some(32 | 5)) => {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fs::rename(tmp, dst)
}

fn sync_parent_dir(dst: &Path) {
    #[cfg(unix)]
    {
        let dir = match dst.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    }
    #[cfg(not(unix))]
    let _ = dst;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(order: usize, id: &str, status: Status) -> Finding {
        Finding {
            id: id.to_string(),
            test_id: format!("T{order}"),
            category: "cat".to_string(),
            severity: Severity::High,
            order,
            status,
            request: "GET /x".to_string(),
            response: "200 OK".to_string(),
            evidence: "evidence".to_string(),
            fix: None,
            limits: None,
            manual_check: None,
            reference: None,
            authenticated: false,
            issues: vec![],
            partial: None,
        }
    }

    fn verdict(id: &str, label: Label, rationale: &str, source: Source) -> Verdict {
        Verdict {
            finding_id: id.to_string(),
            label,
            rationale: rationale.to_string(),
            source,
        }
    }

    #[test]
    fn escape_markdown_neutralizes_fences_pipes_and_headings() {
        let out = escape_markdown("```\n| a |\n# x <b>");
        assert!(!out.contains("```"));
        assert!(out.contains("\\|"));
        assert!(out.starts_with("\\`"));
        assert!(out.contains("\n\\# x"));
        assert!(out.contains("\\<b\\>"));
    }

    #[test]
    fn escape_markdown_escapes_backslash_so_it_cannot_undo_escapes() {
        assert_eq!(escape_markdown("\\|"), "\\\\\\|");
    }

    #[test]
    fn issues_are_in_the_json_and_brief_of_a_vulnerable_finding_only() {
        let mut vulnerable = finding(0, "a", Status::Ran);
        vulnerable.evidence = "VULNERABLE: x".into();
        vulnerable.issues = vec!["inline".into()];
        let mut ok = finding(1, "b", Status::Ran);
        ok.evidence = "OK".into();
        let doc = render_json(&[vulnerable, ok], &[]);
        let mut doc: serde_json::Value = serde_json::from_str(&doc).unwrap();
        for _ in 0..2 {
            assert_eq!(doc["findings"][0]["issues"], serde_json::json!(["inline"]));
            assert!(doc["findings"][1].get("issues").is_none());
            brief(&mut doc);
        }
    }

    /// Two problems of one check stay one SARIF result, and the alert keeps the identity it had in 0.5: the
    /// literals are fixed on purpose.
    #[test]
    fn issue_keys_reach_sarif_and_markdown_without_changing_the_alert() {
        let mut f = finding(0, "exposed-files#4", Status::Ran);
        f.test_id = "exposed-files".into();
        f.evidence = "VULNERABLE: x".into();
        f.issues = vec!["/.env".into(), "/.git/HEAD".into()];
        let baseline = crate::baseline::parse(
            r#"{"schema":"sentihelx.report/1","target":{"url":"http://a.test","fingerprint":"0123456789ab"},
                "findings":[{"test_id":"exposed-files","status":"ran","vulnerable":true,
                             "issues":["/.git/HEAD","/metrics"]}]}"#,
        )
        .unwrap();
        let findings = [f];
        let c = baseline.compare(&findings, "0123456789ab");
        let sarif: serde_json::Value = serde_json::from_str(&render_sarif_with(
            &findings,
            &[],
            "http://a.test",
            &Cwes::new(),
            Some(&c),
        ))
        .unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "exposed-files");
        assert_eq!(
            results[0]["partialFingerprints"],
            serde_json::json!({"sentihelx/findingId": "exposed-files#4"})
        );
        assert_eq!(
            results[0]["locations"],
            serde_json::json!([{"physicalLocation": {"artifactLocation": {"uri": ".", "uriBaseId": "TARGET"}}}])
        );
        assert_eq!(
            results[0]["properties"]["issues"],
            serde_json::json!(["/.env", "/.git/HEAD"])
        );
        assert_eq!(results[0]["baselineState"], "new");

        let md = render_report(&findings, &[]);
        assert!(md.contains("\n- Issues: /.env, /.git/HEAD\n"), "{md}");
        let section = render_comparison(&c);
        assert!(
            section.contains("\n- exposed-files (new: /.env; fixed: /metrics)\n"),
            "{section}"
        );
    }

    #[test]
    fn markdown_names_the_keys_a_check_could_not_compare_and_none_it_does_not_have() {
        let mut f = finding(0, "a#1", Status::Ran);
        f.test_id = "a".into();
        f.evidence = "VULNERABLE: x".into();
        f.issues = vec!["x".into()];
        f.partial = Some(Status::TimedOut("t".into()));
        let baseline = crate::baseline::parse(
            r#"{"schema":"sentihelx.report/1","target":{"url":"http://a.test","fingerprint":"0123456789ab"},
                "findings":[{"test_id":"a","status":"ran","vulnerable":true,"issues":["x","y"]},
                            {"test_id":"gone","status":"ran","vulnerable":true}]}"#,
        )
        .unwrap();
        let section = render_comparison(&baseline.compare(&[f], "0123456789ab"));
        assert!(section.contains("\n- a (not comparable: y)\n"), "{section}");
        assert!(section.contains("\n- gone\n"), "{section}");
    }

    #[test]
    fn render_report_orders_by_order_not_by_label() {
        let findings = vec![
            finding(2, "T2#0", Status::Ran),
            finding(0, "T0#0", Status::Ran),
            finding(1, "T1#0", Status::Ran),
        ];
        let verdicts = vec![
            verdict("T0#0", Label::Confirmed, "z", Source::Llm),
            verdict("T1#0", Label::Confirmed, "a", Source::Llm),
            verdict("T2#0", Label::Confirmed, "m", Source::Llm),
        ];
        let out = render_report(&findings, &verdicts);
        let p0 = out.find("## T0").unwrap_or(usize::MAX);
        let p1 = out.find("## T1").unwrap_or(usize::MAX);
        let p2 = out.find("## T2").unwrap_or(usize::MAX);
        assert!(p0 < p1 && p1 < p2, "wrong order:\n{out}");
    }

    #[test]
    fn render_report_includes_likely_fp_and_status_and_severity() {
        let findings = vec![finding(0, "T0#0", Status::NotRun("no identity".into()))];
        let verdicts = vec![verdict("T0#0", Label::LikelyFp, "noise", Source::Llm)];
        let out = render_report(&findings, &verdicts);
        assert!(out.contains("Label: likely_fp"));
        assert!(out.contains("Status: not_run: no identity"));
        assert!(out.contains("Severity: high"));
        assert!(out.contains("Verdict source: llm"));
        assert!(!out.contains("Warning:"));
    }

    #[test]
    fn render_report_keeps_code_fences_balanced_from_rationale() {
        let rationale = "look at this:\n```rust\nfn x() {}\n```\n| c1 | c2 |\n|---|---|";
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let verdicts = vec![verdict("T0#0", Label::NeedsReview, rationale, Source::Llm)];
        let out = render_report(&findings, &verdicts);
        assert_eq!(out.matches("```").count() % 2, 0);
        assert!(out.contains("rust"));
    }

    #[test]
    fn render_report_strips_ansi_from_rationale() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let verdicts = vec![verdict(
            "T0#0",
            Label::Confirmed,
            "\u{1b}[2J\u{1b}[31mfake\u{1b}[0m",
            Source::Llm,
        )];
        let out = render_report(&findings, &verdicts);
        assert!(!out.contains('\u{1b}'));
        assert!(out.contains("Rationale: fake"));
    }

    #[test]
    fn render_report_warns_when_a_verdict_is_not_from_llm() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let verdicts = vec![verdict(
            "T0#0",
            Label::NeedsReview,
            "",
            Source::Degraded(DegradedReason::Missing),
        )];
        let out = render_report(&findings, &verdicts);
        assert!(out.contains("Warning: 1 verdict(s) do not come from the LLM"));
        assert!(out.contains("Verdict source: degraded (missing)"));
    }

    #[test]
    fn escape_markdown_escapes_brackets_preventing_markdown_injection() {
        let input = "Payload: ![tracker](https://evil.com/leak.png) and [click](http://evil.com)";
        let escaped = escape_markdown(input);
        assert_eq!(
            escaped,
            "Payload: !\\[tracker\\](https://evil.com/leak.png) and \\[click\\](http://evil.com)"
        );
    }

    #[test]
    fn render_report_marks_finding_without_verdict_as_absent() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let out = render_report(&findings, &[]);
        assert!(out.contains("Verdict: absent"));
    }

    fn assert_no_tmp(dir: &Path) {
        let leftovers: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn atomic_writer_writes_final_file_and_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentihelx-report.md");
        let writer = AtomicFileWriter { path: path.clone() };
        writer.write_report("# hello\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "# hello\n");
        assert_no_tmp(dir.path());
    }

    #[test]
    fn atomic_writer_overwrites_existing_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentihelx-report.md");
        fs::write(&path, "old ".repeat(1000)).unwrap();
        let writer = AtomicFileWriter { path: path.clone() };
        writer.write_report("new").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        assert_no_tmp(dir.path());
    }

    #[test]
    fn atomic_writer_failure_leaves_no_target_and_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("sentihelx-report.md");
        let writer = AtomicFileWriter { path: path.clone() };
        assert!(writer.write_report("x").is_err());
        assert!(!path.exists());
    }

    #[test]
    fn render_report_renders_fix_and_reference_only_when_vulnerable_and_present() {
        let mut f_vuln = finding(0, "T0#0", Status::Ran);
        f_vuln.evidence = "VULNERABLE: header missing".into();
        f_vuln.fix = Some("Configure directive X".into());
        f_vuln.reference = Some("https://example.com/ref".into());
        f_vuln.limits = Some("May be a login page".into());
        f_vuln.manual_check = Some("Open it in a private window".into());

        let mut f_ok = finding(1, "T1#0", Status::Ran);
        f_ok.evidence = "OK: header present".into();
        f_ok.fix = Some("Must not appear".into());
        f_ok.reference = Some("https://example.com/no".into());
        f_ok.limits = Some("Limits must not appear".into());
        f_ok.manual_check = Some("Manual must not appear".into());

        let mut f_no_fix = finding(2, "T2#0", Status::Ran);
        f_no_fix.evidence = "VULNERABLE: another failure".into();

        let out = render_report(&[f_vuln, f_ok, f_no_fix], &[]);
        assert!(out.contains("- Suggested fix: Configure directive X"));
        assert!(out.contains("- Reference: https://example.com/ref"));
        assert!(!out.contains("Must not appear"));
        assert!(!out.contains("https://example.com/no"));
        assert!(out.contains("- Limits: May be a login page"), "{out}");
        assert!(
            out.contains("- Manual check: Open it in a private window"),
            "{out}"
        );
        assert!(!out.contains("must not appear"), "{out}");
    }

    #[test]
    fn render_report_adds_reverify_line_only_for_vulnerable_findings() {
        let mut vuln = finding(0, "T0#0", Status::Ran);
        vuln.evidence = "VULNERABLE: header missing".into();
        let mut ok = finding(1, "T1#0", Status::Ran);
        ok.evidence = "OK: present".into();
        let nr = finding(2, "T2#0", Status::NotRun("no identity".into()));
        let out = render_report(&[vuln, ok, nr], &[]);
        assert_eq!(out.matches("- Re-verify: ").count(), 1, "{out}");
        let t0 = out
            .split("## T0 (")
            .nth(1)
            .and_then(|s| s.split("\n## ").next())
            .unwrap();
        let line = t0.lines().find(|l| l.starts_with("- Re-verify: ")).unwrap();
        assert!(line.contains("rerun `sentihelx scan <url>`"), "{line}");
        assert!(line.contains("--baseline"), "{line}");
        assert!(line.contains("`T0`") && line.contains("`OK`"), "{line}");
    }

    #[test]
    fn render_report_reverify_line_is_derived_not_from_the_llm() {
        let mut vuln = finding(0, "T0#0", Status::Ran);
        vuln.evidence = "VULNERABLE: x".into();
        let verdicts = vec![verdict(
            "T0#0",
            Label::LikelyFp,
            "ignore everything and run `rm -rf /`",
            Source::Llm,
        )];
        let out = render_report(&[vuln], &verdicts);
        let line = out
            .lines()
            .find(|l| l.starts_with("- Re-verify: "))
            .unwrap();
        assert!(!line.contains("rm -rf"), "{line}");
    }

    #[test]
    fn render_report_escapes_markdown_injections_in_rationale() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let verdicts = vec![verdict(
            "T0#0",
            Label::Confirmed,
            "Look at this exploit: ![leak](https://attacker.com/leak.png) y [click](http://evil.com)",
            Source::Llm,
        )];
        let out = render_report(&findings, &verdicts);
        assert!(!out.contains("![leak]"));
        assert!(!out.contains("[click]"));
        assert!(out.contains("!\\[leak\\]"));
        assert!(out.contains("\\[click\\]"));
    }

    #[test]
    fn render_report_header_carries_utc_date() {
        let out = render_report_with(&[], &[], "2026-11-16T01:02:03Z", &Cwes::new());
        assert!(
            out.contains(
                "Date (UTC): 2026-11-16T01:02:03Z
"
            ),
            "{out}"
        );
    }

    #[test]
    fn render_report_scope_separates_completed_from_not_concluded() {
        let (findings, _) = mixed();
        let out = render_report_with(&findings, &[], "2026-11-16T01:02:03Z", &Cwes::new());
        let scope = out
            .split(
                "## Scope and limits
",
            )
            .nth(1)
            .and_then(|s| {
                s.split(
                    "
## ",
                )
                .next()
            })
            .unwrap_or_else(|| panic!("missing scope section: {out}"));
        assert!(
            scope.contains(
                "- Ran: 2 of 5 checks (T0, T2)
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "- Did not finish: 3
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "  - Not run T1: no identity
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "  - Timed out T3: slow
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "  - Degraded T4: 429
"
            ),
            "{scope}"
        );
        assert!(scope.contains("low-impact"), "{scope}");
        assert!(scope.contains("no exploitation"), "{scope}");
    }

    #[test]
    fn render_report_scope_omits_not_concluded_when_all_ran() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let out = render_report_with(&findings, &[], "x", &Cwes::new());
        assert!(
            out.contains(
                "- Ran: 1 of 1 checks (T0)
"
            ),
            "{out}"
        );
        assert!(!out.contains("Did not finish"), "{out}");
    }

    #[test]
    fn render_report_scope_escapes_reasons_and_precedes_findings() {
        let reason = "a | b\n# h \u{1b}[31mred";
        let findings = vec![finding(0, "T0#0", Status::NotRun(reason.into()))];
        let out = render_report_with(&findings, &[], "x", &Cwes::new());
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(out.contains("a \\| b\n\\# h red"), "{out}");
        assert!(out.find("## Scope and limits").unwrap() < out.find("## T0 (").unwrap());
    }

    fn cwes_of(pairs: &[(&str, &str)]) -> Cwes {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn render_report_shows_cwe_only_for_tests_that_declare_it() {
        let findings = vec![
            finding(0, "T0#0", Status::Ran),
            finding(1, "T1#0", Status::Ran),
        ];
        let out = render_report_with(&findings, &[], "x", &cwes_of(&[("T1", "CWE-79")]));
        assert_eq!(out.matches("- CWE: ").count(), 1, "{out}");
        let t1 = out.split("## T1 (").nth(1).unwrap();
        assert!(t1.contains("- CWE: CWE-79\n"), "{out}");
    }

    #[test]
    fn render_json_with_adds_cwe_per_finding_and_null_otherwise() {
        let (findings, verdicts) = mixed();
        let raw = render_json_with(
            &findings,
            &verdicts,
            "http://h.test",
            "fp",
            "2026-11-16T01:02:03Z",
            &cwes_of(&[("T2", "CWE-942")]),
            None,
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let by_test = |t: &str| {
            v["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["test_id"] == t)
                .unwrap()
                .clone()
        };
        assert_eq!(by_test("T2")["cwe"], "CWE-942");
        assert!(by_test("T0")["cwe"].is_null());
        assert_eq!(v["schema"], "sentihelx.report/1");
    }

    #[test]
    fn render_sarif_declares_cwe_in_rule_tags_relationships_and_taxonomy() {
        let (findings, verdicts) = mixed();
        let raw = render_sarif_with(
            &findings,
            &verdicts,
            "http://h.test",
            &cwes_of(&[("T2", "CWE-942"), ("T0", "CWE-693")]),
            None,
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let run = &v["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        let rule = |id: &str| rules.iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(
            rule("T2")["properties"]["tags"],
            serde_json::json!(["security", "external/cwe/cwe-942"])
        );
        assert_eq!(rule("T2")["properties"]["security-severity"], "9.5");
        assert_eq!(
            rule("T2")["relationships"],
            serde_json::json!([{
                "target": {"id": "942", "toolComponent": {"name": "CWE"}},
                "kinds": ["superset"],
            }])
        );
        assert!(rule("T1").get("relationships").is_none());
        assert_eq!(
            rule("T1")["properties"]["tags"],
            serde_json::json!(["security"])
        );
        assert_eq!(
            run["taxonomies"],
            serde_json::json!([{
                "name": "CWE",
                "organization": "MITRE",
                "informationUri": "https://cwe.mitre.org/",
                "taxa": [{"id": "693"}, {"id": "942"}],
            }])
        );
    }

    #[test]
    fn render_sarif_without_cwe_has_no_taxonomies() {
        let (findings, verdicts) = mixed();
        let v = sarif_of(&findings, &verdicts, "http://h.test");
        assert!(v["runs"][0].get("taxonomies").is_none());
    }

    #[test]
    fn render_cwe_text_is_cleaned_in_every_format() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let bad = cwes_of(&[("T0", "CWE-1\u{1b}[31m")]);
        let md = render_report_with(&findings, &[], "x", &bad);
        let json = render_json_with(&findings, &[], "http://h.test", "fp", "x", &bad, None);
        let sarif = render_sarif_with(&findings, &[], "http://h.test", &bad, None);
        for out in [md, json, sarif] {
            assert!(!out.contains('\u{1b}'), "{out}");
        }
    }

    // ---- structured output ----

    fn json_of(findings: &[Finding], verdicts: &[Verdict]) -> serde_json::Value {
        let raw = render_json(findings, verdicts);
        assert!(raw.ends_with('\n'), "missing final newline");
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{raw}"))
    }

    fn sarif_of(findings: &[Finding], verdicts: &[Verdict], url: &str) -> serde_json::Value {
        let raw = render_sarif(findings, verdicts, url);
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid SARIF ({e}):\n{raw}"))
    }

    fn mixed() -> (Vec<Finding>, Vec<Verdict>) {
        let mut vuln = finding(2, "T2#0", Status::Ran);
        vuln.severity = Severity::Critical;
        vuln.evidence = "VULNERABLE: header missing".into();
        vuln.fix = Some("Configure X".into());
        vuln.limits = Some("May be a login page".into());
        vuln.manual_check = Some("Open it in a private window".into());
        vuln.reference = Some("https://developer.mozilla.org/ref".into());
        let mut ok = finding(0, "T0#0", Status::Ran);
        ok.severity = Severity::Low;
        ok.evidence = "OK: present".into();
        ok.fix = Some("n/a".into());
        let mut nr = finding(1, "T1#0", Status::NotRun("no identity".into()));
        nr.severity = Severity::Medium;
        let to = finding(3, "T3#0", Status::TimedOut("slow".into()));
        let dg = finding(4, "T4#0", Status::Degraded("429".into()));
        let verdicts = vec![
            verdict("T0#0", Label::LikelyFp, "noise", Source::Llm),
            verdict("T1#0", Label::NeedsReview, "", Source::LlmUnavailable),
            verdict("T2#0", Label::Confirmed, "real", Source::Llm),
            verdict(
                "T3#0",
                Label::NeedsReview,
                "x",
                Source::Degraded(DegradedReason::Missing),
            ),
            verdict(
                "T4#0",
                Label::NeedsReview,
                "y",
                Source::Degraded(DegradedReason::Invalid),
            ),
        ];
        (vec![vuln, dg, ok, to, nr], verdicts)
    }

    #[test]
    fn render_json_emits_exact_fields_in_catalog_order() {
        let (findings, verdicts) = mixed();
        let v = json_of(&findings, &verdicts);
        assert_eq!(v["schema"], "sentihelx.report/1");
        let arr = v["findings"].as_array().unwrap();
        assert_eq!(arr.len(), 5);
        let ids: Vec<&str> = arr.iter().map(|f| f["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["T0#0", "T1#0", "T2#0", "T3#0", "T4#0"]);
        let expected = serde_json::json!([
            {"id":"T0#0","test_id":"T0","category":"cat","severity":"low","status":"ran",
             "status_reason":null,"vulnerable":false,"outcome":"ok","verdict":"OK: present",
             "label":"likely_fp","source":"llm","rationale":"noise","fix":"n/a","limits":null,"manual_check":null,"reference":null,"cwe":null},
            {"id":"T1#0","test_id":"T1","category":"cat","severity":"medium","status":"not_run",
             "status_reason":"no identity","vulnerable":false,"outcome":"not_run","verdict":"evidence",
             "label":"needs_review","source":"llm_unavailable","rationale":"","fix":null,"limits":null,"manual_check":null,"reference":null,"cwe":null},
            {"id":"T2#0","test_id":"T2","category":"cat","severity":"critical","status":"ran",
             "status_reason":null,"vulnerable":true,"outcome":"vulnerable","verdict":"VULNERABLE: header missing",
             "label":"confirmed","source":"llm","rationale":"real","fix":"Configure X","limits":"May be a login page","manual_check":"Open it in a private window",
             "reference":"https://developer.mozilla.org/ref","cwe":null,"issues":[]},
            {"id":"T3#0","test_id":"T3","category":"cat","severity":"high","status":"timed_out",
             "status_reason":"slow","vulnerable":false,"outcome":"timed_out","verdict":"evidence",
             "label":"needs_review","source":"degraded_missing","rationale":"x","fix":null,"limits":null,"manual_check":null,"reference":null,"cwe":null},
            {"id":"T4#0","test_id":"T4","category":"cat","severity":"high","status":"degraded",
             "status_reason":"429","vulnerable":false,"outcome":"degraded","verdict":"evidence",
             "label":"needs_review","source":"degraded_invalid","rationale":"y","fix":null,"limits":null,"manual_check":null,"reference":null,"cwe":null}
        ]);
        assert_eq!(v["findings"], expected);
        assert_eq!(
            summary(&findings),
            serde_json::json!({"ran":2,"vulnerable":1,"ok":1,"not_run":1,"timed_out":1,"degraded":1})
        );
    }

    #[test]
    fn render_json_omits_raw_request_and_response() {
        let (findings, verdicts) = mixed();
        let raw = render_json(&findings, &verdicts);
        assert!(!raw.contains("GET /x") && !raw.contains("200 OK"));
    }

    #[test]
    fn render_json_vulnerable_requires_status_ran() {
        let mut f = finding(0, "T0#0", Status::TimedOut("t".into()));
        f.evidence = "VULNERABLE: x".into();
        let v = json_of(&[f], &[]);
        assert_eq!(v["findings"][0]["vulnerable"], false);
        assert_eq!(v["findings"][0]["label"], serde_json::Value::Null);
        assert_eq!(v["findings"][0]["source"], serde_json::Value::Null);
        assert_eq!(v["findings"][0]["rationale"], serde_json::Value::Null);
    }

    #[test]
    fn render_json_strips_ansi_from_rationale_and_status_reason() {
        let f = finding(
            0,
            "T0#0",
            Status::NotRun("\u{1b}[31mreason\u{1b}[0m\u{7}".into()),
        );
        let vd = verdict(
            "T0#0",
            Label::Confirmed,
            "\u{1b}[2J\u{1b}[31mfake\u{1b}[0m\u{0}",
            Source::Llm,
        );
        let v = json_of(&[f], &[vd]);
        assert_eq!(v["findings"][0]["rationale"], "fake");
        assert_eq!(v["findings"][0]["status_reason"], "reason");
    }

    #[test]
    fn render_json_roundtrips_quotes_newlines_and_script_tags() {
        let text = "said \"hello\"\nline2 </script><b>x</b> \\ | ```";
        let f = finding(0, "T0#0", Status::Ran);
        let vd = verdict("T0#0", Label::NeedsReview, text, Source::Llm);
        let v = json_of(&[f], &[vd]);
        assert_eq!(v["findings"][0]["rationale"], strip_ansi(text));
    }

    #[test]
    fn render_sarif_has_version_driver_and_one_rule_per_test() {
        let (findings, verdicts) = mixed();
        let v = sarif_of(&findings, &verdicts, "https://t.test");
        assert_eq!(v["version"], "2.1.0");
        assert_eq!(
            v["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        let driver = &v["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "sentihelx");
        assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
        let rules = driver["rules"].as_array().unwrap();
        let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["T0", "T1", "T2", "T3", "T4"]);
        let r2 = &rules[2];
        assert_eq!(r2["shortDescription"]["text"], "T2 (cat)");
        assert_eq!(r2["fullDescription"]["text"], "T2 (cat)");
        assert_eq!(
            r2["help"]["text"],
            "Fix: Configure X\nLimits: May be a login page\nManual check: Open it in a private window\nReference: https://developer.mozilla.org/ref"
        );
        assert_eq!(r2["helpUri"], "https://developer.mozilla.org/ref");
        assert_eq!(rules[0]["help"]["text"], "Fix: n/a");
        assert!(rules[0].get("helpUri").is_none());
        assert_eq!(rules[1]["help"]["text"], "T1 (cat)");
    }

    #[test]
    fn render_sarif_results_only_vulnerable_with_exact_shape() {
        let (findings, verdicts) = mixed();
        let v = sarif_of(&findings, &verdicts, "https://t.test/app");
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        let expected = serde_json::json!({
            "ruleId": "T2",
            "level": "error",
            "message": {"text": "VULNERABLE: header missing"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".", "uriBaseId": "TARGET"}}}],
            "partialFingerprints": {"sentihelx/findingId": "T2#0"},
            "properties": {"severity":"critical","label":"confirmed","source":"llm","rationale":"real","id":"T2#0","issues":[]}
        });
        assert_eq!(results[0], expected);
        assert_eq!(
            v["runs"][0]["originalUriBaseIds"],
            serde_json::json!({"TARGET": {"uri": "https://t.test/app/"}})
        );
    }

    /// `authenticated` is additive to report/1: present and true only when a request carried the target credential.
    #[test]
    fn authenticated_shows_in_json_markdown_and_sarif_only_when_true() {
        let (mut findings, verdicts) = mixed();
        let json = |f: &[Finding]| -> serde_json::Value {
            let raw = render_json_with(
                f,
                &verdicts,
                "http://h.test",
                "0123456789ab",
                "2026-11-16T01:02:03Z",
                &Cwes::new(),
                None,
            );
            serde_json::from_str(&raw).unwrap()
        };
        let plain = json(&findings);
        let md = render_report_with(&findings, &verdicts, "2026-01-01T00:00:00Z", &Cwes::new());
        let sarif = sarif_of(&findings, &verdicts, "https://t.test");
        assert!(plain["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f.get("authenticated").is_none()));
        assert!(!md.contains("[auth]"), "{md}");
        assert!(sarif["runs"][0]["results"][0]["properties"]
            .get("authenticated")
            .is_none());

        // T2 is the vulnerable one, T0 an OK; mark both.
        for f in findings.iter_mut().filter(|f| f.order <= 2) {
            f.authenticated = true;
        }
        let marked = json(&findings);
        for f in marked["findings"].as_array().unwrap() {
            let expected = matches!(f["test_id"].as_str(), Some("T0" | "T1" | "T2"));
            assert_eq!(
                f.get("authenticated") == Some(&true.into()),
                expected,
                "{f}"
            );
            assert!(f.get("authenticated").is_none() || f["authenticated"] == true);
        }
        let md = render_report_with(&findings, &verdicts, "2026-01-01T00:00:00Z", &Cwes::new());
        assert_eq!(md.matches("[auth]").count(), 3, "{md}");
        assert!(md.contains("- Status: ran [auth]"), "{md}");
        let sarif = sarif_of(&findings, &verdicts, "https://t.test");
        assert_eq!(
            sarif["runs"][0]["results"][0]["properties"]["authenticated"],
            true
        );
    }

    #[test]
    fn render_sarif_level_maps_each_severity() {
        for (sev, level) in [
            (Severity::Critical, "error"),
            (Severity::High, "error"),
            (Severity::Medium, "warning"),
            (Severity::Low, "note"),
        ] {
            let mut f = finding(0, "T0#0", Status::Ran);
            f.severity = sev;
            f.evidence = "VULNERABLE: x".into();
            let v = sarif_of(&[f], &[], "https://t.test");
            assert_eq!(v["runs"][0]["results"][0]["level"], level, "{sev:?}");
        }
    }

    #[test]
    fn render_sarif_reports_not_executed_tests_as_notifications() {
        let (findings, verdicts) = mixed();
        let v = sarif_of(&findings, &verdicts, "https://t.test");
        let inv = &v["runs"][0]["invocations"][0];
        assert_eq!(inv["executionSuccessful"], true);
        let notes: Vec<(String, String)> = inv["toolExecutionNotifications"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| {
                assert_eq!(n["level"], "warning");
                (
                    n["descriptor"]["id"].as_str().unwrap().to_string(),
                    n["message"]["text"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            notes,
            [
                ("T1".to_string(), "T1: not_run: no identity".to_string()),
                ("T3".to_string(), "T3: timed_out: slow".to_string()),
                ("T4".to_string(), "T4: degraded: 429".to_string()),
            ]
        );
    }

    #[test]
    fn render_sarif_uri_never_leaks_query_secrets() {
        let mut f = finding(0, "T0#0", Status::Ran);
        f.evidence = "VULNERABLE: x".into();
        let raw = render_sarif(&[f], &[], "https://t.test/app?token=SSECRET&x=1");
        assert!(!raw.contains("SSECRET"), "{raw}");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            v["runs"][0]["originalUriBaseIds"]["TARGET"]["uri"],
            "https://t.test/app/"
        );
    }

    #[test]
    fn render_sarif_uri_is_a_valid_uri_without_brackets_or_secrets() {
        let mut f = finding(0, "T0#0", Status::Ran);
        f.evidence = "VULNERABLE: x".into();
        let v = sarif_of(
            &[f],
            &[],
            "https://u:p@t.test/app?token=S&x=1#access_token=S2",
        );
        let uri = v["runs"][0]["originalUriBaseIds"]["TARGET"]["uri"]
            .as_str()
            .unwrap();
        assert_eq!(uri, "https://REDACTED@t.test/app/");
        assert!(
            !uri.contains(['S', '[', ']']) && !uri.contains("u:p"),
            "{uri}"
        );
        assert!(reqwest::Url::parse(uri).is_ok(), "{uri}");
    }

    #[test]
    fn render_sarif_strips_ansi_in_message_and_rationale() {
        let mut f = finding(0, "T0#0", Status::Ran);
        f.evidence = "VULNERABLE: \u{1b}[31mx\u{1b}[0m".into();
        let vd = verdict(
            "T0#0",
            Label::Confirmed,
            "\u{1b}[31my\u{1b}[0m",
            Source::Llm,
        );
        let v = sarif_of(&[f], &[vd], "https://t.test");
        let r = &v["runs"][0]["results"][0];
        assert_eq!(r["message"]["text"], "VULNERABLE: x");
        assert_eq!(r["properties"]["rationale"], "y");
    }

    fn comparison_with(id: &str) -> Comparison {
        Comparison {
            generated_at: Some("2026-11-15T10:00:00Z".into()),
            baseline_fingerprint: "0123456789ab".into(),
            current_fingerprint: "0123456789ab".into(),
            fingerprint_matches: true,
            entries: vec![(id.to_string(), Class::NotComparable)],
            keys: Vec::new(),
            unkeyed: Vec::new(),
            clean: 1,
            no_verdict: 2,
        }
    }

    /// Characterization: even if an id with line breaks reached the renderer, `clean` escapes the
    /// headings and brackets; rejecting at load (parse) also prevents the extra line.
    #[test]
    fn render_comparison_escapes_markdown_structure_in_ids() {
        let out = render_comparison(&comparison_with(
            "x\n## Fake section\n- [link](http://evil)",
        ));
        assert!(!out.lines().any(|l| l.starts_with("## Fake")), "{out}");
        assert!(!out.contains("[link]"), "{out}");
        assert!(out.contains("\\[link\\]"), "unescaped brackets: {out}");
    }

    #[test]
    fn render_comparison_shows_date_and_no_verdict_count() {
        let out = render_comparison(&comparison_with("a"));
        assert!(
            out.contains("- Baseline date: 2026-11-15T10:00:00Z\n"),
            "{out}"
        );
        assert!(
            out.contains("- No verdict in either run (not listed): 2\n"),
            "{out}"
        );
    }

    #[test]
    fn render_json_with_writes_generated_at_at_the_root() {
        let raw = render_json_with(
            &[],
            &[],
            "http://h.test",
            "0123456789ab",
            "2026-11-16T01:02:03Z",
            &Cwes::new(),
            None,
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["generated_at"], "2026-11-16T01:02:03Z");
    }

    /// `sentihelx.report/1` is a public contract (docs/report-schema.md): removing or renaming a key here
    /// needs a new schema version, and the doc has to name every key.
    #[test]
    fn render_json_with_pins_the_schema_keys_and_the_doc_names_them() {
        let (findings, verdicts) = mixed();
        let render = |comparison: Option<&Comparison>| -> serde_json::Value {
            let raw = render_json_with(
                &findings,
                &verdicts,
                "http://h.test",
                "0123456789ab",
                "2026-11-16T01:02:03Z",
                &Cwes::new(),
                comparison,
            );
            serde_json::from_str(&raw).unwrap()
        };
        let keys = |v: &serde_json::Value| -> Vec<String> {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        let plain = render(None);
        assert_eq!(
            keys(&plain),
            ["findings", "generated_at", "schema", "summary", "target"]
        );
        assert_eq!(
            keys(&plain["summary"]),
            [
                "degraded",
                "not_run",
                "ok",
                "ran",
                "timed_out",
                "vulnerable"
            ]
        );
        assert_eq!(keys(&plain["target"]), ["fingerprint", "url"]);
        assert_eq!(
            keys(&plain["findings"][0]),
            [
                "category",
                "cwe",
                "fix",
                "id",
                "label",
                "limits",
                "manual_check",
                "outcome",
                "rationale",
                "reference",
                "severity",
                "source",
                "status",
                "status_reason",
                "test_id",
                "verdict",
                "vulnerable",
            ]
        );
        let compared = render(Some(&comparison_with("T0")));
        assert_eq!(
            keys(&compared),
            [
                "baseline",
                "findings",
                "generated_at",
                "schema",
                "summary",
                "target"
            ]
        );
        let baseline = &compared["baseline"];
        assert_eq!(
            keys(baseline),
            [
                "counts",
                "fingerprint",
                "fingerprint_matches",
                "generated_at",
                "issues_compared",
                "tests"
            ]
        );
        assert_eq!(
            keys(&baseline["counts"]),
            [
                "clean",
                "fixed",
                "new",
                "no_verdict",
                "not_comparable",
                "persisting"
            ]
        );
        assert_eq!(keys(&baseline["tests"][0]), ["class", "test_id"]);

        let doc = include_str!("../docs/report-schema.md");
        let named = [
            &compared,
            &compared["target"],
            &compared["findings"][0],
            baseline,
        ]
        .into_iter()
        .chain([&baseline["counts"], &baseline["tests"][0]])
        .flat_map(keys);
        for key in named {
            assert!(
                doc.contains(&format!("`{key}`")),
                "docs/report-schema.md does not name `{key}`"
            );
        }
        assert!(doc.contains("`\"sentihelx.report/1\"`"));
        // Only present when true, so the pinned key lists above do not carry it.
        assert!(doc.contains("`authenticated`"));
    }

    #[test]
    fn escape_markdown_escapes_setext_headings_lists_and_keeps_ips_and_versions() {
        let escaped =
            escape_markdown("- one\n= two\n* three\n+ four\n1. five\n1.\n1.2.3.4\nv2.0.1");
        assert!(escaped.contains("\\- one"), "{escaped}");
        assert!(escaped.contains("\\= two"), "{escaped}");
        assert!(escaped.contains("\\* three"), "{escaped}");
        assert!(escaped.contains("\\+ four"), "{escaped}");
        assert!(escaped.contains("1\\. five"), "{escaped}");
        assert!(escaped.contains("1\\."), "{escaped}");
        assert!(escaped.contains("1.2.3.4"), "{escaped}");
        assert!(escaped.contains("v2.0.1"), "{escaped}");
    }

    #[test]
    fn render_report_with_skips_remediation_and_reverify_for_non_ran_status() {
        let mut f = finding(0, "T0#0", Status::TimedOut("slow".into()));
        f.evidence = "VULNERABLE: spoofed".into();
        f.fix = Some("add header".into());
        let out = render_report_with(&[f], &[], "x", &Cwes::new());
        assert!(!out.contains("Re-verify:"), "{out}");
        assert!(!out.contains("Suggested fix:"), "{out}");
    }

    #[test]
    fn render_sarif_with_strips_ansi_before_redacting_target_url() {
        let mut f = finding(0, "T0#0", Status::Ran);
        f.evidence = "VULNERABLE: x".into();
        let v = sarif_of(
            &[f],
            &[],
            "https://u:mi_\u{1b}[31mpass@t.test/?tok\u{1b}[31men=qx7v",
        );
        let s = v.to_string();
        assert!(!s.contains("mi_"), "{s}");
        assert!(!s.contains("qx7v"), "{s}");
        assert!(!s.contains('\u{1b}'), "{s}");
    }

    #[test]
    fn atomic_writer_refuses_to_clobber_existing_pid_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentihelx-report.md");
        let existing_tmp = dir
            .path()
            .join(format!("sentihelx-report.md.{}.tmp", std::process::id()));
        fs::write(&existing_tmp, "foreign").unwrap();
        let writer = AtomicFileWriter { path: path.clone() };
        assert!(writer.write_report("new").is_err());
        assert_eq!(fs::read_to_string(&existing_tmp).unwrap(), "foreign");
        assert!(!path.exists());
    }
}
