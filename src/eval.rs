//! `sentihelx eval`: precision/recall of the LLM triage against a heuristic baseline, over a holdout
//! with known ground truth.
//!
//! Positive class = `confirmed`. `needs_review` and degraded verdicts count as NOT confirmed
//! (the LLM did not assert the problem). Every figure is published with its 95% Clopper-Pearson interval.
//! Reuses the `scan` triage (`build_request`, `call_triage`, `parse_llm_response`, `merge`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use statrs::distribution::{Beta, ContinuousCDF};

use crate::llm::{self, Backend, LlmError};
use crate::triage::{self, TriageError};
use crate::types::{Finding, Label, Severity, Status, Verdict};

pub const HOLDOUT_SIZE: usize = 20;
pub const MAX_CALIBRATION: usize = 10;
/// Interval coverage (95%).
const ALPHA: f64 = 0.05;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Split {
    Calibration,
    Holdout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Truth {
    Confirmed,
    LikelyFp,
}

/// One `expected.toml` row: the known truth plus the already-redacted snapshot of the finding.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    split: Split,
    truth: Truth,
    test_id: String,
    category: String,
    request: String,
    response: String,
    evidence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureFile {
    entry: Vec<Entry>,
}

#[derive(Debug)]
pub struct Fixture {
    holdout: Vec<Entry>,
    calibration: Vec<Entry>,
}

#[derive(Debug)]
pub enum EvalError {
    /// `expected.toml` unreadable or outside the schema.
    Parse(String),
    /// Fixture rules (unique ids, holdout = 20, calibration <= 10).
    Invalid(String),
    Llm(LlmError),
    Triage(TriageError),
    Stats(String),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "invalid expected.toml: {e}"),
            Self::Invalid(e) => write!(f, "expected.toml rejected: {e}"),
            Self::Llm(e) => write!(f, "{e}"),
            Self::Triage(e) => write!(f, "{e}"),
            Self::Stats(e) => write!(f, "could not compute the interval: {e}"),
        }
    }
}

impl std::error::Error for EvalError {}

/// Loads and validates. Called BEFORE touching the LLM.
pub fn load(src: &str) -> Result<Fixture, EvalError> {
    let file: FixtureFile = toml::from_str(src)
        .map_err(|e| EvalError::Parse(crate::config::toml_err(e).to_string()))?;
    let mut seen = HashSet::new();
    for e in &file.entry {
        if crate::config::id_has_invalid_shape(&e.id) {
            return Err(EvalError::Invalid(
                "entry with an empty id, longer than 200 bytes or with control characters".into(),
            ));
        }
        if !seen.insert(e.id.as_str()) {
            return Err(EvalError::Invalid(format!("duplicate id: {}", e.id)));
        }
    }
    let (holdout, calibration): (Vec<Entry>, Vec<Entry>) = file
        .entry
        .into_iter()
        .partition(|e| e.split == Split::Holdout);
    if holdout.len() != HOLDOUT_SIZE {
        return Err(EvalError::Invalid(format!(
            "the holdout must have exactly {HOLDOUT_SIZE} entries and has {}; the figure is not published with an incomplete holdout",
            holdout.len()
        )));
    }
    if calibration.len() > MAX_CALIBRATION {
        return Err(EvalError::Invalid(format!(
            "calibration allows at most {MAX_CALIBRATION} entries and has {}",
            calibration.len()
        )));
    }
    Ok(Fixture {
        holdout,
        calibration,
    })
}

/// Confusion matrix with `confirmed` as the positive class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
    pub tn: usize,
}

impl Counts {
    fn add(&mut self, truth: Truth, predicted_confirmed: bool) {
        match (truth, predicted_confirmed) {
            (Truth::Confirmed, true) => self.tp += 1,
            (Truth::Confirmed, false) => self.fn_ += 1,
            (Truth::LikelyFp, true) => self.fp += 1,
            (Truth::LikelyFp, false) => self.tn += 1,
        }
    }
}

#[derive(Debug)]
pub struct Evaluation {
    pub llm: Counts,
    pub baseline: Counts,
    pub prompt_hash: String,
    /// Hash of the `test_id`/`criterion` pairs that went to the LLM and holdout rows with a criterion:
    /// the criterion is part of the effective prompt, so it identifies what was measured.
    pub criteria_hash: String,
    pub rows_with_criterion: usize,
    pub holdout_size: usize,
    /// LLM verdicts that were not an explicit label (needs_review or degraded).
    pub llm_no_label: usize,
    pub anomalies: Vec<String>,
    pub calibration_ids: Vec<String>,
}

/// The only place where `Finding`s are built outside the runner: `expected.toml` snapshots.
fn synthetic_finding(e: &Entry, order: usize) -> Finding {
    Finding {
        id: e.id.clone(),
        test_id: e.test_id.clone(),
        category: e.category.clone(),
        severity: Severity::Low, // does not travel to the LLM nor enter the metric
        order,
        status: Status::Ran,
        request: e.request.clone(),
        response: e.response.clone(),
        evidence: e.evidence.clone(),
        fix: None,
        limits: None,
        manual_check: None,
        reference: None,
        authenticated: false,
        issues: vec![],
        partial: None,
    }
}

/// Heuristic baseline: `confirmed` if the evidence starts with `"VULNERABLE"`.
fn baseline_confirmed(e: &Entry) -> bool {
    crate::runner::is_vulnerable(&e.evidence)
}

/// SHA-256 hash of the `test_id`/`criterion` pairs (sorted, deduplicated) used by the holdout and
/// how many rows have one.
fn criteria_digest(findings: &[Finding], criteria: &HashMap<String, String>) -> (String, usize) {
    let used: BTreeMap<&str, &str> = findings
        .iter()
        .filter_map(|f| Some((f.test_id.as_str(), criteria.get(&f.test_id)?.as_str())))
        .collect();
    let rows = findings
        .iter()
        .filter(|f| criteria.contains_key(&f.test_id))
        .count();
    let mut h = Sha256::new();
    for (id, c) in &used {
        h.update(format!("{id}\0{c}\n"));
    }
    (
        h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        rows,
    )
}

pub fn prompt_hash() -> String {
    Sha256::digest(llm::SYSTEM_PROMPT.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A single batch call over the holdout. Transport failure or out-of-schema response = error:
/// an entirely invalid batch is not a measurement. Individual missing verdicts count as not confirmed.
pub fn run(
    fixture: &Fixture,
    backend: Option<&Backend>,
    criteria: &HashMap<String, String>,
    timeout: Duration,
) -> Result<Evaluation, EvalError> {
    let findings: Vec<Finding> = fixture
        .holdout
        .iter()
        .enumerate()
        .map(|(i, e)| synthetic_finding(e, i))
        .collect();
    let request = triage::build_request(&findings, criteria);
    let (criteria_hash, rows_with_criterion) = criteria_digest(&findings, criteria);
    let text = llm::call_triage(backend, &request, timeout).map_err(EvalError::Llm)?;
    let parsed = triage::parse_llm_response(&text).map_err(EvalError::Triage)?;
    #[allow(unused_mut)]
    let mut outcome = triage::merge(&findings, Ok(parsed));
    #[cfg(debug_assertions)]
    if std::env::var("SENTIHELX_TEST_FORCE_ID_MISMATCH").as_deref() == Ok("1") {
        outcome.verdicts.pop();
    }
    triage::assert_ids(&findings, &outcome.verdicts).map_err(EvalError::Triage)?;

    let mut llm_counts = Counts::default();
    let mut baseline = Counts::default();
    let mut llm_no_label = 0;
    for e in &fixture.holdout {
        let v: Option<&Verdict> = outcome.verdicts.iter().find(|v| v.finding_id == e.id);
        let label = v.map(|v| v.label);
        if matches!(label, None | Some(Label::NeedsReview)) {
            llm_no_label += 1;
        }
        llm_counts.add(e.truth, label == Some(Label::Confirmed));
        baseline.add(e.truth, baseline_confirmed(e));
    }
    Ok(Evaluation {
        llm: llm_counts,
        baseline,
        prompt_hash: prompt_hash(),
        criteria_hash,
        rows_with_criterion,
        holdout_size: fixture.holdout.len(),
        llm_no_label,
        anomalies: outcome.anomalies,
        calibration_ids: fixture.calibration.iter().map(|e| e.id.clone()).collect(),
    })
}

/// Exact Clopper-Pearson interval (two-sided, 95%) for `k` successes out of `n` (n > 0).
pub fn clopper_pearson(k: usize, n: usize) -> Result<(f64, f64), EvalError> {
    let beta = |a: f64, b: f64| Beta::new(a, b).map_err(|e| EvalError::Stats(e.to_string()));
    let (k, n) = (k as f64, n as f64);
    let lo = if k == 0.0 {
        0.0
    } else {
        beta(k, n - k + 1.0)?.inverse_cdf(ALPHA / 2.0)
    };
    let hi = if k == n {
        1.0
    } else {
        beta(k + 1.0, n - k)?.inverse_cdf(1.0 - ALPHA / 2.0)
    };
    Ok((lo, hi))
}

/// A figure always comes with its interval; denominator 0 = no figure.
fn cell(k: usize, n: usize) -> Result<String, EvalError> {
    if n == 0 {
        return Ok("n/a (no cases)".into());
    }
    let (lo, hi) = clopper_pearson(k, n)?;
    Ok(format!(
        "{:.4} (95% CI Clopper-Pearson [{lo:.4}, {hi:.4}], {k}/{n})",
        k as f64 / n as f64
    ))
}

fn metrics_lines(name: &str, c: &Counts) -> Result<String, EvalError> {
    Ok(format!(
        "- {name}: TP={} FP={} FN={} TN={}\n  - precision: {}\n  - recall: {}\n",
        c.tp,
        c.fp,
        c.fn_,
        c.tn,
        cell(c.tp, c.tp + c.fp)?,
        cell(c.tp, c.tp + c.fn_)?,
    ))
}

pub fn render(ev: &Evaluation) -> Result<String, EvalError> {
    let mut s = String::from("# Triage evaluation (sentihelx eval)\n\n");
    s.push_str(&format!(
        "Holdout: {} cases with known truth. Positive class: `confirmed`. \
         `needs_review` and degraded verdicts count as NOT confirmed.\n\n",
        ev.holdout_size
    ));
    s.push_str(&format!(
        "SHA-256 hash of the frozen prompt: `{}`\n\n",
        ev.prompt_hash
    ));
    s.push_str(&format!(
        "Catalog criteria: {}/{} rows with a criterion; SHA-256 hash of the test_id/criterion pairs: `{}`\n\n",
        ev.rows_with_criterion, ev.holdout_size, ev.criteria_hash
    ));
    s.push_str("## LLM triage\n");
    s.push_str(&metrics_lines("LLM", &ev.llm)?);
    s.push_str(&format!(
        "  - no explicit label (needs_review or degraded): {}\n\n",
        ev.llm_no_label
    ));
    s.push_str("## Heuristic baseline (evidence starts with \"VULNERABLE\")\n");
    s.push_str(&metrics_lines("Baseline", &ev.baseline)?);
    s.push('\n');
    if !ev.anomalies.is_empty() {
        s.push_str("## Triage anomalies\n");
        for a in &ev.anomalies {
            s.push_str(&format!("- {}\n", crate::report::clean(a)));
        }
        s.push('\n');
    }
    s.push_str("## Calibration (outside the published figure)\n");
    if ev.calibration_ids.is_empty() {
        s.push_str("- (no entries)\n");
    }
    for id in &ev.calibration_ids {
        s.push_str(&format!("- {}\n", crate::report::clean(id)));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, split: &str, truth: &str, evidence: &str) -> String {
        format!(
            "[[entry]]\nid = \"{id}\"\nsplit = \"{split}\"\ntruth = \"{truth}\"\ntest_id = \"t\"\n\
             category = \"c\"\nrequest = \"GET /\"\nresponse = \"200\"\nevidence = \"{evidence}\"\n"
        )
    }

    fn fixture_src(holdout: usize, calibration: usize) -> String {
        let mut s = String::new();
        for i in 0..holdout {
            s.push_str(&entry(
                &format!("h{i}"),
                "holdout",
                "confirmed",
                "VULNERABLE x",
            ));
        }
        for i in 0..calibration {
            s.push_str(&entry(&format!("c{i}"), "calibration", "likely_fp", "OK"));
        }
        s
    }

    #[test]
    fn published_holdout_loads_names_real_checks_and_matches_the_readme_baseline() {
        let f = load(include_str!("../eval/holdout.toml")).unwrap();
        assert!(f.calibration.is_empty());
        let catalog = crate::config::load_catalog(crate::config::DEFAULT_CATALOG).unwrap();
        for e in &f.holdout {
            assert!(
                catalog.tests.iter().any(|t| t.id == e.test_id),
                "{}: unknown test_id {}",
                e.id,
                e.test_id
            );
        }
        // README "Results": baseline TP=8 FP=4 FN=2 TN=6.
        let count = |truth: Truth, flagged: bool| {
            f.holdout
                .iter()
                .filter(|e| e.truth == truth && baseline_confirmed(e) == flagged)
                .count()
        };
        assert_eq!(
            [
                count(Truth::Confirmed, true),
                count(Truth::LikelyFp, true),
                count(Truth::Confirmed, false),
                count(Truth::LikelyFp, false)
            ],
            [8, 4, 2, 6]
        );
    }

    fn msg(r: Result<Fixture, EvalError>) -> String {
        r.expect_err("should have aborted").to_string()
    }

    #[test]
    fn holdout_of_15_aborts() {
        assert!(msg(load(&fixture_src(15, 3))).contains("exactly 20 entries and has 15"));
    }

    #[test]
    fn holdout_20_with_calibration_12_aborts() {
        assert!(msg(load(&fixture_src(20, 12))).contains("at most 10 entries and has 12"));
    }

    #[test]
    fn holdout_21_aborts() {
        assert!(msg(load(&fixture_src(21, 0))).contains("has 21"));
    }

    #[test]
    fn valid_fixture_loads() {
        let f = load(&fixture_src(20, 10)).unwrap();
        assert_eq!((f.holdout.len(), f.calibration.len()), (20, 10));
        assert!(load(&fixture_src(20, 0)).is_ok());
    }

    #[test]
    fn duplicate_ids_and_unknown_fields_abort() {
        let dup = format!(
            "{}{}",
            fixture_src(20, 0),
            entry("h0", "calibration", "confirmed", "x")
        );
        assert!(msg(load(&dup)).contains("duplicate id: h0"));
        let extra = format!("{}severity = \"high\"\n", fixture_src(20, 0));
        assert!(msg(load(&extra)).contains("invalid"));
    }

    // Reference computed by bisection on the exact binomial tail (Python, 200 iterations):
    //   8/10 -> [0.4439, 0.9748]   0/10 -> [0.0, 0.3085]   10/10 -> [0.6915, 1.0]
    //   1/20 -> [0.0013, 0.2487]   15/20 -> [0.5090, 0.9134]
    #[test]
    fn clopper_pearson_matches_known_values() {
        for (k, n, lo, hi) in [
            (8, 10, 0.4439, 0.9748),
            (0, 10, 0.0, 0.3085),
            (10, 10, 0.6915, 1.0),
            (1, 20, 0.0013, 0.2487),
            (15, 20, 0.5090, 0.9134),
        ] {
            let (l, h) = clopper_pearson(k, n).unwrap();
            assert!((l - lo).abs() < 1e-3, "{k}/{n} lower {l} vs {lo}");
            assert!((h - hi).abs() < 1e-3, "{k}/{n} upper {h} vs {hi}");
        }
    }

    #[test]
    fn zero_denominator_gives_no_figure() {
        assert_eq!(cell(0, 0).unwrap(), "n/a (no cases)");
        let c = cell(8, 10).unwrap();
        assert!(
            c.contains("0.8000") && c.contains("[0.4439, 0.9748]"),
            "{c}"
        );
    }

    #[test]
    fn baseline_flags_vulnerable_evidence() {
        let f = load(&fixture_src(20, 1)).unwrap();
        assert!(baseline_confirmed(&f.holdout[0]));
        assert!(!baseline_confirmed(&f.calibration[0]));
    }

    #[test]
    fn counts_use_confirmed_as_positive() {
        let mut c = Counts::default();
        c.add(Truth::Confirmed, true);
        c.add(Truth::Confirmed, false);
        c.add(Truth::LikelyFp, true);
        c.add(Truth::LikelyFp, false);
        assert_eq!(
            c,
            Counts {
                tp: 1,
                fp: 1,
                fn_: 1,
                tn: 1
            }
        );
    }

    #[test]
    fn prompt_hash_is_full_sha256_hex() {
        let h = prompt_hash();
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn run_without_backend_fails_before_any_figure() {
        let f = load(&fixture_src(20, 0)).unwrap();
        let e = run(&f, None, &HashMap::new(), Duration::from_secs(1)).unwrap_err();
        assert!(matches!(e, EvalError::Llm(LlmError::NotConfigured)));
    }

    #[test]
    fn report_has_the_four_pieces_and_every_figure_has_its_interval() {
        let ev = Evaluation {
            llm: Counts {
                tp: 8,
                fp: 2,
                fn_: 2,
                tn: 8,
            },
            baseline: Counts {
                tp: 0,
                fp: 0,
                fn_: 10,
                tn: 10,
            },
            prompt_hash: prompt_hash(),
            criteria_hash: "h".repeat(64),
            rows_with_criterion: 17,
            holdout_size: 20,
            llm_no_label: 1,
            anomalies: vec![],
            calibration_ids: vec!["c0".into()],
        };
        let r = render(&ev).unwrap();
        assert!(r.contains(&prompt_hash()));
        assert!(r.contains("17/20 rows with a criterion") && r.contains(&"h".repeat(64)));
        assert!(r.contains("[0.4439, 0.9748]"));
        assert!(r.contains("n/a (no cases)")); // baseline precision: TP+FP = 0
        assert_eq!(r.matches("precision:").count(), 2);
        assert_eq!(r.matches("recall:").count(), 2);
        assert!(r.contains("NOT confirmed"));
    }

    #[test]
    fn criteria_digest_changes_with_the_criterion_and_counts_rows() {
        let row = |id: &str| Finding {
            id: format!("{id}#1"),
            test_id: id.into(),
            category: "c".into(),
            severity: Severity::Low,
            order: 0,
            status: Status::Ran,
            request: String::new(),
            response: String::new(),
            evidence: String::new(),
            fix: None,
            limits: None,
            manual_check: None,
            reference: None,
            authenticated: false,
            issues: vec![],
            partial: None,
        };
        let rows = [row("a"), row("a"), row("b"), row("no-criterion")];
        let crit = |ca: &str| {
            HashMap::from([
                ("a".to_string(), ca.to_string()),
                ("b".to_string(), "cb".to_string()),
                ("unused".to_string(), "x".to_string()),
            ])
        };
        let (h1, n1) = criteria_digest(&rows, &crit("ca"));
        let (h2, _) = criteria_digest(&rows, &crit("ca2"));
        assert_eq!((h1.len(), n1), (64, 3));
        assert_ne!(h1, h2);
        assert_eq!(criteria_digest(&rows, &HashMap::new()).1, 0);
        // A criterion for a check the holdout does not use does not change the measurement identity.
        let mut extra = crit("ca");
        extra.insert("unused".into(), "other".into());
        assert_eq!(criteria_digest(&rows, &extra).0, h1);
    }

    #[test]
    fn baseline_does_not_confirm_ok_containing_vulnerable_substring() {
        let e = Entry {
            id: "t1".into(),
            split: Split::Holdout,
            truth: Truth::LikelyFp,
            test_id: "t".into(),
            category: "c".into(),
            request: "GET /".into(),
            response: "200".into(),
            evidence: "OK: body quotes VULNERABLE".into(),
        };
        assert!(!baseline_confirmed(&e));
    }
}
