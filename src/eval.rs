//! `centinela eval`: precisión/recall del triaje LLM contra un baseline heurístico, sobre un holdout
//! de verdad conocida (specs/02_TRD.md fila Evaluación, specs/05_BACKEND_SCHEMA.md §1.1,
//! specs/06_GATES.md G5.1-G5.2).
//!
//! Clase positiva = `confirmed`. `needs_review` y los veredictos degradados cuentan como NO confirmed
//! (el LLM no afirmó el problema). Toda cifra se publica con su intervalo de Clopper-Pearson 95%.
//! Reutiliza el triaje de `scan` (`build_request`, `call_triage`, `parse_llm_response`, `merge`).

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
/// Cobertura del intervalo (95%).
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

/// Una fila de `expected.toml`: la verdad conocida más el snapshot ya redactado del hallazgo.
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
    /// `expected.toml` ilegible o fuera de esquema.
    Parse(String),
    /// Reglas G5.1 (ids únicos, holdout = 20, calibration <= 10).
    Invalid(String),
    Llm(LlmError),
    Triage(TriageError),
    Stats(String),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "expected.toml inválido: {e}"),
            Self::Invalid(e) => write!(f, "expected.toml rechazado: {e}"),
            Self::Llm(e) => write!(f, "{e}"),
            Self::Triage(e) => write!(f, "{e}"),
            Self::Stats(e) => write!(f, "no se pudo calcular el intervalo: {e}"),
        }
    }
}

impl std::error::Error for EvalError {}

/// Carga y valida (G5.1). Se llama ANTES de tocar el LLM.
pub fn load(src: &str) -> Result<Fixture, EvalError> {
    let file: FixtureFile = toml::from_str(src)
        .map_err(|e| EvalError::Parse(crate::config::toml_err(e).to_string()))?;
    let mut seen = HashSet::new();
    for e in &file.entry {
        if crate::config::id_has_invalid_shape(&e.id) {
            return Err(EvalError::Invalid(
                "entrada con id vacío, mayor de 200 bytes o con caracteres de control".into(),
            ));
        }
        if !seen.insert(e.id.as_str()) {
            return Err(EvalError::Invalid(format!("id duplicado: {}", e.id)));
        }
    }
    let (holdout, calibration): (Vec<Entry>, Vec<Entry>) = file
        .entry
        .into_iter()
        .partition(|e| e.split == Split::Holdout);
    if holdout.len() != HOLDOUT_SIZE {
        return Err(EvalError::Invalid(format!(
            "el holdout debe tener exactamente {HOLDOUT_SIZE} entradas y tiene {}; la cifra no se publica con un holdout incompleto",
            holdout.len()
        )));
    }
    if calibration.len() > MAX_CALIBRATION {
        return Err(EvalError::Invalid(format!(
            "calibration admite como máximo {MAX_CALIBRATION} entradas y tiene {}",
            calibration.len()
        )));
    }
    Ok(Fixture {
        holdout,
        calibration,
    })
}

/// Matriz de confusión con `confirmed` como clase positiva.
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
    /// Hash de los pares `test_id`/`criterion` que viajaron al LLM y filas del holdout con criterio:
    /// el criterio es parte del prompt efectivo, así que identifica con qué se midió.
    pub criteria_hash: String,
    pub rows_with_criterion: usize,
    pub holdout_size: usize,
    /// Veredictos del LLM que no fueron una etiqueta explícita (needs_review o degradados).
    pub llm_no_label: usize,
    pub anomalies: Vec<String>,
    pub calibration_ids: Vec<String>,
}

/// Único punto donde se fabrican `Finding` fuera del runner: snapshots de `expected.toml`.
fn synthetic_finding(e: &Entry, order: usize) -> Finding {
    Finding {
        id: e.id.clone(),
        test_id: e.test_id.clone(),
        category: e.category.clone(),
        severity: Severity::Low, // no viaja al LLM ni entra en la métrica
        order,
        status: Status::Ran,
        request: e.request.clone(),
        response: e.response.clone(),
        evidence: e.evidence.clone(),
        fix: None,
        reference: None,
    }
}

/// Baseline heurístico: `confirmed` si la evidencia empieza por `"VULNERABLE"`.
fn baseline_confirmed(e: &Entry) -> bool {
    crate::runner::is_vulnerable(&e.evidence)
}

/// Hash SHA-256 de los pares `test_id`/`criterion` (ordenados, sin repetir) usados por el holdout y
/// cuántas filas lo tienen.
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

/// Una sola llamada en lote sobre el holdout. Fallo de transporte o respuesta fuera de esquema = error:
/// un lote entero inválido no es una medición. Los veredictos faltantes sueltos cuentan como no confirmed.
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
    if std::env::var("CENTINELA_TEST_FORCE_ID_MISMATCH").as_deref() == Ok("1") {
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

/// Intervalo exacto de Clopper-Pearson (bilateral, 95%) para `k` éxitos de `n` (n > 0).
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

/// Una cifra siempre sale con su intervalo; denominador 0 = sin cifra.
fn cell(k: usize, n: usize) -> Result<String, EvalError> {
    if n == 0 {
        return Ok("n/a (sin casos)".into());
    }
    let (lo, hi) = clopper_pearson(k, n)?;
    Ok(format!(
        "{:.4} (IC 95% Clopper-Pearson [{lo:.4}, {hi:.4}], {k}/{n})",
        k as f64 / n as f64
    ))
}

fn metrics_lines(name: &str, c: &Counts) -> Result<String, EvalError> {
    Ok(format!(
        "- {name}: TP={} FP={} FN={} TN={}\n  - precisión: {}\n  - recall: {}\n",
        c.tp,
        c.fp,
        c.fn_,
        c.tn,
        cell(c.tp, c.tp + c.fp)?,
        cell(c.tp, c.tp + c.fn_)?,
    ))
}

pub fn render(ev: &Evaluation) -> Result<String, EvalError> {
    let mut s = String::from("# Evaluación del triaje (centinela eval)\n\n");
    s.push_str(&format!(
        "Holdout: {} casos con verdad conocida. Clase positiva: `confirmed`. \
         `needs_review` y los veredictos degradados cuentan como NO confirmed.\n\n",
        ev.holdout_size
    ));
    s.push_str(&format!(
        "Hash SHA-256 del prompt congelado: `{}`\n\n",
        ev.prompt_hash
    ));
    s.push_str(&format!(
        "Criterios del catálogo: {}/{} filas con criterio; hash SHA-256 de los pares test_id/criterion: `{}`\n\n",
        ev.rows_with_criterion, ev.holdout_size, ev.criteria_hash
    ));
    s.push_str("## Triaje LLM\n");
    s.push_str(&metrics_lines("LLM", &ev.llm)?);
    s.push_str(&format!(
        "  - sin etiqueta explícita (needs_review o degradado): {}\n\n",
        ev.llm_no_label
    ));
    s.push_str("## Baseline heurístico (evidencia empieza por \"VULNERABLE\")\n");
    s.push_str(&metrics_lines("Baseline", &ev.baseline)?);
    s.push('\n');
    if !ev.anomalies.is_empty() {
        s.push_str("## Anomalías del triaje\n");
        for a in &ev.anomalies {
            s.push_str(&format!("- {}\n", crate::report::clean(a)));
        }
        s.push('\n');
    }
    s.push_str("## Calibración (fuera de la cifra publicada)\n");
    if ev.calibration_ids.is_empty() {
        s.push_str("- (sin entradas)\n");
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

    fn msg(r: Result<Fixture, EvalError>) -> String {
        r.expect_err("debía abortar").to_string()
    }

    #[test]
    fn holdout_of_15_aborts() {
        assert!(msg(load(&fixture_src(15, 3))).contains("exactamente 20 entradas y tiene 15"));
    }

    #[test]
    fn holdout_20_with_calibration_12_aborts() {
        assert!(msg(load(&fixture_src(20, 12))).contains("como máximo 10 entradas y tiene 12"));
    }

    #[test]
    fn holdout_21_aborts() {
        assert!(msg(load(&fixture_src(21, 0))).contains("tiene 21"));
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
        assert!(msg(load(&dup)).contains("id duplicado: h0"));
        let extra = format!("{}severity = \"high\"\n", fixture_src(20, 0));
        assert!(msg(load(&extra)).contains("inválido"));
    }

    // Referencia calculada con bisección sobre la cola binomial exacta (Python, 200 iteraciones):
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
        assert_eq!(cell(0, 0).unwrap(), "n/a (sin casos)");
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
        assert!(r.contains("17/20 filas con criterio") && r.contains(&"h".repeat(64)));
        assert!(r.contains("[0.4439, 0.9748]"));
        assert!(r.contains("n/a (sin casos)")); // precisión del baseline: TP+FP = 0
        assert_eq!(r.matches("precisión:").count(), 2);
        assert_eq!(r.matches("recall:").count(), 2);
        assert!(r.contains("NO confirmed"));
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
            reference: None,
        };
        let rows = [row("a"), row("a"), row("b"), row("sin-criterio")];
        let crit = |ca: &str| {
            HashMap::from([
                ("a".to_string(), ca.to_string()),
                ("b".to_string(), "cb".to_string()),
                ("no-usado".to_string(), "x".to_string()),
            ])
        };
        let (h1, n1) = criteria_digest(&rows, &crit("ca"));
        let (h2, _) = criteria_digest(&rows, &crit("ca2"));
        assert_eq!((h1.len(), n1), (64, 3));
        assert_ne!(h1, h2);
        assert_eq!(criteria_digest(&rows, &HashMap::new()).1, 0);
        // Un criterio de una prueba que el holdout no usa no cambia la identidad de la medición.
        let mut extra = crit("ca");
        extra.insert("no-usado".into(), "otro".into());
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
            evidence: "OK: cuerpo cita VULNERABLE".into(),
        };
        assert!(!baseline_confirmed(&e));
    }
}
