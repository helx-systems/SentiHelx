//! Triaje LLM: parseo de la respuesta, merge contra el scan y aserción de IDs
//! (specs/02_TRD.md §2, specs/05_BACKEND_SCHEMA.md §3, specs/06_GATES.md G3.1-G3.3).
//! Sin HTTP aquí: el cliente del LLM llega en una tarea posterior.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde_json::json;

use crate::llm::LlmError;
use crate::types::{
    DegradedReason, Finding, Label, LlmResponse, LlmVerdict, Source, Status, Verdict,
};

#[derive(Debug)]
pub enum TriageError {
    /// La respuesta del LLM no cumple el esquema (campo extra, label fuera de enum, JSON roto).
    Parse(String),
    /// La aserción post-merge falló: `missing` = IDs del scan sin veredicto, `unexpected` = IDs sobrantes o duplicados.
    IdMismatch {
        missing: Vec<String>,
        unexpected: Vec<String>,
    },
    /// Error al escribir el reporte (solo llega desde `publish`).
    Io(std::io::Error),
}

impl TriageError {
    /// Código de salida del proceso (specs/03_APP_FLOW.md): la discrepancia de IDs es exit 3.
    pub fn exit_code(&self) -> i32 {
        match self {
            TriageError::IdMismatch { .. } => 3,
            TriageError::Parse(_) | TriageError::Io(_) => 1,
        }
    }
}

impl fmt::Display for TriageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TriageError::Parse(e) => write!(f, "respuesta del LLM fuera de esquema: {e}"),
            TriageError::IdMismatch {
                missing,
                unexpected,
            } => write!(
                f,
                "discrepancia de IDs tras el merge (bug): faltan {missing:?}, sobran {unexpected:?}"
            ),
            TriageError::Io(e) => write!(f, "no se pudo escribir el reporte: {e}"),
        }
    }
}

impl std::error::Error for TriageError {}

/// Por qué no hay veredictos del LLM; decide la etiqueta de origen en `merge`.
#[derive(Debug)]
pub enum LlmFailure {
    /// No se obtuvo respuesta (red, clave, timeout, comando): `Source::LlmUnavailable`.
    Transport(String),
    /// Llegó una respuesta que no cumple el esquema: `Source::Degraded(Invalid)`.
    Invalid(String),
}

impl LlmFailure {
    pub fn reason(&self) -> &str {
        match self {
            Self::Transport(m) | Self::Invalid(m) => m,
        }
    }
}

/// `BadOutput` es una respuesta que llegó pero no sirve (`Invalid`); el resto de `LlmError` es de
/// transporte: la respuesta aún no existe.
impl From<LlmError> for LlmFailure {
    fn from(e: LlmError) -> Self {
        match e {
            LlmError::BadOutput(_) => Self::Invalid(e.to_string()),
            _ => Self::Transport(e.to_string()),
        }
    }
}

/// Parseo del texto del LLM; un fallo de esquema es respuesta inválida.
pub fn parse_llm_result(raw: &str) -> Result<Vec<LlmVerdict>, LlmFailure> {
    parse_llm_response(raw).map_err(|e| LlmFailure::Invalid(e.to_string()))
}

#[derive(Debug)]
pub struct MergeOutcome {
    pub verdicts: Vec<Verdict>,
    pub anomalies: Vec<String>,
}

/// Deserializa la respuesta contra el esquema cerrado (`deny_unknown_fields` + enum `Label`).
pub fn parse_llm_response(raw: &str) -> Result<Vec<LlmVerdict>, TriageError> {
    serde_json::from_str::<LlmResponse>(raw)
        .map(|r| r.verdicts)
        .map_err(|e| TriageError::Parse(e.to_string()))
}

/// Findings que se mandan al LLM, en orden de catálogo.
fn sendable(findings: &[Finding]) -> Vec<&Finding> {
    let mut ran: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Ran)
        .collect();
    ran.sort_by_key(|f| f.order);
    ran
}

/// Motivo por el que un Finding no va al LLM; `None` si sí va.
fn motivo_no_enviado(status: &Status) -> Option<String> {
    match status {
        Status::Ran => None,
        Status::NotRun(r) => Some(format!("prueba no ejecutada: {r}")),
        Status::TimedOut(r) => Some(format!("prueba con timeout: {r}")),
        Status::Degraded(r) => Some(format!("prueba degradada por el target: {r}")),
    }
}

fn no_enviado_verdict(id: &str, motivo: String) -> Verdict {
    Verdict {
        finding_id: id.to_owned(),
        label: Label::NeedsReview,
        rationale: motivo,
        source: Source::LlmUnavailable,
    }
}

/// Une el scan con la respuesta del LLM. Salida: exactamente un Verdict por Finding, en orden de `order`.
/// `Severity` nunca interviene.
pub fn merge(findings: &[Finding], llm: Result<Vec<LlmVerdict>, LlmFailure>) -> MergeOutcome {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by_key(|f| f.order);

    let mut anomalies = Vec::new();
    let ran_ids: HashSet<&str> = sendable(findings).iter().map(|f| f.id.as_str()).collect();
    let scan_ids: HashSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();

    let verdicts = match llm {
        Err(failure) => {
            let motivo = failure.reason();
            let source = match failure {
                LlmFailure::Transport(_) => Source::LlmUnavailable,
                LlmFailure::Invalid(_) => Source::Degraded(DegradedReason::Invalid),
            };
            ordered
                .iter()
                .map(|f| match motivo_no_enviado(&f.status) {
                    Some(m) => no_enviado_verdict(&f.id, m),
                    None => Verdict {
                        finding_id: f.id.clone(),
                        label: Label::NeedsReview,
                        rationale: format!("triaje no disponible: {motivo}"),
                        source: source.clone(),
                    },
                })
                .collect()
        }
        Ok(received) => {
            let mut by_id: std::collections::HashMap<String, LlmVerdict> = Default::default();
            for v in received {
                if !scan_ids.contains(v.finding_id.as_str()) {
                    anomalies.push(format!("id inventado descartado: {}", v.finding_id));
                } else if !ran_ids.contains(v.finding_id.as_str()) {
                    anomalies.push(format!(
                        "veredicto para hallazgo no enviado al LLM: {}",
                        v.finding_id
                    ));
                } else if by_id.contains_key(&v.finding_id) {
                    anomalies.push(format!("id duplicado descartado: {}", v.finding_id));
                } else {
                    by_id.insert(v.finding_id.clone(), v);
                }
            }
            ordered
                .iter()
                .map(
                    |f| match (motivo_no_enviado(&f.status), by_id.remove(&f.id)) {
                        (Some(m), _) => no_enviado_verdict(&f.id, m),
                        (None, Some(v)) => Verdict {
                            finding_id: v.finding_id,
                            label: v.label,
                            rationale: v.rationale,
                            source: Source::Llm,
                        },
                        (None, None) => Verdict {
                            finding_id: f.id.clone(),
                            label: Label::NeedsReview,
                            rationale: "el LLM no devolvió veredicto para este hallazgo".into(),
                            source: Source::Degraded(DegradedReason::Missing),
                        },
                    },
                )
                .collect()
        }
    };

    MergeOutcome {
        verdicts,
        anomalies,
    }
}

/// JSON del contrato §3 con solo los Findings `Ran`, sin `severity`.
pub fn build_request(findings: &[Finding], criteria: &HashMap<String, String>) -> String {
    let items: Vec<_> = sendable(findings)
        .into_iter()
        .map(|f| {
            let mut item = json!({
                "id": f.id,
                "test_id": f.test_id,
                "category": f.category,
                "evidence": { "request": f.request, "response": f.response },
            });
            if let Some(c) = criteria.get(&f.test_id) {
                item["criterion"] = json!(c);
            }
            item
        })
        .collect();
    json!({ "findings": items }).to_string()
}

/// Conjunto de IDs de `verdicts` == conjunto de IDs de `findings`, sin duplicados.
pub fn assert_ids(findings: &[Finding], verdicts: &[Verdict]) -> Result<(), TriageError> {
    let scan: HashSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut unexpected: Vec<String> = Vec::new();
    for v in verdicts {
        let id = v.finding_id.as_str();
        if !scan.contains(id) || !seen.insert(id) {
            unexpected.push(v.finding_id.clone());
        }
    }
    let missing: Vec<String> = findings
        .iter()
        .filter(|f| !seen.contains(f.id.as_str()))
        .map(|f| f.id.clone())
        .collect();
    if missing.is_empty() && unexpected.is_empty() {
        Ok(())
    } else {
        Err(TriageError::IdMismatch {
            missing,
            unexpected,
        })
    }
}

/// G3.3: valida IDs antes de renderizar. Si la aserción falla, `render` y `write` no se invocan.
pub fn publish(
    findings: &[Finding],
    verdicts: &[Verdict],
    render: impl Fn() -> String,
    write: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<(), TriageError> {
    assert_ids(findings, verdicts)?;
    write(&render()).map_err(TriageError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Severity;
    use std::cell::Cell;

    fn finding(n: usize, status: Status) -> Finding {
        Finding {
            id: format!("prueba-{n}#1"),
            test_id: format!("prueba-{n}"),
            category: "headers".into(),
            severity: Severity::Medium,
            order: n,
            status,
            request: format!("GET /{n}"),
            response: "200 OK".into(),
            evidence: String::new(),
            fix: None,
            reference: None,
        }
    }

    fn ran(n: usize) -> Finding {
        finding(n, Status::Ran)
    }

    fn llm_ok(raw: &str) -> Result<Vec<LlmVerdict>, LlmFailure> {
        parse_llm_result(raw)
    }

    fn ids(verdicts: &[Verdict]) -> Vec<String> {
        verdicts.iter().map(|v| v.finding_id.clone()).collect()
    }

    fn scan_ids(findings: &[Finding]) -> Vec<String> {
        let mut f: Vec<&Finding> = findings.iter().collect();
        f.sort_by_key(|x| x.order);
        f.iter().map(|x| x.id.clone()).collect()
    }

    #[test]
    fn triage_parse_valid_response() {
        let v = llm_ok(
            r#"{"verdicts":[{"finding_id":"prueba-1#1","label":"confirmed","rationale":"ok"},
                            {"finding_id":"prueba-2#1","label":"likely_fp","rationale":"no"}]}"#,
        )
        .unwrap();
        let got: Vec<_> = v
            .iter()
            .map(|x| (x.finding_id.as_str(), x.label, x.rationale.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("prueba-1#1", Label::Confirmed, "ok"),
                ("prueba-2#1", Label::LikelyFp, "no"),
            ]
        );
    }

    #[test]
    fn triage_merge_happy_path_marks_every_sent_verdict_as_llm() {
        let findings = vec![
            ran(2),
            finding(3, Status::NotRun("sin credencial".into())),
            ran(1),
        ];
        let llm = llm_ok(
            r#"{"verdicts":[{"finding_id":"prueba-2#1","label":"likely_fp","rationale":"dos"},
                            {"finding_id":"prueba-1#1","label":"confirmed","rationale":"uno"}]}"#,
        );
        let out = merge(&findings, llm);
        assert!(out.anomalies.is_empty());
        let got: Vec<_> = out
            .verdicts
            .iter()
            .map(|v| {
                (
                    v.finding_id.as_str(),
                    v.label,
                    v.rationale.as_str(),
                    v.source.clone(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("prueba-1#1", Label::Confirmed, "uno", Source::Llm),
                ("prueba-2#1", Label::LikelyFp, "dos", Source::Llm),
                (
                    "prueba-3#1",
                    Label::NeedsReview,
                    "prueba no ejecutada: sin credencial",
                    Source::LlmUnavailable
                ),
            ]
        );
    }

    #[test]
    fn triage_error_display_es_exacto_por_variante() {
        let parse = TriageError::Parse("campo".into());
        assert_eq!(
            parse.to_string(),
            "respuesta del LLM fuera de esquema: campo"
        );
        let mismatch = TriageError::IdMismatch {
            missing: vec!["a#1".into()],
            unexpected: vec!["b#1".into(), "c#1".into()],
        };
        assert_eq!(
            mismatch.to_string(),
            r#"discrepancia de IDs tras el merge (bug): faltan ["a#1"], sobran ["b#1", "c#1"]"#
        );
        let io = TriageError::Io(std::io::Error::other("disco lleno"));
        assert_eq!(
            io.to_string(),
            "no se pudo escribir el reporte: disco lleno"
        );
    }

    #[test]
    fn triage_parse_rejects_extra_severity_field() {
        let raw = r#"{"verdicts":[{"finding_id":"a#1","label":"confirmed","rationale":"x","severity":"critical"}]}"#;
        assert!(matches!(
            parse_llm_response(raw),
            Err(TriageError::Parse(_))
        ));
    }

    #[test]
    fn triage_parse_rejects_invalid_label() {
        let raw = r#"{"verdicts":[{"finding_id":"a#1","label":"maybe","rationale":"x"}]}"#;
        assert!(parse_llm_response(raw).is_err());
    }

    #[test]
    fn triage_merge_missing_id_is_degraded_missing() {
        let findings = vec![ran(1), ran(2)];
        let llm = llm_ok(
            r#"{"verdicts":[{"finding_id":"prueba-1#1","label":"confirmed","rationale":"ok"}]}"#,
        );
        let out = merge(&findings, llm);
        assert_eq!(out.verdicts[1].finding_id, "prueba-2#1");
        assert_eq!(out.verdicts[1].label, Label::NeedsReview);
        assert_eq!(
            out.verdicts[1].source,
            Source::Degraded(DegradedReason::Missing)
        );
        assert!(out.anomalies.is_empty());
    }

    #[test]
    fn triage_merge_invented_id_is_discarded_with_anomaly() {
        let findings = vec![ran(1)];
        let llm = llm_ok(
            r#"{"verdicts":[{"finding_id":"prueba-1#1","label":"confirmed","rationale":"ok"},
                            {"finding_id":"inventado#9","label":"confirmed","rationale":"x"}]}"#,
        );
        let out = merge(&findings, llm);
        assert_eq!(out.verdicts.len(), 1);
        assert_eq!(out.anomalies.len(), 1);
        assert!(out.anomalies[0].contains("inventado#9"));
    }

    #[test]
    fn triage_merge_duplicate_id_uses_first() {
        let findings = vec![ran(1)];
        let llm = llm_ok(
            r#"{"verdicts":[{"finding_id":"prueba-1#1","label":"confirmed","rationale":"primero"},
                            {"finding_id":"prueba-1#1","label":"likely_fp","rationale":"segundo"}]}"#,
        );
        let out = merge(&findings, llm);
        assert_eq!(out.verdicts[0].label, Label::Confirmed);
        assert_eq!(out.verdicts[0].rationale, "primero");
        assert_eq!(out.anomalies.len(), 1);
    }

    #[test]
    fn triage_parse_error_degrades_all_ran_findings() {
        let findings = vec![ran(1), ran(2)];
        let out = merge(&findings, parse_llm_result("no es json"));
        assert_eq!(out.verdicts.len(), 2);
        for v in &out.verdicts {
            assert_eq!(v.label, Label::NeedsReview);
            assert_eq!(v.source, Source::Degraded(DegradedReason::Invalid));
        }
    }

    #[test]
    fn triage_transport_failure_marks_ran_findings_llm_unavailable() {
        let findings = vec![ran(1), finding(2, Status::NotRun("x".into()))];
        let out = merge(&findings, Err(LlmFailure::Transport("HTTP 503".into())));
        assert_eq!(out.verdicts[0].source, Source::LlmUnavailable);
        assert_eq!(out.verdicts[0].label, Label::NeedsReview);
        assert!(out.verdicts[0].rationale.contains("HTTP 503"));
        assert_eq!(out.verdicts[1].source, Source::LlmUnavailable);
        assert!(out.verdicts[1].rationale.contains("no ejecutada"));
    }

    #[test]
    fn triage_invalid_response_marks_ran_findings_degraded_invalid() {
        let findings = vec![ran(1)];
        let out = merge(&findings, Err(LlmFailure::Invalid("esquema".into())));
        assert_eq!(
            out.verdicts[0].source,
            Source::Degraded(DegradedReason::Invalid)
        );
        assert!(out.verdicts[0].rationale.contains("esquema"));
    }

    #[test]
    fn triage_llm_error_converts_to_transport() {
        assert!(matches!(
            LlmFailure::from(LlmError::Timeout),
            LlmFailure::Transport(_)
        ));
    }

    #[test]
    fn triage_llm_bad_output_converts_to_invalid() {
        assert!(matches!(
            LlmFailure::from(LlmError::BadOutput("x".into())),
            LlmFailure::Invalid(_)
        ));
    }

    #[test]
    fn triage_ids_match_scan_in_every_case() {
        let findings = vec![ran(2), finding(1, Status::NotRun("x".into())), ran(3)];
        let cases: Vec<Result<Vec<LlmVerdict>, LlmFailure>> = vec![
            llm_ok(r#"{"verdicts":[]}"#),
            llm_ok(
                r#"{"verdicts":[{"finding_id":"prueba-3#1","label":"confirmed","rationale":"a"},
                                   {"finding_id":"prueba-3#1","label":"confirmed","rationale":"b"},
                                   {"finding_id":"zzz#1","label":"confirmed","rationale":"c"},
                                   {"finding_id":"prueba-1#1","label":"confirmed","rationale":"d"}]}"#,
            ),
            Err(LlmFailure::Invalid("roto".into())),
            Err(LlmFailure::Transport("sin red".into())),
        ];
        for case in cases {
            let out = merge(&findings, case);
            assert_eq!(ids(&out.verdicts), scan_ids(&findings));
            assert!(assert_ids(&findings, &out.verdicts).is_ok());
        }
    }

    #[test]
    fn triage_not_run_never_sent_and_marked_llm_unavailable() {
        let findings = vec![ran(1), finding(2, Status::TimedOut("5s".into()))];
        let llm = llm_ok(
            r#"{"verdicts":[{"finding_id":"prueba-2#1","label":"confirmed","rationale":"x"}]}"#,
        );
        let out = merge(&findings, llm);
        assert_eq!(out.verdicts[1].source, Source::LlmUnavailable);
        assert_eq!(out.verdicts[1].label, Label::NeedsReview);
        assert!(out.verdicts[1].rationale.contains("5s"));
        assert_eq!(out.anomalies.len(), 1);
    }

    #[test]
    fn triage_build_request_sends_criterion_only_when_the_catalog_has_it() {
        let mut con = ran(1);
        con.evidence = "VULNERABLE: EVIDENCIA-DEL-CHECK".into();
        let sin = ran(2);
        let criteria = HashMap::from([("prueba-1".to_string(), "CRITERIO-1".to_string())]);
        let body = build_request(&[con, sin], &criteria);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["findings"][0]["criterion"], "CRITERIO-1");
        assert!(parsed["findings"][1].get("criterion").is_none());
        // El veredicto del check (Finding.evidence) nunca viaja: el eval mediria una copia.
        assert!(!body.contains("EVIDENCIA-DEL-CHECK"), "{body}");
    }

    #[test]
    fn triage_build_request_excludes_not_run_and_severity() {
        let findings = vec![
            ran(1),
            finding(2, Status::NotRun("sin credencial".into())),
            ran(3),
        ];
        let body = build_request(&findings, &HashMap::new());
        assert!(!body.contains("severity"));
        assert!(!body.contains("prueba-2#1"));
        assert!(body.contains("prueba-1#1") && body.contains("prueba-3#1"));
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn triage_publish_mismatch_never_writes_and_exits_3() {
        let findings = vec![ran(1), ran(2)];
        let out = merge(&findings, llm_ok(r#"{"verdicts":[]}"#));
        let mut broken = out.verdicts.clone();
        broken.pop();
        let writes = Cell::new(0usize);
        let renders = Cell::new(0usize);
        let write = |_: &str| {
            writes.set(writes.get() + 1);
            Ok(())
        };
        let err = publish(
            &findings,
            &broken,
            || {
                renders.set(renders.get() + 1);
                String::new()
            },
            &write,
        )
        .err();
        assert!(matches!(err, Some(TriageError::IdMismatch { .. })));
        assert_eq!(writes.get(), 0);
        assert_eq!(renders.get(), 0);
        assert_eq!(err.map(|e| e.exit_code()), Some(3));
    }

    #[test]
    fn triage_publish_ok_writes_once() {
        let findings = vec![ran(1)];
        let out = merge(&findings, llm_ok(r#"{"verdicts":[]}"#));
        let writes = Cell::new(0usize);
        let write = |_: &str| {
            writes.set(writes.get() + 1);
            Ok(())
        };
        assert!(publish(&findings, &out.verdicts, || "reporte".into(), &write).is_ok());
        assert_eq!(writes.get(), 1);
    }
}
