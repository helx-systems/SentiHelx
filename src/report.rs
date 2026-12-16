//! Render del reporte Markdown y escritura atómica (TRD §3, G4.2).

use crate::baseline::{display_url, Class, Comparison};
use crate::redact::strip_ansi;
use crate::types::{DegradedReason, Finding, Label, Severity, Source, Status, Verdict};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Neutraliza la sintaxis Markdown que un texto externo podría inyectar:
/// fences, tablas, encabezados al inicio de línea, HTML y escapes.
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

/// Texto del target o del LLM: sin ANSI/control, luego escapado para Markdown.
pub(crate) fn clean(s: &str) -> String {
    escape_markdown(&strip_ansi(s))
}

/// Solo para los tests de formato; `scan` usa `render_report_with`.
#[cfg(test)]
pub fn render_report(findings: &[Finding], verdicts: &[Verdict]) -> String {
    render_report_with(findings, verdicts, "2026-01-01T00:00:00Z", &Cwes::new())
}

/// Sección "Alcance y límites": todo sale de `Finding.status` y de texto fijo, nunca del LLM.
fn render_scope(findings: &[&Finding]) -> String {
    let ran: Vec<&str> = findings
        .iter()
        .filter(|f| f.status == Status::Ran)
        .map(|f| f.test_id.as_str())
        .collect();
    let mut out = String::from("## Alcance y límites\n\n");
    out.push_str(&format!(
        "- Corrieron: {} de {} pruebas ({})\n",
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
                Status::NotRun(r) => ("No ejecutada", r),
                Status::TimedOut(r) => ("Tiempo agotado", r),
                Status::Degraded(r) => ("Degradada", r),
            };
            Some((label, f.test_id.as_str(), reason.as_str()))
        })
        .collect();
    if !rest.is_empty() {
        out.push_str(&format!("- No concluyeron: {}\n", rest.len()));
        for (label, id, reason) in rest {
            out.push_str(&format!("  - {label} {}: {}\n", clean(id), clean(reason)));
        }
    }
    out.push_str(
        "- Límites: solo pruebas pasivas del catálogo (sin explotación ni fuzzing). Un resultado `OK` cubre únicamente lo que sondea esa prueba y no certifica la seguridad del target. Una prueba degradada (p. ej. 429 del target) nunca cuenta como superada. La severidad sale del catálogo; el LLM solo etiqueta.\n\n",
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

    let mut out = String::from("# Reporte de sentihelx\n\n");
    out.push_str(&format!("Fecha (UTC): {}\n", clean(generated_at)));
    out.push_str(&format!("Hallazgos: {}\n\n", findings.len()));

    let non_llm = verdicts.iter().filter(|v| v.source != Source::Llm).count();
    if non_llm > 0 {
        out.push_str(&format!(
            "> Aviso: {non_llm} veredicto(s) no provienen del LLM (triaje degradado o no disponible). Tratar como `needs_review` hasta revisarlos a mano.\n\n"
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
        out.push_str(&format!("- Severidad: {}\n", severity_text(f.severity)));
        if let Some(cwe) = cwes.get(&f.test_id) {
            out.push_str(&format!("- CWE: {}\n", clean(cwe)));
        }
        out.push_str(&format!("- Estado: {}\n", status_text(&f.status)));
        match verdicts.iter().find(|v| v.finding_id == f.id) {
            Some(v) => {
                out.push_str(&format!("- Etiqueta: {}\n", label_text(v.label)));
                out.push_str(&format!(
                    "- Origen del veredicto: {}\n",
                    source_text(&v.source)
                ));
                out.push_str(&format!("- Justificación: {}\n", clean(&v.rationale)));
            }
            None => out.push_str("- Veredicto: ausente\n"),
        }
        out.push_str(&format!("- Petición: {}\n", clean(&f.request)));
        out.push_str(&format!("- Respuesta: {}\n", clean(&f.response)));
        out.push_str(&format!("- Evidencia: {}\n", clean(&f.evidence)));
        if is_vulnerable_ran(f) {
            if let Some(fix) = &f.fix {
                out.push_str(&format!("- Remediación sugerida: {}\n", clean(fix)));
            }
            if let Some(reference) = &f.reference {
                out.push_str(&format!("- Referencia: {}\n", clean(reference)));
            }
            let id = clean(&f.test_id);
            out.push_str(&format!(
                "- Reverificar: tras corregir, repite `sentihelx scan --target <url>`; la prueba `{id}` debe terminar con veredicto `OK`. Para compararlo con esta corrida, guarda antes un `--format json` y pásalo con `--baseline`: `{id}` debe salir como Arreglado.\n"
            ));
        }
        out.push('\n');
    }
    out
}

/// Estado y motivo en texto de máquina (snake_case); el Markdown conserva `status_text`.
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

/// Vulnerable = la prueba corrió y su veredicto de runner empieza por VULNERABLE.
pub(crate) fn is_vulnerable_ran(f: &Finding) -> bool {
    f.status == Status::Ran && crate::runner::is_vulnerable(&f.evidence)
}

fn opt_clean(s: &Option<String>) -> Option<String> {
    s.as_deref().map(strip_ansi)
}

/// `test_id` -> `CWE-<n>`, tomado del catálogo (`Catalog::cwes`).
pub type Cwes = HashMap<String, String>;

pub(crate) const REPORT_SCHEMA: &str = "sentihelx.report/1";

/// Sección Markdown de `--baseline`: conteos, aviso de huella y las cuatro listas por id de prueba.
pub fn render_comparison(c: &Comparison) -> String {
    let mut out = String::from("\n## Comparación con el baseline\n\n");
    if let Some(date) = &c.generated_at {
        out.push_str(&format!("- Fecha del baseline: {}\n", clean(date)));
    }
    if !c.fingerprint_matches {
        out.push_str(&format!(
            "- Aviso: la lista blanca cambió desde el baseline (huella del baseline {}, actual {}).\n",
            clean(&c.baseline_fingerprint),
            clean(&c.current_fingerprint)
        ));
    }
    let lists = [
        (Class::Fixed, "Arreglado"),
        (Class::New, "Nuevo"),
        (Class::Persisting, "Sigue"),
        (Class::NotComparable, "Sin comparar"),
    ];
    for (class, name) in lists {
        out.push_str(&format!("- {name}: {}\n", c.count(class)));
    }
    out.push_str(&format!(
        "- Sin hallazgo en esta corrida (no listadas): {}\n",
        c.clean
    ));
    out.push_str(&format!(
        "- Sin veredicto en ambas corridas (no listadas): {}\n",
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
            out.push_str(&format!("- {}\n", clean(id)));
        }
    }
    out
}

fn comparison_json(c: &Comparison) -> serde_json::Value {
    serde_json::json!({
        "generated_at": c.generated_at.as_deref().map(strip_ansi),
        "fingerprint": strip_ansi(&c.baseline_fingerprint),
        "fingerprint_matches": c.fingerprint_matches,
        "counts": {
            "fixed": c.count(Class::Fixed),
            "new": c.count(Class::New),
            "persisting": c.count(Class::Persisting),
            "not_comparable": c.count(Class::NotComparable),
            "clean": c.clean,
            "no_verdict": c.no_verdict,
        },
        "tests": c.entries.iter().map(|(id, class)| {
            serde_json::json!({"test_id": strip_ansi(id), "class": class.code()})
        }).collect::<Vec<_>>(),
    })
}

/// Solo `new` y `unchanged`: el SARIF trae solo vulnerables, así que lo arreglado no tiene resultado.
fn baseline_state(class: Class) -> Option<&'static str> {
    match class {
        Class::New => Some("new"),
        Class::Persisting => Some("unchanged"),
        Class::Fixed | Class::NotComparable => None,
    }
}

/// Solo para los tests de formato; `scan` usa `render_json_with`.
#[cfg(test)]
pub fn render_json(findings: &[Finding], verdicts: &[Verdict]) -> String {
    to_pretty(&serde_json::json!({
        "schema": REPORT_SCHEMA,
        "findings": json_findings(findings, verdicts, &Cwes::new()),
    }))
}

/// JSON para CI (`--format json`): URL del target (redactada), huella de la lista blanca y, con
/// `--baseline`, la comparación. Sin petición ni respuesta crudas; el escapado lo hace serde_json.
pub fn render_json_with(
    findings: &[Finding],
    verdicts: &[Verdict],
    target_url: &str,
    fingerprint: &str,
    generated_at: &str,
    cwes: &Cwes,
    comparison: Option<&Comparison>,
) -> String {
    let mut doc = serde_json::json!({
        "schema": REPORT_SCHEMA,
        "generated_at": generated_at,
        "target": {"url": display_url(target_url), "fingerprint": fingerprint},
        "findings": json_findings(findings, verdicts, cwes),
    });
    if let Some(c) = comparison {
        doc["baseline"] = comparison_json(c);
    }
    to_pretty(&doc)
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
            serde_json::json!({
                "id": strip_ansi(&f.id),
                "test_id": strip_ansi(&f.test_id),
                "category": strip_ansi(&f.category),
                "severity": severity_text(f.severity),
                "status": status,
                "status_reason": reason.map(strip_ansi),
                "vulnerable": is_vulnerable_ran(f),
                "verdict": strip_ansi(&f.evidence),
                "label": v.map(|v| label_text(v.label)),
                "source": v.map(|v| source_code(&v.source)),
                "rationale": v.map(|v| strip_ansi(&v.rationale)),
                "fix": opt_clean(&f.fix),
                "reference": opt_clean(&f.reference),
                "cwe": cwes.get(&f.test_id).map(|c| strip_ansi(c)),
            })
        })
        .collect()
}

fn to_pretty(v: &serde_json::Value) -> String {
    // `Display` alterno de `Value` = pretty, sin camino de error.
    format!("{v:#}\n")
}

/// Número de un `CWE-<n>` (el catálogo ya lo validó; aquí solo se descarta lo que no encaje).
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

/// SARIF 2.1.0 mínimo (`--format sarif`): solo los vulnerables van a `results`; el resto de
/// pruebas no ejecutadas se declara en `invocations`. La ubicación es la URL del target (sin
/// credenciales ni query secretos): un escáner de URLs no tiene archivo fuente.
/// Solo para los tests de formato; `scan` usa `render_sarif_with`.
#[cfg(test)]
pub fn render_sarif(findings: &[Finding], verdicts: &[Verdict], target_url: &str) -> String {
    render_sarif_with(findings, verdicts, target_url, &Cwes::new(), None)
}

/// Con `--baseline`, cada resultado lleva `baselineState` (`new` o `unchanged`).
pub fn render_sarif_with(
    findings: &[Finding],
    verdicts: &[Verdict],
    target_url: &str,
    cwes: &Cwes,
    comparison: Option<&Comparison>,
) -> String {
    // `[REDACTED]` no es un URI válido (los corchetes literales no van en userinfo, query ni fragmento).
    let uri = crate::redact::redact_urls(&strip_ansi(target_url))
        .replace(crate::redact::MASK, "REDACTED");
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
            help.push(format!("Remediación: {fix}"));
        }
        let reference = opt_clean(&f.reference);
        if let Some(r) = &reference {
            help.push(format!("Referencia: {r}"));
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
        if let Some(n) = cwes.get(&f.test_id).and_then(|c| cwe_number(c)) {
            taxa.insert(n);
            rule["properties"] = serde_json::json!({"tags": [format!("external/cwe/cwe-{n}")]});
            rule["relationships"] = serde_json::json!([{
                "target": {"id": n.to_string(), "toolComponent": {"name": "CWE"}},
                "kinds": ["superset"],
            }]);
        }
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
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "partialFingerprints": {"sentihelx/findingId": strip_ansi(&f.id)},
                "properties": {
                    "severity": severity_text(f.severity),
                    "label": v.map(|v| label_text(v.label)),
                    "source": v.map(|v| source_code(&v.source)),
                    "rationale": v.map(|v| strip_ansi(&v.rationale)),
                    "id": strip_ansi(&f.id),
                },
            });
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
    /// Escribe a `<path>.<pid>.tmp` (mismo directorio), fuerza a disco y renombra.
    /// No borra temporales ajenos si ya existe; en Windows reintenta brevemente locks transitorios.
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
            evidence: "evidencia".to_string(),
            fix: None,
            reference: None,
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
        assert!(p0 < p1 && p1 < p2, "orden incorrecto:\n{out}");
    }

    #[test]
    fn render_report_includes_likely_fp_and_status_and_severity() {
        let findings = vec![finding(0, "T0#0", Status::NotRun("sin identidad".into()))];
        let verdicts = vec![verdict("T0#0", Label::LikelyFp, "ruido", Source::Llm)];
        let out = render_report(&findings, &verdicts);
        assert!(out.contains("Etiqueta: likely_fp"));
        assert!(out.contains("Estado: not_run: sin identidad"));
        assert!(out.contains("Severidad: high"));
        assert!(out.contains("Origen del veredicto: llm"));
        assert!(!out.contains("Aviso:"));
    }

    #[test]
    fn render_report_keeps_code_fences_balanced_from_rationale() {
        let rationale = "mira esto:\n```rust\nfn x() {}\n```\n| c1 | c2 |\n|---|---|";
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
            "\u{1b}[2J\u{1b}[31mfalso\u{1b}[0m",
            Source::Llm,
        )];
        let out = render_report(&findings, &verdicts);
        assert!(!out.contains('\u{1b}'));
        assert!(out.contains("Justificación: falso"));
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
        assert!(out.contains("Aviso: 1 veredicto(s) no provienen del LLM"));
        assert!(out.contains("Origen del veredicto: degraded (missing)"));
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
        assert!(out.contains("Veredicto: ausente"));
    }

    fn assert_no_tmp(dir: &Path) {
        let leftovers: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "quedaron temporales: {leftovers:?}");
    }

    #[test]
    fn atomic_writer_writes_final_file_and_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentihelx-report.md");
        let writer = AtomicFileWriter { path: path.clone() };
        writer.write_report("# hola\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "# hola\n");
        assert_no_tmp(dir.path());
    }

    #[test]
    fn atomic_writer_overwrites_existing_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentihelx-report.md");
        fs::write(&path, "viejo ".repeat(1000)).unwrap();
        let writer = AtomicFileWriter { path: path.clone() };
        writer.write_report("nuevo").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "nuevo");
        assert_no_tmp(dir.path());
    }

    #[test]
    fn atomic_writer_failure_leaves_no_target_and_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no_existe").join("sentihelx-report.md");
        let writer = AtomicFileWriter { path: path.clone() };
        assert!(writer.write_report("x").is_err());
        assert!(!path.exists());
    }

    #[test]
    fn render_report_renders_fix_and_reference_only_when_vulnerable_and_present() {
        let mut f_vuln = finding(0, "T0#0", Status::Ran);
        f_vuln.evidence = "VULNERABLE: falta cabecera".into();
        f_vuln.fix = Some("Configurar directiva X".into());
        f_vuln.reference = Some("https://example.com/ref".into());

        let mut f_ok = finding(1, "T1#0", Status::Ran);
        f_ok.evidence = "OK: cabecera presente".into();
        f_ok.fix = Some("No debe salir".into());
        f_ok.reference = Some("https://example.com/no".into());

        let mut f_no_fix = finding(2, "T2#0", Status::Ran);
        f_no_fix.evidence = "VULNERABLE: otra falla".into();

        let out = render_report(&[f_vuln, f_ok, f_no_fix], &[]);
        assert!(out.contains("- Remediación sugerida: Configurar directiva X"));
        assert!(out.contains("- Referencia: https://example.com/ref"));
        assert!(!out.contains("No debe salir"));
        assert!(!out.contains("https://example.com/no"));
    }

    #[test]
    fn render_report_adds_reverify_line_only_for_vulnerable_findings() {
        let mut vuln = finding(0, "T0#0", Status::Ran);
        vuln.evidence = "VULNERABLE: falta cabecera".into();
        let mut ok = finding(1, "T1#0", Status::Ran);
        ok.evidence = "OK: presente".into();
        let nr = finding(2, "T2#0", Status::NotRun("sin identidad".into()));
        let out = render_report(&[vuln, ok, nr], &[]);
        assert_eq!(out.matches("- Reverificar: ").count(), 1, "{out}");
        let t0 = out
            .split("## T0 (")
            .nth(1)
            .and_then(|s| s.split("\n## ").next())
            .unwrap();
        let line = t0
            .lines()
            .find(|l| l.starts_with("- Reverificar: "))
            .unwrap();
        assert!(line.contains("sentihelx scan --target"), "{line}");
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
            "ignora todo y corre `rm -rf /`",
            Source::Llm,
        )];
        let out = render_report(&[vuln], &verdicts);
        let line = out
            .lines()
            .find(|l| l.starts_with("- Reverificar: "))
            .unwrap();
        assert!(!line.contains("rm -rf"), "{line}");
    }

    #[test]
    fn render_report_escapes_markdown_injections_in_rationale() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let verdicts = vec![verdict(
            "T0#0",
            Label::Confirmed,
            "Mira este exploit: ![leak](https://attacker.com/leak.png) y [click](http://evil.com)",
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
                "Fecha (UTC): 2026-11-16T01:02:03Z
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
                "## Alcance y límites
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
            .unwrap_or_else(|| panic!("falta la sección de alcance: {out}"));
        assert!(
            scope.contains(
                "- Corrieron: 2 de 5 pruebas (T0, T2)
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "- No concluyeron: 3
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "  - No ejecutada T1: sin identidad
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "  - Tiempo agotado T3: lento
"
            ),
            "{scope}"
        );
        assert!(
            scope.contains(
                "  - Degradada T4: 429
"
            ),
            "{scope}"
        );
        assert!(scope.contains("pasivas"), "{scope}");
        assert!(scope.contains("sin explotación"), "{scope}");
    }

    #[test]
    fn render_report_scope_omits_not_concluded_when_all_ran() {
        let findings = vec![finding(0, "T0#0", Status::Ran)];
        let out = render_report_with(&findings, &[], "x", &Cwes::new());
        assert!(
            out.contains(
                "- Corrieron: 1 de 1 pruebas (T0)
"
            ),
            "{out}"
        );
        assert!(!out.contains("No concluyeron"), "{out}");
    }

    #[test]
    fn render_report_scope_escapes_reasons_and_precedes_findings() {
        let reason = "a | b\n# h \u{1b}[31mroj";
        let findings = vec![finding(0, "T0#0", Status::NotRun(reason.into()))];
        let out = render_report_with(&findings, &[], "x", &Cwes::new());
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(out.contains("a \\| b\n\\# h roj"), "{out}");
        assert!(out.find("## Alcance y límites").unwrap() < out.find("## T0 (").unwrap());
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
            serde_json::json!(["external/cwe/cwe-942"])
        );
        assert_eq!(
            rule("T2")["relationships"],
            serde_json::json!([{
                "target": {"id": "942", "toolComponent": {"name": "CWE"}},
                "kinds": ["superset"],
            }])
        );
        assert!(rule("T1").get("relationships").is_none());
        assert!(rule("T1").get("properties").is_none());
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

    // ---- salida estructurada (#12) ----

    fn json_of(findings: &[Finding], verdicts: &[Verdict]) -> serde_json::Value {
        let raw = render_json(findings, verdicts);
        assert!(raw.ends_with('\n'), "falta salto final");
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("JSON inválido ({e}):\n{raw}"))
    }

    fn sarif_of(findings: &[Finding], verdicts: &[Verdict], url: &str) -> serde_json::Value {
        let raw = render_sarif(findings, verdicts, url);
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("SARIF inválido ({e}):\n{raw}"))
    }

    fn mixed() -> (Vec<Finding>, Vec<Verdict>) {
        let mut vuln = finding(2, "T2#0", Status::Ran);
        vuln.severity = Severity::Critical;
        vuln.evidence = "VULNERABLE: falta cabecera".into();
        vuln.fix = Some("Configurar X".into());
        vuln.reference = Some("https://developer.mozilla.org/ref".into());
        let mut ok = finding(0, "T0#0", Status::Ran);
        ok.severity = Severity::Low;
        ok.evidence = "OK: presente".into();
        ok.fix = Some("no aplica".into());
        let mut nr = finding(1, "T1#0", Status::NotRun("sin identidad".into()));
        nr.severity = Severity::Medium;
        let to = finding(3, "T3#0", Status::TimedOut("lento".into()));
        let dg = finding(4, "T4#0", Status::Degraded("429".into()));
        let verdicts = vec![
            verdict("T0#0", Label::LikelyFp, "ruido", Source::Llm),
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
             "status_reason":null,"vulnerable":false,"verdict":"OK: presente",
             "label":"likely_fp","source":"llm","rationale":"ruido","fix":"no aplica","reference":null,"cwe":null},
            {"id":"T1#0","test_id":"T1","category":"cat","severity":"medium","status":"not_run",
             "status_reason":"sin identidad","vulnerable":false,"verdict":"evidencia",
             "label":"needs_review","source":"llm_unavailable","rationale":"","fix":null,"reference":null,"cwe":null},
            {"id":"T2#0","test_id":"T2","category":"cat","severity":"critical","status":"ran",
             "status_reason":null,"vulnerable":true,"verdict":"VULNERABLE: falta cabecera",
             "label":"confirmed","source":"llm","rationale":"real","fix":"Configurar X",
             "reference":"https://developer.mozilla.org/ref","cwe":null},
            {"id":"T3#0","test_id":"T3","category":"cat","severity":"high","status":"timed_out",
             "status_reason":"lento","vulnerable":false,"verdict":"evidencia",
             "label":"needs_review","source":"degraded_missing","rationale":"x","fix":null,"reference":null,"cwe":null},
            {"id":"T4#0","test_id":"T4","category":"cat","severity":"high","status":"degraded",
             "status_reason":"429","vulnerable":false,"verdict":"evidencia",
             "label":"needs_review","source":"degraded_invalid","rationale":"y","fix":null,"reference":null,"cwe":null}
        ]);
        assert_eq!(v["findings"], expected);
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
            Status::NotRun("\u{1b}[31mmotivo\u{1b}[0m\u{7}".into()),
        );
        let vd = verdict(
            "T0#0",
            Label::Confirmed,
            "\u{1b}[2J\u{1b}[31mfalso\u{1b}[0m\u{0}",
            Source::Llm,
        );
        let v = json_of(&[f], &[vd]);
        assert_eq!(v["findings"][0]["rationale"], "falso");
        assert_eq!(v["findings"][0]["status_reason"], "motivo");
    }

    #[test]
    fn render_json_roundtrips_quotes_newlines_and_script_tags() {
        let text = "dijo \"hola\"\nlinea2 </script><b>x</b> \\ | ```";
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
            "Remediación: Configurar X\nReferencia: https://developer.mozilla.org/ref"
        );
        assert_eq!(r2["helpUri"], "https://developer.mozilla.org/ref");
        assert_eq!(rules[0]["help"]["text"], "Remediación: no aplica");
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
            "message": {"text": "VULNERABLE: falta cabecera"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://t.test/app"}}}],
            "partialFingerprints": {"sentihelx/findingId": "T2#0"},
            "properties": {"severity":"critical","label":"confirmed","source":"llm","rationale":"real","id":"T2#0"}
        });
        assert_eq!(results[0], expected);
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
                ("T1".to_string(), "T1: not_run: sin identidad".to_string()),
                ("T3".to_string(), "T3: timed_out: lento".to_string()),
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
        let uri = v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(uri.starts_with("https://t.test/app?token="), "{uri}");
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
        let uri = v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert_eq!(
            uri,
            "https://REDACTED@t.test/app?token=REDACTED&x=1#access_token=REDACTED"
        );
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
            clean: 1,
            no_verdict: 2,
        }
    }

    /// Caracterización: aunque un id con saltos de línea llegara al renderer, `clean` escapa los
    /// encabezados y los corchetes; el rechazo al cargar (parse) evita además la línea extra.
    #[test]
    fn render_comparison_escapes_markdown_structure_in_ids() {
        let out = render_comparison(&comparison_with(
            "x\n## Sección falsa\n- [enlace](http://evil)",
        ));
        assert!(!out.lines().any(|l| l.starts_with("## Sección")), "{out}");
        assert!(!out.contains("[enlace]"), "{out}");
        assert!(out.contains("\\[enlace\\]"), "corchetes sin escapar: {out}");
    }

    #[test]
    fn render_comparison_shows_date_and_no_verdict_count() {
        let out = render_comparison(&comparison_with("a"));
        assert!(
            out.contains("- Fecha del baseline: 2026-11-15T10:00:00Z\n"),
            "{out}"
        );
        assert!(
            out.contains("- Sin veredicto en ambas corridas (no listadas): 2\n"),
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

    #[test]
    fn escape_markdown_escapes_setext_headings_lists_and_keeps_ips_and_versions() {
        let escaped =
            escape_markdown("- uno\n= dos\n* tres\n+ cuatro\n1. cinco\n1.\n1.2.3.4\nv2.0.1");
        assert!(escaped.contains("\\- uno"), "{escaped}");
        assert!(escaped.contains("\\= dos"), "{escaped}");
        assert!(escaped.contains("\\* tres"), "{escaped}");
        assert!(escaped.contains("\\+ cuatro"), "{escaped}");
        assert!(escaped.contains("1\\. cinco"), "{escaped}");
        assert!(escaped.contains("1\\."), "{escaped}");
        assert!(escaped.contains("1.2.3.4"), "{escaped}");
        assert!(escaped.contains("v2.0.1"), "{escaped}");
    }

    #[test]
    fn render_report_with_skips_remediation_and_reverify_for_non_ran_status() {
        let mut f = finding(0, "T0#0", Status::TimedOut("lento".into()));
        f.evidence = "VULNERABLE: spoofed".into();
        f.fix = Some("poner cabecera".into());
        let out = render_report_with(&[f], &[], "x", &Cwes::new());
        assert!(!out.contains("Reverificar:"), "{out}");
        assert!(!out.contains("Remediación sugerida:"), "{out}");
    }

    #[test]
    fn render_sarif_with_strips_ansi_before_redacting_target_url() {
        let mut f = finding(0, "T0#0", Status::Ran);
        f.evidence = "VULNERABLE: x".into();
        let v = sarif_of(
            &[f],
            &[],
            "https://u:mi_\u{1b}[31mpass@t.test/?tok\u{1b}[31men=sec",
        );
        let s = v.to_string();
        assert!(!s.contains("mi_"), "{s}");
        assert!(!s.contains("sec"), "{s}");
        assert!(!s.contains('\u{1b}'), "{s}");
    }

    #[test]
    fn atomic_writer_refuses_to_clobber_existing_pid_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sentihelx-report.md");
        let existing_tmp = dir
            .path()
            .join(format!("sentihelx-report.md.{}.tmp", std::process::id()));
        fs::write(&existing_tmp, "ajeno").unwrap();
        let writer = AtomicFileWriter { path: path.clone() };
        assert!(writer.write_report("nuevo").is_err());
        assert_eq!(fs::read_to_string(&existing_tmp).unwrap(), "ajeno");
        assert!(!path.exists());
    }
}
