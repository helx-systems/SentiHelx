//! Render del reporte Markdown y escritura atómica (TRD §3, G4.2).

use crate::redact::strip_ansi;
use crate::types::{DegradedReason, Finding, Label, Severity, Source, Status, Verdict};
use std::fs::{self, File};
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
        if trimmed.starts_with('#') {
            out.push('\\');
        }
        for c in trimmed.chars() {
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

fn severity_text(s: Severity) -> &'static str {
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
fn clean(s: &str) -> String {
    escape_markdown(&strip_ansi(s))
}

pub fn render_report(findings: &[Finding], verdicts: &[Verdict]) -> String {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by_key(|f| f.order);

    let mut out = String::from("# Reporte de centinela\n\n");
    out.push_str(&format!("Hallazgos: {}\n\n", findings.len()));

    let non_llm = verdicts.iter().filter(|v| v.source != Source::Llm).count();
    if non_llm > 0 {
        out.push_str(&format!(
            "> Aviso: {non_llm} veredicto(s) no provienen del LLM (triaje degradado o no disponible). Tratar como `needs_review` hasta revisarlos a mano.\n\n"
        ));
    }

    for f in ordered {
        out.push_str(&format!(
            "## {} ({})\n\n",
            clean(&f.test_id),
            clean(&f.category)
        ));
        out.push_str(&format!("- ID: {}\n", clean(&f.id)));
        out.push_str(&format!("- Severidad: {}\n", severity_text(f.severity)));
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
        if crate::runner::is_vulnerable(&f.evidence) {
            if let Some(fix) = &f.fix {
                out.push_str(&format!("- Remediación sugerida: {}\n", clean(fix)));
            }
            if let Some(reference) = &f.reference {
                out.push_str(&format!("- Referencia: {}\n", clean(reference)));
            }
        }
        out.push('\n');
    }
    out
}

/// Abstracción para inyectar el escritor en el flujo (y simularlo en tests de G3.3).
pub trait ReportWriter {
    fn write_report(&self, content: &str) -> io::Result<()>;
}

pub struct AtomicFileWriter {
    pub path: PathBuf,
}

impl ReportWriter for AtomicFileWriter {
    /// Escribe a `<path>.tmp` (mismo directorio), fuerza a disco y renombra.
    /// En Windows, `fs::rename` usa MOVEFILE_REPLACE_EXISTING, así que reemplaza el destino.
    fn write_report(&self, content: &str) -> io::Result<()> {
        let mut tmp_name = self.path.as_os_str().to_owned();
        tmp_name.push(".tmp");
        let tmp = PathBuf::from(tmp_name);

        if let Err(e) = write_synced(&tmp, content).and_then(|()| fs::rename(&tmp, &self.path)) {
            // Limpieza tras un error: el error original es el que importa.
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

fn write_synced(path: &Path, content: &str) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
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

    #[test]
    fn atomic_writer_writes_final_file_and_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reporte.md");
        let writer = AtomicFileWriter { path: path.clone() };
        writer.write_report("# hola\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "# hola\n");
        assert!(!dir.path().join("reporte.md.tmp").exists());
    }

    #[test]
    fn atomic_writer_overwrites_existing_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reporte.md");
        fs::write(&path, "viejo ".repeat(1000)).unwrap();
        let writer = AtomicFileWriter { path: path.clone() };
        writer.write_report("nuevo").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "nuevo");
        assert!(!dir.path().join("reporte.md.tmp").exists());
    }

    #[test]
    fn atomic_writer_failure_leaves_no_target_and_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no_existe").join("reporte.md");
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
}
