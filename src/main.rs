mod config;
mod eval;
mod llm;
mod redact;
mod report;
mod runner;
mod triage;
mod types;

use std::fmt;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::{Catalog, Target};
use crate::llm::Backend;
use crate::redact::strip_ansi;
use crate::report::{render_report, AtomicFileWriter, ReportWriter};
use crate::triage::TriageError;
use crate::types::{DegradedReason, Finding, Label, Source, Status, Verdict};

const LLM_TIMEOUT: Duration = Duration::from_secs(50);

/// Los tests de integración acortan el timeout; en release es siempre 50 s.
fn llm_timeout() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("CENTINELA_TEST_LLM_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return Duration::from_millis(ms);
    }
    LLM_TIMEOUT
}
const EXIT_CONFIG: u8 = 1;
const EXIT_DECLINED: u8 = 2;
/// Ctrl+C: 128 + SIGINT. La escritura atómica del reporte garantiza que no queda uno parcial.
const EXIT_INTERRUPTED: i32 = 130;

#[derive(Parser)]
#[command(
    name = "centinela",
    version,
    about = "Escáner de seguridad local con triaje LLM"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Corre el catálogo contra un target autorizado y genera el reporte
    Scan(ScanArgs),
    /// Mide precisión/recall del triaje contra el fixture expected.toml (no valida targets.toml)
    Eval(EvalArgs),
}

#[derive(Args)]
struct EvalArgs {
    #[arg(long, default_value = "expected.toml")]
    expected: PathBuf,
    /// Además de stdout, escribe el reporte (atómico) en esta ruta
    #[arg(long)]
    out: Option<PathBuf>,
    #[command(flatten)]
    llm: LlmArgs,
}

#[derive(Args)]
struct ScanArgs {
    /// URL del target (debe estar en targets.toml con owner = true)
    #[arg(long)]
    target: String,
    /// Imprime el plan y sale sin mandar ningún request
    #[arg(long)]
    dry_run: bool,
    /// Salta la confirmación interactiva
    #[arg(long)]
    yes: bool,
    #[arg(long, default_value = "targets.toml")]
    targets: PathBuf,
    #[arg(long, default_value = "catalog.toml")]
    catalog: PathBuf,
    #[arg(long, default_value = "reporte.md")]
    report: PathBuf,
    #[command(flatten)]
    llm: LlmArgs,
}

/// Selección de backend LLM compartida por `scan` y `eval`.
#[derive(Args)]
struct LlmArgs {
    /// Comando del LLM (prompt por stdin, respuesta por stdout), p. ej. `claude -p`
    #[arg(long, env = "CENTINELA_LLM_CMD", conflicts_with_all = ["llm_url", "llm_model"])]
    llm_cmd: Option<String>,
    /// Endpoint compatible con OpenAI /v1/chat/completions (requiere --llm-model)
    #[arg(long, requires = "llm_model")]
    llm_url: Option<String>,
    #[arg(long, requires = "llm_url")]
    llm_model: Option<String>,
}

impl LlmArgs {
    /// `None` = sin LLM configurado (no es error). La key HTTP es opcional y solo viene del entorno.
    fn backend(&self) -> Option<Backend> {
        match (&self.llm_cmd, &self.llm_url, &self.llm_model) {
            (Some(c), _, _) if !c.trim().is_empty() => Some(Backend::Cmd(c.clone())),
            (_, Some(url), Some(model)) => Some(Backend::Http {
                url: url.clone(),
                model: model.clone(),
                key: std::env::var("CENTINELA_LLM_KEY")
                    .ok()
                    .filter(|k| !k.is_empty()),
            }),
            _ => None,
        }
    }
}

/// Error terminal del CLI con su código de salida.
struct CliError {
    code: u8,
    msg: String,
}

impl CliError {
    fn new(code: u8, msg: impl fmt::Display) -> Self {
        Self {
            code,
            msg: strip_ansi(&msg.to_string()),
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(e) = ctrlc::set_handler(|| std::process::exit(EXIT_INTERRUPTED)) {
        eprintln!("error: no se pudo instalar el manejador de Ctrl+C: {e}");
        return ExitCode::from(EXIT_CONFIG);
    }
    let result = match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Eval(args) => run_eval(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e.msg);
            ExitCode::from(e.code)
        }
    }
}

fn scan(args: &ScanArgs) -> Result<(), CliError> {
    let targets_src = std::fs::read_to_string(&args.targets).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CliError::new(
                EXIT_CONFIG,
                format!(
                    "no existe {}: créalo (fuera de git) con un [[target]] que declare url y owner = true, o indica otra ruta con --targets",
                    args.targets.display()
                ),
            )
        } else {
            CliError::new(EXIT_CONFIG, format!("no se pudo leer {}: {e}", args.targets.display()))
        }
    })?;
    let targets = config::load_targets(&targets_src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", args.targets.display())))?;
    let wanted = args.target.trim_end_matches('/');
    let target: &Target = targets
        .targets
        .iter()
        .find(|t| t.url.trim_end_matches('/') == wanted)
        .ok_or_else(|| {
            CliError::new(
                EXIT_CONFIG,
                format!("target no autorizado en targets.toml: {}", args.target),
            )
        })?;

    let catalog_src = std::fs::read_to_string(&args.catalog).map_err(|e| {
        CliError::new(
            EXIT_CONFIG,
            format!("no se pudo leer {}: {e}", args.catalog.display()),
        )
    })?;
    let catalog: Catalog = config::load_catalog(&catalog_src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", args.catalog.display())))?;

    let addr = runner::resolve_target(target).map_err(|e| CliError::new(EXIT_CONFIG, e))?;

    print_plan(args, target, addr, &catalog);
    if args.dry_run {
        println!("--dry-run: no se mandó ningún request.");
        return Ok(());
    }
    confirm(args.yes)?;

    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("no se pudo formatear la hora: {e}")))?;
    println!("Ejecutando {} prueba(s)...", catalog.tests.len());
    let findings = runner::run(&catalog, target, addr, &now);
    print_progress(&findings);

    #[allow(unused_mut)] // solo se muta en debug (hook de test)
    let (mut outcome, llm_failure) = triage_findings(&findings, args.llm.backend().as_ref());
    #[cfg(debug_assertions)]
    if std::env::var("CENTINELA_TEST_FORCE_ID_MISMATCH").as_deref() == Ok("1") {
        outcome.verdicts.pop(); // simula un bug de merge: solo para el test de exit 3
    }
    let degraded = llm_failure.is_some()
        || outcome
            .verdicts
            .iter()
            .any(|v| matches!(v.source, Source::Degraded(_)));
    for a in &outcome.anomalies {
        println!("anomalía del triaje: {}", strip_ansi(a));
    }

    let writer = AtomicFileWriter {
        path: args.report.clone(),
    };
    triage::publish(
        &findings,
        &outcome.verdicts,
        || render_report(&findings, &outcome.verdicts),
        &|content| writer.write_report(content),
    )
    .map_err(|e| CliError::new(e.exit_code() as u8, e))?;

    if degraded {
        let why = llm_failure.unwrap_or_else(|| "veredictos fuera de esquema o ausentes".into());
        println!(
            "ADVERTENCIA: triaje degradado ({}). Los hallazgos ejecutados quedan en needs_review hasta revisarlos a mano.",
            strip_ansi(&why)
        );
    }
    println!("{}", summary(&findings, &outcome.verdicts));
    println!("Reporte: {}", args.report.display());
    Ok(())
}

fn run_eval(args: &EvalArgs) -> Result<(), CliError> {
    let src = std::fs::read_to_string(&args.expected).map_err(|e| {
        CliError::new(
            EXIT_CONFIG,
            format!("no se pudo leer {}: {e}", args.expected.display()),
        )
    })?;
    let fixture = eval::load(&src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", args.expected.display())))?;
    let backend = args.llm.backend().ok_or_else(|| {
        CliError::new(
            EXIT_CONFIG,
            "eval requiere un LLM: usa --llm-cmd o --llm-url con --llm-model",
        )
    })?;
    println!("Evaluando el holdout con 1 llamada al LLM...");
    let evaluation = eval::run(&fixture, Some(&backend), llm_timeout())
        .map_err(|e| CliError::new(EXIT_CONFIG, e))?;
    let report = eval::render(&evaluation).map_err(|e| CliError::new(EXIT_CONFIG, e))?;
    if let Some(path) = &args.out {
        AtomicFileWriter { path: path.clone() }
            .write_report(&report)
            .map_err(|e| {
                CliError::new(
                    EXIT_CONFIG,
                    format!("no se pudo escribir {}: {e}", path.display()),
                )
            })?;
    }
    println!("{report}");
    Ok(())
}

fn print_plan(args: &ScanArgs, target: &Target, addr: std::net::SocketAddr, catalog: &Catalog) {
    println!("Target: {}", target.url);
    println!(
        "Autorizado por {} (owner = true); IP fijada para toda la corrida: {}",
        args.targets.display(),
        addr.ip()
    );
    println!("Pruebas:");
    for (i, t) in catalog.tests.iter().enumerate() {
        let path = t
            .path
            .as_deref()
            .or(t.path_template.as_deref())
            .unwrap_or("-");
        let note = if t.enabled { "" } else { " [deshabilitada]" };
        println!(
            "  [{}/{}] {} ({} {}){note}",
            i + 1,
            catalog.tests.len(),
            t.id,
            t.method,
            path
        );
    }
}

/// Sin TTY y sin --yes no se asume consentimiento.
fn confirm(yes: bool) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(CliError::new(
            EXIT_DECLINED,
            "sin terminal interactiva y sin --yes: no se manda ningún request",
        ));
    }
    match dialoguer::Confirm::new()
        .with_prompt("Mandar estas pruebas al target?")
        .default(false)
        .interact()
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(CliError::new(EXIT_DECLINED, "confirmación rechazada")),
        Err(e) => Err(CliError::new(
            EXIT_DECLINED,
            format!("confirmación no completada: {e}"),
        )),
    }
}

fn print_progress(findings: &[Finding]) {
    let total = findings.len();
    for (i, f) in findings.iter().enumerate() {
        let outcome = match &f.status {
            Status::Ran if f.evidence.starts_with("VULNERABLE") => "VULNERABLE".to_owned(),
            Status::Ran if f.evidence.starts_with("OK") => "OK".to_owned(),
            Status::Ran => "Ran".to_owned(),
            Status::NotRun(r) => format!("NotRun ({r})"),
            Status::TimedOut(r) => format!("TimedOut ({r})"),
            Status::Degraded(r) => format!("Degraded ({r})"),
        };
        println!(
            "[{}/{}] {}... {}",
            i + 1,
            total,
            strip_ansi(&f.test_id),
            strip_ansi(&outcome)
        );
    }
}

/// Triaje en una llamada. Devuelve el merge y, si el LLM no se pudo usar por red/clave/timeout,
/// la causa. ponytail: `triage::merge` marca todo error como Degraded(Invalid); aquí se reetiqueta
/// a LlmUnavailable cuando el fallo fue de transporte, sin tocar triage.rs.
fn triage_findings(
    findings: &[Finding],
    backend: Option<&Backend>,
) -> (triage::MergeOutcome, Option<String>) {
    let request = triage::build_request(findings);
    let sendable = findings.iter().any(|f| f.status == Status::Ran);
    if !sendable {
        return (triage::merge(findings, Ok(vec![])), None);
    }
    if backend.is_some() {
        println!("Triaje LLM (1 llamada)...");
        if matches!(backend, Some(llm::Backend::Cmd(_))) {
            println!(
                "Aviso: --llm-cmd recibe evidencia del target (dato no confiable). Si el CLI tiene herramientas, invócalo en modo solo texto (p. ej. `claude -p --tools \"\"`)."
            );
        }
    }
    match llm::call_triage(backend, &request, llm_timeout()) {
        Ok(text) => {
            let parsed = triage::parse_llm_response(&text);
            let why = parsed.as_ref().err().map(|e| e.to_string());
            (triage::merge(findings, parsed), why)
        }
        Err(e) => {
            let why = e.to_string();
            let mut outcome = triage::merge(findings, Err(TriageError::Parse(why.clone())));
            for v in &mut outcome.verdicts {
                if v.source == Source::Degraded(DegradedReason::Invalid) {
                    v.source = Source::LlmUnavailable;
                    v.rationale = format!("triaje no disponible: {why}");
                }
            }
            (outcome, Some(why))
        }
    }
}

fn summary(findings: &[Finding], verdicts: &[Verdict]) -> String {
    let (mut confirmed, mut review, mut fp, mut not_run, mut timed_out, mut degraded) =
        (0, 0, 0, 0, 0, 0);
    for f in findings {
        match &f.status {
            Status::NotRun(_) => not_run += 1,
            Status::TimedOut(_) => timed_out += 1,
            Status::Degraded(_) => degraded += 1,
            Status::Ran => match verdicts
                .iter()
                .find(|v| v.finding_id == f.id)
                .map(|v| v.label)
            {
                Some(Label::Confirmed) => confirmed += 1,
                Some(Label::LikelyFp) => fp += 1,
                Some(Label::NeedsReview) | None => review += 1,
            },
        }
    }
    let mut s =
        format!("{confirmed} confirmed, {review} needs_review, {fp} likely_fp, {not_run} NotRun");
    if timed_out > 0 {
        s.push_str(&format!(", {timed_out} TimedOut"));
    }
    if degraded > 0 {
        s.push_str(&format!(", {degraded} Degraded"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Severity;

    fn f(n: usize, status: Status) -> Finding {
        Finding {
            id: format!("t{n}#1"),
            test_id: format!("t{n}"),
            category: "c".into(),
            severity: Severity::Low,
            order: n,
            status,
            request: String::new(),
            response: String::new(),
            evidence: String::new(),
        }
    }

    fn v(n: usize, label: Label) -> Verdict {
        Verdict {
            finding_id: format!("t{n}#1"),
            label,
            rationale: String::new(),
            source: Source::Llm,
        }
    }

    #[test]
    fn summary_counts_each_class_once() {
        let findings = vec![
            f(0, Status::Ran),
            f(1, Status::Ran),
            f(2, Status::Ran),
            f(3, Status::NotRun("x".into())),
            f(4, Status::TimedOut("x".into())),
        ];
        let verdicts = vec![
            v(0, Label::Confirmed),
            v(1, Label::NeedsReview),
            v(2, Label::LikelyFp),
            v(3, Label::NeedsReview),
            v(4, Label::NeedsReview),
        ];
        assert_eq!(
            summary(&findings, &verdicts),
            "1 confirmed, 1 needs_review, 1 likely_fp, 1 NotRun, 1 TimedOut"
        );
    }
}
