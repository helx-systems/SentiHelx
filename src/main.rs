//! stdout is reserved for the report (`--report -`) and the `eval` result: the MCP server (T6) will speak
//! JSON-RPC on it. Everything else goes to stderr.
#![deny(clippy::print_stdout)]

mod baseline;
mod config;
mod eval;
mod llm;
mod redact;
mod report;
mod runner;
mod scan;
mod settings;
mod triage;
mod types;

use std::collections::HashMap;
use std::fmt;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn swap_interrupted() -> bool {
    INTERRUPTED.swap(true, Ordering::SeqCst)
}

pub(crate) fn is_interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

use clap::{Args, Parser, Subcommand};

use crate::baseline::Baseline;
use crate::config::{Catalog, Target};
use crate::llm::Backend;
use crate::redact::strip_ansi;
use crate::report::{
    render_comparison, render_json_with, render_report_with, render_sarif_with, severity_text,
    AtomicFileWriter,
};
use crate::triage::LlmFailure;
use crate::types::{Finding, Label, Severity, Source, Status, Verdict};

const LLM_TIMEOUT: Duration = Duration::from_secs(50);

/// Los tests de integración acortan el timeout; en release es siempre 50 s.
fn llm_timeout() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("SENTIHELX_TEST_LLM_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return Duration::from_millis(ms);
    }
    LLM_TIMEOUT
}
const EXIT_CONFIG: u8 = 1;
const EXIT_DECLINED: u8 = 2;
const EXIT_FINDINGS: u8 = 4;
const EXIT_INCOMPLETE: u8 = 5;
/// Ctrl+C: 128 + SIGINT. La escritura atómica del reporte garantiza que no queda uno parcial.
const EXIT_INTERRUPTED: i32 = 130;

#[derive(Parser)]
#[command(
    name = "sentihelx",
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
    /// Catálogo del que salen los criterios (mismo default que `scan`: el embebido, env SENTIHELX_CATALOG o [paths])
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Además de stdout, escribe el reporte (atómico) en esta ruta
    #[arg(long)]
    out: Option<PathBuf>,
    #[command(flatten)]
    llm: LlmArgs,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum FailOnSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl From<FailOnSeverity> for Severity {
    fn from(s: FailOnSeverity) -> Self {
        match s {
            FailOnSeverity::Low => Severity::Low,
            FailOnSeverity::Medium => Severity::Medium,
            FailOnSeverity::High => Severity::High,
            FailOnSeverity::Critical => Severity::Critical,
        }
    }
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Md,
    Json,
    Sarif,
}

impl Format {
    fn default_report(self) -> &'static str {
        match self {
            Format::Md => "sentihelx-report.md",
            Format::Json => "sentihelx-report.json",
            Format::Sarif => "sentihelx-report.sarif",
        }
    }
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
    /// Por defecto `targets.toml` (o env SENTIHELX_TARGETS, o [paths] de sentihelx.toml)
    #[arg(long)]
    targets: Option<PathBuf>,
    /// Por defecto el catálogo embebido en el binario (o env SENTIHELX_CATALOG, o [paths])
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Por defecto `sentihelx-report.md`, `sentihelx-report.json` o `sentihelx-report.sarif` según --format (o env SENTIHELX_REPORT, o [paths]); `-` escribe el reporte en stdout y no crea archivo
    #[arg(long)]
    report: Option<PathBuf>,
    /// Formato del reporte: md (humanos), json o sarif 2.1.0 (CI)
    #[arg(long, value_enum, default_value = "md")]
    format: Format,
    /// Compara con un reporte JSON anterior (sentihelx.report/1) del mismo target
    #[arg(long)]
    baseline: Option<PathBuf>,
    #[command(flatten)]
    llm: LlmArgs,
    /// Código de salida 4 si hay hallazgos (o 5 si hay pruebas incompletas) con severidad >= umbral
    #[arg(long, value_enum)]
    fail_on: Option<FailOnSeverity>,
    /// Con --fail-on, permite que un veredicto likely_fp del LLM descarte el hallazgo del fallo de CI
    #[arg(long, requires = "fail_on")]
    trust_llm_fp: bool,
}

/// Selección de backend LLM compartida por `scan` y `eval`. Precedencia: flag > env > sentihelx.toml.
#[derive(Args)]
struct LlmArgs {
    /// Preset de solo texto (sin herramientas): `claude` u `ollama:<modelo>` (env SENTIHELX_LLM)
    #[arg(long = "llm", conflicts_with_all = ["llm_cmd", "llm_url", "llm_model"])]
    preset: Option<String>,
    /// Comando del LLM (prompt por stdin, respuesta por stdout), p. ej. `claude -p` (env SENTIHELX_LLM_CMD)
    #[arg(long, conflicts_with_all = ["llm_url", "llm_model"])]
    llm_cmd: Option<String>,
    /// Endpoint compatible con OpenAI /v1/chat/completions (requiere --llm-model)
    #[arg(long, requires = "llm_model")]
    llm_url: Option<String>,
    #[arg(long, requires = "llm_url")]
    llm_model: Option<String>,
    /// Archivo de configuración (por defecto `sentihelx.toml` en el cwd, si existe)
    #[arg(long)]
    config: Option<PathBuf>,
}

fn env_var(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

fn check_env_vars() -> Result<(), CliError> {
    for k in [
        "SENTIHELX_LLM",
        "SENTIHELX_LLM_CMD",
        "SENTIHELX_LLM_KEY",
        "SENTIHELX_TARGETS",
        "SENTIHELX_CATALOG",
        "SENTIHELX_REPORT",
    ] {
        if let Err(std::env::VarError::NotUnicode(_)) = std::env::var(k) {
            return Err(config_err(format!(
                "la variable de entorno {k} no contiene UTF-8 válido"
            )));
        }
    }
    Ok(())
}

/// Catálogo compartido por `scan` y `eval`: flag > SENTIHELX_CATALOG > [paths] > el catálogo embebido en el binario.
fn read_catalog(flag: &Option<PathBuf>, file: &settings::FileConfig) -> Result<Catalog, CliError> {
    // Default vacío: sin ruta explícita no se lee ningún archivo del cwd.
    let path = settings::resolve_path(
        flag.as_deref(),
        "SENTIHELX_CATALOG",
        &env_var,
        file.paths.as_ref().and_then(|p| p.catalog.as_deref()),
        "",
    );
    if path.as_os_str().is_empty() {
        return config::load_catalog(config::DEFAULT_CATALOG)
            .map_err(|e| CliError::new(EXIT_CONFIG, format!("embedded catalog: {e}")));
    }
    let src = std::fs::read_to_string(&path).map_err(|e| {
        CliError::new(
            EXIT_CONFIG,
            format!("no se pudo leer {}: {e}", path.display()),
        )
    })?;
    config::load_catalog(&src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", path.display())))
}

fn config_err(e: impl fmt::Display) -> CliError {
    CliError::new(EXIT_CONFIG, e)
}

impl LlmArgs {
    /// `None` = sin LLM configurado (no es error). La key HTTP es opcional y solo viene del entorno.
    fn backend(&self, file: &settings::FileConfig) -> Result<Option<Backend>, CliError> {
        let flags = settings::LlmFlags {
            preset: self.preset.as_deref(),
            cmd: self.llm_cmd.as_deref(),
            url: self.llm_url.as_deref(),
            model: self.llm_model.as_deref(),
        };
        let choice = settings::resolve_llm(&flags, &env_var, file).map_err(config_err)?;
        let Some(c) = choice else {
            return Ok(None);
        };
        Ok(Some(match c {
            settings::LlmChoice::Preset(cmd) => Backend::Preset(cmd),
            settings::LlmChoice::Cmd(cmd) => Backend::Cmd(cmd),
            settings::LlmChoice::Http { url, model } => {
                let key = env_var("SENTIHELX_LLM_KEY").filter(|k| !k.is_empty());
                llm::validate_http_url_policy(&url, key.is_some()).map_err(config_err)?;
                Backend::Http { url, model, key }
            }
        }))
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
    if let Err(e) = ctrlc::set_handler(|| {
        if swap_interrupted() {
            std::process::exit(EXIT_INTERRUPTED);
        }
    }) {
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
            if e.code == EXIT_INTERRUPTED as u8 {
                eprintln!("{}", e.msg);
            } else {
                eprintln!("error: {}", e.msg);
            }
            ExitCode::from(e.code)
        }
    }
}

fn scan(args: &ScanArgs) -> Result<(), CliError> {
    // La configuración se resuelve entera antes de tocar nada: un error aquí es exit 1 sin requests.
    check_env_vars()?;
    let file = settings::load(args.llm.config.as_deref()).map_err(config_err)?;
    let backend = args.llm.backend(&file)?;
    let from_file = file.paths.as_ref();
    let path_of = |flag: &Option<PathBuf>, key, file: Option<&PathBuf>, default| {
        settings::resolve_path(
            flag.as_deref(),
            key,
            &env_var,
            file.map(PathBuf::as_path),
            default,
        )
    };
    let targets_path = path_of(
        &args.targets,
        "SENTIHELX_TARGETS",
        from_file.and_then(|p| p.targets.as_ref()),
        "targets.toml",
    );
    let report_path = path_of(
        &args.report,
        "SENTIHELX_REPORT",
        from_file.and_then(|p| p.report.as_ref()),
        args.format.default_report(),
    );
    let targets_src = std::fs::read_to_string(&targets_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CliError::new(
                EXIT_CONFIG,
                format!(
                    "no existe {}: créalo (fuera de git) con un [[target]] que declare url y owner = true, o indica otra ruta con --targets",
                    targets_path.display()
                ),
            )
        } else {
            CliError::new(EXIT_CONFIG, format!("no se pudo leer {}: {e}", targets_path.display()))
        }
    })?;
    let targets = config::load_targets(&targets_src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", targets_path.display())))?;
    let target: &Target =
        scan::authorize(&targets, &args.target).map_err(|e| CliError::new(EXIT_CONFIG, e))?;

    // El baseline se lee y valida entero antes de resolver DNS o mandar nada (y antes de escribir
    // el reporte, que puede ser el mismo archivo).
    let fingerprint = config::target_fingerprint(target);
    let baseline = args
        .baseline
        .as_deref()
        .map(|path| {
            let b = baseline::load(path)?;
            b.check_target(&target.url)?;
            Ok(b)
        })
        .transpose()
        .map_err(|e: baseline::BaselineError| config_err(e))?;

    let catalog = read_catalog(&args.catalog, &file)?;

    let prepared = scan::prepare(&catalog, target, &None).map_err(|e| match e {
        scan::ScanError::PathOverrides(e) => {
            CliError::new(EXIT_CONFIG, format!("{}: {e}", targets_path.display()))
        }
        other => CliError::new(EXIT_CONFIG, other),
    })?;
    let catalog = &prepared.catalog;

    print_plan(
        &targets_path,
        target,
        prepared.addr,
        catalog,
        backend.as_ref(),
    );
    if let (Some(path), Some(b)) = (&args.baseline, &baseline) {
        print_baseline(path, b, &fingerprint);
    }
    if args.dry_run {
        eprintln!("--dry-run: no se mandó ningún request.");
        return Ok(());
    }
    confirm(args.yes)?;

    eprintln!("Ejecutando {} prueba(s)...", catalog.tests.len());
    let total = catalog.tests.len();
    let scan::Run {
        findings,
        generated_at: now,
    } = scan::execute(&prepared, target, &mut |f| print_progress(f, total))
        .map_err(|e| CliError::new(EXIT_CONFIG, e))?;
    if is_interrupted() {
        return Err(CliError::new(
            EXIT_INTERRUPTED as u8,
            "Interrumpido por Ctrl+C",
        ));
    }

    if matches!(backend, Some(Backend::Preset(_))) {
        eprintln!(
            "Aviso: preset LLM en modo solo texto (sin herramientas): la evidencia del target no puede disparar acciones."
        );
    }
    let comparison = baseline
        .as_ref()
        .map(|b| b.compare(&findings, &fingerprint));
    #[allow(unused_mut)] // solo se muta en debug (hook de test)
    let (mut outcome, llm_failure) =
        triage_findings(&findings, backend.as_ref(), &catalog.criteria());
    if is_interrupted() {
        return Err(CliError::new(
            EXIT_INTERRUPTED as u8,
            "Interrumpido por Ctrl+C",
        ));
    }
    #[cfg(debug_assertions)]
    if std::env::var("SENTIHELX_TEST_FORCE_ID_MISMATCH").as_deref() == Ok("1") {
        outcome.verdicts.pop(); // simula un bug de merge: solo para el test de exit 3
    }
    let degraded = llm_failure.is_some()
        || outcome
            .verdicts
            .iter()
            .any(|v| matches!(v.source, Source::Degraded(_)));
    for a in &outcome.anomalies {
        eprintln!("anomalía del triaje: {}", strip_ansi(a));
    }

    let cwes = catalog.cwes();
    let writer = AtomicFileWriter {
        path: report_path.clone(),
    };
    // `--report -` (también vía env o [paths]): el reporte va a stdout y no se crea ningún archivo.
    let to_stdout = report_path == Path::new("-");
    triage::publish(
        &findings,
        &outcome.verdicts,
        || match args.format {
            Format::Md => {
                let mut md = render_report_with(&findings, &outcome.verdicts, &now, &cwes);
                if let Some(c) = &comparison {
                    md.push_str(&render_comparison(c));
                }
                md
            }
            Format::Json => render_json_with(
                &findings,
                &outcome.verdicts,
                &target.url,
                &fingerprint,
                &now,
                &cwes,
                comparison.as_ref(),
            ),
            Format::Sarif => render_sarif_with(
                &findings,
                &outcome.verdicts,
                &target.url,
                &cwes,
                comparison.as_ref(),
            ),
        },
        &|content| {
            if to_stdout {
                write_stdout(content)
            } else {
                writer.write_report(content)
            }
        },
    )
    .map_err(|e| CliError::new(e.exit_code() as u8, e))?;

    if degraded {
        let why = llm_failure.unwrap_or_else(|| "veredictos fuera de esquema o ausentes".into());
        eprintln!(
            "ADVERTENCIA: triaje degradado ({}). Los hallazgos ejecutados quedan en needs_review hasta revisarlos a mano.",
            strip_ansi(&why)
        );
    }
    eprintln!("{}", summary(&findings, &outcome.verdicts));
    if let Some(c) = &comparison {
        eprintln!("{}", c.summary());
    }
    if to_stdout {
        eprintln!("Report: written to stdout");
    } else {
        eprintln!("Reporte: {}", report_path.display());
    }

    if let Some(threshold) = args.fail_on {
        let min_sev: Severity = threshold.into();
        let has_findings = findings.iter().any(|f| {
            f.severity >= min_sev
                && f.status == Status::Ran
                && runner::is_vulnerable(&f.evidence)
                && !(args.trust_llm_fp
                    && outcome.verdicts.iter().any(|v| {
                        v.finding_id == f.id
                            && v.label == Label::LikelyFp
                            && v.source == Source::Llm
                    }))
        });
        if has_findings {
            return Err(CliError::new(
                EXIT_FINDINGS,
                format!(
                    "se encontraron hallazgos con severidad >= {}",
                    severity_text(Severity::from(threshold))
                ),
            ));
        }
        let has_incomplete = findings.iter().any(|f| {
            f.severity >= min_sev && matches!(f.status, Status::TimedOut(_) | Status::Degraded(_))
        });
        if has_incomplete {
            return Err(CliError::new(
                EXIT_INCOMPLETE,
                format!(
                    "el escaneo quedó incompleto para pruebas con severidad >= {}",
                    severity_text(Severity::from(threshold))
                ),
            ));
        }
    }

    Ok(())
}

fn run_eval(args: &EvalArgs) -> Result<(), CliError> {
    check_env_vars()?;
    // read_capped's messages say "baseline"; expected.toml needs its own wording.
    let src = baseline::read_capped(&args.expected).map_err(|e| {
        let msg = match e {
            baseline::BaselineError::Read { path, detail } => {
                format!("no se pudo leer {path}: {detail}")
            }
            baseline::BaselineError::TooLarge { path } => format!(
                "{path} excede el tope de {} MiB",
                baseline::MAX_BASELINE_BYTES / (1024 * 1024)
            ),
            other => other.to_string(),
        };
        CliError::new(EXIT_CONFIG, msg)
    })?;
    let fixture = eval::load(&src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", args.expected.display())))?;
    let file = settings::load(args.llm.config.as_deref()).map_err(config_err)?;
    let backend = args.llm.backend(&file)?.ok_or_else(|| {
        CliError::new(
            EXIT_CONFIG,
            "eval requiere un LLM: usa --llm, --llm-cmd o --llm-url con --llm-model (o [llm] en sentihelx.toml)",
        )
    })?;
    let criteria = read_catalog(&args.catalog, &file)?.criteria();
    eprintln!("LLM: {}", backend.describe());
    eprintln!("Evaluando el holdout con 1 llamada al LLM...");
    let evaluation =
        eval::run(&fixture, Some(&backend), &criteria, llm_timeout()).map_err(|e| match e {
            eval::EvalError::Llm(llm::LlmError::Interrupted) => {
                CliError::new(EXIT_INTERRUPTED as u8, "Interrumpido por Ctrl+C")
            }
            eval::EvalError::Triage(te) => CliError::new(te.exit_code() as u8, te),
            other => CliError::new(EXIT_CONFIG, other),
        })?;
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
    write_stdout(&report)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("no se pudo escribir en stdout: {e}")))?;
    Ok(())
}

/// Único punto que escribe en stdout: el reporte (`--report -`) y el resultado de `eval`.
fn write_stdout(content: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(content.as_bytes())?;
    out.flush()
}

fn print_plan(
    targets_path: &Path,
    target: &Target,
    addr: std::net::SocketAddr,
    catalog: &Catalog,
    backend: Option<&Backend>,
) {
    eprintln!("Target: {}", baseline::display_url(&target.url));
    eprintln!(
        "Autorizado por {} (owner = true); IP fijada para toda la corrida: {}",
        strip_ansi(&targets_path.display().to_string()),
        addr.ip()
    );
    eprintln!(
        "Huella de la lista blanca: {}",
        config::target_fingerprint(target)
    );
    eprintln!(
        "LLM: {}",
        backend.map_or_else(|| "ninguno".to_string(), Backend::describe)
    );
    eprintln!("Pruebas:");
    for (i, t) in catalog.tests.iter().enumerate() {
        let shown = |t: &config::TestDef| {
            t.path
                .as_deref()
                .or(t.path_template.as_deref())
                .unwrap_or("-")
                .to_string()
        };
        let path = strip_ansi(&shown(&runner::with_path_override(target, t)));
        let note = if t.enabled { "" } else { " [deshabilitada]" };
        let over = if target.paths.contains_key(&t.id) {
            format!(" [override de ruta; catálogo: {}]", strip_ansi(&shown(t)))
        } else {
            String::new()
        };
        eprintln!(
            "  [{}/{}] {} ({} {}){over}{note}",
            i + 1,
            catalog.tests.len(),
            strip_ansi(&t.id),
            strip_ansi(&t.method),
            path
        );
    }
}

/// Fecha y huella del baseline ya están validadas (RFC 3339 y 12 hexadecimales).
fn print_baseline(path: &Path, baseline: &Baseline, fingerprint: &str) {
    match &baseline.generated_at {
        Some(date) => eprintln!("Baseline: {} (generado {date})", path.display()),
        None => eprintln!("Baseline: {}", path.display()),
    }
    if baseline.fingerprint != fingerprint {
        eprintln!(
            "Aviso: la lista blanca cambió desde el baseline (huella del baseline {}, actual {fingerprint}).",
            baseline.fingerprint
        );
    }
}

/// Rechaza salvo que stdin y stderr sean ambos terminales.
fn must_refuse(stdin_tty: bool, stderr_tty: bool) -> bool {
    !(stdin_tty && stderr_tty)
}

/// Etiqueta de progreso de una prueba `Ran` según el prefijo de su evidencia.
fn progress_label(evidence: &str) -> &'static str {
    if runner::is_vulnerable(evidence) {
        "VULNERABLE"
    } else if evidence.starts_with("OK") {
        "OK"
    } else {
        "Ran"
    }
}

/// Sin TTY y sin --yes no se asume consentimiento.
fn confirm(yes: bool) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if must_refuse(
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
    ) {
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

/// Una línea por prueba, impresa al terminar.
fn print_progress(f: &Finding, total: usize) {
    let outcome = match &f.status {
        Status::Ran => progress_label(&f.evidence).to_owned(),
        Status::NotRun(r) => format!("NotRun ({r})"),
        Status::TimedOut(r) => format!("TimedOut ({r})"),
        Status::Degraded(r) => format!("Degraded ({r})"),
    };
    eprintln!(
        "[{}/{}] {}... {}",
        f.order + 1,
        total,
        strip_ansi(&f.test_id),
        strip_ansi(&outcome)
    );
}

/// Triaje en una llamada. Devuelve el merge y, si el LLM no se pudo usar, la causa.
/// `merge` decide la etiqueta (transporte vs respuesta inválida).
fn triage_findings(
    findings: &[Finding],
    backend: Option<&Backend>,
    criteria: &HashMap<String, String>,
) -> (triage::MergeOutcome, Option<String>) {
    let request = triage::build_request(findings, criteria);
    let sendable = findings.iter().any(|f| f.status == Status::Ran);
    if !sendable {
        return (triage::merge(findings, Ok(vec![])), None);
    }
    if backend.is_some() {
        eprintln!("Triaje LLM (1 llamada)...");
        if matches!(backend, Some(llm::Backend::Cmd(_))) {
            eprintln!(
                "Aviso: --llm-cmd recibe evidencia del target (dato no confiable). Si el CLI tiene herramientas, invócalo en modo solo texto (p. ej. `claude -p --tools \"\"`)."
            );
        }
    }
    let llm = llm::call_triage(backend, &request, llm_timeout())
        .map_err(LlmFailure::from)
        .and_then(|text| triage::parse_llm_result(&text));
    let why = llm.as_ref().err().map(|f| f.reason().to_owned());
    (triage::merge(findings, llm), why)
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
            fix: None,
            reference: None,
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

    #[test]
    fn must_refuse_only_when_both_streams_are_tty() {
        assert!(!must_refuse(true, true));
    }

    #[test]
    fn must_refuse_when_stdin_is_not_tty() {
        assert!(must_refuse(true, false));
    }

    #[test]
    fn must_refuse_when_stderr_is_not_tty() {
        assert!(must_refuse(false, true));
    }

    #[test]
    fn must_refuse_when_neither_stream_is_tty() {
        assert!(must_refuse(false, false));
    }

    #[test]
    fn progress_label_reads_vulnerable_prefix() {
        assert_eq!(progress_label("VULNERABLE: x"), "VULNERABLE");
    }

    #[test]
    fn progress_label_reads_ok_prefix() {
        assert_eq!(progress_label("OK: x"), "OK");
    }

    #[test]
    fn progress_label_defaults_to_ran_without_prefix() {
        assert_eq!(progress_label("otra cosa"), "Ran");
    }

    #[test]
    fn progress_label_empty_evidence_is_ran() {
        assert_eq!(progress_label(""), "Ran");
    }

    #[test]
    fn progress_label_requires_prefix_at_start() {
        assert_eq!(progress_label("x VULNERABLE: y"), "Ran");
        assert_eq!(progress_label("x OK: y"), "Ran");
    }
}
