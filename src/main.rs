//! stdout is reserved for data the user asked for explicitly: the report (`--report -`), the `eval` result and the
//! `checks` table, all through `write_stdout`. The MCP server speaks JSON-RPC on it. Everything else
//! (plan, progress, prompts, hints) goes to stderr.
#![deny(clippy::print_stdout)]

/// Shadows std's `eprintln!`, which panics on a closed stderr: the report and the gate exit code must survive.
/// Defined before the `mod` lines so it covers every module.
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}

mod baseline;
mod config;
mod eval;
mod llm;
#[cfg(feature = "mcp")]
mod mcp;
mod redact;
mod report;
mod runner;
mod scan;
mod settings;
mod triage;
mod types;

use std::collections::{HashMap, HashSet};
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

use crate::baseline::{Baseline, Class};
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

/// Integration tests shorten the timeout; in release it is always 50 s.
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
/// Ctrl+C: 128 + SIGINT. The atomic report write guarantees no partial report is left behind.
const EXIT_INTERRUPTED: i32 = 130;

#[derive(Parser)]
#[command(
    name = "sentihelx",
    bin_name = "sentihelx",
    version,
    about = "Local security scanner for targets you own",
    arg_required_else_help = true,
    after_help = "Examples:\n  sentihelx init http://127.0.0.1:3000\n  sentihelx scan http://127.0.0.1:3000\n  sentihelx scan https://staging.example.com --profile quick --format json"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the checks against a target you own and write the report
    Scan(ScanArgs),
    /// Add a target you own to targets.toml (asks you to confirm ownership)
    Init(InitArgs),
    /// List the checks, their category and severity
    Checks(ChecksArgs),
    /// Measure triage precision/recall against the expected.toml fixture (does not validate targets.toml)
    #[command(hide = true)]
    Eval(EvalArgs),
    /// Serve the checks to an AI agent over MCP (stdio); it only scans the targets in targets.toml
    #[cfg(feature = "mcp")]
    Mcp(McpArgs),
}

#[cfg(feature = "mcp")]
#[derive(Args)]
struct McpArgs {
    /// Absolute path to targets.toml (or env SENTIHELX_TARGETS); read once at startup
    #[arg(long, env = "SENTIHELX_TARGETS")]
    targets: Option<PathBuf>,
}

#[derive(Args)]
struct InitArgs {
    /// Target URL, e.g. http://127.0.0.1:3000
    url: String,
    /// Defaults to `targets.toml` (or env SENTIHELX_TARGETS)
    #[arg(long, hide = true)]
    targets: Option<PathBuf>,
    /// Confirm ownership without a prompt (required when there is no terminal)
    #[arg(long)]
    i_own_this: bool,
}

#[derive(Args)]
struct ChecksArgs {
    /// Defaults to the catalog embedded in the binary (or env SENTIHELX_CATALOG)
    #[arg(long, hide = true)]
    catalog: Option<PathBuf>,
}

#[derive(Args)]
struct EvalArgs {
    #[arg(long, default_value = "expected.toml")]
    expected: PathBuf,
    /// Catalog the criteria come from (same default as `scan`: the embedded one, env SENTIHELX_CATALOG or [paths])
    #[arg(long)]
    catalog: Option<PathBuf>,
    /// Besides stdout, write the report (atomically) to this path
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
    fn name(self) -> &'static str {
        match self {
            Format::Md => "md",
            Format::Json => "json",
            Format::Sarif => "sarif",
        }
    }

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
    /// Target URL, e.g. http://127.0.0.1:3000 (if it is not in targets.toml you are asked to add it). Several
    /// URLs scan each one in turn; with more than one, every URL must already be listed in targets.toml
    #[arg(
        value_name = "URL",
        required_unless_present_any = ["target", "all"],
        conflicts_with_all = ["target", "all"]
    )]
    url: Vec<String>,
    /// Alias of the positional URL (one target)
    #[arg(long, hide = true)]
    target: Option<String>,
    /// Scan every target in targets.toml, in file order
    #[arg(long, conflicts_with = "target")]
    all: bool,
    /// quick: headers, cors, cookies and exposure, no credentials. full: every enabled check
    #[arg(long, value_enum, default_value = "full")]
    profile: scan::Profile,
    /// Run only these categories, comma-separated (see `sentihelx checks`)
    #[arg(long, value_delimiter = ',', conflicts_with = "profile")]
    only: Option<Vec<String>>,
    /// Seconds each request waits for the target before its check is timed_out (1 to 60)
    #[arg(long, value_name = "SECONDS", default_value_t = runner::REQUEST_TIMEOUT.as_secs(), value_parser = clap::value_parser!(u64).range(1..=60))]
    timeout: u64,
    /// Print the plan and exit without sending any request
    #[arg(long)]
    dry_run: bool,
    /// Skip the confirmation before sending requests (never adds a target to targets.toml)
    #[arg(long)]
    yes: bool,
    /// Defaults to `targets.toml` (or env SENTIHELX_TARGETS, or [paths] in sentihelx.toml)
    #[arg(long, hide = true)]
    targets: Option<PathBuf>,
    /// Defaults to the catalog embedded in the binary (or env SENTIHELX_CATALOG, or [paths])
    #[arg(long, hide = true)]
    catalog: Option<PathBuf>,
    /// Defaults to `sentihelx-report.md`, `sentihelx-report.json` or `sentihelx-report.sarif` depending on --format (or env SENTIHELX_REPORT, or [paths]); `-` writes the report to stdout and creates no file
    #[arg(long)]
    report: Option<PathBuf>,
    /// Report format: md (humans), json or sarif 2.1.0 (CI). Several, comma-separated, write one file each under the default names (no --report)
    #[arg(long, value_enum, value_delimiter = ',', default_value = "md")]
    format: Vec<Format>,
    /// Compare with a previous JSON report (sentihelx.report/1) of the same target
    #[arg(long)]
    baseline: Option<PathBuf>,
    #[command(flatten)]
    llm: LlmArgs,
    /// Exit code 4 if there are findings (or 5 if checks are incomplete) with severity >= threshold; with --baseline, persisting findings do not count
    #[arg(long, value_enum)]
    fail_on: Option<FailOnSeverity>,
    /// With --fail-on, let an LLM likely_fp verdict drop the finding from the CI failure
    #[arg(long, requires = "fail_on", hide = true)]
    trust_llm_fp: bool,
}

/// LLM backend selection shared by `scan` and `eval`. Precedence: flag > env > sentihelx.toml.
#[derive(Args)]
struct LlmArgs {
    /// Text-only preset (no tools): `claude` or `ollama:<model>` (env SENTIHELX_LLM)
    #[arg(long = "llm", conflicts_with_all = ["llm_cmd", "llm_url", "llm_model"])]
    preset: Option<String>,
    /// LLM command (prompt on stdin, answer on stdout), e.g. `claude -p` (env SENTIHELX_LLM_CMD)
    #[arg(long, conflicts_with_all = ["llm_url", "llm_model"], hide = true)]
    llm_cmd: Option<String>,
    /// OpenAI-compatible /v1/chat/completions endpoint (requires --llm-model)
    #[arg(long, requires = "llm_model", hide = true)]
    llm_url: Option<String>,
    #[arg(long, requires = "llm_url", hide = true)]
    llm_model: Option<String>,
    /// Config file (defaults to `sentihelx.toml` in the cwd, if it exists)
    #[arg(long, hide = true)]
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
                "environment variable {k} does not contain valid UTF-8. Fix: unset it or set a UTF-8 value"
            )));
        }
    }
    Ok(())
}

/// Catalog shared by `scan` and `eval`: flag > SENTIHELX_CATALOG > [paths] > the catalog embedded in the binary.
fn read_catalog(flag: &Option<PathBuf>, file: &settings::FileConfig) -> Result<Catalog, CliError> {
    // Empty path: no file is read from the cwd.
    let path = settings::resolve_catalog(flag.as_deref(), &env_var, file).map_err(config_err)?;
    if path.as_os_str().is_empty() {
        return config::load_catalog(config::DEFAULT_CATALOG)
            .map_err(|e| CliError::new(EXIT_CONFIG, format!("embedded catalog: {e}")));
    }
    let src = std::fs::read_to_string(&path).map_err(|e| {
        CliError::new(
            EXIT_CONFIG,
            format!(
                "could not read {}: {e}. Fix: check the path given to --catalog or SENTIHELX_CATALOG",
                path.display()
            ),
        )
    })?;
    config::load_catalog(&src)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", path.display())))
}

fn config_err(e: impl fmt::Display) -> CliError {
    CliError::new(EXIT_CONFIG, e)
}

impl LlmArgs {
    /// `None` = no LLM configured (not an error). The HTTP key is optional and only comes from the environment.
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

/// Terminal CLI error with its exit code.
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

/// The cooperative Ctrl+C handler serves the one-shot commands. The MCP server runs many scans in one process:
/// the first SIGINT would leave `INTERRUPTED` set for good and every later scan would end `NotRun`. Without the
/// handler the first SIGINT ends the server, which is what a client that stops it expects.
fn installs_ctrlc_handler(command: &Command) -> bool {
    #[cfg(feature = "mcp")]
    if matches!(command, Command::Mcp(_)) {
        return false;
    }
    let _ = command;
    true
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if installs_ctrlc_handler(&cli.command) {
        if let Err(e) = ctrlc::set_handler(|| {
            if swap_interrupted() {
                std::process::exit(EXIT_INTERRUPTED);
            }
        }) {
            eprintln!("error: could not install the Ctrl+C handler: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    }
    let result = match cli.command {
        Command::Scan(args) => scan(&args),
        Command::Init(args) => init(&args),
        Command::Checks(args) => checks(&args),
        Command::Eval(args) => run_eval(&args),
        #[cfg(feature = "mcp")]
        Command::Mcp(args) => mcp::run(args.targets.as_deref()).map_err(config_err),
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

/// One target of the run, fully resolved: nothing in here sends a request.
struct Planned<'a> {
    target: &'a Target,
    prepared: scan::Prepared,
    /// One per `--format`, in the order given.
    reports: Vec<(Format, PathBuf)>,
}

/// The allowlist as a scan uses it: the environment it may read and the directory `ca_file` is relative to.
fn load_allowlist(src: &str, path: &Path) -> Result<config::Targets, config::ConfigError> {
    let dir = path.parent().unwrap_or(Path::new(""));
    config::load_allowlist(src, dir, &|k| std::env::var_os(k))
}

fn scan(args: &ScanArgs) -> Result<(), CliError> {
    // The whole configuration is resolved before touching anything: an error here is exit 1 with no requests.
    // clap guarantees the positional URLs, the `--target` alias or `--all`, and only one of them.
    let given: Vec<&str> = args
        .url
        .iter()
        .map(String::as_str)
        .chain(args.target.as_deref())
        .map(str::trim)
        .collect();
    for url in &given {
        config::scan_key(url).map_err(config_err)?;
    }
    check_env_vars()?;
    let file = settings::load(args.llm.config.as_deref()).map_err(config_err)?;
    let backend = args.llm.backend(&file)?;
    let targets_path =
        settings::resolve_targets(args.targets.as_deref(), &env_var, &file).map_err(config_err)?;
    // A cloned repository's implicit file may choose the allowlist to read, never one to create or append to.
    let targets_from_implicit = file.implicit
        && args.targets.is_none()
        && env_var("SENTIHELX_TARGETS").is_none_or(|v| v.is_empty())
        && file.paths.as_ref().is_some_and(|p| p.targets.is_some());
    let bases = report_bases(args, &file)?;
    // Read here so that a refused or broken catalog stops the run before `offer_to_add` writes anything.
    let catalog = read_catalog(&args.catalog, &file)?;
    let mut targets = match std::fs::read_to_string(&targets_path) {
        Ok(src) => load_allowlist(&src, &targets_path)
            .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", targets_path.display())))?,
        // A missing file is an empty allowlist: the same "not listed" path below applies.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => config::Targets { targets: vec![] },
        Err(e) => {
            return Err(CliError::new(
                EXIT_CONFIG,
                format!(
                    "could not read {}: {e}. Fix: check the file permissions or pass another path with --targets",
                    targets_path.display()
                ),
            ))
        }
    };
    let urls: Vec<String> = if args.all {
        if targets.targets.is_empty() {
            return Err(CliError::new(
                EXIT_CONFIG,
                format!(
                    "--all: {} lists no targets. Fix: add one with `sentihelx init <url>`",
                    targets_path.display()
                ),
            ));
        }
        targets.targets.iter().map(Target::scan_url).collect()
    } else {
        given.iter().map(|u| (*u).to_owned()).collect()
    };
    let n = urls.len();
    if n > 1 {
        // `-` only gets here with one format.
        check_batch(args, &bases[0].1)?;
    } else if let Err(e) = scan::authorize(&targets, &urls[0]) {
        if matches!(e, scan::AuthError::Ambiguous { .. }) {
            return Err(CliError::new(EXIT_CONFIG, e.to_string()));
        }
        // One target keeps today's flow: in a terminal the owner may add it.
        offer_to_add(&targets_path, &urls[0], !targets_from_implicit)?;
        let src = std::fs::read_to_string(&targets_path).map_err(|e| {
            CliError::new(
                EXIT_CONFIG,
                format!("could not read {}: {e}", targets_path.display()),
            )
        })?;
        targets = load_allowlist(&src, &targets_path)
            .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", targets_path.display())))?;
    }
    // All or nothing: a URL that is not listed stops the whole run before the first request.
    let selected: Vec<&Target> = urls
        .iter()
        .map(|url| {
            scan::authorize(&targets, url).map_err(|e| {
                if matches!(e, scan::AuthError::Ambiguous { .. }) {
                    CliError::new(EXIT_CONFIG, e.to_string())
                } else if n > 1 {
                    CliError::new(
                        EXIT_CONFIG,
                        format!(
                            "{} No request was sent to any of the {n} targets: with several targets, every URL must be listed first.",
                            not_listed_msg(&targets_path, url)
                        ),
                    )
                } else {
                    CliError::new(
                        EXIT_CONFIG,
                        format!(
                            "{} is still not in {} after the add",
                            baseline::display_url(url),
                            targets_path.display()
                        ),
                    )
                }
            })
        })
        .collect::<Result<_, _>>()?;
    if n > 1 {
        reject_repeated_entries(&selected)?;
    }
    // Per format, the path of each target.
    let by_format = bases
        .iter()
        .map(|(format, base)| Ok((*format, report_paths(base, &selected)?)))
        .collect::<Result<Vec<_>, CliError>>()?;

    // The baseline (one target only, see `check_batch`) is read and validated in full before resolving DNS or
    // sending anything (and before writing the report, which may be the same file).
    let baseline = args
        .baseline
        .as_deref()
        .map(|path| {
            let b = baseline::load(path)?;
            let t = selected[0];
            b.check_target(&t.scan_url(), &t.url, &config::target_fingerprint(t))?;
            Ok(b)
        })
        .transpose()
        .map_err(|e: baseline::BaselineError| config_err(e))?;
    if args.fail_on.is_some() {
        if let Some(path) = args.baseline.as_deref() {
            for (_, paths) in &by_format {
                reject_report_over_baseline(&paths[0], path)?;
            }
        }
    }

    let filter =
        scan::resolve_filter(&catalog, args.profile, args.only.clone()).map_err(config_err)?;
    let scope = match &args.only {
        Some(only) => format!("only {}", only.join(", ")),
        None => match args.profile {
            scan::Profile::Quick => format!("quick ({})", scan::QUICK_CATEGORIES.join(", ")),
            scan::Profile::Full => "full (every enabled check)".to_owned(),
        },
    };
    // Every target is prepared (credential freshness, path overrides, DNS pin) before the first request.
    let planned = selected
        .iter()
        .enumerate()
        .map(|(i, &target)| {
            let mut prepared = scan::prepare(&catalog, target, &filter).map_err(|e| {
                let msg = match e {
                    scan::ScanError::PathOverrides(e) => {
                        format!("{}: {e}", targets_path.display())
                    }
                    other => other.to_string(),
                };
                let msg = if n > 1 {
                    format!("{}: {msg}", baseline::display_url(&target.scan_url()))
                } else {
                    msg
                };
                CliError::new(EXIT_CONFIG, msg)
            })?;
            prepared.timeout = Duration::from_secs(args.timeout);
            Ok(Planned {
                target,
                prepared,
                reports: by_format
                    .iter()
                    .map(|(format, paths)| (*format, paths[i].clone()))
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    if let Some(threshold) = args.fail_on {
        // Every target got the same filtered catalog.
        reject_unreachable_threshold(&planned[0].prepared.catalog, threshold.into())?;
    }

    for (i, p) in planned.iter().enumerate() {
        if n > 1 {
            eprintln!(
                "target {}/{n}: {}",
                i + 1,
                baseline::display_url(&p.target.scan_url())
            );
        }
        print_plan(
            &targets_path,
            p.target,
            p.prepared.addr,
            &p.prepared.catalog,
            backend.as_ref(),
            &scope,
        );
    }
    if let (Some(path), Some(b)) = (&args.baseline, &baseline) {
        print_baseline(path, b, &config::target_fingerprint(planned[0].target));
    }
    if args.dry_run {
        eprintln!("--dry-run: no request was sent.");
        return Ok(());
    }
    confirm(args.yes, n)?;

    if n == 1 {
        return run_target(args, backend.as_ref(), &planned[0], baseline.as_ref());
    }
    run_batch(args, backend.as_ref(), &planned)
}

/// The report file of each format before the per-target suffix. One format keeps `--report`, the environment
/// and `[paths]`; with several, one path cannot name them all, so each takes its default name.
fn report_bases(
    args: &ScanArgs,
    file: &settings::FileConfig,
) -> Result<Vec<(Format, PathBuf)>, CliError> {
    let resolve = |default: &str| {
        settings::resolve_report(args.report.as_deref(), &env_var, file, default)
            .map_err(config_err)
    };
    if let [format] = args.format[..] {
        return Ok(vec![(format, resolve(format.default_report())?)]);
    }
    for (i, format) in args.format.iter().enumerate() {
        if args.format[..i].contains(format) {
            return Err(config_err(format!(
                "--format names {} twice. Fix: list each format once",
                format.name()
            )));
        }
    }
    // With no default, anything resolved was chosen by the operator or a file.
    if args.report.is_some() || !resolve("")?.as_os_str().is_empty() {
        return Err(config_err(
            "--format with several formats writes one file per format, under its default name. Fix: drop --report (also SENTIHELX_REPORT and [paths].report), or ask for one format",
        ));
    }
    Ok(args
        .format
        .iter()
        .map(|&f| (f, PathBuf::from(f.default_report())))
        .collect())
}

/// A gate that rewrites its own baseline turns this run's findings into `persisting` ones for the next.
fn reject_report_over_baseline(report: &Path, baseline: &Path) -> Result<(), CliError> {
    // `-` is stdout, not a file; a report that does not exist yet cannot be the baseline.
    let same = report != Path::new("-")
        && matches!(
            (report.canonicalize(), baseline.canonicalize()),
            (Ok(r), Ok(b)) if r == b
        );
    if same {
        return Err(CliError::new(
            EXIT_CONFIG,
            format!(
                "--fail-on with --baseline: the report would overwrite the baseline {}, so the next run would let these findings pass. Fix: pass another file to --report, or drop --fail-on to refresh the baseline",
                baseline.display()
            ),
        ));
    }
    Ok(())
}

/// A `--fail-on` above every selected, enabled check would always exit 0.
fn reject_unreachable_threshold(catalog: &Catalog, threshold: Severity) -> Result<(), CliError> {
    let highest = catalog
        .tests
        .iter()
        .filter(|t| t.enabled)
        .map(|t| t.severity)
        .max();
    match highest {
        Some(highest) if highest < threshold => Err(CliError::new(
            EXIT_CONFIG,
            format!(
                "--fail-on {0} can never fail: the highest severity among the selected checks is {1}. Fix: use --fail-on {1} or lower, or select more checks",
                severity_text(threshold),
                severity_text(highest)
            ),
        )),
        // No enabled check at all: the gate exits 5 because nothing ran.
        _ => Ok(()),
    }
}

/// Checks that only make sense with several targets, before anything is sent: no `--report -` or `--baseline`.
/// Duplicates are found later, on the entries the URLs resolve to (`reject_repeated_entries`).
fn check_batch(args: &ScanArgs, report_path: &Path) -> Result<(), CliError> {
    if report_path == Path::new("-") {
        return Err(CliError::new(
            EXIT_CONFIG,
            "--report - cannot hold several reports: stdout does not separate them. Fix: scan one target, or pass a file name",
        ));
    }
    if args.baseline.is_some() {
        return Err(CliError::new(
            EXIT_CONFIG,
            "--baseline compares one target: it cannot be used with several. Fix: scan that target alone",
        ));
    }
    Ok(())
}

/// Each listed entry once, however the URLs were spelled: `https://h` and `https://h/app` name the same entry
/// when only `/app` is listed. Runs after authorization, so the message shows the entry's `scan_url`, which is
/// listed and safe to print, and never an input URL.
fn reject_repeated_entries(selected: &[&Target]) -> Result<(), CliError> {
    let mut seen = HashSet::new();
    for t in selected {
        let entry = t.scan_url();
        if !seen.insert(entry.clone()) {
            return Err(CliError::new(
                EXIT_CONFIG,
                format!(
                    "{} is given more than once. Fix: pass each target once",
                    baseline::display_url(&entry)
                ),
            ));
        }
    }
    Ok(())
}

/// With several targets each report gets its own file: `<stem>-<slug>.<ext>` next to the resolved path. Two
/// targets that would share a file are an error, before any request. One target keeps the path as is.
fn report_paths(base: &Path, targets: &[&Target]) -> Result<Vec<PathBuf>, CliError> {
    if targets.len() == 1 {
        return Ok(vec![base.to_path_buf()]);
    }
    let mut taken: HashMap<String, &str> = HashMap::new();
    let mut paths = Vec::with_capacity(targets.len());
    for t in targets {
        let slug = report_slug(&t.url, t.base_path.as_deref()).map_err(config_err)?;
        if let Some(other) = taken.insert(slug.to_ascii_lowercase(), &t.url) {
            return Err(CliError::new(
                EXIT_CONFIG,
                format!(
                    "{} and {} would write the same report file ({slug}). Fix: scan them in separate runs",
                    baseline::display_url(other),
                    baseline::display_url(&t.url)
                ),
            ));
        }
        paths.push(batch_report_path(base, &slug));
    }
    Ok(paths)
}

/// Host, explicit port and `base_path` of a target, joined with `-` and cut down to `[A-Za-z0-9.-]`.
fn report_slug(url: &str, base_path: Option<&str>) -> Result<String, config::ConfigError> {
    let parsed = config::validate_target_url(url)?;
    let mut raw = parsed.host_str().unwrap_or_default().to_owned();
    if let Some(port) = parsed.port() {
        raw.push_str(&format!("-{port}"));
    }
    if let Some(base) = base_path {
        raw.push('-');
        raw.push_str(base);
    }
    let mut slug = String::new();
    for c in raw.chars() {
        let c = if c.is_ascii_alphanumeric() || c == '.' {
            c
        } else {
            '-'
        };
        if c != '-' || !slug.ends_with('-') {
            slug.push(c);
        }
    }
    let slug = slug.trim_matches('-');
    // `[::]` has nothing left after the cut.
    Ok(if slug.is_empty() { "target" } else { slug }.to_owned())
}

/// `dir/report.md` + `host` = `dir/report-host.md`.
fn batch_report_path(base: &Path, slug: &str) -> PathBuf {
    let mut name = base.file_stem().unwrap_or_default().to_os_string();
    name.push("-");
    name.push(slug);
    if let Some(ext) = base.extension() {
        name.push(".");
        name.push(ext);
    }
    base.with_file_name(name)
}

/// Runs the targets one after another, in the order given. An error of the run itself (exit 1, 3 or 130) ends
/// the batch there; the reports already written stay. When every target finishes, the exit is 5 if any is
/// incomplete, otherwise 4 if any has findings, otherwise 0.
fn run_batch(
    args: &ScanArgs,
    backend: Option<&Backend>,
    planned: &[Planned],
) -> Result<(), CliError> {
    let n = planned.len();
    // Per target that started: exit code and why, if it is not 0.
    let mut done: Vec<(u8, String)> = Vec::with_capacity(n);
    let mut stopped = None;
    for (i, p) in planned.iter().enumerate() {
        if is_interrupted() {
            stopped = Some(CliError::new(
                EXIT_INTERRUPTED as u8,
                "Interrupted by Ctrl+C",
            ));
            break;
        }
        eprintln!(
            "target {}/{n}: {}",
            i + 1,
            baseline::display_url(&p.target.scan_url())
        );
        match run_target(args, backend, p, None) {
            Ok(()) => done.push((0, String::new())),
            Err(e) if matches!(e.code, EXIT_FINDINGS | EXIT_INCOMPLETE) => {
                done.push((e.code, e.msg))
            }
            Err(e) => {
                done.push((e.code, e.msg.clone()));
                stopped = Some(e);
                break;
            }
        }
    }
    eprintln!("Summary of {n} targets:");
    for (i, p) in planned.iter().enumerate() {
        let url = baseline::display_url(&p.target.scan_url());
        match done.get(i) {
            // The report is written before the exit is decided for 0, 4 and 5 only.
            Some((code @ (0 | EXIT_FINDINGS | EXIT_INCOMPLETE), why)) => {
                let why = if why.is_empty() {
                    String::new()
                } else {
                    format!(": {}", strip_ansi(why))
                };
                let files: Vec<String> = p
                    .reports
                    .iter()
                    .map(|(_, path)| path.display().to_string())
                    .collect();
                eprintln!("  {url}  {}  exit {code}{why}", files.join(", "));
            }
            Some((code, why)) => {
                // With several formats, those before the one that failed are written.
                let state = if p.reports.len() > 1 {
                    "reports incomplete"
                } else {
                    "no report"
                };
                eprintln!("  {url}  {state}  exit {code}: {}", strip_ansi(why));
            }
            None => eprintln!("  {url}  not run"),
        }
    }
    if let Some(e) = stopped {
        return Err(e);
    }
    let failed = done.iter().filter(|(c, _)| *c != 0).count();
    let worst = if done.iter().any(|(c, _)| *c == EXIT_INCOMPLETE) {
        EXIT_INCOMPLETE
    } else if done.iter().any(|(c, _)| *c == EXIT_FINDINGS) {
        EXIT_FINDINGS
    } else {
        return Ok(());
    };
    Err(CliError::new(
        worst,
        format!("{failed} of {n} targets failed the --fail-on gate (5 if any is incomplete, otherwise 4)"),
    ))
}

/// The run of one planned target: requests, triage, report and the `--fail-on` gate.
fn run_target(
    args: &ScanArgs,
    backend: Option<&Backend>,
    planned: &Planned,
    baseline: Option<&Baseline>,
) -> Result<(), CliError> {
    let Planned {
        target,
        prepared,
        reports,
    } = planned;
    let fingerprint = config::target_fingerprint(target);
    let catalog = &prepared.catalog;

    eprintln!("Running {} check(s)...", catalog.tests.len());
    let total = catalog.tests.len();
    let scan::Run {
        findings,
        generated_at: now,
    } = scan::execute(prepared, target, &mut |f| print_progress(f, total))
        .map_err(|e| CliError::new(EXIT_CONFIG, e))?;
    if is_interrupted() {
        return Err(CliError::new(
            EXIT_INTERRUPTED as u8,
            "Interrupted by Ctrl+C",
        ));
    }

    if matches!(backend, Some(Backend::Preset(_))) {
        eprintln!(
            "Warning: LLM preset in text-only mode (no tools): the target's evidence cannot trigger actions."
        );
    }
    let comparison = baseline.map(|b| b.compare(&findings, &fingerprint));
    #[allow(unused_mut)] // only mutated in debug (test hook)
    let (mut outcome, llm_failure) = triage_findings(&findings, backend, &catalog.criteria());
    if is_interrupted() {
        return Err(CliError::new(
            EXIT_INTERRUPTED as u8,
            "Interrupted by Ctrl+C",
        ));
    }
    #[cfg(debug_assertions)]
    if std::env::var("SENTIHELX_TEST_FORCE_ID_MISMATCH").as_deref() == Ok("1") {
        outcome.verdicts.pop(); // simulates a merge bug: only for the exit 3 test
    }
    let degraded = llm_failure.is_some()
        || outcome
            .verdicts
            .iter()
            .any(|v| matches!(v.source, Source::Degraded(_)));
    for a in &outcome.anomalies {
        eprintln!("triage anomaly: {}", strip_ansi(a));
    }

    let cwes = catalog.cwes();
    // `--report -` (also via env or [paths]): the report goes to stdout and no file is created.
    let to_stdout = |path: &Path| path == Path::new("-");
    for (format, path) in reports {
        let writer = AtomicFileWriter { path: path.clone() };
        triage::publish(
            &findings,
            &outcome.verdicts,
            || match format {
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
                    &target.scan_url(),
                    &fingerprint,
                    &now,
                    &cwes,
                    comparison.as_ref(),
                ),
                Format::Sarif => render_sarif_with(
                    &findings,
                    &outcome.verdicts,
                    &target.scan_url(),
                    &cwes,
                    comparison.as_ref(),
                ),
            },
            &|content| {
                if to_stdout(path) {
                    write_stdout(content)
                } else {
                    writer.write_report(content)
                }
            },
        )
        .map_err(|e| CliError::new(e.exit_code() as u8, e))?;
    }

    if backend.is_none() {
        eprintln!(
            "No LLM configured: findings stay as needs_review. Add --llm claude or --llm ollama:<model> to label them."
        );
    } else if degraded {
        let why = llm_failure.unwrap_or_else(|| "verdicts out of schema or missing".into());
        eprintln!(
            "Warning: triage degraded ({}). Executed findings stay in needs_review until reviewed by hand.",
            strip_ansi(&why)
        );
    }
    eprintln!("{}", summary(&findings, &outcome.verdicts));
    if let Some(c) = &comparison {
        eprintln!("{}", c.summary());
        if let Some(warning) = c.keys_warning() {
            eprintln!("Warning: {warning}");
        }
    }
    for (_, path) in reports {
        if to_stdout(path) {
            eprintln!("Report: written to stdout");
        } else {
            eprintln!("Report: {}", path.display());
        }
    }

    if let Some(threshold) = args.fail_on {
        let min_sev: Severity = threshold.into();
        let gated = findings.iter().filter(|f| {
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
        // With --baseline only persisting findings are excused; any other class (new, regressed) still fails.
        let (persisting, counted): (Vec<_>, Vec<_>) = gated.partition(|f| {
            comparison
                .as_ref()
                .and_then(|c| c.class_of_test(&f.test_id))
                == Some(Class::Persisting)
        });
        if !persisting.is_empty() {
            eprintln!(
                "--fail-on: {} persisting finding(s) with severity >= {} are in the baseline and do not fail the run",
                persisting.len(),
                severity_text(Severity::from(threshold))
            );
        }
        if !counted.is_empty() {
            // A check the baseline already had: say which problem of it is the new one.
            if let (Some(c), Some(b)) = (&comparison, baseline) {
                for f in &counted {
                    let known = b.tests.iter().any(|(id, _)| id == &f.test_id);
                    match c.keys_of_test(&f.test_id) {
                        Some(d) if known && !d.new.is_empty() => {
                            eprintln!("--fail-on: new in {}: {}", f.test_id, d.new.join(", "));
                        }
                        _ => {}
                    }
                }
            }
            let which = if comparison.is_some() {
                "new findings (not in the baseline)"
            } else {
                "findings"
            };
            return Err(CliError::new(
                EXIT_FINDINGS,
                format!(
                    "{which} found with severity >= {}",
                    severity_text(Severity::from(threshold))
                ),
            ));
        }
        // A CI gate must not pass when nothing was scanned (target down, or no check could run).
        if !findings.iter().any(|f| matches!(f.status, Status::Ran)) {
            let degraded = findings
                .iter()
                .any(|f| matches!(f.status, Status::TimedOut(_) | Status::Degraded(_)));
            let also = if degraded {
                ", and the TimedOut or Degraded ones"
            } else {
                ""
            };
            return Err(CliError::new(
                EXIT_INCOMPLETE,
                format!("scan incomplete: no check ran (see the NotRun reasons above){also}"),
            ));
        }
        // A finding may be excused (by the baseline or `--trust-llm-fp`), but not the probes its check could not send:
        // a new problem may be behind them.
        let has_incomplete = findings.iter().any(|f| {
            let cut = |s: &Status| matches!(s, Status::TimedOut(_) | Status::Degraded(_));
            f.severity >= min_sev && (cut(&f.status) || f.partial.as_ref().is_some_and(cut))
        });
        if has_incomplete {
            return Err(CliError::new(
                EXIT_INCOMPLETE,
                format!(
                    "scan incomplete for checks with severity >= {}",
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
                format!("could not read {path}: {detail}")
            }
            baseline::BaselineError::TooLarge { path } => format!(
                "{path} exceeds the {} MiB limit",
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
            "eval requires an LLM: use --llm, --llm-cmd or --llm-url with --llm-model (or [llm] in sentihelx.toml)",
        )
    })?;
    let criteria = read_catalog(&args.catalog, &file)?.criteria();
    eprintln!("LLM: {}", backend.describe());
    eprintln!("Evaluating the holdout with 1 LLM call...");
    let evaluation =
        eval::run(&fixture, Some(&backend), &criteria, llm_timeout()).map_err(|e| match e {
            eval::EvalError::Llm(llm::LlmError::Interrupted) => {
                CliError::new(EXIT_INTERRUPTED as u8, "Interrupted by Ctrl+C")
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
                    format!("could not write {}: {e}", path.display()),
                )
            })?;
    }
    write_stdout(&report)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("could not write to stdout: {e}")))?;
    Ok(())
}

/// The only place that writes to stdout: the report (`--report -`) and the `eval` result.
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
    scope: &str,
) {
    eprintln!("Target: {}", baseline::display_url(&target.url));
    if let Some(base) = &target.base_path {
        eprintln!("Base path: {}", strip_ansi(base));
    }
    eprintln!("Scope: {}", strip_ansi(scope));
    eprintln!(
        "Authorized by {} (owner = true); IP pinned for the whole run: {}",
        strip_ansi(&targets_path.display().to_string()),
        addr.ip()
    );
    eprintln!(
        "Allowlist fingerprint: {}",
        config::target_fingerprint(target)
    );
    if let Some(ca) = &target.ca_file {
        eprintln!(
            "CA file: {} (trusted for this target, besides the built-in roots)",
            strip_ansi(&ca.path)
        );
    }
    if let Some(c) = &target.credential {
        let sent = catalog
            .tests
            .iter()
            .filter(|t| runner::sends_credential(target, t))
            .count();
        let name = c
            .name
            .as_deref()
            .map_or_else(String::new, |n| format!(" {n}"));
        eprintln!(
            "Credential: {}{name}, sent by {sent} of {} checks",
            c.type_.as_str(),
            catalog.tests.len()
        );
    }
    let sends_identities = target.auth.is_some()
        && catalog.tests.iter().any(|t| {
            t.enabled
                && runner::NEEDS_AUTH.contains(&t.check.as_str())
                && config::method_allowed(target, &t.method)
        });
    let sends_credential = catalog
        .tests
        .iter()
        .any(|t| runner::sends_credential(target, t));
    // Which variable of this environment goes to which host: what to read before confirming.
    let from_env = |label: &str, name: &Option<String>, sent: bool| {
        let Some(name) = name else { return };
        let to = if sent {
            format!("sent to {}", baseline::display_url(&target.url))
        } else {
            "not sent by the selected checks".to_owned()
        };
        eprintln!("{label} value: read from the environment variable {name}, {to}");
    };
    if let Some(c) = &target.credential {
        from_env("Credential", &c.value_env, sends_credential);
    }
    if let Some(a) = &target.auth {
        from_env("identity_a", &a.identity_a.value_env, sends_identities);
        from_env("identity_b", &a.identity_b.value_env, sends_identities);
    }
    // `[target.credential]` or the identities of the IDOR check: either one is readable on the way.
    let sends_secret = sends_credential || sends_identities;
    if sends_secret
        && config::validate_target_url(&target.url)
            .is_ok_and(|u| u.scheme() == "http" && !config::host_is_local(&u))
    {
        eprintln!(
            "Warning: the credential travels unencrypted: the target uses http:// and is not a local host"
        );
    }
    eprintln!(
        "LLM: {}",
        backend.map_or_else(|| "none".to_string(), Backend::describe)
    );
    eprintln!("Checks:");
    for (i, t) in catalog.tests.iter().enumerate() {
        fn shown(t: &config::TestDef) -> Option<&str> {
            t.path.as_deref().or(t.path_template.as_deref())
        }
        let effective = runner::with_path_override(target, t);
        // What the runner would request; a path it refuses is shown as written, never composed.
        let (path, refused) = match shown(&effective) {
            None => ("-".to_string(), String::new()),
            Some(p) => match target.planned_path(p) {
                Ok(composed) => (composed, String::new()),
                Err(msg) => (p.to_string(), format!(" [not run: {msg}]")),
            },
        };
        let path = strip_ansi(&path);
        // The run answers not_run before the network: a plan that said nothing would promise a request.
        let refused =
            if refused.is_empty() && t.enabled && !config::method_allowed(target, &t.method) {
                " [not run: method not allowed]".to_string()
            } else {
                refused
            };
        let over = if target.paths.contains_key(&t.id) {
            format!(
                " [path override; catalog: {}]",
                strip_ansi(shown(t).unwrap_or("-"))
            )
        } else {
            String::new()
        };
        let note = if t.enabled { "" } else { " [disabled]" };
        let auth = if runner::sends_credential(target, t) {
            " [auth]"
        } else {
            ""
        };
        eprintln!(
            "  [{}/{}] {} ({} {}){over}{refused}{note}{auth}",
            i + 1,
            catalog.tests.len(),
            strip_ansi(&t.id),
            strip_ansi(&t.method),
            path
        );
    }
}

/// Baseline date and fingerprint are already validated (RFC 3339 and 12 hex digits).
fn print_baseline(path: &Path, baseline: &Baseline, fingerprint: &str) {
    match &baseline.generated_at {
        Some(date) => eprintln!("Baseline: {} (generated {date})", path.display()),
        None => eprintln!("Baseline: {}", path.display()),
    }
    if baseline.fingerprint != fingerprint {
        eprintln!(
            "Warning: the allowlist changed since the baseline (baseline fingerprint {}, current {fingerprint}).",
            baseline.fingerprint
        );
    }
}

/// Rejects unless stdin and stderr are both terminals.
fn must_refuse(stdin_tty: bool, stderr_tty: bool) -> bool {
    !(stdin_tty && stderr_tty)
}

/// Progress label of a `Ran` check according to its evidence prefix.
fn progress_label(evidence: &str) -> &'static str {
    if runner::is_vulnerable(evidence) {
        "VULNERABLE"
    } else if evidence.starts_with("OK") {
        "OK"
    } else {
        "Ran"
    }
}

fn interactive() -> bool {
    !must_refuse(
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
    )
}

/// Yes/no prompt on stderr, default no. Only call it when `interactive()`.
fn ask(prompt: &str) -> Result<bool, CliError> {
    dialoguer::Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()
        .map_err(|e| {
            CliError::new(
                EXIT_DECLINED,
                format!("confirmation not completed: {e}. Fix: run it again in a terminal"),
            )
        })
}

/// Without a TTY and without --yes, consent is not assumed.
fn confirm(yes: bool, targets: usize) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if !interactive() {
        return Err(CliError::new(
            EXIT_DECLINED,
            "no interactive terminal and no --yes: no request is sent. Fix: run it in a terminal or add --yes",
        ));
    }
    let question = if targets > 1 {
        format!("Send these checks to the {targets} targets above?")
    } else {
        "Send these checks to the target?".to_owned()
    };
    if ask(&question)? {
        Ok(())
    } else {
        Err(CliError::new(EXIT_DECLINED, "confirmation declined"))
    }
}

/// `sentihelx init` command for `url`, with `--targets` when the file is not the default one.
fn init_command(url: &str, targets_path: &Path) -> String {
    let mut cmd = format!("sentihelx init {}", baseline::display_url(url));
    if targets_path != Path::new("targets.toml") {
        cmd.push_str(&format!(" --targets {}", targets_path.display()));
    }
    cmd
}

fn not_listed_msg(targets_path: &Path, url: &str) -> String {
    // The path is not repeated: it may hold a token the redactor does not recognize.
    if let Ok((origin, Some(_))) = config::scan_key(url) {
        return format!(
            "{origin} with that path is not in {}. Ask the owner to run `{}` in a terminal.",
            targets_path.display(),
            init_command(&format!("{origin}/<base_path>"), targets_path)
        );
    }
    format!(
        "{} is not in {}. Ask the owner to run `{}` in a terminal.",
        baseline::display_url(url),
        targets_path.display(),
        init_command(url, targets_path)
    )
}

/// `url` is not in the allowlist. In a terminal the owner is asked and the target is appended to the file;
/// otherwise nothing is written (`--yes` never adds a target). Returns Ok once the file lists it.
fn offer_to_add(targets_path: &Path, url: &str, can_add: bool) -> Result<(), CliError> {
    // The path is shown only once `scan_key` has validated it; an invalid URL gets the no-echo message.
    let (Ok(shown), true) = (scan_url_text(url), can_add && interactive()) else {
        return Err(CliError::new(
            EXIT_CONFIG,
            not_listed_msg(targets_path, url),
        ));
    };
    eprintln!("{shown} is not in {}.", targets_path.display());
    add_target(targets_path, url, false)
}

/// Ownership question (skipped by `--i-own-this`) followed by `init_target`.
fn add_target(targets_path: &Path, url: &str, i_own_this: bool) -> Result<(), CliError> {
    let shown = scan_url_text(url).map_err(config_err)?;
    if !i_own_this && !ask(&format!("Do you own or have permission to test {shown}?"))? {
        return Err(CliError::new(
            EXIT_DECLINED,
            "ownership not confirmed: nothing was written",
        ));
    }
    match config::init_target(targets_path, url)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", targets_path.display())))?
    {
        config::InitResult::Added => {
            eprintln!("Added {shown} to {}.", targets_path.display());
        }
        config::InitResult::AlreadyPresent => {
            eprintln!("{shown} is already in {}.", targets_path.display());
        }
    }
    Ok(())
}

/// Origin plus validated `base_path` of `url`, as `scan` takes it. Errors never repeat the path.
fn scan_url_text(url: &str) -> Result<String, config::ConfigError> {
    let (origin, base) = config::scan_key(url)?;
    Ok(format!("{origin}{}", base.unwrap_or_default()))
}

fn init(args: &InitArgs) -> Result<(), CliError> {
    let url = args.url.trim();
    let shown = scan_url_text(url).map_err(config_err)?;
    check_env_vars()?;
    let targets_path = settings::resolve_path(
        args.targets.as_deref(),
        "SENTIHELX_TARGETS",
        &env_var,
        None,
        "targets.toml",
    );
    // Already listed: nothing to write, so there is nothing to ask and no flag to require.
    if config::is_listed(&targets_path, url)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("{}: {e}", targets_path.display())))?
    {
        eprintln!("{shown} is already in {}.", targets_path.display());
        return Ok(());
    }
    if !args.i_own_this && !interactive() {
        return Err(CliError::new(
            EXIT_DECLINED,
            "no interactive terminal: nothing was written. Fix: ask the owner of the target to run `sentihelx init <url>` in a terminal",
        ));
    }
    add_target(&targets_path, url, args.i_own_this)?;
    eprintln!("Next: sentihelx scan {shown}");
    Ok(())
}

/// The `checks` table is data the user asked for, so it goes to stdout through `write_stdout` (like the `eval`
/// result); the hint goes to stderr.
fn checks(args: &ChecksArgs) -> Result<(), CliError> {
    check_env_vars()?;
    // Same catalog as `scan` (flag > SENTIHELX_CATALOG > [paths] > embedded). Only `[paths]` is read: the
    // backend is never resolved here, so a discovered `[llm] cmd` is neither run nor refused.
    let file = settings::load(None).map_err(config_err)?;
    let catalog = read_catalog(&args.catalog, &file)?;
    let rows: Vec<[String; 4]> = catalog
        .tests
        .iter()
        .filter(|t| t.enabled)
        .map(|t| {
            [
                strip_ansi(&t.id),
                strip_ansi(&t.category),
                severity_text(t.severity).to_owned(),
                if runner::NEEDS_AUTH.contains(&t.check.as_str()) {
                    "yes"
                } else {
                    "no"
                }
                .to_owned(),
            ]
        })
        .collect();
    let head = ["ID", "CATEGORY", "SEVERITY", "NEEDS CREDENTIALS"].map(String::from);
    let width = |col: usize| {
        std::iter::once(&head)
            .chain(&rows)
            .map(|r| r[col].chars().count())
            .max()
            .unwrap_or(0)
    };
    let w = [width(0), width(1), width(2)];
    let mut table = String::new();
    for r in std::iter::once(&head).chain(&rows) {
        table.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {}\n",
            r[0],
            r[1],
            r[2],
            r[3],
            w0 = w[0],
            w1 = w[1],
            w2 = w[2]
        ));
    }
    write_stdout(&table)
        .map_err(|e| CliError::new(EXIT_CONFIG, format!("could not write to stdout: {e}")))?;
    eprintln!(
        "Categories: {}. Run a subset with `sentihelx scan <url> --only <category>[,<category>]` or `--profile quick`. Checks that need credentials require [target.auth] in targets.toml.",
        scan::categories(&catalog).join(", ")
    );
    Ok(())
}

/// One line per check, printed when it finishes.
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

/// Triage in one call. Returns the merge and, if the LLM could not be used, the cause.
/// `merge` decides the label (transport vs invalid response).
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
        eprintln!("LLM triage (1 call)...");
        if matches!(backend, Some(llm::Backend::Cmd(_))) {
            eprintln!(
                "Warning: --llm-cmd receives evidence from the target (untrusted data). If the CLI has tools, run it in text-only mode (e.g. `claude -p --tools \"\"`)."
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

    fn slug(url: &str, base: Option<&str>) -> String {
        report_slug(url, base).unwrap()
    }

    #[test]
    fn slug_is_host_explicit_port_and_base_path_in_a_safe_alphabet() {
        assert_eq!(slug("http://127.0.0.1:3000", None), "127.0.0.1-3000");
        // A default port is not explicit once the URL is parsed.
        assert_eq!(slug("https://Example.COM:443/", None), "example.com");
        assert_eq!(slug("http://h.test:8080", Some("/a/b")), "h.test-8080-a-b");
        assert_eq!(slug("http://h.test", Some("/a-b")), "h.test-a-b");
        // What is not `[A-Za-z0-9.-]` becomes `-`; runs and the edges collapse (IPv6 loses its brackets and colons).
        assert_eq!(slug("http://[::1]:9000", None), "1-9000");
        assert_eq!(
            slug("http://h.test", Some("/A_b~c%C3%B1")),
            "h.test-A-b-c-C3-B1"
        );
        assert_eq!(slug("http://[::]", None), "target");
    }

    #[test]
    fn batch_report_path_keeps_the_directory_and_the_extension() {
        let at = |base: &str| batch_report_path(Path::new(base), "h-1");
        assert_eq!(
            at("sentihelx-report.md"),
            Path::new("sentihelx-report-h-1.md")
        );
        assert_eq!(at("out/r.sarif"), Path::new("out/r-h-1.sarif"));
        assert_eq!(at("out/report"), Path::new("out/report-h-1"));
        assert_eq!(at("a.b.json"), Path::new("a.b-h-1.json"));
    }

    fn listed(urls_and_base: &[(&str, Option<&str>)]) -> config::Targets {
        let src: String = urls_and_base
            .iter()
            .map(|(u, b)| {
                let base = b.map_or_else(String::new, |b| format!("base_path = \"{b}\"\n"));
                format!("[[target]]\nurl = \"{u}\"\nowner = true\n{base}")
            })
            .collect();
        config::load_targets(&src).unwrap()
    }

    /// The paths, or the exit code and message of the refusal.
    fn paths_of(t: &config::Targets) -> Result<Vec<PathBuf>, (u8, String)> {
        let all: Vec<&Target> = t.targets.iter().collect();
        report_paths(Path::new("r.md"), &all).map_err(|e| (e.code, e.msg))
    }

    #[test]
    fn one_target_keeps_the_report_path_and_several_get_one_each() {
        let one = listed(&[("http://h.test", None)]);
        assert_eq!(paths_of(&one).unwrap(), [PathBuf::from("r.md")]);
        let two = listed(&[("http://h.test", None), ("http://h.test:81", None)]);
        assert_eq!(
            paths_of(&two).unwrap(),
            [
                PathBuf::from("r-h.test.md"),
                PathBuf::from("r-h.test-81.md")
            ]
        );
    }

    #[test]
    fn targets_that_share_a_slug_are_refused_whatever_makes_them_differ() {
        for pair in [
            // Same host, another scheme.
            [("http://h.test", None), ("https://h.test", None)],
            // A host that spells the port, and the same host with that port.
            [("http://h.test:8080", None), ("http://h.test-8080", None)],
            // A host that spells the base_path, and the host with that base_path.
            [("http://h.test-a-b", None), ("http://h.test", Some("/a-b"))],
            // `/a-b` and `/a/b` give the same slug.
            [
                ("http://h.test-a", Some("/b")),
                ("http://h.test", Some("/a-b")),
            ],
        ] {
            let e = paths_of(&listed(&pair))
                .err()
                .unwrap_or_else(|| panic!("{pair:?}"));
            assert_eq!(e.0, EXIT_CONFIG);
            assert!(e.1.contains("would write the same report file"), "{}", e.1);
        }
        // Letter case does not separate them either (a base_path keeps its case).
        let e = paths_of(&listed(&[
            ("http://h.test", Some("/A")),
            ("http://h.test-a", None),
        ]))
        .err()
        .unwrap();
        assert!(e.1.contains("same report file"), "{}", e.1);
    }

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
            limits: None,
            manual_check: None,
            reference: None,
            authenticated: false,
            issues: vec![],
            partial: None,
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

    /// `docs/cli.md` documents the exit codes. The table must match the constants, in this order.
    #[test]
    fn exit_code_table_in_the_docs_matches_the_constants() {
        // A Windows checkout may turn the line endings into CRLF.
        let doc = include_str!("../docs/cli.md").replace("\r\n", "\n");
        let section = doc
            .split("\n## Exit codes\n")
            .nth(1)
            .expect("docs/cli.md has no `## Exit codes` section");
        let section = section.split("\n## ").next().unwrap_or(section);
        // Skip the header row and the separator row.
        let documented: Vec<(String, String)> = section
            .lines()
            .filter(|l| l.starts_with('|'))
            .skip(2)
            .map(|l| {
                let cells: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
                assert!(cells.len() >= 3, "malformed exit code row: {l}");
                (cells[1].to_owned(), cells[0].to_owned())
            })
            .collect();
        let id_mismatch = triage::TriageError::IdMismatch {
            missing: vec![],
            unexpected: vec![],
        }
        .exit_code();
        let expected: Vec<(String, String)> = [
            ("ok", 0),
            ("config", EXIT_CONFIG as i32),
            ("declined", EXIT_DECLINED as i32),
            ("id-mismatch", id_mismatch),
            ("findings", EXIT_FINDINGS as i32),
            ("incomplete", EXIT_INCOMPLETE as i32),
            ("interrupted", EXIT_INTERRUPTED),
        ]
        .iter()
        .map(|(name, code)| (name.to_string(), code.to_string()))
        .collect();
        assert_eq!(documented, expected);
    }

    #[cfg(feature = "mcp")]
    #[test]
    fn only_the_mcp_server_goes_without_the_ctrl_c_handler() {
        assert!(!installs_ctrlc_handler(&Command::Mcp(McpArgs {
            targets: None
        })));
        let init = Command::Init(InitArgs {
            url: "http://127.0.0.1:1".into(),
            targets: None,
            i_own_this: false,
        });
        assert!(installs_ctrlc_handler(&init));
    }

    #[test]
    fn must_not_refuse_when_both_streams_are_tty() {
        assert!(!must_refuse(true, true));
    }

    #[test]
    fn must_refuse_when_stdin_is_not_tty() {
        assert!(must_refuse(false, true));
    }

    #[test]
    fn must_refuse_when_stderr_is_not_tty() {
        assert!(must_refuse(true, false));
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
        assert_eq!(progress_label("other text"), "Ran");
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
