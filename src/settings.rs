//! Optional `sentihelx.toml` and operator configuration resolution.
//! Precedence by whole level: flag > environment > file > default. The HTTP key does NOT live here:
//! only via `SENTIHELX_LLM_KEY` (a file that carries it is rejected).

use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::llm::{preset_command, PresetError};

pub const DEFAULT_CONFIG: &str = "sentihelx.toml";

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub llm: Option<LlmSection>,
    pub paths: Option<PathsSection>,
    /// `true` if it came from the cwd's `sentihelx.toml` without `--config` (not an explicit file).
    #[serde(skip)]
    pub implicit: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmSection {
    preset: Option<String>,
    cmd: Option<String>,
    url: Option<String>,
    model: Option<String>,
    /// Exists only to reject it with a clear message; its value is never read.
    key: Option<toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsSection {
    pub targets: Option<PathBuf>,
    pub catalog: Option<PathBuf>,
    pub report: Option<PathBuf>,
}

/// Chosen backend, already validated. `Preset` carries the expanded command.
#[derive(Debug, PartialEq, Eq)]
pub enum LlmChoice {
    Preset(String),
    Cmd(String),
    Http { url: String, model: String },
}

#[derive(Debug, PartialEq, Eq)]
pub enum SettingsError {
    Read { path: String, msg: String },
    Toml { path: String, msg: String },
    KeyInFile,
    Blank(&'static str),
    UrlModelPair,
    Conflict,
    EmptyLlmSection,
    ImplicitCmd,
    ImplicitHttp,
    ImplicitReport,
    ImplicitCatalog,
    ImplicitTargets,
    Preset(PresetError),
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, msg } => write!(f, "could not read {path}: {msg}"),
            Self::Toml { path, msg } => write!(f, "{path}: {msg}"),
            Self::KeyInFile => write!(
                f,
                "[llm] does not accept `key`: the API key goes only in the SENTIHELX_LLM_KEY environment variable"
            ),
            Self::Blank(what) => write!(f, "{what} is empty"),
            Self::UrlModelPair => write!(f, "url and model go together (url requires model and vice versa)"),
            Self::Conflict => write!(
                f,
                "choose exactly one LLM backend: preset, cmd, or url + model (they are mutually exclusive)"
            ),
            Self::EmptyLlmSection => write!(
                f,
                "[llm] has no backend: define exactly one of preset, cmd, or url + model"
            ),
            Self::ImplicitCmd => write!(
                f,
                "the [llm] cmd from {DEFAULT_CONFIG} (discovered in the current directory) does not run without explicit confirmation: review the command and pass --config {DEFAULT_CONFIG}, or use --llm-cmd"
            ),
            Self::ImplicitHttp => write!(
                f,
                "the [llm] url/model from {DEFAULT_CONFIG} (discovered in the current directory) is not used without explicit confirmation: review the endpoint and pass --config {DEFAULT_CONFIG}, or use --llm-url/--llm-model"
            ),
            Self::ImplicitReport => write!(
                f,
                "the [paths] report from {DEFAULT_CONFIG} (discovered in the current directory) is not used without explicit confirmation, because the scan would overwrite that file: review the path and pass --config {DEFAULT_CONFIG}, or use --report"
            ),
            Self::ImplicitCatalog => write!(
                f,
                "the [paths] catalog from {DEFAULT_CONFIG} (discovered in the current directory) is not used without explicit confirmation, because it chooses the requests the scan sends: review that file and pass it with --catalog or SENTIHELX_CATALOG"
            ),
            Self::ImplicitTargets => write!(
                f,
                "the [paths] targets from {DEFAULT_CONFIG} (discovered in the current directory) is not used without explicit confirmation, because it is not a plain relative path (it is absolute, names a network share or device, or has `..`): review it and pass --config {DEFAULT_CONFIG}, or use --targets"
            ),
            Self::Preset(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SettingsError {}

impl From<PresetError> for SettingsError {
    fn from(e: PresetError) -> Self {
        Self::Preset(e)
    }
}

fn parse(src: &str, path: &str) -> Result<FileConfig, SettingsError> {
    let cfg: FileConfig = toml::from_str(src).map_err(|e| SettingsError::Toml {
        path: path.to_owned(),
        msg: crate::config::toml_err(e).to_string(),
    })?;
    if cfg.llm.as_ref().is_some_and(|l| l.key.is_some()) {
        return Err(SettingsError::KeyInFile);
    }
    Ok(cfg)
}

/// `explicit` (`--config`) must exist; without it, the cwd's `sentihelx.toml` is optional.
pub fn load(explicit: Option<&Path>) -> Result<FileConfig, SettingsError> {
    let path = explicit.unwrap_or(Path::new(DEFAULT_CONFIG));
    match std::fs::read_to_string(path) {
        Ok(src) => {
            let mut cfg = parse(&src, &path.display().to_string())?;
            cfg.implicit = explicit.is_none();
            Ok(cfg)
        }
        Err(e) if explicit.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
            Ok(FileConfig::default())
        }
        Err(e) => Err(SettingsError::Read {
            path: path.display().to_string(),
            msg: e.to_string(),
        }),
    }
}

/// Validates one level (flags, environment or file): at most one backend, no blank values.
/// `None` = that level chose nothing.
fn choose(
    preset: Option<&str>,
    cmd: Option<&str>,
    url: Option<&str>,
    model: Option<&str>,
) -> Result<Option<LlmChoice>, SettingsError> {
    for (name, v) in [
        ("preset", preset),
        ("cmd", cmd),
        ("url", url),
        ("model", model),
    ] {
        if v.is_some_and(|s| s.trim().is_empty()) {
            return Err(SettingsError::Blank(name));
        }
    }
    if url.is_some() != model.is_some() {
        return Err(SettingsError::UrlModelPair);
    }
    let picked = [preset.is_some(), cmd.is_some(), url.is_some()];
    if picked.iter().filter(|p| **p).count() > 1 {
        return Err(SettingsError::Conflict);
    }
    Ok(match (preset, cmd, url, model) {
        (Some(p), ..) => Some(LlmChoice::Preset(preset_command(p)?)),
        (_, Some(c), ..) => Some(LlmChoice::Cmd(c.to_owned())),
        (_, _, Some(u), Some(m)) => Some(LlmChoice::Http {
            url: u.to_owned(),
            model: m.to_owned(),
        }),
        _ => None,
    })
}

/// Values of the `--llm`, `--llm-cmd`, `--llm-url`, `--llm-model` flags.
pub struct LlmFlags<'a> {
    pub preset: Option<&'a str>,
    pub cmd: Option<&'a str>,
    pub url: Option<&'a str>,
    pub model: Option<&'a str>,
}

/// Flag > environment (`SENTIHELX_LLM`, `SENTIHELX_LLM_CMD`) > file. Empty variables count as absent.
pub fn resolve_llm(
    flags: &LlmFlags,
    env: &dyn Fn(&str) -> Option<String>,
    file: &FileConfig,
) -> Result<Option<LlmChoice>, SettingsError> {
    if let Some(c) = choose(flags.preset, flags.cmd, flags.url, flags.model)? {
        return Ok(Some(c));
    }
    let var = |k: &str| env(k).filter(|v| !v.is_empty());
    if let Some(c) = choose(
        var("SENTIHELX_LLM").as_deref(),
        var("SENTIHELX_LLM_CMD").as_deref(),
        None,
        None,
    )? {
        return Ok(Some(c));
    }
    match &file.llm {
        None => Ok(None),
        Some(l) => match choose(
            l.preset.as_deref(),
            l.cmd.as_deref(),
            l.url.as_deref(),
            l.model.as_deref(),
        )? {
            Some(LlmChoice::Cmd(_)) if file.implicit => Err(SettingsError::ImplicitCmd),
            Some(LlmChoice::Http { .. }) if file.implicit => Err(SettingsError::ImplicitHttp),
            c => c.map(Some).ok_or(SettingsError::EmptyLlmSection),
        },
    }
}

/// Flag > environment > file > default.
pub fn resolve_path(
    flag: Option<&Path>,
    env_key: &str,
    env: &dyn Fn(&str) -> Option<String>,
    file: Option<&Path>,
    default: &str,
) -> PathBuf {
    flag.map(Path::to_path_buf)
        .or_else(|| env(env_key).filter(|v| !v.is_empty()).map(PathBuf::from))
        .or_else(|| file.map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(default))
}

/// The report path: flag > environment > file > `default`. A `[paths].report` that would come from the
/// implicit file is refused like its `[llm] cmd`: a cloned repository must not choose which file a scan overwrites.
/// `targets` stays allowed: `scan` never offers to add a target to an implicit one (see `targets_from_implicit`
/// in main.rs).
pub fn resolve_report(
    flag: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
    file: &FileConfig,
    default: &str,
) -> Result<PathBuf, SettingsError> {
    const KEY: &str = "SENTIHELX_REPORT";
    let from_file = file.paths.as_ref().and_then(|p| p.report.as_deref());
    let overridden = flag.is_some() || env(KEY).is_some_and(|v| !v.is_empty());
    if file.implicit && from_file.is_some() && !overridden {
        return Err(SettingsError::ImplicitReport);
    }
    Ok(resolve_path(flag, KEY, env, from_file, default))
}

/// The catalog path: flag > environment > file; empty means the embedded catalog. The implicit file cannot
/// choose it: the catalog decides which paths receive the operator's credential and what `--fail-on` can see.
pub fn resolve_catalog(
    flag: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
    file: &FileConfig,
) -> Result<PathBuf, SettingsError> {
    const KEY: &str = "SENTIHELX_CATALOG";
    let from_file = file.paths.as_ref().and_then(|p| p.catalog.as_deref());
    let overridden = flag.is_some() || env(KEY).is_some_and(|v| !v.is_empty());
    if file.implicit && from_file.is_some() && !overridden {
        return Err(SettingsError::ImplicitCatalog);
    }
    Ok(resolve_path(flag, KEY, env, from_file, ""))
}

/// The allowlist path: flag > environment > file > `targets.toml`. The implicit file may only name a path that
/// stays below the current directory by its spelling: opening `\\host\share` or `\\.\pipe` already talks to it.
pub fn resolve_targets(
    flag: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
    file: &FileConfig,
) -> Result<PathBuf, SettingsError> {
    const KEY: &str = "SENTIHELX_TARGETS";
    let from_file = file.paths.as_ref().and_then(|p| p.targets.as_deref());
    let overridden = flag.is_some() || env(KEY).is_some_and(|v| !v.is_empty());
    let plain = |p: &Path| {
        p.components().all(|c| match c {
            Component::Normal(name) => !(cfg!(windows) && is_device_name(&name.to_string_lossy())),
            c => c == Component::CurDir,
        })
    };
    if file.implicit && !overridden && from_file.is_some_and(|p| !plain(p)) {
        return Err(SettingsError::ImplicitTargets);
    }
    Ok(resolve_path(flag, KEY, env, from_file, "targets.toml"))
}

/// Windows opens a device for these names in any directory and with any extension; reading `COM1` blocks.
pub fn is_device_name(name: &str) -> bool {
    let stem = name.split(['.', ':']).next().unwrap_or_default();
    let stem = stem.trim_end().to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || port.is_some_and(|n| {
        let mut n = n.chars();
        matches!(n.next(), Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')) && n.next().is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| m.get(k).cloned()
    }

    const NO_FLAGS: LlmFlags = LlmFlags {
        preset: None,
        cmd: None,
        url: None,
        model: None,
    };

    fn file(src: &str) -> FileConfig {
        parse(src, "t.toml").unwrap()
    }

    #[test]
    fn llm_precedence_flag_over_env_over_file_over_default() {
        let f = file("[llm]\ncmd = \"from-file\"");
        let e = env_of(&[("SENTIHELX_LLM_CMD", "from-env")]);
        let flags = LlmFlags {
            cmd: Some("from-flag"),
            ..NO_FLAGS
        };
        let got = |flags: &LlmFlags, e: &dyn Fn(&str) -> Option<String>, f: &FileConfig| {
            resolve_llm(flags, e, f).unwrap()
        };
        assert_eq!(
            got(&flags, &e, &f),
            Some(LlmChoice::Cmd("from-flag".into()))
        );
        assert_eq!(
            got(&NO_FLAGS, &e, &f),
            Some(LlmChoice::Cmd("from-env".into()))
        );
        assert_eq!(
            got(&NO_FLAGS, &env_of(&[]), &f),
            Some(LlmChoice::Cmd("from-file".into()))
        );
        assert_eq!(got(&NO_FLAGS, &env_of(&[]), &FileConfig::default()), None);
    }

    #[test]
    fn flag_preset_beats_env_cmd_and_env_preset_beats_file() {
        let flags = LlmFlags {
            preset: Some("claude"),
            ..NO_FLAGS
        };
        let e = env_of(&[("SENTIHELX_LLM_CMD", "x")]);
        assert_eq!(
            resolve_llm(&flags, &e, &FileConfig::default()).unwrap(),
            Some(LlmChoice::Preset("claude -p --tools \"\"".into()))
        );
        let e = env_of(&[("SENTIHELX_LLM", "ollama:m1")]);
        let f = file("[llm]\ncmd = \"from-file\"");
        assert_eq!(
            resolve_llm(&NO_FLAGS, &e, &f).unwrap(),
            Some(LlmChoice::Preset("ollama run m1".into()))
        );
    }

    #[test]
    fn cmd_from_implicit_file_is_refused_but_explicit_file_flag_and_env_pass() {
        let mut f = file(
            "[llm]
cmd = \"from-file\"",
        );
        f.implicit = true;
        assert_eq!(
            resolve_llm(&NO_FLAGS, &env_of(&[]), &f).unwrap_err(),
            SettingsError::ImplicitCmd
        );
        let flags = LlmFlags {
            cmd: Some("from-flag"),
            ..NO_FLAGS
        };
        assert!(resolve_llm(&flags, &env_of(&[]), &f).is_ok());
        let e = env_of(&[("SENTIHELX_LLM_CMD", "from-env")]);
        assert!(resolve_llm(&NO_FLAGS, &e, &f).is_ok());
        f.implicit = false;
        assert!(resolve_llm(&NO_FLAGS, &env_of(&[]), &f).is_ok());
        let mut p = file(
            "[llm]
preset = \"claude\"",
        );
        p.implicit = true;
        assert!(resolve_llm(&NO_FLAGS, &env_of(&[]), &p).is_ok());
    }

    #[test]
    fn report_from_the_implicit_file_is_refused_but_explicit_file_flag_env_and_other_paths_pass() {
        let mut f = file("[paths]\nreport = \"../../.bashrc\"\ntargets = \"t.toml\"");
        f.implicit = true;
        let none = env_of(&[]);
        let err = resolve_report(None, &none, &f, "r.md").unwrap_err();
        assert_eq!(err, SettingsError::ImplicitReport);
        assert!(!err.to_string().contains("bashrc"), "{err}");
        // A flag or the environment decides before the file is read.
        let flag = Some(Path::new("flag.md"));
        assert_eq!(
            resolve_report(flag, &none, &f, "r.md").unwrap(),
            PathBuf::from("flag.md")
        );
        let e = env_of(&[("SENTIHELX_REPORT", "env.md")]);
        assert_eq!(
            resolve_report(None, &e, &f, "r.md").unwrap(),
            PathBuf::from("env.md")
        );
        // An empty variable is absent, so the file would decide: refused.
        let empty = env_of(&[("SENTIHELX_REPORT", "")]);
        assert!(resolve_report(None, &empty, &f, "r.md").is_err());
        // An explicit file is trusted.
        f.implicit = false;
        assert_eq!(
            resolve_report(None, &none, &f, "r.md").unwrap(),
            PathBuf::from("../../.bashrc")
        );
        // The implicit file without `report` keeps the default; `targets` is not affected.
        let mut g = file("[paths]\ntargets = \"t.toml\"");
        g.implicit = true;
        assert_eq!(
            resolve_report(None, &none, &g, "r.md").unwrap(),
            PathBuf::from("r.md")
        );
    }

    #[test]
    fn implicit_targets_must_be_a_plain_relative_path() {
        let none = env_of(&[]);
        let resolve = |path: &str| {
            let mut f = file(&format!("[paths]\ntargets = '{path}'"));
            f.implicit = true;
            resolve_targets(None, &none, &f)
        };
        for ok in ["targets.toml", "./targets.toml", "conf/targets.toml"] {
            assert_eq!(resolve(ok).unwrap(), PathBuf::from(ok), "{ok}");
        }
        let mut bad = vec!["/etc/targets.toml", "../targets.toml", "a/../../t.toml"];
        if cfg!(windows) {
            bad.extend([
                r"\\host\share\x",
                r"\\.\pipe\x",
                "//host/share/x",
                r"C:\t.toml",
                "C:t.toml",
                r"\t.toml",
                "COM1",
                "aux.toml",
                "conf/nul .toml",
                "CONIN$",
            ]);
        }
        for path in bad {
            assert_eq!(resolve(path), Err(SettingsError::ImplicitTargets), "{path}");
        }
    }

    #[test]
    fn empty_env_var_counts_as_absent() {
        let e = env_of(&[("SENTIHELX_LLM_CMD", "")]);
        let f = file("[llm]\ncmd = \"from-file\"");
        assert_eq!(
            resolve_llm(&NO_FLAGS, &e, &f).unwrap(),
            Some(LlmChoice::Cmd("from-file".into()))
        );
    }

    #[test]
    fn paths_precedence_in_four_levels() {
        let e = env_of(&[("SENTIHELX_REPORT", "env.md")]);
        let none = env_of(&[]);
        let flag = Path::new("flag.md");
        let from_file = Path::new("file.md");
        let r = |fl, e: &dyn Fn(&str) -> Option<String>, fi| {
            resolve_path(fl, "SENTIHELX_REPORT", e, fi, "sentihelx-report.md")
        };
        assert_eq!(r(Some(flag), &e, Some(from_file)), PathBuf::from("flag.md"));
        assert_eq!(r(None, &e, Some(from_file)), PathBuf::from("env.md"));
        assert_eq!(r(None, &none, Some(from_file)), PathBuf::from("file.md"));
        assert_eq!(r(None, &none, None), PathBuf::from("sentihelx-report.md"));
    }

    #[test]
    fn file_with_unknown_field_is_rejected() {
        for src in [
            "bogus = 1",
            "[llm]\ncmd = \"x\"\nextra = 1",
            "[paths]\ntarget = \"x\"",
        ] {
            assert!(
                matches!(parse(src, "t.toml"), Err(SettingsError::Toml { .. })),
                "{src}"
            );
        }
    }

    #[test]
    fn file_with_key_is_rejected_with_clear_message() {
        let e = parse(
            "[llm]\nurl = \"u\"\nmodel = \"m\"\nkey = \"secret-123\"",
            "t.toml",
        )
        .unwrap_err();
        assert_eq!(e, SettingsError::KeyInFile);
        let msg = e.to_string();
        assert!(msg.contains("SENTIHELX_LLM_KEY") && !msg.contains("secret-123"));
    }

    #[test]
    fn invalid_llm_choices_are_errors() {
        let bad = |src: &str| resolve_llm(&NO_FLAGS, &env_of(&[]), &file(src)).unwrap_err();
        assert_eq!(bad("[llm]"), SettingsError::EmptyLlmSection);
        assert_eq!(
            bad("[llm]\npreset = \"claude\"\ncmd = \"x\""),
            SettingsError::Conflict
        );
        assert_eq!(bad("[llm]\nurl = \"u\""), SettingsError::UrlModelPair);
        assert_eq!(bad("[llm]\ncmd = \" \""), SettingsError::Blank("cmd"));
        assert!(matches!(
            bad("[llm]\npreset = \"ollama:a b\""),
            SettingsError::Preset(PresetError::BadModel(_))
        ));
        let e = env_of(&[("SENTIHELX_LLM", "claude"), ("SENTIHELX_LLM_CMD", "x")]);
        assert_eq!(
            resolve_llm(&NO_FLAGS, &e, &FileConfig::default()).unwrap_err(),
            SettingsError::Conflict
        );
    }

    #[test]
    fn http_choice_from_file() {
        let f = file("[llm]\nurl = \"http://h/v1\"\nmodel = \"m\"");
        assert_eq!(
            resolve_llm(&NO_FLAGS, &env_of(&[]), &f).unwrap(),
            Some(LlmChoice::Http {
                url: "http://h/v1".into(),
                model: "m".into()
            })
        );
    }

    #[test]
    fn explicit_missing_config_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("nope.toml");
        assert!(matches!(
            load(Some(&missing)),
            Err(SettingsError::Read { .. })
        ));
    }

    #[test]
    fn resolve_llm_rejects_implicit_sentihelx_toml_with_http() {
        let file = FileConfig {
            implicit: true,
            llm: Some(LlmSection {
                preset: None,
                cmd: None,
                url: Some("http://127.0.0.1:11434/v1".into()),
                model: Some("llama3".into()),
                key: None,
            }),
            paths: None,
        };
        let empty = LlmFlags {
            preset: None,
            cmd: None,
            url: None,
            model: None,
        };
        let err_no_key = resolve_llm(&empty, &|_| None, &file)
            .expect_err("should have rejected implicit HTTP without a key");
        assert!(
            err_no_key.to_string().contains("implicit")
                || err_no_key.to_string().contains("--config"),
            "{err_no_key}"
        );

        let err_with_key = resolve_llm(
            &empty,
            &|k| (k == "SENTIHELX_LLM_KEY").then(|| "sk-secret".into()),
            &file,
        )
        .expect_err("should have rejected implicit HTTP with a key");
        assert!(
            err_with_key.to_string().contains("implicit")
                || err_with_key.to_string().contains("--config"),
            "{err_with_key}"
        );
    }
}
