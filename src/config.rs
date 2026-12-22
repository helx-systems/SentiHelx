//! Loading and validation of `catalog.toml` and `targets.toml`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path};

use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::types::Severity;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    #[serde(rename = "test")]
    pub tests: Vec<TestDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestDef {
    pub id: String,
    pub category: String,
    pub severity: Severity,
    pub method: String,
    pub path: Option<String>,
    pub path_template: Option<String>,
    pub check: String,
    #[serde(default)]
    pub random_path: bool,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    pub reason: Option<String>,
    pub fix: Option<String>,
    /// What the check cannot tell apart; fixed report text from the catalog (never from the LLM).
    pub limits: Option<String>,
    /// One manual step to confirm a finding; fixed report text from the catalog (never from the LLM).
    pub manual_check: Option<String>,
    pub reference: Option<String>,
    /// `CWE-<n>`, optional; fixed report metadata from the catalog (never from the LLM).
    pub cwe: Option<String>,
    /// Condition that makes the check vulnerable, for the LLM triage; required if `enabled`.
    pub criterion: Option<String>,
}

fn enabled_default() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    /// An empty or comment-only file is a valid empty allowlist (`init` starts from it).
    #[serde(rename = "target", default)]
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub url: String,
    #[serde(default)]
    pub owner: bool,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    // ponytail: the runner never follows redirects; the field is only validated when parsing
    pub follow_redirects: bool,
    #[serde(default)]
    pub allow_private: bool,
    pub auth: Option<Auth>,
    /// Paths by `test_id` that replace the catalog's for this target. Ordered: the plan and the fingerprint are deterministic.
    #[serde(default)]
    pub paths: BTreeMap<String, String>,
    /// Path prefix the app is mounted under (`/app`); every request, override included, goes below it.
    /// Absent = the root. Only the canonical form loads (`validate_base_path`).
    #[serde(default)]
    pub base_path: Option<String>,
    /// One credential the checks listed in `runner::CREDENTIAL_CHECKS` send, so a target that answers only
    /// behind a login is scanned past it. Distinct from `auth`, which holds the two identities of the IDOR check.
    #[serde(default)]
    pub credential: Option<Credential>,
    /// PEM file with the certificate authorities this target adds to the built-in roots.
    #[serde(default)]
    pub ca_file: Option<CaFile>,
}

/// `ca_file`: the path as written and, after `load_allowlist`, what was read from it.
#[derive(Clone, Debug, Deserialize)]
#[serde(from = "String")]
pub struct CaFile {
    pub path: String,
    pub certs: Vec<reqwest::Certificate>,
    /// SHA-256 over the certificates only, so line endings and comments do not move the fingerprint.
    digest: String,
}

impl From<String> for CaFile {
    fn from(path: String) -> Self {
        Self {
            path,
            certs: Vec::new(),
            digest: String::new(),
        }
    }
}

/// Stands for "`value` was not written". It is not printable, so it can never pass as a credential.
const NO_VALUE: &str = "\0";

fn no_value() -> String {
    NO_VALUE.to_owned()
}

/// `value_env` may only name these. Without the prefix, the `targets.toml` of a cloned repository could send any
/// variable of the environment (a cloud key, the LLM key) to a server that the same file declares.
pub const VALUE_ENV_PREFIX: &str = "SENTIHELX_CRED_";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub identity_a: Identity,
    pub identity_b: Identity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityType {
    Cookie,
    Bearer,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    #[serde(rename = "type")]
    pub type_: IdentityType,
    #[serde(default = "no_value")]
    pub value: String,
    /// Environment variable `value` is read from; excludes `value` in the file.
    #[serde(default)]
    pub value_env: Option<String>,
    pub resource_id: String,
    pub expires_at: Option<String>,
    pub label: Option<String>,
}

/// Hides `value`: a credential must never appear in logs or panics.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("type_", &self.type_)
            .field("value", &"<hidden>")
            .field("resource_id", &self.resource_id)
            .field("expires_at", &self.expires_at)
            .field("label", &self.label)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialType {
    /// `Authorization: Bearer <value>`
    Bearer,
    /// `Cookie: <value>`, the value written as `name=value; name2=value2`
    Cookie,
    /// `<name>: <value>`, for API keys (`X-Api-Key`) and other schemes (`Authorization: Basic ...`)
    Header,
}

impl CredentialType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Cookie => "cookie",
            Self::Header => "header",
        }
    }
}

/// `[target.credential]`: what the checks that need a session send. `name` is only for `type = "header"`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    #[serde(rename = "type")]
    pub type_: CredentialType,
    pub name: Option<String>,
    #[serde(default = "no_value")]
    pub value: String,
    /// Environment variable `value` is read from; excludes `value` in the file.
    #[serde(default)]
    pub value_env: Option<String>,
    pub expires_at: Option<String>,
}

/// Hides `value`: a credential must never appear in logs or panics.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("type_", &self.type_)
            .field("name", &self.name)
            .field("value", &"<hidden>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Credential {
    /// The request header this credential travels in, as `(name, value)`; compare the name case-insensitively.
    pub fn header(&self) -> (String, String) {
        match self.type_ {
            CredentialType::Bearer => ("Authorization".into(), format!("Bearer {}", self.value)),
            CredentialType::Cookie => ("Cookie".into(), self.value.clone()),
            CredentialType::Header => (self.name.clone().unwrap_or_default(), self.value.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Toml(String),
    DuplicateId(String),
    /// Check id with a length or characters a report cannot carry; it is not repeated.
    InvalidTestId {
        index: usize,
        detail: &'static str,
    },
    PlaceholderUnclosed {
        test_id: String,
        path_template: String,
    },
    /// Catalog `path` or `path_template` the redactor would alter; the value is not repeated.
    MaskedCatalogPath {
        test_id: String,
    },
    /// `value`, `value_env` or `ca_file` of a target. `detail` never holds a value read from them.
    Source {
        url: String,
        field: &'static str,
        detail: String,
    },
    MissingIdPlaceholder {
        test_id: String,
        path_template: String,
    },
    DisabledWithoutReason {
        test_id: String,
    },
    InvalidCwe {
        test_id: String,
        value: String,
    },
    /// `criterion` missing, empty, with control characters, over 400 bytes or with braces.
    InvalidCriterion {
        test_id: String,
        detail: &'static str,
    },
    UnknownCheck {
        test_id: String,
        check: String,
    },
    UnsafeMethod {
        test_id: String,
        method: String,
    },
    MissingOwner {
        url: String,
    },
    FollowRedirectsNotAllowed {
        url: String,
    },
    PrivateAddress(IpAddr),
    InvalidTime {
        value: String,
        detail: String,
    },
    InvalidExpiresAt {
        url: String,
        identity: &'static str,
        detail: String,
    },
    /// `[target.credential]` that does not load. Fixed text per class: the value is never repeated, and `name`
    /// could be a token pasted in the wrong field.
    InvalidCredential {
        url: String,
        detail: &'static str,
    },
    /// `[target.credential].expires_at` has passed: refused before any request, so a scan never runs
    /// against a login wall with a dead session. `expires_at` was validated as a date when the file loaded.
    CredentialExpired {
        url: String,
        expires_at: String,
    },
    /// `resource_id` that, substituted into `{id}`, would not be a single canonical segment.
    InvalidResourceId {
        url: String,
        identity: &'static str,
        detail: String,
    },
    /// `[target.paths]` names a `test_id` the catalog does not have.
    UnknownPathOverrideTest {
        url: String,
        test_id: String,
    },
    /// `[target.paths]` for a check that does not take its path from `path`/`path_template`.
    PathOverrideUnsupported {
        url: String,
        test_id: String,
        check: String,
    },
    InvalidPathOverride {
        url: String,
        test_id: String,
        path: String,
        detail: String,
    },
    InvalidTargetUrl {
        url: String,
        detail: String,
    },
    DuplicateTarget {
        url: String,
    },
    /// `base_path` that is not in canonical form. The value is never repeated: it may be a pasted token.
    InvalidBasePath {
        url: String,
        detail: &'static str,
    },
    /// `user:pass@` in a target URL. Holds only the origin, so the error never repeats the credentials.
    UrlHasUserinfo {
        origin: String,
    },
    /// A target URL with an `@` that no `user:pass@` part explains, usually a password with a `#`, `/`, `?` or `\`
    /// in it. Holds nothing: any part of the URL could be the credentials.
    UrlHasStrayAt,
    /// A target URL is an origin: a path, query or fragment would never be sent. Holds only the origin.
    UrlHasPathQueryOrFragment {
        origin: String,
        part: &'static str,
    },
    /// `--only` names a category the loaded catalog does not have.
    UnknownCategory {
        given: String,
        valid: Vec<String>,
    },
    /// `checks` names a check id the loaded catalog does not have (or is empty).
    #[cfg_attr(not(feature = "mcp"), allow(dead_code))] // only the MCP server consumes it
    UnknownCheckId {
        given: String,
        valid: Vec<String>,
    },
    Io {
        path: String,
        detail: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::redact::redact_urls;
        match self {
            Self::Toml(msg) => write!(f, "invalid TOML: {msg}"),
            Self::DuplicateId(id) => write!(f, "duplicate check id: '{id}'"),
            // Does not quote the id: the one that fails may carry control characters or a secret.
            Self::InvalidTestId { index, detail } => {
                write!(f, "catalog check #{index}: invalid id ({detail})")
            }
            Self::MaskedCatalogPath { test_id } => write!(
                f,
                "check '{test_id}': its path contains text the redactor would mask; the plan and the report could not show it as sent"
            ),
            Self::PlaceholderUnclosed { test_id, path_template } => write!(
                f,
                "check '{test_id}': path_template '{}' has an unclosed '{{' placeholder, missing '}}'",
                crate::redact::mask_secrets(path_template)
            ),
            Self::MissingIdPlaceholder { test_id, path_template } => write!(
                f,
                "check '{test_id}': path_template '{}' must contain '{{id}}'",
                crate::redact::mask_secrets(path_template)
            ),
            Self::DisabledWithoutReason { test_id } => {
                write!(f, "check '{test_id}' is disabled (enabled = false) without a 'reason'")
            }
            Self::InvalidCwe { test_id, value } => {
                write!(f, "check '{test_id}': invalid cwe {value:?} (format CWE-<number>, e.g. CWE-79)")
            }
            Self::InvalidCriterion { test_id, detail } => {
                write!(f, "check '{test_id}': invalid criterion ({detail})")
            }
            Self::UnknownCheck { test_id, check } => write!(
                f,
                "check '{test_id}': unknown check type '{check}' (valid: {})",
                crate::runner::CHECKS.join(", ")
            ),
            Self::UnsafeMethod { test_id, method } => write!(
                f,
                "check '{test_id}': method '{}' is not allowed in a catalog (valid: {}); SentiHelx never sends a method that can change data",
                crate::redact::strip_ansi(method),
                SAFE_METHODS.join(", ")
            ),
            Self::MissingOwner { url } => write!(
                f,
                "target '{}' does not have owner = true; aborting before any request. Fix: add owner = true to that [[target]] if you own it",
                redact_urls(url)
            ),
            Self::FollowRedirectsNotAllowed { url } => write!(
                f,
                "target {}: follow_redirects = true is not allowed in V0.1 (redirects are never followed). Fix: remove follow_redirects from that [[target]]",
                redact_urls(url)
            ),
            Self::PrivateAddress(ip) => write!(
                f,
                "IP {ip} is loopback, private or link-local; declare allow_private = true if it is your own target"
            ),
            Self::InvalidTime { value, detail } => {
                write!(f, "invalid RFC 3339 date '{value}': {detail}")
            }
            // Does not quote the value: in a credentials file, a misplaced field could be a secret.
            Self::InvalidExpiresAt {
                url,
                identity,
                detail,
            } => write!(
                f,
                "target {}: {identity}.expires_at is not a valid RFC 3339 date: {detail}. Fix: use a date like 2099-12-31T00:00:00Z or remove expires_at",
                redact_urls(url)
            ),
            Self::Source { url, field, detail } => {
                write!(f, "target {}: {field}: {detail}", redact_urls(url))
            }
            Self::InvalidCredential { url, detail } => write!(
                f,
                "target {}: invalid [target.credential]: {detail}",
                redact_urls(url)
            ),
            Self::CredentialExpired { url, expires_at } => write!(
                f,
                "target {}: [target.credential] expired at {}; no request was sent. Fix: put a fresh credential in value and a later expires_at, or remove expires_at",
                redact_urls(url),
                crate::redact::strip_ansi(expires_at)
            ),
            Self::InvalidResourceId { url, identity, detail } => write!(
                f,
                "target {}: invalid {identity}.resource_id: {detail}",
                redact_urls(url)
            ),
            Self::UnknownPathOverrideTest { url, test_id } => write!(
                f,
                "target {}: [target.paths] names check '{test_id}', which does not exist in the catalog. Fix: run `sentihelx checks` for the valid ids or remove that line",
                redact_urls(url)
            ),
            Self::PathOverrideUnsupported { url, test_id, check } => write!(
                f,
                "target {}: check '{test_id}' (check type '{check}') does not support a path override: it probes several paths from the base. Fix: remove that line from [target.paths]",
                redact_urls(url)
            ),
            Self::InvalidPathOverride { url, test_id, path, detail } => write!(
                f,
                "target {}: invalid override of '{test_id}' with path '{}': {}. Fix: use a path that starts with / and stays on the same host",
                redact_urls(url),
                crate::redact::mask_secrets(path),
                crate::redact::mask_secrets(detail)
            ),
            Self::InvalidTargetUrl { url, detail } => write!(
                f,
                "target {}: invalid URL: {detail}. Fix: use a full URL such as http://127.0.0.1:3000",
                redact_urls(&origin_prefix(url))
            ),
            Self::UrlHasUserinfo { origin } => write!(
                f,
                "target {origin}: the URL contains user:pass@ credentials, which SentiHelx never sends. Fix: remove them from the url. [target.auth] holds credentials only for idor-second-identity."
            ),
            Self::UrlHasStrayAt => write!(
                f,
                "a target url has an '@' that is not part of a plain user:pass@ host, so it is not shown. A '#', '/', '?', '\\' or '@' in a password, or an email as the user name, splits the url. Fix: use only the origin (scheme, host and port); SentiHelx never sends credentials, paths or queries."
            ),
            Self::UrlHasPathQueryOrFragment { origin, part } => {
                let hint = if *part == "path" { CLI_BASE_PATH_HINT } else { "" };
                f.write_str(&origin_only_message(origin, part, hint))
            }
            Self::UnknownCategory { given, valid } => write!(
                f,
                "unknown category '{}'. Valid categories: {}. Fix: pass one of them to --only (run `sentihelx checks` to see which check is in each)",
                crate::redact::strip_ansi(given),
                valid.join(", ")
            ),
            Self::UnknownCheckId { given, valid } => write!(
                f,
                "unknown check '{}'. Valid checks: {}. Fix: pass ids as list_checks shows them",
                crate::redact::strip_ansi(given),
                valid.join(", ")
            ),
            Self::Io { path, detail } => write!(f, "{path}: {detail}"),
            Self::DuplicateTarget { url } => write!(
                f,
                "duplicate target in targets.toml: {}. Fix: delete one of the two [[target]] entries; one entry per origin and base_path",
                redact_urls(url)
            ),
            Self::InvalidBasePath { url, detail } => write!(
                f,
                "target {}: invalid base_path: {detail}. Fix: write it as /app (omit base_path to scan the root)",
                redact_urls(url)
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

const CLI_BASE_PATH_HINT: &str = " If the app is mounted under a path prefix, set base_path in that [[target]]; never put a token in it.";

fn origin_only_message(origin: &str, part: &str, hint: &str) -> String {
    format!(
        "target {origin}: the url has a {part}. SentiHelx builds each request from the origin (scheme, host and port), the target's base_path if it has one, and the check's own path, so the {part} would never be sent. Fix: use {origin} as the url.{hint} Credentials cannot go in the url."
    )
}

/// Uses only the message and the span: toml's `Display` quotes fragments of the file,
/// and in `targets.toml` that fragment can be a secret.
pub(crate) fn toml_err(e: toml::de::Error) -> ConfigError {
    ConfigError::Toml(format!(
        "{} (bytes {:?})",
        mask_quoted_values(e.message()),
        e.span()
    ))
}

/// serde quotes the offending value (`invalid type: string "..."`, ``unknown variant `...` ``), and in
/// targets.toml that value can be a token. Mask what is quoted before ", expected"; the expected list
/// is schema, and an unknown field name is kept so typos stay easy to spot.
fn mask_quoted_values(msg: &str) -> String {
    if msg.starts_with("unknown field") {
        return msg.to_string();
    }
    // The value may hold a backtick, which serde does not escape: the schema list starts at the last match.
    if let Some(rest) = msg.strip_prefix("unknown variant `") {
        let expected = rest.rfind("`, expected ").map_or("", |i| &rest[i..]);
        return format!("unknown variant `***{expected}");
    }
    let mut out = String::with_capacity(msg.len());
    let mut open: Option<char> = None;
    let mut chars = msg.char_indices();
    while let Some((i, c)) = chars.next() {
        // Only outside quotes: the value itself may contain ", expected".
        if open.is_none() && msg[i..].starts_with(", expected") {
            return out + &msg[i..];
        }
        match open {
            // serde escapes a `"` inside a string value; skip the escaped character.
            Some('"') if c == '\\' => {
                chars.next();
            }
            Some(q) if c == q => {
                out.push_str("***");
                out.push(c);
                open = None;
            }
            Some(_) => {}
            None => {
                out.push(c);
                if c == '"' || c == '`' {
                    open = Some(c);
                }
            }
        }
    }
    if open.is_some() {
        out.push_str("***");
    }
    out
}

#[cfg(test)]
mod toml_err_tests {
    use super::*;

    fn targets_with_auth(auth_type: &str, value: &str) -> String {
        format!(
            "[[target]]\nurl = \"https://example.com\"\nowner = true\nallowed_methods = [\"GET\"]\n\
             [target.auth.identity_a]\ntype = {auth_type}\nvalue = {value}\nresource_id = \"1\"\n"
        )
    }

    #[test]
    fn a_parse_error_never_repeats_the_secret_value() {
        for src in [
            targets_with_auth("\"Bearer sk-live-SECRET123\"", "\"x\""),
            targets_with_auth("\"bearer\"", "7"),
            targets_with_auth("\"bearer\"", "[\"sk-live-SECRET123\"]"),
        ] {
            let Err(e) = load_targets(&src) else {
                panic!("must not load: {src}")
            };
            let msg = e.to_string();
            assert!(!msg.contains("SECRET123"), "{msg}");
        }
    }

    /// The parser owns these messages, so each shape of bad input is checked again on every `toml` upgrade.
    #[test]
    fn no_shape_of_bad_toml_repeats_the_secret() {
        let value = |v: &str| targets_with_auth("\"bearer\"", v);
        for src in [
            value("sk-SECRET123"),
            value("\"sk-SECRET123"),
            value("'sk-SECRET123"),
            value("\"\"\"\nSECRET123"),
            value("'''\nSECRET123"),
            value("\\\"SECRET123\\\""),
            value("\"sk\\qSECRET123\""),
            value("\"a\" SECRET123"),
            value("912345123"),
            value("99999999999999999999912345123"),
            value("2026-13-45T00:00:00SECRET123"),
            value("\"SECRET123\"\nvalue = \"SECRET123\""),
            value("\"v\"\nextra = \"SECRET123\""),
            targets_with_auth("\"x\\\"SECRET123\"", "\"v\""),
            targets_with_auth("\"\"\"\nSECRET123\"\"\"", "\"v\""),
            value("\"v\"").replace("owner = true", "owner = \"SECRET123\""),
        ] {
            let Err(e) = load_targets(&src) else {
                panic!("must not load: {src}")
            };
            let msg = e.to_string();
            assert!(msg.starts_with("invalid TOML: "), "{msg}");
            assert!(
                !msg.contains("SECRET123") && !msg.contains("912345123"),
                "{msg}"
            );
        }
    }

    #[test]
    fn a_value_with_escaped_quotes_or_the_word_expected_is_masked_whole() {
        // A string where a table goes: serde quotes it with `"` and escapes the inner quotes.
        for value in [r#""sid=\"FAKEVALUE\"; a=1""#, r#""x, expected FAKEVALUE""#] {
            let src = format!(
                "[[target]]\nurl = \"https://example.com\"\nowner = true\nallowed_methods = [\"GET\"]\ncredential = {value}\n"
            );
            let Err(e) = load_targets(&src) else {
                panic!("must not load: {value}")
            };
            assert!(!e.to_string().contains("FAKEVALUE"), "{e}");
        }
    }

    #[test]
    fn an_unknown_variant_with_a_backtick_is_masked_whole() {
        // serde does not escape a backtick inside the value it quotes with backticks.
        for value in [
            "x`FAKEVALUE",
            "x`, expected FAKEVALUE",
            "x`, expected `FAKEVALUE",
        ] {
            let src = format!(
                "[[target]]\nurl = \"https://example.com\"\nowner = true\nallowed_methods = [\"GET\"]\n[target.credential]\ntype = \"{value}\"\nvalue = \"v\"\n"
            );
            let Err(e) = load_targets(&src) else {
                panic!("must not load: {value}")
            };
            let e = e.to_string();
            assert!(!e.contains("FAKEVALUE"), "{e}");
            assert!(e.contains("expected one of `bearer`"), "{e}");
        }
    }

    #[test]
    fn masking_keeps_the_expected_list_and_unknown_field_names() {
        assert_eq!(
            mask_quoted_values("unknown variant `Bearer tok`, expected `cookie` or `bearer`"),
            "unknown variant `***`, expected `cookie` or `bearer`"
        );
        assert_eq!(
            mask_quoted_values("unknown field `alow_private`, expected one of `url`"),
            "unknown field `alow_private`, expected one of `url`"
        );
        assert_eq!(
            mask_quoted_values("invalid type: string \"tok"),
            "invalid type: string \"***"
        );
    }
}

/// Beyond this a `test_id` is not a catalog id (shared with `baseline::parse`).
pub(crate) const MAX_ID_BYTES: usize = 200;

/// An id longer than `MAX_ID_BYTES` or with control characters is not usable as a check id: a newline
/// could forge structure in a report.
pub(crate) fn id_has_invalid_shape(id: &str) -> bool {
    id.trim().is_empty() || id.len() > MAX_ID_BYTES || id.chars().any(char::is_control)
}

/// Catalog compiled into the binary; used when no `--catalog`, env or `[paths]` entry names one.
pub const DEFAULT_CATALOG: &str = include_str!("../catalog.toml");

/// Parses `catalog.toml` and validates placeholders, unique ids and disabled checks.
/// The only methods a catalog may use, exact case: none of them changes data on the target.
pub const SAFE_METHODS: [&str; 4] = ["GET", "HEAD", "OPTIONS", "TRACE"];

pub fn load_catalog(src: &str) -> Result<Catalog, ConfigError> {
    let catalog: Catalog = toml::from_str(src).map_err(toml_err)?;
    let mut seen = HashSet::new();
    for (index, t) in catalog.tests.iter().enumerate() {
        if id_has_invalid_shape(&t.id) {
            return Err(ConfigError::InvalidTestId {
                index,
                detail: "empty, over 200 bytes or with control characters",
            });
        }
        // An id the redactor alters would come out different in the report and not match `--baseline`.
        if crate::redact::mask_id(&t.id) != t.id {
            return Err(ConfigError::InvalidTestId {
                index,
                detail: "contains text the redactor would mask",
            });
        }
        if !seen.insert(t.id.as_str()) {
            return Err(ConfigError::DuplicateId(t.id.clone()));
        }
        if let Some(tpl) = &t.path_template {
            check_template(&t.id, tpl)?;
        }
        // As for `[paths]` overrides: the request line prints the path, so a masked one would not show as sent.
        if t.path
            .iter()
            .chain(&t.path_template)
            .any(|p| crate::redact::mask_secrets(p) != *p)
        {
            return Err(ConfigError::MaskedCatalogPath {
                test_id: t.id.clone(),
            });
        }
        // Disabled checks too: a catalog never carries PUT, DELETE, PATCH, POST or any other write method.
        if !SAFE_METHODS.contains(&t.method.as_str()) {
            return Err(ConfigError::UnsafeMethod {
                test_id: t.id.clone(),
                method: t.method.clone(),
            });
        }
        // Disabled checks may cite a discarded check (catalog.toml: csp_legacy_probe).
        if t.enabled && !crate::runner::CHECKS.contains(&t.check.as_str()) {
            return Err(ConfigError::UnknownCheck {
                test_id: t.id.clone(),
                check: t.check.clone(),
            });
        }
        if let Some(cwe) = &t.cwe {
            if !is_valid_cwe(cwe) {
                return Err(ConfigError::InvalidCwe {
                    test_id: t.id.clone(),
                    value: cwe.clone(),
                });
            }
        }
        if !t.enabled && !matches!(t.reason.as_deref(), Some(r) if !r.trim().is_empty()) {
            return Err(ConfigError::DisabledWithoutReason {
                test_id: t.id.clone(),
            });
        }
        // At the end of the loop: other errors keep their variant in catalogs without a criterion.
        if let Some(detail) = criterion_problem(t) {
            return Err(ConfigError::InvalidCriterion {
                test_id: t.id.clone(),
                detail,
            });
        }
    }
    Ok(catalog)
}

/// An enabled check requires a criterion; if there is one (also on disabled checks) it must be plain
/// text: no braces, which open nothing in the prompt, and no control characters.
fn criterion_problem(t: &TestDef) -> Option<&'static str> {
    let Some(c) = t.criterion.as_deref() else {
        return t.enabled.then_some("missing (required on enabled checks)");
    };
    if c.trim().is_empty() {
        Some("empty")
    } else if c.len() > 400 {
        Some("over 400 bytes")
    } else if c.chars().any(char::is_control) {
        Some("contains control characters")
    } else if c.contains(['{', '}']) {
        Some("contains braces")
    } else {
        None
    }
}

/// `CWE-<n>` with n of 1 to 7 ASCII digits, no leading zeros.
fn is_valid_cwe(s: &str) -> bool {
    s.strip_prefix("CWE-").is_some_and(|n| {
        (1..=7).contains(&n.len()) && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())
    })
}

impl Catalog {
    /// `test_id` -> criterion of the enabled checks that declare one (disabled ones do not run).
    pub fn criteria(&self) -> HashMap<String, String> {
        self.tests
            .iter()
            .filter(|t| t.enabled)
            .filter_map(|t| Some((t.id.clone(), t.criterion.clone()?)))
            .collect()
    }

    /// `test_id` -> `CWE-<n>` of the checks that declare one.
    pub fn cwes(&self) -> std::collections::HashMap<String, String> {
        self.tests
            .iter()
            .filter_map(|t| Some((t.id.clone(), t.cwe.clone()?)))
            .collect()
    }
}

fn check_template(test_id: &str, tpl: &str) -> Result<(), ConfigError> {
    let mut rest = tpl;
    while let Some(open) = rest.find('{') {
        let from_open = &rest[open..];
        match from_open.find('}') {
            Some(close) => rest = &from_open[close + 1..],
            None => {
                return Err(ConfigError::PlaceholderUnclosed {
                    test_id: test_id.to_string(),
                    path_template: tpl.to_string(),
                })
            }
        }
    }
    if !tpl.contains("{id}") {
        return Err(ConfigError::MissingIdPlaceholder {
            test_id: test_id.to_string(),
            path_template: tpl.to_string(),
        });
    }
    Ok(())
}

/// `scheme://host:port` of `url`, cut at the first `/`, `\`, `?` or `#` and without `user:pass@`: an error must
/// never repeat a path, query or credentials, even from a URL that does not parse.
fn origin_prefix(url: &str) -> String {
    let start = url
        .find("://")
        .filter(|&i| !url[..i].contains(['/', '\\', '?', '#']))
        .map_or(0, |i| i + 3);
    let end = url[start..]
        .find(['/', '\\', '?', '#'])
        .map_or(url.len(), |i| start + i);
    // Without `//`, redact_urls does not see userinfo (`u:p@h/x`), so it is dropped here.
    let host = url[start..end].rsplit('@').next().unwrap_or_default();
    format!("{}{host}", &url[..start])
}

/// A target URL is an origin: http/https and a host, with no `user:pass@`, path (other than `/`), query or
/// fragment, because the runner sends only `origin + each check's path`.
pub(crate) fn validate_target_url(url: &str) -> Result<Url, ConfigError> {
    let parsed = Url::parse(url);
    // A valid origin has no '@' outside userinfo. If it did not parse as userinfo, the '#', '/', '?' or '\'
    // of a password may have cut the URL early, so any error built from it would show the credentials.
    let has_userinfo = |u: &Url| !u.username().is_empty() || u.password().is_some();
    // An email as the user name makes the parser take the wrong '@': trust userinfo only with no '@' after the port.
    let clean_userinfo = |u: &Url| {
        has_userinfo(u)
            && ![Some(u.path()), u.query(), u.fragment()]
                .iter()
                .any(|p| p.is_some_and(|p| p.contains('@')))
    };
    if url.contains('@') && !parsed.as_ref().is_ok_and(clean_userinfo) {
        return Err(ConfigError::UrlHasStrayAt);
    }
    let parsed = parsed.map_err(|e| ConfigError::InvalidTargetUrl {
        url: url.to_owned(),
        detail: e.to_string(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ConfigError::InvalidTargetUrl {
            url: url.to_owned(),
            detail: "an http/https scheme and a valid host are required".into(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::UrlHasUserinfo {
            origin: canonical_url(&parsed),
        });
    }
    let part = if !parsed.path().trim_matches('/').is_empty() {
        "path"
    } else if parsed.query().is_some() {
        "query"
    } else if parsed.fragment().is_some() {
        "fragment"
    } else {
        return Ok(parsed);
    };
    Err(ConfigError::UrlHasPathQueryOrFragment {
        origin: canonical_url(&parsed),
        part,
    })
}

/// The allowlist key a scan URL names: its canonical origin, and a `base_path` when the URL has a path other
/// than `/` (one trailing `/` is ignored). The path only selects a listed entry (`scan::authorize`) and must be in
/// the canonical form `targets.toml` accepts; no error repeats it.
pub(crate) fn scan_key(url: &str) -> Result<(String, Option<String>), ConfigError> {
    let origin = match validate_target_url(url) {
        Ok(parsed) => return Ok((canonical_url(&parsed), None)),
        Err(ConfigError::UrlHasPathQueryOrFragment {
            origin,
            part: "path",
        }) => origin,
        Err(e) => return Err(e),
    };
    // No userinfo here (validate_target_url rejects it first), so the prefix is the raw `scheme://host[:port]`.
    let tail = &url[origin_prefix(url).len()..];
    if let Some(i) = tail.find(['?', '#']) {
        let part = if tail[i..].starts_with('?') {
            "query"
        } else {
            "fragment"
        };
        return Err(ConfigError::UrlHasPathQueryOrFragment { origin, part });
    }
    let base = tail.strip_suffix('/').unwrap_or(tail);
    validate_base_path(&origin, base)?;
    // The parser drops extra slashes (`https:///h/app` is `https://h/app`), so the raw tail must be its path.
    if Url::parse(url).map_or(true, |u| u.path() != tail) {
        return Err(ConfigError::InvalidBasePath {
            url: origin,
            detail: "the URL is not written as it is read; write it as scheme://host/path",
        });
    }
    Ok((origin, Some(base.to_owned())))
}

/// Same target, however it is spelled: scheme, host and port, with the default port dropped.
pub(crate) fn canonical_url(parsed: &Url) -> String {
    parsed.origin().ascii_serialization()
}

/// Parses `targets.toml`. Fails if any `expires_at` is not RFC 3339 or any target does not declare `owner = true`; a `type` other than cookie/bearer is rejected by serde.
pub fn load_targets(src: &str) -> Result<Targets, ConfigError> {
    let targets: Targets = toml::from_str(src).map_err(toml_err)?;
    let mut seen = HashSet::new();
    for t in &targets.targets {
        let parsed = validate_target_url(&t.url)?;
        if let Some(base) = &t.base_path {
            validate_base_path(&t.url, base)?;
        }
        // One entry per origin and base_path: each prefix of a host is its own target (#19).
        if !seen.insert((canonical_url(&parsed), t.base_path.clone())) {
            return Err(ConfigError::DuplicateTarget { url: t.scan_url() });
        }
        if !t.owner {
            return Err(ConfigError::MissingOwner { url: t.url.clone() });
        }
        if t.follow_redirects {
            return Err(ConfigError::FollowRedirectsNotAllowed { url: t.url.clone() });
        }
        if let Some(auth) = &t.auth {
            for (identity, id) in [
                ("identity_a", &auth.identity_a),
                ("identity_b", &auth.identity_b),
            ] {
                check_value_source(&t.url, identity, &id.value, id.value_env.as_deref())?;
                if id.value_env.is_none() {
                    validate_identity_value(&t.url, identity, &id.value)?;
                }
                if let Some(detail) = resource_id_error(&id.resource_id) {
                    return Err(ConfigError::InvalidResourceId {
                        url: t.url.clone(),
                        identity,
                        detail,
                    });
                }
                if let Some(v) = &id.expires_at {
                    OffsetDateTime::parse(v, &Rfc3339).map_err(|e| {
                        ConfigError::InvalidExpiresAt {
                            url: t.url.clone(),
                            identity,
                            detail: e.to_string(),
                        }
                    })?;
                }
            }
        }
        if let Some(c) = &t.credential {
            validate_credential(&t.url, c)?;
        }
    }
    Ok(targets)
}

/// Headers a `type = "header"` credential cannot use: the HTTP layer or the checks own them (`Cookie` has its own
/// type; `Origin` and `Access-Control-*` are what the CORS check probes with). `Authorization` is allowed: Basic
/// and other schemes go there.
const FORBIDDEN_CREDENTIAL_HEADERS: [&str; 13] = [
    "cookie",
    "host",
    "origin",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "expect",
    "keep-alive",
    "trailer",
    "proxy-authorization",
    "accept-encoding",
];

/// A header name is an RFC 7230 token.
fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Every message is fixed text: neither `value` nor `name` is repeated.
fn validate_credential(url: &str, c: &Credential) -> Result<(), ConfigError> {
    let invalid = |detail: &'static str| ConfigError::InvalidCredential {
        url: url.to_owned(),
        detail,
    };
    match (c.type_, c.name.as_deref()) {
        (CredentialType::Header, None) => return Err(invalid("type = \"header\" needs a name")),
        (CredentialType::Header, Some(name)) => {
            if !is_header_token(name) {
                return Err(invalid("name is not a valid HTTP header name"));
            }
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("access-control-")
                || FORBIDDEN_CREDENTIAL_HEADERS.contains(&lower.as_str())
            {
                return Err(invalid(
                    "name is a header the checks or the HTTP layer set; use type = \"cookie\" for Cookie",
                ));
            }
        }
        (_, Some(_)) => return Err(invalid("name is only for type = \"header\"")),
        (_, None) => {}
    }
    check_value_source(url, "credential", &c.value, c.value_env.as_deref())?;
    // A `value_env` one is checked once read (`load_allowlist`).
    if c.value_env.is_none() {
        validate_credential_value(url, &c.value)?;
    }
    if let Some(v) = &c.expires_at {
        OffsetDateTime::parse(v, &Rfc3339).map_err(|e| ConfigError::InvalidExpiresAt {
            url: url.to_owned(),
            identity: "credential",
            detail: e.to_string(),
        })?;
    }
    Ok(())
}

fn validate_credential_value(url: &str, value: &str) -> Result<(), ConfigError> {
    let invalid = |detail: &'static str| ConfigError::InvalidCredential {
        url: url.to_owned(),
        detail,
    };
    if !(8..=4096).contains(&value.len()) {
        return Err(invalid("value must be 8 to 4096 bytes"));
    }
    // Printable ASCII only: the header value must parse, and a CR or LF would split the request.
    if !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(invalid(
            "value must be printable ASCII (no CR, LF, tab, control or non-ASCII characters)",
        ));
    }
    // A server trims the header, so what it echoes would not match the value to mask.
    if value.trim() != value {
        return Err(invalid("value must not start or end with a space"));
    }
    Ok(())
}

/// Same reasons as in `validate_credential_value`: the header must parse, and an echo must match what is masked.
fn validate_identity_value(url: &str, field: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.trim() == value && !value.chars().any(char::is_control) {
        return Ok(());
    }
    Err(ConfigError::Source {
        url: url.to_owned(),
        field,
        detail: "value has a space at either end, or a control character such as a line break"
            .into(),
    })
}

/// Exactly one of `value` and `value_env`, the latter a name with the credential prefix. The name is not
/// repeated when it is refused: it may be a secret pasted in the wrong field.
fn check_value_source(
    url: &str,
    field: &'static str,
    value: &str,
    value_env: Option<&str>,
) -> Result<(), ConfigError> {
    let invalid = |detail: String| {
        Err(ConfigError::Source {
            url: url.to_owned(),
            field,
            detail,
        })
    };
    if (value == NO_VALUE) == value_env.is_none() {
        return invalid("set exactly one of value and value_env".into());
    }
    let Some(name) = value_env else {
        return Ok(());
    };
    let well_formed = name.len() <= 128
        && name.strip_prefix(VALUE_ENV_PREFIX).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        });
    if !well_formed {
        return invalid(format!(
            "value_env must be {VALUE_ENV_PREFIX} followed by A-Z, 0-9 or _"
        ));
    }
    Ok(())
}

/// The value of the variable `name`. Errors name the variable, never its content.
fn read_value_env(
    url: &str,
    field: &'static str,
    name: &str,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<String, ConfigError> {
    let problem = match env(name).map(OsString::into_string) {
        Some(Ok(v)) if !v.is_empty() => return Ok(v),
        Some(Ok(_)) => "is empty",
        Some(Err(_)) => "is not valid UTF-8",
        None => "is not set",
    };
    Err(ConfigError::Source {
        url: url.to_owned(),
        field,
        detail: format!("environment variable {name} {problem}"),
    })
}

/// A CA bundle is a few certificates; anything larger is not one.
const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

/// Reads `ca_file` from `dir` (where `targets.toml` is) and checks that the HTTP client accepts every
/// certificate. Errors name the path as written and never quote the file.
fn read_ca_file(url: &str, dir: &Path, path: &str) -> Result<CaFile, ConfigError> {
    let invalid = |detail: String| ConfigError::Source {
        url: url.to_owned(),
        field: "ca_file",
        detail,
    };
    // Also covers `\\host\share` and `C:` on Windows: opening those already talks to another machine or drive.
    if Path::new(path)
        .components()
        .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
    {
        return Err(invalid(
            "must be a path relative to the directory of targets.toml".into(),
        ));
    }
    let cannot_read = |e: std::io::Error| invalid(format!("cannot read {path}: {}", e.kind()));
    let file = dir.join(path);
    // Before opening it: a device or a pipe would wait for input.
    let device = cfg!(windows)
        && Path::new(path)
            .file_name()
            .is_some_and(|name| crate::settings::is_device_name(&name.to_string_lossy()));
    if device || !std::fs::metadata(&file).map_err(cannot_read)?.is_file() {
        return Err(invalid(format!("{path} is not a file")));
    }
    let mut pem = Vec::new();
    std::fs::File::open(&file)
        .and_then(|f| f.take(MAX_CA_FILE_BYTES + 1).read_to_end(&mut pem))
        .map_err(cannot_read)?;
    if pem.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(invalid(format!("{path} is larger than 1 MiB")));
    }
    let bad = || invalid(format!("{path} is not a valid certificate"));
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| bad())?;
    if certs.is_empty() {
        return Err(invalid(format!("{path} has no certificate")));
    }
    // `from_pem_bundle` only decodes base64: building a client is what parses the certificates.
    certs
        .iter()
        .cloned()
        .fold(
            reqwest::blocking::Client::builder(),
            reqwest::blocking::ClientBuilder::add_root_certificate,
        )
        .build()
        .map_err(|_| bad())?;
    Ok(CaFile {
        path: path.to_owned(),
        certs,
        digest: certificates_digest(&String::from_utf8_lossy(&pem)),
    })
}

/// Digest of the set of `CERTIFICATE` blocks: order, repeats, spacing and text around them do not count.
fn certificates_digest(pem: &str) -> String {
    let mut blocks: Vec<String> = pem
        .split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|rest| rest.split_once("-----END CERTIFICATE-----"))
        .map(|(body, _)| body.split_whitespace().collect())
        .collect();
    blocks.sort();
    blocks.dedup();
    let digest = Sha256::digest(blocks.join("\n").as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `load_targets` plus everything a scan reads from outside the file: the `value_env` variables and the
/// `ca_file`s, relative to `dir`. `scan` and `mcp` use this one; `init` uses `load_targets`, so adding a target
/// needs nothing of the others.
pub fn load_allowlist(
    src: &str,
    dir: &Path,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Targets, ConfigError> {
    let mut targets = load_targets(src)?;
    for t in &mut targets.targets {
        if let Some(ca) = &t.ca_file {
            t.ca_file = Some(read_ca_file(&t.url, dir, &ca.path)?);
        }
        if let Some(auth) = &mut t.auth {
            for (field, id) in [
                ("identity_a", &mut auth.identity_a),
                ("identity_b", &mut auth.identity_b),
            ] {
                if let Some(name) = &id.value_env {
                    id.value = read_value_env(&t.url, field, name, env)?;
                    validate_identity_value(&t.url, field, &id.value)?;
                }
            }
        }
        if let Some(c) = &mut t.credential {
            if let Some(name) = &c.value_env {
                c.value = read_value_env(&t.url, "credential", name, env)?;
                validate_credential_value(&t.url, &c.value)?;
            }
        }
    }
    Ok(targets)
}

/// Refuses a target whose credential has expired (`expires_at <= now`): scanning with a dead session would
/// report the login wall as if it were the app. Runs in `scan::prepare`, before any request or DNS lookup.
pub fn check_credential_fresh(target: &Target, now: OffsetDateTime) -> Result<(), ConfigError> {
    let Some(expires) = target
        .credential
        .as_ref()
        .and_then(|c| c.expires_at.as_deref())
    else {
        return Ok(());
    };
    let at =
        OffsetDateTime::parse(expires, &Rfc3339).map_err(|e| ConfigError::InvalidExpiresAt {
            url: target.url.clone(),
            identity: "credential",
            detail: e.to_string(),
        })?;
    if at <= now {
        return Err(ConfigError::CredentialExpired {
            url: target.url.clone(),
            expires_at: expires.to_owned(),
        });
    }
    Ok(())
}

/// `base_path` must already be in the one canonical form, so what the plan shows is what is sent and equal
/// prefixes have equal fingerprints. Rejects instead of normalizing, and no message repeats the value: it may
/// be a token pasted by mistake.
fn validate_base_path(url: &str, base: &str) -> Result<(), ConfigError> {
    let invalid = |detail: &'static str| ConfigError::InvalidBasePath {
        url: url.to_owned(),
        detail,
    };
    if base.is_empty() || base == "/" {
        return Err(invalid("omit base_path to scan the root"));
    }
    if !base.starts_with('/') {
        return Err(invalid("must start with '/'"));
    }
    if base.ends_with('/') {
        return Err(invalid("must not end with '/'"));
    }
    if base.contains("//") {
        return Err(invalid("must not contain '//'"));
    }
    if base
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b"._~-/%".contains(&b)))
    {
        return Err(invalid(BASE_PATH_CHARS));
    }
    match check_escapes(base) {
        Err(EscapeError::Ascii) => return Err(invalid(BASE_PATH_CHARS)),
        Err(EscapeError::Utf8) => return Err(invalid("percent-escapes must form valid UTF-8")),
        Ok(()) => {}
    }
    // `check_escapes` guarantees two hex digits after every `%`.
    if base
        .split('%')
        .skip(1)
        .any(|r| r.bytes().take(2).any(|b| b.is_ascii_lowercase()))
    {
        return Err(invalid("percent-escapes must use uppercase hex digits"));
    }
    if base.split('/').any(|s| s == "." || s == "..") {
        return Err(invalid("must not contain '.' or '..' segments"));
    }
    // Like check ids: a token in the prefix would come out unmasked in every request line and report.
    if crate::redact::mask_secrets(base) != base {
        return Err(invalid("contains text the redactor would mask"));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum EscapeError {
    /// A `%` without two hex digits, or an escape of an ASCII byte (`%2e`, `%2f`, `%3b`, `%25`, `%20`).
    Ascii,
    /// The decoded bytes are not UTF-8: overlong forms (`%C0%AE` is `.` for some servers), surrogates, truncated sequences.
    Utf8,
}

/// Every `%XX` of `s` must be a byte of 0x80 or more, and the bytes with them decoded must be valid UTF-8, so
/// an escape can only spell a non-ASCII character. Shared by `base_path` and the path below it.
fn check_escapes(s: &str) -> Result<(), EscapeError> {
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let byte = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .filter(|&v| v >= 0x80)
                .ok_or(EscapeError::Ascii)?;
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    std::str::from_utf8(&decoded)
        .map(drop)
        .map_err(|_| EscapeError::Utf8)
}

const BASE_PATH_CHARS: &str =
    "only letters, digits, '.', '_', '~', '-', '/' and %XX for non-ASCII bytes are allowed";

impl Target {
    /// The URL that names this entry in `scan` and the MCP tools: `url`, plus `base_path` when it has one.
    pub fn scan_url(&self) -> String {
        match &self.base_path {
            Some(base) => format!("{}{base}", self.url.trim_end_matches('/')),
            None => self.url.clone(),
        }
    }

    /// The path to request for the check path `path`: `base_path` + `path`. The only place that composes it
    /// (runner, `--dry-run` and the MCP plan share it), so the plan never shows a path the runner does not send.
    /// With a `base_path` the result must stay below it: `Err` for a path that does not start with `/`, that
    /// the URL parser resolves out of the prefix (`/../x`, `/%2e%2e/x`), that has a `;` or whose `%XX` escapes
    /// are not non-ASCII UTF-8 (`%2e`, `%2f`, `%5c`, `%3b`, `%25`, `%20`, an overlong `%C0%AE`): a server may read
    /// those as separators or dots. The `{id}` of a template is checked as literal text; `planned_path` checks the
    /// real `resource_id`, and the runner does when it sends. Without `base_path`, `path` is returned as is.
    pub fn request_path(&self, path: &str) -> Result<String, &'static str> {
        const LEAVES: &str = "path leaves base_path";
        let Some(base) = &self.base_path else {
            return Ok(path.to_string());
        };
        if !path.starts_with('/') {
            return Err(LEAVES);
        }
        let composed = format!("{base}{path}");
        let origin = Url::parse(&self.url)
            .map_err(|_| LEAVES)?
            .origin()
            .ascii_serialization();
        let sent = Url::parse(&format!("{origin}{composed}")).map_err(|_| LEAVES)?;
        if !sent.path().starts_with(&format!("{base}/")) {
            return Err(LEAVES);
        }
        // The query and the fragment are not part of the path a server routes on.
        let routed = path.split(['?', '#']).next().unwrap_or_default();
        if routed.contains(';') || check_escapes(routed).is_err() {
            return Err(LEAVES);
        }
        Ok(composed)
    }

    /// `request_path` for the plan: a template's `{id}` is checked with the `resource_id` the runner will
    /// substitute (identity A's), so the plan refuses what the runner would. The path shown keeps the `{id}`.
    pub fn planned_path(&self, path: &str) -> Result<String, &'static str> {
        if let Some(auth) = &self.auth {
            self.request_path(&path.replace("{id}", &auth.identity_a.resource_id))?;
        }
        self.request_path(path)
    }
}

/// Methods the default catalog sends, except TRACE (opt-in); `init` allows exactly these (a test keeps both lists in step).
pub(crate) const INIT_METHODS: [&str; 2] = ["GET", "OPTIONS"];

#[derive(Debug, PartialEq, Eq)]
pub enum InitResult {
    Added,
    AlreadyPresent,
}

/// `allow_private` is only offered for hosts that are local by their literal: `localhost` or a loopback or
/// private IP. Never decided by DNS, which an attacker-controlled name could rebind.
pub(crate) fn host_is_local(parsed: &Url) -> bool {
    // `Url` has already normalized the host (IPv4 shorthand to dotted, IPv6 in brackets).
    let Some(host) = parsed.host_str().map(|h| h.trim_matches(['[', ']'])) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

fn io_error(path: &Path, e: std::io::Error) -> ConfigError {
    ConfigError::Io {
        path: path.display().to_string(),
        detail: format!("{e}. Fix: check that the folder exists and is writable, or pass another file with --targets"),
    }
}

/// The text of `path`; a missing file is an empty allowlist.
fn read_or_empty(path: &Path) -> Result<String, ConfigError> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(io_error(path, e)),
    }
}

/// `true` if `existing` already lists the key (`scan_key`: canonical origin and `base_path`), however it is spelled.
fn lists(existing: &str, key: &(String, Option<String>)) -> Result<bool, ConfigError> {
    for t in &load_targets(existing)?.targets {
        if canonical_url(&validate_target_url(&t.url)?) == key.0 && t.base_path == key.1 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `path` already lists `url` (its origin and, if it has a path, that `base_path`): read-only, so
/// `init` can answer without asking anything.
pub fn is_listed(path: &Path, url: &str) -> Result<bool, ConfigError> {
    lists(&read_or_empty(path)?, &scan_key(url.trim())?)
}

/// Appends a `[[target]]` for `url` to `path` (created if missing); the existing text is never rewritten.
/// A URL with a path writes it as `base_path`. The result is validated with `load_targets` before anything is
/// written. Writing is the caller's ownership decision: this does not ask.
pub fn init_target(path: &Path, url: &str) -> Result<InitResult, ConfigError> {
    let key = scan_key(url.trim())?;
    let parsed = validate_target_url(&key.0)?;
    let existing = read_or_empty(path)?;
    if lists(&existing, &key)? {
        return Ok(InitResult::AlreadyPresent);
    }
    let quote = |s: &str| toml::Value::String(s.to_owned()).to_string();
    let methods: Vec<String> = INIT_METHODS.iter().map(|m| quote(m)).collect();
    let base = key
        .1
        .as_deref()
        .map_or(String::new(), |b| format!("base_path = {}\n", quote(b)));
    let mut block = format!(
        "[[target]]\nurl = {}\n{base}owner = true\nallowed_methods = [{}]\n",
        quote(&key.0),
        methods.join(", ")
    );
    if host_is_local(&parsed) {
        block.push_str("allow_private = true\n");
    }
    let sep = match existing.as_str() {
        "" => "",
        e if e.ends_with('\n') => "\n",
        _ => "\n\n",
    };
    let addition = format!("{sep}{block}");
    load_targets(&format!("{existing}{addition}"))?;
    // A cloned repository can ship `targets.toml` as a link: the append would write wherever it points.
    if path.is_symlink() {
        return Err(ConfigError::Io {
            path: path.display().to_string(),
            detail:
                "is a symbolic link, so nothing was written. Fix: pass the real path with --targets"
                    .into(),
        });
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| io_error(path, e))?;
    std::io::Write::write_all(&mut file, addition.as_bytes()).map_err(|e| io_error(path, e))?;
    Ok(InitResult::Added)
}

/// Neutral value (alphanumeric, immune to the parser) that replaces `{id}` when checking the canonical form.
const ID_PROBE: &str = "IDPROBE0";

/// Error message if `rid`, substituted into `{id}` (runner `idor`), does not arrive as a single
/// canonical segment: no query, no `/` and not rewritten by `Url` (`..`, `#`, spaces, `\`). Same
/// normalization as the canonical form of `[target.paths]`.
fn resource_id_error(rid: &str) -> Option<String> {
    let probe = format!("/{ID_PROBE}/{rid}");
    let sent = Url::parse(&format!("https://x.invalid{probe}"))
        .ok()
        .filter(|u| {
            u.query().is_none() && u.path() == probe && !rid.is_empty() && !rid.contains('/')
        });
    sent.is_none().then(|| {
        "must be a single non-empty, already canonical path segment (no '/', '?', '#', '..', spaces or '\\'); encode it with %XX if needed".into()
    })
}

/// Error message if `origin + path` is not a valid URL or changes the target's origin; `None` if the
/// path is same-origin. This is the runner check (`exec`) and the one for `[target.paths]`.
pub(crate) fn path_origin_error(origin: &str, path: &str) -> Option<String> {
    let parsed = match Url::parse(&format!("{origin}{path}")) {
        Ok(u) => u,
        Err(e) => return Some(format!("invalid path '{path}': {e}")),
    };
    (parsed.origin().ascii_serialization() != origin)
        .then(|| format!("path '{path}' changes the target's origin"))
}

/// Validates `[target.paths]` against the already loaded catalog, before resolving DNS or sending anything.
/// Each override: the `test_id` exists; its check supports overrides (`runner::NO_PATH_OVERRIDE` does not); the path
/// starts with `/`, does not contain `//` and is same-origin (`path_origin_error`); and it meets the catalog
/// rules for the field its check reads (`runner::TEMPLATE_CHECKS`): `path_template` with `check_template`
/// (`{id}` present and braces closed), or a fixed `path` without placeholders; if the enabled check does not define that
/// field, the override is rejected. The path must also be in canonical form (what is printed is what is sent). Disabled checks are also validated, even if the override
/// has no effect.
pub fn validate_path_overrides(target: &Target, catalog: &Catalog) -> Result<(), ConfigError> {
    let url = &target.url;
    for (test_id, path) in &target.paths {
        let Some(t) = catalog.tests.iter().find(|t| &t.id == test_id) else {
            return Err(ConfigError::UnknownPathOverrideTest {
                url: url.clone(),
                test_id: test_id.clone(),
            });
        };
        if crate::runner::NO_PATH_OVERRIDE.contains(&t.check.as_str()) {
            return Err(ConfigError::PathOverrideUnsupported {
                url: url.clone(),
                test_id: test_id.clone(),
                check: t.check.clone(),
            });
        }
        let invalid = |detail: String| ConfigError::InvalidPathOverride {
            url: url.clone(),
            test_id: test_id.clone(),
            path: path.clone(),
            detail,
        };
        if crate::runner::NO_QUERY_OVERRIDE.contains(&t.check.as_str()) && path.contains('?') {
            return Err(invalid(
                "this check adds its own query: the path cannot contain '?'".into(),
            ));
        }
        if !path.starts_with('/') {
            return Err(invalid("must start with '/'".into()));
        }
        if path.contains("//") {
            return Err(invalid("cannot contain '//'".into()));
        }
        let origin = Url::parse(url)
            .map_err(|e| invalid(format!("invalid target URL: {e}")))?
            .origin()
            .ascii_serialization();
        if let Some(msg) = path_origin_error(&origin, path) {
            return Err(invalid(msg));
        }
        // Which field the check reads (`runner::TEMPLATE_CHECKS`), not which one the check defines: if it is missing, the override
        // would never be requested (NotRun at runtime) and the plan would promise a false path.
        let template = crate::runner::TEMPLATE_CHECKS.contains(&t.check.as_str());
        let field = if template { "path_template" } else { "path" };
        if t.enabled && (if template { &t.path_template } else { &t.path }).is_none() {
            return Err(invalid(format!(
                "the check does not define {field}, which is the path its check reads: the override would have no effect"
            )));
        }
        if template {
            check_template(test_id, path)?;
        } else if path.contains('{') || path.contains('}') {
            return Err(invalid(
                "the check uses a fixed path: placeholders are not supported".into(),
            ));
        }
        // Canonical form: what the plan shows must be what is sent. `Url` normalizes (`..`, `\`,
        // percent-encoding, control characters) and drops the fragment; path and query must come out identical. `{id}` does not
        // survive the parser: it is replaced by a neutral alphanumeric value on both sides.
        let probe = path.replace("{id}", ID_PROBE);
        let parsed = Url::parse(&format!("{origin}{probe}"))
            .map_err(|e| invalid(format!("invalid path: {e}")))?;
        let canonical = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        if canonical != probe {
            return Err(invalid(format!(
                "the path is not in canonical form; it would be sent as '{}'; write it that way",
                canonical.replace(ID_PROBE, "{id}")
            )));
        }
        // After the canonical-form check, which reports control characters better: the redactor strips them.
        // The request line prints the path: one the redactor alters would show masked, not as sent.
        if crate::redact::mask_secrets(path) != *path {
            return Err(invalid("contains text the redactor would mask".into()));
        }
    }
    Ok(())
}

/// Pure check of the already resolved IP. DNS resolution is done by the runner.
pub fn check_target_ip(ip: IpAddr, allow_private: bool) -> Result<(), ConfigError> {
    if allow_private || !is_restricted(ip) {
        Ok(())
    } else {
        Err(ConfigError::PrivateAddress(ip))
    }
}

fn is_restricted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_restricted_v4(v4);
            }
            let seg = v6.segments();
            // NAT64 64:ff9b::/96: the embedded IPv4 in the last 32 bits is evaluated.
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = v6.octets();
                return is_restricted_v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg[0] & 0xff00) == 0xff00 // multicast ff00::/8
                || seg[0] == 0x2002 // 6to4 2002::/16
                || (seg[0] == 0x2001 && seg[1] == 0) // Teredo 2001::/32
                || (seg[0] == 0x2001 && seg[1] == 0xdb8) // documentation 2001:db8::/32
                || (seg[0] == 0x2001 && seg[1] == 2 && seg[2] == 0) // benchmarking 2001:2::/48
                || seg[0] == 0x5f00 // SRv6 5f00::/16
                || seg[..6] == [0; 6] // IPv4-compatible ::/96
                || (seg[..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0) // SIIT ::ffff:0:0:0/96
                || (seg[0] & 0xffc0) == 0xfec0 // site-local fec0::/10
                || (seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1) // NAT64 local 64:ff9b:1::/48
                || (seg[0] == 0x100 && seg[1..4] == [0; 3]) // discard 100::/64
        }
    }
}

fn is_restricted_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || a == 0 // 0.0.0.0/8
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 documentation
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 documentation
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 documentation
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 6to4 relay
        || a >= 224 // multicast 224.0.0.0/4 and reserved 240.0.0.0/4 (includes broadcast)
}

/// Method comparison, case-insensitive.
pub fn method_allowed(target: &Target, method: &str) -> bool {
    target
        .allowed_methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method))
}

/// `true` if `expires_at` has already passed relative to `now_rfc3339`. Without `expires_at` it never expires.
pub fn identity_expired(id: &Identity, now_rfc3339: &str) -> Result<bool, ConfigError> {
    let Some(expires) = &id.expires_at else {
        return Ok(false);
    };
    Ok(parse_rfc3339(expires)? <= parse_rfc3339(now_rfc3339)?)
}

/// Allowlist fingerprint: the first 12 hex of the `sha256` of the canonical serialization of the
/// already parsed `[[target]]`, not of the file text (spaces, comments and key order do not count).
/// Serialization: JSON array `["sentihelx.target/1", url, owner, allowed_methods, follow_redirects,
/// allow_private]`, with `url` without trailing `/` and `allowed_methods` upper-cased, sorted and deduplicated
/// (`method_allowed` already treats them as a case-insensitive set). `[target.auth]` is not included:
/// no tokens, identities or `expires_at`. The `[target.paths]` paths are part of what is authorized:
/// if the map is not empty it is appended to the end of the array as `[test_id, path]` pairs sorted by
/// `test_id`; with an empty map the serialization is byte for byte the one from before path overrides existed, so targets
/// without overrides keep their fingerprint (baseline reports have already been issued). A `base_path` is appended after
/// that, as the object `{"base_path": "<value>"}`; without one nothing is appended, for the same reason. A
/// `[target.credential]` goes last, as `{"credential": {"type": "<type>", "name": "<lower-cased name or null>"}}`: what
/// the scan sends is part of what the operator authorized, but never the value or `expires_at`; without a credential
/// nothing is appended.
pub fn target_fingerprint(target: &Target) -> String {
    let mut methods: Vec<String> = target
        .allowed_methods
        .iter()
        .map(|m| m.to_ascii_uppercase())
        .collect();
    methods.sort();
    methods.dedup();
    let mut canonical = serde_json::json!([
        "sentihelx.target/1",
        target.url.trim_end_matches('/'),
        target.owner,
        methods,
        target.follow_redirects,
        target.allow_private
    ]);
    if !target.paths.is_empty() {
        let paths: Vec<_> = target.paths.iter().collect(); // BTreeMap: already sorted by test_id
        if let Some(a) = canonical.as_array_mut() {
            a.push(serde_json::json!(paths));
        }
    }
    if let (Some(base), Some(a)) = (&target.base_path, canonical.as_array_mut()) {
        a.push(serde_json::json!({ "base_path": base }));
    }
    if let (Some(c), Some(a)) = (&target.credential, canonical.as_array_mut()) {
        let name = c.name.as_deref().map(str::to_ascii_lowercase);
        a.push(serde_json::json!({ "credential": { "type": c.type_.as_str(), "name": name } }));
    }
    // Who is trusted to be the server is part of what was authorized.
    if let (Some(ca), Some(a)) = (&target.ca_file, canonical.as_array_mut()) {
        a.push(serde_json::json!({ "ca": ca.digest }));
    }
    hex12(canonical.to_string().as_bytes())
}

/// First 12 hex digits of the SHA-256 of `bytes`.
pub(crate) fn hex12(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn parse_rfc3339(value: &str) -> Result<OffsetDateTime, ConfigError> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|e| ConfigError::InvalidTime {
        value: value.to_string(),
        detail: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    const CATALOG: &str = super::DEFAULT_CATALOG;
    /// One `enabled = false` check: the shipped catalog has none, so the tests that need one append it.
    const DISABLED_CHECK: &str = include_str!("../tests/fixtures/disabled-check.toml");

    fn catalog_with_disabled() -> String {
        format!("{CATALOG}\n{DISABLED_CHECK}")
    }

    const TARGETS_OK: &str = r#"
[[target]]
url = "https://staging.example.test"
owner = true
allowed_methods = ["GET", "HEAD", "OPTIONS"]
"#;

    fn target_with_methods(methods: &[&str]) -> Target {
        Target {
            ca_file: None,
            url: "https://x.test".into(),
            owner: true,
            allowed_methods: methods.iter().map(|m| m.to_string()).collect(),
            follow_redirects: false,
            allow_private: false,
            auth: None,
            paths: Default::default(),
            base_path: None,
            credential: None,
        }
    }

    fn identity(expires_at: Option<&str>) -> Identity {
        Identity {
            value_env: None,
            type_: IdentityType::Cookie,
            value: "session=abc".into(),
            resource_id: "42".into(),
            expires_at: expires_at.map(str::to_string),
            label: None,
        }
    }

    #[test]
    fn config_real_catalog_loads() {
        let cat = load_catalog(CATALOG).expect("catalog.toml must be valid");
        assert_eq!(cat.tests.len(), 12);
        // A published catalog carries no discarded checks: users would see them as NotRun.
        assert!(cat.tests.iter().all(|t| t.enabled));
        let idor = cat
            .tests
            .iter()
            .find(|t| t.id == "idor-second-identity")
            .unwrap();
        assert_eq!(idor.path_template.as_deref(), Some("/api/resource/{id}"));
        assert!(cat.tests.iter().any(|t| t.random_path));
    }

    #[test]
    fn config_placeholder_without_closing_brace_fails() {
        let src = r#"
[[test]]
id = "idor-x"
category = "idor"
severity = "critical"
method = "GET"
path_template = "/api/resource/{id"
check = "idor_cross_identity"
criterion = "x"
"#;
        assert!(matches!(
            load_catalog(src),
            Err(ConfigError::PlaceholderUnclosed { .. })
        ));
    }

    #[test]
    fn config_disabled_without_reason_fails() {
        let src = r#"
[[test]]
id = "legacy"
category = "headers"
severity = "low"
method = "GET"
path = "/"
check = "csp_script_unsafe_inline"
criterion = "x"
enabled = false
"#;
        assert!(matches!(
            load_catalog(src),
            Err(ConfigError::DisabledWithoutReason { .. })
        ));
    }

    #[test]
    fn config_duplicate_ids_and_invalid_toml_fail() {
        let dup = r#"
[[test]]
id = "same"
category = "headers"
severity = "low"
method = "GET"
path = "/"
check = "cookie_flags"
criterion = "x"

[[test]]
id = "same"
category = "headers"
severity = "low"
method = "GET"
path = "/"
check = "security_headers"
criterion = "x"
"#;
        assert!(matches!(
            load_catalog(dup),
            Err(ConfigError::DuplicateId(_))
        ));
        assert!(matches!(load_catalog("[[test"), Err(ConfigError::Toml(_))));
    }

    fn catalog_with_id(id: &str) -> String {
        format!(
            "[[test]]
id = \"{id}\"
category = \"headers\"
severity = \"low\"
method = \"GET\"
path = \"/\"
check = \"cookie_flags\"
criterion = \"x\"
"
        )
    }

    #[test]
    fn config_catalog_id_with_excess_length_control_chars_or_secret_fails() {
        let long_id = "a".repeat(MAX_ID_BYTES + 1);
        let ghp_id = format!("deploy-ghp_{}", "A".repeat(36));
        for (name, src) in [
            ("201 bytes", catalog_with_id(&long_id)),
            ("newline", catalog_with_id("a\\nb")),
            (
                "what the redactor alters",
                catalog_with_id("token=abcdefghijklmnop"),
            ),
            ("a GitHub token", catalog_with_id(&ghp_id)),
        ] {
            let err = load_catalog(&src).expect_err(name);
            assert!(
                matches!(err, ConfigError::InvalidTestId { .. }),
                "{name}: {err}"
            );
            assert!(
                !err.to_string().contains("abcdefghijklmnop")
                    && !err.to_string().contains(&long_id)
                    && !err.to_string().contains("ghp_"),
                "{name}: the message repeats the id: {err}"
            );
        }
        assert!(load_catalog(&catalog_with_id(&"a".repeat(MAX_ID_BYTES))).is_ok());
    }

    #[test]
    fn config_target_without_owner_fails() {
        let src = r#"
[[target]]
url = "https://foreign.test"
allowed_methods = ["GET"]
"#;
        assert!(matches!(
            load_targets(src),
            Err(ConfigError::MissingOwner { .. })
        ));
        assert!(load_targets(TARGETS_OK).is_ok());
    }

    fn catalog_with_cwe(cwe: &str) -> String {
        format!(
            "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"GET\"\npath = \"/\"\ncheck = \"cookie_flags\"\ncriterion = \"x\"\ncwe = {cwe:?}\n"
        )
    }

    fn catalog_with_criterion(extra: &str) -> String {
        format!(
            "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"GET\"\npath = \"/\"\ncheck = \"cookie_flags\"\n{extra}"
        )
    }

    #[test]
    fn config_criterion_required_in_enabled_checks() {
        for extra in [
            String::new(),
            "criterion = \"   \"\n".into(),
            "criterion = \"a\\nb\"\n".into(),
            "criterion = \"a {id} b\"\n".into(),
            "criterion = \"a } b\"\n".into(),
            format!("criterion = \"{}\"\n", "a".repeat(401)),
        ] {
            assert!(
                matches!(
                    load_catalog(&catalog_with_criterion(&extra)),
                    Err(ConfigError::InvalidCriterion { .. })
                ),
                "{extra:?}"
            );
        }
        let ok = format!("criterion = \"{}\"\n", "a".repeat(400));
        let cat = load_catalog(&catalog_with_criterion(&ok)).unwrap();
        assert_eq!(cat.criteria().get("t").map(String::len), Some(400));
    }

    #[test]
    fn config_criterion_not_required_in_disabled_checks() {
        let src = catalog_with_criterion("enabled = false\nreason = \"r\"\n");
        let cat = load_catalog(&src).unwrap();
        assert!(cat.criteria().is_empty());
        let off = catalog_with_criterion("enabled = false\nreason = \"r\"\ncriterion = \"ok\"\n");
        assert!(load_catalog(&off).unwrap().criteria().is_empty());
        let with_criterion =
            catalog_with_criterion("enabled = false\nreason = \"r\"\ncriterion = \"{x}\"\n");
        assert!(matches!(
            load_catalog(&with_criterion),
            Err(ConfigError::InvalidCriterion { .. })
        ));
    }

    #[test]
    fn config_valid_cwe_loads() {
        for ok in ["CWE-79", "CWE-1004", "CWE-1234567"] {
            let cat = load_catalog(&catalog_with_cwe(ok)).unwrap();
            assert_eq!(cat.tests[0].cwe.as_deref(), Some(ok));
        }
    }

    #[test]
    fn config_invalid_cwe_fails_to_load() {
        for bad in [
            "",
            "cwe-79",
            "CWE-",
            "CWE-0",
            "CWE-079",
            "CWE-79x",
            "79",
            "CWE--1",
            "CWE-12345678",
            "CWE-79 ",
            "CWE-\u{661}",
        ] {
            assert_eq!(
                load_catalog(&catalog_with_cwe(bad)).unwrap_err(),
                ConfigError::InvalidCwe {
                    test_id: "t".into(),
                    value: bad.into()
                },
                "{bad:?}"
            );
        }
    }

    #[test]
    fn config_cwe_is_optional() {
        let src = catalog_with_cwe("CWE-79").replace("cwe = \"CWE-79\"\n", "");
        assert_eq!(load_catalog(&src).unwrap().tests[0].cwe, None);
    }

    #[test]
    fn config_real_catalog_declares_cwe_on_every_active_check() {
        let cat = load_catalog(CATALOG).unwrap();
        for t in cat.tests.iter().filter(|t| t.enabled) {
            assert!(t.cwe.is_some(), "{} without cwe", t.id);
        }
    }

    #[test]
    fn config_real_catalog_declares_limits_and_manual_check_on_every_active_check() {
        let cat = load_catalog(CATALOG).unwrap();
        for t in cat.tests.iter().filter(|t| t.enabled) {
            assert!(
                t.limits.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "{} without limits",
                t.id
            );
            assert!(
                t.manual_check
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
                "{} without manual_check",
                t.id
            );
        }
    }

    #[test]
    fn config_unknown_check_fails_to_load() {
        let src = "[[test]]
id = \"t\"
category = \"c\"
severity = \"high\"
method = \"GET\"
path = \"/\"
check = \"csp_scritp\"
";
        assert_eq!(
            load_catalog(src).unwrap_err(),
            ConfigError::UnknownCheck {
                test_id: "t".into(),
                check: "csp_scritp".into()
            }
        );
    }

    #[test]
    fn config_catalog_rejects_any_method_that_can_change_data() {
        for (method, enabled) in [
            ("PUT", true),
            ("DELETE", true),
            ("PATCH", true),
            ("POST", true),
            ("delete", true),
            ("DELETE", false),
        ] {
            let src = format!(
                "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"{method}\"\n\
                 path = \"/\"\ncheck = \"open_redirect_param\"\nenabled = {enabled}\n"
            );
            assert_eq!(
                load_catalog(&src).unwrap_err(),
                ConfigError::UnsafeMethod {
                    test_id: "t".into(),
                    method: method.into()
                },
                "{method}"
            );
        }
        assert!(load_catalog(DEFAULT_CATALOG).is_ok());
    }

    #[test]
    fn config_unknown_check_in_disabled_check_is_tolerated() {
        let src = "[[test]]
id = \"t\"
category = \"c\"
severity = \"high\"
method = \"GET\"
path = \"/\"
check = \"csp_legacy_probe\"
enabled = false
reason = \"descartada\"
";
        assert_eq!(load_catalog(src).unwrap().tests.len(), 1);
    }

    #[test]
    fn config_identity_invalid_type_fails() {
        let src = r#"
[[target]]
url = "https://x.test"
owner = true

[target.auth]
identity_a = { type = "basic", value = "SECRET-a-9f8e", resource_id = "1" }
identity_b = { type = "cookie", value = "session=b", resource_id = "2" }
"#;
        let msg = load_targets(src).unwrap_err().to_string();
        assert_eq!(
            msg,
            "invalid TOML: unknown variant `***`, expected `cookie` or `bearer` (bytes Some(85..92))"
        );
        assert!(!msg.contains("SECRET"));
    }

    #[test]
    fn config_loopback_rejected_unless_allow_private() {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(matches!(
            check_target_ip(lo, false),
            Err(ConfigError::PrivateAddress(_))
        ));
        assert!(check_target_ip(lo, true).is_ok());
        let mapped: IpAddr = "::ffff:10.0.0.5".parse().unwrap();
        assert!(check_target_ip(mapped, false).is_err());
        assert!(check_target_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), false).is_err());
        assert!(check_target_ip("fe80::1".parse().unwrap(), false).is_err());
        assert!(check_target_ip("8.8.8.8".parse().unwrap(), false).is_ok());
    }

    #[test]
    fn config_restricted_ranges_by_family() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "0.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.254",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "ffff::1",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:5",
            "64:ff9b::c0a8:1",
            "64:ff9b::6440:1",
            "192.0.2.0",
            "192.0.2.255",
            "198.51.100.0",
            "198.51.100.255",
            "203.0.113.0",
            "203.0.113.255",
            "192.88.99.0",
            "192.88.99.255",
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001::",
            "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            "::2",
            "::ffff:ffff",
            "::ffff:0:0:0",
            "::ffff:0:ffff:ffff",
            "fec0::",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "64:ff9b:1::",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            "100::",
            "100::ffff:ffff:ffff:ffff",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:2::",
            "2001:2:0:ffff:ffff:ffff:ffff:ffff",
            "5f00::",
            "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        for ip in blocked {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(
                check_target_ip(ip, false).is_err(),
                "{ip} should be blocked"
            );
            assert!(check_target_ip(ip, true).is_ok(), "{ip} with allow_private");
        }
    }

    #[test]
    fn config_public_range_edges_pass() {
        let publicas = [
            "93.184.216.34",
            "2606:4700::1111",
            "100.63.255.255",
            "100.128.0.1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
            "1.1.1.1",
            "64:ff9b::5db8:d822", // NAT64 to 93.184.216.34
            "64:ff9b::808:808",
            "192.0.3.1",
            "192.88.98.255",
            "192.88.100.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "2001:1::1",
            "2001:200::1",
            "2620:4f:8000::1",
            "2001:db7::1",
            "2001:db9::1",
            "2001:2:1::1",
            "2001:3::1",
            "5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "5f01::",
            "2003::1",
            "::1:0:0",
            "::ffff:1:0:0",
            "64:ff9b:2::1",
            "100:0:0:1::",
        ];
        for ip in publicas {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(check_target_ip(ip, false).is_ok(), "{ip} should pass");
        }
    }

    #[test]
    fn config_method_not_allowed() {
        let t = target_with_methods(&["GET", "HEAD"]);
        assert!(method_allowed(&t, "get"));
        assert!(!method_allowed(&t, "DELETE"));
    }

    #[test]
    fn config_credential_expired() {
        let now = "2026-11-08T00:00:00Z";
        assert!(identity_expired(&identity(Some("2026-11-01T00:00:00Z")), now).unwrap());
        assert!(!identity_expired(&identity(Some("2026-12-01T00:00:00Z")), now).unwrap());
        assert!(!identity_expired(&identity(None), now).unwrap());
        assert!(matches!(
            identity_expired(&identity(Some("yesterday")), now),
            Err(ConfigError::InvalidTime { ref value, .. }) if value == "yesterday"
        ));
    }

    #[test]
    fn config_identity_debug_hides_value() {
        let dbg = format!("{:?}", identity(None));
        assert!(!dbg.contains("session=abc"));
        assert!(!dbg.contains("abc"), "{dbg}");
        assert!(dbg.contains("<hidden>"), "{dbg}");
        assert!(dbg.contains("resource_id: \"42\""), "{dbg}");
    }

    #[test]
    fn config_ula_fc00_7_blocked_and_lower_edge_passes() {
        for ip in [
            "fc00::1",
            "fd12:3456:789a::1",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(
                check_target_ip(ip, false),
                Err(ConfigError::PrivateAddress(ip)),
                "{ip}"
            );
        }
        let edge: IpAddr = "fbff:ffff::1".parse().unwrap();
        assert_eq!(check_target_ip(edge, false), Ok(()));
    }

    #[test]
    fn config_loopback_and_unspecified_v6_blocked_exactly() {
        for ip in ["::1", "::"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(
                check_target_ip(ip, false),
                Err(ConfigError::PrivateAddress(ip)),
                "{ip}"
            );
            assert_eq!(check_target_ip(ip, true), Ok(()));
        }
    }

    #[test]
    fn config_template_with_extra_placeholder_and_id_at_end() {
        let src = r#"
[[test]]
id = "idor-x"
category = "idor"
severity = "critical"
method = "GET"
path_template = "/a/{}/{id}"
check = "idor_cross_identity"
criterion = "x"
"#;
        let cat = load_catalog(src).unwrap();
        assert_eq!(cat.tests[0].path_template.as_deref(), Some("/a/{}/{id}"));
    }

    #[test]
    fn config_template_without_id_fails_with_exact_variant() {
        let src = r#"
[[test]]
id = "idor-x"
category = "idor"
severity = "critical"
method = "GET"
path_template = "/a/{x}"
check = "idor_cross_identity"
criterion = "x"
"#;
        assert_eq!(
            load_catalog(src).unwrap_err(),
            ConfigError::MissingIdPlaceholder {
                test_id: "idor-x".into(),
                path_template: "/a/{x}".into()
            }
        );
    }

    #[test]
    fn config_cookie_and_bearer_identities_load() {
        let src = r#"
[[target]]
url = "https://x.test"
owner = true

[target.auth]
identity_a = { type = "cookie", value = "session=a", resource_id = "1" }
identity_b = { type = "bearer", value = "tok", resource_id = "2" }
"#;
        let t = load_targets(src).unwrap();
        let auth = t.targets[0].auth.as_ref().unwrap();
        assert_eq!(auth.identity_a.type_, IdentityType::Cookie);
        assert_eq!(auth.identity_b.type_, IdentityType::Bearer);
    }

    #[test]
    fn config_identity_b_basic_fails_naming_value_and_options() {
        let src = r#"
[[target]]
url = "https://x.test"
owner = true

[target.auth]
identity_a = { type = "cookie", value = "session=a", resource_id = "1" }
identity_b = { type = "basic", value = "u:p", resource_id = "2" }
"#;
        let err = load_targets(src).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)));
        assert_eq!(
            err.to_string(),
            "invalid TOML: unknown variant `***`, expected `cookie` or `bearer` (bytes Some(158..165))"
        );
        assert!(!err.to_string().contains("u:p"));
    }

    #[test]
    fn config_follow_redirects_true_fails() {
        let src = "[[target]]
url = \"http://x\"
owner = true
allowed_methods = [\"GET\"]
follow_redirects = true
";
        assert!(matches!(
            load_targets(src),
            Err(ConfigError::FollowRedirectsNotAllowed { .. })
        ));
    }

    fn fp_of(src: &str) -> String {
        target_fingerprint(&load_targets(src).unwrap().targets[0])
    }

    const FP_BASE: &str = r#"
[[target]]
url = "https://staging.example.test"
owner = true
allowed_methods = ["GET", "HEAD"]
allow_private = false
follow_redirects = false
"#;

    /// Golden value for the `sentihelx.target/1` fingerprint: a target without `[target.paths]`
    /// must keep this fingerprint, or every baseline report already emitted stops matching.
    #[test]
    fn config_fingerprint_without_paths_matches_develop() {
        assert_eq!(fp_of(FP_BASE), "4cded4b70af5");
    }

    /// Golden value for a target with `[target.paths]`: baselines emitted with overrides must keep matching.
    #[test]
    fn config_fingerprint_with_paths_matches_main() {
        let src = format!(
            "{FP_BASE}[target.paths]\nauth-bypass-admin = \"/panel\"\ncookies-flags = \"/c\"\n"
        );
        assert_eq!(fp_of(&src), "dd116812c4e9");
    }

    fn paths_target(extra: &str) -> Target {
        load_targets(&format!(
            "{TARGETS_OK}[target.paths]
{extra}
"
        ))
        .unwrap()
        .targets
        .remove(0)
    }

    fn overrides(extra: &str) -> Result<(), ConfigError> {
        let cat = load_catalog(&catalog_with_disabled()).unwrap();
        validate_path_overrides(&paths_target(extra), &cat)
    }

    #[test]
    fn config_paths_fixed_path_and_template_valid() {
        let t = paths_target(
            "auth-bypass-admin = \"/panel\"
idor-second-identity = \"/v1/orders/{id}\"",
        );
        assert_eq!(t.paths.len(), 2);
        assert_eq!(t.paths["auth-bypass-admin"], "/panel");
        assert_eq!(
            overrides(
                "auth-bypass-admin = \"/panel\"
idor-second-identity = \"/v1/orders/{id}\""
            ),
            Ok(())
        );
    }

    #[test]
    fn config_paths_open_redirect_takes_a_path_without_a_query() {
        assert_eq!(overrides("open-redirect-param = \"/signin\""), Ok(()));
        // The check adds `?next=...` itself; a second query would corrupt the probe. Other checks keep theirs.
        let r = overrides("open-redirect-param = \"/signin?next=/\"");
        assert!(
            matches!(&r, Err(ConfigError::InvalidPathOverride { detail, .. }) if detail.contains("its own query")),
            "{r:?}"
        );
        assert_eq!(overrides("auth-bypass-admin = \"/panel?x=1\""), Ok(()));
    }

    #[test]
    fn config_without_paths_has_no_overrides_and_validates() {
        let t = load_targets(TARGETS_OK).unwrap().targets.remove(0);
        assert!(t.paths.is_empty());
        let cat = load_catalog(CATALOG).unwrap();
        assert_eq!(validate_path_overrides(&t, &cat), Ok(()));
    }

    #[test]
    fn config_paths_rejects_paths_from_a_different_origin() {
        for bad in [
            "panel",
            "@evil.example/x",
            "//evil.example/x",
            "https://evil.example/x",
            "/a//b",
            "",
        ] {
            let r = overrides(&format!("auth-bypass-admin = \"{bad}\""));
            assert!(
                matches!(r, Err(ConfigError::InvalidPathOverride { .. })),
                "{bad:?}: {r:?}"
            );
        }
    }

    #[test]
    fn config_paths_template_requires_id_and_closing_brace() {
        assert!(matches!(
            overrides("idor-second-identity = \"/v1/orders\""),
            Err(ConfigError::MissingIdPlaceholder { .. })
        ));
        assert!(matches!(
            overrides("idor-second-identity = \"/v1/orders/{id\""),
            Err(ConfigError::PlaceholderUnclosed { .. })
        ));
    }

    #[test]
    fn config_paths_error_redacts_secret_in_canonical_suggestion() {
        let msg = override_of("auth-bypass-admin", "/a/../p?token=pathsec")
            .unwrap_err()
            .to_string();
        assert!(!msg.contains("pathsec"), "{msg}");
    }

    fn override_of(test_id: &str, path: &str) -> Result<(), ConfigError> {
        let mut t = load_targets(TARGETS_OK).unwrap().targets.remove(0);
        t.paths.insert(test_id.into(), path.into());
        validate_path_overrides(&t, &load_catalog(CATALOG).unwrap())
    }

    #[test]
    fn config_paths_requires_canonical_form_and_suggests_the_sent_one() {
        for (id, bad, sent) in [
            ("auth-bypass-admin", "/a/../b", "/b"),
            ("auth-bypass-admin", "/a/./b", "/a/b"),
            ("auth-bypass-admin", "/a\\b", "/a/b"),
            ("auth-bypass-admin", "/panel#frag", "/panel"),
            ("auth-bypass-admin", "/pàth", "/p%C3%A0th"),
            ("auth-bypass-admin", "/a b", "/a%20b"),
            ("auth-bypass-admin", "/a\u{8}b", "/a%08b"),
            ("idor-second-identity", "/v1/../x/{id}", "/x/{id}"),
            ("idor-second-identity", "/pàth/{id}", "/p%C3%A0th/{id}"),
        ] {
            let e = override_of(id, bad).unwrap_err();
            assert!(
                matches!(e, ConfigError::InvalidPathOverride { .. }),
                "{bad:?}: {e:?}"
            );
            let msg = e.to_string();
            assert!(msg.contains("canonical form"), "{bad:?}: {msg}");
            assert!(
                msg.contains(&format!("would be sent as '{sent}'; write it that way")),
                "{bad:?}: {msg}"
            );
        }
    }

    #[test]
    fn config_paths_accepts_already_canonical_paths() {
        for ok in [
            "/panel",
            "/p%C3%A0th",
            "/a%20b",
            "/u@x",
            "/panel?x=1",
            "/a/b-c_d.e~f",
        ] {
            assert_eq!(override_of("auth-bypass-admin", ok), Ok(()), "{ok}");
        }
        for ok in ["/v1/orders/{id}", "/o/{id}/items", "/p%C3%A0th/{id}"] {
            assert_eq!(override_of("idor-second-identity", ok), Ok(()), "{ok}");
        }
    }

    fn override_in(catalog_src: &str, path: &str) -> Result<(), ConfigError> {
        let mut t = load_targets(TARGETS_OK).unwrap().targets.remove(0);
        t.paths.insert("t".into(), path.into());
        validate_path_overrides(&t, &load_catalog(catalog_src).unwrap())
    }

    #[test]
    fn config_paths_validated_field_is_the_one_the_check_reads() {
        let both = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath = \"/old\"\npath_template = \"/unused/{id}\"\ncheck = \"security_headers\"\ncriterion = \"x\"\n";
        // security_headers reads `path`: a template is not valid, a fixed path is.
        assert!(matches!(
            override_in(both, "/new/{id}"),
            Err(ConfigError::InvalidPathOverride { .. })
        ));
        assert_eq!(override_in(both, "/new"), Ok(()));
        // idor reads `path_template`: without it the override would have no effect and is rejected.
        let only_path = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath = \"/old\"\ncheck = \"idor_cross_identity\"\ncriterion = \"x\"\n";
        let e = override_in(only_path, "/new/{id}").unwrap_err();
        assert!(
            matches!(e, ConfigError::InvalidPathOverride { .. }),
            "{e:?}"
        );
        assert!(
            e.to_string().contains("does not define path_template"),
            "{e}"
        );
        // and vice versa: a fixed-path check on a check that only defines `path_template`.
        let only_tpl = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath_template = \"/r/{id}\"\ncheck = \"security_headers\"\ncriterion = \"x\"\n";
        let e = override_in(only_tpl, "/new").unwrap_err();
        assert!(e.to_string().contains("does not define path"), "{e}");
    }

    #[test]
    fn config_paths_rejects_text_the_redactor_would_mask_without_echoing_it() {
        // Built at runtime: a complete token literal would trip the push protection of the host.
        let token = format!("ghp_{}", "A".repeat(36));
        let e = overrides(&format!("auth-bypass-admin = \"/hook/{token}\"")).unwrap_err();
        assert!(
            matches!(e, ConfigError::InvalidPathOverride { .. }),
            "{e:?}"
        );
        let msg = e.to_string();
        assert!(msg.contains("the redactor would mask"), "{msg}");
        assert!(!msg.contains("ghp_") && !msg.contains(&token), "{msg}");
        // The other errors a bad override can hit before the redactor check must not repeat it either:
        // the non-canonical detail (it names the path as it would be sent) and the IDOR template errors.
        for line in [
            format!("auth-bypass-admin = \"/hook/{token}/a b\""),
            format!("idor-second-identity = \"/hook/{token}\""),
            format!("idor-second-identity = \"/hook/{token}/{{id\""),
        ] {
            let e = overrides(&line).unwrap_err().to_string();
            assert!(!e.contains("ghp_") && !e.contains(&token), "{line}: {e}");
        }
        // A plain path still loads.
        assert_eq!(overrides("auth-bypass-admin = \"/hook/plain\""), Ok(()));
    }

    #[test]
    fn config_paths_fixed_path_rejects_placeholders() {
        let r = overrides("auth-bypass-admin = \"/panel/{id}\"");
        assert!(
            matches!(r, Err(ConfigError::InvalidPathOverride { .. })),
            "{r:?}"
        );
    }

    #[test]
    fn config_paths_nonexistent_id_names_id_and_target() {
        let e = overrides("auth-bypass-admn = \"/panel\"").unwrap_err();
        assert!(
            matches!(e, ConfigError::UnknownPathOverrideTest { .. }),
            "{e:?}"
        );
        let msg = e.to_string();
        assert!(msg.contains("auth-bypass-admn"), "{msg}");
        assert!(msg.contains("https://staging.example.test"), "{msg}");
    }

    #[test]
    fn config_paths_check_without_override_support_is_rejected() {
        let e = overrides("exposed-files = \"/app\"").unwrap_err();
        assert!(
            matches!(e, ConfigError::PathOverrideUnsupported { .. }),
            "{e:?}"
        );
        assert!(
            e.to_string().contains("does not support a path override"),
            "{e}"
        );
    }

    #[test]
    fn config_paths_override_of_disabled_check_is_accepted() {
        assert_eq!(overrides("legacy-probe-disabled = \"/other\""), Ok(()));
    }

    #[test]
    fn config_paths_unknown_key_and_non_string_value_still_fail() {
        let typo = format!(
            "{TARGETS_OK}alow_private = true
"
        );
        assert!(matches!(load_targets(&typo), Err(ConfigError::Toml(_))));
        let num = format!(
            "{TARGETS_OK}[target.paths]
auth-bypass-admin = 7
"
        );
        assert!(matches!(load_targets(&num), Err(ConfigError::Toml(_))));
    }

    #[test]
    fn config_paths_errors_do_not_quote_credentials() {
        let src = format!(
            "{TARGETS_OK}[target.paths]
auth-bypass-admin = \"panel\"
             [target.auth.identity_a]
type = \"bearer\"
value = \"SECRET-A-123\"
resource_id = \"1\"
             [target.auth.identity_b]
type = \"bearer\"
value = \"SECRET-B-456\"
resource_id = \"2\"
"
        );
        let t = load_targets(&src).unwrap().targets.remove(0);
        let e = validate_path_overrides(&t, &load_catalog(CATALOG).unwrap()).unwrap_err();
        let msg = e.to_string();
        assert!(!msg.contains("SECRET"), "{msg}");
        assert!(msg.contains("auth-bypass-admin"), "{msg}");
    }

    fn fp_paths(extra: &str) -> String {
        target_fingerprint(&paths_target(extra))
    }

    #[test]
    fn config_fingerprint_changes_when_an_override_is_added_changed_or_removed() {
        let base = fp_of(TARGETS_OK);
        let one = fp_paths("auth-bypass-admin = \"/panel\"");
        assert_ne!(one, base);
        assert_ne!(fp_paths("auth-bypass-admin = \"/panel2\""), one);
        let two = fp_paths(
            "auth-bypass-admin = \"/panel\"
cookies-flags = \"/c\"",
        );
        assert_ne!(two, one);
        let mut t = paths_target(
            "auth-bypass-admin = \"/panel\"
cookies-flags = \"/c\"",
        );
        t.paths.remove("cookies-flags");
        assert_eq!(target_fingerprint(&t), one);
        t.paths.clear();
        assert_eq!(target_fingerprint(&t), base);
    }

    #[test]
    fn config_fingerprint_ignores_paths_key_order() {
        assert_eq!(
            fp_paths(
                "auth-bypass-admin = \"/panel\"
cookies-flags = \"/c\""
            ),
            fp_paths(
                "cookies-flags = \"/c\"
auth-bypass-admin = \"/panel\""
            )
        );
    }

    #[test]
    fn config_fingerprint_is_12_hex_and_stable() {
        let a = fp_of(FP_BASE);
        assert_eq!(a.len(), 12, "{a}");
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "{a}"
        );
        assert_eq!(a, fp_of(FP_BASE));
    }

    #[test]
    fn config_fingerprint_changes_with_each_covered_field() {
        let base = fp_of(FP_BASE);
        let variants = [
            FP_BASE.replace("staging.example.test", "other.example.test"),
            FP_BASE.replace("[\"GET\", \"HEAD\"]", "[\"GET\", \"HEAD\", \"OPTIONS\"]"),
            FP_BASE.replace("allow_private = false", "allow_private = true"),
        ];
        for v in &variants {
            assert_ne!(fp_of(v), base, "{v}");
        }
        // follow_redirects = true does not load (load_targets rejects it): covered by building the Target by hand.
        let mut t = load_targets(FP_BASE).unwrap().targets.remove(0);
        t.follow_redirects = true;
        assert_ne!(target_fingerprint(&t), base);
        t.follow_redirects = false;
        t.owner = false;
        assert_ne!(target_fingerprint(&t), base);
    }

    #[test]
    fn config_fingerprint_ignores_credentials_and_auth() {
        let base = fp_of(FP_BASE);
        let auth = |a: &str, b: &str, exp: &str| {
            format!(
                "{FP_BASE}[target.auth.identity_a]
type = \"bearer\"
value = \"{a}\"
resource_id = \"1\"
{exp}                 [target.auth.identity_b]
type = \"cookie\"
value = \"{b}\"
resource_id = \"2\"
"
            )
        };
        let with_auth = fp_of(&auth("tok-a", "s=b", ""));
        assert_eq!(with_auth, base);
        assert_eq!(
            fp_of(&auth(
                "other-a",
                "s=other",
                "expires_at = \"2030-01-01T00:00:00Z\"
"
            )),
            base
        );
    }

    #[test]
    fn config_fingerprint_ignores_format_comments_and_key_order() {
        let base = fp_of(FP_BASE);
        let reformatted = r#"
# staging allowlist
[[target]]
   follow_redirects   =   false
allowed_methods = [ "GET" ,
   "HEAD" ]   # read-only
allow_private=false

owner = true
url = "https://staging.example.test"
"#;
        assert_eq!(fp_of(reformatted), base);
        // The explicit default equals the omitted one.
        let defaults = "[[target]]
url = \"https://staging.example.test\"
owner = true
allowed_methods = [\"HEAD\", \"get\"]
";
        assert_eq!(fp_of(defaults), base);
    }

    fn targets_with_expiry(a: &str, b: &str) -> String {
        format!(
            "[[target]]\nurl = \"https://x.test\"\nowner = true\n\
             [target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"SECRET-A\"\nresource_id = \"1\"\n{a}\n\
             [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"SECRET-B\"\nresource_id = \"2\"\n{b}\n"
        )
    }

    #[test]
    fn config_malformed_expires_at_fails_to_load_in_any_identity() {
        let ok = "expires_at = \"2030-01-01T00:00:00Z\"";
        let bad = "expires_at = \"tomorrow\"";
        assert!(load_targets(&targets_with_expiry(ok, ok)).is_ok());
        for (a, b, who) in [(bad, ok, "identity_a"), (ok, bad, "identity_b")] {
            let e = load_targets(&targets_with_expiry(a, b)).expect_err(who);
            let msg = e.to_string();
            assert!(msg.contains("expires_at"), "{msg}");
            assert!(msg.contains(who), "{msg}");
            assert!(!msg.contains("SECRET"), "{msg}");
        }
    }

    fn targets_with_resource_id(a: &str, b: &str) -> String {
        format!(
            "[[target]]
url = \"https://x.test\"
owner = true
             [target.auth.identity_a]
type = \"bearer\"
value = \"SECRET-A\"
resource_id = \"{a}\"
             [target.auth.identity_b]
type = \"bearer\"
value = \"SECRET-B\"
resource_id = \"{b}\"
"
        )
    }

    #[test]
    fn config_resource_id_that_changes_the_path_fails_to_load_in_any_identity() {
        for bad in [
            "../admin", "a/b", "x#y", "p q", "x?y=1", "..", ".", "", r"a\\b",
        ] {
            for (a, b, who) in [(bad, "2", "identity_a"), ("1", bad, "identity_b")] {
                let e = load_targets(&targets_with_resource_id(a, b)).expect_err(bad);
                let msg = e.to_string();
                assert!(msg.contains("resource_id"), "{bad:?}: {msg}");
                assert!(msg.contains(who), "{bad:?}: {msg}");
                assert!(!msg.contains("SECRET"), "{bad:?}: {msg}");
            }
        }
    }

    #[test]
    fn config_resource_id_of_a_single_canonical_segment_loads() {
        for ok in [
            "1",
            "42",
            "r1",
            "a-b_c.d~e",
            "550e8400-e29b-41d4-a716-446655440000",
            "p%20q",
            "u@x",
        ] {
            assert!(
                load_targets(&targets_with_resource_id(ok, "2")).is_ok(),
                "{ok}"
            );
        }
    }

    const AUTH_OK: &str = "[target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"SECRET-A\"\nresource_id = \"1\"\n\
                           [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"SECRET-B\"\nresource_id = \"2\"\n";

    #[test]
    fn config_unknown_key_in_target_fails_to_load() {
        for typo in ["alow_private = false", "allowed_method = [\"GET\"]"] {
            let src = format!("[[target]]\nurl = \"https://x.test\"\nowner = true\n{typo}\n");
            let e = load_targets(&src).expect_err(typo);
            assert!(matches!(e, ConfigError::Toml(_)), "{e}");
        }
    }

    #[test]
    fn config_unknown_key_in_auth_fails_to_load() {
        let base = "[[target]]\nurl = \"https://x.test\"\nowner = true\n";
        assert!(load_targets(&format!("{base}{AUTH_OK}")).is_ok());
        let e = load_targets(&format!("{base}[target.auth]\nidentity_c = 1\n{AUTH_OK}"))
            .expect_err("identity_c");
        assert!(matches!(e, ConfigError::Toml(_)), "{e}");
    }

    #[test]
    fn config_unknown_key_in_identity_fails_without_leaking_the_value() {
        let src = "[[target]]\nurl = \"https://x.test\"\nowner = true\n\
             [target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"SECRET-A\"\nresource_id = \"1\"\nvaleu = \"TOPSECRET\"\n\
             [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"SECRET-B\"\nresource_id = \"2\"\n";
        let e = load_targets(src).expect_err("valeu");
        assert!(matches!(e, ConfigError::Toml(_)), "{e}");
        let msg = e.to_string();
        assert!(
            !msg.contains("TOPSECRET") && !msg.contains("SECRET"),
            "{msg}"
        );
    }

    #[test]
    fn config_unknown_root_table_fails_to_load() {
        let src = "[[target]]\nurl = \"https://x.test\"\nowner = true\n[[targets]]\nurl = \"https://y.test\"\n";
        assert!(matches!(load_targets(src), Err(ConfigError::Toml(_))));
    }

    #[test]
    fn config_catalog_rejects_unknown_fields() {
        let root_extra = format!("{CATALOG}\nextra = 1\n");
        assert!(matches!(
            load_catalog(&root_extra),
            Err(ConfigError::Toml(_))
        ));
        let test_extra = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"GET\"\npath = \"/\"\ncheck = \"csp_script_unsafe_inline\"\ncriterion = \"x\"\ntypo_field = true\n";
        assert!(matches!(
            load_catalog(test_extra),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn a_catalog_path_or_template_the_redactor_would_mask_fails_without_repeating_it() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        for key in [
            format!("path = \"/hook/{token}\""),
            format!("path_template = \"/hook/{token}/{{id}}\""),
        ] {
            let src = format!(
                "[[test]]\nid = \"t1\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"GET\"\n{key}\ncheck = \"csp_script_unsafe_inline\"\ncriterion = \"x\"\n"
            );
            let e = load_catalog(&src).unwrap_err();
            assert!(
                matches!(&e, ConfigError::MaskedCatalogPath { test_id } if test_id == "t1"),
                "{key}: {e:?}"
            );
            assert!(!e.to_string().contains(&token), "{e}");
        }
    }

    #[test]
    fn config_empty_or_whitespace_id_fails() {
        for bad_id in ["", "   ", "\t"] {
            let src = format!(
                "[[test]]\nid = \"{bad_id}\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"GET\"\npath = \"/\"\ncheck = \"csp_script_unsafe_inline\"\ncriterion = \"x\"\n"
            );
            assert!(
                matches!(load_catalog(&src), Err(ConfigError::InvalidTestId { .. })),
                "{bad_id:?}"
            );
        }
    }

    #[test]
    fn config_targets_rejects_invalid_url_scheme_or_duplicate() {
        let bad_scheme = "[[target]]\nurl = \"ftp://a.test\"\nowner = true\n";
        assert!(load_targets(bad_scheme).is_err());
        let invalid = "[[target]]\nurl = \"no_es_url\"\nowner = true\n";
        assert!(load_targets(invalid).is_err());
        let dup = "[[target]]\nurl = \"https://a.test\"\nowner = true\n[[target]]\nurl = \"https://a.test:443/\"\nowner = true\n";
        assert!(load_targets(dup).is_err());
    }

    #[test]
    fn config_errors_redact_credentials_and_queries_in_url_and_path() {
        let url = "https://u:sec123@t.test/p?token=tok999".to_string();
        let path = "/p?token=pathsec".to_string();
        let errs = [
            ConfigError::MissingOwner { url: url.clone() },
            ConfigError::FollowRedirectsNotAllowed { url: url.clone() },
            ConfigError::InvalidExpiresAt {
                url: url.clone(),
                identity: "identity_a",
                detail: "bad".into(),
            },
            ConfigError::InvalidResourceId {
                url: url.clone(),
                identity: "identity_a",
                detail: "bad".into(),
            },
            ConfigError::UnknownPathOverrideTest {
                url: url.clone(),
                test_id: "t".into(),
            },
            ConfigError::PathOverrideUnsupported {
                url: url.clone(),
                test_id: "t".into(),
                check: "c".into(),
            },
            ConfigError::InvalidPathOverride {
                url,
                test_id: "t".into(),
                path,
                detail: "bad".into(),
            },
        ];
        for e in errs {
            let msg = e.to_string();
            assert!(!msg.contains("sec123"), "{msg}");
            assert!(!msg.contains("tok999"), "{msg}");
            assert!(!msg.contains("pathsec"), "{msg}");
        }
    }

    // ---- init / userinfo ----

    fn init_in_tmp(
        existing: Option<&str>,
        url: &str,
    ) -> (tempfile::TempDir, Result<InitResult, ConfigError>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("targets.toml");
        if let Some(e) = existing {
            std::fs::write(&path, e).unwrap();
        }
        let r = init_target(&path, url);
        (dir, r)
    }

    #[cfg(unix)]
    #[test]
    fn init_target_refuses_a_symlink_and_leaves_its_destination_alone() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("destination");
        let link = dir.path().join("targets.toml");
        std::os::unix::fs::symlink(&destination, &link).unwrap();
        let err = init_target(&link, "http://127.0.0.1:3000").unwrap_err();
        assert!(err.to_string().contains("--targets"), "{err}");
        assert!(!destination.exists(), "a dangling link was followed");
    }

    fn read_targets(dir: &tempfile::TempDir) -> String {
        std::fs::read_to_string(dir.path().join("targets.toml")).unwrap()
    }

    #[test]
    fn init_creates_a_file_that_load_targets_accepts() {
        let (dir, r) = init_in_tmp(None, "https://example.com");
        assert_eq!(r, Ok(InitResult::Added));
        let t = load_targets(&read_targets(&dir)).unwrap();
        assert_eq!(t.targets.len(), 1);
        assert_eq!(t.targets[0].url, "https://example.com");
        assert!(t.targets[0].owner);
        assert_eq!(t.targets[0].allowed_methods, INIT_METHODS);
        assert!(t.targets[0].auth.is_none());
    }

    #[test]
    fn init_methods_cover_every_enabled_check_of_the_default_catalog() {
        let catalog = load_catalog(DEFAULT_CATALOG).unwrap();
        for t in catalog.tests.iter().filter(|t| t.enabled) {
            // TRACE is opt-in: `init` never allows it, and its check is not_run until the operator adds it.
            assert!(!INIT_METHODS.contains(&"TRACE"));
            assert!(
                INIT_METHODS.contains(&t.method.as_str()) || t.method == "TRACE",
                "{} needs {}",
                t.id,
                t.method
            );
        }
    }

    /// Adding a check means touching the README and two reference tables. Derive every expectation
    /// from the embedded catalog so a doc that falls behind fails here and names what is missing.
    #[test]
    fn docs_name_every_active_check_and_category_of_the_catalog() {
        let catalog = load_catalog(DEFAULT_CATALOG).unwrap();
        let active: Vec<&TestDef> = catalog.tests.iter().filter(|t| t.enabled).collect();
        let mut categories: Vec<&str> = active.iter().map(|t| t.category.as_str()).collect();
        categories.sort_unstable();
        categories.dedup();

        // A Windows checkout may turn the line endings into CRLF.
        let readme = include_str!("../README.md").replace("\r\n", "\n");
        let cli = include_str!("../docs/cli.md").replace("\r\n", "\n");
        let mcp = include_str!("../docs/mcp.md").replace("\r\n", "\n");
        let line_with = |doc: &str, file: &str, anchor: &str| -> String {
            doc.lines()
                .find(|l| l.contains(anchor))
                .unwrap_or_else(|| panic!("{file} has no line containing {anchor:?}"))
                .to_owned()
        };

        // README: the count sentence and the checks table.
        let n = active.len();
        for needle in [
            format!("runs {n} low-impact security checks"),
            format!("## The {n} checks"),
        ] {
            assert!(
                readme.contains(&needle),
                "README.md does not say {needle:?} (the catalog has {n} active checks)"
            );
        }
        let table = readme
            .split("\n## The ")
            .nth(1)
            .and_then(|s| s.split("\n## ").next())
            .expect("README.md has no `## The N checks` section");
        let rows = table.lines().filter(|l| l.starts_with("| `")).count();
        assert_eq!(
            rows, n,
            "README.md checks table has {rows} rows, the catalog has {n} active checks"
        );
        for t in &active {
            assert!(
                table.contains(&format!("| `{}` | {} |", t.id, t.category)),
                "README.md checks table has no row for `{}` with category {}",
                t.id,
                t.category
            );
        }

        // Category lists: README sentence, `--only` row of docs/cli.md, `only` row of docs/mcp.md.
        let lists = [
            (
                "README.md",
                line_with(&readme, "README.md", "The categories are"),
            ),
            (
                "docs/cli.md",
                line_with(&cli, "docs/cli.md", "| `--only <a,b>`"),
            ),
            ("docs/mcp.md", line_with(&mcp, "docs/mcp.md", "| `only` |")),
        ];
        for (file, line) in &lists {
            for c in &categories {
                assert!(
                    line.contains(&format!("`{c}`")),
                    "{file} does not name the category `{c}` in: {line}"
                );
            }
        }
    }

    #[test]
    fn init_twice_is_already_present_and_leaves_the_file_untouched() {
        let (dir, r) = init_in_tmp(None, "http://localhost:3000");
        assert_eq!(r, Ok(InitResult::Added));
        let first = read_targets(&dir);
        let path = dir.path().join("targets.toml");
        // Same target spelled differently (case, trailing slash) is the same target.
        for again in ["http://localhost:3000", "HTTP://LOCALHOST:3000/"] {
            assert_eq!(init_target(&path, again), Ok(InitResult::AlreadyPresent));
            assert_eq!(read_targets(&dir), first);
        }
    }

    #[test]
    fn init_appends_without_touching_existing_targets_or_their_credentials() {
        let existing = "# my targets\n[[target]]\nurl = \"https://a.test\"\nowner = true\n\n[target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"tok-a\"\nresource_id = \"1\"\n[target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"tok-b\"\nresource_id = \"2\"";
        let (dir, r) = init_in_tmp(Some(existing), "https://b.test");
        assert_eq!(r, Ok(InitResult::Added));
        let after = read_targets(&dir);
        assert!(after.starts_with(existing), "{after}");
        let t = load_targets(&after).unwrap();
        assert_eq!(t.targets.len(), 2);
        assert!(t.targets[0].auth.is_some());
        assert!(t.targets[1].auth.is_none());
    }

    #[test]
    fn init_on_a_comment_only_file_adds_the_first_target() {
        let (dir, r) = init_in_tmp(Some("# nothing yet\n"), "https://a.test");
        assert_eq!(r, Ok(InitResult::Added));
        assert_eq!(load_targets(&read_targets(&dir)).unwrap().targets.len(), 1);
    }

    #[test]
    fn init_sets_allow_private_only_for_a_local_literal_host() {
        for url in [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://[::1]:3000",
            "http://192.168.1.5",
            "http://10.0.0.7:8080",
            "http://[fd00::1]",
        ] {
            let (dir, r) = init_in_tmp(None, url);
            assert_eq!(r, Ok(InitResult::Added), "{url}");
            assert!(
                load_targets(&read_targets(&dir)).unwrap().targets[0].allow_private,
                "{url}"
            );
        }
        // Public literals and names that merely look local: never by resolution, never by suffix.
        for url in [
            "https://example.com",
            "http://8.8.8.8",
            "http://localhost.evil.com",
            "http://127.0.0.1.nip.io",
            "http://169.254.169.254",
        ] {
            let (dir, r) = init_in_tmp(None, url);
            assert_eq!(r, Ok(InitResult::Added), "{url}");
            assert!(
                !load_targets(&read_targets(&dir)).unwrap().targets[0].allow_private,
                "{url}"
            );
        }
    }

    #[test]
    fn init_rejects_userinfo_and_invalid_urls_without_creating_the_file() {
        for url in [
            "http://u:p@localhost",
            "http://user@localhost",
            "ftp://a.test",
            "nope",
        ] {
            let (dir, r) = init_in_tmp(None, url);
            assert!(r.is_err(), "{url}");
            assert!(!dir.path().join("targets.toml").exists(), "{url}");
        }
    }

    #[test]
    fn init_on_an_invalid_existing_file_fails_and_does_not_touch_it() {
        let bad = "[[target]]\nurl = \"https://a.test\"\n";
        let (dir, r) = init_in_tmp(Some(bad), "https://b.test");
        assert!(matches!(r, Err(ConfigError::MissingOwner { .. })), "{r:?}");
        assert_eq!(read_targets(&dir), bad);
    }

    #[test]
    fn load_targets_rejects_userinfo_without_echoing_the_password() {
        let e =
            load_targets("[[target]]\nurl = \"https://u:hunter2secret@a.test\"\nowner = true\n")
                .unwrap_err();
        assert!(matches!(e, ConfigError::UrlHasUserinfo { .. }));
        let msg = e.to_string();
        assert!(msg.contains("[target.auth]"), "{msg}");
        assert!(!msg.contains("hunter2secret"), "{msg}");
    }

    #[test]
    fn a_target_url_with_userinfo_path_query_or_fragment_never_echoes_them() {
        let e = validate_target_url("https://u:p@h.test/s/PSECRET?id=QSECRET").unwrap_err();
        assert!(matches!(e, ConfigError::UrlHasUserinfo { .. }));
        for url in [
            "ftp://h.test/s/PSECRET?id=QSECRET",
            "https://h.test:99999/s/PSECRET?id=QSECRET#FSECRET",
            "https://u:p@h.test:99999/s/PSECRET",
            "no scheme/s/PSECRET?id=QSECRET",
            "u:p@h.test/s/PSECRET",
            "https://h.test:99999\\app\\PSECRET",
            "/s/PSECRET://x?id=QSECRET",
            "https://h.test/s/PSECRET?id=QSECRET#FSECRET",
        ] {
            let e = validate_target_url(url).unwrap_err();
            let msg = e.to_string();
            for secret in ["PSECRET", "QSECRET", "FSECRET", "u:p"] {
                assert!(!msg.contains(secret), "{url}: {msg}");
            }
        }
    }

    #[test]
    fn a_stray_at_in_a_target_url_shows_nothing_of_the_url() {
        for url in [
            "https://admin:p#ss@h.test",
            "https://admin:12/x@h.test",
            "https://admin:p?ss@h.test",
            "https://admin:12?x@h.test",
            "https://admin#x@h.test",
            "https://admin:p\\ss@h.test",
            "u:p@h.test/s/PSECRET",
            "https://me@mail.com:12/x@h.test",
            "https://me@mail.com:4242?q@h.test",
            "https://me@mail.com:p@ss#x@h.test",
        ] {
            let e = validate_target_url(url).unwrap_err();
            assert!(matches!(e, ConfigError::UrlHasStrayAt), "{url}: {e:?}");
            // The fixed text itself says "user:pass@", which holds ":p".
            let msg = e.to_string().replace("user:pass@", "");
            for shown in [
                "admin", ":p", ":12", "PSECRET", "h.test", "mail.com", ":4242", "//ss",
            ] {
                assert!(!msg.contains(shown), "{url}: {msg}");
            }
        }
        let e = validate_target_url("https://admin:p%23ss@h.test").unwrap_err();
        assert!(
            matches!(&e, ConfigError::UrlHasUserinfo { origin } if origin == "https://h.test"),
            "{e:?}"
        );
    }

    #[test]
    fn origin_prefix_cuts_at_the_first_path_query_or_fragment_after_the_scheme() {
        for (url, want) in [
            ("https://h.test/a?b#c", "https://h.test"),
            ("https://h.test?b", "https://h.test"),
            ("https://h.test#c", "https://h.test"),
            ("https://h.test", "https://h.test"),
            ("h.test/a", "h.test"),
            ("a/b://c", "a"),
            ("u:p@h.test/a", "h.test"),
            ("https://u:p@h.test:99999/a", "https://h.test:99999"),
        ] {
            assert_eq!(origin_prefix(url), want, "{url}");
        }
    }

    #[test]
    fn a_target_url_must_be_an_origin() {
        for (url, part) in [
            ("https://h.test/app", "path"),
            ("https://h.test/a/b/", "path"),
            ("https://h.test/%2F", "path"),
            ("https://h.test/admin", "path"),
            ("https://h.test/?a=1", "query"),
            ("https://h.test?a=1", "query"),
            ("https://h.test/?", "query"),
            ("https://h.test/#x", "fragment"),
            ("https://h.test/#", "fragment"),
            ("https://h.test/s/PSECRET?foo=QSECRET#FSECRET", "path"),
        ] {
            match validate_target_url(url) {
                Err(ConfigError::UrlHasPathQueryOrFragment { origin, part: got }) => {
                    assert_eq!(got, part, "{url}");
                    assert_eq!(origin, "https://h.test", "{url}");
                }
                other => panic!("{url}: {other:?}"),
            }
        }
        for url in [
            "https://h.test",
            "https://h.test/",
            "https://h.test//",
            "HTTPS://H.test:443//",
            "http://[::1]:3000/",
        ] {
            assert!(validate_target_url(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn the_origin_error_has_the_exact_text_and_no_path_query_or_fragment() {
        let msg = validate_target_url("https://h.test/s/PSECRET?foo=QSECRET#FSECRET")
            .unwrap_err()
            .to_string();
        assert_eq!(
            msg,
            "target https://h.test: the url has a path. SentiHelx builds each request from the origin (scheme, host and port), the target's base_path if it has one, and the check's own path, so the path would never be sent. Fix: use https://h.test as the url. If the app is mounted under a path prefix, set base_path in that [[target]]; never put a token in it. Credentials cannot go in the url."
        );
    }

    #[test]
    fn load_targets_rejects_a_query_without_repeating_its_value() {
        let e = load_targets("[[target]]\nurl = \"https://h.test/?foo=QSECRET\"\nowner = true\n")
            .unwrap_err();
        assert!(
            matches!(
                e,
                ConfigError::UrlHasPathQueryOrFragment { part: "query", .. }
            ),
            "{e:?}"
        );
        assert!(!e.to_string().contains("QSECRET"));
    }

    #[test]
    fn spellings_of_one_origin_are_duplicates() {
        // Characterization: with path and query rejected, the origin alone decides identity.
        let dup = "[[target]]\nurl = \"https://h.test\"\nowner = true\n[[target]]\nurl = \"https://H.test:443/\"\nowner = true\n";
        assert!(matches!(
            load_targets(dup),
            Err(ConfigError::DuplicateTarget { .. })
        ));
    }

    #[test]
    fn init_writes_the_canonical_origin() {
        let (dir, r) = init_in_tmp(None, "HTTP://127.0.0.1:3000//");
        assert_eq!(r, Ok(InitResult::Added));
        let t = &load_targets(&read_targets(&dir)).unwrap().targets[0];
        assert_eq!(t.url, "http://127.0.0.1:3000");
        assert_eq!(t.base_path, None);
        assert!(!read_targets(&dir).contains("base_path"));
    }

    #[test]
    fn init_writes_a_path_as_base_path_and_ignores_one_trailing_slash() {
        for url in ["HTTP://127.0.0.1:3000/app", "http://127.0.0.1:3000/app/"] {
            let (dir, r) = init_in_tmp(None, url);
            assert_eq!(r, Ok(InitResult::Added), "{url}");
            let t = &load_targets(&read_targets(&dir)).unwrap().targets[0];
            assert_eq!(t.url, "http://127.0.0.1:3000", "{url}");
            assert_eq!(t.base_path.as_deref(), Some("/app"), "{url}");
            assert!(t.allow_private, "{url}");
        }
        let (dir, _) = init_in_tmp(None, "https://h.test/a/b%C3%B1");
        let t = &load_targets(&read_targets(&dir)).unwrap().targets[0];
        assert_eq!(t.base_path.as_deref(), Some("/a/b%C3%B1"));
    }

    #[test]
    fn init_compares_the_origin_and_base_path_to_find_a_listed_target() {
        let origin_only = "[[target]]\nurl = \"https://h.test\"\nowner = true\n";
        let with_app = "[[target]]\nurl = \"https://h.test\"\nowner = true\nbase_path = \"/app\"\n";
        for (existing, url, listed) in [
            (origin_only, "https://h.test", true),
            (origin_only, "https://H.test:443/", true),
            (origin_only, "https://h.test/app", false),
            (with_app, "https://h.test", false),
            (with_app, "https://h.test/app", true),
            (with_app, "https://h.test/app/", true),
            (with_app, "https://h.test/other", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("targets.toml");
            std::fs::write(&path, existing).unwrap();
            assert_eq!(is_listed(&path, url), Ok(listed), "{existing} / {url}");
            let r = init_target(&path, url).unwrap();
            let want = if listed {
                InitResult::AlreadyPresent
            } else {
                InitResult::Added
            };
            assert_eq!(r, want, "{existing} / {url}");
            let after = std::fs::read_to_string(&path).unwrap();
            assert!(after.starts_with(existing), "{after}");
            assert_eq!(
                load_targets(&after).unwrap().targets.len(),
                if listed { 1 } else { 2 },
                "{url}"
            );
        }
    }

    #[test]
    fn init_rejects_query_and_fragment_without_writing() {
        for url in [
            "http://127.0.0.1:3000/?a=1",
            "http://127.0.0.1:3000/#x",
            "http://127.0.0.1:3000/app?token=SECRETVALUE",
            "http://127.0.0.1:3000/app#SECRETVALUE",
        ] {
            let (dir, r) = init_in_tmp(None, url);
            let e = r.unwrap_err();
            assert!(
                matches!(e, ConfigError::UrlHasPathQueryOrFragment { .. }),
                "{url}"
            );
            assert!(!e.to_string().contains("SECRETVALUE"), "{url}: {e}");
            assert!(!dir.path().join("targets.toml").exists(), "{url}");
        }
    }

    #[test]
    fn init_rejects_a_path_that_is_not_a_canonical_base_path_without_echoing_it() {
        let ghp = format!("ghp_{}", "A".repeat(36));
        for path in [
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
            ghp.as_str(),
            "a/../SECRETVALUE",
            "SECRETVALUE//x",
        ] {
            let url = format!("http://127.0.0.1:3000/{path}");
            let (dir, r) = init_in_tmp(None, &url);
            let e = r.unwrap_err();
            assert!(
                matches!(e, ConfigError::InvalidBasePath { .. }),
                "{path}: {e}"
            );
            let msg = e.to_string();
            assert!(!msg.contains(path), "{msg}");
            assert!(!msg.contains("SECRETVALUE"), "{msg}");
            assert!(!dir.path().join("targets.toml").exists(), "{path}");
            let listed = is_listed(&dir.path().join("targets.toml"), &url).unwrap_err();
            assert!(!listed.to_string().contains(path), "{path}");
        }
    }

    #[test]
    fn load_targets_accepts_an_empty_or_comment_only_file() {
        assert!(load_targets("").unwrap().targets.is_empty());
        assert!(load_targets("# none\n").unwrap().targets.is_empty());
    }

    fn targets_with_base(base: &str) -> String {
        format!("[[target]]\nurl = \"https://h.test\"\nowner = true\nbase_path = '{base}'\n")
    }

    fn base_error(base: &str) -> Option<ConfigError> {
        load_targets(&targets_with_base(base)).err()
    }

    #[test]
    fn base_path_accepts_only_the_canonical_form() {
        for ok in ["/app", "/App", "/app/v1", "/a-b_c.d~e", "/%C3%B1"] {
            let t = load_targets(&targets_with_base(ok)).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert_eq!(t.targets[0].base_path.as_deref(), Some(ok));
        }
        // Paths holding text the redactor masks. The token is built at runtime so no full literal is committed.
        let ghp = format!("/ghp_{}", "A".repeat(36));
        const AKIA: &str = "/AKIAIOSFODNN7EXAMPLE";
        const JWT: &str = "/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
        for bad in [
            "",
            "/",
            "app",
            "/app/",
            "//x",
            "/a//b",
            "/app/..",
            "/./app",
            "/%2e%2e",
            "/%2E/x",
            "/a%2fb",
            "/a%3bb",
            "/a%zz",
            "/%c3%b1",
            "/%C0%AE",
            "/app/%C0%AE%C0%AE",
            "/%E0%80%AE",
            "/%C3",
            "/%FF",
            "/a;b",
            "/a b",
            "/\u{f1}",
            "/a{b}",
            "/app?x=1",
            "/app#f",
            "/a\\b",
            "https://h/app",
            AKIA,
            JWT,
            ghp.as_str(),
        ] {
            assert!(
                matches!(base_error(bad), Some(ConfigError::InvalidBasePath { .. })),
                "{bad:?} must be rejected as InvalidBasePath, got {:?}",
                base_error(bad)
            );
        }
    }

    #[test]
    fn base_path_errors_never_echo_the_value() {
        let ghp = format!("/ghp_{}", "A".repeat(36));
        for (bad, secrets) in [
            ("https://u:p@h/x", vec!["u:p", "https://u"]),
            ("/x?token=SECRET", vec!["SECRET", "token="]),
            ("/AKIAIOSFODNN7EXAMPLE", vec!["AKIA"]),
            (
                "/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
                vec!["eyJ"],
            ),
            (ghp.as_str(), vec!["ghp_"]),
        ] {
            let msg = base_error(bad).expect(bad).to_string();
            assert!(msg.contains("invalid base_path"), "{msg}");
            for secret in secrets {
                assert!(!msg.contains(secret), "{bad}: {msg}");
            }
            assert!(!msg.contains(bad), "{bad}: {msg}");
        }
    }

    #[test]
    fn base_path_error_details_are_fixed_text_per_class() {
        for (bad, detail) in [
            ("", "omit base_path to scan the root"),
            ("/", "omit base_path to scan the root"),
            ("app", "must start with '/'"),
            ("/app/", "must not end with '/'"),
        ] {
            match base_error(bad) {
                Some(ConfigError::InvalidBasePath { detail: got, .. }) => {
                    assert!(got.contains(detail), "{bad:?}: {got}")
                }
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn base_path_is_part_of_the_fingerprint_and_keeps_old_ones() {
        let with = |extra: &str| format!("{FP_BASE}{extra}");
        const PATHS: &str =
            "[target.paths]\nauth-bypass-admin = \"/panel\"\ncookies-flags = \"/c\"\n";
        // base_path is a top-level key of the [[target]]: it must come before the [target.paths] table.
        let base_only = fp_of(&with("base_path = \"/app\"\n"));
        let paths_only = fp_of(&with(PATHS));
        let both = fp_of(&format!("{FP_BASE}base_path = \"/app\"\n{PATHS}"));
        assert_eq!(fp_of(FP_BASE), "4cded4b70af5");
        assert_eq!(paths_only, "dd116812c4e9");
        // Independent golden: sha256 of ["sentihelx.target/1",url,owner,methods,false,false,{"base_path":"/app"}].
        assert_eq!(base_only, "a7c75505cd44");
        assert_eq!(both, "455d2e4bc840");
        assert_ne!(base_only, fp_of(&with("base_path = \"/App\"\n")));
        assert_ne!(base_only, paths_only);
        assert_ne!(both, paths_only);
        assert_ne!(both, base_only);
    }

    #[test]
    fn the_url_with_a_path_points_to_base_path_and_query_does_not() {
        let path = validate_target_url("https://h.test/app")
            .unwrap_err()
            .to_string();
        assert!(path.contains("base_path"), "{path}");
        assert!(!path.contains("/app"), "{path}");
        let query = validate_target_url("https://h.test/?a=1")
            .unwrap_err()
            .to_string();
        assert!(!query.contains("set base_path"), "{query}");
        let frag = validate_target_url("https://h.test/#x")
            .unwrap_err()
            .to_string();
        assert!(!frag.contains("set base_path"), "{frag}");
    }

    fn entry(url: &str, base: Option<&str>) -> String {
        let base = base.map_or(String::new(), |b| format!("base_path = \"{b}\"\n"));
        format!("[[target]]\nurl = \"{url}\"\nowner = true\n{base}")
    }

    #[test]
    fn entries_are_keyed_by_origin_and_base_path_and_keep_their_fingerprints() {
        let alone = |base| fp_of(&entry("https://h.test", base));
        let src = [None, Some("/app1"), Some("/app2")].map(|b| entry("https://h.test", b));
        let t = load_targets(&src.concat()).unwrap();
        let got: Vec<String> = t.targets.iter().map(target_fingerprint).collect();
        assert_eq!(
            got,
            [alone(None), alone(Some("/app1")), alone(Some("/app2"))]
        );
        assert_eq!(t.targets[1].scan_url(), "https://h.test/app1");
        for dup in [
            [
                entry("https://h.test", Some("/app")),
                entry("https://H.test:443/", Some("/app")),
            ],
            [
                entry("https://h.test", None),
                entry("https://h.test/", None),
            ],
        ] {
            let e = load_targets(&dup.concat()).unwrap_err();
            assert!(matches!(e, ConfigError::DuplicateTarget { .. }), "{e:?}");
            assert!(
                e.to_string().contains("one entry per origin and base_path"),
                "{e}"
            );
        }
        let e = load_targets(
            &[
                entry("https://h.test", Some("/app")),
                entry("https://h.test", Some("/app")),
            ]
            .concat(),
        )
        .unwrap_err();
        assert!(e.to_string().contains("https://h.test/app."), "{e}");
    }

    #[test]
    fn a_scan_url_names_an_origin_and_maybe_a_canonical_base_path() {
        let key = |u: &str| scan_key(u).map_err(|e| e.to_string());
        for (url, origin, base) in [
            ("https://H.test:443", "https://h.test", None),
            ("https://h.test/", "https://h.test", None),
            ("https://h.test/app", "https://h.test", Some("/app")),
            ("https://h.test/app/", "https://h.test", Some("/app")),
            ("http://h.test:8080/a/b", "http://h.test:8080", Some("/a/b")),
            ("https:h.test/app", "https://h.test", Some("/app")),
        ] {
            assert_eq!(
                key(url),
                Ok((origin.to_string(), base.map(str::to_string))),
                "{url}"
            );
        }
        for (url, want) in [
            (
                "https://h.test/app?token=SECRETVALUE",
                "the url has a query",
            ),
            ("https://h.test/app#SECRETVALUE", "the url has a fragment"),
            ("https://h.test/a/../SECRETVALUE", "invalid base_path"),
            ("https://h.test/SECRETVALUE//", "invalid base_path"),
            ("https://h.test/%2e%2e/SECRETVALUE", "invalid base_path"),
            ("https://u:SECRETVALUE@h.test/app", "user"),
            // The parser drops the extra slashes: the raw text would give `/h.test/SECRETVALUE`.
            ("https:///h.test/SECRETVALUE", "invalid base_path"),
            ("https:/h.test/SECRETVALUE", "invalid base_path"),
        ] {
            let e = key(url).unwrap_err();
            assert!(e.contains(want), "{url}: {e}");
            assert!(!e.contains("SECRETVALUE"), "{url}: {e}");
        }
    }

    fn based(base: Option<&str>) -> Target {
        let mut t = target_with_methods(&["GET"]);
        t.base_path = base.map(str::to_string);
        t
    }

    #[test]
    fn request_path_without_base_path_returns_the_path_untouched() {
        let t = based(None);
        for p in ["/admin", "admin", "/../x", "/%2e%2e/x", "/a;b", ""] {
            assert_eq!(t.request_path(p), Ok(p.to_string()), "{p:?}");
        }
    }

    #[test]
    fn request_path_composes_below_the_base_path() {
        let t = based(Some("/app"));
        for (path, want) in [
            ("/admin", "/app/admin"),
            ("/", "/app/"),
            ("/.env", "/app/.env"),
            ("/api/resource/{id}", "/app/api/resource/{id}"),
            ("/api/resource/42", "/app/api/resource/42"),
            ("/x?a=1", "/app/x?a=1"),
            // The query and fragment are not below the prefix: escapes and ';' there are not checked.
            ("/x?a=%2e;b", "/app/x?a=%2e;b"),
            ("/x#%2e;", "/app/x#%2e;"),
            ("/a/b/./c", "/app/a/b/./c"),
            ("/%C3%B1", "/app/%C3%B1"),
        ] {
            assert_eq!(t.request_path(path), Ok(want.to_string()), "{path}");
        }
        assert_eq!(
            based(Some("/%C3%B1/v1")).request_path("/x"),
            Ok("/%C3%B1/v1/x".to_string())
        );
    }

    #[test]
    fn request_path_rejects_whatever_leaves_the_base_path() {
        let t = based(Some("/app"));
        for path in [
            // no leading '/': the parser would fold these back below the prefix or into a query
            "\\x",
            "admin",
            "",
            "?x=1",
            // resolved out of the prefix by the URL parser
            "/../x",
            "/%2e%2e/x",
            "/%2E%2E/x",
            "/a/../../x",
            // separators a server may reinterpret
            "/..;/admin",
            "/x;y",
            "/api/..%2f..%2fx",
            "/api/..%2F..%2Fx",
            "/%5c../x",
            "/%5C../x",
            "/a%2eb/x",
            // percent-escapes that are not non-ASCII UTF-8: overlong dots, double encoding, other ASCII bytes
            "/%C0%AE%C0%AE/admin",
            "/%252e%252e/x",
            "/a%3bb",
            "/a%20b",
            "/a%zz",
            "/%C3",
        ] {
            assert_eq!(
                t.request_path(path),
                Err("path leaves base_path"),
                "{path:?}"
            );
        }
    }

    #[test]
    fn planned_path_checks_the_template_with_the_real_resource_id() {
        let mut t = based(Some("/app"));
        let tpl = "/api/resource/{id}";
        assert_eq!(
            t.planned_path(tpl),
            Ok("/app/api/resource/{id}".to_string())
        );
        let id = |rid: &str| Identity {
            resource_id: rid.into(),
            ..identity(None)
        };
        t.auth = Some(Auth {
            identity_a: id("42"),
            identity_b: id("77"),
        });
        assert_eq!(
            t.planned_path(tpl),
            Ok("/app/api/resource/{id}".to_string())
        );
        t.auth = Some(Auth {
            identity_a: id("..;"),
            identity_b: id("77"),
        });
        assert_eq!(
            t.request_path(tpl),
            Ok("/app/api/resource/{id}".to_string())
        );
        assert_eq!(t.planned_path(tpl), Err("path leaves base_path"));
        // Only identity A's id is substituted by the runner.
        t.auth = Some(Auth {
            identity_a: id("42"),
            identity_b: id("..;"),
        });
        assert!(t.planned_path(tpl).is_ok());
    }
}

#[cfg(test)]
mod credential_tests {
    use super::*;

    const CANARY: &str = "CANARY-9f3a7c21-credential";
    const NO_CREDENTIAL: &str =
        "[[target]]\nurl = \"https://x.test\"\nowner = true\nallowed_methods = [\"GET\"]\n";

    fn src(credential: &str) -> String {
        format!(
            "[[target]]\nurl = \"https://x.test\"\nowner = true\nallowed_methods = [\"GET\"]\n[target.credential]\n{credential}\n"
        )
    }

    fn load(credential: &str) -> Result<Target, ConfigError> {
        load_targets(&src(credential)).map(|mut t| t.targets.remove(0))
    }

    fn error_text(credential: &str) -> String {
        load(credential).expect_err(credential).to_string()
    }

    #[test]
    fn the_three_types_load_with_their_fields() {
        let b = load(&format!("type = \"bearer\"\nvalue = \"{CANARY}\"")).unwrap();
        let c = b.credential.unwrap();
        assert_eq!(c.type_, CredentialType::Bearer);
        assert_eq!(
            c.header(),
            ("Authorization".into(), format!("Bearer {CANARY}"))
        );

        let k = load(&format!(
            "type = \"cookie\"\nvalue = \"sid={CANARY}\"\nexpires_at = \"2999-01-01T00:00:00Z\""
        ))
        .unwrap()
        .credential
        .unwrap();
        assert_eq!(k.header(), ("Cookie".into(), format!("sid={CANARY}")));
        assert_eq!(k.expires_at.as_deref(), Some("2999-01-01T00:00:00Z"));

        let h = load(&format!(
            "type = \"header\"\nname = \"X-Api-Key\"\nvalue = \"{CANARY}\""
        ))
        .unwrap()
        .credential
        .unwrap();
        assert_eq!(h.header(), ("X-Api-Key".into(), CANARY.into()));
        // Basic and other schemes travel in Authorization.
        assert!(load(&format!(
            "type = \"header\"\nname = \"Authorization\"\nvalue = \"Basic {CANARY}\""
        ))
        .is_ok());
    }

    #[test]
    fn a_target_without_credential_still_loads_with_none() {
        let t = load_targets(NO_CREDENTIAL).unwrap();
        assert!(t.targets[0].credential.is_none());
    }

    #[test]
    fn name_is_required_with_header_and_forbidden_with_the_other_types() {
        assert!(
            error_text(&format!("type = \"header\"\nvalue = \"{CANARY}\""))
                .contains("needs a name")
        );
        for t in ["bearer", "cookie"] {
            let e = error_text(&format!(
                "type = \"{t}\"\nname = \"X-Api-Key\"\nvalue = \"{CANARY}\""
            ));
            assert!(e.contains("name is only for type"), "{t}: {e}");
        }
    }

    #[test]
    fn header_names_that_are_not_tokens_or_are_reserved_are_rejected() {
        let name_err = |name: &str| {
            error_text(&format!(
                "type = \"header\"\nname = \"{name}\"\nvalue = \"{CANARY}\""
            ))
        };
        for bad in ["", "X Api", "X:Api", "X-Api\\n", "Ünï", "a(b)"] {
            let e = name_err(bad);
            assert!(e.contains("not a valid HTTP header name"), "{bad:?}: {e}");
        }
        let reserved = [
            "Cookie",
            "COOKIE",
            "Host",
            "Origin",
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "TE",
            "Upgrade",
            "Expect",
            "Keep-Alive",
            "Trailer",
            "Proxy-Authorization",
            "Accept-Encoding",
            "Access-Control-Allow-Origin",
            "access-control-request-method",
        ];
        for bad in reserved {
            let e = name_err(bad);
            assert!(e.contains("the checks or the HTTP layer set"), "{bad}: {e}");
        }
    }

    #[test]
    fn value_length_and_characters_are_checked() {
        let value_err = |v: &str| error_text(&format!("type = \"bearer\"\nvalue = \"{v}\""));
        assert!(value_err("1234567").contains("8 to 4096 bytes"));
        assert!(load("type = \"bearer\"\nvalue = \"12345678\"").is_ok());
        let long_ok = "a".repeat(4096);
        assert!(load(&format!("type = \"bearer\"\nvalue = \"{long_ok}\"")).is_ok());
        let long_bad = "a".repeat(4097);
        assert!(value_err(&long_bad).contains("8 to 4096 bytes"));
        for bad in [
            "abcdefgh\\r\\nX-Injected: 1",
            "abcdefgh\\nx",
            "abcdefgh\\tx",
            "abcdefgh\\u0000",
            "abcdefgh\\u007f",
            "abcdefghé",
        ] {
            let e = value_err(bad);
            assert!(e.contains("printable ASCII"), "{bad}: {e}");
        }
    }

    #[test]
    fn expires_at_must_be_rfc3339() {
        let e = error_text(&format!(
            "type = \"bearer\"\nvalue = \"{CANARY}\"\nexpires_at = \"tomorrow\""
        ));
        assert!(
            e.contains("credential.expires_at is not a valid RFC 3339 date"),
            "{e}"
        );
    }

    #[test]
    fn unknown_fields_and_types_are_rejected_without_echoing_the_value() {
        let e = error_text(&format!(
            "type = \"bearer\"\nvalue = \"{CANARY}\"\nlabel = \"{CANARY}\""
        ));
        assert!(e.contains("unknown field"), "{e}");
        assert!(!e.contains(CANARY), "{e}");
        let e = error_text(&format!("type = \"{CANARY}\"\nvalue = \"{CANARY}\""));
        assert!(!e.contains(CANARY), "{e}");
        let e = error_text("type = \"bearer\"\nvalue = 12345678");
        assert!(!e.contains("12345678"), "{e}");
    }

    #[test]
    fn no_error_class_repeats_the_value_or_the_name() {
        let cases = [
            format!("type = \"bearer\"\nname = \"{CANARY}\"\nvalue = \"{CANARY}\""),
            format!("type = \"header\"\nname = \"{CANARY} bad\"\nvalue = \"{CANARY}\""),
            "type = \"header\"\nname = \"Host\"\nvalue = \"CANARY-short\"".to_string(),
            format!("type = \"bearer\"\nvalue = \"{CANARY}\\n\""),
            format!("type = \"bearer\"\nvalue = \"{CANARY}\"\nexpires_at = \"{CANARY}\""),
            format!("type = \"header\"\nname = \"{CANARY}\"\nvalue = \"short\""),
        ];
        for c in cases {
            let e = error_text(&c);
            assert!(
                !e.contains(CANARY) && !e.contains("CANARY-short"),
                "{c:?}: {e}"
            );
        }
    }

    #[test]
    fn debug_never_shows_the_value() {
        let t = load(&format!("type = \"bearer\"\nvalue = \"{CANARY}\"")).unwrap();
        for dbg in [format!("{:?}", t.credential), format!("{t:?}")] {
            assert!(!dbg.contains(CANARY), "{dbg}");
            assert!(dbg.contains("<hidden>"), "{dbg}");
        }
    }

    fn fp(credential: Option<&str>) -> String {
        let base =
            "[[target]]\nurl = \"https://x.test\"\nowner = true\nallowed_methods = [\"GET\"]\n";
        let body = match credential {
            Some(c) => format!("{base}[target.credential]\n{c}\n"),
            None => base.to_string(),
        };
        target_fingerprint(&load_targets(&body).unwrap().targets[0])
    }

    #[test]
    fn the_fingerprint_changes_only_with_a_credential_and_never_with_its_value() {
        let none = fp(None);
        let bearer = fp(Some("type = \"bearer\"\nvalue = \"AAAAAAAA\""));
        assert_ne!(none, bearer);
        // Value and expires_at are not authorization scope.
        assert_eq!(
            bearer,
            fp(Some(
                "type = \"bearer\"\nvalue = \"BBBBBBBB\"\nexpires_at = \"2999-01-01T00:00:00Z\""
            ))
        );
        assert_ne!(bearer, fp(Some("type = \"cookie\"\nvalue = \"AAAAAAAA\"")));
        let header = |name: &str| {
            fp(Some(&format!(
                "type = \"header\"\nname = \"{name}\"\nvalue = \"AAAAAAAA\""
            )))
        };
        assert_ne!(header("X-Api-Key"), header("X-Other-Key"));
        // HTTP names are case-insensitive.
        assert_eq!(header("X-Api-Key"), header("x-api-key"));
        // Golden: a credential target keeps this fingerprint.
        assert_eq!(bearer, "43d6840ab1be");
    }

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &Rfc3339).unwrap()
    }

    #[test]
    fn an_expired_credential_is_refused_with_the_date_and_without_the_value() {
        let t = load(&format!(
            "type = \"bearer\"\nvalue = \"{CANARY}\"\nexpires_at = \"2026-01-01T00:00:00Z\""
        ))
        .unwrap();
        let before = at("2025-12-31T23:59:59Z");
        let exact = at("2026-01-01T00:00:00Z");
        let after = at("2026-06-01T00:00:00Z");
        assert!(check_credential_fresh(&t, before).is_ok());
        for now in [exact, after] {
            let e = check_credential_fresh(&t, now).unwrap_err().to_string();
            assert!(e.contains("2026-01-01T00:00:00Z"), "{e}");
            assert!(e.contains("no request was sent"), "{e}");
            assert!(!e.contains(CANARY), "{e}");
        }
    }

    #[test]
    fn a_credential_without_expires_at_or_no_credential_never_expires() {
        let t = load(&format!("type = \"bearer\"\nvalue = \"{CANARY}\"")).unwrap();
        assert!(check_credential_fresh(&t, at("2999-01-01T00:00:00Z")).is_ok());
        let none = load_targets(NO_CREDENTIAL).unwrap().targets.remove(0);
        assert!(check_credential_fresh(&none, at("2999-01-01T00:00:00Z")).is_ok());
    }
}
