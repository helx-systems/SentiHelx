//! HTTP check runner.
//!
//! Sequential and blocking. DNS is resolved once (`resolve_target`) and pinned in the client;
//! no redirects, no environment proxy, body capped at 1 MB, TLS always verified.

use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use rand::distr::Alphanumeric;
use rand::RngExt;
use reqwest::blocking::Client;
use reqwest::header::HeaderValue;
use reqwest::{redirect, Method, Url};

use crate::config::{self, Catalog, Identity, IdentityType, Target, TestDef};
use crate::redact::{self, unescaped_layers, Layer, MASK};
use crate::types::{Finding, Status};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: u64 = 1024 * 1024;
/// A longer response value is not shown: a cut could leave half a secret, and masking it costs CPU.
const MAX_SHOWN_VALUE: usize = 8 * 1024;
const RATE_LIMITED: &str = "the target answered 429 (rate limit)";
const EVIL_ORIGIN: &str = "https://evil.example";
/// Checks that `dispatch` knows how to run; `config::load_catalog` rejects any other on enabled checks.
pub const CHECKS: [&str; 12] = [
    "csp_script_unsafe_inline",
    "csp_style_unsafe_inline",
    "cors_matrix",
    "auth_bypass_baseline",
    "idor_cross_identity",
    "cookie_flags",
    "cookie_samesite",
    "security_headers",
    "exposed_files",
    "methods_allow_dangerous",
    "methods_trace_enabled",
    "open_redirect_param",
];

/// Checks that do not take their path from a single `path`/`path_template` (`exposed_files` uses `path` as the base of
/// eleven probes plus a baseline): `[target.paths]` cannot replace them. A target's `base_path` does apply to them.
pub const NO_PATH_OVERRIDE: [&str; 1] = ["exposed_files"];

/// Checks that add their own query to the path: `[target.paths]` cannot give them one.
pub const NO_QUERY_OVERRIDE: [&str; 1] = ["open_redirect_param"];

/// Checks that read `path_template` (with `{id}`); all others read `path`. Single source of truth for which field
/// of the test a check consumes: used by `with_path_override`, `config::validate_path_overrides` and the plan.
pub const TEMPLATE_CHECKS: [&str; 1] = ["idor_cross_identity"];

/// Checks that cannot run without `[target.auth]`; `sentihelx checks` reports them as needing credentials.
pub const NEEDS_AUTH: [&str; 1] = ["idor_cross_identity"];

/// Checks that send `[target.credential]`: they read only headers, so the verdict is about the logged-in app and
/// no page body enters the report. A list of the ones that DO send (not of the ones that do not), so a check
/// added later does not receive the credential by omission. `auth_bypass_baseline` stays anonymous (with a session
/// its answer would be a false positive), `exposed_files` probes paths and `idor_cross_identity` brings its own two
/// identities.
pub const CREDENTIAL_CHECKS: [&str; 6] = [
    "csp_script_unsafe_inline",
    "csp_style_unsafe_inline",
    "cors_matrix",
    "cookie_flags",
    "cookie_samesite",
    "security_headers",
];

/// Whether the run would send `[target.credential]` from `t`, under the conditions the runner applies: a
/// credential exists, the check is enabled, in `CREDENTIAL_CHECKS`, its method is allowed and the path it would
/// request is accepted. The plan (`--dry-run` and the MCP `plan`) uses it, so it never promises what the run
/// does not do.
pub fn sends_credential(target: &Target, t: &TestDef) -> bool {
    let effective = with_path_override(target, t);
    target.credential.is_some()
        && t.enabled
        && CREDENTIAL_CHECKS.contains(&t.check.as_str())
        && config::method_allowed(target, &t.method)
        && effective
            .path
            .as_deref()
            .is_some_and(|p| target.planned_path(p).is_ok())
}

/// The evidence of a check that ran starts with `VULNERABLE` or `OK`; this is the only criterion.
pub fn is_vulnerable(evidence: &str) -> bool {
    evidence.starts_with("VULNERABLE")
}

#[derive(Debug)]
pub enum RunnerError {
    InvalidUrl { url: String, detail: String },
    Resolve { host: String, detail: String },
    NoAddress(String),
    Config(config::ConfigError),
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl { url, detail } => {
                write!(
                    f,
                    "invalid target URL '{}': {detail}",
                    redact::redact_urls(url)
                )
            }
            Self::Resolve { host, detail } => write!(f, "could not resolve '{host}': {detail}"),
            Self::NoAddress(host) => write!(f, "'{host}' did not resolve to any IP"),
            Self::Config(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RunnerError {}

impl From<config::ConfigError> for RunnerError {
    fn from(e: config::ConfigError) -> Self {
        Self::Config(e)
    }
}

/// Resolves DNS ONCE, takes one IP and validates it: the first, except for a name of this computer. `localhost` is
/// often both ::1 and 127.0.0.1 while the app listens on one of them, so the one that accepts a connection is taken.
/// No request leaves before that, and no other computer is contacted.
pub fn resolve_target(target: &Target) -> Result<SocketAddr, RunnerError> {
    let url = Url::parse(&target.url).map_err(|e| RunnerError::InvalidUrl {
        url: target.url.clone(),
        detail: e.to_string(),
    })?;
    let host = url.host_str().ok_or_else(|| RunnerError::InvalidUrl {
        url: target.url.clone(),
        detail: "no host".into(),
    })?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| RunnerError::InvalidUrl {
            url: target.url.clone(),
            detail: "no known port".into(),
        })?;
    let addr = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| RunnerError::Resolve {
                host: host.to_string(),
                detail: e.to_string(),
            })?
            .collect();
        pick_address(&addrs, target.allow_private)?
            .ok_or_else(|| RunnerError::NoAddress(host.to_string()))?
    };
    config::check_target_ip(addr.ip(), target.allow_private)?;
    Ok(addr)
}

/// The first address, or the one of this computer where the app listens; `None` without addresses.
fn pick_address(
    addrs: &[SocketAddr],
    allow_private: bool,
) -> Result<Option<SocketAddr>, config::ConfigError> {
    let Some(&first) = addrs.first() else {
        return Ok(None);
    };
    // Before the probe: without `allow_private` nothing connects, not even to this computer.
    config::check_target_ip(first.ip(), allow_private)?;
    Ok(Some(listening_loopback(addrs).unwrap_or(first)))
}

/// The first of several addresses of this computer that accepts a connection; `None` for any other host.
fn listening_loopback(addrs: &[SocketAddr]) -> Option<SocketAddr> {
    if addrs.len() < 2 || !addrs.iter().all(|a| a.ip().is_loopback()) {
        return None;
    }
    let answers = |a: &&SocketAddr| {
        std::net::TcpStream::connect_timeout(a, Duration::from_millis(500)).is_ok()
    };
    addrs.iter().find(answers).copied()
}

/// One finding per catalog check, in order. `on_finding` is invoked once per check, in order, right
/// when it finishes (including those left unrun or timed out): this is the live progress.
///
/// IP change mid-run: there is no test with a fake resolver because the guarantee is structural.
/// `addr` comes from `resolve_target` and `run` receives neither a name nor a resolver, so it cannot re-resolve.
/// If this signature ever takes something that resolves, that decision must be reopened.
#[cfg(test)]
pub fn run(
    catalog: &Catalog,
    target: &Target,
    addr: SocketAddr,
    now_rfc3339: &str,
    on_finding: &mut dyn FnMut(&Finding),
) -> Vec<Finding> {
    run_with_timeout(
        catalog,
        target,
        addr,
        now_rfc3339,
        REQUEST_TIMEOUT,
        on_finding,
    )
}

pub fn run_with_timeout(
    catalog: &Catalog,
    target: &Target,
    addr: SocketAddr,
    now: &str,
    timeout: Duration,
    on_finding: &mut dyn FnMut(&Finding),
) -> Vec<Finding> {
    let ctx = Ctx::new(target, addr, timeout);
    let secrets = secrets(target);
    catalog
        .tests
        .iter()
        .enumerate()
        .map(|(order, t)| {
            let mut log = Log {
                credential: CREDENTIAL_CHECKS.contains(&t.check.as_str()),
                ..Log::default()
            };
            let result = if crate::is_interrupted() {
                Err(Stop::NotRun("interrupted by Ctrl+C".into()))
            } else if !t.enabled {
                Err(Stop::NotRun(t.reason.clone().unwrap_or_default()))
            } else if !config::method_allowed(target, &t.method) {
                Err(Stop::NotRun(format!("method not allowed: this check sends {}, and allowed_methods in targets.toml does not list it. The owner can add it there", t.method)))
            } else {
                match &ctx {
                    Ok(c) => {
                        let result = c.dispatch(&with_path_override(target, t), now, &mut log);
                        c.unless_down(result, &mut log)
                    }
                    Err(msg) => Err(Stop::NotRun(msg.clone())),
                }
            };
            let finding = finish(t, order, result, log, &secrets);
            on_finding(&finding);
            finding
        })
        .collect()
}

/// `t` with the `[target.paths]` path instead of the catalog's, in the field its check reads
/// (`TEMPLATE_CHECKS`: `path_template`; the others: `path`); `Cow::Borrowed` if the target does not replace it. Nothing else of the check changes.
pub fn with_path_override<'a>(target: &Target, t: &'a TestDef) -> Cow<'a, TestDef> {
    let Some(path) = target.paths.get(&t.id) else {
        return Cow::Borrowed(t);
    };
    let mut o = t.clone();
    if TEMPLATE_CHECKS.contains(&t.check.as_str()) {
        o.path_template = Some(path.clone());
    } else {
        o.path = Some(path.clone());
    }
    Cow::Owned(o)
}

/// The parts of a declared credential that a target may repeat on their own: the whole value, each `n=v` pair of a
/// `a=1; b=2` value and each `v` of 8 or more characters. A short `v` is only masked as a pair. How they may come
/// written is `pre_scrub`'s business.
fn secrets(target: &Target) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut values: Vec<&str> = target
        .auth
        .iter()
        .flat_map(|a| [&a.identity_a, &a.identity_b])
        .map(|i| i.value.as_str())
        .collect();
    if let Some(c) = &target.credential {
        values.push(&c.value);
        // `Basic <token>`: the target may echo the token without its scheme.
        values.extend(
            c.value
                .split_once(' ')
                .map(|(_, token)| token)
                .filter(|token| token.chars().count() >= 8),
        );
    }
    for value in values {
        out.push(value.to_owned());
        for pair in value.split(';').map(str::trim) {
            if let Some((_, v)) = pair.split_once('=').filter(|(_, v)| !v.is_empty()) {
                out.push(pair.to_owned());
                if v.chars().count() >= 8 {
                    out.push(v.to_owned());
                }
            }
        }
    }
    out.retain(|s| !s.is_empty());
    out.sort_unstable();
    out.dedup();
    out
}

/// Last barrier: even if the target repeats a credential in plain text, it does not reach the Finding.
fn scrub(text: &str, secrets: &[String]) -> String {
    let out = redact::strip_ansi(text);
    pre_scrub(&out, secrets)
}

/// Replaces the declared credentials in raw text. It runs before the heuristic masking: that one can
/// cover only the prefix of a credential (`ghp_` + 36 characters of a longer value), and the literal would
/// no longer be found afterwards, leaving its tail readable.
/// A target may recase or escape what it echoes, so each value is looked for, as declared and with its own escapes
/// undone, in the text as written and under each layer of escapes.
// shortcut: base64 copies are not found; decode them too if a target is seen echoing one.
fn pre_scrub(text: &str, secrets: &[String]) -> String {
    let layers = unescaped_layers(text);
    let mut hits: Vec<(usize, usize)> = Vec::new();
    for secret in secrets {
        let forms = unescaped_layers(secret);
        for (depth, needle) in forms.iter().map(|form| &form.bytes).enumerate() {
            for Layer { bytes, origin } in &layers {
                hits.extend(
                    bytes
                        .windows(needle.len())
                        .enumerate()
                        // The first byte rules out most of them, and a hostile response has many.
                        .filter(|(_, window)| window[0] == needle[0] && window == needle)
                        .map(|(at, _)| (origin[at].0, origin[at + needle.len() - 1].1))
                        // A value left short once its own escapes are undone would mask ordinary text.
                        .filter(|(start, end)| {
                            depth == 0 || needle.len() >= 8 || end - start >= secret.len()
                        }),
                );
            }
        }
    }
    hits.sort_unstable();
    let mut out = String::new();
    let mut done = 0;
    let mut hits = hits.into_iter().peekable();
    while let Some((mut start, mut end)) = hits.next() {
        while let Some((_, next)) = hits.next_if(|(next, _)| *next < end) {
            end = end.max(next);
        }
        // An escaped byte of the value can equal part of a character.
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        while !text.is_char_boundary(end) {
            end += 1;
        }
        out.push_str(&text[done..start]);
        out.push_str(MASK);
        done = end;
    }
    out.push_str(&text[done..]);
    out
}

fn finish(
    t: &TestDef,
    order: usize,
    result: Result<String, Stop>,
    log: Log,
    secrets: &[String],
) -> Finding {
    let (status, verdict) = match result {
        Ok(ev) => (Status::Ran, ev),
        Err(Stop::NotRun(r)) => (Status::NotRun(scrub(&r, secrets)), String::new()),
        Err(Stop::TimedOut(r)) => (Status::TimedOut(scrub(&r, secrets)), String::new()),
        Err(Stop::Degraded(r)) => (Status::Degraded(scrub(&r, secrets)), String::new()),
    };
    let mut evidence = verdict;
    for n in &log.notes {
        if !evidence.is_empty() {
            evidence.push_str(" | ");
        }
        evidence.push_str(n);
    }
    // A redirect note can echo a random probe back (`Location: /sentihelx-<nonce>/`): the same scan
    // twice must give the same evidence, so the probe is written as a fixed word.
    for p in &log.probes {
        evidence = evidence.replace(p.as_str(), PROBE_SHOWN);
    }
    let mut issues = Vec::new();
    if status == Status::Ran && is_vulnerable(&evidence) {
        issues = log.issues;
        issues.sort();
        issues.dedup();
    }
    // The first word is ours and decides the gate: a declared value found inside it must not mask it.
    let word = ["VULNERABLE", "OK"]
        .into_iter()
        .find(|w| evidence.starts_with(w));
    let (marker, detail) = evidence.split_at(word.map_or(0, str::len));
    Finding {
        id: format!("{}#1", t.id),
        test_id: t.id.clone(),
        category: t.category.clone(),
        severity: t.severity,
        order,
        status,
        request: scrub(&log.request, secrets),
        response: scrub(&log.response, secrets),
        evidence: format!("{marker}{}", scrub(detail, secrets)),
        impact: t.impact.clone(),
        fix: t.fix.clone(),
        limits: t.limits.clone(),
        manual_check: t.manual_check.clone(),
        reference: t.reference.clone(),
        authenticated: log.authenticated,
        issues,
        partial: log.partial,
    }
}

/// Why a check did not reach a verdict.
enum Stop {
    NotRun(String),
    TimedOut(String),
    Degraded(String),
}

impl Stop {
    fn reason(&self) -> &str {
        match self {
            Stop::NotRun(m) | Stop::TimedOut(m) | Stop::Degraded(m) => m,
        }
    }

    fn status(&self) -> Status {
        let reason = self.reason().to_string();
        match self {
            Stop::NotRun(_) => Status::NotRun(reason),
            Stop::TimedOut(_) => Status::TimedOut(reason),
            Stop::Degraded(_) => Status::Degraded(reason),
        }
    }
}

#[derive(Default)]
struct Log {
    request: String,
    response: String,
    notes: Vec<String>,
    /// Keys of the problems the check found (`Finding.issues`).
    issues: Vec<String>,
    /// The first path that answered 500 since the app was last seen to work (see `app_answers`).
    broke: Option<String>,
    /// What the check could not judge (`Finding.partial`).
    partial: Option<Status>,
    /// The error status of the page the check judges, if it answered one (see `dispatch`).
    error_page: Option<u16>,
    /// Random values the check sent; `finish` writes them as `PROBE_SHOWN` in the evidence.
    probes: Vec<String>,
    /// The check is in `CREDENTIAL_CHECKS`: its requests may carry `[target.credential]`.
    credential: bool,
    /// A request of the check did carry it (`Finding.authenticated`).
    authenticated: bool,
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    /// The time limit ran out while the body was still arriving: `body` is only its start.
    cut: bool,
}

impl Log {
    /// A 403 to a request that carried the credential may be the credential, not only a wall.
    fn credential_hint(&self, status: u16) -> &'static str {
        if self.authenticated && status == 403 {
            ". The [target.credential] that was sent may also be rejected or expired"
        } else {
            ""
        }
    }

    fn judged_page(&mut self, status: u16) {
        self.error_page = (status >= 400).then_some(status);
    }

    fn issue(&mut self, key: impl Into<String>) {
        self.issues.push(key.into());
    }

    /// A probe without an answer outweighs a part that was not to be judged: it makes the run incomplete.
    fn partial(&mut self, status: Status) {
        if !matches!(status, Status::NotRun(_)) || self.partial.is_none() {
            self.partial = Some(status);
        }
    }
}

impl Resp {
    fn header<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        self.headers_named(name).next()
    }

    fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn is_2xx(&self) -> bool {
        (200..300).contains(&self.status)
    }

    fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }
}

fn build_client(
    host: &str,
    addr: SocketAddr,
    timeout: Duration,
    ca: &[reqwest::Certificate],
) -> Result<Client, String> {
    // The target's `ca_file` is added to the built-in roots; verification itself has no switch.
    ca.iter()
        .cloned()
        .fold(Client::builder(), |b, c| b.add_root_certificate(c))
        .resolve(host, addr)
        // Never follow: reqwest would drop only `Authorization` and `Cookie` on a cross-host hop, so a
        // `type = "header"` credential (X-Api-Key) would travel to the other host. If this ever changes, so does
        // the credential's scope.
        .redirect(redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| format!("HTTP client cannot be built: {}", e.without_url()))
}

fn net_err(e: reqwest::Error) -> Stop {
    if e.is_timeout() {
        Stop::TimedOut("the request timed out".into())
    } else {
        // Degraded, not NotRun: a probe lost mid-scan must not let the CI gate pass.
        let e = e.without_url();
        let cause = std::iter::successors(std::error::Error::source(&e), |e| e.source()).last();
        let refused = cause
            .and_then(|c| c.downcast_ref::<std::io::Error>())
            .is_some_and(|c| c.kind() == std::io::ErrorKind::ConnectionRefused);
        // What the TLS library says of the certificate, and nothing else of the chain.
        let certificate = cause
            .map(|c| c.to_string())
            .filter(|c| c.contains("certificate"));
        Stop::Degraded(if refused {
            "network error: connection refused, nothing is listening on that port. Start the app, or check the address and the port".into()
        } else if let Some(why) = certificate {
            format!("network error: the certificate of the target is not trusted ({why}). If a private authority signed it, set ca_file in targets.toml")
        } else {
            format!("network error: {e}")
        })
    }
}

/// The credential as a header value, marked sensitive so nothing that prints the request with Debug shows it.
fn sensitive_value(v: &str) -> Result<HeaderValue, Stop> {
    let mut value = HeaderValue::from_str(v)
        .map_err(|_| Stop::NotRun("the credential is not a valid header value".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// A request with the body read bounded by `Read::take` (does not trust Content-Length) and by `limit`.
fn fetch(
    client: &Client,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    credential: Option<&(String, String)>,
    limit: Duration,
) -> Result<Resp, Stop> {
    let m = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| Stop::NotRun(format!("invalid HTTP method '{method}'")))?;
    let mut rb = client.request(m, url);
    for (k, v) in headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some((k, v)) = credential {
        rb = rb.header(k.as_str(), sensitive_value(v)?);
    }
    let started = Instant::now();
    let resp = rb.send().map_err(net_err)?;
    let status = resp.status().as_u16();
    let resp_headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    // The client's timeout is per read, so a body that drips would never end: `limit` bounds the whole request.
    // shortcut: a read already waiting can add one more timeout; a deadline per read if that matters.
    let mut reader = resp.take(MAX_BODY);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut cut = false;
    while !cut {
        let n = reader.read(&mut chunk).map_err(|e| {
            let timed_out = e.kind() == std::io::ErrorKind::TimedOut
                || e.get_ref()
                    .and_then(|i| i.downcast_ref::<reqwest::Error>())
                    .is_some_and(reqwest::Error::is_timeout);
            if timed_out {
                Stop::TimedOut("reading the body timed out".into())
            } else {
                Stop::Degraded(format!("error reading the body: {e}"))
            }
        })?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        cut = started.elapsed() >= limit && (buf.len() as u64) < MAX_BODY;
    }
    Ok(Resp {
        status,
        headers: resp_headers,
        body: String::from_utf8_lossy(&buf).into_owned(),
        cut,
    })
}

struct Ctx<'a> {
    client: Client,
    /// Time limit of one request, body included.
    timeout: Duration,
    origin: String,
    target: &'a Target,
    /// Declared credentials, replaced before the heuristic masking (see `pre_scrub`).
    secrets: Vec<String>,
}

/// CSP3 directive chains per context: the first present one wins (the most specific).
const CSP_SCRIPT_ELEM: &[&str] = &["script-src-elem", "script-src", "default-src"];
const CSP_SCRIPT_ATTR: &[&str] = &["script-src-attr", "script-src", "default-src"];
const CSP_SCRIPT_EVAL: &[&str] = &["script-src", "default-src"];
const CSP_STYLE_ELEM: &[&str] = &["style-src-elem", "style-src", "default-src"];

/// Values of the first occurrence of `name` in the policy (CSP ignores repeats).
fn csp_directive<'a>(policy: &'a str, name: &str) -> Option<Vec<&'a str>> {
    policy.split(';').find_map(|d| {
        let mut parts = d.split_whitespace();
        parts
            .next()?
            .eq_ignore_ascii_case(name)
            .then(|| parts.collect())
    })
}

/// Full `'nonce-<b64>'` or `'sha256|384|512-<b64>'`: base64 of 1 or more characters and up to 2 `=`.
fn csp_is_nonce_or_hash(v: &str) -> bool {
    let Some(inner) = v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) else {
        return false;
    };
    let Some((prefix, b64)) = inner.split_once('-') else {
        return false;
    };
    let prefix = prefix.to_ascii_lowercase();
    if !matches!(prefix.as_str(), "nonce" | "sha256" | "sha384" | "sha512") {
        return false;
    }
    let body = b64.trim_end_matches('=');
    b64.len() - body.len() <= 2
        && !body.is_empty()
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+/_-".contains(&c))
}

/// The source of a script directive that admits any host, if there is one.
fn csp_any_source<'a>(values: &[&'a str]) -> Option<&'a str> {
    if values
        .iter()
        .any(|v| v.eq_ignore_ascii_case("'strict-dynamic'"))
    {
        return None;
    }
    values.iter().copied().find(|v| {
        csp_any_host(v)
            || ["http:", "https:", "data:"]
                .iter()
                .any(|any| v.eq_ignore_ascii_case(any))
    })
}

/// Whether the host of a source is `*`, whatever scheme, port or path it spells (`https://*:443`).
fn csp_any_host(source: &str) -> bool {
    let rest = source.split_once("://").map_or(source, |(_, rest)| rest);
    rest.split([':', '/']).next() == Some("*")
}

/// Does this directive allow `kind`? A valid nonce/hash overrides `'unsafe-inline'` (CSP3), also in
/// styles; `'strict-dynamic'` overrides it only in scripts.
fn csp_permits(values: &[&str], kind: &str, script: bool) -> bool {
    if !values.iter().any(|v| v.eq_ignore_ascii_case(kind)) {
        return false;
    }
    let suppressed = kind == "'unsafe-inline'"
        && values.iter().any(|v| {
            csp_is_nonce_or_hash(v) || (script && v.eq_ignore_ascii_case("'strict-dynamic'"))
        });
    !suppressed
}

impl<'a> Ctx<'a> {
    fn new(target: &'a Target, addr: SocketAddr, timeout: Duration) -> Result<Self, String> {
        let url = Url::parse(&target.url).map_err(|e| format!("invalid target URL: {e}"))?;
        let host = url.host_str().ok_or("target URL has no host")?.to_string();
        let ca = target.ca_file.as_ref().map_or(&[][..], |c| &c.certs);
        Ok(Self {
            client: build_client(&host, addr, timeout, ca)?,
            timeout,
            origin: url.origin().ascii_serialization(),
            target,
            secrets: secrets(target),
        })
    }

    /// Sends a request, records it redacted and stops on 429, 502, 503, 504 or 520 to 530. The response body never enters the
    /// `Finding`: it can hold personal data or secrets; checks read it in memory from the returned `Resp`.
    fn exec(
        &self,
        log: &mut Log,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
    ) -> Result<Resp, Stop> {
        let r = self.exec_any(log, method, path, headers)??;
        if r.cut {
            return Err(Stop::TimedOut("reading the body timed out".into()));
        }
        Ok(r)
    }

    /// `exec` for a check that goes on when one request gets no answer: the inner error is that of the request
    /// itself (network, timeout), the outer one stops the check. The body may be `cut`.
    fn exec_any(
        &self,
        log: &mut Log,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
    ) -> Result<Result<Resp, Stop>, Stop> {
        // Per-request too: a multi-probe check must not keep sending after the first Ctrl+C.
        if crate::is_interrupted() {
            return Err(Stop::NotRun("interrupted by Ctrl+C".into()));
        }
        let asked = path;
        // The one place the `base_path` prefix is added, so no check, probe or baseline can skip it.
        let path = self
            .target
            .request_path(path)
            .map_err(|msg| Stop::NotRun(msg.into()))?;
        if let Some(msg) = config::path_origin_error(&self.origin, &path) {
            return Err(Stop::NotRun(msg));
        }
        let url = format!("{}{}", self.origin, path);
        // Added after the origin check above, so it only ever goes to the target's own origin.
        let credential = self.credential_header(log, &headers);
        let mut shown = header_lines(&headers, &self.secrets);
        if let Some((name, _)) = &credential {
            // Written as the mask whatever the header is called: the name is the operator's choice.
            if !shown.is_empty() {
                shown.push('\n');
            }
            shown.push_str(&format!("{name}: {MASK}"));
        }
        log.request.push_str(&format!(
            "{} {}\n{}\n\n",
            method.to_ascii_uppercase(),
            redact::mask_secrets(&pre_scrub(&url, &self.secrets)),
            shown
        ));
        let sent = fetch(
            &self.client,
            method,
            &url,
            &headers,
            credential.as_ref(),
            self.timeout,
        );
        let resp = match sent {
            Ok(resp) => resp,
            Err(stop) => return Ok(Err(stop)),
        };
        // Marked only once the target answered: a refused connection carried nothing.
        log.authenticated |= credential.is_some();
        log.response.push_str(&format!(
            "HTTP {}\n{}\n\n(body omitted, {} bytes)\n\n",
            resp.status,
            header_lines(&resp.headers, &self.secrets),
            resp.body.len()
        ));
        if (300..400).contains(&resp.status) {
            let loc = resp.header("location").unwrap_or("(no Location)");
            log.notes.push(format!(
                "redirect {} not followed, Location: {}",
                resp.status,
                redact::mask_secrets(&pre_scrub(
                    &redact::strip_ansi(&shown_value(loc)),
                    &self.secrets
                ))
            ));
        }
        if resp.status == 500 {
            log.broke.get_or_insert_with(|| asked.to_string());
        }
        if resp.status == 429 {
            return Err(Stop::Degraded(RATE_LIMITED.into()));
        }
        // A gateway error page is not the app: judging it would report its findings as fixed.
        // 520 to 530 are Cloudflare's own pages for an origin it could not reach.
        if matches!(resp.status, 502..=504 | 520..=530) {
            return Err(Stop::Degraded(format!(
                "the target answered {}",
                resp.status
            )));
        }
        // Only when the request carried the credential: a 401 to an anonymous check is that check's result.
        // A 403 is not this: it can be the finding.
        if credential.is_some() && resp.status == 401 {
            return Err(Stop::Degraded("credential rejected (401)".into()));
        }
        Ok(Ok(resp))
    }

    /// Whether `r` redirects to another origin, which the scan is not allowed to follow.
    fn leaves_origin(&self, r: &Resp) -> bool {
        r.is_redirect()
            && r.header("location").is_some_and(|location| {
                Url::parse(&self.origin)
                    .and_then(|base| base.join(location))
                    .is_ok_and(|to| to.origin().ascii_serialization() != self.origin)
            })
    }

    /// The path sent for `path` and the one `r`, its answer, redirects to on the same origin.
    fn local_redirect(&self, path: &str, r: &Resp) -> Option<(String, String)> {
        let sent = self.target.request_path(path).ok()?;
        let location = r.header("location").filter(|_| r.is_redirect())?;
        let from = Url::parse(&format!("{}{sent}", self.origin)).ok()?;
        let to = from.join(location).ok()?;
        (to.origin() == from.origin()).then(|| (from.path().to_string(), to.path().to_string()))
    }

    /// An error status that a second, unrelated page answers too is the whole site's answer (an access wall, a
    /// broken or missing deploy): the check cannot see the app. `path` is the one that answered `status`. The second
    /// page is `/`, or the target's own path of the headers check, for an app with no page there; its status is returned
    /// when it was asked.
    fn site_wide(
        &self,
        log: &mut Log,
        path: &str,
        status: u16,
        headers: Vec<(String, String)>,
    ) -> Result<Option<u16>, Stop> {
        if status < 400 {
            return Ok(None);
        }
        self.needs_get(path, status)?;
        if status == 500 {
            let home = self.app_answers(log, path)?.status;
            return Ok((!self.is_home(path)).then_some(home));
        }
        let other = if self.is_home(path) {
            random_page(log)
        } else {
            self.home().to_string()
        };
        let second = self.exec(log, "GET", &other, headers)?.status;
        if second == status {
            if matches!(status, 404 | 410) {
                return Err(Stop::NotRun(format!(
                    "the whole site answers {status}: no page probed exists, so it may be down or not deployed. If the app has no page at /, set [target.paths] headers-security-basic to a path that answers"
                )));
            }
            return Err(Stop::NotRun(format!(
                "the whole site answers {status}, so the check cannot see the app: scan an environment without the access wall or the error{}",
                log.credential_hint(status)
            )));
        }
        Ok((!self.is_home(path)).then_some(second))
    }

    fn needs_get(&self, path: &str, status: u16) -> Result<(), Stop> {
        if config::method_allowed(self.target, "GET") {
            return Ok(());
        }
        Err(Stop::NotRun(format!(
            "{path} answered {status} and GET is not in allowed_methods, so whether the whole site does cannot be told: allow it"
        )))
    }

    /// The home page of the target: `/`, or its own path of the headers check.
    fn home(&self) -> &str {
        self.target
            .paths
            .get("headers-security-basic")
            .map_or("/", String::as_str)
    }

    fn is_home(&self, path: &str) -> bool {
        let route = |p: &str| {
            let route = p.split('?').next().unwrap_or(p);
            route.trim_end_matches('/').to_string()
        };
        route(path) == route(self.home())
    }

    /// Asked when `path` answered 500, which alone is an answer of the app: one route can fail, and many apps answer 500
    /// to any route or method they do not know. The app is down if a GET of its home page answers 500 too and, when
    /// `path` is the home page, so does a random one. Without an `Origin`: a CORS allowlist may refuse one with a 500 on
    /// every route. Returns the home page.
    fn app_answers(&self, log: &mut Log, path: &str) -> Result<Resp, Stop> {
        let is_home = self.is_home(path);
        let home = self.exec(log, "GET", self.home(), vec![])?;
        if home.status == 500 {
            let random = random_page(log);
            if !is_home || self.exec(log, "GET", &random, vec![])?.status == 500 {
                return Err(Stop::Degraded(
                    "the whole site answers 500: the app is broken, or broke during the scan. Fix it or restart it, then scan again. If the app has no page at /, set [target.paths] headers-security-basic to a path that answers".into(),
                ));
            }
        }
        // Settled up to here: only a later 500 asks again.
        log.broke = None;
        Ok(home)
    }

    /// The home page, if it shows that the app works: then the server error that the control request to `path` got is how
    /// this app says no, as a 404 is for others.
    fn control_refused(&self, log: &mut Log, path: &str, status: u16) -> Result<Resp, Stop> {
        self.needs_get(path, status)?;
        let notes = log.notes.len();
        let home = self.app_answers(log, path)?;
        // Its redirect, if any, says nothing about the check.
        log.notes.truncate(notes);
        // A 500 here is a broken home page of an app that works.
        if home.status > 500 {
            return Err(Stop::NotRun(format!(
                "{path} answered {status} and the home page {}, so whether the app works cannot be told: check the server log",
                home.status
            )));
        }
        Ok(home)
    }

    /// Asked before a refusal counts as `OK`: an app whose database is down can still answer 401 or 403 from its router.
    /// Any other answer of the home page will do, a 404 too: an API may have none.
    fn refusal_counts(&self, log: &mut Log, path: &str, status: u16) -> Result<(), Stop> {
        if self.is_home(path) {
            return Ok(());
        }
        self.needs_get(path, status)?;
        let notes = log.notes.len();
        let home = self.exec(log, "GET", self.home(), vec![]);
        // Its redirect, if any, says nothing about the check.
        log.notes.truncate(notes);
        match home {
            Ok(home) if home.status >= 500 => Err(broken_home(path, status, home.status)),
            // A rate limit does not say that the app is broken.
            Err(Stop::Degraded(why)) if why == RATE_LIMITED => Ok(()),
            Err(stop) => Err(stop),
            Ok(_) => {
                // Settled up to here, as in `app_answers`.
                log.broke = None;
                Ok(())
            }
        }
    }

    /// Asked when what the check saw (`seen`) rests on a refusal that came after an answer: a firewall that starts to
    /// block between the two, or an app that breaks, gives the same pair. Then `path`, served before, is refused too.
    fn still_served(
        &self,
        log: &mut Log,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
        seen: &str,
    ) -> Result<(), Stop> {
        let notes = log.notes.len();
        let again = self.exec(log, method, path, headers);
        log.notes.truncate(notes);
        let again = again?;
        if again.is_2xx() {
            return Ok(());
        }
        Err(started_to_refuse(seen, again.status))
    }

    /// An app that broke, maybe halfway through the scan, leaves the check as incomplete as a 502 does, whatever it made
    /// of its other answers.
    fn unless_down(&self, result: Result<String, Stop>, log: &mut Log) -> Result<String, Stop> {
        let Some(path) = log.broke.take() else {
            return result;
        };
        if matches!(result, Err(Stop::Degraded(_) | Stop::TimedOut(_)))
            || !config::method_allowed(self.target, "GET")
        {
            return result;
        }
        let notes = log.notes.len();
        let answer = self.app_answers(log, &path);
        // Its redirect, if any, says nothing about the check.
        log.notes.truncate(notes);
        let Err(stop @ (Stop::Degraded(_) | Stop::TimedOut(_))) = answer else {
            return result;
        };
        match result {
            Ok(verdict) if is_vulnerable(&verdict) => {
                log.partial(stop.status());
                Ok(verdict)
            }
            _ => Err(stop),
        }
    }

    /// `site_wide` for a check about to say `OK`: a home page that answers another error does not show the app
    /// either (nginx with no files: 403 at `/`, 404 elsewhere; a firewall that starts to block halfway).
    fn app_seen(
        &self,
        log: &mut Log,
        path: &str,
        status: u16,
        headers: Vec<(String, String)>,
    ) -> Result<(), Stop> {
        match self.site_wide(log, path, status, headers)? {
            Some(home) if home >= 500 => Err(broken_home(path, status, home)),
            Some(second) if second >= 400 => Err(Stop::NotRun(format!(
                "{path} answered {status} and the home page {second}, so no page of the app was seen: it may be down, not deployed or blocking the scan. If the app has no page at /, set [target.paths] headers-security-basic to a path that answers{}",
                log.credential_hint(second)
            ))),
            _ => Ok(()),
        }
    }

    /// The header `[target.credential]` travels in, for a check in `CREDENTIAL_CHECKS`. A header of the same
    /// name already set by the check wins (cors sets `Origin`), so nothing is sent twice.
    fn credential_header(
        &self,
        log: &Log,
        headers: &[(String, String)],
    ) -> Option<(String, String)> {
        if !log.credential {
            return None;
        }
        let (name, value) = self.target.credential.as_ref()?.header();
        let taken = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(&name));
        (!taken).then_some((name, value))
    }

    fn dispatch(&self, t: &TestDef, now: &str, log: &mut Log) -> Result<String, Stop> {
        let verdict = match t.check.as_str() {
            "csp_script_unsafe_inline" => self.csp(t, log, true),
            "csp_style_unsafe_inline" => self.csp(t, log, false),
            "cors_matrix" => self.cors(t, log),
            "auth_bypass_baseline" => self.auth_bypass(t, log),
            "idor_cross_identity" => self.idor(t, now, log),
            "cookie_flags" => self.cookie_flags(t, now, log),
            "cookie_samesite" => self.cookie_samesite(t, now, log),
            "security_headers" => self.security_headers(t, log),
            "exposed_files" => self.exposed_files(t, log),
            "methods_allow_dangerous" => self.methods_allow_dangerous(t, log),
            "methods_trace_enabled" => self.methods_trace_enabled(t, log),
            "open_redirect_param" => self.open_redirect_param(t, log),
            _ => Err(Stop::NotRun("unknown check".into())),
        }?;
        // Set by the checks that judge the page itself: on an error page only a finding says something about the
        // app, and the problems it lacks were not seen to be fixed.
        let Some(status) = log.error_page else {
            return Ok(verdict);
        };
        let why = format!(
            "the path answered {status}, and an error page does not tell that the app is fine: point [target.paths] {} at a page of the app{}",
            t.id,
            log.credential_hint(status)
        );
        if is_vulnerable(&verdict) {
            log.partial(Status::NotRun(why));
            Ok(verdict)
        } else {
            Err(Stop::NotRun(why))
        }
    }

    /// One check per test: `exec` records the request in each one's `Log`, so each check makes its
    /// own GET.
    // ponytail: two GET / per run (script and style); ceiling: 1 extra request. Improvement: cache Resp in Ctx.
    fn csp(&self, t: &TestDef, log: &mut Log, script: bool) -> Result<String, Stop> {
        let path = path_of(t)?;
        let r = self.exec(log, &t.method, path, vec![])?;
        if r.is_redirect() {
            return Err(redirect_not_run(path, r.status));
        }
        log.judged_page(r.status);
        if !matches!(r.status, 404 | 410) {
            self.site_wide(log, path, r.status, vec![])?;
        }
        let policies: Vec<&str> = r
            .headers_named("content-security-policy")
            .flat_map(|v| v.split(','))
            .collect();
        if policies.is_empty() {
            if !script {
                // Not the same as a CSP that forbids inline styles: nothing was judged.
                log.partial(Status::NotRun("no Content-Security-Policy".into()));
                return Ok("OK: no CSP, covered by headers-csp-script-unsafe".into());
            }
            // Nothing is restricted: every key of this check, so a weak CSP added later brings none that is new.
            for key in [
                "missing",
                "unrestricted",
                "inline",
                "inline-attr",
                "eval",
                "any-source",
            ] {
                log.issue(key);
            }
            return Ok("VULNERABLE: Content-Security-Policy header is missing".into());
        }
        // Per capability (inline in elements, inline in attributes, eval) the first present directive
        // of its chain wins; with several headers the browser applies all of them, so the
        // capability exists only if ALL policies allow it (one without an applicable directive
        // allows it). `style-src-attr` is not evaluated. Every capability is judged: a new one must show
        // as a new key even when another was already open.
        let caps: &[(&str, &[&str], &str)] = if script {
            &[
                ("'unsafe-inline'", CSP_SCRIPT_ELEM, "inline"),
                ("'unsafe-inline'", CSP_SCRIPT_ATTR, "inline-attr"),
                ("'unsafe-eval'", CSP_SCRIPT_EVAL, "eval"),
            ]
        } else {
            &[("'unsafe-inline'", CSP_STYLE_ELEM, "inline")]
        };
        let mut problems: Vec<String> = Vec::new();
        for (kind, chain, key) in caps {
            let governing: Vec<Option<(&str, Vec<&str>)>> = policies
                .iter()
                .map(|p| {
                    chain
                        .iter()
                        .find_map(|name| csp_directive(p, name).map(|v| (*name, v)))
                })
                .collect();
            let Some((name, _)) = governing.iter().flatten().next() else {
                log.issue("unrestricted");
                log.issue(*key);
                // Without a directive for script elements, a script can also come from anywhere.
                if script && *chain == CSP_SCRIPT_ELEM {
                    log.issue("any-source");
                }
                problems.push(if script {
                    "the CSP does not restrict scripts (no script-src or default-src)".into()
                } else {
                    "the CSP does not restrict styles (no style-src-elem, style-src or default-src)"
                        .into()
                });
                continue;
            };
            if governing
                .iter()
                .all(|g| g.as_ref().is_none_or(|(_, v)| csp_permits(v, kind, script)))
            {
                log.issue(*key);
                problems.push(format!("{name} allows {kind}"));
            }
        }
        // `*` or a bare scheme lets a script come from anywhere; 'strict-dynamic' makes the browser ignore them.
        if script {
            let open: Vec<_> = policies
                .iter()
                .map(|p| {
                    CSP_SCRIPT_ELEM
                        .iter()
                        .find_map(|name| csp_directive(p, name).map(|v| (*name, v)))
                        .map(|(name, v)| (name, csp_any_source(&v)))
                })
                .collect();
            if open.iter().flatten().all(|(_, source)| source.is_some()) {
                if let Some((name, Some(source))) = open.iter().flatten().next() {
                    log.issue("any-source");
                    problems.push(format!(
                        "{name} allows {source}, so a script can come from anywhere"
                    ));
                }
            }
        }
        if !problems.is_empty() {
            // Two capabilities under one directive read the same: said once.
            let mut said: Vec<String> = Vec::new();
            for p in problems {
                if !said.contains(&p) {
                    said.push(p);
                }
            }
            return Ok(format!("VULNERABLE: {}", said.join("; ")));
        }
        let (own, kinds): (&str, &[&str]) = if script {
            ("script-src", &["'unsafe-inline'", "'unsafe-eval'"])
        } else {
            ("style-src", &["'unsafe-inline'"])
        };
        Ok(format!(
            "OK: the CSP does not allow {} in {own}/default-src",
            kinds.join(" or ")
        ))
    }

    fn cors(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let path = path_of(t)?;
        let ask = |log: &mut Log, method: &str, origin: &str| {
            let mut headers = vec![("Origin".into(), origin.to_string())];
            if method != "GET" {
                headers.push(("Access-Control-Request-Method".into(), "GET".into()));
            }
            self.exec(log, method, path, headers)
        };
        let host = Url::parse(&self.origin)
            .ok()
            .and_then(|url| url.domain().map(str::to_string));
        let port = self
            .origin
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or(String::new(), |(_, port)| format!(":{port}"));
        // Lookalikes of the own host: what an `endsWith(host)` or `startsWith(origin)` allowlist lets in. An IP has
        // none that a browser accepts, and a port before `.evil.example` would not be a valid origin either.
        let suffix = host.as_ref().map(|h| format!("https://evil{h}{port}"));
        let prefix = host.as_ref().and_then(|h| {
            let (scheme, _) = self.origin.split_once("://")?;
            Some(format!("{scheme}://{h}.evil.example"))
        });
        // Each foreign origin with the key of the problem its reflection is. The suffix goes last: it is the one that
        // may be the owner's.
        let foreign: Vec<(&str, &str)> = [("any-origin", EVIL_ORIGIN), ("null-origin", "null")]
            .into_iter()
            .chain(prefix.as_deref().map(|o| ("lookalike-prefix", o)))
            .chain(suffix.as_deref().map(|o| ("lookalike-suffix", o)))
            .collect();
        // Every reflected origin, and the method of the request that showed the suffix reflected.
        let mut found: Vec<(&str, &str)> = Vec::new();
        let mut suffix_method = t.method.as_str();
        // The first request that was reflected.
        let mut reflected = None;
        // What a later failure left unasked. A failure before any finding stops the check.
        let mut unanswered: Vec<String> = Vec::new();
        let mut last = ask(log, &t.method, &self.origin)?;
        for &(key, origin) in &foreign {
            last = match ask(log, &t.method, origin) {
                Ok(r) => r,
                Err(stop) if !found.is_empty() => {
                    unanswered.push(format!("Origin {origin} ({})", stop.reason()));
                    log.partial(stop.status());
                    break;
                }
                Err(stop) => return Err(stop),
            };
            if reflects_with_credentials(&last, origin) {
                found.push((key, origin));
                reflected.get_or_insert((t.method.as_str(), origin));
            }
        }
        if found.is_empty() {
            if self.leaves_origin(&last) {
                return Err(off_origin_not_run(path, last.status));
            }
            // With an Origin, like every request of this check, so no other header takes its name.
            if matches!(last.status, 401 | 500) {
                let origin = vec![("Origin".into(), self.origin.clone())];
                self.site_wide(log, path, last.status, origin)?;
            }
        }
        // A server can answer the preflight from one rule and the request itself from another (nginx `add_header`,
        // Express routes, a gateway with a fixed OPTIONS answer): only the GET tells what the response reflects.
        if found.is_empty() {
            if !config::method_allowed(self.target, "GET") {
                return Err(Stop::NotRun(
                    "no preflight reflected a foreign origin and GET is not in allowed_methods: allow it so the response itself can be read".into(),
                ));
            }
            suffix_method = "GET";
            // The first GET that the route answered, and the status of a later one that was answered in another way: by
            // the allowlist, or by a firewall that started to block.
            let mut served = None;
            let mut refused = None;
            // The status of a GET that was an error and still carried CORS headers.
            let mut error = None;
            let has_cors = |r: &Resp| r.header("access-control-allow-origin").is_some();
            let shape = |r: &Resp| (r.status, has_cors(r));
            for &(key, origin) in &foreign {
                let r = match ask(log, "GET", origin) {
                    Ok(r) => r,
                    Err(stop) if !found.is_empty() => {
                        unanswered.push(format!("Origin {origin} ({})", stop.reason()));
                        log.partial(stop.status());
                        break;
                    }
                    Err(stop) => return Err(stop),
                };
                if reflects_with_credentials(&r, origin) {
                    found.push((key, origin));
                    reflected.get_or_insert(("GET", origin));
                    continue;
                }
                if !found.is_empty() {
                    continue;
                }
                if !r.is_2xx() && has_cors(&r) {
                    error = Some(r.status);
                }
                if let Some((_, before)) = served {
                    if shape(&r) != before {
                        refused = Some(r.status);
                    }
                } else if r.is_2xx() || has_cors(&r) {
                    served = Some((origin, shape(&r)));
                } else {
                    // Either there is no such route, or it refuses foreign origins: the own origin tells.
                    let own = ask(log, "GET", &self.origin)?;
                    if !own.is_2xx() {
                        if !has_cors(&own) {
                            return Err(Stop::NotRun(format!(
                                "no preflight reflected a foreign origin and GET {path} answered {}: point [target.paths] cors-reflected-credentials at an existing API route",
                                own.status
                            )));
                        }
                        error = Some(own.status);
                    }
                    served = Some((&self.origin, shape(&own)));
                }
            }
            if let (Some((origin, before)), Some(status), true) =
                (served, refused, found.is_empty())
            {
                let notes = log.notes.len();
                let again = ask(log, "GET", origin);
                log.notes.truncate(notes);
                let again = again?;
                if shape(&again) != before {
                    let seen = format!("a foreign origin received {status}");
                    return Err(started_to_refuse(&seen, again.status));
                }
            }
            // A wall can add CORS headers to its own error: the route answers only if the rest of the site differs.
            if let Some(status) = error.filter(|status| found.is_empty() && *status >= 400) {
                let origin = vec![("Origin".into(), self.origin.clone())];
                self.app_seen(log, path, status, origin)?;
            }
        } else if !found.is_empty()
            && unanswered.is_empty()
            && !t.method.eq_ignore_ascii_case("GET")
        {
            // A server can answer the preflight from one rule and the request itself from another: what the
            // preflight did not reflect is asked again by GET. Not after a probe that failed (a 429).
            let missed: Vec<_> = foreign
                .iter()
                .filter(|(key, _)| !found.iter().any(|(k, _)| k == key))
                .collect();
            if !missed.is_empty() && !config::method_allowed(self.target, "GET") {
                log.partial(Status::NotRun("GET is not in allowed_methods".into()));
            } else {
                for &&(key, origin) in &missed {
                    let r = match ask(log, "GET", origin) {
                        Ok(r) => r,
                        Err(stop) => {
                            unanswered.push(format!("GET Origin {origin} ({})", stop.reason()));
                            log.partial(stop.status());
                            break;
                        }
                    };
                    if reflects_with_credentials(&r, origin) {
                        found.push((key, origin));
                        if key == "lookalike-suffix" {
                            suffix_method = "GET";
                        }
                    }
                }
            }
        }
        if found.is_empty() {
            return Ok(
                "OK: does not reflect foreign origins or null together with credentials".into(),
            );
        }
        // An origin that was not reflected was refused by the app only if one that was still is: a firewall may have
        // started to block between the two.
        let still_reflected = |log: &mut Log, method: &str, origin: &str| {
            let notes = log.notes.len();
            let again = ask(log, method, origin);
            log.notes.truncate(notes);
            let again = again?;
            if reflects_with_credentials(&again, origin) {
                return Ok(());
            }
            Err(started_to_refuse(
                &format!("the origin {origin} was reflected"),
                again.status,
            ))
        };
        // `evilapp.example.com` is also a subdomain of `example.com`, which its owner may allow on purpose: find the
        // highest parent whose subdomains are all allowed, then ask from just outside it. With any origin reflected
        // there is nothing to tell apart.
        let mut outside = None;
        let suffix_at = found.iter().position(|(key, _)| *key == "lookalike-suffix");
        let rest = host.as_deref().unwrap_or_default();
        let has_parent = rest.split_once('.').is_some_and(|(_, p)| p.contains('.'));
        if let Some(at) =
            suffix_at.filter(|_| has_parent && !found.iter().any(|(k, _)| *k == "any-origin"))
        {
            let suffix = found[at].1;
            let parents = shared_parent(rest, &port, |origin| {
                let r = ask(log, suffix_method, origin)?;
                let allowed = reflects_with_credentials(&r, origin);
                // Some apps refuse an origin with a 500: that is an answer, unless the app broke.
                if !allowed && r.status == 500 {
                    self.site_wide(log, path, r.status, vec![])?;
                }
                Ok(allowed)
            });
            match parents.and_then(|parents| match parents {
                Some((_, Some(_))) => Ok(parents),
                _ => still_reflected(log, suffix_method, suffix).map(|()| parents),
            }) {
                // Allowed from just outside the parent too: a finding, shown with that origin.
                Ok(Some((_, Some(origin)))) => outside = Some(origin),
                Ok(Some((parent, None))) => {
                    found.remove(at);
                    if found.is_empty() {
                        return Err(Stop::NotRun(format!(
                            "every subdomain of {parent} is allowed with credentials, and no other origin tried is: that is a finding only if someone else can publish on one of them"
                        )));
                    }
                    // Dropped as the owner's choice, not seen refused: a baseline that had it is not fixed.
                    log.partial(Status::NotRun(format!(
                        "every subdomain of {parent} is allowed"
                    )));
                }
                Ok(None) => {}
                // The suffix stays unconfirmed; the other reflections are facts.
                Err(stop) if found.len() > 1 => {
                    unanswered.push(format!("parents of the host ({})", stop.reason()));
                    log.partial(stop.status());
                    found.remove(at);
                }
                Err(stop) => return Err(stop),
            }
        } else if let Some((method, origin)) =
            reflected.filter(|_| found.len() < foreign.len() && log.partial.is_none())
        {
            if let Err(stop) = still_reflected(log, method, origin) {
                unanswered.push(stop.reason().to_string());
                log.partial(stop.status());
            }
        }
        let mut shown = Vec::new();
        for (key, origin) in &found {
            log.issue(*key);
            let origin = match &outside {
                Some(o) if *key == "lookalike-suffix" => o,
                _ => *origin,
            };
            shown.push(format!("'{origin}'"));
        }
        let mut verdict = format!(
            "VULNERABLE: reflects the origin{} {} with Access-Control-Allow-Credentials: true",
            if shown.len() > 1 { "s" } else { "" },
            shown.join(", ")
        );
        if !unanswered.is_empty() {
            verdict += &format!("; incomplete probes: {}", unanswered.join(", "));
        }
        Ok(verdict)
    }

    fn auth_bypass(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let random = nonce();
        log.probes.push(random.clone());
        // Next to the protected path, so an app mounted below a prefix answers both.
        let route = path_of(t)?.split('?').next().unwrap_or_default();
        let parent = route
            .trim_end_matches('/')
            .rsplit_once('/')
            .map_or("", |(parent, _)| parent);
        let protected = self.exec(log, &t.method, path_of(t)?, vec![])?;
        if self.leaves_origin(&protected) {
            return Err(off_origin_not_run(path_of(t)?, protected.status));
        }
        if let Some((from, to)) = self.local_redirect(path_of(t)?, &protected) {
            if to == format!("{from}/") {
                return Err(Stop::NotRun(format!(
                    "{0} redirects to {0}/, where the page is: set [target.paths] auth-bypass-admin = \"{0}/\"",
                    path_of(t)?
                )));
            }
            // Only what is below the protected path: the prefix may be named `/auth` itself.
            let below = to
                .strip_prefix(from.trim_end_matches('/'))
                .filter(|rest| rest.starts_with('/') && rest.len() > 1);
            if below.is_some_and(|rest| !rest.split('/').any(is_sign_in_segment)) {
                return Err(Stop::NotRun(format!(
                    "{} redirects to a page below it, which may be the protected page itself: point [target.paths] auth-bypass-admin at the page it lands on",
                    path_of(t)?
                )));
            }
        }
        let unknown = format!("{parent}/sentihelx-{random}");
        let baseline = self.exec(log, &t.method, &unknown, vec![])?;
        if protected.status == baseline.status {
            self.app_seen(log, path_of(t)?, protected.status, vec![])?;
        }
        if protected.status >= 500 {
            return Err(Stop::NotRun(format!(
                "the protected path answers {}, which neither refuses nor serves it: check the server log",
                protected.status
            )));
        }
        // `app_seen` asked already for two equal errors.
        if !protected.is_2xx() && (protected.status != baseline.status || protected.status < 400) {
            self.refusal_counts(log, path_of(t)?, protected.status)?;
        }
        if protected.is_2xx() && protected.body.trim().is_empty() {
            return Err(Stop::NotRun(format!(
                "the protected path answers {} with no body, so there is no content to judge: point [target.paths] at the page or API route that shows data",
                protected.status
            )));
        }
        let refused = protected.is_2xx() && baseline.status >= 500;
        if refused
            && self.control_refused(log, &unknown, baseline.status)?.body == protected.body
            // The owner can name the panel itself as the page that answers.
            && !self.is_home(path_of(t)?)
        {
            return Err(Stop::NotRun(format!(
                "the protected path serves the home page and a path that does not exist answers {}, so there is nothing to compare it with: open it without a session and check by hand",
                baseline.status
            )));
        }
        let distinct = !baseline.is_2xx() || protected.body != baseline.body;
        if protected.is_2xx() && is_script_shell(&protected.body) {
            return Err(Stop::NotRun(
                "the protected path answers an empty page that JavaScript fills in, which does not tell a login from an open panel: open it without a session, or point [target.paths] at the API route that serves its data".into(),
            ));
        }
        // A catch-all that changes on every request differs from any baseline: a second random path tells.
        if protected.is_2xx() && baseline.is_2xx() && distinct {
            let random = nonce();
            log.probes.push(random.clone());
            let second = self.exec(
                log,
                &t.method,
                &format!("{parent}/sentihelx-{random}"),
                vec![],
            )?;
            if (second.status, &second.body) != (baseline.status, &baseline.body) {
                return Err(Stop::NotRun(
                    "two random paths answer differently, so content that differs from them proves nothing: open the path without a session and check by hand".into(),
                ));
            }
        }
        // A 404 is how an app says that a path does not exist, not how a firewall blocks.
        if protected.is_2xx() && baseline.status >= 300 && !matches!(baseline.status, 404 | 410) {
            let seen = format!(
                "the protected path answered {} without a session",
                protected.status
            );
            self.still_served(log, &t.method, path_of(t)?, vec![], &seen)?;
        }
        Ok(if protected.is_2xx() && distinct {
            log.issue("reachable");
            let password = has_password_field(&protected.body);
            // The LLM sees request and response only, not the verdict.
            log.response.push_str(&format!(
                "password field in the body: {}\n\n",
                if password { "present" } else { "absent" }
            ));
            format!(
                "VULNERABLE: the protected path answers {} with content different from the baseline ({}); a 200 different from the baseline may be a login screen: verify by hand{}",
                protected.status,
                baseline.status,
                if password { "; the body has a password field" } else { "" }
            )
        } else {
            format!(
                "OK: the protected path answers {} and the baseline {}",
                protected.status, baseline.status
            )
        })
    }

    fn idor(&self, t: &TestDef, now: &str, log: &mut Log) -> Result<String, Stop> {
        let Some(auth) = &self.target.auth else {
            return Err(Stop::NotRun("second identity missing: this check compares two test users, and targets.toml has none. The owner can add them (README, \"Compare two users\")".into()));
        };
        for identity in [&auth.identity_a, &auth.identity_b] {
            if config::identity_expired(identity, now)
                .map_err(|e| Stop::NotRun(format!("invalid credential date: {e}")))?
            {
                return Err(Stop::NotRun("credential expired".into()));
            }
        }
        let tpl = t
            .path_template
            .as_deref()
            .ok_or_else(|| Stop::NotRun("the check does not define path_template".into()))?;
        let mut get = |who: &Identity, owner: &Identity| {
            let path = tpl.replace("{id}", &owner.resource_id);
            self.exec(log, &t.method, &path, vec![credential(who)])
        };
        let (a, b) = (&auth.identity_a, &auth.identity_b);
        // Controls: without both identities reading their own resource, B's answer on A's proves nothing.
        let own = |name: &str, r: Resp| {
            if r.is_2xx() && !r.body.trim().is_empty() {
                return Ok(r);
            }
            Err(Stop::NotRun(format!(
                "identity {name} could not read its own resource ({}, {} bytes): check its value and resource_id, and the path in [target.paths]",
                r.status,
                r.body.len()
            )))
        };
        let a_own = own("A", get(a, a)?)?;
        let b_own = own("B", get(b, b)?)?;
        let cross = get(b, a)?;
        if cross.status >= 500 {
            return Err(Stop::NotRun(format!(
                "identity B received {} on A's resource, which neither refuses nor serves it: check the server log",
                cross.status
            )));
        }
        if !cross.is_2xx() || cross.body.trim().is_empty() {
            let own = tpl.replace("{id}", &b.resource_id);
            let seen = format!("identity B received {} on A's resource", cross.status);
            self.still_served(log, &t.method, &own, vec![credential(b)], &seen)?;
            return Ok(format!(
                "OK: identity B received {} on A's resource",
                cross.status
            ));
        }
        if a_own.body == b_own.body {
            return Err(Stop::NotRun(
                "both resources answer the same content, so the id does not select it: point [target.paths] at an API route that returns each identity's own data".into(),
            ));
        }
        if cross.body == b_own.body {
            Ok(format!(
                "OK: identity B received its own data ({}) on A's resource",
                cross.status
            ))
        } else if cross.body == a_own.body {
            // Anyone reads a public resource: asked only here, so a normal scan sends three requests.
            let path = tpl.replace("{id}", &a.resource_id);
            let anonymous = self.exec(log, &t.method, &path, vec![])?;
            if anonymous.status >= 500 {
                self.control_refused(log, &path, anonymous.status)?;
            }
            if anonymous.is_2xx() && anonymous.body == a_own.body {
                return Err(Stop::NotRun(
                    "the resource is public (it answers the same without any credential): use a private one as identity A's resource_id".into(),
                ));
            }
            let seen = "identity B read identity A's resource, which may be public";
            self.still_served(log, &t.method, &path, vec![credential(b)], seen)?;
            log.issue("cross-read");
            let mut verdict = format!(
                "VULNERABLE: identity B read identity A's resource ({})",
                cross.status
            );
            if anonymous.status >= 500 {
                verdict += &format!("; without any credential it answers {}", anonymous.status);
            }
            Ok(verdict)
        } else {
            Err(Stop::NotRun(
                "identity B received content that is neither A's resource nor its own (a timestamp or a token in the body, or an error answered with 200): open A's resource as B and check by hand".into(),
            ))
        }
    }

    /// Only names and flags of each `Set-Cookie`: the value never leaves this function.
    fn cookie_flags(&self, t: &TestDef, now: &str, log: &mut Log) -> Result<String, Stop> {
        let r = self.exec(log, &t.method, path_of(t)?, vec![])?;
        log.judged_page(r.status);
        let lines = live_cookies(&r, now);
        // Cookies that an error page does set are facts; their absence says nothing about the app.
        if lines.is_empty() {
            if self.leaves_origin(&r) {
                return Err(off_origin_not_run(path_of(t)?, r.status));
            }
            self.site_wide(log, path_of(t)?, r.status, vec![])?;
        }
        let mut verdict =
            cookie_verdict(&lines, self.origin.starts_with("https://"), &mut log.issues);
        let cookie_credential = self
            .target
            .credential
            .as_ref()
            .is_some_and(|c| c.type_ == config::CredentialType::Cookie);
        // The session cookie of the credential is normally not set again, and a redirect (a login wall) sets none of
        // the page's cookies: what was not seen is not proof that it is fixed.
        if cookie_credential || (lines.is_empty() && r.is_redirect()) {
            log.partial(Status::NotRun("not every cookie was seen".into()));
        }
        if lines.is_empty() && cookie_credential {
            // The session cookie came from targets.toml: its flags were never seen being set.
            verdict +=
                " (the session cookie was supplied in targets.toml, so its flags were not checked)";
        }
        Ok(verdict)
    }

    /// Only names and flags of each `Set-Cookie`, like `cookie_flags`. Its own request, as every check does.
    fn cookie_samesite(&self, t: &TestDef, now: &str, log: &mut Log) -> Result<String, Stop> {
        let r = self.exec(log, &t.method, path_of(t)?, vec![])?;
        log.judged_page(r.status);
        let lines = live_cookies(&r, now);
        if lines.is_empty() {
            return Err(Stop::NotRun("no cookies set".into()));
        }
        let cookie_credential = self
            .target
            .credential
            .as_ref()
            .is_some_and(|c| c.type_ == config::CredentialType::Cookie);
        if cookie_credential {
            log.partial(Status::NotRun("not every cookie was seen".into()));
        }
        Ok(samesite_verdict(&lines, &mut log.issues))
    }

    fn security_headers(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let path = path_of(t)?;
        let r = self.exec(log, &t.method, path, vec![])?;
        // The browser renders no page from a redirect, so nosniff, Referrer-Policy and framing apply to the
        // page it lands on; HSTS and a version banner apply to any response.
        let redirect = r.is_redirect();
        log.judged_page(r.status);
        if !matches!(r.status, 404 | 410) {
            self.site_wide(log, path, r.status, vec![])?;
        }
        let mut missing = Vec::new();
        if !redirect {
            if !r.headers_named("x-content-type-options").any(|v| {
                v.split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("nosniff"))
            }) {
                missing.push("X-Content-Type-Options: nosniff");
                log.issue("nosniff");
            }
            // Effective = the last recognized token across all headers (that is how the browser applies it).
            let referrer = r
                .headers_named("referrer-policy")
                .flat_map(|v| v.split(','))
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| t == "unsafe-url" || VALID_REFERRER_POLICIES.contains(&t.as_str()))
                .last();
            if !referrer.is_some_and(|t| t != "unsafe-url") {
                missing.push("Referrer-Policy");
                log.issue("referrer-policy");
            }
            let framing = framing_protected(&r);
            if !framing {
                missing.push("X-Frame-Options or frame-ancestors in the CSP");
                log.issue("framing");
            }
        }
        let mut issues = Vec::new();
        if !missing.is_empty() {
            issues.push(format!("missing {}", missing.join(", ")));
        }
        if self.origin.starts_with("https://") {
            if let Some((keys, text)) = hsts_issue(&r) {
                log.issues.extend(keys.iter().map(|k| k.to_string()));
                issues.push(text);
            }
        }
        if let Some((keys, text)) = version_disclosure(&r, &self.secrets) {
            log.issues.extend(keys);
            issues.push(text);
        }
        if redirect && issues.is_empty() {
            return Err(redirect_not_run(path, r.status));
        }
        if redirect {
            issues.push("(the page headers were not checked: the path answered a redirect)".into());
            log.partial(Status::NotRun("the path answered a redirect".into()));
        }
        Ok(if issues.is_empty() {
            "OK: X-Content-Type-Options, Referrer-Policy and anti-framing protection present".into()
        } else {
            format!("VULNERABLE: {}", issues.join("; "))
        })
    }

    /// One OPTIONS. Reads what the server announces in `Allow` and `Public`, never CORS's
    /// `Access-Control-Allow-Methods`, and sends none of the announced methods.
    fn methods_allow_dangerous(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        if !t.method.eq_ignore_ascii_case("OPTIONS") {
            return Err(Stop::NotRun("the check sends OPTIONS only".into()));
        }
        let r = self.exec(log, &t.method, path_of(t)?, vec![])?;
        if r.header("allow").is_none() && r.header("public").is_none() {
            return Err(Stop::NotRun("no Allow or Public header: the server does not say which methods it accepts, so there is nothing to judge".into()));
        }
        let announced: Vec<String> = ["allow", "public"]
            .into_iter()
            .flat_map(|h| r.headers_named(h))
            .flat_map(|v| v.split(','))
            // Method tokens are case-sensitive: `put` is not PUT.
            .map(|m| m.trim().to_string())
            .collect();
        let found: Vec<&str> = DANGEROUS_METHODS
            .into_iter()
            .filter(|m| announced.iter().any(|a| a == m))
            .collect();
        // An error page or a proxy can carry an Allow header too: only an answer to the OPTIONS itself can be OK.
        if found.is_empty() && !((200..300).contains(&r.status) || r.status == 405) {
            return Err(Stop::NotRun(format!(
                "OPTIONS answered {}: the Allow header may not describe this resource",
                r.status
            )));
        }
        Ok(if found.is_empty() {
            format!(
                "OK: OPTIONS answered {} and Allow or Public does not announce {}",
                r.status,
                DANGEROUS_METHODS.join(", ")
            )
        } else {
            log.issues.extend(found.iter().map(|m| m.to_string()));
            format!(
                "VULNERABLE: OPTIONS answered {} announcing {} in Allow or Public (announced, not confirmed: no such method is sent)",
                r.status,
                found.join(", ")
            )
        })
    }

    /// One anonymous TRACE with a random header value. Only a 2xx that repeats the value is a finding; only a 405 or
    /// 501 is OK: a 403 may be a WAF, a 404 a router and a 200 a single-page app, none of which tells.
    fn methods_trace_enabled(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        if !t.method.eq_ignore_ascii_case("TRACE") {
            return Err(Stop::NotRun("the check sends TRACE only".into()));
        }
        let marker = nonce();
        let r = self.exec(
            log,
            &t.method,
            path_of(t)?,
            vec![("X-Sentihelx-Trace".into(), marker.clone())],
        )?;
        if r.is_2xx() && r.body.contains(&marker) {
            // The LLM sees request and response only, not the verdict: the echo is recorded as a fact.
            log.response
                .push_str("request header value in the body: present\n\n");
            log.issue("trace-echo");
            Ok(format!(
                "VULNERABLE: TRACE answered {} and the body repeats the request header sent",
                r.status
            ))
        } else if matches!(r.status, 405 | 501) {
            Ok(format!("OK: TRACE is refused ({})", r.status))
        } else {
            Err(Stop::NotRun(format!(
                "TRACE answered {}: it does not say whether TRACE is enabled",
                r.status
            )))
        }
    }

    /// Up to six anonymous GETs (3 parameters x 2 payloads) with a made-up host, reading `Location` without
    /// following it. VULNERABLE only if the host of a single `Location` is exactly the made-up one. A first answer of
    /// 404, 405 or 410 stops after one request; no 3xx at all (a login page, a single-page app, a WAF) cannot tell.
    fn open_redirect_param(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let path = path_of(t)?;
        if path.contains('?') {
            return Err(Stop::NotRun(
                "the path has a query: the check adds its own".into(),
            ));
        }
        let host = format!("{}.example.org", nonce().to_ascii_lowercase());
        log.probes.push(host.clone());
        let payloads = [
            ("an absolute URL", format!("https://{host}/")),
            ("a protocol-relative URL", format!("//{host}/")),
        ];
        let mut redirects = 0;
        let mut broken = 0;
        let mut forwarded = false;
        let mut last = 0;
        let mut hits: Vec<String> = Vec::new();
        let mut unanswered = None;
        let mut first = true;
        // Every parameter is probed: a second one that redirects is a new problem. At most six GETs.
        'probes: for param in REDIRECT_PARAMS {
            for (kind, payload) in &payloads {
                let url = format!("{path}?{param}={payload}");
                let r = match self.exec(log, &t.method, &url, vec![]) {
                    Ok(r) => r,
                    Err(stop) if !hits.is_empty() => {
                        unanswered = Some(format!("?{param}= with {kind} ({})", stop.reason()));
                        log.partial(stop.status());
                        break 'probes;
                    }
                    Err(stop) => return Err(stop),
                };
                if std::mem::take(&mut first) && matches!(r.status, 404 | 405 | 410) {
                    return Err(Stop::NotRun(format!(
                        "{path} answered {}: there is no such route",
                        r.status
                    )));
                }
                last = r.status;
                broken += usize::from(last >= 500);
                // A single Location: with none or several a browser has nothing reliable to follow.
                let mut locations = r.headers_named("location");
                if let (true, Some(location), None) = (
                    // The statuses a browser follows; a 304 with a Location is not a redirect.
                    matches!(r.status, 301 | 302 | 303 | 307 | 308),
                    locations.next(),
                    locations.next(),
                ) {
                    if lands_on(&self.origin, location, &host) {
                        log.issue(param);
                        hits.push(format!(
                            "?{param}= with {kind} redirects ({}) to the host it was given",
                            r.status
                        ));
                        break;
                    }
                    // The same route again (a trailing slash, a language prefix, www or https) or a sign-in page says
                    // nothing: the page that decides what to do with the parameter was not asked.
                    match moved_route(&self.origin, location, path, &host) {
                        Some(Move::WithParameter) => forwarded = true,
                        Some(Move::Origin) => {}
                        None => redirects += 1,
                    }
                }
            }
        }
        if !hits.is_empty() {
            if broken > 0 {
                log.partial(Status::NotRun(format!(
                    "{broken} probe(s) got a server error"
                )));
            }
            if forwarded {
                log.partial(Status::NotRun(
                    "a parameter went on to a page that was not asked".into(),
                ));
            }
            let mut verdict = format!("VULNERABLE: {}", hits.join("; "));
            if let Some(why) = unanswered {
                verdict += &format!("; incomplete probes: {why}");
            }
            return Ok(verdict);
        }
        if forwarded {
            return Err(Stop::NotRun(format!(
                "{path} redirects to a page that receives the parameter: point [target.paths] open-redirect-param at that page"
            )));
        }
        if redirects == 0 {
            return Err(Stop::NotRun(format!(
                "no probe answered a redirect (last status {last}): {path} may need a login or redirect only after a POST. If the sign-in page is another one, the owner can set it in [target.paths] open-redirect-param"
            )));
        }
        if broken > 0 {
            return Err(Stop::NotRun(format!(
                "{path} answered a server error to {broken} probe(s), so where those would redirect cannot be told: check the server log"
            )));
        }
        Ok(format!(
            "OK: {redirects} redirect(s) from {path} and none went to the host it was given (a GET does not see a redirect that follows a login by POST)"
        ))
    }

    /// `path` is the base (e.g. `/`). Only the presence of each marker is recorded.
    fn exposed_files(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let base = path_of(t)?.trim_end_matches('/');
        let random = nonce();
        log.probes.push(random.clone());
        let baseline = self.exec(
            log,
            &t.method,
            &format!("{base}/sentihelx-{random}"),
            vec![],
        )?;
        // Why a file that answers a server error, as a random path does, may still be there: some apps answer that to
        // what they do not know, and so does a broken one behind a cached home page.
        let mut unsure = None;
        // The first file that answers another status than the random path, without being exposed.
        let mut refused = None;
        let mut found = Vec::new();
        // Probes without an answer: a server that hangs on one path still has the others to be asked.
        let mut unanswered = Vec::new();
        // Those of `unanswered` that did answer, with something that cannot be judged.
        let mut unjudged = 0;
        let mut timed_out = false;
        let started = Instant::now();
        for (rel, default_marker) in [
            (GIT_HEAD, "ref: "),
            (GIT_CONFIG, "[core]"),
            ("/.env", "KEY= line"),
            (DS_STORE, "Bud1"),
            (BACKUP_ZIP, "PK"),
            ("/actuator/env", "\"propertySources\""),
            ("/openapi.json", "\"openapi\""),
            ("/swagger.json", "\"swagger\""),
            ("/api-docs", "\"openapi\" or \"swagger\""),
            ("/metrics", "# HELP"),
            ("/server-status", "Apache Server Status"),
        ] {
            // shortcut: the check's limit is six request timeouts, enough for four paths that hang.
            if started.elapsed() >= self.timeout * 6 {
                timed_out = true;
                log.partial(Status::TimedOut("the check ran out of time".into()));
                unanswered.push(format!("{rel} (not sent: the check ran out of time)"));
                continue;
            }
            let r = match self.exec_any(log, &t.method, &format!("{base}{rel}"), vec![]) {
                Ok(Ok(r)) => r,
                // No retry on a failed probe.
                Ok(Err(Stop::TimedOut(m))) => {
                    timed_out = true;
                    log.partial(Status::TimedOut(m.clone()));
                    unanswered.push(format!("{rel} ({m})"));
                    continue;
                }
                Ok(Err(stop)) => {
                    log.partial(stop.status());
                    unanswered.push(format!("{rel} ({})", stop.reason()));
                    continue;
                }
                // What stops the check (429, a gateway error) does not lose a confirmed exposure.
                Err(stop) if !found.is_empty() => {
                    log.partial(stop.status());
                    unanswered.push(format!("{rel} ({})", stop.reason()));
                    break;
                }
                Err(stop) => return Err(stop),
            };
            let distinct = !baseline.is_2xx() || r.body != baseline.body;
            let marked = has_marker(rel, &r.body);
            // Observable fact (no body) for whoever reads the log; it is not the verdict.
            log.response.push_str(&format!(
                "marker of {rel}: {}\n\n",
                if marked { "present" } else { "absent" }
            ));
            if r.cut && !(r.is_2xx() && marked) {
                timed_out = true;
                log.partial(Status::TimedOut("reading the body timed out".into()));
                unanswered.push(format!("{rel} (reading the body timed out)"));
            }
            if r.status >= 500 && baseline.status >= 500 {
                let why = format!(
                    "a path that does not exist answers {}, as a broken app does",
                    baseline.status
                );
                log.partial(Status::NotRun(why.clone()));
                unsure = Some(why);
            }
            // An app that answers it to any unknown path says with it that the file is not there.
            if r.status >= 500 && baseline.status < 500 {
                let why = format!("answered {}", r.status);
                log.partial(Status::NotRun(why.clone()));
                unanswered.push(format!("{rel} ({why})"));
                unjudged += 1;
                continue;
            }
            if r.is_2xx() && distinct {
                let encoded = r
                    .headers_named("content-encoding")
                    .flat_map(|v| v.split(','))
                    .any(|v| !v.trim().eq_ignore_ascii_case("identity"));
                let why = if !marked && encoded {
                    Some("the body came encoded and cannot be read")
                } else if marked && baseline.is_2xx() && has_marker(rel, &baseline.body) {
                    Some("a random path shows the same marker")
                } else {
                    None
                };
                if let Some(why) = why {
                    log.partial(Status::NotRun(why.into()));
                    unanswered.push(format!("{rel} ({why})"));
                    unjudged += 1;
                    continue;
                }
            }
            if r.is_2xx() && distinct && marked {
                let marker = if rel == GIT_HEAD && !r.body.trim_start().starts_with("ref: ") {
                    if r.body.trim().len() == 64 {
                        "64 hex"
                    } else {
                        "40 hex"
                    }
                } else {
                    default_marker
                };
                log.issue(rel);
                found.push(format!(
                    "{rel} answers {} and contains the marker '{marker}' ({} bytes)",
                    r.status,
                    r.body.len()
                ));
            } else if r.status != baseline.status {
                refused.get_or_insert((rel, r.status));
            }
        }
        let asked = format!("{base}/sentihelx-{random}");
        // A rule of the server refused that file, or a firewall that started to block did: then the random path is
        // refused too. Not after a probe without an answer, which leaves the check incomplete already.
        if let Some((rel, status)) = refused.filter(|_| unjudged == unanswered.len()) {
            let notes = log.notes.len();
            let again = self.exec(log, &t.method, &asked, vec![]);
            log.notes.truncate(notes);
            let stop = match again {
                Ok(again) if again.status == baseline.status => None,
                Ok(again) => Some(started_to_refuse(
                    &format!("{rel} answered {status}"),
                    again.status,
                )),
                Err(stop) => Some(stop),
            };
            if let Some(stop) = stop {
                if found.is_empty() {
                    return Err(stop);
                }
                log.partial(stop.status());
                unanswered.push(stop.reason().to_string());
            }
        }
        if found.is_empty() && !unanswered.is_empty() {
            let why = format!("incomplete probes: {}", unanswered.join(", "));
            return Err(if timed_out {
                Stop::TimedOut(why)
            } else if unjudged == unanswered.len() {
                Stop::NotRun(why)
            } else {
                Stop::Degraded(why)
            });
        }
        if found.is_empty() {
            if self.leaves_origin(&baseline) {
                return Err(off_origin_not_run(&format!("{base}/"), baseline.status));
            }
            if baseline.is_redirect() {
                self.refusal_counts(log, &asked, baseline.status)?;
            }
            self.app_seen(log, &asked, baseline.status, vec![])?;
        }
        Ok(if found.is_empty() {
            let mut verdict = format!(
                "OK: no sensitive files exposed (.git/HEAD, .git/config, .env, .DS_Store, backup.zip, debug endpoints and docs) (baseline {})",
                baseline.status
            );
            if let Some(why) = unsure {
                verdict +=
                    &format!("; {why}: if this app normally answers 404, fix it and scan again");
            }
            verdict
        } else {
            let mut verdict = format!("VULNERABLE: {}", found.join("; "));
            if !unanswered.is_empty() {
                verdict += &format!("; incomplete probes: {}", unanswered.join(", "));
            }
            verdict
        })
    }
}

/// Whether a path segment names a way in (`login.php`, `sign_in`, `sso`): a redirect there is not the protected
/// page. Whole segments, so that `lessons` or `authors` are not one.
fn is_sign_in_segment(segment: &str) -> bool {
    let name = segment
        .split('.')
        .next()
        .unwrap_or_default()
        .replace(['-', '_'], "")
        .to_ascii_lowercase();
    ["login", "logon", "signin"]
        .iter()
        .any(|start| name.starts_with(start))
        || ["auth", "oauth", "oauth2", "session", "sessions", "sso"].contains(&name.as_str())
}

/// A home page that answers a server error: nothing else that the app refuses or lacks can be trusted.
fn broken_home(path: &str, status: u16, home: u16) -> Stop {
    Stop::Degraded(format!(
        "{path} answered {status}, but the home page answers {home}: the app may be down, and then its refusal says nothing. Fix it or restart it, then scan again. If the app has no page at /, set [target.paths] headers-security-basic to a path that answers"
    ))
}

/// What the check asked before gets another answer now: nothing that it saw refused in between is the app's answer.
fn started_to_refuse(seen: &str, status: u16) -> Stop {
    Stop::Degraded(format!(
        "{seen}, but a page that was asked before now answers {status}: the target started to refuse the scan, or broke, so that proves nothing. Let this computer through the firewall, if there is one, then scan again"
    ))
}

/// A path that no app has.
fn random_page(log: &mut Log) -> String {
    let random = nonce();
    log.probes.push(random.clone());
    format!("/sentihelx-{random}")
}

/// The highest parent domain of `host` whose subdomains are all reflected with credentials (`reflects`), with the
/// lookalike just outside it when that one is reflected too. `None` when no parent is allowed as a whole.
fn shared_parent(
    host: &str,
    port: &str,
    mut reflects: impl FnMut(&str) -> Result<bool, Stop>,
) -> Result<Option<(String, Option<String>)>, Stop> {
    let mut allowed = None;
    let mut rest = host;
    while let Some((_, parent)) = rest.split_once('.').filter(|(_, p)| p.contains('.')) {
        if !reflects(&format!("https://sentihelx.{parent}{port}"))? {
            break;
        }
        allowed = Some(parent);
        rest = parent;
    }
    let Some(parent) = allowed else {
        return Ok(None);
    };
    let outside = format!("https://evil{parent}{port}");
    let too = reflects(&outside)?;
    Ok(Some((parent.to_string(), too.then_some(outside))))
}

/// The browser trims OWS but compares byte by byte (case-sensitive) and rejects multiple values: only a single
/// header of each counts.
fn reflects_with_credentials(r: &Resp, origin: &str) -> bool {
    let mut acao = r.headers_named("access-control-allow-origin");
    let mut acac = r.headers_named("access-control-allow-credentials");
    matches!((acao.next(), acao.next()), (Some(v), None) if v.trim() == origin)
        && matches!((acac.next(), acac.next()), (Some(v), None) if v.trim() == "true")
}

/// Effective anti-framing. If any CSP carries `frame-ancestors`, the CSP decides (HTML then ignores
/// `X-Frame-Options`): it protects if any policy has it without a `*` host, `http:` or `https:`.
/// Otherwise `X-Frame-Options` decides: one token (`deny`/`sameorigin`) protects; with several, the HTML
/// conflict rule protects if there is `deny`, `sameorigin` or `allowall`.
fn framing_protected(r: &Resp) -> bool {
    let ancestors: Vec<Vec<&str>> = r
        .headers_named("content-security-policy")
        .flat_map(|v| v.split(','))
        .filter_map(|p| csp_directive(p, "frame-ancestors"))
        .collect();
    if !ancestors.is_empty() {
        return ancestors.iter().any(|v| {
            !v.iter().any(|s| {
                let s = s.to_ascii_lowercase();
                csp_any_host(&s) || s == "http:" || s == "https:"
            })
        });
    }
    let mut tokens: Vec<String> = Vec::new();
    for t in r
        .headers_named("x-frame-options")
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
    {
        if !tokens.contains(&t) {
            tokens.push(t);
        }
    }
    let has = |names: &[&str]| tokens.iter().any(|t| names.contains(&t.as_str()));
    match tokens.len() {
        0 => false,
        1 => has(&["deny", "sameorigin"]),
        _ => has(&["deny", "sameorigin", "allowall"]),
    }
}

/// Cookies that Laravel/Django leave readable by JavaScript on purpose (CSRF double submit).
const CSRF_COOKIES: [&str; 2] = ["XSRF-TOKEN", "csrftoken"];

/// Name and lower-cased attributes of a `Set-Cookie` line. Without a valid `=` the first segment is the cookie's
/// value: the name comes out as the mask and the value never reaches the evidence.
fn cookie_parts(line: &str) -> (String, Vec<String>) {
    let mut parts = line.split(';');
    let name = parts
        .next()
        .and_then(|c| c.split_once('='))
        .map(|(n, _)| n.trim())
        .filter(|n| redact::is_cookie_name(n))
        .unwrap_or(redact::MASK);
    let name = match shown_value(name) {
        Cow::Owned(note) => note,
        Cow::Borrowed(name) => redact::mask_secrets(name),
    };
    (name, parts.map(|a| a.trim().to_ascii_lowercase()).collect())
}

/// The `Set-Cookie` lines that set a cookie: one with an empty value or already expired removes it, and its
/// flags protect nothing.
fn live_cookies<'a>(r: &'a Resp, now: &str) -> Vec<&'a str> {
    // shortcut: an `Expires` earlier this same year counts as live (it errs towards judging it).
    let year: u32 = now.get(..4).and_then(|y| y.parse().ok()).unwrap_or(0);
    r.headers_named("set-cookie")
        .filter(|line| !removes_cookie(line, year))
        .collect()
}

fn removes_cookie(line: &str, year: u32) -> bool {
    let mut parts = line.split(';');
    let value = parts.next().and_then(|c| c.split_once('=')).map(|(_, v)| v);
    if value.is_some_and(|v| matches!(v.trim(), "" | "\"\"")) {
        return true;
    }
    let attr = |name: &str| {
        line.split(';').skip(1).find_map(|a| {
            let (k, v) = a.split_once('=')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    };
    // `Max-Age` wins over `Expires` (RFC 6265 5.3).
    if let Some(max_age) = attr("max-age").and_then(|v| v.parse::<i64>().ok()) {
        return max_age <= 0;
    }
    attr("expires").is_some_and(|date| {
        date.split([' ', '-'])
            .filter(|token| token.len() == 4)
            .find_map(|token| token.parse::<u32>().ok())
            .is_some_and(|y| y < year)
    })
}

/// RFC 6265 5.2: the attribute is recognized by its name; the value of `HttpOnly=x` is ignored.
fn has_attr(attrs: &[String], flag: &str) -> bool {
    attrs
        .iter()
        .any(|a| a.split('=').next().is_some_and(|k| k.trim() == flag))
}

/// `type="password"` with any casing and quoting.
fn has_password_field(body: &str) -> bool {
    body.to_ascii_lowercase()
        .replace(
            |c: char| c == '"' || c == '\'' || c.is_ascii_whitespace(),
            "",
        )
        .contains("type=password")
}

/// An HTML page with scripts and nothing else to read: no text, no field, no frame and no data for the script.
fn is_script_shell(body: &str) -> bool {
    let mut page = body.to_ascii_lowercase();
    // shortcut: data is recognized by a quoted JSON key, plain or escaped (inline, or in an attribute as Inertia
    // does); a `{users:[..]}` literal is not, and gives not_run instead of a finding.
    if !page.contains("<script")
        || [
            "\":", "\" :", "&quot;:", "&#34;:", "\\u0022:", "<input", "<iframe", "<frame",
        ]
        .iter()
        .any(|content| page.contains(content))
    {
        return false;
    }
    for (open, close) in [
        ("<!--", "-->"),
        ("<script", "</script>"),
        ("<style", "</style>"),
        ("<noscript", "</noscript>"),
        ("<title", "</title>"),
    ] {
        let mut kept = String::new();
        let mut rest = page.as_str();
        while let Some((before, block)) = rest.split_once(open) {
            let Some((_, after)) = block.split_once(close) else {
                return false;
            };
            kept.push_str(before);
            rest = after;
        }
        kept.push_str(rest);
        page = kept;
    }
    page.split('<')
        .enumerate()
        .all(|(i, part)| match part.split_once('>') {
            Some((_, text)) if i > 0 => text.trim().is_empty(),
            _ => part.trim().is_empty(),
        })
}

/// `cookie_flags` verdict over the `Set-Cookie` lines. `Secure` is only required on https;
/// `HttpOnly` is not required of the `CSRF_COOKIES` cookies (exact name).
fn cookie_verdict(lines: &[&str], https: bool, issues: &mut Vec<String>) -> String {
    let mut weak = Vec::new();
    let mut no_samesite = Vec::new();
    let mut csrf_exempt = Vec::new();
    let mut insecure_http = false;
    for line in lines {
        let (name, attrs) = cookie_parts(line);
        let has = |flag: &str| has_attr(&attrs, flag);
        let exempt = CSRF_COOKIES.iter().any(|c| name.eq_ignore_ascii_case(c));
        let mut missing = Vec::new();
        if !has("httponly") {
            if exempt {
                csrf_exempt.push(format!("'{name}'"));
            } else {
                missing.push("HttpOnly");
            }
        }
        if !has("secure") {
            if https {
                missing.push("Secure");
            } else {
                insecure_http = true;
            }
        }
        if !missing.is_empty() {
            let h = config::hex12(name.as_bytes());
            issues.extend(
                missing
                    .iter()
                    .map(|flag| format!("no-{}:{h}", flag.to_ascii_lowercase())),
            );
            weak.push(format!("'{name}' [{h}] without {}", missing.join(" or ")));
        }
        if !has("samesite") {
            no_samesite.push(format!("'{name}'"));
        }
    }
    if lines.is_empty() {
        return "OK: no cookies".into();
    }
    let mut info = String::new();
    if !no_samesite.is_empty() {
        info += &format!(
            " | SameSite absent (informational only): {}",
            no_samesite.join(", ")
        );
    }
    if !csrf_exempt.is_empty() {
        info += &format!(
            " | HttpOnly not required (CSRF cookie readable by design): {}",
            csrf_exempt.join(", ")
        );
    }
    if insecure_http {
        info += " | Secure cannot be evaluated over http";
    }
    if weak.is_empty() {
        let flags = if https {
            "HttpOnly and Secure"
        } else {
            "HttpOnly"
        };
        format!("OK: {} cookie(s) with {flags}{info}", lines.len())
    } else {
        format!("VULNERABLE: cookie {}{info}", weak.join("; "))
    }
}

/// `cookie_samesite` verdict over the `Set-Cookie` lines (never empty). A problem is `SameSite=None` without
/// `Secure`, on any scheme, or a value other than Strict, Lax or None; the last `SameSite` of a cookie wins, as in a
/// browser. No `SameSite` is information only, and the invalid value is not echoed: it is the target's text.
fn samesite_verdict(lines: &[&str], issues: &mut Vec<String>) -> String {
    let mut weak = Vec::new();
    let mut absent = Vec::new();
    for line in lines {
        let (name, attrs) = cookie_parts(line);
        let samesite = attrs
            .iter()
            .rev()
            .map(|a| a.split_once('=').unwrap_or((a, "")))
            .find(|(k, _)| k.trim() == "samesite")
            .map(|(_, v)| v.trim());
        let (key, problem) = match samesite {
            None => {
                absent.push(format!("'{name}'"));
                continue;
            }
            Some("none") if !has_attr(&attrs, "secure") => {
                ("none-insecure", "has SameSite=None without Secure")
            }
            Some("none" | "lax" | "strict") => continue,
            Some(_) => ("invalid", "has an invalid SameSite value"),
        };
        let h = config::hex12(name.as_bytes());
        issues.push(format!("{key}:{h}"));
        weak.push(format!("'{name}' [{h}] {problem}"));
    }
    let info = if absent.is_empty() {
        String::new()
    } else {
        format!(
            " | SameSite absent (informational only): {}",
            absent.join(", ")
        )
    };
    if weak.is_empty() {
        format!(
            "OK: {} cookie(s) without SameSite=None lacking Secure or an invalid SameSite{info}",
            lines.len()
        )
    } else {
        format!("VULNERABLE: cookie {}{info}", weak.join("; "))
    }
}

/// Minimum HSTS `max-age`: 180 days (15552000 s), the floor MDN Observatory and OWASP use for "sufficient".
const HSTS_MIN_MAX_AGE: u64 = 15_552_000;

/// Only called if the target is https. Like the browser, only the first
/// `Strict-Transport-Security` header counts; `includeSubDomains` and `preload` are not required (operator's decision).
fn hsts_issue(r: &Resp) -> Option<(&'static [&'static str], String)> {
    // No policy in force (absent, unreadable or `max-age=0`) is also weak: a later short `max-age` is no news.
    const NONE: &[&str] = &["hsts-missing", "hsts-weak"];
    let Some(v) = r.header("strict-transport-security") else {
        return Some((NONE, "Strict-Transport-Security is missing".into()));
    };
    let max_age = v.split(';').find_map(|d| {
        let (k, val) = d.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| val.trim().trim_matches('"').parse::<u64>().ok())
    });
    match max_age.flatten() {
        None => Some((
            NONE,
            "Strict-Transport-Security without a valid max-age".into(),
        )),
        Some(n) if n < HSTS_MIN_MAX_AGE => Some((
            if n == 0 { NONE } else { &["hsts-weak"] },
            format!("Strict-Transport-Security weak (max-age={n} s, minimum {HSTS_MIN_MAX_AGE})"),
        )),
        Some(_) => None,
    }
}

/// Banner with a version in `Server` or `X-Powered-By`. Only flagged if the value carries an `N.N` number
/// (`nginx/1.18.0`); `Server: nginx` or `X-Powered-By: Express` are not flagged (low false positive).
fn version_disclosure(r: &Resp, secrets: &[String]) -> Option<(Vec<String>, String)> {
    let has_version = |v: &str| {
        v.as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
    };
    let (keys, leaks): (Vec<String>, Vec<String>) = ["Server", "X-Powered-By"]
        .iter()
        .flat_map(|name| r.headers_named(name).map(move |v| (*name, v)))
        .filter(|(_, v)| has_version(v))
        .map(|(name, v)| {
            let masked = redact::mask_secrets(&pre_scrub(&shown_value(v), secrets));
            let banner: String = masked.chars().take(60).collect();
            (
                format!("{}-version", name.to_ascii_lowercase()),
                format!("{name}: {banner}"),
            )
        })
        .unzip();
    (!leaks.is_empty()).then(|| (keys, format!("discloses version in {}", leaks.join(", "))))
}

/// Query parameters `open_redirect_param` fills in, in order.
const REDIRECT_PARAMS: [&str; 3] = ["next", "redirect", "return_to"];

/// Whether `location`, resolved against the target's origin as a browser does, has exactly `host` as its host
/// (not a suffix, not a prefix, not the userinfo).
fn lands_on(origin: &str, location: &str, host: &str) -> bool {
    Url::parse(origin)
        .and_then(|base| base.join(location))
        .is_ok_and(|url| url.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host)))
}

enum Move {
    /// The parameter travels to the page that decides what to do with it.
    WithParameter,
    /// The route moved to another origin and the parameter was dropped.
    Origin,
}

/// Whether `location` says nothing about the parameter: the requested `path` somewhere else, or a local page that
/// receives the made-up `host` in its query.
fn moved_route(origin: &str, location: &str, path: &str, host: &str) -> Option<Move> {
    let url = Url::parse(origin).ok()?.join(location).ok()?;
    let local = url.origin().ascii_serialization() == origin;
    let same_route = url
        .path()
        .trim_end_matches('/')
        .ends_with(path.trim_end_matches('/'));
    let carried = url
        .query_pairs()
        .any(|(_, v)| v.to_ascii_lowercase().contains(host));
    if carried && (local || same_route) {
        return Some(Move::WithParameter);
    }
    (same_route && !local).then_some(Move::Origin)
}

/// Methods `methods_allow_dangerous` looks for in `Allow` and `Public` (PATCH and CONNECT do not count).
const DANGEROUS_METHODS: [&str; 4] = ["TRACE", "TRACK", "PUT", "DELETE"];

const GIT_HEAD: &str = "/.git/HEAD";
const GIT_CONFIG: &str = "/.git/config";
const DS_STORE: &str = "/.DS_Store";
const BACKUP_ZIP: &str = "/backup.zip";

/// `Referrer-Policy` values that limit referrer leakage (`unsafe-url` and unknown ones do not count).
const VALID_REFERRER_POLICIES: [&str; 7] = [
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
];

/// Expected marker per probed file (text or binary signature; the body is already lossily decoded,
/// and the signatures are ASCII/control, so they survive).
fn has_marker(rel: &str, body: &str) -> bool {
    // A UTF-8 byte order mark is not part of the file's content.
    let body = body.strip_prefix('\u{feff}').unwrap_or(body);
    let t = body.trim();
    if rel == GIT_HEAD {
        t.starts_with("ref: ")
            || (matches!(t.len(), 40 | 64) && t.chars().all(|c| c.is_ascii_hexdigit()))
    } else if rel == GIT_CONFIG {
        t.lines().any(|l| l.trim_start().starts_with("[core]"))
    } else if rel == DS_STORE {
        // `.DS_Store` file signature (alignment 0x00000001 + "Bud1"); without `trim`, the NULs are part of the signature.
        body.starts_with("\0\0\0\u{1}Bud1")
    } else if rel == BACKUP_ZIP {
        // Local file header, end of directory (empty zip) or spanned: PK\x03\x04, PK\x05\x06, PK\x07\x08.
        ["\u{3}\u{4}", "\u{5}\u{6}", "\u{7}\u{8}"]
            .iter()
            .any(|sig| body.strip_prefix("PK").is_some_and(|r| r.starts_with(sig)))
    } else if rel == "/actuator/env" {
        json_has_key(body, "propertySources")
    } else if rel == "/openapi.json" {
        json_has_key(body, "openapi")
    } else if rel == "/swagger.json" {
        json_has_key(body, "swagger")
    } else if rel == "/api-docs" {
        json_has_key(body, "openapi") || json_has_key(body, "swagger")
    } else if rel == "/metrics" {
        body.lines().any(|l| l.starts_with("# HELP "))
    } else if rel == "/server-status" {
        body.contains("Apache Server Status for")
    } else {
        has_env_line(body)
    }
}

/// JSON object body with `"key":` as a key (text heuristic, not parsed: the content is not stored).
/// Requires it to start with `{`, so an HTML or text that merely mentions the word does not count.
fn json_has_key(body: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    body.trim_start().starts_with('{')
        && body
            .match_indices(&needle)
            .any(|(i, _)| body[i + needle.len()..].trim_start().starts_with(':'))
}

/// Any `KEY=...` line with a valid identifier (allows `export`).
fn has_env_line(body: &str) -> bool {
    // HTML with one attribute per line (Prettier) reads as `name=value` lines.
    if body.trim_start().starts_with('<') {
        return false;
    }
    body.lines().any(|l| {
        let l = l.trim_start();
        let l = l.strip_prefix("export ").unwrap_or(l).trim_start();
        l.split_once('=').is_some_and(|(k, _)| {
            let k = k.trim_end();
            k.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

/// Random 16-character suffix for paths that must not exist on the target.
fn off_origin_not_run(path: &str, status: u16) -> Stop {
    Stop::NotRun(format!(
        "{path} redirects ({status}) to another origin, which the scan does not follow: list the origin it lands on in targets.toml and scan that one"
    ))
}

fn redirect_not_run(path: &str, status: u16) -> Stop {
    Stop::NotRun(format!(
        "{path} answered a redirect ({status}): point [target.paths] at the page it lands on"
    ))
}

const PROBE_SHOWN: &str = "<probe>";

fn nonce() -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect()
}

fn path_of(t: &TestDef) -> Result<&str, Stop> {
    t.path
        .as_deref()
        .ok_or_else(|| Stop::NotRun("the check does not define path".into()))
}

fn credential(id: &Identity) -> (String, String) {
    match id.type_ {
        IdentityType::Cookie => ("Cookie".into(), id.value.clone()),
        IdentityType::Bearer => ("Authorization".into(), format!("Bearer {}", id.value)),
    }
}

fn header_lines(headers: &[(String, String)], secrets: &[String]) -> String {
    headers
        .iter()
        .map(|(k, v)| match shown_value(v) {
            // The size note skips the masking by name, which would hide it.
            Cow::Owned(note) => format!("{k}: {note}"),
            Cow::Borrowed(v) => {
                let masked = redact::redact_headers(&[(k.clone(), pre_scrub(v, secrets))]);
                format!("{k}: {}", masked[0].1)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `v`, or only its size when it is over `MAX_SHOWN_VALUE`.
fn shown_value(v: &str) -> Cow<'_, str> {
    if v.len() > MAX_SHOWN_VALUE {
        Cow::Owned(format!("({} bytes, not shown)", v.len()))
    } else {
        Cow::Borrowed(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load_catalog, Auth};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    struct Req {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
    }

    impl Req {
        fn h(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        }
    }

    struct Reply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    fn reply(status: u16, headers: &[(&str, &str)], body: &str) -> Option<Reply> {
        Some(Reply {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        })
    }

    struct Fixture {
        addr: SocketAddr,
        hits: Arc<AtomicUsize>,
    }

    impl Fixture {
        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    /// Minimal server: handler `None` = do not answer (keeps the connection open).
    fn spawn(handler: impl Fn(&Req) -> Option<Reply> + Send + Sync + 'static) -> Fixture {
        spawn_at("127.0.0.1:0", handler)
    }

    fn spawn_at(
        bind: &str,
        handler: impl Fn(&Req) -> Option<Reply> + Send + Sync + 'static,
    ) -> Fixture {
        let listener = TcpListener::bind(bind).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let counter = hits.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (handler, counter) = (handler.clone(), counter.clone());
                thread::spawn(move || serve(stream, &*handler, &counter));
            }
        });
        Fixture { addr, hits }
    }

    fn serve(
        mut stream: std::net::TcpStream,
        handler: &(dyn Fn(&Req) -> Option<Reply> + Send + Sync),
        counter: &AtomicUsize,
    ) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let method = line.split_whitespace().next().unwrap_or("").to_string();
        let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        counter.fetch_add(1, Ordering::SeqCst);
        match handler(&Req {
            method,
            path,
            headers,
        }) {
            Some(r) => {
                let mut out = format!("HTTP/1.1 {} X\r\n", r.status).into_bytes();
                for (k, v) in &r.headers {
                    out.extend(format!("{k}: {v}\r\n").bytes());
                }
                out.extend(
                    format!(
                        "Content-Length: {}\r\nConnection: close\r\n\r\n",
                        r.body.len()
                    )
                    .bytes(),
                );
                out.extend(&r.body);
                let _ = stream.write_all(&out); // the client may cut the read short (1 MB cap)
            }
            None => thread::sleep(Duration::from_secs(3)),
        }
    }

    fn identity(type_: IdentityType, value: &str, id: &str, expires: Option<&str>) -> Identity {
        Identity {
            value_env: None,
            type_,
            value: value.into(),
            resource_id: id.into(),
            expires_at: expires.map(str::to_string),
            label: None,
        }
    }

    fn auth(expires_b: Option<&str>) -> Auth {
        Auth {
            identity_a: identity(IdentityType::Cookie, "session=TOPSECRET-a-1234", "42", None),
            identity_b: identity(
                IdentityType::Cookie,
                "session=TOPSECRET-b-9f8e",
                "77",
                expires_b,
            ),
        }
    }

    fn target(url: String, auth: Option<Auth>) -> Target {
        Target {
            ca_file: None,
            url,
            owner: true,
            allowed_methods: vec!["GET".into(), "HEAD".into(), "OPTIONS".into()],
            follow_redirects: false,
            allow_private: true,
            auth,
            paths: Default::default(),
            base_path: None,
            credential: None,
        }
    }

    const NOW: &str = "2026-11-08T00:00:00Z";

    fn catalog(check: &str, method: &str, path_line: &str) -> Catalog {
        load_catalog(&format!(
            "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"{method}\"\n{path_line}\ncheck = \"{check}\"\ncriterion = \"x\"\n"
        ))
        .unwrap()
    }

    fn run_one(
        check: &str,
        method: &str,
        path_line: &str,
        fx: &Fixture,
        auth: Option<Auth>,
    ) -> Finding {
        let t = target(format!("http://{}", fx.addr), auth);
        run(
            &catalog(check, method, path_line),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0)
    }

    /// `run_one` with a path set after `load_catalog`, which refuses one the redactor would mask (#17):
    /// the runner still masks the request line as a second layer.
    fn run_one_with_path(check: &str, path: &str, fx: &Fixture, auth: Option<Auth>) -> Finding {
        let mut cat = catalog(check, "GET", "path = \"/\"");
        cat.tests[0].path = Some(path.to_string());
        let t = target(format!("http://{}", fx.addr), auth);
        run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0)
    }

    fn csp_with(check: &str, value: Option<&'static str>) -> Finding {
        let fx = spawn(move |_| match value {
            Some(v) => reply(200, &[("Content-Security-Policy", v)], "ok"),
            None => reply(200, &[], "ok"),
        });
        run_one(check, "GET", "path = \"/\"", &fx, None)
    }

    const SCRIPT: &str = "csp_script_unsafe_inline";
    const STYLE: &str = "csp_style_unsafe_inline";

    /// (vulnerable script, vulnerable style) for a given CSP.
    fn csp_pair(value: Option<&'static str>) -> (bool, bool) {
        let (a, b) = (csp_with(SCRIPT, value), csp_with(STYLE, value));
        assert_eq!((&a.status, &b.status), (&Status::Ran, &Status::Ran));
        (
            a.evidence.starts_with("VULNERABLE"),
            b.evidence.starts_with("VULNERABLE"),
        )
    }

    #[test]
    fn runner_csp_unsafe_script_flags_only_script() {
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'self' 'UNSAFE-INLINE'"
            )),
            (true, false)
        );
        assert_eq!(
            csp_pair(Some("default-src 'self'; script-src 'self' 'unsafe-eval'")),
            (true, false)
        );
    }

    #[test]
    fn runner_csp_tolerates_unsafe_inline_with_nonce_or_strict_dynamic_but_not_eval() {
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'self' 'nonce-abc123' 'unsafe-inline'"
            )),
            (false, false)
        );
        // Case-insensitive ('NONCE-') and hashes ('sha256-'):
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'self' 'NONCE-ABC123' 'unsafe-inline'"
            )),
            (false, false)
        );
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'sha256-RFWz2N1l2Hz7hf2DZty8X580Ka80UAAMdOW647U7V9U=' 'unsafe-inline'"
            )),
            (false, false)
        );
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'strict-dynamic' 'unsafe-inline'"
            )),
            (false, false)
        );
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline' 'unsafe-eval'"
            )),
            (true, false)
        );
    }

    #[test]
    fn runner_csp_unsafe_style_flags_only_style() {
        // example.com: strict script, style with unsafe-inline.
        assert_eq!(
            csp_pair(Some("script-src 'self'; style-src 'self' 'unsafe-inline'")),
            (false, true)
        );
    }

    #[test]
    fn runner_csp_strict_both_ok() {
        let strict = "default-src 'self'; style-src-attr 'unsafe-inline'; script-src 'self'";
        assert_eq!(csp_pair(Some(strict)), (false, false));
        let f = csp_with(SCRIPT, Some(strict));
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_csp_absent_script_vulnerable_and_style_ok_covered() {
        assert_eq!(csp_pair(None), (true, false));
        let f = csp_with(STYLE, None);
        assert_eq!(
            f.evidence,
            "OK: no CSP, covered by headers-csp-script-unsafe"
        );
    }

    #[test]
    fn runner_csp_unsafe_default_src_without_own_directive() {
        assert_eq!(csp_pair(Some("default-src 'unsafe-inline'")), (true, true));
        // without a directive of their own or default-src, neither scripts nor styles are restricted
        assert_eq!(csp_pair(Some("frame-ancestors 'self'")), (true, true));
    }

    /// Like `csp_with`, but with one `Content-Security-Policy` header per policy.
    fn csp_headers(check: &str, values: &'static [&'static str]) -> Finding {
        let fx = spawn(move |_| {
            let headers: Vec<(&str, &str)> = values
                .iter()
                .map(|v| ("Content-Security-Policy", *v))
                .collect();
            reply(200, &headers, "ok")
        });
        run_one(check, "GET", "path = \"/\"", &fx, None)
    }

    fn csp_vuln(check: &str, value: &'static str) -> bool {
        let f = csp_with(check, Some(value));
        assert_eq!(f.status, Status::Ran);
        f.evidence.starts_with("VULNERABLE")
    }

    #[test]
    fn runner_csp_script_src_elem_and_attr_with_unsafe_inline_are_vulnerable() {
        assert!(csp_vuln(
            SCRIPT,
            "script-src 'self'; script-src-elem 'self' 'unsafe-inline'"
        ));
        assert!(csp_vuln(
            SCRIPT,
            "script-src 'self'; script-src-attr 'unsafe-inline'"
        ));
        // a stricter specific directive wins over a permissive script-src
        assert!(!csp_vuln(
            SCRIPT,
            "script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'"
        ));
    }

    #[test]
    fn runner_csp_style_src_elem_with_unsafe_inline_is_vulnerable() {
        assert!(csp_vuln(
            STYLE,
            "default-src 'self'; style-src 'self'; style-src-elem 'unsafe-inline'"
        ));
        assert!(!csp_vuln(
            STYLE,
            "default-src 'unsafe-inline'; style-src-elem 'self'"
        ));
    }

    #[test]
    fn runner_csp_uses_the_first_occurrence_of_each_directive() {
        assert!(!csp_vuln(
            SCRIPT,
            "script-src 'self'; script-src 'unsafe-inline'"
        ));
        assert!(csp_vuln(
            SCRIPT,
            "script-src 'unsafe-inline'; script-src 'self'"
        ));
    }

    #[test]
    fn runner_csp_malformed_nonce_or_hash_does_not_suppress_unsafe_inline() {
        assert!(csp_vuln(SCRIPT, "script-src 'nonce-' 'unsafe-inline'"));
        assert!(csp_vuln(SCRIPT, "script-src 'sha256-' 'unsafe-inline'"));
        assert!(csp_vuln(SCRIPT, "script-src nonce-abc 'unsafe-inline'"));
        assert!(!csp_vuln(
            SCRIPT,
            "script-src 'nonce-abc123==' 'unsafe-inline'"
        ));
    }

    #[test]
    fn runner_csp_nonce_suppresses_unsafe_inline_in_styles_but_strict_dynamic_does_not() {
        assert!(!csp_vuln(
            STYLE,
            "style-src 'self' 'nonce-abc123' 'unsafe-inline'"
        ));
        assert!(csp_vuln(
            STYLE,
            "style-src 'strict-dynamic' 'unsafe-inline'"
        ));
    }

    #[test]
    fn runner_csp_multiple_headers_intersect() {
        // frame-ancestors does not restrict scripts, but the other policy does
        let f = csp_headers(SCRIPT, &["frame-ancestors 'none'", "default-src 'self'"]);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
        let f = csp_headers(SCRIPT, &["script-src 'unsafe-inline'", "script-src 'self'"]);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
        let f = csp_headers(
            SCRIPT,
            &["script-src 'unsafe-inline'", "default-src 'unsafe-inline'"],
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        let f = csp_headers(STYLE, &["style-src 'unsafe-inline'", "style-src 'self'"]);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    fn cors_fixture(vulnerable: bool) -> Fixture {
        spawn(move |r| {
            let origin = r.h("origin").unwrap_or("").to_string();
            let own = format!("http://{}", r.h("host").unwrap_or(""));
            if vulnerable || origin == own {
                reply(
                    204,
                    &[
                        ("Access-Control-Allow-Origin", &origin),
                        ("Access-Control-Allow-Credentials", "true"),
                    ],
                    "",
                )
            } else {
                reply(204, &[], "")
            }
        })
    }

    #[test]
    fn runner_cors_reflects_foreign_origin_with_credentials() {
        let f = run_one(
            "cors_matrix",
            "OPTIONS",
            "path = \"/api/*\"",
            &cors_fixture(true),
            None,
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert_eq!(f.request.matches("OPTIONS ").count(), 3);
        assert!(f
            .request
            .to_ascii_lowercase()
            .contains("access-control-request-method: get"));
    }

    #[test]
    fn runner_cors_own_origin_only_is_not_a_finding() {
        let f = run_one(
            "cors_matrix",
            "OPTIONS",
            "path = \"/api/*\"",
            &cors_fixture(false),
            None,
        );
        assert_eq!(f.status, Status::Ran);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_auth_bypass_detects_open_path_against_baseline() {
        let fx = spawn(|r| {
            if r.path == "/admin" {
                reply(200, &[], "panel")
            } else {
                reply(404, &[], "nothing")
            }
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.request.contains("/sentihelx-"));
    }

    #[test]
    fn runner_auth_bypass_redirect_and_catch_all_are_not_findings() {
        let redir = spawn(|r| {
            if r.path == "/admin" {
                reply(302, &[("Location", "/login")], "")
            } else {
                reply(404, &[], "x")
            }
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &redir,
            None,
        );
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
        assert!(f.evidence.contains("Location: /login"));
        // SPA: everything answers 200 with the same body, there is no content different from the baseline
        let spa = spawn(|_| reply(200, &[], "<html>app</html>"));
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &spa,
            None,
        );
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_no_check_keeps_the_response_body() {
        let fx = spawn(|_| reply(200, &[], "name,email\nana,ana@x.test"));
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(!format!("{f:?}").contains("ana@x.test"), "{f:?}");
        assert!(
            f.response.contains("(body omitted, 25 bytes)"),
            "{}",
            f.response
        );
    }

    #[test]
    fn runner_trace_echo_reports_the_fact_and_not_the_echoed_headers() {
        // A gateway adds a header of its own before TRACE echoes the request.
        let fx = spawn(|r| {
            let marker = r.h("x-sentihelx-trace").unwrap_or_default();
            reply(200, &[], &format!("X-Gateway-User: ana@x.test\n{marker}"))
        });
        let t = target(format!("http://{}", fx.addr), None);
        let mut t = t;
        t.allowed_methods.push("TRACE".into());
        let f = run(
            &catalog("methods_trace_enabled", "TRACE", "path = \"/\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(!format!("{f:?}").contains("ana@x.test"), "{f:?}");
        assert!(
            f.response
                .contains("request header value in the body: present"),
            "{}",
            f.response
        );
    }

    #[test]
    fn runner_auth_bypass_says_whether_the_body_has_a_password_field() {
        for (body, expected) in [
            ("<input type=\"password\">", "present"),
            ("<INPUT TYPE='Password' name=p>", "present"),
            ("<input type=password>", "present"),
            ("<h1>Admin panel</h1>", "absent"),
        ] {
            let fx = spawn(move |r| match r.path.as_str() {
                "/admin" => reply(200, &[], body),
                _ => reply(404, &[], "nothing"),
            });
            let f = run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            );
            assert_eq!(
                f.evidence.ends_with("; the body has a password field"),
                expected == "present",
                "{body}: {}",
                f.evidence
            );
            assert!(
                f.response
                    .contains(&format!("password field in the body: {expected}")),
                "{body}: {}",
                f.response
            );
        }
    }

    #[test]
    fn secrets_include_the_percent_decoded_form_of_each_value() {
        let fx = spawn(|_| reply(302, &[("Location", "/u/s:FAKEVALUE/x+y")], ""));
        let mut t = target(format!("http://{}", fx.addr), None);
        t.credential = Some(config::Credential {
            type_: config::CredentialType::Cookie,
            name: None,
            value: "sid=s%3AFAKEVALUE%2Fx%2By".into(),
            value_env: None,
            expires_at: None,
        });
        let f = run(
            &catalog("cookie_flags", "GET", "path = \"/\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert!(!format!("{f:?}").contains("FAKEVALUE"), "{f:?}");
    }

    #[test]
    fn runner_oversized_header_values_are_not_shown_not_even_in_part() {
        const BIG: usize = 9000;
        let fx = spawn(|_| {
            let token = format!("ghp_{}", "A".repeat(BIG));
            let cookie = format!("{}=1", "n".repeat(BIG));
            reply(
                302,
                &[
                    ("Location", &format!("/next?x={token}")),
                    ("X-Debug", &token),
                    ("Server", &format!("nginx/1.2 {token}")),
                    ("Set-Cookie", &cookie),
                ],
                "",
            )
        });
        for check in ["cookie_flags", "security_headers"] {
            let f = run_one(check, "GET", "path = \"/\"", &fx, None);
            let dump = format!("{f:?}");
            assert!(!dump.contains("AAAAAAAA"), "{check}: {}", f.evidence);
            assert!(!dump.contains("nnnnnnnn"), "{check}: {}", f.evidence);
            assert!(
                f.response.contains("x-debug: (9004 bytes, not shown)"),
                "{}",
                f.response
            );
            assert!(
                f.evidence.contains("(9012 bytes, not shown)"),
                "{}",
                f.evidence
            );
        }
    }

    #[test]
    fn cookie_verdicts_mask_a_token_shaped_cookie_name() {
        let line = format!("ghp_{}=1", "a".repeat(36));
        for v in [cookie_verdict(&[&line], true), samesite_verdict(&[&line])] {
            assert!(v.contains("'[REDACTED]'") && !v.contains("ghp_"), "{v}");
        }
    }

    const IDOR_LINE: &str = "path_template = \"/api/resource/{id}\"";

    #[test]
    fn runner_idor_detects_cross_read() {
        let fx = spawn(|r| {
            if r.h("cookie").is_none() {
                return reply(401, &[], "sign in");
            }
            let owner = if r.path.ends_with("42") { 'a' } else { 'b' };
            let body = format!("{{\"owner\":\"{owner}\",\"email\":\"{owner}@x.test\"}}");
            reply(200, &[], &body)
        });
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.request.contains("/api/resource/42"));
        // A's data is what leaked: the report keeps its size, never the body.
        for part in [&f.response, &f.evidence, &f.request] {
            assert!(
                !part.contains("a@x.test") && !part.contains("owner"),
                "{part}"
            );
        }
        assert!(
            f.response.contains("(body omitted, 32 bytes)"),
            "{}",
            f.response
        );
    }

    /// Server that records the received paths; answers 200 "panel" to `open` and 404 to the rest.
    fn recording(open: &'static [&'static str]) -> (Fixture, Arc<std::sync::Mutex<Vec<String>>>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let fx = spawn(move |r| {
            s.lock().unwrap().push(r.path.clone());
            if open.contains(&r.path.as_str()) {
                reply(200, &[], "panel")
            } else {
                reply(404, &[], "nothing")
            }
        });
        (fx, seen)
    }

    fn run_paths(
        check: &str,
        path_line: &str,
        fx: &Fixture,
        auth: Option<Auth>,
        paths: &[(&str, &str)],
    ) -> Finding {
        let mut t = target(format!("http://{}", fx.addr), auth);
        for (k, v) in paths {
            t.paths.insert(k.to_string(), v.to_string());
        }
        run(
            &catalog(check, "GET", path_line),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0)
    }

    #[test]
    fn runner_override_auth_bypass_requests_the_new_path_not_the_catalog_one() {
        let (fx, seen) = recording(&["/panel"]);
        let f = run_paths(
            "auth_bypass_baseline",
            "path = \"/admin\"",
            &fx,
            None,
            &[("t", "/panel")],
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(
            f.request.contains("GET http://") && f.request.contains("/panel"),
            "{}",
            f.request
        );
        assert!(!f.request.contains("/admin"), "{}", f.request);
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&"/panel".to_string()), "{seen:?}");
        assert!(!seen.contains(&"/admin".to_string()), "{seen:?}");
        // the baseline is still the random path
        assert!(
            seen.iter().any(|p| p.starts_with("/sentihelx-")),
            "{seen:?}"
        );
    }

    fn based_target(fx: &Fixture, base: &str, auth: Option<Auth>) -> Target {
        let mut t = target(format!("http://{}", fx.addr), auth);
        t.base_path = Some(base.to_string());
        t
    }

    #[test]
    fn runner_base_path_keeps_every_request_of_the_full_catalog_below_the_prefix() {
        // A live home page: a site that answers 404 to all of it is not what this test is about.
        let (fx, seen) = recording(&["/app/"]);
        let t = based_target(&fx, "/app", Some(auth(None)));
        let cat = load_catalog(crate::config::DEFAULT_CATALOG).unwrap();
        let findings = run(&cat, &t, fx.addr, NOW, &mut |_| {});
        let seen = seen.lock().unwrap();
        // 1 + 1 csp, 3 preflights (an IP has no lookalikes) + 2 GETs of cors, 2 auth-bypass, 1 idor, 1 cookies, 1 samesite, 1 headers, 1 baseline + 11 probes of
        // exposed-files, 1 allow-dangerous, 1 open-redirect (its first answer is a 404, which stops it); TRACE is not
        // in the allowed methods and sends nothing. Plus one `/` each for auth-bypass and exposed-files, whose 404
        // makes them ask whether the whole site answers that.
        assert_eq!(seen.len(), 29, "{seen:?}");
        assert_eq!(fx.hits(), 29);
        assert!(seen.iter().all(|p| p.starts_with("/app/")), "{seen:?}");
        // Only the path: the open-redirect probe carries `https://` in its query on purpose.
        assert!(
            seen.iter()
                .all(|p| !p.split('?').next().unwrap().contains("//")),
            "{seen:?}"
        );
        // Both baselines (auth-bypass and exposed-files) are random paths: the auth-bypass one is a literal in
        // the check, not in the TestDef, so a prefix applied only to the TestDef leaves it at the root.
        let random = |prefix: &str| seen.iter().filter(|p| p.starts_with(prefix)).count();
        assert_eq!(random("/app/sentihelx-"), 2, "{seen:?}");
        assert_eq!(random("/sentihelx-"), 0, "{seen:?}");
        assert_eq!(findings.len(), 12);
        for f in &findings {
            // The fixture sets no cookie and sends no Allow (the requests were still sent and counted above), and
            // TRACE is not allowed.
            let unrun = match f.test_id.as_str() {
                "cookies-samesite" => Some("no cookies set"),
                "methods-allow-dangerous" => Some("no Allow or Public header: the server does not say which methods it accepts, so there is nothing to judge"),
                "methods-trace-enabled" => Some("method not allowed: this check sends TRACE, and allowed_methods in targets.toml does not list it. The owner can add it there"),
                "idor-second-identity" => Some(
                    "identity A could not read its own resource (404, 7 bytes): check its value and resource_id, and the path in [target.paths]",
                ),
                "open-redirect-param" => Some("/login answered 404: there is no such route"),
                "cors-reflected-credentials" => Some(
                    "no preflight reflected a foreign origin and GET /api/* answered 404: point [target.paths] cors-reflected-credentials at an existing API route",
                ),
                _ => None,
            };
            if let Some(reason) = unrun {
                assert_eq!(f.status, Status::NotRun(reason.into()), "{}", f.test_id);
            } else {
                assert_eq!(f.status, Status::Ran, "{}: {:?}", f.test_id, f.status);
            }
        }
    }

    #[test]
    fn runner_base_path_prefixes_the_override_instead_of_replacing_it() {
        let (fx, seen) = recording(&["/app/panel"]);
        let mut t = based_target(&fx, "/app", None);
        t.paths.insert("t".into(), "/panel".into());
        let f = run(
            &catalog("auth_bypass_baseline", "GET", "path = \"/admin\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&"/app/panel".to_string()), "{seen:?}");
        assert!(!seen.contains(&"/panel".to_string()), "{seen:?}");
        assert!(!seen.contains(&"/app/admin".to_string()), "{seen:?}");
    }

    #[test]
    fn runner_base_path_stops_checks_whose_path_leaves_the_prefix_without_a_request() {
        let (fx, seen) = recording(&[]);
        let mut t = based_target(&fx, "/app", Some(auth(None)));
        t.paths.insert("override".into(), "/..;/admin".into());
        t.paths
            .insert("overlong".into(), "/%C0%AE%C0%AE/admin".into());
        // A resource_id that `Url` leaves alone but a server may read as `..`.
        let mut idor_target = t.clone();
        if let Some(a) = idor_target.auth.as_mut() {
            a.identity_a.resource_id = "..;".into();
        }
        let test = |id: &str, check: &str, line: &str| {
            format!(
                "[[test]]\nid = \"{id}\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\n{line}\ncheck = \"{check}\"\ncriterion = \"x\"\n"
            )
        };
        let src = [
            test("control", "security_headers", "path = \"/ok\""),
            test("no-slash", "security_headers", "path = \"admin\""),
            test("dotdot", "security_headers", "path = \"/../x\""),
            test("encoded-dotdot", "security_headers", "path = \"/%2e%2e/x\""),
            test("override", "auth_bypass_baseline", "path = \"/admin\""),
            test("overlong", "auth_bypass_baseline", "path = \"/admin\""),
        ]
        .concat();
        let findings = run(&load_catalog(&src).unwrap(), &t, fx.addr, NOW, &mut |_| {});
        let status = |id: &str| {
            findings
                .iter()
                .find(|f| f.test_id == id)
                .unwrap()
                .status
                .clone()
        };
        assert_eq!(status("control"), Status::Ran);
        for id in [
            "no-slash",
            "dotdot",
            "encoded-dotdot",
            "override",
            "overlong",
        ] {
            assert_eq!(
                status(id),
                Status::NotRun("path leaves base_path".into()),
                "{id}"
            );
        }
        let idor = test(
            "idor",
            "idor_cross_identity",
            "path_template = \"/api/resource/{id}\"",
        );
        let f = run(
            &load_catalog(&idor).unwrap(),
            &idor_target,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_eq!(f.status, Status::NotRun("path leaves base_path".into()));
        assert_eq!(f.request, "");
        // Only the control check sent anything, and everything it sent is below the prefix.
        assert_eq!(*seen.lock().unwrap(), vec!["/app/ok".to_string()]);
        assert_eq!(fx.hits(), 1);
    }

    #[test]
    fn runner_without_override_auth_bypass_requests_the_catalog_path() {
        let (fx, seen) = recording(&["/admin"]);
        let f = run_paths("auth_bypass_baseline", "path = \"/admin\"", &fx, None, &[]);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&"/admin".to_string()), "{seen:?}");
        assert!(!seen.contains(&"/panel".to_string()), "{seen:?}");
    }

    #[test]
    fn runner_override_idor_uses_the_new_template_with_id_of_a() {
        let (fx, seen) = recording(&["/v1/orders/42", "/v1/orders/77"]);
        let f = run_paths(
            "idor_cross_identity",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
            &[("t", "/v1/orders/{id}")],
        );
        assert!(f.request.contains("/v1/orders/42"), "{}", f.request);
        let seen = seen.lock().unwrap();
        assert_eq!(*seen, ["/v1/orders/42", "/v1/orders/77", "/v1/orders/42"]);
    }

    #[test]
    fn runner_without_override_idor_uses_the_catalog_template() {
        let (fx, seen) = recording(&["/api/resource/42", "/api/resource/77"]);
        run_paths("idor_cross_identity", IDOR_LINE, &fx, Some(auth(None)), &[]);
        assert_eq!(
            *seen.lock().unwrap(),
            ["/api/resource/42", "/api/resource/77", "/api/resource/42"]
        );
    }

    #[test]
    fn runner_override_of_another_check_does_not_affect_this_one() {
        let (fx, seen) = recording(&[]);
        run_paths(
            "auth_bypass_baseline",
            "path = \"/admin\"",
            &fx,
            None,
            &[("other", "/panel")],
        );
        assert!(seen.lock().unwrap().contains(&"/admin".to_string()));
    }

    #[test]
    fn runner_override_on_check_with_path_and_path_template_replaces_what_the_check_reads() {
        let cat = load_catalog(
            "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath = \"/old\"\npath_template = \"/unused/{id}\"\ncheck = \"security_headers\"\ncriterion = \"x\"\n",
        )
        .unwrap();
        let (fx, seen) = recording(&[]);
        let mut t = target(format!("http://{}", fx.addr), None);
        t.paths.insert("t".into(), "/new".into());
        run(&cat, &t, fx.addr, NOW, &mut |_| {});
        assert_eq!(*seen.lock().unwrap(), vec!["/new".to_string()]);
    }

    #[test]
    fn runner_idor_403_is_not_a_finding() {
        let fx = spawn(|r| {
            let b = r.h("cookie").unwrap_or("").contains("-b-");
            if b && r.path.ends_with("42") {
                reply(403, &[], "forbidden")
            } else {
                reply(200, &[], &r.path)
            }
        });
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        );
        assert_eq!(f.status, Status::Ran);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_idor_without_identity_or_expired_is_not_run_without_request() {
        let fx = spawn(|_| reply(200, &[], "data"));
        let f = run_one("idor_cross_identity", "GET", IDOR_LINE, &fx, None);
        assert_eq!(f.status, Status::NotRun("second identity missing: this check compares two test users, and targets.toml has none. The owner can add them (README, \"Compare two users\")".into()));
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(Some("2026-11-01T00:00:00Z"))),
        );
        assert_eq!(f.status, Status::NotRun("credential expired".into()));
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_path_that_changes_the_origin_is_not_run_without_request() {
        let fx = spawn(|_| reply(200, &[], "data"));
        // With the fixture's port, `.evil.example/x` does not even parse (the host sticks to the port
        // digits); against an origin without a port it would give `app.example.evil.example`, which covers the same check.
        for (path, msg) in [
            (
                "@evil.example/x",
                "path '@evil.example/x' changes the target's origin",
            ),
            (
                ".evil.example/x",
                "invalid path '.evil.example/x': invalid port number",
            ),
            (":8443/x", "invalid path ':8443/x': invalid port number"),
        ] {
            let f = run_one(
                "security_headers",
                "GET",
                &format!("path = \"{path}\""),
                &fx,
                None,
            );
            assert_eq!(f.status, Status::NotRun(msg.into()));
        }
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_path_that_changes_host_or_port_of_a_portless_origin_is_not_run() {
        let fx = spawn(|_| reply(200, &[], "data"));
        for path in [".evil.example/x", ":8443/x"] {
            let t = target("http://app.example".into(), None);
            let cat = catalog("security_headers", "GET", &format!("path = \"{path}\""));
            let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
            assert_eq!(
                f.status,
                Status::NotRun(format!("path '{path}' changes the target's origin"))
            );
        }
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_idor_with_template_that_changes_the_origin_does_not_send_the_credential() {
        let fx = spawn(|_| reply(200, &[], "data"));
        let f = run_one(
            "idor_cross_identity",
            "GET",
            "path_template = \"@other.host/{id}\"",
            &fx,
            Some(auth(None)),
        );
        assert_eq!(
            f.status,
            Status::NotRun("path '@other.host/42' changes the target's origin".into())
        );
        assert_eq!(fx.hits(), 0);
        assert_eq!(f.request, "");
    }

    #[test]
    fn runner_normal_path_still_works() {
        let fx = spawn(|_| reply(200, &[], "ok"));
        let f = run_one("security_headers", "GET", "path = \"/x\"", &fx, None);
        assert_eq!(f.status, Status::Ran);
        assert_eq!(fx.hits(), 1);
    }

    #[test]
    fn runner_429_is_degraded() {
        let fx = spawn(|_| reply(429, &[], "slow down"));
        let f = run_one("csp_script_unsafe_inline", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    #[test]
    fn runner_timeout_is_timed_out_and_the_run_continues() {
        let hang = spawn(|r| {
            if r.path == "/" {
                None
            } else {
                reply(404, &[], "x")
            }
        });
        let t = target(format!("http://{}", hang.addr), None);
        let cat = load_catalog(
            "[[test]]\nid=\"a\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n\
             [[test]]\nid=\"b\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/x\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n",
        )
        .unwrap();
        let out = run_with_timeout(
            &cat,
            &t,
            hang.addr,
            NOW,
            Duration::from_millis(300),
            &mut |_| {},
        );
        assert!(
            matches!(out[0].status, Status::TimedOut(_)),
            "{:?}",
            out[0].status
        );
        assert_eq!(out[1].status, Status::Ran);
    }

    #[test]
    fn runner_disallowed_method_never_reaches_the_server() {
        let fx = spawn(|_| reply(200, &[], "x"));
        // TRACE loads in a catalog but the default target does not allow it.
        let f = run_one(
            "csp_script_unsafe_inline",
            "TRACE",
            "path = \"/\"",
            &fx,
            None,
        );
        assert_eq!(f.status, Status::NotRun("method not allowed: this check sends TRACE, and allowed_methods in targets.toml does not list it. The owner can add it there".into()));
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_redirect_is_not_followed_and_keeps_location() {
        let dest = spawn(|_| reply(200, &[], "destination"));
        let loc = format!("http://{}/landing", dest.addr);
        let loc2 = loc.clone();
        let src = spawn(move |_| reply(302, &[("Location", &loc2)], ""));
        let f = run_one(
            "csp_script_unsafe_inline",
            "GET",
            "path = \"/\"",
            &src,
            None,
        );
        assert_eq!(dest.hits(), 0);
        assert!(f.evidence.contains(&loc), "{}", f.evidence);
        // A redirect has no page for a CSP to protect: no verdict, never VULNERABLE.
        assert!(
            matches!(&f.status, Status::NotRun(r) if r.contains("answered a redirect (302)")),
            "{:?}",
            f.status
        );
    }

    #[test]
    fn runner_security_headers_on_a_redirect_checks_only_hsts_and_banner() {
        let bare = spawn(|_| reply(302, &[("Location", "/login")], ""));
        let f = run_one("security_headers", "GET", "path = \"/\"", &bare, None);
        assert!(
            matches!(&f.status, Status::NotRun(r) if r.contains("answered a redirect (302)")),
            "{:?} {}",
            f.status,
            f.evidence
        );
        let banner = spawn(|_| reply(301, &[("Location", "/x"), ("Server", "nginx/1.18.0")], ""));
        let f = run_one("security_headers", "GET", "path = \"/\"", &banner, None);
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence.contains("nginx/1.18.0") || f.evidence.contains("version"),
            "{}",
            f.evidence
        );
        assert!(
            !f.evidence.contains("missing X-Content-Type-Options"),
            "{}",
            f.evidence
        );
    }

    #[test]
    fn runner_random_probes_do_not_change_the_evidence_between_scans() {
        // Echoes every probe back in a Location, the way a trailing-slash redirect does.
        let fx = spawn(|r| {
            let loc = format!("{}/", r.path.split('?').next().unwrap_or("/"));
            let q = r.path.split_once('=').map(|(_, v)| v.to_owned());
            reply(302, &[("Location", q.as_deref().unwrap_or(&loc))], "")
        });
        for check in [
            "open_redirect_param",
            "auth_bypass_baseline",
            "exposed_files",
        ] {
            let line = if check == "open_redirect_param" {
                "path = \"/login\""
            } else {
                "path = \"/\""
            };
            let a = run_one(check, "GET", line, &fx, None);
            let b = run_one(check, "GET", line, &fx, None);
            assert_eq!(a.evidence, b.evidence, "{check}");
            assert_ne!(a.request, b.request, "{check}: the probes must differ");
        }
    }

    /// Sets environment variables and restores them on exit, also if the test panics.
    struct EnvGuard(Vec<(String, Option<std::ffi::OsString>)>);

    impl EnvGuard {
        fn set(vars: &[&str], value: &str) -> Self {
            let saved = vars
                .iter()
                .map(|v| ((*v).to_owned(), std::env::var_os(v)))
                .collect();
            for v in vars {
                std::env::set_var(v, value);
            }
            Self(saved)
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (v, old) in self.0.drain(..) {
                match old {
                    Some(o) => std::env::set_var(&v, o),
                    None => std::env::remove_var(&v),
                }
            }
        }
    }

    #[test]
    fn runner_env_guard_restores_even_on_panic() {
        const VAR: &str = "SENTIHELX_TEST_ENV_GUARD";
        std::env::set_var(VAR, "before");
        let r = std::panic::catch_unwind(|| {
            let _g = EnvGuard::set(&[VAR, "SENTIHELX_TEST_ENV_GUARD_NEW"], "during");
            assert_eq!(std::env::var(VAR).unwrap(), "during");
            panic!("on purpose");
        });
        assert!(r.is_err());
        assert_eq!(std::env::var(VAR).unwrap(), "before");
        assert_eq!(std::env::var_os("SENTIHELX_TEST_ENV_GUARD_NEW"), None);
        std::env::remove_var(VAR);
    }

    #[test]
    fn runner_ignores_env_proxy() {
        let proxy = spawn(|_| reply(200, &[], "proxy"));
        let real = spawn(|_| {
            reply(
                200,
                &[("Content-Security-Policy", "default-src 'self'")],
                "real",
            )
        });
        let _guard = EnvGuard::set(
            &["HTTP_PROXY", "http_proxy"],
            &format!("http://{}", proxy.addr),
        );
        let t = target(format!("http://pinned.invalid:{}", real.addr.port()), None);
        let f = run(
            &catalog("csp_script_unsafe_inline", "GET", "path = \"/\""),
            &t,
            real.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_eq!(proxy.hits(), 0);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_pinned_ip_is_not_resolved_again() {
        // The host does not resolve in DNS: it only answers if the client uses the pinned IP.
        let fx = spawn(|_| {
            reply(
                200,
                &[("Content-Security-Policy", "default-src 'self'")],
                "ok",
            )
        });
        let t = target(format!("http://pinned.invalid:{}", fx.addr.port()), None);
        let f = run(
            &catalog("csp_script_unsafe_inline", "GET", "path = \"/\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_eq!(f.status, Status::Ran, "{f:?}");
        assert_eq!(fx.hits(), 1);
    }

    #[test]
    fn runner_body_is_cut_at_1_mb() {
        let big = "a".repeat(2 * 1024 * 1024);
        let fx = spawn(move |_| reply(200, &[], &big));
        let client = build_client("127.0.0.1", fx.addr, Duration::from_secs(5), &[]).unwrap();
        let r = match fetch(
            &client,
            "GET",
            &format!("http://{}/", fx.addr),
            &[],
            None,
            REQUEST_TIMEOUT,
        ) {
            Ok(r) => r,
            Err(e) => panic!("{}", stop_text(Err(e))),
        };
        assert_eq!((r.status, r.body.len()), (200, 1024 * 1024));
    }

    fn root_with(check: &str, headers: &'static [(&'static str, &'static str)]) -> Finding {
        let fx = spawn(move |_| reply(200, headers, "ok"));
        run_one(check, "GET", "path = \"/\"", &fx, None)
    }

    #[test]
    fn runner_cookies_without_flags_is_a_finding_without_values() {
        let f = root_with(
            "cookie_flags",
            &[
                ("Set-Cookie", "sid=SECRET-VALUE-1; Path=/"),
                ("Set-Cookie", "ok=v2; Secure; HttpOnly; SameSite=Lax"),
            ],
        );
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence
                .starts_with("VULNERABLE: cookie 'sid' [34b36454cab2] without HttpOnly"),
            "{}",
            f.evidence
        );
        assert!(f.evidence.contains("SameSite absent"), "{}", f.evidence);
        assert!(!f.evidence.contains("'ok' without"));
        assert!(!format!("{f:?}").contains("SECRET-VALUE"));
    }

    #[test]
    fn runner_cookies_complete_or_absent_are_ok() {
        let f = root_with(
            "cookie_flags",
            &[("Set-Cookie", "a=1; secure; httponly; samesite=strict")],
        );
        assert!(f.evidence.starts_with("OK: 1 cookie"), "{}", f.evidence);
        assert_eq!(root_with("cookie_flags", &[]).evidence, "OK: no cookies");
    }

    #[test]
    fn runner_cookies_429_is_not_ok() {
        let fx = spawn(|_| reply(429, &[], "x"));
        let f = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    /// One response with the given `Set-Cookie` lines; the finding of `cookie_samesite` and the requests it took.
    fn samesite_of(lines: &[&str]) -> (Finding, usize) {
        let lines: Vec<String> = lines.iter().map(|l| (*l).to_string()).collect();
        let fx = spawn(move |_| {
            let headers: Vec<(&str, &str)> =
                lines.iter().map(|l| ("Set-Cookie", l.as_str())).collect();
            reply(200, &headers, "ok")
        });
        let f = run_one("cookie_samesite", "GET", "path = \"/\"", &fx, None);
        (f, fx.hits())
    }

    fn samesite_evidence(line: &str) -> String {
        samesite_of(&[line]).0.evidence
    }

    #[test]
    fn runner_samesite_none_without_secure_is_vulnerable_where_cookie_flags_says_ok() {
        // Over http `cookie_flags` does not evaluate Secure, so this cookie passes it: the gap the new check closes.
        let line: &'static str = "sid=SECRET-VALUE-1; HttpOnly; SameSite=None";
        let fx = spawn(move |_| reply(200, &[("Set-Cookie", line)], "ok"));
        let flags = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
        assert!(flags.evidence.starts_with("OK"), "{}", flags.evidence);
        let (f, hits) = samesite_of(&["sid=SECRET-VALUE-1; HttpOnly; SameSite=None"]);
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence.starts_with(
                "VULNERABLE: cookie 'sid' [34b36454cab2] has SameSite=None without Secure"
            ),
            "{}",
            f.evidence
        );
        assert_eq!(hits, 1);
        assert!(!format!("{f:?}").contains("SECRET-VALUE"));
        // The same cookie with Secure is what the spec asks for.
        assert!(samesite_evidence("sid=1; HttpOnly; Secure; SameSite=None").starts_with("OK"));
    }

    #[test]
    fn runner_samesite_accepts_lax_strict_and_none_in_any_case() {
        for v in [
            "a=1; SameSite=Lax",
            "a=1; samesite=STRICT",
            "a=1; SAMESITE=lAx",
            "a=1; Secure; SameSite=None",
            "a=1; SECURE; SameSite=NONE",
        ] {
            let e = samesite_evidence(v);
            assert!(e.starts_with("OK"), "{v}: {e}");
        }
    }

    #[test]
    fn runner_samesite_invalid_values_are_vulnerable_without_echoing_them() {
        for v in [
            "a=1; SameSite=Bogus-TARGET-TEXT",
            "a=1; SameSite",
            "a=1; SameSite=",
            "a=1; SameSite=\"Lax\"",
            "a=1; SameSite=Lax None",
        ] {
            let e = samesite_evidence(v);
            assert!(
                e.starts_with(
                    "VULNERABLE: cookie 'a' [ca978112ca1b] has an invalid SameSite value"
                ),
                "{v}: {e}"
            );
            assert!(!e.contains("TARGET-TEXT"), "{e}");
        }
    }

    #[test]
    fn runner_samesite_absent_is_information_not_a_finding() {
        let e = samesite_evidence("theme=dark; Secure; HttpOnly");
        assert!(e.starts_with("OK: 1 cookie"), "{e}");
        assert!(
            e.contains("SameSite absent (informational only): 'theme'"),
            "{e}"
        );
        // No guess from the cookie name: `sid`, `auth` and `token` are substrings of innocent names.
        let e = samesite_evidence("session_id=1; HttpOnly");
        assert!(e.starts_with("OK"), "{e}");
    }

    #[test]
    fn runner_samesite_the_last_attribute_of_a_cookie_wins() {
        assert!(samesite_evidence("a=1; SameSite=None; SameSite=Lax").starts_with("OK"));
        assert!(samesite_evidence("a=1; SameSite=Lax; SameSite=None").starts_with("VULNERABLE"));
    }

    #[test]
    fn runner_samesite_names_only_the_weak_cookies() {
        let (f, _) = samesite_of(&[
            "good=1; Secure; SameSite=Lax",
            "bad=2; SameSite=None",
            "plain=3",
        ]);
        assert!(
            f.evidence.starts_with(
                "VULNERABLE: cookie 'bad' [2f05d4b689d2] has SameSite=None without Secure |"
            ),
            "{}",
            f.evidence
        );
        assert!(!f.evidence.contains("'good'"), "{}", f.evidence);
        assert!(f.evidence.contains("absent (informational only): 'plain'"));
    }

    #[test]
    fn runner_samesite_without_set_cookie_is_not_run_never_ok() {
        let (f, hits) = samesite_of(&[]);
        assert_eq!(f.status, Status::NotRun("no cookies set".into()));
        assert!(!f.evidence.starts_with("OK"), "{}", f.evidence);
        assert_eq!(hits, 1);
    }

    #[test]
    fn runner_samesite_429_and_timeout_are_not_ok() {
        let fx = spawn(|_| reply(429, &[("Set-Cookie", "a=1; SameSite=Lax")], "x"));
        let f = run_one("cookie_samesite", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
        let hang = spawn(|_| None);
        let t = target(format!("http://{}", hang.addr), None);
        let out = run_with_timeout(
            &catalog("cookie_samesite", "GET", "path = \"/\""),
            &t,
            hang.addr,
            NOW,
            Duration::from_millis(300),
            &mut |_| {},
        );
        assert!(
            matches!(out[0].status, Status::TimedOut(_)),
            "{:?}",
            out[0].status
        );
    }

    fn allow_of(headers: &'static [(&'static str, &'static str)]) -> (Finding, usize) {
        let fx = spawn(move |_| reply(204, headers, ""));
        let f = run_one(
            "methods_allow_dangerous",
            "OPTIONS",
            "path = \"/\"",
            &fx,
            None,
        );
        (f, fx.hits())
    }

    #[test]
    fn runner_allow_announcing_trace_put_or_delete_is_vulnerable_after_one_options() {
        let methods = Arc::new(std::sync::Mutex::new(Vec::new()));
        let m = methods.clone();
        let fx = spawn(move |r| {
            m.lock().unwrap().push(r.method.clone());
            reply(204, &[("Allow", "GET, TRACE, PUT")], "")
        });
        let f = run_one(
            "methods_allow_dangerous",
            "OPTIONS",
            "path = \"/\"",
            &fx,
            None,
        );
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence
                .starts_with("VULNERABLE: OPTIONS answered 204 announcing TRACE, PUT in Allow"),
            "{}",
            f.evidence
        );
        // Announced, never sent: the only request is the OPTIONS itself.
        assert_eq!(*methods.lock().unwrap(), ["OPTIONS"]);
        for (header, value) in [
            ("Allow", "GET, HEAD, DELETE"),
            ("allow", "GET,PUT"),
            ("Allow", "OPTIONS,   TRACK"),
            ("Public", "OPTIONS, TRACE, GET"),
        ] {
            let fx = spawn(move |_| reply(200, &[(header, value)], ""));
            let f = run_one(
                "methods_allow_dangerous",
                "OPTIONS",
                "path = \"/\"",
                &fx,
                None,
            );
            assert!(
                f.evidence.starts_with("VULNERABLE"),
                "{header}: {value}: {}",
                f.evidence
            );
        }
    }

    #[test]
    fn runner_allow_without_a_dangerous_method_is_ok_and_patch_or_connect_do_not_count() {
        for v in [
            "GET, HEAD, OPTIONS",
            "GET, POST, PATCH, CONNECT",
            // Whole tokens only: a method that merely contains a dangerous name is not it.
            "GET, PUTTY, DELETED, XTRACE",
            "",
        ] {
            let fx = spawn(move |_| reply(200, &[("Allow", v)], ""));
            let f = run_one(
                "methods_allow_dangerous",
                "OPTIONS",
                "path = \"/\"",
                &fx,
                None,
            );
            assert!(
                f.evidence.starts_with("OK: OPTIONS answered 200"),
                "{v:?}: {}",
                f.evidence
            );
        }
    }

    #[test]
    fn runner_allow_ignores_cors_and_without_allow_or_public_is_not_run() {
        // The demo target answers OPTIONS with Access-Control-Allow-Methods and no Allow.
        let (f, hits) = allow_of(&[("Access-Control-Allow-Methods", "GET, PUT, DELETE, TRACE")]);
        assert_eq!(f.status, Status::NotRun("no Allow or Public header: the server does not say which methods it accepts, so there is nothing to judge".into()));
        assert_eq!(hits, 1);
        let (f, _) = allow_of(&[
            ("Allow", "GET, OPTIONS"),
            ("Access-Control-Allow-Methods", "PUT, DELETE"),
        ]);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
        let (f, _) = allow_of(&[]);
        assert!(matches!(f.status, Status::NotRun(_)), "{:?}", f.status);
    }

    #[test]
    fn runner_allow_429_is_degraded_and_a_catalog_method_other_than_options_sends_nothing() {
        let fx = spawn(|_| reply(429, &[("Allow", "GET")], ""));
        let f = run_one(
            "methods_allow_dangerous",
            "OPTIONS",
            "path = \"/\"",
            &fx,
            None,
        );
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
        // A custom catalog cannot point the check at another method: the gate lets GET pass, the check refuses.
        // (PUT, DELETE and PATCH cannot even load: config_catalog_rejects_any_method_that_can_change_data.)
        let fx = spawn(|_| reply(200, &[("Allow", "GET, PUT")], ""));
        let t = target(format!("http://{}", fx.addr), None);
        let f = run(
            &catalog("methods_allow_dangerous", "GET", "path = \"/\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_eq!(
            f.status,
            Status::NotRun("the check sends OPTIONS only".into())
        );
        assert_eq!(fx.hits(), 0);
    }

    /// TRACE target: `echo` repeats the request headers in the body like a server with TraceEnable on.
    fn trace_server(status: u16, echo: bool) -> Fixture {
        spawn(move |r| {
            let body = if echo {
                r.headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\r\n"))
                    .collect::<String>()
            } else {
                "<html>app shell</html>".to_string()
            };
            // Only TRACE answers `status`: a 500 everywhere is a broken app.
            reply(if r.method == "TRACE" { status } else { 200 }, &[], &body)
        })
    }

    fn run_trace(
        fx: &Fixture,
        allow_trace: bool,
        credential: Option<config::Credential>,
    ) -> Finding {
        let mut t = target(format!("http://{}", fx.addr), None);
        if allow_trace {
            t.allowed_methods.push("TRACE".into());
        }
        t.credential = credential;
        run(
            &catalog("methods_trace_enabled", "TRACE", "path = \"/\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0)
    }

    #[test]
    fn runner_trace_that_echoes_the_nonce_is_vulnerable_with_one_request() {
        let fx = trace_server(200, true);
        let f = run_trace(&fx, true, None);
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence
                .starts_with("VULNERABLE: TRACE answered 200 and the body repeats"),
            "{}",
            f.evidence
        );
        assert!(f.request.starts_with("TRACE http://"), "{}", f.request);
        assert_eq!(fx.hits(), 1);
    }

    #[test]
    fn runner_trace_refused_with_405_or_501_is_ok_even_if_the_body_echoes() {
        for status in [405, 501] {
            // An error page that happens to repeat the header is not a TRACE echo.
            for echo in [false, true] {
                let f = run_trace(&trace_server(status, echo), true, None);
                assert_eq!(
                    f.evidence,
                    format!("OK: TRACE is refused ({status})"),
                    "{echo}"
                );
            }
        }
    }

    #[test]
    fn runner_trace_that_does_not_say_is_not_run_never_ok() {
        // A WAF's 403, a router's 404, a single-page app's 200 without the echo, a redirect: none tells.
        for status in [200, 403, 404, 302, 500] {
            let fx = trace_server(status, false);
            let f = run_trace(&fx, true, None);
            assert_eq!(
                f.status,
                Status::NotRun(format!(
                    "TRACE answered {status}: it does not say whether TRACE is enabled"
                )),
                "{status}"
            );
            assert!(!f.evidence.starts_with("OK"), "{status}: {}", f.evidence);
        }
        let f = run_trace(&trace_server(429, true), true, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    #[test]
    fn runner_trace_runs_only_if_the_target_allows_the_method() {
        let fx = trace_server(200, true);
        let f = run_trace(&fx, false, None);
        assert_eq!(f.status, Status::NotRun("method not allowed: this check sends TRACE, and allowed_methods in targets.toml does not list it. The owner can add it there".into()));
        assert_eq!(fx.hits(), 0);
        // The default `init` allowlist (GET, OPTIONS) leaves it unrun too.
        let t = crate::config::load_targets(&format!(
            "[[target]]\nurl = \"http://{}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n",
            fx.addr
        ))
        .unwrap()
        .targets
        .remove(0);
        assert!(!crate::config::method_allowed(&t, "TRACE"));
    }

    #[test]
    fn runner_trace_is_anonymous_even_with_a_credential() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let fx = spawn(move |r| {
            log.lock().unwrap().push(r.headers.clone());
            reply(405, &[], "")
        });
        let credential = config::Credential {
            type_: config::CredentialType::Bearer,
            name: None,
            value: "CANARY-trace-cred".into(),
            value_env: None,
            expires_at: None,
        };
        let f = run_trace(&fx, true, Some(credential));
        assert!(!f.authenticated);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].iter().all(|(k, _)| k != "authorization"),
            "{seen:?}"
        );
        assert!(
            seen[0].iter().any(|(k, _)| k == "x-sentihelx-trace"),
            "{seen:?}"
        );
    }

    #[test]
    fn runner_the_full_catalog_never_sends_put_delete_or_patch_even_if_allowed() {
        let methods = Arc::new(std::sync::Mutex::new(Vec::new()));
        let m = methods.clone();
        let fx = spawn(move |r| {
            m.lock().unwrap().push(r.method.clone());
            // The most tempting answer: everything is allowed and every method works.
            reply(200, &[("Allow", "GET, PUT, DELETE, PATCH, TRACE")], "ok")
        });
        let mut t = target(format!("http://{}", fx.addr), Some(auth(None)));
        t.allowed_methods = [
            "GET", "HEAD", "OPTIONS", "TRACE", "POST", "PUT", "DELETE", "PATCH",
        ]
        .map(String::from)
        .to_vec();
        let cat = load_catalog(crate::config::DEFAULT_CATALOG).unwrap();
        let findings = run(&cat, &t, fx.addr, NOW, &mut |_| {});
        let methods = methods.lock().unwrap();
        for never in ["PUT", "DELETE", "PATCH", "POST"] {
            assert!(
                !methods.iter().any(|m| m == never),
                "{never} in {methods:?}"
            );
        }
        assert_eq!(
            methods.iter().filter(|m| *m == "TRACE").count(),
            1,
            "{methods:?}"
        );
        assert!(
            by_test(&findings, "methods-allow-dangerous")
                .evidence
                .starts_with("VULNERABLE"),
            "the control: the Allow header did list them"
        );
    }

    fn by_test<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
        findings.iter().find(|f| f.test_id == id).unwrap()
    }

    /// `/login?<param>=<value>` answers through `answer(param, value)`; anything else is a 404.
    fn login_server(
        answer: impl Fn(&str, &str) -> Option<Reply> + Send + Sync + 'static,
    ) -> Fixture {
        spawn(move |r| {
            let Some(("/login", query)) = r.path.split_once('?') else {
                return reply(404, &[], "nothing");
            };
            let (param, value) = query.split_once('=').unwrap_or((query, ""));
            answer(param, value)
        })
    }

    fn redirect_to(location: &str) -> Option<Reply> {
        reply(302, &[("Location", location)], "")
    }

    fn open_redirect(fx: &Fixture) -> Finding {
        run_one("open_redirect_param", "GET", "path = \"/login\"", fx, None)
    }

    #[test]
    fn runner_open_redirect_tries_every_parameter_and_skips_the_second_payload_of_a_hit() {
        let fx = login_server(|_, value| redirect_to(value));
        let f = open_redirect(&fx);
        assert_eq!(f.status, Status::Ran);
        let clause = |p: &str| {
            format!("?{p}= with an absolute URL redirects (302) to the host it was given")
        };
        assert_eq!(
            f.evidence.split(" | ").next().unwrap(),
            format!(
                "VULNERABLE: {}; {}; {}",
                clause("next"),
                clause("redirect"),
                clause("return_to")
            )
        );
        assert_eq!(f.issues, ["next", "redirect", "return_to"]);
        assert_eq!(fx.hits(), 3);
        // The request line shows what was sent, below the path.
        assert!(f.request.contains("GET http://"), "{}", f.request);
        assert!(f.request.contains("/login?next=https://"), "{}", f.request);
    }

    #[test]
    fn runner_open_redirect_finds_the_parameter_and_payload_that_work() {
        // Only return_to is wired, and only for protocol-relative URLs: the 6th probe is the one that hits.
        let fx = login_server(|param, value| {
            if param == "return_to" && value.starts_with("//") {
                redirect_to(value)
            } else {
                redirect_to("/home")
            }
        });
        let f = open_redirect(&fx);
        assert!(
            f.evidence
                .starts_with("VULNERABLE: ?return_to= with a protocol-relative URL redirects"),
            "{}",
            f.evidence
        );
        assert_eq!(fx.hits(), 6);
    }

    #[test]
    fn runner_open_redirect_needs_the_exact_host_not_a_lookalike() {
        // Each of these carries the made-up host in the Location and none of them lands on it.
        let lookalikes: [fn(&str) -> String; 6] = [
            |h| format!("https://{h}.attacker.com/"),
            |h| format!("//{h}.attacker.com/"),
            |h| format!("https://evil{h}/"),
            |h| format!("https://{h}@attacker.com/"),
            |h| format!("https://attacker.com/?next=https://{h}/"),
            |h| format!("https://attacker.com/#{h}"),
        ];
        for lookalike in lookalikes {
            let fx = login_server(move |_, value| {
                let host = value.trim_start_matches("https:").trim_matches('/');
                redirect_to(&lookalike(host))
            });
            let f = open_redirect(&fx);
            assert!(
                f.evidence.starts_with("OK: 6 redirect(s)"),
                "{}",
                f.evidence
            );
            assert_eq!(fx.hits(), 6);
        }
    }

    #[test]
    fn runner_open_redirect_to_a_page_that_gets_the_parameter_or_to_another_origin_is_not_run() {
        let fx = login_server(|_, value| redirect_to(&format!("/auth/signin?next={value}")));
        let f = open_redirect(&fx);
        assert!(
            matches!(&f.status, Status::NotRun(m) if m.contains("receives the parameter")),
            "{:?} {}",
            f.status,
            f.evidence
        );
        // An app that knows only `next` drops the others: the page that decides was still not asked.
        let fx = login_server(|param, value| {
            if param == "next" {
                redirect_to(&format!("/auth/signin?next={value}"))
            } else {
                redirect_to("/auth/signin")
            }
        });
        let f = open_redirect(&fx);
        assert!(
            matches!(&f.status, Status::NotRun(m) if m.contains("receives the parameter")),
            "{:?} {}",
            f.status,
            f.evidence
        );
        // The same route on www, without the parameter.
        let fx = login_server(|_, _| redirect_to("https://www.example.test/login"));
        let f = open_redirect(&fx);
        assert!(
            matches!(f.status, Status::NotRun(_)),
            "{:?} {}",
            f.status,
            f.evidence
        );
    }

    #[test]
    fn runner_open_redirect_reads_the_host_like_a_browser() {
        // Case, a trailing path or port-less form and the backslash a browser treats as a slash all resolve to the host.
        for shape in [
            |h: &str| format!("HTTPS://{}/x", h.to_ascii_uppercase()),
            |h: &str| format!("https://{h}"),
            |h: &str| format!("https:\\\\{h}/"),
        ] {
            let fx = login_server(move |_, value| {
                let host = value.trim_start_matches("https:").trim_matches('/');
                redirect_to(&shape(host))
            });
            let f = open_redirect(&fx);
            assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        }
    }

    #[test]
    fn runner_open_redirect_to_local_paths_is_ok_after_six_requests_never_more() {
        let fx = login_server(|_, _| redirect_to("/"));
        let f = open_redirect(&fx);
        assert!(
            f.evidence.starts_with("OK: 6 redirect(s) from /login"),
            "{}",
            f.evidence
        );
        assert!(f
            .evidence
            .contains("does not see a redirect that follows a login by POST"));
        assert_eq!(fx.hits(), 6);
    }

    #[test]
    fn runner_open_redirect_stops_after_one_request_on_404_405_410() {
        for status in [404, 405, 410] {
            let fx = spawn(move |_| reply(status, &[], "no"));
            let f = open_redirect(&fx);
            assert_eq!(
                f.status,
                Status::NotRun(format!("/login answered {status}: there is no such route")),
                "{status}"
            );
            assert_eq!(fx.hits(), 1, "{status}");
        }
        // Only the first probe cuts: a later 404 is just a probe that did not redirect.
        let fx = login_server(|param, value| {
            if param == "next" && value.starts_with("https") {
                redirect_to("/home")
            } else {
                reply(404, &[], "no")
            }
        });
        let f = open_redirect(&fx);
        assert!(
            f.evidence.starts_with("OK: 1 redirect(s)"),
            "{}",
            f.evidence
        );
        assert_eq!(fx.hits(), 6);
    }

    #[test]
    fn runner_open_redirect_without_any_3xx_is_not_run_never_ok() {
        // A single-page app answers 200 to everything, a WAF 403, a gateway 401, a server 500, a 304 has no Location.
        for status in [200, 401, 403, 500, 304] {
            let fx = login_server(move |_, _| reply(status, &[], "<html>app shell</html>"));
            let f = open_redirect(&fx);
            assert_eq!(
                f.status,
                Status::NotRun(format!(
                    "no probe answered a redirect (last status {status}): /login may need a login or redirect only after a POST. If the sign-in page is another one, the owner can set it in [target.paths] open-redirect-param"
                )),
                "{status}"
            );
            assert!(!f.evidence.starts_with("OK"), "{status}: {}", f.evidence);
            // A 500 asks one page more: whether the whole site answers it.
            let asked = 6 + usize::from(status == 500);
            assert_eq!(fx.hits(), asked, "{status}");
        }
    }

    /// One safe redirect does not speak for the probes that got a server error.
    #[test]
    fn runner_open_redirect_with_probes_that_break_is_not_run_never_ok() {
        for broken in [500, 501] {
            let fx = login_server(move |param, value| {
                if param == "next" && value.starts_with("https") {
                    redirect_to("/")
                } else {
                    reply(broken, &[], "")
                }
            });
            let f = open_redirect(&fx);
            let why = "/login answered a server error to 5 probe(s), so where those would redirect cannot be told: check the server log";
            assert_eq!(f.status, Status::NotRun(why.into()), "{broken}");
        }
    }

    /// What was found stays found, but the paths after it were not judged.
    #[test]
    fn runner_a_finding_before_the_app_breaks_is_kept_as_incomplete() {
        let broken = AtomicBool::new(false);
        let fx = spawn(move |r| {
            if broken.load(Ordering::SeqCst) {
                return reply(500, &[], "boom");
            }
            match r.path.as_str() {
                "/.env" => {
                    broken.store(true, Ordering::SeqCst);
                    reply(200, &[], "SECRET_KEY=x\n")
                }
                "/" => reply(200, &[], "home"),
                _ => reply(404, &[], "no"),
            }
        });
        let f = run_one("exposed_files", "GET", "path = \"/\"", &fx, None);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(
            matches!(f.partial, Some(Status::Degraded(_))),
            "{:?}",
            f.partial
        );
    }

    #[test]
    fn runner_open_redirect_ignores_a_3xx_with_two_locations_or_none() {
        let fx =
            login_server(|_, value| reply(302, &[("Location", value), ("Location", "/home")], ""));
        let f = open_redirect(&fx);
        assert!(matches!(f.status, Status::NotRun(_)), "{:?}", f.status);
        let fx = login_server(|_, _| reply(302, &[], ""));
        assert!(matches!(open_redirect(&fx).status, Status::NotRun(_)));
        // A 304 is not followed by a browser, even with a Location to the nonce.
        let fx = login_server(|_, value| reply(304, &[("Location", value)], ""));
        assert!(matches!(open_redirect(&fx).status, Status::NotRun(_)));
    }

    #[test]
    fn runner_allow_on_an_error_answer_is_not_run_never_ok() {
        for status in [403, 404, 500] {
            let fx = spawn(move |r| {
                let status = if r.method == "OPTIONS" { status } else { 200 };
                reply(status, &[("Allow", "GET, HEAD")], "")
            });
            let f = run_one(
                "methods_allow_dangerous",
                "OPTIONS",
                "path = \"/\"",
                &fx,
                None,
            );
            assert!(
                matches!(f.status, Status::NotRun(_)),
                "{status}: {:?}",
                f.status
            );
        }
        let fx = spawn(|_| reply(405, &[("Allow", "GET, HEAD")], ""));
        let f = run_one(
            "methods_allow_dangerous",
            "OPTIONS",
            "path = \"/\"",
            &fx,
            None,
        );
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_allow_with_lowercase_methods_is_not_a_dangerous_announcement() {
        let fx = spawn(|_| reply(200, &[("Allow", "get, put, trace, delete")], ""));
        let f = run_one(
            "methods_allow_dangerous",
            "OPTIONS",
            "path = \"/\"",
            &fx,
            None,
        );
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_open_redirect_429_and_timeout_are_not_ok() {
        let fx = login_server(|param, _| {
            if param == "return_to" {
                reply(429, &[], "slow")
            } else {
                redirect_to("/home")
            }
        });
        let f = open_redirect(&fx);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
        assert!(!f.evidence.starts_with("OK"), "{}", f.evidence);
        let hang = spawn(|_| None);
        let t = target(format!("http://{}", hang.addr), None);
        let out = run_with_timeout(
            &catalog("open_redirect_param", "GET", "path = \"/login\""),
            &t,
            hang.addr,
            NOW,
            Duration::from_millis(300),
            &mut |_| {},
        );
        assert!(
            matches!(out[0].status, Status::TimedOut(_)),
            "{:?}",
            out[0].status
        );
    }

    #[test]
    fn runner_open_redirect_is_anonymous_below_the_base_path_and_follows_the_override() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let fx = spawn(move |r| {
            log.lock()
                .unwrap()
                .push((r.path.clone(), r.headers.clone()));
            reply(302, &[("Location", "/home")], "")
        });
        let mut t = based_target(&fx, "/app", None);
        t.credential = Some(config::Credential {
            type_: config::CredentialType::Bearer,
            name: None,
            value: "CANARY-redirect-cred".into(),
            value_env: None,
            expires_at: None,
        });
        t.paths.insert("t".into(), "/signin".into());
        let f = run(
            &catalog("open_redirect_param", "GET", "path = \"/login\""),
            &t,
            fx.addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert!(!f.authenticated);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 6);
        assert!(
            seen.iter().all(|(p, _)| p.starts_with("/app/signin?")),
            "{seen:?}"
        );
        assert!(seen
            .iter()
            .all(|(_, h)| h.iter().all(|(k, _)| k != "authorization")));
        for param in ["next=", "redirect=", "return_to="] {
            assert_eq!(
                seen.iter().filter(|(p, _)| p.contains(param)).count(),
                2,
                "{param}"
            );
        }
    }

    #[test]
    fn runner_open_redirect_refuses_a_path_that_already_has_a_query() {
        let fx = login_server(|_, value| redirect_to(value));
        let f = run_one(
            "open_redirect_param",
            "GET",
            "path = \"/login?x=1\"",
            &fx,
            None,
        );
        assert!(matches!(f.status, Status::NotRun(_)), "{:?}", f.status);
        assert_eq!(fx.hits(), 0);
    }

    // ---- issue keys (`Finding.issues`), the contract `--baseline` compares

    fn issues_of(check: &str, method: &str, path_line: &str, fx: &Fixture) -> Vec<String> {
        let f = run_one(check, method, path_line, fx, None);
        assert_eq!(f.status, Status::Ran, "{}", f.evidence);
        assert_eq!(
            is_vulnerable(&f.evidence),
            !f.issues.is_empty(),
            "{}",
            f.evidence
        );
        f.issues
    }

    fn on_root(check: &str, headers: &'static [(&'static str, &'static str)]) -> Vec<String> {
        let fx = spawn(move |_| reply(200, headers, "ok"));
        issues_of(check, "GET", "path = \"/\"", &fx)
    }

    #[test]
    fn issue_keys_of_the_csp_checks() {
        const CSP: &str = "Content-Security-Policy";
        let keys = |check: &str, value: Option<&'static str>| {
            let f = csp_with(check, value);
            assert_eq!(
                is_vulnerable(&f.evidence),
                !f.issues.is_empty(),
                "{}",
                f.evidence
            );
            f.issues.join(",")
        };
        let all = "any-source,eval,inline,inline-attr,missing,unrestricted";
        assert_eq!(keys(SCRIPT, None), all);
        assert_eq!(keys(STYLE, None), "");
        let cases = [
            (SCRIPT, "default-src 'self'", ""),
            (SCRIPT, "script-src 'unsafe-inline'", "inline,inline-attr"),
            (SCRIPT, "script-src 'unsafe-eval'", "eval"),
            (
                SCRIPT,
                "script-src 'unsafe-inline' 'unsafe-eval'",
                "eval,inline,inline-attr",
            ),
            (SCRIPT, "default-src *", "any-source"),
            (
                SCRIPT,
                "default-src https: 'unsafe-eval'",
                "any-source,eval",
            ),
            (
                SCRIPT,
                "img-src 'self'",
                "any-source,eval,inline,inline-attr,unrestricted",
            ),
            (
                SCRIPT,
                "script-src-elem 'self'",
                "eval,inline-attr,unrestricted",
            ),
            (STYLE, "default-src 'self'", ""),
            (STYLE, "style-src 'unsafe-inline'", "inline"),
            (STYLE, "img-src 'self'", "inline,unrestricted"),
        ];
        for (check, value, expected) in cases {
            assert_eq!(keys(check, Some(value)), expected, "{check}: {value}");
        }
        // Two problems are both said; one reads as before.
        let two = csp_headers(SCRIPT, &["script-src 'unsafe-inline' 'unsafe-eval'"]);
        assert_eq!(
            two.evidence,
            "VULNERABLE: script-src allows 'unsafe-inline'; script-src allows 'unsafe-eval'"
        );
        let one = csp_headers(SCRIPT, &["script-src 'unsafe-inline'"]);
        assert_eq!(
            one.evidence,
            "VULNERABLE: script-src allows 'unsafe-inline'"
        );
        // Half an improvement (no CSP to a weak one) brings no key that the worse state lacked.
        for (_, value, _) in cases.iter().filter(|(c, ..)| *c == SCRIPT) {
            for key in keys(SCRIPT, Some(value))
                .split(',')
                .filter(|k| !k.is_empty())
            {
                assert!(all.split(',').any(|a| a == key), "{value}: {key}");
            }
        }
        assert_eq!(on_root(SCRIPT, &[(CSP, "default-src 'self'")]), [""; 0]);
    }

    #[test]
    fn issue_keys_of_the_cors_check() {
        let keys = |allowed: fn(&str, &str) -> bool| {
            let f = cors_with(200, move |_, o, own| allowed(o, own));
            assert_eq!(f.status, Status::Ran, "{}", f.evidence);
            f.issues.join(",")
        };
        assert_eq!(keys(|_, _| false), "");
        assert_eq!(keys(|o, _| o == EVIL_ORIGIN), "any-origin");
        assert_eq!(keys(|o, _| o == "null"), "null-origin");
        assert_eq!(
            keys(|o, _| o.ends_with(".evil.example")),
            "lookalike-prefix"
        );
        assert_eq!(
            keys(|o, _| o.starts_with("https://evilexample.test")),
            "lookalike-suffix"
        );
        assert_eq!(
            keys(|o, own| o != own),
            "any-origin,lookalike-prefix,lookalike-suffix,null-origin"
        );
        let two = cors_with(200, |_, o, _| o == EVIL_ORIGIN || o == "null");
        assert_eq!(two.issues, ["any-origin", "null-origin"]);
        assert!(
            two.evidence.starts_with(&format!(
                "VULNERABLE: reflects the origins '{EVIL_ORIGIN}', 'null' with"
            )),
            "{}",
            two.evidence
        );
        // The same from the response itself, when no preflight answers with CORS headers.
        let get = cors_with(200, |m, o, _| {
            m == "GET" && (o == EVIL_ORIGIN || o == "null")
        });
        assert_eq!(get.issues, ["any-origin", "null-origin"]);
        // With any origin reflected the parents of the host are not asked about.
        let any = cors_at("app.example.test", 200, |_, o, own| o != own);
        assert_eq!(any.request.matches("OPTIONS ").count(), 5);
        assert!(
            any.issues.contains(&"lookalike-suffix".to_string()),
            "{:?}",
            any.issues
        );
        // Own subdomains allowed on purpose: the suffix is dropped, the other reflection stays.
        let own = cors_at("app.example.test", 200, |_, o, own| {
            o == own || o == "null" || o.split(':').nth(1).unwrap_or("").ends_with(".example.test")
        });
        assert_eq!(own.status, Status::Ran, "{}", own.evidence);
        assert_eq!(own.issues, ["null-origin"]);
        assert!(!own.evidence.contains("evilapp"), "{}", own.evidence);
    }

    #[test]
    fn a_probe_that_fails_after_a_finding_keeps_it_and_says_so() {
        let allow = |origin: &str| {
            reply(
                204,
                &[
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "",
            )
        };
        let fx = spawn(move |r| match r.h("origin") {
            Some(o) if o == EVIL_ORIGIN => allow(o),
            Some("null") => reply(429, &[], "slow"),
            _ => reply(204, &[], ""),
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert_eq!(f.issues, ["any-origin"]);
        assert!(
            f.evidence
                .contains("; incomplete probes: Origin null (the target answered 429"),
            "{}",
            f.evidence
        );
        // Before any finding the error is the result, as before.
        let fx = spawn(move |r| match r.h("origin") {
            Some(o) if o == EVIL_ORIGIN => reply(429, &[], "slow"),
            _ => reply(204, &[], ""),
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
        assert!(f.issues.is_empty());

        let fx = login_server(|param, value| {
            if param == "redirect" {
                reply(429, &[], "slow")
            } else {
                redirect_to(value)
            }
        });
        let f = open_redirect(&fx);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert_eq!(f.issues, ["next"]);
        assert!(
            f.evidence
                .contains("; incomplete probes: ?redirect= with an absolute URL"),
            "{}",
            f.evidence
        );
    }

    /// `partial` marks a verdict that did not judge everything, so `--baseline` does not call the rest fixed.
    #[test]
    fn what_a_check_could_not_judge_is_marked() {
        // No CSP: the style check has nothing to judge; the script check judges it all.
        assert!(matches!(
            csp_with(STYLE, None).partial,
            Some(Status::NotRun(_))
        ));
        assert_eq!(csp_with(SCRIPT, None).partial, None);
        assert_eq!(csp_with(STYLE, Some("default-src 'self'")).partial, None);
        // A redirect: the page headers were not checked.
        let fx = spawn(|_| reply(302, &[("Location", "/x"), ("Server", "nginx/1.18.0")], ""));
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert_eq!(f.issues, ["server-version"]);
        assert!(
            matches!(f.partial, Some(Status::NotRun(_))),
            "{:?}",
            f.partial
        );
        // Files: a 429 after a finding, a probe that hangs, and nothing left unasked.
        let exposed = |answer: fn(&str) -> Option<Reply>| {
            let fx = spawn(move |r| answer(&r.path));
            let t = target(format!("http://{}", fx.addr), None);
            let cat = catalog("exposed_files", "GET", "path = \"/\"");
            run_with_timeout(
                &cat,
                &t,
                fx.addr,
                NOW,
                Duration::from_millis(300),
                &mut |_| {},
            )
            .remove(0)
        };
        assert_eq!(exposed(head_of).partial, None);
        let f = exposed(|p| {
            if p == "/.env" {
                reply(429, &[], "slow")
            } else {
                head_of(p)
            }
        });
        assert!(
            matches!(f.partial, Some(Status::Degraded(_))),
            "{:?}",
            f.partial
        );
        let f = exposed(|p| if p == "/.env" { None } else { head_of(p) });
        assert!(
            matches!(f.partial, Some(Status::TimedOut(_))),
            "{:?}",
            f.partial
        );
        // CORS and redirect probes cut short after a finding.
        let fx = spawn(|r| match r.h("origin") {
            Some(o) if o == EVIL_ORIGIN => reply(
                204,
                &[
                    ("Access-Control-Allow-Origin", o),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "",
            ),
            Some("null") => reply(429, &[], "slow"),
            _ => reply(204, &[], ""),
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert!(
            matches!(f.partial, Some(Status::Degraded(_))),
            "{:?}",
            f.partial
        );
        let fx = login_server(|param, value| {
            if param == "redirect" {
                reply(429, &[], "slow")
            } else {
                redirect_to(value)
            }
        });
        assert!(matches!(
            open_redirect(&fx).partial,
            Some(Status::Degraded(_))
        ));
        let fx = login_server(|_, value| redirect_to(value));
        assert_eq!(open_redirect(&fx).partial, None);
    }

    fn head_of(path: &str) -> Option<Reply> {
        if path == "/.git/HEAD" {
            reply(200, &[], "ref: refs/heads/main\n")
        } else {
            reply(404, &[], "no")
        }
    }

    fn allowing(origin: &str) -> Option<Reply> {
        reply(
            200,
            &[
                ("Access-Control-Allow-Origin", origin),
                ("Access-Control-Allow-Credentials", "true"),
            ],
            "",
        )
    }

    /// The preflight reflects `null` only; the GET answers for itself.
    #[test]
    fn runner_cors_asks_by_get_what_the_preflight_did_not_reflect() {
        let split = || {
            spawn(|r| match r.h("origin") {
                Some(o) if r.method == "OPTIONS" && o == "null" => allowing(o),
                Some(o) if r.method == "GET" && o == EVIL_ORIGIN => allowing(o),
                _ => reply(204, &[], ""),
            })
        };
        let fx = split();
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert_eq!(f.issues, ["any-origin", "null-origin"], "{}", f.evidence);
        assert_eq!(f.partial, None);
        // Own origin and two foreign ones by preflight, then the one it did not reflect.
        assert_eq!(fx.hits(), 4);
        let fx = split();
        let mut t = target(format!("http://{}", fx.addr), None);
        t.allowed_methods = vec!["OPTIONS".into()];
        let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
        let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
        assert_eq!(f.issues, ["null-origin"]);
        assert!(
            matches!(f.partial, Some(Status::NotRun(_))),
            "{:?}",
            f.partial
        );
        assert_eq!(fx.hits(), 3);
        // A GET that fails keeps the preflight's finding.
        let fx = spawn(|r| match r.h("origin") {
            _ if r.method == "GET" => reply(429, &[], "slow"),
            Some(o) if o == "null" => allowing(o),
            _ => reply(204, &[], ""),
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert_eq!(f.issues, ["null-origin"], "{}", f.evidence);
        assert!(
            matches!(f.partial, Some(Status::Degraded(_))),
            "{:?}",
            f.partial
        );
        assert!(
            f.evidence.contains("incomplete probes: GET Origin"),
            "{}",
            f.evidence
        );
    }

    fn cors_on_a_domain(
        answer: impl Fn(&str, &str) -> Option<Reply> + Send + Sync + 'static,
    ) -> Finding {
        let fx = spawn(move |r| answer(&r.method, r.h("origin").unwrap_or("")));
        let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
        let t = target(format!("http://app.example.test:{}", fx.addr.port()), None);
        run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0)
    }

    /// The suffix lookalike reflected by one method only: the parents are asked about with that method.
    #[test]
    fn runner_cors_walks_the_parents_with_the_method_that_showed_the_suffix() {
        let f = cors_on_a_domain(|method, o| {
            let suffix = o.contains("//evilapp.");
            let sibling = o.contains("sentihelx.example.test") || o.contains("evilexample.test");
            match method {
                "OPTIONS" if o == "null" => allowing(o),
                "GET" if suffix || sibling => allowing(o),
                _ => reply(204, &[], ""),
            }
        });
        // The own origin and four foreign ones by preflight: the walk, by GET, adds none.
        assert_eq!(f.request.matches("OPTIONS ").count(), 5, "{}", f.request);
        assert!(
            f.evidence.contains("'https://evilexample.test:"),
            "{}",
            f.evidence
        );
        assert_eq!(
            f.issues,
            ["lookalike-suffix", "null-origin"],
            "{}",
            f.evidence
        );
    }

    #[test]
    fn runner_cors_does_not_call_a_dropped_or_unconfirmed_suffix_fixed() {
        // Every subdomain of example.test allowed on purpose, and `null` too.
        let own = cors_on_a_domain(|_, o| {
            if o == "null" || o.contains(".example.test") && !o.ends_with(".evil.example") {
                allowing(o)
            } else {
                reply(204, &[], "")
            }
        });
        assert_eq!(own.issues, ["null-origin"], "{}", own.evidence);
        assert!(
            matches!(own.partial, Some(Status::NotRun(_))),
            "{:?}",
            own.partial
        );
        // The parents cannot be asked about.
        let cut = cors_on_a_domain(|_, o| {
            if o.starts_with("https://sentihelx.") {
                reply(429, &[], "slow")
            } else if o == "null" || o.contains("//evilapp.") {
                allowing(o)
            } else {
                reply(204, &[], "")
            }
        });
        assert_eq!(cut.status, Status::Ran, "{}", cut.evidence);
        assert_eq!(cut.issues, ["null-origin"], "{}", cut.evidence);
        assert!(
            matches!(cut.partial, Some(Status::Degraded(_))),
            "{:?}",
            cut.partial
        );
    }

    #[test]
    fn cookies_that_were_not_seen_are_not_called_fixed() {
        let flags = |status: u16, set: &'static [(&'static str, &'static str)], session: bool| {
            let fx = spawn(move |_| reply(status, set, ""));
            let mut t = target(format!("http://{}", fx.addr), None);
            if session {
                t.credential = Some(config::Credential {
                    type_: config::CredentialType::Cookie,
                    name: None,
                    value: "sid=SECRET-SESSION".into(),
                    value_env: None,
                    expires_at: None,
                });
            }
            let cat = catalog("cookie_flags", "GET", "path = \"/\"");
            run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0)
        };
        const THEME: &[(&str, &str)] = &[("Set-Cookie", "theme=1; HttpOnly")];
        const MOVED: &[(&str, &str)] = &[("Location", "/login")];
        let marked = |f: Finding| matches!(f.partial, Some(Status::NotRun(_)));
        assert!(!marked(flags(200, THEME, false)));
        assert!(!marked(flags(200, &[], false)));
        assert!(marked(flags(200, THEME, true)));
        assert!(marked(flags(200, &[], true)));
        assert!(marked(flags(302, MOVED, false)));
    }

    #[test]
    fn a_forwarded_parameter_next_to_a_hit_is_not_called_fixed() {
        let fx = login_server(|param, value| {
            if param == "redirect" {
                redirect_to(&format!("/auth?redirect={value}"))
            } else {
                redirect_to(value)
            }
        });
        let f = open_redirect(&fx);
        assert_eq!(f.issues, ["next", "return_to"], "{}", f.evidence);
        assert!(
            matches!(f.partial, Some(Status::NotRun(_))),
            "{:?}",
            f.partial
        );
        assert!(!f.evidence.contains("incomplete"), "{}", f.evidence);
    }

    #[test]
    fn issue_keys_of_the_open_redirect_check() {
        let fx = login_server(|param, value| {
            if param == "redirect" {
                redirect_to("/home")
            } else {
                redirect_to(value)
            }
        });
        let f = open_redirect(&fx);
        assert_eq!(f.issues, ["next", "return_to"]);
        // next hits at once, redirect uses both payloads, return_to hits at once.
        assert_eq!(fx.hits(), 4);
        let fx = login_server(|_, _| redirect_to("/"));
        assert!(open_redirect(&fx).issues.is_empty());
    }

    #[test]
    fn issue_keys_of_cookies_headers_files_and_methods() {
        // `a` and `b`: 12 hex of the SHA-256 of the name.
        const COOKIES: &[(&str, &str)] = &[
            ("Set-Cookie", "a=1; Secure"),
            ("Set-Cookie", "b=1; HttpOnly; SameSite=None"),
            ("Set-Cookie", "session=1; HttpOnly; SameSite=Sometimes"),
        ];
        assert_eq!(
            on_root("cookie_flags", COOKIES),
            ["no-httponly:ca978112ca1b"]
        );
        assert_eq!(
            on_root("cookie_samesite", COOKIES),
            ["invalid:3f3af1ecebbd", "none-insecure:3e23e8160039"]
        );
        let mut issues = Vec::new();
        let v = super::cookie_verdict(&["a=1"], true, &mut issues);
        assert_eq!(
            issues,
            ["no-httponly:ca978112ca1b", "no-secure:ca978112ca1b"]
        );
        assert!(
            v.starts_with("VULNERABLE: cookie 'a' [ca978112ca1b] without HttpOnly or Secure"),
            "{v}"
        );

        assert_eq!(
            on_root("security_headers", &[]),
            ["framing", "nosniff", "referrer-policy"]
        );
        assert_eq!(
            on_root(
                "security_headers",
                &[
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                    ("X-Frame-Options", "DENY"),
                    ("Server", "nginx/1.18.0"),
                    ("X-Powered-By", "PHP/8.1.2"),
                ]
            ),
            ["server-version", "x-powered-by-version"]
        );
        let hsts = |v: Option<&str>| {
            let r = match v {
                Some(v) => resp_with(&[("Strict-Transport-Security", v)]),
                None => resp_with(&[]),
            };
            super::hsts_issue(&r).map_or(Vec::new(), |(keys, _)| keys.to_vec())
        };
        let both = ["hsts-missing", "hsts-weak"];
        for none in [None, Some("max-age=0"), Some("max-age=x"), Some("preload")] {
            assert_eq!(hsts(none), both, "{none:?}");
        }
        assert_eq!(hsts(Some("max-age=60")), ["hsts-weak"]);
        assert!(hsts(Some("max-age=31536000")).is_empty());

        let fx = spawn(|r| match r.path.as_str() {
            "/.env" => reply(200, &[], "KEY=value\n"),
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
            _ => reply(404, &[], "no"),
        });
        assert_eq!(
            issues_of("exposed_files", "GET", "path = \"/\"", &fx),
            ["/.env", "/.git/HEAD"]
        );

        let fx = spawn(|_| reply(204, &[("Allow", "GET, PUT, DELETE, TRACE, PATCH")], ""));
        assert_eq!(
            issues_of("methods_allow_dangerous", "OPTIONS", "path = \"/\"", &fx),
            ["DELETE", "PUT", "TRACE"]
        );
        let fx = spawn(|r| reply(200, &[], r.h("x-sentihelx-trace").unwrap_or_default()));
        let mut t = target(format!("http://{}", fx.addr), None);
        t.allowed_methods.push("TRACE".into());
        let cat = catalog("methods_trace_enabled", "TRACE", "path = \"/\"");
        let out = run(&cat, &t, fx.addr, NOW, &mut |_| {});
        assert_eq!(out[0].issues, ["trace-echo"]);
    }

    #[test]
    fn issue_keys_of_the_access_checks_and_none_without_a_verdict() {
        let fx = spawn(|r| {
            if r.path == "/admin" {
                reply(200, &[], "panel")
            } else {
                reply(404, &[], "no")
            }
        });
        assert_eq!(
            issues_of("auth_bypass_baseline", "GET", "path = \"/admin\"", &fx),
            ["reachable"]
        );
        let fx = spawn(|r| {
            if r.h("cookie").is_none() {
                return reply(401, &[], "sign in");
            }
            reply(200, &[], if r.path.ends_with("42") { "a's" } else { "b's" })
        });
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        );
        assert_eq!(f.issues, ["cross-read"], "{}", f.evidence);
        // No verdict, no keys.
        let fx = spawn(|_| reply(200, &[], "no Allow header"));
        let f = run_one(
            "methods_allow_dangerous",
            "OPTIONS",
            "path = \"/\"",
            &fx,
            None,
        );
        assert!(matches!(f.status, Status::NotRun(_)), "{:?}", f.status);
        assert!(f.issues.is_empty());
    }

    #[test]
    fn a_hostile_cookie_name_never_reaches_an_issue_key() {
        let mut issues = Vec::new();
        let token = format!("ghp_{}=1", "a".repeat(36));
        let lines = ["<img/src=x>`|=1", "=1", "no-equals", &token];
        super::cookie_verdict(&lines, true, &mut issues);
        super::samesite_verdict(&["x[0]=1; SameSite=<evil>"], &mut issues);
        assert!(!issues.is_empty());
        for key in &issues {
            let (kind, h) = key.split_once(':').unwrap();
            assert!(
                ["no-httponly", "no-secure", "invalid"].contains(&kind),
                "{key}"
            );
            assert!(
                h.len() == 12 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{key}"
            );
        }
        // A token-shaped name is hashed as its mask, so the key cannot confirm a guess of it.
        assert!(
            issues.contains(&"no-secure:e54b74eb9192".to_string()),
            "{issues:?}"
        );
    }

    #[test]
    fn runner_security_headers_missing_are_listed() {
        let f = root_with("security_headers", &[("X-Content-Type-Options", "sniff")]);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        for missing in ["nosniff", "Referrer-Policy", "frame-ancestors"] {
            assert!(f.evidence.contains(missing), "{}", f.evidence);
        }
    }

    #[test]
    fn runner_security_headers_complete_are_ok_with_csp_or_xfo() {
        let with_csp = root_with(
            "security_headers",
            &[
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                (
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
            ],
        );
        assert!(with_csp.evidence.starts_with("OK"), "{}", with_csp.evidence);
        let with_xfo = root_with(
            "security_headers",
            &[
                ("x-content-type-options", "NOSNIFF"),
                ("Referrer-Policy", "same-origin"),
                ("X-Frame-Options", "DENY"),
            ],
        );
        assert!(with_xfo.evidence.starts_with("OK"), "{}", with_xfo.evidence);
    }

    fn cookie_verdict(lines: &[&str], https: bool) -> String {
        super::cookie_verdict(lines, https, &mut Vec::new())
    }

    fn samesite_verdict(lines: &[&str]) -> String {
        super::samesite_verdict(lines, &mut Vec::new())
    }

    fn hsts_issue(r: &Resp) -> Option<String> {
        super::hsts_issue(r).map(|(_, text)| text)
    }

    fn resp_with(headers: &[(&str, &str)]) -> Resp {
        Resp {
            status: 200,
            cut: false,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: String::new(),
        }
    }

    #[test]
    fn runner_hsts_absent_or_weak_is_a_finding() {
        let missing = hsts_issue(&resp_with(&[])).unwrap();
        assert!(
            missing.contains("Strict-Transport-Security is missing"),
            "{missing}"
        );
        for v in [
            "max-age=0",
            "max-age=15551999",
            "max-age=3600; includeSubDomains",
            "includeSubDomains",
            "max-age=abc",
            "max-age=",
        ] {
            let m = hsts_issue(&resp_with(&[("Strict-Transport-Security", v)]));
            assert!(m.is_some(), "{v:?} should have been flagged");
        }
        let weak = hsts_issue(&resp_with(&[("strict-transport-security", "max-age=3600")]));
        let weak = weak.unwrap();
        assert!(weak.contains("3600") && weak.contains("15552000"), "{weak}");
        // the browser only looks at the first header
        assert!(hsts_issue(&resp_with(&[
            ("Strict-Transport-Security", "max-age=60"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ]))
        .is_some());
    }

    #[test]
    fn runner_hsts_sufficient_is_not_a_finding() {
        for v in [
            "max-age=15552000",
            "max-age=31536000; includeSubDomains; preload",
            "MAX-AGE=\"31536000\"",
            "includeSubDomains; max-age=63072000",
        ] {
            assert_eq!(
                hsts_issue(&resp_with(&[("Strict-Transport-Security", v)])),
                None,
                "{v:?}"
            );
        }
    }

    #[test]
    fn runner_hsts_not_required_on_http() {
        // the fixture is plain http: no HSTS and everything else present, still OK
        let f = root_with(
            "security_headers",
            &[
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("X-Frame-Options", "DENY"),
            ],
        );
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    const HEADERS_OK: [(&str, &str); 3] = [
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("X-Frame-Options", "DENY"),
    ];

    fn banner_evidence(extra: &'static [(&'static str, &'static str)]) -> String {
        let fx = spawn(move |_| {
            let mut h = HEADERS_OK.to_vec();
            h.extend_from_slice(extra);
            reply(200, &h, "ok")
        });
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert_eq!(f.status, Status::Ran);
        assert_eq!(fx.hits(), 1, "no extra request");
        f.evidence
    }

    #[test]
    fn runner_version_in_server_or_x_powered_by_is_a_finding() {
        let cases: [&'static [(&'static str, &'static str)]; 4] = [
            &[("Server", "nginx/1.18.0 (Ubuntu)")],
            &[("Server", "Apache/2.4.41")],
            &[("X-Powered-By", "PHP/7.4.3")],
            &[("Server", "nginx"), ("X-Powered-By", "ASP.NET 4.0")],
        ];
        for extra in cases {
            let ev = banner_evidence(extra);
            assert!(ev.starts_with("VULNERABLE: "), "{extra:?}: {ev}");
            assert!(ev.contains("version"), "{ev}");
        }
        let ev = banner_evidence(&[("Server", "nginx/1.18.0")]);
        assert!(ev.contains("Server") && ev.contains("nginx/1.18.0"), "{ev}");
    }

    #[test]
    fn runner_banner_without_version_number_is_not_a_finding() {
        let cases: [&'static [(&'static str, &'static str)]; 4] = [
            &[("Server", "nginx")],
            &[("Server", "cloudflare")],
            &[("X-Powered-By", "Express")],
            &[("Server", "ECS (nyb/1D2A)")],
        ];
        for extra in cases {
            let ev = banner_evidence(extra);
            assert!(ev.starts_with("OK"), "{extra:?}: {ev}");
        }
    }

    #[test]
    fn runner_version_adds_to_the_missing_headers() {
        let ev = root_with("security_headers", &[("Server", "nginx/1.18.0")]).evidence;
        assert!(
            ev.contains("missing") && ev.contains("nginx/1.18.0"),
            "{ev}"
        );
    }

    #[test]
    fn runner_security_headers_429_is_not_ok() {
        let fx = spawn(|_| reply(429, &[("Server", "nginx/1.18.0")], "x"));
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    fn exposed(fx: &Fixture) -> Finding {
        run_one("exposed_files", "GET", "path = \"/\"", fx, None)
    }

    #[test]
    fn runner_exposed_files_detects_markers_without_storing_content() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
            "/.env" => reply(200, &[], "# conf\nDB_PASSWORD=hunter2-real\n"),
            _ => reply(404, &[], "nothing"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.git/HEAD") && f.evidence.contains("/.env"));
        let dump = format!("{f:?}");
        for secret in ["hunter2", "DB_PASSWORD", "refs/heads"] {
            assert!(!dump.contains(secret), "{secret} in {dump}");
        }
        assert!(f.response.contains("body omitted"));
        assert!(f.response.contains("marker of /.git/HEAD: present"));
        assert!(f.response.contains("marker of /metrics: absent"));
    }

    #[test]
    fn runner_exposed_files_detects_detached_head_and_git_config() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "0123456789abcdef0123456789abcdef01234567\n"),
            "/.git/config" => reply(200, &[], "[core]\n\trepositoryformatversion = 0\n"),
            _ => reply(404, &[], "nothing"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.git/HEAD") && f.evidence.contains("/.git/config"));
        assert!(f.evidence.contains("'40 hex'"));

        // sha256 repository with a 64-hex commit hash:
        let fx_sha256 = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(
                200,
                &[],
                "0123456789abcdef0123456789abcdef012345670123456789abcdef01234567\n",
            ),
            _ => reply(404, &[], "nothing"),
        });
        let ev_sha256 = exposed(&fx_sha256).evidence;
        assert!(ev_sha256.starts_with("VULNERABLE"));
        assert!(
            ev_sha256.contains("'64 hex'"),
            "expected evidence with '64 hex', got: {ev_sha256}"
        );

        // Negatives: 38 hex or non-hexadecimal text are not considered a commit hash
        let fx_neg = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "0123456789abcdef0123456789abcdef012345\n"), // 38 hex
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "nothing"),
        });
        assert!(exposed(&fx_neg).evidence.starts_with("OK"));

        let fx_not_hex = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "0123456789abcdef0123456789abcdef0123456Z\n"), // 40 chars but with 'Z'
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "nothing"),
        });
        assert!(exposed(&fx_not_hex).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_exposed_files_spa_404_and_no_marker_are_not_findings() {
        // SPA: everything answers 200 with the same body (even if it looks like a .env, identical to the baseline)
        let spa = spawn(|_| reply(200, &[], "A=1\nref: x"));
        assert!(exposed(&spa).evidence.starts_with("OK"));
        // 2xx different from the baseline but without a marker
        let html = spawn(|r| match r.path.as_str() {
            "/.env" | "/.git/HEAD" => reply(200, &[], "<html>forbidden</html>"),
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&html).evidence.starts_with("OK"));
        // redirect, and a 403 on the whole site: a wall, not a clean bill
        let redir = spawn(|_| reply(302, &[("Location", "/login")], ""));
        assert!(exposed(&redir).evidence.starts_with("OK"));
        let wall = spawn(|_| reply(403, &[], "no"));
        let status = exposed(&wall).status;
        assert!(matches!(status, Status::NotRun(_)), "{status:?}");
    }

    #[test]
    fn runner_exposed_files_429_and_timeout_are_not_ok() {
        let rl = spawn(|r| {
            if r.path == "/.env" {
                reply(429, &[], "x")
            } else {
                reply(404, &[], "x")
            }
        });
        assert!(matches!(exposed(&rl).status, Status::Degraded(_)));
        let hang = spawn(|r| {
            if r.path == "/.env" {
                None
            } else {
                reply(404, &[], "x")
            }
        });
        let t = target(format!("http://{}", hang.addr), None);
        let cat = catalog("exposed_files", "GET", "path = \"/\"");
        let out = run_with_timeout(
            &cat,
            &t,
            hang.addr,
            NOW,
            Duration::from_millis(300),
            &mut |_| {},
        );
        assert!(
            matches!(out[0].status, Status::TimedOut(_)),
            "{:?}",
            out[0].status
        );
    }

    /// The flag is global, so the scan that sets it runs in a process of its own: this same test, once more.
    #[test]
    fn runner_sends_nothing_after_ctrl_c_in_the_middle_of_a_check() {
        const ALONE: &str = "SENTIHELX_TEST_CTRL_C";
        if std::env::var_os(ALONE).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("runner::tests::runner_sends_nothing_after_ctrl_c_in_the_middle_of_a_check")
                .env(ALONE, "1")
                .output()
                .unwrap();
            let seen = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && seen.contains("1 passed"),
                "{seen}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = asked.clone();
        let fx = spawn(move |r| {
            log.lock().unwrap().push(r.path.clone());
            if r.path == "/.env" {
                crate::swap_interrupted();
            }
            reply(404, &[], "x")
        });
        let f = exposed(&fx);
        assert_eq!(asked.lock().unwrap().last().unwrap(), "/.env");
        assert!(
            matches!(&f.status, Status::NotRun(r) if r.contains("Ctrl+C")),
            "{f:?}"
        );
    }

    const DS_STORE: &str = "\u{0}\u{0}\u{0}\u{1}Bud1\u{0}\u{0}secret-from-the-listing";
    const ZIP: &str = "PK\u{3}\u{4}private-content.sql";

    #[test]
    fn runner_exposed_files_detects_ds_store_and_backup_zip_without_storing_content() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.DS_Store" => reply(200, &[], DS_STORE),
            "/backup.zip" => reply(200, &[], ZIP),
            _ => reply(404, &[], "nothing"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.DS_Store") && f.evidence.contains("/backup.zip"));
        let dump = format!("{f:?}");
        for secret in ["secret-from-the-listing", "private-content"] {
            assert!(!dump.contains(secret), "{secret} in {dump}");
        }
        // an empty zip starts with the end-of-directory signature
        let vacio = spawn(|r| match r.path.as_str() {
            "/backup.zip" => reply(200, &[], "PK\u{5}\u{6}"),
            _ => reply(404, &[], "nothing"),
        });
        assert!(exposed(&vacio).evidence.starts_with("VULNERABLE"));
    }

    #[test]
    fn runner_exposed_files_ds_store_and_zip_spa_or_no_signature_are_not_findings() {
        // SPA catch-all: everything 200 with the same body, even if that body carries the signature
        let spa = spawn(|_| reply(200, &[], DS_STORE));
        assert!(exposed(&spa).evidence.starts_with("OK"));
        let spa_zip = spawn(|_| reply(200, &[], ZIP));
        assert!(exposed(&spa_zip).evidence.starts_with("OK"));
        // 200 different from the baseline but without a signature (HTML error page)
        let html = spawn(|r| match r.path.as_str() {
            "/.DS_Store" | "/backup.zip" => reply(200, &[], "<html>unavailable</html>"),
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&html).evidence.starts_with("OK"));
        // signature present but 403
        let forbidden = spawn(|r| match r.path.as_str() {
            "/.DS_Store" | "/backup.zip" => reply(403, &[], ZIP),
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&forbidden).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_exposed_files_429_on_backup_zip_is_not_ok_and_keeps_what_was_found() {
        let only_429 = spawn(|r| match r.path.as_str() {
            "/backup.zip" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        assert!(matches!(exposed(&only_429).status, Status::Degraded(_)));
        let with_finding = spawn(|r| match r.path.as_str() {
            "/.DS_Store" => reply(200, &[], DS_STORE),
            "/backup.zip" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        let f = exposed(&with_finding);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.DS_Store") && f.evidence.contains("incomplete probes"));
    }

    const ENV_JSON: &str = r#"{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASS":{"value":"secret-key-9"}}}]}"#;
    const OPENAPI_JSON: &str = r#"{"openapi":"3.0.1","info":{"title":"internal-private"}}"#;
    const SWAGGER_JSON: &str = r#"{"swagger":"2.0","info":{"title":"internal-private"}}"#;
    const METRICS: &str = "# HELP http_requests_total total
# TYPE http_requests_total counter
http_requests_total{user=\"u-secret\"} 7
";
    const STATUS: &str = "<html><h1>Apache Server Status for internal-host</h1></html>";

    #[test]
    fn runner_exposed_files_detects_debug_endpoints_and_docs_without_storing_content() {
        let fx = spawn(|r| match r.path.as_str() {
            "/actuator/env" => reply(200, &[], ENV_JSON),
            "/openapi.json" => reply(200, &[], OPENAPI_JSON),
            "/swagger.json" => reply(200, &[], SWAGGER_JSON),
            "/api-docs" => reply(200, &[], OPENAPI_JSON),
            "/metrics" => reply(200, &[], METRICS),
            "/server-status" => reply(200, &[], STATUS),
            _ => reply(404, &[], "nothing"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        for route in [
            "/actuator/env",
            "/openapi.json",
            "/swagger.json",
            "/api-docs",
            "/metrics",
            "/server-status",
        ] {
            assert!(f.evidence.contains(route), "{route} in {}", f.evidence);
        }
        let dump = format!("{f:?}");
        for secret in [
            "secret-key-9",
            "internal-private",
            "u-secret",
            "internal-host",
        ] {
            assert!(!dump.contains(secret), "{secret} in {dump}");
        }
    }

    #[test]
    fn runner_exposed_files_endpoints_spa_or_no_marker_are_not_findings() {
        // SPA catch-all: same body everywhere, even if it carries the marker
        for body in [ENV_JSON, OPENAPI_JSON, METRICS, STATUS] {
            let spa = spawn(move |_| reply(200, &[], body));
            assert!(exposed(&spa).evidence.starts_with("OK"), "{body}");
        }
        // 200 different from the baseline but without a marker (HTML, foreign JSON, text plain)
        let without = spawn(|r| match r.path.as_str() {
            "/actuator/env" | "/openapi.json" | "/swagger.json" | "/api-docs" => reply(
                200,
                &[],
                r#"{"status":"ok","note":"propertySources openapi"}"#,
            ),
            "/metrics" | "/server-status" => reply(200, &[], "<html>panel</html>"),
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "x"),
        });
        assert!(
            exposed(&without).evidence.starts_with("OK"),
            "{}",
            exposed(&without).evidence
        );
        // marker present but 403
        let forbidden = spawn(|r| match r.path.as_str() {
            "/actuator/env" | "/openapi.json" | "/metrics" => reply(403, &[], OPENAPI_JSON),
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&forbidden).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_exposed_files_429_on_debug_endpoint_keeps_what_was_found() {
        let only_429 = spawn(|r| match r.path.as_str() {
            "/server-status" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        assert!(matches!(exposed(&only_429).status, Status::Degraded(_)));
        let with_finding = spawn(|r| match r.path.as_str() {
            "/actuator/env" => reply(200, &[], ENV_JSON),
            "/server-status" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        let f = exposed(&with_finding);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert!(f.evidence.contains("/actuator/env") && f.evidence.contains("incomplete probes"));
    }

    fn auth_of(a: &str, b: (IdentityType, &str)) -> Target {
        let auth = Auth {
            identity_a: identity(IdentityType::Cookie, a, "1", None),
            identity_b: identity(b.0, b.1, "2", None),
        };
        target("http://127.0.0.1:1".into(), Some(auth))
    }

    fn scrubbed(t: &Target, text: &str) -> String {
        scrub(text, &secrets(t))
    }

    #[test]
    fn runner_scrub_cookie_masks_full_value_pairs_and_long_values() {
        let t = auth_of(
            "session=abc123XYZ; a=1; b=2",
            (IdentityType::Bearer, "tok_abcdefgh12345678"),
        );
        assert_eq!(
            scrubbed(&t, "Set-Cookie: session=abc123XYZ; a=1; b=2"),
            "Set-Cookie: [REDACTED]"
        );
        assert_eq!(
            scrubbed(&t, r#"{"debug":"abc123XYZ"}"#),
            r#"{"debug":"[REDACTED]"}"#
        );
        assert_eq!(scrubbed(&t, "q=session%3Dabc123XYZ"), "q=[REDACTED]");
        assert_eq!(
            scrubbed(&t, "q=session%3Dabc123XYZ%3B%20a%3D1%3B%20b%3D2"),
            "q=[REDACTED]"
        );
        assert_eq!(
            scrubbed(&t, "q=session%3Dabc123XYZ%3B+a%3D1%3B+b%3D2"),
            "q=[REDACTED]"
        );
        assert_eq!(scrubbed(&t, "b=2 and a=1"), "[REDACTED] and [REDACTED]");
    }

    #[test]
    fn runner_scrub_short_loose_value_is_not_masked() {
        let t = auth_of(
            "session=abc123XYZ; a=1; b=2",
            (IdentityType::Bearer, "tok_abcdefgh12345678"),
        );
        assert_eq!(
            scrubbed(&t, "the value 1 and the 2 loose"),
            "the value 1 and the 2 loose"
        );
        // Boundary: 8 characters are masked, 7 are not.
        let t = auth_of("k=1234567; j=12345678", (IdentityType::Bearer, "zzzzzzzz"));
        assert_eq!(scrubbed(&t, "1234567 12345678"), "1234567 [REDACTED]");
    }

    #[test]
    fn runner_scrub_loose_bearer_and_nested_secrets_longest_first() {
        let t = auth_of(
            "session=abc123XYZ",
            (IdentityType::Bearer, "tok_abcdefgh12345678"),
        );
        assert_eq!(
            scrubbed(&t, "token tok_abcdefgh12345678 end"),
            "token [REDACTED] end"
        );
        // One secret contains the other: the longer one is replaced first and nothing remains.
        let t = auth_of(
            "tok_abcdefgh12345678",
            (IdentityType::Bearer, "tok_abcdefgh12345678XYZ"),
        );
        assert_eq!(
            scrubbed(&t, "x tok_abcdefgh12345678XYZ and tok_abcdefgh12345678 z"),
            "x [REDACTED] and [REDACTED] z"
        );
    }

    #[test]
    fn runner_scrub_masks_credential_with_json_escapes() {
        let t = auth_of(
            "session=tok/abc\"123\\XYZ",
            (IdentityType::Bearer, "tok/abc\"123\\XYZ"),
        );
        // Server response serialized with standard JSON escaping and the solidus escape \/ (PHP/Laravel).
        let json_body = r#"{"echo":"tok\/abc\"123\\XYZ"}"#;
        assert_eq!(scrubbed(&t, json_body), r#"{"echo":"[REDACTED]"}"#);
    }

    #[test]
    fn runner_scrub_masks_lowercase_percent_escapes_of_a_credential_with_slash_and_equals() {
        let t = auth_of(
            "tok/abcDEF=XYZ 1",
            (IdentityType::Bearer, "other-value-12345"),
        );
        for reflected in [
            "q=tok%2FabcDEF%3DXYZ%201",
            "q=tok%2fabcDEF%3dXYZ%201",
            "q=tok%2fabcDEF%3dXYZ+1",
        ] {
            assert_eq!(scrubbed(&t, reflected), "q=[REDACTED]", "{reflected}");
        }
        // A target may recase what it echoes, so the letters do not have to match either.
        assert_eq!(scrubbed(&t, "q=tok%2fabcdef%3dxyz%201"), "q=[REDACTED]");
    }

    type Escaper = (&'static str, fn(&str) -> String);

    /// Ways a target may write a value it echoes, one per family of escaper.
    fn escapers() -> Vec<Escaper> {
        fn each(s: &str, safe: fn(char) -> bool, write: fn(u32) -> String) -> String {
            s.chars()
                .map(|c| if safe(c) { c.into() } else { write(c as u32) })
                .collect()
        }
        fn alnum(c: char) -> bool {
            c.is_ascii_alphanumeric()
        }
        fn plain(c: char) -> bool {
            !"&<>\"'".contains(c)
        }
        vec![
            ("url", |s| each(s, alnum, |c| format!("%{c:02X}"))),
            ("url lower", |s| each(s, alnum, |c| format!("%{c:02x}"))),
            ("form", |s| {
                each(s, |c| alnum(c) || c == ' ', |c| format!("%{c:02X}")).replace(' ', "+")
            }),
            ("html decimal", |s| each(s, plain, |c| format!("&#{c};"))),
            ("html hex", |s| each(s, plain, |c| format!("&#x{c:X};"))),
            ("html zeros", |s| each(s, plain, |c| format!("&#{c:05};"))),
            ("html all", |s| each(s, |_| false, |c| format!("&#{c};"))),
            ("html names", |s| {
                s.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;")
                    .replace('\'', "&apos;")
                    .replace('/', "&sol;")
                    .replace('=', "&equals;")
            }),
            ("json", |s| {
                let json = serde_json::to_string(s).unwrap();
                json[1..json.len() - 1].replace('/', "\\/")
            }),
            ("json unicode", |s| {
                each(s, plain, |c| format!("\\u{c:04x}"))
            }),
            ("js hex", |s| each(s, plain, |c| format!("\\x{c:02x}"))),
            ("upper", |s| s.to_ascii_uppercase()),
        ]
    }

    #[test]
    fn runner_scrub_masks_a_credential_under_any_chain_of_three_escapes() {
        let t = auth_of(
            "Zq9&CRED<x>'7\"/k=+ e",
            (IdentityType::Bearer, "other-value-12345"),
        );
        let escapers = escapers();
        for (a, first) in &escapers {
            for (b, second) in &escapers {
                for (c, third) in &escapers {
                    let echoed = third(&second(&first("Zq9&CRED<x>'7\"/k=+ e")));
                    assert_eq!(
                        scrubbed(&t, &format!("q: {echoed} .")),
                        "q: [REDACTED] .",
                        "{a}, {b}, {c}: {echoed}"
                    );
                }
            }
        }
    }

    #[test]
    fn runner_scrub_leaves_the_text_around_a_credential_as_it_came() {
        let t = auth_of("a&b", (IdentityType::Bearer, "%41%42"));
        for (text, shown) in [
            ("a%26b", "[REDACTED]"),
            (
                "x=%26&y=&amp;z a&amp;b \\u0026",
                "x=%26&y=&amp;z [REDACTED] \\u0026",
            ),
            // `%41%42` reads `AB`, which is also ordinary text.
            ("AB lab %41%42 %2541%2542", "AB lab [REDACTED] [REDACTED]"),
            // An escape cut short, or one whose tail is the start of the value, hides nothing.
            ("%2a&b", "%2[REDACTED]"),
            ("%C3a&b\u{e9}", "%C3[REDACTED]\u{e9}"),
            ("50% & \\ &; &#; &#x; \\u12", "50% & \\ &; &#; &#x; \\u12"),
        ] {
            assert_eq!(scrubbed(&t, text), shown, "{text}");
        }
        // Bytes that are not text on their own: the mask never cuts a character.
        let t = auth_of("abcdefgh%C3", (IdentityType::Bearer, "other-value-12345"));
        assert_eq!(scrubbed(&t, "abcdefgh\u{e9}!"), "[REDACTED]!");
        // Eight layers deep and no further: a hostile nesting costs no more than that.
        let t = auth_of("a&b", (IdentityType::Bearer, "other-value-12345"));
        let nested = |layers: usize| format!("a%{}26b", "25".repeat(layers - 1));
        assert_eq!(scrubbed(&t, &nested(8)), "[REDACTED]");
        assert_eq!(scrubbed(&t, &nested(200_000)), nested(200_000));
    }

    #[test]
    fn runner_secrets_are_the_value_its_pairs_and_their_long_values() {
        let t = auth_of("sid=abc123XYZ; a=1; a=1", (IdentityType::Bearer, "tok"));
        // Each one once: the time to mask a response grows with them.
        assert_eq!(
            secrets(&t),
            [
                "a=1",
                "abc123XYZ",
                "sid=abc123XYZ",
                "sid=abc123XYZ; a=1; a=1",
                "tok"
            ]
        );
    }

    #[test]
    fn runner_error_display_is_exact() {
        let cases = [
            (
                RunnerError::InvalidUrl {
                    url: "x".into(),
                    detail: "d".into(),
                },
                "invalid target URL 'x': d",
            ),
            (
                RunnerError::Resolve {
                    host: "h".into(),
                    detail: "d".into(),
                },
                "could not resolve 'h': d",
            ),
            (
                RunnerError::NoAddress("h".into()),
                "'h' did not resolve to any IP",
            ),
            (
                RunnerError::Config(config::ConfigError::DuplicateId("t".into())),
                "duplicate check id: 't'",
            ),
        ];
        for (e, expected_msg) in cases {
            assert_eq!(e.to_string(), expected_msg);
        }
    }

    #[test]
    fn runner_finish_joins_verdict_and_notes_with_a_slash() {
        let cat = catalog("exposed_files", "GET", "path = \"/\"");
        let t = &cat.tests[0];
        let log = || Log {
            notes: vec!["n1".into(), "n2".into()],
            ..Log::default()
        };
        let f = finish(t, 0, Ok("OK: v".into()), log(), &[]);
        assert_eq!(f.evidence, "OK: v | n1 | n2");
        let f = finish(t, 0, Err(Stop::NotRun("r".into())), log(), &[]);
        assert_eq!(f.status, Status::NotRun("r".into()));
        assert_eq!(f.evidence, "n1 | n2");
    }

    /// The reason of a check without a verdict is printed and written like its evidence.
    #[test]
    fn runner_finish_masks_a_credential_in_every_reason() {
        let cat = catalog("exposed_files", "GET", "path = \"/\"");
        let secrets = ["s3cr3t-value".to_owned()];
        for stop in [Stop::NotRun, Stop::TimedOut, Stop::Degraded] {
            let result = Err(stop("answered s3cr3t-value".into()));
            let f = finish(&cat.tests[0], 0, result, Log::default(), &secrets);
            let (Status::NotRun(r) | Status::TimedOut(r) | Status::Degraded(r)) = &f.status else {
                panic!("{:?}", f.status);
            };
            assert!(
                r.starts_with("answered ") && !r.contains("s3cr3t"),
                "{:?}",
                f.status
            );
        }
    }

    /// An address where nobody listens: no parallel test can be given port 1 as a free port.
    fn nobody() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// Raw server: sends the header with Content-Length 100 and only `partial`; then closes or hangs.
    fn raw_server(partial: &'static str, hang: bool) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 2048];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{partial}"
                );
                let _ = s.write_all(head.as_bytes());
                if hang {
                    thread::sleep(Duration::from_secs(3));
                }
            }
        });
        addr
    }

    fn stop_text(r: Result<Resp, Stop>) -> String {
        match r {
            Ok(r) => format!("Ok({})", r.status),
            Err(Stop::NotRun(m)) => format!("NotRun({m})"),
            Err(Stop::TimedOut(m)) => format!("TimedOut({m})"),
            Err(Stop::Degraded(m)) => format!("Degraded({m})"),
        }
    }

    fn fetch_from(addr: SocketAddr, timeout: Duration) -> String {
        let client = build_client("127.0.0.1", addr, timeout, &[]).unwrap();
        let url = format!("http://127.0.0.1:{}/", addr.port());
        stop_text(match fetch(&client, "GET", &url, &[], None, timeout) {
            Ok(r) if r.cut => Err(Stop::TimedOut("reading the body timed out".into())),
            other => other,
        })
    }

    #[test]
    fn runner_fetch_body_cut_by_the_server_is_not_a_timeout() {
        let r = fetch_from(raw_server("0123456789", false), Duration::from_secs(5));
        assert!(r.starts_with("Degraded(error reading the body"), "{r}");
    }

    #[test]
    fn runner_fetch_hung_body_is_a_read_timed_out() {
        let r = fetch_from(raw_server("0123456789", true), Duration::from_millis(400));
        assert_eq!(r, "TimedOut(reading the body timed out)");
    }

    /// A check that did not reach a verdict: neither `Ran`, nor `OK`/`VULNERABLE` evidence, nor secrets.
    fn assert_no_verdict_and_no_secrets(f: &Finding) {
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
        assert!(
            !f.evidence.starts_with("OK") && !is_vulnerable(&f.evidence),
            "{}",
            f.evidence
        );
        assert!(!format!("{f:?}").contains("TOPSECRET"), "{f:?}");
    }

    #[test]
    fn runner_callback_once_per_check_in_order_even_when_not_run_or_timed_out() {
        let hang = spawn(|r| {
            if r.path == "/" {
                None
            } else {
                reply(404, &[], "x")
            }
        });
        let t = target(format!("http://{}", hang.addr), None);
        let cat = load_catalog(
            "[[test]]\nid=\"a\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n\
             [[test]]\nid=\"b\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/x\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n\
             [[test]]\nid=\"c\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"cookie_flags\"\ncriterion = \"x\"\nenabled=false\nreason=\"apagada\"\n\
             [[test]]\nid=\"d\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath_template=\"/r/{id}\"\ncheck=\"idor_cross_identity\"\ncriterion = \"x\"\n",
        )
        .unwrap();
        let mut seen: Vec<(String, usize)> = Vec::new();
        let out = run_with_timeout(
            &cat,
            &t,
            hang.addr,
            NOW,
            Duration::from_millis(300),
            &mut |f| seen.push((f.test_id.clone(), f.order)),
        );
        let expected: Vec<(String, usize)> = ["a", "b", "c", "d"]
            .iter()
            .enumerate()
            .map(|(i, id)| (id.to_string(), i))
            .collect();
        assert_eq!(seen, expected);
        assert!(matches!(out[0].status, Status::TimedOut(_)));
        assert_eq!(out[1].status, Status::Ran);
        assert!(matches!(out[2].status, Status::NotRun(_)));
        assert!(matches!(out[3].status, Status::NotRun(_)));
    }

    #[test]
    fn runner_callback_fires_as_each_check_ends_not_at_the_end() {
        let fx = spawn(|_| reply(200, &[], "ok"));
        let t = target(format!("http://{}", fx.addr), None);
        let src: String = ["a", "b", "c"]
            .iter()
            .map(|id| format!("[[test]]\nid=\"{id}\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n"))
            .collect();
        let cat = load_catalog(&src).unwrap();
        let mut hits_at_callback = Vec::new();
        run(&cat, &t, fx.addr, NOW, &mut |_| {
            hits_at_callback.push(fx.hits())
        });
        // Each check makes 1 request: when the k-th finishes the server has exactly k.
        assert_eq!(hits_at_callback, vec![1, 2, 3]);
    }

    #[test]
    fn runner_3xx_without_location_is_noted_and_not_a_finding() {
        let fx = spawn(|_| reply(302, &[], ""));
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence
                .contains("redirect 302 not followed, Location: (no Location)"),
            "{}",
            f.evidence
        );
        assert!(!is_vulnerable(&f.evidence), "{}", f.evidence);
    }

    #[test]
    fn runner_masks_tokens_in_the_redirect_note() {
        // Built at runtime: a complete token literal would trip the push protection of the host.
        let loc = format!("/x/ghp_{}", "A".repeat(36));
        let fx = spawn(move |_| reply(302, &[("Location", &loc)], ""));
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(
            f.evidence
                .contains("redirect 302 not followed, Location: /x/[REDACTED]"),
            "{}",
            f.evidence
        );
        assert!(!f.evidence.contains("ghp_"), "{}", f.evidence);
    }

    #[test]
    fn runner_scrubs_declared_credentials_before_the_heuristic_masking() {
        // A declared value that starts with a known prefix but continues past the alphabet (`_`): the
        // heuristic alone would mask the prefix part and leave the tail, and the final literal scrub could
        // no longer find the whole value. Built at runtime: a complete token literal would trip push protection.
        let cred = format!("ghp_{}_PRIVATE_TAIL", "A".repeat(36));
        let a = Auth {
            identity_a: identity(IdentityType::Bearer, &cred, "42", None),
            identity_b: identity(IdentityType::Bearer, "other-credential-value", "77", None),
        };
        let cred_path = cred.clone();
        let body = format!("{{\"note\":\"{cred}\"}}");
        let (echo, banner, loc) = (
            cred.clone(),
            format!("nginx/1.25 {cred}"),
            format!("/x/{cred}"),
        );
        let fx = spawn(move |_| {
            reply(
                302,
                &[("X-Echo", &echo), ("Server", &banner), ("Location", &loc)],
                &body,
            )
        });
        let f = run_one_with_path(
            "security_headers",
            &format!("/hook/{cred_path}"),
            &fx,
            Some(a),
        );
        let all = format!("{}\n{}\n{}", f.request, f.response, f.evidence);
        assert!(all.contains(MASK), "{all}");
        assert!(
            !all.contains("PRIVATE_TAIL") && !all.contains("ghp_"),
            "{all}"
        );
    }

    #[test]
    fn runner_masks_tokens_in_the_request_line() {
        let path = format!("/hook/ghp_{}", "A".repeat(36));
        let fx = spawn(|_| reply(200, &[], "ok"));
        let f = run_one_with_path("security_headers", &path, &fx, None);
        assert!(f.request.contains("/hook/[REDACTED]"), "{}", f.request);
        assert!(!f.request.contains("ghp_"), "{}", f.request);
    }

    #[test]
    fn runner_refused_connection_is_degraded_and_the_run_continues() {
        let addr = nobody();
        let t = target(format!("http://{addr}"), Some(auth(None)));
        let cat = load_catalog(
            "[[test]]\nid=\"a\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n\
             [[test]]\nid=\"b\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath_template=\"/r/{id}\"\ncheck=\"idor_cross_identity\"\ncriterion = \"x\"\n",
        )
        .unwrap();
        let out = run(&cat, &t, addr, NOW, &mut |_| {});
        assert_eq!(out.len(), 2);
        for f in &out {
            assert_no_verdict_and_no_secrets(f);
            let Status::Degraded(r) = &f.status else {
                unreachable!()
            };
            assert!(r.starts_with("network error"), "{r}");
        }
    }

    #[test]
    fn runner_truncated_body_is_degraded_without_verdict() {
        let addr = raw_server("0123456789", false);
        let t = target(format!("http://{addr}"), Some(auth(None)));
        let f = run(
            &catalog("csp_script_unsafe_inline", "GET", "path = \"/\""),
            &t,
            addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_no_verdict_and_no_secrets(&f);
        let Status::Degraded(r) = &f.status else {
            unreachable!()
        };
        assert!(r.starts_with("error reading the body"), "{r}");
    }

    #[test]
    fn runner_https_against_plain_server_fails_the_handshake() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 2048];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nPLAIN-OK",
                );
            }
        });
        let t = target(format!("https://{addr}"), Some(auth(None)));
        let f = run(
            &catalog("csp_script_unsafe_inline", "GET", "path = \"/\""),
            &t,
            addr,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_no_verdict_and_no_secrets(&f);
        let Status::Degraded(r) = &f.status else {
            unreachable!()
        };
        assert!(r.starts_with("network error"), "{r}");
        assert!(!format!("{f:?}").contains("PLAIN-OK"), "{f:?}");
    }

    #[test]
    fn runner_auth_bypass_catch_all_200_with_different_content_is_a_finding() {
        let bypass = |protected: (u16, &'static str), rest: (u16, &'static str)| {
            let fx = spawn(move |r| {
                let (s, b) = if r.path == "/admin" { protected } else { rest };
                reply(s, &[], b)
            });
            run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            )
            .evidence
        };
        // Baseline 200 but with a different body: the protected path has its own content.
        assert_eq!(
            bypass((200, "panel"), (200, "home")),
            "VULNERABLE: the protected path answers 200 with content different from the baseline (200); a 200 different from the baseline may be a login screen: verify by hand"
        );
        // Baseline 404 with the same body: a 200 is still different from a 404.
        assert_eq!(
            bypass((200, "same"), (404, "same")),
            "VULNERABLE: the protected path answers 200 with content different from the baseline (404); a 200 different from the baseline may be a login screen: verify by hand"
        );
        // Baseline 200 with the same body: there is no different content.
        assert_eq!(
            bypass((200, "same"), (200, "same")),
            "OK: the protected path answers 200 and the baseline 200"
        );
    }

    #[test]
    fn runner_cookies_samesite_present_or_absent_is_listed_exactly() {
        let ev = |c: &'static str| {
            let fx = spawn(move |_| reply(200, &[("Set-Cookie", c)], "ok"));
            run_one("cookie_flags", "GET", "path = \"/\"", &fx, None).evidence
        };
        assert_eq!(
            ev("sid=v; Path=/; HttpOnly; SameSite=Lax"),
            "OK: 1 cookie(s) with HttpOnly | Secure cannot be evaluated over http"
        );
        assert_eq!(
            ev("sid=v; SameSite=Lax"),
            "VULNERABLE: cookie 'sid' [34b36454cab2] without HttpOnly | Secure cannot be evaluated over http"
        );
        assert_eq!(
            ev("a=1; Secure; HttpOnly"),
            "OK: 1 cookie(s) with HttpOnly | SameSite absent (informational only): 'a'"
        );
        assert_eq!(
            ev("b=1; Path=/"),
            "VULNERABLE: cookie 'b' [3e23e8160039] without HttpOnly | SameSite absent (informational only): 'b' | Secure cannot be evaluated over http"
        );
    }

    #[test]
    fn runner_exposed_files_keeps_the_exposure_if_a_later_probe_fails() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
            "/.env" => reply(429, &[], "x"),
            _ => reply(404, &[], "nothing"),
        });
        let f = exposed(&fx);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.git/HEAD"), "{}", f.evidence);
        assert!(
            f.evidence.contains("incomplete probes: /.env"),
            "{}",
            f.evidence
        );
    }

    #[test]
    fn runner_exposed_files_baseline_200_with_another_body_does_not_hide_the_finding() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.env" => reply(200, &[], "DB_PASSWORD=x\n"),
            _ => reply(200, &[], "home"),
        });
        assert_eq!(
            exposed(&fx).evidence,
            "VULNERABLE: /.env answers 200 and contains the marker 'KEY= line' (14 bytes)"
        );
        // Baseline 404 with the same body as the file: a 200 is still different from a 404.
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main"),
            _ => reply(404, &[], "ref: refs/heads/main"),
        });
        assert_eq!(
            exposed(&fx).evidence,
            "VULNERABLE: /.git/HEAD answers 200 and contains the marker 'ref: ' (20 bytes)"
        );
    }

    #[test]
    fn runner_idor_200_with_empty_body_is_ok() {
        for body in ["", "  \n"] {
            let fx = spawn(move |r| {
                let b = r.h("cookie").unwrap_or("").contains("-b-");
                if b && r.path.ends_with("42") {
                    reply(200, &[], body)
                } else {
                    reply(200, &[], &r.path)
                }
            });
            let f = run_one(
                "idor_cross_identity",
                "GET",
                IDOR_LINE,
                &fx,
                Some(auth(None)),
            );
            assert_eq!(
                f.evidence, "OK: identity B received 200 on A's resource",
                "{body:?}"
            );
        }
    }

    #[test]
    fn runner_cors_foreign_origin_without_credentials_is_ok() {
        let fx = spawn(|r| {
            let origin = r.h("origin").unwrap_or("").to_string();
            reply(204, &[("Access-Control-Allow-Origin", &origin)], "")
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert_eq!(
            f.evidence,
            "OK: does not reflect foreign origins or null together with credentials"
        );
    }

    #[test]
    fn runner_cors_null_only_with_credentials_is_vulnerable() {
        let fx = spawn(|r| match r.h("origin") {
            Some("null") => reply(
                204,
                &[
                    ("Access-Control-Allow-Origin", "null"),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "",
            ),
            _ => reply(204, &[], ""),
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert_eq!(
            f.evidence,
            "VULNERABLE: reflects the origin 'null' with Access-Control-Allow-Credentials: true"
        );
    }

    fn cors_evidence(acao: &'static [&'static str], acac: &'static str) -> String {
        let fx = spawn(move |r| match r.h("origin") {
            Some(EVIL_ORIGIN) => {
                let mut h: Vec<(&str, &str)> = acao
                    .iter()
                    .map(|v| ("Access-Control-Allow-Origin", *v))
                    .collect();
                h.push(("Access-Control-Allow-Credentials", acac));
                reply(204, &h, "")
            }
            _ => reply(204, &[], ""),
        });
        run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None).evidence
    }

    #[test]
    fn runner_cors_tolerates_ows_spaces_but_not_casing() {
        // Browsers trim OWS but compare origin and `true` byte by byte.
        let ows = cors_evidence(&[" https://evil.example "], " true ");
        assert!(ows.starts_with("VULNERABLE"), "OWS: {ows}");
        let origin = cors_evidence(&["HTTPS://EVIL.EXAMPLE"], "true");
        assert!(origin.starts_with("OK"), "origin casing: {origin}");
        let creds = cors_evidence(&["https://evil.example"], "TRUE");
        assert!(creds.starts_with("OK"), "casing creds: {creds}");
        let dup = cors_evidence(&["https://evil.example", "https://evil.example"], "true");
        assert!(dup.starts_with("OK"), "repeated ACAO: {dup}");
    }

    #[test]
    fn runner_cookie_with_secure_and_samesite_without_httponly_names_httponly() {
        let fx = spawn(|_| reply(200, &[("Set-Cookie", "c=v; Secure; SameSite=Strict")], "ok"));
        let f = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
        assert_eq!(
            f.evidence,
            "VULNERABLE: cookie 'c' [2e7d2c03a950] without HttpOnly"
        );
    }

    #[test]
    fn cookie_verdict_does_not_publish_the_value_of_a_nameless_cookie() {
        for raw in [
            "SECRETO; Path=/",
            "SECRETO",
            "a b=SECRETO; Secure",
            "=SECRETO",
        ] {
            let v = cookie_verdict(&[raw], true);
            assert!(!v.contains("SECRETO"), "{raw:?} -> {v}");
        }
        assert!(cookie_verdict(&["SECRETO; Path=/"], true)
            .starts_with("VULNERABLE: cookie '[REDACTED]' [e54b74eb9192]"));
    }

    #[test]
    fn cookie_verdict_a_flag_with_a_value_counts_as_a_flag() {
        // RFC 6265 5.2.5-5.2.6: `HttpOnly=x` and `Secure=y` apply; the redaction shows them without a value.
        assert_eq!(
            cookie_verdict(&["a=1; HttpOnly=x; Secure=y"], true),
            "OK: 1 cookie(s) with HttpOnly and Secure | SameSite absent (informational only): 'a'"
        );
        assert!(cookie_verdict(&["a=1; HttpOnlyX; Secure"], true).starts_with("VULNERABLE"));
    }

    #[test]
    fn cookie_verdict_secure_only_on_https() {
        let l = ["sid=v; HttpOnly; SameSite=Lax"];
        assert_eq!(
            cookie_verdict(&l, false),
            "OK: 1 cookie(s) with HttpOnly | Secure cannot be evaluated over http"
        );
        assert_eq!(
            cookie_verdict(&l, true),
            "VULNERABLE: cookie 'sid' [34b36454cab2] without Secure"
        );
        assert_eq!(
            cookie_verdict(&["sid=v; HttpOnly; Secure; SameSite=Lax"], true),
            "OK: 1 cookie(s) with HttpOnly and Secure"
        );
    }

    #[test]
    fn cookie_verdict_httponly_exempt_only_for_csrf_cookies() {
        let note = " | HttpOnly not required (CSRF cookie readable by design)";
        for name in ["XSRF-TOKEN", "xsrf-token", "csrftoken"] {
            assert_eq!(
                cookie_verdict(&[&format!("{name}=v; Secure; SameSite=Lax")], true),
                format!("OK: 1 cookie(s) with HttpOnly and Secure{note}: '{name}'")
            );
        }
        assert_eq!(
            cookie_verdict(&["XSRF-TOKEN-X=v; Secure; SameSite=Lax"], true),
            "VULNERABLE: cookie 'XSRF-TOKEN-X' [000f0d3fc870] without HttpOnly"
        );
        assert_eq!(
            cookie_verdict(&["session=v; Secure; SameSite=Lax"], true),
            "VULNERABLE: cookie 'session' [3f3af1ecebbd] without HttpOnly"
        );
        // The exemption does not exempt Secure nor cover another cookie.
        assert_eq!(
            cookie_verdict(&["XSRF-TOKEN=v; SameSite=Lax", "session=v; Secure"], true),
            format!("VULNERABLE: cookie 'XSRF-TOKEN' [e78e6ed00d79] without Secure; 'session' [3f3af1ecebbd] without HttpOnly | SameSite absent (informational only): 'session'{note}: 'XSRF-TOKEN'")
        );
        assert_eq!(cookie_verdict(&[], true), "OK: no cookies");
    }

    fn referrer_evidence(value: &'static str) -> String {
        let fx = spawn(move |_| {
            reply(
                200,
                &[
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", value),
                ],
                "ok",
            )
        });
        run_one("security_headers", "GET", "path = \"/\"", &fx, None).evidence
    }

    #[test]
    fn runner_referrer_policy_invalid_or_unsafe_url_counts_as_missing() {
        for value in ["banana", "unsafe-url", "", "unsafe-url, banana"] {
            assert_eq!(
                referrer_evidence(value),
                "VULNERABLE: missing Referrer-Policy",
                "{value:?}"
            );
        }
    }

    #[test]
    fn runner_referrer_policy_with_any_valid_token_is_ok() {
        for value in [
            "no-referrer, strict-origin-when-cross-origin",
            "same-origin",
            "Strict-Origin",
            "banana, origin",
        ] {
            assert_eq!(
                referrer_evidence(value),
                "OK: X-Content-Type-Options, Referrer-Policy and anti-framing protection present",
                "{value:?}"
            );
        }
    }

    /// `security_headers` evidence with valid nosniff and Referrer-Policy plus `extra`.
    fn framing_evidence(extra: &'static [(&'static str, &'static str)]) -> String {
        let fx = spawn(move |_| {
            let mut headers = vec![
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
            ];
            headers.extend_from_slice(extra);
            reply(200, &headers, "ok")
        });
        run_one("security_headers", "GET", "path = \"/\"", &fx, None).evidence
    }

    const FRAMING_MISSING: &str =
        "VULNERABLE: missing X-Frame-Options or frame-ancestors in the CSP";

    #[test]
    fn runner_anti_framing_counts_only_if_effective() {
        let cases: [&'static [(&'static str, &'static str)]; 5] = [
            &[("X-Frame-Options", "ALLOWALL")],
            &[("X-Frame-Options", "banana")],
            &[("Content-Security-Policy", "frame-ancestors *")],
            &[("Content-Security-Policy", "frame-ancestors https:")],
            // with frame-ancestors in the CSP, HTML ignores X-Frame-Options
            &[
                ("Content-Security-Policy", "frame-ancestors *"),
                ("X-Frame-Options", "DENY"),
            ],
        ];
        for extra in cases {
            assert_eq!(framing_evidence(extra), FRAMING_MISSING, "{extra:?}");
        }
        let cases: [&'static [(&'static str, &'static str)]; 4] = [
            &[("X-Frame-Options", "sameorigin")],
            &[("X-Frame-Options", "DENY")],
            &[("Content-Security-Policy", "frame-ancestors 'self'")],
            &[
                ("Content-Security-Policy", "frame-ancestors *"),
                ("Content-Security-Policy", "frame-ancestors 'none'"),
            ],
        ];
        for extra in cases {
            assert!(framing_evidence(extra).starts_with("OK"), "{extra:?}");
        }
    }

    #[test]
    fn runner_effective_referrer_policy_is_the_last_known() {
        assert_eq!(
            referrer_evidence("strict-origin, unsafe-url"),
            "VULNERABLE: missing Referrer-Policy"
        );
        let fx = spawn(|_| {
            reply(
                200,
                &[
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Referrer-Policy", "unsafe-url"),
                ],
                "ok",
            )
        });
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert_eq!(f.evidence, "VULNERABLE: missing Referrer-Policy");
    }

    #[test]
    fn runner_has_env_line_requires_identifier() {
        assert!(has_env_line("x\nexport API_KEY=abc"));
        assert!(!has_env_line("<a href=\"x\">\na phrase = odd"));
        assert!(has_env_line("_SECRET=1"));
        assert!(has_env_line("  export _k2=v"));
        assert!(!has_env_line("1KEY=v"));
        assert!(!has_env_line("KE-Y=v"));
        assert!(!has_env_line("=v"));
        assert!(!has_env_line(""));
    }

    #[test]
    fn runner_idor_secret_does_not_appear_in_the_finding() {
        let fx = spawn(|r| {
            let echoed = r.h("cookie").unwrap_or("").to_string();
            if echoed.is_empty() {
                return reply(401, &[], "sign in");
            }
            reply(
                200,
                &[("Set-Cookie", &echoed)],
                &format!("hello {}", r.path),
            )
        });
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        );
        assert_eq!(f.status, Status::Ran);
        let dump = format!("{f:?}");
        assert!(!dump.contains("TOPSECRET"), "{dump}");
        assert!(f.request.contains("Cookie: [REDACTED]"));
    }

    #[test]
    fn runner_resolve_target_rejects_loopback_without_allow_private() {
        let mut t = target("http://127.0.0.1:9".into(), None);
        t.allow_private = false;
        assert!(matches!(resolve_target(&t), Err(RunnerError::Config(_))));
        t.allow_private = true;
        assert_eq!(resolve_target(&t).unwrap(), "127.0.0.1:9".parse().unwrap());
    }

    #[test]
    fn runner_localhost_takes_the_address_where_the_app_listens() {
        let app = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let v4 = app.local_addr().unwrap();
        let v6: SocketAddr = format!("[::1]:{}", v4.port()).parse().unwrap();
        assert_eq!(listening_loopback(&[v6, v4]), Some(v4));
        // Nobody answers: the caller keeps the first one.
        assert_eq!(
            listening_loopback(&["[::1]:1".parse().unwrap(), nobody()]),
            None
        );
    }

    #[test]
    fn runner_resolving_never_connects_to_another_computer_nor_without_allow_private() {
        let app = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        app.set_nonblocking(true).unwrap();
        let v4 = app.local_addr().unwrap();
        // One address out of this computer is enough to connect to none.
        let public: SocketAddr = format!("192.0.2.1:{}", v4.port()).parse().unwrap();
        assert_eq!(listening_loopback(&[v4, public]), None);
        let v6: SocketAddr = format!("[::1]:{}", v4.port()).parse().unwrap();
        assert!(pick_address(&[v6, v4], false).is_err());
        assert!(app.accept().is_err(), "it connected");
        assert_eq!(pick_address(&[v6, v4], true).unwrap(), Some(v4));
    }

    #[test]
    fn runner_a_refused_connection_says_what_to_do() {
        let addr = nobody();
        let t = target(format!("http://{addr}"), None);
        let cat = load_catalog(crate::config::DEFAULT_CATALOG).unwrap();
        let findings = run(&cat, &t, addr, NOW, &mut |_| {});
        assert_eq!(
            findings[0].status,
            Status::Degraded("network error: connection refused, nothing is listening on that port. Start the app, or check the address and the port".into())
        );
    }

    #[test]
    fn runner_real_catalog_one_finding_per_check_in_order() {
        let fx = spawn(|_| reply(404, &[], "x"));
        let cat = load_catalog(&format!(
            "{}\n{}",
            include_str!("../catalog.toml"),
            include_str!("../tests/fixtures/disabled-check.toml")
        ))
        .unwrap();
        let t = target(format!("http://{}", fx.addr), None);
        let out = run(&cat, &t, fx.addr, NOW, &mut |_| {});
        assert_eq!(out.len(), 13);
        for (i, f) in out.iter().enumerate() {
            assert_eq!(f.order, i);
            assert_eq!(f.id, format!("{}#1", f.test_id));
        }
        assert!(matches!(out[12].status, Status::NotRun(_))); // disabled, appended last
        assert_eq!(
            out[4].status,
            Status::NotRun("second identity missing: this check compares two test users, and targets.toml has none. The owner can add them (README, \"Compare two users\")".into())
        );
    }

    #[test]
    fn runner_is_vulnerable_requires_the_prefix() {
        assert!(is_vulnerable("VULNERABLE: x"));
        assert!(!is_vulnerable("OK: x"));
        assert!(!is_vulnerable("x VULNERABLE: y"));
    }

    #[test]
    fn runner_all_evidence_of_a_ran_check_starts_with_vulnerable_or_ok() {
        let servers = [
            spawn(|_| {
                reply(
                    200,
                    &[],
                    "ref: refs/heads/main
KEY=v",
                )
            }),
            spawn(|_| reply(403, &[], "no")),
            spawn(|_| {
                reply(
                    200,
                    &[
                        ("Content-Security-Policy", "script-src 'self'"),
                        ("Set-Cookie", "sid=1; HttpOnly; Secure; SameSite=Lax"),
                    ],
                    "ok",
                )
            }),
        ];
        for fx in &servers {
            for check in CHECKS {
                let f = run_one(
                    check,
                    "GET",
                    "path = \"/\"
path_template = \"/r/{id}\"",
                    fx,
                    Some(auth(None)),
                );
                if f.status == Status::Ran {
                    assert!(
                        f.evidence.starts_with("VULNERABLE: ") || f.evidence.starts_with("OK: "),
                        "{check}: {}",
                        f.evidence
                    );
                }
            }
        }
    }

    #[test]
    fn runner_checks_and_dispatch_do_not_diverge() {
        let fx = spawn(|_| reply(200, &[], "x"));
        for check in CHECKS {
            let f = run_one(check, "GET", "path = \"/\"", &fx, None);
            assert_ne!(f.status, Status::NotRun("unknown check".into()), "{check}");
        }
    }

    #[test]
    fn runner_supports_ipv6_literal_and_rejects_private_without_allow_private() {
        for priv_url in [
            "http://[::1]:8080",
            "http://[fc00::1]:8080",
            "http://[fe80::1]:8080",
        ] {
            let mut t = target(priv_url.into(), None);
            t.allow_private = false;
            assert!(
                matches!(
                    resolve_target(&t),
                    Err(RunnerError::Config(
                        crate::config::ConfigError::PrivateAddress(_)
                    ))
                ),
                "{priv_url}"
            );
        }
        let fx = spawn_at("[::1]:0", |_| {
            reply(
                200,
                &[("Content-Security-Policy", "default-src 'self'")],
                "ok",
            )
        });
        let url = format!("http://[::1]:{}", fx.addr.port());
        let t = target(url, None);
        let resolved = resolve_target(&t).expect("must resolve a literal IPv6");
        let f = run(
            &catalog("csp_script_unsafe_inline", "GET", "path = \"/\""),
            &t,
            resolved,
            NOW,
            &mut |_| {},
        )
        .remove(0);
        assert_eq!(f.status, Status::Ran);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_error_invalid_url_redacts_url() {
        let msg = RunnerError::InvalidUrl {
            url: "ftp://u:my_key@h.test/?token=my_tok".into(),
            detail: "bad".into(),
        }
        .to_string();
        assert!(!msg.contains("my_key"), "{msg}");
        assert!(!msg.contains("my_tok"), "{msg}");
    }

    #[test]
    fn runner_csp_splits_comma_separated_policies() {
        let f_script = csp_with(
            "csp_script_unsafe_inline",
            Some("script-src 'unsafe-inline', script-src 'self'"),
        );
        assert!(f_script.evidence.starts_with("OK"), "{}", f_script.evidence);

        let fx = spawn(|_| {
            reply(
                200,
                &[
                    (
                        "Content-Security-Policy",
                        "frame-ancestors *, frame-ancestors 'none'",
                    ),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                ],
                "ok",
            )
        });
        let f_hdr = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert!(f_hdr.evidence.starts_with("OK"), "{}", f_hdr.evidence);
    }

    #[test]
    fn runner_cors_rejects_multiple_allow_credentials_headers() {
        let fx = spawn(|_| {
            reply(
                200,
                &[
                    ("Access-Control-Allow-Origin", "https://evil.example"),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "ok",
            )
        });
        let f = run_one("cors_matrix", "GET", "path = \"/\"", &fx, None);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_version_disclosure_masks_secrets_in_server() {
        let fx = spawn(|_| {
            reply(
                200,
                &[
                    ("Content-Security-Policy", "frame-ancestors 'none'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Server", "nginx/1.25 Bearer abcdefgh12345678"),
                ],
                "ok",
            )
        });
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert!(!f.evidence.contains("abcdefgh12345678"), "{}", f.evidence);
    }

    #[test]
    fn runner_exec_cleans_ansi_from_location_before_redacting() {
        let fx = spawn(|_| {
            reply(
                302,
                &[(
                    "Location",
                    "https://u:sec\u{1b}[31mret@evil.test/?tok\u{1b}[31men=mi_val",
                )],
                "",
            )
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(!f.evidence.contains("mi_val"), "{}", f.evidence);
        assert!(!f.evidence.contains('\u{1b}'), "{}", f.evidence);
    }

    /// `[target.credential]`: who sends it, how it travels and that its value never reaches an output.
    mod credential {
        use super::*;
        use crate::config::{Credential, CredentialType};
        use crate::report::{render_json_with, render_report_with, render_sarif_with, Cwes};
        use std::sync::Mutex;

        const CANARY: &str = "CANARY-tok-7f3a9c1d2b";
        const BODY_CANARY: &str = "PRIVATE-BODY-5e8d2a";

        /// The headers of every request the fixture saw, with the path.
        type Seen = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

        fn credential(type_: CredentialType, name: Option<&str>, value: &str) -> Credential {
            Credential {
                value_env: None,
                type_,
                name: name.map(str::to_string),
                value: value.into(),
                expires_at: None,
            }
        }

        fn bearer() -> Credential {
            credential(CredentialType::Bearer, None, CANARY)
        }

        fn target_with(fx: &Fixture, c: Option<Credential>) -> Target {
            let mut t = target(format!("http://{}", fx.addr), None);
            t.credential = c;
            t
        }

        fn scan(fx: &Fixture, t: &Target) -> Vec<Finding> {
            let cat = load_catalog(crate::config::DEFAULT_CATALOG).unwrap();
            run(&cat, t, fx.addr, NOW, &mut |_| {})
        }

        fn by_id<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
            findings.iter().find(|f| f.test_id == id).unwrap()
        }

        /// A target that answers only behind a login (the header it expects is `(name, value)`), reflects the
        /// origin on OPTIONS and records every request.
        fn gated(name: &'static str, value: String) -> (Fixture, Seen) {
            let seen: Seen = Arc::default();
            let log = seen.clone();
            let fx = spawn(move |req| {
                log.lock()
                    .unwrap()
                    .push((req.path.clone(), req.headers.clone()));
                if req.h(name) != Some(value.as_str()) {
                    return reply(401, &[], "login required");
                }
                match req.path.as_str() {
                    "/" => reply(
                        200,
                        &[("Set-Cookie", "sid=abc; Path=/")],
                        &format!("<h1>dashboard {BODY_CANARY}</h1>"),
                    ),
                    "/admin" => reply(200, &[], "<h1>admin panel</h1>"),
                    "/api/*" => {
                        let origin = req.h("origin").unwrap_or("");
                        reply(
                            200,
                            &[
                                ("Access-Control-Allow-Origin", origin),
                                ("Access-Control-Allow-Credentials", "true"),
                            ],
                            "",
                        )
                    }
                    _ => reply(404, &[], "nf"),
                }
            });
            (fx, seen)
        }

        fn count(seen: &Seen, header: &str) -> usize {
            seen.lock()
                .unwrap()
                .iter()
                .filter(|(_, h)| h.iter().any(|(k, _)| k == header))
                .count()
        }

        const CREDENTIAL_TESTS: [&str; 6] = [
            "headers-csp-script-unsafe",
            "headers-csp-style-unsafe",
            "cors-reflected-credentials",
            "cookies-flags",
            "cookies-samesite",
            "headers-security-basic",
        ];

        #[test]
        fn credential_checks_exist_in_the_runner_and_need_no_second_identity() {
            for c in CREDENTIAL_CHECKS {
                assert!(CHECKS.contains(&c), "{c} is not a runner check");
                assert!(!NEEDS_AUTH.contains(&c), "{c} needs [target.auth]");
            }
            for anonymous in [
                "auth_bypass_baseline",
                "exposed_files",
                "idor_cross_identity",
                "methods_allow_dangerous",
                "methods_trace_enabled",
                "open_redirect_param",
            ] {
                assert!(!CREDENTIAL_CHECKS.contains(&anonymous), "{anonymous}");
            }
        }

        #[test]
        fn only_the_listed_checks_send_it_and_eight_of_thirty_one_requests_carry_it() {
            let (fx, seen) = gated("authorization", format!("Bearer {CANARY}"));
            let findings = scan(&fx, &target_with(&fx, Some(bearer())));
            // The wall answers 401 to the anonymous redirect probes: no 3xx, so all six are sent and none is OK.
            assert_eq!(seen.lock().unwrap().len(), 31);
            assert_eq!(count(&seen, "authorization"), 8);
            // One header per request, never two.
            for (_, headers) in seen.lock().unwrap().iter() {
                let n = headers.iter().filter(|(k, _)| k == "authorization").count();
                assert!(n <= 1, "{headers:?}");
            }
            let authenticated: Vec<&str> = findings
                .iter()
                .filter(|f| f.authenticated)
                .map(|f| f.test_id.as_str())
                .collect();
            assert_eq!(authenticated, CREDENTIAL_TESTS);
            // The anonymous checks send nothing: auth-bypass sees only the wall, so it says it did not run.
            let bypass = by_id(&findings, "auth-bypass-admin");
            assert!(matches!(bypass.status, Status::NotRun(_)));
            assert!(
                bypass.response.contains("(body omitted, 14 bytes)"),
                "{}",
                bypass.response
            );
            for path_prefix in ["/admin", "/sentihelx-", "/.git", "/.env"] {
                for (path, headers) in seen.lock().unwrap().iter() {
                    if path.starts_with(path_prefix) {
                        assert!(
                            headers.iter().all(|(k, _)| k != "authorization"),
                            "{path}: {headers:?}"
                        );
                    }
                }
            }
            let idor = by_id(&findings, "idor-second-identity");
            assert!(matches!(idor.status, Status::NotRun(_)) && !idor.authenticated);
            // The six checks behind the login see the real answers, not the wall.
            for id in CREDENTIAL_TESTS {
                assert_eq!(by_id(&findings, id).status, Status::Ran, "{id}");
            }
            assert!(by_id(&findings, "cors-reflected-credentials")
                .evidence
                .starts_with("VULNERABLE"));
        }

        #[test]
        fn without_a_credential_nothing_is_authenticated_and_a_401_is_not_degraded() {
            let (fx, seen) = gated("authorization", format!("Bearer {CANARY}"));
            let findings = scan(&fx, &target_with(&fx, None));
            assert_eq!(count(&seen, "authorization"), 0);
            assert!(findings.iter().all(|f| !f.authenticated));
            // The wall answers 401 to every page, so none of the six can see the app.
            assert!(findings
                .iter()
                .filter(|f| CREDENTIAL_TESTS.contains(&f.test_id.as_str()))
                .all(|f| matches!(f.status, Status::NotRun(_))));
            assert_eq!(
                by_id(&findings, "cookies-samesite").status,
                Status::NotRun("no cookies set".into())
            );
        }

        #[test]
        fn a_cookie_credential_without_set_cookie_says_its_flags_were_not_checked() {
            let value = format!("sid={CANARY}");
            let (fx, _) = gated("cookie", value.clone());
            let mut t = target_with(&fx, Some(credential(CredentialType::Cookie, None, &value)));
            // `/admin` answers without Set-Cookie.
            t.paths.insert("cookies-flags".into(), "/admin".into());
            let f = scan(&fx, &t);
            let cookies = by_id(&f, "cookies-flags");
            assert!(cookies.authenticated);
            assert!(
                cookies.evidence.contains("its flags were not checked"),
                "{}",
                cookies.evidence
            );
            let (fx, _) = gated("authorization", format!("Bearer {CANARY}"));
            let mut t = target_with(&fx, Some(bearer()));
            t.paths.insert("cookies-flags".into(), "/admin".into());
            let bearer_run = scan(&fx, &t);
            assert!(!by_id(&bearer_run, "cookies-flags")
                .evidence
                .contains("its flags were not checked"));
        }

        #[test]
        fn each_type_travels_in_its_header_once() {
            for (c, header, expected) in [
                (bearer(), "authorization", format!("Bearer {CANARY}")),
                (
                    credential(CredentialType::Cookie, None, &format!("sid={CANARY}")),
                    "cookie",
                    format!("sid={CANARY}"),
                ),
                (
                    credential(CredentialType::Header, Some("X-Api-Key"), CANARY),
                    "x-api-key",
                    CANARY.to_string(),
                ),
                (
                    credential(
                        CredentialType::Header,
                        Some("Authorization"),
                        &format!("Basic {CANARY}"),
                    ),
                    "authorization",
                    format!("Basic {CANARY}"),
                ),
            ] {
                let (fx, seen) = gated(header, expected);
                let f = run_with(&fx, &c);
                assert_eq!(f.status, Status::Ran, "{header}: {}", f.response);
                assert!(f.authenticated, "{header}");
                assert_eq!(count(&seen, header), 1, "{header}");
            }
        }

        fn run_with(fx: &Fixture, c: &Credential) -> Finding {
            let t = target_with(fx, Some(c.clone()));
            run(
                &catalog("security_headers", "GET", "path = \"/\""),
                &t,
                fx.addr,
                NOW,
                &mut |_| {},
            )
            .remove(0)
        }

        #[test]
        fn a_check_that_sets_the_same_header_wins_and_the_credential_is_not_sent_twice() {
            // The loader refuses Origin as a credential name; a Target built by hand must still behave.
            let (fx, seen) = gated("x-none", "never".into());
            let t = target_with(
                &fx,
                Some(credential(CredentialType::Header, Some("origin"), CANARY)),
            );
            let findings = scan(&fx, &t);
            let cors = by_id(&findings, "cors-reflected-credentials");
            assert!(!cors.authenticated, "{}", cors.request);
            for (path, headers) in seen.lock().unwrap().iter() {
                if path == "/api/*" {
                    let origins: Vec<_> = headers.iter().filter(|(k, _)| k == "origin").collect();
                    assert_eq!(origins.len(), 1, "{headers:?}");
                    assert_ne!(origins[0].1, CANARY);
                }
            }
            // The other five checks do send it.
            assert!(by_id(&findings, "cookies-flags").authenticated);
            assert!(by_id(&findings, "cookies-samesite").authenticated);
        }

        /// Every output a finding can reach: the three report formats and the triage prompt.
        fn surfaces(findings: &[Finding]) -> Vec<(&'static str, String)> {
            let cwes = Cwes::new();
            vec![
                (
                    "md",
                    render_report_with(findings, &[], "2026-01-01T00:00:00Z", &cwes),
                ),
                (
                    "json",
                    render_json_with(
                        findings,
                        &[],
                        "http://h.test",
                        "0123456789ab",
                        "2026-01-01T00:00:00Z",
                        &cwes,
                        None,
                    ),
                ),
                (
                    "sarif",
                    render_sarif_with(findings, &[], "http://h.test", &cwes, None),
                ),
                (
                    "prompt",
                    crate::triage::build_request(findings, &std::collections::HashMap::new()),
                ),
                ("debug", format!("{findings:?}")),
            ]
        }

        fn assert_no_leak(findings: &[Finding], what: &str) {
            for (name, text) in surfaces(findings) {
                for secret in [CANARY, BODY_CANARY] {
                    assert!(
                        !text.contains(secret),
                        "{what}: {secret} in {name}:\n{text}"
                    );
                }
            }
        }

        /// A target that reflects the credential everywhere it can, for a request with or without the login.
        fn reflecting(status: u16) -> Fixture {
            spawn(move |req| {
                let sent = req
                    .h("authorization")
                    .map(|a| a.trim_start_matches("Bearer ").to_string())
                    .unwrap_or_default();
                let cookie_name = format!("{sent}=1; HttpOnly");
                let location = format!("/next?t={sent}");
                // Only the logged-in view carries the private page; an anonymous request gets a public one.
                let body = if sent.is_empty() {
                    "public page".to_string()
                } else {
                    format!("denied {sent} {BODY_CANARY}")
                };
                let mut headers = vec![
                    ("X-Reflect", sent.as_str()),
                    ("Set-Cookie", cookie_name.as_str()),
                    ("Location", location.as_str()),
                ];
                headers.push(("Content-Security-Policy", "default-src 'self'"));
                reply(status, &headers, &body)
            })
        }

        #[test]
        fn the_value_and_the_page_body_never_reach_any_output() {
            for status in [200, 302, 401, 403, 500] {
                let fx = reflecting(status);
                let findings = scan(&fx, &target_with(&fx, Some(bearer())));
                assert_no_leak(&findings, &format!("status {status}"));
                // The fixture does reflect: the masked line proves the leak test is not vacuous.
                let all = format!("{findings:?}");
                assert!(all.contains("x-reflect: [REDACTED]"), "{status}: {all}");
            }
        }

        #[test]
        fn the_value_is_masked_in_the_other_forms_the_target_may_echo() {
            // `Basic <token>`: the target may echo the token without its scheme, percent-encoded or JSON-escaped.
            let raw = "Basic dXNlcjpwYS5zcw+/==";
            let fx = spawn(|_| {
                reply(
                    200,
                    &[
                        ("X-Token", "dXNlcjpwYS5zcw+/=="),
                        ("X-Encoded", "dXNlcjpwYS5zcw%2B%2F%3D%3D"),
                        ("X-Json", "dXNlcjpwYS5zcw+\\/=="),
                    ],
                    "",
                )
            });
            let c = credential(CredentialType::Header, Some("Authorization"), raw);
            let f = run_with(&fx, &c);
            for h in ["x-token", "x-encoded", "x-json"] {
                assert!(
                    f.response.contains(&format!("{h}: [REDACTED]")),
                    "{h}: {}",
                    f.response
                );
            }
            assert!(!f.response.contains("dXNlcjpwYS5zcw"), "{}", f.response);
        }

        #[test]
        fn no_ok_when_the_home_page_is_an_error_too_even_a_different_one() {
            for (home, rest) in [(403, 404), (401, 403), (500, 404)] {
                let fx = spawn(move |r| reply(if r.path == "/" { home } else { rest }, &[], "x"));
                let findings = scan(&fx, &target_with(&fx, None));
                for id in ["auth-bypass-admin", "exposed-files"] {
                    let f = by_id(&findings, id);
                    // A server error may be the app that broke: the gate must not pass.
                    let stopped = match f.status {
                        Status::NotRun(_) => home < 500,
                        Status::Degraded(_) => home >= 500,
                        _ => false,
                    };
                    assert!(stopped, "{home}/{rest} {id}: {:?}", f.status);
                }
            }
            // A page of the app that answers settles it: an API with nothing at `/`.
            let fx = spawn(|r| match r.path.as_str() {
                "/v1" => reply(200, &[], "[]"),
                "/" => reply(403, &[], "x"),
                _ => reply(404, &[], "x"),
            });
            let mut t = target_with(&fx, None);
            t.paths
                .insert("headers-security-basic".into(), "/v1".into());
            let findings = scan(&fx, &t);
            for id in ["auth-bypass-admin", "exposed-files"] {
                let f = by_id(&findings, id);
                assert!(f.evidence.starts_with("OK"), "{id}: {}", f.evidence);
            }
        }

        #[test]
        fn a_block_that_starts_at_the_first_probe_is_not_ok_for_exposed_files() {
            let banned = std::sync::atomic::AtomicBool::new(false);
            let fx = spawn(move |r| {
                use std::sync::atomic::Ordering::SeqCst;
                if r.path.starts_with("/.git") {
                    banned.store(true, SeqCst);
                }
                if banned.load(SeqCst) {
                    return reply(403, &[], "blocked");
                }
                reply(if r.path == "/" { 200 } else { 404 }, &[], "x")
            });
            let findings = scan(&fx, &target_with(&fx, None));
            let f = by_id(&findings, "exposed-files");
            assert!(matches!(f.status, Status::Degraded(_)), "{}", f.evidence);
        }

        #[test]
        fn a_value_that_is_part_of_the_verdict_word_does_not_hide_the_verdict() {
            let fx = spawn(|_| reply(200, &[], "home"));
            let t = target_with(
                &fx,
                Some(credential(CredentialType::Bearer, None, "vulnerable")),
            );
            let findings = scan(&fx, &t);
            let f = by_id(&findings, "headers-csp-script-unsafe");
            assert!(is_vulnerable(&f.evidence), "{}", f.evidence);
            assert!(!f.issues.is_empty());
        }

        #[test]
        fn the_value_is_masked_when_the_target_echoes_it_with_lowercase_percent_escapes() {
            // `%2b%2f%3d`: only the hex digits of each escape are lowercase, the token's own letters keep their case.
            let raw = "Basic dXNlcjpwYS5zcw+/==";
            let fx = spawn(|_| {
                reply(
                    200,
                    &[
                        ("X-Lower", "dXNlcjpwYS5zcw%2b%2f%3d%3d"),
                        ("X-Lower-Space", "a%20b dXNlcjpwYS5zcw%2b%2f%3d%3d"),
                    ],
                    "dXNlcjpwYS5zcw%2b%2f%3d%3d",
                )
            });
            let c = credential(CredentialType::Header, Some("Authorization"), raw);
            let f = run_with(&fx, &c);
            for h in ["x-lower", "x-lower-space"] {
                assert!(
                    f.response.contains(&format!("{h}: ")),
                    "{h}: {}",
                    f.response
                );
            }
            assert!(!f.response.contains("dXNlcjpwYS5zcw"), "{}", f.response);
            assert!(!f.response.contains("%2b"), "{}", f.response);
        }

        #[test]
        fn a_401_to_a_request_that_carried_the_credential_is_degraded_and_a_403_is_not() {
            let fx = spawn(|_| reply(401, &[], "login required"));
            let findings = scan(&fx, &target_with(&fx, Some(bearer())));
            for id in CREDENTIAL_TESTS {
                let f = by_id(&findings, id);
                assert_eq!(
                    f.status,
                    Status::Degraded("credential rejected (401)".into()),
                    "{id}"
                );
                assert!(f.authenticated, "{id}: the request did carry it");
            }
            // Anonymous checks: a 401 on the whole site is not a rejected credential, and they cannot see past it.
            for id in ["auth-bypass-admin", "exposed-files"] {
                let status = &by_id(&findings, id).status;
                assert!(matches!(status, Status::NotRun(_)), "{id}: {status:?}");
            }

            // Not a rejected credential: a 403 on every page is a wall in front of the app.
            let fx = spawn(|_| reply(403, &[], "forbidden"));
            let findings = scan(&fx, &target_with(&fx, Some(bearer())));
            for id in [
                "headers-csp-script-unsafe",
                "headers-csp-style-unsafe",
                "cookies-flags",
                "headers-security-basic",
            ] {
                let status = &by_id(&findings, id).status;
                assert!(
                    matches!(status, Status::NotRun(why)
                        if why.contains("whole site") && why.contains("[target.credential]")),
                    "{id}: {status:?}"
                );
            }
            // A 403 carries no cookie to read, and cors asks about the whole site on 401 and 500 only.
            assert_eq!(
                by_id(&findings, "cookies-samesite").status,
                Status::NotRun("no cookies set".into())
            );
            let cors = &by_id(&findings, "cors-reflected-credentials").status;
            assert!(matches!(cors, Status::NotRun(_)), "{cors:?}");

            // A 403 on one page of a live site: what that page shows is still a finding.
            let fx = spawn(|r| {
                if r.path == "/" {
                    let csp = "default-src * 'unsafe-inline'";
                    reply(403, &[("Content-Security-Policy", csp)], "forbidden")
                } else {
                    reply(200, &[], "other")
                }
            });
            let findings = scan(&fx, &target_with(&fx, Some(bearer())));
            for id in [
                "headers-csp-script-unsafe",
                "headers-csp-style-unsafe",
                "headers-security-basic",
            ] {
                let f = by_id(&findings, id);
                assert_eq!(f.status, Status::Ran, "{id}");
                assert!(f.authenticated, "{id}");
                assert!(f.evidence.starts_with("VULNERABLE"), "{id}: {}", f.evidence);
                assert!(matches!(f.partial, Some(Status::NotRun(_))), "{id}");
            }
        }

        #[test]
        fn a_check_that_never_reached_the_network_is_not_authenticated() {
            let (fx, _) = gated("authorization", format!("Bearer {CANARY}"));
            let mut t = target_with(&fx, Some(bearer()));
            t.allowed_methods = vec!["GET".into()];
            let findings = scan(&fx, &t);
            let cors = by_id(&findings, "cors-reflected-credentials");
            assert_eq!(cors.status, Status::NotRun("method not allowed: this check sends OPTIONS, and allowed_methods in targets.toml does not list it. The owner can add it there".into()));
            assert!(!cors.authenticated);
            assert!(by_id(&findings, "headers-csp-script-unsafe").authenticated);
        }

        #[test]
        fn the_request_log_writes_the_header_as_the_mask_whatever_its_name() {
            let (fx, _) = gated("x-custom-thing", CANARY.into());
            let t = target_with(
                &fx,
                Some(credential(
                    CredentialType::Header,
                    Some("X-Custom-Thing"),
                    CANARY,
                )),
            );
            let ctx = Ctx::new(&t, fx.addr, Duration::from_secs(5)).unwrap();
            let mut log = Log {
                credential: true,
                ..Log::default()
            };
            assert!(ctx.exec(&mut log, "GET", "/", vec![]).is_ok());
            assert!(
                log.request.contains("X-Custom-Thing: [REDACTED]"),
                "{}",
                log.request
            );
            assert!(!log.request.contains(CANARY), "{}", log.request);
            assert!(log.authenticated);
            // A check outside the list sends nothing, even on the same context.
            let mut anonymous = Log::default();
            let Ok(r) = ctx.exec(&mut anonymous, "GET", "/", vec![]) else {
                panic!("the anonymous request must reach the target");
            };
            assert_eq!(r.status, 401);
            assert!(!anonymous.authenticated);
        }

        #[test]
        fn a_redirect_is_never_followed_so_the_credential_stays_on_its_origin() {
            let elsewhere = spawn(|_| reply(200, &[], "other host"));
            let to = format!("http://{}/", elsewhere.addr);
            let fx = spawn(move |_| reply(302, &[("Location", &to)], ""));
            let c = credential(CredentialType::Header, Some("X-Api-Key"), CANARY);
            let f = run_with(&fx, &c);
            // A 302 has no page for the check to judge: not_run, and its Location is still noted.
            assert!(matches!(&f.status, Status::NotRun(r) if r.contains("redirect (302)")));
            assert!(
                f.evidence.contains("redirect 302 not followed"),
                "{}",
                f.evidence
            );
            assert_eq!(fx.hits(), 1);
            assert_eq!(elsewhere.hits(), 0);
        }

        #[test]
        fn the_credential_header_value_is_sensitive_and_never_prints() {
            let Ok(value) = sensitive_value(CANARY) else {
                panic!("a printable value must be accepted");
            };
            assert!(value.is_sensitive());
            assert!(!format!("{value:?}").contains(CANARY));
            assert!(sensitive_value("two\nlines").is_err());
        }

        #[test]
        fn the_plan_counts_exactly_what_the_run_sends() {
            let cat = load_catalog(crate::config::DEFAULT_CATALOG).unwrap();
            let sent = |t: &Target| -> Vec<String> {
                cat.tests
                    .iter()
                    .filter(|d| sends_credential(t, d))
                    .map(|d| d.id.clone())
                    .collect()
            };
            let mut t = target("http://127.0.0.1:1".into(), None);
            assert!(sent(&t).is_empty(), "no credential, nothing is sent");
            t.credential = Some(bearer());
            assert_eq!(sent(&t), CREDENTIAL_TESTS);
            // Method not allowed: the run answers NotRun before the network.
            t.allowed_methods = vec!["GET".into()];
            assert!(!sent(&t).contains(&"cors-reflected-credentials".to_string()));
            assert_eq!(sent(&t).len(), 5);
            // A path the base_path guard refuses is not requested.
            t.allowed_methods = vec!["GET".into(), "OPTIONS".into()];
            t.base_path = Some("/app".into());
            t.paths
                .insert("headers-csp-script-unsafe".into(), "/..;/x".into());
            assert!(!sent(&t).contains(&"headers-csp-script-unsafe".to_string()));
            assert_eq!(sent(&t).len(), 5);
            // A disabled check does not run.
            let mut off = cat.tests[0].clone();
            off.enabled = false;
            t.paths.clear();
            assert!(!sends_credential(&t, &off));
        }

        #[test]
        fn a_refused_connection_is_not_authenticated() {
            let addr = nobody();
            let cat = catalog("security_headers", "GET", "path = \"/\"");
            let mut t = target(format!("http://{addr}"), None);
            t.credential = Some(bearer());
            let f = run(&cat, &t, addr, NOW, &mut |_| {}).remove(0);
            assert_ne!(f.status, Status::Ran);
            assert!(!f.authenticated);
        }

        #[test]
        fn a_path_that_leaves_the_origin_sends_nothing_and_is_not_authenticated() {
            let (fx, seen) = gated("authorization", format!("Bearer {CANARY}"));
            let cat = catalog("security_headers", "GET", "path = \"@evil.example/x\"");
            let t = target_with(&fx, Some(bearer()));
            let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
            assert!(matches!(f.status, Status::NotRun(_)), "{:?}", f.status);
            assert!(!f.authenticated);
            assert_eq!(seen.lock().unwrap().len(), 0);
        }
    }

    #[test]
    fn runner_auth_bypass_catch_all_that_changes_per_request_is_not_run() {
        let n = Arc::new(AtomicUsize::new(0));
        let fx = spawn(move |_| {
            let nonce = n.fetch_add(1, Ordering::SeqCst);
            reply(
                200,
                &[],
                &format!("<script nonce=\"{nonce}\"></script><h1>Home</h1>"),
            )
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        let Status::NotRun(why) = &f.status else {
            panic!("{:?}: {}", f.status, f.evidence)
        };
        assert!(why.contains("two random paths"), "{why}");
        assert!(f.evidence.is_empty(), "{}", f.evidence);
        assert_eq!(fx.hits(), 3);
    }

    /// `/api/resource/{id}` answered by `f(bearer of the request, id)`.
    fn idor_with(f: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static) -> Finding {
        let fx = spawn(move |r| {
            let Some(cookie) = r.h("cookie") else {
                return reply(401, &[], "sign in");
            };
            let who = if cookie.contains("-b-") { "b" } else { "a" };
            let (status, body) = f(who, r.path.rsplit('/').next().unwrap_or(""));
            reply(status, &[], &body)
        });
        run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        )
    }

    #[test]
    fn runner_idor_needs_the_controls_before_it_says_anything() {
        let not_run = |f: Finding, part: &str| {
            let Status::NotRun(why) = &f.status else {
                panic!("{:?}: {}", f.status, f.evidence)
            };
            assert!(why.contains(part), "{why}");
        };
        // A cannot read its own resource (dead token, wrong id, wrong path).
        not_run(idor_with(|_, _| (404, "no".into())), "identity A");
        // B cannot read its own resource (dead credential): its 401 on A's proves nothing.
        not_run(
            idor_with(|who, id| match who {
                "a" => (200, format!("item {id}")),
                _ => (401, "{}".into()),
            }),
            "identity B",
        );
        // The id is not what selects the content (a single-page app, an error answered with 200).
        not_run(
            idor_with(|_, _| (200, "<div></div>".into())),
            "same content",
        );
        // B gets something that is neither A's resource nor its own.
        not_run(
            idor_with(|who, id| match (who, id) {
                ("b", "42") => (200, "something else".into()),
                _ => (200, format!("item {id}")),
            }),
            "by hand",
        );
        // An error page to A's resource is not a refusal.
        not_run(
            idor_with(|who, id| match (who, id) {
                ("b", "42") => (500, "boom".into()),
                _ => (200, format!("item {id}")),
            }),
            "500",
        );
    }

    #[test]
    fn runner_idor_verdicts_after_the_controls() {
        let real = idor_with(|_, id| (200, format!("item {id}")));
        assert!(real.evidence.starts_with("VULNERABLE"), "{}", real.evidence);
        // Three with a credential, and only because B got A's resource: one without, and B again, as that one was refused.
        assert_eq!(real.request.matches("GET ").count(), 5);
        assert_eq!(real.request.matches("Cookie: ").count(), 4);
        // B is refused.
        let refused = idor_with(|who, id| match (who, id) {
            ("b", "42") => (403, "no".into()),
            _ => (200, format!("item {id}")),
        });
        assert!(refused.evidence.starts_with("OK"), "{}", refused.evidence);
        assert_eq!(refused.request.matches("GET ").count(), 4);
        // The server ignores the id and hands every identity its own data.
        let own = idor_with(|who, _| (200, format!("data of {who}")));
        assert!(own.evidence.starts_with("OK"), "{}", own.evidence);
    }

    /// CORS of a target at `host` answered by `allows(method, origin, own origin)`; `get` is the status of a GET.
    fn cors_at(
        host: &str,
        get: u16,
        allows: impl Fn(&str, &str, &str) -> bool + Send + Sync + 'static,
    ) -> Finding {
        let fx = spawn(move |r| {
            let origin = r.h("origin").unwrap_or("").to_string();
            let own = format!("http://{}", r.h("host").unwrap_or(""));
            let status = if r.method == "GET" { get } else { 204 };
            if allows(&r.method, &origin, &own) {
                reply(
                    status,
                    &[
                        ("Access-Control-Allow-Origin", &origin),
                        ("Access-Control-Allow-Credentials", "true"),
                    ],
                    "",
                )
            } else {
                reply(status, &[], "")
            }
        });
        let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
        let t = target(format!("http://{host}:{}", fx.addr.port()), None);
        run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0)
    }

    fn cors_with(
        get: u16,
        allows: impl Fn(&str, &str, &str) -> bool + Send + Sync + 'static,
    ) -> Finding {
        cors_at("example.test", get, allows)
    }

    #[test]
    fn runner_cors_tries_lookalikes_of_the_own_origin() {
        let suffix = cors_with(200, |_, o, own| o.ends_with(&own["http://".len()..]));
        assert!(
            suffix.evidence.contains("'https://evilexample.test:"),
            "{}",
            suffix.evidence
        );
        let prefix = cors_with(200, |_, o, _| o.starts_with("http://example.test"));
        assert!(
            prefix
                .evidence
                .contains("'http://example.test.evil.example'"),
            "{}",
            prefix.evidence
        );
        let exact = cors_with(200, |_, o, own| o == own);
        assert!(exact.evidence.starts_with("OK"), "{}", exact.evidence);
    }

    #[test]
    fn runner_cors_does_not_try_origins_a_browser_cannot_send() {
        // With the port in it, no other origin starts with this one.
        let port = cors_with(200, |_, o, own| o.starts_with(own));
        assert!(port.evidence.starts_with("OK"), "{}", port.evidence);
        let ip = cors_at("127.0.0.1", 200, |_, o, own| {
            o.ends_with(&own["http://".len()..])
        });
        assert!(ip.evidence.starts_with("OK"), "{}", ip.evidence);
        assert_eq!(ip.request.matches("OPTIONS ").count(), 3);
    }

    #[test]
    fn runner_cors_tells_the_own_subdomains_from_a_loose_suffix() {
        let domain = |o: &str| {
            o.trim_start_matches("https://")
                .split(':')
                .next()
                .unwrap_or("")
                .to_string()
        };
        // On purpose: any subdomain of example.test.
        let wildcard = cors_at("app.example.test", 200, move |_, o, own| {
            o == own || domain(o).ends_with(".example.test")
        });
        assert!(
            matches!(&wildcard.status, Status::NotRun(m) if m.contains("subdomain of example.test")),
            "{:?} {}",
            wildcard.status,
            wildcard.evidence
        );
        // The same, several levels below the domain.
        let deep = cors_at("api.staging.example.test", 200, move |_, o, own| {
            o == own || domain(o).ends_with(".example.test")
        });
        assert!(
            matches!(&deep.status, Status::NotRun(m) if m.contains("subdomain of example.test")),
            "{:?} {}",
            deep.status,
            deep.evidence
        );
        // The end is not anchored: app.example.test.evil.example gets in too.
        for only_get in [false, true] {
            let open_end = cors_at("app.example.test", 200, move |m, o, _| {
                (m == "GET" || !only_get)
                    && o.trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .contains(".example.test")
            });
            assert!(
                open_end
                    .evidence
                    .contains("'http://app.example.test.evil.example'"),
                "{:?} {}",
                open_end.status,
                open_end.evidence
            );
        }
        // The dot is missing: evilexample.test gets in too. Read from a GET as well as from a preflight.
        for only_get in [false, true] {
            let loose = cors_at("app.example.test", 200, move |m, o, _| {
                (m == "GET" || !only_get) && domain(o).ends_with("example.test")
            });
            assert!(
                loose.evidence.contains("'https://evilexample.test:"),
                "{:?} {}",
                loose.status,
                loose.evidence
            );
        }
        // Only what ends in the whole host.
        let host = cors_at("app.example.test", 200, move |_, o, _| {
            domain(o).ends_with("app.example.test")
        });
        assert!(
            host.evidence.contains("'https://evilapp.example.test:"),
            "{:?} {}",
            host.status,
            host.evidence
        );
    }

    #[test]
    fn runner_cors_reads_a_get_when_no_preflight_has_an_allow_origin() {
        let get_only = cors_with(200, |m, _, _| m == "GET");
        assert!(
            get_only.evidence.starts_with("VULNERABLE"),
            "{}",
            get_only.evidence
        );
        let none = cors_with(200, |_, _, _| false);
        assert!(none.evidence.starts_with("OK"), "{}", none.evidence);
        assert_eq!(none.request.matches("GET http").count(), 4);
        let null_only = cors_with(200, |m, o, _| m == "GET" && o == "null");
        assert!(
            null_only.evidence.starts_with("VULNERABLE"),
            "{}",
            null_only.evidence
        );
        let missing = cors_with(404, |_, _, _| false);
        let Status::NotRun(why) = &missing.status else {
            panic!("{:?}: {}", missing.status, missing.evidence)
        };
        assert!(why.contains("[target.paths]"), "{why}");
    }

    #[test]
    fn runner_cors_a_get_that_refuses_foreign_origins_is_an_answer() {
        // 200 for the own origin, 403 for the rest, and no CORS headers in any preflight.
        let refusing = |reflected: &'static str| {
            let fx = spawn(move |r| {
                let origin = r.h("origin").unwrap_or("").to_string();
                let own = format!("http://{}", r.h("host").unwrap_or(""));
                if r.method != "GET" {
                    reply(204, &[], "")
                } else if origin == reflected {
                    reply(
                        200,
                        &[
                            ("Access-Control-Allow-Origin", &origin),
                            ("Access-Control-Allow-Credentials", "true"),
                        ],
                        "",
                    )
                } else {
                    reply(if origin == own { 200 } else { 403 }, &[], "")
                }
            });
            run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None)
        };
        let strict = refusing("nothing");
        assert!(
            strict.evidence.starts_with("OK"),
            "{:?} {}",
            strict.status,
            strict.evidence
        );
        // The own origin is asked twice: whether the route exists, and that no firewall refused the last one.
        assert_eq!(strict.request.matches("GET http").count(), 4);
        let null = refusing("null");
        assert!(
            null.evidence.starts_with("VULNERABLE"),
            "{:?} {}",
            null.status,
            null.evidence
        );
    }

    const SITE_CHECKS: [(&str, &str, &str); 6] = [
        ("csp_script_unsafe_inline", "GET", "path = \"/\""),
        ("csp_style_unsafe_inline", "GET", "path = \"/\""),
        ("cookie_flags", "GET", "path = \"/\""),
        ("security_headers", "GET", "path = \"/\""),
        ("auth_bypass_baseline", "GET", "path = \"/admin\""),
        ("exposed_files", "GET", "path = \"/\""),
    ];

    #[test]
    fn runner_a_401_on_the_whole_site_is_not_run_and_a_500_is_degraded() {
        for status in [401, 500] {
            let fx = spawn(move |_| reply(status, &[], "wall"));
            for (check, method, path) in
                SITE_CHECKS
                    .into_iter()
                    .chain([("cors_matrix", "OPTIONS", "path = \"/api/*\"")])
            {
                let f = run_one(check, method, path, &fx, None);
                let why = match &f.status {
                    Status::NotRun(why) if status == 401 => why,
                    Status::Degraded(why) if status == 500 => why,
                    other => panic!("{check} {status}: {other:?} {}", f.evidence),
                };
                assert!(why.contains("whole site"), "{check}: {why}");
            }
        }
    }

    #[test]
    fn runner_a_401_or_500_on_one_route_is_still_judged() {
        // Only the protected path refuses: that is the OK auth-bypass looks for, even if unknown paths 401 too.
        let fx = spawn(|r| {
            if r.path == "/" {
                reply(200, &[], "home")
            } else {
                reply(401, &[], "no")
            }
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(f.evidence.starts_with("OK"), "{:?}", f.status);
        // A broken home page on a site whose other paths answer normally is still the home page's headers.
        let fx = spawn(|r| {
            if r.path == "/" {
                reply(500, &[], "boom")
            } else {
                reply(404, &[], "nf")
            }
        });
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert!(f.evidence.starts_with("VULNERABLE"), "{:?}", f.status);
        // An open panel on a site that refuses everything else is still a finding.
        let fx = spawn(|r| {
            if r.path == "/admin" {
                reply(200, &[], "panel")
            } else {
                reply(401, &[], "no")
            }
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{:?}", f.status);
    }

    fn degraded(f: &Finding) -> bool {
        matches!(&f.status, Status::Degraded(why) if why.contains("whole site"))
    }

    fn said(f: &Finding) -> String {
        match &f.status {
            Status::Ran => f.evidence.clone(),
            other => format!("{other:?}"),
        }
    }

    /// A cached home page, or an app that restarts: the files were not seen, and a baseline that had one is not fixed.
    #[test]
    fn runner_exposed_files_behind_a_server_error_are_not_ok() {
        let fx = spawn(|r| match r.path.as_str() {
            "/" => reply(200, &[], "home"),
            p if p.starts_with("/sentihelx-") => reply(404, &[], "nf"),
            "/.env" => reply(200, &[], "SECRET_KEY=x\n"),
            "/metrics" => reply(500, &[], "boom"),
            _ => reply(404, &[], "nf"),
        });
        let f = run_one("exposed_files", "GET", "path = \"/\"", &fx, None);
        assert!(said(&f).starts_with("VULNERABLE"), "{f:?}");
        assert!(matches!(&f.partial, Some(Status::NotRun(_))), "{f:?}");
        let fx = spawn(|r| match r.path.as_str() {
            "/" => reply(200, &[], "home"),
            p if p.starts_with("/sentihelx-") => reply(404, &[], "nf"),
            _ => reply(500, &[], "boom"),
        });
        let f = run_one("exposed_files", "GET", "path = \"/\"", &fx, None);
        assert!(not_run_why(&f).contains("/.env (answered 500)"), "{f:?}");
    }

    /// `/shop` and `/shop/` are the same page: when only that one is broken, the site is not.
    #[test]
    fn runner_the_home_page_is_the_same_with_and_without_its_last_slash() {
        let fx = spawn(|r| match r.path.trim_end_matches('/') {
            "/shop" => reply(500, &[], "boom"),
            _ => reply(200, &[], "fine"),
        });
        let mut t = target(format!("http://{}", fx.addr), None);
        t.paths
            .insert("headers-security-basic".into(), "/shop/".into());
        let cat = catalog("csp_style_unsafe_inline", "GET", "path = \"/shop\"");
        let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
        assert!(!degraded(&f), "{f:?}");
    }

    /// Plenty of healthy apps answer 500 to a route or a method they do not know.
    #[test]
    fn runner_a_catch_all_500_on_a_live_site_is_not_the_whole_site() {
        for (check, method, path, verdict) in [
            (
                "methods_allow_dangerous",
                "OPTIONS",
                "path = \"/\"",
                "NotRun",
            ),
            ("methods_trace_enabled", "TRACE", "path = \"/\"", "NotRun"),
            ("cors_matrix", "OPTIONS", "path = \"/\"", "OK"),
            ("cors_matrix", "OPTIONS", "path = \"/api/*\"", "NotRun"),
            ("auth_bypass_baseline", "GET", "path = \"/admin\"", "NotRun"),
            ("exposed_files", "GET", "path = \"/\"", "OK"),
            ("security_headers", "GET", "path = \"/\"", "VULNERABLE"),
            ("open_redirect_param", "GET", "path = \"/login\"", "NotRun"),
        ] {
            let fx = spawn(|r| {
                if r.method == "GET" && r.path == "/" {
                    reply(200, &[], "home")
                } else {
                    reply(500, &[("Allow", "GET")], "error")
                }
            });
            let mut t = target(format!("http://{}", fx.addr), None);
            t.allowed_methods.push("TRACE".into());
            let f = run(&catalog(check, method, path), &t, fx.addr, NOW, &mut |_| {}).remove(0);
            let text = format!("{:?} {:?}", f.status, f.partial);
            assert!(!text.contains("whole site"), "{check} {path}: {text}");
            assert!(said(&f).starts_with(verdict), "{check} {path}: {f:?}");
        }
    }

    /// The `cors` package of Express with a callback that fails: an API that works answers 500 to an origin that is not
    /// on its list, its own included, on every route.
    #[test]
    fn runner_cors_refused_with_a_500_on_every_route_is_not_the_whole_site() {
        let fx = spawn(|r| match r.h("origin") {
            Some(_) => reply(500, &[], "Not allowed by CORS"),
            None => reply(200, &[], "{}"),
        });
        let f = cors(&fx);
        assert!(!not_run_why(&f).contains("whole site"), "{f:?}");
    }

    /// The database is down, and the router still answers 404 to what does not exist.
    #[test]
    fn runner_a_site_is_down_when_the_home_page_and_another_route_answer_500() {
        let fx = spawn(|r| match r.path.as_str() {
            "/" | "/api/*" | "/login" | "/metrics" => reply(500, &[], "db"),
            p if p.starts_with("/login?") => reply(500, &[], "db"),
            _ => reply(404, &[], "nf"),
        });
        let f = cors(&fx);
        assert!(degraded(&f), "{:?}", f.status);
        // `/metrics` broke before the home page did.
        let f = run_one("exposed_files", "GET", "path = \"/\"", &fx, None);
        assert!(degraded(&f), "{:?}", f.status);
        let f = open_redirect(&fx);
        assert!(degraded(&f), "{:?}", f.status);
    }

    /// The preflight of the own origin breaks; the 401 of the others is what makes the check ask for the home page, which
    /// is broken too. The home page must not take the place of the first route.
    #[test]
    fn runner_the_first_500_of_a_check_tells_if_the_site_is_down() {
        let fx = spawn(|r| {
            let foreign = r.h("origin").is_some_and(|o| !o.contains("127.0.0.1"));
            match (r.method.as_str(), r.path.as_str()) {
                ("OPTIONS", _) if foreign => reply(401, &[], "no"),
                ("OPTIONS", _) | (_, "/") => reply(500, &[], "db"),
                _ => reply(404, &[], "nf"),
            }
        });
        let f = cors(&fx);
        assert!(degraded(&f), "{:?}", f.status);
    }

    /// Only the home page is broken: no check that reads it says that the whole site is.
    #[test]
    fn runner_a_500_on_the_home_page_alone_is_not_the_whole_site() {
        for (check, method, path, verdict) in [
            ("open_redirect_param", "GET", "path = \"/\"", "NotRun"),
            ("security_headers", "GET", "path = \"/\"", "VULNERABLE"),
            ("cors_matrix", "OPTIONS", "path = \"/\"", "NotRun"),
            (
                "methods_allow_dangerous",
                "OPTIONS",
                "path = \"/\"",
                "NotRun",
            ),
        ] {
            let fx = spawn(|r| {
                if r.path.split('?').next() == Some("/") {
                    reply(500, &[], "boom")
                } else {
                    reply(404, &[], "nf")
                }
            });
            let f = run_one(check, method, path, &fx, None);
            let text = format!("{:?} {:?}", f.status, f.partial);
            assert!(!text.contains("whole site"), "{check}: {text}");
            assert!(said(&f).starts_with(verdict), "{check}: {f:?}");
        }
    }

    /// `app` until the request that `last` picks has been answered; from then on everything answers 500.
    fn falls_after(
        last: impl Fn(&Req) -> bool + Send + Sync + 'static,
        app: impl Fn(&Req) -> Option<Reply> + Send + Sync + 'static,
    ) -> Fixture {
        let down = AtomicBool::new(false);
        spawn(move |r| {
            if down.load(Ordering::SeqCst) {
                return reply(500, &[], "boom");
            }
            down.store(last(r), Ordering::SeqCst);
            app(r)
        })
    }

    #[test]
    fn runner_auth_bypass_has_nothing_to_compare_with_a_server_error() {
        let admin =
            |fx: &Fixture| run_one("auth_bypass_baseline", "GET", "path = \"/admin\"", fx, None);
        // A healthy single-page app, and the same one when it breaks after the protected path.
        let spa = |_: &Req| reply(200, &[], "<h1>My app</h1>");
        let f = admin(&spawn(spa));
        assert!(f.evidence.starts_with("OK"), "{:?}", f.status);
        let f = admin(&falls_after(|r| r.path == "/admin", spa));
        assert!(degraded(&f), "{:?} {}", f.status, f.evidence);
        // Only what does not exist answers 500.
        let f = admin(&spawn(|r| match r.path.as_str() {
            "/" | "/admin" => reply(200, &[], "<h1>My app</h1>"),
            _ => reply(500, &[], "boom"),
        }));
        assert!(not_run_why(&f).contains("nothing to compare"), "{f:?}");
        // A refusal needs no comparison.
        let f = admin(&spawn(|r| match r.path.as_str() {
            "/" => reply(200, &[], "home"),
            "/admin" => reply(403, &[], "no"),
            _ => reply(500, &[], "boom"),
        }));
        assert!(f.evidence.starts_with("OK"), "{:?}", f.status);
    }

    #[test]
    fn runner_idor_of_an_app_that_falls_before_the_anonymous_probe_is_no_finding() {
        let idor = |fx: &Fixture| {
            run_one(
                "idor_cross_identity",
                "GET",
                IDOR_LINE,
                fx,
                Some(auth(None)),
            )
        };
        let public = |r: &Req| reply(200, &[], &format!("repository {}", r.path));
        let cross = |r: &Req| {
            r.path.contains("42") && r.h("cookie").is_some_and(|c| c.contains("TOPSECRET-b"))
        };
        let f = idor(&falls_after(cross, public));
        assert!(degraded(&f), "{:?} {}", f.status, f.evidence);
        // A public resource, and a private one that B is refused, in an app that is fine.
        let f = idor(&spawn(public));
        assert!(not_run_why(&f).contains("public"), "{f:?}");
        let f = idor(&spawn(move |r| {
            if cross(r) {
                reply(403, &[], "no")
            } else {
                public(r)
            }
        }));
        assert!(f.evidence.starts_with("OK"), "{f:?}");
    }

    /// Many apps break on a request without a session (`req.user.id` of nobody): the record was not handed out without
    /// one, so B reading it is the finding. Unless the app is down, at whatever request it fell.
    #[test]
    fn runner_idor_stands_when_only_the_anonymous_probe_gets_a_server_error() {
        for answered in 0..=6 {
            let seen = AtomicUsize::new(0);
            let fx = spawn(move |r| {
                if seen.fetch_add(1, Ordering::SeqCst) >= answered {
                    reply(500, &[], "boom")
                } else if r.path == "/" {
                    reply(200, &[], "home")
                } else if r.h("cookie").is_none() {
                    reply(500, &[], "user is undefined")
                } else {
                    reply(200, &[], &format!("record {}", r.path))
                }
            });
            let f = run_one(
                "idor_cross_identity",
                "GET",
                IDOR_LINE,
                &fx,
                Some(auth(None)),
            );
            if answered == 6 {
                assert!(f.evidence.starts_with("VULNERABLE"), "{f:?}");
                assert!(f.evidence.contains("without any credential"), "{f:?}");
                assert_eq!(f.partial, None);
            } else {
                assert!(
                    matches!(&f.status, Status::Degraded(_)),
                    "{answered}: {f:?}"
                );
            }
        }
    }

    /// An app that answers 500 to what does not exist: for it, that is a 404.
    #[test]
    fn runner_auth_bypass_finds_an_open_panel_when_unknown_routes_answer_500() {
        for answered in 0..=4 {
            let seen = AtomicUsize::new(0);
            let fx = spawn(move |r| {
                if seen.fetch_add(1, Ordering::SeqCst) >= answered {
                    return reply(500, &[], "boom");
                }
                match r.path.as_str() {
                    "/" => reply(200, &[], "home"),
                    "/admin" => reply(200, &[], "<h1>Users</h1>"),
                    _ => reply(500, &[], "boom"),
                }
            });
            let f = run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            );
            if answered == 4 {
                assert!(f.evidence.starts_with("VULNERABLE"), "{f:?}");
                assert!(f.evidence.contains("verify by hand"), "{f:?}");
                assert_eq!(f.partial, None);
            } else {
                assert!(
                    matches!(&f.status, Status::Degraded(_)),
                    "{answered}: {f:?}"
                );
            }
        }
    }

    /// An app with no page at `/`, whose owner named the panel as the page that answers: comparing it with itself would
    /// hide it. And where the home page redirects to says nothing about the panel.
    #[test]
    fn runner_auth_bypass_does_not_mistake_the_panel_for_the_home_page() {
        let panel = |r: &Req| match r.path.as_str() {
            "/admin" | "/admin/" => reply(200, &[], "<h1>Users</h1>"),
            "/welcome" => reply(302, &[("Location", "/login")], ""),
            _ => reply(500, &[], "boom"),
        };
        for home in ["/admin", "/admin/", "/welcome"] {
            let fx = spawn(panel);
            let mut t = target(format!("http://{}", fx.addr), None);
            t.paths.insert("headers-security-basic".into(), home.into());
            let cat = catalog("auth_bypass_baseline", "GET", "path = \"/admin\"");
            let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
            assert!(f.evidence.starts_with("VULNERABLE"), "{home}: {f:?}");
            assert!(!f.evidence.contains("redirect"), "{home}: {f:?}");
        }
    }

    /// Without GET, or with a home page that answers another server error, nothing shows that the app works.
    #[test]
    fn runner_a_control_with_a_server_error_needs_a_home_page_that_works() {
        let app = |home: u16| {
            move |r: &Req| match r.path.as_str() {
                "/" => reply(home, &[], "home"),
                "/admin" => reply(200, &[], "<h1>Users</h1>"),
                _ => reply(500, &[], "boom"),
            }
        };
        let fx = spawn(app(200));
        let mut t = target(format!("http://{}", fx.addr), None);
        t.allowed_methods = vec!["OPTIONS".into()];
        let cat = catalog("auth_bypass_baseline", "OPTIONS", "path = \"/admin\"");
        let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
        assert!(not_run_why(&f).contains("GET is not in allowed"), "{f:?}");
        let fx = spawn(app(501));
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(not_run_why(&f).contains("501"), "{f:?}");
    }

    /// The database is down and the router still refuses `/admin` and answers 404 to the rest: a refusal by an app that
    /// does not work is not the one the check looks for.
    #[test]
    fn runner_auth_bypass_refused_by_an_app_with_a_broken_home_page_is_not_ok() {
        let admin = |home: u16, panel: u16, unknown: u16| {
            let fx = spawn(move |r| match r.path.as_str() {
                "/" => reply(home, &[("Location", "/welcome")], "home"),
                "/admin" => reply(panel, &[("Location", "/login")], "no"),
                _ => reply(unknown, &[("Location", "/login")], "no"),
            });
            run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            )
        };
        for panel in [302, 401, 403] {
            for (home, unknown) in [(500, 404), (501, 404), (500, panel), (501, panel)] {
                let f = admin(home, panel, unknown);
                assert!(
                    matches!(&f.status, Status::Degraded(why) if why.contains("headers-security-basic")),
                    "{home} {panel} {unknown}: {f:?}"
                );
            }
            // An API with no page at `/`, a home page behind a login, one that redirects or a rate limit: the app works.
            for home in [200, 302, 401, 404, 429] {
                let f = admin(home, panel, 404);
                assert!(f.evidence.starts_with("OK"), "{home} {panel}: {f:?}");
                assert!(!f.evidence.contains("/welcome"), "{home} {panel}: {f:?}");
            }
        }
    }

    /// `app` for the first `answered` requests; then a firewall refuses them all.
    fn blocked_after(
        answered: usize,
        status: u16,
        app: impl Fn(&Req) -> Option<Reply> + Send + Sync + 'static,
    ) -> Fixture {
        let seen = AtomicUsize::new(0);
        spawn(move |r| {
            if seen.fetch_add(1, Ordering::SeqCst) >= answered {
                reply(status, &[("Location", "/challenge")], "blocked")
            } else {
                app(r)
            }
        })
    }

    /// A single-page app compared with the page of a firewall that started to block is not an open panel; one that is
    /// still open when everything else is refused is.
    #[test]
    fn runner_auth_bypass_compared_with_a_firewall_that_starts_to_block_is_no_finding() {
        let admin =
            |fx: &Fixture| run_one("auth_bypass_baseline", "GET", "path = \"/admin\"", fx, None);
        for status in [302, 401, 403, 406] {
            let f = admin(&blocked_after(1, status, |_| {
                reply(200, &[], "<h1>My app</h1>")
            }));
            assert!(
                matches!(&f.status, Status::Degraded(why) if why.contains("started to refuse")),
                "{status}: {f:?}"
            );
            assert!(f.evidence.matches("/challenge").count() < 2, "{f:?}");
            let f = admin(&spawn(move |r| match r.path.as_str() {
                "/admin" => reply(200, &[], "<h1>Users</h1>"),
                _ => reply(status, &[], "no"),
            }));
            assert!(f.evidence.starts_with("VULNERABLE"), "{status}: {f:?}");
        }
    }

    /// The backend falls before the request the finding is compared with, and the home page does not need it.
    #[test]
    fn runner_a_backend_that_falls_behind_a_home_page_that_answers_is_no_finding() {
        let falls = |answered: usize, home: u16| {
            let seen = AtomicUsize::new(0);
            spawn(move |r| {
                if r.path == "/" {
                    reply(home, &[("Location", "/login")], "")
                } else if seen.fetch_add(1, Ordering::SeqCst) >= answered {
                    reply(500, &[], "boom")
                } else {
                    reply(200, &[], &format!("public {}", r.path))
                }
            })
        };
        for home in [200, 302, 404] {
            let fx = falls(1, home);
            let f = run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            );
            assert!(matches!(&f.status, Status::Degraded(_)), "{home}: {f:?}");
            let fx = falls(3, home);
            let f = run_one(
                "idor_cross_identity",
                "GET",
                IDOR_LINE,
                &fx,
                Some(auth(None)),
            );
            assert!(matches!(&f.status, Status::Degraded(_)), "{home}: {f:?}");
        }
    }

    /// The same for the request without a credential: a public resource is not a cross read.
    #[test]
    fn runner_idor_compared_with_a_firewall_that_starts_to_block_is_no_finding() {
        let idor = |fx: &Fixture| {
            run_one(
                "idor_cross_identity",
                "GET",
                IDOR_LINE,
                fx,
                Some(auth(None)),
            )
        };
        let public = |r: &Req| reply(200, &[], &format!("repository {}", r.path));
        // Before B asks for A's resource, its refusal is not the app's.
        for status in [302, 403, 404] {
            let f = idor(&blocked_after(2, status, public));
            assert!(
                matches!(&f.status, Status::Degraded(why) if why.contains("started to refuse")),
                "{status}: {f:?}"
            );
        }
        for status in [302, 403, 404] {
            let f = idor(&blocked_after(3, status, public));
            assert!(
                matches!(&f.status, Status::Degraded(why) if why.contains("identity B read") && why.contains("started to refuse")),
                "{status}: {f:?}"
            );
        }
        let f = idor(&spawn(move |r| match r.h("cookie") {
            Some(_) => public(r),
            None => reply(403, &[], "no"),
        }));
        assert!(f.evidence.starts_with("VULNERABLE"), "{f:?}");
    }

    /// The files that a firewall refused were not seen to be missing, whatever the random path answered before.
    #[test]
    fn runner_exposed_files_refused_by_a_firewall_that_starts_to_block_are_not_ok() {
        for unknown in [200, 404] {
            let app = move |r: &Req| match r.path.as_str() {
                "/" => reply(200, &[], "home"),
                "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
                _ => reply(unknown, &[], "app"),
            };
            for status in [302, 403, 406] {
                for answered in [1, 11] {
                    let fx = blocked_after(answered, status, move |r| match r.path.as_str() {
                        "/.git/HEAD" => reply(unknown, &[], "app"),
                        _ => app(r),
                    });
                    let f = exposed(&fx);
                    assert!(
                        matches!(&f.status, Status::Degraded(why) if why.contains("started to refuse")),
                        "{unknown} {status} {answered}: {f:?}"
                    );
                }
                // A file that was read stays, and the refused ones are not fixed.
                let f = exposed(&blocked_after(2, status, app));
                assert_eq!(f.issues, ["/.git/HEAD"], "{unknown} {status}: {f:?}");
                assert!(matches!(&f.partial, Some(Status::Degraded(_))), "{f:?}");
                assert!(f.evidence.contains("started to refuse"), "{f:?}");
            }
        }
    }

    /// A firewall that answers 200 with a page of its own did not serve the files either.
    #[test]
    fn runner_exposed_files_behind_a_challenge_page_that_answers_200_are_not_ok() {
        let fx = spawn({
            let seen = AtomicUsize::new(0);
            move |r| match r.path.as_str() {
                "/" => reply(200, &[], "home"),
                _ if seen.fetch_add(1, Ordering::SeqCst) >= 3 => reply(200, &[], "are you human?"),
                _ => reply(404, &[], "nf"),
            }
        });
        let f = exposed(&fx);
        assert!(
            matches!(&f.status, Status::Degraded(why) if why.contains("started to refuse")),
            "{f:?}"
        );
        // A probe that could not be judged before the block does not hide it.
        let f = exposed(&blocked_after(2, 403, |r| match r.path.as_str() {
            "/.git/HEAD" => reply(501, &[], "x"),
            _ => reply(404, &[], "nf"),
        }));
        assert!(matches!(&f.status, Status::Degraded(_)), "{f:?}");
    }

    /// A web server that refuses `/.git` on purpose protects it: the random path still answers the same.
    #[test]
    fn runner_exposed_files_refused_by_a_rule_of_the_server_are_ok() {
        let site = |git: u16| {
            spawn(move |r| match r.path.as_str() {
                "/" => reply(200, &[], "home"),
                p if p.starts_with("/.git") => reply(git, &[], "no"),
                _ => reply(404, &[], "nf"),
            })
        };
        let fx = site(403);
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("OK"), "{f:?}");
        assert_eq!(f.partial, None);
        assert_eq!(fx.hits(), 14);
        // With nothing refused there is nothing to ask again.
        let fx = site(404);
        assert!(exposed(&fx).evidence.starts_with("OK"));
        assert_eq!(fx.hits(), 13);
    }

    /// Three preflights, then a GET for each foreign origin: the refusal of a firewall is not that of the allowlist.
    #[test]
    fn runner_cors_refused_by_a_firewall_that_starts_to_block_is_not_ok() {
        let strict = |r: &Req| {
            let own = format!("http://{}", r.h("host").unwrap_or(""));
            let foreign = r.h("origin").is_some_and(|o| o != own);
            reply(
                if r.method == "GET" && foreign {
                    403
                } else {
                    200
                },
                &[],
                "{}",
            )
        };
        let not_found = |_: &Req| reply(404, &[FIXED_ACAO], "{}");
        // 200 is a challenge page.
        let f = cors(&blocked_after(4, 200, not_found));
        assert!(matches!(&f.status, Status::Degraded(_)), "{f:?}");
        for status in [302, 403, 404] {
            for fx in [
                blocked_after(4, status, |_| reply(200, &[], "{}")),
                // The app refuses a foreign origin with an error that carries CORS headers.
                blocked_after(4, status, |_| reply(403, &[FIXED_ACAO], "{}")),
                // It refuses it without them, and serves the own one.
                blocked_after(5, status, strict),
            ] {
                let f = cors(&fx);
                assert!(
                    matches!(&f.status, Status::Degraded(why) if why.contains("started to refuse")),
                    "{status}: {f:?}"
                );
            }
        }
    }

    /// The firewall adds CORS headers to its own error.
    #[test]
    fn runner_cors_refused_by_a_firewall_with_cors_headers_is_not_ok() {
        for status in [302, 403] {
            let seen = AtomicUsize::new(0);
            let fx = spawn(move |r| {
                let own = format!("http://{}", r.h("host").unwrap_or(""));
                if seen.fetch_add(1, Ordering::SeqCst) < 4 || r.path == "/" {
                    reply(200, &[], "{}")
                } else if r.h("origin") == Some(own.as_str()) {
                    reply(status, &[("Access-Control-Allow-Origin", &own)], "no")
                } else {
                    reply(status, &[], "no")
                }
            });
            let f = cors(&fx);
            assert!(matches!(&f.status, Status::Degraded(_)), "{status}: {f:?}");
        }
    }

    /// CORS middleware that names its frontend to a foreign origin, and nothing to `null` or to its own.
    #[test]
    fn runner_cors_a_healthy_route_that_treats_origins_differently_is_ok() {
        let f = cors(&spawn(|r| match r.h("origin") {
            _ if r.path == "/" => reply(200, &[], "home"),
            _ if r.method == "OPTIONS" => reply(204, &[], ""),
            Some(EVIL_ORIGIN) => reply(404, &[FIXED_ACAO], "nf"),
            _ => reply(404, &[], "nf"),
        }));
        assert!(f.evidence.starts_with("OK"), "{f:?}");
    }

    /// `example.test` has no parent to ask about: the suffix is a fact, and a firewall that blocks later does not hide it.
    #[test]
    fn runner_cors_a_loose_suffix_of_a_bare_domain_survives_a_firewall() {
        let fx = blocked_after(5, 403, |r| match r.h("origin") {
            Some(o) if o.starts_with("https://evilexample.test") => allowing(o),
            _ => reply(204, &[], ""),
        });
        let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
        let t = target(format!("http://example.test:{}", fx.addr.port()), None);
        let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
        assert_eq!(f.issues, ["lookalike-suffix"], "{f:?}");
        assert!(matches!(&f.partial, Some(Status::Degraded(_))), "{f:?}");
    }

    /// The suffix was reflected by GET and another origin by preflight: only the GET tells if the parent was refused.
    #[test]
    fn runner_cors_the_parent_is_checked_with_the_request_that_showed_the_suffix() {
        let gets = AtomicUsize::new(0);
        let f = cors_on_a_domain(move |method, o| match (method, o) {
            ("OPTIONS", "null") => allowing(o),
            ("OPTIONS", _) => reply(204, &[], ""),
            // Three GETs for the origins that the preflights did not reflect, then the parent.
            _ if gets.fetch_add(1, Ordering::SeqCst) >= 3 => reply(403, &[], "blocked"),
            _ if o.contains("example.test:") => allowing(o),
            _ => reply(200, &[], "{}"),
        });
        assert_eq!(f.issues, ["null-origin"], "{f:?}");
        assert!(matches!(&f.partial, Some(Status::Degraded(_))), "{f:?}");
    }

    /// An origin that was reflected stays, and the ones that a firewall refused after it are not fixed.
    #[test]
    fn runner_cors_origins_refused_by_a_firewall_after_a_reflection_are_not_fixed() {
        let by_get = |r: &Req| match r.h("origin") {
            Some(o) if r.method == "GET" => allowing(o),
            _ => reply(200, &[], "home"),
        };
        let by_preflight = |r: &Req| match r.h("origin") {
            Some(o) if r.method == "OPTIONS" && o == EVIL_ORIGIN => allowing(o),
            _ => reply(200, &[], "home"),
        };
        // 200 is a challenge page.
        for status in [200, 302, 403, 404] {
            for fx in [
                blocked_after(4, status, by_get),
                blocked_after(2, status, by_preflight),
            ] {
                let f = cors(&fx);
                assert_eq!(f.issues, ["any-origin"], "{status}: {f:?}");
                assert!(matches!(&f.partial, Some(Status::Degraded(_))), "{f:?}");
                assert!(f.evidence.contains("started to refuse"), "{f:?}");
            }
        }
        // Without a firewall, the origin that the app refuses is fixed.
        let f = cors(&spawn(by_preflight));
        assert_eq!(f.issues, ["any-origin"], "{f:?}");
        assert_eq!(f.partial, None, "{f:?}");
    }

    /// Every subdomain of the parent is allowed on purpose: a firewall that refuses the question about the parent does
    /// not make a finding of the suffix, nor of its refusal from outside a choice of the owner.
    #[test]
    fn runner_cors_parents_refused_by_a_firewall_are_no_finding() {
        // Five preflights and three GETs, then the parent and what is just outside it.
        for answered in [8, 9] {
            let seen = AtomicUsize::new(0);
            let f = cors_on_a_domain(move |_, o| {
                if seen.fetch_add(1, Ordering::SeqCst) >= answered {
                    reply(403, &[], "blocked")
                } else if o.ends_with("example.test") || o.contains("example.test:") {
                    allowing(o)
                } else {
                    reply(200, &[], "{}")
                }
            });
            assert!(
                matches!(&f.status, Status::Degraded(why) if why.contains("started to refuse")),
                "{answered}: {f:?}"
            );
        }
    }

    /// Every path answers 500, the random one too, and the home page comes from a cache: no file was seen to be gone.
    #[test]
    fn runner_exposed_files_ok_over_a_server_error_does_not_count_as_fixed() {
        let files = |unknown: u16, exposed: &'static str| {
            let fx = spawn(move |r| match r.path.as_str() {
                "/" => reply(200, &[], "home"),
                p if p == exposed => reply(200, &[], "SECRET_KEY=x\n"),
                _ => reply(unknown, &[], "x"),
            });
            run_one("exposed_files", "GET", "path = \"/\"", &fx, None)
        };
        // The home page is down, and the router sends everybody to sign in.
        let fx = spawn(|r| match r.path.as_str() {
            "/" => reply(500, &[], "db"),
            _ => reply(302, &[("Location", "/login")], ""),
        });
        let f = run_one("exposed_files", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(&f.status, Status::Degraded(_)), "{f:?}");
        // The web server answers 404 to each file, and the app 500 to what it does not know: they are gone.
        let fx = spawn(|r| match r.path.as_str() {
            "/" => reply(200, &[], "home"),
            p if p.starts_with("/sentihelx-") => reply(500, &[], "boom"),
            _ => reply(404, &[], "nf"),
        });
        let f = run_one("exposed_files", "GET", "path = \"/\"", &fx, None);
        assert!(f.evidence.starts_with("OK"), "{f:?}");
        assert_eq!(f.partial, None);
        let f = files(500, "");
        assert!(f.evidence.starts_with("OK"), "{f:?}");
        assert!(f.evidence.contains("does not exist answers 500"), "{f:?}");
        assert!(matches!(&f.partial, Some(Status::NotRun(_))), "{f:?}");
        assert_eq!(files(404, "").partial, None);
        // One that is still there says nothing about the others either.
        let f = files(500, "/.env");
        assert!(f.evidence.starts_with("VULNERABLE"), "{f:?}");
        assert!(matches!(&f.partial, Some(Status::NotRun(_))), "{f:?}");
    }

    /// Which parents of the host are allowed decides if the suffix is a finding: an app that broke did not refuse them.
    #[test]
    fn runner_cors_parents_asked_to_a_broken_app_are_no_finding() {
        let scan = |fx: &Fixture| {
            let t = target(format!("http://app.example.test:{}", fx.addr.port()), None);
            let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
            run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0)
        };
        let suffix = |r: &Req| r.h("origin").is_some_and(|o| o.contains("evilapp"));
        // Any subdomain of example.test, on purpose.
        let wildcard = |r: &Req| {
            let origin = r.h("origin").unwrap_or_default().to_string();
            let host = origin.split(':').nth(1).unwrap_or_default();
            if host.ends_with(".example.test") {
                reply(
                    200,
                    &[
                        ("Access-Control-Allow-Origin", &origin),
                        ("Access-Control-Allow-Credentials", "true"),
                    ],
                    "",
                )
            } else {
                reply(200, &[], "")
            }
        };
        let f = scan(&spawn(wildcard));
        assert!(not_run_why(&f).contains("every subdomain"), "{f:?}");
        let f = scan(&falls_after(suffix, wildcard));
        assert!(degraded(&f), "{:?} {}", f.status, f.evidence);
        // Without GET there is no way to tell if the app broke.
        let fx = falls_after(suffix, wildcard);
        let mut t = target(format!("http://app.example.test:{}", fx.addr.port()), None);
        t.allowed_methods = vec!["OPTIONS".into()];
        let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
        let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
        assert!(not_run_why(&f).contains("GET is not in allowed"), "{f:?}");
        // Express answers 500 to an origin that its allowlist refuses: that is a refusal.
        let f = scan(&spawn(move |r| {
            if r.h("origin").is_some() && !suffix(r) {
                reply(500, &[], "Not allowed by CORS")
            } else {
                wildcard(r)
            }
        }));
        assert!(f.evidence.starts_with("VULNERABLE"), "{f:?}");
    }

    /// With a baseline, a parameter that could not be judged would pass for fixed.
    #[test]
    fn runner_open_redirect_keeps_a_finding_and_marks_the_probes_that_broke() {
        let fx = login_server(|param, value| {
            if param == "next" {
                redirect_to(value)
            } else {
                reply(500, &[], "boom")
            }
        });
        let f = open_redirect(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{f:?}");
        assert!(
            matches!(&f.partial, Some(Status::NotRun(why)) if why.contains("server error")),
            "{:?}",
            f.partial
        );
    }

    /// Anything under `status` except the paths in `up`, which answer 200.
    fn walled(status: u16, up: &'static [&'static str]) -> Fixture {
        spawn(move |r| {
            if up.contains(&r.path.as_str()) {
                reply(200, &[], "home")
            } else {
                reply(status, &[], "wall")
            }
        })
    }

    fn not_run_why(f: &Finding) -> &str {
        match &f.status {
            Status::NotRun(why) => why,
            other => panic!("{other:?}: {}", f.evidence),
        }
    }

    #[test]
    fn runner_a_cloudflare_origin_error_is_degraded() {
        for status in [520, 521, 530] {
            let fx = walled(status, &[]);
            let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
            assert!(
                matches!(f.status, Status::Degraded(_)),
                "{status}: {:?} {}",
                f.status,
                f.evidence
            );
        }
    }

    #[test]
    fn runner_any_error_on_the_whole_site_is_not_run() {
        for status in [400, 403, 404, 410, 501] {
            let fx = walled(status, &[]);
            for (check, method, path) in SITE_CHECKS {
                let gone = matches!(status, 404 | 410);
                // A missing page keeps its header findings: covered by the error page rule.
                if gone
                    && !matches!(
                        check,
                        "cookie_flags" | "auth_bypass_baseline" | "exposed_files"
                    )
                {
                    continue;
                }
                let f = run_one(check, method, path, &fx, None);
                let why = not_run_why(&f);
                assert!(why.contains("whole site"), "{check} {status}: {why}");
                assert_eq!(
                    why.contains("[target.paths] headers-security-basic"),
                    gone,
                    "{check} {status}: {why}"
                );
            }
        }
    }

    #[test]
    fn runner_the_second_page_is_the_headers_path_of_the_target() {
        // An API with no page at `/`.
        let fx = walled(404, &["/health"]);
        let paths = [("headers-security-basic", "/health")];
        let f = run_paths("exposed_files", "path = \"/\"", &fx, None, &paths);
        assert_eq!(f.status, Status::Ran);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
        // When that path is the judged one, the second page is a random one, not itself.
        let fx = spawn(|r| reply(if r.path == "/health" { 403 } else { 200 }, &[], "x"));
        let f = run_paths("security_headers", "path = \"/health\"", &fx, None, &paths);
        assert!(f.evidence.starts_with("VULNERABLE"), "{:?}", f.status);
    }

    #[test]
    fn runner_an_error_page_gives_no_ok() {
        // `/` answers an error with good headers and a safe cookie; the rest of the site is up.
        let fx = spawn(|r| {
            if r.path != "/" {
                return reply(200, &[], "other");
            }
            reply(
                404,
                &[
                    (
                        "Content-Security-Policy",
                        "default-src 'none'; frame-ancestors 'none'",
                    ),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Set-Cookie", "a=1; HttpOnly; SameSite=Lax"),
                ],
                "nf",
            )
        });
        for check in [
            "csp_script_unsafe_inline",
            "csp_style_unsafe_inline",
            "cookie_flags",
            "cookie_samesite",
            "security_headers",
        ] {
            let f = run_one(check, "GET", "path = \"/\"", &fx, None);
            let why = not_run_why(&f);
            assert!(why.contains("404"), "{check}: {why}");
        }
    }

    #[test]
    fn runner_a_finding_on_an_error_page_stands_and_is_partial() {
        let fx = spawn(|r| {
            if r.path == "/" {
                reply(403, &[("Set-Cookie", "sid=1")], "no")
            } else {
                reply(200, &[], "other")
            }
        });
        for check in ["cookie_flags", "security_headers"] {
            let f = run_one(check, "GET", "path = \"/\"", &fx, None);
            assert!(
                f.evidence.starts_with("VULNERABLE"),
                "{check}: {:?}",
                f.status
            );
            assert!(
                matches!(f.partial, Some(Status::NotRun(_))),
                "{check}: {:?}",
                f.partial
            );
        }
    }

    #[test]
    fn runner_auth_bypass_on_a_server_error_is_not_run() {
        let fx = spawn(|r| match r.path.as_str() {
            "/admin" => reply(500, &[], "boom"),
            "/" => reply(200, &[], "home"),
            _ => reply(404, &[], "nf"),
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(not_run_why(&f).contains("500"));
    }

    #[test]
    fn runner_missing_and_refused_pages_of_a_live_site_are_still_ok() {
        for admin in [403, 404] {
            let fx = spawn(move |r| match r.path.as_str() {
                "/" => reply(200, &[], "home"),
                "/admin" => reply(admin, &[], "no"),
                _ => reply(404, &[], "nf"),
            });
            for (check, path) in [
                ("auth_bypass_baseline", "path = \"/admin\""),
                ("exposed_files", "path = \"/\""),
            ] {
                let f = run_one(check, "GET", path, &fx, None);
                assert!(
                    f.evidence.starts_with("OK"),
                    "{check} {admin}: {:?}",
                    f.status
                );
            }
        }
    }

    fn cors(fx: &Fixture) -> Finding {
        run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", fx, None)
    }

    const FIXED_ACAO: (&str, &str) = ("Access-Control-Allow-Origin", "https://app.example");

    #[test]
    fn runner_cors_a_fixed_preflight_does_not_hide_a_reflecting_get() {
        for fixed in ["https://app.example", "*"] {
            let fx = spawn(move |r| {
                if r.method == "OPTIONS" {
                    return reply(204, &[("Access-Control-Allow-Origin", fixed)], "");
                }
                let origin = r.h("origin").unwrap_or("").to_string();
                reply(
                    200,
                    &[
                        ("Access-Control-Allow-Origin", &origin),
                        ("Access-Control-Allow-Credentials", "true"),
                    ],
                    "{}",
                )
            });
            let f = cors(&fx);
            assert!(
                f.evidence.starts_with("VULNERABLE"),
                "{fixed}: {:?} {}",
                f.status,
                f.evidence
            );
        }
    }

    #[test]
    fn runner_cors_an_error_on_the_whole_site_is_never_ok() {
        for status in [403, 404, 501] {
            for headers in [&[][..], &[FIXED_ACAO][..]] {
                let fx = spawn(move |_| reply(status, headers, "wall"));
                let f = cors(&fx);
                not_run_why(&f);
            }
        }
    }

    #[test]
    fn runner_cors_a_404_with_cors_headers_on_a_live_site_is_an_answer() {
        let fx = spawn(|r| {
            if r.path == "/" {
                reply(200, &[], "home")
            } else {
                reply(404, &[FIXED_ACAO], "nf")
            }
        });
        let f = cors(&fx);
        assert_eq!(f.status, Status::Ran);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_cors_preflight_headers_do_not_replace_the_get_that_is_not_allowed() {
        let fx = spawn(|_| reply(204, &[FIXED_ACAO], ""));
        let mut t = target(format!("http://{}", fx.addr), None);
        t.allowed_methods = vec!["OPTIONS".into()];
        let cat = catalog("cors_matrix", "OPTIONS", "path = \"/api/*\"");
        let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
        assert!(not_run_why(&f).contains("GET"));
    }

    #[test]
    fn runner_csp_a_wildcard_host_with_a_scheme_or_port_is_any_source() {
        for (value, open) in [
            ("script-src https://*", true),
            ("script-src http://*", true),
            ("script-src *:*", true),
            ("script-src *:443", true),
            ("script-src https://*:443", true),
            ("script-src https://*.example.com", false),
        ] {
            let f = csp_with(SCRIPT, Some(value));
            assert_eq!(
                f.evidence.starts_with("VULNERABLE"),
                open,
                "{value}: {}",
                f.evidence
            );
        }
        let fx = spawn(|_| {
            reply(
                200,
                &[
                    ("Content-Security-Policy", "frame-ancestors https://*"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                ],
                "ok",
            )
        });
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert!(f.evidence.contains("frame-ancestors"), "{}", f.evidence);
    }

    #[test]
    fn runner_auth_bypass_redirect_below_the_protected_path_is_not_run() {
        for (to, judged) in [
            ("/admin/dashboard?tab=secret-tab", false),
            ("/admin/login", true),
            ("/admin/SignIn", true),
            ("/administrator", true),
        ] {
            let fx = spawn(move |r| match r.path.as_str() {
                "/" => reply(200, &[], "home"),
                "/admin" => reply(302, &[("Location", to)], ""),
                _ => reply(404, &[], "nf"),
            });
            let f = run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            );
            if judged {
                assert!(f.evidence.starts_with("OK"), "{to}: {:?}", f.status);
            } else {
                let why = not_run_why(&f);
                assert!(why.contains("[target.paths]"), "{why}");
                assert!(!why.contains("secret-tab"), "{why}");
            }
        }
    }

    #[test]
    fn runner_auth_bypass_reads_sign_in_pages_by_whole_segments_below_the_path() {
        for (base, to, judged) in [
            (None, "/admin/lessons", false),
            (None, "/admin/authors", false),
            (Some("/auth"), "/auth/admin/dashboard", false),
            (Some("/session-app"), "/session-app/admin/dashboard", false),
            (None, "/admin/login", true),
            (None, "/admin/users/sign_in", true),
            (None, "/admin/login.php", true),
            (None, "/admin/session/new", true),
        ] {
            let fx = spawn(move |r| {
                if r.path.ends_with("/admin") {
                    reply(302, &[("Location", to)], "")
                } else if r.path.trim_end_matches('/') == base.unwrap_or_default() {
                    reply(200, &[], "home")
                } else {
                    reply(404, &[], "nf")
                }
            });
            let mut t = target(format!("http://{}", fx.addr), None);
            t.base_path = base.map(str::to_string);
            let cat = catalog("auth_bypass_baseline", "GET", "path = \"/admin\"");
            let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
            if judged {
                assert!(f.evidence.starts_with("OK"), "{to}: {:?}", f.status);
            } else {
                assert!(not_run_why(&f).contains("[target.paths]"), "{to}");
            }
        }
    }

    fn gzipped_env(r: &Req) -> Option<Reply> {
        match r.path.as_str() {
            "/" => reply(200, &[], "home"),
            "/.env" => reply(200, &[("Content-Encoding", "gzip")], "\u{1f}\u{8}zz"),
            _ => reply(404, &[], "nf"),
        }
    }

    #[test]
    fn runner_exposed_files_that_cannot_be_judged_are_not_ok() {
        let encoded = spawn(gzipped_env);
        // Answers 200 to everything and repeats the path: `path=/.env` reads as a `KEY=` line.
        let echo = spawn(|r| reply(200, &[], &format!("path={}", r.path)));
        for fx in [encoded, echo] {
            let f = exposed(&fx);
            assert!(not_run_why(&f).contains("/.env"));
        }
        // With a finding elsewhere, the unjudged path is not called fixed.
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
            _ => gzipped_env(r),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(
            matches!(f.partial, Some(Status::NotRun(_))),
            "{:?}",
            f.partial
        );
    }

    #[test]
    fn runner_declared_values_are_masked_in_any_case_double_encoded_or_as_html() {
        let t = auth_of(
            "Tok/abc&<\"Def'> 1",
            (IdentityType::Bearer, "other-value-12345"),
        );
        for reflected in [
            "TOK/ABC&<\"DEF'> 1",
            "tok%252Fabc%2526%253C%2522Def%2527%253E%25201",
            "tok%252fabc%2526%253c%2522def%2527%253e%2b1",
            "Tok/abc&amp;&lt;&quot;Def&#39;&gt; 1",
            "Tok/abc&amp;&lt;&quot;Def&#x27;&gt; 1",
            "Tok/abc&amp;&lt;\"Def'&gt; 1",
        ] {
            assert_eq!(
                scrubbed(&t, &format!("q={reflected};")),
                "q=[REDACTED];",
                "{reflected}"
            );
        }
    }

    #[test]
    fn runner_a_redirect_to_another_origin_is_not_run() {
        let fx = spawn(|r| {
            let to = format!("https://www.example.test{}", r.path);
            reply(301, &[("Location", &to)], "")
        });
        for (check, method, path) in SITE_CHECKS
            .into_iter()
            .chain([("cors_matrix", "OPTIONS", "path = \"/api/*\"")])
            .chain([("open_redirect_param", "GET", "path = \"/login\"")])
        {
            let f = run_one(check, method, path, &fx, None);
            assert!(
                matches!(f.status, Status::NotRun(_)),
                "{check}: {:?} {}",
                f.status,
                f.evidence
            );
        }
    }

    #[test]
    fn runner_a_local_redirect_to_login_is_still_ok() {
        let fx = spawn(|r| match r.path.as_str() {
            "/login" => reply(200, &[], "sign in"),
            _ => reply(302, &[("Location", "/login")], ""),
        });
        for (check, path) in [
            ("auth_bypass_baseline", "path = \"/admin\""),
            ("exposed_files", "path = \"/\""),
        ] {
            let f = run_one(check, "GET", path, &fx, None);
            assert!(f.evidence.starts_with("OK"), "{check}: {:?}", f.status);
        }
    }

    #[test]
    fn runner_idor_on_a_public_resource_is_not_run() {
        // A public repository: B reads A's, and so does a request without any credential.
        let fx = spawn(|r| reply(200, &[], &format!("repository {}", r.path)));
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        );
        let Status::NotRun(why) = &f.status else {
            panic!("{:?}: {}", f.status, f.evidence)
        };
        assert!(why.contains("public"), "{why}");
        assert_eq!(fx.hits(), 4);
    }

    #[test]
    fn runner_auth_bypass_redirect_to_the_same_path_with_a_slash_is_not_run() {
        let fx = spawn(|r| match r.path.as_str() {
            "/admin" => reply(301, &[("Location", "/admin/")], ""),
            "/admin/" => reply(200, &[], "users"),
            _ => reply(404, &[], "nf"),
        });
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        let Status::NotRun(why) = &f.status else {
            panic!("{:?}: {}", f.status, f.evidence)
        };
        assert!(
            why.contains("[target.paths] auth-bypass-admin = \"/admin/\""),
            "{why}"
        );
    }

    #[test]
    fn runner_exposed_files_html_with_one_attribute_per_line_is_not_an_env_file() {
        let fx = spawn(|r| {
            if r.path == "/" {
                reply(200, &[], "home")
            } else if r.path == "/.env" {
                reply(200, &[], "\n<form\n  method=\"post\"\n>\n</form>")
            } else {
                reply(404, &[], "nf")
            }
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_open_redirect_that_only_carries_the_host_in_the_query_cannot_tell() {
        // Canonicalization: /login -> /login/?next=... (the route behind it was never reached).
        for to in ["/login/?", "/es/login?"] {
            let fx = spawn(move |r| {
                let query = r.path.split_once('?').map_or("", |(_, q)| q);
                reply(301, &[("Location", &format!("{to}{query}"))], "")
            });
            let f = run_one("open_redirect_param", "GET", "path = \"/login\"", &fx, None);
            let Status::NotRun(why) = &f.status else {
                panic!("{to}: {:?} {}", f.status, f.evidence)
            };
            assert!(why.contains("[target.paths]"), "{why}");
        }
    }

    /// A server that writes the raw answer to each path itself: cut connections and slow bodies.
    fn raw_site(
        answer: impl Fn(&str, &mut std::net::TcpStream) + Send + Sync + 'static,
    ) -> Fixture {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let (answer, counter) = (Arc::new(answer), hits.clone());
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (answer, counter) = (answer.clone(), counter.clone());
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = std::io::Read::read(&mut stream, &mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    counter.fetch_add(1, Ordering::SeqCst);
                    answer(head.split_whitespace().nth(1).unwrap_or("/"), &mut stream);
                });
            }
        });
        Fixture { addr, hits }
    }

    const NOT_FOUND: &[u8] = b"HTTP/1.1 404 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nnf";

    /// `start`, then one byte every 100 ms for 3 s, never completing the announced length.
    fn drip(stream: &mut std::net::TcpStream, start: &str) {
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{start}");
        let _ = stream.write_all(head.as_bytes());
        for _ in 0..30 {
            thread::sleep(Duration::from_millis(100));
            if stream.write_all(b"x").is_err() {
                return;
            }
        }
    }

    fn exposed_within(fx: &Fixture, timeout: Duration) -> Finding {
        let t = target(format!("http://{}", fx.addr), None);
        let cat = catalog("exposed_files", "GET", "path = \"/\"");
        run_with_timeout(&cat, &t, fx.addr, NOW, timeout, &mut |_| {}).remove(0)
    }

    #[test]
    fn runner_a_body_that_drips_is_cut_at_the_request_time_limit() {
        let fx = raw_site(|_, s| drip(s, ""));
        let started = std::time::Instant::now();
        let r = fetch_from(fx.addr, Duration::from_millis(500));
        assert_eq!(r, "TimedOut(reading the body timed out)");
        assert!(started.elapsed() < Duration::from_secs(2));
        // Half a page is no verdict: the other half may say the opposite.
        let t = target(format!("http://{}", fx.addr), None);
        let cat = catalog("csp_script_unsafe_inline", "GET", "path = \"/\"");
        let limit = Duration::from_millis(500);
        let f = run_with_timeout(&cat, &t, fx.addr, NOW, limit, &mut |_| {}).remove(0);
        assert_eq!(
            f.status,
            Status::TimedOut("reading the body timed out".into())
        );
        // What did arrive of an exposed file is still read.
        let fx = raw_site(|path, s| {
            if path == "/backup.zip" {
                drip(s, "PK\u{3}\u{4}");
            } else {
                let _ = s.write_all(NOT_FOUND);
            }
        });
        let f = exposed_within(&fx, Duration::from_millis(500));
        assert!(
            f.evidence.starts_with("VULNERABLE: /backup.zip"),
            "{:?} {}",
            f.status,
            f.evidence
        );
    }

    #[test]
    fn runner_exposed_files_goes_on_after_a_probe_without_an_answer() {
        // One path closes the connection without a byte, another never answers, a third is exposed.
        let site = |exposed: bool| {
            raw_site(move |path, s| match path {
                "/.git/HEAD" => {}
                "/.env" => thread::sleep(Duration::from_secs(2)),
                "/metrics" if exposed => {
                    let body = "# HELP up x\n";
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
                _ => {
                    let _ = s.write_all(NOT_FOUND);
                }
            })
        };
        let fx = site(true);
        let f = exposed_within(&fx, Duration::from_millis(500));
        assert!(
            f.evidence.starts_with("VULNERABLE: /metrics"),
            "{:?} {}",
            f.status,
            f.evidence
        );
        assert!(f.evidence.contains("/.env") && f.evidence.contains("/.git/HEAD"));
        assert_eq!(fx.hits(), 12);
        let fx = site(false);
        let f = exposed_within(&fx, Duration::from_millis(500));
        let Status::TimedOut(why) = &f.status else {
            panic!("{:?}: {}", f.status, f.evidence)
        };
        assert!(why.contains("/.env") && why.contains("/.git/HEAD"), "{why}");
        assert_eq!(fx.hits(), 12);
    }

    #[test]
    fn runner_exposed_files_stops_at_its_own_time_limit_and_is_not_ok() {
        let fx = raw_site(|path, s| {
            if path.starts_with("/sentihelx-") {
                let _ = s.write_all(NOT_FOUND);
            } else {
                thread::sleep(Duration::from_secs(2));
            }
        });
        let f = exposed_within(&fx, Duration::from_millis(200));
        let Status::TimedOut(why) = &f.status else {
            panic!("{:?}: {}", f.status, f.evidence)
        };
        assert!(why.contains("ran out of time"), "{why}");
        assert!(fx.hits() < 12, "{}", fx.hits());
    }

    #[test]
    fn runner_auth_bypass_compares_with_a_sibling_of_the_path() {
        // A single-page app mounted below /app: only paths next to /app/admin answer like it.
        let fx = spawn(|r| {
            if r.path.starts_with("/app/") {
                reply(200, &[], "<div id=root></div>")
            } else {
                reply(404, &[], "nf")
            }
        });
        for path in ["/app/admin", "/app/admin/"] {
            let f = run_one_with_path("auth_bypass_baseline", path, &fx, None);
            assert!(f.evidence.starts_with("OK"), "{path}: {:?}", f.evidence);
            assert!(f.request.contains("/app/sentihelx-"), "{}", f.request);
        }
    }

    #[test]
    fn runner_csp_a_script_source_that_allows_any_host_is_vulnerable() {
        for csp in [
            "script-src *",
            "script-src https:",
            "default-src http:",
            "script-src 'self' data:",
            "script-src 'nonce-abc123' https:",
        ] {
            let f = csp_with(SCRIPT, Some(csp));
            assert!(
                f.evidence.starts_with("VULNERABLE"),
                "{csp}: {}",
                f.evidence
            );
        }
        for csp in [
            "script-src 'strict-dynamic' 'nonce-abc123' https: 'unsafe-inline'",
            "script-src 'self' https://cdn.example; img-src data: *",
        ] {
            let f = csp_with(SCRIPT, Some(csp));
            assert!(f.evidence.starts_with("OK"), "{csp}: {}", f.evidence);
        }
    }

    #[test]
    fn runner_auth_bypass_2xx_without_a_body_is_not_run() {
        for status in [200, 204] {
            let fx = spawn(move |r| {
                if r.path == "/admin" {
                    reply(status, &[], "")
                } else {
                    reply(404, &[], "nf")
                }
            });
            let f = run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            );
            assert!(
                matches!(f.status, Status::NotRun(_)),
                "{:?} {}",
                f.status,
                f.evidence
            );
        }
    }

    #[test]
    fn runner_auth_bypass_on_a_page_filled_in_by_javascript_is_not_run() {
        let admin = |body: &'static str| {
            let fx = spawn(move |r| {
                if r.path == "/admin" {
                    reply(200, &[], body)
                } else {
                    reply(404, &[], "nf")
                }
            });
            run_one(
                "auth_bypass_baseline",
                "GET",
                "path = \"/admin\"",
                &fx,
                None,
            )
        };
        for shell in [
            "<!DOCTYPE html><html><head><title>Admin</title><!-- a > b --><script type=\"module\" src=\"/a.js\"></script></head><body><div id=\"app\"></div></body></html>",
            "<div id=root></div><NOSCRIPT>Enable JavaScript</NOSCRIPT><script>window.x = 1 < 2;</script>",
        ] {
            let f = admin(shell);
            assert!(
                matches!(&f.status, Status::NotRun(m) if m.contains("JavaScript")),
                "{shell}: {:?} {}",
                f.status,
                f.evidence
            );
        }
        // The same shell on every path: the panel was not seen either.
        let fx = spawn(|_| reply(200, &[], "<div id=app></div><script src=a.js></script>"));
        let f = run_one(
            "auth_bypass_baseline",
            "GET",
            "path = \"/admin\"",
            &fx,
            None,
        );
        assert!(
            matches!(&f.status, Status::NotRun(m) if m.contains("JavaScript")),
            "{:?} {}",
            f.status,
            f.evidence
        );
        for content in [
            "<script src=a.js></script><h1>Users</h1>",
            "<script src=a.js></script><input type=password>",
            "<script src=a.js></script><iframe src=/panel></iframe>",
            "<div id=app></div><script>window.data = {\"users\": [1]}</script>",
            "<div id=app data-page=\"{&quot;users&quot;:[1]}\"></div><script src=a.js></script>",
            "<div id=app data-page=\"{&#34;users&#34;:[1]}\"></div><script src=a.js></script>",
            "<div id=app></div><script>go(JSON.parse('{\\u0022users\\u0022:[1]}'))</script>",
            "<div id=app></div><script>window.data = {\"users\" : [1]}</script>",
            "<div id=app></div><script>unclosed",
            "<div id=app></div>",
            "ok",
        ] {
            let f = admin(content);
            assert!(
                f.evidence.starts_with("VULNERABLE"),
                "{content}: {:?} {}",
                f.status,
                f.evidence
            );
        }
    }

    #[test]
    fn runner_cookies_that_are_being_deleted_are_not_judged() {
        for line in [
            "flash=; Path=/",
            "flash=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "flash=x; Max-Age=0; SameSite=None",
        ] {
            let fx = spawn(move |_| reply(200, &[("Set-Cookie", line)], "ok"));
            let flags = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
            assert_eq!(flags.evidence, "OK: no cookies", "{line}");
            let samesite = run_one("cookie_samesite", "GET", "path = \"/\"", &fx, None);
            assert!(matches!(samesite.status, Status::NotRun(_)), "{line}");
        }
        for line in [
            "sid=x; Path=/; Expires=Wed, 01 Jan 2098 00:00:00 GMT",
            "sid=x; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "sid=x; Path=/",
        ] {
            let fx = spawn(move |_| reply(200, &[("Set-Cookie", line)], "ok"));
            let flags = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
            assert!(flags.evidence.starts_with("VULNERABLE"), "{line}");
        }
    }

    #[test]
    fn runner_exposed_files_reads_past_a_byte_order_mark() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.env" => reply(200, &[], "\u{feff}DB_PASSWORD=x\n"),
            "/openapi.json" => reply(200, &[], "\u{feff}{\"openapi\":\"3.0.0\"}"),
            _ => reply(404, &[], "nf"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.env") && f.evidence.contains("/openapi.json"));
    }

    #[test]
    fn runner_csp_without_a_style_directive_is_vulnerable() {
        let f = csp_with(STYLE, Some("script-src 'self'"));
        assert_eq!(
            f.evidence,
            "VULNERABLE: the CSP does not restrict styles (no style-src-elem, style-src or default-src)"
        );
        let f = csp_with(STYLE, Some("style-src 'self'"));
        assert!(f.evidence.contains("does not allow"), "{}", f.evidence);
    }
}
