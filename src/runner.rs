//! Runner de pruebas HTTP (specs/01_PRD.md §3, specs/02_TRD.md §3; GATES G2.1 y G2.3).
//!
//! Secuencial y bloqueante. DNS resuelto una vez (`resolve_target`) y fijado en el cliente;
//! sin redirects, sin proxy de entorno, body con tope de 1 MB, TLS siempre verificado.

use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use rand::distributions::Alphanumeric;
use rand::Rng;
use reqwest::blocking::Client;
use reqwest::{redirect, Method, Url};

use crate::config::{self, Catalog, Identity, IdentityType, Target, TestDef};
use crate::redact::{self, MASK};
use crate::types::{Finding, Status};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: u64 = 1024 * 1024;
const SNIPPET_CHARS: usize = 2000;
const EVIL_ORIGIN: &str = "https://evil.example";
/// Checks que `dispatch` sabe correr; `config::load_catalog` rechaza cualquier otro en pruebas habilitadas.
pub const CHECKS: [&str; 8] = [
    "csp_script_unsafe_inline",
    "csp_style_unsafe_inline",
    "cors_matrix",
    "auth_bypass_baseline",
    "idor_cross_identity",
    "cookie_flags",
    "security_headers",
    "exposed_files",
];

/// Checks que no toman su ruta de un único `path`/`path_template` (`exposed_files` usa `path` como base de
/// tres sondas más un baseline): `[target.paths]` no puede sustituirlos, sin inventar semántica de prefijo.
pub const NO_PATH_OVERRIDE: [&str; 1] = ["exposed_files"];

/// Checks que leen `path_template` (con `{id}`); todos los demás leen `path`. Única fuente de verdad de qué campo
/// de la prueba consume el check: la usan `with_path_override`, `config::validate_path_overrides` y el plan.
pub const TEMPLATE_CHECKS: [&str; 1] = ["idor_cross_identity"];

/// La evidencia de una prueba que corrió empieza por `VULNERABLE` o `OK`; este es el único criterio.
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
                    "URL de target inválida '{}': {detail}",
                    redact::redact_urls(url)
                )
            }
            Self::Resolve { host, detail } => write!(f, "no se pudo resolver '{host}': {detail}"),
            Self::NoAddress(host) => write!(f, "'{host}' no resolvió a ninguna IP"),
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

/// Resuelve el DNS UNA vez, toma la primera IP y la valida. Ningún request sale antes.
pub fn resolve_target(target: &Target) -> Result<SocketAddr, RunnerError> {
    let url = Url::parse(&target.url).map_err(|e| RunnerError::InvalidUrl {
        url: target.url.clone(),
        detail: e.to_string(),
    })?;
    let host = url.host_str().ok_or_else(|| RunnerError::InvalidUrl {
        url: target.url.clone(),
        detail: "sin host".into(),
    })?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| RunnerError::InvalidUrl {
            url: target.url.clone(),
            detail: "sin puerto conocido".into(),
        })?;
    let addr = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        (host, port)
            .to_socket_addrs()
            .map_err(|e| RunnerError::Resolve {
                host: host.to_string(),
                detail: e.to_string(),
            })?
            .next()
            .ok_or_else(|| RunnerError::NoAddress(host.to_string()))?
    };
    config::check_target_ip(addr.ip(), target.allow_private)?;
    Ok(addr)
}

/// Un hallazgo por prueba del catálogo, en orden. `on_finding` se invoca una vez por prueba, en orden, justo
/// al terminarla (incluidas las que quedan sin correr o con timeout): es el progreso en vivo.
///
/// Cambio de IP a mitad de corrida: no hay test con un resolver falso porque la garantía es estructural.
/// `addr` viene de `resolve_target` y `run` no recibe ni un nombre ni un resolver, así que no puede re-resolver.
/// Si esta firma pasa a recibir algo que resuelva, hay que reabrir esa decisión (#16).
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

fn run_with_timeout(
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
            let mut log = Log::default();
            let result = if crate::is_interrupted() {
                Err(Stop::NotRun("interrumpido por Ctrl+C".into()))
            } else if !t.enabled {
                Err(Stop::NotRun(t.reason.clone().unwrap_or_default()))
            } else if !config::method_allowed(target, &t.method) {
                Err(Stop::NotRun("método no permitido".into()))
            } else {
                match &ctx {
                    Ok(c) => c.dispatch(&with_path_override(target, t), now, &mut log),
                    Err(msg) => Err(Stop::NotRun(msg.clone())),
                }
            };
            let finding = finish(t, order, result, log, &secrets);
            on_finding(&finding);
            finding
        })
        .collect()
}

/// `t` con la ruta de `[target.paths]` en lugar de la del catálogo, en el campo que lee su check
/// (`TEMPLATE_CHECKS`: `path_template`; los demás: `path`); `Cow::Borrowed` si el target no la sustituye. Nada más de la prueba cambia (#20).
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

/// Formas en que una credencial puede reaparecer en el target: el valor completo, cada par `n=v` de un
/// valor `a=1; b=2`, cada `v` de 8 o más caracteres y las formas `%`-codificadas de todo eso.
/// Largo primero, para que un secreto contenido en otro no deje resto. Un `v` corto solo se enmascara como par.
// ponytail: no cubre base64; escapes JSON y \/ se derivan para evitar fugas si el target los refleja.
fn secrets(target: &Target) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in target
        .auth
        .iter()
        .flat_map(|a| [&a.identity_a, &a.identity_b])
        .map(|i| i.value.as_str())
    {
        let mut forms = vec![value.to_owned()];
        for pair in value.split(';').map(str::trim) {
            if let Some((_, v)) = pair.split_once('=').filter(|(_, v)| !v.is_empty()) {
                forms.push(pair.to_owned());
                if v.chars().count() >= 8 {
                    forms.push(v.to_owned());
                }
            }
        }
        for form in forms.clone() {
            let encoded = percent_encode(&form);
            forms.push(encoded.replace("%20", "+"));
            forms.push(encoded);
            let j_esc = json_escape(&form);
            if j_esc != form {
                forms.push(j_esc.clone());
            }
            if form.contains('/') {
                forms.push(form.replace('/', "\\/"));
                if j_esc != form {
                    forms.push(j_esc.replace('/', "\\/"));
                }
            }
        }
        out.extend(forms);
    }
    out.retain(|s| !s.is_empty());
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

/// Escapa caracteres especiales según JSON (RFC 8259) sin las comillas envolventes.
fn json_escape(s: &str) -> String {
    if let Ok(json) = serde_json::to_string(s) {
        if json.len() >= 2 && json.starts_with('"') && json.ends_with('"') {
            return json[1..json.len() - 1].to_owned();
        }
    }
    s.to_owned()
}

/// `%XX` para todo byte fuera de los no reservados (RFC 3986); el espacio sale como `%20`.
fn percent_encode(s: &str) -> String {
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        out
    })
}

/// Última barrera: aunque el target repita una credencial en texto plano, no sale en el Finding.
fn scrub(text: &str, secrets: &[String]) -> String {
    let mut out = redact::strip_ansi(text);
    for s in secrets {
        out = out.replace(s.as_str(), MASK);
    }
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
    Finding {
        id: format!("{}#1", t.id),
        test_id: t.id.clone(),
        category: t.category.clone(),
        severity: t.severity,
        order,
        status,
        request: scrub(&log.request, secrets),
        response: scrub(&log.response, secrets),
        evidence: scrub(&evidence, secrets),
        fix: t.fix.clone(),
        reference: t.reference.clone(),
    }
}

/// Por qué una prueba no llegó a veredicto.
enum Stop {
    NotRun(String),
    TimedOut(String),
    Degraded(String),
}

#[derive(Default)]
struct Log {
    request: String,
    response: String,
    notes: Vec<String>,
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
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
}

fn build_client(host: &str, addr: SocketAddr, timeout: Duration) -> Result<Client, String> {
    Client::builder()
        .resolve(host, addr)
        .redirect(redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| format!("cliente HTTP no construible: {}", e.without_url()))
}

fn net_err(e: reqwest::Error) -> Stop {
    if e.is_timeout() {
        Stop::TimedOut("el request agotó su timeout".into())
    } else {
        Stop::NotRun(format!("error de red: {}", e.without_url()))
    }
}

/// Un request con lectura del body acotada por `Read::take` (no confía en Content-Length).
fn fetch(
    client: &Client,
    method: &str,
    url: &str,
    headers: &[(String, String)],
) -> Result<Resp, Stop> {
    let m = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| Stop::NotRun(format!("método HTTP inválido '{method}'")))?;
    let mut rb = client.request(m, url);
    for (k, v) in headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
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
    let mut buf = Vec::new();
    resp.take(MAX_BODY).read_to_end(&mut buf).map_err(|e| {
        let timed_out = e.kind() == std::io::ErrorKind::TimedOut
            || e.get_ref()
                .and_then(|i| i.downcast_ref::<reqwest::Error>())
                .is_some_and(reqwest::Error::is_timeout);
        if timed_out {
            Stop::TimedOut("la lectura del body agotó su timeout".into())
        } else {
            Stop::NotRun(format!("error leyendo el body: {e}"))
        }
    })?;
    Ok(Resp {
        status,
        headers: resp_headers,
        body: String::from_utf8_lossy(&buf).into_owned(),
    })
}

struct Ctx<'a> {
    client: Client,
    origin: String,
    target: &'a Target,
}

/// Cadenas de directivas por contexto de CSP3: manda la primera presente (la más específica).
const CSP_SCRIPT_ELEM: &[&str] = &["script-src-elem", "script-src", "default-src"];
const CSP_SCRIPT_ATTR: &[&str] = &["script-src-attr", "script-src", "default-src"];
const CSP_SCRIPT_EVAL: &[&str] = &["script-src", "default-src"];
const CSP_STYLE_ELEM: &[&str] = &["style-src-elem", "style-src", "default-src"];

/// Valores de la primera aparición de `name` en la política (CSP ignora las repetidas).
fn csp_directive<'a>(policy: &'a str, name: &str) -> Option<Vec<&'a str>> {
    policy.split(';').find_map(|d| {
        let mut parts = d.split_whitespace();
        parts
            .next()?
            .eq_ignore_ascii_case(name)
            .then(|| parts.collect())
    })
}

/// `'nonce-<b64>'` o `'sha256|384|512-<b64>'` completo: base64 de 1 o más caracteres y hasta 2 `=`.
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

/// ¿Esta directiva permite `kind`? Un nonce/hash válido anula `'unsafe-inline'` (CSP3), también en
/// estilos; `'strict-dynamic'` lo anula solo en scripts.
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
        let url = Url::parse(&target.url).map_err(|e| format!("URL de target inválida: {e}"))?;
        let host = url.host_str().ok_or("URL de target sin host")?.to_string();
        Ok(Self {
            client: build_client(&host, addr, timeout)?,
            origin: url.origin().ascii_serialization(),
            target,
        })
    }

    /// Manda un request, lo registra redactado y corta ante 429.
    fn exec(
        &self,
        log: &mut Log,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
    ) -> Result<Resp, Stop> {
        self.exec_with(log, method, path, headers, true)
    }

    /// Igual que `exec`; con `show_body = false` el body no entra al `Finding` (archivos del target que
    /// pueden traer secretos reales).
    fn exec_with(
        &self,
        log: &mut Log,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
        show_body: bool,
    ) -> Result<Resp, Stop> {
        let url = format!("{}{}", self.origin, path);
        // Per-request too: a multi-probe check must not keep sending after the first Ctrl+C.
        if crate::is_interrupted() {
            return Err(Stop::NotRun("interrumpido por Ctrl+C".into()));
        }
        if let Some(msg) = config::path_origin_error(&self.origin, path) {
            return Err(Stop::NotRun(msg));
        }
        log.request.push_str(&format!(
            "{} {}\n{}\n\n",
            method.to_ascii_uppercase(),
            redact::redact_urls(&url),
            header_lines(&headers)
        ));
        let resp = fetch(&self.client, method, &url, &headers)?;
        let snippet: String = if show_body {
            let body = redact::strip_ansi(&redact::redact_body(&resp.body));
            body.chars().take(SNIPPET_CHARS).collect()
        } else {
            format!("(body omitido, {} bytes)", resp.body.len())
        };
        log.response.push_str(&format!(
            "HTTP {}\n{}\n\n{}\n\n",
            resp.status,
            header_lines(&resp.headers),
            snippet
        ));
        if (300..400).contains(&resp.status) {
            let loc = resp.header("location").unwrap_or("(sin Location)");
            log.notes.push(format!(
                "redirect {} no seguido, Location: {}",
                resp.status,
                redact::redact_urls(&redact::strip_ansi(loc))
            ));
        }
        if resp.status == 429 {
            return Err(Stop::Degraded(
                "el target respondió 429 (rate limit)".into(),
            ));
        }
        Ok(resp)
    }

    fn dispatch(&self, t: &TestDef, now: &str, log: &mut Log) -> Result<String, Stop> {
        match t.check.as_str() {
            "csp_script_unsafe_inline" => self.csp(t, log, true),
            "csp_style_unsafe_inline" => self.csp(t, log, false),
            "cors_matrix" => self.cors(t, log),
            "auth_bypass_baseline" => self.auth_bypass(t, log),
            "idor_cross_identity" => self.idor(t, now, log),
            "cookie_flags" => self.cookie_flags(t, log),
            "security_headers" => self.security_headers(t, log),
            "exposed_files" => self.exposed_files(t, log),
            _ => Err(Stop::NotRun("check desconocido".into())),
        }
    }

    /// Un check por prueba: `exec` registra el request en el `Log` de cada una, así que cada check hace su
    /// propio GET.
    // ponytail: dos GET / por corrida (script y style); techo: 1 request de más. Mejora: cachear Resp en Ctx.
    fn csp(&self, t: &TestDef, log: &mut Log, script: bool) -> Result<String, Stop> {
        let r = self.exec(log, &t.method, path_of(t)?, vec![])?;
        let policies: Vec<&str> = r
            .headers_named("content-security-policy")
            .flat_map(|v| v.split(','))
            .collect();
        if policies.is_empty() {
            return Ok(if script {
                "VULNERABLE: falta el header Content-Security-Policy".into()
            } else {
                "OK: sin CSP, cubierto por headers-csp-script-unsafe".into()
            });
        }
        // Por capacidad (inline en elementos, inline en atributos, eval) manda la primera directiva
        // presente de su cadena; con varias cabeceras el navegador aplica todas, así que la
        // capacidad existe solo si TODAS las políticas la permiten (una sin directiva aplicable la
        // permite). `style-src-attr` no se evalúa.
        let caps: &[(&str, &[&str])] = if script {
            &[
                ("'unsafe-inline'", CSP_SCRIPT_ELEM),
                ("'unsafe-inline'", CSP_SCRIPT_ATTR),
                ("'unsafe-eval'", CSP_SCRIPT_EVAL),
            ]
        } else {
            &[("'unsafe-inline'", CSP_STYLE_ELEM)]
        };
        for (kind, chain) in caps {
            let governing: Vec<Option<(&str, Vec<&str>)>> = policies
                .iter()
                .map(|p| {
                    chain
                        .iter()
                        .find_map(|name| csp_directive(p, name).map(|v| (*name, v)))
                })
                .collect();
            let Some((name, _)) = governing.iter().flatten().next() else {
                if script {
                    return Ok(
                        "VULNERABLE: la CSP no restringe scripts (sin script-src ni default-src)"
                            .into(),
                    );
                }
                continue;
            };
            if governing
                .iter()
                .all(|g| g.as_ref().is_none_or(|(_, v)| csp_permits(v, kind, script)))
            {
                return Ok(format!("VULNERABLE: {name} permite {kind}"));
            }
        }
        let (own, kinds): (&str, &[&str]) = if script {
            ("script-src", &["'unsafe-inline'", "'unsafe-eval'"])
        } else {
            ("style-src", &["'unsafe-inline'"])
        };
        Ok(format!(
            "OK: la CSP no permite {} en {own}/default-src",
            kinds.join(" ni ")
        ))
    }

    fn cors(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let path = path_of(t)?;
        let mut found = None;
        for origin in [self.origin.as_str(), EVIL_ORIGIN, "null"] {
            let headers = vec![
                ("Origin".into(), origin.into()),
                ("Access-Control-Request-Method".into(), "GET".into()),
            ];
            let r = self.exec(log, &t.method, path, headers)?;
            // El navegador recorta OWS pero compara byte a byte (sin casing) y
            // rechaza varias ACAO: una sola cabecera cuenta como reflejo.
            let mut acao = r.headers_named("access-control-allow-origin");
            let reflected =
                matches!((acao.next(), acao.next()), (Some(v), None) if v.trim() == origin);
            let mut acac = r.headers_named("access-control-allow-credentials");
            let creds = matches!((acac.next(), acac.next()), (Some(v), None) if v.trim() == "true");
            if origin != self.origin && reflected && creds && found.is_none() {
                found = Some(origin.to_string());
            }
        }
        Ok(match found {
            Some(o) => format!(
                "VULNERABLE: refleja el origen '{o}' con Access-Control-Allow-Credentials: true"
            ),
            None => "OK: no refleja orígenes ajenos ni null junto con credenciales".into(),
        })
    }

    fn auth_bypass(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let random = nonce();
        let protected = self.exec(log, &t.method, path_of(t)?, vec![])?;
        let baseline = self.exec(log, &t.method, &format!("/centinela-{random}"), vec![])?;
        let distinct = !baseline.is_2xx() || protected.body != baseline.body;
        Ok(if protected.is_2xx() && distinct {
            format!(
                "VULNERABLE: la ruta protegida responde {} con contenido distinto del baseline ({}); un 200 distinto del baseline puede ser una pantalla de login: verificar a mano",
                protected.status, baseline.status
            )
        } else {
            format!(
                "OK: la ruta protegida responde {} y el baseline {}",
                protected.status, baseline.status
            )
        })
    }

    fn idor(&self, t: &TestDef, now: &str, log: &mut Log) -> Result<String, Stop> {
        let Some(auth) = &self.target.auth else {
            return Err(Stop::NotRun("falta segunda identidad".into()));
        };
        let expired = config::identity_expired(&auth.identity_b, now)
            .map_err(|e| Stop::NotRun(format!("fecha de credencial inválida: {e}")))?;
        if expired {
            return Err(Stop::NotRun("credencial vencida".into()));
        }
        let tpl = t
            .path_template
            .as_deref()
            .ok_or_else(|| Stop::NotRun("la prueba no define path_template".into()))?;
        let path = tpl.replace("{id}", &auth.identity_a.resource_id);
        let r = self.exec(log, &t.method, &path, vec![credential(&auth.identity_b)])?;
        Ok(if r.is_2xx() && !r.body.trim().is_empty() {
            format!(
                "VULNERABLE: la identidad B leyó el recurso de la identidad A ({})",
                r.status
            )
        } else {
            format!(
                "OK: la identidad B recibió {} sobre el recurso de A",
                r.status
            )
        })
    }

    /// Solo nombres y flags de cada `Set-Cookie`: el valor nunca sale de esta función.
    fn cookie_flags(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let r = self.exec(log, &t.method, path_of(t)?, vec![])?;
        let lines: Vec<&str> = r.headers_named("set-cookie").collect();
        Ok(cookie_verdict(&lines, self.origin.starts_with("https://")))
    }

    fn security_headers(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let r = self.exec(log, &t.method, path_of(t)?, vec![])?;
        let mut missing = Vec::new();
        if !r.headers_named("x-content-type-options").any(|v| {
            v.split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("nosniff"))
        }) {
            missing.push("X-Content-Type-Options: nosniff");
        }
        // Efectiva = el último token reconocido de todas las cabeceras (así lo aplica el navegador).
        let referrer = r
            .headers_named("referrer-policy")
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| t == "unsafe-url" || VALID_REFERRER_POLICIES.contains(&t.as_str()))
            .last();
        if !referrer.is_some_and(|t| t != "unsafe-url") {
            missing.push("Referrer-Policy");
        }
        let framing = framing_protected(&r);
        if !framing {
            missing.push("X-Frame-Options o frame-ancestors en la CSP");
        }
        let mut issues = Vec::new();
        if !missing.is_empty() {
            issues.push(format!("faltan {}", missing.join(", ")));
        }
        if self.origin.starts_with("https://") {
            issues.extend(hsts_issue(&r));
        }
        issues.extend(version_disclosure(&r));
        Ok(if issues.is_empty() {
            "OK: X-Content-Type-Options, Referrer-Policy y protección anti-framing presentes".into()
        } else {
            format!("VULNERABLE: {}", issues.join("; "))
        })
    }

    /// `path` es la base (p. ej. `/`). El body de los archivos no entra al `Finding`: solo marcador y largo.
    fn exposed_files(&self, t: &TestDef, log: &mut Log) -> Result<String, Stop> {
        let base = path_of(t)?.trim_end_matches('/');
        let random = nonce();
        let baseline = self.exec(
            log,
            &t.method,
            &format!("{base}/centinela-{random}"),
            vec![],
        )?;
        let mut found = Vec::new();
        for (rel, default_marker) in [
            (GIT_HEAD, "ref: "),
            (GIT_CONFIG, "[core]"),
            ("/.env", "línea KEY="),
            (DS_STORE, "Bud1"),
            (BACKUP_ZIP, "PK"),
            ("/actuator/env", "\"propertySources\""),
            ("/openapi.json", "\"openapi\""),
            ("/swagger.json", "\"swagger\""),
            ("/api-docs", "\"openapi\" o \"swagger\""),
            ("/metrics", "# HELP"),
            ("/server-status", "Apache Server Status"),
        ] {
            let r = match self.exec_with(log, &t.method, &format!("{base}{rel}"), vec![], false) {
                Ok(r) => r,
                // No se insiste ante un 429 o un timeout: la exposición ya confirmada no se pierde.
                Err(Stop::NotRun(m) | Stop::TimedOut(m) | Stop::Degraded(m))
                    if !found.is_empty() =>
                {
                    return Ok(format!(
                        "VULNERABLE: {}; sondas incompletas: {rel} ({m})",
                        found.join("; ")
                    ));
                }
                Err(stop) => return Err(stop),
            };
            let distinct = !baseline.is_2xx() || r.body != baseline.body;
            let marked = has_marker(rel, &r.body);
            // Hecho observable (sin body) para quien lea el log; no es el veredicto.
            log.response.push_str(&format!(
                "marcador de {rel}: {}\n\n",
                if marked { "presente" } else { "ausente" }
            ));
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
                found.push(format!(
                    "{rel} responde {} y contiene el marcador '{marker}' ({} bytes)",
                    r.status,
                    r.body.len()
                ));
            }
        }
        Ok(if found.is_empty() {
            format!(
                "OK: sin archivos sensibles expuestos (.git/HEAD, .git/config, .env, .DS_Store, backup.zip, endpoints de depuración y docs) (baseline {})",
                baseline.status
            )
        } else {
            format!("VULNERABLE: {}", found.join("; "))
        })
    }
}

/// Anti-framing efectivo. Si alguna CSP trae `frame-ancestors` decide la CSP (el HTML ignora
/// `X-Frame-Options` entonces): protege si alguna política lo trae sin `*`, `http:` ni `https:`.
/// Si no, decide `X-Frame-Options`: un token (`deny`/`sameorigin`) protege; con varios, la regla
/// de conflicto de HTML protege si hay `deny`, `sameorigin` o `allowall`.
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
                s == "*" || s == "http:" || s == "https:"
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

/// Cookies que Laravel/Django dejan legibles por JavaScript a propósito (doble envío CSRF).
const CSRF_COOKIES: [&str; 2] = ["XSRF-TOKEN", "csrftoken"];

/// Veredicto de `cookie_flags` sobre las líneas `Set-Cookie`. `Secure` solo se exige en https;
/// `HttpOnly` no se exige a las cookies de `CSRF_COOKIES` (nombre exacto).
fn cookie_verdict(lines: &[&str], https: bool) -> String {
    let mut weak = Vec::new();
    let mut no_samesite = Vec::new();
    let mut csrf_exempt = Vec::new();
    let mut insecure_http = false;
    for line in lines {
        let mut parts = line.split(';');
        // Sin `=` válido el segmento es el valor de la cookie: nunca sale en la evidencia.
        let name = parts
            .next()
            .and_then(|c| c.split_once('='))
            .map(|(n, _)| n.trim())
            .filter(|n| redact::is_cookie_name(n))
            .unwrap_or(redact::MASK);
        let attrs: Vec<String> = parts.map(|a| a.trim().to_ascii_lowercase()).collect();
        // RFC 6265 §5.2: el atributo se reconoce por su nombre; el valor de `HttpOnly=x` se ignora.
        let has = |flag: &str| {
            attrs
                .iter()
                .any(|a| a.split('=').next().is_some_and(|k| k.trim() == flag))
        };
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
            weak.push(format!("'{name}' sin {}", missing.join(" ni ")));
        }
        if !has("samesite") {
            no_samesite.push(format!("'{name}'"));
        }
    }
    if lines.is_empty() {
        return "OK: sin cookies".into();
    }
    let mut info = String::new();
    if !no_samesite.is_empty() {
        info += &format!(
            " | SameSite ausente (solo informativo): {}",
            no_samesite.join(", ")
        );
    }
    if !csrf_exempt.is_empty() {
        info += &format!(
            " | HttpOnly no exigido (cookie CSRF legible por diseño): {}",
            csrf_exempt.join(", ")
        );
    }
    if insecure_http {
        info += " | Secure no evaluable sobre http";
    }
    if weak.is_empty() {
        let flags = if https {
            "HttpOnly y Secure"
        } else {
            "HttpOnly"
        };
        format!("OK: {} cookie(s) con {flags}{info}", lines.len())
    } else {
        format!("VULNERABLE: cookie {}{info}", weak.join("; "))
    }
}

/// `max-age` mínimo de HSTS: 180 días (15552000 s), el piso que usan MDN Observatory y OWASP para "suficiente".
const HSTS_MIN_MAX_AGE: u64 = 15_552_000;

/// Solo se llama si el target es https. Como el navegador, solo cuenta la primera cabecera
/// `Strict-Transport-Security`; `includeSubDomains` y `preload` no se exigen (son decisión del operador).
fn hsts_issue(r: &Resp) -> Option<String> {
    let Some(v) = r.header("strict-transport-security") else {
        return Some("falta Strict-Transport-Security".into());
    };
    let max_age = v.split(';').find_map(|d| {
        let (k, val) = d.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| val.trim().trim_matches('"').parse::<u64>().ok())
    });
    match max_age.flatten() {
        None => Some("Strict-Transport-Security sin max-age válido".into()),
        Some(n) if n < HSTS_MIN_MAX_AGE => Some(format!(
            "Strict-Transport-Security débil (max-age={n} s, mínimo {HSTS_MIN_MAX_AGE})"
        )),
        Some(_) => None,
    }
}

/// Banner con versión en `Server` o `X-Powered-By`. Solo se marca si el valor trae un número `N.N`
/// (`nginx/1.18.0`); `Server: nginx` o `X-Powered-By: Express` no se marcan (falso positivo bajo).
fn version_disclosure(r: &Resp) -> Option<String> {
    let has_version = |v: &str| {
        v.as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
    };
    let leaks: Vec<String> = ["Server", "X-Powered-By"]
        .iter()
        .flat_map(|name| r.headers_named(name).map(move |v| (*name, v)))
        .filter(|(_, v)| has_version(v))
        .map(|(name, v)| {
            let masked = redact::mask_secrets(v);
            let banner: String = masked.chars().take(60).collect();
            format!("{name}: {banner}")
        })
        .collect();
    (!leaks.is_empty()).then(|| format!("divulga versión en {}", leaks.join(", ")))
}

const GIT_HEAD: &str = "/.git/HEAD";
const GIT_CONFIG: &str = "/.git/config";
const DS_STORE: &str = "/.DS_Store";
const BACKUP_ZIP: &str = "/backup.zip";

/// Valores de `Referrer-Policy` que limitan la fuga del referrer (`unsafe-url` y los desconocidos no cuentan).
const VALID_REFERRER_POLICIES: [&str; 7] = [
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
];

/// Marcador esperado según el archivo sondeado (texto o firma binaria; el body ya viene decodificado con pérdida,
/// y las firmas son ASCII/control, así que sobreviven).
fn has_marker(rel: &str, body: &str) -> bool {
    let t = body.trim();
    if rel == GIT_HEAD {
        t.starts_with("ref: ")
            || (matches!(t.len(), 40 | 64) && t.chars().all(|c| c.is_ascii_hexdigit()))
    } else if rel == GIT_CONFIG {
        t.lines().any(|l| l.trim_start().starts_with("[core]"))
    } else if rel == DS_STORE {
        // Firma de archivo `.DS_Store` (alineación 0x00000001 + "Bud1"); sin `trim`, los NUL son parte de la firma.
        body.starts_with("\0\0\0\u{1}Bud1")
    } else if rel == BACKUP_ZIP {
        // Local file header, fin de directorio (zip vacío) o spanned: PK\x03\x04, PK\x05\x06, PK\x07\x08.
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

/// Body JSON objeto con `"key":` como clave (heurística de texto, sin parsear: el contenido no se guarda).
/// Exige que empiece por `{`, así un HTML o un texto que solo menciona la palabra no cuenta.
fn json_has_key(body: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    body.trim_start().starts_with('{')
        && body
            .match_indices(&needle)
            .any(|(i, _)| body[i + needle.len()..].trim_start().starts_with(':'))
}

/// Alguna línea `KEY=...` con identificador válido (admite `export`).
fn has_env_line(body: &str) -> bool {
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

/// Sufijo aleatorio de 16 caracteres para rutas que no deben existir en el target.
fn nonce() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect()
}

fn path_of(t: &TestDef) -> Result<&str, Stop> {
    t.path
        .as_deref()
        .ok_or_else(|| Stop::NotRun("la prueba no define path".into()))
}

fn credential(id: &Identity) -> (String, String) {
    match id.type_ {
        IdentityType::Cookie => ("Cookie".into(), id.value.clone()),
        IdentityType::Bearer => ("Authorization".into(), format!("Bearer {}", id.value)),
    }
}

fn header_lines(headers: &[(String, String)]) -> String {
    redact::redact_headers(headers)
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load_catalog, Auth};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    struct Req {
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

    /// Servidor mínimo: `None` del handler = no responder (mantiene la conexión abierta).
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
        match handler(&Req { path, headers }) {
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
                let _ = stream.write_all(&out); // el cliente puede cortar la lectura (tope 1 MB)
            }
            None => thread::sleep(Duration::from_secs(3)),
        }
    }

    fn identity(type_: IdentityType, value: &str, id: &str, expires: Option<&str>) -> Identity {
        Identity {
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
            url,
            owner: true,
            allowed_methods: vec!["GET".into(), "HEAD".into(), "OPTIONS".into()],
            follow_redirects: false,
            allow_private: true,
            auth,
            paths: Default::default(),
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

    fn csp_with(check: &str, value: Option<&'static str>) -> Finding {
        let fx = spawn(move |_| match value {
            Some(v) => reply(200, &[("Content-Security-Policy", v)], "ok"),
            None => reply(200, &[], "ok"),
        });
        run_one(check, "GET", "path = \"/\"", &fx, None)
    }

    const SCRIPT: &str = "csp_script_unsafe_inline";
    const STYLE: &str = "csp_style_unsafe_inline";

    /// (script vulnerable, style vulnerable) para una CSP dada.
    fn csp_pair(value: Option<&'static str>) -> (bool, bool) {
        let (a, b) = (csp_with(SCRIPT, value), csp_with(STYLE, value));
        assert_eq!((&a.status, &b.status), (&Status::Ran, &Status::Ran));
        (
            a.evidence.starts_with("VULNERABLE"),
            b.evidence.starts_with("VULNERABLE"),
        )
    }

    #[test]
    fn runner_csp_script_inseguro_solo_marca_script() {
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'self' 'UNSAFE-INLINE'"
            )),
            (true, false)
        );
        assert_eq!(
            csp_pair(Some("script-src 'self' 'unsafe-eval'")),
            (true, false)
        );
    }

    #[test]
    fn runner_csp_tolera_unsafe_inline_con_nonce_o_strict_dynamic_pero_no_eval() {
        assert_eq!(
            csp_pair(Some(
                "default-src 'self'; script-src 'self' 'nonce-abc123' 'unsafe-inline'"
            )),
            (false, false)
        );
        // Case-insensitive ('NONCE-') y hashes ('sha256-'):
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
    fn runner_csp_style_inseguro_solo_marca_style() {
        // helx.page: script estricto, style con unsafe-inline.
        assert_eq!(
            csp_pair(Some("script-src 'self'; style-src 'self' 'unsafe-inline'")),
            (false, true)
        );
    }

    #[test]
    fn runner_csp_estricta_ambas_ok() {
        let strict = "default-src 'self'; style-src-attr 'unsafe-inline'; script-src 'self'";
        assert_eq!(csp_pair(Some(strict)), (false, false));
        let f = csp_with(SCRIPT, Some(strict));
        assert!(f.evidence.starts_with("OK"), "{}", f.evidence);
    }

    #[test]
    fn runner_csp_ausente_script_vulnerable_y_style_ok_cubierto() {
        assert_eq!(csp_pair(None), (true, false));
        let f = csp_with(STYLE, None);
        assert_eq!(
            f.evidence,
            "OK: sin CSP, cubierto por headers-csp-script-unsafe"
        );
    }

    #[test]
    fn runner_csp_default_src_inseguro_sin_directiva_propia() {
        assert_eq!(csp_pair(Some("default-src 'unsafe-inline'")), (true, true));
        // sin script-src ni default-src los scripts no estan restringidos; style no es hallazgo
        assert_eq!(csp_pair(Some("frame-ancestors 'self'")), (true, false));
    }

    /// Como `csp_with`, pero con una cabecera `Content-Security-Policy` por política.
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
    fn runner_csp_script_src_elem_y_attr_con_unsafe_inline_son_vulnerables() {
        assert!(csp_vuln(
            SCRIPT,
            "script-src 'self'; script-src-elem 'self' 'unsafe-inline'"
        ));
        assert!(csp_vuln(
            SCRIPT,
            "script-src 'self'; script-src-attr 'unsafe-inline'"
        ));
        // una directiva específica estricta manda sobre script-src permisivo
        assert!(!csp_vuln(
            SCRIPT,
            "script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'"
        ));
    }

    #[test]
    fn runner_csp_style_src_elem_con_unsafe_inline_es_vulnerable() {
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
    fn runner_csp_usa_la_primera_aparicion_de_cada_directiva() {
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
    fn runner_csp_nonce_o_hash_mal_formado_no_suprime_unsafe_inline() {
        assert!(csp_vuln(SCRIPT, "script-src 'nonce-' 'unsafe-inline'"));
        assert!(csp_vuln(SCRIPT, "script-src 'sha256-' 'unsafe-inline'"));
        assert!(csp_vuln(SCRIPT, "script-src nonce-abc 'unsafe-inline'"));
        assert!(!csp_vuln(
            SCRIPT,
            "script-src 'nonce-abc123==' 'unsafe-inline'"
        ));
    }

    #[test]
    fn runner_csp_nonce_suprime_unsafe_inline_en_estilos_pero_strict_dynamic_no() {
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
    fn runner_csp_varias_cabeceras_se_intersectan() {
        // frame-ancestors no restringe scripts, pero la otra política sí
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
    fn runner_cors_refleja_origen_ajeno_con_credenciales() {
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
    fn runner_cors_solo_origen_propio_no_es_hallazgo() {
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
    fn runner_auth_bypass_detecta_ruta_abierta_contra_baseline() {
        let fx = spawn(|r| {
            if r.path == "/admin" {
                reply(200, &[], "panel")
            } else {
                reply(404, &[], "nada")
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
        assert!(f.request.contains("/centinela-"));
    }

    #[test]
    fn runner_auth_bypass_redirect_y_catch_all_no_son_hallazgo() {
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
        // SPA: todo responde 200 con el mismo cuerpo, no hay contenido distinto del baseline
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

    const IDOR_LINE: &str = "path_template = \"/api/resource/{id}\"";

    #[test]
    fn runner_idor_detecta_lectura_cruzada() {
        let fx = spawn(|_| reply(200, &[], "{\"owner\":\"a\",\"email\":\"a@x.test\"}"));
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.request.contains("/api/resource/42"));
    }

    /// Servidor que registra las rutas recibidas; responde 200 "panel" a `open` y 404 al resto.
    fn recording(open: &'static [&'static str]) -> (Fixture, Arc<std::sync::Mutex<Vec<String>>>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        let fx = spawn(move |r| {
            s.lock().unwrap().push(r.path.clone());
            if open.contains(&r.path.as_str()) {
                reply(200, &[], "panel")
            } else {
                reply(404, &[], "nada")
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
    fn runner_override_auth_bypass_pide_la_ruta_nueva_y_no_la_del_catalogo() {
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
        // el baseline sigue siendo la ruta aleatoria
        assert!(
            seen.iter().any(|p| p.starts_with("/centinela-")),
            "{seen:?}"
        );
    }

    #[test]
    fn runner_sin_override_auth_bypass_pide_la_ruta_del_catalogo() {
        let (fx, seen) = recording(&["/admin"]);
        let f = run_paths("auth_bypass_baseline", "path = \"/admin\"", &fx, None, &[]);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&"/admin".to_string()), "{seen:?}");
        assert!(!seen.contains(&"/panel".to_string()), "{seen:?}");
    }

    #[test]
    fn runner_override_idor_usa_la_plantilla_nueva_con_el_id_de_a() {
        let (fx, seen) = recording(&["/v1/orders/42"]);
        let f = run_paths(
            "idor_cross_identity",
            IDOR_LINE,
            &fx,
            Some(auth(None)),
            &[("t", "/v1/orders/{id}")],
        );
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.request.contains("/v1/orders/42"), "{}", f.request);
        let seen = seen.lock().unwrap();
        assert_eq!(*seen, vec!["/v1/orders/42".to_string()]);
    }

    #[test]
    fn runner_sin_override_idor_usa_la_plantilla_del_catalogo() {
        let (fx, seen) = recording(&["/api/resource/42"]);
        run_paths("idor_cross_identity", IDOR_LINE, &fx, Some(auth(None)), &[]);
        assert_eq!(*seen.lock().unwrap(), vec!["/api/resource/42".to_string()]);
    }

    #[test]
    fn runner_override_de_otra_prueba_no_afecta_a_esta() {
        let (fx, seen) = recording(&[]);
        run_paths(
            "auth_bypass_baseline",
            "path = \"/admin\"",
            &fx,
            None,
            &[("otra", "/panel")],
        );
        assert!(seen.lock().unwrap().contains(&"/admin".to_string()));
    }

    #[test]
    fn runner_override_en_prueba_con_path_y_path_template_sustituye_lo_que_el_check_lee() {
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
    fn runner_idor_403_no_es_hallazgo() {
        let fx = spawn(|_| reply(403, &[], "prohibido"));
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
    fn runner_idor_sin_identidad_o_vencida_es_not_run_sin_request() {
        let fx = spawn(|_| reply(200, &[], "datos"));
        let f = run_one("idor_cross_identity", "GET", IDOR_LINE, &fx, None);
        assert_eq!(f.status, Status::NotRun("falta segunda identidad".into()));
        let f = run_one(
            "idor_cross_identity",
            "GET",
            IDOR_LINE,
            &fx,
            Some(auth(Some("2026-11-01T00:00:00Z"))),
        );
        assert_eq!(f.status, Status::NotRun("credencial vencida".into()));
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_path_que_cambia_el_origen_es_not_run_sin_request() {
        let fx = spawn(|_| reply(200, &[], "datos"));
        // Con el puerto del fixture, `.evil.example/x` ni siquiera parsea (el host se pega a los dígitos del
        // puerto); contra un origen sin puerto daría `app.example.evil.example`, que cubre la misma comprobación.
        for (path, msg) in [
            (
                "@evil.example/x",
                "la ruta '@evil.example/x' cambia el origen del target",
            ),
            (
                ".evil.example/x",
                "ruta inválida '.evil.example/x': invalid port number",
            ),
            (":8443/x", "ruta inválida ':8443/x': invalid port number"),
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
    fn runner_path_que_cambia_host_o_puerto_de_un_origen_sin_puerto_es_not_run() {
        let fx = spawn(|_| reply(200, &[], "datos"));
        for path in [".evil.example/x", ":8443/x"] {
            let t = target("http://app.example".into(), None);
            let cat = catalog("security_headers", "GET", &format!("path = \"{path}\""));
            let f = run(&cat, &t, fx.addr, NOW, &mut |_| {}).remove(0);
            assert_eq!(
                f.status,
                Status::NotRun(format!("la ruta '{path}' cambia el origen del target"))
            );
        }
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_idor_con_template_que_cambia_el_origen_no_envia_la_credencial() {
        let fx = spawn(|_| reply(200, &[], "datos"));
        let f = run_one(
            "idor_cross_identity",
            "GET",
            "path_template = \"@otro.host/{id}\"",
            &fx,
            Some(auth(None)),
        );
        assert_eq!(
            f.status,
            Status::NotRun("la ruta '@otro.host/42' cambia el origen del target".into())
        );
        assert_eq!(fx.hits(), 0);
        assert_eq!(f.request, "");
    }

    #[test]
    fn runner_path_normal_sigue_funcionando() {
        let fx = spawn(|_| reply(200, &[], "ok"));
        let f = run_one("security_headers", "GET", "path = \"/x\"", &fx, None);
        assert_eq!(f.status, Status::Ran);
        assert_eq!(fx.hits(), 1);
    }

    #[test]
    fn runner_429_es_degraded() {
        let fx = spawn(|_| reply(429, &[], "slow down"));
        let f = run_one("csp_script_unsafe_inline", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    #[test]
    fn runner_timeout_es_timed_out_y_la_corrida_sigue() {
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
    fn runner_metodo_no_permitido_no_llega_al_servidor() {
        let fx = spawn(|_| reply(200, &[], "x"));
        let f = run_one(
            "csp_script_unsafe_inline",
            "DELETE",
            "path = \"/\"",
            &fx,
            None,
        );
        assert_eq!(f.status, Status::NotRun("método no permitido".into()));
        assert_eq!(fx.hits(), 0);
    }

    #[test]
    fn runner_redirect_no_se_sigue_y_deja_location() {
        let dest = spawn(|_| reply(200, &[], "destino"));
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
    }

    /// Fija variables de entorno y las restaura al salir, también si el test entra en pánico.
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
    fn runner_env_guard_restaura_aunque_haya_panico() {
        const VAR: &str = "CENTINELA_TEST_ENV_GUARD";
        std::env::set_var(VAR, "antes");
        let r = std::panic::catch_unwind(|| {
            let _g = EnvGuard::set(&[VAR, "CENTINELA_TEST_ENV_GUARD_NUEVA"], "durante");
            assert_eq!(std::env::var(VAR).unwrap(), "durante");
            panic!("a propósito");
        });
        assert!(r.is_err());
        assert_eq!(std::env::var(VAR).unwrap(), "antes");
        assert_eq!(std::env::var_os("CENTINELA_TEST_ENV_GUARD_NUEVA"), None);
        std::env::remove_var(VAR);
    }

    #[test]
    fn runner_ignora_proxy_de_entorno() {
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
    fn runner_ip_fijada_no_se_vuelve_a_resolver() {
        // El host no resuelve en DNS: solo responde si el cliente usa la IP fijada.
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
    fn runner_body_se_corta_en_1_mb() {
        let big = "a".repeat(2 * 1024 * 1024);
        let fx = spawn(move |_| reply(200, &[], &big));
        let client = build_client("127.0.0.1", fx.addr, Duration::from_secs(5)).unwrap();
        let r = match fetch(&client, "GET", &format!("http://{}/", fx.addr), &[]) {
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
    fn runner_cookies_sin_flags_es_hallazgo_sin_valores() {
        let f = root_with(
            "cookie_flags",
            &[
                ("Set-Cookie", "sid=VALOR-SECRETO-1; Path=/"),
                ("Set-Cookie", "ok=v2; Secure; HttpOnly; SameSite=Lax"),
            ],
        );
        assert_eq!(f.status, Status::Ran);
        assert!(
            f.evidence
                .starts_with("VULNERABLE: cookie 'sid' sin HttpOnly"),
            "{}",
            f.evidence
        );
        assert!(f.evidence.contains("SameSite ausente"), "{}", f.evidence);
        assert!(!f.evidence.contains("'ok' sin"));
        assert!(!format!("{f:?}").contains("VALOR-SECRETO"));
    }

    #[test]
    fn runner_cookies_completas_o_ausentes_son_ok() {
        let f = root_with(
            "cookie_flags",
            &[("Set-Cookie", "a=1; secure; httponly; samesite=strict")],
        );
        assert!(f.evidence.starts_with("OK: 1 cookie"), "{}", f.evidence);
        assert_eq!(root_with("cookie_flags", &[]).evidence, "OK: sin cookies");
    }

    #[test]
    fn runner_cookies_429_no_es_ok() {
        let fx = spawn(|_| reply(429, &[], "x"));
        let f = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    #[test]
    fn runner_security_headers_faltantes_se_listan() {
        let f = root_with("security_headers", &[("X-Content-Type-Options", "sniff")]);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        for falta in ["nosniff", "Referrer-Policy", "frame-ancestors"] {
            assert!(f.evidence.contains(falta), "{}", f.evidence);
        }
    }

    #[test]
    fn runner_security_headers_completos_son_ok_con_csp_o_xfo() {
        let con_csp = root_with(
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
        assert!(con_csp.evidence.starts_with("OK"), "{}", con_csp.evidence);
        let con_xfo = root_with(
            "security_headers",
            &[
                ("x-content-type-options", "NOSNIFF"),
                ("Referrer-Policy", "same-origin"),
                ("X-Frame-Options", "DENY"),
            ],
        );
        assert!(con_xfo.evidence.starts_with("OK"), "{}", con_xfo.evidence);
    }

    fn resp_with(headers: &[(&str, &str)]) -> Resp {
        Resp {
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: String::new(),
        }
    }

    #[test]
    fn runner_hsts_ausente_o_debil_es_hallazgo() {
        let sin = hsts_issue(&resp_with(&[])).unwrap();
        assert!(sin.contains("falta Strict-Transport-Security"), "{sin}");
        for v in [
            "max-age=0",
            "max-age=15551999",
            "max-age=3600; includeSubDomains",
            "includeSubDomains",
            "max-age=abc",
            "max-age=",
        ] {
            let m = hsts_issue(&resp_with(&[("Strict-Transport-Security", v)]));
            assert!(m.is_some(), "{v:?} debió marcarse");
        }
        let debil = hsts_issue(&resp_with(&[("strict-transport-security", "max-age=3600")]));
        let debil = debil.unwrap();
        assert!(
            debil.contains("3600") && debil.contains("15552000"),
            "{debil}"
        );
        // el navegador solo mira la primera cabecera
        assert!(hsts_issue(&resp_with(&[
            ("Strict-Transport-Security", "max-age=60"),
            ("Strict-Transport-Security", "max-age=31536000"),
        ]))
        .is_some());
    }

    #[test]
    fn runner_hsts_suficiente_no_es_hallazgo() {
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
    fn runner_hsts_no_se_exige_en_http() {
        // el fixture es http plano: sin HSTS y con todo lo demás, sigue OK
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
        assert_eq!(fx.hits(), 1, "sin petición extra");
        f.evidence
    }

    #[test]
    fn runner_version_en_server_o_x_powered_by_es_hallazgo() {
        let casos: [&'static [(&'static str, &'static str)]; 4] = [
            &[("Server", "nginx/1.18.0 (Ubuntu)")],
            &[("Server", "Apache/2.4.41")],
            &[("X-Powered-By", "PHP/7.4.3")],
            &[("Server", "nginx"), ("X-Powered-By", "ASP.NET 4.0")],
        ];
        for extra in casos {
            let ev = banner_evidence(extra);
            assert!(ev.starts_with("VULNERABLE: "), "{extra:?}: {ev}");
            assert!(ev.contains("versión"), "{ev}");
        }
        let ev = banner_evidence(&[("Server", "nginx/1.18.0")]);
        assert!(ev.contains("Server") && ev.contains("nginx/1.18.0"), "{ev}");
    }

    #[test]
    fn runner_banner_sin_numero_de_version_no_es_hallazgo() {
        let casos: [&'static [(&'static str, &'static str)]; 4] = [
            &[("Server", "nginx")],
            &[("Server", "cloudflare")],
            &[("X-Powered-By", "Express")],
            &[("Server", "ECS (nyb/1D2A)")],
        ];
        for extra in casos {
            let ev = banner_evidence(extra);
            assert!(ev.starts_with("OK"), "{extra:?}: {ev}");
        }
    }

    #[test]
    fn runner_version_se_suma_a_las_cabeceras_faltantes() {
        let ev = root_with("security_headers", &[("Server", "nginx/1.18.0")]).evidence;
        assert!(ev.contains("faltan") && ev.contains("nginx/1.18.0"), "{ev}");
    }

    #[test]
    fn runner_security_headers_429_no_es_ok() {
        let fx = spawn(|_| reply(429, &[("Server", "nginx/1.18.0")], "x"));
        let f = run_one("security_headers", "GET", "path = \"/\"", &fx, None);
        assert!(matches!(f.status, Status::Degraded(_)), "{:?}", f.status);
    }

    fn exposed(fx: &Fixture) -> Finding {
        run_one("exposed_files", "GET", "path = \"/\"", fx, None)
    }

    #[test]
    fn runner_archivos_expuestos_detecta_marcadores_sin_guardar_contenido() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
            "/.env" => reply(200, &[], "# conf\nDB_PASSWORD=hunter2-real\n"),
            _ => reply(404, &[], "nada"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.git/HEAD") && f.evidence.contains("/.env"));
        let dump = format!("{f:?}");
        for secreto in ["hunter2", "DB_PASSWORD", "refs/heads"] {
            assert!(!dump.contains(secreto), "{secreto} en {dump}");
        }
        assert!(f.response.contains("body omitido"));
        assert!(f.response.contains("marcador de /.git/HEAD: presente"));
        assert!(f.response.contains("marcador de /metrics: ausente"));
    }

    #[test]
    fn runner_archivos_expuestos_detecta_detached_head_y_git_config() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "0123456789abcdef0123456789abcdef01234567\n"),
            "/.git/config" => reply(200, &[], "[core]\n\trepositoryformatversion = 0\n"),
            _ => reply(404, &[], "nada"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.git/HEAD") && f.evidence.contains("/.git/config"));
        assert!(f.evidence.contains("'40 hex'"));

        // Repositorio sha256 con commit hash de 64 hex:
        let fx_sha256 = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(
                200,
                &[],
                "0123456789abcdef0123456789abcdef012345670123456789abcdef01234567\n",
            ),
            _ => reply(404, &[], "nada"),
        });
        let ev_sha256 = exposed(&fx_sha256).evidence;
        assert!(ev_sha256.starts_with("VULNERABLE"));
        assert!(
            ev_sha256.contains("'64 hex'"),
            "evidencia esperada con '64 hex', obtenida: {ev_sha256}"
        );

        // Negativos: 38 hex o texto no hexadecimal no se consideran commit hash
        let fx_neg = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "0123456789abcdef0123456789abcdef012345\n"), // 38 hex
            _ => reply(404, &[], "nada"),
        });
        assert!(exposed(&fx_neg).evidence.starts_with("OK"));

        let fx_not_hex = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "0123456789abcdef0123456789abcdef0123456Z\n"), // 40 chars pero con 'Z'
            _ => reply(404, &[], "nada"),
        });
        assert!(exposed(&fx_not_hex).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_archivos_expuestos_spa_404_y_sin_marcador_no_son_hallazgo() {
        // SPA: todo responde 200 con el mismo body (aunque parezca un .env, igual al baseline)
        let spa = spawn(|_| reply(200, &[], "A=1\nref: x"));
        assert!(exposed(&spa).evidence.starts_with("OK"));
        // 2xx distinto del baseline pero sin marcador
        let html = spawn(|r| match r.path.as_str() {
            "/.env" | "/.git/HEAD" => reply(200, &[], "<html>prohibido</html>"),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&html).evidence.starts_with("OK"));
        // redirect y 403
        let redir = spawn(|_| reply(302, &[("Location", "/login")], ""));
        assert!(exposed(&redir).evidence.starts_with("OK"));
        let ok403 = spawn(|_| reply(403, &[], "no"));
        assert!(exposed(&ok403).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_archivos_expuestos_429_y_timeout_no_son_ok() {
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

    const DS_STORE: &str = "\u{0}\u{0}\u{0}\u{1}Bud1\u{0}\u{0}secreto-del-listado";
    const ZIP: &str = "PK\u{3}\u{4}contenido-privado.sql";

    #[test]
    fn runner_archivos_expuestos_detecta_ds_store_y_backup_zip_sin_guardar_contenido() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.DS_Store" => reply(200, &[], DS_STORE),
            "/backup.zip" => reply(200, &[], ZIP),
            _ => reply(404, &[], "nada"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.DS_Store") && f.evidence.contains("/backup.zip"));
        let dump = format!("{f:?}");
        for secreto in ["secreto-del-listado", "contenido-privado"] {
            assert!(!dump.contains(secreto), "{secreto} en {dump}");
        }
        // un zip vacio empieza por la firma de fin de directorio
        let vacio = spawn(|r| match r.path.as_str() {
            "/backup.zip" => reply(200, &[], "PK\u{5}\u{6}"),
            _ => reply(404, &[], "nada"),
        });
        assert!(exposed(&vacio).evidence.starts_with("VULNERABLE"));
    }

    #[test]
    fn runner_archivos_expuestos_ds_store_y_zip_spa_o_sin_firma_no_son_hallazgo() {
        // SPA catch-all: todo 200 con el mismo body, aunque ese body traiga la firma
        let spa = spawn(|_| reply(200, &[], DS_STORE));
        assert!(exposed(&spa).evidence.starts_with("OK"));
        let spa_zip = spawn(|_| reply(200, &[], ZIP));
        assert!(exposed(&spa_zip).evidence.starts_with("OK"));
        // 200 distinto del baseline pero sin firma (pagina HTML de error)
        let html = spawn(|r| match r.path.as_str() {
            "/.DS_Store" | "/backup.zip" => reply(200, &[], "<html>no disponible</html>"),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&html).evidence.starts_with("OK"));
        // firma presente pero 403
        let prohibido = spawn(|r| match r.path.as_str() {
            "/.DS_Store" | "/backup.zip" => reply(403, &[], ZIP),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&prohibido).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_archivos_expuestos_429_en_backup_zip_no_es_ok_y_conserva_lo_hallado() {
        let solo_429 = spawn(|r| match r.path.as_str() {
            "/backup.zip" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        assert!(matches!(exposed(&solo_429).status, Status::Degraded(_)));
        let con_hallazgo = spawn(|r| match r.path.as_str() {
            "/.DS_Store" => reply(200, &[], DS_STORE),
            "/backup.zip" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        let f = exposed(&con_hallazgo);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.DS_Store") && f.evidence.contains("sondas incompletas"));
    }

    const ENV_JSON: &str = r#"{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASS":{"value":"clave-secreta-9"}}}]}"#;
    const OPENAPI_JSON: &str = r#"{"openapi":"3.0.1","info":{"title":"interna-privada"}}"#;
    const SWAGGER_JSON: &str = r#"{"swagger":"2.0","info":{"title":"interna-privada"}}"#;
    const METRICS: &str = "# HELP http_requests_total total
# TYPE http_requests_total counter
http_requests_total{user=\"u-secreto\"} 7
";
    const STATUS: &str = "<html><h1>Apache Server Status for host-interno</h1></html>";

    #[test]
    fn runner_archivos_expuestos_detecta_endpoints_de_depuracion_y_docs_sin_guardar_contenido() {
        let fx = spawn(|r| match r.path.as_str() {
            "/actuator/env" => reply(200, &[], ENV_JSON),
            "/openapi.json" => reply(200, &[], OPENAPI_JSON),
            "/swagger.json" => reply(200, &[], SWAGGER_JSON),
            "/api-docs" => reply(200, &[], OPENAPI_JSON),
            "/metrics" => reply(200, &[], METRICS),
            "/server-status" => reply(200, &[], STATUS),
            _ => reply(404, &[], "nada"),
        });
        let f = exposed(&fx);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        for ruta in [
            "/actuator/env",
            "/openapi.json",
            "/swagger.json",
            "/api-docs",
            "/metrics",
            "/server-status",
        ] {
            assert!(f.evidence.contains(ruta), "{ruta} en {}", f.evidence);
        }
        let dump = format!("{f:?}");
        for secreto in [
            "clave-secreta-9",
            "interna-privada",
            "u-secreto",
            "host-interno",
        ] {
            assert!(!dump.contains(secreto), "{secreto} en {dump}");
        }
    }

    #[test]
    fn runner_archivos_expuestos_endpoints_spa_o_sin_marcador_no_son_hallazgo() {
        // SPA catch-all: mismo body en todo, aunque traiga el marcador
        for body in [ENV_JSON, OPENAPI_JSON, METRICS, STATUS] {
            let spa = spawn(move |_| reply(200, &[], body));
            assert!(exposed(&spa).evidence.starts_with("OK"), "{body}");
        }
        // 200 distinto del baseline pero sin marcador (HTML, JSON ajeno, texto plano)
        let sin = spawn(|r| match r.path.as_str() {
            "/actuator/env" | "/openapi.json" | "/swagger.json" | "/api-docs" => reply(
                200,
                &[],
                r#"{"status":"ok","note":"propertySources openapi"}"#,
            ),
            "/metrics" | "/server-status" => reply(200, &[], "<html>panel</html>"),
            _ => reply(404, &[], "x"),
        });
        assert!(
            exposed(&sin).evidence.starts_with("OK"),
            "{}",
            exposed(&sin).evidence
        );
        // marcador presente pero 403
        let prohibido = spawn(|r| match r.path.as_str() {
            "/actuator/env" | "/openapi.json" | "/metrics" => reply(403, &[], OPENAPI_JSON),
            _ => reply(404, &[], "x"),
        });
        assert!(exposed(&prohibido).evidence.starts_with("OK"));
    }

    #[test]
    fn runner_archivos_expuestos_429_en_endpoint_de_depuracion_conserva_lo_hallado() {
        let solo_429 = spawn(|r| match r.path.as_str() {
            "/server-status" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        assert!(matches!(exposed(&solo_429).status, Status::Degraded(_)));
        let con_hallazgo = spawn(|r| match r.path.as_str() {
            "/actuator/env" => reply(200, &[], ENV_JSON),
            "/server-status" => reply(429, &[], "x"),
            _ => reply(404, &[], "x"),
        });
        let f = exposed(&con_hallazgo);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert!(f.evidence.contains("/actuator/env") && f.evidence.contains("sondas incompletas"));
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
    fn runner_scrub_cookie_enmascara_valor_completo_pares_y_valores_largos() {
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
        assert_eq!(scrubbed(&t, "b=2 y a=1"), "[REDACTED] y [REDACTED]");
    }

    #[test]
    fn runner_scrub_valor_corto_suelto_no_se_enmascara() {
        let t = auth_of(
            "session=abc123XYZ; a=1; b=2",
            (IdentityType::Bearer, "tok_abcdefgh12345678"),
        );
        assert_eq!(
            scrubbed(&t, "el valor 1 y el 2 sueltos"),
            "el valor 1 y el 2 sueltos"
        );
        // Frontera: 8 caracteres se enmascaran, 7 no.
        let t = auth_of("k=1234567; j=12345678", (IdentityType::Bearer, "zzzzzzzz"));
        assert_eq!(scrubbed(&t, "1234567 12345678"), "1234567 [REDACTED]");
    }

    #[test]
    fn runner_scrub_bearer_suelto_y_secretos_anidados_largo_primero() {
        let t = auth_of(
            "session=abc123XYZ",
            (IdentityType::Bearer, "tok_abcdefgh12345678"),
        );
        assert_eq!(
            scrubbed(&t, "token tok_abcdefgh12345678 fin"),
            "token [REDACTED] fin"
        );
        // Un secreto contiene al otro: el largo se reemplaza primero y no queda resto.
        let t = auth_of(
            "tok_abcdefgh12345678",
            (IdentityType::Bearer, "tok_abcdefgh12345678XYZ"),
        );
        assert_eq!(
            scrubbed(&t, "x tok_abcdefgh12345678XYZ y tok_abcdefgh12345678 z"),
            "x [REDACTED] y [REDACTED] z"
        );
    }

    #[test]
    fn runner_scrub_enmascara_credencial_con_escapes_json() {
        let t = auth_of(
            "session=tok/abc\"123\\XYZ",
            (IdentityType::Bearer, "tok/abc\"123\\XYZ"),
        );
        // Respuesta del servidor serializada con escape JSON estándar y solidus escape \/ (PHP/Laravel).
        let json_body = r#"{"echo":"tok\/abc\"123\\XYZ"}"#;
        assert_eq!(scrubbed(&t, json_body), r#"{"echo":"[REDACTED]"}"#);
    }

    #[test]
    fn runner_secrets_va_de_mayor_a_menor_largo_sin_duplicados() {
        let t = auth_of(
            "session=abc123XYZ",
            (IdentityType::Bearer, "session=abc123XYZ"),
        );
        assert_eq!(
            secrets(&t),
            vec![
                "session%3Dabc123XYZ".to_owned(),
                "session=abc123XYZ".to_owned(),
                "abc123XYZ".to_owned(),
            ]
        );
    }

    #[test]
    fn runner_display_de_runner_error_es_exacto() {
        let casos = [
            (
                RunnerError::InvalidUrl {
                    url: "x".into(),
                    detail: "d".into(),
                },
                "URL de target inválida 'x': d",
            ),
            (
                RunnerError::Resolve {
                    host: "h".into(),
                    detail: "d".into(),
                },
                "no se pudo resolver 'h': d",
            ),
            (
                RunnerError::NoAddress("h".into()),
                "'h' no resolvió a ninguna IP",
            ),
            (
                RunnerError::Config(config::ConfigError::DuplicateId("t".into())),
                "id de prueba duplicado: 't'",
            ),
        ];
        for (e, esperado) in casos {
            assert_eq!(e.to_string(), esperado);
        }
    }

    #[test]
    fn runner_finish_une_veredicto_y_notas_con_barra() {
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

    /// Servidor crudo: manda la cabecera con Content-Length 100 y solo `partial`; luego cierra o se cuelga.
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
        let client = build_client("127.0.0.1", addr, timeout).unwrap();
        let url = format!("http://127.0.0.1:{}/", addr.port());
        stop_text(fetch(&client, "GET", &url, &[]))
    }

    #[test]
    fn runner_fetch_body_cortado_por_el_servidor_no_es_timeout() {
        let r = fetch_from(raw_server("0123456789", false), Duration::from_secs(5));
        assert!(r.starts_with("NotRun(error leyendo el body"), "{r}");
    }

    #[test]
    fn runner_fetch_body_colgado_es_timed_out_de_lectura() {
        let r = fetch_from(raw_server("0123456789", true), Duration::from_millis(400));
        assert_eq!(r, "TimedOut(la lectura del body agotó su timeout)");
    }

    /// Una prueba que no llegó a veredicto: ni `Ran`, ni evidencia `OK`/`VULNERABLE`, ni secretos.
    fn assert_sin_veredicto_y_sin_secretos(f: &Finding) {
        assert!(matches!(f.status, Status::NotRun(_)), "{:?}", f.status);
        assert!(
            !f.evidence.starts_with("OK") && !is_vulnerable(&f.evidence),
            "{}",
            f.evidence
        );
        assert!(!format!("{f:?}").contains("TOPSECRET"), "{f:?}");
    }

    #[test]
    fn runner_callback_una_vez_por_prueba_en_orden_incluso_sin_correr_o_con_timeout() {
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
    fn runner_callback_se_invoca_al_terminar_cada_prueba_no_al_final() {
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
        // Cada prueba hace 1 request: al terminar la k-ésima el servidor lleva exactamente k.
        assert_eq!(hits_at_callback, vec![1, 2, 3]);
    }

    #[test]
    fn runner_3xx_sin_location_se_anota_y_no_es_hallazgo() {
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
                .contains("redirect 302 no seguido, Location: (sin Location)"),
            "{}",
            f.evidence
        );
        assert!(!is_vulnerable(&f.evidence), "{}", f.evidence);
    }

    #[test]
    fn runner_conexion_rechazada_es_not_run_y_la_corrida_sigue() {
        let addr = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        }; // el listener se suelta: nadie escucha en ese puerto
        let t = target(format!("http://{addr}"), Some(auth(None)));
        let cat = load_catalog(
            "[[test]]\nid=\"a\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"csp_script_unsafe_inline\"\ncriterion = \"x\"\n\
             [[test]]\nid=\"b\"\ncategory=\"c\"\nseverity=\"low\"\nmethod=\"GET\"\npath_template=\"/r/{id}\"\ncheck=\"idor_cross_identity\"\ncriterion = \"x\"\n",
        )
        .unwrap();
        let out = run(&cat, &t, addr, NOW, &mut |_| {});
        assert_eq!(out.len(), 2);
        for f in &out {
            assert_sin_veredicto_y_sin_secretos(f);
            let Status::NotRun(r) = &f.status else {
                unreachable!()
            };
            assert!(r.starts_with("error de red"), "{r}");
        }
    }

    #[test]
    fn runner_body_truncado_es_not_run_sin_veredicto() {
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
        assert_sin_veredicto_y_sin_secretos(&f);
        let Status::NotRun(r) = &f.status else {
            unreachable!()
        };
        assert!(r.starts_with("error leyendo el body"), "{r}");
    }

    #[test]
    fn runner_https_contra_servidor_plano_falla_el_handshake_y_no_pasa() {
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
        assert_sin_veredicto_y_sin_secretos(&f);
        let Status::NotRun(r) = &f.status else {
            unreachable!()
        };
        assert!(r.starts_with("error de red"), "{r}");
        assert!(!format!("{f:?}").contains("PLAIN-OK"), "{f:?}");
    }

    #[test]
    fn runner_auth_bypass_catch_all_200_con_contenido_distinto_es_hallazgo() {
        let bypass = |protegida: (u16, &'static str), resto: (u16, &'static str)| {
            let fx = spawn(move |r| {
                let (s, b) = if r.path == "/admin" { protegida } else { resto };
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
        // Baseline 200 pero con otro cuerpo: la ruta protegida tiene contenido propio.
        assert_eq!(
            bypass((200, "panel"), (200, "home")),
            "VULNERABLE: la ruta protegida responde 200 con contenido distinto del baseline (200); un 200 distinto del baseline puede ser una pantalla de login: verificar a mano"
        );
        // Baseline 404 con el mismo cuerpo: un 200 sigue siendo distinto de un 404.
        assert_eq!(
            bypass((200, "igual"), (404, "igual")),
            "VULNERABLE: la ruta protegida responde 200 con contenido distinto del baseline (404); un 200 distinto del baseline puede ser una pantalla de login: verificar a mano"
        );
        // Baseline 200 con el mismo cuerpo: no hay contenido distinto.
        assert_eq!(
            bypass((200, "igual"), (200, "igual")),
            "OK: la ruta protegida responde 200 y el baseline 200"
        );
    }

    #[test]
    fn runner_cookies_samesite_presente_o_ausente_se_lista_exacto() {
        let ev = |c: &'static str| {
            let fx = spawn(move |_| reply(200, &[("Set-Cookie", c)], "ok"));
            run_one("cookie_flags", "GET", "path = \"/\"", &fx, None).evidence
        };
        assert_eq!(
            ev("sid=v; Path=/; HttpOnly; SameSite=Lax"),
            "OK: 1 cookie(s) con HttpOnly | Secure no evaluable sobre http"
        );
        assert_eq!(
            ev("sid=v; SameSite=Lax"),
            "VULNERABLE: cookie 'sid' sin HttpOnly | Secure no evaluable sobre http"
        );
        assert_eq!(
            ev("a=1; Secure; HttpOnly"),
            "OK: 1 cookie(s) con HttpOnly | SameSite ausente (solo informativo): 'a'"
        );
        assert_eq!(
            ev("b=1; Path=/"),
            "VULNERABLE: cookie 'b' sin HttpOnly | SameSite ausente (solo informativo): 'b' | Secure no evaluable sobre http"
        );
    }

    #[test]
    fn runner_archivos_expuestos_conserva_la_exposicion_si_una_sonda_posterior_falla() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main\n"),
            "/.env" => reply(429, &[], "x"),
            _ => reply(404, &[], "nada"),
        });
        let f = exposed(&fx);
        assert_eq!(f.status, Status::Ran, "{:?}", f.status);
        assert!(f.evidence.starts_with("VULNERABLE"), "{}", f.evidence);
        assert!(f.evidence.contains("/.git/HEAD"), "{}", f.evidence);
        assert!(
            f.evidence.contains("sondas incompletas: /.env"),
            "{}",
            f.evidence
        );
    }

    #[test]
    fn runner_archivos_expuestos_baseline_200_con_otro_cuerpo_no_oculta_el_hallazgo() {
        let fx = spawn(|r| match r.path.as_str() {
            "/.env" => reply(200, &[], "DB_PASSWORD=x\n"),
            _ => reply(200, &[], "home"),
        });
        assert_eq!(
            exposed(&fx).evidence,
            "VULNERABLE: /.env responde 200 y contiene el marcador 'línea KEY=' (14 bytes)"
        );
        // Baseline 404 con el mismo cuerpo que el archivo: un 200 sigue siendo distinto de un 404.
        let fx = spawn(|r| match r.path.as_str() {
            "/.git/HEAD" => reply(200, &[], "ref: refs/heads/main"),
            _ => reply(404, &[], "ref: refs/heads/main"),
        });
        assert_eq!(
            exposed(&fx).evidence,
            "VULNERABLE: /.git/HEAD responde 200 y contiene el marcador 'ref: ' (20 bytes)"
        );
    }

    #[test]
    fn runner_idor_200_con_cuerpo_vacio_es_ok() {
        for body in ["", "  \n"] {
            let fx = spawn(move |_| reply(200, &[], body));
            let f = run_one(
                "idor_cross_identity",
                "GET",
                IDOR_LINE,
                &fx,
                Some(auth(None)),
            );
            assert_eq!(
                f.evidence, "OK: la identidad B recibió 200 sobre el recurso de A",
                "{body:?}"
            );
        }
    }

    #[test]
    fn runner_cors_origen_ajeno_sin_credenciales_es_ok() {
        let fx = spawn(|r| {
            let origin = r.h("origin").unwrap_or("").to_string();
            reply(204, &[("Access-Control-Allow-Origin", &origin)], "")
        });
        let f = run_one("cors_matrix", "OPTIONS", "path = \"/api/*\"", &fx, None);
        assert_eq!(
            f.evidence,
            "OK: no refleja orígenes ajenos ni null junto con credenciales"
        );
    }

    #[test]
    fn runner_cors_solo_null_con_credenciales_es_vulnerable() {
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
            "VULNERABLE: refleja el origen 'null' con Access-Control-Allow-Credentials: true"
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
    fn runner_cors_tolera_espacios_ows_pero_no_casing() {
        // Los navegadores recortan OWS pero comparan origen y `true` byte a byte.
        let ows = cors_evidence(&[" https://evil.example "], " true ");
        assert!(ows.starts_with("VULNERABLE"), "OWS: {ows}");
        let origen = cors_evidence(&["HTTPS://EVIL.EXAMPLE"], "true");
        assert!(origen.starts_with("OK"), "casing origen: {origen}");
        let creds = cors_evidence(&["https://evil.example"], "TRUE");
        assert!(creds.starts_with("OK"), "casing creds: {creds}");
        let dup = cors_evidence(&["https://evil.example", "https://evil.example"], "true");
        assert!(dup.starts_with("OK"), "ACAO repetida: {dup}");
    }

    #[test]
    fn runner_cookie_con_secure_y_samesite_sin_httponly_nombra_httponly() {
        let fx = spawn(|_| reply(200, &[("Set-Cookie", "c=v; Secure; SameSite=Strict")], "ok"));
        let f = run_one("cookie_flags", "GET", "path = \"/\"", &fx, None);
        assert_eq!(f.evidence, "VULNERABLE: cookie 'c' sin HttpOnly");
    }

    #[test]
    fn cookie_verdict_no_publica_el_valor_de_una_cookie_sin_nombre() {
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
            .starts_with("VULNERABLE: cookie '[REDACTED]'"));
    }

    #[test]
    fn cookie_verdict_un_flag_con_valor_cuenta_como_flag() {
        // RFC 6265 §5.2.5-5.2.6: `HttpOnly=x` y `Secure=y` aplican; la redacción los muestra sin valor.
        assert_eq!(
            cookie_verdict(&["a=1; HttpOnly=x; Secure=y"], true),
            "OK: 1 cookie(s) con HttpOnly y Secure | SameSite ausente (solo informativo): 'a'"
        );
        assert!(cookie_verdict(&["a=1; HttpOnlyX; Secure"], true).starts_with("VULNERABLE"));
    }

    #[test]
    fn cookie_verdict_secure_solo_en_https() {
        let l = ["sid=v; HttpOnly; SameSite=Lax"];
        assert_eq!(
            cookie_verdict(&l, false),
            "OK: 1 cookie(s) con HttpOnly | Secure no evaluable sobre http"
        );
        assert_eq!(
            cookie_verdict(&l, true),
            "VULNERABLE: cookie 'sid' sin Secure"
        );
        assert_eq!(
            cookie_verdict(&["sid=v; HttpOnly; Secure; SameSite=Lax"], true),
            "OK: 1 cookie(s) con HttpOnly y Secure"
        );
    }

    #[test]
    fn cookie_verdict_httponly_exento_solo_para_cookies_csrf() {
        let nota = " | HttpOnly no exigido (cookie CSRF legible por diseño)";
        for name in ["XSRF-TOKEN", "xsrf-token", "csrftoken"] {
            assert_eq!(
                cookie_verdict(&[&format!("{name}=v; Secure; SameSite=Lax")], true),
                format!("OK: 1 cookie(s) con HttpOnly y Secure{nota}: '{name}'")
            );
        }
        assert_eq!(
            cookie_verdict(&["XSRF-TOKEN-X=v; Secure; SameSite=Lax"], true),
            "VULNERABLE: cookie 'XSRF-TOKEN-X' sin HttpOnly"
        );
        assert_eq!(
            cookie_verdict(&["session=v; Secure; SameSite=Lax"], true),
            "VULNERABLE: cookie 'session' sin HttpOnly"
        );
        // La exención no exime de Secure ni tapa a otra cookie.
        assert_eq!(
            cookie_verdict(&["XSRF-TOKEN=v; SameSite=Lax", "session=v; Secure"], true),
            format!("VULNERABLE: cookie 'XSRF-TOKEN' sin Secure; 'session' sin HttpOnly | SameSite ausente (solo informativo): 'session'{nota}: 'XSRF-TOKEN'")
        );
        assert_eq!(cookie_verdict(&[], true), "OK: sin cookies");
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
    fn runner_referrer_policy_invalida_o_unsafe_url_cuenta_como_faltante() {
        for value in ["banana", "unsafe-url", "", "unsafe-url, banana"] {
            assert_eq!(
                referrer_evidence(value),
                "VULNERABLE: faltan Referrer-Policy",
                "{value:?}"
            );
        }
    }

    #[test]
    fn runner_referrer_policy_con_algun_token_valido_es_ok() {
        for value in [
            "no-referrer, strict-origin-when-cross-origin",
            "same-origin",
            "Strict-Origin",
            "banana, origin",
        ] {
            assert_eq!(
                referrer_evidence(value),
                "OK: X-Content-Type-Options, Referrer-Policy y protección anti-framing presentes",
                "{value:?}"
            );
        }
    }

    /// Evidencia de `security_headers` con nosniff y Referrer-Policy válidos más `extra`.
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

    const FRAMING_FALTA: &str = "VULNERABLE: faltan X-Frame-Options o frame-ancestors en la CSP";

    #[test]
    fn runner_anti_framing_solo_cuenta_si_es_efectivo() {
        let casos: [&'static [(&'static str, &'static str)]; 5] = [
            &[("X-Frame-Options", "ALLOWALL")],
            &[("X-Frame-Options", "banana")],
            &[("Content-Security-Policy", "frame-ancestors *")],
            &[("Content-Security-Policy", "frame-ancestors https:")],
            // con frame-ancestors en la CSP el HTML ignora X-Frame-Options
            &[
                ("Content-Security-Policy", "frame-ancestors *"),
                ("X-Frame-Options", "DENY"),
            ],
        ];
        for extra in casos {
            assert_eq!(framing_evidence(extra), FRAMING_FALTA, "{extra:?}");
        }
        let casos: [&'static [(&'static str, &'static str)]; 4] = [
            &[("X-Frame-Options", "sameorigin")],
            &[("X-Frame-Options", "DENY")],
            &[("Content-Security-Policy", "frame-ancestors 'self'")],
            &[
                ("Content-Security-Policy", "frame-ancestors *"),
                ("Content-Security-Policy", "frame-ancestors 'none'"),
            ],
        ];
        for extra in casos {
            assert!(framing_evidence(extra).starts_with("OK"), "{extra:?}");
        }
    }

    #[test]
    fn runner_referrer_policy_efectiva_es_la_ultima_conocida() {
        assert_eq!(
            referrer_evidence("strict-origin, unsafe-url"),
            "VULNERABLE: faltan Referrer-Policy"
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
        assert_eq!(f.evidence, "VULNERABLE: faltan Referrer-Policy");
    }

    #[test]
    fn runner_has_env_line_exige_identificador() {
        assert!(has_env_line("x\nexport API_KEY=abc"));
        assert!(!has_env_line("<a href=\"x\">\nuna frase = rara"));
        assert!(has_env_line("_SECRET=1"));
        assert!(has_env_line("  export _k2=v"));
        assert!(!has_env_line("1KEY=v"));
        assert!(!has_env_line("KE-Y=v"));
        assert!(!has_env_line("=v"));
        assert!(!has_env_line(""));
    }

    #[test]
    fn runner_secreto_idor_no_aparece_en_el_finding() {
        let fx = spawn(|r| {
            let echoed = r.h("cookie").unwrap_or("").to_string();
            reply(200, &[("Set-Cookie", &echoed)], &format!("hola {echoed}"))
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
    fn runner_resolve_target_rechaza_loopback_sin_allow_private() {
        let mut t = target("http://127.0.0.1:9".into(), None);
        t.allow_private = false;
        assert!(matches!(resolve_target(&t), Err(RunnerError::Config(_))));
        t.allow_private = true;
        assert_eq!(resolve_target(&t).unwrap(), "127.0.0.1:9".parse().unwrap());
    }

    #[test]
    fn runner_catalogo_real_un_finding_por_prueba_en_orden() {
        let fx = spawn(|_| reply(404, &[], "x"));
        let cat = load_catalog(include_str!("../catalog.toml")).unwrap();
        let t = target(format!("http://{}", fx.addr), None);
        let out = run(&cat, &t, fx.addr, NOW, &mut |_| {});
        assert_eq!(out.len(), 9);
        for (i, f) in out.iter().enumerate() {
            assert_eq!(f.order, i);
            assert_eq!(f.id, format!("{}#1", f.test_id));
        }
        assert!(matches!(out[5].status, Status::NotRun(_))); // deshabilitada
        assert_eq!(
            out[4].status,
            Status::NotRun("falta segunda identidad".into())
        );
    }

    #[test]
    fn runner_is_vulnerable_exige_el_prefijo() {
        assert!(is_vulnerable("VULNERABLE: x"));
        assert!(!is_vulnerable("OK: x"));
        assert!(!is_vulnerable("x VULNERABLE: y"));
    }

    #[test]
    fn runner_toda_evidencia_de_prueba_ran_empieza_por_vulnerable_u_ok() {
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
    fn runner_checks_y_dispatch_no_divergen() {
        let fx = spawn(|_| reply(200, &[], "x"));
        for check in CHECKS {
            let f = run_one(check, "GET", "path = \"/\"", &fx, None);
            assert_ne!(
                f.status,
                Status::NotRun("check desconocido".into()),
                "{check}"
            );
        }
    }

    #[test]
    fn runner_soporta_ipv6_literal_y_rechaza_privado_sin_allow_private() {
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
        let resolved = resolve_target(&t).expect("debe resolver literal IPv6");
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
            url: "ftp://u:mi_clave@h.test/?token=mi_tok".into(),
            detail: "bad".into(),
        }
        .to_string();
        assert!(!msg.contains("mi_clave"), "{msg}");
        assert!(!msg.contains("mi_tok"), "{msg}");
    }

    #[test]
    fn runner_csp_divide_politicas_separadas_por_coma() {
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
    fn runner_cors_rechaza_multiples_cabeceras_allow_credentials() {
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
    fn runner_version_disclosure_enmascara_secretos_en_server() {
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
    fn runner_exec_with_limpia_ansi_de_location_antes_de_redactar() {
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
}
