//! Carga y validación de `catalog.toml` y `targets.toml` (specs/05_BACKEND_SCHEMA.md §1-§2; GATES G1.1 y G1.2).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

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
    pub reference: Option<String>,
    /// `CWE-<n>`, opcional; metadato de reporte fijo del catálogo (nunca del LLM).
    pub cwe: Option<String>,
    /// Condición que hace vulnerable a la prueba, para el triaje LLM (#45); obligatorio si `enabled`.
    pub criterion: Option<String>,
}

fn enabled_default() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    #[serde(rename = "target")]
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
    // ponytail: el runner nunca sigue redirects (TRD §3); el campo solo se valida al parsear
    pub follow_redirects: bool,
    #[serde(default)]
    pub allow_private: bool,
    pub auth: Option<Auth>,
    /// Rutas por `test_id` que sustituyen a las del catálogo en este target (#20). Ordenado: el plan y la huella son deterministas.
    #[serde(default)]
    pub paths: BTreeMap<String, String>,
}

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
    pub value: String,
    pub resource_id: String,
    pub expires_at: Option<String>,
    pub label: Option<String>,
}

/// Oculta `value`: una credencial nunca debe aparecer en logs ni en panics.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("type_", &self.type_)
            .field("value", &"<oculto>")
            .field("resource_id", &self.resource_id)
            .field("expires_at", &self.expires_at)
            .field("label", &self.label)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Toml(String),
    DuplicateId(String),
    /// Id de prueba con largo o caracteres que un reporte no puede llevar; no lo repite.
    InvalidTestId {
        index: usize,
        detail: &'static str,
    },
    PlaceholderUnclosed {
        test_id: String,
        path_template: String,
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
    /// `criterion` ausente, vacío, con control, de más de 400 bytes o con llaves.
    InvalidCriterion {
        test_id: String,
        detail: &'static str,
    },
    UnknownCheck {
        test_id: String,
        check: String,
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
    /// `resource_id` que, sustituido en `{id}`, no sería un único segmento canónico (#33).
    InvalidResourceId {
        url: String,
        identity: &'static str,
        detail: String,
    },
    /// `[target.paths]` nombra un `test_id` que el catálogo no tiene.
    UnknownPathOverrideTest {
        url: String,
        test_id: String,
    },
    /// `[target.paths]` para una prueba cuyo check no toma su ruta de `path`/`path_template`.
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
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::redact::redact_urls;
        match self {
            Self::Toml(msg) => write!(f, "TOML inválido: {msg}"),
            Self::DuplicateId(id) => write!(f, "id de prueba duplicado: '{id}'"),
            // No cita el id: justo el que falla puede traer controles o un secreto.
            Self::InvalidTestId { index, detail } => {
                write!(f, "prueba #{index} del catálogo: id inválido ({detail})")
            }
            Self::PlaceholderUnclosed { test_id, path_template } => write!(
                f,
                "prueba '{test_id}': path_template '{path_template}' tiene un placeholder '{{' sin cierre '}}'"
            ),
            Self::MissingIdPlaceholder { test_id, path_template } => write!(
                f,
                "prueba '{test_id}': path_template '{path_template}' debe contener '{{id}}'"
            ),
            Self::DisabledWithoutReason { test_id } => {
                write!(f, "prueba '{test_id}' está deshabilitada (enabled = false) sin 'reason'")
            }
            Self::InvalidCwe { test_id, value } => {
                write!(f, "prueba '{test_id}': cwe {value:?} inválido (formato CWE-<número>, p. ej. CWE-79)")
            }
            Self::InvalidCriterion { test_id, detail } => {
                write!(f, "prueba '{test_id}': criterion inválido ({detail})")
            }
            Self::UnknownCheck { test_id, check } => write!(
                f,
                "prueba '{test_id}': check '{check}' desconocido (válidos: {})",
                crate::runner::CHECKS.join(", ")
            ),
            Self::MissingOwner { url } => write!(
                f,
                "target '{}' no tiene owner = true; se aborta antes de cualquier request",
                redact_urls(url)
            ),
            Self::FollowRedirectsNotAllowed { url } => write!(
                f,
                "target {}: follow_redirects = true no está permitido en V0.1 (los redirects nunca se siguen)",
                redact_urls(url)
            ),
            Self::PrivateAddress(ip) => write!(
                f,
                "IP {ip} es loopback, privada o link-local; declara allow_private = true si es un target propio"
            ),
            Self::InvalidTime { value, detail } => {
                write!(f, "fecha RFC 3339 inválida '{value}': {detail}")
            }
            // No cita el valor: en un archivo de credenciales, un campo mal puesto podría ser un secreto.
            Self::InvalidExpiresAt {
                url,
                identity,
                detail,
            } => write!(
                f,
                "target {}: {identity}.expires_at no es una fecha RFC 3339 válida: {detail}",
                redact_urls(url)
            ),
            Self::InvalidResourceId { url, identity, detail } => write!(
                f,
                "target {}: {identity}.resource_id inválido: {detail}",
                redact_urls(url)
            ),
            Self::UnknownPathOverrideTest { url, test_id } => write!(
                f,
                "target {}: [target.paths] nombra la prueba '{test_id}', que no existe en el catálogo",
                redact_urls(url)
            ),
            Self::PathOverrideUnsupported { url, test_id, check } => write!(
                f,
                "target {}: la prueba '{test_id}' (check '{check}') no admite override de ruta: sondea varias rutas a partir de la base",
                redact_urls(url)
            ),
            Self::InvalidPathOverride { url, test_id, path, detail } => write!(
                f,
                "target {}: override de '{test_id}' con ruta '{}' inválido: {}",
                redact_urls(url),
                redact_urls(path),
                redact_urls(detail)
            ),
            Self::InvalidTargetUrl { url, detail } => write!(
                f,
                "target {}: URL inválida: {detail}",
                redact_urls(url)
            ),
            Self::DuplicateTarget { url } => write!(
                f,
                "target duplicado en targets.toml: {}",
                redact_urls(url)
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Usa solo el mensaje y el rango: el `Display` de toml cita fragmentos del archivo,
/// y en `targets.toml` ese fragmento puede ser un secreto.
pub(crate) fn toml_err(e: toml::de::Error) -> ConfigError {
    ConfigError::Toml(format!("{} (bytes {:?})", e.message(), e.span()))
}

/// Más allá de esto un `test_id` no es un id de catálogo (lo comparte `baseline::parse`).
pub(crate) const MAX_ID_BYTES: usize = 200;

/// Un id con más de `MAX_ID_BYTES` o con controles no sirve como id de prueba: un salto de línea
/// podría fabricar estructura en un reporte.
pub(crate) fn id_has_invalid_shape(id: &str) -> bool {
    id.trim().is_empty() || id.len() > MAX_ID_BYTES || id.chars().any(char::is_control)
}

/// Catalog compiled into the binary; used when no `--catalog`, env or `[paths]` entry names one.
pub const DEFAULT_CATALOG: &str = include_str!("../catalog.toml");

/// Parsea `catalog.toml` y valida placeholders, ids únicos y pruebas deshabilitadas.
pub fn load_catalog(src: &str) -> Result<Catalog, ConfigError> {
    let catalog: Catalog = toml::from_str(src).map_err(toml_err)?;
    let mut seen = HashSet::new();
    for (index, t) in catalog.tests.iter().enumerate() {
        if id_has_invalid_shape(&t.id) {
            return Err(ConfigError::InvalidTestId {
                index,
                detail: "vacío, más de 200 bytes o con caracteres de control",
            });
        }
        // Un id que el redactor altera saldría distinto en el reporte y no cerraría con `--baseline`.
        if crate::redact::redact_body(&t.id) != t.id {
            return Err(ConfigError::InvalidTestId {
                index,
                detail: "contiene texto que el redactor enmascararía",
            });
        }
        if !seen.insert(t.id.as_str()) {
            return Err(ConfigError::DuplicateId(t.id.clone()));
        }
        if let Some(tpl) = &t.path_template {
            check_template(&t.id, tpl)?;
        }
        // Las deshabilitadas pueden citar un check descartado (catalog.toml: csp_legacy_probe).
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
        // Al final del bucle: los demás errores conservan su variante en catálogos sin criterio.
        if let Some(detail) = criterion_problem(t) {
            return Err(ConfigError::InvalidCriterion {
                test_id: t.id.clone(),
                detail,
            });
        }
    }
    Ok(catalog)
}

/// Una prueba habilitada exige criterio; si hay uno (también en las deshabilitadas) debe ser texto
/// plano: sin llaves, que no abren nada en el prompt, y sin controles.
fn criterion_problem(t: &TestDef) -> Option<&'static str> {
    let Some(c) = t.criterion.as_deref() else {
        return t
            .enabled
            .then_some("falta (obligatorio en pruebas habilitadas)");
    };
    if c.trim().is_empty() {
        Some("vacío")
    } else if c.len() > 400 {
        Some("más de 400 bytes")
    } else if c.chars().any(char::is_control) {
        Some("contiene caracteres de control")
    } else if c.contains(['{', '}']) {
        Some("contiene llaves")
    } else {
        None
    }
}

/// `CWE-<n>` con n de 1 a 7 dígitos ASCII, sin ceros a la izquierda.
fn is_valid_cwe(s: &str) -> bool {
    s.strip_prefix("CWE-").is_some_and(|n| {
        (1..=7).contains(&n.len()) && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())
    })
}

impl Catalog {
    /// `test_id` -> criterio de las pruebas habilitadas que lo declaran (las apagadas no corren).
    pub fn criteria(&self) -> HashMap<String, String> {
        self.tests
            .iter()
            .filter(|t| t.enabled)
            .filter_map(|t| Some((t.id.clone(), t.criterion.clone()?)))
            .collect()
    }

    /// `test_id` -> `CWE-<n>` de las pruebas que lo declaran.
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

/// Parsea `targets.toml`. Falla si algún `expires_at` no es RFC 3339 o si algún target no declara `owner = true`; un `type` fuera de cookie/bearer lo rechaza serde.
pub fn load_targets(src: &str) -> Result<Targets, ConfigError> {
    let targets: Targets = toml::from_str(src).map_err(toml_err)?;
    let mut seen_urls = HashSet::new();
    for t in &targets.targets {
        let parsed = Url::parse(&t.url).map_err(|e| ConfigError::InvalidTargetUrl {
            url: t.url.clone(),
            detail: e.to_string(),
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(ConfigError::InvalidTargetUrl {
                url: t.url.clone(),
                detail: "se requiere esquema http/https y un host válido".into(),
            });
        }
        let canon = (
            parsed.origin().ascii_serialization(),
            parsed.path().trim_end_matches('/').to_string(),
            parsed.query().unwrap_or("").to_string(),
        );
        if !seen_urls.insert(canon) {
            return Err(ConfigError::DuplicateTarget { url: t.url.clone() });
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
    }
    Ok(targets)
}

/// Valor neutro (alfanumérico, inmune al parser) que sustituye a `{id}` al comprobar la forma canónica.
const ID_PROBE: &str = "IDPROBE0";

/// Mensaje de error si `rid`, sustituido en `{id}` (runner `idor`), no llega como un único segmento
/// canónico: sin query, sin `/` y sin que `Url` lo reescriba (`..`, `#`, espacios, `\`). Misma
/// normalización que la forma canónica de `[target.paths]` (#33).
fn resource_id_error(rid: &str) -> Option<String> {
    let probe = format!("/{ID_PROBE}/{rid}");
    let sent = Url::parse(&format!("https://x.invalid{probe}"))
        .ok()
        .filter(|u| {
            u.query().is_none() && u.path() == probe && !rid.is_empty() && !rid.contains('/')
        });
    sent.is_none().then(|| {
        "debe ser un solo segmento de ruta no vacío y ya canónico (sin '/', '?', '#', '..', espacios ni '\\'); codifícalo con %XX si lo necesita".into()
    })
}

/// Mensaje de error si `origin + path` no es una URL válida o cambia el origen del target; `None` si la
/// ruta es del mismo origen. Es la comprobación del runner (`exec_with`) y la de `[target.paths]`.
pub(crate) fn path_origin_error(origin: &str, path: &str) -> Option<String> {
    let parsed = match Url::parse(&format!("{origin}{path}")) {
        Ok(u) => u,
        Err(e) => return Some(format!("ruta inválida '{path}': {e}")),
    };
    (parsed.origin().ascii_serialization() != origin)
        .then(|| format!("la ruta '{path}' cambia el origen del target"))
}

/// Valida `[target.paths]` contra el catálogo ya cargado (#20), antes de resolver DNS o mandar nada.
/// Cada override: el `test_id` existe; su check admite override (`runner::NO_PATH_OVERRIDE` no); la ruta
/// empieza con `/`, no contiene `//` y es del mismo origen (`path_origin_error`); y cumple las reglas del
/// catálogo para el campo que lee su check (`runner::TEMPLATE_CHECKS`): `path_template` con `check_template`
/// (`{id}` presente y llaves cerradas), o `path` fijo sin placeholders; si la prueba habilitada no define ese
/// campo, el override se rechaza. Además, la ruta debe estar en forma canónica (lo impreso es lo enviado). Las pruebas deshabilitadas también se validan, aunque el override no
/// tenga efecto.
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
        if !path.starts_with('/') {
            return Err(invalid("debe empezar con '/'".into()));
        }
        if path.contains("//") {
            return Err(invalid("no puede contener '//'".into()));
        }
        let origin = Url::parse(url)
            .map_err(|e| invalid(format!("URL de target inválida: {e}")))?
            .origin()
            .ascii_serialization();
        if let Some(msg) = path_origin_error(&origin, path) {
            return Err(invalid(msg));
        }
        // Qué campo lee el check (`runner::TEMPLATE_CHECKS`), no cuál define la prueba: si falta, el override
        // no se pediría nunca (NotRun en runtime) y el plan prometería una ruta falsa.
        let template = crate::runner::TEMPLATE_CHECKS.contains(&t.check.as_str());
        let field = if template { "path_template" } else { "path" };
        if t.enabled && (if template { &t.path_template } else { &t.path }).is_none() {
            return Err(invalid(format!(
                "la prueba no define {field}, que es la ruta que lee su check: el override no tendría efecto"
            )));
        }
        if template {
            check_template(test_id, path)?;
        } else if path.contains('{') || path.contains('}') {
            return Err(invalid(
                "la prueba usa una ruta fija: no admite placeholders".into(),
            ));
        }
        // Forma canónica: lo que el plan muestra debe ser lo que se envía. `Url` normaliza (`..`, `\`,
        // percent-encoding, controles) y descarta el fragmento; ruta y query deben salir idénticas. `{id}` no
        // sobrevive al parser: se sustituye por un valor neutro alfanumérico en ambos lados.
        let probe = path.replace("{id}", ID_PROBE);
        let parsed = Url::parse(&format!("{origin}{probe}"))
            .map_err(|e| invalid(format!("ruta inválida: {e}")))?;
        let canonical = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        if canonical != probe {
            return Err(invalid(format!(
                "la ruta no está en forma canónica; se enviaría como '{}'; escríbela así",
                canonical.replace(ID_PROBE, "{id}")
            )));
        }
    }
    Ok(())
}

/// Chequeo puro de la IP ya resuelta. La resolución DNS la hace el runner.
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
            // NAT64 64:ff9b::/96: se evalúa la IPv4 embebida en los últimos 32 bits.
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let o = v6.octets();
                return is_restricted_v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg[0] & 0xff00) == 0xff00 // multicast ff00::/8
                || seg[0] == 0x2002 // 6to4 2002::/16
                || (seg[0] == 0x2001 && seg[1] == 0) // Teredo 2001::/32
                || (seg[0] == 0x2001 && seg[1] == 0xdb8) // documentación 2001:db8::/32
                || (seg[0] == 0x2001 && seg[1] == 2 && seg[2] == 0) // benchmarking 2001:2::/48
                || seg[0] == 0x5f00 // SRv6 5f00::/16
                || seg[..6] == [0; 6] // compatible con IPv4 ::/96
                || (seg[..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0) // SIIT ::ffff:0:0:0/96
                || (seg[0] & 0xffc0) == 0xfec0 // site-local fec0::/10
                || (seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1) // NAT64 local 64:ff9b:1::/48
                || (seg[0] == 0x100 && seg[1..4] == [0; 3]) // descarte 100::/64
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
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 documentación
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 documentación
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 documentación
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 relé 6to4
        || a >= 224 // multicast 224.0.0.0/4 y reservado 240.0.0.0/4 (incluye broadcast)
}

/// Comparación de método sin distinguir mayúsculas.
pub fn method_allowed(target: &Target, method: &str) -> bool {
    target
        .allowed_methods
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method))
}

/// `true` si `expires_at` ya pasó respecto de `now_rfc3339`. Sin `expires_at` nunca vence.
pub fn identity_expired(id: &Identity, now_rfc3339: &str) -> Result<bool, ConfigError> {
    let Some(expires) = &id.expires_at else {
        return Ok(false);
    };
    Ok(parse_rfc3339(expires)? <= parse_rfc3339(now_rfc3339)?)
}

/// Huella de la lista blanca: los primeros 12 hex del `sha256` de la serialización canónica del
/// `[[target]]` ya parseado, no del texto del archivo (espacios, comentarios y orden de claves no cuentan).
/// Serialización: arreglo JSON `["sentihelx.target/1", url, owner, allowed_methods, follow_redirects,
/// allow_private]`, con `url` sin `/` final y `allowed_methods` en mayúsculas, ordenado y sin repetidos
/// (`method_allowed` ya los trata como conjunto sin distinguir mayúsculas). `[target.auth]` no entra:
/// ni tokens, ni identidades, ni `expires_at`. Las rutas de `[target.paths]` sí son parte de lo autorizado:
/// si el mapa no está vacío se agrega al final del arreglo como pares `[test_id, ruta]` ordenados por
/// `test_id`; con el mapa vacío la serialización es byte a byte la de antes de #20, así que los targets
/// sin overrides conservan su huella (hay reportes baseline ya emitidos).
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
        let paths: Vec<_> = target.paths.iter().collect(); // BTreeMap: ya ordenado por test_id
        if let Some(a) = canonical.as_array_mut() {
            a.push(serde_json::json!(paths));
        }
    }
    let digest = Sha256::digest(canonical.to_string().as_bytes());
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

    const TARGETS_OK: &str = r#"
[[target]]
url = "https://staging.example.test"
owner = true
allowed_methods = ["GET", "HEAD", "OPTIONS"]
"#;

    fn target_with_methods(methods: &[&str]) -> Target {
        Target {
            url: "https://x.test".into(),
            owner: true,
            allowed_methods: methods.iter().map(|m| m.to_string()).collect(),
            follow_redirects: false,
            allow_private: false,
            auth: None,
            paths: Default::default(),
        }
    }

    fn identity(expires_at: Option<&str>) -> Identity {
        Identity {
            type_: IdentityType::Cookie,
            value: "session=abc".into(),
            resource_id: "42".into(),
            expires_at: expires_at.map(str::to_string),
            label: None,
        }
    }

    #[test]
    fn config_catalogo_real_carga() {
        let cat = load_catalog(CATALOG).expect("catalog.toml debe ser válido");
        assert_eq!(cat.tests.len(), 9);
        let disabled: Vec<_> = cat.tests.iter().filter(|t| !t.enabled).collect();
        assert_eq!(disabled.len(), 1);
        assert!(disabled[0].reason.is_some());
        let idor = cat
            .tests
            .iter()
            .find(|t| t.id == "idor-second-identity")
            .unwrap();
        assert_eq!(idor.path_template.as_deref(), Some("/api/resource/{id}"));
        assert!(cat.tests.iter().any(|t| t.random_path));
    }

    #[test]
    fn config_placeholder_sin_cierre_falla() {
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
    fn config_deshabilitada_sin_reason_falla() {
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
    fn config_ids_duplicados_y_toml_invalido_fallan() {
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

    fn catalog_con_id(id: &str) -> String {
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
    fn config_id_del_catalogo_con_largo_controles_o_secreto_falla() {
        let largo = "a".repeat(MAX_ID_BYTES + 1);
        for (nombre, src) in [
            ("201 bytes", catalog_con_id(&largo)),
            ("salto de línea", catalog_con_id("a\\nb")),
            (
                "lo que el redactor altera",
                catalog_con_id("token=abcdefghijklmnop"),
            ),
        ] {
            let err = load_catalog(&src).expect_err(nombre);
            assert!(
                matches!(err, ConfigError::InvalidTestId { .. }),
                "{nombre}: {err}"
            );
            assert!(
                !err.to_string().contains("abcdefghijklmnop") && !err.to_string().contains(&largo),
                "{nombre}: el mensaje repite el id: {err}"
            );
        }
        assert!(load_catalog(&catalog_con_id(&"a".repeat(MAX_ID_BYTES))).is_ok());
    }

    #[test]
    fn config_target_sin_owner_falla() {
        let src = r#"
[[target]]
url = "https://ajeno.test"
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
    fn config_criterion_obligatorio_en_pruebas_habilitadas() {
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
    fn config_criterion_no_se_exige_en_deshabilitadas() {
        let src = catalog_with_criterion("enabled = false\nreason = \"r\"\n");
        let cat = load_catalog(&src).unwrap();
        assert!(cat.criteria().is_empty());
        let off = catalog_with_criterion("enabled = false\nreason = \"r\"\ncriterion = \"ok\"\n");
        assert!(load_catalog(&off).unwrap().criteria().is_empty());
        let con = catalog_with_criterion("enabled = false\nreason = \"r\"\ncriterion = \"{x}\"\n");
        assert!(matches!(
            load_catalog(&con),
            Err(ConfigError::InvalidCriterion { .. })
        ));
    }

    #[test]
    fn config_cwe_valido_se_carga() {
        for ok in ["CWE-79", "CWE-1004", "CWE-1234567"] {
            let cat = load_catalog(&catalog_with_cwe(ok)).unwrap();
            assert_eq!(cat.tests[0].cwe.as_deref(), Some(ok));
        }
    }

    #[test]
    fn config_cwe_invalido_falla_al_cargar() {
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
    fn config_cwe_es_opcional() {
        let src = catalog_with_cwe("CWE-79").replace("cwe = \"CWE-79\"\n", "");
        assert_eq!(load_catalog(&src).unwrap().tests[0].cwe, None);
    }

    #[test]
    fn config_catalogo_real_declara_cwe_en_toda_prueba_activa() {
        let cat = load_catalog(CATALOG).unwrap();
        for t in cat.tests.iter().filter(|t| t.enabled) {
            assert!(t.cwe.is_some(), "{} sin cwe", t.id);
        }
    }

    #[test]
    fn config_check_desconocido_falla_al_cargar() {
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
    fn config_check_desconocido_en_prueba_deshabilitada_se_tolera() {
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
    fn config_identidad_tipo_invalido_falla() {
        let src = r#"
[[target]]
url = "https://x.test"
owner = true

[target.auth]
identity_a = { type = "basic", value = "SECRETO-a-9f8e", resource_id = "1" }
identity_b = { type = "cookie", value = "session=b", resource_id = "2" }
"#;
        let msg = load_targets(src).unwrap_err().to_string();
        assert_eq!(
            msg,
            "TOML inválido: unknown variant `basic`, expected `cookie` or `bearer` (bytes Some(85..92))"
        );
        assert!(!msg.contains("SECRETO"));
    }

    #[test]
    fn config_loopback_rechazado_salvo_allow_private() {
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
    fn config_rangos_restringidos_por_familia() {
        let bloqueadas = [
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
        for ip in bloqueadas {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(
                check_target_ip(ip, false).is_err(),
                "{ip} debería bloquearse"
            );
            assert!(check_target_ip(ip, true).is_ok(), "{ip} con allow_private");
        }
    }

    #[test]
    fn config_bordes_de_rangos_publicos_pasan() {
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
            "64:ff9b::5db8:d822", // NAT64 hacia 93.184.216.34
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
            assert!(check_target_ip(ip, false).is_ok(), "{ip} debería pasar");
        }
    }

    #[test]
    fn config_metodo_no_permitido() {
        let t = target_with_methods(&["GET", "HEAD"]);
        assert!(method_allowed(&t, "get"));
        assert!(!method_allowed(&t, "DELETE"));
    }

    #[test]
    fn config_credencial_vencida() {
        let now = "2026-11-08T00:00:00Z";
        assert!(identity_expired(&identity(Some("2026-11-01T00:00:00Z")), now).unwrap());
        assert!(!identity_expired(&identity(Some("2026-12-01T00:00:00Z")), now).unwrap());
        assert!(!identity_expired(&identity(None), now).unwrap());
        assert!(matches!(
            identity_expired(&identity(Some("ayer")), now),
            Err(ConfigError::InvalidTime { ref value, .. }) if value == "ayer"
        ));
    }

    #[test]
    fn config_debug_de_identidad_oculta_valor() {
        let dbg = format!("{:?}", identity(None));
        assert!(!dbg.contains("session=abc"));
        assert!(!dbg.contains("abc"), "{dbg}");
        assert!(dbg.contains("<oculto>"), "{dbg}");
        assert!(dbg.contains("resource_id: \"42\""), "{dbg}");
    }

    #[test]
    fn config_ula_fc00_7_bloqueada_y_borde_inferior_pasa() {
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
        let borde: IpAddr = "fbff:ffff::1".parse().unwrap();
        assert_eq!(check_target_ip(borde, false), Ok(()));
    }

    #[test]
    fn config_loopback_y_no_especificada_v6_bloqueadas_exactas() {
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
    fn config_template_con_placeholder_extra_y_id_termina() {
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
    fn config_template_sin_id_falla_con_variante_exacta() {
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
    fn config_identidades_cookie_y_bearer_cargan() {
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
    fn config_identidad_b_basic_falla_nombrando_valor_y_opciones() {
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
            "TOML inválido: unknown variant `basic`, expected `cookie` or `bearer` (bytes Some(158..165))"
        );
        assert!(!err.to_string().contains("u:p"));
    }

    #[test]
    fn config_follow_redirects_true_falla() {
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
    fn config_huella_sin_paths_es_la_de_develop() {
        assert_eq!(fp_of(FP_BASE), "4cded4b70af5");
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
        let cat = load_catalog(CATALOG).unwrap();
        validate_path_overrides(&paths_target(extra), &cat)
    }

    #[test]
    fn config_paths_ruta_fija_y_plantilla_validas() {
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
    fn config_sin_paths_no_hay_overrides_y_valida() {
        let t = load_targets(TARGETS_OK).unwrap().targets.remove(0);
        assert!(t.paths.is_empty());
        let cat = load_catalog(CATALOG).unwrap();
        assert_eq!(validate_path_overrides(&t, &cat), Ok(()));
    }

    #[test]
    fn config_paths_rechaza_rutas_que_no_son_del_mismo_origen() {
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
    fn config_paths_plantilla_exige_id_y_cierre() {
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
    fn config_paths_exige_forma_canonica_y_sugiere_la_que_se_enviaria() {
        for (id, bad, sent) in [
            ("auth-bypass-admin", "/a/../b", "/b"),
            ("auth-bypass-admin", "/a/./b", "/a/b"),
            ("auth-bypass-admin", "/a\\b", "/a/b"),
            ("auth-bypass-admin", "/panel#frag", "/panel"),
            ("auth-bypass-admin", "/pánel", "/p%C3%A1nel"),
            ("auth-bypass-admin", "/a b", "/a%20b"),
            ("auth-bypass-admin", "/a\u{8}b", "/a%08b"),
            ("idor-second-identity", "/v1/../x/{id}", "/x/{id}"),
            ("idor-second-identity", "/pánel/{id}", "/p%C3%A1nel/{id}"),
        ] {
            let e = override_of(id, bad).unwrap_err();
            assert!(
                matches!(e, ConfigError::InvalidPathOverride { .. }),
                "{bad:?}: {e:?}"
            );
            let msg = e.to_string();
            assert!(msg.contains("forma canónica"), "{bad:?}: {msg}");
            assert!(
                msg.contains(&format!("se enviaría como '{sent}'; escríbela así")),
                "{bad:?}: {msg}"
            );
        }
    }

    #[test]
    fn config_paths_acepta_rutas_ya_canonicas() {
        for ok in [
            "/panel",
            "/p%C3%A1nel",
            "/a%20b",
            "/u@x",
            "/panel?x=1",
            "/a/b-c_d.e~f",
        ] {
            assert_eq!(override_of("auth-bypass-admin", ok), Ok(()), "{ok}");
        }
        for ok in ["/v1/orders/{id}", "/o/{id}/items", "/p%C3%A1nel/{id}"] {
            assert_eq!(override_of("idor-second-identity", ok), Ok(()), "{ok}");
        }
    }

    fn override_in(catalog_src: &str, path: &str) -> Result<(), ConfigError> {
        let mut t = load_targets(TARGETS_OK).unwrap().targets.remove(0);
        t.paths.insert("t".into(), path.into());
        validate_path_overrides(&t, &load_catalog(catalog_src).unwrap())
    }

    #[test]
    fn config_paths_el_campo_validado_es_el_que_lee_el_check() {
        let both = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath = \"/old\"\npath_template = \"/unused/{id}\"\ncheck = \"security_headers\"\ncriterion = \"x\"\n";
        // security_headers lee `path`: una plantilla no vale, una ruta fija sí.
        assert!(matches!(
            override_in(both, "/new/{id}"),
            Err(ConfigError::InvalidPathOverride { .. })
        ));
        assert_eq!(override_in(both, "/new"), Ok(()));
        // idor lee `path_template`: sin ella el override no tendría efecto y se rechaza.
        let only_path = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath = \"/old\"\ncheck = \"idor_cross_identity\"\ncriterion = \"x\"\n";
        let e = override_in(only_path, "/new/{id}").unwrap_err();
        assert!(
            matches!(e, ConfigError::InvalidPathOverride { .. }),
            "{e:?}"
        );
        assert!(e.to_string().contains("no define path_template"), "{e}");
        // y al revés: un check de ruta fija en una prueba que solo define `path_template`.
        let only_tpl = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"low\"\nmethod = \"GET\"\npath_template = \"/r/{id}\"\ncheck = \"security_headers\"\ncriterion = \"x\"\n";
        let e = override_in(only_tpl, "/new").unwrap_err();
        assert!(e.to_string().contains("no define path"), "{e}");
    }

    #[test]
    fn config_paths_ruta_fija_no_admite_placeholders() {
        let r = overrides("auth-bypass-admin = \"/panel/{id}\"");
        assert!(
            matches!(r, Err(ConfigError::InvalidPathOverride { .. })),
            "{r:?}"
        );
    }

    #[test]
    fn config_paths_id_inexistente_nombra_id_y_target() {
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
    fn config_paths_prueba_que_no_admite_override_se_rechaza() {
        let e = overrides("exposed-files = \"/app\"").unwrap_err();
        assert!(
            matches!(e, ConfigError::PathOverrideUnsupported { .. }),
            "{e:?}"
        );
        assert!(e.to_string().contains("no admite override"), "{e}");
    }

    #[test]
    fn config_paths_override_de_prueba_deshabilitada_se_acepta() {
        assert_eq!(overrides("legacy-probe-disabled = \"/otra\""), Ok(()));
    }

    #[test]
    fn config_paths_clave_desconocida_y_valor_no_string_siguen_fallando() {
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
    fn config_paths_errores_no_citan_credenciales() {
        let src = format!(
            "{TARGETS_OK}[target.paths]
auth-bypass-admin = \"panel\"
             [target.auth.identity_a]
type = \"bearer\"
value = \"SECRETO-A-123\"
resource_id = \"1\"
             [target.auth.identity_b]
type = \"bearer\"
value = \"SECRETO-B-456\"
resource_id = \"2\"
"
        );
        let t = load_targets(&src).unwrap().targets.remove(0);
        let e = validate_path_overrides(&t, &load_catalog(CATALOG).unwrap()).unwrap_err();
        let msg = e.to_string();
        assert!(!msg.contains("SECRETO"), "{msg}");
        assert!(msg.contains("auth-bypass-admin"), "{msg}");
    }

    fn fp_paths(extra: &str) -> String {
        target_fingerprint(&paths_target(extra))
    }

    #[test]
    fn config_huella_cambia_al_agregar_cambiar_o_quitar_un_override() {
        let base = fp_of(TARGETS_OK);
        let uno = fp_paths("auth-bypass-admin = \"/panel\"");
        assert_ne!(uno, base);
        assert_ne!(fp_paths("auth-bypass-admin = \"/panel2\""), uno);
        let dos = fp_paths(
            "auth-bypass-admin = \"/panel\"
cookies-flags = \"/c\"",
        );
        assert_ne!(dos, uno);
        let mut t = paths_target(
            "auth-bypass-admin = \"/panel\"
cookies-flags = \"/c\"",
        );
        t.paths.remove("cookies-flags");
        assert_eq!(target_fingerprint(&t), uno);
        t.paths.clear();
        assert_eq!(target_fingerprint(&t), base);
    }

    #[test]
    fn config_huella_no_depende_del_orden_de_claves_de_paths() {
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
    fn config_huella_es_12_hex_y_estable() {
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
    fn config_huella_cambia_con_cada_campo_cubierto() {
        let base = fp_of(FP_BASE);
        let variants = [
            FP_BASE.replace("staging.example.test", "otro.example.test"),
            FP_BASE.replace("[\"GET\", \"HEAD\"]", "[\"GET\", \"HEAD\", \"OPTIONS\"]"),
            FP_BASE.replace("allow_private = false", "allow_private = true"),
        ];
        for v in &variants {
            assert_ne!(fp_of(v), base, "{v}");
        }
        // follow_redirects = true no carga (load_targets lo rechaza): se cubre armando el Target.
        let mut t = load_targets(FP_BASE).unwrap().targets.remove(0);
        t.follow_redirects = true;
        assert_ne!(target_fingerprint(&t), base);
        t.follow_redirects = false;
        t.owner = false;
        assert_ne!(target_fingerprint(&t), base);
    }

    #[test]
    fn config_huella_ignora_credenciales_y_auth() {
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
                "otro-a",
                "s=otro",
                "expires_at = \"2030-01-01T00:00:00Z\"
"
            )),
            base
        );
    }

    #[test]
    fn config_huella_ignora_formato_comentarios_y_orden_de_claves() {
        let base = fp_of(FP_BASE);
        let reformatted = r#"
# lista blanca de staging
[[target]]
   follow_redirects   =   false
allowed_methods = [ "GET" ,
   "HEAD" ]   # solo lectura
allow_private=false

owner = true
url = "https://staging.example.test"
"#;
        assert_eq!(fp_of(reformatted), base);
        // El valor por defecto explícito equivale al omitido.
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
             [target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"SECRETO-A\"\nresource_id = \"1\"\n{a}\n\
             [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"SECRETO-B\"\nresource_id = \"2\"\n{b}\n"
        )
    }

    #[test]
    fn config_expires_at_mal_formado_falla_al_cargar_en_cualquier_identidad() {
        let ok = "expires_at = \"2030-01-01T00:00:00Z\"";
        let bad = "expires_at = \"manana\"";
        assert!(load_targets(&targets_with_expiry(ok, ok)).is_ok());
        for (a, b, who) in [(bad, ok, "identity_a"), (ok, bad, "identity_b")] {
            let e = load_targets(&targets_with_expiry(a, b)).expect_err(who);
            let msg = e.to_string();
            assert!(msg.contains("expires_at"), "{msg}");
            assert!(msg.contains(who), "{msg}");
            assert!(!msg.contains("SECRETO"), "{msg}");
        }
    }

    fn targets_con_resource_id(a: &str, b: &str) -> String {
        format!(
            "[[target]]
url = \"https://x.test\"
owner = true
             [target.auth.identity_a]
type = \"bearer\"
value = \"SECRETO-A\"
resource_id = \"{a}\"
             [target.auth.identity_b]
type = \"bearer\"
value = \"SECRETO-B\"
resource_id = \"{b}\"
"
        )
    }

    #[test]
    fn config_resource_id_que_cambia_la_ruta_falla_al_cargar_en_cualquier_identidad() {
        for bad in [
            "../admin", "a/b", "x#y", "p q", "x?y=1", "..", ".", "", r"a\\b",
        ] {
            for (a, b, who) in [(bad, "2", "identity_a"), ("1", bad, "identity_b")] {
                let e = load_targets(&targets_con_resource_id(a, b)).expect_err(bad);
                let msg = e.to_string();
                assert!(msg.contains("resource_id"), "{bad:?}: {msg}");
                assert!(msg.contains(who), "{bad:?}: {msg}");
                assert!(!msg.contains("SECRETO"), "{bad:?}: {msg}");
            }
        }
    }

    #[test]
    fn config_resource_id_de_un_solo_segmento_canonico_carga() {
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
                load_targets(&targets_con_resource_id(ok, "2")).is_ok(),
                "{ok}"
            );
        }
    }

    const AUTH_OK: &str = "[target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"SECRETO-A\"\nresource_id = \"1\"\n\
                           [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"SECRETO-B\"\nresource_id = \"2\"\n";

    #[test]
    fn config_clave_desconocida_en_target_falla_al_cargar() {
        for typo in ["alow_private = false", "allowed_method = [\"GET\"]"] {
            let src = format!("[[target]]\nurl = \"https://x.test\"\nowner = true\n{typo}\n");
            let e = load_targets(&src).expect_err(typo);
            assert!(matches!(e, ConfigError::Toml(_)), "{e}");
        }
    }

    #[test]
    fn config_clave_desconocida_en_auth_falla_al_cargar() {
        let base = "[[target]]\nurl = \"https://x.test\"\nowner = true\n";
        assert!(load_targets(&format!("{base}{AUTH_OK}")).is_ok());
        let e = load_targets(&format!("{base}[target.auth]\nidentity_c = 1\n{AUTH_OK}"))
            .expect_err("identity_c");
        assert!(matches!(e, ConfigError::Toml(_)), "{e}");
    }

    #[test]
    fn config_clave_desconocida_en_identidad_falla_sin_filtrar_el_valor() {
        let src = "[[target]]\nurl = \"https://x.test\"\nowner = true\n\
             [target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"SECRETO-A\"\nresource_id = \"1\"\nvaleu = \"TOPSECRET\"\n\
             [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"SECRETO-B\"\nresource_id = \"2\"\n";
        let e = load_targets(src).expect_err("valeu");
        assert!(matches!(e, ConfigError::Toml(_)), "{e}");
        let msg = e.to_string();
        assert!(
            !msg.contains("TOPSECRET") && !msg.contains("SECRETO"),
            "{msg}"
        );
    }

    #[test]
    fn config_tabla_raiz_desconocida_falla_al_cargar() {
        let src = "[[target]]\nurl = \"https://x.test\"\nowner = true\n[[targets]]\nurl = \"https://y.test\"\n";
        assert!(matches!(load_targets(src), Err(ConfigError::Toml(_))));
    }

    #[test]
    fn config_catalogo_rechaza_campos_desconocidos() {
        let root_extra = format!("{CATALOG}\nextra = 1\n");
        assert!(matches!(
            load_catalog(&root_extra),
            Err(ConfigError::Toml(_))
        ));
        let test_extra = "[[test]]\nid = \"t\"\ncategory = \"c\"\nseverity = \"high\"\nmethod = \"GET\"\npath = \"/\"\ncheck = \"csp_script_unsafe_inline\"\ncriterion = \"x\"\ndespiste = true\n";
        assert!(matches!(
            load_catalog(test_extra),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn config_id_vacio_o_solo_espacios_falla() {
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
    fn config_targets_rechaza_url_invalida_esquema_o_duplicada() {
        let bad_scheme = "[[target]]\nurl = \"ftp://a.test\"\nowner = true\n";
        assert!(load_targets(bad_scheme).is_err());
        let invalid = "[[target]]\nurl = \"no_es_url\"\nowner = true\n";
        assert!(load_targets(invalid).is_err());
        let dup = "[[target]]\nurl = \"https://a.test\"\nowner = true\n[[target]]\nurl = \"https://a.test:443/\"\nowner = true\n";
        assert!(load_targets(dup).is_err());
    }

    #[test]
    fn config_errores_redactan_credenciales_y_queries_en_url_y_path() {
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
}
