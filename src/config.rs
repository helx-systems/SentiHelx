//! Carga y validación de `catalog.toml` y `targets.toml` (specs/05_BACKEND_SCHEMA.md §1-§2; GATES G1.1 y G1.2).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::types::Severity;

#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    #[serde(rename = "test")]
    pub tests: Vec<TestDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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
}

fn enabled_default() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct Targets {
    #[serde(rename = "target")]
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Target {
    pub url: String,
    #[serde(default)]
    pub owner: bool,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    // ponytail: el runner nunca sigue redirects (TRD §3); el campo solo se valida al parsear
    pub follow_redirects: bool,
    #[serde(default)]
    pub allow_private: bool,
    pub auth: Option<Auth>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Auth {
    pub identity_a: Identity,
    pub identity_b: Identity,
}

#[derive(Clone, Deserialize)]
pub struct Identity {
    #[serde(rename = "type")]
    pub type_: String,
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
    MissingOwner {
        url: String,
    },
    InvalidIdentityType {
        url: String,
        found: String,
    },
    FollowRedirectsNotAllowed {
        url: String,
    },
    PrivateAddress(IpAddr),
    InvalidTime {
        value: String,
        detail: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(msg) => write!(f, "TOML inválido: {msg}"),
            Self::DuplicateId(id) => write!(f, "id de prueba duplicado: '{id}'"),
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
            Self::MissingOwner { url } => write!(
                f,
                "target '{url}' no tiene owner = true; se aborta antes de cualquier request"
            ),
            Self::FollowRedirectsNotAllowed { url } => write!(
                f,
                "target {url}: follow_redirects = true no está permitido en V0.1 (los redirects nunca se siguen)"
            ),
            Self::InvalidIdentityType { url, found } => write!(
                f,
                "target '{url}': identidad con type '{found}' (solo 'cookie' o 'bearer')"
            ),
            Self::PrivateAddress(ip) => write!(
                f,
                "IP {ip} es loopback, privada o link-local; declara allow_private = true si es un target propio"
            ),
            Self::InvalidTime { value, detail } => {
                write!(f, "fecha RFC 3339 inválida '{value}': {detail}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Usa solo el mensaje y el rango: el `Display` de toml cita fragmentos del archivo,
/// y en `targets.toml` ese fragmento puede ser un secreto.
pub(crate) fn toml_err(e: toml::de::Error) -> ConfigError {
    ConfigError::Toml(format!("{} (bytes {:?})", e.message(), e.span()))
}

/// Parsea `catalog.toml` y valida placeholders, ids únicos y pruebas deshabilitadas.
pub fn load_catalog(src: &str) -> Result<Catalog, ConfigError> {
    let catalog: Catalog = toml::from_str(src).map_err(toml_err)?;
    let mut seen = HashSet::new();
    for t in &catalog.tests {
        if !seen.insert(t.id.as_str()) {
            return Err(ConfigError::DuplicateId(t.id.clone()));
        }
        if let Some(tpl) = &t.path_template {
            check_template(&t.id, tpl)?;
        }
        if !t.enabled && !matches!(t.reason.as_deref(), Some(r) if !r.trim().is_empty()) {
            return Err(ConfigError::DisabledWithoutReason {
                test_id: t.id.clone(),
            });
        }
    }
    Ok(catalog)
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

/// Parsea `targets.toml`. Falla si algún target no declara `owner = true` o si un `type` no es cookie/bearer.
pub fn load_targets(src: &str) -> Result<Targets, ConfigError> {
    let targets: Targets = toml::from_str(src).map_err(toml_err)?;
    for t in &targets.targets {
        if !t.owner {
            return Err(ConfigError::MissingOwner { url: t.url.clone() });
        }
        if t.follow_redirects {
            return Err(ConfigError::FollowRedirectsNotAllowed { url: t.url.clone() });
        }
        if let Some(auth) = &t.auth {
            for id in [&auth.identity_a, &auth.identity_b] {
                if id.type_ != "cookie" && id.type_ != "bearer" {
                    return Err(ConfigError::InvalidIdentityType {
                        url: t.url.clone(),
                        found: id.type_.clone(),
                    });
                }
            }
        }
    }
    Ok(targets)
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
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_restricted_v4(v4),
            None => {
                let first = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                    || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
            }
        },
    }
}

fn is_restricted_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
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

    const CATALOG: &str = include_str!("../catalog.toml");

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
        }
    }

    fn identity(expires_at: Option<&str>) -> Identity {
        Identity {
            type_: "cookie".into(),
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
check = "a"

[[test]]
id = "same"
category = "headers"
severity = "low"
method = "GET"
path = "/"
check = "b"
"#;
        assert!(matches!(
            load_catalog(dup),
            Err(ConfigError::DuplicateId(_))
        ));
        assert!(matches!(load_catalog("[[test"), Err(ConfigError::Toml(_))));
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

    #[test]
    fn config_identidad_tipo_invalido_falla() {
        let src = r#"
[[target]]
url = "https://x.test"
owner = true

[target.auth]
identity_a = { type = "basic", value = "u:p", resource_id = "1" }
identity_b = { type = "cookie", value = "session=b", resource_id = "2" }
"#;
        assert!(matches!(
            load_targets(src),
            Err(ConfigError::InvalidIdentityType { .. })
        ));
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
        assert!(identity_expired(&identity(Some("ayer")), now).is_err());
    }

    #[test]
    fn config_debug_de_identidad_oculta_valor() {
        let dbg = format!("{:?}", identity(None));
        assert!(!dbg.contains("session=abc"));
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
}
