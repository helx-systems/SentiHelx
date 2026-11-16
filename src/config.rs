//! Carga y validación de `catalog.toml` y `targets.toml` (specs/05_BACKEND_SCHEMA.md §1-§2; GATES G1.1 y G1.2).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde::Deserialize;
use sha2::{Digest, Sha256};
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
    pub fix: Option<String>,
    pub reference: Option<String>,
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
            Self::UnknownCheck { test_id, check } => write!(
                f,
                "prueba '{test_id}': check '{check}' desconocido (válidos: {})",
                crate::runner::CHECKS.join(", ")
            ),
            Self::MissingOwner { url } => write!(
                f,
                "target '{url}' no tiene owner = true; se aborta antes de cualquier request"
            ),
            Self::FollowRedirectsNotAllowed { url } => write!(
                f,
                "target {url}: follow_redirects = true no está permitido en V0.1 (los redirects nunca se siguen)"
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
                "target {url}: {identity}.expires_at no es una fecha RFC 3339 válida: {detail}"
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
        // Las deshabilitadas pueden citar un check descartado (catalog.toml: csp_legacy_probe).
        if t.enabled && !crate::runner::CHECKS.contains(&t.check.as_str()) {
            return Err(ConfigError::UnknownCheck {
                test_id: t.id.clone(),
                check: t.check.clone(),
            });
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

/// Parsea `targets.toml`. Falla si algún `expires_at` no es RFC 3339 o si algún target no declara `owner = true`; un `type` fuera de cookie/bearer lo rechaza serde.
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
            for (identity, id) in [
                ("identity_a", &auth.identity_a),
                ("identity_b", &auth.identity_b),
            ] {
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
/// Serialización: arreglo JSON `["centinela.target/1", url, owner, allowed_methods, follow_redirects,
/// allow_private]`, con `url` sin `/` final y `allowed_methods` en mayúsculas, ordenado y sin repetidos
/// (`method_allowed` ya los trata como conjunto sin distinguir mayúsculas). `[target.auth]` no entra:
/// ni tokens, ni identidades, ni `expires_at`.
pub fn target_fingerprint(target: &Target) -> String {
    let mut methods: Vec<String> = target
        .allowed_methods
        .iter()
        .map(|m| m.to_ascii_uppercase())
        .collect();
    methods.sort();
    methods.dedup();
    let canonical = serde_json::json!([
        "centinela.target/1",
        target.url.trim_end_matches('/'),
        target.owner,
        methods,
        target.follow_redirects,
        target.allow_private
    ]);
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
check = "cookie_flags"

[[test]]
id = "same"
category = "headers"
severity = "low"
method = "GET"
path = "/"
check = "security_headers"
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
}
