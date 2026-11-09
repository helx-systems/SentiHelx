//! Redacción de secretos en tránsito (TRD §3, G2.2) y saneo de control ANSI (G4.2).

use serde_json::Value;
use std::iter::Peekable;
use std::str::Chars;

const MASK: &str = "[REDACTED]";
const PATTERNS: [&str; 6] = ["token", "session", "key", "secret", "auth", "cookie"];

/// Decodifica `%XX` para que `sess%69on` no esquive el patrón.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_sensitive(name: &str) -> bool {
    let lower = pct_decode(name).to_ascii_lowercase();
    PATTERNS.iter().any(|p| lower.contains(p))
}

pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let value = if is_sensitive(k) {
                MASK.to_string()
            } else {
                v.clone()
            };
            (k.clone(), value)
        })
        .collect()
}

pub fn redact_query(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    format!("{base}?{}", mask_pairs(query))
}

/// Enmascara por pares `clave=valor` separados por `&` cuando la clave es sensible.
fn mask_pairs(pairs: &str) -> String {
    let masked: Vec<String> = pairs
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if is_sensitive(k) => format!("{k}={MASK}"),
            _ => pair.to_string(),
        })
        .collect();
    masked.join("&")
}

/// `a=b&c=d`: todos los pares con `=` y clave no vacía de caracteres de formulario.
fn looks_form_encoded(body: &str) -> bool {
    let t = body.trim();
    !t.is_empty()
        && t.split('&').all(|pair| {
            pair.split_once('=').is_some_and(|(k, v)| {
                !k.is_empty()
                    && k.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-[]%+".contains(&c))
                    && !v.contains(char::is_whitespace)
            })
        })
}

/// Redacta un body de respuesta: JSON por claves, form-encoded por pares y, en todos los casos,
/// los patrones de alta confianza en el texto libre (`mask_secrets`).
///
/// Límite: mejor esfuerzo. Solo cubre los vectores listados en `mask_secrets` y las claves
/// sensibles de `PATTERNS`; un secreto emitido por el target con otro formato (HTML con una
/// cookie reflejada, token opaco sin prefijo, hex/base64 suelto) pasa intacto.
pub fn redact_body(body: &str) -> String {
    match serde_json::from_str::<Value>(body) {
        Ok(mut value) => {
            mask_json(&mut value);
            value.to_string()
        }
        Err(_) if looks_form_encoded(body) => mask_secrets(&mask_pairs(body.trim())),
        Err(_) => mask_secrets(body),
    }
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// Longitud del tramo inicial de `b` que cumple `pred`.
fn run(b: &[u8], pred: impl Fn(u8) -> bool) -> usize {
    b.iter().take_while(|&&c| pred(c)).count()
}

/// Largo del secreto que empieza en `b[0]`, si hay un patrón de alta confianza.
fn secret_len(b: &[u8]) -> Option<usize> {
    if b.len() >= 7 && b[..6].eq_ignore_ascii_case(b"bearer") && b[6] == b' ' {
        let n = run(&b[7..], |c| is_b64url(c) || b"._~+/=".contains(&c));
        return (n >= 8).then_some(7 + n);
    }
    if b.starts_with(b"eyJ") {
        let head = run(&b[3..], is_b64url);
        let mut i = 3 + head;
        if b.get(i) != Some(&b'.') {
            return None;
        }
        i += 1;
        let payload = run(&b[i..], is_b64url);
        i += payload;
        if payload == 0 || b.get(i) != Some(&b'.') {
            return None;
        }
        return Some(i + 1 + run(&b[i + 1..], is_b64url));
    }
    if b.starts_with(b"AKIA") {
        let n = run(&b[4..], |c| c.is_ascii_uppercase() || c.is_ascii_digit());
        return (n == 16).then_some(20);
    }
    if b.starts_with(b"-----BEGIN ") {
        const TAIL: &[u8] = b"PRIVATE KEY-----";
        let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
        let head = find(&b[11..b.len().min(11 + 40)], TAIL)?;
        let body = 11 + head + TAIL.len();
        let Some(end) = find(&b[body..], b"-----END ") else {
            return Some(b.len()); // sin cierre: se descarta hasta el final del texto
        };
        let after = body + end + 9;
        return Some(match find(&b[after..], TAIL) {
            Some(t) => after + t + TAIL.len(),
            None => b.len(),
        });
    }
    None
}

/// Reemplaza por `[REDACTED]` `Bearer <token>`, JWT (`eyJ..`), `AKIA` + 16 y bloques
/// `-----BEGIN ... PRIVATE KEY-----`. Matchers manuales, sin la crate `regex`.
fn mask_secrets(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        let boundary = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        match boundary.then(|| secret_len(&b[i..])).flatten() {
            Some(n) => {
                out.push_str(&text[last..i]);
                out.push_str(MASK);
                i += n;
                last = i;
            }
            None => i += 1,
        }
    }
    out.push_str(&text[last..]);
    out
}

fn mask_json(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_sensitive(key) {
                    *val = Value::String(MASK.to_string());
                } else {
                    mask_json(val);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask_json),
        Value::String(text) => *text = mask_secrets(text),
        _ => {}
    }
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => skip_escape(&mut it),
            '\u{9b}' => skip_csi(&mut it),
            '\n' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn skip_escape(it: &mut Peekable<Chars<'_>>) {
    match it.peek().copied() {
        Some('[') => {
            it.next();
            skip_csi(it);
        }
        Some(']' | 'P' | 'X' | '^' | '_') => {
            it.next();
            skip_string(it);
        }
        _ => {
            // ESC de intermedios (p. ej. ESC ( B) seguido de un byte final.
            while matches!(it.peek().copied(), Some(' '..='/')) {
                it.next();
            }
            it.next();
        }
    }
}

/// CSI: parámetros e intermedios (0x20-0x3F), luego un byte final (0x40-0x7E).
fn skip_csi(it: &mut Peekable<Chars<'_>>) {
    while matches!(it.peek().copied(), Some(' '..='?')) {
        it.next();
    }
    if matches!(it.peek().copied(), Some('@'..='~')) {
        it.next();
    }
}

/// OSC, DCS, SOS, PM, APC: termina en BEL, ST (ESC \) o el C1 ST (U+009C).
fn skip_string(it: &mut Peekable<Chars<'_>>) {
    while let Some(c) = it.next() {
        match c {
            '\u{7}' | '\u{9c}' => return,
            '\u{1b}' => {
                if it.peek() == Some(&'\\') {
                    it.next();
                }
                return;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "S3CR3T-VALUE-123";

    #[test]
    fn redact_headers_masks_secret_header_values() {
        let headers = vec![
            ("Authorization".to_string(), format!("Bearer {SECRET}")),
            ("Cookie".to_string(), format!("sid={SECRET}")),
            ("Set-Cookie".to_string(), format!("sid={SECRET}; Path=/")),
            ("X-Api-Key".to_string(), SECRET.to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let out = redact_headers(&headers);
        assert!(!format!("{out:?}").contains(SECRET));
        assert_eq!(out[4].1, "application/json");
        assert_eq!(out[0].1, MASK);
    }

    #[test]
    fn redact_query_masks_session_param_and_keeps_others() {
        let out = redact_query(&format!("https://t.test/a?session_id={SECRET}&page=2"));
        assert!(!out.contains(SECRET));
        assert_eq!(out, format!("https://t.test/a?session_id={MASK}&page=2"));
    }

    #[test]
    fn redact_query_is_case_insensitive() {
        let out = redact_query(&format!("https://t.test/a?ApiKey={SECRET}"));
        assert!(!out.contains(SECRET));
    }

    #[test]
    fn redact_body_masks_nested_json_keys() {
        let body = format!(
            r#"{{"user":{{"name":"ana","Access_Token":"{SECRET}"}},"items":[{{"client_secret":"{SECRET}"}}],"ok":true}}"#
        );
        let out = redact_body(&body);
        assert!(!out.contains(SECRET));
        assert!(out.contains("\"name\":\"ana\""));
        assert!(out.contains("\"ok\":true"));
    }

    #[test]
    fn redact_body_passes_non_json_through() {
        let body = "texto plano sin claves: token=abc";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn strip_ansi_removes_csi_osc_and_st() {
        let raw = "\u{1b}[31mred\u{1b}[0m \u{1b}]0;titulo\u{7}ok \u{1b}]8;;http://x\u{1b}\\link\u{1b}]8;;\u{1b}\\";
        assert_eq!(strip_ansi(raw), "red ok link");
    }

    #[test]
    fn strip_ansi_removes_control_chars_but_keeps_newline_and_tab() {
        assert_eq!(strip_ansi("a\u{0}b\u{7}c\n\td\r"), "abc\n\td");
    }

    #[test]
    fn redact_query_decodifica_porcentajes_en_el_nombre() {
        let out = redact_query("http://x/?sess%69on=SECRETO&a=1");
        assert!(!out.contains("SECRETO"), "{out}");
        assert!(out.contains("a=1"));
    }

    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
    const AKIA: &str = "AKIAIOSFODNN7EXAMPLE";
    const PEM: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA
abc123
-----END RSA PRIVATE KEY-----";

    #[test]
    fn redact_body_form_encoded_masks_sensitive_pairs() {
        let out = redact_body(&format!("a=1&session={SECRET}&Api%5FKey={SECRET}&b=2"));
        assert!(!out.contains(SECRET), "{out}");
        assert_eq!(out, format!("a=1&session={MASK}&Api%5FKey={MASK}&b=2"));
    }

    #[test]
    fn redact_body_masks_bearer_in_free_text() {
        let out = redact_body(&format!("ok. Authorization: Bearer {SECRET} fin"));
        assert_eq!(out, format!("ok. Authorization: {MASK} fin"));
    }

    #[test]
    fn redact_body_masks_jwt_in_free_text_and_json_values() {
        let text = redact_body(&format!("<p>{JWT}</p>"));
        assert_eq!(text, format!("<p>{MASK}</p>"));
        let json = redact_body(&format!(r#"{{"data":"{JWT}"}}"#));
        assert!(!json.contains("eyJ"), "{json}");
    }

    #[test]
    fn redact_body_masks_aws_access_key() {
        let out = redact_body(&format!("id {AKIA} y {AKIA}X no, AKIASHORT"));
        assert_eq!(out, format!("id {MASK} y {AKIA}X no, AKIASHORT"));
    }

    #[test]
    fn redact_body_masks_private_key_block() {
        let out = redact_body(&format!(
            "antes
{PEM}
despues"
        ));
        assert_eq!(
            out,
            format!(
                "antes
{MASK}
despues"
            )
        );
        let json = redact_body(&format!(r#"{{"k":"{PEM}"}}"#));
        assert!(!json.contains("MIIEow"), "{json}");
    }

    #[test]
    fn redact_body_private_key_without_end_is_cut_to_end() {
        let out = redact_body(
            "x -----BEGIN PRIVATE KEY-----
MIIE",
        );
        assert_eq!(out, format!("x {MASK}"));
    }

    #[test]
    fn redact_body_keeps_harmless_text_and_unicode() {
        let body = "Bearer corto, eyJ sin puntos, año ñ AKIA";
        assert_eq!(redact_body(body), body);
    }
}
