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
    let masked: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if is_sensitive(k) => format!("{k}={MASK}"),
            _ => pair.to_string(),
        })
        .collect();
    format!("{base}?{}", masked.join("&"))
}

pub fn redact_body(body: &str) -> String {
    match serde_json::from_str::<Value>(body) {
        Ok(mut value) => {
            mask_json(&mut value);
            value.to_string()
        }
        // No es JSON: el texto no tiene claves que enmascarar.
        Err(_) => body.to_string(),
    }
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
}
