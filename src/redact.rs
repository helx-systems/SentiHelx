//! Redacción de secretos en tránsito (TRD §3, G2.2) y saneo de control ANSI (G4.2).

use serde_json::Value;
use std::iter::Peekable;
use std::str::Chars;

const MASK: &str = "[REDACTED]";
const PATTERNS: [&str; 14] = [
    "token",
    "session",
    "key",
    "secret",
    "auth",
    "cookie",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "jwt",
    "credential",
    "signature",
    "sessid",
];
/// Palabras que solo cuentan como segmento entero (`bypass`, `compass` no).
const SEGMENTS: [&str; 3] = ["pass", "otp", "passcode"];
/// Claves de `clave=valor` en texto libre: lista estricta, sin subcadenas.
const KV_KEYS: [&str; 12] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "api_key",
    "apikey",
    "jwt",
];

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
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|seg| SEGMENTS.contains(&seg))
}

/// En pares de URL, `code` (nombre exacto) también es sensible.
fn is_url_sensitive(name: &str) -> bool {
    is_sensitive(name) || pct_decode(name).eq_ignore_ascii_case("code")
}

pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let value = if k.eq_ignore_ascii_case("access-control-allow-credentials") {
                v.clone()
            } else if is_sensitive(k) {
                MASK.to_string()
            } else {
                mask_secrets(v)
            };
            (k.clone(), value)
        })
        .collect()
}

pub fn redact_query(url: &str) -> String {
    redact_urls(url)
}

fn is_url_end(c: u8) -> bool {
    c.is_ascii_whitespace() || b">\"',".contains(&c)
}

/// Enmascara en todo el texto el userinfo (`u:p@host`), los pares de cada query (`?`) y los
/// pares de cada fragmento (`#`, solo si tiene `=`). Una ruta que no es URL queda intacta.
pub fn redact_urls(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        let url_start = b[i..].starts_with(b"//")
            && (i == 0 || b[i - 1] == b':' || is_url_end(b[i - 1]) || b[i - 1] == b'(');
        if url_start {
            let auth = &b[i + 2..];
            let n = run(auth, |c| !is_url_end(c) && !b"/?#".contains(&c));
            if let Some(at) = auth[..n].iter().rposition(|&c| c == b'@') {
                out.push_str(&text[last..i + 2]);
                out.push_str(MASK);
                last = i + 2 + at;
            }
            i += 2 + n;
        } else if b[i] == b'?' || b[i] == b'#' {
            let stop = |c: u8| is_url_end(c) || (b[i] == b'?' && c == b'#');
            let n = run(&b[i + 1..], |c| !stop(c));
            let seg = &text[i + 1..i + 1 + n];
            if b[i] == b'?' || seg.contains('=') {
                out.push_str(&text[last..=i]);
                match seg.split_once('?').filter(|_| b[i] == b'#') {
                    Some((route, pairs)) => {
                        out.push_str(&format!("{route}?{}", mask_url_pairs(pairs)));
                    }
                    None => out.push_str(&mask_url_pairs(seg)),
                }
                last = i + 1 + n;
            }
            i += 1 + n;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}

fn mask_url_pairs(pairs: &str) -> String {
    pairs
        .split_inclusive(['&', ';'])
        .map(|piece| {
            let (pair, sep) = piece.split_at(piece.trim_end_matches(['&', ';']).len());
            match pair.split_once('=') {
                Some((k, _)) if is_url_sensitive(k) => format!("{k}={MASK}{sep}"),
                _ => piece.to_string(),
            }
        })
        .collect()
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

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Base64 estándar con relleno; `None` si no es válido.
fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.chunks(4) {
        let vals: Vec<u32> = chunk.iter().map_while(|&c| b64_val(c)).collect();
        if vals.len() < 2 {
            return None;
        }
        let acc = vals.iter().fold(0, |a, v| a << 6 | v) << (6 * (4 - vals.len()));
        out.extend((0..vals.len() - 1).map(|k| (acc >> (16 - 8 * k)) as u8));
    }
    Some(out)
}

/// `Basic <b64>`: base64 de >= 8 caracteres, múltiplo de 4, que decodifica a UTF-8 sin controles
/// con `:` (usuario:clave). Devuelve el largo de `Basic ` + el tramo.
fn basic_len(b: &[u8]) -> Option<usize> {
    if b.len() < 6 || !b[..6].eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let rest = &b[6..];
    let n = run(rest, |c| b64_val(c).is_some());
    let pad = run(&rest[n..], |c| c == b'=').min(2);
    let total = n + pad;
    let dec = b64_decode(&rest[..total]).filter(|_| total >= 8 && total % 4 == 0)?;
    let ok = std::str::from_utf8(&dec)
        .is_ok_and(|t| t.contains(':') && !t.chars().any(char::is_control));
    ok.then_some(6 + total)
}

/// Largo del secreto que empieza en `b[0]`, si hay un patrón de alta confianza.
fn secret_len(b: &[u8]) -> Option<usize> {
    if let Some(n) = basic_len(b) {
        return Some(n);
    }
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

/// Patrones que conservan su etiqueta: `cookie:`/`set-cookie:` al inicio de línea (resto de la línea) y
/// `clave=valor` de `KV_KEYS`. Devuelve (bytes que se conservan, fin del tramo a enmascarar).
fn labeled(b: &[u8], before: &[u8]) -> Option<(usize, usize)> {
    let prev = before.last().copied();
    if prev.is_some_and(|p| p.is_ascii_alphanumeric()) {
        return None;
    }
    let label = [&b"set-cookie:"[..], b"cookie:"]
        .into_iter()
        .find(|l| b.len() > l.len() && b[..l.len()].eq_ignore_ascii_case(l));
    if let Some(label) = label {
        // Solo al inicio de línea (espacios opcionales antes).
        let blanks = before
            .iter()
            .rev()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        if before.len() > blanks && !matches!(before[before.len() - blanks - 1], b'\n' | b'\r') {
            return None;
        }
        let keep = label.len() + run(&b[label.len()..], |c| c == b' ' || c == b'\t');
        let end = keep + run(&b[keep..], |c| c != b'\n' && c != b'\r');
        return (end > keep).then_some((keep, end));
    }
    if prev.is_some_and(|p| p == b'_' || p == b'-') {
        return None;
    }
    let key = KV_KEYS.iter().find(|k| {
        b.len() > k.len() && b[..k.len()].eq_ignore_ascii_case(k.as_bytes()) && b[k.len()] == b'='
    })?;
    let mut keep = key.len() + 1;
    if matches!(b.get(keep), Some(b'"' | b'\'')) {
        keep += 1;
    }
    let end = keep
        + run(&b[keep..], |c| {
            !c.is_ascii_whitespace() && !b"&;,\"'".contains(&c)
        });
    (end > keep).then_some((keep, end))
}

/// Reemplaza por `[REDACTED]` `Bearer <token>`, `Basic <b64>`, JWT (`eyJ..`), `AKIA` + 16 y
/// bloques `-----BEGIN ... PRIVATE KEY-----`; y el valor de `cookie:` y de `clave=valor`
/// (lista `KV_KEYS`). Matchers manuales, sin la crate `regex`.
fn mask_secrets(text: &str) -> String {
    let text = &redact_urls(text);
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        // `-`/`_` no abren un JWT: evita re-recorrer el mismo tramo base64url en cada `eyJ`.
        let jwt_blocked = i > 0 && matches!(b[i - 1], b'-' | b'_') && b[i..].starts_with(b"eyJ");
        let boundary = (i == 0 || !b[i - 1].is_ascii_alphanumeric()) && !jwt_blocked;
        if let Some(n) = boundary.then(|| secret_len(&b[i..])).flatten() {
            out.push_str(&text[last..i]);
            out.push_str(MASK);
            i += n;
            last = i;
        } else if let Some((keep, end)) = labeled(&b[i..], &b[..i]) {
            out.push_str(&text[last..i + keep]);
            out.push_str(MASK);
            i += end;
            last = i;
        } else {
            i += 1;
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
        let body = "texto plano sin claves: x=1";
        assert_eq!(redact_body(body), body);
    }

    #[test]
    fn redact_urls_masks_userinfo_including_user() {
        assert_eq!(
            redact_urls("fetch https://user:pw@host.test/a?x=1 ok"),
            format!("fetch https://{MASK}@host.test/a?x=1 ok")
        );
        assert_eq!(redact_urls("//u:p@h.test/x"), format!("//{MASK}@h.test/x"));
    }

    #[test]
    fn redact_urls_scans_every_query_in_the_text() {
        assert_eq!(
            redact_urls("Link: <https://a.test/p?x=1>, <https://b.test/q?code=S3&page=2>"),
            format!("Link: <https://a.test/p?x=1>, <https://b.test/q?code={MASK}&page=2>")
        );
    }

    #[test]
    fn redact_urls_masks_fragment_pairs_only_when_it_has_equals() {
        assert_eq!(
            redact_urls("https://a.test/cb#access_token=S&state=1"),
            format!("https://a.test/cb#access_token={MASK}&state=1")
        );
        assert_eq!(
            redact_urls("https://a.test/doc#seccion-2"),
            "https://a.test/doc#seccion-2"
        );
    }

    #[test]
    fn redact_urls_code_is_exact_name_only_in_url_pairs() {
        assert_eq!(
            redact_urls("https://a.test/cb?code=SECRET&country_code=CO"),
            format!("https://a.test/cb?code={MASK}&country_code=CO")
        );
        assert_eq!(redact_body(r#"{"code":404}"#), r#"{"code":404}"#);
        assert_eq!(
            redact_query("https://a.test/?code=S"),
            format!("https://a.test/?code={MASK}")
        );
    }

    #[test]
    fn redact_headers_scrubs_urls_and_free_text_in_values() {
        let headers = vec![
            (
                "Location".to_string(),
                "https://a.test/cb?code=S3&x=1".to_string(),
            ),
            (
                "Link".to_string(),
                "<https://u:p@a.test/n?x=1>; rel=next".to_string(),
            ),
            ("X-Debug".to_string(), "Basic dXNlcjpwYXNz".to_string()),
        ];
        let out = redact_headers(&headers);
        assert_eq!(out[0].1, format!("https://a.test/cb?code={MASK}&x=1"));
        assert_eq!(out[1].1, format!("<https://{MASK}@a.test/n?x=1>; rel=next"));
        assert_eq!(out[2].1, MASK);
    }

    #[test]
    fn redact_headers_exempts_allow_credentials_only() {
        let headers = vec![
            (
                "Access-Control-Allow-Credentials".to_string(),
                "true".to_string(),
            ),
            ("X-Credential".to_string(), "abc".to_string()),
        ];
        let out = redact_headers(&headers);
        assert_eq!(out[0].1, "true");
        assert_eq!(out[1].1, MASK);
    }

    #[test]
    fn is_sensitive_new_substring_patterns() {
        let q = "https://a.test/?password=x&passwd=x&passphrase=x&pwd=x&jwt=x&credential=x&signature=x&sessid=x";
        let m = MASK;
        assert_eq!(
            redact_query(q),
            format!("https://a.test/?password={m}&passwd={m}&passphrase={m}&pwd={m}&jwt={m}&credential={m}&signature={m}&sessid={m}")
        );
    }

    #[test]
    fn is_sensitive_whole_segments_pass_otp_passcode() {
        let m = MASK;
        assert_eq!(
            redact_query("https://a.test/?pass=1&otp=2&passcode=3&user_pass=4&X-OTP=5"),
            format!("https://a.test/?pass={m}&otp={m}&passcode={m}&user_pass={m}&X-OTP={m}")
        );
        let ok = "https://a.test/?bypass=1&passenger=2&compass=3&hotpot=4&footprint=5";
        assert_eq!(redact_query(ok), ok);
    }

    #[test]
    fn mask_secrets_basic_decoded_with_colon() {
        assert_eq!(
            redact_body("error: Basic dXNlcjpwYXNz"),
            format!("error: {MASK}")
        );
        assert_eq!(
            redact_body("x Basic dXNlcjpwYXNzd29yZA== y"),
            format!("x {MASK} y")
        );
    }

    #[test]
    fn mask_secrets_cookie_lines() {
        assert_eq!(
            redact_body("HTTP/1.1 200\nSet-Cookie: sid=abc; Path=/\nX: y"),
            format!("HTTP/1.1 200\nSet-Cookie: {MASK}\nX: y")
        );
        assert_eq!(redact_body("cookie: a=1; b=2"), format!("cookie: {MASK}"));
    }

    #[test]
    fn mask_secrets_strict_key_value_list() {
        assert_eq!(
            redact_body("hola token=abc fin"),
            format!("hola token={MASK} fin")
        );
        assert_eq!(
            redact_body("id 1 api_key=KEY;ok y password='hunter2'&x=1"),
            format!("id 1 api_key={MASK};ok y password='{MASK}'&x=1")
        );
        assert_eq!(
            redact_body("a my_token=abc x-token=abc"),
            "a my_token=abc x-token=abc"
        );
    }

    #[test]
    fn redact_keeps_innocent_text() {
        let body = "Basic information bypass=1 author=ann var session=getSession(); country_code=CO /users/@me";
        assert_eq!(redact_body(body), body);
        assert_eq!(redact_urls(body), body);
        assert_eq!(redact_urls("/users/@me"), "/users/@me");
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

    #[test]
    fn redact_urls_masks_pairs_after_question_mark_in_hash_route() {
        assert_eq!(
            redact_urls("https://a.test/#/cb?code=S&x=1"),
            format!("https://a.test/#/cb?code={MASK}&x=1")
        );
        let headers = vec![(
            "Location".to_string(),
            "https://a.test/#/cb?code=S".to_string(),
        )];
        assert_eq!(
            redact_headers(&headers)[0].1,
            format!("https://a.test/#/cb?code={MASK}")
        );
    }

    #[test]
    fn mask_secrets_cookie_only_at_line_start() {
        let js = "var o={cookie:document.cookie,a:1};function f(){}";
        assert_eq!(redact_body(js), js);
        let html = "<p>Politica de cookie: usamos cookies</p><script>alert(1)</script>";
        assert_eq!(redact_body(html), html);
        assert_eq!(
            redact_body("ok\n  Set-Cookie: sid=S; Path=/\nfin"),
            format!("ok\n  Set-Cookie: {MASK}\nfin")
        );
    }

    #[test]
    fn mask_secrets_jwt_candidate_scan_is_linear() {
        for unit in ["-eyJ", "_eyJ"] {
            let text = unit.repeat(65536);
            let t = std::time::Instant::now();
            assert_eq!(redact_body(&text), text);
            assert!(t.elapsed().as_secs_f64() < 1.0, "{:?}", t.elapsed());
        }
    }

    #[test]
    fn mask_secrets_applies_url_rules_in_bodies() {
        assert_eq!(
            redact_body("postgres://admin:S@db:5432/x"),
            format!("postgres://{MASK}@db:5432/x")
        );
        assert_eq!(
            redact_body(r#"{"db":"postgres://admin:S@db/x"}"#),
            format!(r#"{{"db":"postgres://{MASK}@db/x"}}"#)
        );
        assert_eq!(
            redact_body("ver https://a.test/r?session_id=S&page=1"),
            format!("ver https://a.test/r?session_id={MASK}&page=1")
        );
        assert_eq!(
            redact_body(r#"<a href="https://a.test/cb?code=S">"#),
            format!(r#"<a href="https://a.test/cb?code={MASK}">"#)
        );
    }

    #[test]
    fn redact_urls_semicolon_separates_pairs() {
        assert_eq!(
            redact_urls("https://a.test/p?x=1;session_id=S"),
            format!("https://a.test/p?x=1;session_id={MASK}")
        );
        assert_eq!(
            redact_urls("<https://a.test/p?x=1;code=S&y=2>; rel=next"),
            format!("<https://a.test/p?x=1;code={MASK}&y=2>; rel=next")
        );
    }

    #[test]
    fn mask_secrets_basic_accepts_utf8_credentials() {
        assert_eq!(redact_body("Basic YW5hOmNvbnRyYXNlw7Fh"), MASK);
    }
}
