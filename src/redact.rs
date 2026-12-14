//! Redacción de secretos en tránsito (TRD §3, G2.2) y saneo de control ANSI (G4.2).

use serde_json::Value;
use std::iter::Peekable;
use std::str::Chars;

pub(crate) const MASK: &str = "[REDACTED]";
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
const KV_KEYS: [&str; 13] = [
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
    "session_id",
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
            let k_clean = strip_ansi_keeping_cr(k);
            let v_clean = strip_ansi_keeping_cr(v);
            let value = if k_clean.eq_ignore_ascii_case("access-control-allow-credentials") {
                // El nombre contiene `credential`: se exime del enmascarado por nombre, no del valor.
                mask_secrets(&v_clean)
            } else if k_clean.eq_ignore_ascii_case("set-cookie") {
                mask_set_cookie(&v_clean)
            } else if is_sensitive(&k_clean) {
                MASK.to_string()
            } else {
                mask_secrets(&v_clean)
            };
            (k.clone(), value)
        })
        .collect()
}

/// Nombre de cookie válido (token RFC 6265 sin `=`); otro nombre se enmascara entero (fail-closed).
pub(crate) fn is_cookie_name(n: &str) -> bool {
    !n.is_empty()
        && n.bytes()
            .all(|c| c.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&c))
}

/// Valor de atributo de vocabulario cerrado (el único que sale en claro).
fn attr_value_ok(attr: &str, v: &str) -> bool {
    match attr {
        "samesite" => ["strict", "lax", "none"]
            .iter()
            .any(|x| v.eq_ignore_ascii_case(x)),
        "priority" => ["low", "medium", "high"]
            .iter()
            .any(|x| v.eq_ignore_ascii_case(x)),
        "max-age" => {
            let d = v.strip_prefix('-').unwrap_or(v);
            !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())
        }
        _ => false,
    }
}

/// `Set-Cookie` con nombre y atributos de vocabulario cerrado en claro; todo lo demás (valor de la
/// cookie, `Path`/`Domain`/`Expires`, segmentos desconocidos) sale como `[REDACTED]`.
/// Parte por `;` sin tratar comillas ni comas, como el navegador: un segmento raro se enmascara.
fn mask_set_cookie(v: &str) -> String {
    let mut parts = v.split(';').map(str::trim);
    let first = match parts.next().and_then(|s| s.split_once('=')) {
        Some((name, _)) if is_cookie_name(name.trim()) => format!("{}={MASK}", name.trim()),
        _ => MASK.to_string(),
    };
    let rest = parts
        .filter(|s| !s.is_empty())
        .map(|seg| match seg.split_once('=') {
            None if ["secure", "httponly", "partitioned"]
                .iter()
                .any(|f| seg.eq_ignore_ascii_case(f)) =>
            {
                seg.to_string()
            }
            Some((k, val)) => {
                let attr = k.trim().to_ascii_lowercase();
                // RFC 6265 §5.2.5-5.2.6: el navegador ignora el valor de un flag; sale solo el nombre.
                if ["secure", "httponly", "partitioned"].contains(&attr.as_str()) {
                    k.trim().to_string()
                } else if ["path", "domain", "expires"].contains(&attr.as_str()) {
                    format!("{}={MASK}", k.trim())
                } else if attr_value_ok(&attr, val.trim()) {
                    format!("{}={}", k.trim(), val.trim())
                } else {
                    MASK.to_string()
                }
            }
            None => MASK.to_string(),
        });
    let out = std::iter::once(first)
        .chain(rest)
        .collect::<Vec<_>>()
        .join("; ");
    scan_secrets(&out)
}

fn is_url_end(c: u8) -> bool {
    c.is_ascii_whitespace() || b">\"',".contains(&c)
}

/// Cuántas veces se vuelve a escanear el valor de un par como URL (`?next=/cb?code=S`).
/// ponytail: tope fijo; más allá del tercer nivel el valor pasa tal cual (o se desbordaría la pila
/// con una entrada hostil). Mejora: iterar con una pila explícita.
const MAX_URL_NESTING: usize = 3;

/// Enmascara en todo el texto el userinfo (`u:p@host`), los pares de cada query (`?`) y los
/// pares de cada fragmento (`#`, solo si tiene `=`), también dentro del valor de un par. Una ruta
/// que no es URL queda intacta.
pub fn redact_urls(text: &str) -> String {
    let clean = strip_ansi_keeping_cr(text);
    redact_urls_at(&clean, 0)
}

fn redact_urls_at(text: &str, depth: usize) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    while i < b.len() {
        let url_start = b[i..].starts_with(b"//")
            && (i == 0
                || b[i - 1] == b':'
                || is_url_end(b[i - 1])
                || matches!(b[i - 1], b'(' | b'=' | b'<'));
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
                // Un prefijo con `=` no es ruta: son pares (`#code=S1&x=1?y=2`).
                match seg
                    .split_once('?')
                    .filter(|(route, _)| b[i] == b'#' && !route.contains('='))
                {
                    Some((route, pairs)) => {
                        out.push_str(&format!("{route}?{}", mask_url_pairs(pairs, depth)));
                    }
                    None => out.push_str(&mask_url_pairs(seg, depth)),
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

fn mask_url_pairs(pairs: &str, depth: usize) -> String {
    pairs
        .split_inclusive(['&', ';'])
        .map(|piece| {
            let (pair, sep) = piece.split_at(piece.trim_end_matches(['&', ';']).len());
            match pair.split_once('=') {
                Some((k, _)) if is_url_sensitive(k) => format!("{k}={MASK}{sep}"),
                Some((k, v)) if depth < MAX_URL_NESTING => {
                    // Una URL anidada codificada (`next=https%3A%2F%2F..%3Fcode%3DS`) o un secreto
                    // codificado dentro del valor: el valor entero sale enmascarado.
                    let decoded = pct_decode(v);
                    if decoded != v
                        && (redact_urls_at(&decoded, depth + 1) != decoded
                            || scan_secrets(&decoded) != decoded)
                    {
                        format!("{k}={MASK}{sep}")
                    } else {
                        format!("{k}={}{sep}", redact_urls_at(v, depth + 1))
                    }
                }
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
    if let Ok(mut value) = serde_json::from_str::<Value>(body) {
        mask_json(&mut value);
        return value.to_string();
    }
    let clean = strip_ansi_keeping_cr(body);
    if let Ok(mut value) = serde_json::from_str::<Value>(&clean) {
        mask_json(&mut value);
        return value.to_string();
    }
    if looks_form_encoded(&clean) {
        mask_secrets(&mask_pairs(clean.trim()))
    } else {
        mask_secrets(&clean)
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
    if b.len() < 6 || !b[..5].eq_ignore_ascii_case(b"basic") || !matches!(b[5], b' ' | b'\t') {
        return None;
    }
    let ws = 5 + run(&b[5..], |c| c == b' ' || c == b'\t');
    let rest = &b[ws..];
    let n = run(rest, |c| b64_val(c).is_some());
    let pad = run(&rest[n..], |c| c == b'=').min(2);
    let total = n + pad;
    let dec = b64_decode(&rest[..total]).filter(|_| total >= 8 && total % 4 == 0)?;
    let ok = std::str::from_utf8(&dec)
        .is_ok_and(|t| t.contains(':') && !t.chars().any(char::is_control));
    ok.then_some(ws + total)
}

/// Solo las dos claves de RFC 1421, no un `Clave: valor` genérico (evita tragarse cabeceras HTTP o prosa).
fn is_rfc1421_header(t: &[u8]) -> bool {
    // Sin `-----`: un marcador BEGIN dentro de una línea saltada se reescanearía todo el resto (O(N^2)).
    !t.windows(5).any(|w| w == b"-----")
        && [b"proc-type:".as_slice(), b"dek-info:"]
            .iter()
            .any(|k| t.len() >= k.len() && t[..k.len()].eq_ignore_ascii_case(k))
}

/// Largo del tramo que sigue a la cabecera PEM: el resto vacío de su línea y las líneas de base64 sin
/// espacios (sin incluir el salto final). Las líneas en blanco se saltan sin sumarse, así que las finales
/// no entran en la máscara; una línea `-----...` o con texto no base64 corta, para no tragarse el body.
/// Las cabeceras RFC 1421 del PEM legado (`Proc-Type:`, `DEK-Info:`) se saltan igual que las líneas en
/// blanco; si no sigue material, quedan visibles (no son secretas).
fn pem_material_len(b: &[u8]) -> usize {
    let (mut end, mut pos) = (0, 0);
    for (n, line) in b.split(|&c| c == b'\n').enumerate() {
        let t = line.trim_ascii();
        if n > 0 && (t.is_empty() || is_rfc1421_header(t)) {
            // En blanco o cabecera RFC 1421 tras la cabecera PEM: se salta sin avanzar `end`.
            pos += line.len() + 1;
            continue;
        }
        let material = if n == 0 {
            t.is_empty()
        } else {
            !t.is_empty()
                && !t.starts_with(b"-----")
                && t.iter().all(|&c| b64_val(c).is_some() || c == b'=')
        };
        if !material {
            break;
        }
        pos += line.len() + 1;
        end = pos - 1;
    }
    end
}

/// Largo del secreto que empieza en `b[0]`, si hay un patrón de alta confianza.
fn secret_len(b: &[u8]) -> Option<usize> {
    if let Some(n) = basic_len(b) {
        return Some(n);
    }
    if b.len() >= 7 && b[..6].eq_ignore_ascii_case(b"bearer") && matches!(b[6], b' ' | b'\t') {
        let ws = 6 + run(&b[6..], |c| c == b' ' || c == b'\t');
        let n = run(&b[ws..], |c| is_b64url(c) || b"._~+/=".contains(&c));
        return (n >= 8).then_some(ws + n);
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
    if b.starts_with(b"AKIA") || b.starts_with(b"ASIA") {
        let n = run(&b[4..], |c| c.is_ascii_uppercase() || c.is_ascii_digit());
        return (n == 16).then_some(20);
    }
    if b.starts_with(b"-----BEGIN ") {
        const TAIL: &[u8] = b"PRIVATE KEY-----";
        let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
        let head = find(&b[11..b.len().min(11 + 40)], TAIL)?;
        let body = 11 + head + TAIL.len();
        // ponytail: el cierre se busca en 16 KiB (una RSA-8192 en PEM pesa ~6,5 KiB); sin tope, N cabeceras
        // seguidas costaban O(N^2). Más allá cae a la rama sin cierre, que sigue enmascarando el material.
        // Las cabeceras `Proc-Type:`/`DEK-Info:` del PEM legado se saltan en `pem_material_len`.
        if let Some(end) = find(&b[body..b.len().min(body + 16 * 1024)], b"-----END ") {
            // Cierre correcto: `-----END <TIPO> PRIVATE KEY-----`, con el tipo acotado como en la cabecera.
            let after = body + end + 9;
            let kind = run(&b[after..b.len().min(after + 40)], |c| {
                c.is_ascii_uppercase() || c == b' '
            });
            if b[after..after + kind].ends_with(b"PRIVATE KEY")
                && b[after + kind..].starts_with(b"-----")
            {
                return Some(after + kind + 5);
            }
        }
        // Sin cierre correcto: la cabecera y las líneas de material base64 que la siguen.
        return Some(body + pem_material_len(&b[body..]));
    }
    None
}

/// Coincidencia de una clave de `KV_KEYS`, con o sin comillas simples/dobles.
/// Devuelve el largo consumido por la clave y sus comillas.
fn match_kv_key(b: &[u8], prev: Option<u8>) -> Option<usize> {
    if prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == b'_' || p == b'-') {
        return None;
    }
    for &key in &KV_KEYS {
        let kb = key.as_bytes();
        // Caso con comilla: "clave" o 'clave'
        if (b.starts_with(b"\"") || b.starts_with(b"'")) && b.len() >= kb.len() + 2 {
            let q = b[0];
            if b[1..1 + kb.len()].eq_ignore_ascii_case(kb) && b[1 + kb.len()] == q {
                return Some(1 + kb.len() + 1);
            }
        }
        // Caso sin comilla: clave (requiere límite de palabra)
        if b.len() >= kb.len() && b[..kb.len()].eq_ignore_ascii_case(kb) {
            let next = b.get(kb.len()).copied();
            if next.is_none_or(|c| !c.is_ascii_alphanumeric() && c != b'_' && c != b'-') {
                return Some(kb.len());
            }
        }
    }
    None
}

/// Patrones que conservan su etiqueta: `cookie:`/`set-cookie:` al inicio de línea (resto de la línea) y
/// `clave=valor` o `"clave": "valor"` de `KV_KEYS`. Devuelve (bytes que se conservan, fin del tramo a enmascarar).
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

    let key_len = match_kv_key(b, prev)?;
    let mut cursor = key_len;
    cursor += run(&b[cursor..], |c| c == b' ' || c == b'\t');
    if cursor >= b.len() || (b[cursor] != b'=' && b[cursor] != b':') {
        return None;
    }
    let sep = b[cursor];
    cursor += 1;
    if sep == b':' {
        cursor += run(&b[cursor..], |c| c == b' ' || c == b'\t');
    } else {
        let blanks = run(&b[cursor..], |c| c == b' ' || c == b'\t');
        if blanks > 0 && !matches!(b.get(cursor + blanks), Some(b'"' | b'\'')) {
            return None;
        }
        cursor += blanks;
    }
    if cursor >= b.len() {
        return None;
    }

    let mut keep = cursor;
    let quote = match b.get(keep) {
        Some(&q @ (b'"' | b'\'')) => {
            keep += 1;
            Some(q)
        }
        _ => None,
    };

    let start = keep;
    let end = if let Some(q) = quote {
        // Con comilla: consumir hasta la comilla de cierre homóloga o fin de línea (\n, \r),
        // respetando escapes como `\"`. Si la comilla no cierra antes del fin de línea,
        // enmascara toda la línea para no dejar bytes del secreto en claro.
        let rest = &b[start..];
        let mut idx = 0;
        while idx < rest.len() {
            let c = rest[idx];
            if c == b'\n' || c == b'\r' {
                break;
            }
            if c == b'\\' && idx + 1 < rest.len() && !matches!(rest[idx + 1], b'\n' | b'\r') {
                idx += 2;
                continue;
            }
            if c == q {
                break;
            }
            idx += 1;
        }
        let val = &rest[..idx];
        if val.iter().all(|&c| c == b' ' || c == b'\t') {
            return None;
        }
        start + idx
    } else {
        // Sin comilla: hasta whitespace, fin de línea o delimitadores &;,"'
        let rest = &b[start..];
        let len = run(rest, |c| {
            !c.is_ascii_whitespace() && !b"&;,\"'".contains(&c)
        });
        start + len
    };

    (end > start).then_some((keep, end))
}

/// Reemplaza por `[REDACTED]` `Bearer <token>`, `Basic <b64>`, JWT (`eyJ..`), `AKIA` + 16 y
/// bloques `-----BEGIN ... PRIVATE KEY-----`; y el valor de `cookie:` y de `clave=valor`
/// (lista `KV_KEYS`). Matchers manuales, sin la crate `regex`.
pub(crate) fn mask_secrets(text: &str) -> String {
    scan_secrets(&redact_urls(text))
}

/// `mask_secrets` without the URL pass: `mask_url_pairs` already ran it inside its own nesting
/// budget, and restarting it there made nested `next=` values cost 2^depth.
fn scan_secrets(text: &str) -> String {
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
            if text[i..i + keep]
                .get(..11)
                .is_some_and(|l| l.eq_ignore_ascii_case("set-cookie:"))
            {
                out.push_str(&mask_set_cookie(&text[i + keep..i + end]));
            } else {
                out.push_str(MASK);
            }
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
                let clean_key = strip_ansi_keeping_cr(key);
                if is_sensitive(&clean_key) {
                    *val = Value::String(MASK.to_string());
                } else {
                    mask_json(val);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask_json),
        Value::String(text) => {
            let clean = strip_ansi_keeping_cr(text);
            *text = mask_secrets(&clean);
        }
        _ => {}
    }
}

pub fn strip_ansi(s: &str) -> String {
    strip_ansi_inner(s, false)
}

fn strip_ansi_keeping_cr(s: &str) -> String {
    strip_ansi_inner(s, true)
}

fn strip_ansi_inner(s: &str, keep_cr: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => skip_escape(&mut it),
            '\u{9b}' => skip_csi(&mut it),
            '\n' | '\t' => out.push(c),
            '\r' if keep_cr => out.push(c),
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

    fn sc(v: &str) -> String {
        redact_headers(&[("Set-Cookie".to_string(), v.to_string())])
            .remove(0)
            .1
    }

    #[test]
    fn set_cookie_keeps_name_and_closed_vocabulary() {
        assert_eq!(
            sc("sid=SECRETO; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=60; Priority=High; Partitioned"),
            format!("sid={MASK}; Path={MASK}; HttpOnly; Secure; SameSite=Lax; Max-Age=60; Priority=High; Partitioned")
        );
        assert_eq!(
            sc("a=1; samesite=STRICT; httponly"),
            format!("a={MASK}; samesite=STRICT; httponly")
        );
        assert_eq!(sc("sid"), MASK);
        assert_eq!(sc("=x; Secure"), format!("{MASK}; Secure"));
    }

    #[test]
    fn set_cookie_flag_with_value_keeps_only_the_name() {
        let out = mask_set_cookie("a=1; HttpOnly=SECRETO; Secure=SECRETO; Partitioned=SECRETO");
        assert_eq!(out, format!("a={MASK}; HttpOnly; Secure; Partitioned"));
    }

    #[test]
    fn set_cookie_canaries_never_leak() {
        for (raw, canary) in [
            ("a=SECRETO; Path=/", "SECRETO"),
            ("a;b=SECRETO", "SECRETO"),
            ("a=1; x\"y;z\"SECRETO", "SECRETO"),
            ("a=b=SECRETO", "SECRETO"),
            ("a=\"SECRETO; Secure", "SECRETO"),
            ("a=1; b=SECRETO; HttpOnly", "SECRETO"),
            ("a=1; HttpOnly=SECRETO", "SECRETO"),
            ("a=1; Secure=SECRETO", "SECRETO"),
            ("a=1; SECRETO-HttpOnly", "SECRETO"),
            ("a=1; Path=/, b=SECRETO", "SECRETO"),
            (
                "a=1; Expires=Thu, 01 Jan 2030 00:00:00 GMT, b=SECRETO",
                "SECRETO",
            ),
            ("a=1; Path=/reset/SECRETO", "SECRETO"),
            ("a=1; Domain=SECRETO.test", "SECRETO"),
            ("a=1; SameSite=Lax, b=SECRETO", "SECRETO"),
            ("a=1; Max-Age=60SECRETO", "SECRETO"),
            ("a=1; Priority=SECRETO", "SECRETO"),
            ("a b=SECRETO", "SECRETO"),
            ("a=1, b=SECRETO; Secure", "SECRETO"),
        ] {
            assert!(!sc(raw).contains(canary), "header {raw:?} -> {}", sc(raw));
            let body = redact_body(&format!(
                "HTTP/1.1 200
Set-Cookie: {raw}
fin"
            ));
            assert!(!body.contains(canary), "body {raw:?} -> {body}");
        }
    }

    #[test]
    fn set_cookie_final_secret_scan_masks_a_jwt_shaped_name() {
        // El nombre pasa la regla de token RFC; solo el scan final lo reconoce como JWT.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
        assert!(!sc(&format!("{jwt}=x; Secure")).contains("eyJzdWIi"));
        let body = redact_body(&format!(
            "x
Set-Cookie: {jwt}=x; Secure
y"
        ));
        assert!(!body.contains("eyJzdWIi"), "{body}");
    }

    #[test]
    fn set_cookie_in_body_keeps_attributes_and_request_cookie_stays_masked() {
        assert_eq!(
            redact_body(
                "x
set-cookie: s=1; HttpOnly; SameSite=None
y"
            ),
            format!(
                "x
set-cookie: s={MASK}; HttpOnly; SameSite=None
y"
            )
        );
        assert_eq!(
            redact_body("cookie: s=1; HttpOnly"),
            format!("cookie: {MASK}")
        );
        assert_eq!(
            redact_headers(&[("Cookie".to_string(), "s=1; HttpOnly".to_string())])[0].1,
            MASK
        );
    }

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
        let expected: Vec<(String, String)> = [
            ("Authorization", MASK),
            ("Cookie", MASK),
            ("Set-Cookie", "sid=[REDACTED]; Path=[REDACTED]"),
            ("X-Api-Key", MASK),
            ("Content-Type", "application/json"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(out, expected);
    }

    #[test]
    fn redact_query_masks_session_param_and_keeps_others() {
        let out = redact_urls(&format!("https://t.test/a?session_id={SECRET}&page=2"));
        assert_eq!(out, format!("https://t.test/a?session_id={MASK}&page=2"));
    }

    #[test]
    fn redact_query_is_case_insensitive() {
        let out = redact_urls(&format!("https://t.test/a?ApiKey={SECRET}"));
        assert_eq!(out, format!("https://t.test/a?ApiKey={MASK}"));
    }

    #[test]
    fn redact_body_masks_nested_json_keys() {
        let body = format!(
            r#"{{"user":{{"name":"ana","Access_Token":"{SECRET}"}},"items":[{{"client_secret":"{SECRET}"}}],"ok":true}}"#
        );
        let out = redact_body(&body);
        assert_eq!(
            out,
            format!(
                r#"{{"items":[{{"client_secret":"{MASK}"}}],"ok":true,"user":{{"Access_Token":"{MASK}","name":"ana"}}}}"#
            )
        );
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
            redact_urls("https://a.test/?code=S"),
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
            redact_urls(q),
            format!("https://a.test/?password={m}&passwd={m}&passphrase={m}&pwd={m}&jwt={m}&credential={m}&signature={m}&sessid={m}")
        );
    }

    #[test]
    fn is_sensitive_whole_segments_pass_otp_passcode() {
        let m = MASK;
        assert_eq!(
            redact_urls("https://a.test/?pass=1&otp=2&passcode=3&user_pass=4&X-OTP=5"),
            format!("https://a.test/?pass={m}&otp={m}&passcode={m}&user_pass={m}&X-OTP={m}")
        );
        let ok = "https://a.test/?bypass=1&passenger=2&compass=3&hotpot=4&footprint=5";
        assert_eq!(redact_urls(ok), ok);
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
            format!("HTTP/1.1 200\nSet-Cookie: sid={MASK}; Path={MASK}\nX: y")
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
        let out = redact_urls("http://x/?sess%69on=SECRETO&a=1");
        assert_eq!(out, format!("http://x/?sess%69on={MASK}&a=1"));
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
        assert_eq!(json, format!(r#"{{"data":"{MASK}"}}"#));
    }

    #[test]
    fn redact_body_masks_aws_access_key() {
        let out = redact_body(&format!("id {AKIA} y {AKIA}X no, AKIASHORT"));
        assert_eq!(out, format!("id {MASK} y {AKIA}X no, AKIASHORT"));
        const ASIA: &str = "ASIATEXAMPLEKEY12345";
        let out_asia = redact_body(&format!("token {ASIA} y {ASIA}X no"));
        assert_eq!(out_asia, format!("token {MASK} y {ASIA}X no"));
    }

    #[test]
    fn redact_body_masks_yaml_colon_and_quotes_with_spaces() {
        assert_eq!(
            redact_body("password: \"secret with spaces\" fin"),
            format!("password: \"{MASK}\" fin")
        );
        assert_eq!(
            redact_body("session_id: my_session_value\nuser: ana"),
            format!("session_id: {MASK}\nuser: ana")
        );
        assert_eq!(
            mask_secrets("{\"session_id\": \"val_123\", \"api_key\": \"key with spaces\"}"),
            format!("{{\"session_id\": \"{MASK}\", \"api_key\": \"{MASK}\"}}")
        );
        assert_eq!(
            redact_body("data: password='hello world 123'&other=1"),
            format!("data: password='{MASK}'&other=1")
        );
        // Comillas escapadas dentro del valor:
        assert_eq!(
            mask_secrets(r#"{"password": "pa\"ss word", "next": 1}"#),
            format!(r#"{{"password": "{MASK}", "next": 1}}"#)
        );
        // Negativos de límite de palabra en texto libre:
        assert_eq!(redact_body("campo mypassword=123"), "campo mypassword=123");
        assert_eq!(redact_body("xpassword: 123"), "xpassword: 123");
    }

    #[test]
    fn redact_body_handles_long_and_unclosed_quotes_without_leaks() {
        // Secreto largo con comilla cerrada: todo el secreto queda enmascarado
        let long_secret = format!("info: password=\"{}\" fin", "X".repeat(1000));
        let redacted = redact_body(&long_secret);
        assert_eq!(redacted, format!("info: password=\"{MASK}\" fin"));
        assert!(!redacted.contains('X'));

        // Secreto sin comilla de cierre en una línea: se enmascara hasta el fin de línea
        let unclosed = format!("info: password=\"{}\nnext_line=ok", "B".repeat(1000));
        let redacted_unclosed = redact_body(&unclosed);
        assert_eq!(
            redacted_unclosed,
            format!("info: password=\"{MASK}\nnext_line=ok")
        );
        assert!(!redacted_unclosed.contains('B'));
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
        assert_eq!(json, format!(r#"{{"k":"{MASK}"}}"#));
    }

    #[test]
    fn redact_body_private_key_without_end_masks_only_the_key_material() {
        let out = redact_body(
            "x -----BEGIN PRIVATE KEY-----
MIIE",
        );
        assert_eq!(out, format!("x {MASK}"));
        let out = redact_body(
            "x -----BEGIN PRIVATE KEY-----
MIIE
despues de la clave",
        );
        assert_eq!(out, format!("x {MASK}\ndespues de la clave"));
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
    fn redact_urls_masks_pairs_in_hash_prefix_before_question_mark() {
        let out = redact_urls("https://a.test/#code=S1&x=1?y=2");
        assert!(!out.contains("S1"), "{out}");
        assert!(out.contains("x="), "{out}");
    }

    #[test]
    fn redact_headers_masks_secret_value_of_allow_credentials() {
        let headers = vec![
            (
                "Access-Control-Allow-Credentials".to_string(),
                "Bearer abcdefghijklmnop1234".to_string(),
            ),
            (
                "Access-Control-Allow-Credentials".to_string(),
                "true".to_string(),
            ),
        ];
        let out = redact_headers(&headers);
        assert!(!out[0].1.contains("abcdefghijklmnop1234"), "{}", out[0].1);
        assert_eq!(out[1].1, "true");
    }

    #[test]
    fn redact_urls_masks_percent_encoded_nested_url_with_secret() {
        let out = redact_urls("/login?next=https%3A%2F%2Fh.test%2Fcb%3Fcode%3DSECRETO1");
        assert!(!out.contains("SECRETO1"), "{out}");
        assert_eq!(redact_urls("/login?next=%2Fhome"), "/login?next=%2Fhome");
    }

    #[test]
    fn mask_secrets_cookie_only_at_line_start() {
        let js = "var o={cookie:document.cookie,a:1};function f(){}";
        assert_eq!(redact_body(js), js);
        let html = "<p>Politica de cookie: usamos cookies</p><script>alert(1)</script>";
        assert_eq!(redact_body(html), html);
        assert_eq!(
            redact_body("ok\n  Set-Cookie: sid=S; Path=/\nfin"),
            format!("ok\n  Set-Cookie: sid={MASK}; Path={MASK}\nfin")
        );
    }

    #[test]
    fn mask_secrets_jwt_candidate_scan_is_linear() {
        for unit in ["-eyJ", "_eyJ"] {
            let text = unit.repeat(65536);
            assert_eq!(within(move || redact_body(&text)), unit.repeat(65536));
        }
    }

    #[test]
    fn redact_urls_nested_harmless_next_stays_bounded() {
        // Each layer percent-encodes the previous one; mask_secrets used to restart the URL
        // nesting budget at 0, so the work doubled per layer.
        let enc = |s: &str| -> String {
            s.bytes()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        (c as char).to_string()
                    } else {
                        format!("%{c:02X}")
                    }
                })
                .collect()
        };
        let mut v = "home".to_string();
        for _ in 0..22 {
            v = format!("/p?next={}", enc(&v));
        }
        let start = std::time::Instant::now();
        let out = redact_urls(&v);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(out, v);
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

    /// Corre `f` en un hilo: un bucle infinito se vuelve fallo del test en vez de colgar la suite.
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("la redacción no terminó en 10 s")
    }

    #[test]
    fn pct_decode_decodifica_solo_secuencias_completas() {
        assert_eq!(pct_decode("sess%69on"), "session");
        assert_eq!(pct_decode("%41"), "A");
        assert_eq!(pct_decode("abcdef%41"), "abcdefA");
        assert_eq!(pct_decode("a%4"), "a%4");
        assert_eq!(pct_decode("%"), "%");
        assert_eq!(pct_decode("100%"), "100%");
        assert_eq!(pct_decode("%zz1"), "%zz1");
    }

    #[test]
    fn redact_urls_userinfo_solo_tras_un_inicio_de_url() {
        assert_eq!(
            redact_urls("go //u:p@h.test/x"),
            format!("go //{MASK}@h.test/x")
        );
        assert_eq!(
            redact_urls("see(//u:p@h.test/x)"),
            format!("see(//{MASK}@h.test/x)")
        );
        assert_eq!(
            redact_urls(r#"href="//u:p@h.test/x""#),
            format!(r#"href="//{MASK}@h.test/x""#)
        );
        assert_eq!(redact_urls("a//u:p@h.test/x"), "a//u:p@h.test/x");
        assert_eq!(redact_urls("x/y//u:p@h"), "x/y//u:p@h");
    }

    #[test]
    fn redact_urls_la_query_termina_en_el_fragmento_que_sigue() {
        assert_eq!(
            redact_urls("https://a.test/p?x=1#access_token=S"),
            format!("https://a.test/p?x=1#access_token={MASK}")
        );
        assert_eq!(
            redact_urls("https://a.test/cb?code=S#sec"),
            format!("https://a.test/cb?code={MASK}#sec")
        );
    }

    #[test]
    fn redact_urls_recorre_valores_anidados_de_la_query() {
        // #24: el valor de un par es otra URL; se vuelve a escanear.
        assert_eq!(
            redact_urls("https://app/cb?next=https://u:p@h/x"),
            format!("https://app/cb?next=https://{MASK}@h/x")
        );
        assert_eq!(
            redact_urls("https://app/cb?next=/cb?code=SECRETO123"),
            format!("https://app/cb?next=/cb?code={MASK}")
        );
        assert_eq!(
            redact_urls("https://app/cb?next=/cb?code=SECRETO123&page=2"),
            format!("https://app/cb?next=/cb?code={MASK}&page=2")
        );
        assert_eq!(
            redact_urls("/login?next=https://u:S@b.test/&x=1"),
            format!("/login?next=https://{MASK}@b.test/&x=1")
        );
        // Un valor sin URL queda intacto.
        assert_eq!(
            redact_urls("https://app/cb?next=/home&x=1"),
            "https://app/cb?next=/home&x=1"
        );
    }

    #[test]
    fn redact_urls_el_anidamiento_tiene_tope_y_no_desborda_la_pila() {
        let text = format!("https://a.test/?{}", "a=?".repeat(100_000));
        let expected = text.clone();
        assert_eq!(within(move || redact_urls(&text)), expected);
        // Dentro del tope sí se enmascara.
        assert_eq!(
            redact_urls("https://a.test/?a=?b=?c=?code=S"),
            format!("https://a.test/?a=?b=?c=?code={MASK}")
        );
    }

    #[test]
    fn redact_urls_no_se_cuelga_con_entradas_ordinarias() {
        for text in ["", "abc", "?", "#", "?a=1", "x?code=S", "//u:p@h", "a#b=c"] {
            let _ = within(move || redact_urls(text));
        }
    }

    #[test]
    fn mask_secrets_no_se_cuelga_con_entradas_ordinarias() {
        for text in [
            "hola",
            "Bearer abcdefghij",
            "token=abcdef",
            "cookie: a=1",
            "Basic YTpiY2Rl",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln",
            "AKIAIOSFODNN7EXAMPLE",
            "-----BEGIN PRIVATE KEY-----\nMIIE",
        ] {
            let _ = within(move || mask_secrets(text));
        }
    }

    #[test]
    fn redact_body_form_requiere_valores_sin_espacios() {
        // Un valor con espacio no es form-encoded: cae al texto libre, que solo conoce `KV_KEYS`.
        assert_eq!(redact_body("a=1&session=x y"), "a=1&session=x y");
        assert_eq!(redact_body("a=1&session=xy"), format!("a=1&session={MASK}"));
    }

    #[test]
    fn basic_enmascara_desde_8_caracteres_multiplo_de_4_con_dos_puntos() {
        for (raw, masked) in [
            ("Basic YTpiY2Rl", true),
            ("BASIC YTpiY2Rl", true),
            ("Basic YTpiY2R", false),
            ("Basic YTpi", false),
            ("Basic YTpiY2RlZg", false),
            ("Basic YWJjZGVm", false),
            ("Basic YToBYmNk", false),
            ("Basic ", false),
            // Un solo carácter base64 por grupo no decodifica.
            ("Basic YTpiY", false),
        ] {
            let expected = if masked { MASK } else { raw };
            assert_eq!(redact_body(raw), expected, "{raw}");
        }
    }

    #[test]
    fn basic_decodifica_todos_los_simbolos_del_alfabeto_base64() {
        // Dígito, `+` y `/` en el tramo: sin ellos el decodificado pierde el `:` y no se enmascara.
        for raw in [
            "Basic QjphQXh6",
            "Basic OkI+Q0N4YTp+",
            "Basic eHo/OmN6ejl6",
            "Basic YWE+YTo/",
        ] {
            assert_eq!(redact_body(raw), MASK, "{raw}");
        }
    }

    #[test]
    fn bearer_exige_8_caracteres() {
        assert_eq!(redact_body("Bearer abcdefg"), "Bearer abcdefg");
        assert_eq!(redact_body("Bearer abcdefgh"), MASK);
        assert_eq!(redact_body("bearer abcdefgh."), MASK);
        assert_eq!(redact_body("zBearer abcdefghij"), "zBearer abcdefghij");
        assert_eq!(redact_body("Bearer"), "Bearer");
    }

    #[test]
    fn jwt_exige_tres_tramos_y_un_limite_antes() {
        assert_eq!(redact_body(&format!("a {JWT} b")), format!("a {MASK} b"));
        assert_eq!(
            redact_body("eyJhbGciOiJIUzI1NiJ9..c2ln"),
            "eyJhbGciOiJIUzI1NiJ9..c2ln"
        );
        assert_eq!(
            redact_body("eyJhbGciOiJIUzI1NiJ9.eyJzdWI"),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWI"
        );
        // Tras `-` o `_` no abre un JWT (evita el recorrido cuadrático): comportamiento declarado.
        assert_eq!(redact_body(&format!("a-{JWT}")), format!("a-{JWT}"));
        assert_eq!(redact_body(&format!("a_{JWT}")), format!("a_{JWT}"));
        assert_eq!(redact_body(&format!("x{JWT}")), format!("x{JWT}"));
    }

    #[test]
    fn clave_valor_en_texto_libre_enmascara_cada_clave_de_la_lista() {
        for key in [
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
        ] {
            assert_eq!(
                redact_body(&format!("x {key}=V4lor9 y")),
                format!("x {key}={MASK} y"),
                "{key}"
            );
            assert_eq!(
                redact_body(&format!("x {}=V4lor9", key.to_ascii_uppercase())),
                format!("x {}={MASK}", key.to_ascii_uppercase()),
                "{key} en mayúsculas"
            );
        }
    }

    #[test]
    fn clave_valor_sin_valor_o_sin_igual_queda_intacto_y_no_entra_en_panico() {
        for text in [
            "pwd",
            "x password",
            "x token=",
            "x token= y",
            "x token=&x=1",
            "cookie:",
            "cookie:\nfin",
            "Set-Cookie: \nfin",
        ] {
            assert_eq!(redact_body(text), text, "{text:?}");
        }
    }

    #[test]
    fn clave_valor_con_comillas_y_espacio_inicial_dentro_de_ellas() {
        // #25: el espacio inicial dentro de la comilla no esquiva la redacción.
        assert_eq!(
            redact_body(r#"token=" abcdefgh1234""#),
            format!(r#"token="{MASK}""#)
        );
        assert_eq!(
            redact_body("password=' S' fin"),
            format!("password='{MASK}' fin")
        );
        assert_eq!(
            redact_body(r#"x token="abc" y"#),
            format!(r#"x token="{MASK}" y"#)
        );
        assert_eq!(
            redact_body(r#"{"token": " abcdefgh1234"}"#),
            format!(r#"{{"token":"{MASK}"}}"#)
        );
        assert_eq!(
            redact_body("password=\"	S\" fin"),
            format!("password=\"{MASK}\" fin")
        );
        // Sin comilla, el espacio sigue cortando el valor.
        assert_eq!(redact_body("token= abc"), "token= abc");
        // Solo espacios dentro de la comilla: no hay valor.
        assert_eq!(redact_body(r#"token="  ""#), r#"token="  ""#);
    }

    #[test]
    fn json_con_clave_sensible_enmascara_cualquier_tipo_de_valor() {
        for value in ["123", "true", "null", "[1,2]", r#"{"a":1}"#, r#""x""#] {
            assert_eq!(
                redact_body(&format!(r#"{{"token":{value}}}"#)),
                format!(r#"{{"token":"{MASK}"}}"#),
                "{value}"
            );
        }
    }

    #[test]
    fn pem_cabeceras_repetidas_sin_cierre_no_son_cuadraticas() {
        // 256 KiB de cabeceras: sin tope en la búsqueda del cierre, cada una recorre todo el resto.
        let unit = "-----BEGIN PRIVATE KEY-----
";
        let n = 256 * 1024 / unit.len();
        let text = unit.repeat(n);
        let out = within(move || redact_body(&text));
        assert_eq!(
            out,
            format!(
                "{MASK}
"
            )
            .repeat(n)
        );
    }

    #[test]
    fn pem_con_cierre_dentro_del_tope_se_enmascara_completa() {
        let line = "A".repeat(64);
        let body = format!(
            "{line}
"
        )
        .repeat(100); // ~6,5 KiB, como una RSA-8192
        let text = format!(
            "-----BEGIN PRIVATE KEY-----
{body}-----END PRIVATE KEY-----
resto"
        );
        assert_eq!(
            redact_body(&text),
            format!(
                "{MASK}
resto"
            )
        );
    }

    #[test]
    fn pem_linea_en_blanco_tras_la_cabecera_no_interrumpe_el_material_sin_cierre() {
        let l = ["A".repeat(64), "B".repeat(64), "C".repeat(64)];
        let text = format!(
            "-----BEGIN PRIVATE KEY-----\n\n{}\n{}\n{}\n\ntexto normal",
            l[0], l[1], l[2]
        );
        assert_eq!(redact_body(&text), format!("{MASK}\n\ntexto normal"));
    }

    #[test]
    fn pem_material_tras_linea_en_blanco_con_cierre_fuera_del_tope_no_se_filtra() {
        let material = format!("{}\n{}\n{}", "A".repeat(64), "B".repeat(64), "C".repeat(64));
        let pad = "   \n".repeat(5000); // ~20 KiB: el END queda fuera de la ventana
        let text = format!(
            "-----BEGIN PRIVATE KEY-----\n\n{material}\n{pad}-----END PRIVATE KEY-----\nresto"
        );
        assert_eq!(
            redact_body(&text),
            format!("{MASK}\n{pad}-----END PRIVATE KEY-----\nresto")
        );
    }

    const PEM_LEGADO: &str = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n";

    fn material_pem() -> String {
        format!("{}\n{}\n{}", "A".repeat(64), "B".repeat(64), "C".repeat(64))
    }

    #[test]
    fn pem_legado_con_cabeceras_rfc1421_sin_cierre_no_filtra_el_material() {
        let text = format!("{PEM_LEGADO}{}\n\ntexto normal", material_pem());
        assert_eq!(redact_body(&text), format!("{MASK}\n\ntexto normal"));
    }

    #[test]
    fn pem_legado_con_cabeceras_rfc1421_y_cierre_fuera_del_tope_no_filtra_el_material() {
        let pad = "   \n".repeat(5000); // ~20 KiB: el END queda fuera de la ventana
        let text = format!(
            "{PEM_LEGADO}{}\n{pad}-----END RSA PRIVATE KEY-----\nresto",
            material_pem()
        );
        assert_eq!(
            redact_body(&text),
            format!("{MASK}\n{pad}-----END RSA PRIVATE KEY-----\nresto")
        );
    }

    #[test]
    fn pem_proc_type_seguido_de_prosa_no_enmascara_la_prosa() {
        assert_eq!(
            redact_body(
                "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nEsto es prosa normal.\n"
            ),
            format!("{MASK}\nProc-Type: 4,ENCRYPTED\nEsto es prosa normal.\n")
        );
    }

    #[test]
    fn pem_otra_cabecera_con_forma_clave_valor_sigue_cortando() {
        let m = "A".repeat(64);
        assert_eq!(
            redact_body(&format!(
                "-----BEGIN PRIVATE KEY-----\nContent-Type: text/html\n{m}\n"
            )),
            format!("{MASK}\nContent-Type: text/html\n{m}\n")
        );
    }

    /// ~256 KiB: cabecera PEM y N líneas `<clave> -----BEGIN ...` sin material ni cierre.
    fn marcadores_en_cabeceras_rfc1421(clave: &str) -> (String, String) {
        let unit = format!("{clave} -----BEGIN PRIVATE KEY-----\n");
        let n = 256 * 1024 / unit.len();
        let input = format!("-----BEGIN PRIVATE KEY-----\n{}", unit.repeat(n));
        let expected = format!("{MASK}\n{}", format!("{clave} {MASK}\n").repeat(n));
        (input, expected)
    }

    #[test]
    fn pem_proc_type_con_marcador_begin_en_su_valor_no_es_cuadratico() {
        let (input, expected) = marcadores_en_cabeceras_rfc1421("Proc-Type:");
        assert_eq!(within(move || redact_body(&input)), expected);
    }

    #[test]
    fn pem_dek_info_con_marcador_begin_en_su_valor_no_es_cuadratico() {
        let (input, expected) = marcadores_en_cabeceras_rfc1421("DEK-Info:");
        assert_eq!(within(move || redact_body(&input)), expected);
    }

    #[test]
    fn pem_prosa_tras_linea_en_blanco_no_se_enmascara() {
        assert_eq!(
            redact_body("-----BEGIN PRIVATE KEY-----\n\nEsto es prosa normal.\n"),
            format!("{MASK}\n\nEsto es prosa normal.\n")
        );
    }

    #[test]
    fn pem_con_cierre_mas_alla_del_tope_enmascara_el_material() {
        let line = "A".repeat(64);
        let body = format!(
            "{line}
"
        )
        .repeat(300); // ~19 KiB, más que el tope de 16 KiB
        let text = format!(
            "-----BEGIN PRIVATE KEY-----
{body}-----END PRIVATE KEY-----
resto"
        );
        assert_eq!(
            redact_body(&text),
            format!(
                "{MASK}
-----END PRIVATE KEY-----
resto"
            )
        );
    }

    #[test]
    fn pem_con_cierre_correcto_enmascara_hasta_el_end_y_deja_el_texto_posterior() {
        assert_eq!(
            redact_body(
                "k: -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\ntexto posterior"
            ),
            format!("k: {MASK}\ntexto posterior")
        );
        assert_eq!(
            redact_body(
                "-----BEGIN EC PRIVATE KEY-----\r\nMIIE\r\n-----END EC PRIVATE KEY-----\r\nresto"
            ),
            format!("{MASK}\r\nresto")
        );
        // Dos bloques: cada uno hasta su propio cierre.
        assert_eq!(
            redact_body("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\nmedio\n-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\nfin"),
            format!("{MASK}\nmedio\n{MASK}\nfin")
        );
    }

    #[test]
    fn pem_con_end_de_otro_tipo_no_se_traga_el_resto_del_body() {
        assert_eq!(
            redact_body("-----BEGIN PRIVATE KEY-----\nMIIE\nabc=\n-----END CERTIFICATE-----\nresto PRIVATE KEY----- fin"),
            format!("{MASK}\n-----END CERTIFICATE-----\nresto PRIVATE KEY----- fin")
        );
    }

    #[test]
    fn pem_sin_cierre_enmascara_cabecera_y_material_base64_pero_no_el_texto_que_sigue() {
        assert_eq!(
            redact_body("-----BEGIN PRIVATE KEY-----\nMIIE\nabc=\nluego un texto normal"),
            format!("{MASK}\nluego un texto normal")
        );
        // Resto de la línea de cabecera que no es vacío: solo se enmascara la cabecera.
        assert_eq!(
            redact_body("-----BEGIN PRIVATE KEY----- foo\nMIIE"),
            format!("{MASK} foo\nMIIE")
        );
        // Una línea en blanco tras la cabecera no interrumpe el material (PEM legado y relleno).
        assert_eq!(redact_body("-----BEGIN PRIVATE KEY-----\n\nMIIE"), MASK);
    }

    #[test]
    fn pem_el_tipo_de_la_cabecera_y_del_cierre_tienen_largo_acotado() {
        let label24 = "A".repeat(23) + " ";
        let label25 = "A".repeat(24) + " ";
        assert_eq!(
            redact_body(&format!("-----BEGIN {label24}PRIVATE KEY-----\nMIIE")),
            MASK
        );
        let intact = format!("-----BEGIN {label25}PRIVATE KEY-----\nMIIE");
        assert_eq!(redact_body(&intact), intact);
        // Cierre con tipo demasiado largo: no cuenta como cierre correcto.
        let long_end = format!(
            "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END {}PRIVATE KEY-----\nresto",
            "B".repeat(45)
        );
        assert_eq!(
            redact_body(&long_end),
            format!("{MASK}\n-----END {}PRIVATE KEY-----\nresto", "B".repeat(45))
        );
    }

    #[test]
    fn strip_ansi_quita_c1_csi_secuencias_de_intermedios_y_cadenas_de_control() {
        assert_eq!(strip_ansi("a\u{9b}31mb"), "ab");
        assert_eq!(strip_ansi("a\u{1b}(Bb"), "ab");
        assert_eq!(strip_ansi("a\u{1b}Pdatos;mas\u{1b}\\b"), "ab");
        assert_eq!(strip_ansi("a\u{1b}Xdatos\u{7}b"), "ab");
        assert_eq!(strip_ansi("a\u{1b}_apc\u{9c}b"), "ab");
        assert_eq!(strip_ansi("a\u{1b}[1;31mb"), "ab");
        // Cadena sin terminador: se descarta hasta el final.
        assert_eq!(strip_ansi("a\u{1b}Pxyz"), "a");
    }

    #[test]
    fn redact_body_handles_ansi_and_c1_inside_json_keys_and_values() {
        let c1_key = "{\"api\u{009b}31m_key\":\"mi_secreto_json\"}";
        let out_key = redact_body(c1_key);
        assert!(!out_key.contains("mi_secreto_json"), "{out_key}");
        assert!(out_key.contains(MASK), "{out_key}");

        let ansi_val = "{\"msg\":\"Bearer \\u001b[31mabcdefgh123456\"}";
        let out_val = redact_body(ansi_val);
        assert!(!out_val.contains("abcdefgh123456"), "{out_val}");

        let prefixed = "\u{1b}[31m{\"api_key\":\"prefijo_secreto\"}\u{1b}[0m";
        let out_prefixed = redact_body(prefixed);
        assert!(!out_prefixed.contains("prefijo_secreto"), "{out_prefixed}");
    }

    #[test]
    fn redact_urls_and_headers_strip_ansi_before_masking() {
        let url_out =
            redact_urls("https://u\u{1b}[31mser:mi_pass\u{1b}[0m@t.test/p?to\u{1b}[31mken=mi_tok");
        assert!(!url_out.contains("mi_pass"), "{url_out}");
        assert!(!url_out.contains("mi_tok"), "{url_out}");

        let hdr_out = redact_headers(&[(
            "Au\u{1b}[31mthorization".into(),
            "Be\u{1b}[31marer abcdefgh1234".into(),
        )]);
        assert_eq!(hdr_out[0].1, MASK);
    }

    #[test]
    fn redact_body_masks_multiple_spaces_and_tabs_after_basic_and_bearer() {
        assert!(!redact_body("Authorization: Basic  dXNlcjpwYXNz").contains("dXNlcjpwYXNz"));
        assert!(!redact_body("Bearer  abcdefgh1234").contains("abcdefgh1234"));
        assert!(!redact_body("Bearer\tabcdefgh1234").contains("abcdefgh1234"));
    }

    #[test]
    fn redact_urls_supports_equals_and_angle_bracket_boundaries() {
        assert!(!redact_urls("src=//u:secreto@host/p").contains("secreto"));
        assert!(!redact_urls("<//u:secreto@host/p>").contains("secreto"));
    }

    #[test]
    fn redact_urls_masks_decoded_secret_inside_query_value() {
        let out = redact_urls("https://a.test/?next=Bearer%20abcdefgh1234");
        assert!(!out.contains("abcdefgh1234"), "{out}");
    }

    #[test]
    fn redact_body_labeled_stops_at_backslash_before_newline() {
        let out = redact_body("password=\"secreto123\\\npublic=libre");
        assert!(!out.contains("secreto123"), "{out}");
        assert!(out.contains("public=libre"), "{out}");
    }
}
