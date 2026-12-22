//! In-transit secret redaction and ANSI control sanitizing.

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
/// Words that only count as a whole segment (`bypass`, `compass` do not).
const SEGMENTS: [&str; 3] = ["pass", "otp", "passcode"];
/// Keys of `key=value` in free text: strict list, no substrings.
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

/// Decodes `%XX` so that `sess%69on` does not dodge the pattern.
pub(crate) fn pct_decode(s: &str) -> String {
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

/// In URL pairs, `code` (exact name) is also sensitive.
fn is_url_sensitive(name: &str) -> bool {
    let decoded = pct_decode(name);
    // `sig` is the signature of an Azure SAS URL.
    is_sensitive(name)
        || decoded.eq_ignore_ascii_case("code")
        || decoded.eq_ignore_ascii_case("sig")
}

pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let k_clean = strip_ansi_keeping_cr(k);
            let v_clean = strip_ansi_keeping_cr(v);
            let value = if k_clean.eq_ignore_ascii_case("access-control-allow-credentials") {
                // The name contains `credential`: exempt from masking by name, not by value.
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

/// Valid cookie name (RFC 6265 token without `=`); any other name is masked whole (fail-closed).
pub(crate) fn is_cookie_name(n: &str) -> bool {
    !n.is_empty()
        && n.bytes()
            .all(|c| c.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&c))
}

/// Closed-vocabulary attribute value (the only one that comes out in clear).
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

/// `Set-Cookie` with name and closed-vocabulary attributes in clear; everything else (cookie
/// value, `Path`/`Domain`/`Expires`, unknown segments) comes out as `[REDACTED]`.
/// Splits on `;` without handling quotes or commas, like the browser: an odd segment is masked.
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
                // RFC 6265 5.2.5-5.2.6: the browser ignores a flag's value; only the name comes out.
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

/// How many times the value of a pair is rescanned as a URL (`?next=/cb?code=S`).
/// ponytail: fixed cap; beyond the third level the value passes as is (otherwise the stack would
/// overflow on hostile input). Improvement: iterate with an explicit stack.
const MAX_URL_NESTING: usize = 3;

/// Masks across the whole text the userinfo (`u:p@host`), the pairs of each query (`?`) and the
/// pairs of each fragment (`#`, only if it has `=`), also inside a pair's value. A path
/// that is not a URL is left intact.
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
            // A comma does not end the authority: a password may contain one.
            let n = run(auth, |c| {
                c == b',' || (!is_url_end(c) && !b"/?#".contains(&c))
            });
            if let Some(at) = auth[..n].iter().rposition(|&c| c == b'@') {
                out.push_str(&text[last..i + 2]);
                out.push_str(MASK);
                last = i + 2 + at;
            }
            i += 2 + n;
        } else if b[i] == b'?' || b[i] == b'#' {
            let stop = |c: u8| is_url_end(c) || (b[i] == b'?' && c == b'#');
            let mut n = run(&b[i + 1..], |c| !stop(c));
            // A comma ends a segment (lists of URLs), except inside a sensitive value.
            let mut sensitive = ends_sensitive(&text[i + 1..i + 1 + n]).unwrap_or(false);
            while sensitive && b.get(i + 1 + n) == Some(&b',') {
                let start = i + 2 + n;
                let more = run(&b[start..], |c| !stop(c));
                sensitive = ends_sensitive(&text[start..start + more]).unwrap_or(true);
                n += 1 + more;
            }
            let seg = &text[i + 1..i + 1 + n];
            if b[i] == b'?' || seg.contains('=') {
                out.push_str(&text[last..=i]);
                // A prefix with `=` is not a path: they are pairs (`#code=S1&x=1?y=2`).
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

/// Whether the last pair that starts in `chunk` has a sensitive name; `None` if no pair starts in it.
fn ends_sensitive(chunk: &str) -> Option<bool> {
    let (before, last) = match chunk.rsplit_once(['&', ';', '?']) {
        Some((_, last)) => (true, last),
        None => (false, chunk),
    };
    match last.split_once('=') {
        Some((k, _)) => Some(is_url_sensitive(k)),
        None => before.then_some(false),
    }
}

fn mask_url_pairs(pairs: &str, depth: usize) -> String {
    pairs
        .split_inclusive(['&', ';'])
        .map(|piece| {
            let (pair, sep) = piece.split_at(piece.trim_end_matches(['&', ';']).len());
            match pair.split_once('=') {
                Some((k, _)) if is_url_sensitive(k) => format!("{k}={MASK}{sep}"),
                Some((k, v)) if depth < MAX_URL_NESTING => {
                    // An encoded nested URL (`next=https%3A%2F%2F..%3Fcode%3DS`) or a secret
                    // encoded inside the value: the whole value comes out masked.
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

/// Masks `key=value` pairs separated by `&` when the key is sensitive.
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

/// Masking for a check id (catalog or baseline file): also `name=value` pairs under any sensitive name.
pub(crate) fn mask_id(id: &str) -> String {
    mask_secrets(&mask_pairs(id))
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// Length of the leading run of `b` that satisfies `pred`.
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

/// Standard base64 with padding; `None` if not valid.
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

/// `Basic <b64>`: base64 of >= 8 characters, multiple of 4, that decodes to UTF-8 without controls
/// containing `:` (user:password). Returns the length of `Basic ` + the run.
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

/// Only the two RFC 1421 keys, not a generic `Key: value` (avoids swallowing HTTP headers or prose).
fn is_rfc1421_header(t: &[u8]) -> bool {
    // Without `-----`: a BEGIN marker inside a skipped line would rescan the whole rest (O(N^2)).
    !t.windows(5).any(|w| w == b"-----")
        && [b"proc-type:".as_slice(), b"dek-info:"]
            .iter()
            .any(|k| t.len() >= k.len() && t[..k.len()].eq_ignore_ascii_case(k))
}

/// Length of the run that follows the PEM header: the empty rest of its line and the base64 lines without
/// spaces (not including the final newline). Blank lines are skipped without being counted, so trailing ones
/// stay out of the mask; a `-----...` line or one with non-base64 text stops it, so as not to swallow the body.
/// The RFC 1421 headers of legacy PEM (`Proc-Type:`, `DEK-Info:`) are skipped the same as blank
/// lines; if no material follows, they stay visible (they are not secret).
fn pem_material_len(b: &[u8]) -> usize {
    let (mut end, mut pos) = (0, 0);
    for (n, line) in b.split(|&c| c == b'\n').enumerate() {
        let t = line.trim_ascii();
        if n > 0 && (t.is_empty() || is_rfc1421_header(t)) {
            // Blank or RFC 1421 header after the PEM header: skipped without advancing `end`.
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

/// Vendor tokens that start with a fixed prefix: `(prefix, extra body bytes, minimum body length)`.
/// The body alphabet is ASCII alphanumerics plus the extra bytes. The minimums are conservative floors, not
/// the vendors' formats. There is no maximum: a longer run is masked whole, so no tail stays visible.
/// Prefixes match case-sensitively, as the vendors issue them.
const PREFIXED: &[(&[u8], &[u8], usize)] = &[
    (b"ghp_", b"", 36),
    (b"gho_", b"", 36),
    (b"ghu_", b"", 36),
    (b"ghr_", b"", 36),
    (b"ghs_", b"_.-", 36),
    (b"github_pat_", b"_", 36),
    (b"glpat-", b"_-.", 20),
    (b"xoxb-", b"-", 20),
    (b"xoxp-", b"-", 20),
    (b"xapp-", b"-", 20),
    (b"sk_live_", b"", 24),
    (b"rk_live_", b"", 24),
    (b"sk_test_", b"", 24),
    (b"rk_test_", b"", 24),
    (b"sk_org_live_", b"", 24),
    (b"sk_org_test_", b"", 24),
    (b"sk-ant-", b"_-", 40),
];

/// Length of a `PREFIXED` token at the start of `b`, prefix included. Under the minimum there is no match.
fn prefixed_len(b: &[u8]) -> Option<usize> {
    PREFIXED.iter().find_map(|&(prefix, extra, min)| {
        let body = b.strip_prefix(prefix)?;
        let n = run(body, |c| c.is_ascii_alphanumeric() || extra.contains(&c));
        (n >= min).then_some(prefix.len() + n)
    })
}

/// Length of the secret starting at `b[0]`, if there is a high-confidence pattern.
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
        if b.get(i) != Some(&b'.') {
            return None;
        }
        i += 1;
        let third = run(&b[i..], is_b64url);
        i += third;
        // A JWE has five segments; with direct key agreement the second one is empty.
        let mut segments = 3;
        for _ in 0..2 {
            let n = match b.get(i) {
                Some(b'.') => run(&b[i + 1..], is_b64url),
                _ => 0,
            };
            if n == 0 {
                break;
            }
            i += 1 + n;
            segments += 1;
        }
        return (payload > 0 || segments == 5).then_some(i);
    }
    if b.starts_with(b"AKIA") || b.starts_with(b"ASIA") {
        let n = run(&b[4..], |c| c.is_ascii_uppercase() || c.is_ascii_digit());
        return (n == 16).then_some(20);
    }
    if let Some(n) = prefixed_len(b) {
        return Some(n);
    }
    if b.starts_with(b"-----BEGIN ") {
        const TAIL: &[u8] = b"PRIVATE KEY-----";
        let find = |haystack: &[u8], needle: &[u8]| {
            haystack.windows(needle.len()).position(|w| w == needle)
        };
        let head = find(&b[11..b.len().min(11 + 40)], TAIL)?;
        let body = 11 + head + TAIL.len();
        // ponytail: the closing marker is searched within 16 KiB (an RSA-8192 in PEM weighs ~6.5 KiB); without a cap, N headers
        // in a row cost O(N^2). Beyond it falls to the no-closing branch, which still masks the material.
        // The `Proc-Type:`/`DEK-Info:` headers of legacy PEM are skipped in `pem_material_len`.
        if let Some(end) = find(&b[body..b.len().min(body + 16 * 1024)], b"-----END ") {
            // Correct closing: `-----END <TYPE> PRIVATE KEY-----`, with the type bounded as in the header.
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
        // Without a correct closing: the header and the base64 material lines that follow it.
        return Some(body + pem_material_len(&b[body..]));
    }
    None
}

/// Match of a `KV_KEYS` key, with or without single/double quotes.
/// Returns the length consumed by the key and its quotes.
fn match_kv_key(b: &[u8], prev: Option<u8>) -> Option<usize> {
    if prev.is_some_and(|p| p.is_ascii_alphanumeric() || p == b'_' || p == b'-') {
        return None;
    }
    for &key in &KV_KEYS {
        let kb = key.as_bytes();
        // Quoted case: "key" or 'key'
        if (b.starts_with(b"\"") || b.starts_with(b"'")) && b.len() >= kb.len() + 2 {
            let q = b[0];
            if b[1..1 + kb.len()].eq_ignore_ascii_case(kb) && b[1 + kb.len()] == q {
                return Some(1 + kb.len() + 1);
            }
        }
        // Unquoted case: key (requires a word boundary)
        if b.len() >= kb.len() && b[..kb.len()].eq_ignore_ascii_case(kb) {
            let next = b.get(kb.len()).copied();
            if next.is_none_or(|c| !c.is_ascii_alphanumeric() && c != b'_' && c != b'-') {
                return Some(kb.len());
            }
        }
    }
    None
}

/// Patterns that keep their label: `cookie:`/`set-cookie:` at line start (rest of the line) and
/// `key=value` or `"key": "value"` from `KV_KEYS`. Returns (bytes kept, end of the run to mask).
fn labeled(b: &[u8], before: &[u8]) -> Option<(usize, usize)> {
    let prev = before.last().copied();
    if prev.is_some_and(|p| p.is_ascii_alphanumeric()) {
        return None;
    }
    let label = [&b"set-cookie:"[..], b"cookie:"]
        .into_iter()
        .find(|l| b.len() > l.len() && b[..l.len()].eq_ignore_ascii_case(l));
    if let Some(label) = label {
        // Only at line start (optional spaces before).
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
        // Quoted: consume up to the matching closing quote or end of line (\n, \r),
        // honoring escapes like `\"`. If the quote does not close before the end of line,
        // mask the whole line so no bytes of the secret are left in clear.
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
        // Unquoted: up to whitespace, end of line or the delimiters &;,"'
        let rest = &b[start..];
        let len = run(rest, |c| {
            !c.is_ascii_whitespace() && !b"&;,\"'".contains(&c)
        });
        start + len
    };

    (end > start).then_some((keep, end))
}

/// Replaces with `[REDACTED]`: `Bearer <token>`, `Basic <b64>`, JWT (`eyJ..`), `AKIA` + 16 and
/// `-----BEGIN ... PRIVATE KEY-----` blocks; vendor tokens by prefix (`PREFIXED`): GitHub (`ghp_`,
/// `gho_`, `ghu_`, `ghr_`, `ghs_`, `github_pat_`), GitLab (`glpat-`) and Slack (`xoxb-`, `xoxp-`,
/// `xapp-`), Stripe (`sk_live_`, `rk_live_`, `sk_test_`, `rk_test_`, `sk_org_live_`, `sk_org_test_`)
/// and Anthropic (`sk-ant-`); and the value of `cookie:` and of `key=value` (`KV_KEYS` list). Manual matchers, without
/// the `regex` crate. Best effort: an opaque token without prefix or loose hex/base64 passes intact.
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
        // `-`/`_` do not open a JWT: avoids rescanning the same base64url run at every `eyJ`.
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

/// Removes terminal escapes, control characters, bidi controls and invisible characters.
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
            c if c.is_control() || is_invisible(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Bidi controls and invisible characters: they reorder or hide report text. Same set as the report viewer,
/// plus U+2061-2065.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
    )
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
            // Intermediate ESC (e.g. ESC ( B) followed by a final byte.
            while matches!(it.peek().copied(), Some(' '..='/')) {
                it.next();
            }
            it.next();
        }
    }
}

/// CSI: parameters and intermediates (0x20-0x3F), then a final byte (0x40-0x7E).
fn skip_csi(it: &mut Peekable<Chars<'_>>) {
    while matches!(it.peek().copied(), Some(' '..='?')) {
        it.next();
    }
    if matches!(it.peek().copied(), Some('@'..='~')) {
        it.next();
    }
}

/// OSC, DCS, SOS, PM, APC: ends at BEL, ST (ESC \) or the C1 ST (U+009C).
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
            sc("sid=SECRET; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=60; Priority=High; Partitioned"),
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
        let out = mask_set_cookie("a=1; HttpOnly=SECRET; Secure=SECRET; Partitioned=SECRET");
        assert_eq!(out, format!("a={MASK}; HttpOnly; Secure; Partitioned"));
    }

    #[test]
    fn set_cookie_canaries_never_leak() {
        for (raw, canary) in [
            ("a=SECRET; Path=/", "SECRET"),
            ("a;b=SECRET", "SECRET"),
            ("a=1; x\"y;z\"SECRET", "SECRET"),
            ("a=b=SECRET", "SECRET"),
            ("a=\"SECRET; Secure", "SECRET"),
            ("a=1; b=SECRET; HttpOnly", "SECRET"),
            ("a=1; HttpOnly=SECRET", "SECRET"),
            ("a=1; Secure=SECRET", "SECRET"),
            ("a=1; SECRET-HttpOnly", "SECRET"),
            ("a=1; Path=/, b=SECRET", "SECRET"),
            (
                "a=1; Expires=Thu, 01 Jan 2030 00:00:00 GMT, b=SECRET",
                "SECRET",
            ),
            ("a=1; Path=/reset/SECRET", "SECRET"),
            ("a=1; Domain=SECRET.test", "SECRET"),
            ("a=1; SameSite=Lax, b=SECRET", "SECRET"),
            ("a=1; Max-Age=60SECRET", "SECRET"),
            ("a=1; Priority=SECRET", "SECRET"),
            ("a b=SECRET", "SECRET"),
            ("a=1, b=SECRET; Secure", "SECRET"),
        ] {
            assert!(!sc(raw).contains(canary), "header {raw:?} -> {}", sc(raw));
            let body = mask_secrets(&format!(
                "HTTP/1.1 200
Set-Cookie: {raw}
end"
            ));
            assert!(!body.contains(canary), "body {raw:?} -> {body}");
        }
    }

    #[test]
    fn set_cookie_final_secret_scan_masks_a_jwt_shaped_name() {
        // The name passes the RFC token rule; only the final scan recognizes it as a JWT.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
        assert!(!sc(&format!("{jwt}=x; Secure")).contains("eyJzdWIi"));
        let body = mask_secrets(&format!(
            "x
Set-Cookie: {jwt}=x; Secure
y"
        ));
        assert!(!body.contains("eyJzdWIi"), "{body}");
    }

    #[test]
    fn set_cookie_in_body_keeps_attributes_and_request_cookie_stays_masked() {
        assert_eq!(
            mask_secrets(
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
            mask_secrets("cookie: s=1; HttpOnly"),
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
    fn mask_secrets_passes_non_json_through() {
        let body = "plain text without keys: x=1";
        assert_eq!(mask_secrets(body), body);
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
            redact_urls("https://a.test/doc#section-2"),
            "https://a.test/doc#section-2"
        );
    }

    #[test]
    fn redact_urls_code_is_exact_name_only_in_url_pairs() {
        assert_eq!(
            redact_urls("https://a.test/cb?code=SECRET&country_code=CO"),
            format!("https://a.test/cb?code={MASK}&country_code=CO")
        );
        assert_eq!(mask_secrets(r#"{"code":404}"#), r#"{"code":404}"#);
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
            mask_secrets("error: Basic dXNlcjpwYXNz"),
            format!("error: {MASK}")
        );
        assert_eq!(
            mask_secrets("x Basic dXNlcjpwYXNzd29yZA== y"),
            format!("x {MASK} y")
        );
    }

    #[test]
    fn mask_secrets_cookie_lines() {
        assert_eq!(
            mask_secrets("HTTP/1.1 200\nSet-Cookie: sid=abc; Path=/\nX: y"),
            format!("HTTP/1.1 200\nSet-Cookie: sid={MASK}; Path={MASK}\nX: y")
        );
        assert_eq!(mask_secrets("cookie: a=1; b=2"), format!("cookie: {MASK}"));
    }

    #[test]
    fn mask_secrets_strict_key_value_list() {
        assert_eq!(
            mask_secrets("hello token=abc end"),
            format!("hello token={MASK} end")
        );
        assert_eq!(
            mask_secrets("id 1 api_key=KEY;ok y password='hunter2'&x=1"),
            format!("id 1 api_key={MASK};ok y password='{MASK}'&x=1")
        );
        assert_eq!(
            mask_secrets("a my_token=abc x-token=abc"),
            "a my_token=abc x-token=abc"
        );
    }

    #[test]
    fn redact_keeps_innocent_text() {
        let body = "Basic information bypass=1 author=ann var session=getSession(); country_code=CO /users/@me";
        assert_eq!(mask_secrets(body), body);
        assert_eq!(redact_urls(body), body);
        assert_eq!(redact_urls("/users/@me"), "/users/@me");
    }

    #[test]
    fn strip_ansi_removes_bidi_and_invisible_characters() {
        let hidden = "\u{ad}\u{61c}\u{200b}\u{200f}\u{2028}\u{2029}\u{202a}\u{202e}\u{2060}\u{2069}\u{feff}\u{e0000}\u{e0041}\u{e007f}";
        assert_eq!(strip_ansi(&format!("a{hidden}b é 漢")), "ab é 漢");
        // A secret split by an invisible character is still recognized.
        let split = format!("ghp_\u{200b}{}", "a".repeat(36));
        assert_eq!(mask_secrets(&split), MASK);
    }

    #[test]
    fn jwt_with_an_empty_segment_or_five_segments_is_masked_whole() {
        for token in [
            "eyJhbGciOiJkaXIifQ..aXZpdml2.Y2lwaGVydGV4dA.dGFndGFn",
            "eyJhbGciOiJSU0EifQ.a2V5a2V5.aXZpdml2.Y2lwaGVydGV4dA.dGFndGFn",
        ] {
            assert_eq!(mask_secrets(&format!("a {token} b")), format!("a {MASK} b"));
        }
        // A sentence period is not a segment.
        assert_eq!(
            mask_secrets(&format!("{JWT}. Next")),
            format!("{MASK}. Next")
        );
        assert_eq!(
            mask_secrets("eyJhbGciOiJkaXIifQ.. x"),
            "eyJhbGciOiJkaXIifQ.. x"
        );
    }

    #[test]
    fn a_comma_does_not_cut_a_sensitive_query_or_userinfo_value() {
        let m = MASK;
        assert_eq!(
            redact_urls("https://a.test/?token=abc,REST,more&page=1,2 end"),
            format!("https://a.test/?token={m}&page=1,2 end")
        );
        assert_eq!(
            redact_urls("https://a.test/?a=1&code=abc,REST&token=x,TAIL"),
            format!("https://a.test/?a=1&code={m}&token={m}")
        );
        assert_eq!(
            redact_urls("/cb?next=/x?token=abc,REST"),
            format!("/cb?next=/x?token={m}")
        );
        assert_eq!(
            redact_urls("https://user:ab,REST@a.test/x"),
            format!("https://{m}@a.test/x")
        );
        // A list of URLs stays separate when the last value is not sensitive.
        assert_eq!(
            redact_urls("https://a.test/?x=1,https://b.test/?code=S"),
            format!("https://a.test/?x=1,https://b.test/?code={m}")
        );
    }

    #[test]
    fn azure_sas_signature_is_sensitive_in_urls() {
        assert_eq!(
            redact_urls("https://a.blob.test/c?sv=2024&sig=FAKEVALUE%3D"),
            format!("https://a.blob.test/c?sv=2024&sig={MASK}")
        );
    }

    #[test]
    fn strip_ansi_removes_csi_osc_and_st() {
        let raw = "\u{1b}[31mred\u{1b}[0m \u{1b}]0;title\u{7}ok \u{1b}]8;;http://x\u{1b}\\link\u{1b}]8;;\u{1b}\\";
        assert_eq!(strip_ansi(raw), "red ok link");
    }

    #[test]
    fn strip_ansi_removes_control_chars_but_keeps_newline_and_tab() {
        assert_eq!(strip_ansi("a\u{0}b\u{7}c\n\td\r"), "abc\n\td");
    }

    #[test]
    fn redact_query_decodes_percent_escapes_in_the_name() {
        let out = redact_urls("http://x/?sess%69on=SECRET&a=1");
        assert_eq!(out, format!("http://x/?sess%69on={MASK}&a=1"));
    }

    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
    const AKIA: &str = "AKIAIOSFODNN7EXAMPLE";
    const PEM: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA
abc123
-----END RSA PRIVATE KEY-----";

    #[test]
    fn mask_id_masks_pairs_under_any_sensitive_name() {
        let out = mask_id(&format!("a=1&session={SECRET}&Api%5FKey={SECRET}&b=2"));
        assert_eq!(out, format!("a=1&session={MASK}&Api%5FKey={MASK}&b=2"));
        assert_eq!(mask_id("auth-bypass-admin"), "auth-bypass-admin");
    }

    #[test]
    fn mask_secrets_masks_bearer_in_free_text() {
        let out = mask_secrets(&format!("ok. Authorization: Bearer {SECRET} end"));
        assert_eq!(out, format!("ok. Authorization: {MASK} end"));
    }

    #[test]
    fn mask_secrets_masks_jwt_in_free_text_and_json_values() {
        let text = mask_secrets(&format!("<p>{JWT}</p>"));
        assert_eq!(text, format!("<p>{MASK}</p>"));
        let json = mask_secrets(&format!(r#"{{"data":"{JWT}"}}"#));
        assert_eq!(json, format!(r#"{{"data":"{MASK}"}}"#));
    }

    #[test]
    fn mask_secrets_masks_aws_access_key() {
        let out = mask_secrets(&format!("id {AKIA} y {AKIA}X no, AKIASHORT"));
        assert_eq!(out, format!("id {MASK} y {AKIA}X no, AKIASHORT"));
        const ASIA: &str = "ASIATEXAMPLEKEY12345";
        let out_asia = mask_secrets(&format!("token {ASIA} y {ASIA}X no"));
        assert_eq!(out_asia, format!("token {MASK} y {ASIA}X no"));
    }

    #[test]
    fn mask_secrets_masks_yaml_colon_and_quotes_with_spaces() {
        assert_eq!(
            mask_secrets("password: \"secret with spaces\" end"),
            format!("password: \"{MASK}\" end")
        );
        assert_eq!(
            mask_secrets("session_id: my_session_value\nuser: ana"),
            format!("session_id: {MASK}\nuser: ana")
        );
        assert_eq!(
            mask_secrets("{\"session_id\": \"val_123\", \"api_key\": \"key with spaces\"}"),
            format!("{{\"session_id\": \"{MASK}\", \"api_key\": \"{MASK}\"}}")
        );
        assert_eq!(
            mask_secrets("data: password='hello world 123'&other=1"),
            format!("data: password='{MASK}'&other=1")
        );
        // Escaped quotes inside the value:
        assert_eq!(
            mask_secrets(r#"{"password": "pa\"ss word", "next": 1}"#),
            format!(r#"{{"password": "{MASK}", "next": 1}}"#)
        );
        // Word-boundary negatives in free text:
        assert_eq!(mask_secrets("field mypassword=123"), "field mypassword=123");
        assert_eq!(mask_secrets("xpassword: 123"), "xpassword: 123");
    }

    #[test]
    fn mask_secrets_handles_long_and_unclosed_quotes_without_leaks() {
        // Long secret with a closed quote: the whole secret is masked
        let long_secret = format!("info: password=\"{}\" end", "X".repeat(1000));
        let redacted = mask_secrets(&long_secret);
        assert_eq!(redacted, format!("info: password=\"{MASK}\" end"));
        assert!(!redacted.contains('X'));

        // Secret without a closing quote on a line: masked up to the end of the line
        let unclosed = format!("info: password=\"{}\nnext_line=ok", "B".repeat(1000));
        let redacted_unclosed = mask_secrets(&unclosed);
        assert_eq!(
            redacted_unclosed,
            format!("info: password=\"{MASK}\nnext_line=ok")
        );
        assert!(!redacted_unclosed.contains('B'));
    }

    #[test]
    fn mask_secrets_masks_private_key_block() {
        let out = mask_secrets(&format!(
            "before
{PEM}
after"
        ));
        assert_eq!(
            out,
            format!(
                "before
{MASK}
after"
            )
        );
        let json = mask_secrets(&format!(r#"{{"k":"{PEM}"}}"#));
        assert_eq!(json, format!(r#"{{"k":"{MASK}"}}"#));
    }

    #[test]
    fn mask_secrets_private_key_without_end_masks_only_the_key_material() {
        let out = mask_secrets(
            "x -----BEGIN PRIVATE KEY-----
MIIE",
        );
        assert_eq!(out, format!("x {MASK}"));
        let out = mask_secrets(
            "x -----BEGIN PRIVATE KEY-----
MIIE
after the key",
        );
        assert_eq!(out, format!("x {MASK}\nafter the key"));
    }

    #[test]
    fn mask_secrets_keeps_harmless_text_and_unicode() {
        let body = "Bearer short, eyJ no dots, naïve ß AKIA";
        assert_eq!(mask_secrets(body), body);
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
        let out = redact_urls("/login?next=https%3A%2F%2Fh.test%2Fcb%3Fcode%3DSECRET1");
        assert!(!out.contains("SECRET1"), "{out}");
        assert_eq!(redact_urls("/login?next=%2Fhome"), "/login?next=%2Fhome");
    }

    #[test]
    fn mask_secrets_cookie_only_at_line_start() {
        let js = "var o={cookie:document.cookie,a:1};function f(){}";
        assert_eq!(mask_secrets(js), js);
        let html = "<p>Cookie policy: we use cookies</p><script>alert(1)</script>";
        assert_eq!(mask_secrets(html), html);
        assert_eq!(
            mask_secrets("ok\n  Set-Cookie: sid=S; Path=/\nend"),
            format!("ok\n  Set-Cookie: sid={MASK}; Path={MASK}\nend")
        );
    }

    #[test]
    fn mask_secrets_jwt_candidate_scan_is_linear() {
        for unit in ["-eyJ", "_eyJ"] {
            let text = unit.repeat(65536);
            assert_eq!(within(move || mask_secrets(&text)), unit.repeat(65536));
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
            mask_secrets("postgres://admin:S@db:5432/x"),
            format!("postgres://{MASK}@db:5432/x")
        );
        assert_eq!(
            mask_secrets(r#"{"db":"postgres://admin:S@db/x"}"#),
            format!(r#"{{"db":"postgres://{MASK}@db/x"}}"#)
        );
        assert_eq!(
            mask_secrets("ver https://a.test/r?session_id=S&page=1"),
            format!("ver https://a.test/r?session_id={MASK}&page=1")
        );
        assert_eq!(
            mask_secrets(r#"<a href="https://a.test/cb?code=S">"#),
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
        assert_eq!(mask_secrets("Basic YW5hOmNvbnRyYXNlw7Fh"), MASK);
    }

    /// Runs `f` on a thread: an infinite loop becomes a test failure instead of hanging the suite.
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("redaction did not finish in 10 s")
    }

    /// `prefix` followed by `n` alphanumerics. Built at runtime: a complete literal token would trip the
    /// push protection of the hosting service.
    fn token(prefix: &str, n: usize) -> String {
        format!("{prefix}{}", "A".repeat(n))
    }

    /// Checks one `PREFIXED` row. Contexts are neutral on purpose: behind a `KV_KEYS` key, `Bearer ` or a
    /// sensitive JSON key another rule already masks the value and the test would pass without the row.
    fn assert_prefixed_family(prefix: &str, extra: &str, min: usize) {
        let full = token(prefix, min);
        assert_eq!(mask_secrets(&full), MASK, "{prefix}: minimum body");
        for lead in ["\"", "/", "x=", " ", "see ", "/repo/", "("] {
            assert_eq!(
                mask_secrets(&format!("{lead}{full}")),
                format!("{lead}{MASK}"),
                "{prefix}: after {lead:?}"
            );
        }
        assert_eq!(
            mask_secrets(&format!("{{\"note\":\"{full}\"}}")),
            format!("{{\"note\":\"{MASK}\"}}"),
            "{prefix}: JSON string under a neutral key"
        );
        let longer = format!("{full}{}", "b9".repeat(30));
        assert_eq!(
            mask_secrets(&format!("a {longer} z")),
            format!("a {MASK} z"),
            "{prefix}: longer body"
        );
        for c in extra.chars() {
            let tail = format!("{full}{c}Zz9");
            assert_eq!(
                mask_secrets(&tail),
                MASK,
                "{prefix}: extra byte {c:?} is part of the body"
            );
        }
        // Near misses that only one rule protects.
        let short = token(prefix, min - 1);
        assert_eq!(
            mask_secrets(&format!("a {short} z")),
            format!("a {short} z"),
            "{prefix}: one under the minimum"
        );
        let glued = format!("x{full}");
        assert_eq!(
            mask_secrets(&glued),
            glued,
            "{prefix}: preceded by an alphanumeric"
        );
        for c in ['_', '-', '.'].into_iter().filter(|c| !extra.contains(*c)) {
            let split = format!("{}{c}{}", token(prefix, min - 1), "A".repeat(5));
            assert_eq!(
                mask_secrets(&split),
                split,
                "{prefix}: {c:?} is not in the alphabet"
            );
            let tail = format!("{full}{c}Zz9");
            assert_eq!(
                mask_secrets(&tail),
                format!("{MASK}{c}Zz9"),
                "{prefix}: {c:?} ends the run"
            );
        }
    }

    #[test]
    fn mask_secrets_github_classic_tokens() {
        for prefix in ["ghp_", "gho_", "ghu_", "ghr_"] {
            assert_prefixed_family(prefix, "", 36);
        }
    }

    #[test]
    fn mask_secrets_github_installation_and_fine_grained_tokens() {
        assert_prefixed_family("ghs_", "_.-", 36);
        assert_prefixed_family("github_pat_", "_", 36);
    }

    #[test]
    fn mask_secrets_gitlab_and_slack_tokens() {
        assert_prefixed_family("glpat-", "_-.", 20);
        for prefix in ["xoxb-", "xoxp-", "xapp-"] {
            assert_prefixed_family(prefix, "-", 20);
        }
        // Slack tokens are dash-separated groups: the whole token goes, not the first group.
        let grouped = format!(
            "xoxb-{}-{}-{}",
            "1".repeat(12),
            "2".repeat(12),
            "A".repeat(24)
        );
        assert_eq!(
            mask_secrets(&format!("t {grouped} e")),
            format!("t {MASK} e")
        );
    }

    #[test]
    fn mask_secrets_stripe_and_anthropic_keys() {
        for prefix in [
            "sk_live_",
            "rk_live_",
            "sk_test_",
            "rk_test_",
            "sk_org_live_",
            "sk_org_test_",
        ] {
            assert_prefixed_family(prefix, "", 24);
        }
        assert_prefixed_family("sk-ant-", "_-", 40);
        // Real Anthropic keys have dash-separated groups after the prefix.
        let key = format!(
            "sk-ant-api03-{}_{}-{}",
            "A".repeat(20),
            "b".repeat(30),
            "C".repeat(8)
        );
        assert_eq!(mask_secrets(&format!("k {key} e")), format!("k {MASK} e"));
    }

    #[test]
    fn mask_secrets_every_prefixed_row_has_the_full_contract() {
        for &(prefix, extra, min) in PREFIXED {
            let (prefix, extra) = (
                std::str::from_utf8(prefix).expect("ascii prefix"),
                std::str::from_utf8(extra).expect("ascii alphabet"),
            );
            assert_prefixed_family(prefix, extra, min);
        }
    }

    #[test]
    fn mask_secrets_prefixed_near_misses_and_prose_stay_intact() {
        // One byte short, glued to a word, or split by a byte outside the alphabet.
        let ghp_split = format!("ghp_{}-{}", "A".repeat(35), "A".repeat(5));
        for text in [
            token("ghp_", 35),
            format!("x{}", token("ghp_", 36)),
            ghp_split,
            token("sk_live_", 23),
            token("sk-ant-", 39),
            token("xoxb-", 19),
            token("glpat-", 19),
            token("github_pat_", 35),
        ] {
            let note = format!("{{\"note\":\"{text}\"}}");
            assert_eq!(mask_secrets(&format!("a {text} z")), format!("a {text} z"));
            assert_eq!(mask_secrets(&note), note);
        }
        let prose = "this outweighs_the_rest; see risk_live_value and task-ant-notes";
        assert_eq!(mask_secrets(prose), prose);
    }

    #[test]
    fn mask_secrets_ghs_app_id_and_jwt_body_leaves_no_tail() {
        // `ghs_<app id>_<JWT>`: the `_` before `eyJ` blocks the JWT rule, so only the `ghs_` row can mask it.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln-bmF0dXJl";
        let jwt_token = format!("ghs_123456_{jwt}");
        assert_eq!(
            mask_secrets(&format!("x {jwt_token} y")),
            format!("x {MASK} y")
        );
        // The `.` belongs to the alphabet, so a sentence-final dot goes with the token.
        let plain = token("ghs_", 36);
        assert_eq!(
            mask_secrets(&format!("use {plain}.")),
            format!("use {MASK}")
        );
    }

    #[test]
    fn mask_secrets_prefixed_run_with_separators_is_linear() {
        // A maximum length that rejects would reopen an O(N) run at every separator.
        for unit in ["ghs_", "github_pat_", "glpat-"] {
            let text = unit.repeat(65536);
            assert_eq!(within(move || mask_secrets(&text)), MASK);
        }
    }

    #[test]
    fn pct_decode_decodes_only_complete_sequences() {
        assert_eq!(pct_decode("sess%69on"), "session");
        assert_eq!(pct_decode("%41"), "A");
        assert_eq!(pct_decode("abcdef%41"), "abcdefA");
        assert_eq!(pct_decode("a%4"), "a%4");
        assert_eq!(pct_decode("%"), "%");
        assert_eq!(pct_decode("100%"), "100%");
        assert_eq!(pct_decode("%zz1"), "%zz1");
    }

    #[test]
    fn redact_urls_userinfo_only_after_a_url_start() {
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
    fn redact_urls_query_ends_at_the_following_fragment() {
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
    fn redact_urls_walks_nested_query_values() {
        // The value of a pair is another URL; it is rescanned.
        assert_eq!(
            redact_urls("https://app/cb?next=https://u:p@h/x"),
            format!("https://app/cb?next=https://{MASK}@h/x")
        );
        assert_eq!(
            redact_urls("https://app/cb?next=/cb?code=SECRET123"),
            format!("https://app/cb?next=/cb?code={MASK}")
        );
        assert_eq!(
            redact_urls("https://app/cb?next=/cb?code=SECRET123&page=2"),
            format!("https://app/cb?next=/cb?code={MASK}&page=2")
        );
        assert_eq!(
            redact_urls("/login?next=https://u:S@b.test/&x=1"),
            format!("/login?next=https://{MASK}@b.test/&x=1")
        );
        // A value without a URL is left intact.
        assert_eq!(
            redact_urls("https://app/cb?next=/home&x=1"),
            "https://app/cb?next=/home&x=1"
        );
    }

    #[test]
    fn redact_urls_nesting_is_capped_and_does_not_overflow_the_stack() {
        let text = format!("https://a.test/?{}", "a=?".repeat(100_000));
        let expected = text.clone();
        assert_eq!(within(move || redact_urls(&text)), expected);
        // Within the cap it is masked.
        assert_eq!(
            redact_urls("https://a.test/?a=?b=?c=?code=S"),
            format!("https://a.test/?a=?b=?c=?code={MASK}")
        );
    }

    #[test]
    fn redact_urls_does_not_hang_on_ordinary_inputs() {
        for text in ["", "abc", "?", "#", "?a=1", "x?code=S", "//u:p@h", "a#b=c"] {
            let _ = within(move || redact_urls(text));
        }
    }

    #[test]
    fn mask_secrets_does_not_hang_on_ordinary_inputs() {
        for text in [
            "hello",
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
    fn basic_masks_from_8_chars_multiple_of_4_with_colon() {
        for (raw, masked) in [
            ("Basic YTpiY2Rl", true),
            ("BASIC YTpiY2Rl", true),
            ("Basic YTpiY2R", false),
            ("Basic YTpi", false),
            ("Basic YTpiY2RlZg", false),
            ("Basic YWJjZGVm", false),
            ("Basic YToBYmNk", false),
            ("Basic ", false),
            // A single base64 character per group does not decode.
            ("Basic YTpiY", false),
        ] {
            let expected = if masked { MASK } else { raw };
            assert_eq!(mask_secrets(raw), expected, "{raw}");
        }
    }

    #[test]
    fn basic_decodes_every_symbol_of_the_base64_alphabet() {
        // Digit, `+` and `/` in the run: without them the decoded text loses the `:` and is not masked.
        for raw in [
            "Basic QjphQXh6",
            "Basic OkI+Q0N4YTp+",
            "Basic eHo/OmN6ejl6",
            "Basic YWE+YTo/",
        ] {
            assert_eq!(mask_secrets(raw), MASK, "{raw}");
        }
    }

    #[test]
    fn bearer_requires_8_chars() {
        assert_eq!(mask_secrets("Bearer abcdefg"), "Bearer abcdefg");
        assert_eq!(mask_secrets("Bearer abcdefgh"), MASK);
        assert_eq!(mask_secrets("bearer abcdefgh."), MASK);
        assert_eq!(mask_secrets("zBearer abcdefghij"), "zBearer abcdefghij");
        assert_eq!(mask_secrets("Bearer"), "Bearer");
    }

    #[test]
    fn jwt_requires_three_segments_and_a_boundary_before() {
        assert_eq!(mask_secrets(&format!("a {JWT} b")), format!("a {MASK} b"));
        assert_eq!(
            mask_secrets("eyJhbGciOiJIUzI1NiJ9..c2ln"),
            "eyJhbGciOiJIUzI1NiJ9..c2ln"
        );
        assert_eq!(
            mask_secrets("eyJhbGciOiJIUzI1NiJ9.eyJzdWI"),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWI"
        );
        // After `-` or `_` it does not open a JWT (avoids the quadratic scan): declared behavior.
        assert_eq!(mask_secrets(&format!("a-{JWT}")), format!("a-{JWT}"));
        assert_eq!(mask_secrets(&format!("a_{JWT}")), format!("a_{JWT}"));
        assert_eq!(mask_secrets(&format!("x{JWT}")), format!("x{JWT}"));
    }

    #[test]
    fn key_value_in_free_text_masks_every_listed_key() {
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
                mask_secrets(&format!("x {key}=V4lue9 y")),
                format!("x {key}={MASK} y"),
                "{key}"
            );
            assert_eq!(
                mask_secrets(&format!("x {}=V4lor9", key.to_ascii_uppercase())),
                format!("x {}={MASK}", key.to_ascii_uppercase()),
                "{key} in uppercase"
            );
        }
    }

    #[test]
    fn key_value_without_value_or_equals_stays_intact_and_does_not_panic() {
        for text in [
            "pwd",
            "x password",
            "x token=",
            "x token= y",
            "x token=&x=1",
            "cookie:",
            "cookie:\nend",
            "Set-Cookie: \nend",
        ] {
            assert_eq!(mask_secrets(text), text, "{text:?}");
        }
    }

    #[test]
    fn key_value_with_quotes_and_leading_space_inside_them() {
        // The leading space inside the quote does not dodge redaction.
        assert_eq!(
            mask_secrets(r#"token=" abcdefgh1234""#),
            format!(r#"token="{MASK}""#)
        );
        assert_eq!(
            mask_secrets("password=' S' end"),
            format!("password='{MASK}' end")
        );
        assert_eq!(
            mask_secrets(r#"x token="abc" y"#),
            format!(r#"x token="{MASK}" y"#)
        );
        assert_eq!(
            mask_secrets(r#"{"token": " abcdefgh1234"}"#),
            format!(r#"{{"token": "{MASK}"}}"#)
        );
        assert_eq!(
            mask_secrets("password=\"	S\" end"),
            format!("password=\"{MASK}\" end")
        );
        // Without a quote, the space still cuts the value.
        assert_eq!(mask_secrets("token= abc"), "token= abc");
        // Only spaces inside the quote: there is no value.
        assert_eq!(mask_secrets(r#"token="  ""#), r#"token="  ""#);
    }

    #[test]
    fn pem_repeated_headers_without_footer_are_not_quadratic() {
        // 256 KiB of headers: without a cap on the closing search, each one scans the whole rest.
        let unit = "-----BEGIN PRIVATE KEY-----
";
        let n = 256 * 1024 / unit.len();
        let text = unit.repeat(n);
        let out = within(move || mask_secrets(&text));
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
    fn pem_with_footer_within_the_cap_is_fully_masked() {
        let line = "A".repeat(64);
        let body = format!(
            "{line}
"
        )
        .repeat(100); // ~6.5 KiB, like an RSA-8192
        let text = format!(
            "-----BEGIN PRIVATE KEY-----
{body}-----END PRIVATE KEY-----
rest"
        );
        assert_eq!(
            mask_secrets(&text),
            format!(
                "{MASK}
rest"
            )
        );
    }

    #[test]
    fn pem_blank_line_after_header_does_not_interrupt_material_without_footer() {
        let l = ["A".repeat(64), "B".repeat(64), "C".repeat(64)];
        let text = format!(
            "-----BEGIN PRIVATE KEY-----\n\n{}\n{}\n{}\n\nplain text",
            l[0], l[1], l[2]
        );
        assert_eq!(mask_secrets(&text), format!("{MASK}\n\nplain text"));
    }

    #[test]
    fn pem_material_after_blank_line_with_footer_beyond_the_cap_does_not_leak() {
        let material = format!("{}\n{}\n{}", "A".repeat(64), "B".repeat(64), "C".repeat(64));
        let pad = "   \n".repeat(5000); // ~20 KiB: the END falls outside the window
        let text = format!(
            "-----BEGIN PRIVATE KEY-----\n\n{material}\n{pad}-----END PRIVATE KEY-----\nrest"
        );
        assert_eq!(
            mask_secrets(&text),
            format!("{MASK}\n{pad}-----END PRIVATE KEY-----\nrest")
        );
    }

    const PEM_LEGACY: &str = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n";

    fn material_pem() -> String {
        format!("{}\n{}\n{}", "A".repeat(64), "B".repeat(64), "C".repeat(64))
    }

    #[test]
    fn pem_legacy_with_rfc1421_headers_without_footer_does_not_leak_material() {
        let text = format!("{PEM_LEGACY}{}\n\nplain text", material_pem());
        assert_eq!(mask_secrets(&text), format!("{MASK}\n\nplain text"));
    }

    #[test]
    fn pem_legacy_with_rfc1421_headers_and_footer_beyond_the_cap_does_not_leak_material() {
        let pad = "   \n".repeat(5000); // ~20 KiB: the END falls outside the window
        let text = format!(
            "{PEM_LEGACY}{}\n{pad}-----END RSA PRIVATE KEY-----\nrest",
            material_pem()
        );
        assert_eq!(
            mask_secrets(&text),
            format!("{MASK}\n{pad}-----END RSA PRIVATE KEY-----\nrest")
        );
    }

    #[test]
    fn pem_proc_type_followed_by_prose_does_not_mask_the_prose() {
        assert_eq!(
            mask_secrets(
                "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nThis is normal prose.\n"
            ),
            format!("{MASK}\nProc-Type: 4,ENCRYPTED\nThis is normal prose.\n")
        );
    }

    #[test]
    fn pem_other_key_value_header_still_cuts() {
        let m = "A".repeat(64);
        assert_eq!(
            mask_secrets(&format!(
                "-----BEGIN PRIVATE KEY-----\nContent-Type: text/html\n{m}\n"
            )),
            format!("{MASK}\nContent-Type: text/html\n{m}\n")
        );
    }

    /// ~256 KiB: PEM header and N lines `<key> -----BEGIN ...` with no material or closing.
    fn markers_in_rfc1421_headers(key: &str) -> (String, String) {
        let unit = format!("{key} -----BEGIN PRIVATE KEY-----\n");
        let n = 256 * 1024 / unit.len();
        let input = format!("-----BEGIN PRIVATE KEY-----\n{}", unit.repeat(n));
        let expected = format!("{MASK}\n{}", format!("{key} {MASK}\n").repeat(n));
        (input, expected)
    }

    #[test]
    fn pem_proc_type_with_begin_marker_in_its_value_is_not_quadratic() {
        let (input, expected) = markers_in_rfc1421_headers("Proc-Type:");
        assert_eq!(within(move || mask_secrets(&input)), expected);
    }

    #[test]
    fn pem_dek_info_with_begin_marker_in_its_value_is_not_quadratic() {
        let (input, expected) = markers_in_rfc1421_headers("DEK-Info:");
        assert_eq!(within(move || mask_secrets(&input)), expected);
    }

    #[test]
    fn pem_prose_after_blank_line_is_not_masked() {
        assert_eq!(
            mask_secrets("-----BEGIN PRIVATE KEY-----\n\nThis is normal prose.\n"),
            format!("{MASK}\n\nThis is normal prose.\n")
        );
    }

    #[test]
    fn pem_with_footer_beyond_the_cap_masks_the_material() {
        let line = "A".repeat(64);
        let body = format!(
            "{line}
"
        )
        .repeat(300); // ~19 KiB, more than the 16 KiB cap
        let text = format!(
            "-----BEGIN PRIVATE KEY-----
{body}-----END PRIVATE KEY-----
rest"
        );
        assert_eq!(
            mask_secrets(&text),
            format!(
                "{MASK}
-----END PRIVATE KEY-----
rest"
            )
        );
    }

    #[test]
    fn pem_with_correct_footer_masks_up_to_end_and_keeps_the_trailing_text() {
        assert_eq!(
            mask_secrets(
                "k: -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\ntext after"
            ),
            format!("k: {MASK}\ntext after")
        );
        assert_eq!(
            mask_secrets(
                "-----BEGIN EC PRIVATE KEY-----\r\nMIIE\r\n-----END EC PRIVATE KEY-----\r\nrest"
            ),
            format!("{MASK}\r\nrest")
        );
        // Two blocks: each up to its own closing.
        assert_eq!(
            mask_secrets("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\nmiddle\n-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\nend"),
            format!("{MASK}\nmiddle\n{MASK}\nend")
        );
    }

    #[test]
    fn pem_with_end_of_another_type_does_not_swallow_the_rest_of_the_body() {
        assert_eq!(
            mask_secrets("-----BEGIN PRIVATE KEY-----\nMIIE\nabc=\n-----END CERTIFICATE-----\nrest PRIVATE KEY----- end"),
            format!("{MASK}\n-----END CERTIFICATE-----\nrest PRIVATE KEY----- end")
        );
    }

    #[test]
    fn pem_without_footer_masks_header_and_base64_material_but_not_the_following_text() {
        assert_eq!(
            mask_secrets("-----BEGIN PRIVATE KEY-----\nMIIE\nabc=\nthen normal text"),
            format!("{MASK}\nthen normal text")
        );
        // Rest of the header line is not empty: only the header is masked.
        assert_eq!(
            mask_secrets("-----BEGIN PRIVATE KEY----- foo\nMIIE"),
            format!("{MASK} foo\nMIIE")
        );
        // A blank line after the header does not interrupt the material (legacy PEM and padding).
        assert_eq!(mask_secrets("-----BEGIN PRIVATE KEY-----\n\nMIIE"), MASK);
    }

    #[test]
    fn pem_header_and_footer_type_have_bounded_length() {
        let label24 = "A".repeat(23) + " ";
        let label25 = "A".repeat(24) + " ";
        assert_eq!(
            mask_secrets(&format!("-----BEGIN {label24}PRIVATE KEY-----\nMIIE")),
            MASK
        );
        let intact = format!("-----BEGIN {label25}PRIVATE KEY-----\nMIIE");
        assert_eq!(mask_secrets(&intact), intact);
        // Closing with a type that is too long: does not count as a correct closing.
        let long_end = format!(
            "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END {}PRIVATE KEY-----\nrest",
            "B".repeat(45)
        );
        assert_eq!(
            mask_secrets(&long_end),
            format!("{MASK}\n-----END {}PRIVATE KEY-----\nrest", "B".repeat(45))
        );
    }

    #[test]
    fn strip_ansi_removes_c1_csi_intermediate_sequences_and_control_strings() {
        assert_eq!(strip_ansi("a\u{9b}31mb"), "ab");
        assert_eq!(strip_ansi("a\u{1b}(Bb"), "ab");
        assert_eq!(strip_ansi("a\u{1b}Pdata;more\u{1b}\\b"), "ab");
        assert_eq!(strip_ansi("a\u{1b}Xdata\u{7}b"), "ab");
        assert_eq!(strip_ansi("a\u{1b}_apc\u{9c}b"), "ab");
        assert_eq!(strip_ansi("a\u{1b}[1;31mb"), "ab");
        // String without a terminator: discarded up to the end.
        assert_eq!(strip_ansi("a\u{1b}Pxyz"), "a");
    }

    #[test]
    fn mask_secrets_handles_ansi_and_c1_around_json_keys() {
        let c1_key = "{\"api\u{009b}31m_key\":\"my_secret_json\"}";
        let out_key = mask_secrets(c1_key);
        assert!(!out_key.contains("my_secret_json"), "{out_key}");
        assert!(out_key.contains(MASK), "{out_key}");

        let prefixed = "\u{1b}[31m{\"api_key\":\"prefix_secret\"}\u{1b}[0m";
        let out_prefixed = mask_secrets(prefixed);
        assert!(!out_prefixed.contains("prefix_secret"), "{out_prefixed}");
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
    fn mask_secrets_masks_multiple_spaces_and_tabs_after_basic_and_bearer() {
        assert!(!mask_secrets("Authorization: Basic  dXNlcjpwYXNz").contains("dXNlcjpwYXNz"));
        assert!(!mask_secrets("Bearer  abcdefgh1234").contains("abcdefgh1234"));
        assert!(!mask_secrets("Bearer\tabcdefgh1234").contains("abcdefgh1234"));
    }

    #[test]
    fn redact_urls_supports_equals_and_angle_bracket_boundaries() {
        assert!(!redact_urls("src=//u:secret@host/p").contains("secret"));
        assert!(!redact_urls("<//u:secret@host/p>").contains("secret"));
    }

    #[test]
    fn redact_urls_masks_decoded_secret_inside_query_value() {
        let out = redact_urls("https://a.test/?next=Bearer%20abcdefgh1234");
        assert!(!out.contains("abcdefgh1234"), "{out}");
    }

    #[test]
    fn mask_secrets_labeled_stops_at_backslash_before_newline() {
        let out = mask_secrets("password=\"secret123\\\npublic=free");
        assert!(!out.contains("secret123"), "{out}");
        assert!(out.contains("public=free"), "{out}");
    }
}
