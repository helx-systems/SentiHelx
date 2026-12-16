//! Comparación con un reporte JSON anterior (`scan --baseline`, #31).
//!
//! El baseline es entrada no confiable: solo se leen esquema, URL, huella, fecha y, por prueba,
//! `test_id`, `status` y `vulnerable`. Nada de texto libre del baseline (evidencia, etiquetas,
//! justificaciones) llega al reporte nuevo. La comparación es por id de prueba.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::{id_has_invalid_shape, MAX_ID_BYTES};
use crate::redact::{redact_body, redact_urls, strip_ansi};
use crate::report::{is_vulnerable_ran, REPORT_SCHEMA};
use crate::types::{Finding, Status};

/// Un reporte real pesa unos KiB; este tope solo frena un archivo hostil o equivocado.
pub const MAX_BASELINE_BYTES: u64 = 4 * 1024 * 1024;

/// Resultado de una prueba en una corrida.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Vulnerable,
    /// Corrió y no es vulnerable.
    Clean,
    /// No corrió, timeout o degradada (429): no hay veredicto.
    NoVerdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Fixed,
    New,
    Persisting,
    NotComparable,
}

impl Class {
    /// Texto de máquina (snake_case) para el JSON.
    pub fn code(self) -> &'static str {
        match self {
            Class::Fixed => "fixed",
            Class::New => "new",
            Class::Persisting => "persisting",
            Class::NotComparable => "not_comparable",
        }
    }
}

#[derive(Debug)]
pub enum BaselineError {
    Read { path: String, detail: String },
    TooLarge { path: String },
    Json(String),
    NotObject,
    Schema,
    NoTarget,
    Field(String),
    DuplicateId(String),
    TargetMismatch { baseline: String, current: String },
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, detail } => {
                write!(f, "no se pudo leer el baseline {path}: {detail}")
            }
            Self::TooLarge { path } => write!(
                f,
                "el baseline {path} excede el tope de {} MiB",
                MAX_BASELINE_BYTES / (1024 * 1024)
            ),
            Self::Json(e) => write!(f, "el baseline no es JSON válido: {e}"),
            Self::NotObject => write!(f, "el baseline debe ser un objeto JSON"),
            Self::Schema => write!(
                f,
                "el baseline no declara el esquema {REPORT_SCHEMA} (solo se compara contra un reporte JSON de sentihelx)"
            ),
            Self::NoTarget => write!(
                f,
                "el baseline no trae la URL ni la huella del target (reporte anterior a --baseline): regenéralo con esta versión de sentihelx"
            ),
            Self::Field(msg) => write!(f, "baseline inválido: {msg}"),
            Self::DuplicateId(id) => {
                write!(f, "baseline inválido: id de prueba repetido: {id}")
            }
            Self::TargetMismatch { baseline, current } => write!(
                f,
                "el baseline es de otro target: baseline {baseline}, actual {current}"
            ),
        }
    }
}

#[derive(Debug)]
pub struct Baseline {
    /// Ya normalizada con `display_url`.
    pub url: String,
    pub fingerprint: String,
    pub generated_at: Option<String>,
    pub tests: Vec<(String, Outcome)>,
}

/// URL tal como se escribe en el reporte y se compara: sin ANSI, sin userinfo ni secretos de
/// query o fragmento, sin `/` final. Idempotente.
pub fn display_url(url: &str) -> String {
    redact_urls(&strip_ansi(url))
        .trim_end_matches('/')
        .to_string()
}

fn field(msg: impl Into<String>) -> BaselineError {
    BaselineError::Field(msg.into())
}

/// Lee `path` con tope `MAX_BASELINE_BYTES` y valida UTF-8.
pub(crate) fn read_capped(path: &Path) -> Result<String, BaselineError> {
    let shown = path.display().to_string();
    let read_err = |detail: String| BaselineError::Read {
        path: shown.clone(),
        detail,
    };
    let mut buf = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_BASELINE_BYTES + 1).read_to_end(&mut buf))
        .map_err(|e| read_err(e.to_string()))?;
    if buf.len() as u64 > MAX_BASELINE_BYTES {
        return Err(BaselineError::TooLarge { path: shown });
    }
    String::from_utf8(buf).map_err(|_| read_err("no es UTF-8".into()))
}

/// Lee `path` con tope de tamaño y lo valida.
pub fn load(path: &Path) -> Result<Baseline, BaselineError> {
    let src = read_capped(path)?;
    parse(&src)
}

/// Valida un reporte `sentihelx.report/1` y extrae solo lo necesario; tolera campos desconocidos.
pub fn parse(src: &str) -> Result<Baseline, BaselineError> {
    let root: Value = serde_json::from_str(src).map_err(|e| BaselineError::Json(e.to_string()))?;
    let root = root.as_object().ok_or(BaselineError::NotObject)?;
    if root.get("schema").and_then(Value::as_str) != Some(REPORT_SCHEMA) {
        return Err(BaselineError::Schema);
    }
    let target = root.get("target").and_then(Value::as_object);
    let text = |k: &str| target.and_then(|t| t.get(k)).and_then(Value::as_str);
    let (Some(url), Some(fingerprint)) = (text("url"), text("fingerprint")) else {
        return Err(BaselineError::NoTarget);
    };
    if fingerprint.len() != 12
        || !fingerprint
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(field("la huella del target no son 12 hexadecimales"));
    }
    let generated_at = match root.get("generated_at") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let date = v
                .as_str()
                .filter(|d| OffsetDateTime::parse(d, &Rfc3339).is_ok());
            Some(
                date.ok_or_else(|| field("generated_at no es una fecha RFC 3339"))?
                    .to_string(),
            )
        }
    };
    let items = root
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| field("findings falta o no es una lista"))?;
    let mut tests: Vec<(String, Outcome)> = Vec::with_capacity(items.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let get = |k: &str| item.get(k);
        let (Some(id), Some(status), Some(vulnerable)) = (
            get("test_id").and_then(Value::as_str),
            get("status").and_then(Value::as_str),
            get("vulnerable").and_then(Value::as_bool),
        ) else {
            return Err(field(format!(
                "findings[{i}] sin test_id, status o vulnerable válidos"
            )));
        };
        // Un id con saltos de línea o controles podría fabricar estructura en el reporte; el
        // mensaje no lo repite.
        if id_has_invalid_shape(id) {
            return Err(field(format!(
                "findings[{i}]: test_id con más de {MAX_ID_BYTES} bytes o con caracteres de control"
            )));
        }
        let id = redact_body(&strip_ansi(id));
        if !seen.insert(id.clone()) {
            return Err(BaselineError::DuplicateId(id));
        }
        let outcome = match (status, vulnerable) {
            ("ran", true) => Outcome::Vulnerable,
            ("ran", false) => Outcome::Clean,
            _ => Outcome::NoVerdict,
        };
        tests.push((id, outcome));
    }
    Ok(Baseline {
        url: display_url(url),
        fingerprint: fingerprint.to_string(),
        generated_at,
        tests,
    })
}

#[derive(Debug, PartialEq)]
pub struct Comparison {
    pub generated_at: Option<String>,
    pub baseline_fingerprint: String,
    pub current_fingerprint: String,
    pub fingerprint_matches: bool,
    /// Pruebas con clase: primero las de la corrida actual en orden de catálogo, luego las que
    /// solo existían en el baseline.
    pub entries: Vec<(String, Class)>,
    /// Pruebas que corrieron limpias y que no se listan.
    pub clean: usize,
    /// Pruebas sin veredicto hoy y que tampoco lo tenían en el baseline (no se listan).
    pub no_verdict: usize,
}

impl Comparison {
    pub fn count(&self, class: Class) -> usize {
        self.entries.iter().filter(|(_, c)| *c == class).count()
    }

    /// Línea de consola: solo conteos.
    pub fn summary(&self) -> String {
        format!(
            "Comparación con el baseline: {} arreglado(s), {} nuevo(s), {} sigue(n), {} sin comparar, {} sin hallazgo, {} sin veredicto en ambas corridas",
            self.count(Class::Fixed),
            self.count(Class::New),
            self.count(Class::Persisting),
            self.count(Class::NotComparable),
            self.clean,
            self.no_verdict
        )
    }

    pub fn class_of_test(&self, test_id: &str) -> Option<Class> {
        self.entries
            .iter()
            .find(|(id, _)| id == test_id)
            .map(|(_, c)| *c)
    }
}

impl Baseline {
    /// Mismo target: las formas redactadas y normalizadas de ambos lados coinciden.
    pub fn check_target(&self, url: &str) -> Result<(), BaselineError> {
        let current = display_url(url);
        if self.url == current {
            Ok(())
        } else {
            Err(BaselineError::TargetMismatch {
                baseline: self.url.clone(),
                current,
            })
        }
    }

    pub fn compare(&self, findings: &[Finding], current_fingerprint: &str) -> Comparison {
        let mut ordered: Vec<&Finding> = findings.iter().collect();
        ordered.sort_by_key(|f| f.order);
        let now: Vec<(String, Outcome)> = ordered
            .into_iter()
            .map(|f| (f.test_id.clone(), outcome_of(f)))
            .collect();
        let Classification {
            entries,
            clean,
            no_verdict,
        } = classify(&self.tests, &now);
        Comparison {
            generated_at: self.generated_at.clone(),
            baseline_fingerprint: self.fingerprint.clone(),
            current_fingerprint: current_fingerprint.to_string(),
            fingerprint_matches: self.fingerprint == current_fingerprint,
            entries,
            clean,
            no_verdict,
        }
    }
}

/// Mismo criterio que el campo `vulnerable` del JSON: `is_vulnerable_ran`.
fn outcome_of(f: &Finding) -> Outcome {
    if is_vulnerable_ran(f) {
        Outcome::Vulnerable
    } else if f.status == Status::Ran {
        Outcome::Clean
    } else {
        Outcome::NoVerdict
    }
}

pub struct Classification {
    pub entries: Vec<(String, Class)>,
    pub clean: usize,
    pub no_verdict: usize,
}

/// Clase de una prueba según su resultado en el baseline (`None` = no estaba o no hay dato) y hoy
/// (`None` = ya no está en el catálogo). Un `None` de salida = no se lista.
fn class_of(base: Option<Outcome>, now: Option<Outcome>) -> Option<Class> {
    use Outcome::{Clean, NoVerdict, Vulnerable};
    match (now, base) {
        (Some(Vulnerable), Some(Vulnerable)) => Some(Class::Persisting),
        (Some(Vulnerable), _) => Some(Class::New),
        // "Arreglado" exige evidencia: antes vulnerable y hoy corrió limpia.
        (Some(Clean), Some(Vulnerable)) => Some(Class::Fixed),
        (Some(Clean), _) => None,
        // Sin veredicto hoy: solo es una pérdida si el baseline sí lo tenía.
        (Some(NoVerdict), Some(Vulnerable | Clean)) => Some(Class::NotComparable),
        (Some(NoVerdict), _) => None,
        (None, Some(Vulnerable)) => Some(Class::NotComparable),
        (None, _) => None,
    }
}

/// Función pura: clasifica cada prueba por id. `base` y `cur` van en su orden de origen.
pub fn classify(base: &[(String, Outcome)], cur: &[(String, Outcome)]) -> Classification {
    let find =
        |list: &[(String, Outcome)], id: &str| list.iter().find(|(i, _)| i == id).map(|(_, o)| *o);
    let mut entries = Vec::new();
    let (mut clean, mut no_verdict) = (0, 0);
    for (id, now) in cur {
        match class_of(find(base, id), Some(*now)) {
            Some(class) => entries.push((id.clone(), class)),
            None if *now == Outcome::Clean => clean += 1,
            None if *now == Outcome::NoVerdict => no_verdict += 1,
            None => {}
        }
    }
    for (id, was) in base.iter().filter(|(id, _)| find(cur, id).is_none()) {
        if let Some(class) = class_of(Some(*was), None) {
            entries.push((id.clone(), class));
        }
    }
    Classification {
        entries,
        clean,
        no_verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Outcome::*;

    fn one(base: Option<Outcome>, cur: Option<Outcome>) -> (Option<Class>, usize, usize) {
        let b: Vec<_> = base.map(|o| ("t".to_string(), o)).into_iter().collect();
        let c: Vec<_> = cur.map(|o| ("t".to_string(), o)).into_iter().collect();
        let r = classify(&b, &c);
        (r.entries.first().map(|e| e.1), r.clean, r.no_verdict)
    }

    /// Tabla exhaustiva: estado actual x situación del baseline (ausente, no vulnerable, sin
    /// correr, vulnerable). `Some(Clean)` en el conteo = `clean == 1`.
    #[test]
    fn classification_table_is_exhaustive() {
        use Class::*;
        let bases = [None, Some(Clean), Some(NoVerdict), Some(Vulnerable)];
        // (actual, [clase por cada base], [clean por cada base], [sin veredicto en ambas])
        let table = [
            (
                Some(Vulnerable),
                [Some(New), Some(New), Some(New), Some(Persisting)],
                [0; 4],
                [0; 4],
            ),
            (
                Some(Clean),
                [None, None, None, Some(Fixed)],
                [1, 1, 1, 0],
                [0; 4],
            ),
            // sin veredicto hoy: se lista solo si el baseline sí tenía veredicto (se perdió dato)
            (
                Some(NoVerdict),
                [None, Some(NotComparable), None, Some(NotComparable)],
                [0; 4],
                [1, 0, 1, 0],
            ),
            (
                None,
                [None, None, None, Some(NotComparable)],
                [0; 4],
                [0; 4],
            ),
        ];
        for (cur, classes, cleans, no_verdicts) in table {
            for (i, base) in bases.iter().enumerate() {
                assert_eq!(
                    one(*base, cur),
                    (classes[i], cleans[i], no_verdicts[i]),
                    "actual {cur:?} contra baseline {base:?}"
                );
            }
        }
    }

    fn report(extra_target: &str, findings: &str) -> String {
        format!(
            r#"{{"schema":"sentihelx.report/1","target":{{"url":"http://127.0.0.1:9","fingerprint":"0123456789ab"{extra_target}}},"findings":{findings}}}"#
        )
    }

    fn f(id: &str, status: &str, vulnerable: bool) -> String {
        format!(r#"{{"test_id":"{id}","status":"{status}","vulnerable":{vulnerable}}}"#)
    }

    #[test]
    fn parse_reads_only_the_needed_fields_and_ignores_unknown_ones() {
        let src = r#"{"schema":"sentihelx.report/1","futuro":{"x":1},"target":{"url":"http://127.0.0.1:9","fingerprint":"0123456789ab","otro":true},"findings":[
              {"test_id":"a","status":"ran","vulnerable":true,"evidence":"Bearer SECRETO","label":"confirmed","nuevo":1},
              {"test_id":"b","status":"ran","vulnerable":false},
              {"test_id":"c","status":"timed_out","vulnerable":true},
              {"test_id":"d","status":"quien_sabe","vulnerable":false}]}"#;
        let b = parse(src).unwrap();
        assert_eq!(b.url, "http://127.0.0.1:9");
        assert_eq!(b.fingerprint, "0123456789ab");
        assert_eq!(b.generated_at, None);
        let got: Vec<(&str, Outcome)> = b.tests.iter().map(|(i, o)| (i.as_str(), *o)).collect();
        assert_eq!(
            got,
            vec![
                ("a", Vulnerable),
                ("b", Clean),
                ("c", NoVerdict),
                ("d", NoVerdict)
            ]
        );
    }

    #[test]
    fn parse_accepts_an_optional_rfc3339_date_and_rejects_other_text() {
        let with =
            |d: &str| report("", "[]").replacen('{', &format!(r#"{{"generated_at":"{d}","#), 1);
        assert_eq!(
            parse(&with("2026-11-15T10:00:00Z"))
                .unwrap()
                .generated_at
                .as_deref(),
            Some("2026-11-15T10:00:00Z")
        );
        assert!(parse(&with("\\u001b[2Jayer")).is_err());
    }

    #[test]
    fn parse_rejects_malformed_baselines_with_a_clear_message() {
        let cases: Vec<(String, &str)> = vec![
            ("no es json".into(), "JSON"),
            ("[]".into(), "objeto"),
            (r#"{"findings":[]}"#.into(), "esquema"),
            (r#"{"schema":"sentihelx.report/2","findings":[]}"#.into(), "esquema"),
            (r#"{"schema":5,"findings":[]}"#.into(), "esquema"),
            // generado antes de #31: sin target
            (r#"{"schema":"sentihelx.report/1","findings":[]}"#.into(), "regenéralo"),
            (
                r#"{"schema":"sentihelx.report/1","target":{"fingerprint":"0123456789ab"},"findings":[]}"#.into(),
                "regenéralo",
            ),
            (
                report("", "[]").replace("0123456789ab", "ZZ\\u001b[2J"),
                "huella",
            ),
            (report("", "5"), "findings"),
            (report("", &format!("[{}]", r#"{"test_id":"a","status":"ran"}"#)), "findings"),
            (report("", &format!("[{}]", r#"{"test_id":1,"status":"ran","vulnerable":true}"#)), "findings"),
            (
                report("", &format!("[{},{}]", f("a", "ran", true), f("a", "ran", false))),
                "repetid",
            ),
        ];
        for (src, needle) in cases {
            let e = parse(&src).err().unwrap_or_else(|| panic!("aceptó: {src}"));
            let msg = e.to_string();
            assert!(
                msg.contains(needle),
                "{msg:?} no contiene {needle:?} ({src})"
            );
            assert!(!msg.contains('\u{1b}'), "{msg:?}");
        }
    }

    #[test]
    fn parse_sanitizes_ids_from_the_baseline() {
        let src = report(
            "",
            &format!("[{}]", f("evil Bearer abcdefghijklmnop12345", "ran", true)),
        );
        let b = parse(&src).unwrap();
        let id = &b.tests[0].0;
        assert!(!id.contains('\u{1b}'), "{id:?}");
        assert!(!id.contains("abcdefghijklmnop12345"), "{id:?}");
    }

    #[test]
    fn check_target_compares_redacted_normalized_urls() {
        let b = parse(&report("", "[]")).unwrap();
        assert!(b.check_target("http://127.0.0.1:9").is_ok());
        assert!(b.check_target("http://127.0.0.1:9/").is_ok());
        assert!(b.check_target("http://127.0.0.1:10").is_err());
        // el baseline guarda la forma ya redactada: debe coincidir con la actual sin redactar
        let url = "http://u:p@h.test/x?token=S1&a=1";
        let stored = display_url(url);
        assert!(
            !stored.contains("S1") && !stored.contains("u:p"),
            "{stored}"
        );
        let src = report("", "[]").replace("http://127.0.0.1:9", &stored);
        assert!(parse(&src).unwrap().check_target(url).is_ok());
        // redactar dos veces no cambia nada
        assert_eq!(display_url(&stored), stored);
    }

    #[test]
    fn mismatch_message_names_both_redacted_urls() {
        let b = parse(&report("", "[]")).unwrap();
        let msg = b
            .check_target("http://otro.test/?token=S1")
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("127.0.0.1:9") && msg.contains("otro.test"),
            "{msg}"
        );
        assert!(!msg.contains("S1"), "{msg}");
    }

    #[test]
    fn load_rejects_missing_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nada.json");
        assert!(load(&missing)
            .unwrap_err()
            .to_string()
            .contains("nada.json"));
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MAX_BASELINE_BYTES as usize + 1]).unwrap();
        let msg = load(&big).unwrap_err().to_string();
        assert!(msg.contains("excede el tope de 4 MiB"), "{msg}");
        assert!(!msg.contains("no es un reporte"), "{msg}");
        let ok = dir.path().join("ok.json");
        std::fs::write(&ok, report("", "[]")).unwrap();
        assert!(load(&ok).is_ok());
    }

    #[test]
    fn parse_rejects_control_characters_and_oversized_ids_without_echoing_them() {
        let long = "a".repeat(201);
        for id in [
            "x\\n## Sección falsa\\n- [enlace](http://evil)",
            "a\\tb",
            "\\u001b[2Jevil",
            "x\\r",
            long.as_str(),
        ] {
            let src = report("", &format!("[{}]", f(id, "ran", true)));
            let msg = parse(&src).unwrap_err().to_string();
            assert!(msg.contains("test_id"), "{msg}");
            assert!(
                !msg.contains("falsa") && !msg.contains("evil") && !msg.contains("aaaa"),
                "{msg}"
            );
        }
        let ok = report("", &format!("[{}]", f(&"a".repeat(200), "ran", true)));
        assert!(parse(&ok).is_ok());
    }

    #[test]
    fn parse_handles_fifty_thousand_ids_in_reasonable_time() {
        let items: Vec<String> = (0..50_000)
            .map(|i| f(&format!("t{i}"), "ran", false))
            .collect();
        let src = report("", &format!("[{}]", items.join(",")));
        let t = std::time::Instant::now();
        let b = parse(&src).unwrap();
        let elapsed = t.elapsed();
        eprintln!("parse de 50000 ids: {elapsed:?}");
        assert_eq!(b.tests.len(), 50_000);
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
        // la comparación contra un catálogo chico tampoco se degrada
        let cur: Vec<(String, Outcome)> =
            (0..9).map(|i| (format!("t{i}"), Outcome::Clean)).collect();
        let t = std::time::Instant::now();
        let r = classify(&b.tests, &cur);
        eprintln!("classify con 50000 ids: {:?}", t.elapsed());
        assert_eq!(r.clean, 9);
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn compare_counts_only_tests_without_verdict_in_both_runs() {
        let b = parse(&report("", &format!("[{}]", f("a", "not_run", false)))).unwrap();
        let c = b.compare(&[], "0123456789ab");
        // `a` ya no está en el catálogo y no tenía veredicto: ni se lista ni se cuenta
        assert!(c.entries.is_empty());
        assert_eq!(c.no_verdict, 0);
    }

    #[test]
    fn compare_builds_the_comparison_from_findings_and_fingerprint() {
        let b = parse(&report("", &format!("[{}]", f("a", "ran", true)))).unwrap();
        let same = b.compare(&[], "0123456789ab");
        assert!(same.fingerprint_matches);
        assert_eq!(same.entries, vec![("a".to_string(), Class::NotComparable)]);
        let other = b.compare(&[], "ffffffffffff");
        assert!(!other.fingerprint_matches);
        assert_eq!(other.baseline_fingerprint, "0123456789ab");
    }

    #[test]
    fn entries_follow_current_order_then_baseline_only_tests() {
        let base = vec![
            ("gone".to_string(), Vulnerable),
            ("b".to_string(), Vulnerable),
            ("a".to_string(), Clean),
            ("c".to_string(), Clean),
        ];
        let cur = vec![
            ("a".to_string(), Vulnerable),
            ("b".to_string(), Clean),
            ("c".to_string(), NoVerdict),
        ];
        let r = classify(&base, &cur);
        let got: Vec<(&str, Class)> = r.entries.iter().map(|(i, c)| (i.as_str(), *c)).collect();
        assert_eq!(
            got,
            vec![
                ("a", Class::New),
                ("b", Class::Fixed),
                ("c", Class::NotComparable),
                ("gone", Class::NotComparable),
            ]
        );
    }
}
