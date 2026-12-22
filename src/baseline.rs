//! Comparison with a previous JSON report (`scan --baseline`).
//!
//! The baseline is untrusted input: only schema, URL, fingerprint, date and, per check,
//! `test_id`, `status`, `vulnerable` and `issues` are read. No free text from the baseline (evidence, labels,
//! rationales) reaches the new report: an issue key has a fixed, short shape. The comparison is by check id and,
//! inside a check vulnerable in both runs, by issue key.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::{id_has_invalid_shape, MAX_ID_BYTES};
use crate::redact::{mask_id, mask_secrets, redact_urls, strip_ansi};
use crate::report::{is_vulnerable_ran, REPORT_SCHEMA};
use crate::types::{Finding, Status};

/// A real report weighs a few KiB; this cap only stops a hostile or wrong file.
pub const MAX_BASELINE_BYTES: u64 = 4 * 1024 * 1024;

const MAX_KEY_BYTES: usize = 64;

/// Outcome of one check in one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Vulnerable,
    /// Ran and is not vulnerable.
    Clean,
    /// Did not run, timed out or degraded: no verdict.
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
    /// Machine text (snake_case) for the JSON.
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
                write!(f, "could not read baseline {path}: {detail}")
            }
            Self::TooLarge { path } => write!(
                f,
                "baseline {path} exceeds the {} MiB limit",
                MAX_BASELINE_BYTES / (1024 * 1024)
            ),
            Self::Json(e) => write!(f, "baseline is not valid JSON: {e}"),
            Self::NotObject => write!(f, "baseline must be a JSON object"),
            Self::Schema => write!(
                f,
                "baseline does not declare schema {REPORT_SCHEMA} (it can only be compared against a sentihelx JSON report)"
            ),
            Self::NoTarget => write!(
                f,
                "baseline has no target URL or fingerprint (report predates --baseline): regenerate it with this version of sentihelx"
            ),
            Self::Field(msg) => write!(f, "invalid baseline: {msg}"),
            Self::DuplicateId(id) => {
                write!(f, "invalid baseline: duplicate test id: {id}")
            }
            Self::TargetMismatch { baseline, current } => write!(
                f,
                "baseline is for another target: baseline {baseline}, current {current}"
            ),
        }
    }
}

#[derive(Debug)]
pub struct Baseline {
    /// Already normalized with `display_url`.
    pub url: String,
    pub fingerprint: String,
    pub generated_at: Option<String>,
    pub tests: Vec<(String, Outcome)>,
    /// Issue keys of the vulnerable checks that carry them, sorted. A vulnerable check missing here comes from
    /// a report without keys (0.5 or older).
    pub keys: HashMap<String, Vec<String>>,
}

/// `[A-Za-z0-9._/-]+`, optionally followed by `:` and 12 lower-case hex digits.
fn is_issue_key(key: &str) -> bool {
    let (name, hash) = match key.split_once(':') {
        Some((name, hash)) => (name, Some(hash)),
        None => (key, None),
    };
    key.len() <= MAX_KEY_BYTES
        && !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && hash.is_none_or(|h| {
            h.len() == 12 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        // Keys reach the new report: nothing shaped like a secret is one.
        && mask_secrets(key) == key
}

/// The sorted keys of an `issues` value, or `None` if it is not a list of them.
fn issue_keys(value: &Value) -> Option<Vec<String>> {
    let mut keys = value
        .as_array()?
        .iter()
        .map(|k| k.as_str().filter(|k| is_issue_key(k)).map(str::to_string))
        .collect::<Option<Vec<_>>>()?;
    keys.sort();
    keys.dedup();
    Some(keys)
}

/// URL as written in the report and compared: no ANSI, no userinfo or query/fragment
/// secrets, no trailing `/`. Idempotent.
pub fn display_url(url: &str) -> String {
    redact_urls(&strip_ansi(url))
        .trim_end_matches('/')
        .to_string()
}

fn field(msg: impl Into<String>) -> BaselineError {
    BaselineError::Field(msg.into())
}

/// Reads `path` capped at `MAX_BASELINE_BYTES` and validates UTF-8.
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
    String::from_utf8(buf).map_err(|_| read_err("not UTF-8".into()))
}

/// Reads `path` with a size cap and validates it.
pub fn load(path: &Path) -> Result<Baseline, BaselineError> {
    let src = read_capped(path)?;
    parse(&src)
}

/// Validates a `sentihelx.report/1` report and extracts only what is needed; tolerates unknown fields.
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
        return Err(field("target fingerprint is not 12 hex digits"));
    }
    let generated_at = match root.get("generated_at") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let date = v
                .as_str()
                .filter(|d| OffsetDateTime::parse(d, &Rfc3339).is_ok());
            Some(
                date.ok_or_else(|| field("generated_at is not an RFC 3339 date"))?
                    .to_string(),
            )
        }
    };
    let items = root
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| field("findings is missing or not a list"))?;
    let mut tests: Vec<(String, Outcome)> = Vec::with_capacity(items.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(items.len());
    let mut keys: HashMap<String, Vec<String>> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        let get = |k: &str| item.get(k);
        let (Some(id), Some(status), Some(vulnerable)) = (
            get("test_id").and_then(Value::as_str),
            get("status").and_then(Value::as_str),
            get("vulnerable").and_then(Value::as_bool),
        ) else {
            return Err(field(format!(
                "findings[{i}] without a valid test_id, status or vulnerable"
            )));
        };
        // An id with newlines or control characters could forge structure in the report; the
        // message does not repeat it.
        if id_has_invalid_shape(id) {
            return Err(field(format!(
                "findings[{i}]: test_id longer than {MAX_ID_BYTES} bytes or with control characters"
            )));
        }
        let id = mask_id(&strip_ansi(id));
        if !seen.insert(id.clone()) {
            return Err(BaselineError::DuplicateId(id));
        }
        // Checked on every finding, used only on a vulnerable one; the message never repeats the value.
        let issues = match get("issues") {
            None => None,
            Some(v) => Some(issue_keys(v).ok_or_else(|| {
                field(format!(
                    "findings[{i}]: issues is not a list of issue keys (at most {MAX_KEY_BYTES} bytes each)"
                ))
            })?),
        };
        let outcome = match (status, vulnerable) {
            ("ran", true) => Outcome::Vulnerable,
            ("ran", false) => Outcome::Clean,
            _ => Outcome::NoVerdict,
        };
        if let (Outcome::Vulnerable, Some(issues)) = (outcome, issues) {
            keys.insert(id.clone(), issues);
        }
        tests.push((id, outcome));
    }
    Ok(Baseline {
        url: display_url(url),
        fingerprint: fingerprint.to_string(),
        generated_at,
        tests,
        keys,
    })
}

#[derive(Debug, PartialEq)]
pub struct Comparison {
    pub generated_at: Option<String>,
    pub baseline_fingerprint: String,
    pub current_fingerprint: String,
    pub fingerprint_matches: bool,
    /// Checks with a class: first those of the current run in catalog order, then those that
    /// only existed in the baseline.
    pub entries: Vec<(String, Class)>,
    /// Checks that ran clean and are not listed.
    pub clean: usize,
    /// Checks with no verdict today that also had none in the baseline (not listed).
    pub no_verdict: usize,
    /// Issue keys of the listed checks that have any to report.
    pub keys: Vec<(String, KeyDelta)>,
    /// Checks vulnerable in both runs whose baseline has no issue keys: compared by id only.
    pub unkeyed: Vec<String>,
}

/// Issue keys of one check against the baseline.
#[derive(Debug, Default, PartialEq)]
pub struct KeyDelta {
    /// Found today, not in the baseline.
    pub new: Vec<String>,
    /// In the baseline, gone today after the check judged everything.
    pub fixed: Vec<String>,
    /// In the baseline, not seen today by a check that did not judge everything.
    pub not_comparable: Vec<String>,
}

impl Comparison {
    pub fn count(&self, class: Class) -> usize {
        self.entries.iter().filter(|(_, c)| *c == class).count()
    }

    /// Console line: counts only.
    pub fn summary(&self) -> String {
        format!(
            "Baseline comparison: {} fixed, {} new, {} persisting, {} not comparable, {} clean, {} without a verdict in both runs",
            self.count(Class::Fixed),
            self.count(Class::New),
            self.count(Class::Persisting),
            self.count(Class::NotComparable),
            self.clean,
            self.no_verdict
        )
    }

    pub fn keys_of_test(&self, test_id: &str) -> Option<&KeyDelta> {
        self.keys
            .iter()
            .find(|(id, _)| id == test_id)
            .map(|(_, d)| d)
    }

    /// Why a new problem could pass the gate unseen, if it could.
    pub fn keys_warning(&self) -> Option<String> {
        (!self.unkeyed.is_empty()).then(|| {
            format!(
                "baseline has no issue keys: a new problem inside {} would not fail the gate; review and regenerate it",
                self.unkeyed.join(", ")
            )
        })
    }

    pub fn class_of_test(&self, test_id: &str) -> Option<Class> {
        self.entries
            .iter()
            .find(|(id, _)| id == test_id)
            .map(|(_, c)| *c)
    }
}

impl Baseline {
    /// Same target: the redacted, normalized forms of both sides match. `scan_url` is the origin plus the
    /// `base_path` (what the report carries now); `origin` is the url of a report written before that
    /// (0.3.0 and older). Such a legacy baseline is accepted only for a target with a `base_path` and only when
    /// its fingerprint, which includes the `base_path`, equals `fingerprint`: that proves the same prefix.
    pub fn check_target(
        &self,
        scan_url: &str,
        origin: &str,
        fingerprint: &str,
    ) -> Result<(), BaselineError> {
        let current = display_url(scan_url);
        let legacy = current != display_url(origin)
            && self.url == display_url(origin)
            && self.fingerprint == fingerprint;
        if self.url == current || legacy {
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
            .iter()
            .map(|f| (f.test_id.clone(), outcome_of(f)))
            .collect();
        let Classification {
            mut entries,
            clean,
            no_verdict,
        } = classify(&self.tests, &now);
        let was_vulnerable: HashSet<&str> = self
            .tests
            .iter()
            .filter(|(_, o)| *o == Outcome::Vulnerable)
            .map(|(id, _)| id.as_str())
            .collect();
        let mut keys = Vec::new();
        let mut unkeyed = Vec::new();
        for (id, class) in &mut entries {
            let finding = ordered.iter().find(|f| &f.test_id == id);
            let partial = finding.is_some_and(|f| f.partial.is_some());
            let was = was_vulnerable.contains(id.as_str());
            let base = self.keys.get(id);
            let mut delta = KeyDelta::default();
            match finding.map(|f| (outcome_of(f), &f.issues)) {
                Some((Outcome::Vulnerable, now)) if !was => delta.new = now.clone(),
                Some((Outcome::Vulnerable, now)) => match base {
                    Some(base) => {
                        delta.new = without(now, base);
                        if !delta.new.is_empty() {
                            *class = Class::New;
                        }
                        let gone = without(base, now);
                        if partial {
                            delta.not_comparable = gone;
                        } else {
                            delta.fixed = gone;
                        }
                    }
                    None => unkeyed.push(id.clone()),
                },
                Some((Outcome::Clean, _)) if was && !partial => {
                    delta.fixed = base.cloned().unwrap_or_default();
                }
                // No verdict, gone from the catalog, or an OK that did not judge everything.
                _ if was => {
                    *class = Class::NotComparable;
                    delta.not_comparable = base.cloned().unwrap_or_default();
                }
                _ => {}
            }
            if delta != KeyDelta::default() {
                keys.push((id.clone(), delta));
            }
        }
        Comparison {
            keys,
            unkeyed,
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

/// The keys of `from` that are not in `other`.
fn without(from: &[String], other: &[String]) -> Vec<String> {
    from.iter()
        .filter(|k| !other.contains(k))
        .cloned()
        .collect()
}

/// Same criterion as the `vulnerable` field of the JSON: `is_vulnerable_ran`.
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

/// Class of a check given its baseline outcome (`None` = absent or no data) and today's
/// (`None` = no longer in the catalog). An output `None` = not listed.
fn class_of(base: Option<Outcome>, now: Option<Outcome>) -> Option<Class> {
    use Outcome::{Clean, NoVerdict, Vulnerable};
    match (now, base) {
        (Some(Vulnerable), Some(Vulnerable)) => Some(Class::Persisting),
        (Some(Vulnerable), _) => Some(Class::New),
        // "Fixed" requires evidence: vulnerable before and ran clean today.
        (Some(Clean), Some(Vulnerable)) => Some(Class::Fixed),
        (Some(Clean), _) => None,
        // No verdict today: only a loss if the baseline did have one.
        (Some(NoVerdict), Some(Vulnerable | Clean)) => Some(Class::NotComparable),
        (Some(NoVerdict), _) => None,
        (None, Some(Vulnerable)) => Some(Class::NotComparable),
        (None, _) => None,
    }
}

/// Pure function: classifies each check by id. `base` and `cur` come in their source order.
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

    /// Exhaustive table: current state x baseline situation (absent, not vulnerable, not
    /// run, vulnerable). `Some(Clean)` in the count = `clean == 1`.
    #[test]
    fn classification_table_is_exhaustive() {
        use Class::*;
        let bases = [None, Some(Clean), Some(NoVerdict), Some(Vulnerable)];
        // (current, [class per base], [clean per base], [no verdict in both])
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
            // no verdict today: listed only if the baseline had a verdict (data was lost)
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
                    "current {cur:?} vs baseline {base:?}"
                );
            }
        }
    }

    const FP: &str = "0123456789ab";

    #[test]
    fn check_target_takes_the_prefix_and_a_legacy_origin_baseline_only_with_the_same_fingerprint() {
        let origin = "http://127.0.0.1:9";
        let prefixed = |url: &str, fp: &str| {
            parse(
                &report("", "[]")
                    .replace("http://127.0.0.1:9", url)
                    .replace(FP, fp),
            )
            .unwrap()
        };
        // A report of the prefix carries the prefix.
        let b = prefixed("http://127.0.0.1:9/app", FP);
        assert!(b.check_target("http://127.0.0.1:9/app", origin, FP).is_ok());
        assert!(b
            .check_target("http://127.0.0.1:9/admin", origin, FP)
            .is_err());
        // Written by 0.3.0 or older: the origin. The same fingerprint proves the same prefix; another does not.
        let legacy = prefixed(origin, FP);
        assert!(legacy
            .check_target("http://127.0.0.1:9/app", origin, FP)
            .is_ok());
        let other = "ba9876543210";
        assert!(legacy
            .check_target("http://127.0.0.1:9/app", origin, other)
            .is_err());
        // A target without a prefix compares only its url, whatever the fingerprint.
        assert!(legacy.check_target(origin, origin, FP).is_ok());
        assert!(legacy.check_target(origin, origin, other).is_ok());
        assert!(b.check_target(origin, origin, FP).is_err());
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
        let src = r#"{"schema":"sentihelx.report/1","future":{"x":1},"target":{"url":"http://127.0.0.1:9","fingerprint":"0123456789ab","other":true},"findings":[
              {"test_id":"a","status":"ran","vulnerable":true,"evidence":"Bearer SECRET","label":"confirmed","new":1},
              {"test_id":"b","status":"ran","vulnerable":false},
              {"test_id":"c","status":"timed_out","vulnerable":true},
              {"test_id":"d","status":"who_knows","vulnerable":false}]}"#;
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
        assert!(parse(&with("\\u001b[2Jyesterday")).is_err());
    }

    #[test]
    fn parse_rejects_malformed_baselines_with_a_clear_message() {
        let cases: Vec<(String, &str)> = vec![
            ("not json".into(), "JSON"),
            ("[]".into(), "object"),
            (r#"{"findings":[]}"#.into(), "schema"),
            (r#"{"schema":"sentihelx.report/2","findings":[]}"#.into(), "schema"),
            (r#"{"schema":5,"findings":[]}"#.into(), "schema"),
            // generated before the target block existed
            (r#"{"schema":"sentihelx.report/1","findings":[]}"#.into(), "regenerate"),
            (
                r#"{"schema":"sentihelx.report/1","target":{"fingerprint":"0123456789ab"},"findings":[]}"#.into(),
                "regenerate",
            ),
            (
                report("", "[]").replace("0123456789ab", "ZZ\\u001b[2J"),
                "fingerprint",
            ),
            (report("", "5"), "findings"),
            (report("", &format!("[{}]", r#"{"test_id":"a","status":"ran"}"#)), "findings"),
            (report("", &format!("[{}]", r#"{"test_id":1,"status":"ran","vulnerable":true}"#)), "findings"),
            (
                report("", &format!("[{},{}]", f("a", "ran", true), f("a", "ran", false))),
                "duplicate",
            ),
        ];
        for (src, needle) in cases {
            let e = parse(&src)
                .err()
                .unwrap_or_else(|| panic!("accepted: {src}"));
            let msg = e.to_string();
            assert!(
                msg.contains(needle),
                "{msg:?} does not contain {needle:?} ({src})"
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
        let ok = |u: &str| b.check_target(u, u, FP);
        assert!(ok("http://127.0.0.1:9").is_ok());
        assert!(ok("http://127.0.0.1:9/").is_ok());
        assert!(ok("http://127.0.0.1:10").is_err());
        // the baseline stores the already-redacted form: it must match the current one unredacted
        let url = "http://u:p@h.test/x?token=S1&a=1";
        let stored = display_url(url);
        assert!(
            !stored.contains("S1") && !stored.contains("u:p"),
            "{stored}"
        );
        let src = report("", "[]").replace("http://127.0.0.1:9", &stored);
        assert!(parse(&src).unwrap().check_target(url, url, FP).is_ok());
        // redacting twice changes nothing
        assert_eq!(display_url(&stored), stored);
    }

    #[test]
    fn mismatch_message_names_both_redacted_urls() {
        let b = parse(&report("", "[]")).unwrap();
        let msg = b
            .check_target(
                "http://other.test/?token=S1",
                "http://other.test/?token=S1",
                FP,
            )
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("127.0.0.1:9") && msg.contains("other.test"),
            "{msg}"
        );
        assert!(!msg.contains("S1"), "{msg}");
    }

    #[test]
    fn load_rejects_missing_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert!(load(&missing)
            .unwrap_err()
            .to_string()
            .contains("missing.json"));
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MAX_BASELINE_BYTES as usize + 1]).unwrap();
        let msg = load(&big).unwrap_err().to_string();
        assert!(msg.contains("exceeds the 4 MiB limit"), "{msg}");
        assert!(!msg.contains("not a report"), "{msg}");
        let ok = dir.path().join("ok.json");
        std::fs::write(&ok, report("", "[]")).unwrap();
        assert!(load(&ok).is_ok());
    }

    #[test]
    fn parse_rejects_control_characters_and_oversized_ids_without_echoing_them() {
        let long = "a".repeat(201);
        for id in [
            "x\\n## Fake section\\n- [link](http://evil)",
            "a\\tb",
            "\\u001b[2Jevil",
            "x\\r",
            long.as_str(),
        ] {
            let src = report("", &format!("[{}]", f(id, "ran", true)));
            let msg = parse(&src).unwrap_err().to_string();
            assert!(msg.contains("test_id"), "{msg}");
            assert!(
                !msg.contains("Fake") && !msg.contains("evil") && !msg.contains("aaaa"),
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
        eprintln!("parse of 50000 ids: {elapsed:?}");
        assert_eq!(b.tests.len(), 50_000);
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
        // the comparison against a small catalog does not degrade either
        let cur: Vec<(String, Outcome)> =
            (0..9).map(|i| (format!("t{i}"), Outcome::Clean)).collect();
        let t = std::time::Instant::now();
        let r = classify(&b.tests, &cur);
        eprintln!("classify with 50000 ids: {:?}", t.elapsed());
        assert_eq!(r.clean, 9);
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn compare_counts_only_tests_without_verdict_in_both_runs() {
        let b = parse(&report("", &format!("[{}]", f("a", "not_run", false)))).unwrap();
        let c = b.compare(&[], "0123456789ab");
        // `a` is no longer in the catalog and had no verdict: neither listed nor counted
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

    fn found(evidence: &str, issues: &[&str], status: Status, partial: Option<Status>) -> Finding {
        Finding {
            id: "a#1".into(),
            test_id: "a".into(),
            category: "c".into(),
            severity: crate::types::Severity::High,
            order: 0,
            status,
            request: String::new(),
            response: String::new(),
            evidence: evidence.into(),
            fix: None,
            limits: None,
            manual_check: None,
            reference: None,
            authenticated: false,
            issues: issues.iter().map(|k| k.to_string()).collect(),
            partial,
        }
    }

    fn vuln(issues: &[&str]) -> Finding {
        found("VULNERABLE: x", issues, Status::Ran, None)
    }

    /// A vulnerable baseline row of check `a`; `issues` = `None` is a report without keys.
    fn based(issues: Option<&str>) -> Baseline {
        let extra = issues.map_or(String::new(), |i| format!(r#","issues":{i}"#));
        parse(&report(
            "",
            &format!(r#"[{{"test_id":"a","status":"ran","vulnerable":true{extra}}}]"#),
        ))
        .unwrap()
    }

    #[test]
    fn a_check_is_compared_by_issue_key() {
        let cut = || Some(Status::TimedOut("t".into()));
        let skipped = || Some(Status::NotRun("n".into()));
        let ok = |partial| found("OK", &[], Status::Ran, partial);
        let silent = found("", &[], Status::TimedOut("t".into()), None);
        let half = found("VULNERABLE: x", &["x"], Status::Ran, cut());
        // (baseline issues, today, class, new, fixed, not_comparable)
        type Case<'a> = (Option<&'a str>, Finding, Class, &'a str, &'a str, &'a str);
        let x = Some(r#"["x"]"#);
        let xy = Some(r#"["y","x"]"#);
        let cases: Vec<Case> = vec![
            (x, vuln(&["x"]), Class::Persisting, "", "", ""),
            (x, vuln(&["x", "y"]), Class::New, "y", "", ""),
            (x, vuln(&["y"]), Class::New, "y", "x", ""),
            (xy, vuln(&["x"]), Class::Persisting, "", "y", ""),
            (xy, half, Class::Persisting, "", "", "y"),
            (Some("[]"), vuln(&["x"]), Class::New, "x", "", ""),
            (None, vuln(&["x"]), Class::Persisting, "", "", ""),
            (x, ok(None), Class::Fixed, "", "x", ""),
            (x, ok(skipped()), Class::NotComparable, "", "", "x"),
            (None, ok(skipped()), Class::NotComparable, "", "", ""),
            (x, silent, Class::NotComparable, "", "", "x"),
        ];
        for (i, (base, today, class, new, fixed, not_comparable)) in cases.into_iter().enumerate() {
            let c = based(base).compare(&[today], FP);
            assert_eq!(c.class_of_test("a"), Some(class), "case {i}");
            let none = KeyDelta::default();
            let d = c.keys_of_test("a").unwrap_or(&none);
            assert_eq!(
                (
                    d.new.join(","),
                    d.fixed.join(","),
                    d.not_comparable.join(",")
                ),
                (new.into(), fixed.into(), not_comparable.into()),
                "case {i}"
            );
        }
        // Gone from the catalog: its keys are not fixed.
        let c = based(x).compare(&[], FP);
        assert_eq!(c.keys_of_test("a").unwrap().not_comparable, ["x"]);
        // Only a check vulnerable in both runs, from a baseline without keys, is left unjudged.
        let old = based(None).compare(&[vuln(&["x"])], FP);
        assert_eq!(old.unkeyed, ["a"]);
        assert_eq!(
            old.keys_warning().unwrap(),
            "baseline has no issue keys: a new problem inside a would not fail the gate; review and regenerate it"
        );
        assert!(based(x)
            .compare(&[vuln(&["x"])], FP)
            .keys_warning()
            .is_none());
        assert!(based(None)
            .compare(&[ok(None)], FP)
            .keys_warning()
            .is_none());
        // Not vulnerable before: every key of today is new.
        let clean = parse(&report("", &format!("[{}]", f("a", "ran", false)))).unwrap();
        let c = clean.compare(&[vuln(&["x", "y"])], FP);
        assert_eq!(c.keys_of_test("a").unwrap().new, ["x", "y"]);
    }

    #[test]
    fn parse_takes_only_well_formed_issue_keys() {
        let with = |vulnerable: bool, issues: &str| {
            parse(&report(
                "",
                &format!(
                    r#"[{{"test_id":"a","status":"ran","vulnerable":{vulnerable},"issues":{issues}}}]"#
                ),
            ))
        };
        let long = "a".repeat(64);
        let b = with(
            true,
            &format!(r#"["/.env","no-httponly:34b36454cab2","{long}","/.env"]"#),
        )
        .unwrap();
        assert_eq!(
            b.keys["a"],
            ["/.env", long.as_str(), "no-httponly:34b36454cab2"]
        );
        // Ignored on a finding that is not vulnerable, but still validated.
        assert!(with(false, r#"["x"]"#).unwrap().keys.is_empty());
        let too_long = format!(r#"["{long}a"]"#);
        for bad in [
            "null",
            "5",
            r#""x""#,
            "{}",
            "[1]",
            r#"[""]"#,
            r#"["SEKRIT key"]"#,
            r#"["\u001b[2JSEKRIT"]"#,
            r#"["SEKRIT:12345"]"#,
            r#"["SEKRIT:ABCDEF123456"]"#,
            r#"["SEKRIT:0123456789ab:0123456789ab"]"#,
            r#"[":0123456789ab"]"#,
            too_long.as_str(),
        ] {
            for vulnerable in [true, false] {
                let msg = with(vulnerable, bad).unwrap_err().to_string();
                assert!(msg.contains("issues is not a list"), "{bad}: {msg}");
                assert!(
                    !msg.contains("SEKRIT") && !msg.contains('\u{1b}') && !msg.contains("aaaa"),
                    "{msg}"
                );
            }
        }
    }

    #[test]
    fn parse_rejects_a_secret_shaped_key_and_no_real_one() {
        let with = |key: &str| {
            parse(&report(
                "",
                &format!(
                    r#"[{{"test_id":"a","status":"ran","vulnerable":true,"issues":["{key}"]}}]"#
                ),
            ))
        };
        let token = format!("ghp_{}", "a".repeat(36));
        let msg = with(&token).unwrap_err().to_string();
        assert!(
            msg.contains("issues is not a list") && !msg.contains("ghp_"),
            "{msg}"
        );
        let fixed = "missing unrestricted inline inline-attr eval any-source any-origin null-origin \
            lookalike-prefix lookalike-suffix reachable cross-read nosniff referrer-policy framing \
            hsts-missing hsts-weak server-version x-powered-by-version /.git/HEAD /.git/config /.env \
            /.DS_Store /backup.zip /actuator/env /openapi.json /swagger.json /api-docs /metrics \
            /server-status TRACE TRACK PUT DELETE trace-echo next redirect return_to";
        let hashed = ["no-httponly", "no-secure", "none-insecure", "invalid"]
            .map(|k| format!("{k}:34b36454cab2"));
        for key in fixed
            .split_whitespace()
            .chain(hashed.iter().map(String::as_str))
        {
            assert!(with(key).is_ok(), "{key}");
        }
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
