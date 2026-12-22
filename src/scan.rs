//! Single scan route shared by the CLI and the MCP server: authorization, path-override validation,
//! category filter, one-shot DNS pinning, the run, and the verdict-id assertion.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::config::{self, Catalog, ConfigError, Target, Targets};
use crate::llm::LlmError;
use crate::redact::redact_urls;
use crate::runner::{self, RunnerError};
use crate::triage::{self, LlmFailure, TriageError};
use crate::types::{Finding, Status, Verdict};

/// What to run: categories (`category` field of the catalog) or exact check ids (`id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    Categories(Vec<String>),
    #[cfg_attr(not(feature = "mcp"), allow(dead_code))] // only the MCP server consumes it
    Checks(Vec<String>),
}

/// `None` = every test.
pub type CheckFilter = Option<Selection>;

/// What a plain `scan` runs. `Quick` is the categories that need no credentials and touch only public pages.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Quick,
    Full,
}

pub const QUICK_CATEGORIES: [&str; 4] = ["headers", "cors", "cookies", "exposure"];

/// Categories of the enabled checks, sorted: the valid values of `--only`.
pub fn categories(catalog: &Catalog) -> Vec<String> {
    let mut all: Vec<String> = catalog
        .tests
        .iter()
        .filter(|t| t.enabled)
        .map(|t| t.category.clone())
        .collect();
    all.sort();
    all.dedup();
    all
}

/// `--only` wins over `--profile` (the CLI makes them exclusive); an unknown category is an error that lists
/// the valid ones, before any request.
pub fn resolve_filter(
    catalog: &Catalog,
    profile: Profile,
    only: Option<Vec<String>>,
) -> Result<CheckFilter, ConfigError> {
    let Some(only) = only else {
        return Ok(match profile {
            Profile::Full => None,
            Profile::Quick => Some(Selection::Categories(
                QUICK_CATEGORIES.map(String::from).to_vec(),
            )),
        });
    };
    let valid = categories(catalog);
    // An empty list would run zero checks and report success; refuse it like `--only ""`.
    if only.is_empty() {
        return Err(ConfigError::UnknownCategory {
            given: String::new(),
            valid,
        });
    }
    if let Some(bad) = only.iter().find(|c| !valid.contains(c)) {
        return Err(ConfigError::UnknownCategory {
            given: bad.clone(),
            valid,
        });
    }
    Ok(Some(Selection::Categories(only)))
}

/// Exact check ids (as `list_checks` shows them); an unknown or empty list is an error that lists the valid
/// ids, before any request.
#[cfg_attr(not(feature = "mcp"), allow(dead_code))] // only the MCP server consumes it
pub fn resolve_checks(catalog: &Catalog, ids: Vec<String>) -> Result<CheckFilter, ConfigError> {
    let valid: Vec<String> = catalog
        .tests
        .iter()
        .filter(|t| t.enabled)
        .map(|t| t.id.clone())
        .collect();
    let bad = if ids.is_empty() {
        Some(String::new())
    } else {
        ids.iter().find(|i| !valid.contains(i)).cloned()
    };
    match bad {
        Some(given) => Err(ConfigError::UnknownCheckId { given, valid }),
        None => Ok(Some(Selection::Checks(ids))),
    }
}

#[derive(Debug)]
pub enum AuthError {
    /// The URL is not in the allowlist. Display redacts embedded credentials.
    NotListed(String),
    /// The origin has several entries and none at its root: the URL must name one by its `base_path`.
    Ambiguous {
        origin: String,
        choices: Vec<String>,
    },
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotListed(url) => write!(
                f,
                "target not authorized in targets.toml: {}",
                redact_urls(url)
            ),
            // The choices are listed entries: their base_path is validated never to hold maskable text.
            Self::Ambiguous { origin, choices } => write!(
                f,
                "{origin} has {} entries in targets.toml and none without base_path. Fix: pass one of {}",
                choices.len(),
                redact_urls(&choices.join(", "))
            ),
        }
    }
}

impl std::error::Error for AuthError {}

/// The allowlist entry for `url`, compared as `init` does (`config::canonical_url`: host case, default port,
/// trailing slash). A path in `url` names the entry with that `base_path` (`config::scan_key`); an origin names
/// the entry without one, or the only entry of that origin. Nothing runs against a URL that is not listed, and
/// the caller scans the listed entry, never `url`.
pub fn authorize<'a>(targets: &'a Targets, url: &str) -> Result<&'a Target, AuthError> {
    let denied = || AuthError::NotListed(url.to_owned());
    let (origin, base) = config::scan_key(url).map_err(|_| denied())?;
    let same: Vec<&Target> = targets
        .targets
        .iter()
        .filter(|t| {
            config::validate_target_url(&t.url).is_ok_and(|u| config::canonical_url(&u) == origin)
        })
        .collect();
    if let Some(t) = same.iter().find(|t| t.base_path == base) {
        return Ok(t);
    }
    match (base, same.as_slice()) {
        // Before #19 an origin had one entry, and its origin named it even with a base_path: keep that.
        (None, [only]) => Ok(only),
        (None, [_, _, ..]) => Err(AuthError::Ambiguous {
            origin,
            choices: same.iter().map(|t| t.scan_url()).collect(),
        }),
        _ => Err(denied()),
    }
}

#[derive(Debug)]
pub enum ScanError {
    /// `[target.paths]` names a test that the catalog does not have (or an invalid path).
    PathOverrides(ConfigError),
    /// `[target.credential]` expired: nothing was sent.
    CredentialExpired(ConfigError),
    /// DNS or IP policy rejected the target; no request was sent.
    Resolve(RunnerError),
    Clock(time::error::Format),
    /// The id assertion failed: verdict ids do not match finding ids.
    Triage(TriageError),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathOverrides(e) | Self::CredentialExpired(e) => write!(f, "{e}"),
            Self::Resolve(e) => write!(f, "{e}"),
            Self::Clock(e) => write!(f, "could not format the current time: {e}"),
            Self::Triage(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ScanError {}

/// A validated scan plan: the filtered catalog and the IP pinned for the whole run.
pub struct Prepared {
    pub catalog: Catalog,
    pub addr: SocketAddr,
    /// How long each request waits; `--timeout` replaces the default.
    pub timeout: Duration,
}

/// Everything that can fail before the first request: path overrides (against the full catalog), an expired
/// `[target.credential]`, the category filter, and the single DNS resolution.
pub fn prepare(
    catalog: &Catalog,
    target: &Target,
    filter: &CheckFilter,
) -> Result<Prepared, ScanError> {
    config::validate_path_overrides(target, catalog).map_err(ScanError::PathOverrides)?;
    config::check_credential_fresh(target, OffsetDateTime::now_utc())
        .map_err(ScanError::CredentialExpired)?;
    let mut catalog = catalog.clone();
    match filter {
        Some(Selection::Categories(c)) => catalog.tests.retain(|t| c.contains(&t.category)),
        Some(Selection::Checks(ids)) => catalog.tests.retain(|t| ids.contains(&t.id)),
        None => {}
    }
    let addr = runner::resolve_target(target).map_err(ScanError::Resolve)?;
    Ok(Prepared {
        catalog,
        addr,
        timeout: runner::REQUEST_TIMEOUT,
    })
}

/// Raw result of the run, before triage.
pub struct Run {
    pub findings: Vec<Finding>,
    pub generated_at: String,
}

/// Sends the requests of `prepared` to `addr`. `on_finding` fires once per test, in order.
pub fn execute(
    prepared: &Prepared,
    target: &Target,
    on_finding: &mut dyn FnMut(&Finding),
) -> Result<Run, ScanError> {
    // Checked again here: a confirmation prompt or earlier targets in a batch may outlast the credential.
    config::check_credential_fresh(target, OffsetDateTime::now_utc())
        .map_err(ScanError::CredentialExpired)?;
    let generated_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(ScanError::Clock)?;
    let findings = runner::run_with_timeout(
        &prepared.catalog,
        target,
        prepared.addr,
        &generated_at,
        prepared.timeout,
        on_finding,
    );
    Ok(Run {
        findings,
        generated_at,
    })
}

#[cfg_attr(not(feature = "mcp"), allow(dead_code))] // only the MCP server consumes it
pub struct ScanOutcome {
    pub findings: Vec<Finding>,
    pub verdicts: Vec<Verdict>,
    pub anomalies: Vec<String>,
    pub fingerprint: String,
    pub generated_at: String,
}

/// Full no-LLM scan: `prepare` + `execute` + `triage::merge` (labelled like the CLI without a backend:
/// `llm_unavailable` when something ran) + `assert_ids`.
/// The CLI runs `prepare`/`execute` itself because it prints the plan, confirms and triages with an LLM
/// in between; `triage::publish` makes the same `assert_ids` check before it renders.
#[cfg_attr(not(feature = "mcp"), allow(dead_code))] // only the MCP server consumes it; unit-tested below
pub fn scan_core(
    catalog: &Catalog,
    target: &Target,
    filter: &CheckFilter,
    on_finding: &mut dyn FnMut(&Finding),
) -> Result<ScanOutcome, ScanError> {
    let prepared = prepare(catalog, target, filter)?;
    let Run {
        findings,
        generated_at,
    } = execute(&prepared, target, on_finding)?;
    // Same call the CLI makes without a backend, so both report `llm_unavailable` and not `degraded`.
    let llm = if findings.iter().any(|f| f.status == Status::Ran) {
        Err(LlmFailure::from(LlmError::NotConfigured))
    } else {
        Ok(vec![])
    };
    let merged = triage::merge(&findings, llm);
    triage::assert_ids(&findings, &merged.verdicts).map_err(ScanError::Triage)?;
    Ok(ScanOutcome {
        findings,
        verdicts: merged.verdicts,
        anomalies: merged.anomalies,
        fingerprint: config::target_fingerprint(target),
        generated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Source;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn targets(urls: &[&str]) -> Targets {
        let src: String = urls
            .iter()
            .map(|u| format!("[[target]]\nurl = \"{u}\"\nowner = true\n"))
            .collect();
        config::load_targets(&src).unwrap()
    }

    #[test]
    fn prepare_refuses_an_expired_credential_before_resolving_the_host() {
        // A host that cannot resolve: if DNS ran first, the error would be `Resolve`.
        let t = config::load_targets(
            "[[target]]\nurl = \"https://no-such-host.invalid\"\nowner = true\n\
             [target.credential]\ntype = \"bearer\"\nvalue = \"CANARY-expired-1\"\nexpires_at = \"2020-01-01T00:00:00Z\"\n",
        )
        .unwrap();
        let catalog = config::load_catalog(config::DEFAULT_CATALOG).unwrap();
        let Err(e) = prepare(&catalog, &t.targets[0], &None) else {
            panic!("an expired credential must not prepare");
        };
        assert!(matches!(e, ScanError::CredentialExpired(_)), "{e}");
        assert!(e.to_string().contains("2020-01-01T00:00:00Z"), "{e}");
        assert!(!e.to_string().contains("CANARY-expired-1"), "{e}");
    }

    #[test]
    fn execute_refuses_a_credential_that_expired_after_prepare() {
        let t = config::load_targets(
            "[[target]]\nurl = \"http://127.0.0.1:9\"\nowner = true\n\
             [target.credential]\ntype = \"bearer\"\nvalue = \"CANARY-expired-2\"\nexpires_at = \"2020-01-01T00:00:00Z\"\n",
        )
        .unwrap();
        let prepared = Prepared {
            catalog: config::load_catalog(config::DEFAULT_CATALOG).unwrap(),
            addr: "127.0.0.1:9".parse().unwrap(),
            timeout: runner::REQUEST_TIMEOUT,
        };
        let Err(e) = execute(&prepared, &t.targets[0], &mut |_| {
            panic!("no check may run")
        }) else {
            panic!("an expired credential must not execute");
        };
        assert!(matches!(e, ScanError::CredentialExpired(_)), "{e}");
    }

    #[test]
    fn authorize_accepts_a_listed_url_ignoring_trailing_slash() {
        let t = targets(&["https://a.example.com", "https://b.example.com/"]);
        assert_eq!(
            authorize(&t, "https://a.example.com/").unwrap().url,
            "https://a.example.com"
        );
        assert_eq!(
            authorize(&t, "https://b.example.com").unwrap().url,
            "https://b.example.com/"
        );
    }

    #[test]
    fn authorize_accepts_a_listed_url_spelled_differently() {
        let t = targets(&["http://localhost:3000", "https://b.example.com/"]);
        for (url, listed) in [
            ("HTTP://LOCALHOST:3000/", "http://localhost:3000"),
            ("http://localhost:3000//", "http://localhost:3000"),
            ("https://B.example.com:443", "https://b.example.com/"),
        ] {
            let got = authorize(&t, url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(got.url, listed, "{url}");
        }
    }

    #[test]
    fn authorize_returns_the_entry_with_its_base_path_and_a_path_only_selects_a_listed_one() {
        let t = config::load_targets(
            "[[target]]\nurl = \"https://a.example.com\"\nowner = true\nbase_path = \"/app\"\n\
             [[target]]\nurl = \"https://b.example.com\"\nowner = true\n",
        )
        .unwrap();
        let a = authorize(&t, "https://A.example.com:443/").unwrap();
        assert_eq!(a.base_path.as_deref(), Some("/app"));
        assert_eq!(
            authorize(&t, "https://b.example.com").unwrap().base_path,
            None
        );
        // A path selects the entry with that base_path; one no entry has is not listed.
        assert!(std::ptr::eq(
            authorize(&t, "https://a.example.com/app/").unwrap(),
            a
        ));
        assert!(authorize(&t, "https://a.example.com/other").is_err());
        assert!(authorize(&t, "https://b.example.com/app").is_err());
    }

    #[test]
    fn authorize_picks_among_several_prefixes_of_one_origin() {
        let src = |bases: &[Option<&str>]| {
            bases
                .iter()
                .map(|b| {
                    let base = b.map_or(String::new(), |b| format!("base_path = \"{b}\"\n"));
                    format!("[[target]]\nurl = \"https://h.test\"\nowner = true\n{base}")
                })
                .collect::<String>()
        };
        let base_of = |t: &Targets, url: &str| authorize(t, url).map(|t| t.base_path.clone());
        let t = config::load_targets(&src(&[Some("/app"), None, Some("/admin-app")])).unwrap();
        assert_eq!(base_of(&t, "https://h.test").unwrap(), None);
        assert_eq!(
            base_of(&t, "https://h.test/app").unwrap().as_deref(),
            Some("/app")
        );
        assert_eq!(
            base_of(&t, "https://h.test/admin-app").unwrap().as_deref(),
            Some("/admin-app")
        );
        assert!(matches!(
            base_of(&t, "https://h.test/ap"),
            Err(AuthError::NotListed(_))
        ));

        let t = config::load_targets(&src(&[Some("/app"), Some("/admin-app")])).unwrap();
        let e = authorize(&t, "https://h.test/").unwrap_err();
        assert!(matches!(e, AuthError::Ambiguous { .. }), "{e:?}");
        assert_eq!(
            e.to_string(),
            "https://h.test has 2 entries in targets.toml and none without base_path. Fix: pass one of https://h.test/app, https://h.test/admin-app"
        );
    }

    #[test]
    fn authorize_rejects_an_unlisted_url_and_redacts_credentials() {
        let t = targets(&["https://a.example.com"]);
        for url in [
            "https://evil.example.com",
            "https://a.example.com.evil.io",
            "https://a.example.com:8443",
            "http://a.example.com",
        ] {
            assert!(authorize(&t, url).is_err(), "{url}");
        }
        let msg = authorize(&t, "https://u:hunter2secret@x.example.com")
            .unwrap_err()
            .to_string();
        assert!(msg.contains("target not authorized"), "{msg}");
        assert!(!msg.contains("hunter2secret"), "{msg}");
    }

    /// Answers every request with a bare 200 until the process exits; returns the port and a hit counter.
    fn serve_ok() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut s) = conn else { continue };
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        (port, hits)
    }

    fn local_target(port: u16) -> Target {
        let src = format!(
            "[[target]]\nurl = \"http://127.0.0.1:{port}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n"
        );
        config::load_targets(&src).unwrap().targets.remove(0)
    }

    #[test]
    fn scan_core_runs_only_the_filtered_categories_and_covers_every_finding() {
        let (port, hits) = serve_ok();
        let target = local_target(port);
        let catalog = config::load_catalog(config::DEFAULT_CATALOG).unwrap();
        let filter: CheckFilter = Some(Selection::Categories(vec![
            "cookies".into(),
            "exposure".into(),
        ]));
        let expected: Vec<&str> = catalog
            .tests
            .iter()
            .filter(|t| t.category == "cookies" || t.category == "exposure")
            .map(|t| t.id.as_str())
            .collect();
        assert_eq!(expected.len(), 3, "the embedded catalog changed shape");

        let mut progress = 0;
        let out = scan_core(&catalog, &target, &filter, &mut |_| progress += 1).unwrap();

        let ids: Vec<&str> = out.findings.iter().map(|f| f.test_id.as_str()).collect();
        assert_eq!(ids, expected);
        assert_eq!(progress, 3);
        assert_eq!(out.verdicts.len(), out.findings.len());
        assert_eq!(out.fingerprint, config::target_fingerprint(&target));
        assert!(out.anomalies.is_empty());
        assert!(!out.generated_at.is_empty());
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) > 0);
        // No LLM: every executed finding stays in needs_review labelled `llm_unavailable`, like the CLI.
        for (f, v) in out.findings.iter().zip(&out.verdicts) {
            assert_eq!(f.id, v.finding_id);
            if f.status == Status::Ran {
                assert_eq!(v.source, Source::LlmUnavailable, "{v:?}");
            }
        }
    }

    fn embedded() -> Catalog {
        config::load_catalog(config::DEFAULT_CATALOG).unwrap()
    }

    #[test]
    fn resolve_filter_full_is_everything_and_quick_is_the_public_categories() {
        let c = embedded();
        assert_eq!(resolve_filter(&c, Profile::Full, None), Ok(None));
        let Some(Selection::Categories(quick)) = resolve_filter(&c, Profile::Quick, None).unwrap()
        else {
            panic!("quick is a category selection");
        };
        assert_eq!(quick, ["headers", "cors", "cookies", "exposure"]);
        // Quick never reaches a check that needs credentials.
        for t in c.tests.iter().filter(|t| quick.contains(&t.category)) {
            assert!(!runner::NEEDS_AUTH.contains(&t.check.as_str()), "{}", t.id);
        }
        // Every quick category exists in the shipped catalog (a rename must not silently empty it).
        for cat in &quick {
            assert!(categories(&c).contains(cat), "{cat}");
        }
    }

    #[test]
    fn resolve_filter_only_wins_over_the_profile_and_validates_against_the_catalog() {
        let c = embedded();
        assert_eq!(
            resolve_filter(&c, Profile::Quick, Some(vec!["idor".into(), "auth".into()])),
            Ok(Some(Selection::Categories(vec![
                "idor".into(),
                "auth".into()
            ])))
        );
        let e =
            resolve_filter(&c, Profile::Full, Some(vec!["cors".into(), "foo".into()])).unwrap_err();
        assert_eq!(
            e,
            ConfigError::UnknownCategory {
                given: "foo".into(),
                valid: [
                    "auth", "cookies", "cors", "exposure", "headers", "idor", "methods", "redirect"
                ]
                .map(String::from)
                .to_vec(),
            }
        );
        assert!(e.to_string().contains(
            "Valid categories: auth, cookies, cors, exposure, headers, idor, methods, redirect"
        ));
    }

    #[test]
    fn resolve_checks_accepts_catalog_ids_and_lists_them_when_one_is_unknown_or_none_given() {
        let c = embedded();
        assert_eq!(
            resolve_checks(&c, vec!["cookies-flags".into()]),
            Ok(Some(Selection::Checks(vec!["cookies-flags".into()])))
        );
        for ids in [vec!["cookies-flags".into(), "cookies".into()], vec![]] {
            let e = resolve_checks(&c, ids).unwrap_err();
            assert!(matches!(e, ConfigError::UnknownCheckId { .. }), "{e}");
            assert!(
                e.to_string()
                    .contains("Valid checks: headers-csp-script-unsafe"),
                "{e}"
            );
        }
    }

    #[test]
    fn resolve_filter_rejects_an_empty_only_list_instead_of_running_nothing() {
        let c = embedded();
        for profile in [Profile::Quick, Profile::Full] {
            let e = resolve_filter(&c, profile, Some(vec![])).unwrap_err();
            assert!(matches!(&e, ConfigError::UnknownCategory { given, .. } if given.is_empty()));
            assert!(e.to_string().contains("Valid categories: auth,"), "{e}");
        }
    }

    #[test]
    fn resolve_filter_does_not_accept_the_category_of_a_disabled_check() {
        let c = config::load_catalog(
            "[[test]]\nid=\"a\"\ncategory=\"x\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"cookie_flags\"\ncriterion=\"c\"\n\
             [[test]]\nid=\"b\"\ncategory=\"dead\"\nseverity=\"low\"\nmethod=\"GET\"\npath=\"/\"\ncheck=\"old\"\nenabled=false\nreason=\"r\"\n",
        )
        .unwrap();
        assert!(resolve_filter(&c, Profile::Full, Some(vec!["dead".into()])).is_err());
        assert!(resolve_filter(&c, Profile::Full, Some(vec!["x".into()])).is_ok());
    }

    #[test]
    fn scan_core_without_filter_runs_the_whole_catalog() {
        let (port, _) = serve_ok();
        let target = local_target(port);
        let catalog = config::load_catalog(config::DEFAULT_CATALOG).unwrap();
        let out = scan_core(&catalog, &target, &None, &mut |_| {}).unwrap();
        assert_eq!(out.findings.len(), catalog.tests.len());
    }

    #[test]
    fn prepare_rejects_a_path_override_for_an_unknown_test_before_resolving() {
        let target = config::load_targets(
            "[[target]]\nurl = \"http://127.0.0.1:9\"\nowner = true\nallow_private = true\n[target.paths]\nno-such-test = \"/x\"\n",
        )
        .unwrap()
        .targets
        .remove(0);
        let catalog = config::load_catalog(config::DEFAULT_CATALOG).unwrap();
        assert!(matches!(
            prepare(&catalog, &target, &None),
            Err(ScanError::PathOverrides(_))
        ));
    }
}
