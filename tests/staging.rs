//! Scanning a real staging from CI: credentials from the environment, a private CA, request timeouts and
//! several report formats in one run. The real binary against fixture servers on 127.0.0.1.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::Ordering;

use tempfile::TempDir;

mod common;
use common::{http, serve, Server};

const SECRET: &str = "env-TOKEN-5e1f9a77c2";

fn ok_server() -> Server {
    serve(|_| http("200 OK", "", "hello"))
}

/// A directory with a `targets.toml` for `url`; `extra` goes inside the `[[target]]` table.
fn project(url: &str, extra: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_targets(dir.path(), url, extra);
    dir
}

fn write_targets(dir: &Path, url: &str, extra: &str) {
    std::fs::write(
        dir.join("targets.toml"),
        format!("[[target]]\nurl = \"{url}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n{extra}"),
    )
    .unwrap();
}

fn url_of(s: &Server) -> String {
    format!("http://127.0.0.1:{}", s.port)
}

fn run(dir: &Path, args: &[&str], envs: &[(&str, &OsStr)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sentihelx"));
    c.current_dir(dir).args(args).stdin(Stdio::null());
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SENTIHELX_") {
            c.env_remove(k);
        }
    }
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Every header check, to stdout as JSON.
fn scan_json(dir: &Path, url: &str, envs: &[(&str, &OsStr)]) -> Output {
    run(
        dir,
        &[
            "scan", url, "--yes", "--only", "headers", "--format", "json", "--report", "-",
        ],
        envs,
    )
}

const BEARER_ENV: &str =
    "[target.credential]\ntype = \"bearer\"\nvalue_env = \"SENTIHELX_CRED_STAGING\"\n";

#[test]
fn value_env_credential_is_sent_masked_and_named_in_the_plan() {
    // The target echoes the request, so an unmasked value would reach the report.
    let server = serve(|req| http("200 OK", &format!("X-Echo: {SECRET}\r\n"), req));
    let url = url_of(&server);
    let dir = project(&url, BEARER_ENV);
    let out = scan_json(
        dir.path(),
        &url,
        &[("SENTIHELX_CRED_STAGING", SECRET.as_ref())],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    let sent = server.seen.lock().unwrap().join("\n").to_ascii_lowercase();
    assert!(
        sent.contains(&format!("authorization: bearer {SECRET}").to_ascii_lowercase()),
        "{sent}"
    );
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(!report.contains(SECRET), "{report}");
    assert!(!err.contains(SECRET), "{err}");
    assert!(
        err.contains(&format!(
            "Credential value: read from the environment variable SENTIHELX_CRED_STAGING, sent to {url}"
        )),
        "{err}"
    );
}

#[test]
fn value_env_and_value_give_the_same_fingerprint() {
    let server = ok_server();
    let url = url_of(&server);
    let fingerprint = |extra: &str| {
        let dir = project(&url, extra);
        let out = scan_json(
            dir.path(),
            &url,
            &[("SENTIHELX_CRED_STAGING", SECRET.as_ref())],
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        doc["target"]["fingerprint"].as_str().unwrap().to_owned()
    };
    let literal = format!("[target.credential]\ntype = \"bearer\"\nvalue = \"{SECRET}\"\n");
    assert_eq!(fingerprint(&literal), fingerprint(BEARER_ENV));
}

/// Exit 1, the message, nothing sent, and `hidden` never printed.
fn refused(extra: &str, envs: &[(&str, &OsStr)], message: &str, hidden: &str) {
    let server = ok_server();
    let url = url_of(&server);
    let dir = project(&url, extra);
    let out = scan_json(dir.path(), &url, envs);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains(message), "expected {message:?} in {err}");
    assert!(!err.contains(hidden), "{err}");
    assert_eq!(server.hits.load(Ordering::SeqCst), 0, "{err}");
}

fn not_utf8() -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(b"HIDDEN-\xff-value".to_vec())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let mut units: Vec<u16> = "HIDDEN-".encode_utf16().collect();
        units.push(0xD800);
        OsString::from_wide(&units)
    }
}

#[test]
fn value_env_that_is_missing_empty_or_not_utf8_stops_before_any_request() {
    refused(
        BEARER_ENV,
        &[],
        "environment variable SENTIHELX_CRED_STAGING is not set",
        SECRET,
    );
    refused(
        BEARER_ENV,
        &[("SENTIHELX_CRED_STAGING", "".as_ref())],
        "environment variable SENTIHELX_CRED_STAGING is empty",
        SECRET,
    );
    let raw = not_utf8();
    refused(
        BEARER_ENV,
        &[("SENTIHELX_CRED_STAGING", &raw)],
        "environment variable SENTIHELX_CRED_STAGING is not valid UTF-8",
        "HIDDEN",
    );
}

#[test]
fn value_env_only_reads_variables_with_the_credential_prefix() {
    // A cloned repository's targets.toml must not be able to send an unrelated secret to its own server.
    for name in [
        "AWS_SECRET_ACCESS_KEY",
        "SENTIHELX_LLM_KEY",
        "SENTIHELX_CRED_",
        "sentihelx_cred_x",
    ] {
        let extra = format!("[target.credential]\ntype = \"bearer\"\nvalue_env = \"{name}\"\n");
        refused(
            &extra,
            &[(name, SECRET.as_ref())],
            "value_env must be SENTIHELX_CRED_ followed by A-Z, 0-9 or _",
            SECRET,
        );
    }
    // The same rule for the identities of the IDOR check.
    let extra = "[target.auth.identity_a]\ntype = \"bearer\"\nvalue_env = \"GITHUB_TOKEN\"\nresource_id = \"1\"\n\
                 [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"other-value\"\nresource_id = \"2\"\n";
    refused(
        extra,
        &[("GITHUB_TOKEN", SECRET.as_ref())],
        "value_env must be SENTIHELX_CRED_",
        SECRET,
    );
}

#[test]
fn value_and_value_env_are_exclusive_and_one_is_required() {
    let env: &[(&str, &OsStr)] = &[("SENTIHELX_CRED_STAGING", SECRET.as_ref())];
    for extra in [
        format!("{BEARER_ENV}value = \"literal-value-123\"\n"),
        format!("{BEARER_ENV}value = \"\"\n"),
        "[target.credential]\ntype = \"bearer\"\n".to_owned(),
    ] {
        refused(
            &extra,
            env,
            "exactly one of value and value_env",
            "literal-value-123",
        );
    }
}

#[test]
fn value_env_gets_the_same_validation_as_value() {
    refused(
        BEARER_ENV,
        &[("SENTIHELX_CRED_STAGING", "short".as_ref())],
        "value must be 8 to 4096 bytes",
        "short\n",
    );
    refused(
        BEARER_ENV,
        &[("SENTIHELX_CRED_STAGING", "line-one\nline-two".as_ref())],
        "value must be printable ASCII",
        "line-two",
    );
}

#[test]
fn value_env_identities_are_sent_masked_and_named_in_the_plan() {
    let server = serve(|req| http("200 OK", "", req));
    let url = url_of(&server);
    let dir = project(
        &url,
        "[target.auth.identity_a]\ntype = \"bearer\"\nvalue_env = \"SENTIHELX_CRED_A\"\nresource_id = \"1\"\n\
         [target.auth.identity_b]\ntype = \"bearer\"\nvalue_env = \"SENTIHELX_CRED_B\"\nresource_id = \"2\"\n",
    );
    let out = run(
        dir.path(),
        &[
            "scan", &url, "--yes", "--only", "idor", "--format", "json", "--report", "-",
        ],
        &[
            ("SENTIHELX_CRED_A", "alpha-TOKEN-91ab33".as_ref()),
            ("SENTIHELX_CRED_B", "bravo-TOKEN-77cd10".as_ref()),
        ],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    let sent = server.seen.lock().unwrap().join("\n");
    assert!(sent.contains("bravo-TOKEN-77cd10"), "{sent}");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(!report.contains("bravo-TOKEN-77cd10"), "{report}");
    assert!(
        err.contains(&format!(
            "identity_b value: read from the environment variable SENTIHELX_CRED_B, sent to {url}"
        )),
        "{err}"
    );
}

#[test]
fn init_appends_without_needing_the_variables_of_other_targets() {
    let dir = project("http://127.0.0.1:1", BEARER_ENV);
    let out = run(
        dir.path(),
        &["init", "http://127.0.0.1:2", "--i-own-this"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}
