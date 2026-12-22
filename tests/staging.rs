//! Scanning a real staging from CI: credentials from the environment, a private CA, request timeouts and
//! several report formats in one run. The real binary against fixture servers on 127.0.0.1.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    // The target echoes the value in a header, which only the Markdown report shows.
    let server = serve(|req| http("200 OK", &format!("X-Echo: {SECRET}\r\n"), req));
    let url = url_of(&server);
    let dir = project(&url, BEARER_ENV);
    let out = run(
        dir.path(),
        &[
            "scan", &url, "--yes", "--only", "headers", "--format", "md", "--report", "-",
        ],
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
    assert!(report.to_lowercase().contains("x-echo"), "{report}");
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
    // The target would echo it without the space, and the mask would not match.
    refused(
        BEARER_ENV,
        &[("SENTIHELX_CRED_STAGING", "env-TOKEN-5e1f9a ".as_ref())],
        "value must not start or end with a space",
        "env-TOKEN",
    );
}

#[test]
fn identity_values_that_would_escape_the_mask_or_break_the_header_are_refused() {
    let identities = |a: &str| {
        format!(
            "[target.auth.identity_a]\ntype = \"bearer\"\n{a}\nresource_id = \"1\"\n\
             [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"bravo\"\nresource_id = \"2\"\n"
        )
    };
    for bad in [
        "alpha-TOKEN ",
        " alpha-TOKEN",
        "alpha-TOKEN\n",
        "alpha\tTOKEN",
    ] {
        refused(
            &identities("value_env = \"SENTIHELX_CRED_A\""),
            &[("SENTIHELX_CRED_A", bad.as_ref())],
            "identity_a: value has a space at either end",
            "TOKEN",
        );
    }
    refused(
        &identities("value = \"alpha-TOKEN \""),
        &[],
        "identity_a: value has a space at either end",
        "TOKEN",
    );
}

#[test]
fn an_llm_command_never_receives_the_credential_variables() {
    let server = ok_server();
    let url = url_of(&server);
    let dir = project(&url, BEARER_ENV);
    let cmd = if cfg!(windows) {
        "set > seen.txt"
    } else {
        "env > seen.txt"
    };
    let out = run(
        dir.path(),
        &["scan", &url, "--yes", "--only", "headers", "--llm-cmd", cmd],
        &[
            ("SENTIHELX_CRED_STAGING", SECRET.as_ref()),
            ("SENTIHELX_CRED_OTHER", "other-TOKEN-1".as_ref()),
            ("KEPT_VARIABLE", "kept".as_ref()),
        ],
    );
    let seen = std::fs::read_to_string(dir.path().join("seen.txt"))
        .unwrap_or_else(|e| panic!("{e}: {}", stderr(&out)));
    assert!(seen.contains("KEPT_VARIABLE=kept"), "{seen}");
    assert!(!seen.contains("SENTIHELX_CRED_"), "{seen}");
    assert!(!seen.contains(SECRET), "{seen}");
}

#[test]
fn value_env_identities_are_sent_masked_and_named_in_the_plan() {
    // Any signed-in user reads any resource, so the report carries the answers, and each one echoes both tokens in
    // a header.
    let server = serve(|req| {
        if !req.to_lowercase().contains("authorization: bearer") {
            return http("401 Unauthorized", "", "sign in");
        }
        http(
            "200 OK",
            "X-Echo: alpha-TOKEN-91ab33 bravo-TOKEN-77cd10\r\n",
            req.lines().next().unwrap_or(""),
        )
    });
    let url = url_of(&server);
    let dir = project(
        &url,
        "[target.auth.identity_a]\ntype = \"bearer\"\nvalue_env = \"SENTIHELX_CRED_A\"\nresource_id = \"1\"\n\
         [target.auth.identity_b]\ntype = \"bearer\"\nvalue_env = \"SENTIHELX_CRED_B\"\nresource_id = \"2\"\n",
    );
    let out = run(
        dir.path(),
        &[
            "scan", &url, "--yes", "--only", "idor", "--format", "md", "--report", "-",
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
    assert!(report.to_lowercase().contains("x-echo"), "{report}");
    assert!(!report.contains("bravo-TOKEN-77cd10"), "{report}");
    assert!(!report.contains("alpha-TOKEN-91ab33"), "{report}");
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

// ---- ca_file: a staging with an internal CA. The fixtures are a test CA, a server certificate for 127.0.0.1 that
// it signed (with its key) and an unrelated CA.

const CA: &str = include_str!("fixtures/tls/ca.pem");
const OTHER_CA: &str = include_str!("fixtures/tls/other-ca.pem");

/// HTTPS server with the fixture certificate. `hits` counts requests that got through the handshake.
fn tls_server() -> Server {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let cert = CertificateDer::from_pem_slice(include_bytes!("fixtures/tls/server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/tls/server.key")).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let counted = hits.clone();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let (config, counted) = (config.clone(), counted.clone());
            std::thread::spawn(move || {
                let connection = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(connection, socket);
                let mut chunk = [0u8; 4096];
                // Fails here when the client rejects the certificate.
                if tls.read(&mut chunk).map_or(true, |n| n == 0) {
                    return;
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = tls.write_all(http("200 OK", "", "hello").as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    Server { port, hits, seen }
}

fn https_url(s: &Server) -> String {
    format!("https://127.0.0.1:{}", s.port)
}

fn report(out: &Output) -> serde_json::Value {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    serde_json::from_slice(&out.stdout).unwrap()
}

/// `status` of the first finding of the scan of a project whose `ca_file` holds `pem`.
fn status_with_ca(pem: Option<&str>) -> String {
    let server = tls_server();
    let url = https_url(&server);
    let extra = if pem.is_some() {
        "ca_file = \"ca.pem\"\n"
    } else {
        ""
    };
    let dir = project(&url, extra);
    if let Some(pem) = pem {
        std::fs::write(dir.path().join("ca.pem"), pem).unwrap();
    }
    let doc = report(&scan_json(dir.path(), &url, &[]));
    doc["findings"][0]["status"].as_str().unwrap().to_owned()
}

#[test]
fn ca_file_adds_trust_and_verification_stays_on() {
    assert_eq!(status_with_ca(None), "degraded");
    assert_eq!(status_with_ca(Some(CA)), "ran");
    assert_eq!(status_with_ca(Some(OTHER_CA)), "degraded");
    // A bundle: every certificate in it counts, not only the first.
    assert_eq!(status_with_ca(Some(&format!("{OTHER_CA}{CA}"))), "ran");
}

#[test]
fn hsts_keys_reach_the_json_of_an_https_target() {
    let server = tls_server();
    let url = https_url(&server);
    let dir = project(&url, "ca_file = \"ca.pem\"\n");
    std::fs::write(dir.path().join("ca.pem"), CA).unwrap();
    let doc = report(&scan_json(dir.path(), &url, &[]));
    let basic = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["test_id"] == "headers-security-basic")
        .unwrap();
    assert_eq!(
        basic["issues"],
        serde_json::json!([
            "framing",
            "hsts-missing",
            "hsts-weak",
            "nosniff",
            "referrer-policy"
        ])
    );
}

#[test]
fn ca_file_is_relative_to_the_directory_of_targets_toml() {
    let server = tls_server();
    let url = https_url(&server);
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir_all(conf.join("certs")).unwrap();
    std::fs::write(conf.join("certs/ca.pem"), CA).unwrap();
    write_targets(&conf, &url, "ca_file = \"certs/ca.pem\"\n");
    let out = run(
        dir.path(),
        &[
            "scan",
            &url,
            "--yes",
            "--only",
            "headers",
            "--format",
            "json",
            "--report",
            "-",
            "--targets",
            "conf/targets.toml",
        ],
        &[],
    );
    assert_eq!(report(&out)["findings"][0]["status"], "ran");
    let err = stderr(&out);
    assert!(
        err.contains("CA file: certs/ca.pem (trusted for this target"),
        "{err}"
    );
}

#[test]
fn ca_file_is_trusted_only_for_its_own_target() {
    let (with, without) = (tls_server(), tls_server());
    let dir = project(&https_url(&with), "ca_file = \"ca.pem\"\n");
    std::fs::write(dir.path().join("ca.pem"), CA).unwrap();
    let mut targets = std::fs::read_to_string(dir.path().join("targets.toml")).unwrap();
    targets.push_str(&format!(
        "[[target]]\nurl = \"{}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\"]\n",
        https_url(&without)
    ));
    std::fs::write(dir.path().join("targets.toml"), targets).unwrap();
    let out = run(
        dir.path(),
        &["scan", "--all", "--yes", "--only", "headers"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(with.hits.load(Ordering::SeqCst) > 0);
    assert_eq!(without.hits.load(Ordering::SeqCst), 0, "{}", stderr(&out));
}

#[test]
fn a_bad_ca_file_stops_before_any_request() {
    // A second CA after the limit would be ignored without a word.
    let too_big = format!("{CA}{}{OTHER_CA}", "#\n".repeat(512 * 1024));
    let bad_block =
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n";
    for (content, message) in [
        (None, "ca_file: cannot read ca.pem"),
        (Some(""), "ca_file: ca.pem has no certificate"),
        (Some("hello\n"), "ca_file: ca.pem has no certificate"),
        (
            Some(include_str!("fixtures/tls/server.key")),
            "ca_file: ca.pem has no certificate",
        ),
        (
            Some(bad_block),
            "ca_file: ca.pem is not a valid certificate",
        ),
        (Some(&too_big), "ca_file: ca.pem is larger than 1 MiB"),
    ] {
        let server = ok_server();
        let url = url_of(&server);
        let dir = project(&url, "ca_file = \"ca.pem\"\n");
        if let Some(content) = content {
            std::fs::write(dir.path().join("ca.pem"), content).unwrap();
        }
        let out = scan_json(dir.path(), &url, &[]);
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{message}: {err}");
        assert!(err.contains(message), "{message}: {err}");
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);
    }
    refused(
        "ca_file = \".\"\n",
        &[],
        "ca_file: . is not a file",
        "cannot read",
    );
    #[cfg(windows)]
    refused(
        "ca_file = \"CON\"\n",
        &[],
        "ca_file: CON is not a file",
        "cannot read",
    );
    // Absolute paths are refused: the file is named from targets.toml, not from the machine it runs on.
    refused(
        "ca_file = \"/etc/ssl/ca.pem\"\n",
        &[],
        "ca_file: must be a path relative to the directory of targets.toml",
        "cannot read",
    );
}

#[test]
fn ca_file_changes_the_fingerprint_by_certificate_not_by_line_endings() {
    let server = ok_server();
    let url = url_of(&server);
    let fingerprint = |pem: Option<String>| {
        let dir = project(
            &url,
            if pem.is_some() {
                "ca_file = \"ca.pem\"\n"
            } else {
                ""
            },
        );
        if let Some(pem) = pem {
            std::fs::write(dir.path().join("ca.pem"), pem).unwrap();
        }
        let out = scan_json(dir.path(), &url, &[]);
        report(&out)["target"]["fingerprint"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let lf = CA.replace("\r\n", "\n");
    let one = fingerprint(Some(lf.clone()));
    assert_ne!(one, fingerprint(None));
    assert_eq!(one, fingerprint(Some(lf.replace('\n', "\r\n"))));
    assert_ne!(one, fingerprint(Some(OTHER_CA.to_owned())));
}

// ---- --timeout

/// `status` of the first finding against a target that takes `delay` to answer.
fn status_after(delay: Duration, extra: &[&str]) -> String {
    let server = serve(move |_| {
        std::thread::sleep(delay);
        http("200 OK", "", "slow")
    });
    let url = url_of(&server);
    let dir = project(&url, "");
    let mut args = vec![
        "scan", &url, "--yes", "--only", "headers", "--format", "json", "--report", "-",
    ];
    args.extend(extra);
    let doc = report(&run(dir.path(), &args, &[]));
    doc["findings"][0]["status"].as_str().unwrap().to_owned()
}

#[test]
fn timeout_sets_how_long_each_request_waits() {
    let slow = Duration::from_millis(1800);
    assert_eq!(status_after(slow, &["--timeout", "1"]), "timed_out");
    assert_eq!(status_after(slow, &["--timeout", "10"]), "ran");
}

#[test]
fn timeout_defaults_to_five_seconds() {
    assert_eq!(status_after(Duration::from_millis(3500), &[]), "ran");
    assert_eq!(status_after(Duration::from_millis(6500), &[]), "timed_out");
}

#[test]
fn timeout_outside_1_to_60_is_refused_before_any_request() {
    let server = ok_server();
    let url = url_of(&server);
    let dir = project(&url, "");
    for bad in ["0", "61", "1.5", "ten"] {
        let out = run(dir.path(), &["scan", &url, "--yes", "--timeout", bad], &[]);
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(2), "{bad}: {err}");
        assert!(err.contains("--timeout"), "{bad}: {err}");
    }
    for edge in ["1", "60"] {
        let out = run(
            dir.path(),
            &["scan", &url, "--dry-run", "--timeout", edge],
            &[],
        );
        assert_eq!(out.status.code(), Some(0), "{edge}: {}", stderr(&out));
    }
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
}

// ---- --format with several formats

#[test]
fn several_formats_write_one_report_each_from_a_single_scan() {
    let server = ok_server();
    let url = url_of(&server);
    let dir = project(&url, "");
    let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
    let single = run(
        dir.path(),
        &["scan", &url, "--yes", "--only", "headers"],
        &[],
    );
    assert_eq!(single.status.code(), Some(0), "{}", stderr(&single));
    let requests = server.hits.swap(0, Ordering::SeqCst);

    let out = run(
        dir.path(),
        &[
            "scan",
            &url,
            "--yes",
            "--only",
            "headers",
            "--format",
            "json,sarif,md",
        ],
        &[],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert_eq!(
        server.hits.load(Ordering::SeqCst),
        requests,
        "one scan only"
    );
    let json: serde_json::Value = serde_json::from_str(&read("sentihelx-report.json")).unwrap();
    assert_eq!(json["schema"], "sentihelx.report/1");
    let sarif: serde_json::Value = serde_json::from_str(&read("sentihelx-report.sarif")).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(read("sentihelx-report.md").starts_with('#'));
    for name in ["json", "sarif", "md"] {
        assert!(
            err.contains(&format!("Report: sentihelx-report.{name}")),
            "{err}"
        );
    }
}

#[test]
fn several_formats_and_several_targets_name_each_report_by_format_and_target() {
    let (a, b) = (ok_server(), ok_server());
    let dir = project(&url_of(&a), "");
    let mut targets = std::fs::read_to_string(dir.path().join("targets.toml")).unwrap();
    targets.push_str(&format!(
        "[[target]]\nurl = \"{}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\"]\n",
        url_of(&b)
    ));
    std::fs::write(dir.path().join("targets.toml"), targets).unwrap();
    let out = run(
        dir.path(),
        &[
            "scan",
            "--all",
            "--yes",
            "--only",
            "headers",
            "--format",
            "json,sarif",
        ],
        &[],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    for port in [a.port, b.port] {
        for ext in ["json", "sarif"] {
            let name = format!("sentihelx-report-127.0.0.1-{port}.{ext}");
            assert!(dir.path().join(&name).is_file(), "{name}: {err}");
        }
    }
}

#[test]
fn several_formats_refuse_a_single_report_path_and_repeats_before_any_request() {
    let server = ok_server();
    let url = url_of(&server);
    let dir = project(&url, "");
    std::fs::write(
        dir.path().join("paths.toml"),
        "[paths]\nreport = \"out.json\"\n",
    )
    .unwrap();
    let base = ["scan", url.as_str(), "--yes", "--format", "json,sarif"];
    let path_message = "--format with several formats writes one file per format";
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a OsStr)], i32, &'a str);
    let cases: [Case; 5] = [
        (&["--report", "out.json"], &[], 1, path_message),
        (&["--report", "-"], &[], 1, path_message),
        (
            &[],
            &[("SENTIHELX_REPORT", "out.json".as_ref())],
            1,
            path_message,
        ),
        (&["--config", "paths.toml"], &[], 1, path_message),
        (&["--format", "json"], &[], 1, "--format names json twice"),
    ];
    for (extra, envs, code, message) in cases {
        let mut args = base.to_vec();
        args.extend(extra);
        let out = run(dir.path(), &args, envs);
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(code), "{extra:?}: {err}");
        assert!(err.contains(message), "{extra:?}: {err}");
    }
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
    assert!(!dir.path().join("out.json").exists());
}

#[test]
fn the_gate_refuses_to_overwrite_its_baseline_with_any_of_the_formats() {
    let server = ok_server();
    let url = url_of(&server);
    let dir = project(&url, "");
    let first = run(
        dir.path(),
        &[
            "scan", &url, "--yes", "--only", "headers", "--format", "json",
        ],
        &[],
    );
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    server.hits.store(0, Ordering::SeqCst);
    // The default JSON name is the baseline here, and it is the second format.
    let out = run(
        dir.path(),
        &[
            "scan",
            &url,
            "--yes",
            "--only",
            "headers",
            "--format",
            "sarif,json",
            "--baseline",
            "sentihelx-report.json",
            "--fail-on",
            "low",
        ],
        &[],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("would overwrite the baseline"), "{err}");
    assert_eq!(server.hits.load(Ordering::SeqCst), 0);
}
