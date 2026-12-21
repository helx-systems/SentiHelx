//! The ownership prompts under a real pseudo-terminal. Unix only: rexpect drives a pty through `fork` and
//! `openpt`, which Windows does not have; the no-terminal paths are covered in `cli.rs` on every platform.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

use rexpect::process::WaitStatus;
use rexpect::session::{spawn_command, PtySession};

mod common;
use common::{http, serve};

/// `EXIT_DECLINED` in `src/main.rs`; repeated here because the binary keeps it private.
const EXIT_DECLINED: i32 = 2;
const TIMEOUT_MS: u64 = 10_000;

/// Starts the binary with a terminal as stdin, stdout and stderr, in `dir`, with no `SENTIHELX_*` inherited.
fn spawn(dir: &Path, args: &[&str]) -> PtySession {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sentihelx"));
    c.current_dir(dir)
        .args(args)
        .env("TERM", "xterm-256color")
        .env_remove("SENTIHELX_LLM_CMD")
        .env_remove("SENTIHELX_LLM_KEY")
        .env_remove("SENTIHELX_LLM")
        .env_remove("SENTIHELX_TARGETS")
        .env_remove("SENTIHELX_CATALOG")
        .env_remove("SENTIHELX_REPORT");
    spawn_command(c, Some(TIMEOUT_MS)).unwrap()
}

/// Waits for the process to end; returns its exit code and the terminal output not read yet.
fn finish(mut s: PtySession) -> (i32, String) {
    let rest = s.exp_eof().unwrap();
    match s.process().wait().unwrap() {
        WaitStatus::Exited(_, code) => (code, rest),
        other => panic!("did not exit normally: {other:?}\n{rest}"),
    }
}

/// One keystroke. The writer is line-buffered, so without the flush the key never reaches the prompt.
fn press(s: &mut PtySession, key: &str) {
    s.send(key).unwrap();
    s.flush().unwrap();
}

fn ownership_prompt(url: &str) -> String {
    format!("Do you own or have permission to test {url}? [y/N]")
}

const OTHER_TARGET: &str = "[[target]]\nurl = \"http://127.0.0.1:9\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\"]\n";

/// The `[[target]]` entries of `targets.toml`: (url, owner).
fn listed(dir: &Path) -> Vec<(String, bool)> {
    let src = std::fs::read_to_string(dir.join("targets.toml")).unwrap();
    let t: toml::Table = src.parse().unwrap();
    t.get("target")
        .and_then(toml::Value::as_array)
        .map(|a| {
            a.iter()
                .map(|e| {
                    (
                        e["url"].as_str().unwrap().to_owned(),
                        e["owner"].as_bool().unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn init_with_y_adds_the_target_with_owner_true() {
    let dir = tempfile::tempdir().unwrap();
    let url = "http://127.0.0.1:18080";
    let mut s = spawn(dir.path(), &["init", url]);
    s.exp_string(&ownership_prompt(url)).unwrap();
    press(&mut s, "y");
    let (code, rest) = finish(s);
    assert_eq!(code, 0, "{rest}");
    assert!(
        rest.contains(&format!("Added {url} to targets.toml.")),
        "{rest}"
    );
    assert_eq!(listed(dir.path()), [(url.to_owned(), true)]);
}

#[test]
fn init_with_n_exits_declined_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let url = "http://127.0.0.1:18080";
    let mut s = spawn(dir.path(), &["init", url]);
    s.exp_string(&ownership_prompt(url)).unwrap();
    press(&mut s, "n");
    let (code, rest) = finish(s);
    assert_eq!(code, EXIT_DECLINED, "{rest}");
    assert!(
        rest.contains("ownership not confirmed: nothing was written"),
        "{rest}"
    );
    assert!(!dir.path().join("targets.toml").exists());
}

#[test]
fn init_with_enter_takes_the_default_no_and_leaves_the_file_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    std::fs::write(&path, OTHER_TARGET).unwrap();
    let url = "http://127.0.0.1:18080";
    let mut s = spawn(dir.path(), &["init", url]);
    s.exp_string(&ownership_prompt(url)).unwrap();
    press(&mut s, "\r");
    let (code, rest) = finish(s);
    assert_eq!(code, EXIT_DECLINED, "{rest}");
    assert!(
        rest.contains("ownership not confirmed: nothing was written"),
        "{rest}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), OTHER_TARGET);
}

#[test]
fn scan_of_an_unlisted_url_with_n_exits_declined_and_sends_nothing() {
    let t = serve(|_| http("200 OK", "", "hello"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    std::fs::write(&path, "").unwrap();
    let url = format!("http://127.0.0.1:{}", t.port);
    let mut s = spawn(dir.path(), &["scan", &url]);
    s.exp_string(&format!("{url} is not in targets.toml."))
        .unwrap();
    s.exp_string(&ownership_prompt(&url)).unwrap();
    press(&mut s, "n");
    let (code, rest) = finish(s);
    assert_eq!(code, EXIT_DECLINED, "{rest}");
    assert_eq!(std::fs::read(&path).unwrap(), b"");
    assert_eq!(t.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn scan_of_an_unlisted_url_with_y_adds_it_and_scans_with_the_new_entry() {
    let t = serve(|_| http("200 OK", "", "hello"));
    let dir = tempfile::tempdir().unwrap();
    let url = format!("http://127.0.0.1:{}", t.port);
    // --dry-run: the plan is built from the entry just written, and no request is sent.
    let mut s = spawn(dir.path(), &["scan", &url, "--dry-run"]);
    s.exp_string(&ownership_prompt(&url)).unwrap();
    press(&mut s, "y");
    let (code, rest) = finish(s);
    assert_eq!(code, 0, "{rest}");
    assert!(
        rest.contains(&format!("Added {url} to targets.toml.")),
        "{rest}"
    );
    assert!(rest.contains("--dry-run: no request was sent."), "{rest}");
    assert_eq!(listed(dir.path()), [(url, true)]);
    assert_eq!(t.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn scan_of_an_unlisted_url_with_a_path_offers_it_and_writes_base_path() {
    let t = serve(|_| http("200 OK", "", "hello"));
    let dir = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{}", t.port);
    let url = format!("{origin}/app");
    let mut s = spawn(dir.path(), &["scan", &url, "--dry-run"]);
    s.exp_string(&format!("{url} is not in targets.toml."))
        .unwrap();
    s.exp_string(&ownership_prompt(&url)).unwrap();
    press(&mut s, "y");
    let (code, rest) = finish(s);
    assert_eq!(code, 0, "{rest}");
    assert!(
        rest.contains(&format!("Added {url} to targets.toml.")),
        "{rest}"
    );
    let written = std::fs::read_to_string(dir.path().join("targets.toml")).unwrap();
    let t: toml::Table = written.parse().unwrap();
    let entry = &t["target"].as_array().unwrap()[0];
    assert_eq!(entry["url"].as_str(), Some(origin.as_str()));
    assert_eq!(entry["base_path"].as_str(), Some("/app"));
}

/// A `sentihelx.toml` found in the current directory may point `[paths].targets` anywhere: a cloned repository
/// must not get a file created or appended there, so the scan does not offer to add the target.
#[test]
fn scan_does_not_offer_to_add_to_a_targets_file_chosen_by_an_implicit_config() {
    let t = serve(|_| http("200 OK", "", "hello"));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("sentihelx.toml"),
        "[paths]\ntargets = \"chosen.toml\"\n",
    )
    .unwrap();
    let url = format!("http://127.0.0.1:{}", t.port);
    let s = spawn(dir.path(), &["scan", &url, "--dry-run"]);
    let (code, rest) = finish(s);
    assert_eq!(code, 1, "{rest}");
    assert!(rest.contains("is not in chosen.toml"), "{rest}");
    assert!(!rest.contains("Do you own"), "{rest}");
    assert!(!dir.path().join("chosen.toml").exists());
}

#[test]
fn scan_asks_again_before_sending_even_after_the_ownership_yes() {
    let t = serve(|_| http("200 OK", "", "hello"));
    let dir = tempfile::tempdir().unwrap();
    let url = format!("http://127.0.0.1:{}", t.port);
    let mut s = spawn(dir.path(), &["scan", &url]);
    s.exp_string(&ownership_prompt(&url)).unwrap();
    press(&mut s, "y");
    // The ownership answer authorizes the target, not the run: the send question still follows.
    s.exp_string("Send these checks to the target? [y/N]")
        .unwrap();
    press(&mut s, "n");
    let (code, rest) = finish(s);
    assert_eq!(code, EXIT_DECLINED, "{rest}");
    assert!(rest.contains("confirmation declined"), "{rest}");
    assert_eq!(listed(dir.path()), [(url, true)]);
    assert_eq!(t.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A directory whose targets.toml lists the two fixtures, and the fixtures.
fn batch_dir() -> (tempfile::TempDir, common::Server, common::Server) {
    let (a, b) = (
        serve(|_| http("200 OK", "", "hello")),
        serve(|_| http("200 OK", "", "hello")),
    );
    let dir = tempfile::tempdir().unwrap();
    let entries: String = [&a, &b]
        .iter()
        .map(|s| {
            format!(
                "[[target]]\nurl = \"http://127.0.0.1:{}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n",
                s.port
            )
        })
        .collect();
    std::fs::write(dir.path().join("targets.toml"), entries).unwrap();
    (dir, a, b)
}

#[test]
fn a_batch_asks_one_question_for_all_the_targets_and_n_sends_nothing() {
    let (dir, a, b) = batch_dir();
    let mut s = spawn(dir.path(), &["scan", "--all"]);
    // Both plans are printed first; then one question for the whole batch.
    s.exp_string("target 2/2: ").unwrap();
    s.exp_string("Send these checks to the 2 targets above? [y/N]")
        .unwrap();
    press(&mut s, "n");
    let (code, rest) = finish(s);
    assert_eq!(code, EXIT_DECLINED, "{rest}");
    assert!(rest.contains("confirmation declined"), "{rest}");
    for t in [&a, &b] {
        assert_eq!(t.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[test]
fn a_batch_with_one_yes_scans_every_target_without_asking_again() {
    let (dir, a, b) = batch_dir();
    let mut s = spawn(dir.path(), &["scan", "--all"]);
    s.exp_string("Send these checks to the 2 targets above? [y/N]")
        .unwrap();
    press(&mut s, "y");
    // A second question would block here until the timeout and fail `finish`.
    let (code, rest) = finish(s);
    assert_eq!(code, 0, "{rest}");
    // The answered prompt is redrawn as "...above? yes"; only an unanswered one shows "[y/N]".
    assert!(!rest.contains("[y/N]"), "{rest}");
    for t in [&a, &b] {
        assert!(
            t.hits.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "{rest}"
        );
        assert!(
            dir.path()
                .join(format!("sentihelx-report-127.0.0.1-{}.md", t.port))
                .is_file(),
            "{rest}"
        );
    }
}
