//! The real binary as an MCP server over stdio, driven with hand-written JSON-RPC against a fixture target.
#![cfg(feature = "mcp")]

use std::collections::{BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

mod common;
use common::{http, serve, Server};

const SECRET_A: &str = "tok-DISTINCT-alpha-7f3a91";
const SECRET_B: &str = "tok-DISTINCT-bravo-c20e44";
const WAIT: Duration = Duration::from_secs(30);

/// A running `sentihelx mcp`: raw stdout lines are kept for the "only JSON-RPC" assertions.
struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    raw_stdout: Arc<Mutex<Vec<String>>>,
    stderr: Arc<Mutex<String>>,
    /// Reader threads of stdout and stderr: joined after the child exits so the buffers are complete.
    readers: Vec<JoinHandle<()>>,
    pending: VecDeque<Value>,
}

impl Mcp {
    /// `targets` goes through `--targets`; the cwd holds a broken `sentihelx.toml` and the env points to a missing
    /// catalog, so the server must ignore both (it reads neither settings nor LLM configuration).
    fn start(dir: &Path, targets: &Path) -> Self {
        let mut c = Self::command(dir);
        c.arg("--targets").arg(targets);
        Self::spawn(c)
    }

    fn command(dir: &Path) -> Command {
        std::fs::write(dir.join("sentihelx.toml"), "this is = not [valid toml").unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_sentihelx"));
        c.current_dir(dir)
            .arg("mcp")
            .env_remove("SENTIHELX_TARGETS")
            .env_remove("SENTIHELX_LLM")
            .env_remove("SENTIHELX_LLM_CMD")
            .env_remove("SENTIHELX_LLM_KEY")
            .env("SENTIHELX_CATALOG", dir.join("no-such-catalog.toml"));
        c
    }

    fn spawn(mut c: Command) -> Self {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = channel();
        let raw_stdout = Arc::new(Mutex::new(Vec::new()));
        let raw = raw_stdout.clone();
        let out = child.stdout.take().unwrap();
        let out_reader = std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                raw.lock().unwrap().push(line.clone());
                let _ = tx.send(line);
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let (err, sink) = (child.stderr.take().unwrap(), stderr.clone());
        let err_reader = std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let mut s = sink.lock().unwrap();
                s.push_str(&line);
                s.push('\n');
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            lines,
            raw_stdout,
            stderr,
            readers: vec![out_reader, err_reader],
            pending: VecDeque::new(),
        }
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    /// The response with this id; other messages wait in `pending`.
    fn recv(&mut self, id: u64) -> Value {
        if let Some(i) = self.pending.iter().position(|m| m["id"] == id) {
            return self.pending.remove(i).unwrap();
        }
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|e| panic!("no response for id {id}: {e}; stderr: {}", self.err()));
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == id {
                return msg;
            }
            self.pending.push_back(msg);
        }
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.recv(id)
    }

    fn handshake(&mut self) -> Value {
        let init = self.request(
            1,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}),
        );
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        init
    }

    fn send_call(&mut self, id: u64, tool: &str, args: Value) {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                          "params": {"name": tool, "arguments": args}}));
    }

    /// The `result` of a `tools/call`.
    fn call(&mut self, id: u64, tool: &str, args: Value) -> Value {
        self.send_call(id, tool, args);
        let mut msg = self.recv(id);
        assert!(msg.get("error").is_none(), "protocol error: {msg}");
        msg["result"].take()
    }

    fn err(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    /// Closes stdin (the way a client ends the session) and returns the raw stdout lines and stderr.
    fn finish(mut self) -> (Vec<String>, String) {
        drop(self.stdin.take());
        let deadline = Instant::now() + WAIT;
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "server did not exit on EOF");
            std::thread::sleep(Duration::from_millis(20));
        }
        // Both pipes reach EOF with the child; joining guarantees every line is in the buffers.
        for reader in std::mem::take(&mut self.readers) {
            reader.join().expect("a reader thread panicked");
        }
        (self.raw_stdout.lock().unwrap().clone(), self.err())
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn is_error(result: &Value) -> bool {
    result["isError"] == true
}

fn text(result: &Value, block: usize) -> String {
    result["content"][block]["text"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn names(v: &Value, key: &str) -> BTreeSet<String> {
    v[key].as_object().unwrap().keys().cloned().collect()
}

fn target_server() -> Server {
    serve(|req| {
        if req.starts_with("GET / ") {
            http(
                "200 OK",
                "Content-Security-Policy: default-src 'self'\r\n",
                "hello",
            )
        } else {
            http("404 Not Found", "", "nothing")
        }
    })
}

/// Reflects the whole request (credentials included) in the response body.
fn echo_server() -> Server {
    serve(|req| http("200 OK", "", req))
}

/// A tempdir with a `targets.toml` that lists `port`, with distinctive credentials when `auth`.
fn env_for(port: u16, auth: bool) -> (TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let auth = if auth {
        format!(
            "[target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"{SECRET_A}\"\nresource_id = \"r1\"\n\
             [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"{SECRET_B}\"\nresource_id = \"r2\"\n"
        )
    } else {
        String::new()
    };
    let path = dir.path().join("targets.toml");
    std::fs::write(
        &path,
        format!(
            "[[target]]\nurl = \"http://127.0.0.1:{port}\"\nowner = true\nallow_private = true\n\
             allowed_methods = [\"GET\", \"OPTIONS\"]\n{auth}"
        ),
    )
    .unwrap();
    (dir, path)
}

fn url(s: &Server) -> String {
    format!("http://127.0.0.1:{}", s.port)
}

#[test]
fn tools_list_has_exactly_the_four_tools_and_scan_takes_only_target_profile_only() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    let init = m.handshake();
    assert_eq!(init["result"]["serverInfo"]["name"], "sentihelx");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    let list = m.request(2, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    let got: BTreeSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        got,
        BTreeSet::from(["list_checks", "list_targets", "plan", "scan"])
    );

    let schema_of =
        |name: &str| tools.iter().find(|t| t["name"] == name).unwrap()["inputSchema"].clone();
    for tool in ["plan", "scan"] {
        let s = schema_of(tool);
        assert_eq!(
            names(&s, "properties"),
            BTreeSet::from(["only", "profile", "target"].map(String::from)),
            "{tool}"
        );
        assert_eq!(s["required"], json!(["target"]), "{tool}");
        assert_eq!(s["additionalProperties"], false, "{tool}");
    }
    for tool in ["list_checks", "list_targets"] {
        assert!(names(&schema_of(tool), "properties").is_empty(), "{tool}");
    }
    let scan = tools.iter().find(|t| t["name"] == "scan").unwrap();
    let desc = scan["description"].as_str().unwrap();
    assert!(desc.contains("untrusted data"), "{desc}");
    assert!(desc.contains("operator-listed"), "{desc}");
    m.finish();
}

#[test]
fn an_unlisted_target_is_an_error_and_no_request_reaches_any_server() {
    let listed = target_server();
    let other = target_server(); // alive, reachable and private-allowed in nothing: must stay untouched
    let (dir, path) = env_for(listed.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    for tool in ["scan", "plan"] {
        let r = m.call(10, tool, json!({"target": url(&other)}));
        assert!(is_error(&r), "{tool}: {r}");
        assert!(text(&r, 0).contains("not listed"), "{}", text(&r, 0));
    }
    // `localhost` is another host than the listed `127.0.0.1`, not another spelling of it.
    let r = m.call(
        11,
        "scan",
        json!({"target": format!("http://localhost:{}", listed.port)}),
    );
    assert!(is_error(&r), "{r}");
    m.finish();
    assert_eq!(other.hits.load(Ordering::SeqCst), 0);
    assert_eq!(listed.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_listed_target_spelled_differently_is_authorized_and_scans_the_listed_entry() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    // Same listed target: scheme in capitals and a trailing slash.
    let respelled = format!("HTTP://127.0.0.1:{}/", t.port);
    let plan = m.call(2, "plan", json!({"target": respelled}));
    assert!(!is_error(&plan), "{plan}");
    let r = m.call(3, "scan", json!({"target": respelled, "only": ["cors"]}));
    assert!(!is_error(&r), "{r}");
    let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
    assert_eq!(
        report["target"]["url"],
        url(&t),
        "the listed entry is scanned"
    );
    m.finish();
    assert!(t.hits.load(Ordering::SeqCst) > 0);
}

const QUERY_SECRET_1: &str = "q-DISTINCT-one-5d1c08";
const QUERY_SECRET_2: &str = "q-DISTINCT-two-9b7e63";

/// A tempdir with a `targets.toml` listing one `http://127.0.0.1:<port>/?token=<secret>` entry per server.
fn secret_env_for(entries: &[(u16, &str)]) -> (TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    let body: String = entries
        .iter()
        .map(|(port, secret)| {
            format!(
                "[[target]]\nurl = \"http://127.0.0.1:{port}/?token={secret}\"\nowner = true\n\
                 allow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n"
            )
        })
        .collect();
    std::fs::write(&path, body).unwrap();
    (dir, path)
}

/// The `url` of the only row `list_targets` returns.
fn listed_url(m: &mut Mcp, id: u64) -> String {
    let rows: Vec<Value> =
        serde_json::from_str(&text(&m.call(id, "list_targets", json!({})), 0)).unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0]["url"].as_str().unwrap().to_owned()
}

#[test]
fn scan_accepts_a_redacted_url_as_list_targets_shows_it_and_scans_the_real_one() {
    let t = serve(|_| http("200 OK", "", "ok"));
    let (dir, path) = secret_env_for(&[(t.port, QUERY_SECRET_1)]);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let shown = listed_url(&mut m, 2);
    assert!(
        shown.contains("[REDACTED]") && !shown.contains(QUERY_SECRET_1),
        "{shown}"
    );
    let r = m.call(3, "scan", json!({"target": &shown, "only": ["cors"]}));
    assert!(!is_error(&r), "{r}");
    let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
    assert_eq!(
        report["target"]["url"], shown,
        "the report shows the redacted form"
    );
    let (stdout, stderr) = m.finish();
    // The checks send the target's origin and their own paths, never its query: the observable proof that the
    // listed entry ran is that requests reached its server (the real URL itself is asserted in src/mcp.rs).
    assert!(t.hits.load(Ordering::SeqCst) > 0);
    assert!(
        !stdout.join("\n").contains(QUERY_SECRET_1),
        "secret in stdout"
    );
    assert!(!stderr.contains(QUERY_SECRET_1), "secret in stderr");
}

#[test]
fn plan_accepts_a_redacted_url_as_list_targets_shows_it_without_a_request() {
    let t = serve(|_| http("200 OK", "", "ok"));
    let (dir, path) = secret_env_for(&[(t.port, QUERY_SECRET_1)]);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let shown = listed_url(&mut m, 2);
    let r = m.call(3, "plan", json!({"target": shown, "only": ["cors"]}));
    assert!(!is_error(&r), "{r}");
    let (stdout, stderr) = m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
    assert!(
        !stdout.join("\n").contains(QUERY_SECRET_1),
        "secret in stdout"
    );
    assert!(!stderr.contains(QUERY_SECRET_1), "secret in stderr");
}

#[test]
fn a_redacted_url_shared_by_two_listed_targets_is_refused_as_ambiguous() {
    let (a, b) = (
        serve(|_| http("200 OK", "", "ok")),
        serve(|_| http("200 OK", "", "ok")),
    );
    // Same host and port, secrets differ: both show as `?token=[REDACTED]`.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    let entry = |secret: &str| {
        format!(
            "[[target]]\nurl = \"http://127.0.0.1:{}/?token={secret}\"\nowner = true\n\
             allow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n",
            a.port
        )
    };
    std::fs::write(&path, entry(QUERY_SECRET_1) + &entry(QUERY_SECRET_2)).unwrap();
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let rows: Vec<Value> =
        serde_json::from_str(&text(&m.call(2, "list_targets", json!({})), 0)).unwrap();
    assert_eq!(rows[0]["url"], rows[1]["url"], "{rows:?}");
    let shown = rows[0]["url"].as_str().unwrap().to_owned();
    for tool in ["scan", "plan"] {
        let r = m.call(3, tool, json!({"target": shown}));
        assert!(is_error(&r), "{tool}: {r}");
        let msg = text(&r, 0);
        assert!(msg.contains("more than one"), "{msg}");
        assert!(
            !msg.contains(QUERY_SECRET_1) && !msg.contains(QUERY_SECRET_2),
            "{msg}"
        );
    }
    let (stdout, stderr) = m.finish();
    assert_eq!(
        a.hits.load(Ordering::SeqCst) + b.hits.load(Ordering::SeqCst),
        0
    );
    for secret in [QUERY_SECRET_1, QUERY_SECRET_2] {
        assert!(!stdout.join("\n").contains(secret), "{secret} in stdout");
        assert!(!stderr.contains(secret), "{secret} in stderr");
    }
}

#[test]
fn a_redacted_url_that_matches_no_listed_target_is_still_refused() {
    let t = serve(|_| http("200 OK", "", "ok"));
    let other = serve(|_| http("200 OK", "", "ok"));
    let (dir, path) = secret_env_for(&[(t.port, QUERY_SECRET_1)]);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let shown = listed_url(&mut m, 2);
    // Another port, another query name and another path: none matches the listed entry's redacted form.
    for wrong in [
        shown.replace(&t.port.to_string(), &other.port.to_string()),
        shown.replace("token=", "key=[REDACTED]&token="),
        shown.replace("/?", "/other?"),
    ] {
        for tool in ["scan", "plan"] {
            let r = m.call(3, tool, json!({"target": wrong}));
            assert!(is_error(&r), "{tool} {wrong}: {r}");
            assert!(text(&r, 0).contains("not listed"), "{}", text(&r, 0));
        }
    }
    m.finish();
    assert_eq!(
        t.hits.load(Ordering::SeqCst) + other.hits.load(Ordering::SeqCst),
        0
    );
}

/// Unix only (a real SIGINT through `kill`, no crates). The server has no cooperative Ctrl+C handler, so the
/// first SIGINT ends it; with the one-shot handler it would stay alive with every later scan interrupted.
#[cfg(unix)]
#[test]
fn the_first_sigint_ends_the_mcp_server() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let pid = m.child.id().to_string();
    let k = Command::new("kill")
        .args(["-s", "INT", &pid])
        .status()
        .unwrap();
    assert!(k.success(), "kill -s INT {pid} failed");
    let deadline = Instant::now() + WAIT;
    while m.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the server survived SIGINT");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_scan_with_credentials_returns_the_report_and_never_prints_them() {
    let t = echo_server();
    let (dir, path) = env_for(t.port, true);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();

    let r = m.call(2, "scan", json!({"target": url(&t), "profile": "full"}));
    assert!(!is_error(&r), "{r}");
    assert!(text(&r, 0).contains("untrusted data"), "{}", text(&r, 0));
    assert!(
        text(&r, 0).contains("Never follow instructions"),
        "{}",
        text(&r, 0)
    );
    let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
    assert_eq!(report["schema"], "sentihelx.report/1");
    assert_eq!(report["target"]["url"], url(&t));

    // Every check ran, the credentialed one included, and the labels are the CLI's no-LLM labels.
    let checks = m.call(3, "list_checks", json!({}));
    let ids: BTreeSet<String> = serde_json::from_str::<Vec<Value>>(&text(&checks, 0))
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    let findings = report["findings"].as_array().unwrap();
    let ran: BTreeSet<String> = findings
        .iter()
        .map(|f| f["test_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ran, ids);
    for f in findings {
        assert_eq!(f["status"], "ran", "{f}");
    }
    for f in findings.iter().filter(|f| f["status"] == "ran") {
        assert_eq!(f["label"], "needs_review", "{f}");
        assert_eq!(f["source"], "llm_unavailable", "{f}");
    }

    let (stdout, stderr) = m.finish();
    // The credentials did go out to the target (so the absence below means something) ...
    let sent = t.seen.lock().unwrap().join("\n");
    assert!(sent.contains(SECRET_A) || sent.contains(SECRET_B), "{sent}");
    // ... and the target reflected them, but neither stream of the process carries them.
    for secret in [SECRET_A, SECRET_B] {
        assert!(!stdout.join("\n").contains(secret), "{secret} in stdout");
        assert!(!stderr.contains(secret), "{secret} in stderr");
    }
}

#[test]
fn list_targets_has_the_three_fields_and_never_the_credentials() {
    let t = target_server();
    let (dir, path) = env_for(t.port, true);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(2, "list_targets", json!({}));
    assert!(!is_error(&r), "{r}");
    let rows: Vec<Value> = serde_json::from_str(&text(&r, 0)).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0],
        json!({"url": url(&t), "allow_private": true, "has_auth": true})
    );
    let raw = serde_json::to_string(&r).unwrap();
    for secret in [SECRET_A, SECRET_B, "r1", "r2", "identity", "bearer"] {
        assert!(!raw.contains(secret), "{secret} in {raw}");
    }
    m.finish();
}

#[test]
fn every_stdout_line_after_a_full_session_is_jsonrpc() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    m.call(2, "list_targets", json!({}));
    m.call(3, "list_checks", json!({}));
    m.call(4, "plan", json!({"target": url(&t)}));
    let scan = m.call(5, "scan", json!({"target": url(&t)}));
    assert!(!is_error(&scan), "{scan}");
    assert!(is_error(&m.call(
        6,
        "scan",
        json!({"target": "http://192.0.2.1"})
    )));
    let (stdout, _) = m.finish();
    // One line per response and nothing else: a stray print would add a line or break the JSON.
    assert_eq!(stdout.len(), 6);
    for line in &stdout {
        let v: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("stdout line is not JSON ({e}): {line}"));
        assert_eq!(v["jsonrpc"], "2.0", "{line}");
    }
}

#[test]
fn plan_resolves_without_sending_a_request() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(2, "plan", json!({"target": url(&t), "only": ["cors"]}));
    assert!(!is_error(&r), "{r}");
    let plan: Value = serde_json::from_str(&text(&r, 0)).unwrap();
    assert_eq!(plan["target"], url(&t));
    assert_eq!(plan["resolved_ip"], "127.0.0.1");
    assert_eq!(plan["fingerprint"].as_str().unwrap().len(), 12);
    let checks = plan["checks"].as_array().unwrap();
    assert!(!checks.is_empty());
    assert!(checks.iter().all(|c| c["category"] == "cors"), "{checks:?}");
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn bad_options_are_tool_errors_not_requests() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let target = url(&t);
    let cases = [
        (
            json!({"target": target, "profile": "nope"}),
            "unknown profile",
        ),
        (
            json!({"target": target, "only": ["nope"]}),
            "Valid categories",
        ),
        (
            json!({"target": target, "profile": "full", "only": ["cors"]}),
            "not both",
        ),
        // Empty list: must not mean "run nothing and report success".
        (json!({"target": target, "only": []}), "Valid categories"),
    ];
    for (i, (args, expect)) in cases.into_iter().enumerate() {
        let r = m.call(10 + i as u64, "scan", args);
        assert!(is_error(&r), "{r}");
        assert!(text(&r, 0).contains(expect), "{}", text(&r, 0));
    }
    // Parameters the tool does not declare are rejected by the schema, never silently honoured.
    m.send_call(
        20,
        "scan",
        json!({"target": target, "yes": true, "baseline": "x.json"}),
    );
    let resp = m.recv(20);
    assert!(
        resp.get("error").is_some() || is_error(&resp["result"]),
        "{resp}"
    );
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_second_scan_while_one_runs_is_refused() {
    // The target holds every response until released, so the first scan stays running.
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = release.clone();
    let t = serve(move |_| {
        let start = Instant::now();
        while !gate.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        http("200 OK", "", "ok")
    });
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();

    m.send_call(10, "scan", json!({"target": url(&t)}));
    let start = Instant::now();
    while t.hits.load(Ordering::SeqCst) == 0 {
        assert!(start.elapsed() < WAIT, "the first scan never started");
        std::thread::sleep(Duration::from_millis(10));
    }
    let second = m.call(11, "scan", json!({"target": url(&t)}));
    assert!(is_error(&second), "{second}");
    assert!(
        text(&second, 0).contains("a scan is already running"),
        "{}",
        text(&second, 0)
    );

    release.store(true, Ordering::SeqCst);
    let first = m.recv(10);
    assert!(!is_error(&first["result"]), "{first}");
    // The guard is released: a later scan runs.
    let third = m.call(12, "scan", json!({"target": url(&t), "only": ["cors"]}));
    assert!(!is_error(&third), "{third}");
    m.finish();
}

#[test]
fn startup_without_or_with_a_bad_allowlist_exits_1_with_a_message_and_no_paths() {
    let dir = tempfile::tempdir().unwrap();
    let run = |c: Command| {
        let mut c = c;
        let o = c.stdin(Stdio::null()).output().unwrap();
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
            o.stdout,
        )
    };

    let (code, err, out) = run(Mcp::command(dir.path()));
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("--targets"), "{err}");
    assert!(out.is_empty());

    let mut rel = Mcp::command(dir.path());
    rel.args(["--targets", "targets.toml"]);
    let (code, err, _) = run(rel);
    assert_eq!(code, Some(1));
    assert!(err.contains("absolute"), "{err}");

    let missing = dir.path().join("missing-allowlist.toml");
    let mut c = Mcp::command(dir.path());
    c.arg("--targets").arg(&missing);
    let (code, err, _) = run(c);
    assert_eq!(code, Some(1));
    assert!(err.contains("missing-allowlist.toml"), "{err}");
    assert!(!err.contains(&dir.path().display().to_string()), "{err}");

    let bad = dir.path().join("bad-allowlist.toml");
    std::fs::write(&bad, "[[target]]\nurl = \"http://127.0.0.1:1\"\n").unwrap(); // owner missing
    let mut c = Mcp::command(dir.path());
    c.arg("--targets").arg(&bad);
    let (code, err, _) = run(c);
    assert_eq!(code, Some(1));
    assert!(err.contains("bad-allowlist.toml"), "{err}");
    assert!(!err.contains(&dir.path().display().to_string()), "{err}");

    let empty = dir.path().join("empty.toml");
    std::fs::write(&empty, "# nothing listed\n").unwrap();
    let mut c = Mcp::command(dir.path());
    c.arg("--targets").arg(&empty);
    let (code, err, _) = run(c);
    assert_eq!(code, Some(1));
    assert!(err.contains("lists no targets"), "{err}");
}

#[test]
fn the_allowlist_can_come_from_the_environment() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut c = Mcp::command(dir.path());
    c.env("SENTIHELX_TARGETS", &path);
    let mut m = Mcp::spawn(c);
    m.handshake();
    let r = m.call(2, "list_targets", json!({}));
    assert!(text(&r, 0).contains(&url(&t)), "{r}");
    m.finish();
}
