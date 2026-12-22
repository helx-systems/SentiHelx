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
        // The CORS check reads this GET when its preflights carry no CORS headers.
        if req.starts_with("GET /api/* ") {
            http("200 OK", "", "{}")
        } else if req.starts_with("GET / ") {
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

/// Reflects the whole request (credentials included) in the response body, and sets a cookie and an Allow header
/// so the cookie and method checks run.
fn echo_server() -> Server {
    serve(|req| {
        http(
            "200 OK",
            "Set-Cookie: sid=1; HttpOnly; SameSite=Lax\r\nAllow: GET, HEAD, OPTIONS\r\n",
            req,
        )
    })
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
fn tools_list_has_exactly_the_four_tools_and_scan_takes_only_the_declared_parameters() {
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
    for (tool, props) in [
        ("plan", &["checks", "only", "profile", "target"][..]),
        (
            "scan",
            &[
                "checks",
                "compare_to_last",
                "detail",
                "only",
                "profile",
                "target",
            ][..],
        ),
    ] {
        let s = schema_of(tool);
        assert_eq!(
            names(&s, "properties"),
            props.iter().map(|p| p.to_string()).collect(),
            "{tool}"
        );
        assert_eq!(s["required"], json!(["target"]), "{tool}");
        assert_eq!(s["additionalProperties"], false, "{tool}");
    }
    for tool in ["list_checks", "list_targets"] {
        assert!(names(&schema_of(tool), "properties").is_empty(), "{tool}");
    }
    // MCP tool hints: (readOnly, destructive, idempotent, openWorld). Clients auto-approve read-only tools.
    for (tool, hints) in [
        ("list_targets", [true, false, true, false]),
        ("list_checks", [true, false, true, false]),
        ("plan", [true, false, true, true]),
        ("scan", [false, false, false, true]),
    ] {
        let a = &tools.iter().find(|t| t["name"] == tool).unwrap()["annotations"];
        let got = [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ]
        .map(|k| a[k].clone());
        assert_eq!(got, hints.map(serde_json::Value::Bool), "{tool}: {a}");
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

/// The regression of #4: `scan` and `plan` take the url exactly as `list_targets` returns it, even when
/// `targets.toml` spells it differently.
#[test]
fn scan_and_plan_accept_the_url_exactly_as_list_targets_returns_it() {
    let t = serve(|_| http("200 OK", "", "ok"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    std::fs::write(
        &path,
        format!(
            "[[target]]\nurl = \"HTTP://127.0.0.1:{}//\"\nowner = true\nallow_private = true\n\
             allowed_methods = [\"GET\", \"OPTIONS\"]\n",
            t.port
        ),
    )
    .unwrap();
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let rows: Vec<Value> =
        serde_json::from_str(&text(&m.call(2, "list_targets", json!({})), 0)).unwrap();
    let shown = rows[0]["url"].as_str().unwrap().to_owned();
    // `list_targets` only trims the slashes: the text is not the canonical spelling.
    assert_eq!(shown, format!("HTTP://127.0.0.1:{}", t.port));
    let plan = m.call(3, "plan", json!({"target": &shown, "only": ["cors"]}));
    assert!(!is_error(&plan), "{plan}");
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
    let r = m.call(4, "scan", json!({"target": &shown, "only": ["cors"]}));
    assert!(!is_error(&r), "{r}");
    m.finish();
    assert!(t.hits.load(Ordering::SeqCst) > 0);
}

#[test]
fn a_target_with_a_path_query_or_fragment_is_refused_without_echoing_it_and_without_a_request() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    // An unlisted path is "not listed", never repeated: it may only name a base_path the operator set.
    for (given, want) in [
        ("/s/PSECRET", "with that path. Call list_targets"),
        ("/?id=QSECRET", "the url has a query"),
        ("/#FSECRET", "the url has a fragment"),
    ] {
        for tool in ["scan", "plan"] {
            let r = m.call(10, tool, json!({"target": format!("{}{given}", url(&t))}));
            assert!(is_error(&r), "{tool} {given}: {r}");
            let msg = text(&r, 0);
            assert!(msg.contains(want), "{msg}");
            for secret in ["PSECRET", "QSECRET", "FSECRET"] {
                assert!(!msg.contains(secret), "{msg}");
            }
        }
    }
    let (stdout, stderr) = m.finish();
    for secret in ["PSECRET", "QSECRET", "FSECRET"] {
        assert!(!stdout.join("\n").contains(secret), "{secret} in stdout");
        assert!(!stderr.contains(secret), "{secret} in stderr");
    }
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

/// A url with all three parts is refused at startup, before any request reaches a live server.
#[test]
fn startup_with_a_path_query_and_fragment_in_a_target_url_exits_1_without_a_request() {
    let t = target_server();
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("path-allowlist.toml");
    std::fs::write(
        &bad,
        format!(
            "[[target]]\nurl = \"http://127.0.0.1:{}/s/PSECRET?id=QSECRET#FSECRET\"\nowner = true\n\
             allow_private = true\n",
            t.port
        ),
    )
    .unwrap();
    let mut c = Mcp::command(dir.path());
    c.arg("--targets").arg(&bad);
    let o = c.stdin(Stdio::null()).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("the url has a path"), "{err}");
    for secret in ["PSECRET", "QSECRET", "FSECRET"] {
        assert!(!err.contains(secret), "{secret} in {err}");
    }
    assert!(o.stdout.is_empty());
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn startup_with_a_query_in_a_target_url_exits_1_naming_the_query_and_not_its_value() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("query-allowlist.toml");
    std::fs::write(
        &bad,
        "[[target]]\nurl = \"http://127.0.0.1:1/?id=QSECRET\"\nowner = true\n",
    )
    .unwrap();
    let mut c = Mcp::command(dir.path());
    c.arg("--targets").arg(&bad);
    let o = c.stdin(Stdio::null()).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("the url has a query"), "{err}");
    assert!(!err.contains("QSECRET"), "{err}");
    assert!(o.stdout.is_empty());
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

    let r = m.call(
        2,
        "scan",
        json!({"target": url(&t), "profile": "full", "detail": "full"}),
    );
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
    // The target allows GET and OPTIONS only, so TRACE stays unrun; it never redirects, so open-redirect-param cannot tell.
    for f in findings {
        match f["test_id"].as_str().unwrap() {
            // The target echoes the request: B's answer on A's resource is neither A's nor its own, and two
            // random paths never answer alike.
            "idor-second-identity" | "auth-bypass-admin" => {
                assert_eq!(f["status"], "not_run", "{f}")
            }
            "methods-trace-enabled" => assert_eq!(f["status_reason"], "method not allowed", "{f}"),
            "open-redirect-param" => assert!(
                f["status_reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("no probe answered a redirect"),
                "{f}"
            ),
            _ => assert_eq!(f["status"], "ran", "{f}"),
        }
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
fn list_targets_has_the_four_fields_and_never_the_credentials() {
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
        json!({"url": url(&t), "allow_private": true, "has_auth": true, "has_credential": false})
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

/// Keys a brief finding may carry: the rest is catalog text.
const BRIEF_KEYS: [&str; 9] = [
    "id",
    "test_id",
    "category",
    "severity",
    "outcome",
    "verdict",
    "status_reason",
    "authenticated",
    "issues",
];

#[test]
fn a_scan_is_brief_by_default_and_full_keeps_the_catalog_text() {
    let t = target_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let scan = |m: &mut Mcp, id: u64, extra: Value| {
        let mut args = json!({"target": url(&t), "only": ["headers"]});
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let r = m.call(id, "scan", args);
        assert!(!is_error(&r), "{r}");
        assert!(text(&r, 0).contains("untrusted data"), "{}", text(&r, 0));
        text(&r, 1)
    };
    let brief_text = scan(&mut m, 2, json!({}));
    let explicit_text = scan(&mut m, 3, json!({"detail": "brief"}));
    let full_text = scan(&mut m, 4, json!({"detail": "full"}));
    let (brief, explicit, full): (Value, Value, Value) = (
        serde_json::from_str(&brief_text).unwrap(),
        serde_json::from_str(&explicit_text).unwrap(),
        serde_json::from_str(&full_text).unwrap(),
    );
    assert_eq!(brief["schema"], "sentihelx.report/1");
    assert_eq!(brief["target"]["url"], url(&t));
    assert_eq!(brief["summary"]["ran"], full["summary"]["ran"]);
    assert!(brief["generated_at"].is_string());
    let rows = brief["findings"].as_array().unwrap();
    assert_eq!(rows.len(), full["findings"].as_array().unwrap().len());
    let outcomes: BTreeSet<&str> = rows
        .iter()
        .map(|f| f["outcome"].as_str().unwrap())
        .collect();
    assert!(
        outcomes.contains("ok"),
        "OK findings must stay: {outcomes:?}"
    );
    assert!(outcomes.contains("vulnerable"), "{outcomes:?}");
    for row in rows {
        for k in row.as_object().unwrap().keys() {
            assert!(BRIEF_KEYS.contains(&k.as_str()), "{k} in a brief finding");
        }
        for k in [
            "id", "test_id", "category", "severity", "outcome", "verdict",
        ] {
            assert!(row.get(k).is_some(), "{k} missing: {row}");
        }
    }
    assert_eq!(explicit["findings"], brief["findings"]);
    // Full is the CLI document: the catalog text is there for a vulnerable finding.
    let vulnerable = full["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["outcome"] == "vulnerable")
        .unwrap();
    assert!(vulnerable["fix"].is_string(), "{vulnerable}");
    assert!(vulnerable.get("status").is_some() && vulnerable.get("cwe").is_some());
    assert!(
        brief_text.len() < full_text.len() / 2,
        "brief {} bytes, full {} bytes",
        brief_text.len(),
        full_text.len()
    );
    eprintln!(
        "scan json bytes: brief {} full {}",
        brief_text.len(),
        full_text.len()
    );

    // An unknown detail is refused before any further request.
    let before = t.hits.load(Ordering::SeqCst);
    let r = m.call(
        5,
        "scan",
        json!({"target": url(&t), "detail": "everything"}),
    );
    assert!(is_error(&r), "{r}");
    assert!(text(&r, 0).contains("brief or full"), "{}", text(&r, 0));
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), before);
}

/// Two vulnerable headers checks; `extra` also allows `'unsafe-eval'`, a new key of one of them.
fn changing_server(extra: Arc<std::sync::atomic::AtomicBool>) -> Server {
    serve(move |_| {
        let csp = if extra.load(Ordering::SeqCst) {
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
        } else {
            "default-src 'self'; script-src 'self' 'unsafe-inline'"
        };
        http(
            "200 OK",
            &format!("Content-Security-Policy: {csp}\r\n"),
            "hello",
        )
    })
}

#[test]
fn compare_to_last_compares_each_check_with_its_last_verdict() {
    let extra = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let t = changing_server(extra.clone());
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let scan = |m: &mut Mcp, id: u64, more: Value| {
        let mut args = json!({"target": url(&t), "only": ["headers"]});
        let args_map = args.as_object_mut().unwrap();
        if more.get("checks").is_some() {
            args_map.remove("only");
        }
        args_map.extend(more.as_object().unwrap().clone());
        let r = m.call(id, "scan", args);
        assert!(!is_error(&r), "{r}");
        let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
        (r["content"].as_array().unwrap().len(), report, r)
    };
    let (blocks, first, r) = scan(
        &mut m,
        2,
        json!({"compare_to_last": true, "detail": "full"}),
    );
    assert!(first.get("baseline").is_none(), "{first}");
    assert_eq!(blocks, 3);
    assert!(
        text(&r, 2).contains("nothing to compare"),
        "{}",
        text(&r, 2)
    );

    // One check alone, without asking to compare: it must not narrow what is remembered.
    let (blocks, one, _) = scan(&mut m, 3, json!({"checks": ["headers-security-basic"]}));
    assert!(one.get("baseline").is_none() && blocks == 2, "{one}");

    let (blocks, same, _) = scan(
        &mut m,
        4,
        json!({"compare_to_last": true, "detail": "full"}),
    );
    assert_eq!(blocks, 2);
    assert_eq!(same["baseline"]["counts"]["new"], 0, "{same}");
    assert_eq!(same["baseline"]["counts"]["fixed"], 0, "{same}");
    assert_eq!(same["baseline"]["counts"]["persisting"], 2, "{same}");
    assert_eq!(same["baseline"]["issues_compared"], true);

    extra.store(true, Ordering::SeqCst);
    let (_, worse, _) = scan(&mut m, 5, json!({"compare_to_last": true}));
    let script = worse["baseline"]["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["test_id"] == "headers-csp-script-unsafe")
        .unwrap();
    assert_eq!(
        script,
        &json!({"test_id": "headers-csp-script-unsafe", "class": "new", "new": ["eval"]})
    );

    // A scan that does not ask to compare still updates what is remembered.
    extra.store(false, Ordering::SeqCst);
    scan(&mut m, 7, json!({}));
    extra.store(true, Ordering::SeqCst);
    let (_, again, _) = scan(&mut m, 8, json!({"compare_to_last": true}));
    assert_eq!(again["baseline"]["counts"]["new"], 1, "{again}");

    // A filtered comparison names only what it ran.
    let (_, filtered, _) = scan(
        &mut m,
        6,
        json!({"checks": ["headers-security-basic"], "compare_to_last": true}),
    );
    let ids: Vec<&str> = filtered["baseline"]["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["test_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["headers-security-basic"], "{filtered}");
    assert_eq!(filtered["baseline"]["counts"]["not_comparable"], 0);
    m.finish();
}

#[test]
fn a_cancelled_scan_is_not_remembered() {
    let extra = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (eval, gate) = (extra.clone(), hold.clone());
    let t = serve(move |_| {
        let start = Instant::now();
        while gate.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(4) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let eval = if eval.load(Ordering::SeqCst) {
            " 'unsafe-eval'"
        } else {
            ""
        };
        let csp = format!("Content-Security-Policy: script-src 'self' 'unsafe-inline'{eval}\r\n");
        http("200 OK", &csp, "hello")
    });
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let args = json!({"target": url(&t), "checks": ["headers-csp-script-unsafe"], "compare_to_last": true});
    assert!(!is_error(&m.call(2, "scan", args.clone())));

    extra.store(true, Ordering::SeqCst);
    hold.store(true, Ordering::SeqCst);
    let before = t.hits.load(Ordering::SeqCst);
    m.send_call(3, "scan", args.clone());
    let start = Instant::now();
    while t.hits.load(Ordering::SeqCst) == before {
        assert!(start.elapsed() < WAIT, "the scan never started");
        std::thread::sleep(Duration::from_millis(10));
    }
    m.send(
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 3}}),
    );
    // Messages are read in order: an answered ping means the cancellation was received while the target still held.
    m.request(4, "ping", json!({}));
    hold.store(false, Ordering::SeqCst);

    // The cancelled scan runs to its end; a scan is accepted only after that.
    let start = Instant::now();
    let after = (5..)
        .find_map(|id| {
            let r = m.call(id, "scan", args.clone());
            if !is_error(&r) {
                return Some(r);
            }
            assert!(text(&r, 0).contains("already running"), "{r}");
            assert!(start.elapsed() < WAIT, "the cancelled scan never ended");
            std::thread::sleep(Duration::from_millis(20));
            None
        })
        .unwrap();
    let report: Value = serde_json::from_str(&text(&after, 1)).unwrap();
    assert_eq!(
        report["baseline"]["tests"],
        json!([{"test_id": "headers-csp-script-unsafe", "class": "new", "new": ["eval"]}])
    );
    m.finish();
}

#[test]
fn checks_runs_exactly_the_given_ids_in_scan_and_plan() {
    let t = echo_server();
    let (dir, path) = env_for(t.port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let ids = |v: &Value, key: &str, field: &str| -> Vec<String> {
        v[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f[field].as_str().unwrap().to_owned())
            .collect()
    };
    let plan = m.call(
        2,
        "plan",
        json!({"target": url(&t), "checks": ["cookies-samesite", "cookies-flags"]}),
    );
    assert!(!is_error(&plan), "{plan}");
    let plan: Value = serde_json::from_str(&text(&plan, 0)).unwrap();
    assert_eq!(
        ids(&plan, "checks", "id"),
        ["cookies-flags", "cookies-samesite"]
    );
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);

    let r = m.call(
        3,
        "scan",
        json!({"target": url(&t), "checks": ["cookies-flags"]}),
    );
    assert!(!is_error(&r), "{r}");
    let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
    assert_eq!(ids(&report, "findings", "test_id"), ["cookies-flags"]);
    assert_eq!(report["summary"]["ran"], 1, "{report}");
    m.finish();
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
        (
            json!({"target": target, "checks": ["cookies-flags", "nope"]}),
            "Valid checks: headers-csp-script-unsafe",
        ),
        (json!({"target": target, "checks": []}), "Valid checks"),
        (
            json!({"target": target, "checks": ["cookies-flags"], "only": ["cors"]}),
            "not several",
        ),
        (
            json!({"target": target, "checks": ["cookies-flags"], "profile": "quick"}),
            "not several",
        ),
    ];
    for (i, (args, expect)) in cases.into_iter().enumerate() {
        let r = m.call(10 + i as u64, "scan", args);
        assert!(is_error(&r), "{r}");
        assert!(text(&r, 0).contains(expect), "{}", text(&r, 0));
    }
    // plan validates `checks` the same way, before resolving anything.
    let r = m.call(30, "plan", json!({"target": target, "checks": ["nope"]}));
    assert!(is_error(&r) && text(&r, 0).contains("Valid checks"), "{r}");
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

/// A target mounted under `/app`, with an override that a server could read as leaving the prefix.
fn env_with_base_path(port: u16) -> (TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    std::fs::write(
        &path,
        format!(
            "[[target]]\nurl = \"http://127.0.0.1:{port}\"\nowner = true\nallow_private = true\n\
             allowed_methods = [\"GET\", \"OPTIONS\"]\nbase_path = \"/app\"\n\
             [target.paths]\nauth-bypass-admin = \"/..;/admin\"\n"
        ),
    )
    .unwrap();
    (dir, path)
}

#[test]
fn plan_lists_the_paths_below_the_prefix_and_marks_a_check_that_would_leave_it() {
    let t = target_server();
    let (dir, path) = env_with_base_path(t.port);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(2, "plan", json!({"target": url(&t), "profile": "full"}));
    assert!(!is_error(&r), "{r}");
    let plan: Value = serde_json::from_str(&text(&r, 0)).unwrap();
    let checks = plan["checks"].as_array().unwrap();
    let row = |id: &str| checks.iter().find(|c| c["id"] == id).unwrap();
    assert_eq!(row("headers-csp-script-unsafe")["path"], "/app/");
    assert_eq!(row("cors-reflected-credentials")["path"], "/app/api/*");
    assert_eq!(
        row("idor-second-identity")["path"],
        "/app/api/resource/{id}"
    );
    assert_eq!(row("exposed-files")["path"], "/app/");
    // Refused by the same guard the runner uses: no path, and the reason, only on that row.
    let refused = row("auth-bypass-admin");
    assert!(refused["path"].is_null(), "{refused}");
    assert_eq!(refused["note"], "not run: path leaves base_path");
    // TRACE is not in this target's allowed_methods: the plan says so instead of promising the request.
    let trace = row("methods-trace-enabled");
    assert_eq!(trace["note"], "not run: method not allowed");
    assert_eq!(trace["path"], "/app/");
    for c in checks
        .iter()
        .filter(|c| c["id"] != "auth-bypass-admin" && c["id"] != "methods-trace-enabled")
    {
        assert!(c.get("note").is_none(), "{c}");
    }
    let listed = m.call(3, "list_targets", json!({}));
    let rows: Vec<Value> = serde_json::from_str(&text(&listed, 0)).unwrap();
    assert_eq!(
        rows[0]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["allow_private", "has_auth", "has_credential", "url"].map(String::from))
    );
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn the_report_of_a_scan_with_a_base_path_names_the_prefix() {
    let t = target_server();
    let (dir, path) = env_with_base_path(t.port);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let with_prefix = format!("{}/app", url(&t));
    let r = m.call(
        2,
        "scan",
        json!({"target": with_prefix, "only": ["headers"]}),
    );
    assert!(!is_error(&r), "{r}");
    let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
    assert_eq!(report["target"]["url"], with_prefix);
    m.finish();
}

#[test]
fn the_url_list_targets_gives_names_the_prefixed_entry_and_another_path_is_not_listed() {
    let t = target_server();
    let (dir, path) = env_with_base_path(t.port);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let listed = m.call(2, "list_targets", json!({}));
    let rows: Vec<Value> = serde_json::from_str(&text(&listed, 0)).unwrap();
    let with_prefix = format!("{}/app", url(&t));
    assert_eq!(rows[0]["url"], with_prefix);
    let r = m.call(3, "plan", json!({"target": with_prefix}));
    assert!(!is_error(&r), "{r}");
    let plan: Value = serde_json::from_str(&text(&r, 0)).unwrap();
    let paths: Vec<&str> = plan["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    assert!(
        !paths.is_empty() && paths.iter().all(|p| p.starts_with("/app/")),
        "{plan}"
    );
    // The plan names the prefix too, not only the origin.
    assert_eq!(plan["target"], with_prefix);
    for tool in ["scan", "plan"] {
        let r = m.call(10, tool, json!({"target": format!("{}/other", url(&t))}));
        assert!(is_error(&r), "{tool}: {r}");
        let msg = text(&r, 0);
        assert!(msg.contains("target not listed by the operator"), "{msg}");
        assert!(!msg.contains("set base_path in that [[target]]"), "{msg}");
        let r = m.call(
            11,
            tool,
            json!({"target": format!("{}/app?token=SECRETVALUE", url(&t))}),
        );
        assert!(is_error(&r), "{tool}: {r}");
        assert!(!text(&r, 0).contains("SECRETVALUE"), "{r}");
    }
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn plan_marks_an_idor_whose_resource_id_would_leave_the_prefix() {
    let t = target_server();
    let (dir, path) = env_with_base_path(t.port);
    let mut s = std::fs::read_to_string(&path).unwrap();
    s.push_str(
        "[target.auth.identity_a]\ntype = \"bearer\"\nvalue = \"tok-a\"\nresource_id = \"..;\"\n\
         [target.auth.identity_b]\ntype = \"bearer\"\nvalue = \"tok-b\"\nresource_id = \"r2\"\n",
    );
    std::fs::write(&path, s).unwrap();
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(2, "plan", json!({"target": url(&t), "profile": "full"}));
    assert!(!is_error(&r), "{r}");
    let plan: Value = serde_json::from_str(&text(&r, 0)).unwrap();
    let idor = plan["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "idor-second-identity")
        .unwrap();
    assert!(idor["path"].is_null(), "{idor}");
    assert_eq!(idor["note"], "not run: path leaves base_path");
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

const CRED: &str = "tok-CREDENTIAL-9d2e51";
const PRIVATE_BODY: &str = "PRIVATE-BODY-a40b6c";

/// Answers only behind `Authorization: Bearer <CRED>` and reflects what it was sent when it gets it.
fn login_wall_server() -> Server {
    serve(|req| {
        let logged_in = req
            .lines()
            .any(|l| l == format!("authorization: Bearer {CRED}"));
        if !logged_in {
            return http("401 Unauthorized", "", "login required");
        }
        http(
            "200 OK",
            &format!("Content-Security-Policy: default-src 'self'\r\nX-Reflect: {CRED}\r\n"),
            &format!("{CRED} {PRIVATE_BODY}"),
        )
    })
}

/// A target with `[target.credential]` of the given table body (after the `[[target]]` keys).
fn env_with_credential(port: u16, table: &str) -> (TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("targets.toml");
    std::fs::write(
        &path,
        format!(
            "[[target]]\nurl = \"http://127.0.0.1:{port}\"\nowner = true\nallow_private = true\n\
             allowed_methods = [\"GET\", \"OPTIONS\"]\n[target.credential]\n{table}\n"
        ),
    )
    .unwrap();
    (dir, path)
}

#[test]
fn list_targets_and_plan_say_a_credential_exists_and_never_show_it() {
    let t = login_wall_server();
    let (dir, path) = env_with_credential(
        t.port,
        &format!("type = \"header\"\nname = \"X-Api-Key\"\nvalue = \"{CRED}\""),
    );
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let listed = m.call(2, "list_targets", json!({}));
    let rows: Vec<Value> = serde_json::from_str(&text(&listed, 0)).unwrap();
    assert_eq!(rows[0]["has_credential"], true);
    assert_eq!(rows[0]["has_auth"], false);

    let r = m.call(3, "plan", json!({"target": url(&t), "profile": "full"}));
    assert!(!is_error(&r), "{r}");
    let plan: Value = serde_json::from_str(&text(&r, 0)).unwrap();
    assert_eq!(
        plan["credential"],
        json!({"type": "header", "name": "X-Api-Key", "sent_by": 6, "of": 12})
    );
    let marked: Vec<&str> = plan["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["authenticated"] == true)
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        marked,
        [
            "headers-csp-script-unsafe",
            "headers-csp-style-unsafe",
            "cors-reflected-credentials",
            "cookies-flags",
            "cookies-samesite",
            "headers-security-basic"
        ]
    );
    // A target without one has no `credential` in its plan and no mark on any row.
    let (dir2, path2) = env_for(t.port, false);
    let mut plain = Mcp::start(dir2.path(), &path2);
    plain.handshake();
    let r = plain.call(2, "plan", json!({"target": url(&t)}));
    let plan: Value = serde_json::from_str(&text(&r, 0)).unwrap();
    assert!(plan.get("credential").is_none(), "{plan}");
    assert!(plan["checks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c.get("authenticated").is_none()));
    plain.finish();
    let (stdout, stderr) = m.finish();
    assert_eq!(
        t.hits.load(Ordering::SeqCst),
        0,
        "plan and list send nothing"
    );
    assert!(!stdout.join("\n").contains(CRED) && !stderr.contains(CRED));
}

#[test]
fn a_scan_behind_a_login_marks_the_checks_that_saw_it_and_never_leaks_the_credential() {
    let t = login_wall_server();
    let (dir, path) =
        env_with_credential(t.port, &format!("type = \"bearer\"\nvalue = \"{CRED}\""));
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(2, "scan", json!({"target": url(&t), "profile": "full"}));
    assert!(!is_error(&r), "{r}");
    let report: Value = serde_json::from_str(&text(&r, 1)).unwrap();
    let findings = report["findings"].as_array().unwrap();
    let authenticated = findings
        .iter()
        .filter(|f| f["authenticated"] == true)
        .count();
    assert_eq!(authenticated, 6, "{report}");
    let degraded = findings
        .iter()
        .filter(|f| f["outcome"] == "degraded")
        .count();
    assert_eq!(degraded, 0, "{report}");
    let (stdout, stderr) = m.finish();
    for secret in [CRED, PRIVATE_BODY] {
        assert!(!stdout.join("\n").contains(secret), "{secret} in stdout");
        assert!(!stderr.contains(secret), "{secret} in stderr");
    }
}

/// Without `[target.auth]` and with TRACE not allowed, a full scan sends 23 requests plus the 6 `open-redirect-param`
/// probes the login wall answers 401 (docs/cli.md); 8 of them carry the credential.
#[test]
fn a_full_scan_behind_a_login_sends_33_requests_and_10_carry_the_credential() {
    let t = login_wall_server();
    let (dir, path) =
        env_with_credential(t.port, &format!("type = \"bearer\"\nvalue = \"{CRED}\""));
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(2, "scan", json!({"target": url(&t), "profile": "full"}));
    assert!(!is_error(&r), "{r}");
    m.finish();
    let seen = t.seen.lock().unwrap();
    let carried = seen
        .iter()
        .filter(|req| {
            req.lines()
                .any(|l| l == format!("authorization: Bearer {CRED}"))
        })
        .count();
    assert_eq!((seen.len(), carried), (33, 10), "{seen:?}");
}

#[test]
fn an_expired_credential_is_a_tool_error_for_scan_and_plan_with_no_request() {
    let t = login_wall_server();
    let (dir, path) = env_with_credential(
        t.port,
        &format!("type = \"bearer\"\nvalue = \"{CRED}\"\nexpires_at = \"2020-01-01T00:00:00Z\""),
    );
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    // list_targets still works: the target is listed, it just cannot be scanned until the operator renews it.
    let listed = m.call(2, "list_targets", json!({}));
    assert!(!is_error(&listed), "{listed}");
    for (id, tool) in [(3, "scan"), (4, "plan")] {
        let r = m.call(id, tool, json!({"target": url(&t)}));
        assert!(is_error(&r), "{tool}: {r}");
        let msg = text(&r, 0);
        assert!(msg.contains("expired at 2020-01-01T00:00:00Z"), "{msg}");
        assert!(!msg.contains(CRED), "{msg}");
    }
    m.finish();
    assert_eq!(t.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_scan_of_a_down_target_is_a_tool_error_with_ran_zero() {
    // A port nobody listens on: every request is refused.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (dir, path) = env_for(port, false);
    let mut m = Mcp::start(dir.path(), &path);
    m.handshake();
    let r = m.call(
        2,
        "scan",
        json!({"target": format!("http://127.0.0.1:{port}"), "only": ["cors"]}),
    );
    assert!(is_error(&r), "{r}");
    assert!(text(&r, 0).contains("No check ran"), "{}", text(&r, 0));
    let report: Value = serde_json::from_str(&text(&r, 2)).unwrap();
    assert_eq!(report["summary"]["ran"], 0, "{report}");
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["outcome"] != "ok" && f["outcome"] != "vulnerable"));
    m.finish();
}

#[test]
fn value_env_credential_is_resolved_at_startup_and_never_returned() {
    let server = serve(|req| http("200 OK", &format!("X-Echo: {SECRET_A}\r\n"), req));
    let dir = tempfile::tempdir().unwrap();
    let targets = dir.path().join("targets.toml");
    std::fs::write(
        &targets,
        format!(
            "[[target]]\nurl = \"http://127.0.0.1:{}\"\nowner = true\nallow_private = true\nallowed_methods = [\"GET\", \"OPTIONS\"]\n\
             [target.credential]\ntype = \"bearer\"\nvalue_env = \"SENTIHELX_CRED_MCP\"\n",
            server.port
        ),
    )
    .unwrap();

    let out = Mcp::command(dir.path())
        .arg("--targets")
        .arg(&targets)
        .env_remove("SENTIHELX_CRED_MCP")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("environment variable SENTIHELX_CRED_MCP is not set"),
        "{err}"
    );

    let mut c = Mcp::command(dir.path());
    c.arg("--targets")
        .arg(&targets)
        .env("SENTIHELX_CRED_MCP", SECRET_A);
    let mut mcp = Mcp::spawn(c);
    mcp.handshake();
    let url = format!("http://127.0.0.1:{}", server.port);
    let plan = mcp.call(2, "plan", json!({"target": url}));
    let plan: Value = serde_json::from_str(&text(&plan, 0)).unwrap();
    assert_eq!(plan["credential"]["value_env"], "SENTIHELX_CRED_MCP");
    let scan = mcp.call(3, "scan", json!({"target": url, "detail": "full"}));
    assert!(!is_error(&scan), "{scan}");
    let (stdout, err) = mcp.finish();
    assert!(!stdout.join("\n").contains(SECRET_A), "{stdout:?}");
    assert!(!err.contains(SECRET_A), "{err}");
    let sent = server.seen.lock().unwrap().join("\n");
    assert!(sent.contains(SECRET_A), "{sent}");
}
