//! The desktop window of SentiHelx, for Windows. It runs the `sentihelx.exe` next to it, the same one the terminal
//! uses, and shows what it prints: no check, rule or permission lives here.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{BufRead, BufReader};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{App, Manager, RunEvent, State, WebviewWindow, WebviewWindowBuilder};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

/// The published viewer, unchanged: its stylesheet and its questions are the ones the window uses.
const VIEWER: &str = include_str!("../../tools/report-viewer.html");
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct Scanner {
    exe: PathBuf,
    /// The list of sites the person allowed. The terminal has its own.
    targets: PathBuf,
    /// Working folder of this window: the report is written here, read and deleted.
    work: PathBuf,
    /// Windows closes it when this program ends, also if it is killed, and that ends the scanner.
    job: OwnedHandle,
    /// Held during a plan or a scan: one at a time.
    turn: Mutex<()>,
    now: Mutex<Now>,
    /// The last report, as the scanner wrote it, for "Save report".
    report: Mutex<Option<String>>,
}

#[derive(Default)]
struct Now {
    /// Which load of the page is on screen. When it is reloaded, Tauri sends again the command that was under way, and
    /// that would be a scan nobody asked for.
    page: u32,
    stop: bool,
    child: Option<Child>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Failure {
    /// `init`, `plan` and `scan`: the scanner refused, and `message` is what it printed. `start`: it did not open.
    /// `stopped`: the person stopped it. `report`: the report could not be read or saved. `open`: no editor.
    step: &'static str,
    message: String,
}

impl Failure {
    fn new(step: &'static str, message: impl ToString) -> Self {
        let message = message.to_string();
        Self { step, message }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
enum Scan {
    Report(String),
    /// The plan is no longer the one the person approved: nothing was sent.
    NewPlan(String),
}

/// A panic elsewhere must not leave "Stop" without effect.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is put in it ends when its handle is closed.
fn job() -> std::io::Result<OwnedHandle> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the handle is checked before it is owned, and `limits` is of the type and size the call expects.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(job);
        let set = SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        );
        if set == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(job)
    }
}

/// The plan without the address of the server, which changes from one query to the next on sites with several.
fn approved(plan: &str) -> Vec<&str> {
    let ip = "IP pinned for the whole run: ";
    plan.lines()
        .map(|l| l.split_once(ip).map_or(l, |(before, _)| before))
        .collect()
}

impl Scanner {
    fn new(exe: PathBuf, data: PathBuf) -> std::io::Result<Self> {
        let work = data.join(format!("run-{}", std::process::id()));
        std::fs::create_dir_all(&work)?;
        Ok(Self {
            exe,
            targets: data.join("targets.toml"),
            work,
            job: job()?,
            turn: Mutex::default(),
            now: Mutex::default(),
            report: Mutex::default(),
        })
    }

    fn begin(&self, page: u32) -> Result<MutexGuard<'_, ()>, Failure> {
        let turn = lock(&self.turn);
        let mut now = lock(&self.now);
        if now.page != page {
            return Err(Failure::new("stopped", ""));
        }
        now.stop = false;
        Ok(turn)
    }

    /// A page that has just loaded: what the one before was waiting for has nobody left to show it to.
    fn new_page(&self) -> u32 {
        self.end(|now| now.page += 1);
        lock(&self.now).page
    }

    /// Runs the scanner to the end and returns what it printed. `line` gets each line as it comes.
    fn run(
        &self,
        step: &'static str,
        args: &[&str],
        url: Option<&str>,
        line: impl Fn(&str),
    ) -> Result<String, Failure> {
        let mut command = Command::new(&self.exe);
        command.args(args);
        if let Some(url) = url {
            command.arg("--targets").arg(&self.targets);
            // After `--`, an address is never read as a flag.
            command.args(["--", url]);
        }
        command
            .current_dir(&self.work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);
        // The settings of the terminal do not change what the window does. Credentials stay: targets.toml names them and
        // the plan shows them.
        for (name, _) in std::env::vars_os() {
            let upper = name.to_string_lossy().to_uppercase();
            if upper.starts_with("SENTIHELX_") && !upper.starts_with("SENTIHELX_CRED_") {
                command.env_remove(&name);
            }
        }
        let stderr = {
            let mut now = lock(&self.now);
            if now.stop {
                return Err(Failure::new("stopped", ""));
            }
            let mut child = command.spawn().map_err(|e| Failure::new("start", e))?;
            // SAFETY: both handles are open. It fails only if the scanner has already ended.
            unsafe { AssignProcessToJobObject(self.job.as_raw_handle(), child.as_raw_handle()) };
            let stderr = child.stderr.take().expect("stderr is piped");
            now.child = Some(child);
            stderr
        };
        let mut text = String::new();
        for raw in BufReader::new(stderr).split(b'\n') {
            let raw = raw.map_err(|e| Failure::new(step, e))?;
            let printed = String::from_utf8_lossy(&raw);
            let printed = printed.trim_end_matches('\r');
            line(printed);
            text.push_str(printed);
            text.push('\n');
        }
        // It closes its output as it ends, so this does not wait. Under the lock: until it has ended, "Stop" finds it.
        let mut now = lock(&self.now);
        let status = now.child.as_mut().expect("only set here").wait();
        now.child = None;
        if now.stop {
            return Err(Failure::new("stopped", ""));
        }
        match status {
            Ok(s) if s.success() => Ok(text),
            Ok(_) if text.lines().any(|l| l.starts_with("error: ")) => {
                Err(Failure::new(step, text))
            }
            Ok(s) => Err(Failure::new(
                step,
                format!("the scanner ended before it finished ({s})"),
            )),
            Err(e) => Err(Failure::new(step, e)),
        }
    }

    fn dry_run(&self, url: &str) -> Result<String, Failure> {
        self.run("plan", &["scan", "--dry-run"], Some(url), |_| ())
    }

    /// The person ticked "I own this site": the address is added to the list, and nothing is sent to it.
    fn plan(&self, page: u32, url: &str) -> Result<String, Failure> {
        let _turn = self.begin(page)?;
        self.run("init", &["init", "--i-own-this"], Some(url), |_| ())?;
        self.dry_run(url)
    }

    /// `site` is the address and the plan the person approved; without it, the demo.
    fn scan(
        &self,
        page: u32,
        site: Option<(&str, &str)>,
        line: impl Fn(&str),
    ) -> Result<Scan, Failure> {
        let _turn = self.begin(page)?;
        *lock(&self.report) = None;
        let (args, url, file): (&[&str], _, _) = match site {
            Some((url, plan)) => {
                let current = self.dry_run(url)?;
                if approved(&current) != approved(plan) {
                    return Ok(Scan::NewPlan(current));
                }
                (
                    &["scan", "--yes", "--format", "json"],
                    Some(url),
                    "sentihelx-report.json",
                )
            }
            None => (
                &["demo", "--format", "json"],
                None,
                "sentihelx-demo-report.json",
            ),
        };
        self.run("scan", args, url, line)?;
        // Read and deleted, so a later scan that writes none cannot show this one.
        let path = self.work.join(file);
        let report = std::fs::read_to_string(&path).map_err(|e| Failure::new("report", e))?;
        std::fs::remove_file(&path).map_err(|e| Failure::new("report", e))?;
        *lock(&self.report) = Some(report.clone());
        Ok(Scan::Report(report))
    }

    fn stop(&self) {
        self.end(|_| ());
    }

    fn end(&self, also: impl FnOnce(&mut Now)) {
        let mut now = lock(&self.now);
        also(&mut now);
        now.stop = true;
        if let Some(child) = &mut now.child {
            // Both fail only if it has already ended.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[tauri::command(async)]
fn start(scanner: State<Scanner>) -> (u32, &'static str) {
    (scanner.new_page(), VIEWER)
}

#[tauri::command(async)]
fn plan(scanner: State<Scanner>, page: u32, url: String) -> Result<String, Failure> {
    scanner.plan(page, &url)
}

#[tauri::command(async)]
fn scan(
    scanner: State<Scanner>,
    page: u32,
    site: Option<(String, String)>,
    lines: Channel<String>,
) -> Result<Scan, Failure> {
    let site = site.as_ref().map(|(url, plan)| (&url[..], &plan[..]));
    scanner.scan(page, site, |line| {
        // It fails only when the page is gone, and then there is nobody to tell.
        let _ = lines.send(line.to_string());
    })
}

#[tauri::command(async)]
fn stop(scanner: State<Scanner>) {
    scanner.stop();
}

/// The path it was saved to, or nothing if the person closed the dialog.
#[tauri::command(async)]
fn save(window: WebviewWindow, scanner: State<Scanner>) -> Result<Option<String>, Failure> {
    let Some(report) = lock(&scanner.report).clone() else {
        return Err(Failure::new("report", "there is no report to save"));
    };
    let Some(path) = rfd::FileDialog::new()
        .set_parent(&window)
        .set_file_name("sentihelx-report.json")
        .add_filter("JSON", &["json"])
        .save_file()
    else {
        return Ok(None);
    };
    std::fs::write(&path, report).map_err(|e| Failure::new("report", e))?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command(async)]
fn open_targets(scanner: State<Scanner>) -> Result<(), Failure> {
    Command::new("notepad.exe")
        .arg(&scanner.targets)
        .spawn()
        .map(drop)
        .map_err(|e| Failure::new("open", format!("error: Notepad did not open: {e}")))
}

fn open(app: &mut App) -> Result<(), Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?.with_file_name("sentihelx.exe");
    let mut window = WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
        // Another page here would hide a scan under way, and its "Stop".
        .on_navigation(|url| url.host_str() == Some("tauri.localhost"));
    // For tests: a run that leaves the person's list of sites, and a window they have open, alone.
    let data = match std::env::var_os("SENTIHELX_APP_DATA").map(PathBuf::from) {
        Some(dir) => {
            window = window.data_directory(dir.join("webview"));
            dir
        }
        None => app.path().app_data_dir()?,
    };
    app.manage(Scanner::new(exe, data)?);
    window.build()?;
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            // Without this it would close in silence, for example on a Windows without WebView2.
            if let Err(e) = open(app) {
                rfd::MessageDialog::new()
                    .set_level(rfd::MessageLevel::Error)
                    .set_title("SentiHelx")
                    .set_description(format!("SentiHelx could not open its window.\n\n{e}\n\nIt needs Microsoft Edge WebView2, which Windows 11 has. On Windows 10, install it from Microsoft and try again."))
                    .show();
                std::process::exit(1);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            start,
            plan,
            scan,
            stop,
            save,
            open_targets
        ])
        .build(tauri::generate_context!())
        .expect("the window could not be created")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                let scanner = app.state::<Scanner>();
                scanner.stop();
                // A leftover folder only takes space.
                let _ = std::fs::remove_dir_all(&scanner.work);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn scanner(dir: &tempfile::TempDir) -> Scanner {
        let exe = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/binaries/sentihelx-x86_64-pc-windows-msvc.exe"
        );
        // A space, as in many user names.
        Scanner::new(exe.into(), dir.path().join("with space")).unwrap()
    }

    /// An address where nothing listens: each check takes about two seconds, so there is time to stop it.
    fn silent_site() -> String {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn the_scanner_inside_has_the_version_of_the_app() {
        let root = include_str!("../../Cargo.toml");
        let own = format!("\nversion = \"{}\"\n", env!("CARGO_PKG_VERSION"));
        assert!(root.replace('\r', "").contains(&own), "{own}");
    }

    #[test]
    fn the_window_allows_the_script_and_the_stylesheet_of_the_viewer() {
        let conf = include_str!("../tauri.conf.json");
        for directive in ["script-src ", "style-src "] {
            let hash = VIEWER.split_once(directive).unwrap().1;
            let hash = hash.split_once(';').unwrap().0;
            assert!(hash.starts_with("'sha256-"));
            assert!(
                conf.contains(&format!("{directive}'self' {hash};")),
                "{hash}"
            );
        }
    }

    #[test]
    fn the_demo_gives_its_report_and_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let s = scanner(&dir);
        let lines = Mutex::new(0);
        let Scan::Report(json) = s
            .scan(0, None, |l| *lock(&lines) += l.starts_with('[') as u32)
            .unwrap()
        else {
            panic!("the demo has no plan");
        };
        assert!(json.contains("sentihelx.report/1"));
        assert_eq!(*lock(&lines), 12);
        assert_eq!(std::fs::read_dir(&s.work).unwrap().count(), 0);
        assert_eq!(*lock(&s.report), Some(json));
    }

    #[test]
    fn a_plan_that_changed_is_shown_again_and_nothing_is_sent() {
        let dir = tempfile::tempdir().unwrap();
        let s = scanner(&dir);
        let site = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        site.set_nonblocking(true).unwrap();
        let url = format!("http://{}", site.local_addr().unwrap());
        let plan = s.plan(0, &url).unwrap();
        let list = std::fs::read_to_string(&s.targets).unwrap();
        let edited = list.replace(", \"OPTIONS\"", "");
        assert_ne!(edited, list);
        std::fs::write(&s.targets, edited).unwrap();
        let again = s.scan(0, Some((&url, &plan)), |_| panic!("it must not scan"));
        assert!(matches!(again, Ok(Scan::NewPlan(p)) if p != plan));
        assert!(site.accept().is_err(), "the site got a connection");
    }

    #[test]
    fn the_address_of_the_server_alone_does_not_change_the_plan() {
        let at = |ip: &str| {
            format!("Target: x\nAuthorized by a (owner = true); IP pinned for the whole run: {ip}\nChecks:")
        };
        assert_eq!(approved(&at("192.0.2.1")), approved(&at("192.0.2.2")));
        assert_ne!(approved("Target: x"), approved("Target: y"));
    }

    #[test]
    fn stop_ends_the_scan_at_once_and_the_next_one_runs() {
        let dir = tempfile::tempdir().unwrap();
        let s = scanner(&dir);
        let url = silent_site();
        let plan = s.plan(0, &url).unwrap();
        let stopped = Mutex::new(None);
        std::thread::scope(|t| {
            t.spawn(|| {
                let end = s.scan(0, Some((&url, &plan)), |l| {
                    if l.starts_with("[1/") {
                        *lock(&stopped) = Some(Instant::now());
                    }
                });
                assert_eq!(end.unwrap_err(), Failure::new("stopped", ""));
                let since = lock(&stopped).expect("a check finished").elapsed();
                assert!(since < Duration::from_secs(2), "{since:?}");
            });
            while lock(&stopped).is_none() {
                std::thread::sleep(Duration::from_millis(20));
            }
            s.stop();
        });
        assert_eq!(*lock(&s.report), None);
        assert!(s.scan(0, None, |_| ()).is_ok());
    }

    #[test]
    fn what_the_scanner_refuses_comes_with_its_step_and_its_words() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = scanner(&dir);
        let e = s.plan(0, "foo").unwrap_err();
        assert_eq!(e.step, "init");
        assert!(
            e.message.starts_with("error: target foo: "),
            "{}",
            e.message
        );
        // An address that looks like a flag is still an address.
        let e = s.plan(0, "--help").unwrap_err();
        assert!(e.message.starts_with("error: target "), "{}", e.message);
        s.exe.set_file_name("missing.exe");
        assert_eq!(s.plan(0, "http://127.0.0.1:1").unwrap_err().step, "start");
    }

    #[test]
    fn a_scanner_that_ends_halfway_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let s = scanner(&dir);
        let end = s.scan(0, None, |l| {
            if l.starts_with("[1/") {
                lock(&s.now).child.as_mut().unwrap().kill().unwrap();
            }
        });
        let message = "the scanner ended before it finished (exit code: 1)";
        assert_eq!(end.unwrap_err(), Failure::new("scan", message));
    }

    #[test]
    fn a_command_of_a_page_that_is_gone_does_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = scanner(&dir);
        let page = s.new_page();
        assert_eq!(
            s.scan(0, None, |_| panic!("it must not scan")).unwrap_err(),
            Failure::new("stopped", "")
        );
        assert!(s.scan(page, None, |_| ()).is_ok());
    }
}
