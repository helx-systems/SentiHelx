# SentiHelx for the desktop

A window for the scanner: write the address of a site you own, see what will be sent, and read the result. It runs the `sentihelx.exe` next to it, so the checks, the rules and the results are those of the terminal. Windows only for now, and there is no installer yet.

- Nothing is sent before you tick "I own this site" and press "Start the scan".
- The sites you allow are in `%APPDATA%\com.helx-systems.sentihelx\targets.toml`. The terminal has its own list. To remove a site, delete it from the file.
- A report is kept only if you save it.

LLM triage, baselines and several sites at once are in the [terminal](../docs/cli.md).

## Build it

Rust, and [WebView2](https://developer.microsoft.com/microsoft-edge/webview2/), which Windows 11 has. From the root of the repository, in PowerShell:

```powershell
cargo build --release --locked
New-Item -ItemType Directory -Force app\binaries
Copy-Item target\release\sentihelx.exe app\binaries\sentihelx-x86_64-pc-windows-msvc.exe
cargo build --release --locked --manifest-path app\Cargo.toml
app\target\release\sentihelx-app.exe
```

`src/main.rs` runs the scanner, `ui/read.js` reads what it prints, and `ui/app.js` draws the screens. The result is `tools/report-viewer.html`, unchanged, in a frame.

## Test it

```powershell
cargo test --locked --manifest-path app\Cargo.toml
node --test app\test\read.test.mjs
node app\test\e2e.mjs app\target\release\sentihelx-app.exe
```

The last one opens the real window and uses it. `SENTIHELX_APP_DATA` moves the list of sites to another folder, so a test does not touch yours.
