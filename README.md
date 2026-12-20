# SentiHelx

SentiHelx runs 8 low-impact security checks against a website or API that you own. It reads response headers, cookies, CORS behavior and a few well-known paths, and tells you what is misconfigured. It is not a full scanner: it does not crawl, fuzz or exploit anything, and a clean report does not mean your target is secure.

You use it from the terminal, or an AI agent uses it through MCP. It only sends requests to URLs you list in a `targets.toml` file.

## Install

Download a binary from the [Releases page](https://github.com/helx-systems/SentiHelx/releases): Linux x86_64, macOS (Apple silicon and Intel) and Windows x86_64. Each file has a `.sha256` next to it. Unpack it and put `sentihelx` somewhere on your `PATH`, or run it from the folder where you unpacked it.

The binaries are not signed. On macOS, Gatekeeper blocks a downloaded unsigned binary; after you check the `.sha256`, clear the quarantine flag with `xattr -d com.apple.quarantine ./sentihelx`.

Or build it with Rust 1.89 or newer (Rust is needed only to compile):

```
cargo install --locked --git https://github.com/helx-systems/SentiHelx
```

Check that it works:

```
sentihelx --version
```

## Try it in 60 seconds

The repository includes a small web server with deliberate flaws, so you can see a scan without touching anything real. You need Python 3 and a clone of this repository.

In a first terminal, start the demo server and leave it running:

```
git clone https://github.com/helx-systems/SentiHelx
cd SentiHelx
python scripts/demo_target.py --port 3000
```

In a second terminal:

```
sentihelx init http://127.0.0.1:3000
sentihelx scan http://127.0.0.1:3000
```

`init` asks whether you own the target, then writes `targets.toml` in the current folder. `scan` prints its plan, asks you to confirm, runs the checks and writes `sentihelx-report.md`. This is the progress it prints:

```
[1/8] headers-csp-script-unsafe... VULNERABLE
[2/8] headers-csp-style-unsafe... VULNERABLE
[3/8] cors-reflected-credentials... VULNERABLE
[4/8] auth-bypass-admin... VULNERABLE
[5/8] idor-second-identity... NotRun (second identity missing)
[6/8] cookies-flags... VULNERABLE
[7/8] headers-security-basic... VULNERABLE
[8/8] exposed-files... VULNERABLE
```

Seven checks come out `VULNERABLE`. The eighth, `idor-second-identity`, did not run: it compares two users' access, and `init` writes no credentials. The file `targets.example.toml` in the repository has the demo's two identities. Copy it over your `targets.toml` and scan again, and all 8 come out `VULNERABLE`:

```
cp targets.example.toml targets.toml
sentihelx scan http://127.0.0.1:3000
```

To see a clean result, stop the demo with Ctrl+C, restart it with `--fixed` and scan again. With the example identities in place, all 8 checks report `OK`. Without them, 7 report `OK` and `idor-second-identity` is `NotRun`.

Use `127.0.0.1` here and not `localhost`. The demo listens on IPv4 only, and on some systems `localhost` resolves to IPv6 first, so every check fails with a network error.

## Choose what to scan

```
sentihelx checks                         # list the checks
sentihelx scan <url> --profile quick     # headers, cors, cookies, exposure; no credentials
sentihelx scan <url> --only cors,headers # categories of your choice
```

`--profile full` is the default and runs every check. The categories are `auth`, `cookies`, `cors`, `exposure`, `headers` and `idor`.

## Scan a target behind a login

If the app answers only to a logged-in session, the checks see its login page or a 401. Add one credential to the target in `targets.toml`:

```toml
[target.credential]
type = "bearer"            # or "cookie", or "header" with name = "X-Api-Key"
value = "token-of-a-test-user"
```

The two CSP checks, `cors-reflected-credentials`, `cookies-flags` and `headers-security-basic` send it. `auth-bypass-admin` and `exposed-files` stay anonymous, and `idor-second-identity` uses its own `[target.auth]` identities. Their findings are marked `authenticated`, a 401 to the credential gives `degraded` and the body of those pages stays out of the report. Use a test account: [docs/cli.md](docs/cli.md#credential) lists what to know first.

## Reports and CI

```
sentihelx scan <url> --format json              # sentihelx-report.json
sentihelx scan <url> --format sarif             # sentihelx-report.sarif
sentihelx scan <url> --format json --report -   # report on stdout, no file
sentihelx scan <url> --fail-on high             # exit 4 if a high or critical check is vulnerable
sentihelx scan <url> --format json --baseline before.json
```

`--baseline` compares the run with an earlier JSON report and says which checks are fixed, new or still vulnerable. In a CI job there is no terminal, so register the target first and skip the confirmation:

```
sentihelx init https://staging.example.com --i-own-this
sentihelx scan https://staging.example.com --yes --format json --fail-on high
```

If no check could run (for example, the target refuses the connection), `--fail-on` exits 5, so a CI job never passes without scanning.

To read a JSON report in a browser, open `tools/report-viewer.html` and drop the file on the page. It makes no network requests.

Exit codes, every flag and the file formats are in [docs/cli.md](docs/cli.md). The JSON schema is in [docs/report-schema.md](docs/report-schema.md).

## Use it with an AI agent

`sentihelx mcp` serves the checks to an agent over MCP. Give it the absolute path to your `targets.toml`:

```
claude mcp add sentihelx -- sentihelx mcp --targets /absolute/path/to/targets.toml
```

For other clients, add this to their MCP configuration (for example `.mcp.json`):

```json
{
  "mcpServers": {
    "sentihelx": {
      "command": "sentihelx",
      "args": ["mcp", "--targets", "/absolute/path/to/targets.toml"]
    }
  }
}
```

The agent gets four tools: `list_targets`, `list_checks`, `plan` and `scan`. It can scan only the targets already in your file, and it cannot add one. [docs/mcp.md](docs/mcp.md) has the parameters, the Windows setup and the one risk you should know about.

## Optional: label findings with an LLM

Without an LLM, every finding gets the label `needs_review`. Add one and it labels each finding `confirmed`, `likely_fp` or `needs_review`. It never changes severity.

```
sentihelx scan <url> --llm claude
sentihelx scan <url> --llm ollama:llama3.1:8b
```

The model sees the redacted evidence of each finding, which comes from the target. The presets run the model in text-only mode with no tools. `--llm claude` sends that evidence to Claude through the Claude Code CLI; `ollama` keeps it on your machine.

## The 8 checks

| Check | Category | Severity | Flags |
|---|---|---|---|
| `headers-csp-script-unsafe` | headers | medium | No CSP, or `script-src` or `default-src` allows `'unsafe-inline'` or `'unsafe-eval'` |
| `headers-csp-style-unsafe` | headers | low | `style-src` or `default-src` allows `'unsafe-inline'` |
| `cors-reflected-credentials` | cors | high | A foreign or `null` origin is reflected together with `Access-Control-Allow-Credentials: true` |
| `auth-bypass-admin` | auth | critical | `/admin` answers 2xx with different content than a random nonexistent path |
| `idor-second-identity` | idor | critical | A second identity can read the first one's resource. Needs two identities in `targets.toml` |
| `cookies-flags` | cookies | medium | A cookie without `HttpOnly`, or on https without `Secure` |
| `headers-security-basic` | headers | low | Missing `nosniff`, `Referrer-Policy` or anti-framing; weak or missing HSTS on https; version numbers in `Server` or `X-Powered-By` |
| `exposed-files` | exposure | high | `/.git/HEAD`, `/.env`, `/backup.zip` and similar files, plus debug and docs endpoints like `/actuator/env` and `/openapi.json`, answering with real content |

## Known limits

- Eight low-impact checks: a few GET and OPTIONS requests each, no exploitation or fuzzing. They look at what the server sends back; they do not test your application logic. A clean run covers only what each check probes.
- Reports mask common secret shapes, but not every one. An opaque token with no recognizable prefix, loose hex or base64, or a cookie reflected in HTML passes through. Read a report before you share it.
- `cookies-flags` cannot judge `Secure` on an `http://` target and skips it. It exempts `XSRF-TOKEN` and `csrftoken` from `HttpOnly`, and no other cookie.
- `auth-bypass-admin` cannot tell a login page from an admin page. It flags any 2xx that differs from the random path, and says to verify by hand.
- CSP analysis is best effort. `Content-Security-Policy-Report-Only` and `style-src-attr` are not evaluated.
- Redirects are never followed. The check evaluates the 3xx answer.
- Each request times out after 5 seconds and reads at most 1 MiB of the body.
- One target per run.
- `--baseline` matches checks by id. A renamed check shows as new.
- SARIF output is valid SARIF 2.1.0, but uploading it to GitHub Code Scanning has not been tested.

## Security

Report vulnerabilities in SentiHelx privately; see [SECURITY.md](SECURITY.md). Only scan targets you own or have written permission to test.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
