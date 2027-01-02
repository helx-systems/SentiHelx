# SentiHelx

SentiHelx runs 12 low-impact security checks against a website or API that you own. It reads response headers, cookies, CORS behavior, the methods the server announces, the redirect of a login page and a few well-known paths, and tells you what is misconfigured. It is not a full scanner: it does not crawl, fuzz or exploit anything, and a clean report does not mean your target is secure.

You use it from a window on Windows, from the terminal, or through an AI agent with MCP. It only sends requests to URLs you list in a `targets.toml` file.

## Install

### Windows, without a terminal

Download `sentihelx-v<version>-windows-setup.exe` from the [Releases page](https://github.com/helx-systems/SentiHelx/releases) and open it. It installs for your user only and asks for no administrator. Then open SentiHelx from the Start menu and press **Run the demo**, or write the address of a site you own. [More about the app](app/README.md).

The installer is not signed, so Windows can say "Windows protected your PC": **More info** and then **Run anyway** open it. To check before that the file is the one of this project, download the `.sha256` next to it too, open PowerShell in that folder and use the last line of the table below. With Smart App Control on, Windows 11 can block what is not signed with no way to go on; that includes the program for the terminal.

### Terminal

Download a binary from the [Releases page](https://github.com/helx-systems/SentiHelx/releases): Linux x86_64 and arm64 (built on Ubuntu 22.04), macOS (Apple silicon and Intel) and Windows x86_64. Each file has a `.sha256` next to it. Download both and compare them, in the folder where they are:

| System | Command | It prints |
|---|---|---|
| Linux | `sha256sum -c <file>.sha256` | `<file>: OK` |
| macOS | `shasum -a 256 -c <file>.sha256` | `<file>: OK` |
| Windows (PowerShell) | `(Get-FileHash <file>).Hash -eq (-split (Get-Content <file>.sha256))[0]` | `True` |

Unpack it, open a terminal in that folder and check that it runs:

```
./sentihelx --version
```

The examples below say `sentihelx`: type `./sentihelx` (`.\sentihelx` in PowerShell), or put the file in a folder of your `PATH`.

From 0.5.1 on, you can also check that a file was built by this repository's release workflow: `gh attestation verify <file> --repo helx-systems/SentiHelx --signer-workflow helx-systems/SentiHelx/.github/workflows/release.yml`.

The binaries are not signed. On macOS, Gatekeeper blocks a downloaded unsigned binary; after you check the `.sha256`, clear the quarantine flag with `xattr -d com.apple.quarantine ./sentihelx`.

Or build it with Rust 1.89 or newer (Rust is needed only to compile):

```
cargo install sentihelx --locked
```

## Try it

```
sentihelx demo
```

That is all: no website, file or other program is needed. The command starts a small website with deliberate flaws inside itself, on an address that only your computer can reach, scans it and stops it. It prints one line per check:

```
[1/12] headers-csp-script-unsafe... VULNERABLE
[2/12] headers-csp-style-unsafe... VULNERABLE
[3/12] cors-reflected-credentials... VULNERABLE
[4/12] auth-bypass-admin... VULNERABLE
[5/12] idor-second-identity... VULNERABLE
[6/12] cookies-flags... VULNERABLE
[7/12] cookies-samesite... VULNERABLE
[8/12] headers-security-basic... VULNERABLE
[9/12] exposed-files... VULNERABLE
[10/12] methods-allow-dangerous... VULNERABLE
[11/12] methods-trace-enabled... VULNERABLE
[12/12] open-redirect-param... VULNERABLE
Result: 12 problems (2 critical, 2 high, 4 medium, 4 low), 0 OK, 0 not checked
```

`VULNERABLE` means that the check found the problem. Open `sentihelx-demo-report.md`: it starts with the problems, worst first, and for each one says what happens, why it matters and what to change. `sentihelx demo --fixed` scans the same site with its flaws fixed: `Result: 0 problems, 12 OK, 0 not checked`.

## Scan your own site

Only scan a site that is yours or that you have written permission to test. With your app running, use its address:

```
sentihelx init http://localhost:8080
sentihelx scan http://localhost:8080
```

`init` asks whether the site is yours and adds it to `targets.toml`, in the current folder: that file is the list of sites SentiHelx may contact. `scan` shows what it will send, asks you to confirm and writes `sentihelx-report.md`, which replaces the one of the scan before. Without a terminal to answer in, `scan --yes` skips the question for a site already on the list; adding one is for its owner, in a terminal.

What you may see:

| Message | What to do |
|---|---|
| `is not in targets.toml` | The address is not on your list. If the site is yours, run the `sentihelx init` command it shows. `localhost` and `127.0.0.1` count as two addresses. |
| `connection refused, nothing is listening on that port` | Start your app, or check the address and the port. |
| `NotRun (...)` | That check did not apply or lacks something, and the reason says what. It is not a pass. |
| `NotRun (second identity missing...)` | See [Compare two users](#compare-two-users). |
| `NotRun (method not allowed...)` | `init` allows only `GET` and `OPTIONS`. To check TRACE too, make it `allowed_methods = ["GET", "OPTIONS", "TRACE"]` in `targets.toml`. |
| `Degraded (...)` or `TimedOut (...)` | The site did not answer well enough to judge. Scan again when it does. If the reason is `credential rejected (401)`, put a valid credential in `targets.toml` first. |

If your admin page, login page or API is not at `/admin`, `/login` or `/api/*`, say where it is under [`[target.paths]`](docs/cli.md#path-overrides).

### Compare two users

`idor-second-identity` checks that one user cannot read what belongs to another. It needs two test users, each with one record of their own that is not public. Add this in `targets.toml`, below the last key of your `[[target]]` (`url`, `owner` and the rest) and before the next `[[target]]`:

```toml
[target.paths]
idor-second-identity = "/api/orders/{id}"  # the address of a record

[target.auth.identity_a]
type = "bearer"            # sent as "Authorization: Bearer ..."; with "cookie", value is name=value, such as "sid=abc123"
value = "token-of-the-first-user"
resource_id = "1"          # the id of a record of the first user

[target.auth.identity_b]
type = "bearer"
value = "token-of-the-second-user"
resource_id = "2"
```

The file now holds credentials: keep it out of version control. [docs/cli.md](docs/cli.md#targetstoml) has every key.

### Scan behind a login

If the app answers only to a signed-in user, the checks see its login page or a 401. Add one credential, of a test account, in the same place of `targets.toml`:

```toml
[target.credential]
type = "bearer"            # or "cookie" (value is name=value), or "header" with name = "X-Api-Key"
value = "token-of-a-test-user"
```

This file holds a credential too: keep it out of version control. Six checks send it and the others stay anonymous: [docs/cli.md](docs/cli.md#credential) says which, and what to know first.

## Do more

The files under `docs/` are not in the download; they are [in the repository](https://github.com/helx-systems/SentiHelx/tree/main/docs).

```
sentihelx checks                                 # list the checks
sentihelx scan <url> --profile quick             # headers, cors, cookies, exposure; needs no credentials
sentihelx scan <url> --only cors,headers         # categories of your choice
sentihelx scan --all                             # every target in targets.toml
sentihelx scan <url> --format json               # sentihelx-report.json; sarif too
sentihelx scan <url> --fail-on high              # exit 4 if a high or critical check is vulnerable
sentihelx scan <url> --format json --baseline before.json  # what is fixed, new or still there
```

`before.json` is an earlier JSON report of the same site: `sentihelx scan <url> --format json --report before.json` writes it.

`--profile full` is the default and runs every check. The categories are `auth`, `cookies`, `cors`, `exposure`, `headers`, `idor`, `methods` and `redirect`. `methods` and `redirect` run only in `full`.

- **Read a JSON report in a browser**: open `report-viewer.html` (in the download, and in `tools/`) and drop the file on the page. It makes no network requests.
- **Every flag, file and exit code**: [docs/cli.md](docs/cli.md). The JSON format: [docs/report-schema.md](docs/report-schema.md).
- **CI**: [docs/ci.md](docs/ci.md) has the GitHub Action and complete GitHub Actions and GitLab CI workflows. If no check at or above the severity you give to `--fail-on` could run, it exits 5, so a job does not pass without having looked.
- **AI agents**: `sentihelx mcp` serves the checks over MCP. An agent can scan only the targets already in your file, and it cannot add one. The demo is not available there. See [docs/mcp.md](docs/mcp.md) for the setup and the one risk you should know about.

  mcp-name: io.github.helx-systems/sentihelx

- **LLM labels, optional**: `--llm claude` or `--llm ollama:<model>` labels each finding `confirmed`, `likely_fp` or `needs_review`, and never changes severity. `claude` sends the masked evidence of each finding out of your computer, to Claude; `ollama` keeps it there. See [docs/llm.md](docs/llm.md) for what is sent and how often the label was right.

## The 12 checks

| Check | Category | Severity | Flags |
|---|---|---|---|
| `headers-csp-script-unsafe` | headers | medium | No CSP, or `script-src` or `default-src` allows `'unsafe-inline'` or `'unsafe-eval'`, or scripts may come from anywhere (`*`, `https:`, `http:`, `data:`) |
| `headers-csp-style-unsafe` | headers | low | `style-src` or `default-src` allows `'unsafe-inline'`, or the CSP has neither |
| `cors-reflected-credentials` | cors | high | A foreign, `null` or lookalike origin is reflected together with `Access-Control-Allow-Credentials: true` |
| `auth-bypass-admin` | auth | critical | `/admin` answers 2xx with different content than a random nonexistent path next to it |
| `idor-second-identity` | idor | critical | A second identity gets the same body as the first on the first one's resource. Needs two identities in `targets.toml` |
| `cookies-flags` | cookies | medium | A cookie without `HttpOnly`, or on https without `Secure` |
| `cookies-samesite` | cookies | low | `SameSite=None` without `Secure` (on http too), or a `SameSite` value other than `Strict`, `Lax` or `None`. A cookie with no `SameSite` is listed, not flagged |
| `headers-security-basic` | headers | low | Missing `nosniff`, `Referrer-Policy` or anti-framing; weak or missing HSTS on https; version numbers in `Server` or `X-Powered-By` |
| `exposed-files` | exposure | high | `/.git/HEAD`, `/.env`, `/backup.zip` and similar files, plus debug and docs endpoints like `/actuator/env` and `/openapi.json`, answering with real content |
| `methods-allow-dangerous` | methods | low | One `OPTIONS /` whose `Allow` or `Public` header announces `TRACE`, `TRACK`, `PUT` or `DELETE`. Announced, not confirmed: none of them is sent |
| `methods-trace-enabled` | methods | medium | A TRACE request with a random header value gets a 2xx whose body repeats it. Runs only if `TRACE` is in `allowed_methods` |
| `open-redirect-param` | redirect | medium | `/login?next=`, `redirect=` or `return_to=` with a made-up `https://` or `//` host gets a 3xx whose `Location` host is exactly that host. Up to six GETs; the redirect is read, not followed |

## Known limits

- Twelve low-impact checks: a few GET and OPTIONS requests each (five CORS preflights, plus a GET for each foreign origin they did not reflect; eleven paths and a baseline for exposed files), one TRACE if you allow it, and up to six GETs to probe a redirect: about 35 requests for a full scan. No exploitation or fuzzing, and PUT, DELETE and PATCH are never sent, whatever `allowed_methods` says. They look at what the server sends back; they do not test your application logic. A clean run covers only what each check probes.
- Reports never hold a response body. They mask common secret shapes in headers and URLs, but not every one: an opaque token with no recognizable prefix or loose hex or base64 passes through. Read a report before you share it.
- `cookies-flags` cannot judge `Secure` on an `http://` target and skips it (`cookies-samesite` does flag `SameSite=None` without `Secure` on http). It exempts `XSRF-TOKEN` and `csrftoken` from `HttpOnly`, and no other cookie.
- `auth-bypass-admin` cannot tell a login page from an admin page. It flags any 2xx that differs from the random path, says when the body has a password field, and asks to verify by hand. A page that JavaScript fills in from nothing is `not_run`.
- CSP analysis is best effort. `Content-Security-Policy-Report-Only` and `style-src-attr` are not evaluated.
- Redirects are never followed. The check evaluates the 3xx answer. The two CSP checks and the page headers of `headers-security-basic` (nosniff, Referrer-Policy, framing) are `not_run` on a 3xx, since a browser renders no page from it; HSTS and the version banner are still read. Point `[target.paths]` at the page the redirect lands on. `open-redirect-param` therefore does not see a redirect that follows a login by POST, and with no 3xx on `/login` (a single-page app, a WAF's 403, a 404) it is `not_run`, never `OK`. Set another path with `[target.paths]`.
- `methods-trace-enabled` is `OK` only on a 405 or 501. A 403, a 404 or a 200 without the echo cannot tell whether TRACE is on, so it is `not_run`.
- Each request is cut at about 5 seconds, body included, and at twice that at worst (`scan --timeout` sets another limit, up to 60 seconds). It reads at most 1 MiB of the body.
- Several targets run one after another, never in parallel.
- `--baseline` matches checks by id and their problems by [issue key](docs/report-schema.md#issue-keys). A renamed check or key shows as new, and so does a cookie with a random name on every run.
- SARIF uploads to GitHub Code Scanning (checked in CI on every pull request), but an alert's location shows as `.`: Code Scanning has no place for a URL. See [SARIF](docs/report-schema.md#sarif).

## Next to related tools

- [OWASP ZAP](https://www.zaproxy.org/)'s baseline scan crawls the site with its spider and reports what passive rules see on every page it found. SentiHelx does not crawl: it requests a fixed set of paths per check.
- [nuclei](https://github.com/projectdiscovery/nuclei) runs YAML templates, with a community library that covers known CVEs, technologies and misconfigurations. SentiHelx has 12 built-in checks and no CVE or version-specific detection.
- Neither replaces a pentest, and SentiHelx does not exploit, fuzz or test your application logic. What it adds is narrow: it scans only targets you declared as yours, pins the IP for the run, masks secrets in reports, can compare two runs, and can ask an LLM to label each finding.

## Security

Report vulnerabilities in SentiHelx privately; see [SECURITY.md](SECURITY.md). Only scan targets you own or have written permission to test.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Each download carries the licences of the software of others in it, in `LICENSES-THIRD-PARTY.txt`; those of the fonts in the report viewer are in [tools/font-licenses.txt](tools/font-licenses.txt).
