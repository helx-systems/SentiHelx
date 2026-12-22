# SentiHelx

SentiHelx runs 12 low-impact security checks against a website or API that you own. It reads response headers, cookies, CORS behavior, the methods the server announces, the redirect of a login page and a few well-known paths, and tells you what is misconfigured. It is not a full scanner: it does not crawl, fuzz or exploit anything, and a clean report does not mean your target is secure.

You use it from the terminal, or an AI agent uses it through MCP. It only sends requests to URLs you list in a `targets.toml` file.

## Install

Download a binary from the [Releases page](https://github.com/helx-systems/SentiHelx/releases): Linux x86_64, macOS (Apple silicon and Intel) and Windows x86_64. Each file has a `.sha256` next to it. Unpack it and put `sentihelx` somewhere on your `PATH`, or run it from the folder where you unpacked it.

From 0.5.1 on, you can also check that a file was built by this repository's release workflow: `gh attestation verify <file> --repo helx-systems/SentiHelx --signer-workflow helx-systems/SentiHelx/.github/workflows/release.yml`.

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
[1/12] headers-csp-script-unsafe... VULNERABLE
[2/12] headers-csp-style-unsafe... VULNERABLE
[3/12] cors-reflected-credentials... VULNERABLE
[4/12] auth-bypass-admin... VULNERABLE
[5/12] idor-second-identity... NotRun (second identity missing)
[6/12] cookies-flags... VULNERABLE
[7/12] cookies-samesite... VULNERABLE
[8/12] headers-security-basic... VULNERABLE
[9/12] exposed-files... VULNERABLE
[10/12] methods-allow-dangerous... VULNERABLE
[11/12] methods-trace-enabled... NotRun (method not allowed)
[12/12] open-redirect-param... VULNERABLE
```

Ten checks come out `VULNERABLE`. Two did not run. `idor-second-identity` compares two users' access, and `init` writes no credentials. `methods-trace-enabled` sends a TRACE request, and `init` allows only `GET` and `OPTIONS`; you add `TRACE` to `allowed_methods` if you want it. The file `targets.example.toml` in the repository has the demo's two identities and allows `TRACE`. Copy it over your `targets.toml` and scan again, and all 12 come out `VULNERABLE`:

```
cp targets.example.toml targets.toml
sentihelx scan http://127.0.0.1:3000
```

To see a clean result, stop the demo with Ctrl+C, restart it with `--fixed` and scan again. With the example file in place, all 12 checks report `OK`. Without it, 10 report `OK` and `idor-second-identity` and `methods-trace-enabled` are `NotRun`.

Use `127.0.0.1` here and not `localhost`. The demo listens on IPv4 only, and on some systems `localhost` resolves to IPv6 first, so every check fails with a network error.

## Choose what to scan

```
sentihelx checks                         # list the checks
sentihelx scan <url> --profile quick     # headers, cors, cookies, exposure; no credentials
sentihelx scan <url> --only cors,headers # categories of your choice
```

`--profile full` is the default and runs every check. The categories are `auth`, `cookies`, `cors`, `exposure`, `headers`, `idor`, `methods` and `redirect`. `methods` and `redirect` run only in `full`.

## Scan a target behind a login

If the app answers only to a logged-in session, the checks see its login page or a 401. Add one credential to the target in `targets.toml`:

```toml
[target.credential]
type = "bearer"            # or "cookie", or "header" with name = "X-Api-Key"
value = "token-of-a-test-user"
```

The two CSP checks, `cors-reflected-credentials`, `cookies-flags`, `cookies-samesite` and `headers-security-basic` send it. `auth-bypass-admin`, `exposed-files`, `methods-allow-dangerous`, `methods-trace-enabled` and `open-redirect-param` stay anonymous, and `idor-second-identity` uses its own `[target.auth]` identities. Their findings are marked `authenticated`, a 401 to the credential gives `degraded` and the body of those pages stays out of the report. Use a test account: [docs/cli.md](docs/cli.md#credential) lists what to know first.

## Scan several targets

```
sentihelx scan https://a.example.com https://b.example.com
sentihelx scan --all                  # every target in targets.toml
```

Every URL must already be in `targets.toml`: one that is not stops the run before any request. You confirm once for the whole batch, the targets run one after another, and each writes its own report, named after the target (`sentihelx-report-127.0.0.1-3000.md`). The exit code is 5 if any target is incomplete, otherwise 4 if any has findings under `--fail-on`, otherwise 0. `--report -` and `--baseline` work with one target only. [docs/cli.md](docs/cli.md#several-targets) has the details.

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

If no check could run (for example, the target refuses the connection), `--fail-on` exits 5, so a CI job never passes without scanning. With `--baseline`, `--fail-on` fails only on problems that are not in the baseline, including a new one inside a check that was already vulnerable, so a known, accepted finding does not fail every run ([Failing a CI job](docs/cli.md#failing-a-ci-job)).

To read a JSON report in a browser, open `tools/report-viewer.html` and drop the file on the page. It makes no network requests.

Complete GitHub Actions and GitLab CI workflows are in [docs/ci.md](docs/ci.md). Exit codes, every flag and the file formats are in [docs/cli.md](docs/cli.md). The JSON schema is in [docs/report-schema.md](docs/report-schema.md).

## GitHub Actions

The repository is also an action. It downloads one release for the runner (Linux x86_64, macOS, Windows x86_64), checks its SHA-256 (and, from 0.5.1 on, its build attestation), scans one URL and writes the result to the job summary.

First commit a targets file that lists that URL with `owner = true`, and review changes to it like code. The action never creates it: authorizing a target is a person's decision. Leave credentials out of a committed file: from 0.6.0 on, `value_env` reads them from the environment ([docs/ci.md](docs/ci.md)).

```toml
# .github/sentihelx-targets.toml
[[target]]
url = "https://staging.example.com"
owner = true
allowed_methods = ["GET", "OPTIONS"]
```

```yaml
jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only for the SARIF upload
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - id: scan
        uses: helx-systems/SentiHelx@v0.5.1 # release tags of this repository cannot move
        with:
          url: https://staging.example.com
          version: "0.5.1"
          targets: .github/sentihelx-targets.toml
          fail-on: high
          format: sarif
      - if: always() && steps.scan.outputs.report != ''
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: ${{ steps.scan.outputs.report }}
```

| Input | Default | Meaning |
|---|---|---|
| `url` | required | Target URL, listed in the targets file |
| `version` | required | SentiHelx release to run |
| `targets` | `targets.toml` | Path to the allowlist |
| `sha256` | | Expected digest of the runner's archive, instead of the release's `.sha256` file |
| `fail-on` | `high` | Gate severity; `""` never fails on findings |
| `baseline` | | Earlier JSON report ([Baseline](docs/cli.md#baseline)) |
| `format` | `md` | `md`, `json` or `sarif` |

Outputs: `report` (path of the report) and `exit-code`. The step fails with the scan's exit code: 4 for findings at or above `fail-on`, 5 for an incomplete scan.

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

The model sees the redacted evidence of each finding, which comes from the target: the request, the response status and headers, and no response body. The presets run the model in text-only mode with no tools. `--llm claude` sends that evidence to Claude through the Claude Code CLI; `ollama` keeps it on your machine.

## Results: how often the LLM label is right

Measured on 2026-12-19 with `sentihelx eval --llm claude --expected eval/holdout.toml` (Claude Code CLI 2.1.351, its default model, one run). The holdout is [`eval/holdout.toml`](eval/holdout.toml): 20 synthetic findings with the shapes the checks print, labeled by hand, 10 `confirmed` and 10 `likely_fp`. Positive class: `confirmed`. A `needs_review` counts as not confirmed. Prompt SHA-256 `9d10ef0c47bf0853ec59ab87274e3b59ff8d0da1795d12456e06e260f427873b`.

| | Precision | 95% CI | Recall | 95% CI |
|---|---|---|---|---|
| LLM triage | 0.78 (7/9) | 0.40 to 0.97 | 0.70 (7/10) | 0.35 to 0.93 |
| Baseline: every `VULNERABLE` is confirmed | 0.67 (8/12) | 0.35 to 0.90 | 0.80 (8/10) | 0.44 to 0.97 |

Intervals are Clopper-Pearson. With 20 cases they overlap almost entirely, so this does not show that the LLM beats the baseline. Read it as: the LLM drops some false positives (2 kept, against 4 for the baseline) and misses about as many real issues. It left 1 finding as `needs_review`. The holdout is built so the baseline is wrong on 6 of 20; it is not a sample of real scans. A model or prompt change can move every figure, so compare only runs with the same prompt hash.

### What SentiHelx does not do, next to related tools

- [OWASP ZAP](https://www.zaproxy.org/)'s baseline scan crawls the site with its spider and reports what passive rules see on every page it found. SentiHelx does not crawl: it requests a fixed set of paths per check.
- [nuclei](https://github.com/projectdiscovery/nuclei) runs YAML templates, with a community library that covers known CVEs, technologies and misconfigurations. SentiHelx has 12 built-in checks and no CVE or version-specific detection.
- Neither replaces a pentest, and SentiHelx does not exploit, fuzz or test your application logic. What it adds is narrow: it scans only targets you declared as yours, pins the IP for the run, masks secrets in reports, can compare two runs, and can ask an LLM to label each finding.

## The 12 checks

| Check | Category | Severity | Flags |
|---|---|---|---|
| `headers-csp-script-unsafe` | headers | medium | No CSP, or `script-src` or `default-src` allows `'unsafe-inline'` or `'unsafe-eval'`, or scripts may come from anywhere (`*`, `https:`, `data:`) |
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

- Twelve low-impact checks: a few GET and OPTIONS requests each (five CORS preflights, plus a GET for each origin a reflecting preflight did not reflect; eleven paths and a baseline for exposed files), one TRACE if you allow it, and up to six GETs to probe a redirect: about 30 requests for a full scan. No exploitation or fuzzing, and PUT, DELETE and PATCH are never sent, whatever `allowed_methods` says. They look at what the server sends back; they do not test your application logic. A clean run covers only what each check probes.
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

## Security

Report vulnerabilities in SentiHelx privately; see [SECURITY.md](SECURITY.md). Only scan targets you own or have written permission to test.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
