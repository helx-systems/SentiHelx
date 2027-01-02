# Changelog

All notable changes to SentiHelx are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2027-01-02

The checks and the terminal do not change.

### Added

- A desktop app for Windows, for people who do not use a terminal: write the address of a site you own, see what will be sent, and read the report. It runs the same scanner. Each release carries its installer, `sentihelx-v<version>-windows-setup.exe`, which is not signed.

### Fixed

- The downloads did not carry the licences of the fonts and of the libraries inside them. They are now in `LICENSES-THIRD-PARTY.txt`.

## [0.7.2] - 2027-01-01

A CI job that is green today can turn red, with exit 5, if a firewall starts to block the scan halfway: see the first entry.

### Fixed

- `exposed-files` and `cors-reflected-credentials` said `OK` when a firewall started to block the scan halfway: a file or an origin that it refused passed for one that the app refused. Each now repeats a request that the app had answered, and is `degraded` if the answer changed. `exposed-files` was `not_run` where the home page showed the block. A rule of the server that refuses `/.git` is still `OK`.
- In the same case, a finding that stands no longer lists the refused files and origins as `fixed` against a baseline, and `cors-reflected-credentials` no longer reports a lookalike of the host when it is one of the subdomains that the app allows on purpose.

## [0.7.1] - 2027-01-01

A CI job that is green today can turn red, with exit 5, if the app it scans is broken: see the first entry.

### Changed

- `scan` says when it replaces a report that was there.

### Fixed

- `--fail-on` could exit 0 with the database of the app down. `auth-bypass-admin` said `OK` because `/admin` was refused, which a router can do without the rest of the app. It now asks for the home page first, and a 5xx there makes the check `degraded`. So does one that `exposed-files` and `cors-reflected-credentials` get, which left them `not_run`. An app that always answers a 5xx at `/` needs `[target.paths] headers-security-basic`, set to a path that answers.
- `auth-bypass-admin` and `idor-second-identity` reported a critical finding when a firewall started to block the scan, or the app broke behind a home page that still answers, before the request they compare with. `idor-second-identity` said `OK` when that happened one request earlier. They repeat a request that was served, and are `degraded` if it fails now.
- `exposed-files` listed a file as `fixed` against a baseline when it answered a server error and a random path did too, as in a broken app. It is `not_comparable`, and the evidence says why.

## [0.7.0] - 2027-01-01

### Upgrading from 0.6.1

A CI job that is green today can turn red:

- A broken app makes a check `degraded`, where it was `not_run` or `OK`, and with `--fail-on` that exits 5 at or above the threshold. An app counts as broken when its home page and another page that a check asked for both answer 500, whenever in the scan it started. A 500 on one route, or to routes and methods that the app does not know, does not count. Scan again once the app answers.
- `open-redirect-param` is `not_run`, where it said `OK`, when some of its probes get a server error. With `--fail-on` that exits 5 if no other check at or above the threshold ran, as with `--only redirect`. `exposed-files` is `not_run` in the same way when a file gets a server error that a random path does not. If `open-redirect-param` finds a redirect and other probes get a server error, the run is incomplete for that parameter, which a baseline lists as `not_comparable`.

A script that reads the terminal output needs a look: without an LLM the summary line counts problems (`Result: 10 problems (...)`) and no longer labels, and the reasons of `not_run` are longer. They start with the same words.

### Added

- `sentihelx demo` scans a small website with deliberate flaws that runs inside the command: no Python, clone or `targets.toml` needed. `--fixed` shows a clean result.
- Each problem says why it matters, in plain words: `Why it matters` in the Markdown report, the viewer and SARIF, and `impact` in the JSON report (`sentihelx.report/1` only gains the key).
- A Linux arm64 binary (`aarch64-unknown-linux-gnu`), also supported by the GitHub Action.

### Changed

- The Markdown report starts with the problems, worst first. It used to say `Findings: 12` with nothing wrong. Each section says `problem`, `OK` or `not checked` in its title, and without an LLM no finding carries the label `needs_review`.
- The suggested fixes say where to make the change. The texts that the LLM reads, the checks and what makes them `VULNERABLE` are the same.
- A refused connection, a certificate that is not trusted, a report that another program has open, a target that is not listed, a missing second identity and a method that is not allowed say what to do next.
- `sentihelx checks` ends each line with `needs credentials` or `no credentials`, where it said `yes` or `no`: a screen reader no longer needs the column header.
- The README goes from installing to a first report to your own site. The details moved to `docs/`, and the LLM figures to `docs/llm.md`, with a note that they are older than the current checks.
- The error of exit 5 names the incomplete checks and why.
- The Windows binary no longer needs the Visual C++ runtime.
- The crate package no longer ships the integration tests, their TLS fixtures or the repository scripts.

### Fixed

- `auth-bypass-admin` and `idor-second-identity` reported a critical finding when the app broke before the answer they compare with. They are `degraded`. If the home page shows that the app works, the finding stands, except an `/admin` that serves the home page itself in an app that answers 500 to unknown routes: that is `not_run`.
- `exposed-files` said `OK`, and a baseline listed a file as fixed, when the files answered a server error and a random path did not. It is `not_run`.
- `cors-reflected-credentials` could report subdomains that are allowed on purpose when the app broke before it asked for their parent domain.
- `http://localhost:<port>` works when the app listens on only one of `::1` and `127.0.0.1`. Every check failed when the first one was the other.
- Report viewer: the empty screen offers `sentihelx demo --format json` first; commands wrap instead of being cut, and keyboard focus selects them.
- Report viewer: a scan where no check finished says it is incomplete, without a score.
- Report viewer: the load announcement lists what the report holds, checks without a verdict included, and never announces a zero.
- Report viewer: `--fail-on` counts say they include the severities above, and the meaning of `New` is clearer.
- Report viewer: screen readers no longer read the "+" and "−" of a disclosure as part of its name.
- Report viewer: group headings read as "Requires action 3" instead of "Requires action3", and the clean list has a heading.
- Report viewer: the error reason is read once; lamps are no longer announced as expandable; rows without a verdict or clean say the severity is hypothetical.
- Report viewer: borders of clean, false positive and light-theme review lamps reach 3:1.

## [0.6.1] - 2026-12-31

### Upgrading from 0.6.0

A CI job that is green today can turn red:

- A check that used to say `OK` because of an error page is now `not_run`: the page it judges answers 400 or more, the site answers errors at `/` too (a 403 from a WAF, a 404 from a missing deploy), or a 5xx on the protected path of `auth-bypass-admin`. If no check ran, `--fail-on` exits 5. Point `[target.paths]` at pages of the app that answer 2xx; an API with no page at `/` sets `[target.paths] headers-security-basic` to one that does. From a CI runner that a WAF blocks, let the runner through.
- `--fail-on` exits 5 when no check at or above the threshold ran, even if lower ones did. It used to exit 0. Read the `not_run` reasons of those checks: give them a page or route to judge, pass the access wall, or lower the threshold if those checks do not apply to the app.
- A report path that is a file the command reads, or that cannot be written, exits 1 before any request.
- A status from 520 to 530 makes a check `degraded`, which exits 5 at or above the threshold.
- `cors-reflected-credentials` reads a GET whenever no preflight reflects a foreign origin. It is `not_run`, where it said `OK`, if `GET` is not in `allowed_methods` (add it) or if the path answers GET with an error and no `Access-Control-Allow-Origin` (point `[target.paths]` at an API route that answers a 2xx, with `[target.credential]` if it needs a login).
- `auth-bypass-admin` is `not_run` when the path redirects to a page below it (point `[target.paths]` at that page), and `exposed-files` is `not_run` when a probe cannot be judged (an encoded body, or a marker the random path also shows).
- New findings, which exit 4: a CSP that spells `*` with a scheme or port, and a GET that reflects an origin behind a preflight that does not.

### Changed

- The report viewer opens on a panel with one lamp per check, next to the verdict; the critical and high ones that require action are the brightest. Selecting a lamp opens its evidence and its fix, and the most severe finding starts open. On a wide screen the evidence and the fix sit side by side.
- The report viewer says `12 vulnerable to review by hand` when there was no LLM triage. It used to say `12 to review by hand`, without the color it keeps for problems, although `--fail-on` counts those findings.
- Before a report is loaded, the viewer lists the question behind each of the 12 checks.
- When no check finished and all of them give the same reason, the viewer says it once at the top.
- The report viewer says that not run checks make `--fail-on` exit 5 when none at or above the threshold ran.
- A full scan sends a few more requests: when a check gets an answer of 400 or more, it asks a second page to tell whether the whole site answers that.

### Fixed

- A wall or an outage no longer gives `OK` or `fixed`: with the whole site answering 403, 404, 400, 501 or any other error, the checks are `not_run`. So are `auth-bypass-admin` and `exposed-files` when `/` answers a different error than the rest, or when a firewall starts to block halfway. A 520 to 530 (Cloudflare not reaching the origin) is `degraded`.
- The headers and cookies of an error page are no longer judged as the app's: a finding stands, anything else is `not_run`.
- `auth-bypass-admin` is `not_run`, not `OK`, when the protected path answers a 5xx.
- `cors-reflected-credentials` finds a GET that reflects the origin when the preflight answers a fixed origin or `*`.
- A CSP source such as `https://*`, `*:*` or `*:443` counts as `*`, in `script-src` and in `frame-ancestors`.
- `auth-bypass-admin` no longer says `OK` when the protected path redirects to a page below it that is not a sign-in page.
- `--fail-on` no longer exits 0 when every check at or above the threshold was not run.
- `--report` cannot replace `targets.toml`, the catalog, `sentihelx.toml`, `--config` or a `ca_file` of the scanned targets.
- A report path that is a directory, is in a missing folder or is read-only is refused before the requests, and with several formats one that fails does not stop the others.
- A baseline saved with a UTF-8 byte order mark is accepted.
- Reports and the LLM prompt mask more forms of the values declared in `targets.toml`.
- `ticket` and `SAMLResponse` in URLs and Google API keys (`AIza`) are masked.
- Wording of an `exposed-files` marker and of the `follow_redirects` error.
- `exposed-files` no longer says `OK` for a file that comes with a `Content-Encoding`, or `VULNERABLE` for a page that repeats the path it was asked.
- The command in the viewer's empty and error screens was cut off, and it made the page wider than a phone.
- In forced-colors mode, the severity counts at the top of the viewer showed as empty gauges.

## [0.6.0] - 2026-12-22

### Upgrading from 0.5.1

- Verdicts change in both directions, so a CI job that uses `--fail-on` can turn red or green without a change in your app. Read the entries below for the checks you gate on.
- With the default path `/api/*`, `cors-reflected-credentials` is `not_run` on an app that answers no CORS headers there and has no such route. It used to say `OK` without having seen an API route.
- A full scan sends about 30 requests instead of 25.
- `--baseline` now compares the problems inside each check, so a CI job that is green today can turn red: a check that was already vulnerable fails the gate when it has a problem the baseline lacks. Regenerate the baseline after reviewing its findings. A baseline without issue keys keeps comparing by check id and warns. A check that left probes without an answer after finding something now exits 5 under `--fail-on`, even when the baseline or `--trust-llm-fp` excuses its finding.
- Cookie verdicts carry a 12-hex-digit hash after each weak cookie name (`'sid' [34b36454cab2]`).
- A credential or identity `value` with a space at either end, or an identity `value` with a control character, exits 1. The target could echo it without the space, and the report would then show it unmasked.

### Added

- Every vulnerable finding carries `issues`, a stable key per problem, in the JSON report and in the brief MCP result ([Issue keys](docs/report-schema.md#issue-keys)). `--baseline` adds `issues_compared` and, per check, the `new`, `fixed` and `not_comparable` keys. The keys also show in the Markdown report, in SARIF (`properties.issues`, with the same results and fingerprints) and in the report viewer.
- The MCP `scan` tool takes `compare_to_last`: the report then has a `baseline` object comparing each check with the last verdict this server process reached for the target ([compare_to_last](docs/mcp.md#compare_to_last)).
- `value_env` in `[target.credential]` and in the `[target.auth]` identities reads the credential from an environment variable, so `targets.toml` can be committed without secrets. It only accepts names that start with `SENTIHELX_CRED_`, and the plan says which variable is sent to which URL. An LLM command never gets these variables. It works in `scan` and `mcp`.
- `ca_file` per target: a PEM bundle of certificate authorities added to the built-in roots, for that target only, so a staging signed by an internal CA can be scanned. Verification stays on. The certificates are part of the fingerprint.
- `scan --timeout <seconds>` (1 to 60, default 5) sets how long each request waits, for a staging that answers slowly.
- `scan --format json,sarif` writes several report formats from one scan, one file each under the default names; `--report` is for a single format.
- [docs/ci.md](docs/ci.md): complete GitHub Actions and GitLab CI workflows with the credential in a secret, a committed baseline and SARIF upload.

### Changed

- The CSP checks judge every capability, `cors-reflected-credentials` reports every origin it sees reflected and `open-redirect-param` probes all three parameters, instead of stopping at the first problem. A probe that fails after a finding keeps the finding and the verdict names the probe that failed; the ones after it are not sent. When a CORS preflight reflects an origin, the foreign origins it did not reflect are also asked by GET.
- A check that was vulnerable and is now `OK` without having judged everything (for example `headers-security-basic` on a redirect, `headers-csp-style-unsafe` with no CSP or `cookies-flags` with a cookie credential) is `not_comparable` against a baseline, not `fixed`.
- In the report viewer, the `--fail-on` counts of a report compared with a baseline leave out `persisting` checks, as the CLI does.
- When no check ran, the report viewer says that `--fail-on` exits 5. It used to say that nothing required action.
- Dependencies: `sha2` 0.11.3, `toml` 1.2.3, `rand` 0.10.3. `targets.toml`, `sentihelx.toml`, the catalog and `expected.toml` are now read as TOML 1.1, so inline tables may span lines or end in a comma, strings accept `\e` and `\xHH`, and seconds are optional in times. Parse error messages changed; quoted values are still masked.

### Fixed

- `auth-bypass-admin` is `not_run`, not `VULNERABLE`, when two random paths answer differently (a single-page app with a nonce or a CSRF token in every page). It costs one more GET, only when the protected path and the baseline are both 2xx.
- `idor-second-identity` reads two controls first (each identity its own resource) and reports `VULNERABLE` only when identity B gets exactly what A gets, and not what B gets for itself. An error answered with 200, a server that ignores the id or a single-page app is no longer a finding, and a dead credential or a wrong path is `not_run` instead of `OK`. It sends three GETs instead of one. Identity A's `expires_at` now counts too.
- `cors-reflected-credentials` also tries two lookalikes of the target's origin (`https://evil<host>` and `<origin>.evil.example`), so an `endsWith` or `startsWith` allowlist is found; a target that is an IP has no such lookalikes. An app that allows every subdomain of a parent domain, and none of the other origins tried, is `not_run`: only you know who can publish there. When no preflight answers with CORS headers it asks with a GET from each foreign origin, and is `not_run` if the target's own origin does not get a 2xx either: with the default path `/api/*`, point `[target.paths]` at a real API route. Five preflights instead of three, and up to five GETs.
- A site that answers 401 or 500 to everything (an access wall on staging, a broken deploy) no longer gives `OK` or `VULNERABLE` verdicts: the CSP, CORS, cookie, header, exposed-file and `auth-bypass-admin` checks are `not_run`. A second page (`/` or a random path) has to answer the same status, so a protected path that alone answers 401 is still `OK`. It costs one GET, only when a check gets a 401 or 500.
- A redirect to another origin (apex to www, http to https) is no longer an `OK`: `auth-bypass-admin`, `cors-reflected-credentials`, `cookies-flags` and `exposed-files` are `not_run` and ask for that origin in `targets.toml`, and `open-redirect-param` does not count a move of the same route. A local redirect to `/login` is still `OK`.
- `idor-second-identity` is `not_run` for a public resource: before `VULNERABLE` it asks for it without a credential (a fourth GET, only then). The demo target's IDOR now requires a signed-in user.
- `auth-bypass-admin` is `not_run` when the path redirects to itself with a trailing slash (`/admin` to `/admin/`), where an open panel was reported as `OK`; set that path in `[target.paths]`.
- `exposed-files` no longer takes an HTML page whose attributes sit one per line for an exposed `.env`.
- `open-redirect-param` no longer counts a redirect to a local page that receives the parameter (`/login` to `/login/?next=...` or `/auth/signin?next=...`) as proof of `OK`; point `[target.paths]` at the page it lands on.
- A response that drips is cut after the 5-second request limit, which was only applied to each read: the check is `timed_out` instead of waiting for it, or reading a cut body as `OK`. `exposed-files` still judges the start of a large or slow file that did arrive.
- `exposed-files` goes on with the other paths when one gets no answer (a server that never answers `/.env`, or closes the connection on `/.git/`), for up to six request timeouts. It is `VULNERABLE` if another is exposed; if not, `timed_out` or `degraded` naming the unanswered paths, never `OK`. A 429 or a gateway error still stops it.
- `auth-bypass-admin` compares with a random path next to the protected one (`/app/sentihelx-...` for `/app/admin`), so a single-page app mounted below a prefix is no longer reported as an open panel.
- `headers-csp-script-unsafe` is `VULNERABLE` when script elements may come from anywhere (`*`, `http:`, `https:`, `data:`) and `'strict-dynamic'` does not override it.
- `auth-bypass-admin` is `not_run`, not `VULNERABLE`, when the protected path answers 2xx with no body.
- `cookies-flags` and `cookies-samesite` skip a `Set-Cookie` that removes a cookie (empty value, `Max-Age=0` or an `Expires` in a past year).
- `exposed-files` recognizes a `.env` or `openapi.json` that starts with a byte order mark.
- `headers-csp-style-unsafe` is `VULNERABLE` when the CSP has no `style-src-elem`, `style-src` or `default-src`: that restricts styles less than the `'unsafe-inline'` it already flagged. Without any CSP it is still `ok`, covered by `headers-csp-script-unsafe`.
- `auth-bypass-admin` is `not_run`, not `VULNERABLE`, when the page is an empty shell that JavaScript fills in (PocketBase's `/_/`): it has scripts and no text, field, frame or data, so it does not tell a login from an open panel. A single-page app that serves that shell on every path used to be `OK` and is now `not_run` too: point `[target.paths]` at the API route behind the panel.

## [0.5.1] - 2026-12-21

### Upgrading from 0.5.0

- A CI job that is green today can turn red: `--fail-on` no longer exits 0 on several runs that did not measure what it was asked to gate (see Fixed).
- A `sentihelx.toml` that is only found in the current directory can no longer set `[paths].catalog`, nor a `[paths].targets` outside that directory (see Security).
- Reports no longer contain response bodies, so a script that read them from `response` finds only their size.

### Security

- **Windows: an LLM command is no longer taken from the current directory.** `cmd.exe` looks there before `PATH`, so a `claude.cmd` in a cloned repository ran instead of the installed one when you passed `--llm claude`. The child now runs with `NoDefaultCurrentDirectoryInExePath=1`; to run a script from the current directory with `--llm-cmd`, write `.\name`.
- **A `sentihelx.toml` found in the current directory can no longer choose the catalog.** `[paths].catalog` decided which paths received your credential and could empty the `--fail-on` gate. `scan`, `checks` and `eval` now exit 1: pass `--catalog` or set `SENTIHELX_CATALOG`. `scan` and `eval` also still read it from a file passed with `--config`.
- **A `sentihelx.toml` found in the current directory can only point `[paths].targets` at a plain relative path.** A network, pipe or device path (such as `COM1`) was opened before any confirmation. Absolute paths and paths with `..` now exit 1: pass `--targets`, or `--config sentihelx.toml`.
- **`init` no longer writes through a symbolic link.** A `targets.toml` shipped as a link made `init`, or the offer to add a target in `scan`, append to whatever it pointed at. Both now exit 1: pass the real path with `--targets`.
- **The plan warns when a credential would travel unencrypted.** With `http://` to a host that is not local, `scan --dry-run` and the plan shown before the confirmation now say so. It is a warning: the scan still runs.
- Declared credentials are also masked in their percent-decoded form.
- A comma no longer cuts the masking of a sensitive URL query value or of a password in the userinfo, and `sig` (Azure SAS) is a sensitive URL name.
- A JWE with an empty encrypted key, and the last two segments of any JWE, are masked.
- Token-shaped cookie names are masked in the cookie verdicts.
- Bidirectional controls and the most common invisible characters (zero-width, soft hyphen, tag characters) are removed from text that comes from the target or the model.
- A `targets.toml` parse error no longer repeats part of a value with escaped quotes or containing `, expected`.
- The stderr of `--llm-cmd` is masked before it is truncated into the report.
- Release archives carry a GitHub build attestation, which `gh attestation verify` checks. The release workflow builds with a read-only token and uploads from a separate job that runs no repository code; it refuses a tag that is not on `main` and never overwrites a published release.

### Added

- **GitHub Action** (`action.yml`) for Linux, macOS and Windows runners: it downloads a given release, verifies its SHA-256 (and its attestation from 0.5.1 on), requires a committed targets file, writes the job summary and keeps the exit code of `--fail-on`.
- Package metadata for crates.io and cargo-binstall, so binstall fetches the release archives instead of compiling.

### Changed

- **Reports and the LLM prompt no longer hold any response body.** Every response shows `(body omitted, N bytes)`: an open `/admin` put personal data in the report, and a TRACE echo published headers added by a gateway. Verdicts still read the full body. A TRACE finding records that the request header came back, and an `auth-bypass-admin` finding records whether the body has a password field (the verdict says so when it does).
- A response header value or `Location` over 8 KiB is replaced by its size.

### Fixed

- A network error during a scan (connection refused or cut, TLS failure, broken body) leaves the check `degraded` instead of `not_run`. With `--fail-on`, at or above the threshold that is exit 5; before, a probe lost mid-scan could exit 0.
- A 502, 503 or 504 answer leaves the check `degraded`. Before, the check judged the gateway's error page: `--fail-on` could exit 0 and `--baseline` could report findings as `fixed`.
- `--fail-on` with `--baseline` and `--report` on the same file now exits 1 before any request. Before, the run overwrote the baseline, so a finding that failed once passed as `persisting` on the next run.
- A `--fail-on` threshold that no selected, enabled check can reach (for example `--only headers --fail-on high`) now exits 1 before any request, naming the highest severity of the selection. Before, it always exited 0.
- A closed stderr no longer crashes a scan (exit 101, no report). Progress and warnings are dropped, the report is written and the exit code is the gate's.
- The description of the MCP `scan` tool no longer says that `list_checks` returns the omitted catalog text; only `detail: "full"` does.

## [0.5.0] - 2026-12-21

### Upgrading from 0.4.3

- MCP: an agent that read `rationale`, `label`, `source`, `status` or `vulnerable` from `scan` must pass `detail: "full"`. `outcome` replaces `status` and `vulnerable`. The CLI output does not change.

### Added

- **MCP `scan` returns a brief report by default.** The new `detail` parameter is `brief` (default) or `full`. Brief keeps the same JSON document but each finding carries only `id`, `test_id`, `category`, `severity`, `outcome`, `verdict`, `status_reason` and, when true, `authenticated`; the catalog text repeated on every finding (`fix`, `limits`, `manual_check`, `reference`, `cwe`), `rationale`, `status`, `vulnerable`, `label` and `source` are left out, and the JSON is compact. On a local fixture a `quick` scan went from 9,160 to 1,980 bytes. `detail: "full"` is the previous output; `list_checks` lists the checks.
- **MCP `scan` and `plan` accept `checks`**, a list of check ids as `list_checks` returns them, to run or plan exactly those. Not together with `profile` or `only`. An unknown or empty list is a tool error that lists the valid ids, with no request sent.

### Changed

- Dependencies: `clap` 4.6.10, `ctrlc` 3.5.4, `dialoguer` 0.12.1, `tokio` 1.54.2 (#45).

### Tests

- A test derives the active checks and categories from the catalog and fails if README, `docs/cli.md` or `docs/mcp.md` leaves one out (#44). More MCP black-box cases run in CI.

## [0.4.3] - 2026-12-21

### Upgrading from 0.4.2

- Nothing to change in configuration. JSON readers that ignore unknown keys keep working: `summary`, `outcome`, `limits` and `manual_check` are new.
- A target whose checked path answers a redirect now gets `not_run` instead of `VULNERABLE` for the CSP checks and, unless HSTS or the version banner fail, for `headers-security-basic`. Point `[target.paths]` at the final page to get a verdict again. With `--baseline`, those checks move from `persisting` to `not_comparable`.
- MCP: `scan` returns a tool error when no check ran. An agent that treated any successful call as a finished scan now sees the failure.

### Added

- **What a check cannot tell, and how to confirm it by hand** (#28). Each catalog check now has `limits` (what its answer cannot tell apart, for example a login page behind a 2xx on `/admin`) and `manual_check` (one step to confirm a finding, such as opening the path in a private window). Markdown shows them under a vulnerable finding next to the fix; JSON carries `limits` and `manual_check` on every finding (additive to `sentihelx.report/1`); SARIF adds them to the rule's help; the viewer shows them in the detail. Like `fix`, they come from the catalog and never from the LLM.
- **`summary` and `outcome` in the JSON report**, additive to `sentihelx.report/1`. `summary` counts the findings per outcome and adds `ran`; each finding's `outcome` is `vulnerable`, `ok`, `not_run`, `timed_out` or `degraded`, so a reader no longer combines `status` and `vulnerable`.
- **MCP `scan` is a tool error when no check ran** (`isError: true`, `summary.ran` 0), for example with the target down. Before, it came back as a success with every finding `vulnerable: false`, which an agent could read as clean.

### Fixed

- **`idor-second-identity` kept up to 2000 characters of identity A's resource** in the report and the LLM prompt: the body is now omitted like any credentialed response, and only status and size remain.
- **A redirect on the checked path no longer reports missing headers.** The CSP checks and the page headers of `headers-security-basic` are `not_run` on a 3xx (point `[target.paths]` at the final page); HSTS and the version banner are still read.
- **The same scan twice gives the same evidence.** The random probes of `open-redirect-param`, `auth-bypass-admin` and `exposed-files` echoed back in a `Location` are written as `<probe>`.
- Docs: the MCP `only` list names `methods` and `redirect`; credential examples no longer expire on 2026-12-31.

### CI

- `cargo audit` on every push and weekly; Dependabot for Cargo and GitHub Actions; the tests also run without the `mcp` feature.

## [0.4.2] - 2026-12-21

### Upgrading from 0.4.1

- Nothing to change in configuration or reports. MCP clients that honor tool annotations may now ask for confirmation before `scan`.

### Added

- The MCP tools declare annotations: `list_targets` and `list_checks` are read-only and closed-world; `plan` is read-only but open-world (it resolves the target's DNS name); `scan` is not read-only, not destructive and open-world, so a client asks before running it. Before, no tool had hints.

### Security

- Dependencies updated for RustSec advisories: `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659; -0650 is a stack overflow parsing untrusted input, which reaches the LLM answer, the baseline file and MCP requests) and `url` 2.5.9 (RUSTSEC-2026-0592). Yanked `serde`, `serde_core`, `serde_derive` and `pin-project-lite` versions replaced. `cargo audit` reports nothing.

## [0.4.1] - 2026-12-21

### Upgrading from 0.4.0

- **`--fail-on` with `--baseline`** no longer fails on findings that are `persisting`. A job that counted on them to fail must run the gate without `--baseline`.
- **SARIF**: the target URL moved from each result's `artifactLocation.uri` to `runs[0].originalUriBaseIds.TARGET.uri`; each location is now `.` relative to it. A tool that read the URL from the location must read it from the base.

### Changed

- **`--fail-on` with `--baseline` fails only on findings that are not `persisting`.** Before, a check vulnerable in both runs exited 4 on every run, so a CI job on a target with a known, accepted finding could only drop the gate or lower the threshold. Now it is reported, the run prints how many were left out, and only `new` findings (including a regression from a passing check) exit 4. Exit 5 for an incomplete run does not change. Without `--baseline` nothing changes. Upgrading: a job that ran `--fail-on` with `--baseline` and relied on persisting findings to fail must drop `--baseline` from the gate.

### Fixed

- **GitHub Code Scanning rejected the SARIF report** ("SARIF URI scheme \"http\" did not match the checkout URI scheme \"file\"", one per result). The target URL now goes in `originalUriBaseIds.TARGET` and each location is `.` relative to it, which resolves to the same URL. Rules carry the `security` tag and a `security-severity`, so alerts show as Critical, High, Medium or Low instead of Error, Warning or Note. A CI workflow uploads a demo scan on every pull request and checks the alerts (#27). Upgrading: a tool that read the URL from `locations[0].physicalLocation.artifactLocation.uri` must read `runs[0].originalUriBaseIds.TARGET.uri`.

## [0.4.0] - 2026-12-21

### Upgrading from 0.3.0

- **Reports of a target with a `base_path` carry the prefix** in `target.url` (`https://host/app`), in JSON, SARIF and the MCP output. A baseline of 0.3.0 for that target keeps working while its fingerprint is unchanged; a baseline of another prefix of the same origin now exits 1. Targets without a `base_path` produce the same reports as before.
- **`sentihelx.toml` in the current directory**: if it sets `[paths].report`, `scan` exits 1 until you pass `--config sentihelx.toml` or `--report`. If it sets `[paths].targets`, `scan` reads that allowlist but no longer offers to add a target to it.
- `init` accepts a URL with a path and writes its `base_path`. A URL with extra or missing slashes after the scheme (`https:///host/app`) is rejected.

### Added

- `sentihelx init https://host/app` writes the entry with `base_path = "/app"` (a trailing `/` is ignored; `https://host/` is the origin). Before, `init` rejected a URL with a path and the entry had to be written by hand. "Already listed" compares the origin and the `base_path`, so `https://host/app` is not listed by an entry without a prefix. An interactive `scan` of an unlisted URL with a path now offers to add it, and without a terminal the message points to `sentihelx init <origin>/<base_path>` without repeating the path. A query, a fragment or a path that is not in the canonical form is still rejected without repeating it.

### Changed

- **The report of a target with a `base_path` carries the prefix.** `target.url` in the JSON report, the SARIF `uri` and the MCP `plan` and `scan` output now read `https://host/app` instead of `https://host`. Targets without a `base_path` are byte-identical. A baseline of another prefix of the same origin (`/admin` against `/app`) used to be accepted with only a fingerprint warning; it now exits 1 as another target. Upgrading: a baseline written by 0.3.0 or older for a prefixed target keeps working when its fingerprint equals the current one, so the next report you save replaces it with the new form. If the fingerprint changed, regenerate the baseline.

### Security

- A `sentihelx.toml` found only in the current directory can no longer set `[paths].report`. A cloned repository could use it (`report = "../../.bashrc"`) to make `scan` overwrite any file you can write. Like `[llm] cmd`, it now exits 1 and asks you to pass `--config sentihelx.toml`; `--report` and `SENTIHELX_REPORT` work as before. `[paths].targets` and `[paths].catalog` stay allowed; a `scan` whose allowlist comes from that implicit `[paths].targets` no longer offers to add an unlisted target, so it cannot create or append to the file the repository chose. Upgrading: if you keep `report` in `sentihelx.toml`, pass `--config sentihelx.toml`.
- A credential that a target echoes with lowercase percent-encoding (`%2f` for `/`, `%3d` for `=`) is now masked in findings and reports, with its `+` form for a space. Only the uppercase escapes (`%2F`) were masked before.

### Fixed

- `scan` with several URLs finds duplicates by the entry each URL resolves to, after authorization. `scan https://h https://h/app` with only `/app` listed now says the target is given more than once, instead of failing later on a shared report file. A repeated unlisted URL is reported as not listed, and the message no longer prints its path.
- A scan or `init` URL with extra or missing slashes after the scheme (`https:///h.test/app`, `https:/h.test/app`) is rejected. The URL parser reads it as `https://h.test/app`, but the prefix was cut from the raw text, so `init` wrote `base_path = "/h.test/app"`.

## [0.3.0] - 2026-12-21

### Upgrading from 0.2.0

- **A scan URL with a path now selects an entry.** `scan https://host/app` used to exit 1 with "the url has a path"; now it scans the entry whose `base_path` is `/app`, or exits 1 as not listed. A URL with a query or fragment still exits 1.
- **MCP `list_targets`** returns the `url` with the `base_path` appended for entries that have one (`http://host/app`). Agents that pass the origin of a target with a single entry keep working.
- **Custom catalogs**: a `path` or `path_template` that holds text the redactor masks stops loading (#17), as the 0.2.0 notes already said. The embedded catalog is not affected.
- Nothing in the report formats or the fingerprints changed. A `targets.toml` that loaded in 0.2.0 loads the same way.

### Added

- Several `base_path` prefixes on one origin (#19). `targets.toml` now takes one entry per origin and `base_path`, so `/app` and `/admin-app` of the same host, and its root, are separate targets. `scan https://host/app` picks the entry with that prefix, `scan https://host` the one without a prefix (or the only entry of that origin, as before), and an origin with several prefixes and no root entry exits 1 listing the URLs to pass. `--all`, the batch headers and the summary name each entry with its prefix. In the MCP server, `list_targets` returns that URL and `scan` and `plan` take it. Fingerprints do not change: each entry already had its own, with its `base_path`. A path that no entry has is refused as not listed, without repeating it.

### Fixed

- A custom catalog `path` or `path_template` that holds text the redactor masks no longer loads, as the 0.2.0 upgrade notes already said. Before, it loaded and `scan --dry-run` printed it unmasked (#17).
- The HTML report viewer marks findings sent with `[target.credential]` ("Sent with the target credential") (#18).
- The MCP and report schema docs describe the credential counts, the second date check before the first request and the SARIF notifications for a 401 (#20).

## [0.2.0] - 2026-12-20

### Upgrading from 0.1.0

- **A target `url` with a path, query or fragment no longer loads.** Set `url` to the origin (`https://host`), move a path prefix to `base_path = "/app"`, delete any duplicate that results, and save new baselines: a baseline saved with the old url gives `TargetMismatch`.
- **Custom catalogs** (`--catalog`, `SENTIHELX_CATALOG`, `[paths]`): a `method` other than `GET`, `HEAD`, `OPTIONS` or `TRACE`, or an id or path that holds text the redactor masks, no longer loads. The embedded catalog is not affected.
- **Four new checks run by default.** In `--baseline` they show as new, and with `--fail-on low` or `--fail-on medium` their findings can now give exit 4. `methods-trace-enabled` stays `not_run` until you add `TRACE` to `allowed_methods`, and a `not_run` never gives exit 5.
- Nothing else in `targets.toml`, `sentihelx.toml` or the JSON and SARIF report formats changed. The triage prompt hash is the same as in 0.1.0.

### Added
- `eval/holdout.toml`: a shareable synthetic holdout of 20 hand-labeled findings, and a Results section in the README with the LLM and baseline figures and their intervals (#3).
- `sentihelx scan <url> <url>...` and `sentihelx scan --all` scan several targets in one run (issue #1). Before the first request every URL is validated, must be given once and must already be listed in `targets.toml`: one that is not stops the whole run with exit 1 and no request, and nothing is offered to add. The credential, path-override and DNS checks of every target also run first. The plan prints once per target and one question covers the batch (`--yes` skips it, `--dry-run` prints every plan). The targets run one after another and each writes its own report, `<stem>-<slug>.<ext>` beside the resolved report path, with the host, an explicit port and the `base_path` in the slug; two targets with the same slug exit 1 before any request. `--report -` and `--baseline` exit 1 with several targets. An error of the run ends the batch and keeps the reports already written; when every target finishes the exit code is 5 if any is incomplete, otherwise 4 if any has findings under `--fail-on`, otherwise 0, and a summary lists url, report and exit per target. One target behaves as before, and the MCP `scan` tool still takes one.
- Four checks, so the catalog has 12 (issue #2). `cookies-samesite` (cookies, low, quick): `SameSite=None` without `Secure`, on http too where `cookies-flags` does not evaluate `Secure`, or a `SameSite` value other than Strict, Lax or None; a cookie without `SameSite` is listed, not flagged, and a response without `Set-Cookie` is `not_run`. `methods-allow-dangerous` (methods, low, full): one `OPTIONS /` whose `Allow` or `Public` header announces TRACE, TRACK, PUT or DELETE; announced, never sent, and `Access-Control-Allow-Methods` is not read. `methods-trace-enabled` (methods, medium, full): one anonymous TRACE with a random header value, `VULNERABLE` on a 2xx that repeats it, `OK` only on a 405 or 501, otherwise `not_run`; it runs only if `TRACE` is in `allowed_methods`. `open-redirect-param` (redirect, medium, full): up to six GETs to `/login` (`[target.paths]` can change it, without a query) with a made-up `example.org` host in `next`, `redirect` and `return_to`, `VULNERABLE` only if a single `Location` resolves to exactly that host; a 404, 405 or 410 first answer stops after one request, and no 3xx at all is `not_run`. PUT, DELETE and PATCH are never sent. `--only` accepts the new categories `methods` and `redirect`, and the report schema lists them (an addition within `sentihelx.report/1`).
- The demo target has the matching flaws (`SameSite=None` without `Secure`, `Allow: GET, TRACE, PUT`, a TRACE echo, an open redirect on `/login`), and `--fixed` the matching fixes.
- `[target.credential]` on a `[[target]]` (`type` = `bearer`, `cookie` or `header`, plus `value`, `name` for `header` and an optional `expires_at`) scans a target that answers only behind a login. `headers-csp-script-unsafe`, `headers-csp-style-unsafe`, `cors-reflected-credentials`, `cookies-flags`, `cookies-samesite` and `headers-security-basic` send it; `auth-bypass-admin`, `exposed-files`, `methods-allow-dangerous`, `methods-trace-enabled` and `open-redirect-param` stay anonymous, and `idor-second-identity` keeps using its own `[target.auth]` identities. A check that sent it is marked: `"authenticated": true` in the JSON report (an additive field of `sentihelx.report/1`, absent otherwise), `[auth]` in Markdown and `properties.authenticated` in SARIF. A 401 to a request that carried it gives `degraded` (`credential rejected (401)`), so `--fail-on` counts the run as incomplete (exit 5). The body of those responses is left out of the report and the LLM prompt. An expired credential exits 1 before any request, and a tool error in the MCP server. The plan shows `Credential: ... sent by N of M checks` and `[auth]` per check, and `list_targets` has `has_credential`. The value is masked everywhere and never shown. The type and header name join the fingerprint; targets without a credential keep theirs.
- `base_path` on a `[[target]]` scans an app mounted under a path prefix (`base_path = "/app"` for `https://host/app/`). It applies to every check, including the baselines and probes of `auth-bypass-admin` and `exposed-files`, and `[target.paths]` overrides are relative to it. Only the canonical form loads, and no error repeats the value. A request that would leave the prefix is `not_run` (`path leaves base_path`) and sends nothing. The plan shows the composed paths. `base_path` is part of the allowlist fingerprint; targets without it keep theirs. Probes at the host root are not sent while a prefix is set.
- `.github/workflows/smoke.yml` downloads the published binaries of a release, checks the checksum and runs `init`, `scan` and the confirmation prompts against the demo target on Linux, Windows and macOS (Apple silicon and Intel). It runs when a release is published, on pull requests that touch it, and by hand on a draft with `gh workflow run smoke.yml -f tag=<tag>`.
- The redactor masks tokens with a known prefix, whole and with no tail left visible: GitHub (`ghp_`, `gho_`, `ghu_`, `ghr_`, `ghs_`, `github_pat_`), GitLab (`glpat-`), Slack (`xoxb-`, `xoxp-`, `xapp-`), Stripe (`sk_live_`, `rk_live_`, `sk_test_`, `rk_test_`, `sk_org_live_`, `sk_org_test_`) and Anthropic (`sk-ant-`). Before, a GitHub `ghs_` token (an app id and a JWT) reached the report, because the `_` before the JWT stopped the JWT rule. The minimum body lengths are conservative floors, not the vendors' formats.

### Changed

- A catalog whose `method` is not `GET`, `HEAD`, `OPTIONS` or `TRACE` (exact case) no longer loads (exit 1), even on a disabled check. Before, a custom `--catalog` with `method = "DELETE"` and that method in `allowed_methods` sent it.
- `methods-allow-dangerous` is `OK` only when the OPTIONS gets a 2xx or a 405. An error page with an `Allow` header (403, 404, 5xx) is `not_run`.
- The plan (`--dry-run` and the MCP `plan`) marks a check whose method the target does not allow with `[not run: method not allowed]` (`"note": "not run: method not allowed"` in MCP), instead of listing a request the run will not send. `init` still writes `GET` and `OPTIONS` only, so `methods-trace-enabled` is `not_run` until the operator adds `TRACE`; `targets.example.toml` allows it. A default scan of the demo target now shows 10 `VULNERABLE` and 2 `NotRun` (`idor-second-identity` and `methods-trace-enabled`).
- **Breaking:** the `url` of a target must be an origin (scheme, host and port). A path other than `/`, a query or a fragment is rejected before any request: when `targets.toml` loads and by `scan` and `init` (exit 1), at MCP server startup (exit 1), and by the MCP `scan` and `plan` tools (as a tool error). SentiHelx never sent them: each check requests its own path on the origin, so `https://host/app?token=x` was scanned as `https://host/`. The error shows only the origin, never the path or query. To migrate, set the `url` to the origin, delete any duplicate that results, and regenerate the baselines saved with the old url (an old baseline gives `TargetMismatch`). `init` now writes the canonical origin.
- The error for a `url` with a path now points to `base_path` (the MCP tools tell the agent to pass the origin and leave `base_path` to the operator), and the duplicate-target error says it is one entry per origin.
- A custom catalog check id, a `base_path` or a `[target.paths]` override that holds text the redactor masks no longer loads, because the report would show it masked instead of as sent. That covers the new token prefixes and also a value under a sensitive query key, such as `/login?code=abcdef` or `?token=...`, which loaded before. The error does not repeat the value.
- `[target.auth]` credentials are sent only by `idor-second-identity`; the `user:pass@` error no longer implies they apply to every check.

### Fixed

- A token in a redirect `Location` header or in a request path reached the evidence unmasked: the redirect note and the request line only masked URLs, which does not cover paths. Both now run the full redactor.
- The error for a target `url` with an `@` that is not part of a plain `user:pass@` part (for example a password with `#`, `/`, `?` or `@`, or an email as the user name) no longer shows the user or any part of the password.
- The Windows `.sha256` release asset ends its line with LF, so `sha256sum -c` accepts it.

## [0.1.0] - 2026-12-16

First public release.

### Added

- `sentihelx scan <url>` runs 8 low-impact checks (GET and OPTIONS requests, no exploitation or fuzzing) against a target you own: CSP, security headers, CORS, cookie flags, exposed files, an admin-route bypass and an IDOR check that needs two identities.
- `--profile quick|full`, `--only <categories>` and `sentihelx checks` to choose what runs.
- `sentihelx init <url>` registers a target in `targets.toml`. SentiHelx sends requests only to targets listed there with `owner = true`.
- Reports in Markdown, JSON and SARIF, `--report -` for stdout, `--baseline` to compare with an earlier run, and `--fail-on` for CI. The JSON schema is `sentihelx.report/1`; see `docs/report-schema.md`.
- `tools/report-viewer.html`, a single offline page that shows a JSON report.
- `sentihelx mcp`, an MCP server over stdio with the tools `list_targets`, `list_checks`, `plan` and `scan`. It is behind the `mcp` Cargo feature, on by default.
- Optional LLM triage with `--llm claude` or `--llm ollama:<model>`. The LLM labels findings and never sets severity. The SHA-256 of the triage prompt is `9d10ef0c47bf0853ec59ab87274e3b59ff8d0da1795d12456e06e260f427873b`; evaluation results are comparable only between runs that print the same hash.
- Secret masking in every report format.
- `scripts/demo_target.py`, a local server with deliberate flaws for trying the tool.
- Binaries for Linux x86_64, macOS (arm64 and x86_64) and Windows x86_64 on the GitHub Releases page.

[0.8.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.8.0
[0.7.2]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.7.2
[0.7.1]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.7.1
[0.7.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.7.0
[0.6.1]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.6.1
[0.6.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.6.0
[0.5.1]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.5.1
[0.5.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.5.0
[0.4.3]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.4.3
[0.4.2]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.4.2
[0.4.1]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.4.1
[0.4.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.4.0
[0.3.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.3.0
[0.2.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.2.0
[0.1.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.1.0
