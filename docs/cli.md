# Command-line reference

```
sentihelx demo           scan a small built-in website with deliberate flaws
sentihelx scan <url>     run the checks against a target you own and write a report
sentihelx init <url>     add a target to targets.toml
sentihelx checks         list the checks
sentihelx mcp            serve the checks to an AI agent (see mcp.md)
```

`sentihelx --help` and `sentihelx <command> --help` print the short form. This page also covers the flags and commands that `--help` hides.

SentiHelx sends requests only to URLs listed in `targets.toml` with `owner = true`. Everything else on this page works inside that rule.

## demo

```
sentihelx demo [--fixed] [--format md|json|sarif]
```

Scans a small website with deliberate flaws that runs inside the command, and writes `sentihelx-demo-report.<format>`, which replaces the one of the run before. `--fixed` serves the same site with its flaws fixed and writes to the same name. The site listens on 127.0.0.1, on a free port, and ends with the command, also on Ctrl+C. The command takes no URL, neither reads nor writes `targets.toml`, and asks nothing, because it contacts only the site it started. It is not an MCP tool.

## scan

```
sentihelx scan <url>... [--profile quick|full | --only <categories>] [--dry-run] [--yes]
                        [--format md|json|sarif[,...]] [--report <path>] [--baseline <file>]
                        [--timeout <seconds>]
                        [--llm <preset>] [--fail-on <severity>]
sentihelx scan --all    [same flags except --baseline]
```

Steps, in order:

1. Read `targets.toml`. If the URL is not listed, a terminal session asks "Do you own or have permission to test ...?" and adds it on yes. Without a terminal the command stops with exit 1 and prints the `sentihelx init` command to run instead (for a URL with a path it shows `sentihelx init <origin>/<base_path>`, because the path is not repeated).
2. Validate everything before the first request: the baseline file, `--only` names, `[target.paths]` overrides.
3. Resolve the host once and pin that IP for the whole run. If the name has several addresses and all are of this computer (`localhost` is often both `::1` and `127.0.0.1`), it takes the first one where something is listening: it opens a connection to find out and sends nothing on it, also with `--dry-run`. An address in a private, loopback, link-local or other reserved range needs `allow_private = true` on the target.
4. Print the plan to stderr and ask "Send these checks to the target?". `--yes` skips the question.
5. Run the checks, printing one line per check to stderr.
6. Label the findings if an LLM is configured, write the report, print how many problems there are.

Plan, progress and the summary go to stderr. The only things written to stdout are the report when you pass `--report -`, the table from `sentihelx checks` and the result of the hidden `eval`.

### Flags

| Flag | Meaning |
|---|---|
| `<url>` | Target URL, for example `http://127.0.0.1:3000`. Must match a `[[target]]` in `targets.toml` (a trailing slash does not matter). Give several to scan them in one run; see [Several targets](#several-targets). |
| `--all` | Scan every `[[target]]` in `targets.toml`, in file order. Cannot be combined with a URL or `--target`. An empty or missing file exits 1. |
| `--profile quick\|full` | `full` (default) runs every enabled check. `quick` runs the `headers`, `cors`, `cookies` and `exposure` categories and needs no credentials. Cannot be combined with `--only`. |
| `--only <a,b>` | Run only these categories, comma-separated. Valid names: `auth`, `cookies`, `cors`, `exposure`, `headers`, `idor`, `methods`, `redirect`. An unknown name exits 1 and lists the valid ones. |
| `--dry-run` | Print the plan and exit 0 without sending a request. |
| `--yes` | Skip the confirmation before the requests. It never adds a target to `targets.toml`. |
| `--format md\|json\|sarif` | Report format. Default `md`. Several, comma-separated, write one report each: see [Several formats](#several-formats). |
| `--report <path>` | Where to write the report. Default `sentihelx-report.md`, `sentihelx-report.json` or `sentihelx-report.sarif`, by format. `-` writes the report to stdout and creates no file. An existing file is replaced, and the run says so, except a file the command reads (`targets.toml`, the catalog, `sentihelx.toml` or `--config`, a `ca_file` of the scanned targets), which exits 1 before any request. So does a destination that cannot be written (a missing folder, a directory, a read-only file on Windows); `--dry-run` does not check that. |
| `--timeout <seconds>` | How long each request waits for the target, a whole number from 1 to 60. Default 5. A check whose request runs out is `timed_out`, which with `--fail-on` exits 5 at or above the threshold. Raise it for a staging that starts cold or sits behind a VPN. |
| `--baseline <file>` | Compare this run with an earlier `--format json` report of the same target. See [Baseline](#baseline). |
| `--llm <preset>` | Label findings with an LLM: `claude` or `ollama:<model>`. See [LLM triage](#llm-triage). |
| `--fail-on <severity>` | Exit 4 or 5 when findings reach `low`, `medium`, `high` or `critical`. See [Failing a CI job](#failing-a-ci-job). |

### Several formats

`--format json,sarif` scans once and writes one report per format, so a CI job can upload the SARIF and keep the JSON for the baseline without scanning twice:

```bash
sentihelx scan https://staging.example.com --yes --format json,sarif
# writes sentihelx-report.json and sentihelx-report.sarif
```

- Each file takes the default name of its format, in the current directory. One path cannot name several files, so `--report` (including `-`), `SENTIHELX_REPORT` and `[paths].report` exit 1 with more than one format. Listing a format twice also exits 1. All of this happens before any request.
- With [several targets](#several-targets), each file gets the target's slug: `sentihelx-report-<slug>.json`, `sentihelx-report-<slug>.sarif`.
- With `--baseline` and `--fail-on`, none of the files may be the baseline: keep it under another name, such as `sentihelx-baseline.json`.

### Several targets

```
sentihelx scan https://a.example.com https://b.example.com --yes --fail-on high
sentihelx scan --all --dry-run
```

The run is all or nothing before the first request. Every URL must be valid, given once (`HTTP://Host/` and `http://host` are the same target) and already listed in `targets.toml`. One that is not stops the whole run with exit 1 and no request to any target; with several targets nothing is offered to add, so run `sentihelx init <url>` first. The credential, path-override and DNS checks of every target also run before the first request, and so does the refusal of the two flags below.

- The plan prints once per target, under a `target i/N: <url>` line, and one question ("Send these checks to the N targets above?") covers the batch. `--yes` skips it and `--dry-run` prints every plan and exits.
- The targets run one after another, in the order given (`--all`: file order). Each one resolves and pins its own IP, triages and writes its report before the next starts.
- Each target gets its own report: `<stem>-<slug>.<ext>` next to the path that `--report`, `SENTIHELX_REPORT` or `[paths]` would give, for example `sentihelx-report-127.0.0.1-3000.md`. The slug is the host, the port if the URL spells one that is not the scheme's default (`:443` on https and `:80` on http are dropped), and the `base_path` if there is one, with every other character turned into `-`. Two targets whose slugs match, ignoring letter case (`http://h` and `https://h`, or `http://h:8080` and `http://h-8080`), exit 1 before any request: scan them in separate runs.
- `--report -` and `--baseline` exit 1 with several targets: stdout cannot tell the reports apart, and a baseline belongs to one target. Scan that target alone. With one target, including `--all` on a file with one entry, nothing changes.
- A summary at the end lists url, report file and exit code per target.
- An error of the run itself (exit 1, 3 or Ctrl+C) ends the batch there. The reports already written stay, and the summary marks the targets that did not run. If every target finishes, the exit code is 5 if any is incomplete, otherwise 4 if any has findings under `--fail-on`, otherwise 0.

The MCP `scan` tool still takes one target per call.

### Hidden flags

These work on `scan` but do not show in `--help`.

| Flag | Meaning |
|---|---|
| `--target <url>` | Same as the positional URL. Use one or the other. |
| `--targets <path>` | Path to the allowlist. Default `targets.toml` in the current directory. |
| `--catalog <path>` | Use this catalog file instead of the one built into the binary. Same format as `catalog.toml` in the repository. Every check is validated on load, and a `method` other than `GET`, `HEAD`, `OPTIONS` or `TRACE` (exact case) does not load, even on a disabled check. |
| `--config <path>` | Path to a `sentihelx.toml`. If you pass it and the file is missing, the command exits 1. |
| `--llm-cmd "<command>"` | Run a command as the LLM: the prompt arrives on stdin, the answer leaves on stdout. Example: `--llm-cmd "claude -p"`. |
| `--llm-url <url>` | Use an OpenAI-compatible `/v1/chat/completions` endpoint. Requires `--llm-model`. |
| `--llm-model <name>` | Model name for `--llm-url`. |
| `--trust-llm-fp` | With `--fail-on`, let an LLM `likely_fp` label remove a finding from the CI failure. Requires `--fail-on`. |

`--llm`, `--llm-cmd` and `--llm-url` are mutually exclusive.

### Profiles and categories

| Category | Checks | In `quick` |
|---|---|---|
| `headers` | `headers-csp-script-unsafe`, `headers-csp-style-unsafe`, `headers-security-basic` | yes |
| `cors` | `cors-reflected-credentials` | yes |
| `cookies` | `cookies-flags`, `cookies-samesite` | yes |
| `exposure` | `exposed-files` | yes |
| `auth` | `auth-bypass-admin` | no |
| `idor` | `idor-second-identity` (needs credentials) | no |
| `methods` | `methods-allow-dangerous`, `methods-trace-enabled` (needs `TRACE` in `allowed_methods`) | no |
| `redirect` | `open-redirect-param` | no |

`sentihelx checks` prints the live list.

### Failing a CI job

`--fail-on <severity>` sets the exit code after the report is written:

- Exit 4 if a check that ran came out `VULNERABLE` with severity at or above the threshold. An LLM `likely_fp` label does not excuse it, because the target controls the text the LLM reads. `--trust-llm-fp` turns that off.
- Exit 5 if a check at or above the threshold timed out (`timed_out`) or is `degraded` (a network error, a 429, 502, 503, 504 or 520 to 530, a 500 on the whole site, a refusal that a broken app or a firewall can explain, or its credential rejected with a 401), so the run is incomplete.
- Otherwise exit 0.

A threshold above every selected, enabled check (for example `--only headers --fail-on high`) exits 1 before any request, since that gate could never fail.

An error page says nothing good about the app, so a check does not say `OK` because of one. The exception is an answer that is the good news itself, such as a 401, 403 or 404 on the protected path of `auth-bypass-admin` while the rest of the site answers:

- When a check gets such a status, it asks a second page: the home page, which is `/` or the `[target.paths] headers-security-basic` path if the target has one (a random path when the home page is the one being judged). If the second page answers the same status, the whole site is behind a wall or not deployed, and the check is `not_run`. `auth-bypass-admin`, `exposed-files` and `cors-reflected-credentials` do not say `OK` either when the home page answers a different error, as a server with no files does (403 at `/`, 404 elsewhere) or a firewall that starts to block halfway. An API with no page at `/` needs that override, set to a path that answers. The two CSP checks and `headers-security-basic` skip this on a 404 or 410, and `cors-reflected-credentials` asks on a 401 or 500.
- A 500 can come from one broken route, or from an app that answers it to any route or method it does not know. Any check that gets one asks for the home page with a plain GET. The app is broken, and the check `degraded`, if that is a 500 too and, when the home page is the one being judged, so is a random page. An app that breaks halfway through the scan therefore does not pass the gate.
- When the home page shows that the app works, the 500 is how this app answers what it does not serve. `auth-bypass-admin` reads one from the random path as a 404, so a protected path that answers 2xx is `VULNERABLE`, unless it serves the same content as the home page at another address (a single-page app), which is `not_run`. `idor-second-identity` reads one to its request without a credential as a refusal, so the second identity reading the record is `VULNERABLE`. Both need `GET` in `allowed_methods` to ask for the home page.
- A refusal by a broken app proves nothing: its router can still answer 403 while the database is down. Before `auth-bypass-admin` says `OK` because the protected path was refused or redirected, it asks for the home page, and a 5xx there makes it `degraded`. The same goes for `exposed-files`, and for `cors-reflected-credentials` when its route answers an error. Any other answer of the home page lets that refusal of `/admin` count, a 404 or a 429 too.
- A firewall can start to block halfway through a check. Before `idor-second-identity` gives a verdict, and before `auth-bypass-admin` reports a page that is served while the random path is not, they repeat a request that was served. If that fails now, the check is `degraded` and the reason says what was seen; if not, the verdict stands. A 404 or 410 from the random path of `auth-bypass-admin` is how an app says that it does not exist, so nothing is repeated. `exposed-files` repeats its random path when a file answered another status. `cors-reflected-credentials` repeats the first GET that its route answered when a later one got another status, and a request that was reflected when other origins were not. If the answer changed, the check is `degraded`, or the finding that stands is incomplete: what was refused is neither `OK` nor `fixed`. A server that refuses `/.git` by a rule of its own still answers the random path as before, and that is `OK`. A block that answers with the status that the app gives anyway, such as a challenge page with a 200 on an app that answers 200 to everything, can go unnoticed.
- `exposed-files` says `OK` when the files answer a 5xx and a random path does too, because some apps answer that to what they do not know. A broken app behind a cached home page looks the same, so the evidence says it, and a file that the baseline had is `not_comparable`, not `fixed`.
- A 5xx that hides what a probe looks for leaves the check `not_run`: in `exposed-files`, from a file and not from the random path; in `open-redirect-param`, from any probe when none finds a redirect. If another probe does find a problem, the finding stands and is incomplete: what could not be judged is not reported as `fixed`.
- The CSP, cookie and header checks judge the page itself. If it answers 400 or more, a finding stands (and the problems it lacks are not reported as `fixed`); anything else is `not_run`. Point `[target.paths]` at a page of the app.
- A 5xx on the protected path of `auth-bypass-admin` is `not_run`: it neither refuses nor serves the page.
- `cors-reflected-credentials` reads the GET whenever no preflight reflects a foreign origin, so `GET` must be in `allowed_methods` and the path must answer it: a 2xx, or an answer with `Access-Control-Allow-Origin`. An error that carries CORS headers is checked against a second page too.

Some answers leave a check `not_run` because they do not tell either way: `auth-bypass-admin` when the path redirects to a page below it that does not look like a sign-in page (`/admin` to `/admin/dashboard`: point `[target.paths]` there; below the protected path, a segment that starts with `login`, `logon` or `signin`, or is `auth`, `oauth`, `oauth2`, `session`, `sessions` or `sso`, ignoring `-`, `_` and the extension, is a sign-in page), and `exposed-files` when a probe answers an encoded body without its marker, or with a marker that the random path also shows in a 2xx.

A single `not_run` check does not change the exit code (for example, IDOR without `[target.auth]`). If no check at or above the threshold ran, as with a target that refuses the connection or a wall that lets only the lower checks reach a verdict, `--fail-on` exits 5: see the `not_run` reasons. In CI, also look at the `status` of the findings or at the `Ran:` line in the Markdown report.

With `--baseline`, exit 4 counts only findings that are not `persisting` (see [Baseline](#baseline)): a check vulnerable in both runs for the same problems is reported but does not fail the job, and the run prints how many were left out. A `new` finding fails as before, and that includes a check that passed, had no verdict or did not exist in the baseline, and a check with a problem the baseline did not have; stderr names the new [issue keys](report-schema.md#issue-keys). A `timed_out` or `degraded` check at or above the threshold still makes the run incomplete, persisting or not. So does any check at or above it that left probes without an answer (a timeout, a network error or a 429 after it had already found something), even when its finding is `persisting` or dismissed with `--trust-llm-fp`: a new problem could be behind them.

A CI job that tolerates known findings and fails on anything new:

```
# once, from a run whose findings you have accepted; commit the file
sentihelx scan https://staging.example.com --yes --format json --report sentihelx-baseline.json

# in the job
sentihelx scan https://staging.example.com --yes --format json --report sentihelx-report.json \
  --baseline sentihelx-baseline.json --fail-on high
```

With `--fail-on`, `--report` cannot be the baseline file: the run exits 1 before sending any request. Without `--fail-on` it is allowed, to refresh the baseline.

Complete GitHub Actions and GitLab CI workflows are in [ci.md](ci.md).

The baseline decides what the gate lets through, so review a change to it like a change to code: a pull request that edits it can hide a finding. Regenerate it after you fix or accept findings.

### Baseline

```
sentihelx scan <url> --format json --report before.json
# fix something
sentihelx scan <url> --format json --report after.json --baseline before.json
```

The baseline must be a `--format json` report of the same target (`sentihelx.report/1`). The run compares by check id and, inside a check vulnerable in both runs, by [issue key](report-schema.md#issue-keys), and sorts each check into one of four classes:

| Class | Meaning |
|---|---|
| `fixed` | Vulnerable before, ran and passed now. |
| `new` | Vulnerable now; it passed, did not run or did not exist before. |
| `persisting` | Vulnerable in both runs, with no key that the baseline lacks. |
| `not_comparable` | One of the two runs has no verdict for it (not run, timed out, degraded), or the check left the catalog. A timeout is never counted as fixed. |

A check vulnerable in both runs with a key that the baseline lacks is `new`. The JSON report lists the keys of each entry in `new`, `fixed` and `not_comparable`. A key that is gone is `fixed` only if the check judged everything. It is `not_comparable`, and so is a whole check that was vulnerable and is now `OK`, when: probes got no answer; the path answered a redirect (`headers-security-basic`, or `cookies-flags` with no cookie set); there is no CSP at all (`headers-csp-style-unsafe`); a cookie credential is configured, whose session cookie is normally not set again (`cookies-flags`, `cookies-samesite`); a parameter went on to a page that was not asked (`open-redirect-param`); a file answers a 5xx and a random path does too (`exposed-files`); or every subdomain of a parent domain turned out to be allowed, or GET is not in `allowed_methods` after a preflight reflected an origin (`cors-reflected-credentials`).

Two changes can read as a new problem when something got better. Adding a CSP with inline styles where there was none exits 4: the style check had nothing to judge before, so its `inline` key is `new`. Narrowing an allowlist from `*.example.com` to `endsWith("app.example.com")` can add `lookalike-suffix`, which was not reported while every subdomain was allowed.

A baseline written by 0.5 or older has no keys. A check vulnerable in both runs is then `persisting` whatever is wrong with it now, the report says `issues_compared: false`, and stderr and the Markdown report warn: `baseline has no issue keys: a new problem inside <checks> would not fail the gate; review and regenerate it`. A 0.5 binary that reads a newer baseline ignores the keys without a warning, so pin the version in CI.

Checks that passed in both runs, or had no verdict in both, are only counted. With `--fail-on`, `persisting` findings do not fail the run ([Failing a CI job](#failing-a-ci-job)). The comparison appears as a section in the Markdown report, as a `baseline` object in the JSON report and as `baselineState` on each SARIF result.

The command exits 1 before sending any request if the baseline file is unreadable, larger than 4 MiB, not valid JSON (a UTF-8 byte order mark is accepted), not `sentihelx.report/1`, missing `target` (regenerate it), from another URL or with an `issues` value that is not a list of well-formed keys. If the URL matches but the allowlist fingerprint differs, the run continues and warns that the allowlist changed. The report of a target with a `base_path` carries the prefix in its URL (`https://host/app`), so a baseline of another prefix of the same origin (`/admin`) is another target and exits 1. A baseline written by 0.3.0 or older has the origin as its URL; it is accepted for a target with a `base_path` only when its fingerprint equals the current one, which proves the same prefix and allowlist. Changing `base_path` changes the fingerprint and the URL: regenerate the baseline.

### Interrupting

The first Ctrl+C stops the run and writes no report. The second ends the process at once. Both exit 130.

### LLM triage

Without an LLM, every finding has the label `needs_review` in the JSON and SARIF reports, the Markdown report shows no labels, and the run prints a notice. With one, SentiHelx sends the redacted evidence of each finding and the check's `criterion` to the model in one call. The evidence is the request and the response headers; response bodies are not sent. The model returns a label per finding: `confirmed`, `likely_fp` or `needs_review`. It never sets severity; severity comes from the catalog.

The call times out after 50 seconds. If the model fails, times out or answers out of schema, the run continues with `needs_review` labels and a warning. A failed triage does not fail the run, but `--fail-on` still applies: a check that ran `VULNERABLE` at or above the threshold exits 4, with or without a working LLM.

The evidence comes from the target, so treat it as untrusted text. Backends:

| Backend | How | Notes |
|---|---|---|
| Preset | `--llm claude` runs `claude -p --tools ""`. `--llm ollama:<model>` runs `ollama run <model>`. | Text-only, no tools. The model name accepts `A-Z a-z 0-9 . _ : / -` and cannot start with `-`. |
| Command | `--llm-cmd "<command>"` | Your command may have tools, so SentiHelx prints a warning. Use it only for CLIs you have set to text-only mode. The command runs without `SENTIHELX_LLM_KEY` or any `SENTIHELX_CRED_*` in its environment. On Windows a bare name is looked up on `PATH`, not in the current directory. |
| HTTP | `--llm-url <url> --llm-model <name>` | OpenAI-compatible chat completions. Put an optional key in `SENTIHELX_LLM_KEY`; it goes out as a Bearer token. With a key, `http://` is accepted only for `127.0.0.1`, `::1` and `localhost`. |

`--llm claude` sends the evidence to Claude through the Claude Code CLI. `--llm ollama:<model>` stays on your machine if Ollama does.

## init

```
sentihelx init <url> [--i-own-this]
```

Appends a `[[target]]` for the URL to `targets.toml` (created if missing) with `owner = true`, `allowed_methods = ["GET", "OPTIONS"]`, and `allow_private = true` when the host is `localhost` or a private or loopback IP. A URL with a path (`sentihelx init https://host/app`) writes the origin as `url` and the path as `base_path = "/app"` (one trailing `/` is ignored; the path must be in the canonical form of [base_path](#base_path), and a query or fragment is rejected). `https://host/` is the origin with no `base_path`. It never rewrites existing entries. If `targets.toml` is a symbolic link, nothing is written and it exits 1: pass the real path with `--targets`. The same applies when `scan` offers to add a target. A target is listed when an entry has the same origin and the same `base_path`, so `https://host/app` is not listed by an entry without `base_path`, and the origin alone is not listed by an entry with one. If the URL is already listed, it says so and exits 0.

In a terminal it asks whether you own the target or have permission to test it. Without a terminal it exits 2 unless you pass `--i-own-this`. Hidden flag: `--targets <path>`.

## checks

```
sentihelx checks
```

Prints a table to stdout: id, category, severity, and whether the check needs credentials (`[target.auth]`; a `[target.credential]` is never required). It lists the same catalog `scan` would use: the embedded one, or the one set by `--catalog` or `SENTIHELX_CATALOG` (it has no `--config`). A `[paths].catalog` in the `sentihelx.toml` of the current directory makes it exit 1 (see [sentihelx.toml](#sentihelxtoml)). It never reads `[llm]`, so a `sentihelx.toml` with a `cmd` does not stop it.

```
ID                          CATEGORY  SEVERITY  CREDENTIALS
headers-csp-script-unsafe   headers   medium    no credentials
headers-csp-style-unsafe    headers   low       no credentials
cors-reflected-credentials  cors      high      no credentials
auth-bypass-admin           auth      critical  no credentials
idor-second-identity        idor      critical  needs credentials
cookies-flags               cookies   medium    no credentials
cookies-samesite            cookies   low       no credentials
headers-security-basic      headers   low       no credentials
exposed-files               exposure  high      no credentials
methods-allow-dangerous     methods   low       no credentials
methods-trace-enabled       methods   medium    no credentials
open-redirect-param         redirect  medium    no credentials
```

Hidden flag: `--catalog <path>`.

## mcp

```
sentihelx mcp --targets /absolute/path/to/targets.toml
```

Details in [mcp.md](mcp.md).

## eval

`sentihelx eval` is hidden. It measures how well the LLM triage agrees with human labels, for people who tune the prompt or the criteria.

```
sentihelx eval --llm claude [--expected expected.toml] [--catalog catalog.toml] [--out eval.md]
```

It needs an LLM (the same flags as `scan`) and an `expected.toml` fixture. It does not read `targets.toml` and sends no request to any target. `expected.example.toml` shows the format with synthetic data. [`eval/holdout.toml`](../eval/holdout.toml) is the 20-case holdout behind the figures in [llm.md](llm.md). Each `[[entry]]` has an `id`, a `split` (`calibration` or `holdout`), a hand-labelled `truth` (`confirmed` or `likely_fp`), and the redacted snapshot of a finding. The holdout must have exactly 20 entries and the calibration at most 10, or the command exits 1 before calling the model.

The report prints precision and recall of the LLM and of a heuristic baseline, each with a 95% Clopper-Pearson interval, and the SHA-256 of the triage prompt. The prompt hash for version 0.1.0 is in the [changelog](../CHANGELOG.md).

## Environment variables

| Variable | Equivalent |
|---|---|
| `SENTIHELX_LLM` | `--llm` |
| `SENTIHELX_LLM_CMD` | `--llm-cmd` |
| `SENTIHELX_LLM_KEY` | Bearer key for `--llm-url`. Only an environment variable can set it. |
| `SENTIHELX_TARGETS` | `--targets` (and the `mcp` flag of the same name) |
| `SENTIHELX_CATALOG` | `--catalog` |
| `SENTIHELX_REPORT` | `--report` |

Precedence, one level at a time: flag, then environment variable, then `sentihelx.toml`, then the default. A level that sets an LLM backend replaces the whole backend; fields do not mix across levels. A variable that is not valid UTF-8 exits 1.

## sentihelx.toml

Optional. SentiHelx reads it from the current directory, or from the path in `--config`. It saves you from repeating flags.

```toml
[llm]                 # exactly one of: preset | cmd | url + model
preset = "claude"
# cmd = "claude -p --tools \"\""
# url = "http://localhost:11434/v1/chat/completions"
# model = "llama3"

[paths]
targets = "targets.toml"
catalog = "catalog.toml"
report = "sentihelx-report.md"
```

- Unknown keys, conflicting backends, an invalid preset or an empty `[llm]` exit 1 before any request.
- A `key` field is rejected. The key goes in `SENTIHELX_LLM_KEY` only.
- A `sentihelx.toml` found only because it sits in the current directory cannot set `cmd`, `url`/`model`, `[paths].report` or `[paths].catalog`. The command exits 1 and asks you to pass `--config sentihelx.toml`. This stops a cloned repository from running a command, sending traffic or choosing which file a scan overwrites or which requests it sends until you agree. Presets are accepted, and so is `[paths].targets` when it is a plain relative path such as `targets.toml` or `conf/targets.toml`. An absolute, network or device path, or one with `..`, exits 1 before the file is opened: pass `--config sentihelx.toml`, `--targets` or `SENTIHELX_TARGETS`. A `scan` that reads its allowlist from that implicit `[paths].targets` never offers to add an unlisted target, so it never creates or appends to that file; run `sentihelx init` or pass `--targets` instead. `--report` or `SENTIHELX_REPORT` replaces the file's report path, and `--catalog` or `SENTIHELX_CATALOG` its catalog path, so they work without `--config`. `checks` has no `--config`: pass `--catalog` or set `SENTIHELX_CATALOG` there.

## targets.toml

The allowlist. SentiHelx never sends a request to a URL that is not here. A file with a literal `value` holds credentials: keep it out of version control. With [`value_env`](#credentials-from-the-environment) it holds none and can be committed.

```toml
[[target]]
url = "https://staging.example.com"
owner = true
allowed_methods = ["GET", "OPTIONS"]
allow_private = false
base_path = "/app"                   # optional: the app is mounted at https://staging.example.com/app/

[target.paths]                       # optional
auth-bypass-admin = "/panel"
idor-second-identity = "/v1/orders/{id}"

[target.credential]                  # optional: one credential that the header, CORS, cookie and CSP checks send
type = "bearer"
value = "session-token-of-a-test-user"
expires_at = "2099-12-31T00:00:00Z"

[target.auth.identity_a]             # optional, needed by idor-second-identity
type = "bearer"
value = "token-of-alice"
resource_id = "1"
label = "Alice"

[target.auth.identity_b]
type = "bearer"
value = "token-of-bob"
resource_id = "2"
expires_at = "2099-12-31T00:00:00Z"
```

| Key | Meaning |
|---|---|
| `url` | Required. `http` or `https` with a host. No `user:password@`. It is an origin: scheme, host and port. A path (other than `/`), a query or a fragment is rejected when the file loads; to scan an app mounted under a path prefix, use `base_path`. Two entries with the same origin and the same `base_path` (or both without one) are rejected; one origin can have several entries with different prefixes. |
| `owner` | Required, must be `true`. A missing or false value aborts the load, before any request. |
| `allowed_methods` | HTTP methods SentiHelx may send to this target. A check whose method is missing is `not_run` with a reason that starts with `method not allowed`, and the plan says so (`[not run: method not allowed]`). The bundled checks use `GET` and `OPTIONS`, and `methods-trace-enabled` uses `TRACE`, which `init` does not write: add it to run that check. `PUT`, `DELETE` and `PATCH` are never sent, even if you list them. |
| `allow_private` | Default `false`. Set `true` for a target that resolves to a loopback, private, link-local or other reserved address. `sentihelx init` sets it for you when the host is `localhost` or a private or loopback IP. |
| `follow_redirects` | Accepted only as `false`. Redirects are never followed; the check evaluates the 3xx answer. |
| `[target.auth.identity_a]`, `[target.auth.identity_b]` | Both or neither. Only `idor-second-identity` sends these credentials. `type` is `bearer` (sent as `Authorization: Bearer <value>`) or `cookie` (`value` is sent as the `Cookie` header). `resource_id` is a single path segment. `label` and `expires_at` are optional; `expires_at` is RFC 3339. |
| `[target.credential]` | Optional. One credential that six checks send, for a target that answers only behind a login. See [Credential](#credential). It is not `[target.auth]`: that table holds the two identities of `idor-second-identity`. |
| `base_path` | Optional. The path prefix the app is mounted under, such as `/app`. Every request goes below it. See below. |
| `ca_file` | Optional. A PEM file with the certificate of a private authority to trust for this target. See [Private certificate authority](#private-certificate-authority). |
| `[target.paths]` | Replace the path a check requests, by check id. See below. |

Unknown keys, a malformed `expires_at` or a misspelled table abort the load with exit 1.

`idor-second-identity` sends three `GET /api/resource/{id}` requests: identity A asks for its own `resource_id`, identity B for its own, and identity B for A's. It is `VULNERABLE` only when B gets the same body A gets on A's resource and that body differs from B's own. It is `OK` when B is refused or handed its own data, and `not_run` when either identity cannot read its own resource, both resources answer the same, or B gets something else (a body with a timestamp or a token never matches). Before saying `VULNERABLE` it asks for A's resource without any credential; if that gets the same body the resource is public and the check is `not_run`: use a private one. As with every check, the report keeps only the status, the headers and the size of that body (`body omitted, N bytes`): A's data never reaches the report or the LLM prompt. If either identity has expired, or there is no `[target.auth]`, the check is `not_run`.

### Credential

A target that answers only behind a login returns its login page or a 401 to every anonymous request, and the checks would report on that page. With `[target.credential]` the checks that read response headers send one credential, so they report on the app a logged-in user sees.

```toml
[target.credential]
type = "header"
name = "X-Api-Key"
value = "key-of-a-test-user"
expires_at = "2099-12-31T00:00:00Z"   # optional, RFC 3339
```

| Key | Meaning |
|---|---|
| `type` | `bearer` (sent as `Authorization: Bearer <value>`), `cookie` (`value` is the `Cookie` header, such as `sid=abc; theme=dark`) or `header` (sent as `<name>: <value>`). |
| `name` | Required with `header`, forbidden with the other two types. An HTTP header name. These are rejected because the HTTP layer or the checks set them: `Cookie` (use `type = "cookie"`), `Host`, `Origin`, `Content-Length`, `Transfer-Encoding`, `Connection`, `TE`, `Upgrade`, `Expect`, `Keep-Alive`, `Trailer`, `Proxy-Authorization`, `Accept-Encoding` and any `Access-Control-*`. `Authorization` is allowed, for Basic and other schemes. |
| `value` or `value_env` | The credential, 8 to 4096 printable ASCII characters with no space at either end. Set exactly one: `value` writes it in the file, `value_env` names the environment variable it is read from. See [Credentials from the environment](#credentials-from-the-environment). |
| `expires_at` | Optional, RFC 3339. |

A bad value, a wrong `name` or an unknown key aborts the load with exit 1. No message repeats the `value` or the `name`.

**Who sends it.** Only `headers-csp-script-unsafe`, `headers-csp-style-unsafe`, `cors-reflected-credentials`, `cookies-flags`, `cookies-samesite` and `headers-security-basic`. `auth-bypass-admin` stays anonymous: with a session it would report the admin page as an access-control bypass. `exposed-files` sends only probes, `methods-allow-dangerous`, `methods-trace-enabled` and `open-redirect-param` stay anonymous (a TRACE echo with a credential would leak it) and `idor-second-identity` uses its own two identities. A check that already sets a header of the same name keeps its own, so the credential is never sent twice. With `--dry-run` the plan shows `Credential: <type>[ <name>], sent by N of M checks` and marks each check that sends it with `[auth]`. If a check of the plan sends a credential (this one or a `[target.auth]` identity) over `http://` to a host that is not local (not `localhost` or a loopback or private IP literal), the plan warns that it travels unencrypted; the scan still runs. Without `[target.auth]` and with `TRACE` not allowed, a full scan sends 25 requests plus 1 to 6 of `open-redirect-param`, and 10 of them carry the credential. A target that is an IP gets two preflights fewer. Some answers add requests: preflights that reflect no foreign origin, the usual case on a safe app (a GET for each foreign origin, plus one with the own origin if the first is not a 2xx, and one again if their answers differ, with the credential), preflights that reflect some (one GET for each foreign origin they did not reflect, with the credential), some origin reflected and another not (one reflected request again, with the credential), a reflected sibling subdomain (one per parent domain and up to two more, with the credential), `/admin` and a random path both answering 2xx with different content (one), and an error status of 400 or more (one second page per check that gets it; on most sites `exposed-files`, whose random path is a 404, and `auth-bypass-admin`, which asks it after a redirect too, are two of them). `idor-second-identity` sends up to four requests, and five before saying `VULNERABLE` (six if the one without a credential gets a server error). `auth-bypass-admin` sends one more when `/admin` is served and the random path answers an error other than 404 or 410. `exposed-files` sends one more when a file answers another status than the random path.

**What the report says.** A finding from a check that sent it has `"authenticated": true` in the JSON report, `[auth]` after its status in Markdown and `properties.authenticated` in SARIF. An `OK` without that mark was seen without the credential. A `401` to a request that carried the credential gives `degraded` with the reason `credential rejected (401)`, never a pass, so a dead session shows up instead of an empty result. A `403` is not treated that way, because it can be the finding; when a check is `not_run` over a 403 it got with the credential, the reason says the credential may be rejected or expired. With `type = "cookie"`, if the page sets no cookie, `cookies-flags` says the session cookie came from `targets.toml` and its flags were not checked: the check never saw the server set it. With `--fail-on`, a degraded check at or above the threshold exits 5.

**What is never shown.** The value, in any letter case and under percent (`%26`), HTML (`&amp;`, `&#38;`) and JSON (`\u0026`) escapes (up to 8 layers, in any mix), and the part after the scheme in `Basic <token>` (when it has 8 characters or more) are masked in the request, the response, the verdict, the notes and every error. The request line shows the header as `[REDACTED]` whatever its name. No response body enters the report or the LLM prompt (`body omitted, N bytes`), with or without the credential: a page can hold personal data and tokens SentiHelx does not know. The six checks that send the credential read only headers.

**An expired credential** (`expires_at` in the past) is an error before any request: exit 1, or a tool error in the MCP server, with the date and what to change. It is not a `not_run`, which `--fail-on` would let through. `idor-second-identity` is different: an expired identity, A or B, gives `not_run`. The date is checked again right before each target's first request, so one that expires after the plan, while you confirm or while earlier targets run, is still an error with nothing sent. Only a credential that expires in the middle of a target's run reaches it, and the target's 401 makes the six checks `degraded`.

Things to know:

- Redirects are never followed, so the credential never leaves the target's origin. For the same reason a rejected credential that the target answers with a 302 to `/login` shows only the note `redirect 302 not followed`: use a target that answers 401.
- `[target.paths]` overrides are not checked for logout URLs. An override that points a check at `/logout` logs the session out. A session that dies mid-scan shows as `degraded`. Use a test account.
- A baseline taken without the credential compared with a run that has it can show checks as `fixed`, because the first run read the login page. The fingerprint warning is the only signal: take a new baseline.
- Not supported: a scripted login, token refresh, MFA, or passing the credential on the command line. A `targets.toml` with a literal `value` stays out of version control.

### Credentials from the environment

`value_env` replaces `value` in `[target.credential]`, `[target.auth.identity_a]` and `[target.auth.identity_b]`:

```toml
[target.credential]
type = "bearer"
value_env = "SENTIHELX_CRED_STAGING"
```

- The variable is read when `targets.toml` is loaded, by `scan` and by `mcp` (from the environment the MCP client gives the server). Every entry of the file is resolved, not only the one being scanned: if a variable is not set, is empty or is not valid UTF-8, the command exits 1 before sending anything and names the variable. `init` reads none.
- The value gets the same validation and masking as `value`, and the fingerprint does not change between the two.
- The name must be `SENTIHELX_CRED_` followed by `A-Z`, `0-9` or `_`. `targets.toml` decides both the variable and the server that receives it, so without this rule the file of a repository you cloned could send `AWS_SECRET_ACCESS_KEY` to its author. **Only give the prefix to credentials you mean to send to a target.** A file you did not write can still name one of them, so read the plan before you confirm: it prints `Credential value: read from the environment variable SENTIHELX_CRED_STAGING, sent to <url>`, also with `--dry-run`. `--yes` skips the confirmation, so use it only with a `targets.toml` you have reviewed.

### Private certificate authority

A staging whose certificate is signed by an internal CA fails the TLS handshake, so every check ends `degraded`. Name the CA in the target:

```toml
[[target]]
url = "https://staging.internal.example"
owner = true
ca_file = "certs/internal-ca.pem"
```

- The file is PEM with one or more certificates. They are **added** to the built-in roots (the Mozilla set; the roots of your operating system are not read) and only for that target. TLS verification cannot be turned off: the certificate must still be valid and match the host.
- Give the CA certificate. For a server with a self-signed certificate, the certificate itself works only if it is not marked as a CA (`basicConstraints = CA:FALSE`); `openssl req -x509` marks it `CA:TRUE` by default, and then the handshake fails.
- The path is relative to the directory of `targets.toml`. An absolute, network or drive path, a file that is missing or larger than 1 MiB, or one that holds no valid certificate exits 1 before anything is sent, also for entries you are not scanning.
- The certificates are part of the [fingerprint](#fingerprint), because they decide who is trusted to be the server: adding or replacing one changes it, moving the file or changing its line endings does not. After a CA rotation, `--baseline` warns that the allowlist changed until you refresh the baseline.
- Commit the certificate with `targets.toml`, and review changes to it. It is public; never put a private key in the file.

### base_path

An app mounted at `https://host/app/` cannot be scanned from its origin, because each check would request `/.env`, not `/app/.env`. Set `base_path = "/app"` on that `[[target]]` and every check requests below it: `/app/`, `/app/admin`, `/app/.env`, `/app/api/*`, the random baselines of `auth-bypass-admin` and `exposed-files` and the 11 probes of `exposed-files`. `url` stays the origin, and SentiHelx never derives the prefix from it when it loads the file (`init` copies the path you give it into `base_path`).

- Only the canonical form loads, and anything else is an error that does not repeat the value: it starts with `/`, is not `/` and does not end with `/` (to scan the root, omit the key), has no `//`, and is written with letters, digits, `.`, `_`, `~`, `-` and `/`. Case is kept (`/App` is not `/app`). A non-ASCII character is written as uppercase `%XX` bytes of valid UTF-8, such as `/%C3%B1`. A `.` or `..` segment, `;`, `?`, `#`, `\`, spaces, an encoded ASCII byte (`%2e`, `%2f`, `%3b`) and text the redactor would mask are rejected. The redactor does not recognize every token format, so never put a token in `base_path`.
- A prefix cannot be left. A request whose path the URL parser would resolve outside the prefix (`/../x`, `/%2e%2e/x`), that has no leading `/`, or whose path (before any `?`) has a `;` or a `%XX` escape that is not a non-ASCII byte of valid UTF-8 (`%2e`, `%2f`, `%5c`, `%3b`, `%25`, `%20`, an overlong `%C0%AE`; a server may read them as a dot or a separator) is `not_run` with the reason `path leaves base_path`, and sends nothing. This applies to catalog checks, `[target.paths]` overrides and `resource_id`. The plan applies the same test, with the `resource_id` of identity A in the IDOR template.
- Probes at the root of the host are not sent while a prefix is set: `/server-status`, `/metrics` and `/actuator/env` are requested as `/app/server-status` and so on. To check the root, add another entry without a prefix.
- One origin can have several entries, one per prefix (`/app` and `/admin-app`, and one without `base_path` for the root). `scan https://host/app` scans the entry whose `base_path` is `/app` (a trailing `/` is ignored; the path must be in the canonical form above). `scan https://host` scans the entry without `base_path`, or the only entry of that origin if it has just one; with several entries and none at the root it exits 1 and lists the URLs to pass. A path that no entry has is not listed, and the error does not repeat it. `--all` scans every entry, each with its own report (the slug includes the `base_path`).
- `sentihelx init https://host/app` writes the entry with `base_path = "/app"`; you can also write it by hand.
- `base_path` is part of the allowlist fingerprint. A target without it keeps the fingerprint it had before the key existed.
- The plan prints the composed path of each check and a `Base path:` line. A check the guard refuses shows its path as written and `[not run: path leaves base_path]`.

### Path overrides

`[target.paths]` maps a check id to the path that check should request on this target. Every check except `exposed-files` accepts one. A path override is checked at load time, also with `--dry-run`:

- It starts with `/`, contains no `//` and cannot change the origin. With a `base_path` it is relative to it: `/panel` is requested as `/app/panel`.
- It is written the way it will be sent: non-ASCII characters and spaces percent-encoded, no `.` or `..` segments, no `\`, `#` or control characters. The error shows the form to copy.
- It contains no text the redactor would mask, such as a token with a known prefix: the request line in the report would not show the path as sent. The error does not repeat the value.
- The IDOR template must contain `{id}`. Other checks must not. `open-redirect-param` takes a path without a query (`/signin`, not `/signin?x=1`): it adds `?next=...` itself. Its default is `/login`.
- An id that does not exist in the catalog is an error, so typos show up. An override for a disabled check is accepted and ignored.

The plan marks each overridden check with the path in use and the catalog path (without the `base_path`). Overrides are part of the allowlist fingerprint.

### Fingerprint

The report shows a 12-character fingerprint: a SHA-256 prefix over what the allowlist authorizes for the target (URL, owner, methods, flags, path overrides, `base_path`, the certificates of `ca_file`, and for a `[target.credential]` its type and lower-cased header name). Credential values, `value_env`, `expires_at` and `[target.auth]` are not in it. A target without a credential keeps the fingerprint it had before the table existed. A baseline run warns when the fingerprint changed, because the two runs then authorized different things.

## Exit codes

<!-- A unit test in src/main.rs reads this table and compares it with the exit-code constants. Change both together. -->

| Code | Name | Meaning |
|---|---|---|
| 0 | ok | The run finished. Also 0 when triage was unavailable or degraded, and when checks were `not_run`, unless `--fail-on` turns one of those into 4 or 5. |
| 1 | config | Invalid configuration, unknown target, unreadable file, bad `--only`, or any error found before a request. Also a report that would replace a file the command reads or that cannot be written. One that fails only while writing, after the requests, does not stop the other formats. |
| 2 | declined | You answered no, there was no terminal and no `--yes` or `--i-own-this`, or the command line was invalid. |
| 3 | id-mismatch | Internal check failed: the triage verdicts do not match the findings. No report is written. This is a bug; please report it. |
| 4 | findings | `--fail-on`: a vulnerable check at or above the threshold; with `--baseline`, one that is not `persisting` (a new problem inside a check makes it `new`). |
| 5 | incomplete | `--fail-on`: a check at or above the threshold timed out, hit a network error, got a 429, 502, 503, 504 or 520 to 530, answered 500 on the whole site, got a refusal that a broken app or a firewall can explain or had its credential rejected (401), a vulnerable one left probes without an answer, or no check at or above the threshold ran. |
| 130 | interrupted | Ctrl+C. No report is written. |

With several targets the batch exit follows [Several targets](#several-targets).
