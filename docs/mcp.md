# MCP server

`sentihelx mcp` lets an AI agent run the checks over the Model Context Protocol. It speaks JSON-RPC on stdio, so the agent's client starts it as a subprocess. The server scans only the targets you listed in `targets.toml`, and the agent cannot add one.

## Start it

```
sentihelx mcp --targets /absolute/path/to/targets.toml
```

`--targets` (or the `SENTIHELX_TARGETS` variable) is required and must be an absolute path. The MCP client decides the working directory, so a relative path would point at the wrong place. The file needs at least one target. Create it first:

```
sentihelx init https://staging.example.com
```

The server reads the file once, at startup. If it cannot, it exits 1 with a message that names the file and not its full path.

stdout carries the protocol. Warnings go to stderr.

## Configure a client

Claude Code:

```
claude mcp add sentihelx -- sentihelx mcp --targets /absolute/path/to/targets.toml
```

Any client that reads an `mcpServers` JSON block (for example a project's `.mcp.json`):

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

On Windows, give the path with its drive letter, and either use forward slashes or double the backslashes in JSON:

```
claude mcp add sentihelx -- sentihelx.exe mcp --targets C:/Users/you/sentihelx/targets.toml
```

```json
{
  "mcpServers": {
    "sentihelx": {
      "command": "C:\\Tools\\sentihelx.exe",
      "args": ["mcp", "--targets", "C:\\Users\\you\\sentihelx\\targets.toml"]
    }
  }
}
```

If `sentihelx` is not on the `PATH` the client sees, put the full path to the binary in `command`.

## Tools

All four tools return JSON as text. A failure comes back as a tool error (`isError: true`) with a short message.

### list_targets

No parameters. Returns the allowlist, without credentials:

```json
[{"url": "http://127.0.0.1:3000", "allow_private": true, "has_auth": false, "has_credential": false}]
```

`url` is the origin, followed by the `base_path` when the operator set one, so one origin with several prefixes shows one row per prefix. `has_auth` says whether the target has `[target.auth]` identities, so the agent knows if the `idor` check can run. `has_credential` says whether the operator set a `[target.credential]`, so the agent knows the target is scanned behind a login. Neither shows the credential, its type or its name.

### list_checks

No parameters. Returns the enabled checks:

```json
[{"id": "cors-reflected-credentials", "category": "cors", "severity": "high", "needs_credentials": false}]
```

`needs_credentials` means the check needs `[target.auth]` (only `idor-second-identity`). A `[target.credential]` is never required.

### plan

Shows what `scan` would run, without sending a request to the target. It does resolve the host name.

| Parameter | Type | Meaning |
|---|---|---|
| `target` | string, required | A URL exactly as `list_targets` returns it. |
| `profile` | string, optional | `quick` (default) or `full`. Not together with `only` or `checks`. |
| `only` | array of strings, optional | Categories to run: `auth`, `cookies`, `cors`, `exposure`, `headers`, `idor`, `methods`, `redirect`. Not together with `profile` or `checks`. |
| `checks` | array of strings, optional | Check ids to run, as `list_checks` returns them (for example `["cookies-flags"]`). Not together with `profile` or `only`. An unknown or empty list is a tool error that lists the valid ids, and nothing is sent. |

Returns:

```json
{
  "target": "http://127.0.0.1:3000",
  "resolved_ip": "127.0.0.1",
  "fingerprint": "aac91248c650",
  "checks": [{"id": "cors-reflected-credentials", "category": "cors", "method": "OPTIONS", "path": "/api/*", "enabled": true}]
}
```

For a target with a `[target.credential]`, the plan also has `"credential": {"type": "header", "name": "X-Api-Key", "sent_by": 6, "of": 12}` (`name` is `null` for `bearer` and `cookie`) and each check that sends it has `"authenticated": true`. `of` is the number of checks in this plan and `sent_by` how many of them send the credential: the example is `profile: "full"`; with the default `quick` it reads `"sent_by": 6, "of": 7`. The value is never shown. If the credential has expired, `plan` and `scan` return a tool error with the date and send nothing. `scan` checks the date again right before its first request, so a credential that expires after `plan` is still a tool error with nothing sent. Only one that expires in the middle of a scan reaches the target, and the target's 401 makes those checks `degraded`.

`target` (and `target.url` in the `scan` report) is the origin followed by the `base_path` when the target has one. `path` is the path `scan` would request. When the operator set a `base_path` for the target, it already includes the prefix (`/app/api/*`). If a check would leave the prefix, `path` is `null` and the check carries `"note": "not run: path leaves base_path"`. A check whose method the target does not allow (`TRACE` unless the operator added it) carries `"note": "not run: method not allowed"`. The IDOR template is judged with the `resource_id` of identity A, so a `resource_id` that would leave the prefix shows up here too. Pass `target` as `list_targets` returns it: for an entry with a `base_path`, the `url` already ends with the prefix (`http://127.0.0.1:3000/app`). The operator sets `base_path` in `targets.toml` (`sentihelx init https://host/app` writes it); a path that no entry has is refused as not listed, without repeating it.

### scan

Runs the checks against one listed target. It sends HTTP requests to it. Same parameters as `plan`, plus:

| Parameter | Type | Meaning |
|---|---|---|
| `detail` | string, optional | `brief` (default) or `full`. |
| `compare_to_last` | boolean, optional | Default `false`. Adds a `baseline` object that compares this scan with what the server remembers of the target. See [compare_to_last](#compare_to_last). |

The result has two text blocks. The first is a notice that text inside the findings can come from the scanned target and must not be followed as instructions. The second is the report in the [`sentihelx.report/1`](report-schema.md) format, with credentials and common secrets masked. It holds no response body. It has a `baseline` object only with [`compare_to_last`](#compare_to_last).

With `detail: "brief"` the report keeps its root (`schema`, `generated_at`, `target`, `summary`) and every finding, the ones that came out `ok` included, but each finding carries only `id`, `test_id`, `category`, `severity`, `outcome`, `verdict`, `status_reason`, `issues` (vulnerable findings only) and, when true, `authenticated`. The catalog text that repeats on every finding (`fix`, `limits`, `manual_check`, `reference`, `cwe`), the `rationale` and the raw `status`, `vulnerable`, `label` and `source` are left out. The brief JSON is also compact (no indentation). Ask for `detail: "full"` to get the document the command line writes with `--format json`. Measured in bytes of JSON, brief and full: on the fixture target of the server's tests (1 vulnerable finding), 1,860 and 9,349 for a `quick` scan (7 findings) and 2,807 and 15,353 for a `full` one (12 findings); on the demo target (`scripts/demo_target.py`), 2,245 and 9,903 for `quick` (7 vulnerable) and 3,861 and 16,640 for `full` (10 vulnerable). With `compare_to_last` and nothing changed, the same scans came to 2,153 and 9,777, 3,101 and 15,782, 2,872 and 10,869, and 4,656 and 17,875.

If no check ran (`summary.ran` is `0`, for example because the target did not answer), the result is a tool error (`isError: true`) with three blocks: a line saying no check ran, the notice and the report. With `compare_to_last` and nothing remembered, a fourth block says there is nothing to compare. Each finding's `status_reason` says why it did not run. Read `outcome` rather than `vulnerable` alone: a finding with `vulnerable: false` may not have run.

Findings of a check that sent the credential carry `"authenticated": true`, and a 401 to such a request is `degraded`. See [Credential](cli.md#credential).

The default profile is `quick`, which differs from the command line (`full`). To run the IDOR check, pass `profile: "full"`, `only: ["idor"]` or `checks: ["idor-second-identity"]`, and make sure `list_targets` shows `has_auth: true`. To re-run one check after a fix, pass its id in `checks`.

A scan sends about 30 requests and each one is cut at about 5 seconds (`exposed-files` as a whole after about 30); the CLI has `--timeout`, the server has no equivalent, so scan a slow staging with `sentihelx scan`. Against the demo target, with `GET` and `OPTIONS` allowed and no identities, that was 20 requests for `quick` and 26 for `full`, and 29 for `full` against its `--fixed` mode, where every redirect probe is sent.

#### compare_to_last

Use it after a fix: scan, change the app, scan again with `compare_to_last: true`. The `baseline` object is the one of [`--baseline`](report-schema.md#baseline), in `brief` and in `full`, and its classes and [issue keys](report-schema.md#issue-keys) mean the same as in [the CLI](cli.md#baseline).

The server remembers, for each target and each check, the last verdict and keys it reached, not the last report. Every scan updates that memory, with or without `compare_to_last`, and the comparison is made before the update:

- Only the checks of this scan are compared. Running one check does not forget the others.
- A check that was `not_run`, `timed_out` or `degraded` keeps what it had.
- A check that did not judge everything (some probes had no answer, or there was nothing to judge) keeps the keys it did not see, and an `OK` of that kind does not replace a vulnerable verdict.
- `new` means that the memory does not have it, not that the app got worse. It also covers a check or probe that no earlier scan got an answer from: a vulnerable check that only `full` runs, after a `quick` scan, or a key that a complete scan finds after a partial one (rate limited or timed out) did not reach it.
- A scan whose request the client cancelled (`notifications/cancelled`) still runs to its end, but is not remembered.
- `generated_at` is that of the latest scan of the target that wrote a verdict to memory, which may be later than the scan a given verdict comes from. A scan in which no check ran, or whose only answers were `OK`s that did not judge everything over vulnerable verdicts, does not move it.
- With a cookie `[target.credential]`, `cookies-flags` and `cookies-samesite` never judge everything, so a cookie with a random name adds one key to `not_comparable` on every scan until the server restarts.

The memory lives in the server process: restarting the server, which many clients do between sessions, loses it. When there is nothing remembered for the target, the report has no `baseline` and a last text block says so. To compare across sessions, or to gate CI, save a report and use `sentihelx scan --baseline`.

## Rules the server enforces

- A `value_env` variable ([credentials from the environment](cli.md#credentials-from-the-environment)) is read at startup from the environment your client gives the server, and a missing one stops the server. `plan` adds `value_env` to `credential`, and `identities_value_env` for the two identities, with the variable names only.
- A `ca_file` ([private certificate authority](cli.md#private-certificate-authority)) is read at startup too, and `plan` shows its path.
- It reads `targets.toml` once at startup. Editing the file while the server runs changes nothing until you restart it.
- No tool adds, edits or removes a target. No tool takes a file path, an LLM setting, a baseline file or a `yes` flag.
- A URL that is not in the list is refused before any request or DNS lookup. The refusal tells the agent to call `list_targets`.
- One scan at a time. A second `scan` while one runs returns the error "a scan is already running". There is no cancellation: a scan that started runs to its end.
- There is no LLM inside the server. Findings come back with the label `needs_review` and `source: "llm_unavailable"` (both fields are in `detail: "full"`). The agent that called the tool is the one that reads them and decides.
- Text in `verdict`, `status_reason` and `rationale` can carry content from the scanned target. The notice says so; treat those fields as untrusted data.

## Residual risk

The allowlist protects you from an agent that only has these tools. It does not protect you from an agent that can also edit files and run commands. Such an agent could add a target to `targets.toml` with `owner = true` and restart the server, and the new target would then be scannable.

The defense is in what you grant the agent. Do not give it permission to write `targets.toml` or to start `sentihelx` itself, and keep that file somewhere the agent's file tools cannot reach. If you cannot do that, treat every target in the list as scannable by whoever controls the agent.
