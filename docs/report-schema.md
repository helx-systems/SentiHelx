# Report format

`sentihelx scan` writes one report per run, in Markdown (default), JSON or SARIF. The MCP `scan` tool returns the JSON form, shortened by default (`detail: "brief"`, see [MCP](mcp.md#scan)). This page defines the JSON schema, `sentihelx.report/1`, and describes the SARIF output and what the reports mask.

## Compatibility

`sentihelx.report/1` follows one rule. Within version 1, releases only add things: new optional fields, new checks. Removing or renaming a field, changing its type or meaning, or changing the set of values of `severity`, `status` or `label` ships as `sentihelx.report/2`.

Write consumers to ignore keys they do not know. Do not rely on key order inside objects (the output is sorted alphabetically today). The order of `findings` is the order of the catalog.

A unit test in `src/report.rs` fixes the keys listed below. It fails if one is removed or renamed.

## JSON

```json
{
  "findings": [
    {
      "category": "cors",
      "cwe": "CWE-942",
      "fix": "Configure an explicit allowlist of trusted domains for Access-Control-Allow-Origin ...",
      "id": "cors-reflected-credentials#1",
      "label": "needs_review",
      "limits": "Sends one preflight to one API path. ...",
      "manual_check": "From a terminal, send the same request with a foreign Origin ...",
      "outcome": "ok",
      "rationale": "triage unavailable: no LLM configured",
      "reference": "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
      "severity": "high",
      "source": "llm_unavailable",
      "status": "ran",
      "status_reason": null,
      "test_id": "cors-reflected-credentials",
      "verdict": "OK: does not reflect foreign origins or null together with credentials",
      "vulnerable": false
    }
  ],
  "generated_at": "2026-12-16T04:47:24.5613937Z",
  "schema": "sentihelx.report/1",
  "summary": {
    "degraded": 0,
    "not_run": 0,
    "ok": 1,
    "ran": 1,
    "timed_out": 0,
    "vulnerable": 0
  },
  "target": {
    "fingerprint": "aac91248c650",
    "url": "http://127.0.0.1:3000"
  }
}
```

### Root

| Key | Type | Meaning |
|---|---|---|
| `schema` | string | Always `"sentihelx.report/1"`. Check it before reading anything else. |
| `generated_at` | string | When the run started, RFC 3339 in UTC. |
| `target` | object | The scanned target. |
| `summary` | object | How many findings have each `outcome`: integers `vulnerable`, `ok`, `not_run`, `timed_out`, `degraded`, plus `ran` (`vulnerable` + `ok`). With `ran` at `0` the scan checked nothing, for example because the target was down. Added in 0.4.3. |
| `findings` | array | One entry per check in the run, in catalog order. |
| `baseline` | object | Present only when you passed `--baseline`, or `compare_to_last` to the MCP `scan` tool when it had something to compare. |

### target

| Key | Type | Meaning |
|---|---|---|
| `url` | string | The target's origin as written in `targets.toml`, followed by its `base_path` when it has one (`https://host/app`), without a trailing `/`. It carries no query, fragment or credentials. Reports of 0.3.0 and older hold the origin only. |
| `fingerprint` | string | 12 hex characters identifying what `targets.toml` authorizes for this target. See the [CLI reference](cli.md#fingerprint). |

### findings[]

| Key | Type | Meaning |
|---|---|---|
| `id` | string | `<test_id>#<n>`, unique inside the report. |
| `test_id` | string | The check id, for example `cookies-flags`. |
| `category` | string | `headers`, `cors`, `auth`, `idor`, `cookies`, `exposure`, `methods` or `redirect`. |
| `severity` | string | `low`, `medium`, `high` or `critical`. Fixed by the catalog; the LLM never changes it. |
| `status` | string | `ran`, `not_run`, `timed_out` or `degraded`. `degraded` means a network error (connection refused or cut, TLS failure, broken body), a 429, 502, 503 or 504 from the target, or a 401 to a request that carried `[target.credential]`. |
| `status_reason` | string or null | Why the check did not complete. `null` when `status` is `ran`. |
| `vulnerable` | boolean | `true` only if the check ran and its verdict starts with `VULNERABLE`. A check with `status` other than `ran` is never `vulnerable` and never clean: it has no verdict. |
| `outcome` | string | `status` and `vulnerable` in one word: `vulnerable`, `ok`, `not_run`, `timed_out` or `degraded`. Added in 0.4.3. |
| `verdict` | string | The check's own result text. For a check that ran it starts with `VULNERABLE` or `OK`, and may carry notes after ` | `. Empty if the check did not run. |
| `label` | string or null | The triage label: `confirmed`, `likely_fp` or `needs_review`. Without an LLM it is `needs_review`. |
| `source` | string or null | Where the label came from: `llm`, `llm_unavailable` (no LLM, or it failed to answer), `degraded_missing` (the LLM left this finding out) or `degraded_invalid` (the LLM gave an invalid label). |
| `rationale` | string or null | The LLM's one-line reason, or SentiHelx's own note when there is no LLM. |
| `fix` | string or null | Suggested fix from the catalog. |
| `limits` | string or null | What the check cannot tell apart, from the catalog. |
| `manual_check` | string or null | One manual step to confirm the finding, from the catalog. |
| `reference` | string or null | Link from the catalog. |
| `cwe` | string or null | `CWE-<number>` from the catalog. |
| `issues` | array of strings, only when `vulnerable` | One stable key per problem found, sorted and without duplicates. See [Issue keys](#issue-keys). Added in 0.6.0. |
| `authenticated` | boolean, only when `true` | Present, and `true`, when a request of the check carried `[target.credential]`: the verdict is about what a logged-in client sees. Absent otherwise. |

The report holds no raw request or response. `verdict`, `status_reason` and `rationale` can still contain text from the target: treat them as untrusted.

### Issue keys

`issues` names what is wrong inside a vulnerable check, so two runs can be compared problem by problem (`--baseline`). The keys are part of the contract: a key is never text from the target or a random value the scan sent, and renaming one would read as a new problem. The Markdown report lists them as `- Issues:` on each vulnerable finding and, in the baseline section, next to the check id as `new`, `fixed` and `not comparable`; [`tools/report-viewer.html`](../tools/report-viewer.html) shows them too.

| `test_id` | Keys |
|---|---|
| `headers-csp-script-unsafe` | `missing` (no CSP; all the others come with it), `unrestricted` (no directive governs one of the capabilities), `inline`, `inline-attr`, `eval`, `any-source` (`*`, `http:`, `https:`, `data:`, or nothing restricting script elements) |
| `headers-csp-style-unsafe` | `unrestricted` (comes with `inline`), `inline` |
| `cors-reflected-credentials` | `any-origin`, `null-origin`, `lookalike-prefix`, `lookalike-suffix`: one per origin that was seen reflected |
| `auth-bypass-admin` | `reachable` |
| `idor-second-identity` | `cross-read` |
| `cookies-flags` | `no-httponly:<h>`, `no-secure:<h>` |
| `cookies-samesite` | `none-insecure:<h>`, `invalid:<h>` |
| `headers-security-basic` | `nosniff`, `referrer-policy`, `framing`, `hsts-missing` (no policy in force: absent, no valid `max-age`, or `max-age=0`; comes with `hsts-weak`), `hsts-weak`, `server-version`, `x-powered-by-version` |
| `exposed-files` | The path of each exposed file, such as `/.env` or `/.git/HEAD` |
| `methods-allow-dangerous` | `TRACE`, `TRACK`, `PUT`, `DELETE` |
| `methods-trace-enabled` | `trace-echo` |
| `open-redirect-param` | `next`, `redirect`, `return_to` |

`<h>` is the first 12 hex digits of the SHA-256 of the cookie name as the report shows it; the verdict prints it next to the name (`'sid' [34b36454cab2]`). Names that are masked share the hash of `[REDACTED]`, so a second masked cookie with the same problem adds no key and does not fail the gate (names with brackets, common in PHP, are masked). It is an identifier, not a secret. A cookie with a random name (`ASPSESSIONID...`) gets a new key on every run.

When a probe of `cors-reflected-credentials` or `open-redirect-param` fails after something was already found, the finding keeps it and the verdict ends with `; incomplete probes: ...`.

### baseline

| Key | Type | Meaning |
|---|---|---|
| `generated_at` | string or null | `generated_at` of the baseline report. |
| `fingerprint` | string | Fingerprint of the baseline report. |
| `fingerprint_matches` | boolean | Whether it equals the current `target.fingerprint`. |
| `issues_compared` | boolean | `false` when a check vulnerable in both runs has no `issues` in the baseline (a report of 0.5 or older), so it was compared by id only. Added in 0.6.0. |
| `counts` | object | Integers: `fixed`, `new`, `persisting`, `not_comparable`, `clean`, `no_verdict`. |
| `tests` | array | One `{ "test_id": string, "class": string }` for each check in `fixed`, `new`, `persisting` or `not_comparable`. `class` is one of those four words. Since 0.6.0 an entry can also carry the arrays `new`, `fixed` and `not_comparable` of [issue keys](#issue-keys), each present only when it has elements. |

See [Baseline](cli.md#baseline) for what each class means.

## SARIF

`--format sarif` writes SARIF 2.1.0 for tools that read it. There is one rule per check (`ruleId` is the `test_id`). `results` holds only the `VULNERABLE` findings: `critical` and `high` map to `error`, `medium` to `warning`, `low` to `note`. Each result lists its [issue keys](#issue-keys) in `properties.issues`; it is still one result per check, with the same `partialFingerprints`. A result of a check that sent `[target.credential]` has `properties.authenticated` set to `true`. Checks that did not run, timed out or came back `degraded` (a 429, or a 401 to a request that carried `[target.credential]`) appear under `invocations[0].toolExecutionNotifications`. With `--baseline`, each result has `baselineState` set to `new` or `unchanged`; fixed checks have no result.

A URL scanner has no source file. The target URL, without credentials, query or fragment and ending in `/`, goes in `runs[0].originalUriBaseIds.TARGET`, and each result's location is `.` with `uriBaseId: "TARGET"`, which resolves to that URL. GitHub Code Scanning rejects a location with an `http` or `https` URI, so the URL cannot be the location itself. Each rule has the tag `security` and a `security-severity` (`9.5` critical, `8.0` high, `5.5` medium, `3.0` low), so Code Scanning shows the alert as Critical, High, Medium or Low. The `Code Scanning upload` workflow uploads a scan of `scripts/demo_target.py` on every pull request and checks that each result becomes an alert with its severity and a location; in Code Scanning the location shows as `.`; the URL stays in the SARIF file, not in the alert.

## What the reports mask

Every format masks these before writing:

- URL values under sensitive keys (`token`, `password`, `session`, `code`, `sig` and similar), `key=value` and `"key": "value"` text under common secret keys, `Bearer` and `Basic` credentials, JWTs and JWEs, `AKIA` and `ASIA` access keys, and `PRIVATE KEY` blocks.
- Tokens with a known prefix, masked whole: GitHub (`ghp_`, `gho_`, `ghu_`, `ghr_`, `ghs_`, `github_pat_`), GitLab (`glpat-`), Slack (`xoxb-`, `xoxp-`, `xapp-`), Stripe (`sk_live_`, `rk_live_`, `sk_test_`, `rk_test_`, `sk_org_live_`, `sk_org_test_`) and Anthropic (`sk-ant-`). A token is the prefix followed by a minimum number of letters, digits and the separators that vendor uses (`_`, `-` or `.`); a shorter run is left alone. The minimums are conservative floors, not the vendors' formats. Prefixes are case-sensitive, and a prefix glued to a preceding letter or digit does not match. Other prefixes, such as `npm_` or `sk-proj-`, are not recognized.
- Every credential declared in `targets.toml`, in plain form, percent-encoded, percent-decoded and with JSON escapes (`\"`, `\/`). Base64-encoded copies are not searched.
- In `Set-Cookie`, only the cookie name and the flags (`Secure`, `HttpOnly`, `SameSite`, `Max-Age`, `Priority`, `Partitioned`) stay readable. The value, `Path`, `Domain` and `Expires` become `[REDACTED]`.
- Terminal control characters, bidirectional controls and invisible characters from the target.

No response body is stored: each response keeps its status, its headers and `(body omitted, N bytes)`, and the same text is what the LLM receives. A check may add a fact it read in the body, such as whether a marker or a password field is present. A response header value or `Location` over 8 KiB is replaced by its size.

This is best effort. A secret in an unusual shape passes through: an opaque token without a prefix, loose hex or base64 in a header, a URL fragment like `#frag=value` whose key is not sensitive. Read a report before you share it.
