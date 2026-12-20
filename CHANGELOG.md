# Changelog

All notable changes to SentiHelx are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `[target.credential]` on a `[[target]]` (`type` = `bearer`, `cookie` or `header`, plus `value`, `name` for `header` and an optional `expires_at`) scans a target that answers only behind a login. `headers-csp-script-unsafe`, `headers-csp-style-unsafe`, `cors-reflected-credentials`, `cookies-flags` and `headers-security-basic` send it; `auth-bypass-admin` and `exposed-files` stay anonymous, and `idor-second-identity` keeps using its own `[target.auth]` identities. A check that sent it is marked: `"authenticated": true` in the JSON report (an additive field of `sentihelx.report/1`, absent otherwise), `[auth]` in Markdown and `properties.authenticated` in SARIF. A 401 to a request that carried it gives `degraded` (`credential rejected (401)`), so `--fail-on` counts the run as incomplete (exit 5). The body of those responses is left out of the report and the LLM prompt. An expired credential exits 1 before any request, and a tool error in the MCP server. The plan shows `Credential: ... sent by N of M checks` and `[auth]` per check, and `list_targets` has `has_credential`. The value is masked everywhere and never shown. The type and header name join the fingerprint; targets without a credential keep theirs.
- `base_path` on a `[[target]]` scans an app mounted under a path prefix (`base_path = "/app"` for `https://host/app/`). It applies to every check, including the baselines and probes of `auth-bypass-admin` and `exposed-files`, and `[target.paths]` overrides are relative to it. Only the canonical form loads, and no error repeats the value. A request that would leave the prefix is `not_run` (`path leaves base_path`) and sends nothing. The plan shows the composed paths. `base_path` is part of the allowlist fingerprint; targets without it keep theirs. Probes at the host root are not sent while a prefix is set.
- `.github/workflows/smoke.yml` downloads the published binaries of a release, checks the checksum and runs `init`, `scan` and the confirmation prompts against the demo target on Linux, Windows and macOS (Apple silicon and Intel). It runs when a release is published, on pull requests that touch it, and by hand on a draft with `gh workflow run smoke.yml -f tag=<tag>`.
- The redactor masks tokens with a known prefix, whole and with no tail left visible: GitHub (`ghp_`, `gho_`, `ghu_`, `ghr_`, `ghs_`, `github_pat_`), GitLab (`glpat-`), Slack (`xoxb-`, `xoxp-`, `xapp-`), Stripe (`sk_live_`, `rk_live_`, `sk_test_`, `rk_test_`, `sk_org_live_`, `sk_org_test_`) and Anthropic (`sk-ant-`). Before, a GitHub `ghs_` token (an app id and a JWT) reached the report, because the `_` before the JWT stopped the JWT rule. The minimum body lengths are conservative floors, not the vendors' formats.

### Changed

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

[0.1.0]: https://github.com/helx-systems/SentiHelx/releases/tag/v0.1.0
