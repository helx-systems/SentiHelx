# SentiHelx in CI

Scan a staging on every change to your main branch, fail the job on findings that are not in your baseline, and keep the reports. The CLI flags and exit codes are in [cli.md](cli.md).

The workflows below need 0.6.0 or newer, for `value_env`, `ca_file`, `--timeout` and several `--format` values. On GitHub, the [action](../README.md#github-actions) is shorter to set up: it writes one format and has no timeout input. To give it a credential, use `value_env` as below and set the variable in the job's `env`.

## What you commit

Two files, neither with a secret.

`targets.toml`:

```toml
[[target]]
url = "https://staging.example.com"
owner = true
allowed_methods = ["GET", "OPTIONS"]
# allow_private = true             # if the host resolves to a private address
# ca_file = "certs/internal-ca.pem" # if an internal CA signs its certificate

[target.credential]
type = "bearer"
value_env = "SENTIHELX_CRED_STAGING"
```

Use the credential of a test account. It is read from the environment, under a name that starts with `SENTIHELX_CRED_` ([why](cli.md#credentials-from-the-environment)), and six checks send it ([who](cli.md#credential)). Write `owner = true` yourself; do not run `init --i-own-this` in a job.

`sentihelx-baseline.json`, written once from your machine after you have read the findings and accepted the ones that stay:

```bash
export SENTIHELX_CRED_STAGING='token-of-the-test-user'
sentihelx scan https://staging.example.com --format json --report sentihelx-baseline.json
```

The report holds requests and response headers, with known secrets masked, and no response body. Read it before you commit it, above all to a public repository.

## Review `targets.toml` and the baseline like code

- **The baseline decides what the gate lets through.** A change that adds a check to it as vulnerable makes the job pass on that finding. Never regenerate it inside the job, and do not approve a diff of it that you have not read. It compares by check id and [issue key](report-schema.md#issue-keys), so a new problem under a check that is already vulnerable fails the job too; a baseline written by 0.5 or older has no keys and only warns, so regenerate it.
- **`targets.toml` decides where the credential is sent.** A change to `url`, `value_env` or `ca_file` can hand the secret to another server.
- Do not run these jobs on pull requests with the secret available: whoever writes the branch also writes both files and the job.

Regenerate the baseline after you fix or accept findings, and when the job warns that the allowlist changed.

## GitHub Actions

Add the token as a repository secret named `STAGING_TOKEN`, then save this as `.github/workflows/sentihelx.yml`:

```yaml
name: SentiHelx

on:
  push:
    branches: [main]
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload-sarif
    env:
      SENTIHELX_VERSION: v0.6.0
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Install SentiHelx
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          name="sentihelx-$SENTIHELX_VERSION-x86_64-unknown-linux-gnu"
          cd "$RUNNER_TEMP"
          gh release download "$SENTIHELX_VERSION" --repo helx-systems/SentiHelx --pattern "$name.tar.gz*"
          sha256sum -c "$name.tar.gz.sha256"
          gh attestation verify "$name.tar.gz" --repo helx-systems/SentiHelx \
            --signer-workflow helx-systems/SentiHelx/.github/workflows/release.yml
          tar -xzf "$name.tar.gz"
          echo "$RUNNER_TEMP/$name" >> "$GITHUB_PATH"

      - name: Scan staging
        env:
          SENTIHELX_CRED_STAGING: ${{ secrets.STAGING_TOKEN }}
        run: |
          sentihelx scan https://staging.example.com --yes --timeout 15 \
            --format json,sarif --baseline sentihelx-baseline.json --fail-on medium

      - name: Upload SARIF to Code Scanning
        if: ${{ !cancelled() && hashFiles('sentihelx-report.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: sentihelx-report.sarif
          category: sentihelx

      - name: Keep the reports
        if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sentihelx-reports
          path: |
            sentihelx-report.json
            sentihelx-report.sarif
```

Code Scanning is available on public repositories and on private ones with GitHub Code Security; without it, delete the upload step and its permission. A staging that is only reachable from your network needs a self-hosted runner.

## GitLab CI

In Settings, CI/CD, Variables, add `STAGING_TOKEN` as a masked and protected variable. Then add this to `.gitlab-ci.yml`:

```yaml
sentihelx:
  image: debian:bookworm-slim
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  variables:
    SENTIHELX_VERSION: v0.6.0
    SENTIHELX_CRED_STAGING: $STAGING_TOKEN
  before_script:
    - apt-get update && apt-get install -y --no-install-recommends ca-certificates curl
    - name="sentihelx-$SENTIHELX_VERSION-x86_64-unknown-linux-gnu"
    - base="https://github.com/helx-systems/SentiHelx/releases/download/$SENTIHELX_VERSION"
    - curl -fsSLO "$base/$name.tar.gz"
    - curl -fsSLO "$base/$name.tar.gz.sha256"
    - sha256sum -c "$name.tar.gz.sha256"
    - tar -xzf "$name.tar.gz"
    - export PATH="$PWD/$name:$PATH"
  script:
    - >
      sentihelx scan https://staging.example.com --yes --timeout 15
      --format json,sarif --baseline sentihelx-baseline.json --fail-on medium
  artifacts:
    when: always
    paths:
      - sentihelx-report.json
      - sentihelx-report.sarif
    reports:
      # GitLab 19.1 or newer; the security views that show it need Ultimate. Delete on older versions.
      sarif: sentihelx-report.sarif
```

The `.sha256` comes from the same release as the archive, so it detects a broken download, not a replaced release. To check who built the archive, run `gh attestation verify` as in the GitHub workflow.

## When the job fails

| Exit | Meaning |
|---|---|
| 4 | A finding at or above `--fail-on` that is not in the baseline. |
| 5 | The scan is incomplete: a check at or above the threshold timed out or is `degraded`, a check left probes without an answer after finding something (even if the baseline or `--trust-llm-fp` excuses the finding), or no check ran. Look for a down staging, an expired token, a certificate from an internal CA (`ca_file`) or a slow start (`--timeout`). |
| 1 | Configuration, before any request: for example `SENTIHELX_CRED_STAGING` is not set, which is what happens on a branch that cannot read a protected secret. |
