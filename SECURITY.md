# Security policy

## Reporting a vulnerability

Please report vulnerabilities through GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Don't open a public issue for it.

Include the SentiHelx version (`sentihelx --version`), your OS, and the steps or the input that trigger the problem. You'll get a first answer within 7 days.

## What counts

Bugs in SentiHelx itself, for example:

- a secret from the target or from `targets.toml` that reaches a report, the terminal or an MCP response without being masked;
- a way to make SentiHelx send requests to a URL that isn't in `targets.toml` with `owner = true`;
- a scanned target that can run commands or write files on the machine running SentiHelx;
- a crash or hang caused by a hostile response.

Findings that SentiHelx reports about *your* targets are not vulnerabilities in SentiHelx.

## Scanning rules

SentiHelx only scans targets listed in `targets.toml` with `owner = true`. Only add targets that you own or have written permission to test.
