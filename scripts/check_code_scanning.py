#!/usr/bin/env python3
"""Checks that every result of a SentiHelx SARIF became an open Code Scanning alert on this ref.

Run in GitHub Actions after github/codeql-action/upload-sarif (wait-for-processing: true).
Needs GH_TOKEN with security-events: read, GITHUB_REPOSITORY and GITHUB_REF from the runner.

Usage:
    python3 -I scripts/check_code_scanning.py sentihelx.sarif
"""
import json
import os
import sys
import urllib.parse
import urllib.request

CATEGORY = "sentihelx-demo"  # the upload step's category; other uploads on this ref are not checked


def fetch_alerts(repo: str, ref: str, token: str) -> list:
    query = urllib.parse.urlencode({"ref": ref, "tool_name": "sentihelx", "state": "open", "per_page": 100})
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/code-scanning/alerts?{query}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main() -> int:
    sarif = json.load(open(sys.argv[1], encoding="utf-8"))
    expected = {r["ruleId"]: (r["level"], r["properties"]["severity"]) for r in sarif["runs"][0]["results"]}
    if not expected:
        print("the SARIF has no results: the demo target should produce findings")
        return 1
    alerts = fetch_alerts(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REF"], os.environ["GH_TOKEN"])
    alerts = [a for a in alerts if a["most_recent_instance"].get("category") == CATEGORY]
    by_rule = {a["rule"]["id"]: a for a in alerts}
    errors = []
    for rule_id, (level, severity) in sorted(expected.items()):
        a = by_rule.get(rule_id)
        if a is None:
            errors.append(f"{rule_id}: no open alert")
            continue
        rule, inst = a["rule"], a["most_recent_instance"]
        print(
            f"{rule_id}: severity={rule.get('severity')} security_severity={rule.get('security_severity_level')} "
            f"location={inst.get('location')} message={inst.get('message', {}).get('text', '')[:80]!r}"
        )
        if rule.get("severity") != level:
            errors.append(f"{rule_id}: alert severity {rule.get('severity')!r}, SARIF level {level!r}")
        if rule.get("security_severity_level") != severity:
            errors.append(f"{rule_id}: alert security severity {rule.get('security_severity_level')!r}, SentiHelx {severity!r}")
        if not inst.get("location", {}).get("path"):
            errors.append(f"{rule_id}: alert without a location")
    extra = sorted(set(by_rule) - set(expected))
    if extra:
        errors.append(f"alerts with no result in this SARIF: {extra}")
    print(f"{len(expected)} results, {len(alerts)} open alerts, {len(errors)} problems")
    for e in errors:
        print("problem:", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
