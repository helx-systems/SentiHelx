#!/usr/bin/env python3
"""Temporary (#27 experiment): writes location variants of a SARIF to find what Code Scanning accepts."""
import copy
import json
import sys

src = json.load(open(sys.argv[1], encoding="utf-8"))
SEV = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def variant(name, rel, sev=False):
    s = copy.deepcopy(src)
    run = s["runs"][0]
    for r in run["results"]:
        r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": rel, "uriBaseId": "TARGET"}}}]
    run["originalUriBaseIds"] = {"TARGET": {"uri": "http://127.0.0.1:3917/"}}
    if sev:
        sev_of = {r["ruleId"]: r["properties"]["severity"] for r in run["results"]}
        for rule in run["tool"]["driver"]["rules"]:
            props = rule.setdefault("properties", {})
            props["tags"] = props.get("tags", []) + ["security"]
            if rule["id"] in sev_of:
                props["security-severity"] = SEV[sev_of[rule["id"]]]
    json.dump(s, open(f"v-{name}.sarif", "w", encoding="utf-8"))


variant("empty", "")
variant("dot", ".")
variant("sev", "", sev=True)
