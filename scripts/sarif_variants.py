#!/usr/bin/env python3
"""Temporary (#27 experiment): writes location variants of a SARIF to find what Code Scanning accepts."""
import copy
import json
import sys

src = json.load(open(sys.argv[1], encoding="utf-8"))


def variant(name, fix_result, fix_run=None):
    s = copy.deepcopy(src)
    run = s["runs"][0]
    for r in run["results"]:
        url = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        fix_result(r, url)
    if fix_run:
        fix_run(run)
    json.dump(s, open(f"v-{name}.sarif", "w", encoding="utf-8"))


def base_id(r, url):
    r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": "target", "uriBaseId": "TARGET"}}}]


variant("baseid", base_id, lambda run: run.update(originalUriBaseIds={"TARGET": {"uri": "http://127.0.0.1:3917/"}}))
variant("relative", lambda r, url: r.update(locations=[{"physicalLocation": {"artifactLocation": {"uri": "targets.toml"}}}]))
variant("logical", lambda r, url: r.update(locations=[{"logicalLocations": [{"fullyQualifiedName": url, "kind": "resource"}]}]))
variant("none", lambda r, url: r.pop("locations"))
