"""Writes the licences of everything that goes inside the binaries: python -I scripts/licenses.py <output file>

One file for every download: the crates of the scanner on any system, those of the app on Windows, the fonts
of the report viewer and what the installer carries.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAMES = re.compile(r"(licen[sc]e|copying|notice|copyright|unlicense)", re.I)
HEAD = """Third-party software in SentiHelx

SentiHelx itself is under MIT or Apache-2.0, at your option: see LICENSE-MIT and LICENSE-APACHE.
The source of each crate below, MPL-2.0 ones included, is at https://crates.io/crates/<name>/<version>.

Also inside:
- The Rust standard library, Copyright (c) The Rust Project contributors, MIT or Apache-2.0: https://github.com/rust-lang/rust
- In the installer for Windows: NSIS, Copyright (C) 1999-2025 Contributors, zlib/libpng licence
  (https://nsis.sourceforge.io/License), nsis-tauri-utils, MIT or Apache-2.0
  (https://github.com/tauri-apps/nsis-tauri-utils), and the WebView2 installer of Microsoft, unchanged.
"""


def cargo(*args):
    return subprocess.run(["cargo", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def crates(manifest, target):
    """The crates linked into the program, without those that only run while it compiles."""
    flags = ("--manifest-path", manifest, "--locked")
    tree = cargo("tree", *flags, "-e", "normal,no-proc-macro", "--target", target, "--prefix", "none", "-f", "{p}")
    linked = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
    for p in json.loads(cargo("metadata", *flags, "--format-version", "1"))["packages"]:
        if p["source"] and (p["name"], "v" + p["version"]) in linked:
            yield p


def main(out):
    packages = {p["id"]: p for args in (("Cargo.toml", "all"), ("app/Cargo.toml", "x86_64-pc-windows-msvc")) for p in crates(*args)}
    by_text, bare = {}, []
    for p in sorted(packages.values(), key=lambda p: (p["name"], p["version"])):
        folder = pathlib.Path(p["manifest_path"]).parent
        name = f"{p['name']} {p['version']} ({p['license'] or 'see its text'})"
        files = {f for f in folder.iterdir() if f.is_file() and NAMES.match(f.name)}
        if p["license_file"]:
            files.add(folder / p["license_file"])
        texts = {f.read_text("utf-8", "replace").strip() for f in files}
        for text in texts:
            by_text.setdefault(text, []).append(name)
        if not texts:
            bare.append(f"{name}, by {', '.join(p['authors']) or 'its authors'}: {p['repository']}")
    if len(packages) < 100:
        sys.exit(f"only {len(packages)} crates found")
    parts = [HEAD, (ROOT / "tools/font-licenses.txt").read_text("utf-8")]
    parts.append("These crates carry no text of their own. The texts of their licences are below, with other crates:\n\n" + "\n".join(bare))
    parts += ["\n".join(names) + "\n\n" + text for text, names in sorted(by_text.items(), key=lambda i: (i[1], i[0]))]
    pathlib.Path(out).write_text(("\n\n" + "=" * 80 + "\n\n").join(p.strip() for p in parts) + "\n", "utf-8", newline="\n")
    print(f"{out}: {len(packages)} crates, {len(by_text)} texts, {len(bare)} without one")


main(sys.argv[1])
