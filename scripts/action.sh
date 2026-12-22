#!/usr/bin/env bash
# The body of action.yml: download a SentiHelx release, verify it, run one scan.
# Reads INPUT_* and ACTION_TOKEN, plus RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP, GITHUB_OUTPUT and GITHUB_STEP_SUMMARY.
set -euo pipefail

die() { echo "::error::$1"; exit 1; }

# The token is only for `gh attestation verify`; the scanner never sees it.
token=${ACTION_TOKEN:-}
unset ACTION_TOKEN

version=${INPUT_VERSION#v}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version must look like 0.5.0"
# A value starting with "-" would be read as a flag, and some flags run commands.
[[ $INPUT_URL =~ ^[Hh][Tt][Tt][Pp][Ss]?:// ]] || die "url must start with http:// or https://"
case $INPUT_FORMAT in
  md | json | sarif) ;;
  *) die "format must be md, json or sarif" ;;
esac
pinned=$(printf %s "${INPUT_SHA256:-}" | tr 'A-F' 'a-f')
[[ -z $pinned || $pinned =~ ^[0-9a-f]{64}$ ]] || die "sha256 must be 64 hex characters"
[[ -f $INPUT_TARGETS ]] || die "targets file not found. Commit a targets.toml that lists the url with owner = true (check out the repository first). The action never writes it: a person authorizes a target."

case "$RUNNER_OS-$RUNNER_ARCH" in
  Linux-X64) target=x86_64-unknown-linux-gnu ext=tar.gz ;;
  macOS-ARM64) target=aarch64-apple-darwin ext=tar.gz ;;
  macOS-X64) target=x86_64-apple-darwin ext=tar.gz ;;
  Windows-X64) target=x86_64-pc-windows-msvc ext=zip ;;
  *) die "SentiHelx has no release binary for $RUNNER_OS $RUNNER_ARCH" ;;
esac

name="sentihelx-v$version-$target"
archive="$name.$ext"
base="https://github.com/helx-systems/SentiHelx/releases/download/v$version"
workspace=$PWD
dl=$(cd "$RUNNER_TEMP" && mktemp -d "$PWD/sentihelx.XXXXXX")
cd "$dl"
fetch() { curl -fsSL --proto '=https' --retry 3 -o "$1" "$base/$1" || die "could not download $1 of v$version"; }
fetch "$archive"
if [[ -n $pinned ]]; then
  want=$pinned
else
  fetch "$archive.sha256"
  want=$(tr -d '\r' < "$archive.sha256" | cut -d' ' -f1)
fi
if command -v sha256sum > /dev/null; then got=$(sha256sum "$archive"); else got=$(shasum -a 256 "$archive"); fi
got=${got%% *}
[[ $got == "$want" ]] || die "sha256 mismatch for $archive: expected $want, got $got"

# Releases from 0.5.1 on carry a build attestation; unlike the .sha256, replacing the asset does not replace it.
IFS=. read -r major minor patch <<< "$version"
if ((10#$major > 0 || 10#$minor > 5 || (10#$minor == 5 && 10#$patch >= 1))); then
  GH_TOKEN=$token gh attestation verify "$archive" \
    --repo helx-systems/SentiHelx \
    --signer-workflow helx-systems/SentiHelx/.github/workflows/release.yml \
    --source-ref "refs/tags/v$version" || die "attestation verification failed for $archive"
fi

# Windows runners have no unzip in bash, and only the system tar reads a zip.
if [[ $ext == zip ]]; then "$SYSTEMROOT/System32/tar.exe" -xf "$archive"; else tar -xzf "$archive"; fi
bin="$dl/$name/sentihelx"
cd "$workspace"

report="sentihelx-report.$INPUT_FORMAT"
[[ ! ${INPUT_BASELINE:-} -ef $report ]] || die "baseline is $report, the file this action writes: commit the baseline under another name"
# A report left by an earlier step must not pass for this run's.
rm -f -- "$report"
args=(scan "$INPUT_URL" --yes "--targets=$INPUT_TARGETS" "--format=$INPUT_FORMAT" "--report=$report")
[[ -z ${INPUT_FAIL_ON:-} ]] || args+=("--fail-on=$INPUT_FAIL_ON")
[[ -z ${INPUT_BASELINE:-} ]] || args+=("--baseline=$INPUT_BASELINE")

# The log can quote the target: no line of it may act as a workflow command.
stop="stop-$RANDOM$RANDOM$RANDOM"
echo "::stop-commands::$stop"
rc=0
"$bin" "${args[@]}" 2>&1 | tee "$dl/scan.log" || rc=${PIPESTATUS[0]}
echo "::$stop::"

echo "exit-code=$rc" >> "$GITHUB_OUTPUT"
[[ ! -f $report ]] || echo "report=$report" >> "$GITHUB_OUTPUT"

# Untrusted text goes into the summary escaped inside <pre>, so it cannot become Markdown or HTML.
{
  echo "### SentiHelx $version: exit $rc"
  echo "<pre>"
  tr -d '\000-\010\013-\037\177' < "$dl/scan.log" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
  echo "</pre>"
} >> "$GITHUB_STEP_SUMMARY"

exit "$rc"
