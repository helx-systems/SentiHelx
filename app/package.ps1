# Builds the installer for Windows, app/target/release/bundle/nsis/*-setup.exe.
# The scanner has to be in app/binaries already: see README.md.
$ErrorActionPreference = 'Stop'
$version, $sha256 = '2.13.1', 'b4ecddd30c3150e0c9ca829a2b65d8c56e03adfb94bb9bb2437cafb2c0b32f3c'
$tool = "$PSScriptRoot/target/tauri-cli-$version"
if (-not (Test-Path "$tool.zip")) {
  New-Item -ItemType Directory -Force "$PSScriptRoot/target" | Out-Null
  Invoke-WebRequest "https://github.com/tauri-apps/tauri/releases/download/tauri-cli-v$version/cargo-tauri-x86_64-pc-windows-msvc.zip" -OutFile "$tool.zip"
}
if ((Get-FileHash "$tool.zip").Hash -ne $sha256) {
  Remove-Item "$tool.zip"
  throw "what was downloaded is not the Tauri CLI $version"
}
Expand-Archive "$tool.zip" $tool -Force

Push-Location $PSScriptRoot
try {
  if (Test-Path target/release/bundle) { Remove-Item target/release/bundle -Recurse }
  python -I ../scripts/licenses.py target/LICENSES-THIRD-PARTY.txt
  if ($LASTEXITCODE) { throw 'the licences of third parties were not written (it needs Python)' }
  & "$tool/cargo-tauri.exe" build --ci --config tauri.package.json -- --locked
  if ($LASTEXITCODE) { throw 'the installer was not built' }
  # The CLI checks the hash of NSIS, but not who made this one, which goes inside.
  $webview = Get-AuthenticodeSignature "$env:LOCALAPPDATA/tauri/MicrosoftEdgeWebview2Setup.exe"
  if ($webview.Status -ne 'Valid' -or $webview.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
    Remove-Item target/release/bundle -Recurse
    throw 'the WebView2 installer is not signed by Microsoft'
  }
  foreach ($exe in 'target/release/sentihelx-app.exe', 'target/release/sentihelx.exe') {
    # A clean Windows does not have it.
    if ([IO.File]::ReadAllText("$PWD/$exe", [Text.Encoding]::GetEncoding(28591)) -match 'VCRUNTIME140') { throw "$exe needs the Visual C++ runtime" }
  }
} finally { Pop-Location }
