# Installs, uses, updates and uninstalls the app, as a person does, on a machine to throw away: it writes in the profile
# of the user and sets a policy for WebView2. Usage: app/test/installer.ps1 <setup.exe> <version>
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'This is for a CI machine: it would change the SentiHelx you have installed.' }

$dir = "$env:LOCALAPPDATA\SentiHelx"
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SentiHelx'
$data = "$env:APPDATA\com.helx-systems.sentihelx", "$env:LOCALAPPDATA\com.helx-systems.sentihelx"
$links = "$([Environment]::GetFolderPath('Programs'))\SentiHelx.lnk", "$([Environment]::GetFolderPath('Desktop'))\SentiHelx.lnk"
function Assert($ok, $what) { if (-not $ok) { throw "FAIL $what" }; "ok   $what" }
function Wait-Until($what, $test) {
  for ($i = 0; $i -lt 150; $i++) { if (& $test) { return "ok   $what" }; Start-Sleep -Milliseconds 200 }
  throw "FAIL waited too long: $what"
}
function Install { (Start-Process $Setup '/S' -Wait -PassThru).ExitCode }
# The uninstaller goes on from a copy of itself, so its exit says nothing.
function Uninstall($more, $also) {
  Start-Process "$dir\uninstall.exe" "/S $more"
  Wait-Until "gone: the program, its entry in Windows, its shortcuts $also" { -not (@($dir, $key) + $links + $also | Where-Object { $_ -and (Test-Path $_) }) }
}

foreach ($old in @($dir, $key) + $data) { Assert (-not (Test-Path $old)) "nothing there before: $old" }

Assert ((Install) -eq 0) 'it installs'
Assert ((Get-ItemProperty $key).DisplayVersion -eq $Version) "Windows lists the version $Version"
foreach ($link in $links) { Assert (Test-Path $link) "shortcut: $link" }
foreach ($file in 'LICENSE-MIT', 'LICENSE-APACHE', 'LICENSES-THIRD-PARTY.txt') { Assert (Test-Path "$dir\$file") $file }
Assert ("$(& "$dir\sentihelx.exe" --version)" -eq "sentihelx $Version") 'the scanner inside has the same version'

# The runner is an administrator, and there WebView2 takes the debugging port from a machine policy only.
$policy = New-Item -Force HKLM:/SOFTWARE/Policies/Microsoft/Edge/WebView2/AdditionalBrowserArguments
$policy | New-ItemProperty -Name sentihelx-app.exe -Value '--remote-debugging-port=0' | Out-Null
node "$PSScriptRoot/e2e.mjs" "$dir\sentihelx-app.exe"
Assert ($LASTEXITCODE -eq 0) 'the installed app works'

$app = Start-Process "$dir\sentihelx-app.exe" -PassThru
Wait-Until 'the app opens from the installed folder' { $app.Refresh(); $app.MainWindowHandle -ne 0 }
Set-Content "$($data[0])\targets.toml" '# mine'
Assert ((Install) -eq 0) 'it installs over the open app'
Assert ($app.WaitForExit(5000)) 'the open app was closed'
Assert ("$(& "$dir\sentihelx.exe" --version)" -eq "sentihelx $Version") 'the scanner is there after the update'

Uninstall
Assert ("$(Get-Content "$($data[0])\targets.toml")" -eq '# mine') 'the list of sites stays'
Assert ((Install) -eq 0) 'it installs again'
Uninstall '/DELETEAPPDATA' ($data + 'HKCU:\Software\helx-systems')
