$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

$CargoToml = Get-Content (Join-Path $RootDir "Cargo.toml") -Raw
if ($CargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
    $Version = $Matches[1]
} else {
    $Version = "0.8.3"
}
Write-Host "==> [1/2] Building unified all-in-one Windows x64 ApusDesk.exe..."
cargo build --release -p zerotwo-controller-gui

$ReleaseRoot = Join-Path $RootDir "release"
$StageDir = Join-Path $ReleaseRoot "windows-x64"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

$ExeDest = Join-Path $StageDir "ApusDesk.exe"
Copy-Item "target\release\apusdesk-gui.exe" $ExeDest
Copy-Item "target\release\apusdesk-gui.exe" (Join-Path $ReleaseRoot "ApusDesk.exe")

$ZipOut = Join-Path $ReleaseRoot "ApusDesk-$Version-windows-x64.zip"
if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
Write-Host "==> [2/2] Creating single-app archive $ZipOut ..."
Compress-Archive -Path $ExeDest -DestinationPath $ZipOut -Force
Write-Host "==> Windows unified packaging complete: $ZipOut & release\ApusDesk.exe"
