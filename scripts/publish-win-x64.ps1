# Size-oriented Windows x64 publish for NetBat.
# Usage: pwsh ./scripts/publish-win-x64.ps1

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root "tauri-app"
$srcTauri = Join-Path $app "src-tauri"
$outDir = Join-Path $root "dist"

Write-Host "Building NetBat Tauri release (no installer bundle)..."
Push-Location $app
try {
    if (-not (Test-Path "node_modules")) {
        npm install
    }
    npx tauri build --no-bundle
    # Native command failures do not trip $ErrorActionPreference; stop before copying a stale exe.
    if ($LASTEXITCODE -ne 0) { throw "tauri build failed (exit code $LASTEXITCODE)" }
} finally {
    Pop-Location
}

Push-Location $srcTauri
try {
    $targetDir = (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).target_directory
} finally {
    Pop-Location
}

$releaseDir = Join-Path $targetDir "release"
$exe = Get-ChildItem -Path $releaseDir -Filter "netbat.exe" -File -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $exe) {
    throw "netbat.exe not found under $releaseDir"
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$dest = Join-Path $outDir "netbat.exe"
try {
    Copy-Item $exe.FullName $dest -Force -ErrorAction Stop
} catch {
    $dest = Join-Path $outDir "netbat.next.exe"
    Copy-Item $exe.FullName $dest -Force
    Write-Warning "netbat.exe is currently running; wrote updated binary to $dest"
}

Write-Host ("Published {0} ({1:N2} MB)" -f $dest, ($exe.Length / 1MB))
