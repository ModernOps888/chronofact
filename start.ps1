[CmdletBinding()]
param(
    [switch]$Quiet
)

# ChronoFact Launcher
# Starts the high-performance Rust Epistemic Backend on :3030 and React Cockpit on :5173

if (-not $Quiet) {
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host " 🚀 Starting ChronoFact Epistemic Backbone & Cockpit" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan
}

$baseDir = if ($PSScriptRoot) { $PSScriptRoot } else { "." }

# Resolve the best release binary
$binDir = Join-Path $baseDir "bin"
$binPath = Join-Path $binDir "chronofact.exe"
$targetBin = Join-Path $baseDir "target\release\chronofact.exe"

if (-not (Test-Path $binDir)) {
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
}

if (Test-Path $targetBin) {
    Get-ChildItem (Join-Path $baseDir "target\release\*.old*") -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    $needsCopy = (-not (Test-Path $binPath)) -or ((Get-FileHash $targetBin).Hash -ne (Get-FileHash $binPath).Hash)
    if ($needsCopy) {
        try {
            if (Test-Path $binPath) {
                Get-ChildItem "$binDir\*.old*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
                $oldPath = "$binPath.old.$([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())"
                Move-Item -Path $binPath -Destination $oldPath -Force -ErrorAction SilentlyContinue
            }
            Copy-Item $targetBin $binPath -Force -ErrorAction SilentlyContinue
            Get-ChildItem "$binDir\*.old*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        } catch {}
    }
} elseif (-not (Test-Path $binPath)) {
    if (-not $Quiet) { Write-Host "Release binary not found. Compiling now..." -ForegroundColor Yellow }
    cargo build --release --manifest-path (Join-Path $baseDir "Cargo.toml")
    try {
        Copy-Item $targetBin $binPath -Force -ErrorAction SilentlyContinue
    } catch {}
}

# Execute from bin\chronofact.exe first so target\release\chronofact.exe is never file-locked during cargo clean or cargo build --release
$exeToRun = if (Test-Path $binPath) { $binPath } elseif (Test-Path $targetBin) { $targetBin } else { "chronofact.exe" }

# Start Rust Backend on 3030 if not already running (explicitly enable :5173 Vite dev Origin for local Cockpit launcher)
$env:CHRONOFACT_ALLOW_VITE_DEV = "1"
$port3030 = Get-NetTCPConnection -LocalPort 3030 -State Listen -ErrorAction SilentlyContinue
if (-not $port3030) {
    if (-not $Quiet) { Write-Host "`n[1/2] Launching Rust Epistemic Engine on http://127.0.0.1:3030 ..." -ForegroundColor Green }
    $windowStyle = if ($Quiet) { "Hidden" } else { "Minimized" }
    Start-Process -FilePath $exeToRun -ArgumentList "serve", "--port", "3030" -WorkingDirectory $baseDir -WindowStyle $windowStyle
    Start-Sleep -Seconds 1
} else {
    if (-not $Quiet) { Write-Host "`n[1/2] Rust Epistemic Engine already listening on http://127.0.0.1:3030" -ForegroundColor Green }
}

# Start React Frontend Cockpit on 5173
$port5173 = Get-NetTCPConnection -LocalPort 5173 -State Listen -ErrorAction SilentlyContinue
if (-not $port5173) {
    if (-not $Quiet) { Write-Host "[2/2] Launching React / TypeScript Cockpit on http://localhost:5173 ..." -ForegroundColor Green }
    $frontWindowStyle = if ($Quiet) { "Hidden" } else { "Minimized" }
    $frontDir = Join-Path $baseDir "frontend"
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile", "-Command", "Set-Location '$frontDir'; npm run dev" -WindowStyle $frontWindowStyle
    Start-Sleep -Seconds 2
} else {
    if (-not $Quiet) { Write-Host "[2/2] React / TypeScript Cockpit already active on http://localhost:5173" -ForegroundColor Green }
}

# Launch browser if not running in background boot mode
if (-not $Quiet) {
    Start-Process "http://localhost:5173"
    Write-Host "`n[ACTIVE] ChronoFact Cockpit is open at http://localhost:5173" -ForegroundColor Cyan
    Write-Host "To stop services at any time, run: .\stop.bat`n" -ForegroundColor Yellow
}
