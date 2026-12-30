[CmdletBinding()]
param(
    [string[]]$AdditionalRepoPaths = @(),
    [int]$MaxLogSizeMB = 10
)

# ChronoFact Workspace Maintenance Utility
# Reclaims Rust target/debug compiler cache, leftover *.old* rotated binaries,
# and oversized local *.log files without disturbing active release/bin daemons.

$ErrorActionPreference = 'Continue'
$baseDir = Split-Path -Parent $PSScriptRoot

function Clean-CargoWorkspace {
    param([string]$RepoPath)
    if (-not $RepoPath -or -not (Test-Path $RepoPath)) { return }
    $manifest = Join-Path $RepoPath 'Cargo.toml'
    if (-not (Test-Path $manifest)) { return }

    $debugDir = Join-Path $RepoPath 'target\debug'
    $beforeBytes = 0
    if (Test-Path $debugDir) {
        $beforeBytes = (Get-ChildItem $debugDir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    }

    if ($beforeBytes -gt 0) {
        Write-Host ("Cleaning dev build artifacts in {0} ({1} GiB)..." -f $RepoPath, [math]::Round($beforeBytes / 1GB, 2)) -ForegroundColor Cyan
        cargo clean --manifest-path $manifest --profile dev
    }

    foreach ($sub in @('bin', 'target\release')) {
        $dir = Join-Path $RepoPath $sub
        if (Test-Path $dir) {
            Get-ChildItem (Join-Path $dir '*.old*') -File -ErrorAction SilentlyContinue |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }

    $maxBytes = $MaxLogSizeMB * 1MB
    Get-ChildItem $RepoPath -Filter '*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt $maxBytes } | ForEach-Object {
        $tail = Get-Content $_.FullName -Tail 1000 -ErrorAction SilentlyContinue
        Set-Content -Path $_.FullName -Value $tail -Encoding UTF8 -ErrorAction SilentlyContinue
    }
}

Clean-CargoWorkspace -RepoPath $baseDir

foreach ($extra in $AdditionalRepoPaths) {
    if ($extra -and ($extra -ne $baseDir)) {
        Clean-CargoWorkspace -RepoPath $extra
    }
}

Write-Host "[OK] Workspace build-cache cleanup complete." -ForegroundColor Green
