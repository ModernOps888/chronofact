<#
.SYNOPSIS
    One-command installer for Project ChronoFact on Windows (x86_64).
.DESCRIPTION
    Downloads the prebuilt ChronoFact release binary from GitHub Releases,
    strictly verifies its SHA-256 checksum against checksums.txt (fail-closed),
    installs it to %LOCALAPPDATA%\chronofact\bin\chronofact.exe, and adds that
    directory to the current user's PATH.

    Usage:
      $p="$env:TEMP\chronofact-install.ps1"; irm https://github.com/ModernOps888/chronofact/releases/latest/download/install.ps1 -OutFile $p; powershell -ExecutionPolicy Bypass -File $p; Remove-Item $p -Force

    Optional environment overrides:
      $env:CHRONOFACT_VERSION          = "v1.5.2"
      $env:CHRONOFACT_INSTALL_DIR      = "$env:LOCALAPPDATA\chronofact\bin"
      $env:CHRONOFACT_ALLOW_UNVERIFIED = "1"
#>
$ErrorActionPreference = 'Stop'

$Repo = 'ModernOps888/chronofact'
$Artifact = 'chronofact-windows-x86_64.exe'
$InstallDir = if ($env:CHRONOFACT_INSTALL_DIR) { $env:CHRONOFACT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'chronofact\bin' }
$Version = if ($env:CHRONOFACT_VERSION) { $env:CHRONOFACT_VERSION.Trim() } else { '' }
$AllowUnverified = ($env:CHRONOFACT_ALLOW_UNVERIFIED -eq '1')

if ($Version) {
    if (-not $Version.StartsWith('v')) { $Version = "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
    $Label = $Version
} else {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    $Label = 'latest'
}

$BinaryUrl = "$BaseUrl/$Artifact"
$ChecksumsUrl = "$BaseUrl/checksums.txt"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("chronofact-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $TmpBin = Join-Path $TmpDir $Artifact
    $TmpChecksums = Join-Path $TmpDir 'checksums.txt'

    Write-Host "Downloading Project ChronoFact ($Label) for Windows x86_64..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $BinaryUrl -OutFile $TmpBin -UseBasicParsing

    $ChecksumsAvailable = $false
    try {
        Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $TmpChecksums -UseBasicParsing
        $ChecksumsAvailable = $true
    } catch {
        if (-not $AllowUnverified) {
            throw "Refusing unverified install: failed to download checksums.txt for release $Label. Set `$env:CHRONOFACT_ALLOW_UNVERIFIED='1' only if intentionally installing a legacy release without checksums."
        }
        Write-Warning "CHRONOFACT_ALLOW_UNVERIFIED=1 set; proceeding without SHA-256 verification for release $Label."
    }

    if ($ChecksumsAvailable) {
        $ExpectedLine = Get-Content -Path $TmpChecksums | Where-Object { $_ -match ("\s+" + [regex]::Escape($Artifact) + "$") } | Select-Object -First 1
        if (-not $ExpectedLine) {
            throw "Entry for $Artifact was not found in checksums.txt."
        }
        $ExpectedHash = ($ExpectedLine.Trim() -split '\s+')[0].ToLowerInvariant()
        if ($ExpectedHash -notmatch '^[0-9a-f]{64}$') {
            throw "Invalid SHA-256 digest format in checksums.txt for $Artifact."
        }
        $ActualHash = (Get-FileHash -Path $TmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch for $Artifact. Expected $ExpectedHash, got $ActualHash."
        }
        Write-Host "Verified SHA-256 checksum: $ActualHash" -ForegroundColor Green
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $TargetExe = Join-Path $InstallDir 'chronofact.exe'
    Copy-Item -Path $TmpBin -Destination $TargetExe -Force

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $UserPath) { $UserPath = '' }
    $PathEntries = $UserPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' }
    $AlreadyInPath = $PathEntries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }
    if (-not $AlreadyInPath) {
        $NewUserPath = if ($UserPath.TrimEnd(';')) { "$($UserPath.TrimEnd(';'));$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
        $env:Path = "$InstallDir;$env:Path"
        Write-Host "Added $InstallDir to your user PATH." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "Project ChronoFact installed successfully: $TargetExe" -ForegroundColor Green
    Write-Host "Verify self-audit: chronofact audit"
    Write-Host "Run MCP server:    chronofact mcp"
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
