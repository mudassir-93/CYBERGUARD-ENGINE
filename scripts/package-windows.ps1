[CmdletBinding()]
param(
    [string]$BuildDirectory = "build-package",
    [string]$OutputDirectory = "dist",
    [ValidateSet("Release", "RelWithDebInfo")]
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$PreviousLocation = Get-Location

if ($env:OS -ne "Windows_NT") {
    throw "The portable Windows package script must run on Windows."
}

$RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BuildPath = if ([System.IO.Path]::IsPathRooted($BuildDirectory)) {
    $BuildDirectory
} else {
    Join-Path $RepositoryRoot $BuildDirectory
}
$OutputPath = if ([System.IO.Path]::IsPathRooted($OutputDirectory)) {
    $OutputDirectory
} else {
    Join-Path $RepositoryRoot $OutputDirectory
}
$BuildPath = [System.IO.Path]::GetFullPath($BuildPath)
$OutputPath = [System.IO.Path]::GetFullPath($OutputPath)
$StagePath = Join-Path ([System.IO.Path]::GetTempPath()) ("cyberguard-package-" + [guid]::NewGuid().ToString("N"))
$ArchiveName = "CyberGuard-0.1.0-Windows-x64.zip"
$ArchivePath = Join-Path $OutputPath $ArchiveName

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Description
    )
    Write-Host ""
    Write-Host "==> $Description" -ForegroundColor Cyan
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE."
    }
}

try {
    Set-Location $RepositoryRoot
    foreach ($tool in @("cmake", "python")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "Required tool '$tool' was not found on PATH."
        }
    }

    New-Item -ItemType Directory -Force -Path $BuildPath | Out-Null
    New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
    if (Test-Path -LiteralPath $ArchivePath) {
        throw "Package already exists at '$ArchivePath'. Choose another output directory or move the old package first."
    }

    Invoke-CheckedCommand -Executable "cmake" -Arguments @(
        "-S", ".", "-B", $BuildPath, "-DCYBERGUARD_BUILD_TESTS=OFF"
    ) -Description "Configure production simulator build"
    Invoke-CheckedCommand -Executable "cmake" -Arguments @(
        "--build", $BuildPath, "--config", $Configuration, "--parallel"
    ) -Description "Build native CyberGuard simulator"

    $binaryCandidates = @(
        (Join-Path $BuildPath "CyberGuard.exe"),
        (Join-Path $BuildPath (Join-Path $Configuration "CyberGuard.exe")),
        (Join-Path $BuildPath (Join-Path "bin" "CyberGuard.exe"))
    )
    $binary = $binaryCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $binary) {
        throw "CMake completed but CyberGuard.exe was not found in the expected build locations."
    }

    New-Item -ItemType Directory -Force -Path $StagePath | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StagePath "backend") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StagePath "build") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StagePath "docs") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $StagePath "examples") | Out-Null

    Get-ChildItem -Path (Join-Path $RepositoryRoot "backend") -Filter "*.py" -File |
        Copy-Item -Destination (Join-Path $StagePath "backend")
    Copy-Item -LiteralPath $binary -Destination (Join-Path $StagePath "build/CyberGuard.exe")
    foreach ($file in @("README.md", "index.html", "app.js", "dashboard.css",
                         "requirements-live.txt", "requirements-ml.txt")) {
        Copy-Item -LiteralPath (Join-Path $RepositoryRoot $file) -Destination $StagePath
    }
    Copy-Item -Path (Join-Path $RepositoryRoot "docs/*") -Destination (Join-Path $StagePath "docs") -Recurse
    Copy-Item -Path (Join-Path $RepositoryRoot "examples/*") -Destination (Join-Path $StagePath "examples") -Recurse

    @(
        "@echo off",
        "setlocal",
        "cd /d ""%~dp0""",
        "python backend\cli.py dashboard",
        "endlocal"
    ) | Set-Content -LiteralPath (Join-Path $StagePath "Run-Dashboard.bat") -Encoding ASCII

    @(
        "@echo off",
        "setlocal",
        "cd /d ""%~dp0""",
        "python backend\cli.py simulate",
        "pause",
        "endlocal"
    ) | Set-Content -LiteralPath (Join-Path $StagePath "Run-Simulation.bat") -Encoding ASCII

    @(
        "@echo off",
        "setlocal",
        "cd /d ""%~dp0""",
        "python backend\cli.py doctor",
        "pause",
        "endlocal"
    ) | Set-Content -LiteralPath (Join-Path $StagePath "Check-Setup.bat") -Encoding ASCII

    @(
        "# CyberGuard portable Windows evaluation build",
        "",
        "Requirements: Windows 10/11 x64 and Python 3.10+. A compatible Microsoft Visual C++ runtime may be required by the native executable.",
        "",
        "1. Extract this ZIP to a writable folder.",
        "2. Run Check-Setup.bat.",
        "3. Run Run-Dashboard.bat and open the local URL printed in the terminal.",
        "4. Run Run-Simulation.bat to execute the bundled native simulator and import its detections into the local SQLite workspace.",
        "",
        "The dashboard binds to 127.0.0.1 only. It does not provide remote access, user accounts, automatic blocking, or production network protection.",
        "",
        "Optional passive capture requires Scapy, Npcap, and suitable Windows permissions. Install with: python -m pip install -r requirements-live.txt",
        "Optional model evaluation requires: python -m pip install -r requirements-ml.txt",
        "The local AI analyst requires a separately installed Ollama service and a configured local model.",
        "",
        "This is an evaluation package, not a signed installer or public release. The repository has no selected software license yet; do not redistribute it as an open-source product until the owner selects and adds a license."
    ) | Set-Content -LiteralPath (Join-Path $StagePath "PORTABLE-README.md") -Encoding UTF8

    Compress-Archive -Path (Join-Path $StagePath "*") -DestinationPath $ArchivePath -CompressionLevel Optimal
    if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        throw "Package archive was not created."
    }
    Write-Host ""
    Write-Host "Portable package created: $ArchivePath" -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $StagePath) {
        Remove-Item -LiteralPath $StagePath -Recurse -Force -ErrorAction SilentlyContinue
    }
    Set-Location $PreviousLocation
}
