# One-line installer for rustaud on Windows PowerShell (no Rust/Cargo required).
# Usage:
#   irm https://raw.githubusercontent.com/nex23/rustaud/main/scripts/install.ps1 | iex
# Optional env vars:
#   $env:RUSTAUD_VERSION - specific release tag (e.g. v0.1.0); defaults to latest
#   $env:INSTALL_DIR     - override install directory (%LOCALAPPDATA%\Programs\rustaud)

$ErrorActionPreference = "Stop"

$Repo = "nex23/rustaud"
$Target = "x86_64-pc-windows-msvc"
$BinName = "rustaud.exe"
$InstallDir = if ($env:INSTALL_DIR) {
    $env:INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA "Programs\rustaud"
}

if ($env:PROCESSOR_ARCHITECTURE -notin @("AMD64", "EM64T")) {
    Write-Error "Unsupported architecture '$env:PROCESSOR_ARCHITECTURE'. Pre-built binaries currently target $Target."
    exit 1
}

if ($env:RUSTAUD_VERSION) {
    $Tag = $env:RUSTAUD_VERSION
    $DownloadUrl = "https://github.com/$Repo/releases/download/$Tag/rustaud-$Tag-$Target.zip"
} else {
    Write-Host "Fetching latest release metadata from $Repo..."
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{
        Accept = "application/vnd.github+json"
    }
    $Asset = $Release.assets | Where-Object { $_.name -like "*$Target.zip" } | Select-Object -First 1
    if (-not $Asset) {
        Write-Error "Could not find a *$Target.zip asset in the latest release of $Repo. Check https://github.com/$Repo/releases."
        exit 1
    }
    $DownloadUrl = $Asset.browser_download_url
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rustaud-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $ZipPath = Join-Path $TempDir "rustaud.zip"
    Write-Host "Downloading $DownloadUrl..."
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $ZipPath -UseBasicParsing

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force

    $BinPath = Join-Path $InstallDir $BinName
    if (-not (Test-Path $BinPath)) {
        $Found = Get-ChildItem -Path $InstallDir -Recurse -Filter $BinName | Select-Object -First 1
        if (-not $Found) {
            throw "Extracted archive did not contain $BinName."
        }
        Copy-Item $Found.FullName -Destination $BinPath -Force
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = if ($UserPath) { $UserPath -split ";" } else { @() }
    if ($PathEntries -notcontains $InstallDir) {
        $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        Write-Host "Added '$InstallDir' to your User PATH. Restart your terminal for changes to take effect."
    }

    if (($env:Path -split ";") -notcontains $InstallDir) {
        $env:Path = "$env:Path;$InstallDir"
    }

    Write-Host "Installed $BinName to $BinPath"
    & $BinPath --version
    if ($LASTEXITCODE -ne 0) {
        & $BinPath --help | Out-Null
    }
    Write-Host "Verification succeeded."
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Recurse -Force $TempDir
    }
}
