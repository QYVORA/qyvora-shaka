#!/usr/bin/env pwsh
#
# SHAKA CLI — QYVORA installer for Windows
#
# This file is GENERATED from qyvora-dist/installer.ps1.template.
# Do not edit it by hand: change the template + qyvora-dist/tools.def, then run
#   qyvora-dist/generate.sh
#
# Windows-specific behaviour worth knowing:
#   * PATH is managed with [Environment]::SetEnvironmentVariable using the
#     User scope. No Unix shell syntax is ever written to a Windows config.
#   * Architecture is read from the OS itself (PROCESSOR_ARCHITECTURE and the
#     real PROCESSOR_ARCHITEW6432 override for x64 emulation on ARM64), not
#     from `uname`, which does not exist here.
#   * Artifacts are verified by SHA-256, then executed before and after the
#     install; a binary that will not start is never left on disk.

#Requires -Version 5.1
[CmdletBinding()]
param(
    [string] $Prefix = '',
    [string] $Version = '',
    [switch] $Uninstall,
    [switch] $FromSource
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# === TOOL METADATA — generated from qyvora-dist/tools.def ===
$Tool       = 'shaka'
$ToolTitle  = 'SHAKA'
$Repo       = 'QYVORA/qyvora-shaka'
$MainPkg    = './cmd/shaka'
$VersionPkg = 'github.com/QYVORA/qyvora-shaka/internal/version'
$Android    = 'source-only'
$SourceBuild = '1'
$MinGo      = '1.26'
$IconAsset  = 'shaka.png'
$IcoAsset   = 'shaka.ico'
$AppComment = 'Active Directory and identity attack analysis'
# The OS/architecture tokens this tool actually publishes prebuilt archives
# for. A tool that cannot cross-compile (linux-only transports, or cgo that
# must link on the release runner) declares a subset here, so this installer
# never advertises an asset the release does not contain. Windows is the only
# OS this script targets.
$SupportedOs      = 'linux macos windows'
$SupportedMachines = 'amd64 arm64'
# === end metadata ===

$InstallerVersion = '2'
$ExitOk = 0; $ExitFatal = 1; $ExitUnsupported = 2; $ExitVerify = 3

function Write-Ok    { param([string]$m) Write-Host "  [OK] $m" -ForegroundColor Green }
function Write-Info  { param([string]$m) Write-Host "  [..] $m" -ForegroundColor Cyan }
function Write-Warn  { param([string]$m) Write-Host "  [!] $m" -ForegroundColor Yellow }
function Write-Err   { param([string]$m) Write-Host "  [FAIL] $m" -ForegroundColor Red }
function Write-Note  { param([string]$m) Write-Host "  [INFO] $m" -ForegroundColor DarkGray }

function Stop-With {
    param([int]$Code, [string]$Message)
    Write-Err $Message
    exit $Code
}

function Get-ToolTarget {
    # Real OS architecture, not the emulated one. PROCESSOR_ARCHITEW6432 is
    # what a 32-bit or x64 process sees when it runs under ARM64 emulation.
    $native = $env:PROCESSOR_ARCHITEW6432
    if (-not $native) { $native = $env:PROCESSOR_ARCHITECTURE }
    switch ("$native") {
        'AMD64' { return 'amd64' }
        'ARM64' { return 'arm64' }
        'x86'   { return 'i386' }
        default { return 'unsupported' }
    }
}

function Get-InstallDir {
    if ($Prefix) { return $Prefix }
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    return (Join-Path $local 'QYVORA\bin')
}

function Test-OnUserPath {
    param([string]$Dir)
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { return $false }
    return (($userPath -split ';') | Where-Object { $_.TrimEnd('\') -ieq $Dir.TrimEnd('\') }).Count -gt 0
}

function Add-ToUserPath {
    param([string]$Dir)
    if (Test-OnUserPath $Dir) {
        Write-Ok "Install directory is already on your user PATH: $Dir"
        return
    }
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $new = if ([string]::IsNullOrEmpty($userPath)) { $Dir } else { $userPath.TrimEnd(';') + ';' + $Dir }
    [Environment]::SetEnvironmentVariable('Path', $new, 'User')
    Write-Ok "Added $Dir to your user PATH."
    Write-Note "Open a new terminal for the change to take effect."
}

function Get-ArtifactName {
    param([string]$Arch, [string]$Tag)
    # Must match goreleaser's name_template exactly:
    #   <project>_<version>_<os>_<arch>   (version has no leading "v", windows is .zip)
    $ver = $Tag -replace '^v', ''
    return "$Tool`_$ver`_windows_$Arch.zip"
}

function Resolve-LatestTag {
    # The whole install is pinned to one concrete tag, never to the mutable
    # "latest" alias, so the artifact name, checksum and reported version all
    # describe the same release.
    $api = "https://api.github.com/repos/$Repo/releases/latest"
    try {
        $resp = Invoke-RestMethod -Uri $api -UseBasicParsing -MaximumRedirection 5 -Headers @{ 'User-Agent' = 'qyvora-installer' }
        if ($resp.tag_name) { return $resp.tag_name }
    } catch {
        Stop-With $ExitFatal "Could not resolve the latest release for ${ToolTitle}: $($_.Exception.Message)"
    }
    Stop-With $ExitFatal "Could not resolve the latest release for $ToolTitle. Pin one with -Version vX.Y.Z."
}

function Invoke-Download {
    param([string]$Uri, [string]$OutFile)
    if (-not $Uri.StartsWith('https://')) {
        Write-Err "Refusing to download from a non-HTTPS origin: $Uri"
        return $false
    }
    $leaf = Split-Path -Leaf $OutFile
    $client = $null
    try {
        Write-Host "Downloading $leaf..."
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            # Stream the response so the user gets a real progress bar instead
            # of a silent pause on large release artifacts.
            Add-Type -AssemblyName System.Net.Http
            $client = [System.Net.Http.HttpClient]::new()
            $client.Timeout = [TimeSpan]::FromMinutes(5)
            $response = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            $response.EnsureSuccessStatusCode() | Out-Null
            $total = $response.Content.Headers.ContentLength
            $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $file = [System.IO.File]::Create($OutFile)
            try {
                $buffer = New-Object byte[] 81920
                $done = 0
                $lastPct = -1
                while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $file.Write($buffer, 0, $read)
                    $done += $read
                    if ($total -gt 0) {
                        $pct = [int](100 * $done / $total)
                        if ($pct -ne $lastPct) {
                            $status = '{0:N1} / {1:N1} MB' -f ($done / 1MB), ($total / 1MB)
                            Write-Progress -Activity "Downloading $leaf" -Status $status -PercentComplete $pct
                            $lastPct = $pct
                        }
                    }
                }
            } finally {
                $file.Dispose()
                $stream.Dispose()
                $response.Dispose()
            }
            Write-Progress -Activity "Downloading $leaf" -Completed
        } else {
            $ProgressPreference = 'Continue'
            Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5
        }
        return $true
    } catch {
        Write-Progress -Activity "Downloading $leaf" -Completed
        Write-Err "Download failed: $($_.Exception.Message)"
        return $false
    } finally {
        if ($client) { $client.Dispose() }
    }
}

function Test-Checksum {
    param([string]$File, [string]$Artifact, [string]$ChecksumsPath)
    $want = $null
    foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2) {
            $name = $parts[1].Trim().TrimStart('*')
            if ($name -eq $Artifact) { $want = $parts[0]; break }
        }
    }
    if (-not $want) {
        Write-Err "No checksum entry for $Artifact in checksums.txt."
        return $false
    }
    $got = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($want.ToLowerInvariant() -ne $got) {
        Write-Err "SHA-256 mismatch for ${Artifact}: expected $want, got $got."
        return $false
    }
    Write-Ok "SHA-256 verified ($got)"
    return $true
}

function Test-Executable {
    param([string]$Path, [string]$Arch)
    # PE signature + machine word behind e_lfanew.
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64) { Write-Err 'Artifact is truncated.'; return $false }
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        Write-Err 'Artifact is not a Windows PE executable (missing MZ signature).'
        return $false
    }
    $lfanew = [BitConverter]::ToInt32($bytes, 60)
    if ($lfanew -lt 0 -or ($lfanew + 6) -gt $bytes.Length) {
        Write-Err 'PE header offset is unreadable.'
        return $false
    }
    if ($bytes[$lfanew] -ne 0x50 -or $bytes[$lfanew + 1] -ne 0x45 -or
        $bytes[$lfanew + 2] -ne 0 -or $bytes[$lfanew + 3] -ne 0) {
        Write-Err 'Artifact is not a Windows PE executable (missing PE signature).'
        return $false
    }
    $machine = [BitConverter]::ToUInt16($bytes, $lfanew + 4)
    $want = @{ amd64 = 34404; arm64 = 43620 }[$Arch]
    if ($want -and $machine -ne $want) {
        Write-Err "PE machine mismatch: artifact=$machine, target needs $want."
        return $false
    }
    Write-Ok "PE, machine=$machine"
    return $true
}

function Test-SafeArchiveTree {
    param([string]$Path)
    $bad = Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction Stop |
        Where-Object { ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 }
    if ($bad) { return $false }
    return $true
}

function Test-Runs {
    param([string]$Path)
    try {
        $p = Start-Process -FilePath $Path -ArgumentList @('version') -NoNewWindow -Wait -PassThru -ErrorAction Stop
        return ($p.ExitCode -eq 0)
    } catch {
        return $false
    }
}

function Install-DesktopIntegration {
    param([string]$InstallDir)
    # Start Menu shortcut is genuinely useful on Windows; the icon is optional
    # and must never be able to fail the CLI install.
    try {
        $start = [Environment]::GetFolderPath('Programs')
        $lnkDir = Join-Path $start 'QYVORA'
        if (-not (Test-Path -LiteralPath $lnkDir)) { New-Item -ItemType Directory -Path $lnkDir -Force | Out-Null }
        $shell = New-Object -ComObject WScript.Shell
        $lnk = $shell.CreateShortcut((Join-Path $lnkDir "$Tool.lnk"))
        $lnk.TargetPath = Join-Path $InstallDir "$Tool.exe"
        $lnk.WorkingDirectory = $InstallDir
        $lnk.Description = $AppComment
        $lnk.Save()
        Write-Ok "Start Menu shortcut: $lnkDir\$Tool.lnk"
    } catch {
        Write-Warn "Could not create a Start Menu shortcut; CLI installation is unaffected."
    }
    return 0
}

function Invoke-Uninstall {
    $dir = Get-InstallDir
    $exe = Join-Path $dir "$Tool.exe"
    $removed = $false
    if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force; Write-Ok "Removed $exe"; $removed = $true }
    else { Write-Info "No binary at $exe" }

    try {
        $start = [Environment]::GetFolderPath('Programs')
        $lnk = Join-Path (Join-Path $start 'QYVORA') "$Tool.lnk"
        if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force; Write-Ok 'Removed Start Menu shortcut' }
    } catch { }

    if (Test-OnUserPath $dir) {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $kept = ($userPath -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ine $dir.TrimEnd('\') })
        [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
        Write-Ok "Removed $dir from your user PATH"
    }
    if ($removed) { Write-Ok "$ToolTitle removed." } else { Write-Info "$ToolTitle was not installed." }
    Write-Note 'Configuration and scan data were left untouched.'
    exit $ExitOk
}

# === main ===
Write-Host ''
Write-Host "  $ToolTitle CLI - QYVORA Installer for Windows" -ForegroundColor Cyan
Write-Host '  QYVORA OffSec - Tamale, Ghana' -ForegroundColor Cyan
Write-Host ''

if ($Uninstall) { Invoke-Uninstall }

$arch = Get-ToolTarget
if ($arch -eq 'unsupported') {
    Stop-With $ExitUnsupported "Unsupported CPU architecture: $env:PROCESSOR_ARCHITECTURE"
}
if ($arch -eq 'i386') {
    Stop-With $ExitUnsupported '32-bit (x86) Windows builds are not published. Use 64-bit Windows.'
}

# Honest refusal before any network I/O: this tool publishes no Windows
# prebuilt at all (mansa and toha3ee are linux-only). Offer the source path
# when the tool supports it; otherwise stop cleanly.
if ($SupportedOs.Split(' ') -notcontains 'windows') {
    if ($SourceBuild -eq '1') {
        Write-Warn "$ToolTitle publishes no Windows prebuilt; falling back to a local source build."
        $FromSource = $true
    } else {
        Stop-With $ExitUnsupported "$ToolTitle publishes no Windows prebuilt. Supported platforms: $SupportedOs."
    }
}

# Arch-level version of the same gate: a cgo tool links on the release runner
# only, so it ships amd64 alone; an arm64 Windows host gets the source path.
if ($SupportedMachines.Split(' ') -notcontains $arch) {
    if ($SourceBuild -eq '1') {
        Write-Warn "$ToolTitle publishes no windows/$arch prebuilt; falling back to a local source build."
        $FromSource = $true
    } else {
        Stop-With $ExitUnsupported "$ToolTitle publishes no windows/$arch prebuilt. Supported machines: $SupportedMachines."
    }
}

$installDir = Get-InstallDir

# Resolve the concrete release tag up front. -Version pins it explicitly;
# otherwise ask the GitHub API for the latest release.
if ([string]::IsNullOrEmpty($Version)) {
    $resolvedTag = Resolve-LatestTag
} else {
    if ($Version -notmatch '^[A-Za-z0-9._-]+$') { Stop-With $ExitFatal "Invalid release tag: $Version" }
    $resolvedTag = $Version
}
$resolvedVer = $resolvedTag -replace '^v', ''
$artifact = Get-ArtifactName $arch $resolvedTag
$baseUrl = "https://github.com/$Repo/releases/download/$resolvedTag"

Write-Host ''
Write-Info "Detected windows/$arch"
Write-Info "Resolved release: $resolvedTag"
Write-Info "Install directory: $installDir"

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("qyvora-" + $Tool + "-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null
try {
    $downloaded = Join-Path $work $artifact
    $usePrebuilt = -not $FromSource

    if ($usePrebuilt) {
        Write-Info "Downloading $artifact..."
        if (-not (Invoke-Download "$baseUrl/$artifact" $downloaded)) {
            Stop-With $ExitVerify "Release $resolvedTag has no artifact named $artifact. The release is incomplete for this platform; nothing was installed."
        }
        $sums = Join-Path $work 'checksums.txt'
        if (-not (Invoke-Download "$baseUrl/checksums.txt" $sums)) {
            Stop-With $ExitVerify 'Could not download checksums.txt; refusing to install an unverified artifact.'
        }
        if (-not (Test-Checksum $downloaded $artifact $sums)) {
            Stop-With $ExitVerify 'Checksum verification failed. Nothing was installed.'
        }
        $unpack = Join-Path $work 'unpack'
        Expand-Archive -LiteralPath $downloaded -DestinationPath $unpack -Force
        if (-not (Test-SafeArchiveTree $unpack)) {
            Stop-With $ExitVerify 'Archive contains a reparse point; refusing to install.'
        }
        $exe = Get-ChildItem -LiteralPath $unpack -Recurse -File -Filter "$Tool*.exe" | Select-Object -First 1
        if (-not $exe) { Stop-With $ExitVerify "Archive did not contain a $Tool executable." }
        if (($exe.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-With $ExitVerify 'Archive executable is a reparse point; refusing to install.'
        }
        $downloaded = $exe.FullName
        if (-not (Test-Executable $downloaded $arch)) {
            Stop-With $ExitVerify "Artifact $artifact is not compatible with windows/$arch. Nothing was installed."
        }
    }

    if (-not $usePrebuilt) {
        if ($SourceBuild -ne '1') {
            Stop-With $ExitUnsupported "$ToolTitle has no release artifact for windows/$arch and offers no source build."
        }
        if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
            Write-Err "Building from source requires Go $MinGo+."
            Write-Note "Download it from https://go.dev/dl/ and re-run this installer."
            exit $ExitFatal
        }
        # Always build the resolved tag, never a local checkout: the point is to
        # install the same release a prebuilt download would give.
        $tar = Join-Path $work 'src.zip'
        if (-not (Invoke-Download "https://codeload.github.com/$Repo/zip/refs/tags/$resolvedTag" $tar)) {
            Stop-With $ExitFatal "Could not download source for $resolvedTag."
        }
        $srcRoot = Join-Path $work 'src'
        Expand-Archive -LiteralPath $tar -DestinationPath $srcRoot -Force
        if (-not (Test-SafeArchiveTree $srcRoot)) {
            Stop-With $ExitFatal 'Source archive contains a reparse point; refusing to build.'
        }
        $srcDir = Get-ChildItem -LiteralPath $srcRoot -Directory | Select-Object -First 1
        if (-not $srcDir) { Stop-With $ExitFatal 'Source archive did not unpack as expected.' }
        if (($srcDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-With $ExitFatal 'Source archive root is a reparse point; refusing to build.'
        }
        $date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $ld = "-s -w -X $VersionPkg.Version=$resolvedVer -X $VersionPkg.Commit=$resolvedTag -X $VersionPkg.Date=$date -X $VersionPkg.BuildUser=source-build"
        Write-Info "Building from source at $resolvedTag..."
        $downloaded = Join-Path $work "$Tool.exe"
        Push-Location $srcDir.FullName
        try {
            $env:CGO_ENABLED = '0'
            & go build -trimpath -ldflags $ld -o $downloaded $MainPkg
            if ($LASTEXITCODE -ne 0) { Stop-With $ExitFatal 'Source build failed.' }
        } finally { Pop-Location }
        if (-not (Test-Executable $downloaded $arch)) {
            Stop-With $ExitVerify 'The locally built binary does not match windows/$arch.'
        }
    }

    # Execute before touching the live install.
    if (-not (Test-Runs $downloaded)) {
        Stop-With $ExitVerify 'The downloaded binary cannot execute on this machine. Nothing was installed.'
    }
    Write-Ok 'Artifact executes on this machine'

    if (-not (Test-Path -LiteralPath $installDir)) {
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    }

    $dest = Join-Path $installDir "$Tool.exe"
    $staging = Join-Path $installDir ".$Tool.new.$PID"
    $backup = $null
    if (Test-Path -LiteralPath $dest) {
        $backup = Join-Path $installDir ".$Tool.old.$PID"
        Copy-Item -LiteralPath $dest -Destination $backup -Force
    }
    Copy-Item -LiteralPath $downloaded -Destination $staging -Force
    Move-Item -LiteralPath $staging -Destination $dest -Force

    if (-not (Test-Runs $dest)) {
        Write-Err "The installed binary at $dest cannot run on this machine."
        if ($backup) {
            Move-Item -LiteralPath $backup -Destination $dest -Force
            Write-Ok 'Rolled back to the previous working installation.'
        } else {
            Remove-Item -LiteralPath $dest -Force
            Write-Err 'No previous installation existed, so nothing was left behind.'
        }
        exit $ExitVerify
    }
    if ($backup) { Remove-Item -LiteralPath $backup -Force }

    # --- Version check ----------------------------------------------------
    # The installed binary must actually report the tag we resolved. If it does
    # not, the install is wrong and the exit code must say so.
    $reported = ''
    try { $reported = (& $dest version 2>$null | Select-Object -First 1) } catch { }
    if ($reported -and ($reported -notmatch [regex]::Escape($resolvedVer))) {
        Stop-With $ExitVerify "Installed binary reports '$reported', but the resolved release is '$resolvedTag'. Refusing to report success."
    }

    Add-ToUserPath $installDir
    Install-DesktopIntegration $installDir | Out-Null

    Write-Host ''
    Write-Host '  Selected release' -ForegroundColor White
    Write-Host "    [OK] $resolvedTag"
    Write-Host '  Installation' -ForegroundColor White
    Write-Host "    [OK] Binary installed to $dest"
    Write-Host "    [OK] PATH contains $installDir"
    Write-Host ''
    Write-Ok "$ToolTitle installed successfully."
    Write-Note "Run '$Tool version' to confirm."
    exit $ExitOk
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
