#Requires -Version 5.1
<#
.SYNOPSIS
Downloads every Antigravity CLI platform build through aria2c and verifies
each payload against the SHA-512 in the official updater manifest.

.DESCRIPTION
The updater service only publishes the current release per platform and the
storage paths embed a per-release build id, so older versions are not
addressable remotely. This script therefore always fetches the latest build.

Downloads land in <OutDir>/<version>/<platform>/. Completed and verified
payloads are skipped on later runs, so the script can be re-run to resume
interrupted downloads. Each finished platform gets its manifest.json; every
version directory gets a SHA512SUMS file.

aria2c is launched via Start-Process -NoNewWindow so it inherits the
console's std handles directly. A plain '& aria2c ...' invocation would have
its stdout routed through a PowerShell pipeline, which aria2c sees as a
non-TTY and which also swallows the carriage-return redraws PowerShell 5.1
buffers until a newline arrives; the net effect is that no progress is
visible. Start-Process bypasses that and restores the in-place progress line.

.PARAMETER OutDir
Destination root. Defaults to .\downloads next to this script.

.PARAMETER Platforms
Subset of platforms to fetch. Defaults to all known platforms.

.PARAMETER Retries
Full download-and-verify rounds per platform before giving up. Default: 5.

.PARAMETER Aria2Tries
Value for aria2c --max-tries per file; 0 means unlimited. Default: 0.

.PARAMETER ManifestRetries
Attempts for each manifest request. Default: 20.

.PARAMETER Force
Re-download even when a verified copy already exists.

.PARAMETER NoExtract
Keep tar.gz archives without extracting the binary.

.EXAMPLE
.\download.ps1

.EXAMPLE
.\download.ps1 -Platforms windows_amd64,windows_arm64 -OutDir D:\agy

.EXAMPLE
.\download.ps1 -Force -Aria2Tries 50
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path $PSScriptRoot "downloads"),
    [string[]]$Platforms = @(),
    [ValidateRange(1, 1000)][int]$Retries = 5,
    [ValidateRange(0, 10000)][int]$Aria2Tries = 0,
    [ValidateRange(1, 100)][int]$ManifestRetries = 20,
    [switch]$Force,
    [switch]$NoExtract
)

$ErrorActionPreference = "Stop"
$ManifestBase = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests"

$AllPlatforms = @(
    "windows_amd64",
    "darwin_arm64",
    "linux_amd64"
)
# Accept both '-Platforms a,b' and '-Platforms a b'; validate after splitting.
$Platforms = @($Platforms | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $Platforms) { $Platforms = $AllPlatforms }
$unknown = @($Platforms | Where-Object { $_ -notin $AllPlatforms })
if ($unknown) {
    throw "unknown platform(s): $($unknown -join ', '); valid: $($AllPlatforms -join ', ')"
}

if (-not (Get-Command aria2c -ErrorAction SilentlyContinue)) {
    throw "aria2c was not found in PATH. Install it with 'scoop install aria2' or equivalent."
}
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

# Run aria2c with the console's std handles inherited, so it sees a real TTY
# and redraws its progress line in place. Returns the process exit code.
function Invoke-Aria2 {
    param([string[]]$Arguments)

    # Start-Process flattens -ArgumentList into a single command line, so
    # values containing spaces (e.g. a -OutDir under "C:\My Downloads") must
    # be quoted explicitly.
    $quoted = foreach ($a in $Arguments) {
        if ($a -match '^(--[A-Za-z0-9-]+=)(.*)$') {
            $key = $Matches[1]
            $val = $Matches[2]
            if ($val -match '[\s"]') { "${key}`"$($val -replace '"', '\"')`"" }
            else { $a }
        }
        else { $a }
    }

    $proc = Start-Process -FilePath "aria2c" -ArgumentList $quoted -NoNewWindow -Wait -PassThru -ErrorAction Stop
    return $proc.ExitCode
}

function Assert-Manifest {
    param($Manifest, [string]$Url)
    foreach ($field in "version", "url", "sha512") {
        if (-not $Manifest.$field) { throw "$Url did not return a manifest with the '$field' field" }
    }
    return $Manifest
}

function Get-ManifestWithAria2 {
    param([string]$Url)
    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("agy-manifest-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $arguments = @(
            "--dir=$tmpDir"
            "--out=manifest.json"
            "--max-tries=20"
            "--retry-wait=3"
            "--connect-timeout=20"
            "--timeout=60"
            "--console-log-level=error"
            "-x4"
            "-s4"
            $Url
        )
        $exit = Invoke-Aria2 $arguments
        if ($exit -ne 0) { throw "aria2c exited with code $exit" }
        return (Get-Content -Raw -LiteralPath (Join-Path $tmpDir "manifest.json") | ConvertFrom-Json)
    }
    finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-Manifest {
    param([string]$Platform)
    $url = "$ManifestBase/$Platform.json"
    for ($attempt = 1; $attempt -le $ManifestRetries; $attempt++) {
        try {
            # Invoke-RestMethod and aria2c use different TLS stacks; alternate
            # between them so a flaky proxy cannot block every attempt.
            if ($attempt % 3 -eq 0) {
                $manifest = Get-ManifestWithAria2 $url
            }
            else {
                $manifest = Invoke-RestMethod -Uri $url -TimeoutSec 30 -ErrorAction Stop
            }
            return Assert-Manifest $manifest $url
        }
        catch {
            if ($attempt -eq $ManifestRetries) {
                throw "failed to fetch $url after $ManifestRetries attempts: $($_.Exception.Message)"
            }
            $delay = [int][Math]::Min(15, [Math]::Pow(2, $attempt))
            Write-Warning "manifest $Platform attempt $attempt/$ManifestRetries failed: $($_.Exception.Message); retrying in ${delay}s"
            Start-Sleep -Seconds $delay
        }
    }
}

function Test-Sha512 {
    param([string]$Path, [string]$Expected)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA512).Hash -eq $Expected
}

function Receive-Build {
    param($Manifest, [string]$Platform, [string]$Dir)

    $url = $Manifest.url
    $name = [IO.Path]::GetFileName(([Uri]$url).LocalPath)
    $file = Join-Path $Dir $name
    $control = "$file.aria2"

    if (-not $Force -and (Test-Path -LiteralPath $file)) {
        if (Test-Sha512 $file $Manifest.sha512) {
            Write-Host "verified: $Platform/$name" -ForegroundColor Green
            return $file
        }
        Write-Warning "$Platform/$name exists but does not match the manifest; downloading again"
        Remove-Item -LiteralPath $file, $control -Force -ErrorAction SilentlyContinue
    }

    for ($attempt = 1; $attempt -le $Retries; $attempt++) {
        Write-Host "download: $Platform/$name (round $attempt/$Retries)" -ForegroundColor Cyan
        $arguments = @(
            "--dir=$Dir"
            "--out=$name"
            "--continue=true"
            "--allow-overwrite=true"
            "--auto-file-renaming=false"
            "--max-tries=$Aria2Tries"
            "--retry-wait=5"
            "--connect-timeout=30"
            "--timeout=60"
            "--file-allocation=none"
            "--console-log-level=notice"
            "-x16"
            "-s16"
            "-k1M"
            $url
        )
        $exit = Invoke-Aria2 $arguments
        # Trust the manifest hash over aria2c's exit code; the flaky proxy
        # sometimes reports an error after the payload is already complete.
        if ((Test-Path -LiteralPath $file) -and (Test-Sha512 $file $Manifest.sha512)) {
            Write-Host "verified: $Platform/$name" -ForegroundColor Green
            return $file
        }
        if ($exit -ne 0) {
            Write-Warning "aria2c exited with code $exit for $Platform/$name"
        }
        else {
            Write-Warning "checksum mismatch for $Platform/$name"
        }

        if ($attempt -lt $Retries) {
            # Restart from scratch: a corrupt complete file would otherwise be
            # treated as finished by --continue on the next round.
            Remove-Item -LiteralPath $file, $control -Force -ErrorAction SilentlyContinue
            $delay = [int][Math]::Min(60, 5 * $attempt)
            Write-Warning "retrying $Platform/$name in ${delay}s"
            Start-Sleep -Seconds $delay
        }
    }
    throw "could not download and verify $Platform/$name after $Retries rounds"
}

function Expand-Build {
    param([string]$File, [string]$Dir)
    $name = Split-Path -Leaf $File
    if ($NoExtract -or $name -notlike "*.tar.gz") { return }
    if (-not (Get-Command tar -ErrorAction SilentlyContinue)) {
        Write-Warning "tar was not found; archive left at $File"
        return
    }
    Write-Host "extract: $name" -ForegroundColor Cyan
    Push-Location $Dir
    try {
        & tar -xzf $name
        if ($LASTEXITCODE -ne 0) { throw "tar failed for $File with code $LASTEXITCODE" }
    }
    finally {
        Pop-Location
    }
    $binary = Join-Path $Dir "antigravity"
    if (Test-Path -LiteralPath $binary) {
        if ($PSVersionTable.PSEdition -eq "Core" -and ($IsLinux -or $IsMacOS)) {
            & chmod +x $binary
        }
    }
    else {
        Write-Warning "no 'antigravity' binary found inside $name"
    }
}

$results = @()
foreach ($platform in $Platforms) {
    Write-Host "== $platform" -ForegroundColor Yellow
    $manifest = Get-Manifest $platform
    $dir = Join-Path (Join-Path $OutDir $manifest.version) $platform
    New-Item -ItemType Directory -Force -Path $dir | Out-Null

    $manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir "manifest.json") -Encoding UTF8

    $file = Receive-Build -Manifest $manifest -Platform $platform -Dir $dir
    Expand-Build -File $file -Dir $dir

    $results += [pscustomobject]@{
        Platform = $platform
        Version  = $manifest.version
        File     = (Split-Path -Leaf $file)
        Sha512   = $manifest.sha512
        Path     = $dir
        SizeMiB  = [math]::Round((Get-Item -LiteralPath $file).Length / 1MB, 1)
    }
}

$versions = @($results | Select-Object -ExpandProperty Version -Unique)
if ($versions.Count -gt 1) {
    Write-Warning "the updater served more than one version during this run: $($versions -join ', ')"
}
foreach ($version in $versions) {
    $dir = Join-Path $OutDir $version
    $sumFile = Join-Path $dir "SHA512SUMS"
    # Merge so a later subset run does not drop entries from earlier platforms.
    $entries = @{}
    if (Test-Path -LiteralPath $sumFile) {
        foreach ($line in Get-Content -LiteralPath $sumFile) {
            $parts = $line -split "\s+", 2
            if ($parts.Count -eq 2) { $entries[$parts[1]] = $parts[0] }
        }
    }
    foreach ($result in $results | Where-Object { $_.Version -eq $version }) {
        $entries["$($result.Platform)/$($result.File)"] = $result.Sha512
    }
    $entries.GetEnumerator() |
    Sort-Object Name |
    ForEach-Object { "{0}  {1}" -f $_.Value, $_.Name } |
    Set-Content -LiteralPath $sumFile -Encoding ASCII
}

Write-Host ""
Write-Host "done: $($results.Count) platform(s) under $OutDir" -ForegroundColor Green
$results | Format-Table Platform, Version, File, SizeMiB -AutoSize