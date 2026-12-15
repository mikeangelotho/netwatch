<#
.SYNOPSIS
    Launch NetWatch AI with Administrator privileges for full raw packet + IP Helper capture.

.DESCRIPTION
    Elevates NetWatch AI via UAC (Start-Process -Verb RunAs) inside Windows PowerShell
    so raw IPv4 sockets (SIO_RCVALL) inspect live packets, DNS queries/NXDOMAIN errors,
    and TLS SNI hostnames alongside full IP Helper (IPv4/IPv6/VPN) connection & process
    correlation, while inheriting the user's Windows PowerShell font, DPI, colors, and
    console resolution.

    Includes a single-window guard that prevents launching a second conflicting instance
    against shared 'data/' state files and local AI port 11435 unless -AllowMultiple is passed.

    All remaining arguments passed to this script are forwarded directly to netwatch-ai.exe.

    If PowerShell script execution is restricted on your system, run with:
      powershell -ExecutionPolicy Bypass -File .\scripts\run-admin.ps1

.PARAMETER AllowMultiple
    Allow launching NetWatch AI even if another netwatch-ai process is already running.

.EXAMPLE
    .\scripts\run-admin.ps1

.EXAMPLE
    .\scripts\run-admin.ps1 --external-ai --poll-ms 250

.EXAMPLE
    .\scripts\run-admin.ps1 -AllowMultiple --no-ai
#>

param(
    [switch]$AllowMultiple,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ForwardArgs
)

$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot

function Resolve-NetWatchBinary {
    param([string]$Root)

    $candidates = @(
        (Join-Path $Root "target\release\netwatch-ai.exe"),
        (Join-Path $Root "target\debug\netwatch-ai.exe")
    )

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    $onPath = Get-Command "netwatch-ai.exe" -ErrorAction SilentlyContinue
    if ($onPath) {
        return $onPath.Source
    }

    return $null
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Format-NativeArg {
    param([string]$Value)

    if ($null -eq $Value -or $Value -eq "") {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Format-PsSingleQuoted {
    param([string]$Value)

    if ($null -eq $Value) {
        return "''"
    }
    return "'" + ($Value -replace "'", "''") + "'"
}

if (-not $AllowMultiple) {
    $existing = @(Get-Process -Name "netwatch-ai" -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        $existingPids = ($existing | ForEach-Object { $_.Id }) -join ", "
        Write-Host "WARNING: netwatch-ai is already running (PID: $existingPids)." -ForegroundColor Yellow
        Write-Host "Launching a second window would conflict on shared 'data/' state files and local AI port 11435." -ForegroundColor Yellow
        Write-Host "Switch to the running NetWatch AI window, close it first, or re-run with -AllowMultiple to override." -ForegroundColor Yellow
        exit 1
    }
}

$exePath = Resolve-NetWatchBinary -Root $projectRoot
if (-not $exePath) {
    Write-Host "Could not find netwatch-ai.exe in target\release, target\debug, or PATH." -ForegroundColor Red
    Write-Host "Build it first from '$projectRoot':" -ForegroundColor Yellow
    Write-Host "  cargo build --release" -ForegroundColor White
    exit 1
}

if (Test-IsAdministrator) {
    Write-Host "Already running elevated as Administrator. Launching $exePath ..." -ForegroundColor Green
    try {
        $Host.UI.RawUI.WindowTitle = "NetWatch AI (Admin)"
    } catch {
    }
    Push-Location -LiteralPath $projectRoot
    try {
        if ($ForwardArgs -and $ForwardArgs.Count -gt 0) {
            & $exePath @ForwardArgs
        } else {
            & $exePath
        }
        exit $LASTEXITCODE
    } finally {
        Pop-Location
    }
}

Write-Host "Requesting Administrator elevation (UAC) for full RAW+PROC packet capture..." -ForegroundColor Cyan
Write-Host "Binary     : $exePath"
Write-Host "WorkingDir : $projectRoot"

$invokeExpr = "& $(Format-PsSingleQuoted $exePath)"
if ($ForwardArgs -and $ForwardArgs.Count -gt 0) {
    $quotedDisplay = ($ForwardArgs | ForEach-Object { Format-NativeArg $_ }) -join " "
    Write-Host "Arguments  : $quotedDisplay"
    $psForwarded = ($ForwardArgs | ForEach-Object { Format-PsSingleQuoted $_ }) -join " "
    $invokeExpr = "$invokeExpr $psForwarded"
}

$psCommand = "try { `$Host.UI.RawUI.WindowTitle = 'NetWatch AI (Admin)' } catch {}; Set-Location -LiteralPath $(Format-PsSingleQuoted $projectRoot); $invokeExpr; exit `$LASTEXITCODE"
$psArgList = "-NoLogo -NoProfile -Command $(Format-NativeArg $psCommand)"

$startParams = @{
    FilePath         = "powershell.exe"
    ArgumentList     = $psArgList
    WorkingDirectory = $projectRoot
    Verb             = "RunAs"
}

try {
    Start-Process @startParams
    Write-Host "Elevated NetWatch AI PowerShell window launched." -ForegroundColor Green
} catch [System.ComponentModel.Win32Exception] {
    Write-Host "UAC elevation was canceled or denied ($($_.Exception.Message))." -ForegroundColor Yellow
    Write-Host "You can still run NetWatch AI without admin rights in CONN+MIB mode:" -ForegroundColor DarkGray
    Write-Host "  & `"$exePath`"" -ForegroundColor White
    exit 1
}
