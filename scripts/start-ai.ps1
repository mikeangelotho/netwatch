<#
.SYNOPSIS
    Launch the local llama-server inference engine for NetWatch AI.

.DESCRIPTION
    Starts llama-server on 127.0.0.1:11435 with low-overhead settings tuned for
    autonomous network traffic triage (Vulkan GPU offload by default, 2 CPU
    threads, 2048 context window, single concurrency slot).

    If PowerShell script execution is restricted on your system, run with:
      powershell -ExecutionPolicy Bypass -File .\scripts\start-ai.ps1

.PARAMETER ModelHf
    Hugging Face GGUF repository and quantization tag passed to llama-server -hf.
    Default: bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M

.PARAMETER ModelPath
    Optional local path to a .gguf file. When provided, overrides -ModelHf.

.PARAMETER CpuOnly
    Disable GPU offloading (-ngl 0) and run inference on CPU threads only.

.PARAMETER GpuLayers
    Number of layers to offload to Vulkan GPU when -CpuOnly is not set (default: 99).

.PARAMETER ListenHost
    Bind address for llama-server (default: 127.0.0.1).

.PARAMETER Port
    TCP port for llama-server (default: 11435).

.PARAMETER CtxSize
    Context window size in tokens (default: 2048).

.PARAMETER Threads
    CPU thread cap for llama-server (default: 2).

.PARAMETER Parallel
    Number of parallel inference slots (default: 1).

.PARAMETER Offline
    Pass --offline to llama-server to load strictly from local cache without network access.

.EXAMPLE
    .\scripts\start-ai.ps1

.EXAMPLE
    .\scripts\start-ai.ps1 -CpuOnly -Threads 4

.EXAMPLE
    .\scripts\start-ai.ps1 -ModelHf "bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M" -Offline
#>

param(
    [string]$ModelHf = "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M",
    [string]$ModelPath = "",
    [switch]$CpuOnly,
    [int]$GpuLayers = 99,
    [string]$ListenHost = "127.0.0.1",
    [int]$Port = 11435,
    [int]$CtxSize = 8192,
    [int]$Threads = 2,
    [int]$Parallel = 1,
    [switch]$Offline
)

$ErrorActionPreference = "Stop"

function Resolve-LlamaServer {
    $cmd = Get-Command "llama-server" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $wingetPattern = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages\ggml.llamacpp*\llama-server.exe"
    $wingetMatch = Get-ChildItem -Path $wingetPattern -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($wingetMatch) {
        return $wingetMatch.FullName
    }

    return $null
}

$llamaServer = Resolve-LlamaServer
if (-not $llamaServer) {
    Write-Error "Could not locate 'llama-server.exe' on PATH or in WinGet packages. Install llama.cpp via: winget install ggml.llamacpp"
    exit 1
}

$effectiveNgl = if ($CpuOnly) { 0 } else { $GpuLayers }

$serverArgs = New-Object System.Collections.Generic.List[string]

if (-not [string]::IsNullOrWhiteSpace($ModelPath)) {
    if (-not (Test-Path -LiteralPath $ModelPath)) {
        Write-Error "Specified -ModelPath does not exist: $ModelPath"
        exit 1
    }
    $resolvedModelPath = (Resolve-Path -LiteralPath $ModelPath).Path
    $serverArgs.Add("-m")
    $serverArgs.Add($resolvedModelPath)
    $modelDisplay = $resolvedModelPath
} else {
    $serverArgs.Add("-hf")
    $serverArgs.Add($ModelHf)
    $modelDisplay = $ModelHf
}

$serverArgs.Add("-ngl")
$serverArgs.Add("$effectiveNgl")
$serverArgs.Add("--ctx-size")
$serverArgs.Add("$CtxSize")
$serverArgs.Add("-ctk")
$serverArgs.Add("q8_0")
$serverArgs.Add("-ctv")
$serverArgs.Add("q8_0")
$serverArgs.Add("--reasoning")
$serverArgs.Add("off")
$serverArgs.Add("--threads")
$serverArgs.Add("$Threads")
$serverArgs.Add("--parallel")
$serverArgs.Add("$Parallel")
$serverArgs.Add("--host")
$serverArgs.Add($ListenHost)
$serverArgs.Add("--port")
$serverArgs.Add("$Port")

if ($Offline) {
    $serverArgs.Add("--offline")
}

$computeMode = if ($CpuOnly -or $effectiveNgl -eq 0) {
    "CPU-only (-ngl 0, $Threads threads)"
} else {
    "Vulkan GPU offload (-ngl $effectiveNgl, $Threads CPU threads)"
}

Write-Host "=== NetWatch AI :: Local LLM Server ===" -ForegroundColor Cyan
Write-Host "Binary   : $llamaServer"
Write-Host "Model    : $modelDisplay"
Write-Host "Compute  : $computeMode"
Write-Host "Context  : $CtxSize tokens | Parallel slots: $Parallel"
Write-Host "Endpoint : http://${ListenHost}:${Port} (health: /health)"
Write-Host "Tip      : NetWatch AI auto-detects this server on port $Port (or pass --external-ai)." -ForegroundColor DarkGray
Write-Host ""

& $llamaServer @serverArgs
exit $LASTEXITCODE
