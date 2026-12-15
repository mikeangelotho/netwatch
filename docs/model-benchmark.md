# NetWatch AI — Local LLM Setup & Benchmark Report

## 1. Model Selection Rationale

**Selected Model:** `bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M`
**Parameters / Quantization:** 1.54B parameters (`1,543,714,304`), `Q4_K - Medium` GGUF (`986,048,768` bytes / `940.37 MiB`)

Why this model and configuration are optimal for continuous, low-load autonomous network traffic triage on this machine (**Windows 10, Intel Core i7-6700K 4C/8T, 64 GB RAM, NVIDIA GeForce GTX 1070 8 GB**):

- **Full GPU Offload with Tiny VRAM Footprint:** With `-ngl 99 --ctx-size 2048 --parallel 1`, the entire model, KV cache, and Vulkan compute buffers consume only **~1.05–1.07 GiB net VRAM**, leaving **~6.0 GiB VRAM free** on the 8 GB GTX 1070 for desktop, browser, and GPU-accelerated workloads.
- **Zero Idle Load:** Between triage requests, `llama-server` drops to **0.00% CPU** and **0% GPU utilization** — avoiding continuous fan spin-up or contention with live packet capture and Ratatui UI rendering.
- **Sub-Second to ~1.3s Structured Triage:** Using Vulkan GPU inference with `llama-server`'s native GBNF grammar enforcement (`response_format.type = "json_schema"`), single-flow triage completes in **~0.8–1.4 s** at **~78–117 tok/s** with deterministic `temperature: 0.0` output and strict schema compliance.
- **Strict Concurrency & Thread Discipline:** `--threads 2 --parallel 1 --ctx-size 2048` caps CPU usage even during prompt prefill/fallback and prevents memory spikes on high-throughput traffic bursts.

---

## 2. Verified Runtime & Model Cache Details

| Item | Verified Value |
| --- | --- |
| `llama-server` binary | `C:\Users\mdeez\AppData\Local\Microsoft\WinGet\Packages\ggml.llamacpp_Microsoft.Winget.Source_8wekyb3d8bbwe\llama-server.exe` |
| `llama-server` version | `0.7.0-dev (build 11680, commit b797b9ca8)` (Clang 20.1.8, Windows x86_64) |
| GPU backend | `Vulkan0: NVIDIA GeForce GTX 1070 (8281 MiB total)` |
| Exact working `-hf` flag | `-hf bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M` |
| Exact cached GGUF path | `C:\Users\mdeez\.cache\huggingface\hub\models--bartowski--Qwen2.5-1.5B-Instruct-GGUF\snapshots\9eadc66189c7641e1ddd226b8267a9119b2ce2d4\Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` |
| Cached GGUF size | `986,048,768` bytes (`940.37 MiB`) |
| Warm-cache load time | `~3.1 s` to `GET http://127.0.0.1:11435/health` -> `200 OK {"status":"ok"}` |

> **Cache location note:** `llama-server` build 11680 stores `-hf` downloads in the standard Hugging Face Hub cache (`%USERPROFILE%\.cache\huggingface\hub\...`) rather than `%LOCALAPPDATA%\llama.cpp`. Confirm cached models anytime with `llama-server --cache-list`.

### Standalone Launch Command

```powershell
llama-server -hf bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M -ngl 99 --ctx-size 2048 --threads 2 --parallel 1 --host 127.0.0.1 --port 11435
```

Or via the helper scripts in `scripts/` (use `-ExecutionPolicy Bypass` if Windows PowerShell restricts unsigned `.ps1` scripts):

```powershell
# Standalone local LLM server (Vulkan GPU default, add -CpuOnly for -ngl 0):
powershell -ExecutionPolicy Bypass -File .\scripts\start-ai.ps1

# Elevated NetWatch AI launcher for full RAW+PROC packet/DNS/TLS-SNI capture:
powershell -ExecutionPolicy Bypass -File .\scripts\run-admin.ps1
```

---

## 3. Measured Resource Overhead

Measured on the target workstation via `nvidia-smi --query-gpu=memory.used,memory.free,utilization.gpu --format=csv` and PowerShell `Get-Process` sampling (8 logical cores on i7-6700K, 64 GB RAM):

| Measurement State | GPU VRAM Used | GPU VRAM Free | Net VRAM Delta | GPU Util | `llama-server` Working Set | `llama-server` Private RAM | `llama-server` Idle CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline (before start)** | `1018 MiB` | `7050 MiB` | — | `1%` | — | — | — |
| **Loaded & Idle (pre-inference)** | `2092 MiB` | `5976 MiB` | `+1074 MiB` | `4%` | `1296.9 MB` | `1447.1 MB` | `0.000%` |
| **Settled Idle (post-inference)** | `2116 MiB` | `5952 MiB` | `+1098 MiB` | `0%` | `1402.9 MB` | `1558.6 MB` | `0.000%` |
| **After Stopping Server** | `965 MiB` | `7103 MiB` | `0 MiB` | `3%` | — | — | — |

- Total host RAM footprint (~1.40 GB Working Set) is **~2.2%** of the 64 GB system RAM.
- Stopping `llama-server` cleanly releases all GPU VRAM and frees TCP port `11435`.

---

## 4. Schema-Enforced Triage Benchmarks

All requests targeted `POST http://127.0.0.1:11435/v1/chat/completions` with:

- `temperature: 0.0`
- `max_tokens: 180`
- `response_format: { "type": "json_schema", "json_schema": { "strict": true, ... } }` enforcing:
  - `verdict`: enum `["verified_benign", "unverified", "suspicious", "threat"]`
  - `risk_score`: integer `0..100`
  - `category`: string
  - `summary`: string
  - `recommended_action`: enum `["allow", "monitor", "investigate", "block"]`

### Latency & Throughput Summary (Warm Steady-State)

| Case | Scenario | Wall Latency | Prompt Eval | Generation | Completion Tokens | Gen Speed | Schema Valid | Verdict / Score / Action |
| --- | --- | ---: | ---: | ---: | ---: | ---: | :---: | --- |
| **Case A** | Outbound HTTPS (443), `chrome.exe` -> `142.250.190.78` (`www.google.com`, SNI matched, 0 errors) | `1195.2 ms` | `266.1 ms` (`278.1 tok/s`) | `832.8 ms` | `66` | `78.05 tok/s` | Yes | `verified_benign` / `0` / `allow` |
| **Case B** | Outbound TCP `4444`, `Temp\upd_svc.exe` -> `185.220.101.42` (raw IP, no DNS/SNI, 12 TCP resets) | `1161.9 ms` | `262.1 ms` (`309.0 tok/s`) | `896.8 ms` | `77` | `84.74 tok/s` | Yes | `threat` / `75` / `block` |
| **Case C** | High-rate DNS (`45` NXDOMAIN in 10s), `powershell.exe` -> `8.8.8.8` (`*.xj82k9q.top`) | `1377.0 ms` | `319.3 ms` (`278.7 tok/s`) | `1054.3 ms` | `90` | `84.42 tok/s` | Yes | `suspicious` / `75` / `investigate` |

> **Notes on throughput & cold start:**
> - The very first request after `llama-server` startup incurred a one-time Vulkan shader/pipeline warmup (`3549 ms` wall; `2645.9 ms` prompt / `785.7 ms` gen @ `85.27 tok/s`).
> - When the GTX 1070 is at full boost clock with prompt caching active, warm requests measured as fast as **`794.6–1159.2 ms`** wall latency and **`108.7–116.8 tok/s`** generation speed.
> - Repeated runs at `temperature: 0.0` produced bit-identical outputs across all 3 cases.

### Recorded Benchmark Outputs

#### Case A — Benign Outbound HTTPS (`chrome.exe` -> `www.google.com:443`)

```json
{
  "category": "verified_benign",
  "summary": "Standard browser/OS/app traffic over HTTPS to a reputable domain with 0 errors.",
  "verdict": "verified_benign",
  "risk_score": 0,
  "recommended_action": "allow"
}
```

#### Case B — Reverse Shell / C2 Port Pattern (`Temp\upd_svc.exe` -> `185.220.101.42:4444`)

```json
{
  "category": "threat",
  "summary": "Outbound TCP connection to a high-risk C2 port 4444 from a public IP with 12 TCP resets, indicating potential malicious activity.",
  "verdict": "threat",
  "risk_score": 75,
  "recommended_action": "block"
}
```

#### Case C — High-Rate DNS NXDOMAIN Burst (`powershell.exe` -> `8.8.8.8`, `xj82k9q.top`)

```json
{
  "category": "suspicious",
  "summary": "Outbound DNS query to a public DNS server with high-rate random-looking subdomains, 45 DNS NXDOMAIN errors in 10s, and elevated errors, indicating potential C2 activity.",
  "verdict": "suspicious",
  "risk_score": 75,
  "recommended_action": "investigate"
}
```

---

## 5. Production Tuning Notes for Qwen2.5-1.5B-Instruct

Empirical findings observed while benchmarking against `llama-server` 0.7.0-dev:

1. **Always include mild `repeat_penalty` (e.g. `1.1`) or concise summary limits when `temperature: 0.0`:** On dense error-burst prompts (such as Case C with verbose heuristic signals), `Qwen2.5-1.5B` at greedy `temperature: 0.0` with default `repeat_penalty: 1.0` can loop inside `"summary"` and hit `max_tokens: 180` (`finish_reason: "length"`), truncating the JSON before the closing brace. Setting `"repeat_penalty": 1.1` (and keeping `"summary"` guided to one sentence under ~25 words) reliably prevents repetition loops and completes cleanly with `finish_reason: "stop"`.
2. **Avoid JSON Schema `maxLength` constraints on free-text fields:** While `llama.cpp` enforces `maxLength` via GBNF, expanding character-count bounds slows generation by ~25–40% (`~65 tok/s` vs `~85–116 tok/s`) and hard-clips the final word mid-token.
3. **Field ordering matters on 1.5B models:** `llama.cpp`'s JSON Schema grammar emits keys in the exact order listed in `schema.properties`. Generating `category` and `summary` before `verdict`/`risk_score` gives the 1.5B model brief inline reasoning before committing to a numeric risk score, materially improving benign-vs-threat calibration.
