# NetWatch

An autonomous, AI-assisted network traffic monitor, cataloguer, and threat-triage terminal UI built in **Rust** with **Ratatui** for Windows.

NetWatch intercepts incoming and outgoing network traffic on your machine, attributes flows to exact Windows processes (PID + executable path), extracts DNS queries/errors, TLS SNI hostnames, HTTP errors, ICMP errors, and TCP anomalies, catalogues all **Origins**, **Destinations**, and **Errors**, and runs a two-stage autonomous triage pipeline (instant deterministic heuristics + local Vulkan GPU LLM) to build an actionable **Review Queue** of unverified or potentially threatening traffic.

---

## Architecture

```
Windows Network Interfaces (Wi-Fi, Ethernet, VPN)
        │
        ├── Elevated Mode (Admin): Raw IPv4 Sockets (SIO_RCVALL)
        │     └─► L4/L7 Parser (TCP flags/RST/anomalies, UDP, DNS A/AAAA & NXDOMAIN/SERVFAIL,
        │                       TLS ClientHello SNI, HTTP Host & 4xx/5xx, ICMP Unreachable/TTL)
        │
        ├── Always-On: Windows IP Helper API & Kernel MIB Telemetry
        │     ├─► GetExtendedTcpTable / GetExtendedUdpTable (IPv4 + IPv6) + Process Path
        │     ├─► GetIfTable2 & TCP/UDP/IP/ICMP MIB Error Delta Counters
        │     └─► Async Reverse-DNS (getnameinfo) Cache
        │
        ▼
  TrafficCatalog (Origins • Destinations • Errors • Live Stream • 60s Sparklines)
        │
        ├─► Stage 1: Zero-Cost Heuristic Engine (microsecond scoring + allowlist dedup)
        │
        └─► Stage 2: Autonomous Local AI Triage (Qwen2.5-1.5B-Instruct Q4_K_M via llama-server)
              • Vulkan GPU offload (-ngl 99) -> ~1.07 GiB VRAM, 0% idle CPU/GPU
              • Strict GBNF JSON-Schema output -> guaranteed valid verdicts in ~0.8–1.2s
              • Single-slot rate-limited & deduplicated -> minimal system load
        │
        ▼
  Ratatui Interactive TUI (6 Tabs + Inspector Modals + Persistent Allowlist & Exports)
```

---

## Autonomous AI Model (Minimal Machine Load)

Benchmarked directly on this machine (**Intel Core i7-6700K, 64 GB RAM, NVIDIA GTX 1070 8 GB**) via `llama-server` Vulkan backend (see [docs/model-benchmark.md](docs/model-benchmark.md)):

| Metric | Measured Value |
| --- | --- |
| **Default Model** | `unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M` (~2.38 GB GGUF, non-thinking Qwen 3) |
| **Context Window** | `8192` tokens with quantized `Q8_0` KV cache (`-ctk q8_0 -ctv q8_0`) |
| **Net GPU VRAM** | `~3.0 GiB` (~4.0 GiB left free on GTX 1070) |
| **Idle CPU / GPU** | `0.00% CPU` / `0–1% GPU` |
| **Triage / Chat Speed** | `~2.0 s` triage (`46 tok/s`) / `~4.9 s` full chat summary (`53 tok/s`) |
| **Ultra-Light Option** | `--model-hf bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M` (`~1.07 GiB` VRAM) |

NetWatch AI automatically detects an already-running `llama-server` on `127.0.0.1:11435`, or spawns and cleanly manages its own loopback `llama-server` process (terminating it automatically on exit).

---

## Quickstart

### 1. Build (Release)
The workspace pins `stable-x86_64-pc-windows-gnullvm` in `rust-toolchain.toml`.

```powershell
cargo build --release
```

### 2. Run in Elevated Mode (Recommended — Full Packet, DNS & TLS SNI Capture)
Raw IPv4 packet capture (`SIO_RCVALL`) on Windows requires Administrator privileges. Launch elevated with:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-admin.ps1
```

### 3. Run in Standard User Mode (No Admin Required)
Without elevation, NetWatch AI automatically runs in **CONN+MIB Mode** — monitoring all live incoming/outgoing TCP/UDP sockets, exact Windows processes, reverse DNS, interface RX/TX throughput, and Windows kernel MIB error deltas:

```powershell
.\target\release\netwatch-ai.exe
```

### 4. Useful Launch Options

```powershell
# Interactive demo mode with realistic synthetic normal + threat + error scenarios:
.\target\release\netwatch-ai.exe --demo

# Connect to a standalone llama-server launched via scripts/start-ai.ps1:
powershell -ExecutionPolicy Bypass -File .\scripts\start-ai.ps1
.\target\release\netwatch-ai.exe --external-ai

# Ultra-minimal CPU-only LLM mode (no GPU VRAM used):
.\target\release\netwatch-ai.exe --gpu-layers 0

# Zero-AI heuristic-only mode:
.\target\release\netwatch-ai.exe --no-ai

# Air-gapped / offline AI chat (disables web_search and public IP RDAP lookups):
.\target\release\netwatch-ai.exe --no-web-search

# Headless 10-second telemetry & AI triage JSON dump:
.\target\release\netwatch-ai.exe --headless-seconds 10
```

### AI Analyst Chat Tools (`[7] AI Chat`)

In Tab `[7] AI Chat`, `Qwen3-4B-Instruct-2507` uses native OpenAI function calling to inspect every datapoint in NetWatch AI plus live external intelligence (disable external tools anytime with `--no-web-search`):

- **`get_overview`** — Live capture mode, interfaces, RX/TX rates & 60s sparklines, protocol mix, and catalog totals.
- **`query_errors`** — Full searchable/filterable access to all logged errors (up to 1000) with category/severity totals and grouped unique patterns.
- **`query_threat_queue`** — Full access to every queued item with heuristics, process paths, errors, and AI verdicts.
- **`query_endpoints`** — Full access to all Origins and Destinations catalogs.
- **`query_live_stream`** — Full access to the recent Live Traffic Stream (up to 500 packets/flows).
- **`query_activity_log`** — Full access to the Activity & Audit log.
- **`lookup_ip_intel`** — Live public IP ownership, ASN, organization, and geolocation via RDAP + ip-api (private/local IPs are never queried externally).
- **`web_search`** — Live web search (DuckDuckGo + Wikipedia fallback, zero API key) for unknown processes, ports, domains, or error codes.

---

## Interactive TUI Controls

| Key | Action |
| --- | --- |
| `1` – `8` / `Tab` / `Shift+Tab` | Switch tabs: Dashboard, Threat Queue, Origins, Destinations, Errors, Live Stream, AI Chat, **Settings** (`F10` jumps straight to Settings) |
| `Ctrl+S` / `d` / `A` (in `[8] Settings`) | Save & live hot-apply `netwatch-settings.json` / Auto-Detect `llama-server`, local `.gguf` & HF cached models / Relaunch as Administrator via UAC |
| `m` | **Ask AI** about the selected Queue / Origin / Destination / Error / Stream item (jumps to Tab 7 with context attached) |
| `F1` – `F4` (in AI Chat) | Run built-in quick queries (Top threats, Network errors, Top processes, Inbound/unusual ports) |
| `Ctrl+L` / `Ctrl+X` (in AI Chat) | Clear chat history / Detach focused item context |
| `j` / `k` or `↑` / `↓` / Mouse Wheel | Scroll selection (auto-locks live log pushdown while scrolled; return to top `g`/`↑` or bottom `G` in AI Chat to resume live) |
| `S` / `Shift+↑↓` / `Ctrl+↑↓` / `J` / `K` / `Shift+Wheel` | Switch base scroll speed (`1x` / `5x` / `10x` via `S`) or hold for boosted fast scroll (`5x` / `10x` / `20x`) |
| `PgUp` / `PgDn` / `g` / `G` | Move highlight by a full visible page (`PgUp`/`PgDn`) or jump to top/live (`g`) / bottom (`G`) |
| `Enter` | Open full Detail Inspector modal |
| `/` | Filter / search current view (`Enter` commit, `Esc` clear) |
| `t` | Cycle Threat Queue filter (`All` / `Threats` / `Suspicious` / `Unverified` / `PendingAI`) |
| `s` | Cycle sort order (`Risk` / `Recent` / `Volume` / `Errors`) |
| `v` | **Verify & Allowlist** selected queue item (persists to `data/catalog_state.json`) |
| `f` | **Flag as Confirmed Threat** |
| `d` | **Dismiss** selected queue item |
| `a` | Force immediate **AI Re-Assessment** |
| `p` | Promote selected Live Stream event into Threat Queue |
| `Space` | Pause / Resume Live Stream |
| `e` | Export the **active view's full sorted & filtered list** (CSV + JSON, plus advisory PS1 on Threats) to `exports/` |
| `E` (`Shift+E`) | Export **every full sorted threat list** (`All`, `Threats`, `Suspicious`, `Unverified`, `PendingAI`, `Origins`, `Destinations`, `Errors`, `Live Stream`, `full-report.json`, and advisory PS1) to `exports/sorted-lists-<ts>/` |
| `x` | Export the **currently selected individual item** (Queue Item, Origin, Destination, Error, or Live Stream event — also works inside `Enter` Detail Modal) as `.json` + human-readable `.txt` to `exports/items/` |
| `F11` | Toggle **Full-Screen Mode** (borderless Win32 console full-screen, restores exact window geometry on exit or second `F11`) |
| `?` | Toggle Help cheatsheet |
| `q` or `Ctrl+C` | Save catalog state, shut down AI server cleanly, and exit |

---

## Persistence & Exports

- **`data/catalog_state.json`** — Atomically saved allowlist (verified IPs & IP/process pairs) and user-flagged threats.
- **`data/events.jsonl`** — Append-only JSONL audit log of threat detections, errors, and AI verdicts.
- **`exports/`** — On-demand timestamped snapshots (`netwatch-report-*.json`, `threat-queue-*.csv`, and commented-out advisory `advisory-block-rules-*.ps1` Windows Firewall commands — never executed automatically).
