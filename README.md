# NetWatch

An autonomous, AI-assisted network traffic monitor, endpoint cataloguer, and threat-triage terminal UI built in **Rust** with **Ratatui** for Windows.

NetWatch intercepts incoming and outgoing network traffic on your machine, attributes flows to exact Windows processes (PID + executable path), extracts DNS queries/errors, TLS SNI hostnames, HTTP errors, ICMP errors, and TCP anomalies, catalogues all **Origins**, **Destinations**, and **Errors**, and runs a two-stage autonomous triage pipeline (instant deterministic heuristics + optional local LLM) alongside an **embedded localhost MCP server** so external AI harnesses can investigate live telemetry on demand.

![NetWatch Dashboard Overview](docs/screenshots/01-dashboard.png)

> *All screenshots below use 100% synthetic demo telemetry (RFC 5737 documentation IPs and placeholder paths).*

---

## Feature Walkthrough

### 1. Real-Time Dashboard & Threat Alerts
The **Dashboard (`[1]`)** provides live session traffic volume (`IN` / `OUT` with session start timestamp and uptime), 60-second RX/TX throughput sparklines, a protocol mix breakdown, a trust posture meter, a priority threat & unverified queue (showing both active and dismissed items), and a color-coded activity/AI/error feed (`AI`, `ERR`, `ACT`). Whenever a confirmed threat is detected, a high-contrast `! THREAT ALERT !` banner (with optional terminal bell) pins across the top bar until acknowledged.

### 2. Threat & Verification Queue with Reversible Triage
The **Threat Queue (`[2]`)** ranks unverified, suspicious, and confirmed threat flows by composite risk score and opens a live **Triage Inspector** showing heuristic signals, process executable path, packet/error counts, and autonomous AI reasoning.

Every triage action is **fully reversible**:
- **`[v]`** — Toggle **Verify & Allowlist** / Unverify
- **`[f]`** — Toggle **Flag as Threat** / Unflag
- **`[d]`** — Toggle **Dismiss** / Restore (filterable via the `Dismissed` and `Verified` tabs)
- **`[u]`** — Universal **Revert** back to clean heuristic evaluation

![NetWatch Threat Queue and Live Triage Inspector](docs/screenshots/02-threat-queue.png)

### 3. Origins & Destinations Endpoint Catalog
Tabs **`[3] Origins`** and **`[4] Destinations`** aggregate every observed host with public/LAN scope badges, reverse-DNS / TLS SNI hostnames, ports seen, owning Windows processes, bidirectional RX/TX volume, error totals, and AI summaries—sortable by Risk, Bytes, Errors, or Recency, with direct reversible marking (`[v]`/`[f]`/`[u]`).

![NetWatch Destinations Catalog and Endpoint Inspector](docs/screenshots/03-endpoints-catalog.png)

### 4. Network Errors & Anomaly Catalog
Tab **`[5] Errors`** aggregates TCP RSTs, TCP flag anomalies (Xmas/SYN scans), port scan bursts, DNS `NXDOMAIN` / `SERVFAIL` responses, ICMP unreachable packets, HTTP `4xx`/`5xx` responses, and Windows kernel MIB error deltas—grouped with category summary chips and full per-event inspection.

![NetWatch Network Errors Catalog](docs/screenshots/04-errors-catalog.png)

### 5. Live Packet & Flow Stream
Tab **`[6] Live Stream`** renders a high-contrast live feed of intercepted packets and socket flows with direction/protocol badges, exact byte sizes, TCP flags/states, owning process names, and resolved hostnames. Scrolling down automatically locks live pushdown so your selection stays anchored until you return to live (`g` / `Space`).

![NetWatch Live Packet and Flow Stream](docs/screenshots/05-live-stream.png)

### 6. Interactive Local AI Analyst Chat
Tab **`[7] AI Chat`** lets you interrogate live telemetry in plain English using a local `llama-server` model (default: `Qwen3-4B-Instruct-2507`). Press **`[m]`** on any Threat Queue item, Origin, Destination, Error, or Live Stream row to attach it directly to chat as an `@ ATTACHED` focus context. The model calls built-in telemetry tools (and optional web/IP intel tools) and cites every tool invoked inline.

![NetWatch Interactive AI Analyst Chat](docs/screenshots/06-ai-chat.png)

### 7. Portable Settings & Embedded Local MCP Server
Tab **`[8] Settings`** manages a portable `netwatch-settings.json` so you can move `NetWatch.exe` across machines and adjust your `llama-server` binary path, local `.gguf` or HuggingFace model, capture mode, triage thresholds, scroll speed, and **Embedded Local MCP Server** (`127.0.0.1:11436`)—with live one-click machine auto-discovery (`[d]`) and hot-apply (`Ctrl+S`).

![NetWatch Portable Settings and Local MCP Server](docs/screenshots/07-settings-mcp.png)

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
        │     └─► DNS-Only PTR Reverse-DNS Cache (DnsQuery_W, DNS_QUERY_NO_NETBT)
        │
        ▼
  TrafficCatalog (Origins • Destinations • Errors • Live Stream • 60s Sparklines)
        │
        ├─► Stage 1: Zero-Cost Heuristic Engine (microsecond scoring + allowlist dedup)
        │
        ├─► Stage 2: Autonomous Local AI Triage (Qwen3-4B-Instruct-2507 via llama-server)
        │     • Vulkan GPU offload (-ngl 99) with Q8_0 KV cache -> ~3.0 GiB VRAM, 0% idle CPU/GPU
        │     • Strict GBNF JSON-Schema output -> guaranteed valid structured verdicts
        │     • Managed auto-spawn or user-controlled external llama-server (--external-ai)
        │
        └─► Embedded Local MCP Server (127.0.0.1:11436 — Streamable HTTP /mcp, SSE /sse, --mcp-stdio)
              • 13 tools, 8 resources, 3 prompts for Claude, Codex, Hermes, Cursor, etc.
              • Works even when local AI is disabled (--no-ai)
        │
        ▼
  Ratatui Interactive TUI (8 Tabs • Reversible Triage • AI Chat • Portable Settings • F11 Fullscreen)
```

---

## Local AI Model (Minimal Machine Load)

Benchmarked on reference workstation hardware (**Intel Core i7-6700K, 64 GB RAM, NVIDIA GTX 1070 8 GB**) via `llama-server` Vulkan backend (see [docs/model-benchmark.md](docs/model-benchmark.md)):

| Metric | Measured Value |
| --- | --- |
| **Default Model** | `unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M` (~2.38 GB GGUF, non-thinking Qwen 3) |
| **Context Window** | `8192` tokens with quantized `Q8_0` KV cache (`-ctk q8_0 -ctv q8_0`) |
| **Net GPU VRAM** | `~3.0 GiB` (~4.0 GiB left free on an 8 GB GPU) |
| **Idle CPU / GPU** | `0.00% CPU` / `0–1% GPU` |
| **Triage / Chat Speed** | `~2.0 s` triage (`46 tok/s`) / `~4.9 s` full chat summary (`53 tok/s`) |
| **Ultra-Light Option** | `--model-hf bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M` (`~1.07 GiB` VRAM) |

NetWatch supports three AI runtime modes (configurable via CLI or Tab `[8] Settings`):
- **Auto** (default) — Attaches to an already-running `llama-server` on `127.0.0.1:11435` if present (leaving it running on exit), or spawns and cleanly terminates its own loopback `llama-server` process.
- **External (`--external-ai`)** — Connects only to your own user-managed `llama-server` (or any OpenAI-compatible endpoint) and never spawns or stops a server process.
- **Disabled (`--no-ai`)** — Zero-AI heuristic-only mode; the embedded MCP server remains fully operational so you can query live telemetry from your preferred external AI harness.

---

## Embedded Local MCP Server (External AI Harness Integration)

While NetWatch is running, an optional localhost-only **Model Context Protocol (MCP)** server listens on `127.0.0.1:11436` (configurable in Tab `[8] Settings`, shown as `MCP:11436` in the top status bar):

| Transport | Endpoint / Command |
| --- | --- |
| **Streamable HTTP** (recommended) | `http://127.0.0.1:11436/mcp` |
| **Legacy SSE** | `http://127.0.0.1:11436/sse` |
| **Stdio Bridge** (for stdio-only clients) | `NetWatch.exe --mcp-stdio` (or `netwatch-ai.exe --mcp-stdio`) |
| **Health Check** | `GET http://127.0.0.1:11436/health` |

- **13 MCP Tools:** `get_overview`, `query_threat_queue`, `get_queue_item`, `query_endpoints`, `get_endpoint`, `query_errors`, `query_live_stream`, `query_activity_log`, `get_settings_summary`, plus reversible triage actions `mark_queue_item` (`verify`/`unverify`/`flag`/`unflag`/`dismiss`/`restore`/`revert`), `mark_endpoint`, `request_ai_reassess`, and `export_snapshot` (disable write actions anytime in Settings).
- **8 MCP Resources (`netwatch://...`)** & **3 Investigation Prompts** (`triage_active_threats`, `investigate_endpoint`, `correlate_network_errors`).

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
Without elevation, NetWatch automatically runs in **CONN+MIB Mode** — monitoring all live incoming/outgoing TCP/UDP sockets, exact Windows processes, reverse DNS, interface RX/TX throughput, and Windows kernel MIB error deltas:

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

# Zero-AI heuristic-only mode (MCP server remains available for external harnesses):
.\target\release\netwatch-ai.exe --no-ai

# Air-gapped / offline AI chat (disables web_search and public IP RDAP lookups):
.\target\release\netwatch-ai.exe --no-web-search

# Headless 10-second telemetry & AI triage JSON dump:
.\target\release\netwatch-ai.exe --headless-seconds 10
```

### AI Analyst Chat Tools (`[7] AI Chat`)

In Tab `[7] AI Chat`, `Qwen3-4B-Instruct-2507` uses native OpenAI function calling to inspect every datapoint in NetWatch plus live external intelligence (disable external tools anytime with `--no-web-search`):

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
| `Ctrl+S` / `d` / `A` / `T` (in `[8] Settings`) | Save & live hot-apply `netwatch-settings.json` / Auto-Detect `llama-server` & models / Relaunch as Admin / Preview Threat Alert |
| `m` | **Ask AI** about the selected Queue / Origin / Destination / Error / Stream item (jumps to Tab 7 with context attached) |
| `F1` – `F4` (in AI Chat) | Run built-in quick queries (Top threats, Network errors, Top processes, Inbound/unusual ports) |
| `Ctrl+L` / `Ctrl+X` (in AI Chat) | Clear chat history / Detach focused item context |
| `j` / `k` or `↑` / `↓` / Mouse Wheel | Scroll selection (auto-locks live log pushdown while scrolled; return to top `g` or bottom `G` in AI Chat to resume live) |
| `S` / `Shift+↑↓` / `Ctrl+↑↓` / `J` / `K` / `Shift+Wheel` | Switch base scroll speed (`1x` / `5x` / `10x` via `S`) or hold for boosted fast scroll (`5x` / `10x` / `20x`) |
| `PgUp` / `PgDn` / `g` / `G` | Move highlight by a full visible page (`PgUp`/`PgDn`) or jump to top/live (`g`) / bottom (`G`) |
| `Enter` | Open full Detail Inspector modal |
| `/` | Filter / search current view (`Enter` commit, `Esc` clear) |
| `t` | Cycle Threat Queue filter (`All` / `Threats` / `Suspicious` / `Unverified` / `PendingAI` / `Dismissed` / `Verified`) |
| `s` | Cycle sort order (`Risk` / `Recent` / `Volume` / `Errors`) |
| `v` | Toggle **Verify & Allowlist** / **Unverify** on selected queue item or endpoint (persists to `data/catalog_state.json`) |
| `f` | Toggle **Flag as Confirmed Threat** / **Unflag** |
| `d` | Toggle **Dismiss** / **Restore** on selected queue item |
| `u` | **Revert** any manual marking back to clean heuristic state |
| `a` | Force immediate **AI Re-Assessment** |
| `p` | Promote selected Live Stream event into Threat Queue |
| `Space` | Pause / Resume Live Stream |
| `e` | Export the **active view's full sorted & filtered list** (CSV + JSON, plus advisory PS1 on Threats) to `exports/` |
| `E` (`Shift+E`) | Export **every full sorted threat list** (`All`, `Threats`, `Suspicious`, `Unverified`, `PendingAI`, `Origins`, `Destinations`, `Errors`, `Live Stream`, `full-report.json`, and advisory PS1) to `exports/sorted-lists-<ts>/` |
| `x` | Export the **currently selected individual item** (Queue Item, Origin, Destination, Error, or Live Stream event — also works inside `Enter` Detail Modal) as `.json` + human-readable `.txt` to `exports/items/` |
| `F11` | Toggle **Full-Screen Mode** (borderless Win32 console full-screen, restores exact window geometry on exit or second `F11`) |
| `?` | Toggle Help cheatsheet |
| `q` or `Ctrl+C` | Save catalog state, shut down managed AI server cleanly (leaving external servers untouched), and exit |

---

## Persistence & Exports

- **`netwatch-settings.json`** — Portable settings file stored alongside the executable (AI engine/model paths, capture mode, triage rules, retention limits, and MCP server configuration).
- **`data/catalog_state.json`** — Atomically saved allowlist (verified IPs & IP/process pairs), user-flagged threats, and dismissed queue keys.
- **`data/events.jsonl`** — Append-only JSONL audit log of threat detections, errors, triage changes, and AI verdicts.
- **`exports/`** — On-demand timestamped snapshots (`netwatch-report-*.json`, `threat-queue-*.csv`, `sorted-lists-*`, individual item exports in `exports/items/`, and commented-out advisory `advisory-block-rules-*.ps1` Windows Firewall commands — never executed automatically).
