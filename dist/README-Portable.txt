NetWatch — Standalone Portable Windows Executable
=================================================

You only need ONE file to run NetWatch on any Windows 10/11 (x64) machine:

    NetWatch.exe

Zero DLLs, installers, or Rust/Visual C++ runtimes are required.

Quick Setup on a New Machine (Laptop / Second PC)
-------------------------------------------------
1. Copy `NetWatch.exe` into any writable folder (e.g., `C:\Tools\NetWatch\`).
2. Double-click `NetWatch.exe` (runs immediately in CONN+MIB mode without Admin).
3. Press `8` or `F10` to open `[8] Settings`:
   - Press `d` (Auto-Detect) to scan this machine for `llama-server.exe` (PATH,
     WinGet, Scoop, Program Files, `C:\llama.cpp`, or next to `NetWatch.exe`),
     local `.gguf` files, cached HuggingFace `-hf` models, and active network adapters.
   - Default model download folder (`llama-server -hf`):
     `%USERPROFILE%\.cache\huggingface\hub` (or `LLAMA_CACHE` / `HF_HUB_CACHE` /
     `HF_HOME\hub` if set). This exact folder is scanned FIRST by Auto-Detect `[d]`.
   - Use `<-` / `->` or `Enter` to select your laptop's `llama-server.exe`, `.gguf`
     file (or `-hf` model), GPU offload layers (`-ngl 0` for CPU-only), KV cache
     precision (`q4_0`/`q8_0`/`f16`), poll interval, interface filter, trusted DNS /
     processes, threat alert bell, or external OpenAI-compatible API URL.
   - Press `Ctrl+S` (Save & Apply) to write `netwatch-settings.json` beside the `.exe`
     and hot-restart the local model / capture live without closing the app.
   - Press `T` in Settings to preview the high-contrast Threat Alert banner & bell.
   - For full raw packet + DNS + TLS SNI capture, press `A` (Relaunch as Admin) inside
     Settings, enable "Auto-Elevate Admin on Launch", or pass `--admin`.

Reversible Triage Markings (Tabs 2-4 & Detail Modal)
----------------------------------------------------
  v  Toggle VERIFIED / allowlist (or Unverify back to original verdict)
  f  Toggle THREAT flag (or Unflag back to original verdict)
  d  Toggle DISMISSED / Restore (dismissed threats stay visible & filterable via [t])
  u  Universal Undo / Revert any user or MCP marking back to its baseline verdict

Embedded Local MCP Server (Connect Claude, Codex, Hermes, Cursor, etc.)
-----------------------------------------------------------------------
While NetWatch.exe is running, it exposes a localhost-only MCP server (127.0.0.1:11436
by default; configurable in [8] Settings -> Section 5: Local MCP Server) so your AI
harness of choice can query 100% of live telemetry (overview, threat queue including
verified/dismissed items, origins, destinations, errors, live stream, activity log,
DNS cache, and 360-degree IP dossiers) and optionally apply/revert triage markings
with notes — with zero host file/shell scope creep inside NetWatch itself.

  Streamable HTTP (Claude Code, Codex, Hermes, Cursor, Antigravity):
    http://127.0.0.1:11436/mcp

  Legacy SSE Transport:
    http://127.0.0.1:11436/sse

  Stdio Bridge (for stdio-only MCP clients like Claude Desktop):
    Command: C:\path\to\NetWatch.exe
    Args:    ["--mcp-stdio"]

  Works even when NetWatch's built-in local AI is set to Disabled!

Portable Data Layout (Created Automatically Next to NetWatch.exe)
-----------------------------------------------------------------
  netwatch-settings.json   Persisted machine-specific settings
  data/catalog_state.json  Verified allowlist & flagged threats
  data/events.jsonl        Append-only security audit log
  exports/                 Sorted threat lists (e / E) & item dossiers (x)

(If placed inside a read-only folder like Program Files, files automatically fall back
to `%LOCALAPPDATA%\NetWatch\`.)
