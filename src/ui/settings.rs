use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ratatui::layout::{Alignment, Constraint, Direction as LayoutDirection, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Padding, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState,
};
use ratatui::Frame;

use crate::config::{
    default_model_download_dir, derive_model_label, AiMode, AppConfig, CaptureModePreference,
    MachineDiscovery, ModelSource, PortableSettings, DEFAULT_AI_URL, DEFAULT_MODEL_HF,
};
use crate::types::{McpServerState, McpStatus};
use crate::ui::chat::wrap_text;
use crate::ui::theme;

// ---------------------------------------------------------------------------
// Sections & Setting Fields Metadata (All 36 Portable Settings)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingSection {
    AiRuntime,
    NetworkCapture,
    ThreatTriage,
    StorageUi,
    McpServer,
}

impl SettingSection {
    pub fn title(self) -> &'static str {
        match self {
            SettingSection::AiRuntime => "1. AI Runtime & Model",
            SettingSection::NetworkCapture => "2. Network Capture & Elevation",
            SettingSection::ThreatTriage => "3. Threat Triage & Detection",
            SettingSection::StorageUi => "4. Storage, Retention & UI",
            SettingSection::McpServer => "5. Local MCP Server (AI Harness)",
        }
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            SettingSection::AiRuntime => "AI Runtime",
            SettingSection::NetworkCapture => "Capture",
            SettingSection::ThreatTriage => "Triage",
            SettingSection::StorageUi => "Storage & UI",
            SettingSection::McpServer => "MCP Server",
        }
    }

    pub fn accent(self) -> Color {
        match self {
            SettingSection::AiRuntime => theme::CYAN_BRIGHT,
            SettingSection::NetworkCapture => theme::EMERALD,
            SettingSection::ThreatTriage => theme::AMBER,
            SettingSection::StorageUi => theme::INDIGO,
            SettingSection::McpServer => theme::MAGENTA,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingKind {
    ToggleOrEnum,
    TextEdit,
    NumericEdit,
    PathOrCycle,
    ListEdit,
    SecretEdit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingField {
    // Section 1: AI Runtime & Model (1..=16)
    AiMode,
    LlamaServerPath,
    ModelSource,
    ModelPath,
    ModelHf,
    ModelLabel,
    AiPort,
    AiUrl,
    AiApiKey,
    GpuLayers,
    AiThreads,
    AiCtx,
    KvCacheType,
    DisableReasoning,
    LlamaExtraArgs,
    EnableWebSearch,

    // Section 2: Network Capture & Elevation (17..=21)
    CaptureMode,
    PollMs,
    EnableRdns,
    InterfaceFilter,
    AutoElevate,

    // Section 3: Threat Triage & Detection (22..=26)
    QueueThreshold,
    AiAutoVerifyMaxRisk,
    CustomDnsServers,
    TrustedProcesses,
    AlertSoundOnThreat,

    // Section 4: Storage, Retention & UI (27..=32)
    DataDir,
    ExportDir,
    DefaultScrollSpeed,
    StartFullscreen,
    MaxLiveStream,
    MaxErrors,

    // Section 5: Local MCP Server (33..=36)
    McpEnabled,
    McpPort,
    McpAuthToken,
    McpAllowTriageActions,
}

pub const SETTING_FIELDS: [SettingField; 36] = [
    // Section 1: AI Runtime & Model
    SettingField::AiMode,
    SettingField::LlamaServerPath,
    SettingField::ModelSource,
    SettingField::ModelPath,
    SettingField::ModelHf,
    SettingField::ModelLabel,
    SettingField::AiPort,
    SettingField::AiUrl,
    SettingField::AiApiKey,
    SettingField::GpuLayers,
    SettingField::AiThreads,
    SettingField::AiCtx,
    SettingField::KvCacheType,
    SettingField::DisableReasoning,
    SettingField::LlamaExtraArgs,
    SettingField::EnableWebSearch,
    // Section 2: Network Capture & Elevation
    SettingField::CaptureMode,
    SettingField::PollMs,
    SettingField::EnableRdns,
    SettingField::InterfaceFilter,
    SettingField::AutoElevate,
    // Section 3: Threat Triage & Detection
    SettingField::QueueThreshold,
    SettingField::AiAutoVerifyMaxRisk,
    SettingField::CustomDnsServers,
    SettingField::TrustedProcesses,
    SettingField::AlertSoundOnThreat,
    // Section 4: Storage, Retention & UI
    SettingField::DataDir,
    SettingField::ExportDir,
    SettingField::DefaultScrollSpeed,
    SettingField::StartFullscreen,
    SettingField::MaxLiveStream,
    SettingField::MaxErrors,
    // Section 5: Local MCP Server (External AI Harness)
    SettingField::McpEnabled,
    SettingField::McpPort,
    SettingField::McpAuthToken,
    SettingField::McpAllowTriageActions,
];

const GPU_LAYER_PRESETS: [u32; 6] = [0, 12, 20, 28, 35, 99];
const CTX_SIZE_PRESETS: [u32; 5] = [2048, 4096, 8192, 16384, 32768];

impl SettingField {
    pub fn section(self) -> SettingSection {
        match self {
            SettingField::AiMode
            | SettingField::LlamaServerPath
            | SettingField::ModelSource
            | SettingField::ModelPath
            | SettingField::ModelHf
            | SettingField::ModelLabel
            | SettingField::AiPort
            | SettingField::AiUrl
            | SettingField::AiApiKey
            | SettingField::GpuLayers
            | SettingField::AiThreads
            | SettingField::AiCtx
            | SettingField::KvCacheType
            | SettingField::DisableReasoning
            | SettingField::LlamaExtraArgs
            | SettingField::EnableWebSearch => SettingSection::AiRuntime,

            SettingField::CaptureMode
            | SettingField::PollMs
            | SettingField::EnableRdns
            | SettingField::InterfaceFilter
            | SettingField::AutoElevate => SettingSection::NetworkCapture,

            SettingField::QueueThreshold
            | SettingField::AiAutoVerifyMaxRisk
            | SettingField::CustomDnsServers
            | SettingField::TrustedProcesses
            | SettingField::AlertSoundOnThreat => SettingSection::ThreatTriage,

            SettingField::DataDir
            | SettingField::ExportDir
            | SettingField::DefaultScrollSpeed
            | SettingField::StartFullscreen
            | SettingField::MaxLiveStream
            | SettingField::MaxErrors => SettingSection::StorageUi,

            SettingField::McpEnabled
            | SettingField::McpPort
            | SettingField::McpAuthToken
            | SettingField::McpAllowTriageActions => SettingSection::McpServer,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SettingField::AiMode => "AI Engine Mode",
            SettingField::LlamaServerPath => "llama-server Binary Path",
            SettingField::ModelSource => "Model Source",
            SettingField::ModelPath => "Local .gguf Model Path",
            SettingField::ModelHf => "HuggingFace Model (-hf)",
            SettingField::ModelLabel => "Display Model Label",
            SettingField::AiPort => "Local AI Server Port",
            SettingField::AiUrl => "External AI Base URL",
            SettingField::AiApiKey => "External API Key",
            SettingField::GpuLayers => "GPU Offload Layers (-ngl)",
            SettingField::AiThreads => "AI CPU Threads",
            SettingField::AiCtx => "AI Context Window (--ctx-size)",
            SettingField::KvCacheType => "KV Cache Precision (-ctk/-ctv)",
            SettingField::DisableReasoning => "Disable Thinking (--reasoning off)",
            SettingField::LlamaExtraArgs => "Extra llama-server Args",
            SettingField::EnableWebSearch => "AI Web Search & IP Intel",
            SettingField::CaptureMode => "Capture Mode Preference",
            SettingField::PollMs => "Socket/MIB Poll Interval (ms)",
            SettingField::EnableRdns => "Reverse DNS (rDNS) Lookups",
            SettingField::InterfaceFilter => "Interface Name Filter",
            SettingField::AutoElevate => "Auto-Elevate Admin on Launch",
            SettingField::QueueThreshold => "Auto-Queue Heuristic Threshold",
            SettingField::AiAutoVerifyMaxRisk => "AI Auto-Verify Max Risk Cutoff",
            SettingField::CustomDnsServers => "Extra Trusted DNS Servers",
            SettingField::TrustedProcesses => "Trusted / Ignored Processes",
            SettingField::AlertSoundOnThreat => "Threat Alert Sound (Bell)",
            SettingField::DataDir => "Data Directory",
            SettingField::ExportDir => "Exports Directory",
            SettingField::DefaultScrollSpeed => "Default Scroll Speed",
            SettingField::StartFullscreen => "Start in Fullscreen (F11)",
            SettingField::MaxLiveStream => "Max Live Stream Events",
            SettingField::MaxErrors => "Max Stored Errors",
            SettingField::McpEnabled => "Local MCP Server (127.0.0.1)",
            SettingField::McpPort => "MCP Localhost Port",
            SettingField::McpAuthToken => "MCP Bearer Auth Token",
            SettingField::McpAllowTriageActions => "MCP Allow Triage Markings",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            SettingField::AiMode => "AI Engine Mode",
            SettingField::LlamaServerPath => "llama-server Binary",
            SettingField::ModelSource => "Model Source",
            SettingField::ModelPath => "Local .gguf Path",
            SettingField::ModelHf => "HuggingFace (-hf)",
            SettingField::ModelLabel => "Display Model Label",
            SettingField::AiPort => "Local AI Port",
            SettingField::AiUrl => "External AI URL",
            SettingField::AiApiKey => "External API Key",
            SettingField::GpuLayers => "GPU Layers (-ngl)",
            SettingField::AiThreads => "AI CPU Threads",
            SettingField::AiCtx => "Context (--ctx-size)",
            SettingField::KvCacheType => "KV Cache (-ctk/-ctv)",
            SettingField::DisableReasoning => "Disable Thinking",
            SettingField::LlamaExtraArgs => "Extra llama Args",
            SettingField::EnableWebSearch => "AI Web & IP Intel",
            SettingField::CaptureMode => "Capture Mode",
            SettingField::PollMs => "Poll Interval (ms)",
            SettingField::EnableRdns => "Reverse DNS (rDNS)",
            SettingField::InterfaceFilter => "Interface Filter",
            SettingField::AutoElevate => "Auto-Elevate Admin",
            SettingField::QueueThreshold => "Queue Threshold",
            SettingField::AiAutoVerifyMaxRisk => "AI Auto-Verify Max",
            SettingField::CustomDnsServers => "Trusted DNS IPs",
            SettingField::TrustedProcesses => "Trusted Processes",
            SettingField::AlertSoundOnThreat => "Threat Alert Sound",
            SettingField::DataDir => "Data Directory",
            SettingField::ExportDir => "Exports Directory",
            SettingField::DefaultScrollSpeed => "Default Scroll",
            SettingField::StartFullscreen => "Start Fullscreen",
            SettingField::MaxLiveStream => "Max Live Stream",
            SettingField::MaxErrors => "Max Stored Errors",
            SettingField::McpEnabled => "Local MCP Server",
            SettingField::McpPort => "MCP Port",
            SettingField::McpAuthToken => "MCP Auth Token",
            SettingField::McpAllowTriageActions => "MCP Triage Actions",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            SettingField::AiMode => {
                "Choose how NetWatch runs LLM threat triage and AI Chat: auto-managed local llama-server, an external OpenAI-compatible API, or heuristics-only mode."
            }
            SettingField::LlamaServerPath => {
                "Path to llama-server.exe. Leave empty to auto-detect from portable exe folder, PATH, WinGet, or Scoop."
            }
            SettingField::ModelSource => {
                "Load a model via HuggingFace repo download/cache (-hf) or point directly at a local .gguf file (-m)."
            }
            SettingField::ModelPath => {
                "Explicit local .gguf file passed via -m when Model Source is LocalGguf. Press Left/Right to cycle discovered .gguf files."
            }
            SettingField::ModelHf => {
                "HuggingFace repo[:quant] passed to llama-server -hf. Press Left/Right to cycle models found in your local llama-server cache."
            }
            SettingField::ModelLabel => {
                "Display name shown in the TUI header and sent as the model identifier to External OpenAI APIs."
            }
            SettingField::AiPort => {
                "Localhost TCP port (1024-65535) bound by managed llama-server on 127.0.0.1."
            }
            SettingField::AiUrl => {
                "Base URL for External OpenAI API mode (e.g. http://127.0.0.1:11434 for Ollama or http://127.0.0.1:1234 for LM Studio)."
            }
            SettingField::AiApiKey => {
                "Optional Bearer token for External OpenAI API mode. Masked in the UI when configured."
            }
            SettingField::GpuLayers => {
                "Number of transformer layers offloaded to GPU (-ngl). Use 99 for full GPU offload or 0 for CPU-only."
            }
            SettingField::AiThreads => {
                "CPU worker threads passed to llama-server (--threads). Keep modest (2-4) to stay quiet while monitoring traffic."
            }
            SettingField::AiCtx => {
                "Context window token size (--ctx-size). 8192 balances multi-turn AI Chat and catalog context."
            }
            SettingField::KvCacheType => {
                "KV cache quantization (-ctk / -ctv). q8_0 saves ~50% VRAM; q4_0 fits tight laptop GPUs; f16 maximizes compatibility."
            }
            SettingField::DisableReasoning => {
                "Passes --reasoning off to llama-server so thinking-capable models answer concisely and fast without long hidden chains."
            }
            SettingField::LlamaExtraArgs => {
                "Optional extra CLI flags appended to llama-server (e.g. --no-mmap --device Vulkan0)."
            }
            SettingField::EnableWebSearch => {
                "Allow AI Chat to run live RDAP/ASN IP intelligence and web search lookups. Switch to Offline for air-gapped networks."
            }
            SettingField::CaptureMode => {
                "Auto uses Raw IPv4 sockets + IP Helper when elevated (or Conn+MIB as standard user). Conn+MIB skips raw sockets; Demo runs synthetic traffic."
            }
            SettingField::PollMs => {
                "Windows IP Helper socket table and MIB telemetry polling interval in milliseconds (100-10000 ms)."
            }
            SettingField::EnableRdns => {
                "Resolve reverse-DNS PTR hostnames for observed remote IPs. Disable on restricted networks or to reduce DNS chatter."
            }
            SettingField::InterfaceFilter => {
                "Case-insensitive substring filter for monitored network adapters (empty monitors all active NICs). Press Left/Right to cycle detected adapters."
            }
            SettingField::AutoElevate => {
                "Automatically prompt for Windows Administrator UAC elevation at startup so full Raw Packet capture is enabled immediately."
            }
            SettingField::QueueThreshold => {
                "Minimum heuristic score (0-100) required to auto-queue traffic before AI verification. Lower values inspect more traffic."
            }
            SettingField::AiAutoVerifyMaxRisk => {
                "Maximum AI risk score (0-60) that allows autonomous auto-verification to clear benign flows from the review queue."
            }
            SettingField::CustomDnsServers => {
                "Comma-separated extra trusted DNS resolver IPs (e.g. corporate/Pi-hole/Tailscale resolvers like 10.0.0.2, 192.168.1.53)."
            }
            SettingField::TrustedProcesses => {
                "Comma-separated local process names (e.g. spotify.exe, steam.exe) treated as lower-noise trusted workloads."
            }
            SettingField::AlertSoundOnThreat => {
                "Emit a terminal bell chime whenever a new Threat is detected or previewed. Visual crimson Threat Alert banners remain active even when muted."
            }
            SettingField::DataDir => {
                "Directory for persisted catalog state, allowlist, and JSONL logs. Relative paths resolve next to the NetWatch executable."
            }
            SettingField::ExportDir => {
                "Directory for exported threat queues, catalogs, and individual item snapshots. Relative paths stay portable."
            }
            SettingField::DefaultScrollSpeed => {
                "Default row/line scroll step (1x, 5x, or 10x) loaded at startup and synced when saving settings."
            }
            SettingField::StartFullscreen => {
                "Automatically enter F11 borderless full-screen console mode immediately on application launch."
            }
            SettingField::MaxLiveStream => {
                "Maximum rolling events retained in the Live Stream ring buffer (100-5000)."
            }
            SettingField::MaxErrors => {
                "Maximum network error entries retained in memory (100-10000)."
            }
            SettingField::McpEnabled => {
                "Run an embedded localhost-only MCP server (Streamable HTTP /mcp + SSE /sse) while NetWatch is open so Claude, Codex, Hermes, or Cursor can query all live telemetry."
            }
            SettingField::McpPort => {
                "Localhost TCP port (1024-65535) bound strictly to 127.0.0.1 for the embedded MCP server (default 11436)."
            }
            SettingField::McpAuthToken => {
                "Optional Bearer token required in Authorization header for local MCP clients. Leave empty for open localhost-only access."
            }
            SettingField::McpAllowTriageActions => {
                "Allow connected MCP harnesses to verify, flag, dismiss, restore, or revert items and attach notes live in NetWatch. Turn OFF for strictly read-only MCP."
            }
        }
    }

    pub fn tip(self) -> &'static str {
        match self {
            SettingField::AiMode => {
                "Laptop tip: Use ExternalApi to point at a LAN desktop GPU, or Disabled on battery."
            }
            SettingField::LlamaServerPath => {
                "Portable tip: Place llama-server.exe beside the NetWatch executable and leave this empty."
            }
            SettingField::ModelSource => {
                "Offline tip: Switch to Local .gguf (-m) with a USB/local model for zero downloads."
            }
            SettingField::ModelPath => {
                "Cycle discovered .gguf files with Left/Right; Display Model Label updates automatically."
            }
            SettingField::ModelHf => {
                "Press [d] to refresh cached -hf models from `llama-server --cache-list`."
            }
            SettingField::ModelLabel => {
                "When using External OpenAI API, set this to the exact model id expected by the server."
            }
            SettingField::AiPort => {
                "Change only if another service already binds 11435 on this machine."
            }
            SettingField::AiUrl => {
                "Applies when AI Engine Mode is External OpenAI API (Ctrl+S restarts AI client)."
            }
            SettingField::AiApiKey => {
                "Leave blank for local Ollama/LM Studio/llama-server instances without authentication."
            }
            SettingField::GpuLayers => {
                "Laptop tip: Use 0 (CPU-only) or 12-20 on 4GB iGPUs; 99 offloads all layers on 6GB+ GPUs."
            }
            SettingField::AiThreads => {
                "2 threads keeps fan noise low; increase to 4-8 if running CPU-only (-ngl 0)."
            }
            SettingField::AiCtx => {
                "Laptop tip: Drop to 4096 if VRAM/RAM is tight; 8192 is ideal for deep chat sessions."
            }
            SettingField::KvCacheType => {
                "Use q4_0 on 4GB laptops to halve KV memory; use f16 if an older llama-server rejects -ctk."
            }
            SettingField::DisableReasoning => {
                "Keep ON for Qwen3 models so threat assessments return crisp JSON without token bloat."
            }
            SettingField::LlamaExtraArgs => {
                "Quotes are supported, e.g. --device \"Vulkan 0\" --no-mmap."
            }
            SettingField::EnableWebSearch => {
                "Set to Offline on air-gapped or strictly isolated incident-response hosts."
            }
            SettingField::CaptureMode => {
                "Auto works everywhere; press [A] for Admin UAC relaunch to unlock raw packet capture."
            }
            SettingField::PollMs => {
                "500ms is responsive; 1000-2000ms reduces CPU wakeups on battery-powered laptops."
            }
            SettingField::EnableRdns => {
                "Helpful for naming public IPs; turn off if DNS timeouts slow down labeling."
            }
            SettingField::InterfaceFilter => {
                "Laptop tip: Pick 'Wi-Fi' or 'Ethernet' with Left/Right to ignore virtual/VPN adapters."
            }
            SettingField::AutoElevate => {
                "Requires UAC confirmation on launch; leave OFF if you prefer standard-user startup."
            }
            SettingField::QueueThreshold => {
                "Default 15 queues noteworthy public/unverified flows; 0 queues every unverified public flow."
            }
            SettingField::AiAutoVerifyMaxRisk => {
                "Lower to 10-15 for stricter manual review; raise to 25-30 for calmer high-volume hosts."
            }
            SettingField::CustomDnsServers => {
                "Prevents false-positive alerts on internal corporate, VPN, or Pi-hole DNS servers."
            }
            SettingField::TrustedProcesses => {
                "Matches process filenames case-insensitively (e.g. code.exe, chrome.exe)."
            }
            SettingField::AlertSoundOnThreat => {
                "Press [T] in Settings anytime to preview the Threat Alert banner and terminal bell."
            }
            SettingField::DataDir => {
                "Default 'data' stays portable alongside the executable when copied to a USB drive."
            }
            SettingField::ExportDir => {
                "Default 'exports' writes CSV/JSON reports cleanly beside the portable executable."
            }
            SettingField::DefaultScrollSpeed => {
                "You can also switch scroll speed temporarily anytime using [S]."
            }
            SettingField::StartFullscreen => {
                "Toggle fullscreen live anytime with [F11] from any tab or modal."
            }
            SettingField::MaxLiveStream => {
                "Lower to 250-500 on low-RAM laptops or raise up to 5000 for longer packet history."
            }
            SettingField::MaxErrors => {
                "Controls in-memory history on Tab [5] Errors (100-10000)."
            }
            SettingField::McpEnabled => {
                "Works even with AI Engine Mode = Disabled! Connect via http://127.0.0.1:<port>/mcp or `NetWatch.exe --mcp-stdio`."
            }
            SettingField::McpPort => {
                "Change if port 11436 is busy; Ctrl+S restarts the embedded MCP listener immediately."
            }
            SettingField::McpAuthToken => {
                "When set, pass `Authorization: Bearer <token>` in HTTP headers or `--mcp-token <token>` with `--mcp-stdio`."
            }
            SettingField::McpAllowTriageActions => {
                "NetWatch MCP never exposes shell or file access — only network telemetry and reversible NetWatch triage markings."
            }
        }
    }

    pub fn kind(self) -> SettingKind {
        match self {
            SettingField::AiMode
            | SettingField::ModelSource
            | SettingField::KvCacheType
            | SettingField::DisableReasoning
            | SettingField::EnableWebSearch
            | SettingField::CaptureMode
            | SettingField::EnableRdns
            | SettingField::AutoElevate
            | SettingField::AlertSoundOnThreat
            | SettingField::DefaultScrollSpeed
            | SettingField::StartFullscreen
            | SettingField::McpEnabled
            | SettingField::McpAllowTriageActions => SettingKind::ToggleOrEnum,

            SettingField::LlamaServerPath
            | SettingField::ModelPath
            | SettingField::ModelHf
            | SettingField::InterfaceFilter => SettingKind::PathOrCycle,

            SettingField::AiPort
            | SettingField::GpuLayers
            | SettingField::AiThreads
            | SettingField::AiCtx
            | SettingField::PollMs
            | SettingField::QueueThreshold
            | SettingField::AiAutoVerifyMaxRisk
            | SettingField::MaxLiveStream
            | SettingField::MaxErrors
            | SettingField::McpPort => SettingKind::NumericEdit,

            SettingField::CustomDnsServers | SettingField::TrustedProcesses => {
                SettingKind::ListEdit
            }

            SettingField::AiApiKey | SettingField::McpAuthToken => SettingKind::SecretEdit,

            SettingField::ModelLabel
            | SettingField::AiUrl
            | SettingField::LlamaExtraArgs
            | SettingField::DataDir
            | SettingField::ExportDir => SettingKind::TextEdit,
        }
    }

    pub fn is_direct_toggle(self) -> bool {
        self.kind() == SettingKind::ToggleOrEnum
    }

    pub fn interaction_hint(self) -> &'static str {
        match self.kind() {
            SettingKind::ToggleOrEnum => "[Enter/Space/<-/->] Toggle or cycle value",
            SettingKind::PathOrCycle => "[Enter] Edit path/value  [<-/->] Cycle discovered",
            SettingKind::NumericEdit => "[Enter] Edit number  [<-/->] Adjust / cycle",
            SettingKind::ListEdit => "[Enter] Edit comma-separated list",
            SettingKind::SecretEdit => "[Enter] Edit API key (masked in view)",
            SettingKind::TextEdit => "[Enter] Edit text value",
        }
    }

    pub fn is_modified(self, draft: &PortableSettings, saved: &PortableSettings) -> bool {
        match self {
            SettingField::AiMode => draft.ai_mode != saved.ai_mode,
            SettingField::LlamaServerPath => draft.llama_server_path != saved.llama_server_path,
            SettingField::ModelSource => draft.model_source != saved.model_source,
            SettingField::ModelPath => draft.model_path != saved.model_path,
            SettingField::ModelHf => draft.model_hf != saved.model_hf,
            SettingField::ModelLabel => draft.model_label != saved.model_label,
            SettingField::AiPort => draft.ai_port != saved.ai_port,
            SettingField::AiUrl => draft.ai_url != saved.ai_url,
            SettingField::AiApiKey => draft.ai_api_key != saved.ai_api_key,
            SettingField::GpuLayers => draft.gpu_layers != saved.gpu_layers,
            SettingField::AiThreads => draft.ai_threads != saved.ai_threads,
            SettingField::AiCtx => draft.ai_ctx != saved.ai_ctx,
            SettingField::KvCacheType => draft.kv_cache_type != saved.kv_cache_type,
            SettingField::DisableReasoning => draft.disable_reasoning != saved.disable_reasoning,
            SettingField::LlamaExtraArgs => draft.llama_extra_args != saved.llama_extra_args,
            SettingField::EnableWebSearch => draft.enable_web_search != saved.enable_web_search,
            SettingField::CaptureMode => draft.capture_mode != saved.capture_mode,
            SettingField::PollMs => draft.poll_ms != saved.poll_ms,
            SettingField::EnableRdns => draft.enable_rdns != saved.enable_rdns,
            SettingField::InterfaceFilter => draft.interface_filter != saved.interface_filter,
            SettingField::AutoElevate => draft.auto_elevate != saved.auto_elevate,
            SettingField::QueueThreshold => draft.queue_threshold != saved.queue_threshold,
            SettingField::AiAutoVerifyMaxRisk => {
                draft.ai_auto_verify_max_risk != saved.ai_auto_verify_max_risk
            }
            SettingField::CustomDnsServers => draft.custom_dns_servers != saved.custom_dns_servers,
            SettingField::TrustedProcesses => draft.trusted_processes != saved.trusted_processes,
            SettingField::AlertSoundOnThreat => {
                draft.alert_sound_on_threat != saved.alert_sound_on_threat
            }
            SettingField::DataDir => draft.data_dir != saved.data_dir,
            SettingField::ExportDir => draft.export_dir != saved.export_dir,
            SettingField::DefaultScrollSpeed => {
                draft.default_scroll_speed != saved.default_scroll_speed
            }
            SettingField::StartFullscreen => draft.start_fullscreen != saved.start_fullscreen,
            SettingField::MaxLiveStream => draft.max_live_stream != saved.max_live_stream,
            SettingField::MaxErrors => draft.max_errors != saved.max_errors,
            SettingField::McpEnabled => draft.mcp_enabled != saved.mcp_enabled,
            SettingField::McpPort => draft.mcp_port != saved.mcp_port,
            SettingField::McpAuthToken => draft.mcp_auth_token != saved.mcp_auth_token,
            SettingField::McpAllowTriageActions => {
                draft.mcp_allow_triage_actions != saved.mcp_allow_triage_actions
            }
        }
    }

    pub fn edit_initial_value(self, s: &PortableSettings) -> String {
        match self {
            SettingField::LlamaServerPath => s
                .llama_server_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            SettingField::ModelPath => s
                .model_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            SettingField::ModelHf => s.model_hf.clone(),
            SettingField::ModelLabel => s.model_label.clone(),
            SettingField::AiPort => s.ai_port.to_string(),
            SettingField::AiUrl => s.ai_url.clone(),
            SettingField::AiApiKey => s.ai_api_key.clone().unwrap_or_default(),
            SettingField::GpuLayers => s.gpu_layers.to_string(),
            SettingField::AiThreads => s.ai_threads.to_string(),
            SettingField::AiCtx => s.ai_ctx.to_string(),
            SettingField::LlamaExtraArgs => s.llama_extra_args.clone(),
            SettingField::PollMs => s.poll_ms.to_string(),
            SettingField::InterfaceFilter => s.interface_filter.clone(),
            SettingField::QueueThreshold => s.queue_threshold.to_string(),
            SettingField::AiAutoVerifyMaxRisk => s.ai_auto_verify_max_risk.to_string(),
            SettingField::CustomDnsServers => s.custom_dns_servers.join(", "),
            SettingField::TrustedProcesses => s.trusted_processes.join(", "),
            SettingField::DataDir => s.data_dir.to_string_lossy().to_string(),
            SettingField::ExportDir => s.export_dir.to_string_lossy().to_string(),
            SettingField::MaxLiveStream => s.max_live_stream.to_string(),
            SettingField::MaxErrors => s.max_errors.to_string(),
            SettingField::McpPort => s.mcp_port.to_string(),
            SettingField::McpAuthToken => s.mcp_auth_token.clone().unwrap_or_default(),
            _ => self.display_full_value(s),
        }
    }

    pub fn display_full_value(self, s: &PortableSettings) -> String {
        match self {
            SettingField::AiMode => s.ai_mode.label().to_string(),
            SettingField::LlamaServerPath => match &s.llama_server_path {
                Some(p) => p.to_string_lossy().to_string(),
                None => "Auto-Detect".to_string(),
            },
            SettingField::ModelSource => s.model_source.label().to_string(),
            SettingField::ModelPath => match &s.model_path {
                Some(p) => p.to_string_lossy().to_string(),
                None => "(not set)".to_string(),
            },
            SettingField::ModelHf => s.model_hf.clone(),
            SettingField::ModelLabel => s.model_label.clone(),
            SettingField::AiPort => s.ai_port.to_string(),
            SettingField::AiUrl => s.ai_url.clone(),
            SettingField::AiApiKey => match &s.ai_api_key {
                Some(k) if !k.is_empty() => "********".to_string(),
                _ => "(none)".to_string(),
            },
            SettingField::GpuLayers => {
                if s.gpu_layers == 0 {
                    "0 (CPU only)".to_string()
                } else if s.gpu_layers >= 99 {
                    format!("{} (All GPU)", s.gpu_layers)
                } else {
                    s.gpu_layers.to_string()
                }
            }
            SettingField::AiThreads => s.ai_threads.to_string(),
            SettingField::AiCtx => s.ai_ctx.to_string(),
            SettingField::KvCacheType => s.kv_cache_type.label().to_string(),
            SettingField::DisableReasoning => {
                if s.disable_reasoning {
                    "ON (--reasoning off)".to_string()
                } else {
                    "OFF (allow thinking)".to_string()
                }
            }
            SettingField::LlamaExtraArgs => {
                if s.llama_extra_args.trim().is_empty() {
                    "(none)".to_string()
                } else {
                    s.llama_extra_args.clone()
                }
            }
            SettingField::EnableWebSearch => {
                if s.enable_web_search {
                    "Enabled".to_string()
                } else {
                    "Offline".to_string()
                }
            }
            SettingField::CaptureMode => s.capture_mode.label().to_string(),
            SettingField::PollMs => format!("{} ms", s.poll_ms),
            SettingField::EnableRdns => {
                if s.enable_rdns {
                    "Enabled".to_string()
                } else {
                    "Disabled".to_string()
                }
            }
            SettingField::InterfaceFilter => {
                if s.interface_filter.trim().is_empty() {
                    "(All active NICs)".to_string()
                } else {
                    s.interface_filter.clone()
                }
            }
            SettingField::AutoElevate => {
                if s.auto_elevate {
                    "ON".to_string()
                } else {
                    "OFF".to_string()
                }
            }
            SettingField::QueueThreshold => format!("{}/100", s.queue_threshold),
            SettingField::AiAutoVerifyMaxRisk => format!("{}/60", s.ai_auto_verify_max_risk),
            SettingField::CustomDnsServers => {
                if s.custom_dns_servers.is_empty() {
                    "(none)".to_string()
                } else {
                    s.custom_dns_servers.join(", ")
                }
            }
            SettingField::TrustedProcesses => {
                if s.trusted_processes.is_empty() {
                    "(none)".to_string()
                } else {
                    s.trusted_processes.join(", ")
                }
            }
            SettingField::AlertSoundOnThreat => {
                if s.alert_sound_on_threat {
                    "ON".to_string()
                } else {
                    "OFF".to_string()
                }
            }
            SettingField::DataDir => s.data_dir.to_string_lossy().to_string(),
            SettingField::ExportDir => s.export_dir.to_string_lossy().to_string(),
            SettingField::DefaultScrollSpeed => s.default_scroll_speed.label().to_string(),
            SettingField::StartFullscreen => {
                if s.start_fullscreen {
                    "ON".to_string()
                } else {
                    "OFF".to_string()
                }
            }
            SettingField::MaxLiveStream => s.max_live_stream.to_string(),
            SettingField::MaxErrors => s.max_errors.to_string(),
            SettingField::McpEnabled => {
                if s.mcp_enabled {
                    format!("Enabled (127.0.0.1:{})", s.mcp_port)
                } else {
                    "Disabled".to_string()
                }
            }
            SettingField::McpPort => s.mcp_port.to_string(),
            SettingField::McpAuthToken => match &s.mcp_auth_token {
                Some(k) if !k.is_empty() => "********".to_string(),
                _ => "(none / localhost)".to_string(),
            },
            SettingField::McpAllowTriageActions => {
                if s.mcp_allow_triage_actions {
                    "Allowed (Mark/Revert)".to_string()
                } else {
                    "Read-Only".to_string()
                }
            }
        }
    }

    /// Cycle or toggle value via Left (`delta < 0`) / Right (`delta > 0`) or direct `Enter`/`Space`.
    /// Returns an optional toast notice.
    pub fn step_value(
        self,
        delta: isize,
        draft: &mut PortableSettings,
        discovery: &MachineDiscovery,
    ) -> Option<String> {
        let forward = delta >= 0;
        match self {
            SettingField::AiMode => {
                draft.ai_mode = if forward {
                    draft.ai_mode.next()
                } else {
                    draft.ai_mode.prev()
                };
                None
            }
            SettingField::LlamaServerPath => {
                if discovery.llama_servers.is_empty() {
                    if draft.llama_server_path.is_some() {
                        draft.llama_server_path = None;
                        return Some("llama-server reset to Auto-Detect".to_string());
                    }
                    return Some(
                        "No llama-server found; press [Enter] to type path or [d] to scan"
                            .to_string(),
                    );
                }
                draft.llama_server_path = cycle_optional_items(
                    &draft.llama_server_path,
                    &discovery.llama_servers,
                    delta,
                );
                None
            }
            SettingField::ModelSource => {
                draft.model_source = draft.model_source.toggle();
                None
            }
            SettingField::ModelPath => {
                let paths: Vec<PathBuf> =
                    discovery.local_ggufs.iter().map(|g| g.path.clone()).collect();
                if paths.is_empty() {
                    if draft.model_path.is_some() {
                        draft.model_path = None;
                        return Some("Cleared local .gguf path".to_string());
                    }
                    return Some(
                        "No local .gguf files discovered; press [Enter] to type path or [d] to scan"
                            .to_string(),
                    );
                }
                let next = cycle_optional_items(&draft.model_path, &paths, delta);
                draft.model_path = next.clone();
                if let Some(ref p) = next {
                    draft.model_source = ModelSource::LocalGguf;
                    draft.model_label =
                        derive_model_label(ModelSource::LocalGguf, Some(p), &draft.model_hf);
                    return Some(format!("Selected local GGUF: {}", draft.model_label));
                }
                None
            }
            SettingField::ModelHf => {
                let mut candidates = discovery.cached_hf_models.clone();
                if !candidates.iter().any(|m| m == DEFAULT_MODEL_HF) {
                    candidates.insert(0, DEFAULT_MODEL_HF.to_string());
                }
                if candidates.len() <= 1 {
                    return Some(
                        "No additional cached HF models; press [Enter] to edit or [d] to scan"
                            .to_string(),
                    );
                }
                let next = cycle_string_items(&draft.model_hf, &candidates, delta);
                draft.model_hf = next;
                draft.model_source = ModelSource::HuggingFace;
                draft.model_label =
                    derive_model_label(ModelSource::HuggingFace, None, &draft.model_hf);
                None
            }
            SettingField::AiPort => {
                let next = (draft.ai_port as isize + delta).clamp(1024, 65535) as u16;
                draft.ai_port = next;
                None
            }
            SettingField::GpuLayers => {
                draft.gpu_layers = cycle_preset(draft.gpu_layers, &GPU_LAYER_PRESETS, delta);
                None
            }
            SettingField::AiThreads => {
                let next = (draft.ai_threads as isize + delta).clamp(1, 64) as u32;
                draft.ai_threads = next;
                None
            }
            SettingField::AiCtx => {
                draft.ai_ctx = cycle_preset(draft.ai_ctx, &CTX_SIZE_PRESETS, delta);
                None
            }
            SettingField::KvCacheType => {
                draft.kv_cache_type = if forward {
                    draft.kv_cache_type.next()
                } else {
                    draft.kv_cache_type.prev()
                };
                None
            }
            SettingField::DisableReasoning => {
                draft.disable_reasoning = !draft.disable_reasoning;
                None
            }
            SettingField::EnableWebSearch => {
                draft.enable_web_search = !draft.enable_web_search;
                None
            }
            SettingField::CaptureMode => {
                draft.capture_mode = if forward {
                    draft.capture_mode.next()
                } else {
                    draft.capture_mode.prev()
                };
                None
            }
            SettingField::PollMs => {
                let step = if forward { 100isize } else { -100isize };
                let next = (draft.poll_ms as isize + step).clamp(100, 10_000) as u64;
                draft.poll_ms = next;
                None
            }
            SettingField::EnableRdns => {
                draft.enable_rdns = !draft.enable_rdns;
                None
            }
            SettingField::InterfaceFilter => {
                if discovery.active_adapters.is_empty() {
                    if !draft.interface_filter.is_empty() {
                        draft.interface_filter.clear();
                        return Some("Interface filter cleared (monitoring all NICs)".to_string());
                    }
                    return Some(
                        "No active adapters discovered; press [Enter] to edit or [d] to scan"
                            .to_string(),
                    );
                }
                let mut ring: Vec<String> = Vec::with_capacity(discovery.active_adapters.len() + 1);
                ring.push(String::new());
                ring.extend(discovery.active_adapters.iter().cloned());
                draft.interface_filter = cycle_string_items(&draft.interface_filter, &ring, delta);
                None
            }
            SettingField::AutoElevate => {
                draft.auto_elevate = !draft.auto_elevate;
                None
            }
            SettingField::QueueThreshold => {
                let step = if forward { 5isize } else { -5isize };
                let next = (draft.queue_threshold as isize + step).clamp(0, 100) as u8;
                draft.queue_threshold = next;
                None
            }
            SettingField::AiAutoVerifyMaxRisk => {
                let step = if forward { 5isize } else { -5isize };
                let next = (draft.ai_auto_verify_max_risk as isize + step).clamp(0, 60) as u8;
                draft.ai_auto_verify_max_risk = next;
                None
            }
            SettingField::AlertSoundOnThreat => {
                draft.alert_sound_on_threat = !draft.alert_sound_on_threat;
                None
            }
            SettingField::DefaultScrollSpeed => {
                draft.default_scroll_speed = if forward {
                    draft.default_scroll_speed.next()
                } else {
                    draft.default_scroll_speed.prev()
                };
                None
            }
            SettingField::StartFullscreen => {
                draft.start_fullscreen = !draft.start_fullscreen;
                None
            }
            SettingField::MaxLiveStream => {
                let step = if forward { 250isize } else { -250isize };
                let next = (draft.max_live_stream as isize + step).clamp(100, 5_000) as usize;
                draft.max_live_stream = next;
                None
            }
            SettingField::MaxErrors => {
                let step = if forward { 250isize } else { -250isize };
                let next = (draft.max_errors as isize + step).clamp(100, 10_000) as usize;
                draft.max_errors = next;
                None
            }
            SettingField::McpEnabled => {
                draft.mcp_enabled = !draft.mcp_enabled;
                None
            }
            SettingField::McpPort => {
                let next = (draft.mcp_port as isize + delta).clamp(1024, 65535) as u16;
                draft.mcp_port = next;
                None
            }
            SettingField::McpAllowTriageActions => {
                draft.mcp_allow_triage_actions = !draft.mcp_allow_triage_actions;
                None
            }
            SettingField::ModelLabel
            | SettingField::AiUrl
            | SettingField::AiApiKey
            | SettingField::McpAuthToken
            | SettingField::LlamaExtraArgs
            | SettingField::CustomDnsServers
            | SettingField::TrustedProcesses
            | SettingField::DataDir
            | SettingField::ExportDir => {
                Some("Press [Enter] to edit this text setting".to_string())
            }
        }
    }

    /// Commit an inline text edit into `draft`, validating numbers and IP lists cleanly.
    pub fn commit_edit(
        self,
        raw: &str,
        draft: &mut PortableSettings,
    ) -> Result<Option<String>, String> {
        let trimmed = raw.trim();
        match self {
            SettingField::LlamaServerPath => {
                if trimmed.is_empty() {
                    draft.llama_server_path = None;
                } else {
                    draft.llama_server_path = Some(PathBuf::from(trimmed));
                }
                Ok(None)
            }
            SettingField::ModelPath => {
                if trimmed.is_empty() {
                    draft.model_path = None;
                    Ok(None)
                } else {
                    let p = PathBuf::from(trimmed);
                    draft.model_source = ModelSource::LocalGguf;
                    draft.model_label =
                        derive_model_label(ModelSource::LocalGguf, Some(&p), &draft.model_hf);
                    draft.model_path = Some(p);
                    Ok(Some(format!(
                        "Updated local GGUF & label: {}",
                        draft.model_label
                    )))
                }
            }
            SettingField::ModelHf => {
                let old_derived =
                    derive_model_label(ModelSource::HuggingFace, None, &draft.model_hf);
                draft.model_hf = if trimmed.is_empty() {
                    DEFAULT_MODEL_HF.to_string()
                } else {
                    trimmed.to_string()
                };
                if draft.model_label == old_derived || draft.model_label.trim().is_empty() {
                    draft.model_label =
                        derive_model_label(ModelSource::HuggingFace, None, &draft.model_hf);
                }
                Ok(None)
            }
            SettingField::ModelLabel => {
                draft.model_label = if trimmed.is_empty() {
                    derive_model_label(
                        draft.model_source,
                        draft.model_path.as_deref(),
                        &draft.model_hf,
                    )
                } else {
                    trimmed.to_string()
                };
                Ok(None)
            }
            SettingField::AiPort => {
                let val: u16 = trimmed
                    .parse()
                    .map_err(|_| "Invalid port: enter a number between 1024 and 65535".to_string())?;
                if val < 1024 {
                    return Err("Invalid port: must be 1024-65535".to_string());
                }
                draft.ai_port = val;
                Ok(None)
            }
            SettingField::AiUrl => {
                draft.ai_url = if trimmed.is_empty() {
                    DEFAULT_AI_URL.to_string()
                } else {
                    trimmed.to_string()
                };
                Ok(None)
            }
            SettingField::AiApiKey => {
                draft.ai_api_key = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                };
                Ok(None)
            }
            SettingField::GpuLayers => {
                let val: u32 = trimmed
                    .parse()
                    .map_err(|_| "Invalid GPU layers: enter an integer 0-999".to_string())?;
                if val > 999 {
                    return Err("Invalid GPU layers: must be 0-999".to_string());
                }
                draft.gpu_layers = val;
                Ok(None)
            }
            SettingField::AiThreads => {
                let val: u32 = trimmed
                    .parse()
                    .map_err(|_| "Invalid CPU threads: enter an integer 1-64".to_string())?;
                if !(1..=64).contains(&val) {
                    return Err("Invalid CPU threads: must be 1-64".to_string());
                }
                draft.ai_threads = val;
                Ok(None)
            }
            SettingField::AiCtx => {
                let val: u32 = trimmed.parse().map_err(|_| {
                    "Invalid context window: enter an integer 1024-131072".to_string()
                })?;
                if !(1024..=131_072).contains(&val) {
                    return Err("Invalid context window: must be 1024-131072".to_string());
                }
                draft.ai_ctx = val;
                Ok(None)
            }
            SettingField::LlamaExtraArgs => {
                draft.llama_extra_args = trimmed.to_string();
                Ok(None)
            }
            SettingField::PollMs => {
                let val: u64 = trimmed.parse().map_err(|_| {
                    "Invalid poll interval: enter milliseconds 100-10000".to_string()
                })?;
                if !(100..=10_000).contains(&val) {
                    return Err("Invalid poll interval: must be 100-10000 ms".to_string());
                }
                draft.poll_ms = val;
                Ok(None)
            }
            SettingField::InterfaceFilter => {
                draft.interface_filter = trimmed.to_string();
                Ok(None)
            }
            SettingField::QueueThreshold => {
                let val: u8 = trimmed
                    .parse()
                    .map_err(|_| "Invalid threshold: enter an integer 0-100".to_string())?;
                if val > 100 {
                    return Err("Invalid threshold: must be 0-100".to_string());
                }
                draft.queue_threshold = val;
                Ok(None)
            }
            SettingField::AiAutoVerifyMaxRisk => {
                let val: u8 = trimmed
                    .parse()
                    .map_err(|_| "Invalid risk cutoff: enter an integer 0-60".to_string())?;
                if val > 60 {
                    return Err("Invalid risk cutoff: must be 0-60".to_string());
                }
                draft.ai_auto_verify_max_risk = val;
                Ok(None)
            }
            SettingField::CustomDnsServers => {
                let mut parsed = Vec::new();
                for token in trimmed.split([',', ';']) {
                    let s = token.trim();
                    if s.is_empty() {
                        continue;
                    }
                    if s.parse::<IpAddr>().is_err() {
                        return Err(format!("Invalid DNS IP address: '{}'", s));
                    }
                    if !parsed.iter().any(|existing: &String| existing == s) {
                        parsed.push(s.to_string());
                    }
                }
                draft.custom_dns_servers = parsed;
                Ok(None)
            }
            SettingField::TrustedProcesses => {
                let mut procs: Vec<String> = Vec::new();
                for token in trimmed.split([',', ';']) {
                    let s = token.trim();
                    if s.is_empty() {
                        continue;
                    }
                    if !procs.iter().any(|e| e.eq_ignore_ascii_case(s)) {
                        procs.push(s.to_string());
                    }
                }
                draft.trusted_processes = procs;
                Ok(None)
            }
            SettingField::DataDir => {
                draft.data_dir = if trimmed.is_empty() {
                    PathBuf::from("data")
                } else {
                    PathBuf::from(trimmed)
                };
                Ok(None)
            }
            SettingField::ExportDir => {
                draft.export_dir = if trimmed.is_empty() {
                    PathBuf::from("exports")
                } else {
                    PathBuf::from(trimmed)
                };
                Ok(None)
            }
            SettingField::MaxLiveStream => {
                let val: usize = trimmed.parse().map_err(|_| {
                    "Invalid stream limit: enter an integer 100-5000".to_string()
                })?;
                if !(100..=5_000).contains(&val) {
                    return Err("Invalid stream limit: must be 100-5000".to_string());
                }
                draft.max_live_stream = val;
                Ok(None)
            }
            SettingField::MaxErrors => {
                let val: usize = trimmed.parse().map_err(|_| {
                    "Invalid errors limit: enter an integer 100-10000".to_string()
                })?;
                if !(100..=10_000).contains(&val) {
                    return Err("Invalid errors limit: must be 100-10000".to_string());
                }
                draft.max_errors = val;
                Ok(None)
            }
            SettingField::McpPort => {
                let val: u16 = trimmed
                    .parse()
                    .map_err(|_| "Invalid MCP port: enter a number 1024-65535".to_string())?;
                if val < 1024 {
                    return Err("Invalid MCP port: must be 1024-65535".to_string());
                }
                draft.mcp_port = val;
                Ok(None)
            }
            SettingField::McpAuthToken => {
                draft.mcp_auth_token = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                };
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// Render State & Interactive Layout Hitboxes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SettingsLayoutAreas {
    pub list_area: Rect,
    pub list_viewport_height: u16,
    pub effective_scroll_offset: usize,
    pub row_hitboxes: Vec<(Rect, usize)>,
    pub edit_box_area: Option<Rect>,
    pub btn_save_apply: Option<Rect>,
    pub btn_auto_detect: Option<Rect>,
    pub btn_defaults: Option<Rect>,
    pub btn_admin_relaunch: Option<Rect>,
    pub btn_test_alert: Option<Rect>,
}

pub struct SettingsRenderState<'a> {
    pub draft: &'a PortableSettings,
    pub saved: &'a PortableSettings,
    pub settings_path: &'a Path,
    pub base_dir: &'a Path,
    pub is_admin: bool,
    pub mcp_status: &'a McpStatus,
    pub discovery: &'a MachineDiscovery,
    pub discovery_done: bool,
    pub selected_idx: usize,
    pub scroll_offset: usize,
    pub editing: bool,
    pub edit_buf: &'a str,
    pub edit_cursor: usize,
}

#[derive(Clone, Copy)]
enum VisualRow {
    Section(SettingSection),
    Field(usize),
}

fn build_visual_rows() -> Vec<VisualRow> {
    let mut rows = Vec::with_capacity(SETTING_FIELDS.len() + 5);
    let mut current_sec: Option<SettingSection> = None;
    for (idx, field) in SETTING_FIELDS.iter().enumerate() {
        let sec = field.section();
        if current_sec != Some(sec) {
            rows.push(VisualRow::Section(sec));
            current_sec = Some(sec);
        }
        rows.push(VisualRow::Field(idx));
    }
    rows
}

/// Build the effective AI command preview cleanly without triggering per-frame disk scans.
pub fn effective_command_preview(
    draft: &PortableSettings,
    base_dir: &Path,
    discovery: &MachineDiscovery,
) -> String {
    let mut cfg = AppConfig::default();
    cfg.apply_portable_settings(draft, base_dir);
    if cfg.no_ai {
        return "(AI disabled - heuristics-only mode)".to_string();
    }
    if cfg.external_ai {
        return cfg.effective_llama_command_preview();
    }
    let bin = cfg
        .llama_server_path
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| discovery.llama_servers.first())
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "llama-server".to_string());
    let args = cfg.build_llama_server_args(cfg.ai_port);
    let quoted_bin = if bin.contains(' ') {
        format!("\"{}\"", bin)
    } else {
        bin
    };
    let rendered_args: Vec<String> = args
        .into_iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{}\"", a)
            } else {
                a
            }
        })
        .collect();
    format!("{} {}", quoted_bin, rendered_args.join(" "))
}

/// Count how many of the 32 settings differ between `draft` and `saved`.
pub fn count_modified_fields(draft: &PortableSettings, saved: &PortableSettings) -> usize {
    SETTING_FIELDS
        .iter()
        .filter(|f| f.is_modified(draft, saved))
        .count()
}

// ---------------------------------------------------------------------------
// Main Settings Tab Renderer (Consolas-Safe Glyphs Only)
// ---------------------------------------------------------------------------

pub fn render_settings_view(
    frame: &mut Frame,
    area: Rect,
    state: &SettingsRenderState<'_>,
) -> SettingsLayoutAreas {
    let mut areas = SettingsLayoutAreas::default();

    if area.height < 6 || area.width < 24 {
        let msg = Paragraph::new("Terminal too small for Settings")
            .style(Style::default().fg(theme::AMBER).bg(theme::BG_APP))
            .alignment(Alignment::Center);
        frame.render_widget(msg, area);
        return areas;
    }

    let vert = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(5)])
        .split(area);

    let modified_count = count_modified_fields(state.draft, state.saved);
    let dirty = modified_count > 0;

    render_top_toolbar(frame, vert[0], state.settings_path, dirty, modified_count);

    let body = vert[1];
    if body.width >= 76 {
        let cols = Layout::default()
            .direction(LayoutDirection::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(body);

        render_settings_list_pane(frame, cols[0], state, modified_count, &mut areas);
        render_right_inspector_pane(frame, cols[1], state, dirty, &mut areas);
    } else {
        render_settings_list_pane(frame, body, state, modified_count, &mut areas);
    }

    areas
}

// ---------------------------------------------------------------------------
// Top Toolbar (1 Line)
// ---------------------------------------------------------------------------

fn render_top_toolbar(
    frame: &mut Frame,
    area: Rect,
    settings_path: &Path,
    dirty: bool,
    modified_count: usize,
) {
    let wide = area.width >= 112;
    let file_name = settings_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("netwatch-settings.json");

    let mut left_spans = vec![
        Span::styled(
            " Settings ",
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .bg(theme::BG_CHIP)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
    ];

    if dirty {
        let pill = if wide {
            format!(
                " [* UNSAVED ({}) - Ctrl+S Save & Apply] ",
                modified_count
            )
        } else {
            " [* UNSAVED - Ctrl+S Save & Apply] ".to_string()
        };
        left_spans.push(Span::styled(
            pill,
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        left_spans.push(Span::styled(
            " [SAVED] ",
            Style::default()
                .fg(theme::EMERALD)
                .bg(theme::EMERALD_BG)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let right_text = if wide {
        format!(
            "{}  |  [Ctrl+S] Save  [d] Scan  [T] Test Alert  [R] Defaults  [u] Revert ",
            file_name
        )
    } else {
        format!("{}  |  [d] Scan [T] Alert [R] Reset ", file_name)
    };

    let right_w = (right_text.chars().count() as u16).min(area.width.saturating_sub(24));
    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(right_w)])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(left_spans)).style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            right_text,
            Style::default().fg(theme::TEXT_SECONDARY),
        )))
        .alignment(Alignment::Right)
        .style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[1],
    );
}

// ---------------------------------------------------------------------------
// Left Pane (58%): Grouped Scrollable Configuration Settings List
// ---------------------------------------------------------------------------

fn render_settings_list_pane(
    frame: &mut Frame,
    area: Rect,
    state: &SettingsRenderState<'_>,
    modified_count: usize,
    areas: &mut SettingsLayoutAreas,
) {
    let selected_idx = state.selected_idx.min(SETTING_FIELDS.len() - 1);
    let mut title_spans = vec![
        Span::styled(
            " * ",
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "Configuration Settings ({}/{}) ",
                selected_idx + 1,
                SETTING_FIELDS.len()
            ),
            Style::default()
                .fg(theme::TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if modified_count > 0 {
        title_spans.push(Span::styled(
            format!(" {} modified ", modified_count),
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
        title_spans.push(Span::raw(" "));
    }

    let (border_color, title_bg) = if state.editing {
        (theme::BORDER_DIM, theme::BG_TITLE_MUTED)
    } else {
        (theme::BORDER_FOCUS, theme::BG_TITLE_FOCUS)
    };
    let block = Block::default()
        .title(theme::solid_title_line(Line::from(title_spans), title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    areas.list_area = inner;
    areas.list_viewport_height = inner.height;

    if inner.height == 0 || inner.width < 12 {
        return;
    }

    let visual_rows = build_visual_rows();
    let total_rows = visual_rows.len();
    let view_h = inner.height as usize;

    let selected_visual_row = visual_rows
        .iter()
        .position(|r| matches!(r, VisualRow::Field(idx) if *idx == selected_idx))
        .unwrap_or(0);

    let mut scroll_offset = state.scroll_offset;
    if selected_idx == 0 {
        scroll_offset = 0;
    } else if selected_visual_row < scroll_offset {
        scroll_offset = selected_visual_row;
        if scroll_offset > 0 && matches!(visual_rows[scroll_offset - 1], VisualRow::Section(_)) {
            scroll_offset -= 1;
        }
    } else if selected_visual_row >= scroll_offset + view_h {
        scroll_offset = selected_visual_row + 1 - view_h;
    }
    let max_scroll = total_rows.saturating_sub(view_h);
    scroll_offset = scroll_offset.min(max_scroll);
    areas.effective_scroll_offset = scroll_offset;

    let content_w = (inner.width as usize).saturating_sub(1).max(10);
    let compact = content_w < 64;
    let label_col_w: usize = if compact { 22 } else { 34 };

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(view_h);
    areas.row_hitboxes.clear();

    for (vis_offset, row) in visual_rows
        .iter()
        .skip(scroll_offset)
        .take(view_h)
        .enumerate()
    {
        let y = inner.y.saturating_add(vis_offset as u16);
        match *row {
            VisualRow::Section(sec) => {
                let header_prefix = format!("-- {} ", sec.title());
                let fill_len = content_w.saturating_sub(header_prefix.chars().count());
                let fill = "-".repeat(fill_len);
                lines.push(Line::from(vec![
                    Span::styled(
                        header_prefix,
                        Style::default()
                            .fg(sec.accent())
                            .bg(theme::BG_SURFACE_ALT)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        fill,
                        Style::default()
                            .fg(theme::BORDER_DIM)
                            .bg(theme::BG_SURFACE_ALT),
                    ),
                ]));
            }
            VisualRow::Field(field_idx) => {
                let field = SETTING_FIELDS[field_idx];
                let is_sel = field_idx == selected_idx;
                let is_mod = field.is_modified(state.draft, state.saved);

                areas.row_hitboxes.push((
                    Rect {
                        x: inner.x,
                        y,
                        width: inner.width.saturating_sub(1),
                        height: 1,
                    },
                    field_idx,
                ));

                let row_bg = if is_sel {
                    theme::BG_SELECTED
                } else if field_idx % 2 == 0 {
                    theme::BG_SURFACE
                } else {
                    theme::BG_SURFACE_ALT
                };

                let cursor_span = if is_sel {
                    Span::styled(
                        ">",
                        Style::default()
                            .fg(theme::CYAN_BRIGHT)
                            .bg(row_bg)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled(" ", Style::default().bg(row_bg))
                };

                let mod_span = if is_mod {
                    Span::styled(
                        "*",
                        Style::default()
                            .fg(theme::AMBER)
                            .bg(row_bg)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled(" ", Style::default().bg(row_bg))
                };

                let raw_label = if compact {
                    field.short_label()
                } else {
                    field.label()
                };
                let label_text = format!(
                    "{:<width$}",
                    theme::truncate(raw_label, label_col_w),
                    width = label_col_w
                );
                let label_fg = if is_sel {
                    theme::TEXT_PRIMARY
                } else if is_mod {
                    theme::AMBER
                } else {
                    theme::TEXT_SECONDARY
                };
                let mut label_style = Style::default().fg(label_fg).bg(row_bg);
                if is_sel {
                    label_style = label_style.add_modifier(Modifier::BOLD);
                }

                let val_budget = content_w.saturating_sub(2 + label_col_w + 1).max(6);
                let mut spans = vec![
                    cursor_span,
                    mod_span,
                    Span::styled(label_text, label_style),
                    Span::styled(" ", Style::default().bg(row_bg)),
                ];
                spans.extend(build_row_value_spans(
                    field,
                    state.draft,
                    state.discovery,
                    val_budget,
                    row_bg,
                    is_sel,
                ));
                lines.push(Line::from(spans));
            }
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);

    if total_rows > view_h {
        let mut sb_state = ScrollbarState::new(max_scroll.saturating_add(1))
            .position(scroll_offset)
            .viewport_content_length(view_h);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .thumb_symbol("┃")
            .track_symbol(Some("│"))
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(theme::CYAN))
            .track_style(Style::default().fg(theme::BORDER_DIM));
        frame.render_stateful_widget(
            scrollbar,
            area.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut sb_state,
        );
    }
}

fn build_row_value_spans(
    field: SettingField,
    draft: &PortableSettings,
    discovery: &MachineDiscovery,
    budget: usize,
    row_bg: Color,
    is_sel: bool,
) -> Vec<Span<'static>> {
    let mut out = Vec::new();
    let pad_style = Style::default().bg(row_bg);

    match field {
        SettingField::LlamaServerPath => {
            let (found, label) = match &draft.llama_server_path {
                Some(p) => {
                    let ok = p.is_file() || discovery.llama_servers.iter().any(|d| d == p);
                    (ok, short_path_display(p))
                }
                None => {
                    let ok = !discovery.llama_servers.is_empty();
                    (ok, "Auto-Detect".to_string())
                }
            };
            let badge_txt = if found { "[FOUND]" } else { "[NOT FOUND]" };
            let (b_fg, b_bg) = if found {
                (theme::EMERALD, theme::EMERALD_BG)
            } else {
                (theme::CRIMSON, theme::CRIMSON_BG)
            };
            let text_budget = budget.saturating_sub(badge_txt.len() + 1).max(4);
            let txt = theme::truncate(&label, text_budget);
            let used = txt.chars().count() + 1 + badge_txt.len();
            out.push(Span::styled(
                txt,
                Style::default()
                    .fg(if is_sel {
                        theme::CYAN_BRIGHT
                    } else {
                        theme::TEXT_PRIMARY
                    })
                    .bg(row_bg),
            ));
            out.push(Span::styled(" ", pad_style));
            out.push(Span::styled(
                badge_txt,
                Style::default()
                    .fg(b_fg)
                    .bg(b_bg)
                    .add_modifier(Modifier::BOLD),
            ));
            if used < budget {
                out.push(Span::styled(" ".repeat(budget - used), pad_style));
            }
            return out;
        }
        SettingField::ModelPath => {
            match &draft.model_path {
                Some(p) => {
                    let size_mb = lookup_gguf_size_mb(p, discovery);
                    let fname = short_filename(p);
                    let (badge_txt, b_fg, b_bg) = match size_mb {
                        Some(_) => ("[FOUND]", theme::EMERALD, theme::EMERALD_BG),
                        None => ("[MISSING]", theme::CRIMSON, theme::CRIMSON_BG),
                    };
                    let text_budget = budget.saturating_sub(badge_txt.len() + 1).max(4);
                    let txt = if let Some(mb) = size_mb {
                        let suffix = format!(" ({}MB)", mb);
                        if text_budget > suffix.len() + 3 {
                            let name_budget = text_budget - suffix.len();
                            format!("{}{}", theme::truncate(&fname, name_budget), suffix)
                        } else {
                            theme::truncate(&format!("{}{}", fname, suffix), text_budget)
                        }
                    } else {
                        theme::truncate(&fname, text_budget)
                    };
                    let used = txt.chars().count() + 1 + badge_txt.len();
                    out.push(Span::styled(
                        txt,
                        Style::default().fg(theme::TEXT_PRIMARY).bg(row_bg),
                    ));
                    out.push(Span::styled(" ", pad_style));
                    out.push(Span::styled(
                        badge_txt,
                        Style::default()
                            .fg(b_fg)
                            .bg(b_bg)
                            .add_modifier(Modifier::BOLD),
                    ));
                    if used < budget {
                        out.push(Span::styled(" ".repeat(budget - used), pad_style));
                    }
                }
                None => {
                    if draft.model_source == ModelSource::LocalGguf {
                        let badge_txt = "[MISSING]";
                        let label = "(not set)";
                        let used = label.len() + 1 + badge_txt.len();
                        out.push(Span::styled(
                            label,
                            Style::default().fg(theme::TEXT_MUTED).bg(row_bg),
                        ));
                        out.push(Span::styled(" ", pad_style));
                        out.push(Span::styled(
                            badge_txt,
                            Style::default()
                                .fg(theme::AMBER)
                                .bg(theme::AMBER_BG)
                                .add_modifier(Modifier::BOLD),
                        ));
                        if used < budget {
                            out.push(Span::styled(" ".repeat(budget - used), pad_style));
                        }
                    } else {
                        let txt = theme::truncate("(not set)", budget);
                        let pad = budget.saturating_sub(txt.chars().count());
                        out.push(Span::styled(
                            txt,
                            Style::default().fg(theme::TEXT_MUTED).bg(row_bg),
                        ));
                        if pad > 0 {
                            out.push(Span::styled(" ".repeat(pad), pad_style));
                        }
                    }
                }
            }
            return out;
        }
        _ => {}
    }

    let (val_str, fg) = match field {
        SettingField::AiMode => match draft.ai_mode {
            AiMode::ManagedLocal => ("ManagedLocal".to_string(), theme::EMERALD),
            AiMode::ExternalApi => ("ExternalApi".to_string(), theme::CYAN_BRIGHT),
            AiMode::Disabled => ("Disabled".to_string(), theme::AMBER),
        },
        SettingField::ModelSource => match draft.model_source {
            ModelSource::HuggingFace => ("HuggingFace (-hf)".to_string(), theme::CYAN_BRIGHT),
            ModelSource::LocalGguf => ("LocalGguf (-m)".to_string(), theme::INDIGO),
        },
        SettingField::KvCacheType => (draft.kv_cache_type.as_arg().to_string(), theme::TEAL),
        SettingField::DisableReasoning => {
            if draft.disable_reasoning {
                ("ON".to_string(), theme::EMERALD)
            } else {
                ("OFF".to_string(), theme::AMBER)
            }
        }
        SettingField::EnableWebSearch => {
            if draft.enable_web_search {
                ("Enabled".to_string(), theme::EMERALD)
            } else {
                ("Offline".to_string(), theme::AMBER)
            }
        }
        SettingField::CaptureMode => match draft.capture_mode {
            CaptureModePreference::Auto => ("Auto".to_string(), theme::EMERALD),
            CaptureModePreference::ConnectionAndMibOnly => {
                ("Conn+MIB Only".to_string(), theme::AMBER)
            }
            CaptureModePreference::DemoSimulation => {
                ("Demo Simulation".to_string(), theme::MAGENTA)
            }
        },
        SettingField::EnableRdns => {
            if draft.enable_rdns {
                ("Enabled".to_string(), theme::EMERALD)
            } else {
                ("Disabled".to_string(), theme::AMBER)
            }
        }
        SettingField::AutoElevate => {
            if draft.auto_elevate {
                ("ON".to_string(), theme::EMERALD)
            } else {
                ("OFF".to_string(), theme::TEXT_MUTED)
            }
        }
        SettingField::AlertSoundOnThreat => {
            if draft.alert_sound_on_threat {
                ("ON".to_string(), theme::EMERALD)
            } else {
                ("OFF".to_string(), theme::TEXT_MUTED)
            }
        }
        SettingField::DefaultScrollSpeed => {
            (draft.default_scroll_speed.label().to_string(), theme::CYAN_BRIGHT)
        }
        SettingField::StartFullscreen => {
            if draft.start_fullscreen {
                ("ON".to_string(), theme::EMERALD)
            } else {
                ("OFF".to_string(), theme::TEXT_MUTED)
            }
        }
        SettingField::AiApiKey => match &draft.ai_api_key {
            Some(k) if !k.is_empty() => ("********".to_string(), theme::EMERALD),
            _ => ("(none)".to_string(), theme::TEXT_MUTED),
        },
        SettingField::McpEnabled => {
            if draft.mcp_enabled {
                ("Enabled".to_string(), theme::EMERALD)
            } else {
                ("Disabled".to_string(), theme::AMBER)
            }
        }
        SettingField::McpAuthToken => match &draft.mcp_auth_token {
            Some(k) if !k.is_empty() => ("********".to_string(), theme::EMERALD),
            _ => ("(none)".to_string(), theme::TEXT_MUTED),
        },
        SettingField::McpAllowTriageActions => {
            if draft.mcp_allow_triage_actions {
                ("Allowed".to_string(), theme::EMERALD)
            } else {
                ("Read-Only".to_string(), theme::AMBER)
            }
        }
        SettingField::InterfaceFilter => {
            if draft.interface_filter.trim().is_empty() {
                ("(All)".to_string(), theme::TEXT_MUTED)
            } else {
                (draft.interface_filter.clone(), theme::CYAN_BRIGHT)
            }
        }
        _ => {
            let full = field.display_full_value(draft);
            let muted = full == "(none)" || full == "(not set)";
            (
                full,
                if muted {
                    theme::TEXT_MUTED
                } else {
                    theme::TEXT_PRIMARY
                },
            )
        }
    };

    let txt = theme::truncate(&val_str, budget);
    let pad = budget.saturating_sub(txt.chars().count());
    let mut style = Style::default().fg(fg).bg(row_bg);
    if is_sel {
        style = style.add_modifier(Modifier::BOLD);
    }
    out.push(Span::styled(txt, style));
    if pad > 0 {
        out.push(Span::styled(" ".repeat(pad), pad_style));
    }
    out
}

// ---------------------------------------------------------------------------
// Right Pane (42%): Inspector, Command Preview, Discovery, Action Buttons
// ---------------------------------------------------------------------------

fn render_right_inspector_pane(
    frame: &mut Frame,
    area: Rect,
    state: &SettingsRenderState<'_>,
    dirty: bool,
    areas: &mut SettingsLayoutAreas,
) {
    if area.height < 12 || area.width < 22 {
        return;
    }

    let tight = area.height < 31;
    let need_three_btn_rows = area.width < 56;
    let btn_h = if need_three_btn_rows { 5 } else { 4 };
    let cmd_h = if tight {
        if area.height >= 27 { 4 } else { 3 }
    } else {
        5
    };
    let disc_h = if tight { 10 } else { 11 };

    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Min(6),
            Constraint::Length(cmd_h),
            Constraint::Length(disc_h),
            Constraint::Length(btn_h),
        ])
        .split(area);

    render_inspector_card(frame, chunks[0], state, areas);
    render_command_preview_card(frame, chunks[1], state);
    render_machine_discovery_card(frame, chunks[2], state);
    render_action_buttons_card(frame, chunks[3], state.is_admin, dirty, areas);
}

fn render_inspector_card(
    frame: &mut Frame,
    area: Rect,
    state: &SettingsRenderState<'_>,
    areas: &mut SettingsLayoutAreas,
) {
    let field = SETTING_FIELDS[state.selected_idx.min(SETTING_FIELDS.len() - 1)];
    let is_mod = field.is_modified(state.draft, state.saved);
    let sec = field.section();

    let mut title_spans = vec![
        Span::styled(
            " * ",
            Style::default()
                .fg(if state.editing {
                    theme::AMBER
                } else {
                    sec.accent()
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "Setting Inspector ",
            Style::default()
                .fg(theme::TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if state.editing {
        title_spans.push(Span::styled(
            " [EDITING] ",
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        ));
        title_spans.push(Span::raw(" "));
    } else if is_mod {
        title_spans.push(Span::styled(
            " [MODIFIED] ",
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
        title_spans.push(Span::raw(" "));
    }

    let (border_color, title_bg) = if state.editing || is_mod {
        (theme::AMBER, theme::BG_TITLE_WARN)
    } else {
        (theme::BORDER_DIM, theme::BG_TITLE_MUTED)
    };
    let block = Block::default()
        .title(theme::solid_title_line(Line::from(title_spans), title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 10 {
        return;
    }

    let w = inner.width as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();

    // Line 1: Field Title + Section badge
    let sec_tag = format!("[{}]", sec.short_tag());
    let title_budget = w.saturating_sub(sec_tag.len() + 1).max(8);
    lines.push(Line::from(vec![
        Span::styled(
            theme::truncate(field.label(), title_budget),
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(sec_tag, Style::default().fg(sec.accent())),
    ]));

    // Description (wrapped cleanly)
    let max_desc_lines = if inner.height >= 11 {
        3
    } else if inner.height >= 8 {
        2
    } else {
        1
    };
    for dl in wrap_text(field.description(), w)
        .into_iter()
        .take(max_desc_lines)
    {
        lines.push(Line::from(Span::styled(
            dl,
            Style::default().fg(theme::TEXT_SECONDARY),
        )));
    }

    // Optional cross-machine / laptop tip when room allows
    let remaining_for_tip = inner.height as usize > lines.len() + 4;
    if remaining_for_tip {
        for tl in wrap_text(&format!("Tip: {}", field.tip()), w)
            .into_iter()
            .take(2)
        {
            lines.push(Line::from(Span::styled(
                tl,
                Style::default().fg(theme::TEAL),
            )));
        }
    }

    // Current Draft vs Saved comparison
    let draft_val = field.display_full_value(state.draft);
    let saved_val = field.display_full_value(state.saved);
    let val_w = w.saturating_sub(8).max(6);
    lines.push(Line::from(vec![
        Span::styled("Draft:  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            theme::truncate(&draft_val, val_w),
            Style::default()
                .fg(if is_mod {
                    theme::AMBER
                } else {
                    theme::EMERALD
                })
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    if (lines.len() + if state.editing { 2 } else { 1 }) < inner.height as usize {
        lines.push(Line::from(vec![
            Span::styled("Saved:  ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::truncate(&saved_val, val_w),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
        ]));
    }

    // Inline focused edit box OR contextual edit hint
    if state.editing {
        let edit_row_y = inner.y.saturating_add(lines.len() as u16);
        if edit_row_y < inner.y.saturating_add(inner.height) {
            areas.edit_box_area = Some(Rect {
                x: inner.x,
                y: edit_row_y,
                width: inner.width,
                height: 1,
            });
            lines.push(build_inline_edit_line(
                state.edit_buf,
                state.edit_cursor,
                w,
            ));
        }
        if lines.len() < inner.height as usize {
            lines.push(Line::from(Span::styled(
                theme::truncate("Enter: Commit | Esc: Cancel | Ctrl+U: Clear", w),
                Style::default().fg(theme::AMBER),
            )));
        }
    } else if lines.len() < inner.height as usize {
        let hint_y = inner.y.saturating_add(lines.len() as u16);
        if !field.is_direct_toggle() {
            areas.edit_box_area = Some(Rect {
                x: inner.x,
                y: hint_y,
                width: inner.width,
                height: 1,
            });
        }
        lines.push(Line::from(Span::styled(
            theme::truncate(field.interaction_hint(), w),
            Style::default().fg(theme::TEXT_MUTED),
        )));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn build_inline_edit_line(buf: &str, cursor: usize, max_width: usize) -> Line<'static> {
    let chars: Vec<char> = buf.chars().collect();
    let total = chars.len();
    let cur = cursor.min(total);
    let visible_cap = max_width.saturating_sub(3).max(4);

    let start = if cur >= visible_cap {
        cur.saturating_sub(visible_cap - 1)
    } else {
        0
    };
    let end = (start + visible_cap).min(total);

    let bg = theme::BG_SELECTED;
    let mut spans = vec![Span::styled(
        "> ",
        Style::default()
            .fg(theme::AMBER)
            .bg(bg)
            .add_modifier(Modifier::BOLD),
    )];

    let before: String = chars[start..cur].iter().collect();
    if !before.is_empty() {
        spans.push(Span::styled(
            before,
            Style::default().fg(theme::TEXT_PRIMARY).bg(bg),
        ));
    }

    let mut rendered_chars = 2 + (cur - start);
    if cur < end {
        let under: String = chars[cur..cur + 1].iter().collect();
        spans.push(Span::styled(
            under,
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        ));
        rendered_chars += 1;
        let after: String = chars[cur + 1..end].iter().collect();
        if !after.is_empty() {
            rendered_chars += after.chars().count();
            spans.push(Span::styled(
                after,
                Style::default().fg(theme::TEXT_PRIMARY).bg(bg),
            ));
        }
    } else {
        spans.push(Span::styled(
            "█",
            Style::default().fg(theme::AMBER).bg(bg),
        ));
        rendered_chars += 1;
    }

    if rendered_chars < max_width {
        spans.push(Span::styled(
            " ".repeat(max_width - rendered_chars),
            Style::default().bg(bg),
        ));
    }

    Line::from(spans)
}

fn render_command_preview_card(
    frame: &mut Frame,
    area: Rect,
    state: &SettingsRenderState<'_>,
) {
    let selected_field = SETTING_FIELDS[state.selected_idx.min(SETTING_FIELDS.len() - 1)];
    let showing_mcp = selected_field.section() == SettingSection::McpServer;

    if showing_mcp {
        let st = state.mcp_status;
        let (st_txt, st_fg, st_bg) = match st.state {
            McpServerState::Listening => (" LISTENING ", theme::EMERALD, theme::EMERALD_BG),
            McpServerState::Error => (" ERROR ", theme::TEXT_BRIGHT, theme::BG_TITLE_ALERT),
            McpServerState::Disabled => (" OFF ", theme::TEXT_SECONDARY, theme::SLATE_BG),
        };
        let block = theme::accented_block(
            Line::from(vec![
                Span::styled(
                    " @ ",
                    Style::default()
                        .fg(theme::MAGENTA)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "MCP Harness Connection ",
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    st_txt,
                    Style::default()
                        .fg(st_fg)
                        .bg(st_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
            ]),
            theme::MAGENTA,
        );
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.height == 0 || inner.width < 8 {
            return;
        }
        let w = inner.width as usize;
        let mut lines = vec![
            Line::from(vec![
                Span::styled("HTTP:  ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    theme::truncate(&format!("http://127.0.0.1:{}/mcp", state.draft.mcp_port), w.saturating_sub(7)),
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Stdio: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    theme::truncate("NetWatch.exe --mcp-stdio", w.saturating_sub(7)),
                    Style::default().fg(theme::EMERALD),
                ),
            ]),
        ];
        if inner.height >= 3 {
            if let Some(ref err) = st.last_error {
                lines.push(Line::from(Span::styled(
                    theme::truncate(err, w),
                    Style::default().fg(theme::CRIMSON),
                )));
            } else {
                lines.push(Line::from(vec![
                    Span::styled("SSE:   ", Style::default().fg(theme::TEXT_MUTED)),
                    Span::styled(
                        theme::truncate(
                            &format!(
                                "/sse • reqs: {} • actions: {}",
                                st.total_requests,
                                if state.draft.mcp_allow_triage_actions {
                                    "mark/revert"
                                } else {
                                    "read-only"
                                }
                            ),
                            w.saturating_sub(7),
                        ),
                        Style::default().fg(theme::TEXT_SECONDARY),
                    ),
                ]));
            }
        }
        frame.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(
                " > ",
                Style::default()
                    .fg(theme::INDIGO)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Effective AI Command Preview ",
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        theme::BORDER_DIM,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    let preview = effective_command_preview(state.draft, state.base_dir, state.discovery);
    let color = match state.draft.ai_mode {
        AiMode::ManagedLocal => theme::CYAN_BRIGHT,
        AiMode::ExternalApi => theme::EMERALD,
        AiMode::Disabled => theme::AMBER,
    };

    let lines: Vec<Line<'static>> = wrap_text(&preview, inner.width as usize)
        .into_iter()
        .take(inner.height as usize)
        .map(|l| Line::from(Span::styled(l, Style::default().fg(color))))
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_machine_discovery_card(
    frame: &mut Frame,
    area: Rect,
    state: &SettingsRenderState<'_>,
) {
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![
                Span::styled(
                    " + ",
                    Style::default()
                        .fg(theme::EMERALD)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "Machine Auto-Discovery ",
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "[d] Re-Scan ",
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            theme::BG_TITLE_PRIMARY,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 10 {
        return;
    }

    let w = inner.width as usize;
    let val_w = w.saturating_sub(14).max(8);
    let mut lines: Vec<Line<'static>> = Vec::new();

    let download_dir = if state.discovery.model_download_dir.as_os_str().is_empty() {
        default_model_download_dir()
    } else {
        state.discovery.model_download_dir.clone()
    };
    let download_dir_str = download_dir.to_string_lossy().to_string();
    let dir_note = if w >= 44 {
        "Same folder scanned first by Auto-Detect [d]"
    } else {
        "Scanned first by Auto-Detect [d]"
    };

    // Privilege level
    let (priv_txt, priv_fg, priv_bg) = if state.is_admin {
        ("[ADMIN]", theme::EMERALD, theme::EMERALD_BG)
    } else {
        ("[STANDARD USER]", theme::AMBER, theme::AMBER_BG)
    };
    lines.push(Line::from(vec![
        Span::styled("Privilege:    ", Style::default().fg(theme::TEXT_SECONDARY)),
        Span::styled(
            priv_txt,
            Style::default()
                .fg(priv_fg)
                .bg(priv_bg)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    if !state.discovery_done {
        for l in wrap_text(
            "Press [d] to scan llama-server, .gguf, HF cache & NICs",
            w,
        )
        .into_iter()
        .take(2)
        {
            lines.push(Line::from(Span::styled(
                l,
                Style::default().fg(theme::TEXT_SECONDARY),
            )));
        }
        lines.push(Line::from(Span::styled(
            theme::truncate("Model Download / Auto-Detect Dir:", w),
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!("  {}", tail_truncate_path(&download_dir_str, w.saturating_sub(2))),
            Style::default().fg(theme::TEXT_PRIMARY),
        )));
        lines.push(Line::from(Span::styled(
            theme::truncate(dir_note, w),
            Style::default().fg(theme::TEXT_MUTED),
        )));
        frame.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let disc = state.discovery;

    // 1. llama-server binaries
    if let Some(first) = disc.llama_servers.first() {
        let extra = if disc.llama_servers.len() > 1 {
            format!(" (+{})", disc.llama_servers.len() - 1)
        } else {
            String::new()
        };
        let summary = format!("[OK] {}{}", short_path_display(first), extra);
        lines.push(Line::from(vec![
            Span::styled("llama-server: ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                theme::truncate(&summary, val_w),
                Style::default().fg(theme::EMERALD),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("llama-server: ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                theme::truncate("[MISSING] not on PATH/WinGet", val_w),
                Style::default().fg(theme::CRIMSON),
            ),
        ]));
    }

    // 2. Local .gguf files (always preserve MB size when truncating long filenames)
    if let Some(first) = disc.local_ggufs.first() {
        let prefix = if disc.local_ggufs.len() > 1 {
            if val_w >= 32 {
                format!("{} found: ", disc.local_ggufs.len())
            } else {
                format!("{}: ", disc.local_ggufs.len())
            }
        } else {
            String::new()
        };
        let suffix = format!(" ({}MB)", first.size_mb);
        let fname = short_filename(&first.path);
        let summary = if val_w > prefix.len() + suffix.len() + 3 {
            let name_budget = val_w - prefix.len() - suffix.len();
            format!("{}{}{}", prefix, theme::truncate(&fname, name_budget), suffix)
        } else {
            theme::truncate(&format!("{}{}{}", prefix, fname, suffix), val_w)
        };
        lines.push(Line::from(vec![
            Span::styled("Local .gguf:  ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(summary, Style::default().fg(theme::CYAN_BRIGHT)),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("Local .gguf:  ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled("none found", Style::default().fg(theme::TEXT_MUTED)),
        ]));
    }

    // 3. Cached HF models
    if let Some(first) = disc.cached_hf_models.first() {
        let summary = if disc.cached_hf_models.len() > 1 {
            format!("{} cached: {}", disc.cached_hf_models.len(), first)
        } else {
            first.clone()
        };
        lines.push(Line::from(vec![
            Span::styled("HF Cache:     ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                theme::truncate(&summary, val_w),
                Style::default().fg(theme::INDIGO),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("HF Cache:     ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled("none cached", Style::default().fg(theme::TEXT_MUTED)),
        ]));
    }

    // 4. Active NICs
    if !disc.active_adapters.is_empty() {
        let summary = format!(
            "{}: {}",
            disc.active_adapters.len(),
            disc.active_adapters.join(", ")
        );
        lines.push(Line::from(vec![
            Span::styled("Active NICs:  ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                theme::truncate(&summary, val_w),
                Style::default().fg(theme::TEAL),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("Active NICs:  ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled("none detected", Style::default().fg(theme::TEXT_MUTED)),
        ]));
    }

    // 5. Default Model Download / Auto-Detect Directory
    lines.push(Line::from(Span::styled(
        theme::truncate("Model Download / Auto-Detect Dir:", w),
        Style::default()
            .fg(theme::CYAN_BRIGHT)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        format!("  {}", tail_truncate_path(&download_dir_str, w.saturating_sub(2))),
        Style::default().fg(theme::TEXT_PRIMARY),
    )));
    lines.push(Line::from(Span::styled(
        theme::truncate(dir_note, w),
        Style::default().fg(theme::TEXT_MUTED),
    )));

    // Extra detail line on tall terminals showing additional discovered GGUFs or cycling tip
    if inner.height >= 9 {
        if disc.local_ggufs.len() > 1 {
            let second = &disc.local_ggufs[1];
            let extra_line = format!(
                "  + {} ({}MB)",
                short_filename(&second.path),
                second.size_mb
            );
            lines.push(Line::from(Span::styled(
                theme::truncate(&extra_line, w),
                Style::default().fg(theme::TEXT_SECONDARY),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                theme::truncate("Tip: Use [<-/->] on path/HF/NIC rows to cycle", w),
                Style::default().fg(theme::TEXT_MUTED),
            )));
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_action_buttons_card(
    frame: &mut Frame,
    area: Rect,
    is_admin: bool,
    dirty: bool,
    areas: &mut SettingsLayoutAreas,
) {
    let title_bg = if dirty {
        theme::BG_TITLE_WARN
    } else {
        theme::BG_TITLE_MUTED
    };
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![Span::styled(
                " Actions ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            )]),
            title_bg,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if dirty {
            theme::AMBER
        } else {
            theme::BORDER_DIM
        }))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 16 {
        return;
    }

    let w = inner.width as usize;

    // Row 1: [Ctrl+S] Save & Apply   [d] Auto-Detect
    let (save_lbl, scan_lbl) = if w >= 41 {
        (" [Ctrl+S] Save & Apply ", " [d] Auto-Detect ")
    } else if w >= 37 {
        ("[Ctrl+S] Save & Apply", "[d] Auto-Detect")
    } else {
        (" [Ctrl+S] Save ", " [d] Scan ")
    };

    let save_style = if dirty {
        Style::default()
            .fg(theme::BG_APP)
            .bg(theme::AMBER)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(theme::EMERALD)
            .bg(theme::EMERALD_BG)
            .add_modifier(Modifier::BOLD)
    };
    let scan_style = Style::default()
        .fg(theme::CYAN_BRIGHT)
        .bg(theme::CYAN_BG)
        .add_modifier(Modifier::BOLD);
    let test_alert_style = Style::default()
        .fg(theme::TEXT_BRIGHT)
        .bg(theme::BG_TITLE_ALERT)
        .add_modifier(Modifier::BOLD);

    let save_w = save_lbl.chars().count() as u16;
    let scan_w = scan_lbl.chars().count() as u16;
    let gap1: u16 = 1;

    areas.btn_save_apply = Some(Rect {
        x: inner.x,
        y: inner.y,
        width: save_w.min(inner.width),
        height: 1,
    });
    if save_w + gap1 < inner.width {
        areas.btn_auto_detect = Some(Rect {
            x: inner.x.saturating_add(save_w + gap1),
            y: inner.y,
            width: scan_w.min(inner.width.saturating_sub(save_w + gap1)),
            height: 1,
        });
    }

    let mut lines = vec![Line::from(vec![
        Span::styled(save_lbl, save_style),
        Span::raw(" "),
        Span::styled(scan_lbl, scan_style),
    ])];

    // Row 2: [R] Defaults   [A] Admin Relaunch   (and [T] Test Alert inline if wide enough)
    let mut placed_test_inline = false;
    if inner.height >= 2 {
        let def_lbl = " [R] Defaults ";
        let admin_lbl = if is_admin {
            " [ADMIN ACTIVE] "
        } else if w >= 35 {
            " [A] Admin Relaunch "
        } else {
            " [A] Admin "
        };
        let test_lbl = " [T] Test Alert ";

        let def_style = Style::default()
            .fg(theme::TEXT_PRIMARY)
            .bg(theme::BG_CHIP)
            .add_modifier(Modifier::BOLD);
        let admin_style = if is_admin {
            Style::default()
                .fg(theme::EMERALD)
                .bg(theme::EMERALD_BG)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(theme::ORANGE)
                .bg(theme::ORANGE_BG)
                .add_modifier(Modifier::BOLD)
        };

        let def_w = def_lbl.chars().count() as u16;
        let admin_w = admin_lbl.chars().count() as u16;
        let test_w = test_lbl.chars().count() as u16;
        let y2 = inner.y.saturating_add(1);

        areas.btn_defaults = Some(Rect {
            x: inner.x,
            y: y2,
            width: def_w.min(inner.width),
            height: 1,
        });
        if def_w + 1 < inner.width {
            areas.btn_admin_relaunch = Some(Rect {
                x: inner.x.saturating_add(def_w + 1),
                y: y2,
                width: admin_w.min(inner.width.saturating_sub(def_w + 1)),
                height: 1,
            });
        }

        let mut row2_spans = vec![
            Span::styled(def_lbl, def_style),
            Span::raw(" "),
            Span::styled(admin_lbl, admin_style),
        ];

        let inline_x = def_w + 1 + admin_w + 1;
        if inline_x + test_w <= inner.width {
            areas.btn_test_alert = Some(Rect {
                x: inner.x.saturating_add(inline_x),
                y: y2,
                width: test_w,
                height: 1,
            });
            row2_spans.push(Span::raw(" "));
            row2_spans.push(Span::styled(test_lbl, test_alert_style));
            placed_test_inline = true;
        }

        lines.push(Line::from(row2_spans));
    }

    // Row 3 (compact widths): [T] Test Alert button on its own crisp row
    if !placed_test_inline && inner.height >= 3 {
        let test_lbl = " [T] Test Alert ";
        let test_w = test_lbl.chars().count() as u16;
        let y3 = inner.y.saturating_add(2);
        areas.btn_test_alert = Some(Rect {
            x: inner.x,
            y: y3,
            width: test_w.min(inner.width),
            height: 1,
        });
        lines.push(Line::from(vec![
            Span::styled(test_lbl, test_alert_style),
            Span::styled("  Preview banner & bell", Style::default().fg(theme::TEXT_MUTED)),
        ]));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn cycle_preset(current: u32, presets: &[u32], delta: isize) -> u32 {
    if presets.is_empty() {
        return current;
    }
    if let Some(idx) = presets.iter().position(|&v| v == current) {
        if delta >= 0 {
            presets[(idx + 1) % presets.len()]
        } else {
            presets[(idx + presets.len() - 1) % presets.len()]
        }
    } else if delta >= 0 {
        presets
            .iter()
            .copied()
            .find(|&v| v > current)
            .unwrap_or(presets[0])
    } else {
        presets
            .iter()
            .copied()
            .rev()
            .find(|&v| v < current)
            .unwrap_or(*presets.last().unwrap_or(&current))
    }
}

fn cycle_optional_items<T: PartialEq + Clone>(
    current: &Option<T>,
    items: &[T],
    delta: isize,
) -> Option<T> {
    if items.is_empty() {
        return None;
    }
    let total = items.len() + 1; // index 0 = None, 1..=len = Some(items[i-1])
    let cur_pos = match current {
        None => Some(0usize),
        Some(v) => items.iter().position(|x| x == v).map(|i| i + 1),
    };
    let next_pos = match cur_pos {
        Some(pos) => {
            if delta >= 0 {
                (pos + 1) % total
            } else {
                (pos + total - 1) % total
            }
        }
        None => {
            if delta >= 0 {
                1
            } else {
                total - 1
            }
        }
    };
    if next_pos == 0 {
        None
    } else {
        Some(items[next_pos - 1].clone())
    }
}

fn cycle_string_items(current: &str, items: &[String], delta: isize) -> String {
    if items.is_empty() {
        return current.to_string();
    }
    let total = items.len();
    let cur_pos = items
        .iter()
        .position(|x| x.eq_ignore_ascii_case(current));
    let next_pos = match cur_pos {
        Some(pos) => {
            if delta >= 0 {
                (pos + 1) % total
            } else {
                (pos + total - 1) % total
            }
        }
        None => {
            if delta >= 0 {
                0
            } else {
                total - 1
            }
        }
    };
    items[next_pos].clone()
}

fn short_filename(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string())
}

fn short_path_display(path: &Path) -> String {
    let fname = short_filename(path);
    if let Some(parent) = path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()) {
        if !parent.is_empty() {
            return format!("...\\{}\\{}", parent, fname);
        }
    }
    fname
}

fn tail_truncate_path(path: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars {
        return path.to_string();
    }
    if max_chars <= 3 {
        return theme::truncate(path, max_chars);
    }
    let tail: String = chars[chars.len() - (max_chars - 3)..].iter().collect();
    format!("...{}", tail)
}

fn lookup_gguf_size_mb(path: &Path, discovery: &MachineDiscovery) -> Option<u64> {
    if let Some(found) = discovery.local_ggufs.iter().find(|g| g.path == path) {
        return Some(found.size_mb);
    }
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len() / (1024 * 1024))
}
