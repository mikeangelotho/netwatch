use anyhow::{Context, Result};
use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const SETTINGS_FILENAME: &str = "netwatch-settings.json";
pub const DEFAULT_MODEL_HF: &str = "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M";
pub const DEFAULT_MODEL_LABEL: &str = "Qwen3-4B-Instruct-2507 (Q4_K_M)";
pub const DEFAULT_AI_URL: &str = "http://127.0.0.1:11435";
pub const DEFAULT_AI_PORT: u16 = 11435;
pub const DEFAULT_MCP_PORT: u16 = 11436;

/// How NetWatch AI connects to or launches an LLM backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiMode {
    /// Auto-spawn and manage a local `llama-server` process (default).
    #[default]
    ManagedLocal,
    /// Connect to an already-running OpenAI-compatible server (Ollama, LM Studio, LAN llama-server, etc.).
    ExternalApi,
    /// Disable LLM assessment and chat; run in zero-overhead heuristics-only mode.
    Disabled,
}

impl AiMode {
    pub fn next(self) -> Self {
        match self {
            AiMode::ManagedLocal => AiMode::ExternalApi,
            AiMode::ExternalApi => AiMode::Disabled,
            AiMode::Disabled => AiMode::ManagedLocal,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            AiMode::ManagedLocal => AiMode::Disabled,
            AiMode::ExternalApi => AiMode::ManagedLocal,
            AiMode::Disabled => AiMode::ExternalApi,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AiMode::ManagedLocal => "Managed Local (llama-server)",
            AiMode::ExternalApi => "External OpenAI API",
            AiMode::Disabled => "Disabled (Heuristics Only)",
        }
    }
}

/// Model loading method when `AiMode::ManagedLocal` spawns `llama-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelSource {
    /// Download/use cached Hugging Face GGUF via `llama-server -hf <repo[:quant]>`.
    #[default]
    HuggingFace,
    /// Load an explicit local `.gguf` file via `llama-server -m <path>`.
    LocalGguf,
}

impl ModelSource {
    pub fn toggle(self) -> Self {
        match self {
            ModelSource::HuggingFace => ModelSource::LocalGguf,
            ModelSource::LocalGguf => ModelSource::HuggingFace,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ModelSource::HuggingFace => "HuggingFace Repo (-hf)",
            ModelSource::LocalGguf => "Local .gguf File (-m)",
        }
    }
}

/// KV cache precision passed to `llama-server` (`-ctk` / `-ctv`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "snake_case")]
pub enum KvCacheType {
    /// 8-bit quantized KV cache (~50% VRAM savings, negligible quality loss).
    #[default]
    #[value(name = "q8_0")]
    Q8_0,
    /// 4-bit quantized KV cache (ultra-low VRAM/RAM for laptops).
    #[value(name = "q4_0")]
    Q4_0,
    /// Unquantized FP16 KV cache (maximum compatibility with older llama.cpp builds).
    #[value(name = "f16")]
    F16,
}

impl KvCacheType {
    pub fn next(self) -> Self {
        match self {
            KvCacheType::Q8_0 => KvCacheType::Q4_0,
            KvCacheType::Q4_0 => KvCacheType::F16,
            KvCacheType::F16 => KvCacheType::Q8_0,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            KvCacheType::Q8_0 => KvCacheType::F16,
            KvCacheType::Q4_0 => KvCacheType::Q8_0,
            KvCacheType::F16 => KvCacheType::Q4_0,
        }
    }

    pub fn as_arg(self) -> &'static str {
        match self {
            KvCacheType::Q8_0 => "q8_0",
            KvCacheType::Q4_0 => "q4_0",
            KvCacheType::F16 => "f16",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            KvCacheType::Q8_0 => "q8_0 (Balanced)",
            KvCacheType::Q4_0 => "q4_0 (Low VRAM)",
            KvCacheType::F16 => "f16 (Legacy Compat)",
        }
    }
}

/// Preferred network capture backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptureModePreference {
    /// Use Raw IPv4 sockets + IP Helper when running as Admin; fall back to Conn+MIB when standard user.
    #[default]
    #[value(name = "auto")]
    Auto,
    /// Always use Windows IP Helper socket tables + Kernel MIB (never bind raw sockets).
    #[value(name = "conn-mib")]
    #[serde(alias = "conn_mib", alias = "conn-mib")]
    ConnectionAndMibOnly,
    /// Run synthetic demo traffic generator.
    #[value(name = "demo")]
    #[serde(alias = "demo")]
    DemoSimulation,
}

impl CaptureModePreference {
    pub fn next(self) -> Self {
        match self {
            CaptureModePreference::Auto => CaptureModePreference::ConnectionAndMibOnly,
            CaptureModePreference::ConnectionAndMibOnly => CaptureModePreference::DemoSimulation,
            CaptureModePreference::DemoSimulation => CaptureModePreference::Auto,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            CaptureModePreference::Auto => CaptureModePreference::DemoSimulation,
            CaptureModePreference::ConnectionAndMibOnly => CaptureModePreference::Auto,
            CaptureModePreference::DemoSimulation => CaptureModePreference::ConnectionAndMibOnly,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CaptureModePreference::Auto => "Auto (Raw if Admin + IP Helper)",
            CaptureModePreference::ConnectionAndMibOnly => "Conn+MIB Only (No Raw Sockets)",
            CaptureModePreference::DemoSimulation => "Demo Simulation",
        }
    }
}

/// Default navigation scroll speed persisted in `netwatch-settings.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "snake_case")]
pub enum DefaultScrollSpeed {
    #[default]
    #[value(name = "1x")]
    Normal,
    #[value(name = "5x")]
    Fast,
    #[value(name = "10x")]
    Turbo,
}

impl DefaultScrollSpeed {
    pub fn next(self) -> Self {
        match self {
            DefaultScrollSpeed::Normal => DefaultScrollSpeed::Fast,
            DefaultScrollSpeed::Fast => DefaultScrollSpeed::Turbo,
            DefaultScrollSpeed::Turbo => DefaultScrollSpeed::Normal,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            DefaultScrollSpeed::Normal => DefaultScrollSpeed::Turbo,
            DefaultScrollSpeed::Fast => DefaultScrollSpeed::Normal,
            DefaultScrollSpeed::Turbo => DefaultScrollSpeed::Fast,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DefaultScrollSpeed::Normal => "1x (Normal)",
            DefaultScrollSpeed::Fast => "5x (Fast)",
            DefaultScrollSpeed::Turbo => "10x (Turbo)",
        }
    }
}

fn default_model_hf() -> String {
    DEFAULT_MODEL_HF.to_string()
}
fn default_model_label() -> String {
    DEFAULT_MODEL_LABEL.to_string()
}
fn default_ai_url() -> String {
    DEFAULT_AI_URL.to_string()
}
fn default_ai_port() -> u16 {
    DEFAULT_AI_PORT
}
fn default_gpu_layers() -> u32 {
    99
}
fn default_ai_threads() -> u32 {
    2
}
fn default_ai_ctx() -> u32 {
    8192
}
fn default_true() -> bool {
    true
}
fn default_poll_ms() -> u64 {
    500
}
fn default_queue_threshold() -> u8 {
    15
}
fn default_ai_auto_verify_max_risk() -> u8 {
    25
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("data")
}
fn default_export_dir() -> PathBuf {
    PathBuf::from("exports")
}
fn default_max_live_stream() -> usize {
    500
}
fn default_max_errors() -> usize {
    1000
}
fn default_mcp_port() -> u16 {
    DEFAULT_MCP_PORT
}

/// Complete portable settings persisted to `netwatch-settings.json` alongside the executable
/// (or `--config <path>`), editable live in the `[8] Settings` TUI panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableSettings {
    // --- AI Runtime & Model ---
    #[serde(default)]
    pub ai_mode: AiMode,
    #[serde(default)]
    pub llama_server_path: Option<PathBuf>,
    #[serde(default)]
    pub model_source: ModelSource,
    #[serde(default)]
    pub model_path: Option<PathBuf>,
    #[serde(default = "default_model_hf")]
    pub model_hf: String,
    #[serde(default = "default_model_label")]
    pub model_label: String,
    #[serde(default = "default_ai_url")]
    pub ai_url: String,
    #[serde(default = "default_ai_port")]
    pub ai_port: u16,
    #[serde(default)]
    pub ai_api_key: Option<String>,
    #[serde(default = "default_gpu_layers")]
    pub gpu_layers: u32,
    #[serde(default = "default_ai_threads")]
    pub ai_threads: u32,
    #[serde(default = "default_ai_ctx")]
    pub ai_ctx: u32,
    #[serde(default)]
    pub kv_cache_type: KvCacheType,
    #[serde(default = "default_true")]
    pub disable_reasoning: bool,
    #[serde(default)]
    pub llama_extra_args: String,
    #[serde(default = "default_true")]
    pub enable_web_search: bool,

    // --- Network Capture & Elevation ---
    #[serde(default)]
    pub capture_mode: CaptureModePreference,
    #[serde(default = "default_poll_ms")]
    pub poll_ms: u64,
    #[serde(default = "default_true")]
    pub enable_rdns: bool,
    #[serde(default)]
    pub interface_filter: String,
    #[serde(default)]
    pub auto_elevate: bool,

    // --- Threat Triage & Detection ---
    #[serde(default = "default_queue_threshold")]
    pub queue_threshold: u8,
    #[serde(default = "default_ai_auto_verify_max_risk")]
    pub ai_auto_verify_max_risk: u8,
    #[serde(default)]
    pub custom_dns_servers: Vec<String>,
    #[serde(default)]
    pub trusted_processes: Vec<String>,
    #[serde(default = "default_true")]
    pub alert_sound_on_threat: bool,

    // --- Storage, Retention & UI ---
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_export_dir")]
    pub export_dir: PathBuf,
    #[serde(default)]
    pub default_scroll_speed: DefaultScrollSpeed,
    #[serde(default)]
    pub start_fullscreen: bool,
    #[serde(default = "default_max_live_stream")]
    pub max_live_stream: usize,
    #[serde(default = "default_max_errors")]
    pub max_errors: usize,

    // --- Local MCP Server (External AI Harness Integration) ---
    #[serde(default = "default_true")]
    pub mcp_enabled: bool,
    #[serde(default = "default_mcp_port")]
    pub mcp_port: u16,
    #[serde(default)]
    pub mcp_auth_token: Option<String>,
    #[serde(default = "default_true")]
    pub mcp_allow_triage_actions: bool,
}

impl Default for PortableSettings {
    fn default() -> Self {
        Self {
            ai_mode: AiMode::ManagedLocal,
            llama_server_path: None,
            model_source: ModelSource::HuggingFace,
            model_path: None,
            model_hf: default_model_hf(),
            model_label: default_model_label(),
            ai_url: default_ai_url(),
            ai_port: default_ai_port(),
            ai_api_key: None,
            gpu_layers: default_gpu_layers(),
            ai_threads: default_ai_threads(),
            ai_ctx: default_ai_ctx(),
            kv_cache_type: KvCacheType::Q8_0,
            disable_reasoning: true,
            llama_extra_args: String::new(),
            enable_web_search: true,
            capture_mode: CaptureModePreference::Auto,
            poll_ms: default_poll_ms(),
            enable_rdns: true,
            interface_filter: String::new(),
            auto_elevate: false,
            queue_threshold: default_queue_threshold(),
            ai_auto_verify_max_risk: default_ai_auto_verify_max_risk(),
            custom_dns_servers: Vec::new(),
            trusted_processes: Vec::new(),
            alert_sound_on_threat: true,
            data_dir: default_data_dir(),
            export_dir: default_export_dir(),
            default_scroll_speed: DefaultScrollSpeed::Normal,
            start_fullscreen: false,
            max_live_stream: default_max_live_stream(),
            max_errors: default_max_errors(),
            mcp_enabled: true,
            mcp_port: default_mcp_port(),
            mcp_auth_token: None,
            mcp_allow_triage_actions: true,
        }
    }
}

impl PortableSettings {
    /// Clamp numeric values to safe operational bounds and normalize strings.
    pub fn sanitize(&mut self) {
        self.poll_ms = self.poll_ms.clamp(100, 10_000);
        self.ai_threads = self.ai_threads.clamp(1, 64);
        self.ai_ctx = self.ai_ctx.clamp(1024, 131_072);
        if self.ai_port < 1024 {
            self.ai_port = DEFAULT_AI_PORT;
        }
        self.queue_threshold = self.queue_threshold.min(100);
        self.ai_auto_verify_max_risk = self.ai_auto_verify_max_risk.min(60);
        self.max_live_stream = self.max_live_stream.clamp(100, 5_000);
        self.max_errors = self.max_errors.clamp(100, 10_000);
        if self.ai_url.trim().is_empty() {
            self.ai_url = DEFAULT_AI_URL.to_string();
        }
        if self.model_hf.trim().is_empty() {
            self.model_hf = DEFAULT_MODEL_HF.to_string();
        }
        if self.model_label.trim().is_empty() {
            self.model_label = derive_model_label(
                self.model_source,
                self.model_path.as_deref(),
                &self.model_hf,
            );
        }
        if self
            .llama_server_path
            .as_ref()
            .map(|p| p.as_os_str().is_empty())
            .unwrap_or(false)
        {
            self.llama_server_path = None;
        }
        if self
            .model_path
            .as_ref()
            .map(|p| p.as_os_str().is_empty())
            .unwrap_or(false)
        {
            self.model_path = None;
        }
        if self
            .ai_api_key
            .as_deref()
            .map(|k| k.trim().is_empty())
            .unwrap_or(false)
        {
            self.ai_api_key = None;
        }
        if self.data_dir.as_os_str().is_empty() {
            self.data_dir = default_data_dir();
        }
        if self.export_dir.as_os_str().is_empty() {
            self.export_dir = default_export_dir();
        }
        if self.mcp_port < 1024 {
            self.mcp_port = DEFAULT_MCP_PORT;
        }
        if self
            .mcp_auth_token
            .as_deref()
            .map(|k| k.trim().is_empty())
            .unwrap_or(false)
        {
            self.mcp_auth_token = None;
        }
    }

    /// Parse valid IP addresses from `custom_dns_servers`.
    pub fn parsed_custom_dns_ips(&self) -> Vec<IpAddr> {
        self.custom_dns_servers
            .iter()
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect()
    }
}

/// NetWatch — Autonomous Windows network traffic monitor & threat triage TUI.
#[derive(Debug, Clone, Parser)]
#[command(name = "netwatch", version, about)]
pub struct AppConfig {
    /// Optional explicit path to netwatch-settings.json (defaults to exe folder or %LOCALAPPDATA%\NetWatch-AI).
    #[arg(long = "config")]
    pub config_path: Option<PathBuf>,

    /// Immediately prompt for Windows Administrator UAC elevation if not already elevated.
    #[arg(long, default_value_t = false)]
    pub admin: bool,

    /// Run with synthetic demo traffic alongside/instead of live capture for testing triage & UI.
    #[arg(long, default_value_t = false)]
    pub demo: bool,

    /// Disable local LLM assessment and run in zero-overhead heuristic-only mode.
    #[arg(long, default_value_t = false)]
    pub no_ai: bool,

    /// Disable live web_search and public IP RDAP/ASN lookup tools in AI Chat (offline/air-gapped mode).
    #[arg(long, default_value_t = false)]
    pub no_web_search: bool,

    /// Do not auto-spawn llama-server; connect to an already-running OpenAI-compatible server at --ai-url.
    #[arg(long, default_value_t = false)]
    pub external_ai: bool,

    /// Explicit path to llama-server.exe (leave unset to auto-detect on PATH, WinGet, Scoop, or exe folder).
    #[arg(long = "llama-server")]
    pub llama_server_path: Option<PathBuf>,

    /// Local llama-server / OpenAI-compatible base URL.
    #[arg(long, default_value = DEFAULT_AI_URL)]
    pub ai_url: String,

    /// Optional Bearer API key for external OpenAI-compatible endpoints.
    #[arg(long)]
    pub ai_api_key: Option<String>,

    /// Hugging Face GGUF repo[:quant] passed to llama-server -hf when auto-spawning.
    #[arg(long, default_value = DEFAULT_MODEL_HF)]
    pub model_hf: String,

    /// Optional explicit local path to a .gguf model file (overrides --model-hf).
    #[arg(long)]
    pub model_path: Option<PathBuf>,

    /// Human-readable model name displayed in the TUI (also sent as `model` to external APIs).
    #[arg(long, default_value = DEFAULT_MODEL_LABEL)]
    pub model_label: String,

    /// Number of GPU layers to offload via Vulkan (-ngl). Use 0 for CPU-only mode.
    #[arg(long, default_value_t = 99)]
    pub gpu_layers: u32,

    /// CPU threads for llama-server (kept low by default to minimize system load).
    #[arg(long, default_value_t = 2)]
    pub ai_threads: u32,

    /// Context size for llama-server (8192 with Q8_0 KV cache gives generous multi-turn chat + catalog context).
    #[arg(long, default_value_t = 8192)]
    pub ai_ctx: u32,

    /// KV cache quantization type passed to llama-server (-ctk / -ctv).
    #[arg(long = "kv-cache", value_enum, default_value_t = KvCacheType::Q8_0)]
    pub kv_cache_type: KvCacheType,

    /// Allow thinking/reasoning mode instead of passing `--reasoning off` to llama-server.
    #[arg(long, default_value_t = false)]
    pub allow_reasoning: bool,

    /// Extra space-separated CLI flags appended when auto-spawning llama-server.
    #[arg(long, default_value = "")]
    pub llama_extra_args: String,

    /// Port for auto-spawned llama-server on 127.0.0.1.
    #[arg(long, default_value_t = DEFAULT_AI_PORT)]
    pub ai_port: u16,

    /// Preferred capture backend (`auto`, `conn-mib`, or `demo`).
    #[arg(long = "capture-mode", value_enum, default_value_t = CaptureModePreference::Auto)]
    pub capture_mode_pref: CaptureModePreference,

    /// Poll interval in milliseconds for Windows IP Helper connection & MIB telemetry.
    #[arg(long, default_value_t = 500)]
    pub poll_ms: u64,

    /// Disable reverse-DNS PTR lookups for observed IPs.
    #[arg(long, default_value_t = false)]
    pub no_rdns: bool,

    /// Optional case-insensitive substring filter for monitored network interface names (empty = all).
    #[arg(long = "interface", default_value = "")]
    pub interface_filter: String,

    /// Directory for persisted catalog state, allowlist, and JSONL logs.
    #[arg(long, default_value = "data")]
    pub data_dir: PathBuf,

    /// Directory for exported queue/catalog snapshots.
    #[arg(long, default_value = "exports")]
    pub export_dir: PathBuf,

    /// Minimum heuristic score (0-100) to auto-queue traffic before AI verification (0 queues all unverified public traffic).
    #[arg(long, default_value_t = 15)]
    pub queue_threshold: u8,

    /// Maximum AI risk score (0-60) that allows autonomous auto-verification out of the review queue.
    #[arg(long, default_value_t = 25)]
    pub ai_auto_verify_max_risk: u8,

    /// Start immediately in F11 full-screen mode.
    #[arg(long, default_value_t = false)]
    pub fullscreen: bool,

    /// Headless smoke-test mode: run for N seconds, print JSON summary to stdout, then exit (no TUI).
    #[arg(long)]
    pub headless_seconds: Option<u64>,

    /// Optional chat prompt to run at the end of --headless-seconds and include in JSON output.
    #[arg(long)]
    pub headless_chat: Option<String>,

    /// Disable the embedded localhost MCP server for this session.
    #[arg(long, default_value_t = false)]
    pub no_mcp: bool,

    /// Localhost port for the embedded MCP server (127.0.0.1 only).
    #[arg(long, default_value_t = DEFAULT_MCP_PORT)]
    pub mcp_port: u16,

    /// Optional Bearer auth token required by the embedded local MCP server (and sent by --mcp-stdio).
    #[arg(long)]
    pub mcp_token: Option<String>,

    /// Restrict the embedded local MCP server to read-only telemetry (disable marking/revert tools).
    #[arg(long, default_value_t = false)]
    pub mcp_read_only: bool,

    /// Run as a lightweight MCP stdio-to-HTTP bridge targeting a live running NetWatch instance (no TUI/capture).
    #[arg(long, default_value_t = false)]
    pub mcp_stdio: bool,

    /// Explicit MCP Streamable HTTP URL used by `--mcp-stdio` (defaults to http://127.0.0.1:<mcp_port>/mcp).
    #[arg(long)]
    pub mcp_url: Option<String>,

    // --- Runtime fields populated from PortableSettings (not CLI flags) ---
    #[arg(skip)]
    pub model_source: ModelSource,
    #[arg(skip)]
    pub disable_reasoning: bool,
    #[arg(skip)]
    pub enable_rdns: bool,
    #[arg(skip)]
    pub auto_elevate: bool,
    #[arg(skip)]
    pub custom_dns_servers: Vec<String>,
    #[arg(skip)]
    pub trusted_processes: Vec<String>,
    #[arg(skip)]
    pub alert_sound_on_threat: bool,
    #[arg(skip)]
    pub default_scroll_speed: DefaultScrollSpeed,
    #[arg(skip)]
    pub start_fullscreen: bool,
    #[arg(skip)]
    pub max_live_stream: usize,
    #[arg(skip)]
    pub max_errors: usize,
    #[arg(skip)]
    pub mcp_enabled: bool,
    #[arg(skip)]
    pub mcp_allow_triage_actions: bool,
    #[arg(skip)]
    pub base_dir: PathBuf,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            config_path: None,
            admin: false,
            demo: false,
            no_ai: false,
            no_web_search: false,
            external_ai: false,
            llama_server_path: None,
            ai_url: DEFAULT_AI_URL.to_string(),
            ai_api_key: None,
            model_hf: DEFAULT_MODEL_HF.to_string(),
            model_path: None,
            model_label: DEFAULT_MODEL_LABEL.to_string(),
            gpu_layers: 99,
            ai_threads: 2,
            ai_ctx: 8192,
            kv_cache_type: KvCacheType::Q8_0,
            allow_reasoning: false,
            llama_extra_args: String::new(),
            ai_port: DEFAULT_AI_PORT,
            capture_mode_pref: CaptureModePreference::Auto,
            poll_ms: 500,
            no_rdns: false,
            interface_filter: String::new(),
            data_dir: PathBuf::from("data"),
            export_dir: PathBuf::from("exports"),
            queue_threshold: 15,
            ai_auto_verify_max_risk: 25,
            fullscreen: false,
            headless_seconds: None,
            headless_chat: None,
            no_mcp: false,
            mcp_port: DEFAULT_MCP_PORT,
            mcp_token: None,
            mcp_read_only: false,
            mcp_stdio: false,
            mcp_url: None,
            model_source: ModelSource::HuggingFace,
            disable_reasoning: true,
            enable_rdns: true,
            auto_elevate: false,
            custom_dns_servers: Vec::new(),
            trusted_processes: Vec::new(),
            alert_sound_on_threat: true,
            default_scroll_speed: DefaultScrollSpeed::Normal,
            start_fullscreen: false,
            max_live_stream: 500,
            max_errors: 1000,
            mcp_enabled: true,
            mcp_allow_triage_actions: true,
            base_dir: PathBuf::from("."),
        }
    }
}

/// Result of resolving startup configuration from defaults + `netwatch-settings.json` + CLI flags.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: AppConfig,
    pub settings: PortableSettings,
    pub settings_path: PathBuf,
    pub base_dir: PathBuf,
    pub notice: Option<String>,
}

impl AppConfig {
    /// Load configuration with clean precedence:
    /// 1. Built-in defaults
    /// 2. Persisted `netwatch-settings.json` (adjacent to portable `.exe`, or `%LOCALAPPDATA%\NetWatch-AI`, or `--config`)
    /// 3. Explicitly supplied CLI flags (override saved settings for this session without clobbering disk).
    pub fn load_with_cli_overrides() -> LoadedConfig {
        let matches = Self::command().get_matches();
        let cli = Self::from_arg_matches(&matches).unwrap_or_default();
        Self::merge_cli_with_settings(cli, &matches)
    }

    fn merge_cli_with_settings(cli: AppConfig, matches: &clap::ArgMatches) -> LoadedConfig {
        let is_cli = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);

        let base_dir = portable_base_dir();
        let settings_path = cli
            .config_path
            .clone()
            .unwrap_or_else(|| base_dir.join(SETTINGS_FILENAME));

        let mut notice: Option<String> = None;
        let mut settings = if settings_path.exists() {
            match load_portable_settings(&settings_path) {
                Ok(loaded) => loaded,
                Err(err) => {
                    notice = Some(format!(
                        "Could not parse {} ({}); using defaults",
                        settings_path.display(),
                        err
                    ));
                    PortableSettings::default()
                }
            }
        } else {
            PortableSettings::default()
        };

        // Overlay explicitly provided CLI arguments on top of saved settings.
        if is_cli("no_ai") {
            if cli.no_ai {
                settings.ai_mode = AiMode::Disabled;
            }
        }
        if is_cli("external_ai") {
            if cli.external_ai && settings.ai_mode != AiMode::Disabled {
                settings.ai_mode = AiMode::ExternalApi;
            }
        }
        if is_cli("no_web_search") && cli.no_web_search {
            settings.enable_web_search = false;
        }
        if is_cli("llama_server_path") {
            settings.llama_server_path = cli.llama_server_path.clone();
        }
        if is_cli("ai_url") {
            settings.ai_url = cli.ai_url.clone();
        }
        if is_cli("ai_api_key") {
            settings.ai_api_key = cli.ai_api_key.clone();
        }
        if is_cli("model_hf") {
            settings.model_hf = cli.model_hf.clone();
            if !is_cli("model_path") {
                settings.model_source = ModelSource::HuggingFace;
            }
        }
        if is_cli("model_path") {
            settings.model_path = cli.model_path.clone();
            if settings.model_path.is_some() {
                settings.model_source = ModelSource::LocalGguf;
            }
        }
        if is_cli("model_label") {
            settings.model_label = cli.model_label.clone();
        } else if is_cli("model_path") || is_cli("model_hf") {
            settings.model_label = derive_model_label(
                settings.model_source,
                settings.model_path.as_deref(),
                &settings.model_hf,
            );
        }
        if is_cli("gpu_layers") {
            settings.gpu_layers = cli.gpu_layers;
        }
        if is_cli("ai_threads") {
            settings.ai_threads = cli.ai_threads;
        }
        if is_cli("ai_ctx") {
            settings.ai_ctx = cli.ai_ctx;
        }
        if is_cli("kv_cache_type") {
            settings.kv_cache_type = cli.kv_cache_type;
        }
        if is_cli("allow_reasoning") && cli.allow_reasoning {
            settings.disable_reasoning = false;
        }
        if is_cli("llama_extra_args") {
            settings.llama_extra_args = cli.llama_extra_args.clone();
        }
        if is_cli("ai_port") {
            settings.ai_port = cli.ai_port;
        }
        if is_cli("capture_mode_pref") {
            settings.capture_mode = cli.capture_mode_pref;
        }
        if is_cli("demo") && cli.demo {
            settings.capture_mode = CaptureModePreference::DemoSimulation;
        }
        if is_cli("poll_ms") {
            settings.poll_ms = cli.poll_ms;
        }
        if is_cli("no_rdns") && cli.no_rdns {
            settings.enable_rdns = false;
        }
        if is_cli("interface_filter") {
            settings.interface_filter = cli.interface_filter.clone();
        }
        if is_cli("data_dir") {
            settings.data_dir = cli.data_dir.clone();
        }
        if is_cli("export_dir") {
            settings.export_dir = cli.export_dir.clone();
        }
        if is_cli("queue_threshold") {
            settings.queue_threshold = cli.queue_threshold;
        }
        if is_cli("ai_auto_verify_max_risk") {
            settings.ai_auto_verify_max_risk = cli.ai_auto_verify_max_risk;
        }
        if is_cli("fullscreen") && cli.fullscreen {
            settings.start_fullscreen = true;
        }
        if is_cli("no_mcp") && cli.no_mcp {
            settings.mcp_enabled = false;
        }
        if is_cli("mcp_port") {
            settings.mcp_port = cli.mcp_port;
        }
        if is_cli("mcp_token") {
            settings.mcp_auth_token = cli.mcp_token.clone();
        }
        if is_cli("mcp_read_only") && cli.mcp_read_only {
            settings.mcp_allow_triage_actions = false;
        }

        settings.sanitize();

        let mut config = AppConfig::default();
        config.config_path = Some(settings_path.clone());
        config.admin = cli.admin;
        config.headless_seconds = cli.headless_seconds;
        config.headless_chat = cli.headless_chat;
        config.mcp_stdio = cli.mcp_stdio;
        config.mcp_url = cli.mcp_url;
        config.base_dir = base_dir.clone();
        config.apply_portable_settings(&settings, &base_dir);

        LoadedConfig {
            config,
            settings,
            settings_path,
            base_dir,
            notice,
        }
    }

    /// Apply a `PortableSettings` struct into this runtime `AppConfig`, resolving relative paths
    /// against `base_dir` so double-clicked or elevated launches never write into `System32`.
    pub fn apply_portable_settings(&mut self, settings: &PortableSettings, base_dir: &Path) {
        let mut s = settings.clone();
        s.sanitize();

        self.base_dir = base_dir.to_path_buf();
        self.no_ai = s.ai_mode == AiMode::Disabled;
        self.external_ai = s.ai_mode == AiMode::ExternalApi;
        self.no_web_search = !s.enable_web_search;
        self.llama_server_path = s.llama_server_path.clone();
        self.model_source = s.model_source;
        self.model_path = match s.model_source {
            ModelSource::LocalGguf => s.model_path.clone(),
            ModelSource::HuggingFace => None,
        };
        self.model_hf = s.model_hf.clone();
        self.model_label = s.model_label.clone();
        self.ai_url = s.ai_url.clone();
        self.ai_port = s.ai_port;
        self.ai_api_key = s.ai_api_key.clone();
        self.gpu_layers = s.gpu_layers;
        self.ai_threads = s.ai_threads;
        self.ai_ctx = s.ai_ctx;
        self.kv_cache_type = s.kv_cache_type;
        self.disable_reasoning = s.disable_reasoning;
        self.allow_reasoning = !s.disable_reasoning;
        self.llama_extra_args = s.llama_extra_args.clone();

        self.capture_mode_pref = s.capture_mode;
        self.demo = s.capture_mode == CaptureModePreference::DemoSimulation;
        self.poll_ms = s.poll_ms;
        self.enable_rdns = s.enable_rdns;
        self.no_rdns = !s.enable_rdns;
        self.interface_filter = s.interface_filter.clone();
        self.auto_elevate = s.auto_elevate;

        self.queue_threshold = s.queue_threshold;
        self.ai_auto_verify_max_risk = s.ai_auto_verify_max_risk;
        self.custom_dns_servers = s.custom_dns_servers.clone();
        self.trusted_processes = s.trusted_processes.clone();
        self.alert_sound_on_threat = s.alert_sound_on_threat;

        self.data_dir = resolve_portable_path(&s.data_dir, base_dir);
        self.export_dir = resolve_portable_path(&s.export_dir, base_dir);
        self.default_scroll_speed = s.default_scroll_speed;
        self.start_fullscreen = s.start_fullscreen;
        self.fullscreen = s.start_fullscreen;
        self.max_live_stream = s.max_live_stream;
        self.max_errors = s.max_errors;

        self.mcp_enabled = s.mcp_enabled;
        self.no_mcp = !s.mcp_enabled;
        self.mcp_port = s.mcp_port;
        self.mcp_token = s.mcp_auth_token.clone();
        self.mcp_allow_triage_actions = s.mcp_allow_triage_actions;
        self.mcp_read_only = !s.mcp_allow_triage_actions;
    }

    /// Snapshot the current `AppConfig` back into a `PortableSettings` struct.
    pub fn to_portable_settings(&self) -> PortableSettings {
        let ai_mode = if self.no_ai {
            AiMode::Disabled
        } else if self.external_ai {
            AiMode::ExternalApi
        } else {
            AiMode::ManagedLocal
        };
        let model_source = if self.model_path.is_some() {
            ModelSource::LocalGguf
        } else {
            self.model_source
        };
        let capture_mode = if self.demo {
            CaptureModePreference::DemoSimulation
        } else {
            self.capture_mode_pref
        };
        let mut s = PortableSettings {
            ai_mode,
            llama_server_path: self.llama_server_path.clone(),
            model_source,
            model_path: self.model_path.clone(),
            model_hf: self.model_hf.clone(),
            model_label: self.model_label.clone(),
            ai_url: self.ai_url.clone(),
            ai_port: self.ai_port,
            ai_api_key: self.ai_api_key.clone(),
            gpu_layers: self.gpu_layers,
            ai_threads: self.ai_threads,
            ai_ctx: self.ai_ctx,
            kv_cache_type: self.kv_cache_type,
            disable_reasoning: self.disable_reasoning && !self.allow_reasoning,
            llama_extra_args: self.llama_extra_args.clone(),
            enable_web_search: !self.no_web_search,
            capture_mode,
            poll_ms: self.poll_ms,
            enable_rdns: self.enable_rdns && !self.no_rdns,
            interface_filter: self.interface_filter.clone(),
            auto_elevate: self.auto_elevate,
            queue_threshold: self.queue_threshold,
            ai_auto_verify_max_risk: self.ai_auto_verify_max_risk,
            custom_dns_servers: self.custom_dns_servers.clone(),
            trusted_processes: self.trusted_processes.clone(),
            alert_sound_on_threat: self.alert_sound_on_threat,
            data_dir: self.data_dir.clone(),
            export_dir: self.export_dir.clone(),
            default_scroll_speed: self.default_scroll_speed,
            start_fullscreen: self.start_fullscreen || self.fullscreen,
            max_live_stream: self.max_live_stream,
            max_errors: self.max_errors,
            mcp_enabled: self.mcp_enabled && !self.no_mcp,
            mcp_port: self.mcp_port,
            mcp_auth_token: self.mcp_token.clone(),
            mcp_allow_triage_actions: self.mcp_allow_triage_actions && !self.mcp_read_only,
        };
        s.sanitize();
        s
    }

    /// Returns `true` when any embedded MCP server setting differs and requires restarting the MCP listener.
    pub fn mcp_settings_changed(&self, other: &AppConfig) -> bool {
        self.mcp_enabled != other.mcp_enabled
            || self.mcp_port != other.mcp_port
            || self.mcp_token != other.mcp_token
            || self.mcp_allow_triage_actions != other.mcp_allow_triage_actions
            || self.no_web_search != other.no_web_search
    }

    /// Returns `true` when any AI runtime setting differs and requires restarting the AI worker.
    pub fn ai_settings_changed(&self, other: &AppConfig) -> bool {
        self.no_ai != other.no_ai
            || self.external_ai != other.external_ai
            || self.no_web_search != other.no_web_search
            || self.llama_server_path != other.llama_server_path
            || self.model_source != other.model_source
            || self.model_path != other.model_path
            || self.model_hf != other.model_hf
            || self.model_label != other.model_label
            || self.ai_url != other.ai_url
            || self.ai_port != other.ai_port
            || self.ai_api_key != other.ai_api_key
            || self.gpu_layers != other.gpu_layers
            || self.ai_threads != other.ai_threads
            || self.ai_ctx != other.ai_ctx
            || self.kv_cache_type != other.kv_cache_type
            || self.disable_reasoning != other.disable_reasoning
            || self.llama_extra_args != other.llama_extra_args
    }

    /// Returns `true` when any network capture setting differs and requires restarting capture.
    pub fn capture_settings_changed(&self, other: &AppConfig) -> bool {
        self.demo != other.demo
            || self.capture_mode_pref != other.capture_mode_pref
            || self.poll_ms != other.poll_ms
            || self.enable_rdns != other.enable_rdns
            || self.interface_filter != other.interface_filter
    }

    /// Build the exact CLI argument list used when spawning local `llama-server`.
    pub fn build_llama_server_args(&self, port: u16) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(ref model_path) = self.model_path {
            args.push("-m".to_string());
            args.push(model_path.to_string_lossy().to_string());
        } else {
            args.push("-hf".to_string());
            args.push(self.model_hf.clone());
        }
        args.push("-ngl".to_string());
        args.push(self.gpu_layers.to_string());
        args.push("--ctx-size".to_string());
        args.push(self.ai_ctx.to_string());
        args.push("-ctk".to_string());
        args.push(self.kv_cache_type.as_arg().to_string());
        args.push("-ctv".to_string());
        args.push(self.kv_cache_type.as_arg().to_string());
        if self.disable_reasoning {
            args.push("--reasoning".to_string());
            args.push("off".to_string());
        }
        args.push("--threads".to_string());
        args.push(self.ai_threads.to_string());
        args.push("--parallel".to_string());
        args.push("1".to_string());
        args.push("--host".to_string());
        args.push("127.0.0.1".to_string());
        args.push("--port".to_string());
        args.push(port.to_string());
        for extra in split_cli_args(&self.llama_extra_args) {
            args.push(extra);
        }
        args
    }

    /// Human-readable preview of the `llama-server` command that will be executed.
    pub fn effective_llama_command_preview(&self) -> String {
        if self.no_ai {
            return "(AI disabled — heuristics-only mode)".to_string();
        }
        if self.external_ai {
            return format!(
                "External OpenAI API -> {}/v1/chat/completions (model: {})",
                self.ai_url.trim_end_matches('/'),
                self.model_label
            );
        }
        let bin = resolve_llama_server_binary(self.llama_server_path.as_deref())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| {
                self.llama_server_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| "llama-server".to_string())
            });
        let args = self.build_llama_server_args(self.ai_port);
        let quoted_bin = if bin.contains(' ') {
            format!("\"{}\"", bin)
        } else {
            bin
        };
        let rendered_args: Vec<String> = args
            .into_iter()
            .map(|a| if a.contains(' ') { format!("\"{}\"", a) } else { a })
            .collect();
        format!("{} {}", quoted_bin, rendered_args.join(" "))
    }
}

/// Derive a clean human-readable model label from a local `.gguf` file or HF repo string.
pub fn derive_model_label(
    source: ModelSource,
    model_path: Option<&Path>,
    model_hf: &str,
) -> String {
    if source == ModelSource::LocalGguf {
        if let Some(p) = model_path {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if !stem.trim().is_empty() {
                    return stem.to_string();
                }
            }
        }
    }
    let repo = model_hf.trim();
    if let Some((repo_part, quant)) = repo.split_once(':') {
        let name = repo_part
            .rsplit('/')
            .next()
            .unwrap_or(repo_part)
            .trim_end_matches("-GGUF")
            .trim_end_matches("-gguf");
        if !name.is_empty() {
            return format!("{} ({})", name, quant);
        }
    }
    let name = repo
        .rsplit('/')
        .next()
        .unwrap_or(repo)
        .trim_end_matches("-GGUF")
        .trim_end_matches("-gguf");
    if name.is_empty() {
        DEFAULT_MODEL_LABEL.to_string()
    } else {
        name.to_string()
    }
}

/// Split an extra-args string respecting single and double quotes.
pub fn split_cli_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            },
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Resolve a potentially relative path against `base_dir`.
pub fn resolve_portable_path(path: &Path, base_dir: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

/// Determine the portable base directory for `netwatch-settings.json`, `data/`, and `exports/`.
///
/// - When running inside a Cargo build folder (`...\target\release` or `...\target\debug`),
///   uses the current working directory so developer runs stay in the repo root.
/// - When deployed as a standalone bundled `.exe` anywhere on Windows (Desktop, USB drive,
///   laptop `Documents\NetWatch-AI\`, etc.), uses the executable's own directory if writable;
///   otherwise falls back cleanly to `%LOCALAPPDATA%\NetWatch-AI`.
pub fn portable_base_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if is_cargo_target_dir(exe_dir) {
                return std::env::current_dir().unwrap_or_else(|_| exe_dir.to_path_buf());
            }
            if is_dir_writable(exe_dir) {
                return exe_dir.to_path_buf();
            }
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let fallback = PathBuf::from(local_app_data).join("NetWatch");
        let _ = fs::create_dir_all(&fallback);
        return fallback;
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn is_cargo_target_dir(dir: &Path) -> bool {
    let dir_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let parent_name = dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(dir_name.as_str(), "debug" | "release" | "deps") && parent_name == "target" {
        return true;
    }
    if dir_name == "deps"
        && matches!(parent_name.as_str(), "debug" | "release")
        && dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("target"))
            .unwrap_or(false)
    {
        return true;
    }
    false
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".netwatch-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Load `PortableSettings` from disk (tolerating UTF-8 BOM written by Windows Notepad/PowerShell).
pub fn load_portable_settings(path: &Path) -> Result<PortableSettings> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read settings file {}", path.display()))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let mut settings: PortableSettings = serde_json::from_str(trimmed)
        .with_context(|| format!("failed to parse JSON settings {}", path.display()))?;
    settings.sanitize();
    Ok(settings)
}

/// Atomically write `PortableSettings` to disk via `.tmp` + rename.
pub fn save_portable_settings(settings: &PortableSettings, path: &Path) -> Result<()> {
    let mut clean = settings.clone();
    clean.sanitize();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create settings directory {}", parent.display())
            })?;
        }
    }
    let json = serde_json::to_string_pretty(&clean).context("failed to serialize settings")?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json)
        .with_context(|| format!("failed to write temp settings file {}", tmp.display()))?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("failed to finalize settings file {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Machine Auto-Discovery (llama-server binaries, local .gguf files, HF cache, NICs)
// ---------------------------------------------------------------------------

/// A discovered local `.gguf` model file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredGguf {
    pub path: PathBuf,
    pub size_mb: u64,
}

/// Summary of AI runtimes, models, and network interfaces discovered on the current machine.
#[derive(Debug, Clone, Default)]
pub struct MachineDiscovery {
    pub llama_servers: Vec<PathBuf>,
    pub local_ggufs: Vec<DiscoveredGguf>,
    pub cached_hf_models: Vec<String>,
    pub active_adapters: Vec<String>,
    /// Default directory where `llama-server -hf` downloads & caches GGUF models (also scanned first by Auto-Detect).
    pub model_download_dir: PathBuf,
}

/// Resolve the default directory where `llama-server -hf` downloads & caches GGUF models.
///
/// Matches `llama.cpp`'s cache resolution order on Windows/Unix:
/// 1. `LLAMA_CACHE` (if set and non-empty)
/// 2. `HF_HUB_CACHE` (if set and non-empty)
/// 3. `HF_HOME/hub` (if set and non-empty)
/// 4. `%USERPROFILE%\.cache\huggingface\hub` (modern `llama.cpp` default on Windows)
///    or `$HOME/.cache/huggingface/hub` on Unix.
pub fn default_model_download_dir() -> PathBuf {
    for var in ["LLAMA_CACHE", "HF_HUB_CACHE"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Ok(hf_home) = std::env::var("HF_HOME") {
        let trimmed = hf_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("hub");
        }
    }
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let trimmed = user_profile.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".cache")
                .join("huggingface")
                .join("hub");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".cache")
                .join("huggingface")
                .join("hub");
        }
    }
    PathBuf::from(".cache").join("huggingface").join("hub")
}

/// Locate the best `llama-server` executable on this machine.
/// Checks:
/// 1. Explicit `configured` path (if set and existing file)
/// 2. Executable directory (`<exe_dir>\llama-server.exe`, `\llama.cpp\`, `\bin\`)
/// 3. `PATH` environment variable
/// 4. Common Windows install folders (WinGet, Scoop, Program Files, `C:\llama.cpp`, `C:\tools`, `%USERPROFILE%\llama.cpp`)
pub fn resolve_llama_server_binary(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        if !p.as_os_str().is_empty() && p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    discover_llama_server_binaries(configured).into_iter().next()
}

/// Find all candidate `llama-server` executables on this machine (deduplicated, ordered by preference).
pub fn discover_llama_server_binaries(configured: Option<&Path>) -> Vec<PathBuf> {
    let exe_name = if cfg!(windows) {
        "llama-server.exe"
    } else {
        "llama-server"
    };

    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                found.push(p);
            }
        }
    };

    if let Some(p) = configured {
        push_if_file(p.to_path_buf());
    }

    // 1. Next to our own executable (portable bundle support)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push_if_file(dir.join(exe_name));
            push_if_file(dir.join("llama.cpp").join(exe_name));
            push_if_file(dir.join("llama").join(exe_name));
            push_if_file(dir.join("bin").join(exe_name));
        }
    }

    // 2. Every directory in PATH
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            push_if_file(dir.join(exe_name));
        }
    }

    // 3. Common Windows install locations (WinGet, Scoop, manual extracts)
    #[cfg(windows)]
    {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let local_p = PathBuf::from(&local_app);
            push_if_file(local_p.join("Programs").join("llama.cpp").join(exe_name));
            push_if_file(local_p.join("llama.cpp").join(exe_name));
            let winget_pkgs = local_p.join("Microsoft").join("WinGet").join("Packages");
            if let Ok(entries) = fs::read_dir(&winget_pkgs) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.contains("llama") {
                        let root = entry.path();
                        push_if_file(root.join(exe_name));
                        if let Ok(sub) = fs::read_dir(&root) {
                            for s in sub.flatten() {
                                if s.path().is_dir() {
                                    push_if_file(s.path().join(exe_name));
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Ok(user_profile) = std::env::var("USERPROFILE") {
            let up = PathBuf::from(&user_profile);
            push_if_file(up.join("scoop").join("shims").join(exe_name));
            push_if_file(
                up.join("scoop")
                    .join("apps")
                    .join("llama.cpp")
                    .join("current")
                    .join(exe_name),
            );
            push_if_file(up.join("llama.cpp").join(exe_name));
            push_if_file(up.join("llama.cpp").join("build").join("bin").join(exe_name));
        }
        for fixed in [
            r"C:\llama.cpp",
            r"C:\tools\llama.cpp",
            r"C:\Program Files\llama.cpp",
            r"C:\ProgramData\chocolatey\bin",
        ] {
            push_if_file(PathBuf::from(fixed).join(exe_name));
        }
    }

    found
}

/// Scan common directories for local `.gguf` model files (bounded depth & count for instant UI response).
pub fn discover_local_gguf_files(extra_hint: Option<&Path>) -> Vec<DiscoveredGguf> {
    let mut roots: Vec<(PathBuf, usize)> = Vec::new();
    let mut push_root = |p: PathBuf, depth: usize| {
        if p.is_dir() && !roots.iter().any(|(r, _)| r == &p) {
            roots.push((p, depth));
        }
    };

    if let Some(hint) = extra_hint {
        if hint.is_dir() {
            push_root(hint.to_path_buf(), 3);
        } else if let Some(parent) = hint.parent() {
            push_root(parent.to_path_buf(), 2);
        }
    }

    // 1. Primary default download/cache folder used by `llama-server -hf`
    //    (depth 4 covers `models--org--repo/snapshots/<hash>/*.gguf`).
    push_root(default_model_download_dir(), 4);

    if let Ok(cache) = std::env::var("LLAMA_CACHE") {
        push_root(PathBuf::from(cache), 4);
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push_root(dir.join("models"), 3);
            push_root(dir.to_path_buf(), 1);
        }
    }

    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let lp = PathBuf::from(&local_app);
        push_root(lp.join("llama.cpp"), 3);
    }

    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let up = PathBuf::from(&user_profile);
        push_root(up.join(".cache").join("huggingface").join("hub"), 4);
        push_root(up.join(".cache").join("llama.cpp"), 3);
        push_root(up.join(".lmstudio").join("models"), 4);
        push_root(up.join(".cache").join("lm-studio").join("models"), 4);
        push_root(up.join("models"), 3);
        push_root(up.join("Documents").join("models"), 3);
        push_root(up.join("Downloads"), 2);
    }

    let mut found: Vec<DiscoveredGguf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    const MAX_GGUFS: usize = 64;

    for (root, max_depth) in roots {
        scan_dir_for_gguf(&root, max_depth, &mut seen, &mut found, MAX_GGUFS);
        if found.len() >= MAX_GGUFS {
            break;
        }
    }

    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

fn scan_dir_for_gguf(
    dir: &Path,
    depth_left: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<DiscoveredGguf>,
    max_items: usize,
) {
    if out.len() >= max_items {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= max_items {
            break;
        }
        let path = entry.path();
        if path.is_file() {
            let is_gguf = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("gguf"))
                .unwrap_or(false);
            if is_gguf {
                let key = path.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    let size_mb = entry
                        .metadata()
                        .map(|m| m.len() / (1024 * 1024))
                        .unwrap_or(0);
                    out.push(DiscoveredGguf { path, size_mb });
                }
            }
        } else if depth_left > 0 && path.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !matches!(name.as_str(), ".git" | "node_modules" | "target" | "windows") {
                scan_dir_for_gguf(&path, depth_left - 1, seen, out, max_items);
            }
        }
    }
}

/// Query `llama-server --cache-list` to discover HuggingFace `-hf` models already cached on this machine.
pub fn discover_llama_cached_hf_models(llama_bin: Option<&Path>) -> Vec<String> {
    let Some(bin) = llama_bin else {
        return Vec::new();
    };
    let mut cmd = Command::new(bin);
    cmd.arg("--cache-list")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    parse_llama_cache_list_output(&combined)
}

/// Parse `llama-server --cache-list` numbered output lines (e.g. `   1. unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M`).
pub fn parse_llama_cache_list_output(output: &str) -> Vec<String> {
    let mut models = Vec::new();
    let mut seen = HashSet::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some((num_part, rest)) = trimmed.split_once('.') {
            if !num_part.is_empty() && num_part.chars().all(|c| c.is_ascii_digit()) {
                let candidate = rest.trim();
                if candidate.contains('/')
                    && !candidate.contains(' ')
                    && seen.insert(candidate.to_string())
                {
                    models.push(candidate.to_string());
                }
            }
        }
    }
    models
}

/// Run a complete machine scan for `llama-server` binaries, local `.gguf` files, HF cache, and active NICs.
pub fn run_machine_discovery(
    configured_llama: Option<&Path>,
    configured_model: Option<&Path>,
) -> MachineDiscovery {
    let llama_servers = discover_llama_server_binaries(configured_llama);
    let local_ggufs = discover_local_gguf_files(configured_model);
    let cached_hf_models = discover_llama_cached_hf_models(llama_servers.first().map(|p| p.as_path()));
    let active_adapters = crate::capture::iphelper::enumerate_active_adapters()
        .into_iter()
        .map(|a| a.name)
        .collect();

    MachineDiscovery {
        llama_servers,
        local_ggufs,
        cached_hf_models,
        active_adapters,
        model_download_dir: default_model_download_dir(),
    }
}

// ---------------------------------------------------------------------------
// Windows UAC Self-Elevation Helper
// ---------------------------------------------------------------------------

/// Relaunch the current executable with Administrator privileges via Windows UAC (`ShellExecuteW` `"runas"`).
/// Returns `Ok(())` when Windows accepted and launched the elevated instance, or `Err(reason)` if cancelled/failed.
pub fn relaunch_as_admin(settings_path: Option<&Path>) -> std::result::Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()
            .map_err(|e| format!("Could not resolve current executable path: {e}"))?;
        let work_dir = portable_base_dir();

        // Preserve user CLI flags (except `--admin` to avoid loops) and forward explicit `--config`.
        let mut args: Vec<String> = std::env::args()
            .skip(1)
            .filter(|a| a != "--admin")
            .collect();
        if let Some(cfg) = settings_path {
            if !args.iter().any(|a| a == "--config") {
                args.push("--config".to_string());
                args.push(cfg.to_string_lossy().to_string());
            }
        }
        let param_str = args
            .into_iter()
            .map(|a| {
                if a.contains(' ') || a.contains('\t') {
                    format!("\"{}\"", a.replace('"', "\\\""))
                } else {
                    a
                }
            })
            .collect::<Vec<_>>()
            .join(" ");

        let to_wide = |s: &OsStr| -> Vec<u16> {
            s.encode_wide().chain(std::iter::once(0)).collect()
        };
        let verb_w = to_wide(OsStr::new("runas"));
        let exe_w = to_wide(exe.as_os_str());
        let params_w = to_wide(OsStr::new(&param_str));
        let dir_w = to_wide(work_dir.as_os_str());

        // SAFETY: All wide string pointers are NUL-terminated and live for the duration of `ShellExecuteW`.
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb_w.as_ptr(),
                exe_w.as_ptr(),
                if param_str.is_empty() {
                    std::ptr::null()
                } else {
                    params_w.as_ptr()
                },
                dir_w.as_ptr(),
                SW_SHOWNORMAL,
            )
        } as isize;

        if rc > 32 {
            Ok(())
        } else if rc == 5 {
            Err("Administrator elevation denied or cancelled by user".to_string())
        } else {
            Err(format!("Windows UAC elevation failed (ShellExecuteW code {rc})"))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = settings_path;
        Err("UAC elevation is only supported on Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_settings_round_trip_and_sanitize() {
        let dir = std::env::temp_dir().join(format!(
            "netwatch-settings-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join(SETTINGS_FILENAME);

        let mut s = PortableSettings::default();
        s.ai_mode = AiMode::ManagedLocal;
        s.llama_server_path = Some(PathBuf::from(r"D:\AI\llama.cpp\llama-server.exe"));
        s.model_source = ModelSource::LocalGguf;
        s.model_path = Some(PathBuf::from(r"D:\Models\Qwen3-4B-Q4_K_M.gguf"));
        s.model_label = "My Laptop Qwen3".to_string();
        s.gpu_layers = 24;
        s.ai_threads = 4;
        s.ai_ctx = 4096;
        s.kv_cache_type = KvCacheType::Q4_0;
        s.disable_reasoning = false;
        s.llama_extra_args = "--no-mmap --device Vulkan0".to_string();
        s.enable_web_search = false;
        s.capture_mode = CaptureModePreference::ConnectionAndMibOnly;
        s.poll_ms = 1250;
        s.enable_rdns = false;
        s.interface_filter = "Wi-Fi".to_string();
        s.auto_elevate = true;
        s.queue_threshold = 25;
        s.ai_auto_verify_max_risk = 30;
        s.custom_dns_servers = vec!["1.1.1.1".to_string(), "10.0.0.2".to_string()];
        s.trusted_processes = vec!["spotify.exe".to_string(), "discord.exe".to_string()];
        s.default_scroll_speed = DefaultScrollSpeed::Fast;
        s.start_fullscreen = true;
        s.max_live_stream = 1500;
        s.max_errors = 2500;

        save_portable_settings(&s, &path).expect("save settings");
        let loaded = load_portable_settings(&path).expect("load settings");
        assert_eq!(loaded, s);

        let mut cfg = AppConfig::default();
        cfg.apply_portable_settings(&loaded, &dir);
        assert_eq!(cfg.data_dir, dir.join("data"));
        assert_eq!(cfg.export_dir, dir.join("exports"));
        assert_eq!(cfg.model_path, Some(PathBuf::from(r"D:\Models\Qwen3-4B-Q4_K_M.gguf")));
        assert_eq!(cfg.kv_cache_type, KvCacheType::Q4_0);
        assert!(!cfg.disable_reasoning);
        assert!(!cfg.enable_rdns);
        assert!(cfg.no_web_search);
        assert_eq!(cfg.interface_filter, "Wi-Fi");
        assert_eq!(cfg.max_live_stream, 1500);
        assert_eq!(cfg.max_errors, 2500);

        let args = cfg.build_llama_server_args(11435);
        assert!(args.windows(2).any(|w| w == ["-m", r"D:\Models\Qwen3-4B-Q4_K_M.gguf"]));
        assert!(args.windows(2).any(|w| w == ["-ctk", "q4_0"]));
        assert!(!args.iter().any(|a| a == "--reasoning"));
        assert!(args.iter().any(|a| a == "--no-mmap"));
        assert!(args.windows(2).any(|w| w == ["--device", "Vulkan0"]));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_or_legacy_json_fills_defaults_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "netwatch-settings-partial-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(SETTINGS_FILENAME);

        fs::write(&path, "\u{feff}{\"gpu_layers\": 0, \"poll_ms\": 50, \"capture_mode\": \"conn_mib\"}")
            .expect("write partial with UTF-8 BOM");
        let loaded = load_portable_settings(&path).expect("load partial");
        assert_eq!(loaded.gpu_layers, 0);
        assert_eq!(loaded.poll_ms, 100); // clamped from 50 -> 100
        assert_eq!(loaded.capture_mode, CaptureModePreference::ConnectionAndMibOnly);
        assert_eq!(loaded.ai_ctx, 8192);
        assert_eq!(loaded.kv_cache_type, KvCacheType::Q8_0);
        assert!(loaded.enable_rdns);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_llama_cache_list_extracts_hf_models() {
        let sample = "\
number of models in cache: 2
   1. bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M
   2. unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M
";
        let models = parse_llama_cache_list_output(sample);
        assert_eq!(
            models,
            vec![
                "bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M".to_string(),
                "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M".to_string(),
            ]
        );
    }

    #[test]
    fn split_cli_args_handles_quotes_and_spaces() {
        assert_eq!(
            split_cli_args(r#"--no-mmap --device "Vulkan 0" --alias 'My Model'"#),
            vec!["--no-mmap", "--device", "Vulkan 0", "--alias", "My Model"]
        );
    }

    #[test]
    fn derive_model_label_handles_gguf_and_hf() {
        assert_eq!(
            derive_model_label(
                ModelSource::LocalGguf,
                Some(Path::new(r"C:\Models\Qwen3-4B-Instruct-Q4_K_M.gguf")),
                DEFAULT_MODEL_HF
            ),
            "Qwen3-4B-Instruct-Q4_K_M"
        );
        assert_eq!(
            derive_model_label(
                ModelSource::HuggingFace,
                None,
                "bartowski/Llama-3.2-3B-Instruct-GGUF:Q5_K_M"
            ),
            "Llama-3.2-3B-Instruct (Q5_K_M)"
        );
    }

    #[test]
    fn ai_and_capture_diff_helpers_detect_changes() {
        let a = AppConfig::default();
        let mut b = a.clone();
        assert!(!a.ai_settings_changed(&b));
        assert!(!a.capture_settings_changed(&b));

        b.gpu_layers = 0;
        assert!(a.ai_settings_changed(&b));
        assert!(!a.capture_settings_changed(&b));

        let mut c = a.clone();
        c.poll_ms = 1000;
        assert!(!a.ai_settings_changed(&c));
        assert!(a.capture_settings_changed(&c));
    }
}
