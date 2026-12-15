use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

/// Active capture mode detected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureMode {
    /// Elevated raw IPv4 socket capture (SIO_RCVALL) + Windows IP Helper process correlation.
    RawPacketAndProcess,
    /// Non-elevated Windows IP Helper connection table + Kernel MIB error telemetry + rDNS.
    ConnectionAndMib,
    /// Synthetic demo/simulation traffic mode (used with --demo).
    DemoSimulation,
}

impl fmt::Display for CaptureMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaptureMode::RawPacketAndProcess => write!(f, "RAW+PROC (Admin)"),
            CaptureMode::ConnectionAndMib => write!(f, "CONN+MIB (User)"),
            CaptureMode::DemoSimulation => write!(f, "DEMO SIM"),
        }
    }
}

/// Direction of network traffic relative to this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
    Local,
    Unknown,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Inbound => write!(f, "IN"),
            Direction::Outbound => write!(f, "OUT"),
            Direction::Local => write!(f, "LOCAL"),
            Direction::Unknown => write!(f, "?"),
        }
    }
}

/// Transport / application protocol classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
    Tls,
    Http,
    Icmp,
    Other(u8),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
            Protocol::Dns => write!(f, "DNS"),
            Protocol::Tls => write!(f, "TLS"),
            Protocol::Http => write!(f, "HTTP"),
            Protocol::Icmp => write!(f, "ICMP"),
            Protocol::Other(p) => write!(f, "IP/{}", p),
        }
    }
}

/// Classification of an IP address's network scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpScope {
    Loopback,
    PrivateLan,
    LinkLocal,
    Multicast,
    VpnOrCgnat,
    Public,
}

impl fmt::Display for IpScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpScope::Loopback => write!(f, "Loopback"),
            IpScope::PrivateLan => write!(f, "LAN"),
            IpScope::LinkLocal => write!(f, "LinkLocal"),
            IpScope::Multicast => write!(f, "Multicast"),
            IpScope::VpnOrCgnat => write!(f, "VPN/CGNAT"),
            IpScope::Public => write!(f, "Public"),
        }
    }
}

/// Trust / verification verdict for an endpoint or queued traffic item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum TrustVerdict {
    VerifiedBenign,
    PendingAi,
    Unverified,
    Suspicious,
    Threat,
    Dismissed,
}

impl TrustVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            TrustVerdict::VerifiedBenign => "VERIFIED",
            TrustVerdict::PendingAi => "PENDING AI",
            TrustVerdict::Unverified => "UNVERIFIED",
            TrustVerdict::Suspicious => "SUSPICIOUS",
            TrustVerdict::Threat => "THREAT",
            TrustVerdict::Dismissed => "DISMISSED",
        }
    }

    pub fn severity_rank(&self) -> u8 {
        match self {
            TrustVerdict::Threat => 5,
            TrustVerdict::Suspicious => 4,
            TrustVerdict::Unverified => 3,
            TrustVerdict::PendingAi => 2,
            TrustVerdict::VerifiedBenign => 1,
            TrustVerdict::Dismissed => 0,
        }
    }
}

impl fmt::Display for TrustVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// Severity level for network errors and alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MED"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRIT"),
        }
    }
}

/// Category of catalogued network error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorKind {
    TcpReset,
    TcpFailedConnect,
    DnsNxdomain,
    DnsServfail,
    DnsRefused,
    DnsFormatError,
    IcmpUnreachable,
    IcmpTimeExceeded,
    IcmpParamProblem,
    HttpClientError,
    HttpServerError,
    MalformedPacket,
    TcpFlagAnomaly,
    PortScanDetected,
    InterfaceDiscard,
    KernelMibError,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorKind::TcpReset => write!(f, "TCP RST"),
            ErrorKind::TcpFailedConnect => write!(f, "TCP Fail"),
            ErrorKind::DnsNxdomain => write!(f, "DNS NXDOMAIN"),
            ErrorKind::DnsServfail => write!(f, "DNS SERVFAIL"),
            ErrorKind::DnsRefused => write!(f, "DNS REFUSED"),
            ErrorKind::DnsFormatError => write!(f, "DNS FORMERR"),
            ErrorKind::IcmpUnreachable => write!(f, "ICMP Unreach"),
            ErrorKind::IcmpTimeExceeded => write!(f, "ICMP TTL Exp"),
            ErrorKind::IcmpParamProblem => write!(f, "ICMP Param"),
            ErrorKind::HttpClientError => write!(f, "HTTP 4xx"),
            ErrorKind::HttpServerError => write!(f, "HTTP 5xx"),
            ErrorKind::MalformedPacket => write!(f, "Malformed Pkt"),
            ErrorKind::TcpFlagAnomaly => write!(f, "TCP Anomaly"),
            ErrorKind::PortScanDetected => write!(f, "Port Scan"),
            ErrorKind::InterfaceDiscard => write!(f, "NIC Discard"),
            ErrorKind::KernelMibError => write!(f, "MIB Error"),
        }
    }
}

/// Process information resolved from Windows IP Helper + OpenProcess.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Individual observed traffic event (packet or socket observation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficEvent {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub direction: Direction,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub bytes: u64,
    pub packets: u64,
    pub tcp_flags: Option<String>,
    pub tcp_state: Option<String>,
    pub hostname: Option<String>,
    pub process: Option<ProcessInfo>,
    pub interface_name: Option<String>,
    pub note: Option<String>,
}

/// Recorded network error in the Errors catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkError {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub kind: ErrorKind,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub domain: Option<String>,
    pub process: Option<ProcessInfo>,
    pub detail: String,
}

/// Live interface throughput / error counter snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceMetrics {
    pub name: String,
    pub local_ips: Vec<IpAddr>,
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
    pub rx_packets_per_sec: u64,
    pub tx_packets_per_sec: u64,
    pub in_errors: u64,
    pub out_errors: u64,
    pub in_discards: u64,
    pub out_discards: u64,
}

/// Events emitted by the capture subsystem into the catalog engine.
#[derive(Debug, Clone)]
pub enum CaptureEvent {
    Traffic(TrafficEvent),
    Error(NetworkError),
    DnsMapping {
        ip: IpAddr,
        domain: String,
    },
    InterfaceUpdate(Vec<InterfaceMetrics>),
    ModeChanged {
        mode: CaptureMode,
        reason: String,
    },
    CaptureNotice(String),
}

/// Catalogued Origin or Destination endpoint profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointRecord {
    pub ip: IpAddr,
    pub scope: IpScope,
    pub hostnames: BTreeSet<String>,
    pub ports_seen: BTreeSet<u16>,
    pub protocols: BTreeSet<Protocol>,
    pub processes: BTreeSet<String>,
    pub process_paths: BTreeSet<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub flow_count: u64,
    pub error_count: u64,
    pub verdict: TrustVerdict,
    pub risk_score: u8,
    pub ai_category: Option<String>,
    pub ai_summary: Option<String>,
    pub user_verified: bool,
}

impl EndpointRecord {
    pub fn primary_hostname(&self) -> Option<&str> {
        self.hostnames.iter().next().map(|s| s.as_str())
    }

    pub fn total_bytes(&self) -> u64 {
        self.bytes_in.saturating_add(self.bytes_out)
    }

    pub fn total_packets(&self) -> u64 {
        self.packets_in.saturating_add(self.packets_out)
    }
}

/// Structured AI verdict returned by the local LLM (schema-enforced JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAssessment {
    pub verdict: AiVerdictLabel,
    pub risk_score: u8,
    pub category: String,
    pub summary: String,
    pub recommended_action: String,
    pub latency_ms: u64,
    pub assessed_at: DateTime<Utc>,
    pub model_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiVerdictLabel {
    VerifiedBenign,
    Unverified,
    Suspicious,
    Threat,
}

impl From<AiVerdictLabel> for TrustVerdict {
    fn from(v: AiVerdictLabel) -> Self {
        match v {
            AiVerdictLabel::VerifiedBenign => TrustVerdict::VerifiedBenign,
            AiVerdictLabel::Unverified => TrustVerdict::Unverified,
            AiVerdictLabel::Suspicious => TrustVerdict::Suspicious,
            AiVerdictLabel::Threat => TrustVerdict::Threat,
        }
    }
}

/// Unique deduplication key for a queue item (prevents AI spam on busy flows).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QueueKey {
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub protocol: Protocol,
    pub direction: Direction,
    pub process_name: String,
}

/// An unverified or potentially threatening item in the Triage Queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueItem {
    pub id: u64,
    pub key: QueueKey,
    pub origin_ip: IpAddr,
    pub origin_port: u16,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
    pub direction: Direction,
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub remote_scope: IpScope,
    pub process: Option<ProcessInfo>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub packets: u64,
    pub bytes: u64,
    pub related_errors: u64,
    pub heuristic_score: u8,
    pub heuristic_reasons: Vec<String>,
    pub verdict: TrustVerdict,
    pub risk_score: u8,
    pub ai_assessment: Option<AiAssessment>,
    pub user_note: Option<String>,
    /// Pre-marking verdict captured before an operator/MCP override so any mark can be cleanly reverted.
    #[serde(default)]
    pub prior_verdict: Option<TrustVerdict>,
    /// Pre-marking risk score captured before an operator/MCP override.
    #[serde(default)]
    pub prior_risk_score: Option<u8>,
    /// True when explicitly flagged as Threat by the operator or an external MCP harness.
    #[serde(default)]
    pub user_flagged: bool,
    /// True when explicitly verified/allowlisted by the operator or an external MCP harness.
    #[serde(default)]
    pub user_verified: bool,
}

impl QueueItem {
    /// Returns `true` when this queue item carries a reversible manual/MCP marking
    /// (user-verified, user-flagged threat, or dismissed).
    pub fn has_user_marking(&self) -> bool {
        self.user_verified
            || self.user_flagged
            || self.verdict == TrustVerdict::Dismissed
            || self.verdict == TrustVerdict::VerifiedBenign
            || self.prior_verdict.is_some()
    }
}

/// Live operational state of the embedded localhost MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum McpServerState {
    #[default]
    Disabled,
    Listening,
    Error,
}

/// Live status telemetry for the embedded local MCP server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpStatus {
    pub state: McpServerState,
    pub endpoint_url: String,
    pub sse_url: String,
    pub allow_triage_actions: bool,
    pub auth_required: bool,
    pub total_requests: u64,
    pub active_sse_clients: usize,
    pub last_error: Option<String>,
}

impl Default for McpStatus {
    fn default() -> Self {
        Self {
            state: McpServerState::Disabled,
            endpoint_url: "http://127.0.0.1:11436/mcp".to_string(),
            sse_url: "http://127.0.0.1:11436/sse".to_string(),
            allow_triage_actions: true,
            auth_required: false,
            total_requests: 0,
            active_sse_clients: 0,
            last_error: None,
        }
    }
}

/// Request sent from the catalog to the autonomous AI worker.
#[derive(Debug, Clone)]
pub struct AiTriageRequest {
    pub queue_id: u64,
    pub key: QueueKey,
    pub direction: Direction,
    pub protocol: Protocol,
    pub origin_ip: IpAddr,
    pub origin_port: u16,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
    pub hostname: Option<String>,
    pub remote_scope: IpScope,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub packets: u64,
    pub bytes: u64,
    pub related_errors: u64,
    pub recent_error_samples: Vec<String>,
    pub heuristic_score: u8,
    pub heuristic_reasons: Vec<String>,
    pub distinct_ports_contacted: usize,
}

/// Result returned from the AI worker to the catalog.
#[derive(Debug, Clone)]
pub struct AiTriageResult {
    pub queue_id: u64,
    pub key: QueueKey,
    pub assessment: AiAssessment,
}

/// Live health and telemetry status of the local AI backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiStatus {
    pub state: AiEngineState,
    pub model_name: String,
    pub backend_label: String,
    pub endpoint_url: String,
    pub total_assessments: u64,
    pub avg_latency_ms: u64,
    pub pending_requests: usize,
    pub last_error: Option<String>,
    /// Live startup / download progress text (e.g. `"Downloading 42% (1.0/2.4 GB)"`).
    #[serde(default)]
    pub status_detail: Option<String>,
    /// Default directory where `llama-server -hf` downloads & caches GGUF models.
    #[serde(default)]
    pub model_cache_dir: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiEngineState {
    Disabled,
    Downloading,
    Starting,
    ReadyIdle,
    Assessing,
    DegradedHeuristicsOnly,
}

impl fmt::Display for AiEngineState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AiEngineState::Disabled => write!(f, "DISABLED"),
            AiEngineState::Downloading => write!(f, "DOWNLOADING"),
            AiEngineState::Starting => write!(f, "STARTING"),
            AiEngineState::ReadyIdle => write!(f, "AI READY"),
            AiEngineState::Assessing => write!(f, "ASSESSING"),
            AiEngineState::DegradedHeuristicsOnly => write!(f, "HEURISTICS"),
        }
    }
}

/// Activity log line shown in the Dashboard AI/Audit feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub source: String,
    pub message: String,
}

/// Role of a message in the interactive AI analyst chat panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatRole {
    User,
    Assistant,
    System,
}

/// A single turn displayed in the interactive analyst chat panel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub role: ChatRole,
    pub content: String,
    pub latency_ms: Option<u64>,
    pub model_name: Option<String>,
    #[serde(default)]
    pub tools_used: Vec<String>,
    /// Optional item attached to this user prompt (displayed in transcript & preserved in history).
    #[serde(default)]
    pub attached_item: Option<String>,
}

/// Interactive chat query sent from the TUI/main loop to the AI engine (priority over background triage).
#[derive(Debug, Clone)]
pub struct AiChatRequest {
    pub request_id: u64,
    pub prompt: String,
    pub history: Vec<(ChatRole, String)>,
    pub telemetry_context: String,
    /// Explicit item attached by the user via `[m]` (injected directly into the user turn).
    pub attached_item: Option<String>,
    pub snapshot: Option<Arc<AppSnapshot>>,
}

/// Response returned from the AI engine for an interactive chat query.
#[derive(Debug, Clone)]
pub struct AiChatResponse {
    pub request_id: u64,
    pub reply: Result<String, String>,
    pub latency_ms: u64,
    pub model_name: String,
    pub tools_used: Vec<String>,
}

/// Filter category when exporting a sorted Threat Queue list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportQueueFilter {
    All,
    Threats,
    Suspicious,
    Unverified,
    PendingAi,
    Dismissed,
    Verified,
}

impl ExportQueueFilter {
    pub fn slug(self) -> &'static str {
        match self {
            ExportQueueFilter::All => "all",
            ExportQueueFilter::Threats => "threats",
            ExportQueueFilter::Suspicious => "suspicious",
            ExportQueueFilter::Unverified => "unverified",
            ExportQueueFilter::PendingAi => "pending-ai",
            ExportQueueFilter::Dismissed => "dismissed",
            ExportQueueFilter::Verified => "verified",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ExportQueueFilter::All => "All",
            ExportQueueFilter::Threats => "Threats",
            ExportQueueFilter::Suspicious => "Suspicious",
            ExportQueueFilter::Unverified => "Unverified",
            ExportQueueFilter::PendingAi => "PendingAI",
            ExportQueueFilter::Dismissed => "Dismissed",
            ExportQueueFilter::Verified => "Verified",
        }
    }
}

/// Sort order when exporting a Threat Queue list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportQueueSort {
    Risk,
    Recent,
    Volume,
}

impl ExportQueueSort {
    pub fn slug(self) -> &'static str {
        match self {
            ExportQueueSort::Risk => "risk",
            ExportQueueSort::Recent => "recent",
            ExportQueueSort::Volume => "volume",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ExportQueueSort::Risk => "Risk",
            ExportQueueSort::Recent => "Recent",
            ExportQueueSort::Volume => "Volume",
        }
    }
}

/// Sort order when exporting an Origins or Destinations endpoint catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportEndpointSort {
    Risk,
    Bytes,
    Errors,
    Recent,
}

impl ExportEndpointSort {
    pub fn slug(self) -> &'static str {
        match self {
            ExportEndpointSort::Risk => "risk",
            ExportEndpointSort::Bytes => "bytes",
            ExportEndpointSort::Errors => "errors",
            ExportEndpointSort::Recent => "recent",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ExportEndpointSort::Risk => "Risk",
            ExportEndpointSort::Bytes => "Bytes",
            ExportEndpointSort::Errors => "Errors",
            ExportEndpointSort::Recent => "Recent",
        }
    }
}

/// Target specifying which full sorted/filtered list(s) to export.
#[derive(Debug, Clone)]
pub enum ExportListTarget {
    ThreatQueue {
        filter: ExportQueueFilter,
        sort: ExportQueueSort,
        search: String,
    },
    AllSortedThreatLists {
        queue_sort: ExportQueueSort,
        endpoint_sort: ExportEndpointSort,
    },
    Origins {
        sort: ExportEndpointSort,
        search: String,
    },
    Destinations {
        sort: ExportEndpointSort,
        search: String,
    },
    Errors {
        search: String,
    },
    LiveStream {
        search: String,
    },
}

/// Target specifying an individual selected record to export as a detailed dossier.
#[derive(Debug, Clone)]
pub enum ExportItemTarget {
    QueueItem(u64),
    Origin(IpAddr),
    Destination(IpAddr),
    Error(u64),
    StreamEvent(u64),
}

/// Actions the UI can dispatch back to the catalog / AI engine.
#[derive(Debug, Clone)]
pub enum UserAction {
    VerifyQueueItem(u64),
    FlagThreatQueueItem(u64),
    DismissQueueItem(u64),
    RevertQueueItem(u64),
    ReassessQueueItem(u64),
    ToggleEndpointVerify(IpAddr),
    ToggleEndpointFlag(IpAddr),
    RevertEndpointMarking(IpAddr),
    PromoteStreamEventToQueue(u64),
    ExportSnapshot,
    ExportList(ExportListTarget),
    ExportItem(ExportItemTarget),
    ClearDismissed,
}

/// Immutable snapshot of catalog & telemetry state passed to Ratatui each frame.
#[derive(Debug, Clone)]
pub struct AppSnapshot {
    pub started_at: DateTime<Utc>,
    pub capture_mode: CaptureMode,
    pub capture_mode_reason: String,
    pub is_admin: bool,
    pub local_ips: Vec<IpAddr>,
    pub interfaces: Vec<InterfaceMetrics>,
    pub ai_status: AiStatus,
    pub mcp_status: McpStatus,
    pub total_packets_in: u64,
    pub total_packets_out: u64,
    pub total_bytes_in: u64,
    pub total_bytes_out: u64,
    pub total_errors: u64,
    pub rx_history_kbps: Vec<u64>,
    pub tx_history_kbps: Vec<u64>,
    pub protocol_counts: HashMap<Protocol, u64>,
    pub error_counts_by_kind: HashMap<ErrorKind, u64>,
    pub queue: Vec<QueueItem>,
    pub origins: Vec<EndpointRecord>,
    pub destinations: Vec<EndpointRecord>,
    pub errors: Vec<NetworkError>,
    pub live_stream: Vec<TrafficEvent>,
    pub activity_log: Vec<ActivityEntry>,
    pub verdict_counts: VerdictCounts,
    pub dns_cache: HashMap<IpAddr, Vec<String>>,
    pub system_dns_servers: Vec<IpAddr>,
    pub allowlisted_ips: Vec<IpAddr>,
    pub allowlisted_pairs: Vec<(IpAddr, String)>,
    pub flagged_threat_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerdictCounts {
    pub verified: usize,
    pub pending_ai: usize,
    pub unverified: usize,
    pub suspicious: usize,
    pub threat: usize,
    pub dismissed: usize,
}

impl Default for AppSnapshot {
    fn default() -> Self {
        Self {
            started_at: Utc::now(),
            capture_mode: CaptureMode::ConnectionAndMib,
            capture_mode_reason: "Initializing capture...".to_string(),
            is_admin: false,
            local_ips: Vec::new(),
            interfaces: Vec::new(),
            ai_status: AiStatus {
                state: AiEngineState::Starting,
                model_name: "Qwen3-4B-Instruct-2507 (Q4_K_M)".to_string(),
                backend_label: "llama-server Vulkan".to_string(),
                endpoint_url: "http://127.0.0.1:11435".to_string(),
                total_assessments: 0,
                avg_latency_ms: 0,
                pending_requests: 0,
                last_error: None,
                status_detail: None,
                model_cache_dir: None,
            },
            mcp_status: McpStatus::default(),
            total_packets_in: 0,
            total_packets_out: 0,
            total_bytes_in: 0,
            total_bytes_out: 0,
            total_errors: 0,
            rx_history_kbps: vec![0; 60],
            tx_history_kbps: vec![0; 60],
            protocol_counts: HashMap::new(),
            error_counts_by_kind: HashMap::new(),
            queue: Vec::new(),
            origins: Vec::new(),
            destinations: Vec::new(),
            errors: Vec::new(),
            live_stream: Vec::new(),
            activity_log: Vec::new(),
            verdict_counts: VerdictCounts::default(),
            dns_cache: HashMap::new(),
            system_dns_servers: Vec::new(),
            allowlisted_ips: Vec::new(),
            allowlisted_pairs: Vec::new(),
            flagged_threat_ips: Vec::new(),
        }
    }
}

/// Helper to keep bounded queues compact.
pub fn push_bounded<T>(deque: &mut VecDeque<T>, item: T, max_len: usize) {
    if deque.len() >= max_len {
        deque.pop_back();
    }
    deque.push_front(item);
}
