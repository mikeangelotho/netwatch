use crate::ai::heuristics::{classify_ip_scope, evaluate_traffic, HeuristicInput};
use crate::config::AppConfig;
use crate::types::{
    push_bounded, ActivityEntry, AiEngineState, AiStatus, AiTriageRequest, AiTriageResult,
    AppSnapshot, CaptureEvent, CaptureMode, Direction, EndpointRecord, ErrorKind,
    ExportEndpointSort, ExportItemTarget, ExportListTarget, ExportQueueFilter, ExportQueueSort,
    InterfaceMetrics, IpScope, McpServerState, McpStatus, NetworkError, Protocol, QueueItem,
    QueueKey, Severity, TrafficEvent, TrustVerdict, UserAction, VerdictCounts,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::sync::mpsc;

const MAX_ACTIVITY_LOG: usize = 200;
const HISTORY_LEN: usize = 60;
const MAX_PORTS_PER_ENDPOINT: usize = 128;
const MAX_HOSTNAMES_PER_ENDPOINT: usize = 16;
const MAX_PROCESSES_PER_ENDPOINT: usize = 32;
const MAX_ERROR_SAMPLES_PER_IP: usize = 5;
const MAX_ENDPOINTS: usize = 5000;

/// Persisted allowlist & user threat flags written atomically to `<data_dir>/catalog_state.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    allowlisted_ips: BTreeSet<IpAddr>,
    #[serde(default)]
    allowlisted_pairs: BTreeSet<(IpAddr, String)>,
    #[serde(default)]
    flagged_threat_ips: BTreeSet<IpAddr>,
}

/// Core stateful traffic catalog, heuristic triage queue, DNS cache, and audit exporter.
pub struct TrafficCatalog {
    config: AppConfig,
    started_at: DateTime<Utc>,
    is_admin: bool,
    capture_mode: CaptureMode,
    capture_mode_reason: String,
    local_ips: Vec<IpAddr>,
    local_ip_set: HashSet<IpAddr>,
    system_dns_servers: HashSet<IpAddr>,
    custom_dns_servers: HashSet<IpAddr>,
    trusted_processes: HashSet<String>,
    interfaces: Vec<InterfaceMetrics>,
    last_interface_update: Option<Instant>,
    ai_status: AiStatus,
    mcp_status: McpStatus,

    total_packets_in: u64,
    total_packets_out: u64,
    total_bytes_in: u64,
    total_bytes_out: u64,
    total_errors: u64,
    interval_rx_bytes: u64,
    interval_tx_bytes: u64,
    interval_rx_packets: u64,
    interval_tx_packets: u64,
    rx_history_kbps: VecDeque<u64>,
    tx_history_kbps: VecDeque<u64>,

    protocol_counts: HashMap<Protocol, u64>,
    error_counts_by_kind: HashMap<ErrorKind, u64>,

    origins: HashMap<IpAddr, EndpointRecord>,
    destinations: HashMap<IpAddr, EndpointRecord>,
    dns_cache: HashMap<IpAddr, BTreeSet<String>>,
    errors_by_ip: HashMap<IpAddr, u64>,
    error_samples_by_ip: HashMap<IpAddr, VecDeque<String>>,
    distinct_ports_by_remote: HashMap<IpAddr, BTreeSet<u16>>,

    queue: HashMap<QueueKey, QueueItem>,
    verified_keys: HashSet<QueueKey>,

    errors: VecDeque<NetworkError>,
    live_stream: VecDeque<TrafficEvent>,
    activity_log: VecDeque<ActivityEntry>,

    persisted: PersistedState,
    data_dir: PathBuf,
    export_dir: PathBuf,

    next_event_id: u64,
    next_error_id: u64,
    next_queue_id: u64,
}

impl TrafficCatalog {
    pub fn new(
        config: &AppConfig,
        is_admin: bool,
        initial_mode: CaptureMode,
        local_ips: Vec<IpAddr>,
    ) -> Self {
        let local_ip_set: HashSet<IpAddr> = local_ips.iter().copied().collect();
        let data_dir = config.data_dir.clone();
        let export_dir = config.export_dir.clone();
        let custom_dns_servers = parse_custom_dns_servers(&config.custom_dns_servers);
        let trusted_processes = parse_trusted_processes(&config.trusted_processes);
        let max_errors = config.max_errors.max(100);
        let max_live_stream = config.max_live_stream.max(100);

        let (persisted, load_notice) = load_persisted_state(&data_dir);

        let initial_ai_state = if config.no_ai {
            AiEngineState::Disabled
        } else {
            AiEngineState::Starting
        };
        let backend_label = if config.no_ai {
            "Heuristics Only (--no-ai)".to_string()
        } else if config.external_ai {
            "External OpenAI API".to_string()
        } else if config.gpu_layers > 0 {
            "llama-server Vulkan".to_string()
        } else {
            "llama-server CPU".to_string()
        };

        let mut catalog = Self {
            config: config.clone(),
            started_at: Utc::now(),
            is_admin,
            capture_mode: initial_mode,
            capture_mode_reason: format!("Initialized in {} mode", initial_mode),
            local_ips,
            local_ip_set,
            system_dns_servers: HashSet::new(),
            custom_dns_servers,
            trusted_processes,
            interfaces: Vec::new(),
            last_interface_update: None,
            ai_status: AiStatus {
                state: initial_ai_state,
                model_name: config.model_label.clone(),
                backend_label,
                endpoint_url: config.ai_url.clone(),
                total_assessments: 0,
                avg_latency_ms: 0,
                pending_requests: 0,
                last_error: None,
                status_detail: None,
                model_cache_dir: Some(
                    crate::config::default_model_download_dir()
                        .to_string_lossy()
                        .to_string(),
                ),
            },
            mcp_status: McpStatus {
                state: if config.mcp_enabled {
                    McpServerState::Disabled
                } else {
                    McpServerState::Disabled
                },
                endpoint_url: format!("http://127.0.0.1:{}/mcp", config.mcp_port),
                sse_url: format!("http://127.0.0.1:{}/sse", config.mcp_port),
                allow_triage_actions: config.mcp_allow_triage_actions,
                auth_required: config.mcp_token.as_deref().map(|t| !t.trim().is_empty()).unwrap_or(false),
                total_requests: 0,
                active_sse_clients: 0,
                last_error: None,
            },
            total_packets_in: 0,
            total_packets_out: 0,
            total_bytes_in: 0,
            total_bytes_out: 0,
            total_errors: 0,
            interval_rx_bytes: 0,
            interval_tx_bytes: 0,
            interval_rx_packets: 0,
            interval_tx_packets: 0,
            rx_history_kbps: VecDeque::from(vec![0; HISTORY_LEN]),
            tx_history_kbps: VecDeque::from(vec![0; HISTORY_LEN]),
            protocol_counts: HashMap::new(),
            error_counts_by_kind: HashMap::new(),
            origins: HashMap::new(),
            destinations: HashMap::new(),
            dns_cache: HashMap::new(),
            errors_by_ip: HashMap::new(),
            error_samples_by_ip: HashMap::new(),
            distinct_ports_by_remote: HashMap::new(),
            queue: HashMap::new(),
            verified_keys: HashSet::new(),
            errors: VecDeque::with_capacity(max_errors),
            live_stream: VecDeque::with_capacity(max_live_stream),
            activity_log: VecDeque::with_capacity(MAX_ACTIVITY_LOG),
            persisted,
            data_dir,
            export_dir,
            next_event_id: 0,
            next_error_id: 0,
            next_queue_id: 0,
        };

        catalog.log_activity(
            Severity::Info,
            "SYSTEM",
            format!(
                "NetWatch started ({}, admin={})",
                initial_mode, is_admin
            ),
        );
        if let Some(msg) = load_notice {
            catalog.log_activity(Severity::Info, "STATE", msg);
        }

        catalog
    }

    fn max_live_stream(&self) -> usize {
        self.config.max_live_stream.max(100)
    }

    fn max_errors(&self) -> usize {
        self.config.max_errors.max(100)
    }

    /// Hot-reload runtime settings into the live catalog without dropping active telemetry.
    pub fn apply_config(&mut self, config: &AppConfig) -> String {
        self.config = config.clone();
        self.data_dir = config.data_dir.clone();
        self.export_dir = config.export_dir.clone();
        self.custom_dns_servers = parse_custom_dns_servers(&config.custom_dns_servers);
        self.trusted_processes = parse_trusted_processes(&config.trusted_processes);

        let max_stream = self.max_live_stream();
        if self.live_stream.len() > max_stream {
            self.live_stream.truncate(max_stream);
        }
        let max_errs = self.max_errors();
        if self.errors.len() > max_errs {
            self.errors.truncate(max_errs);
        }

        self.ai_status.model_name = config.model_label.clone();
        self.ai_status.endpoint_url = config.ai_url.clone();

        self.log_activity(Severity::Info, "SETTINGS", "Applied updated settings");

        format!(
            "Applied updated settings (threshold={}, auto-verify<{}, stream={}, errors={})",
            self.config.queue_threshold,
            self.config.ai_auto_verify_max_risk,
            max_stream,
            max_errs
        )
    }

    /// Register system-configured DNS resolvers (from active Windows network adapters)
    /// so routine DNS traffic to ISP/VPN resolvers isn't falsely flagged as unknown external IPs.
    pub fn set_system_dns_servers(&mut self, servers: Vec<IpAddr>) {
        self.system_dns_servers = servers.into_iter().collect();
    }

    fn is_trusted_system_dns(&self, remote_ip: IpAddr, remote_port: u16, related_errors: u64) -> bool {
        (self.system_dns_servers.contains(&remote_ip)
            || self.custom_dns_servers.contains(&remote_ip))
            && matches!(remote_port, 53 | 853 | 443)
            && related_errors == 0
            && !self.persisted.flagged_threat_ips.contains(&remote_ip)
    }

    fn is_trusted_process(
        &self,
        proc_name: Option<&str>,
        remote_ip: IpAddr,
        related_errors: u64,
    ) -> bool {
        let Some(name) = proc_name.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        self.trusted_processes.contains(&name.to_ascii_lowercase())
            && related_errors == 0
            && !self.persisted.flagged_threat_ips.contains(&remote_ip)
    }

    pub fn ingest_capture_event(
        &mut self,
        event: CaptureEvent,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) {
        match event {
            CaptureEvent::Traffic(ev) => self.ingest_traffic(ev, ai_tx),
            CaptureEvent::Error(err) => self.ingest_error(err, ai_tx),
            CaptureEvent::DnsMapping { ip, domain } => self.ingest_dns_mapping(ip, domain),
            CaptureEvent::InterfaceUpdate(metrics) => {
                for iface in &metrics {
                    for &ip in &iface.local_ips {
                        if self.local_ip_set.insert(ip) {
                            self.local_ips.push(ip);
                        }
                    }
                }
                self.interfaces = metrics;
                self.last_interface_update = Some(Instant::now());
            }
            CaptureEvent::ModeChanged { mode, reason } => {
                self.capture_mode = mode;
                self.capture_mode_reason = reason.clone();
                self.log_activity(
                    Severity::Info,
                    "CAPTURE",
                    format!("Mode -> {}: {}", mode, reason),
                );
            }
            CaptureEvent::CaptureNotice(msg) => {
                self.log_activity(Severity::Info, "CAPTURE", msg);
            }
        }
    }

    pub fn apply_ai_result(&mut self, result: AiTriageResult) {
        let key = if self.queue.contains_key(&result.key) {
            result.key.clone()
        } else if let Some(found_key) = self
            .queue
            .values()
            .find(|item| item.id == result.queue_id)
            .map(|item| item.key.clone())
        {
            found_key
        } else {
            return;
        };

        let Some(existing_item) = self.queue.get(&key).cloned() else {
            return;
        };

        // Respect manual user dismissal, manual user verification, and user-flagged threats
        // unless explicitly reset to PendingAi for reassessment.
        if existing_item.verdict == TrustVerdict::Dismissed
            || existing_item.user_verified
            || existing_item.verdict == TrustVerdict::VerifiedBenign
        {
            return;
        }
        if (existing_item.user_flagged || self.persisted.flagged_threat_ips.contains(&key.remote_ip))
            && existing_item.verdict != TrustVerdict::PendingAi
        {
            return;
        }

        let ai_verdict: TrustVerdict = result.assessment.verdict.into();
        let remote_ip = key.remote_ip;
        let latency = result.assessment.latency_ms;

        // Autonomous verification: clear low-risk verified_benign flows out of the active queue.
        if ai_verdict == TrustVerdict::VerifiedBenign
            && result.assessment.risk_score < self.config.ai_auto_verify_max_risk
            && existing_item.heuristic_score < 40
        {
            self.queue.remove(&key);
            self.verified_keys.insert(key.clone());

            self.update_endpoint_verdict(
                remote_ip,
                TrustVerdict::VerifiedBenign,
                result.assessment.risk_score,
                Some(result.assessment.category.clone()),
                Some(result.assessment.summary.clone()),
                false,
                true,
            );

            self.log_activity(
                Severity::Info,
                "AI",
                format!(
                    "Auto-verified {}:{} [{} | risk {} | {}ms] — {}",
                    remote_ip,
                    key.remote_port,
                    result.assessment.category,
                    result.assessment.risk_score,
                    latency,
                    result.assessment.summary
                ),
            );
            return;
        }

        // If AI says VerifiedBenign despite strong heuristic signals or elevated score,
        // keep in queue as Unverified/Suspicious for human visibility rather than auto-dismissing.
        let effective_verdict = if ai_verdict == TrustVerdict::VerifiedBenign {
            if existing_item.heuristic_score >= 60 {
                TrustVerdict::Suspicious
            } else {
                TrustVerdict::Unverified
            }
        } else {
            ai_verdict
        };

        let effective_risk = match effective_verdict {
            TrustVerdict::Threat => result
                .assessment
                .risk_score
                .max(existing_item.heuristic_score)
                .max(80),
            TrustVerdict::Suspicious => result
                .assessment
                .risk_score
                .max(existing_item.heuristic_score)
                .max(55),
            TrustVerdict::Unverified => result
                .assessment
                .risk_score
                .max(existing_item.heuristic_score),
            _ => result.assessment.risk_score,
        };

        if let Some(item) = self.queue.get_mut(&key) {
            item.verdict = effective_verdict;
            item.risk_score = effective_risk;
            item.ai_assessment = Some(result.assessment.clone());
        }

        // Update Origin/Destination endpoint records using the highest severity across active queue items for this IP.
        let (ip_verdict, ip_risk) = self.highest_severity_for_ip(
            remote_ip,
            effective_verdict,
            effective_risk,
        );
        self.update_endpoint_verdict(
            remote_ip,
            ip_verdict,
            ip_risk,
            Some(result.assessment.category.clone()),
            Some(result.assessment.summary.clone()),
            false,
            false,
        );

        let sev = match effective_verdict {
            TrustVerdict::Threat => Severity::Critical,
            TrustVerdict::Suspicious => Severity::High,
            TrustVerdict::Unverified => Severity::Low,
            _ => Severity::Info,
        };
        self.log_activity(
            sev,
            "AI",
            format!(
                "{} {}:{} [{} | risk {} | {}ms] — {}",
                effective_verdict.label(),
                remote_ip,
                key.remote_port,
                result.assessment.category,
                effective_risk,
                latency,
                result.assessment.summary
            ),
        );

        if matches!(
            effective_verdict,
            TrustVerdict::Threat | TrustVerdict::Suspicious
        ) {
            self.append_audit_record(
                "ai_verdict",
                serde_json::json!({
                    "queue_id": existing_item.id,
                    "remote_ip": remote_ip,
                    "remote_port": key.remote_port,
                    "protocol": key.protocol,
                    "direction": key.direction,
                    "process": key.process_name,
                    "verdict": effective_verdict,
                    "risk_score": effective_risk,
                    "category": result.assessment.category,
                    "recommended_action": result.assessment.recommended_action,
                    "summary": result.assessment.summary,
                }),
            );
        }
    }

    pub fn update_ai_status(&mut self, status: AiStatus) {
        let prev_state = self.ai_status.state;
        let new_state = status.state;
        let last_err = status.last_error.clone();
        self.ai_status = status;

        if prev_state != new_state {
            match new_state {
                AiEngineState::ReadyIdle => {
                    if prev_state == AiEngineState::Starting
                        || prev_state == AiEngineState::Downloading
                        || prev_state == AiEngineState::DegradedHeuristicsOnly
                    {
                        self.log_activity(
                            Severity::Info,
                            "AI",
                            format!(
                                "Autonomous AI ready: {} ({})",
                                self.ai_status.model_name, self.ai_status.backend_label
                            ),
                        );
                    }
                }
                AiEngineState::Downloading => {
                    let detail = self
                        .ai_status
                        .status_detail
                        .as_deref()
                        .unwrap_or("Downloading GGUF model...");
                    self.log_activity(Severity::Info, "AI", detail.to_string());
                }
                AiEngineState::DegradedHeuristicsOnly => {
                    let reason = last_err
                        .as_deref()
                        .unwrap_or("Local AI unavailable");
                    self.log_activity(
                        Severity::Medium,
                        "AI",
                        format!("AI degraded to heuristics-only: {}", reason),
                    );
                    self.resolve_pending_ai_with_heuristics();
                }
                AiEngineState::Disabled => {
                    self.log_activity(
                        Severity::Info,
                        "AI",
                        "AI disabled (--no-ai); running deterministic heuristics",
                    );
                    self.resolve_pending_ai_with_heuristics();
                }
                AiEngineState::Starting | AiEngineState::Assessing => {}
            }
        }
    }

    pub fn tick_1s(&mut self) {
        let use_iface = self
            .last_interface_update
            .map(|t| t.elapsed().as_secs() <= 3)
            .unwrap_or(false);

        let (rx_kbps, tx_kbps) = if use_iface {
            let iface_rx: u64 = self.interfaces.iter().map(|m| m.rx_bytes_per_sec).sum();
            let iface_tx: u64 = self.interfaces.iter().map(|m| m.tx_bytes_per_sec).sum();
            let iface_rx_pkts: u64 = self.interfaces.iter().map(|m| m.rx_packets_per_sec).sum();
            let iface_tx_pkts: u64 = self.interfaces.iter().map(|m| m.tx_packets_per_sec).sum();

            // Fold uncaptured NIC volume delta (e.g., IPv6/VPN traffic missed by raw IPv4 sockets,
            // or ConnectionAndMib rows without per-packet byte counts) into global totals without
            // double-counting raw-captured packets. DemoSimulation stays driven by demo events.
            if matches!(
                self.capture_mode,
                CaptureMode::ConnectionAndMib | CaptureMode::RawPacketAndProcess
            ) {
                let uncaptured_rx_bytes = iface_rx.saturating_sub(self.interval_rx_bytes);
                let uncaptured_tx_bytes = iface_tx.saturating_sub(self.interval_tx_bytes);
                let uncaptured_rx_pkts = iface_rx_pkts.saturating_sub(self.interval_rx_packets);
                let uncaptured_tx_pkts = iface_tx_pkts.saturating_sub(self.interval_tx_packets);

                self.total_bytes_in = self.total_bytes_in.saturating_add(uncaptured_rx_bytes);
                self.total_bytes_out = self.total_bytes_out.saturating_add(uncaptured_tx_bytes);
                self.total_packets_in = self.total_packets_in.saturating_add(uncaptured_rx_pkts);
                self.total_packets_out = self.total_packets_out.saturating_add(uncaptured_tx_pkts);
            }

            if iface_rx > 0 || iface_tx > 0 {
                (bytes_to_kbps(iface_rx), bytes_to_kbps(iface_tx))
            } else {
                (
                    bytes_to_kbps(self.interval_rx_bytes),
                    bytes_to_kbps(self.interval_tx_bytes),
                )
            }
        } else {
            (
                bytes_to_kbps(self.interval_rx_bytes),
                bytes_to_kbps(self.interval_tx_bytes),
            )
        };

        self.interval_rx_bytes = 0;
        self.interval_tx_bytes = 0;
        self.interval_rx_packets = 0;
        self.interval_tx_packets = 0;

        if self.rx_history_kbps.len() >= HISTORY_LEN {
            self.rx_history_kbps.pop_front();
        }
        self.rx_history_kbps.push_back(rx_kbps);

        if self.tx_history_kbps.len() >= HISTORY_LEN {
            self.tx_history_kbps.pop_front();
        }
        self.tx_history_kbps.push_back(tx_kbps);
    }

    pub fn update_mcp_status(&mut self, status: McpStatus) {
        let prev_state = self.mcp_status.state;
        let new_state = status.state;
        let endpoint = status.endpoint_url.clone();
        let last_err = status.last_error.clone();
        self.mcp_status = status;

        if prev_state != new_state {
            match new_state {
                McpServerState::Listening => {
                    self.log_activity(
                        Severity::Info,
                        "MCP",
                        format!(
                            "Local MCP server listening at {} (actions={}, auth={})",
                            endpoint,
                            if self.mcp_status.allow_triage_actions {
                                "on"
                            } else {
                                "read-only"
                            },
                            if self.mcp_status.auth_required {
                                "bearer"
                            } else {
                                "localhost"
                            }
                        ),
                    );
                }
                McpServerState::Error => {
                    let err = last_err.as_deref().unwrap_or("unknown bind error");
                    self.log_activity(
                        Severity::Medium,
                        "MCP",
                        format!("Local MCP server error on {}: {}", endpoint, err),
                    );
                }
                McpServerState::Disabled => {
                    if prev_state == McpServerState::Listening {
                        self.log_activity(Severity::Info, "MCP", "Local MCP server stopped");
                    }
                }
            }
        }
    }

    pub fn log_mcp_activity(&mut self, severity: Severity, message: impl Into<String>) {
        self.log_activity(severity, "MCP", message);
    }

    pub fn handle_user_action(
        &mut self,
        action: UserAction,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) -> String {
        match action {
            UserAction::VerifyQueueItem(id) => self.action_verify_queue_item(id),
            UserAction::FlagThreatQueueItem(id) => self.action_flag_threat_queue_item(id),
            UserAction::DismissQueueItem(id) => self.action_dismiss_queue_item(id),
            UserAction::RevertQueueItem(id) => self.action_revert_queue_item(id),
            UserAction::ReassessQueueItem(id) => self.action_reassess_queue_item(id, ai_tx),
            UserAction::ToggleEndpointVerify(ip) => self.action_toggle_endpoint_verify(ip),
            UserAction::ToggleEndpointFlag(ip) => self.action_toggle_endpoint_flag(ip),
            UserAction::RevertEndpointMarking(ip) => self.action_revert_endpoint_marking(ip),
            UserAction::PromoteStreamEventToQueue(event_id) => {
                self.action_promote_stream_event(event_id, ai_tx)
            }
            UserAction::ExportSnapshot => self.action_export_snapshot(),
            UserAction::ExportList(target) => self.action_export_list(target),
            UserAction::ExportItem(target) => self.action_export_item(target),
            UserAction::ClearDismissed => self.action_clear_dismissed(),
        }
    }

    pub fn snapshot(&self) -> AppSnapshot {
        let mut queue: Vec<QueueItem> = self.queue.values().cloned().collect();
        queue.sort_by(|a, b| {
            b.verdict
                .severity_rank()
                .cmp(&a.verdict.severity_rank())
                .then_with(|| b.risk_score.cmp(&a.risk_score))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| b.id.cmp(&a.id))
        });

        let mut origins: Vec<EndpointRecord> = self.origins.values().cloned().collect();
        origins.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });

        let mut destinations: Vec<EndpointRecord> = self.destinations.values().cloned().collect();
        destinations.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });

        let counts = self.compute_verdict_counts();
        let dns_cache: HashMap<IpAddr, Vec<String>> = self
            .dns_cache
            .iter()
            .map(|(ip, hosts)| (*ip, hosts.iter().cloned().collect()))
            .collect();
        let mut system_dns_servers: Vec<IpAddr> = self.system_dns_servers.iter().copied().collect();
        system_dns_servers.sort();
        let allowlisted_ips: Vec<IpAddr> = self.persisted.allowlisted_ips.iter().copied().collect();
        let allowlisted_pairs: Vec<(IpAddr, String)> =
            self.persisted.allowlisted_pairs.iter().cloned().collect();
        let flagged_threat_ips: Vec<IpAddr> =
            self.persisted.flagged_threat_ips.iter().copied().collect();

        AppSnapshot {
            started_at: self.started_at,
            capture_mode: self.capture_mode,
            capture_mode_reason: self.capture_mode_reason.clone(),
            is_admin: self.is_admin,
            local_ips: self.local_ips.clone(),
            interfaces: self.interfaces.clone(),
            ai_status: self.ai_status.clone(),
            mcp_status: self.mcp_status.clone(),
            total_packets_in: self.total_packets_in,
            total_packets_out: self.total_packets_out,
            total_bytes_in: self.total_bytes_in,
            total_bytes_out: self.total_bytes_out,
            total_errors: self.total_errors,
            rx_history_kbps: self.rx_history_kbps.iter().copied().collect(),
            tx_history_kbps: self.tx_history_kbps.iter().copied().collect(),
            protocol_counts: self.protocol_counts.clone(),
            error_counts_by_kind: self.error_counts_by_kind.clone(),
            queue,
            origins,
            destinations,
            errors: self.errors.iter().cloned().collect(),
            live_stream: self.live_stream.iter().cloned().collect(),
            activity_log: self.activity_log.iter().cloned().collect(),
            verdict_counts: counts,
            dns_cache,
            system_dns_servers,
            allowlisted_ips,
            allowlisted_pairs,
            flagged_threat_ips,
        }
    }

    /// Build a concise, bounded plain-text telemetry digest (~400-750 tokens typical)
    /// for grounding interactive local LLM analyst chat within a 4096-token context window.
    pub fn build_chat_telemetry_context(&self, focused_summary: Option<&str>) -> String {
        use std::fmt::Write as _;

        let mut out = String::with_capacity(2560);
        let counts = self.compute_verdict_counts();
        let latest_rx_kbps = self.rx_history_kbps.back().copied().unwrap_or(0);
        let latest_tx_kbps = self.tx_history_kbps.back().copied().unwrap_or(0);

        let local_ips_str = if self.local_ips.is_empty() {
            "none".to_string()
        } else {
            let shown: Vec<String> = self
                .local_ips
                .iter()
                .take(4)
                .map(|ip| ip.to_string())
                .collect();
            if self.local_ips.len() > 4 {
                format!("{}+{}", shown.join(","), self.local_ips.len() - 4)
            } else {
                shown.join(",")
            }
        };

        let active_queue_count = self
            .queue
            .values()
            .filter(|i| i.verdict != TrustVerdict::Dismissed)
            .count();

        let elapsed_secs = Utc::now()
            .signed_duration_since(self.started_at)
            .num_seconds()
            .max(0);
        let _ = writeln!(
            out,
            "Session started: {} (up {})",
            self.started_at.format("%Y-%m-%d %H:%M:%S UTC"),
            format_duration_compact(elapsed_secs),
        );
        let _ = writeln!(
            out,
            "SUMMARY: mode={} | local={} | rx={} ({} pkts, {} KB/s) | tx={} ({} pkts, {} KB/s)",
            self.capture_mode,
            local_ips_str,
            format_bytes_compact(self.total_bytes_in),
            self.total_packets_in,
            latest_rx_kbps,
            format_bytes_compact(self.total_bytes_out),
            self.total_packets_out,
            latest_tx_kbps,
        );
        let _ = writeln!(
            out,
            "COUNTS: origins={} destinations={} errors={} queue_active={} (threat={} suspicious={} unverified={} pending_ai={} verified={} dismissed={}) stream={} activity={}",
            self.origins.len(),
            self.destinations.len(),
            self.total_errors,
            active_queue_count,
            counts.threat,
            counts.suspicious,
            counts.unverified,
            counts.pending_ai,
            counts.verified,
            counts.dismissed,
            self.live_stream.len(),
            self.activity_log.len(),
        );

        // Interfaces summary (top 4 by traffic/errors).
        let mut ifaces: Vec<&InterfaceMetrics> = self.interfaces.iter().collect();
        ifaces.sort_by(|a, b| {
            (b.rx_bytes_per_sec.saturating_add(b.tx_bytes_per_sec))
                .cmp(&a.rx_bytes_per_sec.saturating_add(a.tx_bytes_per_sec))
                .then_with(|| {
                    (b.in_errors
                        .saturating_add(b.out_errors)
                        .saturating_add(b.in_discards)
                        .saturating_add(b.out_discards))
                    .cmp(
                        &a.in_errors
                            .saturating_add(a.out_errors)
                            .saturating_add(a.in_discards)
                            .saturating_add(a.out_discards),
                    )
                })
                .then_with(|| a.name.cmp(&b.name))
        });
        let ifaces_summary = if ifaces.is_empty() {
            "none".to_string()
        } else {
            let shown: Vec<String> = ifaces
                .iter()
                .take(4)
                .map(|m| {
                    format!(
                        "{} rx={}KB/s tx={}KB/s err={}/{} disc={}/{}",
                        truncate_single_line(&m.name, 20),
                        bytes_to_kbps(m.rx_bytes_per_sec),
                        bytes_to_kbps(m.tx_bytes_per_sec),
                        m.in_errors,
                        m.out_errors,
                        m.in_discards,
                        m.out_discards,
                    )
                })
                .collect();
            if ifaces.len() > 4 {
                format!("{}; +{} more", shown.join("; "), ifaces.len() - 4)
            } else {
                shown.join("; ")
            }
        };
        let _ = writeln!(out, "INTERFACES: {}", ifaces_summary);

        // Protocols summary (top 8 by packet count).
        let mut proto_counts: Vec<(String, u64)> = self
            .protocol_counts
            .iter()
            .filter(|(_, &c)| c > 0)
            .map(|(p, &c)| (p.to_string(), c))
            .collect();
        proto_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let protos_summary = if proto_counts.is_empty() {
            "none".to_string()
        } else {
            let shown: Vec<String> = proto_counts
                .iter()
                .take(8)
                .map(|(p, c)| format!("{}={}", p, c))
                .collect();
            if proto_counts.len() > 8 {
                format!("{}, +{} more", shown.join(", "), proto_counts.len() - 8)
            } else {
                shown.join(", ")
            }
        };
        let _ = writeln!(out, "PROTOCOLS: {}", protos_summary);

        if let Some(focused) = focused_summary.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = writeln!(
                out,
                "\nATTACHED / FOCUSED ITEM:\n{}",
                truncate_single_line(focused, 600)
            );
        }

        // Top 12 active Queue items sorted by severity & risk.
        let mut active_queue: Vec<&QueueItem> = self
            .queue
            .values()
            .filter(|item| item.verdict != TrustVerdict::Dismissed)
            .collect();
        active_queue.sort_by(|a, b| {
            b.verdict
                .severity_rank()
                .cmp(&a.verdict.severity_rank())
                .then_with(|| b.risk_score.cmp(&a.risk_score))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| b.id.cmp(&a.id))
        });

        out.push_str("\nTOP QUEUE (active, max 12):\n");
        if active_queue.is_empty() {
            out.push_str("- (none)\n");
        } else {
            for item in active_queue.into_iter().take(12) {
                let origin = format_endpoint(
                    item.origin_ip,
                    (item.origin_port != 0).then_some(item.origin_port),
                );
                let dest = format_endpoint(
                    item.destination_ip,
                    (item.destination_port != 0).then_some(item.destination_port),
                );
                let host_part = item
                    .hostname
                    .as_deref()
                    .map(|h| format!(" ({})", truncate_single_line(h, 30)))
                    .unwrap_or_default();
                let proc_name = item
                    .process
                    .as_ref()
                    .map(|p| p.name.as_str())
                    .unwrap_or(item.key.process_name.as_str());
                let detail_part = if let Some(ref ai) = item.ai_assessment {
                    format!(
                        "AI {}: {}",
                        truncate_single_line(&ai.category, 24),
                        truncate_single_line(&ai.summary, 64)
                    )
                } else if !item.heuristic_reasons.is_empty() {
                    let joined = item
                        .heuristic_reasons
                        .iter()
                        .take(2)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ");
                    format!("Heur: {}", truncate_single_line(&joined, 64))
                } else {
                    String::new()
                };

                let _ = write!(
                    out,
                    "- #{} [{} r={}] {} {} {}->{}{} proc={} errs={}",
                    item.id,
                    item.verdict.label(),
                    item.risk_score,
                    item.direction,
                    item.protocol,
                    origin,
                    dest,
                    host_part,
                    truncate_single_line(proc_name, 22),
                    item.related_errors,
                );
                if !detail_part.is_empty() {
                    let _ = write!(out, " | {}", detail_part);
                }
                out.push('\n');
            }
        }

        // Top 10 Destinations sorted by risk & bytes (with flow count tie-break for CONN+MIB).
        let mut dests: Vec<&EndpointRecord> = self.destinations.values().collect();
        dests.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
                .then_with(|| b.flow_count.cmp(&a.flow_count))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });

        out.push_str("\nTOP DESTINATIONS (max 10):\n");
        if dests.is_empty() {
            out.push_str("- (none)\n");
        } else {
            for ep in dests.into_iter().take(10) {
                let host_part = ep
                    .primary_hostname()
                    .map(|h| format!(" ({})", truncate_single_line(h, 28)))
                    .unwrap_or_default();
                let ports_str = format_u16_set_compact(&ep.ports_seen, 3);
                let procs_str = format_str_set_compact(&ep.processes, 2, 18);
                let err_part = if ep.error_count > 0 {
                    format!(" errs={}", ep.error_count)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "- {}{} [{}] {} r={} {} ports={} proc={}{}",
                    ep.ip,
                    host_part,
                    ep.scope,
                    ep.verdict.label(),
                    ep.risk_score,
                    format_bytes_compact(ep.total_bytes()),
                    ports_str,
                    procs_str,
                    err_part,
                );
            }
        }

        // Top 8 Origins sorted by bytes & flows.
        let mut origins: Vec<&EndpointRecord> = self.origins.values().collect();
        origins.sort_by(|a, b| {
            b.total_bytes()
                .cmp(&a.total_bytes())
                .then_with(|| b.flow_count.cmp(&a.flow_count))
                .then_with(|| b.risk_score.cmp(&a.risk_score))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        });

        out.push_str("\nTOP ORIGINS (max 8):\n");
        if origins.is_empty() {
            out.push_str("- (none)\n");
        } else {
            for ep in origins.into_iter().take(8) {
                let host_part = ep
                    .primary_hostname()
                    .map(|h| format!(" ({})", truncate_single_line(h, 26)))
                    .unwrap_or_default();
                let procs_str = format_str_set_compact(&ep.processes, 2, 18);
                let _ = writeln!(
                    out,
                    "- {}{} [{}] proc={} {} flows={} errs={}",
                    ep.ip,
                    host_part,
                    ep.scope,
                    procs_str,
                    format_bytes_compact(ep.total_bytes()),
                    ep.flow_count,
                    ep.error_count,
                );
            }
        }

        // Error counts by kind + Top 8 recent errors.
        let mut kind_counts: Vec<(String, u64)> = self
            .error_counts_by_kind
            .iter()
            .map(|(k, &v)| (k.to_string(), v))
            .collect();
        kind_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let kinds_summary = if kind_counts.is_empty() {
            "none".to_string()
        } else {
            let shown: Vec<String> = kind_counts
                .iter()
                .take(8)
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            if kind_counts.len() > 8 {
                format!("{}, +{} more", shown.join(", "), kind_counts.len() - 8)
            } else {
                shown.join(", ")
            }
        };

        let _ = writeln!(out, "\nERRORS QUEUE / RECENT ERRORS (kinds: {}):", kinds_summary);
        if self.errors.is_empty() {
            out.push_str("- (none)\n");
        } else {
            // Compute grouped counts by (kind, detail_prefix) across ALL stored errors so
            // repeated MIB errors never hide ICMP/DNS/TCP/HTTP errors.
            let mut pattern_counts: HashMap<(ErrorKind, String), usize> = HashMap::new();
            let mut distinct_kinds: HashSet<ErrorKind> = HashSet::new();
            for err in &self.errors {
                distinct_kinds.insert(err.kind);
                let prefix = truncate_single_line(&err.detail, 40);
                *pattern_counts.entry((err.kind, prefix)).or_insert(0) += 1;
            }

            let mut grouped_list: Vec<(ErrorKind, String, usize)> = pattern_counts
                .iter()
                .map(|((k, p), &c)| (*k, p.clone(), c))
                .collect();
            grouped_list.sort_by(|a, b| {
                b.2.cmp(&a.2)
                    .then_with(|| a.0.to_string().cmp(&b.0.to_string()))
                    .then_with(|| a.1.cmp(&b.1))
            });

            // Two-pass top-6 grouped summary ensuring every distinct kind gets represented first.
            let mut top_groups: Vec<usize> = Vec::new();
            let mut grp_kinds: HashSet<ErrorKind> = HashSet::new();
            let mut grp_used = vec![false; grouped_list.len()];
            for (i, (k, _, _)) in grouped_list.iter().enumerate() {
                if top_groups.len() >= 6 {
                    break;
                }
                if grp_kinds.insert(*k) {
                    top_groups.push(i);
                    grp_used[i] = true;
                }
            }
            for i in 0..grouped_list.len() {
                if top_groups.len() >= 6 {
                    break;
                }
                if !grp_used[i] {
                    top_groups.push(i);
                    grp_used[i] = true;
                }
            }
            top_groups.sort_by(|&a, &b| grouped_list[b].2.cmp(&grouped_list[a].2));
            let groups_str: Vec<String> = top_groups
                .into_iter()
                .map(|i| {
                    let (k, ref p, c) = grouped_list[i];
                    format!("{} x{} ({})", k, c, truncate_single_line(p, 28))
                })
                .collect();
            if !groups_str.is_empty() {
                let _ = writeln!(out, "GROUPS: {}", groups_str.join("; "));
            }

            // Select representative error samples:
            // Pass 1: at least 1 most-recent sample of EVERY distinct ErrorKind present.
            // Pass 2: 1 sample of each distinct (ErrorKind, detail_prefix) not yet shown.
            // Pass 3: fill remaining slots up to target cap with most-recent unpicked errors.
            let cap = 8usize.max(distinct_kinds.len());
            let mut selected_indices: Vec<usize> = Vec::with_capacity(cap.min(self.errors.len()));
            let mut picked = vec![false; self.errors.len()];
            let mut seen_kinds: HashSet<ErrorKind> = HashSet::new();
            let mut seen_patterns: HashSet<(ErrorKind, String)> = HashSet::new();

            for (idx, err) in self.errors.iter().enumerate() {
                if selected_indices.len() >= cap {
                    break;
                }
                if seen_kinds.insert(err.kind) {
                    selected_indices.push(idx);
                    picked[idx] = true;
                    seen_patterns.insert((err.kind, truncate_single_line(&err.detail, 40)));
                }
            }
            for (idx, err) in self.errors.iter().enumerate() {
                if selected_indices.len() >= cap {
                    break;
                }
                if !picked[idx]
                    && seen_patterns.insert((err.kind, truncate_single_line(&err.detail, 40)))
                {
                    selected_indices.push(idx);
                    picked[idx] = true;
                }
            }
            for idx in 0..self.errors.len() {
                if selected_indices.len() >= cap {
                    break;
                }
                if !picked[idx] {
                    selected_indices.push(idx);
                    picked[idx] = true;
                }
            }

            let mut annotated_patterns: HashSet<(ErrorKind, String)> = HashSet::new();
            for idx in selected_indices {
                let err = &self.errors[idx];
                let endpoints = match (err.src_ip, err.dst_ip) {
                    (Some(s), Some(d)) => format!(
                        " {}->{}",
                        format_endpoint(s, err.src_port),
                        format_endpoint(d, err.dst_port)
                    ),
                    (Some(s), None) => format!(" {}", format_endpoint(s, err.src_port)),
                    (None, Some(d)) => format!(" ->{}", format_endpoint(d, err.dst_port)),
                    (None, None) => String::new(),
                };
                let dom_part = err
                    .domain
                    .as_deref()
                    .map(|d| format!(" dom={}", truncate_single_line(d, 30)))
                    .unwrap_or_default();
                let proc_part = err
                    .process
                    .as_ref()
                    .map(|p| format!(" proc={}", truncate_single_line(&p.name, 18)))
                    .unwrap_or_default();
                let pat_key = (err.kind, truncate_single_line(&err.detail, 40));
                let repeat_tag = match pattern_counts.get(&pat_key).copied().unwrap_or(1) {
                    n if n > 1 && annotated_patterns.insert(pat_key) => format!(" (x{})", n),
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "- [{}] {}{}{}{}{} | {}",
                    err.severity,
                    err.kind,
                    repeat_tag,
                    endpoints,
                    dom_part,
                    proc_part,
                    truncate_single_line(&err.detail, 56),
                );
            }
        }

        out
    }

    fn compute_verdict_counts(&self) -> VerdictCounts {
        let mut counts = VerdictCounts::default();
        for item in self.queue.values() {
            match item.verdict {
                TrustVerdict::VerifiedBenign => counts.verified += 1,
                TrustVerdict::PendingAi => counts.pending_ai += 1,
                TrustVerdict::Unverified => counts.unverified += 1,
                TrustVerdict::Suspicious => counts.suspicious += 1,
                TrustVerdict::Threat => counts.threat += 1,
                TrustVerdict::Dismissed => counts.dismissed += 1,
            }
        }

        // Count verified benign endpoints + verified queue resolutions without double-counting.
        let mut verified_ips: HashSet<IpAddr> = HashSet::new();
        for ep in self.origins.values().chain(self.destinations.values()) {
            if ep.verdict == TrustVerdict::VerifiedBenign && !self.local_ip_set.contains(&ep.ip) {
                verified_ips.insert(ep.ip);
            }
        }
        counts.verified = counts
            .verified
            .max(verified_ips.len())
            .max(self.verified_keys.len());
        counts
    }

    pub fn save_state(&self) -> Result<()> {
        fs::create_dir_all(&self.data_dir)
            .with_context(|| format!("Failed to create data dir {}", self.data_dir.display()))?;

        let target_path = self.data_dir.join("catalog_state.json");
        let tmp_name = format!("catalog_state.{}.tmp", std::process::id());
        let tmp_path = self.data_dir.join(tmp_name);

        let serialized = serde_json::to_string_pretty(&self.persisted)
            .context("Failed to serialize persisted catalog state")?;

        fs::write(&tmp_path, serialized.as_bytes())
            .with_context(|| format!("Failed to write temp state file {}", tmp_path.display()))?;

        if let Err(rename_err) = fs::rename(&tmp_path, &target_path) {
            // Fallback for Windows environments where destination may briefly resist replace.
            if target_path.exists() {
                let _ = fs::remove_file(&target_path);
                fs::rename(&tmp_path, &target_path).with_context(|| {
                    format!(
                        "Failed to atomically replace {} (initial err: {})",
                        target_path.display(),
                        rename_err
                    )
                })?;
            } else {
                return Err(rename_err).with_context(|| {
                    format!("Failed to rename temp state to {}", target_path.display())
                });
            }
        }

        Ok(())
    }

    // --- Internal ingestion & triage helpers ---

    fn ingest_traffic(
        &mut self,
        mut ev: TrafficEvent,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) {
        if ev.id == 0 {
            self.next_event_id = self.next_event_id.saturating_add(1);
            ev.id = self.next_event_id;
        } else {
            self.next_event_id = self.next_event_id.max(ev.id);
        }

        let (remote_ip, remote_port, local_port) = extract_remote_and_local(&ev, &self.local_ip_set);

        // Populate or leverage DNS/SNI cache for the remote IP.
        if let Some(ref raw_host) = ev.hostname {
            if let Some(clean) = clean_hostname(raw_host) {
                self.record_dns_cache_only(remote_ip, clean.clone());
                ev.hostname = Some(clean);
            }
        } else if let Some(cached) = self
            .dns_cache
            .get(&remote_ip)
            .and_then(|set| set.iter().next())
            .cloned()
        {
            ev.hostname = Some(cached);
        }

        // Update global throughput counters.
        let pkt_count = ev.packets.max(1);
        match ev.direction {
            Direction::Inbound | Direction::Unknown => {
                self.total_packets_in = self.total_packets_in.saturating_add(ev.packets);
                self.total_bytes_in = self.total_bytes_in.saturating_add(ev.bytes);
                self.interval_rx_bytes = self.interval_rx_bytes.saturating_add(ev.bytes);
                self.interval_rx_packets = self.interval_rx_packets.saturating_add(ev.packets);
            }
            Direction::Outbound | Direction::Local => {
                self.total_packets_out = self.total_packets_out.saturating_add(ev.packets);
                self.total_bytes_out = self.total_bytes_out.saturating_add(ev.bytes);
                self.interval_tx_bytes = self.interval_tx_bytes.saturating_add(ev.bytes);
                self.interval_tx_packets = self.interval_tx_packets.saturating_add(ev.packets);
            }
        }
        *self.protocol_counts.entry(ev.protocol).or_insert(0) += pkt_count;

        // Track distinct target ports per remote IP for port-scan fan-out detection.
        let should_track_port_fanout = match ev.direction {
            Direction::Outbound => ev.dst_port != 0,
            Direction::Inbound => {
                let is_reply = ev.dst_port >= 49152
                    && ev.src_port < 49152
                    && ev
                        .tcp_flags
                        .as_deref()
                        .map(|f| f.trim().to_ascii_uppercase() != "SYN")
                        .unwrap_or(true);
                !is_reply && ev.dst_port != 0
            }
            Direction::Local | Direction::Unknown => false,
        };
        if should_track_port_fanout {
            let ports = self.distinct_ports_by_remote.entry(remote_ip).or_default();
            if ports.len() < 64 {
                ports.insert(ev.dst_port);
            }
        }

        // Update Origin and Destination endpoint catalogs.
        self.upsert_endpoint(true, &ev, remote_ip);
        self.upsert_endpoint(false, &ev, remote_ip);

        // Push to bounded Live Stream.
        let max_live_stream = self.max_live_stream();
        push_bounded(&mut self.live_stream, ev.clone(), max_live_stream);

        // Evaluate Stage-1 heuristics & update Triage Queue.
        let process_name = ev
            .process
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let key = QueueKey {
            remote_ip,
            remote_port,
            protocol: ev.protocol,
            direction: ev.direction,
            process_name: process_name.clone(),
        };

        let related_errors = self.errors_by_ip.get(&remote_ip).copied().unwrap_or(0);
        let distinct_ports_contacted = self
            .distinct_ports_by_remote
            .get(&remote_ip)
            .map(|s| s.len())
            .unwrap_or(1)
            .max(1);
        let is_allowlisted = self.is_allowlisted(remote_ip, &process_name)
            || self.is_trusted_system_dns(remote_ip, remote_port, related_errors)
            || self.is_trusted_process(
                ev.process.as_ref().map(|p| p.name.as_str()),
                remote_ip,
                related_errors,
            );
        let is_user_flagged_threat = self.persisted.flagged_threat_ips.contains(&remote_ip);
        let ai_available = self.is_ai_available(ai_tx);

        let eval = evaluate_traffic(&HeuristicInput {
            direction: ev.direction,
            protocol: ev.protocol,
            remote_ip,
            remote_port,
            local_port,
            hostname: ev.hostname.as_deref(),
            process: ev.process.as_ref(),
            tcp_flags: ev.tcp_flags.as_deref(),
            note: ev.note.as_deref(),
            related_errors,
            distinct_ports_contacted,
            is_allowlisted,
            is_user_flagged_threat,
            queue_threshold: self.config.queue_threshold,
            ai_enabled: ai_available,
        });

        // If already present in queue, deduplicate & merge counters / escalate if risk jumped.
        if let Some(existing) = self.queue.get_mut(&key) {
            existing.last_seen = ev.timestamp;
            existing.packets = existing.packets.saturating_add(ev.packets);
            existing.bytes = existing.bytes.saturating_add(ev.bytes);
            existing.related_errors = existing.related_errors.max(related_errors);
            if existing.hostname.is_none() {
                existing.hostname = ev.hostname.clone();
            }
            if existing.process.is_none() {
                existing.process = ev.process.clone();
            }

            let prev_score = existing.heuristic_score;
            let mut should_resubmit_ai = false;
            if eval.score > prev_score {
                existing.heuristic_score = eval.score;
                existing.heuristic_reasons = eval.reasons.clone();
                if !existing.user_verified && existing.verdict != TrustVerdict::VerifiedBenign {
                    existing.risk_score = existing.risk_score.max(eval.score);
                }

                if eval.score >= prev_score.saturating_add(15)
                    && !matches!(
                        existing.verdict,
                        TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign
                    )
                {
                    if ai_available {
                        existing.verdict = TrustVerdict::PendingAi;
                        should_resubmit_ai = true;
                    } else if eval.score >= 75 {
                        existing.verdict = TrustVerdict::Threat;
                    } else if eval.score >= 45 && existing.verdict != TrustVerdict::Threat {
                        existing.verdict = TrustVerdict::Suspicious;
                    }
                }
            }

            let snapshot_item = existing.clone();
            if should_resubmit_ai {
                if let Some(tx) = ai_tx {
                    let req = self.build_ai_request(&snapshot_item, false);
                    let _ = tx.try_send(req);
                }
            }

            if snapshot_item.verdict != TrustVerdict::Dismissed {
                let (ip_v, ip_r) = self.highest_severity_for_ip(
                    remote_ip,
                    snapshot_item.verdict,
                    snapshot_item.risk_score,
                );
                self.update_endpoint_verdict(remote_ip, ip_v, ip_r, None, None, false, false);
            }
            return;
        }

        // Not currently in active queue.
        if eval.should_queue {
            // Skip re-queuing flows already autonomously verified benign unless heuristic score jumped sharply.
            if self.verified_keys.contains(&key) && eval.score < 40 && !is_user_flagged_threat {
                return;
            }
            self.verified_keys.remove(&key);

            self.next_queue_id = self.next_queue_id.saturating_add(1);
            let queue_id = self.next_queue_id;
            let item = QueueItem {
                id: queue_id,
                key: key.clone(),
                origin_ip: ev.src_ip,
                origin_port: ev.src_port,
                destination_ip: ev.dst_ip,
                destination_port: ev.dst_port,
                direction: ev.direction,
                protocol: ev.protocol,
                hostname: ev.hostname.clone(),
                remote_scope: classify_ip_scope(remote_ip),
                process: ev.process.clone(),
                first_seen: ev.timestamp,
                last_seen: ev.timestamp,
                packets: ev.packets,
                bytes: ev.bytes,
                related_errors,
                heuristic_score: eval.score,
                heuristic_reasons: eval.reasons.clone(),
                verdict: eval.initial_verdict,
                risk_score: eval.score,
                ai_assessment: None,
                user_note: None,
                prior_verdict: None,
                prior_risk_score: None,
                user_flagged: is_user_flagged_threat,
                user_verified: false,
            };

            let req_opt = if eval.should_ai_assess {
                Some(self.build_ai_request(&item, false))
            } else {
                None
            };

            self.queue.insert(key, item);

            let (ip_v, ip_r) =
                self.highest_severity_for_ip(remote_ip, eval.initial_verdict, eval.score);
            self.update_endpoint_verdict(remote_ip, ip_v, ip_r, None, None, false, false);

            let sev = if eval.score >= 75 {
                Severity::High
            } else if eval.score >= 40 {
                Severity::Medium
            } else {
                Severity::Info
            };
            self.log_activity(
                sev,
                "QUEUE",
                format!(
                    "Queued #{}: {}:{} ({}, score {})",
                    queue_id, remote_ip, remote_port, process_name, eval.score
                ),
            );

            if eval.score >= 75 {
                self.append_audit_record(
                    "threat_queued",
                    serde_json::json!({
                        "queue_id": queue_id,
                        "remote_ip": remote_ip,
                        "remote_port": remote_port,
                        "protocol": ev.protocol,
                        "process": process_name,
                        "heuristic_score": eval.score,
                        "reasons": eval.reasons,
                    }),
                );
            }

            if let (Some(tx), Some(req)) = (ai_tx, req_opt) {
                let _ = tx.try_send(req);
            }
        } else if eval.initial_verdict == TrustVerdict::VerifiedBenign {
            self.update_endpoint_verdict(
                remote_ip,
                TrustVerdict::VerifiedBenign,
                0,
                None,
                None,
                is_allowlisted,
                is_allowlisted,
            );
        }
    }

    fn ingest_error(
        &mut self,
        mut err: NetworkError,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) {
        if err.id == 0 {
            self.next_error_id = self.next_error_id.saturating_add(1);
            err.id = self.next_error_id;
        } else {
            self.next_error_id = self.next_error_id.max(err.id);
        }

        if is_ptr_nxdomain_error(&err) {
            err.severity = Severity::Info;
        }

        self.total_errors = self.total_errors.saturating_add(1);
        *self.error_counts_by_kind.entry(err.kind).or_insert(0) += 1;

        let max_errors = self.max_errors();
        push_bounded(&mut self.errors, err.clone(), max_errors);

        // Routine reverse-DNS PTR NXDOMAINs (.in-addr.arpa / .ip6.arpa) are normal on cloud/CDN
        // IPs without PTR records and must not trigger threat error-burst escalation.
        if is_ptr_nxdomain_error(&err) {
            return;
        }

        // Identify correlated remote IP(s).
        let mut correlated_ips: Vec<IpAddr> = Vec::new();
        for candidate in [err.dst_ip, err.src_ip].into_iter().flatten() {
            if !self.local_ip_set.contains(&candidate)
                && classify_ip_scope(candidate) != IpScope::Loopback
                && !correlated_ips.contains(&candidate)
            {
                correlated_ips.push(candidate);
            }
        }

        let sample_str = if let Some(ref dom) = err.domain {
            format!("{} ({}: {})", err.kind, dom, err.detail)
        } else {
            format!("{} ({})", err.kind, err.detail)
        };

        for ip in correlated_ips {
            let count = {
                let entry = self.errors_by_ip.entry(ip).or_insert(0);
                *entry = entry.saturating_add(1);
                *entry
            };

            let samples = self.error_samples_by_ip.entry(ip).or_default();
            if samples.len() >= MAX_ERROR_SAMPLES_PER_IP {
                samples.pop_back();
            }
            samples.push_front(sample_str.clone());

            if let Some(ep) = self.origins.get_mut(&ip) {
                ep.error_count = ep.error_count.saturating_add(1);
                ep.last_seen = err.timestamp;
            }
            if let Some(ep) = self.destinations.get_mut(&ip) {
                ep.error_count = ep.error_count.saturating_add(1);
                ep.last_seen = err.timestamp;
            }

            // Propagate error count to matching active queue items.
            let matching_keys: Vec<QueueKey> = self
                .queue
                .keys()
                .filter(|k| k.remote_ip == ip)
                .cloned()
                .collect();

            let is_high_signal_err = matches!(
                err.kind,
                ErrorKind::PortScanDetected | ErrorKind::TcpFlagAnomaly
            );
            let ai_available = self.is_ai_available(ai_tx);

            if !matching_keys.is_empty() {
                let distinct_ports = self
                    .distinct_ports_by_remote
                    .get(&ip)
                    .map(|s| s.len())
                    .unwrap_or(1)
                    .max(1);
                let is_flagged = self.persisted.flagged_threat_ips.contains(&ip);
                let queue_threshold = self.config.queue_threshold;

                for key in matching_keys {
                    let is_allowlisted = self.is_allowlisted(ip, &key.process_name);
                    let mut ai_submit_item: Option<QueueItem> = None;

                    {
                        let Some(existing) = self.queue.get_mut(&key) else {
                            continue;
                        };
                        existing.related_errors = existing.related_errors.saturating_add(1);
                        existing.last_seen = err.timestamp;

                        if count == 3 || count == 10 || is_high_signal_err {
                            let note_override = if is_high_signal_err {
                                Some(err.detail.as_str())
                            } else {
                                None
                            };
                            let local_port = match existing.direction {
                                Direction::Inbound => existing.destination_port,
                                _ => existing.origin_port,
                            };
                            let eval = evaluate_traffic(&HeuristicInput {
                                direction: existing.direction,
                                protocol: existing.protocol,
                                remote_ip: ip,
                                remote_port: key.remote_port,
                                local_port,
                                hostname: existing.hostname.as_deref(),
                                process: existing.process.as_ref(),
                                tcp_flags: None,
                                note: note_override,
                                related_errors: existing.related_errors,
                                distinct_ports_contacted: distinct_ports,
                                is_allowlisted,
                                is_user_flagged_threat: is_flagged,
                                queue_threshold,
                                ai_enabled: ai_available,
                            });
                            let prev = existing.heuristic_score;
                            if eval.score > prev {
                                existing.heuristic_score = eval.score;
                                existing.heuristic_reasons = eval.reasons;
                                existing.risk_score = existing.risk_score.max(eval.score);
                                if eval.score >= prev.saturating_add(15)
                                    && !matches!(
                                        existing.verdict,
                                        TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign
                                    )
                                {
                                    if ai_available {
                                        existing.verdict = TrustVerdict::PendingAi;
                                        ai_submit_item = Some(existing.clone());
                                    } else if eval.score >= 75 {
                                        existing.verdict = TrustVerdict::Threat;
                                    } else if eval.score >= 45
                                        && existing.verdict != TrustVerdict::Threat
                                    {
                                        existing.verdict = TrustVerdict::Suspicious;
                                    }
                                }
                            }
                        }
                    }

                    if let (Some(tx), Some(snapshot_item)) = (ai_tx, ai_submit_item) {
                        let req = self.build_ai_request(&snapshot_item, false);
                        let _ = tx.try_send(req);
                    }
                }
            } else if is_high_signal_err || count == 3 {
                // Escalate an error burst or scan directly into the Triage Queue even if no flow was queued yet.
                self.promote_error_to_queue(&err, ip, count, ai_tx);
            }
        }

        if err.severity >= Severity::Medium {
            self.log_activity(
                err.severity,
                "ERROR",
                format!("{}: {}", err.kind, err.detail),
            );
            self.append_audit_record(
                "error",
                serde_json::json!({
                    "error_id": err.id,
                    "severity": err.severity,
                    "kind": err.kind,
                    "src_ip": err.src_ip,
                    "dst_ip": err.dst_ip,
                    "domain": err.domain,
                    "detail": err.detail,
                }),
            );
        }
    }

    fn promote_error_to_queue(
        &mut self,
        err: &NetworkError,
        remote_ip: IpAddr,
        related_errors: u64,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) {
        let process_name = err
            .process
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "unknown".to_string());
        if self.is_allowlisted(remote_ip, &process_name) {
            return;
        }

        let is_inbound = err.src_ip == Some(remote_ip);
        let direction = if is_inbound {
            Direction::Inbound
        } else {
            Direction::Outbound
        };
        let protocol = match err.kind {
            ErrorKind::DnsNxdomain
            | ErrorKind::DnsServfail
            | ErrorKind::DnsRefused
            | ErrorKind::DnsFormatError => Protocol::Dns,
            ErrorKind::IcmpUnreachable
            | ErrorKind::IcmpTimeExceeded
            | ErrorKind::IcmpParamProblem => Protocol::Icmp,
            ErrorKind::HttpClientError | ErrorKind::HttpServerError => Protocol::Http,
            _ => Protocol::Tcp,
        };
        let remote_port = if is_inbound {
            err.src_port.or(err.dst_port).unwrap_or(0)
        } else {
            err.dst_port.unwrap_or(match protocol {
                Protocol::Dns => 53,
                Protocol::Http => 80,
                _ => 0,
            })
        };
        let local_port = if is_inbound {
            err.dst_port.unwrap_or(0)
        } else {
            err.src_port.unwrap_or(0)
        };

        let key = QueueKey {
            remote_ip,
            remote_port,
            protocol,
            direction,
            process_name: process_name.clone(),
        };
        if self.queue.contains_key(&key) {
            return;
        }

        let distinct_ports = self
            .distinct_ports_by_remote
            .get(&remote_ip)
            .map(|s| s.len())
            .unwrap_or(1)
            .max(1);
        let hostname = err.domain.clone().or_else(|| {
            self.dns_cache
                .get(&remote_ip)
                .and_then(|s| s.iter().next())
                .cloned()
        });
        let ai_available = self.is_ai_available(ai_tx);
        let is_allowlisted = self.is_trusted_system_dns(remote_ip, remote_port, 0)
            && err.kind != ErrorKind::PortScanDetected
            && err.kind != ErrorKind::TcpFlagAnomaly
            && related_errors < 10;
        let eval = evaluate_traffic(&HeuristicInput {
            direction,
            protocol,
            remote_ip,
            remote_port,
            local_port,
            hostname: hostname.as_deref(),
            process: err.process.as_ref(),
            tcp_flags: None,
            note: Some(&err.detail),
            related_errors,
            distinct_ports_contacted: distinct_ports,
            is_allowlisted,
            is_user_flagged_threat: self.persisted.flagged_threat_ips.contains(&remote_ip),
            queue_threshold: self.config.queue_threshold,
            ai_enabled: ai_available,
        });

        if !eval.should_queue {
            return;
        }

        let local_fallback = self
            .local_ips
            .first()
            .copied()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let origin_ip = err.src_ip.unwrap_or(if is_inbound {
            remote_ip
        } else {
            local_fallback
        });
        let destination_ip = err.dst_ip.unwrap_or(if is_inbound {
            local_fallback
        } else {
            remote_ip
        });

        self.next_queue_id = self.next_queue_id.saturating_add(1);
        let queue_id = self.next_queue_id;
        let item = QueueItem {
            id: queue_id,
            key: key.clone(),
            origin_ip,
            origin_port: err.src_port.unwrap_or(0),
            destination_ip,
            destination_port: err.dst_port.unwrap_or(remote_port),
            direction,
            protocol,
            hostname,
            remote_scope: classify_ip_scope(remote_ip),
            process: err.process.clone(),
            first_seen: err.timestamp,
            last_seen: err.timestamp,
            packets: 0,
            bytes: 0,
            related_errors,
            heuristic_score: eval.score,
            heuristic_reasons: eval.reasons,
            verdict: eval.initial_verdict,
            risk_score: eval.score,
            ai_assessment: None,
            user_note: None,
            prior_verdict: None,
            prior_risk_score: None,
            user_flagged: self.persisted.flagged_threat_ips.contains(&remote_ip),
            user_verified: false,
        };

        let req_opt = if eval.should_ai_assess {
            Some(self.build_ai_request(&item, false))
        } else {
            None
        };

        self.queue.insert(key, item);
        // Ensure endpoint exists in Origins or Destinations even if no TrafficEvent preceded this error burst.
        let target_map = if is_inbound {
            &mut self.origins
        } else {
            &mut self.destinations
        };
        let ep = target_map.entry(remote_ip).or_insert_with(|| EndpointRecord {
            ip: remote_ip,
            scope: classify_ip_scope(remote_ip),
            hostnames: BTreeSet::new(),
            ports_seen: BTreeSet::new(),
            protocols: BTreeSet::new(),
            processes: BTreeSet::new(),
            process_paths: BTreeSet::new(),
            first_seen: err.timestamp,
            last_seen: err.timestamp,
            packets_in: 0,
            packets_out: 0,
            bytes_in: 0,
            bytes_out: 0,
            flow_count: 0,
            error_count: related_errors,
            verdict: eval.initial_verdict,
            risk_score: eval.score,
            ai_category: None,
            ai_summary: None,
            user_verified: false,
        });
        ep.error_count = ep.error_count.max(related_errors);
        ep.protocols.insert(protocol);
        if remote_port != 0 && ep.ports_seen.len() < MAX_PORTS_PER_ENDPOINT {
            ep.ports_seen.insert(remote_port);
        }
        if let Some(ref dom) = err.domain {
            if let Some(clean) = clean_hostname(dom) {
                if ep.hostnames.len() < MAX_HOSTNAMES_PER_ENDPOINT {
                    ep.hostnames.insert(clean);
                }
            }
        }
        if let Some(ref p) = err.process {
            if ep.processes.len() < MAX_PROCESSES_PER_ENDPOINT {
                ep.processes.insert(p.name.clone());
            }
            if let Some(ref path) = p.exe_path {
                if ep.process_paths.len() < MAX_PROCESSES_PER_ENDPOINT {
                    ep.process_paths.insert(path.clone());
                }
            }
        }

        self.update_endpoint_verdict(
            remote_ip,
            eval.initial_verdict,
            eval.score,
            None,
            None,
            false,
            false,
        );

        self.log_activity(
            Severity::Medium,
            "QUEUE",
            format!(
                "Error-escalated #{}: {}:{} ({}, {} errs, score {})",
                queue_id, remote_ip, remote_port, err.kind, related_errors, eval.score
            ),
        );

        if let (Some(tx), Some(req)) = (ai_tx, req_opt) {
            let _ = tx.try_send(req);
        }
    }

    fn ingest_dns_mapping(&mut self, ip: IpAddr, raw_domain: String) {
        let Some(domain) = clean_hostname(&raw_domain) else {
            return;
        };

        self.record_dns_cache_only(ip, domain.clone());

        // Retroactively enrich Origins & Destinations catalogs.
        if let Some(ep) = self.origins.get_mut(&ip) {
            if ep.hostnames.len() < MAX_HOSTNAMES_PER_ENDPOINT {
                ep.hostnames.insert(domain.clone());
            }
        }
        if let Some(ep) = self.destinations.get_mut(&ip) {
            if ep.hostnames.len() < MAX_HOSTNAMES_PER_ENDPOINT {
                ep.hostnames.insert(domain.clone());
            }
        }

        // Retroactively enrich active Triage Queue entries.
        for item in self.queue.values_mut() {
            if item.key.remote_ip == ip && item.hostname.is_none() {
                item.hostname = Some(domain.clone());
            }
        }

        // Retroactively enrich recent Live Stream events.
        for ev in self.live_stream.iter_mut() {
            let (remote_ip, _, _) = extract_remote_and_local(ev, &self.local_ip_set);
            if remote_ip == ip && ev.hostname.is_none() {
                ev.hostname = Some(domain.clone());
            }
        }
    }

    fn record_dns_cache_only(&mut self, ip: IpAddr, domain: String) {
        let entry = self.dns_cache.entry(ip).or_default();
        if entry.len() < MAX_HOSTNAMES_PER_ENDPOINT {
            entry.insert(domain);
        }
    }

    fn upsert_endpoint(&mut self, is_origin: bool, ev: &TrafficEvent, remote_ip: IpAddr) {
        let ip = if is_origin { ev.src_ip } else { ev.dst_ip };
        let port = if is_origin { ev.src_port } else { ev.dst_port };

        let map = if is_origin {
            &mut self.origins
        } else {
            &mut self.destinations
        };

        if !map.contains_key(&ip) && map.len() >= MAX_ENDPOINTS {
            // Evict oldest low-risk endpoint to keep memory bounded under heavy traffic.
            if let Some(evict_ip) = map
                .values()
                .filter(|ep| ep.risk_score < 20 && ep.verdict != TrustVerdict::Threat)
                .min_by_key(|ep| ep.last_seen)
                .map(|ep| ep.ip)
            {
                map.remove(&evict_ip);
            }
        }

        let scope = classify_ip_scope(ip);
        let default_verdict = if scope == IpScope::Loopback
            || self.local_ip_set.contains(&ip)
            || self.persisted.allowlisted_ips.contains(&ip)
        {
            TrustVerdict::VerifiedBenign
        } else if self.persisted.flagged_threat_ips.contains(&ip) {
            TrustVerdict::Threat
        } else {
            TrustVerdict::Unverified
        };
        let default_risk = if default_verdict == TrustVerdict::Threat {
            95
        } else {
            0
        };
        let cached_hosts = self.dns_cache.get(&ip).cloned();
        let ip_err_count = self.errors_by_ip.get(&ip).copied().unwrap_or(0);

        let ep = map.entry(ip).or_insert_with(|| {
            let mut hostnames = BTreeSet::new();
            if let Some(hosts) = cached_hosts {
                hostnames.extend(hosts);
            }
            EndpointRecord {
                ip,
                scope,
                hostnames,
                ports_seen: BTreeSet::new(),
                protocols: BTreeSet::new(),
                processes: BTreeSet::new(),
                process_paths: BTreeSet::new(),
                first_seen: ev.timestamp,
                last_seen: ev.timestamp,
                packets_in: 0,
                packets_out: 0,
                bytes_in: 0,
                bytes_out: 0,
                flow_count: 0,
                error_count: ip_err_count,
                verdict: default_verdict,
                risk_score: default_risk,
                ai_category: None,
                ai_summary: None,
                user_verified: self.persisted.allowlisted_ips.contains(&ip),
            }
        });

        ep.last_seen = ev.timestamp;
        ep.flow_count = ep.flow_count.saturating_add(1);
        ep.protocols.insert(ev.protocol);
        if port != 0 && ep.ports_seen.len() < MAX_PORTS_PER_ENDPOINT {
            ep.ports_seen.insert(port);
        }

        if is_origin {
            ep.packets_out = ep.packets_out.saturating_add(ev.packets);
            ep.bytes_out = ep.bytes_out.saturating_add(ev.bytes);
        } else {
            ep.packets_in = ep.packets_in.saturating_add(ev.packets);
            ep.bytes_in = ep.bytes_in.saturating_add(ev.bytes);
        }

        // Attach event hostname ONLY to the remote IP's record (avoid tagging local IP with remote domains).
        if ip == remote_ip {
            if let Some(ref host) = ev.hostname {
                if ep.hostnames.len() < MAX_HOSTNAMES_PER_ENDPOINT {
                    ep.hostnames.insert(host.clone());
                }
            }
        }

        if let Some(ref proc_info) = ev.process {
            if ep.processes.len() < MAX_PROCESSES_PER_ENDPOINT {
                ep.processes.insert(proc_info.name.clone());
            }
            if let Some(ref path) = proc_info.exe_path {
                if ep.process_paths.len() < MAX_PROCESSES_PER_ENDPOINT {
                    ep.process_paths.insert(path.clone());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_endpoint_verdict(
        &mut self,
        ip: IpAddr,
        verdict: TrustVerdict,
        risk_score: u8,
        ai_category: Option<String>,
        ai_summary: Option<String>,
        set_user_verified: bool,
        force_downgrade: bool,
    ) {
        for map in [&mut self.origins, &mut self.destinations] {
            if let Some(ep) = map.get_mut(&ip) {
                if force_downgrade
                    || set_user_verified
                    || verdict.severity_rank() >= ep.verdict.severity_rank()
                    || ep.verdict == TrustVerdict::PendingAi
                {
                    ep.verdict = verdict;
                    ep.risk_score = if force_downgrade || set_user_verified {
                        risk_score
                    } else {
                        ep.risk_score.max(risk_score)
                    };
                }
                if set_user_verified {
                    ep.user_verified = true;
                } else if verdict == TrustVerdict::Threat {
                    ep.user_verified = false;
                }
                if let Some(ref cat) = ai_category {
                    ep.ai_category = Some(cat.clone());
                }
                if let Some(ref sum) = ai_summary {
                    ep.ai_summary = Some(sum.clone());
                }
            }
        }
    }

    fn highest_severity_for_ip(
        &self,
        ip: IpAddr,
        candidate_verdict: TrustVerdict,
        candidate_risk: u8,
    ) -> (TrustVerdict, u8) {
        let mut best_verdict = candidate_verdict;
        let mut best_risk = candidate_risk;

        for item in self.queue.values().filter(|i| i.key.remote_ip == ip) {
            if item.verdict == TrustVerdict::Dismissed {
                continue;
            }
            if item.verdict.severity_rank() > best_verdict.severity_rank() {
                best_verdict = item.verdict;
            }
            best_risk = best_risk.max(item.risk_score);
        }
        (best_verdict, best_risk)
    }

    fn is_allowlisted(&self, remote_ip: IpAddr, process_name: &str) -> bool {
        self.persisted.allowlisted_ips.contains(&remote_ip)
            || self
                .persisted
                .allowlisted_pairs
                .contains(&(remote_ip, process_name.to_ascii_lowercase()))
    }

    fn is_ai_available(&self, ai_tx: Option<&mpsc::Sender<AiTriageRequest>>) -> bool {
        !self.config.no_ai
            && ai_tx.is_some()
            && !matches!(
                self.ai_status.state,
                AiEngineState::Disabled | AiEngineState::DegradedHeuristicsOnly
            )
    }

    fn resolve_pending_ai_with_heuristics(&mut self) {
        let updates: Vec<(IpAddr, TrustVerdict, u8)> = self
            .queue
            .values_mut()
            .filter(|item| item.verdict == TrustVerdict::PendingAi)
            .map(|item| {
                let fallback = if item.heuristic_score >= 75 {
                    TrustVerdict::Threat
                } else if item.heuristic_score >= 45 {
                    TrustVerdict::Suspicious
                } else {
                    TrustVerdict::Unverified
                };
                item.verdict = fallback;
                (item.key.remote_ip, fallback, item.risk_score)
            })
            .collect();

        for (ip, verdict, risk) in updates {
            self.update_endpoint_verdict(ip, verdict, risk, None, None, false, false);
        }
    }

    fn build_ai_request(&self, item: &QueueItem, force_manual: bool) -> AiTriageRequest {
        let mut reasons = item.heuristic_reasons.clone();
        if force_manual
            && !reasons
                .iter()
                .any(|r| r.contains("Manual user reassessment"))
        {
            reasons.push("Manual user reassessment requested".to_string());
        }

        let error_samples = self
            .error_samples_by_ip
            .get(&item.key.remote_ip)
            .map(|d| d.iter().cloned().collect())
            .unwrap_or_default();

        let distinct_ports = self
            .distinct_ports_by_remote
            .get(&item.key.remote_ip)
            .map(|s| s.len())
            .unwrap_or(1)
            .max(1);

        AiTriageRequest {
            queue_id: item.id,
            key: item.key.clone(),
            direction: item.direction,
            protocol: item.protocol,
            origin_ip: item.origin_ip,
            origin_port: item.origin_port,
            destination_ip: item.destination_ip,
            destination_port: item.destination_port,
            hostname: item.hostname.clone(),
            remote_scope: item.remote_scope,
            process_name: item.process.as_ref().map(|p| p.name.clone()),
            process_path: item.process.as_ref().and_then(|p| p.exe_path.clone()),
            packets: item.packets,
            bytes: item.bytes,
            related_errors: item.related_errors,
            recent_error_samples: error_samples,
            heuristic_score: item.heuristic_score,
            heuristic_reasons: reasons,
            distinct_ports_contacted: distinct_ports,
        }
    }

    // --- User actions ---

    fn find_queue_key_by_id(&self, id: u64) -> Option<QueueKey> {
        self.queue
            .values()
            .find(|item| item.id == id)
            .map(|item| item.key.clone())
    }

    fn recompute_endpoint_verdict(&mut self, ip: IpAddr) {
        let is_flagged = self.persisted.flagged_threat_ips.contains(&ip);
        let is_allowlisted_ip = self.persisted.allowlisted_ips.contains(&ip);
        let has_allowlisted_pair = self
            .persisted
            .allowlisted_pairs
            .iter()
            .any(|(pair_ip, _)| *pair_ip == ip);

        let mut best_active: Option<(TrustVerdict, u8)> = None;
        let mut any_verified_queue = false;
        for item in self.queue.values().filter(|i| i.key.remote_ip == ip) {
            match item.verdict {
                TrustVerdict::Dismissed => continue,
                TrustVerdict::VerifiedBenign => {
                    any_verified_queue = true;
                }
                v => {
                    best_active = match best_active {
                        None => Some((v, item.risk_score)),
                        Some((cur_v, cur_r)) => {
                            let next_v = if v.severity_rank() > cur_v.severity_rank() {
                                v
                            } else {
                                cur_v
                            };
                            Some((next_v, cur_r.max(item.risk_score)))
                        }
                    };
                }
            }
        }

        let (verdict, risk_score, user_verified) = if is_flagged {
            let r = best_active.map(|(_, r)| r).unwrap_or(90).max(90);
            (TrustVerdict::Threat, r, false)
        } else if is_allowlisted_ip {
            (TrustVerdict::VerifiedBenign, 0, true)
        } else if let Some((v, r)) = best_active {
            (v, r, false)
        } else if any_verified_queue || has_allowlisted_pair {
            (TrustVerdict::VerifiedBenign, 0, true)
        } else if self.local_ip_set.contains(&ip) || classify_ip_scope(ip) == IpScope::Loopback {
            (TrustVerdict::VerifiedBenign, 0, false)
        } else if self.verified_keys.iter().any(|k| k.remote_ip == ip) {
            (TrustVerdict::VerifiedBenign, 0, false)
        } else {
            (TrustVerdict::Unverified, 0, false)
        };

        for map in [&mut self.origins, &mut self.destinations] {
            if let Some(ep) = map.get_mut(&ip) {
                ep.verdict = verdict;
                ep.risk_score = risk_score;
                ep.user_verified = user_verified;
                if !user_verified && ep.ai_category.as_deref() == Some("User Verified") {
                    ep.ai_category = None;
                    ep.ai_summary = None;
                }
                if verdict != TrustVerdict::Threat
                    && ep.ai_category.as_deref() == Some("User-Flagged Threat")
                {
                    ep.ai_category = None;
                    ep.ai_summary = None;
                }
            }
        }
    }

    fn baseline_verdict_and_risk(item: &QueueItem) -> (TrustVerdict, u8) {
        if let (Some(pv), Some(pr)) = (item.prior_verdict, item.prior_risk_score) {
            if !matches!(pv, TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign) {
                return (pv, pr);
            }
        }
        if let Some(ai) = &item.ai_assessment {
            let v: TrustVerdict = ai.verdict.into();
            if v != TrustVerdict::VerifiedBenign {
                return (v, ai.risk_score.max(item.heuristic_score));
            }
            return (TrustVerdict::Unverified, item.heuristic_score);
        }
        let h = item.heuristic_score;
        let v = if h >= 75 {
            TrustVerdict::Threat
        } else if h >= 45 {
            TrustVerdict::Suspicious
        } else {
            TrustVerdict::Unverified
        };
        (v, h)
    }

    fn capture_prior_marking_if_unmarked(item: &mut QueueItem) {
        if item.prior_verdict.is_none()
            && !matches!(
                item.verdict,
                TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign
            )
            && !item.user_flagged
            && !item.user_verified
        {
            item.prior_verdict = Some(item.verdict);
            item.prior_risk_score = Some(item.risk_score);
        }
    }

    fn apply_verify_on_queue_key(
        &mut self,
        key: &QueueKey,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let Some(item) = self.queue.get_mut(key) else {
            return Err("Queue item not found".to_string());
        };
        let id = item.id;
        let remote_ip = item.key.remote_ip;
        let remote_port = item.key.remote_port;
        let proc_name = item.key.process_name.clone();
        let proc_lower = proc_name.to_ascii_lowercase();

        Self::capture_prior_marking_if_unmarked(item);
        item.verdict = TrustVerdict::VerifiedBenign;
        item.risk_score = 0;
        item.user_verified = true;
        item.user_flagged = false;
        item.user_note = Some(custom_note.unwrap_or_else(|| {
            if actor == "MCP" {
                "Verified & allowlisted via MCP harness".to_string()
            } else {
                "Verified & allowlisted by operator".to_string()
            }
        }));

        self.persisted
            .allowlisted_pairs
            .insert((remote_ip, proc_lower));
        self.persisted.flagged_threat_ips.remove(&remote_ip);
        self.verified_keys.insert(key.clone());

        self.update_endpoint_verdict(
            remote_ip,
            TrustVerdict::VerifiedBenign,
            0,
            Some("User Verified".to_string()),
            Some("Verified & allowlisted by operator".to_string()),
            true,
            true,
        );

        let save_suffix = match self.save_state() {
            Ok(()) => String::new(),
            Err(e) => format!(" (save warning: {e})"),
        };

        self.log_activity(
            Severity::Info,
            actor,
            format!(
                "Verified & allowlisted #{} {}:{} ({})",
                id, remote_ip, remote_port, proc_name
            ),
        );
        self.append_audit_record(
            "user_verify",
            serde_json::json!({
                "actor": actor,
                "queue_id": id,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "process": proc_name,
            }),
        );

        Ok(format!(
            "Verified & allowlisted {}:{} ({}){}",
            remote_ip, remote_port, proc_name, save_suffix
        ))
    }

    fn apply_unverify_on_queue_key(
        &mut self,
        key: &QueueKey,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let Some(item) = self.queue.get_mut(key) else {
            return Err("Queue item not found".to_string());
        };
        let id = item.id;
        let remote_ip = item.key.remote_ip;
        let remote_port = item.key.remote_port;
        let proc_name = item.key.process_name.clone();
        let proc_lower = proc_name.to_ascii_lowercase();

        let (restored_verdict, restored_risk) = Self::baseline_verdict_and_risk(item);
        item.verdict = restored_verdict;
        item.risk_score = restored_risk;
        item.user_verified = false;
        item.user_flagged = false;
        item.prior_verdict = None;
        item.prior_risk_score = None;
        item.user_note = Some(custom_note.unwrap_or_else(|| {
            if actor == "MCP" {
                "Verification reverted via MCP harness".to_string()
            } else {
                "Verification reverted by operator".to_string()
            }
        }));

        self.persisted.allowlisted_ips.remove(&remote_ip);
        self.persisted
            .allowlisted_pairs
            .remove(&(remote_ip, proc_lower));
        self.verified_keys.remove(key);
        self.recompute_endpoint_verdict(remote_ip);

        let save_suffix = match self.save_state() {
            Ok(()) => String::new(),
            Err(e) => format!(" (save warning: {e})"),
        };

        self.log_activity(
            Severity::Info,
            actor,
            format!(
                "Reverted verification on #{} {}:{} -> {} (risk {})",
                id,
                remote_ip,
                remote_port,
                restored_verdict.label(),
                restored_risk
            ),
        );
        self.append_audit_record(
            "user_unverify",
            serde_json::json!({
                "actor": actor,
                "queue_id": id,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "process": proc_name,
                "restored_verdict": restored_verdict,
                "restored_risk": restored_risk,
            }),
        );

        Ok(format!(
            "Reverted verification on #{} ({}:{}) -> {}{}",
            id,
            remote_ip,
            remote_port,
            restored_verdict.label(),
            save_suffix
        ))
    }

    fn apply_flag_on_queue_key(
        &mut self,
        key: &QueueKey,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let Some(item) = self.queue.get_mut(key) else {
            return Err("Queue item not found".to_string());
        };
        let id = item.id;
        Self::capture_prior_marking_if_unmarked(item);
        item.verdict = TrustVerdict::Threat;
        item.risk_score = item.risk_score.max(90);
        item.user_flagged = true;
        item.user_verified = false;
        item.user_note = Some(custom_note.unwrap_or_else(|| {
            if actor == "MCP" {
                "Flagged as Threat via MCP harness".to_string()
            } else {
                "Flagged as Threat by operator".to_string()
            }
        }));
        let final_risk = item.risk_score;
        let remote_ip = item.key.remote_ip;
        let remote_port = item.key.remote_port;
        let proc_name = item.key.process_name.clone();

        self.persisted.flagged_threat_ips.insert(remote_ip);
        self.persisted.allowlisted_ips.remove(&remote_ip);
        self.persisted
            .allowlisted_pairs
            .remove(&(remote_ip, proc_name.to_ascii_lowercase()));
        self.verified_keys.remove(key);

        self.update_endpoint_verdict(
            remote_ip,
            TrustVerdict::Threat,
            final_risk,
            Some("User-Flagged Threat".to_string()),
            Some("Escalated to Threat by operator".to_string()),
            false,
            true,
        );

        let save_suffix = match self.save_state() {
            Ok(()) => String::new(),
            Err(e) => format!(" (save warning: {e})"),
        };

        self.log_activity(
            Severity::Critical,
            actor,
            format!(
                "Flagged #{} {}:{} ({}) as THREAT (risk {})",
                id, remote_ip, remote_port, proc_name, final_risk
            ),
        );
        self.append_audit_record(
            "user_flag_threat",
            serde_json::json!({
                "actor": actor,
                "queue_id": id,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "process": proc_name,
                "risk_score": final_risk,
            }),
        );

        Ok(format!(
            "Flagged {}:{} as THREAT (risk {}){}",
            remote_ip, remote_port, final_risk, save_suffix
        ))
    }

    fn apply_unflag_on_queue_key(
        &mut self,
        key: &QueueKey,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let Some(item) = self.queue.get_mut(key) else {
            return Err("Queue item not found".to_string());
        };
        let id = item.id;
        let remote_ip = item.key.remote_ip;
        let remote_port = item.key.remote_port;
        let proc_name = item.key.process_name.clone();

        let (mut restored_verdict, mut restored_risk) = Self::baseline_verdict_and_risk(item);
        // If this item's prior verdict was Threat solely because of a previous session's flagged_threat_ips,
        // drop back cleanly to heuristic/AI baseline rather than staying stuck at 90+.
        if restored_verdict == TrustVerdict::Threat && item.heuristic_score < 75 {
            let ai_non_threat = item
                .ai_assessment
                .as_ref()
                .map(|a| TrustVerdict::from(a.verdict) != TrustVerdict::Threat)
                .unwrap_or(true);
            if ai_non_threat {
                restored_risk = item.heuristic_score;
                restored_verdict = if restored_risk >= 45 {
                    TrustVerdict::Suspicious
                } else {
                    TrustVerdict::Unverified
                };
            }
        }

        item.verdict = restored_verdict;
        item.risk_score = restored_risk;
        item.user_flagged = false;
        item.prior_verdict = None;
        item.prior_risk_score = None;
        item.user_note = Some(custom_note.unwrap_or_else(|| {
            if actor == "MCP" {
                "Threat flag reverted via MCP harness".to_string()
            } else {
                "Threat flag reverted by operator".to_string()
            }
        }));

        self.persisted.flagged_threat_ips.remove(&remote_ip);
        // Clear user_flagged on any sibling items for this IP that were only flagged via flagged_threat_ips
        for sibling in self.queue.values_mut() {
            if sibling.key.remote_ip == remote_ip && sibling.id != id && sibling.user_flagged {
                sibling.user_flagged = false;
            }
        }
        self.recompute_endpoint_verdict(remote_ip);

        let save_suffix = match self.save_state() {
            Ok(()) => String::new(),
            Err(e) => format!(" (save warning: {e})"),
        };

        self.log_activity(
            Severity::Info,
            actor,
            format!(
                "Reverted THREAT flag on #{} {}:{} -> {} (risk {})",
                id,
                remote_ip,
                remote_port,
                restored_verdict.label(),
                restored_risk
            ),
        );
        self.append_audit_record(
            "user_unflag_threat",
            serde_json::json!({
                "actor": actor,
                "queue_id": id,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "process": proc_name,
                "restored_verdict": restored_verdict,
                "restored_risk": restored_risk,
            }),
        );

        Ok(format!(
            "Reverted THREAT flag on #{} ({}:{}) -> {}{}",
            id,
            remote_ip,
            remote_port,
            restored_verdict.label(),
            save_suffix
        ))
    }

    fn apply_dismiss_on_queue_key(
        &mut self,
        key: &QueueKey,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let Some(item) = self.queue.get_mut(key) else {
            return Err("Queue item not found".to_string());
        };
        let id = item.id;
        let remote_ip = item.key.remote_ip;
        let remote_port = item.key.remote_port;

        // Preserve exact pre-dismiss verdict/risk (even if previously Threat) so restoring recovers it faithfully.
        if item.prior_verdict.is_none() && item.verdict != TrustVerdict::Dismissed {
            item.prior_verdict = Some(item.verdict);
            item.prior_risk_score = Some(item.risk_score);
        }
        item.verdict = TrustVerdict::Dismissed;
        item.user_note = Some(custom_note.unwrap_or_else(|| {
            if actor == "MCP" {
                "Dismissed via MCP harness (press [d] or [u] to restore)".to_string()
            } else {
                "Dismissed by operator (press [d] or [u] to restore)".to_string()
            }
        }));

        self.recompute_endpoint_verdict(remote_ip);
        let _ = self.save_state();
        self.log_activity(
            Severity::Info,
            actor,
            format!("Dismissed queue #{} ({}:{})", id, remote_ip, remote_port),
        );
        self.append_audit_record(
            "user_dismiss",
            serde_json::json!({
                "actor": actor,
                "queue_id": id,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
            }),
        );

        Ok(format!(
            "Dismissed queue item #{} ({}:{}) — press [d]/[u] to restore",
            id, remote_ip, remote_port
        ))
    }

    fn apply_undismiss_on_queue_key(
        &mut self,
        key: &QueueKey,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let Some(item) = self.queue.get_mut(key) else {
            return Err("Queue item not found".to_string());
        };
        let id = item.id;
        let remote_ip = item.key.remote_ip;
        let remote_port = item.key.remote_port;

        let (restored_verdict, restored_risk) = if item.user_verified {
            (TrustVerdict::VerifiedBenign, 0)
        } else if item.user_flagged {
            (TrustVerdict::Threat, item.risk_score.max(90))
        } else if let (Some(pv), Some(pr)) = (item.prior_verdict, item.prior_risk_score) {
            (pv, pr)
        } else {
            Self::baseline_verdict_and_risk(item)
        };

        item.verdict = restored_verdict;
        item.risk_score = restored_risk;
        if !item.user_flagged && !item.user_verified {
            item.prior_verdict = None;
            item.prior_risk_score = None;
        }
        item.user_note = Some(custom_note.unwrap_or_else(|| {
            if actor == "MCP" {
                "Restored from Dismissed via MCP harness".to_string()
            } else {
                "Restored from Dismissed by operator".to_string()
            }
        }));

        self.recompute_endpoint_verdict(remote_ip);
        let _ = self.save_state();
        self.log_activity(
            Severity::Info,
            actor,
            format!(
                "Restored dismissed #{} ({}:{}) -> {} (risk {})",
                id,
                remote_ip,
                remote_port,
                restored_verdict.label(),
                restored_risk
            ),
        );
        self.append_audit_record(
            "user_undismiss",
            serde_json::json!({
                "actor": actor,
                "queue_id": id,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "restored_verdict": restored_verdict,
                "restored_risk": restored_risk,
            }),
        );

        Ok(format!(
            "Restored dismissed #{} ({}:{}) -> {}",
            id,
            remote_ip,
            remote_port,
            restored_verdict.label()
        ))
    }

    fn action_verify_queue_item(&mut self, id: u64) -> String {
        let Some(key) = self.find_queue_key_by_id(id) else {
            return format!("Queue item #{} not found", id);
        };
        let is_verified = self
            .queue
            .get(&key)
            .map(|i| i.user_verified || i.verdict == TrustVerdict::VerifiedBenign)
            .unwrap_or(false);
        let res = if is_verified {
            self.apply_unverify_on_queue_key(&key, "USER", None)
        } else {
            self.apply_verify_on_queue_key(&key, "USER", None)
        };
        res.unwrap_or_else(|e| e)
    }

    fn action_flag_threat_queue_item(&mut self, id: u64) -> String {
        let Some(key) = self.find_queue_key_by_id(id) else {
            return format!("Queue item #{} not found", id);
        };
        let is_flagged = self
            .queue
            .get(&key)
            .map(|i| {
                i.user_flagged
                    || (i.verdict == TrustVerdict::Threat
                        && self.persisted.flagged_threat_ips.contains(&i.key.remote_ip))
            })
            .unwrap_or(false);
        let res = if is_flagged {
            self.apply_unflag_on_queue_key(&key, "USER", None)
        } else {
            self.apply_flag_on_queue_key(&key, "USER", None)
        };
        res.unwrap_or_else(|e| e)
    }

    fn action_dismiss_queue_item(&mut self, id: u64) -> String {
        let Some(key) = self.find_queue_key_by_id(id) else {
            return format!("Queue item #{} not found", id);
        };
        let is_dismissed = self
            .queue
            .get(&key)
            .map(|i| i.verdict == TrustVerdict::Dismissed)
            .unwrap_or(false);
        let res = if is_dismissed {
            self.apply_undismiss_on_queue_key(&key, "USER", None)
        } else {
            self.apply_dismiss_on_queue_key(&key, "USER", None)
        };
        res.unwrap_or_else(|e| e)
    }

    fn action_revert_queue_item(&mut self, id: u64) -> String {
        let Some(key) = self.find_queue_key_by_id(id) else {
            return format!("Queue item #{} not found", id);
        };
        let Some(item) = self.queue.get(&key) else {
            return format!("Queue item #{} not found", id);
        };
        let is_dismissed = item.verdict == TrustVerdict::Dismissed;
        let is_verified = item.user_verified || item.verdict == TrustVerdict::VerifiedBenign;
        let is_flagged = item.user_flagged
            || (item.verdict == TrustVerdict::Threat
                && self.persisted.flagged_threat_ips.contains(&item.key.remote_ip));

        if is_dismissed {
            self.apply_undismiss_on_queue_key(&key, "USER", None)
                .unwrap_or_else(|e| e)
        } else if is_verified {
            self.apply_unverify_on_queue_key(&key, "USER", None)
                .unwrap_or_else(|e| e)
        } else if is_flagged {
            self.apply_unflag_on_queue_key(&key, "USER", None)
                .unwrap_or_else(|e| e)
        } else {
            format!("Queue item #{} has no user marking to revert", id)
        }
    }

    fn action_toggle_endpoint_verify(&mut self, ip: IpAddr) -> String {
        let currently_verified = self.persisted.allowlisted_ips.contains(&ip)
            || self.persisted.allowlisted_pairs.iter().any(|(p, _)| *p == ip)
            || self
                .origins
                .get(&ip)
                .or_else(|| self.destinations.get(&ip))
                .map(|ep| ep.user_verified)
                .unwrap_or(false);
        if currently_verified {
            self.apply_endpoint_marking(ip, "unverify", "USER", None)
                .unwrap_or_else(|e| e)
        } else {
            self.apply_endpoint_marking(ip, "verify", "USER", None)
                .unwrap_or_else(|e| e)
        }
    }

    fn action_toggle_endpoint_flag(&mut self, ip: IpAddr) -> String {
        let currently_flagged = self.persisted.flagged_threat_ips.contains(&ip);
        if currently_flagged {
            self.apply_endpoint_marking(ip, "unflag", "USER", None)
                .unwrap_or_else(|e| e)
        } else {
            self.apply_endpoint_marking(ip, "flag_threat", "USER", None)
                .unwrap_or_else(|e| e)
        }
    }

    fn action_revert_endpoint_marking(&mut self, ip: IpAddr) -> String {
        self.apply_endpoint_marking(ip, "revert", "USER", None)
            .unwrap_or_else(|e| e)
    }

    fn apply_endpoint_marking(
        &mut self,
        ip: IpAddr,
        mode: &str,
        actor: &str,
        custom_note: Option<String>,
    ) -> Result<String, String> {
        let exists = self.origins.contains_key(&ip)
            || self.destinations.contains_key(&ip)
            || self.persisted.allowlisted_ips.contains(&ip)
            || self.persisted.flagged_threat_ips.contains(&ip)
            || self.queue.keys().any(|k| k.remote_ip == ip);
        if !exists {
            return Err(format!("Endpoint {} not found in active catalog", ip));
        }

        let summary = match mode {
            "verify" => {
                self.persisted.allowlisted_ips.insert(ip);
                self.persisted.flagged_threat_ips.remove(&ip);
                for item in self.queue.values_mut().filter(|i| i.key.remote_ip == ip) {
                    Self::capture_prior_marking_if_unmarked(item);
                    item.verdict = TrustVerdict::VerifiedBenign;
                    item.risk_score = 0;
                    item.user_verified = true;
                    item.user_flagged = false;
                    item.user_note = Some(custom_note.clone().unwrap_or_else(|| {
                        format!("Endpoint {} allowlisted by {}", ip, actor)
                    }));
                    self.verified_keys.insert(item.key.clone());
                }
                self.recompute_endpoint_verdict(ip);
                let _ = self.save_state();
                self.log_activity(Severity::Info, actor, format!("Verified & allowlisted IP {}", ip));
                format!("Verified & allowlisted IP {}", ip)
            }
            "unverify" => {
                self.persisted.allowlisted_ips.remove(&ip);
                self.persisted.allowlisted_pairs.retain(|(p, _)| *p != ip);
                self.verified_keys.retain(|k| k.remote_ip != ip);
                for item in self
                    .queue
                    .values_mut()
                    .filter(|i| i.key.remote_ip == ip && (i.user_verified || i.verdict == TrustVerdict::VerifiedBenign))
                {
                    let (rv, rr) = Self::baseline_verdict_and_risk(item);
                    item.verdict = rv;
                    item.risk_score = rr;
                    item.user_verified = false;
                    item.prior_verdict = None;
                    item.prior_risk_score = None;
                    item.user_note = Some(custom_note.clone().unwrap_or_else(|| {
                        format!("Endpoint {} verification reverted by {}", ip, actor)
                    }));
                }
                self.recompute_endpoint_verdict(ip);
                let _ = self.save_state();
                self.log_activity(
                    Severity::Info,
                    actor,
                    format!("Reverted allowlist/verification on IP {}", ip),
                );
                format!("Reverted verification on IP {}", ip)
            }
            "flag_threat" | "flag" => {
                self.persisted.flagged_threat_ips.insert(ip);
                self.persisted.allowlisted_ips.remove(&ip);
                self.persisted.allowlisted_pairs.retain(|(p, _)| *p != ip);
                self.verified_keys.retain(|k| k.remote_ip != ip);
                for item in self.queue.values_mut().filter(|i| i.key.remote_ip == ip) {
                    Self::capture_prior_marking_if_unmarked(item);
                    item.verdict = TrustVerdict::Threat;
                    item.risk_score = item.risk_score.max(90);
                    item.user_flagged = true;
                    item.user_verified = false;
                    item.user_note = Some(custom_note.clone().unwrap_or_else(|| {
                        format!("Endpoint {} flagged as THREAT by {}", ip, actor)
                    }));
                }
                self.recompute_endpoint_verdict(ip);
                let _ = self.save_state();
                self.log_activity(Severity::Critical, actor, format!("Flagged IP {} as THREAT", ip));
                format!("Flagged IP {} as THREAT", ip)
            }
            "unflag" => {
                self.persisted.flagged_threat_ips.remove(&ip);
                for item in self
                    .queue
                    .values_mut()
                    .filter(|i| i.key.remote_ip == ip && (i.user_flagged || i.verdict == TrustVerdict::Threat))
                {
                    let (mut rv, mut rr) = Self::baseline_verdict_and_risk(item);
                    if rv == TrustVerdict::Threat && item.heuristic_score < 75 {
                        rr = item.heuristic_score;
                        rv = if rr >= 45 {
                            TrustVerdict::Suspicious
                        } else {
                            TrustVerdict::Unverified
                        };
                    }
                    item.verdict = rv;
                    item.risk_score = rr;
                    item.user_flagged = false;
                    item.prior_verdict = None;
                    item.prior_risk_score = None;
                    item.user_note = Some(custom_note.clone().unwrap_or_else(|| {
                        format!("Endpoint {} threat flag reverted by {}", ip, actor)
                    }));
                }
                self.recompute_endpoint_verdict(ip);
                let _ = self.save_state();
                self.log_activity(Severity::Info, actor, format!("Reverted THREAT flag on IP {}", ip));
                format!("Reverted THREAT flag on IP {}", ip)
            }
            "revert" => {
                let was_flagged = self.persisted.flagged_threat_ips.contains(&ip);
                let was_allowlisted = self.persisted.allowlisted_ips.contains(&ip)
                    || self.persisted.allowlisted_pairs.iter().any(|(p, _)| *p == ip);
                if !was_flagged && !was_allowlisted {
                    return Ok(format!("Endpoint {} has no user marking to revert", ip));
                }
                self.persisted.flagged_threat_ips.remove(&ip);
                self.persisted.allowlisted_ips.remove(&ip);
                self.persisted.allowlisted_pairs.retain(|(p, _)| *p != ip);
                self.verified_keys.retain(|k| k.remote_ip != ip);
                for item in self.queue.values_mut().filter(|i| i.key.remote_ip == ip) {
                    if item.has_user_marking() {
                        let (mut rv, mut rr) = Self::baseline_verdict_and_risk(item);
                        if rv == TrustVerdict::Threat && item.heuristic_score < 75 {
                            rr = item.heuristic_score;
                            rv = if rr >= 45 {
                                TrustVerdict::Suspicious
                            } else {
                                TrustVerdict::Unverified
                            };
                        }
                        item.verdict = rv;
                        item.risk_score = rr;
                        item.user_flagged = false;
                        item.user_verified = false;
                        item.prior_verdict = None;
                        item.prior_risk_score = None;
                        item.user_note = Some(custom_note.clone().unwrap_or_else(|| {
                            format!("All user markings reverted by {}", actor)
                        }));
                    }
                }
                self.recompute_endpoint_verdict(ip);
                let _ = self.save_state();
                self.log_activity(Severity::Info, actor, format!("Reverted markings on IP {}", ip));
                format!("Reverted all user markings on IP {}", ip)
            }
            other => {
                return Err(format!(
                    "Unsupported endpoint action '{}'. Use verify, unverify, flag_threat, unflag, or revert.",
                    other
                ));
            }
        };

        self.append_audit_record(
            "endpoint_marking",
            serde_json::json!({
                "actor": actor,
                "ip": ip,
                "mode": mode,
                "note": custom_note,
            }),
        );
        Ok(summary)
    }

    /// Execute a reversible triage marking action from the embedded local MCP server.
    pub fn mcp_mark_queue_item(
        &mut self,
        id: u64,
        mode: &str,
        note: Option<String>,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) -> Result<(String, QueueItem), String> {
        let Some(key) = self.find_queue_key_by_id(id) else {
            return Err(format!("Queue item #{} not found", id));
        };
        let norm = mode.trim().to_ascii_lowercase();
        let message = match norm.as_str() {
            "verify" => self.apply_verify_on_queue_key(&key, "MCP", note)?,
            "unverify" => self.apply_unverify_on_queue_key(&key, "MCP", note)?,
            "toggle_verify" => {
                let is_v = self
                    .queue
                    .get(&key)
                    .map(|i| i.user_verified || i.verdict == TrustVerdict::VerifiedBenign)
                    .unwrap_or(false);
                if is_v {
                    self.apply_unverify_on_queue_key(&key, "MCP", note)?
                } else {
                    self.apply_verify_on_queue_key(&key, "MCP", note)?
                }
            }
            "flag_threat" | "flag" => self.apply_flag_on_queue_key(&key, "MCP", note)?,
            "unflag" => self.apply_unflag_on_queue_key(&key, "MCP", note)?,
            "toggle_flag" => {
                let is_f = self
                    .queue
                    .get(&key)
                    .map(|i| {
                        i.user_flagged
                            || (i.verdict == TrustVerdict::Threat
                                && self.persisted.flagged_threat_ips.contains(&i.key.remote_ip))
                    })
                    .unwrap_or(false);
                if is_f {
                    self.apply_unflag_on_queue_key(&key, "MCP", note)?
                } else {
                    self.apply_flag_on_queue_key(&key, "MCP", note)?
                }
            }
            "dismiss" => self.apply_dismiss_on_queue_key(&key, "MCP", note)?,
            "restore" | "undismiss" => self.apply_undismiss_on_queue_key(&key, "MCP", note)?,
            "toggle_dismiss" => {
                let is_d = self
                    .queue
                    .get(&key)
                    .map(|i| i.verdict == TrustVerdict::Dismissed)
                    .unwrap_or(false);
                if is_d {
                    self.apply_undismiss_on_queue_key(&key, "MCP", note)?
                } else {
                    self.apply_dismiss_on_queue_key(&key, "MCP", note)?
                }
            }
            "revert" => {
                let item = self.queue.get(&key).ok_or_else(|| format!("Queue item #{} not found", id))?;
                let is_d = item.verdict == TrustVerdict::Dismissed;
                let is_v = item.user_verified || item.verdict == TrustVerdict::VerifiedBenign;
                let is_f = item.user_flagged
                    || (item.verdict == TrustVerdict::Threat
                        && self.persisted.flagged_threat_ips.contains(&item.key.remote_ip));
                if is_d {
                    self.apply_undismiss_on_queue_key(&key, "MCP", note)?
                } else if is_v {
                    self.apply_unverify_on_queue_key(&key, "MCP", note)?
                } else if is_f {
                    self.apply_unflag_on_queue_key(&key, "MCP", note)?
                } else {
                    format!("Queue item #{} has no user/MCP marking to revert", id)
                }
            }
            "reassess" => {
                if let Some(n) = note {
                    if let Some(item) = self.queue.get_mut(&key) {
                        item.user_note = Some(n);
                    }
                }
                self.action_reassess_queue_item(id, ai_tx)
            }
            _ => {
                return Err(format!(
                    "Unsupported queue action '{}'. Use verify, unverify, flag_threat, unflag, dismiss, restore, revert, or reassess.",
                    mode
                ));
            }
        };
        let updated = self
            .queue
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("Queue item #{} missing after update", id))?;
        Ok((message, updated))
    }

    /// Execute a reversible IP-level marking action from the embedded local MCP server.
    pub fn mcp_mark_endpoint_ip(
        &mut self,
        ip: IpAddr,
        mode: &str,
        note: Option<String>,
    ) -> Result<String, String> {
        let norm = mode.trim().to_ascii_lowercase();
        self.apply_endpoint_marking(ip, &norm, "MCP", note)
    }

    /// Promote a Live Stream event into the Threat Queue on behalf of an MCP client.
    pub fn mcp_promote_stream_event(
        &mut self,
        event_id: u64,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) -> Result<String, String> {
        if !self.live_stream.iter().any(|e| e.id == event_id) {
            return Err(format!("Live stream event #{} not found", event_id));
        }
        Ok(self.action_promote_stream_event(event_id, ai_tx))
    }

    fn action_reassess_queue_item(
        &mut self,
        id: u64,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) -> String {
        let Some(key) = self.find_queue_key_by_id(id) else {
            return format!("Queue item #{} not found", id);
        };
        if self.config.no_ai {
            return "AI assessment disabled (--no-ai)".to_string();
        }
        let Some(tx) = ai_tx else {
            return "AI engine channel unavailable".to_string();
        };

        let snapshot_item = {
            let Some(item) = self.queue.get_mut(&key) else {
                return format!("Queue item #{} not found", id);
            };
            item.verdict = TrustVerdict::PendingAi;
            item.clone()
        };

        let req = self.build_ai_request(&snapshot_item, true);
        match tx.try_send(req) {
            Ok(()) => {
                self.log_activity(
                    Severity::Info,
                    "USER",
                    format!(
                        "Requested AI reassessment for #{} ({}:{})",
                        id, snapshot_item.key.remote_ip, snapshot_item.key.remote_port
                    ),
                );
                format!(
                    "Queued #{} ({}:{}) for immediate AI reassessment",
                    id, snapshot_item.key.remote_ip, snapshot_item.key.remote_port
                )
            }
            Err(_) => "AI request queue is full; try again shortly".to_string(),
        }
    }

    fn action_promote_stream_event(
        &mut self,
        event_id: u64,
        ai_tx: Option<&mpsc::Sender<AiTriageRequest>>,
    ) -> String {
        let Some(ev) = self.live_stream.iter().find(|e| e.id == event_id).cloned() else {
            return format!("Live stream event #{} not found", event_id);
        };

        let (remote_ip, remote_port, local_port) = extract_remote_and_local(&ev, &self.local_ip_set);
        let process_name = ev
            .process
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let key = QueueKey {
            remote_ip,
            remote_port,
            protocol: ev.protocol,
            direction: ev.direction,
            process_name: process_name.clone(),
        };

        if let Some(existing_id) = self.queue.get(&key).map(|i| i.id) {
            let msg = self.action_reassess_queue_item(existing_id, ai_tx);
            return format!(
                "Event #{} already in queue (#{}); {}",
                event_id, existing_id, msg
            );
        }

        self.verified_keys.remove(&key);
        let related_errors = self.errors_by_ip.get(&remote_ip).copied().unwrap_or(0);
        let distinct_ports = self
            .distinct_ports_by_remote
            .get(&remote_ip)
            .map(|s| s.len())
            .unwrap_or(1)
            .max(1);
        let ai_available = self.is_ai_available(ai_tx);

        let mut eval = evaluate_traffic(&HeuristicInput {
            direction: ev.direction,
            protocol: ev.protocol,
            remote_ip,
            remote_port,
            local_port,
            hostname: ev.hostname.as_deref(),
            process: ev.process.as_ref(),
            tcp_flags: ev.tcp_flags.as_deref(),
            note: ev.note.as_deref(),
            related_errors,
            distinct_ports_contacted: distinct_ports,
            is_allowlisted: false,
            is_user_flagged_threat: self.persisted.flagged_threat_ips.contains(&remote_ip),
            queue_threshold: 0,
            ai_enabled: ai_available,
        });
        eval.reasons
            .push("Manually promoted from Live Stream".to_string());

        let verdict = if ai_available {
            TrustVerdict::PendingAi
        } else if eval.score >= 75 {
            TrustVerdict::Threat
        } else if eval.score >= 45 {
            TrustVerdict::Suspicious
        } else {
            TrustVerdict::Unverified
        };

        self.next_queue_id = self.next_queue_id.saturating_add(1);
        let queue_id = self.next_queue_id;
        let item = QueueItem {
            id: queue_id,
            key: key.clone(),
            origin_ip: ev.src_ip,
            origin_port: ev.src_port,
            destination_ip: ev.dst_ip,
            destination_port: ev.dst_port,
            direction: ev.direction,
            protocol: ev.protocol,
            hostname: ev.hostname.clone(),
            remote_scope: classify_ip_scope(remote_ip),
            process: ev.process.clone(),
            first_seen: ev.timestamp,
            last_seen: ev.timestamp,
            packets: ev.packets,
            bytes: ev.bytes,
            related_errors,
            heuristic_score: eval.score,
            heuristic_reasons: eval.reasons,
            verdict,
            risk_score: eval.score,
            ai_assessment: None,
            user_note: Some("Promoted from Live Stream".to_string()),
            prior_verdict: None,
            prior_risk_score: None,
            user_flagged: self.persisted.flagged_threat_ips.contains(&remote_ip),
            user_verified: false,
        };

        let req = self.build_ai_request(&item, true);
        self.queue.insert(key, item);

        if ai_available {
            if let Some(tx) = ai_tx {
                let _ = tx.try_send(req);
            }
        }

        self.log_activity(
            Severity::Info,
            "USER",
            format!(
                "Promoted stream event #{} ({}:{}) to queue #{}",
                event_id, remote_ip, remote_port, queue_id
            ),
        );

        format!(
            "Promoted {}:{} ({}) to Threat Queue #{}",
            remote_ip, remote_port, process_name, queue_id
        )
    }

    fn action_clear_dismissed(&mut self) -> String {
        let before = self.queue.len();
        self.queue
            .retain(|_, item| item.verdict != TrustVerdict::Dismissed);
        let removed = before.saturating_sub(self.queue.len());
        self.log_activity(
            Severity::Info,
            "USER",
            format!("Cleared {} dismissed queue item(s)", removed),
        );
        format!("Cleared {} dismissed item(s)", removed)
    }

    fn action_export_snapshot(&mut self) -> String {
        match self.write_export_bundle() {
            Ok((json_path, csv_path, ps1_path)) => {
                self.log_activity(
                    Severity::Info,
                    "EXPORT",
                    format!(
                        "Exported report ({}), queue CSV ({}), advisory PS1 ({})",
                        json_path.display(),
                        csv_path.display(),
                        ps1_path.display()
                    ),
                );
                format!(
                    "Exported JSON, CSV & advisory PS1 to {}",
                    self.export_dir.display()
                )
            }
            Err(e) => {
                self.log_activity(Severity::Medium, "EXPORT", format!("Export failed: {e}"));
                format!("Export failed: {e}")
            }
        }
    }

    fn action_export_list(&mut self, target: ExportListTarget) -> String {
        match self.write_export_list(&target) {
            Ok((activity_msg, toast_msg)) => {
                self.log_activity(Severity::Info, "EXPORT", activity_msg);
                toast_msg
            }
            Err(e) => {
                self.log_activity(Severity::Medium, "EXPORT", format!("List export failed: {e}"));
                format!("Export failed: {e}")
            }
        }
    }

    fn action_export_item(&mut self, target: ExportItemTarget) -> String {
        match self.write_export_item(&target) {
            Ok(ItemExportOutcome::Written { activity, toast }) => {
                self.log_activity(Severity::Info, "EXPORT", activity);
                toast
            }
            Ok(ItemExportOutcome::NotFound(msg)) => msg,
            Err(e) => {
                self.log_activity(Severity::Medium, "EXPORT", format!("Item export failed: {e}"));
                format!("Export failed: {e}")
            }
        }
    }

    fn write_export_bundle(&self) -> Result<(PathBuf, PathBuf, PathBuf)> {
        fs::create_dir_all(&self.export_dir).with_context(|| {
            format!("Failed to create export dir {}", self.export_dir.display())
        })?;

        let snap = self.snapshot();
        let exported_at = Utc::now();
        let ts = exported_at.format("%Y%m%d-%H%M%S").to_string();

        let json_path = self
            .export_dir
            .join(format!("netwatch-report-{}.json", ts));
        let csv_path = self.export_dir.join(format!("threat-queue-{}.csv", ts));
        let ps1_path = self
            .export_dir
            .join(format!("advisory-block-rules-{}.ps1", ts));

        // 1. JSON full report.
        let report_json = serde_json::json!({
            "exported_at": exported_at,
            "started_at": snap.started_at,
            "capture_mode": snap.capture_mode,
            "is_admin": snap.is_admin,
            "local_ips": snap.local_ips,
            "ai_status": snap.ai_status,
            "totals": {
                "packets_in": snap.total_packets_in,
                "packets_out": snap.total_packets_out,
                "bytes_in": snap.total_bytes_in,
                "bytes_out": snap.total_bytes_out,
                "errors": snap.total_errors,
            },
            "verdict_counts": snap.verdict_counts,
            "queue": snap.queue,
            "origins": snap.origins,
            "destinations": snap.destinations,
            "errors": snap.errors,
        });
        fs::write(&json_path, serde_json::to_string_pretty(&report_json)?)
            .with_context(|| format!("Failed to write {}", json_path.display()))?;

        // 2. CSV threat queue export.
        let all_queue_refs: Vec<&QueueItem> = snap.queue.iter().collect();
        let csv = render_queue_csv(&all_queue_refs);
        fs::write(&csv_path, csv)
            .with_context(|| format!("Failed to write {}", csv_path.display()))?;

        // 3. Advisory-only Windows Firewall PowerShell script (strictly commented out, never executed).
        let flagged: Vec<IpAddr> = self.persisted.flagged_threat_ips.iter().copied().collect();
        let ps1 = render_advisory_ps1(&all_queue_refs, &flagged, &self.local_ip_set, exported_at);
        fs::write(&ps1_path, ps1)
            .with_context(|| format!("Failed to write {}", ps1_path.display()))?;

        Ok((json_path, csv_path, ps1_path))
    }

    fn write_export_list(&self, target: &ExportListTarget) -> Result<(String, String)> {
        fs::create_dir_all(&self.export_dir).with_context(|| {
            format!("Failed to create export dir {}", self.export_dir.display())
        })?;

        let snap = self.snapshot();
        let exported_at = Utc::now();
        let ts = exported_at.format("%Y%m%d-%H%M%S").to_string();
        let prefix = display_export_prefix(&self.export_dir);

        match target {
            ExportListTarget::ThreatQueue {
                filter,
                sort,
                search,
            } => {
                let filtered = filter_and_sort_queue(&snap.queue, *filter, *sort, search);
                let base_stem =
                    format!("threat-queue-{}-by-{}-{}", filter.slug(), sort.slug(), ts);
                let stem = unique_file_stem(&self.export_dir, &base_stem, &["csv", "json"]);
                let csv_path = self.export_dir.join(format!("{}.csv", stem));
                let json_path = self.export_dir.join(format!("{}.json", stem));

                fs::write(&csv_path, render_queue_csv(&filtered))
                    .with_context(|| format!("Failed to write {}", csv_path.display()))?;

                let payload = build_queue_list_json(exported_at, *filter, *sort, search, &filtered);
                fs::write(&json_path, serde_json::to_string_pretty(&payload)?)
                    .with_context(|| format!("Failed to write {}", json_path.display()))?;

                let has_threats = filtered
                    .iter()
                    .any(|item| item.verdict == TrustVerdict::Threat);
                let ps1_path = if has_threats {
                    let path = self
                        .export_dir
                        .join(format!("{}-advisory-block-rules.ps1", stem));
                    let ps1 = render_advisory_ps1(&filtered, &[], &self.local_ip_set, exported_at);
                    fs::write(&path, ps1)
                        .with_context(|| format!("Failed to write {}", path.display()))?;
                    Some(path)
                } else {
                    None
                };

                let search_trimmed = search.trim();
                let search_suffix = if search_trimmed.is_empty() {
                    String::new()
                } else {
                    format!(", search=\"{}\"", truncate_single_line(search_trimmed, 24))
                };
                let ps1_toast_suffix = if ps1_path.is_some() { " + .ps1" } else { "" };
                let activity = if let Some(ref ps1) = ps1_path {
                    format!(
                        "Exported Threat Queue ({}, by {}{}, {} {}) -> {}, {}, {}",
                        filter.label(),
                        sort.label(),
                        search_suffix,
                        filtered.len(),
                        pluralize(filtered.len(), "item", "items"),
                        csv_path.display(),
                        json_path.display(),
                        ps1.display()
                    )
                } else {
                    format!(
                        "Exported Threat Queue ({}, by {}{}, {} {}) -> {}, {}",
                        filter.label(),
                        sort.label(),
                        search_suffix,
                        filtered.len(),
                        pluralize(filtered.len(), "item", "items"),
                        csv_path.display(),
                        json_path.display()
                    )
                };
                let toast = format!(
                    "Exported Threat Queue ({}, by {}{}, {} {}) -> {}/{}.csv + .json{}",
                    filter.label(),
                    sort.label(),
                    search_suffix,
                    filtered.len(),
                    pluralize(filtered.len(), "item", "items"),
                    prefix,
                    stem,
                    ps1_toast_suffix
                );
                Ok((activity, toast))
            }

            ExportListTarget::AllSortedThreatLists {
                queue_sort,
                endpoint_sort,
            } => {
                let bundle_dir =
                    unique_subdir_path(&self.export_dir, &format!("sorted-lists-{}", ts));
                fs::create_dir_all(&bundle_dir).with_context(|| {
                    format!("Failed to create bundle dir {}", bundle_dir.display())
                })?;

                let queue_categories = [
                    (1usize, ExportQueueFilter::All),
                    (2usize, ExportQueueFilter::Threats),
                    (3usize, ExportQueueFilter::Suspicious),
                    (4usize, ExportQueueFilter::Unverified),
                    (5usize, ExportQueueFilter::PendingAi),
                ];

                let mut queue_counts = serde_json::Map::new();
                for (idx, filter) in queue_categories {
                    let items = filter_and_sort_queue(&snap.queue, filter, *queue_sort, "");
                    queue_counts.insert(
                        filter.slug().to_string(),
                        serde_json::Value::from(items.len()),
                    );
                    let stem = format!("{:02}-queue-{}-by-{}", idx, filter.slug(), queue_sort.slug());
                    let csv_path = bundle_dir.join(format!("{}.csv", stem));
                    let json_path = bundle_dir.join(format!("{}.json", stem));

                    fs::write(&csv_path, render_queue_csv(&items))
                        .with_context(|| format!("Failed to write {}", csv_path.display()))?;
                    let payload = build_queue_list_json(exported_at, filter, *queue_sort, "", &items);
                    fs::write(&json_path, serde_json::to_string_pretty(&payload)?)
                        .with_context(|| format!("Failed to write {}", json_path.display()))?;
                }

                // 06 Origins
                let origins = filter_and_sort_endpoints(&snap.origins, *endpoint_sort, "");
                let origins_stem = format!("06-origins-by-{}", endpoint_sort.slug());
                let origins_csv = bundle_dir.join(format!("{}.csv", origins_stem));
                let origins_json = bundle_dir.join(format!("{}.json", origins_stem));
                fs::write(&origins_csv, render_endpoints_csv(&origins))
                    .with_context(|| format!("Failed to write {}", origins_csv.display()))?;
                fs::write(
                    &origins_json,
                    serde_json::to_string_pretty(&build_endpoint_list_json(
                        exported_at,
                        "origins",
                        *endpoint_sort,
                        "",
                        &origins,
                    ))?,
                )
                .with_context(|| format!("Failed to write {}", origins_json.display()))?;

                // 07 Destinations
                let destinations =
                    filter_and_sort_endpoints(&snap.destinations, *endpoint_sort, "");
                let dests_stem = format!("07-destinations-by-{}", endpoint_sort.slug());
                let dests_csv = bundle_dir.join(format!("{}.csv", dests_stem));
                let dests_json = bundle_dir.join(format!("{}.json", dests_stem));
                fs::write(&dests_csv, render_endpoints_csv(&destinations))
                    .with_context(|| format!("Failed to write {}", dests_csv.display()))?;
                fs::write(
                    &dests_json,
                    serde_json::to_string_pretty(&build_endpoint_list_json(
                        exported_at,
                        "destinations",
                        *endpoint_sort,
                        "",
                        &destinations,
                    ))?,
                )
                .with_context(|| format!("Failed to write {}", dests_json.display()))?;

                // 08 Errors
                let errors: Vec<&NetworkError> = snap.errors.iter().collect();
                let errors_csv = bundle_dir.join("08-errors.csv");
                let errors_json = bundle_dir.join("08-errors.json");
                fs::write(&errors_csv, render_errors_csv(&errors))
                    .with_context(|| format!("Failed to write {}", errors_csv.display()))?;
                fs::write(
                    &errors_json,
                    serde_json::to_string_pretty(&build_errors_list_json(
                        exported_at,
                        "",
                        &errors,
                    ))?,
                )
                .with_context(|| format!("Failed to write {}", errors_json.display()))?;

                // 09 Live Stream
                let stream: Vec<&TrafficEvent> = snap.live_stream.iter().collect();
                let stream_csv = bundle_dir.join("09-live-stream.csv");
                let stream_json = bundle_dir.join("09-live-stream.json");
                fs::write(&stream_csv, render_stream_csv(&stream))
                    .with_context(|| format!("Failed to write {}", stream_csv.display()))?;
                fs::write(
                    &stream_json,
                    serde_json::to_string_pretty(&build_stream_list_json(
                        exported_at,
                        "",
                        &stream,
                    ))?,
                )
                .with_context(|| format!("Failed to write {}", stream_json.display()))?;

                // full-report.json
                let sorted_all_queue =
                    filter_and_sort_queue(&snap.queue, ExportQueueFilter::All, *queue_sort, "");
                let full_report_path = bundle_dir.join("full-report.json");
                let full_report = serde_json::json!({
                    "exported_at": exported_at,
                    "started_at": snap.started_at,
                    "capture_mode": snap.capture_mode,
                    "is_admin": snap.is_admin,
                    "local_ips": snap.local_ips,
                    "ai_status": snap.ai_status,
                    "sort_options": {
                        "queue_sort": queue_sort,
                        "endpoint_sort": endpoint_sort,
                    },
                    "totals": {
                        "packets_in": snap.total_packets_in,
                        "packets_out": snap.total_packets_out,
                        "bytes_in": snap.total_bytes_in,
                        "bytes_out": snap.total_bytes_out,
                        "errors": snap.total_errors,
                    },
                    "verdict_counts": snap.verdict_counts,
                    "list_counts": {
                        "queue": queue_counts,
                        "origins": origins.len(),
                        "destinations": destinations.len(),
                        "errors": errors.len(),
                        "live_stream": stream.len(),
                    },
                    "queue": sorted_all_queue,
                    "origins": origins,
                    "destinations": destinations,
                    "errors": errors,
                    "live_stream": stream,
                    "activity_log": snap.activity_log,
                });
                fs::write(&full_report_path, serde_json::to_string_pretty(&full_report)?)
                    .with_context(|| format!("Failed to write {}", full_report_path.display()))?;

                // advisory-block-rules.ps1
                let ps1_path = bundle_dir.join("advisory-block-rules.ps1");
                let all_queue_refs: Vec<&QueueItem> = snap.queue.iter().collect();
                let flagged: Vec<IpAddr> =
                    self.persisted.flagged_threat_ips.iter().copied().collect();
                let ps1 =
                    render_advisory_ps1(&all_queue_refs, &flagged, &self.local_ip_set, exported_at);
                fs::write(&ps1_path, ps1)
                    .with_context(|| format!("Failed to write {}", ps1_path.display()))?;

                let total_lists = 9usize;
                let activity = format!(
                    "Exported all {} sorted lists (queue by {}, endpoints by {}) + full-report.json + advisory-block-rules.ps1 -> {}",
                    total_lists,
                    queue_sort.label(),
                    endpoint_sort.label(),
                    bundle_dir.display()
                );
                let toast = format!(
                    "Exported {} sorted lists + report + PS1 -> {}",
                    total_lists,
                    bundle_dir.display()
                );
                Ok((activity, toast))
            }

            ExportListTarget::Origins { sort, search } => self.write_endpoint_list_export(
                "origins",
                "Origins",
                &snap.origins,
                *sort,
                search,
                exported_at,
                &ts,
                &prefix,
            ),

            ExportListTarget::Destinations { sort, search } => self.write_endpoint_list_export(
                "destinations",
                "Destinations",
                &snap.destinations,
                *sort,
                search,
                exported_at,
                &ts,
                &prefix,
            ),

            ExportListTarget::Errors { search } => {
                let filtered = filter_errors(&snap.errors, search);
                let base_stem = format!("errors-{}", ts);
                let stem = unique_file_stem(&self.export_dir, &base_stem, &["csv", "json"]);
                let csv_path = self.export_dir.join(format!("{}.csv", stem));
                let json_path = self.export_dir.join(format!("{}.json", stem));

                fs::write(&csv_path, render_errors_csv(&filtered))
                    .with_context(|| format!("Failed to write {}", csv_path.display()))?;
                fs::write(
                    &json_path,
                    serde_json::to_string_pretty(&build_errors_list_json(
                        exported_at,
                        search,
                        &filtered,
                    ))?,
                )
                .with_context(|| format!("Failed to write {}", json_path.display()))?;

                let search_trimmed = search.trim();
                let search_suffix = if search_trimmed.is_empty() {
                    String::new()
                } else {
                    format!(", search=\"{}\"", truncate_single_line(search_trimmed, 24))
                };
                let activity = format!(
                    "Exported Errors ({} {}{}) -> {}, {}",
                    filtered.len(),
                    pluralize(filtered.len(), "error", "errors"),
                    search_suffix,
                    csv_path.display(),
                    json_path.display()
                );
                let toast = format!(
                    "Exported Errors ({} {}{}) -> {}/{}.csv + .json",
                    filtered.len(),
                    pluralize(filtered.len(), "error", "errors"),
                    search_suffix,
                    prefix,
                    stem
                );
                Ok((activity, toast))
            }

            ExportListTarget::LiveStream { search } => {
                let filtered = filter_stream(&snap.live_stream, search);
                let base_stem = format!("live-stream-{}", ts);
                let stem = unique_file_stem(&self.export_dir, &base_stem, &["csv", "json"]);
                let csv_path = self.export_dir.join(format!("{}.csv", stem));
                let json_path = self.export_dir.join(format!("{}.json", stem));

                fs::write(&csv_path, render_stream_csv(&filtered))
                    .with_context(|| format!("Failed to write {}", csv_path.display()))?;
                fs::write(
                    &json_path,
                    serde_json::to_string_pretty(&build_stream_list_json(
                        exported_at,
                        search,
                        &filtered,
                    ))?,
                )
                .with_context(|| format!("Failed to write {}", json_path.display()))?;

                let search_trimmed = search.trim();
                let search_suffix = if search_trimmed.is_empty() {
                    String::new()
                } else {
                    format!(", search=\"{}\"", truncate_single_line(search_trimmed, 24))
                };
                let activity = format!(
                    "Exported Live Stream ({} {}{}) -> {}, {}",
                    filtered.len(),
                    pluralize(filtered.len(), "event", "events"),
                    search_suffix,
                    csv_path.display(),
                    json_path.display()
                );
                let toast = format!(
                    "Exported Live Stream ({} {}{}) -> {}/{}.csv + .json",
                    filtered.len(),
                    pluralize(filtered.len(), "event", "events"),
                    search_suffix,
                    prefix,
                    stem
                );
                Ok((activity, toast))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_endpoint_list_export(
        &self,
        kind_slug: &str,
        kind_label: &str,
        records: &[EndpointRecord],
        sort: ExportEndpointSort,
        search: &str,
        exported_at: DateTime<Utc>,
        ts: &str,
        prefix: &str,
    ) -> Result<(String, String)> {
        let filtered = filter_and_sort_endpoints(records, sort, search);
        let base_stem = format!("{}-by-{}-{}", kind_slug, sort.slug(), ts);
        let stem = unique_file_stem(&self.export_dir, &base_stem, &["csv", "json"]);
        let csv_path = self.export_dir.join(format!("{}.csv", stem));
        let json_path = self.export_dir.join(format!("{}.json", stem));

        fs::write(&csv_path, render_endpoints_csv(&filtered))
            .with_context(|| format!("Failed to write {}", csv_path.display()))?;
        fs::write(
            &json_path,
            serde_json::to_string_pretty(&build_endpoint_list_json(
                exported_at,
                kind_slug,
                sort,
                search,
                &filtered,
            ))?,
        )
        .with_context(|| format!("Failed to write {}", json_path.display()))?;

        let search_trimmed = search.trim();
        let search_suffix = if search_trimmed.is_empty() {
            String::new()
        } else {
            format!(", search=\"{}\"", truncate_single_line(search_trimmed, 24))
        };
        let activity = format!(
            "Exported {} (by {}{}, {} {}) -> {}, {}",
            kind_label,
            sort.label(),
            search_suffix,
            filtered.len(),
            pluralize(filtered.len(), "endpoint", "endpoints"),
            csv_path.display(),
            json_path.display()
        );
        let toast = format!(
            "Exported {} (by {}{}, {} {}) -> {}/{}.csv + .json",
            kind_label,
            sort.label(),
            search_suffix,
            filtered.len(),
            pluralize(filtered.len(), "endpoint", "endpoints"),
            prefix,
            stem
        );
        Ok((activity, toast))
    }

    fn write_export_item(&self, target: &ExportItemTarget) -> Result<ItemExportOutcome> {
        let items_dir = self.export_dir.join("items");
        let exported_at = Utc::now();
        let ts = exported_at.format("%Y%m%d-%H%M%S").to_string();
        let prefix = display_export_prefix(&self.export_dir);

        match target {
            ExportItemTarget::QueueItem(id) => {
                let Some(item) = self.queue.values().find(|i| i.id == *id) else {
                    return Ok(ItemExportOutcome::NotFound(format!(
                        "Selected queue item #{} no longer exists in catalog",
                        id
                    )));
                };

                fs::create_dir_all(&items_dir).with_context(|| {
                    format!("Failed to create items export dir {}", items_dir.display())
                })?;

                let remote_ip = item.key.remote_ip;
                let ip_sanitized = sanitize_ip_for_filename(remote_ip);
                let base_stem = format!("queue-{}-{}-{}", item.id, ip_sanitized, ts);
                let stem = unique_file_stem(&items_dir, &base_stem, &["json", "txt"]);
                let json_path = items_dir.join(format!("{}.json", stem));
                let txt_path = items_dir.join(format!("{}.txt", stem));

                let related_errors: Vec<&NetworkError> = self
                    .errors
                    .iter()
                    .filter(|e| e.src_ip == Some(remote_ip) || e.dst_ip == Some(remote_ip))
                    .collect();
                let origin_profile = self.origins.get(&item.origin_ip);
                let destination_profile = self.destinations.get(&item.destination_ip);
                let distinct_ports: Vec<u16> = self
                    .distinct_ports_by_remote
                    .get(&remote_ip)
                    .map(|s| s.iter().copied().collect())
                    .unwrap_or_default();
                let is_allowlisted = self.is_allowlisted(remote_ip, &item.key.process_name);
                let is_user_flagged_threat = self.persisted.flagged_threat_ips.contains(&remote_ip);
                let advisory_firewall_snippet = if item.remote_scope == IpScope::Public
                    && !self.local_ip_set.contains(&remote_ip)
                {
                    Some(build_advisory_firewall_snippet(remote_ip))
                } else {
                    None
                };

                let json_payload = serde_json::json!({
                    "dossier_type": "queue_item",
                    "exported_at": exported_at,
                    "item": item,
                    "heuristic_signals": {
                        "heuristic_score": item.heuristic_score,
                        "reasons": item.heuristic_reasons,
                        "distinct_ports_contacted": distinct_ports,
                        "is_allowlisted": is_allowlisted,
                        "is_user_flagged_threat": is_user_flagged_threat,
                    },
                    "ai_assessment": item.ai_assessment,
                    "origin_profile": origin_profile,
                    "destination_profile": destination_profile,
                    "related_errors": related_errors,
                    "advisory_firewall_snippet": advisory_firewall_snippet,
                });
                fs::write(&json_path, serde_json::to_string_pretty(&json_payload)?)
                    .with_context(|| format!("Failed to write {}", json_path.display()))?;

                let txt = render_queue_item_dossier_txt(
                    exported_at,
                    item,
                    &distinct_ports,
                    is_allowlisted,
                    is_user_flagged_threat,
                    origin_profile,
                    destination_profile,
                    &related_errors,
                    advisory_firewall_snippet.as_deref(),
                );
                fs::write(&txt_path, txt)
                    .with_context(|| format!("Failed to write {}", txt_path.display()))?;

                let activity = format!(
                    "Exported Queue #{} ({}) dossier -> {}, {}",
                    item.id,
                    remote_ip,
                    json_path.display(),
                    txt_path.display()
                );
                let toast = format!(
                    "Exported Queue #{} dossier -> {}/items/{}.json + .txt",
                    item.id, prefix, stem
                );
                Ok(ItemExportOutcome::Written { activity, toast })
            }

            ExportItemTarget::Origin(ip) => self.write_endpoint_item_dossier(
                true,
                *ip,
                &items_dir,
                exported_at,
                &ts,
                &prefix,
            ),

            ExportItemTarget::Destination(ip) => self.write_endpoint_item_dossier(
                false,
                *ip,
                &items_dir,
                exported_at,
                &ts,
                &prefix,
            ),

            ExportItemTarget::Error(id) => {
                let Some(err) = self.errors.iter().find(|e| e.id == *id) else {
                    return Ok(ItemExportOutcome::NotFound(format!(
                        "Selected error #{} no longer exists in catalog",
                        id
                    )));
                };

                fs::create_dir_all(&items_dir).with_context(|| {
                    format!("Failed to create items export dir {}", items_dir.display())
                })?;

                let base_stem = format!("error-{}-{}", err.id, ts);
                let stem = unique_file_stem(&items_dir, &base_stem, &["json", "txt"]);
                let json_path = items_dir.join(format!("{}.json", stem));
                let txt_path = items_dir.join(format!("{}.txt", stem));

                let src_endpoint = err
                    .src_ip
                    .and_then(|ip| self.origins.get(&ip).or_else(|| self.destinations.get(&ip)));
                let dst_endpoint = err
                    .dst_ip
                    .and_then(|ip| self.destinations.get(&ip).or_else(|| self.origins.get(&ip)));
                let mut related_queue: Vec<&QueueItem> = self
                    .queue
                    .values()
                    .filter(|item| {
                        let matches_src = err.src_ip.map(|ip| {
                            !self.local_ip_set.contains(&ip)
                                && (item.key.remote_ip == ip
                                    || item.origin_ip == ip
                                    || item.destination_ip == ip)
                        }).unwrap_or(false);
                        let matches_dst = err.dst_ip.map(|ip| {
                            !self.local_ip_set.contains(&ip)
                                && (item.key.remote_ip == ip
                                    || item.origin_ip == ip
                                    || item.destination_ip == ip)
                        }).unwrap_or(false);
                        matches_src || matches_dst
                    })
                    .collect();
                sort_queue_refs(&mut related_queue, ExportQueueSort::Risk);

                let json_payload = serde_json::json!({
                    "dossier_type": "network_error",
                    "exported_at": exported_at,
                    "error": err,
                    "source_endpoint": src_endpoint,
                    "destination_endpoint": dst_endpoint,
                    "related_queue_items": related_queue,
                });
                fs::write(&json_path, serde_json::to_string_pretty(&json_payload)?)
                    .with_context(|| format!("Failed to write {}", json_path.display()))?;

                let txt = render_error_dossier_txt(
                    exported_at,
                    err,
                    src_endpoint,
                    dst_endpoint,
                    &related_queue,
                );
                fs::write(&txt_path, txt)
                    .with_context(|| format!("Failed to write {}", txt_path.display()))?;

                let activity = format!(
                    "Exported Error #{} ({}) dossier -> {}, {}",
                    err.id,
                    err.kind,
                    json_path.display(),
                    txt_path.display()
                );
                let toast = format!(
                    "Exported Error #{} dossier -> {}/items/{}.json + .txt",
                    err.id, prefix, stem
                );
                Ok(ItemExportOutcome::Written { activity, toast })
            }

            ExportItemTarget::StreamEvent(id) => {
                let Some(ev) = self.live_stream.iter().find(|e| e.id == *id) else {
                    return Ok(ItemExportOutcome::NotFound(format!(
                        "Selected stream event #{} no longer exists in catalog",
                        id
                    )));
                };

                fs::create_dir_all(&items_dir).with_context(|| {
                    format!("Failed to create items export dir {}", items_dir.display())
                })?;

                let base_stem = format!("stream-{}-{}", ev.id, ts);
                let stem = unique_file_stem(&items_dir, &base_stem, &["json", "txt"]);
                let json_path = items_dir.join(format!("{}.json", stem));
                let txt_path = items_dir.join(format!("{}.txt", stem));

                let origin_profile = self.origins.get(&ev.src_ip);
                let destination_profile = self.destinations.get(&ev.dst_ip);

                let json_payload = serde_json::json!({
                    "dossier_type": "stream_event",
                    "exported_at": exported_at,
                    "event": ev,
                    "origin_profile": origin_profile,
                    "destination_profile": destination_profile,
                });
                fs::write(&json_path, serde_json::to_string_pretty(&json_payload)?)
                    .with_context(|| format!("Failed to write {}", json_path.display()))?;

                let txt = render_stream_event_dossier_txt(
                    exported_at,
                    ev,
                    origin_profile,
                    destination_profile,
                );
                fs::write(&txt_path, txt)
                    .with_context(|| format!("Failed to write {}", txt_path.display()))?;

                let activity = format!(
                    "Exported Stream #{} ({} {}->{}) dossier -> {}, {}",
                    ev.id,
                    ev.protocol,
                    ev.src_ip,
                    ev.dst_ip,
                    json_path.display(),
                    txt_path.display()
                );
                let toast = format!(
                    "Exported Stream #{} dossier -> {}/items/{}.json + .txt",
                    ev.id, prefix, stem
                );
                Ok(ItemExportOutcome::Written { activity, toast })
            }
        }
    }

    fn write_endpoint_item_dossier(
        &self,
        is_origin: bool,
        ip: IpAddr,
        items_dir: &Path,
        exported_at: DateTime<Utc>,
        ts: &str,
        prefix: &str,
    ) -> Result<ItemExportOutcome> {
        let (file_prefix, role_label, dossier_type, ep, counterpart) = if is_origin {
            (
                "origin",
                "Origin",
                "origin_endpoint",
                self.origins.get(&ip),
                self.destinations.get(&ip),
            )
        } else {
            (
                "dest",
                "Destination",
                "destination_endpoint",
                self.destinations.get(&ip),
                self.origins.get(&ip),
            )
        };

        let Some(ep) = ep else {
            return Ok(ItemExportOutcome::NotFound(format!(
                "Selected {} {} no longer exists in catalog",
                role_label.to_lowercase(),
                ip
            )));
        };

        fs::create_dir_all(items_dir).with_context(|| {
            format!("Failed to create items export dir {}", items_dir.display())
        })?;

        let ip_sanitized = sanitize_ip_for_filename(ip);
        let base_stem = format!("{}-{}-{}", file_prefix, ip_sanitized, ts);
        let stem = unique_file_stem(items_dir, &base_stem, &["json", "txt"]);
        let json_path = items_dir.join(format!("{}.json", stem));
        let txt_path = items_dir.join(format!("{}.txt", stem));

        let mut matching_queue_items: Vec<&QueueItem> = self
            .queue
            .values()
            .filter(|item| item.key.remote_ip == ip || item.origin_ip == ip || item.destination_ip == ip)
            .collect();
        sort_queue_refs(&mut matching_queue_items, ExportQueueSort::Risk);

        let related_errors: Vec<&NetworkError> = self
            .errors
            .iter()
            .filter(|e| e.src_ip == Some(ip) || e.dst_ip == Some(ip))
            .collect();

        let advisory_firewall_snippet = if ep.scope == IpScope::Public
            && !self.local_ip_set.contains(&ip)
        {
            Some(build_advisory_firewall_snippet(ip))
        } else {
            None
        };

        let json_payload = serde_json::json!({
            "dossier_type": dossier_type,
            "exported_at": exported_at,
            "endpoint": ep,
            "counterpart_profile": counterpart,
            "matching_queue_items": matching_queue_items,
            "related_errors": related_errors,
            "advisory_firewall_snippet": advisory_firewall_snippet,
        });
        fs::write(&json_path, serde_json::to_string_pretty(&json_payload)?)
            .with_context(|| format!("Failed to write {}", json_path.display()))?;

        let txt = render_endpoint_dossier_txt(
            exported_at,
            role_label,
            ep,
            counterpart,
            &matching_queue_items,
            &related_errors,
            advisory_firewall_snippet.as_deref(),
        );
        fs::write(&txt_path, txt)
            .with_context(|| format!("Failed to write {}", txt_path.display()))?;

        let activity = format!(
            "Exported {} {} dossier ({} queue, {} errors) -> {}, {}",
            role_label,
            ip,
            matching_queue_items.len(),
            related_errors.len(),
            json_path.display(),
            txt_path.display()
        );
        let toast = format!(
            "Exported {} {} dossier -> {}/items/{}.json + .txt",
            role_label, ip, prefix, stem
        );
        Ok(ItemExportOutcome::Written { activity, toast })
    }

    fn log_activity(&mut self, severity: Severity, source: &str, message: impl Into<String>) {
        push_bounded(
            &mut self.activity_log,
            ActivityEntry {
                timestamp: Utc::now(),
                severity,
                source: source.to_string(),
                message: message.into(),
            },
            MAX_ACTIVITY_LOG,
        );
    }

    fn append_audit_record(&self, event_type: &str, payload: serde_json::Value) {
        if fs::create_dir_all(&self.data_dir).is_err() {
            return;
        }
        let log_path = self.data_dir.join("events.jsonl");
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
            let record = serde_json::json!({
                "timestamp": Utc::now().to_rfc3339(),
                "event_type": event_type,
                "data": payload,
            });
            if let Ok(line) = serde_json::to_string(&record) {
                let _ = writeln!(file, "{}", line);
            }
        }
    }
}

fn load_persisted_state(data_dir: &Path) -> (PersistedState, Option<String>) {
    let state_path = data_dir.join("catalog_state.json");
    if !state_path.exists() {
        return (PersistedState::default(), None);
    }
    match fs::read_to_string(&state_path) {
        Ok(content) => match serde_json::from_str::<PersistedState>(&content) {
            Ok(state) => {
                let msg = format!(
                    "Loaded persisted state: {} allowlisted pair(s), {} flagged threat IP(s)",
                    state.allowlisted_pairs.len() + state.allowlisted_ips.len(),
                    state.flagged_threat_ips.len()
                );
                (state, Some(msg))
            }
            Err(e) => (
                PersistedState::default(),
                Some(format!("Ignored malformed catalog_state.json: {e}")),
            ),
        },
        Err(e) => (
            PersistedState::default(),
            Some(format!("Could not read catalog_state.json: {e}")),
        ),
    }
}

fn extract_remote_and_local(
    ev: &TrafficEvent,
    local_ips: &HashSet<IpAddr>,
) -> (IpAddr, u16, u16) {
    match ev.direction {
        Direction::Outbound => (ev.dst_ip, ev.dst_port, ev.src_port),
        Direction::Inbound => {
            // If inbound looks like a reply from a server port (<49152) to our ephemeral port (>=49152),
            // key on the remote service port (`src_port`); otherwise key on the targeted local port (`dst_port`).
            let is_reply = ev.src_port < 49152
                && ev.dst_port >= 49152
                && ev
                    .tcp_flags
                    .as_deref()
                    .map(|f| f.trim().to_ascii_uppercase() != "SYN")
                    .unwrap_or(true);
            let key_port = if is_reply { ev.src_port } else { ev.dst_port };
            (ev.src_ip, key_port, ev.dst_port)
        }
        Direction::Local => (ev.dst_ip, ev.dst_port, ev.src_port),
        Direction::Unknown => {
            if local_ips.contains(&ev.dst_ip) && !local_ips.contains(&ev.src_ip) {
                (ev.src_ip, ev.dst_port, ev.dst_port)
            } else {
                (ev.dst_ip, ev.dst_port, ev.src_port)
            }
        }
    }
}

fn clean_hostname(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn bytes_to_kbps(bytes: u64) -> u64 {
    if bytes == 0 {
        0
    } else {
        // Round up tiny non-zero traffic to 1 KB/s so active links register cleanly on sparklines.
        bytes.saturating_add(1023) / 1024
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn format_bytes_compact(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1}GB", b / GB)
    } else if b >= MB {
        format!("{:.1}MB", b / MB)
    } else if b >= KB {
        format!("{:.1}KB", b / KB)
    } else {
        format!("{}B", bytes)
    }
}

fn format_endpoint(ip: IpAddr, port: Option<u16>) -> String {
    match port.filter(|&p| p != 0) {
        Some(p) => match ip {
            IpAddr::V4(v4) => format!("{}:{}", v4, p),
            IpAddr::V6(v6) => format!("[{}]:{}", v6, p),
        },
        None => ip.to_string(),
    }
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c == '\r' || c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    let trimmed = clean.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    if max_chars <= 3 {
        return trimmed.chars().take(max_chars).collect();
    }
    let prefix: String = trimmed.chars().take(max_chars - 3).collect();
    format!("{}...", prefix.trim_end())
}

fn format_u16_set_compact(set: &BTreeSet<u16>, max_items: usize) -> String {
    if set.is_empty() {
        return "-".to_string();
    }
    let shown: Vec<String> = set.iter().take(max_items).map(|p| p.to_string()).collect();
    if set.len() > max_items {
        format!("{}+{}", shown.join(","), set.len() - max_items)
    } else {
        shown.join(",")
    }
}

fn format_str_set_compact(set: &BTreeSet<String>, max_items: usize, max_item_chars: usize) -> String {
    if set.is_empty() {
        return "-".to_string();
    }
    let shown: Vec<String> = set
        .iter()
        .take(max_items)
        .map(|s| truncate_single_line(s, max_item_chars))
        .collect();
    if set.len() > max_items {
        format!("{}+{}", shown.join(","), set.len() - max_items)
    } else {
        shown.join(",")
    }
}

enum ItemExportOutcome {
    Written { activity: String, toast: String },
    NotFound(String),
}

fn queue_filter_matches(filter: ExportQueueFilter, verdict: TrustVerdict) -> bool {
    match filter {
        ExportQueueFilter::All => true,
        ExportQueueFilter::Threats => verdict == TrustVerdict::Threat,
        ExportQueueFilter::Suspicious => verdict == TrustVerdict::Suspicious,
        ExportQueueFilter::Unverified => verdict == TrustVerdict::Unverified,
        ExportQueueFilter::PendingAi => verdict == TrustVerdict::PendingAi,
        ExportQueueFilter::Dismissed => verdict == TrustVerdict::Dismissed,
        ExportQueueFilter::Verified => verdict == TrustVerdict::VerifiedBenign,
    }
}

fn queue_matches_search(item: &QueueItem, q: &str) -> bool {
    if item.origin_ip.to_string().to_lowercase().contains(q)
        || item.destination_ip.to_string().to_lowercase().contains(q)
        || item.origin_port.to_string().contains(q)
        || item.destination_port.to_string().contains(q)
        || item.protocol.to_string().to_lowercase().contains(q)
        || item.verdict.label().to_lowercase().contains(q)
        || item.id.to_string().contains(q)
    {
        return true;
    }
    if let Some(h) = &item.hostname {
        if h.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(p) = &item.process {
        if p.name.to_lowercase().contains(q) {
            return true;
        }
        if let Some(path) = &p.exe_path {
            if path.to_lowercase().contains(q) {
                return true;
            }
        }
    }
    if let Some(ai) = &item.ai_assessment {
        if ai.category.to_lowercase().contains(q) || ai.summary.to_lowercase().contains(q) {
            return true;
        }
    }
    item.heuristic_reasons
        .iter()
        .any(|r| r.to_lowercase().contains(q))
}

fn sort_queue_refs(items: &mut [&QueueItem], sort: ExportQueueSort) {
    items.sort_by(|a, b| match sort {
        ExportQueueSort::Risk => b
            .verdict
            .severity_rank()
            .cmp(&a.verdict.severity_rank())
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| b.id.cmp(&a.id)),
        ExportQueueSort::Recent => b
            .last_seen
            .cmp(&a.last_seen)
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.id.cmp(&a.id)),
        ExportQueueSort::Volume => b
            .bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets))
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.id.cmp(&a.id)),
    });
}

fn filter_and_sort_queue<'a>(
    queue: &'a [QueueItem],
    filter: ExportQueueFilter,
    sort: ExportQueueSort,
    search: &str,
) -> Vec<&'a QueueItem> {
    let q = search.trim().to_lowercase();
    let mut items: Vec<&'a QueueItem> = queue
        .iter()
        .filter(|item| queue_filter_matches(filter, item.verdict))
        .filter(|item| q.is_empty() || queue_matches_search(item, &q))
        .collect();
    sort_queue_refs(&mut items, sort);
    items
}

fn endpoint_matches_search(ep: &EndpointRecord, q: &str) -> bool {
    if ep.ip.to_string().to_lowercase().contains(q)
        || ep.scope.to_string().to_lowercase().contains(q)
        || ep.verdict.label().to_lowercase().contains(q)
    {
        return true;
    }
    if ep.hostnames.iter().any(|h| h.to_lowercase().contains(q)) {
        return true;
    }
    if ep.processes.iter().any(|p| p.to_lowercase().contains(q)) {
        return true;
    }
    if ep.ports_seen.iter().any(|p| p.to_string().contains(q)) {
        return true;
    }
    if let Some(cat) = &ep.ai_category {
        if cat.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(sum) = &ep.ai_summary {
        if sum.to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

fn filter_and_sort_endpoints<'a>(
    endpoints: &'a [EndpointRecord],
    sort: ExportEndpointSort,
    search: &str,
) -> Vec<&'a EndpointRecord> {
    let q = search.trim().to_lowercase();
    let mut items: Vec<&'a EndpointRecord> = endpoints
        .iter()
        .filter(|ep| q.is_empty() || endpoint_matches_search(ep, &q))
        .collect();
    items.sort_by(|a, b| match sort {
        ExportEndpointSort::Risk => b
            .risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.verdict.severity_rank().cmp(&a.verdict.severity_rank()))
            .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.ip.cmp(&b.ip)),
        ExportEndpointSort::Bytes => b
            .total_bytes()
            .cmp(&a.total_bytes())
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.ip.cmp(&b.ip)),
        ExportEndpointSort::Errors => b
            .error_count
            .cmp(&a.error_count)
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
            .then_with(|| a.ip.cmp(&b.ip)),
        ExportEndpointSort::Recent => b
            .last_seen
            .cmp(&a.last_seen)
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.total_bytes().cmp(&a.total_bytes()))
            .then_with(|| a.ip.cmp(&b.ip)),
    });
    items
}

fn error_matches_search(err: &NetworkError, q: &str) -> bool {
    if err.kind.to_string().to_lowercase().contains(q)
        || err.severity.to_string().to_lowercase().contains(q)
        || err.detail.to_lowercase().contains(q)
    {
        return true;
    }
    if let Some(ip) = err.src_ip {
        if ip.to_string().to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(ip) = err.dst_ip {
        if ip.to_string().to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(d) = &err.domain {
        if d.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(p) = &err.process {
        if p.name.to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

fn filter_errors<'a>(errors: &'a [NetworkError], search: &str) -> Vec<&'a NetworkError> {
    let q = search.trim().to_lowercase();
    errors
        .iter()
        .filter(|err| q.is_empty() || error_matches_search(err, &q))
        .collect()
}

fn stream_matches_search(ev: &TrafficEvent, q: &str) -> bool {
    if ev.src_ip.to_string().to_lowercase().contains(q)
        || ev.dst_ip.to_string().to_lowercase().contains(q)
        || ev.src_port.to_string().contains(q)
        || ev.dst_port.to_string().contains(q)
        || ev.protocol.to_string().to_lowercase().contains(q)
        || ev.direction.to_string().to_lowercase().contains(q)
    {
        return true;
    }
    if let Some(h) = &ev.hostname {
        if h.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(p) = &ev.process {
        if p.name.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(n) = &ev.note {
        if n.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(f) = &ev.tcp_flags {
        if f.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(s) = &ev.tcp_state {
        if s.to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

fn filter_stream<'a>(stream: &'a [TrafficEvent], search: &str) -> Vec<&'a TrafficEvent> {
    let q = search.trim().to_lowercase();
    stream
        .iter()
        .filter(|ev| q.is_empty() || stream_matches_search(ev, &q))
        .collect()
}

fn render_queue_csv(items: &[&QueueItem]) -> String {
    let mut csv = String::from(
        "id,verdict,risk_score,heuristic_score,direction,protocol,origin_ip,origin_port,destination_ip,destination_port,hostname,remote_scope,process,process_path,packets,bytes,related_errors,ai_category,ai_recommended_action,ai_summary,first_seen,last_seen\n",
    );
    for item in items {
        let host = item.hostname.as_deref().unwrap_or("");
        let proc_name = item
            .process
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or("unknown");
        let proc_path = item
            .process
            .as_ref()
            .and_then(|p| p.exe_path.as_deref())
            .unwrap_or("");
        let ai_cat = item
            .ai_assessment
            .as_ref()
            .map(|a| a.category.as_str())
            .unwrap_or("");
        let ai_act = item
            .ai_assessment
            .as_ref()
            .map(|a| a.recommended_action.as_str())
            .unwrap_or("");
        let ai_sum = item
            .ai_assessment
            .as_ref()
            .map(|a| a.summary.as_str())
            .unwrap_or("");

        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            item.id,
            csv_escape(item.verdict.label()),
            item.risk_score,
            item.heuristic_score,
            csv_escape(&item.direction.to_string()),
            csv_escape(&item.protocol.to_string()),
            item.origin_ip,
            item.origin_port,
            item.destination_ip,
            item.destination_port,
            csv_escape(host),
            csv_escape(&item.remote_scope.to_string()),
            csv_escape(proc_name),
            csv_escape(proc_path),
            item.packets,
            item.bytes,
            item.related_errors,
            csv_escape(ai_cat),
            csv_escape(ai_act),
            csv_escape(ai_sum),
            item.first_seen.to_rfc3339(),
            item.last_seen.to_rfc3339(),
        ));
    }
    csv
}

fn render_endpoints_csv(items: &[&EndpointRecord]) -> String {
    let mut csv = String::from(
        "ip,scope,hostnames,verdict,risk_score,user_verified,ports,protocols,processes,process_paths,bytes_in,bytes_out,packets_in,packets_out,flow_count,error_count,ai_category,ai_summary,first_seen,last_seen\n",
    );
    for ep in items {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            ep.ip,
            csv_escape(&ep.scope.to_string()),
            csv_escape(&join_str_set(&ep.hostnames)),
            csv_escape(ep.verdict.label()),
            ep.risk_score,
            ep.user_verified,
            csv_escape(&join_u16_set(&ep.ports_seen)),
            csv_escape(&join_protocol_set(&ep.protocols)),
            csv_escape(&join_str_set(&ep.processes)),
            csv_escape(&join_str_set(&ep.process_paths)),
            ep.bytes_in,
            ep.bytes_out,
            ep.packets_in,
            ep.packets_out,
            ep.flow_count,
            ep.error_count,
            csv_escape(ep.ai_category.as_deref().unwrap_or("")),
            csv_escape(ep.ai_summary.as_deref().unwrap_or("")),
            ep.first_seen.to_rfc3339(),
            ep.last_seen.to_rfc3339(),
        ));
    }
    csv
}

fn render_errors_csv(items: &[&NetworkError]) -> String {
    let mut csv = String::from(
        "id,timestamp,severity,kind,src_ip,src_port,dst_ip,dst_port,domain,process,detail\n",
    );
    for err in items {
        let src_ip = err.src_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let src_port = err.src_port.map(|p| p.to_string()).unwrap_or_default();
        let dst_ip = err.dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let dst_port = err.dst_port.map(|p| p.to_string()).unwrap_or_default();
        let domain = err.domain.as_deref().unwrap_or("");
        let process = err.process.as_ref().map(|p| p.name.as_str()).unwrap_or("");

        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            err.id,
            err.timestamp.to_rfc3339(),
            csv_escape(&err.severity.to_string()),
            csv_escape(&err.kind.to_string()),
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            csv_escape(domain),
            csv_escape(process),
            csv_escape(&err.detail),
        ));
    }
    csv
}

fn render_stream_csv(items: &[&TrafficEvent]) -> String {
    let mut csv = String::from(
        "id,timestamp,direction,protocol,src_ip,src_port,dst_ip,dst_port,bytes,packets,tcp_flags,tcp_state,hostname,process,interface,note\n",
    );
    for ev in items {
        let tcp_flags = ev.tcp_flags.as_deref().unwrap_or("");
        let tcp_state = ev.tcp_state.as_deref().unwrap_or("");
        let hostname = ev.hostname.as_deref().unwrap_or("");
        let process = ev.process.as_ref().map(|p| p.name.as_str()).unwrap_or("");
        let interface = ev.interface_name.as_deref().unwrap_or("");
        let note = ev.note.as_deref().unwrap_or("");

        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            ev.id,
            ev.timestamp.to_rfc3339(),
            csv_escape(&ev.direction.to_string()),
            csv_escape(&ev.protocol.to_string()),
            ev.src_ip,
            ev.src_port,
            ev.dst_ip,
            ev.dst_port,
            ev.bytes,
            ev.packets,
            csv_escape(tcp_flags),
            csv_escape(tcp_state),
            csv_escape(hostname),
            csv_escape(process),
            csv_escape(interface),
            csv_escape(note),
        ));
    }
    csv
}

fn build_queue_list_json(
    exported_at: DateTime<Utc>,
    filter: ExportQueueFilter,
    sort: ExportQueueSort,
    search: &str,
    items: &[&QueueItem],
) -> serde_json::Value {
    serde_json::json!({
        "exported_at": exported_at,
        "filter": filter,
        "sort": sort,
        "search": search.trim(),
        "count": items.len(),
        "items": items,
    })
}

fn build_endpoint_list_json(
    exported_at: DateTime<Utc>,
    catalog_kind: &str,
    sort: ExportEndpointSort,
    search: &str,
    items: &[&EndpointRecord],
) -> serde_json::Value {
    serde_json::json!({
        "exported_at": exported_at,
        "catalog": catalog_kind,
        "sort": sort,
        "search": search.trim(),
        "count": items.len(),
        "items": items,
    })
}

fn build_errors_list_json(
    exported_at: DateTime<Utc>,
    search: &str,
    items: &[&NetworkError],
) -> serde_json::Value {
    serde_json::json!({
        "exported_at": exported_at,
        "search": search.trim(),
        "count": items.len(),
        "items": items,
    })
}

fn build_stream_list_json(
    exported_at: DateTime<Utc>,
    search: &str,
    items: &[&TrafficEvent],
) -> serde_json::Value {
    serde_json::json!({
        "exported_at": exported_at,
        "search": search.trim(),
        "count": items.len(),
        "items": items,
    })
}

fn render_advisory_ps1(
    queue_items: &[&QueueItem],
    extra_flagged_ips: &[IpAddr],
    local_ip_set: &HashSet<IpAddr>,
    generated_at: DateTime<Utc>,
) -> String {
    let mut ps1 = String::new();
    ps1.push_str("# =============================================================================\n");
    ps1.push_str("# NetWatch — ADVISORY Windows Firewall Block Rules\n");
    ps1.push_str(&format!("# Generated: {}\n", generated_at.to_rfc3339()));
    ps1.push_str("# SAFETY NOTICE: All commands below are COMMENTED OUT by default.\n");
    ps1.push_str("# Review every IP carefully before uncommenting and running as Administrator.\n");
    ps1.push_str("# =============================================================================\n\n");

    let mut threat_ips: BTreeSet<IpAddr> = BTreeSet::new();
    for item in queue_items {
        if item.verdict == TrustVerdict::Threat
            && classify_ip_scope(item.key.remote_ip) != IpScope::Loopback
            && !local_ip_set.contains(&item.key.remote_ip)
        {
            threat_ips.insert(item.key.remote_ip);
        }
    }
    for &flagged in extra_flagged_ips {
        if classify_ip_scope(flagged) != IpScope::Loopback && !local_ip_set.contains(&flagged) {
            threat_ips.insert(flagged);
        }
    }

    if threat_ips.is_empty() {
        ps1.push_str("# No Threat-rated remote IPs were present at export time.\n");
    } else {
        for ip in threat_ips {
            let reason = queue_items
                .iter()
                .find(|i| i.key.remote_ip == ip)
                .map(|i| {
                    let summary = i
                        .ai_assessment
                        .as_ref()
                        .map(|a| a.summary.as_str())
                        .or_else(|| i.heuristic_reasons.first().map(|s| s.as_str()))
                        .unwrap_or("Threat-rated endpoint");
                    let clean_summary = summary.replace(['\r', '\n'], " ");
                    let clean_proc = i.key.process_name.replace(['\r', '\n'], " ");
                    format!("risk={}, process={}, {}", i.risk_score, clean_proc, clean_summary)
                })
                .unwrap_or_else(|| "User-flagged threat IP".to_string());

            ps1.push_str(&format!("# Target IP: {} ({})\n", ip, reason));
            ps1.push_str(&format!(
                "# New-NetFirewallRule -DisplayName \"NetWatch-Block-{}-Out\" -Direction Outbound -RemoteAddress {} -Action Block\n",
                ip, ip
            ));
            ps1.push_str(&format!(
                "# New-NetFirewallRule -DisplayName \"NetWatch-Block-{}-In\" -Direction Inbound -RemoteAddress {} -Action Block\n\n",
                ip, ip
            ));
        }
    }

    ps1
}

fn build_advisory_firewall_snippet(ip: IpAddr) -> String {
    format!(
        "# SAFETY NOTICE: Advisory only — review carefully before uncommenting and running as Administrator.\n\
         # New-NetFirewallRule -DisplayName \"NetWatch-Block-{ip}-Out\" -Direction Outbound -RemoteAddress {ip} -Action Block\n\
         # New-NetFirewallRule -DisplayName \"NetWatch-Block-{ip}-In\" -Direction Inbound -RemoteAddress {ip} -Action Block",
        ip = ip
    )
}

#[allow(clippy::too_many_arguments)]
fn render_queue_item_dossier_txt(
    exported_at: DateTime<Utc>,
    item: &QueueItem,
    distinct_ports: &[u16],
    is_allowlisted: bool,
    is_user_flagged_threat: bool,
    origin_profile: Option<&EndpointRecord>,
    destination_profile: Option<&EndpointRecord>,
    related_errors: &[&NetworkError],
    advisory_firewall_snippet: Option<&str>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "=============================================================================");
    let _ = writeln!(out, "NETWATCH — THREAT QUEUE ITEM DOSSIER (#{})", item.id);
    let _ = writeln!(out, "Exported: {}", exported_at.to_rfc3339());
    let _ = writeln!(out, "=============================================================================\n");

    let _ = writeln!(out, "[VERDICT & RISK]");
    let _ = writeln!(out, "  Verdict          : {}", item.verdict.label());
    let _ = writeln!(out, "  Risk Score       : {}/100", item.risk_score);
    let _ = writeln!(out, "  Heuristic Score  : {}/100", item.heuristic_score);
    let _ = writeln!(out, "  Allowlisted      : {}", is_allowlisted);
    let _ = writeln!(out, "  User Flagged     : {}", is_user_flagged_threat);
    if let Some(ref note) = item.user_note {
        let _ = writeln!(out, "  User Note        : {}", note);
    }

    let _ = writeln!(out, "\n[FLOW & PROCESS]");
    let _ = writeln!(out, "  Direction        : {}", item.direction);
    let _ = writeln!(out, "  Protocol         : {}", item.protocol);
    let _ = writeln!(out, "  Remote IP        : {} ({})", item.key.remote_ip, item.remote_scope);
    let _ = writeln!(
        out,
        "  Origin           : {}",
        format_endpoint(item.origin_ip, (item.origin_port != 0).then_some(item.origin_port))
    );
    let _ = writeln!(
        out,
        "  Destination      : {}",
        format_endpoint(
            item.destination_ip,
            (item.destination_port != 0).then_some(item.destination_port)
        )
    );
    let _ = writeln!(
        out,
        "  Hostname         : {}",
        item.hostname.as_deref().unwrap_or("(unresolved)")
    );
    if let Some(ref proc_info) = item.process {
        let _ = writeln!(out, "  Process          : {} (PID {})", proc_info.name, proc_info.pid);
        let _ = writeln!(
            out,
            "  Executable Path  : {}",
            proc_info.exe_path.as_deref().unwrap_or("(unknown)")
        );
    } else {
        let _ = writeln!(out, "  Process          : {}", item.key.process_name);
    }
    let _ = writeln!(out, "  First Seen       : {}", item.first_seen.to_rfc3339());
    let _ = writeln!(out, "  Last Seen        : {}", item.last_seen.to_rfc3339());
    let _ = writeln!(
        out,
        "  Volume           : {} ({} bytes, {} packets)",
        format_bytes_compact(item.bytes),
        item.bytes,
        item.packets
    );
    let _ = writeln!(out, "  Related Errors   : {}", item.related_errors);
    if !distinct_ports.is_empty() {
        let ports_str: Vec<String> = distinct_ports.iter().map(|p| p.to_string()).collect();
        let _ = writeln!(out, "  Distinct Ports   : {}", ports_str.join(", "));
    }

    let _ = writeln!(out, "\n[HEURISTIC SIGNALS ({})]", item.heuristic_reasons.len());
    if item.heuristic_reasons.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for reason in &item.heuristic_reasons {
            let _ = writeln!(out, "  - {}", reason);
        }
    }

    let _ = writeln!(out, "\n[AI ASSESSMENT]");
    if let Some(ref ai) = item.ai_assessment {
        let _ = writeln!(out, "  AI Verdict       : {:?}", ai.verdict);
        let _ = writeln!(out, "  AI Risk Score    : {}/100", ai.risk_score);
        let _ = writeln!(out, "  Category         : {}", ai.category);
        let _ = writeln!(out, "  Recommended Act. : {}", ai.recommended_action);
        let _ = writeln!(out, "  Model            : {} ({} ms)", ai.model_name, ai.latency_ms);
        let _ = writeln!(out, "  Assessed At      : {}", ai.assessed_at.to_rfc3339());
        let _ = writeln!(out, "  Summary          : {}", ai.summary);
    } else {
        out.push_str("  (no AI assessment recorded yet)\n");
    }

    if let Some(ep) = origin_profile {
        out.push('\n');
        append_endpoint_profile_txt(&mut out, "ORIGIN ENDPOINT PROFILE", ep);
    }
    if let Some(ep) = destination_profile {
        out.push('\n');
        append_endpoint_profile_txt(&mut out, "DESTINATION ENDPOINT PROFILE", ep);
    }

    out.push('\n');
    append_related_errors_txt(&mut out, related_errors);

    if let Some(snippet) = advisory_firewall_snippet {
        let _ = writeln!(out, "\n[ADVISORY WINDOWS FIREWALL SNIPPET (COMMENTED OUT)]");
        let _ = writeln!(out, "{}", snippet);
    }

    out
}

fn render_endpoint_dossier_txt(
    exported_at: DateTime<Utc>,
    role_label: &str,
    ep: &EndpointRecord,
    counterpart: Option<&EndpointRecord>,
    matching_queue_items: &[&QueueItem],
    related_errors: &[&NetworkError],
    advisory_firewall_snippet: Option<&str>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "=============================================================================");
    let _ = writeln!(
        out,
        "NETWATCH — {} ENDPOINT DOSSIER ({})",
        role_label.to_ascii_uppercase(),
        ep.ip
    );
    let _ = writeln!(out, "Exported: {}", exported_at.to_rfc3339());
    let _ = writeln!(out, "=============================================================================\n");

    append_endpoint_profile_txt(&mut out, &format!("{} PROFILE", role_label.to_ascii_uppercase()), ep);

    if let Some(other) = counterpart {
        let other_label = if role_label.eq_ignore_ascii_case("Origin") {
            "COUNTERPART DESTINATION PROFILE"
        } else {
            "COUNTERPART ORIGIN PROFILE"
        };
        out.push('\n');
        append_endpoint_profile_txt(&mut out, other_label, other);
    }

    let _ = writeln!(
        out,
        "\n[MATCHING THREAT QUEUE ITEMS ({})]",
        matching_queue_items.len()
    );
    append_queue_summary_lines_txt(&mut out, matching_queue_items);

    out.push('\n');
    append_related_errors_txt(&mut out, related_errors);

    if let Some(snippet) = advisory_firewall_snippet {
        let _ = writeln!(out, "\n[ADVISORY WINDOWS FIREWALL SNIPPET (COMMENTED OUT)]");
        let _ = writeln!(out, "{}", snippet);
    }

    out
}

fn render_error_dossier_txt(
    exported_at: DateTime<Utc>,
    err: &NetworkError,
    src_endpoint: Option<&EndpointRecord>,
    dst_endpoint: Option<&EndpointRecord>,
    related_queue_items: &[&QueueItem],
) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(1536);
    let _ = writeln!(out, "=============================================================================");
    let _ = writeln!(out, "NETWATCH — NETWORK ERROR DOSSIER (#{})", err.id);
    let _ = writeln!(out, "Exported: {}", exported_at.to_rfc3339());
    let _ = writeln!(out, "=============================================================================\n");

    let _ = writeln!(out, "[ERROR DETAILS]");
    let _ = writeln!(out, "  Error ID         : #{}", err.id);
    let _ = writeln!(out, "  Timestamp        : {}", err.timestamp.to_rfc3339());
    let _ = writeln!(out, "  Severity         : {}", err.severity);
    let _ = writeln!(out, "  Kind             : {}", err.kind);
    let _ = writeln!(
        out,
        "  Source           : {}",
        err.src_ip
            .map(|ip| format_endpoint(ip, err.src_port))
            .unwrap_or_else(|| "(none)".to_string())
    );
    let _ = writeln!(
        out,
        "  Destination      : {}",
        err.dst_ip
            .map(|ip| format_endpoint(ip, err.dst_port))
            .unwrap_or_else(|| "(none)".to_string())
    );
    let _ = writeln!(
        out,
        "  Domain           : {}",
        err.domain.as_deref().unwrap_or("(none)")
    );
    if let Some(ref p) = err.process {
        let _ = writeln!(out, "  Process          : {} (PID {})", p.name, p.pid);
        if let Some(ref path) = p.exe_path {
            let _ = writeln!(out, "  Executable Path  : {}", path);
        }
    } else {
        let _ = writeln!(out, "  Process          : (unknown)");
    }
    let _ = writeln!(out, "  Detail           : {}", err.detail);

    if let Some(ep) = src_endpoint {
        out.push('\n');
        append_endpoint_profile_txt(&mut out, "SOURCE ENDPOINT CONTEXT", ep);
    }
    if let Some(ep) = dst_endpoint {
        out.push('\n');
        append_endpoint_profile_txt(&mut out, "DESTINATION ENDPOINT CONTEXT", ep);
    }

    if !related_queue_items.is_empty() {
        let _ = writeln!(
            out,
            "\n[RELATED THREAT QUEUE ITEMS ({})]",
            related_queue_items.len()
        );
        append_queue_summary_lines_txt(&mut out, related_queue_items);
    }

    out
}

fn render_stream_event_dossier_txt(
    exported_at: DateTime<Utc>,
    ev: &TrafficEvent,
    origin_profile: Option<&EndpointRecord>,
    destination_profile: Option<&EndpointRecord>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(1536);
    let _ = writeln!(out, "=============================================================================");
    let _ = writeln!(out, "NETWATCH — LIVE STREAM EVENT DOSSIER (#{})", ev.id);
    let _ = writeln!(out, "Exported: {}", exported_at.to_rfc3339());
    let _ = writeln!(out, "=============================================================================\n");

    let _ = writeln!(out, "[TRAFFIC EVENT]");
    let _ = writeln!(out, "  Event ID         : #{}", ev.id);
    let _ = writeln!(out, "  Timestamp        : {}", ev.timestamp.to_rfc3339());
    let _ = writeln!(out, "  Direction        : {}", ev.direction);
    let _ = writeln!(out, "  Protocol         : {}", ev.protocol);
    let _ = writeln!(
        out,
        "  Source           : {}",
        format_endpoint(ev.src_ip, (ev.src_port != 0).then_some(ev.src_port))
    );
    let _ = writeln!(
        out,
        "  Destination      : {}",
        format_endpoint(ev.dst_ip, (ev.dst_port != 0).then_some(ev.dst_port))
    );
    let _ = writeln!(
        out,
        "  Volume           : {} ({} bytes, {} packets)",
        format_bytes_compact(ev.bytes),
        ev.bytes,
        ev.packets
    );
    let _ = writeln!(
        out,
        "  TCP Flags        : {}",
        ev.tcp_flags.as_deref().unwrap_or("(none)")
    );
    let _ = writeln!(
        out,
        "  TCP State        : {}",
        ev.tcp_state.as_deref().unwrap_or("(none)")
    );
    let _ = writeln!(
        out,
        "  Hostname         : {}",
        ev.hostname.as_deref().unwrap_or("(unresolved)")
    );
    if let Some(ref p) = ev.process {
        let _ = writeln!(out, "  Process          : {} (PID {})", p.name, p.pid);
        if let Some(ref path) = p.exe_path {
            let _ = writeln!(out, "  Executable Path  : {}", path);
        }
    } else {
        let _ = writeln!(out, "  Process          : (unknown)");
    }
    let _ = writeln!(
        out,
        "  Interface        : {}",
        ev.interface_name.as_deref().unwrap_or("(unknown)")
    );
    if let Some(ref note) = ev.note {
        let _ = writeln!(out, "  Note             : {}", note);
    }

    if let Some(ep) = origin_profile {
        out.push('\n');
        append_endpoint_profile_txt(&mut out, "ORIGIN ENDPOINT PROFILE", ep);
    }
    if let Some(ep) = destination_profile {
        out.push('\n');
        append_endpoint_profile_txt(&mut out, "DESTINATION ENDPOINT PROFILE", ep);
    }

    out
}

fn append_endpoint_profile_txt(out: &mut String, heading: &str, ep: &EndpointRecord) {
    use std::fmt::Write as _;

    let _ = writeln!(out, "[{}]", heading);
    let _ = writeln!(out, "  IP Address       : {}", ep.ip);
    let _ = writeln!(out, "  Scope            : {}", ep.scope);
    let _ = writeln!(out, "  Verdict          : {} (risk {}/100)", ep.verdict.label(), ep.risk_score);
    let _ = writeln!(out, "  User Verified    : {}", ep.user_verified);
    let _ = writeln!(
        out,
        "  Hostnames        : {}",
        if ep.hostnames.is_empty() {
            "(none)".to_string()
        } else {
            join_str_set(&ep.hostnames)
        }
    );
    let _ = writeln!(
        out,
        "  Ports Seen       : {}",
        if ep.ports_seen.is_empty() {
            "(none)".to_string()
        } else {
            join_u16_set(&ep.ports_seen)
        }
    );
    let _ = writeln!(
        out,
        "  Protocols        : {}",
        if ep.protocols.is_empty() {
            "(none)".to_string()
        } else {
            join_protocol_set(&ep.protocols)
        }
    );
    let _ = writeln!(
        out,
        "  Processes        : {}",
        if ep.processes.is_empty() {
            "(none)".to_string()
        } else {
            join_str_set(&ep.processes)
        }
    );
    if !ep.process_paths.is_empty() {
        let _ = writeln!(out, "  Process Paths    : {}", join_str_set(&ep.process_paths));
    }
    let _ = writeln!(
        out,
        "  Traffic Volume   : IN {} ({} pkts) | OUT {} ({} pkts) | Flows: {} | Errors: {}",
        format_bytes_compact(ep.bytes_in),
        ep.packets_in,
        format_bytes_compact(ep.bytes_out),
        ep.packets_out,
        ep.flow_count,
        ep.error_count
    );
    let _ = writeln!(out, "  First Seen       : {}", ep.first_seen.to_rfc3339());
    let _ = writeln!(out, "  Last Seen        : {}", ep.last_seen.to_rfc3339());
    if let Some(ref cat) = ep.ai_category {
        let _ = writeln!(out, "  AI Category      : {}", cat);
    }
    if let Some(ref sum) = ep.ai_summary {
        let _ = writeln!(out, "  AI Summary       : {}", sum);
    }
}

fn append_queue_summary_lines_txt(out: &mut String, items: &[&QueueItem]) {
    use std::fmt::Write as _;

    if items.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for item in items {
        let proc_name = item
            .process
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or(item.key.process_name.as_str());
        let host = item
            .hostname
            .as_deref()
            .map(|h| format!(" ({})", h))
            .unwrap_or_default();
        let detail = item
            .ai_assessment
            .as_ref()
            .map(|a| format!("[{}] {}", a.category, a.summary))
            .or_else(|| {
                if item.heuristic_reasons.is_empty() {
                    None
                } else {
                    Some(item.heuristic_reasons.join("; "))
                }
            })
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  - #{} [{} risk={}] {} {} {}:{} -> {}:{}{} proc={} bytes={} pkts={} errs={}",
            item.id,
            item.verdict.label(),
            item.risk_score,
            item.direction,
            item.protocol,
            item.origin_ip,
            item.origin_port,
            item.destination_ip,
            item.destination_port,
            host,
            proc_name,
            item.bytes,
            item.packets,
            item.related_errors,
        );
        if !detail.is_empty() {
            let _ = writeln!(out, "      {}", detail);
        }
    }
}

fn append_related_errors_txt(out: &mut String, errors: &[&NetworkError]) {
    use std::fmt::Write as _;

    let _ = writeln!(out, "[RELATED NETWORK ERRORS ({})]", errors.len());
    if errors.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for err in errors {
        let src = err
            .src_ip
            .map(|ip| format_endpoint(ip, err.src_port))
            .unwrap_or_else(|| "-".to_string());
        let dst = err
            .dst_ip
            .map(|ip| format_endpoint(ip, err.dst_port))
            .unwrap_or_else(|| "-".to_string());
        let dom = err
            .domain
            .as_deref()
            .map(|d| format!(" domain={}", d))
            .unwrap_or_default();
        let proc_str = err
            .process
            .as_ref()
            .map(|p| format!(" proc={}", p.name))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  - #{} [{}] {} {} {} -> {}{}{} | {}",
            err.id,
            err.severity,
            err.timestamp.to_rfc3339(),
            err.kind,
            src,
            dst,
            dom,
            proc_str,
            err.detail
        );
    }
}

fn sanitize_ip_for_filename(ip: IpAddr) -> String {
    ip.to_string()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn display_export_prefix(export_dir: &Path) -> String {
    if export_dir.is_relative() {
        export_dir.to_string_lossy().replace('\\', "/")
    } else {
        export_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("exports")
            .to_string()
    }
}

fn unique_file_stem(dir: &Path, base_stem: &str, exts: &[&str]) -> String {
    let collides = |stem: &str| {
        exts.iter()
            .any(|ext| dir.join(format!("{}.{}", stem, ext)).exists())
    };
    if !collides(base_stem) {
        return base_stem.to_string();
    }
    for n in 2..=999 {
        let candidate = format!("{}-{}", base_stem, n);
        if !collides(&candidate) {
            return candidate;
        }
    }
    base_stem.to_string()
}

fn unique_subdir_path(dir: &Path, base_name: &str) -> PathBuf {
    let initial = dir.join(base_name);
    if !initial.exists() {
        return initial;
    }
    for n in 2..=999 {
        let candidate = dir.join(format!("{}-{}", base_name, n));
        if !candidate.exists() {
            return candidate;
        }
    }
    initial
}

fn pluralize<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 {
        singular
    } else {
        plural
    }
}

fn join_str_set(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(";")
}

fn join_u16_set(set: &BTreeSet<u16>) -> String {
    set.iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(";")
}

fn format_duration_compact(total_secs: i64) -> String {
    let secs = total_secs.max(0);
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {:02}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

fn join_protocol_set(set: &BTreeSet<Protocol>) -> String {
    set.iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(";")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AiAssessment, AiVerdictLabel, ProcessInfo};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_config() -> (AppConfig, PathBuf) {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "netwatch_ai_catalog_test_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&root);
        let mut cfg = AppConfig::default();
        cfg.data_dir = root.join("data");
        cfg.export_dir = root.join("exports");
        (cfg, root)
    }

    fn make_traffic(
        src: [u8; 4],
        src_port: u16,
        dst: [u8; 4],
        dst_port: u16,
        dir: Direction,
        proto: Protocol,
        hostname: Option<&str>,
        proc_info: Option<ProcessInfo>,
    ) -> TrafficEvent {
        TrafficEvent {
            id: 0,
            timestamp: Utc::now(),
            direction: dir,
            protocol: proto,
            src_ip: IpAddr::V4(Ipv4Addr::from(src)),
            src_port,
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
            dst_port,
            bytes: 1500,
            packets: 3,
            tcp_flags: Some("SYN".to_string()),
            tcp_state: Some("ESTABLISHED".to_string()),
            hostname: hostname.map(|s| s.to_string()),
            process: proc_info,
            interface_name: Some("Wi-Fi".to_string()),
            note: None,
        }
    }

    #[test]
    fn ingestion_deduplication_and_dns_retroactive_enrichment() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::RawPacketAndProcess,
            vec![local_ip],
        );

        let (ai_tx, mut ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        let remote = [185, 220, 101, 42];
        let proc_drop = ProcessInfo {
            pid: 777,
            name: "upd_svc.exe".to_string(),
            exe_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()),
        };

        // Ingest 3 packets on the same flow -> should deduplicate into 1 QueueItem and 1 AI request.
        for _ in 0..3 {
            let ev = make_traffic(
                [10, 0, 0, 165],
                54000,
                remote,
                4444,
                Direction::Outbound,
                Protocol::Tcp,
                None,
                Some(proc_drop.clone()),
            );
            catalog.ingest_capture_event(CaptureEvent::Traffic(ev), Some(&ai_tx));
        }

        let snap = catalog.snapshot();
        assert_eq!(snap.queue.len(), 1);
        assert_eq!(snap.queue[0].packets, 9);
        assert_eq!(snap.queue[0].bytes, 4500);
        assert_eq!(snap.queue[0].verdict, TrustVerdict::PendingAi);
        assert!(snap.queue[0].hostname.is_none());

        // Exactly one AI request queued despite 3 ingested traffic events.
        assert!(ai_rx.try_recv().is_ok());
        assert!(ai_rx.try_recv().is_err());

        // Retroactive DNS enrichment updates Origins/Destinations, QueueItem, and Live Stream!
        let remote_ip = IpAddr::V4(Ipv4Addr::from(remote));
        catalog.ingest_capture_event(
            CaptureEvent::DnsMapping {
                ip: remote_ip,
                domain: "C2.BadDomain.example.".to_string(),
            },
            Some(&ai_tx),
        );

        let snap2 = catalog.snapshot();
        assert_eq!(
            snap2.queue[0].hostname.as_deref(),
            Some("c2.baddomain.example")
        );
        let dest = snap2
            .destinations
            .iter()
            .find(|d| d.ip == remote_ip)
            .expect("destination endpoint recorded");
        assert!(dest.hostnames.contains("c2.baddomain.example"));
        assert_eq!(
            snap2.live_stream[0].hostname.as_deref(),
            Some("c2.baddomain.example")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ai_verdict_auto_verifies_low_risk_and_retains_threats() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog = TrafficCatalog::new(
            &cfg,
            false,
            CaptureMode::ConnectionAndMib,
            vec![local_ip],
        );
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        // Flow 1: Raw public IP on 443 from chrome.exe (heuristic score = 20 -> queued as PendingAi).
        let chrome = ProcessInfo {
            pid: 1001,
            name: "chrome.exe".to_string(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        };
        let ev_benign = make_traffic(
            [10, 0, 0, 165],
            51000,
            [142, 250, 190, 78],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(chrome),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_benign), Some(&ai_tx));
        let q_benign = catalog.snapshot().queue[0].clone();
        assert!(q_benign.heuristic_score < 40);

        // Apply VerifiedBenign AI result -> auto-removed from active queue, endpoint marked VerifiedBenign!
        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_benign.id,
            key: q_benign.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::VerifiedBenign,
                risk_score: 8,
                category: "Google Cloud HTTPS".to_string(),
                summary: "Routine browser HTTPS traffic to Google edge server.".to_string(),
                recommended_action: "allow".to_string(),
                latency_ms: 35,
                assessed_at: Utc::now(),
                model_name: "Qwen2.5-1.5B".to_string(),
            },
        });

        let snap = catalog.snapshot();
        assert!(snap.queue.is_empty(), "auto-verified item should leave active queue");
        assert!(snap.verdict_counts.verified >= 1);
        let google_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78));
        let ep = snap.destinations.iter().find(|e| e.ip == google_ip).unwrap();
        assert_eq!(ep.verdict, TrustVerdict::VerifiedBenign);

        // Flow 2: Suspicious Temp exe on port 4444 -> AI returns Threat -> stays in queue at top.
        let bad_proc = ProcessInfo {
            pid: 9999,
            name: "upd.exe".to_string(),
            exe_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\upd.exe".to_string()),
        };
        let ev_threat = make_traffic(
            [10, 0, 0, 165],
            52000,
            [198, 51, 100, 99],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            None,
            Some(bad_proc),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_threat), Some(&ai_tx));
        let q_threat = catalog.snapshot().queue[0].clone();

        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_threat.id,
            key: q_threat.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Threat,
                risk_score: 96,
                category: "Reverse Shell C2".to_string(),
                summary: "Temp binary attempting reverse shell on port 4444.".to_string(),
                recommended_action: "block".to_string(),
                latency_ms: 48,
                assessed_at: Utc::now(),
                model_name: "Qwen2.5-1.5B".to_string(),
            },
        });

        let snap2 = catalog.snapshot();
        assert_eq!(snap2.queue.len(), 1);
        assert_eq!(snap2.queue[0].verdict, TrustVerdict::Threat);
        assert_eq!(snap2.queue[0].risk_score, 96);
        assert_eq!(snap2.verdict_counts.threat, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_flag_dismiss_persistence_and_export_work_end_to_end() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::DemoSimulation,
            vec![local_ip],
        );

        let ps = ProcessInfo {
            pid: 5150,
            name: "powershell.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
        };

        // Queue item 1 -> will be Verified & persisted to allowlist.
        let ev1 = make_traffic(
            [10, 0, 0, 165],
            50001,
            [203, 0, 113, 10],
            443,
            Direction::Outbound,
            Protocol::Tls,
            Some("api.internal.example"),
            Some(ps.clone()),
        );
        // Queue item 2 -> will be Flagged as Threat & exported to advisory PS1.
        let ev2 = make_traffic(
            [10, 0, 0, 165],
            50002,
            [203, 0, 113, 20],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            None,
            Some(ps.clone()),
        );
        // Queue item 3 -> will be Dismissed then cleared.
        let ev3 = make_traffic(
            [10, 0, 0, 165],
            50003,
            [203, 0, 113, 30],
            8443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(ps.clone()),
        );

        catalog.ingest_capture_event(CaptureEvent::Traffic(ev1.clone()), Some(&ai_tx));
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev2), Some(&ai_tx));
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev3), Some(&ai_tx));

        let items = catalog.snapshot().queue;
        assert_eq!(items.len(), 3);

        let id1 = items
            .iter()
            .find(|i| i.key.remote_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
            .unwrap()
            .id;
        let id2 = items
            .iter()
            .find(|i| i.key.remote_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)))
            .unwrap()
            .id;
        let id3 = items
            .iter()
            .find(|i| i.key.remote_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30)))
            .unwrap()
            .id;

        // Verify item 1.
        let toast_v = catalog.handle_user_action(UserAction::VerifyQueueItem(id1), Some(&ai_tx));
        assert!(toast_v.contains("Verified & allowlisted"));
        assert!(cfg.data_dir.join("catalog_state.json").exists());

        // Flag item 2 as Threat.
        let toast_f = catalog.handle_user_action(UserAction::FlagThreatQueueItem(id2), Some(&ai_tx));
        assert!(toast_f.contains("THREAT"));

        // Dismiss item 3.
        let toast_d = catalog.handle_user_action(UserAction::DismissQueueItem(id3), Some(&ai_tx));
        assert!(toast_d.contains("Dismissed"));

        // Export snapshot -> JSON, CSV, and commented-out advisory PS1 created!
        let toast_e = catalog.handle_user_action(UserAction::ExportSnapshot, Some(&ai_tx));
        assert!(toast_e.contains("Exported"));

        let exported_files: Vec<String> = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(exported_files.iter().any(|f| f.ends_with(".json")));
        assert!(exported_files.iter().any(|f| f.ends_with(".csv")));
        let ps1_file = exported_files
            .iter()
            .find(|f| f.ends_with(".ps1"))
            .expect("advisory ps1 generated");
        let ps1_text = fs::read_to_string(cfg.export_dir.join(ps1_file)).unwrap();
        assert!(ps1_text.contains("# New-NetFirewallRule"));
        assert!(ps1_text.contains("203.0.113.20"));
        assert!(
            !ps1_text
                .lines()
                .any(|line| line.trim_start().starts_with("New-NetFirewallRule")),
            "advisory firewall commands must NEVER be uncommented"
        );

        // Clear dismissed removes item 3, leaving item 2 (Threat) and item 1 (user-verified, retained so it can be toggled/reverted).
        catalog.handle_user_action(UserAction::ClearDismissed, Some(&ai_tx));
        let remaining = catalog.snapshot().queue;
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].verdict, TrustVerdict::Threat);
        assert_eq!(remaining[1].verdict, TrustVerdict::VerifiedBenign);
        assert!(remaining[1].user_verified);

        // Reload a fresh TrafficCatalog from disk -> verify allowlist & threat flags persisted!
        let mut reloaded = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::DemoSimulation,
            vec![local_ip],
        );
        // Re-ingesting ev1 (allowlisted IP+process) should NOT re-queue!
        reloaded.ingest_capture_event(CaptureEvent::Traffic(ev1), Some(&ai_tx));
        assert!(
            reloaded.snapshot().queue.is_empty(),
            "allowlisted (IP, process) should stay verified across restarts"
        );

        // Tick 1s sparklines.
        reloaded.tick_1s();
        assert_eq!(reloaded.snapshot().rx_history_kbps.len(), 60);
        assert_eq!(reloaded.snapshot().tx_history_kbps.len(), 60);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reversible_verify_flag_dismiss_revert_and_endpoint_toggles() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::DemoSimulation,
            vec![local_ip],
        );

        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22));
        let ev_a = make_traffic(
            [10, 0, 0, 165],
            52001,
            [198, 51, 100, 11],
            8080,
            Direction::Outbound,
            Protocol::Tcp,
            None,
            Some(ProcessInfo {
                pid: 4101,
                name: "tool_a.exe".to_string(),
                exe_path: Some("C:\\Temp\\tool_a.exe".to_string()),
            }),
        );
        let ev_b = make_traffic(
            [10, 0, 0, 165],
            52002,
            [198, 51, 100, 22],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            None,
            Some(ProcessInfo {
                pid: 4102,
                name: "tool_b.exe".to_string(),
                exe_path: Some("C:\\Temp\\tool_b.exe".to_string()),
            }),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_a), Some(&ai_tx));
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_b), Some(&ai_tx));

        let snap0 = catalog.snapshot();
        let item_a = snap0.queue.iter().find(|i| i.key.remote_ip == ip_a).unwrap().clone();
        let item_b = snap0.queue.iter().find(|i| i.key.remote_ip == ip_b).unwrap().clone();
        let orig_a_verdict = item_a.verdict;
        let orig_a_risk = item_a.risk_score;
        let orig_b_verdict = item_b.verdict;
        let orig_b_risk = item_b.risk_score;

        // 1. Toggle Verify -> VerifiedBenign (stays in queue for reverting!) -> Toggle Verify again -> reverted!
        let m1 = catalog.handle_user_action(UserAction::VerifyQueueItem(item_a.id), Some(&ai_tx));
        assert!(m1.contains("Verified & allowlisted"));
        let s1 = catalog.snapshot();
        let qa1 = s1.queue.iter().find(|i| i.id == item_a.id).expect("verified item must remain visible in queue");
        assert_eq!(qa1.verdict, TrustVerdict::VerifiedBenign);
        assert!(qa1.user_verified);
        assert!(s1.allowlisted_pairs.iter().any(|(ip, _)| *ip == ip_a));

        let m2 = catalog.handle_user_action(UserAction::VerifyQueueItem(item_a.id), Some(&ai_tx));
        assert!(m2.contains("Reverted verification"));
        let s2 = catalog.snapshot();
        let qa2 = s2.queue.iter().find(|i| i.id == item_a.id).unwrap();
        assert_eq!(qa2.verdict, orig_a_verdict);
        assert_eq!(qa2.risk_score, orig_a_risk);
        assert!(!qa2.user_verified);
        assert!(!s2.allowlisted_pairs.iter().any(|(ip, _)| *ip == ip_a));

        // 2. Toggle Flag -> Threat (90+) & flagged_threat_ips -> Toggle Flag again -> cleanly reverted!
        let f1 = catalog.handle_user_action(UserAction::FlagThreatQueueItem(item_a.id), Some(&ai_tx));
        assert!(f1.contains("THREAT"));
        let sf1 = catalog.snapshot();
        assert!(sf1.flagged_threat_ips.contains(&ip_a));
        assert_eq!(sf1.queue.iter().find(|i| i.id == item_a.id).unwrap().verdict, TrustVerdict::Threat);

        let f2 = catalog.handle_user_action(UserAction::FlagThreatQueueItem(item_a.id), Some(&ai_tx));
        assert!(f2.contains("Reverted THREAT flag"));
        let sf2 = catalog.snapshot();
        assert!(!sf2.flagged_threat_ips.contains(&ip_a));
        let qa_unflagged = sf2.queue.iter().find(|i| i.id == item_a.id).unwrap();
        assert_eq!(qa_unflagged.verdict, orig_a_verdict);
        assert_eq!(qa_unflagged.risk_score, orig_a_risk);
        assert!(!qa_unflagged.user_flagged);

        // 3. Flag item_b as Threat, then Dismiss it -> remains visible as Dismissed -> Toggle Dismiss restores Threat -> Revert unflags back to baseline!
        catalog.handle_user_action(UserAction::FlagThreatQueueItem(item_b.id), Some(&ai_tx));
        let d1 = catalog.handle_user_action(UserAction::DismissQueueItem(item_b.id), Some(&ai_tx));
        assert!(d1.contains("Dismissed"));
        let sd1 = catalog.snapshot();
        let qb_dism = sd1.queue.iter().find(|i| i.id == item_b.id).unwrap();
        assert_eq!(qb_dism.verdict, TrustVerdict::Dismissed);
        assert_eq!(sd1.verdict_counts.dismissed, 1);

        let d2 = catalog.handle_user_action(UserAction::DismissQueueItem(item_b.id), Some(&ai_tx));
        assert!(d2.contains("Restored dismissed"));
        let sd2 = catalog.snapshot();
        let qb_restored = sd2.queue.iter().find(|i| i.id == item_b.id).unwrap();
        assert_eq!(qb_restored.verdict, TrustVerdict::Threat);
        assert_eq!(sd2.verdict_counts.dismissed, 0);

        let u1 = catalog.handle_user_action(UserAction::RevertQueueItem(item_b.id), Some(&ai_tx));
        assert!(u1.contains("Reverted THREAT flag"));
        let su1 = catalog.snapshot();
        let qb_reverted = su1.queue.iter().find(|i| i.id == item_b.id).unwrap();
        assert_eq!(qb_reverted.verdict, orig_b_verdict);
        assert_eq!(qb_reverted.risk_score, orig_b_risk);

        // 4. Endpoint-level toggles: ToggleEndpointVerify -> ToggleEndpointFlag -> RevertEndpointMarking!
        catalog.handle_user_action(UserAction::ToggleEndpointVerify(ip_a), Some(&ai_tx));
        assert!(catalog.snapshot().allowlisted_ips.contains(&ip_a));
        catalog.handle_user_action(UserAction::ToggleEndpointFlag(ip_a), Some(&ai_tx));
        assert!(catalog.snapshot().flagged_threat_ips.contains(&ip_a));
        assert!(!catalog.snapshot().allowlisted_ips.contains(&ip_a));
        catalog.handle_user_action(UserAction::RevertEndpointMarking(ip_a), Some(&ai_tx));
        let s_end = catalog.snapshot();
        assert!(!s_end.flagged_threat_ips.contains(&ip_a));
        assert!(!s_end.allowlisted_ips.contains(&ip_a));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn promote_stream_event_reassess_and_error_burst_escalation() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let (ai_tx, mut ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::RawPacketAndProcess,
            vec![local_ip],
        );

        // 1. Benign HTTPS with domain stays out of queue initially, then user promotes it from Live Stream.
        let chrome = ProcessInfo {
            pid: 2020,
            name: "chrome.exe".to_string(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        };
        let ev = make_traffic(
            [10, 0, 0, 165],
            53000,
            [93, 184, 216, 34],
            443,
            Direction::Outbound,
            Protocol::Tls,
            Some("example.com"),
            Some(chrome),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev), Some(&ai_tx));
        assert!(catalog.snapshot().queue.is_empty());
        let stream_id = catalog.snapshot().live_stream[0].id;

        let toast = catalog
            .handle_user_action(UserAction::PromoteStreamEventToQueue(stream_id), Some(&ai_tx));
        assert!(toast.contains("Promoted"));
        assert_eq!(catalog.snapshot().queue.len(), 1);
        let req1 = ai_rx.try_recv().expect("promoted event should submit AI triage");
        assert!(req1
            .heuristic_reasons
            .iter()
            .any(|r| r.contains("Manual user reassessment")));

        // 2. Manual reassessment sends forced request.
        let qid = catalog.snapshot().queue[0].id;
        let toast_r = catalog.handle_user_action(UserAction::ReassessQueueItem(qid), Some(&ai_tx));
        assert!(toast_r.contains("reassessment"));
        assert!(ai_rx.try_recv().is_ok());

        // 3. Error burst (3 NXDOMAINs from powershell.exe to 8.8.8.8) escalates directly into queue.
        let ps = ProcessInfo {
            pid: 5150,
            name: "powershell.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
        };
        for i in 0..3 {
            let err = NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity: Severity::Medium,
                kind: ErrorKind::DnsNxdomain,
                src_ip: Some(local_ip),
                src_port: Some(55000 + i),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                dst_port: Some(53),
                domain: Some(format!("dga{}.xj82k9q.top", i)),
                process: Some(ps.clone()),
                detail: "DNS NXDOMAIN response".to_string(),
            };
            catalog.ingest_capture_event(CaptureEvent::Error(err), Some(&ai_tx));
        }

        let snap = catalog.snapshot();
        assert_eq!(snap.total_errors, 3);
        assert!(
            snap.queue
                .iter()
                .any(|item| item.key.remote_ip == IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
                    && item.related_errors >= 3),
            "DNS NXDOMAIN error burst from powershell should escalate into triage queue"
        );
        let req_err = ai_rx
            .try_recv()
            .expect("error-escalated item should dispatch AI triage");
        assert!(!req_err.recent_error_samples.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn raw_proc_and_conn_mib_fold_uncaptured_nic_delta_without_double_counting() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 4, 6));

        // 1. RAW+PROC (Admin): raw sockets see partial IPv4 traffic while NIC sees full IPv4+IPv6+VPN.
        let mut raw_cat = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::RawPacketAndProcess,
            vec![local_ip],
        );

        let mut ev_in = make_traffic(
            [1, 1, 1, 1],
            53,
            [192, 168, 4, 6],
            55000,
            Direction::Inbound,
            Protocol::Dns,
            None,
            None,
        );
        ev_in.bytes = 2_000;
        ev_in.packets = 5;
        raw_cat.ingest_capture_event(CaptureEvent::Traffic(ev_in), None);

        let mut ev_out = make_traffic(
            [192, 168, 4, 6],
            55000,
            [1, 1, 1, 1],
            53,
            Direction::Outbound,
            Protocol::Dns,
            None,
            None,
        );
        ev_out.bytes = 1_000;
        ev_out.packets = 2;
        raw_cat.ingest_capture_event(CaptureEvent::Traffic(ev_out), None);

        raw_cat.ingest_capture_event(
            CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
                name: "Looney".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 193 * 1024,
                tx_bytes_per_sec: 25 * 1024,
                rx_packets_per_sec: 150,
                tx_packets_per_sec: 40,
                in_errors: 0,
                out_errors: 0,
                in_discards: 0,
                out_discards: 0,
            }]),
            None,
        );

        raw_cat.tick_1s();
        let snap1 = raw_cat.snapshot();
        // Exact NIC volume folded without double-counting the 2,000B / 5pkts RX and 1,000B / 2pkts TX already counted!
        assert_eq!(snap1.total_bytes_in, 193 * 1024);
        assert_eq!(snap1.total_bytes_out, 25 * 1024);
        assert_eq!(snap1.total_packets_in, 150);
        assert_eq!(snap1.total_packets_out, 40);
        assert_eq!(snap1.rx_history_kbps.last().copied(), Some(193));
        assert_eq!(snap1.tx_history_kbps.last().copied(), Some(25));

        // Next second: raw socket burst exceeds polled NIC delta -> saturating_sub adds 0 (no underflow or double-count).
        let mut burst_in = make_traffic(
            [8, 8, 8, 8],
            443,
            [192, 168, 4, 6],
            55001,
            Direction::Inbound,
            Protocol::Tls,
            None,
            None,
        );
        burst_in.bytes = 12_000;
        burst_in.packets = 20;
        raw_cat.ingest_capture_event(CaptureEvent::Traffic(burst_in), None);
        raw_cat.ingest_capture_event(
            CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
                name: "Looney".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 4_000,
                tx_bytes_per_sec: 0,
                rx_packets_per_sec: 5,
                tx_packets_per_sec: 0,
                in_errors: 0,
                out_errors: 0,
                in_discards: 0,
                out_discards: 0,
            }]),
            None,
        );
        raw_cat.tick_1s();
        let snap2 = raw_cat.snapshot();
        assert_eq!(snap2.total_bytes_in, 193 * 1024 + 12_000);
        assert_eq!(snap2.total_packets_in, 150 + 20);
        assert_eq!(snap2.total_bytes_out, 25 * 1024);
        assert_eq!(snap2.total_packets_out, 40);

        // 2. CONN+MIB (User): connection rows carry bytes=0, packets=1; NIC delta fills remaining packets & all bytes.
        let mut mib_cat = TrafficCatalog::new(
            &cfg,
            false,
            CaptureMode::ConnectionAndMib,
            vec![local_ip],
        );
        let mut conn_row = make_traffic(
            [192, 168, 4, 6],
            56000,
            [34, 117, 13, 33],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            None,
        );
        conn_row.bytes = 0;
        conn_row.packets = 1;
        mib_cat.ingest_capture_event(CaptureEvent::Traffic(conn_row), None);
        mib_cat.ingest_capture_event(
            CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
                name: "Wi-Fi".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 8_192,
                tx_bytes_per_sec: 4_096,
                rx_packets_per_sec: 12,
                tx_packets_per_sec: 9,
                in_errors: 0,
                out_errors: 0,
                in_discards: 0,
                out_discards: 0,
            }]),
            None,
        );
        mib_cat.tick_1s();
        let mib_snap = mib_cat.snapshot();
        assert_eq!(mib_snap.total_bytes_in, 8_192);
        assert_eq!(mib_snap.total_bytes_out, 4_096);
        assert_eq!(mib_snap.total_packets_in, 12);
        assert_eq!(mib_snap.total_packets_out, 9);

        // 3. DemoSimulation stays driven purely by synthetic demo traffic events (ignores NIC counters).
        let mut demo_cat = TrafficCatalog::new(
            &cfg,
            false,
            CaptureMode::DemoSimulation,
            vec![local_ip],
        );
        let mut demo_ev = make_traffic(
            [192, 168, 4, 6],
            57000,
            [93, 184, 216, 34],
            443,
            Direction::Outbound,
            Protocol::Tls,
            Some("example.com"),
            None,
        );
        demo_ev.bytes = 512;
        demo_ev.packets = 2;
        demo_cat.ingest_capture_event(CaptureEvent::Traffic(demo_ev), None);
        demo_cat.ingest_capture_event(
            CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
                name: "DemoNIC".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 99_999,
                tx_bytes_per_sec: 88_888,
                rx_packets_per_sec: 500,
                tx_packets_per_sec: 400,
                in_errors: 0,
                out_errors: 0,
                in_discards: 0,
                out_discards: 0,
            }]),
            None,
        );
        demo_cat.tick_1s();
        let demo_snap = demo_cat.snapshot();
        assert_eq!(demo_snap.total_bytes_in, 0);
        assert_eq!(demo_snap.total_bytes_out, 512);
        assert_eq!(demo_snap.total_packets_in, 0);
        assert_eq!(demo_snap.total_packets_out, 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_chat_telemetry_context_covers_focus_queue_endpoints_errors_and_stays_bounded() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(64);
        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::RawPacketAndProcess,
            vec![local_ip],
        );

        let bad_proc = ProcessInfo {
            pid: 4444,
            name: "upd_svc.exe".to_string(),
            exe_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()),
        };
        let ps_proc = ProcessInfo {
            pid: 5150,
            name: "powershell.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
        };

        // Threat queue item + related TCP RST errors, then AI assessment confirms Threat.
        let ev_threat = make_traffic(
            [10, 0, 0, 165],
            52000,
            [198, 51, 100, 99],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            Some("c2.badhost.example"),
            Some(bad_proc),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_threat), Some(&ai_tx));

        // Add 10 network errors across two ErrorKinds (before final AI verdict on 198.51.100.99).
        for i in 0..6u16 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Medium,
                    kind: ErrorKind::DnsNxdomain,
                    src_ip: Some(local_ip),
                    src_port: Some(55000 + i),
                    dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                    dst_port: Some(53),
                    domain: Some(format!("dga{}.xj82k9q.top", i)),
                    process: Some(ps_proc.clone()),
                    detail: "DNS NXDOMAIN response for suspicious domain".to_string(),
                }),
                Some(&ai_tx),
            );
        }
        for i in 0..4u16 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Low,
                    kind: ErrorKind::TcpReset,
                    src_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
                    src_port: Some(4444),
                    dst_ip: Some(local_ip),
                    dst_port: Some(52000 + i),
                    domain: None,
                    process: None,
                    detail: "Remote peer sent TCP RST".to_string(),
                }),
                Some(&ai_tx),
            );
        }

        let threat_item = catalog
            .snapshot()
            .queue
            .into_iter()
            .find(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
            .expect("threat queue item present");
        catalog.apply_ai_result(AiTriageResult {
            queue_id: threat_item.id,
            key: threat_item.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Threat,
                risk_score: 96,
                category: "Reverse Shell C2".to_string(),
                summary: "Temp binary attempting reverse shell on port 4444.".to_string(),
                recommended_action: "block".to_string(),
                latency_ms: 42,
                assessed_at: Utc::now(),
                model_name: "Qwen2.5-1.5B".to_string(),
            },
        });

        // Add 16 additional queued flows + dismiss one to test top-12 / top-10 bounding & dismissed filtering.
        for i in 1u8..=16 {
            let ev = make_traffic(
                [10, 0, 0, 165],
                53000 + i as u16,
                [203, 0, 113, i],
                8443,
                Direction::Outbound,
                Protocol::Tls,
                None,
                Some(ps_proc.clone()),
            );
            catalog.ingest_capture_event(CaptureEvent::Traffic(ev), Some(&ai_tx));
        }
        // Dismiss the last queued item (203.0.113.16) and verify it is excluded from active TOP QUEUE lines.
        let dismiss_id = catalog
            .snapshot()
            .queue
            .iter()
            .find(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 16)))
            .unwrap()
            .id;
        catalog.handle_user_action(UserAction::DismissQueueItem(dismiss_id), Some(&ai_tx));

        // Feed live NIC rate & tick so KB/s and folded totals appear in header.
        catalog.ingest_capture_event(
            CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
                name: "Wi-Fi".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 120 * 1024,
                tx_bytes_per_sec: 30 * 1024,
                rx_packets_per_sec: 100,
                tx_packets_per_sec: 50,
                in_errors: 0,
                out_errors: 0,
                in_discards: 0,
                out_discards: 0,
            }]),
            None,
        );
        catalog.tick_1s();

        let focused = "Queue #1 [THREAT risk=96] OUT TCP 10.0.0.165:52000->198.51.100.99:4444 (c2.badhost.example) proc=upd_svc.exe (PID 4444) path=C:\\Users\\mdeez\\AppData\\Local\\Temp\\upd_svc.exe iface=Wi-Fi bytes=2048 pkts=12 flags=SYN,ACK note=Reverse shell beacon observed with repeated TCP RST errors across high-entropy session metadata beyond 220 characters";
        let ctx = catalog.build_chat_telemetry_context(Some(focused));

        assert!(ctx.contains("Session started:"));
        assert!(ctx.contains("(up "));
        assert!(ctx.contains("mode=RAW+PROC (Admin)"));
        assert!(ctx.contains("local=10.0.0.165"));
        assert!(ctx.contains("120 KB/s"));
        assert!(ctx.contains("30 KB/s"));
        assert!(ctx.contains("threat=1"));
        assert!(ctx.contains("dismissed=1"));
        assert!(ctx.contains("ATTACHED / FOCUSED ITEM:\nQueue #1 [THREAT risk=96]"));
        assert!(
            ctx.contains("beyond 220 characters"),
            "attached item up to 600 chars should not be cut off at 220 chars: {}",
            ctx
        );
        assert!(ctx.contains("Reverse Shell C2"));
        assert!(ctx.contains("198.51.100.99"));
        assert!(ctx.contains("c2.badhost.example"));
        assert!(ctx.contains("upd_svc.exe"));
        assert!(ctx.contains("TOP DESTINATIONS"));
        assert!(ctx.contains("TOP ORIGINS"));
        assert!(ctx.contains("RECENT ERRORS (kinds: DNS NXDOMAIN=6, TCP RST=4)"));
        assert!(ctx.contains("dga5.xj82k9q.top"));

        // Ensure dismissed item is excluded from TOP QUEUE section.
        let queue_section = ctx
            .split("TOP QUEUE")
            .nth(1)
            .unwrap()
            .split("TOP DESTINATIONS")
            .next()
            .unwrap();
        let queue_lines: Vec<&str> = queue_section
            .lines()
            .filter(|l| l.starts_with("- #"))
            .collect();
        assert_eq!(queue_lines.len(), 12, "TOP QUEUE should be capped at 12 active items");
        assert!(
            !queue_lines.iter().any(|l| l.contains("203.0.113.16")),
            "dismissed queue item must not appear in active TOP QUEUE"
        );

        // Verify TOP DESTINATIONS capped at 10 & RECENT ERRORS capped at 8.
        let dest_section = ctx
            .split("TOP DESTINATIONS")
            .nth(1)
            .unwrap()
            .split("TOP ORIGINS")
            .next()
            .unwrap();
        let dest_lines: Vec<&str> = dest_section
            .lines()
            .filter(|l| l.starts_with("- "))
            .collect();
        assert_eq!(dest_lines.len(), 10, "TOP DESTINATIONS should be capped at 10");

        let err_section = ctx.split("RECENT ERRORS").nth(1).unwrap();
        let err_lines: Vec<&str> = err_section
            .lines()
            .filter(|l| l.starts_with("- "))
            .collect();
        assert_eq!(err_lines.len(), 8, "RECENT ERRORS should be capped at 8");

        // Context remains compact and safely bounded for a 4096-token window.
        assert!(
            ctx.len() < 4800,
            "telemetry context too large ({} chars): {}",
            ctx.len(),
            ctx
        );

        // Without focused item, FOCUSED ITEM section is omitted.
        let ctx_no_focus = catalog.build_chat_telemetry_context(None);
        assert!(!ctx_no_focus.contains("FOCUSED ITEM:"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_chat_telemetry_context_shows_interfaces_protocols_and_diverse_error_kinds_despite_mib_flood() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::RawPacketAndProcess,
            vec![local_ip],
        );

        // Ingest traffic across TLS and DNS + interface metrics with errors/discards.
        catalog.ingest_capture_event(
            CaptureEvent::Traffic(make_traffic(
                [10, 0, 0, 165],
                54000,
                [142, 250, 190, 78],
                443,
                Direction::Outbound,
                Protocol::Tls,
                Some("www.google.com"),
                None,
            )),
            None,
        );
        catalog.ingest_capture_event(
            CaptureEvent::Traffic(make_traffic(
                [10, 0, 0, 165],
                54001,
                [8, 8, 8, 8],
                53,
                Direction::Outbound,
                Protocol::Dns,
                Some("dns.google"),
                None,
            )),
            None,
        );
        catalog.ingest_capture_event(
            CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
                name: "Ethernet".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 64 * 1024,
                tx_bytes_per_sec: 16 * 1024,
                rx_packets_per_sec: 80,
                tx_packets_per_sec: 40,
                in_errors: 3,
                out_errors: 1,
                in_discards: 5,
                out_discards: 2,
            }]),
            None,
        );

        // Ingest older distinct errors FIRST, then flood with 20 identical MIB errors on top.
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity: Severity::High,
                kind: ErrorKind::IcmpUnreachable,
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))),
                src_port: None,
                dst_ip: Some(local_ip),
                dst_port: None,
                domain: None,
                process: None,
                detail: "ICMP Destination Unreachable (port unreachable)".to_string(),
            }),
            None,
        );
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity: Severity::Medium,
                kind: ErrorKind::DnsNxdomain,
                src_ip: Some(local_ip),
                src_port: Some(55010),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                dst_port: Some(53),
                domain: Some("nonexistent.example.invalid".to_string()),
                process: None,
                detail: "DNS NXDOMAIN response".to_string(),
            }),
            None,
        );
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity: Severity::Medium,
                kind: ErrorKind::HttpClientError,
                src_ip: Some(local_ip),
                src_port: Some(55011),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                dst_port: Some(80),
                domain: Some("example.com".to_string()),
                process: None,
                detail: "HTTP 404 Not Found".to_string(),
            }),
            None,
        );
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity: Severity::Low,
                kind: ErrorKind::TcpReset,
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
                src_port: Some(443),
                dst_ip: Some(local_ip),
                dst_port: Some(55012),
                domain: None,
                process: None,
                detail: "Remote peer sent TCP RST".to_string(),
            }),
            None,
        );
        for _ in 0..20 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Low,
                    kind: ErrorKind::KernelMibError,
                    src_ip: None,
                    src_port: None,
                    dst_ip: None,
                    dst_port: None,
                    domain: None,
                    process: None,
                    detail: "UDP MIB NoPorts delta +2".to_string(),
                }),
                None,
            );
        }

        let ctx = catalog.build_chat_telemetry_context(None);
        assert!(ctx.contains("INTERFACES: Ethernet rx=64KB/s tx=16KB/s err=3/1 disc=5/2"));
        assert!(ctx.contains("PROTOCOLS:"));
        assert!(ctx.contains("TLS="));
        assert!(ctx.contains("DNS="));
        assert!(ctx.contains("ERRORS QUEUE / RECENT ERRORS"));
        assert!(ctx.contains("GROUPS:"));
        assert!(ctx.contains("MIB Error x20"));
        assert!(ctx.contains("ICMP Unreach"), "MIB flood hid ICMP Unreach: {}", ctx);
        assert!(ctx.contains("DNS NXDOMAIN"), "MIB flood hid DNS NXDOMAIN: {}", ctx);
        assert!(ctx.contains("HTTP 4xx"), "MIB flood hid HTTP 4xx: {}", ctx);
        assert!(ctx.contains("TCP RST"), "MIB flood hid TCP RST: {}", ctx);
        assert!(ctx.contains("nonexistent.example.invalid"));

        let _ = fs::remove_dir_all(&root);
    }

    fn build_rich_export_test_catalog() -> (TrafficCatalog, AppConfig, PathBuf, mpsc::Sender<AiTriageRequest>) {
        use chrono::Duration;

        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(64);
        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::RawPacketAndProcess,
            vec![local_ip],
        );

        let now = Utc::now();
        let proc_temp = ProcessInfo {
            pid: 4100,
            name: "dropper.exe".to_string(),
            exe_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\dropper.exe".to_string()),
        };
        let proc_ps = ProcessInfo {
            pid: 5150,
            name: "powershell.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
        };
        let proc_curl = ProcessInfo {
            pid: 6200,
            name: "curl.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\curl.exe".to_string()),
        };

        // 1. Threat A (198.51.100.10): oldest, huge bytes (50_000), risk 98
        let mut ev_threat_a = make_traffic(
            [10, 0, 0, 165],
            51001,
            [198, 51, 100, 10],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            Some("c2-alpha.evil.example"),
            Some(proc_temp.clone()),
        );
        ev_threat_a.timestamp = now - Duration::seconds(120);
        ev_threat_a.bytes = 50_000;
        ev_threat_a.packets = 80;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_threat_a), Some(&ai_tx));

        // 2. Threat B (198.51.100.20): newer, medium bytes (12_000), risk 88
        let mut ev_threat_b = make_traffic(
            [10, 0, 0, 165],
            51002,
            [198, 51, 100, 20],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            Some("c2-beta.evil.example"),
            Some(proc_ps.clone()),
        );
        ev_threat_b.timestamp = now - Duration::seconds(30);
        ev_threat_b.bytes = 12_000;
        ev_threat_b.packets = 25;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_threat_b), Some(&ai_tx));

        // 3. Suspicious A (203.0.113.30): newest, massive bytes (90_000), risk 72
        let mut ev_susp_a = make_traffic(
            [10, 0, 0, 165],
            51003,
            [203, 0, 113, 30],
            8443,
            Direction::Outbound,
            Protocol::Tls,
            Some("beacon.staging.example"),
            Some(proc_ps.clone()),
        );
        ev_susp_a.timestamp = now - Duration::seconds(5);
        ev_susp_a.bytes = 90_000;
        ev_susp_a.packets = 140;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_susp_a), Some(&ai_tx));

        // 4. Suspicious B (203.0.113.31): older, small bytes (3_000), risk 60
        let mut ev_susp_b = make_traffic(
            [10, 0, 0, 165],
            51004,
            [203, 0, 113, 31],
            8080,
            Direction::Outbound,
            Protocol::Http,
            Some("proxy-node.example"),
            Some(proc_curl.clone()),
        );
        ev_susp_b.timestamp = now - Duration::seconds(90);
        ev_susp_b.bytes = 3_000;
        ev_susp_b.packets = 8;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_susp_b), Some(&ai_tx));

        // 5. Unverified item (203.0.113.40): mid timestamp, bytes 20_000, risk 35
        let mut ev_unver = make_traffic(
            [10, 0, 0, 165],
            51005,
            [203, 0, 113, 40],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(proc_curl.clone()),
        );
        ev_unver.timestamp = now - Duration::seconds(50);
        ev_unver.bytes = 20_000;
        ev_unver.packets = 30;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_unver), Some(&ai_tx));

        // 6. PendingAi item (203.0.113.50): stays PendingAi (no AI result applied), bytes 8_000
        let mut ev_pending = make_traffic(
            [10, 0, 0, 165],
            51006,
            [203, 0, 113, 50],
            9001,
            Direction::Outbound,
            Protocol::Tcp,
            Some("relay.tor.example"),
            Some(proc_ps.clone()),
        );
        ev_pending.timestamp = now - Duration::seconds(15);
        ev_pending.bytes = 8_000;
        ev_pending.packets = 14;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_pending), Some(&ai_tx));

        // 7. Inbound external origin (198.51.100.77 -> 10.0.0.165:22) so Origins has multiple distinct IPs.
        let mut ev_inbound = make_traffic(
            [198, 51, 100, 77],
            49811,
            [10, 0, 0, 165],
            22,
            Direction::Inbound,
            Protocol::Tcp,
            Some("scanner.external.example"),
            None,
        );
        ev_inbound.timestamp = now - Duration::seconds(10);
        ev_inbound.bytes = 2_400;
        ev_inbound.packets = 12;
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_inbound), Some(&ai_tx));

        // Apply AI verdicts deterministically for items 1..5.
        let snap = catalog.snapshot();
        let find_q = |ip: [u8; 4]| {
            snap.queue
                .iter()
                .find(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::from(ip)))
                .cloned()
                .expect("expected queue item")
        };

        let q_ta = find_q([198, 51, 100, 10]);
        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_ta.id,
            key: q_ta.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Threat,
                risk_score: 98,
                category: "Reverse Shell C2".to_string(),
                summary: "Dropper binary established reverse shell to C2 alpha.".to_string(),
                recommended_action: "block".to_string(),
                latency_ms: 40,
                assessed_at: now,
                model_name: "Qwen3-4B".to_string(),
            },
        });

        let q_tb = find_q([198, 51, 100, 20]);
        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_tb.id,
            key: q_tb.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Threat,
                risk_score: 88,
                category: "PowerShell Beacon".to_string(),
                summary: "PowerShell contacted C2 beta on port 4444.".to_string(),
                recommended_action: "block".to_string(),
                latency_ms: 38,
                assessed_at: now,
                model_name: "Qwen3-4B".to_string(),
            },
        });

        let q_sa = find_q([203, 0, 113, 30]);
        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_sa.id,
            key: q_sa.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Suspicious,
                risk_score: 72,
                category: "Staging Transfer".to_string(),
                summary: "Large outbound transfer to unverified staging host.".to_string(),
                recommended_action: "investigate".to_string(),
                latency_ms: 44,
                assessed_at: now,
                model_name: "Qwen3-4B".to_string(),
            },
        });

        let q_sb = find_q([203, 0, 113, 31]);
        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_sb.id,
            key: q_sb.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Suspicious,
                risk_score: 60,
                category: "Open Proxy".to_string(),
                summary: "Plain HTTP proxy connection from curl.".to_string(),
                recommended_action: "monitor".to_string(),
                latency_ms: 29,
                assessed_at: now,
                model_name: "Qwen3-4B".to_string(),
            },
        });

        let q_uv = find_q([203, 0, 113, 40]);
        catalog.apply_ai_result(AiTriageResult {
            queue_id: q_uv.id,
            key: q_uv.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::Unverified,
                risk_score: 35,
                category: "Unknown HTTPS".to_string(),
                summary: "Raw IP TLS connection without DNS name.".to_string(),
                recommended_action: "monitor".to_string(),
                latency_ms: 31,
                assessed_at: now,
                model_name: "Qwen3-4B".to_string(),
            },
        });

        // Ingest network errors for correlation & error exports.
        for i in 0..2u16 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: 0,
                    timestamp: now - Duration::seconds(20 - i as i64),
                    severity: Severity::High,
                    kind: ErrorKind::TcpReset,
                    src_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
                    src_port: Some(4444),
                    dst_ip: Some(local_ip),
                    dst_port: Some(51001 + i),
                    domain: Some("c2-alpha.evil.example".to_string()),
                    process: Some(proc_temp.clone()),
                    detail: format!("C2 peer sent TCP RST #{}", i + 1),
                }),
                Some(&ai_tx),
            );
        }
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 0,
                timestamp: now - Duration::seconds(10),
                severity: Severity::Medium,
                kind: ErrorKind::DnsNxdomain,
                src_ip: Some(local_ip),
                src_port: Some(55100),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))),
                dst_port: Some(53),
                domain: Some("missing.beacon.example".to_string()),
                process: Some(proc_ps),
                detail: "DNS NXDOMAIN lookup failure".to_string(),
            }),
            Some(&ai_tx),
        );

        (catalog, cfg, root, ai_tx)
    }

    #[test]
    fn export_list_threat_queue_preserves_filters_sorts_search_and_advisory_ps1() {
        let (mut catalog, cfg, root, ai_tx) = build_rich_export_test_catalog();

        // 1. Filter=Threats, Sort=Risk -> 2 Threats ordered by risk DESC (198.51.100.10 then .20), + advisory .ps1!
        let toast_threats = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::ThreatQueue {
                filter: ExportQueueFilter::Threats,
                sort: ExportQueueSort::Risk,
                search: String::new(),
            }),
            Some(&ai_tx),
        );
        assert!(toast_threats.contains("Threat Queue"));
        assert!(toast_threats.contains("Threats"));
        assert!(toast_threats.contains("by Risk"));
        assert!(toast_threats.contains("2 items"));
        assert!(toast_threats.contains(".ps1"));

        let files_1: Vec<String> = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        let threats_csv = files_1
            .iter()
            .find(|f| f.starts_with("threat-queue-threats-by-risk-") && f.ends_with(".csv"))
            .expect("threats CSV generated");
        let threats_json = files_1
            .iter()
            .find(|f| f.starts_with("threat-queue-threats-by-risk-") && f.ends_with(".json"))
            .expect("threats JSON generated");
        let threats_ps1 = files_1
            .iter()
            .find(|f| f.starts_with("threat-queue-threats-by-risk-") && f.ends_with(".ps1"))
            .expect("advisory ps1 generated when Threats exist");

        let json_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(threats_json)).unwrap())
                .unwrap();
        assert_eq!(json_val["filter"], "Threats");
        assert_eq!(json_val["sort"], "Risk");
        assert_eq!(json_val["search"], "");
        assert_eq!(json_val["count"], 2);
        let items = json_val["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["key"]["remote_ip"], "198.51.100.10");
        assert_eq!(items[1]["key"]["remote_ip"], "198.51.100.20");

        let csv_text = fs::read_to_string(cfg.export_dir.join(threats_csv)).unwrap();
        let csv_lines: Vec<&str> = csv_text.lines().collect();
        assert_eq!(csv_lines.len(), 3, "header + 2 threat rows");
        assert!(csv_lines[1].contains("198.51.100.10"));
        assert!(csv_lines[2].contains("198.51.100.20"));

        let ps1_text = fs::read_to_string(cfg.export_dir.join(threats_ps1)).unwrap();
        assert!(ps1_text.contains("# New-NetFirewallRule"));
        assert!(ps1_text.contains("198.51.100.10"));
        assert!(ps1_text.contains("198.51.100.20"));
        assert!(!ps1_text.contains("203.0.113.30"), "non-Threat IPs must not be in PS1");
        assert!(
            !ps1_text
                .lines()
                .any(|l| l.trim_start().starts_with("New-NetFirewallRule")),
            "advisory PS1 commands must always be commented out"
        );

        // 2. Filter=Suspicious, Sort=Volume -> 2 Suspicious items ordered by bytes DESC (.30=90_000, .31=3_000), NO PS1!
        let toast_susp = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::ThreatQueue {
                filter: ExportQueueFilter::Suspicious,
                sort: ExportQueueSort::Volume,
                search: String::new(),
            }),
            Some(&ai_tx),
        );
        assert!(toast_susp.contains("Suspicious"));
        assert!(toast_susp.contains("by Volume"));
        assert!(!toast_susp.contains(".ps1"));

        let files_2: Vec<String> = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            !files_2
                .iter()
                .any(|f| f.starts_with("threat-queue-suspicious-by-volume-") && f.ends_with(".ps1")),
            "Suspicious-only list without Threats should not generate advisory PS1"
        );
        let susp_json = files_2
            .iter()
            .find(|f| f.starts_with("threat-queue-suspicious-by-volume-") && f.ends_with(".json"))
            .expect("suspicious JSON generated");
        let susp_csv = files_2
            .iter()
            .find(|f| f.starts_with("threat-queue-suspicious-by-volume-") && f.ends_with(".csv"))
            .expect("suspicious CSV generated");

        let susp_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(susp_json)).unwrap())
                .unwrap();
        assert_eq!(susp_val["count"], 2);
        let susp_items = susp_val["items"].as_array().unwrap();
        assert_eq!(susp_items[0]["key"]["remote_ip"], "203.0.113.30");
        assert_eq!(susp_items[1]["key"]["remote_ip"], "203.0.113.31");

        let susp_csv_text = fs::read_to_string(cfg.export_dir.join(susp_csv)).unwrap();
        let susp_csv_lines: Vec<&str> = susp_csv_text.lines().collect();
        assert_eq!(susp_csv_lines.len(), 3);
        assert!(susp_csv_lines[1].contains("203.0.113.30"));
        assert!(susp_csv_lines[2].contains("203.0.113.31"));

        // 3. Filter=All, Sort=Recent -> newest item (203.0.113.30, -5s) comes FIRST despite being Suspicious!
        catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::ThreatQueue {
                filter: ExportQueueFilter::All,
                sort: ExportQueueSort::Recent,
                search: String::new(),
            }),
            Some(&ai_tx),
        );
        let recent_json = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("threat-queue-all-by-recent-") && f.ends_with(".json"))
            .expect("all-by-recent JSON generated");
        let recent_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(recent_json)).unwrap())
                .unwrap();
        let recent_items = recent_val["items"].as_array().unwrap();
        assert!(recent_items.len() >= 6);
        assert_eq!(
            recent_items[0]["key"]["remote_ip"], "203.0.113.30",
            "most recent item (-5s) must come first under Recent sort"
        );
        // Verify timestamps are monotonically non-increasing.
        for pair in recent_items.windows(2) {
            let t0 = pair[0]["last_seen"].as_str().unwrap();
            let t1 = pair[1]["last_seen"].as_str().unwrap();
            assert!(t0 >= t1, "Recent sort order violated: {} < {}", t0, t1);
        }

        // 4. Filter=All, Sort=Volume, Search="POWERSHELL" (case-insensitive) -> only powershell.exe flows sorted by bytes DESC!
        catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::ThreatQueue {
                filter: ExportQueueFilter::All,
                sort: ExportQueueSort::Volume,
                search: "POWERSHELL".to_string(),
            }),
            Some(&ai_tx),
        );
        let vol_json = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("threat-queue-all-by-volume-") && f.ends_with(".json"))
            .expect("all-by-volume JSON generated");
        let vol_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(vol_json)).unwrap())
                .unwrap();
        assert_eq!(vol_val["search"], "POWERSHELL");
        assert_eq!(vol_val["count"], 3);
        let vol_ips: Vec<&str> = vol_val["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["key"]["remote_ip"].as_str().unwrap())
            .collect();
        // Powershell items by bytes DESC: 203.0.113.30 (90k), 198.51.100.20 (12k), 203.0.113.50 (8k).
        assert_eq!(vol_ips, vec!["203.0.113.30", "198.51.100.20", "203.0.113.50"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_list_all_sorted_threat_lists_writes_complete_bundle_directory() {
        let (mut catalog, cfg, root, ai_tx) = build_rich_export_test_catalog();

        let toast = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::AllSortedThreatLists {
                queue_sort: ExportQueueSort::Volume,
                endpoint_sort: ExportEndpointSort::Bytes,
            }),
            Some(&ai_tx),
        );
        assert!(toast.contains("9 sorted lists"));
        assert!(toast.contains("sorted-lists-"));

        let bundle_dir = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("sorted-lists-"))
                        .unwrap_or(false)
            })
            .expect("sorted-lists-<ts> bundle directory created");

        let expected_files = [
            "01-queue-all-by-volume.csv",
            "01-queue-all-by-volume.json",
            "02-queue-threats-by-volume.csv",
            "02-queue-threats-by-volume.json",
            "03-queue-suspicious-by-volume.csv",
            "03-queue-suspicious-by-volume.json",
            "04-queue-unverified-by-volume.csv",
            "04-queue-unverified-by-volume.json",
            "05-queue-pending-ai-by-volume.csv",
            "05-queue-pending-ai-by-volume.json",
            "06-origins-by-bytes.csv",
            "06-origins-by-bytes.json",
            "07-destinations-by-bytes.csv",
            "07-destinations-by-bytes.json",
            "08-errors.csv",
            "08-errors.json",
            "09-live-stream.csv",
            "09-live-stream.json",
            "full-report.json",
            "advisory-block-rules.ps1",
        ];
        for fname in expected_files {
            assert!(
                bundle_dir.join(fname).is_file(),
                "missing expected bundle file: {}",
                fname
            );
        }

        // Verify category counts & Volume sort inside individual category JSON files.
        let threats_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle_dir.join("02-queue-threats-by-volume.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(threats_json["count"], 2);
        assert_eq!(threats_json["items"][0]["key"]["remote_ip"], "198.51.100.10");
        assert_eq!(threats_json["items"][1]["key"]["remote_ip"], "198.51.100.20");

        let susp_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle_dir.join("03-queue-suspicious-by-volume.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(susp_json["count"], 2);
        assert_eq!(susp_json["items"][0]["key"]["remote_ip"], "203.0.113.30");

        let unver_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle_dir.join("04-queue-unverified-by-volume.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(unver_json["count"], 1);
        assert_eq!(unver_json["items"][0]["key"]["remote_ip"], "203.0.113.40");

        let pending_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle_dir.join("05-queue-pending-ai-by-volume.json")).unwrap(),
        )
        .unwrap();
        assert!(pending_json["count"].as_u64().unwrap() >= 1);

        // Verify Destinations sorted by Bytes DESC (203.0.113.30 has 90_000 bytes -> first!).
        let dests_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle_dir.join("07-destinations-by-bytes.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(dests_json["items"][0]["ip"], "203.0.113.30");

        // Verify full-report.json and advisory-block-rules.ps1.
        let report: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(bundle_dir.join("full-report.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(report["sort_options"]["queue_sort"], "Volume");
        assert_eq!(report["sort_options"]["endpoint_sort"], "Bytes");
        assert_eq!(report["list_counts"]["errors"], 3);

        let ps1_text = fs::read_to_string(bundle_dir.join("advisory-block-rules.ps1")).unwrap();
        assert!(ps1_text.contains("# New-NetFirewallRule"));
        assert!(ps1_text.contains("198.51.100.10"));
        assert!(
            !ps1_text
                .lines()
                .any(|l| l.trim_start().starts_with("New-NetFirewallRule")),
            "advisory PS1 must never contain uncommented firewall commands"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_list_origins_destinations_errors_and_live_stream_write_sorted_csv_and_json() {
        let (mut catalog, cfg, root, ai_tx) = build_rich_export_test_catalog();

        // 1. Origins sorted by Bytes DESC (10.0.0.165 has huge outbound bytes > 198.51.100.77).
        let toast_orig = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::Origins {
                sort: ExportEndpointSort::Bytes,
                search: String::new(),
            }),
            Some(&ai_tx),
        );
        assert!(toast_orig.contains("Origins"));
        assert!(toast_orig.contains("by Bytes"));

        let orig_csv = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("origins-by-bytes-") && f.ends_with(".csv"))
            .expect("origins CSV created");
        let orig_json = orig_csv.replace(".csv", ".json");
        let orig_csv_text = fs::read_to_string(cfg.export_dir.join(&orig_csv)).unwrap();
        assert_eq!(
            orig_csv_text.lines().next().unwrap(),
            "ip,scope,hostnames,verdict,risk_score,user_verified,ports,protocols,processes,process_paths,bytes_in,bytes_out,packets_in,packets_out,flow_count,error_count,ai_category,ai_summary,first_seen,last_seen"
        );
        let orig_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(&orig_json)).unwrap())
                .unwrap();
        assert_eq!(orig_val["catalog"], "origins");
        assert_eq!(orig_val["sort"], "Bytes");
        assert_eq!(orig_val["items"][0]["ip"], "10.0.0.165");
        assert_eq!(orig_val["items"][1]["ip"], "198.51.100.77");

        // 2. Destinations sorted by Errors DESC with search filter "evil" -> 198.51.100.10 (2 errors) before 198.51.100.20 (0 errors).
        let toast_dest = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::Destinations {
                sort: ExportEndpointSort::Errors,
                search: "evil".to_string(),
            }),
            Some(&ai_tx),
        );
        assert!(toast_dest.contains("Destinations"));
        assert!(toast_dest.contains("by Errors"));

        let dest_json = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("destinations-by-errors-") && f.ends_with(".json"))
            .expect("destinations JSON created");
        let dest_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(&dest_json)).unwrap())
                .unwrap();
        assert_eq!(dest_val["count"], 2);
        assert_eq!(dest_val["items"][0]["ip"], "198.51.100.10");
        assert_eq!(dest_val["items"][0]["error_count"], 2);
        assert_eq!(dest_val["items"][1]["ip"], "198.51.100.20");

        // 2b. Destinations sorted by Risk DESC -> 198.51.100.10 (risk 98) first; by Recent DESC -> 203.0.113.30 (-5s) first!
        catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::Destinations {
                sort: ExportEndpointSort::Risk,
                search: String::new(),
            }),
            Some(&ai_tx),
        );
        let dest_risk_json = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("destinations-by-risk-") && f.ends_with(".json"))
            .expect("destinations-by-risk JSON created");
        let dest_risk_val: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(cfg.export_dir.join(&dest_risk_json)).unwrap(),
        )
        .unwrap();
        assert_eq!(dest_risk_val["items"][0]["ip"], "198.51.100.10");

        catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::Destinations {
                sort: ExportEndpointSort::Recent,
                search: String::new(),
            }),
            Some(&ai_tx),
        );
        let dest_recent_json = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("destinations-by-recent-") && f.ends_with(".json"))
            .expect("destinations-by-recent JSON created");
        let dest_recent_val: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(cfg.export_dir.join(&dest_recent_json)).unwrap(),
        )
        .unwrap();
        assert_eq!(dest_recent_val["items"][0]["ip"], "203.0.113.30");

        // 3. Errors filtered by search "nxdomain" -> only 1 DNS NXDOMAIN error.
        let toast_err = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::Errors {
                search: "nxdomain".to_string(),
            }),
            Some(&ai_tx),
        );
        assert!(toast_err.contains("Errors"));

        let err_csv = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("errors-") && f.ends_with(".csv"))
            .expect("errors CSV created");
        let err_json = err_csv.replace(".csv", ".json");
        let err_csv_text = fs::read_to_string(cfg.export_dir.join(&err_csv)).unwrap();
        assert_eq!(
            err_csv_text.lines().next().unwrap(),
            "id,timestamp,severity,kind,src_ip,src_port,dst_ip,dst_port,domain,process,detail"
        );
        assert_eq!(err_csv_text.lines().count(), 2);
        assert!(err_csv_text.contains("missing.beacon.example"));
        let err_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(&err_json)).unwrap())
                .unwrap();
        assert_eq!(err_val["count"], 1);
        assert_eq!(err_val["items"][0]["domain"], "missing.beacon.example");

        // 4. LiveStream filtered by search "dropper" -> only dropper.exe traffic event.
        let toast_stream = catalog.handle_user_action(
            UserAction::ExportList(ExportListTarget::LiveStream {
                search: "dropper".to_string(),
            }),
            Some(&ai_tx),
        );
        assert!(toast_stream.contains("Live Stream"));

        let stream_csv = fs::read_dir(&cfg.export_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("live-stream-") && f.ends_with(".csv"))
            .expect("live-stream CSV created");
        let stream_json = stream_csv.replace(".csv", ".json");
        let stream_csv_text = fs::read_to_string(cfg.export_dir.join(&stream_csv)).unwrap();
        assert_eq!(
            stream_csv_text.lines().next().unwrap(),
            "id,timestamp,direction,protocol,src_ip,src_port,dst_ip,dst_port,bytes,packets,tcp_flags,tcp_state,hostname,process,interface,note"
        );
        assert_eq!(stream_csv_text.lines().count(), 2);
        assert!(stream_csv_text.contains("c2-alpha.evil.example"));
        let stream_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(cfg.export_dir.join(&stream_json)).unwrap())
                .unwrap();
        assert_eq!(stream_val["count"], 1);
        assert_eq!(stream_val["items"][0]["dst_ip"], "198.51.100.10");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_item_dossiers_cover_queue_origin_dest_error_stream_and_missing_items() {
        let (mut catalog, cfg, root, ai_tx) = build_rich_export_test_catalog();

        // Also ingest an IPv6 destination traffic event to confirm IP sanitization works on Windows!
        let v6_remote: IpAddr = "2001:db8::42".parse().unwrap();
        let ev_v6 = TrafficEvent {
            id: 0,
            timestamp: Utc::now(),
            direction: Direction::Outbound,
            protocol: Protocol::Tls,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165)),
            src_port: 55200,
            dst_ip: v6_remote,
            dst_port: 443,
            bytes: 4096,
            packets: 6,
            tcp_flags: Some("SYN".to_string()),
            tcp_state: Some("ESTABLISHED".to_string()),
            hostname: Some("ipv6.test.example".to_string()),
            process: None,
            interface_name: Some("Wi-Fi".to_string()),
            note: Some("IPv6 dossier test".to_string()),
        };
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_v6), Some(&ai_tx));

        // Also add a PrivateLan queue item via PromoteStreamEvent to verify NO firewall snippet is emitted for non-Public scope.
        let ev_lan = make_traffic(
            [10, 0, 0, 165],
            55300,
            [192, 168, 1, 50],
            445,
            Direction::Outbound,
            Protocol::Tcp,
            Some("nas.local"),
            None,
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_lan), Some(&ai_tx));
        let lan_stream_id = catalog.snapshot().live_stream[0].id;
        catalog.handle_user_action(
            UserAction::PromoteStreamEventToQueue(lan_stream_id),
            Some(&ai_tx),
        );

        let snap = catalog.snapshot();
        let threat_q = snap
            .queue
            .iter()
            .find(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
            .unwrap()
            .clone();
        let lan_q = snap
            .queue
            .iter()
            .find(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)))
            .unwrap()
            .clone();
        let err_id = snap
            .errors
            .iter()
            .find(|e| e.src_ip == Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))))
            .unwrap()
            .id;
        let stream_id = snap
            .live_stream
            .iter()
            .find(|e| e.dst_ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
            .unwrap()
            .id;

        let items_dir = cfg.export_dir.join("items");

        // 1. QueueItem (Public Threat) -> JSON + TXT with errors, profiles, heuristics, AI assessment & commented-out PS1 snippet.
        let toast_q = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::QueueItem(threat_q.id)),
            Some(&ai_tx),
        );
        assert!(toast_q.contains(&format!("Queue #{}", threat_q.id)));

        let q_prefix = format!("queue-{}-198_51_100_10-", threat_q.id);
        let q_json_name = fs::read_dir(&items_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with(&q_prefix) && f.ends_with(".json"))
            .expect("queue item JSON dossier created");
        let q_txt_name = q_json_name.replace(".json", ".txt");
        assert!(items_dir.join(&q_txt_name).is_file());

        let q_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(items_dir.join(&q_json_name)).unwrap())
                .unwrap();
        assert_eq!(q_json["dossier_type"], "queue_item");
        assert_eq!(q_json["item"]["id"], threat_q.id);
        assert_eq!(q_json["ai_assessment"]["category"], "Reverse Shell C2");
        assert_eq!(q_json["related_errors"].as_array().unwrap().len(), 2);
        assert!(q_json["origin_profile"].is_object());
        assert!(q_json["destination_profile"].is_object());
        let fw_snip = q_json["advisory_firewall_snippet"].as_str().unwrap();
        assert!(fw_snip.contains("# New-NetFirewallRule"));
        assert!(!fw_snip.lines().any(|l| l.trim_start().starts_with("New-NetFirewallRule")));

        let q_txt = fs::read_to_string(items_dir.join(&q_txt_name)).unwrap();
        assert!(q_txt.contains("THREAT QUEUE ITEM DOSSIER"));
        assert!(q_txt.contains("Reverse Shell C2"));
        assert!(q_txt.contains("C2 peer sent TCP RST"));
        assert!(q_txt.contains("# New-NetFirewallRule"));

        // 1b. QueueItem (PrivateLan) -> advisory_firewall_snippet must be null!
        catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::QueueItem(lan_q.id)),
            Some(&ai_tx),
        );
        let lan_prefix = format!("queue-{}-192_168_1_50-", lan_q.id);
        let lan_json_name = fs::read_dir(&items_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with(&lan_prefix) && f.ends_with(".json"))
            .expect("LAN queue item JSON dossier created");
        let lan_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(items_dir.join(&lan_json_name)).unwrap())
                .unwrap();
        assert!(
            lan_json["advisory_firewall_snippet"].is_null(),
            "non-Public queue item should not emit advisory firewall block snippet"
        );

        // 2. Origin dossier (198.51.100.77)
        let origin_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let toast_orig = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Origin(origin_ip)),
            Some(&ai_tx),
        );
        assert!(toast_orig.contains("Origin 198.51.100.77"));
        let orig_json_name = fs::read_dir(&items_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("origin-198_51_100_77-") && f.ends_with(".json"))
            .expect("origin JSON dossier created");
        let orig_txt_name = orig_json_name.replace(".json", ".txt");
        let orig_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(items_dir.join(&orig_json_name)).unwrap())
                .unwrap();
        assert_eq!(orig_json["dossier_type"], "origin_endpoint");
        assert_eq!(orig_json["endpoint"]["ip"], "198.51.100.77");
        let orig_txt = fs::read_to_string(items_dir.join(&orig_txt_name)).unwrap();
        assert!(orig_txt.contains("ORIGIN ENDPOINT DOSSIER"));
        assert!(orig_txt.contains("scanner.external.example"));

        // 3. Destination dossiers: IPv4 threat (198.51.100.10) + IPv6 (2001:db8::42)
        let dest_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let toast_dest = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Destination(dest_ip)),
            Some(&ai_tx),
        );
        assert!(toast_dest.contains("Destination 198.51.100.10"));
        let dest_json_name = fs::read_dir(&items_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with("dest-198_51_100_10-") && f.ends_with(".json"))
            .expect("dest JSON dossier created");
        let dest_txt_name = dest_json_name.replace(".json", ".txt");
        let dest_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(items_dir.join(&dest_json_name)).unwrap())
                .unwrap();
        assert_eq!(dest_json["dossier_type"], "destination_endpoint");
        assert_eq!(dest_json["matching_queue_items"].as_array().unwrap().len(), 1);
        assert_eq!(dest_json["related_errors"].as_array().unwrap().len(), 2);
        let dest_txt = fs::read_to_string(items_dir.join(&dest_txt_name)).unwrap();
        assert!(dest_txt.contains("DESTINATION ENDPOINT DOSSIER"));
        assert!(dest_txt.contains("c2-alpha.evil.example"));

        // IPv6 destination sanitizes colons cleanly into filename.
        let toast_v6 = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Destination(v6_remote)),
            Some(&ai_tx),
        );
        assert!(toast_v6.contains("2001:db8::42"));
        assert!(
            fs::read_dir(&items_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .any(|f| f.starts_with("dest-2001_db8__42-") && f.ends_with(".json")),
            "IPv6 destination filename should be sanitized without colons"
        );

        // 4. Error dossier
        let toast_err = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Error(err_id)),
            Some(&ai_tx),
        );
        assert!(toast_err.contains(&format!("Error #{}", err_id)));
        let err_prefix = format!("error-{}-", err_id);
        let err_json_name = fs::read_dir(&items_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with(&err_prefix) && f.ends_with(".json"))
            .expect("error JSON dossier created");
        let err_txt_name = err_json_name.replace(".json", ".txt");
        let err_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(items_dir.join(&err_json_name)).unwrap())
                .unwrap();
        assert_eq!(err_json["dossier_type"], "network_error");
        assert_eq!(err_json["error"]["id"], err_id);
        assert!(err_json["source_endpoint"].is_object());
        let err_txt = fs::read_to_string(items_dir.join(&err_txt_name)).unwrap();
        assert!(err_txt.contains("NETWORK ERROR DOSSIER"));
        assert!(err_txt.contains("C2 peer sent TCP RST"));

        // 5. StreamEvent dossier
        let toast_stream = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::StreamEvent(stream_id)),
            Some(&ai_tx),
        );
        assert!(toast_stream.contains(&format!("Stream #{}", stream_id)));
        let stream_prefix = format!("stream-{}-", stream_id);
        let stream_json_name = fs::read_dir(&items_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|f| f.starts_with(&stream_prefix) && f.ends_with(".json"))
            .expect("stream JSON dossier created");
        let stream_txt_name = stream_json_name.replace(".json", ".txt");
        let stream_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(items_dir.join(&stream_json_name)).unwrap())
                .unwrap();
        assert_eq!(stream_json["dossier_type"], "stream_event");
        assert_eq!(stream_json["event"]["id"], stream_id);
        let stream_txt = fs::read_to_string(items_dir.join(&stream_txt_name)).unwrap();
        assert!(stream_txt.contains("LIVE STREAM EVENT DOSSIER"));
        assert!(stream_txt.contains("dropper.exe"));

        // 6. Missing IDs / IPs handled gracefully without panicking.
        let missing_q = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::QueueItem(999_999)),
            Some(&ai_tx),
        );
        assert!(missing_q.contains("no longer exists in catalog"));
        let missing_orig = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Origin(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))),
            Some(&ai_tx),
        );
        assert!(missing_orig.contains("no longer exists in catalog"));
        let missing_dest = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Destination(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))),
            Some(&ai_tx),
        );
        assert!(missing_dest.contains("no longer exists in catalog"));
        let missing_err = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::Error(999_999)),
            Some(&ai_tx),
        );
        assert!(missing_err.contains("no longer exists in catalog"));
        let missing_stream = catalog.handle_user_action(
            UserAction::ExportItem(ExportItemTarget::StreamEvent(999_999)),
            Some(&ai_tx),
        );
        assert!(missing_stream.contains("no longer exists in catalog"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ptr_nxdomain_does_not_escalate_and_inbound_error_uses_src_port_and_system_dns_trusted() {
        let (cfg, root) = temp_config();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let comcast_dns = IpAddr::V4(Ipv4Addr::new(75, 75, 75, 75));

        let mut catalog =
            TrafficCatalog::new(&cfg, true, CaptureMode::RawPacketAndProcess, vec![local_ip]);
        catalog.set_system_dns_servers(vec![comcast_dns]);

        // 1. Outbound DNS traffic to configured ISP DNS resolver should not be flagged.
        catalog.ingest_capture_event(
            CaptureEvent::Traffic(TrafficEvent {
                id: 0,
                timestamp: Utc::now(),
                direction: Direction::Outbound,
                protocol: Protocol::Dns,
                src_ip: local_ip,
                src_port: 54100,
                dst_ip: comcast_dns,
                dst_port: 53,
                bytes: 72,
                packets: 1,
                tcp_flags: None,
                tcp_state: None,
                hostname: None,
                process: None,
                interface_name: Some("Wi-Fi".to_string()),
                note: None,
            }),
            None,
        );
        assert!(catalog.snapshot().queue.is_empty());

        // 2. 10 reverse-DNS PTR NXDOMAINs from 75.75.75.75:53 must NOT promote Comcast DNS to Threat Queue.
        for i in 0..10u16 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Low,
                    kind: ErrorKind::DnsNxdomain,
                    src_ip: Some(comcast_dns),
                    src_port: Some(53),
                    dst_ip: Some(local_ip),
                    dst_port: Some(59000 + i),
                    domain: Some(format!("{}.137.159.162.in-addr.arpa", i)),
                    process: None,
                    detail: "DNS NXDOMAIN for PTR".to_string(),
                }),
                None,
            );
        }
        let snap_after_ptr = catalog.snapshot();
        assert_eq!(snap_after_ptr.errors.len(), 10);
        assert!(snap_after_ptr.errors.iter().all(|e| e.severity == Severity::Info));
        assert!(
            snap_after_ptr.queue.is_empty(),
            "PTR NXDOMAINs must not pollute Threat Queue: {:?}",
            snap_after_ptr.queue
        );

        // 3. Real inbound non-PTR error burst from an unknown public IP uses err.src_port as remote_port (not local dst_port!).
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        for _ in 0..3 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Medium,
                    kind: ErrorKind::DnsNxdomain,
                    src_ip: Some(attacker),
                    src_port: Some(53),
                    dst_ip: Some(local_ip),
                    dst_port: Some(59347),
                    domain: Some("xj82k9q.top".to_string()),
                    process: None,
                    detail: "DNS NXDOMAIN for forward DGA domain".to_string(),
                }),
                None,
            );
        }
        let snap_after_dga = catalog.snapshot();
        assert_eq!(snap_after_dga.queue.len(), 1);
        assert_eq!(
            snap_after_dga.queue[0].key.remote_port, 53,
            "inbound error remote_port must be err.src_port (53), not local dst_port (59347)"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn custom_dns_servers_and_trusted_processes_auto_verify_clean_traffic() {
        let (mut cfg, root) = temp_config();
        cfg.custom_dns_servers = vec!["9.9.9.9".to_string(), "not-an-ip".to_string()];
        cfg.trusted_processes = vec!["  MyBackup.EXE ".to_string()];

        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog =
            TrafficCatalog::new(&cfg, false, CaptureMode::ConnectionAndMib, vec![local_ip]);
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        // 1. Custom DNS server on port 853 (DoT) with 0 errors -> auto-verified, not queued.
        let ev_dns = make_traffic(
            [10, 0, 0, 165],
            54001,
            [9, 9, 9, 9],
            853,
            Direction::Outbound,
            Protocol::Tls,
            None,
            None,
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_dns), Some(&ai_tx));
        let snap1 = catalog.snapshot();
        assert!(
            snap1.queue.is_empty(),
            "custom DNS server on port 853 should not be queued"
        );
        let dns_ep = snap1
            .destinations
            .iter()
            .find(|e| e.ip == IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))
            .expect("custom DNS endpoint recorded");
        assert_eq!(dns_ep.verdict, TrustVerdict::VerifiedBenign);

        // 2. Same custom DNS IP on non-DNS port 4444 -> NOT trusted as DNS, should be queued.
        let ev_dns_bad_port = make_traffic(
            [10, 0, 0, 165],
            54002,
            [9, 9, 9, 9],
            4444,
            Direction::Outbound,
            Protocol::Tcp,
            None,
            None,
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_dns_bad_port), Some(&ai_tx));
        assert_eq!(
            catalog.snapshot().queue.len(),
            1,
            "custom DNS IP on port 4444 must still be queued"
        );

        // 3. Trusted process (case-insensitive match) connecting to raw public IP on 443 -> auto-verified!
        let backup_proc = ProcessInfo {
            pid: 4242,
            name: "mybackup.exe".to_string(),
            exe_path: Some(r"C:\Program Files\MyBackup\mybackup.exe".to_string()),
        };
        let ev_trusted_proc = make_traffic(
            [10, 0, 0, 165],
            54003,
            [198, 51, 100, 44],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(backup_proc.clone()),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_trusted_proc), Some(&ai_tx));
        let snap2 = catalog.snapshot();
        assert_eq!(
            snap2.queue.len(),
            1,
            "trusted process with 0 errors must not be queued"
        );
        let backup_ep = snap2
            .destinations
            .iter()
            .find(|e| e.ip == IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)))
            .expect("trusted process destination recorded");
        assert_eq!(backup_ep.verdict, TrustVerdict::VerifiedBenign);

        // 4. Same trusted process hitting a remote IP with related errors -> NOT auto-trusted!
        let err_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity: Severity::Medium,
                kind: ErrorKind::TcpReset,
                src_ip: Some(err_ip),
                src_port: Some(443),
                dst_ip: Some(local_ip),
                dst_port: Some(54004),
                domain: None,
                process: Some(backup_proc.clone()),
                detail: "Peer reset connection".to_string(),
            }),
            Some(&ai_tx),
        );
        let ev_with_err = make_traffic(
            [10, 0, 0, 165],
            54004,
            [203, 0, 113, 88],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(backup_proc),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev_with_err), Some(&ai_tx));
        let snap3 = catalog.snapshot();
        assert!(
            snap3.queue.iter().any(|q| q.key.remote_ip == err_ip),
            "trusted process must NOT be auto-verified when remote IP has related errors"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ai_auto_verify_max_risk_controls_autonomous_verification_cutoff() {
        let (mut cfg, root) = temp_config();
        cfg.ai_auto_verify_max_risk = 10;

        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog =
            TrafficCatalog::new(&cfg, false, CaptureMode::ConnectionAndMib, vec![local_ip]);
        let (ai_tx, _ai_rx) = mpsc::channel::<AiTriageRequest>(16);

        let chrome = ProcessInfo {
            pid: 1200,
            name: "chrome.exe".to_string(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        };

        // Flow 1: AI returns VerifiedBenign with risk_score = 15 (>= 10) -> must stay in queue as Unverified.
        let ev1 = make_traffic(
            [10, 0, 0, 165],
            51100,
            [142, 250, 190, 78],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(chrome.clone()),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev1), Some(&ai_tx));
        let q1 = catalog.snapshot().queue[0].clone();
        assert!(q1.heuristic_score < 40);

        catalog.apply_ai_result(AiTriageResult {
            queue_id: q1.id,
            key: q1.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::VerifiedBenign,
                risk_score: 15,
                category: "Browser HTTPS".to_string(),
                summary: "Routine HTTPS session.".to_string(),
                recommended_action: "allow".to_string(),
                latency_ms: 20,
                assessed_at: Utc::now(),
                model_name: "test-model".to_string(),
            },
        });
        let snap1 = catalog.snapshot();
        assert_eq!(snap1.queue.len(), 1);
        assert_eq!(snap1.queue[0].verdict, TrustVerdict::Unverified);

        // Raise ai_auto_verify_max_risk via apply_config to 30 and assess a second flow with risk_score = 26 (< 30) -> auto-verifies!
        cfg.ai_auto_verify_max_risk = 30;
        let _ = catalog.apply_config(&cfg);

        let ev2 = make_traffic(
            [10, 0, 0, 165],
            51101,
            [142, 250, 190, 79],
            443,
            Direction::Outbound,
            Protocol::Tls,
            None,
            Some(chrome),
        );
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev2), Some(&ai_tx));
        let q2 = catalog
            .snapshot()
            .queue
            .into_iter()
            .find(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::new(142, 250, 190, 79)))
            .expect("second flow queued");

        catalog.apply_ai_result(AiTriageResult {
            queue_id: q2.id,
            key: q2.key.clone(),
            assessment: AiAssessment {
                verdict: AiVerdictLabel::VerifiedBenign,
                risk_score: 26,
                category: "Browser HTTPS".to_string(),
                summary: "Routine CDN edge HTTPS.".to_string(),
                recommended_action: "allow".to_string(),
                latency_ms: 22,
                assessed_at: Utc::now(),
                model_name: "test-model".to_string(),
            },
        });

        let snap2 = catalog.snapshot();
        assert!(
            !snap2
                .queue
                .iter()
                .any(|q| q.key.remote_ip == IpAddr::V4(Ipv4Addr::new(142, 250, 190, 79))),
            "flow with risk 26 should auto-verify when ai_auto_verify_max_risk is 30"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_config_updates_fields_trims_buffers_and_logs_activity() {
        let (mut cfg, root) = temp_config();
        cfg.max_live_stream = 250;
        cfg.max_errors = 250;

        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog =
            TrafficCatalog::new(&cfg, false, CaptureMode::ConnectionAndMib, vec![local_ip]);

        // Populate 180 stream events (IDs 1..=180) and 160 errors (IDs 1..=160).
        for i in 1..=180u64 {
            let mut ev = make_traffic(
                [10, 0, 0, 165],
                50000 + (i as u16),
                [10, 0, 0, 1],
                80,
                Direction::Local,
                Protocol::Http,
                None,
                None,
            );
            ev.id = i;
            catalog.ingest_capture_event(CaptureEvent::Traffic(ev), None);
        }
        for i in 1..=160u64 {
            catalog.ingest_capture_event(
                CaptureEvent::Error(NetworkError {
                    id: i,
                    timestamp: Utc::now(),
                    severity: Severity::Low,
                    kind: ErrorKind::KernelMibError,
                    src_ip: None,
                    src_port: None,
                    dst_ip: None,
                    dst_port: None,
                    domain: None,
                    process: None,
                    detail: format!("err #{i}"),
                }),
                None,
            );
        }

        assert_eq!(catalog.snapshot().live_stream.len(), 180);
        assert_eq!(catalog.snapshot().errors.len(), 160);

        // Hot-reload settings with lowered limits (including below-100 clamping), new dirs, model, DNS & trusted procs.
        let mut updated = cfg.clone();
        updated.data_dir = root.join("data_v2");
        updated.export_dir = root.join("exports_v2");
        updated.max_live_stream = 120;
        updated.max_errors = 50; // clamped to minimum 100
        updated.model_label = "Qwen3-8B-Custom".to_string();
        updated.ai_url = "http://10.0.0.5:8080".to_string();
        updated.custom_dns_servers = vec!["1.0.0.1".to_string()];
        updated.trusted_processes = vec!["SyncTool.exe".to_string()];

        let summary = catalog.apply_config(&updated);
        assert!(summary.contains("Applied updated settings"), "summary: {summary}");

        let snap = catalog.snapshot();
        assert_eq!(snap.live_stream.len(), 120);
        // Newest events remain at front (ID 180 down to 61).
        assert_eq!(snap.live_stream[0].id, 180);
        assert_eq!(snap.live_stream[119].id, 61);

        assert_eq!(snap.errors.len(), 100, "max_errors must clamp to minimum 100");
        assert_eq!(snap.errors[0].id, 160);
        assert_eq!(snap.errors[99].id, 61);

        assert_eq!(snap.ai_status.model_name, "Qwen3-8B-Custom");
        assert_eq!(snap.ai_status.endpoint_url, "http://10.0.0.5:8080");
        assert_eq!(catalog.data_dir, root.join("data_v2"));
        assert_eq!(catalog.export_dir, root.join("exports_v2"));
        assert!(snap
            .activity_log
            .iter()
            .any(|a| a.message.contains("Applied updated settings")));

        // Verify hot-reloaded custom_dns_servers and trusted_processes take effect immediately.
        assert!(catalog.is_trusted_system_dns(
            IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            53,
            0
        ));
        assert!(catalog.is_trusted_process(
            Some("synctool.exe"),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
            0
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catalog_tracks_downloading_ai_status_cache_dir_and_branding() {
        let (cfg, root) = temp_config();
        let mut catalog = TrafficCatalog::new(
            &cfg,
            false,
            CaptureMode::ConnectionAndMib,
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))],
        );

        let snap0 = catalog.snapshot();
        let expected_cache = crate::config::default_model_download_dir()
            .to_string_lossy()
            .to_string();
        assert_eq!(
            snap0.ai_status.model_cache_dir.as_deref(),
            Some(expected_cache.as_str())
        );
        assert!(snap0
            .activity_log
            .iter()
            .any(|a| a.message.contains("NetWatch started") && !a.message.contains("NetWatch AI")));

        let mut dl_status = snap0.ai_status.clone();
        dl_status.state = AiEngineState::Downloading;
        dl_status.status_detail = Some("Downloading 52% (1.3/2.5 GB)".to_string());
        catalog.update_ai_status(dl_status);

        let mut ready_status = catalog.snapshot().ai_status;
        assert_eq!(ready_status.state, AiEngineState::Downloading);
        ready_status.state = AiEngineState::ReadyIdle;
        ready_status.status_detail = None;
        catalog.update_ai_status(ready_status);

        let snap2 = catalog.snapshot();
        assert_eq!(snap2.ai_status.state, AiEngineState::ReadyIdle);
        assert!(snap2
            .activity_log
            .iter()
            .any(|a| a.message.contains("Downloading 52%")));
        assert!(snap2
            .activity_log
            .iter()
            .any(|a| a.message.contains("Autonomous AI ready:")));

        // Attached item >600 chars is bounded cleanly while <=600 chars is preserved intact.
        let long_attached = "A".repeat(750);
        let ctx = catalog.build_chat_telemetry_context(Some(&long_attached));
        let attached_line = ctx
            .split("ATTACHED / FOCUSED ITEM:\n")
            .nth(1)
            .and_then(|s| s.lines().next())
            .expect("attached item line present");
        assert!(attached_line.chars().count() <= 604);
        assert!(attached_line.chars().count() >= 590);

        let _ = fs::remove_dir_all(&root);
    }
}

fn parse_custom_dns_servers(entries: &[String]) -> HashSet<IpAddr> {
    entries
        .iter()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .collect()
}

fn parse_trusted_processes(entries: &[String]) -> HashSet<String> {
    entries
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_ptr_nxdomain_error(err: &NetworkError) -> bool {
    if err.kind != ErrorKind::DnsNxdomain {
        return false;
    }
    err.domain
        .as_deref()
        .map(|d| {
            let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
            clean.ends_with(".in-addr.arpa") || clean.ends_with(".ip6.arpa")
        })
        .unwrap_or(false)
}
