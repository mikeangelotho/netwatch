use crate::config::AppConfig;
use crate::types::{
    AiAssessment, AiChatRequest, AiChatResponse, AiEngineState, AiStatus, AiTriageRequest,
    AiTriageResult, AiVerdictLabel, ChatRole, QueueKey,
};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind as IoErrorKind, Read};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const DEDUP_TTL: Duration = Duration::from_secs(300);
const HEALTH_TIMEOUT: Duration = Duration::from_millis(1500);
const COMPLETION_TIMEOUT: Duration = Duration::from_secs(30);
const CHAT_COMPLETION_TIMEOUT: Duration = Duration::from_secs(45);
const STARTUP_MAX_WAIT: Duration = Duration::from_secs(180);
const DOWNLOAD_MAX_WAIT: Duration = Duration::from_secs(1800);
const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(500);
const RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(15);
const MAX_CHAT_HISTORY_MESSAGES: usize = 6;
const MAX_TOOL_ROUNDS: usize = 4;
const MAX_TOOL_CALLS_PER_ROUND: usize = 5;

const SYSTEM_PROMPT: &str = "\
You are NetWatch, an objective Windows network security triage analyst. \
Classify the telemetry record into strict JSON matching the schema. \
Standard benign protocols include TCP/UDP 53 & 853 (DNS/DoT), UDP 123 (NTP time sync), TCP/UDP 443 (HTTPS/QUIC), and UDP 3478/5349/19302 (STUN/TURN/WebRTC). \
Verdicts and risk_score scale: \
verified_benign (0-20) = legitimate browser/OS/VPN/AV/app traffic or standard NTP/STUN/DNS/HTTPS to a known service or CDN with no compromise signals; \
unverified (21-49) = routine or ambiguous external endpoint lacking strong benign or malicious proof (action: monitor); \
suspicious (50-79) = anomalies such as unusual ports, LOLBins (powershell/cmd/rundll32), raw public IP without DNS on non-standard traffic, elevated errors, or temp paths (action: investigate); \
threat (80-100) = high-confidence malicious activity such as C2/backdoor ports (4444/1337/31337), Temp executable, active port scan, forward-domain DGA NXDOMAIN burst, or invalid TCP scan flags (action: block). \
Align risk_score with HeuristicScore when signals are strong. \
Keep category to 2-4 words and summary to ONE short factual sentence under 18 words.";

const CHAT_SYSTEM_PROMPT: &str = "\
You are NetWatch, a concise, factual Windows network security analyst embedded in a live terminal monitor. \
You have direct tool access to EVERY datapoint in NetWatch via function calling: \
get_overview (interfaces, throughput, protocols, totals, verdicts, AI status), \
query_errors (full errors queue across all recorded errors), \
query_threat_queue (full threat triage queue with AI assessments and heuristics), \
query_endpoints (all origin and destination endpoint records), \
query_live_stream (recent live traffic events), and \
query_activity_log (recent audit and AI activity log entries), \
plus (when enabled) lookup_ip_intel (live RDAP/ASN/Geo IP ownership and hosting/proxy checks) and \
web_search (live web search for external security context). \
When the user message contains [ATTACHED ITEM FROM USER], that block IS the exact live stream log, queue item, endpoint, or error the user attached from the UI. Analyze it directly as the primary focus of their question (and call lookup_ip_intel, web_search, query_live_stream, query_endpoints, or query_errors if deeper context helps). Never claim there is no attachment when [ATTACHED ITEM FROM USER] is present. \
Tool usage rules: \
- Call query_errors whenever the user asks about the errors queue, error counts, ICMP/DNS/TCP/HTTP/MIB errors, or specific errors. \
- Call query_threat_queue, query_endpoints, query_live_stream, query_activity_log, or get_overview whenever the user asks about items beyond the overview digest or wants exact details across all records. \
- Call lookup_ip_intel when asked who owns an IP or whether a public IP belongs to a cloud, CDN, ISP, hosting, proxy, or malicious provider. \
- Call web_search when asked to look up an unknown Windows process, port, protocol, domain, CVE, or external security context. \
Ground answers strictly in the LIVE TELEMETRY SNAPSHOT and tool results. \
Cite exact IPs, ports, hostnames, process names, verdicts, risk scores, and error counts; do not invent or guess data not present in the snapshot or tool results. \
Reply concisely in plain text or short '- ' bullets suited for a Windows terminal chat panel (no emojis, no markdown tables, and no ** bold syntax). \
Lead with the highest-priority security findings and concrete next checks.";

/// Unified channel bundle and lifecycle guard returned by [`start_ai_engine`].
pub struct AiEngineChannels {
    pub triage_tx: mpsc::Sender<AiTriageRequest>,
    pub triage_rx: mpsc::Receiver<AiTriageResult>,
    pub chat_tx: mpsc::Sender<AiChatRequest>,
    pub chat_rx: mpsc::Receiver<AiChatResponse>,
    pub status_rx: watch::Receiver<AiStatus>,
    pub guard: AiEngineGuard,
}

#[cfg(windows)]
struct JobObjectHandle(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: Windows kernel HANDLE values are process-wide and safe to transfer across threads.
// Access to the handle is exclusively owned by `JobObjectHandle` and closed once on drop.
#[cfg(windows)]
unsafe impl Send for JobObjectHandle {}

#[cfg(windows)]
impl Drop for JobObjectHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid anonymous job handle created by `CreateJobObjectW`.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct ManagedChild {
    child: Child,
    #[cfg(windows)]
    job: Option<JobObjectHandle>,
}

/// Lifecycle guard for the autonomous AI engine and any auto-spawned `llama-server` child process.
pub struct AiEngineGuard {
    shutdown_tx: Option<watch::Sender<bool>>,
    child: Arc<Mutex<Option<ManagedChild>>>,
    task: Option<JoinHandle<()>>,
    stopped: bool,
}

impl AiEngineGuard {
    /// Cleanly stop the AI background task and terminate any spawned `llama-server` process.
    pub fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        kill_child_process(&self.child);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for AiEngineGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn kill_child_process(child_slot: &Arc<Mutex<Option<ManagedChild>>>) {
    if let Ok(mut guard) = child_slot.lock() {
        if let Some(mut managed) = guard.take() {
            let _ = managed.child.kill();
            let _ = managed.child.wait();
            #[cfg(windows)]
            drop(managed.job.take());
        }
    }
}

/// Start the autonomous low-load AI triage and interactive analyst chat engine.
///
/// - When `config.no_ai` is true, immediately publishes `Disabled`, drains triage requests,
///   immediately responds to chat requests with a clear disabled notice, and never spawns `llama-server`.
/// - Otherwise probes `<ai_url>/health`; if not running and `!config.external_ai`, spawns `llama-server`
///   with minimal-load flags, `Stdio::null()`, and (on Windows) a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
///   Job Object so no orphaned process or VRAM remains even on abrupt termination.
pub fn start_ai_engine(config: AppConfig) -> AiEngineChannels {
    let (triage_tx, mut triage_req_rx) = mpsc::channel::<AiTriageRequest>(64);
    let (triage_res_tx, triage_rx) = mpsc::channel::<AiTriageResult>(64);
    let (chat_tx, mut chat_req_rx) = mpsc::channel::<AiChatRequest>(32);
    let (chat_res_tx, chat_rx) = mpsc::channel::<AiChatResponse>(32);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let child_slot: Arc<Mutex<Option<ManagedChild>>> = Arc::new(Mutex::new(None));

    let (endpoint_url, spawn_port) = resolve_endpoint(&config);
    let model_cache_dir = crate::config::default_model_download_dir()
        .to_string_lossy()
        .to_string();

    if config.no_ai {
        let model_label = config.model_label.clone();
        let disabled_status = AiStatus {
            state: AiEngineState::Disabled,
            model_name: model_label.clone(),
            backend_label: "Heuristics Only (--no-ai)".to_string(),
            endpoint_url,
            total_assessments: 0,
            avg_latency_ms: 0,
            pending_requests: 0,
            last_error: None,
            status_detail: None,
            model_cache_dir: Some(model_cache_dir),
        };
        let (status_tx, status_rx) = watch::channel(disabled_status);

        let task = tokio::runtime::Handle::try_current().ok().map(|handle| {
            handle.spawn(async move {
                let _keep_status_tx = status_tx;
                let mut chat_open = true;
                let mut triage_open = true;
                while chat_open || triage_open {
                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        maybe_chat = chat_req_rx.recv(), if chat_open => {
                            match maybe_chat {
                                Some(chat_req) => {
                                    let _ = chat_res_tx.send(AiChatResponse {
                                        request_id: chat_req.request_id,
                                        reply: Err(
                                            "AI engine is disabled (--no-ai). Restart without --no-ai to chat with the local model."
                                                .to_string(),
                                        ),
                                        latency_ms: 0,
                                        model_name: model_label.clone(),
                                        tools_used: Vec::new(),
                                    }).await;
                                }
                                None => {
                                    chat_open = false;
                                }
                            }
                        }
                        maybe_req = triage_req_rx.recv(), if triage_open => {
                            if maybe_req.is_none() {
                                triage_open = false;
                            }
                        }
                    }
                }
            })
        });

        let guard = AiEngineGuard {
            shutdown_tx: Some(shutdown_tx),
            child: child_slot,
            task,
            stopped: false,
        };
        return AiEngineChannels {
            triage_tx,
            triage_rx,
            chat_tx,
            chat_rx,
            status_rx,
            guard,
        };
    }

    let backend_label = if config.external_ai {
        "External OpenAI API".to_string()
    } else if config.gpu_layers > 0 {
        "llama-server Vulkan".to_string()
    } else {
        "llama-server CPU".to_string()
    };

    let initial_status = AiStatus {
        state: AiEngineState::Starting,
        model_name: config.model_label.clone(),
        backend_label: backend_label.clone(),
        endpoint_url: endpoint_url.clone(),
        total_assessments: 0,
        avg_latency_ms: 0,
        pending_requests: 0,
        last_error: None,
        status_detail: None,
        model_cache_dir: Some(model_cache_dir),
    };
    let (status_tx, status_rx) = watch::channel(initial_status.clone());
    let status_tx = Arc::new(status_tx);
    let task_child_slot = Arc::clone(&child_slot);

    let task = tokio::runtime::Handle::try_current().ok().map(|handle| {
        handle.spawn(async move {
            run_ai_worker(
                config,
                endpoint_url,
                spawn_port,
                initial_status,
                triage_req_rx,
                triage_res_tx,
                chat_req_rx,
                chat_res_tx,
                status_tx,
                shutdown_rx,
                task_child_slot,
            )
            .await;
        })
    });

    let guard = AiEngineGuard {
        shutdown_tx: Some(shutdown_tx),
        child: child_slot,
        task,
        stopped: false,
    };

    AiEngineChannels {
        triage_tx,
        triage_rx,
        chat_tx,
        chat_rx,
        status_rx,
        guard,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthProbe {
    Ready,
    Loading,
    Unreachable,
}

enum WorkerItem {
    Chat(AiChatRequest),
    Triage(AiTriageRequest),
}

#[derive(Debug, Clone)]
struct ServerPropsInfo {
    n_ctx: Option<u32>,
    model_alias: Option<String>,
}

fn apply_auth_header(
    req: reqwest::RequestBuilder,
    api_key: Option<&str>,
) -> reqwest::RequestBuilder {
    match api_key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(key) => req.bearer_auth(key),
        None => req,
    }
}

async fn probe_server_props(
    client: &reqwest::Client,
    base_url: &str,
    api_key: Option<&str>,
) -> Option<ServerPropsInfo> {
    let url = format!("{}/props", base_url.trim_end_matches('/'));
    let resp = apply_auth_header(client.get(&url).timeout(HEALTH_TIMEOUT), api_key)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    let n_ctx = val
        .get("default_generation_settings")
        .and_then(|g| g.get("n_ctx"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    let model_alias = val
        .get("model_alias")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Some(ServerPropsInfo { n_ctx, model_alias })
}

fn server_props_compatible(props: &ServerPropsInfo, config: &AppConfig) -> bool {
    if let Some(n_ctx) = props.n_ctx {
        if n_ctx < config.ai_ctx {
            return false;
        }
    }
    if let Some(ref alias) = props.model_alias {
        let alias_lc = alias.to_ascii_lowercase();
        let expected_key = config
            .model_path
            .as_ref()
            .and_then(|p| p.file_stem().and_then(|s| s.to_str()))
            .unwrap_or(&config.model_hf)
            .split('/')
            .last()
            .unwrap_or(&config.model_hf)
            .split(':')
            .next()
            .unwrap_or(&config.model_hf)
            .trim_end_matches("-GGUF")
            .trim_end_matches("-gguf")
            .to_ascii_lowercase();
        if !expected_key.is_empty() && !alias_lc.contains(&expected_key) {
            return false;
        }
    }
    true
}

fn find_open_local_port(start_port: u16) -> Option<u16> {
    for offset in 1..=16u16 {
        let candidate = start_port.saturating_add(offset);
        if candidate < 1024 {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
            return Some(candidate);
        }
    }
    None
}

async fn probe_health(
    client: &reqwest::Client,
    base_url: &str,
    api_key: Option<&str>,
) -> HealthProbe {
    let url = format!("{}/health", base_url.trim_end_matches('/'));
    match apply_auth_header(client.get(&url).timeout(HEALTH_TIMEOUT), api_key)
        .send()
        .await
    {
        Ok(resp) if resp.status() == StatusCode::OK => HealthProbe::Ready,
        Ok(resp) if resp.status() == StatusCode::SERVICE_UNAVAILABLE => HealthProbe::Loading,
        _ => HealthProbe::Unreachable,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ai_worker(
    config: AppConfig,
    mut endpoint_url: String,
    mut spawn_port: u16,
    mut status: AiStatus,
    mut triage_req_rx: mpsc::Receiver<AiTriageRequest>,
    triage_res_tx: mpsc::Sender<AiTriageResult>,
    mut chat_req_rx: mpsc::Receiver<AiChatRequest>,
    chat_res_tx: mpsc::Sender<AiChatResponse>,
    status_tx: Arc<watch::Sender<AiStatus>>,
    mut shutdown_rx: watch::Receiver<bool>,
    child_slot: Arc<Mutex<Option<ManagedChild>>>,
) {
    let mut chat_open = true;
    let mut triage_open = true;

    let client = match reqwest::Client::builder().build() {
        Ok(c) => c,
        Err(e) => {
            let err_msg = format!("HTTP client initialization failed: {e}");
            status.state = AiEngineState::DegradedHeuristicsOnly;
            status.last_error = Some(err_msg.clone());
            let _ = status_tx.send(status.clone());
            drain_requests(
                &mut triage_req_rx,
                &mut chat_req_rx,
                &chat_res_tx,
                &mut shutdown_rx,
                &status.model_name,
                &err_msg,
            )
            .await;
            return;
        }
    };

    // Phase 1: Check if an AI server is already running on endpoint_url.
    // When auto-managing local llama-server (!config.external_ai), verify via `/props` that any
    // pre-existing llama-server has sufficient `n_ctx` and matches the requested model; if it's a
    // stale server (e.g., an older 2048-ctx instance), automatically launch a clean one on a free
    // adjacent loopback port rather than hitting context-overflow errors.
    let mut ready = false;
    let api_key = config.ai_api_key.as_deref();
    let mut initial_probe = probe_health(&client, &endpoint_url, api_key).await;

    if initial_probe == HealthProbe::Ready && !config.external_ai {
        if let Some(props) = probe_server_props(&client, &endpoint_url, api_key).await {
            if !server_props_compatible(&props, &config) {
                if let Some(alt_port) = find_open_local_port(spawn_port) {
                    spawn_port = alt_port;
                    endpoint_url = format!("http://127.0.0.1:{}", alt_port);
                    status.endpoint_url = endpoint_url.clone();
                    let _ = status_tx.send(status.clone());
                    initial_probe = HealthProbe::Unreachable;
                }
            }
        }
    }

    match initial_probe {
        HealthProbe::Ready => {
            ready = true;
            if !config.external_ai {
                status.backend_label = format!("{} (existing)", status.backend_label);
            }
            status.state = AiEngineState::ReadyIdle;
            status.status_detail = None;
            status.last_error = None;
            let _ = status_tx.send(status.clone());
        }
        HealthProbe::Loading => {
            // Another instance is already loading a model on this port; wait for readiness without spawning a duplicate.
            ready = wait_for_readiness(
                &client,
                &endpoint_url,
                api_key,
                &child_slot,
                &mut chat_req_rx,
                &chat_res_tx,
                &mut chat_open,
                &mut shutdown_rx,
                &mut status,
                &status_tx,
            )
            .await;
        }
        HealthProbe::Unreachable => {
            if config.external_ai {
                status.state = AiEngineState::DegradedHeuristicsOnly;
                status.status_detail = None;
                status.last_error = Some(format!(
                    "External AI server unreachable at {}",
                    endpoint_url
                ));
                let _ = status_tx.send(status.clone());
            } else {
                // Before spawning local llama-server with `-hf`, check whether the HF model is
                // already cached so the UI immediately reflects model download state & cache dir.
                if config.model_path.is_none() {
                    let configured_missing = config
                        .llama_server_path
                        .as_deref()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|p| !p.is_file())
                        .unwrap_or(false);
                    if !configured_missing {
                        let resolved_bin = crate::config::resolve_llama_server_binary(
                            config.llama_server_path.as_deref(),
                        );
                        if let Some(bin) = resolved_bin {
                            let cached_models = tokio::task::spawn_blocking(move || {
                                crate::config::discover_llama_cached_hf_models(Some(bin.as_path()))
                            })
                            .await
                            .unwrap_or_default();
                            if !is_hf_model_cached(&config.model_hf, &cached_models) {
                                let cache_dir = status
                                    .model_cache_dir
                                    .clone()
                                    .unwrap_or_else(|| {
                                        crate::config::default_model_download_dir()
                                            .to_string_lossy()
                                            .to_string()
                                    });
                                status.state = AiEngineState::Downloading;
                                status.status_detail = Some(format!(
                                    "Downloading {} -> {}",
                                    config.model_hf, cache_dir
                                ));
                                let _ = status_tx.send(status.clone());
                            }
                        }
                    }
                }

                // Spawn local llama-server with minimal-load flags, stderr progress reader, and Job Object guard.
                match spawn_llama_server(&config, spawn_port, Some(Arc::clone(&status_tx))) {
                    Ok(managed) => {
                        if let Ok(mut guard) = child_slot.lock() {
                            *guard = Some(managed);
                        }
                        ready = wait_for_readiness(
                            &client,
                            &endpoint_url,
                            api_key,
                            &child_slot,
                            &mut chat_req_rx,
                            &chat_res_tx,
                            &mut chat_open,
                            &mut shutdown_rx,
                            &mut status,
                            &status_tx,
                        )
                        .await;
                    }
                    Err(err_msg) => {
                        status.state = AiEngineState::DegradedHeuristicsOnly;
                        status.status_detail = None;
                        status.last_error = Some(err_msg);
                        let _ = status_tx.send(status.clone());
                    }
                }
            }
        }
    }

    if *shutdown_rx.borrow() {
        kill_child_process(&child_slot);
        return;
    }

    // Phase 2: Single-concurrency worker loop with interactive chat preempting background triage.
    let mut dedup_cache: HashMap<QueueKey, (Instant, u8)> = HashMap::new();
    let ip_cache: Arc<tokio::sync::Mutex<HashMap<String, String>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let web_search_enabled = !config.no_web_search;
    let mut total_completed_requests: u64 = 0;
    let mut total_latency_ms: u128 = 0;
    let mut consecutive_failures: u32 = 0;
    let mut last_recovery_probe = Instant::now();

    loop {
        if !chat_open && !triage_open {
            break;
        }

        let work = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            maybe_chat = chat_req_rx.recv(), if chat_open => {
                match maybe_chat {
                    Some(req) => WorkerItem::Chat(req),
                    None => {
                        chat_open = false;
                        continue;
                    }
                }
            }
            maybe_req = triage_req_rx.recv(), if triage_open => {
                match maybe_req {
                    Some(r) => WorkerItem::Triage(r),
                    None => {
                        triage_open = false;
                        continue;
                    }
                }
            }
        };

        match work {
            WorkerItem::Chat(chat_req) => {
                if !ready {
                    last_recovery_probe = Instant::now();
                    match probe_health(&client, &endpoint_url, api_key).await {
                        HealthProbe::Ready => {
                            ready = true;
                            consecutive_failures = 0;
                            status.state = AiEngineState::ReadyIdle;
                            status.status_detail = None;
                            status.last_error = None;
                            let _ = status_tx.send(status.clone());
                        }
                        HealthProbe::Loading => {
                            let live_status = status_tx.borrow().clone();
                            let _ = chat_res_tx
                                .send(AiChatResponse {
                                    request_id: chat_req.request_id,
                                    reply: Err(startup_chat_notice(&live_status)),
                                    latency_ms: 0,
                                    model_name: status.model_name.clone(),
                                    tools_used: Vec::new(),
                                })
                                .await;
                            continue;
                        }
                        HealthProbe::Unreachable => {
                            let detail = status
                                .last_error
                                .as_deref()
                                .unwrap_or("server unreachable");
                            let _ = chat_res_tx
                                .send(AiChatResponse {
                                    request_id: chat_req.request_id,
                                    reply: Err(format!(
                                        "Local AI server is currently unavailable (heuristics-only mode): {detail}"
                                    )),
                                    latency_ms: 0,
                                    model_name: status.model_name.clone(),
                                    tools_used: Vec::new(),
                                })
                                .await;
                            continue;
                        }
                    }
                }

                status.state = AiEngineState::Assessing;
                status.pending_requests = triage_req_rx
                    .len()
                    .saturating_add(chat_req_rx.len())
                    .saturating_add(1);
                let _ = status_tx.send(status.clone());

                let started = Instant::now();
                let chat_result = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = complete_chat(
                        &client,
                        &endpoint_url,
                        &config.model_label,
                        api_key,
                        &chat_req,
                        web_search_enabled,
                        &ip_cache,
                    ) => res,
                };
                let elapsed_ms = started.elapsed().as_millis() as u64;

                match chat_result {
                    Ok((reply_text, reported_model, tools_used)) => {
                        consecutive_failures = 0;
                        total_completed_requests = total_completed_requests.saturating_add(1);
                        total_latency_ms = total_latency_ms.saturating_add(elapsed_ms as u128);
                        status.avg_latency_ms =
                            (total_latency_ms / total_completed_requests as u128) as u64;
                        status.state = AiEngineState::ReadyIdle;
                        status.pending_requests =
                            triage_req_rx.len().saturating_add(chat_req_rx.len());
                        status.last_error = None;
                        let _ = status_tx.send(status.clone());

                        let _ = chat_res_tx
                            .send(AiChatResponse {
                                request_id: chat_req.request_id,
                                reply: Ok(reply_text),
                                latency_ms: elapsed_ms,
                                model_name: reported_model,
                                tools_used,
                            })
                            .await;
                    }
                    Err(err) => {
                        consecutive_failures += 1;
                        let child_exited = check_child_exited(&child_slot);
                        let err_msg = match child_exited {
                            Some(ref msg) => {
                                format!("llama-server exited ({msg}); last error: {err}")
                            }
                            None => err.to_string(),
                        };
                        status.last_error = Some(err_msg.clone());
                        status.pending_requests =
                            triage_req_rx.len().saturating_add(chat_req_rx.len());

                        if child_exited.is_some() || consecutive_failures >= 3 {
                            ready = false;
                            last_recovery_probe = Instant::now();
                            status.state = AiEngineState::DegradedHeuristicsOnly;
                        } else {
                            status.state = AiEngineState::ReadyIdle;
                        }
                        let _ = status_tx.send(status.clone());

                        let _ = chat_res_tx
                            .send(AiChatResponse {
                                request_id: chat_req.request_id,
                                reply: Err(err_msg),
                                latency_ms: elapsed_ms,
                                model_name: config.model_label.clone(),
                                tools_used: Vec::new(),
                            })
                            .await;
                    }
                }
            }
            WorkerItem::Triage(req) => {
                // If degraded, occasionally probe /health to see if server recovered.
                if !ready {
                    if last_recovery_probe.elapsed() >= RECOVERY_PROBE_INTERVAL {
                        last_recovery_probe = Instant::now();
                        if probe_health(&client, &endpoint_url, api_key).await == HealthProbe::Ready
                        {
                            ready = true;
                            consecutive_failures = 0;
                            status.state = AiEngineState::ReadyIdle;
                            status.status_detail = None;
                            status.last_error = None;
                            let _ = status_tx.send(status.clone());
                        } else {
                            status.pending_requests =
                                triage_req_rx.len().saturating_add(chat_req_rx.len());
                            let _ = status_tx.send(status.clone());
                            continue;
                        }
                    } else {
                        status.pending_requests =
                            triage_req_rx.len().saturating_add(chat_req_rx.len());
                        let _ = status_tx.send(status.clone());
                        continue;
                    }
                }

                // Deduplication check (skip identical QueueKey within 5 minutes unless forced or risk jumped).
                let is_forced = req
                    .heuristic_reasons
                    .iter()
                    .any(|r| r.contains("Manual user reassessment"));
                if !is_forced {
                    if let Some((last_time, last_score)) = dedup_cache.get(&req.key) {
                        if last_time.elapsed() < DEDUP_TTL
                            && req.heuristic_score < last_score.saturating_add(15)
                        {
                            status.pending_requests =
                                triage_req_rx.len().saturating_add(chat_req_rx.len());
                            let _ = status_tx.send(status.clone());
                            continue;
                        }
                    }
                }

                // Periodically prune expired entries to keep memory bounded.
                if dedup_cache.len() > 512 {
                    dedup_cache.retain(|_, (ts, _)| ts.elapsed() < DEDUP_TTL);
                }

                // Mark Assessing.
                status.state = AiEngineState::Assessing;
                status.pending_requests = triage_req_rx
                    .len()
                    .saturating_add(chat_req_rx.len())
                    .saturating_add(1);
                let _ = status_tx.send(status.clone());

                let started = Instant::now();
                let assessment_res = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = assess_traffic(&client, &endpoint_url, &config.model_label, api_key, &req) => res,
                };

                let elapsed_ms = started.elapsed().as_millis() as u64;

                match assessment_res {
                    Ok(mut assessment) => {
                        assessment.latency_ms = elapsed_ms;
                        consecutive_failures = 0;
                        status.total_assessments = status.total_assessments.saturating_add(1);
                        total_completed_requests = total_completed_requests.saturating_add(1);
                        total_latency_ms = total_latency_ms.saturating_add(elapsed_ms as u128);
                        status.avg_latency_ms =
                            (total_latency_ms / total_completed_requests as u128) as u64;
                        status.state = AiEngineState::ReadyIdle;
                        status.pending_requests =
                            triage_req_rx.len().saturating_add(chat_req_rx.len());
                        status.last_error = None;
                        let _ = status_tx.send(status.clone());

                        dedup_cache.insert(req.key.clone(), (Instant::now(), req.heuristic_score));

                        let triage_result = AiTriageResult {
                            queue_id: req.queue_id,
                            key: req.key,
                            assessment,
                        };
                        if triage_res_tx.send(triage_result).await.is_err() {
                            triage_open = false;
                            if !chat_open || chat_res_tx.is_closed() {
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        consecutive_failures += 1;
                        let child_exited = check_child_exited(&child_slot);
                        status.last_error = Some(match child_exited {
                            Some(ref msg) => {
                                format!("llama-server exited ({msg}); last error: {err}")
                            }
                            None => err.to_string(),
                        });
                        status.pending_requests =
                            triage_req_rx.len().saturating_add(chat_req_rx.len());

                        if child_exited.is_some() || consecutive_failures >= 3 {
                            ready = false;
                            last_recovery_probe = Instant::now();
                            status.state = AiEngineState::DegradedHeuristicsOnly;
                        } else {
                            status.state = AiEngineState::ReadyIdle;
                        }
                        let _ = status_tx.send(status.clone());
                    }
                }
            }
        }
    }

    kill_child_process(&child_slot);
}

fn startup_chat_notice(status: &AiStatus) -> String {
    if status.state == AiEngineState::Downloading {
        let cache_dir = status
            .model_cache_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                crate::config::default_model_download_dir()
                    .to_string_lossy()
                    .to_string()
            });
        match status
            .status_detail
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(detail) => format!(
                "Downloading model {} to {}... ({})",
                status.model_name, cache_dir, detail
            ),
            None => format!(
                "Downloading model {} to {}... Please retry once download completes.",
                status.model_name, cache_dir
            ),
        }
    } else if status.backend_label.contains("Vulkan") {
        "Model is still loading on Vulkan GPU — please retry in a few seconds.".to_string()
    } else {
        "Local AI model is still starting up — please retry in a few seconds.".to_string()
    }
}

/// Case-insensitive check whether `model_hf` is already present in `llama-server --cache-list`.
pub(crate) fn is_hf_model_cached(model_hf: &str, cached_models: &[String]) -> bool {
    let needle = model_hf.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    cached_models.iter().any(|entry| {
        let candidate = entry.trim().to_ascii_lowercase();
        if candidate.is_empty() {
            return false;
        }
        candidate == needle
            || candidate.contains(&needle)
            || (!candidate.contains(':') && needle.starts_with(&format!("{candidate}:")))
    })
}

fn strip_ansi_and_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() {
            if ch == '\t' {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_concise_download_detail(cleaned: &str) -> String {
    let mut text = collapse_whitespace(cleaned);
    for prefix in [
        "common_download_file_single_online:",
        "common_download_model:",
        "common_download_file_single:",
        "common_download:",
    ] {
        if text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix) {
            text = text[prefix.len()..].trim().to_string();
            break;
        }
    }

    // Strip ASCII progress bar graphics like `[#####.....]` when a numeric percentage is already present.
    if text.contains('%') {
        if let (Some(open), Some(close)) = (text.find('['), text.find(']')) {
            if close > open + 2 {
                let inner = &text[open + 1..close];
                let looks_like_bar = inner.chars().all(|c| {
                    matches!(
                        c,
                        '#' | '=' | '-' | '.' | ' ' | '>' | '█' | '▓' | '▒' | '░' | '━' | '─'
                    )
                });
                if looks_like_bar {
                    let combined = format!("{} {}", text[..open].trim(), text[close + 1..].trim());
                    text = collapse_whitespace(&combined);
                }
            }
        }
    }

    let lower = text.to_ascii_lowercase();
    if text.is_empty() {
        return "Downloading model...".to_string();
    }
    if lower.starts_with("downloading") {
        let rest = &text["downloading".len()..];
        text = format!("Downloading{rest}");
    } else if lower.starts_with("pulling") {
        let rest = &text["pulling".len()..];
        text = format!("Pulling{rest}");
    } else {
        text = format!("Downloading {text}");
    }

    truncate_str(&text, 76)
}

/// Parse a single `llama-server` stderr line (split on `\r` or `\n`) into a live startup/download
/// state update. Returns `None` for routine server logs and non-startup chatter.
pub(crate) fn parse_llama_progress_line(line: &str) -> Option<(AiEngineState, String)> {
    let cleaned = strip_ansi_and_controls(line);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();

    // Cached-hit notices from `common_download*` are not active network downloads.
    if lower.contains("using cached") || lower.contains("already exists") {
        return None;
    }

    let has_download_keyword = lower.contains("downloading")
        || lower.contains("common_download")
        || lower.contains("pulling")
        || lower.contains("hf.co")
        || lower.contains("huggingface.co");
    let has_pct = trimmed.contains('%') && trimmed.chars().any(|c| c.is_ascii_digit());
    let has_transfer_unit = lower.contains("mb")
        || lower.contains("mib")
        || lower.contains("gb")
        || lower.contains("gib")
        || lower.contains("kb")
        || lower.contains("kib")
        || lower.contains("b/s")
        || lower.contains("eta");

    if has_download_keyword || (has_pct && has_transfer_unit) {
        return Some((
            AiEngineState::Downloading,
            format_concise_download_detail(trimmed),
        ));
    }

    let is_loading = lower.contains("llm_load_tensors")
        || lower.contains("load_tensors")
        || lower.contains("loading model")
        || lower.contains("warming up")
        || lower.contains(" load_model")
        || lower.starts_with("load_model");

    if is_loading {
        return Some((
            AiEngineState::Starting,
            "Loading model weights into GPU/RAM...".to_string(),
        ));
    }

    None
}

fn drain_llama_stderr<R: Read>(reader: R, status_tx: Option<Arc<watch::Sender<AiStatus>>>) {
    let mut buf_reader = BufReader::new(reader);
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);
    const MAX_LINE_BYTES: usize = 4096;
    const EMIT_THROTTLE: Duration = Duration::from_millis(250);

    let mut last_state: Option<AiEngineState> = None;
    let mut last_emit: Option<Instant> = None;

    let mut handle_line = |bytes: &[u8]| {
        if bytes.is_empty() {
            return;
        }
        let line = String::from_utf8_lossy(bytes);
        if let Some((next_state, detail)) = parse_llama_progress_line(&line) {
            let state_changed = last_state != Some(next_state);
            let throttle_elapsed = last_emit
                .map(|t| t.elapsed() >= EMIT_THROTTLE)
                .unwrap_or(true);
            if state_changed || throttle_elapsed {
                if let Some(ref tx) = status_tx {
                    let published = tx.send_if_modified(|st| {
                        if !matches!(st.state, AiEngineState::Starting | AiEngineState::Downloading)
                        {
                            return false;
                        }
                        if st.state == next_state
                            && st.status_detail.as_deref() == Some(detail.as_str())
                        {
                            return false;
                        }
                        st.state = next_state;
                        st.status_detail = Some(detail.clone());
                        true
                    });
                    if published {
                        last_state = Some(next_state);
                        last_emit = Some(Instant::now());
                    }
                }
            }
        }
    };

    loop {
        let chunk = match buf_reader.fill_buf() {
            Ok(c) if c.is_empty() => break,
            Ok(c) => c,
            Err(_) => break,
        };
        let chunk_len = chunk.len();
        for &b in chunk {
            if b == b'\n' || b == b'\r' {
                handle_line(&line_buf);
                line_buf.clear();
            } else if line_buf.len() < MAX_LINE_BYTES {
                line_buf.push(b);
            }
        }
        buf_reader.consume(chunk_len);
    }

    if !line_buf.is_empty() {
        handle_line(&line_buf);
    }
}

async fn drain_requests(
    triage_req_rx: &mut mpsc::Receiver<AiTriageRequest>,
    chat_req_rx: &mut mpsc::Receiver<AiChatRequest>,
    chat_res_tx: &mpsc::Sender<AiChatResponse>,
    shutdown_rx: &mut watch::Receiver<bool>,
    model_name: &str,
    err_detail: &str,
) {
    let mut chat_open = true;
    let mut triage_open = true;
    while chat_open || triage_open {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_chat = chat_req_rx.recv(), if chat_open => {
                match maybe_chat {
                    Some(chat_req) => {
                        let _ = chat_res_tx
                            .send(AiChatResponse {
                                request_id: chat_req.request_id,
                                reply: Err(format!(
                                    "Local AI server is currently unavailable (heuristics-only mode): {err_detail}"
                                )),
                                latency_ms: 0,
                                model_name: model_name.to_string(),
                                tools_used: Vec::new(),
                            })
                            .await;
                    }
                    None => {
                        chat_open = false;
                    }
                }
            }
            maybe_req = triage_req_rx.recv(), if triage_open => {
                if maybe_req.is_none() {
                    triage_open = false;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn wait_for_readiness(
    client: &reqwest::Client,
    endpoint_url: &str,
    api_key: Option<&str>,
    child_slot: &Arc<Mutex<Option<ManagedChild>>>,
    chat_req_rx: &mut mpsc::Receiver<AiChatRequest>,
    chat_res_tx: &mpsc::Sender<AiChatResponse>,
    chat_open: &mut bool,
    shutdown_rx: &mut watch::Receiver<bool>,
    status: &mut AiStatus,
    status_tx: &Arc<watch::Sender<AiStatus>>,
) -> bool {
    let started_at = Instant::now();

    loop {
        let live_state = status_tx.borrow().state;
        let max_wait = if live_state == AiEngineState::Downloading {
            DOWNLOAD_MAX_WAIT
        } else {
            STARTUP_MAX_WAIT
        };
        if started_at.elapsed() >= max_wait {
            break;
        }

        if let Some(exit_desc) = check_child_exited(child_slot) {
            status.state = AiEngineState::DegradedHeuristicsOnly;
            status.status_detail = None;
            status.last_error = Some(format!("llama-server exited prematurely ({exit_desc})"));
            let _ = status_tx.send(status.clone());
            return false;
        }

        if probe_health(client, endpoint_url, api_key).await == HealthProbe::Ready {
            status.state = AiEngineState::ReadyIdle;
            status.status_detail = None;
            status.last_error = None;
            let _ = status_tx.send(status.clone());
            return true;
        }

        let sleep_until = tokio::time::Instant::now() + STARTUP_POLL_INTERVAL;
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return false;
                    }
                }
                maybe_chat = chat_req_rx.recv(), if *chat_open => {
                    match maybe_chat {
                        Some(chat_req) => {
                            let live_status = status_tx.borrow().clone();
                            let _ = chat_res_tx
                                .send(AiChatResponse {
                                    request_id: chat_req.request_id,
                                    reply: Err(startup_chat_notice(&live_status)),
                                    latency_ms: 0,
                                    model_name: status.model_name.clone(),
                                    tools_used: Vec::new(),
                                })
                                .await;
                        }
                        None => {
                            *chat_open = false;
                        }
                    }
                }
                _ = tokio::time::sleep_until(sleep_until) => {
                    break;
                }
            }
        }
    }

    kill_child_process(child_slot);
    status.state = AiEngineState::DegradedHeuristicsOnly;
    status.status_detail = None;
    let waited_secs = started_at.elapsed().as_secs();
    status.last_error = Some(format!(
        "Timed out waiting for llama-server /health ({waited_secs}s)"
    ));
    let _ = status_tx.send(status.clone());
    false
}

fn check_child_exited(child_slot: &Arc<Mutex<Option<ManagedChild>>>) -> Option<String> {
    if let Ok(mut guard) = child_slot.lock() {
        if let Some(managed) = guard.as_mut() {
            if let Ok(Some(exit_status)) = managed.child.try_wait() {
                *guard = None;
                return Some(exit_status.to_string());
            }
        }
    }
    None
}

#[cfg(windows)]
fn attach_child_to_kill_on_close_job(child: &Child) -> Option<JobObjectHandle> {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    // SAFETY: Valid Win32 Job Object creation, limit configuration, and process assignment using
    // the live child process handle owned by `child`. On any error, `job_handle` drops and closes.
    unsafe {
        let job: HANDLE = CreateJobObjectW(null(), null());
        if job.is_null() {
            return None;
        }
        let job_handle = JobObjectHandle(job);

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = SetInformationJobObject(
            job_handle.0,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            return None;
        }

        let proc_handle: HANDLE = child.as_raw_handle();
        let assigned = AssignProcessToJobObject(job_handle.0, proc_handle);
        if assigned == 0 {
            return None;
        }

        Some(job_handle)
    }
}

fn spawn_llama_server(
    config: &AppConfig,
    port: u16,
    status_tx: Option<Arc<watch::Sender<AiStatus>>>,
) -> std::result::Result<ManagedChild, String> {
    let mut cmd = if let Some(configured) = config
        .llama_server_path
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        if !configured.is_file() {
            return Err(format!(
                "Configured llama-server not found at {}; check [8] Settings",
                configured.display()
            ));
        }
        let bin_path = crate::config::resolve_llama_server_binary(Some(configured))
            .unwrap_or_else(|| configured.to_path_buf());
        Command::new(&bin_path)
    } else if let Some(bin_path) = crate::config::resolve_llama_server_binary(None) {
        Command::new(&bin_path)
    } else {
        Command::new("llama-server")
    };

    cmd.args(config.build_llama_server_args(port))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| match e.kind() {
        IoErrorKind::NotFound => {
            "llama-server not found on PATH or common install folders; configure its path in [8] Settings"
                .to_string()
        }
        _ => format!("Failed to spawn llama-server: {e}"),
    })?;

    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            drain_llama_stderr(stderr, status_tx);
        });
    }

    #[cfg(windows)]
    let job = attach_child_to_kill_on_close_job(&child);

    Ok(ManagedChild {
        child,
        #[cfg(windows)]
        job,
    })
}

fn resolve_endpoint(config: &AppConfig) -> (String, u16) {
    let trimmed = config.ai_url.trim_end_matches('/');
    if !config.external_ai && trimmed == "http://127.0.0.1:11435" && config.ai_port != 11435 {
        return (
            format!("http://127.0.0.1:{}", config.ai_port),
            config.ai_port,
        );
    }
    let port = extract_url_port(trimmed).unwrap_or(config.ai_port);
    (trimmed.to_string(), port)
}

fn extract_url_port(url: &str) -> Option<u16> {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = after_scheme.split('/').next()?;
    let port_str = authority.rsplit_once(':')?.1;
    port_str.parse::<u16>().ok()
}

fn build_user_prompt(req: &AiTriageRequest) -> String {
    let host = req.hostname.as_deref().unwrap_or("none");
    let proc_name = req.process_name.as_deref().unwrap_or("unknown");
    let proc_path = req.process_path.as_deref().unwrap_or("unknown");
    let reasons = if req.heuristic_reasons.is_empty() {
        "none".to_string()
    } else {
        req.heuristic_reasons
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    };
    let error_samples = if req.recent_error_samples.is_empty() {
        "none".to_string()
    } else {
        req.recent_error_samples
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    };

    format!(
        "Direction: {} | Protocol: {} | RemoteScope: {}\n\
         Flow: {}:{} -> {}:{} | Hostname: {}\n\
         Process: {} | Path: {}\n\
         Stats: packets={}, bytes={}, distinct_ports={}, related_errors={}\n\
         ErrorSamples: {}\n\
         HeuristicScore: {}/100\n\
         HeuristicSignals: {}",
        req.direction,
        req.protocol,
        req.remote_scope,
        req.origin_ip,
        req.origin_port,
        req.destination_ip,
        req.destination_port,
        host,
        proc_name,
        proc_path,
        req.packets,
        req.bytes,
        req.distinct_ports_contacted,
        req.related_errors,
        error_samples,
        req.heuristic_score,
        reasons
    )
}

fn build_completion_body(
    model_name: &str,
    user_prompt: &str,
    use_json_schema: bool,
    include_repeat_penalty: bool,
) -> Value {
    let model = if model_name.trim().is_empty() {
        "local-model"
    } else {
        model_name
    };

    let mut body = json!({
        "model": model,
        "temperature": 0.0,
        "max_tokens": 300,
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT },
            { "role": "user", "content": user_prompt }
        ]
    });

    if include_repeat_penalty {
        body["repeat_penalty"] = json!(1.1);
    }

    if use_json_schema {
        body["response_format"] = json!({
            "type": "json_schema",
            "json_schema": {
                "name": "traffic_assessment",
                "strict": true,
                "schema": {
                    "type": "object",
                    "properties": {
                        "verdict": {
                            "type": "string",
                            "enum": ["verified_benign", "unverified", "suspicious", "threat"]
                        },
                        "risk_score": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 100
                        },
                        "category": {
                            "type": "string",
                            "minLength": 2,
                            "maxLength": 36
                        },
                        "summary": {
                            "type": "string",
                            "minLength": 8,
                            "maxLength": 220
                        },
                        "recommended_action": {
                            "type": "string",
                            "enum": ["allow", "monitor", "investigate", "block"]
                        }
                    },
                    "required": [
                        "verdict",
                        "risk_score",
                        "category",
                        "summary",
                        "recommended_action"
                    ],
                    "additionalProperties": false
                }
            }
        });
    }

    body
}

async fn assess_traffic(
    client: &reqwest::Client,
    endpoint_url: &str,
    model_label: &str,
    api_key: Option<&str>,
    req: &AiTriageRequest,
) -> Result<AiAssessment> {
    let url = format!("{}/v1/chat/completions", endpoint_url.trim_end_matches('/'));
    let user_prompt = build_user_prompt(req);
    let body = build_completion_body(model_label, &user_prompt, true, true);

    let resp = apply_auth_header(
        client.post(&url).timeout(COMPLETION_TIMEOUT).json(&body),
        api_key,
    )
    .send()
    .await
    .context("Failed to send chat completion request to AI server")?;

    let status = resp.status();
    let response_text = resp
        .text()
        .await
        .context("Failed to read AI server response body")?;

    // Fallback for external servers that reject strict `response_format: json_schema` or llama.cpp `repeat_penalty`.
    let final_body = if (status == StatusCode::BAD_REQUEST
        || status == StatusCode::UNPROCESSABLE_ENTITY)
        && (response_text.contains("response_format")
            || response_text.contains("json_schema")
            || response_text.contains("repeat_penalty"))
    {
        let fallback_payload = build_completion_body(model_label, &user_prompt, false, false);
        let retry_resp = apply_auth_header(
            client
                .post(&url)
                .timeout(COMPLETION_TIMEOUT)
                .json(&fallback_payload),
            api_key,
        )
        .send()
        .await
        .context("Fallback AI chat completion request failed")?;
        let retry_status = retry_resp.status();
        let retry_text = retry_resp
            .text()
            .await
            .context("Failed to read fallback AI response body")?;
        if !retry_status.is_success() {
            return Err(anyhow!(
                "AI server returned HTTP {}: {}",
                retry_status,
                truncate_str(&retry_text, 200)
            ));
        }
        retry_text
    } else if !status.is_success() {
        return Err(anyhow!(
            "AI server returned HTTP {}: {}",
            status,
            truncate_str(&response_text, 200)
        ));
    } else {
        response_text
    };

    let parsed: ChatCompletionResponse =
        serde_json::from_str(&final_body).context("Invalid OpenAI chat completion envelope")?;

    let content = parsed
        .choices
        .into_iter()
        .next()
        .and_then(|c| c.message.content)
        .ok_or_else(|| anyhow!("AI completion response contained no message content"))?;

    let reported_model = parsed
        .model
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| model_label.to_string());

    parse_ai_assessment_json(&content, &reported_model, 0)
}

fn build_initial_chat_messages(req: &AiChatRequest, web_search_enabled: bool) -> Vec<Value> {
    let system_content = if web_search_enabled {
        format!(
            "{}\n\n=== LIVE TELEMETRY SNAPSHOT ===\n{}",
            CHAT_SYSTEM_PROMPT, req.telemetry_context
        )
    } else {
        format!(
            "{}\nNote: External internet tools (lookup_ip_intel, web_search) are disabled (--no-web-search); rely only on local NetWatch telemetry tools.\n\n=== LIVE TELEMETRY SNAPSHOT ===\n{}",
            CHAT_SYSTEM_PROMPT, req.telemetry_context
        )
    };

    let mut messages = Vec::with_capacity(MAX_CHAT_HISTORY_MESSAGES + 2);
    messages.push(json!({
        "role": "system",
        "content": system_content,
    }));

    let history_turns: Vec<(&'static str, &str)> = req
        .history
        .iter()
        .filter_map(|(role, content)| {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                return None;
            }
            match role {
                ChatRole::User => Some(("user", trimmed)),
                ChatRole::Assistant => Some(("assistant", trimmed)),
                ChatRole::System => None,
            }
        })
        .collect();

    let start = history_turns
        .len()
        .saturating_sub(MAX_CHAT_HISTORY_MESSAGES);
    for (role, content) in &history_turns[start..] {
        messages.push(json!({
            "role": role,
            "content": content,
        }));
    }

    let user_content = if let Some(attached) = req
        .attached_item
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!(
            "[ATTACHED ITEM FROM USER]\n{}\n\n[USER QUESTION]\n{}",
            attached, req.prompt
        )
    } else {
        req.prompt.clone()
    };

    messages.push(json!({
        "role": "user",
        "content": user_content,
    }));

    messages
}

fn build_chat_round_payload(
    model_name: &str,
    messages: &[Value],
    tools_spec: Option<&Value>,
    include_repeat_penalty: bool,
    max_tokens: u32,
) -> Value {
    let model = if model_name.trim().is_empty() {
        "local-model"
    } else {
        model_name
    };

    let mut body = json!({
        "model": model,
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "messages": messages,
    });

    if include_repeat_penalty {
        body["repeat_penalty"] = json!(1.05);
    }

    if let Some(tools) = tools_spec {
        body["tools"] = tools.clone();
        body["tool_choice"] = json!("auto");
    }

    body
}

fn compact_active_round_messages(
    messages: &mut Vec<Value>,
    req: &AiChatRequest,
    server_ctx: u32,
    web_search_enabled: bool,
) {
    let compact_req = compact_chat_request_for_ctx(req, server_ctx);
    let compact_system = build_initial_chat_messages(&compact_req, web_search_enabled)
        .into_iter()
        .next();

    let active_user_idx = messages
        .iter()
        .rposition(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
        .unwrap_or(1);

    let mut compacted = Vec::new();
    if let Some(sys_msg) = compact_system {
        compacted.push(sys_msg);
    }

    let max_tool_chars = if server_ctx <= 2048 { 600 } else { 1400 };
    for mut msg in messages.drain(..).skip(active_user_idx) {
        if msg.get("role").and_then(|r| r.as_str()) == Some("tool") {
            if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                if content.chars().count() > max_tool_chars {
                    msg["content"] = json!(truncate_str(content, max_tool_chars));
                }
            }
        }
        compacted.push(msg);
    }

    *messages = compacted;
}

async fn complete_chat(
    client: &reqwest::Client,
    endpoint_url: &str,
    model_label: &str,
    api_key: Option<&str>,
    req: &AiChatRequest,
    web_search_enabled: bool,
    ip_cache: &Arc<tokio::sync::Mutex<HashMap<String, String>>>,
) -> Result<(String, String, Vec<String>)> {
    let url = format!("{}/v1/chat/completions", endpoint_url.trim_end_matches('/'));
    let mut messages = build_initial_chat_messages(req, web_search_enabled);
    let tools_spec = crate::ai::tools::chat_tool_definitions(web_search_enabled);

    let mut include_repeat_penalty = true;
    let mut use_tools = true;
    let mut compacted_for_ctx = false;
    let mut max_tokens: u32 = 512;
    let mut tools_used: Vec<String> = Vec::new();
    let mut last_reported_model = model_label.to_string();

    for round in 0..MAX_TOOL_ROUNDS {
        let is_final_round = round + 1 == MAX_TOOL_ROUNDS;

        let final_body = {
            let mut attempt = 0usize;
            loop {
                attempt += 1;
                let attach_tools = use_tools && !is_final_round;
                let body = build_chat_round_payload(
                    model_label,
                    &messages,
                    attach_tools.then_some(&tools_spec),
                    include_repeat_penalty,
                    max_tokens,
                );

                let resp = apply_auth_header(
                    client
                        .post(&url)
                        .timeout(CHAT_COMPLETION_TIMEOUT)
                        .json(&body),
                    api_key,
                )
                .send()
                .await
                .context("Failed to send interactive chat request to AI server")?;

                let status = resp.status();
                let response_text = resp
                    .text()
                    .await
                    .context("Failed to read AI chat response body")?;

                if status.is_success() {
                    break response_text;
                }

                if attempt >= 4 {
                    return Err(anyhow!(
                        "AI server returned HTTP {}: {}",
                        status,
                        truncate_str(&response_text, 200)
                    ));
                }

                // Automatic recovery for `exceed_context_size_error` (e.g., external server with small n_ctx).
                if !compacted_for_ctx
                    && status == StatusCode::BAD_REQUEST
                    && (response_text.contains("exceed_context_size_error")
                        || response_text.contains("exceeds the available context size"))
                {
                    compacted_for_ctx = true;
                    let server_ctx = extract_error_n_ctx(&response_text).unwrap_or(2048);
                    max_tokens = if server_ctx <= 2048 { 280 } else { 420 };
                    if server_ctx <= 3072 || round > 0 {
                        use_tools = false;
                    }
                    if round == 0 {
                        let compact_req = compact_chat_request_for_ctx(req, server_ctx);
                        messages = build_initial_chat_messages(&compact_req, web_search_enabled);
                    } else {
                        compact_active_round_messages(
                            &mut messages,
                            req,
                            server_ctx,
                            web_search_enabled,
                        );
                    }
                    continue;
                }

                // Fallback retries for strict OpenAI-compatible servers that reject `tools`/`tool_choice`
                // or llama.cpp-specific `repeat_penalty`.
                if status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY {
                    let lower_err = response_text.to_ascii_lowercase();
                    let mut adjusted = false;

                    if attach_tools
                        && (lower_err.contains("tools") || lower_err.contains("tool_choice"))
                    {
                        use_tools = false;
                        adjusted = true;
                    }

                    if include_repeat_penalty
                        && (response_text.contains("repeat_penalty")
                            || (!adjusted
                                && (response_text.contains("Extra inputs")
                                    || response_text.contains("Unrecognized")
                                    || response_text.contains("unknown field"))))
                    {
                        include_repeat_penalty = false;
                        adjusted = true;
                    }

                    if adjusted {
                        continue;
                    }
                }

                return Err(anyhow!(
                    "AI server returned HTTP {}: {}",
                    status,
                    truncate_str(&response_text, 200)
                ));
            }
        };

        let parsed: ChatCompletionResponse =
            serde_json::from_str(&final_body).context("Invalid OpenAI chat completion envelope")?;

        if let Some(m) = parsed.model.filter(|m| !m.trim().is_empty()) {
            last_reported_model = m;
        }

        let msg = parsed
            .choices
            .into_iter()
            .next()
            .map(|c| c.message)
            .ok_or_else(|| anyhow!("AI chat completion response contained no choices"))?;

        let pending_tool_calls: Vec<ToolCallPayload> = msg
            .tool_calls
            .unwrap_or_default()
            .into_iter()
            .filter(|tc| !tc.function.name.trim().is_empty())
            .take(MAX_TOOL_CALLS_PER_ROUND)
            .collect();

        if !pending_tool_calls.is_empty() && !is_final_round {
            let normalized_calls: Vec<ToolCallPayload> = pending_tool_calls
                .into_iter()
                .enumerate()
                .map(|(idx, mut tc)| {
                    if tc.id.trim().is_empty() {
                        tc.id = format!("call_{}_{}", round, idx);
                    }
                    if tc.call_type.trim().is_empty() {
                        tc.call_type = "function".to_string();
                    }
                    tc
                })
                .collect();

            messages.push(json!({
                "role": "assistant",
                "content": msg.content.unwrap_or_default(),
                "tool_calls": normalized_calls,
            }));

            for tc in &normalized_calls {
                if !tools_used.iter().any(|existing| existing == &tc.function.name) {
                    tools_used.push(tc.function.name.clone());
                }

                let tool_output = crate::ai::tools::execute_tool_call(
                    &tc.function.name,
                    &tc.function.arguments,
                    req.snapshot.as_deref(),
                    client,
                    web_search_enabled,
                    ip_cache,
                )
                .await;

                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "name": tc.function.name,
                    "content": tool_output,
                }));
            }

            continue;
        }

        let content = msg
            .content
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("AI chat completion response contained no message content"))?;

        return Ok((content, last_reported_model, tools_used));
    }

    Err(anyhow!(
        "AI chat exceeded maximum tool-calling rounds ({MAX_TOOL_ROUNDS}) without emitting a final answer"
    ))
}

fn extract_error_n_ctx(response_text: &str) -> Option<u32> {
    let val: Value = serde_json::from_str(response_text).ok()?;
    val.get("error")
        .and_then(|e| e.get("n_ctx"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
}

fn compact_chat_request_for_ctx(req: &AiChatRequest, n_ctx: u32) -> AiChatRequest {
    // Budget roughly ~2.4 chars/token conservatively for IP/port-heavy telemetry, reserving room
    // for system prompt, user prompt, and generation tokens.
    let available_tokens = n_ctx.saturating_sub(800).max(320) as usize;
    let max_context_chars = (available_tokens * 2).clamp(600, 6000);

    let mut trimmed_ctx = String::new();
    for line in req.telemetry_context.lines() {
        if trimmed_ctx.len() + line.len() + 1 > max_context_chars {
            break;
        }
        if !trimmed_ctx.is_empty() {
            trimmed_ctx.push('\n');
        }
        trimmed_ctx.push_str(line);
    }
    if trimmed_ctx.len() < req.telemetry_context.len() {
        trimmed_ctx.push_str("\n[Telemetry truncated to fit server context window]");
    }

    let keep_history = if n_ctx <= 2048 { 0 } else { 2 };
    let history = if keep_history == 0 {
        Vec::new()
    } else {
        let start = req.history.len().saturating_sub(keep_history);
        req.history[start..].to_vec()
    };

    AiChatRequest {
        request_id: req.request_id,
        prompt: req.prompt.clone(),
        history,
        telemetry_context: trimmed_ctx,
        attached_item: req.attached_item.clone(),
        snapshot: req.snapshot.clone(),
    }
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: OpenAiChatMessage,
}

#[derive(Debug, Deserialize)]
struct OpenAiChatMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<ToolCallPayload>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ToolCallPayload {
    #[serde(default)]
    id: String,
    #[serde(rename = "type", default = "default_tool_call_type")]
    call_type: String,
    function: ToolCallFunction,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ToolCallFunction {
    name: String,
    #[serde(default, deserialize_with = "deserialize_tool_arguments")]
    arguments: String,
}

fn default_tool_call_type() -> String {
    "function".to_string()
}

fn deserialize_tool_arguments<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::String(s) => Ok(s),
        Value::Null => Ok("{}".to_string()),
        other => Ok(other.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct RawAiPayload {
    verdict: String,
    risk_score: i64,
    #[serde(default)]
    category: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    recommended_action: String,
}

/// Robustly parse LLM JSON output into an `AiAssessment`, handling markdown code fences
/// or surrounding prose from non-grammar-constrained servers.
pub fn parse_ai_assessment_json(
    raw: &str,
    model_name: &str,
    latency_ms: u64,
) -> Result<AiAssessment> {
    let trimmed = raw.trim();
    let stripped = strip_code_fences(trimmed);

    let parsed: RawAiPayload = match serde_json::from_str(stripped) {
        Ok(p) => p,
        Err(_) => {
            let start = stripped
                .find('{')
                .ok_or_else(|| anyhow!("No JSON object found in AI output"))?;
            let end = stripped
                .rfind('}')
                .ok_or_else(|| anyhow!("Unclosed JSON object in AI output"))?;
            if end < start {
                return Err(anyhow!("Malformed JSON object boundaries in AI output"));
            }
            serde_json::from_str(&stripped[start..=end])
                .context("Failed to parse extracted JSON assessment payload")?
        }
    };

    let verdict = parse_verdict_label(&parsed.verdict)?;
    let risk_score = parsed.risk_score.clamp(0, 100) as u8;
    let category = {
        let c = parsed.category.trim();
        if c.is_empty() {
            default_category(verdict).to_string()
        } else {
            truncate_str(c, 48)
        }
    };
    let summary = {
        let s = parsed.summary.trim().replace('\n', " ");
        if s.is_empty() {
            "Autonomous AI classification completed.".to_string()
        } else {
            clean_summary_sentence(&truncate_str(&s, 240))
        }
    };
    let recommended_action = normalize_recommended_action(&parsed.recommended_action, verdict);

    Ok(AiAssessment {
        verdict,
        risk_score,
        category,
        summary,
        recommended_action,
        latency_ms,
        assessed_at: Utc::now(),
        model_name: model_name.to_string(),
    })
}

fn clean_summary_sentence(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.ends_with('.') || trimmed.ends_with('!') || trimmed.ends_with('?') {
        return trimmed.to_string();
    }
    // If GBNF maxLength cut a second sentence mid-word, trim back to the last complete sentence.
    if let Some(pos) = trimmed.rfind(". ") {
        if pos >= 24 {
            return trimmed[..=pos].trim().to_string();
        }
    }
    if trimmed.len() >= 215 {
        if let Some(sp) = trimmed.rfind(' ') {
            if sp >= 24 {
                return format!("{}...", trimmed[..sp].trim_end_matches(|c: char| c == ',' || c == ';' || c.is_whitespace()));
            }
        }
    }
    trimmed.to_string()
}

fn strip_code_fences(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .split_once('\n')
            .map(|(_, body)| body)
            .unwrap_or(rest);
        after_lang
            .trim()
            .strip_suffix("```")
            .unwrap_or(after_lang)
            .trim()
    } else {
        trimmed
    }
}

fn parse_verdict_label(raw: &str) -> Result<AiVerdictLabel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "verified_benign" | "verified" | "benign" | "safe" => Ok(AiVerdictLabel::VerifiedBenign),
        "unverified" | "unknown" | "neutral" => Ok(AiVerdictLabel::Unverified),
        "suspicious" | "anomalous" | "caution" => Ok(AiVerdictLabel::Suspicious),
        "threat" | "malicious" | "high_risk" | "critical" => Ok(AiVerdictLabel::Threat),
        other => Err(anyhow!("Unrecognized AI verdict label: '{}'", other)),
    }
}

fn default_category(verdict: AiVerdictLabel) -> &'static str {
    match verdict {
        AiVerdictLabel::VerifiedBenign => "Standard Traffic",
        AiVerdictLabel::Unverified => "Unverified Endpoint",
        AiVerdictLabel::Suspicious => "Suspicious Activity",
        AiVerdictLabel::Threat => "Potential Threat",
    }
}

fn normalize_recommended_action(raw: &str, verdict: AiVerdictLabel) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "permit" => "allow".to_string(),
        "monitor" | "observe" => "monitor".to_string(),
        "investigate" | "review" => "investigate".to_string(),
        "block" | "quarantine" | "deny" => "block".to_string(),
        _ => match verdict {
            AiVerdictLabel::VerifiedBenign => "allow".to_string(),
            AiVerdictLabel::Unverified => "monitor".to_string(),
            AiVerdictLabel::Suspicious => "investigate".to_string(),
            AiVerdictLabel::Threat => "block".to_string(),
        },
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", collected.trim_end())
    } else {
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AppSnapshot, Direction, ErrorKind, IpScope, NetworkError, Protocol, Severity};
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};

    #[test]
    fn parses_strict_and_fenced_and_wrapped_json() {
        let clean = r#"{"verdict":"threat","risk_score":94,"category":"Reverse Shell C2","summary":"Temp-dir executable connecting to Metasploit port 4444 on raw public IP.","recommended_action":"block"}"#;
        let a = parse_ai_assessment_json(clean, "Qwen2.5-1.5B", 42).unwrap();
        assert_eq!(a.verdict, AiVerdictLabel::Threat);
        assert_eq!(a.risk_score, 94);
        assert_eq!(a.category, "Reverse Shell C2");
        assert_eq!(a.recommended_action, "block");
        assert_eq!(a.latency_ms, 42);

        let fenced = "```json\n{\"verdict\":\"verified_benign\",\"risk_score\":-5,\"category\":\"Web Browsing\",\"summary\":\"Standard browser TLS session.\",\"recommended_action\":\"allow\"}\n```";
        let b = parse_ai_assessment_json(fenced, "Qwen2.5-1.5B", 18).unwrap();
        assert_eq!(b.verdict, AiVerdictLabel::VerifiedBenign);
        assert_eq!(b.risk_score, 0);
        assert_eq!(b.recommended_action, "allow");

        let wrapped = "Here is the assessment:\n{\"verdict\":\"suspicious\",\"risk_score\":120,\"category\":\"LOLBin Egress\",\"summary\":\"PowerShell initiated external connection.\",\"recommended_action\":\"investigate\"}\nDone.";
        let c = parse_ai_assessment_json(wrapped, "Qwen2.5-1.5B", 25).unwrap();
        assert_eq!(c.verdict, AiVerdictLabel::Suspicious);
        assert_eq!(c.risk_score, 100);
        assert_eq!(c.recommended_action, "investigate");
    }

    #[tokio::test]
    async fn no_ai_mode_immediately_publishes_disabled() {
        let mut cfg = AppConfig::default();
        cfg.no_ai = true;

        let AiEngineChannels {
            triage_tx,
            triage_rx: _triage_rx,
            chat_tx: _chat_tx,
            chat_rx: _chat_rx,
            status_rx,
            mut guard,
        } = start_ai_engine(cfg);
        assert_eq!(status_rx.borrow().state, AiEngineState::Disabled);

        let req = sample_request(1, 4444, false);
        assert!(triage_tx.send(req).await.is_ok());
        guard.shutdown();
    }

    #[tokio::test]
    async fn no_ai_mode_returns_clear_error_on_chat_request() {
        let mut cfg = AppConfig::default();
        cfg.no_ai = true;
        cfg.model_label = "Qwen2.5-1.5B-Test".to_string();

        let AiEngineChannels {
            chat_tx,
            mut chat_rx,
            status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);
        assert_eq!(status_rx.borrow().state, AiEngineState::Disabled);

        chat_tx
            .send(AiChatRequest {
                request_id: 42,
                prompt: "What threats are active?".to_string(),
                history: vec![],
                telemetry_context: "Queue: 0 items".to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(2), chat_rx.recv())
            .await
            .expect("chat response should arrive immediately in --no-ai mode")
            .expect("chat channel should stay open");
        assert_eq!(resp.request_id, 42);
        assert_eq!(resp.model_name, "Qwen2.5-1.5B-Test");
        assert!(resp.tools_used.is_empty());
        let err = resp
            .reply
            .expect_err("--no-ai must return Err instead of Ok");
        assert!(
            err.contains("--no-ai"),
            "expected --no-ai explanation, got: {err}"
        );

        guard.shutdown();
    }

    #[tokio::test]
    async fn connects_to_existing_server_and_deduplicates_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let completion_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hits_clone = Arc::clone(&completion_hits);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, _body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let resp_json = json!({
                                "model": "mock-qwen-1.5b",
                                "choices": [{
                                    "message": {
                                        "content": r#"{"verdict":"threat","risk_score":92,"category":"C2 Beacon","summary":"Suspicious Temp binary reaching raw IP on port 4444.","recommended_action":"block"}"#
                                    }
                                }]
                            })
                            .to_string();
                            ("HTTP/1.1 200 OK", resp_json)
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            triage_tx,
            mut triage_rx,
            mut status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);

        // Wait until ReadyIdle
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine should reach ReadyIdle");

        // Send first request -> assessed.
        triage_tx.send(sample_request(1, 4444, false)).await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(5), triage_rx.recv())
            .await
            .expect("timed out waiting for assessment")
            .expect("channel closed");
        assert_eq!(res.queue_id, 1);
        assert_eq!(res.assessment.verdict, AiVerdictLabel::Threat);
        assert_eq!(res.assessment.risk_score, 92);

        // Send identical request immediately -> should be deduplicated (skipped).
        triage_tx.send(sample_request(1, 4444, false)).await.unwrap();
        // Send forced manual reassessment -> bypasses dedup cache!
        triage_tx.send(sample_request(1, 4444, true)).await.unwrap();

        let res2 = tokio::time::timeout(Duration::from_secs(5), triage_rx.recv())
            .await
            .expect("forced reassessment should arrive")
            .expect("channel closed");
        assert_eq!(res2.queue_id, 1);

        assert_eq!(
            completion_hits.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "duplicate should have been skipped while forced reassessment ran"
        );
        assert_eq!(status_rx.borrow().total_assessments, 2);

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[tokio::test]
    async fn interactive_chat_round_trip_sends_telemetry_and_history_without_json_schema() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured_clone = Arc::clone(&captured_bodies);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            if let Ok(parsed_body) = serde_json::from_slice::<Value>(&body_bytes) {
                                let has_rp = parsed_body.get("repeat_penalty").is_some();
                                let mut guard = captured_clone.lock().unwrap();
                                let call_idx = guard.len();
                                guard.push(parsed_body);
                                drop(guard);

                                // First chat call tests repeat_penalty rejection fallback; second succeeds.
                                if call_idx == 0 && has_rp {
                                    (
                                        "HTTP/1.1 400 Bad Request",
                                        r#"{"error":{"message":"Unrecognized field: repeat_penalty"}}"#
                                            .to_string(),
                                    )
                                } else {
                                    std::thread::sleep(Duration::from_millis(15));
                                    let resp_json = json!({
                                        "model": "mock-qwen-chat-1.5b",
                                        "choices": [{
                                            "message": {
                                                "content": "- 185.220.101.42:4444 (upd_svc.exe) is flagged THREAT (risk 92).\n- 4 TCP RST errors observed on that flow."
                                            }
                                        }]
                                    })
                                    .to_string();
                                    ("HTTP/1.1 200 OK", resp_json)
                                }
                            } else {
                                ("HTTP/1.1 400 Bad Request", "{}".to_string())
                            }
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine should reach ReadyIdle");

        // Provide >6 history messages plus System notices to verify filtering and last-6 truncation.
        let history = vec![
            (ChatRole::User, "old-turn-1".to_string()),
            (ChatRole::Assistant, "old-reply-1".to_string()),
            (ChatRole::System, "system notice should be skipped".to_string()),
            (ChatRole::User, "turn-2".to_string()),
            (ChatRole::Assistant, "reply-2".to_string()),
            (ChatRole::User, "turn-3".to_string()),
            (ChatRole::Assistant, "reply-3".to_string()),
            (ChatRole::System, "another system notice".to_string()),
            (ChatRole::User, "turn-4".to_string()),
            (ChatRole::Assistant, "reply-4".to_string()),
        ];

        chat_tx
            .send(AiChatRequest {
                request_id: 7,
                prompt: "Summarize active threats right now.".to_string(),
                history,
                telemetry_context:
                    "Queue: #1 THREAT risk=92 185.220.101.42:4444 proc=upd_svc.exe errs=4"
                        .to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), chat_rx.recv())
            .await
            .expect("chat response should arrive promptly")
            .expect("chat_rx closed");

        assert_eq!(resp.request_id, 7);
        assert_eq!(resp.model_name, "mock-qwen-chat-1.5b");
        assert!(resp.latency_ms >= 10, "expected real latency_ms > 0");
        assert!(resp.tools_used.is_empty());
        let reply_text = resp.reply.expect("expected Ok analyst reply");
        assert!(reply_text.contains("185.220.101.42:4444"));
        assert_eq!(status_rx.borrow().state, AiEngineState::ReadyIdle);

        let bodies = captured_bodies.lock().unwrap();
        assert_eq!(
            bodies.len(),
            2,
            "expected initial request + fallback retry without repeat_penalty"
        );
        assert_eq!(bodies[0]["repeat_penalty"], json!(1.05));
        assert!(bodies[1].get("repeat_penalty").is_none());

        for body in bodies.iter() {
            assert!(
                body.get("response_format").is_none(),
                "interactive chat must NOT force response_format json_schema"
            );
            assert_eq!(body["temperature"], json!(0.2));
            assert_eq!(body["max_tokens"], json!(512));
            assert!(
                body.get("tools").and_then(|t| t.as_array()).is_some(),
                "interactive chat should attach OpenAI tool definitions"
            );
            assert_eq!(body["tool_choice"], json!("auto"));

            let msgs = body["messages"].as_array().expect("messages array");
            // 1 system + 6 history + 1 current user = 8 messages
            assert_eq!(msgs.len(), 8);
            assert_eq!(msgs[0]["role"], "system");
            let sys_content = msgs[0]["content"].as_str().unwrap();
            assert!(sys_content.contains("=== LIVE TELEMETRY SNAPSHOT ==="));
            assert!(sys_content.contains("185.220.101.42:4444"));

            let expected_history = [
                ("user", "turn-2"),
                ("assistant", "reply-2"),
                ("user", "turn-3"),
                ("assistant", "reply-3"),
                ("user", "turn-4"),
                ("assistant", "reply-4"),
            ];
            for (idx, (exp_role, exp_content)) in expected_history.iter().enumerate() {
                assert_eq!(msgs[idx + 1]["role"], *exp_role);
                assert_eq!(msgs[idx + 1]["content"], *exp_content);
            }

            assert_eq!(msgs[7]["role"], "user");
            assert_eq!(msgs[7]["content"], "Summarize active threats right now.");
        }

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[tokio::test]
    async fn interactive_chat_preempts_queued_triage_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let call_order: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let order_clone = Arc::clone(&call_order);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            let parsed = serde_json::from_slice::<Value>(&body_bytes).unwrap();
                            let is_triage = parsed.get("response_format").is_some();
                            order_clone
                                .lock()
                                .unwrap()
                                .push(if is_triage { "triage" } else { "chat" });
                            std::thread::sleep(Duration::from_millis(25));
                            let content = if is_triage {
                                r#"{"verdict":"unverified","risk_score":30,"category":"External Flow","summary":"Routine external endpoint.","recommended_action":"monitor"}"#
                            } else {
                                "Interactive reply preempted triage queue."
                            };
                            let resp_json = json!({
                                "model": "mock-qwen",
                                "choices": [{ "message": { "content": content } }]
                            })
                            .to_string();
                            ("HTTP/1.1 200 OK", resp_json)
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            triage_tx,
            mut triage_rx,
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
        } = start_ai_engine(cfg);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine should reach ReadyIdle");

        // Enqueue 8 distinct triage items, then immediately send an interactive chat request.
        for i in 1..=8u16 {
            triage_tx
                .send(sample_request(i as u64, 5000 + i, false))
                .await
                .unwrap();
        }
        chat_tx
            .send(AiChatRequest {
                request_id: 99,
                prompt: "Priority question".to_string(),
                history: vec![],
                telemetry_context: "Live snapshot".to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();

        let chat_resp = tokio::time::timeout(Duration::from_secs(3), chat_rx.recv())
            .await
            .expect("chat should preempt remaining triage queue")
            .expect("chat channel closed");
        assert_eq!(chat_resp.request_id, 99);
        assert!(chat_resp.reply.is_ok());

        // Chat must run within the first 2 completions (at most 1 triage may already be in flight).
        let order = call_order.lock().unwrap().clone();
        let chat_pos = order
            .iter()
            .position(|&k| k == "chat")
            .expect("chat call recorded");
        assert!(
            chat_pos <= 1,
            "expected chat to preempt queued triage (pos <= 1), got order: {:?}",
            order
        );

        let _ = triage_rx.try_recv();
        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[tokio::test]
    async fn chat_during_startup_loading_returns_immediate_feedback_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let ready_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_clone = Arc::clone(&ready_flag);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, _body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            if ready_clone.load(std::sync::atomic::Ordering::SeqCst) {
                                ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                            } else {
                                (
                                    "HTTP/1.1 503 Service Unavailable",
                                    r#"{"error":{"message":"Loading model"}}"#.to_string(),
                                )
                            }
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            let resp_json = json!({
                                "model": "mock-qwen-ready",
                                "choices": [{ "message": { "content": "Model is now ready." } }]
                            })
                            .to_string();
                            ("HTTP/1.1 200 OK", resp_json)
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = false;
        cfg.gpu_layers = 99;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);

        // Give worker a moment to observe 503 Loading and enter wait_for_readiness.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(status_rx.borrow().state, AiEngineState::Starting);

        // Chat sent while server returns 503 should get immediate friendly error instead of hanging.
        chat_tx
            .send(AiChatRequest {
                request_id: 101,
                prompt: "Are you ready?".to_string(),
                history: vec![],
                telemetry_context: "Queue: 0".to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();

        let loading_resp = tokio::time::timeout(Duration::from_secs(2), chat_rx.recv())
            .await
            .expect("chat should get immediate loading feedback")
            .expect("chat channel closed");
        assert_eq!(loading_resp.request_id, 101);
        assert!(loading_resp.tools_used.is_empty());
        let err = loading_resp
            .reply
            .expect_err("expected friendly loading notice");
        assert!(
            err.contains("loading") || err.contains("starting"),
            "unexpected loading error: {err}"
        );

        // Flip mock /health to 200 OK -> worker transitions to ReadyIdle and answers next chat!
        ready_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("worker should reach ReadyIdle once /health is 200 OK");

        chat_tx
            .send(AiChatRequest {
                request_id: 102,
                prompt: "Now?".to_string(),
                history: vec![],
                telemetry_context: "Queue: 0".to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();

        let ok_resp = tokio::time::timeout(Duration::from_secs(3), chat_rx.recv())
            .await
            .expect("chat should succeed once ready")
            .expect("chat channel closed");
        assert_eq!(ok_resp.request_id, 102);
        assert_eq!(ok_resp.reply.unwrap(), "Model is now ready.");

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_kills_child_when_handle_closes() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("failed to spawn ping helper");

        let job = attach_child_to_kill_on_close_job(&child)
            .expect("expected Windows Job Object attachment to succeed");

        // Closing the job handle must immediately terminate the assigned child process.
        drop(job);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = false;
        while Instant::now() < deadline {
            if let Ok(Some(_status)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(
            exited,
            "child process should be terminated by Windows kernel when Job Object closes"
        );
    }

    fn read_http_request(socket: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut content_len: usize = 0;
        let mut header_end: Option<usize> = None;
        while let Ok(n) = socket.read(&mut tmp) {
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    header_end = Some(end);
                    let hdrs = String::from_utf8_lossy(&req_buf[..end]);
                    for line in hdrs.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if req_buf.len() >= end + content_len {
                    break;
                }
            }
        }
        let body = header_end
            .map(|end| req_buf[end..].to_vec())
            .unwrap_or_default();
        let req_text = String::from_utf8_lossy(&req_buf).to_string();
        (req_text, body)
    }

    fn sample_request(queue_id: u64, port: u16, forced: bool) -> AiTriageRequest {
        let remote_ip = IpAddr::V4(Ipv4Addr::new(185, 220, 101, 42));
        let mut reasons = vec!["High-risk port 4444".to_string()];
        if forced {
            reasons.push("Manual user reassessment requested".to_string());
        }
        AiTriageRequest {
            queue_id,
            key: QueueKey {
                remote_ip,
                remote_port: port,
                protocol: Protocol::Tcp,
                direction: Direction::Outbound,
                process_name: "upd_svc.exe".to_string(),
            },
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            origin_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165)),
            origin_port: 54321,
            destination_ip: remote_ip,
            destination_port: port,
            hostname: None,
            remote_scope: IpScope::Public,
            process_name: Some("upd_svc.exe".to_string()),
            process_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()),
            packets: 12,
            bytes: 4096,
            related_errors: 4,
            recent_error_samples: vec!["TCP RST (Connection reset)".to_string()],
            heuristic_score: 90,
            heuristic_reasons: reasons,
            distinct_ports_contacted: 1,
        }
    }

    #[tokio::test]
    async fn chat_automatically_compacts_and_retries_on_exceed_context_size_error() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{}", addr);

        let seen_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_bodies);

        let server = std::thread::spawn(move || {
            let mut chat_attempts = 0usize;
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let (req_text, body_bytes) = read_http_request(&mut stream);
                if req_text.starts_with("GET /health") {
                    let body = r#"{"status":"ok"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if req_text.starts_with("GET /props") {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if req_text.starts_with("POST /v1/chat/completions") {
                    chat_attempts += 1;
                    if let Ok(v) = serde_json::from_slice::<Value>(&body_bytes) {
                        seen_clone.lock().unwrap().push(v);
                    }
                    if chat_attempts == 1 {
                        let err_body = r#"{"error":{"code":400,"message":"request (2068 tokens) exceeds the available context size (2048 tokens), try increasing it","type":"exceed_context_size_error","n_prompt_tokens":2068,"n_ctx":2048}}"#;
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            err_body.len(),
                            err_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let ok_body = json!({
                            "model": "qwen3-4b-test",
                            "choices": [{ "message": { "content": "Recovered with compact telemetry." } }]
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ok_body.len(),
                            ok_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        break;
                    }
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = base_url;

        let mut engine = start_ai_engine(cfg);
        let big_ctx = (0..200)
            .map(|i| format!("- #{} [UNVERIFIED r=50] OUT TLS 192.168.4.6 -> 104.18.20.{}:443 proc=brave.exe", i, i % 250))
            .collect::<Vec<_>>()
            .join("\n");

        engine
            .chat_tx
            .send(AiChatRequest {
                request_id: 77,
                prompt: "Summarize threats".to_string(),
                history: vec![
                    (ChatRole::User, "old q".to_string()),
                    (ChatRole::Assistant, "old a".to_string()),
                ],
                telemetry_context: big_ctx,
                attached_item: None,
                snapshot: None,
            })
            .await
            .expect("send chat");

        let resp = tokio::time::timeout(Duration::from_secs(5), engine.chat_rx.recv())
            .await
            .expect("chat timeout")
            .expect("chat resp");

        assert_eq!(resp.request_id, 77);
        assert!(resp.tools_used.is_empty());
        assert_eq!(
            resp.reply.expect("should recover on retry"),
            "Recovered with compact telemetry."
        );

        let bodies = seen_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2, "expected initial attempt + compact retry");
        let retry_sys = bodies[1]["messages"][0]["content"].as_str().unwrap_or("");
        assert!(retry_sys.contains("truncated to fit server context window"));
        assert_eq!(bodies[1]["messages"].as_array().unwrap().len(), 2);

        engine.guard.shutdown();
        let _ = server.join();
    }

    #[test]
    fn server_props_compatibility_detects_stale_ctx_or_model() {
        let cfg = AppConfig::default();
        let stale_ctx = ServerPropsInfo {
            n_ctx: Some(2048),
            model_alias: Some("unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M".to_string()),
        };
        assert!(!server_props_compatible(&stale_ctx, &cfg));

        let stale_model = ServerPropsInfo {
            n_ctx: Some(8192),
            model_alias: Some("bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M".to_string()),
        };
        assert!(!server_props_compatible(&stale_model, &cfg));

        let matching = ServerPropsInfo {
            n_ctx: Some(8192),
            model_alias: Some("unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M".to_string()),
        };
        assert!(server_props_compatible(&matching, &cfg));
    }

    #[tokio::test]
    async fn interactive_chat_executes_tool_calls_and_synthesizes_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured_clone = Arc::clone(&captured_bodies);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            let parsed_body = serde_json::from_slice::<Value>(&body_bytes).unwrap();
                            let call_idx = {
                                let mut guard = captured_clone.lock().unwrap();
                                let idx = guard.len();
                                guard.push(parsed_body);
                                idx
                            };
                            if call_idx == 0 {
                                let resp_json = json!({
                                    "model": "qwen3-4b-tools-mock",
                                    "choices": [{
                                        "finish_reason": "tool_calls",
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [{
                                                "id": "call_query_errors_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "query_errors",
                                                    "arguments": "{}"
                                                }
                                            }]
                                        }
                                    }]
                                })
                                .to_string();
                                ("HTTP/1.1 200 OK", resp_json)
                            } else {
                                let resp_json = json!({
                                    "model": "qwen3-4b-tools-mock",
                                    "choices": [{
                                        "finish_reason": "stop",
                                        "message": {
                                            "role": "assistant",
                                            "content": "- Found 2 errors in the errors queue: ICMP Unreach to 203.0.113.55:4444 and DNS NXDOMAIN for xk9z-beacon.invalid."
                                        }
                                    }]
                                })
                                .to_string();
                                ("HTTP/1.1 200 OK", resp_json)
                            }
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine should reach ReadyIdle");

        let mut snapshot = AppSnapshot::default();
        snapshot.total_errors = 2;
        snapshot
            .error_counts_by_kind
            .insert(ErrorKind::IcmpUnreachable, 1);
        snapshot
            .error_counts_by_kind
            .insert(ErrorKind::DnsNxdomain, 1);
        snapshot.errors = vec![
            NetworkError {
                id: 1,
                timestamp: Utc::now(),
                severity: Severity::High,
                kind: ErrorKind::IcmpUnreachable,
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
                src_port: None,
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
                dst_port: Some(4444),
                domain: None,
                process: None,
                detail: "ICMP Destination Unreachable to 203.0.113.55:4444".to_string(),
            },
            NetworkError {
                id: 2,
                timestamp: Utc::now(),
                severity: Severity::Medium,
                kind: ErrorKind::DnsNxdomain,
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
                src_port: Some(53120),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                dst_port: Some(53),
                domain: Some("xk9z-beacon.invalid".to_string()),
                process: None,
                detail: "DNS NXDOMAIN for xk9z-beacon.invalid".to_string(),
            },
        ];

        chat_tx
            .send(AiChatRequest {
                request_id: 201,
                prompt: "Inspect all errors in the errors queue.".to_string(),
                history: vec![],
                telemetry_context: "Overview: 2 total errors".to_string(),
                attached_item: None,
                snapshot: Some(Arc::new(snapshot)),
            })
            .await
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), chat_rx.recv())
            .await
            .expect("chat response should arrive after tool execution")
            .expect("chat channel closed");

        assert_eq!(resp.request_id, 201);
        assert_eq!(resp.model_name, "qwen3-4b-tools-mock");
        assert_eq!(resp.tools_used, vec!["query_errors".to_string()]);
        let reply_text = resp.reply.expect("expected synthesized Ok reply");
        assert!(reply_text.contains("ICMP Unreach"));
        assert!(reply_text.contains("DNS NXDOMAIN"));
        assert!(reply_text.contains("xk9z-beacon.invalid"));

        let bodies = captured_bodies.lock().unwrap();
        assert_eq!(
            bodies.len(),
            2,
            "expected 1 tool-call round + 1 synthesis round"
        );
        assert!(bodies[0].get("tools").and_then(|v| v.as_array()).is_some());
        assert_eq!(bodies[0]["tool_choice"], json!("auto"));

        let round2_msgs = bodies[1]["messages"]
            .as_array()
            .expect("round 2 messages array");
        assert_eq!(round2_msgs.len(), 4);
        assert_eq!(round2_msgs[2]["role"], "assistant");
        assert_eq!(
            round2_msgs[2]["tool_calls"][0]["id"],
            "call_query_errors_1"
        );
        assert_eq!(
            round2_msgs[2]["tool_calls"][0]["function"]["name"],
            "query_errors"
        );

        let tool_msg = &round2_msgs[3];
        assert_eq!(tool_msg["role"], "tool");
        assert_eq!(tool_msg["tool_call_id"], "call_query_errors_1");
        assert_eq!(tool_msg["name"], "query_errors");
        let tool_content = tool_msg["content"]
            .as_str()
            .expect("tool response content string");
        assert!(
            tool_content.contains("DNS NXDOMAIN"),
            "expected DNS NXDOMAIN in query_errors tool output, got: {tool_content}"
        );
        assert!(
            tool_content.contains("ICMP Unreach"),
            "expected ICMP Unreach in query_errors tool output, got: {tool_content}"
        );
        assert!(
            tool_content.contains("xk9z-beacon.invalid"),
            "expected domain in query_errors tool output, got: {tool_content}"
        );
        assert!(
            tool_content.contains("203.0.113.55"),
            "expected destination IP in query_errors tool output, got: {tool_content}"
        );

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[tokio::test]
    async fn interactive_chat_retries_without_tools_when_server_rejects_tools() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured_clone = Arc::clone(&captured_bodies);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            let parsed_body = serde_json::from_slice::<Value>(&body_bytes).unwrap();
                            let has_tools = parsed_body.get("tools").is_some();
                            captured_clone.lock().unwrap().push(parsed_body);
                            if has_tools {
                                (
                                    "HTTP/1.1 400 Bad Request",
                                    r#"{"error":{"message":"This server does not support tools or tool_choice"}}"#
                                        .to_string(),
                                )
                            } else {
                                let resp_json = json!({
                                    "model": "strict-openai-no-tools",
                                    "choices": [{
                                        "message": { "content": "Answered cleanly without tools." }
                                    }]
                                })
                                .to_string();
                                ("HTTP/1.1 200 OK", resp_json)
                            }
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine should reach ReadyIdle");

        chat_tx
            .send(AiChatRequest {
                request_id: 202,
                prompt: "Summarize current status.".to_string(),
                history: vec![],
                telemetry_context: "Overview: calm".to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), chat_rx.recv())
            .await
            .expect("chat fallback response should arrive")
            .expect("chat channel closed");

        assert_eq!(resp.request_id, 202);
        assert!(resp.tools_used.is_empty());
        assert_eq!(
            resp.reply.expect("expected Ok reply after tools fallback"),
            "Answered cleanly without tools."
        );

        let bodies = captured_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0].get("tools").is_some());
        assert!(bodies[0].get("tool_choice").is_some());
        assert!(bodies[1].get("tools").is_none());
        assert!(bodies[1].get("tool_choice").is_none());

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[tokio::test]
    async fn interactive_chat_enforces_max_tool_rounds_and_deduplicates_tools_used() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured_clone = Arc::clone(&captured_bodies);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, body_bytes) = read_http_request(&mut socket);
                        let (status_line, body) = if req_text.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if req_text.starts_with("POST /v1/chat/completions") {
                            let parsed_body = serde_json::from_slice::<Value>(&body_bytes).unwrap();
                            let has_tools = parsed_body.get("tools").is_some();
                            let call_idx = {
                                let mut guard = captured_clone.lock().unwrap();
                                let idx = guard.len();
                                guard.push(parsed_body);
                                idx
                            };
                            let resp_json = if has_tools && call_idx == 0 {
                                json!({
                                    "model": "qwen3-4b-loop-test",
                                    "choices": [{
                                        "finish_reason": "tool_calls",
                                        "message": {
                                            "role": "assistant",
                                            "content": null,
                                            "tool_calls": [
                                                { "id": "c1", "type": "function", "function": { "name": "query_errors", "arguments": "{}" } },
                                                { "id": "c2", "type": "function", "function": { "name": "get_overview", "arguments": "{}" } }
                                            ]
                                        }
                                    }]
                                })
                                .to_string()
                            } else if has_tools && call_idx == 1 {
                                json!({
                                    "model": "qwen3-4b-loop-test",
                                    "choices": [{
                                        "finish_reason": "tool_calls",
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                { "id": "c3", "type": "function", "function": { "name": "query_errors", "arguments": "{}" } },
                                                { "id": "c4", "type": "function", "function": { "name": "query_threat_queue", "arguments": "{}" } }
                                            ]
                                        }
                                    }]
                                })
                                .to_string()
                            } else if has_tools && call_idx == 2 {
                                json!({
                                    "model": "qwen3-4b-loop-test",
                                    "choices": [{
                                        "finish_reason": "tool_calls",
                                        "message": {
                                            "role": "assistant",
                                            "content": "",
                                            "tool_calls": [
                                                { "id": "c5", "type": "function", "function": { "name": "query_endpoints", "arguments": "{}" } }
                                            ]
                                        }
                                    }]
                                })
                                .to_string()
                            } else {
                                json!({
                                    "model": "qwen3-4b-loop-test",
                                    "choices": [{
                                        "finish_reason": "stop",
                                        "message": {
                                            "role": "assistant",
                                            "content": "Final synthesis emitted on round 4 without tools."
                                        }
                                    }]
                                })
                                .to_string()
                            };
                            ("HTTP/1.1 200 OK", resp_json)
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = format!("http://{}", addr);

        let AiEngineChannels {
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
            ..
        } = start_ai_engine(cfg);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine should reach ReadyIdle");

        chat_tx
            .send(AiChatRequest {
                request_id: 203,
                prompt: "Audit everything.".to_string(),
                history: vec![],
                telemetry_context: "Overview: test".to_string(),
                attached_item: None,
                snapshot: Some(Arc::new(AppSnapshot::default())),
            })
            .await
            .unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), chat_rx.recv())
            .await
            .expect("chat synthesis response should arrive")
            .expect("chat channel closed");

        assert_eq!(resp.request_id, 203);
        assert_eq!(
            resp.tools_used,
            vec![
                "query_errors".to_string(),
                "get_overview".to_string(),
                "query_threat_queue".to_string(),
                "query_endpoints".to_string(),
            ]
        );
        assert_eq!(
            resp.reply.expect("expected final synthesis"),
            "Final synthesis emitted on round 4 without tools."
        );

        let bodies = captured_bodies.lock().unwrap();
        assert_eq!(bodies.len(), MAX_TOOL_ROUNDS);
        assert!(bodies[0].get("tools").is_some());
        assert!(bodies[1].get("tools").is_some());
        assert!(bodies[2].get("tools").is_some());
        assert!(
            bodies[3].get("tools").is_none(),
            "final round must omit tools to guarantee synthesis"
        );
        assert!(
            bodies[3].get("tool_choice").is_none(),
            "final round must omit tool_choice to guarantee synthesis"
        );

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[test]
    fn spawn_llama_server_reports_clear_error_for_nonexistent_configured_path() {
        let missing = std::env::temp_dir()
            .join(format!("netwatch-missing-dir-{}", std::process::id()))
            .join("nonexistent-llama-server.exe");
        let mut cfg = AppConfig::default();
        cfg.llama_server_path = Some(missing.clone());

        let err = spawn_llama_server(&cfg, 11435, None)
            .err()
            .expect("spawn_llama_server should error when configured path does not exist");
        assert!(
            err.contains("Configured llama-server not found"),
            "unexpected error: {err}"
        );
        assert!(
            err.contains("nonexistent-llama-server.exe"),
            "error should include missing path: {err}"
        );
        assert!(
            err.contains("[8] Settings"),
            "error should point user to [8] Settings: {err}"
        );
    }

    #[tokio::test]
    async fn apply_auth_header_and_bearer_token_transmission_on_mock_server() {
        // Direct unit check on apply_auth_header RequestBuilder output.
        let client = reqwest::Client::new();
        let req_with_key = apply_auth_header(
            client.get("http://127.0.0.1:1/test"),
            Some("  sk-direct-token  "),
        )
        .build()
        .unwrap();
        assert_eq!(
            req_with_key
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer sk-direct-token")
        );

        let req_empty_key = apply_auth_header(client.get("http://127.0.0.1:1/test"), Some("   "))
            .build()
            .unwrap();
        assert!(req_empty_key
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .is_none());

        let req_no_key = apply_auth_header(client.get("http://127.0.0.1:1/test"), None)
            .build()
            .unwrap();
        assert!(req_no_key
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .is_none());

        // End-to-end mock HTTP server verifying Bearer auth across /health, /props, triage, and chat.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let captured_auth: Arc<Mutex<Vec<(String, Option<String>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let stop_server = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let auth_clone = Arc::clone(&captured_auth);
        let stop_clone = Arc::clone(&stop_server);

        let server_thread = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let (req_text, body_bytes) = read_http_request(&mut socket);
                        let first_line = req_text.lines().next().unwrap_or("").to_string();
                        let auth_val = req_text.lines().find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("authorization") {
                                Some(v.trim().to_string())
                            } else {
                                None
                            }
                        });
                        auth_clone.lock().unwrap().push((first_line.clone(), auth_val.clone()));

                        let authorized = auth_val.as_deref() == Some("Bearer sk-secret-netwatch-42");
                        let (status_line, body) = if !authorized {
                            (
                                "HTTP/1.1 401 Unauthorized",
                                r#"{"error":"missing or invalid bearer token"}"#.to_string(),
                            )
                        } else if first_line.starts_with("GET /health") {
                            ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#.to_string())
                        } else if first_line.starts_with("GET /props") {
                            (
                                "HTTP/1.1 200 OK",
                                r#"{"default_generation_settings":{"n_ctx":8192},"model_alias":"test-model"}"#
                                    .to_string(),
                            )
                        } else if first_line.starts_with("POST /v1/chat/completions") {
                            let parsed = serde_json::from_slice::<Value>(&body_bytes).unwrap();
                            let is_triage = parsed.get("response_format").is_some();
                            let content = if is_triage {
                                r#"{"verdict":"suspicious","risk_score":65,"category":"Auth Test","summary":"Authenticated triage completed cleanly.","recommended_action":"investigate"}"#
                            } else {
                                "Authenticated chat completed cleanly."
                            };
                            let resp_json = json!({
                                "model": "auth-protected-model",
                                "choices": [{ "message": { "content": content } }]
                            })
                            .to_string();
                            ("HTTP/1.1 200 OK", resp_json)
                        } else {
                            ("HTTP/1.1 404 Not Found", "{}".to_string())
                        };

                        let response = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let _ = socket.flush();
                    }
                    Err(ref e) if e.kind() == IoErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let base_url = format!("http://{}", addr);
        let key = Some("sk-secret-netwatch-42");

        // Verify direct probe_health & probe_server_props send Bearer token.
        assert_eq!(probe_health(&client, &base_url, key).await, HealthProbe::Ready);
        let props = probe_server_props(&client, &base_url, key)
            .await
            .expect("/props should succeed with Bearer key");
        assert_eq!(props.n_ctx, Some(8192));
        assert_eq!(probe_health(&client, &base_url, None).await, HealthProbe::Unreachable);

        // Verify start_ai_engine propagates config.ai_api_key to /health, triage, and chat.
        let mut cfg = AppConfig::default();
        cfg.external_ai = true;
        cfg.ai_url = base_url;
        cfg.ai_api_key = Some("sk-secret-netwatch-42".to_string());

        let AiEngineChannels {
            triage_tx,
            mut triage_rx,
            chat_tx,
            mut chat_rx,
            mut status_rx,
            mut guard,
        } = start_ai_engine(cfg);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if status_rx.borrow().state == AiEngineState::ReadyIdle {
                    break;
                }
                let _ = status_rx.changed().await;
            }
        })
        .await
        .expect("AI engine with valid Bearer key should reach ReadyIdle");

        triage_tx.send(sample_request(11, 4444, false)).await.unwrap();
        let triage_res = tokio::time::timeout(Duration::from_secs(5), triage_rx.recv())
            .await
            .expect("triage should succeed with Bearer key")
            .expect("triage channel open");
        assert_eq!(triage_res.assessment.category, "Auth Test");

        chat_tx
            .send(AiChatRequest {
                request_id: 301,
                prompt: "Status check".to_string(),
                history: vec![],
                telemetry_context: "Overview: ok".to_string(),
                attached_item: None,
                snapshot: None,
            })
            .await
            .unwrap();
        let chat_res = tokio::time::timeout(Duration::from_secs(5), chat_rx.recv())
            .await
            .expect("chat should succeed with Bearer key")
            .expect("chat channel open");
        assert_eq!(
            chat_res.reply.expect("chat reply ok"),
            "Authenticated chat completed cleanly."
        );

        let seen = captured_auth.lock().unwrap();
        assert!(
            seen.iter().any(|(req, auth)| {
                req.starts_with("POST /v1/chat/completions")
                    && auth.as_deref() == Some("Bearer sk-secret-netwatch-42")
            }),
            "expected Bearer token on /v1/chat/completions"
        );
        assert!(
            seen.iter().any(|(req, auth)| {
                req.starts_with("GET /props")
                    && auth.as_deref() == Some("Bearer sk-secret-netwatch-42")
            }),
            "expected Bearer token on /props"
        );

        guard.shutdown();
        stop_server.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[test]
    fn chat_attachment_injected_into_user_message_and_preserved_across_compaction() {
        assert!(SYSTEM_PROMPT.contains("You are NetWatch,"));
        assert!(!SYSTEM_PROMPT.contains("NetWatch AI"));
        assert!(CHAT_SYSTEM_PROMPT.contains("You are NetWatch,"));
        assert!(!CHAT_SYSTEM_PROMPT.contains("NetWatch AI"));
        assert!(CHAT_SYSTEM_PROMPT.contains("[ATTACHED ITEM FROM USER]"));

        let attached = "Stream #42 [OUT TLS] 10.0.0.165:54321 -> 185.220.101.42:4444 (c2.evil.test) proc=upd_svc.exe (PID 4112) path=C:\\Temp\\upd_svc.exe";
        let big_ctx = (0..180)
            .map(|i| format!("- #{} [UNVERIFIED r=45] OUT TLS 10.0.0.165 -> 203.0.113.{}:443", i, i % 250))
            .collect::<Vec<_>>()
            .join("\n");

        let req = AiChatRequest {
            request_id: 501,
            prompt: "Is this connection malicious?".to_string(),
            history: vec![
                (ChatRole::User, "earlier question".to_string()),
                (ChatRole::Assistant, "earlier reply".to_string()),
            ],
            telemetry_context: big_ctx,
            attached_item: Some(attached.to_string()),
            snapshot: None,
        };

        let msgs = build_initial_chat_messages(&req, true);
        let last_msg = msgs.last().expect("user message present");
        assert_eq!(last_msg["role"], "user");
        let user_text = last_msg["content"].as_str().expect("user message text");
        assert!(
            user_text.contains("[ATTACHED ITEM FROM USER]\nStream #42"),
            "user message must embed [ATTACHED ITEM FROM USER], got: {user_text}"
        );
        assert!(user_text.contains(attached));
        assert!(user_text.contains("[USER QUESTION]\nIs this connection malicious?"));

        // Compaction for small context windows must NEVER drop attached_item.
        let compacted = compact_chat_request_for_ctx(&req, 2048);
        assert_eq!(compacted.attached_item.as_deref(), Some(attached));
        let compact_msgs = build_initial_chat_messages(&compacted, true);
        let compact_user = compact_msgs
            .last()
            .and_then(|m| m["content"].as_str())
            .expect("compacted user message");
        assert!(compact_user.contains("[ATTACHED ITEM FROM USER]"));
        assert!(compact_user.contains(attached));
        assert!(compact_user.contains("[USER QUESTION]\nIs this connection malicious?"));

        // Blank/whitespace attachment falls back to plain prompt.
        let blank_req = AiChatRequest {
            attached_item: Some("   ".to_string()),
            ..req
        };
        let blank_msgs = build_initial_chat_messages(&blank_req, true);
        assert_eq!(
            blank_msgs.last().unwrap()["content"],
            "Is this connection malicious?"
        );
    }

    #[test]
    fn parse_llama_progress_line_detects_downloads_loading_and_ignores_chatter() {
        // Download % + MB/GB/MiB/GiB/B/s/ETA lines
        let (st, detail) = parse_llama_progress_line(
            "[########............] 42.5% 1.05 GB / 2.48 GB (38.2 MB/s) ETA 38s",
        )
        .expect("expected download progress");
        assert_eq!(st, AiEngineState::Downloading);
        assert!(detail.contains("42.5%"), "detail: {detail}");
        assert!(detail.contains("1.05 GB"), "detail: {detail}");

        let (st2, detail2) = parse_llama_progress_line(
            "common_download_file_single_online: downloading https://hf.co/unsloth/Qwen3-4B-Instruct-2507-GGUF/resolve/main/model.gguf",
        )
        .expect("expected common_download line");
        assert_eq!(st2, AiEngineState::Downloading);
        assert!(detail2.starts_with("Downloading "), "detail2: {detail2}");

        let (st3, detail3) = parse_llama_progress_line(
            "\x1b[36mpulling unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M\x1b[0m",
        )
        .expect("expected pulling line");
        assert_eq!(st3, AiEngineState::Downloading);
        assert!(detail3.contains("Qwen3-4B"), "detail3: {detail3}");

        let (st4, detail4) =
            parse_llama_progress_line("68% | 1680 MiB / 2480 MiB | 51.4 MiB/s")
                .expect("expected MiB progress line");
        assert_eq!(st4, AiEngineState::Downloading);
        assert!(detail4.contains("68%"), "detail4: {detail4}");

        let (st5, _) = parse_llama_progress_line("12% 450 KB/s ETA 12m")
            .expect("expected KB/ETA progress line");
        assert_eq!(st5, AiEngineState::Downloading);

        // Cached hit lines must NOT trigger Downloading
        assert!(parse_llama_progress_line(
            "common_download_file_single_online: using cached file C:\\cache\\model.gguf"
        )
        .is_none());
        assert!(parse_llama_progress_line(
            "common_download_file_single_online: file already exists"
        )
        .is_none());

        // Model loading lines
        for load_line in [
            "srv    load_model: loading model 'C:\\cache\\Qwen3-4B.gguf'",
            "llm_load_tensors: offloading 36 repeating layers to GPU",
            "load_tensors: loading model tensors, this can take a while...",
            "srv          init: warming up the model with an empty run",
        ] {
            let (st_load, msg) =
                parse_llama_progress_line(load_line).expect("expected loading line");
            assert_eq!(st_load, AiEngineState::Starting, "line: {load_line}");
            assert_eq!(msg, "Loading model weights into GPU/RAM...");
        }

        // Irrelevant log lines must return None
        for noise in [
            "",
            "   ",
            "srv  log_server_r: request: GET /health 127.0.0.1 200",
            "main: HTTP server is listening, hostname: 127.0.0.1, port: 11435",
            "print_info: file size = 2.32 GiB (4.86 BPW)",
            "slot update_slots: id 0 | task 12 | prompt processing progress = 100%",
            "  % Total    % Received % Xferd  Average Speed   Time",
        ] {
            assert!(
                parse_llama_progress_line(noise).is_none(),
                "expected None for noise line: {noise}"
            );
        }
    }

    #[test]
    fn is_hf_model_cached_matches_case_insensitively_without_false_quant_hits() {
        let cached = vec![
            "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M".to_string(),
            "bartowski/Llama-3.2-3B-Instruct-GGUF:Q8_0".to_string(),
        ];

        assert!(is_hf_model_cached(
            "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M",
            &cached
        ));
        assert!(is_hf_model_cached(
            "UNSLOTH/qwen3-4b-instruct-2507-gguf:q4_k_m",
            &cached
        ));
        assert!(is_hf_model_cached(
            "unsloth/Qwen3-4B-Instruct-2507-GGUF",
            &cached
        ));
        assert!(!is_hf_model_cached(
            "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q8_0",
            &cached
        ));
        assert!(!is_hf_model_cached("org/other-model:Q4_K_M", &cached));
        assert!(!is_hf_model_cached("", &cached));
        assert!(!is_hf_model_cached("unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M", &[]));
    }

    #[test]
    fn drain_llama_stderr_handles_cr_lf_and_never_overwrites_ready_state() {
        let initial = AiStatus {
            state: AiEngineState::Starting,
            model_name: "Qwen3-4B".to_string(),
            backend_label: "llama-server Vulkan".to_string(),
            endpoint_url: "http://127.0.0.1:11435".to_string(),
            total_assessments: 0,
            avg_latency_ms: 0,
            pending_requests: 0,
            last_error: None,
            status_detail: None,
            model_cache_dir: Some(r"C:\Users\test\.cache\huggingface\hub".to_string()),
        };
        let (tx, rx) = watch::channel(initial);
        let tx = Arc::new(tx);

        // Simulate curl `\r` progress followed by loading line `\n`.
        let fake_stderr = b"downloading 20% 500 MB / 2500 MB\rdownloading 45% 1125 MB / 2500 MB\nllm_load_tensors: Vulkan0 buffer\n";
        drain_llama_stderr(&fake_stderr[..], Some(Arc::clone(&tx)));

        let after_load = rx.borrow().clone();
        assert_eq!(after_load.state, AiEngineState::Starting);
        assert_eq!(
            after_load.status_detail.as_deref(),
            Some("Loading model weights into GPU/RAM...")
        );

        // Once engine is ReadyIdle, further stderr output must NEVER overwrite ReadyIdle/Assessing.
        let mut ready_status = after_load;
        ready_status.state = AiEngineState::ReadyIdle;
        ready_status.status_detail = None;
        let _ = tx.send(ready_status);

        let late_stderr = b"downloading 99% 2400 MB / 2500 MB\nllm_load_tensors: late\n";
        drain_llama_stderr(&late_stderr[..], Some(Arc::clone(&tx)));
        assert_eq!(rx.borrow().state, AiEngineState::ReadyIdle);
        assert!(rx.borrow().status_detail.is_none());

        // Verify startup_chat_notice gives helpful downloading info with cache dir & detail.
        let dl_status = AiStatus {
            state: AiEngineState::Downloading,
            model_name: "Qwen3-4B-Instruct-2507 (Q4_K_M)".to_string(),
            backend_label: "llama-server Vulkan".to_string(),
            endpoint_url: "http://127.0.0.1:11435".to_string(),
            total_assessments: 0,
            avg_latency_ms: 0,
            pending_requests: 0,
            last_error: None,
            status_detail: Some("Downloading 42% (1.05 GB / 2.48 GB)".to_string()),
            model_cache_dir: Some(r"C:\Users\test\.cache\huggingface\hub".to_string()),
        };
        let notice = startup_chat_notice(&dl_status);
        assert!(notice.contains("Downloading model Qwen3-4B-Instruct-2507 (Q4_K_M)"));
        assert!(notice.contains(r"C:\Users\test\.cache\huggingface\hub"));
        assert!(notice.contains("42%"));
    }
}
