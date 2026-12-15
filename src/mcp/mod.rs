use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex};

use crate::ai::tools::execute_tool_call;
use crate::config::AppConfig;
use crate::types::{
    AppSnapshot, Direction, EndpointRecord, ErrorKind, McpServerState, McpStatus, NetworkError,
    Protocol, QueueItem, Severity, TrafficEvent, TrustVerdict,
};

pub const MCP_SERVER_NAME: &str = "netwatch-mcp";
pub const MCP_SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Shared lock-light live telemetry snapshot swapped by the main runtime loop.
pub type McpSnapshotHandle = Arc<RwLock<Arc<AppSnapshot>>>;

/// Reversible triage action submitted by an external MCP client back into `TrafficCatalog`.
#[derive(Debug, Clone)]
pub enum McpMutation {
    MarkQueueItem {
        queue_id: u64,
        action: String,
        note: Option<String>,
    },
    MarkEndpointIp {
        ip: IpAddr,
        action: String,
        note: Option<String>,
    },
    PromoteStreamEvent {
        event_id: u64,
    },
}

/// Command sent from the MCP HTTP server to the main catalog event loop.
pub struct McpCatalogCommand {
    pub mutation: McpMutation,
    pub reply: oneshot::Sender<Result<Value, String>>,
}

/// Runtime handle owning the embedded localhost MCP server lifecycle.
pub struct McpServerHandle {
    pub status_rx: watch::Receiver<McpStatus>,
    pub cmd_rx: mpsc::Receiver<McpCatalogCommand>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
}

impl McpServerHandle {
    /// Gracefully stop the embedded MCP TCP listener and any active SSE streams.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
    }

    /// Return the latest live MCP server status snapshot.
    pub fn current_status(&self) -> McpStatus {
        self.status_rx.borrow().clone()
    }
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Create a new shared snapshot handle initialized with `initial`.
pub fn new_snapshot_handle(initial: AppSnapshot) -> McpSnapshotHandle {
    Arc::new(RwLock::new(Arc::new(initial)))
}

/// Atomically publish a fresh `AppSnapshot` for all MCP readers.
pub fn publish_snapshot(handle: &McpSnapshotHandle, snapshot: Arc<AppSnapshot>) {
    if let Ok(mut guard) = handle.write() {
        *guard = snapshot;
    }
}

/// Read the latest published `AppSnapshot`.
pub fn read_snapshot(handle: &McpSnapshotHandle) -> Arc<AppSnapshot> {
    handle
        .read()
        .map(|g| Arc::clone(&g))
        .unwrap_or_else(|_| Arc::new(AppSnapshot::default()))
}

struct McpSharedState {
    snapshot: McpSnapshotHandle,
    cmd_tx: mpsc::Sender<McpCatalogCommand>,
    auth_token: Option<String>,
    allow_triage_actions: bool,
    web_search_enabled: bool,
    http_client: reqwest::Client,
    ip_cache: Arc<Mutex<HashMap<String, String>>>,
    sse_sessions: Mutex<HashMap<String, mpsc::Sender<String>>>,
    session_counter: AtomicU64,
    total_requests: AtomicU64,
    status_tx: watch::Sender<McpStatus>,
    endpoint_url: RwLock<String>,
    sse_url: RwLock<String>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
}

impl McpSharedState {
    fn next_session_id(&self) -> String {
        let seq = self.session_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let now_nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
        format!("nw-{:x}-{:x}", now_nanos, seq)
    }

    async fn publish_live_status(&self, state: McpServerState, last_error: Option<String>) {
        let sse_count = self.sse_sessions.lock().await.len();
        let endpoint_url = self
            .endpoint_url
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        let sse_url = self.sse_url.read().map(|s| s.clone()).unwrap_or_default();
        let status = McpStatus {
            state,
            endpoint_url,
            sse_url,
            allow_triage_actions: self.allow_triage_actions,
            auth_required: self.auth_token.is_some(),
            total_requests: self.total_requests.load(Ordering::Relaxed),
            active_sse_clients: sse_count,
            last_error,
        };
        let _ = self.status_tx.send(status);
    }

    async fn record_request(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let cur_state = self.status_tx.borrow().state;
        if cur_state == McpServerState::Listening {
            self.publish_live_status(McpServerState::Listening, None)
                .await;
        }
    }
}

/// Start the embedded localhost MCP server based on `AppConfig`.
/// Strictly binds to `127.0.0.1:<mcp_port>` (never exposed on external interfaces).
pub fn start_mcp_server(config: &AppConfig, snapshot: McpSnapshotHandle) -> McpServerHandle {
    start_mcp_server_inner(
        config.mcp_enabled && !config.no_mcp,
        config.mcp_port,
        config
            .mcp_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        config.mcp_allow_triage_actions && !config.mcp_read_only,
        !config.no_web_search,
        snapshot,
    )
}

/// Start the embedded MCP server with explicit parameters (supports `port = 0` for ephemeral test binding).
pub fn start_mcp_server_explicit(
    enabled: bool,
    port: u16,
    auth_token: Option<String>,
    allow_triage_actions: bool,
    web_search_enabled: bool,
    snapshot: McpSnapshotHandle,
) -> McpServerHandle {
    start_mcp_server_inner(
        enabled,
        port,
        auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        allow_triage_actions,
        web_search_enabled,
        snapshot,
    )
}

fn start_mcp_server_inner(
    enabled: bool,
    port: u16,
    auth_token: Option<String>,
    allow_triage_actions: bool,
    web_search_enabled: bool,
    snapshot: McpSnapshotHandle,
) -> McpServerHandle {
    let initial_status = McpStatus {
        state: McpServerState::Disabled,
        endpoint_url: format!("http://127.0.0.1:{}/mcp", port),
        sse_url: format!("http://127.0.0.1:{}/sse", port),
        allow_triage_actions,
        auth_required: auth_token.is_some(),
        total_requests: 0,
        active_sse_clients: 0,
        last_error: None,
    };

    let (status_tx, status_rx) = watch::channel(initial_status);
    let (cmd_tx, cmd_rx) = mpsc::channel::<McpCatalogCommand>(64);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());

    if !enabled {
        return McpServerHandle {
            status_rx,
            cmd_rx,
            shutdown,
            shutdown_notify,
        };
    }

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let shared = Arc::new(McpSharedState {
        snapshot,
        cmd_tx,
        auth_token,
        allow_triage_actions,
        web_search_enabled,
        http_client,
        ip_cache: Arc::new(Mutex::new(HashMap::new())),
        sse_sessions: Mutex::new(HashMap::new()),
        session_counter: AtomicU64::new(0),
        total_requests: AtomicU64::new(0),
        status_tx,
        endpoint_url: RwLock::new(format!("http://127.0.0.1:{}/mcp", port)),
        sse_url: RwLock::new(format!("http://127.0.0.1:{}/sse", port)),
        shutdown: Arc::clone(&shutdown),
        shutdown_notify: Arc::clone(&shutdown_notify),
    });

    tokio::spawn(async move {
        let bind_addr = format!("127.0.0.1:{}", port);
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(l) => l,
            Err(err) => {
                shared
                    .publish_live_status(
                        McpServerState::Error,
                        Some(format!("Failed to bind {}: {}", bind_addr, err)),
                    )
                    .await;
                return;
            }
        };

        if let Ok(local_addr) = listener.local_addr() {
            let actual_port = local_addr.port();
            if let Ok(mut g) = shared.endpoint_url.write() {
                *g = format!("http://127.0.0.1:{}/mcp", actual_port);
            }
            if let Ok(mut g) = shared.sse_url.write() {
                *g = format!("http://127.0.0.1:{}/sse", actual_port);
            }
        }

        shared
            .publish_live_status(McpServerState::Listening, None)
            .await;

        loop {
            if shared.shutdown.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                _ = shared.shutdown_notify.notified() => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let state = Arc::clone(&shared);
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, state).await;
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }

        shared.sse_sessions.lock().await.clear();
        shared
            .publish_live_status(McpServerState::Disabled, None)
            .await;
    });

    McpServerHandle {
        status_rx,
        cmd_rx,
        shutdown,
        shutdown_notify,
    }
}

// ---------------------------------------------------------------------------
// Stdio-to-HTTP Bridge Mode (`NetWatch.exe --mcp-stdio`)
// ---------------------------------------------------------------------------

/// Run a lightweight MCP stdio bridge that proxies newline-delimited JSON-RPC messages
/// from stdin/stdout to a live running NetWatch instance's localhost Streamable HTTP `/mcp` endpoint.
pub async fn run_mcp_stdio_bridge(mcp_url: String, auth_token: Option<String>) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();
    let mut session_id: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = jsonrpc_error(Value::Null, -32700, &format!("Parse error: {}", err));
                write_stdout_json_line(&mut stdout, &err_resp).await?;
                continue;
            }
        };

        let req_id = parsed.get("id").cloned();
        let is_notification = req_id.is_none();

        let mut req = client
            .post(&mcp_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(trimmed.to_string());
        if let Some(ref sid) = session_id {
            req = req.header("Mcp-Session-Id", sid);
        }
        if let Some(ref tok) = auth_token {
            req = req.bearer_auth(tok);
        }

        match req.send().await {
            Ok(resp) => {
                if let Some(sid) = resp
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                {
                    if !sid.is_empty() {
                        session_id = Some(sid.to_string());
                    }
                }
                let status = resp.status();
                let body_text = resp.text().await.unwrap_or_default();

                if is_notification {
                    continue;
                }

                if status.as_u16() == 401 {
                    let err_resp = jsonrpc_error(
                        req_id.unwrap_or(Value::Null),
                        -32001,
                        "Unauthorized: NetWatch MCP server requires a valid Bearer token (--mcp-token or netwatch-settings.json).",
                    );
                    write_stdout_json_line(&mut stdout, &err_resp).await?;
                    continue;
                }

                if !body_text.trim().is_empty() {
                    if let Ok(json_val) = serde_json::from_str::<Value>(&body_text) {
                        write_stdout_json_line(&mut stdout, &json_val).await?;
                    } else {
                        let err_resp = jsonrpc_error(
                            req_id.unwrap_or(Value::Null),
                            -32603,
                            &format!(
                                "Unexpected response from NetWatch MCP ({}): {}",
                                status,
                                body_text.chars().take(240).collect::<String>()
                            ),
                        );
                        write_stdout_json_line(&mut stdout, &err_resp).await?;
                    }
                }
            }
            Err(err) => {
                if is_notification {
                    continue;
                }
                let err_resp = jsonrpc_error(
                    req_id.unwrap_or(Value::Null),
                    -32000,
                    &format!(
                        "Cannot reach live NetWatch instance at {} ({}). Start NetWatch.exe first and verify MCP Server is enabled in [8] Settings.",
                        mcp_url, err
                    ),
                );
                write_stdout_json_line(&mut stdout, &err_resp).await?;
            }
        }
    }

    Ok(())
}

async fn write_stdout_json_line(stdout: &mut tokio::io::Stdout, val: &Value) -> Result<()> {
    let mut out = serde_json::to_string(val)?;
    out.push('\n');
    stdout.write_all(out.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency Async HTTP/1.1 + Streamable HTTP + Legacy SSE Server
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return None;
        }
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let target = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_start = header_end + 4;
    let mut body_buf = buf[body_start..].to_vec();

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        read_chunked_body(stream, body_buf).await?
    } else if let Some(cl_str) = headers.get("content-length") {
        let content_len: usize = cl_str.trim().parse().ok()?;
        if content_len > MAX_HTTP_BODY_BYTES {
            return None;
        }
        while body_buf.len() < content_len {
            let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&chunk[..n]);
        }
        body_buf.truncate(content_len);
        body_buf
    } else {
        Vec::new()
    };

    Some(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_chunked_body(stream: &mut TcpStream, mut raw: Vec<u8>) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if raw.len() > MAX_HTTP_BODY_BYTES {
                return None;
            }
            let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_str = std::str::from_utf8(&raw[..line_end])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let chunk_size = usize::from_str_radix(size_str, 16).ok()?;
        raw.drain(..line_end + 2);

        if chunk_size == 0 {
            break;
        }
        if decoded.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return None;
        }

        while raw.len() < chunk_size + 2 {
            let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        decoded.extend_from_slice(&raw[..chunk_size]);
        raw.drain(..chunk_size + 2);
    }

    Some(decoded)
}

fn is_allowed_localhost_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://localhost",
        "https://localhost",
        "http://[::1]",
        "https://[::1]",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with(':') || rest.starts_with('/') {
                return true;
            }
        }
    }
    false
}

fn check_bearer_auth(req: &HttpRequest, expected: Option<&str>) -> bool {
    let Some(token) = expected else {
        return true;
    };
    let Some(auth_hdr) = req.headers.get("authorization") else {
        return false;
    };
    let Some(supplied) = auth_hdr
        .strip_prefix("Bearer ")
        .or_else(|| auth_hdr.strip_prefix("bearer "))
    else {
        return false;
    };
    supplied.trim() == token
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: http://127.0.0.1\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Accept\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nConnection: close\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, state: Arc<McpSharedState>) -> Result<()> {
    let Some(req) = read_http_request(&mut stream).await else {
        return Ok(());
    };

    // Guard against DNS rebinding / cross-site browser requests.
    if let Some(origin) = req.headers.get("origin") {
        if !is_allowed_localhost_origin(origin) {
            let body = serde_json::to_vec(&json!({
                "error": "Forbidden: non-localhost Origin rejected by NetWatch MCP server"
            }))?;
            write_http_response(&mut stream, 403, "Forbidden", "application/json", &[], &body)
                .await?;
            return Ok(());
        }
    }

    if req.method == "OPTIONS" {
        write_http_response(&mut stream, 204, "No Content", "text/plain", &[], &[]).await?;
        return Ok(());
    }

    let (path, query) = req
        .target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((req.target.as_str(), None));

    // Health check endpoint (read-only status metadata, no sensitive telemetry)
    if req.method == "GET" && path == "/health" {
        let status = state.status_tx.borrow().clone();
        let body = serde_json::to_vec(&json!({
            "status": "ok",
            "server": MCP_SERVER_NAME,
            "version": MCP_SERVER_VERSION,
            "mcp_endpoint": status.endpoint_url,
            "sse_endpoint": status.sse_url,
            "allow_triage_actions": status.allow_triage_actions,
            "auth_required": status.auth_required,
            "total_requests": status.total_requests,
            "active_sse_clients": status.active_sse_clients,
        }))?;
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body).await?;
        return Ok(());
    }

    // Enforce optional Bearer auth on all MCP endpoints
    if !check_bearer_auth(&req, state.auth_token.as_deref()) {
        let body = serde_json::to_vec(&json!({
            "error": "Unauthorized: provide Authorization: Bearer <token>"
        }))?;
        write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            "application/json",
            &[("WWW-Authenticate", "Bearer realm=\"netwatch-mcp\"".to_string())],
            &body,
        )
        .await?;
        return Ok(());
    }

    match (req.method.as_str(), path) {
        // Streamable HTTP MCP primary endpoint
        ("POST", "/mcp") | ("POST", "/") => {
            state.record_request().await;
            let body_str = match std::str::from_utf8(&req.body) {
                Ok(s) => s.trim(),
                Err(_) => {
                    let err = serde_json::to_vec(&jsonrpc_error(
                        Value::Null,
                        -32700,
                        "Invalid UTF-8 JSON body",
                    ))?;
                    write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &[],
                        &err,
                    )
                    .await?;
                    return Ok(());
                }
            };

            let parsed: Value = match serde_json::from_str(body_str) {
                Ok(v) => v,
                Err(e) => {
                    let err = serde_json::to_vec(&jsonrpc_error(
                        Value::Null,
                        -32700,
                        &format!("Parse error: {}", e),
                    ))?;
                    write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &[],
                        &err,
                    )
                    .await?;
                    return Ok(());
                }
            };

            let mut extra_headers: Vec<(&str, String)> = Vec::new();
            let existing_sid = req.headers.get("mcp-session-id").cloned();
            let is_init = parsed
                .get("method")
                .and_then(|m| m.as_str())
                .map(|m| m == "initialize")
                .unwrap_or(false);
            if is_init {
                let sid = existing_sid.unwrap_or_else(|| state.next_session_id());
                extra_headers.push(("Mcp-Session-Id", sid));
            } else if let Some(sid) = existing_sid {
                extra_headers.push(("Mcp-Session-Id", sid));
            }

            let resp_opt = handle_jsonrpc_payload(parsed, &state).await;
            match resp_opt {
                Some(resp_val) => {
                    let body = serde_json::to_vec(&resp_val)?;
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json",
                        &extra_headers,
                        &body,
                    )
                    .await?;
                }
                None => {
                    write_http_response(
                        &mut stream,
                        202,
                        "Accepted",
                        "application/json",
                        &extra_headers,
                        &[],
                    )
                    .await?;
                }
            }
        }
        ("DELETE", "/mcp") | ("DELETE", "/") => {
            if let Some(sid) = req.headers.get("mcp-session-id") {
                state.sse_sessions.lock().await.remove(sid);
                state
                    .publish_live_status(McpServerState::Listening, None)
                    .await;
            }
            write_http_response(&mut stream, 200, "OK", "application/json", &[], b"{}").await?;
        }
        // Streamable HTTP GET SSE listener (keeps stream alive with comments)
        ("GET", "/mcp") => {
            let sid = req
                .headers
                .get("mcp-session-id")
                .cloned()
                .unwrap_or_else(|| state.next_session_id());
            run_sse_stream(stream, state, sid, false).await?;
        }
        // Legacy MCP 2024-11-05 HTTP+SSE transport
        ("GET", "/sse") => {
            let sid = state.next_session_id();
            run_sse_stream(stream, state, sid, true).await?;
        }
        ("POST", "/messages") => {
            state.record_request().await;
            let sid = query.and_then(|q| extract_query_param(q, "sessionId"));
            let Some(session_id) = sid else {
                let body = serde_json::to_vec(&json!({"error": "Missing sessionId query param"}))?;
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "application/json",
                    &[],
                    &body,
                )
                .await?;
                return Ok(());
            };

            let sender_opt = state.sse_sessions.lock().await.get(&session_id).cloned();
            let Some(sse_tx) = sender_opt else {
                let body = serde_json::to_vec(&json!({"error": "Unknown or expired SSE sessionId"}))?;
                write_http_response(&mut stream, 404, "Not Found", "application/json", &[], &body)
                    .await?;
                return Ok(());
            };

            let parsed: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    let err = serde_json::to_vec(&jsonrpc_error(
                        Value::Null,
                        -32700,
                        &format!("Parse error: {}", e),
                    ))?;
                    write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &[],
                        &err,
                    )
                    .await?;
                    return Ok(());
                }
            };

            if let Some(resp_val) = handle_jsonrpc_payload(parsed, &state).await {
                if let Ok(serialized) = serde_json::to_string(&resp_val) {
                    let _ = sse_tx.send(serialized).await;
                }
            }
            write_http_response(
                &mut stream,
                202,
                "Accepted",
                "application/json",
                &[],
                b"{\"accepted\":true}",
            )
            .await?;
        }
        _ => {
            let body = serde_json::to_vec(&json!({
                "error": "Not Found",
                "endpoints": {
                    "mcp_streamable_http": "/mcp",
                    "mcp_legacy_sse": "/sse",
                    "health": "/health"
                }
            }))?;
            write_http_response(&mut stream, 404, "Not Found", "application/json", &[], &body)
                .await?;
        }
    }

    Ok(())
}

async fn run_sse_stream(
    mut stream: TcpStream,
    state: Arc<McpSharedState>,
    session_id: String,
    send_legacy_endpoint_event: bool,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<String>(64);
    state
        .sse_sessions
        .lock()
        .await
        .insert(session_id.clone(), tx);
    state
        .publish_live_status(McpServerState::Listening, None)
        .await;

    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nMcp-Session-Id: {}\r\nAccess-Control-Allow-Origin: http://127.0.0.1\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\n\r\n",
        session_id
    );
    if stream.write_all(head.as_bytes()).await.is_err() {
        state.sse_sessions.lock().await.remove(&session_id);
        state
            .publish_live_status(McpServerState::Listening, None)
            .await;
        return Ok(());
    }

    if send_legacy_endpoint_event {
        let ep_evt = format!("event: endpoint\ndata: /messages?sessionId={}\n\n", session_id);
        if stream.write_all(ep_evt.as_bytes()).await.is_err() {
            state.sse_sessions.lock().await.remove(&session_id);
            state
                .publish_live_status(McpServerState::Listening, None)
                .await;
            return Ok(());
        }
    }
    let _ = stream.flush().await;

    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.tick().await;

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            _ = state.shutdown_notify.notified() => break,
            msg = rx.recv() => {
                match msg {
                    Some(payload) => {
                        let frame = format!("event: message\ndata: {}\n\n", payload);
                        if stream.write_all(frame.as_bytes()).await.is_err() || stream.flush().await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            _ = heartbeat.tick() => {
                if stream.write_all(b": keepalive\n\n").await.is_err() || stream.flush().await.is_err() {
                    break;
                }
            }
        }
    }

    state.sse_sessions.lock().await.remove(&session_id);
    if !state.shutdown.load(Ordering::Relaxed) {
        state
            .publish_live_status(McpServerState::Listening, None)
            .await;
    }
    Ok(())
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// MCP JSON-RPC 2.0 Dispatcher
// ---------------------------------------------------------------------------

async fn handle_jsonrpc_payload(payload: Value, state: &McpSharedState) -> Option<Value> {
    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: empty batch"));
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = handle_single_jsonrpc(item, state).await {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(Value::Array(responses))
            }
        }
        single => handle_single_jsonrpc(single, state).await,
    }
}

async fn handle_single_jsonrpc(msg: Value, state: &McpSharedState) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: expected JSON object"));
    };

    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return id.map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: missing method"));
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Object(Map::new()));

    // JSON-RPC notifications have no `id` and expect no JSON-RPC response body.
    if id.is_none() {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(handle_initialize(&params, state)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions(state.allow_triage_actions, state.web_search_enabled) })),
        "tools/call" => handle_tools_call(&params, state).await,
        "resources/list" => Ok(json!({ "resources": mcp_resource_definitions() })),
        "resources/templates/list" => Ok(json!({ "resourceTemplates": [] })),
        "resources/read" => handle_resources_read(&params, state),
        "prompts/list" => Ok(json!({ "prompts": mcp_prompt_definitions() })),
        "prompts/get" => handle_prompts_get(&params, state),
        "logging/setLevel" => Ok(json!({})),
        other => Err((-32601, format!("Method not found: {}", other))),
    };

    Some(match result {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": val
        }),
        Err((code, message)) => jsonrpc_error(req_id, code, &message),
    })
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn handle_initialize(params: &Value, state: &McpSharedState) -> Value {
    let client_version = params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&client_version) {
        client_version
    } else {
        DEFAULT_PROTOCOL_VERSION
    };

    let triage_note = if state.allow_triage_actions {
        "Reversible triage marking tools (mark_queue_item, mark_endpoint_ip, promote_stream_event) are ENABLED so you can verify, flag, dismiss, restore, or revert items directly inside the running NetWatch TUI after investigating."
    } else {
        "Triage marking tools are currently READ-ONLY (disabled in NetWatch Settings)."
    };

    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
            "prompts": { "listChanged": false }
        },
        "serverInfo": {
            "name": MCP_SERVER_NAME,
            "version": MCP_SERVER_VERSION
        },
        "instructions": format!(
            "Live NetWatch Windows Network Traffic Monitor & Threat Triage MCP Server. Exposes 100% of live telemetry from the running NetWatch instance: session overview, Threat & Verification Queue (including active, verified, and dismissed items), Origins & Destinations endpoint catalogs, Network Errors catalog, Live Packet/Flow Stream, Activity & AI Audit Log, and DNS/SNI resolution cache. NetWatch intentionally exposes NO host filesystem or shell tools — use your own AI harness tools for binary inspection, signature checks, or system investigation, then query NetWatch for network correlation. {}",
            triage_note
        )
    })
}

// ---------------------------------------------------------------------------
// MCP Tool Definitions & Execution (Full-Fidelity Telemetry + Reversible Marks)
// ---------------------------------------------------------------------------

pub fn mcp_tool_definitions(allow_triage_actions: bool, web_search_enabled: bool) -> Vec<Value> {
    let read_only_ann = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    let mut tools = vec![
        json!({
            "name": "get_overview",
            "description": "Get live NetWatch session overview: capture mode, admin elevation status, uptime, local IPs, system DNS resolvers, all network interfaces (RX/TX bytes/sec, packets/sec, errors, discards), cumulative traffic volume, 60s RX/TX sparklines, protocol counts, verdict counts (including verified & dismissed), persisted allowlist/threat counts, AI engine status, and MCP status.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "query_threat_queue",
            "description": "Query the NetWatch Threat & Verification Queue with full heuristics, AI assessments, process PID & executable paths, traffic bytes/packets, related errors, reversible prior-verdict metadata, and user/MCP notes. Includes active, verified, and dismissed items.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "string",
                        "description": "Filter by verdict: 'all' (default), 'active' (excludes verified & dismissed), 'threat', 'suspicious', 'unverified', 'pending_ai', 'verified', or 'dismissed'."
                    },
                    "search": {
                        "type": "string",
                        "description": "Case-insensitive substring search across IP, port, hostname, process name/path, protocol, heuristic reasons, AI summary, or notes."
                    },
                    "min_risk": {
                        "type": "integer",
                        "description": "Optional minimum risk_score (0-100)."
                    },
                    "direction": {
                        "type": "string",
                        "description": "Optional direction filter: 'inbound', 'outbound', 'local', or 'unknown'."
                    },
                    "sort_by": {
                        "type": "string",
                        "enum": ["risk", "recent", "volume"],
                        "description": "Sort order (default 'risk')."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max items to return (default 50, max 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Pagination offset (default 0)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "get_queue_item",
            "description": "Get a complete 360-degree dossier for a single Threat Queue item by its numeric queue_id, including correlated Origin/Destination endpoint profiles, recent matching Live Stream events, related Network Errors, and DNS cache hostnames.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "queue_id": {
                        "type": "integer",
                        "description": "Numeric ID of the queue item (e.g. 12)."
                    }
                },
                "required": ["queue_id"],
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "query_endpoints",
            "description": "Query catalogued Origin and/or Destination endpoints with all observed hostnames, ports, protocols, processes, full executable paths, RX/TX bytes & packets, error counts, risk scores, verdicts, and allowlist/flag state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "catalog": {
                        "type": "string",
                        "enum": ["origins", "destinations", "both"],
                        "description": "Which endpoint catalog to inspect (default 'both')."
                    },
                    "search": {
                        "type": "string",
                        "description": "Case-insensitive substring search across IP, hostnames, ports, protocols, processes, exe paths, or AI summary."
                    },
                    "scope": {
                        "type": "string",
                        "description": "Optional IP scope filter: 'public', 'lan', 'loopback', 'linklocal', 'multicast', or 'vpn'."
                    },
                    "verdict": {
                        "type": "string",
                        "description": "Optional verdict filter: 'threat', 'suspicious', 'unverified', 'pending_ai', 'verified', or 'dismissed'."
                    },
                    "min_risk": {
                        "type": "integer",
                        "description": "Optional minimum risk_score (0-100)."
                    },
                    "sort_by": {
                        "type": "string",
                        "enum": ["risk", "bytes", "errors", "recent"],
                        "description": "Sort order (default 'risk')."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max endpoints to return (default 50, max 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Pagination offset (default 0)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "query_errors",
            "description": "Query the full Network Errors catalog (DNS NXDOMAIN/SERVFAIL/REFUSED, TCP RST/failed connects, ICMP unreachable/TTL, HTTP 4xx/5xx, Port Scans, NIC discards, Kernel MIB counters) with counts by kind & severity plus grouped top patterns.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "description": "Optional error kind filter substring (e.g. 'dns', 'icmp', 'tcp', 'http', 'scan', 'mib')."
                    },
                    "severity": {
                        "type": "string",
                        "description": "Optional severity filter: 'info', 'low', 'medium', 'high', or 'critical'."
                    },
                    "search": {
                        "type": "string",
                        "description": "Optional substring filter across IP, port, domain, process, kind, and error detail."
                    },
                    "unique_only": {
                        "type": "boolean",
                        "description": "If true, deduplicate returned rows by (kind, detail, domain, dst_ip)."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max error rows to return (default 50, max 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Pagination offset (default 0)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "query_live_stream",
            "description": "Query recent raw packet and socket events in the Live Stream with timestamps, direction, protocol, src/dst IP:port, bytes, packets, TCP flags/state, hostname, owning process (PID + exe path), interface, and notes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "search": {
                        "type": "string",
                        "description": "Optional substring filter across IP, port, hostname, process, path, TCP flags/state, interface, or note."
                    },
                    "protocol": {
                        "type": "string",
                        "description": "Optional protocol filter: 'tcp', 'udp', 'tls', 'dns', 'http', 'icmp'."
                    },
                    "direction": {
                        "type": "string",
                        "description": "Optional direction filter: 'inbound', 'outbound', 'local', or 'unknown'."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max events to return (default 60, max 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Pagination offset (default 0)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "query_activity_log",
            "description": "Query NetWatch's Activity & Audit Feed covering AI triage verdicts, Capture events, User actions, MCP actions, and Settings changes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "description": "Optional source filter (e.g. 'AI', 'USER', 'MCP', 'QUEUE', 'CAPTURE', 'SYSTEM')."
                    },
                    "severity": {
                        "type": "string",
                        "description": "Optional severity filter: 'info', 'low', 'medium', 'high', or 'critical'."
                    },
                    "search": {
                        "type": "string",
                        "description": "Optional case-insensitive search across source and message."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max entries to return (default 50, max 200)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "query_dns_cache",
            "description": "Inspect the live IP-to-hostname/SNI/PTR DNS resolution cache along with persisted allowlisted IPs/pairs and user-flagged threat IPs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "search": {
                        "type": "string",
                        "description": "Optional case-insensitive filter across IP addresses and hostnames."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max DNS cache entries to return (default 100, max 500)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
        json!({
            "name": "inspect_ip",
            "description": "Return a complete correlated dossier for a specific IPv4 or IPv6 address across Origins, Destinations, Threat Queue items, Network Errors, recent Live Stream events, DNS cache hostnames, and allowlist/threat-flag status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "IPv4 or IPv6 address to inspect (e.g. '104.18.21.219')."
                    }
                },
                "required": ["ip"],
                "additionalProperties": false
            },
            "annotations": read_only_ann
        }),
    ];

    if web_search_enabled {
        tools.push(json!({
            "name": "lookup_ip_intel",
            "description": "Run a passive RDAP / ASN / ISP / reverse-DNS ownership lookup for a public IPv4 or IPv6 address (private/local IPs are answered locally without outbound requests).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "Public IPv4 or IPv6 address to look up."
                    }
                },
                "required": ["ip"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            }
        }));
    }

    if allow_triage_actions {
        let triage_ann = json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": false
        });
        tools.push(json!({
            "name": "mark_queue_item",
            "description": "Apply or revert a triage marking on a live Threat Queue item inside NetWatch. Every marking is reversible: verify/unverify, flag_threat/unflag, dismiss/restore, revert (undo any mark back to baseline), or reassess (trigger local AI re-evaluation). Optionally attach an investigation note.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "queue_id": {
                        "type": "integer",
                        "description": "Numeric ID of the queue item."
                    },
                    "action": {
                        "type": "string",
                        "enum": ["verify", "unverify", "flag_threat", "unflag", "dismiss", "restore", "revert", "reassess"],
                        "description": "Reversible triage action to apply."
                    },
                    "note": {
                        "type": "string",
                        "description": "Optional analyst/harness note summarizing your investigation findings."
                    }
                },
                "required": ["queue_id", "action"],
                "additionalProperties": false
            },
            "annotations": triage_ann
        }));
        tools.push(json!({
            "name": "mark_endpoint_ip",
            "description": "Mark or revert an IP address's allowlist or threat-flag status across NetWatch (persisted in catalog_state.json and synced live to Origins, Destinations, and Threat Queue).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "IPv4 or IPv6 address to mark or revert."
                    },
                    "action": {
                        "type": "string",
                        "enum": ["verify", "unverify", "flag_threat", "unflag", "revert"],
                        "description": "Reversible IP marking action."
                    },
                    "note": {
                        "type": "string",
                        "description": "Optional note recorded with this marking."
                    }
                },
                "required": ["ip", "action"],
                "additionalProperties": false
            },
            "annotations": triage_ann
        }));
        tools.push(json!({
            "name": "promote_stream_event",
            "description": "Promote a Live Stream event into the Threat Queue for persistent tracking, triage, and optional AI assessment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "event_id": {
                        "type": "integer",
                        "description": "Numeric ID of the Live Stream event."
                    }
                },
                "required": ["event_id"],
                "additionalProperties": false
            },
            "annotations": triage_ann
        }));
    }

    tools
}

async fn handle_tools_call(params: &Value, state: &McpSharedState) -> Result<Value, (i32, String)> {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return Err((-32602, "Missing required parameter 'name'".to_string()));
    };
    let args = params
        .get("arguments")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let snap = read_snapshot(&state.snapshot);

    let outcome: Result<Value, String> = match name {
        "get_overview" => Ok(build_overview_json(&snap)),
        "query_threat_queue" => Ok(build_queue_query_json(&snap, &args)),
        "get_queue_item" => match arg_u64(&args, "queue_id") {
            Some(id) => build_queue_item_dossier(&snap, id),
            None => Err("Missing required integer parameter 'queue_id'".to_string()),
        },
        "query_endpoints" => Ok(build_endpoints_query_json(&snap, &args)),
        "query_errors" => Ok(build_errors_query_json(&snap, &args)),
        "query_live_stream" => Ok(build_live_stream_query_json(&snap, &args)),
        "query_activity_log" => Ok(build_activity_log_query_json(&snap, &args)),
        "query_dns_cache" => Ok(build_dns_cache_json(&snap, &args)),
        "inspect_ip" => match arg_str(&args, "ip").and_then(|s| s.parse::<IpAddr>().ok()) {
            Some(ip) => Ok(build_ip_dossier_json(&snap, ip)),
            None => Err("Missing or invalid IP address parameter 'ip'".to_string()),
        },
        "lookup_ip_intel" => {
            if !state.web_search_enabled {
                Err("External IP intel lookup is disabled in NetWatch Settings (--no-web-search).".to_string())
            } else {
                let args_str = Value::Object(args).to_string();
                let raw = execute_tool_call(
                    "lookup_ip_intel",
                    &args_str,
                    Some(&snap),
                    &state.http_client,
                    true,
                    &state.ip_cache,
                )
                .await;
                Ok(serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({ "raw": raw })))
            }
        }
        "mark_queue_item" => {
            if !state.allow_triage_actions {
                Err("Triage actions are disabled (NetWatch MCP is in read-only mode).".to_string())
            } else {
                let Some(queue_id) = arg_u64(&args, "queue_id") else {
                    return Ok(tool_error_result("Missing required integer 'queue_id'"));
                };
                let Some(action) = arg_str(&args, "action").map(str::to_string) else {
                    return Ok(tool_error_result("Missing required string 'action'"));
                };
                let note = arg_str(&args, "note").map(str::to_string);
                dispatch_mcp_mutation(
                    state,
                    McpMutation::MarkQueueItem {
                        queue_id,
                        action,
                        note,
                    },
                )
                .await
            }
        }
        "mark_endpoint_ip" => {
            if !state.allow_triage_actions {
                Err("Triage actions are disabled (NetWatch MCP is in read-only mode).".to_string())
            } else {
                let Some(ip) = arg_str(&args, "ip").and_then(|s| s.parse::<IpAddr>().ok()) else {
                    return Ok(tool_error_result("Missing or invalid IP address 'ip'"));
                };
                let Some(action) = arg_str(&args, "action").map(str::to_string) else {
                    return Ok(tool_error_result("Missing required string 'action'"));
                };
                let note = arg_str(&args, "note").map(str::to_string);
                dispatch_mcp_mutation(state, McpMutation::MarkEndpointIp { ip, action, note }).await
            }
        }
        "promote_stream_event" => {
            if !state.allow_triage_actions {
                Err("Triage actions are disabled (NetWatch MCP is in read-only mode).".to_string())
            } else {
                let Some(event_id) = arg_u64(&args, "event_id") else {
                    return Ok(tool_error_result("Missing required integer 'event_id'"));
                };
                dispatch_mcp_mutation(state, McpMutation::PromoteStreamEvent { event_id }).await
            }
        }
        unknown => return Err((-32602, format!("Unknown tool: {}", unknown))),
    };

    Ok(match outcome {
        Ok(data) => {
            let pretty = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
            json!({
                "content": [{ "type": "text", "text": pretty }],
                "structuredContent": data,
                "isError": false
            })
        }
        Err(err_msg) => tool_error_result(&err_msg),
    })
}

fn tool_error_result(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

async fn dispatch_mcp_mutation(
    state: &McpSharedState,
    mutation: McpMutation,
) -> Result<Value, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    state
        .cmd_tx
        .send(McpCatalogCommand {
            mutation,
            reply: reply_tx,
        })
        .await
        .map_err(|_| "NetWatch catalog loop is not accepting commands".to_string())?;

    match tokio::time::timeout(Duration::from_secs(5), reply_rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("NetWatch catalog dropped reply channel".to_string()),
        Err(_) => Err("Timed out waiting for NetWatch catalog to process triage action".to_string()),
    }
}

// ---------------------------------------------------------------------------
// MCP Resources & Prompts
// ---------------------------------------------------------------------------

fn mcp_resource_definitions() -> Vec<Value> {
    vec![
        json!({
            "uri": "netwatch://overview",
            "name": "Session Overview",
            "description": "Live dashboard KPIs, capture mode, interfaces, protocol mix, verdict posture, and AI/MCP status.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://queue",
            "name": "Threat & Verification Queue",
            "description": "Full sorted Threat & Verification Queue including active, verified, and dismissed items.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://origins",
            "name": "Origins Catalog",
            "description": "All catalogued source/origin endpoints with hostnames, ports, processes, volumes, and verdicts.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://destinations",
            "name": "Destinations Catalog",
            "description": "All catalogued destination endpoints with hostnames, ports, processes, volumes, and verdicts.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://errors",
            "name": "Network Errors Catalog",
            "description": "Full recorded network errors with breakdown by kind, severity, and grouped patterns.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://stream",
            "name": "Live Traffic Stream",
            "description": "Recent packet/socket observations with TCP flags, states, hostnames, processes, and notes.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://activity",
            "name": "Activity & Audit Feed",
            "description": "Chronological feed of AI verdicts, capture notices, user markings, and MCP actions.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "netwatch://dns-cache",
            "name": "DNS Cache & Allow/Threat Lists",
            "description": "Live IP-to-hostname resolution cache plus persisted allowlisted and user-flagged IPs.",
            "mimeType": "application/json"
        }),
    ]
}

fn handle_resources_read(params: &Value, state: &McpSharedState) -> Result<Value, (i32, String)> {
    let Some(uri) = params.get("uri").and_then(|v| v.as_str()) else {
        return Err((-32602, "Missing required parameter 'uri'".to_string()));
    };
    let snap = read_snapshot(&state.snapshot);
    let empty = Map::new();
    let data = match uri {
        "netwatch://overview" => build_overview_json(&snap),
        "netwatch://queue" => build_queue_query_json(&snap, &empty),
        "netwatch://origins" => {
            let mut m = Map::new();
            m.insert("catalog".to_string(), json!("origins"));
            m.insert("limit".to_string(), json!(200));
            build_endpoints_query_json(&snap, &m)
        }
        "netwatch://destinations" => {
            let mut m = Map::new();
            m.insert("catalog".to_string(), json!("destinations"));
            m.insert("limit".to_string(), json!(200));
            build_endpoints_query_json(&snap, &m)
        }
        "netwatch://errors" => {
            let mut m = Map::new();
            m.insert("limit".to_string(), json!(200));
            build_errors_query_json(&snap, &m)
        }
        "netwatch://stream" => {
            let mut m = Map::new();
            m.insert("limit".to_string(), json!(200));
            build_live_stream_query_json(&snap, &m)
        }
        "netwatch://activity" => {
            let mut m = Map::new();
            m.insert("limit".to_string(), json!(200));
            build_activity_log_query_json(&snap, &m)
        }
        "netwatch://dns-cache" => build_dns_cache_json(&snap, &empty),
        other => return Err((-32002, format!("Resource not found: {}", other))),
    };

    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text
        }]
    }))
}

fn mcp_prompt_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "investigate_top_threats",
            "description": "Investigate active threats, suspicious flows, and unverified connections in NetWatch using external system verification.",
            "arguments": []
        }),
        json!({
            "name": "investigate_ip",
            "description": "Run a deep investigation on a specific IP address observed by NetWatch and record your verdict back in the app.",
            "arguments": [{
                "name": "ip",
                "description": "IPv4 or IPv6 address to investigate.",
                "required": true
            }]
        }),
        json!({
            "name": "triage_errors",
            "description": "Analyze network error patterns (DNS, ICMP, TCP RST, MIB) recorded in NetWatch and identify root causes.",
            "arguments": []
        }),
    ]
}

fn handle_prompts_get(params: &Value, state: &McpSharedState) -> Result<Value, (i32, String)> {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return Err((-32602, "Missing required parameter 'name'".to_string()));
    };
    let args = params
        .get("arguments")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let snap = read_snapshot(&state.snapshot);

    let (description, prompt_text) = match name {
        "investigate_top_threats" => (
            "Investigate active NetWatch threats and unverified connections",
            format!(
                "Call `get_overview` and `query_threat_queue` (with verdict='active') on NetWatch. Currently there are {} threat(s), {} suspicious, and {} unverified item(s). For each high-priority item, inspect owning process executable paths, verify binary signatures or TLS certificates with your harness tools, and summarize findings. When confirmed benign or malicious, offer to record the reversible verdict back into NetWatch via `mark_queue_item`.",
                snap.verdict_counts.threat,
                snap.verdict_counts.suspicious,
                snap.verdict_counts.unverified
            ),
        ),
        "investigate_ip" => {
            let ip = arg_str(&args, "ip").unwrap_or("<target-ip>");
            (
                "Deep investigation of a specific IP observed by NetWatch",
                format!(
                    "Call `inspect_ip` for `{}` (and `lookup_ip_intel` if available) on NetWatch to gather all observed ports, hostnames, processes, executable paths, queue items, errors, and recent stream events. Cross-check the owning local binaries/sockets on the host using your harness, determine whether the traffic is benign or malicious, and if appropriate update or revert its status in NetWatch using `mark_queue_item` or `mark_endpoint_ip` with an informative note.",
                    ip
                ),
            )
        }
        "triage_errors" => (
            "Analyze NetWatch network error patterns",
            format!(
                "Call `query_errors` (with unique_only=true) and `get_overview` on NetWatch. There are currently {} total recorded network errors across {} error rows. Group the root causes (DNS NXDOMAIN/SERVFAIL, TCP resets, ICMP unreachable, NIC discards, kernel MIB counters) and distinguish benign OS/app noise from genuine connectivity or security issues.",
                snap.total_errors,
                snap.errors.len()
            ),
        ),
        other => return Err((-32602, format!("Unknown prompt: {}", other))),
    };

    Ok(json!({
        "description": description,
        "messages": [{
            "role": "user",
            "content": {
                "type": "text",
                "text": prompt_text
            }
        }]
    }))
}

// ---------------------------------------------------------------------------
// Full-Fidelity Telemetry Query Builders
// ---------------------------------------------------------------------------

fn build_overview_json(snap: &AppSnapshot) -> Value {
    let uptime_secs = Utc::now()
        .signed_duration_since(snap.started_at)
        .num_seconds()
        .max(0);
    let protocols: BTreeMap<String, u64> = snap
        .protocol_counts
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    let error_counts: BTreeMap<String, u64> = snap
        .error_counts_by_kind
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();

    json!({
        "session_started_at": snap.started_at,
        "uptime_seconds": uptime_secs,
        "capture_mode": snap.capture_mode.to_string(),
        "capture_mode_reason": snap.capture_mode_reason,
        "is_admin": snap.is_admin,
        "local_ips": snap.local_ips,
        "system_dns_servers": snap.system_dns_servers,
        "interfaces": snap.interfaces,
        "traffic_totals": {
            "bytes_in": snap.total_bytes_in,
            "bytes_out": snap.total_bytes_out,
            "packets_in": snap.total_packets_in,
            "packets_out": snap.total_packets_out,
            "total_errors": snap.total_errors,
            "latest_rx_kbps": snap.rx_history_kbps.last().copied().unwrap_or(0),
            "latest_tx_kbps": snap.tx_history_kbps.last().copied().unwrap_or(0),
            "peak_rx_kbps_60s": snap.rx_history_kbps.iter().copied().max().unwrap_or(0),
            "peak_tx_kbps_60s": snap.tx_history_kbps.iter().copied().max().unwrap_or(0),
        },
        "protocol_counts": protocols,
        "error_counts_by_kind": error_counts,
        "verdict_counts": snap.verdict_counts,
        "catalog_counts": {
            "queue_total": snap.queue.len(),
            "origins_total": snap.origins.len(),
            "destinations_total": snap.destinations.len(),
            "errors_stored": snap.errors.len(),
            "live_stream_stored": snap.live_stream.len(),
            "activity_log_stored": snap.activity_log.len(),
            "dns_cache_ips": snap.dns_cache.len(),
            "allowlisted_ips": snap.allowlisted_ips.len(),
            "allowlisted_pairs": snap.allowlisted_pairs.len(),
            "flagged_threat_ips": snap.flagged_threat_ips.len(),
        },
        "ai_status": snap.ai_status,
        "mcp_status": snap.mcp_status,
    })
}

fn queue_item_to_json(q: &QueueItem) -> Value {
    json!({
        "id": q.id,
        "verdict": q.verdict.label(),
        "risk_score": q.risk_score,
        "heuristic_score": q.heuristic_score,
        "direction": q.direction.to_string(),
        "protocol": q.protocol.to_string(),
        "origin_ip": q.origin_ip,
        "origin_port": q.origin_port,
        "destination_ip": q.destination_ip,
        "destination_port": q.destination_port,
        "remote_ip": q.key.remote_ip,
        "remote_port": q.key.remote_port,
        "remote_scope": q.remote_scope.to_string(),
        "hostname": q.hostname,
        "process": q.process,
        "first_seen": q.first_seen,
        "last_seen": q.last_seen,
        "packets": q.packets,
        "bytes": q.bytes,
        "related_errors": q.related_errors,
        "heuristic_reasons": q.heuristic_reasons,
        "ai_assessment": q.ai_assessment,
        "user_note": q.user_note,
        "user_flagged": q.user_flagged,
        "user_verified": q.user_verified,
        "prior_verdict": q.prior_verdict.map(|v| v.label()),
        "prior_risk_score": q.prior_risk_score,
        "reversible": q.has_user_marking(),
    })
}

fn build_queue_query_json(snap: &AppSnapshot, args: &Map<String, Value>) -> Value {
    let verdict_filter = arg_str(args, "verdict").map(|s| s.to_ascii_lowercase());
    let search = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let direction_filter = arg_str(args, "direction").map(|s| s.to_ascii_lowercase());
    let min_risk = arg_u64(args, "min_risk").map(|v| v.min(100) as u8);
    let sort_by = arg_str(args, "sort_by").unwrap_or("risk");
    let limit = arg_usize(args, "limit", 50, 1, 200);
    let offset = arg_usize(args, "offset", 0, 0, 10_000);

    let mut matched: Vec<&QueueItem> = snap
        .queue
        .iter()
        .filter(|item| match verdict_filter.as_deref() {
            None | Some("all") => true,
            Some("active") => !matches!(
                item.verdict,
                TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign
            ),
            Some("threat") | Some("threats") => item.verdict == TrustVerdict::Threat,
            Some("suspicious") => item.verdict == TrustVerdict::Suspicious,
            Some("unverified") => item.verdict == TrustVerdict::Unverified,
            Some("pending_ai") | Some("pending") => item.verdict == TrustVerdict::PendingAi,
            Some("verified") | Some("verified_benign") => {
                item.verdict == TrustVerdict::VerifiedBenign
            }
            Some("dismissed") => item.verdict == TrustVerdict::Dismissed,
            _ => true,
        })
        .filter(|item| {
            min_risk.map(|mr| item.risk_score >= mr).unwrap_or(true)
        })
        .filter(|item| match direction_filter.as_deref() {
            None => true,
            Some(d) => direction_matches(item.direction, d),
        })
        .filter(|item| match search.as_deref() {
            None => true,
            Some(q) => queue_matches_search(item, q),
        })
        .collect();

    matched.sort_by(|a, b| match sort_by {
        "recent" => b
            .last_seen
            .cmp(&a.last_seen)
            .then_with(|| b.risk_score.cmp(&a.risk_score)),
        "volume" => b
            .bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets)),
        _ => b
            .risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.verdict.severity_rank().cmp(&a.verdict.severity_rank()))
            .then_with(|| b.last_seen.cmp(&a.last_seen)),
    });

    let matched_count = matched.len();
    let page: Vec<Value> = matched
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(queue_item_to_json)
        .collect();

    json!({
        "total_queue_items": snap.queue.len(),
        "matched_count": matched_count,
        "offset": offset,
        "returned": page.len(),
        "verdict_counts": snap.verdict_counts,
        "items": page,
    })
}

fn build_queue_item_dossier(snap: &AppSnapshot, queue_id: u64) -> Result<Value, String> {
    let Some(item) = snap.queue.iter().find(|q| q.id == queue_id) else {
        return Err(format!("Queue item #{} not found", queue_id));
    };
    let remote_ip = item.key.remote_ip;
    let ip_dossier = build_ip_dossier_json(snap, remote_ip);
    Ok(json!({
        "queue_item": queue_item_to_json(item),
        "remote_ip_context": ip_dossier,
    }))
}

fn endpoint_to_json(ep: &EndpointRecord, role: &str, snap: &AppSnapshot) -> Value {
    json!({
        "role": role,
        "ip": ep.ip,
        "scope": ep.scope.to_string(),
        "verdict": ep.verdict.label(),
        "risk_score": ep.risk_score,
        "user_verified": ep.user_verified,
        "is_allowlisted_ip": snap.allowlisted_ips.contains(&ep.ip),
        "is_flagged_threat_ip": snap.flagged_threat_ips.contains(&ep.ip),
        "hostnames": ep.hostnames,
        "ports_seen": ep.ports_seen,
        "protocols": ep.protocols.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
        "processes": ep.processes,
        "process_paths": ep.process_paths,
        "first_seen": ep.first_seen,
        "last_seen": ep.last_seen,
        "packets_in": ep.packets_in,
        "packets_out": ep.packets_out,
        "bytes_in": ep.bytes_in,
        "bytes_out": ep.bytes_out,
        "total_bytes": ep.total_bytes(),
        "flow_count": ep.flow_count,
        "error_count": ep.error_count,
        "ai_category": ep.ai_category,
        "ai_summary": ep.ai_summary,
    })
}

fn build_endpoints_query_json(snap: &AppSnapshot, args: &Map<String, Value>) -> Value {
    let catalog = arg_str(args, "catalog").unwrap_or("both");
    let search = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let scope_filter = arg_str(args, "scope").map(|s| s.to_ascii_lowercase());
    let verdict_filter = arg_str(args, "verdict").map(|s| s.to_ascii_lowercase());
    let min_risk = arg_u64(args, "min_risk").map(|v| v.min(100) as u8);
    let sort_by = arg_str(args, "sort_by").unwrap_or("risk");
    let limit = arg_usize(args, "limit", 50, 1, 200);
    let offset = arg_usize(args, "offset", 0, 0, 10_000);

    let mut rows: Vec<(&'static str, &EndpointRecord)> = Vec::new();
    if catalog == "origins" || catalog == "both" {
        rows.extend(snap.origins.iter().map(|e| ("origin", e)));
    }
    if catalog == "destinations" || catalog == "both" {
        rows.extend(snap.destinations.iter().map(|e| ("destination", e)));
    }

    rows.retain(|(_, ep)| {
        if let Some(mr) = min_risk {
            if ep.risk_score < mr {
                return false;
            }
        }
        if let Some(ref sc) = scope_filter {
            if !ep.scope.to_string().to_ascii_lowercase().contains(sc) {
                return false;
            }
        }
        if let Some(ref vf) = verdict_filter {
            if !verdict_matches(ep.verdict, vf) {
                return false;
            }
        }
        if let Some(ref q) = search {
            if !endpoint_matches_search(ep, q) {
                return false;
            }
        }
        true
    });

    rows.sort_by(|(_, a), (_, b)| match sort_by {
        "bytes" => b
            .total_bytes()
            .cmp(&a.total_bytes())
            .then_with(|| b.risk_score.cmp(&a.risk_score)),
        "errors" => b
            .error_count
            .cmp(&a.error_count)
            .then_with(|| b.risk_score.cmp(&a.risk_score)),
        "recent" => b
            .last_seen
            .cmp(&a.last_seen)
            .then_with(|| b.risk_score.cmp(&a.risk_score)),
        _ => b
            .risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.total_bytes().cmp(&a.total_bytes())),
    });

    let matched_count = rows.len();
    let page: Vec<Value> = rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(role, ep)| endpoint_to_json(ep, role, snap))
        .collect();

    json!({
        "catalog": catalog,
        "origins_total": snap.origins.len(),
        "destinations_total": snap.destinations.len(),
        "matched_count": matched_count,
        "offset": offset,
        "returned": page.len(),
        "endpoints": page,
    })
}

fn error_to_json(e: &NetworkError) -> Value {
    json!({
        "id": e.id,
        "timestamp": e.timestamp,
        "severity": e.severity.to_string(),
        "kind": e.kind.to_string(),
        "src_ip": e.src_ip,
        "src_port": e.src_port,
        "dst_ip": e.dst_ip,
        "dst_port": e.dst_port,
        "domain": e.domain,
        "process": e.process,
        "detail": e.detail,
    })
}

fn build_errors_query_json(snap: &AppSnapshot, args: &Map<String, Value>) -> Value {
    let kind_filter = arg_str(args, "kind").map(|s| s.to_ascii_lowercase());
    let sev_filter = arg_str(args, "severity").map(|s| s.to_ascii_lowercase());
    let search = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let unique_only = args
        .get("unique_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let limit = arg_usize(args, "limit", 50, 1, 200);
    let offset = arg_usize(args, "offset", 0, 0, 10_000);

    let mut counts_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    for (k, v) in &snap.error_counts_by_kind {
        counts_by_kind.insert(k.to_string(), *v);
    }
    let mut counts_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut pattern_counts: HashMap<(ErrorKind, String), usize> = HashMap::new();
    for e in &snap.errors {
        *counts_by_severity.entry(e.severity.to_string()).or_insert(0) += 1;
        *pattern_counts.entry((e.kind, e.detail.clone())).or_insert(0) += 1;
    }

    let mut grouped: Vec<(String, String, usize)> = pattern_counts
        .into_iter()
        .map(|((k, d), c)| (k.to_string(), d, c))
        .collect();
    grouped.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let grouped_top_patterns: Vec<Value> = grouped
        .into_iter()
        .take(20)
        .map(|(k, d, c)| json!({ "kind": k, "detail": d, "count": c }))
        .collect();

    let mut seen_unique = std::collections::HashSet::new();
    let matched: Vec<&NetworkError> = snap
        .errors
        .iter()
        .filter(|e| match kind_filter.as_deref() {
            None => true,
            Some(kf) => e.kind.to_string().to_ascii_lowercase().contains(kf),
        })
        .filter(|e| match sev_filter.as_deref() {
            None => true,
            Some(sf) => severity_matches(e.severity, sf),
        })
        .filter(|e| match search.as_deref() {
            None => true,
            Some(q) => error_matches_search(e, q),
        })
        .filter(|e| {
            if !unique_only {
                return true;
            }
            seen_unique.insert((e.kind, e.detail.clone(), e.domain.clone(), e.dst_ip))
        })
        .collect();

    let matched_count = matched.len();
    let page: Vec<Value> = matched
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(error_to_json)
        .collect();

    json!({
        "total_errors": snap.total_errors,
        "stored_errors": snap.errors.len(),
        "matched_count": matched_count,
        "offset": offset,
        "returned": page.len(),
        "counts_by_kind": counts_by_kind,
        "counts_by_severity": counts_by_severity,
        "grouped_top_patterns": grouped_top_patterns,
        "errors": page,
    })
}

fn stream_event_to_json(ev: &TrafficEvent) -> Value {
    json!({
        "id": ev.id,
        "timestamp": ev.timestamp,
        "direction": ev.direction.to_string(),
        "protocol": ev.protocol.to_string(),
        "src_ip": ev.src_ip,
        "src_port": ev.src_port,
        "dst_ip": ev.dst_ip,
        "dst_port": ev.dst_port,
        "bytes": ev.bytes,
        "packets": ev.packets,
        "tcp_flags": ev.tcp_flags,
        "tcp_state": ev.tcp_state,
        "hostname": ev.hostname,
        "process": ev.process,
        "interface_name": ev.interface_name,
        "note": ev.note,
    })
}

fn build_live_stream_query_json(snap: &AppSnapshot, args: &Map<String, Value>) -> Value {
    let search = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let proto_filter = arg_str(args, "protocol").map(|s| s.to_ascii_lowercase());
    let dir_filter = arg_str(args, "direction").map(|s| s.to_ascii_lowercase());
    let limit = arg_usize(args, "limit", 60, 1, 200);
    let offset = arg_usize(args, "offset", 0, 0, 10_000);

    let matched: Vec<&TrafficEvent> = snap
        .live_stream
        .iter()
        .filter(|ev| match proto_filter.as_deref() {
            None => true,
            Some(p) => protocol_matches(ev.protocol, p),
        })
        .filter(|ev| match dir_filter.as_deref() {
            None => true,
            Some(d) => direction_matches(ev.direction, d),
        })
        .filter(|ev| match search.as_deref() {
            None => true,
            Some(q) => stream_matches_search(ev, q),
        })
        .collect();

    let matched_count = matched.len();
    let page: Vec<Value> = matched
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(stream_event_to_json)
        .collect();

    json!({
        "total_live_stream": snap.live_stream.len(),
        "matched_count": matched_count,
        "offset": offset,
        "returned": page.len(),
        "events": page,
    })
}

fn build_activity_log_query_json(snap: &AppSnapshot, args: &Map<String, Value>) -> Value {
    let source_filter = arg_str(args, "source").map(|s| s.to_ascii_lowercase());
    let sev_filter = arg_str(args, "severity").map(|s| s.to_ascii_lowercase());
    let search = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let limit = arg_usize(args, "limit", 50, 1, 200);

    let matched: Vec<Value> = snap
        .activity_log
        .iter()
        .filter(|a| match source_filter.as_deref() {
            None => true,
            Some(sf) => a.source.to_ascii_lowercase().contains(sf),
        })
        .filter(|a| match sev_filter.as_deref() {
            None => true,
            Some(sf) => severity_matches(a.severity, sf),
        })
        .filter(|a| match search.as_deref() {
            None => true,
            Some(q) => {
                a.source.to_ascii_lowercase().contains(q)
                    || a.message.to_ascii_lowercase().contains(q)
            }
        })
        .take(limit)
        .map(|a| {
            json!({
                "timestamp": a.timestamp,
                "severity": a.severity.to_string(),
                "source": a.source,
                "message": a.message,
            })
        })
        .collect();

    json!({
        "total_entries": snap.activity_log.len(),
        "returned": matched.len(),
        "entries": matched,
    })
}

fn build_dns_cache_json(snap: &AppSnapshot, args: &Map<String, Value>) -> Value {
    let search = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let limit = arg_usize(args, "limit", 100, 1, 500);

    let mut entries: Vec<(String, Vec<String>)> = snap
        .dns_cache
        .iter()
        .filter(|(ip, hosts)| match search.as_deref() {
            None => true,
            Some(q) => {
                ip.to_string().to_ascii_lowercase().contains(q)
                    || hosts.iter().any(|h| h.to_ascii_lowercase().contains(q))
            }
        })
        .map(|(ip, hosts)| (ip.to_string(), hosts.clone()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let matched_count = entries.len();
    let page: Vec<Value> = entries
        .into_iter()
        .take(limit)
        .map(|(ip, hostnames)| json!({ "ip": ip, "hostnames": hostnames }))
        .collect();

    json!({
        "total_cached_ips": snap.dns_cache.len(),
        "matched_count": matched_count,
        "returned": page.len(),
        "dns_entries": page,
        "allowlisted_ips": snap.allowlisted_ips,
        "allowlisted_pairs": snap.allowlisted_pairs.iter().map(|(ip, p)| json!({ "ip": ip, "process": p })).collect::<Vec<_>>(),
        "flagged_threat_ips": snap.flagged_threat_ips,
    })
}

fn build_ip_dossier_json(snap: &AppSnapshot, ip: IpAddr) -> Value {
    let origin = snap
        .origins
        .iter()
        .find(|e| e.ip == ip)
        .map(|e| endpoint_to_json(e, "origin", snap));
    let destination = snap
        .destinations
        .iter()
        .find(|e| e.ip == ip)
        .map(|e| endpoint_to_json(e, "destination", snap));
    let queue_items: Vec<Value> = snap
        .queue
        .iter()
        .filter(|q| q.key.remote_ip == ip || q.origin_ip == ip || q.destination_ip == ip)
        .map(queue_item_to_json)
        .collect();
    let related_errors: Vec<Value> = snap
        .errors
        .iter()
        .filter(|e| e.src_ip == Some(ip) || e.dst_ip == Some(ip))
        .take(40)
        .map(error_to_json)
        .collect();
    let recent_stream: Vec<Value> = snap
        .live_stream
        .iter()
        .filter(|ev| ev.src_ip == ip || ev.dst_ip == ip)
        .take(40)
        .map(stream_event_to_json)
        .collect();
    let dns_hostnames = snap.dns_cache.get(&ip).cloned().unwrap_or_default();
    let allowlisted_processes: Vec<String> = snap
        .allowlisted_pairs
        .iter()
        .filter(|(p_ip, _)| *p_ip == ip)
        .map(|(_, proc_name)| proc_name.clone())
        .collect();

    json!({
        "ip": ip,
        "is_local_ip": snap.local_ips.contains(&ip),
        "is_system_dns": snap.system_dns_servers.contains(&ip),
        "is_allowlisted_ip": snap.allowlisted_ips.contains(&ip),
        "allowlisted_processes": allowlisted_processes,
        "is_flagged_threat_ip": snap.flagged_threat_ips.contains(&ip),
        "dns_cache_hostnames": dns_hostnames,
        "origin_record": origin,
        "destination_record": destination,
        "queue_items": queue_items,
        "related_errors": related_errors,
        "recent_live_stream": recent_stream,
    })
}

// ---------------------------------------------------------------------------
// Argument & Filter Helpers
// ---------------------------------------------------------------------------

fn arg_str<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn arg_u64(args: &Map<String, Value>, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_i64().and_then(|i| (i >= 0).then_some(i as u64)))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
}

fn arg_usize(
    args: &Map<String, Value>,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> usize {
    arg_u64(args, key)
        .map(|v| (v as usize).clamp(min, max))
        .unwrap_or(default)
}

fn direction_matches(dir: Direction, filter: &str) -> bool {
    match filter {
        "in" | "inbound" => dir == Direction::Inbound,
        "out" | "outbound" => dir == Direction::Outbound,
        "local" | "loc" => dir == Direction::Local,
        "unknown" | "unk" => dir == Direction::Unknown,
        _ => true,
    }
}

fn protocol_matches(proto: Protocol, filter: &str) -> bool {
    proto.to_string().to_ascii_lowercase().contains(filter)
}

fn severity_matches(sev: Severity, filter: &str) -> bool {
    match filter {
        "info" => sev == Severity::Info,
        "low" => sev == Severity::Low,
        "med" | "medium" => sev == Severity::Medium,
        "high" => sev == Severity::High,
        "crit" | "critical" => sev == Severity::Critical,
        _ => true,
    }
}

fn verdict_matches(v: TrustVerdict, filter: &str) -> bool {
    match filter {
        "threat" | "threats" => v == TrustVerdict::Threat,
        "suspicious" => v == TrustVerdict::Suspicious,
        "unverified" => v == TrustVerdict::Unverified,
        "pending" | "pending_ai" => v == TrustVerdict::PendingAi,
        "verified" | "verified_benign" => v == TrustVerdict::VerifiedBenign,
        "dismissed" => v == TrustVerdict::Dismissed,
        _ => true,
    }
}

fn queue_matches_search(item: &QueueItem, q: &str) -> bool {
    if item.origin_ip.to_string().to_ascii_lowercase().contains(q)
        || item.destination_ip.to_string().to_ascii_lowercase().contains(q)
        || item.origin_port.to_string().contains(q)
        || item.destination_port.to_string().contains(q)
        || item.protocol.to_string().to_ascii_lowercase().contains(q)
        || item.verdict.label().to_ascii_lowercase().contains(q)
        || item.id.to_string().contains(q)
    {
        return true;
    }
    if item
        .hostname
        .as_deref()
        .map(|h| h.to_ascii_lowercase().contains(q))
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(p) = &item.process {
        if p.name.to_ascii_lowercase().contains(q)
            || p.exe_path
                .as_deref()
                .map(|ep| ep.to_ascii_lowercase().contains(q))
                .unwrap_or(false)
        {
            return true;
        }
    }
    if item
        .user_note
        .as_deref()
        .map(|n| n.to_ascii_lowercase().contains(q))
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(ai) = &item.ai_assessment {
        if ai.category.to_ascii_lowercase().contains(q)
            || ai.summary.to_ascii_lowercase().contains(q)
        {
            return true;
        }
    }
    item.heuristic_reasons
        .iter()
        .any(|r| r.to_ascii_lowercase().contains(q))
}

fn endpoint_matches_search(ep: &EndpointRecord, q: &str) -> bool {
    ep.ip.to_string().to_ascii_lowercase().contains(q)
        || ep.scope.to_string().to_ascii_lowercase().contains(q)
        || ep.verdict.label().to_ascii_lowercase().contains(q)
        || ep.hostnames.iter().any(|h| h.to_ascii_lowercase().contains(q))
        || ep.processes.iter().any(|p| p.to_ascii_lowercase().contains(q))
        || ep.process_paths.iter().any(|p| p.to_ascii_lowercase().contains(q))
        || ep.ports_seen.iter().any(|p| p.to_string().contains(q))
        || ep
            .ai_summary
            .as_deref()
            .map(|s| s.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
}

fn error_matches_search(err: &NetworkError, q: &str) -> bool {
    err.kind.to_string().to_ascii_lowercase().contains(q)
        || err.severity.to_string().to_ascii_lowercase().contains(q)
        || err.detail.to_ascii_lowercase().contains(q)
        || err
            .src_ip
            .map(|ip| ip.to_string().to_ascii_lowercase().contains(q))
            .unwrap_or(false)
        || err
            .dst_ip
            .map(|ip| ip.to_string().to_ascii_lowercase().contains(q))
            .unwrap_or(false)
        || err
            .domain
            .as_deref()
            .map(|d| d.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
        || err
            .process
            .as_ref()
            .map(|p| p.name.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
}

fn stream_matches_search(ev: &TrafficEvent, q: &str) -> bool {
    ev.src_ip.to_string().to_ascii_lowercase().contains(q)
        || ev.dst_ip.to_string().to_ascii_lowercase().contains(q)
        || ev.src_port.to_string().contains(q)
        || ev.dst_port.to_string().contains(q)
        || ev.protocol.to_string().to_ascii_lowercase().contains(q)
        || ev.direction.to_string().to_ascii_lowercase().contains(q)
        || ev
            .hostname
            .as_deref()
            .map(|h| h.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
        || ev
            .process
            .as_ref()
            .map(|p| {
                p.name.to_ascii_lowercase().contains(q)
                    || p.exe_path
                        .as_deref()
                        .map(|ep| ep.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
            })
            .unwrap_or(false)
        || ev
            .tcp_flags
            .as_deref()
            .map(|f| f.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
        || ev
            .tcp_state
            .as_deref()
            .map(|s| s.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
        || ev
            .note
            .as_deref()
            .map(|n| n.to_ascii_lowercase().contains(q))
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::TrafficCatalog;
    use crate::config::AppConfig;
    use crate::types::{CaptureEvent, CaptureMode, ProcessInfo};
    use std::net::Ipv4Addr;

    fn build_live_test_catalog() -> (TrafficCatalog, std::path::PathBuf) {
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let root = std::env::temp_dir().join(format!("netwatch-mcp-test-{}", nanos));
        let mut cfg = AppConfig::default();
        cfg.no_ai = true;
        cfg.data_dir = root.join("data");
        cfg.export_dir = root.join("exports");

        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let mut catalog = TrafficCatalog::new(
            &cfg,
            true,
            CaptureMode::DemoSimulation,
            vec![local_ip],
        );

        let ext_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let ev = TrafficEvent {
            id: 5001,
            timestamp: Utc::now(),
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            src_ip: local_ip,
            src_port: 55100,
            dst_ip: ext_ip,
            dst_port: 4444,
            bytes: 12_345,
            packets: 14,
            tcp_flags: Some("SYN".to_string()),
            tcp_state: Some("SYN_SENT".to_string()),
            hostname: Some("suspect-beacon.invalid".to_string()),
            process: Some(ProcessInfo {
                pid: 4242,
                name: "probe_test.exe".to_string(),
                exe_path: Some("C:\\Temp\\probe_test.exe".to_string()),
            }),
            interface_name: Some("Wi-Fi".to_string()),
            note: Some("Suspicious outbound beacon".to_string()),
        };
        catalog.ingest_capture_event(CaptureEvent::Traffic(ev), None);
        catalog.ingest_capture_event(
            CaptureEvent::DnsMapping {
                ip: ext_ip,
                domain: "suspect-beacon.invalid".to_string(),
            },
            None,
        );
        catalog.ingest_capture_event(
            CaptureEvent::Error(NetworkError {
                id: 6001,
                timestamp: Utc::now(),
                severity: Severity::High,
                kind: ErrorKind::TcpReset,
                src_ip: Some(ext_ip),
                src_port: Some(4444),
                dst_ip: Some(local_ip),
                dst_port: Some(55100),
                domain: Some("suspect-beacon.invalid".to_string()),
                process: None,
                detail: "Peer reset connection on port 4444".to_string(),
            }),
            None,
        );
        (catalog, root)
    }

    async fn wait_for_mcp_listening(handle: &mut McpServerHandle) -> McpStatus {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let st = handle.current_status();
            if st.state == McpServerState::Listening {
                return st;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "MCP server did not enter Listening state: {:?}",
                st
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                handle.status_rx.changed(),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn mcp_streamable_http_all_telemetry_security_and_reversible_markings() {
        let (catalog, root) = build_live_test_catalog();
        let initial_snap = catalog.snapshot();
        let queue_id = initial_snap.queue[0].id;
        let target_ip = initial_snap.queue[0].key.remote_ip;

        let snap_handle = new_snapshot_handle(initial_snap);
        let mut mcp = start_mcp_server_explicit(
            true,
            0,
            Some("secret-nw-token".to_string()),
            true,
            false,
            Arc::clone(&snap_handle),
        );
        let status = wait_for_mcp_listening(&mut mcp).await;
        let mcp_url = status.endpoint_url.clone();
        let health_url = mcp_url.replace("/mcp", "/health");

        // Spawn live catalog command pump (mirrors main.rs event loop)
        let (_, dummy_rx) = mpsc::channel(1);
        let mut cmd_rx = std::mem::replace(&mut mcp.cmd_rx, dummy_rx);
        let snap_for_loop = Arc::clone(&snap_handle);
        let cat_task = tokio::spawn(async move {
            let mut cat = catalog;
            while let Some(cmd) = cmd_rx.recv().await {
                let res = match cmd.mutation {
                    McpMutation::MarkQueueItem {
                        queue_id,
                        action,
                        note,
                    } => cat
                        .mcp_mark_queue_item(queue_id, &action, note, None)
                        .map(|(msg, updated)| {
                            json!({
                                "ok": true,
                                "message": msg,
                                "verdict": updated.verdict.label(),
                                "risk_score": updated.risk_score,
                                "reversible": updated.has_user_marking(),
                            })
                        }),
                    McpMutation::MarkEndpointIp { ip, action, note } => cat
                        .mcp_mark_endpoint_ip(ip, &action, note)
                        .map(|msg| json!({ "ok": true, "ip": ip, "message": msg })),
                    McpMutation::PromoteStreamEvent { event_id } => cat
                        .mcp_promote_stream_event(event_id, None)
                        .map(|msg| json!({ "ok": true, "event_id": event_id, "message": msg })),
                };
                publish_snapshot(&snap_for_loop, Arc::new(cat.snapshot()));
                let _ = cmd.reply.send(res);
            }
        });

        let client = reqwest::Client::new();

        // 1. /health returns ok without auth
        let h_resp = client.get(&health_url).send().await.unwrap();
        assert_eq!(h_resp.status(), 200);
        let h_json: Value = h_resp.json().await.unwrap();
        assert_eq!(h_json["status"], "ok");
        assert_eq!(h_json["auth_required"], true);

        // 2. Foreign Origin is rejected with 403 (DNS-rebinding guard)
        let evil_resp = client
            .post(&mcp_url)
            .header("Origin", "https://evil.example.com")
            .header("Authorization", "Bearer secret-nw-token")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(evil_resp.status(), 403);

        // 3. Missing Bearer token rejected with 401
        let unauth_resp = client
            .post(&mcp_url)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), 401);

        // 4. initialize negotiates protocol & sets Mcp-Session-Id
        let init_resp = client
            .post(&mcp_url)
            .bearer_auth("secret-nw-token")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "clientInfo": { "name": "test-harness", "version": "1.0" },
                    "capabilities": {}
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), 200);
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("expected Mcp-Session-Id header")
            .to_string();
        let init_json: Value = init_resp.json().await.unwrap();
        assert_eq!(init_json["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(init_json["result"]["serverInfo"]["name"], MCP_SERVER_NAME);

        // 5. Notification returns 202 Accepted with empty body
        let notif_resp = client
            .post(&mcp_url)
            .bearer_auth("secret-nw-token")
            .header("Mcp-Session-Id", &sid)
            .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .send()
            .await
            .unwrap();
        assert_eq!(notif_resp.status(), 202);

        // 6. tools/list contains full telemetry + reversible triage tools, ZERO file/shell tools
        let tools_json: Value = client
            .post(&mcp_url)
            .bearer_auth("secret-nw-token")
            .header("Mcp-Session-Id", &sid)
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tool_names: Vec<&str> = tools_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "get_overview",
            "query_threat_queue",
            "get_queue_item",
            "query_endpoints",
            "query_errors",
            "query_live_stream",
            "query_activity_log",
            "query_dns_cache",
            "inspect_ip",
            "mark_queue_item",
            "mark_endpoint_ip",
            "promote_stream_event",
        ] {
            assert!(tool_names.contains(&expected), "missing MCP tool {}", expected);
        }
        assert!(!tool_names.iter().any(|n| n.contains("file") || n.contains("shell") || n.contains("exec")));

        // 7. Call telemetry read tools & verify real captured data points
        for (req_id, tool_name, args) in [
            (10, "get_overview", json!({})),
            (11, "query_threat_queue", json!({"verdict": "all"})),
            (12, "get_queue_item", json!({"queue_id": queue_id})),
            (13, "query_endpoints", json!({"catalog": "both"})),
            (14, "query_errors", json!({"unique_only": true})),
            (15, "query_live_stream", json!({"search": "probe_test"})),
            (16, "query_activity_log", json!({})),
            (17, "query_dns_cache", json!({"search": "suspect-beacon"})),
            (18, "inspect_ip", json!({"ip": target_ip.to_string()})),
        ] {
            let res: Value = client
                .post(&mcp_url)
                .bearer_auth("secret-nw-token")
                .header("Mcp-Session-Id", &sid)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": { "name": tool_name, "arguments": args }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(res["result"]["isError"], false, "tool {} returned error: {:?}", tool_name, res);
            assert!(res["result"]["structuredContent"].is_object());
        }

        // 8. Resources & prompts round-trip
        let res_read: Value = client
            .post(&mcp_url)
            .bearer_auth("secret-nw-token")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "resources/read",
                "params": { "uri": "netwatch://dns-cache" }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dns_text = res_read["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(dns_text.contains("suspect-beacon.invalid"));

        let prompt_res: Value = client
            .post(&mcp_url)
            .bearer_auth("secret-nw-token")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "prompts/get",
                "params": { "name": "investigate_ip", "arguments": { "ip": target_ip.to_string() } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(prompt_res["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains(&target_ip.to_string()));

        // 9. Reversible live triage mutations via MCP: flag -> dismiss -> restore -> verify -> revert!
        let call_mark = |req_id: u64, action: &str, note: &str| {
            let c = client.clone();
            let u = mcp_url.clone();
            let a = action.to_string();
            let n = note.to_string();
            async move {
                c.post(&u)
                    .bearer_auth("secret-nw-token")
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {
                            "name": "mark_queue_item",
                            "arguments": { "queue_id": queue_id, "action": a, "note": n }
                        }
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };

        let r_flag = call_mark(30, "flag_threat", "Flagged by external harness").await;
        assert_eq!(r_flag["result"]["structuredContent"]["verdict"], "THREAT");

        let r_dism = call_mark(31, "dismiss", "Temporarily dismissed during test").await;
        assert_eq!(r_dism["result"]["structuredContent"]["verdict"], "DISMISSED");

        let r_rest = call_mark(32, "restore", "Restored threat").await;
        assert_eq!(r_rest["result"]["structuredContent"]["verdict"], "THREAT");

        let r_ver = call_mark(33, "verify", "Verified signed binary in harness").await;
        assert_eq!(r_ver["result"]["structuredContent"]["verdict"], "VERIFIED");

        let r_rev = call_mark(34, "revert", "Reverted back to original").await;
        assert_eq!(r_rev["result"]["isError"], false);
        assert_ne!(r_rev["result"]["structuredContent"]["verdict"], "VERIFIED");

        // 10. Read-only MCP server omits mutation tools and rejects direct mark_queue_item calls
        let mut ro_mcp = start_mcp_server_explicit(
            true,
            0,
            None,
            false,
            false,
            Arc::clone(&snap_handle),
        );
        let ro_status = wait_for_mcp_listening(&mut ro_mcp).await;
        let ro_tools: Value = client
            .post(&ro_status.endpoint_url)
            .json(&json!({"jsonrpc":"2.0","id":40,"method":"tools/list"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ro_names: Vec<&str> = ro_tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(!ro_names.contains(&"mark_queue_item"));
        assert!(!ro_names.contains(&"mark_endpoint_ip"));

        let ro_denied: Value = client
            .post(&ro_status.endpoint_url)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": { "name": "mark_queue_item", "arguments": { "queue_id": queue_id, "action": "verify" } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ro_denied["result"]["isError"], true);

        ro_mcp.shutdown();
        drop(mcp);
        let _ = cat_task.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn mcp_legacy_sse_transport_round_trip() {
        let (catalog, root) = build_live_test_catalog();
        let snap_handle = new_snapshot_handle(catalog.snapshot());
        let mut mcp = start_mcp_server_explicit(
            true,
            0,
            None,
            false,
            false,
            Arc::clone(&snap_handle),
        );
        let status = wait_for_mcp_listening(&mut mcp).await;
        let addr = status
            .sse_url
            .trim_start_matches("http://")
            .trim_end_matches("/sse")
            .to_string();

        // Connect raw TCP to GET /sse and parse `event: endpoint` + `event: message`
        let mut stream = TcpStream::connect(&addr).await.unwrap();
        stream
            .write_all(
                format!(
                    "GET /sse HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\n\r\n",
                    addr
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let mut reader = BufReader::new(stream);
        let mut endpoint_path = String::new();
        let mut line = String::new();
        for _ in 0..30 {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            if let Some(rest) = line.strip_prefix("data: ") {
                if rest.trim().starts_with("/messages?sessionId=") {
                    endpoint_path = rest.trim().to_string();
                    break;
                }
            }
        }
        assert!(
            endpoint_path.starts_with("/messages?sessionId="),
            "expected SSE endpoint event, got '{}'",
            endpoint_path
        );

        let post_url = format!("http://{}{}", addr, endpoint_path);
        let client = reqwest::Client::new();
        let post_resp = client
            .post(&post_url)
            .json(&json!({"jsonrpc":"2.0","id":99,"method":"ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(post_resp.status(), 202);

        let mut received_msg = String::new();
        for _ in 0..20 {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            if let Some(rest) = line.strip_prefix("data: ") {
                if rest.contains("\"id\":99") {
                    received_msg = rest.trim().to_string();
                    break;
                }
            }
        }
        assert!(
            received_msg.contains("\"id\":99") && received_msg.contains("\"result\":{}"),
            "expected ping response over SSE stream, got '{}'",
            received_msg
        );

        mcp.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }
}
