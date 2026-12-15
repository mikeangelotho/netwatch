use crate::ai::heuristics::classify_ip_scope;
use crate::types::{
    AppSnapshot, Direction, EndpointRecord, ErrorKind, IpScope, NetworkError, Protocol, QueueItem,
    Severity, TrustVerdict,
};
use chrono::Utc;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const MAX_TOOL_OUTPUT_CHARS: usize = 3600;
const MAX_WEB_SEARCH_OUTPUT_CHARS: usize = 3200;
const MAX_IP_CACHE_ENTRIES: usize = 512;
const IP_INTEL_TIMEOUT_SECS: u64 = 6;
const WEB_SEARCH_TIMEOUT_SECS: u64 = 8;
const NETWATCH_USER_AGENT: &str = "NetWatch-AI/0.1 (Windows Network Monitor)";
const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Return the OpenAI-compatible function tool definitions for interactive AI chat.
/// When `web_search_enabled` is false, external network tools (`lookup_ip_intel`, `web_search`)
/// are omitted completely.
pub fn chat_tool_definitions(web_search_enabled: bool) -> Value {
    let mut tools = vec![
        json!({
            "type": "function",
            "function": {
                "name": "get_overview",
                "description": "Get full live dashboard and system state: capture mode, admin status, uptime, local IPs, all network interfaces (throughput, packets/s, errors, discards), total bytes/packets, 60s RX/TX sparkline stats, protocol counts, verdict counts, catalog counts, and AI status.",
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "query_errors",
                "description": "Query all recorded network errors in the Errors queue (up to 1000 records). Always returns total_errors, matched_count, counts_by_kind, counts_by_severity, grouped_top_patterns (top deduplicated kind+detail patterns so repeated MIB errors never hide ICMP/DNS/TCP/HTTP errors), and detailed matching error rows.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "description": "Optional error kind filter, e.g. 'DNS NXDOMAIN', 'ICMP Unreach', 'TCP RST', 'MIB Error', 'HTTP 4xx', 'HTTP 5xx', 'Port Scan', or substring like 'icmp', 'dns', 'tcp', 'mib'."
                        },
                        "severity": {
                            "type": "string",
                            "description": "Optional severity filter: 'info', 'low', 'medium', 'high', or 'critical'."
                        },
                        "search": {
                            "type": "string",
                            "description": "Optional case-insensitive substring search across IP, port, domain, process, kind, and error detail."
                        },
                        "unique_only": {
                            "type": "boolean",
                            "description": "If true, deduplicate returned error rows by (kind, detail pattern, domain, dst_ip)."
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max error rows to return (default 25, max 60)."
                        },
                        "offset": {
                            "type": "integer",
                            "description": "Pagination offset into matching rows (default 0)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "query_threat_queue",
                "description": "Query all items in the Threat Triage Queue with full heuristic reasons, AI assessments, process paths, traffic volumes, and related error counts.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "verdict": {
                            "type": "string",
                            "description": "Optional verdict filter: 'threat', 'suspicious', 'unverified', 'pending_ai', 'verified', 'dismissed', or 'active' (all non-dismissed)."
                        },
                        "search": {
                            "type": "string",
                            "description": "Optional case-insensitive search across IP, hostname, process name/path, protocol, heuristic reasons, or AI assessment."
                        },
                        "min_risk": {
                            "type": "integer",
                            "description": "Optional minimum risk_score (0-100)."
                        },
                        "direction": {
                            "type": "string",
                            "description": "Optional direction filter: 'inbound', 'outbound', 'local', or 'unknown'."
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max queue items to return (default 25, max 60)."
                        },
                        "offset": {
                            "type": "integer",
                            "description": "Pagination offset (default 0)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "query_endpoints",
                "description": "Query all catalogued Origin and/or Destination endpoints with hostnames, ports, protocols, processes, traffic bytes/packets, error counts, risk scores, and AI verdicts.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "catalog": {
                            "type": "string",
                            "enum": ["origins", "destinations", "both"],
                            "description": "Which catalog to query (default 'destinations')."
                        },
                        "search": {
                            "type": "string",
                            "description": "Optional case-insensitive search across IP, hostnames, ports, protocols, processes, paths, or AI summary."
                        },
                        "scope": {
                            "type": "string",
                            "description": "Optional IP scope filter: 'public', 'lan', 'loopback', 'linklocal', 'multicast', or 'vpn'."
                        },
                        "verdict": {
                            "type": "string",
                            "description": "Optional verdict filter: 'threat', 'suspicious', 'unverified', 'pending_ai', 'verified', or 'dismissed'."
                        },
                        "sort_by": {
                            "type": "string",
                            "enum": ["risk", "bytes", "errors", "recent"],
                            "description": "Sort order (default 'risk')."
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max endpoints to return (default 25, max 60)."
                        },
                        "offset": {
                            "type": "integer",
                            "description": "Pagination offset (default 0)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "query_live_stream",
                "description": "Query recent packet/socket events in the Live Traffic Stream (up to 500 recent events) with TCP flags, states, ports, hostnames, processes, and notes.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "search": {
                            "type": "string",
                            "description": "Optional case-insensitive search across src/dst IP:port, hostname, process, interface, TCP flags/state, or note."
                        },
                        "protocol": {
                            "type": "string",
                            "description": "Optional protocol filter: 'tcp', 'udp', 'dns', 'tls', 'http', 'icmp'."
                        },
                        "direction": {
                            "type": "string",
                            "description": "Optional direction filter: 'inbound', 'outbound', 'local', or 'unknown'."
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max events to return (default 30, max 80)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "query_activity_log",
                "description": "Query the system/AI/capture/user Activity & Audit Log entries.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "search": {
                            "type": "string",
                            "description": "Optional case-insensitive search across source and message."
                        },
                        "severity": {
                            "type": "string",
                            "description": "Optional severity filter: 'info', 'low', 'medium', 'high', or 'critical'."
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max entries to return (default 30, max 80)."
                        }
                    },
                    "additionalProperties": false
                }
            }
        }),
    ];

    if web_search_enabled {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "lookup_ip_intel",
                "description": "Look up live ownership, RDAP network/organization, ASN, ISP, geolocation, reverse DNS, and hosting/proxy flags for a public IPv4 or IPv6 address. Private/local IPs are answered locally without any external request.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ip": {
                            "type": "string",
                            "description": "The IPv4 or IPv6 address to investigate, e.g. '1.1.1.1' or '142.250.190.78'."
                        }
                    },
                    "required": ["ip"],
                    "additionalProperties": false
                }
            }
        }));
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "web_search",
                "description": "Run a live web search to look up unknown Windows processes, ports, protocols, domains, error codes, CVEs, or security context.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Concise web search query."
                        },
                        "max_results": {
                            "type": "integer",
                            "description": "Maximum number of results to return (default 5, max 8)."
                        }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            }
        }));
    }

    Value::Array(tools)
}

/// Dispatch and execute an OpenAI tool call, returning compact UTF-8 JSON guaranteed to be
/// <= 3600 characters without ever panicking.
pub async fn execute_tool_call(
    name: &str,
    args_json: &str,
    snapshot: Option<&AppSnapshot>,
    http_client: &reqwest::Client,
    web_search_enabled: bool,
    ip_cache: &Arc<Mutex<HashMap<String, String>>>,
) -> String {
    let args = match parse_tool_args(args_json) {
        Ok(map) => map,
        Err(err_msg) => {
            return truncate_tool_output(
                json!({ "error": err_msg }).to_string(),
                MAX_TOOL_OUTPUT_CHARS,
            );
        }
    };

    let raw_output = match name.trim() {
        "get_overview" => match snapshot {
            Some(snap) => tool_get_overview(snap),
            None => no_snapshot_error(),
        },
        "query_errors" => match snapshot {
            Some(snap) => tool_query_errors(snap, &args),
            None => no_snapshot_error(),
        },
        "query_threat_queue" => match snapshot {
            Some(snap) => tool_query_threat_queue(snap, &args),
            None => no_snapshot_error(),
        },
        "query_endpoints" => match snapshot {
            Some(snap) => tool_query_endpoints(snap, &args),
            None => no_snapshot_error(),
        },
        "query_live_stream" => match snapshot {
            Some(snap) => tool_query_live_stream(snap, &args),
            None => no_snapshot_error(),
        },
        "query_activity_log" => match snapshot {
            Some(snap) => tool_query_activity_log(snap, &args),
            None => no_snapshot_error(),
        },
        "lookup_ip_intel" => {
            if !web_search_enabled {
                json!({ "error": "External IP lookup is disabled (--no-web-search)." }).to_string()
            } else {
                tool_lookup_ip_intel(&args, http_client, ip_cache).await
            }
        }
        "web_search" => {
            if !web_search_enabled {
                json!({ "error": "Web search is disabled (--no-web-search)." }).to_string()
            } else {
                tool_web_search(&args, http_client).await
            }
        }
        other => json!({ "error": format!("Unknown tool '{}'", other) }).to_string(),
    };

    truncate_tool_output(raw_output, MAX_TOOL_OUTPUT_CHARS)
}

fn no_snapshot_error() -> String {
    json!({ "error": "No live telemetry snapshot is currently available." }).to_string()
}

fn parse_tool_args(args_json: &str) -> Result<Map<String, Value>, String> {
    let trimmed = args_json.trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON arguments: {}", e))?;
    match parsed {
        Value::Object(map) => Ok(map),
        Value::Null => Ok(Map::new()),
        _ => Err("Invalid JSON arguments: expected a JSON object".to_string()),
    }
}

fn arg_str<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn arg_usize(args: &Map<String, Value>, key: &str, default: usize, min: usize, max: usize) -> usize {
    let raw = args.get(key).and_then(|v| {
        v.as_u64()
            .map(|n| n as usize)
            .or_else(|| v.as_i64().and_then(|n| (n >= 0).then_some(n as usize)))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<usize>().ok()))
    });
    raw.unwrap_or(default).clamp(min, max)
}

fn arg_u8_opt(args: &Map<String, Value>, key: &str) -> Option<u8> {
    args.get(key).and_then(|v| {
        v.as_u64()
            .map(|n| n.min(255) as u8)
            .or_else(|| v.as_i64().and_then(|n| (n >= 0).then_some(n.min(255) as u8)))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u8>().ok()))
    })
}

fn arg_bool(args: &Map<String, Value>, key: &str, default: bool) -> bool {
    args.get(key)
        .and_then(|v| {
            v.as_bool().or_else(|| {
                v.as_str().and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => Some(true),
                    "false" | "0" | "no" => Some(false),
                    _ => None,
                })
            })
        })
        .unwrap_or(default)
}

// ============================================================================
// Tool 1: get_overview
// ============================================================================

fn tool_get_overview(snap: &AppSnapshot) -> String {
    let uptime_seconds = (Utc::now() - snap.started_at).num_seconds().max(0);

    let interfaces: Vec<Value> = snap
        .interfaces
        .iter()
        .map(|m| {
            json!({
                "name": m.name,
                "local_ips": m.local_ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                "rx_kbps": round1(m.rx_bytes_per_sec as f64 / 1024.0),
                "tx_kbps": round1(m.tx_bytes_per_sec as f64 / 1024.0),
                "rx_pps": m.rx_packets_per_sec,
                "tx_pps": m.tx_packets_per_sec,
                "in_errors": m.in_errors,
                "out_errors": m.out_errors,
                "in_discards": m.in_discards,
                "out_discards": m.out_discards,
            })
        })
        .collect();

    let rx_stats = sparkline_stats(&snap.rx_history_kbps);
    let tx_stats = sparkline_stats(&snap.tx_history_kbps);

    let mut proto_pairs: Vec<(String, u64)> = snap
        .protocol_counts
        .iter()
        .map(|(p, &c)| (p.to_string(), c))
        .collect();
    proto_pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut protocol_counts = Map::new();
    for (k, v) in proto_pairs {
        protocol_counts.insert(k, json!(v));
    }

    let counts_by_kind = compute_error_counts_by_kind(snap);

    let overview = json!({
        "capture_mode": snap.capture_mode.to_string(),
        "capture_mode_reason": snap.capture_mode_reason,
        "is_admin": snap.is_admin,
        "started_at": snap.started_at.to_rfc3339(),
        "uptime_seconds": uptime_seconds,
        "local_ips": snap.local_ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
        "interfaces": interfaces,
        "totals": {
            "bytes_in": snap.total_bytes_in,
            "bytes_out": snap.total_bytes_out,
            "packets_in": snap.total_packets_in,
            "packets_out": snap.total_packets_out,
            "total_errors": snap.total_errors.max(snap.errors.len() as u64),
        },
        "sparkline_60s": {
            "rx": rx_stats,
            "tx": tx_stats,
        },
        "protocol_counts": Value::Object(protocol_counts),
        "error_counts_by_kind": counts_by_kind,
        "verdict_counts": {
            "verified": snap.verdict_counts.verified,
            "pending_ai": snap.verdict_counts.pending_ai,
            "unverified": snap.verdict_counts.unverified,
            "suspicious": snap.verdict_counts.suspicious,
            "threat": snap.verdict_counts.threat,
            "dismissed": snap.verdict_counts.dismissed,
        },
        "counts": {
            "origins": snap.origins.len(),
            "destinations": snap.destinations.len(),
            "errors": snap.errors.len(),
            "queue": snap.queue.len(),
            "live_stream": snap.live_stream.len(),
            "activity_log": snap.activity_log.len(),
        },
        "ai_status": {
            "state": snap.ai_status.state.to_string(),
            "model_name": snap.ai_status.model_name,
            "backend_label": snap.ai_status.backend_label,
            "endpoint_url": snap.ai_status.endpoint_url,
            "total_assessments": snap.ai_status.total_assessments,
            "avg_latency_ms": snap.ai_status.avg_latency_ms,
            "pending_requests": snap.ai_status.pending_requests,
            "last_error": snap.ai_status.last_error,
        },
    });

    overview.to_string()
}

fn sparkline_stats(samples: &[u64]) -> Value {
    if samples.is_empty() {
        return json!({
            "current_kbps": 0,
            "avg_kbps": 0.0,
            "peak_kbps": 0,
        });
    }
    let current = *samples.last().unwrap_or(&0);
    let peak = samples.iter().copied().max().unwrap_or(0);
    let sum: u128 = samples.iter().map(|&v| v as u128).sum();
    let avg = round1(sum as f64 / samples.len() as f64);
    json!({
        "current_kbps": current,
        "avg_kbps": avg,
        "peak_kbps": peak,
    })
}

// ============================================================================
// Tool 2: query_errors
// ============================================================================

fn tool_query_errors(snap: &AppSnapshot, args: &Map<String, Value>) -> String {
    let kind_filter = arg_str(args, "kind");
    let severity_filter = arg_str(args, "severity");
    let search_filter = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let unique_only = arg_bool(args, "unique_only", false);
    let limit = arg_usize(args, "limit", 25, 1, 60);
    let offset = arg_usize(args, "offset", 0, 0, 100_000);

    let counts_by_kind = compute_error_counts_by_kind(snap);
    let counts_by_severity = compute_error_counts_by_severity(&snap.errors);

    let matched: Vec<&NetworkError> = snap
        .errors
        .iter()
        .filter(|err| {
            if let Some(kf) = kind_filter {
                if !matches_error_kind(err.kind, kf) {
                    return false;
                }
            }
            if let Some(sf) = severity_filter {
                if !matches_severity(err.severity, sf) {
                    return false;
                }
            }
            if let Some(ref q) = search_filter {
                if !error_matches_search(err, q) {
                    return false;
                }
            }
            true
        })
        .collect();

    let matched_count = matched.len();
    let grouped_top_patterns = build_grouped_error_patterns(&matched, 12);

    let mut filtered_rows: Vec<&NetworkError> = if unique_only {
        let mut seen: HashSet<(ErrorKind, String, Option<String>, Option<IpAddr>)> = HashSet::new();
        matched
            .into_iter()
            .filter(|err| {
                let key = (
                    err.kind,
                    normalize_detail_prefix(&err.detail, 48),
                    err.domain.clone(),
                    err.dst_ip,
                );
                seen.insert(key)
            })
            .collect()
    } else {
        matched
    };

    // Prioritize showing diverse kinds if unfiltered & not unique_only?
    // Respect exact offset/limit order on `filtered_rows` (newest first, as stored in snapshot.errors),
    // since `grouped_top_patterns` & `counts_by_kind` ALWAYS surface every distinct kind right at the top.
    let total_after_dedup = filtered_rows.len();
    if offset >= filtered_rows.len() {
        filtered_rows.clear();
    } else {
        filtered_rows = filtered_rows.into_iter().skip(offset).take(limit).collect();
    }

    let row_values: Vec<Value> = filtered_rows
        .into_iter()
        .map(|err| {
            let src = err.src_ip.map(|ip| format_endpoint_opt(ip, err.src_port));
            let dst = err.dst_ip.map(|ip| format_endpoint_opt(ip, err.dst_port));
            let proc_str = err.process.as_ref().map(|p| p.name.clone());
            json!({
                "id": err.id,
                "timestamp": err.timestamp.to_rfc3339(),
                "severity": err.severity.to_string(),
                "kind": err.kind.to_string(),
                "src": src,
                "dst": dst,
                "domain": err.domain,
                "process": proc_str,
                "detail": truncate_chars(&err.detail, 180),
            })
        })
        .collect();

    let mut base = Map::new();
    base.insert(
        "total_errors".to_string(),
        json!(snap.total_errors.max(snap.errors.len() as u64)),
    );
    base.insert("stored_errors".to_string(), json!(snap.errors.len()));
    base.insert("matched_count".to_string(), json!(matched_count));
    if unique_only {
        base.insert("unique_matched_count".to_string(), json!(total_after_dedup));
    }
    base.insert("counts_by_kind".to_string(), counts_by_kind);
    base.insert("counts_by_severity".to_string(), counts_by_severity);
    base.insert(
        "grouped_top_patterns".to_string(),
        Value::Array(grouped_top_patterns),
    );

    pack_bounded_array_json(base, "errors", row_values, MAX_TOOL_OUTPUT_CHARS)
}

fn compute_error_counts_by_kind(snap: &AppSnapshot) -> Value {
    let mut map: HashMap<ErrorKind, u64> = snap.error_counts_by_kind.clone();
    let mut from_vec: HashMap<ErrorKind, u64> = HashMap::new();
    for err in &snap.errors {
        *from_vec.entry(err.kind).or_insert(0) += 1;
    }
    for (k, v) in from_vec {
        let entry = map.entry(k).or_insert(0);
        if *entry < v {
            *entry = v;
        }
    }

    let mut pairs: Vec<(String, u64)> = map
        .into_iter()
        .filter(|&(_, v)| v > 0)
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut obj = Map::new();
    for (k, v) in pairs {
        obj.insert(k, json!(v));
    }
    Value::Object(obj)
}

fn compute_error_counts_by_severity(errors: &[NetworkError]) -> Value {
    let mut counts: BTreeMap<Severity, u64> = BTreeMap::new();
    for err in errors {
        *counts.entry(err.severity).or_insert(0) += 1;
    }
    let mut obj = Map::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        if let Some(&c) = counts.get(&sev) {
            obj.insert(sev.to_string(), json!(c));
        }
    }
    Value::Object(obj)
}

fn build_grouped_error_patterns(errors: &[&NetworkError], max_patterns: usize) -> Vec<Value> {
    struct PatternAcc {
        kind: ErrorKind,
        detail_prefix: String,
        count: u64,
        max_severity: Severity,
    }

    let mut map: HashMap<(ErrorKind, String), PatternAcc> = HashMap::new();
    for err in errors {
        let prefix = normalize_detail_prefix(&err.detail, 56);
        let entry = map.entry((err.kind, prefix.clone())).or_insert(PatternAcc {
            kind: err.kind,
            detail_prefix: prefix,
            count: 0,
            max_severity: err.severity,
        });
        entry.count += 1;
        if err.severity > entry.max_severity {
            entry.max_severity = err.severity;
        }
    }

    let mut all: Vec<PatternAcc> = map.into_values().collect();
    all.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.max_severity.cmp(&a.max_severity))
            .then_with(|| a.kind.to_string().cmp(&b.kind.to_string()))
            .then_with(|| a.detail_prefix.cmp(&b.detail_prefix))
    });

    // Two-pass selection: guarantee at least 1 top pattern for EVERY distinct ErrorKind present
    // so repeated MIB errors never drown out ICMP/DNS/TCP/HTTP errors, then fill up to `max_patterns`.
    let mut selected_indices: Vec<usize> = Vec::with_capacity(max_patterns);
    let mut seen_kinds: HashSet<ErrorKind> = HashSet::new();
    let mut picked: Vec<bool> = vec![false; all.len()];

    for (idx, item) in all.iter().enumerate() {
        if selected_indices.len() >= max_patterns {
            break;
        }
        if seen_kinds.insert(item.kind) {
            selected_indices.push(idx);
            picked[idx] = true;
        }
    }

    for (idx, _) in all.iter().enumerate() {
        if selected_indices.len() >= max_patterns {
            break;
        }
        if !picked[idx] {
            selected_indices.push(idx);
            picked[idx] = true;
        }
    }

    selected_indices.sort_by(|&a, &b| {
        all[b]
            .count
            .cmp(&all[a].count)
            .then_with(|| all[b].max_severity.cmp(&all[a].max_severity))
            .then_with(|| all[a].kind.to_string().cmp(&all[b].kind.to_string()))
    });

    selected_indices
        .into_iter()
        .map(|idx| {
            let p = &all[idx];
            json!({
                "kind": p.kind.to_string(),
                "detail_prefix": p.detail_prefix,
                "count": p.count,
                "severity": p.max_severity.to_string(),
            })
        })
        .collect()
}

fn normalize_detail_prefix(detail: &str, max_chars: usize) -> String {
    let collapsed = collapse_whitespace(detail);
    truncate_chars(&collapsed, max_chars)
}

fn error_matches_search(err: &NetworkError, q_lower: &str) -> bool {
    if err.kind.to_string().to_ascii_lowercase().contains(q_lower)
        || err.severity.to_string().to_ascii_lowercase().contains(q_lower)
        || err.detail.to_ascii_lowercase().contains(q_lower)
    {
        return true;
    }
    if let Some(ref d) = err.domain {
        if d.to_ascii_lowercase().contains(q_lower) {
            return true;
        }
    }
    if let Some(ip) = err.src_ip {
        if format_endpoint_opt(ip, err.src_port)
            .to_ascii_lowercase()
            .contains(q_lower)
        {
            return true;
        }
    }
    if let Some(ip) = err.dst_ip {
        if format_endpoint_opt(ip, err.dst_port)
            .to_ascii_lowercase()
            .contains(q_lower)
        {
            return true;
        }
    }
    if let Some(ref p) = err.process {
        if p.name.to_ascii_lowercase().contains(q_lower)
            || p.exe_path
                .as_deref()
                .map(|path| path.to_ascii_lowercase().contains(q_lower))
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

// ============================================================================
// Tool 3: query_threat_queue
// ============================================================================

fn tool_query_threat_queue(snap: &AppSnapshot, args: &Map<String, Value>) -> String {
    let verdict_filter = arg_str(args, "verdict");
    let search_filter = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let min_risk = arg_u8_opt(args, "min_risk");
    let direction_filter = arg_str(args, "direction");
    let limit = arg_usize(args, "limit", 25, 1, 60);
    let offset = arg_usize(args, "offset", 0, 0, 100_000);

    let matched: Vec<&QueueItem> = snap
        .queue
        .iter()
        .filter(|item| {
            if let Some(vf) = verdict_filter {
                if !matches_verdict(item.verdict, vf) {
                    return false;
                }
            }
            if let Some(mr) = min_risk {
                if item.risk_score < mr {
                    return false;
                }
            }
            if let Some(df) = direction_filter {
                if !matches_direction(item.direction, df) {
                    return false;
                }
            }
            if let Some(ref q) = search_filter {
                if !queue_item_matches_search(item, q) {
                    return false;
                }
            }
            true
        })
        .collect();

    let matched_count = matched.len();
    let page: Vec<Value> = matched
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|item| {
            let process_name = item
                .process
                .as_ref()
                .map(|p| p.name.clone())
                .unwrap_or_else(|| item.key.process_name.clone());
            let process_path = item.process.as_ref().and_then(|p| p.exe_path.clone());
            let ai_assessment = item.ai_assessment.as_ref().map(|ai| {
                json!({
                    "verdict": ai.verdict,
                    "risk_score": ai.risk_score,
                    "category": ai.category,
                    "summary": truncate_chars(&ai.summary, 180),
                    "recommended_action": ai.recommended_action,
                    "latency_ms": ai.latency_ms,
                    "model_name": ai.model_name,
                })
            });
            json!({
                "id": item.id,
                "verdict": item.verdict.label(),
                "risk_score": item.risk_score,
                "heuristic_score": item.heuristic_score,
                "heuristic_reasons": item.heuristic_reasons,
                "direction": item.direction.to_string(),
                "protocol": item.protocol.to_string(),
                "origin": format_endpoint_opt(item.origin_ip, non_zero(item.origin_port)),
                "destination": format_endpoint_opt(item.destination_ip, non_zero(item.destination_port)),
                "hostname": item.hostname,
                "remote_scope": item.remote_scope.to_string(),
                "process_name": process_name,
                "process_path": process_path,
                "packets": item.packets,
                "bytes": item.bytes,
                "related_errors": item.related_errors,
                "first_seen": item.first_seen.to_rfc3339(),
                "last_seen": item.last_seen.to_rfc3339(),
                "ai_assessment": ai_assessment,
            })
        })
        .collect();

    let mut base = Map::new();
    base.insert("total_queue".to_string(), json!(snap.queue.len()));
    base.insert("matched_count".to_string(), json!(matched_count));
    base.insert(
        "verdict_counts".to_string(),
        json!({
            "threat": snap.verdict_counts.threat,
            "suspicious": snap.verdict_counts.suspicious,
            "unverified": snap.verdict_counts.unverified,
            "pending_ai": snap.verdict_counts.pending_ai,
            "verified": snap.verdict_counts.verified,
            "dismissed": snap.verdict_counts.dismissed,
        }),
    );

    pack_bounded_array_json(base, "items", page, MAX_TOOL_OUTPUT_CHARS)
}

fn queue_item_matches_search(item: &QueueItem, q_lower: &str) -> bool {
    if format_endpoint_opt(item.origin_ip, non_zero(item.origin_port))
        .to_ascii_lowercase()
        .contains(q_lower)
        || format_endpoint_opt(item.destination_ip, non_zero(item.destination_port))
            .to_ascii_lowercase()
            .contains(q_lower)
        || item.protocol.to_string().to_ascii_lowercase().contains(q_lower)
        || item.verdict.label().to_ascii_lowercase().contains(q_lower)
        || item.key.process_name.to_ascii_lowercase().contains(q_lower)
    {
        return true;
    }
    if let Some(ref host) = item.hostname {
        if host.to_ascii_lowercase().contains(q_lower) {
            return true;
        }
    }
    if let Some(ref proc_info) = item.process {
        if proc_info.name.to_ascii_lowercase().contains(q_lower)
            || proc_info
                .exe_path
                .as_deref()
                .map(|p| p.to_ascii_lowercase().contains(q_lower))
                .unwrap_or(false)
        {
            return true;
        }
    }
    if item
        .heuristic_reasons
        .iter()
        .any(|r| r.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if let Some(ref ai) = item.ai_assessment {
        if ai.category.to_ascii_lowercase().contains(q_lower)
            || ai.summary.to_ascii_lowercase().contains(q_lower)
            || ai.recommended_action.to_ascii_lowercase().contains(q_lower)
        {
            return true;
        }
    }
    if let Some(ref note) = item.user_note {
        if note.to_ascii_lowercase().contains(q_lower) {
            return true;
        }
    }
    false
}

// ============================================================================
// Tool 4: query_endpoints
// ============================================================================

fn tool_query_endpoints(snap: &AppSnapshot, args: &Map<String, Value>) -> String {
    let catalog_mode = match arg_str(args, "catalog")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("origins") | Some("origin") => "origins",
        Some("both") | Some("all") => "both",
        _ => "destinations",
    };
    let search_filter = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let scope_filter = arg_str(args, "scope");
    let verdict_filter = arg_str(args, "verdict");
    let sort_by = match arg_str(args, "sort_by")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("bytes") => "bytes",
        Some("errors") => "errors",
        Some("recent") => "recent",
        _ => "risk",
    };
    let limit = arg_usize(args, "limit", 25, 1, 60);
    let offset = arg_usize(args, "offset", 0, 0, 100_000);

    let mut entries: Vec<(&'static str, &EndpointRecord)> = Vec::new();
    if catalog_mode == "origins" || catalog_mode == "both" {
        entries.extend(snap.origins.iter().map(|ep| ("origin", ep)));
    }
    if catalog_mode == "destinations" || catalog_mode == "both" {
        entries.extend(snap.destinations.iter().map(|ep| ("destination", ep)));
    }

    entries.retain(|(_, ep)| {
        if let Some(sf) = scope_filter {
            if !matches_scope(ep.scope, sf) {
                return false;
            }
        }
        if let Some(vf) = verdict_filter {
            if !matches_verdict(ep.verdict, vf) {
                return false;
            }
        }
        if let Some(ref q) = search_filter {
            if !endpoint_matches_search(ep, q) {
                return false;
            }
        }
        true
    });

    match sort_by {
        "bytes" => entries.sort_by(|a, b| {
            b.1.total_bytes()
                .cmp(&a.1.total_bytes())
                .then_with(|| b.1.flow_count.cmp(&a.1.flow_count))
                .then_with(|| b.1.risk_score.cmp(&a.1.risk_score))
        }),
        "errors" => entries.sort_by(|a, b| {
            b.1.error_count
                .cmp(&a.1.error_count)
                .then_with(|| b.1.risk_score.cmp(&a.1.risk_score))
                .then_with(|| b.1.last_seen.cmp(&a.1.last_seen))
        }),
        "recent" => entries.sort_by(|a, b| {
            b.1.last_seen
                .cmp(&a.1.last_seen)
                .then_with(|| b.1.risk_score.cmp(&a.1.risk_score))
        }),
        _ => entries.sort_by(|a, b| {
            b.1.risk_score
                .cmp(&a.1.risk_score)
                .then_with(|| b.1.verdict.severity_rank().cmp(&a.1.verdict.severity_rank()))
                .then_with(|| b.1.total_bytes().cmp(&a.1.total_bytes()))
                .then_with(|| b.1.last_seen.cmp(&a.1.last_seen))
        }),
    }

    let matched_count = entries.len();
    let page: Vec<Value> = entries
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(cat, ep)| {
            json!({
                "catalog": cat,
                "ip": ep.ip.to_string(),
                "scope": ep.scope.to_string(),
                "hostnames": ep.hostnames.iter().take(6).cloned().collect::<Vec<_>>(),
                "ports": ep.ports_seen.iter().take(12).copied().collect::<Vec<_>>(),
                "protocols": ep.protocols.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                "processes": ep.processes.iter().take(6).cloned().collect::<Vec<_>>(),
                "process_paths": ep.process_paths.iter().take(4).cloned().collect::<Vec<_>>(),
                "bytes_in": ep.bytes_in,
                "bytes_out": ep.bytes_out,
                "packets_in": ep.packets_in,
                "packets_out": ep.packets_out,
                "flow_count": ep.flow_count,
                "error_count": ep.error_count,
                "verdict": ep.verdict.label(),
                "risk_score": ep.risk_score,
                "user_verified": ep.user_verified,
                "ai_category": ep.ai_category,
                "ai_summary": ep.ai_summary.as_deref().map(|s| truncate_chars(s, 160)),
                "first_seen": ep.first_seen.to_rfc3339(),
                "last_seen": ep.last_seen.to_rfc3339(),
            })
        })
        .collect();

    let mut base = Map::new();
    base.insert("catalog".to_string(), json!(catalog_mode));
    base.insert("sort_by".to_string(), json!(sort_by));
    base.insert("total_origins".to_string(), json!(snap.origins.len()));
    base.insert(
        "total_destinations".to_string(),
        json!(snap.destinations.len()),
    );
    base.insert("matched_count".to_string(), json!(matched_count));

    pack_bounded_array_json(base, "endpoints", page, MAX_TOOL_OUTPUT_CHARS)
}

fn endpoint_matches_search(ep: &EndpointRecord, q_lower: &str) -> bool {
    if ep.ip.to_string().to_ascii_lowercase().contains(q_lower)
        || ep.scope.to_string().to_ascii_lowercase().contains(q_lower)
        || ep.verdict.label().to_ascii_lowercase().contains(q_lower)
    {
        return true;
    }
    if ep
        .hostnames
        .iter()
        .any(|h| h.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if ep.ports_seen.iter().any(|p| p.to_string().contains(q_lower)) {
        return true;
    }
    if ep
        .protocols
        .iter()
        .any(|p| p.to_string().to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if ep
        .processes
        .iter()
        .any(|p| p.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if ep
        .process_paths
        .iter()
        .any(|p| p.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if ep
        .ai_category
        .as_deref()
        .map(|s| s.to_ascii_lowercase().contains(q_lower))
        .unwrap_or(false)
        || ep
            .ai_summary
            .as_deref()
            .map(|s| s.to_ascii_lowercase().contains(q_lower))
            .unwrap_or(false)
    {
        return true;
    }
    false
}

// ============================================================================
// Tool 5: query_live_stream
// ============================================================================

fn tool_query_live_stream(snap: &AppSnapshot, args: &Map<String, Value>) -> String {
    let search_filter = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let protocol_filter = arg_str(args, "protocol");
    let direction_filter = arg_str(args, "direction");
    let limit = arg_usize(args, "limit", 30, 1, 80);

    let matched: Vec<_> = snap
        .live_stream
        .iter()
        .filter(|ev| {
            if let Some(pf) = protocol_filter {
                if !matches_protocol(ev.protocol, pf) {
                    return false;
                }
            }
            if let Some(df) = direction_filter {
                if !matches_direction(ev.direction, df) {
                    return false;
                }
            }
            if let Some(ref q) = search_filter {
                let src = format_endpoint_opt(ev.src_ip, non_zero(ev.src_port));
                let dst = format_endpoint_opt(ev.dst_ip, non_zero(ev.dst_port));
                let hit = src.to_ascii_lowercase().contains(q)
                    || dst.to_ascii_lowercase().contains(q)
                    || ev.protocol.to_string().to_ascii_lowercase().contains(q)
                    || ev
                        .hostname
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    || ev
                        .process
                        .as_ref()
                        .map(|p| {
                            p.name.to_ascii_lowercase().contains(q)
                                || p.exe_path
                                    .as_deref()
                                    .map(|path| path.to_ascii_lowercase().contains(q))
                                    .unwrap_or(false)
                        })
                        .unwrap_or(false)
                    || ev
                        .interface_name
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    || ev
                        .tcp_flags
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    || ev
                        .tcp_state
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false)
                    || ev
                        .note
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false);
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();

    let matched_count = matched.len();
    let page: Vec<Value> = matched
        .into_iter()
        .take(limit)
        .map(|ev| {
            json!({
                "id": ev.id,
                "timestamp": ev.timestamp.to_rfc3339(),
                "direction": ev.direction.to_string(),
                "protocol": ev.protocol.to_string(),
                "src": format_endpoint_opt(ev.src_ip, non_zero(ev.src_port)),
                "dst": format_endpoint_opt(ev.dst_ip, non_zero(ev.dst_port)),
                "bytes": ev.bytes,
                "packets": ev.packets,
                "tcp_flags": ev.tcp_flags,
                "tcp_state": ev.tcp_state,
                "hostname": ev.hostname,
                "process": ev.process.as_ref().map(|p| p.name.clone()),
                "interface": ev.interface_name,
                "note": ev.note.as_deref().map(|s| truncate_chars(s, 120)),
            })
        })
        .collect();

    let mut base = Map::new();
    base.insert("total_events".to_string(), json!(snap.live_stream.len()));
    base.insert("matched_count".to_string(), json!(matched_count));

    pack_bounded_array_json(base, "events", page, MAX_TOOL_OUTPUT_CHARS)
}

// ============================================================================
// Tool 6: query_activity_log
// ============================================================================

fn tool_query_activity_log(snap: &AppSnapshot, args: &Map<String, Value>) -> String {
    let search_filter = arg_str(args, "search").map(|s| s.to_ascii_lowercase());
    let severity_filter = arg_str(args, "severity");
    let limit = arg_usize(args, "limit", 30, 1, 80);

    let matched: Vec<_> = snap
        .activity_log
        .iter()
        .filter(|entry| {
            if let Some(sf) = severity_filter {
                if !matches_severity(entry.severity, sf) {
                    return false;
                }
            }
            if let Some(ref q) = search_filter {
                let hit = entry.source.to_ascii_lowercase().contains(q)
                    || entry.message.to_ascii_lowercase().contains(q)
                    || entry.severity.to_string().to_ascii_lowercase().contains(q);
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();

    let matched_count = matched.len();
    let page: Vec<Value> = matched
        .into_iter()
        .take(limit)
        .map(|entry| {
            json!({
                "timestamp": entry.timestamp.to_rfc3339(),
                "severity": entry.severity.to_string(),
                "source": entry.source,
                "message": truncate_chars(&entry.message, 220),
            })
        })
        .collect();

    let mut base = Map::new();
    base.insert("total_entries".to_string(), json!(snap.activity_log.len()));
    base.insert("matched_count".to_string(), json!(matched_count));

    pack_bounded_array_json(base, "entries", page, MAX_TOOL_OUTPUT_CHARS)
}

// ============================================================================
// Tool 7: lookup_ip_intel
// ============================================================================

async fn tool_lookup_ip_intel(
    args: &Map<String, Value>,
    http_client: &reqwest::Client,
    ip_cache: &Arc<Mutex<HashMap<String, String>>>,
) -> String {
    let Some(raw_ip) = arg_str(args, "ip") else {
        return json!({ "error": "Missing required parameter 'ip'." }).to_string();
    };

    let Some(ip) = parse_ip_flexible(raw_ip) else {
        return json!({ "error": format!("Invalid IP address: '{}'", raw_ip) }).to_string();
    };

    if let Some(scope_label) = non_public_scope_label(ip) {
        return json!({
            "ip": ip.to_string(),
            "scope": scope_label,
            "note": "Private/local IP — not queried externally."
        })
        .to_string();
    }

    let cache_key = ip.to_string();
    {
        let guard = ip_cache.lock().await;
        if let Some(cached) = guard.get(&cache_key) {
            return cached.clone();
        }
    }

    let (rdap_res, ip_api_res) = tokio::join!(
        fetch_rdap_intel(http_client, ip),
        fetch_ip_api_intel(http_client, ip)
    );

    let mut errors: Vec<String> = Vec::new();
    let rdap_val = match rdap_res {
        Ok(v) => Some(v),
        Err(e) => {
            errors.push(format!("rdap: {}", e));
            None
        }
    };
    let ip_api_val = match ip_api_res {
        Ok(v) => Some(v),
        Err(e) => {
            errors.push(format!("ip-api: {}", e));
            None
        }
    };

    let mut result = Map::new();
    result.insert("ip".to_string(), json!(cache_key));
    result.insert("scope".to_string(), json!("Public"));
    if let Some(ref rdap) = rdap_val {
        result.insert("rdap".to_string(), rdap.clone());
    }
    if let Some(ref geo) = ip_api_val {
        result.insert("ip_api".to_string(), geo.clone());
    }
    if !errors.is_empty() {
        result.insert("errors".to_string(), json!(errors));
    }

    let serialized = Value::Object(result).to_string();
    if rdap_val.is_some() || ip_api_val.is_some() {
        let mut guard = ip_cache.lock().await;
        if guard.len() >= MAX_IP_CACHE_ENTRIES {
            if let Some(oldest_key) = guard.keys().next().cloned() {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(cache_key, serialized.clone());
    }

    serialized
}

fn parse_ip_flexible(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = raw.trim().parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    None
}

fn non_public_scope_label(ip: IpAddr) -> Option<String> {
    if ip.is_unspecified() {
        return Some("Unspecified".to_string());
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 0 {
                return Some("Unspecified".to_string());
            }
            if v4.is_loopback() {
                return Some("Loopback".to_string());
            }
            if v4.is_link_local() {
                return Some("LinkLocal".to_string());
            }
            if v4.is_multicast() || v4.is_broadcast() {
                return Some("Multicast".to_string());
            }
            if o[0] >= 240 {
                return Some("Reserved".to_string());
            }
            let scope = classify_ip_scope(ip);
            if scope != IpScope::Public {
                return Some(scope.to_string());
            }
            None
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return non_public_scope_label(IpAddr::V4(mapped));
            }
            let scope = classify_ip_scope(ip);
            if scope != IpScope::Public {
                return Some(scope.to_string());
            }
            None
        }
    }
}

async fn fetch_rdap_intel(http_client: &reqwest::Client, ip: IpAddr) -> Result<Value, String> {
    let url = format!("https://rdap.org/ip/{}", ip);
    let resp = http_client
        .get(&url)
        .header(reqwest::header::USER_AGENT, "NetWatch-AI/0.1")
        .header(
            reqwest::header::ACCEPT,
            "application/rdap+json, application/json",
        )
        .timeout(Duration::from_secs(IP_INTEL_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid JSON: {}", e))?;

    Ok(extract_rdap_intel(&body))
}

fn extract_rdap_intel(body: &Value) -> Value {
    let name = body.get("name").and_then(Value::as_str);
    let handle = body.get("handle").and_then(Value::as_str);
    let country = body.get("country").and_then(Value::as_str);
    let start = body.get("startAddress").and_then(Value::as_str);
    let end = body.get("endAddress").and_then(Value::as_str);
    let range = match (start, end) {
        (Some(s), Some(e)) => Some(format!("{} - {}", s, e)),
        _ => None,
    };

    let mut cidrs: Vec<String> = Vec::new();
    if let Some(arr) = body.get("cidr0_cidrs").and_then(Value::as_array) {
        for item in arr {
            let prefix = item
                .get("v4prefix")
                .or_else(|| item.get("v6prefix"))
                .and_then(Value::as_str);
            let length = item.get("length").and_then(Value::as_u64);
            if let (Some(p), Some(len)) = (prefix, length) {
                cidrs.push(format!("{}/{}", p, len));
            }
        }
    }

    let mut primary_orgs: Vec<String> = Vec::new();
    let mut other_orgs: Vec<String> = Vec::new();
    collect_rdap_entity_names(body.get("entities"), 0, &mut primary_orgs, &mut other_orgs);

    let mut organizations: Vec<String> = Vec::new();
    for org in primary_orgs.into_iter().chain(other_orgs.into_iter()) {
        if !organizations.iter().any(|existing| existing.eq_ignore_ascii_case(&org)) {
            organizations.push(org);
            if organizations.len() >= 4 {
                break;
            }
        }
    }

    let mut out = Map::new();
    if let Some(n) = name {
        out.insert("network_name".to_string(), json!(n));
    }
    if let Some(h) = handle {
        out.insert("handle".to_string(), json!(h));
    }
    if let Some(c) = country {
        out.insert("country".to_string(), json!(c));
    }
    if !cidrs.is_empty() {
        out.insert("cidrs".to_string(), json!(cidrs));
    }
    if let Some(r) = range {
        out.insert("range".to_string(), json!(r));
    }
    if !organizations.is_empty() {
        out.insert("organizations".to_string(), json!(organizations));
    }
    Value::Object(out)
}

fn collect_rdap_entity_names(
    entities: Option<&Value>,
    depth: usize,
    primary_orgs: &mut Vec<String>,
    other_orgs: &mut Vec<String>,
) {
    if depth > 2 {
        return;
    }
    let Some(arr) = entities.and_then(Value::as_array) else {
        return;
    };
    for ent in arr {
        let is_primary = ent
            .get("roles")
            .and_then(Value::as_array)
            .map(|roles| {
                roles.iter().any(|r| {
                    matches!(
                        r.as_str().unwrap_or(""),
                        "registrant" | "administrative" | "technical" | "noc"
                    )
                })
            })
            .unwrap_or(false);

        if let Some(fn_val) = extract_vcard_fn(ent.get("vcardArray")) {
            if is_primary {
                primary_orgs.push(fn_val);
            } else {
                other_orgs.push(fn_val);
            }
        }
        collect_rdap_entity_names(ent.get("entities"), depth + 1, primary_orgs, other_orgs);
    }
}

fn extract_vcard_fn(vcard_array: Option<&Value>) -> Option<String> {
    let props = vcard_array?.as_array()?.get(1)?.as_array()?;
    let mut fallback_org: Option<String> = None;
    for prop in props {
        let Some(fields) = prop.as_array() else {
            continue;
        };
        let prop_name = fields.first().and_then(Value::as_str).unwrap_or("");
        let val_opt = fields.get(3).and_then(|v| {
            v.as_str().map(|s| s.trim().to_string()).or_else(|| {
                v.as_array().and_then(|a| {
                    let joined: Vec<&str> = a
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    (!joined.is_empty()).then(|| joined.join(" "))
                })
            })
        });
        let Some(val) = val_opt.filter(|s| !s.is_empty()) else {
            continue;
        };
        if prop_name.eq_ignore_ascii_case("fn") {
            return Some(val);
        }
        if prop_name.eq_ignore_ascii_case("org") && fallback_org.is_none() {
            fallback_org = Some(val);
        }
    }
    fallback_org
}

async fn fetch_ip_api_intel(http_client: &reqwest::Client, ip: IpAddr) -> Result<Value, String> {
    let url = format!(
        "http://ip-api.com/json/{}?fields=status,message,country,regionName,city,isp,org,as,asname,reverse,hosting,proxy",
        ip
    );
    let resp = http_client
        .get(&url)
        .header(reqwest::header::USER_AGENT, "NetWatch-AI/0.1")
        .timeout(Duration::from_secs(IP_INTEL_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid JSON: {}", e))?;

    let api_status = body.get("status").and_then(Value::as_str).unwrap_or("");
    if api_status != "success" {
        let msg = body
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("lookup failed");
        return Err(msg.to_string());
    }

    let mut out = Map::new();
    for (src_key, dst_key) in [
        ("country", "country"),
        ("regionName", "region"),
        ("city", "city"),
        ("isp", "isp"),
        ("org", "org"),
        ("as", "asn"),
        ("asname", "asname"),
        ("reverse", "reverse"),
    ] {
        if let Some(s) = body
            .get(src_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.insert(dst_key.to_string(), json!(s));
        }
    }
    if let Some(hosting) = body.get("hosting").and_then(Value::as_bool) {
        out.insert("hosting".to_string(), json!(hosting));
    }
    if let Some(proxy) = body.get("proxy").and_then(Value::as_bool) {
        out.insert("proxy".to_string(), json!(proxy));
    }

    Ok(Value::Object(out))
}

// ============================================================================
// Tool 8: web_search
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchResult {
    title: String,
    url: String,
    snippet: String,
}

async fn tool_web_search(args: &Map<String, Value>, http_client: &reqwest::Client) -> String {
    let Some(query) = arg_str(args, "query") else {
        return json!({ "error": "Missing required parameter 'query'." }).to_string();
    };
    let max_results = arg_usize(args, "max_results", 5, 1, 8);
    let encoded = url_encode(query);

    let (ddg_html_res, ddg_instant_res, wiki_res) = tokio::join!(
        fetch_ddg_html(http_client, &encoded, max_results),
        fetch_ddg_instant(http_client, &encoded, max_results),
        fetch_wikipedia_opensearch(http_client, &encoded, max_results.min(5)),
    );

    let mut sources_used: Vec<&'static str> = Vec::new();
    let mut combined: Vec<SearchResult> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();

    if let Ok(items) = ddg_html_res {
        if !items.is_empty() {
            sources_used.push("duckduckgo_html");
            push_unique_results(&mut combined, &mut seen_urls, items, max_results);
        }
    }

    if combined.len() < max_results {
        if let Ok(items) = ddg_instant_res {
            let before = combined.len();
            push_unique_results(&mut combined, &mut seen_urls, items, max_results);
            if combined.len() > before {
                sources_used.push("duckduckgo_instant");
            }
        }
    }

    if combined.len() < max_results {
        if let Ok(items) = wiki_res {
            let before = combined.len();
            push_unique_results(&mut combined, &mut seen_urls, items, max_results);
            if combined.len() > before {
                sources_used.push("wikipedia");
            }
        }
    }

    let source_label = if sources_used.is_empty() {
        "none".to_string()
    } else {
        sources_used.join("+")
    };

    let result_values: Vec<Value> = combined
        .into_iter()
        .take(max_results)
        .map(|r| {
            json!({
                "title": truncate_chars(&r.title, 140),
                "url": truncate_chars(&r.url, 220),
                "snippet": truncate_chars(&r.snippet, 280),
            })
        })
        .collect();

    let mut base = Map::new();
    base.insert("query".to_string(), json!(query));
    base.insert("source".to_string(), json!(source_label));

    pack_bounded_array_json(base, "results", result_values, MAX_WEB_SEARCH_OUTPUT_CHARS)
}

fn push_unique_results(
    dest: &mut Vec<SearchResult>,
    seen_urls: &mut HashSet<String>,
    items: Vec<SearchResult>,
    max_results: usize,
) {
    for item in items {
        if dest.len() >= max_results {
            break;
        }
        let norm_url = item.url.trim().trim_end_matches('/').to_ascii_lowercase();
        let dedup_key = if norm_url.is_empty() {
            item.title.to_ascii_lowercase()
        } else {
            norm_url
        };
        if seen_urls.insert(dedup_key) {
            dest.push(item);
        }
    }
}

async fn fetch_ddg_html(
    http_client: &reqwest::Client,
    encoded_query: &str,
    max_results: usize,
) -> Result<Vec<SearchResult>, String> {
    let url = format!("https://html.duckduckgo.com/html/?q={}", encoded_query);
    let resp = http_client
        .get(&url)
        .header(reqwest::header::USER_AGENT, BROWSER_USER_AGENT)
        .header(
            reqwest::header::ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .header(reqwest::header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
        .timeout(Duration::from_secs(WEB_SEARCH_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let html = resp.text().await.map_err(|e| e.to_string())?;
    Ok(parse_ddg_html_results(&html, max_results))
}

async fn fetch_ddg_instant(
    http_client: &reqwest::Client,
    encoded_query: &str,
    max_results: usize,
) -> Result<Vec<SearchResult>, String> {
    let url = format!(
        "https://api.duckduckgo.com/?q={}&format=json&no_html=1&skip_disambig=1",
        encoded_query
    );
    let resp = http_client
        .get(&url)
        .header(reqwest::header::USER_AGENT, NETWATCH_USER_AGENT)
        .timeout(Duration::from_secs(WEB_SEARCH_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parse_ddg_instant_json(&body, max_results))
}

fn parse_ddg_instant_json(body: &Value, max_results: usize) -> Vec<SearchResult> {
    let mut results = Vec::new();

    if let Some(abstract_text) = body
        .get("AbstractText")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let heading = body
            .get("Heading")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DuckDuckGo Summary");
        let url = body
            .get("AbstractURL")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        results.push(SearchResult {
            title: heading.to_string(),
            url,
            snippet: collapse_whitespace(&unescape_html_entities(&strip_html_tags(abstract_text))),
        });
    }

    if let Some(answer) = body
        .get("Answer")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        results.push(SearchResult {
            title: "Instant Answer".to_string(),
            url: String::new(),
            snippet: collapse_whitespace(&unescape_html_entities(&strip_html_tags(answer))),
        });
    }

    if let Some(def) = body
        .get("Definition")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let url = body
            .get("DefinitionURL")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        results.push(SearchResult {
            title: "Definition".to_string(),
            url,
            snippet: collapse_whitespace(&unescape_html_entities(&strip_html_tags(def))),
        });
    }

    if let Some(topics) = body.get("RelatedTopics").and_then(Value::as_array) {
        collect_ddg_related_topics(topics, &mut results, max_results);
    }

    results.truncate(max_results);
    results
}

fn collect_ddg_related_topics(
    topics: &[Value],
    results: &mut Vec<SearchResult>,
    max_results: usize,
) {
    for item in topics {
        if results.len() >= max_results {
            break;
        }
        if let Some(nested) = item.get("Topics").and_then(Value::as_array) {
            collect_ddg_related_topics(nested, results, max_results);
            continue;
        }
        let text = item
            .get("Text")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let url = item
            .get("FirstURL")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !text.is_empty() && !url.is_empty() {
            let clean_text = collapse_whitespace(&unescape_html_entities(&strip_html_tags(text)));
            let title = clean_text
                .split(" - ")
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Related Topic")
                .to_string();
            results.push(SearchResult {
                title,
                url: url.to_string(),
                snippet: clean_text,
            });
        }
    }
}

async fn fetch_wikipedia_opensearch(
    http_client: &reqwest::Client,
    encoded_query: &str,
    limit: usize,
) -> Result<Vec<SearchResult>, String> {
    let url = format!(
        "https://en.wikipedia.org/w/api.php?action=opensearch&search={}&limit={}&format=json",
        encoded_query, limit
    );
    let resp = http_client
        .get(&url)
        .header(reqwest::header::USER_AGENT, NETWATCH_USER_AGENT)
        .timeout(Duration::from_secs(WEB_SEARCH_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parse_wikipedia_opensearch_json(&body))
}

fn parse_wikipedia_opensearch_json(body: &Value) -> Vec<SearchResult> {
    let Some(arr) = body.as_array() else {
        return Vec::new();
    };
    let titles = arr.get(1).and_then(Value::as_array);
    let descs = arr.get(2).and_then(Value::as_array);
    let urls = arr.get(3).and_then(Value::as_array);

    let (Some(titles), Some(urls)) = (titles, urls) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (idx, title_val) in titles.iter().enumerate() {
        let title = title_val.as_str().map(str::trim).unwrap_or("");
        let url = urls
            .get(idx)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if title.is_empty() || url.is_empty() {
            continue;
        }
        let desc = descs
            .and_then(|d| d.get(idx))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| collapse_whitespace(&unescape_html_entities(&strip_html_tags(s))))
            .unwrap_or_else(|| format!("Wikipedia article for {}", title));
        out.push(SearchResult {
            title: title.to_string(),
            url: url.to_string(),
            snippet: desc,
        });
    }
    out
}

// ============================================================================
// Pure-Rust DuckDuckGo HTML Parser + URL / Entity Helpers
// ============================================================================

#[derive(Debug)]
struct HtmlTagSpan {
    tag_name: String,
    attrs_raw_start: usize,
    tag_start: usize,
    tag_end: usize,
    is_closing: bool,
}

fn parse_ddg_html_results(html: &str, max_results: usize) -> Vec<SearchResult> {
    if html.is_empty() || max_results == 0 {
        return Vec::new();
    }

    let tags = scan_html_tags(html);
    let mut title_anchors: Vec<(usize, String, String)> = Vec::new();

    // Collect every `<a class="...result__a...">` tag index, unwrapped URL, and cleaned title.
    for (tag_idx, tag) in tags.iter().enumerate() {
        if tag.is_closing || tag.tag_name != "a" {
            continue;
        }
        let attrs = parse_html_attributes(&html[tag.attrs_raw_start..tag.tag_end.saturating_sub(1)]);
        if !attr_has_class(&attrs, "result__a") {
            continue;
        }
        let Some(raw_href) = attrs
            .iter()
            .find(|(k, _)| k == "href")
            .map(|(_, v)| v.as_str())
        else {
            continue;
        };
        let Some(url) = unwrap_ddg_url(raw_href) else {
            continue;
        };
        let Some(close_start) = find_closing_tag_start(&tags, tag_idx + 1, "a") else {
            continue;
        };
        let inner = &html[tag.tag_end..close_start];
        let title = collapse_whitespace(&unescape_html_entities(&strip_html_tags(inner)));
        if title.is_empty() {
            continue;
        }
        title_anchors.push((tag_idx, url, title));
    }

    let mut results: Vec<SearchResult> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();

    for (pos, (anchor_idx, url, title)) in title_anchors.iter().enumerate() {
        if results.len() >= max_results {
            break;
        }
        let next_anchor_idx = title_anchors
            .get(pos + 1)
            .map(|(idx, _, _)| *idx)
            .unwrap_or(tags.len());

        // Find the first result__snippet (<a>, <div>, <span>, or <td>) between this result and the next.
        let mut snippet = String::new();
        for scan_idx in (*anchor_idx + 1)..next_anchor_idx {
            let tag = &tags[scan_idx];
            if tag.is_closing {
                continue;
            }
            if !matches!(tag.tag_name.as_str(), "a" | "div" | "span" | "td" | "p") {
                continue;
            }
            let attrs =
                parse_html_attributes(&html[tag.attrs_raw_start..tag.tag_end.saturating_sub(1)]);
            if attr_has_class(&attrs, "result__snippet") {
                if let Some(close_start) =
                    find_closing_tag_start(&tags, scan_idx + 1, &tag.tag_name)
                {
                    let inner = &html[tag.tag_end..close_start];
                    snippet = collapse_whitespace(&unescape_html_entities(&strip_html_tags(inner)));
                }
                break;
            }
        }

        let norm = url.trim_end_matches('/').to_ascii_lowercase();
        if seen_urls.insert(norm) {
            results.push(SearchResult {
                title: title.clone(),
                url: url.clone(),
                snippet,
            });
        }
    }

    results
}

fn scan_html_tags(html: &str) -> Vec<HtmlTagSpan> {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut tags = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip HTML comments <!-- ... -->
        if i + 4 <= len && &bytes[i..i + 4] == b"<!--" {
            if let Some(end_rel) = html[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
                continue;
            } else {
                break;
            }
        }
        let tag_start = i;
        let mut j = i + 1;
        if j >= len {
            break;
        }
        let is_closing = bytes[j] == b'/';
        if is_closing {
            j += 1;
        }
        let name_start = j;
        while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b':')
        {
            j += 1;
        }
        if j == name_start {
            i += 1;
            continue;
        }
        let tag_name = html[name_start..j].to_ascii_lowercase();
        let attrs_raw_start = j;

        // Scan to closing '>' while respecting quoted attributes.
        let mut quote: Option<u8> = None;
        while j < len {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= len {
            break;
        }
        let tag_end = j + 1;
        tags.push(HtmlTagSpan {
            tag_name,
            attrs_raw_start,
            tag_start,
            tag_end,
            is_closing,
        });
        i = tag_end;
    }

    tags
}

fn find_closing_tag_start(tags: &[HtmlTagSpan], start_idx: usize, tag_name: &str) -> Option<usize> {
    let mut depth: usize = 0;
    for tag in &tags[start_idx..] {
        if tag.tag_name == tag_name {
            if tag.is_closing {
                if depth == 0 {
                    return Some(tag.tag_start);
                }
                depth -= 1;
            } else {
                depth += 1;
            }
        }
    }
    None
}

fn parse_html_attributes(raw: &str) -> Vec<(String, String)> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = raw[name_start..i].to_ascii_lowercase();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                let val_slice = &raw[val_start..i];
                if i < len && bytes[i] == quote {
                    i += 1;
                }
                unescape_html_entities(val_slice)
            } else {
                let val_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                unescape_html_entities(&raw[val_start..i])
            }
        } else {
            String::new()
        };
        out.push((name, value));
    }

    out
}

fn attr_has_class(attrs: &[(String, String)], target: &str) -> bool {
    attrs
        .iter()
        .find(|(k, _)| k == "class")
        .map(|(_, v)| v.split_ascii_whitespace().any(|tok| tok == target))
        .unwrap_or(false)
}

fn unwrap_ddg_url(raw_href: &str) -> Option<String> {
    let href = raw_href.trim();
    if href.is_empty() {
        return None;
    }

    // Filter out DuckDuckGo ad redirect links.
    if href.contains("/y.js") {
        return None;
    }

    // Unwrap DuckDuckGo `/l/?uddg=...` redirects (both relative `/l/?` and `//duckduckgo.com/l/?`).
    if let Some(q_idx) = href.find('?') {
        let path = &href[..q_idx];
        if path.ends_with("/l/") || path.ends_with("/l") {
            let query = &href[q_idx + 1..];
            for pair in query.split('&') {
                if let Some(encoded_val) = pair.strip_prefix("uddg=") {
                    let decoded = url_decode(encoded_val);
                    let trimmed = decoded.trim();
                    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                        return Some(trimmed.to_string());
                    }
                    return None;
                }
            }
            return None;
        }
    }

    if let Some(rest) = href.strip_prefix("//") {
        let full = format!("https://{}", rest);
        if full.contains("duckduckgo.com/y.js") {
            return None;
        }
        return Some(full);
    }

    if href.starts_with("http://") || href.starts_with("https://") {
        return Some(href.to_string());
    }

    None
}

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let lower = input.to_ascii_lowercase();

    while let Some((idx, ch)) = chars.next() {
        if ch == '<' {
            // Skip entire <script>...</script> and <style>...</style> blocks.
            if lower[idx..].starts_with("<script") {
                if let Some(end_rel) = lower[idx..].find("</script>") {
                    let target = idx + end_rel + "</script>".len();
                    while let Some(&(next_idx, _)) = chars.peek() {
                        if next_idx < target {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    out.push(' ');
                    continue;
                }
            }
            if lower[idx..].starts_with("<style") {
                if let Some(end_rel) = lower[idx..].find("</style>") {
                    let target = idx + end_rel + "</style>".len();
                    while let Some(&(next_idx, _)) = chars.peek() {
                        if next_idx < target {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    out.push(' ');
                    continue;
                }
            }

            let mut quote: Option<char> = None;
            for (_, inner_ch) in chars.by_ref() {
                if let Some(q) = quote {
                    if inner_ch == q {
                        quote = None;
                    }
                } else if inner_ch == '"' || inner_ch == '\'' {
                    quote = Some(inner_ch);
                } else if inner_ch == '>' {
                    break;
                }
            }
            // Insert space for block/break separation if previous char isn't whitespace.
            if !out.ends_with(char::is_whitespace) {
                // Avoid splitting inline styling like `<b>word</b>s` unnecessarily only if tag is closing?
                // Actually `<b>foo</b> bar` already has a space after `</b>`, while `foo<br>bar` needs one.
                // Let's inspect whether the tag was a break/block tag.
                let tag_slice = &lower[idx..];
                if tag_slice.starts_with("<br")
                    || tag_slice.starts_with("<p")
                    || tag_slice.starts_with("</p")
                    || tag_slice.starts_with("<div")
                    || tag_slice.starts_with("</div")
                    || tag_slice.starts_with("<li")
                {
                    out.push(' ');
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn unescape_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < len {
        if bytes[i] == b'&' {
            let max_end = (i + 14).min(len);
            let mut semi_pos = None;
            for j in (i + 1)..max_end {
                if bytes[j] == b';' {
                    semi_pos = Some(j);
                    break;
                }
                if bytes[j] == b'&' || bytes[j].is_ascii_whitespace() {
                    break;
                }
            }
            if let Some(end) = semi_pos {
                let entity = &input[i + 1..end];
                if let Some(decoded) = decode_html_entity(entity) {
                    out.push_str(&decoded);
                    i = end + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn decode_html_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        "nbsp" => Some(" ".to_string()),
        "mdash" => Some("--".to_string()),
        "ndash" => Some("-".to_string()),
        "hellip" => Some("...".to_string()),
        "lsquo" | "rsquo" => Some("'".to_string()),
        "ldquo" | "rdquo" => Some("\"".to_string()),
        _ if entity.starts_with('#') => {
            let num_part = &entity[1..];
            let code = if let Some(hex) = num_part
                .strip_prefix('x')
                .or_else(|| num_part.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num_part.parse::<u32>().ok()?
            };
            if code == 0xA0 {
                return Some(" ".to_string());
            }
            char::from_u32(code).map(|c| c.to_string())
        }
        _ => None,
    }
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(hex_digit(b >> 4));
                out.push(hex_digit(b & 0x0F));
            }
        }
    }
    out
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut decoded: Vec<u8> = Vec::with_capacity(len);
    let mut i = 0;

    while i < len {
        match bytes[i] {
            b'%' if i + 2 < len => {
                if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                    decoded.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                decoded.push(b'%');
                i += 1;
            }
            b'+' => {
                decoded.push(b' ');
                i += 1;
            }
            b => {
                decoded.push(b);
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Filter Matchers & Formatting Helpers
// ============================================================================

fn matches_severity(sev: Severity, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    match f.as_str() {
        "info" => sev == Severity::Info,
        "low" => sev == Severity::Low,
        "med" | "medium" => sev == Severity::Medium,
        "high" => sev == Severity::High,
        "crit" | "critical" => sev == Severity::Critical,
        _ => {
            sev.to_string().to_ascii_lowercase().contains(&f)
                || format!("{:?}", sev).to_ascii_lowercase().contains(&f)
        }
    }
}

fn matches_error_kind(kind: ErrorKind, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    let f_compact: String = f
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let display_lower = kind.to_string().to_ascii_lowercase();
    let display_compact: String = display_lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let debug_lower = format!("{:?}", kind).to_ascii_lowercase();

    display_lower.contains(&f)
        || debug_lower.contains(&f)
        || (!f_compact.is_empty()
            && (display_compact.contains(&f_compact) || debug_lower.contains(&f_compact)))
}

fn matches_verdict(verdict: TrustVerdict, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    match f.as_str() {
        "active" => verdict != TrustVerdict::Dismissed,
        "verified" | "verified_benign" | "verifiedbenign" | "benign" => {
            verdict == TrustVerdict::VerifiedBenign
        }
        "pending" | "pending_ai" | "pendingai" | "pending ai" => {
            verdict == TrustVerdict::PendingAi
        }
        "unverified" => verdict == TrustVerdict::Unverified,
        "suspicious" => verdict == TrustVerdict::Suspicious,
        "threat" => verdict == TrustVerdict::Threat,
        "dismissed" => verdict == TrustVerdict::Dismissed,
        _ => {
            verdict.label().to_ascii_lowercase().contains(&f)
                || format!("{:?}", verdict).to_ascii_lowercase().contains(&f)
        }
    }
}

fn matches_direction(dir: Direction, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    match f.as_str() {
        "in" | "inbound" => dir == Direction::Inbound,
        "out" | "outbound" => dir == Direction::Outbound,
        "local" => dir == Direction::Local,
        "unknown" | "?" => dir == Direction::Unknown,
        _ => {
            dir.to_string().to_ascii_lowercase().contains(&f)
                || format!("{:?}", dir).to_ascii_lowercase().contains(&f)
        }
    }
}

fn matches_scope(scope: IpScope, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    match f.as_str() {
        "public" | "external" => scope == IpScope::Public,
        "lan" | "private" | "privatelan" | "private_lan" => scope == IpScope::PrivateLan,
        "loopback" | "localhost" => scope == IpScope::Loopback,
        "linklocal" | "link_local" | "link-local" | "apipa" => scope == IpScope::LinkLocal,
        "multicast" => scope == IpScope::Multicast,
        "vpn" | "cgnat" | "vpn/cgnat" | "vpnorcgnat" | "vpn_or_cgnat" => {
            scope == IpScope::VpnOrCgnat
        }
        _ => {
            scope.to_string().to_ascii_lowercase().contains(&f)
                || format!("{:?}", scope).to_ascii_lowercase().contains(&f)
        }
    }
}

fn matches_protocol(proto: Protocol, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    if f == "https" && proto == Protocol::Tls {
        return true;
    }
    proto.to_string().to_ascii_lowercase().contains(&f)
}

fn non_zero(port: u16) -> Option<u16> {
    (port != 0).then_some(port)
}

fn format_endpoint_opt(ip: IpAddr, port: Option<u16>) -> String {
    match port.filter(|&p| p != 0) {
        Some(p) => match ip {
            IpAddr::V4(v4) => format!("{}:{}", v4, p),
            IpAddr::V6(v6) => format!("[{}]:{}", v6, p),
        },
        None => ip.to_string(),
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let prefix: String = s.chars().take(max_chars - 3).collect();
    format!("{}...", prefix.trim_end())
}

/// Pack `base` + `items_key: items[..k]` into valid JSON that fits within `max_chars`.
/// Uses binary search when trimming is needed so every summary field stays intact.
fn pack_bounded_array_json(
    base: Map<String, Value>,
    items_key: &str,
    items: Vec<Value>,
    max_chars: usize,
) -> String {
    let mut full = base.clone();
    full.insert(items_key.to_string(), Value::Array(items.clone()));
    let full_str = Value::Object(full).to_string();
    if full_str.chars().count() <= max_chars {
        return full_str;
    }

    let mut lo = 0usize;
    let mut hi = items.len();
    let mut best: Option<String> = None;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let mut candidate = base.clone();
        candidate.insert("truncated".to_string(), json!(true));
        candidate.insert("returned_count".to_string(), json!(mid));
        candidate.insert(
            items_key.to_string(),
            Value::Array(items[..mid].to_vec()),
        );
        let serialized = Value::Object(candidate).to_string();
        if serialized.chars().count() <= max_chars {
            best = Some(serialized);
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }

    best.unwrap_or_else(|| truncate_tool_output(full_str, max_chars))
}

fn truncate_tool_output(output: String, max_chars: usize) -> String {
    if output.chars().count() <= max_chars {
        return output;
    }
    if max_chars <= 20 {
        return output.chars().take(max_chars).collect();
    }
    let suffix = "...[truncated]";
    let keep = max_chars - suffix.chars().count();
    let prefix: String = output.chars().take(keep).collect();
    format!("{}{}", prefix, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        ActivityEntry, AiAssessment, AiEngineState, AiStatus, AiVerdictLabel, CaptureMode,
        InterfaceMetrics, ProcessInfo, QueueKey, TrafficEvent, VerdictCounts,
    };
    use chrono::Duration as ChronoDuration;
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    fn sample_snapshot() -> AppSnapshot {
        let now = Utc::now();
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let bad_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let dns_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let cloud_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78));

        let bad_proc = ProcessInfo {
            pid: 4444,
            name: "upd_svc.exe".to_string(),
            exe_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()),
        };
        let chrome_proc = ProcessInfo {
            pid: 1200,
            name: "chrome.exe".to_string(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        };

        let mut errors = Vec::new();
        // Push 18 repeated MIB errors first (simulating MIB flood at top of ring buffer).
        for i in 1..=18u64 {
            errors.push(NetworkError {
                id: 100 + i,
                timestamp: now - ChronoDuration::seconds(i as i64),
                severity: Severity::Low,
                kind: ErrorKind::KernelMibError,
                src_ip: None,
                src_port: None,
                dst_ip: None,
                dst_port: None,
                domain: None,
                process: None,
                detail: "UDP MIB NoPorts delta +2 (undelivered datagrams)".to_string(),
            });
        }
        errors.push(NetworkError {
            id: 201,
            timestamp: now - ChronoDuration::seconds(30),
            severity: Severity::High,
            kind: ErrorKind::IcmpUnreachable,
            src_ip: Some(bad_ip),
            src_port: None,
            dst_ip: Some(local_ip),
            dst_port: None,
            domain: None,
            process: Some(bad_proc.clone()),
            detail: "ICMP Destination Unreachable (port unreachable)".to_string(),
        });
        errors.push(NetworkError {
            id: 202,
            timestamp: now - ChronoDuration::seconds(35),
            severity: Severity::Medium,
            kind: ErrorKind::DnsNxdomain,
            src_ip: Some(local_ip),
            src_port: Some(55001),
            dst_ip: Some(dns_ip),
            dst_port: Some(53),
            domain: Some("dga1.bad.top".to_string()),
            process: Some(bad_proc.clone()),
            detail: "DNS NXDOMAIN response for suspicious domain".to_string(),
        });
        errors.push(NetworkError {
            id: 203,
            timestamp: now - ChronoDuration::seconds(40),
            severity: Severity::Medium,
            kind: ErrorKind::TcpReset,
            src_ip: Some(bad_ip),
            src_port: Some(4444),
            dst_ip: Some(local_ip),
            dst_port: Some(52000),
            domain: None,
            process: Some(bad_proc.clone()),
            detail: "Remote peer sent TCP RST".to_string(),
        });

        let mut error_counts_by_kind = HashMap::new();
        error_counts_by_kind.insert(ErrorKind::KernelMibError, 18);
        error_counts_by_kind.insert(ErrorKind::IcmpUnreachable, 1);
        error_counts_by_kind.insert(ErrorKind::DnsNxdomain, 1);
        error_counts_by_kind.insert(ErrorKind::TcpReset, 1);

        let mut protocol_counts = HashMap::new();
        protocol_counts.insert(Protocol::Tls, 420);
        protocol_counts.insert(Protocol::Tcp, 120);
        protocol_counts.insert(Protocol::Dns, 55);

        let queue = vec![
            QueueItem {
                id: 1,
                key: QueueKey {
                    remote_ip: bad_ip,
                    remote_port: 4444,
                    protocol: Protocol::Tcp,
                    direction: Direction::Outbound,
                    process_name: "upd_svc.exe".to_string(),
                },
                origin_ip: local_ip,
                origin_port: 52000,
                destination_ip: bad_ip,
                destination_port: 4444,
                direction: Direction::Outbound,
                protocol: Protocol::Tcp,
                hostname: Some("c2.badhost.example".to_string()),
                remote_scope: IpScope::Public,
                process: Some(bad_proc.clone()),
                first_seen: now - ChronoDuration::seconds(60),
                last_seen: now,
                packets: 42,
                bytes: 8192,
                related_errors: 2,
                heuristic_score: 90,
                heuristic_reasons: vec!["High-risk port 4444".to_string()],
                verdict: TrustVerdict::Threat,
                risk_score: 96,
                ai_assessment: Some(AiAssessment {
                    verdict: AiVerdictLabel::Threat,
                    risk_score: 96,
                    category: "Reverse Shell C2".to_string(),
                    summary: "Temp binary contacting port 4444.".to_string(),
                    recommended_action: "block".to_string(),
                    latency_ms: 85,
                    assessed_at: now,
                    model_name: "Qwen3-4B".to_string(),
                }),
                user_note: None,
                prior_verdict: None,
                prior_risk_score: None,
                user_flagged: false,
                user_verified: false,
            },
            QueueItem {
                id: 2,
                key: QueueKey {
                    remote_ip: cloud_ip,
                    remote_port: 8443,
                    protocol: Protocol::Tls,
                    direction: Direction::Inbound,
                    process_name: "chrome.exe".to_string(),
                },
                origin_ip: cloud_ip,
                origin_port: 8443,
                destination_ip: local_ip,
                destination_port: 53000,
                direction: Direction::Inbound,
                protocol: Protocol::Tls,
                hostname: Some("edge.google.com".to_string()),
                remote_scope: IpScope::Public,
                process: Some(chrome_proc.clone()),
                first_seen: now - ChronoDuration::seconds(30),
                last_seen: now,
                packets: 10,
                bytes: 2048,
                related_errors: 0,
                heuristic_score: 25,
                heuristic_reasons: vec!["Alternate port 8443".to_string()],
                verdict: TrustVerdict::Unverified,
                risk_score: 25,
                ai_assessment: None,
                user_note: None,
                prior_verdict: None,
                prior_risk_score: None,
                user_flagged: false,
                user_verified: false,
            },
        ];

        let origins = vec![EndpointRecord {
            ip: local_ip,
            scope: IpScope::PrivateLan,
            hostnames: BTreeSet::new(),
            ports_seen: BTreeSet::from([52000, 53000]),
            protocols: BTreeSet::from([Protocol::Tcp, Protocol::Tls]),
            processes: BTreeSet::from(["upd_svc.exe".to_string(), "chrome.exe".to_string()]),
            process_paths: BTreeSet::from([
                r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()
            ]),
            first_seen: now - ChronoDuration::seconds(90),
            last_seen: now,
            packets_in: 10,
            packets_out: 100,
            bytes_in: 4096,
            bytes_out: 65536,
            flow_count: 15,
            error_count: 1,
            verdict: TrustVerdict::VerifiedBenign,
            risk_score: 0,
            ai_category: None,
            ai_summary: None,
            user_verified: true,
        }];

        let destinations = vec![
            EndpointRecord {
                ip: bad_ip,
                scope: IpScope::Public,
                hostnames: BTreeSet::from(["c2.badhost.example".to_string()]),
                ports_seen: BTreeSet::from([4444]),
                protocols: BTreeSet::from([Protocol::Tcp]),
                processes: BTreeSet::from(["upd_svc.exe".to_string()]),
                process_paths: BTreeSet::from([
                    r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()
                ]),
                first_seen: now - ChronoDuration::seconds(60),
                last_seen: now,
                packets_in: 42,
                packets_out: 0,
                bytes_in: 8192,
                bytes_out: 0,
                flow_count: 5,
                error_count: 3,
                verdict: TrustVerdict::Threat,
                risk_score: 96,
                ai_category: Some("Reverse Shell C2".to_string()),
                ai_summary: Some("Confirmed C2".to_string()),
                user_verified: false,
            },
            EndpointRecord {
                ip: cloud_ip,
                scope: IpScope::Public,
                hostnames: BTreeSet::from(["www.google.com".to_string()]),
                ports_seen: BTreeSet::from([443]),
                protocols: BTreeSet::from([Protocol::Tls]),
                processes: BTreeSet::from(["chrome.exe".to_string()]),
                process_paths: BTreeSet::new(),
                first_seen: now - ChronoDuration::seconds(120),
                last_seen: now - ChronoDuration::seconds(5),
                packets_in: 500,
                packets_out: 0,
                bytes_in: 512_000,
                bytes_out: 0,
                flow_count: 20,
                error_count: 0,
                verdict: TrustVerdict::VerifiedBenign,
                risk_score: 5,
                ai_category: Some("Cloud Web".to_string()),
                ai_summary: Some("Benign Google HTTPS".to_string()),
                user_verified: false,
            },
        ];

        let live_stream = vec![
            TrafficEvent {
                id: 10,
                timestamp: now,
                direction: Direction::Outbound,
                protocol: Protocol::Tcp,
                src_ip: local_ip,
                src_port: 52000,
                dst_ip: bad_ip,
                dst_port: 4444,
                bytes: 512,
                packets: 3,
                tcp_flags: Some("SYN".to_string()),
                tcp_state: Some("SYN_SENT".to_string()),
                hostname: Some("c2.badhost.example".to_string()),
                process: Some(bad_proc.clone()),
                interface_name: Some("Wi-Fi".to_string()),
                note: Some("Outbound C2 connect".to_string()),
            },
            TrafficEvent {
                id: 9,
                timestamp: now - ChronoDuration::seconds(2),
                direction: Direction::Inbound,
                protocol: Protocol::Dns,
                src_ip: dns_ip,
                src_port: 53,
                dst_ip: local_ip,
                dst_port: 55001,
                bytes: 128,
                packets: 1,
                tcp_flags: None,
                tcp_state: None,
                hostname: Some("dns.google".to_string()),
                process: Some(chrome_proc),
                interface_name: Some("Wi-Fi".to_string()),
                note: None,
            },
        ];

        let activity_log = vec![
            ActivityEntry {
                timestamp: now,
                severity: Severity::Critical,
                source: "AI".to_string(),
                message: "THREAT 198.51.100.99:4444 Reverse Shell C2".to_string(),
            },
            ActivityEntry {
                timestamp: now - ChronoDuration::seconds(10),
                severity: Severity::Info,
                source: "SYSTEM".to_string(),
                message: "NetWatch AI started".to_string(),
            },
        ];

        AppSnapshot {
            started_at: now - ChronoDuration::seconds(120),
            capture_mode: CaptureMode::RawPacketAndProcess,
            capture_mode_reason: "Admin raw socket active".to_string(),
            is_admin: true,
            local_ips: vec![local_ip],
            interfaces: vec![InterfaceMetrics {
                name: "Wi-Fi".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 120 * 1024,
                tx_bytes_per_sec: 30 * 1024,
                rx_packets_per_sec: 150,
                tx_packets_per_sec: 60,
                in_errors: 2,
                out_errors: 1,
                in_discards: 3,
                out_discards: 0,
            }],
            ai_status: AiStatus {
                state: AiEngineState::ReadyIdle,
                model_name: "Qwen3-4B-Instruct-2507 (Q4_K_M)".to_string(),
                backend_label: "llama-server Vulkan".to_string(),
                endpoint_url: "http://127.0.0.1:11435".to_string(),
                total_assessments: 4,
                avg_latency_ms: 92,
                pending_requests: 0,
                last_error: None,
                status_detail: None,
                model_cache_dir: None,
            },
            mcp_status: crate::types::McpStatus::default(),
            total_packets_in: 1000,
            total_packets_out: 600,
            total_bytes_in: 2_048_000,
            total_bytes_out: 512_000,
            total_errors: 21,
            rx_history_kbps: vec![10, 20, 30, 120],
            tx_history_kbps: vec![5, 10, 15, 30],
            protocol_counts,
            error_counts_by_kind,
            queue,
            origins,
            destinations,
            errors,
            live_stream,
            activity_log,
            verdict_counts: VerdictCounts {
                verified: 2,
                pending_ai: 0,
                unverified: 1,
                suspicious: 0,
                threat: 1,
                dismissed: 0,
            },
            dns_cache: HashMap::new(),
            system_dns_servers: Vec::new(),
            allowlisted_ips: Vec::new(),
            allowlisted_pairs: Vec::new(),
            flagged_threat_ips: Vec::new(),
        }
    }

    #[test]
    fn tool_definitions_respect_web_search_flag() {
        let with_web = chat_tool_definitions(true);
        let arr_with = with_web.as_array().expect("tool array");
        assert_eq!(arr_with.len(), 8);
        let names_with: Vec<&str> = arr_with
            .iter()
            .filter_map(|t| t["function"]["name"].as_str())
            .collect();
        assert!(names_with.contains(&"get_overview"));
        assert!(names_with.contains(&"query_errors"));
        assert!(names_with.contains(&"query_threat_queue"));
        assert!(names_with.contains(&"query_endpoints"));
        assert!(names_with.contains(&"query_live_stream"));
        assert!(names_with.contains(&"query_activity_log"));
        assert!(names_with.contains(&"lookup_ip_intel"));
        assert!(names_with.contains(&"web_search"));

        let without_web = chat_tool_definitions(false);
        let arr_without = without_web.as_array().expect("tool array");
        assert_eq!(arr_without.len(), 6);
        let names_without: Vec<&str> = arr_without
            .iter()
            .filter_map(|t| t["function"]["name"].as_str())
            .collect();
        assert!(!names_without.contains(&"lookup_ip_intel"));
        assert!(!names_without.contains(&"web_search"));
    }

    #[tokio::test]
    async fn local_snapshot_tools_return_accurate_structured_data() {
        let snap = sample_snapshot();
        let client = reqwest::Client::new();
        let cache = Arc::new(Mutex::new(HashMap::new()));

        // 1. get_overview
        let ov_str = execute_tool_call("get_overview", "{}", Some(&snap), &client, true, &cache).await;
        let ov: Value = serde_json::from_str(&ov_str).expect("valid overview JSON");
        assert_eq!(ov["is_admin"], true);
        assert_eq!(ov["interfaces"][0]["name"], "Wi-Fi");
        assert_eq!(ov["interfaces"][0]["rx_kbps"], 120.0);
        assert_eq!(ov["interfaces"][0]["in_errors"], 2);
        assert_eq!(ov["interfaces"][0]["in_discards"], 3);
        assert_eq!(ov["sparkline_60s"]["rx"]["peak_kbps"], 120);
        assert_eq!(ov["protocol_counts"]["TLS"], 420);
        assert_eq!(ov["counts"]["errors"], 21);

        // 2. query_errors (unfiltered: grouped_top_patterns surfaces ICMP, DNS, TCP alongside MIB!)
        let err_str = execute_tool_call("query_errors", "{}", Some(&snap), &client, true, &cache).await;
        assert!(err_str.chars().count() <= MAX_TOOL_OUTPUT_CHARS);
        let err_val: Value = serde_json::from_str(&err_str).expect("valid errors JSON");
        assert_eq!(err_val["total_errors"], 21);
        assert_eq!(err_val["matched_count"], 21);
        assert_eq!(err_val["counts_by_kind"]["MIB Error"], 18);
        assert_eq!(err_val["counts_by_kind"]["ICMP Unreach"], 1);
        assert_eq!(err_val["counts_by_kind"]["DNS NXDOMAIN"], 1);
        assert_eq!(err_val["counts_by_kind"]["TCP RST"], 1);
        assert_eq!(err_val["counts_by_severity"]["HIGH"], 1);
        let pattern_kinds: Vec<&str> = err_val["grouped_top_patterns"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["kind"].as_str())
            .collect();
        assert!(pattern_kinds.contains(&"MIB Error"));
        assert!(pattern_kinds.contains(&"ICMP Unreach"));
        assert!(pattern_kinds.contains(&"DNS NXDOMAIN"));
        assert!(pattern_kinds.contains(&"TCP RST"));

        // 2b. query_errors filtered by kind & severity
        let icmp_str = execute_tool_call(
            "query_errors",
            r#"{"kind":"icmp","severity":"high"}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let icmp_val: Value = serde_json::from_str(&icmp_str).expect("valid icmp JSON");
        assert_eq!(icmp_val["matched_count"], 1);
        assert_eq!(icmp_val["errors"][0]["kind"], "ICMP Unreach");
        assert_eq!(icmp_val["errors"][0]["process"], "upd_svc.exe");

        // 2c. query_errors unique_only deduplicates repeated MIB errors
        let uniq_str = execute_tool_call(
            "query_errors",
            r#"{"unique_only":true}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let uniq_val: Value = serde_json::from_str(&uniq_str).expect("valid unique errors JSON");
        assert_eq!(uniq_val["unique_matched_count"], 4);
        assert_eq!(uniq_val["errors"].as_array().unwrap().len(), 4);

        // 3. query_threat_queue
        let q_str = execute_tool_call(
            "query_threat_queue",
            r#"{"verdict":"threat","min_risk":80}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let q_val: Value = serde_json::from_str(&q_str).expect("valid queue JSON");
        assert_eq!(q_val["matched_count"], 1);
        assert_eq!(q_val["items"][0]["destination"], "198.51.100.99:4444");
        assert_eq!(q_val["items"][0]["ai_assessment"]["category"], "Reverse Shell C2");

        // 4. query_endpoints (sort_by=bytes & catalog=both)
        let ep_str = execute_tool_call(
            "query_endpoints",
            r#"{"catalog":"destinations","sort_by":"bytes"}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let ep_val: Value = serde_json::from_str(&ep_str).expect("valid endpoints JSON");
        assert_eq!(ep_val["matched_count"], 2);
        assert_eq!(ep_val["endpoints"][0]["ip"], "142.250.190.78");
        assert_eq!(ep_val["endpoints"][1]["ip"], "198.51.100.99");

        let both_str = execute_tool_call(
            "query_endpoints",
            r#"{"catalog":"both","scope":"lan"}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let both_val: Value = serde_json::from_str(&both_str).expect("valid both JSON");
        assert_eq!(both_val["matched_count"], 1);
        assert_eq!(both_val["endpoints"][0]["catalog"], "origin");
        assert_eq!(both_val["endpoints"][0]["ip"], "10.0.0.165");

        // 5. query_live_stream
        let ls_str = execute_tool_call(
            "query_live_stream",
            r#"{"protocol":"dns","direction":"inbound"}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let ls_val: Value = serde_json::from_str(&ls_str).expect("valid stream JSON");
        assert_eq!(ls_val["matched_count"], 1);
        assert_eq!(ls_val["events"][0]["hostname"], "dns.google");

        // 6. query_activity_log
        let act_str = execute_tool_call(
            "query_activity_log",
            r#"{"severity":"critical"}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        let act_val: Value = serde_json::from_str(&act_str).expect("valid activity JSON");
        assert_eq!(act_val["matched_count"], 1);
        assert_eq!(act_val["entries"][0]["source"], "AI");
    }

    #[tokio::test]
    async fn lookup_ip_intel_guards_private_and_local_ips_without_network_calls() {
        // Use a client with a deliberately broken proxy to prove zero external HTTP calls occur!
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all("http://127.0.0.1:1").unwrap())
            .build()
            .unwrap();
        let cache = Arc::new(Mutex::new(HashMap::new()));

        for ip in [
            "192.168.1.5",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.10.20",
            "224.0.0.251",
            "0.0.0.0",
            "::1",
            "fe80::1",
        ] {
            let args = json!({ "ip": ip }).to_string();
            let out =
                execute_tool_call("lookup_ip_intel", &args, None, &client, true, &cache).await;
            let val: Value = serde_json::from_str(&out).expect("valid local IP JSON");
            assert_eq!(val["ip"], ip);
            assert!(
                val["note"]
                    .as_str()
                    .unwrap_or("")
                    .contains("not queried externally"),
                "expected local guard note for {}, got {}",
                ip,
                out
            );
        }

        // Cache remains empty because private IPs short-circuit before external query/cache.
        assert!(cache.lock().await.is_empty());

        // When web_search_enabled == false, lookup_ip_intel and web_search are rejected cleanly.
        let disabled = execute_tool_call(
            "lookup_ip_intel",
            r#"{"ip":"8.8.8.8"}"#,
            None,
            &client,
            false,
            &cache,
        )
        .await;
        assert!(disabled.contains("disabled"));

        // Invalid JSON arguments never panic.
        let bad_args = execute_tool_call("query_errors", "{not json", None, &client, true, &cache).await;
        let bad_val: Value = serde_json::from_str(&bad_args).expect("valid error JSON");
        assert!(bad_val["error"].as_str().unwrap().contains("Invalid JSON"));
    }

    #[test]
    fn parses_ddg_html_unwraps_redirects_strips_tags_and_unescapes_entities() {
        let sample_html = r#"
        <html><body>
        <div class="results">
          <div class="result results_links web-result">
            <h2 class="result__title">
              <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Flearn.microsoft.com%2Fen-us%2Fwindows%2Fsvchost%3Fa%3D1%26b%3D2&amp;rut=deadbeef">
                Windows <b>svchost.exe</b> &amp; Service &quot;Hosts&quot;
              </a>
            </h2>
            <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Flearn.microsoft.com%2Fen-us%2Fwindows%2Fsvchost">
              Host process for <b>Windows</b> services &#x27;DLLs&#x27; &lt;System32&gt;&nbsp;guide &#8212; official docs.
            </a>
          </div>
          <div class="result result--ad">
            <a class="result__a" href="https://duckduckgo.com/y.js?ad_domain=spam.example">Sponsored Ad</a>
            <div class="result__snippet">Buy stuff</div>
          </div>
          <div class="result web-result">
            <a href="/l/?kh=-1&amp;uddg=https%3A%2F%2Fexample.org%2Fport-4444" class="extra result__a">
              Port 4444 &amp; Metasploit
            </a>
            <div class="result__snippet">Commonly associated with <em>reverse shells</em> &amp; listeners.</div>
          </div>
        </div>
        </body></html>
        "#;

        let results = parse_ddg_html_results(sample_html, 5);
        assert_eq!(results.len(), 2, "ad link should be skipped, got {:?}", results);

        assert_eq!(
            results[0].url,
            "https://learn.microsoft.com/en-us/windows/svchost?a=1&b=2"
        );
        assert_eq!(results[0].title, "Windows svchost.exe & Service \"Hosts\"");
        assert_eq!(
            results[0].snippet,
            "Host process for Windows services 'DLLs' <System32> guide \u{2014} official docs."
        );

        assert_eq!(results[1].url, "https://example.org/port-4444");
        assert_eq!(results[1].title, "Port 4444 & Metasploit");
        assert_eq!(
            results[1].snippet,
            "Commonly associated with reverse shells & listeners."
        );
    }

    #[test]
    fn extracts_rdap_vcard_and_cidrs_cleanly() {
        let rdap = json!({
            "handle": "NET-8-8-8-0-2",
            "name": "GOGL",
            "country": "US",
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "cidr0_cidrs": [{ "v4prefix": "8.8.8.0", "length": 24 }],
            "entities": [
                {
                    "roles": ["registrant"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["fn", {}, "text", "Google LLC"]
                        ]
                    ]
                }
            ]
        });

        let intel = extract_rdap_intel(&rdap);
        assert_eq!(intel["network_name"], "GOGL");
        assert_eq!(intel["handle"], "NET-8-8-8-0-2");
        assert_eq!(intel["country"], "US");
        assert_eq!(intel["cidrs"][0], "8.8.8.0/24");
        assert_eq!(intel["range"], "8.8.8.0 - 8.8.8.255");
        assert_eq!(intel["organizations"][0], "Google LLC");
    }

    #[test]
    fn unescape_html_entities_is_single_pass() {
        assert_eq!(unescape_html_entities("&amp;lt;script&amp;gt;"), "&lt;script&gt;");
        assert_eq!(unescape_html_entities("a &amp; b &quot;c&quot; &#x27;d&#39;"), "a & b \"c\" 'd'");
        assert_eq!(unescape_html_entities("foo&nbsp;bar"), "foo bar");
    }

    #[test]
    fn parses_ddg_instant_and_wikipedia_fallbacks() {
        let ddg_json = json!({
            "Heading": "Svchost.exe",
            "AbstractText": "Shared-service process in <b>Microsoft Windows</b> &amp; NT.",
            "AbstractURL": "https://en.wikipedia.org/wiki/Svchost.exe",
            "RelatedTopics": [
                {
                    "Text": "Windows service - Background process managed by SCM",
                    "FirstURL": "https://duckduckgo.com/Windows_service"
                },
                {
                    "Name": "Group",
                    "Topics": [
                        {
                            "Text": "Task Manager - System monitor utility",
                            "FirstURL": "https://duckduckgo.com/Task_Manager"
                        }
                    ]
                }
            ]
        });
        let ddg_res = parse_ddg_instant_json(&ddg_json, 5);
        assert_eq!(ddg_res.len(), 3);
        assert_eq!(ddg_res[0].title, "Svchost.exe");
        assert_eq!(
            ddg_res[0].snippet,
            "Shared-service process in Microsoft Windows & NT."
        );
        assert_eq!(ddg_res[2].title, "Task Manager");

        let wiki_json = json!([
            "port 4444",
            ["Metasploit", "List of TCP and UDP port numbers"],
            ["Penetration testing framework", ""],
            [
                "https://en.wikipedia.org/wiki/Metasploit",
                "https://en.wikipedia.org/wiki/List_of_TCP_and_UDP_port_numbers"
            ]
        ]);
        let wiki_res = parse_wikipedia_opensearch_json(&wiki_json);
        assert_eq!(wiki_res.len(), 2);
        assert_eq!(wiki_res[0].title, "Metasploit");
        assert_eq!(wiki_res[0].snippet, "Penetration testing framework");
        assert!(wiki_res[1].snippet.contains("Wikipedia article"));
    }

    #[tokio::test]
    async fn large_error_output_stays_valid_json_and_bounded_and_ip_cache_hits() {
        let mut snap = sample_snapshot();
        let now = Utc::now();
        for i in 0..80u64 {
            snap.errors.push(NetworkError {
                id: 500 + i,
                timestamp: now,
                severity: Severity::Medium,
                kind: ErrorKind::DnsNxdomain,
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165))),
                src_port: Some(50000 + i as u16),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                dst_port: Some(53),
                domain: Some(format!("very-long-suspicious-dga-subdomain-{}.example.invalid", i)),
                process: None,
                detail: format!("DNS NXDOMAIN error detail number {} with additional telemetry context", i),
            });
        }
        snap.total_errors = snap.errors.len() as u64;

        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all("http://127.0.0.1:1").unwrap())
            .build()
            .unwrap();
        let cache = Arc::new(Mutex::new(HashMap::new()));

        let out = execute_tool_call(
            "query_errors",
            r#"{"limit":60}"#,
            Some(&snap),
            &client,
            true,
            &cache,
        )
        .await;
        assert!(
            out.chars().count() <= MAX_TOOL_OUTPUT_CHARS,
            "output exceeded cap: {} chars",
            out.chars().count()
        );
        let parsed: Value = serde_json::from_str(&out).expect("bounded output must stay valid JSON");
        assert_eq!(parsed["truncated"], true);
        assert!(parsed["grouped_top_patterns"].as_array().unwrap().len() <= 12);
        assert!(parsed["counts_by_kind"]["ICMP Unreach"].as_u64().unwrap() >= 1);

        // Empty args string and missing snapshot handled cleanly without panic.
        let no_snap = execute_tool_call("get_overview", "", None, &client, true, &cache).await;
        assert!(serde_json::from_str::<Value>(&no_snap).unwrap()["error"].is_string());

        // Pre-populated ip_cache serves cached public IP instantly without hitting network.
        let cached_payload = json!({
            "ip": "1.1.1.1",
            "scope": "Public",
            "rdap": { "network_name": "APNIC-LABS", "organizations": ["Cloudflare, Inc."] }
        })
        .to_string();
        cache
            .lock()
            .await
            .insert("1.1.1.1".to_string(), cached_payload.clone());
        let hit = execute_tool_call(
            "lookup_ip_intel",
            r#"{"ip":"1.1.1.1"}"#,
            None,
            &client,
            true,
            &cache,
        )
        .await;
        assert_eq!(hit, cached_payload);
    }
}
