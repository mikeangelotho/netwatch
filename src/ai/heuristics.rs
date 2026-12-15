use crate::types::{Direction, IpScope, ProcessInfo, Protocol, TrustVerdict};
use std::net::IpAddr;

/// Result of deterministic Stage-1 zero-cost heuristic evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeuristicEval {
    pub score: u8,
    pub reasons: Vec<String>,
    pub initial_verdict: TrustVerdict,
    pub should_queue: bool,
    pub should_ai_assess: bool,
}

/// Inputs for Stage-1 heuristic traffic triage.
#[derive(Debug, Clone)]
pub struct HeuristicInput<'a> {
    pub direction: Direction,
    pub protocol: Protocol,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
    pub hostname: Option<&'a str>,
    pub process: Option<&'a ProcessInfo>,
    pub tcp_flags: Option<&'a str>,
    pub note: Option<&'a str>,
    pub related_errors: u64,
    pub distinct_ports_contacted: usize,
    pub is_allowlisted: bool,
    pub is_user_flagged_threat: bool,
    pub queue_threshold: u8,
    pub ai_enabled: bool,
}

/// Accurately classify an IPv4 or IPv6 address into its network scope.
pub fn classify_ip_scope(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => classify_ipv4_scope(v4.octets()),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return classify_ipv4_scope(mapped.octets());
            }
            if v6.is_loopback() || v6.is_unspecified() {
                return IpScope::Loopback;
            }
            let segs = v6.segments();
            // ff00::/8 Multicast
            if (segs[0] & 0xff00) == 0xff00 {
                return IpScope::Multicast;
            }
            // fe80::/10 Link-Local
            if (segs[0] & 0xffc0) == 0xfe80 {
                return IpScope::LinkLocal;
            }
            // fc00::/7 Unique Local (Private LAN)
            if (segs[0] & 0xfe00) == 0xfc00 {
                return IpScope::PrivateLan;
            }
            IpScope::Public
        }
    }
}

fn classify_ipv4_scope(o: [u8; 4]) -> IpScope {
    // 0.0.0.0/8 (unspecified/this host) and 127.0.0.0/8 (loopback)
    if o[0] == 127 || (o[0] == 0 && o[1] == 0 && o[2] == 0 && o[3] == 0) {
        return IpScope::Loopback;
    }
    // 169.254.0.0/16 Link-Local / APIPA
    if o[0] == 169 && o[1] == 254 {
        return IpScope::LinkLocal;
    }
    // 224.0.0.0/4 Multicast and 255.255.255.255 limited broadcast
    if (o[0] & 0xf0) == 224 || o == [255, 255, 255, 255] {
        return IpScope::Multicast;
    }
    // 100.64.0.0/10 Shared Address Space (CGNAT / Tailscale / VPN)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return IpScope::VpnOrCgnat;
    }
    // 192.168.4.0/24 (common VPN / tunnel subnet checked before general 192.168.0.0/16)
    if o[0] == 192 && o[1] == 168 && o[2] == 4 {
        return IpScope::VpnOrCgnat;
    }
    // RFC1918 Private LAN: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
    {
        return IpScope::PrivateLan;
    }
    IpScope::Public
}

/// Deterministic Stage-1 heuristic evaluation (microseconds, zero CPU load).
pub fn evaluate_traffic(input: &HeuristicInput<'_>) -> HeuristicEval {
    // 1. User-flagged threats always remain high-priority Threats.
    if input.is_user_flagged_threat {
        return HeuristicEval {
            score: 95,
            reasons: vec!["Previously flagged as Threat by user".to_string()],
            initial_verdict: TrustVerdict::Threat,
            should_queue: true,
            should_ai_assess: false,
        };
    }

    // 2. Allowlisted endpoint/process pairs are immediately VerifiedBenign.
    if input.is_allowlisted {
        return HeuristicEval {
            score: 0,
            reasons: vec!["Matched user allowlist".to_string()],
            initial_verdict: TrustVerdict::VerifiedBenign,
            should_queue: false,
            should_ai_assess: false,
        };
    }

    let scope = classify_ip_scope(input.remote_ip);

    // 3. Loopback / local-only traffic is low noise.
    if scope == IpScope::Loopback || input.direction == Direction::Local {
        return HeuristicEval {
            score: 0,
            reasons: Vec::new(),
            initial_verdict: TrustVerdict::VerifiedBenign,
            should_queue: false,
            should_ai_assess: false,
        };
    }

    let mut score: u16 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let is_public = scope == IpScope::Public;
    let has_hostname = input
        .hostname
        .map(|h| !h.trim().is_empty())
        .unwrap_or(false);

    // Detect whether an inbound packet looks like normal reply traffic to an ephemeral local port.
    let is_likely_inbound_reply = input.direction == Direction::Inbound
        && input.local_port >= 1024
        && !is_sensitive_inbound_port(input.local_port)
        && is_standard_service_port(input.remote_port)
        && !is_unsolicited_syn(input.tcp_flags);

    // 4. High-risk / suspicious ports.
    let effective_port = if input.direction == Direction::Inbound && !is_likely_inbound_reply {
        input.local_port
    } else {
        input.remote_port
    };
    score_port(
        effective_port,
        input.direction,
        scope,
        has_hostname,
        is_likely_inbound_reply,
        &mut score,
        &mut reasons,
    );

    // 5. Unexpected Inbound public connections to non-ephemeral or sensitive ports.
    if is_public && input.direction == Direction::Inbound && !is_likely_inbound_reply {
        if input.local_port < 49152 || is_sensitive_inbound_port(input.local_port) {
            score += 25;
            reasons.push(format!(
                "Unexpected inbound public connection to port {}",
                input.local_port
            ));
        } else if is_unsolicited_syn(input.tcp_flags) {
            score += 15;
            reasons.push(format!(
                "Unsolicited inbound public SYN to port {}",
                input.local_port
            ));
        }
    }

    // 6. Suspicious process binary paths, LOLBins, or unattributed processes.
    score_process(
        input.process,
        scope,
        effective_port,
        has_hostname,
        &mut score,
        &mut reasons,
    );

    // 7. Raw public IP connections on HTTPS/TCP/HTTP/TLS with NO DNS/SNI hostname resolved.
    if is_public && !has_hostname {
        let is_known_dns_resolver =
            is_well_known_dns_resolver(input.remote_ip) && matches!(effective_port, 53 | 853);
        let is_ip_lacking_dns_risk = matches!(
            input.protocol,
            Protocol::Tcp | Protocol::Tls | Protocol::Http | Protocol::Udp
        );
        if is_ip_lacking_dns_risk && !(is_known_dns_resolver && input.related_errors == 0) {
            score += 20;
            reasons.push("Raw public IP connection with no resolved DNS/SNI hostname".to_string());
        }
    }

    // 8. Correlated network errors.
    if input.related_errors >= 10 {
        score += 30;
        reasons.push(format!(
            "High correlated network error burst ({} errors)",
            input.related_errors
        ));
    } else if input.related_errors >= 3 {
        score += 20;
        reasons.push(format!(
            "Elevated correlated network errors ({} errors)",
            input.related_errors
        ));
    } else if input.related_errors >= 1 && is_public {
        score += 5;
        reasons.push(format!(
            "Correlated network error observed ({} error)",
            input.related_errors
        ));
    }

    // 9. Port-scan fan-out.
    if input.distinct_ports_contacted >= 10 {
        score += 45;
        reasons.push(format!(
            "Aggressive port-scan fan-out ({} distinct ports)",
            input.distinct_ports_contacted
        ));
    } else if input.distinct_ports_contacted >= 5 {
        score += 30;
        reasons.push(format!(
            "Port-scan fan-out detected ({} distinct ports)",
            input.distinct_ports_contacted
        ));
    }

    // 10. Invalid TCP flags / scan anomalies.
    if let Some(anomaly_desc) = detect_tcp_or_scan_anomaly(input.tcp_flags, input.note) {
        score += 45;
        reasons.push(anomaly_desc);
    }

    // 11. Minimal baseline for unverified public endpoints (keeps normal benign HTTPS with
    //     resolved domain at score 5 < default threshold 15, while --queue-threshold 0 still queues).
    if is_public && score == 0 {
        score = 5;
        reasons.push("Newly observed unverified public endpoint".to_string());
    }

    let final_score = score.min(100) as u8;

    // Multicast / LinkLocal traffic with zero anomaly signals stays benign and unqueued.
    if matches!(scope, IpScope::Multicast | IpScope::LinkLocal) && final_score == 0 {
        return HeuristicEval {
            score: 0,
            reasons,
            initial_verdict: TrustVerdict::VerifiedBenign,
            should_queue: false,
            should_ai_assess: false,
        };
    }

    // Queue if score meets threshold (and for non-public traffic, require a positive signal > 0
    // so --queue-threshold 0 only sweeps unverified public endpoints, not routine LAN chatter).
    let should_queue = if is_public {
        final_score >= input.queue_threshold
    } else {
        final_score > 0 && final_score >= input.queue_threshold
    };

    let should_ai_assess = should_queue && input.ai_enabled;

    let initial_verdict = if should_queue {
        if input.ai_enabled {
            TrustVerdict::PendingAi
        } else if final_score >= 75 {
            TrustVerdict::Threat
        } else if final_score >= 45 {
            TrustVerdict::Suspicious
        } else {
            TrustVerdict::Unverified
        }
    } else if is_public {
        TrustVerdict::Unverified
    } else {
        TrustVerdict::VerifiedBenign
    };

    HeuristicEval {
        score: final_score,
        reasons,
        initial_verdict,
        should_queue,
        should_ai_assess,
    }
}

fn score_port(
    port: u16,
    direction: Direction,
    scope: IpScope,
    has_hostname: bool,
    is_likely_inbound_reply: bool,
    score: &mut u16,
    reasons: &mut Vec<String>,
) {
    if is_likely_inbound_reply {
        return;
    }
    let is_public = scope == IpScope::Public;

    match port {
        4444 => {
            *score += 35;
            reasons.push("High-risk port 4444 (Metasploit / reverse shell)".to_string());
        }
        1337 | 31337 => {
            *score += 35;
            reasons.push(format!("High-risk backdoor/C2 port {}", port));
        }
        5555 => {
            *score += 35;
            reasons.push("High-risk port 5555 (ADB / remote backdoor)".to_string());
        }
        6667 | 6697 => {
            *score += 35;
            reasons.push(format!("High-risk IRC/C2 port {}", port));
        }
        9001 | 9050 | 9150 => {
            *score += 35;
            reasons.push(format!("High-risk Tor/anonymizer/C2 port {}", port));
        }
        23 => {
            *score += 35;
            reasons.push("High-risk plaintext Telnet port 23".to_string());
        }
        445 => {
            if is_public {
                *score += 40;
                reasons.push("High-risk SMB port 445 over public internet".to_string());
            } else if direction == Direction::Inbound {
                *score += 10;
                reasons.push("Inbound LAN SMB port 445 connection".to_string());
            }
        }
        3389 => {
            if is_public {
                *score += 30;
                reasons.push("High-risk RDP port 3389 over public internet".to_string());
            } else if direction == Direction::Inbound {
                *score += 15;
                reasons.push("Inbound RDP port 3389 connection".to_string());
            }
        }
        5900..=5909 => {
            if is_public {
                *score += 30;
                reasons.push(format!("High-risk VNC port {} over public internet", port));
            } else if direction == Direction::Inbound {
                *score += 15;
                reasons.push(format!("Inbound VNC port {} connection", port));
            }
        }
        8080 | 8443 | 8888 => {
            if is_public {
                *score += 15;
                reasons.push(format!(
                    "Alternate HTTP/proxy/C2 port {} on public endpoint",
                    port
                ));
            }
        }
        135 | 137 | 138 | 139 => {
            if is_public {
                *score += 30;
                reasons.push(format!("Exposed RPC/NetBIOS port {} on public IP", port));
            }
        }
        1433 | 3306 | 5432 | 6379 | 27017 => {
            if is_public {
                *score += 20;
                reasons.push(format!("Direct database port {} on public IP", port));
            }
        }
        22 => {
            if is_public {
                if direction == Direction::Inbound {
                    *score += 25;
                    reasons.push("Inbound public SSH port 22".to_string());
                } else if !has_hostname {
                    *score += 10;
                    reasons.push("Outbound SSH port 22 to raw public IP".to_string());
                }
            }
        }
        _ => {
            if is_public && !is_standard_service_port(port) && port != 0 {
                *score += 10;
                reasons.push(format!("Unusual external port {}", port));
            }
        }
    }
}

fn score_process(
    process: Option<&ProcessInfo>,
    scope: IpScope,
    effective_port: u16,
    has_hostname: bool,
    score: &mut u16,
    reasons: &mut Vec<String>,
) {
    let is_external = matches!(scope, IpScope::Public | IpScope::VpnOrCgnat);

    match process {
        Some(proc_info) => {
            let name_lower = proc_info.name.to_ascii_lowercase();
            let path_lower = proc_info
                .exe_path
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();

            // Check suspicious binary execution directories.
            if !path_lower.is_empty() {
                if path_lower.contains("\\appdata\\local\\temp\\")
                    || path_lower.contains("\\temp\\")
                    || path_lower.contains("/temp/")
                    || path_lower.contains("\\downloads\\")
                    || path_lower.contains("/downloads/")
                    || path_lower.contains("\\users\\public\\")
                    || path_lower.contains("\\public\\")
                    || path_lower.contains("$recycle.bin")
                {
                    *score += 35;
                    reasons.push(format!(
                        "Suspicious executable directory: {}",
                        proc_info.exe_path.as_deref().unwrap_or(&proc_info.name)
                    ));
                }
            }

            // Check LOLBins / scripting shells making external connections.
            if is_lolbin_process(&name_lower) {
                if is_external {
                    *score += 35;
                    reasons.push(format!(
                        "Scripting/LOLBin process '{}' making external connection",
                        proc_info.name
                    ));
                } else if scope == IpScope::PrivateLan {
                    *score += 15;
                    reasons.push(format!(
                        "Scripting/LOLBin process '{}' making LAN connection",
                        proc_info.name
                    ));
                }
            } else if (name_lower == "unknown" || name_lower.starts_with("pid:"))
                && scope == IpScope::Public
                && !is_standard_service_port(effective_port)
            {
                *score += 20;
                reasons.push(format!(
                    "Unattributed process '{}' on unusual port {}",
                    proc_info.name, effective_port
                ));
            }
        }
        None => {
            if scope == IpScope::Public && !is_standard_service_port(effective_port) {
                *score += 20;
                reasons.push(format!(
                    "Missing/unknown process attribution on unusual port {}",
                    effective_port
                ));
            } else if scope == IpScope::Public && !has_hostname {
                *score += 5;
                reasons.push("Missing process attribution on unverified public IP".to_string());
            }
        }
    }
}

fn is_lolbin_process(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "powershell.exe"
            | "powershell"
            | "pwsh.exe"
            | "pwsh"
            | "cmd.exe"
            | "cmd"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "certutil.exe"
            | "bitsadmin.exe"
            | "msiexec.exe"
            | "wmic.exe"
            | "msbuild.exe"
            | "installutil.exe"
            | "nc.exe"
            | "ncat.exe"
            | "nmap.exe"
    )
}

fn is_standard_service_port(port: u16) -> bool {
    matches!(
        port,
        53 | 80 | 123 | 443 | 465 | 587 | 853 | 993 | 995 | 3478 | 5222 | 5228 | 5349 | 5353 | 19302
    )
}

fn is_sensitive_inbound_port(port: u16) -> bool {
    matches!(
        port,
        22 | 23 | 135 | 139 | 445 | 1337 | 3389 | 4444 | 5555 | 5900 | 6667 | 8080 | 8443 | 9001 | 9050 | 31337
    )
}

fn is_well_known_dns_resolver(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [1, 1, 1, 1]
                | [1, 0, 0, 1]
                | [8, 8, 8, 8]
                | [8, 8, 4, 4]
                | [9, 9, 9, 9]
                | [149, 112, 112, 112]
                | [208, 67, 222, 222]
                | [208, 67, 220, 220]
        ),
        IpAddr::V6(v6) => {
            let s = v6.to_string();
            matches!(
                s.as_str(),
                "2606:4700:4700::1111"
                    | "2606:4700:4700::1001"
                    | "2001:4860:4860::8888"
                    | "2001:4860:4860::8844"
            )
        }
    }
}

fn is_unsolicited_syn(tcp_flags: Option<&str>) -> bool {
    if let Some(flags) = tcp_flags {
        let upper = flags.trim().to_ascii_uppercase();
        upper == "SYN"
    } else {
        false
    }
}

fn detect_tcp_or_scan_anomaly(tcp_flags: Option<&str>, note: Option<&str>) -> Option<String> {
    if let Some(flags) = tcp_flags {
        let upper = flags.to_ascii_uppercase();
        let has_syn = upper.contains("SYN");
        let has_fin = upper.contains("FIN");
        let has_rst = upper.contains("RST");
        let has_psh = upper.contains("PSH");
        let has_urg = upper.contains("URG");

        if upper == "NULL" || upper == "NONE" || upper.trim().is_empty() {
            return Some("TCP Null scan flag anomaly (no flags set)".to_string());
        }
        if has_fin && has_psh && has_urg {
            return Some(format!("TCP Xmas scan flag anomaly ({})", flags));
        }
        if has_syn && has_fin {
            return Some(format!("Invalid TCP SYN+FIN flag anomaly ({})", flags));
        }
        if has_syn && has_rst {
            return Some(format!("Invalid TCP SYN+RST flag anomaly ({})", flags));
        }
    }

    if let Some(note_str) = note {
        let lower = note_str.to_ascii_lowercase();
        if lower.contains("xmas")
            || lower.contains("null scan")
            || lower.contains("flag anomaly")
            || lower.contains("port scan")
            || lower.contains("malformed")
        {
            return Some(format!("Packet/scan anomaly: {}", note_str));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn base_input(ip: IpAddr, port: u16) -> HeuristicInput<'static> {
        HeuristicInput {
            direction: Direction::Outbound,
            protocol: Protocol::Tls,
            remote_ip: ip,
            remote_port: port,
            local_port: 54321,
            hostname: None,
            process: None,
            tcp_flags: None,
            note: None,
            related_errors: 0,
            distinct_ports_contacted: 1,
            is_allowlisted: false,
            is_user_flagged_threat: false,
            queue_threshold: 15,
            ai_enabled: true,
        }
    }

    #[test]
    fn classifies_ip_scopes_accurately() {
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            IpScope::Loopback
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            IpScope::Loopback
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165))),
            IpScope::PrivateLan
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(172, 20, 5, 1))),
            IpScope::PrivateLan
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
            IpScope::PrivateLan
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(192, 168, 4, 6))),
            IpScope::VpnOrCgnat
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(100, 100, 10, 2))),
            IpScope::VpnOrCgnat
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(169, 254, 12, 34))),
            IpScope::LinkLocal
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251))),
            IpScope::Multicast
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78))),
            IpScope::Public
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V6("fe80::1".parse().unwrap())),
            IpScope::LinkLocal
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V6("fc00::42".parse().unwrap())),
            IpScope::PrivateLan
        );
        assert_eq!(
            classify_ip_scope(IpAddr::V6("ff02::fb".parse().unwrap())),
            IpScope::Multicast
        );
    }

    #[test]
    fn loopback_traffic_is_low_noise_and_not_queued() {
        let mut input = base_input(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 4444);
        input.protocol = Protocol::Tcp;
        let eval = evaluate_traffic(&input);
        assert_eq!(eval.score, 0);
        assert_eq!(eval.initial_verdict, TrustVerdict::VerifiedBenign);
        assert!(!eval.should_queue);
        assert!(!eval.should_ai_assess);
    }

    #[test]
    fn benign_https_with_domain_stays_below_default_threshold() {
        let chrome = ProcessInfo {
            pid: 4242,
            name: "chrome.exe".to_string(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        };
        let mut input = base_input(IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78)), 443);
        input.hostname = Some("www.google.com");
        input.process = Some(&chrome);

        let eval = evaluate_traffic(&input);
        assert!(eval.score < 15, "expected low score, got {}", eval.score);
        assert!(!eval.should_queue);
        assert!(!eval.should_ai_assess);

        // With queue_threshold = 0, unverified public traffic IS queued for verification.
        input.queue_threshold = 0;
        let eval_zero = evaluate_traffic(&input);
        assert!(eval_zero.should_queue);
        assert!(eval_zero.should_ai_assess);
        assert_eq!(eval_zero.initial_verdict, TrustVerdict::PendingAi);
    }

    #[test]
    fn suspicious_temp_dir_exe_on_port_4444_scores_high_and_queues() {
        let drop_exe = ProcessInfo {
            pid: 9999,
            name: "upd_svc.exe".to_string(),
            exe_path: Some(r"C:\Users\mdeez\AppData\Local\Temp\upd_svc.exe".to_string()),
        };
        let mut input = base_input(IpAddr::V4(Ipv4Addr::new(185, 220, 101, 42)), 4444);
        input.protocol = Protocol::Tcp;
        input.process = Some(&drop_exe);
        input.related_errors = 5;

        let eval = evaluate_traffic(&input);
        assert!(eval.score >= 80, "expected >= 80, got {}", eval.score);
        assert!(eval.should_queue);
        assert!(eval.should_ai_assess);
        assert_eq!(eval.initial_verdict, TrustVerdict::PendingAi);
        assert!(eval.reasons.iter().any(|r| r.contains("4444")));
        assert!(eval.reasons.iter().any(|r| r.contains("Temp")));

        // In heuristic-only mode (ai_enabled = false), immediately classified as Threat.
        input.ai_enabled = false;
        let eval_heur = evaluate_traffic(&input);
        assert_eq!(eval_heur.initial_verdict, TrustVerdict::Threat);
        assert!(!eval_heur.should_ai_assess);
    }

    #[test]
    fn powershell_external_connection_is_flagged_and_queued() {
        let ps = ProcessInfo {
            pid: 5150,
            name: "powershell.exe".to_string(),
            exe_path: Some(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
            ),
        };
        let mut input = base_input(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 443);
        input.hostname = Some("payload.example.com");
        input.process = Some(&ps);

        let eval = evaluate_traffic(&input);
        assert!(eval.score >= 35, "expected >= 35, got {}", eval.score);
        assert!(eval.should_queue);
        assert!(eval.should_ai_assess);
        assert!(eval.reasons.iter().any(|r| r.contains("powershell.exe")));
    }

    #[test]
    fn port_scan_fan_out_and_tcp_anomaly_trigger_high_score() {
        let mut input = base_input(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 54321);
        input.direction = Direction::Inbound;
        input.protocol = Protocol::Tcp;
        input.local_port = 3389;
        input.distinct_ports_contacted = 6;
        input.tcp_flags = Some("FIN,PSH,URG");

        let eval = evaluate_traffic(&input);
        assert!(eval.score >= 90, "expected >= 90, got {}", eval.score);
        assert!(eval.should_queue);
        assert!(eval.reasons.iter().any(|r| r.contains("Port-scan fan-out")));
        assert!(eval.reasons.iter().any(|r| r.contains("Xmas")));
    }

    #[test]
    fn allowlisted_endpoint_returns_verified_benign_zero_score() {
        let mut input = base_input(IpAddr::V4(Ipv4Addr::new(185, 220, 101, 42)), 4444);
        input.is_allowlisted = true;
        let eval = evaluate_traffic(&input);
        assert_eq!(eval.score, 0);
        assert_eq!(eval.initial_verdict, TrustVerdict::VerifiedBenign);
        assert!(!eval.should_queue);
        assert!(!eval.should_ai_assess);
    }

    #[test]
    fn stun_and_ntp_inbound_replies_are_recognized_as_standard_services() {
        let mut stun_reply = base_input(IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129)), 19302);
        stun_reply.direction = Direction::Inbound;
        stun_reply.protocol = Protocol::Udp;
        stun_reply.local_port = 49412;
        stun_reply.hostname = Some("stun.l.google.com");
        let eval_stun = evaluate_traffic(&stun_reply);
        assert!(eval_stun.score < 15, "reasons: {:?}", eval_stun.reasons);
        assert!(!eval_stun.should_queue);
        assert!(!eval_stun.reasons.iter().any(|r| r.contains("Unusual external port") || r.contains("Unexpected inbound")));

        let mut ntp_out = base_input(IpAddr::V4(Ipv4Addr::new(162, 159, 200, 1)), 123);
        ntp_out.direction = Direction::Outbound;
        ntp_out.protocol = Protocol::Udp;
        ntp_out.hostname = Some("time.cloudflare.com");
        let eval_ntp = evaluate_traffic(&ntp_out);
        assert!(eval_ntp.score < 15, "reasons: {:?}", eval_ntp.reasons);
        assert!(!eval_ntp.should_queue);
        assert!(!eval_ntp.reasons.iter().any(|r| r.contains("Unusual external port")));
    }
}
