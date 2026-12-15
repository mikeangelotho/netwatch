use chrono::Utc;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::capture::next_event_id;
use crate::types::{
    CaptureEvent, Direction, ErrorKind, InterfaceMetrics, NetworkError, ProcessInfo, Protocol,
    Severity, TrafficEvent,
};

const LOCAL_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
const GATEWAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

/// Spawns a deterministic, realistic synthetic network traffic & error generator for `--demo` mode.
///
/// Immediately seeds benign traffic, DNS mappings, interface metrics, and multi-stage threat/error
/// scenarios (Temp-dir port 4444 C2, inbound port scan, PowerShell DGA NXDOMAIN burst, raw-IP 8443
/// beacon, HTTP 503/404, and ICMP unreachable) so all UI tabs and AI triage work immediately.
pub fn spawn_demo_generator(tx: mpsc::Sender<CaptureEvent>, shutdown: Arc<AtomicBool>) {
    tokio::spawn(async move {
        let mut rng = StdRng::seed_from_u64(0x4E45_5457_4154_4348); // Deterministic seed ("NETWATCH")

        let proc_chrome = ProcessInfo {
            pid: 4120,
            name: "chrome.exe".to_string(),
            exe_path: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()),
        };
        let proc_vscode = ProcessInfo {
            pid: 6288,
            name: "Code.exe".to_string(),
            exe_path: Some(
                r"C:\Users\Analyst\AppData\Local\Programs\Microsoft VS Code\Code.exe".to_string(),
            ),
        };
        let proc_slack = ProcessInfo {
            pid: 7412,
            name: "slack.exe".to_string(),
            exe_path: Some(r"C:\Users\Analyst\AppData\Local\slack\slack.exe".to_string()),
        };
        let proc_svchost = ProcessInfo {
            pid: 1244,
            name: "svchost.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
        };
        let proc_temp_c2 = ProcessInfo {
            pid: 9418,
            name: "svc_update.exe".to_string(),
            exe_path: Some(r"C:\Users\Analyst\AppData\Local\Temp\svc_update.exe".to_string()),
        };
        let proc_powershell = ProcessInfo {
            pid: 8832,
            name: "powershell.exe".to_string(),
            exe_path: Some(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
            ),
        };
        let proc_rundll = ProcessInfo {
            pid: 10244,
            name: "rundll32.exe".to_string(),
            exe_path: Some(r"C:\Windows\System32\rundll32.exe".to_string()),
        };

        // Pre-seed DNS mappings for well-known benign destinations
        let dns_seeds: &[(IpAddr, &str)] = &[
            (IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)), "github.com"),
            (IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)), "api.openai.com"),
            (IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78)), "www.google.com"),
            (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "one.one.one.one"),
            (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), "dns.google"),
            (
                IpAddr::V4(Ipv4Addr::new(13, 107, 246, 69)),
                "update.code.visualstudio.com",
            ),
            (
                IpAddr::V4(Ipv4Addr::new(34, 225, 193, 10)),
                "wss-primary.slack.com",
            ),
            (
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
                "legacy-api.partner-net.org",
            ),
        ];

        for &(ip, domain) in dns_seeds {
            let _ = tx.try_send(CaptureEvent::DnsMapping {
                ip,
                domain: domain.to_string(),
            });
        }

        let _ = tx.try_send(CaptureEvent::CaptureNotice(
            "Demo simulation active: streaming benign apps + synthetic threat/error scenarios."
                .to_string(),
        ));

        // Emit initial interface metrics immediately
        emit_demo_interfaces(&tx, 148_000, 42_000, 1, 2);

        // --- Initial showcase wave (ensures every tab & AI queue is populated within <500ms) ---

        // 1. Benign HTTPS & DNS flows
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Dns,
            LOCAL_IP,
            54102,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            78,
            None,
            None,
            Some("github.com".into()),
            Some(proc_svchost.clone()),
            Some("DNS Query: github.com".into()),
        );
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Tls,
            LOCAL_IP,
            54110,
            IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)),
            443,
            18_420,
            Some("PSH,ACK".into()),
            Some("ESTABLISHED".into()),
            Some("github.com".into()),
            Some(proc_chrome.clone()),
            Some("TLS SNI: github.com".into()),
        );
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Tls,
            LOCAL_IP,
            54118,
            IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)),
            443,
            9_640,
            Some("PSH,ACK".into()),
            Some("ESTABLISHED".into()),
            Some("api.openai.com".into()),
            Some(proc_chrome.clone()),
            Some("TLS SNI: api.openai.com".into()),
        );
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Tls,
            LOCAL_IP,
            54125,
            IpAddr::V4(Ipv4Addr::new(13, 107, 246, 69)),
            443,
            5_120,
            Some("PSH,ACK".into()),
            Some("ESTABLISHED".into()),
            Some("update.code.visualstudio.com".into()),
            Some(proc_vscode.clone()),
            Some("TLS SNI: update.code.visualstudio.com".into()),
        );
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Tls,
            LOCAL_IP,
            54130,
            IpAddr::V4(Ipv4Addr::new(34, 225, 193, 10)),
            443,
            3_890,
            Some("PSH,ACK".into()),
            Some("ESTABLISHED".into()),
            Some("wss-primary.slack.com".into()),
            Some(proc_slack.clone()),
            Some("TLS SNI: wss-primary.slack.com".into()),
        );

        // 2. Threat Scenario A: Outbound port 4444 from Temp-dir binary to raw public IP
        let c2_ip = IpAddr::V4(Ipv4Addr::new(185, 220, 101, 42));
        for i in 0..3u16 {
            emit_traffic(
                &tx,
                Direction::Outbound,
                Protocol::Tcp,
                LOCAL_IP,
                55100 + i,
                c2_ip,
                4444,
                1_480,
                Some("PSH,ACK".into()),
                Some("ESTABLISHED".into()),
                None,
                Some(proc_temp_c2.clone()),
                Some("Outbound raw-IP TCP to port 4444".into()),
            );
        }
        emit_error(
            &tx,
            Severity::Medium,
            ErrorKind::TcpReset,
            Some(c2_ip),
            Some(4444),
            Some(LOCAL_IP),
            Some(55100),
            None,
            Some(proc_temp_c2.clone()),
            "TCP connection reset (RST) from 185.220.101.42:4444".to_string(),
        );

        // 3. Threat Scenario B: Inbound rapid port scan from 198.51.100.77
        let scanner_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let scan_ports: [u16; 6] = [22, 23, 445, 3389, 5900, 8080];
        for (idx, &dport) in scan_ports.iter().enumerate() {
            let flags = if idx == 0 { "FIN,PSH,URG" } else { "SYN" };
            emit_traffic(
                &tx,
                Direction::Inbound,
                Protocol::Tcp,
                scanner_ip,
                40200 + idx as u16,
                LOCAL_IP,
                dport,
                60,
                Some(flags.into()),
                Some("SYN_RCVD".into()),
                None,
                None,
                Some(format!("Inbound probe on port {}", dport)),
            );
        }
        emit_error(
            &tx,
            Severity::High,
            ErrorKind::TcpFlagAnomaly,
            Some(scanner_ip),
            Some(40200),
            Some(LOCAL_IP),
            Some(22),
            None,
            None,
            "TCP Xmas scan anomaly detected (FIN,PSH,URG) 198.51.100.77:40200 -> 192.168.1.42:22"
                .to_string(),
        );
        emit_error(
            &tx,
            Severity::High,
            ErrorKind::PortScanDetected,
            Some(scanner_ip),
            None,
            Some(LOCAL_IP),
            Some(3389),
            None,
            None,
            "Rapid inbound port scan from 198.51.100.77 across 6 sensitive ports (22, 23, 445, 3389, 5900, 8080)"
                .to_string(),
        );

        // 4. Threat Scenario C: PowerShell DGA DNS NXDOMAIN burst
        let dns_google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let dga_domains = [
            "xj82k9q.top",
            "m4z91pqa.xyz",
            "q7w8v2n1.ru",
            "k3f9x2mb.top",
            "z9p1v8ck.xyz",
        ];
        for (idx, &dom) in dga_domains.iter().enumerate() {
            emit_traffic(
                &tx,
                Direction::Outbound,
                Protocol::Dns,
                LOCAL_IP,
                56300 + idx as u16,
                dns_google,
                53,
                84,
                None,
                None,
                Some(dom.to_string()),
                Some(proc_powershell.clone()),
                Some(format!("DNS NXDOMAIN: {}", dom)),
            );
            emit_error(
                &tx,
                Severity::Medium,
                ErrorKind::DnsNxdomain,
                Some(dns_google),
                Some(53),
                Some(LOCAL_IP),
                Some(56300 + idx as u16),
                Some(dom.to_string()),
                Some(proc_powershell.clone()),
                format!("DNS NXDOMAIN for '{}' (queried by powershell.exe)", dom),
            );
        }

        // 5. Threat Scenario D: Raw-IP HTTPS beacon on port 8443 from rundll32.exe
        let beacon_ip = IpAddr::V4(Ipv4Addr::new(45, 155, 205, 233));
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Tls,
            LOCAL_IP,
            57801,
            beacon_ip,
            8443,
            2_140,
            Some("PSH,ACK".into()),
            Some("ESTABLISHED".into()),
            None,
            Some(proc_rundll.clone()),
            Some("TLS connection to raw IP without SNI on port 8443".into()),
        );

        // 6. HTTP 503 & ICMP Unreachable errors
        let http_partner = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        emit_traffic(
            &tx,
            Direction::Outbound,
            Protocol::Http,
            LOCAL_IP,
            58012,
            http_partner,
            80,
            512,
            Some("PSH,ACK".into()),
            Some("ESTABLISHED".into()),
            Some("legacy-api.partner-net.org".into()),
            Some(proc_chrome.clone()),
            Some("HTTP GET legacy-api.partner-net.org/v1/status".into()),
        );
        emit_error(
            &tx,
            Severity::Medium,
            ErrorKind::HttpServerError,
            Some(http_partner),
            Some(80),
            Some(LOCAL_IP),
            Some(58012),
            Some("legacy-api.partner-net.org".to_string()),
            Some(proc_chrome.clone()),
            "HTTP 503 Service Unavailable from 203.0.113.55:80".to_string(),
        );
        emit_traffic(
            &tx,
            Direction::Inbound,
            Protocol::Icmp,
            GATEWAY_IP,
            0,
            LOCAL_IP,
            0,
            70,
            None,
            None,
            None,
            None,
            Some("ICMP Dest Unreachable: Port Unreachable for 198.51.100.77:4444".into()),
        );
        emit_error(
            &tx,
            Severity::Medium,
            ErrorKind::IcmpUnreachable,
            Some(GATEWAY_IP),
            None,
            Some(scanner_ip),
            Some(4444),
            None,
            None,
            "ICMP Dest Unreachable: Port Unreachable (type 3, code 3) for original dst 198.51.100.77:4444"
                .to_string(),
        );

        // --- Continuous live simulation loop ---
        let mut tick: u64 = 0;
        let mut ticker = tokio::time::interval(Duration::from_millis(450));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let benign_targets = [
            (
                IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)),
                443u16,
                "github.com",
                Protocol::Tls,
                &proc_chrome,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)),
                443u16,
                "api.openai.com",
                Protocol::Tls,
                &proc_chrome,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78)),
                443u16,
                "www.google.com",
                Protocol::Tls,
                &proc_chrome,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(13, 107, 246, 69)),
                443u16,
                "update.code.visualstudio.com",
                Protocol::Tls,
                &proc_vscode,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(34, 225, 193, 10)),
                443u16,
                "wss-primary.slack.com",
                Protocol::Tls,
                &proc_slack,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                53u16,
                "one.one.one.one",
                Protocol::Dns,
                &proc_svchost,
            ),
        ];

        loop {
            ticker.tick().await;
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            tick = tick.wrapping_add(1);

            // Realistic benign activity each tick
            let idx = (tick as usize) % benign_targets.len();
            let (dst_ip, dst_port, domain, proto, proc_ref) = benign_targets[idx];
            let sport = rng.gen_range(49200..61000);
            let bytes = match proto {
                Protocol::Dns => rng.gen_range(64..180),
                _ => rng.gen_range(480..24_000),
            };
            let is_inbound = tick % 3 == 0 && proto == Protocol::Tls;
            if is_inbound {
                emit_traffic(
                    &tx,
                    Direction::Inbound,
                    proto,
                    dst_ip,
                    dst_port,
                    LOCAL_IP,
                    sport,
                    bytes,
                    Some("PSH,ACK".into()),
                    Some("ESTABLISHED".into()),
                    Some(domain.to_string()),
                    Some(proc_ref.clone()),
                    Some(format!("TLS response from {}", domain)),
                );
            } else {
                emit_traffic(
                    &tx,
                    Direction::Outbound,
                    proto,
                    LOCAL_IP,
                    sport,
                    dst_ip,
                    dst_port,
                    bytes,
                    if proto == Protocol::Dns {
                        None
                    } else {
                        Some("PSH,ACK".into())
                    },
                    if proto == Protocol::Dns {
                        None
                    } else {
                        Some("ESTABLISHED".into())
                    },
                    Some(domain.to_string()),
                    Some(proc_ref.clone()),
                    Some(if proto == Protocol::Dns {
                        format!("DNS Query: {}", domain)
                    } else {
                        format!("TLS SNI: {}", domain)
                    }),
                );
            }

            // Periodic interface throughput updates (every ~2 ticks / ~900ms)
            if tick % 2 == 0 {
                let rx_bps = rng.gen_range(65_000..420_000);
                let tx_bps = rng.gen_range(18_000..135_000);
                emit_demo_interfaces(&tx, rx_bps, tx_bps, 1, 2);
            }

            // Periodic threat & error heartbeats so live stream and counters stay active
            match tick % 16 {
                4 => {
                    // C2 heartbeat on port 4444
                    emit_traffic(
                        &tx,
                        Direction::Outbound,
                        Protocol::Tcp,
                        LOCAL_IP,
                        55104,
                        c2_ip,
                        4444,
                        rng.gen_range(180..920),
                        Some("PSH,ACK".into()),
                        Some("ESTABLISHED".into()),
                        None,
                        Some(proc_temp_c2.clone()),
                        Some("C2 beacon heartbeat to 185.220.101.42:4444".into()),
                    );
                }
                8 => {
                    // Raw-IP 8443 beacon from rundll32
                    emit_traffic(
                        &tx,
                        Direction::Outbound,
                        Protocol::Tls,
                        LOCAL_IP,
                        57801,
                        beacon_ip,
                        8443,
                        rng.gen_range(320..1_600),
                        Some("PSH,ACK".into()),
                        Some("ESTABLISHED".into()),
                        None,
                        Some(proc_rundll.clone()),
                        Some("Periodic raw-IP TLS beacon on port 8443".into()),
                    );
                }
                11 => {
                    // Additional DGA NXDOMAIN from PowerShell
                    let suffix = rng.gen_range(1000..9999);
                    let dga = format!("v{}xq9k.top", suffix);
                    emit_traffic(
                        &tx,
                        Direction::Outbound,
                        Protocol::Dns,
                        LOCAL_IP,
                        rng.gen_range(56310..56999),
                        dns_google,
                        53,
                        86,
                        None,
                        None,
                        Some(dga.clone()),
                        Some(proc_powershell.clone()),
                        Some(format!("DNS NXDOMAIN: {}", dga)),
                    );
                    emit_error(
                        &tx,
                        Severity::Low,
                        ErrorKind::DnsNxdomain,
                        Some(dns_google),
                        Some(53),
                        Some(LOCAL_IP),
                        None,
                        Some(dga.clone()),
                        Some(proc_powershell.clone()),
                        format!("DNS NXDOMAIN for '{}'", dga),
                    );
                }
                14 => {
                    // Periodic inbound probe + HTTP 404
                    let probe_port = scan_ports[(tick as usize) % scan_ports.len()];
                    emit_traffic(
                        &tx,
                        Direction::Inbound,
                        Protocol::Tcp,
                        scanner_ip,
                        rng.gen_range(40300..49000),
                        LOCAL_IP,
                        probe_port,
                        60,
                        Some("SYN".into()),
                        Some("SYN_RCVD".into()),
                        None,
                        None,
                        Some(format!("Repeated inbound probe on port {}", probe_port)),
                    );
                    emit_error(
                        &tx,
                        Severity::Low,
                        ErrorKind::HttpClientError,
                        Some(http_partner),
                        Some(80),
                        Some(LOCAL_IP),
                        Some(58012),
                        Some("legacy-api.partner-net.org".to_string()),
                        Some(proc_chrome.clone()),
                        "HTTP 404 Not Found from 203.0.113.55:80".to_string(),
                    );
                }
                _ => {}
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn emit_traffic(
    tx: &mpsc::Sender<CaptureEvent>,
    direction: Direction,
    protocol: Protocol,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    bytes: u64,
    tcp_flags: Option<String>,
    tcp_state: Option<String>,
    hostname: Option<String>,
    process: Option<ProcessInfo>,
    note: Option<String>,
) {
    let _ = tx.try_send(CaptureEvent::Traffic(TrafficEvent {
        id: next_event_id(),
        timestamp: Utc::now(),
        direction,
        protocol,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        bytes,
        packets: 1,
        tcp_flags,
        tcp_state,
        hostname,
        process,
        interface_name: Some("Wi-Fi (Demo)".to_string()),
        note,
    }));
}

#[allow(clippy::too_many_arguments)]
fn emit_error(
    tx: &mpsc::Sender<CaptureEvent>,
    severity: Severity,
    kind: ErrorKind,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    domain: Option<String>,
    process: Option<ProcessInfo>,
    detail: String,
) {
    let _ = tx.try_send(CaptureEvent::Error(NetworkError {
        id: next_event_id(),
        timestamp: Utc::now(),
        severity,
        kind,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        domain,
        process,
        detail,
    }));
}

fn emit_demo_interfaces(
    tx: &mpsc::Sender<CaptureEvent>,
    rx_bps: u64,
    tx_bps: u64,
    in_errors: u64,
    in_discards: u64,
) {
    let _ = tx.try_send(CaptureEvent::InterfaceUpdate(vec![InterfaceMetrics {
        name: "Wi-Fi (Demo)".to_string(),
        local_ips: vec![LOCAL_IP],
        rx_bytes_per_sec: rx_bps,
        tx_bytes_per_sec: tx_bps,
        rx_packets_per_sec: (rx_bps / 720).max(1),
        tx_packets_per_sec: (tx_bps / 540).max(1),
        in_errors,
        out_errors: 0,
        in_discards,
        out_discards: 0,
    }]));
}
