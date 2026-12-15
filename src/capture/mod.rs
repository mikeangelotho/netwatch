pub mod demo;
pub mod iphelper;
pub mod raw_socket;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::config::{AppConfig, CaptureModePreference};
use crate::types::{CaptureEvent, CaptureMode};

static NEXT_EVENT_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonic, non-zero event identifier for captured traffic and error events.
#[inline]
pub(crate) fn next_event_id() -> u64 {
    NEXT_EVENT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Handle controlling the lifetime of the active network capture subsystem.
pub struct CaptureHandle {
    pub is_admin: bool,
    pub initial_mode: CaptureMode,
    pub local_ips: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    shutdown: Arc<AtomicBool>,
}

impl CaptureHandle {
    /// Signal all capture threads and polling tasks to terminate cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct AdapterFilterResult {
    adapters: Vec<iphelper::LocalAdapterInfo>,
    ipv4_ifaces: Vec<(String, Ipv4Addr)>,
    notice: Option<String>,
}

fn apply_interface_filter(
    adapters: Vec<iphelper::LocalAdapterInfo>,
    ipv4_ifaces: Vec<(String, Ipv4Addr)>,
    interface_filter: &str,
) -> AdapterFilterResult {
    let needle_raw = interface_filter.trim();
    if needle_raw.is_empty() {
        return AdapterFilterResult {
            adapters,
            ipv4_ifaces,
            notice: None,
        };
    }

    let needle = needle_raw.to_ascii_lowercase();
    let matched_adapters: Vec<iphelper::LocalAdapterInfo> = adapters
        .iter()
        .filter(|a| a.name.to_ascii_lowercase().contains(&needle))
        .cloned()
        .collect();
    let matched_ipv4s: Vec<(String, Ipv4Addr)> = ipv4_ifaces
        .iter()
        .filter(|(name, _)| name.to_ascii_lowercase().contains(&needle))
        .cloned()
        .collect();

    if !matched_adapters.is_empty() || !matched_ipv4s.is_empty() {
        let mut names: Vec<String> = Vec::new();
        for a in &matched_adapters {
            if !names.contains(&a.name) {
                names.push(a.name.clone());
            }
        }
        for (name, _) in &matched_ipv4s {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        AdapterFilterResult {
            adapters: matched_adapters,
            ipv4_ifaces: matched_ipv4s,
            notice: Some(format!(
                "Interface filter '{}' active: monitoring {} matching adapter(s) ({})",
                needle_raw,
                names.len(),
                names.join(", ")
            )),
        }
    } else {
        AdapterFilterResult {
            adapters,
            ipv4_ifaces,
            notice: Some(format!(
                "Warning: interface filter '{}' matched 0 active adapters; falling back to all active adapters",
                needle_raw
            )),
        }
    }
}

/// Starts the Windows network interception subsystem.
///
/// - When `config.demo` or `CaptureModePreference::DemoSimulation` is enabled, runs deterministic
///   synthetic traffic/threat generation (`CaptureMode::DemoSimulation`).
/// - When `CaptureModePreference::ConnectionAndMibOnly` is configured, runs Windows IP Helper
///   connection polling + Kernel MIB telemetry without opening raw sockets even if elevated.
/// - Otherwise checks elevation: if elevated, starts raw IPv4 `SIO_RCVALL` capture threads
///   paired with full Windows IP Helper (IPv4/IPv6/VPN) connection polling & process correlation
///   (`CaptureMode::RawPacketAndProcess`).
/// - If not elevated (or if `SIO_RCVALL` is denied), falls back seamlessly to Windows IP Helper
///   connection polling + Kernel MIB error telemetry (`CaptureMode::ConnectionAndMib`).
pub fn start_capture(config: AppConfig, tx: mpsc::Sender<CaptureEvent>) -> CaptureHandle {
    let shutdown = Arc::new(AtomicBool::new(false));
    let is_admin = iphelper::is_elevated();

    if config.demo || config.capture_mode_pref == CaptureModePreference::DemoSimulation {
        let local_ips = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165))];
        let reason = if config.demo {
            "Demo simulation mode active (--demo).".to_string()
        } else {
            "Demo simulation mode active (configured in settings).".to_string()
        };
        let _ = tx.try_send(CaptureEvent::ModeChanged {
            mode: CaptureMode::DemoSimulation,
            reason,
        });
        demo::spawn_demo_generator(tx, Arc::clone(&shutdown));

        return CaptureHandle {
            is_admin,
            initial_mode: CaptureMode::DemoSimulation,
            local_ips,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            shutdown,
        };
    }

    let raw_ipv4_ifaces = iphelper::enumerate_local_ipv4s();
    let raw_adapters = iphelper::enumerate_active_adapters();
    let filtered = apply_interface_filter(raw_adapters, raw_ipv4_ifaces, &config.interface_filter);
    if let Some(notice) = filtered.notice {
        let _ = tx.try_send(CaptureEvent::CaptureNotice(notice));
    }
    let adapters = filtered.adapters;
    let ipv4_ifaces = filtered.ipv4_ifaces;

    let mut local_ips: Vec<IpAddr> = ipv4_ifaces.iter().map(|(_, ip)| IpAddr::V4(*ip)).collect();
    let mut dns_servers: Vec<IpAddr> = Vec::new();
    for adapter in &adapters {
        for ip in &adapter.all_ips {
            if !local_ips.contains(ip) {
                local_ips.push(*ip);
            }
        }
        for dns_ip in &adapter.dns_servers {
            if !dns_servers.contains(dns_ip) {
                dns_servers.push(*dns_ip);
            }
        }
    }

    let socket_map = iphelper::SocketOwnerMap::new();
    let rdns_enabled = config.enable_rdns && !config.no_rdns;
    let rdns = if rdns_enabled {
        iphelper::ReverseDnsHandle::spawn(tx.clone(), Arc::clone(&shutdown))
    } else {
        iphelper::ReverseDnsHandle::disabled()
    };
    let rdns_suffix = if rdns_enabled {
        " + rDNS"
    } else {
        " (rDNS disabled)"
    };

    let (initial_mode, reason, emit_connections) =
        if config.capture_mode_pref == CaptureModePreference::ConnectionAndMibOnly {
            (
                CaptureMode::ConnectionAndMib,
                format!(
                    "Connection+MIB Only mode configured (skipping raw sockets): using Windows IP Helper socket tables + Kernel MIB telemetry{}.",
                    rdns_suffix
                ),
                true,
            )
        } else if is_admin {
            match raw_socket::start_raw_capture(
                &ipv4_ifaces,
                local_ips.clone(),
                socket_map.clone(),
                rdns.clone(),
                tx.clone(),
                Arc::clone(&shutdown),
            ) {
                Ok(bound_count) => (
                    CaptureMode::RawPacketAndProcess,
                    format!(
                        "Elevated SIO_RCVALL raw packet capture on {} IPv4 interface(s) + full IP Helper (IPv4/IPv6/VPN) connection & process correlation{}.",
                        bound_count,
                        if rdns_enabled { "" } else { " (rDNS disabled)" }
                    ),
                    true,
                ),
                Err(err) => (
                    CaptureMode::ConnectionAndMib,
                    format!(
                        "Raw capture fallback ({}); using IP Helper connections + Kernel MIB{}. Launch elevated via scripts/run-admin.ps1 for raw packet/DNS/TLS-SNI capture.",
                        err, rdns_suffix
                    ),
                    true,
                ),
            }
        } else {
            (
                CaptureMode::ConnectionAndMib,
                format!(
                    "Standard user mode: using Windows IP Helper socket tables + Kernel MIB telemetry{}. Run scripts/run-admin.ps1 as Administrator for raw packet, DNS, and TLS SNI inspection.",
                    rdns_suffix
                ),
                true,
            )
        };

    iphelper::spawn_iphelper_poller(
        config.poll_ms,
        emit_connections,
        local_ips.clone(),
        config.interface_filter.clone(),
        socket_map,
        rdns,
        tx.clone(),
        Arc::clone(&shutdown),
    );

    let _ = tx.try_send(CaptureEvent::ModeChanged {
        mode: initial_mode,
        reason,
    });

    CaptureHandle {
        is_admin,
        initial_mode,
        local_ips,
        dns_servers,
        shutdown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_demo_capture_emits_rich_events_and_shuts_down_cleanly() {
        let mut cfg = AppConfig::default();
        cfg.demo = true;
        let (tx, mut rx) = mpsc::channel(256);

        let handle = start_capture(cfg, tx);
        assert_eq!(handle.initial_mode, CaptureMode::DemoSimulation);
        assert!(!handle.local_ips.is_empty());

        let mut traffic_count = 0usize;
        let mut error_count = 0usize;
        let mut dns_count = 0usize;
        let mut iface_count = 0usize;
        let mut saw_mode = false;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(750);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv()).await {
                Ok(Some(evt)) => match evt {
                    CaptureEvent::Traffic(_) => traffic_count += 1,
                    CaptureEvent::Error(_) => error_count += 1,
                    CaptureEvent::DnsMapping { .. } => dns_count += 1,
                    CaptureEvent::InterfaceUpdate(_) => iface_count += 1,
                    CaptureEvent::ModeChanged { mode, .. } => {
                        assert_eq!(mode, CaptureMode::DemoSimulation);
                        saw_mode = true;
                    }
                    CaptureEvent::CaptureNotice(_) => {}
                },
                _ => break,
            }
        }

        handle.shutdown();

        assert!(saw_mode);
        assert!(traffic_count >= 10, "expected >= 10 traffic events, got {}", traffic_count);
        assert!(error_count >= 5, "expected >= 5 error events, got {}", error_count);
        assert!(dns_count >= 5, "expected >= 5 dns mappings, got {}", dns_count);
        assert!(iface_count >= 1, "expected >= 1 interface update, got {}", iface_count);
    }

    #[tokio::test]
    async fn test_demo_capture_via_capture_mode_preference() {
        let mut cfg = AppConfig::default();
        cfg.demo = false;
        cfg.capture_mode_pref = CaptureModePreference::DemoSimulation;
        let (tx, mut rx) = mpsc::channel(64);

        let handle = start_capture(cfg, tx);
        assert_eq!(handle.initial_mode, CaptureMode::DemoSimulation);

        let first = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("mode event should arrive")
            .expect("channel open");
        match first {
            CaptureEvent::ModeChanged { mode, reason } => {
                assert_eq!(mode, CaptureMode::DemoSimulation);
                assert!(reason.contains("Demo simulation"));
            }
            other => panic!("expected ModeChanged, got {:?}", other),
        }

        handle.shutdown();
    }

    #[tokio::test]
    async fn test_connection_and_mib_only_skips_raw_capture_and_respects_rdns_toggle() {
        let mut cfg = AppConfig::default();
        cfg.demo = false;
        cfg.capture_mode_pref = CaptureModePreference::ConnectionAndMibOnly;
        cfg.enable_rdns = false;
        cfg.poll_ms = 500;
        let (tx, mut rx) = mpsc::channel(64);

        let handle = start_capture(cfg, tx);
        assert_eq!(handle.initial_mode, CaptureMode::ConnectionAndMib);

        let mut saw_mode = false;
        for _ in 0..4 {
            match tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv()).await {
                Ok(Some(CaptureEvent::ModeChanged { mode, reason })) => {
                    assert_eq!(mode, CaptureMode::ConnectionAndMib);
                    assert!(
                        reason.contains("Connection+MIB Only"),
                        "unexpected reason: {reason}"
                    );
                    assert!(
                        reason.contains("rDNS disabled"),
                        "expected rDNS disabled note in reason: {reason}"
                    );
                    saw_mode = true;
                    break;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        assert!(saw_mode, "expected ModeChanged event for ConnectionAndMibOnly");

        handle.shutdown();
    }

    #[test]
    fn test_apply_interface_filter_match_and_fallback() {
        let adapters = vec![
            iphelper::LocalAdapterInfo {
                if_index: 1,
                name: "Wi-Fi".to_string(),
                ipv4s: vec![Ipv4Addr::new(10, 0, 0, 165)],
                all_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165))],
                dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            },
            iphelper::LocalAdapterInfo {
                if_index: 2,
                name: "Ethernet 2".to_string(),
                ipv4s: vec![Ipv4Addr::new(192, 168, 1, 20)],
                all_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))],
                dns_servers: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
            },
        ];
        let ipv4s = vec![
            ("Wi-Fi".to_string(), Ipv4Addr::new(10, 0, 0, 165)),
            ("Ethernet 2".to_string(), Ipv4Addr::new(192, 168, 1, 20)),
        ];

        // 1. Empty filter -> untouched, no notice.
        let res_empty = apply_interface_filter(adapters.clone(), ipv4s.clone(), "");
        assert_eq!(res_empty.adapters.len(), 2);
        assert_eq!(res_empty.ipv4_ifaces.len(), 2);
        assert!(res_empty.notice.is_none());

        // 2. Case-insensitive substring match -> only Wi-Fi kept + active notice.
        let res_match = apply_interface_filter(adapters.clone(), ipv4s.clone(), "wi-fi");
        assert_eq!(res_match.adapters.len(), 1);
        assert_eq!(res_match.adapters[0].name, "Wi-Fi");
        assert_eq!(res_match.ipv4_ifaces.len(), 1);
        assert_eq!(res_match.ipv4_ifaces[0].1, Ipv4Addr::new(10, 0, 0, 165));
        let notice = res_match.notice.expect("expected active filter notice");
        assert!(notice.contains("Interface filter 'wi-fi' active"), "notice: {notice}");
        assert!(notice.contains("Wi-Fi"), "notice: {notice}");

        // 3. Zero-match filter -> falls back to all active adapters + warning notice.
        let res_fallback = apply_interface_filter(adapters, ipv4s, "thunderbolt");
        assert_eq!(res_fallback.adapters.len(), 2);
        assert_eq!(res_fallback.ipv4_ifaces.len(), 2);
        let warn = res_fallback.notice.expect("expected fallback warning notice");
        assert!(warn.contains("Warning"), "warn: {warn}");
        assert!(warn.contains("falling back"), "warn: {warn}");
    }
}
