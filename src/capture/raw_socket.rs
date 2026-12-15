use chrono::Utc;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::capture::iphelper::{ensure_winsock_init, ReverseDnsHandle, SocketOwnerMap};
use crate::capture::next_event_id;
use crate::parser::parse_ipv4_packet;
use crate::types::{CaptureEvent, Direction, Protocol, TrafficEvent};

/// Errors returned when attempting to initialize Windows raw IPv4 socket capture.
#[derive(Debug, thiserror::Error)]
pub enum RawCaptureError {
    #[error("Administrator elevation is required for Windows SIO_RCVALL raw packet capture (WSAEACCES)")]
    ElevationRequired,
    #[error("Winsock initialization failed")]
    WinsockInitFailed,
    #[error("No active IPv4 interfaces available for raw packet capture")]
    NoInterfaces,
    #[error("Failed to open raw capture sockets: {0}")]
    SocketError(String),
}

/// Starts one OS capture thread per active local IPv4 interface using `SIO_RCVALL`.
///
/// Returns the number of interfaces successfully bound for raw packet capture, or
/// `RawCaptureError::ElevationRequired` if Windows denies raw socket access (`WSAEACCES`).
pub fn start_raw_capture(
    interfaces: &[(String, Ipv4Addr)],
    all_local_ips: Vec<IpAddr>,
    socket_map: SocketOwnerMap,
    rdns: ReverseDnsHandle,
    tx: mpsc::Sender<CaptureEvent>,
    shutdown: Arc<AtomicBool>,
) -> Result<usize, RawCaptureError> {
    if interfaces.is_empty() {
        return Err(RawCaptureError::NoInterfaces);
    }

    if !ensure_winsock_init() {
        return Err(RawCaptureError::WinsockInitFailed);
    }

    #[cfg(windows)]
    {
        let local_ip_set: Arc<HashSet<IpAddr>> = Arc::new(all_local_ips.into_iter().collect());
        let mut opened = Vec::new();
        let mut saw_access_denied = false;
        let mut last_err_msg = String::new();

        for (iface_name, ipv4) in interfaces {
            match open_promiscuous_raw_socket(*ipv4) {
                Ok(sock) => opened.push((iface_name.clone(), *ipv4, sock)),
                Err(RawCaptureError::ElevationRequired) => {
                    saw_access_denied = true;
                }
                Err(e) => {
                    last_err_msg = format!("{} ({}): {}", iface_name, ipv4, e);
                }
            }
        }

        if opened.is_empty() {
            if saw_access_denied {
                return Err(RawCaptureError::ElevationRequired);
            }
            return Err(RawCaptureError::SocketError(if last_err_msg.is_empty() {
                "Unable to bind any interface".to_string()
            } else {
                last_err_msg
            }));
        }

        let count = opened.len();
        for (iface_name, ipv4, sock_guard) in opened {
            let local_set = Arc::clone(&local_ip_set);
            let sock_map = socket_map.clone();
            let rdns_clone = rdns.clone();
            let tx_clone = tx.clone();
            let shutdown_clone = Arc::clone(&shutdown);

            let _ = std::thread::Builder::new()
                .name(format!("raw-cap-{}", ipv4))
                .spawn(move || {
                    capture_loop(
                        sock_guard,
                        iface_name,
                        local_set,
                        sock_map,
                        rdns_clone,
                        tx_clone,
                        shutdown_clone,
                    );
                });
        }

        Ok(count)
    }

    #[cfg(not(windows))]
    {
        let _ = (all_local_ips, socket_map, rdns, tx, shutdown);
        Err(RawCaptureError::SocketError(
            "Raw socket capture is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(windows)]
struct SocketGuard(windows_sys::Win32::Networking::WinSock::SOCKET);

#[cfg(windows)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Networking::WinSock::closesocket(self.0);
        }
    }
}

#[cfg(windows)]
fn open_promiscuous_raw_socket(local_ip: Ipv4Addr) -> Result<SocketGuard, RawCaptureError> {
    use windows_sys::Win32::Networking::WinSock::{
        bind, setsockopt, socket, WSAGetLastError, WSAIoctl, AF_INET, INVALID_SOCKET, IPPROTO_IP,
        RCVALL_ON, SIO_RCVALL, SOCKADDR, SOCKADDR_IN, SOCKET_ERROR, SOCK_RAW, SOL_SOCKET,
        SO_RCVBUF, SO_RCVTIMEO, WSAEACCES,
    };

    unsafe {
        let s = socket(AF_INET as i32, SOCK_RAW, IPPROTO_IP);
        if s == INVALID_SOCKET {
            let err = WSAGetLastError();
            if err == WSAEACCES {
                return Err(RawCaptureError::ElevationRequired);
            }
            return Err(RawCaptureError::SocketError(format!(
                "socket(SOCK_RAW) failed with WSA error {}",
                err
            )));
        }

        let guard = SocketGuard(s);

        // Bind to specific local IPv4 interface (required before SIO_RCVALL)
        let mut addr: SOCKADDR_IN = std::mem::zeroed();
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(local_ip.octets());

        if bind(
            s,
            &addr as *const SOCKADDR_IN as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        ) == SOCKET_ERROR
        {
            let err = WSAGetLastError();
            if err == WSAEACCES {
                return Err(RawCaptureError::ElevationRequired);
            }
            return Err(RawCaptureError::SocketError(format!(
                "bind({}) failed with WSA error {}",
                local_ip, err
            )));
        }

        // Enable SIO_RCVALL (receive all IPv4 packets on this interface)
        let mut rcvall_val: u32 = RCVALL_ON as u32;
        let mut bytes_returned: u32 = 0;
        if WSAIoctl(
            s,
            SIO_RCVALL,
            &mut rcvall_val as *mut u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        ) == SOCKET_ERROR
        {
            let err = WSAGetLastError();
            if err == WSAEACCES {
                return Err(RawCaptureError::ElevationRequired);
            }
            return Err(RawCaptureError::SocketError(format!(
                "WSAIoctl(SIO_RCVALL) on {} failed with WSA error {}",
                local_ip, err
            )));
        }

        // Set 500ms receive timeout so the thread polls `shutdown` cleanly
        let timeout_ms: u32 = 500;
        let _ = setsockopt(
            s,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout_ms as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        );

        // Request a 2MB receive buffer to minimize kernel drops during bursts
        let rcvbuf: i32 = 2 * 1024 * 1024;
        let _ = setsockopt(
            s,
            SOL_SOCKET,
            SO_RCVBUF,
            &rcvbuf as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        );

        Ok(guard)
    }
}

#[cfg(windows)]
fn capture_loop(
    sock: SocketGuard,
    iface_name: String,
    local_ips: Arc<HashSet<IpAddr>>,
    socket_map: SocketOwnerMap,
    rdns: ReverseDnsHandle,
    tx: mpsc::Sender<CaptureEvent>,
    shutdown: Arc<AtomicBool>,
) {
    use windows_sys::Win32::Networking::WinSock::{
        recv, WSAGetLastError, SOCKET_ERROR, WSAETIMEDOUT, WSAEWOULDBLOCK,
    };

    let mut buf = vec![0u8; 65536];

    while !shutdown.load(Ordering::Relaxed) {
        let n = unsafe { recv(sock.0, buf.as_mut_ptr(), buf.len() as i32, 0) };
        if n == SOCKET_ERROR {
            let err = unsafe { WSAGetLastError() };
            if err == WSAETIMEDOUT || err == WSAEWOULDBLOCK {
                continue;
            }
            // Brief backoff on transient socket error
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        if n <= 0 {
            continue;
        }

        let raw = &buf[..(n as usize).min(buf.len())];
        let Some(parsed) = parse_ipv4_packet(raw) else {
            continue;
        };

        let direction = classify_packet_direction(parsed.src_ip, parsed.dst_ip, &local_ips);

        let process = match parsed.protocol {
            Protocol::Tcp | Protocol::Tls | Protocol::Http => socket_map.lookup_tcp(
                parsed.src_ip,
                parsed.src_port,
                parsed.dst_ip,
                parsed.dst_port,
            ),
            Protocol::Udp => socket_map.lookup_udp(
                parsed.src_ip,
                parsed.src_port,
                parsed.dst_ip,
                parsed.dst_port,
            ),
            Protocol::Dns => {
                // DNS can be UDP (most common) or TCP
                if parsed.tcp_flags.is_some() {
                    socket_map.lookup_tcp(
                        parsed.src_ip,
                        parsed.src_port,
                        parsed.dst_ip,
                        parsed.dst_port,
                    )
                } else {
                    socket_map.lookup_udp(
                        parsed.src_ip,
                        parsed.src_port,
                        parsed.dst_ip,
                        parsed.dst_port,
                    )
                }
            }
            _ => None,
        };

        // Emit DNS IP -> domain mappings from DNS responses
        for (ip, domain) in parsed.dns_mappings {
            let _ = tx.try_send(CaptureEvent::DnsMapping { ip, domain });
        }

        // Also feed TLS SNI / HTTP Host into the IP->domain cache for the remote server IP
        if let Some(ref host) = parsed.hostname {
            if matches!(parsed.protocol, Protocol::Tls | Protocol::Http) {
                let server_ip = match direction {
                    Direction::Outbound => Some(parsed.dst_ip),
                    Direction::Inbound => Some(parsed.src_ip),
                    _ => None,
                };
                if let Some(ip) = server_ip {
                    let _ = tx.try_send(CaptureEvent::DnsMapping {
                        ip,
                        domain: host.clone(),
                    });
                }
            }
        } else {
            // Queue background reverse-DNS lookup for the remote peer if no L7 domain was observed
            let remote_ip = match direction {
                Direction::Outbound => Some(parsed.dst_ip),
                Direction::Inbound => Some(parsed.src_ip),
                _ => None,
            };
            if let Some(ip) = remote_ip {
                rdns.request(ip);
            }
        }

        // Emit parsed protocol / transport errors enriched with process info
        for mut err in parsed.errors {
            err.id = next_event_id();
            if err.process.is_none() {
                err.process = process.clone();
            }
            let _ = tx.try_send(CaptureEvent::Error(err));
        }

        // Emit traffic event (non-blocking try_send so capture never stalls)
        let event = TrafficEvent {
            id: next_event_id(),
            timestamp: Utc::now(),
            direction,
            protocol: parsed.protocol,
            src_ip: parsed.src_ip,
            src_port: parsed.src_port,
            dst_ip: parsed.dst_ip,
            dst_port: parsed.dst_port,
            bytes: parsed.bytes,
            packets: 1,
            tcp_flags: parsed.tcp_flags,
            tcp_state: None,
            hostname: parsed.hostname,
            process,
            interface_name: Some(iface_name.clone()),
            note: parsed.note,
        };
        let _ = tx.try_send(CaptureEvent::Traffic(event));
    }
}

pub(crate) fn classify_packet_direction(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    local_ips: &HashSet<IpAddr>,
) -> Direction {
    let src_local = src_ip.is_loopback() || local_ips.contains(&src_ip);
    let dst_local = dst_ip.is_loopback() || local_ips.contains(&dst_ip);

    if src_local && dst_local {
        Direction::Local
    } else if src_local {
        Direction::Outbound
    } else if dst_local || dst_ip.is_multicast() || is_ipv4_broadcast(dst_ip) {
        Direction::Inbound
    } else {
        Direction::Unknown
    }
}

fn is_ipv4_broadcast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.octets()[3] == 255,
        IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_direction_classification() {
        let mut locals = HashSet::new();
        let me = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165));
        let ext = IpAddr::V4(Ipv4Addr::new(140, 82, 114, 6));
        locals.insert(me);

        assert_eq!(
            classify_packet_direction(me, ext, &locals),
            Direction::Outbound
        );
        assert_eq!(
            classify_packet_direction(ext, me, &locals),
            Direction::Inbound
        );
        assert_eq!(
            classify_packet_direction(me, me, &locals),
            Direction::Local
        );
        assert_eq!(
            classify_packet_direction(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                &locals
            ),
            Direction::Local
        );
    }
}
