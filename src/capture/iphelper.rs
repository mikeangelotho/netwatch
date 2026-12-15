use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::capture::next_event_id;
use crate::types::{
    CaptureEvent, Direction, ErrorKind, InterfaceMetrics, NetworkError, ProcessInfo, Protocol,
    Severity, TrafficEvent,
};

/// Initialize Winsock 2.2 once per process (needed by both `getnameinfo` and raw sockets).
pub fn ensure_winsock_init() -> bool {
    #[cfg(windows)]
    {
        static INIT: Once = Once::new();
        static mut OK: bool = false;
        INIT.call_once(|| unsafe {
            use windows_sys::Win32::Networking::WinSock::{WSAStartup, WSADATA};
            let mut wsa: WSADATA = std::mem::zeroed();
            let rc = WSAStartup(0x0202, &mut wsa);
            OK = rc == 0;
        });
        unsafe { OK }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Returns `true` if the current process is running with elevated Administrator privileges.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Information about an active local network adapter.
#[derive(Debug, Clone)]
pub struct LocalAdapterInfo {
    pub if_index: u32,
    pub name: String,
    pub ipv4s: Vec<Ipv4Addr>,
    pub all_ips: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
}

/// Enumerate active local non-loopback, non-APIPA IPv4 addresses along with adapter names.
pub fn enumerate_local_ipv4s() -> Vec<(String, Ipv4Addr)> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for adapter in enumerate_active_adapters() {
        for ip in adapter.ipv4s {
            if seen.insert(ip) {
                result.push((adapter.name.clone(), ip));
            }
        }
    }
    result
}

/// Enumerate system-configured DNS resolver IP addresses across active adapters.
pub fn enumerate_system_dns_servers() -> Vec<IpAddr> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for adapter in enumerate_active_adapters() {
        for ip in adapter.dns_servers {
            if seen.insert(ip) {
                result.push(ip);
            }
        }
    }
    result
}

/// Enumerate active network adapters and their unicast IPv4/IPv6 addresses using `GetAdaptersAddresses`.
pub fn enumerate_active_adapters() -> Vec<LocalAdapterInfo> {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
            IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
        };

        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut buf_len: u32 = 16 * 1024;
        let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        );

        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize + 4096, 0);
            rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            );
        }

        if rc != NO_ERROR {
            return Vec::new();
        }

        let mut adapters = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            if a.OperStatus == IfOperStatusUp && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                let name = pwstr_to_string(a.FriendlyName)
                    .filter(|s| !s.is_empty())
                    .or_else(|| pwstr_to_string(a.Description).filter(|s| !s.is_empty()))
                    .unwrap_or_else(|| format!("Interface #{}", a.Anonymous1.Anonymous.IfIndex));

                let if_index = a.Anonymous1.Anonymous.IfIndex;
                let mut ipv4s = Vec::new();
                let mut all_ips = Vec::new();

                let mut ucur = a.FirstUnicastAddress;
                while !ucur.is_null() {
                    let ua = &*ucur;
                    let sa_ptr = ua.Address.lpSockaddr;
                    if !sa_ptr.is_null() {
                        let family = (*sa_ptr).sa_family;
                        if family == AF_INET {
                            let sin = &*(sa_ptr as *const SOCKADDR_IN);
                            let b = sin.sin_addr.S_un.S_un_b;
                            let v4 = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                            if !v4.is_unspecified() && !v4.is_loopback() && !v4.is_link_local() {
                                ipv4s.push(v4);
                                all_ips.push(IpAddr::V4(v4));
                            }
                        } else if family == AF_INET6 {
                            let sin6 = &*(sa_ptr as *const SOCKADDR_IN6);
                            let v6 = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                            if !v6.is_unspecified() && !v6.is_loopback() {
                                all_ips.push(IpAddr::V6(v6));
                            }
                        }
                    }
                    ucur = ua.Next;
                }

                let mut dns_servers = Vec::new();
                let mut dcur = a.FirstDnsServerAddress;
                while !dcur.is_null() {
                    let da = &*dcur;
                    let sa_ptr = da.Address.lpSockaddr;
                    if !sa_ptr.is_null() {
                        let family = (*sa_ptr).sa_family;
                        if family == AF_INET {
                            let sin = &*(sa_ptr as *const SOCKADDR_IN);
                            let b = sin.sin_addr.S_un.S_un_b;
                            let v4 = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                            if !v4.is_unspecified() && !dns_servers.contains(&IpAddr::V4(v4)) {
                                dns_servers.push(IpAddr::V4(v4));
                            }
                        } else if family == AF_INET6 {
                            let sin6 = &*(sa_ptr as *const SOCKADDR_IN6);
                            let v6 = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                            if !v6.is_unspecified() && !dns_servers.contains(&IpAddr::V6(v6)) {
                                dns_servers.push(IpAddr::V6(v6));
                            }
                        }
                    }
                    dcur = da.Next;
                }

                if !ipv4s.is_empty() || !all_ips.is_empty() {
                    adapters.push(LocalAdapterInfo {
                        if_index,
                        name,
                        ipv4s,
                        all_ips,
                        dns_servers,
                    });
                }
            }
            cur = a.Next;
        }

        adapters
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Thread-safe map of active TCP and UDP socket endpoints to owning `ProcessInfo`.
#[derive(Debug, Clone, Default)]
pub struct SocketOwnerMap {
    inner: Arc<RwLock<SocketOwnerTable>>,
}

#[derive(Debug, Default)]
struct SocketOwnerTable {
    tcp_4tuple: HashMap<(IpAddr, u16, IpAddr, u16), ProcessInfo>,
    tcp_local: HashMap<(IpAddr, u16), ProcessInfo>,
    tcp_port_any: HashMap<u16, ProcessInfo>,
    udp_local: HashMap<(IpAddr, u16), ProcessInfo>,
    udp_port_any: HashMap<u16, ProcessInfo>,
    listening_tcp_ports: HashSet<u16>,
}

impl SocketOwnerMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up the process owning a TCP packet given its src/dst IP & port.
    /// Checks both directions (local -> remote and remote -> local) and falls back to local port bindings.
    pub fn lookup_tcp(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> Option<ProcessInfo> {
        let guard = self.inner.read().ok()?;
        guard
            .tcp_4tuple
            .get(&(src_ip, src_port, dst_ip, dst_port))
            .or_else(|| guard.tcp_4tuple.get(&(dst_ip, dst_port, src_ip, src_port)))
            .or_else(|| guard.tcp_local.get(&(src_ip, src_port)))
            .or_else(|| guard.tcp_local.get(&(dst_ip, dst_port)))
            .or_else(|| guard.tcp_port_any.get(&src_port))
            .or_else(|| guard.tcp_port_any.get(&dst_port))
            .cloned()
    }

    /// Look up the process owning a UDP packet given its src/dst IP & port.
    pub fn lookup_udp(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> Option<ProcessInfo> {
        let guard = self.inner.read().ok()?;
        let unspec_v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let unspec_v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        guard
            .udp_local
            .get(&(src_ip, src_port))
            .or_else(|| guard.udp_local.get(&(dst_ip, dst_port)))
            .or_else(|| guard.udp_local.get(&(unspec_v4, src_port)))
            .or_else(|| guard.udp_local.get(&(unspec_v4, dst_port)))
            .or_else(|| guard.udp_local.get(&(unspec_v6, src_port)))
            .or_else(|| guard.udp_local.get(&(unspec_v6, dst_port)))
            .or_else(|| guard.udp_port_any.get(&src_port))
            .or_else(|| guard.udp_port_any.get(&dst_port))
            .cloned()
    }

    /// Check whether a local TCP port is currently in the LISTEN state.
    pub fn is_listening_tcp_port(&self, port: u16) -> bool {
        self.inner
            .read()
            .ok()
            .map_or(false, |g| g.listening_tcp_ports.contains(&port))
    }

    fn replace(&self, next: SocketOwnerTable) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = next;
        }
    }
}

/// Cached PID -> ProcessInfo resolver using `OpenProcess` + `QueryFullProcessImageNameW`.
pub struct ProcessCache {
    cache: HashMap<u32, (ProcessInfo, Instant)>,
}

impl ProcessCache {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, pid: u32) -> ProcessInfo {
        if pid == 0 {
            return ProcessInfo {
                pid: 0,
                name: "System Idle".to_string(),
                exe_path: None,
            };
        }
        if pid == 4 {
            return ProcessInfo {
                pid: 4,
                name: "System".to_string(),
                exe_path: None,
            };
        }

        let now = Instant::now();
        if let Some((info, cached_at)) = self.cache.get(&pid) {
            if now.duration_since(*cached_at) < Duration::from_secs(30) {
                return info.clone();
            }
        }

        if self.cache.len() > 2048 {
            self.cache
                .retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(30));
        }

        let resolved = query_process_info(pid);
        self.cache.insert(pid, (resolved.clone(), now));
        resolved
    }
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Query Windows for the executable name & path of `pid`.
pub fn query_process_info(pid: u32) -> ProcessInfo {
    if pid == 0 {
        return ProcessInfo {
            pid: 0,
            name: "System Idle".to_string(),
            exe_path: None,
        };
    }
    if pid == 4 {
        return ProcessInfo {
            pid: 4,
            name: "System".to_string(),
            exe_path: None,
        };
    }

    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return ProcessInfo {
                pid,
                name: format!("pid:{}", pid),
                exe_path: None,
            };
        }

        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);

        if ok != 0 && size > 0 {
            let full_path = String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())]);
            let name = full_path
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();
            return ProcessInfo {
                pid,
                name,
                exe_path: Some(full_path),
            };
        }
    }

    ProcessInfo {
        pid,
        name: format!("pid:{}", pid),
        exe_path: None,
    }
}

/// Deduplicated, rate-limited asynchronous reverse-DNS resolver backed by Windows DNS PTR queries.
#[derive(Clone)]
pub struct ReverseDnsHandle {
    req_tx: Option<mpsc::Sender<IpAddr>>,
    seen: Arc<RwLock<HashSet<IpAddr>>>,
}

impl ReverseDnsHandle {
    /// Create a disabled reverse-DNS handle that spawns no background task and makes `request()` a zero-cost no-op.
    pub fn disabled() -> Self {
        Self {
            req_tx: None,
            seen: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    /// Returns `true` when background reverse-DNS resolution is active.
    pub fn is_enabled(&self) -> bool {
        self.req_tx.is_some()
    }

    pub fn spawn(event_tx: mpsc::Sender<CaptureEvent>, shutdown: Arc<AtomicBool>) -> Self {
        ensure_winsock_init();
        let (req_tx, mut req_rx) = mpsc::channel::<IpAddr>(128);
        let seen = Arc::new(RwLock::new(HashSet::new()));

        tokio::spawn(async move {
            while let Some(ip) = req_rx.recv().await {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let lookup_ip = ip;
                let res = tokio::task::spawn_blocking(move || reverse_dns_lookup_blocking(lookup_ip))
                    .await
                    .ok()
                    .flatten();

                if let Some(domain) = res {
                    let _ = event_tx.try_send(CaptureEvent::DnsMapping { ip, domain });
                }

                // Gentle pacing so rDNS never causes CPU/network bursts
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        Self {
            req_tx: Some(req_tx),
            seen,
        }
    }

    /// Enqueue an IP for background PTR resolution if enabled and not already queried.
    pub fn request(&self, ip: IpAddr) {
        let Some(ref req_tx) = self.req_tx else {
            return;
        };
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return;
        }
        let should_queue = {
            if let Ok(mut guard) = self.seen.write() {
                if guard.len() > 4096 {
                    guard.clear();
                }
                guard.insert(ip)
            } else {
                false
            }
        };
        if should_queue {
            let _ = req_tx.try_send(ip);
        }
    }
}

/// Format an IPv4 or IPv6 address into its reverse-DNS PTR query name
/// (`.in-addr.arpa` / `.ip6.arpa`).
pub(crate) fn format_ptr_query_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", d, c, b, a)
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(73);
            for byte in v6.octets().iter().rev() {
                let lo = byte & 0x0f;
                let hi = (byte >> 4) & 0x0f;
                out.push(char::from_digit(lo as u32, 16).unwrap_or('0'));
                out.push('.');
                out.push(char::from_digit(hi as u32, 16).unwrap_or('0'));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

/// Pure DNS PTR reverse lookup using `DnsQuery_W` with `DNS_QUERY_NO_NETBT` +
/// `DNS_QUERY_NO_MULTICAST` so Windows NEVER falls back to sending NetBIOS port 137
/// (`NBSTAT`) probes to public IPs when a PTR record does not exist.
fn reverse_dns_lookup_blocking(ip: IpAddr) -> Option<String> {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::NetworkManagement::Dns::{
            DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_HOSTS_FILE,
            DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_PTR,
        };

        let ptr_name = format_ptr_query_name(ip);
        let wide_name: Vec<u16> = ptr_name.encode_utf16().chain(std::iter::once(0)).collect();
        let options = DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST | DNS_QUERY_NO_HOSTS_FILE;
        let mut results: *mut DNS_RECORDW = std::ptr::null_mut();

        let status = DnsQuery_W(
            wide_name.as_ptr(),
            DNS_TYPE_PTR as u16,
            options,
            std::ptr::null_mut(),
            (&mut results as *mut *mut DNS_RECORDW).cast::<*mut DNS_RECORDA>(),
            std::ptr::null_mut(),
        );

        if status != 0 || results.is_null() {
            if !results.is_null() {
                DnsFree(results as *const core::ffi::c_void, DnsFreeRecordList);
            }
            return None;
        }

        let mut found: Option<String> = None;
        let mut cur = results;
        while !cur.is_null() {
            let rec = &*cur;
            if rec.wType == DNS_TYPE_PTR as u16 {
                let name_ptr = rec.Data.PTR.pNameHost;
                if let Some(raw_host) = pwstr_to_string(name_ptr) {
                    let host = raw_host
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if !host.is_empty() && host != ip.to_string() {
                        found = Some(host);
                        break;
                    }
                }
            }
            cur = rec.pNext;
        }

        DnsFree(results as *const core::ffi::c_void, DnsFreeRecordList);
        found
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        None
    }
}

/// Snapshot of kernel MIB error counters for delta calculation between polls.
#[derive(Debug, Clone, Copy, Default)]
struct MibSnapshot {
    tcp_attempt_fails: u32,
    tcp_estab_resets: u32,
    tcp_in_errs: u32,
    ip_hdr_addr_errs: u32,
    ip_out_no_routes: u32,
    icmp_in_dest_unreach: u32,
    icmp_in_time_excds: u32,
    icmp_errs: u32,
    udp_in_errs: u32,
}

#[derive(Debug, Clone, Copy)]
struct IfCounters {
    in_octets: u64,
    out_octets: u64,
    in_pkts: u64,
    out_pkts: u64,
    in_errors: u64,
    out_errors: u64,
    in_discards: u64,
    out_discards: u64,
}

#[derive(Debug, Clone)]
struct TcpConnRow {
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    state_code: u32,
    pid: u32,
}

#[derive(Debug, Clone)]
struct UdpBindRow {
    local_ip: IpAddr,
    local_port: u16,
    pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ActiveConnKey {
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

/// Start the background Windows IP Helper poller task.
///
/// Always keeps `socket_map` up-to-date, streams `InterfaceUpdate` and kernel MIB `Error` deltas,
/// and triggers background reverse-DNS lookups. When `emit_connections` is `true`
/// (`ConnectionAndMib` mode), also emits `CaptureEvent::Traffic` for active TCP connections.
#[allow(clippy::too_many_arguments)]
pub fn spawn_iphelper_poller(
    poll_ms: u64,
    emit_connections: bool,
    local_ips: Vec<IpAddr>,
    interface_filter: String,
    socket_map: SocketOwnerMap,
    rdns: ReverseDnsHandle,
    tx: mpsc::Sender<CaptureEvent>,
    shutdown: Arc<AtomicBool>,
) {
    let local_ip_set: HashSet<IpAddr> = local_ips.into_iter().collect();
    let interval_ms = poll_ms.clamp(100, 10_000);

    tokio::spawn(async move {
        let mut proc_cache = ProcessCache::new();
        let mut prev_mib: Option<MibSnapshot> = None;
        let mut prev_if: HashMap<u32, IfCounters> = HashMap::new();
        let mut prev_if_time: Option<Instant> = None;
        let mut seen_conns: HashMap<ActiveConnKey, (u32, Instant)> = HashMap::new();
        let mut adapter_refresh_tick: u64 = 0;
        let mut adapter_map: HashMap<u32, LocalAdapterInfo> = HashMap::new();

        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            if shutdown.load(Ordering::Relaxed) {
                break;
            }

            // Periodically refresh adapter friendly names & IP mappings (every ~10 polls)
            if adapter_refresh_tick % 10 == 0 {
                adapter_map.clear();
                for a in enumerate_active_adapters() {
                    adapter_map.insert(a.if_index, a);
                }
            }
            adapter_refresh_tick = adapter_refresh_tick.wrapping_add(1);

            // 1. Poll TCP & UDP owner tables and update SocketOwnerMap
            let tcp_rows = poll_tcp_table();
            let udp_rows = poll_udp_table();

            let mut next_table = SocketOwnerTable::default();
            for row in &tcp_rows {
                let proc_info = proc_cache.resolve(row.pid);
                if row.state_code == 2 {
                    // MIB_TCP_STATE_LISTEN
                    next_table.listening_tcp_ports.insert(row.local_port);
                    next_table
                        .tcp_local
                        .insert((row.local_ip, row.local_port), proc_info.clone());
                    next_table
                        .tcp_port_any
                        .entry(row.local_port)
                        .or_insert(proc_info);
                } else {
                    next_table.tcp_4tuple.insert(
                        (row.local_ip, row.local_port, row.remote_ip, row.remote_port),
                        proc_info.clone(),
                    );
                    next_table
                        .tcp_local
                        .insert((row.local_ip, row.local_port), proc_info.clone());
                    next_table
                        .tcp_port_any
                        .entry(row.local_port)
                        .or_insert(proc_info);
                }
            }
            for row in &udp_rows {
                let proc_info = proc_cache.resolve(row.pid);
                next_table
                    .udp_local
                    .insert((row.local_ip, row.local_port), proc_info.clone());
                next_table
                    .udp_port_any
                    .entry(row.local_port)
                    .or_insert(proc_info);
            }

            let listening_ports = next_table.listening_tcp_ports.clone();
            socket_map.replace(next_table);

            // 2. Emit active connection events in ConnectionAndMib mode & enqueue rDNS
            let now = Instant::now();
            let mut active_keys_this_poll = HashSet::new();

            for row in &tcp_rows {
                // Skip LISTEN (2) and CLOSED (1) and unspecified remote endpoints
                if row.state_code == 1
                    || row.state_code == 2
                    || row.remote_ip.is_unspecified()
                    || row.remote_port == 0
                {
                    continue;
                }

                // Trigger background rDNS even in raw mode to enrich active sockets
                if !row.remote_ip.is_loopback() && !local_ip_set.contains(&row.remote_ip) {
                    rdns.request(row.remote_ip);
                }

                if !emit_connections {
                    continue;
                }

                // Skip closed/draining sockets (e.g. TIME_WAIT reassigned to PID 0 by Windows TCP/IP)
                // so the triage queue stays focused on live active connections.
                if matches!(row.state_code, 1 | 11 | 12) {
                    continue;
                }

                let key = ActiveConnKey {
                    local_ip: row.local_ip,
                    local_port: row.local_port,
                    remote_ip: row.remote_ip,
                    remote_port: row.remote_port,
                };
                active_keys_this_poll.insert(key.clone());

                let should_emit = match seen_conns.get(&key) {
                    None => true,
                    Some((prev_state, last_emitted)) => {
                        *prev_state != row.state_code
                            || now.duration_since(*last_emitted) >= Duration::from_secs(5)
                    }
                };

                if should_emit {
                    seen_conns.insert(key, (row.state_code, now));

                    let direction = classify_conn_direction(
                        row.local_port,
                        row.remote_ip,
                        row.remote_port,
                        &listening_ports,
                        &local_ip_set,
                    );

                    let (src_ip, src_port, dst_ip, dst_port) = match direction {
                        Direction::Inbound => {
                            (row.remote_ip, row.remote_port, row.local_ip, row.local_port)
                        }
                        Direction::Outbound | Direction::Local | Direction::Unknown => {
                            (row.local_ip, row.local_port, row.remote_ip, row.remote_port)
                        }
                    };

                    let protocol = classify_tcp_port_protocol(row.local_port, row.remote_port);
                    let state_str = tcp_state_name(row.state_code);
                    let proc_info = proc_cache.resolve(row.pid);

                    let evt = TrafficEvent {
                        id: next_event_id(),
                        timestamp: Utc::now(),
                        direction,
                        protocol,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        bytes: 0,
                        packets: 1,
                        tcp_flags: None,
                        tcp_state: Some(state_str.to_string()),
                        hostname: None,
                        process: Some(proc_info),
                        interface_name: None,
                        note: Some(format!("TCP {} (IPHelper)", state_str)),
                    };

                    let _ = tx.try_send(CaptureEvent::Traffic(evt));
                }
            }

            if emit_connections && seen_conns.len() > active_keys_this_poll.len() + 256 {
                seen_conns.retain(|k, (_, ts)| {
                    active_keys_this_poll.contains(k)
                        || now.duration_since(*ts) < Duration::from_secs(15)
                });
            }

            // 3. Poll Kernel MIB counters (TCP/UDP/IP/ICMP) and emit Error deltas
            if let Some(cur_mib) = poll_mib_counters() {
                if let Some(prev) = prev_mib {
                    emit_mib_deltas(prev, cur_mib, &tx);
                }
                prev_mib = Some(cur_mib);
            }

            // 4. Poll Interface throughput & discard/error counters via GetIfTable2
            poll_interfaces_and_emit(
                &adapter_map,
                &interface_filter,
                &mut prev_if,
                &mut prev_if_time,
                &tx,
            );
        }
    });
}

fn classify_conn_direction(
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    listening_ports: &HashSet<u16>,
    local_ip_set: &HashSet<IpAddr>,
) -> Direction {
    if remote_ip.is_loopback() || local_ip_set.contains(&remote_ip) {
        Direction::Local
    } else if listening_ports.contains(&local_port)
        || (local_port < 1024 && remote_port >= 1024)
    {
        Direction::Inbound
    } else {
        Direction::Outbound
    }
}

fn classify_tcp_port_protocol(local_port: u16, remote_port: u16) -> Protocol {
    if matches!(remote_port, 443 | 8443 | 993 | 995 | 465 | 853)
        || matches!(local_port, 443 | 8443 | 993 | 995 | 465 | 853)
    {
        Protocol::Tls
    } else if matches!(remote_port, 80 | 8080 | 8000) || matches!(local_port, 80 | 8080 | 8000) {
        Protocol::Http
    } else if remote_port == 53 || local_port == 53 {
        Protocol::Dns
    } else {
        Protocol::Tcp
    }
}

pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[inline]
fn mib_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

#[inline]
fn mib_ipv4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

fn poll_tcp_table() -> Vec<TcpConnRow> {
    let mut rows = Vec::new();
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
            MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        };
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

        // IPv4 TCP table
        let mut size: u32 = 0;
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if (rc == ERROR_INSUFFICIENT_BUFFER || rc == NO_ERROR) && size >= 4 {
            let mut buf = vec![0u8; size as usize + 1024];
            let mut actual_size = buf.len() as u32;
            if GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut actual_size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == NO_ERROR
            {
                let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let count = (*table).dwNumEntries as usize;
                let first_row = std::ptr::addr_of!((*table).table) as *const MIB_TCPROW_OWNER_PID;
                let base_offset = (first_row as usize).saturating_sub(table as usize);
                let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                let max_fit = buf.len().saturating_sub(base_offset) / row_size;
                let safe_count = count.min(max_fit);
                for i in 0..safe_count {
                    let r = &*first_row.add(i);
                    rows.push(TcpConnRow {
                        local_ip: IpAddr::V4(mib_ipv4(r.dwLocalAddr)),
                        local_port: mib_port(r.dwLocalPort),
                        remote_ip: IpAddr::V4(mib_ipv4(r.dwRemoteAddr)),
                        remote_port: mib_port(r.dwRemotePort),
                        state_code: r.dwState,
                        pid: r.dwOwningPid,
                    });
                }
            }
        }

        // IPv6 TCP table
        let mut size6: u32 = 0;
        let rc6 = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if (rc6 == ERROR_INSUFFICIENT_BUFFER || rc6 == NO_ERROR) && size6 >= 4 {
            let mut buf = vec![0u8; size6 as usize + 1024];
            let mut actual_size = buf.len() as u32;
            if GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut actual_size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == NO_ERROR
            {
                let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                let count = (*table).dwNumEntries as usize;
                let first_row = std::ptr::addr_of!((*table).table) as *const MIB_TCP6ROW_OWNER_PID;
                let base_offset = (first_row as usize).saturating_sub(table as usize);
                let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                let max_fit = buf.len().saturating_sub(base_offset) / row_size;
                let safe_count = count.min(max_fit);
                for i in 0..safe_count {
                    let r = &*first_row.add(i);
                    rows.push(TcpConnRow {
                        local_ip: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                        local_port: mib_port(r.dwLocalPort),
                        remote_ip: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                        remote_port: mib_port(r.dwRemotePort),
                        state_code: r.dwState,
                        pid: r.dwOwningPid,
                    });
                }
            }
        }
    }
    rows
}

fn poll_udp_table() -> Vec<UdpBindRow> {
    let mut rows = Vec::new();
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
            MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
        };
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

        // IPv4 UDP table
        let mut size: u32 = 0;
        let rc = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if (rc == ERROR_INSUFFICIENT_BUFFER || rc == NO_ERROR) && size >= 4 {
            let mut buf = vec![0u8; size as usize + 1024];
            let mut actual_size = buf.len() as u32;
            if GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut actual_size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR
            {
                let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
                let count = (*table).dwNumEntries as usize;
                let first_row = std::ptr::addr_of!((*table).table) as *const MIB_UDPROW_OWNER_PID;
                let base_offset = (first_row as usize).saturating_sub(table as usize);
                let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                let max_fit = buf.len().saturating_sub(base_offset) / row_size;
                let safe_count = count.min(max_fit);
                for i in 0..safe_count {
                    let r = &*first_row.add(i);
                    rows.push(UdpBindRow {
                        local_ip: IpAddr::V4(mib_ipv4(r.dwLocalAddr)),
                        local_port: mib_port(r.dwLocalPort),
                        pid: r.dwOwningPid,
                    });
                }
            }
        }

        // IPv6 UDP table
        let mut size6: u32 = 0;
        let rc6 = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if (rc6 == ERROR_INSUFFICIENT_BUFFER || rc6 == NO_ERROR) && size6 >= 4 {
            let mut buf = vec![0u8; size6 as usize + 1024];
            let mut actual_size = buf.len() as u32;
            if GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut actual_size,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR
            {
                let table = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
                let count = (*table).dwNumEntries as usize;
                let first_row = std::ptr::addr_of!((*table).table) as *const MIB_UDP6ROW_OWNER_PID;
                let base_offset = (first_row as usize).saturating_sub(table as usize);
                let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                let max_fit = buf.len().saturating_sub(base_offset) / row_size;
                let safe_count = count.min(max_fit);
                for i in 0..safe_count {
                    let r = &*first_row.add(i);
                    rows.push(UdpBindRow {
                        local_ip: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                        local_port: mib_port(r.dwLocalPort),
                        pid: r.dwOwningPid,
                    });
                }
            }
        }
    }
    rows
}

fn poll_mib_counters() -> Option<MibSnapshot> {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::NO_ERROR;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetIcmpStatistics, GetIpStatistics, GetTcpStatistics, GetUdpStatistics, MIB_ICMP,
            MIB_IPSTATS_LH, MIB_TCPSTATS_LH, MIB_UDPSTATS,
        };

        let mut snap = MibSnapshot::default();
        let mut any_ok = false;

        let mut tcp: MIB_TCPSTATS_LH = std::mem::zeroed();
        if GetTcpStatistics(&mut tcp) == NO_ERROR {
            snap.tcp_attempt_fails = tcp.dwAttemptFails;
            snap.tcp_estab_resets = tcp.dwEstabResets;
            snap.tcp_in_errs = tcp.dwInErrs;
            any_ok = true;
        }

        let mut ip: MIB_IPSTATS_LH = std::mem::zeroed();
        if GetIpStatistics(&mut ip) == NO_ERROR {
            snap.ip_hdr_addr_errs = ip
                .dwInHdrErrors
                .saturating_add(ip.dwInAddrErrors)
                .saturating_add(ip.dwReasmFails);
            snap.ip_out_no_routes = ip.dwOutNoRoutes;
            any_ok = true;
        }

        let mut icmp: MIB_ICMP = std::mem::zeroed();
        if GetIcmpStatistics(&mut icmp) == NO_ERROR {
            snap.icmp_in_dest_unreach = icmp.stats.icmpInStats.dwDestUnreachs;
            snap.icmp_in_time_excds = icmp.stats.icmpInStats.dwTimeExcds;
            snap.icmp_errs = icmp
                .stats
                .icmpInStats
                .dwErrors
                .saturating_add(icmp.stats.icmpOutStats.dwErrors);
            any_ok = true;
        }

        let mut udp: MIB_UDPSTATS = std::mem::zeroed();
        if GetUdpStatistics(&mut udp) == NO_ERROR {
            snap.udp_in_errs = udp.dwInErrors;
            any_ok = true;
        }

        any_ok.then_some(snap)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn emit_mib_deltas(prev: MibSnapshot, cur: MibSnapshot, tx: &mpsc::Sender<CaptureEvent>) {
    let delta = |c: u32, p: u32| -> u32 { c.saturating_sub(p) };

    let d_fail = delta(cur.tcp_attempt_fails, prev.tcp_attempt_fails);
    if d_fail > 0 {
        send_mib_error(
            tx,
            ErrorKind::TcpFailedConnect,
            Severity::Low,
            format!("Kernel TCP failed connection attempts (+{})", d_fail),
        );
    }

    let d_rst = delta(cur.tcp_estab_resets, prev.tcp_estab_resets);
    if d_rst > 0 {
        send_mib_error(
            tx,
            ErrorKind::TcpReset,
            Severity::Low,
            format!("Kernel TCP established resets (+{})", d_rst),
        );
    }

    let d_tcp_err = delta(cur.tcp_in_errs, prev.tcp_in_errs);
    if d_tcp_err > 0 {
        send_mib_error(
            tx,
            ErrorKind::KernelMibError,
            Severity::Low,
            format!("Kernel TCP input segment errors (+{})", d_tcp_err),
        );
    }

    let d_ip_err = delta(cur.ip_hdr_addr_errs, prev.ip_hdr_addr_errs);
    if d_ip_err > 0 {
        send_mib_error(
            tx,
            ErrorKind::KernelMibError,
            Severity::Medium,
            format!("Kernel IP header/address/reassembly errors (+{})", d_ip_err),
        );
    }

    let d_noroute = delta(cur.ip_out_no_routes, prev.ip_out_no_routes);
    if d_noroute > 0 {
        send_mib_error(
            tx,
            ErrorKind::KernelMibError,
            Severity::Low,
            format!("Kernel IP outbound no-route drops (+{})", d_noroute),
        );
    }

    let d_icmp_unreach = delta(cur.icmp_in_dest_unreach, prev.icmp_in_dest_unreach);
    if d_icmp_unreach > 0 {
        send_mib_error(
            tx,
            ErrorKind::IcmpUnreachable,
            Severity::Medium,
            format!(
                "Kernel MIB: ICMP Destination Unreachable received (+{})",
                d_icmp_unreach
            ),
        );
    }

    let d_icmp_ttl = delta(cur.icmp_in_time_excds, prev.icmp_in_time_excds);
    if d_icmp_ttl > 0 {
        send_mib_error(
            tx,
            ErrorKind::IcmpTimeExceeded,
            Severity::Low,
            format!(
                "Kernel MIB: ICMP Time Exceeded received (+{})",
                d_icmp_ttl
            ),
        );
    }

    let d_icmp_err = delta(cur.icmp_errs, prev.icmp_errs);
    if d_icmp_err > 0 {
        send_mib_error(
            tx,
            ErrorKind::KernelMibError,
            Severity::Low,
            format!("Kernel MIB: ICMP protocol errors (+{})", d_icmp_err),
        );
    }

    let d_udp_err = delta(cur.udp_in_errs, prev.udp_in_errs);
    if d_udp_err > 0 {
        send_mib_error(
            tx,
            ErrorKind::KernelMibError,
            Severity::Low,
            format!("Kernel MIB: UDP input datagram errors (+{})", d_udp_err),
        );
    }
}

fn send_mib_error(
    tx: &mpsc::Sender<CaptureEvent>,
    kind: ErrorKind,
    severity: Severity,
    detail: String,
) {
    let _ = tx.try_send(CaptureEvent::Error(NetworkError {
        id: next_event_id(),
        timestamp: Utc::now(),
        severity,
        kind,
        src_ip: None,
        src_port: None,
        dst_ip: None,
        dst_port: None,
        domain: None,
        process: None,
        detail,
    }));
}

/// Filter collected `InterfaceMetrics` by an optional case-insensitive substring on `name`.
/// When `interface_filter` is empty or matches zero interfaces, falls back to returning all `metrics`.
pub(crate) fn filter_interface_metrics(
    metrics: Vec<InterfaceMetrics>,
    interface_filter: &str,
) -> Vec<InterfaceMetrics> {
    let needle = interface_filter.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return metrics;
    }
    let matched: Vec<InterfaceMetrics> = metrics
        .iter()
        .filter(|m| m.name.to_ascii_lowercase().contains(&needle))
        .cloned()
        .collect();
    if matched.is_empty() {
        metrics
    } else {
        matched
    }
}

fn poll_interfaces_and_emit(
    adapter_map: &HashMap<u32, LocalAdapterInfo>,
    interface_filter: &str,
    prev_if: &mut HashMap<u32, IfCounters>,
    prev_time: &mut Option<Instant>,
    tx: &mpsc::Sender<CaptureEvent>,
) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::NO_ERROR;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IF_TABLE2,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) != NO_ERROR || table_ptr.is_null() {
            return;
        }

        let now = Instant::now();
        let elapsed_secs = prev_time
            .map(|t| now.duration_since(t).as_secs_f64().max(0.05))
            .unwrap_or(1.0);
        let has_prev_tick = prev_time.is_some();

        let count = (*table_ptr).NumEntries as usize;
        let first_row = std::ptr::addr_of!((*table_ptr).Table) as *const MIB_IF_ROW2;
        let mut metrics_out = Vec::new();

        for i in 0..count {
            let row = &*first_row.add(i);
            if row.OperStatus != IfOperStatusUp || row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }

            let adapter_info = adapter_map.get(&row.InterfaceIndex);
            // Keep interfaces that match our active IP adapters, or hardware adapters with live traffic
            let is_hardware = (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
            if adapter_info.is_none() && (!is_hardware || (row.InOctets == 0 && row.OutOctets == 0))
            {
                continue;
            }

            let name = adapter_info
                .map(|a| a.name.clone())
                .unwrap_or_else(|| utf16_array_to_string(&row.Alias));
            let local_ips = adapter_info
                .map(|a| a.all_ips.clone())
                .unwrap_or_default();

            let cur = IfCounters {
                in_octets: row.InOctets,
                out_octets: row.OutOctets,
                in_pkts: row.InUcastPkts.saturating_add(row.InNUcastPkts),
                out_pkts: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
                in_errors: row.InErrors,
                out_errors: row.OutErrors,
                in_discards: row.InDiscards,
                out_discards: row.OutDiscards,
            };

            let (rx_bps, tx_bps, rx_pps, tx_pps) = if has_prev_tick {
                if let Some(prev) = prev_if.get(&row.InterfaceIndex) {
                    let d_rx = cur.in_octets.saturating_sub(prev.in_octets);
                    let d_tx = cur.out_octets.saturating_sub(prev.out_octets);
                    let d_rxp = cur.in_pkts.saturating_sub(prev.in_pkts);
                    let d_txp = cur.out_pkts.saturating_sub(prev.out_pkts);

                    let d_err = cur
                        .in_errors
                        .saturating_sub(prev.in_errors)
                        .saturating_add(cur.out_errors.saturating_sub(prev.out_errors));
                    let d_disc = cur
                        .in_discards
                        .saturating_sub(prev.in_discards)
                        .saturating_add(cur.out_discards.saturating_sub(prev.out_discards));

                    if d_err > 0 || d_disc > 0 {
                        let _ = tx.try_send(CaptureEvent::Error(NetworkError {
                            id: next_event_id(),
                            timestamp: Utc::now(),
                            severity: Severity::Medium,
                            kind: ErrorKind::InterfaceDiscard,
                            src_ip: local_ips.first().copied(),
                            src_port: None,
                            dst_ip: None,
                            dst_port: None,
                            domain: None,
                            process: None,
                            detail: format!(
                                "NIC '{}' errors/discards incremented (+{} errs, +{} discards)",
                                name, d_err, d_disc
                            ),
                        }));
                    }

                    (
                        (d_rx as f64 / elapsed_secs) as u64,
                        (d_tx as f64 / elapsed_secs) as u64,
                        (d_rxp as f64 / elapsed_secs) as u64,
                        (d_txp as f64 / elapsed_secs) as u64,
                    )
                } else {
                    (0, 0, 0, 0)
                }
            } else {
                (0, 0, 0, 0)
            };

            prev_if.insert(row.InterfaceIndex, cur);

            metrics_out.push(InterfaceMetrics {
                name,
                local_ips,
                rx_bytes_per_sec: rx_bps,
                tx_bytes_per_sec: tx_bps,
                rx_packets_per_sec: rx_pps,
                tx_packets_per_sec: tx_pps,
                in_errors: cur.in_errors,
                out_errors: cur.out_errors,
                in_discards: cur.in_discards,
                out_discards: cur.out_discards,
            });
        }

        FreeMibTable(table_ptr as *const core::ffi::c_void);
        *prev_time = Some(now);

        let filtered = filter_interface_metrics(metrics_out, interface_filter);
        if !filtered.is_empty() {
            let _ = tx.try_send(CaptureEvent::InterfaceUpdate(filtered));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (adapter_map, interface_filter, prev_if, prev_time, tx);
    }
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: windows_sys::core::PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 512 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    Some(String::from_utf16_lossy(slice))
}

#[cfg(windows)]
fn utf16_array_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mib_port_and_ipv4_decoding() {
        // Port 443 = 0x01BB in network byte order -> [0x01, 0xBB] -> LE u32 0x0000_BB01
        let raw_port = u32::from_ne_bytes([0x01, 0xBB, 0x00, 0x00]);
        assert_eq!(mib_port(raw_port), 443);

        // Port 53 = 0x0035 -> [0x00, 0x35]
        let raw_dns = u32::from_ne_bytes([0x00, 0x35, 0x00, 0x00]);
        assert_eq!(mib_port(raw_dns), 53);

        // IPv4 10.0.0.165 in network order -> [10, 0, 0, 165]
        let raw_ip = u32::from_ne_bytes([10, 0, 0, 165]);
        assert_eq!(mib_ipv4(raw_ip), Ipv4Addr::new(10, 0, 0, 165));
    }

    #[test]
    fn test_direction_classification() {
        let mut listening = HashSet::new();
        listening.insert(8080u16);
        let mut locals = HashSet::new();
        locals.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165)));

        // Outbound from ephemeral port to public HTTPS
        assert_eq!(
            classify_conn_direction(
                54120,
                IpAddr::V4(Ipv4Addr::new(140, 82, 114, 6)),
                443,
                &listening,
                &locals
            ),
            Direction::Outbound
        );

        // Inbound to listening port
        assert_eq!(
            classify_conn_direction(
                8080,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                49111,
                &listening,
                &locals
            ),
            Direction::Inbound
        );

        // Local loopback
        assert_eq!(
            classify_conn_direction(
                54121,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                11435,
                &listening,
                &locals
            ),
            Direction::Local
        );
    }

    #[test]
    fn test_enumerate_local_ipv4s_and_process_cache() {
        // Should never panic on live Windows host
        let _ = is_elevated();
        let _ips = enumerate_local_ipv4s();
        let mut cache = ProcessCache::new();
        assert_eq!(cache.resolve(0).name, "System Idle");
        assert_eq!(cache.resolve(4).name, "System");
        let self_pid = std::process::id();
        let self_info = cache.resolve(self_pid);
        assert_eq!(self_info.pid, self_pid);
        assert!(!self_info.name.is_empty());
    }

    #[test]
    fn test_format_ptr_query_name_ipv4_and_ipv6() {
        assert_eq!(
            format_ptr_query_name(IpAddr::V4(Ipv4Addr::new(150, 171, 109, 69))),
            "69.109.171.150.in-addr.arpa"
        );
        assert_eq!(
            format_ptr_query_name(IpAddr::V4(Ipv4Addr::new(75, 75, 75, 75))),
            "75.75.75.75.in-addr.arpa"
        );
        let v6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        assert_eq!(
            format_ptr_query_name(IpAddr::V6(v6)),
            "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn test_reverse_dns_disabled_is_noop() {
        // Must work cleanly outside a Tokio runtime without spawning any task or thread.
        let rdns = ReverseDnsHandle::disabled();
        assert!(!rdns.is_enabled());
        rdns.request(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        rdns.request(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(
            rdns.seen.read().unwrap().is_empty(),
            "disabled rDNS handle should return immediately without mutating seen cache"
        );
    }

    #[test]
    fn test_filter_interface_metrics_matching_and_fallback() {
        let make_metric = |name: &str| InterfaceMetrics {
            name: name.to_string(),
            local_ips: vec![],
            rx_bytes_per_sec: 100,
            tx_bytes_per_sec: 50,
            rx_packets_per_sec: 1,
            tx_packets_per_sec: 1,
            in_errors: 0,
            out_errors: 0,
            in_discards: 0,
            out_discards: 0,
        };
        let all = vec![
            make_metric("Wi-Fi 6E"),
            make_metric("Ethernet 2"),
            make_metric("Tailscale"),
        ];

        // Empty or whitespace filter -> returns all interfaces unchanged.
        assert_eq!(filter_interface_metrics(all.clone(), "").len(), 3);
        assert_eq!(filter_interface_metrics(all.clone(), "   ").len(), 3);

        // Case-insensitive substring match -> returns only matching interface(s).
        let wifi = filter_interface_metrics(all.clone(), "wi-fi");
        assert_eq!(wifi.len(), 1);
        assert_eq!(wifi[0].name, "Wi-Fi 6E");

        // Zero-match filter -> falls back safely to all interfaces.
        let fallback = filter_interface_metrics(all, "nonexistent-nic");
        assert_eq!(fallback.len(), 3);
    }
}
