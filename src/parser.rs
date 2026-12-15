use chrono::Utc;
use etherparse::{LaxSlicedPacket, NetSlice, SlicedPacket, TransportSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::types::{ErrorKind, NetworkError, Protocol, Severity};

/// Result of parsing a raw IP packet (IPv4 or IPv6) and its L4/L7 payloads.
#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub bytes: u64,
    pub tcp_flags: Option<String>,
    pub hostname: Option<String>,
    pub note: Option<String>,
    pub dns_mappings: Vec<(IpAddr, String)>,
    pub errors: Vec<NetworkError>,
}

/// Extracted DNS message metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsInfo {
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub qname: Option<String>,
    pub answers: Vec<(IpAddr, String)>,
}

/// Extracted plaintext HTTP request or response metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpInfo {
    Request {
        method: String,
        target: String,
        host: Option<String>,
    },
    Response {
        status: u16,
        reason: String,
    },
}

/// Extracted ICMPv4 error details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpErrorInfo {
    pub kind: ErrorKind,
    pub severity: Severity,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub code_desc: &'static str,
    pub embedded_dst_ip: Option<IpAddr>,
    pub embedded_src_port: Option<u16>,
    pub embedded_dst_port: Option<u16>,
    pub detail: String,
}

/// Parse a raw IPv4 (or IPv6) packet slice into structured telemetry, L7 metadata,
/// DNS IP->domain mappings, and detected network errors.
///
/// Guaranteed panic-free on arbitrary/truncated/malformed input.
pub fn parse_ipv4_packet(raw: &[u8]) -> Option<ParsedPacket> {
    if raw.len() < 20 {
        return None;
    }

    match SlicedPacket::from_ip(raw) {
        Ok(sliced) => Some(build_parsed_packet(raw.len() as u64, sliced.net, sliced.transport)),
        Err(err) => {
            // Try lax parsing to still surface header metadata + MalformedPacket error
            if let Ok(lax) = LaxSlicedPacket::from_ip(raw) {
                let (src_ip, dst_ip, proto) = match lax.net {
                    Some(etherparse::LaxNetSlice::Ipv4(ipv4)) => (
                        IpAddr::V4(ipv4.header().source_addr()),
                        IpAddr::V4(ipv4.header().destination_addr()),
                        Protocol::Other(ipv4.header().protocol().0),
                    ),
                    Some(etherparse::LaxNetSlice::Ipv6(ipv6)) => (
                        IpAddr::V6(ipv6.header().source_addr()),
                        IpAddr::V6(ipv6.header().destination_addr()),
                        Protocol::Other(ipv6.header().next_header().0),
                    ),
                    None => return None,
                };

                let malformed_err = NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Low,
                    kind: ErrorKind::MalformedPacket,
                    src_ip: Some(src_ip),
                    src_port: None,
                    dst_ip: Some(dst_ip),
                    dst_port: None,
                    domain: None,
                    process: None,
                    detail: format!("Malformed or truncated IP packet: {}", err),
                };

                return Some(ParsedPacket {
                    src_ip,
                    dst_ip,
                    src_port: 0,
                    dst_port: 0,
                    protocol: proto,
                    bytes: raw.len() as u64,
                    tcp_flags: None,
                    hostname: None,
                    note: Some("Malformed/truncated packet".to_string()),
                    dns_mappings: Vec::new(),
                    errors: vec![malformed_err],
                });
            }
            None
        }
    }
}

fn build_parsed_packet(
    raw_len: u64,
    net: Option<NetSlice<'_>>,
    transport: Option<TransportSlice<'_>>,
) -> ParsedPacket {
    let (src_ip, dst_ip, ip_proto, packet_bytes) = match net {
        Some(NetSlice::Ipv4(ipv4)) => {
            let hdr = ipv4.header();
            let total = (hdr.total_len() as u64).min(raw_len).max(hdr.slice().len() as u64);
            (
                IpAddr::V4(hdr.source_addr()),
                IpAddr::V4(hdr.destination_addr()),
                hdr.protocol().0,
                total,
            )
        }
        Some(NetSlice::Ipv6(ipv6)) => {
            let hdr = ipv6.header();
            (
                IpAddr::V6(hdr.source_addr()),
                IpAddr::V6(hdr.destination_addr()),
                hdr.next_header().0,
                raw_len,
            )
        }
        None => {
            return ParsedPacket {
                src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                src_port: 0,
                dst_port: 0,
                protocol: Protocol::Other(0),
                bytes: raw_len,
                tcp_flags: None,
                hostname: None,
                note: None,
                dns_mappings: Vec::new(),
                errors: Vec::new(),
            };
        }
    };

    let mut parsed = ParsedPacket {
        src_ip,
        dst_ip,
        src_port: 0,
        dst_port: 0,
        protocol: Protocol::Other(ip_proto),
        bytes: packet_bytes,
        tcp_flags: None,
        hostname: None,
        note: None,
        dns_mappings: Vec::new(),
        errors: Vec::new(),
    };

    match transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let src_port = tcp.source_port();
            let dst_port = tcp.destination_port();
            let payload = tcp.payload();

            parsed.src_port = src_port;
            parsed.dst_port = dst_port;
            parsed.protocol = Protocol::Tcp;

            let flags_str = format_tcp_flags(
                tcp.syn(),
                tcp.fin(),
                tcp.rst(),
                tcp.psh(),
                tcp.ack(),
                tcp.urg(),
                tcp.ece(),
                tcp.cwr(),
            );
            parsed.tcp_flags = Some(flags_str.clone());

            // TCP anomaly and RST detection
            detect_tcp_errors(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                tcp.syn(),
                tcp.fin(),
                tcp.rst(),
                tcp.psh(),
                tcp.ack(),
                tcp.urg(),
                &flags_str,
                &mut parsed.errors,
            );

            // L7 inspection on TCP payload
            if !payload.is_empty() {
                if (src_port == 53 || dst_port == 53) && payload.len() >= 14 {
                    // DNS over TCP has a 2-byte length prefix
                    let declared_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                    let end = (2 + declared_len).min(payload.len());
                    if end >= 14 {
                        if let Some(dns) = parse_dns_message(&payload[2..end]) {
                            apply_dns_info(&mut parsed, dns);
                        }
                    }
                } else if let Some(sni) = extract_tls_sni(payload) {
                    parsed.protocol = Protocol::Tls;
                    parsed.note = Some(format!("TLS SNI: {}", sni));
                    parsed.hostname = Some(sni);
                } else if let Some(http) = parse_http_peek(payload) {
                    apply_http_info(&mut parsed, http);
                } else if is_likely_tls(src_port, dst_port, payload) {
                    parsed.protocol = Protocol::Tls;
                }
            } else if src_port == 443 || dst_port == 443 || src_port == 8443 || dst_port == 8443 {
                parsed.protocol = Protocol::Tls;
            }
        }
        Some(TransportSlice::Udp(udp)) => {
            let src_port = udp.source_port();
            let dst_port = udp.destination_port();
            let payload = udp.payload();

            parsed.src_port = src_port;
            parsed.dst_port = dst_port;
            parsed.protocol = Protocol::Udp;

            if src_port == 53 || dst_port == 53 || src_port == 5353 || dst_port == 5353 {
                if let Some(dns) = parse_dns_message(payload) {
                    apply_dns_info(&mut parsed, dns);
                } else {
                    parsed.protocol = Protocol::Dns;
                }
            } else if src_port == 443 || dst_port == 443 {
                parsed.note = Some("QUIC/UDP-443".to_string());
            }
        }
        Some(TransportSlice::Icmpv4(icmp)) => {
            parsed.protocol = Protocol::Icmp;
            let raw_icmp = icmp.slice();
            if let Some(info) = parse_icmpv4_error(raw_icmp, src_ip, dst_ip) {
                parsed.note = Some(info.detail.clone());
                parsed.errors.push(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: info.severity,
                    kind: info.kind,
                    src_ip: Some(src_ip),
                    src_port: info.embedded_src_port,
                    dst_ip: info.embedded_dst_ip.or(Some(dst_ip)),
                    dst_port: info.embedded_dst_port,
                    domain: None,
                    process: None,
                    detail: info.detail,
                });
            } else if raw_icmp.len() >= 2 {
                let note = match raw_icmp[0] {
                    8 => "ICMP Echo Request".to_string(),
                    0 => "ICMP Echo Reply".to_string(),
                    t => format!("ICMP Type {} Code {}", t, raw_icmp[1]),
                };
                parsed.note = Some(note);
            }
        }
        Some(TransportSlice::Icmpv6(icmp6)) => {
            parsed.protocol = Protocol::Icmp;
            let raw_icmp6 = icmp6.slice();
            if raw_icmp6.len() >= 2 {
                let t = raw_icmp6[0];
                let c = raw_icmp6[1];
                parsed.note = Some(format!("ICMPv6 Type {} Code {}", t, c));
                match t {
                    1 => {
                        parsed.errors.push(NetworkError {
                            id: 0,
                            timestamp: Utc::now(),
                            severity: Severity::Medium,
                            kind: ErrorKind::IcmpUnreachable,
                            src_ip: Some(src_ip),
                            src_port: None,
                            dst_ip: Some(dst_ip),
                            dst_port: None,
                            domain: None,
                            process: None,
                            detail: format!("ICMPv6 Destination Unreachable (code {})", c),
                        });
                    }
                    3 => {
                        parsed.errors.push(NetworkError {
                            id: 0,
                            timestamp: Utc::now(),
                            severity: Severity::Low,
                            kind: ErrorKind::IcmpTimeExceeded,
                            src_ip: Some(src_ip),
                            src_port: None,
                            dst_ip: Some(dst_ip),
                            dst_port: None,
                            domain: None,
                            process: None,
                            detail: format!("ICMPv6 Time Exceeded (code {})", c),
                        });
                    }
                    4 => {
                        parsed.errors.push(NetworkError {
                            id: 0,
                            timestamp: Utc::now(),
                            severity: Severity::Medium,
                            kind: ErrorKind::IcmpParamProblem,
                            src_ip: Some(src_ip),
                            src_port: None,
                            dst_ip: Some(dst_ip),
                            dst_port: None,
                            domain: None,
                            process: None,
                            detail: format!("ICMPv6 Parameter Problem (code {})", c),
                        });
                    }
                    _ => {}
                }
            }
        }
        None => {
            // Keep IP-level Protocol::Other(ip_proto)
        }
    }

    parsed
}

#[allow(clippy::too_many_arguments)]
fn format_tcp_flags(
    syn: bool,
    fin: bool,
    rst: bool,
    psh: bool,
    ack: bool,
    urg: bool,
    ece: bool,
    cwr: bool,
) -> String {
    let mut parts = Vec::with_capacity(8);
    if syn {
        parts.push("SYN");
    }
    if fin {
        parts.push("FIN");
    }
    if rst {
        parts.push("RST");
    }
    if psh {
        parts.push("PSH");
    }
    if ack {
        parts.push("ACK");
    }
    if urg {
        parts.push("URG");
    }
    if ece {
        parts.push("ECE");
    }
    if cwr {
        parts.push("CWR");
    }
    if parts.is_empty() {
        "NONE".to_string()
    } else {
        parts.join(",")
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_tcp_errors(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    syn: bool,
    fin: bool,
    rst: bool,
    psh: bool,
    ack: bool,
    urg: bool,
    flags_str: &str,
    errors: &mut Vec<NetworkError>,
) {
    let mut anomaly_detail: Option<String> = None;

    if fin && psh && urg {
        anomaly_detail = Some(format!(
            "TCP Xmas scan anomaly detected ({}) {}:{} -> {}:{}",
            flags_str, src_ip, src_port, dst_ip, dst_port
        ));
    } else if !syn && !fin && !rst && !psh && !ack && !urg {
        anomaly_detail = Some(format!(
            "TCP Null scan anomaly detected (no flags) {}:{} -> {}:{}",
            src_ip, src_port, dst_ip, dst_port
        ));
    } else if syn && fin {
        anomaly_detail = Some(format!(
            "Illegal TCP flag combination SYN+FIN ({}) {}:{} -> {}:{}",
            flags_str, src_ip, src_port, dst_ip, dst_port
        ));
    } else if syn && rst {
        anomaly_detail = Some(format!(
            "Illegal TCP flag combination SYN+RST ({}) {}:{} -> {}:{}",
            flags_str, src_ip, src_port, dst_ip, dst_port
        ));
    }

    if let Some(detail) = anomaly_detail {
        errors.push(NetworkError {
            id: 0,
            timestamp: Utc::now(),
            severity: Severity::High,
            kind: ErrorKind::TcpFlagAnomaly,
            src_ip: Some(src_ip),
            src_port: Some(src_port),
            dst_ip: Some(dst_ip),
            dst_port: Some(dst_port),
            domain: None,
            process: None,
            detail,
        });
    } else if rst {
        errors.push(NetworkError {
            id: 0,
            timestamp: Utc::now(),
            severity: Severity::Low,
            kind: ErrorKind::TcpReset,
            src_ip: Some(src_ip),
            src_port: Some(src_port),
            dst_ip: Some(dst_ip),
            dst_port: Some(dst_port),
            domain: None,
            process: None,
            detail: format!(
                "TCP connection reset ({}) {}:{} -> {}:{}",
                flags_str, src_ip, src_port, dst_ip, dst_port
            ),
        });
    }
}

fn is_likely_tls(src_port: u16, dst_port: u16, payload: &[u8]) -> bool {
    if payload.len() >= 5 {
        let content_type = payload[0];
        let major = payload[1];
        let minor = payload[2];
        if matches!(content_type, 0x14..=0x17) && major == 0x03 && minor <= 0x04 {
            return true;
        }
    }
    matches!(src_port, 443 | 8443 | 993 | 995 | 465 | 853)
        || matches!(dst_port, 443 | 8443 | 993 | 995 | 465 | 853)
}

fn apply_dns_info(parsed: &mut ParsedPacket, dns: DnsInfo) {
    parsed.protocol = Protocol::Dns;

    if let Some(ref qname) = dns.qname {
        parsed.hostname = Some(qname.clone());
    }

    if dns.is_response {
        let rcode_error = match dns.rcode {
            1 => Some((ErrorKind::DnsFormatError, Severity::Low, "FORMERR")),
            2 => Some((ErrorKind::DnsServfail, Severity::Medium, "SERVFAIL")),
            3 => Some((ErrorKind::DnsNxdomain, Severity::Low, "NXDOMAIN")),
            5 => Some((ErrorKind::DnsRefused, Severity::Medium, "REFUSED")),
            _ => None,
        };

        if let Some((kind, severity, label)) = rcode_error {
            let domain_display = dns.qname.as_deref().unwrap_or("<unknown>");
            let detail = format!("DNS {} for '{}'", label, domain_display);
            parsed.note = Some(detail.clone());
            parsed.errors.push(NetworkError {
                id: 0,
                timestamp: Utc::now(),
                severity,
                kind,
                src_ip: Some(parsed.src_ip),
                src_port: Some(parsed.src_port),
                dst_ip: Some(parsed.dst_ip),
                dst_port: Some(parsed.dst_port),
                domain: dns.qname.clone(),
                process: None,
                detail,
            });
        } else if !dns.answers.is_empty() {
            let domain_display = dns.qname.as_deref().unwrap_or("<unknown>");
            parsed.note = Some(format!(
                "DNS Answer: {} ({} IP{})",
                domain_display,
                dns.answers.len(),
                if dns.answers.len() == 1 { "" } else { "s" }
            ));
        } else if let Some(ref q) = dns.qname {
            parsed.note = Some(format!("DNS Response: {} (rcode={})", q, dns.rcode));
        }
        parsed.dns_mappings.extend(dns.answers);
    } else if let Some(ref q) = dns.qname {
        parsed.note = Some(format!("DNS Query: {}", q));
    }
}

fn apply_http_info(parsed: &mut ParsedPacket, http: HttpInfo) {
    parsed.protocol = Protocol::Http;
    match http {
        HttpInfo::Request {
            method,
            target,
            host,
        } => {
            if let Some(ref h) = host {
                parsed.hostname = Some(h.clone());
                parsed.note = Some(format!("HTTP {} {}{}", method, h, target));
            } else {
                parsed.note = Some(format!("HTTP {} {}", method, target));
            }
        }
        HttpInfo::Response { status, reason } => {
            let summary = if reason.is_empty() {
                format!("HTTP {}", status)
            } else {
                format!("HTTP {} {}", status, reason)
            };
            parsed.note = Some(summary.clone());

            if (400..=499).contains(&status) {
                parsed.errors.push(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Low,
                    kind: ErrorKind::HttpClientError,
                    src_ip: Some(parsed.src_ip),
                    src_port: Some(parsed.src_port),
                    dst_ip: Some(parsed.dst_ip),
                    dst_port: Some(parsed.dst_port),
                    domain: parsed.hostname.clone(),
                    process: None,
                    detail: format!("{} from {}:{}", summary, parsed.src_ip, parsed.src_port),
                });
            } else if (500..=599).contains(&status) {
                parsed.errors.push(NetworkError {
                    id: 0,
                    timestamp: Utc::now(),
                    severity: Severity::Medium,
                    kind: ErrorKind::HttpServerError,
                    src_ip: Some(parsed.src_ip),
                    src_port: Some(parsed.src_port),
                    dst_ip: Some(parsed.dst_ip),
                    dst_port: Some(parsed.dst_port),
                    domain: parsed.hostname.clone(),
                    process: None,
                    detail: format!("{} from {}:{}", summary, parsed.src_ip, parsed.src_port),
                });
            }
        }
    }
}

/// Zero-panic RFC 1035 DNS message parser.
/// Extracts RCODE, QNAME, and A/AAAA answer IP -> domain mappings, safely handling
/// compression pointers with loop guards.
pub fn parse_dns_message(msg: &[u8]) -> Option<DnsInfo> {
    if msg.len() < 12 {
        return None;
    }

    let tx_id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000F) as u8;

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut offset = 12usize;
    let mut qname: Option<String> = None;

    // Parse question section (bounded to prevent DoS on forged counts)
    for _ in 0..qdcount.min(64) {
        let (name, next_offset) = match read_dns_name(msg, offset) {
            Some(v) => v,
            None => break,
        };
        offset = next_offset;
        if offset.checked_add(4).map_or(true, |end| end > msg.len()) {
            break;
        }
        // qtype = msg[offset..offset+2], qclass = msg[offset+2..offset+4]
        offset += 4;
        if qname.is_none() && !name.is_empty() {
            qname = Some(name);
        }
    }

    // Parse answer section for A (1) and AAAA (28) records
    let mut answers = Vec::new();
    if is_response {
        for _ in 0..ancount.min(128) {
            if offset >= msg.len() {
                break;
            }
            let (rr_name, next_offset) = match read_dns_name(msg, offset) {
                Some(v) => v,
                None => break,
            };
            offset = next_offset;

            if offset.checked_add(10).map_or(true, |end| end > msg.len()) {
                break;
            }

            let rtype = u16::from_be_bytes([msg[offset], msg[offset + 1]]);
            let rclass = u16::from_be_bytes([msg[offset + 2], msg[offset + 3]]);
            let rdlength = u16::from_be_bytes([msg[offset + 8], msg[offset + 9]]) as usize;
            offset += 10;

            let rdata_end = match offset.checked_add(rdlength) {
                Some(end) if end <= msg.len() => end,
                _ => break,
            };
            let rdata = &msg[offset..rdata_end];
            offset = rdata_end;

            if rclass == 1 {
                let ip = match (rtype, rdlength) {
                    (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                        rdata[0], rdata[1], rdata[2], rdata[3],
                    ))),
                    (28, 16) => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(rdata);
                        Some(IpAddr::V6(Ipv6Addr::from(octets)))
                    }
                    _ => None,
                };

                if let Some(ip_addr) = ip {
                    // Prefer associating the IP with the queried QNAME (e.g. across CNAMEs),
                    // and also preserve the RR owner name if distinct.
                    if let Some(ref q) = qname {
                        answers.push((ip_addr, q.clone()));
                        if !rr_name.is_empty() && rr_name != *q {
                            answers.push((ip_addr, rr_name));
                        }
                    } else if !rr_name.is_empty() {
                        answers.push((ip_addr, rr_name));
                    }
                }
            }
        }
    }

    Some(DnsInfo {
        tx_id,
        is_response,
        rcode,
        qname,
        answers,
    })
}

/// Safely decode a DNS domain name at `start_offset` with compression pointer support
/// and strict loop/length guards.
fn read_dns_name(msg: &[u8], start_offset: usize) -> Option<(String, usize)> {
    const MAX_JUMPS: usize = 16;
    const MAX_LABELS: usize = 128;
    const MAX_NAME_LEN: usize = 255;

    let mut pos = start_offset;
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    let mut end_offset: Option<usize> = None;
    let mut labels: Vec<String> = Vec::new();

    loop {
        let len_byte = *msg.get(pos)?;
        if len_byte == 0 {
            let next_pos = end_offset.unwrap_or(pos + 1);
            return Some((labels.join("."), next_pos));
        }

        match len_byte & 0xC0 {
            0xC0 => {
                // Compression pointer
                let second = *msg.get(pos + 1)?;
                let target = (((len_byte & 0x3F) as usize) << 8) | (second as usize);
                if target >= msg.len() || jumps >= MAX_JUMPS {
                    return None;
                }
                if end_offset.is_none() {
                    end_offset = Some(pos + 2);
                }
                pos = target;
                jumps += 1;
            }
            0x00 => {
                let label_len = len_byte as usize;
                let label_start = pos + 1;
                let label_end = label_start.checked_add(label_len)?;
                let label_bytes = msg.get(label_start..label_end)?;

                if labels.len() >= MAX_LABELS {
                    return None;
                }
                total_len = total_len.saturating_add(label_len + 1);
                if total_len > MAX_NAME_LEN {
                    return None;
                }

                let label = String::from_utf8_lossy(label_bytes).to_ascii_lowercase();
                labels.push(label);
                pos = label_end;
            }
            _ => {
                // Reserved / unsupported label type
                return None;
            }
        }
    }
}

/// Zero-panic TLS ClientHello SNI extractor.
/// Inspects a TCP payload for a TLS Handshake (`0x16`) ClientHello (`0x01`) record
/// and extracts the `server_name` (extension `0x0000`) hostname if present.
pub fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header (5 bytes) + Handshake header (4 bytes)
    if payload.len() < 9 {
        return None;
    }
    // ContentType = Handshake (22 / 0x16)
    if payload[0] != 0x16 {
        return None;
    }
    // Legacy record version: 0x03 0x00..=0x04
    if payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = 5usize.saturating_add(record_len).min(payload.len());

    // HandshakeType = ClientHello (1 / 0x01)
    if *payload.get(5)? != 0x01 {
        return None;
    }
    let hs_len = ((payload[6] as usize) << 16)
        | ((payload[7] as usize) << 8)
        | (payload[8] as usize);
    let hs_end = 9usize.saturating_add(hs_len).min(record_end);

    // Skip ClientHello legacy_version (2) + random (32)
    let mut pos = 9 + 2 + 32;
    if pos >= hs_end {
        return None;
    }

    // Skip session_id (1-byte length + bytes)
    let session_id_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;
    if pos + 2 > hs_end {
        return None;
    }

    // Skip cipher_suites (2-byte length + bytes)
    let cipher_suites_len = read_u16_be(payload, pos)? as usize;
    pos = pos.checked_add(2)?.checked_add(cipher_suites_len)?;
    if pos + 1 > hs_end {
        return None;
    }

    // Skip compression_methods (1-byte length + bytes)
    let compression_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(compression_len)?;
    if pos + 2 > hs_end {
        return None;
    }

    // Extensions block
    let extensions_len = read_u16_be(payload, pos)? as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.saturating_add(extensions_len).min(hs_end);

    while pos.checked_add(4).map_or(false, |next| next <= ext_end) {
        let ext_type = read_u16_be(payload, pos)?;
        let ext_len = read_u16_be(payload, pos + 2)? as usize;
        pos += 4;

        let ext_data_end = match pos.checked_add(ext_len) {
            Some(end) if end <= ext_end => end,
            _ => break,
        };

        if ext_type == 0x0000 {
            // Server Name Indication extension
            let ext_data = &payload[pos..ext_data_end];
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = read_u16_be(ext_data, 0)? as usize;
            let list_end = 2usize.saturating_add(list_len).min(ext_data.len());
            let mut list_pos = 2usize;

            while list_pos.checked_add(3).map_or(false, |next| next <= list_end) {
                let name_type = ext_data[list_pos];
                let name_len = read_u16_be(ext_data, list_pos + 1)? as usize;
                list_pos += 3;

                let name_end = match list_pos.checked_add(name_len) {
                    Some(end) if end <= list_end => end,
                    _ => break,
                };

                if name_type == 0x00 && name_len > 0 && name_len <= 255 {
                    let raw_name = &ext_data[list_pos..name_end];
                    if let Ok(s) = std::str::from_utf8(raw_name) {
                        let host = s.trim().to_ascii_lowercase();
                        if !host.is_empty()
                            && host
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                        {
                            return Some(host);
                        }
                    }
                }
                list_pos = name_end;
            }
            return None;
        }

        pos = ext_data_end;
    }

    None
}

/// Zero-panic plaintext HTTP/1.x request & response peeker.
pub fn parse_http_peek(payload: &[u8]) -> Option<HttpInfo> {
    if payload.len() < 12 {
        return None;
    }
    let inspect_len = payload.len().min(2048);
    let slice = &payload[..inspect_len];

    // Response: starts with "HTTP/1."
    if slice.starts_with(b"HTTP/1.") {
        let first_line_end = slice
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(slice.len());
        let first_line = std::str::from_utf8(&slice[..first_line_end]).ok()?;
        let mut parts = first_line.splitn(3, ' ');
        let _version = parts.next()?;
        let status_str = parts.next()?;
        let status: u16 = status_str.parse().ok()?;
        if !(100..=599).contains(&status) {
            return None;
        }
        let reason = parts.next().unwrap_or("").trim().to_string();
        return Some(HttpInfo::Response { status, reason });
    }

    // Request: starts with a standard HTTP method
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"PATCH ",
        b"OPTIONS ",
        b"CONNECT ",
    ];

    if !METHODS.iter().any(|m| slice.starts_with(m)) {
        return None;
    }

    let first_line_end = slice
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(slice.len());
    let first_line = std::str::from_utf8(&slice[..first_line_end]).ok()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }

    // Scan headers for Host:
    let text = String::from_utf8_lossy(slice);
    let mut host: Option<String> = None;
    for line in text.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw_host = v.trim();
                if !raw_host.is_empty() {
                    // Strip trailing :port for IPv4/domain hosts (keep bracketed IPv6 intact)
                    let normalized = if raw_host.starts_with('[') {
                        raw_host.to_ascii_lowercase()
                    } else if let Some((h, _port)) = raw_host.rsplit_once(':') {
                        h.trim().to_ascii_lowercase()
                    } else {
                        raw_host.to_ascii_lowercase()
                    };
                    if !normalized.is_empty() {
                        host = Some(normalized);
                    }
                }
                break;
            }
        }
    }

    Some(HttpInfo::Request {
        method,
        target,
        host,
    })
}

/// Zero-panic ICMPv4 error decoder for Type 3 (Destination Unreachable),
/// Type 11 (Time Exceeded), and Type 12 (Parameter Problem), including embedded
/// original IPv4 header extraction.
pub fn parse_icmpv4_error(
    raw_icmp: &[u8],
    reporter_ip: IpAddr,
    outer_dst_ip: IpAddr,
) -> Option<IcmpErrorInfo> {
    if raw_icmp.len() < 8 {
        return None;
    }

    let icmp_type = raw_icmp[0];
    let icmp_code = raw_icmp[1];

    let (kind, severity, type_label, code_desc) = match icmp_type {
        3 => {
            let desc = match icmp_code {
                0 => "Network Unreachable",
                1 => "Host Unreachable",
                2 => "Protocol Unreachable",
                3 => "Port Unreachable",
                4 => "Fragmentation Needed (DF set)",
                5 => "Source Route Failed",
                6 => "Destination Network Unknown",
                7 => "Destination Host Unknown",
                9 => "Network Administratively Prohibited",
                10 => "Host Administratively Prohibited",
                13 => "Communication Administratively Prohibited",
                _ => "Destination Unreachable",
            };
            (
                ErrorKind::IcmpUnreachable,
                Severity::Medium,
                "ICMP Dest Unreachable",
                desc,
            )
        }
        11 => {
            let desc = match icmp_code {
                0 => "TTL Exceeded in Transit",
                1 => "Fragment Reassembly Time Exceeded",
                _ => "Time Exceeded",
            };
            (
                ErrorKind::IcmpTimeExceeded,
                Severity::Low,
                "ICMP Time Exceeded",
                desc,
            )
        }
        12 => {
            let desc = match icmp_code {
                0 => "Pointer Indicates Error",
                1 => "Missing Required Option",
                2 => "Bad Length",
                _ => "Parameter Problem",
            };
            (
                ErrorKind::IcmpParamProblem,
                Severity::Medium,
                "ICMP Parameter Problem",
                desc,
            )
        }
        _ => return None,
    };

    // Inspect embedded original IPv4 header (starts at ICMP offset 8)
    let mut embedded_dst_ip: Option<IpAddr> = None;
    let mut embedded_src_port: Option<u16> = None;
    let mut embedded_dst_port: Option<u16> = None;

    if raw_icmp.len() >= 28 {
        let embedded = &raw_icmp[8..];
        let version = embedded[0] >> 4;
        let ihl = ((embedded[0] & 0x0F) as usize) * 4;
        if version == 4 && ihl >= 20 && embedded.len() >= ihl {
            let orig_dst = Ipv4Addr::new(embedded[16], embedded[17], embedded[18], embedded[19]);
            embedded_dst_ip = Some(IpAddr::V4(orig_dst));

            let orig_proto = embedded[9];
            if (orig_proto == 6 || orig_proto == 17) && embedded.len() >= ihl + 4 {
                embedded_src_port = Some(u16::from_be_bytes([embedded[ihl], embedded[ihl + 1]]));
                embedded_dst_port =
                    Some(u16::from_be_bytes([embedded[ihl + 2], embedded[ihl + 3]]));
            }
        }
    }

    let target_desc = match (embedded_dst_ip, embedded_dst_port) {
        (Some(ip), Some(port)) => format!(" for original dst {}:{}", ip, port),
        (Some(ip), None) => format!(" for original dst {}", ip),
        _ => format!(" (reported by {} to {})", reporter_ip, outer_dst_ip),
    };

    let detail = format!(
        "{}: {} (type {}, code {}){}",
        type_label, code_desc, icmp_type, icmp_code, target_desc
    );

    Some(IcmpErrorInfo {
        kind,
        severity,
        icmp_type,
        icmp_code,
        code_desc,
        embedded_dst_ip,
        embedded_src_port,
        embedded_dst_port,
        detail,
    })
}

#[inline]
fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset + 1)?;
    Some(u16::from_be_bytes([b0, b1]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn build_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ipv4(src, dst, 64).udp(sport, dport);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, payload).unwrap();
        buf
    }

    fn build_ipv4_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut builder = PacketBuilder::ipv4(src, dst, 64).tcp(sport, dport, 1000, 65535);
        if flags & 0x01 != 0 {
            builder = builder.fin();
        }
        if flags & 0x02 != 0 {
            builder = builder.syn();
        }
        if flags & 0x04 != 0 {
            builder = builder.rst();
        }
        if flags & 0x08 != 0 {
            builder = builder.psh();
        }
        if flags & 0x10 != 0 {
            builder = builder.ack(1);
        }
        if flags & 0x20 != 0 {
            builder = builder.urg(0);
        }
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, payload).unwrap();
        buf
    }

    fn encode_dns_labels(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn test_dns_nxdomain_parsing() {
        // DNS response with RCODE=3 (NXDOMAIN) for "xj82k9q.top"
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes()); // TX ID
        dns.extend_from_slice(&0x8183u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=3
        dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        dns.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        dns.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        dns.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
        dns.extend_from_slice(&encode_dns_labels("xj82k9q.top"));
        dns.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

        let pkt = build_ipv4_udp([8, 8, 8, 8], [10, 0, 0, 165], 53, 51234, &dns);
        let parsed = parse_ipv4_packet(&pkt).expect("valid DNS packet");

        assert_eq!(parsed.protocol, Protocol::Dns);
        assert_eq!(parsed.hostname.as_deref(), Some("xj82k9q.top"));
        assert_eq!(parsed.errors.len(), 1);
        assert_eq!(parsed.errors[0].kind, ErrorKind::DnsNxdomain);
        assert_eq!(parsed.errors[0].domain.as_deref(), Some("xj82k9q.top"));
    }

    #[test]
    fn test_dns_a_record_answer_with_compression_pointer() {
        // DNS response for "api.github.com" returning A=140.82.114.6 using pointer 0xC00C
        let mut dns = Vec::new();
        dns.extend_from_slice(&0xABCDu16.to_be_bytes()); // TX ID
        dns.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RCODE=0
        dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        dns.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        // Question at offset 12 (0x0C)
        dns.extend_from_slice(&encode_dns_labels("api.github.com"));
        dns.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        // Answer with compression pointer back to offset 12
        dns.extend_from_slice(&[0xC0, 0x0C]);
        dns.extend_from_slice(&1u16.to_be_bytes()); // TYPE = A
        dns.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
        dns.extend_from_slice(&60u32.to_be_bytes()); // TTL
        dns.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
        dns.extend_from_slice(&[140, 82, 114, 6]); // IPv4

        let pkt = build_ipv4_udp([1, 1, 1, 1], [10, 0, 0, 165], 53, 55000, &dns);
        let parsed = parse_ipv4_packet(&pkt).expect("valid DNS A answer");

        assert_eq!(parsed.protocol, Protocol::Dns);
        assert_eq!(parsed.hostname.as_deref(), Some("api.github.com"));
        assert!(parsed.errors.is_empty());
        assert_eq!(
            parsed.dns_mappings,
            vec![(
                IpAddr::V4(Ipv4Addr::new(140, 82, 114, 6)),
                "api.github.com".to_string()
            )]
        );
    }

    #[test]
    fn test_dns_compression_loop_guard_zero_panic() {
        // Malicious DNS packet with self-referential compression pointer at offset 12 -> 12
        let mut dns = vec![0u8; 12];
        dns[4..6].copy_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        let info = parse_dns_message(&dns).expect("returns without panic");
        assert!(info.qname.is_none());
    }

    #[test]
    fn test_tls_client_hello_sni_extraction() {
        let host = b"api.openai.com";

        // Build SNI extension payload: list_len (2) + name_type (1) + name_len (2) + host
        let mut sni_ext_data = Vec::new();
        let entry_len = (1 + 2 + host.len()) as u16;
        sni_ext_data.extend_from_slice(&entry_len.to_be_bytes());
        sni_ext_data.push(0x00); // host_name
        sni_ext_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(host);

        // Extensions block: dummy GREASE ext + SNI ext
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0017u16.to_be_bytes()); // extended_master_secret
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);

        // ClientHello body
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch_body.extend_from_slice(&[0xAA; 32]); // Random
        ch_body.push(0); // Session ID len = 0
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // Cipher suites len
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.push(1); // Compression methods len
        ch_body.push(0); // null compression
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        // Handshake header
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = ch_body.len();
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&ch_body);

        // TLS record header
        let mut tls = Vec::new();
        tls.push(0x16); // Handshake
        tls.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
        tls.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls.extend_from_slice(&hs);

        let pkt = build_ipv4_tcp([10, 0, 0, 165], [104, 18, 7, 192], 52100, 443, 0x18, &tls);
        let parsed = parse_ipv4_packet(&pkt).expect("valid TLS packet");

        assert_eq!(parsed.protocol, Protocol::Tls);
        assert_eq!(parsed.hostname.as_deref(), Some("api.openai.com"));
        assert!(parsed.errors.is_empty());
    }

    #[test]
    fn test_http_request_host_and_error_responses() {
        let req_payload = b"GET /v1/health HTTP/1.1\r\nHost: status.example.org:80\r\nUser-Agent: test\r\n\r\n";
        let req_pkt = build_ipv4_tcp([10, 0, 0, 165], [93, 184, 216, 34], 54000, 80, 0x18, req_payload);
        let parsed_req = parse_ipv4_packet(&req_pkt).expect("valid HTTP req");
        assert_eq!(parsed_req.protocol, Protocol::Http);
        assert_eq!(parsed_req.hostname.as_deref(), Some("status.example.org"));
        assert!(parsed_req.errors.is_empty());

        let resp_404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let pkt_404 = build_ipv4_tcp([93, 184, 216, 34], [10, 0, 0, 165], 80, 54000, 0x18, resp_404);
        let parsed_404 = parse_ipv4_packet(&pkt_404).expect("valid HTTP 404");
        assert_eq!(parsed_404.protocol, Protocol::Http);
        assert_eq!(parsed_404.errors.len(), 1);
        assert_eq!(parsed_404.errors[0].kind, ErrorKind::HttpClientError);

        let resp_503 = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\n\r\n";
        let pkt_503 = build_ipv4_tcp([93, 184, 216, 34], [10, 0, 0, 165], 80, 54000, 0x18, resp_503);
        let parsed_503 = parse_ipv4_packet(&pkt_503).expect("valid HTTP 503");
        assert_eq!(parsed_503.protocol, Protocol::Http);
        assert_eq!(parsed_503.errors.len(), 1);
        assert_eq!(parsed_503.errors[0].kind, ErrorKind::HttpServerError);
        assert_eq!(parsed_503.errors[0].severity, Severity::Medium);
    }

    #[test]
    fn test_tcp_rst_and_flag_anomalies() {
        // TCP RST
        let rst_pkt = build_ipv4_tcp([185, 220, 101, 42], [10, 0, 0, 165], 4444, 51000, 0x04, &[]);
        let parsed_rst = parse_ipv4_packet(&rst_pkt).expect("valid RST");
        assert_eq!(parsed_rst.tcp_flags.as_deref(), Some("RST"));
        assert_eq!(parsed_rst.errors.len(), 1);
        assert_eq!(parsed_rst.errors[0].kind, ErrorKind::TcpReset);

        // TCP Xmas scan (FIN=0x01 | PSH=0x08 | URG=0x20 = 0x29)
        let xmas_pkt = build_ipv4_tcp([198, 51, 100, 77], [10, 0, 0, 165], 40123, 22, 0x29, &[]);
        let parsed_xmas = parse_ipv4_packet(&xmas_pkt).expect("valid Xmas");
        assert_eq!(parsed_xmas.tcp_flags.as_deref(), Some("FIN,PSH,URG"));
        assert_eq!(parsed_xmas.errors.len(), 1);
        assert_eq!(parsed_xmas.errors[0].kind, ErrorKind::TcpFlagAnomaly);
        assert_eq!(parsed_xmas.errors[0].severity, Severity::High);

        // TCP Null scan (flags == 0)
        let null_pkt = build_ipv4_tcp([198, 51, 100, 77], [10, 0, 0, 165], 40124, 445, 0x00, &[]);
        let parsed_null = parse_ipv4_packet(&null_pkt).expect("valid Null");
        assert_eq!(parsed_null.tcp_flags.as_deref(), Some("NONE"));
        assert_eq!(parsed_null.errors[0].kind, ErrorKind::TcpFlagAnomaly);

        // TCP SYN+FIN
        let synfin_pkt = build_ipv4_tcp([198, 51, 100, 77], [10, 0, 0, 165], 40125, 80, 0x03, &[]);
        let parsed_synfin = parse_ipv4_packet(&synfin_pkt).expect("valid SYN+FIN");
        assert_eq!(parsed_synfin.errors[0].kind, ErrorKind::TcpFlagAnomaly);
    }

    #[test]
    fn test_icmp_unreachable_with_embedded_ipv4() {
        // Original UDP packet from 10.0.0.165:53000 to 198.51.100.99:4444
        let orig_pkt = build_ipv4_udp([10, 0, 0, 165], [198, 51, 100, 99], 53000, 4444, &[1, 2, 3, 4]);
        let embedded = &orig_pkt[..28]; // 20B IPv4 + 8B UDP

        let builder = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 165], 64)
            .icmpv4(etherparse::Icmpv4Type::DestinationUnreachable(
                etherparse::icmpv4::DestUnreachableHeader::Port,
            ));
        let mut pkt = Vec::with_capacity(builder.size(embedded.len()));
        builder.write(&mut pkt, embedded).unwrap();

        let parsed = parse_ipv4_packet(&pkt).expect("valid ICMP unreachable");
        assert_eq!(parsed.protocol, Protocol::Icmp);
        assert_eq!(parsed.errors.len(), 1);
        let err = &parsed.errors[0];
        assert_eq!(err.kind, ErrorKind::IcmpUnreachable);
        assert_eq!(
            err.dst_ip,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
        );
        assert_eq!(err.dst_port, Some(4444));
        assert!(err.detail.contains("Port Unreachable"));
        assert!(err.detail.contains("198.51.100.99:4444"));
    }

    #[test]
    fn test_dns_aaaa_servfail_refused_and_tcp_dns() {
        // DNS AAAA response for ipv6.example.com -> 2001:db8::1
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x2222u16.to_be_bytes());
        dns.extend_from_slice(&0x8180u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        dns.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&encode_dns_labels("ipv6.example.com"));
        dns.extend_from_slice(&28u16.to_be_bytes()); // QTYPE = AAAA
        dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        dns.extend_from_slice(&[0xC0, 0x0C]);
        dns.extend_from_slice(&28u16.to_be_bytes()); // TYPE = AAAA
        dns.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
        dns.extend_from_slice(&120u32.to_be_bytes());
        dns.extend_from_slice(&16u16.to_be_bytes());
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        dns.extend_from_slice(&v6.octets());

        // Wrap in TCP DNS (2-byte length prefix)
        let mut tcp_dns = Vec::new();
        tcp_dns.extend_from_slice(&(dns.len() as u16).to_be_bytes());
        tcp_dns.extend_from_slice(&dns);

        let pkt = build_ipv4_tcp([1, 1, 1, 1], [10, 0, 0, 165], 53, 55100, 0x18, &tcp_dns);
        let parsed = parse_ipv4_packet(&pkt).expect("valid TCP DNS AAAA");
        assert_eq!(parsed.protocol, Protocol::Dns);
        assert_eq!(
            parsed.dns_mappings,
            vec![(IpAddr::V6(v6), "ipv6.example.com".to_string())]
        );

        // SERVFAIL (RCODE=2), REFUSED (RCODE=5), FORMERR (RCODE=1)
        for (rcode, expected_kind) in [
            (1u16, ErrorKind::DnsFormatError),
            (2u16, ErrorKind::DnsServfail),
            (5u16, ErrorKind::DnsRefused),
        ] {
            let mut err_dns = Vec::new();
            err_dns.extend_from_slice(&0x3333u16.to_be_bytes());
            err_dns.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes());
            err_dns.extend_from_slice(&1u16.to_be_bytes());
            err_dns.extend_from_slice(&0u16.to_be_bytes());
            err_dns.extend_from_slice(&0u16.to_be_bytes());
            err_dns.extend_from_slice(&0u16.to_be_bytes());
            err_dns.extend_from_slice(&encode_dns_labels("fail.test"));
            err_dns.extend_from_slice(&1u16.to_be_bytes());
            err_dns.extend_from_slice(&1u16.to_be_bytes());

            let err_pkt = build_ipv4_udp([8, 8, 8, 8], [10, 0, 0, 165], 53, 55101, &err_dns);
            let parsed_err = parse_ipv4_packet(&err_pkt).expect("valid DNS error");
            assert_eq!(parsed_err.errors.len(), 1);
            assert_eq!(parsed_err.errors[0].kind, expected_kind);
            assert_eq!(parsed_err.errors[0].domain.as_deref(), Some("fail.test"));
        }
    }

    #[test]
    fn test_tcp_syn_rst_and_icmp_time_exceeded_and_param_problem() {
        // TCP SYN+RST anomaly
        let synrst_pkt = build_ipv4_tcp([198, 51, 100, 77], [10, 0, 0, 165], 40126, 443, 0x06, &[]);
        let parsed_synrst = parse_ipv4_packet(&synrst_pkt).expect("valid SYN+RST");
        assert_eq!(parsed_synrst.tcp_flags.as_deref(), Some("SYN,RST"));
        assert_eq!(parsed_synrst.errors.len(), 1);
        assert_eq!(parsed_synrst.errors[0].kind, ErrorKind::TcpFlagAnomaly);

        // ICMP Type 11 (Time Exceeded)
        let orig = build_ipv4_udp([10, 0, 0, 165], [1, 1, 1, 1], 55000, 33434, &[0; 4]);
        let mut raw_ttl = vec![11u8, 0, 0, 0, 0, 0, 0, 0];
        raw_ttl.extend_from_slice(&orig[..28]);
        let info_ttl = parse_icmpv4_error(
            &raw_ttl,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165)),
        )
        .expect("ICMP time exceeded");
        assert_eq!(info_ttl.kind, ErrorKind::IcmpTimeExceeded);
        assert_eq!(info_ttl.embedded_dst_ip, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        // ICMP Type 12 (Parameter Problem)
        let raw_param = vec![12u8, 0, 0, 0, 0, 0, 0, 0];
        let info_param = parse_icmpv4_error(
            &raw_param,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 165)),
        )
        .expect("ICMP param problem");
        assert_eq!(info_param.kind, ErrorKind::IcmpParamProblem);
    }

    #[test]
    fn test_garbage_and_truncated_inputs_never_panic() {
        assert!(parse_ipv4_packet(&[]).is_none());
        assert!(parse_ipv4_packet(&[0x45; 10]).is_none());
        assert!(extract_tls_sni(&[0x16, 0x03, 0x01, 0xFF, 0xFF, 0x01, 0x00, 0xFF, 0xFF]).is_none());
        assert!(parse_dns_message(&[0u8; 5]).is_none());
        assert!(parse_http_peek(b"GET /").is_none());
        assert!(parse_icmpv4_error(&[3, 3, 0, 0], IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
    }
}
