//! Pure-Rust Async NAT-PMP (RFC 6886), PCP v2 (RFC 6887), and UPnP IGD v1/v2 Automatic Router
//! Port Mapper (`WANIPConnection:1`, `WANIPConnection:2`, `WANPPPConnection:1`).
//!
//! Zero OpenSSL, zero third-party XML/HTTP dependencies, cross-platform (`macOS` + `Windows`),
//! SSRF-hardened (strict local RFC 1918 subnet validation + 128 KiB HTTP response cap), and
//! non-blocking (`0ms` endpoint startup latency with 20-minute background lease renewal and
//! best-effort shutdown release).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use zerotwo_proto::CandidateKind;

use crate::overlay::{classify_interface_ip_with_flags, is_cgnat_ipv4, is_fake_ip_proxy_ipv4};
use crate::stun::StunProbeReport;

/// Default NAT-PMP / PCP gateway UDP port (RFC 6886 / RFC 6887).
pub const NAT_PMP_PCP_PORT: u16 = 5351;

/// Standard UPnP SSDP IPv4 multicast address (`239.255.255.250:1900`).
pub const UPNP_SSDP_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const UPNP_SSDP_PORT: u16 = 1900;

/// Requested router port-mapping lease duration in seconds (1 hour, renewed every 20 minutes).
pub const DEFAULT_PORTMAP_LEASE_SECS: u32 = 3600;

/// Renewal interval (~20 minutes, well ahead of the 60-minute lease expiry).
pub const DEFAULT_PORTMAP_RENEW_INTERVAL: Duration = Duration::from_secs(20 * 60);

/// Hard cap on NAT-PMP / PCP gateway UDP round-trip probing.
pub const MAX_NATPMP_PCP_TIMEOUT: Duration = Duration::from_millis(450);

/// Hard cap on UPnP IGD HTTP XML description / SOAP TCP round-trips.
pub const MAX_UPNP_HTTP_TIMEOUT: Duration = Duration::from_millis(800);

/// Hard cap on UPnP HTTP response size (128 KiB) to prevent memory exhaustion from rogue LAN devices.
pub const MAX_UPNP_HTTP_RESPONSE_BYTES: usize = 128 * 1024;

const UPNP_SERVICE_WANIP_V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const UPNP_SERVICE_WANIP_V1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const UPNP_SERVICE_WANPPP_V1: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";

const SSDP_SEARCH_TARGETS: &[&str] = &[
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    UPNP_SERVICE_WANIP_V2,
    UPNP_SERVICE_WANIP_V1,
    UPNP_SERVICE_WANPPP_V1,
];

/// Router port-mapping protocol that established an [`ActivePortMapping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMapProtocol {
    PcpV2,
    NatPmp,
    UpnpIgdV2,
    UpnpIgdV1,
    UpnpPppV1,
}

impl PortMapProtocol {
    pub fn as_tag(&self) -> &'static str {
        match self {
            Self::PcpV2 => "pcp-v2",
            Self::NatPmp => "nat-pmp",
            Self::UpnpIgdV2 => "upnp-igd2",
            Self::UpnpIgdV1 => "upnp-igd1",
            Self::UpnpPppV1 => "upnp-ppp1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub host_ip: Ipv4Addr,
    pub port: u16,
    pub path: String,
}

impl ParsedHttpUrl {
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(self.host_ip, self.port))
    }

    pub fn host_header(&self) -> String {
        if self.port == 80 {
            self.host_ip.to_string()
        } else {
            format!("{}:{}", self.host_ip, self.port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortMapReleaseMeta {
    NatPmp,
    PcpV2 {
        nonce: [u8; 12],
    },
    Upnp {
        control_url: ParsedHttpUrl,
        service_type: String,
        permanent_lease: bool,
    },
}

/// Active router UDP port mapping (`external_ip:external_port -> local_ip:internal_port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePortMapping {
    pub protocol: PortMapProtocol,
    pub local_ip: Ipv4Addr,
    pub internal_port: u16,
    pub external_ip: Ipv4Addr,
    pub external_port: u16,
    pub lease_seconds: u32,
    pub gateway_addr: SocketAddr,
    pub(crate) release_meta: PortMapReleaseMeta,
}

impl ActivePortMapping {
    /// Validate whether this router port mapping is safe to advertise as a globally routable
    /// public Endpoint-Independent P2P candidate:
    /// 1. `external_ip` MUST be globally routable public unicast IPv4 (NOT RFC 1918 private,
    ///    NOT CGNAT `100.64.0.0/10`, NOT loopback/link-local/Fake-IP `198.18.0.0/15`).
    /// 2. If STUN also observed a public IPv4, `external_ip` MUST match STUN's observed public IPv4
    ///    (`external_ip == stun_ipv4`). When `external_ip != stun_ipv4`, the router sits behind an
    ///    outer carrier NAT (double-NAT): we keep the router mapping active (turning double-NAT
    ///    into single-NAT for STUN hole punching!) without advertising an unreachable middle IP.
    pub fn validated_public_addr(
        &self,
        stun_report: Option<&StunProbeReport>,
    ) -> Option<SocketAddr> {
        if self.external_port == 0 || !is_globally_routable_public_ipv4(self.external_ip) {
            return None;
        }
        if let Some(report) = stun_report {
            let stun_public_v4s: Vec<Ipv4Addr> = report
                .reflexive_addrs
                .iter()
                .filter_map(|sa| match sa.ip() {
                    IpAddr::V4(v4) if is_globally_routable_public_ipv4(v4) => Some(v4),
                    IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .filter(|&v4| is_globally_routable_public_ipv4(v4)),
                    _ => None,
                })
                .collect();
            if !stun_public_v4s.is_empty() && !stun_public_v4s.contains(&self.external_ip) {
                return None;
            }
        }
        Some(SocketAddr::new(
            IpAddr::V4(self.external_ip),
            self.external_port,
        ))
    }
}

/// Active physical RFC 1918 LAN IPv4 interface eligible for gateway NAT-PMP / PCP / UPnP discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalLanIface {
    pub name: String,
    pub local_ip: Ipv4Addr,
    pub prefix_len: u8,
}

/// Returns `true` if `ip` is a globally routable public unicast IPv4 address
/// (excluding RFC 1918 private, RFC 6598 CGNAT `100.64.0.0/10`, loopback, link-local,
/// broadcast, multicast, unspecified, `0.0.0.0/8`, RFC 6890/6333 `192.0.0.0/24` DS-Lite,
/// Class E `240.0.0.0/4`, and `198.18.0.0/15` Fake-IP proxy TUN addresses).
pub fn is_globally_routable_public_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat_ipv4(ip)
        || is_fake_ip_proxy_ipv4(ip)
        || oct[0] == 0
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        || (oct[0] & 0xf0) == 240)
}

pub fn ipv4_in_subnet(target: Ipv4Addr, base: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 32 {
        return target == base;
    }
    let mask = u32::MAX << (32 - prefix_len);
    (u32::from(target) & mask) == (u32::from(base) & mask)
}

/// Enumerate active physical RFC 1918 LAN IPv4 interfaces, excluding loopback, link-local,
/// point-to-point/TUN overlays (Tailscale, ZeroTier, EasyTier, WireGuard, utun/wintun),
/// and `198.18.0.0/15` Fake-IP proxy TUNs.
pub fn discover_physical_lan_interfaces() -> Vec<PhysicalLanIface> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() || iface.is_p2p() {
            continue;
        }
        if matches!(
            iface.oper_status,
            if_addrs::IfOperStatus::Down
                | if_addrs::IfOperStatus::NotPresent
                | if_addrs::IfOperStatus::LowerLayerDown
        ) {
            continue;
        }
        let if_addrs::IfAddr::V4(v4) = &iface.addr else {
            continue;
        };
        let ip = v4.ip;
        if !ip.is_private() {
            continue;
        }
        if classify_interface_ip_with_flags(&iface.name, IpAddr::V4(ip), iface.is_p2p())
            != Some(CandidateKind::Lan)
        {
            continue;
        }
        let raw_prefix = if v4.prefixlen > 0 {
            v4.prefixlen.min(32)
        } else {
            u32::from(v4.netmask).leading_ones() as u8
        };
        let prefix_len = if (8..=30).contains(&raw_prefix) {
            raw_prefix
        } else {
            24
        };
        if !out
            .iter()
            .any(|existing: &PhysicalLanIface| existing.local_ip == ip)
        {
            out.push(PhysicalLanIface {
                name: iface.name,
                local_ip: ip,
                prefix_len,
            });
        }
    }
    out
}

/// Derive likely home/enterprise router IPv4 gateway addresses for a physical LAN interface
/// (`<subnet_base>.1`, subnet `.254` / `<bcast - 1>`, and local `/24` `.1`, `.254`, `.2` gateways).
pub fn derive_candidate_gateways(local_ip: Ipv4Addr, prefix_len: u8) -> Vec<Ipv4Addr> {
    let eff_prefix = prefix_len.clamp(8, 30);
    let mask = u32::MAX << (32 - eff_prefix);
    let ip_u32 = u32::from(local_ip);
    let subnet_base = ip_u32 & mask;
    let subnet_bcast = subnet_base | !mask;
    let slash24_base = ip_u32 & 0xFFFF_FF00;

    let raw_candidates = [
        Ipv4Addr::from(subnet_base | 1),
        Ipv4Addr::from(slash24_base | 1),
        Ipv4Addr::from(subnet_bcast.saturating_sub(1)),
        Ipv4Addr::from(slash24_base | 254),
        Ipv4Addr::from(slash24_base | 2),
        Ipv4Addr::from(subnet_base | 2),
    ];

    let mut out = Vec::with_capacity(4);
    for gw in raw_candidates {
        let gw_u32 = u32::from(gw);
        if gw != local_ip
            && gw_u32 != subnet_base
            && gw_u32 != subnet_bcast
            && ipv4_in_subnet(gw, local_ip, eff_prefix)
            && !out.contains(&gw)
        {
            out.push(gw);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886) & PCP v2 (RFC 6887) Binary Codecs & Async Gateway Prober
// ---------------------------------------------------------------------------

/// Encode 2-byte RFC 6886 NAT-PMP External Address Request (`[0, 0]`).
pub fn encode_natpmp_ext_addr_request() -> [u8; 2] {
    [0, 0]
}

/// Parse 12-byte RFC 6886 NAT-PMP External Address Response (`opcode = 128`, `result_code = 0`).
pub fn parse_natpmp_ext_addr_response(buf: &[u8]) -> Option<Ipv4Addr> {
    if buf.len() < 12 || buf[0] != 0 || buf[1] != 128 {
        return None;
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return None;
    }
    Some(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]))
}

/// Encode 12-byte RFC 6886 NAT-PMP UDP Mapping Request (`opcode = 1`).
pub fn encode_natpmp_udp_map_request(
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = 0; // version 0
    pkt[1] = 1; // opcode 1 = UDP
    // pkt[2..4] = reserved 0
    pkt[4..6].copy_from_slice(&internal_port.to_be_bytes());
    pkt[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    pkt
}

/// Parse 16-byte RFC 6886 NAT-PMP UDP Mapping Response (`opcode = 129`, `result_code = 0`).
/// Returns `(mapped_external_port, granted_lifetime_secs)`.
pub fn parse_natpmp_udp_map_response(
    buf: &[u8],
    expected_internal_port: u16,
) -> Option<(u16, u32)> {
    if buf.len() < 16 || buf[0] != 0 || buf[1] != 129 {
        return None;
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return None;
    }
    let internal_port = u16::from_be_bytes([buf[8], buf[9]]);
    if internal_port != expected_internal_port {
        return None;
    }
    let external_port = u16::from_be_bytes([buf[10], buf[11]]);
    let lifetime = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    Some((external_port, lifetime))
}

/// Encode 60-byte RFC 6887 PCP v2 `MAP` Request (`version = 2`, `opcode = 1`, `protocol = 17` UDP)
/// with 96-bit mapping nonce and client IPv4-mapped IPv6 address.
pub fn encode_pcp_v2_map_request(
    local_ip: Ipv4Addr,
    internal_port: u16,
    suggested_ext_port: u16,
    suggested_ext_ip: Ipv4Addr,
    lifetime_secs: u32,
    nonce: [u8; 12],
) -> [u8; 60] {
    let mut pkt = [0u8; 60];
    pkt[0] = 2; // PCP version 2
    pkt[1] = 1; // R=0, Opcode=1 (MAP)
    // pkt[2..4] = Reserved 0
    pkt[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    pkt[8..24].copy_from_slice(&local_ip.to_ipv6_mapped().octets());

    // MAP Opcode-specific payload (36 bytes)
    pkt[24..36].copy_from_slice(&nonce);
    pkt[36] = 17; // IPPROTO_UDP = 17
    // pkt[37..40] = Reserved 0
    pkt[40..42].copy_from_slice(&internal_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&suggested_ext_port.to_be_bytes());
    pkt[44..60].copy_from_slice(&suggested_ext_ip.to_ipv6_mapped().octets());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcpParseError {
    UnsupportedVersion,
    ServerError(u8),
    Malformed,
}

/// Parse 60-byte RFC 6887 PCP v2 `MAP` Response (`version = 2`, `R|Opcode = 0x81`, `result = 0`).
/// Returns `(assigned_external_ipv4, assigned_external_port, granted_lifetime_secs)`.
pub fn parse_pcp_v2_map_response(
    buf: &[u8],
    expected_nonce: &[u8; 12],
    expected_internal_port: u16,
) -> std::result::Result<(Ipv4Addr, u16, u32), PcpParseError> {
    if buf.len() < 4 {
        return Err(PcpParseError::Malformed);
    }
    // NAT-PMP-only gateways reply with version 0 and result_code = 1 (Unsupported Version)
    if buf[0] == 0 {
        return Err(PcpParseError::UnsupportedVersion);
    }
    if buf[0] != 2 || buf.len() < 60 || buf[1] != 0x81 {
        return Err(PcpParseError::Malformed);
    }
    let result_code = buf[3];
    if result_code == 1 {
        return Err(PcpParseError::UnsupportedVersion);
    }
    if result_code != 0 {
        return Err(PcpParseError::ServerError(result_code));
    }
    let lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if &buf[24..36] != expected_nonce || buf[36] != 17 {
        return Err(PcpParseError::Malformed);
    }
    let internal_port = u16::from_be_bytes([buf[40], buf[41]]);
    if internal_port != expected_internal_port {
        return Err(PcpParseError::Malformed);
    }
    let external_port = u16::from_be_bytes([buf[42], buf[43]]);
    let mut v6_oct = [0u8; 16];
    v6_oct.copy_from_slice(&buf[44..60]);
    let v6 = Ipv6Addr::from(v6_oct);
    let external_ip = v6.to_ipv4_mapped().ok_or(PcpParseError::Malformed)?;
    Ok((external_ip, external_port, lifetime))
}

fn bind_udp_on_local_ipv4(local_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(local_ip, 0).into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Probe a candidate gateway (`<gateway_ip>:5351`, or custom port in mock tests) using
/// RFC 6887 PCP v2 `MAP` with automatic instant fallback to RFC 6886 NAT-PMP within `<= 450ms`.
pub async fn probe_pcp_or_natpmp_gateway(
    local_ip: Ipv4Addr,
    gateway_addr: SocketAddr,
    internal_port: u16,
    suggested_ext_port: u16,
    lease_secs: u32,
    existing_nonce: Option<[u8; 12]>,
    timeout: Duration,
) -> Option<ActivePortMapping> {
    probe_pcp_or_natpmp_gateway_inner(
        local_ip,
        gateway_addr,
        internal_port,
        suggested_ext_port,
        Ipv4Addr::UNSPECIFIED,
        lease_secs,
        existing_nonce,
        false,
        timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn probe_pcp_or_natpmp_gateway_inner(
    local_ip: Ipv4Addr,
    gateway_addr: SocketAddr,
    internal_port: u16,
    suggested_ext_port: u16,
    suggested_ext_ip: Ipv4Addr,
    lease_secs: u32,
    existing_nonce: Option<[u8; 12]>,
    skip_pcp: bool,
    timeout: Duration,
) -> Option<ActivePortMapping> {
    let budget = timeout.min(MAX_NATPMP_PCP_TIMEOUT);
    tokio::time::timeout(budget, async move {
        let udp = bind_udp_on_local_ipv4(local_ip).ok()?;
        udp.connect(gateway_addr).await.ok()?;

        let mut buf = [0u8; 256];

        // 1. Fast PCP v2 MAP attempt (110ms sub-budget; exits in <1ms on version-0 reply or ICMP unreachable!)
        if !skip_pcp {
            let nonce: [u8; 12] = existing_nonce.unwrap_or_else(rand::random);
            let pcp_req = encode_pcp_v2_map_request(
                local_ip,
                internal_port,
                suggested_ext_port,
                suggested_ext_ip,
                lease_secs,
                nonce,
            );
            let _ = udp.send(&pcp_req).await;

            let pcp_wait =
                (budget / 4).clamp(Duration::from_millis(45), Duration::from_millis(120));
            match tokio::time::timeout(pcp_wait, udp.recv(&mut buf)).await {
                Ok(Ok(n)) => match parse_pcp_v2_map_response(&buf[..n], &nonce, internal_port) {
                    Ok((ext_ip, ext_port, granted_lease)) if ext_port > 0 => {
                        return Some(ActivePortMapping {
                            protocol: PortMapProtocol::PcpV2,
                            local_ip,
                            internal_port,
                            external_ip: ext_ip,
                            external_port: ext_port,
                            lease_seconds: granted_lease.max(60),
                            gateway_addr,
                            release_meta: PortMapReleaseMeta::PcpV2 { nonce },
                        });
                    }
                    Ok(_)
                    | Err(PcpParseError::UnsupportedVersion)
                    | Err(PcpParseError::ServerError(_)) => {
                        // Immediately fall through to NAT-PMP!
                    }
                    Err(PcpParseError::Malformed) => {}
                },
                // ICMP Port Unreachable (`ConnectionRefused`/`ConnectionReset`) means `:5351` is closed
                Ok(Err(_)) => return None,
                Err(_) => {}
            }
        }

        // 2. RFC 6886 NAT-PMP External Address + UDP Mapping Request
        let ext_req = encode_natpmp_ext_addr_request();
        let map_req = encode_natpmp_udp_map_request(internal_port, suggested_ext_port, lease_secs);
        let _ = udp.send(&ext_req).await;
        let _ = udp.send(&map_req).await;

        let mut observed_ip: Option<Ipv4Addr> = None;
        let mut observed_map: Option<(u16, u32)> = None;
        let retry_delay = Duration::from_millis(110);
        let mut retried = false;
        let natpmp_start = tokio::time::Instant::now();

        loop {
            if let (Some(ext_ip), Some((ext_port, granted_lease))) = (observed_ip, observed_map) {
                if ext_port == 0 {
                    return None;
                }
                return Some(ActivePortMapping {
                    protocol: PortMapProtocol::NatPmp,
                    local_ip,
                    internal_port,
                    external_ip: ext_ip,
                    external_port: ext_port,
                    lease_seconds: granted_lease.max(60),
                    gateway_addr,
                    release_meta: PortMapReleaseMeta::NatPmp,
                });
            }

            if !retried && natpmp_start.elapsed() >= retry_delay {
                retried = true;
                if observed_ip.is_none() {
                    let _ = udp.send(&ext_req).await;
                }
                if observed_map.is_none() {
                    let _ = udp.send(&map_req).await;
                }
            }

            let step = if !retried {
                retry_delay
                    .saturating_sub(natpmp_start.elapsed())
                    .max(Duration::from_millis(15))
            } else {
                Duration::from_millis(200)
            };

            match tokio::time::timeout(step, udp.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if observed_ip.is_none()
                        && let Some(ip) = parse_natpmp_ext_addr_response(&buf[..n])
                    {
                        observed_ip = Some(ip);
                    }
                    if observed_map.is_none()
                        && let Some(mapped) =
                            parse_natpmp_udp_map_response(&buf[..n], internal_port)
                    {
                        observed_map = Some(mapped);
                    }
                }
                Ok(Err(_)) => return None,
                Err(_) => {
                    if retried {
                        return None;
                    }
                }
            }
        }
    })
    .await
    .ok()
    .flatten()
}

// ---------------------------------------------------------------------------
// UPnP IGD v1 / v2 SSDP, Bounded HTTP/1.1 Client, SSRF Guard, & Minimal XML/SOAP
// ---------------------------------------------------------------------------

/// Enforce strict SSRF bounds on UPnP HTTP `LOCATION` & `controlURL` targets:
/// - Production interfaces (`!iface_ip.is_loopback()`): target MUST be a literal private RFC 1918
///   IPv4 address on the exact same local LAN subnet (`ipv4_in_subnet(target_ip, iface_ip, prefix_len)`),
///   excluding `198.18.0.0/15` Fake-IP ranges, CGNAT, loopback, and public internet IPs.
/// - Loopback mock tests (`iface_ip == 127.0.0.1`): only `127.0.0.1` is permitted.
pub fn validate_upnp_target_ip(target_ip: Ipv4Addr, iface_ip: Ipv4Addr, prefix_len: u8) -> bool {
    if iface_ip.is_loopback() {
        return target_ip == iface_ip;
    }
    iface_ip.is_private()
        && target_ip.is_private()
        && !is_fake_ip_proxy_ipv4(target_ip)
        && ipv4_in_subnet(target_ip, iface_ip, prefix_len)
}

/// Parse an `http://<ipv4>[:<port>][/<path>]` URL (rejecting non-HTTP schemes and DNS hostnames
/// to prevent DNS-rebinding SSRF).
pub fn parse_http_ipv4_url(raw: &str) -> Option<ParsedHttpUrl> {
    let trimmed = raw.trim();
    if trimmed.len() < 8 || !trimmed[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &trimmed[7..];
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host_str, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            (h, p)
        }
        None => (authority, 80u16),
    };
    let host_ip: Ipv4Addr = host_str.parse().ok()?;
    let clean_path = if path.is_empty() { "/" } else { path };
    Some(ParsedHttpUrl {
        host_ip,
        port,
        path: unescape_xml_entities(clean_path),
    })
}

/// Resolve a UPnP `<controlURL>` (absolute `http://...`, root-relative `/ctl/IPConn`, or
/// directory-relative `ctl/IPConn`) against `<URLBase>` or `LOCATION`.
pub fn resolve_upnp_control_url(
    control_url_raw: &str,
    url_base_raw: Option<&str>,
    location: &ParsedHttpUrl,
) -> Option<ParsedHttpUrl> {
    let ctrl = unescape_xml_entities(control_url_raw.trim());
    if ctrl.is_empty() {
        return None;
    }
    if ctrl.len() >= 7 && ctrl[..7].eq_ignore_ascii_case("http://") {
        return parse_http_ipv4_url(&ctrl);
    }

    let base = url_base_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(parse_http_ipv4_url)
        .unwrap_or_else(|| location.clone());

    if ctrl.starts_with('/') {
        return Some(ParsedHttpUrl {
            host_ip: base.host_ip,
            port: base.port,
            path: ctrl,
        });
    }

    let rel_ctrl = ctrl.strip_prefix("./").unwrap_or(&ctrl);
    let base_no_query = base.path.split(['?', '#']).next().unwrap_or("/");
    let dir = match base_no_query.rfind('/') {
        Some(idx) => &base_no_query[..=idx],
        None => "/",
    };
    Some(ParsedHttpUrl {
        host_ip: base.host_ip,
        port: base.port,
        path: format!("{dir}{rel_ctrl}"),
    })
}

fn unescape_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn skip_xml_special_construct(xml: &str, lt: usize) -> Option<usize> {
    let tail = &xml[lt..];
    if tail.starts_with("<!--") {
        return Some(tail.find("-->").map_or(xml.len(), |end| lt + end + 3));
    }
    if tail.starts_with("<![CDATA[") {
        return Some(tail.find("]]>").map_or(xml.len(), |end| lt + end + 3));
    }
    if tail.starts_with("<?") {
        return Some(tail.find("?>").map_or(xml.len(), |end| lt + end + 2));
    }
    if tail.starts_with("<!") {
        return Some(tail.find('>').map_or(xml.len(), |end| lt + end + 1));
    }
    None
}

/// Case-insensitive minimal XML element text extractor handling optional XML namespace prefixes
/// (e.g. `<controlURL>` or `<scpd:controlURL>`) and safely skipping XML comments / CDATA.
fn extract_xml_tag_value<'a>(xml: &'a str, local_tag: &str) -> Option<&'a str> {
    let bytes = xml.as_bytes();
    let mut pos = 0usize;
    while let Some(rel_lt) = xml[pos..].find('<') {
        let lt = pos + rel_lt;
        if lt + 1 >= bytes.len() {
            break;
        }
        if let Some(next_pos) = skip_xml_special_construct(xml, lt) {
            pos = next_pos;
            continue;
        }
        if bytes[lt + 1] == b'/' {
            pos = xml[lt + 2..]
                .find('>')
                .map_or(xml.len(), |g| lt + 2 + g + 1);
            continue;
        }
        let Some(rel_gt) = xml[lt + 1..].find('>') else {
            break;
        };
        let gt = lt + 1 + rel_gt;
        let tag_header = xml[lt + 1..gt].trim();
        if let Some(stripped) = tag_header.strip_suffix('/') {
            // Self-closing tag `<NewRemoteHost/>` -> empty string if name matches
            let name_part = stripped.split_whitespace().next().unwrap_or("");
            let bare_name = name_part.rsplit_once(':').map_or(name_part, |(_, n)| n);
            if bare_name.eq_ignore_ascii_case(local_tag) {
                return Some("");
            }
            pos = gt + 1;
            continue;
        }
        let full_name = tag_header.split_whitespace().next().unwrap_or("");
        let bare_name = full_name.rsplit_once(':').map_or(full_name, |(_, n)| n);
        if bare_name.eq_ignore_ascii_case(local_tag) {
            // Locate matching `</full_name>` or `</...:local_tag>`
            let body_start = gt + 1;
            let mut scan = body_start;
            while let Some(rel_close) = xml[scan..].find("</") {
                let close_lt = scan + rel_close;
                let Some(rel_close_gt) = xml[close_lt + 2..].find('>') else {
                    break;
                };
                let close_gt = close_lt + 2 + rel_close_gt;
                let close_name = xml[close_lt + 2..close_gt].trim();
                let bare_close = close_name.rsplit_once(':').map_or(close_name, |(_, n)| n);
                if bare_close.eq_ignore_ascii_case(local_tag) {
                    return Some(xml[body_start..close_lt].trim());
                }
                scan = close_gt + 1;
            }
            return None;
        }
        pos = gt + 1;
    }
    None
}

/// Iterate all `<service>...</service>` (or `<ns:service>...</ns:service>`) blocks in an IGD XML document.
fn iter_xml_service_blocks(xml: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    while let Some(rel_lt) = xml[pos..].find('<') {
        let lt = pos + rel_lt;
        if let Some(next_pos) = skip_xml_special_construct(xml, lt) {
            pos = next_pos;
            continue;
        }
        let Some(rel_gt) = xml[lt + 1..].find('>') else {
            break;
        };
        let gt = lt + 1 + rel_gt;
        let hdr = xml[lt + 1..gt].trim();
        if !hdr.starts_with('/')
            && !hdr.starts_with('!')
            && !hdr.starts_with('?')
            && !hdr.ends_with('/')
        {
            let name = hdr.split_whitespace().next().unwrap_or("");
            let bare = name.rsplit_once(':').map_or(name, |(_, n)| n);
            if bare.eq_ignore_ascii_case("service") {
                let inner_start = gt + 1;
                let mut scan = inner_start;
                let mut found_end = None;
                while let Some(rel_close) = xml[scan..].find("</") {
                    let close_lt = scan + rel_close;
                    let Some(rel_close_gt) = xml[close_lt + 2..].find('>') else {
                        break;
                    };
                    let close_gt = close_lt + 2 + rel_close_gt;
                    let close_name = xml[close_lt + 2..close_gt].trim();
                    let bare_close = close_name.rsplit_once(':').map_or(close_name, |(_, n)| n);
                    if bare_close.eq_ignore_ascii_case("service") {
                        blocks.push(&xml[inner_start..close_lt]);
                        found_end = Some(close_gt + 1);
                        break;
                    }
                    scan = close_gt + 1;
                }
                if let Some(next_pos) = found_end {
                    pos = next_pos;
                    continue;
                }
            }
        }
        pos = gt + 1;
    }
    blocks
}

/// Extract all matching UPnP IGD WAN services `(PortMapProtocol, service_type, resolved_control_url)`
/// from a device root description XML document, ordered by priority (`WANIPConnection:2` ->
/// `WANIPConnection:1` -> `WANPPPConnection:1`) so PPPoE routers with an inactive/disconnected
/// `WANIPConnection` block seamlessly fall through to their active `WANPPPConnection:1` service.
pub fn extract_upnp_igd_control_services(
    xml: &str,
    location: &ParsedHttpUrl,
) -> Vec<(PortMapProtocol, String, ParsedHttpUrl)> {
    let url_base = extract_xml_tag_value(xml, "URLBase");
    let mut candidates: Vec<(u8, usize, PortMapProtocol, String, ParsedHttpUrl)> = Vec::new();

    for (idx, block) in iter_xml_service_blocks(xml).into_iter().enumerate() {
        let Some(svc_type_raw) = extract_xml_tag_value(block, "serviceType") else {
            continue;
        };
        let Some(ctrl_raw) = extract_xml_tag_value(block, "controlURL") else {
            continue;
        };
        let svc_type = svc_type_raw.trim();
        let (rank, proto) = if svc_type.eq_ignore_ascii_case(UPNP_SERVICE_WANIP_V2) {
            (1u8, PortMapProtocol::UpnpIgdV2)
        } else if svc_type.eq_ignore_ascii_case(UPNP_SERVICE_WANIP_V1) {
            (2u8, PortMapProtocol::UpnpIgdV1)
        } else if svc_type.eq_ignore_ascii_case(UPNP_SERVICE_WANPPP_V1) {
            (3u8, PortMapProtocol::UpnpPppV1)
        } else {
            continue;
        };

        let Some(resolved) = resolve_upnp_control_url(ctrl_raw, url_base, location) else {
            continue;
        };

        let already_present = candidates
            .iter()
            .any(|(_, _, p, _, u)| *p == proto && *u == resolved);
        if !already_present {
            candidates.push((rank, idx, proto, svc_type.to_string(), resolved));
        }
    }

    candidates.sort_by_key(|(rank, idx, _, _, _)| (*rank, *idx));
    candidates
        .into_iter()
        .map(|(_, _, proto, svc_type, url)| (proto, svc_type, url))
        .collect()
}

/// Extract the highest-priority UPnP IGD WAN service `(PortMapProtocol, service_type, resolved_control_url)`
/// from a device root description XML document.
pub fn extract_upnp_igd_control_service(
    xml: &str,
    location: &ParsedHttpUrl,
) -> Option<(PortMapProtocol, String, ParsedHttpUrl)> {
    extract_upnp_igd_control_services(xml, location)
        .into_iter()
        .next()
}

/// Structural check returning `true` once a `Transfer-Encoding: chunked` body has received its
/// terminal `0`-length chunk and trailing CRLF (avoiding false positives on `'0'` inside XML text).
fn is_chunked_body_complete(raw: &[u8]) -> bool {
    let mut pos = 0usize;
    while let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
        let Ok(line) = std::str::from_utf8(&raw[pos..pos + rel_crlf]) else {
            return false;
        };
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return false;
        };
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return raw[pos..].windows(2).any(|w| w == b"\r\n");
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > raw.len() {
            return false;
        }
        pos += chunk_len + 2;
    }
    false
}

fn decode_chunked_http_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
        let line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| anyhow!("invalid chunk size header"))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow!("malformed hex chunk length '{size_hex}'"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            bail!("UPnP chunked HTTP body exceeds {max_bytes} bytes");
        }
        if pos + chunk_len > raw.len() {
            bail!("truncated UPnP chunked HTTP body");
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

/// Detect terminal root closing tag (`</root>` or `</...:Envelope>` / `</Envelope>`) for embedded
/// UPnP HTTP daemons that omit both `Content-Length` and `Transfer-Encoding: chunked` while
/// leaving the TCP connection open.
fn is_unframed_upnp_xml_complete(raw: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let trimmed = text.trim_end();
    if trimmed.len() < 7 || !trimmed.ends_with('>') {
        return false;
    }
    let Some(lt_idx) = trimmed.rfind("</") else {
        return false;
    };
    let close_tag = trimmed[lt_idx + 2..trimmed.len() - 1].trim();
    let bare = close_tag.rsplit_once(':').map_or(close_tag, |(_, n)| n);
    bare.eq_ignore_ascii_case("root") || bare.eq_ignore_ascii_case("envelope")
}

async fn connect_tcp_from_iface(
    local_ip: Ipv4Addr,
    dest: SocketAddr,
) -> std::io::Result<TcpStream> {
    if !local_ip.is_unspecified()
        && let Ok(sock) = TcpSocket::new_v4()
        && sock
            .bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0)))
            .is_ok()
        && let Ok(stream) = sock.connect(dest).await
    {
        return Ok(stream);
    }
    TcpStream::connect(dest).await
}

/// Execute a strictly bounded HTTP/1.1 request (`<= 800ms` timeout, `<= 128 KiB` response cap,
/// supporting both `Content-Length` and `Transfer-Encoding: chunked`).
pub async fn http_request_bounded(
    local_ip: Ipv4Addr,
    url: &ParsedHttpUrl,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    let budget = timeout.min(MAX_UPNP_HTTP_TIMEOUT);
    tokio::time::timeout(budget, async move {
        let mut stream = connect_tcp_from_iface(local_ip, url.socket_addr()).await?;
        let _ = stream.set_nodelay(true);

        let mut req = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ApusDesk-UPnP/1.0\r\nConnection: close\r\n",
            url.path,
            url.host_header()
        );
        for (k, v) in extra_headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await?;

        let mut raw = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;

        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_UPNP_HTTP_RESPONSE_BYTES {
                bail!(
                    "UPnP HTTP response exceeded safety cap of {} bytes",
                    MAX_UPNP_HTTP_RESPONSE_BYTES
                );
            }
            raw.extend_from_slice(&chunk[..n]);

            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let hdr_end = pos + 4;
                header_end = Some(hdr_end);
                let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                for line in hdr_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        let k = k.trim();
                        let v = v.trim();
                        if k.eq_ignore_ascii_case("content-length")
                            && let Ok(cl) = v.parse::<usize>()
                        {
                            if cl > MAX_UPNP_HTTP_RESPONSE_BYTES {
                                bail!("UPnP Content-Length {cl} exceeds 128 KiB cap");
                            }
                            content_length = Some(cl);
                        } else if k.eq_ignore_ascii_case("transfer-encoding")
                            && v.to_ascii_lowercase().contains("chunked")
                        {
                            is_chunked = true;
                        }
                    }
                }
            }

            if let Some(hdr_end) = header_end {
                let body_slice = &raw[hdr_end..];
                if let Some(cl) = content_length
                    && body_slice.len() >= cl
                {
                    break;
                }
                if is_chunked && is_chunked_body_complete(body_slice) {
                    break;
                }
                if content_length.is_none()
                    && !is_chunked
                    && is_unframed_upnp_xml_complete(body_slice)
                {
                    // Drain any trailing CRLF / FIN within 15ms so keep-alive embedded routers don't stall 800ms
                    if let Ok(Ok(extra)) =
                        tokio::time::timeout(Duration::from_millis(15), stream.read(&mut chunk))
                            .await
                        && extra > 0
                        && raw.len() + extra <= MAX_UPNP_HTTP_RESPONSE_BYTES
                    {
                        raw.extend_from_slice(&chunk[..extra]);
                    }
                    break;
                }
            }
        }

        let Some(hdr_end) = header_end else {
            bail!("incomplete UPnP HTTP response header");
        };
        let status_line = String::from_utf8_lossy(&raw[..hdr_end])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("invalid HTTP status line '{status_line}'"))?;

        let raw_body = &raw[hdr_end..];
        let body_bytes = if is_chunked {
            decode_chunked_http_body(raw_body, MAX_UPNP_HTTP_RESPONSE_BYTES)?
        } else if let Some(cl) = content_length {
            raw_body[..raw_body.len().min(cl)].to_vec()
        } else {
            raw_body.to_vec()
        };

        Ok((status_code, body_bytes))
    })
    .await
    .map_err(|_| anyhow!("UPnP HTTP request timed out"))?
}

fn parse_ssdp_location_header(pkt: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(pkt).ok()?;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("location")
        {
            let loc = v.trim();
            if !loc.is_empty() {
                return Some(loc.to_string());
            }
        }
    }
    None
}

/// Bind an ephemeral UDP socket on `iface.local_ip` (so VPN/proxy TUN default routes cannot hijack
/// multicast!) and send SSDP `M-SEARCH` queries to `ssdp_dest` (`239.255.255.250:1900`).
pub async fn discover_upnp_locations_on_iface(
    iface: &PhysicalLanIface,
    ssdp_dest: SocketAddr,
    timeout: Duration,
) -> Vec<String> {
    let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
        return Vec::new();
    };
    let _ = sock.set_nonblocking(true);
    if !iface.local_ip.is_loopback() {
        let _ = sock.set_multicast_if_v4(&iface.local_ip);
        let _ = sock.set_multicast_ttl_v4(2);
    }
    if sock
        .bind(&SocketAddrV4::new(iface.local_ip, 0).into())
        .is_err()
    {
        return Vec::new();
    }
    let std_sock: std::net::UdpSocket = sock.into();
    let Ok(udp) = UdpSocket::from_std(std_sock) else {
        return Vec::new();
    };

    let host_hdr = format!("{}:{}", UPNP_SSDP_MULTICAST_V4, UPNP_SSDP_PORT);
    for st in SSDP_SEARCH_TARGETS {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {host_hdr}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = udp.send_to(msg.as_bytes(), ssdp_dest).await;
    }

    let mut locations = Vec::new();
    let mut buf = [0u8; 2048];
    let overall_deadline = tokio::time::Instant::now() + timeout;
    let mut early_finish_deadline: Option<tokio::time::Instant> = None;

    loop {
        let deadline = early_finish_deadline.map_or(overall_deadline, |d| d.min(overall_deadline));
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if let IpAddr::V4(src_v4) = src.ip()
                    && !validate_upnp_target_ip(src_v4, iface.local_ip, iface.prefix_len)
                {
                    continue;
                }
                if let Some(loc) = parse_ssdp_location_header(&buf[..n])
                    && let Some(parsed) = parse_http_ipv4_url(&loc)
                    && validate_upnp_target_ip(parsed.host_ip, iface.local_ip, iface.prefix_len)
                    && !locations.contains(&loc)
                {
                    locations.push(loc);
                    if early_finish_deadline.is_none() {
                        early_finish_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_millis(35));
                    }
                }
            }
            _ => break,
        }
    }
    locations
}

async fn invoke_upnp_soap_action(
    local_ip: Ipv4Addr,
    control_url: &ParsedHttpUrl,
    service_type: &str,
    action: &str,
    args_xml: &str,
    timeout: Duration,
) -> Result<(u16, String)> {
    let envelope = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:{action} xmlns:u=\"{service_type}\">{args_xml}</u:{action}></s:Body>\
         </s:Envelope>"
    );
    let soap_action = format!("\"{service_type}#{action}\"");
    let headers = [
        ("Content-Type", "text/xml; charset=\"utf-8\""),
        ("SOAPAction", soap_action.as_str()),
    ];
    let (status, bytes) = http_request_bounded(
        local_ip,
        control_url,
        "POST",
        &headers,
        envelope.as_bytes(),
        timeout,
    )
    .await?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

fn extract_upnp_soap_error_code(xml: &str) -> Option<u16> {
    extract_xml_tag_value(xml, "errorCode")?.trim().parse().ok()
}

/// Fetch an IGD `LOCATION` XML description (enforcing local-subnet SSRF bounds & 128 KiB cap),
/// resolve all candidate WAN `controlURL`s (`WANIPConnection:2` -> `WANIPConnection:1` ->
/// `WANPPPConnection:1`), and execute `GetExternalIPAddress` + `AddPortMapping` with automatic
/// fallback across disconnected PPPoE/IP services, error `725 OnlyPermanentLeasesSupported`
/// (`NewLeaseDuration=0`), and error `718 ConflictInMappingEntry` (random high external port).
pub async fn map_upnp_igd_from_location(
    iface: &PhysicalLanIface,
    location_raw: &str,
    internal_port: u16,
    preferred_ext_port: u16,
    lease_secs: u32,
) -> Option<ActivePortMapping> {
    let loc_url = parse_http_ipv4_url(location_raw)?;
    if !validate_upnp_target_ip(loc_url.host_ip, iface.local_ip, iface.prefix_len) {
        return None;
    }

    let (status, xml_bytes) = http_request_bounded(
        iface.local_ip,
        &loc_url,
        "GET",
        &[],
        &[],
        MAX_UPNP_HTTP_TIMEOUT,
    )
    .await
    .ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let xml_str = std::str::from_utf8(&xml_bytes).ok()?;
    let services = extract_upnp_igd_control_services(xml_str, &loc_url);
    if services.is_empty() {
        return None;
    }

    let mut double_nat_fallback: Option<ActivePortMapping> = None;

    for (protocol, service_type, control_url) in services {
        if !validate_upnp_target_ip(control_url.host_ip, iface.local_ip, iface.prefix_len) {
            continue;
        }

        // 1. Query external WAN IPv4 address (`GetExternalIPAddress`), skipping disconnected
        //    services (e.g. `WANIPConnection:1` returning `0.0.0.0` or SOAP Fault when the router's
        //    active internet link is PPPoE `WANPPPConnection:1`!).
        let Ok((ip_status, ip_xml)) = invoke_upnp_soap_action(
            iface.local_ip,
            &control_url,
            &service_type,
            "GetExternalIPAddress",
            "",
            MAX_UPNP_HTTP_TIMEOUT,
        )
        .await
        else {
            continue;
        };
        if !(200..300).contains(&ip_status) {
            continue;
        }
        let Some(external_ip) = extract_xml_tag_value(&ip_xml, "NewExternalIPAddress")
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .filter(|ip| !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_loopback())
        else {
            continue;
        };

        // 2. Request UDP port mapping (`AddPortMapping`), handling error 725 (permanent lease `0`)
        //    and error 718 (port conflict -> retry random high port).
        let mut cur_ext_port = if preferred_ext_port == 0 {
            internal_port
        } else {
            preferred_ext_port
        };
        let mut cur_lease = lease_secs;
        let mut mapped_ok = false;

        for _attempt in 0..4 {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost>\
                 <NewExternalPort>{cur_ext_port}</NewExternalPort>\
                 <NewProtocol>UDP</NewProtocol>\
                 <NewInternalPort>{internal_port}</NewInternalPort>\
                 <NewInternalClient>{}</NewInternalClient>\
                 <NewEnabled>1</NewEnabled>\
                 <NewPortMappingDescription>ApusDesk</NewPortMappingDescription>\
                 <NewLeaseDuration>{cur_lease}</NewLeaseDuration>",
                iface.local_ip
            );
            let Ok((add_status, add_xml)) = invoke_upnp_soap_action(
                iface.local_ip,
                &control_url,
                &service_type,
                "AddPortMapping",
                &args,
                MAX_UPNP_HTTP_TIMEOUT,
            )
            .await
            else {
                break;
            };

            if (200..300).contains(&add_status) {
                mapped_ok = true;
                break;
            }

            match extract_upnp_soap_error_code(&add_xml) {
                Some(725) if cur_lease != 0 => {
                    // 725 OnlyPermanentLeasesSupported -> retry immediately with NewLeaseDuration = 0
                    cur_lease = 0;
                }
                Some(718) => {
                    // 718 ConflictInMappingEntry -> pick a fresh random high UDP port
                    cur_ext_port = rand::thread_rng().gen_range(32768..=61000);
                }
                _ => break,
            }
        }

        if !mapped_ok {
            continue;
        }

        let permanent_lease = cur_lease == 0;
        let gateway_addr = control_url.socket_addr();
        let candidate_mapping = ActivePortMapping {
            protocol,
            local_ip: iface.local_ip,
            internal_port,
            external_ip,
            external_port: cur_ext_port,
            lease_seconds: if permanent_lease {
                DEFAULT_PORTMAP_LEASE_SECS
            } else {
                cur_lease
            },
            gateway_addr,
            release_meta: PortMapReleaseMeta::Upnp {
                control_url,
                service_type,
                permanent_lease,
            },
        };

        if is_globally_routable_public_ipv4(external_ip) {
            if let Some(prev_fb) = double_nat_fallback.take() {
                release_port_mapping(&prev_fb).await;
            }
            return Some(candidate_mapping);
        }

        if double_nat_fallback.is_none() {
            double_nat_fallback = Some(candidate_mapping);
        } else {
            release_port_mapping(&candidate_mapping).await;
        }
    }

    double_nat_fallback
}

/// Release an active NAT-PMP, PCP v2, or UPnP IGD port mapping asynchronously.
pub async fn release_port_mapping(mapping: &ActivePortMapping) {
    match &mapping.release_meta {
        PortMapReleaseMeta::NatPmp => {
            if let Ok(udp) = bind_udp_on_local_ipv4(mapping.local_ip) {
                let pkt = encode_natpmp_udp_map_request(mapping.internal_port, 0, 0);
                let _ = udp.send_to(&pkt, mapping.gateway_addr).await;
            }
        }
        PortMapReleaseMeta::PcpV2 { nonce } => {
            if let Ok(udp) = bind_udp_on_local_ipv4(mapping.local_ip) {
                let pkt = encode_pcp_v2_map_request(
                    mapping.local_ip,
                    mapping.internal_port,
                    0,
                    Ipv4Addr::UNSPECIFIED,
                    0,
                    *nonce,
                );
                let _ = udp.send_to(&pkt, mapping.gateway_addr).await;
            }
        }
        PortMapReleaseMeta::Upnp {
            control_url,
            service_type,
            ..
        } => {
            let args = format!(
                "<NewRemoteHost></NewRemoteHost>\
                 <NewExternalPort>{}</NewExternalPort>\
                 <NewProtocol>UDP</NewProtocol>",
                mapping.external_port
            );
            let _ = invoke_upnp_soap_action(
                mapping.local_ip,
                control_url,
                service_type,
                "DeletePortMapping",
                &args,
                Duration::from_millis(350),
            )
            .await;
        }
    }
}

fn send_upnp_delete_sync(mapping: &ActivePortMapping, timeout: Duration) {
    let PortMapReleaseMeta::Upnp {
        control_url,
        service_type,
        ..
    } = &mapping.release_meta
    else {
        return;
    };
    let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
        return;
    };
    if !mapping.local_ip.is_unspecified() {
        let _ = sock.bind(&SocketAddrV4::new(mapping.local_ip, 0).into());
    }
    if sock
        .connect_timeout(&control_url.socket_addr().into(), timeout)
        .is_err()
    {
        return;
    }
    let mut stream: std::net::TcpStream = sock.into();
    let _ = stream.set_write_timeout(Some(timeout));
    let envelope = format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body><u:DeletePortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         </u:DeletePortMapping></s:Body></s:Envelope>",
        mapping.external_port
    );
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service_type}#DeletePortMapping\"\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        control_url.path,
        control_url.host_header(),
        envelope.len(),
        envelope
    );
    let _ = std::io::Write::write_all(&mut stream, req.as_bytes());
    let _ = std::io::Write::flush(&mut stream);
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

fn release_port_mapping_sync(mapping: &ActivePortMapping, upnp_timeout: Duration) {
    match &mapping.release_meta {
        PortMapReleaseMeta::NatPmp => {
            if let Ok(sock) = std::net::UdpSocket::bind((mapping.local_ip, 0)) {
                let _ = sock.set_nonblocking(true);
                let pkt = encode_natpmp_udp_map_request(mapping.internal_port, 0, 0);
                let _ = sock.send_to(&pkt, mapping.gateway_addr);
            }
        }
        PortMapReleaseMeta::PcpV2 { nonce } => {
            if let Ok(sock) = std::net::UdpSocket::bind((mapping.local_ip, 0)) {
                let _ = sock.set_nonblocking(true);
                let pkt = encode_pcp_v2_map_request(
                    mapping.local_ip,
                    mapping.internal_port,
                    0,
                    Ipv4Addr::UNSPECIFIED,
                    0,
                    *nonce,
                );
                let _ = sock.send_to(&pkt, mapping.gateway_addr);
            }
        }
        PortMapReleaseMeta::Upnp { .. } => {
            send_upnp_delete_sync(mapping, upnp_timeout);
        }
    }
}

fn release_port_mapping_best_effort_on_drop(mapping: ActivePortMapping) {
    match &mapping.release_meta {
        PortMapReleaseMeta::NatPmp | PortMapReleaseMeta::PcpV2 { .. } => {
            release_port_mapping_sync(&mapping, Duration::ZERO);
        }
        PortMapReleaseMeta::Upnp { .. } => {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    release_port_mapping(&mapping).await;
                });
            } else {
                let _ = std::thread::Builder::new()
                    .name("apusdesk-upnp-release".into())
                    .spawn(move || {
                        send_upnp_delete_sync(&mapping, Duration::from_millis(200));
                    });
            }
        }
    }
}

const PORTMAP_UNAVAILABLE_CACHE_TTL: Duration = Duration::from_secs(120);

fn lan_subnet_fingerprint(ifaces: &[PhysicalLanIface]) -> Vec<(Ipv4Addr, u8)> {
    let mut fp: Vec<(Ipv4Addr, u8)> = ifaces.iter().map(|i| (i.local_ip, i.prefix_len)).collect();
    fp.sort_unstable();
    fp.dedup();
    fp
}

type PortmapNegativeCache = Mutex<Option<(Vec<(Ipv4Addr, u8)>, std::time::Instant)>>;

fn portmap_negative_cache() -> &'static PortmapNegativeCache {
    static CACHE: std::sync::OnceLock<PortmapNegativeCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Returns `true` if the current physical LAN interface set recently failed NAT-PMP/PCP/UPnP
/// probing within the negative-cache TTL, allowing short-lived client-only endpoints to skip
/// redundant 550ms SSDP/NAT-PMP scans and 180ms `current_or_wait` stalls on non-UPnP networks.
pub fn is_lan_portmap_recently_unavailable() -> bool {
    let ifaces = discover_physical_lan_interfaces();
    if ifaces.is_empty() {
        return true;
    }
    let fp = lan_subnet_fingerprint(&ifaces);
    let guard = portmap_negative_cache().lock();
    guard.as_ref().is_some_and(|(cached_fp, at)| {
        *cached_fp == fp && at.elapsed() < PORTMAP_UNAVAILABLE_CACHE_TTL
    })
}

fn record_lan_portmap_probe_outcome(ifaces: &[PhysicalLanIface], mapped: bool) {
    let mut guard = portmap_negative_cache().lock();
    if mapped {
        *guard = None;
    } else if !ifaces.is_empty() {
        *guard = Some((lan_subnet_fingerprint(ifaces), std::time::Instant::now()));
    }
}

/// Clear the per-LAN-subnet negative port-mapping cache (e.g. on manual network refresh).
pub fn clear_portmap_negative_cache() {
    *portmap_negative_cache().lock() = None;
}

/// Discover and establish a UDP router port mapping across all active physical LAN interfaces
/// by racing PCP v2 / NAT-PMP (`:5351`) and UPnP IGD (`SSDP` + `SOAP`) concurrently.
pub async fn acquire_best_lan_port_mapping(internal_port: u16) -> Option<ActivePortMapping> {
    acquire_best_lan_port_mapping_cancellable(internal_port, None).await
}

async fn acquire_best_lan_port_mapping_cancellable(
    internal_port: u16,
    cancelled: Option<&AtomicBool>,
) -> Option<ActivePortMapping> {
    if internal_port == 0 || cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
        return None;
    }
    let raw_ifaces = discover_physical_lan_interfaces();
    if raw_ifaces.is_empty() {
        return None;
    }
    let probe_ifaces_snapshot = raw_ifaces.clone();

    // Deduplicate physical interfaces sharing the exact same LAN subnet (e.g. Wi-Fi + Ethernet
    // both connected to `10.0.0.0/24`) so we never send conflicting `NewInternalClient` mappings
    // for the same external UDP port to the same home router simultaneously.
    let mut ifaces: Vec<PhysicalLanIface> = Vec::with_capacity(raw_ifaces.len());
    for iface in raw_ifaces {
        let mask = u32::MAX << (32 - iface.prefix_len.clamp(8, 30));
        let net = u32::from(iface.local_ip) & mask;
        let same_subnet = ifaces.iter().any(|existing| {
            let emask = u32::MAX << (32 - existing.prefix_len.clamp(8, 30));
            existing.prefix_len == iface.prefix_len && (u32::from(existing.local_ip) & emask) == net
        });
        if !same_subnet {
            ifaces.push(iface);
        }
    }

    let mut tasks = FuturesUnordered::new();

    // 1. Race PCP v2 / NAT-PMP across all candidate gateways on all physical LAN interfaces
    for iface in &ifaces {
        let local_ip = iface.local_ip;
        for gw_ip in derive_candidate_gateways(local_ip, iface.prefix_len) {
            let gw_addr = SocketAddr::V4(SocketAddrV4::new(gw_ip, NAT_PMP_PCP_PORT));
            tasks.push(futures::future::Either::Left(async move {
                probe_pcp_or_natpmp_gateway(
                    local_ip,
                    gw_addr,
                    internal_port,
                    internal_port,
                    DEFAULT_PORTMAP_LEASE_SECS,
                    None,
                    MAX_NATPMP_PCP_TIMEOUT,
                )
                .await
            }));
        }
    }

    // 2. Race UPnP IGD SSDP discovery + SOAP AddPortMapping on each physical LAN interface
    let ssdp_dest = SocketAddr::V4(SocketAddrV4::new(UPNP_SSDP_MULTICAST_V4, UPNP_SSDP_PORT));
    for iface in ifaces {
        tasks.push(futures::future::Either::Right(async move {
            let locations =
                discover_upnp_locations_on_iface(&iface, ssdp_dest, Duration::from_millis(550))
                    .await;
            let mut best_fallback = None;
            for loc in locations {
                if let Some(mapped) = map_upnp_igd_from_location(
                    &iface,
                    &loc,
                    internal_port,
                    internal_port,
                    DEFAULT_PORTMAP_LEASE_SECS,
                )
                .await
                {
                    if is_globally_routable_public_ipv4(mapped.external_ip) {
                        if let Some(prev_fb) = best_fallback.take() {
                            release_port_mapping(&prev_fb).await;
                        }
                        return Some(mapped);
                    }
                    if best_fallback.is_none() {
                        best_fallback = Some(mapped);
                    } else {
                        release_port_mapping(&mapped).await;
                    }
                }
            }
            best_fallback
        }));
    }

    let mut double_nat_fallback: Option<ActivePortMapping> = None;
    while let Some(res) = tasks.next().await {
        if let Some(mapped) = res {
            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                release_port_mapping(&mapped).await;
                if let Some(prev_fb) = double_nat_fallback.take() {
                    release_port_mapping(&prev_fb).await;
                }
                return None;
            }
            // Immediately return as soon as any globally routable public WAN mapping succeeds!
            if is_globally_routable_public_ipv4(mapped.external_ip) {
                if let Some(prev_fb) = double_nat_fallback.take() {
                    release_port_mapping(&prev_fb).await;
                }
                record_lan_portmap_probe_outcome(&probe_ifaces_snapshot, true);
                return Some(mapped);
            }
            // Keep double-NAT / CGNAT router mapping as fallback (still turns double-NAT into single-NAT!)
            if double_nat_fallback.is_none() {
                double_nat_fallback = Some(mapped);
            } else {
                release_port_mapping(&mapped).await;
            }
        }
    }
    if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
        if let Some(prev_fb) = double_nat_fallback.take() {
            release_port_mapping(&prev_fb).await;
        }
        return None;
    }
    record_lan_portmap_probe_outcome(&probe_ifaces_snapshot, double_nat_fallback.is_some());
    double_nat_fallback
}

async fn renew_existing_mapping(existing: &ActivePortMapping) -> Option<ActivePortMapping> {
    match &existing.release_meta {
        PortMapReleaseMeta::NatPmp => {
            probe_pcp_or_natpmp_gateway_inner(
                existing.local_ip,
                existing.gateway_addr,
                existing.internal_port,
                existing.external_port,
                Ipv4Addr::UNSPECIFIED,
                DEFAULT_PORTMAP_LEASE_SECS,
                None,
                true,
                MAX_NATPMP_PCP_TIMEOUT,
            )
            .await
        }
        PortMapReleaseMeta::PcpV2 { nonce } => {
            // RFC 6887 Section 15: include previously assigned external IP & port on refresh
            probe_pcp_or_natpmp_gateway_inner(
                existing.local_ip,
                existing.gateway_addr,
                existing.internal_port,
                existing.external_port,
                existing.external_ip,
                DEFAULT_PORTMAP_LEASE_SECS,
                Some(*nonce),
                false,
                MAX_NATPMP_PCP_TIMEOUT,
            )
            .await
        }
        PortMapReleaseMeta::Upnp {
            control_url,
            service_type,
            permanent_lease,
        } => {
            let mut lease = if *permanent_lease {
                0
            } else {
                DEFAULT_PORTMAP_LEASE_SECS
            };
            for _ in 0..2 {
                let args = format!(
                    "<NewRemoteHost></NewRemoteHost>\
                     <NewExternalPort>{}</NewExternalPort>\
                     <NewProtocol>UDP</NewProtocol>\
                     <NewInternalPort>{}</NewInternalPort>\
                     <NewInternalClient>{}</NewInternalClient>\
                     <NewEnabled>1</NewEnabled>\
                     <NewPortMappingDescription>ApusDesk</NewPortMappingDescription>\
                     <NewLeaseDuration>{lease}</NewLeaseDuration>",
                    existing.external_port, existing.internal_port, existing.local_ip
                );
                let Ok((status, xml)) = invoke_upnp_soap_action(
                    existing.local_ip,
                    control_url,
                    service_type,
                    "AddPortMapping",
                    &args,
                    MAX_UPNP_HTTP_TIMEOUT,
                )
                .await
                else {
                    return None;
                };
                if (200..300).contains(&status) {
                    let external_ip = invoke_upnp_soap_action(
                        existing.local_ip,
                        control_url,
                        service_type,
                        "GetExternalIPAddress",
                        "",
                        MAX_UPNP_HTTP_TIMEOUT,
                    )
                    .await
                    .ok()
                    .filter(|(st, _)| (200..300).contains(st))
                    .and_then(|(_, ip_xml)| {
                        extract_xml_tag_value(&ip_xml, "NewExternalIPAddress")?
                            .trim()
                            .parse::<Ipv4Addr>()
                            .ok()
                            .filter(|ip| !ip.is_unspecified() && !ip.is_broadcast())
                    })
                    .unwrap_or(existing.external_ip);

                    let mut updated = existing.clone();
                    updated.external_ip = external_ip;
                    updated.release_meta = PortMapReleaseMeta::Upnp {
                        control_url: control_url.clone(),
                        service_type: service_type.clone(),
                        permanent_lease: lease == 0,
                    };
                    return Some(updated);
                }
                if extract_upnp_soap_error_code(&xml) == Some(725) && lease != 0 {
                    lease = 0;
                    continue;
                }
                break;
            }
            None
        }
    }
}

fn mapping_lease_deadline(mapping: &ActivePortMapping) -> Option<tokio::time::Instant> {
    if matches!(
        mapping.release_meta,
        PortMapReleaseMeta::Upnp {
            permanent_lease: true,
            ..
        }
    ) {
        None
    } else {
        Some(
            tokio::time::Instant::now()
                + Duration::from_secs(u64::from(mapping.lease_seconds.max(60))),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortMapStatus {
    Pending,
    Mapped(ActivePortMapping),
    Unavailable,
}

/// Shared background lifecycle manager for an endpoint's UPnP / NAT-PMP / PCP router port mapping.
///
/// - Starts non-blocking (`0ms` endpoint bind delay)
/// - Caches the active [`ActivePortMapping`]
/// - Renews ~every 20 minutes while alive (retaining valid leases across transient Wi-Fi blips)
/// - Releases the router mapping (`DeletePortMapping` / `lifetime = 0`) on `shutdown()` or `Drop`.
pub struct PortMapHandle {
    active: Arc<Mutex<Option<ActivePortMapping>>>,
    status_tx: Arc<watch::Sender<PortMapStatus>>,
    status_rx: watch::Receiver<PortMapStatus>,
    refresh_notify: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl PortMapHandle {
    /// Spawn a background port-mapping lifecycle task for `internal_port` if a Tokio runtime is active.
    pub fn spawn_if_runtime(internal_port: u16) -> Option<Arc<Self>> {
        Self::spawn_with_acquirer_and_renew_interval(
            internal_port,
            DEFAULT_PORTMAP_RENEW_INTERVAL,
            move |closed| async move {
                acquire_best_lan_port_mapping_cancellable(internal_port, Some(closed.as_ref()))
                    .await
            },
        )
    }

    /// Spawn a background port-mapping task for outbound-only client endpoints, immediately
    /// skipping redundant router probing if the current physical LAN subnet recently returned
    /// `Unavailable` (avoids 180ms `current_or_wait` stalls on corporate/mobile/non-UPnP networks).
    pub fn spawn_for_client_if_runtime(internal_port: u16) -> Option<Arc<Self>> {
        if is_lan_portmap_recently_unavailable() {
            return None;
        }
        Self::spawn_if_runtime(internal_port)
    }

    fn spawn_with_acquirer_and_renew_interval<F, Fut>(
        internal_port: u16,
        renew_interval: Duration,
        mut acquirer: F,
    ) -> Option<Arc<Self>>
    where
        F: FnMut(Arc<AtomicBool>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Option<ActivePortMapping>> + Send + 'static,
    {
        if internal_port == 0 {
            return None;
        }
        let rt = tokio::runtime::Handle::try_current().ok()?;
        let active = Arc::new(Mutex::new(None));
        let (status_tx_raw, status_rx) = watch::channel(PortMapStatus::Pending);
        let status_tx = Arc::new(status_tx_raw);
        let refresh_notify = Arc::new(Notify::new());
        let shutdown_notify = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));

        let active_bg = active.clone();
        let status_tx_bg = status_tx.clone();
        let refresh_bg = refresh_notify.clone();
        let shutdown_bg = shutdown_notify.clone();
        let closed_bg = closed.clone();

        let worker = rt.spawn(async move {
            let mut lease_deadline: Option<tokio::time::Instant> = None;

            loop {
                if closed_bg.load(Ordering::Acquire) {
                    break;
                }

                let prev_existing = active_bg.lock().clone();
                let next = match &prev_existing {
                    Some(existing) => match renew_existing_mapping(existing).await {
                        Some(renewed) => Some(renewed),
                        None if !closed_bg.load(Ordering::Acquire) => {
                            acquirer(closed_bg.clone()).await
                        }
                        None => None,
                    },
                    None => acquirer(closed_bg.clone()).await,
                };

                if closed_bg.load(Ordering::Acquire) {
                    if let Some(mapped) = next {
                        release_port_mapping(&mapped).await;
                    }
                    break;
                }

                let sleep_dur = match next {
                    Some(mapped) => {
                        tracing::debug!(
                            "Router port mapping active via {}: {}:{} -> {}:{}",
                            mapped.protocol.as_tag(),
                            mapped.external_ip,
                            mapped.external_port,
                            mapped.local_ip,
                            mapped.internal_port
                        );
                        lease_deadline = mapping_lease_deadline(&mapped);
                        *active_bg.lock() = Some(mapped.clone());
                        let _ = status_tx_bg.send(PortMapStatus::Mapped(mapped));
                        renew_interval
                    }
                    None => {
                        // If a transient Wi-Fi blip caused renewal to fail while our existing 60m
                        // router lease still has >30s remaining (or is a permanent lease) AND our
                        // local IP is still present, preserve the active mapping and retry in 60s!
                        let now = tokio::time::Instant::now();
                        let lease_still_valid = prev_existing.as_ref().is_some_and(|existing| {
                            let not_expired = lease_deadline
                                .is_none_or(|exp| now + Duration::from_secs(30) < exp);
                            let iface_alive = existing.local_ip.is_loopback()
                                || discover_physical_lan_interfaces()
                                    .iter()
                                    .any(|i| i.local_ip == existing.local_ip);
                            not_expired && iface_alive
                        });
                        if lease_still_valid {
                            Duration::from_secs(60).min(renew_interval)
                        } else {
                            lease_deadline = None;
                            *active_bg.lock() = None;
                            let _ = status_tx_bg.send(PortMapStatus::Unavailable);
                            renew_interval
                        }
                    }
                };

                tokio::select! {
                    _ = shutdown_bg.notified() => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = refresh_bg.notified() => {}
                }
            }
        });

        Some(Arc::new(Self {
            active,
            status_tx,
            status_rx,
            refresh_notify,
            shutdown_notify,
            closed,
            worker: Mutex::new(Some(worker)),
        }))
    }

    /// Wrap an already-established [`ActivePortMapping`] in a [`PortMapHandle`] (used by tests
    /// and explicit gateway configurations) with automatic release on `shutdown()` / `Drop`.
    pub fn from_mapping(mapping: ActivePortMapping) -> Arc<Self> {
        let (status_tx, status_rx) = watch::channel(PortMapStatus::Mapped(mapping.clone()));
        Arc::new(Self {
            active: Arc::new(Mutex::new(Some(mapping))),
            status_tx: Arc::new(status_tx),
            status_rx,
            refresh_notify: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
            closed: Arc::new(AtomicBool::new(false)),
            worker: Mutex::new(None),
        })
    }

    /// Return the currently cached [`ActivePortMapping`], if any (`0ms`, non-blocking).
    pub fn current_mapping(&self) -> Option<ActivePortMapping> {
        self.active.lock().clone()
    }

    /// Return the cached [`ActivePortMapping`], waiting up to `max_wait` if the background
    /// probe is `Pending`. Returns immediately (`0ms`) once `Mapped` or `Unavailable`.
    pub async fn current_or_wait(&self, max_wait: Duration) -> Option<ActivePortMapping> {
        if let Some(cur) = self.current_mapping() {
            return Some(cur);
        }
        if max_wait.is_zero() {
            return None;
        }
        let mut rx = self.status_rx.clone();
        if !matches!(*rx.borrow_and_update(), PortMapStatus::Pending) {
            return self.current_mapping();
        }
        let _ = tokio::time::timeout(max_wait, async move {
            while rx.changed().await.is_ok() {
                if !matches!(*rx.borrow(), PortMapStatus::Pending) {
                    break;
                }
            }
        })
        .await;
        self.current_mapping()
    }

    /// Subscribe to port-mapping state transitions (e.g. so `HostedAgentHandle` can update
    /// `local_agent.json` & tickets as soon as slow UPnP IGD finishes or WAN IP renews).
    pub fn subscribe(&self) -> watch::Receiver<PortMapStatus> {
        self.status_rx.clone()
    }

    /// Wake the background mapper to re-acquire/refresh immediately (e.g. after network roaming).
    pub fn trigger_refresh(&self) {
        clear_portmap_negative_cache();
        if !self.closed.load(Ordering::Acquire) {
            if self.active.lock().is_none() {
                let _ = self.status_tx.send(PortMapStatus::Pending);
            }
            self.refresh_notify.notify_one();
        }
    }

    /// Deterministically cancel renewal (awaiting any in-flight router response so half-finished
    /// mappings are never leaked!) and send `DeletePortMapping` / `lifetime = 0` release.
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.refresh_notify.notify_one();
        let maybe_worker = self.worker.lock().take();
        if let Some(mut w) = maybe_worker
            && tokio::time::timeout(Duration::from_millis(250), &mut w)
                .await
                .is_err()
        {
            w.abort();
        }
        let prev = self.active.lock().take();
        if let Some(mapping) = prev {
            release_port_mapping(&mapping).await;
        }
    }

    /// Synchronous best-effort shutdown release for GUI/daemon process-exit hooks where the Tokio
    /// runtime is about to tear down.
    pub fn shutdown_sync(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(w) = self.worker.lock().take() {
            w.abort();
        }
        if let Some(mapping) = self.active.lock().take() {
            release_port_mapping_sync(&mapping, Duration::from_millis(180));
        }
    }
}

impl Drop for PortMapHandle {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(w) = self.worker.lock().take() {
            w.abort();
        }
        if let Some(mapping) = self.active.lock().take() {
            release_port_mapping_best_effort_on_drop(mapping);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_derivation_and_public_ip_double_nat_validation() {
        let gws = derive_candidate_gateways(Ipv4Addr::new(192, 168, 31, 88), 24);
        assert_eq!(gws[0], Ipv4Addr::new(192, 168, 31, 1));
        assert!(gws.contains(&Ipv4Addr::new(192, 168, 31, 254)));
        assert!(gws.contains(&Ipv4Addr::new(192, 168, 31, 2)));
        assert!(!gws.contains(&Ipv4Addr::new(192, 168, 31, 88)));

        // Public IPv4 vs RFC 1918 / CGNAT / Loopback / Link-Local / Fake-IP
        assert!(is_globally_routable_public_ipv4(Ipv4Addr::new(
            223, 116, 224, 218
        )));
        assert!(is_globally_routable_public_ipv4(Ipv4Addr::new(
            203, 0, 113, 45
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            192, 168, 1, 1
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            10, 0, 0, 1
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            172, 20, 0, 1
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            100, 64, 12, 9
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            100, 126, 10, 20
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            127, 0, 0, 1
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            169, 254, 1, 2
        )));
        assert!(!is_globally_routable_public_ipv4(Ipv4Addr::new(
            198, 18, 0, 1
        )));

        // SSRF check enforces strict local RFC 1918 subnet boundary
        assert!(validate_upnp_target_ip(
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 55),
            24
        ));
        assert!(!validate_upnp_target_ip(
            Ipv4Addr::new(192, 168, 2, 1),
            Ipv4Addr::new(192, 168, 1, 55),
            24
        ));
        assert!(!validate_upnp_target_ip(
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 55),
            24
        ));
        assert!(!validate_upnp_target_ip(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(192, 168, 1, 55),
            24
        ));
    }

    #[tokio::test]
    async fn mock_natpmp_and_pcp_v2_servers_verify_mapping_fallback_and_shutdown_release() {
        // -----------------------------------------------------------------------
        // Part A: Mock NAT-PMP server (also replies version=0 UNSUPP_VERSION to PCP v2!)
        // -----------------------------------------------------------------------
        let natpmp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let natpmp_addr = natpmp_srv.local_addr().unwrap();
        let (natpmp_rel_tx, natpmp_rel_rx) = tokio::sync::oneshot::channel::<(u16, u32)>();

        tokio::spawn(async move {
            let mut rel_tx = Some(natpmp_rel_tx);
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = natpmp_srv.recv_from(&mut buf).await {
                if n >= 60 && buf[0] == 2 && buf[1] == 1 {
                    // Simulate NAT-PMP-only router rejecting PCP v2 with version=0, result=1 (UNSUPP_VERSION)
                    let err_pkt = [0u8, 129, 0, 1, 0, 0, 0, 42];
                    let _ = natpmp_srv.send_to(&err_pkt, peer).await;
                } else if n == 2 && buf[0] == 0 && buf[1] == 0 {
                    // NAT-PMP External Address Response -> 203.0.113.77
                    let resp = [0u8, 128, 0, 0, 0, 0, 1, 0, 203, 0, 113, 77];
                    let _ = natpmp_srv.send_to(&resp, peer).await;
                } else if n == 12 && buf[0] == 0 && buf[1] == 1 {
                    let int_port = u16::from_be_bytes([buf[4], buf[5]]);
                    let req_ext_port = u16::from_be_bytes([buf[6], buf[7]]);
                    let lifetime = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                    if lifetime == 0 {
                        if let Some(tx) = rel_tx.take() {
                            let _ = tx.send((int_port, lifetime));
                        }
                        break;
                    }
                    let assigned_ext = if req_ext_port == 0 {
                        int_port
                    } else {
                        req_ext_port
                    };
                    let mut resp = [0u8; 16];
                    resp[0] = 0;
                    resp[1] = 129;
                    resp[8..10].copy_from_slice(&int_port.to_be_bytes());
                    resp[10..12].copy_from_slice(&assigned_ext.to_be_bytes());
                    resp[12..16].copy_from_slice(&lifetime.to_be_bytes());
                    let _ = natpmp_srv.send_to(&resp, peer).await;
                }
            }
        });

        let mapped_pmp = probe_pcp_or_natpmp_gateway(
            Ipv4Addr::LOCALHOST,
            natpmp_addr,
            19020,
            19020,
            3600,
            None,
            Duration::from_millis(450),
        )
        .await
        .expect("PCP->NAT-PMP fallback mapping succeeds");
        assert_eq!(mapped_pmp.protocol, PortMapProtocol::NatPmp);
        assert_eq!(mapped_pmp.external_ip, Ipv4Addr::new(203, 0, 113, 77));
        assert_eq!(mapped_pmp.external_port, 19020);

        let handle_pmp = PortMapHandle::from_mapping(mapped_pmp);
        handle_pmp.shutdown().await;
        let (released_port, released_lifetime) =
            tokio::time::timeout(Duration::from_secs(1), natpmp_rel_rx)
                .await
                .expect("NAT-PMP lifetime=0 release packet received")
                .unwrap();
        assert_eq!(released_port, 19020);
        assert_eq!(released_lifetime, 0);

        // -----------------------------------------------------------------------
        // Part B: Mock RFC 6887 PCP v2 server (verifying 96-bit nonce & drop release)
        // -----------------------------------------------------------------------
        let pcp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pcp_addr = pcp_srv.local_addr().unwrap();
        let (pcp_rel_tx, pcp_rel_rx) = tokio::sync::oneshot::channel::<([u8; 12], u16, u32)>();

        tokio::spawn(async move {
            let mut rel_tx = Some(pcp_rel_tx);
            let mut first_nonce: Option<[u8; 12]> = None;
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = pcp_srv.recv_from(&mut buf).await {
                if n >= 60 && buf[0] == 2 && buf[1] == 1 && buf[36] == 17 {
                    let lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
                    let nonce: [u8; 12] = buf[24..36].try_into().unwrap();
                    let int_port = u16::from_be_bytes([buf[40], buf[41]]);
                    if lifetime == 0 {
                        assert_eq!(
                            Some(nonce),
                            first_nonce,
                            "PCP release must reuse 96-bit nonce"
                        );
                        if let Some(tx) = rel_tx.take() {
                            let _ = tx.send((nonce, int_port, lifetime));
                        }
                        break;
                    }
                    first_nonce = Some(nonce);
                    let mut resp = [0u8; 60];
                    resp[0] = 2; // PCP v2
                    resp[1] = 0x81; // R=1 | MAP(1)
                    resp[3] = 0; // SUCCESS
                    resp[4..8].copy_from_slice(&lifetime.to_be_bytes());
                    resp[24..36].copy_from_slice(&nonce);
                    resp[36] = 17; // UDP
                    resp[40..42].copy_from_slice(&int_port.to_be_bytes());
                    resp[42..44].copy_from_slice(&29020u16.to_be_bytes());
                    resp[44..60].copy_from_slice(
                        &Ipv4Addr::new(198, 51, 100, 88).to_ipv6_mapped().octets(),
                    );
                    let _ = pcp_srv.send_to(&resp, peer).await;
                }
            }
        });

        let mapped_pcp = probe_pcp_or_natpmp_gateway(
            Ipv4Addr::LOCALHOST,
            pcp_addr,
            19020,
            19020,
            3600,
            None,
            Duration::from_millis(450),
        )
        .await
        .expect("PCP v2 MAP succeeds");
        assert_eq!(mapped_pcp.protocol, PortMapProtocol::PcpV2);
        assert_eq!(mapped_pcp.external_ip, Ipv4Addr::new(198, 51, 100, 88));
        assert_eq!(mapped_pcp.external_port, 29020);

        // Verify `Drop` on PortMapHandle synchronously transmits PCP lifetime=0 release!
        {
            let _handle_pcp = PortMapHandle::from_mapping(mapped_pcp);
        }
        let (_, rel_pcp_port, rel_pcp_life) =
            tokio::time::timeout(Duration::from_secs(1), pcp_rel_rx)
                .await
                .expect("PCP Drop lifetime=0 release received")
                .unwrap();
        assert_eq!(rel_pcp_port, 19020);
        assert_eq!(rel_pcp_life, 0);
    }

    #[tokio::test]
    async fn mock_upnp_igd_server_verifies_ssdp_xml_725_718_fallbacks_double_nat_and_ssrf_caps() {
        use tokio::net::TcpListener;

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();

        // Mock SSDP responder on loopback
        let ssdp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ssdp_addr = ssdp_srv.local_addr().unwrap();
        let location_url = format!("http://{http_addr}/upnp/desc/rootDesc.xml");
        let loc_for_ssdp = location_url.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = ssdp_srv.recv_from(&mut buf).await {
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("M-SEARCH"));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\n\
                     CACHE-CONTROL: max-age=120\r\n\
                     LOCATION: {loc_for_ssdp}\r\n\
                     ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n"
                );
                let _ = ssdp_srv.send_to(reply.as_bytes(), peer).await;
            }
        });

        // Mock UPnP IGD HTTP/SOAP server testing:
        // 1) Chunked HTTP XML description with `<URLBase>` + relative `ctl/IPConn` `controlURL`
        // 2) `GetExternalIPAddress` -> `203.0.113.99`
        // 3) `AddPortMapping`:
        //    - First attempt (`LeaseDuration=3600`, `ExternalPort=19020`): returns SOAP Fault `725 OnlyPermanentLeasesSupported`
        //    - Second attempt (`LeaseDuration=0`, `ExternalPort=19020`): returns SOAP Fault `718 ConflictInMappingEntry`
        //    - Third attempt (`LeaseDuration=0`, random high `ExternalPort != 19020`): succeeds `200 OK`!
        // 4) `DeletePortMapping`: records clean shutdown release!
        // 5) `/oversized.xml`: serves > 128 KiB payload to verify safety cap rejection!
        let (del_tx, del_rx) = tokio::sync::oneshot::channel::<u16>();
        let add_calls = Arc::new(Mutex::new(Vec::<(u16, u32)>::new()));
        let add_calls_srv = add_calls.clone();

        let http_task = tokio::spawn(async move {
            let mut del_tx = Some(del_tx);
            while let Ok((mut stream, _)) = http_listener.accept().await {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = hdr_end
                        && raw.len() >= he + content_len
                    {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&raw);
                let first_line = req_str.lines().next().unwrap_or("");

                if first_line.starts_with("GET /oversized.xml") {
                    let huge = "A".repeat(MAX_UPNP_HTTP_RESPONSE_BYTES + 4096);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{huge}",
                        huge.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    continue;
                }

                if first_line.starts_with("GET /upnp/desc/rootDesc.xml") {
                    let xml = format!(
                        "<?xml version=\"1.0\"?>\r\n\
                         <!-- <URLBase>http://8.8.8.8:80/ssrf/</URLBase>\
                              <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>\
                              <controlURL>http://8.8.8.8:80/evil</controlURL></service> -->\
                         <root xmlns=\"urn:schemas-upnp-org:device-1-0\">\
                           <specVersion><major>1</major><minor>0</minor>\r\n</specVersion>\
                           <URLBase>http://{http_addr}/upnp/base/</URLBase>\
                           <device>\
                             <serviceList>\
                               <service>\
                                 <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
                                 <controlURL>/upnp/ppp</controlURL>\
                               </service>\
                               <scpd:service xmlns:scpd=\"urn:schemas-upnp-org:device-1-0\">\
                                 <scpd:serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</scpd:serviceType>\
                                 <scpd:controlURL>./ctl/IPConn</scpd:controlURL>\
                               </scpd:service>\
                             </serviceList>\
                           </device>\
                         </root>"
                    );
                    // Split right after `<minor>0\r\n` if present or after `0</minor>\r\n` to verify
                    // chunked framing never false-triggers on interior `0\r\n` bytes!
                    let split_at = xml
                        .find("</specVersion>")
                        .expect("specVersion closing tag present");
                    let part1 = &xml[..split_at];
                    let part2 = &xml[split_at..];
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nTransfer-Encoding: chunked\r\n\r\n\
                         {:X}\r\n{part1}\r\n{:X}\r\n{part2}\r\n0\r\n\r\n",
                        part1.len(),
                        part2.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    continue;
                }

                if first_line.starts_with("POST /upnp/base/ctl/IPConn") {
                    if req_str.contains("GetExternalIPAddress") {
                        let body = "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                            <u:GetExternalIPAddressResponse>\
                            <NewExternalIPAddress>203.0.113.99</NewExternalIPAddress>\
                            </u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if req_str.contains("AddPortMapping") {
                        let ext_p: u16 = extract_xml_tag_value(&req_str, "NewExternalPort")
                            .unwrap()
                            .parse()
                            .unwrap();
                        let lease: u32 = extract_xml_tag_value(&req_str, "NewLeaseDuration")
                            .unwrap()
                            .parse()
                            .unwrap();
                        add_calls_srv.lock().push((ext_p, lease));

                        if lease != 0 {
                            let fault = "<s:Envelope><s:Body><s:Fault><detail>\
                                <UPnPError><errorCode>725</errorCode>\
                                <errorDescription>OnlyPermanentLeasesSupported</errorDescription>\
                                </UPnPError></detail></s:Fault></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{fault}",
                                fault.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else if ext_p == 19020 {
                            let fault = "<s:Envelope><s:Body><s:Fault><detail>\
                                <UPnPError><errorCode>718</errorCode>\
                                <errorDescription>ConflictInMappingEntry</errorDescription>\
                                </UPnPError></detail></s:Fault></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{fault}",
                                fault.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else {
                            let ok_body = "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                                <u:AddPortMappingResponse/></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{ok_body}",
                                ok_body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    } else if req_str.contains("DeletePortMapping") {
                        let del_p: u16 = extract_xml_tag_value(&req_str, "NewExternalPort")
                            .unwrap()
                            .parse()
                            .unwrap();
                        let ok_body = "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                            <u:DeletePortMappingResponse/></s:Body></s:Envelope>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{ok_body}",
                            ok_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        if let Some(tx) = del_tx.take() {
                            let _ = tx.send(del_p);
                        }
                        break;
                    }
                }
            }
        });

        let lo_iface = PhysicalLanIface {
            name: "lo0".into(),
            local_ip: Ipv4Addr::LOCALHOST,
            prefix_len: 8,
        };

        // 1. SSDP discovery finds LOCATION
        let locs =
            discover_upnp_locations_on_iface(&lo_iface, ssdp_addr, Duration::from_millis(300))
                .await;
        assert_eq!(locs, vec![location_url.clone()]);

        // 2. Oversized >128 KiB XML response MUST be rejected by bounded HTTP client
        let oversized_url =
            parse_http_ipv4_url(&format!("http://{http_addr}/oversized.xml")).unwrap();
        assert!(
            http_request_bounded(
                Ipv4Addr::LOCALHOST,
                &oversized_url,
                "GET",
                &[],
                &[],
                Duration::from_millis(500)
            )
            .await
            .is_err(),
            "UPnP HTTP client must reject >128 KiB bodies"
        );

        // 3. Full UPnP IGD mapping exercises WANIPConnection:2 preference, URLBase relative controlURL,
        //    725 LeaseDuration=0 fallback, AND 718 random high port fallback!
        let mapping = map_upnp_igd_from_location(&lo_iface, &location_url, 19020, 19020, 3600)
            .await
            .expect("UPnP IGD AddPortMapping succeeds after 725 + 718 fallbacks");
        assert_eq!(mapping.protocol, PortMapProtocol::UpnpIgdV2);
        assert_eq!(mapping.external_ip, Ipv4Addr::new(203, 0, 113, 99));
        assert_ne!(mapping.external_port, 19020);
        assert!((32768..=61000).contains(&mapping.external_port));

        let recorded_calls = add_calls.lock().clone();
        assert_eq!(
            recorded_calls.len(),
            3,
            "expected (19020,3600) -> 725 -> (19020,0) -> 718 -> (rand,0)"
        );
        assert_eq!(recorded_calls[0], (19020, 3600));
        assert_eq!(recorded_calls[1], (19020, 0));
        assert_eq!(recorded_calls[2], (mapping.external_port, 0));

        // 4. Double-NAT / CGNAT validation against STUN observations
        let matching_stun = crate::stun::summarize_stun_observations(vec![
            "203.0.113.99:48001".parse().unwrap(),
            "203.0.113.99:48009".parse().unwrap(),
        ]);
        assert_eq!(
            mapping.validated_public_addr(Some(&matching_stun)),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                mapping.external_port
            )),
            "matching public STUN IP must validate UPnP candidate even when outbound NAT is symmetric"
        );

        let mismatched_double_nat_stun =
            crate::stun::summarize_stun_observations(vec!["198.51.100.250:55111".parse().unwrap()]);
        assert_eq!(
            mapping.validated_public_addr(Some(&mismatched_double_nat_stun)),
            None,
            "router behind outer carrier NAT (external_ip != stun_ip) must NOT advertise middle IP"
        );

        let mut cgnat_mapping = mapping.clone();
        cgnat_mapping.external_ip = Ipv4Addr::new(100, 64, 88, 12);
        assert_eq!(
            cgnat_mapping.validated_public_addr(None),
            None,
            "CGNAT 100.64.0.0/10 router WAN IP must never be advertised as a public candidate"
        );

        // 5. Shutdown sends DeletePortMapping for the exact assigned external port
        let assigned_ext = mapping.external_port;
        let handle = PortMapHandle::from_mapping(mapping);
        handle.shutdown().await;
        let deleted_port = tokio::time::timeout(Duration::from_secs(1), del_rx)
            .await
            .expect("UPnP DeletePortMapping received")
            .unwrap();
        assert_eq!(deleted_port, assigned_ext);
        http_task.abort();
    }

    #[tokio::test]
    async fn upnp_pppoe_fallback_unframed_keepalive_and_concurrent_shutdown_race() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let loc_url = format!("http://{addr}/igd.xml?udn=router/1");
        let (del_tx, mut del_rx) = tokio::sync::mpsc::unbounded_channel::<u16>();
        let fail_renewals = Arc::new(AtomicBool::new(false));
        let fail_renewals_srv = fail_renewals.clone();
        let add_delay_ms = Arc::new(AtomicUsize::new(0));
        let add_delay_srv = add_delay_ms.clone();

        let srv_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let del_tx = del_tx.clone();
                let fail_renewals_srv = fail_renewals_srv.clone();
                let add_delay_srv = add_delay_srv.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut hdr_end = None;
                    let mut content_len = 0usize;
                    while let Ok(n) = stream.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if hdr_end.is_none()
                            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            hdr_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&raw[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(he) = hdr_end
                            && raw.len() >= he + content_len
                        {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&raw);
                    let first = req.lines().next().unwrap_or("");

                    if first.starts_with("GET /igd.xml") {
                        // Serves BOTH WANIPConnection:1 (disconnected: returns 0.0.0.0) AND
                        // WANPPPConnection:1 (active PPPoE WAN: returns 203.0.113.188),
                        // WITHOUT Content-Length AND WITHOUT Transfer-Encoding while holding socket open!
                        let xml = "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\
                            <device><serviceList>\
                              <service>\
                                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
                                <controlURL>ctl/ip</controlURL>\
                              </service>\
                              <service>\
                                <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
                                <controlURL>ctl/ppp</controlURL>\
                              </service>\
                            </serviceList></device></root>";
                        let resp =
                            format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{xml}");
                        let _ = stream.write_all(resp.as_bytes()).await;
                        // Hold connection open for 3s to simulate broken embedded keep-alive HTTP daemon!
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    } else if first.starts_with("POST /ctl/ip") {
                        // Disconnected DHCP WAN service returns 0.0.0.0
                        let body = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
                            <NewExternalIPAddress>0.0.0.0</NewExternalIPAddress>\
                            </u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if first.starts_with("POST /ctl/ppp") {
                        if req.contains("GetExternalIPAddress") {
                            let body = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
                                <NewExternalIPAddress>203.0.113.188</NewExternalIPAddress>\
                                </u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else if req.contains("AddPortMapping") {
                            if fail_renewals_srv.load(Ordering::Acquire) {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n")
                                    .await;
                                return;
                            }
                            let delay = add_delay_srv.load(Ordering::Acquire);
                            if delay > 0 {
                                tokio::time::sleep(Duration::from_millis(delay as u64)).await;
                            }
                            let body = "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        } else if req.contains("DeletePortMapping") {
                            let p: u16 = extract_xml_tag_value(&req, "NewExternalPort")
                                .unwrap()
                                .parse()
                                .unwrap();
                            let body = "<s:Envelope><s:Body><u:DeletePortMappingResponse/></s:Body></s:Envelope>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = del_tx.send(p);
                        }
                    }
                });
            }
        });

        let lo_iface = PhysicalLanIface {
            name: "lo0".into(),
            local_ip: Ipv4Addr::LOCALHOST,
            prefix_len: 8,
        };

        // 1. PPPoE fallback + unframed keep-alive XML completes in <250ms (well under 800ms timeout!)
        let t0 = tokio::time::Instant::now();
        let mapped = map_upnp_igd_from_location(&lo_iface, &loc_url, 29021, 29021, 3600)
            .await
            .expect(
                "falls back from disconnected WANIPConnection(0.0.0.0) to active WANPPPConnection",
            );
        assert!(t0.elapsed() < Duration::from_millis(400));
        assert_eq!(mapped.protocol, PortMapProtocol::UpnpPppV1);
        assert_eq!(mapped.external_ip, Ipv4Addr::new(203, 0, 113, 188));
        assert_eq!(mapped.external_port, 29021);
        release_port_mapping(&mapped).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), del_rx.recv())
                .await
                .unwrap(),
            Some(29021)
        );

        // 2. Transient renewal failure must NOT wipe a valid 3600s lease or leak on shutdown!
        let lo_for_acq = lo_iface.clone();
        let loc_for_acq = loc_url.clone();
        let fail_flag_acq = fail_renewals.clone();
        let handle_transient = PortMapHandle::spawn_with_acquirer_and_renew_interval(
            29022,
            Duration::from_secs(60),
            move |_closed| {
                let iface_c = lo_for_acq.clone();
                let loc_c = loc_for_acq.clone();
                let ff = fail_flag_acq.clone();
                async move {
                    if ff.load(Ordering::Acquire) {
                        return None;
                    }
                    map_upnp_igd_from_location(&iface_c, &loc_c, 29022, 29022, 3600).await
                }
            },
        )
        .unwrap();

        let got = handle_transient
            .current_or_wait(Duration::from_secs(1))
            .await
            .expect("initial mapping established");
        assert_eq!(got.external_port, 29022);

        // Simulate transient router/Wi-Fi failure during explicit refresh while 3600s lease is still valid
        fail_renewals.store(true, Ordering::Release);
        handle_transient.trigger_refresh();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            handle_transient.current_mapping().is_some(),
            "valid 3600s router lease must be retained across transient renewal failure"
        );
        handle_transient.shutdown().await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), del_rx.recv())
                .await
                .unwrap(),
            Some(29022),
            "retained mapping must still send DeletePortMapping on shutdown"
        );
        fail_renewals.store(false, Ordering::Release);

        // 3. Concurrent `shutdown()` racing mid-flight against a slow (90ms) UPnP AddPortMapping
        //    must NEVER leak the newly-created router mapping!
        add_delay_ms.store(90, Ordering::Release);
        let lo_race = lo_iface.clone();
        let loc_race = loc_url.clone();
        let handle_race = PortMapHandle::spawn_with_acquirer_and_renew_interval(
            29023,
            Duration::from_secs(60),
            move |_closed| {
                let iface_c = lo_race.clone();
                let loc_c = loc_race.clone();
                async move { map_upnp_igd_from_location(&iface_c, &loc_c, 29023, 29023, 3600).await }
            },
        )
        .unwrap();
        // Wait 30ms so GET /igd.xml + GetExternalIPAddress finish and AddPortMapping is mid-flight,
        // then call shutdown() concurrently!
        tokio::time::sleep(Duration::from_millis(30)).await;
        handle_race.shutdown().await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), del_rx.recv())
                .await
                .unwrap(),
            Some(29023),
            "in-flight UPnP AddPortMapping racing with shutdown() must be cleanly deleted"
        );

        srv_task.abort();
    }
}
