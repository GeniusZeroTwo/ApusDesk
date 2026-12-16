//! MagicSocket-style UDP multiplexer implementing `quinn::AsyncUdpSocket`.
//!
//! Multiplexes four protocols on a **single UDP port**:
//! 1. `ZTP1` / `ZTPA` 20-byte tagged hole-punching & dynamic Symmetric-NAT reflexive lock-on probes
//! 2. `ZT02PING` / `ZT02PONG` legacy simultaneous NAT hole-punching probes
//! 3. RFC 5389 STUN Binding requests & responses (even while `quinn::Endpoint` owns the socket!)
//! 4. `quinn` QUIC TLS 1.3 streams + unreliable media/input datagrams

use std::collections::HashMap;
use std::fmt::Debug;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures::StreamExt;
use parking_lot::Mutex;
use pin_project_lite::pin_project;
use quinn::{AsyncUdpSocket, UdpPoller, udp};
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::sync::{Notify, oneshot};
use zerotwo_proto::{CandidateAddr, CandidateKind, PUNCH_MAGIC_PING, PUNCH_MAGIC_PONG};

use crate::overlay::{is_fake_ip_proxy_ipv4, is_legacy_builtin_relay_ipv4};
use crate::portmap::is_globally_routable_public_ipv4;
use crate::stun::{
    StunProbeReport, encode_binding_request, is_stun_packet, parse_binding_response,
    parse_stun_stride_tag, summarize_stun_observations,
};

/// Compact 20-byte magic punch probe (`ZTP1` + 8-byte sender endpoint tag + 8-byte nonce).
pub const ZTP_PROBE_MAGIC: &[u8; 4] = b"ZTP1";

/// Compact 20-byte magic punch acknowledgment (`ZTPA` + 8-byte responder endpoint tag + 8-byte echoed nonce).
pub const ZTP_ACK_MAGIC: &[u8; 4] = b"ZTPA";

/// Exact byte length of `ZTP1` and `ZTPA` datagrams (strictly smaller than minimum 27-byte `quinn` 1-RTT packet).
pub const ZTP_PACKET_LEN: usize = 20;

/// Default number of pseudo-random ports probed per Birthday-Attack spray (`160..=220`).
pub const DEFAULT_BIRTHDAY_SPRAY_PORTS: usize = 192;

/// Default smooth rate-pacing duration for a Birthday-Attack spray (`80..=120ms`).
pub const DEFAULT_BIRTHDAY_SPRAY_DURATION: Duration = Duration::from_millis(96);

/// Derive a deterministic 8-byte endpoint tag from a 64-character hex SHA-256 TLS certificate fingerprint.
pub fn endpoint_tag_from_fingerprint(fingerprint_hex: &str) -> Option<[u8; 8]> {
    let clean = fingerprint_hex.trim();
    if clean.len() < 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Encode a 20-byte `ZTP1` or `ZTPA` hole-punching packet.
pub fn encode_ztp_packet(
    magic: &[u8; 4],
    sender_tag: [u8; 8],
    nonce: [u8; 8],
) -> [u8; ZTP_PACKET_LEN] {
    let mut pkt = [0u8; ZTP_PACKET_LEN];
    pkt[0..4].copy_from_slice(magic);
    pkt[4..12].copy_from_slice(&sender_tag);
    pkt[12..20].copy_from_slice(&nonce);
    pkt
}

/// Live translated peer `(src_ip, actual_translated_src_port)` recorded upon receiving an inbound
/// `ZTP1` probe or `ZTPA` punch-ack on [`PunchingUdpSocket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedReflexivePeer {
    pub addr: SocketAddr,
    pub sender_tag: Option<[u8; 8]>,
    pub is_ack: bool,
    pub observed_at_ms: u64,
}

fn infer_ipv4_stride_for_ip(candidates: &[CandidateAddr], target_v4: Ipv4Addr) -> Option<i16> {
    let mut ports = Vec::new();
    for c in candidates {
        if !matches!(c.kind, CandidateKind::StunReflexive { .. }) {
            continue;
        }
        let addr = normalize_socket_addr(c.addr);
        if addr.ip() != IpAddr::V4(target_v4) {
            continue;
        }
        if let Some(tagged_delta) = parse_stun_stride_tag(c.interface_name.as_deref()) {
            return Some(tagged_delta);
        }
        if addr.port() != 0 && !ports.contains(&addr.port()) {
            ports.push(addr.port());
        }
    }
    if ports.len() >= 2 {
        let diff = i32::from(ports[1]) - i32::from(ports[0]);
        if let Ok(d16) = i16::try_from(diff)
            && d16 != 0
            && d16.unsigned_abs() <= 512
        {
            return Some(d16);
        }
    }
    None
}

/// Build a lightweight Cone-NAT Phase-0 punch target list: exact candidate ports plus a tiny
/// `[port - 2 ..= port + 4]` neighborhood for `StunReflexive` IPv4 candidates (typically <10
/// packets total), avoiding home-router UDP flood / conntrack drops during the critical first
/// 140ms alongside QUIC Initial.
pub fn expand_light_punch_targets(candidates: &[CandidateAddr]) -> Vec<SocketAddr> {
    let mut targets: Vec<SocketAddr> = Vec::with_capacity(candidates.len() + 8);
    for cand in candidates {
        let addr = normalize_socket_addr(cand.addr);
        if is_legacy_builtin_relay_ipv4(addr.ip()) {
            continue;
        }
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    for cand in candidates {
        if !matches!(cand.kind, CandidateKind::StunReflexive { .. }) {
            continue;
        }
        let addr = normalize_socket_addr(cand.addr);
        let IpAddr::V4(v4) = addr.ip() else {
            continue;
        };
        let base_port = addr.port();
        if base_port == 0 {
            continue;
        }
        for delta in [1i32, 2, 3, 4, -1, -2] {
            if let Ok(p) = u16::try_from(i32::from(base_port) + delta)
                && p >= 1024
            {
                let sa = SocketAddr::new(IpAddr::V4(v4), p);
                if !targets.contains(&sa) {
                    targets.push(sa);
                }
            }
        }
    }
    targets
}

/// Expand direct candidate addresses with:
/// 1. Exact non-virtual candidate ports (preserving priority order)
/// 2. Multi-STUN stride-predicted ports (`port + k * port_delta` for `k = 1..=12`)
/// 3. Dense sequential CGNAT neighborhood `[port - 16 ..= port + 80]`
pub fn expand_punch_targets_with_port_prediction(candidates: &[CandidateAddr]) -> Vec<SocketAddr> {
    const FORWARD_WINDOW: u16 = 80;
    const BACKWARD_WINDOW: u16 = 16;
    const MAX_EXTRA_PORTS: usize = 256;

    let mut targets: Vec<SocketAddr> = Vec::with_capacity(candidates.len() + 112);
    for cand in candidates {
        let addr = normalize_socket_addr(cand.addr);
        if is_legacy_builtin_relay_ipv4(addr.ip()) {
            continue;
        }
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }

    let mut added_extra = 0usize;
    let push_port =
        |v4: Ipv4Addr, port: u16, list: &mut Vec<SocketAddr>, extra: &mut usize| -> bool {
            if *extra >= MAX_EXTRA_PORTS {
                return false;
            }
            if port == 0 {
                return true;
            }
            let predicted = SocketAddr::new(IpAddr::V4(v4), port);
            if !list.contains(&predicted) {
                list.push(predicted);
                *extra += 1;
            }
            true
        };

    for cand in candidates {
        if !matches!(cand.kind, CandidateKind::StunReflexive { .. }) {
            continue;
        }
        let addr = normalize_socket_addr(cand.addr);
        let IpAddr::V4(v4) = addr.ip() else {
            continue;
        };
        let base_port = addr.port();
        if base_port == 0 {
            continue;
        }

        // 1. Stride-predicted ports when Multi-STUN detected a sequential allocation step
        if let Some(delta) = infer_ipv4_stride_for_ip(candidates, v4) {
            let step = i32::from(delta);
            for k in 1..=12i32 {
                let p_i32 = i32::from(base_port) + k * step;
                if let Ok(p) = u16::try_from(p_i32)
                    && p >= 1024
                    && !push_port(v4, p, &mut targets, &mut added_extra)
                {
                    return targets;
                }
            }
            if step < 0 {
                let pos_step = -step;
                for k in 1..=8i32 {
                    let p_i32 = i32::from(base_port) + k * pos_step;
                    if let Ok(p) = u16::try_from(p_i32)
                        && p >= 1024
                        && !push_port(v4, p, &mut targets, &mut added_extra)
                    {
                        return targets;
                    }
                }
            }
        }

        // 2. Dense forward window `[port + 1 ..= port + 80]`
        for p in base_port.saturating_add(1)..=base_port.saturating_add(FORWARD_WINDOW) {
            if !push_port(v4, p, &mut targets, &mut added_extra) {
                return targets;
            }
        }

        // 3. Dense backward window `[port - 16 .. port]`
        let back_start = base_port.saturating_sub(BACKWARD_WINDOW).max(1);
        for p in (back_start..base_port).rev() {
            if !push_port(v4, p, &mut targets, &mut added_extra) {
                return targets;
            }
        }
    }
    targets
}

/// Build a Tailscale-style Birthday-Attack port spray (~160–220 pseudo-random ephemeral/high ports
/// in `[1024..=65535]`, biased around `[base - 512 ..= base + 1024]` + OS ephemeral pools + uniform
/// spread) for `symmetric_nat_hint == true` peers or public IPv4 P2P negotiation.
pub fn build_birthday_spray_targets(
    candidates: &[CandidateAddr],
    force_for_public_ipv4: bool,
    ports_per_ip: usize,
) -> Vec<SocketAddr> {
    let target_count = ports_per_ip.clamp(160, 220);
    let mut bases: Vec<(Ipv4Addr, u16, bool)> = Vec::new();

    for cand in candidates {
        let addr = normalize_socket_addr(cand.addr);
        if is_legacy_builtin_relay_ipv4(addr.ip()) || addr.port() == 0 {
            continue;
        }
        let IpAddr::V4(v4) = addr.ip() else {
            continue;
        };
        let is_sym = matches!(
            cand.kind,
            CandidateKind::StunReflexive {
                symmetric_nat_hint: true
            }
        );
        let is_static_portmap = matches!(
            cand.interface_name.as_deref(),
            Some("pcp-v2" | "nat-pmp" | "upnp-igd2" | "upnp-igd1" | "upnp-ppp1")
        );
        let is_outbound_stun_port = is_sym || !is_static_portmap;
        let is_eligible_public = force_for_public_ipv4
            && !matches!(
                cand.kind,
                CandidateKind::Lan | CandidateKind::VirtualOverlay { .. }
            )
            && is_globally_routable_public_ipv4(v4);

        if !(is_sym || is_eligible_public) {
            continue;
        }
        if let Some(existing) = bases.iter_mut().find(|(ip, _, _)| *ip == v4) {
            // Prefer the actual STUN-observed outbound NAT allocation port over a static UPnP/NAT-PMP
            // port forward when centering the `[base - 512 ..= base + 1024]` Birthday-Attack bias window!
            if !existing.2 && is_outbound_stun_port {
                existing.1 = addr.port();
                existing.2 = true;
            }
        } else if bases.len() < 2 {
            bases.push((v4, addr.port(), is_outbound_stun_port));
        }
    }

    if bases.is_empty() {
        return Vec::new();
    }

    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(bases.len() * target_count);

    for (v4, base_port, _) in bases {
        let dense_lo = base_port.saturating_sub(16);
        let dense_hi = base_port.saturating_add(80);
        let bias_lo = base_port.saturating_sub(512).max(1024);
        let bias_hi = base_port.saturating_add(1024).max(bias_lo);

        let bias_quota = (target_count * 45) / 100;
        let eph_quota = (target_count * 30) / 100;
        let mut chosen: Vec<u16> = Vec::with_capacity(target_count);

        let try_push = |p: u16, list: &mut Vec<u16>| {
            if p >= 1024 && !(dense_lo..=dense_hi).contains(&p) && !list.contains(&p) {
                list.push(p);
            }
        };

        // 1. Biased medium-jump window `[base - 512 ..= base + 1024]`
        for _ in 0..(bias_quota * 4) {
            if chosen.len() >= bias_quota {
                break;
            }
            let p = rng.gen_range(bias_lo..=bias_hi);
            try_push(p, &mut chosen);
        }

        // 2. Common Linux/OpenWrt (`32768..=60999`) & Windows/IANA (`49152..=65535`) NAT ephemeral range
        for _ in 0..(eph_quota * 4) {
            if chosen.len() >= bias_quota + eph_quota {
                break;
            }
            let p = rng.gen_range(32768..=65535);
            try_push(p, &mut chosen);
        }

        // 3. Full-range `[1024..=65535]` Birthday-Paradox spread
        for _ in 0..(target_count * 6) {
            if chosen.len() >= target_count {
                break;
            }
            let p = rng.gen_range(1024..=65535);
            try_push(p, &mut chosen);
        }

        for p in chosen {
            out.push(SocketAddr::new(IpAddr::V4(v4), p));
        }
    }

    out
}

/// Normalize `[::ffff:a.b.c.d]:port` back to `a.b.c.d:port` for consistent address comparison.
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}

/// Format destination `SocketAddr` to match the underlying BSD/Winsock socket family.
fn to_wire_dest(dest: SocketAddr, socket_is_ipv6: bool) -> SocketAddr {
    if socket_is_ipv6 {
        match dest {
            SocketAddr::V6(v6) => SocketAddr::V6(v6),
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
        }
    } else {
        normalize_socket_addr(dest)
    }
}

fn stun_server_distinct_key(server_addr: SocketAddr) -> SocketAddr {
    let norm = normalize_socket_addr(server_addr);
    if norm.ip().is_loopback() {
        // Allow distinct local ports (`127.0.0.1:p1` vs `127.0.0.1:p2`) in deterministic unit tests
        norm
    } else {
        // On real networks, require distinct STUN server IPs so two ports on the same host don't skew NAT detection
        SocketAddr::new(norm.ip(), 0)
    }
}

const STUN_DNS_CACHE_TTL: Duration = Duration::from_secs(300);

fn stun_dns_cache() -> &'static Mutex<HashMap<String, (std::time::Instant, SocketAddr)>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, (std::time::Instant, SocketAddr)>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn resolve_stun_server_ipv4_cached(server: &str) -> Option<(SocketAddr, bool)> {
    if let Ok(literal) = server.parse::<SocketAddr>() {
        return match literal {
            SocketAddr::V4(v4) if !is_fake_ip_proxy_ipv4(*v4.ip()) => Some((literal, false)),
            _ => None,
        };
    }
    {
        let guard = stun_dns_cache().lock();
        if let Some((at, addr)) = guard.get(server)
            && at.elapsed() < STUN_DNS_CACHE_TTL
        {
            return Some((*addr, true));
        }
    }
    let resolved = tokio::net::lookup_host(server).await.ok()?;
    // Prefer real IPv4 STUN server addresses, excluding 198.18.0.0/15 Fake-IP TUN hijacks
    let server_addr = resolved.into_iter().find(|a| match a {
        SocketAddr::V4(v4) => !is_fake_ip_proxy_ipv4(*v4.ip()),
        SocketAddr::V6(_) => false,
    })?;
    {
        let mut guard = stun_dns_cache().lock();
        if guard.len() >= 64 {
            guard.retain(|_, (at, _)| at.elapsed() < STUN_DNS_CACHE_TTL);
        }
        guard.insert(server.to_string(), (std::time::Instant::now(), server_addr));
    }
    Some((server_addr, false))
}

fn evict_stun_dns_cache(server: &str) {
    stun_dns_cache().lock().remove(server);
}

/// Clear cached STUN server DNS entries (e.g. after switching networks or DNS servers).
pub fn clear_stun_dns_cache() {
    stun_dns_cache().lock().clear();
}

pub struct PunchingUdpSocket {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    qos: crate::qos::VideoClass,
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
    is_ipv6: bool,
    endpoint_tag: Mutex<[u8; 8]>,
    pending_stun: Mutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>,
    stun_cache: Mutex<Option<(std::time::Instant, StunProbeReport)>>,
    punched_peers: Mutex<HashMap<SocketAddr, u64>>,
    observed_reflexive_peers: Mutex<HashMap<SocketAddr, ObservedReflexivePeer>>,
    punch_notify: Notify,
}

impl Debug for PunchingUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchingUdpSocket")
            .field("local_addr", &self.io.local_addr().ok())
            .field("is_ipv6", &self.is_ipv6)
            .finish()
    }
}

impl PunchingUdpSocket {
    /// Bind a single dual-stack `[::]:port` UDP socket (gracefully falling back to `0.0.0.0:port`
    /// if IPv6 or dual-stack is disabled on the host OS).
    pub fn bind_dual_stack_or_ipv4(port: u16) -> io::Result<Arc<Self>> {
        if let Ok(sock) = Self::try_bind(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            true,
        ) {
            return Ok(sock);
        }
        Self::try_bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            false,
        )
    }

    /// Bind an explicit local `SocketAddr` (e.g. `127.0.0.1:0` in deterministic tests).
    pub fn bind_addr(addr: SocketAddr) -> io::Result<Arc<Self>> {
        Self::try_bind(addr, addr.is_ipv6() && addr.ip().is_unspecified())
    }

    fn try_bind(addr: SocketAddr, dual_stack: bool) -> io::Result<Arc<Self>> {
        let domain = Domain::for_address(addr);
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() && dual_stack {
            // Require true dual-stack when binding `[::]:port` so IPv4 LAN/Virtual/STUN traffic works
            sock.set_only_v6(false)?;
        }
        let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
        let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;

        let std_sock: std::net::UdpSocket = sock.into();
        let is_ipv6 = std_sock.local_addr()?.is_ipv6();
        let inner = udp::UdpSocketState::new((&std_sock).into())?;
        let io = tokio::net::UdpSocket::from_std(std_sock)?;

        Ok(Arc::new(Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            qos: Default::default(),
            io,
            inner,
            is_ipv6,
            endpoint_tag: Mutex::new(rand::random()),
            pending_stun: Mutex::new(HashMap::new()),
            stun_cache: Mutex::new(None),
            punched_peers: Mutex::new(HashMap::new()),
            observed_reflexive_peers: Mutex::new(HashMap::new()),
            punch_notify: Notify::new(),
        }))
    }

    /// Associate a deterministic 8-byte endpoint tag (derived from `NodeIdentity`'s SHA-256
    /// certificate fingerprint) with all outbound `ZTP1` / `ZTPA` hole-punch datagrams.
    pub fn set_endpoint_tag(&self, tag: [u8; 8]) {
        *self.endpoint_tag.lock() = tag;
    }

    pub fn endpoint_tag(&self) -> [u8; 8] {
        *self.endpoint_tag.lock()
    }

    pub fn is_dual_stack_ipv6(&self) -> bool {
        self.is_ipv6
    }

    #[cfg(windows)]
    pub fn prioritize_peer(self: &Arc<Self>, peer: SocketAddr) -> Arc<oneshot::Sender<()>> {
        use std::os::windows::io::AsRawSocket;
        let peer = to_wire_dest(peer, self.is_ipv6);
        let socket = self.clone();
        let (tx, rx) = oneshot::channel();
        // qWAVE can start a Windows service. Never block QUIC I/O on it.
        tokio::spawn(async move {
            let keep_alive = socket.clone();
            let flow = tokio::task::spawn_blocking(move || {
                crate::qos::Flow::open(socket.io.as_raw_socket() as usize, peer)
            })
            .await;
            if let Ok(Ok(flow)) = flow {
                let _ = rx.await;
                drop(flow);
            } else {
                tracing::debug!("Windows video QoS unavailable for {peer}");
            }
            drop(keep_alive);
        });
        Arc::new(tx)
    }

    pub fn bound_port(&self) -> io::Result<u16> {
        Ok(self.io.local_addr()?.port())
    }

    /// Clear cached STUN observations (e.g. before periodic path-roaming re-probes).
    pub fn invalidate_stun_cache(&self) {
        *self.stun_cache.lock() = None;
    }

    /// Send an out-of-band UDP datagram (hole-punch probe or STUN query) from the exact same local port.
    pub async fn send_oob(&self, payload: &[u8], dest: SocketAddr) -> io::Result<()> {
        if is_legacy_builtin_relay_ipv4(dest.ip()) {
            return Ok(());
        }
        if !self.is_ipv6 && dest.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "cannot send IPv6 packet from IPv4-only socket",
            ));
        }
        let wire_dest = to_wire_dest(dest, self.is_ipv6);
        self.io.send_to(payload, wire_dest).await?;
        Ok(())
    }

    /// Send a single compact 20-byte `ZTP1` probe to `dest` from the multiplexed QUIC UDP port.
    pub async fn send_ztp_probe(&self, dest: SocketAddr) -> io::Result<()> {
        let pkt = encode_ztp_packet(ZTP_PROBE_MAGIC, self.endpoint_tag(), rand::random());
        self.send_oob(&pkt, dest).await
    }

    /// Send a burst of compact 20-byte `ZTP1` UDP hole-punching probes (plus a legacy `ZT02PING`
    /// on the first 4 exact targets in round 0 for v0.5.8 backward compatibility) to open local &
    /// remote NAT state tables and trigger `ZTPA` reflexive lock-on.
    pub async fn send_hole_punch_burst(
        &self,
        targets: &[SocketAddr],
        rounds: usize,
        spacing: Duration,
    ) {
        if rounds == 0 || targets.iter().all(|t| is_legacy_builtin_relay_ipv4(t.ip())) {
            return;
        }
        let tag = self.endpoint_tag();
        let ztp_nonce: [u8; 8] = rand::random();
        let ztp_pkt = encode_ztp_packet(ZTP_PROBE_MAGIC, tag, ztp_nonce);

        let legacy_nonce: [u8; 16] = rand::random();
        let mut legacy_pkt = [0u8; 24];
        legacy_pkt[0..8].copy_from_slice(PUNCH_MAGIC_PING);
        legacy_pkt[8..24].copy_from_slice(&legacy_nonce);

        for round in 0..rounds {
            for (idx, &target) in targets.iter().enumerate() {
                if !is_legacy_builtin_relay_ipv4(target.ip()) {
                    let _ = self.send_oob(&ztp_pkt, target).await;
                    if round == 0 && idx < 4 {
                        let _ = self.send_oob(&legacy_pkt, target).await;
                    }
                }
            }
            if round + 1 < rounds && !spacing.is_zero() {
                tokio::time::sleep(spacing).await;
            }
        }
    }

    /// Smoothly pace a Birthday-Attack spray of compact 20-byte `ZTP1` probes across `targets`
    /// over `total_duration` (~80–120ms, e.g. 16 packets every ~8ms) so home routers never rate-limit.
    pub async fn send_birthday_port_spray(&self, targets: &[SocketAddr], total_duration: Duration) {
        const BATCH_SIZE: usize = 16;
        let filtered: Vec<SocketAddr> = targets
            .iter()
            .copied()
            .filter(|t| !is_legacy_builtin_relay_ipv4(t.ip()))
            .collect();
        if filtered.is_empty() {
            return;
        }
        let tag = self.endpoint_tag();
        let nonce: [u8; 8] = rand::random();
        let pkt = encode_ztp_packet(ZTP_PROBE_MAGIC, tag, nonce);

        let num_batches = filtered.len().div_ceil(BATCH_SIZE);
        let pace_sleep = if num_batches > 1 {
            total_duration / (num_batches as u32)
        } else {
            Duration::ZERO
        };

        for (b_idx, chunk) in filtered.chunks(BATCH_SIZE).enumerate() {
            for &dest in chunk {
                let _ = self.send_oob(&pkt, dest).await;
            }
            if b_idx + 1 < num_batches && !pace_sleep.is_zero() {
                tokio::time::sleep(pace_sleep).await;
            }
        }
    }

    /// Wait up to `timeout` for a `ZTPA`/`ZTP1` (or legacy `ZT02PONG`/`ZT02PING`) from any of `targets`.
    pub async fn wait_for_punch(
        &self,
        targets: &[SocketAddr],
        timeout: Duration,
    ) -> Option<SocketAddr> {
        let normalized_targets: Vec<SocketAddr> =
            targets.iter().copied().map(normalize_socket_addr).collect();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            {
                let map = self.punched_peers.lock();
                for &t in &normalized_targets {
                    if map.contains_key(&t) {
                        return Some(t);
                    }
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let notified = self.punch_notify.notified();
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    pub fn has_punched_peer(&self, peer: SocketAddr) -> bool {
        self.punched_peers
            .lock()
            .contains_key(&normalize_socket_addr(peer))
    }

    /// Return a snapshot of all live translated reflexive peer endpoints recorded via `ZTP1` / `ZTPA`.
    pub fn observed_reflexive_peers_snapshot(&self) -> Vec<ObservedReflexivePeer> {
        self.observed_reflexive_peers
            .lock()
            .values()
            .copied()
            .collect()
    }

    /// Wait up to `timeout` for an inbound `ZTP1` probe or `ZTPA` punch-ack (or legacy `ZT02PING`/`PONG`)
    /// revealing a live translated `(src_ip, actual_translated_src_port)` not in `exclude_addrs`.
    ///
    /// Matches either:
    /// - Exact 8-byte `expected_tag` match (works even across CGNAT public IP pool shifts and `127.0.0.1` tests!), or
    /// - Any packet from `candidate_ips` whose `sender_tag` is `None` or matches `expected_tag`.
    pub async fn wait_for_observed_reflexive_peer(
        &self,
        expected_tag: Option<[u8; 8]>,
        candidate_ips: &[IpAddr],
        exclude_addrs: &[SocketAddr],
        min_observed_at_ms: u64,
        timeout: Duration,
    ) -> Option<ObservedReflexivePeer> {
        if expected_tag.is_none() && candidate_ips.is_empty() {
            return None;
        }
        let normalized_exclude: Vec<SocketAddr> = exclude_addrs
            .iter()
            .copied()
            .map(normalize_socket_addr)
            .collect();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            {
                let map = self.observed_reflexive_peers.lock();
                if let Some(&best) = map
                    .values()
                    .filter(|obs| {
                        if obs.observed_at_ms < min_observed_at_ms
                            || normalized_exclude.contains(&obs.addr)
                        {
                            return false;
                        }
                        if let (Some(exp), Some(got)) = (expected_tag, obs.sender_tag) {
                            return exp == got;
                        }
                        candidate_ips.contains(&obs.addr.ip())
                            && (expected_tag.is_none() || obs.sender_tag.is_none())
                    })
                    .max_by_key(|obs| (obs.is_ack, obs.observed_at_ms))
                {
                    return Some(best);
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let notified = self.punch_notify.notified();
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    /// Wait up to `timeout` for a hole-punch probe arriving from any IP in `stun_ips`
    /// whose mapped port shifted away from the STUN-advertised `known_exact` addresses.
    pub async fn wait_for_shifted_punched_ip(
        &self,
        stun_ips: &[IpAddr],
        known_exact: &[SocketAddr],
        timeout: Duration,
    ) -> Option<SocketAddr> {
        self.wait_for_observed_reflexive_peer(None, stun_ips, known_exact, 0, timeout)
            .await
            .map(|obs| obs.addr)
    }

    /// Query multiple STUN servers concurrently over this live multiplexed UDP socket
    /// (safe even after `quinn::Endpoint` starts!).
    ///
    /// - Filters out `198.18.0.0/15` Fake-IP DNS hijack addresses
    /// - Queries distinct STUN server IPs concurrently
    /// - Completes as soon as the fastest 2 distinct STUN servers respond, with a fast `<= 750ms`
    ///   budget after the 1st response so slow/blocked STUNs never delay candidate gathering
    /// - Preserves chronological send order so `StunProbeReport::port_delta` reflects true NAT stride.
    pub async fn probe_stun_servers(
        &self,
        servers: &[&str],
        per_server_timeout: Duration,
    ) -> StunProbeReport {
        if servers.is_empty() {
            return StunProbeReport::default();
        }
        let send_counter = Arc::new(AtomicUsize::new(0));
        let mut unordered = futures::stream::FuturesUnordered::new();

        for &server in servers {
            let seq_gen = send_counter.clone();
            unordered.push(async move {
                let fut = async {
                    let (server_addr, from_cache) = resolve_stun_server_ipv4_cached(server).await?;
                    let send_seq = seq_gen.fetch_add(1, Ordering::Relaxed);
                    match self
                        .probe_single_stun(server_addr, per_server_timeout)
                        .await
                    {
                        Some(reflexive) => Some((send_seq, server_addr, reflexive)),
                        None => {
                            if from_cache {
                                evict_stun_dns_cache(server);
                            }
                            None
                        }
                    }
                };
                tokio::time::timeout(per_server_timeout, fut)
                    .await
                    .ok()
                    .flatten()
            });
        }

        let target_distinct = servers.len().min(2);
        let post_first_budget = per_server_timeout.min(Duration::from_millis(550));
        let mut post_first_deadline: Option<tokio::time::Instant> = None;

        let mut raw_obs: Vec<(usize, SocketAddr, SocketAddr)> = Vec::with_capacity(servers.len());
        let mut distinct_server_ips: Vec<(SocketAddr, IpAddr)> = Vec::with_capacity(servers.len());

        let record_distinct_ip = |list: &mut Vec<(SocketAddr, IpAddr)>,
                                  srv_key: SocketAddr,
                                  refl: SocketAddr|
         -> usize {
            let norm_ip = normalize_socket_addr(refl).ip();
            if !list.iter().any(|(k, _)| *k == srv_key) {
                list.push((srv_key, norm_ip));
            }
            list.iter().filter(|(_, ip)| *ip == norm_ip).count()
        };

        loop {
            let next_res = if let Some(deadline) = post_first_deadline {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                match tokio::time::timeout(deadline - now, unordered.next()).await {
                    Ok(item) => item,
                    Err(_) => break,
                }
            } else {
                unordered.next().await
            };

            let Some(item) = next_res else {
                break;
            };
            if let Some((send_seq, server_addr, reflexive_addr)) = item {
                if post_first_deadline.is_none() {
                    post_first_deadline = Some(tokio::time::Instant::now() + post_first_budget);
                }
                let key = stun_server_distinct_key(server_addr);
                let same_ip_distinct =
                    record_distinct_ip(&mut distinct_server_ips, key, reflexive_addr);
                raw_obs.push((send_seq, key, reflexive_addr));

                // Complete as soon as `target_distinct` (2) distinct STUN servers observe the SAME
                // public IP (ensuring both split-tunnel majority voting AND 2-sample Symmetric-NAT
                // port comparison!).
                // - Unanimous Cone NAT (all replies agree on exact `(ip, port)` with no split-tunnel
                //   outlier): return immediately (`0ms` drain)!
                // - Symmetric NAT or split-tunnel outlier: use a single fixed 15ms drain deadline
                //   (never resetting per packet) to collect any already-in-flight sibling replies.
                if same_ip_distinct >= target_distinct {
                    let norm_refl = normalize_socket_addr(reflexive_addr);
                    let unanimous_cone = distinct_server_ips.len() == same_ip_distinct
                        && raw_obs
                            .iter()
                            .all(|(_, _, addr)| normalize_socket_addr(*addr) == norm_refl);
                    if !unanimous_cone {
                        let drain_deadline =
                            tokio::time::Instant::now() + Duration::from_millis(15);
                        loop {
                            let rem = drain_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            match tokio::time::timeout(rem, unordered.next()).await {
                                Ok(Some(Some((s_seq, s_addr, r_addr)))) => {
                                    let k = stun_server_distinct_key(s_addr);
                                    let _ = record_distinct_ip(&mut distinct_server_ips, k, r_addr);
                                    raw_obs.push((s_seq, k, r_addr));
                                }
                                Ok(Some(None)) => continue,
                                _ => break,
                            }
                        }
                    }
                    break;
                }
            }
        }

        // Sort chronologically by actual outbound packet transmission sequence so `port_delta`
        // reflects true NAT allocation direction, deduplicating identical STUN server IPs.
        raw_obs.sort_by_key(|(seq, _, _)| *seq);
        let mut seen_servers = Vec::with_capacity(raw_obs.len());
        let mut ordered_addrs = Vec::with_capacity(raw_obs.len());
        for (_, srv_key, refl_addr) in raw_obs {
            if !seen_servers.contains(&srv_key) {
                seen_servers.push(srv_key);
                ordered_addrs.push(refl_addr);
            }
        }

        let report = summarize_stun_observations(ordered_addrs);
        if !report.reflexive_addrs.is_empty() {
            *self.stun_cache.lock() = Some((std::time::Instant::now(), report.clone()));
        }
        report
    }

    /// Return cached STUN reflexive observations if probed within `max_age`, otherwise run a fresh
    /// concurrent STUN probe and cache the result.
    pub async fn probe_stun_servers_cached(
        &self,
        servers: &[&str],
        per_server_timeout: Duration,
        max_age: Duration,
    ) -> StunProbeReport {
        {
            let guard = self.stun_cache.lock();
            if let Some((at, cached)) = guard.as_ref()
                && at.elapsed() < max_age
                && !cached.reflexive_addrs.is_empty()
            {
                return cached.clone();
            }
        }
        self.probe_stun_servers(servers, per_server_timeout).await
    }

    /// Query a single STUN server `SocketAddr` over this live multiplexed UDP socket.
    pub async fn probe_single_stun(
        &self,
        server_addr: SocketAddr,
        timeout: Duration,
    ) -> Option<SocketAddr> {
        let tx_id: [u8; 12] = rand::random();
        let req = encode_binding_request(tx_id);
        let (tx, rx) = oneshot::channel();
        self.pending_stun.lock().insert(tx_id, tx);

        if self.send_oob(&req, server_addr).await.is_err() {
            self.pending_stun.lock().remove(&tx_id);
            return None;
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(addr)) => Some(normalize_socket_addr(addr)),
            _ => {
                self.pending_stun.lock().remove(&tx_id);
                None
            }
        }
    }

    fn record_punched_and_reflexive_peer(
        &self,
        peer: SocketAddr,
        sender_tag: Option<[u8; 8]>,
        is_ack: bool,
    ) {
        const MAX_PUNCHED_PEERS: usize = 512;
        const PEER_TTL_MS: u64 = 60_000;

        let now = zerotwo_proto::now_unix_ms();
        {
            let mut map = self.punched_peers.lock();
            if map.len() >= MAX_PUNCHED_PEERS {
                map.retain(|_, ts| now.saturating_sub(*ts) < PEER_TTL_MS);
                if map.len() >= MAX_PUNCHED_PEERS
                    && let Some((&oldest_addr, _)) = map.iter().min_by_key(|(_, ts)| **ts)
                {
                    map.remove(&oldest_addr);
                }
            }
            map.insert(peer, now);
        }

        {
            let mut obs_map = self.observed_reflexive_peers.lock();
            if obs_map.len() >= MAX_PUNCHED_PEERS {
                obs_map.retain(|_, v| now.saturating_sub(v.observed_at_ms) < PEER_TTL_MS);
                if obs_map.len() >= MAX_PUNCHED_PEERS
                    && let Some((&oldest_addr, _)) =
                        obs_map.iter().min_by_key(|(_, v)| v.observed_at_ms)
                {
                    obs_map.remove(&oldest_addr);
                }
            }
            let merged_tag =
                sender_tag.or_else(|| obs_map.get(&peer).and_then(|prev| prev.sender_tag));
            let merged_ack = is_ack || obs_map.get(&peer).is_some_and(|prev| prev.is_ack);
            obs_map.insert(
                peer,
                ObservedReflexivePeer {
                    addr: peer,
                    sender_tag: merged_tag,
                    is_ack: merged_ack,
                    observed_at_ms: now,
                },
            );
        }
    }

    fn intercept_non_quic_datagram(&self, data: &[u8], remote_wire_addr: SocketAddr) -> bool {
        let peer = normalize_socket_addr(remote_wire_addr);

        // 1. Intercept 20-byte ZTP1 probe -> immediately reply ZTPA back to `(src_ip, actual_translated_src_port)`
        //    and record the live translated reflexive peer (ignoring self-hairpinned echoes)!
        if data.len() == ZTP_PACKET_LEN && &data[0..4] == ZTP_PROBE_MAGIC {
            let remote_tag: [u8; 8] = data[4..12].try_into().unwrap();
            let my_tag = self.endpoint_tag();
            if remote_tag == my_tag {
                return true;
            }
            let nonce: [u8; 8] = data[12..20].try_into().unwrap();
            let ack = encode_ztp_packet(ZTP_ACK_MAGIC, my_tag, nonce);
            let wire_dest = to_wire_dest(peer, self.is_ipv6);
            let _ = self.io.try_send_to(&ack, wire_dest);

            self.record_punched_and_reflexive_peer(peer, Some(remote_tag), false);
            self.punch_notify.notify_waiters();
            return true;
        }

        // 2. Intercept 20-byte ZTPA punch-ack -> record verified live translated reflexive peer!
        if data.len() == ZTP_PACKET_LEN && &data[0..4] == ZTP_ACK_MAGIC {
            let remote_tag: [u8; 8] = data[4..12].try_into().unwrap();
            if remote_tag == self.endpoint_tag() {
                return true;
            }
            self.record_punched_and_reflexive_peer(peer, Some(remote_tag), true);
            self.punch_notify.notify_waiters();
            return true;
        }

        // 3. Intercept legacy ZT02PING -> auto-reply ZT02PONG and mark peer punched
        if data.len() >= 8 && &data[0..8] == PUNCH_MAGIC_PING {
            let mut pong = [0u8; 24];
            pong[0..8].copy_from_slice(PUNCH_MAGIC_PONG);
            let nonce_len = (data.len() - 8).min(16);
            pong[8..8 + nonce_len].copy_from_slice(&data[8..8 + nonce_len]);
            let wire_dest = to_wire_dest(peer, self.is_ipv6);
            let _ = self.io.try_send_to(&pong, wire_dest);

            self.record_punched_and_reflexive_peer(peer, None, false);
            self.punch_notify.notify_waiters();
            return true;
        }

        // 4. Intercept legacy ZT02PONG -> mark peer punched
        if data.len() >= 8 && &data[0..8] == PUNCH_MAGIC_PONG {
            self.record_punched_and_reflexive_peer(peer, None, true);
            self.punch_notify.notify_waiters();
            return true;
        }

        // 5. Intercept RFC 5389 STUN Binding Responses
        if is_stun_packet(data) {
            if let Some((tx_id, reflexive_addr)) = parse_binding_response(data, None)
                && let Some(waiter) = self.pending_stun.lock().remove(&tx_id)
            {
                let _ = waiter.send(reflexive_addr);
            }
            return true;
        }

        false
    }
}

pin_project! {
    struct UdpWritablePoller<MakeFut, Fut> {
        make_fut: MakeFut,
        #[pin]
        fut: Option<Fut>,
    }
}

impl<MakeFut, Fut> UdpWritablePoller<MakeFut, Fut> {
    fn new(make_fut: MakeFut) -> Self {
        Self {
            make_fut,
            fut: None,
        }
    }
}

impl<MakeFut, Fut> Debug for UdpWritablePoller<MakeFut, Fut> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpWritablePoller").finish_non_exhaustive()
    }
}

impl<MakeFut, Fut> UdpPoller for UdpWritablePoller<MakeFut, Fut>
where
    MakeFut: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<()>> + Send + Sync + 'static,
{
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut this = self.project();
        if this.fut.is_none() {
            this.fut.set(Some((this.make_fut)()));
        }
        let res = this.fut.as_mut().as_pin_mut().unwrap().poll(cx);
        if res.is_ready() {
            this.fut.set(None);
        }
        res
    }
}

impl AsyncUdpSocket for PunchingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(UdpWritablePoller::new(move || {
            let sock = self.clone();
            async move { sock.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if let Some(sent) = self.qos.send(&self.io, transmit) {
                return sent;
            }
            self.inner.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let Ok(count) = self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) else {
                continue;
            };

            // Filter out intercepted ZTP1/ZTPA, legacy hole-punch, and STUN packets in-place
            // (handling mixed GRO-coalesced multi-segment datagram batches without short-circuiting
            // so a trailing 20B ZTP1 segment after a 1200B QUIC packet never leaks into `quinn`).
            let mut keep = 0usize;
            for i in 0..count {
                let len = meta[i].len.min(bufs[i].len());
                if len == 0 {
                    continue;
                }
                let stride = meta[i].stride.max(1).min(len);
                if len <= stride {
                    if self.intercept_non_quic_datagram(&bufs[i][..len], meta[i].addr) {
                        continue;
                    }
                    if keep != i {
                        let copy_len = len.min(bufs[keep].len());
                        let tmp = bufs[i][..copy_len].to_vec();
                        bufs[keep][..copy_len].copy_from_slice(&tmp);
                        meta[keep] = meta[i];
                        meta[keep].len = copy_len;
                    }
                    keep += 1;
                } else {
                    let mut kept_bytes: Vec<u8> = Vec::with_capacity(len);
                    for seg in bufs[i][..len].chunks(stride) {
                        if !self.intercept_non_quic_datagram(seg, meta[i].addr) {
                            kept_bytes.extend_from_slice(seg);
                        }
                    }
                    if !kept_bytes.is_empty() {
                        let copy_len = kept_bytes.len().min(bufs[keep].len());
                        bufs[keep][..copy_len].copy_from_slice(&kept_bytes[..copy_len]);
                        meta[keep] = meta[i];
                        meta[keep].len = copy_len;
                        meta[keep].stride = stride.min(copy_len);
                        keep += 1;
                    }
                }
            }

            if keep > 0 {
                return Poll::Ready(Ok(keep));
            }
            // All received packets in this batch were hole-punch/STUN probes; loop to check for more or register waker!
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}
