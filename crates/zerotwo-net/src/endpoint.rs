//! High-level ZeroTwo P2P QUIC Endpoint, Parallel Candidate Racer, Simultaneous UDP Hole Puncher,
//! and Authenticated Client Session.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use quinn::{AsyncUdpSocket, Connection, Endpoint, EndpointConfig, TokioRuntime};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zerotwo_proto::{
    CandidateAddr, CandidateKind, ConnectionTicket, EncryptedRendezvousEnvelope,
    FastPointerDatagram, RendezvousMessage, RpcRequest, RpcResponse, SystemInfo, now_unix_ms,
    read_frame, write_frame,
};

use crate::overlay::{
    LEGACY_BUILTIN_RELAY_REMOVED_MSG, classify_direct_addr, discover_local_candidates,
    has_local_routable_ipv6, is_legacy_builtin_relay_ipv4,
};
use crate::portmap::{ActivePortMapping, PortMapHandle};
use crate::punch_socket::{
    DEFAULT_BIRTHDAY_SPRAY_DURATION, DEFAULT_BIRTHDAY_SPRAY_PORTS, PunchingUdpSocket,
    build_birthday_spray_targets, endpoint_tag_from_fingerprint,
    expand_punch_targets_with_port_prediction, normalize_socket_addr,
};
use crate::rendezvous::{
    MqttRendezvousTransport, RendezvousTransport, answer_topic_with_namespace,
    decrypt_rendezvous_message, encrypt_rendezvous_message, offer_topic_with_namespace,
    parse_mqtt_broker_endpoint, sanitize_mqtt_broker_endpoint, standby_public_mqtt_broker,
    strip_mqtt_broker_credentials,
};
use crate::stun::{DEFAULT_PUBLIC_STUN_SERVERS, StunProbeReport};
use crate::tls::{
    NodeIdentity, TransportPathProfile, ZEROTWO_SNI, build_quinn_client_config_for_profile,
    constant_time_eq_hex,
};
use crate::virtual_net::VirtualMeshConfig;

/// Cancellation-safe RAII guard that aborts a spawned background Tokio task if its owning future
/// is dropped early (for example, when a parallel Happy-Eyeballs race branch wins first).
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    fn abort_now(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort_now();
    }
}

/// Unified P2P QUIC Endpoint capable of acting simultaneously as an Agent (server) and Controller (client)
/// on a single multiplexed UDP port.
#[derive(Clone)]
pub struct ZeroTwoEndpoint {
    socket: Arc<PunchingUdpSocket>,
    endpoint: Endpoint,
    identity: NodeIdentity,
    mesh_config: Arc<Mutex<VirtualMeshConfig>>,
    port_mapper: Arc<Mutex<Option<Arc<PortMapHandle>>>>,
}

impl ZeroTwoEndpoint {
    fn init_socket_tag_and_port_mapper(
        socket: &Arc<PunchingUdpSocket>,
        identity: &NodeIdentity,
    ) -> Option<Arc<PortMapHandle>> {
        if let Some(tag) = endpoint_tag_from_fingerprint(&identity.fingerprint_hex) {
            socket.set_endpoint_tag(tag);
        }
        let is_physical_non_loopback = socket
            .local_addr()
            .map(|a| !a.ip().is_loopback())
            .unwrap_or(false);
        if is_physical_non_loopback
            && let Ok(port) = socket.bound_port()
        {
            PortMapHandle::spawn_if_runtime(port)
        } else {
            None
        }
    }

    /// Bind a dual-stack (or IPv4 fallback) multiplexed UDP/QUIC endpoint on `port` (`0` = OS-assigned).
    pub fn bind(port: u16, identity: NodeIdentity) -> Result<Self> {
        let socket = PunchingUdpSocket::bind_dual_stack_or_ipv4(port)
            .with_context(|| format!("failed binding UDP socket on port {port}"))?;
        Self::from_punch_socket(socket, identity)
    }

    /// Bind a strictly outbound-only Controller UDP/QUIC endpoint (`server_config = None`).
    ///
    /// Physically rejects all inbound QUIC Initial handshake packets on the punched NAT socket so a
    /// compromised remote peer can never reverse-dial the controller through the NAT pinhole.
    pub fn bind_client_only(port: u16, identity: NodeIdentity) -> Result<Self> {
        let socket = PunchingUdpSocket::bind_dual_stack_or_ipv4(port)
            .with_context(|| format!("failed binding client-only UDP socket on port {port}"))?;
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            socket.clone(),
            Arc::new(TokioRuntime),
        )
        .context("failed initializing client-only quinn Endpoint")?;
        let pm = Self::init_socket_tag_and_port_mapper(&socket, &identity);
        Ok(Self {
            socket,
            endpoint,
            identity,
            mesh_config: Arc::new(Mutex::new(VirtualMeshConfig::default())),
            port_mapper: Arc::new(Mutex::new(pm)),
        })
    }

    /// Bind an explicit `SocketAddr` (e.g. `127.0.0.1:0` in local unit/integration tests).
    pub fn bind_addr(addr: SocketAddr, identity: NodeIdentity) -> Result<Self> {
        let socket = PunchingUdpSocket::bind_addr(addr)
            .with_context(|| format!("failed binding UDP socket on {addr}"))?;
        Self::from_punch_socket(socket, identity)
    }

    pub fn from_punch_socket(
        socket: Arc<PunchingUdpSocket>,
        identity: NodeIdentity,
    ) -> Result<Self> {
        let server_cfg = identity.build_quinn_server_config()?;
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            socket.clone(),
            Arc::new(TokioRuntime),
        )
        .context("failed initializing quinn Endpoint")?;
        let pm = Self::init_socket_tag_and_port_mapper(&socket, &identity);
        Ok(Self {
            socket,
            endpoint,
            identity,
            mesh_config: Arc::new(Mutex::new(VirtualMeshConfig::default())),
            port_mapper: Arc::new(Mutex::new(pm)),
        })
    }

    pub fn port_mapper(&self) -> Option<Arc<PortMapHandle>> {
        self.port_mapper.lock().clone()
    }

    pub fn attach_port_mapper(&self, handle: Option<Arc<PortMapHandle>>) {
        *self.port_mapper.lock() = handle;
    }

    pub fn active_port_mapping(&self) -> Option<ActivePortMapping> {
        self.port_mapper
            .lock()
            .as_ref()
            .and_then(|pm| pm.current_mapping())
    }

    pub fn trigger_port_map_refresh(&self) {
        if let Some(pm) = self.port_mapper.lock().as_ref() {
            pm.trigger_refresh();
        }
    }

    pub async fn shutdown_port_mapping(&self) {
        let pm = self.port_mapper.lock().take();
        if let Some(handle) = pm {
            handle.shutdown().await;
        }
    }

    pub fn shutdown_port_mapping_sync(&self) {
        let pm = self.port_mapper.lock().take();
        if let Some(handle) = pm {
            handle.shutdown_sync();
        }
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn punch_socket(&self) -> &Arc<PunchingUdpSocket> {
        &self.socket
    }

    pub fn quinn_endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn bound_port(&self) -> Result<u16> {
        Ok(self.socket.bound_port()?)
    }

    /// Configure the MQTT broker and optional signaling room isolation key used strictly by
    /// serverless X25519 P2P hole-punching rendezvous signaling (`MqttRendezvousTransport`).
    pub fn set_virtual_mesh_config(&self, cfg: VirtualMeshConfig) {
        *self.mesh_config.lock() = cfg;
    }

    pub fn virtual_mesh_config(&self) -> VirtualMeshConfig {
        self.mesh_config.lock().clone()
    }

    /// Returns `true` when STUN reflexive UDP discovery should run during in-band P2P upgrades
    /// (`true` on real dual-stack / wildcard sockets; `false` on `127.0.0.1` loopback offline
    /// unit tests so tests never touch external DNS/STUN).
    pub fn should_probe_stun_for_upgrade(&self) -> bool {
        !self
            .local_addr()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false)
    }

    /// Accept the next incoming QUIC connection.
    pub async fn accept(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    /// Gather all reachable P2P candidates (LAN, Virtual Overlay IPs, Public IPv6, verified public
    /// UPnP/NAT-PMP/PCP Endpoint-Independent port mappings, and optional Multi-STUN IPv4).
    pub async fn gather_candidates(
        &self,
        enable_stun: bool,
        stun_servers: Option<&[&str]>,
    ) -> Result<(Vec<CandidateAddr>, StunProbeReport)> {
        let port = self.bound_port()?;
        let mut candidates = discover_local_candidates(port, self.socket.is_dual_stack_ipv6());

        let stun_report = if enable_stun {
            if let Some(custom_servers) = stun_servers {
                self.socket
                    .probe_stun_servers(custom_servers, Duration::from_millis(750))
                    .await
            } else {
                self.socket
                    .probe_stun_servers_cached(
                        DEFAULT_PUBLIC_STUN_SERVERS,
                        Duration::from_millis(700),
                        Duration::from_secs(35),
                    )
                    .await
            }
        } else {
            StunProbeReport::default()
        };

        // Include any verified public UPnP / NAT-PMP / PCP router port mapping (validated against
        // RFC 1918 / CGNAT / double-NAT STUN mismatch) with `symmetric_nat_hint: false` so peers
        // prioritize dialing this Endpoint-Independent port forward immediately!
        if let Some(pm) = self.port_mapper() {
            let maybe_mapping = if enable_stun {
                pm.current_or_wait(Duration::from_millis(180)).await
            } else {
                pm.current_mapping()
            };
            if let Some(mapping) = maybe_mapping
                && let Some(public_mapped_addr) =
                    mapping.validated_public_addr(enable_stun.then_some(&stun_report))
                && !candidates.iter().any(|c| c.addr == public_mapped_addr)
            {
                candidates.push(CandidateAddr {
                    addr: public_mapped_addr,
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: false,
                    },
                    interface_name: Some(mapping.protocol.as_tag().to_string()),
                });
            }
        }

        let stride_tag = stun_report.stride_interface_tag();
        for &reflexive in &stun_report.reflexive_addrs {
            if !candidates.iter().any(|c| c.addr == reflexive) {
                candidates.push(CandidateAddr {
                    addr: reflexive,
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: stun_report.symmetric_nat_hint,
                    },
                    interface_name: stride_tag.clone(),
                });
            }
        }

        candidates.sort_by_key(|c| c.kind.priority_rank());
        Ok((candidates, stun_report))
    }

    /// Build a shareable `ConnectionTicket` (`ad1_...`) advertising all discovered candidates.
    pub fn build_ticket(
        &self,
        device_name: impl Into<String>,
        pairing_token: impl Into<String>,
        candidates: Vec<CandidateAddr>,
    ) -> ConnectionTicket {
        ConnectionTicket {
            version: 1,
            device_name: device_name.into(),
            cert_fingerprint: Some(self.identity.fingerprint_hex.clone()),
            pairing_token: pairing_token.into(),
            x25519_pubkey: Some(self.identity.x25519_pubkey),
            rendezvous_room: Some(self.identity.rendezvous_room.clone()),
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates,
            issued_at_unix_ms: now_unix_ms(),
        }
    }

    /// Build a shareable `ConnectionTicket` (`ad1_...`) that also embeds this host's active
    /// signaling broker (stripped of any credentials) and opaque 16-hex SHA-256 `namespace_id`
    /// so any controller pasting the ticket automatically syncs signaling configuration with
    /// zero manual settings required.
    pub fn build_synced_ticket(
        &self,
        device_name: impl Into<String>,
        pairing_token: impl Into<String>,
        candidates: Vec<CandidateAddr>,
    ) -> ConnectionTicket {
        let cfg = self.virtual_mesh_config();
        let mut ticket = self.build_ticket(device_name, pairing_token, candidates);
        ticket.rendezvous_broker = strip_mqtt_broker_credentials(&cfg.broker);
        ticket.rendezvous_ns = cfg.namespace_id();
        ticket
    }

    /// Spawn a background serverless rendezvous responder so controllers can trigger simultaneous
    /// bidirectional UDP hole punching across Cone NATs without any dedicated server.
    pub async fn spawn_rendezvous_responder(
        &self,
        transport: Arc<dyn RendezvousTransport>,
        device_name: String,
        enable_stun: bool,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let ns_id = self.virtual_mesh_config().namespace_id();
        let topic = offer_topic_with_namespace(&self.identity.rendezvous_room, ns_id.as_deref());
        let mut rx = transport.subscribe(&topic).await?;
        let this = self.clone();

        let handle = tokio::spawn(async move {
            let inflight = Arc::new(tokio::sync::Semaphore::new(4));
            let recent_nonces: Arc<Mutex<Vec<(String, tokio::time::Instant)>>> =
                Arc::new(Mutex::new(Vec::new()));

            while let Some(raw) = rx.recv().await {
                let Ok(env) = serde_json::from_slice::<EncryptedRendezvousEnvelope>(&raw) else {
                    continue;
                };
                let Ok(msg) = decrypt_rendezvous_message(&this.identity.x25519_secret, &env) else {
                    continue;
                };
                if let RendezvousMessage::DialOffer {
                    session_nonce,
                    controller_ephemeral_pubkey,
                    controller_candidates,
                } = msg
                {
                    let Ok(permit) = inflight.clone().try_acquire_owned() else {
                        continue;
                    };
                    let is_retransmit = {
                        let now = tokio::time::Instant::now();
                        let mut guard = recent_nonces.lock();
                        guard.retain(|(_, ts)| now.duration_since(*ts) < Duration::from_secs(12));
                        if guard.iter().any(|(n, _)| n == &session_nonce) {
                            true
                        } else {
                            if guard.len() >= 16 {
                                guard.remove(0);
                            }
                            guard.push((session_nonce.clone(), now));
                            false
                        }
                    };
                    let this_req = this.clone();
                    let transport_req = transport.clone();
                    let dev_name = device_name.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let (agent_candidates, _) = this_req
                            .gather_candidates(enable_stun, None)
                            .await
                            .unwrap_or_default();

                        let answer = RendezvousMessage::DialAnswer {
                            session_nonce: session_nonce.clone(),
                            device_name: dev_name,
                            cert_fingerprint: this_req.identity.fingerprint_hex.clone(),
                            agent_candidates,
                        };

                        if let Ok(enc_ans) =
                            encrypt_rendezvous_message(&controller_ephemeral_pubkey, &answer)
                            && let Ok(ans_bytes) = serde_json::to_vec(&enc_ans)
                        {
                            let cur_ns = this_req.virtual_mesh_config().namespace_id();
                            let ans_topic = answer_topic_with_namespace(
                                &this_req.identity.rendezvous_room,
                                &session_nonce,
                                cur_ns.as_deref(),
                            );
                            let _ = transport_req.publish(&ans_topic, ans_bytes).await;
                        }

                        // Immediately fire sustained simultaneous UDP hole-punch probes (2.4s window)
                        // across exact + stride + dense `[port - 16 ..= port + 80]` neighborhood AND
                        // rate-paced Birthday-Attack port spray toward controller candidates!
                        // On idempotent `DialOffer` retransmits (same `session_nonce`), refresh the
                        // fast punch burst without duplicating overlapping heavy port sprays.
                        let punch_addrs =
                            expand_punch_targets_with_port_prediction(&controller_candidates);
                        let sock = this_req.socket.clone();
                        if is_retransmit {
                            sock.send_hole_punch_burst(&punch_addrs, 4, Duration::from_millis(25))
                                .await;
                            return;
                        }
                        let spray_addrs_r1 = build_birthday_spray_targets(
                            &controller_candidates,
                            true,
                            DEFAULT_BIRTHDAY_SPRAY_PORTS,
                        );
                        let spray_addrs_r2 = if spray_addrs_r1.is_empty() {
                            Vec::new()
                        } else {
                            build_birthday_spray_targets(
                                &controller_candidates,
                                true,
                                DEFAULT_BIRTHDAY_SPRAY_PORTS,
                            )
                        };
                        tokio::spawn(async move {
                            sock.send_hole_punch_burst(&punch_addrs, 3, Duration::from_millis(15))
                                .await;
                            if !spray_addrs_r1.is_empty() {
                                sock.send_birthday_port_spray(
                                    &spray_addrs_r1,
                                    DEFAULT_BIRTHDAY_SPRAY_DURATION,
                                )
                                .await;
                            }
                            sock.send_hole_punch_burst(&punch_addrs, 12, Duration::from_millis(75))
                                .await;
                            if !spray_addrs_r2.is_empty() {
                                sock.send_birthday_port_spray(
                                    &spray_addrs_r2,
                                    DEFAULT_BIRTHDAY_SPRAY_DURATION,
                                )
                                .await;
                            }
                            sock.send_hole_punch_burst(&punch_addrs, 14, Duration::from_millis(80))
                                .await;
                        });
                    });
                }
            }
        });

        Ok(handle)
    }

    /// Connect directly to an External Virtual Overlay IP (Tailscale, ZeroTier, EasyTier, WireGuard),
    /// LAN `IP:Port`, Public IPv6, or Public IPv4 with a pairing token (and optional pinned certificate
    /// fingerprint). Automatically attempts in-band Direct UDP P2P upgrade if connected over a
    /// high-RTT (`> 40ms`) external Virtual Overlay (e.g. Tailscale DERP / ZeroTier Planet).
    pub async fn connect_direct(
        &self,
        addr: SocketAddr,
        pairing_token: &str,
        expected_fingerprint: Option<String>,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let session = self
            .connect_direct_immediate(addr, pairing_token, expected_fingerprint, client_name, timeout)
            .await?;
        Ok(self
            .maybe_upgrade_session_to_direct_p2p(session, pairing_token, client_name)
            .await)
    }

    /// Connect directly to an IP:Port immediately without blocking Frame 0 on an in-band
    /// Direct P2P upgrade (callers such as the GUI can run background roaming upgrades if the
    /// session landed on a high-RTT external Virtual Overlay).
    ///
    /// Immediately fails fast with a clear Chinese deprecation message if `addr` is a removed
    /// v0.6 built-in `100.126.x.y` public relay address.
    pub async fn connect_direct_immediate(
        &self,
        addr: SocketAddr,
        pairing_token: &str,
        expected_fingerprint: Option<String>,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        if is_legacy_builtin_relay_ipv4(addr.ip()) {
            return Err(anyhow!(LEGACY_BUILTIN_RELAY_REMOVED_MSG));
        }
        let kind = classify_direct_addr(addr);
        let ticket = ConnectionTicket::from_direct_addr(
            addr,
            kind,
            pairing_token.to_string(),
            expected_fingerprint,
        );
        self.connect_ticket(&ticket, client_name, timeout).await
    }

    /// Gather strictly physical direct UDP candidates (`LAN`, `PublicIpv6`, `StunReflexive`,
    /// plus loopback when bound to `127.0.0.1` in local tests) — excluding external
    /// `VirtualOverlay` TUN interfaces (`Tailscale`, `ZeroTier`, `EasyTier`, `WireGuard`)
    /// so in-band P2P upgrade always targets real physical UDP paths.
    pub async fn gather_physical_direct_candidates(&self, enable_stun: bool) -> Vec<CandidateAddr> {
        let mut list: Vec<CandidateAddr> = self
            .gather_candidates(enable_stun, None)
            .await
            .map(|(cands, _)| {
                cands
                    .into_iter()
                    .filter(|c| {
                        !is_legacy_builtin_relay_ipv4(c.addr.ip())
                            && !matches!(c.kind, CandidateKind::VirtualOverlay { .. })
                    })
                    .collect()
            })
            .unwrap_or_default();

        if let Ok(local_addr) = self.local_addr()
            && local_addr.ip().is_loopback()
            && !list.iter().any(|c| c.addr == local_addr)
        {
            list.push(CandidateAddr {
                addr: local_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".to_string()),
            });
        }
        list
    }

    /// Alias preserved for compatibility; gathers physical direct UDP upgrade candidates.
    pub async fn gather_direct_upgrade_candidates(&self, enable_stun: bool) -> Vec<CandidateAddr> {
        self.gather_physical_direct_candidates(enable_stun).await
    }

    /// Negotiate and establish a physical Direct UDP P2P session in-band over an already-authenticated
    /// high-RTT external `VirtualOverlay` session (`Tailscale` DERP / `ZeroTier` Planet / `EasyTier`).
    ///
    /// Automatically uses `RpcRequest::NegotiateDirectP2p` and falls back to legacy
    /// `RpcRequest::ExchangeP2pCandidates` when talking to older v0.5.7 agents.
    pub async fn try_upgrade_virtual_session_to_direct_p2p(
        &self,
        relay_session: &ZeroTwoClientSession,
        local_direct_cands: Vec<CandidateAddr>,
        pairing_token: &str,
        client_name: &str,
    ) -> Option<ZeroTwoClientSession> {
        let filtered_local: Vec<CandidateAddr> = local_direct_cands
            .into_iter()
            .filter(|c| {
                !is_legacy_builtin_relay_ipv4(c.addr.ip())
                    && !matches!(c.kind, CandidateKind::VirtualOverlay { .. })
            })
            .collect();
        if filtered_local.is_empty() {
            return None;
        }

        let neg_res = tokio::time::timeout(
            Duration::from_millis(2600),
            relay_session.rpc(RpcRequest::NegotiateDirectP2p {
                controller_candidates: filtered_local.clone(),
            }),
        )
        .await;

        let agent_candidates = match neg_res {
            Ok(Ok(RpcResponse::DirectP2pNegotiated {
                accepted,
                cert_fingerprint,
                agent_candidates,
            })) => {
                if !accepted {
                    return None;
                }
                let expected_fp = relay_session.peer_cert_fingerprint();
                if !expected_fp.is_empty()
                    && !cert_fingerprint.is_empty()
                    && !constant_time_eq_hex(
                        expected_fp.trim().as_bytes(),
                        cert_fingerprint.trim().as_bytes(),
                    )
                {
                    tracing::warn!(
                        "Rejected NegotiateDirectP2p response with mismatched cert fingerprint"
                    );
                    return None;
                }
                agent_candidates
            }
            Ok(Ok(RpcResponse::P2pCandidates { agent_candidates })) => agent_candidates,
            _ => {
                // Backward-compatible fallback for v0.5.7 agents that only know `ExchangeP2pCandidates`
                let legacy = tokio::time::timeout(
                    Duration::from_millis(2400),
                    relay_session.rpc(RpcRequest::ExchangeP2pCandidates {
                        controller_candidates: filtered_local,
                    }),
                )
                .await
                .ok()?
                .ok()?;
                match legacy {
                    RpcResponse::P2pCandidates { agent_candidates } => agent_candidates,
                    _ => return None,
                }
            }
        };

        let current_remote = relay_session.remote_addr();
        let direct_agent_cands: Vec<CandidateAddr> = agent_candidates
            .into_iter()
            .filter(|c| {
                let norm = normalize_socket_addr(c.addr);
                norm != current_remote
                    && !is_legacy_builtin_relay_ipv4(norm.ip())
                    && !matches!(c.kind, CandidateKind::VirtualOverlay { .. })
            })
            .collect();
        if direct_agent_cands.is_empty() {
            return None;
        }

        let upgrade_ticket = ConnectionTicket {
            version: 1,
            device_name: relay_session.device_name().to_string(),
            cert_fingerprint: Some(relay_session.peer_cert_fingerprint().to_string()),
            pairing_token: pairing_token.to_string(),
            x25519_pubkey: None,
            rendezvous_room: None,
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates: direct_agent_cands,
            issued_at_unix_ms: now_unix_ms(),
        };

        let direct_sess = self
            .connect_ticket_internal(
                &upgrade_ticket,
                client_name,
                Duration::from_millis(2800),
                true,
            )
            .await
            .ok()?;

        // When upgrading from an external VirtualOverlay (e.g. Tailscale DERP / ZeroTier Planet),
        // measure clean steady-state 1-RTT via `Ping` (avoiding `Authenticate` monitor-enumeration
        // EWMA skew) and require meaningful RTT improvement (`+5ms` and `< 88%` of overlay RTT)!
        let (overlay_rtt, direct_rtt) = tokio::join!(
            relay_session.sample_clean_rtt(),
            direct_sess.sample_clean_rtt(),
        );
        let meaningful_gain = direct_rtt.saturating_add(Duration::from_millis(5)) < overlay_rtt
            && direct_rtt.as_micros().saturating_mul(100)
                < overlay_rtt.as_micros().saturating_mul(88);
        if !meaningful_gain {
            direct_sess.close("no_rtt_improvement");
            return None;
        }

        Some(direct_sess)
    }

    /// Upgrade `session` in-band to physical Direct UDP P2P whenever `session` landed on
    /// a high-RTT (`> 40ms`) external `VirtualOverlay` (e.g. Tailscale DERP / ZeroTier Planet).
    pub async fn maybe_upgrade_session_to_direct_p2p(
        &self,
        session: ZeroTwoClientSession,
        pairing_token: &str,
        client_name: &str,
    ) -> ZeroTwoClientSession {
        let should_upgrade = session.is_external_virtual_overlay()
            && session.rtt() > Duration::from_millis(40)
            && session.sample_clean_rtt().await > Duration::from_millis(40);
        if !should_upgrade {
            return session;
        }
        let local_direct_cands = self
            .gather_physical_direct_candidates(self.should_probe_stun_for_upgrade())
            .await;
        if let Some(direct_session) = self
            .try_upgrade_virtual_session_to_direct_p2p(
                &session,
                local_direct_cands,
                pairing_token,
                client_name,
            )
            .await
        {
            tracing::info!(
                "Upgraded virtual session {} ({}ms) -> Direct P2P {} ({}, {}ms)",
                session.remote_addr(),
                session.rtt().as_millis(),
                direct_session.remote_addr(),
                direct_session.winning_candidate().kind.display_label(),
                direct_session.rtt().as_millis(),
            );
            session.close("upgraded_to_direct_p2p");
            return direct_session;
        }
        session
    }

    /// Connect using serverless X25519-encrypted rendezvous signaling + simultaneous UDP hole punching,
    /// then seamlessly upgrade the winning punched path to TLS 1.3 QUIC.
    pub async fn connect_via_rendezvous(
        &self,
        ticket: &ConnectionTicket,
        transport: &dyn RendezvousTransport,
        enable_stun: bool,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let agent_x25519 = ticket
            .x25519_pubkey
            .ok_or_else(|| anyhow!("ticket does not include an x25519_pubkey for rendezvous"))?;
        let room = ticket
            .rendezvous_room
            .as_deref()
            .ok_or_else(|| anyhow!("ticket does not include a rendezvous_room"))?;

        let deadline = tokio::time::Instant::now() + timeout;
        let eph_secret_bytes: [u8; 32] = rand::random();
        let eph_secret = X25519StaticSecret::from(eph_secret_bytes);
        let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();
        let nonce_num: u64 = rand::random();
        let session_nonce = format!("{nonce_num:016x}");

        // When a v0.7.3+ synced `ad1_...` ticket embeds `rendezvous_broker`, its `rendezvous_ns`
        // (`Some(tag)` or `None`) is authoritative so controller & host rooms never mismatch even
        // if only one side configured a `mesh_key`. Legacy tickets (`rendezvous_broker == None`)
        // fall back to the controller's local `VirtualMeshConfig` namespace.
        let ns_id = if ticket.rendezvous_broker.is_some() {
            ticket
                .rendezvous_ns
                .clone()
                .filter(|s| !s.trim().is_empty())
        } else {
            ticket
                .rendezvous_ns
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| self.virtual_mesh_config().namespace_id())
        };
        let ans_topic = answer_topic_with_namespace(room, &session_nonce, ns_id.as_deref());
        let offer_topic = offer_topic_with_namespace(room, ns_id.as_deref());

        // Gather local STUN/LAN candidates and subscribe to `ans_topic` concurrently to cut
        // rendezvous setup latency by ~350-700ms on high-RTT / proxied networks.
        let ((my_candidates, _), mut ans_rx) = tokio::try_join!(
            self.gather_candidates(enable_stun, None),
            transport.subscribe(&ans_topic),
        )?;

        let offer = RendezvousMessage::DialOffer {
            session_nonce: session_nonce.clone(),
            controller_ephemeral_pubkey: eph_pub,
            controller_candidates: my_candidates,
        };
        let enc_offer = encrypt_rendezvous_message(&agent_x25519, &offer)?;
        let offer_bytes = serde_json::to_vec(&enc_offer)?;
        transport.publish(&offer_topic, offer_bytes.clone()).await?;

        // Wait up to `min(remaining, 8s)` for `DialAnswer`, idempotently retransmitting the same
        // encrypted `DialOffer` every 1.8s (up to 3 total publishes) so brief host reconnects or
        // public broker hiccups recover seamlessly instead of stalling out after a single drop.
        let rem_for_ans = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(250));
        let ans_deadline =
            tokio::time::Instant::now() + rem_for_ans.min(Duration::from_secs(8));
        const OFFER_RETRY_INTERVAL: Duration = Duration::from_millis(1800);
        const MAX_OFFER_RETRIES: u8 = 2;
        let mut retries_sent = 0u8;

        let ans_raw = loop {
            let now = tokio::time::Instant::now();
            if now >= ans_deadline {
                return Err(anyhow!(
                    "timed out waiting for serverless rendezvous answer: deadline has elapsed"
                ));
            }
            let remaining = ans_deadline.saturating_duration_since(now);
            let step = if retries_sent < MAX_OFFER_RETRIES {
                remaining.min(OFFER_RETRY_INTERVAL)
            } else {
                remaining
            };
            match tokio::time::timeout(step, ans_rx.recv()).await {
                Ok(Some(raw)) => break raw,
                Ok(None) => return Err(anyhow!("rendezvous answer channel closed")),
                Err(_) if retries_sent < MAX_OFFER_RETRIES => {
                    retries_sent += 1;
                    let _ = transport.publish(&offer_topic, offer_bytes.clone()).await;
                }
                Err(_) => {
                    return Err(anyhow!(
                        "timed out waiting for serverless rendezvous answer: deadline has elapsed"
                    ));
                }
            }
        };
        let ans_env: EncryptedRendezvousEnvelope = serde_json::from_slice(&ans_raw)?;
        let ans_msg = decrypt_rendezvous_message(&eph_secret_bytes, &ans_env)?;

        let mut merged_ticket = ticket.clone();
        if let RendezvousMessage::DialAnswer {
            session_nonce: got_nonce,
            device_name,
            cert_fingerprint,
            agent_candidates,
        } = ans_msg
        {
            if got_nonce != session_nonce {
                return Err(anyhow!("rendezvous session_nonce mismatch"));
            }
            // Pin fingerprint from ticket if already specified; otherwise pin the X25519-authenticated fingerprint!
            if let Some(expected_fp) = &merged_ticket.cert_fingerprint {
                if !expected_fp.eq_ignore_ascii_case(&cert_fingerprint) {
                    return Err(anyhow!(
                        "rendezvous cert fingerprint mismatch against ticket"
                    ));
                }
            } else {
                merged_ticket.cert_fingerprint = Some(cert_fingerprint);
            }
            merged_ticket.device_name = device_name;
            // Prioritize fresh live candidates from `DialAnswer` ahead of potentially stale ticket candidates!
            let fallback_candidates = std::mem::take(&mut merged_ticket.candidates);
            merged_ticket.candidates = agent_candidates;
            for c in fallback_candidates {
                if !merged_ticket.candidates.iter().any(|e| e.addr == c.addr) {
                    merged_ticket.candidates.push(c);
                }
            }
        }

        let rem_timeout = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(250));
        self.connect_ticket_internal(&merged_ticket, client_name, rem_timeout, true)
            .await
    }

    /// Connect to an `ad1_...` Ticket by racing ALL direct IPv4 candidates (`LAN` / External
    /// Overlay / UPnP / STUN) IMMEDIATELY IN PARALLEL with optional X25519 MQTT rendezvous
    /// hole-punching (automatically syncing the ticket's embedded signaling broker & namespace,
    /// plus staggered standby failover across built-in public brokers).
    ///
    /// Guarantees that even if the MQTT signaling broker is unreachable or times out, local LAN,
    /// Tailscale/EasyTier/ZeroTier/WireGuard, and UPnP direct connections STILL succeed
    /// immediately with zero error.
    pub async fn connect_ticket_parallel(
        &self,
        ticket: &ConnectionTicket,
        rendezvous_broker: Option<&str>,
        enable_stun: bool,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        // Honour explicit `--no-rendezvous` / unchecked UI toggle (`rendezvous_broker == None`),
        // otherwise prefer the host broker synced inside `ticket.rendezvous_broker`!
        let effective_broker = if rendezvous_broker.is_some() {
            resolve_effective_ticket_broker(ticket, rendezvous_broker)
        } else {
            None
        };

        let can_rendezvous = effective_broker.is_some()
            && ticket.rendezvous_room.is_some()
            && ticket.x25519_pubkey.is_some();

        let has_direct_candidates = ticket
            .candidates
            .iter()
            .any(|c| !is_legacy_builtin_relay_ipv4(c.addr.ip()));

        if !can_rendezvous {
            return self.connect_ticket(ticket, client_name, timeout).await;
        }

        let primary_broker = effective_broker.unwrap();
        let deadline = tokio::time::Instant::now() + timeout;

        if !has_direct_candidates {
            return Self::dial_rendezvous_with_standby(
                self.clone(),
                ticket.clone(),
                primary_broker,
                enable_stun,
                client_name.to_string(),
                deadline,
            )
            .await;
        }

        self.connect_ticket_parallel_race(
            ticket,
            client_name,
            timeout,
            move |ep_rv, ticket_rv, name_rv, rv_deadline| async move {
                Self::dial_rendezvous_with_standby(
                    ep_rv,
                    ticket_rv,
                    primary_broker,
                    enable_stun,
                    name_rv,
                    rv_deadline,
                )
                .await
            },
        )
        .await
    }

    async fn dial_single_mqtt_rendezvous(
        ep: ZeroTwoEndpoint,
        ticket: ConnectionTicket,
        broker: String,
        enable_stun: bool,
        client_name: String,
        rv_deadline: tokio::time::Instant,
    ) -> Result<ZeroTwoClientSession> {
        let conn_budget = rv_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_secs(6));
        if conn_budget.is_zero() {
            return Err(anyhow!("MQTT 信令服务器 ({broker}) 连接超时"));
        }
        let mqtt = MqttRendezvousTransport::connect_strict(&broker, true, conn_budget).await?;
        let rem = rv_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(anyhow!("P2P 信令打洞超时"));
        }
        ep.connect_via_rendezvous(&ticket, mqtt.as_ref(), enable_stun, &client_name, rem)
            .await
    }

    /// Dial `primary_broker` immediately at `t = 0ms`; when `primary_broker` is a built-in public
    /// signaling preset (`mqtt.yyzlab.com.cn:1883` or `broker.emqx.io:8883`), also arm the paired
    /// standby public broker after a 900ms head-start (or immediately if primary fails fast) so
    /// single-broker outages or port blocks fail over seamlessly without wasting connections when
    /// primary completes in ~150ms.
    async fn dial_rendezvous_with_standby(
        ep: ZeroTwoEndpoint,
        ticket: ConnectionTicket,
        primary_broker: String,
        enable_stun: bool,
        client_name: String,
        rv_deadline: tokio::time::Instant,
    ) -> Result<ZeroTwoClientSession> {
        let total_budget = rv_deadline.saturating_duration_since(tokio::time::Instant::now());
        let Some(standby_str) = standby_public_mqtt_broker(&primary_broker)
            .filter(|_| total_budget > Duration::from_millis(1200))
        else {
            return Self::dial_single_mqtt_rendezvous(
                ep,
                ticket,
                primary_broker,
                enable_stun,
                client_name,
                rv_deadline,
            )
            .await;
        };

        let standby_broker = standby_str.to_string();
        let (primary_failed_tx, mut primary_failed_rx) = tokio::sync::watch::channel(false);
        let mut branches = FuturesUnordered::new();

        let ep_p = ep.clone();
        let ticket_p = ticket.clone();
        let name_p = client_name.clone();
        branches.push(futures::future::Either::Left(async move {
            let res = Self::dial_single_mqtt_rendezvous(
                ep_p,
                ticket_p,
                primary_broker,
                enable_stun,
                name_p,
                rv_deadline,
            )
            .await;
            if res.is_err() {
                let _ = primary_failed_tx.send(true);
            }
            res
        }));

        branches.push(futures::future::Either::Right(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(900),
                primary_failed_rx.wait_for(|&failed| failed),
            )
            .await;
            if tokio::time::Instant::now() >= rv_deadline {
                return Err(anyhow!("standby signaling budget exhausted"));
            }
            Self::dial_single_mqtt_rendezvous(
                ep,
                ticket,
                standby_broker,
                enable_stun,
                client_name,
                rv_deadline,
            )
            .await
        }));

        let mut first_err: Option<anyhow::Error> = None;
        while let Some(res) = branches.next().await {
            match res {
                Ok(sess) => return Ok(sess),
                Err(e) => {
                    if format!("{e:#}").contains("authentication rejected") {
                        return Err(e);
                    }
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| anyhow!("all rendezvous signaling brokers failed")))
    }

    /// Race direct ticket candidates in parallel against an already-established `RendezvousTransport`
    /// (useful for deterministic offline tests and custom signaling transports).
    pub async fn connect_ticket_parallel_with_transport(
        &self,
        ticket: &ConnectionTicket,
        transport: Arc<dyn RendezvousTransport>,
        enable_stun: bool,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let can_rendezvous = ticket.rendezvous_room.is_some() && ticket.x25519_pubkey.is_some();
        let has_direct_candidates = ticket
            .candidates
            .iter()
            .any(|c| !is_legacy_builtin_relay_ipv4(c.addr.ip()));

        if !can_rendezvous {
            return self.connect_ticket(ticket, client_name, timeout).await;
        }
        if !has_direct_candidates {
            return self
                .connect_via_rendezvous(ticket, transport.as_ref(), enable_stun, client_name, timeout)
                .await;
        }

        self.connect_ticket_parallel_race(
            ticket,
            client_name,
            timeout,
            move |ep_rv, ticket_rv, name_rv, rv_deadline| async move {
                let rem = rv_deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .max(Duration::from_millis(100));
                ep_rv
                    .connect_via_rendezvous(&ticket_rv, transport.as_ref(), enable_stun, &name_rv, rem)
                    .await
            },
        )
        .await
    }

    async fn connect_ticket_parallel_race<F, Fut>(
        &self,
        ticket: &ConnectionTicket,
        client_name: &str,
        timeout: Duration,
        rv_branch: F,
    ) -> Result<ZeroTwoClientSession>
    where
        F: FnOnce(ZeroTwoEndpoint, ConnectionTicket, String, tokio::time::Instant) -> Fut,
        Fut: std::future::Future<Output = Result<ZeroTwoClientSession>>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut racers = FuturesUnordered::new();

        // Partition direct candidates into:
        // 1) Immediate unpunched paths (`LAN`, `VirtualOverlay`, `PublicIpv6`, verified `UPnP/NAT-PMP/PCP`)
        //    which are safe to dial at `t = 0ms` without any NAT hole-punching coordination.
        // 2) Unmapped `StunReflexive` WAN addresses (e.g. `36.138.x.y:19020`), which MUST NOT be
        //    prematurely blasted at `t = 0ms` before `DialOffer` wakes the host — otherwise
        //    premature inbound UDP packets create an `UNREPLIED` conntrack entry on the remote
        //    Linux/OpenWrt/carrier NAT that steals/poisons the 4-tuple on Attempt 1!
        let mut immediate_cands = Vec::new();
        let mut raw_stun_cands = Vec::new();
        for c in &ticket.candidates {
            if is_legacy_builtin_relay_ipv4(c.addr.ip()) {
                continue;
            }
            if is_immediate_unpunched_candidate(c) {
                immediate_cands.push(c.clone());
            } else {
                raw_stun_cands.push(c.clone());
            }
        }

        // Branch 1: Safe immediate direct candidates (`LAN` / `VirtualOverlay` / `PublicIpv6` / `UPnP`) at `t = 0ms`!
        if !immediate_cands.is_empty() {
            let ep_direct = self.clone();
            let mut ticket_direct = ticket.clone();
            ticket_direct.candidates = immediate_cands;
            let name_direct = client_name.to_string();
            racers.push(futures::future::Either::Left(async move {
                ep_direct
                    .connect_ticket(&ticket_direct, &name_direct, timeout)
                    .await
            }));
        }

        // Branch 2: Serverless X25519 rendezvous signaling + coordinated bidirectional NAT hole-punching
        // (with automatic fallback to `raw_stun_cands` if the MQTT signaling broker itself is offline).
        let ep_rv = self.clone();
        let ep_stun_fallback = self.clone();
        let ticket_rv = ticket.clone();
        let mut ticket_stun_fallback = ticket.clone();
        ticket_stun_fallback.candidates = raw_stun_cands;
        let name_rv = client_name.to_string();
        let name_fallback = client_name.to_string();
        racers.push(futures::future::Either::Right(async move {
            match rv_branch(ep_rv, ticket_rv, name_rv, deadline).await {
                Ok(sess) => Ok(sess),
                Err(rv_err) => {
                    let rv_msg = format!("{rv_err:#}");
                    if rv_msg.contains("authentication rejected")
                        || ticket_stun_fallback.candidates.is_empty()
                    {
                        return Err(rv_err);
                    }
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem < Duration::from_millis(250) {
                        return Err(rv_err);
                    }
                    match ep_stun_fallback
                        .connect_ticket(&ticket_stun_fallback, &name_fallback, rem)
                        .await
                    {
                        Ok(sess) => Ok(sess),
                        Err(stun_err) => Err(anyhow!("{rv_msg}\n - {stun_err:#}")),
                    }
                }
            }
        }));

        let mut errors = Vec::new();
        while let Some(res) = racers.next().await {
            match res {
                Ok(session) => return Ok(session),
                Err(e) => {
                    let msg = format!("{e:#}");
                    // An explicit peer authentication rejection proves the target host was reached
                    // and rejected the pairing token; fail fast instead of waiting on the other branch.
                    if msg.contains("authentication rejected") {
                        return Err(e);
                    }
                    errors.push(msg);
                }
            }
        }

        Err(anyhow!(
            "all P2P candidate paths failed:\n - {}",
            errors.join("\n - ")
        ))
    }

    /// Connect to a target agent using parallel Happy-Eyeballs P2P candidate racing:
    /// 1. Fires UDP hole-punch probes (`ZTP1` + legacy `ZT02PING`) + Birthday-Attack spray on the multiplexed socket
    /// 2. Races QUIC handshakes in priority order (`LAN` -> `VirtualOverlay` -> `PublicIpv6` -> `UPnP/STUN`)
    /// 3. Dynamically locks onto any live translated `(src_ip, src_port)` observed via `ZTP1` / `ZTPA`
    /// 4. Authenticates over the first established QUIC connection via `RpcRequest::Authenticate`
    pub async fn connect_ticket(
        &self,
        ticket: &ConnectionTicket,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        self.connect_ticket_internal(ticket, client_name, timeout, false)
            .await
    }

    async fn connect_ticket_internal(
        &self,
        ticket: &ConnectionTicket,
        client_name: &str,
        timeout: Duration,
        force_public_spray: bool,
    ) -> Result<ZeroTwoClientSession> {
        let dial_started_ms = now_unix_ms();
        let candidates = ticket.sorted_candidates();
        if candidates.is_empty() {
            return Err(anyhow!(
                "connection ticket contains zero candidate addresses"
            ));
        }

        // Skip removed v0.6 built-in `100.126.x.y` public relay candidates cleanly.
        // If a ticket contained ONLY `100.126.x.y` addresses, fail fast with a helpful message.
        let had_legacy_relay = candidates
            .iter()
            .any(|c| is_legacy_builtin_relay_ipv4(c.addr.ip()));
        let non_legacy: Vec<CandidateAddr> = candidates
            .into_iter()
            .filter(|c| !is_legacy_builtin_relay_ipv4(c.addr.ip()))
            .collect();
        if non_legacy.is_empty() {
            if had_legacy_relay {
                return Err(anyhow!(LEGACY_BUILTIN_RELAY_REMOVED_MSG));
            }
            return Err(anyhow!(
                "connection ticket contains zero usable P2P candidate addresses"
            ));
        }

        // Smart dual-stack Happy Eyeballs filtering:
        // - When this machine has a routable local IPv6 interface (`2000::/3` or overlay ULA),
        //   race BOTH IPv6 and IPv4 candidates in parallel (`LAN -> VirtualOverlay -> PublicIpv6 -> UPnP/STUN`)
        //   so dual-stack peers bypass CGNAT/Symmetric NAT directly over IPv6!
        // - When this machine has NO routable local IPv6 (IPv4-only network) AND the ticket also
        //   includes IPv4 candidates, skip unreachable non-loopback remote IPv6 candidates instead
        //   of stalling on dead outbound IPv6 sockets.
        let local_can_route_v6 = self.socket.is_dual_stack_ipv6() && has_local_routable_ipv6();
        let has_any_ipv4 = non_legacy
            .iter()
            .any(|c| normalize_socket_addr(c.addr).is_ipv4());

        let compatible: Vec<CandidateAddr> = non_legacy
            .into_iter()
            .filter(|c| {
                let norm = normalize_socket_addr(c.addr);
                if norm.is_ipv4() {
                    return true;
                }
                if !self.socket.is_dual_stack_ipv6() {
                    return false;
                }
                local_can_route_v6 || norm.ip().is_loopback() || !has_any_ipv4
            })
            .collect();
        if compatible.is_empty() {
            return Err(anyhow!(
                "no candidates compatible with local UDP socket address family"
            ));
        }

        // Pre-warm NAT state tables with simultaneous hole-punch probes (exact + stride + dense
        // `[port - 16 ..= port + 80]` neighborhood) on the exact same multiplexed UDP port!
        let punch_targets = expand_punch_targets_with_port_prediction(&compatible);
        self.socket
            .send_hole_punch_burst(&punch_targets, 3, Duration::from_millis(12))
            .await;

        // Keep sending background hole-punch pings + rate-paced Birthday-Attack port spray while QUIC races
        let stun_cands: Vec<CandidateAddr> = compatible
            .iter()
            .filter(|c| matches!(c.kind, CandidateKind::StunReflexive { .. }))
            .cloned()
            .collect();
        let stun_targets = expand_punch_targets_with_port_prediction(&stun_cands);
        let spray_targets_r1 = build_birthday_spray_targets(
            &compatible,
            force_public_spray,
            DEFAULT_BIRTHDAY_SPRAY_PORTS,
        );
        let spray_targets_r2 = if spray_targets_r1.is_empty() {
            Vec::new()
        } else {
            build_birthday_spray_targets(
                &compatible,
                force_public_spray,
                DEFAULT_BIRTHDAY_SPRAY_PORTS,
            )
        };
        let mut bg_punch = AbortOnDrop(if !stun_targets.is_empty() || !spray_targets_r1.is_empty() {
            let sock = self.socket.clone();
            Some(tokio::spawn(async move {
                if !spray_targets_r1.is_empty() {
                    sock.send_birthday_port_spray(
                        &spray_targets_r1,
                        DEFAULT_BIRTHDAY_SPRAY_DURATION,
                    )
                    .await;
                }
                if !stun_targets.is_empty() {
                    sock.send_hole_punch_burst(&stun_targets, 10, Duration::from_millis(65))
                        .await;
                }
                if !spray_targets_r2.is_empty() {
                    sock.send_birthday_port_spray(
                        &spray_targets_r2,
                        DEFAULT_BIRTHDAY_SPRAY_DURATION,
                    )
                    .await;
                }
                if !stun_targets.is_empty() {
                    sock.send_hole_punch_burst(&stun_targets, 14, Duration::from_millis(70))
                        .await;
                }
            }))
        } else {
            None
        });

        let exact_addrs: Vec<SocketAddr> = compatible
            .iter()
            .map(|c| normalize_socket_addr(c.addr))
            .collect();
        let reflexive_watch_ips: Vec<IpAddr> = compatible
            .iter()
            .filter(|c| !matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            .map(|c| normalize_socket_addr(c.addr).ip())
            .collect();
        let expected_peer_tag = ticket
            .cert_fingerprint
            .as_deref()
            .and_then(endpoint_tag_from_fingerprint);

        // Stagger lower-priority candidates slightly (Happy Eyeballs style) so LAN / VirtualOverlay
        // wins cleanly when both LAN/Tailscale and STUN reflexive addresses are reachable.
        let mut attempts = FuturesUnordered::new();
        for (idx, cand) in compatible.into_iter().enumerate() {
            let ep = self.endpoint.clone();
            let client_id = self.identity.clone();
            let expected_fp = ticket.cert_fingerprint.clone();
            let head_start = Duration::from_millis((idx as u64) * 35);

            attempts.push(futures::future::Either::Left(async move {
                if !head_start.is_zero() {
                    tokio::time::sleep(head_start).await;
                }
                let path_profile = if matches!(cand.kind, CandidateKind::VirtualOverlay { .. }) {
                    TransportPathProfile::VirtualOverlay
                } else {
                    TransportPathProfile::DirectPhysical
                };
                let observed_fp = Arc::new(Mutex::new(None));
                let client_cfg = build_quinn_client_config_for_profile(
                    expected_fp,
                    observed_fp.clone(),
                    Some(&client_id),
                    path_profile,
                )?;
                let connecting = ep
                    .connect_with(client_cfg, cand.addr, ZEROTWO_SNI)
                    .with_context(|| format!("connect_with({}) failed", cand.addr))?;
                let conn = tokio::time::timeout(timeout, connecting)
                    .await
                    .with_context(|| format!("QUIC handshake to {} timed out", cand.addr))?
                    .with_context(|| format!("QUIC handshake to {} failed", cand.addr))?;
                let fp = observed_fp.lock().clone().unwrap_or_default();
                Ok::<(Connection, CandidateAddr, String), anyhow::Error>((conn, cand, fp))
            }));
        }

        // Dynamic Incoming-Probe Reflexive Lock-On (`ZTP1` / `ZTPA`):
        // Whenever an inbound `ZTP1` probe (from a peer behind a random-allocation Symmetric NAT
        // hitting our UPnP/Cone port!) or `ZTPA` punch-ack (from a Birthday-Attack pinhole hit!)
        // reveals a live translated `(src_ip, actual_translated_src_port)` not in `exact_addrs`,
        // immediately spawn a QUIC mTLS handshake straight to that live translated endpoint!
        if expected_peer_tag.is_some() || !reflexive_watch_ips.is_empty() {
            let sock = self.socket.clone();
            let ep = self.endpoint.clone();
            let client_id = self.identity.clone();
            let expected_fp = ticket.cert_fingerprint.clone();
            let watch_window = timeout.min(Duration::from_millis(3600));
            let overall_deadline = tokio::time::Instant::now() + timeout;
            let min_obs_ms = dial_started_ms.saturating_sub(3_000);

            attempts.push(futures::future::Either::Right(async move {
                const MAX_DYNAMIC_DIALS: usize = 6;
                let watch_deadline = tokio::time::Instant::now() + watch_window;
                let mut exclude = exact_addrs;
                let mut dyn_dials = FuturesUnordered::new();
                let mut dialed_count = 0usize;
                let mut watch_done = false;
                let mut last_err: Option<anyhow::Error> = None;

                loop {
                    let now = tokio::time::Instant::now();
                    let rem_watch = watch_deadline.saturating_duration_since(now);
                    if rem_watch.is_zero() || dialed_count >= MAX_DYNAMIC_DIALS {
                        watch_done = true;
                    }

                    if watch_done && dyn_dials.is_empty() {
                        return Err(last_err.unwrap_or_else(|| {
                            anyhow!("no dynamic reflexive peer observed within window")
                        }));
                    }

                    tokio::select! {
                        Some(res) = dyn_dials.next(), if !dyn_dials.is_empty() => {
                            match res {
                                Ok(ok) => return Ok(ok),
                                Err(e) => last_err = Some(e),
                            }
                        }
                        maybe_obs = sock.wait_for_observed_reflexive_peer(
                            expected_peer_tag,
                            &reflexive_watch_ips,
                            &exclude,
                            min_obs_ms,
                            rem_watch,
                        ), if !watch_done => {
                            let Some(obs) = maybe_obs else {
                                watch_done = true;
                                continue;
                            };
                            exclude.push(obs.addr);
                            dialed_count += 1;

                            let ep_c = ep.clone();
                            let id_c = client_id.clone();
                            let fp_c = expected_fp.clone();
                            let discovered = obs.addr;
                            let dial_budget = overall_deadline
                                .saturating_duration_since(tokio::time::Instant::now())
                                .max(Duration::from_millis(250));
                            dyn_dials.push(async move {
                                let observed_fp = Arc::new(Mutex::new(None));
                                let client_cfg = build_quinn_client_config_for_profile(
                                    fp_c,
                                    observed_fp.clone(),
                                    Some(&id_c),
                                    TransportPathProfile::DirectPhysical,
                                )?;
                                let connecting = ep_c
                                    .connect_with(client_cfg, discovered, ZEROTWO_SNI)
                                    .with_context(|| format!("connect_with(reflexive {discovered}) failed"))?;
                                let conn = tokio::time::timeout(dial_budget, connecting)
                                    .await
                                    .with_context(|| format!("QUIC handshake to reflexive {discovered} timed out"))?
                                    .with_context(|| format!("QUIC handshake to reflexive {discovered} failed"))?;
                                let fp = observed_fp.lock().clone().unwrap_or_default();
                                let cand = CandidateAddr {
                                    addr: discovered,
                                    kind: CandidateKind::StunReflexive {
                                        symmetric_nat_hint: true,
                                    },
                                    interface_name: Some("ztp-reflexive".to_string()),
                                };
                                Ok::<(Connection, CandidateAddr, String), anyhow::Error>((conn, cand, fp))
                            });
                        }
                    }
                }
            }));
        }

        let mut errors = Vec::new();
        let mut winner = None;
        while let Some(res) = attempts.next().await {
            match res {
                Ok(ok) => {
                    winner = Some(ok);
                    break;
                }
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        bg_punch.abort_now();

        let (connection, winning_candidate, peer_fp) = winner.ok_or_else(|| {
            anyhow!(
                "all P2P candidate paths failed:\n - {}",
                errors.join("\n - ")
            )
        })?;

        let mut session = ZeroTwoClientSession {
            _endpoint: self.endpoint.clone(),
            _port_mapper: self.port_mapper(),
            connection,
            winning_candidate,
            peer_cert_fingerprint: peer_fp,
            device_name: ticket.device_name.clone(),
            initial_system_info: None,
        };

        let auth_resp = session
            .rpc(RpcRequest::Authenticate {
                pairing_token: ticket.pairing_token.clone(),
                client_name: client_name.to_string(),
            })
            .await
            .context("Authenticate RPC transport failure")?;

        match auth_resp {
            RpcResponse::AuthOk { system } => {
                session.device_name = system.hostname.clone();
                session.initial_system_info = Some(system);
                Ok(session)
            }
            RpcResponse::Error { code, message } => {
                session.close("auth_failed");
                Err(anyhow!("authentication rejected [{code}]: {message}"))
            }
            other => {
                session.close("unexpected_auth_response");
                Err(anyhow!("unexpected Authenticate response: {other:?}"))
            }
        }
    }
}

/// Active authenticated P2P QUIC client session supporting concurrent Bi-Stream RPCs
/// and low-latency QUIC Datagrams (60fps desktop media chunks & fast human pointer updates).
#[derive(Clone)]
pub struct ZeroTwoClientSession {
    _endpoint: Endpoint,
    _port_mapper: Option<Arc<PortMapHandle>>,
    connection: Connection,
    winning_candidate: CandidateAddr,
    peer_cert_fingerprint: String,
    device_name: String,
    initial_system_info: Option<SystemInfo>,
}

impl ZeroTwoClientSession {
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn remote_addr(&self) -> SocketAddr {
        normalize_socket_addr(self.connection.remote_address())
    }

    pub fn winning_candidate(&self) -> &CandidateAddr {
        &self.winning_candidate
    }

    pub fn peer_cert_fingerprint(&self) -> &str {
        &self.peer_cert_fingerprint
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn initial_system_info(&self) -> Option<&SystemInfo> {
        self.initial_system_info.as_ref()
    }

    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    /// Measure a fresh 1-RTT network sample via lightweight `RpcRequest::Ping`, taking the minimum
    /// of the unskewed `Ping` round-trip and `quinn`'s smoothed RTT so `Authenticate` host CPU work
    /// (TCC / screen enumeration) does not artificially inflate path RTT decisions.
    pub async fn sample_clean_rtt(&self) -> Duration {
        let t0 = tokio::time::Instant::now();
        let ping_ok = tokio::time::timeout(
            Duration::from_millis(800),
            self.rpc(RpcRequest::Ping {
                client_time_ms: now_unix_ms(),
            }),
        )
        .await;
        match ping_ok {
            Ok(Ok(RpcResponse::Pong { .. })) => t0.elapsed().min(self.connection.rtt()),
            _ => self.connection.rtt(),
        }
    }

    /// Returns `true` if this session is routed over an external Virtual Overlay network
    /// (Tailscale, ZeroTier, EasyTier, WireGuard, or a remote TUN interface reported in `AuthOk`).
    pub fn is_external_virtual_overlay(&self) -> bool {
        if matches!(
            self.winning_candidate.kind,
            CandidateKind::VirtualOverlay { .. }
        ) {
            return true;
        }
        let remote_ip = self.remote_addr().ip();
        self.initial_system_info.as_ref().is_some_and(|sys| {
            sys.virtual_ips
                .iter()
                .any(|v| normalize_socket_addr(v.addr).ip() == remote_ip)
        })
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Returns `true` when the remote Controlled Host explicitly closed the session
    /// (e.g. user quit ApusDesk, stopped `zerotwo-daemon`, or disabled "允许控制本机").
    pub fn is_peer_host_shutdown(&self) -> bool {
        match self.connection.close_reason() {
            Some(quinn::ConnectionError::ApplicationClosed(ref close)) => {
                close.error_code == zerotwo_proto::QUIC_CLOSE_CODE_HOST_SHUTDOWN.into()
                    || close.reason.as_ref() == zerotwo_proto::QUIC_CLOSE_REASON_HOST_SHUTDOWN
                    || close.reason.as_ref() == b"hosted_agent_shutdown"
                    || close.reason.as_ref() == b"daemon_shutdown"
            }
            _ => false,
        }
    }

    /// Returns `true` when the remote peer sent a QUIC `APPLICATION_CLOSE` frame (as opposed to
    /// local teardown, transport timeout, or stateless reset).
    pub fn is_peer_application_closed(&self) -> bool {
        matches!(
            self.connection.close_reason(),
            Some(quinn::ConnectionError::ApplicationClosed(_))
        )
    }

    /// Execute a single request/response RPC on its own dedicated reliable QUIC bidirectional stream
    /// (zero head-of-line blocking across concurrent MCP & GUI calls).
    pub async fn rpc(&self, req: RpcRequest) -> Result<RpcResponse> {
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .context("failed opening QUIC bidirectional stream")?;
        // Prioritize interactive control/input/PLI RPC streams ahead of background video uni-streams (`-1`).
        let _ = send.set_priority(10);
        write_frame(&mut send, &req)
            .await
            .context("failed writing RPC request frame")?;
        send.finish().context("failed finishing QUIC send stream")?;
        let resp: RpcResponse = read_frame(&mut recv)
            .await
            .context("failed reading RPC response frame")?;
        Ok(resp)
    }

    /// Send an unreliable ultra-low-latency mouse movement over a QUIC Datagram.
    pub fn send_fast_pointer(&self, ptr: FastPointerDatagram) -> Result<()> {
        self.connection
            .send_datagram(ptr.encode())
            .context("failed sending QUIC pointer datagram")
    }

    /// Receive the next incoming QUIC Datagram (e.g. chunked live desktop media frame).
    pub async fn read_datagram(&self) -> Result<Bytes> {
        self.connection
            .read_datagram()
            .await
            .context("QUIC datagram stream closed")
    }

    /// Accept the next incoming QUIC Unidirectional Stream (used for zero-drop 60fps `ZTM2` media frames).
    pub async fn accept_uni_stream(&self) -> Result<quinn::RecvStream> {
        self.connection
            .accept_uni()
            .await
            .context("QUIC unidirectional stream closed")
    }

    pub fn close(&self, reason: &str) {
        self.connection.close(0u32.into(), reason.as_bytes());
    }
}

/// Resolve the effective MQTT signaling broker for an `ad1_...` ticket:
/// - Prefers the host's broker synced inside `ticket.rendezvous_broker` (upgrading any legacy
///   poisoned `broker-cn.emqx.io` address automatically).
/// - If the controller's local `fallback_broker` targets the exact same `(host, port)` AND carries
///   `user:pass@` credentials (for private authenticated corporate MQTT servers), preserves those
///   local credentials since shareable tickets intentionally strip credentials.
pub fn resolve_effective_ticket_broker(
    ticket: &ConnectionTicket,
    fallback_broker: Option<&str>,
) -> Option<String> {
    let clean_fallback = fallback_broker
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_mqtt_broker_endpoint);

    if let Some(tb_raw) = ticket
        .rendezvous_broker
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let clean_ticket_broker = sanitize_mqtt_broker_endpoint(tb_raw);
        if let (Some(fb), Ok(tb_parsed)) = (
            clean_fallback.as_deref(),
            parse_mqtt_broker_endpoint(&clean_ticket_broker, true),
        ) && let Ok(fb_parsed) = parse_mqtt_broker_endpoint(fb, true)
            && fb_parsed.credentials.is_some()
            && fb_parsed.host.eq_ignore_ascii_case(&tb_parsed.host)
            && fb_parsed.port == tb_parsed.port
        {
            return Some(fb.to_string());
        }
        return Some(clean_ticket_broker);
    }

    clean_fallback
}

/// Returns `true` for candidates that can accept unsolicited inbound QUIC handshakes at `t = 0ms`
/// without prior bidirectional UDP hole-punching (`LAN`, `VirtualOverlay`, `PublicIpv6`, and
/// verified static `UPnP/NAT-PMP/PCP` router port mappings).
fn is_immediate_unpunched_candidate(c: &CandidateAddr) -> bool {
    match c.kind {
        CandidateKind::Lan
        | CandidateKind::VirtualOverlay { .. }
        | CandidateKind::PublicIpv6 => true,
        CandidateKind::StunReflexive {
            symmetric_nat_hint: false,
        } => matches!(
            c.interface_name.as_deref(),
            Some("pcp-v2" | "nat-pmp" | "upnp-igd2" | "upnp-igd1" | "upnp-ppp1")
        ),
        CandidateKind::StunReflexive {
            symmetric_nat_hint: true,
        } => false,
    }
}
