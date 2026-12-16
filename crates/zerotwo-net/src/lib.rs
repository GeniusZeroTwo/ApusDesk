//! `zerotwo-net`: Multiplexed UDP hole punching, Virtual Overlay IP discovery, RFC 5389 STUN,
//! X25519 serverless signaling, and `quinn` QUIC TLS 1.3 transport.

pub mod endpoint;
pub mod lan_discovery;
pub mod overlay;
pub mod portmap;
pub mod punch_socket;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod qos;
pub mod rendezvous;
pub mod stun;
pub mod tls;
pub mod virtual_net;

pub use endpoint::{
    ZeroTwoClientSession, ZeroTwoEndpoint, is_immediate_unpunched_candidate,
    resolve_effective_ticket_broker, resolve_effective_ticket_namespace,
};
pub use lan_discovery::{
    LAN_DISCOVERY_MULTICAST_V4, LanAdvertiseConfig, LanDiscoveryResponder, discover_lan_peers,
};
pub use overlay::{
    LEGACY_BUILTIN_RELAY_REMOVED_MSG, classify_direct_addr, classify_interface_ip,
    discover_local_candidates, has_local_routable_ipv6, is_legacy_builtin_relay_ipv4,
    is_local_virtual_overlay_ip,
};
pub use portmap::{
    ActivePortMapping, DEFAULT_PORTMAP_LEASE_SECS, DEFAULT_PORTMAP_RENEW_INTERVAL,
    NAT_PMP_PCP_PORT, PhysicalLanIface, PortMapHandle, PortMapProtocol, PortMapStatus,
    acquire_best_lan_port_mapping, clear_portmap_negative_cache, derive_candidate_gateways,
    discover_physical_lan_interfaces, is_globally_routable_public_ipv4,
    is_lan_portmap_recently_unavailable, map_upnp_igd_from_location, probe_pcp_or_natpmp_gateway,
    release_port_mapping,
};
pub use punch_socket::{
    DEFAULT_BIRTHDAY_SPRAY_DURATION, DEFAULT_BIRTHDAY_SPRAY_PORTS, ObservedReflexivePeer,
    PunchingUdpSocket, ZTP_ACK_MAGIC, ZTP_PACKET_LEN, ZTP_PROBE_MAGIC,
    build_birthday_spray_targets, clear_stun_dns_cache, encode_ztp_packet,
    endpoint_tag_from_fingerprint, expand_punch_targets_with_port_prediction,
    normalize_socket_addr,
};
pub use rendezvous::{
    DEFAULT_SIGNAL_ENDPOINT, InMemoryRendezvousBroker, RendezvousTransport, connect_signaling,
    connect_signaling_for_room, derive_mesh_namespace_id, prewarm_signal_tls,
    prewarm_signaling_room, probe_signal_rtt_ms, public_signal_address, validate_signal_endpoint,
};
pub use stun::{
    DEFAULT_PUBLIC_STUN_SERVERS, STUN_STRIDE_TAG_PREFIX, StunProbeReport, parse_stun_stride_tag,
};
pub use tls::{NodeIdentity, TransportPathProfile, constant_time_eq_hex, sha256_hex};
pub use virtual_net::{
    PersistedMeshSettings, VirtualMeshConfig, legacy_zerotwo_mesh_settings_path,
    load_mesh_settings_from, load_persisted_mesh_settings, mesh_settings_path,
    save_mesh_settings_to, save_persisted_mesh_settings,
};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use super::*;
    use crate::stun::{encode_binding_response, is_stun_packet};

    #[tokio::test]
    async fn live_punch_socket_multiplexes_stun_and_udp_hole_punching_with_quic() {
        // 1. Spin up a local RFC 5389 STUN responder
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let simulated_public: SocketAddr = "198.51.100.77:59020".parse().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, peer)) = stun_sock.recv_from(&mut buf).await {
                assert!(is_stun_packet(&buf[..n]));
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let resp = encode_binding_response(tx_id, simulated_public);
                let _ = stun_sock.send_to(&resp, peer).await;
            }
        });

        // 2. Bind two full ZeroTwoEndpoints (quinn::Endpoint already actively polling both sockets!)
        let ep_a = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let ep_b = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();

        // 3. Prove STUN works transparently through PunchingUdpSocket while quinn owns the socket
        let reflexive = ep_a
            .punch_socket()
            .probe_single_stun(stun_addr, Duration::from_secs(2))
            .await
            .expect("STUN response intercepted cleanly");
        assert_eq!(reflexive, simulated_public);

        // 4. Prove ZT02PING -> ZT02PONG UDP hole punching works between ep_a and ep_b while quinn owns both sockets!
        let addr_b = ep_b.local_addr().unwrap();
        ep_a.punch_socket()
            .send_hole_punch_burst(&[addr_b], 2, Duration::from_millis(10))
            .await;
        let punched = ep_a
            .punch_socket()
            .wait_for_punch(&[addr_b], Duration::from_secs(2))
            .await
            .expect("received ZT02PONG from ep_b");
        assert_eq!(punched, addr_b);
        assert!(
            ep_b.punch_socket()
                .has_punched_peer(ep_a.local_addr().unwrap())
        );
    }

    #[tokio::test]
    async fn legacy_100_126_direct_dial_fails_fast_and_tickets_skip_legacy_relay_and_bypass_offline_wss()
     {
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, OverlayProvider, PermissionLevel, RpcRequest,
            RpcResponse, SystemInfo, read_frame, write_frame,
        };

        // 1. Direct dial to removed v0.6 built-in `100.126.x.y` immediately fails fast with clear Chinese message
        let client_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let legacy_addr: SocketAddr = "100.126.44.11:50620".parse().unwrap();
        let t0 = std::time::Instant::now();
        let err = client_ep
            .connect_direct(legacy_addr, "tok", None, "Test-GUI", Duration::from_secs(5))
            .await
            .err()
            .expect("100.126.x.y direct dial must be rejected immediately");
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "100.126.x.y rejection must be instant without attempting WSS mount, took {:?}",
            t0.elapsed()
        );
        assert!(
            err.to_string()
                .contains("v0.7.0 已移除内置 100.126.x.y 公共中转"),
            "unexpected error message: {err:#}"
        );

        // 2. Spin up a real local QUIC responder.
        let server_id = NodeIdentity::generate().unwrap();
        let server_ep = ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), server_id)
            .expect("bind local server");
        let server_addr = server_ep.local_addr().unwrap();

        let server_ep_accept = server_ep.clone();
        let accept_task = tokio::spawn(async move {
            let incoming = server_ep_accept.accept().await.expect("incoming QUIC");
            let conn = incoming.await.expect("server QUIC mTLS handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept auth bi-stream");
            let req: RpcRequest = read_frame(&mut recv).await.expect("read Authenticate");
            assert!(matches!(req, RpcRequest::Authenticate { .. }));
            write_frame(
                &mut send,
                &RpcResponse::AuthOk {
                    system: SystemInfo {
                        hostname: "lan-pure-p2p-host".into(),
                        os: "macos".into(),
                        arch: "aarch64".into(),
                        monitors: vec![],
                        virtual_ips: vec![],
                        permission: PermissionLevel::FullAccess,
                        kill_switch_tripped: false,
                        kill_switch_reason: None,
                        screen_recording_granted: true,
                        accessibility_granted: true,
                    },
                    live_stream_started: false,
                },
            )
            .await
            .unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        });

        // Build an `ad1_...` ticket containing BOTH a legacy `100.126.x.y` candidate AND real local UDP!
        let mixed_ticket = server_ep.build_ticket(
            "lan-pure-p2p-host",
            "pure-p2p-tok",
            vec![
                CandidateAddr {
                    addr: "100.126.88.99:19020".parse().unwrap(),
                    kind: CandidateKind::VirtualOverlay {
                        provider: OverlayProvider::GenericTun,
                    },
                    interface_name: Some("zt-vnet0".into()),
                },
                CandidateAddr {
                    addr: server_addr,
                    kind: CandidateKind::Lan,
                    interface_name: Some("lo0".into()),
                },
            ],
        );

        // 3. Parallel ticket dial skips `100.126.x.y` AND succeeds immediately over direct UDP even
        //    though the signaling service is unavailable.
        let sess = client_ep
            .connect_ticket_parallel(
                &mixed_ticket,
                Some("legacy.example.com:1883"),
                false,
                "Pure-P2P-Test",
                Duration::from_secs(3),
            )
            .await
            .expect("ad1_ ticket must succeed directly over LAN/UDP when WSS broker is offline");
        assert_eq!(sess.remote_addr(), server_addr);
        assert_eq!(sess.device_name(), "lan-pure-p2p-host");
        sess.close("done");
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn connect_ticket_parallel_fast_fails_auth_and_dead_wss_and_closes_losing_race_branch() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, PermissionLevel, RpcRequest, RpcResponse, SystemInfo,
            read_frame, write_frame,
        };

        let server_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .expect("bind server");
        let server_addr = server_ep.local_addr().unwrap();
        let client_ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap())
            .expect("bind client");

        // 2. Spawn live server tracking active open QUIC connections + rejecting wrong token
        let open_conns = Arc::new(AtomicUsize::new(0));
        let open_conns_srv = open_conns.clone();
        let srv_ep_clone = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            while let Some(inc) = srv_ep_clone.accept().await {
                let oc = open_conns_srv.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    oc.fetch_add(1, Ordering::AcqRel);
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                            break;
                        };
                        match req {
                            RpcRequest::Authenticate { pairing_token, .. } => {
                                let resp = if pairing_token == "good-tok" {
                                    RpcResponse::AuthOk {
                                        system: SystemInfo {
                                            hostname: "race-host".into(),
                                            os: std::env::consts::OS.into(),
                                            arch: std::env::consts::ARCH.into(),
                                            monitors: vec![],
                                            virtual_ips: vec![],
                                            permission: PermissionLevel::FullAccess,
                                            kill_switch_tripped: false,
                                            kill_switch_reason: None,
                                            screen_recording_granted: true,
                                            accessibility_granted: true,
                                        },
                                        live_stream_started: false,
                                    }
                                } else {
                                    RpcResponse::Error {
                                        code: "AUTH_FAILED".into(),
                                        message: "invalid pairing token".into(),
                                    }
                                };
                                let _ = write_frame(&mut send, &resp).await;
                                let _ = send.finish();
                            }
                            _ => break,
                        }
                    }
                    let _ = conn.closed().await;
                    oc.fetch_sub(1, Ordering::AcqRel);
                });
            }
        });

        // 2a. Wrong pairing token MUST fail fast on Branch 1 instead of waiting on a blackhole broker!
        let bad_ticket = server_ep.build_ticket(
            "race-host",
            "wrong-tok",
            vec![CandidateAddr {
                addr: server_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );
        // No host subscribes to this broker: offers are accepted but never answered.
        let stall_broker = Arc::new(InMemoryRendezvousBroker::new());

        let t_auth = std::time::Instant::now();
        let auth_err = client_ep
            .connect_ticket_parallel_with_transport(
                &bad_ticket,
                stall_broker,
                false,
                "Race-Test",
                Duration::from_secs(5),
            )
            .await
            .err()
            .expect("wrong token must fail");
        assert!(
            auth_err.to_string().contains("authentication rejected"),
            "expected auth rejection error, got: {auth_err:#}"
        );
        assert!(
            t_auth.elapsed() < Duration::from_secs(1),
            "auth rejection must fail fast without waiting for stalled WSS broker, took {:?}",
            t_auth.elapsed()
        );

        // 2b. Simultaneous Direct + InMemoryRendezvous race: winner succeeds AND any losing branch
        //     QUIC connection closes cleanly so only 1 active session remains on the server!
        let broker = Arc::new(InMemoryRendezvousBroker::new());
        let rv_responder = server_ep
            .spawn_rendezvous_responder(broker.clone(), "race-host".into(), false)
            .await
            .expect("spawn rv responder");

        let good_ticket = server_ep.build_ticket(
            "race-host",
            "good-tok",
            vec![CandidateAddr {
                addr: server_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );
        let sess = client_ep
            .connect_ticket_parallel_with_transport(
                &good_ticket,
                broker,
                false,
                "Race-Test",
                Duration::from_secs(3),
            )
            .await
            .expect("concurrent direct + rendezvous race must succeed");
        assert_eq!(sess.device_name(), "race-host");

        // Wait briefly for any cancelled losing branch's QUIC CONNECTION_CLOSE to reach the server
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            open_conns.load(Ordering::Acquire),
            1,
            "losing parallel race branch must close cleanly so only 1 active QUIC connection remains on server"
        );

        sess.close("done");
        rv_responder.abort();
        server_ep.quinn_endpoint().close(0u32.into(), b"test_done");
        srv_task.abort();
    }

    #[tokio::test]
    async fn sequential_cgnat_port_prediction_expands_stun_window_and_locks_shifted_port() {
        use zerotwo_proto::{CandidateAddr, CandidateKind, OverlayProvider};

        let cands = vec![
            CandidateAddr {
                addr: "192.168.1.20:19020".parse().unwrap(),
                kind: CandidateKind::Lan,
                interface_name: None,
            },
            CandidateAddr {
                addr: "100.126.254.126:19020".parse().unwrap(),
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::GenericTun,
                },
                interface_name: None,
            },
            CandidateAddr {
                addr: "223.116.224.218:37900".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: true,
                },
                interface_name: None,
            },
        ];

        let expanded = expand_punch_targets_with_port_prediction(&cands);
        // Legacy removed `100.126.*` addresses must be excluded from raw UDP OOB hole-punching
        assert!(
            !expanded
                .iter()
                .any(|a| is_legacy_builtin_relay_ipv4(a.ip()))
        );
        // Exact LAN + exact STUN ports come first, followed by `+1..=+36` and `-6..-1`
        assert_eq!(expanded[0], "192.168.1.20:19020".parse().unwrap());
        assert_eq!(expanded[1], "223.116.224.218:37900".parse().unwrap());
        assert!(expanded.contains(&"223.116.224.218:37908".parse().unwrap()));
        assert!(expanded.contains(&"223.116.224.218:37936".parse().unwrap()));
        assert!(expanded.contains(&"223.116.224.218:37894".parse().unwrap()));

        // Simulate a peer behind a Sequential CGNAT whose STUN port was `:19999`, while its real
        // outbound port toward us is `ep_b.local_addr()` (shifted port on `127.0.0.1`)!
        let ep_a = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let ep_b = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let real_shifted_b = ep_b.local_addr().unwrap();
        let stale_stun_b: SocketAddr =
            format!("127.0.0.1:{}", real_shifted_b.port().wrapping_add(5))
                .parse()
                .unwrap();

        ep_b.punch_socket()
            .send_hole_punch_burst(&[ep_a.local_addr().unwrap()], 1, Duration::ZERO)
            .await;

        let locked = ep_a
            .punch_socket()
            .wait_for_shifted_punched_ip(
                &[real_shifted_b.ip()],
                &[stale_stun_b],
                Duration::from_secs(1),
            )
            .await
            .expect("detected shifted CGNAT port from incoming ZT02PING");
        assert_eq!(locked, real_shifted_b);
    }

    #[tokio::test]
    async fn client_only_endpoint_blocks_reverse_quic_bidi_streams_and_reverse_dials() {
        let server_id = NodeIdentity::generate().unwrap();
        let server_fp = server_id.fingerprint_hex.clone();
        let server_ep =
            ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), server_id).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let (rev_bi_res_tx, rev_bi_res_rx) = tokio::sync::oneshot::channel();
        let srv_ep_clone = server_ep.clone();
        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep_clone.accept().await.unwrap();
            let srv_conn = incoming.await.unwrap();
            // Remote host tries to open a reverse bidirectional RPC stream back to Controller:
            // RFC 9000 `max_concurrent_bidi_streams = 0` MUST block it!
            let rev_bi = tokio::time::timeout(Duration::from_millis(90), srv_conn.open_bi()).await;
            // Meanwhile unidirectional server->client media streams (`ZTM2`) must still open!
            let uni_ok = srv_conn.open_uni().await.is_ok();
            let _ = rev_bi_res_tx.send((rev_bi.is_err(), uni_ok));
        });

        let client_ep =
            ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap()).unwrap();
        let client_port = client_ep.bound_port().unwrap();
        let client_cfg = crate::tls::build_quinn_client_config_with_identity(
            Some(server_fp),
            std::sync::Arc::new(parking_lot::Mutex::new(None)),
            Some(client_ep.identity()),
        )
        .unwrap();
        let client_conn = client_ep
            .quinn_endpoint()
            .connect_with(client_cfg, server_addr, crate::tls::ZEROTWO_SNI)
            .unwrap()
            .await
            .expect("outbound client handshake succeeds");

        let (reverse_bidi_blocked, media_uni_allowed) = rev_bi_res_rx.await.unwrap();
        assert!(
            reverse_bidi_blocked,
            "compromised remote host must not be granted reverse bidirectional streams"
        );
        assert!(
            media_uni_allowed,
            "server->client unidirectional ZTM2 media streams remain functional"
        );

        // Remote server also attempts to reverse-dial the controller's client-only UDP port:
        let rev_cfg = crate::tls::build_quinn_client_config_with_identity(
            None,
            std::sync::Arc::new(parking_lot::Mutex::new(None)),
            Some(server_ep.identity()),
        )
        .unwrap();
        let rev_target: SocketAddr = format!("127.0.0.1:{client_port}").parse().unwrap();
        let rev_dial = tokio::time::timeout(
            Duration::from_millis(160),
            server_ep
                .quinn_endpoint()
                .connect_with(rev_cfg, rev_target, crate::tls::ZEROTWO_SNI)
                .unwrap(),
        )
        .await;
        assert!(
            rev_dial.is_err() || rev_dial.unwrap().is_err(),
            "bind_client_only endpoint must reject inbound reverse QUIC handshakes"
        );

        client_conn.close(0u32.into(), b"done");
        accept_task.abort();
    }

    #[tokio::test]
    async fn stun_cache_serves_instant_reflexive_hits_and_expires_cleanly() {
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let simulated_public: SocketAddr = "198.51.100.123:45120".parse().unwrap();

        // Responder serves ONLY ONE STUN request and then exits!
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, peer)) = stun_sock.recv_from(&mut buf).await {
                assert!(is_stun_packet(&buf[..n]));
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let resp = encode_binding_response(tx_id, simulated_public);
                let _ = stun_sock.send_to(&resp, peer).await;
            }
        });

        let ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let server_str = stun_addr.to_string();
        let servers = [server_str.as_str()];

        // 1. Cold probe populates cache
        let r1 = ep
            .punch_socket()
            .probe_stun_servers_cached(
                &servers,
                Duration::from_millis(400),
                Duration::from_secs(30),
            )
            .await;
        assert_eq!(r1.primary_addr, Some(simulated_public));

        // 2. Warm cached probe returns immediately (<5ms) even though the responder is already gone!
        let t0 = tokio::time::Instant::now();
        let r2 = ep
            .punch_socket()
            .probe_stun_servers_cached(
                &servers,
                Duration::from_millis(400),
                Duration::from_secs(30),
            )
            .await;
        assert!(t0.elapsed() < Duration::from_millis(20));
        assert_eq!(r2.primary_addr, Some(simulated_public));

        // 3. Expired TTL (`Duration::ZERO`) re-probes and gracefully returns empty when server is gone
        let r3 = ep
            .punch_socket()
            .probe_stun_servers_cached(&servers, Duration::from_millis(60), Duration::ZERO)
            .await;
        assert!(r3.reflexive_addrs.is_empty());
    }

    #[tokio::test]
    async fn multi_stun_stride_profiling_birthday_spray_and_ztp1_ztpa_symmetric_to_cone_quic_lock_on()
     {
        use std::net::Ipv4Addr;
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, ConnectionTicket, RpcRequest, RpcResponse, now_unix_ms,
            read_frame, write_frame,
        };

        // -----------------------------------------------------------------------
        // 1. Multi-STUN Cone vs Sequential Symmetric classification + fast 2-of-3 completion
        // -----------------------------------------------------------------------
        let stun_1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap(); // never replies!
        let s1_str = stun_1.local_addr().unwrap().to_string();
        let s2_str = stun_2.local_addr().unwrap().to_string();
        let s3_str = stun_blackhole.local_addr().unwrap().to_string();

        // First round: Cone NAT (both STUN servers observe exact same mapped port `:41000`)
        // Second round: Sequential Symmetric NAT (STUN 1 observes `:42010`, STUN 2 observes `:42014` -> delta = +4)
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for port in [41000u16, 42010u16] {
                if let Ok((n, peer)) = stun_1.recv_from(&mut buf).await {
                    assert!(is_stun_packet(&buf[..n]));
                    let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                    let mapped = SocketAddr::from(([203, 0, 113, 55], port));
                    let _ = stun_1
                        .send_to(&encode_binding_response(tx_id, mapped), peer)
                        .await;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for port in [41000u16, 42014u16] {
                if let Ok((n, peer)) = stun_2.recv_from(&mut buf).await {
                    assert!(is_stun_packet(&buf[..n]));
                    let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                    let mapped = SocketAddr::from(([203, 0, 113, 55], port));
                    let _ = stun_2
                        .send_to(&encode_binding_response(tx_id, mapped), peer)
                        .await;
                }
            }
        });

        let probe_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let stun_list = [s1_str.as_str(), s2_str.as_str(), s3_str.as_str()];

        let t0 = tokio::time::Instant::now();
        let cone_rep = probe_ep
            .punch_socket()
            .probe_stun_servers(&stun_list, Duration::from_millis(750))
            .await;
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "must finish immediately once fastest 2 STUN servers reply without waiting 750ms for blackholed 3rd server"
        );
        assert!(!cone_rep.symmetric_nat_hint);
        assert_eq!(cone_rep.port_delta, None);
        assert_eq!(cone_rep.reflexive_addrs.len(), 1);

        // Attach a verified public NAT-PMP mapping matching STUN IP `203.0.113.55:19020` and verify
        // `gather_candidates` advertises it with `symmetric_nat_hint: false` EVEN when STUN is symmetric!
        probe_ep.attach_port_mapper(Some(PortMapHandle::from_mapping(ActivePortMapping {
            protocol: PortMapProtocol::NatPmp,
            local_ip: Ipv4Addr::new(192, 168, 1, 50),
            internal_port: probe_ep.bound_port().unwrap(),
            external_ip: Ipv4Addr::new(203, 0, 113, 55),
            external_port: 19020,
            lease_seconds: 3600,
            gateway_addr: "127.0.0.1:9".parse().unwrap(),
            release_meta: crate::portmap::PortMapReleaseMeta::NatPmp,
        })));

        let (gathered_cands, sym_rep) = probe_ep
            .gather_candidates(true, Some(&stun_list))
            .await
            .unwrap();
        assert!(sym_rep.symmetric_nat_hint);
        assert_eq!(sym_rep.port_delta, Some(4));

        // Verified NAT-PMP port forward MUST be advertised as `symmetric_nat_hint: false`!
        assert!(gathered_cands.iter().any(|c| {
            c.addr == "203.0.113.55:19020".parse::<SocketAddr>().unwrap()
                && c.kind
                    == CandidateKind::StunReflexive {
                        symmetric_nat_hint: false,
                    }
        }));

        // Stride prediction + dense `[port - 16 ..= port + 80]` expansion + Birthday-Attack port spray
        let sym_only: Vec<CandidateAddr> = gathered_cands
            .iter()
            .filter(|c| {
                matches!(
                    c.kind,
                    CandidateKind::StunReflexive {
                        symmetric_nat_hint: true
                    }
                )
            })
            .cloned()
            .collect();
        let stride_expanded = expand_punch_targets_with_port_prediction(&sym_only);
        assert!(stride_expanded.contains(&"203.0.113.55:42018".parse().unwrap())); // +1 * 4 stride
        assert!(stride_expanded.contains(&"203.0.113.55:42038".parse().unwrap())); // +7 * 4 stride
        assert!(stride_expanded.contains(&"203.0.113.55:42090".parse().unwrap())); // +80 forward dense
        assert!(stride_expanded.contains(&"203.0.113.55:41994".parse().unwrap())); // -16 backward dense

        let birthday_spray =
            build_birthday_spray_targets(&sym_only, false, DEFAULT_BIRTHDAY_SPRAY_PORTS);
        assert_eq!(birthday_spray.len(), DEFAULT_BIRTHDAY_SPRAY_PORTS);
        assert!(birthday_spray.iter().all(|a| a.port() >= 1024));

        // -----------------------------------------------------------------------
        // 2. E2E QUIC mTLS Connection over Dynamic Random-Port Symmetric-to-Cone `ZTP1`/`ZTPA` Lock-On
        // -----------------------------------------------------------------------
        // Agent (`agent_ep`) sits behind a simulated Random-Port Symmetric NAT:
        // - Its real live translated socket is `agent_ep.local_addr()` (random OS ephemeral port).
        // - The Ticket given to `ctrl_ep` ONLY lists dead/unreachable stale STUN ports (`127.0.0.1:65011`
        //   and `127.0.0.1:65019`, which are >1000 ports away from `agent_real_addr` and have nothing listening!).
        let agent_id = NodeIdentity::generate().unwrap();
        let agent_fp = agent_id.fingerprint_hex.clone();
        let agent_ep =
            ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), agent_id).unwrap();
        let agent_real_addr = agent_ep.local_addr().unwrap();

        // Spawn minimal QUIC RPC responder on `agent_ep` answering `Authenticate` and `Ping`
        let agent_ep_srv = agent_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = agent_ep_srv.accept().await.expect("incoming QUIC");
            let conn = incoming.await.expect("QUIC mTLS handshake");
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                    break;
                };
                let resp = match req {
                    RpcRequest::Authenticate { pairing_token, .. }
                        if pairing_token == "sym-tok-99" =>
                    {
                        RpcResponse::AuthOk {
                            system: zerotwo_proto::SystemInfo {
                                hostname: "symmetric-nat-agent".into(),
                                os: "macos".into(),
                                arch: "aarch64".into(),
                                monitors: vec![],
                                virtual_ips: vec![],
                                permission: zerotwo_proto::PermissionLevel::FullAccess,
                                kill_switch_tripped: false,
                                kill_switch_reason: None,
                                screen_recording_granted: true,
                                accessibility_granted: true,
                            },
                            live_stream_started: false,
                        }
                    }
                    RpcRequest::Ping { client_time_ms } => RpcResponse::Pong {
                        client_time_ms,
                        agent_time_ms: now_unix_ms(),
                    },
                    _ => break,
                };
                write_frame(&mut send, &resp).await.unwrap();
                send.finish().unwrap();
            }
        });

        let ctrl_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let ctrl_cone_addr = ctrl_ep.local_addr().unwrap();

        // Construct dead stale STUN ports guaranteed NOT to equal `agent_real_addr.port()`
        let stale_p1 = if agent_real_addr.port() < 30_000 {
            61_111
        } else {
            11_111
        };
        let stale_p2 = stale_p1 + 17;
        let stale_ticket = ConnectionTicket {
            version: 1,
            device_name: "symmetric-nat-agent".into(),
            cert_fingerprint: Some(agent_fp.clone()),
            pairing_token: "sym-tok-99".into(),
            x25519_pubkey: None,
            rendezvous_room: None,
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates: vec![
                CandidateAddr {
                    addr: SocketAddr::from(([127, 0, 0, 1], stale_p1)),
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: true,
                    },
                    interface_name: None,
                },
                CandidateAddr {
                    addr: SocketAddr::from(([127, 0, 0, 1], stale_p2)),
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: true,
                    },
                    interface_name: None,
                },
            ],
            issued_at_unix_ms: now_unix_ms(),
        };

        // 45ms after Controller begins dialing, Agent's Symmetric NAT punches a 20-byte `ZTP1` probe
        // from its completely random live translated port `agent_real_addr` to `ctrl_cone_addr`!
        let agent_punch_sock = agent_ep.punch_socket().clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(45)).await;
            agent_punch_sock
                .send_ztp_probe(ctrl_cone_addr)
                .await
                .expect("send ZTP1 probe from random translated Symmetric NAT port");
        });

        let session = ctrl_ep
            .connect_ticket(&stale_ticket, "cone-controller", Duration::from_millis(1800))
            .await
            .expect("Controller dynamically locks onto incoming ZTP1 random Symmetric NAT port and completes QUIC mTLS!");

        assert_eq!(session.remote_addr(), agent_real_addr);
        assert_eq!(session.device_name(), "symmetric-nat-agent");
        assert_eq!(
            session.winning_candidate().interface_name.as_deref(),
            Some("ztp-reflexive")
        );

        // Verify Agent ALSO received the automatic `ZTPA` punch-ack back from Controller!
        let agent_obs = agent_ep.punch_socket().observed_reflexive_peers_snapshot();
        assert!(
            agent_obs
                .iter()
                .any(|o| o.addr == ctrl_cone_addr && o.is_ack),
            "Controller PunchingUdpSocket must immediately reply ZTPA back to Agent's translated port: got {agent_obs:?}"
        );

        // Verify steady-state QUIC Bi-Stream RPC works cleanly over the dynamically locked connection
        let pong = session
            .rpc(RpcRequest::Ping {
                client_time_ms: 12345,
            })
            .await
            .expect("Ping RPC over ZTP-locked QUIC connection");
        assert!(matches!(
            pong,
            RpcResponse::Pong {
                client_time_ms: 12345,
                ..
            }
        ));

        session.close("test_done");
        srv_task.abort();
        probe_ep.shutdown_port_mapping().await;
    }

    #[tokio::test]
    async fn split_tunnel_stun_self_hairpin_filter_and_ztpa_birthday_collision_quic_lock_on() {
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, ConnectionTicket, RpcRequest, RpcResponse, now_unix_ms,
            read_frame, write_frame,
        };

        // 1. Split-tunnel Multi-STUN resilience:
        //    - STUN 1 (domestic, 0ms) returns `203.0.113.55:44010`
        //    - STUN 2 (proxy outlier, 5ms) returns `198.51.100.250:59999`
        //    - STUN 3 (domestic, 55ms — past the 25ms drain!) returns `203.0.113.55:44018`
        //    `probe_stun_servers` MUST wait for 2 matching-IP observations (`203.0.113.55`) rather
        //    than exiting prematurely on the 1-vs-1 split, recovering BOTH majority IP and stride `+8`!
        let stun_dom1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_dom2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let d1_str = stun_dom1.local_addr().unwrap().to_string();
        let px_str = stun_proxy.local_addr().unwrap().to_string();
        let d2_str = stun_dom2.local_addr().unwrap().to_string();

        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = stun_dom1.recv_from(&mut buf).await {
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun_dom1
                    .send_to(
                        &encode_binding_response(tx_id, "203.0.113.55:44010".parse().unwrap()),
                        peer,
                    )
                    .await;
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = stun_proxy.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun_proxy
                    .send_to(
                        &encode_binding_response(tx_id, "198.51.100.250:59999".parse().unwrap()),
                        peer,
                    )
                    .await;
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = stun_dom2.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(55)).await;
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun_dom2
                    .send_to(
                        &encode_binding_response(tx_id, "203.0.113.55:44018".parse().unwrap()),
                        peer,
                    )
                    .await;
            }
        });

        let ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let rep = ep
            .punch_socket()
            .probe_stun_servers(
                &[d1_str.as_str(), px_str.as_str(), d2_str.as_str()],
                Duration::from_millis(600),
            )
            .await;
        assert!(rep.symmetric_nat_hint);
        assert_eq!(rep.port_delta, Some(8));
        assert_eq!(
            rep.primary_addr,
            Some("203.0.113.55:44018".parse().unwrap())
        );

        // 2. Birthday-Attack bias center prefers STUN outbound allocation port (`:51200`) over static
        //    UPnP port (`:19020`) on the same public IPv4, and successive calls sample distinct sets!
        let mixed_cands = vec![
            CandidateAddr {
                addr: "203.0.113.55:19020".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: Some("upnp-igd2".into()),
            },
            CandidateAddr {
                addr: "203.0.113.55:51200".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: true,
                },
                interface_name: Some("stun:delta=4".into()),
            },
        ];
        let spray_r1 =
            build_birthday_spray_targets(&mixed_cands, true, DEFAULT_BIRTHDAY_SPRAY_PORTS);
        let spray_r2 =
            build_birthday_spray_targets(&mixed_cands, true, DEFAULT_BIRTHDAY_SPRAY_PORTS);
        assert_ne!(
            spray_r1, spray_r2,
            "successive spray rounds must probe fresh random ports"
        );
        let around_stun_base = spray_r1
            .iter()
            .filter(|a| (50_688..=52_224).contains(&a.port()))
            .count();
        assert!(
            around_stun_base >= 70,
            "45% bias quota must center around STUN port 51200 rather than UPnP port 19020 (got {around_stun_base})"
        );

        // 3. Self-hairpinned `ZTP1` probe (`sender_tag == my_tag`) must be ignored without self-record!
        let self_addr = ep.local_addr().unwrap();
        ep.punch_socket().send_ztp_probe(self_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            ep.punch_socket()
                .observed_reflexive_peers_snapshot()
                .is_empty(),
            "self-hairpinned ZTP1 probes must never be recorded as remote reflexive peers"
        );

        // 4. Birthday-Collision `ZTPA`-only lock-on: when Server punched first (dropped by Client's NAT)
        //    and Client's second punch hits Server's open pinhole, Server replies `ZTPA` (`ZTP_ACK_MAGIC`)
        //    from its random Symmetric port -> Client wakes on `ZTPA` and completes 1-RTT QUIC mTLS!
        let srv_id = NodeIdentity::generate().unwrap();
        let srv_fp = srv_id.fingerprint_hex.clone();
        let srv_ep = ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), srv_id).unwrap();
        let srv_real_addr = srv_ep.local_addr().unwrap();

        let srv_ep_clone = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep_clone.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                    break;
                };
                if let RpcRequest::Authenticate { .. } = req {
                    let resp = RpcResponse::AuthOk {
                        system: zerotwo_proto::SystemInfo {
                            hostname: "birthday-ztpa-agent".into(),
                            os: "macos".into(),
                            arch: "aarch64".into(),
                            monitors: vec![],
                            virtual_ips: vec![],
                            permission: zerotwo_proto::PermissionLevel::FullAccess,
                            kill_switch_tripped: false,
                            kill_switch_reason: None,
                            screen_recording_granted: true,
                            accessibility_granted: true,
                        },
                        live_stream_started: false,
                    };
                    write_frame(&mut send, &resp).await.unwrap();
                    send.finish().unwrap();
                }
            }
        });

        let stale_port = if srv_real_addr.port() < 30_000 {
            60_222
        } else {
            12_222
        };
        let ticket = ConnectionTicket {
            version: 1,
            device_name: "birthday-ztpa-agent".into(),
            cert_fingerprint: Some(srv_fp),
            pairing_token: "ztpa-tok".into(),
            x25519_pubkey: None,
            rendezvous_room: None,
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates: vec![CandidateAddr {
                addr: SocketAddr::from(([127, 0, 0, 1], stale_port)),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: true,
                },
                interface_name: None,
            }],
            issued_at_unix_ms: now_unix_ms(),
        };

        let srv_sock = srv_ep.punch_socket().clone();
        let srv_tag = srv_sock.endpoint_tag();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let ztpa = encode_ztp_packet(ZTP_ACK_MAGIC, srv_tag, [7u8; 8]);
            srv_sock.send_oob(&ztpa, self_addr).await.unwrap();
        });

        let sess = ep
            .connect_ticket(&ticket, "ztpa-client", Duration::from_millis(1800))
            .await
            .expect("ZTPA punch-ack from Birthday-Attack collision dynamically locks QUIC mTLS!");
        assert_eq!(sess.remote_addr(), srv_real_addr);
        assert_eq!(sess.device_name(), "birthday-ztpa-agent");

        sess.close("done");
        srv_task.abort();
    }

    #[tokio::test]
    async fn rendezvous_retransmits_dial_offer_and_recovers_after_first_drop() {
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::mpsc;
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, PermissionLevel, RpcRequest, RpcResponse, SystemInfo,
            read_frame, write_frame,
        };

        struct DropFirstOfferTransport {
            inner: InMemoryRendezvousBroker,
            offer_attempts: AtomicUsize,
        }

        impl RendezvousTransport for DropFirstOfferTransport {
            fn subscribe<'a>(
                &'a self,
                topic: &'a str,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<mpsc::Receiver<Vec<u8>>>> + Send + 'a>>
            {
                self.inner.subscribe(topic)
            }

            fn publish<'a>(
                &'a self,
                topic: &'a str,
                payload: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
                if topic.ends_with("/offer") {
                    let attempt = self.offer_attempts.fetch_add(1, Ordering::AcqRel);
                    if attempt == 0 {
                        // Simulate a transient WSS broker drop or host mid-reconnect on the 1st offer!
                        return Box::pin(async { Ok(()) });
                    }
                }
                self.inner.publish(topic, payload)
            }
        }

        let server_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .expect("bind server");
        let server_addr = server_ep.local_addr().unwrap();
        let client_ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap())
            .expect("bind client");

        let srv_ep_clone = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            if let Some(inc) = srv_ep_clone.accept().await {
                let conn = inc.await.unwrap();
                if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let req: RpcRequest = read_frame(&mut recv).await.unwrap();
                    if matches!(req, RpcRequest::Authenticate { pairing_token, .. } if pairing_token == "retry-tok")
                    {
                        let resp = RpcResponse::AuthOk {
                            system: SystemInfo {
                                hostname: "retry-host".into(),
                                os: std::env::consts::OS.into(),
                                arch: std::env::consts::ARCH.into(),
                                monitors: vec![],
                                virtual_ips: vec![],
                                permission: PermissionLevel::FullAccess,
                                kill_switch_tripped: false,
                                kill_switch_reason: None,
                                screen_recording_granted: true,
                                accessibility_granted: true,
                            },
                            live_stream_started: false,
                        };
                        let _ = write_frame(&mut send, &resp).await;
                        let _ = send.finish();
                    }
                }
                let _ = conn.closed().await;
            }
        });

        let flaky = Arc::new(DropFirstOfferTransport {
            inner: InMemoryRendezvousBroker::new(),
            offer_attempts: AtomicUsize::new(0),
        });
        let rv_responder = server_ep
            .spawn_rendezvous_responder(flaky.clone(), "retry-host".into(), false)
            .await
            .expect("spawn responder");

        let ticket = server_ep.build_ticket(
            "retry-host",
            "retry-tok",
            vec![CandidateAddr {
                addr: server_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );
        let sess = client_ep
            .connect_via_rendezvous(
                &ticket,
                flaky.as_ref(),
                false,
                "Retry-Test",
                Duration::from_secs(6),
            )
            .await
            .expect("second DialOffer retransmit must recover after first offer is dropped");

        assert_eq!(sess.device_name(), "retry-host");
        assert!(
            flaky.offer_attempts.load(Ordering::Acquire) >= 2,
            "expected at least 2 DialOffer publishes when 1st offer was dropped"
        );

        sess.close("done");
        rv_responder.abort();
        server_ep.quinn_endpoint().close(0u32.into(), b"done");
        srv_task.abort();
    }

    #[tokio::test]
    async fn smart_dual_stack_ipv6_races_when_routable_and_skips_dead_v6_on_ipv4_only_host() {
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, ConnectionTicket, PermissionLevel, RpcRequest,
            RpcResponse, SystemInfo, read_frame, write_frame,
        };

        let client_ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap())
            .expect("bind dual-stack client");

        // 1. Verify smart local-IPv6 route gating on mixed IPv4 + global IPv6 tickets:
        let mixed_ticket = ConnectionTicket {
            version: 1,
            device_name: "mixed-host".into(),
            cert_fingerprint: None,
            pairing_token: "tok".into(),
            x25519_pubkey: None,
            rendezvous_room: None,
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates: vec![
                CandidateAddr {
                    addr: "[2409:8c85:7c00:706::79a]:19020".parse().unwrap(),
                    kind: CandidateKind::PublicIpv6,
                    interface_name: Some("eth0".into()),
                },
                CandidateAddr {
                    addr: "127.0.0.1:1".parse().unwrap(),
                    kind: CandidateKind::Lan,
                    interface_name: Some("lo0".into()),
                },
            ],
            issued_at_unix_ms: zerotwo_proto::now_unix_ms(),
        };

        let has_v6_route =
            client_ep.punch_socket().is_dual_stack_ipv6() && has_local_routable_ipv6();
        let err = client_ep
            .connect_ticket(&mixed_ticket, "DualStack-Check", Duration::from_millis(250))
            .await
            .err()
            .expect("unreachable candidates must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("127.0.0.1:1"),
            "expected IPv4 attempt in error, got: {msg}"
        );
        if has_v6_route {
            assert!(
                msg.contains("2409:8c85:7c00:706::79a"),
                "dual-stack host with routable IPv6 must race PublicIpv6 in parallel, got: {msg}"
            );
        } else {
            assert!(
                !msg.contains("2409:8c85:7c00:706::79a"),
                "IPv4-only host without routable IPv6 must skip unreachable global IPv6, got: {msg}"
            );
        }

        // 2. When IPv6 loopback is available, verify mixed dead-IPv4 + live-IPv6 `[::1]` ticket
        //    connects cleanly over IPv6 QUIC!
        if client_ep.punch_socket().is_dual_stack_ipv6()
            && let Ok(v6_srv) = ZeroTwoEndpoint::bind_addr(
                "[::1]:0".parse().unwrap(),
                NodeIdentity::generate().unwrap(),
            )
        {
            let v6_addr = v6_srv.local_addr().unwrap();
            let srv_clone = v6_srv.clone();
            let srv_task = tokio::spawn(async move {
                if let Some(inc) = srv_clone.accept().await
                    && let Ok(conn) = inc.await
                    && let Ok((mut send, mut recv)) = conn.accept_bi().await
                {
                    let Ok(_req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                        return;
                    };
                    let resp = RpcResponse::AuthOk {
                        system: SystemInfo {
                            hostname: "ipv6-direct-host".into(),
                            os: std::env::consts::OS.into(),
                            arch: std::env::consts::ARCH.into(),
                            monitors: vec![],
                            virtual_ips: vec![],
                            permission: PermissionLevel::FullAccess,
                            kill_switch_tripped: false,
                            kill_switch_reason: None,
                            screen_recording_granted: true,
                            accessibility_granted: true,
                        },
                        live_stream_started: false,
                    };
                    let _ = write_frame(&mut send, &resp).await;
                    let _ = send.finish();
                    let _ = conn.closed().await;
                }
            });

            let live_v6_ticket = v6_srv.build_synced_ticket(
                "ipv6-direct-host",
                "v6-tok",
                vec![
                    CandidateAddr {
                        addr: "127.0.0.1:1".parse().unwrap(),
                        kind: CandidateKind::StunReflexive {
                            symmetric_nat_hint: true,
                        },
                        interface_name: None,
                    },
                    CandidateAddr {
                        addr: v6_addr,
                        kind: CandidateKind::PublicIpv6,
                        interface_name: Some("lo0".into()),
                    },
                ],
            );
            let sess = client_ep
                .connect_ticket(&live_v6_ticket, "IPv6-Client", Duration::from_secs(3))
                .await
                .expect("live IPv6 PublicIpv6 candidate must win when IPv4 fails");
            assert_eq!(sess.device_name(), "ipv6-direct-host");
            sess.close("done");
            v6_srv.quinn_endpoint().close(0u32.into(), b"done");
            srv_task.abort();
        }
    }

    #[tokio::test]
    async fn synced_ticket_auto_syncs_broker_and_namespace_across_mismatched_endpoints() {
        use crate::endpoint::resolve_effective_ticket_broker;
        use std::sync::Arc;
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, ConnectionTicket, PermissionLevel, RpcRequest,
            RpcResponse, SystemInfo, read_frame, write_frame,
        };

        let server_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .expect("bind server");
        let server_addr = server_ep.local_addr().unwrap();

        let private = format!("wss://{}@signal.example.org", "a".repeat(64));
        server_ep.set_virtual_mesh_config(VirtualMeshConfig::new(&private, "secret-room-02"));

        let synced_ticket = server_ep.build_synced_ticket(
            "synced-win-host",
            "sync-tok",
            vec![CandidateAddr {
                addr: server_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );
        let encoded = synced_ticket.encode().unwrap();
        // Verify neither broker password nor plaintext mesh_key ever appears in the ticket!
        let raw_json = String::from_utf8(
            serde_json::to_vec(&ConnectionTicket::decode(&encoded).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(!raw_json.contains(&"a".repeat(64)));
        assert!(!raw_json.contains("secret-room-02"));
        assert_eq!(
            synced_ticket.rendezvous_broker.as_deref(),
            Some("wss://signal.example.org")
        );
        assert!(synced_ticket.rendezvous_ns.is_some());

        assert_eq!(
            resolve_effective_ticket_broker(&synced_ticket, Some(DEFAULT_SIGNAL_ENDPOINT)),
            None
        );
        assert_eq!(
            resolve_effective_ticket_broker(&synced_ticket, Some(&private)),
            Some(private)
        );

        let srv_ep_clone = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            while let Some(inc) = srv_ep_clone.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                            return;
                        };
                        if matches!(req, RpcRequest::Authenticate { .. }) {
                            let resp = RpcResponse::AuthOk {
                                system: SystemInfo {
                                    hostname: "synced-win-host".into(),
                                    os: std::env::consts::OS.into(),
                                    arch: std::env::consts::ARCH.into(),
                                    monitors: vec![],
                                    virtual_ips: vec![],
                                    permission: PermissionLevel::FullAccess,
                                    kill_switch_tripped: false,
                                    kill_switch_reason: None,
                                    screen_recording_granted: true,
                                    accessibility_granted: true,
                                },
                                live_stream_started: false,
                            };
                            let _ = write_frame(&mut send, &resp).await;
                            let _ = send.finish();
                        }
                    }
                    let _ = conn.closed().await;
                });
            }
        });

        let broker = Arc::new(InMemoryRendezvousBroker::new());
        let rv_responder = server_ep
            .spawn_rendezvous_responder(broker.clone(), "synced-win-host".into(), false)
            .await
            .expect("spawn responder");

        // Case 1: Controller has EMPTY `mesh_key` (`""`), Host has `"secret-room-02"` ->
        // pasting `synced_ticket` MUST auto-sync namespace and succeed!
        let ctrl_empty = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap())
            .expect("bind ctrl");
        ctrl_empty.set_virtual_mesh_config(VirtualMeshConfig::new(DEFAULT_SIGNAL_ENDPOINT, ""));
        let sess1 = ctrl_empty
            .connect_via_rendezvous(
                &synced_ticket,
                broker.as_ref(),
                false,
                "AutoSync-Ctrl-1",
                Duration::from_secs(3),
            )
            .await
            .expect("synced ticket must auto-align controller empty mesh_key to host room");
        assert_eq!(sess1.device_name(), "synced-win-host");
        sess1.close("done1");

        // Case 2: Host has EMPTY `mesh_key` (`""`), Controller has leftover `"stale-key"` ->
        // pasting Host's `synced_ticket` MUST override Controller's stale key with `None` and succeed!
        rv_responder.abort();
        server_ep.set_virtual_mesh_config(VirtualMeshConfig::new(DEFAULT_SIGNAL_ENDPOINT, ""));
        let rv_responder2 = server_ep
            .spawn_rendezvous_responder(broker.clone(), "synced-win-host".into(), false)
            .await
            .expect("spawn responder 2");
        let default_host_ticket = server_ep.build_synced_ticket(
            "synced-win-host",
            "sync-tok",
            vec![CandidateAddr {
                addr: server_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );
        let ctrl_stale = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap())
            .expect("bind ctrl 2");
        ctrl_stale.set_virtual_mesh_config(VirtualMeshConfig::new(
            DEFAULT_SIGNAL_ENDPOINT,
            "stale-leftover-key",
        ));
        let sess2 = ctrl_stale
            .connect_via_rendezvous(
                &default_host_ticket,
                broker.as_ref(),
                false,
                "AutoSync-Ctrl-2",
                Duration::from_secs(3),
            )
            .await
            .expect("synced ticket with empty host key must override controller stale mesh_key");
        assert_eq!(sess2.device_name(), "synced-win-host");
        sess2.close("done2");

        rv_responder2.abort();
        server_ep.quinn_endpoint().close(0u32.into(), b"done");
        srv_task.abort();
    }

    #[tokio::test]
    async fn parallel_ticket_dial_does_not_poison_conntrack_with_premature_stun_packets_on_attempt_1()
     {
        use parking_lot::Mutex;
        use std::collections::HashSet;
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::mpsc;
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, EncryptedRendezvousEnvelope, PermissionLevel,
            RendezvousMessage, RpcRequest, RpcResponse, SystemInfo, read_frame, write_frame,
        };

        // Simulated Linux/OpenWrt `nf_conntrack` WAN NAT gateway in front of `server_ep`:
        // - If an unsolicited inbound UDP packet arrives from `ctrl_addr` BEFORE `server_ep`
        //   has sent an outbound punch packet (or received `DialOffer`), that 4-tuple is marked
        //   POISONED (`UNREPLIED` collision) and permanently dropped on Attempt 1!
        // - Once `DialOffer` triggers `server_ep`'s outbound response (`host_opened`), clean
        //   bidirectional QUIC traffic flows between `ctrl_addr` and `server_addr`.
        let server_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .expect("bind server");
        let server_real_addr = server_ep.local_addr().unwrap();

        let nat_wan_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let nat_wan_addr = nat_wan_sock.local_addr().unwrap();
        let host_opened = Arc::new(AtomicBool::new(false));
        let poisoned_clients: Arc<Mutex<HashSet<SocketAddr>>> =
            Arc::new(Mutex::new(HashSet::new()));

        let nat_sock_rx = nat_wan_sock.clone();
        let host_opened_rx = host_opened.clone();
        let poisoned_rx = poisoned_clients.clone();
        let nat_proxy_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut active_client: Option<SocketAddr> = None;
            while let Ok((n, src)) = nat_sock_rx.recv_from(&mut buf).await {
                if src == server_real_addr {
                    if let Some(c_addr) = active_client {
                        let _ = nat_sock_rx.send_to(&buf[..n], c_addr).await;
                    }
                } else {
                    if !host_opened_rx.load(Ordering::Acquire) {
                        // Premature inbound UDP packet hit WAN NAT before host punched out!
                        poisoned_rx.lock().insert(src);
                        continue;
                    }
                    if poisoned_rx.lock().contains(&src) {
                        // Conntrack 4-tuple was stolen/poisoned by premature Branch-1 packet!
                        continue;
                    }
                    active_client = Some(src);
                    let _ = nat_sock_rx.send_to(&buf[..n], server_real_addr).await;
                }
            }
        });

        // Custom signaling transport that delays `DialOffer` by 60ms (realistic WAN WSS RTT),
        // flips `host_opened = true` when the host publishes `DialAnswer`, and rewrites the
        // host's advertised candidate in `DialAnswer` to `nat_wan_addr` (`StunReflexive`).
        struct DelayedNatSignaling {
            inner: InMemoryRendezvousBroker,
            host_opened: Arc<AtomicBool>,
        }

        impl RendezvousTransport for DelayedNatSignaling {
            fn subscribe<'a>(
                &'a self,
                topic: &'a str,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<mpsc::Receiver<Vec<u8>>>> + Send + 'a>>
            {
                self.inner.subscribe(topic)
            }

            fn publish<'a>(
                &'a self,
                topic: &'a str,
                payload: Vec<u8>,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
                let inner = self.inner.clone();
                let is_offer = topic.ends_with("/offer");
                let is_answer = topic.contains("/answer/");
                let opened = self.host_opened.clone();
                let t = topic.to_string();
                Box::pin(async move {
                    if is_offer {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    } else if is_answer {
                        opened.store(true, Ordering::Release);
                    }
                    inner.publish(&t, payload).await
                })
            }
        }

        let srv_ep_clone = server_ep.clone();
        let srv_task = tokio::spawn(async move {
            if let Some(inc) = srv_ep_clone.accept().await
                && let Ok(conn) = inc.await
                && let Ok((mut send, mut recv)) = conn.accept_bi().await
            {
                let req: RpcRequest = read_frame(&mut recv).await.unwrap();
                if matches!(req, RpcRequest::Authenticate { .. }) {
                    let resp = RpcResponse::AuthOk {
                        system: SystemInfo {
                            hostname: "first-try-win-host".into(),
                            os: std::env::consts::OS.into(),
                            arch: std::env::consts::ARCH.into(),
                            monitors: vec![],
                            virtual_ips: vec![],
                            permission: PermissionLevel::FullAccess,
                            kill_switch_tripped: false,
                            kill_switch_reason: None,
                            screen_recording_granted: true,
                            accessibility_granted: true,
                        },
                        live_stream_started: false,
                    };
                    let _ = write_frame(&mut send, &resp).await;
                    let _ = send.finish();
                }
                let _ = conn.closed().await;
            }
        });

        let signaling = Arc::new(DelayedNatSignaling {
            inner: InMemoryRendezvousBroker::new(),
            host_opened: host_opened.clone(),
        });

        // Custom responder returning `nat_wan_addr` as `StunReflexive` in `DialAnswer`
        let offer_topic = crate::rendezvous::offer_topic(&server_ep.identity().rendezvous_room);
        let mut offer_rx = signaling.subscribe(&offer_topic).await.unwrap();
        let sig_for_resp = signaling.clone();
        let srv_id = server_ep.identity().clone();
        let resp_task = tokio::spawn(async move {
            while let Some(raw) = offer_rx.recv().await {
                let env: EncryptedRendezvousEnvelope = serde_json::from_slice(&raw).unwrap();
                let msg =
                    crate::rendezvous::decrypt_rendezvous_message(&srv_id.x25519_secret, &env)
                        .unwrap();
                if let RendezvousMessage::DialOffer {
                    session_nonce,
                    controller_ephemeral_pubkey,
                    ..
                } = msg
                {
                    let ans = RendezvousMessage::DialAnswer {
                        session_nonce: session_nonce.clone(),
                        device_name: "first-try-win-host".into(),
                        cert_fingerprint: srv_id.fingerprint_hex.clone(),
                        agent_candidates: vec![CandidateAddr {
                            addr: nat_wan_addr,
                            kind: CandidateKind::StunReflexive {
                                symmetric_nat_hint: false,
                            },
                            interface_name: None,
                        }],
                    };
                    let enc = crate::rendezvous::encrypt_rendezvous_message(
                        &controller_ephemeral_pubkey,
                        &ans,
                    )
                    .unwrap();
                    let ans_topic =
                        crate::rendezvous::answer_topic(&srv_id.rendezvous_room, &session_nonce);
                    sig_for_resp
                        .publish(&ans_topic, serde_json::to_vec(&enc).unwrap())
                        .await
                        .unwrap();
                }
            }
        });

        // Ticket contains unreachable remote LAN (`127.0.0.1:1`) + unmapped WAN `StunReflexive` (`nat_wan_addr`)
        let ticket = server_ep.build_synced_ticket(
            "first-try-win-host",
            "first-try-tok",
            vec![
                CandidateAddr {
                    addr: "127.0.0.1:1".parse().unwrap(),
                    kind: CandidateKind::Lan,
                    interface_name: Some("eth0".into()),
                },
                CandidateAddr {
                    addr: nat_wan_addr,
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: false,
                    },
                    interface_name: None,
                },
            ],
        );

        let client_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .expect("bind client");

        // MUST succeed on Attempt 1 without poisoning `poisoned_clients`!
        let sess = client_ep
            .connect_ticket_parallel_with_transport(
                &ticket,
                signaling,
                false,
                "First-Try-Controller",
                Duration::from_secs(3),
            )
            .await
            .expect("Attempt 1 must connect cleanly without premature STUN conntrack poisoning!");

        assert_eq!(sess.device_name(), "first-try-win-host");
        assert!(
            poisoned_clients.lock().is_empty(),
            "zero premature UDP packets may hit unmapped StunReflexive WAN port before DialOffer!"
        );

        sess.close("done");
        resp_task.abort();
        nat_proxy_task.abort();
        server_ep.quinn_endpoint().close(0u32.into(), b"done");
        srv_task.abort();
    }

    #[tokio::test]
    async fn pinned_peer_tls13_psk_resumption_and_safe_0rtt_authenticate_succeeds_and_isolates_peers()
     {
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, PermissionLevel, RpcRequest, RpcResponse, SystemInfo,
            now_unix_ms, read_frame, write_frame,
        };

        let spawn_0rtt_server = |name: &'static str, expected_tok: &'static str| {
            let server_ep = ZeroTwoEndpoint::bind_addr(
                "127.0.0.1:0".parse().unwrap(),
                NodeIdentity::generate().unwrap(),
            )
            .expect("bind server");
            let server_addr = server_ep.local_addr().unwrap();
            let srv_ep = server_ep.clone();
            let task = tokio::spawn(async move {
                while let Some(inc) = srv_ep.accept().await {
                    tokio::spawn(async move {
                        let Ok(connecting) = inc.accept() else {
                            return;
                        };
                        let conn = match connecting.into_0rtt() {
                            Ok((c, accepted)) => {
                                tokio::spawn(async move {
                                    let _ = accepted.await;
                                });
                                c
                            }
                            Err(c) => match c.await {
                                Ok(conn) => conn,
                                Err(_) => return,
                            },
                        };
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                                break;
                            };
                            let resp = match req {
                                RpcRequest::Authenticate { pairing_token, .. }
                                    if pairing_token == expected_tok =>
                                {
                                    RpcResponse::AuthOk {
                                        system: SystemInfo {
                                            hostname: name.into(),
                                            os: std::env::consts::OS.into(),
                                            arch: std::env::consts::ARCH.into(),
                                            monitors: vec![],
                                            virtual_ips: vec![],
                                            permission: PermissionLevel::FullAccess,
                                            kill_switch_tripped: false,
                                            kill_switch_reason: None,
                                            screen_recording_granted: true,
                                            accessibility_granted: true,
                                        },
                                        live_stream_started: false,
                                    }
                                }
                                RpcRequest::Authenticate { .. } => RpcResponse::Error {
                                    code: "auth_failed".into(),
                                    message: "invalid pairing token".into(),
                                },
                                RpcRequest::Ping { client_time_ms } => RpcResponse::Pong {
                                    client_time_ms,
                                    agent_time_ms: now_unix_ms(),
                                },
                                _ => break,
                            };
                            let _ = write_frame(&mut send, &resp).await;
                            let _ = send.finish();
                        }
                    });
                }
            });
            (server_ep, server_addr, task)
        };

        let (srv_a, addr_a, task_a) = spawn_0rtt_server("host-a", "tok-a");
        let (srv_b, addr_b, task_b) = spawn_0rtt_server("host-b", "tok-b");
        let ticket_a = srv_a.build_ticket(
            "host-a",
            "tok-a",
            vec![CandidateAddr {
                addr: addr_a,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );
        let ticket_b = srv_b.build_ticket(
            "host-b",
            "tok-b",
            vec![CandidateAddr {
                addr: addr_b,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".into()),
            }],
        );

        let shared_client_id = NodeIdentity::generate().unwrap();

        // 1. First connection to Host A: cold 1-RTT mTLS handshake -> server issues TLS 1.3 NewSessionTickets
        let c1 = ZeroTwoEndpoint::bind_client_only(0, shared_client_id.clone()).unwrap();
        let s1 = c1
            .connect_ticket(&ticket_a, "Client-1", Duration::from_secs(3))
            .await
            .expect("first 1-RTT connection to Host A");
        assert!(!s1.used_zero_rtt(), "cold first dial must be 1-RTT");
        assert_eq!(s1.peer_cert_fingerprint(), srv_a.identity().fingerprint_hex);
        // Allow post-handshake NewSessionTicket frames to arrive before closing
        tokio::time::sleep(Duration::from_millis(40)).await;
        s1.close("done_1");

        // 2. Second connection from a FRESH endpoint reusing `shared_client_id`:
        //    must resume Host A's TLS 1.3 PSK ticket and complete Authenticate in 0-RTT!
        let c2 = ZeroTwoEndpoint::bind_client_only(0, shared_client_id.clone()).unwrap();
        let s2 = c2
            .connect_ticket(&ticket_a, "Client-2", Duration::from_secs(3))
            .await
            .expect("resumed 0-RTT connection to Host A");
        assert!(
            s2.used_zero_rtt(),
            "repeat dial to pinned peer must use QUIC 0-RTT PSK resumption"
        );
        assert_eq!(s2.device_name(), "host-a");
        assert_eq!(s2.peer_cert_fingerprint(), srv_a.identity().fingerprint_hex);
        let pong = s2
            .rpc(RpcRequest::Ping { client_time_ms: 42 })
            .await
            .expect("Ping after 0-RTT Authenticate");
        assert!(matches!(
            pong,
            RpcResponse::Pong {
                client_time_ms: 42,
                ..
            }
        ));
        s2.close("done_2");

        // 3. Wrong pairing token over 0-RTT must still fast-fail with authentication rejected!
        let mut bad_ticket_a = ticket_a.clone();
        bad_ticket_a.pairing_token = "wrong-tok".into();
        let c3 = ZeroTwoEndpoint::bind_client_only(0, shared_client_id.clone()).unwrap();
        let bad_err = c3
            .connect_ticket(&bad_ticket_a, "Client-Bad", Duration::from_secs(3))
            .await
            .err()
            .expect("wrong token in 0-RTT must fail");
        assert!(bad_err.to_string().contains("authentication rejected"));

        // Replace the server's session store while keeping the exact certificate,
        // as on a host restart. The stale PSK must fall back on the same connection.
        srv_a
            .quinn_endpoint()
            .set_server_config(Some(srv_a.identity().build_quinn_server_config().unwrap()));
        let fallback = c3
            .connect_ticket(&ticket_a, "After-Restart", Duration::from_secs(3))
            .await
            .expect("rejected early data should retry Authenticate over 1-RTT");
        assert!(!fallback.used_zero_rtt());
        assert_eq!(
            fallback.peer_cert_fingerprint(),
            srv_a.identity().fingerprint_hex
        );
        fallback.close("done_fallback");

        let mut unpinned = ticket_a.clone();
        unpinned.cert_fingerprint = None;
        let tofu = c3
            .connect_ticket(&unpinned, "Unpinned", Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!tofu.used_zero_rtt());
        assert_eq!(
            tofu.peer_cert_fingerprint(),
            srv_a.identity().fingerprint_hex
        );
        tofu.close("done_tofu");

        // 4. Connecting SAME client identity to Host B (different cert_fingerprint, same SNI)
        //    must be cleanly isolated with zero cross-host session ticket collision!
        let c4 = ZeroTwoEndpoint::bind_client_only(0, shared_client_id).unwrap();
        let s4 = c4
            .connect_ticket(&ticket_b, "Client-B", Duration::from_secs(3))
            .await
            .expect("connection to distinct Host B must succeed cleanly");
        assert!(!s4.used_zero_rtt());
        assert_eq!(s4.device_name(), "host-b");
        assert_eq!(s4.peer_cert_fingerprint(), srv_b.identity().fingerprint_hex);
        s4.close("done_4");

        task_a.abort();
        task_b.abort();
        srv_a.quinn_endpoint().close(0u32.into(), b"done");
        srv_b.quinn_endpoint().close(0u32.into(), b"done");
    }
}
