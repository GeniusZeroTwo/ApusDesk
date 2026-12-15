//! Built-in device-authenticated WSS and optional self-hosted private WSS.
#![cfg_attr(test, allow(clippy::items_after_test_module))]
use super::{BoxFuture, DEFAULT_SIGNAL_ENDPOINT, RendezvousTransport, build_signal_tls};
use crate::{NodeIdentity, sha256_hex};
use anyhow::{Context, Result, bail, ensure};
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{
        Message, client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig,
    },
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const MAX_SIGNAL: usize = 65536;

// Userinfo is local configuration only. Build the actual request URL from
// a validated DNS name, without ever passing credentials to the URL parser.
pub(super) fn public_address(raw: &str) -> Result<String> {
    let authority = raw.trim().strip_prefix("wss://").context("需要 wss://")?;
    let host = match authority.split_once('@') {
        Some((token, host)) => {
            ensure!(valid_hex(token, 64), "节点密钥应为 64 位小写十六进制字符");
            host
        }
        None => authority,
    };
    let host = host.strip_suffix('/').unwrap_or(host);
    let host = host.strip_suffix(":443").unwrap_or(host);
    ensure!(
        host.len() <= 253
            && host.contains('.')
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        "请填写 wss://域名，使用 443 端口，不要附加路径或参数"
    );
    Ok(format!("wss://{}", host.to_ascii_lowercase()))
}

fn valid_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[derive(Clone)]
pub(super) struct Endpoint {
    url: String,
    token: Option<String>,
    signing_key: Option<Arc<Ed25519KeyPair>>,
}

impl Endpoint {
    pub(super) fn new(raw: &str) -> Result<Self> {
        let address = public_address(raw)?;
        if address == DEFAULT_SIGNAL_ENDPOINT {
            return Ok(Self {
                url: format!("{address}/v2/ws"),
                token: None,
                signing_key: None,
            });
        }
        let token = raw.trim()["wss://".len()..]
            .split_once('@')
            .map(|(s, _)| s)
            .filter(|s| valid_hex(s, 64))
            .context("请填写与 Worker 一致的 64 位小写十六进制 SIGNAL_TOKEN")?;
        Ok(Self {
            url: format!("{address}/v1/ws"),
            token: Some(token.into()),
            signing_key: None,
        })
    }

    async fn open(&self, room: &str, role: &str) -> Result<Socket> {
        let mut req = self.url.as_str().into_client_request()?;
        let digest = sha256_hex(room.as_bytes());
        if let Some(token) = &self.token {
            let mut auth = format!("Bearer {token}").parse::<HeaderValue>()?;
            auth.set_sensitive(true);
            req.headers_mut().insert("Authorization", auth);
        } else if let Some(key) = &self.signing_key {
            let public: String = key
                .public_key()
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            req.headers_mut().insert("X-Apus-Key", public.parse()?);
            if let Some(rest) = room.strip_prefix("zerotwo/rv/v1/ns/") {
                let (ns, _) = rest.split_once('/').context("invalid room")?;
                ensure!(valid_hex(ns, 16), "invalid namespace");
                req.headers_mut().insert("X-Apus-Namespace", ns.parse()?);
            }
        } else {
            bail!("missing WSS device identity");
        }
        req.headers_mut().insert("X-Apus-Room", digest.parse()?);
        req.headers_mut().insert("X-Apus-Role", role.parse()?);
        let config = WebSocketConfig::default()
            .max_frame_size(Some(MAX_SIGNAL))
            .max_message_size(Some(MAX_SIGNAL));
        let tls = Connector::Rustls(build_signal_tls()?);
        let (mut socket, _) = connect_async_tls_with_config(req, Some(config), true, Some(tls))
            .await
            .context("WSS 信令连接失败")?;
        if let Some(key) = &self.signing_key {
            let Some(Message::Text(challenge)) = socket.next().await.transpose()? else {
                bail!("WSS 节点未发送设备验证请求");
            };
            let prefix = format!("apusdesk-v2:{digest}:{role}:");
            ensure!(
                challenge
                    .strip_prefix(&prefix)
                    .is_some_and(|s| valid_hex(s, 64)),
                "无效的设备验证请求"
            );
            let proof = key.sign(challenge.as_bytes());
            socket
                .send(Message::binary(proof.as_ref().to_vec()))
                .await?;
            ensure!(
                socket.next().await.transpose()? == Some(Message::text("ready")),
                "WSS 设备验证失败"
            );
        }
        Ok(socket)
    }

    pub(super) async fn probe(mut self) -> Result<u64> {
        let identity = NodeIdentity::generate()?;
        if self.token.is_none() {
            self.signing_key = Some(identity.signal_key);
        }
        let room = format!("zerotwo/rv/v1/{}", identity.rendezvous_room);
        let mut socket = self.open(&room, "host").await?;
        let start = Instant::now();
        socket.send(Message::text("ping")).await?;
        ensure!(
            socket.next().await.transpose()? == Some(Message::text("pong")),
            "WSS 节点未正确响应"
        );
        let ms = start.elapsed().as_millis() as u64;
        let _ = socket.close(None).await;
        Ok(ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::resolve_effective_ticket_broker;
    use crate::rendezvous::{
        answer_topic, decrypt_rendezvous_message, encrypt_rendezvous_message, offer_topic,
    };
    use crate::{VirtualMeshConfig, ZeroTwoEndpoint, validate_signal_endpoint};
    use zerotwo_proto::{ConnectionTicket, RendezvousMessage};

    #[tokio::test]
    async fn wss_ticket_pins_origin_and_never_shares_credentials() -> Result<()> {
        let ep = ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse()?, NodeIdentity::generate()?)?;
        let key = "a".repeat(64);
        let local = format!("wss://{key}@Signal.example.com:443/");
        validate_signal_endpoint(&local)?;
        validate_signal_endpoint(DEFAULT_SIGNAL_ENDPOINT)?;
        ep.set_virtual_mesh_config(VirtualMeshConfig::new(&local, "private"));
        let mut ticket =
            ConnectionTicket::decode(&ep.build_synced_ticket("host", "pair", vec![]).encode()?)?;
        assert!(!serde_json::to_string(&ticket)?.contains(&key));
        assert_eq!(
            ticket.rendezvous_broker.as_deref(),
            Some("wss://signal.example.com")
        );
        assert_eq!(
            resolve_effective_ticket_broker(&ticket, Some(&local)),
            Some(local.clone())
        );
        assert_eq!(
            resolve_effective_ticket_broker(&ticket, Some(DEFAULT_SIGNAL_ENDPOINT)),
            None
        );
        for other in ["wss://other.example.com", DEFAULT_SIGNAL_ENDPOINT] {
            ticket.rendezvous_broker = Some(other.into());
            assert_eq!(resolve_effective_ticket_broker(&ticket, Some(&local)), None);
        }
        ticket.rendezvous_broker = Some("legacy.example.com:1883".into());
        assert_eq!(
            resolve_effective_ticket_broker(&ticket, Some(DEFAULT_SIGNAL_ENDPOINT)).as_deref(),
            Some(DEFAULT_SIGNAL_ENDPOINT)
        );
        assert!(resolve_effective_ticket_broker(&ticket, None).is_none());
        for input in [
            "ws://signal.example.com",
            "wss://signal.example.com",
            "wss://bad@signal.example.com",
        ] {
            assert!(validate_signal_endpoint(input).is_err());
        }
        assert!(validate_signal_endpoint(&format!("{local}secret")).is_err());
        assert!(validate_signal_endpoint(&format!("wss://{key}@one.example@two.example")).is_err());
        ticket.rendezvous_broker = Some("wss://signal.example.com".into());
        let mismatch_err = match ep
            .connect_ticket_parallel(
                &ticket,
                Some(DEFAULT_SIGNAL_ENDPOINT),
                false,
                "viewer",
                Duration::from_millis(200),
            )
            .await
        {
            Ok(_) => bail!("expected custom WSS mismatch error"),
            Err(e) => e,
        };
        assert!(
            format!("{mismatch_err:#}")
                .contains("连接码使用了自定义信令节点 wss://signal.example.com"),
            "unexpected error: {mismatch_err:#}"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires local ApusDesk-Signal with PUBLIC_SIGNAL_HOST:127.0.0.1 or APUSDESK_TEST_LIVE_SIGNAL=1"]
    async fn builtin_signed_signal_roundtrip() -> Result<()> {
        let local = std::env::var("APUSDESK_TEST_LIVE_SIGNAL").as_deref() != Ok("1");
        let service = |id: &NodeIdentity| -> Result<Signal> {
            let mut transport =
                Signal::new(DEFAULT_SIGNAL_ENDPOINT, id, Some(Duration::from_secs(8)))?;
            if local {
                transport.endpoint.url = "ws://127.0.0.1:8787/v2/ws".into();
            }
            Ok(transport)
        };
        let server = NodeIdentity::generate()?;
        let host = service(&server)?;
        let viewer = service(&NodeIdentity::generate()?)?;
        let room = &server.rendezvous_room;
        let ns = Some("aabbccdd11223344");
        let offer = super::super::offer_topic_with_namespace(room, ns);
        let nonce = "1212121212121212";
        let answer = super::super::answer_topic_with_namespace(room, nonce, ns);
        let mut offers = host.subscribe(&offer).await?;
        let mut replies = viewer.subscribe(&answer).await?;
        let envelope = encrypt_rendezvous_message(
            &server.x25519_pubkey,
            &RendezvousMessage::DialOffer {
                session_nonce: nonce.into(),
                controller_ephemeral_pubkey: NodeIdentity::generate()?.x25519_pubkey,
                controller_candidates: vec![],
            },
        )?;
        let bytes = serde_json::to_vec(&envelope)?;
        viewer.publish(&offer, bytes.clone()).await?;
        let received = timeout(Duration::from_secs(5), offers.recv())
            .await?
            .context("host closed")?;
        assert_eq!(received, bytes);
        host.publish(&answer, received).await?;
        assert_eq!(
            timeout(Duration::from_secs(5), replies.recv()).await?,
            Some(bytes)
        );
        if !local {
            use zerotwo_proto::{
                PermissionLevel, RpcRequest, RpcResponse, SystemInfo, read_frame, write_frame,
            };
            let rtt =
                crate::probe_signal_rtt_ms(DEFAULT_SIGNAL_ENDPOINT, Duration::from_secs(5)).await?;
            assert!(rtt < 5_000);

            let host_ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate()?)?;
            let host_transport =
                crate::connect_signaling(DEFAULT_SIGNAL_ENDPOINT, host_ep.identity(), None)?;
            let responder = host_ep
                .spawn_rendezvous_responder(host_transport, "LiveWssHost".into(), false)
                .await?;
            let accept_ep = host_ep.clone();
            let accept_task = tokio::spawn(async move {
                let incoming = accept_ep.accept().await.context("incoming QUIC")?;
                let conn = incoming.await?;
                let (mut send, mut recv) = conn.accept_bi().await?;
                let req: RpcRequest = read_frame(&mut recv).await?;
                ensure!(matches!(
                    req,
                    RpcRequest::Authenticate { ref pairing_token, .. } if pairing_token == "live-pair-tok"
                ));
                write_frame(
                    &mut send,
                    &RpcResponse::AuthOk {
                        system: SystemInfo {
                            hostname: "LiveWssHost".into(),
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
                    },
                )
                .await?;
                send.finish()?;
                tokio::time::sleep(Duration::from_millis(150)).await;
                anyhow::Ok(())
            });

            // Ticket has zero initial candidates: client MUST discover host via wss://apusdesk.alienware.eu.org.
            let ticket = host_ep.build_synced_ticket("LiveWssHost", "live-pair-tok", vec![]);
            let client_ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate()?)?;
            let sess = client_ep
                .connect_ticket_parallel(
                    &ticket,
                    Some(DEFAULT_SIGNAL_ENDPOINT),
                    false,
                    "LiveWssViewer",
                    Duration::from_secs(10),
                )
                .await?;
            assert_eq!(sess.device_name(), "LiveWssHost");
            sess.close("done");
            responder.abort();
            accept_task.await??;
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires local ApusDesk-Signal with the private test token"]
    async fn wrangler_encrypted_round_trip() -> Result<()> {
        let local = || Signal {
            endpoint: Endpoint {
                url: "ws://127.0.0.1:8787/v1/ws".into(),
                token: Some("0123456789abcdef".repeat(4)),
                signing_key: None,
            },
            budget: Duration::from_secs(4),
            outgoing: Mutex::new(None),
        };
        let mut invalid = local();
        invalid.endpoint.token = Some("b".repeat(64));
        let err = invalid.endpoint.probe().await.unwrap_err();
        assert!(err.root_cause().to_string().contains("401"));
        let host = local();
        timeout(Duration::from_secs(4), host.endpoint.clone().probe()).await??;
        let viewer = local();
        let other = local();
        let isolated = local();
        let server = NodeIdentity::generate()?;
        let client = NodeIdentity::generate()?;
        let room = &server.rendezvous_room;
        let nonce = "0123456789abcdef";
        let offer = offer_topic(room);
        let answer = answer_topic(room, nonce);
        let mut offers = host.subscribe(&offer).await?;
        let mut replies = viewer.subscribe(&answer).await?;
        let mut others = other
            .subscribe(&answer_topic(room, "0000000000000001"))
            .await?;
        let mut separate = isolated.subscribe(&offer_topic("other")).await?;
        let msg = RendezvousMessage::DialOffer {
            session_nonce: nonce.into(),
            controller_ephemeral_pubkey: client.x25519_pubkey,
            controller_candidates: vec![],
        };
        let wire = encrypt_rendezvous_message(&server.x25519_pubkey, &msg)?;
        viewer.publish(&offer, serde_json::to_vec(&wire)?).await?;
        let data = timeout(Duration::from_secs(3), offers.recv())
            .await?
            .unwrap();
        let received =
            decrypt_rendezvous_message(&server.x25519_secret, &serde_json::from_slice(&data)?)?;
        let RendezvousMessage::DialOffer {
            controller_ephemeral_pubkey,
            session_nonce,
            ..
        } = received
        else {
            bail!("expected offer")
        };
        let reply = RendezvousMessage::DialAnswer {
            session_nonce,
            device_name: "host".into(),
            cert_fingerprint: server.fingerprint_hex,
            agent_candidates: vec![],
        };
        let wire = encrypt_rendezvous_message(&controller_ephemeral_pubkey, &reply)?;
        host.publish(&answer, serde_json::to_vec(&wire)?).await?;
        let data = timeout(Duration::from_secs(3), replies.recv())
            .await?
            .unwrap();
        let received =
            decrypt_rendezvous_message(&client.x25519_secret, &serde_json::from_slice(&data)?)?;
        assert!(
            matches!(received, RendezvousMessage::DialAnswer { session_nonce, .. } if session_nonce == nonce)
        );
        assert!(
            timeout(Duration::from_millis(150), async {
                tokio::select! { _ = others.recv() => (), _ = separate.recv() => () }
            })
            .await
            .is_err()
        );
        Ok(())
    }
}

// Each responder or dial attempt owns one transport and subscribes to one
// offer or answer topic. Namespace and room are hashed together for routing.
pub(super) struct Signal {
    endpoint: Endpoint,
    budget: Duration,
    outgoing: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
}

impl Signal {
    pub(super) fn new(
        address: &str,
        identity: &NodeIdentity,
        budget: Option<Duration>,
    ) -> Result<Self> {
        let mut endpoint = Endpoint::new(address)?;
        if endpoint.token.is_none() {
            endpoint.signing_key = Some(identity.signal_key.clone());
        }
        Ok(Self {
            endpoint,
            budget: budget.unwrap_or(Duration::from_secs(5)),
            outgoing: Mutex::new(None),
        })
    }
}

fn route(topic: &str) -> Result<(&str, &str)> {
    if let Some(room) = topic.strip_suffix("/offer") {
        return Ok((room, "host"));
    }
    let (room, nonce) = topic
        .rsplit_once("/answer/")
        .context("invalid answer topic")?;
    ensure!(valid_hex(nonce, 16), "invalid session nonce");
    Ok((room, nonce))
}

impl RendezvousTransport for Signal {
    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>> {
        Box::pin(async move {
            let (room, role) = route(topic)?;
            let mut socket = timeout(self.budget, self.endpoint.open(room, role))
                .await
                .context("WSS 信令连接超时")??;
            let (incoming, rx) = mpsc::channel(16);
            let (tx, mut outgoing) = mpsc::channel(16);
            {
                let mut slot = self.outgoing.lock();
                ensure!(slot.is_none(), "WSS transport already subscribed");
                *slot = Some(tx);
            }
            let endpoint = self.endpoint.clone();
            let room = room.to_owned();
            let role = role.to_owned();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = incoming.closed() => {
                            let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
                            return;
                        }
                        _ = pump(&mut socket, &incoming, &mut outgoing) => {}
                    }
                    if role != "host" || incoming.is_closed() {
                        return;
                    }
                    // Workers can be restarted during deploys. Reattach an idle
                    // host without keeping a task alive after the viewer exits.
                    let mut delay = 1;
                    loop {
                        let retry = async {
                            tokio::time::sleep(Duration::from_secs(delay)).await;
                            timeout(Duration::from_secs(5), endpoint.open(&room, &role)).await
                        };
                        tokio::select! {
                            _ = incoming.closed() => return,
                            result = retry => {
                                if let Ok(Ok(next)) = result {
                                    socket = next;
                                    break;
                                }
                            }
                        }
                        delay = (delay * 2).min(30);
                    }
                }
            });
            Ok(rx)
        })
    }

    fn publish<'a>(&'a self, topic: &'a str, payload: Vec<u8>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (_, target) = route(topic)?;
            let mut bytes = Vec::with_capacity(payload.len() + 16);
            if target != "host" {
                bytes.extend_from_slice(target.as_bytes());
            }
            bytes.extend(payload);
            ensure!(bytes.len() <= MAX_SIGNAL, "WSS signal too large");
            let tx = self.outgoing.lock().clone().context("WSS not subscribed")?;
            tx.try_send(bytes)
                .map_err(|_| anyhow::anyhow!("WSS send queue unavailable"))
        })
    }
}

async fn pump(
    ws: &mut Socket,
    incoming: &mpsc::Sender<Vec<u8>>,
    outgoing: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut ping = tokio::time::interval(Duration::from_secs(45));
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut pending = false;
    loop {
        let msg = tokio::select! {
            frame = ws.next() => match frame.transpose()? {
                Some(Message::Binary(bytes)) => {
                    incoming.try_send(bytes.to_vec()).context("WSS receive queue unavailable")?;
                    continue;
                }
                Some(Message::Text(text)) if text == "pong" => {
                    pending = false;
                    continue;
                }
                Some(Message::Ping(_) | Message::Pong(_)) => continue,
                _ => bail!("WSS disconnected"),
            },
            data = outgoing.recv() => Message::binary(data.context("WSS transport dropped")?),
            _ = ping.tick() => {
                ensure!(!pending, "WSS heartbeat timeout");
                pending = true;
                Message::text("ping")
            }
        };
        timeout(Duration::from_secs(5), ws.send(msg)).await??;
    }
}
