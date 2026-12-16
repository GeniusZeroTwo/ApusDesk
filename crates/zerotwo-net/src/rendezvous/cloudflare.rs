//! Built-in device-authenticated WSS and optional self-hosted private WSS.
#![cfg_attr(test, allow(clippy::items_after_test_module))]
use super::{
    BoxFuture, DEFAULT_SIGNAL_ENDPOINT, RendezvousTransport, answer_topic_with_namespace,
    build_signal_tls,
};
use crate::{NodeIdentity, sha256_hex};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use futures::{SinkExt, StreamExt, stream::FuturesUnordered};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::{
        Message, client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig,
    },
};
use zerotwo_proto::now_unix_ms;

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

fn parse_ws_host_port(url: &str) -> Result<(String, u16, bool)> {
    let (is_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        bail!("invalid WebSocket URL scheme");
    };
    let authority = rest.split('/').next().unwrap_or("");
    let default_port = if is_tls { 443 } else { 80 };
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed
            .split_once(']')
            .context("invalid IPv6 WebSocket authority")?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok((host.to_string(), port, is_tls));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => (h.to_string(), p_str.parse::<u16>().unwrap_or(default_port)),
        None => (authority.to_string(), default_port),
    };
    ensure!(!host.is_empty(), "empty WebSocket host");
    Ok((host, port, is_tls))
}

/// Happy Eyeballs (RFC 8305) concurrent IPv4/IPv6 TCP connector for WSS signaling.
/// Prevents dead or high-latency IPv6 routes to Cloudflare edge nodes from stalling sequential
/// `TcpStream::connect` calls across DNS AAAA/A records.
async fn connect_tcp_happy_eyeballs(host: &str, port: u16) -> Result<TcpStream> {
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("WSS DNS 解析失败 ({host}:{port})"))?
        .collect();
    if resolved.is_empty() {
        bail!("WSS DNS 未返回可用地址 ({host}:{port})");
    }

    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for addr in resolved {
        if addr.is_ipv4() {
            if !v4.contains(&addr) {
                v4.push(addr);
            }
        } else if !v6.contains(&addr) {
            v6.push(addr);
        }
    }

    // Interleave IPv4 & IPv6 (IPv4 first, IPv6 staggered 60ms) up to 6 candidates.
    let mut ordered = Vec::with_capacity(6);
    let max_len = v4.len().max(v6.len());
    for i in 0..max_len {
        if let Some(&a4) = v4.get(i) {
            ordered.push(a4);
            if ordered.len() >= 6 {
                break;
            }
        }
        if let Some(&a6) = v6.get(i) {
            ordered.push(a6);
            if ordered.len() >= 6 {
                break;
            }
        }
    }

    if ordered.len() == 1 {
        let tcp = TcpStream::connect(ordered[0])
            .await
            .context("WSS TCP 连接失败")?;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    }

    let mut attempts = FuturesUnordered::new();
    for (idx, addr) in ordered.into_iter().enumerate() {
        let delay = Duration::from_millis((idx as u64) * 60);
        attempts.push(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            TcpStream::connect(addr).await
        });
    }

    let mut last_err = None;
    while let Some(res) = attempts.next().await {
        match res {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err
        .map(|e| anyhow!("WSS TCP 连接失败: {e}"))
        .unwrap_or_else(|| anyhow!("WSS TCP 连接失败")))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sign_fast_auth_headers(
    key: &Ed25519KeyPair,
    prefix: &str,
    digest: &str,
    role: &str,
    body_hash: Option<&str>,
) -> (String, String, String) {
    let ts = now_unix_ms().to_string();
    let auth_nonce = format!("{:032x}", rand::random::<u128>());
    let transcript = match body_hash {
        Some(bh) => format!("{prefix}:{digest}:{role}:{ts}:{auth_nonce}:{bh}"),
        None => format!("{prefix}:{digest}:{role}:{ts}:{auth_nonce}"),
    };
    let sig = key.sign(transcript.as_bytes());
    (ts, auth_nonce, bytes_to_hex(sig.as_ref()))
}

enum KeepAliveStream {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

impl KeepAliveStream {
    fn is_closed(&self) -> bool {
        match self {
            Self::Http1(s) => s.is_closed(),
            Self::Http2(s) => s.is_closed(),
        }
    }

    async fn send(&mut self, mut req: Request<Full<Bytes>>) -> Result<(u16, Vec<u8>)> {
        let response = match self {
            Self::Http1(sender) => {
                // HTTP/1.1 origin-form; HTTP/2 needs the full URI for :authority.
                *req.uri_mut() = req.uri().path().parse()?;
                sender.ready().await?;
                sender.send_request(req).await?
            }
            Self::Http2(sender) => {
                *req.version_mut() = hyper::Version::HTTP_2;
                sender.ready().await?;
                sender.send_request(req).await?
            }
        };
        let status = response.status().as_u16();
        let body = Limited::new(response.into_body(), MAX_SIGNAL)
            .collect()
            .await
            .map_err(|e| anyhow!("signal response: {e}"))?
            .to_bytes();
        Ok((status, body.to_vec()))
    }
}

type OriginKey = (String, u16, bool);
const KEEPALIVE_POOL_TTL: Duration = Duration::from_secs(50);
const MAX_KEEPALIVE_PER_ORIGIN: usize = 2;
const DIAL_UNSUPPORTED_TTL: Duration = Duration::from_secs(300);

type ConnectionPool = HashMap<OriginKey, VecDeque<(Instant, KeepAliveStream)>>;

fn keepalive_pool() -> &'static Mutex<ConnectionPool> {
    static POOL: OnceLock<Mutex<ConnectionPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dial_unsupported_cache() -> &'static Mutex<HashMap<OriginKey, Instant>> {
    static CACHE: OnceLock<Mutex<HashMap<OriginKey, Instant>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn is_dial_marked_unsupported(origin: &OriginKey) -> bool {
    let mut guard = dial_unsupported_cache().lock();
    if let Some(&at) = guard.get(origin) {
        if at.elapsed() < DIAL_UNSUPPORTED_TTL {
            return true;
        }
        guard.remove(origin);
    }
    false
}

fn mark_dial_unsupported(origin: OriginKey) {
    dial_unsupported_cache()
        .lock()
        .insert(origin, Instant::now());
}

fn checkout_stream(origin: &OriginKey) -> Option<KeepAliveStream> {
    let mut pool = keepalive_pool().lock();
    let list = pool.get_mut(origin)?;
    list.retain(|(at, s)| at.elapsed() < KEEPALIVE_POOL_TTL && !s.is_closed());
    // Keep an HTTP/2 sender in the pool while the first dial is waiting on the
    // host. A second UDP wave can open a new stream without another TLS handshake.
    if let Some((_, KeepAliveStream::Http2(sender))) = list.front() {
        return Some(KeepAliveStream::Http2(sender.clone()));
    }
    list.pop_front().map(|(_, stream)| stream)
}

fn return_keepalive_stream(origin: OriginKey, stream: KeepAliveStream) {
    if stream.is_closed() {
        return;
    }
    let mut pool = keepalive_pool().lock();
    let list = pool.entry(origin.clone()).or_default();
    list.retain(|(at, s)| at.elapsed() < KEEPALIVE_POOL_TTL && !s.is_closed());
    if list.len() >= MAX_KEEPALIVE_PER_ORIGIN {
        list.pop_front();
    }
    list.push_back((Instant::now(), stream));
    // A prewarm may be the last access to this origin for the entire run.
    tokio::spawn(async move {
        tokio::time::sleep(KEEPALIVE_POOL_TTL).await;
        let mut pool = keepalive_pool().lock();
        if let Some(list) = pool.get_mut(&origin) {
            list.retain(|(at, s)| at.elapsed() < KEEPALIVE_POOL_TTL && !s.is_closed());
            if list.is_empty() {
                pool.remove(&origin);
            }
        }
    });
}

async fn open_keepalive_stream(host: &str, port: u16, is_tls: bool) -> Result<KeepAliveStream> {
    let tcp = connect_tcp_happy_eyeballs(host, port).await?;
    let stream = if is_tls {
        let mut cfg = (*build_signal_tls()?).clone();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let server_name = quinn::rustls::pki_types::ServerName::try_from(host.to_owned())?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .context("信令 TLS 握手失败")?;
        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            return Ok(KeepAliveStream::Http2(sender));
        }
        MaybeTlsStream::Rustls(tls)
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    let (sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(KeepAliveStream::Http1(sender))
}

/// Open and pool a room-agnostic Keep-Alive TLS 1.3 connection to `address` so the next
/// 1-RTT `POST /v2/dial` (or `/v1/dial`) skips both TCP and TLS handshakes completely.
pub(super) async fn prewarm_origin_tls(address: &str) {
    let Ok(ep) = Endpoint::new(address) else {
        return;
    };
    prepare_http(&ep, Duration::from_secs(4)).await;
}

async fn prepare_http(ep: &Endpoint, budget: Duration) {
    let Ok((host, port, is_tls)) = parse_ws_host_port(&ep.url) else {
        return;
    };
    let origin = (host.clone(), port, is_tls);
    if is_dial_marked_unsupported(&origin) {
        return;
    }
    {
        let mut pool = keepalive_pool().lock();
        if let Some(list) = pool.get_mut(&origin) {
            list.retain(|(at, s)| at.elapsed() < KEEPALIVE_POOL_TTL && !s.is_closed());
            if !list.is_empty() {
                return;
            }
        }
    }
    if let Ok(Ok(stream)) = timeout(
        budget.min(Duration::from_secs(4)),
        open_keepalive_stream(&host, port, is_tls),
    )
    .await
    {
        return_keepalive_stream(origin, stream);
    }
}

impl Endpoint {
    fn dial_path(&self) -> &'static str {
        if self.url.ends_with("/v2/ws") {
            "/v2/dial"
        } else {
            "/v1/dial"
        }
    }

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
            let public = bytes_to_hex(key.public_key().as_ref());
            req.headers_mut().insert("X-Apus-Key", public.parse()?);
            if let Some(rest) = room.strip_prefix("zerotwo/rv/v1/ns/") {
                let (ns, _) = rest.split_once('/').context("invalid room")?;
                ensure!(valid_hex(ns, 16), "invalid namespace");
                req.headers_mut().insert("X-Apus-Namespace", ns.parse()?);
            }
            // Attach 0-RTT Ed25519 fast-auth headers so v3+ ApusDesk-Signal Workers authenticate
            // directly on the 101 Upgrade without an extra challenge/ready RTT. Older Workers or
            // skewed clocks gracefully ignore these headers and fall back to interactive challenge.
            let (ts, auth_nonce, sig_hex) =
                sign_fast_auth_headers(key, "apusdesk-v2-fast", &digest, role, None);
            req.headers_mut().insert("X-Apus-Timestamp", ts.parse()?);
            req.headers_mut()
                .insert("X-Apus-Auth-Nonce", auth_nonce.parse()?);
            req.headers_mut().insert("X-Apus-Sig", sig_hex.parse()?);
        } else {
            bail!("missing WSS device identity");
        }
        req.headers_mut().insert("X-Apus-Room", digest.parse()?);
        req.headers_mut().insert("X-Apus-Role", role.parse()?);
        let config = WebSocketConfig::default()
            .max_frame_size(Some(MAX_SIGNAL))
            .max_message_size(Some(MAX_SIGNAL));
        let (host, port, is_tls) = parse_ws_host_port(&self.url)?;
        let tcp = connect_tcp_happy_eyeballs(&host, port).await?;
        let connector = if is_tls {
            Connector::Rustls(build_signal_tls()?)
        } else {
            Connector::Plain
        };
        let (mut socket, resp) =
            client_async_tls_with_config(req, tcp, Some(config), Some(connector))
                .await
                .context("WSS 信令连接失败")?;
        let fast_authed = resp
            .headers()
            .get("x-apus-fast-auth")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("ok"));
        if let Some(key) = &self.signing_key
            && !fast_authed
        {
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

    /// Exchange one encrypted offer/answer on HTTP/2 or HTTP/1.1, without redirects.
    async fn post_dial_once(
        &self,
        room: &str,
        role: &str,
        offer_payload: &[u8],
        wait_ms: u64,
        req_timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let (host, port, is_tls) = parse_ws_host_port(&self.url)?;
        let origin = (host.clone(), port, is_tls);
        let path = self.dial_path();
        let host_hdr = if (is_tls && port == 443) || (!is_tls && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let digest = sha256_hex(room.as_bytes());
        let body_hash = sha256_hex(offer_payload);

        ensure!(
            !offer_payload.is_empty() && offer_payload.len() <= MAX_SIGNAL,
            "invalid signal size"
        );
        let scheme = if is_tls { "https" } else { "http" };
        let build_request = || -> Result<Request<Full<Bytes>>> {
            let mut req = Request::post(format!("{scheme}://{host_hdr}{path}"))
                .header("Host", &host_hdr)
                .header("Content-Type", "application/octet-stream")
                .header("X-Apus-Room", &digest)
                .header("X-Apus-Role", role)
                .header("X-Apus-Wait-Ms", wait_ms);
            if let Some(token) = &self.token {
                let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))?;
                auth.set_sensitive(true);
                req = req.header("Authorization", auth);
            } else if let Some(key) = &self.signing_key {
                let public = bytes_to_hex(key.public_key().as_ref());
                req = req.header("X-Apus-Key", public);
                if let Some(rest) = room.strip_prefix("zerotwo/rv/v1/ns/") {
                    let (ns, _) = rest.split_once('/').context("invalid room")?;
                    ensure!(valid_hex(ns, 16), "invalid namespace");
                    req = req.header("X-Apus-Namespace", ns);
                }
                let (ts, auth_nonce, sig_hex) = sign_fast_auth_headers(
                    key,
                    "apusdesk-v2-dial",
                    &digest,
                    role,
                    Some(&body_hash),
                );
                req = req
                    .header("X-Apus-Timestamp", ts)
                    .header("X-Apus-Auth-Nonce", auth_nonce)
                    .header("X-Apus-Sig", sig_hex);
            } else {
                bail!("missing WSS device identity");
            }
            Ok(req.body(Full::new(Bytes::copy_from_slice(offer_payload)))?)
        };

        // Try reusing a pooled Keep-Alive TLS stream first; if the idle server-side socket closed,
        // transparently retry once on a fresh TLS connection with a fresh anti-replay auth nonce.
        let mut reused = checkout_stream(&origin);
        let deadline = Instant::now() + req_timeout;
        for attempt in 0..2 {
            let from_pool = reused.is_some();
            let mut stream = match reused.take() {
                Some(s) => s,
                None => {
                    tokio::time::timeout_at(deadline, open_keepalive_stream(&host, port, is_tls))
                        .await
                        .context("WSS dial TLS 连接超时")??
                }
            };
            let io_res = tokio::time::timeout_at(deadline, stream.send(build_request()?)).await;

            match io_res {
                Ok(Ok(response)) => {
                    if !from_pool || matches!(stream, KeepAliveStream::Http1(_)) {
                        return_keepalive_stream(origin, stream);
                    }
                    return Ok(response);
                }
                Ok(Err(_)) if from_pool && attempt == 0 => {
                    // Pooled idle connection was closed by remote edge; retry cleanly on fresh socket
                    continue;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => bail!("WSS dial 响应超时"),
            }
        }
        bail!("WSS dial 请求失败")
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
    async fn http2_reuses_one_connection_with_fresh_signed_offers() -> Result<()> {
        let (client, server) = tokio::io::duplex(8192);
        let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(client)).await?;
        let driver = tokio::spawn(driver);
        let origin = ("signal.invalid".to_string(), 443, true);
        return_keepalive_stream(origin.clone(), KeepAliveStream::Http2(sender));
        let endpoint = Endpoint {
            url: "wss://signal.invalid/v2/ws".into(),
            token: None,
            signing_key: Some(NodeIdentity::generate()?.signal_key),
        };
        let responder = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await?;
            let mut previous = None;
            while let Some(req) = conn.accept().await {
                let (request, mut reply) = req?;
                ensure!(request.uri() == "https://signal.invalid/v2/dial");
                let nonce = request.headers()["x-apus-auth-nonce"].clone();
                ensure!(previous.as_ref() != Some(&nonce));
                previous = Some(nonce);
                // `accept` also drives HTTP/2 DATA and flow-control frames.
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    let bytes = body.data().await.unwrap().unwrap();
                    let mut stream = reply
                        .send_response(hyper::Response::new(()), false)
                        .unwrap();
                    stream.send_data(bytes, true).unwrap();
                });
            }
            anyhow::Ok(())
        });
        let budget = Duration::from_secs(2);
        let (a, b) = tokio::try_join!(
            endpoint.post_dial_once("room", "1212121212121212", b"offer-a", 650, budget),
            endpoint.post_dial_once("room", "3434343434343434", b"offer-b", 650, budget),
        )?;
        assert_eq!(a, (200, b"offer-a".to_vec()));
        assert_eq!(b, (200, b"offer-b".to_vec()));
        keepalive_pool().lock().remove(&origin);
        timeout(Duration::from_secs(2), responder).await???;
        driver.await??;
        Ok(())
    }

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
            Some(bytes.clone())
        );

        // Also verify 1-RTT direct POST /v2/dial exchange (with Keep-Alive connection reuse)!
        let dial_viewer = service(&NodeIdentity::generate()?)?;
        dial_viewer.prepare_direct().await;
        let dial_nonce = "3434343434343434";
        let dial_answer_topic = super::super::answer_topic_with_namespace(room, dial_nonce, ns);
        let direct_fut =
            dial_viewer.exchange_direct(&offer, dial_nonce, &bytes, Duration::from_secs(5));
        let host_reply_fut = async {
            let got = timeout(Duration::from_secs(5), offers.recv())
                .await?
                .context("host closed on /v2/dial")?;
            assert_eq!(got, bytes);
            host.publish(&dial_answer_topic, got).await?;
            anyhow::Ok(())
        };
        let (direct_res, host_res) = tokio::join!(direct_fut, host_reply_fut);
        host_res?;
        assert_eq!(direct_res?, Some(bytes.clone()));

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
                        live_stream_started: false,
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
            prewarmed_nonce: None,
            prewarmed_rx: Mutex::new(None),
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
    prewarmed_nonce: Option<String>,
    prewarmed_rx: Mutex<Option<(String, mpsc::Receiver<Vec<u8>>)>>,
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
            prewarmed_nonce: None,
            prewarmed_rx: Mutex::new(None),
        })
    }

    fn is_live(&self) -> bool {
        self.outgoing
            .lock()
            .as_ref()
            .is_some_and(|tx| !tx.is_closed())
            && self.prewarmed_rx.lock().is_some()
    }
}

const PREWARM_WSS_TTL: Duration = Duration::from_secs(28);
const MAX_PREWARMED_WSS_ROOMS: usize = 3;

#[derive(Clone, Hash, PartialEq, Eq)]
struct PrewarmKey {
    // Includes the local private-node credential, so rotation invalidates old sockets.
    address_hash: String,
    room_prefix: String,
    identity_fp: String,
}

#[derive(Clone)]
enum PrewarmSlot {
    InFlight {
        rx: watch::Receiver<Option<Option<Arc<Signal>>>>,
        started_at: Instant,
    },
    Ready {
        signal: Arc<Signal>,
        created_at: Instant,
    },
}

fn prewarm_cache() -> &'static Mutex<HashMap<PrewarmKey, PrewarmSlot>> {
    static CACHE: OnceLock<Mutex<HashMap<PrewarmKey, PrewarmSlot>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn room_prefix_for(room: &str, namespace_id: Option<&str>) -> String {
    match namespace_id.filter(|s| !s.is_empty()) {
        Some(ns) => format!("zerotwo/rv/v1/ns/{ns}/{room}"),
        None => format!("zerotwo/rv/v1/{room}"),
    }
}

pub(super) fn prewarm_room(
    address: &str,
    identity: &NodeIdentity,
    room: &str,
    namespace_id: Option<&str>,
) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if Endpoint::new(address).is_err() {
        return;
    }
    let room_prefix = room_prefix_for(room, namespace_id);
    let key = PrewarmKey {
        address_hash: sha256_hex(address.as_bytes()),
        room_prefix,
        identity_fp: identity.fingerprint_hex.clone(),
    };

    let (done_tx, done_rx) = watch::channel(None);
    {
        let mut cache = prewarm_cache().lock();
        cache.retain(|_, slot| match slot {
            PrewarmSlot::Ready { signal, created_at } => {
                created_at.elapsed() < PREWARM_WSS_TTL && signal.is_live()
            }
            PrewarmSlot::InFlight { started_at, .. } => {
                started_at.elapsed() < Duration::from_secs(6)
            }
        });
        if cache.contains_key(&key) {
            return;
        }
        while cache.len() >= MAX_PREWARMED_WSS_ROOMS {
            if let Some(oldest_k) = cache
                .iter()
                .min_by_key(|(_, v)| match v {
                    PrewarmSlot::Ready { created_at, .. } => *created_at,
                    PrewarmSlot::InFlight { started_at, .. } => *started_at,
                })
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_k);
            } else {
                break;
            }
        }
        cache.insert(
            key.clone(),
            PrewarmSlot::InFlight {
                rx: done_rx.clone(),
                started_at: Instant::now(),
            },
        );
    }

    let addr_owned = address.to_string();
    let id_owned = identity.clone();
    let room_owned = room.to_string();
    let ns_owned = namespace_id.map(ToString::to_string);
    rt.spawn(async move {
        let nonce = format!("{:016x}", rand::random::<u64>());
        let ans_topic = answer_topic_with_namespace(&room_owned, &nonce, ns_owned.as_deref());
        let ok_signal = match Signal::new(&addr_owned, &id_owned, Some(Duration::from_secs(5))) {
            Ok(mut sig) => {
                sig.prewarmed_nonce = Some(nonce);
                match sig.subscribe(&ans_topic).await {
                    Ok(rx) => {
                        *sig.prewarmed_rx.lock() = Some((ans_topic, rx));
                        Some(Arc::new(sig))
                    }
                    Err(_) => None,
                }
            }
            Err(_) => None,
        };

        let created_at = Instant::now();
        let stored = {
            let mut cache = prewarm_cache().lock();
            // A newer prewarm may already own this key if the first was claimed.
            if !matches!(cache.get(&key), Some(PrewarmSlot::InFlight { rx, .. }) if rx.same_channel(&done_rx)) {
                false
            } else if let Some(sig) = &ok_signal {
                cache.insert(key.clone(), PrewarmSlot::Ready {
                    signal: sig.clone(), created_at,
                });
                true
            } else {
                cache.remove(&key);
                false
            }
        };
        drop(done_rx);
        let _ = done_tx.send(Some(ok_signal));
        drop(done_tx);
        if stored {
            tokio::time::sleep(PREWARM_WSS_TTL).await;
            let mut cache = prewarm_cache().lock();
            if matches!(cache.get(&key), Some(PrewarmSlot::Ready { created_at: at, .. }) if *at == created_at) {
                cache.remove(&key);
            }
        }
    });
}

pub(super) async fn connect_or_take_prewarmed(
    address: &str,
    identity: &NodeIdentity,
    room: &str,
    namespace_id: Option<&str>,
    budget: Option<Duration>,
) -> Result<Arc<dyn RendezvousTransport>> {
    if public_address(address).is_ok() {
        let key = PrewarmKey {
            address_hash: sha256_hex(address.as_bytes()),
            room_prefix: room_prefix_for(room, namespace_id),
            identity_fp: identity.fingerprint_hex.clone(),
        };
        let slot = prewarm_cache().lock().remove(&key);
        match slot {
            Some(PrewarmSlot::Ready { signal, created_at })
                if created_at.elapsed() < PREWARM_WSS_TTL && signal.is_live() =>
            {
                return Ok(signal);
            }
            Some(PrewarmSlot::InFlight { mut rx, started_at })
                if started_at.elapsed() < Duration::from_secs(6) =>
            {
                let wait_budget = budget
                    .unwrap_or(Duration::from_secs(5))
                    .min(Duration::from_millis(120));
                let maybe_ready = timeout(wait_budget, async {
                    loop {
                        if let Some(done) = rx.borrow_and_update().clone() {
                            return done;
                        }
                        if rx.changed().await.is_err() {
                            return None;
                        }
                    }
                })
                .await
                .ok()
                .flatten();
                if let Some(signal) = maybe_ready
                    && signal.is_live()
                {
                    return Ok(signal);
                }
            }
            _ => {}
        }
    }
    Ok(Arc::new(Signal::new(address, identity, budget)?))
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
    fn prewarmed_session_nonce(&self) -> Option<&str> {
        self.prewarmed_nonce.as_deref()
    }

    fn prepare_direct<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(prepare_http(&self.endpoint, self.budget))
    }

    fn exchange_direct<'a>(
        &'a self,
        offer_topic: &'a str,
        session_nonce: &'a str,
        offer_payload: &'a [u8],
        total_timeout: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let (host, port, is_tls) = parse_ws_host_port(&self.endpoint.url)?;
            let origin = (host, port, is_tls);
            if is_dial_marked_unsupported(&origin) {
                return Ok(None);
            }
            let (room, _) = route(offer_topic)?;
            ensure!(valid_hex(session_nonce, 16), "invalid session nonce");

            let overall_deadline = Instant::now() + total_timeout;
            // Fast retry steps matching WebSocket offer retry cadence so a transient host blip
            // recovers within ~650ms over the same warm Keep-Alive TLS socket.
            const WAIT_STEPS_MS: &[u64] = &[650, 1250, 2000, 3000];
            let mut step_idx = 0usize;

            loop {
                let rem = overall_deadline.saturating_duration_since(Instant::now());
                if rem < Duration::from_millis(200) {
                    return Err(anyhow!(
                        "timed out waiting for serverless rendezvous answer: deadline has elapsed"
                    ));
                }
                let wait_ms = WAIT_STEPS_MS
                    .get(step_idx)
                    .copied()
                    .unwrap_or(2500)
                    .min(rem.as_millis() as u64)
                    .clamp(200, 5000);
                let req_timeout = rem.min(Duration::from_millis(wait_ms + 3000));

                match self
                    .endpoint
                    .post_dial_once(room, session_nonce, offer_payload, wait_ms, req_timeout)
                    .await
                {
                    Ok((200, body)) if !body.is_empty() => return Ok(Some(body)),
                    Ok((204, _)) => {
                        step_idx += 1;
                        if step_idx >= WAIT_STEPS_MS.len() {
                            return Err(anyhow!(
                                "timed out waiting for serverless rendezvous answer: deadline has elapsed"
                            ));
                        }
                        continue;
                    }
                    Ok((404 | 405 | 426 | 501, _)) => {
                        mark_dial_unsupported(origin);
                        return Ok(None);
                    }
                    Ok((409, _)) => {
                        // Local clock skew > 90s: fall back cleanly to interactive /v2/ws challenge.
                        return Ok(None);
                    }
                    Ok((401, _)) => {
                        if self.endpoint.token.is_some() {
                            bail!("WSS 节点密钥鉴权失败 (401)");
                        }
                        return Ok(None);
                    }
                    Ok((429, _)) => bail!("WSS 信令请求过于频繁 (429)"),
                    Ok((status, _)) => {
                        tracing::debug!("direct /dial returned HTTP {status}, falling back to WSS");
                        return Ok(None);
                    }
                    Err(e) => {
                        tracing::debug!("direct /dial failed ({e:#}), falling back to WSS");
                        return Ok(None);
                    }
                }
            }
        })
    }

    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>> {
        Box::pin(async move {
            {
                let mut pre = self.prewarmed_rx.lock();
                if let Some((pre_topic, _)) = pre.as_ref()
                    && pre_topic == topic
                {
                    let (_, rx) = pre.take().expect("checked");
                    return Ok(rx);
                }
            }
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
