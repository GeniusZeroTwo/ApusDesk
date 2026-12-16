#![allow(deprecated)]
//! Self-signed TLS 1.3 identity, SHA-256 certificate fingerprint pinning, and X25519 rendezvous keys.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::{
    self, DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
    client::{
        ClientSessionMemoryCache, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{ring::default_provider, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zerotwo_proto::ZEROTWO_ALPN;

pub const ZEROTWO_SNI: &str = "zerotwo.p2p";

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Serialize, Deserialize)]
struct PersistedIdentity {
    cert_der: Vec<u8>,
    key_pkcs8_der: Vec<u8>,
    x25519_secret: [u8; 32],
}

/// Cryptographic identity of a ZeroTwo node (TLS 1.3 X.509 certificate + X25519 static keypair).
#[derive(Clone)]
pub struct NodeIdentity {
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
    pub fingerprint_hex: String,
    pub x25519_secret: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub rendezvous_room: String,
    pub(crate) signal_key: Arc<Ed25519KeyPair>,
    client_configs: Arc<Mutex<VecDeque<CachedClientConfig>>>,
}

struct CachedClientConfig {
    peer: String,
    profile: TransportPathProfile,
    config: quinn::ClientConfig,
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("fingerprint_hex", &self.fingerprint_hex)
            .field("rendezvous_room", &self.rendezvous_room)
            .finish_non_exhaustive()
    }
}

impl NodeIdentity {
    /// Generate a fresh ephemeral TLS + X25519 identity.
    pub fn generate() -> Result<Self> {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![ZEROTWO_SNI.to_string(), "localhost".to_string()])
                .context("failed to generate self-signed TLS certificate")?;
        let cert_der = cert.der().to_vec();
        let key_pkcs8_der = signing_key.serialize_der();
        let x25519_secret: [u8; 32] = rand::random();
        Ok(Self::from_parts(cert_der, key_pkcs8_der, x25519_secret))
    }

    /// Load an existing identity from `path`, or generate and save a new one with mode `0600` on Unix.
    pub fn load_or_generate(path: &Path) -> Result<Self> {
        if path.exists() {
            let bytes = fs::read(path)
                .with_context(|| format!("failed reading identity file {}", path.display()))?;
            let persisted: PersistedIdentity =
                serde_json::from_slice(&bytes).context("corrupt identity JSON")?;
            return Ok(Self::from_parts(
                persisted.cert_der,
                persisted.key_pkcs8_der,
                persisted.x25519_secret,
            ));
        }

        let id = Self::generate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let persisted = PersistedIdentity {
            cert_der: id.cert_der.clone(),
            key_pkcs8_der: id.key_pkcs8_der.clone(),
            x25519_secret: id.x25519_secret,
        };
        let encoded = serde_json::to_vec_pretty(&persisted)?;
        fs::write(path, encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(id)
    }

    fn from_parts(cert_der: Vec<u8>, key_pkcs8_der: Vec<u8>, x25519_secret: [u8; 32]) -> Self {
        let fingerprint_hex = sha256_hex(&cert_der);
        let secret = X25519StaticSecret::from(x25519_secret);
        let pubkey = X25519PublicKey::from(&secret).to_bytes();

        // Derive a separate signing seed, stable across upgrades without a
        // second identity file. Only the signing public key goes to the Worker.
        let seed = Sha256::new()
            .chain_update(b"apusdesk-signal-device-v2:")
            .chain_update(x25519_secret)
            .finalize();
        let signal_key =
            Arc::new(Ed25519KeyPair::from_seed_unchecked(&seed).expect("32-byte seed"));
        let rendezvous_room = sha256_hex(signal_key.public_key().as_ref())[..24].to_owned();

        Self {
            cert_der,
            key_pkcs8_der,
            fingerprint_hex,
            x25519_secret,
            x25519_pubkey: pubkey,
            rendezvous_room,
            signal_key,
            client_configs: Arc::default(),
        }
    }

    /// rustls checks verifier and client certificate resolver *identity* on resumption.
    /// Reuse the whole config across UDP endpoints, scoped to this mTLS identity,
    /// peer pin and transport profile. TOFU always gets a fresh config.
    pub(crate) fn dial_config(
        &self,
        fingerprint: Option<&str>,
        profile: TransportPathProfile,
    ) -> Result<quinn::ClientConfig> {
        let pin = fingerprint.map(str::trim).filter(|fp| !fp.is_empty());
        let build = || {
            build_quinn_client_config_for_profile(
                pin.map(str::to_owned),
                Arc::default(),
                Some(self),
                profile,
            )
        };
        let Some(peer) = pin else { return build() };
        let mut configs = self.client_configs.lock();
        if let Some(cached) = configs
            .iter()
            .find(|c| c.profile == profile && c.peer.eq_ignore_ascii_case(peer))
        {
            return Ok(cached.config.clone());
        }
        let config = build()?;
        if configs.len() >= 64 {
            configs.pop_front();
        }
        configs.push_back(CachedClientConfig {
            peer: peer.to_owned(),
            profile,
            config: config.clone(),
        });
        Ok(config)
    }

    pub fn build_quinn_server_config(&self) -> Result<quinn::ServerConfig> {
        self.build_quinn_server_config_for_profile(TransportPathProfile::DirectPhysical)
    }

    pub fn build_quinn_server_config_for_profile(
        &self,
        profile: TransportPathProfile,
    ) -> Result<quinn::ServerConfig> {
        let provider = Arc::new(default_provider());
        let cert = CertificateDer::from(self.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8_der.clone()));
        let client_verifier = Arc::new(PeerClientCertVerifier {
            provider: provider.clone(),
        });

        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![cert], key)
            .context("invalid server TLS certificate/key")?;
        tls_cfg.alpn_protocols = vec![ZEROTWO_ALPN.to_vec()];
        // Keep rustls's bounded, stateful single-use session store. Stateless tickets
        // disable early data; different profiles advertise incompatible flow limits.
        tls_cfg.send_tls13_tickets = 4;
        // RFC 9001 Section 4.6.1 requires `max_early_data_size == u32::MAX` for QUIC 0-RTT.
        tls_cfg.max_early_data_size = u32::MAX;

        let quic_tls = QuicServerConfig::try_from(tls_cfg)?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        server_cfg.transport_config(Arc::new(build_transport_config_for_profile(profile)));
        Ok(server_cfg)
    }
}

/// Network path class used to tune QUIC MTU discovery, flow-control windows, and keepalive pacing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPathProfile {
    /// Physical UDP socket path (LAN, Global IPv6, STUN NAT-punched WAN).
    DirectPhysical,
    /// External kernel/userspace TUN overlay (Tailscale, ZeroTier, EasyTier, WireGuard — 1280 MTU).
    VirtualOverlay,
}

pub fn build_transport_config() -> quinn::TransportConfig {
    build_transport_config_for_profile(TransportPathProfile::DirectPhysical)
}

pub fn build_transport_config_for_profile(profile: TransportPathProfile) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(128u32.into());
    transport.max_concurrent_uni_streams(128u32.into());

    // Clamp initial MTU to 1200 bytes everywhere (`min_mtu(1024)` clamped to RFC 9000 floor) so
    // Initial & data packets never fragment across 1280-byte WireGuard/Tailscale/EasyTier TUNs!
    transport.initial_mtu(1200);
    transport.min_mtu(1024);

    // Schedule equal-priority `ZTM2` unidirectional media streams strictly FIFO so Frame N
    // finishes 100% before Frame N+1 starts, while higher-priority interactive RPC streams preempt media.
    transport.send_fairness(false);
    // 100ms initial RTT yields a 300ms initial PTO (3.3x faster loss recovery than RFC 9002's 1s
    // default during NAT hole punching, without causing spurious handshake PTO storms on high-RTT
    // WAN / external overlay paths; overwritten by real measured RTT on the first Initial ACK).
    transport.initial_rtt(std::time::Duration::from_millis(100));

    // Estimate delivery rate and propagation delay instead of reducing the
    // window on every new loss event (common on wireless desktop links).
    let mut bbr = quinn::congestion::BbrConfig::default();

    match profile {
        TransportPathProfile::VirtualOverlay => {
            // Disable >1200B PMTUD probes so packets never fragment across 1280-byte TUN interfaces
            // (Tailscale / WireGuard / EasyTier / ZeroTier), while providing 2 MiB / 4 MiB flow-control
            // windows so high-BDP cross-region H.264/JPEG streams never stall on window exhaustion.
            transport.mtu_discovery_config(None);
            transport.stream_receive_window((2 * 1024 * 1024u32).into());
            transport.receive_window((4 * 1024 * 1024u32).into());
            transport.send_window(4 * 1024 * 1024);
            bbr.initial_window(128 * 1024);
            transport.datagram_receive_buffer_size(Some(1024 * 1024));
            transport.datagram_send_buffer_size(1024 * 1024);
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(2)));
        }
        TransportPathProfile::DirectPhysical => {
            // Cautious PMTUD up to 1380B on physical UDP (safe across PPPoE 1492 & carrier NATs).
            let mut mtu_cfg = quinn::MtuDiscoveryConfig::default();
            mtu_cfg.upper_bound(1380);
            transport.mtu_discovery_config(Some(mtu_cfg));

            transport.stream_receive_window((4 * 1024 * 1024u32).into());
            transport.receive_window((16 * 1024 * 1024u32).into());
            transport.send_window(16 * 1024 * 1024);
            bbr.initial_window(256 * 1024);
            transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
            transport.datagram_send_buffer_size(4 * 1024 * 1024);
            transport.keep_alive_interval(Some(std::time::Duration::from_secs(3)));
        }
    }

    transport.congestion_controller_factory(Arc::new(bbr));
    if let Ok(idle) = std::time::Duration::from_secs(12).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    transport
}

/// Hardened one-way QUIC TransportConfig for Controller clients:
/// Sets `max_concurrent_bidi_streams = 0` at the RFC 9000 transport-parameter layer so a
/// compromised remote host is cryptographically forbidden (`STREAM_LIMIT_ERROR`) from opening
/// ANY reverse bidirectional RPC control stream back toward the controller!
pub fn build_client_transport_config() -> quinn::TransportConfig {
    build_client_transport_config_for_profile(TransportPathProfile::DirectPhysical)
}

pub fn build_client_transport_config_for_profile(
    profile: TransportPathProfile,
) -> quinn::TransportConfig {
    let mut transport = build_transport_config_for_profile(profile);
    transport.max_concurrent_bidi_streams(0u32.into());
    transport
}

/// Build an mTLS 1.3 `quinn::ClientConfig` that pins the peer's SHA-256 certificate fingerprint
/// (or records the peer's fingerprint in TOFU direct-overlay mode when `expected_fingerprint` is
/// `None`) using a fresh ephemeral client `NodeIdentity`.
pub fn build_quinn_client_config(
    expected_fingerprint: Option<String>,
    observed_fingerprint_out: Arc<Mutex<Option<String>>>,
) -> Result<quinn::ClientConfig> {
    let ephemeral = NodeIdentity::generate()?;
    build_quinn_client_config_with_identity(
        expected_fingerprint,
        observed_fingerprint_out,
        Some(&ephemeral),
    )
}

/// Build an mTLS 1.3 `quinn::ClientConfig` pinning the server's SHA-256 certificate fingerprint
/// and presenting the client's own `NodeIdentity` certificate when provided.
pub fn build_quinn_client_config_with_identity(
    expected_fingerprint: Option<String>,
    observed_fingerprint_out: Arc<Mutex<Option<String>>>,
    client_identity: Option<&NodeIdentity>,
) -> Result<quinn::ClientConfig> {
    build_quinn_client_config_for_profile(
        expected_fingerprint,
        observed_fingerprint_out,
        client_identity,
        TransportPathProfile::DirectPhysical,
    )
}

pub fn build_quinn_client_config_for_profile(
    expected_fingerprint: Option<String>,
    observed_fingerprint_out: Arc<Mutex<Option<String>>>,
    client_identity: Option<&NodeIdentity>,
    profile: TransportPathProfile,
) -> Result<quinn::ClientConfig> {
    let normalized_expected = expected_fingerprint
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let provider = Arc::new(default_provider());
    let verifier = Arc::new(PinnedFingerprintVerifier {
        expected_fingerprint: normalized_expected.clone(),
        observed_fingerprint: observed_fingerprint_out,
        provider: provider.clone(),
    });

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut tls_cfg = if let Some(id) = client_identity {
        let cert = CertificateDer::from(id.cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key_pkcs8_der.clone()));
        builder
            .with_client_auth_cert(vec![cert], key)
            .context("invalid client mTLS certificate/key")?
    } else {
        builder.with_no_client_auth()
    };
    tls_cfg.alpn_protocols = vec![ZEROTWO_ALPN.to_vec()];
    // Enable per-peer isolated TLS 1.3 PSK session resumption + QUIC 0-RTT ONLY when BOTH the
    // server certificate fingerprint is pinned AND a client mTLS identity is presented (so tickets
    // never collide under shared `ZEROTWO_SNI = "zerotwo.p2p"` and TOFU dials stay full 1-RTT).
    if client_identity.is_some() && normalized_expected.is_some() {
        tls_cfg.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(8)));
        tls_cfg.enable_early_data = true;
    } else {
        tls_cfg.resumption = Resumption::disabled();
    }

    let quic_tls = QuicClientConfig::try_from(tls_cfg)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_cfg.transport_config(Arc::new(build_client_transport_config_for_profile(profile)));
    Ok(client_cfg)
}

/// TLS 1.3 mTLS client certificate verifier accepting self-signed ZeroTwo peer certificates
/// while enforcing cryptographic `CertificateVerify` transcript signatures.
#[derive(Debug)]
struct PeerClientCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ClientCertVerifier for PeerClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        let bytes = end_entity.as_ref();
        if bytes.len() < 32 || bytes[0] != 0x30 {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; TLS 1.3 required".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_fingerprint: Option<String>,
    observed_fingerprint: Arc<Mutex<Option<String>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let actual_fp = sha256_hex(end_entity.as_ref());
        if let Some(expected) = &self.expected_fingerprint
            && !constant_time_eq_hex(expected.as_bytes(), actual_fp.as_bytes())
        {
            return Err(TlsError::General(format!(
                "TLS certificate fingerprint mismatch: expected {expected}, got {actual_fp}"
            )));
        }
        *self.observed_fingerprint.lock() = Some(actual_fp);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is disabled; TLS 1.3 required".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Extract the SHA-256 hex fingerprint of the verified peer's leaf TLS 1.3 certificate directly
/// from an established `quinn::Connection`, avoiding per-candidate `ClientConfig` allocations.
pub fn extract_peer_cert_fingerprint(conn: &quinn::Connection) -> String {
    conn.peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|certs| certs.first().map(|c| sha256_hex(c.as_ref())))
        .unwrap_or_default()
}

/// Constant-time byte slice equality check for fingerprints and tokens.
pub fn constant_time_eq_hex(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::ZeroTwoEndpoint;

    #[tokio::test]
    async fn strict_mtls_rejects_client_without_certificate_and_accepts_certified_client() {
        let server_id = NodeIdentity::generate().unwrap();
        let server_fp = server_id.fingerprint_hex.clone();
        let server_ep =
            ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), server_id).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let (server_outcomes_tx, mut server_outcomes_rx) = tokio::sync::mpsc::unbounded_channel();
        let accept_ep = server_ep.clone();
        let server_task = tokio::spawn(async move {
            while let Some(inc) = accept_ep.accept().await {
                let _ = server_outcomes_tx.send(inc.await.is_ok());
            }
        });

        let client_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();

        // 1. Client presenting NO TLS 1.3 client certificate MUST be rejected by the server handshake!
        // Note: In QUIC TLS 1.3 (RFC 9001), `connect_with().await` on the client resolves right as the
        // client transmits its empty `Certificate` + `Finished` flight; the server then rejects the empty
        // `Certificate` with a fatal `certificate_required` CRYPTO_ERROR `CONNECTION_CLOSE`.
        let uncertified_cfg = build_quinn_client_config_with_identity(
            Some(server_fp.clone()),
            Arc::new(Mutex::new(None)),
            None,
        )
        .unwrap();
        let uncertified_attempt = client_ep
            .quinn_endpoint()
            .connect_with(uncertified_cfg, server_addr, ZEROTWO_SNI)
            .unwrap()
            .await;
        if let Ok(conn) = uncertified_attempt {
            let reason = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed())
                .await
                .expect("server must immediately close uncertified mTLS connection");
            assert!(
                matches!(
                    reason,
                    quinn::ConnectionError::ConnectionClosed(_)
                        | quinn::ConnectionError::TransportError(_)
                ),
                "expected TLS crypto ConnectionClosed from server, got {reason:?}"
            );
        }
        let server_accepted_uncertified = server_outcomes_rx.recv().await.unwrap();
        assert!(
            !server_accepted_uncertified,
            "server must reject incoming QUIC handshake when client presents no TLS 1.3 certificate"
        );

        // 2. Client presenting a valid TLS 1.3 client certificate MUST succeed on both ends!
        let certified_cfg =
            build_quinn_client_config(Some(server_fp), Arc::new(Mutex::new(None))).unwrap();
        let certified_conn = client_ep
            .quinn_endpoint()
            .connect_with(certified_cfg, server_addr, ZEROTWO_SNI)
            .unwrap()
            .await
            .expect("strict mTLS must accept QUIC client presenting valid client certificate");
        let server_accepted_certified = server_outcomes_rx.recv().await.unwrap();
        assert!(
            server_accepted_certified,
            "server must accept incoming QUIC handshake when client presents valid TLS 1.3 certificate"
        );
        certified_conn.close(0u32.into(), b"ok");
        server_task.abort();
    }
}
