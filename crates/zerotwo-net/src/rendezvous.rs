#![allow(deprecated)]
//! Serverless end-to-end encrypted rendezvous signaling (X25519 ECDH + ChaCha20-Poly1305)
//! over WSS or in-memory test brokers for simultaneous UDP hole punching.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zerotwo_proto::{EncryptedRendezvousEnvelope, RendezvousMessage};

mod cloudflare;

pub const DEFAULT_SIGNAL_ENDPOINT: &str = "wss://apusdesk.alienware.eu.org";

pub fn validate_signal_endpoint(raw: &str) -> Result<()> {
    cloudflare::Endpoint::new(raw).map(|_| ())
}

pub fn public_signal_address(raw: &str) -> Option<String> {
    cloudflare::public_address(raw).ok()
}

pub fn connect_signaling(
    address: &str,
    identity: &crate::NodeIdentity,
    dial_timeout: Option<Duration>,
) -> Result<Arc<dyn RendezvousTransport>> {
    Ok(Arc::new(cloudflare::Signal::new(
        address,
        identity,
        dial_timeout,
    )?))
}

/// Speculatively pre-open (and authenticate) a WSS signaling connection for `(room, ns_id)`
/// before the user clicks Connect (e.g. on ticket paste or history card hover), saving 3–4
/// serial RTTs (TCP + TLS + WS Upgrade + Ed25519 challenge) on the critical dial path.
pub fn prewarm_signaling_room(
    address: &str,
    identity: &crate::NodeIdentity,
    room: &str,
    namespace_id: Option<&str>,
) {
    cloudflare::prewarm_room(address, identity, room, namespace_id);
}

/// Connect to WSS signaling for a specific `(room, ns_id)`, transparently reusing an already-open
/// (or in-flight) speculative prewarmed WebSocket if available and still live.
pub async fn connect_signaling_for_room(
    address: &str,
    identity: &crate::NodeIdentity,
    room: &str,
    namespace_id: Option<&str>,
    dial_timeout: Option<Duration>,
) -> Result<Arc<dyn RendezvousTransport>> {
    cloudflare::connect_or_take_prewarmed(address, identity, room, namespace_id, dial_timeout).await
}

pub async fn probe_signal_rtt_ms(address: &str, timeout: Duration) -> Result<u64> {
    tokio::time::timeout(timeout, cloudflare::Endpoint::new(address)?.probe())
        .await
        .context("WSS 节点测速超时")?
}

const RENDEZVOUS_AAD: &[u8] = b"zerotwo-rendezvous-v1";

/// Derive a deterministic 16-hex-char (64-bit) opaque topic namespace tag from an optional
/// user/team Mesh Namespace Key.
///
/// Returns `None` when `mesh_key.trim()` is empty so fresh zero-config installs remain 100%
/// interoperable and backward-compatible with existing topic layouts, while non-empty keys isolate
/// serverless X25519 P2P rendezvous signaling rooms without ever exposing the plaintext passphrase
/// on the signaling service.
pub fn derive_mesh_namespace_id(mesh_key: &str) -> Option<String> {
    let trimmed = mesh_key.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"apusdesk-mesh-ns-v1:");
    hasher.update(trimmed.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

fn derive_aead_key(
    shared_secret: &[u8; 32],
    sender_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zerotwo-x25519-kdf-v1:");
    hasher.update(shared_secret);
    hasher.update(sender_pub);
    hasher.update(recipient_pub);
    hasher.finalize().into()
}

/// Encrypt a `RendezvousMessage` for `recipient_x25519_pubkey` using an ephemeral X25519 keypair.
pub fn encrypt_rendezvous_message(
    recipient_x25519_pubkey: &[u8; 32],
    msg: &RendezvousMessage,
) -> Result<EncryptedRendezvousEnvelope> {
    let eph_secret_bytes: [u8; 32] = rand::random();
    let eph_secret = X25519StaticSecret::from(eph_secret_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let recipient_pub = X25519PublicKey::from(*recipient_x25519_pubkey);

    let shared = eph_secret.diffie_hellman(&recipient_pub);
    let aead_key = derive_aead_key(
        shared.as_bytes(),
        &eph_pub.to_bytes(),
        recipient_x25519_pubkey,
    );
    let cipher = ChaCha20Poly1305::new((&aead_key).into());

    let nonce_bytes: [u8; 12] = rand::random();
    let plaintext = serde_json::to_vec(msg)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: RENDEZVOUS_AAD,
            },
        )
        .map_err(|_| anyhow!("ChaCha20Poly1305 encryption failed"))?;

    Ok(EncryptedRendezvousEnvelope {
        version: 1,
        sender_ephemeral_pubkey: eph_pub.to_bytes(),
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypt an `EncryptedRendezvousEnvelope` addressed to `recipient_x25519_secret`.
pub fn decrypt_rendezvous_message(
    recipient_x25519_secret: &[u8; 32],
    envelope: &EncryptedRendezvousEnvelope,
) -> Result<RendezvousMessage> {
    if envelope.version != 1 {
        return Err(anyhow!(
            "unsupported rendezvous envelope version {}",
            envelope.version
        ));
    }
    let secret = X25519StaticSecret::from(*recipient_x25519_secret);
    let recipient_pub = X25519PublicKey::from(&secret).to_bytes();
    let sender_pub = X25519PublicKey::from(envelope.sender_ephemeral_pubkey);

    let shared = secret.diffie_hellman(&sender_pub);
    let aead_key = derive_aead_key(
        shared.as_bytes(),
        &envelope.sender_ephemeral_pubkey,
        &recipient_pub,
    );
    let cipher = ChaCha20Poly1305::new((&aead_key).into());

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: RENDEZVOUS_AAD,
            },
        )
        .map_err(|_| {
            anyhow!("rendezvous AEAD decryption failed (wrong key or tampered ciphertext)")
        })?;

    let msg: RendezvousMessage =
        serde_json::from_slice(&plaintext).context("invalid decrypted rendezvous JSON")?;
    Ok(msg)
}

pub fn offer_topic(room: &str) -> String {
    offer_topic_with_namespace(room, None)
}

pub fn offer_topic_with_namespace(room: &str, namespace_id: Option<&str>) -> String {
    match namespace_id.filter(|s| !s.is_empty()) {
        Some(ns) => format!("zerotwo/rv/v1/ns/{ns}/{room}/offer"),
        None => format!("zerotwo/rv/v1/{room}/offer"),
    }
}

pub fn answer_topic(room: &str, session_nonce: &str) -> String {
    answer_topic_with_namespace(room, session_nonce, None)
}

pub fn answer_topic_with_namespace(
    room: &str,
    session_nonce: &str,
    namespace_id: Option<&str>,
) -> String {
    match namespace_id.filter(|s| !s.is_empty()) {
        Some(ns) => format!("zerotwo/rv/v1/ns/{ns}/{room}/answer/{session_nonce}"),
        None => format!("zerotwo/rv/v1/{room}/answer/{session_nonce}"),
    }
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstract pub/sub signaling transport so both WSS and deterministic
/// offline unit/integration tests execute the exact same encrypted NAT rendezvous state machine.
pub trait RendezvousTransport: Send + Sync + 'static {
    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>>;

    fn publish<'a>(&'a self, topic: &'a str, payload: Vec<u8>) -> BoxFuture<'a, Result<()>>;

    /// If this transport was speculatively pre-opened for a specific 16-hex `session_nonce`,
    /// return that nonce so `connect_via_rendezvous` binds straight onto the ready socket in 0ms.
    fn prewarmed_session_nonce(&self) -> Option<&str> {
        None
    }

    /// Optional pre-connection hook (e.g. warming a room-agnostic Keep-Alive HTTPS connection in
    /// parallel with STUN candidate gathering before calling `exchange_direct`).
    fn prepare_direct<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Optional 1-RTT single-request Offer->Answer exchange (e.g. `POST /v2/dial` or `/v1/dial`
    /// over a warm Keep-Alive TLS connection).
    /// - `Ok(Some(answer_bytes))`: direct 1-RTT signaling succeeded!
    /// - `Ok(None)`: server does not support `/dial` or clock skew requires interactive challenge;
    ///   caller seamlessly falls back to standard `subscribe` + `publish` WebSocket flow.
    fn exchange_direct<'a>(
        &'a self,
        _offer_topic: &'a str,
        _session_nonce: &'a str,
        _offer_payload: &'a [u8],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async { Ok(None) })
    }
}

/// Deterministic in-memory pub/sub broker for zero-flake offline P2P hole-punching tests.
#[derive(Clone, Default)]
pub struct InMemoryRendezvousBroker {
    topics: Arc<Mutex<HashMap<String, broadcast::Sender<Vec<u8>>>>>,
}

impl InMemoryRendezvousBroker {
    pub fn new() -> Self {
        Self::default()
    }

    fn sender_for(&self, topic: &str) -> broadcast::Sender<Vec<u8>> {
        let mut guard = self.topics.lock();
        guard
            .entry(topic.to_string())
            .or_insert_with(|| {
                let (tx, _) = broadcast::channel(64);
                tx
            })
            .clone()
    }
}

impl RendezvousTransport for InMemoryRendezvousBroker {
    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>> {
        let mut bcast_rx = self.sender_for(topic).subscribe();
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(32);
            tokio::spawn(async move {
                while let Ok(msg) = bcast_rx.recv().await {
                    if tx.send(msg).await.is_err() {
                        break;
                    }
                }
            });
            Ok(rx)
        })
    }

    fn publish<'a>(&'a self, topic: &'a str, payload: Vec<u8>) -> BoxFuture<'a, Result<()>> {
        let sender = self.sender_for(topic);
        Box::pin(async move {
            let _ = sender.send(payload);
            Ok(())
        })
    }
}

/// Pre-initialize the process-wide `rustls::ClientConfig` (OS native root CA keychain scan),
/// warm DNS, and optionally open a room-agnostic Keep-Alive TLS 1.3 connection to the signaling
/// origin so the very first `POST /v2/dial` executes in 1 single RTT with zero TCP/TLS setup cost.
pub fn prewarm_signal_tls(broker_address: Option<&str>) {
    let broker_owned = broker_address.map(ToString::to_string);
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let _ = tokio::task::spawn_blocking(build_signal_tls).await;
            if let Some(broker) = broker_owned {
                cloudflare::prewarm_origin_tls(&broker).await;
            }
        });
    } else {
        let _ = build_signal_tls();
    }
}

/// Process-wide cached `rustls::ClientConfig` backed by OS native root CAs.
///
/// Avoids repeated ~100-250ms macOS Security.framework / Windows CertStore keychain scans on
/// every Virtual IPv4 or Rendezvous dial and shares `rustls`'s in-memory TLS session ticket cache
/// for 1-RTT TLS resumption across reconnects.
pub(crate) fn build_signal_tls() -> Result<Arc<quinn::rustls::ClientConfig>> {
    static CACHED_TLS: std::sync::OnceLock<Arc<quinn::rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    if let Some(existing) = CACHED_TLS.get() {
        return Ok(existing.clone());
    }

    let provider = Arc::new(quinn::rustls::crypto::ring::default_provider());
    let mut root_store = quinn::rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = root_store.add(cert);
    }
    if root_store.is_empty() {
        return Err(anyhow!(
            "failed loading platform native TLS root certificates ({:?})",
            native.errors
        ));
    }

    let cfg = Arc::new(
        quinn::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let _ = CACHED_TLS.set(cfg.clone());
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerotwo_proto::{CandidateAddr, CandidateKind};

    #[test]
    fn x25519_chacha20poly1305_rendezvous_roundtrip_and_tamper_rejection() {
        let agent_secret_bytes: [u8; 32] = [42u8; 32];
        let agent_secret = X25519StaticSecret::from(agent_secret_bytes);
        let agent_pub = X25519PublicKey::from(&agent_secret).to_bytes();

        let offer = RendezvousMessage::DialOffer {
            session_nonce: "nonce123".into(),
            controller_ephemeral_pubkey: [11u8; 32],
            controller_candidates: vec![CandidateAddr {
                addr: "198.51.100.8:40123".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: None,
            }],
        };

        let mut env = encrypt_rendezvous_message(&agent_pub, &offer).unwrap();
        let decrypted = decrypt_rendezvous_message(&agent_secret_bytes, &env).unwrap();
        match decrypted {
            RendezvousMessage::DialOffer {
                session_nonce,
                controller_candidates,
                ..
            } => {
                assert_eq!(session_nonce, "nonce123");
                assert_eq!(controller_candidates.len(), 1);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Wrong secret key must fail AEAD authentication
        let wrong_secret = [99u8; 32];
        assert!(decrypt_rendezvous_message(&wrong_secret, &env).is_err());

        // Bit-flip tamper in ciphertext must fail AEAD authentication
        env.ciphertext[0] ^= 0x01;
        assert!(decrypt_rendezvous_message(&agent_secret_bytes, &env).is_err());
    }

    #[test]
    fn mesh_namespace_derivation_preserves_topic_compatibility() {
        // Empty or whitespace mesh key -> None -> 100% backward-compatible v1 topics
        assert_eq!(derive_mesh_namespace_id(""), None);
        assert_eq!(derive_mesh_namespace_id("   "), None);
        assert_eq!(
            offer_topic_with_namespace("room123", None),
            "zerotwo/rv/v1/room123/offer"
        );
        assert_eq!(
            answer_topic_with_namespace("room123", "nonce9", None),
            "zerotwo/rv/v1/room123/answer/nonce9"
        );

        // Non-empty mesh key -> deterministic 16-hex-char SHA-256 namespace without leaking secret
        let ns_a = derive_mesh_namespace_id("team-alpha-2026").unwrap();
        let ns_a_trimmed = derive_mesh_namespace_id("  team-alpha-2026  ").unwrap();
        let ns_b = derive_mesh_namespace_id("team-beta-2026").unwrap();
        assert_eq!(ns_a.len(), 16);
        assert_eq!(ns_a, ns_a_trimmed);
        assert_ne!(ns_a, ns_b);
        assert!(!ns_a.contains("alpha"));
        assert_eq!(
            offer_topic_with_namespace("room123", Some(&ns_a)),
            format!("zerotwo/rv/v1/ns/{ns_a}/room123/offer")
        );
    }
}
