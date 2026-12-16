//! Wire protocol, connection tickets, Virtual Overlay IP descriptors, QUIC Datagram media
//! chunking, local IPC bridge messages, and RPC definitions for ZeroTwo.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// QUIC ALPN protocol identifier used by ZeroTwo endpoints.
pub const ZEROTWO_ALPN: &[u8] = b"zerotwo-quic/1";

/// QUIC `APPLICATION_CLOSE` error code sent by a Controlled Host when ApusDesk exits,
/// `zerotwo-daemon` shuts down, or the local user disables "允许控制本机".
///
/// Controllers observing this close code immediately return to the Main Launcher Interface
/// instead of entering an auto-reconnect loop.
pub const QUIC_CLOSE_CODE_HOST_SHUTDOWN: u32 = 0x0202;

/// Canonical QUIC `APPLICATION_CLOSE` reason phrase paired with [`QUIC_CLOSE_CODE_HOST_SHUTDOWN`].
pub const QUIC_CLOSE_REASON_HOST_SHUTDOWN: &[u8] = b"apusdesk_host_closed";

/// 8-byte magic prefixes for UDP hole-punching probe packets multiplexed on the QUIC socket.
///
/// Packets beginning with these prefixes are intercepted by `PunchingUdpSocket` in `zerotwo-net`
/// before reaching `quinn`, allowing simultaneous NAT traversal on the exact same UDP port.
pub const PUNCH_MAGIC_PING: &[u8; 8] = b"ZT02PING";
pub const PUNCH_MAGIC_PONG: &[u8; 8] = b"ZT02PONG";

/// Default UDP listening port for LAN / Virtual Overlay IP direct connections.
pub const DEFAULT_AGENT_PORT: u16 = 19020;

/// Default UDP multicast/broadcast port for LAN zero-config device discovery.
pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 19021;

/// Maximum single RPC frame size over a QUIC stream or local IPC stream (32 MiB).
pub const MAX_FRAME_SIZE: usize = 32 * 1024 * 1024;

/// Safe default media payload per QUIC Datagram chunk (fits inside 1200-byte QUIC minimum MTU).
pub const DEFAULT_DATAGRAM_MEDIA_CHUNK_SIZE: usize = 1080;

/// Hard cap on datagram chunks per single live media frame (~4.4 MiB at default chunk size)
/// to prevent allocation amplification from malformed or spoofed headers.
pub const MAX_MEDIA_FRAME_CHUNKS: u16 = 4096;

/// RFC 1982 32-bit serial-number comparison returning `true` if `candidate` is strictly newer than `reference`.
#[inline]
pub fn seq_is_newer(candidate: u32, reference: u32) -> bool {
    candidate != reference && (candidate.wrapping_sub(reference) < 0x8000_0000)
}

/// RFC 1982 32-bit serial-number comparison returning `true` if `a` is older than or equal to `b`.
#[inline]
pub fn seq_is_older_or_equal(a: u32, b: u32) -> bool {
    a == b || (b.wrapping_sub(a) < 0x8000_0000)
}

/// Helper returning current Unix epoch milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Frame size {0} exceeds maximum allowed {MAX_FRAME_SIZE} bytes")]
    FrameTooLarge(usize),
    #[error("MessagePack encode error: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("MessagePack decode error: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
    #[error("Invalid connection ticket: {0}")]
    InvalidTicket(String),
    #[error("Invalid datagram packet: {0}")]
    InvalidDatagram(String),
}

// ---------------------------------------------------------------------------
// Network Candidates & Virtual Overlay IP Support
// ---------------------------------------------------------------------------

/// Known External Virtual Networking / Overlay VPN providers recognized by ZeroTwo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayProvider {
    Tailscale,
    ZeroTier,
    EasyTier,
    WireGuard,
    #[serde(alias = "zero_two_mesh")]
    GenericTun,
}

impl OverlayProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tailscale => "Tailscale",
            Self::ZeroTier => "ZeroTier",
            Self::EasyTier => "EasyTier",
            Self::WireGuard => "WireGuard",
            Self::GenericTun => "VirtualTUN",
        }
    }
}

/// Classification of a candidate UDP socket address for P2P dialing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CandidateKind {
    /// Physical LAN subnet address (e.g. `192.168.x.x`, `10.x.x.x` on `en0` / `Ethernet`).
    Lan,
    /// Virtual Overlay Network IP (Tailscale `100.64.0.0/10` / `fd7a:115c:a1e0::/48`,
    /// ZeroTier `zt*`, EasyTier, WireGuard). Bypasses strict double-symmetric NATs with zero VPS cost.
    VirtualOverlay { provider: OverlayProvider },
    /// Globally routable public IPv6 unicast address (`2000::/3`).
    PublicIpv6,
    /// Public IPv4:Port mapped via STUN binding discovery.
    StunReflexive { symmetric_nat_hint: bool },
}

impl CandidateKind {
    /// Lower priority score is dialed first during parallel P2P connection racing.
    pub fn priority_rank(&self) -> u8 {
        match self {
            Self::Lan => 1,
            Self::PublicIpv6 => 2,
            Self::VirtualOverlay { .. } => 3,
            Self::StunReflexive {
                symmetric_nat_hint: false,
            } => 4,
            Self::StunReflexive {
                symmetric_nat_hint: true,
            } => 5,
        }
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::Lan => "LAN Direct".to_string(),
            Self::VirtualOverlay { provider } => format!("Virtual Overlay ({})", provider.as_str()),
            Self::PublicIpv6 => "Public IPv6 Direct".to_string(),
            Self::StunReflexive {
                symmetric_nat_hint: false,
            } => "STUN P2P (Cone NAT)".to_string(),
            Self::StunReflexive {
                symmetric_nat_hint: true,
            } => "STUN P2P (Symmetric NAT)".to_string(),
        }
    }
}

mod wire_socket_addr {
    use std::fmt;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use serde::Serializer;
    use serde::de::{self, Deserializer, MapAccess, Visitor};

    pub fn serialize<S>(addr: &SocketAddr, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&addr.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SocketAddr, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum LegacyV4Payload {
            Tuple(([u8; 4], u16)),
        }

        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum LegacyV6Payload {
            Tuple2(([u8; 16], u16)),
            Tuple4(([u8; 16], u16, u32, u32)),
        }

        struct WireSocketAddrVisitor;

        impl<'de> Visitor<'de> for WireSocketAddrVisitor {
            type Value = SocketAddr;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a socket address string or binary V4/V6 map")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                v.parse::<SocketAddr>().map_err(de::Error::custom)
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let s = std::str::from_utf8(v).map_err(de::Error::custom)?;
                s.parse::<SocketAddr>().map_err(de::Error::custom)
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let Some(variant) = map.next_key::<String>()? else {
                    return Err(de::Error::custom("empty SocketAddr map"));
                };
                let parsed = match variant.as_str() {
                    "V4" => {
                        let LegacyV4Payload::Tuple((octets, port)) = map.next_value()?;
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port))
                    }
                    "V6" => match map.next_value::<LegacyV6Payload>()? {
                        LegacyV6Payload::Tuple2((octets, port)) => {
                            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0))
                        }
                        LegacyV6Payload::Tuple4((octets, port, flowinfo, scope_id)) => {
                            SocketAddr::V6(SocketAddrV6::new(
                                Ipv6Addr::from(octets),
                                port,
                                flowinfo,
                                scope_id,
                            ))
                        }
                    },
                    other => {
                        return Err(de::Error::unknown_variant(other, &["V4", "V6"]));
                    }
                };
                Ok(parsed)
            }
        }

        deserializer.deserialize_any(WireSocketAddrVisitor)
    }
}

/// A reachable candidate UDP endpoint advertised by a ZeroTwo node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateAddr {
    #[serde(with = "wire_socket_addr")]
    pub addr: SocketAddr,
    pub kind: CandidateKind,
    pub interface_name: Option<String>,
}

/// Zero-config LAN / local-subnet discovered ZeroTwo agent descriptor (never exposes `pairing_token`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoveredPeer {
    pub device_name: String,
    pub os: String,
    pub arch: String,
    pub quic_port: u16,
    pub cert_fingerprint: String,
    pub permission: PermissionLevel,
    #[serde(with = "wire_socket_addr")]
    pub primary_addr: SocketAddr,
    pub candidates: Vec<CandidateAddr>,
}

/// Compact shareable P2P connection ticket (`zt1_<base64url>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionTicket {
    pub version: u8,
    pub device_name: String,
    /// SHA-256 hex fingerprint of the agent's self-signed TLS certificate DER.
    /// `None` is permitted only for direct `IP:Port` + `pairing_token` dialing where the peer
    /// authenticates via token after the TLS handshake.
    pub cert_fingerprint: Option<String>,
    /// Session authentication secret required during post-TLS `Authenticate` RPC.
    pub pairing_token: String,
    /// Optional static X25519 public key used for end-to-end encrypted serverless rendezvous signaling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x25519_pubkey: Option<[u8; 32]>,
    /// Optional serverless rendezvous room identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_room: Option<String>,
    /// Optional credential-free WSS origin, checked against the controller's local configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_broker: Option<String>,
    /// Optional 16-hex-char SHA-256 signaling namespace tag derived from the host's `mesh_key`
    /// (never exposes the plaintext passphrase) so controller & host rooms sync automatically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_ns: Option<String>,
    /// Candidate addresses (LAN, Virtual Overlay IPs, Public IPv6, STUN IPv4).
    pub candidates: Vec<CandidateAddr>,
    pub issued_at_unix_ms: u64,
}

impl ConnectionTicket {
    pub const PREFIX: &'static str = "ad1_";
    pub const LEGACY_PREFIX: &'static str = "zt1_";

    /// Construct a lightweight direct-dial ticket for Virtual Overlay IP or LAN `IP:Port`.
    pub fn from_direct_addr(
        addr: SocketAddr,
        kind: CandidateKind,
        pairing_token: impl Into<String>,
        cert_fingerprint: Option<String>,
    ) -> Self {
        Self {
            version: 1,
            device_name: addr.to_string(),
            cert_fingerprint,
            pairing_token: pairing_token.into(),
            x25519_pubkey: None,
            rendezvous_room: None,
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates: vec![CandidateAddr {
                addr,
                kind,
                interface_name: None,
            }],
            issued_at_unix_ms: now_unix_ms(),
        }
    }

    pub fn encode(&self) -> Result<String, ProtoError> {
        let json =
            serde_json::to_vec(self).map_err(|e| ProtoError::InvalidTicket(e.to_string()))?;
        Ok(format!("{}{}", Self::PREFIX, URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn decode(raw: &str) -> Result<Self, ProtoError> {
        let trimmed = raw.trim();
        let payload = trimmed
            .strip_prefix(Self::PREFIX)
            .or_else(|| trimmed.strip_prefix(Self::LEGACY_PREFIX))
            .ok_or_else(|| {
                ProtoError::InvalidTicket("missing 'ad1_' (or legacy 'zt1_') prefix".into())
            })?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|e| ProtoError::InvalidTicket(format!("base64 decode failed: {e}")))?;
        let ticket: Self = serde_json::from_slice(&bytes)
            .map_err(|e| ProtoError::InvalidTicket(format!("json parse failed: {e}")))?;
        if ticket.version != 1 {
            return Err(ProtoError::InvalidTicket(format!(
                "unsupported ticket version {}",
                ticket.version
            )));
        }
        if ticket.pairing_token.trim().is_empty() {
            return Err(ProtoError::InvalidTicket(
                "ticket pairing_token cannot be empty".into(),
            ));
        }
        Ok(ticket)
    }

    /// Return candidates sorted in optimal dialing priority order (deduplicating identical `SocketAddr`s).
    pub fn sorted_candidates(&self) -> Vec<CandidateAddr> {
        let mut list = Vec::with_capacity(self.candidates.len());
        let mut seen = Vec::with_capacity(self.candidates.len());
        for c in &self.candidates {
            if !seen.contains(&c.addr) {
                seen.push(c.addr);
                list.push(c.clone());
            }
        }
        list.sort_by_key(|c| c.kind.priority_rank());
        list
    }

    /// Filter only Virtual Overlay Network candidates (Tailscale, ZeroTier, EasyTier, WireGuard).
    pub fn virtual_overlay_candidates(&self) -> Vec<CandidateAddr> {
        self.candidates
            .iter()
            .filter(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            .cloned()
            .collect()
    }
}

/// Plaintext signaling payload encrypted inside `EncryptedRendezvousEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RendezvousMessage {
    /// Controller announces its fresh STUN/Virtual/LAN/IPv6 candidates and ephemeral X25519 return key.
    DialOffer {
        session_nonce: String,
        controller_ephemeral_pubkey: [u8; 32],
        controller_candidates: Vec<CandidateAddr>,
    },
    /// Agent replies with its fresh STUN/Virtual/LAN/IPv6 candidates so both sides punch simultaneously.
    DialAnswer {
        session_nonce: String,
        device_name: String,
        cert_fingerprint: String,
        agent_candidates: Vec<CandidateAddr>,
    },
}

/// X25519 + ChaCha20-Poly1305 encrypted envelope transmitted over public serverless signaling channels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedRendezvousEnvelope {
    pub version: u8,
    pub sender_ephemeral_pubkey: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Permission, Origin Source, System & UI Tree Metadata
// ---------------------------------------------------------------------------

/// Fine-grained safety permission level enforced on the controlled agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PermissionLevel {
    /// Only screenshots, window listing, UI tree inspection, and system status allowed.
    ObserveOnly,
    /// Screenshots + mouse/keyboard/clipboard/window focus allowed (no arbitrary shell or file writes).
    ControlInput,
    /// Full AI & human remote access including shell command execution and file read/write.
    #[default]
    FullAccess,
}

/// Originator of a control request (used for Human-AI co-pilot overlay & Kill Switch gating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ActionSource {
    #[default]
    AiMcp,
    HumanGui,
    Cli,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: u32,
    pub name: String,
    pub is_primary: bool,
    /// Logical OS desktop origin X (can be negative on multi-monitor setups).
    pub logical_x: i32,
    /// Logical OS desktop origin Y.
    pub logical_y: i32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub scale_factor: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowSummary {
    pub id: u32,
    pub pid: u32,
    pub title: String,
    pub app_name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub is_minimized: bool,
    pub is_focused: bool,
}

/// Native Accessibility UI element node (macOS `AXUIElement` / Windows `UIAutomation` / Window bounds).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiNode {
    pub role: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// Precomputed center logical desktop X coordinate for zero-screenshot precision clicking.
    pub center_x: i32,
    /// Precomputed center logical desktop Y coordinate.
    pub center_y: i32,
    pub enabled: bool,
    pub focused: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub monitors: Vec<MonitorInfo>,
    pub virtual_ips: Vec<CandidateAddr>,
    pub permission: PermissionLevel,
    pub kill_switch_tripped: bool,
    pub kill_switch_reason: Option<String>,
    pub screen_recording_granted: bool,
    pub accessibility_granted: bool,
}

/// Co-pilot audit & overlay events streamed to the Human GUI so humans can watch AI actions in real time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: AgentEventKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEventKind {
    AiPointerTarget {
        monitor_id: Option<u32>,
        logical_x: i32,
        logical_y: i32,
        action: String,
    },
    AiToolInvoked {
        tool: String,
        summary: String,
    },
    KillSwitchChanged {
        tripped: bool,
        reason: Option<String>,
    },
    ClientAuthenticated {
        client_name: String,
        remote_addr: String,
    },
}

// ---------------------------------------------------------------------------
// Screen Capture, Video Streaming, Mouse, Keyboard & System RPC Commands
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    #[default]
    Webp,
    Jpeg,
    Png,
}

impl ImageFormat {
    pub fn mime_type(&self) -> &'static str {
        match self {
            Self::Webp => "image/webp",
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
        }
    }
}

/// Codec carried inside live remote desktop media datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LiveMediaCodec {
    #[default]
    Jpeg,
    Webp,
    H264AnnexB,
    HevcAnnexB,
}

impl LiveMediaCodec {
    pub fn to_flag_bits(self) -> u16 {
        match self {
            Self::Jpeg => 0,
            Self::Webp => 1,
            Self::H264AnnexB => 2,
            Self::HevcAnnexB => 3,
        }
    }

    pub fn from_flag_bits(flags: u16) -> Self {
        match (flags >> 1) & 0x03 {
            0 => Self::Jpeg,
            1 => Self::Webp,
            2 => Self::H264AnnexB,
            _ => Self::HevcAnnexB,
        }
    }

    pub fn to_wire_byte(self) -> u8 {
        match self {
            Self::Jpeg => 0,
            Self::Webp => 1,
            Self::H264AnnexB => 2,
            Self::HevcAnnexB => 3,
        }
    }

    pub fn from_wire_byte(b: u8) -> Self {
        match b & 0x03 {
            0 => Self::Jpeg,
            1 => Self::Webp,
            2 => Self::H264AnnexB,
            _ => Self::HevcAnnexB,
        }
    }
}

/// Compact 1-byte remote OS system cursor shape synchronized in real time from the Controlled Host
/// (Windows & macOS) to the Controller WebView.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RemoteCursorShape {
    #[default]
    Default = 0,
    Pointer = 1,
    Text = 2,
    ResizeEW = 3,
    ResizeNS = 4,
    ResizeNWSE = 5,
    ResizeNESW = 6,
    Move = 7,
    Crosshair = 8,
    NotAllowed = 9,
    Wait = 10,
    Progress = 11,
    Grab = 12,
    Grabbing = 13,
    Help = 14,
    Hidden = 15,
    ResizeCol = 16,
    ResizeRow = 17,
}

impl RemoteCursorShape {
    /// Sentinel wire value indicating no cursor update is carried in a binary header.
    pub const WIRE_UNSPECIFIED: u8 = 0xFF;

    #[inline]
    pub const fn to_wire_byte(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Default),
            1 => Some(Self::Pointer),
            2 => Some(Self::Text),
            3 => Some(Self::ResizeEW),
            4 => Some(Self::ResizeNS),
            5 => Some(Self::ResizeNWSE),
            6 => Some(Self::ResizeNESW),
            7 => Some(Self::Move),
            8 => Some(Self::Crosshair),
            9 => Some(Self::NotAllowed),
            10 => Some(Self::Wait),
            11 => Some(Self::Progress),
            12 => Some(Self::Grab),
            13 => Some(Self::Grabbing),
            14 => Some(Self::Help),
            15 => Some(Self::Hidden),
            16 => Some(Self::ResizeCol),
            17 => Some(Self::ResizeRow),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_css_cursor(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Pointer => "pointer",
            Self::Text => "text",
            Self::ResizeEW => "ew-resize",
            Self::ResizeNS => "ns-resize",
            Self::ResizeNWSE => "nwse-resize",
            Self::ResizeNESW => "nesw-resize",
            Self::Move => "move",
            Self::Crosshair => "crosshair",
            Self::NotAllowed => "not-allowed",
            Self::Wait => "wait",
            Self::Progress => "progress",
            Self::Grab => "grab",
            Self::Grabbing => "grabbing",
            Self::Help => "help",
            Self::Hidden => "none",
            Self::ResizeCol => "col-resize",
            Self::ResizeRow => "row-resize",
        }
    }
}

/// Which coordinate space a mouse target `(x, y)` is expressed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoordSpace {
    /// Pixel coordinates on the most recently captured AI screenshot (`0..image_width`, `0..image_height`).
    /// Automatically mapped by the agent back to logical OS coordinates (handles Retina 2x / Windows 150% DPI).
    #[default]
    Screenshot,
    /// Direct OS logical desktop coordinates.
    Logical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonKind {
    #[default]
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MouseCommand {
    Move {
        x: f64,
        y: f64,
        coord_space: CoordSpace,
        monitor_id: Option<u32>,
    },
    Click {
        x: f64,
        y: f64,
        button: MouseButtonKind,
        double: bool,
        coord_space: CoordSpace,
        monitor_id: Option<u32>,
    },
    ButtonState {
        x: f64,
        y: f64,
        button: MouseButtonKind,
        pressed: bool,
        coord_space: CoordSpace,
        monitor_id: Option<u32>,
    },
    Drag {
        from_x: f64,
        from_y: f64,
        to_x: f64,
        to_y: f64,
        button: MouseButtonKind,
        coord_space: CoordSpace,
        monitor_id: Option<u32>,
    },
    Scroll {
        /// Horizontal scroll ticks/lines.
        delta_x: i32,
        /// Vertical scroll ticks/lines (negative = scroll down, positive = scroll up).
        delta_y: i32,
        x: Option<f64>,
        y: Option<f64>,
        coord_space: CoordSpace,
        monitor_id: Option<u32>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum KeyboardCommand {
    /// Type arbitrary Unicode text (supports Chinese/CJK via automatic clipboard paste fallback).
    TypeText {
        text: String,
        /// Force clipboard paste mode (`Cmd+V` on macOS / `Ctrl+V` on Windows) even for ASCII.
        prefer_clipboard: bool,
    },
    /// Press and release a single named key (e.g. `"enter"`, `"tab"`, `"escape"`, `"backspace"`, `"up"`).
    KeyTap { key: String },
    /// Explicit press or release for human real-time desktop sessions.
    KeyState { key: String, pressed: bool },
    /// Trigger a key combination chord (e.g. `["cmd", "l"]`, `["ctrl", "shift", "esc"]`).
    Hotkey { keys: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropFile {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DropAction {
    Upload(Vec<DropFile>),
    TakeDrag,
    CopiedFiles,
}

/// Optional initial live-stream settings piggybacked inside `RpcRequest::Authenticate`
/// so compatible agents start screen capture + hardware H.264 encoding immediately upon
/// authentication (eliminating 1 full RTT before Frame 0). Older agents ignore this field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialLiveStreamConfig {
    pub monitor_id: Option<u32>,
    pub fps: u8,
    pub max_dimension: u32,
    pub quality: u8,
    pub codec: LiveMediaCodec,
    #[serde(default)]
    pub prefer_uni_stream: bool,
    #[serde(default)]
    pub hide_cursor: bool,
    #[serde(default)]
    pub supports_gop_stream: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum RpcRequest {
    Authenticate {
        pairing_token: String,
        client_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_stream: Option<InitialLiveStreamConfig>,
    },
    Ping {
        client_time_ms: u64,
    },
    GetSystemInfo,
    CaptureScreen {
        monitor_id: Option<u32>,
        /// Resize longest edge to at most `max_dimension` (default `1568` for VLM clarity & low token cost).
        max_dimension: Option<u32>,
        format: ImageFormat,
        /// JPEG quality `1..=100` (default `80`).
        quality: u8,
    },
    InspectUiTree {
        app_name: Option<String>,
        max_depth: u8,
    },
    MouseAction {
        command: MouseCommand,
        #[serde(default)]
        source: ActionSource,
    },
    KeyboardAction {
        command: KeyboardCommand,
        #[serde(default)]
        source: ActionSource,
    },
    ListWindows,
    FocusWindow {
        window_id: Option<u32>,
        app_name: Option<String>,
        title_contains: Option<String>,
        #[serde(default)]
        source: ActionSource,
    },
    ClipboardGet,
    ClipboardSet {
        text: String,
        #[serde(default)]
        source: ActionSource,
    },
    ExecShell {
        command: String,
        cwd: Option<String>,
        timeout_secs: u64,
        max_output_bytes: Option<usize>,
        #[serde(default)]
        source: ActionSource,
    },
    /// Dedicated bidirectional stream: manifest, ready, raw bytes, completion.
    FileDrop {
        action: DropAction,
    },
    FileRead {
        path: String,
        offset: u64,
        max_bytes: usize,
    },
    FileWrite {
        path: String,
        bytes: Vec<u8>,
        append: bool,
        create_dirs: bool,
        #[serde(default)]
        source: ActionSource,
    },
    SetKillSwitch {
        tripped: bool,
        reason: Option<String>,
        #[serde(default)]
        source: ActionSource,
    },
    ConfigureLiveStream {
        enabled: bool,
        monitor_id: Option<u32>,
        fps: u8,
        max_dimension: u32,
        quality: u8,
        codec: LiveMediaCodec,
        #[serde(default)]
        prefer_uni_stream: bool,
        /// Suppress the remote pointer for this viewer, including cursor-only
        /// frames. Older clients omit this field and still receive the cursor.
        #[serde(default)]
        hide_cursor: bool,
        /// Negotiates per-GOP persistent QUIC unidirectional media streams (`ZTG1`) when both
        /// peers support it. Defaults to `false` for 100% bidirectional compatibility with `v0.7.9`.
        #[serde(default)]
        supports_gop_stream: bool,
    },
    /// Picture Loss Indication (PLI): asks agent to emit an immediate full IDR/Keyframe.
    RequestKeyFrame,
    /// Atomically release all held remote keyboard keys and mouse buttons (e.g. on controller window blur).
    ReleaseAllInputs {
        #[serde(default)]
        source: ActionSource,
    },
    PollEvents {
        since_seq: u64,
    },
    /// Legacy in-band P2P NAT traversal upgrade over an authenticated external Virtual Overlay
    /// session: exchanges fresh LAN/IPv6/STUN UDP candidates and triggers simultaneous hole punching.
    ExchangeP2pCandidates {
        controller_candidates: Vec<CandidateAddr>,
    },
    /// In-band authenticated Direct UDP P2P hot-upgrade handshake over a high-RTT external Virtual
    /// Overlay (`Tailscale` DERP / `ZeroTier` Planet / `EasyTier`): exchanges physical LAN /
    /// Global IPv6 / STUN UDP candidates, triggers simultaneous CGNAT port-window hole punching,
    /// and returns the Agent's physical candidates + pinned TLS fingerprint.
    NegotiateDirectP2p {
        controller_candidates: Vec<CandidateAddr>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcResponse {
    AuthOk {
        system: SystemInfo,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        live_stream_started: bool,
    },
    Pong {
        client_time_ms: u64,
        agent_time_ms: u64,
    },
    SystemInfo(SystemInfo),
    ScreenFrame {
        monitor_id: u32,
        mime_type: String,
        image_bytes: Vec<u8>,
        image_width: u32,
        image_height: u32,
        logical_x: i32,
        logical_y: i32,
        logical_width: u32,
        logical_height: u32,
        scale_factor: f32,
    },
    UiTree {
        app_name: String,
        window_title: String,
        nodes: Vec<UiNode>,
    },
    MouseOk {
        mapped_logical_x: i32,
        mapped_logical_y: i32,
    },
    KeyboardOk,
    WindowList {
        windows: Vec<WindowSummary>,
    },
    WindowFocused {
        app_name: String,
        title: String,
    },
    ClipboardText {
        text: String,
    },
    ClipboardOk,
    ShellOutput {
        exit_code: i32,
        stdout: String,
        stderr: String,
        timed_out: bool,
        truncated: bool,
    },
    FileDropReady {
        files: Vec<DropFile>,
    },
    FileDropComplete,
    FileData {
        bytes: Vec<u8>,
        total_size: u64,
        eof: bool,
    },
    FileWriteOk {
        bytes_written: usize,
    },
    KillSwitchState {
        tripped: bool,
        reason: Option<String>,
    },
    LiveStreamConfigured {
        enabled: bool,
        fps: u8,
    },
    KeyFrameRequested,
    InputsReleased,
    Events {
        latest_seq: u64,
        events: Vec<AgentEvent>,
        /// A Windows foreground or pointer target has higher integrity than
        /// the input sender. This is a risk indicator, not an OS error code.
        #[serde(default)]
        higher_integrity_window: bool,
    },
    P2pCandidates {
        agent_candidates: Vec<CandidateAddr>,
    },
    DirectP2pNegotiated {
        accepted: bool,
        cert_fingerprint: String,
        agent_candidates: Vec<CandidateAddr>,
    },
    Error {
        code: String,
        message: String,
    },
}

// ---------------------------------------------------------------------------
// QUIC Datagram Plane: 60fps Low-Latency Media Chunks & Fast Pointer Updates
// ---------------------------------------------------------------------------

pub const DGRAM_TAG_MEDIA_CHUNK: u8 = 0x01;
pub const DGRAM_TAG_FAST_POINTER: u8 = 0x02;
pub const DGRAM_TAG_CURSOR_SHAPE: u8 = 0x03;
pub const DGRAM_TAG_CURSOR_POSITION: u8 = 0x04;
pub const DGRAM_TAG_MEDIA_STATS: u8 = 0x05;
pub const DGRAM_TAG_MEDIA_PIPELINE: u8 = 0x06;
pub const DGRAM_TAG_FAST_SCROLL: u8 = 0x07;

/// Separate from the fixed seven-byte stats packet so older controllers still
/// get the original FPS counters. Never transmit images or host identifiers.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct MediaPipeline {
    pub capture: String,
    pub encoder: String,
    pub conversion: String,
    pub fallback_reason: Option<String>,
}

impl MediaPipeline {
    pub fn encode(&self) -> Bytes {
        let clean = |s: &str, limit| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(limit)
                .collect::<String>()
        };
        let compact = Self {
            capture: clean(&self.capture, 32),
            encoder: clean(&self.encoder, 72),
            conversion: clean(&self.conversion, 32),
            fallback_reason: self.fallback_reason.as_deref().map(|s| clean(s, 128)),
        };
        let mut packet = vec![DGRAM_TAG_MEDIA_PIPELINE];
        rmp_serde::encode::write(&mut packet, &compact).expect("string fields serialize");
        packet.into()
    }

    pub fn decode(packet: &[u8]) -> Option<Self> {
        let [DGRAM_TAG_MEDIA_PIPELINE, payload @ ..] = packet else {
            return None;
        };
        if payload.len() > 1100 {
            return None;
        }
        rmp_serde::from_slice(payload).ok()
    }
}

/// One sample per second, independent of the video frame sequence.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MediaStatsDatagram {
    pub captured: u8,
    pub encoded: u8,
    pub encode_ms: u16,
    pub blocked_ms: u16,
}

impl MediaStatsDatagram {
    pub fn encode(self) -> Bytes {
        let mut buf = BytesMut::with_capacity(7);
        buf.put_u8(DGRAM_TAG_MEDIA_STATS);
        buf.put_u8(self.captured);
        buf.put_u8(self.encoded);
        buf.put_u16(self.encode_ms);
        buf.put_u16(self.blocked_ms);
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let &[DGRAM_TAG_MEDIA_STATS, captured, encoded, a, b, c, d] = buf else {
            return None;
        };
        Some(Self {
            captured,
            encoded,
            encode_ms: u16::from_be_bytes([a, b]),
            blocked_ms: u16::from_be_bytes([c, d]),
        })
    }
}

/// 15-byte compact wire header prepended to QUIC Datagrams for low-latency media frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaDatagramHeader {
    pub frame_id: u32,
    pub chunk_index: u16,
    pub total_chunks: u16,
    /// Bit 0: Keyframe (IDR), Bits 1..=2: `LiveMediaCodec`.
    pub flags: u16,
    pub width: u16,
    pub height: u16,
}

impl MediaDatagramHeader {
    pub const LEN: usize = 15; // 1-byte tag + 14-byte fields

    pub fn new(
        frame_id: u32,
        chunk_index: u16,
        total_chunks: u16,
        keyframe: bool,
        codec: LiveMediaCodec,
        width: u16,
        height: u16,
    ) -> Self {
        let mut flags = (codec.to_flag_bits() & 0x03) << 1;
        if keyframe {
            flags |= 0x01;
        }
        Self {
            frame_id,
            chunk_index,
            total_chunks,
            flags,
            width,
            height,
        }
    }

    pub fn is_keyframe(&self) -> bool {
        (self.flags & 0x01) != 0
    }

    pub fn codec(&self) -> LiveMediaCodec {
        LiveMediaCodec::from_flag_bits(self.flags)
    }

    pub fn encode_into(&self, out: &mut BytesMut) {
        out.put_u8(DGRAM_TAG_MEDIA_CHUNK);
        out.put_u32(self.frame_id);
        out.put_u16(self.chunk_index);
        out.put_u16(self.total_chunks);
        out.put_u16(self.flags);
        out.put_u16(self.width);
        out.put_u16(self.height);
    }

    pub fn decode(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < Self::LEN || buf[0] != DGRAM_TAG_MEDIA_CHUNK {
            return None;
        }
        let header = Self {
            frame_id: u32::from_be_bytes(buf[1..5].try_into().ok()?),
            chunk_index: u16::from_be_bytes(buf[5..7].try_into().ok()?),
            total_chunks: u16::from_be_bytes(buf[7..9].try_into().ok()?),
            flags: u16::from_be_bytes(buf[9..11].try_into().ok()?),
            width: u16::from_be_bytes(buf[11..13].try_into().ok()?),
            height: u16::from_be_bytes(buf[13..15].try_into().ok()?),
        };
        if header.total_chunks == 0
            || header.total_chunks > MAX_MEDIA_FRAME_CHUNKS
            || header.chunk_index >= header.total_chunks
        {
            return None;
        }
        Some((header, &buf[Self::LEN..]))
    }
}

/// Split an encoded video/image frame into MTU-safe QUIC Datagram packets.
pub fn fragment_media_frame(
    frame_id: u32,
    keyframe: bool,
    codec: LiveMediaCodec,
    width: u16,
    height: u16,
    payload: &[u8],
    max_chunk_payload: usize,
) -> Result<Vec<Bytes>, ProtoError> {
    let chunk_cap = max_chunk_payload.max(64);
    let slices: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(chunk_cap).collect()
    };
    if slices.len() > usize::from(MAX_MEDIA_FRAME_CHUNKS) {
        return Err(ProtoError::InvalidDatagram(format!(
            "frame requires {} chunks, exceeding MAX_MEDIA_FRAME_CHUNKS ({MAX_MEDIA_FRAME_CHUNKS})",
            slices.len()
        )));
    }
    let total_chunks = slices.len() as u16;
    let mut packets = Vec::with_capacity(slices.len());
    for (idx, part) in slices.into_iter().enumerate() {
        let hdr = MediaDatagramHeader::new(
            frame_id,
            idx as u16,
            total_chunks,
            keyframe,
            codec,
            width,
            height,
        );
        let mut buf = BytesMut::with_capacity(MediaDatagramHeader::LEN + part.len());
        hdr.encode_into(&mut buf);
        buf.extend_from_slice(part);
        packets.push(buf.freeze());
    }
    Ok(packets)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledMediaFrame {
    pub frame_id: u32,
    pub keyframe: bool,
    pub codec: LiveMediaCodec,
    pub width: u16,
    pub height: u16,
    pub data: Vec<u8>,
}

/// Lock-free-friendly bounded reassembler for out-of-order QUIC media datagrams.
///
/// Never blocks newer frames if an older frame loses a UDP packet (zero head-of-line blocking).
#[derive(Debug)]
pub struct MediaFrameReassembler {
    max_inflight_frames: usize,
    highest_completed_frame: Option<u32>,
    inflight: BTreeMap<u32, PartialFrame>,
    pub dropped_frames: u64,
}

#[derive(Debug)]
struct PartialFrame {
    header: MediaDatagramHeader,
    chunks: Vec<Option<Vec<u8>>>,
    received_count: u16,
}

impl Default for MediaFrameReassembler {
    fn default() -> Self {
        Self::new(6)
    }
}

impl MediaFrameReassembler {
    pub fn new(max_inflight_frames: usize) -> Self {
        Self {
            max_inflight_frames: max_inflight_frames.max(2),
            highest_completed_frame: None,
            inflight: BTreeMap::new(),
            dropped_frames: 0,
        }
    }

    pub fn push_datagram(&mut self, packet: &[u8]) -> Option<ReassembledMediaFrame> {
        let (hdr, payload) = MediaDatagramHeader::decode(packet)?;

        // Drop late chunks belonging to frames older than or equal to an already rendered frame
        // using RFC 1982 wraparound-safe 32-bit serial comparison (`u32::MAX -> 0`).
        if let Some(done_id) = self.highest_completed_frame
            && seq_is_older_or_equal(hdr.frame_id, done_id)
        {
            return None;
        }

        let entry = self
            .inflight
            .entry(hdr.frame_id)
            .or_insert_with(|| PartialFrame {
                header: hdr,
                chunks: vec![None; hdr.total_chunks as usize],
                received_count: 0,
            });

        if entry.header.total_chunks != hdr.total_chunks {
            return None;
        }

        let slot = &mut entry.chunks[hdr.chunk_index as usize];
        if slot.is_none() {
            *slot = Some(payload.to_vec());
            entry.received_count += 1;
        }

        if entry.received_count == entry.header.total_chunks {
            let completed = self.inflight.remove(&hdr.frame_id)?;
            // Evict any older incomplete frames (wraparound-safe) since a newer frame is now ready to render.
            let stale_ids: Vec<u32> = self
                .inflight
                .keys()
                .copied()
                .filter(|&fid| seq_is_older_or_equal(fid, hdr.frame_id))
                .collect();
            for stale in stale_ids {
                self.inflight.remove(&stale);
                self.dropped_frames += 1;
            }
            self.highest_completed_frame = Some(hdr.frame_id);

            let total_bytes: usize = completed
                .chunks
                .iter()
                .map(|c| c.as_ref().map_or(0, Vec::len))
                .sum();
            let mut data = Vec::with_capacity(total_bytes);
            for part in completed.chunks.into_iter().flatten() {
                data.extend_from_slice(&part);
            }
            return Some(ReassembledMediaFrame {
                frame_id: hdr.frame_id,
                keyframe: hdr.is_keyframe(),
                codec: hdr.codec(),
                width: hdr.width,
                height: hdr.height,
                data,
            });
        }

        while self.inflight.len() > self.max_inflight_frames {
            // Find the oldest frame in serial-number order (wraparound-safe)
            let oldest_id = self.inflight.keys().copied().find(|&candidate| {
                self.inflight
                    .keys()
                    .all(|&other| seq_is_older_or_equal(candidate, other))
            });
            if let Some(id) = oldest_id.or_else(|| self.inflight.keys().next().copied()) {
                self.inflight.remove(&id);
                self.dropped_frames += 1;
            }
        }

        None
    }
}

/// Ultra-low-latency unreliable mouse move packet over QUIC Datagram (17 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastPointerDatagram {
    pub seq: u32,
    pub monitor_id: u32,
    pub logical_x: i32,
    pub logical_y: i32,
}

impl FastPointerDatagram {
    pub const LEN: usize = 17;

    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(Self::LEN);
        buf.put_u8(DGRAM_TAG_FAST_POINTER);
        buf.put_u32(self.seq);
        buf.put_u32(self.monitor_id);
        buf.put_i32(self.logical_x);
        buf.put_i32(self.logical_y);
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != Self::LEN || buf[0] != DGRAM_TAG_FAST_POINTER {
            return None;
        }
        Some(Self {
            seq: u32::from_be_bytes(buf[1..5].try_into().ok()?),
            monitor_id: u32::from_be_bytes(buf[5..9].try_into().ok()?),
            logical_x: i32::from_be_bytes(buf[9..13].try_into().ok()?),
            logical_y: i32::from_be_bytes(buf[13..17].try_into().ok()?),
        })
    }
}

/// Host-to-viewer telemetry only, distinct from mouse input packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CursorPositionDatagram {
    pub seq: u32,
    pub x: i32,
    pub y: i32,
}

impl CursorPositionDatagram {
    pub fn encode(self) -> Bytes {
        let mut buf = BytesMut::with_capacity(13);
        buf.put_u8(DGRAM_TAG_CURSOR_POSITION);
        buf.put_u32(self.seq);
        buf.put_i32(self.x);
        buf.put_i32(self.y);
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != 13 || buf[0] != DGRAM_TAG_CURSOR_POSITION {
            return None;
        }
        Some(Self {
            seq: u32::from_be_bytes(buf[1..5].try_into().ok()?),
            x: i32::from_be_bytes(buf[5..9].try_into().ok()?),
            y: i32::from_be_bytes(buf[9..13].try_into().ok()?),
        })
    }
}

/// Compact 6-byte real-time cursor shape update packet for QUIC Datagram sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorShapeDatagram {
    pub seq: u32,
    pub shape: RemoteCursorShape,
}

impl CursorShapeDatagram {
    pub const LEN: usize = 6;

    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(Self::LEN);
        buf.put_u8(DGRAM_TAG_CURSOR_SHAPE);
        buf.put_u32(self.seq);
        buf.put_u8(self.shape.to_wire_byte());
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != Self::LEN || buf[0] != DGRAM_TAG_CURSOR_SHAPE {
            return None;
        }
        let seq = u32::from_be_bytes(buf[1..5].try_into().ok()?);
        let shape = RemoteCursorShape::from_wire_byte(buf[5])?;
        Some(Self { seq, shape })
    }
}

/// Compact 21-byte 0-RTT high-frequency trackpad / mouse wheel packet for QUIC Datagram sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastScrollDatagram {
    pub seq: u32,
    pub monitor_id: u32,
    pub logical_x: i32,
    pub logical_y: i32,
    pub delta_x: i16,
    pub delta_y: i16,
}

impl FastScrollDatagram {
    pub const LEN: usize = 21;

    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(Self::LEN);
        buf.put_u8(DGRAM_TAG_FAST_SCROLL);
        buf.put_u32(self.seq);
        buf.put_u32(self.monitor_id);
        buf.put_i32(self.logical_x);
        buf.put_i32(self.logical_y);
        buf.put_i16(self.delta_x);
        buf.put_i16(self.delta_y);
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != Self::LEN || buf[0] != DGRAM_TAG_FAST_SCROLL {
            return None;
        }
        Some(Self {
            seq: u32::from_be_bytes(buf[1..5].try_into().ok()?),
            monitor_id: u32::from_be_bytes(buf[5..9].try_into().ok()?),
            logical_x: i32::from_be_bytes(buf[9..13].try_into().ok()?),
            logical_y: i32::from_be_bytes(buf[13..17].try_into().ok()?),
            delta_x: i16::from_be_bytes(buf[17..19].try_into().ok()?),
            delta_y: i16::from_be_bytes(buf[19..21].try_into().ok()?),
        })
    }
}

// ---------------------------------------------------------------------------
// QUIC Unidirectional Stream Plane: Zero-Drop 60fps Dirty-Rect & H.264 Frames
// ---------------------------------------------------------------------------

pub const UNI_MEDIA_STREAM_MAGIC: &[u8; 4] = b"ZTM2";
/// Stream header magic for persistent per-GOP unidirectional media streams (`ZTG1`),
/// followed by sequential `[u32 big-endian frame_len][ZTM2 UniMediaFrame bytes]` packets.
pub const GOP_MEDIA_STREAM_MAGIC: &[u8; 4] = b"ZTG1";

/// A single dirty sub-rectangle (or full canvas when `x=0, y=0, w=width, h=height`)
/// inside a `UniMediaFrame`.
///
/// `data` is stored as ref-counted `Bytes` so `UniMediaFrame::decode_bytes` slices each
/// rectangle directly out of the received wire buffer (`Bytes::slice`) with zero heap copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub data: Bytes,
}

/// Compact binary media frame transmitted over a QUIC Unidirectional Stream (`ZTM2`),
/// eliminating multi-chunk UDP datagram loss (`(1 - p)^N`) while supporting
/// tile-merged dirty-rectangle incremental updates and backward-compatible real-time OS cursor sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniMediaFrame {
    pub frame_id: u32,
    pub codec: LiveMediaCodec,
    pub keyframe: bool,
    pub stationary_sharpen: bool,
    pub width: u16,
    pub height: u16,
    pub rects: Vec<MediaRect>,
    pub cursor_shape: Option<RemoteCursorShape>,
}

impl UniMediaFrame {
    pub const HEADER_LEN: usize = 16;
    pub const RECT_HEADER_LEN: usize = 12;

    pub const FLAG_KEYFRAME: u8 = 0x01;
    pub const FLAG_STATIONARY_SHARPEN: u8 = 0x02;
    pub const FLAG_HAS_CURSOR_SHAPE: u8 = 0x04;
    pub const FLAG_CURSOR_ONLY: u8 = 0x08;

    /// Build a 17-byte zero-rect cursor-only update frame so static screens reflect OS cursor
    /// transitions (e.g. window-border `ew-resize` / `ns-resize` / `nwse-resize` / `nesw-resize`)
    /// within <= 16ms without touching or re-encoding any desktop pixels.
    pub fn cursor_only(cursor_seq: u32, shape: RemoteCursorShape) -> Self {
        Self {
            frame_id: cursor_seq,
            codec: LiveMediaCodec::Jpeg,
            keyframe: false,
            stationary_sharpen: false,
            width: 0,
            height: 0,
            rects: Vec::new(),
            cursor_shape: Some(shape),
        }
    }

    #[inline]
    pub fn is_cursor_only(&self) -> bool {
        self.rects.is_empty() && self.cursor_shape.is_some()
    }

    pub fn encode(&self) -> Vec<u8> {
        let payload_bytes: usize = self
            .rects
            .iter()
            .map(|r| Self::RECT_HEADER_LEN + r.data.len())
            .sum();
        let trailer_len = usize::from(self.cursor_shape.is_some());
        let mut out = Vec::with_capacity(Self::HEADER_LEN + payload_bytes + trailer_len);
        out.extend_from_slice(UNI_MEDIA_STREAM_MAGIC);
        out.extend_from_slice(&self.frame_id.to_be_bytes());
        out.push(self.codec.to_wire_byte());
        let mut flags = 0u8;
        if self.keyframe {
            flags |= Self::FLAG_KEYFRAME;
        }
        if self.stationary_sharpen {
            flags |= Self::FLAG_STATIONARY_SHARPEN;
        }
        if self.cursor_shape.is_some() {
            flags |= Self::FLAG_HAS_CURSOR_SHAPE;
            if self.rects.is_empty() {
                flags |= Self::FLAG_CURSOR_ONLY;
            }
        }
        out.push(flags);
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        let count = self.rects.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&count.to_be_bytes());
        for r in self.rects.iter().take(count as usize) {
            out.extend_from_slice(&r.x.to_be_bytes());
            out.extend_from_slice(&r.y.to_be_bytes());
            out.extend_from_slice(&r.w.to_be_bytes());
            out.extend_from_slice(&r.h.to_be_bytes());
            out.extend_from_slice(&(r.data.len() as u32).to_be_bytes());
            out.extend_from_slice(&r.data);
        }
        if let Some(shape) = self.cursor_shape {
            out.push(shape.to_wire_byte());
        }
        out
    }

    /// Zero-copy decoder extracting every `MediaRect::data` via `Bytes::slice(...)` directly
    /// from `buf` without allocating or copying per-rectangle payloads.
    pub fn decode_bytes(buf: Bytes) -> Result<Self, ProtoError> {
        if buf.len() < Self::HEADER_LEN || &buf[0..4] != UNI_MEDIA_STREAM_MAGIC {
            return Err(ProtoError::InvalidDatagram(
                "invalid ZTM2 unidirectional media header".into(),
            ));
        }
        let frame_id = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        let codec = LiveMediaCodec::from_wire_byte(buf[8]);
        let flags = buf[9];
        let keyframe = (flags & Self::FLAG_KEYFRAME) != 0;
        let stationary_sharpen = (flags & Self::FLAG_STATIONARY_SHARPEN) != 0;
        let has_cursor_flag = (flags & Self::FLAG_HAS_CURSOR_SHAPE) != 0;
        let width = u16::from_be_bytes(buf[10..12].try_into().unwrap());
        let height = u16::from_be_bytes(buf[12..14].try_into().unwrap());
        let rect_count = u16::from_be_bytes(buf[14..16].try_into().unwrap()) as usize;
        if (!has_cursor_flag && rect_count == 0) || rect_count > 256 {
            return Err(ProtoError::InvalidDatagram(format!(
                "invalid UniMediaFrame rect_count {rect_count}"
            )));
        }
        let mut pos = Self::HEADER_LEN;
        let mut rects = Vec::with_capacity(rect_count);
        for _ in 0..rect_count {
            if pos + Self::RECT_HEADER_LEN > buf.len() {
                return Err(ProtoError::InvalidDatagram(
                    "truncated UniMediaFrame rect header".into(),
                ));
            }
            let x = u16::from_be_bytes(buf[pos..pos + 2].try_into().unwrap());
            let y = u16::from_be_bytes(buf[pos + 2..pos + 4].try_into().unwrap());
            let w = u16::from_be_bytes(buf[pos + 4..pos + 6].try_into().unwrap());
            let h = u16::from_be_bytes(buf[pos + 6..pos + 8].try_into().unwrap());
            let len = u32::from_be_bytes(buf[pos + 8..pos + 12].try_into().unwrap()) as usize;
            pos += Self::RECT_HEADER_LEN;
            if len > buf.len().saturating_sub(pos) {
                return Err(ProtoError::InvalidDatagram(
                    "truncated UniMediaFrame rect payload".into(),
                ));
            }
            rects.push(MediaRect {
                x,
                y,
                w,
                h,
                data: buf.slice(pos..pos + len),
            });
            pos += len;
        }
        let cursor_shape = if has_cursor_flag && pos < buf.len() {
            RemoteCursorShape::from_wire_byte(buf[pos])
        } else {
            None
        };
        if rect_count == 0 && cursor_shape.is_none() {
            return Err(ProtoError::InvalidDatagram(
                "cursor-only UniMediaFrame missing valid cursor shape byte".into(),
            ));
        }
        Ok(Self {
            frame_id,
            codec,
            keyframe,
            stationary_sharpen,
            width,
            height,
            rects,
            cursor_shape,
        })
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        Self::decode_bytes(Bytes::copy_from_slice(buf))
    }
}

/// Frame an encoded `ZTM2` [`UniMediaFrame`] for transmission on a persistent per-GOP
/// unidirectional QUIC stream (`ZTG1`).
///
/// The first frame written to a newly opened GOP stream sets `prepend_stream_magic = true`
/// (`[b"ZTG1"][u32 len][ZTM2 payload]`); subsequent delta frames on the same GOP stream set
/// `prepend_stream_magic = false` (`[u32 len][ZTM2 payload]`).
pub fn frame_gop_stream_packet(ztm2_bytes: &[u8], prepend_stream_magic: bool) -> Bytes {
    let prefix_len = if prepend_stream_magic { 8 } else { 4 };
    let mut out = BytesMut::with_capacity(prefix_len + ztm2_bytes.len());
    if prepend_stream_magic {
        out.extend_from_slice(GOP_MEDIA_STREAM_MAGIC);
    }
    out.put_u32(ztm2_bytes.len() as u32);
    out.extend_from_slice(ztm2_bytes);
    out.freeze()
}

/// Discriminates whether an incoming unidirectional media stream used the legacy `v0.7.9`
/// single-frame format (`ZTM2`) or a persistent per-GOP stream (`ZTG1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniMediaStreamKind {
    Empty,
    LegacySingleFrame,
    PersistentGop,
}

/// Incrementally decode incoming unidirectional media stream frames, transparently supporting both:
/// - **Legacy `v0.7.9` single-frame streams (`ZTM2`)** (including 17-byte `cursor_only` streams), and
/// - **Persistent per-GOP streams (`ZTG1`)**, pushing each frame to `on_frame` immediately as soon
///   as its `[u32 len][ZTM2 payload]` arrives without waiting for stream EOF.
///
/// If a persistent `ZTG1` GOP stream is `reset()` mid-frame (e.g., on PLI recovery or send backlog
/// HOL-blocking shedding), all already-delivered frames remain intact and the partial trailing
/// bytes are discarded cleanly (`Ok(UniMediaStreamKind::PersistentGop)`).
pub async fn drain_uni_media_stream<R, F, Fut>(
    mut reader: R,
    mut on_frame: F,
) -> Result<UniMediaStreamKind, ProtoError>
where
    R: AsyncRead + Unpin,
    F: FnMut(UniMediaStreamKind, UniMediaFrame) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut magic = [0u8; 4];
    let mut magic_read = 0usize;
    while magic_read < 4 {
        match reader.read(&mut magic[magic_read..]).await {
            Ok(0) => return Ok(UniMediaStreamKind::Empty),
            Ok(n) => magic_read += n,
            Err(e) if magic_read == 0 && e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(UniMediaStreamKind::Empty);
            }
            Err(_) => return Ok(UniMediaStreamKind::Empty),
        }
    }

    if &magic == UNI_MEDIA_STREAM_MAGIC {
        let mut buf = BytesMut::with_capacity(1024);
        buf.extend_from_slice(&magic);
        loop {
            if buf.len() > MAX_FRAME_SIZE {
                return Err(ProtoError::FrameTooLarge(buf.len()));
            }
            buf.reserve(16 * 1024);
            match reader.read_buf(&mut buf).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => return Ok(UniMediaStreamKind::LegacySingleFrame),
            }
        }
        if buf.len() > MAX_FRAME_SIZE {
            return Err(ProtoError::FrameTooLarge(buf.len()));
        }
        let frame = UniMediaFrame::decode_bytes(buf.freeze())?;
        let _ = on_frame(UniMediaStreamKind::LegacySingleFrame, frame).await;
        return Ok(UniMediaStreamKind::LegacySingleFrame);
    }

    if &magic == GOP_MEDIA_STREAM_MAGIC {
        loop {
            let mut len_buf = [0u8; 4];
            let mut hdr_read = 0usize;
            while hdr_read < 4 {
                match reader.read(&mut len_buf[hdr_read..]).await {
                    Ok(0) => return Ok(UniMediaStreamKind::PersistentGop),
                    Ok(n) => hdr_read += n,
                    Err(_) => return Ok(UniMediaStreamKind::PersistentGop),
                }
            }
            let frame_len = u32::from_be_bytes(len_buf) as usize;
            if !(UniMediaFrame::HEADER_LEN..=MAX_FRAME_SIZE).contains(&frame_len) {
                return Err(ProtoError::FrameTooLarge(frame_len));
            }
            let mut payload = BytesMut::with_capacity(frame_len.min(64 * 1024));
            let mut limited = (&mut reader).take(frame_len as u64);
            while payload.len() < frame_len {
                payload.reserve((frame_len - payload.len()).min(64 * 1024));
                match limited.read_buf(&mut payload).await {
                    Ok(0) | Err(_) => return Ok(UniMediaStreamKind::PersistentGop),
                    Ok(_) => {}
                }
            }
            let frame = UniMediaFrame::decode_bytes(payload.freeze())?;
            if !on_frame(UniMediaStreamKind::PersistentGop, frame).await {
                return Ok(UniMediaStreamKind::PersistentGop);
            }
        }
    }

    Err(ProtoError::InvalidDatagram(
        "invalid uni media stream magic".into(),
    ))
}

// ---------------------------------------------------------------------------
// Local IPC Bridge Messages (Shares 1 P2P QUIC Session across Tauri GUI + MCP)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderStats {
    pub target_fps: u8,
    pub submitted_fps: u16,
    pub drawn_fps: u16,
    pub width: u32,
    pub height: u32,
    pub codec: String,
    pub decoder_fallback: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceSnapshot {
    pub path: String,
    pub rtt_ms: f64,
    pub received_bytes: u64,
    pub media: Option<MediaStatsDatagram>,
    pub received_fps: Option<u8>,
    pub pipeline: Option<MediaPipeline>,
    pub render: Option<RenderStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ipc_op", rename_all = "snake_case")]
pub enum LocalIpcRequest {
    GetStatus,
    GetPerformance,
    ForwardRpc { request: RpcRequest },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ipc_status", rename_all = "snake_case")]
pub enum LocalIpcResponse {
    Performance {
        snapshot: Box<PerformanceSnapshot>,
    },
    Status {
        connected: bool,
        device_name: Option<String>,
        remote_addr: Option<String>,
        candidate_kind: Option<CandidateKind>,
    },
    Rpc {
        response: RpcResponse,
    },
    Error {
        message: String,
    },
}

// ---------------------------------------------------------------------------
// Length-Prefixed MessagePack Stream Framing
// ---------------------------------------------------------------------------

pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut frame = Vec::with_capacity(128);
    frame.extend_from_slice(&[0u8; 4]);
    rmp_serde::encode::write_named(&mut frame, msg)?;
    let payload_len = frame.len() - 4;
    if payload_len > MAX_FRAME_SIZE {
        return Err(ProtoError::FrameTooLarge(payload_len));
    }
    let len_bytes = (payload_len as u32).to_be_bytes();
    frame[0..4].copy_from_slice(&len_bytes);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, ProtoError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtoError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let decoded = rmp_serde::from_slice(&buf)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_privilege_hint_is_compatible_with_legacy_heartbeats() {
        #[derive(Serialize, Deserialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum OldReply {
            Events {
                latest_seq: u64,
                events: Vec<AgentEvent>,
            },
        }
        let old = OldReply::Events {
            latest_seq: 7,
            events: vec![],
        };
        let bytes = rmp_serde::to_vec_named(&old).unwrap();
        assert!(matches!(
            rmp_serde::from_slice::<RpcResponse>(&bytes).unwrap(),
            RpcResponse::Events {
                latest_seq: 7,
                higher_integrity_window: false,
                ..
            }
        ));
        let new = RpcResponse::Events {
            latest_seq: 8,
            events: vec![],
            higher_integrity_window: true,
        };
        let bytes = rmp_serde::to_vec_named(&new).unwrap();
        assert!(matches!(
            rmp_serde::from_slice::<OldReply>(&bytes).unwrap(),
            OldReply::Events { latest_seq: 8, .. }
        ));
    }

    #[test]
    fn pipeline_diagnostics_are_bounded_and_independent_of_legacy_stats() {
        let info = MediaPipeline {
            capture: "Windows Graphics Capture".into(),
            encoder: "Intel® Quick Sync".into(),
            conversion: "D3D11 BGRA → NV12".into(),
            fallback_reason: Some("测试\n".repeat(1000)),
        };
        let bytes = info.encode();
        assert!(bytes.len() < 1200);
        let decoded = MediaPipeline::decode(&bytes).unwrap();
        assert_eq!(decoded.encoder, info.encoder);
        assert_eq!(decoded.fallback_reason.unwrap().chars().count(), 128);
        assert!(MediaStatsDatagram::decode(&bytes).is_none());
        assert!(MediaPipeline::decode(&bytes[..bytes.len() - 1]).is_none());
        assert!(MediaPipeline::decode(&[DGRAM_TAG_MEDIA_STATS, 60, 59, 0, 2, 0, 0]).is_none());
    }

    #[test]
    fn ticket_roundtrip_validation_and_candidate_priority() {
        let ticket = ConnectionTicket {
            version: 1,
            device_name: "win-cloud".into(),
            cert_fingerprint: Some("abcdef0123456789".into()),
            pairing_token: "secret123".into(),
            x25519_pubkey: Some([7u8; 32]),
            rendezvous_room: Some("room-xyz".into()),
            rendezvous_broker: Some("wss://apusdesk.alienware.eu.org".into()),
            rendezvous_ns: Some("a1b2c3d4e5f60718".into()),
            candidates: vec![
                CandidateAddr {
                    addr: "203.0.113.10:54321".parse().unwrap(),
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: true,
                    },
                    interface_name: None,
                },
                CandidateAddr {
                    addr: "100.88.12.5:19020".parse().unwrap(),
                    kind: CandidateKind::VirtualOverlay {
                        provider: OverlayProvider::Tailscale,
                    },
                    interface_name: Some("utun4".into()),
                },
                CandidateAddr {
                    addr: "192.168.1.20:19020".parse().unwrap(),
                    kind: CandidateKind::Lan,
                    interface_name: Some("en0".into()),
                },
                // Duplicate address should be deduplicated
                CandidateAddr {
                    addr: "100.88.12.5:19020".parse().unwrap(),
                    kind: CandidateKind::Lan,
                    interface_name: Some("dup".into()),
                },
            ],
            issued_at_unix_ms: 1_700_000_000_000,
        };

        let encoded = ticket.encode().unwrap();
        assert!(encoded.starts_with("ad1_"));
        let decoded = ConnectionTicket::decode(&encoded).unwrap();
        // Verify legacy `zt1_` tickets remain 100% decodable across upgrades
        let legacy_encoded = format!("zt1_{}", encoded.strip_prefix("ad1_").unwrap());
        assert_eq!(
            ConnectionTicket::decode(&legacy_encoded)
                .unwrap()
                .device_name,
            "win-cloud"
        );
        assert_eq!(decoded.device_name, "win-cloud");
        assert_eq!(decoded.x25519_pubkey, Some([7u8; 32]));

        let sorted = decoded.sorted_candidates();
        assert_eq!(sorted.len(), 3);
        assert_eq!(sorted[0].kind, CandidateKind::Lan);
        assert_eq!(
            sorted[1].kind,
            CandidateKind::VirtualOverlay {
                provider: OverlayProvider::Tailscale
            }
        );
        assert_eq!(decoded.virtual_overlay_candidates().len(), 1);
        assert!(
            CandidateKind::PublicIpv6.priority_rank()
                < CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::Tailscale
                }
                .priority_rank(),
            "native PublicIpv6 must rank ahead of VirtualOverlay"
        );

        // Reject malformed or empty-token tickets
        assert!(ConnectionTicket::decode("bad_prefix").is_err());
        let mut empty_tok = decoded.clone();
        empty_tok.pairing_token = "   ".into();
        let bad_encoded = empty_tok.encode().unwrap();
        assert!(ConnectionTicket::decode(&bad_encoded).is_err());
    }

    #[test]
    fn media_datagram_fragment_out_of_order_reassembly_and_eviction() {
        let payload: Vec<u8> = (0..3500).map(|i| (i % 251) as u8).collect();
        let packets = fragment_media_frame(
            42,
            true,
            LiveMediaCodec::H264AnnexB,
            1920,
            1080,
            &payload,
            1000,
        )
        .unwrap();
        assert_eq!(packets.len(), 4);

        let mut reassembler = MediaFrameReassembler::new(3);

        // Push an older incomplete frame 41 (only 1 of 2 chunks)
        let stale_packets = fragment_media_frame(
            41,
            false,
            LiveMediaCodec::Jpeg,
            1920,
            1080,
            &[1; 1500],
            1000,
        )
        .unwrap();
        assert!(reassembler.push_datagram(&stale_packets[0]).is_none());

        // Push frame 42 chunks out of order: 3, 1, 0, 2
        assert!(reassembler.push_datagram(&packets[3]).is_none());
        assert!(reassembler.push_datagram(&packets[1]).is_none());
        // Duplicate chunk 1 should be ignored safely
        assert!(reassembler.push_datagram(&packets[1]).is_none());
        assert!(reassembler.push_datagram(&packets[0]).is_none());

        let done = reassembler
            .push_datagram(&packets[2])
            .expect("frame 42 complete");
        assert_eq!(done.frame_id, 42);
        assert!(done.keyframe);
        assert_eq!(done.codec, LiveMediaCodec::H264AnnexB);
        assert_eq!(done.width, 1920);
        assert_eq!(done.height, 1080);
        assert_eq!(done.data, payload);

        // Frame 41 must have been evicted and counted as dropped without blocking frame 42!
        assert_eq!(reassembler.dropped_frames, 1);
        // Late arrival of frame 41 chunk 1 must now be ignored
        assert!(reassembler.push_datagram(&stale_packets[1]).is_none());
    }

    #[test]
    fn media_reassembler_u32_wraparound_and_chunk_cap_defense() {
        let mut reassembler = MediaFrameReassembler::new(3);

        // Complete frame `u32::MAX - 1`
        let f_max_minus_1 = fragment_media_frame(
            u32::MAX - 1,
            true,
            LiveMediaCodec::Jpeg,
            640,
            360,
            &[0xAA; 900],
            500,
        )
        .unwrap();
        assert!(reassembler.push_datagram(&f_max_minus_1[0]).is_none());
        let done1 = reassembler
            .push_datagram(&f_max_minus_1[1])
            .expect("u32::MAX - 1 completes");
        assert_eq!(done1.frame_id, u32::MAX - 1);

        // Partially push `u32::MAX` (loses chunk 1)
        let f_max = fragment_media_frame(
            u32::MAX,
            false,
            LiveMediaCodec::Jpeg,
            640,
            360,
            &[0xBB; 900],
            500,
        )
        .unwrap();
        assert!(reassembler.push_datagram(&f_max[0]).is_none());

        // Wrap around to frame `0` and frame `1` — MUST NOT be dropped by `0 <= u32::MAX`!
        let f_zero =
            fragment_media_frame(0, true, LiveMediaCodec::Jpeg, 640, 360, &[0xCC; 900], 500)
                .unwrap();
        assert!(reassembler.push_datagram(&f_zero[1]).is_none());
        let done_zero = reassembler
            .push_datagram(&f_zero[0])
            .expect("wrapped frame 0 must complete cleanly");
        assert_eq!(done_zero.frame_id, 0);
        // Incomplete `u32::MAX` must have been evicted as older than wrapped frame `0`
        assert_eq!(reassembler.dropped_frames, 1);
        // Late chunk of `u32::MAX` arriving after frame `0` must be ignored
        assert!(reassembler.push_datagram(&f_max[1]).is_none());

        // Malicious 15-byte packet claiming `total_chunks = u16::MAX` must be rejected at decode time
        let mut spoof = BytesMut::with_capacity(MediaDatagramHeader::LEN + 4);
        MediaDatagramHeader {
            frame_id: 1,
            chunk_index: 0,
            total_chunks: u16::MAX,
            flags: 0,
            width: 100,
            height: 100,
        }
        .encode_into(&mut spoof);
        spoof.extend_from_slice(&[1, 2, 3, 4]);
        assert!(MediaDatagramHeader::decode(&spoof).is_none());
        assert!(reassembler.push_datagram(&spoof).is_none());
    }

    #[test]
    fn cursor_position_is_distinct_from_input_and_supports_negative_origins() {
        let pos = CursorPositionDatagram {
            seq: u32::MAX,
            x: -1920,
            y: -35,
        };
        let raw = pos.encode();
        assert_eq!(CursorPositionDatagram::decode(&raw), Some(pos));
        assert!(FastPointerDatagram::decode(&raw).is_none());
        assert!(CursorShapeDatagram::decode(&raw).is_none());
        assert!(CursorPositionDatagram::decode(&raw[..12]).is_none());
    }

    #[test]
    fn fast_pointer_datagram_roundtrip() {
        let ptr = FastPointerDatagram {
            seq: 99,
            monitor_id: 1,
            logical_x: -420,
            logical_y: 880,
        };
        let raw = ptr.encode();
        assert_eq!(raw.len(), FastPointerDatagram::LEN);
        assert_eq!(FastPointerDatagram::decode(&raw), Some(ptr));
    }

    #[tokio::test]
    async fn messagepack_stream_framing_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let req = RpcRequest::ExecShell {
            command: "echo hello".into(),
            cwd: None,
            timeout_secs: 5,
            max_output_bytes: Some(8192),
            source: ActionSource::AiMcp,
        };
        write_frame(&mut a, &req).await.unwrap();
        let decoded: RpcRequest = read_frame(&mut b).await.unwrap();
        match decoded {
            RpcRequest::ExecShell { command, .. } => assert_eq!(command, "echo hello"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[tokio::test]
    async fn auth_ok_and_system_info_socket_addr_messagepack_and_v030_compat() {
        // Reproduce exact v0.3.0 wire structs (plain `SocketAddr` without `wire_socket_addr`)
        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct LegacyV030CandidateAddr {
            addr: SocketAddr,
            kind: CandidateKind,
            interface_name: Option<String>,
        }
        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct LegacyV030SystemInfo {
            hostname: String,
            os: String,
            arch: String,
            monitors: Vec<MonitorInfo>,
            virtual_ips: Vec<LegacyV030CandidateAddr>,
            permission: PermissionLevel,
            kill_switch_tripped: bool,
            kill_switch_reason: Option<String>,
            screen_recording_granted: bool,
            accessibility_granted: bool,
        }
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum LegacyV030RpcResponse {
            AuthOk { system: LegacyV030SystemInfo },
        }

        // 1. v0.3.0 Host -> v0.3.1 Controller: must decode legacy binary `{"V4": ...}` and `{"V6": ...}` maps!
        let legacy_frame = LegacyV030RpcResponse::AuthOk {
            system: LegacyV030SystemInfo {
                hostname: "cmcc-cloud-win".into(),
                os: "windows".into(),
                arch: "x86_64".into(),
                monitors: vec![],
                virtual_ips: vec![
                    LegacyV030CandidateAddr {
                        addr: "10.126.126.42:19020".parse().unwrap(),
                        kind: CandidateKind::VirtualOverlay {
                            provider: OverlayProvider::EasyTier,
                        },
                        interface_name: Some("et0".into()),
                    },
                    LegacyV030CandidateAddr {
                        addr: "[fd7a:115c:a1e0::9]:19020".parse().unwrap(),
                        kind: CandidateKind::VirtualOverlay {
                            provider: OverlayProvider::Tailscale,
                        },
                        interface_name: Some("Tailscale".into()),
                    },
                ],
                permission: PermissionLevel::FullAccess,
                kill_switch_tripped: false,
                kill_switch_reason: None,
                screen_recording_granted: true,
                accessibility_granted: true,
            },
        };
        let legacy_bytes = rmp_serde::to_vec_named(&legacy_frame).unwrap();
        let upgraded_decoded: RpcResponse = rmp_serde::from_slice(&legacy_bytes)
            .expect("v0.3.1 controller must decode legacy v0.3.0 binary SocketAddr map in AuthOk");
        let sys = match upgraded_decoded {
            RpcResponse::AuthOk { system, .. } => system,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(sys.virtual_ips.len(), 2);
        assert_eq!(
            sys.virtual_ips[0].addr,
            "10.126.126.42:19020".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            sys.virtual_ips[1].addr,
            "[fd7a:115c:a1e0::9]:19020".parse::<SocketAddr>().unwrap()
        );

        // Legacy v0.6 JSON ticket with `"provider": "zero_two_mesh"` must still decode via serde alias
        let legacy_overlay: OverlayProvider =
            serde_json::from_str("\"zero_two_mesh\"").expect("decode legacy zero_two_mesh alias");
        assert_eq!(legacy_overlay, OverlayProvider::GenericTun);

        // 2. v0.3.1 Host -> v0.3.1 Controller (and v0.3.0 Controller!) via `write_frame` / `read_frame`
        let (mut tx, mut rx) = tokio::io::duplex(8192);
        let v031_auth_ok = RpcResponse::AuthOk {
            system: sys.clone(),
            live_stream_started: false,
        };
        write_frame(&mut tx, &v031_auth_ok).await.unwrap();
        let roundtripped: RpcResponse = read_frame(&mut rx)
            .await
            .expect("v0.3.1 AuthOk with virtual_ips must roundtrip over MessagePack");
        match roundtripped {
            RpcResponse::AuthOk { system, .. } => {
                assert_eq!(system.virtual_ips, sys.virtual_ips);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Also verify v0.3.1 Host -> un-upgraded v0.3.0 Controller decodes cleanly!
        let v031_bytes = rmp_serde::to_vec_named(&RpcResponse::AuthOk {
            system: sys.clone(),
            live_stream_started: false,
        })
        .unwrap();
        let v030_controller_decoded: LegacyV030RpcResponse = rmp_serde::from_slice(&v031_bytes)
            .expect("v0.3.0 controller must also decode v0.3.1 string SocketAddr in AuthOk");
        match v030_controller_decoded {
            LegacyV030RpcResponse::AuthOk { system } => {
                assert_eq!(system.virtual_ips.len(), 2);
            }
        }

        // Also verify `RpcResponse::SystemInfo` and `LocalIpcResponse::Rpc`
        let (mut tx2, mut rx2) = tokio::io::duplex(8192);
        let ipc_resp = LocalIpcResponse::Rpc {
            response: RpcResponse::SystemInfo(sys),
        };
        write_frame(&mut tx2, &ipc_resp).await.unwrap();
        let decoded_ipc: LocalIpcResponse = read_frame(&mut rx2).await.unwrap();
        assert!(matches!(
            decoded_ipc,
            LocalIpcResponse::Rpc {
                response: RpcResponse::SystemInfo(_)
            }
        ));
    }

    #[test]
    fn uni_media_frame_dirty_rects_roundtrip() {
        let frame = UniMediaFrame {
            frame_id: 42,
            codec: LiveMediaCodec::Jpeg,
            keyframe: false,
            stationary_sharpen: true,
            width: 1920,
            height: 1080,
            rects: vec![
                MediaRect {
                    x: 128,
                    y: 256,
                    w: 256,
                    h: 128,
                    data: vec![0xff, 0xd8, 0xff, 0xd9].into(),
                },
                MediaRect {
                    x: 1680,
                    y: 960,
                    w: 240,
                    h: 120,
                    data: vec![1, 2, 3, 4, 5].into(),
                },
            ],
            cursor_shape: None,
        };
        let bytes = Bytes::from(frame.encode());
        let base_ptr = bytes.as_ptr();
        let decoded = UniMediaFrame::decode_bytes(bytes.clone()).expect("decode UniMediaFrame");
        assert_eq!(decoded, frame);
        // Verify `decode_bytes` slices payload rects directly out of `bytes` with zero copies!
        let expected_r0_ptr =
            unsafe { base_ptr.add(UniMediaFrame::HEADER_LEN + UniMediaFrame::RECT_HEADER_LEN) };
        assert!(
            std::ptr::eq(decoded.rects[0].data.as_ptr(), expected_r0_ptr),
            "UniMediaFrame::decode_bytes must zero-copy slice rect payload via Bytes::slice"
        );
    }

    #[test]
    fn remote_cursor_shape_ztm2_v059_backward_compat_and_cursor_only_roundtrip() {
        // 1. All 18 cursor shapes round-trip through wire byte & map to non-empty CSS cursor names
        let all_shapes = [
            (0u8, RemoteCursorShape::Default, "default"),
            (1, RemoteCursorShape::Pointer, "pointer"),
            (2, RemoteCursorShape::Text, "text"),
            (3, RemoteCursorShape::ResizeEW, "ew-resize"),
            (4, RemoteCursorShape::ResizeNS, "ns-resize"),
            (5, RemoteCursorShape::ResizeNWSE, "nwse-resize"),
            (6, RemoteCursorShape::ResizeNESW, "nesw-resize"),
            (7, RemoteCursorShape::Move, "move"),
            (8, RemoteCursorShape::Crosshair, "crosshair"),
            (9, RemoteCursorShape::NotAllowed, "not-allowed"),
            (10, RemoteCursorShape::Wait, "wait"),
            (11, RemoteCursorShape::Progress, "progress"),
            (12, RemoteCursorShape::Grab, "grab"),
            (13, RemoteCursorShape::Grabbing, "grabbing"),
            (14, RemoteCursorShape::Help, "help"),
            (15, RemoteCursorShape::Hidden, "none"),
            (16, RemoteCursorShape::ResizeCol, "col-resize"),
            (17, RemoteCursorShape::ResizeRow, "row-resize"),
        ];
        for (byte_val, shape, css) in all_shapes {
            assert_eq!(shape.to_wire_byte(), byte_val);
            assert_eq!(RemoteCursorShape::from_wire_byte(byte_val), Some(shape));
            assert_eq!(shape.as_css_cursor(), css);
        }
        assert_eq!(
            RemoteCursorShape::from_wire_byte(RemoteCursorShape::WIRE_UNSPECIFIED),
            None
        );

        // 2. Reproduce exact v0.5.9 ZTM2 decoder to prove v0.6.0 video+cursor frames remain 100%
        //    decodable by older v0.5.9 controllers AND v0.5.9 frames decode cleanly on v0.6.0!
        fn decode_legacy_v059_ztm2(
            buf: &[u8],
        ) -> Result<(u32, bool, Vec<MediaRect>), &'static str> {
            if buf.len() < 16 || &buf[0..4] != b"ZTM2" {
                return Err("bad header");
            }
            let frame_id = u32::from_be_bytes(buf[4..8].try_into().unwrap());
            let flags = buf[9];
            let keyframe = (flags & 0x01) != 0;
            let rect_count = u16::from_be_bytes(buf[14..16].try_into().unwrap()) as usize;
            if rect_count == 0 || rect_count > 256 {
                return Err("bad rect_count");
            }
            let mut pos = 16usize;
            let mut rects = Vec::with_capacity(rect_count);
            for _ in 0..rect_count {
                if pos + 12 > buf.len() {
                    return Err("truncated rect");
                }
                let x = u16::from_be_bytes(buf[pos..pos + 2].try_into().unwrap());
                let y = u16::from_be_bytes(buf[pos + 2..pos + 4].try_into().unwrap());
                let w = u16::from_be_bytes(buf[pos + 4..pos + 6].try_into().unwrap());
                let h = u16::from_be_bytes(buf[pos + 6..pos + 8].try_into().unwrap());
                let len = u32::from_be_bytes(buf[pos + 8..pos + 12].try_into().unwrap()) as usize;
                pos += 12;
                rects.push(MediaRect {
                    x,
                    y,
                    w,
                    h,
                    data: buf[pos..pos + len].to_vec().into(),
                });
                pos += len;
            }
            Ok((frame_id, keyframe, rects))
        }

        let v060_kf = UniMediaFrame {
            frame_id: 7,
            codec: LiveMediaCodec::H264AnnexB,
            keyframe: true,
            stationary_sharpen: false,
            width: 1920,
            height: 1080,
            rects: vec![MediaRect {
                x: 0,
                y: 0,
                w: 1920,
                h: 1080,
                data: vec![0, 0, 0, 1, 0x67, 0x64].into(),
            }],
            cursor_shape: Some(RemoteCursorShape::ResizeEW),
        };
        let wire = v060_kf.encode();
        let (legacy_fid, legacy_kf, legacy_rects) =
            decode_legacy_v059_ztm2(&wire).expect("v0.5.9 peer decodes v0.6.0 ZTM2 cleanly");
        assert_eq!(legacy_fid, 7);
        assert!(legacy_kf);
        assert_eq!(legacy_rects, v060_kf.rects);

        let decoded_v060 = UniMediaFrame::decode(&wire).expect("v0.6.0 decodes cursor_shape");
        assert_eq!(decoded_v060, v060_kf);
        assert!(!decoded_v060.is_cursor_only());

        // 3. Static-screen 17-byte cursor-only ZTM2 frame & 6-byte CursorShapeDatagram round-trip
        let cur_only = UniMediaFrame::cursor_only(88, RemoteCursorShape::ResizeNWSE);
        let cur_wire = cur_only.encode();
        assert_eq!(cur_wire.len(), 17);
        let cur_decoded = UniMediaFrame::decode(&cur_wire).expect("decode cursor-only ZTM2");
        assert!(cur_decoded.is_cursor_only());
        assert_eq!(cur_decoded.frame_id, 88);
        assert_eq!(
            cur_decoded.cursor_shape,
            Some(RemoteCursorShape::ResizeNWSE)
        );

        let dgram = CursorShapeDatagram {
            seq: 512,
            shape: RemoteCursorShape::ResizeNESW,
        };
        let dgram_bytes = dgram.encode();
        assert_eq!(dgram_bytes.len(), CursorShapeDatagram::LEN);
        assert_eq!(CursorShapeDatagram::decode(&dgram_bytes), Some(dgram));
    }

    #[tokio::test]
    async fn fast_scroll_datagram_and_gop_stream_incremental_and_v079_compat() {
        // 1. 21-byte FastScrollDatagram roundtrip + boundary & malformed rejection
        let scroll = FastScrollDatagram {
            seq: 42,
            monitor_id: 1,
            logical_x: 1440,
            logical_y: -320,
            delta_x: -18,
            delta_y: 120,
        };
        let enc = scroll.encode();
        assert_eq!(enc.len(), FastScrollDatagram::LEN);
        assert_eq!(FastScrollDatagram::decode(&enc), Some(scroll));
        assert!(FastScrollDatagram::decode(&enc[..20]).is_none());
        assert!(FastPointerDatagram::decode(&enc).is_none());

        // 2. Bidirectional v0.7.9 ConfigureLiveStream MessagePack compatibility
        #[derive(Serialize, Deserialize)]
        #[serde(tag = "method", rename_all = "snake_case")]
        enum LegacyV079Request {
            ConfigureLiveStream {
                enabled: bool,
                monitor_id: Option<u32>,
                fps: u8,
                max_dimension: u32,
                quality: u8,
                codec: LiveMediaCodec,
                #[serde(default)]
                prefer_uni_stream: bool,
                #[serde(default)]
                hide_cursor: bool,
            },
        }
        let legacy_msg = LegacyV079Request::ConfigureLiveStream {
            enabled: true,
            monitor_id: Some(0),
            fps: 60,
            max_dimension: 3840,
            quality: 90,
            codec: LiveMediaCodec::H264AnnexB,
            prefer_uni_stream: true,
            hide_cursor: false,
        };
        let legacy_bytes = rmp_serde::to_vec_named(&legacy_msg).unwrap();
        match rmp_serde::from_slice::<RpcRequest>(&legacy_bytes).unwrap() {
            RpcRequest::ConfigureLiveStream {
                prefer_uni_stream,
                supports_gop_stream,
                ..
            } => {
                assert!(prefer_uni_stream);
                assert!(!supports_gop_stream, "v0.7.9 peer must default to ZTM2");
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let modern_msg = RpcRequest::ConfigureLiveStream {
            enabled: true,
            monitor_id: Some(0),
            fps: 60,
            max_dimension: 3840,
            quality: 90,
            codec: LiveMediaCodec::H264AnnexB,
            prefer_uni_stream: true,
            hide_cursor: false,
            supports_gop_stream: true,
        };
        let modern_bytes = rmp_serde::to_vec_named(&modern_msg).unwrap();
        match rmp_serde::from_slice::<LegacyV079Request>(&modern_bytes).unwrap() {
            LegacyV079Request::ConfigureLiveStream {
                enabled,
                prefer_uni_stream,
                ..
            } => {
                assert!(enabled);
                assert!(prefer_uni_stream);
            }
        }

        // 3. Persistent ZTG1 GOP stream delivers frames incrementally BEFORE stream EOF,
        //    and cleanly discards partial trailing bytes on mid-frame reset
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let (tx_seen, mut rx_seen) = tokio::sync::mpsc::unbounded_channel();
        let drain_task = tokio::spawn(async move {
            drain_uni_media_stream(reader, move |kind, frame| {
                assert_eq!(kind, UniMediaStreamKind::PersistentGop);
                let tx = tx_seen.clone();
                async move { tx.send(frame).is_ok() }
            })
            .await
        });

        let kf = UniMediaFrame {
            frame_id: 100,
            codec: LiveMediaCodec::H264AnnexB,
            keyframe: true,
            stationary_sharpen: false,
            width: 1920,
            height: 1080,
            rects: vec![MediaRect {
                x: 0,
                y: 0,
                w: 1920,
                h: 1080,
                data: Bytes::from_static(&[0, 0, 0, 1, 0x65, 0x88]),
            }],
            cursor_shape: Some(RemoteCursorShape::Default),
        };
        let pf = UniMediaFrame {
            frame_id: 101,
            codec: LiveMediaCodec::H264AnnexB,
            keyframe: false,
            stationary_sharpen: false,
            width: 1920,
            height: 1080,
            rects: vec![MediaRect {
                x: 0,
                y: 0,
                w: 1920,
                h: 1080,
                data: Bytes::from_static(&[0, 0, 0, 1, 0x41, 0x9a]),
            }],
            cursor_shape: None,
        };

        // Write IDR frame on open stream (NO EOF yet!) -> must arrive immediately!
        let pkt0 = frame_gop_stream_packet(&kf.encode(), true);
        writer.write_all(&pkt0).await.unwrap();
        let got0 = tokio::time::timeout(std::time::Duration::from_millis(200), rx_seen.recv())
            .await
            .expect("frame 0 delivered incrementally before EOF")
            .unwrap();
        assert_eq!(got0, kf);

        // Write P-frame on same open stream -> must arrive immediately!
        let pkt1 = frame_gop_stream_packet(&pf.encode(), false);
        writer.write_all(&pkt1).await.unwrap();
        let got1 = tokio::time::timeout(std::time::Duration::from_millis(200), rx_seen.recv())
            .await
            .expect("frame 1 delivered incrementally before EOF")
            .unwrap();
        assert_eq!(got1, pf);

        // Simulate mid-frame QUIC stream reset (partial header + truncated payload + drop)
        let partial = frame_gop_stream_packet(&pf.encode(), false);
        writer.write_all(&partial[..10]).await.unwrap();
        drop(writer);
        let kind = drain_task
            .await
            .unwrap()
            .expect("clean exit on mid-frame reset");
        assert_eq!(kind, UniMediaStreamKind::PersistentGop);
        assert!(rx_seen.try_recv().is_err());

        // 4. Legacy v0.7.9 single-frame ZTM2 stream still decodes cleanly through drain_uni_media_stream
        let legacy_wire = kf.encode();
        let mut legacy_seen = Vec::new();
        let legacy_kind = drain_uni_media_stream(std::io::Cursor::new(legacy_wire), |kind, f| {
            assert_eq!(kind, UniMediaStreamKind::LegacySingleFrame);
            legacy_seen.push(f);
            async { true }
        })
        .await
        .expect("legacy ZTM2 stream");
        assert_eq!(legacy_kind, UniMediaStreamKind::LegacySingleFrame);
        assert_eq!(legacy_seen, vec![kf]);
    }

    #[tokio::test]
    async fn negotiate_direct_p2p_messagepack_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let req = RpcRequest::NegotiateDirectP2p {
            controller_candidates: vec![CandidateAddr {
                addr: "198.51.100.42:49020".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: None,
            }],
        };
        write_frame(&mut a, &req).await.unwrap();
        let got_req: RpcRequest = read_frame(&mut b).await.unwrap();
        match got_req {
            RpcRequest::NegotiateDirectP2p {
                controller_candidates,
            } => {
                assert_eq!(controller_candidates.len(), 1);
                assert_eq!(
                    controller_candidates[0].addr,
                    "198.51.100.42:49020".parse::<SocketAddr>().unwrap()
                );
            }
            other => panic!("unexpected req: {other:?}"),
        }

        let resp = RpcResponse::DirectP2pNegotiated {
            accepted: true,
            cert_fingerprint: "0123456789abcdef".repeat(4),
            agent_candidates: vec![CandidateAddr {
                addr: "192.168.31.10:19020".parse().unwrap(),
                kind: CandidateKind::Lan,
                interface_name: Some("en0".into()),
            }],
        };
        write_frame(&mut b, &resp).await.unwrap();
        let got_resp: RpcResponse = read_frame(&mut a).await.unwrap();
        match got_resp {
            RpcResponse::DirectP2pNegotiated {
                accepted,
                cert_fingerprint,
                agent_candidates,
            } => {
                assert!(accepted);
                assert_eq!(cert_fingerprint.len(), 64);
                assert_eq!(agent_candidates.len(), 1);
            }
            other => panic!("unexpected resp: {other:?}"),
        }
    }
}
