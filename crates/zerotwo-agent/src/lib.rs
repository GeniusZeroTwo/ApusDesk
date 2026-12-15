//! Controlled-side QUIC Agent core: authentication, permission levels (`ObserveOnly`,
//! `ControlInput`, `FullAccess`), Kill Switch enforcement, AI Co-Pilot event broadcasting,
//! asynchronous shell execution, chunked file I/O, and 60fps QUIC Datagram desktop streaming.

pub mod autohost;
pub mod file_drop;

use std::collections::VecDeque;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use parking_lot::{Condvar, Mutex};
use quinn::Connection;
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::process::Command as AsyncCommand;
use tokio::sync::{Notify, mpsc, watch};
use zerotwo_capture::{
    ALL_DIRTY_TILES_MASK, CaptureService, HardwareVideoEncoder, LiveFrame, balance_motion_rects,
    compute_rgba_frame_hash, create_hardware_h264_encoder, detect_dirty_tile_mask,
    encode_rgba_rects_parallel, is_hardware_h264_available, merge_tile_mask_to_rects,
    split_fullscreen_into_parallel_bands, tighten_dirty_rects_mcu_aligned,
    win_fast_gdi::recycle_rgba_buffer,
};
use zerotwo_control::{
    ControlBackend, HostOverlayState, KillSwitch, NativeControlBackend, check_platform_permissions,
};
use zerotwo_net::{
    DEFAULT_BIRTHDAY_SPRAY_DURATION, DEFAULT_BIRTHDAY_SPRAY_PORTS, TransportPathProfile,
    ZeroTwoEndpoint, build_birthday_spray_targets, classify_direct_addr, constant_time_eq_hex,
    discover_local_candidates, expand_punch_targets_with_port_prediction,
    is_local_virtual_overlay_ip, normalize_socket_addr,
};
use zerotwo_proto::{
    ActionSource, AgentEvent, AgentEventKind, CandidateKind, CoordSpace, CursorPositionDatagram,
    CursorShapeDatagram, FastPointerDatagram, ImageFormat, KeyboardCommand, LiveMediaCodec,
    MediaPipeline, MediaRect, MediaStatsDatagram, MouseCommand, PermissionLevel,
    QUIC_CLOSE_CODE_HOST_SHUTDOWN, QUIC_CLOSE_REASON_HOST_SHUTDOWN, RemoteCursorShape, RpcRequest,
    RpcResponse, SystemInfo, UniMediaFrame, now_unix_ms, read_frame, seq_is_newer, write_frame,
};

const MAX_EVENT_LOG: usize = 256;
const DEFAULT_SHELL_OUTPUT_CAP: usize = 64 * 1024;
const MAX_SHELL_OUTPUT_CAP: usize = 2 * 1024 * 1024;
const MAX_FILE_READ_CHUNK: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct AgentConfig {
    pub hostname: String,
    pub pairing_token: String,
    pub permission: PermissionLevel,
    pub bound_port: u16,
    pub allow_ipv6: bool,
}

impl AgentConfig {
    pub fn new(
        pairing_token: impl Into<String>,
        permission: PermissionLevel,
        bound_port: u16,
    ) -> Self {
        Self {
            hostname: detect_hostname(),
            pairing_token: pairing_token.into(),
            permission,
            bound_port,
            allow_ipv6: true,
        }
    }
}

pub fn detect_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME")
        && !h.trim().is_empty()
    {
        return h.trim().to_string();
    }
    if let Ok(h) = std::env::var("COMPUTERNAME")
        && !h.trim().is_empty()
    {
        return h.trim().to_string();
    }
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "zerotwo-device".to_string())
}

#[derive(Debug, Default)]
struct EventRing {
    next_seq: u64,
    events: VecDeque<AgentEvent>,
}

impl EventRing {
    fn push(&mut self, kind: AgentEventKind) -> u64 {
        self.next_seq += 1;
        let seq = self.next_seq;
        if self.events.len() >= MAX_EVENT_LOG {
            self.events.pop_front();
        }
        self.events.push_back(AgentEvent {
            seq,
            timestamp_ms: now_unix_ms(),
            kind,
        });
        seq
    }

    fn poll_since(&self, since_seq: u64) -> (u64, Vec<AgentEvent>) {
        let items = self
            .events
            .iter()
            .filter(|e| e.seq > since_seq)
            .cloned()
            .collect();
        (self.next_seq, items)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct LiveStreamSpec {
    enabled: bool,
    monitor_id: Option<u32>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: LiveMediaCodec,
    prefer_uni_stream: bool,
    hide_cursor: bool,
}

impl Default for LiveStreamSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            monitor_id: None,
            fps: 60,
            max_dimension: 3840,
            quality: 90,
            codec: LiveMediaCodec::Jpeg,
            prefer_uni_stream: false,
            hide_cursor: false,
        }
    }
}

/// Shared state of the controlled-side ZeroTwo Agent.
#[derive(Clone)]
pub struct AgentCore {
    config: Arc<Mutex<AgentConfig>>,
    capture: CaptureService,
    control: Arc<dyn ControlBackend>,
    kill_switch: KillSwitch,
    events: Arc<Mutex<EventRing>>,
    active_peers: Arc<Mutex<Vec<(u32, String)>>>,
    active_connections: Arc<Mutex<Vec<(u32, Connection)>>>,
    next_session_id: Arc<AtomicU32>,
    overlay_tx: Arc<watch::Sender<HostOverlayState>>,
    host_endpoint: Arc<Mutex<Option<ZeroTwoEndpoint>>>,
    drop_dir: Option<PathBuf>,
}

struct ActiveConnectionGuard {
    session_id: u32,
    list: Arc<Mutex<Vec<(u32, Connection)>>>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.list.lock().retain(|(id, _)| *id != self.session_id);
    }
}

impl AgentCore {
    pub fn new(
        config: AgentConfig,
        capture: CaptureService,
        control: Arc<dyn ControlBackend>,
        kill_switch: KillSwitch,
    ) -> Self {
        let mut initial_overlay = HostOverlayState {
            kill_switch_tripped: kill_switch.is_tripped(),
            kill_switch_reason: kill_switch.reason(),
            ..HostOverlayState::default()
        };
        initial_overlay.recompute_visibility();
        let (overlay_tx, _) = watch::channel(initial_overlay);

        Self {
            config: Arc::new(Mutex::new(config)),
            capture,
            control,
            kill_switch,
            events: Arc::new(Mutex::new(EventRing::default())),
            active_peers: Arc::new(Mutex::new(Vec::new())),
            active_connections: Arc::new(Mutex::new(Vec::new())),
            next_session_id: Arc::new(AtomicU32::new(1)),
            overlay_tx: Arc::new(overlay_tx),
            host_endpoint: Arc::new(Mutex::new(None)),
            drop_dir: dirs::download_dir().map(|p| p.join("ApusDesk")),
        }
    }

    pub fn new_native(config: AgentConfig, kill_switch: KillSwitch) -> Self {
        Self::new(
            config,
            CaptureService::new_native(),
            Arc::new(NativeControlBackend::new()),
            kill_switch,
        )
    }

    pub fn kill_switch(&self) -> &KillSwitch {
        &self.kill_switch
    }

    pub fn capture(&self) -> &CaptureService {
        &self.capture
    }

    pub fn control(&self) -> &Arc<dyn ControlBackend> {
        &self.control
    }

    pub fn permission(&self) -> PermissionLevel {
        self.config.lock().permission
    }

    pub fn set_permission(&self, level: PermissionLevel) {
        self.config.lock().permission = level;
    }

    pub fn pairing_token(&self) -> String {
        self.config.lock().pairing_token.clone()
    }

    pub fn set_pairing_token(&self, token: impl Into<String>) {
        self.config.lock().pairing_token = token.into();
    }

    pub fn active_controller_names(&self) -> Vec<String> {
        self.active_peers
            .lock()
            .iter()
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Subscribe to real-time controlled-host floating status indicator bar updates.
    pub fn subscribe_overlay_state(&self) -> watch::Receiver<HostOverlayState> {
        self.overlay_tx.subscribe()
    }

    pub fn record_event(&self, kind: AgentEventKind) {
        self.overlay_tx.send_modify(|st| {
            match &kind {
                AgentEventKind::ClientAuthenticated { client_name, .. } => {
                    st.client_name = Some(client_name.clone());
                }
                AgentEventKind::AiToolInvoked { tool, .. } => {
                    st.last_ai_action = Some(tool.clone());
                }
                AgentEventKind::AiPointerTarget {
                    action,
                    logical_x,
                    logical_y,
                    ..
                } => {
                    st.last_ai_action = Some(format!("mouse:{action}@({logical_x},{logical_y})"));
                }
                AgentEventKind::KillSwitchChanged { tripped, reason } => {
                    st.kill_switch_tripped = *tripped;
                    st.kill_switch_reason = reason.clone();
                }
            }
            st.recompute_visibility();
        });
        self.events.lock().push(kind);
    }

    pub fn build_system_info(&self) -> SystemInfo {
        let cfg = self.config.lock().clone();
        let monitors = self.capture.list_monitors().unwrap_or_default();
        let virtual_ips = discover_local_candidates(cfg.bound_port, cfg.allow_ipv6)
            .into_iter()
            .filter(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            .collect();
        let perms = check_platform_permissions();

        SystemInfo {
            hostname: cfg.hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            monitors,
            virtual_ips,
            permission: cfg.permission,
            kill_switch_tripped: self.kill_switch.is_tripped(),
            kill_switch_reason: self.kill_switch.reason(),
            screen_recording_granted: perms.screen_recording_granted,
            accessibility_granted: perms.accessibility_granted,
        }
    }

    /// Bind the listening `ZeroTwoEndpoint` so in-band `ExchangeP2pCandidates` RPCs can gather
    /// fresh STUN/LAN/IPv6 candidates and punch NAT pinholes from the exact listening UDP port.
    pub fn bind_endpoint(&self, endpoint: ZeroTwoEndpoint) {
        *self.host_endpoint.lock() = Some(endpoint);
    }

    pub fn active_connection_count(&self) -> usize {
        self.active_connections.lock().len()
    }

    /// Explicitly broadcast `QUIC_CLOSE_CODE_HOST_SHUTDOWN` (`0x0202`) to every connected
    /// controller session and close the bound listening `quinn::Endpoint`.
    pub fn shutdown_active_sessions(&self) -> usize {
        let conns: Vec<(u32, Connection)> = std::mem::take(&mut *self.active_connections.lock());
        let closed_count = conns.len();
        for (_, conn) in conns {
            conn.close(
                QUIC_CLOSE_CODE_HOST_SHUTDOWN.into(),
                QUIC_CLOSE_REASON_HOST_SHUTDOWN,
            );
        }
        if let Some(ep) = self.host_endpoint.lock().as_ref() {
            ep.quinn_endpoint().close(
                QUIC_CLOSE_CODE_HOST_SHUTDOWN.into(),
                QUIC_CLOSE_REASON_HOST_SHUTDOWN,
            );
        }
        let had_auth_peers = {
            let mut peers = self.active_peers.lock();
            let had = !peers.is_empty();
            peers.clear();
            had
        };
        self.overlay_tx.send_modify(|st| {
            st.active_sessions = 0;
            st.client_name = None;
            st.last_ai_action = None;
            st.recompute_visibility();
        });
        if had_auth_peers {
            self.control.release_all_inputs();
        }
        closed_count
    }

    /// Detach the cached `ZeroTwoEndpoint` reference so its underlying UDP socket can close
    /// immediately once all owning tasks exit.
    pub fn clear_host_endpoint(&self) {
        let _ = self.host_endpoint.lock().take();
    }

    /// Broadcast `QUIC_CLOSE_CODE_HOST_SHUTDOWN` to all active controllers and flush outbound
    /// encrypted `APPLICATION_CLOSE` packets across UDP, then release `host_endpoint`.
    pub async fn graceful_shutdown(&self) {
        let closed_count = self.shutdown_active_sessions();
        let maybe_ep = self.host_endpoint.lock().take();
        tokio::task::yield_now().await;
        if let Some(ep) = maybe_ep {
            let flush_budget = if closed_count == 0 {
                Duration::from_millis(10)
            } else {
                Duration::from_millis(25)
            };
            let _ = tokio::time::timeout(flush_budget, ep.quinn_endpoint().wait_idle()).await;
        }
    }

    /// Accept and serve incoming QUIC connections until the endpoint closes, selecting a
    /// path-appropriate `quinn::ServerConfig` (1200B MTU clamping & anti-bufferbloat send windows
    /// on external Virtual Overlays like Tailscale / WireGuard / EasyTier / ZeroTier).
    pub async fn serve_endpoint(&self, endpoint: ZeroTwoEndpoint) {
        self.bind_endpoint(endpoint.clone());
        let id = endpoint.identity();
        let direct_cfg = id
            .build_quinn_server_config_for_profile(TransportPathProfile::DirectPhysical)
            .ok()
            .map(Arc::new);
        let overlay_cfg = id
            .build_quinn_server_config_for_profile(TransportPathProfile::VirtualOverlay)
            .ok()
            .map(Arc::new);

        while let Some(incoming) = endpoint.accept().await {
            let remote = normalize_socket_addr(incoming.remote_address());
            let local_is_overlay = incoming.local_ip().is_some_and(is_local_virtual_overlay_ip);
            let profile = if local_is_overlay
                || matches!(
                    classify_direct_addr(remote),
                    CandidateKind::VirtualOverlay { .. }
                )
            {
                TransportPathProfile::VirtualOverlay
            } else {
                TransportPathProfile::DirectPhysical
            };

            let chosen_cfg = match profile {
                TransportPathProfile::VirtualOverlay => overlay_cfg.clone(),
                TransportPathProfile::DirectPhysical => direct_cfg.clone(),
            };

            #[cfg(windows)]
            let qos_socket = endpoint.punch_socket().clone();
            let core = self.clone();
            tokio::spawn(async move {
                let connecting_res = match chosen_cfg {
                    Some(cfg) => incoming.accept_with(cfg),
                    None => incoming.accept(),
                };
                match connecting_res {
                    Ok(connecting) => match connecting.await {
                        Ok(conn) => {
                            #[cfg(windows)]
                            let _qos = qos_socket.prioritize_peer(conn.remote_address());
                            core.serve_connection(conn).await
                        }
                        Err(e) => tracing::debug!("incoming QUIC handshake failed: {e}"),
                    },
                    Err(e) => tracing::debug!("incoming QUIC accept failed: {e}"),
                }
            });
        }
    }

    /// Serve a single QUIC connection (Bi-Streams for RPC + Datagrams for 60fps media & fast mouse).
    pub async fn serve_connection(&self, conn: Connection) {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        self.active_connections
            .lock()
            .push((session_id, conn.clone()));
        let _conn_guard = ActiveConnectionGuard {
            session_id,
            list: self.active_connections.clone(),
        };
        let authenticated = Arc::new(AtomicBool::new(false));
        let (stream_tx, stream_rx) = watch::channel(LiveStreamSpec::default());
        let keyframe_notify = Arc::new(Notify::new());
        let cursor_nudge = Arc::new(Notify::new());
        let force_idr_pending = Arc::new(AtomicBool::new(true));
        let last_sent_cursor = Arc::new(AtomicU8::new(RemoteCursorShape::WIRE_UNSPECIFIED));
        let first_uni_frame_opened = Arc::new(AtomicBool::new(false));

        // 1. Background task: receive fast human pointer QUIC Datagrams
        let dgram_conn = conn.clone();
        let dgram_auth = authenticated.clone();
        let dgram_core = self.clone();
        let dgram_cursor_nudge = cursor_nudge.clone();
        let dgram_task = tokio::spawn(async move {
            let mut highest_seq: Option<u32> = None;
            while let Ok(pkt) = dgram_conn.read_datagram().await {
                if !dgram_auth.load(Ordering::Acquire) {
                    continue;
                }
                if dgram_core.permission() < PermissionLevel::ControlInput {
                    continue;
                }
                if let Some(ptr) = FastPointerDatagram::decode(&pkt) {
                    if let Some(prev) = highest_seq
                        && !seq_is_newer(ptr.seq, prev)
                    {
                        continue;
                    }
                    highest_seq = Some(ptr.seq);
                    dgram_core
                        .control
                        .move_mouse_fast(ptr.logical_x, ptr.logical_y);
                    dgram_cursor_nudge.notify_one();
                }
            }
        });

        // 1B. Background task: ~60Hz + pointer-nudged global OS cursor shape synchronization
        //     (delivers 6-byte `CursorShapeDatagram` + 17-byte `ZTM2` cursor-only updates within
        //     <=16ms even on 100% static screens while preserving Frame 0 keyframe ordering!)
        let cursor_conn = conn.clone();
        let cursor_auth = authenticated.clone();
        let cursor_core = self.clone();
        let mut cursor_rx = stream_rx.clone();
        let cursor_wake = cursor_nudge.clone();
        let cursor_last_byte = last_sent_cursor.clone();
        let cursor_uni_ready = first_uni_frame_opened.clone();
        let cursor_task = tokio::spawn(async move {
            let mut cursor_seq: u32 = 1;
            let mut position_seq = 0u32;
            let mut last_position = None;
            let mut last_position_at = Instant::now();
            let mut prev_prefer_uni: Option<bool> = None;
            loop {
                if cursor_conn.close_reason().is_some() {
                    break;
                }
                let spec = *cursor_rx.borrow_and_update();
                if !spec.enabled || spec.hide_cursor || !cursor_auth.load(Ordering::Acquire) {
                    last_position = None;
                    cursor_last_byte.store(RemoteCursorShape::WIRE_UNSPECIFIED, Ordering::Release);
                    cursor_uni_ready.store(false, Ordering::Release);
                    prev_prefer_uni = None;
                    tokio::select! {
                        _ = cursor_conn.closed() => break,
                        changed = cursor_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                    }
                    continue;
                }

                if prev_prefer_uni != Some(spec.prefer_uni_stream) {
                    prev_prefer_uni = Some(spec.prefer_uni_stream);
                    if !spec.prefer_uni_stream {
                        cursor_last_byte
                            .store(RemoteCursorShape::WIRE_UNSPECIFIED, Ordering::Release);
                    }
                }

                // Wait until Frame 0 keyframe has opened the first unidirectional stream so callers
                // accepting stream #0 always receive Frame 0 (`keyframe == true`), then immediately
                // transmit any static-screen cursor transitions (including transitions during Frame 0
                // capture or across mid-session `ConfigureLiveStream` FPS/quality/resolution changes!).
                let can_emit =
                    !spec.prefer_uni_stream || cursor_uni_ready.load(Ordering::Acquire);
                if can_emit {
                    let cur_shape = cursor_core.control.query_cursor_shape();
                    // Send independently of video so physical mouse movements are
                    // visible even when the desktop is static. Refresh lost updates.
                    if spec.prefer_uni_stream
                        && let Some((x, y)) = cursor_core.control.cursor_position()
                        && (last_position != Some((x, y))
                            || last_position_at.elapsed() >= Duration::from_secs(1))
                    {
                        position_seq = position_seq.wrapping_add(1);
                        let packet = CursorPositionDatagram {
                            seq: position_seq,
                            x,
                            y,
                        };
                        if cursor_conn.send_datagram(packet.encode()).is_ok() {
                            last_position = Some((x, y));
                            last_position_at = Instant::now();
                        }
                    }
                    let cur_byte = cur_shape.to_wire_byte();
                    if cursor_last_byte.load(Ordering::Acquire) != cur_byte {
                        cursor_last_byte.store(cur_byte, Ordering::Release);
                        let seq = cursor_seq;
                        cursor_seq = cursor_seq.wrapping_add(1);
                        if cursor_seq == 0 {
                            cursor_seq = 1;
                        }
                        // Fast zero-HOL-blocking datagram wakeup + reliable priority-8 uni-stream
                        // with identical `seq` (deduplicated by `MediaFrameInbox::highest_cursor_seq`).
                        let _ = cursor_conn.send_datagram(
                            CursorShapeDatagram {
                                seq,
                                shape: cur_shape,
                            }
                            .encode(),
                        );
                        if spec.prefer_uni_stream {
                            let wire = UniMediaFrame::cursor_only(seq, cur_shape).encode();
                            if let Ok(mut send) = cursor_conn.open_uni().await {
                                let _ = send.set_priority(8);
                                if send.write_all(&wire).await.is_ok() {
                                    let _ = send.finish();
                                }
                            }
                        }
                    }
                }

                tokio::select! {
                    _ = cursor_conn.closed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(16)) => {}
                    _ = cursor_wake.notified() => {
                        // Brief 3ms settle so OS input worker & target window update cursor sprite
                        tokio::time::sleep(Duration::from_millis(3)).await;
                    }
                    changed = cursor_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // 2. Background task: transmit live 60fps H.264 / JPEG / WebP desktop frames
        let media_conn = conn.clone();
        let media_auth = authenticated.clone();
        let media_core = self.clone();
        let media_kf = keyframe_notify.clone();
        let media_force_idr = force_idr_pending.clone();
        let media_last_cursor = last_sent_cursor;
        let media_uni_ready = first_uni_frame_opened;
        let media_cursor_nudge = cursor_nudge.clone();
        let media_task = tokio::spawn(async move {
            let mut rx = stream_rx;
            let frame_seq = Arc::new(AtomicU32::new(1));
            let hw_encoder: Arc<Mutex<Option<Box<dyn HardwareVideoEncoder>>>> =
                Arc::new(Mutex::new(None));

            // State for legacy QUIC Datagram pipeline (`prefer_uni_stream = false`)
            let mut last_hash: Option<u64> = None;
            let mut last_motion_at = tokio::time::Instant::now();
            let mut last_tx_at = tokio::time::Instant::now();
            let mut sent_stationary_ultra = false;
            let mut stationary_h264_pframes: u8 = 0;

            loop {
                let spec = *rx.borrow_and_update();
                if !spec.enabled || !media_auth.load(Ordering::Acquire) {
                    *hw_encoder.lock() = None;
                    last_hash = None;
                    sent_stationary_ultra = false;
                    stationary_h264_pframes = 0;
                    if rx.changed().await.is_err() {
                        break;
                    }
                    continue;
                }
                if media_conn.close_reason().is_some() {
                    break;
                }

                // =========================================================================
                // Fast Path (`prefer_uni_stream = true`):
                // 3-Stage Overlapped Concurrent Pipeline (Capture Thread -> Parallel SIMD
                // Dirty-Rect / 4-Band Encoder -> Async QUIC Unidirectional Stream Sender)
                // =========================================================================
                if spec.prefer_uni_stream {
                    *hw_encoder.lock() = None;
                    run_overlapped_uni_media_pipeline(
                        media_conn.clone(),
                        media_auth.clone(),
                        media_core.capture.clone(),
                        media_core.control.clone(),
                        &mut rx,
                        media_kf.clone(),
                        media_force_idr.clone(),
                        frame_seq.clone(),
                        media_last_cursor.clone(),
                        media_uni_ready.clone(),
                        media_cursor_nudge.clone(),
                    )
                    .await;
                    if media_conn.close_reason().is_some() {
                        break;
                    }
                    continue;
                }

                let live_rtt = media_conn.stats().path.rtt;
                let policy = compute_adaptive_media_policy(
                    live_rtt,
                    spec.fps,
                    spec.max_dimension,
                    spec.quality,
                );
                let fps = policy.effective_fps;
                let interval = Duration::from_micros(1_000_000 / u64::from(fps));

                // =========================================================================
                // Legacy Path (`prefer_uni_stream = false`): QUIC Datagram Chunks
                // =========================================================================
                let started = tokio::time::Instant::now();

                let cap = media_core.capture.clone();
                let quic_mtu = media_conn.max_datagram_size();
                let enc_slot = hw_encoder.clone();
                let force_idr = media_force_idr.swap(false, Ordering::AcqRel);
                let prev_hash = if force_idr { None } else { last_hash };
                let settled_long_enough =
                    last_motion_at.elapsed() >= Duration::from_millis(policy.settle_delay_ms);
                let due_idle_keepalive = last_tx_at.elapsed() >= Duration::from_millis(2200);
                let already_sharpened = sent_stationary_ultra;
                let cur_h264_pframes = stationary_h264_pframes;
                let frame_seq_next = frame_seq.load(Ordering::Relaxed);

                struct MediaCaptureStep {
                    hash: u64,
                    sharpened: bool,
                    h264_pframes: u8,
                    chunks: Vec<bytes::Bytes>,
                }

                let step_res =
                    tokio::task::spawn_blocking(move || -> Result<Option<MediaCaptureStep>> {
                        let want_hw_h264 = matches!(
                            spec.codec,
                            LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                        );
                        let has_native_h264 = want_hw_h264 && enc_slot.lock().is_some();
                        let (_, resized_rgba) = cap.capture_raw_resized(
                            spec.monitor_id,
                            policy.effective_max_dimension,
                            false,
                            want_hw_h264,
                        )?;
                        let cur_hash = compute_rgba_frame_hash(&resized_rgba);
                        let is_same = prev_hash == Some(cur_hash);

                        let mut effective_quality = policy.motion_jpeg_quality;
                        let mut next_sharpened = already_sharpened;
                        let mut next_pframes = cur_h264_pframes;

                        if !is_same {
                            next_sharpened = false;
                            next_pframes = 0;
                        } else if has_native_h264 {
                            // Hardware H.264: emit 3 ultra-small refining delta P-frames after motion
                            // stops before entering zero-bandwidth idle sleep.
                            if next_pframes < 3 {
                                next_pframes += 1;
                            } else if !due_idle_keepalive {
                                recycle_rgba_buffer(resized_rgba.into_raw());
                                return Ok(None);
                            }
                        } else if !already_sharpened && settled_long_enough {
                            // Intra-frame JPEG/WebP: deliver stationary sharpen frame!
                            effective_quality = policy.stationary_sharpen_quality;
                            next_sharpened = true;
                        } else if due_idle_keepalive {
                            effective_quality = policy.stationary_sharpen_quality;
                        } else {
                            recycle_rgba_buffer(resized_rgba.into_raw());
                            return Ok(None);
                        }

                        let mut enc_guard = enc_slot.lock();
                        if let Some(enc) = enc_guard.as_mut() {
                            enc.set_max_bitrate_bps(policy.h264_max_bitrate_bps);
                            if force_idr {
                                enc.force_keyframe();
                            }
                        }
                        let chunks = cap.encode_rgba_to_datagram_chunks(
                            frame_seq_next,
                            &resized_rgba,
                            effective_quality,
                            spec.codec,
                            quic_mtu,
                            &mut enc_guard,
                        )?;
                        drop(enc_guard);
                        recycle_rgba_buffer(resized_rgba.into_raw());
                        Ok(Some(MediaCaptureStep {
                            hash: cur_hash,
                            sharpened: next_sharpened,
                            h264_pframes: next_pframes,
                            chunks,
                        }))
                    })
                    .await;

                if let Ok(Ok(Some(step))) = step_res {
                    if last_hash != Some(step.hash) {
                        last_motion_at = tokio::time::Instant::now();
                    }
                    last_hash = Some(step.hash);
                    sent_stationary_ultra = step.sharpened;
                    stationary_h264_pframes = step.h264_pframes;
                    last_tx_at = tokio::time::Instant::now();
                    frame_seq.fetch_add(1, Ordering::Relaxed);

                    let pace_burst = step.chunks.len() > 48;
                    for (idx, chunk) in step.chunks.into_iter().enumerate() {
                        if pace_burst && idx > 0 && idx % 36 == 0 {
                            tokio::time::sleep(Duration::from_micros(250)).await;
                        }
                        if media_conn.send_datagram(chunk).is_err() {
                            break;
                        }
                    }
                }

                let elapsed = started.elapsed();
                if elapsed < interval {
                    tokio::select! {
                        _ = tokio::time::sleep(interval - elapsed) => {}
                        _ = media_kf.notified() => {
                            last_hash = None;
                            sent_stationary_ultra = false;
                            stationary_h264_pframes = 0;
                        }
                        changed = rx.changed() => {
                            if changed.is_err() { break; }
                            last_hash = None;
                            sent_stationary_ultra = false;
                            stationary_h264_pframes = 0;
                            media_force_idr.store(true, Ordering::Release);
                        }
                    }
                }
            }
        });

        // 3. Foreground loop: accept concurrent QUIC Bidirectional RPC streams
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let core = self.clone();
            let auth_flag = authenticated.clone();
            let stream_tx = stream_tx.clone();
            let kf_notify = keyframe_notify.clone();
            let cur_nudge = cursor_nudge.clone();
            let force_idr = force_idr_pending.clone();
            let peer_conn = conn.clone();
            let remote_addr = normalize_socket_addr(conn.remote_address());

            tokio::spawn(async move {
                let _ = send.set_priority(10);
                let req: RpcRequest = match read_frame(&mut recv).await {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!("failed decoding RPC request from {remote_addr}: {e}");
                        return;
                    }
                };

                let is_auth_attempt = matches!(req, RpcRequest::Authenticate { .. });
                let is_mouse_op = matches!(req, RpcRequest::MouseAction { .. });
                let resp = core
                    .dispatch_rpc(
                        session_id,
                        req,
                        remote_addr.to_string(),
                        &auth_flag,
                        &stream_tx,
                        &kf_notify,
                        &force_idr,
                        (&mut send, &mut recv),
                    )
                    .await;
                if is_mouse_op {
                    cur_nudge.notify_one();
                }
                let auth_rejected = is_auth_attempt
                    && matches!(&resp, RpcResponse::Error { code, .. } if code == "auth_failed");

                let _ = write_frame(&mut send, &resp).await;
                let _ = send.finish();

                if auth_rejected {
                    let _ = send.stopped().await;
                    peer_conn.close(1u32.into(), b"auth_failed");
                }
            });
        }

        dgram_task.abort();
        cursor_task.abort();
        media_task.abort();
        if authenticated.load(Ordering::Acquire) {
            let (remaining_count, remaining_name) = {
                let mut peers = self.active_peers.lock();
                peers.retain(|(id, _)| *id != session_id);
                (peers.len(), peers.last().map(|(_, name)| name.clone()))
            };
            self.overlay_tx.send_modify(|st| {
                st.active_sessions = remaining_count;
                st.client_name = remaining_name;
                if st.active_sessions == 0 {
                    st.last_ai_action = None;
                }
                st.recompute_visibility();
            });
            if remaining_count == 0 {
                let ctrl = self.control.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    ctrl.release_all_inputs();
                })
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_rpc(
        &self,
        session_id: u32,
        req: RpcRequest,
        remote_addr: String,
        authenticated: &AtomicBool,
        stream_tx: &watch::Sender<LiveStreamSpec>,
        keyframe_notify: &Notify,
        force_idr_pending: &AtomicBool,
        streams: (&mut quinn::SendStream, &mut quinn::RecvStream),
    ) -> RpcResponse {
        // Gate all non-Authenticate calls until session is authenticated
        if let RpcRequest::Authenticate {
            pairing_token,
            client_name,
        } = req
        {
            let expected_tok = self.pairing_token();
            if constant_time_eq_hex(pairing_token.trim().as_bytes(), expected_tok.as_bytes()) {
                authenticated.store(true, Ordering::Release);
                let active_count = {
                    let mut peers = self.active_peers.lock();
                    if let Some(existing) = peers.iter_mut().find(|(id, _)| *id == session_id) {
                        existing.1 = client_name.clone();
                    } else {
                        peers.push((session_id, client_name.clone()));
                    }
                    peers.len()
                };
                self.overlay_tx.send_modify(|st| {
                    st.active_sessions = active_count;
                    st.client_name = Some(client_name.clone());
                    st.recompute_visibility();
                });
                self.record_event(AgentEventKind::ClientAuthenticated {
                    client_name,
                    remote_addr,
                });
                return RpcResponse::AuthOk {
                    system: self.build_system_info(),
                };
            } else {
                return RpcResponse::Error {
                    code: "auth_failed".into(),
                    message: "invalid pairing token".into(),
                };
            }
        }

        if !authenticated.load(Ordering::Acquire) {
            return RpcResponse::Error {
                code: "unauthorized".into(),
                message: "Authenticate handshake required before invoking RPC methods".into(),
            };
        }

        match req {
            RpcRequest::Authenticate { .. } => unreachable!(),
            RpcRequest::Ping { client_time_ms } => RpcResponse::Pong {
                client_time_ms,
                agent_time_ms: now_unix_ms(),
            },
            RpcRequest::GetSystemInfo => RpcResponse::SystemInfo(self.build_system_info()),

            RpcRequest::CaptureScreen {
                monitor_id,
                max_dimension,
                format,
                quality,
            } => {
                let cap = self.capture.clone();
                let max_dim = max_dimension.unwrap_or(1568);
                match tokio::task::spawn_blocking(move || {
                    cap.capture_frame(monitor_id, max_dim, format, quality, true, false)
                })
                .await
                {
                    Ok(Ok(frame)) => RpcResponse::ScreenFrame {
                        monitor_id: frame.monitor.id,
                        mime_type: frame.mime_type,
                        image_bytes: frame.bytes,
                        image_width: frame.image_width,
                        image_height: frame.image_height,
                        logical_x: frame.monitor.logical_x,
                        logical_y: frame.monitor.logical_y,
                        logical_width: frame.monitor.logical_width,
                        logical_height: frame.monitor.logical_height,
                        scale_factor: frame.monitor.scale_factor,
                    },
                    Ok(Err(e)) => err_resp("capture_failed", e),
                    Err(e) => err_resp("capture_join_error", e),
                }
            }

            RpcRequest::InspectUiTree {
                app_name,
                max_depth,
            } => {
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || {
                    ctrl.inspect_ui_tree(app_name.as_deref(), max_depth)
                })
                .await
                {
                    Ok(Ok((app, title, nodes))) => RpcResponse::UiTree {
                        app_name: app,
                        window_title: title,
                        nodes,
                    },
                    Ok(Err(e)) => err_resp("ui_tree_failed", e),
                    Err(e) => err_resp("ui_tree_join_error", e),
                }
            }

            RpcRequest::ListWindows => {
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || ctrl.list_windows()).await {
                    Ok(Ok(windows)) => RpcResponse::WindowList { windows },
                    Ok(Err(e)) => err_resp("window_list_failed", e),
                    Err(e) => err_resp("window_list_join_error", e),
                }
            }

            RpcRequest::MouseAction { command, source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                self.handle_mouse_action(command, source).await
            }

            RpcRequest::KeyboardAction { command, source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    let summary = match &command {
                        KeyboardCommand::TypeText { text, .. } => {
                            format!("type_text({} chars)", text.chars().count())
                        }
                        KeyboardCommand::KeyTap { key } => format!("key_tap({key})"),
                        KeyboardCommand::KeyState { key, pressed } => {
                            format!("key_state({key}, pressed={pressed})")
                        }
                        KeyboardCommand::Hotkey { keys } => format!("hotkey({})", keys.join("+")),
                    };
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "keyboard_input".into(),
                        summary,
                    });
                }
                let ctrl = self.control.clone();
                let res = tokio::task::spawn_blocking(move || match command {
                    KeyboardCommand::TypeText {
                        text,
                        prefer_clipboard,
                    } => ctrl.type_text(&text, prefer_clipboard),
                    KeyboardCommand::KeyTap { key } => ctrl.key_tap(&key),
                    KeyboardCommand::KeyState { key, pressed } => ctrl.key_state(&key, pressed),
                    KeyboardCommand::Hotkey { keys } => ctrl.hotkey(&keys),
                })
                .await;
                match res {
                    Ok(Ok(())) => RpcResponse::KeyboardOk,
                    Ok(Err(e)) => err_resp("keyboard_failed", e),
                    Err(e) => err_resp("keyboard_join_error", e),
                }
            }

            RpcRequest::FocusWindow {
                window_id,
                app_name,
                title_contains,
                source,
            } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "window_focus".into(),
                        summary: format!(
                            "app={:?} title={:?} id={:?}",
                            app_name, title_contains, window_id
                        ),
                    });
                }
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || {
                    ctrl.focus_window(window_id, app_name.as_deref(), title_contains.as_deref())
                })
                .await
                {
                    Ok(Ok((app, title))) => RpcResponse::WindowFocused {
                        app_name: app,
                        title,
                    },
                    Ok(Err(e)) => err_resp("focus_window_failed", e),
                    Err(e) => err_resp("focus_window_join_error", e),
                }
            }

            RpcRequest::ClipboardGet => {
                if self.permission() < PermissionLevel::ControlInput {
                    return RpcResponse::Error {
                        code: "permission_denied".into(),
                        message: "ClipboardGet requires at least ControlInput permission".into(),
                    };
                }
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || ctrl.clipboard_get()).await {
                    Ok(Ok(text)) => RpcResponse::ClipboardText { text },
                    Ok(Err(e)) => err_resp("clipboard_get_failed", e),
                    Err(e) => err_resp("clipboard_join_error", e),
                }
            }

            RpcRequest::ClipboardSet { text, source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "clipboard_rw".into(),
                        summary: format!("write {} chars", text.chars().count()),
                    });
                }
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || ctrl.clipboard_set(&text)).await {
                    Ok(Ok(())) => RpcResponse::ClipboardOk,
                    Ok(Err(e)) => err_resp("clipboard_set_failed", e),
                    Err(e) => err_resp("clipboard_join_error", e),
                }
            }

            RpcRequest::ExecShell {
                command,
                cwd,
                timeout_secs,
                max_output_bytes,
                source,
            } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::FullAccess, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "exec_shell".into(),
                        summary: truncate_utf8_str(&command, 100),
                    });
                }
                self.execute_shell(
                    &command,
                    cwd.as_deref(),
                    timeout_secs,
                    max_output_bytes.unwrap_or(DEFAULT_SHELL_OUTPUT_CAP),
                    source,
                )
                .await
            }

            RpcRequest::FileDrop { action } => {
                if let Err(resp) =
                    self.authorize_mutation(PermissionLevel::FullAccess, ActionSource::HumanGui)
                {
                    return resp;
                }
                match file_drop::serve(self, action, streams.0, streams.1).await {
                    Ok(()) => RpcResponse::FileDropComplete,
                    Err(e) => err_resp("file_drop_failed", e),
                }
            }

            RpcRequest::FileRead {
                path,
                offset,
                max_bytes,
            } => {
                if self.permission() < PermissionLevel::FullAccess {
                    return RpcResponse::Error {
                        code: "permission_denied".into(),
                        message: "FileRead requires FullAccess permission".into(),
                    };
                }
                self.read_file_chunk(&path, offset, max_bytes).await
            }

            RpcRequest::FileWrite {
                path,
                bytes,
                append,
                create_dirs,
                source,
            } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::FullAccess, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "fs_write".into(),
                        summary: format!("{path} ({} bytes)", bytes.len()),
                    });
                }
                self.write_file_chunk(&path, &bytes, append, create_dirs)
                    .await
            }

            RpcRequest::SetKillSwitch {
                tripped,
                reason,
                source,
            } => {
                if self.permission() < PermissionLevel::ControlInput {
                    return RpcResponse::Error {
                        code: "permission_denied".into(),
                        message: "SetKillSwitch requires at least ControlInput permission".into(),
                    };
                }
                if !tripped && source == ActionSource::AiMcp {
                    return RpcResponse::Error {
                        code: "kill_switch_locked".into(),
                        message: "AI MCP clients are forbidden from resetting the Emergency Kill Switch; a human operator must resume AI control".into(),
                    };
                }
                if tripped {
                    let why = reason
                        .clone()
                        .unwrap_or_else(|| "Emergency stop activated".to_string());
                    self.kill_switch.trip(why);
                } else {
                    self.kill_switch.reset();
                }
                let current_reason = self.kill_switch.reason();
                let current_tripped = self.kill_switch.is_tripped();
                self.record_event(AgentEventKind::KillSwitchChanged {
                    tripped: current_tripped,
                    reason: current_reason.clone(),
                });
                RpcResponse::KillSwitchState {
                    tripped: current_tripped,
                    reason: current_reason,
                }
            }

            RpcRequest::ConfigureLiveStream {
                enabled,
                monitor_id,
                fps,
                max_dimension,
                quality,
                codec,
                prefer_uni_stream,
                hide_cursor,
            } => {
                let clamped_fps = fps.clamp(1, 60);
                force_idr_pending.store(true, Ordering::Release);
                let _ = stream_tx.send(LiveStreamSpec {
                    enabled,
                    monitor_id,
                    fps: clamped_fps,
                    max_dimension: max_dimension.clamp(320, 7680),
                    quality: quality.clamp(20, 100),
                    codec,
                    prefer_uni_stream,
                    hide_cursor,
                });
                RpcResponse::LiveStreamConfigured {
                    enabled,
                    fps: clamped_fps,
                }
            }

            RpcRequest::RequestKeyFrame => {
                force_idr_pending.store(true, Ordering::Release);
                keyframe_notify.notify_one();
                RpcResponse::KeyFrameRequested
            }

            RpcRequest::ReleaseAllInputs { source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                let ctrl = self.control.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    ctrl.release_all_inputs();
                })
                .await;
                RpcResponse::InputsReleased
            }

            RpcRequest::PollEvents { since_seq } => {
                let (latest_seq, events) = self.events.lock().poll_since(since_seq);
                RpcResponse::Events { latest_seq, events }
            }

            RpcRequest::ExchangeP2pCandidates {
                controller_candidates,
            } => {
                let Some(ep) = self.host_endpoint.lock().clone() else {
                    return RpcResponse::P2pCandidates {
                        agent_candidates: Vec::new(),
                    };
                };
                let enable_stun = ep.should_probe_stun_for_upgrade();
                let direct_cands = ep.gather_physical_direct_candidates(enable_stun).await;

                // Immediately fire simultaneous UDP hole-punch probes (stride + dense `[port - 16 ..= port + 80]`
                // + rate-paced Birthday-Attack port spray) from our listening UDP port toward the controller!
                let punch_targets =
                    expand_punch_targets_with_port_prediction(&controller_candidates);
                let spray_targets_r1 = build_birthday_spray_targets(
                    &controller_candidates,
                    true,
                    DEFAULT_BIRTHDAY_SPRAY_PORTS,
                );
                let spray_targets_r2 = if spray_targets_r1.is_empty() {
                    Vec::new()
                } else {
                    build_birthday_spray_targets(
                        &controller_candidates,
                        true,
                        DEFAULT_BIRTHDAY_SPRAY_PORTS,
                    )
                };
                if !punch_targets.is_empty() || !spray_targets_r1.is_empty() {
                    let sock = ep.punch_socket().clone();
                    tokio::spawn(async move {
                        sock.send_hole_punch_burst(&punch_targets, 3, Duration::from_millis(12))
                            .await;
                        if !spray_targets_r1.is_empty() {
                            sock.send_birthday_port_spray(
                                &spray_targets_r1,
                                DEFAULT_BIRTHDAY_SPRAY_DURATION,
                            )
                            .await;
                        }
                        sock.send_hole_punch_burst(&punch_targets, 14, Duration::from_millis(65))
                            .await;
                        if !spray_targets_r2.is_empty() {
                            sock.send_birthday_port_spray(
                                &spray_targets_r2,
                                DEFAULT_BIRTHDAY_SPRAY_DURATION,
                            )
                            .await;
                        }
                        sock.send_hole_punch_burst(&punch_targets, 16, Duration::from_millis(70))
                            .await;
                    });
                }

                RpcResponse::P2pCandidates {
                    agent_candidates: direct_cands,
                }
            }

            RpcRequest::NegotiateDirectP2p {
                controller_candidates,
            } => {
                let Some(ep) = self.host_endpoint.lock().clone() else {
                    return RpcResponse::DirectP2pNegotiated {
                        accepted: false,
                        cert_fingerprint: String::new(),
                        agent_candidates: Vec::new(),
                    };
                };
                let enable_stun = ep.should_probe_stun_for_upgrade();
                let direct_cands = ep.gather_physical_direct_candidates(enable_stun).await;

                let punch_targets =
                    expand_punch_targets_with_port_prediction(&controller_candidates);
                let spray_targets_r1 = build_birthday_spray_targets(
                    &controller_candidates,
                    true,
                    DEFAULT_BIRTHDAY_SPRAY_PORTS,
                );
                let spray_targets_r2 = if spray_targets_r1.is_empty() {
                    Vec::new()
                } else {
                    build_birthday_spray_targets(
                        &controller_candidates,
                        true,
                        DEFAULT_BIRTHDAY_SPRAY_PORTS,
                    )
                };
                if !punch_targets.is_empty() || !spray_targets_r1.is_empty() {
                    let sock = ep.punch_socket().clone();
                    tokio::spawn(async move {
                        sock.send_hole_punch_burst(&punch_targets, 3, Duration::from_millis(12))
                            .await;
                        if !spray_targets_r1.is_empty() {
                            sock.send_birthday_port_spray(
                                &spray_targets_r1,
                                DEFAULT_BIRTHDAY_SPRAY_DURATION,
                            )
                            .await;
                        }
                        sock.send_hole_punch_burst(&punch_targets, 14, Duration::from_millis(65))
                            .await;
                        if !spray_targets_r2.is_empty() {
                            sock.send_birthday_port_spray(
                                &spray_targets_r2,
                                DEFAULT_BIRTHDAY_SPRAY_DURATION,
                            )
                            .await;
                        }
                        sock.send_hole_punch_burst(&punch_targets, 16, Duration::from_millis(70))
                            .await;
                    });
                }

                RpcResponse::DirectP2pNegotiated {
                    accepted: !direct_cands.is_empty(),
                    cert_fingerprint: ep.identity().fingerprint_hex.clone(),
                    agent_candidates: direct_cands,
                }
            }
        }
    }

    #[allow(clippy::result_large_err)]
    fn authorize_mutation(
        &self,
        required: PermissionLevel,
        source: ActionSource,
    ) -> std::result::Result<(), RpcResponse> {
        let current_perm = self.permission();
        if current_perm < required {
            return Err(RpcResponse::Error {
                code: "permission_denied".into(),
                message: format!(
                    "operation requires {:?} permission, but agent is running in {:?} mode",
                    required, current_perm
                ),
            });
        }
        if source == ActionSource::AiMcp
            && let Err(e) = self.kill_switch.ensure_armed_for_ai()
        {
            return Err(RpcResponse::Error {
                code: "kill_switch_tripped".into(),
                message: e.to_string(),
            });
        }
        Ok(())
    }

    fn resolve_coords(
        &self,
        x: f64,
        y: f64,
        space: CoordSpace,
        monitor_id: Option<u32>,
    ) -> Result<(Option<u32>, i32, i32)> {
        if !x.is_finite() || !y.is_finite() {
            anyhow::bail!("mouse coordinates must be finite numbers");
        }
        match space {
            CoordSpace::Screenshot => {
                let (mid, lx, ly) = self
                    .capture
                    .dpi_mapper()
                    .map_screenshot_to_logical(monitor_id, x, y)?;
                Ok((Some(mid), lx, ly))
            }
            CoordSpace::Logical => Ok((monitor_id, x.round() as i32, y.round() as i32)),
        }
    }

    async fn handle_mouse_action(
        &self,
        command: MouseCommand,
        source: ActionSource,
    ) -> RpcResponse {
        let ctrl = self.control.clone();
        match command {
            MouseCommand::Move {
                x,
                y,
                coord_space,
                monitor_id,
            } => {
                let (mid, lx, ly) = match self.resolve_coords(x, y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: lx,
                        logical_y: ly,
                        action: "move".into(),
                    });
                }
                match tokio::task::spawn_blocking(move || ctrl.move_mouse(lx, ly)).await {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: lx,
                        mapped_logical_y: ly,
                    },
                    Ok(Err(e)) => err_resp("mouse_move_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::Click {
                x,
                y,
                button,
                double,
                coord_space,
                monitor_id,
            } => {
                let (mid, lx, ly) = match self.resolve_coords(x, y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: lx,
                        logical_y: ly,
                        action: if double {
                            format!("double_click({button:?})")
                        } else {
                            format!("click({button:?})")
                        },
                    });
                }
                match tokio::task::spawn_blocking(move || ctrl.mouse_click(lx, ly, button, double))
                    .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: lx,
                        mapped_logical_y: ly,
                    },
                    Ok(Err(e)) => err_resp("mouse_click_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::ButtonState {
                x,
                y,
                button,
                pressed,
                coord_space,
                monitor_id,
            } => {
                let (mid, lx, ly) = match self.resolve_coords(x, y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: lx,
                        logical_y: ly,
                        action: format!("button({button:?}, pressed={pressed})"),
                    });
                }
                match tokio::task::spawn_blocking(move || {
                    ctrl.mouse_button_state(lx, ly, button, pressed)
                })
                .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: lx,
                        mapped_logical_y: ly,
                    },
                    Ok(Err(e)) => err_resp("mouse_button_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                coord_space,
                monitor_id,
            } => {
                let (_, fx, fy) = match self.resolve_coords(from_x, from_y, coord_space, monitor_id)
                {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                let (mid, tx, ty) = match self.resolve_coords(to_x, to_y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: tx,
                        logical_y: ty,
                        action: format!("drag({fx},{fy} -> {tx},{ty})"),
                    });
                }
                match tokio::task::spawn_blocking(move || ctrl.mouse_drag(fx, fy, tx, ty, button))
                    .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: tx,
                        mapped_logical_y: ty,
                    },
                    Ok(Err(e)) => err_resp("mouse_drag_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::Scroll {
                delta_x,
                delta_y,
                x,
                y,
                coord_space,
                monitor_id,
            } => {
                let pos = match (x, y) {
                    (Some(px), Some(py)) => {
                        match self.resolve_coords(px, py, coord_space, monitor_id) {
                            Ok((mid, lx, ly)) => {
                                if source == ActionSource::AiMcp {
                                    self.record_event(AgentEventKind::AiPointerTarget {
                                        monitor_id: mid,
                                        logical_x: lx,
                                        logical_y: ly,
                                        action: format!("scroll({delta_x},{delta_y})"),
                                    });
                                }
                                Some((lx, ly))
                            }
                            Err(e) => return err_resp("coord_mapping_failed", e),
                        }
                    }
                    _ => None,
                };
                let (ret_x, ret_y) = pos.unwrap_or((0, 0));
                match tokio::task::spawn_blocking(move || ctrl.mouse_scroll(pos, delta_x, delta_y))
                    .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: ret_x,
                        mapped_logical_y: ret_y,
                    },
                    Ok(Err(e)) => err_resp("mouse_scroll_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
        }
    }

    async fn execute_shell(
        &self,
        command_str: &str,
        cwd: Option<&str>,
        timeout_secs: u64,
        max_output_bytes: usize,
        source: ActionSource,
    ) -> RpcResponse {
        if command_str.trim().is_empty() {
            return RpcResponse::Error {
                code: "invalid_command".into(),
                message: "shell command cannot be empty".into(),
            };
        }

        let cap = max_output_bytes.clamp(512, MAX_SHELL_OUTPUT_CAP);
        let timeout_dur = Duration::from_secs(timeout_secs.clamp(1, 600));

        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = AsyncCommand::new("powershell");
            c.args(["-NoProfile", "-NonInteractive", "-Command", command_str]);
            c
        } else {
            let mut c = AsyncCommand::new("sh");
            c.args(["-c", command_str]);
            #[cfg(unix)]
            {
                // Isolate the shell and all forked child processes into their own dedicated
                // process group so timeouts & Emergency Kill Switch terminate the entire tree!
                c.process_group(0);
            }
            c
        };

        if let Some(dir) = cwd
            && !dir.trim().is_empty()
        {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut ks_rx = self.kill_switch.subscribe();
        if source == ActionSource::AiMcp && self.kill_switch.is_tripped() {
            return RpcResponse::Error {
                code: "kill_switch_tripped".into(),
                message: "Operation aborted by local user before shell command started".into(),
            };
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return err_resp("shell_spawn_failed", e),
        };
        let child_pid = child.id();

        let stdout_pipe = child.stdout.take().expect("piped stdout");
        let stderr_pipe = child.stderr.take().expect("piped stderr");

        let mut out_task = tokio::spawn(read_capped_stream(stdout_pipe, cap));
        let mut err_task = tokio::spawn(read_capped_stream(stderr_pipe, cap));

        let mut timed_out = false;
        let mut aborted_by_ks = false;

        let status_res = tokio::select! {
            res = child.wait() => Some(res),
            _ = tokio::time::sleep(timeout_dur) => {
                timed_out = true;
                terminate_shell_process_tree(child_pid, &mut child).await;
                None
            }
            Ok(()) = ks_rx.changed(), if source == ActionSource::AiMcp => {
                if *ks_rx.borrow() {
                    aborted_by_ks = true;
                    terminate_shell_process_tree(child_pid, &mut child).await;
                    None
                } else {
                    Some(child.wait().await)
                }
            }
        };

        if aborted_by_ks {
            out_task.abort();
            err_task.abort();
            return RpcResponse::Error {
                code: "kill_switch_tripped".into(),
                message: "Operation aborted by local user while shell command was running".into(),
            };
        }

        let (stdout_bytes, out_trunc) = if timed_out {
            match tokio::time::timeout(Duration::from_millis(120), &mut out_task).await {
                Ok(res) => res.unwrap_or_default(),
                Err(_) => {
                    out_task.abort();
                    (Vec::new(), false)
                }
            }
        } else {
            out_task.await.unwrap_or_default()
        };

        let (stderr_bytes, err_trunc) = if timed_out {
            match tokio::time::timeout(Duration::from_millis(120), &mut err_task).await {
                Ok(res) => res.unwrap_or_default(),
                Err(_) => {
                    err_task.abort();
                    (Vec::new(), false)
                }
            }
        } else {
            err_task.await.unwrap_or_default()
        };

        let exit_code = match status_res {
            Some(Ok(st)) => st.code().unwrap_or(-1),
            Some(Err(e)) => return err_resp("shell_wait_failed", e),
            None => -1,
        };

        RpcResponse::ShellOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            timed_out,
            truncated: out_trunc || err_trunc,
        }
    }

    async fn read_file_chunk(&self, path: &str, offset: u64, max_bytes: usize) -> RpcResponse {
        let limit = max_bytes.clamp(1, MAX_FILE_READ_CHUNK);
        let mut file = match fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => return err_resp("file_open_failed", format!("{path}: {e}")),
        };
        let meta = match file.metadata().await {
            Ok(m) => m,
            Err(e) => return err_resp("file_stat_failed", format!("{path}: {e}")),
        };
        let total_size = meta.len();
        if offset >= total_size {
            return RpcResponse::FileData {
                bytes: Vec::new(),
                total_size,
                eof: true,
            };
        }
        if let Err(e) = file.seek(SeekFrom::Start(offset)).await {
            return err_resp("file_seek_failed", e);
        }

        let to_read = ((total_size - offset) as usize).min(limit);
        let mut buf = vec![0u8; to_read];
        let mut read_total = 0usize;
        while read_total < to_read {
            match file.read(&mut buf[read_total..]).await {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) => return err_resp("file_read_failed", e),
            }
        }
        buf.truncate(read_total);
        let eof = offset + (read_total as u64) >= total_size;
        RpcResponse::FileData {
            bytes: buf,
            total_size,
            eof,
        }
    }

    async fn write_file_chunk(
        &self,
        path: &str,
        bytes: &[u8],
        append: bool,
        create_dirs: bool,
    ) -> RpcResponse {
        let p = PathBuf::from(path);
        if create_dirs
            && let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent).await
        {
            return err_resp("mkdir_failed", format!("{}: {e}", parent.display()));
        }

        let open_res = if append {
            OpenOptions::new().create(true).append(true).open(&p).await
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&p)
                .await
        };

        let mut file = match open_res {
            Ok(f) => f,
            Err(e) => return err_resp("file_open_write_failed", format!("{path}: {e}")),
        };
        if let Err(e) = file.write_all(bytes).await {
            return err_resp("file_write_failed", e);
        }
        let _ = file.flush().await;
        RpcResponse::FileWriteOk {
            bytes_written: bytes.len(),
        }
    }
}

async fn read_capped_stream<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(cap.min(8192));
    let mut truncated = false;
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let room = cap - out.len();
                    let take = room.min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (out, truncated)
}

fn truncate_utf8_str(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn err_resp(code: &str, err: impl std::fmt::Display) -> RpcResponse {
    RpcResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Kill the spawned shell AND all forked descendants in its process group / Windows job tree.
async fn terminate_shell_process_tree(child_pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child_pid
        && pid > 0
        && let Ok(pgid) = i32::try_from(pid)
    {
        // SAFETY: `child` was spawned with `.process_group(0)`, so `-pgid` targets only its own process group.
        unsafe {
            let _ = kill(-pgid, 9 /* SIGKILL */);
        }
    }

    #[cfg(windows)]
    if let Some(pid) = child_pid {
        let _ = AsyncCommand::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }

    let _ = child.kill().await;
}

/// Live RTT-aware adaptive pacing, concurrency, resolution, and compression policy.
///
/// Cover the ACK round trip with a bounded frame window. Byte budgets are
/// ceilings; the live sender additionally follows QUIC congestion control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveMediaPolicy {
    pub max_inflight_frames: u32,
    pub max_inflight_bytes: u32,
    pub effective_fps: u8,
    pub effective_max_dimension: u32,
    pub fullscreen_bands: usize,
    pub keyframe_jpeg_quality: u8,
    pub motion_jpeg_quality: u8,
    pub local_patch_jpeg_quality: u8,
    pub stationary_sharpen_quality: u8,
    pub sharpen_batch_tiles: u32,
    pub settle_delay_ms: u64,
    pub h264_max_bitrate_bps: Option<u32>,
}

pub fn compute_adaptive_media_policy(
    rtt: Duration,
    spec_fps: u8,
    spec_max_dimension: u32,
    spec_quality: u8,
) -> AdaptiveMediaPolicy {
    let rtt_ms = rtt.as_millis() as u64;
    let clamped_dim = spec_max_dimension.clamp(320, 7680);
    let clamped_q = spec_quality.clamp(20, 100);
    let effective_fps = spec_fps.clamp(
        1,
        match rtt_ms {
            0..65 => 60,
            65..100 => 48,
            100..200 => 36,
            _ => 24,
        },
    );
    // A slot is held from encode start through the final packet's ACK. Allow
    // one delayed ACK (25ms) and one frame for encoding, without a deep FIFO.
    let max_inflight_frames =
        (1 + ((rtt_ms.min(1000) + 25) * u64::from(effective_fps)).div_ceil(1000)).min(8) as u32;

    if rtt_ms >= 100 {
        if rtt_ms >= 200 {
            AdaptiveMediaPolicy {
                max_inflight_frames,
                max_inflight_bytes: 256 * 1024,
                effective_fps,
                effective_max_dimension: clamped_dim.min(1152),
                fullscreen_bands: 2,
                keyframe_jpeg_quality: clamped_q.min(50).clamp(36, 50),
                motion_jpeg_quality: clamped_q.min(48).clamp(35, 48),
                local_patch_jpeg_quality: clamped_q.clamp(72, 84),
                stationary_sharpen_quality: clamped_q.max(88),
                sharpen_batch_tiles: 12,
                settle_delay_ms: 180,
                h264_max_bitrate_bps: Some(1_600_000),
            }
        } else {
            let cap_dim = if rtt_ms >= 135 { 1280 } else { 1440 };
            AdaptiveMediaPolicy {
                max_inflight_frames,
                max_inflight_bytes: 384 * 1024,
                effective_fps,
                effective_max_dimension: clamped_dim.min(cap_dim),
                fullscreen_bands: 2,
                keyframe_jpeg_quality: clamped_q.min(56).clamp(42, 56),
                motion_jpeg_quality: clamped_q.min(54).clamp(40, 54),
                local_patch_jpeg_quality: clamped_q.clamp(76, 86),
                stationary_sharpen_quality: clamped_q.max(88),
                sharpen_batch_tiles: 16,
                settle_delay_ms: 150,
                h264_max_bitrate_bps: Some(2_400_000),
            }
        }
    } else if rtt_ms >= 65 {
        AdaptiveMediaPolicy {
            max_inflight_frames,
            max_inflight_bytes: 512 * 1024,
            effective_fps,
            effective_max_dimension: clamped_dim.min(1600),
            fullscreen_bands: 2,
            keyframe_jpeg_quality: clamped_q.min(64).clamp(48, 64),
            motion_jpeg_quality: clamped_q.min(60).clamp(46, 60),
            local_patch_jpeg_quality: clamped_q.clamp(80, 90),
            stationary_sharpen_quality: clamped_q.max(91),
            sharpen_batch_tiles: 24,
            settle_delay_ms: 135,
            h264_max_bitrate_bps: Some(4_200_000),
        }
    } else if rtt_ms >= 40 {
        AdaptiveMediaPolicy {
            max_inflight_frames,
            max_inflight_bytes: 768 * 1024,
            effective_fps,
            effective_max_dimension: clamped_dim.min(2560),
            fullscreen_bands: 4,
            keyframe_jpeg_quality: clamped_q.clamp(60, 80),
            motion_jpeg_quality: clamped_q.clamp(56, 74),
            local_patch_jpeg_quality: clamped_q.max(90),
            stationary_sharpen_quality: clamped_q.max(95),
            sharpen_batch_tiles: 32,
            settle_delay_ms: 120,
            h264_max_bitrate_bps: Some(8_500_000),
        }
    } else {
        // Fast native LAN / Direct UDP P2P (<40ms): 100% full sharp resolution, FPS, and Q96 text!
        AdaptiveMediaPolicy {
            max_inflight_frames,
            max_inflight_bytes: 2 * 1024 * 1024,
            effective_fps,
            effective_max_dimension: clamped_dim,
            fullscreen_bands: 4,
            keyframe_jpeg_quality: clamped_q.clamp(62, 84),
            motion_jpeg_quality: clamped_q.clamp(58, 76),
            local_patch_jpeg_quality: clamped_q.max(92),
            stationary_sharpen_quality: clamped_q.max(96),
            sharpen_batch_tiles: 48,
            settle_delay_ms: 110,
            h264_max_bitrate_bps: None,
        }
    }
}

/// A low RTT does not imply that the encoder or available bandwidth can
/// sustain full-resolution motion. Only reduce size when a busy pipeline
/// actually misses its target; slow content alone must not trigger it.
#[derive(Default)]
struct MotionBudget {
    samples: u32,
    busy: Duration,
    elapsed: Duration,
}

impl MotionBudget {
    fn observe(&mut self, frame: Duration, busy: Duration, fps: u8, dimension: u32) -> Option<u32> {
        if fps < 50 || frame > Duration::from_millis(250) {
            *self = Self::default();
            return None;
        }
        self.samples += 1;
        self.busy += busy;
        self.elapsed += frame;
        if self.samples < 5 || self.elapsed < Duration::from_millis(120) {
            return None;
        }
        let actual = self.samples as f64 / self.elapsed.as_secs_f64();
        let busy_fraction = self.busy.as_secs_f64() / self.elapsed.as_secs_f64();
        // React to sustained stalls during the first scroll. Keep the longer
        // observation window for isolated slow frames and small timing jitter.
        // At 1080p, transient congestion during QUIC startup can look like
        // overload even on a link that sustains the native size after warmup.
        let severe = dimension >= 3000 && busy_fraction > 0.85 && actual < f64::from(fps) * 0.75;
        if !severe && self.elapsed < Duration::from_millis(320) {
            return None;
        }
        let overloaded = busy_fraction > 0.72 && actual < f64::from(fps) * 0.88;
        *self = Self::default();
        if !overloaded || dimension <= 1280 {
            return None;
        }
        Some(match dimension {
            3000.. => 1920,
            2200.. => 1600,
            _ => 1280,
        })
    }
}

#[derive(Default)]
struct InflightTracker {
    frames: AtomicU32,
    bytes: AtomicU32,
    notify: Notify,
}

struct InflightFrameGuard {
    tracker: Arc<InflightTracker>,
    reserved_bytes: u32,
}

impl InflightFrameGuard {
    fn reserve_bytes(&mut self, bytes: usize) {
        let add = bytes.min(u32::MAX as usize) as u32;
        if add > 0 {
            self.tracker.bytes.fetch_add(add, Ordering::AcqRel);
            self.reserved_bytes = self.reserved_bytes.saturating_add(add);
        }
    }
}

impl Drop for InflightFrameGuard {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            self.tracker
                .bytes
                .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        }
        self.tracker.frames.fetch_sub(1, Ordering::AcqRel);
        self.tracker.notify.notify_waiters();
    }
}

struct OutboundUniFrame {
    is_keyframe: bool,
    wire_bytes: Vec<u8>,
    inflight_guard: InflightFrameGuard,
}

struct UniEncodeStep {
    is_keyframe: bool,
    had_motion: bool,
    pending_sharpen: u64,
    h264_pframes: u8,
    candidate_canvas: LiveFrame,
    wire_bytes: Vec<u8>,
}

#[derive(Default)]
struct EncoderFallback {
    texture: Option<String>,
    hardware: Option<String>,
}

struct PipelineCleanupGuard {
    stop_flag: Arc<AtomicBool>,
    slot_cvar: Arc<Condvar>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for PipelineCleanupGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.slot_cvar.notify_all();
        for h in &self.handles {
            h.abort();
        }
    }
}

/// 3-Stage RTT-Reactive Desktop Media Pipeline (`prefer_uni_stream = true`):
/// - **Stage 1 (`apus-cap` OS Thread)**: Captures frames into a 1-slot latest-frame mailbox,
///   overwriting (and recycling) any unencoded frame so Stage 2 always encodes the **freshest**
///   screen state rather than a stale snapshot parked behind slow relay round-trips.
/// - **Stage 2 (Parallel SIMD Dirty-Rect / 4-Band Encoder)**: Waits for live RTT-aware
///   in-flight backpressure BEFORE popping `latest_raw`, coalescing
///   all intermediate dirty rects onto a single crisp frame.
/// - **Stage 3 (Concurrent QUIC Uni-Stream Sender)**: Transmits `ZTM2` frames and releases the
///   `InflightFrameGuard` only when `send.stopped()` confirms stream drain (or resets timed-out
///   zombie streams and requests a fresh keyframe).
#[allow(clippy::too_many_arguments)]
async fn run_overlapped_uni_media_pipeline(
    media_conn: Connection,
    media_auth: Arc<AtomicBool>,
    capture: CaptureService,
    control: Arc<dyn ControlBackend>,
    rx: &mut watch::Receiver<LiveStreamSpec>,
    media_kf: Arc<Notify>,
    media_force_idr: Arc<AtomicBool>,
    frame_seq: Arc<AtomicU32>,
    last_sent_cursor: Arc<AtomicU8>,
    first_uni_frame_opened: Arc<AtomicBool>,
    cursor_nudge: Arc<Notify>,
) {
    let inflight = Arc::new(InflightTracker::default());
    let initial_rtt_us = media_conn
        .stats()
        .path
        .rtt
        .as_micros()
        .min(u128::from(u64::MAX)) as u64;
    let shared_rtt_us = Arc::new(AtomicU64::new(initial_rtt_us));

    let initial_spec = *rx.borrow();
    let spec_shared = Arc::new(Mutex::new(initial_spec));
    let latest_raw = Arc::new(Mutex::new(None));
    let slot_cvar = Arc::new(Condvar::new());
    let raw_ready_notify = Arc::new(Notify::new());
    let stop_flag = Arc::new(AtomicBool::new(false));
    let idle_streak = Arc::new(AtomicU32::new(0));
    let motion_limit = Arc::new(AtomicU32::new(u32::MAX));
    let captured = Arc::new(AtomicU32::new(0));
    let prev_canvas: Arc<Mutex<Option<LiveFrame>>> = Arc::new(Mutex::new(None));
    let fallback = Arc::new(Mutex::new(EncoderFallback::default()));
    let cap_fallback = fallback.clone();

    let (tx_wire, mut rx_wire) = mpsc::channel::<OutboundUniFrame>(2);

    // Stage 1: Dedicated OS Capture Thread (always overwrites `latest_raw` with freshest snapshot!)
    let cap_stop = stop_flag.clone();
    let cap_latest = latest_raw.clone();
    let cap_cvar = slot_cvar.clone();
    let cap_ready = raw_ready_notify.clone();
    let cap_spec = spec_shared.clone();
    let cap_idle = idle_streak.clone();
    let cap_limit = motion_limit.clone();
    let cap_count = captured.clone();
    let cap_rtt_us = shared_rtt_us.clone();
    let cap_svc = capture;
    let spawn_ok = std::thread::Builder::new()
        .name("apus-cap".into())
        .spawn(move || {
            let mut live_capture = cap_svc.live_capture();
            let mut previous_capture: Option<LiveFrame> = None;
            let mut active_max_dim: Option<u32> = None;
            let mut last_spec_max_dim: u32 = 0;
            let mut upscale_ready_ticks: u8 = 0;
            let mut next_tick = std::time::Instant::now();

            loop {
                if cap_stop.load(Ordering::Acquire) {
                    break;
                }

                let tick_started = std::time::Instant::now();
                let spec = *cap_spec.lock();
                let cur_rtt = Duration::from_micros(cap_rtt_us.load(Ordering::Relaxed));
                let policy = compute_adaptive_media_policy(
                    cur_rtt,
                    spec.fps,
                    spec.max_dimension,
                    spec.quality,
                );

                // Reset hysteresis immediately when user explicitly changes resolution preset
                if spec.max_dimension != last_spec_max_dim {
                    last_spec_max_dim = spec.max_dimension;
                    active_max_dim = Some(policy.effective_max_dimension);
                    upscale_ready_ticks = 0;
                }

                let target_dim = policy.effective_max_dimension;
                let effective_max_dim = match active_max_dim {
                    None => {
                        active_max_dim = Some(target_dim);
                        target_dim
                    }
                    Some(cur_dim) if target_dim < cur_dim => {
                        // Downscale immediately on RTT spike / relay congestion
                        upscale_ready_ticks = 0;
                        active_max_dim = Some(target_dim);
                        target_dim
                    }
                    Some(cur_dim) if target_dim > cur_dim => {
                        // Restore 100% full sharp quality rapidly when RTT drops < 40ms (e.g. Direct P2P),
                        // while requiring 8 stable ticks near intermediate boundaries to prevent keyframe thrash.
                        upscale_ready_ticks = upscale_ready_ticks.saturating_add(1);
                        let needed = if cur_rtt < Duration::from_millis(40) {
                            2
                        } else {
                            8
                        };
                        if upscale_ready_ticks >= needed {
                            upscale_ready_ticks = 0;
                            active_max_dim = Some(target_dim);
                            target_dim
                        } else {
                            cur_dim
                        }
                    }
                    Some(cur_dim) => {
                        upscale_ready_ticks = 0;
                        cur_dim
                    }
                };

                let base_interval =
                    Duration::from_micros(1_000_000 / u64::from(policy.effective_fps.max(1)));
                let want_hw_h264 = matches!(
                    spec.codec,
                    LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                );

                let allow_gpu = want_hw_h264
                    && cap_fallback.lock().texture.is_none()
                    && is_hardware_h264_available();
                if let Ok(pixels) = live_capture.capture_live(
                    spec.monitor_id,
                    spec.fps,
                    spec.max_dimension,
                    effective_max_dim.min(cap_limit.load(Ordering::Relaxed)),
                    want_hw_h264,
                    spec.hide_cursor,
                    allow_gpu,
                ) {
                    if cap_stop.load(Ordering::Acquire) {
                        break;
                    }
                    // A native timeout returns the cached Arc for sharpening
                    // and PLI. Count new captures, not ticks of the poll loop.
                    if previous_capture
                        .as_ref()
                        .is_none_or(|p| !p.same_frame(&pixels))
                    {
                        cap_count.fetch_add(1, Ordering::Relaxed);
                        if let Some(old) = previous_capture.replace(pixels.clone()) {
                            old.recycle();
                        }
                    }
                    let superseded = cap_latest.lock().replace((
                        pixels,
                        spec,
                        live_capture.backend,
                        live_capture.fallback.clone(),
                    ));
                    if let Some((old, ..)) = superseded {
                        old.recycle();
                    }
                    cap_ready.notify_one();
                } else {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }

                let streak = cap_idle.load(Ordering::Relaxed);
                let target_interval = if streak > 45 {
                    base_interval.max(Duration::from_millis(24))
                } else {
                    base_interval
                };
                // Keep an absolute cadence. Relative sleeps accumulate the OS
                // scheduler's timer slack on every frame. Discard missed slots
                // after a stall instead of capturing a burst to catch up.
                if tick_started < next_tick
                    || tick_started.duration_since(next_tick) >= target_interval
                {
                    next_tick = tick_started;
                }
                next_tick += target_interval;
                let now = std::time::Instant::now();
                if now < next_tick {
                    let mut lock = cap_latest.lock();
                    let _ = cap_cvar.wait_until(&mut lock, next_tick);
                } else {
                    next_tick = now;
                }
            }
        });

    if spawn_ok.is_err() {
        return;
    }

    // Stage 3: Concurrent QUIC Unidirectional Stream Sender
    let send_conn = media_conn.clone();
    let send_force_idr = media_force_idr.clone();
    let send_rtt_us = shared_rtt_us.clone();
    let send_uni_ready = first_uni_frame_opened;
    let send_cursor_nudge = cursor_nudge;
    let sender_handle = tokio::spawn(async move {
        while let Some(pkt) = rx_wire.recv().await {
            let live_rtt = send_conn.stats().path.rtt;
            send_rtt_us.store(
                live_rtt.as_micros().min(u128::from(u64::MAX)) as u64,
                Ordering::Relaxed,
            );
            let inflight_guard = pkt.inflight_guard;
            if let Ok(mut send) = send_conn.open_uni().await {
                if !send_uni_ready.swap(true, Ordering::AcqRel) {
                    send_cursor_nudge.notify_one();
                }
                // Lower priority (`-1`) than interactive control/input RPC streams (`10`) so human
                // clicks, keystrokes, and PLI requests never queue behind video keyframes.
                let _ = send.set_priority(-1);
                if send.write_all(&pkt.wire_bytes).await.is_ok() && send.finish().is_ok() {
                    let size_allowance_ms = (pkt.wire_bytes.len() as u64 / 20)
                        .min(if pkt.is_keyframe { 5500 } else { 1800 });
                    let base_ms = (live_rtt.as_millis() as u64)
                        .saturating_mul(8)
                        .max(if pkt.is_keyframe { 2200 } else { 1200 });
                    let max_cap_ms = if pkt.is_keyframe { 8000 } else { 3600 };
                    let drain_timeout =
                        Duration::from_millis(base_ms.saturating_add(size_allowance_ms).min(max_cap_ms));
                    let stall_force_idr = send_force_idr.clone();
                    tokio::spawn(async move {
                        if tokio::time::timeout(drain_timeout, send.stopped())
                            .await
                            .is_err()
                        {
                            // Abandon multi-second stalled stream so quinn stops retransmitting
                            // stale video bytes and emit a fresh full keyframe on the next frame!
                            let _ = send.reset(1u32.into());
                            stall_force_idr.store(true, Ordering::Release);
                        }
                        drop(inflight_guard);
                    });
                    continue;
                }
            }
            send_force_idr.store(true, Ordering::Release);
            drop(inflight_guard);
            if send_conn.close_reason().is_some() {
                break;
            }
        }
    });

    // Stage 2: Parallel SIMD Dirty-Rect & 4-Band Encoder (gated by live RTT concurrency window)
    let enc_conn = media_conn.clone();
    let enc_inflight = inflight;
    let enc_rtt_us = shared_rtt_us;
    let enc_latest = latest_raw;
    let enc_ready = raw_ready_notify.clone();
    let enc_spec = spec_shared.clone();
    let enc_prev = prev_canvas.clone();
    let enc_force_idr = media_force_idr.clone();
    let enc_idle = idle_streak.clone();
    let enc_frame_seq = frame_seq;
    let enc_ctrl = control;
    let enc_last_cursor = last_sent_cursor;
    let enc_limit = motion_limit.clone();
    let encoder_handle = tokio::spawn(async move {
        let hw_encoder: Arc<Mutex<Option<Box<dyn HardwareVideoEncoder>>>> =
            Arc::new(Mutex::new(None));
        let mut pending_sharpen_mask: u64 = 0;
        let mut stationary_h264_pframes: u8 = 0;
        let mut last_motion_at = tokio::time::Instant::now();
        let mut budget = MotionBudget::default();
        let mut sample_start = Instant::now();
        let mut encoded = 0u32;
        let mut encoding = Duration::ZERO;
        let mut blocked = Duration::ZERO;

        loop {
            let started = Instant::now();
            if enc_conn.close_reason().is_some() {
                break;
            }

            // Apply backpressure before taking the latest snapshot. Never drop
            // an already encoded delta that a later frame may depend on.
            let (mut inflight_guard, policy) = loop {
                if enc_conn.close_reason().is_some() {
                    return;
                }
                let notified = enc_inflight.notify.notified();
                let path = enc_conn.stats().path;
                let live_rtt = path.rtt;
                enc_rtt_us.store(
                    live_rtt.as_micros().min(u128::from(u64::MAX)) as u64,
                    Ordering::Relaxed,
                );
                let cur_spec = *enc_spec.lock();
                let pol = compute_adaptive_media_policy(
                    live_rtt,
                    cur_spec.fps,
                    cur_spec.max_dimension,
                    cur_spec.quality,
                );
                let cur_frames = enc_inflight.frames.load(Ordering::Acquire);
                let cur_bytes = enc_inflight.bytes.load(Ordering::Acquire);
                // Allow a small margin for delayed ACKs. A single large keyframe
                // always makes progress, even during congestion recovery.
                let byte_budget =
                    (path.cwnd + path.cwnd / 4).min(u64::from(pol.max_inflight_bytes));
                if cur_frames < pol.max_inflight_frames
                    && (cur_frames == 0 || u64::from(cur_bytes) < byte_budget)
                {
                    enc_inflight.frames.fetch_add(1, Ordering::AcqRel);
                    break (
                        InflightFrameGuard {
                            tracker: enc_inflight.clone(),
                            reserved_bytes: 0,
                        },
                        pol,
                    );
                }
                tokio::select! {
                    _ = enc_conn.closed() => return,
                    _ = notified => {}
                }
            };

            let waited = started.elapsed();
            blocked += waited;
            let (pixels, captured_spec, backend, capture_error) = loop {
                let notified = enc_ready.notified();
                if let Some(img) = enc_latest.lock().take() {
                    break img;
                }
                tokio::select! {
                    _ = enc_conn.closed() => return,
                    _ = notified => {}
                }
            };

            // A capture started before the toggle must not consume the
            // forced keyframe for the new cursor policy.
            let (spec, force_idr) = {
                let current = enc_spec.lock();
                if captured_spec != *current {
                    continue;
                }
                (*current, enc_force_idr.swap(false, Ordering::AcqRel))
            };
            let enc_slot = hw_encoder.clone();
            let errors = fallback.clone();
            let gpu_input = pixels.is_gpu();
            let prev_slot = enc_prev.clone();
            let ctrl_for_kf = enc_ctrl.clone();
            let last_cur_for_kf = enc_last_cursor.clone();
            let sample_kf_cursor = move || {
                let shape = ctrl_for_kf.query_cursor_shape();
                let _ = last_cur_for_kf.compare_exchange(
                    RemoteCursorShape::WIRE_UNSPECIFIED,
                    shape.to_wire_byte(),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                shape
            };
            // Don't send a large JPEG refinement at the temporary size just
            // before the full-resolution keyframe replaces it.
            let settled = enc_limit.load(Ordering::Relaxed) == u32::MAX
                && last_motion_at.elapsed() >= Duration::from_millis(policy.settle_delay_ms);
            let cur_pending_sharpen = if force_idr { 0 } else { pending_sharpen_mask };
            let cur_h264_p = if force_idr {
                0
            } else {
                stationary_h264_pframes
            };
            let next_fid = enc_frame_seq.load(Ordering::Relaxed);

            let encode_start = Instant::now();
            let uni_res = tokio::task::spawn_blocking(move || -> Result<Option<UniEncodeStep>> {
                let want_hw_h264 = matches!(
                    spec.codec,
                    LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                );
                let (img_w, img_h) = pixels.dimensions();
                let prev_opt = prev_slot.lock().clone();

                let mut is_reset = force_idr
                    || prev_opt.as_ref().is_none_or(|p| {
                        p.dimensions() != (img_w, img_h) || p.is_gpu() != gpu_input
                    });
                let dirty_mask = if is_reset {
                    ALL_DIRTY_TILES_MASK
                } else if let Some(prev) = prev_opt.as_ref() {
                    if prev.same_frame(&pixels) {
                        0
                    } else if let (Some(prev), Some(cur_arc)) = (prev.rgba(), pixels.rgba()) {
                        // Video uses a single full-frame reference. Stop at the
                        // first change instead of walking all 48 bitmap tiles.
                        if want_hw_h264 && enc_slot.lock().is_some() {
                            if prev.as_raw() == cur_arc.as_raw() {
                                0
                            } else {
                                ALL_DIRTY_TILES_MASK
                            }
                        } else {
                            detect_dirty_tile_mask(prev, cur_arc)
                        }
                    } else {
                        ALL_DIRTY_TILES_MASK
                    }
                } else {
                    ALL_DIRTY_TILES_MASK
                };

                // 1. Hardware H.264 over reliable QUIC Unidirectional Stream (zero lost P-frames!)
                if gpu_input && errors.lock().texture.is_some() {
                    return Ok(None);
                }
                if want_hw_h264 && (enc_slot.lock().is_some() || is_hardware_h264_available()) {
                    let mut enc_guard = enc_slot.lock();
                    if enc_guard.is_none() {
                        match create_hardware_h264_encoder() {
                            Ok(enc) => *enc_guard = Some(enc),
                            Err(e) => errors.lock().hardware = Some(format!("{e:#}")),
                        }
                    }
                    if let Some(enc) = enc_guard.as_mut() {
                        enc.set_max_bitrate_bps(policy.h264_max_bitrate_bps);
                        let mut next_p = cur_h264_p;
                        if dirty_mask != 0 {
                            next_p = 0;
                        } else if next_p < 3 {
                            next_p += 1;
                        } else {
                            pixels.recycle();
                            return Ok(None);
                        }
                        if is_reset {
                            enc.force_keyframe();
                        }
                        let packet = enc.encode_live_frame(&pixels);
                        if let Ok((is_kf, annex_b)) = packet {
                            errors.lock().hardware = None;
                            let frame = UniMediaFrame {
                                frame_id: next_fid,
                                codec: enc.codec(),
                                keyframe: is_kf,
                                stationary_sharpen: false,
                                width: img_w.min(u16::MAX as u32) as u16,
                                height: img_h.min(u16::MAX as u32) as u16,
                                rects: vec![MediaRect {
                                    x: 0,
                                    y: 0,
                                    w: img_w.min(u16::MAX as u32) as u16,
                                    h: img_h.min(u16::MAX as u32) as u16,
                                    data: annex_b,
                                }],
                                cursor_shape: (is_kf && !spec.hide_cursor).then(&sample_kf_cursor),
                            };
                            return Ok(Some(UniEncodeStep {
                                is_keyframe: is_kf,
                                had_motion: dirty_mask != 0,
                                pending_sharpen: 0,
                                h264_pframes: next_p,
                                candidate_canvas: pixels,
                                wire_bytes: frame.encode(),
                            }));
                        } else if let Err(e) = packet {
                            if gpu_input {
                                errors.lock().texture = Some(format!("D3D11 → MFT: {e:#}"));
                            } else {
                                errors.lock().hardware = Some(format!("H.264: {e:#}"));
                            }
                        }
                        // The controller may still be waiting for a video frame.
                        // A partial bitmap cannot safely reference that canvas.
                        is_reset = true;
                    }
                    *enc_guard = None;
                } else {
                    *enc_slot.lock() = None;
                    if want_hw_h264 {
                        errors
                            .lock()
                            .hardware
                            .get_or_insert_with(|| "H.264 hardware unavailable".into());
                    } else {
                        errors.lock().hardware = None;
                    }
                }

                // 2. Multi-Core Parallel SIMD Dirty-Rect & 4-Band JPEG / Lossless WebP Pipeline
                let Some(cur_arc) = pixels.rgba() else {
                    // The failed GPU picture cannot serve as a bitmap reference.
                    // Request CPU pixels from WGC and bootstrap a new stream.
                    errors
                        .lock()
                        .texture
                        .get_or_insert_with(|| "MFT texture input unavailable".into());
                    *prev_slot.lock() = None;
                    return Ok(None);
                };
                let (img_fmt, wire_codec) = match spec.codec {
                    LiveMediaCodec::Webp => (ImageFormat::Webp, LiveMediaCodec::Webp),
                    _ => (ImageFormat::Jpeg, LiveMediaCodec::Jpeg),
                };
                let is_lossless = img_fmt == ImageFormat::Webp;
                let fullscreen_bands = policy.fullscreen_bands;

                if is_reset {
                    let init_q = if is_lossless {
                        100
                    } else {
                        policy.keyframe_jpeg_quality
                    };
                    let bands =
                        split_fullscreen_into_parallel_bands(img_w, img_h, fullscreen_bands);
                    let out_rects = encode_rgba_rects_parallel(cur_arc, &bands, img_fmt, init_q)?;
                    let frame = UniMediaFrame {
                        frame_id: next_fid,
                        codec: wire_codec,
                        keyframe: true,
                        stationary_sharpen: false,
                        width: img_w.min(u16::MAX as u32) as u16,
                        height: img_h.min(u16::MAX as u32) as u16,
                        rects: out_rects,
                        cursor_shape: (!spec.hide_cursor).then(sample_kf_cursor),
                    };
                    return Ok(Some(UniEncodeStep {
                        is_keyframe: true,
                        had_motion: true,
                        pending_sharpen: if is_lossless { 0 } else { ALL_DIRTY_TILES_MASK },
                        h264_pframes: 0,
                        candidate_canvas: pixels,
                        wire_bytes: frame.encode(),
                    }));
                }

                if dirty_mask != 0 {
                    let dirty_count = dirty_mask.count_ones();
                    if dirty_count > 34 {
                        let motion_q = if is_lossless {
                            100
                        } else {
                            policy.motion_jpeg_quality
                        };
                        let bands =
                            split_fullscreen_into_parallel_bands(img_w, img_h, fullscreen_bands);
                        let out_rects =
                            encode_rgba_rects_parallel(cur_arc, &bands, img_fmt, motion_q)?;
                        let frame = UniMediaFrame {
                            frame_id: next_fid,
                            codec: wire_codec,
                            keyframe: true,
                            stationary_sharpen: false,
                            width: img_w.min(u16::MAX as u32) as u16,
                            height: img_h.min(u16::MAX as u32) as u16,
                            rects: out_rects,
                            cursor_shape: (!spec.hide_cursor).then(sample_kf_cursor),
                        };
                        return Ok(Some(UniEncodeStep {
                            is_keyframe: true,
                            had_motion: true,
                            pending_sharpen: if is_lossless { 0 } else { ALL_DIRTY_TILES_MASK },
                            h264_pframes: 0,
                            candidate_canvas: pixels,
                            wire_bytes: frame.encode(),
                        }));
                    }

                    let coarse_rects = merge_tile_mask_to_rects(dirty_mask, img_w, img_h);
                    let (patch_q, next_sharpen) = if is_lossless {
                        (100, 0)
                    } else if dirty_count <= 6 {
                        // Preserve prior coarse sharpen debt so full tiles still upgrade to Q96 4:4:4 after settling!
                        (policy.local_patch_jpeg_quality, cur_pending_sharpen)
                    } else {
                        (policy.motion_jpeg_quality, cur_pending_sharpen | dirty_mask)
                    };

                    // A scrolling window can span many tiles while leaving broad
                    // unchanged borders. Trim those too, keeping coarse sharpen debt.
                    let tile_rects = if let Some(prev) = prev_opt.as_ref().and_then(LiveFrame::rgba)
                    {
                        let tight = tighten_dirty_rects_mcu_aligned(prev, cur_arc, &coarse_rects);
                        if tight.is_empty() {
                            coarse_rects
                        } else {
                            tight
                        }
                    } else {
                        coarse_rects
                    };

                    let tile_rects = balance_motion_rects(tile_rects, fullscreen_bands);
                    let out_rects =
                        encode_rgba_rects_parallel(cur_arc, &tile_rects, img_fmt, patch_q)?;
                    let frame = UniMediaFrame {
                        frame_id: next_fid,
                        codec: wire_codec,
                        keyframe: false,
                        stationary_sharpen: false,
                        width: img_w.min(u16::MAX as u32) as u16,
                        height: img_h.min(u16::MAX as u32) as u16,
                        rects: out_rects,
                        cursor_shape: None,
                    };
                    return Ok(Some(UniEncodeStep {
                        is_keyframe: false,
                        had_motion: true,
                        pending_sharpen: next_sharpen,
                        h264_pframes: 0,
                        candidate_canvas: pixels,
                        wire_bytes: frame.encode(),
                    }));
                }

                // Stationary settle pass: upgrade touched tiles to Q96 4:4:4 (batched on high-RTT paths)
                if cur_pending_sharpen != 0 && settled {
                    let (batch_mask, remaining_mask) = if policy.sharpen_batch_tiles < 48 {
                        let mut picked = 0u64;
                        let mut count = 0u32;
                        for bit_idx in 0..48 {
                            let bit = 1u64 << bit_idx;
                            if (cur_pending_sharpen & bit) != 0 {
                                picked |= bit;
                                count += 1;
                                if count >= policy.sharpen_batch_tiles {
                                    break;
                                }
                            }
                        }
                        (picked, cur_pending_sharpen & !picked)
                    } else {
                        (cur_pending_sharpen, 0u64)
                    };
                    let tile_rects = merge_tile_mask_to_rects(batch_mask, img_w, img_h);
                    // A full-screen settle pass otherwise merges into one slow
                    // JPEG, holding up the next motion frame on the encoder.
                    let tile_rects = balance_motion_rects(tile_rects, fullscreen_bands);
                    let out_rects = encode_rgba_rects_parallel(
                        cur_arc,
                        &tile_rects,
                        img_fmt,
                        policy.stationary_sharpen_quality,
                    )?;
                    let frame = UniMediaFrame {
                        frame_id: next_fid,
                        codec: wire_codec,
                        keyframe: false,
                        stationary_sharpen: true,
                        width: img_w.min(u16::MAX as u32) as u16,
                        height: img_h.min(u16::MAX as u32) as u16,
                        rects: out_rects,
                        cursor_shape: None,
                    };
                    return Ok(Some(UniEncodeStep {
                        is_keyframe: false,
                        had_motion: false,
                        pending_sharpen: remaining_mask,
                        h264_pframes: 0,
                        candidate_canvas: pixels,
                        wire_bytes: frame.encode(),
                    }));
                }

                pixels.recycle();
                Ok(None)
            })
            .await;

            let encode_time = encode_start.elapsed();
            if *enc_spec.lock() != spec {
                // The new policy requires a fresh keyframe even if this
                // encode completed after the controller switched modes.
                enc_force_idr.store(true, Ordering::Release);
                continue;
            }
            let since_motion = last_motion_at.elapsed();
            if matches!(&uni_res, Ok(Ok(None))) && since_motion >= Duration::from_millis(350) {
                enc_limit.store(u32::MAX, Ordering::Relaxed);
                budget = MotionBudget::default();
            }
            match uni_res {
                Ok(Ok(Some(step))) => {
                    encoding += encode_time;
                    encoded += 1;
                    if step.had_motion {
                        last_motion_at = tokio::time::Instant::now();
                        let (w, h) = step.candidate_canvas.dimensions();
                        if force_idr {
                            budget = MotionBudget::default();
                        } else if let Some(limit) = budget.observe(
                            since_motion,
                            waited + encode_time,
                            policy.effective_fps,
                            w.max(h),
                        ) {
                            enc_limit.fetch_min(limit, Ordering::Relaxed);
                        }
                    }
                    pending_sharpen_mask = step.pending_sharpen;
                    stationary_h264_pframes = step.h264_pframes;
                    let old_prev = enc_prev.lock().replace(step.candidate_canvas);
                    if let Some(old) = old_prev {
                        old.recycle();
                    }
                    enc_idle.store(0, Ordering::Relaxed);
                    enc_frame_seq.fetch_add(1, Ordering::Relaxed);

                    inflight_guard.reserve_bytes(step.wire_bytes.len());
                    if tx_wire
                        .send(OutboundUniFrame {
                            is_keyframe: step.is_keyframe,
                            wire_bytes: step.wire_bytes,
                            inflight_guard,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ => {
                    enc_idle.fetch_add(1, Ordering::Relaxed);
                    drop(inflight_guard);
                }
            }
            let elapsed = sample_start.elapsed();
            if elapsed >= Duration::from_secs(1) {
                let rate = |count| (f64::from(count) / elapsed.as_secs_f64()).round() as u8;
                let avg = |duration: Duration| {
                    (duration.as_secs_f64() * 1000.0 / f64::from(encoded.max(1))).round() as u16
                };
                let stats = MediaStatsDatagram {
                    captured: rate(captured.swap(0, Ordering::Relaxed)),
                    encoded: rate(encoded),
                    encode_ms: avg(encoding),
                    blocked_ms: avg(blocked),
                };
                let _ = enc_conn.send_datagram(stats.encode());
                let name = hw_encoder.lock().as_ref().map(|enc| enc.name().to_owned());
                let conversion = if name.is_none() {
                    "CPU"
                } else if gpu_input {
                    "D3D11 BGRA → NV12"
                } else if cfg!(windows) {
                    "CPU RGBA → NV12"
                } else {
                    "RGBA"
                };
                let encoder = name.unwrap_or_else(|| match spec.codec {
                    LiveMediaCodec::Webp => "WebP".into(),
                    _ => "JPEG".into(),
                });
                let errors = fallback.lock();
                let video = matches!(
                    spec.codec,
                    LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                );
                let reasons = [
                    capture_error,
                    errors.hardware.clone(),
                    video.then(|| errors.texture.clone()).flatten(),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
                let _ = enc_conn.send_datagram(
                    MediaPipeline {
                        capture: backend.into(),
                        encoder,
                        conversion: conversion.into(),
                        fallback_reason: (!reasons.is_empty()).then(|| reasons.join("; ")),
                    }
                    .encode(),
                );
                sample_start = Instant::now();
                encoded = 0;
                encoding = Duration::ZERO;
                blocked = Duration::ZERO;
            }
        }
    });

    let _cleanup = PipelineCleanupGuard {
        stop_flag,
        slot_cvar: slot_cvar.clone(),
        handles: vec![encoder_handle, sender_handle],
    };

    loop {
        tokio::select! {
            _ = media_conn.closed() => {
                break;
            }
            _ = media_kf.notified() => {
                media_force_idr.store(true, Ordering::Release);
                idle_streak.store(0, Ordering::Relaxed);
                slot_cvar.notify_all();
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next_spec = *rx.borrow_and_update();
                if !next_spec.enabled
                    || !next_spec.prefer_uni_stream
                    || !media_auth.load(Ordering::Acquire)
                {
                    break;
                }
                let mut current = spec_shared.lock();
                *current = next_spec;
                motion_limit.store(u32::MAX, Ordering::Relaxed);
                *prev_canvas.lock() = None;
                idle_streak.store(0, Ordering::Relaxed);
                media_force_idr.store(true, Ordering::Release);
                drop(current);
                slot_cvar.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autohost::{PersistedMeshSettings, load_mesh_settings_from, save_mesh_settings_to};

    #[test]
    fn motion_budget_only_downscales_sustained_encoder_or_transport_pressure() {
        let mut budget = MotionBudget::default();
        let ms = Duration::from_millis;
        for _ in 0..60 {
            assert_eq!(budget.observe(ms(33), ms(4), 60, 3840), None);
        }
        for _ in 0..60 {
            assert_eq!(budget.observe(ms(33), ms(32), 30, 3840), None);
        }
        // An isolated delayed frame must not lower resolution.
        assert_eq!(budget.observe(ms(70), ms(68), 60, 3840), None);
        for _ in 0..16 {
            assert_eq!(budget.observe(ms(16), ms(5), 60, 3840), None);
        }
        assert!((0..6).any(|_| budget.observe(ms(33), ms(30), 60, 3840) == Some(1920)));
        for _ in 0..5 {
            assert_eq!(budget.observe(ms(33), ms(30), 60, 1920), None);
        }
        for _ in 0..60 {
            assert_eq!(budget.observe(ms(33), ms(31), 60, 1280), None);
        }
    }

    #[test]
    fn adaptive_media_policy_covers_ack_delay_and_restores_full_sharp_quality() {
        for rtt in [5, 40, 65, 80, 100, 120, 150, 200, 240] {
            let p = compute_adaptive_media_policy(Duration::from_millis(rtt), 60, 3840, 92);
            assert!(
                u64::from(p.max_inflight_frames) * 1000 >= (rtt + 25) * u64::from(p.effective_fps)
            );
            assert!(p.max_inflight_frames <= 8);
            assert_eq!(
                compute_adaptive_media_policy(Duration::from_millis(rtt), 15, 1920, 80)
                    .effective_fps,
                15
            );
        }
        let high_derp = compute_adaptive_media_policy(Duration::from_millis(240), 60, 3840, 92);
        assert_eq!(high_derp.effective_max_dimension, 1152);
        assert_eq!(high_derp.effective_fps, 24);
        assert!(high_derp.motion_jpeg_quality <= 48);
        assert!(high_derp.h264_max_bitrate_bps.is_some());

        let elevated = compute_adaptive_media_policy(Duration::from_millis(120), 60, 3840, 92);
        assert!(elevated.effective_fps >= 30);
        assert!(elevated.effective_max_dimension <= 1440);
        assert!(elevated.keyframe_jpeg_quality <= 56);

        let mid_wan = compute_adaptive_media_policy(Duration::from_millis(75), 60, 3840, 92);
        assert_eq!(mid_wan.effective_max_dimension, 1600);

        // 4. Direct UDP P2P / LAN (<40ms, e.g. 18ms) -> immediately restores 100% native 4K/60fps/Q96 clarity!
        let direct_p2p = compute_adaptive_media_policy(Duration::from_millis(18), 60, 3840, 92);
        assert_eq!(direct_p2p.effective_fps, 60);
        assert_eq!(direct_p2p.effective_max_dimension, 3840);
        assert_eq!(direct_p2p.stationary_sharpen_quality, 96);
        assert_eq!(direct_p2p.sharpen_batch_tiles, 48);
        assert!(direct_p2p.h264_max_bitrate_bps.is_none());
    }

    #[test]
    fn persisted_mesh_settings_presets_custom_broker_and_namespace_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "apusdesk-mesh-cfg-test-{}-{}.json",
            std::process::id(),
            now_unix_ms()
        ));

        let def = load_mesh_settings_from(&tmp);
        assert_eq!(def.preset, "builtin");
        assert_eq!(def.effective_broker(), zerotwo_net::DEFAULT_SIGNAL_ENDPOINT);
        assert!(def.to_virtual_mesh_config().namespace_id().is_none());

        for preset in ["cn", "global", "custom"] {
            let legacy = PersistedMeshSettings {
                preset: preset.into(),
                custom_broker: "legacy.example.com:8883".into(),
                mesh_key: "team".into(),
            };
            std::fs::write(&tmp, serde_json::to_vec(&legacy).unwrap()).unwrap();
            let migrated = load_mesh_settings_from(&tmp);
            assert_eq!(migrated.preset, "builtin");
            assert_eq!(migrated.effective_broker(), zerotwo_net::DEFAULT_SIGNAL_ENDPOINT);
            assert!(migrated.custom_broker.is_empty());
            assert_eq!(migrated.mesh_key, "team");
        }

        // Custom self-hosted 5ms broker + isolated team namespace key
        let custom = PersistedMeshSettings {
            preset: "custom".into(),
            custom_broker: "  wss://signal.example.org  ".into(),
            mesh_key: "  studio-team-key  ".into(),
        };
        save_mesh_settings_to(&tmp, &custom).expect("save mesh settings");
        let loaded = load_mesh_settings_from(&tmp);
        assert_eq!(loaded.preset, "custom");
        assert_eq!(loaded.effective_broker(), "wss://signal.example.org");
        assert_eq!(loaded.mesh_key, "studio-team-key");
        assert!(loaded.to_virtual_mesh_config().namespace_id().is_some());

        let _ = std::fs::remove_file(&tmp);
    }
}
