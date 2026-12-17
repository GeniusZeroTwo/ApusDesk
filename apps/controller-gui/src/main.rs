#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Tauri v2 Human Co-Pilot & Low-Latency P2P QUIC Remote Desktop Controller.
//!
//! Automatically hosts the Local IPC Session Hub (`~/.zerotwo/hub.json`) so external AI clients
//! (`zerotwo-cli mcp` in Claude / Cursor / Antigravity) share the **exact same QUIC tunnel**
//! while the human watches at up to 60fps and retains instant Emergency Kill Switch override.

mod file_drop;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Emitter, Manager, State, Theme,
    ipc::Response as IpcBinaryResponse,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    window::Color,
};
use tokio::task::JoinHandle;
use tracing_subscriber::EnvFilter;
use zerotwo_agent::autohost::{
    CredentialRefreshMode, HostedAgentHandle, HostedAgentOptions, HostedAgentStatus,
    PersistedMeshSettings, default_config_dir, is_autostart_enabled, load_persisted_mesh_settings,
    save_persisted_mesh_settings, set_login_mode, set_persisted_credential_mode,
};
use zerotwo_control::{
    INTERNAL_OVERLAY_HELPER_FLAG, init_platform_dpi_awareness, os_clipboard_change_token,
    run_native_overlay_helper_from_stdin,
};
use zerotwo_mcp::{
    DirectQuicBackend, LocalIpcBackend, LocalIpcHub, McpApprovalDecision, McpControllerGuardMode,
    RemoteBackend, default_hub_descriptor_path, sanitize_inbound_remote_clipboard, serve_mcp_stdio,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_STUN_SERVERS, NodeIdentity, VirtualMeshConfig, ZeroTwoClientSession,
    ZeroTwoEndpoint, discover_lan_peers, discover_local_candidates,
    is_immediate_unpunched_candidate, is_legacy_builtin_relay_ipv4, prewarm_signal_tls,
    prewarm_signaling_room, probe_signal_rtt_ms, public_signal_address,
    resolve_effective_ticket_broker, resolve_effective_ticket_namespace, validate_signal_endpoint,
};
use zerotwo_proto::{
    ActionSource, AgentEvent, CandidateAddr, ConnectionTicket, CoordSpace, CursorPositionDatagram,
    CursorShapeDatagram, DEFAULT_AGENT_PORT, DEFAULT_LAN_DISCOVERY_PORT, FastPointerDatagram,
    FastScrollDatagram, InitialLiveStreamConfig, KeyboardCommand, LanDiscoveredPeer,
    LiveMediaCodec, MediaFrameReassembler, MediaRect, MediaStatsDatagram, MouseButtonKind,
    MouseCommand, PermissionLevel, RemoteCursorShape, RpcRequest, RpcResponse, SystemInfo,
    UniMediaFrame, UniMediaStreamKind, drain_uni_media_stream, seq_is_newer, seq_is_older_or_equal,
};
use zerotwo_update::{
    DEFAULT_GITHUB_REPO, HotUpdateClient, PQ_SIGNATURE_ALGORITHM, PersistedUpdateSettings,
    UpdateCheckError, UpdateCheckErrorKind, UpdateCheckReport, UpdateClientConfig,
    UpdateProgressEvent, VerifiedPendingUpdate, WAIT_FOR_APUSDESK_PREFIX,
    apply_verified_update_and_spawn, cleanup_stale_update_files, current_platform_key,
    embedded_pq_pubkey_b64, load_update_settings_in, parse_pq_public_key,
    pq_pubkey_fingerprint_hex, save_update_settings_in, url_host_label, wait_for_previous_instance,
};

struct GuiSessionWorkers {
    session: ZeroTwoClientSession,
    drops: Arc<file_drop::SessionDrops>,
    datagram_task: JoinHandle<()>,
    uni_media_task: JoinHandle<()>,
    event_poll_task: JoinHandle<()>,
    clipboard_task: JoinHandle<()>,
}

type PendingApprovalMap = BTreeMap<u64, tokio::sync::oneshot::Sender<McpApprovalDecision>>;

#[derive(Debug, Clone, Copy)]
struct LiveStreamPrefs {
    monitor_id: Option<u32>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: LiveMediaCodec,
    hide_cursor: bool,
}

impl Default for LiveStreamPrefs {
    fn default() -> Self {
        Self {
            monitor_id: None,
            fps: 60,
            max_dimension: 3840,
            quality: 92,
            codec: LiveMediaCodec::H264AnnexB,
            hide_cursor: false,
        }
    }
}

impl LiveStreamPrefs {
    fn to_initial_config(self) -> InitialLiveStreamConfig {
        InitialLiveStreamConfig {
            monitor_id: self.monitor_id,
            fps: self.fps.clamp(1, 60),
            max_dimension: self.max_dimension.clamp(480, 7680),
            quality: self.quality.clamp(25, 98),
            codec: self.codec,
            prefer_uni_stream: true,
            hide_cursor: self.hide_cursor,
            supports_gop_stream: true,
        }
    }

    fn configure(self) -> RpcRequest {
        RpcRequest::ConfigureLiveStream {
            enabled: true,
            monitor_id: self.monitor_id,
            fps: self.fps.clamp(1, 60),
            max_dimension: self.max_dimension.clamp(480, 7680),
            quality: self.quality.clamp(25, 98),
            codec: self.codec,
            prefer_uni_stream: true,
            hide_cursor: self.hide_cursor,
            supports_gop_stream: true,
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) const MEDIA_BATCH_MAGIC: &[u8; 4] = b"ZTFB";
pub(crate) const ZTFB_FLAG_HAS_CURSOR: u8 = 0x01;
const MEDIA_WAKEUP_WATCHDOG: Duration = Duration::from_millis(250);
const MAX_CONCURRENT_PARKED_PULLS: usize = 2;

/// Gentle background P2P roaming re-probe schedule (`0s` initial, `3s` post-UPnP/NAT-PMP settle,
/// then `18s`, `45s`, and periodic `90s` checks while on any external Virtual Overlay).
pub(crate) const P2P_ROAMING_BACKOFF_SECS: &[u64] = &[0, 3, 18, 45, 90];
pub(crate) const P2P_OVERLAY_ROAMING_RTT_THRESHOLD: Duration = Duration::from_millis(40);

pub(crate) fn p2p_roaming_retry_delay(attempt_idx: usize) -> Duration {
    let secs = P2P_ROAMING_BACKOFF_SECS
        .get(attempt_idx)
        .copied()
        .unwrap_or(90);
    Duration::from_secs(secs)
}

pub(crate) fn should_attempt_p2p_roaming_probe(
    is_external_overlay: bool,
    _clean_rtt: Duration,
) -> bool {
    // All external VirtualOverlay sessions probe background upgrade to native Direct UDP P2P
    // regardless of whether current overlay RTT is below 40ms, shedding userspace TUN overhead.
    is_external_overlay
}

/// Adaptive out-of-order media frame reorder deadline: `(1.5 * rtt + 25ms).clamp(40ms, 350ms)`.
pub(crate) fn compute_reorder_deadline_duration(rtt: Duration) -> Duration {
    let rtt_us = rtt.as_micros().min(u128::from(u64::MAX / 4)) as u64;
    let adaptive_us = (rtt_us * 3 / 2).saturating_add(25_000);
    Duration::from_micros(adaptive_us).clamp(Duration::from_millis(40), Duration::from_millis(350))
}

/// Find the oldest `frame_id` in `reorder_buf` using RFC 1982 wraparound-safe serial order
/// rather than raw `u32` `BTreeMap` key ordering (which breaks across `u32::MAX -> 0`).
pub(crate) fn oldest_reorder_frame_id(buf: &BTreeMap<u32, UniMediaFrame>) -> Option<u32> {
    buf.keys()
        .copied()
        .find(|&cand| buf.keys().all(|&other| seq_is_older_or_equal(cand, other)))
        .or_else(|| buf.keys().next().copied())
}

/// Lock-protected raw binary media frame inbox bridging 60fps QUIC streams to the WebView
/// via zero-Base64 `tauri::ipc::Response` `ArrayBuffer` batches with Rust-side frame coalescing,
/// connection-ID fencing across Direct P2P hot-upgrades, and 2D rectangle occlusion culling.
#[derive(Default)]
pub(crate) struct MediaFrameInbox {
    active_conn_id: Option<usize>,
    frames: VecDeque<UniMediaFrame>,
    latest_rtt_ms: u64,
    latest_cursor_shape: Option<RemoteCursorShape>,
    cursor_dirty: bool,
    highest_cursor_seq: Option<u32>,
    waiting_pulls: VecDeque<(Option<usize>, std::sync::Weak<tokio::sync::Notify>)>,
    wakeup_armed: bool,
    wakeup_armed_at: Option<std::time::Instant>,
    next_media_batch_seq: u16,
}

/// Remove earlier `MediaRect`s that are 100% covered by any subsequent `MediaRect` in `rects`,
/// preserving chronological paint order so occluded JPEG/WebP patches never cross Tauri IPC or decode.
pub(crate) fn cull_occluded_media_rects(rects: &mut Vec<MediaRect>) {
    if rects.len() <= 1 {
        return;
    }
    let len = rects.len();
    let mut keep = vec![true; len];
    for i in 0..len {
        let rx0 = u32::from(rects[i].x);
        let ry0 = u32::from(rects[i].y);
        let rx1 = rx0 + u32::from(rects[i].w);
        let ry1 = ry0 + u32::from(rects[i].h);
        for later in &rects[(i + 1)..len] {
            let lx0 = u32::from(later.x);
            let ly0 = u32::from(later.y);
            let lx1 = lx0 + u32::from(later.w);
            let ly1 = ly0 + u32::from(later.h);
            if lx0 <= rx0 && ly0 <= ry0 && lx1 >= rx1 && ly1 >= ry1 {
                keep[i] = false;
                break;
            }
        }
    }
    let mut idx = 0usize;
    rects.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
}

impl MediaFrameInbox {
    fn prune_dead_waiters(&mut self) {
        self.waiting_pulls.retain(|(_, w)| w.strong_count() > 0);
    }

    fn pop_next_live_waiter(&mut self) -> Option<Arc<tokio::sync::Notify>> {
        while let Some((waiter_conn, weak)) = self.waiting_pulls.pop_front() {
            if waiter_conn == self.active_conn_id
                && let Some(waiter) = weak.upgrade()
            {
                return Some(waiter);
            }
        }
        None
    }

    pub(crate) fn clear(&mut self) {
        for (_, weak) in self.waiting_pulls.drain(..) {
            if let Some(waiter) = weak.upgrade() {
                waiter.notify_one();
            }
        }
        self.active_conn_id = None;
        self.frames.clear();
        self.latest_cursor_shape = None;
        self.cursor_dirty = false;
        self.highest_cursor_seq = None;
        self.wakeup_armed = false;
        self.wakeup_armed_at = None;
    }

    pub(crate) fn reset_for_connection(&mut self, conn_id: usize) {
        self.clear();
        self.active_conn_id = Some(conn_id);
    }

    // While streaming, allow up to two concurrent pipelined WebView `pull_media_frames`
    // requests to park in FIFO order so reader #2 catches Frame N+1 with zero IPC empty
    // window while reader #1 transfers Frame N. Connection-ID fenced across hot-upgrades.
    async fn pull(inbox: &Mutex<Self>) -> Vec<u8> {
        let (parked_conn_id, waiter) = {
            let mut queue = inbox.lock();
            queue.prune_dead_waiters();
            if queue.waiting_pulls.is_empty()
                && (queue.active_conn_id.is_none()
                    || queue.cursor_dirty
                    || !queue.frames.is_empty())
            {
                return queue.drain_packed_binary();
            }
            if queue.waiting_pulls.len() >= MAX_CONCURRENT_PARKED_PULLS {
                return Vec::new();
            }
            let conn_id = queue.active_conn_id;
            let waiter = Arc::new(tokio::sync::Notify::new());
            queue
                .waiting_pulls
                .push_back((conn_id, Arc::downgrade(&waiter)));
            (conn_id, waiter)
        };
        let _ = tokio::time::timeout(Duration::from_millis(100), waiter.notified()).await;
        let mut queue = inbox.lock();
        let weak_self = Arc::downgrade(&waiter);
        let was_still_queued = if let Some(pos) = queue
            .waiting_pulls
            .iter()
            .position(|(_, w)| w.ptr_eq(&weak_self))
        {
            queue.waiting_pulls.remove(pos);
            true
        } else {
            false
        };
        if queue.active_conn_id != parked_conn_id {
            return Vec::new();
        }
        // If timed out while still in `waiting_pulls` and another earlier waiter is ahead, don't cut in line.
        if was_still_queued && !queue.waiting_pulls.is_empty() {
            queue.prune_dead_waiters();
            if !queue.waiting_pulls.is_empty() {
                return Vec::new();
            }
        }
        let batch = queue.drain_packed_binary();
        // If additional frames arrived while draining and a 2nd pipelined reader is parked, wake it too.
        if (queue.cursor_dirty || !queue.frames.is_empty())
            && let Some(next_waiter) = queue.pop_next_live_waiter()
        {
            next_waiter.notify_one();
        }
        batch
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, frame: UniMediaFrame, rtt_ms: u64) -> (bool, bool) {
        self.push_for_conn(None, frame, rtt_ms)
    }

    /// Enqueue a received media or cursor-only frame fenced by `conn_id`.
    /// Returns `(should_emit_wakeup, need_h264_pli)` where `should_emit_wakeup` transitions
    /// `false -> true` when the WebView is not currently armed (including for 0-rect static-screen
    /// cursor shape changes so resize cursors update in <=16ms!).
    pub(crate) fn push_for_conn(
        &mut self,
        conn_id: Option<usize>,
        frame: UniMediaFrame,
        rtt_ms: u64,
    ) -> (bool, bool) {
        if let (Some(active_id), Some(incoming_id)) = (self.active_conn_id, conn_id)
            && active_id != incoming_id
        {
            return (false, false);
        }
        self.latest_rtt_ms = rtt_ms;
        let mut need_pli = false;

        if frame.is_cursor_only() {
            let Some(shape) = frame.cursor_shape else {
                return (false, false);
            };
            if frame.frame_id != 0 {
                if let Some(prev_seq) = self.highest_cursor_seq
                    && seq_is_older_or_equal(frame.frame_id, prev_seq)
                {
                    return (false, false);
                }
                self.highest_cursor_seq = Some(frame.frame_id);
            }
            if self.latest_cursor_shape != Some(shape) {
                self.latest_cursor_shape = Some(shape);
                self.cursor_dirty = true;
            }
        } else {
            if let Some(shape) = frame.cursor_shape
                && (self.highest_cursor_seq.is_none() || self.latest_cursor_shape.is_none())
                && self.latest_cursor_shape != Some(shape)
            {
                self.latest_cursor_shape = Some(shape);
                self.cursor_dirty = true;
            }

            let is_video = matches!(
                frame.codec,
                LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
            );
            if frame.keyframe {
                // An IDR / full-canvas keyframe supersedes all older unrendered frames in Rust memory!
                self.frames.clear();
                self.frames.push_back(frame);
            } else if is_video {
                if self.frames.len() >= 32 {
                    // Window minimized or throttled >0.5s: drop stale P-frame backlog & request fresh IDR
                    self.frames.clear();
                    need_pli = true;
                } else {
                    self.frames.push_back(frame);
                }
            } else {
                // Bitmap (JPEG/WebP): if backlog builds up (e.g. minimized window), coalesce & occlusion-cull
                // directly into the tail bitmap frame so memory stays O(1 screen) with zero lost tiles!
                let can_merge_tail = self.frames.len() >= 6
                    && self.frames.back().is_some_and(|tail| {
                        tail.codec == frame.codec
                            && tail.width == frame.width
                            && tail.height == frame.height
                    });
                if can_merge_tail {
                    let tail = self.frames.back_mut().expect("checked back");
                    tail.frame_id = frame.frame_id;
                    tail.stationary_sharpen &= frame.stationary_sharpen;
                    tail.rects.extend(frame.rects);
                    cull_occluded_media_rects(&mut tail.rects);
                } else {
                    self.frames.push_back(frame);
                }
            }
        }

        let now = std::time::Instant::now();
        let watchdog_expired = self.wakeup_armed
            && self
                .wakeup_armed_at
                .is_some_and(|at| now.saturating_duration_since(at) >= MEDIA_WAKEUP_WATCHDOG);
        let has_pending = !self.frames.is_empty() || self.cursor_dirty;
        let should_wake = (!self.wakeup_armed || watchdog_expired) && has_pending;
        if should_wake {
            self.wakeup_armed = true;
            self.wakeup_armed_at = Some(now);
            if !watchdog_expired && let Some(waiter) = self.pop_next_live_waiter() {
                waiter.notify_one();
                return (false, need_pli);
            }
        } else if has_pending
            && !watchdog_expired
            && let Some(waiter) = self.pop_next_live_waiter()
        {
            waiter.notify_one();
            return (false, need_pli);
        } else if !has_pending {
            self.wakeup_armed = false;
            self.wakeup_armed_at = None;
        }
        (should_wake, need_pli)
    }

    /// Drain all queued frames (and/or static-screen cursor updates), coalescing consecutive
    /// matching-geometry JPEG/WebP frames and culling occluded rectangles into a single contiguous
    /// `ZTFB` binary `ArrayBuffer` payload.
    pub(crate) fn drain_packed_binary(&mut self) -> Vec<u8> {
        self.wakeup_armed = false;
        self.wakeup_armed_at = None;
        let had_cursor_update = std::mem::replace(&mut self.cursor_dirty, false);
        if self.frames.is_empty() && !had_cursor_update {
            return Vec::new();
        }

        struct PackedEntry {
            frame_id: u32,
            codec: LiveMediaCodec,
            keyframe: bool,
            stationary_sharpen: bool,
            width: u16,
            height: u16,
            motion_count: u16,
            rects: Vec<MediaRect>,
        }

        let mut entries: Vec<PackedEntry> = Vec::with_capacity(self.frames.len());
        while let Some(mut f) = self.frames.pop_front() {
            let is_video = matches!(
                f.codec,
                LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
            );
            if is_video {
                entries.push(PackedEntry {
                    frame_id: f.frame_id,
                    codec: f.codec,
                    keyframe: f.keyframe,
                    stationary_sharpen: f.stationary_sharpen,
                    width: f.width,
                    height: f.height,
                    motion_count: 1,
                    rects: f.rects,
                });
                continue;
            }

            let mut motion_count: u16 = u16::from(!f.stationary_sharpen);
            let mut any_keyframe = f.keyframe;
            let mut all_sharpen = f.stationary_sharpen;

            while let Some(peek) = self.frames.front() {
                let peek_video = matches!(
                    peek.codec,
                    LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                );
                if peek_video
                    || peek.codec != f.codec
                    || peek.width != f.width
                    || peek.height != f.height
                {
                    break;
                }
                let next = self.frames.pop_front().expect("checked front");
                if next.keyframe {
                    // Full keyframe completely replaces earlier rects in this batch
                    f.rects.clear();
                    any_keyframe = true;
                }
                if !next.stationary_sharpen {
                    motion_count = motion_count.saturating_add(1);
                }
                all_sharpen &= next.stationary_sharpen;
                f.frame_id = next.frame_id;
                f.rects.extend(next.rects);
            }

            cull_occluded_media_rects(&mut f.rects);
            if !f.rects.is_empty() {
                entries.push(PackedEntry {
                    frame_id: f.frame_id,
                    codec: f.codec,
                    keyframe: any_keyframe,
                    stationary_sharpen: all_sharpen,
                    width: f.width,
                    height: f.height,
                    motion_count,
                    rects: f.rects,
                });
            }
        }

        if entries.is_empty() && !had_cursor_update {
            return Vec::new();
        }

        let entry_count = entries.len().min(u16::MAX as usize);
        let batch_seq: u16 = if entry_count > 0 {
            self.next_media_batch_seq = if self.next_media_batch_seq == u16::MAX {
                1
            } else {
                self.next_media_batch_seq + 1
            };
            self.next_media_batch_seq
        } else {
            0
        };
        let payload_bytes: usize = entries
            .iter()
            .take(entry_count)
            .map(|e| 16 + e.rects.iter().map(|r| 12 + r.data.len()).sum::<usize>())
            .sum();
        let mut out = Vec::with_capacity(12 + payload_bytes);
        out.extend_from_slice(MEDIA_BATCH_MAGIC);
        out.extend_from_slice(&(self.latest_rtt_ms.min(u64::from(u32::MAX)) as u32).to_be_bytes());
        out.extend_from_slice(&(entry_count as u16).to_be_bytes());
        if let Some(shape) = self.latest_cursor_shape {
            out.push(ZTFB_FLAG_HAS_CURSOR);
            out.push(shape.to_wire_byte());
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }

        for e in entries.into_iter().take(entry_count) {
            out.extend_from_slice(&e.frame_id.to_be_bytes());
            out.push(e.codec.to_wire_byte());
            let mut flags = 0u8;
            if e.keyframe {
                flags |= 0x01;
            }
            if e.stationary_sharpen {
                flags |= 0x02;
            }
            out.push(flags);
            out.extend_from_slice(&e.width.to_be_bytes());
            out.extend_from_slice(&e.height.to_be_bytes());
            out.extend_from_slice(&e.motion_count.to_be_bytes());
            let r_count = e.rects.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&r_count.to_be_bytes());
            out.extend_from_slice(&batch_seq.to_be_bytes());

            for r in e.rects.into_iter().take(r_count as usize) {
                out.extend_from_slice(&r.x.to_be_bytes());
                out.extend_from_slice(&r.y.to_be_bytes());
                out.extend_from_slice(&r.w.to_be_bytes());
                out.extend_from_slice(&r.h.to_be_bytes());
                out.extend_from_slice(&(r.data.len() as u32).to_be_bytes());
                out.extend_from_slice(&r.data);
            }
        }
        out
    }
}

struct WarmClientEndpoint {
    ep: ZeroTwoEndpoint,
    last_warmed: Arc<Mutex<Instant>>,
    keepalive_task: JoinHandle<()>,
}

impl WarmClientEndpoint {
    fn close_now(self, reason: &[u8]) {
        self.keepalive_task.abort();
        self.ep.shutdown_port_mapping_sync();
        self.ep.quinn_endpoint().close(0u32.into(), reason);
    }
}

// Router lease deletion may take hundreds of milliseconds. Keep it off both the
// first-frame path and the retry path while still closing the losing QUIC socket now.
fn retire_dial_endpoint(ep: &ZeroTwoEndpoint, reason: &'static [u8]) {
    ep.quinn_endpoint().close(0u32.into(), reason);
    let ep = ep.clone();
    tauri::async_runtime::spawn(async move {
        ep.shutdown_port_mapping().await;
    });
}

struct ControllerAppState {
    hub_path: PathBuf,
    history_path: PathBuf,
    settings_path: PathBuf,
    client_identity_path: PathBuf,
    client_identity: Mutex<Option<NodeIdentity>>,
    history_lock: Mutex<()>,
    app_handle: Arc<Mutex<Option<AppHandle>>>,
    ipc_hub_init: tokio::sync::Mutex<()>,
    ipc_hub: Mutex<Option<LocalIpcHub>>,
    mcp_guard_mode: Mutex<McpControllerGuardMode>,
    pending_mcp_approvals: Arc<Mutex<PendingApprovalMap>>,
    next_approval_id: Arc<AtomicU64>,
    hosted_agent_init: tokio::sync::Mutex<()>,
    hosted_agent_desired_enabled: AtomicBool,
    hosted_agent_permission: Mutex<PermissionLevel>,
    hosted_agent_status: Mutex<Option<HostedAgentStatus>>,
    hosted_agent_handle: Mutex<Option<HostedAgentHandle>>,
    mesh_settings: Mutex<PersistedMeshSettings>,
    warm_client_ep: Mutex<Option<WarmClientEndpoint>>,
    prewarm_busy: AtomicBool,
    last_user_activity: Mutex<Instant>,
    p2p_upgrade_task: Mutex<Option<JoinHandle<()>>>,
    live_stream_prefs: Mutex<LiveStreamPrefs>,
    media_inbox: Arc<Mutex<MediaFrameInbox>>,
    active: Mutex<Option<GuiSessionWorkers>>,
    drop_mode: tokio::sync::watch::Sender<file_drop::Mode>,
    session_epoch: AtomicU64,
    pointer_seq: AtomicU32,
    scroll_seq: AtomicU32,
    peer_supports_fast_scroll: Arc<AtomicBool>,
    close_to_taskbar: AtomicBool,
    explicit_quit: AtomicBool,
    shutting_down: AtomicBool,
    window_restore_complete: AtomicBool,
    theme: Mutex<Option<Theme>>,
    window_profiles: Mutex<WindowProfiles>,
    window_resize_save_seq: Arc<AtomicU64>,
    clipboard_sync_enabled: AtomicBool,
    allow_remote_clipboard_pull: AtomicBool,
    local_clipboard: Arc<Mutex<Option<arboard::Clipboard>>>,
    last_synced_clipboard: Arc<Mutex<String>>,
    pending_update: Mutex<Option<VerifiedPendingUpdate>>,
    update_busy: AtomicBool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VirtualMeshSettingsPayload {
    preset: String,
    custom_broker: String,
    mesh_key: String,
    effective_broker: String,
    namespace_isolated: bool,
}

impl VirtualMeshSettingsPayload {
    fn from_settings(s: &PersistedMeshSettings) -> Self {
        let cfg = s.to_virtual_mesh_config();
        Self {
            preset: s.preset.clone(),
            custom_broker: s.custom_broker.clone(),
            mesh_key: s.mesh_key.clone(),
            effective_broker: public_signal_address(&cfg.broker).unwrap_or_default(),
            namespace_isolated: cfg.namespace_id().is_some(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct BrokerProbeResultPayload {
    broker: String,
    rtt_ms: u64,
}

#[derive(Debug, Serialize)]
struct LocalNetworkProbePayload {
    candidates: Vec<CandidateAddr>,
    symmetric_nat_hint: bool,
    ipc_hub_path: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct ConnectParams {
    mode: String, // "ticket" | "direct"
    ticket: Option<String>,
    direct_addr: Option<String>,
    token: Option<String>,
    fingerprint: Option<String>,
    rendezvous: bool,
    signal_endpoint: Option<String>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: Option<LiveMediaCodec>,
    #[serde(default)]
    hide_cursor: bool,
    #[serde(default = "default_true")]
    remember_secret: bool,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SavedConnectionEntry {
    id: String,
    device_name: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    os: String,
    #[serde(default)]
    arch: String,
    mode: String, // "direct" | "ticket"
    #[serde(default)]
    direct_addr: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    cert_fingerprint: Option<String>,
    #[serde(default)]
    rendezvous: bool,
    #[serde(default)]
    pinned: bool,
    last_connected_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cached_direct_candidates: Vec<CandidateAddr>,
}

const MAX_CONNECTION_HISTORY: usize = 32;

fn load_history_from(path: &Path) -> Vec<SavedConnectionEntry> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut entries: Vec<SavedConnectionEntry> = serde_json::from_slice(&bytes).unwrap_or_default();
    sort_and_trim_history(&mut entries);
    entries
}

fn save_history_to(path: &Path, entries: &[SavedConnectionEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating config dir: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes =
        serde_json::to_vec_pretty(entries).map_err(|e| format!("failed encoding history: {e}"))?;
    fs::write(&tmp, bytes).map_err(|e| format!("failed writing history file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("failed saving history file: {e}"))?;
    Ok(())
}

fn sort_and_trim_history(entries: &mut Vec<SavedConnectionEntry>) {
    entries.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.last_connected_ms.cmp(&a.last_connected_ms))
    });
    if entries.len() > MAX_CONNECTION_HISTORY {
        entries.truncate(MAX_CONNECTION_HISTORY);
    }
}

fn build_history_entry_id(
    mode: &str,
    direct_addr: Option<&str>,
    cert_fp: &str,
    remote_addr: &str,
) -> String {
    if mode == "direct" {
        let key = direct_addr
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(remote_addr)
            .to_ascii_lowercase();
        format!("direct:{key}")
    } else if !cert_fp.trim().is_empty() {
        format!("ticket_fp:{}", cert_fp.trim().to_ascii_lowercase())
    } else {
        format!("ticket_addr:{}", remote_addr.trim().to_ascii_lowercase())
    }
}

fn merge_history_candidates(
    ticket: &mut ConnectionTicket,
    history: &[SavedConnectionEntry],
    now_ms: u64,
) {
    let Some(fp) = ticket
        .cert_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|fp| !fp.is_empty())
    else {
        return;
    };
    let mut learned = Vec::new();
    'entries: for entry in history {
        if !entry
            .cert_fingerprint
            .as_deref()
            .is_some_and(|saved| saved.trim().eq_ignore_ascii_case(fp))
        {
            continue;
        }
        let age_ms = now_ms.saturating_sub(entry.last_connected_ms);
        if age_ms > 7 * 86_400_000 {
            continue;
        }
        for c in &entry.cached_direct_candidates {
            // A fresh ticket's classification wins, especially if a formerly mapped
            // address has become an ordinary unmapped STUN candidate.
            if (matches!(c.kind, zerotwo_proto::CandidateKind::StunReflexive { .. })
                && age_ms > 1_800_000)
                || is_legacy_builtin_relay_ipv4(c.addr.ip())
                || !is_immediate_unpunched_candidate(c)
                || ticket.candidates.iter().chain(&learned).any(|e| {
                    zerotwo_net::normalize_socket_addr(e.addr)
                        == zerotwo_net::normalize_socket_addr(c.addr)
                })
            {
                continue;
            }
            learned.push(c.clone());
            if learned.len() == 6 {
                break 'entries;
            }
        }
    }
    ticket.candidates.splice(..0, learned);
}

fn upsert_history_list(
    entries: &mut Vec<SavedConnectionEntry>,
    params: &ConnectParams,
    info: &ConnectedSessionInfo,
    now_ms: u64,
) {
    let clean_direct = params
        .direct_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let id = build_history_entry_id(
        &params.mode,
        clean_direct.as_deref(),
        &info.cert_fingerprint,
        &info.remote_addr,
    );
    let (os, arch) = info
        .system
        .as_ref()
        .map(|s| (s.os.clone(), s.arch.clone()))
        .unwrap_or_default();
    let clean_fp = if !info.cert_fingerprint.trim().is_empty() {
        Some(info.cert_fingerprint.trim().to_string())
    } else {
        params
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let saved_token = if params.remember_secret && params.mode == "direct" {
        params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };
    let saved_ticket = if params.remember_secret && params.mode != "direct" {
        params
            .ticket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };

    let safe_cached: Vec<CandidateAddr> = info
        .cached_direct_candidates
        .iter()
        .filter(|c| {
            !is_legacy_builtin_relay_ipv4(c.addr.ip()) && is_immediate_unpunched_candidate(c)
        })
        .take(6)
        .cloned()
        .collect();

    if let Some(existing) = entries.iter_mut().find(|e| e.id == id) {
        if !info.device_name.trim().is_empty() {
            existing.device_name = info.device_name.clone();
        }
        if !os.is_empty() {
            existing.os = os;
        }
        if !arch.is_empty() {
            existing.arch = arch;
        }
        existing.mode = params.mode.clone();
        existing.direct_addr = clean_direct.or_else(|| Some(info.remote_addr.clone()));
        existing.token = saved_token;
        existing.ticket = saved_ticket;
        if clean_fp.is_some() {
            existing.cert_fingerprint = clean_fp;
        }
        existing.rendezvous = params.rendezvous;
        existing.last_connected_ms = now_ms;
        existing.cached_direct_candidates = safe_cached;
    } else {
        entries.push(SavedConnectionEntry {
            id,
            device_name: if info.device_name.trim().is_empty() {
                info.remote_addr.clone()
            } else {
                info.device_name.clone()
            },
            alias: None,
            os,
            arch,
            mode: params.mode.clone(),
            direct_addr: clean_direct.or_else(|| Some(info.remote_addr.clone())),
            token: saved_token,
            ticket: saved_ticket,
            cert_fingerprint: clean_fp,
            rendezvous: params.rendezvous,
            pinned: false,
            last_connected_ms: now_ms,
            cached_direct_candidates: safe_cached,
        });
    }
    sort_and_trim_history(entries);
}

#[derive(Debug, Serialize)]
struct ConnectedSessionInfo {
    device_name: String,
    used_zero_rtt: bool,
    remote_addr: String,
    path_label: String,
    cert_fingerprint: String,
    rtt_ms: u64,
    ipc_hub_path: String,
    system: Option<SystemInfo>,
    #[serde(skip)]
    cached_direct_candidates: Vec<CandidateAddr>,
}

#[derive(Debug, Clone, Serialize)]
struct RouteUpgradedPayload {
    remote_addr: String,
    path_label: String,
    rtt_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct AgentEventsPayload {
    events: Vec<AgentEvent>,
}

#[derive(Debug, Clone, Serialize)]
struct ClipboardSyncedPayload {
    direction: &'static str, // "to_remote" | "to_local"
    chars: usize,
}

#[derive(Debug, Clone, Serialize)]
struct SecurityAlertPayload {
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct SessionClosedPayload {
    host_closed: bool,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct McpApprovalRequestPayload {
    id: u64,
    title: String,
    detail: String,
    timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
struct McpApprovalExpiredPayload {
    id: u64,
    title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipboardSyncAction {
    PushLocalToRemote(String),
    PullRemoteToLocal(String),
    NoChange,
}

pub(crate) fn reconcile_clipboard_pair(
    last_synced: &mut String,
    local_cur: Option<&str>,
    remote_cur: Option<&str>,
) -> ClipboardSyncAction {
    if let Some(loc) = local_cur
        && !loc.is_empty()
        && loc != *last_synced
    {
        *last_synced = loc.to_string();
        return ClipboardSyncAction::PushLocalToRemote(loc.to_string());
    }
    if let Some(rem) = remote_cur
        && !rem.is_empty()
        && rem != *last_synced
    {
        *last_synced = rem.to_string();
        return ClipboardSyncAction::PullRemoteToLocal(rem.to_string());
    }
    ClipboardSyncAction::NoChange
}

fn read_local_os_clipboard(slot: &Arc<Mutex<Option<arboard::Clipboard>>>) -> Option<String> {
    let mut guard = slot.lock();
    if guard.is_none() {
        *guard = arboard::Clipboard::new().ok();
    }
    if let Some(cb) = guard.as_mut()
        && let Ok(txt) = cb.get_text()
    {
        return Some(txt);
    }
    if let Ok(mut fresh) = arboard::Clipboard::new() {
        let res = fresh.get_text().ok();
        *guard = Some(fresh);
        return res;
    }
    None
}

fn write_local_os_clipboard(
    slot: &Arc<Mutex<Option<arboard::Clipboard>>>,
    text: &str,
) -> Result<(), String> {
    let mut guard = slot.lock();
    if guard.is_none() {
        *guard = Some(arboard::Clipboard::new().map_err(|e| format!("无法打开本机剪贴板: {e}"))?);
    }
    if let Some(cb) = guard.as_mut()
        && cb.set_text(text.to_string()).is_ok()
    {
        return Ok(());
    }
    let mut fresh = arboard::Clipboard::new().map_err(|e| format!("无法打开本机剪贴板: {e}"))?;
    let res = fresh
        .set_text(text.to_string())
        .map_err(|e| format!("写入本机剪贴板失败: {e}"));
    *guard = Some(fresh);
    res
}

fn default_close_to_taskbar() -> bool {
    cfg!(target_os = "windows")
}

// A missing field (older installations) defaults to light. Explicit null follows the OS.
fn default_theme() -> Option<Theme> {
    Some(Theme::Light)
}

fn theme_background(theme: Theme) -> Color {
    match theme {
        Theme::Dark => Color(11, 15, 23, 255),
        _ => Color(243, 246, 251, 255),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedAppSettings {
    #[serde(default = "default_theme")]
    theme: Option<Theme>,
    #[serde(default = "default_true")]
    hosted_agent_enabled: bool,
    #[serde(default = "default_permission_level")]
    hosted_agent_permission: PermissionLevel,
    #[serde(default = "default_close_to_taskbar")]
    close_to_taskbar: bool,
    #[serde(default = "default_true")]
    clipboard_sync_enabled: bool,
    #[serde(default = "default_true")]
    allow_remote_clipboard_pull: bool,
    #[serde(default = "default_mcp_guard_mode")]
    mcp_guard_mode: McpControllerGuardMode,
    #[serde(default)]
    window_width: Option<u32>,
    #[serde(default)]
    window_height: Option<u32>,
    #[serde(default)]
    window_maximized: bool,
    #[serde(default)]
    remote_window: WindowLayout,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct WindowLayout {
    size: Option<(u32, u32)>,
    maximized: bool,
}

#[derive(Clone, Copy, Default)]
struct WindowProfiles {
    launcher: WindowLayout,
    remote: WindowLayout,
    in_session: bool,
}

impl WindowProfiles {
    fn record(&mut self, width: u32, height: u32, maximized: bool) -> bool {
        let layout = if self.in_session {
            &mut self.remote
        } else {
            &mut self.launcher
        };
        let previous = *layout;
        layout.maximized = maximized;
        if !maximized && let Some(size) = sanitize_saved_window_size(Some(width), Some(height)) {
            layout.size = Some(size);
        }
        *layout != previous
    }

    fn switch(&mut self, in_session: bool) -> Option<WindowLayout> {
        if self.in_session == in_session {
            return None;
        }
        self.in_session = in_session;
        if in_session {
            // The first session starts at the current window size.
            if self.remote == WindowLayout::default() {
                self.remote = self.launcher;
            }
            Some(self.remote)
        } else {
            Some(self.launcher)
        }
    }
}

const MIN_SAVED_WINDOW_W: u32 = 520;
const MIN_SAVED_WINDOW_H: u32 = 390;
const MAX_SAVED_WINDOW_W: u32 = 7680;
const MAX_SAVED_WINDOW_H: u32 = 4320;

fn sanitize_saved_window_size(w: Option<u32>, h: Option<u32>) -> Option<(u32, u32)> {
    let (w, h) = (w?, h?);
    if w < MIN_SAVED_WINDOW_W || h < MIN_SAVED_WINDOW_H {
        return None;
    }
    Some((
        w.clamp(MIN_SAVED_WINDOW_W, MAX_SAVED_WINDOW_W),
        h.clamp(MIN_SAVED_WINDOW_H, MAX_SAVED_WINDOW_H),
    ))
}

fn clamp_restored_window_size(
    saved_w: u32,
    saved_h: u32,
    avail_w: f64,
    avail_h: f64,
) -> (f64, f64) {
    let max_w = avail_w.max(MIN_SAVED_WINDOW_W as f64);
    let max_h = avail_h.max(MIN_SAVED_WINDOW_H as f64);
    (
        (saved_w as f64).clamp(MIN_SAVED_WINDOW_W as f64, max_w),
        (saved_h as f64).clamp(MIN_SAVED_WINDOW_H as f64, max_h),
    )
}

fn default_permission_level() -> PermissionLevel {
    PermissionLevel::FullAccess
}

fn default_mcp_guard_mode() -> McpControllerGuardMode {
    McpControllerGuardMode::AskApproval
}

impl Default for PersistedAppSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            hosted_agent_enabled: true,
            hosted_agent_permission: default_permission_level(),
            close_to_taskbar: default_close_to_taskbar(),
            clipboard_sync_enabled: true,
            allow_remote_clipboard_pull: true,
            mcp_guard_mode: McpControllerGuardMode::AskApproval,
            window_width: None,
            window_height: None,
            window_maximized: false,
            remote_window: WindowLayout::default(),
        }
    }
}

fn load_app_settings_from(path: &Path) -> PersistedAppSettings {
    let Ok(bytes) = std::fs::read(path) else {
        return PersistedAppSettings::default();
    };
    serde_json::from_slice::<PersistedAppSettings>(&bytes).unwrap_or_default()
}

fn save_app_settings_to(path: &Path, settings: &PersistedAppSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
    }
    let encoded =
        serde_json::to_vec_pretty(settings).map_err(|e| format!("序列化设置失败: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    let renamed = std::fs::write(&tmp, &encoded).and_then(|_| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)
    });
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
        std::fs::write(path, &encoded).map_err(|e| format!("写入设置文件失败: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

impl ControllerAppState {
    fn new() -> Self {
        let cfg_dir = default_config_dir();
        Self::with_paths_and_mesh(
            default_hub_descriptor_path(),
            cfg_dir.join("connection_history.json"),
            cfg_dir.join("app_settings.json"),
            load_persisted_mesh_settings(),
        )
    }

    #[cfg(test)]
    fn with_hub_path(hub_path: PathBuf) -> Self {
        let stem = hub_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("apusdesk");
        let history_path = hub_path.with_file_name(format!("{stem}.history.json"));
        let settings_path = hub_path.with_file_name(format!("{stem}.settings.json"));
        Self::with_paths_and_mesh(
            hub_path,
            history_path,
            settings_path,
            PersistedMeshSettings::default(),
        )
    }

    fn with_paths_and_mesh(
        hub_path: PathBuf,
        history_path: PathBuf,
        settings_path: PathBuf,
        mesh_settings: PersistedMeshSettings,
    ) -> Self {
        let saved = load_app_settings_from(&settings_path);
        let client_identity_path = settings_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("client_identity.json");
        Self {
            hub_path,
            history_path,
            settings_path,
            client_identity_path,
            client_identity: Mutex::new(None),
            history_lock: Mutex::new(()),
            app_handle: Arc::new(Mutex::new(None)),
            ipc_hub_init: tokio::sync::Mutex::new(()),
            ipc_hub: Mutex::new(None),
            mcp_guard_mode: Mutex::new(saved.mcp_guard_mode),
            pending_mcp_approvals: Arc::new(Mutex::new(BTreeMap::new())),
            next_approval_id: Arc::new(AtomicU64::new(1)),
            hosted_agent_init: tokio::sync::Mutex::new(()),
            hosted_agent_desired_enabled: AtomicBool::new(saved.hosted_agent_enabled),
            hosted_agent_permission: Mutex::new(saved.hosted_agent_permission),
            hosted_agent_status: Mutex::new(None),
            hosted_agent_handle: Mutex::new(None),
            mesh_settings: Mutex::new(mesh_settings),
            warm_client_ep: Mutex::new(None),
            prewarm_busy: AtomicBool::new(false),
            last_user_activity: Mutex::new(Instant::now()),
            p2p_upgrade_task: Mutex::new(None),
            live_stream_prefs: Mutex::new(LiveStreamPrefs::default()),
            media_inbox: Arc::new(Mutex::new(MediaFrameInbox::default())),
            active: Mutex::new(None),
            drop_mode: tokio::sync::watch::Sender::new(file_drop::Mode::Disabled),
            session_epoch: AtomicU64::new(0),
            pointer_seq: AtomicU32::new(1),
            scroll_seq: AtomicU32::new(1),
            peer_supports_fast_scroll: Arc::new(AtomicBool::new(false)),
            close_to_taskbar: AtomicBool::new(saved.close_to_taskbar),
            explicit_quit: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            window_restore_complete: AtomicBool::new(false),
            theme: Mutex::new(saved.theme),
            window_profiles: Mutex::new(WindowProfiles {
                launcher: WindowLayout {
                    size: sanitize_saved_window_size(saved.window_width, saved.window_height),
                    maximized: saved.window_maximized,
                },
                remote: saved.remote_window,
                in_session: false,
            }),
            window_resize_save_seq: Arc::new(AtomicU64::new(0)),
            clipboard_sync_enabled: AtomicBool::new(saved.clipboard_sync_enabled),
            allow_remote_clipboard_pull: AtomicBool::new(saved.allow_remote_clipboard_pull),
            local_clipboard: Arc::new(Mutex::new(None)),
            last_synced_clipboard: Arc::new(Mutex::new(String::new())),
            pending_update: Mutex::new(None),
            update_busy: AtomicBool::new(false),
        }
    }

    fn persist_app_settings(&self) {
        let profiles = *self.window_profiles.lock();
        let snapshot = PersistedAppSettings {
            theme: *self.theme.lock(),
            hosted_agent_enabled: self.hosted_agent_desired_enabled.load(Ordering::Acquire),
            hosted_agent_permission: *self.hosted_agent_permission.lock(),
            close_to_taskbar: self.close_to_taskbar.load(Ordering::Acquire),
            clipboard_sync_enabled: self.clipboard_sync_enabled.load(Ordering::Acquire),
            allow_remote_clipboard_pull: self.allow_remote_clipboard_pull.load(Ordering::Acquire),
            mcp_guard_mode: *self.mcp_guard_mode.lock(),
            window_width: profiles.launcher.size.map(|(w, _)| w),
            window_height: profiles.launcher.size.map(|(_, h)| h),
            window_maximized: profiles.launcher.maximized,
            remote_window: profiles.remote,
        };
        if let Err(e) = save_app_settings_to(&self.settings_path, &snapshot) {
            tracing::warn!("failed persisting app_settings.json: {e}");
        }
    }

    fn record_window_resize_debounced(
        self: &Arc<Self>,
        logical_w: u32,
        logical_h: u32,
        is_maximized: bool,
    ) {
        if !self.window_restore_complete.load(Ordering::Acquire) {
            return;
        }
        if !self
            .window_profiles
            .lock()
            .record(logical_w, logical_h, is_maximized)
        {
            return;
        }
        let ticket = self.window_resize_save_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let st = self.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            if st.window_resize_save_seq.load(Ordering::Acquire) == ticket {
                st.persist_app_settings();
            }
        });
    }

    fn current_virtual_mesh_config(&self) -> VirtualMeshConfig {
        self.mesh_settings.lock().to_virtual_mesh_config()
    }

    fn note_user_activity(&self) {
        *self.last_user_activity.lock() = Instant::now();
    }

    /// Reuse a persisted/process-scoped client `NodeIdentity` (`~/.apusdesk/client_identity.json`,
    /// distinct from `agent_identity.json` so localhost self-connects keep unique endpoint tags)
    /// to eliminate repeated `rcgen` X.509 certgen on every dial and preserve a stable device key
    /// for WSS authentication and TLS 1.3 session resumption.
    fn get_or_init_client_identity(&self) -> Result<NodeIdentity, String> {
        let mut slot = self.client_identity.lock();
        if let Some(existing) = slot.as_ref() {
            return Ok(existing.clone());
        }
        let id = NodeIdentity::load_or_generate(&self.client_identity_path)
            .or_else(|_| NodeIdentity::generate())
            .map_err(|e| format!("failed initializing client identity: {e:#}"))?;
        *slot = Some(id.clone());
        Ok(id)
    }

    fn spawn_client_endpoint_prewarmer(self: &Arc<Self>) {
        const MAX_PREWARM_AGE: Duration = Duration::from_secs(24);
        const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(18);
        const IDLE_RETIRE_TIMEOUT: Duration = Duration::from_secs(180);

        if self.explicit_quit.load(Ordering::Acquire) || self.shutting_down.load(Ordering::Acquire)
        {
            return;
        }
        let wanted_cfg = self.current_virtual_mesh_config();
        {
            let guard = self.warm_client_ep.lock();
            if let Some(existing) = guard.as_ref()
                && existing.last_warmed.lock().elapsed() < MAX_PREWARM_AGE
                && existing.ep.virtual_mesh_config() == wanted_cfg
            {
                return;
            }
        }
        if self.prewarm_busy.swap(true, Ordering::AcqRel) {
            return;
        }
        let st = self.clone();
        tauri::async_runtime::spawn(async move {
            let _busy = ResetBusyGuard(&st.prewarm_busy);
            let Ok(identity) = st.get_or_init_client_identity() else {
                return;
            };
            let Ok(ep) = ZeroTwoEndpoint::bind_client_only(0, identity) else {
                return;
            };
            let mesh_cfg = st.current_virtual_mesh_config();
            ep.set_virtual_mesh_config(mesh_cfg.clone());
            let _ = tokio::time::timeout(
                Duration::from_millis(900),
                ep.gather_physical_direct_candidates(true),
            )
            .await;

            let last_warmed = Arc::new(Mutex::new(Instant::now()));
            let ka_st = st.clone();
            let ka_ep = ep.clone();
            let ka_warmed = last_warmed.clone();
            let ka_cfg = mesh_cfg.clone();
            let ep_port = ep.bound_port().unwrap_or(0);
            let keepalive_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(KEEPALIVE_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await; // consume immediate tick
                loop {
                    ticker.tick().await;
                    if ka_st.explicit_quit.load(Ordering::Acquire)
                        || ka_st.shutting_down.load(Ordering::Acquire)
                        || ka_st.current_virtual_mesh_config() != ka_cfg
                    {
                        break;
                    }
                    // Retire silently when user has been idle/minimized in tray >3 min so we
                    // avoid background network wakeups; window focus re-spawns immediately.
                    if ka_st.last_user_activity.lock().elapsed() >= IDLE_RETIRE_TIMEOUT {
                        let retired = {
                            let mut slot = ka_st.warm_client_ep.lock();
                            if slot
                                .as_ref()
                                .is_some_and(|w| w.ep.bound_port().unwrap_or(0) == ep_port)
                            {
                                slot.take()
                            } else {
                                None
                            }
                        };
                        if let Some(w) = retired {
                            w.ep.shutdown_port_mapping_sync();
                            w.ep.quinn_endpoint()
                                .close(0u32.into(), b"idle_prewarm_retired");
                        }
                        break;
                    }
                    // Lightweight 20-byte RFC 5389 STUN refresh keeps NAT conntrack + 35s
                    // `stun_cache` hot without waiting for cold probes on click!
                    let rep = ka_ep
                        .punch_socket()
                        .probe_stun_servers(DEFAULT_PUBLIC_STUN_SERVERS, Duration::from_millis(450))
                        .await;
                    if !rep.reflexive_addrs.is_empty() {
                        *ka_warmed.lock() = Instant::now();
                    }
                }
            });

            let mut slot = st.warm_client_ep.lock();
            if slot.as_ref().is_none_or(|w| {
                w.last_warmed.lock().elapsed() >= MAX_PREWARM_AGE
                    || w.ep.virtual_mesh_config() != mesh_cfg
            }) && !st.explicit_quit.load(Ordering::Acquire)
                && !st.shutting_down.load(Ordering::Acquire)
                && st.current_virtual_mesh_config() == mesh_cfg
            {
                let old = slot.replace(WarmClientEndpoint {
                    ep,
                    last_warmed,
                    keepalive_task,
                });
                drop(slot);
                if let Some(old) = old {
                    old.close_now(b"replaced_stale_prewarm");
                }
            } else {
                drop(slot);
                keepalive_task.abort();
                ep.shutdown_port_mapping_sync();
                ep.quinn_endpoint().close(0u32.into(), b"stale_prewarm");
            }
        });
    }

    fn create_fresh_client_endpoint(&self) -> Result<ZeroTwoEndpoint, String> {
        let wanted_cfg = self.current_virtual_mesh_config();
        let identity = self.get_or_init_client_identity()?;
        let ep = ZeroTwoEndpoint::bind_client_only(0, identity)
            .map_err(|e| format!("failed binding local UDP endpoint: {e:#}"))?;
        ep.set_virtual_mesh_config(wanted_cfg);
        Ok(ep)
    }

    fn take_or_create_client_endpoint(self: &Arc<Self>) -> Result<ZeroTwoEndpoint, String> {
        const MAX_PREWARM_AGE: Duration = Duration::from_secs(24);
        self.note_user_activity();
        let wanted_cfg = self.current_virtual_mesh_config();
        let prewarmed = self.warm_client_ep.lock().take();
        self.spawn_client_endpoint_prewarmer();
        if let Some(warm) = prewarmed {
            warm.keepalive_task.abort();
            // Never reuse a prewarmed UDP socket whose last STUN keepalive is >24s old, because
            // home router / OpenWrt / CGNAT UDP mappings expire after ~25-30s of silence.
            if warm.last_warmed.lock().elapsed() < MAX_PREWARM_AGE
                && warm.ep.virtual_mesh_config() == wanted_cfg
            {
                return Ok(warm.ep);
            }
            retire_dial_endpoint(&warm.ep, b"stale_or_cfg_changed");
        }
        self.create_fresh_client_endpoint()
    }

    fn is_current_active_connection(&self, epoch: u64, conn_stable_id: usize) -> bool {
        if self.session_epoch.load(Ordering::Acquire) != epoch {
            return false;
        }
        self.active
            .lock()
            .as_ref()
            .is_some_and(|w| w.session.connection().stable_id() == conn_stable_id)
    }

    async fn ensure_hosted_agent(&self) -> Result<HostedAgentStatus, String> {
        if !self.hosted_agent_desired_enabled.load(Ordering::Acquire) {
            let perm = *self.hosted_agent_permission.lock();
            return Ok(HostedAgentStatus::paused(perm));
        }
        if let Some(handle) = self.hosted_agent_handle.lock().as_ref() {
            let live = handle.live_status();
            *self.hosted_agent_status.lock() = Some(live.clone());
            return Ok(live);
        }
        if let Some(mut st) = self.hosted_agent_status.lock().clone() {
            st.autostart_enabled = is_autostart_enabled();
            return Ok(st);
        }
        let _guard = self.hosted_agent_init.lock().await;
        if !self.hosted_agent_desired_enabled.load(Ordering::Acquire) {
            let perm = *self.hosted_agent_permission.lock();
            return Ok(HostedAgentStatus::paused(perm));
        }
        if let Some(handle) = self.hosted_agent_handle.lock().as_ref() {
            let live = handle.live_status();
            *self.hosted_agent_status.lock() = Some(live.clone());
            return Ok(live);
        }
        let mesh = self.mesh_settings.lock().clone();
        let opts = HostedAgentOptions {
            permission: *self.hosted_agent_permission.lock(),
            signal_endpoint: mesh.effective_broker(),
            mesh_key: mesh.mesh_key,
            ..HostedAgentOptions::default()
        };
        let (status, handle) = HostedAgentHandle::start_or_attach(opts)
            .await
            .map_err(|e| format!("failed starting local background agent: {e:#}"))?;
        *self.hosted_agent_status.lock() = Some(status.clone());
        *self.hosted_agent_handle.lock() = handle;
        Ok(status)
    }

    async fn set_hosted_enabled(&self, enabled: bool) -> Result<HostedAgentStatus, String> {
        self.hosted_agent_desired_enabled
            .store(enabled, Ordering::Release);
        self.persist_app_settings();
        if !enabled {
            let _guard = self.hosted_agent_init.lock().await;
            let prev = self.hosted_agent_handle.lock().take();
            *self.hosted_agent_status.lock() = None;
            if let Some(h) = prev {
                h.shutdown().await;
            }
            return Ok(HostedAgentStatus::paused(
                *self.hosted_agent_permission.lock(),
            ));
        }
        self.ensure_hosted_agent().await
    }

    fn configure_hub_security(&self, hub: &LocalIpcHub) {
        hub.set_guard_mode(*self.mcp_guard_mode.lock());
        let app_slot = self.app_handle.clone();
        let pending_map = self.pending_mcp_approvals.clone();
        let seq_gen = self.next_approval_id.clone();

        hub.set_approval_callback(Some(Arc::new(move |title: String, detail: String| {
            let app_opt = app_slot.lock().clone();
            let pending = pending_map.clone();
            let id = seq_gen.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                let Some(app) = app_opt else {
                    return McpApprovalDecision::DenyOnce;
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                pending.lock().insert(id, tx);
                let _ = app.emit(
                    "zerotwo://mcp-approval-request",
                    McpApprovalRequestPayload {
                        id,
                        title: title.clone(),
                        detail,
                        timeout_secs: 30,
                    },
                );
                match tokio::time::timeout(Duration::from_secs(30), rx).await {
                    Ok(Ok(decision)) => decision,
                    _ => {
                        pending.lock().remove(&id);
                        let _ = app.emit(
                            "zerotwo://mcp-approval-expired",
                            McpApprovalExpiredPayload { id, title },
                        );
                        McpApprovalDecision::DenyOnce
                    }
                }
            })
        })));
    }

    async fn ensure_ipc_hub(&self) -> Result<LocalIpcHub, String> {
        if let Some(hub) = self.ipc_hub.lock().as_ref() {
            return Ok(hub.clone());
        }
        let _init_guard = self.ipc_hub_init.lock().await;
        if let Some(hub) = self.ipc_hub.lock().as_ref() {
            return Ok(hub.clone());
        }
        let hub = LocalIpcHub::start(None, self.hub_path.clone())
            .await
            .map_err(|e| format!("failed starting Local IPC Hub: {e:#}"))?;
        self.configure_hub_security(&hub);
        *self.ipc_hub.lock() = Some(hub.clone());
        Ok(hub)
    }

    fn current_session(&self) -> Result<ZeroTwoClientSession, String> {
        self.active
            .lock()
            .as_ref()
            .map(|w| w.session.clone())
            .filter(|s| !s.is_closed())
            .ok_or_else(|| "No active P2P session connected".to_string())
    }

    fn teardown_if_active_connection(&self, epoch: u64, conn_stable_id: usize) -> bool {
        if !self.is_current_active_connection(epoch, conn_stable_id) {
            return false;
        }
        let retired = {
            let mut guard = self.active.lock();
            if self.session_epoch.load(Ordering::Acquire) != epoch
                || !guard
                    .as_ref()
                    .is_some_and(|w| w.session.connection().stable_id() == conn_stable_id)
            {
                return false;
            }
            self.session_epoch.fetch_add(1, Ordering::AcqRel);
            guard.take()
        };
        if let Some(up_task) = self.p2p_upgrade_task.lock().take() {
            up_task.abort();
        }
        self.pending_mcp_approvals.lock().clear();
        self.media_inbox.lock().clear();
        if let Some(workers) = retired {
            workers.datagram_task.abort();
            workers.uni_media_task.abort();
            workers.clipboard_task.abort();
        }
        true
    }

    fn teardown_active(&self) {
        self.session_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(up_task) = self.p2p_upgrade_task.lock().take() {
            up_task.abort();
        }
        self.pending_mcp_approvals.lock().clear();
        self.media_inbox.lock().clear();
        if let Some(workers) = self.active.lock().take() {
            workers.datagram_task.abort();
            workers.uni_media_task.abort();
            workers.event_poll_task.abort();
            workers.clipboard_task.abort();
            workers.session.close("gui_disconnect");
        }
    }

    /// Async graceful shutdown that broadcasts `QUIC_CLOSE_CODE_HOST_SHUTDOWN` (`0x0202`) to any
    /// connected remote controller and flushes outbound UDP packets before OS termination.
    /// before the OS tears down the process.
    async fn shutdown_all_async(&self) {
        self.teardown_active();
        if let Some(warm) = self.warm_client_ep.lock().take() {
            warm.close_now(b"gui_exit");
        }
        let maybe_agent = self.hosted_agent_handle.lock().take();
        *self.hosted_agent_status.lock() = None;
        if let Some(hub) = self.ipc_hub.lock().take() {
            hub.shutdown();
        }
        if let Some(agent_handle) = maybe_agent {
            agent_handle.shutdown().await;
        }
    }

    /// Deterministically tear down active QUIC workers/session AND shut down `LocalIpcHub`,
    /// removing `~/.zerotwo/hub.json` from disk so no stale port descriptor remains on exit.
    fn shutdown_all(&self) {
        self.teardown_active();
        if let Some(warm) = self.warm_client_ep.lock().take() {
            warm.close_now(b"gui_exit");
        }
        if let Some(mut agent_handle) = self.hosted_agent_handle.lock().take() {
            agent_handle.shutdown_sync();
        }
        if let Some(hub) = self.ipc_hub.lock().take() {
            hub.shutdown();
        }
    }
}

impl Drop for ControllerAppState {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[tauri::command]
async fn get_hosted_agent_info(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<HostedAgentStatus, String> {
    state.ensure_hosted_agent().await
}

#[tauri::command]
async fn set_hosted_agent_enabled(
    state: State<'_, Arc<ControllerAppState>>,
    enabled: bool,
) -> Result<HostedAgentStatus, String> {
    state.set_hosted_enabled(enabled).await
}

#[tauri::command]
async fn set_hosted_agent_permission(
    state: State<'_, Arc<ControllerAppState>>,
    permission: PermissionLevel,
) -> Result<HostedAgentStatus, String> {
    *state.hosted_agent_permission.lock() = permission;
    state.persist_app_settings();
    if let Some(handle) = state.hosted_agent_handle.lock().as_ref() {
        let updated = handle.set_permission(permission);
        *state.hosted_agent_status.lock() = Some(updated.clone());
        return Ok(updated);
    }
    state.ensure_hosted_agent().await
}

#[tauri::command]
fn get_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[derive(Debug, Clone, Serialize)]
struct UpdateSettingsPayload {
    current_version: String,
    platform: String,
    default_base_url: String,
    custom_mirror_base_url: String,
    effective_primary_url: String,
    auto_check_on_startup: bool,
    pq_algorithm: String,
    pq_pubkey_configured: bool,
    pq_pubkey_fingerprint_short: Option<String>,
}

fn build_update_settings_payload(settings: &PersistedUpdateSettings) -> UpdateSettingsPayload {
    let fp_short = embedded_pq_pubkey_b64()
        .and_then(|raw| parse_pq_public_key(raw).ok())
        .map(|(_, bytes)| pq_pubkey_fingerprint_hex(&bytes)[..12].to_string());
    let default_base = UpdateClientConfig::environment_mirror()
        .ok()
        .flatten()
        .unwrap_or_else(|| format!("https://github.com/{DEFAULT_GITHUB_REPO}/releases/latest/download"));
    let effective_primary = if !settings.custom_mirror_base_url.trim().is_empty() {
        settings.custom_mirror_base_url.clone()
    } else {
        default_base.clone()
    };
    UpdateSettingsPayload {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: current_platform_key().unwrap_or("unsupported").to_string(),
        default_base_url: default_base,
        custom_mirror_base_url: settings.custom_mirror_base_url.clone(),
        effective_primary_url: effective_primary,
        auto_check_on_startup: settings.auto_check_on_startup,
        pq_algorithm: PQ_SIGNATURE_ALGORITHM.to_string(),
        pq_pubkey_configured: fp_short.is_some(),
        pq_pubkey_fingerprint_short: fp_short,
    }
}

#[tauri::command]
fn get_update_settings() -> UpdateSettingsPayload {
    let cfg_dir = default_config_dir();
    let settings = load_update_settings_in(&cfg_dir);
    build_update_settings_payload(&settings)
}

#[tauri::command]
fn set_update_settings(
    state: State<'_, Arc<ControllerAppState>>,
    custom_mirror_base_url: String,
    auto_check_on_startup: bool,
) -> Result<UpdateSettingsPayload, String> {
    let cfg_dir = default_config_dir();
    let prev = load_update_settings_in(&cfg_dir);
    let next = PersistedUpdateSettings {
        custom_mirror_base_url,
        auto_check_on_startup,
    };
    let saved = save_update_settings_in(&cfg_dir, &next)
        .map_err(|e| format!("保存热更新配置失败: {e:#}"))?;
    if prev.custom_mirror_base_url != saved.custom_mirror_base_url {
        *state.pending_update.lock() = None;
    }
    Ok(build_update_settings_payload(&saved))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct UpdateCheckCommandError {
    kind: String,
    headline: Option<String>,
    message: String,
    is_security_alert: bool,
    clear_pending: bool,
}

fn build_update_check_command_error(err: &anyhow::Error) -> UpdateCheckCommandError {
    if let Some(uc_err) = err.downcast_ref::<UpdateCheckError>() {
        let headline = match uc_err.kind {
            UpdateCheckErrorKind::NoPublishedManifest => {
                let ver = uc_err
                    .current_version
                    .as_deref()
                    .unwrap_or(env!("CARGO_PKG_VERSION"));
                Some(format!("当前已是最新版本 v{ver}"))
            }
            _ => None,
        };
        let clear_pending = matches!(
            uc_err.kind,
            UpdateCheckErrorKind::NoPublishedManifest
                | UpdateCheckErrorKind::SecurityVerificationFailed
        );
        return UpdateCheckCommandError {
            kind: uc_err.kind.as_str().to_string(),
            headline,
            message: uc_err.user_message.clone(),
            is_security_alert: uc_err.is_security_alert(),
            clear_pending,
        };
    }

    UpdateCheckCommandError {
        kind: "configuration_error".to_string(),
        headline: None,
        message: format!("{err:#}"),
        is_security_alert: false,
        clear_pending: false,
    }
}

#[tauri::command]
async fn check_app_update(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<UpdateCheckReport, UpdateCheckCommandError> {
    if state.update_busy.load(Ordering::Acquire) {
        return Err(UpdateCheckCommandError {
            kind: "busy".into(),
            headline: None,
            message: "正在下载并安装热更新，请稍候".into(),
            is_security_alert: false,
            clear_pending: false,
        });
    }
    let cfg = UpdateClientConfig::production(env!("CARGO_PKG_VERSION"), default_config_dir())
        .map_err(|e| build_update_check_command_error(&e))?;
    let client = HotUpdateClient::new(cfg).map_err(|e| build_update_check_command_error(&e))?;
    match client.check_for_updates().await {
        Ok((report, pending)) => {
            *state.pending_update.lock() = pending;
            Ok(report)
        }
        Err(err) => {
            let cmd_err = build_update_check_command_error(&err);
            if cmd_err.clear_pending {
                *state.pending_update.lock() = None;
            }
            Err(cmd_err)
        }
    }
}

struct ResetBusyGuard<'a>(&'a AtomicBool);

impl Drop for ResetBusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn is_update_security_error_text(msg: &str) -> bool {
    [
        "安全或完整性校验未通过",
        "签名",
        "SHA-256",
        "回滚",
        "防降级",
        "公钥指纹",
        "篡改",
        "拦截不安全的重定向",
        "体积过大",
        "超出最大体积限制",
        "超出签名清单上限",
        "超出安全上限",
        "字节大小不匹配",
        "不支持的签名算法",
        "schema_version",
        "逃逸",
        "非法路径",
    ]
    .iter()
    .any(|kw| msg.contains(kw))
}

fn build_install_update_command_error(err: &anyhow::Error) -> UpdateCheckCommandError {
    if err.downcast_ref::<UpdateCheckError>().is_some() {
        return build_update_check_command_error(err);
    }

    let message = format!("{err:#}");
    if is_update_security_error_text(&message) {
        return UpdateCheckCommandError {
            kind: UpdateCheckErrorKind::SecurityVerificationFailed
                .as_str()
                .to_string(),
            headline: None,
            message,
            is_security_alert: true,
            clear_pending: true,
        };
    }

    let kind = if message.contains("正在同步或下载源暂不可用") {
        UpdateCheckErrorKind::ServiceUnavailable.as_str()
    } else if message.contains("网络连接中断或超时") {
        UpdateCheckErrorKind::NetworkUnreachable.as_str()
    } else {
        "install_operational_error"
    };
    UpdateCheckCommandError {
        kind: kind.to_string(),
        headline: None,
        message,
        is_security_alert: false,
        clear_pending: false,
    }
}

#[tauri::command]
async fn install_app_update(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<(), UpdateCheckCommandError> {
    if state
        .update_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(UpdateCheckCommandError {
            kind: "busy".into(),
            headline: None,
            message: "正在执行热更新下载与安装，请勿重复点击".into(),
            is_security_alert: false,
            clear_pending: false,
        });
    }
    let _busy_guard = ResetBusyGuard(&state.update_busy);

    let cfg_dir = default_config_dir();
    let cfg = UpdateClientConfig::production(env!("CARGO_PKG_VERSION"), cfg_dir.clone())
        .map_err(|e| build_install_update_command_error(&e))?;
    let client = HotUpdateClient::new(cfg).map_err(|e| build_install_update_command_error(&e))?;

    let pending = if let Some(cached) = state.pending_update.lock().clone() {
        cached
    } else {
        let initial_host = client
            .candidate_manifest_urls()
            .ok()
            .and_then(|urls| urls.first().map(|u| url_host_label(u)))
            .unwrap_or_else(|| "github.com".into());
        let _ = app.emit(
            "apusdesk://update-progress",
            UpdateProgressEvent {
                phase: "checking".into(),
                source_label: initial_host,
                downloaded_bytes: 0,
                total_bytes: 0,
                percent: 0.0,
                message: "正在拉取并校验后量子签名版本清单...".into(),
            },
        );
        let (_, fresh_pending) = client.check_for_updates().await.map_err(|e| {
            let cmd_err = build_install_update_command_error(&e);
            if cmd_err.clear_pending {
                *state.pending_update.lock() = None;
            }
            cmd_err
        })?;
        let Some(p) = fresh_pending else {
            *state.pending_update.lock() = None;
            return Err(UpdateCheckCommandError {
                kind: UpdateCheckErrorKind::NoPublishedManifest.as_str().into(),
                headline: Some(format!("当前已是最新版本 v{}", env!("CARGO_PKG_VERSION"))),
                message: "当前已是最新版本，无需热更新".into(),
                is_security_alert: false,
                clear_pending: true,
            });
        };
        *state.pending_update.lock() = Some(p.clone());
        p
    };

    let stage_dir = cfg_dir.join("updates").join(format!(
        "staging-{}-{}",
        std::process::id(),
        zerotwo_proto::now_unix_ms()
    ));

    let app_for_prog = app.clone();
    let (pkg_path, winning_host) = client
        .download_verified_asset(&pending, &stage_dir, move |ev| {
            let _ = app_for_prog.emit("apusdesk://update-progress", ev);
        })
        .await
        .map_err(|e| {
            let _ = fs::remove_dir_all(&stage_dir);
            let cmd_err = build_install_update_command_error(&e);
            if cmd_err.clear_pending {
                *state.pending_update.lock() = None;
            }
            cmd_err
        })?;

    let _ = app.emit(
        "apusdesk://update-progress",
        UpdateProgressEvent {
            phase: "installing".into(),
            source_label: winning_host.clone(),
            downloaded_bytes: pending.asset.size,
            total_bytes: pending.asset.size,
            percent: 100.0,
            message: format!(
                "ML-DSA-65 后量子签名校验通过，正在原位替换 v{} 并重启...",
                pending.manifest.version
            ),
        },
    );

    let artifact_name = pending.asset.artifact.clone();
    let platform_key = pending.platform_key.clone();
    let manifest_clone = pending.manifest.clone();
    let pkg_for_install = pkg_path.clone();

    let apply_res = tokio::task::spawn_blocking(move || {
        apply_verified_update_and_spawn(
            &pkg_for_install,
            &artifact_name,
            &platform_key,
            &manifest_clone,
        )
    })
    .await
    .map_err(|e| UpdateCheckCommandError {
        kind: "install_operational_error".into(),
        headline: None,
        message: format!("热更新安装任务异常终止: {e}"),
        is_security_alert: false,
        clear_pending: false,
    })?;

    if let Err(e) = apply_res {
        let _ = fs::remove_dir_all(&stage_dir);
        let cmd_err = build_install_update_command_error(&e);
        if cmd_err.clear_pending {
            *state.pending_update.lock() = None;
        }
        return Err(cmd_err);
    }

    let _ = app.emit(
        "apusdesk://update-progress",
        UpdateProgressEvent {
            phase: "restarting".into(),
            source_label: winning_host,
            downloaded_bytes: pending.asset.size,
            total_bytes: pending.asset.size,
            percent: 100.0,
            message: "热更新已完成，正在平滑重启新版 ApusDesk...".into(),
        },
    );

    initiate_graceful_app_exit(app, state.inner().clone());
    Ok(())
}

fn sync_theme_background(window: &tauri::WebviewWindow, theme: Option<Theme>) -> Theme {
    let resolved = theme.unwrap_or_else(|| window.theme().unwrap_or(Theme::Light));
    let _ = window.set_background_color(Some(theme_background(resolved)));
    resolved
}

#[tauri::command]
fn get_app_theme(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<ControllerAppState>>,
) -> (Option<Theme>, Theme) {
    let theme = *state.theme.lock();
    (theme, sync_theme_background(&window, theme))
}

#[tauri::command]
fn set_app_theme(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<ControllerAppState>>,
    theme: Option<Theme>,
) -> Result<Theme, String> {
    window.set_theme(theme).map_err(|e| e.to_string())?;
    *state.theme.lock() = theme;
    state.persist_app_settings();
    Ok(sync_theme_background(&window, theme))
}

#[tauri::command]
async fn set_hosted_credential_mode(
    state: State<'_, Arc<ControllerAppState>>,
    mode: CredentialRefreshMode,
) -> Result<HostedAgentStatus, String> {
    if let Some(handle) = state.hosted_agent_handle.lock().as_ref() {
        let updated = handle
            .set_credential_mode(mode)
            .map_err(|e| format!("切换密钥与连接码刷新策略失败: {e:#}"))?;
        *state.hosted_agent_status.lock() = Some(updated.clone());
        return Ok(updated);
    }
    set_persisted_credential_mode(mode)
        .map_err(|e| format!("保存密钥与连接码刷新策略失败: {e:#}"))?;
    if !state.hosted_agent_desired_enabled.load(Ordering::Acquire) {
        let perm = *state.hosted_agent_permission.lock();
        let paused = HostedAgentStatus::paused(perm);
        *state.hosted_agent_status.lock() = Some(paused.clone());
        return Ok(paused);
    }
    state.ensure_hosted_agent().await
}

#[tauri::command]
async fn regenerate_hosted_agent_token(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<HostedAgentStatus, String> {
    let refresher = state
        .hosted_agent_handle
        .lock()
        .as_ref()
        .map(HostedAgentHandle::credential_refresher)
        .ok_or_else(|| "请先开启本机被控服务后再刷新密钥".to_string())?;
    let updated = refresher
        .refresh_credentials_and_ticket()
        .await
        .map_err(|e| format!("刷新配对密钥与连接码失败: {e:#}"))?;
    *state.hosted_agent_status.lock() = Some(updated.clone());
    Ok(updated)
}

#[tauri::command]
async fn refresh_hosted_agent_ticket(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<HostedAgentStatus, String> {
    let refresher = state
        .hosted_agent_handle
        .lock()
        .as_ref()
        .map(HostedAgentHandle::credential_refresher)
        .ok_or_else(|| "请先开启本机被控服务后再刷新连接码".to_string())?;
    let updated = refresher
        .refresh_credentials_and_ticket()
        .await
        .map_err(|e| format!("刷新连接码失败: {e:#}"))?;
    *state.hosted_agent_status.lock() = Some(updated.clone());
    Ok(updated)
}

#[tauri::command]
async fn get_windows_host_access() -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        let access = tokio::task::spawn_blocking(zerotwo_agent::windows_host::host_access)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{e:#}"))?;
        Ok(serde_json::json!(access))
    }
    #[cfg(not(windows))]
    Ok(serde_json::Value::Null)
}

#[tauri::command]
async fn restart_as_admin(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(zerotwo_agent::windows_host::request_admin_restart)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{e:#}"))?;
        initiate_graceful_app_exit(app, state.inner().clone());
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app, state);
        Err("管理员重启仅适用于 Windows".into())
    }
}

#[tauri::command]
async fn set_agent_autostart(
    state: State<'_, Arc<ControllerAppState>>,
    enabled: bool,
    admin: Option<bool>,
) -> Result<bool, String> {
    let updated =
        tokio::task::spawn_blocking(move || set_login_mode(enabled, admin.unwrap_or(false)))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{e:#}"))?;
    if let Some(st) = state.hosted_agent_status.lock().as_mut() {
        st.autostart_enabled = updated;
    }
    Ok(updated)
}

#[tauri::command]
fn get_virtual_mesh_settings(
    state: State<'_, Arc<ControllerAppState>>,
) -> VirtualMeshSettingsPayload {
    let cur = state.mesh_settings.lock().clone();
    VirtualMeshSettingsPayload::from_settings(&cur)
}

#[tauri::command]
async fn set_virtual_mesh_settings(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
    preset: String,
    custom_broker: String,
    mesh_key: String,
) -> Result<VirtualMeshSettingsPayload, String> {
    if preset == "custom" {
        validate_signal_endpoint(&custom_broker)
            .map_err(|e| format!("自定义信令服务器地址格式无效: {e:#}"))?;
    }
    let next = PersistedMeshSettings {
        preset,
        custom_broker,
        mesh_key,
    }
    .normalized();

    save_persisted_mesh_settings(&next).map_err(|e| format!("保存 P2P 信令配置失败: {e:#}"))?;

    let changed = {
        let mut guard = state.mesh_settings.lock();
        let diff = guard.to_virtual_mesh_config() != next.to_virtual_mesh_config();
        *guard = next.clone();
        diff
    };

    if changed {
        if let Some(old_warm) = state.warm_client_ep.lock().take() {
            old_warm.close_now(b"mesh_settings_updated");
        }
        prewarm_signal_tls(Some(&next.effective_broker()));
        state.inner().spawn_client_endpoint_prewarmer();

        // Remount local hosted agent asynchronously so clicking Save returns instantaneously (<20ms)
        // instead of stalling the UI for 6-10s while WSS TLS/STUN handshakes complete.
        let st_bg = state.inner().clone();
        let app_bg = app.clone();
        tokio::spawn(async move {
            if st_bg.hosted_agent_desired_enabled.load(Ordering::Acquire) {
                let had_hosted = {
                    let _guard = st_bg.hosted_agent_init.lock().await;
                    let prev = st_bg.hosted_agent_handle.lock().take();
                    *st_bg.hosted_agent_status.lock() = None;
                    if let Some(h) = prev {
                        h.shutdown().await;
                        true
                    } else {
                        false
                    }
                };
                if had_hosted {
                    let _ = st_bg.ensure_hosted_agent().await;
                }
            }
            let _ = app_bg.emit("zerotwo://mesh-settings-applied", true);
        });
    }

    Ok(VirtualMeshSettingsPayload::from_settings(&next))
}

#[tauri::command]
async fn test_virtual_mesh_broker(
    state: State<'_, Arc<ControllerAppState>>,
    broker: Option<String>,
) -> Result<BrokerProbeResultPayload, String> {
    let target = broker
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| state.mesh_settings.lock().effective_broker());
    validate_signal_endpoint(&target).map_err(|e| format!("服务器地址格式无效: {e:#}"))?;
    let rtt_ms = probe_signal_rtt_ms(&target, Duration::from_secs(5))
        .await
        .map_err(|e| format!("节点测速连接失败: {e:#}"))?;
    Ok(BrokerProbeResultPayload {
        broker: public_signal_address(&target).unwrap_or_default(),
        rtt_ms,
    })
}

#[tauri::command]
async fn discover_lan_devices(wait_ms: Option<u64>) -> Result<Vec<LanDiscoveredPeer>, String> {
    let wait = Duration::from_millis(wait_ms.unwrap_or(550).clamp(100, 5_000));
    discover_lan_peers(DEFAULT_LAN_DISCOVERY_PORT, wait)
        .await
        .map_err(|e| format!("LAN discovery failed: {e:#}"))
}

#[tauri::command]
async fn probe_local_network(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<LocalNetworkProbePayload, String> {
    let hub = state.ensure_ipc_hub().await?;
    let mut symmetric_nat_hint = false;
    let mut listen_port = DEFAULT_AGENT_PORT;
    let mut hosted_candidates = Vec::new();

    if let Ok(hosted) = state.ensure_hosted_agent().await
        && let Some(desc) = hosted.descriptor
    {
        listen_port = desc.bound_port;
        symmetric_nat_hint = desc.symmetric_nat_hint;
        hosted_candidates = desc.candidates;
    }

    // Enumerate local LAN / External VirtualOverlay / IPv6 interfaces directly without spawning a
    // throwaway `ZeroTwoEndpoint` (preventing ephemeral-port UPnP/NAT-PMP router spam on UI refreshes).
    let mut candidates = discover_local_candidates(listen_port, true);
    for c in hosted_candidates {
        if is_legacy_builtin_relay_ipv4(c.addr.ip()) {
            continue;
        }
        if !candidates.iter().any(|e| e.addr == c.addr) {
            candidates.push(c);
        }
    }
    candidates.sort_by_key(|c| c.kind.priority_rank());

    Ok(LocalNetworkProbePayload {
        candidates,
        symmetric_nat_hint,
        ipc_hub_path: hub.descriptor_path().display().to_string(),
    })
}

fn spawn_gui_session_workers(
    state: &Arc<ControllerAppState>,
    app: &AppHandle,
    hub: &LocalIpcHub,
    session: ZeroTwoClientSession,
    epoch: u64,
    reset_clipboard_baseline: bool,
) -> GuiSessionWorkers {
    let session_conn_id = session.connection().stable_id();
    state
        .media_inbox
        .lock()
        .reset_for_connection(session_conn_id);
    if reset_clipboard_baseline {
        state
            .peer_supports_fast_scroll
            .store(false, Ordering::Release);
    }

    let inbox_for_dgram = state.media_inbox.clone();
    let dgram_sess = session.clone();
    let metrics_hub = hub.clone();
    let dgram_app = app.clone();
    let incoming_frames = Arc::new(AtomicU32::new(0));
    let received = incoming_frames.clone();
    let datagram_task = tokio::spawn(async move {
        let mut reassembler = MediaFrameReassembler::new(6);
        let mut prev_drops = 0u64;
        let mut position_seq = None;
        let mut sampled_at = Instant::now();
        while let Ok(pkt) = dgram_sess.read_datagram().await {
            if let Some(pipeline) = zerotwo_proto::MediaPipeline::decode(&pkt) {
                if inbox_for_dgram.lock().active_conn_id == Some(session_conn_id) {
                    metrics_hub.record_pipeline(session_conn_id, pipeline.clone());
                    let _ = dgram_app.emit("zerotwo://media-pipeline", pipeline);
                }
                continue;
            }
            if let Some(stats) = MediaStatsDatagram::decode(&pkt) {
                if inbox_for_dgram.lock().active_conn_id == Some(session_conn_id) {
                    let elapsed = sampled_at.elapsed().as_secs_f64().max(0.001);
                    sampled_at = Instant::now();
                    let fps =
                        (f64::from(received.swap(0, Ordering::Relaxed)) / elapsed).round() as u8;
                    metrics_hub.record_media(session_conn_id, stats, fps);
                    let _ = dgram_app.emit("zerotwo://media-stats", (stats, fps));
                }
                continue;
            }
            if let Some(pos) = CursorPositionDatagram::decode(&pkt) {
                if position_seq.is_none_or(|last| seq_is_newer(pos.seq, last))
                    && inbox_for_dgram.lock().active_conn_id == Some(session_conn_id)
                {
                    position_seq = Some(pos.seq);
                    let _ = dgram_app.emit("zerotwo://cursor-position", pos);
                }
                continue;
            }
            if let Some(cur_pkt) = CursorShapeDatagram::decode(&pkt) {
                let rtt_ms = dgram_sess.rtt().as_millis() as u64;
                let (should_wake, _) = inbox_for_dgram.lock().push_for_conn(
                    Some(session_conn_id),
                    UniMediaFrame::cursor_only(cur_pkt.seq, cur_pkt.shape),
                    rtt_ms,
                );
                if should_wake {
                    let _ = dgram_app.emit("zerotwo://media-wakeup", ());
                }
                continue;
            }
            if let Some(frame) = reassembler.push_datagram(&pkt) {
                let mut need_pli = false;
                if reassembler.dropped_frames > prev_drops {
                    prev_drops = reassembler.dropped_frames;
                    if !matches!(frame.codec, LiveMediaCodec::Jpeg | LiveMediaCodec::Webp) {
                        need_pli = true;
                    }
                }
                let uni_equiv = UniMediaFrame {
                    frame_id: frame.frame_id,
                    codec: frame.codec,
                    keyframe: frame.keyframe,
                    stationary_sharpen: false,
                    width: frame.width,
                    height: frame.height,
                    rects: vec![MediaRect {
                        x: 0,
                        y: 0,
                        w: frame.width,
                        h: frame.height,
                        data: frame.data.into(),
                    }],
                    cursor_shape: None,
                };
                let rtt_ms = dgram_sess.rtt().as_millis() as u64;
                let (should_wake, overflow_pli) =
                    inbox_for_dgram
                        .lock()
                        .push_for_conn(Some(session_conn_id), uni_equiv, rtt_ms);
                if should_wake {
                    let _ = dgram_app.emit("zerotwo://media-wakeup", ());
                }
                if need_pli || overflow_pli {
                    let pli_sess = dgram_sess.clone();
                    tokio::spawn(async move {
                        let _ = pli_sess.rpc(RpcRequest::RequestKeyFrame).await;
                    });
                }
            }
        }
    });

    // Worker 1B: High-FPS Zero-Drop QUIC Unidirectional Stream (`ZTM2` & persistent GOP `ZTG1`) Receiver
    let inbox_for_uni = state.media_inbox.clone();
    let uni_sess = session.clone();
    let uni_app = app.clone();
    let uni_fast_scroll_flag = state.peer_supports_fast_scroll.clone();
    let uni_media_task = tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<UniMediaFrame>(16);
        let reader_sem = Arc::new(tokio::sync::Semaphore::new(24));
        let accept_sess = uni_sess.clone();
        let _accept_guard = AbortOnDrop(tokio::spawn(async move {
            while let Ok(recv) = accept_sess.accept_uni_stream().await {
                let Ok(permit) = reader_sem.clone().acquire_owned().await else {
                    break;
                };
                let tx_frame = tx.clone();
                let peer_fast_scroll = uni_fast_scroll_flag.clone();
                tokio::spawn(async move {
                    let _ = drain_uni_media_stream(recv, |kind, parsed| {
                        if kind == UniMediaStreamKind::PersistentGop {
                            peer_fast_scroll.store(true, Ordering::Release);
                        }
                        let tx_f = tx_frame.clone();
                        async move { tx_f.send(parsed).await.is_ok() }
                    })
                    .await;
                    drop(permit);
                });
            }
        }));

        let mut next_expected_id: Option<u32> = None;
        let mut reorder_buf: BTreeMap<u32, UniMediaFrame> = BTreeMap::new();
        let mut reorder_deadline: Option<tokio::time::Instant> = None;
        let request_refresh = || {
            let session = uni_sess.clone();
            tokio::spawn(async move {
                let _ = session.rpc(RpcRequest::RequestKeyFrame).await;
            });
        };

        let enqueue_uni_frame =
            |frame: UniMediaFrame, app_h: &AppHandle, sess: &ZeroTwoClientSession, rtt_ms: u64| {
                let (should_wake, need_pli) =
                    inbox_for_uni
                        .lock()
                        .push_for_conn(Some(session_conn_id), frame, rtt_ms);
                if should_wake {
                    let _ = app_h.emit("zerotwo://media-wakeup", ());
                }
                if need_pli {
                    let pli_sess = sess.clone();
                    tokio::spawn(async move {
                        let _ = pli_sess.rpc(RpcRequest::RequestKeyFrame).await;
                    });
                }
            };

        loop {
            let recv_opt = if reorder_buf.is_empty() {
                reorder_deadline = None;
                rx.recv().await
            } else {
                // Request recovery on an RTT-adaptive deadline `(1.5 * rtt + 25ms).clamp(40ms, 350ms)`
                // so cursor updates cannot starve a missing desktop frame while avoiding spurious PLIs on WAN.
                let reorder_budget = compute_reorder_deadline_duration(uni_sess.rtt());
                let deadline = *reorder_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + reorder_budget);
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(item) => item,
                    Err(_) => {
                        // Never skip a missing reference: a later patch may
                        // cover a completely different part of the desktop.
                        request_refresh();
                        reorder_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_millis(500));
                        continue;
                    }
                }
            };
            let Some(frame) = recv_opt else {
                break;
            };
            let rtt_ms = uni_sess.rtt().as_millis() as u64;
            if frame.is_cursor_only() {
                enqueue_uni_frame(frame, &uni_app, &uni_sess, rtt_ms);
                continue;
            }
            incoming_frames.fetch_add(1, Ordering::Relaxed);
            // Independent streams can finish out of order. A late full-screen
            // JPEG must not erase a newer canvas or rewind the expected ID.
            if next_expected_id
                .is_some_and(|exp| seq_is_older_or_equal(frame.frame_id, exp.wrapping_sub(1)))
            {
                continue;
            }
            if frame.keyframe {
                let kf_id = frame.frame_id;
                reorder_buf.retain(|&fid, _| seq_is_newer(fid, kf_id));
                reorder_deadline = None;
                enqueue_uni_frame(frame, &uni_app, &uni_sess, rtt_ms);
                next_expected_id = Some(kf_id.wrapping_add(1));
            } else {
                reorder_buf.insert(frame.frame_id, frame);
                if reorder_buf.len() > 8
                    && oldest_reorder_frame_id(&reorder_buf) != next_expected_id
                {
                    reorder_buf.clear();
                    request_refresh();
                    continue;
                }
            }

            while let Some(exp) = next_expected_id {
                if let Some(ready) = reorder_buf.remove(&exp) {
                    enqueue_uni_frame(ready, &uni_app, &uni_sess, rtt_ms);
                    next_expected_id = Some(exp.wrapping_add(1));
                    reorder_deadline = if reorder_buf.is_empty() {
                        None
                    } else {
                        Some(
                            tokio::time::Instant::now()
                                + compute_reorder_deadline_duration(uni_sess.rtt()),
                        )
                    };
                } else {
                    break;
                }
            }
        }
    });

    // Worker 2: Poll AI Co-Pilot pointer targets, tool invocations, Kill Switch & instant QUIC close watch
    let state_for_poll = state.clone();
    let poll_sess = session.clone();
    let poll_conn_id = poll_sess.connection().stable_id();
    let poll_hub = hub.clone();
    let poll_app = app.clone();
    let event_poll_task = tokio::spawn(async move {
        let mut since_seq = 0u64;
        let mut warned = false;
        let mut consecutive_failures = 0u8;
        let mut active_event_boost_ticks: u8 = 0;

        let notify_closed = |st: &Arc<ControllerAppState>,
                             sess: &ZeroTwoClientSession,
                             hub_ref: &LocalIpcHub,
                             app_ref: &AppHandle,
                             force_local_close: Option<&str>| {
            let host_closed = sess.is_peer_host_shutdown()
                || (force_local_close.is_none() && sess.is_peer_application_closed());
            if let Some(reason) = force_local_close
                && !host_closed
            {
                sess.close(reason);
            }
            if host_closed {
                if st.teardown_if_active_connection(epoch, poll_conn_id) {
                    hub_ref.set_session(None);
                    let _ = app_ref.emit(
                        "zerotwo://session-closed",
                        SessionClosedPayload {
                            host_closed: true,
                            reason: "被控端已关闭，已返回主界面".to_string(),
                        },
                    );
                }
            } else if st.is_current_active_connection(epoch, poll_conn_id) {
                st.media_inbox.lock().clear();
                hub_ref.set_session(None);
                let _ = app_ref.emit(
                    "zerotwo://session-closed",
                    SessionClosedPayload {
                        host_closed: false,
                        reason: "远端连接已中断".to_string(),
                    },
                );
            }
        };

        loop {
            if poll_sess.is_closed() {
                notify_closed(&state_for_poll, &poll_sess, &poll_hub, &poll_app, None);
                break;
            }
            let rpc_outcome = tokio::select! {
                _ = poll_sess.connection().closed() => {
                    notify_closed(&state_for_poll, &poll_sess, &poll_hub, &poll_app, None);
                    break;
                }
                res = tokio::time::timeout(
                    Duration::from_secs(3),
                    poll_sess.rpc(RpcRequest::PollEvents { since_seq }),
                ) => res,
            };
            match rpc_outcome {
                Ok(Ok(RpcResponse::Events {
                    latest_seq,
                    events,
                    higher_integrity_window,
                })) => {
                    consecutive_failures = 0;
                    since_seq = latest_seq;
                    if (higher_integrity_window || warned)
                        && state_for_poll.is_current_active_connection(epoch, poll_conn_id)
                    {
                        warned = higher_integrity_window;
                        let _ = poll_app.emit("zerotwo://input-restriction", warned);
                    }
                    if !events.is_empty() {
                        active_event_boost_ticks = 10;
                        let _ =
                            poll_app.emit("zerotwo://agent-events", AgentEventsPayload { events });
                    } else {
                        active_event_boost_ticks = active_event_boost_ticks.saturating_sub(1);
                    }
                }
                _ => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    if poll_sess.is_closed() || consecutive_failures >= 3 {
                        notify_closed(
                            &state_for_poll,
                            &poll_sess,
                            &poll_hub,
                            &poll_app,
                            Some("heartbeat_lost"),
                        );
                        break;
                    }
                }
            }
            let sleep_dur = if active_event_boost_ticks > 0 {
                Duration::from_millis(200)
            } else {
                Duration::from_millis(600)
            };
            tokio::select! {
                _ = poll_sess.connection().closed() => {
                    notify_closed(&state_for_poll, &poll_sess, &poll_hub, &poll_app, None);
                    break;
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
    });

    // Worker 3: Bidirectional loop-free OS clipboard synchronization (Local <-> Remote)
    if reset_clipboard_baseline {
        state.last_synced_clipboard.lock().clear();
    }
    let cb_state = state.clone();
    let cb_sess = session.clone();
    let cb_app = app.clone();
    let clipboard_task = tokio::spawn(async move {
        let mut tick: u64 = 0;
        let mut cached_local_cb: Option<(u64, Option<String>)> = None;
        loop {
            if cb_sess.is_closed() {
                break;
            }
            if cb_state.clipboard_sync_enabled.load(Ordering::Acquire) {
                let cur_token = os_clipboard_change_token();
                let local_opt = match (cur_token, &cached_local_cb) {
                    (Some(tok), Some((prev_tok, prev_val))) if tok == *prev_tok => prev_val.clone(),
                    _ => {
                        let cb_read = cb_state.local_clipboard.clone();
                        let val =
                            tokio::task::spawn_blocking(move || read_local_os_clipboard(&cb_read))
                                .await
                                .ok()
                                .flatten();
                        if let Some(tok) = cur_token {
                            cached_local_cb = Some((tok, val.clone()));
                        }
                        val
                    }
                };

                // Poll remote clipboard only when inbound pull is allowed by the Controller Shield
                let allow_pull = cb_state.allow_remote_clipboard_pull.load(Ordering::Acquire);
                let remote_opt = if allow_pull && tick.is_multiple_of(2) {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        cb_sess.rpc(RpcRequest::ClipboardGet),
                    )
                    .await
                    {
                        Ok(Ok(RpcResponse::ClipboardText { text })) => Some(text),
                        _ => None,
                    }
                } else {
                    None
                };

                let action = {
                    let mut last = cb_state.last_synced_clipboard.lock();
                    reconcile_clipboard_pair(&mut last, local_opt.as_deref(), remote_opt.as_deref())
                };

                match action {
                    ClipboardSyncAction::PushLocalToRemote(text) => {
                        let chars = text.chars().count();
                        if let Ok(Ok(RpcResponse::ClipboardOk)) = tokio::time::timeout(
                            Duration::from_secs(2),
                            cb_sess.rpc(RpcRequest::ClipboardSet {
                                text,
                                source: ActionSource::HumanGui,
                            }),
                        )
                        .await
                        {
                            let _ = cb_app.emit(
                                "zerotwo://clipboard-synced",
                                ClipboardSyncedPayload {
                                    direction: "to_remote",
                                    chars,
                                },
                            );
                        }
                    }
                    ClipboardSyncAction::PullRemoteToLocal(raw_text) => {
                        let check = sanitize_inbound_remote_clipboard(&raw_text);
                        if let Some(malicious_sig) = check.blocked_malicious_payload {
                            let _ = cb_app.emit(
                                "zerotwo://security-alert",
                                SecurityAlertPayload {
                                    message: format!(
                                        "🛡️ 已拦截远端剪贴板疑似恶意终端载荷 ({malicious_sig}) 自动写入本机！"
                                    ),
                                },
                            );
                        } else if !check.sanitized.is_empty() {
                            if check.stripped_chars > 0 {
                                *cb_state.last_synced_clipboard.lock() = check.sanitized.clone();
                                let _ = cb_app.emit(
                                    "zerotwo://security-alert",
                                    SecurityAlertPayload {
                                        message: format!(
                                            "🛡️ 已自动剥离远端剪贴板中的 {} 个终端转义/隐形注入控制符",
                                            check.stripped_chars
                                        ),
                                    },
                                );
                            }
                            let clean_text = check.sanitized;
                            let chars = clean_text.chars().count();
                            let cb_write = cb_state.local_clipboard.clone();
                            if let Ok(Ok(())) = tokio::task::spawn_blocking(move || {
                                write_local_os_clipboard(&cb_write, &clean_text)
                            })
                            .await
                            {
                                cached_local_cb = None;
                                let _ = cb_app.emit(
                                    "zerotwo://clipboard-synced",
                                    ClipboardSyncedPayload {
                                        direction: "to_local",
                                        chars,
                                    },
                                );
                            }
                        }
                    }
                    ClipboardSyncAction::NoChange => {}
                }
            }
            tick = tick.wrapping_add(1);
            tokio::select! {
                _ = cb_sess.connection().closed() => break,
                _ = tokio::time::sleep(Duration::from_millis(450)) => {}
            }
        }
    });

    GuiSessionWorkers {
        session,
        drops: Arc::default(),
        datagram_task,
        uni_media_task,
        event_poll_task,
        clipboard_task,
    }
}

#[tauri::command]
async fn pull_media_frames(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<IpcBinaryResponse, String> {
    Ok(IpcBinaryResponse::new(
        MediaFrameInbox::pull(&state.media_inbox).await,
    ))
}

#[tauri::command]
async fn connect_session(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
    params: ConnectParams,
) -> Result<ConnectedSessionInfo, String> {
    *state.app_handle.lock() = Some(app.clone());
    state.teardown_active();
    let hub = state.ensure_ipc_hub().await?;

    let preferred_codec = params.codec.unwrap_or(LiveMediaCodec::H264AnnexB);
    let prefs = LiveStreamPrefs {
        monitor_id: None,
        fps: params.fps,
        max_dimension: params.max_dimension,
        quality: params.quality,
        codec: preferred_codec,
        hide_cursor: params.hide_cursor,
    };
    *state.live_stream_prefs.lock() = prefs;
    let initial_stream_cfg = prefs.to_initial_config();

    let apply_ep_dial_prefs = |ep: &ZeroTwoEndpoint| {
        if let Some(custom_broker) = params
            .signal_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut cfg = ep.virtual_mesh_config();
            cfg.broker = custom_broker.to_string();
            ep.set_virtual_mesh_config(cfg);
        }
        ep.set_initial_stream_config(Some(initial_stream_cfg));
    };
    let is_fatal_non_retryable = |msg: &str| {
        msg.contains("authentication rejected")
            || msg.contains("100.126.x.y")
            || msg.contains("Invalid")
            || msg.contains("zero usable P2P")
    };

    let ep = state.inner().take_or_create_client_endpoint()?;
    apply_ep_dial_prefs(&ep);
    let timeout = params
        .timeout_ms
        .map(|ms| Duration::from_millis(ms.clamp(800, 30_000)))
        .unwrap_or_else(|| Duration::from_secs(16));
    let overall_deadline = tokio::time::Instant::now() + timeout;
    let allow_wave2_retry = timeout >= Duration::from_secs(6);
    const WAVE2_OVERLAP_DELAY: Duration = Duration::from_millis(3200);
    let mut ticket = if params.mode == "direct" {
        let raw_addr = params
            .direct_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "请输入对方直连 IP:端口（如 192.168.1.20:19020 或 Tailscale 100.x.y.z:19020）"
                    .to_string()
            })?;
        let addr: SocketAddr = raw_addr
            .parse()
            .map_err(|e| format!("Invalid IP:Port '{raw_addr}': {e}"))?;
        if is_legacy_builtin_relay_ipv4(addr.ip()) {
            return Err(zerotwo_net::LEGACY_BUILTIN_RELAY_REMOVED_MSG.to_string());
        }
        let tok = params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Pairing Token is required for Direct IP connection".to_string())?;
        let fp = params
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        ConnectionTicket::from_direct_addr(addr, zerotwo_net::classify_direct_addr(addr), tok, fp)
    } else {
        let raw_ticket = params
            .ticket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Paste an ad1_... Connection Ticket".to_string())?;
        ConnectionTicket::decode(raw_ticket).map_err(|e| e.to_string())?
    };
    if ticket.cert_fingerprint.is_none() {
        ticket.cert_fingerprint = params
            .fingerprint
            .clone()
            .filter(|fp| !fp.trim().is_empty());
    }
    if ticket.cert_fingerprint.is_some() {
        let _lock = state.history_lock.lock();
        let history = load_history_from(&state.history_path);
        merge_history_candidates(&mut ticket, &history, zerotwo_proto::now_unix_ms());
    }
    let session_pairing_token = ticket.pairing_token.clone();
    let (session, winning_ep) = tokio::time::timeout_at(overall_deadline, async {
        let broker_owned = ep.virtual_mesh_config().broker;
        let broker_opt = (params.rendezvous && ticket.rendezvous_room.is_some())
            .then_some(broker_owned.as_str());
        let wave1_fut =
            ep.connect_ticket_parallel(&ticket, broker_opt, true, "ApusDesk-GUI", timeout);
        tokio::pin!(wave1_fut);
        let (sess, win_ep) = if !allow_wave2_retry {
            let s = wave1_fut.await.map_err(|e| format!("{e:#}"))?;
            (s, ep.clone())
        } else {
            let mut wave1_err: Option<String> = None;
            let wave1_won = tokio::select! {
                res = &mut wave1_fut => match res {
                    Ok(s) => Some(s),
                    Err(e1) => {
                        let msg1 = format!("{e1:#}");
                        if is_fatal_non_retryable(&msg1) {
                            return Err(msg1);
                        }
                        wave1_err = Some(msg1);
                        None
                    }
                },
                _ = tokio::time::sleep(WAVE2_OVERLAP_DELAY) => None,
            };
            if let Some(s) = wave1_won {
                (s, ep.clone())
            } else {
                let rem = overall_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem < Duration::from_secs(1) {
                    if let Some(msg1) = wave1_err {
                        return Err(msg1);
                    }
                    let s = wave1_fut.await.map_err(|e| format!("{e:#}"))?;
                    (s, ep.clone())
                } else {
                    tracing::info!("Launching overlapped Wave-2 P2P dial on fresh UDP port");
                    let ep2 = state.inner().create_fresh_client_endpoint()?;
                    apply_ep_dial_prefs(&ep2);
                    let broker2 = ep2.virtual_mesh_config().broker;
                    let broker_opt2 = (params.rendezvous && ticket.rendezvous_room.is_some())
                        .then_some(broker2.as_str());
                    let wave2_fut = ep2.connect_ticket_parallel(
                        &ticket,
                        broker_opt2,
                        true,
                        "ApusDesk-GUI",
                        rem,
                    );
                    if let Some(_msg1) = wave1_err {
                        retire_dial_endpoint(&ep, b"wave1_retry");
                        let s = wave2_fut.await.map_err(|e2| format!("{e2:#}"))?;
                        (s, ep2.clone())
                    } else {
                        tokio::pin!(wave2_fut);
                        let mut err1: Option<String> = None;
                        let mut err2: Option<String> = None;
                        loop {
                            tokio::select! {
                                res1 = &mut wave1_fut, if err1.is_none() => match res1 {
                                    Ok(s) => {
                                        retire_dial_endpoint(&ep2, b"wave1_won");
                                        break (s, ep.clone());
                                    }
                                    Err(e) => {
                                        let m = format!("{e:#}");
                                        if is_fatal_non_retryable(&m) {
                                            retire_dial_endpoint(&ep2, b"fatal");
                                            return Err(m);
                                        }
                                        err1 = Some(m);
                                    }
                                },
                                res2 = &mut wave2_fut, if err2.is_none() => match res2 {
                                    Ok(s) => {
                                        retire_dial_endpoint(&ep, b"wave2_won");
                                        break (s, ep2.clone());
                                    }
                                    Err(e) => {
                                        let m = format!("{e:#}");
                                        if is_fatal_non_retryable(&m) {
                                            retire_dial_endpoint(&ep, b"fatal");
                                            return Err(m);
                                        }
                                        err2 = Some(m);
                                    }
                                },
                            }
                            if err1.is_some() && err2.is_some() {
                                return Err(err2
                                    .or(err1)
                                    .unwrap_or_else(|| "ticket dial failed".into()));
                            }
                        }
                    }
                }
            }
        };
        Ok::<_, String>((sess, win_ep))
    })
    .await
    .map_err(|_| "QUIC handshake timed out".to_string())??;
    let orig_route_desc = session.remote_addr().to_string();

    // Share this live QUIC session with local AI MCP tools via LocalIpcHub!
    hub.set_session(Some(session.clone()));

    let mut cached_direct_candidates: Vec<CandidateAddr> = Vec::new();
    let winning = session.winning_candidate();
    if !is_legacy_builtin_relay_ipv4(winning.addr.ip()) && is_immediate_unpunched_candidate(winning)
    {
        cached_direct_candidates.push(winning.clone());
    }
    if let Some(sys) = session.initial_system_info() {
        for v in &sys.virtual_ips {
            if !is_legacy_builtin_relay_ipv4(v.addr.ip())
                && matches!(v.kind, zerotwo_proto::CandidateKind::VirtualOverlay { .. })
                && !cached_direct_candidates.iter().any(|e| e.addr == v.addr)
            {
                cached_direct_candidates.push(v.clone());
            }
        }
    }
    cached_direct_candidates.truncate(6);

    let epoch = state.session_epoch.fetch_add(1, Ordering::AcqRel) + 1;
    let info = ConnectedSessionInfo {
        device_name: session.device_name().to_string(),
        used_zero_rtt: session.used_zero_rtt(),
        remote_addr: session.remote_addr().to_string(),
        path_label: session.winning_candidate().kind.display_label(),
        cert_fingerprint: session.peer_cert_fingerprint().to_string(),
        rtt_ms: session.rtt().as_millis() as u64,
        ipc_hub_path: hub.descriptor_path().display().to_string(),
        system: session.initial_system_info().cloned(),
        cached_direct_candidates,
    };

    // Spawn receive workers immediately so `uni_media_task` accepts Frame 0 as soon as the host
    // starts streaming (which for v0.8.3+ hosts ALREADY started during `Authenticate`!).
    let workers =
        spawn_gui_session_workers(state.inner(), &app, &hub, session.clone(), epoch, true);
    *state.active.lock() = Some(workers);

    // If connected to an older agent that did not honor `Authenticate.initial_stream`, send
    // `ConfigureLiveStream` asynchronously without blocking `connect_session` return to the UI.
    if !session.initial_stream_started() {
        let cfg_sess = session.clone();
        let cfg_req = prefs.configure();
        tokio::spawn(async move {
            let _ = cfg_sess.rpc(cfg_req).await;
        });
    }

    // Spawn cancellation-safe continuous background Direct UDP P2P roaming loop (`conn_id`-fenced):
    // - Attempts immediate upgrade at `t = 0`, then `3s` (catching freshly-completed UPnP/NAT-PMP
    //   router mappings!), `18s`, `45s`, and periodic `90s` re-probes while on a `> 45ms` external
    //   Virtual Overlay (Tailscale DERP / ZeroTier Planet / EasyTier).
    // - Automatically exits the instant the session disconnects OR upgrades to low-RTT `DirectPhysical`!
    let should_bg_upgrade = session.is_external_virtual_overlay();

    if should_bg_upgrade {
        // Upgrade probes are speculative. Start media only after selecting the
        // upgraded path, using the latest monitor and quality settings.
        winning_ep.set_initial_stream_config(None);
        let up_state = state.inner().clone();
        let up_app = app.clone();
        let up_hub = hub.clone();
        let relay_sess = session;
        let relay_conn_id = relay_sess.connection().stable_id();
        let up_ep = winning_ep;
        let tok_owned = session_pairing_token;
        let orig_vip = orig_route_desc;
        let upgrade_handle = tokio::spawn(async move {
            let use_real_stun = up_ep.should_probe_stun_for_upgrade();
            let mut attempt_idx = 0usize;

            loop {
                let wait_dur = p2p_roaming_retry_delay(attempt_idx);
                if !wait_dur.is_zero() {
                    tokio::select! {
                        _ = relay_sess.connection().closed() => return,
                        _ = tokio::time::sleep(wait_dur) => {}
                    }
                }

                if relay_sess.is_closed()
                    || !up_state.is_current_active_connection(epoch, relay_conn_id)
                {
                    return;
                }

                let is_ext_overlay = relay_sess.is_external_virtual_overlay();
                if !is_ext_overlay {
                    return;
                }

                let clean_rtt = if relay_sess.rtt() <= P2P_OVERLAY_ROAMING_RTT_THRESHOLD {
                    relay_sess.rtt()
                } else {
                    relay_sess.sample_clean_rtt().await
                };

                if should_attempt_p2p_roaming_probe(is_ext_overlay, clean_rtt) {
                    if attempt_idx >= 2 {
                        // Refresh STUN & router port-mapping cache on periodic roaming retries
                        // so Wi-Fi <-> hotspot handoffs and WAN IP shifts are detected cleanly.
                        up_ep.punch_socket().invalidate_stun_cache();
                        up_ep.trigger_port_map_refresh();
                    }

                    let local_direct_cands =
                        up_ep.gather_physical_direct_candidates(use_real_stun).await;
                    if relay_sess.is_closed()
                        || !up_state.is_current_active_connection(epoch, relay_conn_id)
                    {
                        return;
                    }

                    if let Some(direct_sess) = up_ep
                        .try_upgrade_virtual_session_to_direct_p2p(
                            &relay_sess,
                            local_direct_cands,
                            &tok_owned,
                            "ApusDesk-GUI",
                        )
                        .await
                    {
                        if !up_state.is_current_active_connection(epoch, relay_conn_id) {
                            direct_sess.close("session_superseded");
                            return;
                        }

                        // 1. Atomically swap receive workers & fence `MediaFrameInbox` to `direct_sess`
                        //    BEFORE starting the live stream on `direct_sess` so Frame 0 (IDR keyframe)
                        //    is never missed!
                        let retired_relay_sess = {
                            let mut active_guard = up_state.active.lock();
                            let still_current = up_state.session_epoch.load(Ordering::Acquire)
                                == epoch
                                && active_guard.as_ref().is_some_and(|w| {
                                    w.session.connection().stable_id() == relay_conn_id
                                });
                            if !still_current {
                                drop(active_guard);
                                direct_sess.close("session_superseded");
                                return;
                            }
                            let retired = active_guard.take().map(|old| {
                                old.datagram_task.abort();
                                old.uni_media_task.abort();
                                old.event_poll_task.abort();
                                old.clipboard_task.abort();
                                old.session
                            });
                            let new_workers = spawn_gui_session_workers(
                                &up_state,
                                &up_app,
                                &up_hub,
                                direct_sess.clone(),
                                epoch,
                                false,
                            );
                            *active_guard = Some(new_workers);
                            retired
                        };
                        up_hub.set_session(Some(direct_sess.clone()));

                        let remote_addr = direct_sess.remote_addr().to_string();
                        let path_label = direct_sess.winning_candidate().kind.display_label();
                        let rtt_ms = direct_sess.rtt().as_millis() as u64;
                        tracing::info!(
                            "Hot-upgraded live GUI session {} -> Direct P2P {} ({}, {}ms) on attempt #{}",
                            orig_vip,
                            remote_addr,
                            path_label,
                            rtt_ms,
                            attempt_idx
                        );
                        let _ = up_app.emit(
                            "zerotwo://route-upgraded",
                            RouteUpgradedPayload {
                                remote_addr,
                                path_label,
                                rtt_ms,
                            },
                        );

                        // 2. Restore 100% full sharp user stream preferences & trigger an immediate
                        //    crisp keyframe on the upgraded Direct UDP path!
                        let prefs = *up_state.live_stream_prefs.lock();
                        let _ = direct_sess.rpc(prefs.configure()).await;
                        let _ = direct_sess.rpc(RpcRequest::RequestKeyFrame).await;

                        // 3. Gracefully stop media on `old_sess` and drain in-flight input/MCP RPCs
                        //    for 350ms (`direct_sess` is already authenticated on the Agent, so
                        //    `release_all_inputs()` is guarded!).
                        if let Some(old_sess) = retired_relay_sess {
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(250),
                                    old_sess.rpc(RpcRequest::ConfigureLiveStream {
                                        enabled: false,
                                        monitor_id: None,
                                        fps: 1,
                                        max_dimension: 480,
                                        quality: 35,
                                        codec: LiveMediaCodec::Jpeg,
                                        prefer_uni_stream: true,
                                        hide_cursor: true,
                                        supports_gop_stream: false,
                                    }),
                                )
                                .await;
                                tokio::time::sleep(Duration::from_millis(350)).await;
                                old_sess.close("upgraded_to_direct_p2p");
                            });
                        }

                        // Upgraded to low-RTT DirectPhysical -> exit background roaming loop!
                        return;
                    }
                }

                attempt_idx = attempt_idx.saturating_add(1);
            }
        });
        *state.p2p_upgrade_task.lock() = Some(upgrade_handle);
    }

    {
        let _guard = state.history_lock.lock();
        let mut entries = load_history_from(&state.history_path);
        upsert_history_list(&mut entries, &params, &info, zerotwo_proto::now_unix_ms());
        let _ = save_history_to(&state.history_path, &entries);
    }

    Ok(info)
}

#[tauri::command]
async fn list_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    Ok(load_history_from(&state.history_path))
}

#[tauri::command]
async fn rename_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
    id: String,
    alias: Option<String>,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let mut entries = load_history_from(&state.history_path);
    if let Some(item) = entries.iter_mut().find(|e| e.id == id) {
        item.alias = alias
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        save_history_to(&state.history_path, &entries)?;
    }
    Ok(entries)
}

#[tauri::command]
async fn toggle_pin_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
    id: String,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let mut entries = load_history_from(&state.history_path);
    if let Some(item) = entries.iter_mut().find(|e| e.id == id) {
        item.pinned = !item.pinned;
        sort_and_trim_history(&mut entries);
        save_history_to(&state.history_path, &entries)?;
    }
    Ok(entries)
}

#[tauri::command]
async fn delete_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
    id: String,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let mut entries = load_history_from(&state.history_path);
    entries.retain(|e| e.id != id);
    save_history_to(&state.history_path, &entries)?;
    Ok(entries)
}

#[tauri::command]
async fn clear_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let entries: Vec<SavedConnectionEntry> = Vec::new();
    save_history_to(&state.history_path, &entries)?;
    Ok(entries)
}

#[tauri::command]
async fn disconnect_session(state: State<'_, Arc<ControllerAppState>>) -> Result<(), String> {
    state.teardown_active();
    if let Some(hub) = state.ipc_hub.lock().as_ref() {
        hub.set_session(None);
    }
    Ok(())
}

#[tauri::command]
fn send_fast_pointer(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: u32,
    logical_x: i32,
    logical_y: i32,
) -> Result<(), String> {
    let session = state.current_session()?;
    let seq = state.pointer_seq.fetch_add(1, Ordering::Relaxed);
    session
        .send_fast_pointer(FastPointerDatagram {
            seq,
            monitor_id,
            logical_x,
            logical_y,
        })
        .map_err(|e| e.to_string())
}

fn check_input_reply(reply: RpcResponse) -> Result<(), String> {
    match reply {
        RpcResponse::MouseOk { .. } | RpcResponse::KeyboardOk => Ok(()),
        RpcResponse::Error { code, .. } if code == "permission_denied" => {
            Err("被控端未授予键鼠控制权限".into())
        }
        RpcResponse::Error { .. } => Err("被控端未能执行键鼠操作".into()),
        _ => Err("被控端返回了异常的键鼠响应".into()),
    }
}

#[tauri::command]
async fn send_mouse_button(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: Option<u32>,
    logical_x: i32,
    logical_y: i32,
    button: String,
    pressed: Option<bool>,
    double: bool,
) -> Result<(), String> {
    let session = state.current_session()?;
    let btn = match button.as_str() {
        "right" => MouseButtonKind::Right,
        "middle" => MouseButtonKind::Middle,
        _ => MouseButtonKind::Left,
    };
    let command = if let Some(is_down) = pressed {
        MouseCommand::ButtonState {
            x: f64::from(logical_x),
            y: f64::from(logical_y),
            button: btn,
            pressed: is_down,
            coord_space: CoordSpace::Logical,
            monitor_id,
        }
    } else {
        MouseCommand::Click {
            x: f64::from(logical_x),
            y: f64::from(logical_y),
            button: btn,
            double,
            coord_space: CoordSpace::Logical,
            monitor_id,
        }
    };
    let reply = session
        .rpc(RpcRequest::MouseAction {
            command,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    check_input_reply(reply)
}

#[tauri::command]
async fn send_mouse_wheel(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: Option<u32>,
    logical_x: i32,
    logical_y: i32,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    let session = state.current_session()?;
    let can_fast_scroll = state.peer_supports_fast_scroll.load(Ordering::Acquire);
    if can_fast_scroll && let (Ok(dx), Ok(dy)) = (i16::try_from(delta_x), i16::try_from(delta_y)) {
        let seq = state.scroll_seq.fetch_add(1, Ordering::Relaxed);
        if session
            .send_fast_scroll(FastScrollDatagram {
                seq,
                monitor_id: monitor_id.unwrap_or(0),
                logical_x,
                logical_y,
                delta_x: dx,
                delta_y: dy,
            })
            .is_ok()
        {
            return Ok(());
        }
    }
    let reply = session
        .rpc(RpcRequest::MouseAction {
            command: MouseCommand::Scroll {
                delta_x,
                delta_y,
                x: Some(f64::from(logical_x)),
                y: Some(f64::from(logical_y)),
                coord_space: CoordSpace::Logical,
                monitor_id,
            },
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    check_input_reply(reply)
}

#[tauri::command]
async fn send_key_event(
    state: State<'_, Arc<ControllerAppState>>,
    key: String,
    pressed: Option<bool>,
) -> Result<(), String> {
    let session = state.current_session()?;
    let command = if let Some(is_down) = pressed {
        KeyboardCommand::KeyState {
            key,
            pressed: is_down,
        }
    } else {
        KeyboardCommand::KeyTap { key }
    };
    let reply = session
        .rpc(RpcRequest::KeyboardAction {
            command,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    check_input_reply(reply)
}

#[tauri::command]
async fn send_remote_hotkey(
    state: State<'_, Arc<ControllerAppState>>,
    keys: Vec<String>,
) -> Result<(), String> {
    if keys.is_empty() {
        return Ok(());
    }
    let session = state.current_session()?;
    let reply = session
        .rpc(RpcRequest::KeyboardAction {
            command: KeyboardCommand::Hotkey { keys },
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    check_input_reply(reply)
}

#[tauri::command]
fn get_clipboard_sync_enabled(state: State<'_, Arc<ControllerAppState>>) -> bool {
    state.clipboard_sync_enabled.load(Ordering::Acquire)
}

#[tauri::command]
fn set_clipboard_sync_enabled(state: State<'_, Arc<ControllerAppState>>, enabled: bool) -> bool {
    state
        .clipboard_sync_enabled
        .store(enabled, Ordering::Release);
    state.persist_app_settings();
    enabled
}

#[tauri::command]
async fn sync_local_clipboard_to_remote(
    state: State<'_, Arc<ControllerAppState>>,
    force: bool,
) -> Result<usize, String> {
    if !force && !state.clipboard_sync_enabled.load(Ordering::Acquire) {
        return Ok(0);
    }
    let session = state.current_session()?;
    let cb_slot = state.local_clipboard.clone();
    let local_text = tokio::task::spawn_blocking(move || read_local_os_clipboard(&cb_slot))
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    if local_text.is_empty() {
        return Ok(0);
    }
    {
        let mut last = state.last_synced_clipboard.lock();
        if !force && *last == local_text {
            return Ok(local_text.chars().count());
        }
        *last = local_text.clone();
    }
    let chars = local_text.chars().count();
    match session
        .rpc(RpcRequest::ClipboardSet {
            text: local_text,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::ClipboardOk => Ok(chars),
        RpcResponse::Error { code, message } => Err(format!("[{code}] {message}")),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

#[tauri::command]
fn get_allow_remote_clipboard_pull(state: State<'_, Arc<ControllerAppState>>) -> bool {
    state.allow_remote_clipboard_pull.load(Ordering::Acquire)
}

#[tauri::command]
fn set_allow_remote_clipboard_pull(
    state: State<'_, Arc<ControllerAppState>>,
    allowed: bool,
) -> bool {
    state
        .allow_remote_clipboard_pull
        .store(allowed, Ordering::Release);
    state.persist_app_settings();
    allowed
}

#[tauri::command]
fn get_controller_mcp_guard_mode(
    state: State<'_, Arc<ControllerAppState>>,
) -> McpControllerGuardMode {
    *state.mcp_guard_mode.lock()
}

#[tauri::command]
fn set_controller_mcp_guard_mode(
    state: State<'_, Arc<ControllerAppState>>,
    mode: McpControllerGuardMode,
) -> McpControllerGuardMode {
    *state.mcp_guard_mode.lock() = mode;
    state.persist_app_settings();
    if let Some(hub) = state.ipc_hub.lock().as_ref() {
        hub.set_guard_mode(mode);
    }
    if mode != McpControllerGuardMode::AskApproval {
        state.pending_mcp_approvals.lock().clear();
    }
    mode
}

#[tauri::command]
fn resolve_mcp_approval(
    state: State<'_, Arc<ControllerAppState>>,
    id: u64,
    decision: McpApprovalDecision,
) -> bool {
    if let Some(tx) = state.pending_mcp_approvals.lock().remove(&id) {
        tx.send(decision).is_ok()
    } else {
        false
    }
}

#[tauri::command]
async fn pull_remote_clipboard_to_local(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
    force: bool,
) -> Result<usize, String> {
    if !force
        && (!state.clipboard_sync_enabled.load(Ordering::Acquire)
            || !state.allow_remote_clipboard_pull.load(Ordering::Acquire))
    {
        return Ok(0);
    }
    let session = state.current_session()?;
    let remote_text = match session
        .rpc(RpcRequest::ClipboardGet)
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::ClipboardText { text } => text,
        RpcResponse::Error { code, message } => return Err(format!("[{code}] {message}")),
        other => return Err(format!("unexpected response: {other:?}")),
    };
    if remote_text.is_empty() {
        return Ok(0);
    }
    let check = sanitize_inbound_remote_clipboard(&remote_text);
    if check.sanitized.is_empty() {
        return Ok(0);
    }
    if check.stripped_chars > 0 || check.trimmed_exec_newline {
        let _ = app.emit(
            "zerotwo://security-alert",
            SecurityAlertPayload {
                message: "🛡️ 已在提取远端剪贴板时自动清除终端转义/尾部自动执行换行符".into(),
            },
        );
    }
    let clean_text = check.sanitized;
    {
        let mut last = state.last_synced_clipboard.lock();
        if !force && *last == clean_text {
            return Ok(clean_text.chars().count());
        }
        *last = clean_text.clone();
    }
    let chars = clean_text.chars().count();
    let cb_slot = state.local_clipboard.clone();
    tokio::task::spawn_blocking(move || write_local_os_clipboard(&cb_slot, &clean_text))
        .await
        .map_err(|e| e.to_string())??;
    Ok(chars)
}

#[tauri::command]
async fn type_local_clipboard_to_remote(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<usize, String> {
    let session = state.current_session()?;
    let cb_slot = state.local_clipboard.clone();
    let local_text = tokio::task::spawn_blocking(move || read_local_os_clipboard(&cb_slot))
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    if local_text.is_empty() {
        return Err("本机剪贴板当前为空".into());
    }
    let chars = local_text.chars().count();
    match session
        .rpc(RpcRequest::KeyboardAction {
            command: KeyboardCommand::TypeText {
                text: local_text,
                prefer_clipboard: false,
            },
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::KeyboardOk => Ok(chars),
        RpcResponse::Error { code, message } => Err(format!("[{code}] {message}")),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

#[tauri::command]
async fn set_kill_switch(
    state: State<'_, Arc<ControllerAppState>>,
    tripped: bool,
    reason: Option<String>,
) -> Result<bool, String> {
    let session = state.current_session()?;
    match session
        .rpc(RpcRequest::SetKillSwitch {
            tripped,
            reason,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::KillSwitchState { tripped, .. } => Ok(tripped),
        RpcResponse::Error { code, message } => Err(format!("[{code}] {message}")),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

#[tauri::command]
async fn release_all_inputs(state: State<'_, Arc<ControllerAppState>>) -> Result<(), String> {
    let Ok(session) = state.current_session() else {
        return Ok(());
    };
    let _ = session
        .rpc(RpcRequest::ReleaseAllInputs {
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn request_keyframe(state: State<'_, Arc<ControllerAppState>>) -> Result<(), String> {
    let Ok(session) = state.current_session() else {
        return Ok(());
    };
    let _ = session
        .rpc(RpcRequest::RequestKeyFrame)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn report_render_stats(
    state: State<'_, Arc<ControllerAppState>>,
    stats: zerotwo_proto::RenderStats,
) {
    if let Ok(session) = state.current_session()
        && let Some(hub) = state.ipc_hub.lock().as_ref()
    {
        hub.record_render(session.connection().stable_id(), stats);
    }
}

#[tauri::command]
async fn update_stream_quality(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: Option<u32>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: Option<LiveMediaCodec>,
    hide_cursor: bool,
) -> Result<(), String> {
    let prefs = LiveStreamPrefs {
        monitor_id,
        fps,
        max_dimension,
        quality,
        codec: codec.unwrap_or(LiveMediaCodec::H264AnnexB),
        hide_cursor,
    };
    let previous = std::mem::replace(&mut *state.live_stream_prefs.lock(), prefs);
    if previous.hide_cursor != hide_cursor {
        let mut inbox = state.media_inbox.lock();
        inbox.latest_cursor_shape = None;
        inbox.cursor_dirty = false;
        inbox.highest_cursor_seq = None;
    }
    let session = state.current_session()?;
    let _ = session
        .rpc(prefs.configure())
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn toggle_fullscreen(window: tauri::WebviewWindow) -> Result<bool, String> {
    let cur = window.is_fullscreen().map_err(|e| e.to_string())?;
    let next = !cur;
    window.set_fullscreen(next).map_err(|e| e.to_string())?;
    Ok(next)
}

const REMOTE_WIN_MIN_INNER_W: f64 = 520.0;
const REMOTE_WIN_MIN_INNER_H: f64 = 390.0;

pub(crate) fn compute_aspect_fitted_inner_size(
    remote_w: f64,
    remote_h: f64,
    scale: f64,
    max_avail_w: f64,
    max_avail_h: f64,
    min_w: f64,
    min_h: f64,
) -> (f64, f64) {
    let rw = remote_w.max(1.0);
    let rh = remote_h.max(1.0);
    let s = scale.clamp(0.25, 2.0);
    let mut w = rw * s;
    let mut h = rh * s;

    let max_w = max_avail_w.max(min_w);
    let max_h = max_avail_h.max(min_h);

    if w > max_w || h > max_h {
        let down = (max_w / w).min(max_h / h);
        w *= down;
        h *= down;
    }

    if w < min_w || h < min_h {
        let needed_up = (min_w / w).max(min_h / h);
        let allowed_up = (max_w / w).min(max_h / h);
        let up = needed_up.min(allowed_up).max(1.0);
        w *= up;
        h *= up;
    }

    (w.round().max(1.0), h.round().max(1.0))
}

#[tauri::command]
async fn fit_window_to_remote(
    window: tauri::WebviewWindow,
    remote_width: u32,
    remote_height: u32,
    scale: Option<f64>,
    center: Option<bool>,
) -> Result<(u32, u32), String> {
    if remote_width == 0 || remote_height == 0 {
        return Err("无效的远端显示器分辨率".into());
    }
    if window.is_fullscreen().unwrap_or(false) {
        let _ = window.set_fullscreen(false);
    }
    if window.is_maximized().unwrap_or(false) {
        let _ = window.unmaximize();
    }

    let sf = window.scale_factor().unwrap_or(1.0).max(0.5);
    let (chrome_w, chrome_h) = match (window.outer_size(), window.inner_size()) {
        (Ok(outer), Ok(inner)) => (
            (outer.width.saturating_sub(inner.width) as f64 / sf).clamp(0.0, 80.0),
            (outer.height.saturating_sub(inner.height) as f64 / sf).clamp(0.0, 120.0),
        ),
        _ => (0.0, 32.0),
    };

    let (mon_w, mon_h) = match window.current_monitor() {
        Ok(Some(mon)) => {
            let m_sf = mon.scale_factor().max(0.5);
            let sz = mon.size();
            (sz.width as f64 / m_sf, sz.height as f64 / m_sf)
        }
        _ => (1440.0, 900.0),
    };

    let max_avail_w = (mon_w * 0.90 - chrome_w).max(REMOTE_WIN_MIN_INNER_W);
    let max_avail_h = (mon_h * 0.86 - chrome_h).max(REMOTE_WIN_MIN_INNER_H);

    let (target_w, target_h) = compute_aspect_fitted_inner_size(
        remote_width as f64,
        remote_height as f64,
        scale.unwrap_or(1.0),
        max_avail_w,
        max_avail_h,
        REMOTE_WIN_MIN_INNER_W,
        REMOTE_WIN_MIN_INNER_H,
    );

    window
        .set_size(tauri::Size::Logical(tauri::LogicalSize::new(
            target_w, target_h,
        )))
        .map_err(|e| e.to_string())?;

    if center.unwrap_or(false) {
        let _ = window.center();
    }

    Ok((target_w as u32, target_h as u32))
}

fn apply_window_layout(window: &tauri::WebviewWindow, layout: WindowLayout, start_minimized: bool) {
    if window.is_maximized().unwrap_or(false) {
        let _ = window.unmaximize();
    }
    if let Some((saved_w, saved_h)) = layout.size {
        let (avail_w, avail_h) = window
            .current_monitor()
            .ok()
            .flatten()
            .or_else(|| window.primary_monitor().ok().flatten())
            .map(|m| {
                let sf = m.scale_factor().max(0.5);
                let sz = m.size();
                (
                    (sz.width as f64 / sf - 24.0).max(MIN_SAVED_WINDOW_W as f64),
                    (sz.height as f64 / sf - 56.0).max(MIN_SAVED_WINDOW_H as f64),
                )
            })
            .unwrap_or((MAX_SAVED_WINDOW_W as f64, MAX_SAVED_WINDOW_H as f64));
        let (target_w, target_h) = clamp_restored_window_size(saved_w, saved_h, avail_w, avail_h);
        let _ = window.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
            target_w, target_h,
        )));
    }
    if !start_minimized && layout.maximized {
        let _ = window.maximize();
    }
}

#[tauri::command]
fn get_close_to_taskbar(state: State<'_, Arc<ControllerAppState>>) -> bool {
    state.close_to_taskbar.load(Ordering::Acquire)
}

#[tauri::command]
fn set_close_to_taskbar(state: State<'_, Arc<ControllerAppState>>, enabled: bool) -> bool {
    state.close_to_taskbar.store(enabled, Ordering::Release);
    state.persist_app_settings();
    enabled
}

fn initiate_graceful_app_exit(app: AppHandle, state: Arc<ControllerAppState>) {
    state.explicit_quit.store(true, Ordering::Release);
    if state.shutting_down.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    tauri::async_runtime::spawn(async move {
        state.shutdown_all_async().await;
        app.exit(0);
    });
}

#[tauri::command]
async fn prewarm_ticket_signaling(
    state: State<'_, Arc<ControllerAppState>>,
    ticket: String,
) -> Result<(), String> {
    state.note_user_activity();
    state.inner().spawn_client_endpoint_prewarmer();
    let trimmed = ticket.trim();
    let Ok(parsed) = ConnectionTicket::decode(trimmed) else {
        return Ok(());
    };
    let Some(room) = parsed.rendezvous_room.as_deref() else {
        return Ok(());
    };
    if parsed.x25519_pubkey.is_none() {
        return Ok(());
    }
    let local_mesh = state.current_virtual_mesh_config();
    let Some(broker) = resolve_effective_ticket_broker(&parsed, Some(&local_mesh.broker)) else {
        return Ok(());
    };
    let ns_id = resolve_effective_ticket_namespace(&parsed, &local_mesh);
    if let Ok(identity) = state.get_or_init_client_identity() {
        prewarm_signaling_room(&broker, &identity, room, ns_id.as_deref());
    }
    Ok(())
}

#[tauri::command]
fn quit_application(app: AppHandle, state: State<'_, Arc<ControllerAppState>>) {
    initiate_graceful_app_exit(app, state.inner().clone());
}

#[tauri::command]
async fn set_remote_session_mode(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, Arc<ControllerAppState>>,
    in_session: bool,
    auto_fit: bool,
) -> Result<(), String> {
    if !in_session && window.is_fullscreen().unwrap_or(false) {
        let _ = window.set_fullscreen(false);
        // macOS leaves native full screen asynchronously.
        for _ in 0..40 {
            if !window.is_fullscreen().unwrap_or(false) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    // Capture the outgoing layout even if it never received a resize event.
    // Keep the profile tied to the visible view, not the QUIC connection:
    // reconnects and transport upgrades stay in the remote view.
    if !window.is_fullscreen().unwrap_or(false)
        && !window.is_minimized().unwrap_or(false)
        && let Ok(inner) = window.inner_size()
    {
        let sf = window.scale_factor().unwrap_or(1.0).max(0.5);
        let maximized = window.is_maximized().unwrap_or(false);
        state.window_profiles.lock().record(
            (inner.width as f64 / sf).round() as u32,
            (inner.height as f64 / sf).round() as u32,
            maximized,
        );
    }
    let target = {
        let mut profiles = state.window_profiles.lock();
        let outgoing = if profiles.in_session {
            profiles.remote
        } else {
            profiles.launcher
        };
        profiles
            .switch(in_session)
            .filter(|layout| *layout != outgoing)
    };
    if let Some(layout) = target
        && !(in_session && auto_fit)
    {
        apply_window_layout(&window, layout, false);
    }
    state.persist_app_settings();
    #[cfg(target_os = "macos")]
    {
        use tauri::menu::Submenu;
        let menu = if in_session {
            let app_submenu = Submenu::with_items(
                &app,
                "ApusDesk",
                true,
                &[
                    &PredefinedMenuItem::hide(&app, Some("隐藏 ApusDesk"))
                        .map_err(|e| e.to_string())?,
                    &PredefinedMenuItem::separator(&app).map_err(|e| e.to_string())?,
                    &PredefinedMenuItem::quit(&app, Some("退出 ApusDesk"))
                        .map_err(|e| e.to_string())?,
                ],
            )
            .map_err(|e| e.to_string())?;
            Menu::with_items(&app, &[&app_submenu]).map_err(|e| e.to_string())?
        } else {
            Menu::default(&app).map_err(|e| e.to_string())?
        };
        app.set_menu(menu).map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, in_session);
    }
    Ok(())
}

fn restore_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

fn setup_system_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "打开 ApusDesk 主界面", true, None::<&str>)?;
    let update_item = MenuItem::with_id(app, "check_update", "检查版本热更新", true, None::<&str>)?;
    let min_item = MenuItem::with_id(app, "minimize", "最小化到任务栏", true, None::<&str>)?;
    let hide_item = MenuItem::with_id(app, "hide_tray", "隐藏到系统托盘", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "彻底退出 ApusDesk", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &update_item,
            &min_item,
            &hide_item,
            &sep,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("ApusDesk — 远程桌面控制运行中")
        .on_menu_event(|app_handle, event| match event.id.as_ref() {
            "show" => restore_main_window(app_handle),
            "check_update" => {
                restore_main_window(app_handle);
                let _ = app_handle.emit("apusdesk://open-update-panel", true);
            }
            "minimize" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.minimize();
                }
            }
            "hide_tray" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.hide();
                }
            }
            "quit" => {
                let st = app_handle
                    .state::<Arc<ControllerAppState>>()
                    .inner()
                    .clone();
                initiate_graceful_app_exit(app_handle.clone(), st);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                restore_main_window(tray.app_handle());
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    let _ = builder.build(app)?;
    Ok(())
}

fn main() {
    if std::env::args().any(|a| a == INTERNAL_OVERLAY_HELPER_FLAG) {
        std::process::exit(run_native_overlay_helper_from_stdin());
    }
    #[cfg(windows)]
    if let Some(spec_arg) = std::env::args().skip(1).find_map(|a| {
        if a == zerotwo_update::APPLY_ELEVATED_UPDATE_FLAG {
            Some(None)
        } else {
            a.strip_prefix(zerotwo_update::APPLY_ELEVATED_UPDATE_PREFIX)
                .map(|p| Some(PathBuf::from(p)))
        }
    }) {
        if let Err(e) = zerotwo_update::run_elevated_windows_update_helper(
            env!("CARGO_PKG_VERSION"),
            spec_arg.as_deref(),
        ) {
            eprintln!("ApusDesk elevated hot-update error: {e:#}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    init_platform_dpi_awareness();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(pid) = raw_args.iter().find_map(|a| {
        a.strip_prefix(WAIT_FOR_APUSDESK_PREFIX)?
            .parse::<u32>()
            .ok()
    }) && wait_for_previous_instance(pid).is_err()
    {
        return;
    }
    let is_mcp_mode = raw_args.iter().any(|a| a == "mcp" || a == "--mcp-stdio");

    // Always emit logs to stderr so integrated `ZeroTwo mcp` keeps stdout 100% pure JSON-RPC!
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(if is_mcp_mode { "warn" } else { "info" })),
        )
        .with_writer(std::io::stderr)
        .init();

    // Integrated AI MCP stdio server mode (`ZeroTwo mcp` / `ZeroTwo --direct ... --token ... mcp`)
    if is_mcp_mode {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed building Tokio runtime");
        if let Err(e) = rt.block_on(run_integrated_mcp_server(&raw_args)) {
            eprintln!("ApusDesk MCP error: {e:#}");
            std::process::exit(1);
        }
        return;
    }

    cleanup_stale_update_files();

    // On Windows, login auto-start (`--minimized`, or legacy `--background`) launches the GUI
    // minimized to the taskbar/tray rather than invisible headless mode. Pure headless mode runs
    // on non-Windows `--background` or explicit `--headless` / `daemon`.
    let start_minimized = raw_args.iter().any(|a| {
        a == "--minimized"
            || a == "--autostart"
            || (cfg!(target_os = "windows") && a == "--background")
    });
    let run_headless_daemon = raw_args.iter().any(|a| {
        a == "--headless" || a == "daemon" || (!cfg!(target_os = "windows") && a == "--background")
    });

    if run_headless_daemon {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed building Tokio runtime");
        rt.block_on(async {
            if let Ok((_st, handle)) =
                HostedAgentHandle::start_or_attach(HostedAgentOptions::default()).await
            {
                wait_for_termination_signal().await;
                if let Some(h) = handle {
                    h.shutdown().await;
                }
            }
        });
        return;
    }

    let shared_state = Arc::new(ControllerAppState::new());
    let mut context = tauri::generate_context!();
    if let Some(main) = context
        .config_mut()
        .app
        .windows
        .iter_mut()
        .find(|w| w.label == "main")
    {
        main.theme = *shared_state.theme.lock();
        main.background_color = main.theme.map(theme_background);
    }

    let app = tauri::Builder::default()
        .manage(shared_state)
        .invoke_handler(tauri::generate_handler![
            get_app_version,
            get_update_settings,
            set_update_settings,
            check_app_update,
            install_app_update,
            get_app_theme,
            set_app_theme,
            get_hosted_agent_info,
            set_hosted_agent_enabled,
            set_hosted_agent_permission,
            set_hosted_credential_mode,
            regenerate_hosted_agent_token,
            refresh_hosted_agent_ticket,
            set_agent_autostart,
            get_windows_host_access,
            restart_as_admin,
            get_virtual_mesh_settings,
            set_virtual_mesh_settings,
            test_virtual_mesh_broker,
            probe_local_network,
            discover_lan_devices,
            connect_session,
            disconnect_session,
            pull_media_frames,
            send_fast_pointer,
            send_mouse_button,
            send_mouse_wheel,
            send_key_event,
            send_remote_hotkey,
            file_drop::set_file_drop_mode,
            file_drop::prepare_file_drag,
            file_drop::start_file_drag,
            file_drop::clear_file_drag,
            get_clipboard_sync_enabled,
            set_clipboard_sync_enabled,
            get_allow_remote_clipboard_pull,
            set_allow_remote_clipboard_pull,
            get_controller_mcp_guard_mode,
            set_controller_mcp_guard_mode,
            resolve_mcp_approval,
            sync_local_clipboard_to_remote,
            pull_remote_clipboard_to_local,
            type_local_clipboard_to_remote,
            release_all_inputs,
            request_keyframe,
            set_kill_switch,
            update_stream_quality,
            report_render_stats,
            toggle_fullscreen,
            fit_window_to_remote,
            list_connection_history,
            rename_connection_history,
            toggle_pin_connection_history,
            delete_connection_history,
            clear_connection_history,
            get_close_to_taskbar,
            set_close_to_taskbar,
            quit_application,
            prewarm_ticket_signaling,
            set_remote_session_mode,
        ])
        .on_webview_event(|webview, event| {
            if let tauri::WebviewEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) = event {
                file_drop::on_drop(webview.app_handle(), paths);
            }
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                file_drop::on_drop(window.app_handle(), paths);
            }
            tauri::WindowEvent::Focused(true) => {
                if window.label() == "main" {
                    let st = window.state::<Arc<ControllerAppState>>().inner().clone();
                    st.note_user_activity();
                    let broker = st.current_virtual_mesh_config().broker;
                    tauri::async_runtime::spawn(async move {
                        prewarm_signal_tls(Some(&broker));
                    });
                    if st.active.lock().is_none() {
                        st.spawn_client_endpoint_prewarmer();
                    }
                }
            }
            tauri::WindowEvent::ThemeChanged(theme) => {
                if let Some(win) = window.get_webview_window("main") {
                    let _ = win.set_background_color(Some(theme_background(*theme)));
                }
            }
            tauri::WindowEvent::Resized(phys_size) => {
                if window.label() != "main" || phys_size.width == 0 || phys_size.height == 0 {
                    return;
                }
                if window.is_minimized().unwrap_or(false) || window.is_fullscreen().unwrap_or(false)
                {
                    return;
                }
                let st = window.state::<Arc<ControllerAppState>>().inner().clone();
                let is_max = window.is_maximized().unwrap_or(false);
                let sf = window.scale_factor().unwrap_or(1.0).max(0.5);
                let lw = (phys_size.width as f64 / sf).round() as u32;
                let lh = (phys_size.height as f64 / sf).round() as u32;
                st.record_window_resize_debounced(lw, lh, is_max);
            }
            tauri::WindowEvent::CloseRequested { api, .. } => {
                let st = window.state::<Arc<ControllerAppState>>().inner().clone();
                if st.window_restore_complete.load(Ordering::Acquire) {
                    st.persist_app_settings();
                }
                if st.close_to_taskbar.load(Ordering::Acquire)
                    && !st.explicit_quit.load(Ordering::Acquire)
                {
                    api.prevent_close();
                    let _ = window.minimize();
                } else if !st.shutting_down.load(Ordering::Acquire) {
                    api.prevent_close();
                    initiate_graceful_app_exit(window.app_handle().clone(), st);
                }
            }
            _ => {}
        })
        .setup(move |app| {
            let _ = setup_system_tray(app);
            let st = app.state::<Arc<ControllerAppState>>().inner().clone();
            if let Some(win) = app.get_webview_window("main") {
                let launcher = st.window_profiles.lock().launcher;
                apply_window_layout(&win, launcher, start_minimized);
                if start_minimized {
                    let _ = win.minimize();
                }
            }
            let st_ready = st.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                st_ready
                    .window_restore_complete
                    .store(true, Ordering::Release);
            });

            *st.app_handle.lock() = Some(app.handle().clone());
            st.spawn_client_endpoint_prewarmer();
            tauri::async_runtime::spawn(async move {
                prewarm_signal_tls(Some(&st.current_virtual_mesh_config().broker));
                let _ = st.ensure_ipc_hub().await;
                let _ = st.ensure_hosted_agent().await;
            });

            // Ensure SIGINT / SIGTERM broadcasts QUIC_CLOSE_CODE_HOST_SHUTDOWN and removes `hub.json`
            // before the OS tears down the process.
            let st_sig = app.state::<Arc<ControllerAppState>>().inner().clone();
            let handle_sig = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                wait_for_termination_signal().await;
                st_sig.explicit_quit.store(true, Ordering::Release);
                if !st_sig.shutting_down.swap(true, Ordering::AcqRel) {
                    st_sig.shutdown_all_async().await;
                }
                handle_sig.exit(0);
            });
            Ok(())
        })
        .build(context)
        .expect("error while building ApusDesk Tauri GUI");

    app.run(|app_handle, event| match event {
        tauri::RunEvent::ExitRequested { api, .. } => {
            let st = app_handle
                .state::<Arc<ControllerAppState>>()
                .inner()
                .clone();
            if !st.shutting_down.load(Ordering::Acquire) {
                api.prevent_exit();
                initiate_graceful_app_exit(app_handle.clone(), st);
            }
        }
        tauri::RunEvent::Exit => {
            let st = app_handle.state::<Arc<ControllerAppState>>();
            st.shutdown_all();
        }
        _ => {}
    });
}

async fn run_integrated_mcp_server(args: &[String]) -> anyhow::Result<()> {
    let mut direct: Option<SocketAddr> = None;
    let mut token: Option<String> = None;
    let mut fingerprint: Option<String> = None;
    let mut ticket_raw: Option<String> = None;
    let mut ipc_hub: Option<PathBuf> = None;
    let mut no_rendezvous = false;
    let persisted_mesh = load_persisted_mesh_settings();
    let mut signal_endpoint = persisted_mesh.effective_broker();
    let mut mesh_key = persisted_mesh.mesh_key;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--direct" if i + 1 < args.len() => {
                direct = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--token" | "-t" if i + 1 < args.len() => {
                token = Some(args[i + 1].clone());
                i += 2;
            }
            "--fingerprint" if i + 1 < args.len() => {
                fingerprint = Some(args[i + 1].clone());
                i += 2;
            }
            "--ticket" if i + 1 < args.len() => {
                ticket_raw = Some(args[i + 1].clone());
                i += 2;
            }
            "--ipc-hub" if i + 1 < args.len() => {
                ipc_hub = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--signal-endpoint" if i + 1 < args.len() => {
                signal_endpoint = args[i + 1].clone();
                i += 2;
            }
            "--mesh-key" if i + 1 < args.len() => {
                mesh_key = args[i + 1].clone();
                i += 2;
            }
            "--no-rendezvous" => {
                no_rendezvous = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let mesh_cfg = VirtualMeshConfig::new(&signal_endpoint, &mesh_key);

    let backend: Arc<dyn RemoteBackend> = if let Some(hub_path) = ipc_hub {
        Arc::new(LocalIpcBackend::dynamic(hub_path))
    } else if let Some(addr) = direct {
        let tok = token.ok_or_else(|| anyhow::anyhow!("--direct requires --token <TOKEN>"))?;
        let ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate()?)?;
        ep.set_virtual_mesh_config(mesh_cfg);
        let session = ep
            .connect_direct(
                addr,
                &tok,
                fingerprint,
                "ApusDesk-MCP",
                Duration::from_secs(10),
            )
            .await?;
        Arc::new(DirectQuicBackend::new(session))
    } else if let Some(raw) = ticket_raw {
        let ticket = ConnectionTicket::decode(&raw)?;
        let ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate()?)?;
        ep.set_virtual_mesh_config(mesh_cfg);
        let broker_opt = (!no_rendezvous && ticket.rendezvous_room.is_some())
            .then_some(signal_endpoint.as_str());
        let initial_sess = ep
            .connect_ticket_parallel(
                &ticket,
                broker_opt,
                true,
                "ApusDesk-MCP",
                Duration::from_secs(12),
            )
            .await?;
        let session = ep
            .maybe_upgrade_session_to_direct_p2p(
                initial_sess,
                &ticket.pairing_token,
                "ApusDesk-MCP",
            )
            .await;
        Arc::new(DirectQuicBackend::new(session))
    } else {
        Arc::new(LocalIpcBackend::dynamic(default_hub_descriptor_path()))
    };

    serve_mcp_stdio(backend).await
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parked_pull_skips_wakeup_and_cannot_steal_the_next_connections_frame() {
        let inbox = Mutex::new(MediaFrameInbox::default());
        inbox.lock().reset_for_connection(1);
        let cursor = || UniMediaFrame::cursor_only(1, RemoteCursorShape::ResizeEW);
        let (bytes, ()) = tokio::join!(
            biased;
            MediaFrameInbox::pull(&inbox),
            async {
                assert_eq!(inbox.lock().push_for_conn(Some(1), cursor(), 12), (false, false));
            }
        );
        assert_eq!(bytes[11], RemoteCursorShape::ResizeEW.to_wire_byte());

        let (stale, ()) = tokio::join!(
            biased;
            MediaFrameInbox::pull(&inbox),
            async {
                let mut queue = inbox.lock();
                queue.reset_for_connection(2);
                assert_eq!(queue.push_for_conn(Some(2), cursor(), 9), (true, false));
            }
        );
        assert!(stale.is_empty());
        let bytes = MediaFrameInbox::pull(&inbox).await;
        assert_eq!(u32::from_be_bytes(bytes[4..8].try_into().unwrap()), 9);
        assert!(MediaFrameInbox::pull(&inbox).await.is_empty());
        let next = UniMediaFrame::cursor_only(2, RemoteCursorShape::Default);
        let (wake, _) = inbox.lock().push_for_conn(Some(2), next, 9);
        assert!(wake);
        let _ = MediaFrameInbox::pull(&inbox).await;

        // Dual-concurrent pipelined `pull_media_frames` readers park together without returning
        // empty prematurely, receiving consecutive frames back-to-back with zero wakeup gap.
        let (b1, b2, ()) = tokio::join!(
            biased;
            MediaFrameInbox::pull(&inbox),
            MediaFrameInbox::pull(&inbox),
            async {
                assert_eq!(
                    inbox.lock().push_for_conn(
                        Some(2),
                        UniMediaFrame::cursor_only(3, RemoteCursorShape::Pointer),
                        11
                    ),
                    (false, false)
                );
                tokio::task::yield_now().await;
                assert_eq!(
                    inbox.lock().push_for_conn(
                        Some(2),
                        UniMediaFrame::cursor_only(4, RemoteCursorShape::Text),
                        11
                    ),
                    (false, false)
                );
            }
        );
        assert_eq!(b1[11], RemoteCursorShape::Pointer.to_wire_byte());
        assert_eq!(b2[11], RemoteCursorShape::Text.to_wire_byte());
    }

    #[tokio::test]
    async fn controller_app_state_exit_cleanup_removes_hub_json_and_stops_listener() {
        let unique_id = format!("{}-{}", std::process::id(), zerotwo_proto::now_unix_ms());
        let hub_path = std::env::temp_dir().join(format!("zerotwo-gui-exit-test-{unique_id}.json"));
        let state = ControllerAppState::with_hub_path(hub_path.clone());

        let hub = state.ensure_ipc_hub().await.expect("start IPC hub");
        let bound_addr = hub.descriptor().addr;
        assert!(
            hub_path.exists(),
            "hub.json must exist while GUI is running"
        );
        drop(hub);

        // Simulate `tauri::RunEvent::Exit` invoking `state.shutdown_all()`
        state.shutdown_all();
        assert!(
            !hub_path.exists(),
            "shutdown_all() on GUI exit must delete stale hub.json"
        );

        // Yield briefly so aborted listener task drops its TCP socket
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            tokio::net::TcpStream::connect(bound_addr).await.is_err(),
            "local IPC listener port must be closed after GUI exit cleanup"
        );
    }

    #[test]
    fn connection_history_deduplicates_preserves_alias_pins_and_persists() {
        let unique_id = format!("{}-{}", std::process::id(), zerotwo_proto::now_unix_ms());
        let hist_path = std::env::temp_dir().join(format!("apusdesk-hist-test-{unique_id}.json"));

        let mut list = Vec::new();
        let params_win = ConnectParams {
            mode: "direct".into(),
            ticket: None,
            direct_addr: Some("100.88.88.12:19020".into()),
            token: Some("secret1234567890".into()),
            fingerprint: None,
            rendezvous: true,
            signal_endpoint: None,
            fps: 60,
            max_dimension: 1280,
            quality: 72,
            codec: None,
            hide_cursor: false,
            remember_secret: true,
            timeout_ms: None,
        };
        let info_win = ConnectedSessionInfo {
            device_name: "CMCC-CLOUD-WIN".into(),
            used_zero_rtt: false,
            remote_addr: "100.88.88.12:19020".into(),
            path_label: "Virtual Overlay (Tailscale)".into(),
            cert_fingerprint: "aa11bb22".into(),
            rtt_ms: 42,
            ipc_hub_path: "/tmp/hub.json".into(),
            system: None,
            cached_direct_candidates: Vec::new(),
        };

        upsert_history_list(&mut list, &params_win, &info_win, 1_000);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].token.as_deref(), Some("secret1234567890"));

        // Set user alias and pin it
        list[0].alias = Some("移动云电脑".into());
        list[0].pinned = true;

        // Add a newer unpinned machine
        let params_mac = ConnectParams {
            mode: "direct".into(),
            ticket: None,
            direct_addr: Some("10.0.0.88:19020".into()),
            token: Some("dontsave".into()),
            fingerprint: None,
            rendezvous: true,
            signal_endpoint: None,
            fps: 60,
            max_dimension: 1280,
            quality: 72,
            codec: None,
            hide_cursor: false,
            remember_secret: false,
            timeout_ms: None,
        };
        let info_mac = ConnectedSessionInfo {
            device_name: "Mac-Studio".into(),
            used_zero_rtt: false,
            remote_addr: "10.0.0.88:19020".into(),
            path_label: "LAN Direct".into(),
            cert_fingerprint: "cc33dd44".into(),
            rtt_ms: 2,
            ipc_hub_path: "/tmp/hub.json".into(),
            system: None,
            cached_direct_candidates: Vec::new(),
        };
        upsert_history_list(&mut list, &params_mac, &info_mac, 2_000);
        assert_eq!(list.len(), 2);
        // Pinned entry stays at index 0 even though Mac-Studio has newer `last_connected_ms`!
        assert_eq!(list[0].alias.as_deref(), Some("移动云电脑"));
        // Unpinned entry with `remember_secret = false` must NOT persist token
        assert!(list[1].token.is_none());

        // Reconnect to CMCC-CLOUD-WIN with mixed cached candidates: must deduplicate in-place,
        // preserve alias + pinned, retain safe immediate candidates (VirtualOverlay/UPnP/LAN/IPv6),
        // and STRICTLY strip raw unmapped `StunReflexive` candidates to prevent conntrack poisoning!
        let mut info_win_cached = info_win;
        info_win_cached.cached_direct_candidates = vec![
            CandidateAddr {
                addr: "100.88.88.12:19020".parse().unwrap(),
                kind: zerotwo_proto::CandidateKind::VirtualOverlay {
                    provider: zerotwo_proto::OverlayProvider::Tailscale,
                },
                interface_name: Some("utun4".into()),
            },
            CandidateAddr {
                addr: "203.0.113.55:41234".parse().unwrap(),
                kind: zerotwo_proto::CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: None,
            },
            CandidateAddr {
                addr: "203.0.113.55:19020".parse().unwrap(),
                kind: zerotwo_proto::CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: Some("upnp-igd2".into()),
            },
        ];
        upsert_history_list(&mut list, &params_win, &info_win_cached, 3_000);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].alias.as_deref(), Some("移动云电脑"));
        assert!(list[0].pinned);
        assert_eq!(list[0].last_connected_ms, 3_000);
        assert_eq!(list[0].cached_direct_candidates.len(), 2);
        assert!(
            list[0]
                .cached_direct_candidates
                .iter()
                .all(is_immediate_unpunched_candidate),
            "raw unmapped StunReflexive must never be persisted in cached_direct_candidates"
        );
        let mut ticket = ConnectionTicket::from_direct_addr(
            "203.0.113.55:19020".parse().unwrap(),
            zerotwo_proto::CandidateKind::StunReflexive {
                symmetric_nat_hint: false,
            },
            "test",
            None,
        );
        merge_history_candidates(&mut ticket, &list, 4_000);
        assert_eq!(ticket.candidates.len(), 1, "unverified peer");
        ticket.cert_fingerprint = Some("different".into());
        merge_history_candidates(&mut ticket, &list, 4_000);
        assert_eq!(ticket.candidates.len(), 1, "different peer");
        ticket.cert_fingerprint = Some("AA11BB22".into());
        merge_history_candidates(&mut ticket, &list, 4_000);
        assert_eq!(ticket.candidates.len(), 2);
        assert_eq!(
            ticket.candidates[0].addr,
            "100.88.88.12:19020".parse().unwrap()
        );
        assert!(!is_immediate_unpunched_candidate(&ticket.candidates[1]));

        save_history_to(&hist_path, &list).expect("persist history JSON");
        let reloaded = load_history_from(&hist_path);
        assert_eq!(reloaded, list);
        let _ = fs::remove_file(&hist_path);
    }

    #[test]
    fn compute_aspect_fitted_inner_size_preserves_ratio_and_bounds() {
        // 1. 4:3 remote (1024x768) at 100% on a 1440x900 laptop (max avail ~1290x740):
        // Height clamps to 740, width scales proportionally to 987 (987 / 740 ≈ 1.3338 = 4:3)
        let (w1, h1) =
            compute_aspect_fitted_inner_size(1024.0, 768.0, 1.0, 1290.0, 740.0, 520.0, 390.0);
        assert_eq!(h1, 740.0);
        assert_eq!(w1, 987.0);
        assert!(((w1 / h1) - (4.0 / 3.0)).abs() < 0.005);

        // 2. 4:3 remote (1024x768) at 100% on a 1920x1080 desktop (max avail ~1720x890):
        // Fits natively at exact 1:1 1024x768!
        let (w2, h2) =
            compute_aspect_fitted_inner_size(1024.0, 768.0, 1.0, 1720.0, 890.0, 520.0, 390.0);
        assert_eq!((w2, h2), (1024.0, 768.0));

        // 3. 4:3 remote (1024x768) at 50% mini preset (512x384 < min 520x390):
        // Scales up proportionally to exact 520x390 (still 4:3!) without breaking ratio
        let (w3, h3) =
            compute_aspect_fitted_inner_size(1024.0, 768.0, 0.5, 1290.0, 740.0, 520.0, 390.0);
        assert_eq!((w3, h3), (520.0, 390.0));
        assert!(((w3 / h3) - (4.0 / 3.0)).abs() < 0.001);

        // 4. 16:9 remote (1920x1080) at 75% compact preset (1440x810) clamped to 1280x740:
        let (w4, h4) =
            compute_aspect_fitted_inner_size(1920.0, 1080.0, 0.75, 1280.0, 740.0, 520.0, 390.0);
        assert_eq!((w4, h4), (1280.0, 720.0));
        assert!(((w4 / h4) - (16.0 / 9.0)).abs() < 0.001);
    }

    #[test]
    fn clipboard_reconciliation_syncs_bidirectionally_without_echo_loops() {
        let mut last = String::new();

        // 1. Initial connect with local clipboard non-empty -> pushes local clipboard to remote
        assert_eq!(
            reconcile_clipboard_pair(&mut last, Some("mac-secret-123"), Some("old-win-clip")),
            ClipboardSyncAction::PushLocalToRemote("mac-secret-123".into())
        );
        assert_eq!(last, "mac-secret-123");

        // 2. Subsequent poll after remote receives "mac-secret-123" -> NoChange (no echo loop!)
        assert_eq!(
            reconcile_clipboard_pair(&mut last, Some("mac-secret-123"), Some("mac-secret-123")),
            ClipboardSyncAction::NoChange
        );

        // 3. User copies new text on remote Windows host -> pulls to local Mac clipboard!
        assert_eq!(
            reconcile_clipboard_pair(
                &mut last,
                Some("mac-secret-123"),
                Some("来自云电脑的复制内容")
            ),
            ClipboardSyncAction::PullRemoteToLocal("来自云电脑的复制内容".into())
        );
        assert_eq!(last, "来自云电脑的复制内容");

        // 4. Subsequent poll once both clipboards match -> NoChange
        assert_eq!(
            reconcile_clipboard_pair(
                &mut last,
                Some("来自云电脑的复制内容"),
                Some("来自云电脑的复制内容")
            ),
            ClipboardSyncAction::NoChange
        );
    }

    #[test]
    fn media_inbox_binary_ztfb_coalescing_occlusion_culling_and_pli_guard() {
        let mut inbox = MediaFrameInbox::default();
        assert!(inbox.drain_packed_binary().is_empty());

        // 1. Push Frame 10 (dirty rect at 32,32 64x64) -> edge-triggered wakeup fires once!
        let (wake1, pli1) = inbox.push(
            UniMediaFrame {
                frame_id: 10,
                codec: LiveMediaCodec::Jpeg,
                keyframe: false,
                stationary_sharpen: false,
                width: 1920,
                height: 1080,
                rects: vec![MediaRect {
                    x: 32,
                    y: 32,
                    w: 64,
                    h: 64,
                    data: vec![0xAA; 16].into(),
                }],
                cursor_shape: None,
            },
            18,
        );
        assert!(wake1);
        assert!(!pli1);

        // 2. Push Frame 11 covering (0,0 128x128) + disjoint (800,600 32x32) BEFORE JS drains:
        //    - `should_wake` MUST be false (already armed — zero duplicate IPC wakeups!)
        //    - Frame 10's (32,32 64x64) MUST be 100% occlusion-culled in Rust!
        let (wake2, _) = inbox.push(
            UniMediaFrame {
                frame_id: 11,
                codec: LiveMediaCodec::Jpeg,
                keyframe: false,
                stationary_sharpen: false,
                width: 1920,
                height: 1080,
                rects: vec![
                    MediaRect {
                        x: 0,
                        y: 0,
                        w: 128,
                        h: 128,
                        data: vec![0xBB; 20].into(),
                    },
                    MediaRect {
                        x: 800,
                        y: 600,
                        w: 32,
                        h: 32,
                        data: vec![0xCC; 8].into(),
                    },
                ],
                cursor_shape: None,
            },
            21,
        );
        assert!(!wake2);

        // 3. Push Frame 12 (stationary_sharpen = true -> does not increment motion_count!)
        let (wake3, _) = inbox.push(
            UniMediaFrame {
                frame_id: 12,
                codec: LiveMediaCodec::Jpeg,
                keyframe: false,
                stationary_sharpen: true,
                width: 1920,
                height: 1080,
                rects: vec![MediaRect {
                    x: 800,
                    y: 600,
                    w: 32,
                    h: 32,
                    data: vec![0xDD; 12].into(),
                }],
                cursor_shape: None,
            },
            19,
        );
        assert!(!wake3);

        let packed = inbox.drain_packed_binary();
        assert_eq!(&packed[0..4], b"ZTFB");
        assert_eq!(u32::from_be_bytes(packed[4..8].try_into().unwrap()), 19); // latest RTT
        assert_eq!(u16::from_be_bytes(packed[8..10].try_into().unwrap()), 1); // coalesced into 1 entry!

        // Entry header starts at byte 12
        assert_eq!(u32::from_be_bytes(packed[12..16].try_into().unwrap()), 12); // latest frame_id
        assert_eq!(packed[16], LiveMediaCodec::Jpeg.to_wire_byte());
        assert_eq!(packed[17], 0); // keyframe=false, all_sharpen=false
        assert_eq!(u16::from_be_bytes(packed[18..20].try_into().unwrap()), 1920);
        assert_eq!(u16::from_be_bytes(packed[20..22].try_into().unwrap()), 1080);
        assert_eq!(u16::from_be_bytes(packed[22..24].try_into().unwrap()), 2); // motion_count = frames 10 & 11
        assert_eq!(u16::from_be_bytes(packed[24..26].try_into().unwrap()), 2); // only 2 surviving rects!

        // Rect 0: (0, 0, 128, 128) len=20 (occluded Frame 10 0xAA rect was culled!)
        assert_eq!(u16::from_be_bytes(packed[32..34].try_into().unwrap()), 128);
        assert_eq!(u32::from_be_bytes(packed[36..40].try_into().unwrap()), 20);
        assert_eq!(&packed[40..60], &[0xBB; 20]);
        // Rect 1: Frame 12's sharpen (800, 600, 32, 32) occluded Frame 11's (800, 600, 32, 32)!
        assert_eq!(u16::from_be_bytes(packed[60..62].try_into().unwrap()), 800);
        assert_eq!(u32::from_be_bytes(packed[68..72].try_into().unwrap()), 12);
        assert_eq!(&packed[72..84], &[0xDD; 12]);

        // After drain, next push must re-arm wakeup!
        let (wake_after_drain, _) = inbox.push(
            UniMediaFrame {
                frame_id: 20,
                codec: LiveMediaCodec::H264AnnexB,
                keyframe: true,
                stationary_sharpen: false,
                width: 1280,
                height: 720,
                rects: vec![MediaRect {
                    x: 0,
                    y: 0,
                    w: 1280,
                    h: 720,
                    data: vec![0, 0, 0, 1, 0x65].into(),
                }],
                cursor_shape: None,
            },
            15,
        );
        assert!(wake_after_drain);

        // Overflowing >32 unrendered H.264 delta P-frames triggers PLI recovery instead of unbounded memory!
        let _ = inbox.drain_packed_binary();
        let mut saw_pli = false;
        for fid in 21..=60 {
            let (_, pli) = inbox.push(
                UniMediaFrame {
                    frame_id: fid,
                    codec: LiveMediaCodec::H264AnnexB,
                    keyframe: false,
                    stationary_sharpen: false,
                    width: 1280,
                    height: 720,
                    rects: vec![MediaRect {
                        x: 0,
                        y: 0,
                        w: 1280,
                        h: 720,
                        data: vec![0, 0, 0, 1, 0x41].into(),
                    }],
                    cursor_shape: None,
                },
                15,
            );
            saw_pli |= pli;
        }
        assert!(
            saw_pli,
            "unrendered H.264 backlog must cap and request PLI IDR"
        );
    }

    #[test]
    fn media_inbox_connection_fencing_watchdog_rearm_and_wraparound_reorder() {
        let mk_frame = |fid: u32, keyframe: bool| UniMediaFrame {
            frame_id: fid,
            codec: LiveMediaCodec::Jpeg,
            keyframe,
            stationary_sharpen: false,
            width: 1280,
            height: 720,
            rects: vec![MediaRect {
                x: 0,
                y: 0,
                w: 64,
                h: 64,
                data: vec![0x55; 8].into(),
            }],
            cursor_shape: None,
        };

        // 1. Connection fencing across Direct P2P hot-upgrade
        let mut inbox = MediaFrameInbox::default();
        inbox.reset_for_connection(101);
        let (w_ok, _) = inbox.push_for_conn(Some(101), mk_frame(40, false), 95);
        assert!(w_ok);

        // Hot-upgrade swaps active connection to 202
        inbox.reset_for_connection(202);
        let (w_stale, _) = inbox.push_for_conn(Some(101), mk_frame(41, false), 95);
        assert!(
            !w_stale,
            "stale relay worker frame must be rejected after P2P hot-upgrade"
        );
        assert!(inbox.drain_packed_binary().is_empty());

        // 2. Edge-triggered wakeup watchdog auto-rearms if JS missed a wakeup for >=250ms
        let (w1, _) = inbox.push_for_conn(Some(202), mk_frame(1, true), 12);
        assert!(w1);
        let (w2, _) = inbox.push_for_conn(Some(202), mk_frame(2, false), 12);
        assert!(!w2, "must coalesce while armed within watchdog window");
        inbox.wakeup_armed_at = Some(std::time::Instant::now() - Duration::from_millis(260));
        let (w3, _) = inbox.push_for_conn(Some(202), mk_frame(3, false), 12);
        assert!(
            w3,
            "watchdog expiry must re-emit media-wakeup to prevent 0-FPS deadlock"
        );

        // 3. RFC 1982 wraparound-safe reorder selection (`0xFFFF_FFFF` is older than `0` and `1`)
        let mut reorder = BTreeMap::new();
        reorder.insert(0, mk_frame(0, false));
        reorder.insert(1, mk_frame(1, false));
        reorder.insert(u32::MAX, mk_frame(u32::MAX, false));
        assert_eq!(oldest_reorder_frame_id(&reorder), Some(u32::MAX));
    }

    #[test]
    fn p2p_roaming_backoff_schedule_and_path_gating() {
        assert_eq!(p2p_roaming_retry_delay(0), Duration::ZERO);
        assert_eq!(p2p_roaming_retry_delay(1), Duration::from_secs(3));
        assert_eq!(p2p_roaming_retry_delay(2), Duration::from_secs(18));
        assert_eq!(p2p_roaming_retry_delay(3), Duration::from_secs(45));
        assert_eq!(p2p_roaming_retry_delay(4), Duration::from_secs(90));
        assert_eq!(p2p_roaming_retry_delay(99), Duration::from_secs(90));

        // All external VirtualOverlay sessions probe background upgrade to native Direct UDP P2P
        // regardless of whether current RTT is below 40ms.
        assert!(should_attempt_p2p_roaming_probe(
            true,
            Duration::from_millis(12)
        ));
        assert!(should_attempt_p2p_roaming_probe(
            true,
            Duration::from_millis(46)
        ));
        // Already on DirectPhysical -> never re-probes
        assert!(!should_attempt_p2p_roaming_probe(
            false,
            Duration::from_millis(120)
        ));

        // Adaptive reorder deadline `(1.5 * rtt + 25ms).clamp(40ms, 350ms)`
        assert_eq!(
            compute_reorder_deadline_duration(Duration::from_millis(2)),
            Duration::from_millis(40)
        );
        assert_eq!(
            compute_reorder_deadline_duration(Duration::from_millis(100)),
            Duration::from_millis(175)
        );
        assert_eq!(
            compute_reorder_deadline_duration(Duration::from_millis(300)),
            Duration::from_millis(350)
        );
    }

    #[test]
    fn media_inbox_static_screen_cursor_only_wakeup_and_ztfb_cursor_header() {
        let mut inbox = MediaFrameInbox::default();
        inbox.reset_for_connection(77);

        // 1. Static screen: 0-rect cursor-only update (`Arrow -> ResizeEW`) MUST arm wakeup
        //    and produce a 12-byte ZTFB header (`entry_count == 0`) without touching video frames!
        let (wake1, pli1) = inbox.push_for_conn(
            Some(77),
            UniMediaFrame::cursor_only(1, RemoteCursorShape::ResizeEW),
            14,
        );
        assert!(
            wake1,
            "static-screen cursor change must wake WebView immediately"
        );
        assert!(!pli1);

        // Out-of-order stale cursor seq (`seq == 1`) or identical cursor shape must NOT re-dirty
        let (wake_dup, _) = inbox.push_for_conn(
            Some(77),
            UniMediaFrame::cursor_only(1, RemoteCursorShape::Default),
            14,
        );
        assert!(!wake_dup);

        let batch1 = inbox.drain_packed_binary();
        assert_eq!(batch1.len(), 12);
        assert_eq!(&batch1[0..4], b"ZTFB");
        assert_eq!(u32::from_be_bytes(batch1[4..8].try_into().unwrap()), 14);
        assert_eq!(u16::from_be_bytes(batch1[8..10].try_into().unwrap()), 0);
        assert_eq!(batch1[10], ZTFB_FLAG_HAS_CURSOR);
        assert_eq!(batch1[11], RemoteCursorShape::ResizeEW.to_wire_byte());

        // Subsequent drain without new changes returns empty
        assert!(inbox.drain_packed_binary().is_empty());

        // 2. Identical cursor shape with newer seq does NOT spuriously wake the WebView
        let (wake_same, _) = inbox.push_for_conn(
            Some(77),
            UniMediaFrame::cursor_only(2, RemoteCursorShape::ResizeEW),
            14,
        );
        assert!(!wake_same);
        assert!(inbox.drain_packed_binary().is_empty());

        // 3. Diagonal corner resize (`ResizeNWSE`) combined with a video frame carries both!
        let (wake_cur, _) = inbox.push_for_conn(
            Some(77),
            UniMediaFrame::cursor_only(3, RemoteCursorShape::ResizeNWSE),
            16,
        );
        assert!(wake_cur);
        let (wake_vid, _) = inbox.push_for_conn(
            Some(77),
            UniMediaFrame {
                frame_id: 1,
                codec: LiveMediaCodec::Jpeg,
                keyframe: true,
                stationary_sharpen: false,
                width: 1280,
                height: 720,
                rects: vec![MediaRect {
                    x: 0,
                    y: 0,
                    w: 1280,
                    h: 720,
                    data: vec![0xFF, 0xD8, 0xFF, 0xD9].into(),
                }],
                // Even if an older in-flight keyframe had stale Default cursor, seq=3 cursor-only wins!
                cursor_shape: Some(RemoteCursorShape::Default),
            },
            16,
        );
        assert!(!wake_vid, "already armed by cursor wakeup");

        let batch2 = inbox.drain_packed_binary();
        assert!(batch2.len() > 12);
        assert_eq!(u16::from_be_bytes(batch2[8..10].try_into().unwrap()), 1);
        assert_eq!(batch2[10], ZTFB_FLAG_HAS_CURSOR);
        assert_eq!(batch2[11], RemoteCursorShape::ResizeNWSE.to_wire_byte());
        // First non-empty media batch carries batch_seq = 1 (0-entry cursor drain did not consume a slot)
        assert_eq!(u16::from_be_bytes(batch2[26..28].try_into().unwrap()), 1);

        // Consecutive media drains increment batch_seq monotonically and wrap `u16::MAX -> 1`
        inbox.next_media_batch_seq = u16::MAX - 1;
        let _ = inbox.push_for_conn(
            Some(77),
            UniMediaFrame {
                frame_id: 2,
                codec: LiveMediaCodec::H264AnnexB,
                keyframe: false,
                stationary_sharpen: false,
                width: 1280,
                height: 720,
                rects: vec![MediaRect {
                    x: 0,
                    y: 0,
                    w: 1280,
                    h: 720,
                    data: vec![0, 0, 0, 1, 0x41].into(),
                }],
                cursor_shape: None,
            },
            16,
        );
        let batch_max = inbox.drain_packed_binary();
        assert_eq!(
            u16::from_be_bytes(batch_max[26..28].try_into().unwrap()),
            u16::MAX
        );

        let _ = inbox.push_for_conn(
            Some(77),
            UniMediaFrame {
                frame_id: 3,
                codec: LiveMediaCodec::H264AnnexB,
                keyframe: false,
                stationary_sharpen: false,
                width: 1280,
                height: 720,
                rects: vec![MediaRect {
                    x: 0,
                    y: 0,
                    w: 1280,
                    h: 720,
                    data: vec![0, 0, 0, 1, 0x41].into(),
                }],
                cursor_shape: None,
            },
            16,
        );
        let batch_wrapped = inbox.drain_packed_binary();
        assert_eq!(
            u16::from_be_bytes(batch_wrapped[26..28].try_into().unwrap()),
            1
        );
    }

    #[test]
    fn remote_resizes_and_reconnects_preserve_launcher_layout() {
        let mut profiles = WindowProfiles::default();
        profiles.record(840, 520, false);
        let launcher = profiles.launcher;
        assert_eq!(profiles.switch(true), Some(launcher));
        profiles.record(1440, 810, false);
        profiles.record(1920, 1080, true);
        assert_eq!(profiles.switch(true), None);
        assert_eq!(profiles.switch(false), Some(launcher));
        assert_eq!(profiles.launcher.size, Some((840, 520)));
        assert!(!profiles.launcher.maximized);

        profiles.record(1100, 700, false);
        let remote = profiles.switch(true).unwrap();
        assert_eq!(remote.size, Some((1440, 810)));
        assert!(remote.maximized);
        profiles.record(960, 540, false);
        assert_eq!(profiles.switch(false).unwrap().size, Some((1100, 700)));
        assert_eq!(profiles.switch(false), None);
        assert_eq!(profiles.switch(true).unwrap().size, Some((960, 540)));
    }

    #[test]
    fn persisted_app_settings_saves_restores_and_clamps_window_size() {
        let dir = std::env::temp_dir().join(format!("apusdesk-win-size-{}", std::process::id()));
        let path = dir.join("app_settings.json");
        let _ = std::fs::remove_dir_all(&dir);

        let initial = PersistedAppSettings {
            theme: Some(Theme::Dark),
            hosted_agent_enabled: false,
            hosted_agent_permission: PermissionLevel::ControlInput,
            close_to_taskbar: false,
            clipboard_sync_enabled: false,
            allow_remote_clipboard_pull: false,
            mcp_guard_mode: McpControllerGuardMode::BlockHighRisk,
            window_width: Some(1520),
            window_height: Some(940),
            window_maximized: true,
            remote_window: WindowLayout {
                size: Some((960, 540)),
                maximized: false,
            },
        };
        save_app_settings_to(&path, &initial).expect("save app settings");
        let loaded = load_app_settings_from(&path);
        assert_eq!(loaded, initial);

        let legacy: PersistedAppSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.theme, Some(Theme::Light));
        assert_eq!(legacy.remote_window, WindowLayout::default());
        let system: PersistedAppSettings = serde_json::from_str(r#"{"theme":null}"#).unwrap();
        assert_eq!(system.theme, None);

        // Tiny / minimized 0x0 sizes are rejected cleanly
        assert_eq!(sanitize_saved_window_size(Some(0), Some(0)), None);
        assert_eq!(sanitize_saved_window_size(Some(300), Some(200)), None);
        assert_eq!(
            sanitize_saved_window_size(Some(1520), Some(940)),
            Some((1520, 940))
        );

        // Switching to a smaller laptop display clamps safely without overflowing off-screen
        assert_eq!(
            clamp_restored_window_size(2560, 1440, 1416.0, 844.0),
            (1416.0, 844.0)
        );
        assert_eq!(
            clamp_restored_window_size(1360, 820, 1896.0, 1024.0),
            (1360.0, 820.0)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_check_command_error_maps_benign_and_security_kinds_accurately() {
        let no_pub = anyhow::Error::new(UpdateCheckError {
            kind: UpdateCheckErrorKind::NoPublishedManifest,
            current_version: Some("0.8.1".into()),
            user_message: "暂无可用更新，当前已是最新版本 v0.8.1".into(),
            technical_details: vec![
                "dl.alienware.eu.org: HTTP 522".into(),
                "github.com: HTTP 404".into(),
            ],
        });
        let mapped_no_pub = build_update_check_command_error(&no_pub);
        assert_eq!(mapped_no_pub.kind, "no_published_manifest");
        assert_eq!(
            mapped_no_pub.headline.as_deref(),
            Some("当前已是最新版本 v0.8.1")
        );
        assert_eq!(
            mapped_no_pub.message,
            "暂无可用更新，当前已是最新版本 v0.8.1"
        );
        assert!(!mapped_no_pub.is_security_alert);
        assert!(mapped_no_pub.clear_pending);

        let svc_unavail = anyhow::Error::new(UpdateCheckError {
            kind: UpdateCheckErrorKind::ServiceUnavailable,
            current_version: Some("0.8.1".into()),
            user_message: "暂无可用更新（更新源正在同步或暂不可用，请稍后再试）".into(),
            technical_details: vec!["dl.alienware.eu.org: HTTP 522".into()],
        });
        let mapped_svc = build_update_check_command_error(&svc_unavail);
        assert_eq!(mapped_svc.kind, "service_unavailable");
        assert_eq!(mapped_svc.headline, None);
        assert!(!mapped_svc.is_security_alert);
        assert!(!mapped_svc.clear_pending);

        let sec_err = anyhow::Error::new(UpdateCheckError {
            kind: UpdateCheckErrorKind::SecurityVerificationFailed,
            current_version: Some("0.8.1".into()),
            user_message: "更新安全校验未通过（dl.alienware.eu.org：签名校验未通过）".into(),
            technical_details: vec!["dl.alienware.eu.org: 签名校验未通过".into()],
        });
        let mapped_sec = build_update_check_command_error(&sec_err);
        assert_eq!(mapped_sec.kind, "security_verification_failed");
        assert_eq!(mapped_sec.headline, None);
        assert!(mapped_sec.is_security_alert);
        assert!(mapped_sec.clear_pending);

        // Install error mapping: transient download sync vs genuine SHA-256 / signature failure
        let inst_sync = anyhow::anyhow!("更新包文件正在同步或下载源暂不可用，请稍后再试");
        let mapped_inst_sync = build_install_update_command_error(&inst_sync);
        assert_eq!(mapped_inst_sync.kind, "service_unavailable");
        assert!(!mapped_inst_sync.is_security_alert);
        assert!(!mapped_inst_sync.clear_pending);

        let inst_tamper = anyhow::anyhow!(
            "更新包安全或完整性校验未通过（已拒绝安装）：127.0.0.1: 更新包 SHA-256 完整性校验失败"
        );
        let mapped_inst_tamper = build_install_update_command_error(&inst_tamper);
        assert_eq!(mapped_inst_tamper.kind, "security_verification_failed");
        assert!(mapped_inst_tamper.is_security_alert);
        assert!(mapped_inst_tamper.clear_pending);
    }
}
