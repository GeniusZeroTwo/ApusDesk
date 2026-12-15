//! Local IPC Session Bridge Hub & Client.
//!
//! Enables the Tauri v2 Remote Desktop GUI (`controller-gui`) or `zerotwo-cli host` to share a
//! **single** active P2P QUIC connection with external `stdio` MCP child processes spawned by
//! Claude Desktop, Cursor, or Antigravity.

use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zerotwo_net::{ZeroTwoClientSession, constant_time_eq_hex};
use zerotwo_proto::{
    ActionSource, CandidateKind, LocalIpcRequest, LocalIpcResponse, MediaPipeline,
    MediaStatsDatagram, PerformanceSnapshot, RenderStats, RpcRequest, RpcResponse, read_frame,
    write_frame,
};

use crate::security::{classify_high_risk_mcp_request, is_blocked_in_controller_observe_only};

/// Controller-side local AI MCP firewall mode enforced inside `LocalIpcHub` BEFORE any AI request
/// leaves the Controller machine over QUIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpControllerGuardMode {
    /// Default in Controller GUI: Vision, mouse, focus & normal typing pass smoothly;
    /// high-risk calls (`exec_shell`, `fs_write`, launcher hotkeys like `Win+R`, covert shell
    /// typing) pause and pop up an interactive approval card on the Controller window.
    AskApproval,
    /// Hard-blocks `exec_shell`, `fs_write`, `fs_read`, launcher hotkeys, and covert shell typing
    /// locally on the Controller without prompting.
    BlockHighRisk,
    /// Strict read-only mode enforced on the Controller (vision & window inspection only).
    ObserveOnly,
    /// Forwards all allowed MCP calls directly (used for trusted dev VMs & automated tests).
    FullTrusted,
    /// Physically isolates `LocalIpcHub` — rejects all AI MCP calls while remote-controlling an untrusted host.
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpApprovalDecision {
    AllowOnce,
    DenyOnce,
    DenyAndTripKillSwitch,
}

pub type McpApprovalCallback = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = McpApprovalDecision> + Send>>
        + Send
        + Sync,
>;

/// Metadata persisted to `~/.zerotwo/hub.json` (`0600` permissions) so `zerotwo-cli mcp` can
/// auto-discover and authenticate with an already-connected local ZeroTwo GUI / Host Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHubDescriptor {
    pub addr: SocketAddr,
    pub ipc_token: String,
    pub pid: u32,
    pub device_name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuthenticatedIpcEnvelope {
    ipc_token: String,
    request: LocalIpcRequest,
}

pub fn default_hub_descriptor_path() -> PathBuf {
    let base = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    base.join(".apusdesk").join("hub.json")
}

/// Abstract RPC client backend used by `ZeroTwoMcpServer` (either direct P2P QUIC or shared Local IPC Hub).
pub trait RemoteBackend: Send + Sync + 'static {
    fn performance(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<PerformanceSnapshot>> + Send + '_>> {
        Box::pin(async { Err(anyhow!("performance metrics unavailable for this backend")) })
    }

    fn call_rpc<'a>(
        &'a self,
        req: RpcRequest,
    ) -> Pin<Box<dyn Future<Output = Result<RpcResponse>> + Send + 'a>>;
}

/// Direct P2P QUIC backend owning a `ZeroTwoClientSession`.
#[derive(Clone)]
pub struct DirectQuicBackend {
    session: ZeroTwoClientSession,
}

impl DirectQuicBackend {
    pub fn new(session: ZeroTwoClientSession) -> Self {
        Self { session }
    }

    pub fn session(&self) -> &ZeroTwoClientSession {
        &self.session
    }
}

impl RemoteBackend for DirectQuicBackend {
    fn performance(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<PerformanceSnapshot>> + Send + '_>> {
        Box::pin(async {
            anyhow::ensure!(!self.session.is_closed(), "QUIC session closed");
            Ok(SessionMetrics::default().snapshot(&self.session))
        })
    }

    fn call_rpc<'a>(
        &'a self,
        req: RpcRequest,
    ) -> Pin<Box<dyn Future<Output = Result<RpcResponse>> + Send + 'a>> {
        Box::pin(async move { self.session.rpc(req).await })
    }
}

/// Independent clocks: packet loss must not make frozen agent metrics look
/// current just because the WebView is still reporting paints (or vice versa).
#[derive(Default)]
struct SessionMetrics {
    media: Option<(Instant, (MediaStatsDatagram, u8))>,
    pipeline: Option<(Instant, MediaPipeline)>,
    render: Option<(Instant, RenderStats)>,
}

impl SessionMetrics {
    fn snapshot(&self, session: &ZeroTwoClientSession) -> PerformanceSnapshot {
        fn fresh<T: Clone>(sample: &Option<(Instant, T)>) -> Option<T> {
            sample
                .as_ref()
                .filter(|(at, _)| at.elapsed() < Duration::from_secs(3))
                .map(|(_, value)| value.clone())
        }
        let (media, received_fps) = fresh(&self.media).unzip();
        PerformanceSnapshot {
            path: session.winning_candidate().kind.display_label(),
            rtt_ms: session.rtt().as_secs_f64() * 1000.0,
            received_bytes: session.connection().stats().udp_rx.bytes,
            media,
            received_fps,
            pipeline: fresh(&self.pipeline),
            render: fresh(&self.render),
        }
    }
}

/// Local IPC Hub Server that multiplexes an active `ZeroTwoClientSession` (which can be dynamically
/// connected/reconnected by the Tauri v2 GUI!) to local MCP bridge clients.
#[derive(Clone)]
pub struct LocalIpcHub {
    active_session: Arc<RwLock<Option<ZeroTwoClientSession>>>,
    metrics: Arc<Mutex<SessionMetrics>>,
    guard_mode: Arc<RwLock<McpControllerGuardMode>>,
    approval_cb: Arc<RwLock<Option<McpApprovalCallback>>>,
    ipc_token: String,
    bound_addr: SocketAddr,
    descriptor_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    listener_task: Arc<JoinHandle<()>>,
}

impl LocalIpcHub {
    /// Start a loopback-only (`127.0.0.1:0`) authenticated IPC Hub and write `descriptor_path` (`0600`).
    pub async fn start(
        initial_session: Option<ZeroTwoClientSession>,
        descriptor_path: PathBuf,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed binding loopback IPC listener")?;
        let bound_addr = listener.local_addr()?;

        let raw_rand: [u8; 24] = rand::random();
        let mut ipc_token = String::with_capacity(48);
        for b in raw_rand {
            use std::fmt::Write as _;
            let _ = write!(&mut ipc_token, "{b:02x}");
        }

        let active_session = Arc::new(RwLock::new(initial_session));
        let guard_mode = Arc::new(RwLock::new(McpControllerGuardMode::FullTrusted));
        let approval_cb: Arc<RwLock<Option<McpApprovalCallback>>> = Arc::new(RwLock::new(None));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let sess_for_loop = active_session.clone();
        let metrics = Arc::new(Mutex::new(SessionMetrics::default()));
        let metrics_for_loop = metrics.clone();
        let guard_for_loop = guard_mode.clone();
        let approval_for_loop = approval_cb.clone();
        let expected_tok = ipc_token.clone();

        let listener_task = tokio::spawn(async move {
            while let Ok((mut stream, _peer)) = listener.accept().await {
                let sess_slot = sess_for_loop.clone();
                let metrics_slot = metrics_for_loop.clone();
                let guard_slot = guard_for_loop.clone();
                let approval_slot = approval_for_loop.clone();
                let tok = expected_tok.clone();
                let mut client_stop = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    loop {
                        if *client_stop.borrow() {
                            break;
                        }
                        let env_res = tokio::select! {
                            _ = client_stop.changed() => break,
                            res = read_frame::<_, AuthenticatedIpcEnvelope>(&mut stream) => res,
                        };
                        let Ok(env) = env_res else {
                            break;
                        };
                        if !constant_time_eq_hex(env.ipc_token.as_bytes(), tok.as_bytes()) {
                            let _ = write_frame(
                                &mut stream,
                                &LocalIpcResponse::Error {
                                    message: "invalid local IPC token".into(),
                                },
                            )
                            .await;
                            break;
                        }

                        let reply = match env.request {
                            LocalIpcRequest::GetPerformance => {
                                let session = sess_slot.read();
                                if *guard_slot.read() == McpControllerGuardMode::Disabled {
                                    LocalIpcResponse::Error {
                                        message: "Controller MCP disabled".into(),
                                    }
                                } else if let Some(s) = session.as_ref().filter(|s| !s.is_closed())
                                {
                                    LocalIpcResponse::Performance {
                                        snapshot: Box::new(metrics_slot.lock().snapshot(s)),
                                    }
                                } else {
                                    LocalIpcResponse::Error {
                                        message: "No active remote desktop session".into(),
                                    }
                                }
                            }
                            LocalIpcRequest::GetStatus => {
                                let maybe = sess_slot.read().clone().filter(|s| !s.is_closed());
                                if let Some(s) = maybe {
                                    LocalIpcResponse::Status {
                                        connected: true,
                                        device_name: Some(s.device_name().to_string()),
                                        remote_addr: Some(s.remote_addr().to_string()),
                                        candidate_kind: Some(s.winning_candidate().kind.clone()),
                                    }
                                } else {
                                    LocalIpcResponse::Status {
                                        connected: false,
                                        device_name: None,
                                        remote_addr: None,
                                        candidate_kind: None,
                                    }
                                }
                            }
                            LocalIpcRequest::ForwardRpc {
                                request: RpcRequest::FileDrop { .. },
                            } => LocalIpcResponse::Error {
                                message: "File drag and drop requires an interactive GUI session"
                                    .into(),
                            },
                            LocalIpcRequest::ForwardRpc { request } => {
                                let mode = *guard_slot.read();
                                let maybe = sess_slot.read().clone().filter(|s| !s.is_closed());
                                match maybe {
                                    None => LocalIpcResponse::Error {
                                        message: "ZeroTwo GUI/Host Hub has no active P2P session connected".into(),
                                    },
                                    Some(session) => {
                                        let gate_rejection = match mode {
                                            McpControllerGuardMode::Disabled => Some(RpcResponse::Error {
                                                code: "controller_mcp_disabled".into(),
                                                message: "Controller AI Shield has isolated MCP access for this session".into(),
                                            }),
                                            McpControllerGuardMode::ObserveOnly
                                                if is_blocked_in_controller_observe_only(&request) =>
                                            {
                                                Some(RpcResponse::Error {
                                                    code: "controller_observe_only".into(),
                                                    message: "Blocked by Controller AI Shield (Observe-Only mode)".into(),
                                                })
                                            }
                                            McpControllerGuardMode::BlockHighRisk
                                                if matches!(request, RpcRequest::FileRead { .. })
                                                    || classify_high_risk_mcp_request(&request)
                                                        .is_some() =>
                                            {
                                                Some(RpcResponse::Error {
                                                    code: "controller_high_risk_blocked".into(),
                                                    message: "High-risk remote tool (exec_shell / fs_write / fs_read / launcher hotkey) blocked by Controller AI Shield".into(),
                                                })
                                            }
                                            McpControllerGuardMode::AskApproval => {
                                                if let Some((risk_title, risk_detail)) =
                                                    classify_high_risk_mcp_request(&request)
                                                {
                                                    let cb_opt = approval_slot.read().clone();
                                                    if let Some(cb) = cb_opt {
                                                        match cb(risk_title.clone(), risk_detail).await
                                                        {
                                                            McpApprovalDecision::AllowOnce => None,
                                                            McpApprovalDecision::DenyOnce => {
                                                                Some(RpcResponse::Error {
                                                                    code: "controller_operator_denied"
                                                                        .into(),
                                                                    message: format!(
                                                                        "Controller operator denied high-risk AI action: {risk_title}"
                                                                    ),
                                                                })
                                                            }
                                                            McpApprovalDecision::DenyAndTripKillSwitch => {
                                                                let _ = session
                                                                    .rpc(RpcRequest::SetKillSwitch {
                                                                        tripped: true,
                                                                        reason: Some(
                                                                            "主控端拒绝高危 AI 操作并触发紧急急停"
                                                                                .into(),
                                                                        ),
                                                                        source: ActionSource::HumanGui,
                                                                    })
                                                                    .await;
                                                                Some(RpcResponse::Error {
                                                                    code: "controller_denied_kill_switch_tripped"
                                                                        .into(),
                                                                    message: format!(
                                                                        "Controller operator denied '{risk_title}' and tripped the Emergency Kill Switch"
                                                                    ),
                                                                })
                                                            }
                                                        }
                                                    } else {
                                                        Some(RpcResponse::Error {
                                                            code: "controller_approval_unavailable"
                                                                .into(),
                                                            message: format!(
                                                                "High-risk AI action '{risk_title}' blocked (no interactive controller approval handler)"
                                                            ),
                                                        })
                                                    }
                                                } else {
                                                    None
                                                }
                                            }
                                            _ => None,
                                        };

                                        if let Some(denied_resp) = gate_rejection {
                                            LocalIpcResponse::Rpc {
                                                response: denied_resp,
                                            }
                                        } else {
                                            match session.rpc(request).await {
                                                Ok(response) => LocalIpcResponse::Rpc { response },
                                                Err(e) => LocalIpcResponse::Error {
                                                    message: format!("P2P QUIC RPC failed: {e:#}"),
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                        };

                        if write_frame(&mut stream, &reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let hub = Self {
            active_session,
            metrics,
            guard_mode,
            approval_cb,
            ipc_token,
            bound_addr,
            descriptor_path,
            shutdown_tx,
            listener_task: Arc::new(listener_task),
        };
        hub.write_descriptor()?;

        Ok(hub)
    }

    pub fn set_session(&self, session: Option<ZeroTwoClientSession>) {
        {
            let mut slot = self.active_session.write();
            *slot = session;
            *self.metrics.lock() = SessionMetrics::default();
        }
        let _ = self.write_descriptor();
    }

    fn update_metrics(&self, id: usize, update: impl FnOnce(&mut SessionMetrics)) {
        let active = self.active_session.read();
        if active
            .as_ref()
            .is_some_and(|s| s.connection().stable_id() == id)
        {
            update(&mut self.metrics.lock());
        }
    }

    pub fn record_media(&self, id: usize, stats: MediaStatsDatagram, fps: u8) {
        self.update_metrics(id, |m| m.media = Some((Instant::now(), (stats, fps))));
    }

    pub fn record_pipeline(&self, id: usize, pipeline: MediaPipeline) {
        self.update_metrics(id, |m| m.pipeline = Some((Instant::now(), pipeline)));
    }

    pub fn record_render(&self, id: usize, render: RenderStats) {
        self.update_metrics(id, |m| m.render = Some((Instant::now(), render)));
    }

    pub fn set_guard_mode(&self, mode: McpControllerGuardMode) {
        *self.guard_mode.write() = mode;
    }

    pub fn guard_mode(&self) -> McpControllerGuardMode {
        *self.guard_mode.read()
    }

    pub fn set_approval_callback(&self, cb: Option<McpApprovalCallback>) {
        *self.approval_cb.write() = cb;
    }

    pub fn get_session(&self) -> Option<ZeroTwoClientSession> {
        self.active_session
            .read()
            .clone()
            .filter(|s| !s.is_closed())
    }

    pub fn descriptor(&self) -> LocalHubDescriptor {
        let dev = self.get_session().map(|s| s.device_name().to_string());
        LocalHubDescriptor {
            addr: self.bound_addr,
            ipc_token: self.ipc_token.clone(),
            pid: std::process::id(),
            device_name: dev,
        }
    }

    pub fn descriptor_path(&self) -> &Path {
        &self.descriptor_path
    }

    /// Shut down the local IPC listener and clean up `hub.json` if still owned by this process.
    pub fn shutdown(&self) {
        *self.active_session.write() = None;
        let _ = self.shutdown_tx.send(true);
        self.listener_task.abort();
        if let Ok(bytes) = fs::read(&self.descriptor_path)
            && let Ok(desc) = serde_json::from_slice::<LocalHubDescriptor>(&bytes)
            && desc.ipc_token == self.ipc_token
        {
            let _ = fs::remove_file(&self.descriptor_path);
        }
    }

    fn write_descriptor(&self) -> Result<()> {
        if let Some(parent) = self.descriptor_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(&self.descriptor())?;
        fs::write(&self.descriptor_path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.descriptor_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[derive(Clone)]
enum LocalIpcSource {
    Static(LocalHubDescriptor),
    DynamicFile {
        path: PathBuf,
        fallback: Option<LocalHubDescriptor>,
    },
}

type CachedDescriptorEntry = (Option<std::time::SystemTime>, u64, LocalHubDescriptor);
type PooledIpcConn = (SocketAddr, String, TcpStream);

/// Client backend connecting `zerotwo-cli mcp` (`stdio`) to a running `LocalIpcHub`.
///
/// Supports dynamic `hub.json` hot-reloading AND persistent keep-alive loopback `TcpStream`
/// connection pooling so consecutive AI MCP calls incur zero TCP connect syscalls or JSON re-parses
/// while transparently surviving GUI/Host restarts, reconnects, and target switches.
#[derive(Clone)]
pub struct LocalIpcBackend {
    source: LocalIpcSource,
    desc_cache: Arc<Mutex<Option<CachedDescriptorEntry>>>,
    conn_pool: Arc<Mutex<Vec<PooledIpcConn>>>,
}

impl LocalIpcBackend {
    fn with_source(source: LocalIpcSource) -> Self {
        Self {
            source,
            desc_cache: Arc::new(Mutex::new(None)),
            conn_pool: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn from_descriptor(descriptor: LocalHubDescriptor) -> Self {
        Self::with_source(LocalIpcSource::Static(descriptor))
    }

    /// Construct a hot-reloading IPC client bound to `path` (`~/.zerotwo/hub.json`), even if the
    /// GUI / Host Hub has not yet been started.
    pub fn dynamic(path: PathBuf) -> Self {
        Self::with_source(LocalIpcSource::DynamicFile {
            path,
            fallback: None,
        })
    }

    pub fn from_descriptor_file(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("failed reading local IPC hub file {}", path.display()))?;
        let descriptor: LocalHubDescriptor =
            serde_json::from_slice(&bytes).context("invalid hub.json format")?;
        Ok(Self::with_source(LocalIpcSource::DynamicFile {
            path: path.to_path_buf(),
            fallback: Some(descriptor),
        }))
    }

    fn resolve_descriptor(&self) -> Result<LocalHubDescriptor> {
        match &self.source {
            LocalIpcSource::Static(d) => Ok(d.clone()),
            LocalIpcSource::DynamicFile { path, fallback } => match fs::metadata(path) {
                Ok(meta) => {
                    let mtime = meta.modified().ok();
                    let len = meta.len();
                    if let Some((cached_mtime, cached_len, cached_desc)) =
                        self.desc_cache.lock().as_ref()
                        && mtime.is_some()
                        && *cached_mtime == mtime
                        && *cached_len == len
                    {
                        return Ok(cached_desc.clone());
                    }
                    let bytes = fs::read(path).with_context(|| {
                        format!("failed reading local IPC hub file {}", path.display())
                    })?;
                    let parsed: LocalHubDescriptor =
                        serde_json::from_slice(&bytes).with_context(|| {
                            format!("invalid hub.json format in {}", path.display())
                        })?;
                    *self.desc_cache.lock() = Some((mtime, len, parsed.clone()));
                    Ok(parsed)
                }
                Err(e) => {
                    *self.desc_cache.lock() = None;
                    if let Some(cached) = fallback {
                        Ok(cached.clone())
                    } else {
                        Err(anyhow!(
                            "ZeroTwo Local IPC Hub is not running yet ({} not found: {e}). Launch ZeroTwo GUI or `zerotwo-cli host` and connect a remote device.",
                            path.display()
                        ))
                    }
                }
            },
        }
    }

    fn take_pooled_stream(&self, addr: SocketAddr, token: &str) -> Option<TcpStream> {
        let mut pool = self.conn_pool.lock();
        // Drop any stale connections targeting a previous Hub instance
        pool.retain(|(a, t, _)| *a == addr && t == token);
        pool.pop().map(|(_, _, stream)| stream)
    }

    fn return_pooled_stream(&self, addr: SocketAddr, token: String, stream: TcpStream) {
        let mut pool = self.conn_pool.lock();
        if pool.len() < 4 {
            pool.push((addr, token, stream));
        }
    }

    async fn exchange_ipc(&self, request: LocalIpcRequest) -> Result<LocalIpcResponse> {
        let descriptor = self.resolve_descriptor()?;
        let env = AuthenticatedIpcEnvelope {
            ipc_token: descriptor.ipc_token.clone(),
            request,
        };

        let had_pooled = if let Some(mut pooled) =
            self.take_pooled_stream(descriptor.addr, &descriptor.ipc_token)
        {
            if write_frame(&mut pooled, &env).await.is_ok()
                && let Ok(resp) = read_frame::<_, LocalIpcResponse>(&mut pooled).await
            {
                self.return_pooled_stream(descriptor.addr, descriptor.ipc_token, pooled);
                return Ok(resp);
            }
            true
        } else {
            false
        };

        if had_pooled {
            *self.desc_cache.lock() = None;
        }
        let mut fresh_desc = self.resolve_descriptor()?;
        let mut stream = match TcpStream::connect(fresh_desc.addr).await {
            Ok(s) => s,
            Err(_) => {
                // Force cache invalidation in case `hub.json` rotated within the same coarse mtime quantum
                *self.desc_cache.lock() = None;
                fresh_desc = self.resolve_descriptor()?;
                TcpStream::connect(fresh_desc.addr).await.with_context(|| {
                    "failed connecting to local ZeroTwo IPC Hub — ensure ZeroTwo GUI or `zerotwo-cli host` is running"
                })?
            }
        };
        let fresh_env = AuthenticatedIpcEnvelope {
            ipc_token: fresh_desc.ipc_token.clone(),
            request: env.request,
        };
        let _ = stream.set_nodelay(true);
        write_frame(&mut stream, &fresh_env).await?;
        let resp: LocalIpcResponse = read_frame(&mut stream).await?;
        self.return_pooled_stream(fresh_desc.addr, fresh_desc.ipc_token, stream);
        Ok(resp)
    }

    pub async fn query_status(
        &self,
    ) -> Result<(bool, Option<String>, Option<String>, Option<CandidateKind>)> {
        let resp = self.exchange_ipc(LocalIpcRequest::GetStatus).await?;
        match resp {
            LocalIpcResponse::Status {
                connected,
                device_name,
                remote_addr,
                candidate_kind,
            } => Ok((connected, device_name, remote_addr, candidate_kind)),
            LocalIpcResponse::Error { message } => Err(anyhow!(message)),
            other => Err(anyhow!("unexpected IPC status response: {other:?}")),
        }
    }
}

impl RemoteBackend for LocalIpcBackend {
    fn performance(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<PerformanceSnapshot>> + Send + '_>> {
        Box::pin(async move {
            match self.exchange_ipc(LocalIpcRequest::GetPerformance).await? {
                LocalIpcResponse::Performance { snapshot } => Ok(*snapshot),
                LocalIpcResponse::Error { message } => Err(anyhow!(message)),
                _ => Err(anyhow!("unexpected performance response")),
            }
        })
    }

    fn call_rpc<'a>(
        &'a self,
        req: RpcRequest,
    ) -> Pin<Box<dyn Future<Output = Result<RpcResponse>> + Send + 'a>> {
        Box::pin(async move {
            let resp = self
                .exchange_ipc(LocalIpcRequest::ForwardRpc { request: req })
                .await?;
            match resp {
                LocalIpcResponse::Rpc { response } => Ok(response),
                LocalIpcResponse::Error { message } => Err(anyhow!(message)),
                other => Err(anyhow!("unexpected IPC response: {other:?}")),
            }
        })
    }
}
