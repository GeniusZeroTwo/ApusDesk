//! `zerotwo-cli`: Controller CLI, `stdio` MCP Server, and Local IPC Session Bridge Hub.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use serde_json::json;
use tracing_subscriber::EnvFilter;
use zerotwo_mcp::{
    DirectQuicBackend, LocalIpcBackend, LocalIpcHub, RemoteBackend, default_hub_descriptor_path,
    serve_mcp_stdio,
};
use zerotwo_net::{
    NodeIdentity, VirtualMeshConfig, ZeroTwoClientSession, ZeroTwoEndpoint, discover_lan_peers,
    load_persisted_mesh_settings,
};
use zerotwo_proto::{
    ActionSource, ConnectionTicket, CoordSpace, DEFAULT_LAN_DISCOVERY_PORT, ImageFormat,
    KeyboardCommand, MouseButtonKind, MouseCommand, RpcRequest, RpcResponse, now_unix_ms,
};
use zerotwo_update::{
    HotUpdateClient, UpdateCheckError, UpdateCheckErrorKind, UpdateCheckReport, UpdateClientConfig,
    VerifiedPendingUpdate, default_update_config_dir, generate_pq_keypair,
    normalize_https_base_url,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliKillSwitchAction {
    Status,
    Trip,
    Reset,
}

#[derive(Debug, Subcommand)]
enum UpdateCommands {
    /// Check Cloudflare Pages (`dl.alienware.eu.org`) / GitHub Releases for a newer PQ-signed ApusDesk release.
    Check {
        #[arg(long)]
        mirror: Option<String>,
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Generate a fresh NIST FIPS 204 ML-DSA-65 post-quantum update signing keypair.
    Keygen,
}

#[derive(Debug, Parser)]
#[command(
    name = "zerotwo-cli",
    version,
    about = "ZeroTwo P2P QUIC Remote Control CLI, MCP stdio Bridge & Local IPC Hub"
)]
struct Cli {
    #[command(flatten)]
    target: TargetOpts,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, ClapArgs)]
struct TargetOpts {
    /// Shareable `ad1_...` connection ticket printed by `zerotwo-daemon`.
    #[arg(long, global = true, env = "ZEROTWO_TICKET")]
    ticket: Option<String>,

    /// Direct Virtual Overlay IP (`100.x.y.z:19020` Tailscale / ZeroTier / EasyTier / WireGuard) or LAN `IP:Port`.
    #[arg(long, global = true, env = "ZEROTWO_DIRECT")]
    direct: Option<SocketAddr>,

    /// Pairing token when connecting via `--direct`.
    #[arg(long, global = true, env = "ZEROTWO_TOKEN")]
    token: Option<String>,

    /// Optional expected TLS SHA-256 certificate fingerprint when connecting via `--direct`.
    #[arg(long, global = true, env = "ZEROTWO_FINGERPRINT")]
    fingerprint: Option<String>,

    /// Auto-discover an active `zerotwo-daemon` on the local network (LAN multicast/broadcast) with zero IP configuration.
    #[arg(long, global = true)]
    discover: bool,

    /// Optional hostname substring filter when auto-connecting via `--discover`.
    #[arg(long, global = true)]
    device: Option<String>,

    /// UDP port used for LAN zero-config discovery queries (`19021` by default).
    #[arg(long, global = true, default_value_t = DEFAULT_LAN_DISCOVERY_PORT)]
    discovery_port: u16,

    /// Accepted for compatibility; WSS is on by default for tickets.
    #[arg(long, global = true, hide = true, conflicts_with = "no_rendezvous")]
    rendezvous: bool,

    /// Dial only the addresses in the ticket without contacting the WSS service.
    #[arg(long, global = true)]
    no_rendezvous: bool,

    /// WSS signaling endpoint (defaults to the saved setting or built-in ApusDesk service).
    #[arg(long, global = true, env = "APUSDESK_SIGNAL_ENDPOINT")]
    signal_endpoint: Option<String>,

    /// Optional Virtual Mesh Subnet Isolation Key (defaults to saved GUI setting if omitted).
    #[arg(long, global = true, env = "ZEROTWO_MESH_KEY")]
    mesh_key: Option<String>,

    /// Path to Local IPC Hub descriptor (`~/.zerotwo/hub.json`) to share an active GUI/Host QUIC connection.
    #[arg(long, global = true, env = "ZEROTWO_IPC_HUB")]
    ipc_hub: Option<PathBuf>,

    /// Connection timeout in seconds.
    #[arg(long, global = true, default_value_t = 10)]
    timeout_secs: u64,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the official MCP (`rmcp`) Server over `stdio` for Claude / Cursor / Antigravity.
    Mcp,

    /// Establish a persistent P2P QUIC connection and run the Local IPC Hub (`~/.zerotwo/hub.json`)
    /// so `zerotwo-cli mcp` and local scripts share a single QUIC connection.
    Host,

    /// Probe local Virtual Overlay IPs (Tailscale/ZeroTier/EasyTier/WireGuard), LAN, IPv6, and STUN NAT mapping.
    NetProbe {
        #[arg(long)]
        no_stun: bool,
    },

    /// Auto-discover active `zerotwo-daemon` devices on the local network (LAN multicast/broadcast).
    Discover {
        #[arg(long, default_value_t = 700)]
        wait_ms: u64,
    },

    /// Measure P2P QUIC round-trip ping time.
    Ping,

    /// Fetch remote system info (monitors, DPI scale factors, virtual IPs, permissions, kill switch).
    Info,

    /// Capture a remote screenshot to a local file.
    Screenshot {
        #[arg(short, long, default_value = "screenshot.webp")]
        output: PathBuf,
        #[arg(long, default_value = "webp")]
        format: String,
        #[arg(long, default_value_t = 1568)]
        max_dim: u32,
        #[arg(long, default_value_t = 82)]
        quality: u8,
    },

    /// Click at `(x, y)` on the remote desktop.
    Click {
        #[arg(long)]
        x: f64,
        #[arg(long)]
        y: f64,
        /// `'screenshot'` (default) or `'logical'`.
        #[arg(long, default_value = "logical")]
        space: String,
        #[arg(long)]
        right: bool,
        #[arg(long)]
        double: bool,
    },

    /// Type Unicode / Chinese text on the remote desktop.
    Type {
        text: String,
        #[arg(long)]
        clipboard: bool,
    },

    /// List visible windows on the remote desktop.
    Windows,

    /// Inspect native UI Accessibility hierarchy on the remote desktop.
    UiTree {
        #[arg(long)]
        app: Option<String>,
        #[arg(long, default_value_t = 3)]
        depth: u8,
    },

    /// Execute a shell command on the remote computer.
    Exec {
        command: String,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(long, default_value_t = 30)]
        cmd_timeout: u64,
    },

    /// Query, trip, or reset the remote AI Emergency Kill Switch (`status`, `trip`, `reset`).
    KillSwitch {
        #[arg(
            value_enum,
            ignore_case = true,
            default_value_t = CliKillSwitchAction::Status
        )]
        action: CliKillSwitchAction,
        #[arg(long)]
        reason: Option<String>,
    },

    /// Check for post-quantum signed hot updates or generate an ML-DSA-65 release signing keypair.
    Update {
        #[command(subcommand)]
        action: UpdateCommands,
    },
}

async fn dial_p2p_session(opts: &TargetOpts, client_name: &str) -> Result<ZeroTwoClientSession> {
    let ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate()?)?;
    let saved_mesh = load_persisted_mesh_settings();
    let active_broker = opts
        .signal_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| saved_mesh.effective_broker());
    let active_mesh_key = opts
        .mesh_key
        .as_deref()
        .map(str::trim)
        .map(ToString::to_string)
        .unwrap_or(saved_mesh.mesh_key);
    let mesh_cfg = VirtualMeshConfig::new(&active_broker, &active_mesh_key);
    ep.set_virtual_mesh_config(mesh_cfg.clone());
    let timeout = Duration::from_secs(opts.timeout_secs.max(1));

    if let Some(direct_addr) = opts.direct {
        let tok = opts
            .token
            .as_deref()
            .ok_or_else(|| anyhow!("--token <PAIRING_TOKEN> is required when using --direct"))?;
        return ep
            .connect_direct(
                direct_addr,
                tok,
                opts.fingerprint.clone(),
                client_name,
                timeout,
            )
            .await;
    }

    if let Some(raw_ticket) = &opts.ticket {
        let ticket = ConnectionTicket::decode(raw_ticket)?;
        let broker_opt = (!opts.no_rendezvous).then_some(mesh_cfg.broker.as_str());
        let initial_sess = ep
            .connect_ticket_parallel(&ticket, broker_opt, true, client_name, timeout)
            .await?;
        return Ok(ep
            .maybe_upgrade_session_to_direct_p2p(
                initial_sess,
                &ticket.pairing_token,
                client_name,
            )
            .await);
    }

    if opts.discover || opts.device.is_some() {
        let tok = opts.token.as_deref().ok_or_else(|| {
            anyhow!("--token <PAIRING_TOKEN> is required when connecting via --discover")
        })?;
        let peers = discover_lan_peers(opts.discovery_port, Duration::from_millis(750)).await?;
        let matched = if let Some(filter) = &opts.device {
            let needle = filter.to_ascii_lowercase();
            peers
                .into_iter()
                .find(|p| p.device_name.to_ascii_lowercase().contains(&needle))
                .ok_or_else(|| {
                    anyhow!("no LAN ZeroTwo agent matching device '{filter}' discovered")
                })?
        } else {
            peers.into_iter().next().ok_or_else(|| {
                anyhow!("no active ZeroTwo agents discovered on the local network")
            })?
        };

        let expected_fp = opts
            .fingerprint
            .clone()
            .or_else(|| Some(matched.cert_fingerprint.clone()));
        let ticket = ConnectionTicket {
            version: 1,
            device_name: matched.device_name,
            cert_fingerprint: expected_fp,
            pairing_token: tok.to_string(),
            x25519_pubkey: None,
            rendezvous_room: None,
            rendezvous_broker: None,
            rendezvous_ns: None,
            candidates: matched.candidates,
            issued_at_unix_ms: now_unix_ms(),
        };
        return ep.connect_ticket(&ticket, client_name, timeout).await;
    }

    Err(anyhow!(
        "no target specified: pass --ticket <zt1_...>, --direct <VIRTUAL_IP:PORT> --token <TOKEN>, --discover --token <TOKEN>, or start Tauri GUI / `zerotwo-cli host` for automatic Local IPC sharing"
    ))
}

async fn resolve_backend(
    opts: &TargetOpts,
    client_name: &str,
    allow_deferred_ipc: bool,
) -> Result<Arc<dyn RemoteBackend>> {
    // 1. Explicit `--ipc-hub` file
    if let Some(hub_path) = &opts.ipc_hub {
        if allow_deferred_ipc {
            return Ok(Arc::new(LocalIpcBackend::dynamic(hub_path.clone())));
        }
        let ipc = LocalIpcBackend::from_descriptor_file(hub_path)?;
        return Ok(Arc::new(ipc));
    }

    // 2. Explicit `--direct`, `--ticket`, or `--discover` -> dial P2P QUIC directly
    if opts.direct.is_some() || opts.ticket.is_some() || opts.discover || opts.device.is_some() {
        let session = dial_p2p_session(opts, client_name).await?;
        tracing::info!(
            "Connected to '{}' via {} ({})",
            session.device_name(),
            session.winning_candidate().kind.display_label(),
            session.remote_addr()
        );
        return Ok(Arc::new(DirectQuicBackend::new(session)));
    }

    // 3. Auto-attach to default `~/.zerotwo/hub.json` shared by Tauri GUI or `zerotwo-cli host`!
    let default_hub = default_hub_descriptor_path();
    if allow_deferred_ipc {
        tracing::info!(
            "Using dynamic Local IPC Hub backend at {} (hot-reloads across GUI connects/restarts)",
            default_hub.display()
        );
        return Ok(Arc::new(LocalIpcBackend::dynamic(default_hub)));
    }

    if default_hub.exists() {
        let ipc = LocalIpcBackend::from_descriptor_file(&default_hub)?;
        if let Ok((true, dev, addr, _)) = ipc.query_status().await {
            tracing::info!(
                "Attached to local ZeroTwo IPC Hub -> device={:?} addr={:?}",
                dev,
                addr
            );
            return Ok(Arc::new(ipc));
        }
    }

    Err(anyhow!(
        "No remote target configured and no active Local IPC Hub found at {}. Provide --ticket <zt1_...> or --direct <IP:PORT> --token <TOKEN>.",
        default_hub.display()
    ))
}

#[tokio::main]
async fn main() -> Result<()> {
    // Always write logs to stderr so `zerotwo-cli mcp` stdout stays strictly clean JSON-RPC!
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::NetProbe { no_stun } => {
            let ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate()?)?;
            let (candidates, stun) = ep.gather_candidates(!no_stun, None).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "local_bound_port": ep.bound_port()?,
                    "dual_stack_ipv6": ep.punch_socket().is_dual_stack_ipv6(),
                    "symmetric_nat_hint": stun.symmetric_nat_hint,
                    "candidates": candidates,
                }))?
            );
            return Ok(());
        }

        Commands::Discover { wait_ms } => {
            let peers = discover_lan_peers(
                cli.target.discovery_port,
                Duration::from_millis(wait_ms.clamp(80, 10_000)),
            )
            .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "count": peers.len(),
                    "peers": peers,
                }))?
            );
            return Ok(());
        }

        Commands::Update { action } => {
            match action {
                UpdateCommands::Keygen => {
                    let mat = generate_pq_keypair()?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "algorithm": "ml-dsa-65",
                            "signing_seed_hex": &*mat.seed_hex,
                            "public_key_b64": mat.public_key_b64,
                            "public_key_fingerprint": mat.public_key_fingerprint,
                        }))?
                    );
                }
                UpdateCommands::Check { mirror, pubkey } => {
                    let mut cfg = UpdateClientConfig::production(
                        env!("CARGO_PKG_VERSION"),
                        default_update_config_dir(),
                    )?;
                    if let Some(m) = mirror {
                        if m.trim().is_empty() {
                            cfg.custom_mirror_base_url = None;
                        } else {
                            cfg.custom_mirror_base_url = Some(normalize_https_base_url(&m)?);
                        }
                    }
                    if let Some(pk) = pubkey {
                        cfg.trusted_pubkey_b64 = pk;
                    }
                    let platform = cfg.platform_key.clone();
                    let client = HotUpdateClient::new(cfg)?;
                    let out = format_cli_update_check_output(
                        client.check_for_updates().await,
                        &platform,
                    )?;
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
            }
            return Ok(());
        }

        Commands::Mcp => {
            let backend = resolve_backend(&cli.target, "apusdesk-mcp", true).await?;
            serve_mcp_stdio(backend).await?;
            return Ok(());
        }

        Commands::Host => {
            let session = dial_p2p_session(&cli.target, "apusdesk-ipc-host").await?;
            let hub_path = cli
                .target
                .ipc_hub
                .clone()
                .unwrap_or_else(default_hub_descriptor_path);
            let hub = LocalIpcHub::start(Some(session.clone()), hub_path.clone()).await?;
            eprintln!("==================================================================");
            eprintln!("  ApusDesk Local IPC Session Hub Active");
            eprintln!("  Remote Device : {}", session.device_name());
            eprintln!(
                "  Active Path   : {} ({})",
                session.winning_candidate().kind.display_label(),
                session.remote_addr()
            );
            eprintln!("  IPC Hub File  : {}", hub.descriptor_path().display());
            eprintln!("  MCP Command   : ApusDesk mcp");
            eprintln!("==================================================================");
            wait_for_termination_signal().await;
            hub.shutdown();
            session.close("host_shutdown");
            return Ok(());
        }

        other_cmd => {
            let backend = resolve_backend(&cli.target, "apusdesk-cli", false).await?;
            run_oneshot_cli(backend, other_cmd).await?;
        }
    }

    Ok(())
}

fn format_cli_update_check_output(
    outcome: Result<(UpdateCheckReport, Option<VerifiedPendingUpdate>)>,
    platform: &str,
) -> Result<serde_json::Value> {
    match outcome {
        Ok((report, _)) => Ok(serde_json::to_value(report)?),
        Err(err) => {
            if let Some(uc) = err.downcast_ref::<UpdateCheckError>()
                && uc.kind == UpdateCheckErrorKind::NoPublishedManifest
            {
                let cur_ver = uc
                    .current_version
                    .as_deref()
                    .unwrap_or(env!("CARGO_PKG_VERSION"));
                return Ok(json!({
                    "current_version": cur_ver,
                    "latest_version": null,
                    "update_available": false,
                    "manifest_published": false,
                    "platform": platform,
                    "message": uc.user_message,
                }));
            }
            Err(err)
        }
    }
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

async fn run_oneshot_cli(backend: Arc<dyn RemoteBackend>, cmd: Commands) -> Result<()> {
    match cmd {
        Commands::Ping => {
            let t0 = now_unix_ms();
            let resp = backend
                .call_rpc(RpcRequest::Ping { client_time_ms: t0 })
                .await?;
            let rtt_ms = now_unix_ms().saturating_sub(t0);
            match resp {
                RpcResponse::Pong { agent_time_ms, .. } => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "rtt_ms": rtt_ms,
                            "agent_time_ms": agent_time_ms,
                        }))?
                    );
                }
                other => anyhow::bail!("unexpected Ping response: {other:?}"),
            }
        }

        Commands::Info => match backend.call_rpc(RpcRequest::GetSystemInfo).await? {
            RpcResponse::SystemInfo(info) => {
                println!("{}", serde_json::to_string_pretty(&info)?);
            }
            RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
            other => anyhow::bail!("unexpected response: {other:?}"),
        },

        Commands::Screenshot {
            output,
            format,
            max_dim,
            quality,
        } => {
            let fmt = match format.to_ascii_lowercase().as_str() {
                "webp" => ImageFormat::Webp,
                "jpg" | "jpeg" => ImageFormat::Jpeg,
                "png" => ImageFormat::Png,
                other => anyhow::bail!("unsupported format '{other}'"),
            };
            match backend
                .call_rpc(RpcRequest::CaptureScreen {
                    monitor_id: None,
                    max_dimension: Some(max_dim),
                    format: fmt,
                    quality,
                })
                .await?
            {
                RpcResponse::ScreenFrame {
                    image_bytes,
                    image_width,
                    image_height,
                    scale_factor,
                    ..
                } => {
                    fs::write(&output, &image_bytes)
                        .with_context(|| format!("failed writing {}", output.display()))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "saved_to": output,
                            "width": image_width,
                            "height": image_height,
                            "bytes": image_bytes.len(),
                            "scale_factor": scale_factor,
                        }))?
                    );
                }
                RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
                other => anyhow::bail!("unexpected response: {other:?}"),
            }
        }

        Commands::Click {
            x,
            y,
            space,
            right,
            double,
        } => {
            let coord_space = if space.eq_ignore_ascii_case("screenshot") {
                CoordSpace::Screenshot
            } else {
                CoordSpace::Logical
            };
            let button = if right {
                MouseButtonKind::Right
            } else {
                MouseButtonKind::Left
            };
            match backend
                .call_rpc(RpcRequest::MouseAction {
                    command: MouseCommand::Click {
                        x,
                        y,
                        button,
                        double,
                        coord_space,
                        monitor_id: None,
                    },
                    source: ActionSource::Cli,
                })
                .await?
            {
                RpcResponse::MouseOk {
                    mapped_logical_x,
                    mapped_logical_y,
                } => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "mapped_logical_x": mapped_logical_x,
                            "mapped_logical_y": mapped_logical_y,
                        }))?
                    );
                }
                RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
                other => anyhow::bail!("unexpected response: {other:?}"),
            }
        }

        Commands::Type { text, clipboard } => {
            match backend
                .call_rpc(RpcRequest::KeyboardAction {
                    command: KeyboardCommand::TypeText {
                        text,
                        prefer_clipboard: clipboard,
                    },
                    source: ActionSource::Cli,
                })
                .await?
            {
                RpcResponse::KeyboardOk => println!(r#"{{"ok":true}}"#),
                RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
                other => anyhow::bail!("unexpected response: {other:?}"),
            }
        }

        Commands::Windows => match backend.call_rpc(RpcRequest::ListWindows).await? {
            RpcResponse::WindowList { windows } => {
                println!("{}", serde_json::to_string_pretty(&windows)?);
            }
            RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
            other => anyhow::bail!("unexpected response: {other:?}"),
        },

        Commands::UiTree { app, depth } => {
            match backend
                .call_rpc(RpcRequest::InspectUiTree {
                    app_name: app,
                    max_depth: depth,
                })
                .await?
            {
                RpcResponse::UiTree {
                    app_name,
                    window_title,
                    nodes,
                } => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "app_name": app_name,
                            "window_title": window_title,
                            "nodes": nodes,
                        }))?
                    );
                }
                RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
                other => anyhow::bail!("unexpected response: {other:?}"),
            }
        }

        Commands::Exec {
            command,
            cwd,
            cmd_timeout,
        } => {
            match backend
                .call_rpc(RpcRequest::ExecShell {
                    command,
                    cwd,
                    timeout_secs: cmd_timeout,
                    max_output_bytes: None,
                    source: ActionSource::Cli,
                })
                .await?
            {
                RpcResponse::ShellOutput {
                    exit_code,
                    stdout,
                    stderr,
                    timed_out,
                    truncated,
                } => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "exit_code": exit_code,
                            "timed_out": timed_out,
                            "truncated": truncated,
                            "stdout": stdout,
                            "stderr": stderr,
                        }))?
                    );
                }
                RpcResponse::Error { code, message } => anyhow::bail!("[{code}] {message}"),
                other => anyhow::bail!("unexpected response: {other:?}"),
            }
        }

        Commands::KillSwitch { action, reason } => match action {
            CliKillSwitchAction::Status => {
                match backend.call_rpc(RpcRequest::GetSystemInfo).await? {
                    RpcResponse::SystemInfo(info) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "tripped": info.kill_switch_tripped,
                                "reason": info.kill_switch_reason,
                            }))?
                        );
                    }
                    other => anyhow::bail!("unexpected response: {other:?}"),
                }
            }
            CliKillSwitchAction::Trip | CliKillSwitchAction::Reset => {
                let tripped = matches!(action, CliKillSwitchAction::Trip);
                match backend
                    .call_rpc(RpcRequest::SetKillSwitch {
                        tripped,
                        reason,
                        source: ActionSource::Cli,
                    })
                    .await?
                {
                    RpcResponse::KillSwitchState { tripped, reason } => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "tripped": tripped,
                                "reason": reason,
                            }))?
                        );
                    }
                    other => anyhow::bail!("unexpected response: {other:?}"),
                }
            }
        },

        Commands::Mcp
        | Commands::Host
        | Commands::NetProbe { .. }
        | Commands::Discover { .. }
        | Commands::Update { .. } => {
            unreachable!()
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_cli_strictly_validates_actions_and_rejects_typos() {
        // Default omitted action -> Status
        let default_cli = Cli::try_parse_from(["zerotwo-cli", "kill-switch"]).unwrap();
        assert!(matches!(
            default_cli.command,
            Commands::KillSwitch {
                action: CliKillSwitchAction::Status,
                ..
            }
        ));

        // Valid case-insensitive actions: status, trip, reset
        for (raw, expected) in [
            ("status", CliKillSwitchAction::Status),
            ("STATUS", CliKillSwitchAction::Status),
            ("trip", CliKillSwitchAction::Trip),
            ("TRIP", CliKillSwitchAction::Trip),
            ("reset", CliKillSwitchAction::Reset),
            ("Reset", CliKillSwitchAction::Reset),
        ] {
            let parsed = Cli::try_parse_from(["zerotwo-cli", "kill-switch", raw]).unwrap();
            match parsed.command {
                Commands::KillSwitch { action, .. } => assert_eq!(action, expected),
                other => panic!("unexpected command: {other:?}"),
            }
        }

        // Typos or unknown actions MUST fail parsing instead of silently disarming as `tripped = false`!
        for bad in ["stop", "trp", "halt", "off", "false", "disarm", ""] {
            assert!(
                Cli::try_parse_from(["zerotwo-cli", "kill-switch", bad]).is_err(),
                "unrecognized kill-switch action '{bad}' must be rejected"
            );
        }
    }

    #[test]
    fn lan_discover_cli_flags_parse_cleanly() {
        let scan = Cli::try_parse_from(["zerotwo-cli", "discover", "--wait-ms", "500"]).unwrap();
        assert!(matches!(scan.command, Commands::Discover { wait_ms: 500 }));

        let auto_dial = Cli::try_parse_from([
            "zerotwo-cli",
            "--discover",
            "--device",
            "mac-studio",
            "--token",
            "secret123",
            "info",
        ])
        .unwrap();
        assert!(auto_dial.target.discover);
        assert_eq!(auto_dial.target.device.as_deref(), Some("mac-studio"));
        assert!(matches!(auto_dial.command, Commands::Info));
    }

    #[test]
    fn update_cli_subcommands_parse_cleanly() {
        let kg = Cli::try_parse_from(["zerotwo-cli", "update", "keygen"]).unwrap();
        assert!(matches!(
            kg.command,
            Commands::Update {
                action: UpdateCommands::Keygen
            }
        ));

        let chk = Cli::try_parse_from([
            "zerotwo-cli",
            "update",
            "check",
            "--mirror",
            "https://dl.alienware.eu.org",
            "--pubkey",
            "pk_b64",
        ])
        .unwrap();
        match chk.command {
            Commands::Update {
                action: UpdateCommands::Check { mirror, pubkey },
            } => {
                assert_eq!(mirror.as_deref(), Some("https://dl.alienware.eu.org"));
                assert_eq!(pubkey.as_deref(), Some("pk_b64"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_update_check_formats_no_published_manifest_as_clean_json_and_fails_on_security() {
        let no_pub = Err(anyhow::Error::new(UpdateCheckError {
            kind: UpdateCheckErrorKind::NoPublishedManifest,
            current_version: Some("0.8.1".into()),
            user_message: "暂无可用更新，当前已是最新版本 v0.8.1".into(),
            technical_details: vec![
                "dl.alienware.eu.org: HTTP 522".into(),
                "github.com: HTTP 404".into(),
            ],
        }));
        let val = format_cli_update_check_output(no_pub, "macos-arm64")
            .expect("NoPublishedManifest should exit 0 with clean JSON");
        assert_eq!(val["current_version"], "0.8.1");
        assert!(val["latest_version"].is_null());
        assert_eq!(val["update_available"], false);
        assert_eq!(val["manifest_published"], false);
        assert_eq!(val["platform"], "macos-arm64");
        assert_eq!(val["message"], "暂无可用更新，当前已是最新版本 v0.8.1");
        assert!(val.get("signature_algorithm").is_none());

        let sec_err = Err(anyhow::Error::new(UpdateCheckError {
            kind: UpdateCheckErrorKind::SecurityVerificationFailed,
            current_version: Some("0.8.1".into()),
            user_message: "更新安全校验未通过（签名校验未通过）".into(),
            technical_details: vec![],
        }));
        assert!(
            format_cli_update_check_output(sec_err, "macos-arm64").is_err(),
            "SecurityVerificationFailed must exit non-zero"
        );
    }
}
