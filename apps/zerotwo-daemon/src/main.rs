//! `zerotwo-daemon`: Zero-CLI automatic controlled-side P2P QUIC + AI MCP Agent.
//!
//! Double-clicking `zerotwo-daemon(.exe)` with zero arguments automatically:
//! 1. Listens on UDP `19020` with Serverless X25519 WSS NAT Hole Punching (`rendezvous`) enabled.
//! 2. Loads/persists fixed device TLS identity & 16-char pairing token (`~/.zerotwo/`).
//! 3. Copies the `zt1_...` P2P Connection Ticket to clipboard & writes `ZeroTwo-Connection-Info.txt`.
//! 4. Registers silent `--background` OS login auto-start on Windows (`HKCU\...\Run`).

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use serde_json::json;
use tracing_subscriber::EnvFilter;
use zerotwo_agent::{
    AgentConfig, AgentCore,
    autohost::{
        LocalAgentDescriptor, default_config_dir, is_autostart_enabled, load_or_create_token,
        load_persisted_mesh_settings, save_local_agent_artifacts, set_autostart_enabled,
    },
    detect_hostname,
};
use zerotwo_control::{
    HostStatusOverlayProcess, INTERNAL_OVERLAY_HELPER_FLAG, KillSwitch, check_platform_permissions,
    init_platform_dpi_awareness, request_screen_capture_permission,
    run_native_overlay_helper_from_stdin, spawn_physical_kill_switch_monitor,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_STUN_SERVERS, LanAdvertiseConfig, LanDiscoveryResponder, NodeIdentity,
    VirtualMeshConfig, ZeroTwoEndpoint, connect_signaling, public_signal_address,
};
use zerotwo_proto::{
    AgentEventKind, CandidateKind, DEFAULT_AGENT_PORT, DEFAULT_LAN_DISCOVERY_PORT, PermissionLevel,
    QUIC_CLOSE_CODE_HOST_SHUTDOWN, QUIC_CLOSE_REASON_HOST_SHUTDOWN, now_unix_ms,
};

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn FreeConsole() -> i32;
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PermissionArg {
    Full,
    Input,
    Observe,
}

impl From<PermissionArg> for PermissionLevel {
    fn from(val: PermissionArg) -> Self {
        match val {
            PermissionArg::Full => PermissionLevel::FullAccess,
            PermissionArg::Input => PermissionLevel::ControlInput,
            PermissionArg::Observe => PermissionLevel::ObserveOnly,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "zerotwo-daemon",
    version,
    about = "ZeroTwo Controlled-Side P2P QUIC Remote Desktop & AI MCP Agent (Zero-CLI Auto Mode)"
)]
struct Args {
    /// UDP port to bind for QUIC P2P, LAN, Virtual Overlay IP, and STUN hole punching (`19020` by default).
    #[arg(short, long, default_value_t = DEFAULT_AGENT_PORT, env = "ZEROTWO_PORT")]
    port: u16,

    /// Pairing secret token required to authenticate sessions (auto-generated & persisted if omitted).
    #[arg(short, long, env = "ZEROTWO_TOKEN")]
    token: Option<String>,

    /// Maximum remote permission level granted to authenticated controllers.
    #[arg(long, value_enum, default_value_t = PermissionArg::Full, env = "ZEROTWO_PERMISSION")]
    permission: PermissionArg,

    /// Skip public STUN Binding probes (use for strictly offline LAN / Virtual Overlay IP environments).
    #[arg(long)]
    no_stun: bool,

    /// Accepted for compatibility; WSS is on by default.
    #[arg(long, hide = true, conflicts_with = "no_rendezvous")]
    rendezvous: bool,

    /// Disable serverless X25519 WSS rendezvous listener (LAN / Virtual Overlay IP direct only).
    #[arg(long)]
    no_rendezvous: bool,

    /// WSS signaling endpoint (defaults to the saved setting or built-in ApusDesk service).
    #[arg(long, env = "APUSDESK_SIGNAL_ENDPOINT")]
    signal_endpoint: Option<String>,

    /// Optional Virtual Mesh Subnet Isolation Key (must match controller if non-empty).
    #[arg(long, env = "ZEROTWO_MESH_KEY")]
    mesh_key: Option<String>,

    /// Trigger macOS system TCC dialog requesting Screen Recording permission at startup.
    #[arg(long)]
    request_permissions: bool,

    /// Path to persistent TLS + X25519 identity file.
    #[arg(long)]
    identity_file: Option<PathBuf>,

    /// Output startup ticket and discovered endpoints as single-line JSON on stdout.
    #[arg(long)]
    json: bool,

    /// Disable automatic local-network (LAN multicast/broadcast) zero-config device advertisement.
    #[arg(long)]
    no_lan_discovery: bool,

    /// UDP port used for LAN zero-config discovery queries (`19021` by default).
    #[arg(long, default_value_t = DEFAULT_LAN_DISCOVERY_PORT)]
    discovery_port: u16,

    /// Disable the native controlled-host top floating status indicator bar.
    #[arg(long)]
    no_overlay: bool,

    /// Run silently in the background (detaches console window on Windows; used by OS login auto-start).
    #[arg(long)]
    background: bool,

    /// Explicitly register OS login auto-start (`HKCU\...\Run` on Windows, `LaunchAgents` on macOS).
    #[arg(long)]
    autostart: bool,

    /// Skip automatic OS login auto-start registration and clipboard copy.
    #[arg(long)]
    no_autostart: bool,

    /// Remove OS login auto-start registration and exit.
    #[arg(long)]
    uninstall_autostart: bool,
}

fn main() -> Result<()> {
    // Must execute on the raw OS Main Thread before starting Tokio when running as the AppKit/Win32 overlay helper!
    if std::env::args().any(|a| a == INTERNAL_OVERLAY_HELPER_FLAG) {
        std::process::exit(run_native_overlay_helper_from_stdin());
    }

    // Detach console window immediately when launched silently at Windows login (`--background`)
    #[cfg(target_os = "windows")]
    if std::env::args().any(|a| a == "--background") {
        unsafe {
            let _ = FreeConsole();
        }
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed building Tokio runtime")?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    init_platform_dpi_awareness();
    let args = Args::parse();

    if args.uninstall_autostart {
        set_autostart_enabled(false)?;
        eprintln!("ApusDesk login auto-start removed.");
        return Ok(());
    }

    if args.request_permissions {
        let _ = request_screen_capture_permission();
    }

    let is_standard_daemon_run =
        !args.json && args.identity_file.is_none() && args.port == DEFAULT_AGENT_PORT;

    // Automatically register silent OS login auto-start on Windows default double-click (or when `--autostart` is passed)
    if (args.autostart
        || (cfg!(target_os = "windows") && is_standard_daemon_run && !args.no_autostart))
        && let Err(e) = set_autostart_enabled(true)
    {
        tracing::warn!("Could not register login auto-start: {e:#}");
    }

    let cfg_dir = default_config_dir();
    let identity_path = args
        .identity_file
        .unwrap_or_else(|| cfg_dir.join("agent_identity.json"));
    let identity = NodeIdentity::load_or_generate(&identity_path)
        .context("failed loading or generating node identity")?;

    let pairing_token = match args.token {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => load_or_create_token(&cfg_dir.join("agent_token"))?,
    };

    let saved_mesh = load_persisted_mesh_settings();
    let active_broker = args
        .signal_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| saved_mesh.effective_broker());
    let active_mesh_key = args
        .mesh_key
        .as_deref()
        .map(str::trim)
        .map(ToString::to_string)
        .unwrap_or(saved_mesh.mesh_key);
    let mesh_cfg = VirtualMeshConfig::new(&active_broker, &active_mesh_key);

    let endpoint = ZeroTwoEndpoint::bind(args.port, identity.clone())?;
    endpoint.set_virtual_mesh_config(mesh_cfg.clone());
    let bound_port = endpoint.bound_port()?;
    let hostname = detect_hostname();

    let (candidates, stun_report) = endpoint.gather_candidates(!args.no_stun, None).await?;
    let mut ticket = endpoint.build_synced_ticket(&hostname, &pairing_token, candidates.clone());
    if args.no_rendezvous {
        ticket.rendezvous_broker = None;
        ticket.rendezvous_ns = None;
        ticket.rendezvous_room = None;
        ticket.x25519_pubkey = None;
    }
    let encoded_ticket = ticket.encode()?;

    let mut rendezvous_active = false;
    let mut responder_task = None;
    if !args.no_rendezvous {
        let start_signal = async {
            let transport = connect_signaling(&mesh_cfg.broker, endpoint.identity(), None)?;
            endpoint
                .spawn_rendezvous_responder(transport, hostname.clone(), !args.no_stun)
                .await
        };
        match start_signal.await {
            Ok(responder) => {
                responder_task = Some(responder);
                rendezvous_active = true;
                tracing::info!(
                    "Serverless X25519 rendezvous active on {} (room {})",
                    public_signal_address(&mesh_cfg.broker).unwrap_or_default(),
                    identity.rendezvous_room
                );
            }
            Err(e) => {
                tracing::warn!("WSS signaling unavailable, direct connections still active: {e:#}");
            }
        }
    }

    let perms = check_platform_permissions();

    if is_standard_daemon_run {
        let desc = LocalAgentDescriptor {
            pid: std::process::id(),
            hostname: hostname.clone(),
            bound_port,
            pairing_token: pairing_token.clone(),
            cert_fingerprint: identity.fingerprint_hex.clone(),
            rendezvous_enabled: rendezvous_active,
            rendezvous_room: identity.rendezvous_room.clone(),
            symmetric_nat_hint: stun_report.symmetric_nat_hint,
            screen_recording_granted: perms.screen_recording_granted,
            accessibility_granted: perms.accessibility_granted,
            candidates: candidates.clone(),
            ticket: encoded_ticket.clone(),
            updated_at_ms: now_unix_ms(),
        };
        save_local_agent_artifacts(&desc, true);
    }

    let mut copied_to_clipboard = false;
    if is_standard_daemon_run
        && !args.background
        && !args.no_autostart
        && let Ok(mut cb) = arboard::Clipboard::new()
        && cb.set_text(encoded_ticket.clone()).is_ok()
    {
        copied_to_clipboard = true;
    }

    if args.json {
        let payload = json!({
            "hostname": hostname,
            "bound_port": bound_port,
            "cert_fingerprint": identity.fingerprint_hex,
            "pairing_token": pairing_token,
            "permission": PermissionLevel::from(args.permission),
            "rendezvous_enabled": rendezvous_active,
            "screen_recording_granted": perms.screen_recording_granted,
            "accessibility_granted": perms.accessibility_granted,
            "symmetric_nat_hint": stun_report.symmetric_nat_hint,
            "candidates": candidates,
            "ticket": encoded_ticket,
        });
        println!("{}", serde_json::to_string(&payload)?);
    } else if !args.background {
        let autostart_on = is_autostart_enabled();
        eprintln!("==================================================================");
        eprintln!("  ApusDesk P2P QUIC + AI MCP Agent (AUTO-READY) | Host: {hostname}");
        eprintln!("==================================================================");
        eprintln!("  UDP Listen Port   : {bound_port}");
        eprintln!(
            "  P2P Rendezvous    : {}",
            if rendezvous_active {
                "ACTIVE (Zero-Config Cross-NAT Hole Punching)"
            } else {
                "Disabled (Direct IP / LAN Only)"
            }
        );
        eprintln!(
            "  Login Auto-Start  : {}",
            if autostart_on {
                "ENABLED (Starts silently in background on login)"
            } else {
                "Not registered (pass --autostart to enable)"
            }
        );
        eprintln!(
            "  Permission Mode   : {:?}",
            PermissionLevel::from(args.permission)
        );
        eprintln!("  Pairing Token     : {pairing_token}");
        eprintln!("  TLS SHA-256 Pin   : {}", identity.fingerprint_hex);
        if cfg!(target_os = "macos") {
            eprintln!(
                "  macOS Permissions : ScreenRecording={} | Accessibility={}",
                if perms.screen_recording_granted {
                    "GRANTED"
                } else {
                    "MISSING (enable in System Settings)"
                },
                if perms.accessibility_granted {
                    "GRANTED"
                } else {
                    "MISSING (enable in System Settings)"
                }
            );
        }
        eprintln!("------------------------------------------------------------------");
        eprintln!("  Discovered P2P & Virtual Overlay Endpoints:");
        for c in &candidates {
            eprintln!("    - {:<34} {}", c.kind.display_label(), c.addr);
        }
        let virtual_cands: Vec<_> = candidates
            .iter()
            .filter(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            .collect();
        if !virtual_cands.is_empty() {
            eprintln!("------------------------------------------------------------------");
            eprintln!("  Virtual Overlay Direct Connect (Zero-Signaling / Symmetric-NAT Bypass):");
            for vc in virtual_cands {
                eprintln!("    IP:Port = {}   |   Token = {}", vc.addr, pairing_token);
            }
        } else if stun_report.symmetric_nat_hint {
            eprintln!("  [!] Symmetric NAT detected on IPv4. If remote peer is also behind");
            eprintln!("      Symmetric NAT without IPv6, enable Tailscale/ZeroTier/EasyTier!");
        }
        eprintln!("------------------------------------------------------------------");
        eprintln!("  Connection Ticket:");
        println!("{encoded_ticket}");
        if copied_to_clipboard {
            eprintln!(
                "  [OK] Ticket automatically copied to clipboard & saved to ApusDesk-Connection-Info.txt!"
            );
        } else if is_standard_daemon_run {
            eprintln!("  [OK] Connection details saved to ApusDesk-Connection-Info.txt!");
        }
        eprintln!("==================================================================");
    }

    let daemon_hostname_ka = hostname.clone();
    let daemon_token_ka = pairing_token.clone();
    let mut agent_cfg = AgentConfig::new(pairing_token, args.permission.into(), bound_port);
    agent_cfg.hostname = hostname.clone();
    agent_cfg.allow_ipv6 = endpoint.punch_socket().is_dual_stack_ipv6();

    let stun_keepalive_task = if !args.no_stun {
        let ka_ep = endpoint.clone();
        let ka_id_fp = identity.fingerprint_hex.clone();
        let ka_room = identity.rendezvous_room.clone();
        let ka_no_rv = args.no_rendezvous;
        let mut last_primary_stun = stun_report.primary_addr;
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(25));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let fresh_stun = ka_ep
                    .punch_socket()
                    .probe_stun_servers(
                        DEFAULT_PUBLIC_STUN_SERVERS,
                        std::time::Duration::from_millis(650),
                    )
                    .await;
                if is_standard_daemon_run
                    && fresh_stun.primary_addr.is_some()
                    && fresh_stun.primary_addr != last_primary_stun
                    && let Ok((fresh_cands, synced_stun)) =
                        ka_ep.gather_candidates(true, None).await
                {
                    last_primary_stun = synced_stun.primary_addr;
                    let mut rebuilt = ka_ep.build_synced_ticket(
                        &daemon_hostname_ka,
                        &daemon_token_ka,
                        fresh_cands.clone(),
                    );
                    if ka_no_rv {
                        rebuilt.rendezvous_broker = None;
                        rebuilt.rendezvous_ns = None;
                        rebuilt.rendezvous_room = None;
                        rebuilt.x25519_pubkey = None;
                    }
                    if let Ok(enc) = rebuilt.encode() {
                        let cur_perms = check_platform_permissions();
                        let updated_desc = LocalAgentDescriptor {
                            pid: std::process::id(),
                            hostname: daemon_hostname_ka.clone(),
                            bound_port,
                            pairing_token: daemon_token_ka.clone(),
                            cert_fingerprint: ka_id_fp.clone(),
                            rendezvous_enabled: rendezvous_active,
                            rendezvous_room: ka_room.clone(),
                            symmetric_nat_hint: synced_stun.symmetric_nat_hint,
                            screen_recording_granted: cur_perms.screen_recording_granted,
                            accessibility_granted: cur_perms.accessibility_granted,
                            candidates: fresh_cands,
                            ticket: enc,
                            updated_at_ms: now_unix_ms(),
                        };
                        save_local_agent_artifacts(&updated_desc, true);
                    }
                }
            }
        }))
    } else {
        None
    };

    let lan_responder = if !args.no_lan_discovery {
        match LanDiscoveryResponder::spawn(LanAdvertiseConfig {
            discovery_port: args.discovery_port,
            device_name: hostname,
            quic_port: bound_port,
            cert_fingerprint: identity.fingerprint_hex.clone(),
            permission: args.permission.into(),
            allow_ipv6: agent_cfg.allow_ipv6,
        }) {
            Ok(resp) => {
                tracing::info!(
                    "LAN zero-config auto-discovery active on UDP port {}",
                    resp.bound_port()
                );
                Some(resp)
            }
            Err(e) => {
                tracing::warn!("LAN zero-config discovery responder unavailable: {e:#}");
                None
            }
        }
    } else {
        None
    };

    let kill_switch = KillSwitch::new();
    let core = AgentCore::new_native(agent_cfg, kill_switch.clone());
    let overlay_proc = if !args.no_overlay {
        HostStatusOverlayProcess::spawn(core.subscribe_overlay_state())
    } else {
        None
    };
    let core_for_hotkey = core.clone();
    let ks_for_hotkey = kill_switch.clone();
    let hotkey_task = spawn_physical_kill_switch_monitor(kill_switch, move || {
        let reason = ks_for_hotkey.reason();
        core_for_hotkey.record_event(AgentEventKind::KillSwitchChanged {
            tripped: true,
            reason: reason.clone(),
        });
        tracing::warn!(
            "PHYSICAL EMERGENCY STOP (Ctrl+Alt+Esc) DETECTED ON LOCAL HOST — AI MCP control frozen!"
        );
    });

    tokio::select! {
        () = core.serve_endpoint(endpoint.clone()) => {}
        () = wait_for_termination_signal() => {
            tracing::info!("Shutting down ZeroTwo daemon...");
            endpoint.quinn_endpoint().close(
                QUIC_CLOSE_CODE_HOST_SHUTDOWN.into(),
                QUIC_CLOSE_REASON_HOST_SHUTDOWN,
            );
            core.graceful_shutdown().await;
        }
    }
    hotkey_task.abort();
    if let Some(ka) = stun_keepalive_task {
        ka.abort();
    }
    if let Some(responder) = responder_task {
        responder.abort();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), responder).await;
    }
    if let Some(resp) = lan_responder {
        resp.shutdown();
    }
    if let Some(overlay) = overlay_proc {
        overlay.shutdown().await;
    }

    Ok(())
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
