# ApusDesk

**AI-Native P2P QUIC Remote Control & Co-Pilot Desktop** (`Rust` + `quinn` + `rmcp` + `Tauri v2`)

ApusDesk unifies **AI MCP Computer Control** (for Claude Desktop, Cursor, Antigravity) and **Human Ultra-Low-Latency Remote Desktop** over a **single multiplexed UDP / QUIC tunnel**, with a **built-in zero-install userspace Virtual IPv4 (`100.126.x.y`)** and without requiring any dedicated cloud relay VPS.

---

## Core Capabilities

1. **4-Tier Zero-VPS P2P Connectivity (with First-Class Virtual Overlay IP Support)**
   - **Tier 1 — LAN Zero-Config Auto-Discovery & Direct QUIC**: Sub-2ms local subnet QUIC connection with automatic UDP multicast/broadcast device discovery (`zerotwo-cli discover`, `--discover`, and one-click LAN scan in the Tauri GUI with automatic TLS 1.3 SHA-256 certificate fingerprint pinning).
   - **Tier 2 — Virtual Overlay IP Direct (`Tailscale` / `ZeroTier` / `EasyTier` / `WireGuard`)**:
     - Automatically sniffs CGNAT `100.64.0.0/10`, Tailscale ULA `fd7a:115c:a1e0::/48`, `zt*`, `easytier*`/`10.126.126.0/24`, `wg*`, and `utun*`/`tun*` interfaces.
     - Supports **1-step direct dialing** (`--direct 100.x.y.z:19020 --token <TOKEN>`) with zero external signaling — ideal for controlling cloud Windows/macOS machines without public IPs or behind double-symmetric NATs.
   - **Tier 3 — Public IPv6 Direct**: Dual-stack `[::]:port` UDP socket supporting direct global unicast IPv6 (`2000::/3`).
   - **Tier 4 — RFC 5389 STUN + Serverless X25519 Encrypted NAT Hole Punching**:
     - Multiplexes STUN Binding probes, `ZT02PING`/`ZT02PONG` simultaneous UDP hole-punching packets, and `quinn` TLS 1.3 traffic on the **exact same UDP port** (`PunchingUdpSocket`).
     - Detects Cone vs. Symmetric NAT by comparing reflexive port mappings across multiple public STUN servers.
     - Built-in signaling at `wss://apusdesk.alienware.eu.org` uses Ed25519 request signatures and **X25519 ECDH + ChaCha20-Poly1305 AEAD** envelopes. The controller reuses a pre-opened room WebSocket or exchanges an offer and answer in one `POST /v2/dial` over HTTP/2 (HTTP/1.1 fallback). Older Workers and skewed clocks can use the WebSocket challenge. Private nodes use `/v1/dial` or `/v1/ws` with a local bearer token.
     - The GUI races LAN, overlay, public IPv6 and verified port mappings against signaling. History hints are matched to the pinned certificate; ordinary STUN addresses never enter this cache. A stalled dial can try another UDP port after 3.2 seconds.

2. **Dual-Plane QUIC Multiplexing (Strict mTLS 1.3) + 60fps Hardware H.264 + Local IPC Sharing**
   - **Mutual TLS 1.3**: Full handshakes require a client certificate. The GUI keeps a separate client identity in `~/.apusdesk/client_identity.json`. Only pinned peers can reuse in-memory TLS tickets for QUIC 0-RTT; every connection checks the pairing token. Early data is limited to authentication and initial stream setup. Control RPCs and input wait for handshake confirmation. Rejected tickets fall back to a full handshake.
   - **Time to first frame**: The GUI includes stream settings in `Authenticate`, falling back to `ConfigureLiveStream` with older hosts. The activity log reports elapsed time to the first canvas draw and whether 0-RTT was accepted. Reconnect timing includes delays and retries from disconnect detection.
   - **Reliable Bi-Streams**: Concurrent, head-of-line-blocking-free MessagePack RPCs for MCP tool calls, shell execution, UI accessibility tree queries, and chunked file transfers.
   - **BBR and video QoS**: Both direct and overlay connections use Quinn's BBR congestion controller. macOS and Linux request DSCP AF41 while preserving ECN. Windows requests the qWAVE audio/video traffic class. These hints apply to the shared QUIC connection; networks may ignore or rewrite them.
   - **Desktop streaming**: The GUI receives frames on reliable unidirectional QUIC streams and uses datagrams for fast pointer motion. H.264 uses VideoToolbox on macOS or a hardware Media Foundation transform on Windows, with Annex-B output for WebCodecs. The actual Windows encoder depends on the GPU driver. An unavailable or stalled encoder falls back to JPEG.
   - **Local IPC Session Hub (`~/.apusdesk/hub.json`)**: Allows the **Tauri v2 GUI** (`ApusDesk`) and `stdio` **MCP processes** (`ApusDesk mcp`) to share a **single P2P QUIC connection**. Watch the remote desktop live with red AI target reticles while your AI operates it!

3. **13 Built-In MCP Tools (`rmcp` 3.12) with Automatic Retina / HiDPI Alignment**
   - **Live diagnostics**: `performance_stats` reads the shared GUI session's capture, encode, network receive, render submission and draw rates, RTT, actual encoder and fallback reasons. No screenshot or remote shell is needed. Samples older than three seconds are `null`, while an idle desktop can legitimately show zero FPS. Direct MCP sessions without a GUI report network data only.
   - **System Efficiency**: `exec_shell` (async timeout + kill-on-abort + output cap), `fs_read`, `fs_write`, `clipboard_rw`, `window_list`, `window_focus`, `system_info`.
   - **Native Accessibility Layer**: `inspect_ui_tree` (extracts interactive window/control nodes with precomputed logical `center_x`, `center_y` for zero-screenshot clicking).
   - **Vision & Input Layer**: `capture_screen` (crisp WebP/JPEG/PNG resized to VLM-optimal `1568px` with isolated Retina/DPI transform matrix), `mouse_action` (click, double-click, right-click, move, smooth drag, scroll), `keyboard_input` (Unicode/Chinese text via automatic clipboard paste fallback, special keys, hotkey chords), and `kill_switch`.

4. **Human Safety Guardrails (Floating Host Status Bar, Emergency Kill Switch & Permission Tiers)**
   - Controlled daemon supports `--permission full` (default), `--permission input` (blocks shell & file I/O), and `--permission observe` (read-only monitoring).
   - **Native Controlled-Host Floating Status Indicator Bar**: Non-activating, click-through, capture-excluded (`NSWindowSharingNone` / `WDA_EXCLUDEFROMCAPTURE`) translucent top pill banner showing active remote controllers, live AI MCP tool actions, and emergency stop state without polluting AI screenshots.
   - **Instant Emergency Stop (Local Host Physical `Ctrl + Alt + Esc` / Controller GUI / CLI)**: Freezes all AI MCP mutations within milliseconds, terminates the entire in-flight AI shell process tree, and locks out AI self-reset until a human operator explicitly resumes control.

---

## Workspace Layout

```text
ZeroTwo/
├── Cargo.toml
├── crates/
│   ├── zerotwo-proto/     # Wire protocol, tickets, Virtual Overlay types, QUIC Datagram reassembler
│   ├── zerotwo-net/       # PunchingUdpSocket, Virtual IP discovery, RFC 5389 STUN, X25519 rendezvous, quinn TLS 1.3
│   ├── zerotwo-capture/   # xcap screen capture, WebP/JPEG/PNG encoding, Retina/HiDPI coordinate mapper
│   ├── zerotwo-control/   # enigo mouse/keyboard, Chinese clipboard input, windows, AX UI tree, KillSwitch
│   ├── zerotwo-agent/     # Controlled-side QUIC server, auth, permissions, async shell, live datagram streamer
│   ├── zerotwo-mcp/       # Official rmcp 3.12 stdio MCP Server + Local IPC Session Hub
│   └── zerotwo-update/    # NIST FIPS 204 ML-DSA-65 signed binary hot-updater
├── gateway/               # GitHub Releases download gateway (Cloudflare Pages advanced mode)
└── apps/
    ├── zerotwo-daemon/    # Lightweight single-binary controlled-side Agent
    ├── zerotwo-cli/       # Controller CLI, MCP stdio server (`zerotwo-cli mcp`), Local IPC Hub
    └── controller-gui/    # Tauri v2 Human Co-Pilot & Low-Latency Remote Desktop GUI (WebCodecs + Canvas)
```

---

## Quick Start

### 1. Start the Controlled-Side Agent (`zerotwo-daemon`)

```bash
cargo run --release -p zerotwo-daemon -- --port 19020
# Optional: direct connections only, without WSS signaling
cargo run --release -p zerotwo-daemon -- --port 19020 --no-rendezvous
```

On macOS, grant **Screen Recording** and **Accessibility** permissions to your terminal or the `zerotwo-daemon` binary when prompted.

On Windows, the live stream prefers Windows Graphics Capture for hidden cursors and video. The D3D11 video processor scales BGRA into BT.709 NV12 textures for a compatible Media Foundation hardware encoder. If texture input fails, ApusDesk tries CPU conversion with hardware encoding before JPEG. When WGC cannot exclude the cursor, hidden-cursor sessions use GDI. Check the controller's quality menu or hover over the codec to see the active path. Run `cargo test --release -p zerotwo-capture wgc_nv12_hardware -- --ignored --nocapture` on an interactive Windows desktop to require GPU input end to end.

**Windows input permissions.** The controller warns when the foreground or cursor window has higher integrity than the host. This indicates possible UIPI restrictions, not proof that a particular click was blocked. On the Windows host, open **画面与安全 → 本机被控安全策略 → 以管理员身份重启** and accept the local UAC prompt. Restarting disconnects sessions and elevates the whole app, including any permitted command and file operations. A separate agent process must be restarted separately. UAC secure desktop prompts still require local interaction.

For optional administrator login startup, place the executable at `%ProgramFiles%\ApusDesk\ApusDesk.exe`, restart as administrator, then enable **登录时以管理员身份启动**. The per-user interactive login task replaces the normal Run entry. Turn that option off to return to normal startup, or turn off **开机最小化自启** to remove both. Portable copies support manual restart and normal login startup.

To check the Windows GPU path, run `cargo test --release -p zerotwo-capture windows_hardware_motion_pli_and_resize -- --ignored --nocapture` on the controlled PC. This checks hardware output, keyframe recovery and resizing without accepting JPEG fallback. The independent `cargo test --release -p zerotwo-mcp --test media_pacing motion_with_packet_loss -- --ignored --nocapture` benchmark measures receiver throughput and frame gaps under simulated 0.5% downstream packet loss, not display FPS.

### 2. Connect via LAN Auto-Discovery or Virtual Overlay IP (Tailscale / ZeroTier / EasyTier / WireGuard)

```bash
# Auto-discover active ZeroTwo agents on the LAN (no manual IP needed)
cargo run --release -p zerotwo-cli -- discover
cargo run --release -p zerotwo-cli -- --discover --token <PAIRING_TOKEN> info

# Or dial a Virtual Overlay IP directly across strict Symmetric NATs
cargo run --release -p zerotwo-cli -- --direct 100.88.12.5:19020 --token <PAIRING_TOKEN> info
cargo run --release -p zerotwo-cli -- --direct 100.88.12.5:19020 --token <PAIRING_TOKEN> screenshot -o remote.webp
```

### 3. Configure AI Assistant MCP (Claude Desktop / Cursor / Antigravity)

#### Mode A: Direct P2P or Virtual Overlay IP

```json
{
  "mcpServers": {
    "apusdesk": {
      "command": "/Applications/ApusDesk.app/Contents/MacOS/ApusDesk",
      "args": ["--direct", "100.126.88.5:19020", "--token", "<PAIRING_TOKEN>", "mcp"]
    }
  }
}
```

*(Or replace `--direct ... --token ...` with `--ticket ad1_...`.)*

#### Mode B: Human + AI Co-Pilot (Shared QUIC Tunnel via Unified ApusDesk App)

1. Launch **ApusDesk** (`ApusDesk.app` on macOS / `ApusDesk.exe` on Windows) and connect.
2. Configure your MCP client with **zero target flags** — `ApusDesk mcp` automatically attaches to `~/.apusdesk/hub.json`:

```json
{
  "mcpServers": {
    "apusdesk": {
      "command": "/Applications/ApusDesk.app/Contents/MacOS/ApusDesk",
      "args": ["mcp"]
    }
  }
}
```

---

## In-App Hot Update (GitHub Releases gateway `dl.alienware.eu.org` + ML-DSA-65)

ApusDesk ships built-in dual-platform binary hot-update (`ApusDesk.app` on macOS & portable / `%ProgramFiles%\ApusDesk\ApusDesk.exe` on Windows):

- **Downloads**: The updater checks and downloads from [ApusDesk GitHub Releases](https://github.com/GeniusZeroTwo/ApusDesk/releases) directly, falling back to [dl.alienware.eu.org](https://dl.alienware.eu.org/). An optional preferred HTTPS mirror takes precedence over both. Enter `https://dl.alienware.eu.org` to try the gateway first, or leave the field empty for direct GitHub downloads.
- **Gateway**: The Pages Worker streams current and historical `/releases/v<version>/<filename>` downloads from GitHub. Only approved ApusDesk filenames are accepted. The Worker handles GitHub redirects, `HEAD`, and single byte ranges. The Pages static file limit of 25 MiB does not apply to streamed installers. Gateway downloads count toward Workers request quotas.
- **Gateway route selection**: While checking for updates the client tests HTTPS connections to up to four public addresses for `dl.alienware.eu.org` (system DNS, supplemented by Cloudflare DNS over HTTPS if fewer than two are available). Only after verifying a newer signed release does it race 64 KiB ranges of the platform package. The first valid complete range wins for five minutes. The URL, TLS hostname and signature checks are preserved; the normal resolver remains a fallback. This optimizes the official gateway without overriding GitHub or a preferred mirror.
- **Publication**: The home page and byte-for-byte signed `/latest.json` remain static. `release.yml` calls `gateway.yml` after uploading the signed manifest. Changes to `gateway/` on `main` or a manual run of `gateway.yml` refresh the gateway from the latest public release without rebuilding the app. The workflow verifies the signature and tests all asset digests on a preview before switching production. For local routing tests run `node --test gateway/worker.test.mjs`.
- **Post-Quantum Signature & Anti-Rollback Protection**: Both `latest.json` and per-platform packages (`.app.tar.gz` / `-windows-x64.zip`) are verified with **NIST FIPS 204 ML-DSA-65** lattice signatures (`fips204`) plus streaming SHA-256 and strict SemVer anti-downgrade / anti-rollback enforcement before atomic in-place replacement.

### One-Time CI / Cloudflare Pages Setup

1. **Create Cloudflare Pages Project & Bind Custom Domain `dl.alienware.eu.org`**:
   - In Cloudflare Dashboard → **Workers & Pages → Create → Pages → Upload assets (Direct Upload)**, create **`apusdesk-dl`**, then bind **`dl.alienware.eu.org`** under **Custom domains**. Allow the CI runner to access preview deployments.
2. **Generate ML-DSA-65 Post-Quantum Signing Seed**:
   ```bash
   cargo run --release -p zerotwo-update --bin apusdesk-signer --no-default-features -- keygen
   ```
3. **Configure GitHub Repository Secrets & Optional Variables** (`Settings → Secrets and variables → Actions`):
   - `APUSDESK_UPDATE_SIGNING_KEY`: 64-hex-char 32-byte ML-DSA-65 seed printed by `keygen` (its public key is automatically derived and embedded into macOS & Windows builds during `release.yml`, or paste `APUSDESK_UPDATE_PQ_PUBKEY` into `BUILTIN_UPDATE_PQ_PUBKEY_B64` for offline local builds).
   - `CLOUDFLARE_ACCOUNT_ID`: 32-character hex Cloudflare Account ID (shown on the **Workers & Pages → Overview** right sidebar).
   - `CLOUDFLARE_API_TOKEN`: Cloudflare API Token created under **My Profile → API Tokens → Create Custom Token** with **`Account → Cloudflare Pages → Edit`** permission.
   - *(Optional Variables)* `CF_PAGES_PROJECT_NAME` (defaults to `apusdesk-dl`), `UPDATE_PUBLIC_BASE_URL` (defaults to `https://dl.alienware.eu.org`).
