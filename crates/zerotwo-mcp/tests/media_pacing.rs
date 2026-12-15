//! Repeatable host-to-receiver benchmark. No display, input injection or external network needed.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use zerotwo_agent::{AgentConfig, AgentCore};
use zerotwo_capture::{
    CaptureService, DpiMapper, RgbaImage, ScreenCapturer, SyntheticScreenCapturer,
};
use zerotwo_control::{KillSwitch, MockControlBackend};
use zerotwo_net::{NodeIdentity, ZeroTwoEndpoint};
use zerotwo_proto::{
    LiveMediaCodec, MediaStatsDatagram, MonitorInfo, PermissionLevel, RpcRequest, UniMediaFrame,
};

struct MovingDesktop {
    phase: AtomicU8,
    width: u32,
    moving: AtomicBool,
    partial: bool,
}

impl ScreenCapturer for MovingDesktop {
    fn list_monitors(&self) -> anyhow::Result<Vec<MonitorInfo>> {
        SyntheticScreenCapturer::retina_single_display().list_monitors()
    }

    fn capture_raw(&self, _: Option<u32>) -> anyhow::Result<(MonitorInfo, RgbaImage)> {
        let mut image = RgbaImage::new(self.width, self.width * 9 / 16);
        let phase = self.phase.fetch_add(
            u8::from(self.moving.load(Ordering::Relaxed)),
            Ordering::Relaxed,
        );
        for (y, row) in image
            .as_mut()
            .chunks_exact_mut(self.width as usize * 4)
            .enumerate()
        {
            if self.width > 1280 {
                // Textured scroll exercises full-viewport JPEG byte budgets.
                let end = if self.partial {
                    row.len() / 2
                } else {
                    row.len()
                };
                for (x, run) in row[..end].chunks_mut(32).enumerate() {
                    let v = ((y + phase as usize * 3) / 4).wrapping_mul(73) ^ (x * 153);
                    run.fill(v as u8);
                }
                continue;
            }
            row.fill(if (y + phase as usize) % 32 < 4 {
                30
            } else {
                220
            });
        }
        Ok((self.list_monitors()?.remove(0), image))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(debug_assertions, ignore = "throughput benchmark; run with --release")]
async fn sustained_motion_over_100ms_rtt() {
    // A sender serializing every frame on its ACK cannot exceed 10 fps here.
    let fps = measure_motion(LiveMediaCodec::Jpeg, 50, 1280).await;
    assert!(fps > 12.0, "stop-and-wait regression: {fps:.1} fps");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(debug_assertions, ignore = "throughput benchmark; run with --release")]
async fn sustained_motion_on_loopback() {
    let fps = measure_motion(LiveMediaCodec::Jpeg, 0, 1280).await;
    assert!(fps > 30.0, "loopback regression: {fps:.1} fps");
    #[cfg(target_os = "macos")]
    {
        let fps = measure_motion(LiveMediaCodec::H264AnnexB, 0, 1280).await;
        assert!(fps > 30.0, "VideoToolbox regression: {fps:.1} fps");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(debug_assertions, ignore = "throughput benchmark; run with --release")]
async fn sustained_motion_over_15ms_rtt() {
    let fps = measure_motion(LiveMediaCodec::Jpeg, 6, 1920).await;
    assert!(fps > 30.0, "1080p motion regression: {fps:.1} fps");
    #[cfg(target_os = "macos")]
    {
        let fps = measure_motion(LiveMediaCodec::H264AnnexB, 6, 1920).await;
        assert!(fps > 30.0, "1080p VideoToolbox regression: {fps:.1} fps");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "4K throughput diagnostic; run with --release --ignored"]
async fn large_desktop_over_15ms_rtt() {
    let fps = measure_motion(LiveMediaCodec::Jpeg, 6, 3840).await;
    assert!(fps > 30.0, "4K desktop motion regression: {fps:.1} fps");
    #[cfg(target_os = "macos")]
    {
        let fps = measure_motion(LiveMediaCodec::H264AnnexB, 6, 3840).await;
        assert!(fps > 30.0, "4K VideoToolbox regression: {fps:.1} fps");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "large window scrolling diagnostic; run with --release --ignored"]
async fn scroll_half_desktop_over_15ms_rtt() {
    for width in [1920, 3840] {
        let fps = measure_region(LiveMediaCodec::Jpeg, 6, width, width, true, 0).await;
        assert!(fps > 30.0, "window scrolling regression: {fps:.1} fps");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "non-integer display scaling diagnostic; run with --release --ignored"]
async fn scaled_desktop_over_15ms_rtt() {
    for (source, target) in [(2560, 1920), (3840, 2560)] {
        let fps = measure_region(LiveMediaCodec::Jpeg, 6, source, target, true, 0).await;
        assert!(fps > 30.0, "scaled desktop regression: {fps:.1} fps");
    }
}

async fn measure_motion(codec: LiveMediaCodec, delay_ms: u64, width: u32) -> f64 {
    measure_region(codec, delay_ms, width, width, false, 0).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "controlled downstream packet loss; run with --release --ignored"]
async fn motion_with_packet_loss() {
    let fps = measure_region(LiveMediaCodec::Jpeg, 12, 1920, 1920, true, 200).await;
    assert!(fps > 15.0, "loss recovery stalled: {fps:.1} fps");
}

async fn measure_region(
    codec: LiveMediaCodec,
    delay_ms: u64,
    source_width: u32,
    width: u32,
    partial: bool,
    drop_every: usize,
) -> f64 {
    let bind = || {
        ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap()
    };
    let host = bind();
    let host_addr = host.local_addr().unwrap();
    let fingerprint = host.identity().fingerprint_hex.clone();
    let desktop = Arc::new(MovingDesktop {
        phase: AtomicU8::new(0),
        width: source_width,
        partial,
        moving: AtomicBool::new(true),
    });
    let agent = AgentCore::new(
        AgentConfig::new("test", PermissionLevel::ObserveOnly, host_addr.port()),
        CaptureService::new(desktop.clone(), Arc::new(DpiMapper::new())),
        Arc::new(MockControlBackend::new()),
        KillSwitch::new(),
    );
    let server = tokio::spawn(async move { agent.serve_endpoint(host).await });
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        let mut client = None;
        let mut downstream = 0usize;
        let mut buf = [0; 2048];
        // A single FIFO keeps the delay deterministic. Spawning one timer per
        // packet introduces artificial reordering/loss on a multithreaded runtime.
        let mut pending = std::collections::VecDeque::new();
        loop {
            let (n, from) = tokio::select! {
                biased;
                _ = async {
                    if let Some(&(deadline, _, _)) = pending.front() {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if !pending.is_empty() => {
                    let (_, packet, to): (_, Vec<u8>, std::net::SocketAddr) = pending.pop_front().unwrap();
                    socket.send_to(&packet, to).await.unwrap();
                    continue;
                }
                result = socket.recv_from(&mut buf) => result.unwrap(),
            };
            let to = if from == host_addr {
                let Some(to) = client else { continue };
                downstream += 1;
                if drop_every != 0 && downstream.is_multiple_of(drop_every) {
                    continue;
                }
                to
            } else {
                client = Some(from);
                host_addr
            };
            pending.push_back((
                tokio::time::Instant::now() + Duration::from_millis(delay_ms),
                buf[..n].to_owned(),
                to,
            ));
        }
    });
    let client = bind();
    let session = client
        .connect_direct_immediate(
            if delay_ms > 0 { addr } else { host_addr },
            "test",
            Some(fingerprint),
            "pacing",
            Duration::from_secs(4),
        )
        .await
        .unwrap();
    session
        .rpc(RpcRequest::ConfigureLiveStream {
            enabled: true,
            monitor_id: Some(1),
            fps: 60,
            max_dimension: width,
            quality: 92,
            codec,
            prefer_uni_stream: true,
            hide_cursor: false,
        })
        .await
        .unwrap();
    let measure = async {
        let mut start = None;
        let mut frames = 0;
        let mut gaps = Vec::new();
        let mut previous = None;
        loop {
            let mut stream = session.accept_uni_stream().await.unwrap();
            let bytes = stream
                .read_to_end(zerotwo_proto::MAX_FRAME_SIZE)
                .await
                .unwrap();
            let frame = UniMediaFrame::decode(&bytes).unwrap();
            if frame.is_cursor_only() || frame.stationary_sharpen {
                continue;
            }
            if start.is_none() {
                assert_eq!(
                    (frame.width as u32, frame.height as u32),
                    (width, width * 9 / 16)
                );
            }
            assert_eq!(frame.codec, codec, "unexpected encoder fallback");
            let now = Instant::now();
            if let Some(last) = previous.replace(now) {
                gaps.push(now.duration_since(last));
            }
            let elapsed = now.duration_since(*start.get_or_insert(now));
            if elapsed >= Duration::from_secs(2) {
                gaps.sort_unstable();
                eprintln!("Receive gap p95: {:?}", gaps[gaps.len() * 95 / 100]);
                break (
                    frames as f64 / elapsed.as_secs_f64(),
                    u32::from(frame.width),
                );
            }
            frames += 1;
        }
    };
    let (fps, motion_width) = tokio::time::timeout(Duration::from_secs(6), measure)
        .await
        .unwrap();
    eprintln!(
        "{source_width}px -> {width}px {codec:?}, RTT {:?}: {fps:.1} received frames/s, motion width {motion_width}",
        session.rtt()
    );
    if delay_ms == 0 {
        // The first sample should already be buffered, independently of the
        // frame sequence and any cursor datagrams.
        let (stats, pipeline) = tokio::time::timeout(Duration::from_secs(1), async {
            let (mut stats, mut pipeline) = (None, None);
            loop {
                let packet = session.read_datagram().await.unwrap();
                if let Some(sample) = MediaStatsDatagram::decode(&packet) {
                    stats = Some(sample);
                }
                if let Some(info) = zerotwo_proto::MediaPipeline::decode(&packet) {
                    pipeline = Some(info);
                }
                if let (Some(stats), Some(info)) = (stats, &pipeline) {
                    break (stats, info.clone());
                }
            }
        })
        .await
        .expect("missing media diagnostics");
        assert!(stats.captured > 0 && stats.encoded > 0, "{stats:?}");
        assert!(!pipeline.encoder.is_empty() && !pipeline.capture.is_empty());
        eprintln!("Negotiated pipeline: {pipeline:?}");
        if codec == LiveMediaCodec::Jpeg {
            assert_eq!(pipeline.encoder, "JPEG");
        } else {
            assert_ne!(pipeline.encoder, "JPEG");
        }
    }
    if motion_width < width {
        desktop.moving.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let mut stream = session.accept_uni_stream().await.unwrap();
                let bytes = stream
                    .read_to_end(zerotwo_proto::MAX_FRAME_SIZE)
                    .await
                    .unwrap();
                let frame = UniMediaFrame::decode(&bytes).unwrap();
                if u32::from(frame.width) == width && frame.keyframe {
                    assert_eq!(frame.codec, codec);
                    eprintln!("Restored {width}px keyframe after motion stopped");
                    break;
                }
            }
        })
        .await
        .expect("stationary desktop never recovered full resolution");
    }
    session.close("done");
    server.abort();
    relay.abort();
    fps
}
