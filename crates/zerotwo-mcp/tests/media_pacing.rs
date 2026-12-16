//! Repeatable host-to-receiver benchmark. No display, input injection or external network needed.
use std::collections::HashSet;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::UdpSocket;
use zerotwo_agent::{AgentConfig, AgentCore};
use zerotwo_capture::{
    CaptureService, DpiMapper, RgbaImage, ScreenCapturer, SyntheticScreenCapturer,
};
use zerotwo_control::{KillSwitch, MockControlBackend};
use zerotwo_net::{NodeIdentity, ZeroTwoEndpoint};
use zerotwo_proto::{
    LiveMediaCodec, MediaStatsDatagram, MonitorInfo, PermissionLevel, RpcRequest, UniMediaFrame,
    UniMediaStreamKind, drain_uni_media_stream,
};

struct ResetTrackingReader<R> {
    inner: R,
    measuring: Arc<AtomicBool>,
    reset_counter: Arc<AtomicUsize>,
    counted_this_stream: bool,
}

impl<R> ResetTrackingReader<R> {
    fn new(inner: R, measuring: Arc<AtomicBool>, reset_counter: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            measuring,
            reset_counter,
            counted_this_stream: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ResetTrackingReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Err(_)) = &res
            && !self.counted_this_stream
            && self.measuring.load(Ordering::Acquire)
        {
            self.counted_this_stream = true;
            self.reset_counter.fetch_add(1, Ordering::AcqRel);
        }
        res
    }
}

#[derive(Debug, Clone, Copy)]
struct PacingMetrics {
    fps: f64,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    frames: usize,
    distinct_streams: usize,
    stream_resets: usize,
}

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
            let end = if self.partial {
                row.len() / 2
            } else {
                row.len()
            };
            row[..end].fill(if (y + phase as usize) % 32 < 4 {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(debug_assertions, ignore = "throughput benchmark; run with --release")]
async fn sustained_gop_motion_over_100ms_rtt() {
    let full_jpeg = measure_region_mode(LiveMediaCodec::Jpeg, 50, 1280, 1280, false, 0, true).await;
    assert!(
        full_jpeg.fps > 12.0,
        "ZTG1 100ms RTT JPEG full-motion regression: {:.1} fps",
        full_jpeg.fps
    );
    assert_eq!(
        full_jpeg.stream_resets, 0,
        "unexpected ZTG1 stream reset on uncongested 100ms RTT JPEG full motion"
    );

    // Partial-desktop dirty-rect stream keeps a single persistent ZTG1 stream across all delta frames.
    let partial_jpeg =
        measure_region_mode(LiveMediaCodec::Jpeg, 50, 1280, 1280, true, 0, true).await;
    assert!(
        partial_jpeg.fps > 12.0,
        "ZTG1 100ms RTT JPEG dirty-rect regression: {:.1} fps",
        partial_jpeg.fps
    );
    assert_eq!(
        partial_jpeg.stream_resets, 0,
        "false ZTG1 HOL reset during uncongested 100ms RTT dirty-rect pipelining"
    );
    assert_eq!(
        partial_jpeg.distinct_streams, 1,
        "uncongested partial-motion ZTG1 stream must not split GOP: {partial_jpeg:?}"
    );

    // High-entropy textured desktop (`source_width = 1920 > 1280`) scaled to 720p partial dirty-rects:
    // exercises multi-packet initial keyframe `cwnd` drain + small delta pipelining over 100ms RTT.
    let textured_partial_jpeg =
        measure_region_mode(LiveMediaCodec::Jpeg, 50, 1920, 1280, true, 0, true).await;
    assert!(
        textured_partial_jpeg.fps > 12.0,
        "ZTG1 100ms RTT textured dirty-rect regression: {:.1} fps",
        textured_partial_jpeg.fps
    );
    assert_eq!(
        textured_partial_jpeg.stream_resets, 0,
        "false ZTG1 HOL reset after multi-packet keyframe over 100ms RTT"
    );
    assert_eq!(
        textured_partial_jpeg.distinct_streams, 1,
        "uncongested textured partial-motion ZTG1 stream must not split GOP: {textured_partial_jpeg:?}"
    );

    #[cfg(target_os = "macos")]
    {
        let h264 =
            measure_region_mode(LiveMediaCodec::H264AnnexB, 50, 1920, 1920, true, 0, true).await;
        assert!(
            h264.fps > 12.0,
            "ZTG1 100ms RTT 1080p VideoToolbox H.264 regression: {:.1} fps",
            h264.fps
        );
        assert_eq!(
            h264.stream_resets, 0,
            "false ZTG1 HOL reset during uncongested 100ms RTT 1080p H.264 P-frame pipelining"
        );
        assert!(
            h264.distinct_streams * 4 < h264.frames,
            "H.264 P-frames failed to reuse persistent ZTG1 GOP stream: {h264:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(debug_assertions, ignore = "throughput benchmark; run with --release")]
async fn sustained_gop_motion_over_15ms_rtt() {
    let full_jpeg = measure_region_mode(LiveMediaCodec::Jpeg, 6, 1920, 1920, false, 0, true).await;
    assert!(
        full_jpeg.fps > 30.0,
        "ZTG1 15ms RTT 1080p JPEG regression: {:.1} fps",
        full_jpeg.fps
    );
    assert_eq!(
        full_jpeg.stream_resets, 0,
        "unexpected ZTG1 stream reset on uncongested 15ms RTT 1080p JPEG"
    );

    let partial_jpeg =
        measure_region_mode(LiveMediaCodec::Jpeg, 6, 1920, 1920, true, 0, true).await;
    assert!(
        partial_jpeg.fps > 30.0,
        "ZTG1 15ms RTT 1080p dirty-rect JPEG regression: {:.1} fps",
        partial_jpeg.fps
    );
    assert_eq!(
        partial_jpeg.stream_resets, 0,
        "false ZTG1 HOL reset during uncongested 15ms RTT 1080p dirty-rect pipelining"
    );
    assert_eq!(
        partial_jpeg.distinct_streams, 1,
        "uncongested 15ms RTT partial-motion ZTG1 stream must stay on 1 GOP stream: {partial_jpeg:?}"
    );

    #[cfg(target_os = "macos")]
    {
        let h264 =
            measure_region_mode(LiveMediaCodec::H264AnnexB, 6, 1920, 1920, false, 0, true).await;
        assert!(
            h264.fps > 30.0,
            "ZTG1 15ms RTT 1080p VideoToolbox H.264 regression: {:.1} fps",
            h264.fps
        );
        assert_eq!(
            h264.stream_resets, 0,
            "false ZTG1 HOL reset during uncongested 15ms RTT 1080p H.264 P-frame pipelining"
        );
        assert!(
            h264.distinct_streams * 4 < h264.frames,
            "1080p H.264 P-frames failed to reuse persistent ZTG1 GOP stream: {h264:?}"
        );
    }
}

async fn measure_motion(codec: LiveMediaCodec, delay_ms: u64, width: u32) -> f64 {
    measure_region(codec, delay_ms, width, width, false, 0).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "controlled downstream packet loss; run with --release --ignored"]
async fn motion_with_packet_loss() {
    let legacy_fps = measure_region(LiveMediaCodec::Jpeg, 12, 1920, 1920, true, 200).await;
    assert!(
        legacy_fps > 15.0,
        "ZTM2 loss recovery stalled: {legacy_fps:.1} fps"
    );

    let gop_jpeg =
        measure_region_mode(LiveMediaCodec::Jpeg, 12, 1920, 1920, true, 200, true).await;
    assert!(
        gop_jpeg.fps > 15.0,
        "ZTG1 JPEG loss recovery stalled: {:.1} fps",
        gop_jpeg.fps
    );

    #[cfg(target_os = "macos")]
    {
        let gop_h264 =
            measure_region_mode(LiveMediaCodec::H264AnnexB, 12, 1920, 1920, true, 200, true).await;
        assert!(
            gop_h264.fps > 15.0,
            "ZTG1 H.264 loss recovery stalled: {:.1} fps",
            gop_h264.fps
        );

        // Multi-packet burst loss (4 consecutive dropped UDP packets every 120 packets on ~50ms RTT)
        // exercises ZTG1 mid-GOP cwnd collapse / HOL recovery without stalling stream throughput.
        let burst_h264 = measure_region_with_loss(
            LiveMediaCodec::H264AnnexB,
            25,
            1920,
            1920,
            true,
            120,
            4,
            true,
        )
        .await;
        assert!(
            burst_h264.fps > 12.0,
            "ZTG1 H.264 burst-loss recovery stalled: {burst_h264:?}"
        );
    }

    let burst_jpeg =
        measure_region_with_loss(LiveMediaCodec::Jpeg, 25, 1920, 1920, true, 120, 4, true).await;
    assert!(
        burst_jpeg.fps > 12.0,
        "ZTG1 JPEG burst-loss recovery stalled: {burst_jpeg:?}"
    );
}

async fn measure_region(
    codec: LiveMediaCodec,
    delay_ms: u64,
    source_width: u32,
    width: u32,
    partial: bool,
    drop_every: usize,
) -> f64 {
    measure_region_mode(codec, delay_ms, source_width, width, partial, drop_every, false)
        .await
        .fps
}

async fn measure_region_mode(
    codec: LiveMediaCodec,
    delay_ms: u64,
    source_width: u32,
    width: u32,
    partial: bool,
    drop_every: usize,
    supports_gop_stream: bool,
) -> PacingMetrics {
    measure_region_with_loss(
        codec,
        delay_ms,
        source_width,
        width,
        partial,
        drop_every,
        usize::from(drop_every != 0),
        supports_gop_stream,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn measure_region_with_loss(
    codec: LiveMediaCodec,
    delay_ms: u64,
    source_width: u32,
    width: u32,
    partial: bool,
    drop_every: usize,
    drop_burst: usize,
    supports_gop_stream: bool,
) -> PacingMetrics {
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
                if drop_every != 0
                    && drop_burst > 0
                    && downstream >= drop_every
                    && (downstream % drop_every) < drop_burst
                {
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
            supports_gop_stream,
        })
        .await
        .unwrap();
    let measuring = Arc::new(AtomicBool::new(true));
    let reset_counter = Arc::new(AtomicUsize::new(0));
    let (frame_tx, mut frame_rx) =
        tokio::sync::mpsc::unbounded_channel::<(quinn::StreamId, UniMediaStreamKind, UniMediaFrame)>();
    let accept_sess = session.clone();
    let reader_measuring = measuring.clone();
    let reader_resets = reset_counter.clone();
    let reader_pool = tokio::spawn(async move {
        while let Ok(recv) = accept_sess.accept_uni_stream().await {
            let sid = recv.id();
            let tx = frame_tx.clone();
            let tracked = ResetTrackingReader::new(
                recv,
                reader_measuring.clone(),
                reader_resets.clone(),
            );
            tokio::spawn(async move {
                let _ = drain_uni_media_stream(tracked, move |kind, frame| {
                    let tx_inner = tx.clone();
                    async move { tx_inner.send((sid, kind, frame)).is_ok() }
                })
                .await;
            });
        }
    });
    let expected_kind = if supports_gop_stream {
        UniMediaStreamKind::PersistentGop
    } else {
        UniMediaStreamKind::LegacySingleFrame
    };
    let measure = async {
        let mut start = None;
        let mut frames = 0usize;
        let mut gaps = Vec::new();
        let mut previous = None;
        let mut seen_streams = HashSet::new();
        loop {
            let (sid, kind, frame) = frame_rx.recv().await.unwrap();
            if frame.is_cursor_only() {
                assert_eq!(
                    kind,
                    UniMediaStreamKind::LegacySingleFrame,
                    "cursor-only priority stream always uses standalone 17-byte ZTM2 framing"
                );
                continue;
            }
            assert_eq!(kind, expected_kind, "unexpected uni media stream framing");
            if frame.stationary_sharpen {
                continue;
            }
            seen_streams.insert(sid);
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
                    frames,
                    seen_streams.len(),
                );
            }
            frames += 1;
        }
    };
    let (fps, motion_width, frames, distinct_streams) =
        tokio::time::timeout(Duration::from_secs(6), measure)
            .await
            .unwrap();
    measuring.store(false, Ordering::Release);
    let stream_resets = reset_counter.load(Ordering::Acquire);
    let stream_label = if supports_gop_stream { "ZTG1" } else { "ZTM2" };
    eprintln!(
        "[{stream_label} partial={partial} loss={drop_every}x{drop_burst}] {source_width}px -> {width}px {codec:?}, RTT {:?}: {fps:.1} received frames/s, motion width {motion_width}, streams={distinct_streams}, resets={stream_resets}",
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
                let (_sid, kind, frame) = frame_rx.recv().await.unwrap();
                if frame.is_cursor_only() {
                    assert_eq!(kind, UniMediaStreamKind::LegacySingleFrame);
                    continue;
                }
                assert_eq!(kind, expected_kind);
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
    reader_pool.abort();
    session.close("done");
    server.abort();
    relay.abort();
    PacingMetrics {
        fps,
        frames,
        distinct_streams,
        stream_resets,
    }
}
