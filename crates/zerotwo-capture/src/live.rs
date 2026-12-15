use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;

use super::{CaptureService, RgbaImage, ScreenCapturer};

#[derive(Clone)]
pub enum LiveFrame {
    Rgba(Arc<RgbaImage>),
    #[cfg(windows)]
    Nv12(Arc<super::GpuFrame>),
    #[cfg(target_os = "macos")]
    MacNv12(Arc<super::MacNv12Frame>),
}

impl LiveFrame {
    pub fn dimensions(&self) -> (u32, u32) {
        match self {
            Self::Rgba(image) => image.dimensions(),
            #[cfg(windows)]
            Self::Nv12(frame) => frame.size,
            #[cfg(target_os = "macos")]
            Self::MacNv12(frame) => frame.size,
        }
    }

    pub fn rgba(&self) -> Option<&Arc<RgbaImage>> {
        match self {
            Self::Rgba(image) => Some(image),
            #[cfg(windows)]
            Self::Nv12(_) => None,
            #[cfg(target_os = "macos")]
            Self::MacNv12(_) => None,
        }
    }

    pub fn is_gpu(&self) -> bool {
        self.rgba().is_none()
    }

    pub fn same_frame(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Rgba(a), Self::Rgba(b)) => Arc::ptr_eq(a, b),
            #[cfg(windows)]
            (Self::Nv12(a), Self::Nv12(b)) => Arc::ptr_eq(a, b),
            #[cfg(target_os = "macos")]
            (Self::MacNv12(a), Self::MacNv12(b)) => a.seq == b.seq || Arc::ptr_eq(a, b),
            #[cfg(any(windows, target_os = "macos"))]
            _ => false,
        }
    }

    /// Lightweight token (`ptr_or_seq, width, height, is_gpu`) allowing `apus-cap` and `apus-enc`
    /// to detect identical consecutive frames and dimension transitions WITHOUT holding onto old
    /// `IOSurface` / D3D11 GPU pool surfaces (preventing `SCStream` `queueDepth = 3` starvation!).
    pub fn frame_token(&self) -> (usize, u32, u32, bool) {
        let (w, h) = self.dimensions();
        match self {
            Self::Rgba(img) => (Arc::as_ptr(img) as usize, w, h, false),
            #[cfg(windows)]
            Self::Nv12(gpu) => (Arc::as_ptr(gpu) as usize, w, h, true),
            #[cfg(target_os = "macos")]
            Self::MacNv12(gpu) => (gpu.seq as usize, w, h, true),
        }
    }

    pub fn recycle(self) {
        if let Self::Rgba(image) = self {
            recycle_arc_rgba(image);
        }
    }
}

pub(crate) fn recycle_arc_rgba(image: Arc<RgbaImage>) {
    if let Ok(image) = Arc::try_unwrap(image) {
        super::win_fast_gdi::recycle_rgba_buffer(image.into_raw());
    }
}

/// Confined to the session's capture thread. None means no desktop change;
/// errors (including DXGI access loss) switch the session to snapshots.
pub trait DesktopStream {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<RgbaImage>>;
}

pub struct LiveCapture {
    #[cfg(windows)]
    wgc: Option<super::win_wgc::Capture>,
    #[cfg(windows)]
    wgc_retry: Option<Instant>,
    #[cfg(windows)]
    wgc_target: Option<Option<u32>>,
    #[cfg(target_os = "macos")]
    sck: Option<super::mac_sck::Capture>,
    #[cfg(target_os = "macos")]
    sck_retry: Option<Instant>,
    #[cfg(target_os = "macos")]
    sck_target: Option<Option<u32>>,
    pub backend: &'static str,
    pub fallback: Option<String>,
    source: Arc<dyn ScreenCapturer>,
    stream: Option<Box<dyn DesktopStream>>,
    settings: Option<(Option<u32>, u8, u32, bool)>,
    retry_at: Option<Instant>,
    last: Option<Arc<RgbaImage>>,
    last_size: (u32, bool),
    last_update: Instant,
}

impl LiveCapture {
    pub(super) fn new(source: Arc<dyn ScreenCapturer>) -> Self {
        Self {
            #[cfg(windows)]
            wgc: None,
            #[cfg(windows)]
            wgc_retry: None,
            #[cfg(windows)]
            wgc_target: None,
            #[cfg(target_os = "macos")]
            sck: None,
            #[cfg(target_os = "macos")]
            sck_retry: None,
            #[cfg(target_os = "macos")]
            sck_target: None,
            backend: "snapshot",
            fallback: None,
            source,
            stream: None,
            settings: None,
            retry_at: None,
            last: None,
            last_size: (0, false),
            last_update: Instant::now(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn capture_live(
        &mut self,
        monitor_id: Option<u32>,
        fps: u8,
        requested_max: u32,
        effective_max: u32,
        video: bool,
        hide_cursor: bool,
        allow_gpu: bool,
    ) -> Result<LiveFrame> {
        #[cfg(windows)]
        {
            // Cursor state is delivered out of band. Toggling visibility during
            // H.264 playback should not recreate a device and encoder.
            let target = (hide_cursor || video).then_some(monitor_id);
            if target != self.wgc_target {
                self.wgc_target = target;
                self.wgc_retry = None;
                self.wgc = None;
                self.fallback = None;
            }
            if target.is_some()
                && self.source.supports_wgc()
                && self.wgc_retry.is_none_or(|at| Instant::now() >= at)
            {
                let result = (|| {
                    if self.wgc.is_none() {
                        self.stream = None;
                        if let Some(old) = self.last.take() {
                            recycle_arc_rgba(old);
                        }
                        self.settings = None;
                        self.wgc = Some(super::win_wgc::Capture::open(monitor_id)?);
                    }
                    let capture = self.wgc.as_mut().unwrap();
                    let frame = capture.next(fps, effective_max, video, video && allow_gpu)?;
                    self.backend = "Windows Graphics Capture";
                    self.fallback = if video {
                        capture.conversion_error.clone()
                    } else {
                        None
                    };
                    Ok::<_, anyhow::Error>(frame)
                })();
                match result {
                    Ok(frame) => return Ok(frame),
                    Err(e) => {
                        self.wgc = None;
                        self.wgc_retry = Some(Instant::now() + Duration::from_secs(10));
                        self.fallback = Some(format!("WGC: {e:#}"));
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let target = (video && allow_gpu && self.source.supports_sck_gpu()).then_some(monitor_id);
            if target != self.sck_target {
                self.sck_target = target;
                self.sck_retry = None;
                self.sck = None;
                self.fallback = None;
            }
            if target.is_some() && self.sck_retry.is_none_or(|at| Instant::now() >= at) {
                let result = (|| {
                    if self.sck.is_none() {
                        self.stream = None;
                        if let Some(old) = self.last.take() {
                            recycle_arc_rgba(old);
                        }
                        self.settings = None;
                        self.sck = Some(super::mac_sck::Capture::open(
                            monitor_id,
                            fps,
                            effective_max,
                        )?);
                    }
                    let capture = self.sck.as_mut().unwrap();
                    let frame = capture.next(fps, effective_max)?;
                    self.backend = "ScreenCaptureKit (NV12)";
                    self.fallback = None;
                    Ok::<_, anyhow::Error>(frame)
                })();
                match result {
                    Ok(frame) => return Ok(frame),
                    Err(e) => {
                        self.sck = None;
                        self.sck_retry = Some(Instant::now() + Duration::from_secs(10));
                        self.fallback = Some(format!("SCStream NV12: {e:#}"));
                    }
                }
            }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = allow_gpu;
        let image = self.capture(
            monitor_id,
            fps,
            requested_max,
            effective_max,
            video,
            hide_cursor,
        )?;
        self.backend = match (cfg!(windows), self.stream.is_some()) {
            (true, true) => "DXGI",
            (true, false) => "GDI",
            (false, true) if cfg!(target_os = "macos") => "ScreenCaptureKit",
            _ => "snapshot",
        };
        Ok(LiveFrame::Rgba(image))
    }

    pub fn capture(
        &mut self,
        monitor_id: Option<u32>,
        fps: u8,
        requested_max: u32,
        effective_max: u32,
        even: bool,
        hide_cursor: bool,
    ) -> Result<Arc<RgbaImage>> {
        // Do not restart native capture when the transport crosses an RTT
        // threshold. The final resize always uses the current network budget.
        // Some DXGI drivers composite the pointer into the desktop texture.
        // BitBlt captures desktop pixels without drawing the system pointer.
        // ScreenCaptureKit already excludes it in both modes.
        let snapshot_only = cfg!(target_os = "windows") && hide_cursor;
        let settings = (monitor_id, fps, requested_max, snapshot_only);
        if self.settings != Some(settings) || self.retry_at.is_some_and(|at| Instant::now() >= at) {
            self.stream = None;
            if let Some(old) = self.last.take() {
                recycle_arc_rgba(old);
            }
            self.settings = Some(settings);
            self.retry_at = None;
            if !snapshot_only {
                match self.source.open_stream(monitor_id, fps, requested_max) {
                    Ok(stream) => self.stream = stream,
                    Err(_) => self.retry_at = Some(Instant::now() + Duration::from_secs(10)),
                }
            }
        }

        let mut raw = None;
        if let Some(stream) = self.stream.as_mut() {
            let wait = Duration::from_millis(1000u64.div_ceil(u64::from(fps.max(1))).min(32));
            match stream.next_frame(wait) {
                Ok(Some(frame)) => raw = Some(frame),
                Ok(None) => {
                    // Reuse immutable pixels for stationary refinement and keyframe
                    // requests. Sample occasionally in case the OS stream stalled.
                    if self.last_size == (effective_max, even)
                        && self.last_update.elapsed() < Duration::from_secs(2)
                        && let Some(last) = &self.last
                    {
                        return Ok(last.clone());
                    }
                }
                Err(_) => {
                    self.stream = None;
                    if let Some(old) = self.last.take() {
                        recycle_arc_rgba(old);
                    }
                    self.retry_at = Some(Instant::now() + Duration::from_secs(10));
                }
            }
        }
        let watchdog = raw.is_none() && self.last_size == (effective_max, even);
        let raw = match raw {
            Some(frame) => frame,
            None => self.source.capture_raw(monitor_id)?.1,
        };
        let image = Arc::new(CaptureService::resize_raw(raw, effective_max, false, even));
        if watchdog && let Some(last) = self.last.as_ref() {
            if super::rgba_frames_equal_fast(last, &image) {
                recycle_arc_rgba(image);
                self.last_update = Instant::now();
                return Ok(last.clone());
            }
            // ScreenCaptureKit may stop delivering callbacks without closing
            // the receiver. If a snapshot proves it missed a change, resume
            // normal-rate polling immediately instead of staying at 0.5 fps.
            self.stream = None;
            if let Some(old) = self.last.take() {
                recycle_arc_rgba(old);
            }
            self.retry_at = Some(Instant::now() + Duration::from_secs(10));
        }
        if self.stream.is_some() {
            if let Some(old) = self.last.replace(image.clone()) {
                recycle_arc_rgba(old);
            }
            self.last_size = (effective_max, even);
            self.last_update = Instant::now();
        }
        Ok(image)
    }
}

impl Drop for LiveCapture {
    fn drop(&mut self) {
        if let Some(old) = self.last.take() {
            recycle_arc_rgba(old);
        }
    }
}

#[cfg(target_os = "windows")]
pub(super) fn open_native(
    monitor: &xcap::Monitor,
    _fps: u8,
    _requested_max: u32,
) -> Result<Box<dyn DesktopStream>> {
    Ok(Box::new(super::win_dxgi::Duplication::open(monitor.id()?)?))
}

#[cfg(target_os = "macos")]
pub(super) fn open_native(
    monitor: &xcap::Monitor,
    fps: u8,
    requested_max: u32,
) -> Result<Box<dyn DesktopStream>> {
    use std::sync::mpsc::{Receiver, RecvTimeoutError};
    use xcap::{OutputSize, VideoRecorder, VideoRecorderOptions};

    struct ScreenCaptureKit {
        frames: Receiver<xcap::Frame>,
        _recorder: StopOnDrop,
    }

    impl DesktopStream for ScreenCaptureKit {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<RgbaImage>> {
            let frame = match self.frames.recv_timeout(timeout) {
                Ok(frame) => frame,
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let image = RgbaImage::from_raw(frame.width, frame.height, frame.raw)
                .ok_or_else(|| anyhow::anyhow!("invalid ScreenCaptureKit frame"))?;
            Ok(Some(image))
        }
    }

    // Drop the zero-capacity receiver before stopping the recorder so a
    // callback blocked on delivery can exit before stopCapture completes.
    struct StopOnDrop(VideoRecorder);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            let _ = self.0.stop();
        }
    }

    let size = if requested_max <= monitor.width()?.max(monitor.height()?) {
        OutputSize::Logical
    } else {
        OutputSize::Native
    };
    let options = VideoRecorderOptions::default()
        .fps(u32::from(fps))
        .captures_cursor(false)
        .excludes_own_windows(false)
        .output_size(size);
    let (recorder, frames) = monitor.video_recorder_with_options(options)?;
    recorder.start()?;
    Ok(Box::new(ScreenCaptureKit {
        frames,
        _recorder: StopOnDrop(recorder),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyntheticScreenCapturer;
    use zerotwo_proto::MonitorInfo;

    struct Display;
    struct Updates(u8);

    impl DesktopStream for Updates {
        fn next_frame(&mut self, _: Duration) -> Result<Option<RgbaImage>> {
            self.0 += 1;
            match self.0 {
                1 => Ok(Some(RgbaImage::new(640, 360))),
                2 => Ok(None),
                _ => anyhow::bail!("access lost"),
            }
        }
    }

    impl ScreenCapturer for Display {
        fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
            SyntheticScreenCapturer::retina_single_display().list_monitors()
        }

        fn open_stream(
            &self,
            _: Option<u32>,
            _: u8,
            _: u32,
        ) -> Result<Option<Box<dyn DesktopStream>>> {
            Ok(Some(Box::new(Updates(0))))
        }

        fn capture_raw(&self, _: Option<u32>) -> Result<(MonitorInfo, RgbaImage)> {
            Ok((self.list_monitors()?.remove(0), RgbaImage::new(400, 301)))
        }
    }

    #[test]
    fn reuses_idle_pixels_recovers_access_loss_and_reopens_on_display_change() {
        let mut live = LiveCapture::new(Arc::new(Display));
        let mut next = |id| live.capture(Some(id), 60, 1920, 480, true, false).unwrap();
        let first = next(1);
        assert_eq!(first.dimensions(), (480, 270));
        assert!(Arc::ptr_eq(&first, &next(1)));
        assert_eq!(next(1).dimensions(), (400, 300));
        assert_eq!(next(1).dimensions(), (400, 300));
        assert_eq!(next(2).dimensions(), (480, 270));
    }
}
