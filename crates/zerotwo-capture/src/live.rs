use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;

use super::{CaptureService, RgbaImage, ScreenCapturer};

/// Confined to the session's capture thread. None means no desktop change;
/// errors (including DXGI access loss) switch the session to snapshots.
pub trait DesktopStream {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<RgbaImage>>;
}

pub struct LiveCapture {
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
            source,
            stream: None,
            settings: None,
            retry_at: None,
            last: None,
            last_size: (0, false),
            last_update: Instant::now(),
        }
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
            self.last = None;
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
                    self.last = None;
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
            if last == &image {
                self.last_update = Instant::now();
                return Ok(last.clone());
            }
            // ScreenCaptureKit may stop delivering callbacks without closing
            // the receiver. If a snapshot proves it missed a change, resume
            // normal-rate polling immediately instead of staying at 0.5 fps.
            self.stream = None;
            self.last = None;
            self.retry_at = Some(Instant::now() + Duration::from_secs(10));
        }
        if self.stream.is_some() {
            self.last = Some(image.clone());
            self.last_size = (effective_max, even);
            self.last_update = Instant::now();
        }
        Ok(image)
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
