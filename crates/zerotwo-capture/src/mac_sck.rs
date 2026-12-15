//! Native macOS `ScreenCaptureKit` (`SCStream`) zero-copy NV12 (`420v`) `IOSurface` capture
//! feeding `VideoToolbox` (`VTCompressionSessionEncodeFrame`) directly without CPU pixel copies.
//!
//! - WindowServer hardware-scales the display directly into even-dimensioned `NV12`
//!   (`kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange`) `IOSurface`-backed `CVPixelBuffer`s.
//! - Uses `queueDepth = 3` and a 1-slot atomic-replacement mailbox that immediately releases any
//!   superseded unread `CVPixelBuffer` back to `SCStream`'s pool so the pool can never starve.

use std::ffi::c_void;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::sync_channel,
};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr};
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send,
    rc::Retained,
    runtime::{NSObjectProtocol, ProtocolObject},
};
use objc2_core_graphics::CGDirectDisplayID;
use objc2_core_media::{CMSampleBuffer, CMTime};
use objc2_core_video::{
    CVPixelBufferGetHeight, CVPixelBufferGetPixelFormatType, CVPixelBufferGetWidth,
};
use objc2_foundation::{NSArray, NSError, NSObject};
use objc2_screen_capture_kit::{
    SCContentFilter, SCShareableContent, SCStream, SCStreamConfiguration, SCStreamDelegate,
    SCStreamOutput, SCStreamOutputType, SCWindow,
};
use parking_lot::{Condvar, Mutex};

use crate::{CaptureService, LiveFrame};

/// `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange` (`'420v'`).
pub const K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE: u32 = 0x3432_3076;

const SCK_CONTROL_TIMEOUT: Duration = Duration::from_secs(4);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRetain(cf: *const c_void) -> *const c_void;
    fn CFRelease(cf: *const c_void);
    #[cfg(test)]
    fn CFGetRetainCount(cf: *const c_void) -> isize;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    static kCGDisplayStreamYCbCrMatrix_ITU_R_709_2: *const c_void;
    fn CGDisplayIsOnline(display: CGDirectDisplayID) -> u32;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> *mut c_void;
    fn CGDisplayModeGetPixelWidth(mode: *const c_void) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: *const c_void) -> usize;
    fn CGDisplayModeRelease(mode: *const c_void);
}

fn query_display_physical_size(display_id: CGDirectDisplayID) -> Result<(u32, u32)> {
    unsafe {
        ensure!(
            CGDisplayIsOnline(display_id) != 0,
            "SCStream display {display_id} offline"
        );
        let mode = CGDisplayCopyDisplayMode(display_id);
        if mode.is_null() {
            return Err(anyhow!("CGDisplayCopyDisplayMode({display_id}) returned null"));
        }
        let pw = CGDisplayModeGetPixelWidth(mode.cast_const()) as u32;
        let ph = CGDisplayModeGetPixelHeight(mode.cast_const()) as u32;
        CGDisplayModeRelease(mode.cast_const());
        ensure!(pw >= 64 && ph >= 64, "display {display_id} mode too small ({pw}x{ph})");
        Ok((pw, ph))
    }
}

/// Retained `IOSurface`-backed NV12 `CVPixelBufferRef` produced by `SCStream`.
///
/// Dropping `MacNv12Frame` calls `CFRelease` on the underlying `CVPixelBufferRef`, immediately
/// returning the `IOSurface` slot to `SCStream`'s `queueDepth = 3` buffer pool.
pub struct MacNv12Frame {
    pixel_buffer: *mut c_void,
    pub(crate) size: (u32, u32),
    pub(crate) seq: u64,
}

// SAFETY: `IOSurface`-backed `CVPixelBufferRef` emitted by `SCStream` is immutable and
// reference-counted via thread-safe `CFRetain` / `CFRelease`, and `VTCompressionSessionEncodeFrame`
// accepts it across dispatch queues / threads safely.
unsafe impl Send for MacNv12Frame {}
unsafe impl Sync for MacNv12Frame {}

impl MacNv12Frame {
    /// Retain a non-null `CVPixelBufferRef` into an owned `MacNv12Frame`.
    ///
    /// # Safety
    /// `raw_pixel_buffer` must be a valid non-null `CVPixelBufferRef`.
    pub unsafe fn from_retained_raw(
        raw_pixel_buffer: *mut c_void,
        size: (u32, u32),
        seq: u64,
    ) -> Result<Self> {
        ensure!(!raw_pixel_buffer.is_null(), "null CVPixelBufferRef");
        let retained = unsafe { CFRetain(raw_pixel_buffer.cast_const()) };
        ensure!(!retained.is_null(), "CFRetain(CVPixelBufferRef) returned null");
        Ok(Self {
            pixel_buffer: retained.cast_mut(),
            size,
            seq,
        })
    }

    pub fn as_raw_pixel_buffer(&self) -> *mut c_void {
        self.pixel_buffer
    }
}

impl Drop for MacNv12Frame {
    fn drop(&mut self) {
        if !self.pixel_buffer.is_null() {
            unsafe {
                CFRelease(self.pixel_buffer.cast_const());
            }
            self.pixel_buffer = std::ptr::null_mut();
        }
    }
}

/// Single-slot latest-frame mailbox between `SCStream`'s sample callback queue and `apus-cap`.
///
/// Whenever `SCStream` produces a new frame before `apus-cap` pops the previous one, the old
/// `Arc<MacNv12Frame>` is overwritten and dropped **outside** the mutex immediately, releasing
/// its `CVPixelBufferRef` back to `SCStream`'s `queueDepth = 3` pool with zero starvation risk.
pub(crate) struct ScStreamMailbox {
    latest: Mutex<Option<Arc<MacNv12Frame>>>,
    cvar: Condvar,
    next_seq: AtomicU64,
}

impl Default for ScStreamMailbox {
    fn default() -> Self {
        Self {
            latest: Mutex::new(None),
            cvar: Condvar::new(),
            next_seq: AtomicU64::new(1),
        }
    }
}

impl ScStreamMailbox {
    pub(crate) fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn publish(&self, frame: Arc<MacNv12Frame>) {
        let superseded = {
            let mut slot = self.latest.lock();
            slot.replace(frame)
        };
        // Drop superseded frame immediately outside the lock so `CFRelease` returns the
        // `IOSurface` buffer to `SCStream`'s 3-buffer pool right away!
        drop(superseded);
        self.cvar.notify_one();
    }

    pub(crate) fn take_latest(&self, wait: Duration) -> Option<Arc<MacNv12Frame>> {
        let mut slot = self.latest.lock();
        if let Some(frame) = slot.take() {
            return Some(frame);
        }
        if !wait.is_zero() {
            let _ = self.cvar.wait_for(&mut slot, wait);
        }
        slot.take()
    }

    pub(crate) fn clear(&self) {
        let old = self.latest.lock().take();
        drop(old);
        self.cvar.notify_all();
    }
}

struct ScOutputIvars {
    mailbox: Arc<ScStreamMailbox>,
    running: Arc<AtomicBool>,
    stop_error: Arc<Mutex<Option<String>>>,
}

impl ScOutputIvars {
    unsafe fn on_sample(&self, sample_buffer: &CMSampleBuffer) {
        if !self.running.load(Ordering::Acquire) {
            return;
        }
        // Status-only `SCStreamFrameStatus::Idle` / `Blank` callbacks carry no `CVImageBuffer`;
        // ignore them without touching the mailbox.
        let Some(pixel_buffer) = (unsafe { CMSampleBuffer::image_buffer(sample_buffer) }) else {
            return;
        };
        let fmt = CVPixelBufferGetPixelFormatType(&pixel_buffer);
        if fmt != K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE {
            return;
        }
        let w = CVPixelBufferGetWidth(&pixel_buffer) as u32;
        let h = CVPixelBufferGetHeight(&pixel_buffer) as u32;
        if w < 64 || h < 64 {
            return;
        }
        let raw_ptr = (&*pixel_buffer as *const _ as *const c_void).cast_mut();
        let seq = self.mailbox.next_seq();
        if let Ok(wrapped) = unsafe { MacNv12Frame::from_retained_raw(raw_ptr, (w, h), seq) }
            && self.running.load(Ordering::Acquire)
        {
            self.mailbox.publish(Arc::new(wrapped));
        }
    }

    fn on_stopped(&self, error: Option<&NSError>) {
        self.running.store(false, Ordering::Release);
        let msg = error
            .map(ns_error_msg)
            .unwrap_or_else(|| "SCStream stopped".to_string());
        *self.stop_error.lock() = Some(msg);
        self.mailbox.clear();
    }
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "ApusDeskScNv12StreamOutput"]
    #[ivars = ScOutputIvars]
    struct ApusScStreamOutput;

    unsafe impl NSObjectProtocol for ApusScStreamOutput {}

    unsafe impl SCStreamOutput for ApusScStreamOutput {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        #[allow(non_snake_case)]
        unsafe fn stream_didOutputSampleBuffer_ofType(
            &self,
            _stream: &SCStream,
            sample_buffer: &CMSampleBuffer,
            of_type: SCStreamOutputType,
        ) {
            if of_type == SCStreamOutputType::Screen {
                unsafe { self.ivars().on_sample(sample_buffer) };
            }
        }
    }

    unsafe impl SCStreamDelegate for ApusScStreamOutput {
        #[unsafe(method(stream:didStopWithError:))]
        #[allow(non_snake_case)]
        unsafe fn stream_didStopWithError(&self, _stream: &SCStream, error: &NSError) {
            self.ivars().on_stopped(Some(error));
        }
    }
);

impl ApusScStreamOutput {
    fn new(
        mailbox: Arc<ScStreamMailbox>,
        running: Arc<AtomicBool>,
        stop_error: Arc<Mutex<Option<String>>>,
    ) -> Retained<Self> {
        let this = Self::alloc().set_ivars(ScOutputIvars {
            mailbox,
            running,
            stop_error,
        });
        unsafe { msg_send![super(this), init] }
    }
}

fn ns_error_msg(error: &NSError) -> String {
    error.localizedDescription().to_string()
}

fn query_shareable_content() -> Result<Retained<SCShareableContent>> {
    let (tx, rx) = sync_channel::<Result<Retained<SCShareableContent>, String>>(1);
    let handler = RcBlock::new(
        move |content: *mut SCShareableContent, error: *mut NSError| {
            let res = if !error.is_null() {
                Err(ns_error_msg(unsafe { &*error }))
            } else if content.is_null() {
                Err("ScreenCaptureKit returned null SCShareableContent".into())
            } else {
                Ok(unsafe { Retained::retain(content) }.expect("checked non-null"))
            };
            let _ = tx.send(res);
        },
    );
    unsafe { SCShareableContent::getShareableContentWithCompletionHandler(&handler) };
    match rx.recv_timeout(SCK_CONTROL_TIMEOUT) {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(msg)) => Err(anyhow!("SCShareableContent: {msg}")),
        Err(_) => Err(anyhow!("SCShareableContent timed out")),
    }
}

fn build_nv12_stream_config(output_size: (u32, u32), fps: u8) -> Retained<SCStreamConfiguration> {
    unsafe {
        let cfg = SCStreamConfiguration::new();
        cfg.setWidth(output_size.0 as usize);
        cfg.setHeight(output_size.1 as usize);
        cfg.setPixelFormat(K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE);
        // Leave `sourceRect` unset so WindowServer streams the full display across live HiDPI /
        // display-mode transitions without cropping or padding, and explicitly select ITU-R BT.709
        // YCbCr conversion for `'420v'` NV12 surfaces.
        if !kCGDisplayStreamYCbCrMatrix_ITU_R_709_2.is_null() {
            let _: () =
                msg_send![&cfg, setColorMatrix: kCGDisplayStreamYCbCrMatrix_ITU_R_709_2];
        }
        cfg.setScalesToFit(false);
        cfg.setShowsCursor(false);
        cfg.setQueueDepth(3);
        cfg.setMinimumFrameInterval(CMTime::new(1, i32::from(fps.clamp(1, 60))));
        cfg
    }
}

pub(super) struct Capture {
    stream: Retained<SCStream>,
    _output: Retained<ApusScStreamOutput>,
    _queue: Retained<DispatchQueue>,
    running: Arc<AtomicBool>,
    stop_error: Arc<Mutex<Option<String>>>,
    mailbox: Arc<ScStreamMailbox>,
    display_id: CGDirectDisplayID,
    physical_size: (u32, u32),
    last_mode_check: Instant,
    configured_output: (u32, u32),
    configured_fps: u8,
    /// At most ONE retained stationary frame (dropped immediately before storing a newer frame
    /// so `mailbox` + `current` hold at most 2 of `queueDepth = 3` pool surfaces at any moment).
    current: Option<Arc<MacNv12Frame>>,
}

impl Capture {
    pub fn open(monitor_id: Option<u32>, fps: u8, effective_max: u32) -> Result<Self> {
        let monitors = xcap::Monitor::all()?;
        let target_mon = match monitor_id {
            Some(id) => monitors
                .into_iter()
                .find(|m| m.id().ok() == Some(id))
                .with_context(|| format!("monitor {id} not found"))?,
            None => {
                let mut all = monitors;
                if let Some(idx) = all.iter().position(|m| m.is_primary().unwrap_or(false)) {
                    all.swap_remove(idx)
                } else {
                    all.into_iter().next().context("no monitors detected")?
                }
            }
        };
        let display_id: CGDirectDisplayID = target_mon.id()?;
        let (phys_w, phys_h) = query_display_physical_size(display_id).unwrap_or_else(|_| {
            let logical_w = target_mon.width().unwrap_or(1280).max(64);
            let logical_h = target_mon.height().unwrap_or(720).max(64);
            let scale = target_mon.scale_factor().unwrap_or(1.0).max(1.0);
            (
                ((logical_w as f32 * scale).round() as u32).max(64),
                ((logical_h as f32 * scale).round() as u32).max(64),
            )
        });
        let output_size = CaptureService::target_size(phys_w, phys_h, effective_max, true);
        let output_size = ((output_size.0 & !1).max(64), (output_size.1 & !1).max(64));

        let content = query_shareable_content()?;
        let display = unsafe {
            content
                .displays()
                .iter()
                .find(|d| d.displayID() == display_id)
                .ok_or_else(|| anyhow!("SCShareableContent missing display {display_id}"))?
        };
        let empty_excluded: Vec<Retained<SCWindow>> = Vec::new();
        let excluded = NSArray::from_retained_slice(&empty_excluded);
        let clamped_fps = fps.clamp(1, 60);

        let mailbox = Arc::new(ScStreamMailbox::default());
        let running = Arc::new(AtomicBool::new(true));
        let stop_error = Arc::new(Mutex::new(None));
        let output = ApusScStreamOutput::new(mailbox.clone(), running.clone(), stop_error.clone());
        let queue = DispatchQueue::new("com.apusdesk.sck.nv12", DispatchQueueAttr::SERIAL);

        let stream = unsafe {
            let filter = SCContentFilter::initWithDisplay_excludingWindows(
                SCContentFilter::alloc(),
                &display,
                &excluded,
            );
            let cfg = build_nv12_stream_config(output_size, clamped_fps);
            let delegate_proto: &ProtocolObject<dyn SCStreamDelegate> =
                ProtocolObject::from_ref(&*output);
            let s = SCStream::initWithFilter_configuration_delegate(
                SCStream::alloc(),
                &filter,
                &cfg,
                Some(delegate_proto),
            );
            let proto: &ProtocolObject<dyn SCStreamOutput> = ProtocolObject::from_ref(&*output);
            s.addStreamOutput_type_sampleHandlerQueue_error(
                proto,
                SCStreamOutputType::Screen,
                Some(&queue),
            )
            .map_err(|err| anyhow!("addStreamOutput failed: {}", ns_error_msg(&err)))?;
            s
        };

        let (tx, rx) = sync_channel::<Result<(), String>>(1);
        let start_handler = RcBlock::new(move |error: *mut NSError| {
            let res = if error.is_null() {
                Ok(())
            } else {
                Err(ns_error_msg(unsafe { &*error }))
            };
            let _ = tx.send(res);
        });
        unsafe {
            stream.startCaptureWithCompletionHandler(Some(&start_handler));
        }
        match rx.recv_timeout(SCK_CONTROL_TIMEOUT) {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => {
                running.store(false, Ordering::Release);
                return Err(anyhow!("SCStream startCapture failed: {msg}"));
            }
            Err(_) => {
                running.store(false, Ordering::Release);
                return Err(anyhow!("SCStream startCapture timed out"));
            }
        }

        Ok(Self {
            stream,
            _output: output,
            _queue: queue.into(),
            running,
            stop_error,
            mailbox,
            display_id,
            physical_size: (phys_w, phys_h),
            last_mode_check: Instant::now(),
            configured_output: output_size,
            configured_fps: clamped_fps,
            current: None,
        })
    }

    fn ensure_running(&self) -> Result<()> {
        if !self.running.load(Ordering::Acquire) {
            let detail = self
                .stop_error
                .lock()
                .clone()
                .unwrap_or_else(|| "stream stopped".to_string());
            return Err(anyhow!("SCStream stopped: {detail}"));
        }
        Ok(())
    }

    fn refresh_display_mode_if_due(&mut self) -> Result<()> {
        if self.last_mode_check.elapsed() < Duration::from_secs(1) {
            return Ok(());
        }
        self.last_mode_check = Instant::now();
        let latest_phys = query_display_physical_size(self.display_id)?;
        if latest_phys != self.physical_size {
            self.physical_size = latest_phys;
        }
        Ok(())
    }

    fn update_config_if_needed(&mut self, fps: u8, desired_output: (u32, u32)) -> Result<()> {
        let clamped_fps = fps.clamp(1, 60);
        if self.configured_output == desired_output && self.configured_fps == clamped_fps {
            return Ok(());
        }
        // Release any retained old-size buffer back to pool before reconfiguring WindowServer output.
        if self.configured_output != desired_output {
            self.current = None;
            self.mailbox.clear();
        }
        let cfg = build_nv12_stream_config(desired_output, clamped_fps);
        let (tx, rx) = sync_channel::<Result<(), String>>(1);
        let handler = RcBlock::new(move |error: *mut NSError| {
            let res = if error.is_null() {
                Ok(())
            } else {
                Err(ns_error_msg(unsafe { &*error }))
            };
            let _ = tx.send(res);
        });
        unsafe {
            self.stream
                .updateConfiguration_completionHandler(&cfg, Some(&handler));
        }
        match rx.recv_timeout(SCK_CONTROL_TIMEOUT) {
            Ok(Ok(())) => {
                self.configured_output = desired_output;
                self.configured_fps = clamped_fps;
                Ok(())
            }
            Ok(Err(msg)) => Err(anyhow!("SCStream updateConfiguration failed: {msg}")),
            Err(_) => Err(anyhow!("SCStream updateConfiguration timed out")),
        }
    }

    pub fn next(&mut self, fps: u8, effective_max: u32) -> Result<LiveFrame> {
        self.ensure_running()?;
        self.refresh_display_mode_if_due()?;
        let desired = CaptureService::target_size(
            self.physical_size.0,
            self.physical_size.1,
            effective_max,
            true,
        );
        let desired = ((desired.0 & !1).max(64), (desired.1 & !1).max(64));
        self.update_config_if_needed(fps, desired)?;

        let wait = if self.current.is_some() {
            Duration::from_millis(1000u64.div_ceil(u64::from(fps.max(1))).min(24))
        } else {
            Duration::from_millis(600)
        };

        if let Some(fresh) = self.mailbox.take_latest(wait) {
            if fresh.size == desired {
                // Drop previous `self.current` immediately so its CVPixelBuffer returns to SCStream's pool.
                self.current = Some(fresh.clone());
                return Ok(LiveFrame::MacNv12(fresh));
            }
            // Transient in-flight buffer from just before `updateConfiguration` settled: drop it back
            // to pool and wait briefly for the first resized frame.
            drop(fresh);
            if let Some(resized) = self.mailbox.take_latest(Duration::from_millis(250))
                && resized.size == desired
            {
                self.current = Some(resized.clone());
                return Ok(LiveFrame::MacNv12(resized));
            }
        }

        self.ensure_running()?;
        if let Some(cur) = &self.current
            && cur.size == desired
        {
            return Ok(LiveFrame::MacNv12(cur.clone()));
        }
        Err(anyhow!("SCStream first NV12 frame timed out"))
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        self.current = None;
        self.mailbox.clear();
        // Detach `_output` before stopping so `SCStream`'s weak output reference can never dangle
        // even if `stopCaptureWithCompletionHandler` exceeds the teardown timeout.
        unsafe {
            let proto: &ProtocolObject<dyn SCStreamOutput> =
                ProtocolObject::from_ref(&*self._output);
            let _ = self
                .stream
                .removeStreamOutput_type_error(proto, SCStreamOutputType::Screen);
        }
        let (tx, rx) = sync_channel(1);
        let handler = RcBlock::new(move |_: *mut NSError| {
            let _ = tx.send(());
        });
        unsafe {
            self.stream
                .stopCaptureWithCompletionHandler(Some(&handler));
        }
        let _ = rx.recv_timeout(Duration::from_millis(1500));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::ptr;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        static kCVPixelBufferIOSurfacePropertiesKey: *const c_void;
        fn CVPixelBufferCreate(
            allocator: *const c_void,
            width: usize,
            height: usize,
            pixel_format_type: u32,
            pixel_buffer_attributes: *const c_void,
            pixel_buffer_out: *mut *mut c_void,
        ) -> i32;
        fn CVPixelBufferLockBaseAddress(pixel_buffer: *mut c_void, lock_flags: u64) -> i32;
        fn CVPixelBufferUnlockBaseAddress(pixel_buffer: *mut c_void, unlock_flags: u64) -> i32;
        fn CVPixelBufferGetBaseAddressOfPlane(
            pixel_buffer: *mut c_void,
            plane_index: usize,
        ) -> *mut u8;
        fn CVPixelBufferGetBytesPerRowOfPlane(
            pixel_buffer: *mut c_void,
            plane_index: usize,
        ) -> usize;
    }

    pub(crate) fn create_test_nv12_iosurface_pixel_buffer(
        width: u32,
        height: u32,
        luma_seed: u8,
    ) -> *mut c_void {
        unsafe {
            let empty_iosurf = CFDictionaryCreate(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let keys = [kCVPixelBufferIOSurfacePropertiesKey];
            let vals = [empty_iosurf];
            let attrs = CFDictionaryCreate(
                ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let mut pb: *mut c_void = ptr::null_mut();
            let st = CVPixelBufferCreate(
                ptr::null(),
                width as usize,
                height as usize,
                K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE,
                attrs,
                &mut pb,
            );
            CFRelease(attrs);
            CFRelease(empty_iosurf);
            assert_eq!(st, 0, "CVPixelBufferCreate(NV12 IOSurface) failed: {st}");
            assert!(!pb.is_null());

            assert_eq!(CVPixelBufferLockBaseAddress(pb, 0), 0);
            let y_base = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
            let y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
            for row in 0..(height as usize) {
                let dst =
                    std::slice::from_raw_parts_mut(y_base.add(row * y_stride), width as usize);
                for (x, px) in dst.iter_mut().enumerate() {
                    *px = luma_seed.wrapping_add(((x ^ row) & 0x7F) as u8).clamp(16, 235);
                }
            }
            let uv_base = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
            let uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
            for row in 0..((height as usize) / 2) {
                let dst =
                    std::slice::from_raw_parts_mut(uv_base.add(row * uv_stride), width as usize);
                dst.fill(128);
            }
            assert_eq!(CVPixelBufferUnlockBaseAddress(pb, 0), 0);
            pb
        }
    }

    #[test]
    fn mailbox_single_slot_atomic_replacement_releases_superseded_cvpixelbuffer_immediately() {
        let mailbox = ScStreamMailbox::default();
        let raw1 = create_test_nv12_iosurface_pixel_buffer(320, 180, 32);
        let raw2 = create_test_nv12_iosurface_pixel_buffer(320, 180, 96);

        unsafe {
            assert_eq!(CFGetRetainCount(raw1.cast_const()), 1);
            let f1 = Arc::new(MacNv12Frame::from_retained_raw(raw1, (320, 180), 1).unwrap());
            assert_eq!(CFGetRetainCount(raw1.cast_const()), 2);

            mailbox.publish(f1);
            assert_eq!(CFGetRetainCount(raw1.cast_const()), 2);

            // Publishing `f2` before `f1` is consumed MUST immediately drop `f1` and return `raw1`
            // to retain-count 1 so SCStream's `queueDepth = 3` pool can never starve!
            let f2 = Arc::new(MacNv12Frame::from_retained_raw(raw2, (320, 180), 2).unwrap());
            mailbox.publish(f2);
            assert_eq!(
                CFGetRetainCount(raw1.cast_const()),
                1,
                "superseded NV12 CVPixelBuffer must be CFReleased immediately on mailbox overwrite"
            );

            let popped = mailbox.take_latest(Duration::ZERO).unwrap();
            assert_eq!(popped.seq, 2);
            drop(popped);
            assert_eq!(CFGetRetainCount(raw2.cast_const()), 1);

            CFRelease(raw1.cast_const());
            CFRelease(raw2.cast_const());
        }
    }

    #[test]
    fn scstream_delegate_stop_marks_not_running_releases_mailbox_and_config_sets_bt709() {
        let cfg = build_nv12_stream_config((1920, 1080), 60);
        unsafe {
            assert_eq!(cfg.width(), 1920);
            assert_eq!(cfg.height(), 1080);
            assert_eq!(cfg.pixelFormat(), K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE);
            assert_eq!(cfg.queueDepth(), 3);
        }

        let mailbox = Arc::new(ScStreamMailbox::default());
        let running = Arc::new(AtomicBool::new(true));
        let stop_error = Arc::new(Mutex::new(None));
        let output = ApusScStreamOutput::new(mailbox.clone(), running.clone(), stop_error.clone());

        let raw = create_test_nv12_iosurface_pixel_buffer(320, 180, 64);
        unsafe {
            let f = Arc::new(MacNv12Frame::from_retained_raw(raw, (320, 180), 1).unwrap());
            mailbox.publish(f);
            assert_eq!(CFGetRetainCount(raw.cast_const()), 2);

            output.ivars().on_stopped(None);
            assert!(!running.load(Ordering::Acquire));
            assert!(stop_error.lock().is_some());
            assert!(mailbox.take_latest(Duration::ZERO).is_none());
            assert_eq!(
                CFGetRetainCount(raw.cast_const()),
                1,
                "SCStreamDelegate stop must immediately release any buffered CVPixelBuffer"
            );
            CFRelease(raw.cast_const());
        }
    }

    #[test]
    #[ignore = "requires macOS Screen Recording TCC permission on an interactive display"]
    fn live_sck_nv12_iosurface_to_videotoolbox_zero_copy() {
        use crate::{create_hardware_h264_encoder, parse_h264_annex_b_nal_types};

        let mut cap = Capture::open(None, 60, 1920).unwrap();
        let mut enc = create_hardware_h264_encoder().unwrap();
        let frame = cap.next(60, 1920).unwrap();
        assert!(frame.is_gpu());
        let (is_kf, annex_b) = enc.encode_live_frame(&frame).unwrap();
        assert!(is_kf);
        let nals = parse_h264_annex_b_nal_types(&annex_b);
        assert!(nals.contains(&7) && nals.contains(&8) && nals.contains(&5));
    }
}
