//! Screen capture, WebP/JPEG/PNG encoding, native macOS `VideoToolbox` low-latency H.264
//! Annex-B hardware video encoding, Retina/HiDPI coordinate mapping matrix, and low-latency
//! QUIC Datagram frame chunking.

pub mod h264;
pub use h264::{
    inspect_sps_vui_reorder_restriction, patch_annex_b_sps_zero_reorder,
    patch_sps_zero_reorder_latency, rgba_frames_equal_fast,
};
pub mod pacing;
pub use pacing::{
    FramePacer, LiveStreamActivityGuard, promote_capture_thread_qos, promote_encoder_thread_qos,
};
#[cfg(target_os = "macos")]
pub mod h264_macos;
#[cfg(target_os = "macos")]
pub mod mac_sck;
#[cfg(target_os = "macos")]
pub use mac_sck::MacNv12Frame;
#[cfg(any(windows, test))]
mod h264_windows;
mod live;
pub use live::{DesktopStream, LiveCapture, LiveFrame};
#[cfg(windows)]
mod win_wgc;
#[cfg(windows)]
pub use win_wgc::GpuFrame;
#[cfg(target_os = "windows")]
mod win_dxgi;
pub mod win_fast_gdi;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
pub use image::RgbaImage;
use image::{
    ExtendedColorType, ImageEncoder, Rgba,
    codecs::{png::PngEncoder, webp::WebPEncoder},
    imageops::FilterType,
};
use parking_lot::{Mutex, RwLock};
use rayon::prelude::*;
use zerotwo_proto::{
    DEFAULT_DATAGRAM_MEDIA_CHUNK_SIZE, ImageFormat, LiveMediaCodec, MediaDatagramHeader, MediaRect,
    MonitorInfo, fragment_media_frame,
};

/// Cached transformation matrix between a resized AI screenshot and OS logical desktop coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MonitorTransform {
    pub monitor_id: u32,
    pub image_width: u32,
    pub image_height: u32,
    pub logical_x: i32,
    pub logical_y: i32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub scale_factor: f32,
}

impl MonitorTransform {
    /// Convert `(sx, sy)` pixel coordinates on the screenshot (`0..image_width`, `0..image_height`)
    /// into OS logical desktop coordinates (`CGEvent` points on macOS, DPI-aware virtual screen coords on Windows).
    pub fn screenshot_to_logical(&self, sx: f64, sy: f64) -> Result<(i32, i32)> {
        if !sx.is_finite() || !sy.is_finite() {
            return Err(anyhow!("screenshot coordinates must be finite numbers"));
        }
        if self.image_width == 0
            || self.image_height == 0
            || self.logical_width == 0
            || self.logical_height == 0
        {
            return Err(anyhow!("invalid zero-sized monitor transform"));
        }

        let norm_x = (sx / f64::from(self.image_width)).clamp(0.0, 1.0);
        let norm_y = (sy / f64::from(self.image_height)).clamp(0.0, 1.0);

        let max_lx = self.logical_x + (self.logical_width as i32) - 1;
        let max_ly = self.logical_y + (self.logical_height as i32) - 1;

        let mapped_x =
            (f64::from(self.logical_x) + norm_x * f64::from(self.logical_width)).round() as i32;
        let mapped_y =
            (f64::from(self.logical_y) + norm_y * f64::from(self.logical_height)).round() as i32;

        Ok((
            mapped_x.clamp(self.logical_x, max_lx),
            mapped_y.clamp(self.logical_y, max_ly),
        ))
    }

    /// Project an OS logical desktop coordinate `(lx, ly)` back onto screenshot pixel coordinates.
    pub fn logical_to_screenshot(&self, lx: i32, ly: i32) -> Option<(f64, f64)> {
        if self.logical_width == 0 || self.logical_height == 0 {
            return None;
        }
        let rel_x = f64::from(lx - self.logical_x) / f64::from(self.logical_width);
        let rel_y = f64::from(ly - self.logical_y) / f64::from(self.logical_height);
        Some((
            (rel_x * f64::from(self.image_width)).clamp(0.0, f64::from(self.image_width)),
            (rel_y * f64::from(self.image_height)).clamp(0.0, f64::from(self.image_height)),
        ))
    }
}

/// Thread-safe DPI mapping cache exclusively tracking AI VLM screenshots (isolated from background 60fps video streams).
#[derive(Debug, Default)]
pub struct DpiMapper {
    inner: RwLock<DpiMapperState>,
}

#[derive(Debug, Default)]
struct DpiMapperState {
    transforms: HashMap<u32, MonitorTransform>,
    last_monitor_id: Option<u32>,
}

impl DpiMapper {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_transform(&self, transform: MonitorTransform) {
        let mut guard = self.inner.write();
        guard.transforms.insert(transform.monitor_id, transform);
        guard.last_monitor_id = Some(transform.monitor_id);
    }

    pub fn get_transform(&self, monitor_id: Option<u32>) -> Option<MonitorTransform> {
        let guard = self.inner.read();
        let id = monitor_id.or(guard.last_monitor_id)?;
        guard.transforms.get(&id).copied()
    }

    pub fn map_screenshot_to_logical(
        &self,
        monitor_id: Option<u32>,
        sx: f64,
        sy: f64,
    ) -> Result<(u32, i32, i32)> {
        let transform = self.get_transform(monitor_id).ok_or_else(|| {
            anyhow!(
                "no screenshot DPI transform cached yet; call capture_screen first or use coord_space='logical'"
            )
        })?;
        let (lx, ly) = transform.screenshot_to_logical(sx, sy)?;
        Ok((transform.monitor_id, lx, ly))
    }
}

#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub monitor: MonitorInfo,
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub image_width: u32,
    pub image_height: u32,
}

/// Trait abstracting raw screen capture so headless unit/integration tests can run deterministically
/// even when OS GUI Screen Recording permissions are unavailable.
pub trait ScreenCapturer: Send + Sync + 'static {
    #[cfg(windows)]
    fn supports_wgc(&self) -> bool {
        false
    }
    #[cfg(target_os = "macos")]
    fn supports_sck_gpu(&self) -> bool {
        false
    }
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>>;
    fn capture_raw(&self, monitor_id: Option<u32>) -> Result<(MonitorInfo, RgbaImage)>;
    /// Open a per-session change-driven source on the capture thread, if supported.
    fn open_stream(
        &self,
        _monitor_id: Option<u32>,
        _fps: u8,
        _max_dimension: u32,
    ) -> Result<Option<Box<dyn DesktopStream>>> {
        Ok(None)
    }
}

/// Production cross-platform screen capturer powered by `xcap` (`CoreGraphics`/`ScreenCaptureKit` on macOS, `DXGI`/`GDI` on Windows).
///
/// Caches `MonitorInfo` metadata (`friendly_name`, `scale_factor`, bounds) for 3 seconds so 60fps
/// capture never invokes expensive Win32 `QueryDisplayConfig` / `LoadLibrary` calls on every frame.
#[derive(Debug, Default)]
pub struct NativeScreenCapturer {
    info_cache: Mutex<Option<(Instant, Vec<MonitorInfo>)>>,
}

impl NativeScreenCapturer {
    pub fn new() -> Self {
        Self::default()
    }

    fn monitor_to_info(m: &xcap::Monitor) -> Result<MonitorInfo> {
        Ok(MonitorInfo {
            id: m.id().unwrap_or(0),
            name: m
                .friendly_name()
                .or_else(|_| m.name())
                .unwrap_or_else(|_| "Display".to_string()),
            is_primary: m.is_primary().unwrap_or(false),
            logical_x: m.x().unwrap_or(0),
            logical_y: m.y().unwrap_or(0),
            logical_width: m.width().context("failed querying monitor width")?,
            logical_height: m.height().context("failed querying monitor height")?,
            scale_factor: m.scale_factor().unwrap_or(1.0),
        })
    }

    fn refresh_cached_infos(&self, monitors: &[xcap::Monitor]) -> Vec<MonitorInfo> {
        let mut list = Vec::with_capacity(monitors.len());
        for m in monitors {
            if let Ok(info) = Self::monitor_to_info(m) {
                list.push(info);
            }
        }
        *self.info_cache.lock() = Some((Instant::now(), list.clone()));
        list
    }

    fn lookup_or_refresh_info(
        &self,
        monitors: &[xcap::Monitor],
        target: &xcap::Monitor,
    ) -> Result<MonitorInfo> {
        let target_id = target.id().unwrap_or(0);
        {
            let guard = self.info_cache.lock();
            if let Some((at, cached)) = guard.as_ref()
                && at.elapsed() < Duration::from_secs(3)
                && cached.len() == monitors.len()
                && let Some(found) = cached.iter().find(|i| i.id == target_id)
            {
                return Ok(found.clone());
            }
        }
        let refreshed = self.refresh_cached_infos(monitors);
        refreshed
            .into_iter()
            .find(|i| i.id == target_id)
            .or_else(|| Self::monitor_to_info(target).ok())
            .ok_or_else(|| anyhow!("failed resolving target monitor metadata"))
    }
}

impl ScreenCapturer for NativeScreenCapturer {
    #[cfg(windows)]
    fn supports_wgc(&self) -> bool {
        true
    }
    #[cfg(target_os = "macos")]
    fn supports_sck_gpu(&self) -> bool {
        true
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    fn open_stream(
        &self,
        monitor_id: Option<u32>,
        fps: u8,
        max_dimension: u32,
    ) -> Result<Option<Box<dyn DesktopStream>>> {
        let monitors = xcap::Monitor::all()?;
        let target = match monitor_id {
            Some(id) => monitors.iter().find(|m| m.id().ok() == Some(id)),
            None => monitors
                .iter()
                .find(|m| m.is_primary().unwrap_or(false))
                .or_else(|| monitors.first()),
        }
        .context("live capture display unavailable")?;
        live::open_native(target, fps, max_dimension).map(Some)
    }

    fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        let monitors = xcap::Monitor::all().context("xcap::Monitor::all() failed")?;
        Ok(self.refresh_cached_infos(&monitors))
    }

    fn capture_raw(&self, monitor_id: Option<u32>) -> Result<(MonitorInfo, RgbaImage)> {
        // Fast path on Windows: when `MonitorInfo` metadata was refreshed within the last 3s,
        // capture straight from our persistent memory-mapped `CreateDIBSection` without invoking
        // `EnumDisplayMonitors`, `EnumDisplaySettingsW`, `CreateCompatibleBitmap`, or `GetDIBits`!
        #[cfg(target_os = "windows")]
        {
            let cached_hit = {
                let guard = self.info_cache.lock();
                guard.as_ref().and_then(|(at, list)| {
                    if at.elapsed() >= Duration::from_secs(3) || list.is_empty() {
                        return None;
                    }
                    if let Some(tid) = monitor_id {
                        list.iter().find(|i| i.id == tid).cloned()
                    } else {
                        list.iter()
                            .find(|i| i.is_primary)
                            .or_else(|| list.first())
                            .cloned()
                    }
                })
            };
            if let Some(cached_info) = cached_hit
                && let Ok(rgba) = win_fast_gdi::capture_rect_fast(
                    cached_info.logical_x,
                    cached_info.logical_y,
                    cached_info.logical_width,
                    cached_info.logical_height,
                )
            {
                return Ok((cached_info, rgba));
            }
        }

        let monitors = xcap::Monitor::all().context("failed enumerating displays")?;
        if monitors.is_empty() {
            return Err(anyhow!("no active displays detected"));
        }

        let target = if let Some(target_id) = monitor_id {
            monitors
                .iter()
                .find(|m| m.id().ok() == Some(target_id))
                .ok_or_else(|| anyhow!("monitor_id {target_id} not found"))?
        } else {
            let cached_primary_id = self
                .info_cache
                .lock()
                .as_ref()
                .and_then(|(_, list)| list.iter().find(|i| i.is_primary).map(|i| i.id));
            if let Some(pid) = cached_primary_id
                && let Some(found) = monitors.iter().find(|m| m.id().ok() == Some(pid))
            {
                found
            } else {
                monitors
                    .iter()
                    .find(|m| m.is_primary().unwrap_or(false))
                    .unwrap_or(&monitors[0])
            }
        };

        let mut info = self.lookup_or_refresh_info(&monitors, target)?;
        #[cfg(target_os = "windows")]
        let rgba = match win_fast_gdi::capture_rect_fast(
            info.logical_x,
            info.logical_y,
            info.logical_width,
            info.logical_height,
        ) {
            Ok(img) => img,
            Err(_) => target
                .capture_image()
                .context("screen capture failed on target display")?,
        };
        #[cfg(not(target_os = "windows"))]
        let rgba = target.capture_image().with_context(|| {
            if cfg!(target_os = "macos") {
                "screen capture failed — grant Screen Recording permission in System Settings -> Privacy & Security -> Screen Recording"
            } else {
                "screen capture failed on target display"
            }
        })?;
        // If monitor resolution changed dynamically while cached, refresh metadata immediately
        let expected_phys_w =
            (f64::from(info.logical_width) * f64::from(info.scale_factor)).round() as u32;
        if rgba.width() != info.logical_width && rgba.width().abs_diff(expected_phys_w) > 4 {
            if let Ok(fresh) = Self::monitor_to_info(target) {
                info = fresh;
            }
            *self.info_cache.lock() = None;
        }
        Ok((info, rgba))
    }
}

/// Deterministic synthetic HiDPI test display capturer (e.g. simulates a 2880x1800 2x Retina display
/// with logical bounds 1440x900) for automated CI & integration tests.
#[derive(Debug, Clone)]
pub struct SyntheticScreenCapturer {
    monitors: Vec<(MonitorInfo, u32, u32)>,
}

impl Default for SyntheticScreenCapturer {
    fn default() -> Self {
        Self::retina_single_display()
    }
}

impl SyntheticScreenCapturer {
    pub fn retina_single_display() -> Self {
        Self {
            monitors: vec![(
                MonitorInfo {
                    id: 1,
                    name: "Synthetic Retina Display".into(),
                    is_primary: true,
                    logical_x: 0,
                    logical_y: 0,
                    logical_width: 1440,
                    logical_height: 900,
                    scale_factor: 2.0,
                },
                2880,
                1800,
            )],
        }
    }

    pub fn dual_display_with_negative_offset() -> Self {
        Self {
            monitors: vec![
                (
                    MonitorInfo {
                        id: 1,
                        name: "Primary Retina".into(),
                        is_primary: true,
                        logical_x: 0,
                        logical_y: 0,
                        logical_width: 1440,
                        logical_height: 900,
                        scale_factor: 2.0,
                    },
                    2880,
                    1800,
                ),
                (
                    MonitorInfo {
                        id: 2,
                        name: "Left External 4K (150% DPI)".into(),
                        is_primary: false,
                        logical_x: -2560,
                        logical_y: -120,
                        logical_width: 2560,
                        logical_height: 1440,
                        scale_factor: 1.5,
                    },
                    3840,
                    2160,
                ),
            ],
        }
    }
}

impl ScreenCapturer for SyntheticScreenCapturer {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        Ok(self.monitors.iter().map(|(m, _, _)| m.clone()).collect())
    }

    fn capture_raw(&self, monitor_id: Option<u32>) -> Result<(MonitorInfo, RgbaImage)> {
        let (info, phys_w, phys_h) = if let Some(id) = monitor_id {
            self.monitors
                .iter()
                .find(|(m, _, _)| m.id == id)
                .ok_or_else(|| anyhow!("synthetic monitor {id} not found"))?
        } else {
            &self.monitors[0]
        };

        // Generate a crisp test pattern image with grid lines so encoders produce realistic WebP/JPEG output
        let mut img = RgbaImage::new(*phys_w, *phys_h);
        for y in 0..*phys_h {
            for x in 0..*phys_w {
                let is_grid = (x % 160 == 0) || (y % 160 == 0);
                let pixel = if is_grid {
                    Rgba([0, 210, 255, 255])
                } else {
                    Rgba([
                        ((x / 16) % 64 + 18) as u8,
                        ((y / 16) % 64 + 22) as u8,
                        42,
                        255,
                    ])
                };
                img.put_pixel(x, y, pixel);
            }
        }
        Ok((info.clone(), img))
    }
}

/// High-level screen capture + resizing + encoding + DPI coordinate tracking service.
#[derive(Clone)]
pub struct CaptureService {
    capturer: Arc<dyn ScreenCapturer>,
    dpi_mapper: Arc<DpiMapper>,
}

impl CaptureService {
    pub fn new(capturer: Arc<dyn ScreenCapturer>, dpi_mapper: Arc<DpiMapper>) -> Self {
        Self {
            capturer,
            dpi_mapper,
        }
    }

    pub fn new_native() -> Self {
        Self::new(
            Arc::new(NativeScreenCapturer::new()),
            Arc::new(DpiMapper::new()),
        )
    }

    pub fn dpi_mapper(&self) -> &Arc<DpiMapper> {
        &self.dpi_mapper
    }

    pub fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        self.capturer.list_monitors()
    }

    pub fn live_capture(&self) -> LiveCapture {
        LiveCapture::new(self.capturer.clone())
    }

    /// Capture and resize a raw RGBA frame without encoding (optionally rounding to even dimensions for H.264 4:2:0).
    pub fn capture_raw_resized(
        &self,
        monitor_id: Option<u32>,
        max_dimension: u32,
        fast_downscale: bool,
        even_dimensions: bool,
    ) -> Result<(MonitorInfo, RgbaImage)> {
        let (monitor, raw_rgba) = self.capturer.capture_raw(monitor_id)?;
        Ok((
            monitor,
            Self::resize_raw(raw_rgba, max_dimension, fast_downscale, even_dimensions),
        ))
    }

    fn resize_raw(
        raw_rgba: RgbaImage,
        max_dimension: u32,
        fast_downscale: bool,
        even_dimensions: bool,
    ) -> RgbaImage {
        let (orig_w, orig_h) = raw_rgba.dimensions();
        let (target_w, target_h) =
            Self::target_size(orig_w, orig_h, max_dimension, even_dimensions);
        if target_w != orig_w || target_h != orig_h {
            let out = if fast_downscale {
                image::imageops::resize(&raw_rgba, target_w, target_h, FilterType::Nearest)
            } else {
                fast_bilinear_resize_rgba(&raw_rgba, target_w, target_h)
            };
            win_fast_gdi::recycle_rgba_buffer(raw_rgba.into_raw());
            out
        } else {
            raw_rgba
        }
    }

    fn target_size(
        orig_w: u32,
        orig_h: u32,
        max_dimension: u32,
        even_dimensions: bool,
    ) -> (u32, u32) {
        let max_dim = max_dimension.clamp(128, 7680);
        let (mut target_w, mut target_h) = if orig_w > max_dim || orig_h > max_dim {
            let scale = (max_dim as f64 / orig_w.max(orig_h) as f64).min(1.0);
            (
                ((orig_w as f64 * scale).round() as u32).max(1),
                ((orig_h as f64 * scale).round() as u32).max(1),
            )
        } else {
            (orig_w, orig_h)
        };

        if even_dimensions {
            target_w = (target_w & !1).max(64);
            target_h = (target_h & !1).max(64);
        }

        (target_w, target_h)
    }

    /// Capture a screenshot for AI MCP vision (`update_ai_dpi_mapper = true`) or human live desktop preview (`false`).
    pub fn capture_frame(
        &self,
        monitor_id: Option<u32>,
        max_dimension: u32,
        format: ImageFormat,
        quality: u8,
        update_ai_dpi_mapper: bool,
        fast_downscale: bool,
    ) -> Result<CapturedFrame> {
        let (monitor, resized_rgba) =
            self.capture_raw_resized(monitor_id, max_dimension, fast_downscale, false)?;

        let (img_w, img_h) = resized_rgba.dimensions();
        let encoded = encode_rgba(&resized_rgba, format, quality);
        win_fast_gdi::recycle_rgba_buffer(resized_rgba.into_raw());
        let encoded = encoded?;

        if update_ai_dpi_mapper {
            self.dpi_mapper.record_transform(MonitorTransform {
                monitor_id: monitor.id,
                image_width: img_w,
                image_height: img_h,
                logical_x: monitor.logical_x,
                logical_y: monitor.logical_y,
                logical_width: monitor.logical_width,
                logical_height: monitor.logical_height,
                scale_factor: monitor.scale_factor,
            });
        }

        Ok(CapturedFrame {
            monitor,
            mime_type: format.mime_type().to_string(),
            bytes: encoded,
            image_width: img_w,
            image_height: img_h,
        })
    }

    /// Capture and fragment a live desktop frame directly into MTU-sized QUIC Datagram chunks.
    pub fn capture_live_datagram_chunks(
        &self,
        frame_id: u32,
        monitor_id: Option<u32>,
        max_dimension: u32,
        quality: u8,
        codec: LiveMediaCodec,
    ) -> Result<Vec<Bytes>> {
        self.capture_live_datagram_chunks_for_mtu(
            frame_id,
            monitor_id,
            max_dimension,
            quality,
            codec,
            None,
        )
    }

    /// Capture and fragment a live desktop frame respecting the active QUIC connection's
    /// `max_datagram_size` (critical for 1280-MTU WireGuard / Tailscale / EasyTier overlay tunnels).
    pub fn capture_live_datagram_chunks_for_mtu(
        &self,
        frame_id: u32,
        monitor_id: Option<u32>,
        max_dimension: u32,
        quality: u8,
        codec: LiveMediaCodec,
        quic_max_datagram_size: Option<usize>,
    ) -> Result<Vec<Bytes>> {
        let mut transient_encoder = None;
        self.capture_live_datagram_chunks_with_encoder(
            frame_id,
            monitor_id,
            max_dimension,
            quality,
            codec,
            quic_max_datagram_size,
            &mut transient_encoder,
        )
    }

    /// Capture, hardware-encode (H.264 Annex-B via VideoToolbox or Media Foundation, with automatic
    /// graceful fallback to pure-Rust JPEG on platforms without hardware H.264), and fragment a
    /// live 60fps desktop frame into MTU-safe QUIC Datagrams without touching the AI DPI cache.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_live_datagram_chunks_with_encoder(
        &self,
        frame_id: u32,
        monitor_id: Option<u32>,
        max_dimension: u32,
        quality: u8,
        codec: LiveMediaCodec,
        quic_max_datagram_size: Option<usize>,
        hw_encoder: &mut Option<Box<dyn HardwareVideoEncoder>>,
    ) -> Result<Vec<Bytes>> {
        let want_hw_h264 = matches!(
            codec,
            LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
        );
        let (_, resized_rgba) =
            self.capture_raw_resized(monitor_id, max_dimension, false, want_hw_h264)?;
        let res = self.encode_rgba_to_datagram_chunks(
            frame_id,
            &resized_rgba,
            quality,
            codec,
            quic_max_datagram_size,
            hw_encoder,
        );
        win_fast_gdi::recycle_rgba_buffer(resized_rgba.into_raw());
        res
    }

    /// Encode an already captured/resized `RgbaImage` into MTU-safe QUIC Datagram chunks.
    pub fn encode_rgba_to_datagram_chunks(
        &self,
        frame_id: u32,
        resized_rgba: &RgbaImage,
        quality: u8,
        codec: LiveMediaCodec,
        quic_max_datagram_size: Option<usize>,
        hw_encoder: &mut Option<Box<dyn HardwareVideoEncoder>>,
    ) -> Result<Vec<Bytes>> {
        let chunk_payload_cap = quic_max_datagram_size
            .map(|mtu| {
                mtu.saturating_sub(MediaDatagramHeader::LEN + 8)
                    .clamp(128, DEFAULT_DATAGRAM_MEDIA_CHUNK_SIZE)
            })
            .unwrap_or(DEFAULT_DATAGRAM_MEDIA_CHUNK_SIZE);

        let want_hw_h264 = matches!(
            codec,
            LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
        );
        let (img_w, img_h) = resized_rgba.dimensions();

        if want_hw_h264 && (hw_encoder.is_some() || is_hardware_h264_available()) {
            if hw_encoder.is_none()
                && let Ok(enc) = create_hardware_h264_encoder()
            {
                *hw_encoder = Some(enc);
            }
            if let Some(enc) = hw_encoder.as_mut()
                && let Ok((is_keyframe, annex_b)) = enc.encode_rgba_frame(resized_rgba)
            {
                return Ok(fragment_media_frame(
                    frame_id,
                    is_keyframe,
                    enc.codec(),
                    img_w.min(u16::MAX as u32) as u16,
                    img_h.min(u16::MAX as u32) as u16,
                    &annex_b,
                    chunk_payload_cap,
                )?);
            }
            // Hardware encoder unavailable or failed on this host: reset slot & gracefully fall back to JPEG!
            *hw_encoder = None;
        } else {
            *hw_encoder = None;
        }

        let (format, actual_codec) = match codec {
            LiveMediaCodec::Webp => (ImageFormat::Webp, LiveMediaCodec::Webp),
            _ => (ImageFormat::Jpeg, LiveMediaCodec::Jpeg),
        };
        let encoded = encode_rgba(resized_rgba, format, quality)?;

        Ok(fragment_media_frame(
            frame_id,
            true,
            actual_codec,
            img_w.min(u16::MAX as u32) as u16,
            img_h.min(u16::MAX as u32) as u16,
            &encoded,
            chunk_payload_cap,
        )?)
    }
}

/// Pluggable trait for native GPU hardware video encoders (`VideoToolbox` H.264/HEVC on macOS,
/// `MediaFoundation` NVENC/QSV/AMF on Windows) emitting Annex-B bitstream packets for `WebCodecs`.
pub trait HardwareVideoEncoder: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn encode_live_frame(&mut self, frame: &LiveFrame) -> Result<(bool, Vec<u8>)> {
        match frame {
            LiveFrame::Rgba(image) => self.encode_shared_frame(image),
            #[cfg(windows)]
            LiveFrame::Nv12(_) => Err(anyhow!("GPU texture input unsupported")),
            #[cfg(target_os = "macos")]
            LiveFrame::MacNv12(_) => Err(anyhow!("GPU IOSurface input unsupported")),
        }
    }
    fn codec(&self) -> LiveMediaCodec;
    fn force_keyframe(&self);
    fn set_max_bitrate_bps(&mut self, _max_bps: Option<u32>) {}
    fn encode_rgba_frame(&mut self, rgba: &RgbaImage) -> Result<(bool, Vec<u8>)>;
    fn encode_shared_frame(&mut self, rgba: &Arc<RgbaImage>) -> Result<(bool, Vec<u8>)> {
        self.encode_rgba_frame(rgba)
    }
}

/// Whether to try native H.264 on this host. Actual driver support is negotiated
/// at the requested dimensions; failed Windows sessions back off before retrying.
pub fn is_hardware_h264_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(windows)]
    {
        h264_windows::mf::available()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        false
    }
}

/// Instantiate the platform-native zero-B-frame low-latency H.264 Annex-B hardware video encoder.
pub fn create_hardware_h264_encoder() -> Result<Box<dyn HardwareVideoEncoder>> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(h264_macos::VideoToolboxH264Encoder::new()?))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(h264_windows::mf::Encoder::new()?))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Err(anyhow!(
            "native hardware H.264 encoder is not compiled for {}; using JPEG fallback",
            std::env::consts::OS
        ))
    }
}

/// Extract H.264 NAL unit types (`nal_byte & 0x1F`) from an Annex-B (`00 00 01` / `00 00 00 01`) bitstream.
pub fn parse_h264_annex_b_nal_types(bitstream: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    let mut i = 0usize;
    while i + 3 < bitstream.len() {
        if bitstream[i] == 0 && bitstream[i + 1] == 0 {
            if bitstream[i + 2] == 1 {
                types.push(bitstream[i + 3] & 0x1F);
                i += 4;
                continue;
            } else if i + 4 < bitstream.len() && bitstream[i + 2] == 0 && bitstream[i + 3] == 1 {
                types.push(bitstream[i + 4] & 0x1F);
                i += 5;
                continue;
            }
        }
        i += 1;
    }
    types
}

/// Extract the first H.264 NAL unit payload (without start code) matching `target_nal_type`.
pub fn extract_annex_b_nal_by_type(bitstream: &[u8], target_nal_type: u8) -> Option<Vec<u8>> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 3 < bitstream.len() {
        if bitstream[i] == 0 && bitstream[i + 1] == 0 {
            if bitstream[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            } else if i + 3 < bitstream.len() && bitstream[i + 2] == 0 && bitstream[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    for (idx, &(_, payload_start)) in starts.iter().enumerate() {
        let payload_end = starts
            .get(idx + 1)
            .map(|&(next_sc, _)| next_sc)
            .unwrap_or(bitstream.len());
        if payload_start < payload_end
            && (bitstream[payload_start] & 0x1F) == (target_nal_type & 0x1F)
        {
            return Some(bitstream[payload_start..payload_end].to_vec());
        }
    }
    None
}

// Split large outputs by scanline, sharing the bounded encoder pool across
// displays. A small resize should cost less than a worker round trip.
fn resize_rows(dst: &mut [u8], stride: usize, row: impl Fn(usize, &mut [u8]) + Sync) {
    if dst.len() >= 512 * 1024 * 4
        && let Some(pool) = MEDIA_POOL.as_ref()
        && pool.current_num_threads() > 1
    {
        pool.install(|| {
            dst.par_chunks_exact_mut(stride)
                .with_min_len(32)
                .enumerate()
                .for_each(|(y, out)| row(y, out));
        });
    } else {
        for (y, out) in dst.chunks_exact_mut(stride).enumerate() {
            row(y, out);
        }
    }
}

/// Center-aligned Q8 bilinear interpolation, rounded once after both axes.
pub fn fast_bilinear_resize_rgba(src: &RgbaImage, dst_w: u32, dst_h: u32) -> RgbaImage {
    if dst_w == 0 || dst_h == 0 {
        return RgbaImage::new(0, 0);
    }
    let (src_w, src_h) = src.dimensions();
    if src_w == 0 || src_h == 0 {
        return RgbaImage::new(dst_w, dst_h);
    }
    let dst_bytes_len = (dst_w as usize) * (dst_h as usize) * 4;
    let mut dst_buf = win_fast_gdi::take_pooled_rgba_buffer(dst_bytes_len);
    if src_w == dst_w && src_h == dst_h {
        dst_buf.copy_from_slice(src.as_raw());
        return RgbaImage::from_raw(dst_w, dst_h, dst_buf)
            .unwrap_or_else(|| RgbaImage::new(dst_w, dst_h));
    }

    let src_raw = src.as_raw();
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;
    // 4K -> 1080p: a 2:1 center-aligned bilinear sample is exactly the
    // rounded average of four adjacent pixels. No coordinate table or gather.
    if src_w == 2 * dst_w && src_h == 2 * dst_h {
        resize_rows(&mut dst_buf, dst_stride, |y, out| {
            let start = y * 2 * src_stride;
            let (top, bottom) = src_raw[start..start + 2 * src_stride].split_at(src_stride);
            for ((a, b), pixel) in top
                .as_chunks::<8>()
                .0
                .iter()
                .zip(bottom.as_chunks::<8>().0)
                .zip(out.as_chunks_mut::<4>().0)
            {
                for c in 0..4 {
                    pixel[c] = ((a[c] as u16 + a[c + 4] as u16 + b[c] as u16 + b[c + 4] as u16 + 2)
                        >> 2) as u8;
                }
            }
        });
        return RgbaImage::from_raw(dst_w, dst_h, dst_buf).expect("exact half-size RGBA");
    }

    // Precompute horizontal sample byte offsets & 8-bit fractional weights once per frame
    let max_sx_fp = ((src_w - 1) as i64) * 256;
    let mut x_lut: Vec<(usize, usize, u32)> = Vec::with_capacity(dst_w as usize);
    for dx in 0..dst_w {
        let num = ((2 * i64::from(dx) + 1) * i64::from(src_w) - i64::from(dst_w)) * 128;
        let pos_fp = (num / i64::from(dst_w)).clamp(0, max_sx_fp);
        let x0 = (pos_fp >> 8) as usize;
        let x1 = (x0 + 1).min(src_w as usize - 1);
        let wx = if pos_fp >= max_sx_fp {
            0u32
        } else {
            (pos_fp & 0xFF) as u32
        };
        x_lut.push((x0 * 4, x1 * 4, wx));
    }

    let max_sy_fp = ((src_h - 1) as i64) * 256;

    resize_rows(&mut dst_buf, dst_stride, |dy, out_row| {
        let num = ((2 * dy as i64 + 1) * i64::from(src_h) - i64::from(dst_h)) * 128;
        let pos_fp = (num / i64::from(dst_h)).clamp(0, max_sy_fp);
        let y0 = (pos_fp >> 8) as usize;
        let y1 = (y0 + 1).min(src_h as usize - 1);
        let wy = if pos_fp >= max_sy_fp {
            0u32
        } else {
            (pos_fp & 0xFF) as u32
        };
        let inv_wy = 256 - wy;

        let row0 = &src_raw[y0 * src_stride..(y0 + 1) * src_stride];
        let row1 = &src_raw[y1 * src_stride..(y1 + 1) * src_stride];

        for (&(bx0, bx1, wx), dst_px) in x_lut.iter().zip(out_row.as_chunks_mut::<4>().0) {
            let inv_wx = 256 - wx;
            let p00 = &row0[bx0..bx0 + 4];
            let p01 = &row0[bx1..bx1 + 4];
            let p10 = &row1[bx0..bx0 + 4];
            let p11 = &row1[bx1..bx1 + 4];

            for c in 0..4 {
                let top = u32::from(p00[c]) * inv_wx + u32::from(p01[c]) * wx;
                let bot = u32::from(p10[c]) * inv_wx + u32::from(p11[c]) * wx;
                dst_px[c] = ((top * inv_wy + bot * wy + 32_768) >> 16) as u8;
            }
        }
    });

    RgbaImage::from_raw(dst_w, dst_h, dst_buf).unwrap_or_else(|| RgbaImage::new(dst_w, dst_h))
}

/// Fast 64-bit content hash over an `RgbaImage` (~0.2ms for 1080p) used to detect stationary
/// desktop screens so the agent can deliver a single ultra-sharp Q97 frame when motion settles
/// and suppress redundant idle re-transmissions.
pub fn compute_rgba_frame_hash(rgba: &RgbaImage) -> u64 {
    let (w, h) = rgba.dimensions();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ ((u64::from(w) << 32) | u64::from(h));
    let raw = rgba.as_raw();
    let (chunks, rem) = raw.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        hash ^= word;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        hash ^= u64::from_le_bytes(tail);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub const DIRTY_GRID_COLS: usize = 8;
pub const DIRTY_GRID_ROWS: usize = 6;
pub const ALL_DIRTY_TILES_MASK: u64 = (1u64 << (DIRTY_GRID_COLS * DIRTY_GRID_ROWS)) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileCoordRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

#[inline]
fn dirty_grid_step(dim: u32, cells: usize) -> u32 {
    let raw = dim.div_ceil(cells as u32).max(16);
    // Snap interior tile boundaries to 16-pixel JPEG 4:2:0 MCU multiples so incremental patches
    // and Q96 stationary sharpening passes never leave DCT chroma seams at tile borders.
    (raw + 15) & !15
}

/// Compare `prev` and `cur` across an `8 × 6` 16px-aligned tile grid in <0.10ms, returning a
/// 48-bit bitmask of changed tiles (`ALL_DIRTY_TILES_MASK` if dimensions differ).
///
/// Uses a two-phase hierarchical scan: an 8-row sparse stride probe detects active motion/scroll
/// tiles up to 8x faster, followed by an exact remainder scan on unchanged probe tiles so even a
/// single-pixel caret blink is 100% guaranteed to be detected.
pub fn detect_dirty_tile_mask(prev: &RgbaImage, cur: &RgbaImage) -> u64 {
    let (w, h) = cur.dimensions();
    if prev.dimensions() != (w, h) || w == 0 || h == 0 {
        return ALL_DIRTY_TILES_MASK;
    }
    let step_x = dirty_grid_step(w, DIRTY_GRID_COLS);
    let step_y = dirty_grid_step(h, DIRTY_GRID_ROWS);
    let prev_raw = prev.as_raw();
    let cur_raw = cur.as_raw();
    let stride = (w as usize) * 4;
    let mut mask = 0u64;

    for r in 0..DIRTY_GRID_ROWS {
        let y0 = ((r as u32) * step_y).min(h) as usize;
        let y1 = (((r + 1) as u32) * step_y).min(h) as usize;
        if y0 >= y1 {
            continue;
        }
        for c in 0..DIRTY_GRID_COLS {
            let x0 = ((c as u32) * step_x).min(w) as usize;
            let x1 = (((c + 1) as u32) * step_x).min(w) as usize;
            if x0 >= x1 {
                continue;
            }
            let byte_x0 = x0 * 4;
            let byte_x1 = x1 * 4;
            let mut tile_dirty = false;

            // Phase 1: Sparse 8-row stride fast-path probe
            let mut y = y0;
            while y < y1 {
                let row_off = y * stride;
                if prev_raw[row_off + byte_x0..row_off + byte_x1]
                    != cur_raw[row_off + byte_x0..row_off + byte_x1]
                {
                    tile_dirty = true;
                    break;
                }
                y += 8;
            }

            // Phase 2: Exact verification of non-strided rows when Phase 1 saw no diff
            if !tile_dirty {
                for ry in y0..y1 {
                    if (ry - y0) & 7 == 0 {
                        continue;
                    }
                    let row_off = ry * stride;
                    if prev_raw[row_off + byte_x0..row_off + byte_x1]
                        != cur_raw[row_off + byte_x0..row_off + byte_x1]
                    {
                        tile_dirty = true;
                        break;
                    }
                }
            }

            if tile_dirty {
                mask |= 1u64 << (r * DIRTY_GRID_COLS + c);
            }
        }
    }
    mask
}

/// Merge adjacent dirty tiles in `mask` into minimal disjoint 16px-aligned rectangles
/// (horizontal run-length merge followed by vertical span coalescing).
pub fn merge_tile_mask_to_rects(mask: u64, img_w: u32, img_h: u32) -> Vec<TileCoordRect> {
    if img_w == 0 || img_h == 0 || (mask & ALL_DIRTY_TILES_MASK) == 0 {
        return Vec::new();
    }
    let step_x = dirty_grid_step(img_w, DIRTY_GRID_COLS);
    let step_y = dirty_grid_step(img_h, DIRTY_GRID_ROWS);

    // `(r_start, r_end_exclusive, c_start, c_end_exclusive)`
    let mut active_spans: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut finished_spans: Vec<(usize, usize, usize, usize)> = Vec::new();

    for r in 0..DIRTY_GRID_ROWS {
        let y0 = ((r as u32) * step_y).min(img_h);
        let y1 = (((r + 1) as u32) * step_y).min(img_h);
        if y0 >= y1 {
            continue;
        }
        let mut row_runs: Vec<(usize, usize)> = Vec::new();
        let mut c = 0usize;
        while c < DIRTY_GRID_COLS {
            let x0 = ((c as u32) * step_x).min(img_w);
            let x1 = (((c + 1) as u32) * step_x).min(img_w);
            let bit = 1u64 << (r * DIRTY_GRID_COLS + c);
            if x0 < x1 && (mask & bit) != 0 {
                let start_c = c;
                c += 1;
                while c < DIRTY_GRID_COLS {
                    let nx0 = ((c as u32) * step_x).min(img_w);
                    let nx1 = (((c + 1) as u32) * step_x).min(img_w);
                    let nbit = 1u64 << (r * DIRTY_GRID_COLS + c);
                    if nx0 < nx1 && (mask & nbit) != 0 {
                        c += 1;
                    } else {
                        break;
                    }
                }
                row_runs.push((start_c, c));
            } else {
                c += 1;
            }
        }

        let mut next_active = Vec::with_capacity(row_runs.len());
        for (r0, r1, c0, c1) in active_spans.drain(..) {
            if r1 == r
                && let Some(pos) = row_runs
                    .iter()
                    .position(|&(rc0, rc1)| rc0 == c0 && rc1 == c1)
            {
                row_runs.swap_remove(pos);
                next_active.push((r0, r + 1, c0, c1));
            } else {
                finished_spans.push((r0, r1, c0, c1));
            }
        }
        for (rc0, rc1) in row_runs {
            next_active.push((r, r + 1, rc0, rc1));
        }
        active_spans = next_active;
    }
    finished_spans.extend(active_spans);

    let mut rects = Vec::with_capacity(finished_spans.len());
    for (r0, r1, c0, c1) in finished_spans {
        let x0 = ((c0 as u32) * step_x).min(img_w);
        let x1 = ((c1 as u32) * step_x).min(img_w);
        let y0 = ((r0 as u32) * step_y).min(img_h);
        let y1 = ((r1 as u32) * step_y).min(img_h);
        if x1 > x0 && y1 > y0 {
            rects.push(TileCoordRect {
                x: x0,
                y: y0,
                w: x1 - x0,
                h: y1 - y0,
            });
        }
    }
    rects
}

/// Tighten coarse merged `TileCoordRect`s down to the exact changed-pixel bounding box snapped
/// outward to 16-pixel JPEG 4:2:0 MCU multiples.
///
/// Cuts encoded pixel count & wire payload by up to 90% during localized desktop interactions
/// (typing characters, blinking cursor, button hover, taskbar clock) while remaining 100%
/// 16px-MCU-aligned so chroma boundaries stay completely seam-free.
pub fn tighten_dirty_rects_mcu_aligned(
    prev: &RgbaImage,
    cur: &RgbaImage,
    coarse_rects: &[TileCoordRect],
) -> Vec<TileCoordRect> {
    let (img_w, img_h) = cur.dimensions();
    if prev.dimensions() != (img_w, img_h) || img_w == 0 || img_h == 0 {
        return coarse_rects.to_vec();
    }
    let prev_raw = prev.as_raw();
    let cur_raw = cur.as_raw();
    let stride = (img_w as usize) * 4;
    let mut out = Vec::with_capacity(coarse_rects.len());

    for &tr in coarse_rects {
        let rx0 = tr.x.min(img_w) as usize;
        let ry0 = tr.y.min(img_h) as usize;
        let rx1 = (tr.x.saturating_add(tr.w)).min(img_w) as usize;
        let ry1 = (tr.y.saturating_add(tr.h)).min(img_h) as usize;
        if rx0 >= rx1 || ry0 >= ry1 {
            continue;
        }
        let byte_x0 = rx0 * 4;
        let byte_x1 = rx1 * 4;

        // 1. Top-down scan for first changed row `min_y`
        let Some(min_y) = (ry0..ry1).find(|&y| {
            let off = y * stride;
            prev_raw[off + byte_x0..off + byte_x1] != cur_raw[off + byte_x0..off + byte_x1]
        }) else {
            continue;
        };

        // 2. Bottom-up scan for last changed row `max_y`
        let max_y = (min_y..ry1)
            .rev()
            .find(|&y| {
                let off = y * stride;
                prev_raw[off + byte_x0..off + byte_x1] != cur_raw[off + byte_x0..off + byte_x1]
            })
            .unwrap_or(min_y);

        // Only inspect pixels outside the bounds found so far. Compare the
        // unchanged margins in bulk: scrolling windows often leave hundreds
        // of identical pixels on either side of every scanline.
        let mut min_x = rx1;
        let mut max_x = rx0;
        for y in min_y..=max_y {
            let off = y * stride;
            let a = prev_raw[off + byte_x0..off + byte_x1].as_chunks::<4>().0;
            let b = cur_raw[off + byte_x0..off + byte_x1].as_chunks::<4>().0;
            let left = min_x - rx0;
            if a[..left] != b[..left]
                && let Some(x) = a[..left].iter().zip(&b[..left]).position(|(p, q)| p != q)
            {
                min_x = rx0 + x;
                max_x = max_x.max(min_x);
            }
            let right = max_x + 1 - rx0;
            if a[right..] != b[right..]
                && let Some(x) = a[right..]
                    .iter()
                    .zip(&b[right..])
                    .rposition(|(p, q)| p != q)
            {
                max_x = rx0 + right + x;
            }
            if min_x == rx0 && max_x + 1 == rx1 {
                break;
            }
        }

        if min_x > max_x || min_x >= rx1 {
            continue;
        }

        let tx0 = ((min_x as u32) & !15).max(tr.x);
        let ty0 = ((min_y as u32) & !15).max(tr.y);
        let tx1 = (((max_x as u32) + 1 + 15) & !15)
            .min(tr.x.saturating_add(tr.w))
            .min(img_w);
        let ty1 = (((max_y as u32) + 1 + 15) & !15)
            .min(tr.y.saturating_add(tr.h))
            .min(img_h);
        if tx1 > tx0 && ty1 > ty0 {
            out.push(TileCoordRect {
                x: tx0,
                y: ty0,
                w: tx1 - tx0,
                h: ty1 - ty0,
            });
        }
    }

    out
}

/// Split a full-screen `(0, 0, img_w, img_h)` frame into up to `max_bands` horizontal 16px-aligned
/// full-width strips (`x = 0, w = img_w`) so multi-core CPU encoders can compress full-screen
/// keyframes and fast-scroll frames directly from the original rows.
pub fn split_fullscreen_into_parallel_bands(
    img_w: u32,
    img_h: u32,
    max_bands: usize,
) -> Vec<TileCoordRect> {
    if img_w == 0 || img_h == 0 {
        return Vec::new();
    }
    let bands = max_bands.clamp(1, 8) as u32;
    if bands <= 1 || img_h <= 64 {
        return vec![TileCoordRect {
            x: 0,
            y: 0,
            w: img_w,
            h: img_h,
        }];
    }
    let raw_step = img_h.div_ceil(bands).max(16);
    let step_h = (raw_step + 15) & !15;
    let mut out = Vec::with_capacity(bands as usize);
    let mut y = 0u32;
    while y < img_h {
        let h = step_h.min(img_h - y);
        out.push(TileCoordRect {
            x: 0,
            y,
            w: img_w,
            h,
        });
        y += h;
    }
    out
}

/// Zero-clone SIMD sub-rectangle encoder:
/// - For `ImageFormat::Jpeg`, feeds `ColorType::Rgba` straight into `jpeg-encoder` (`AVX2` FDCT &
///   color conversion on x86_64, `opt-level = 3` NEON auto-vectorization on Apple Silicon; `4:2:0`
///   for `quality < 90` motion frames, `4:4:4` for `quality >= 90` razor-sharp ClearType text).
///   Whenever `x0 == 0 && w == img_w` (full frames and horizontal bands), encodes **ZERO-COPY**
///   directly from `rgba.as_raw()` without touching `scratch_buf`!
pub fn encode_rgba_rect(
    rgba: &RgbaImage,
    rect: TileCoordRect,
    format: ImageFormat,
    quality: u8,
    scratch_buf: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    let (img_w, img_h) = rgba.dimensions();
    let x0 = rect.x.min(img_w);
    let y0 = rect.y.min(img_h);
    let w = rect.w.min(img_w.saturating_sub(x0));
    let h = rect.h.min(img_h.saturating_sub(y0));
    if w == 0 || h == 0 {
        return Err(anyhow!("cannot encode empty zero-area rectangle"));
    }

    match format {
        ImageFormat::Jpeg => {
            let q = quality.clamp(10, 100);
            let w_u16 = u16::try_from(w).context("JPEG rect width exceeds u16::MAX")?;
            let h_u16 = u16::try_from(h).context("JPEG rect height exceeds u16::MAX")?;
            let est_cap = ((w as usize) * (h as usize) / 6).clamp(1024, 256 * 1024);
            let mut out = Vec::with_capacity(est_cap);

            let src_raw = rgba.as_raw();
            let src_stride = (img_w as usize) * 4;
            let encoder = jpeg_encoder::Encoder::new(&mut out, q);

            if x0 == 0 && w == img_w {
                let start = (y0 as usize) * src_stride;
                let end = ((y0 + h) as usize) * src_stride;
                encoder
                    .encode(
                        &src_raw[start..end],
                        w_u16,
                        h_u16,
                        jpeg_encoder::ColorType::Rgba,
                    )
                    .context("zero-copy band SIMD JPEG encode failed")?;
            } else {
                let rgba_len = (w as usize) * (h as usize) * 4;
                scratch_buf.clear();
                scratch_buf.reserve(rgba_len);
                let row_byte_start = (x0 as usize) * 4;
                let row_byte_end = ((x0 + w) as usize) * 4;
                for y in (y0 as usize)..((y0 + h) as usize) {
                    let row_off = y * src_stride;
                    scratch_buf.extend_from_slice(
                        &src_raw[row_off + row_byte_start..row_off + row_byte_end],
                    );
                }
                encoder
                    .encode(scratch_buf, w_u16, h_u16, jpeg_encoder::ColorType::Rgba)
                    .context("sub-rect SIMD JPEG encode failed")?;
            }
            Ok(out)
        }
        ImageFormat::Webp => {
            let mut out = Vec::new();
            let src_raw = rgba.as_raw();
            let src_stride = (img_w as usize) * 4;
            if x0 == 0 && w == img_w {
                let start = (y0 as usize) * src_stride;
                let end = ((y0 + h) as usize) * src_stride;
                let encoder = WebPEncoder::new_lossless(&mut out);
                encoder
                    .write_image(&src_raw[start..end], w, h, ExtendedColorType::Rgba8)
                    .context("band WebP encode failed")?;
            } else {
                let rgba_len = (w as usize) * (h as usize) * 4;
                scratch_buf.clear();
                scratch_buf.reserve(rgba_len);
                let row_byte_start = (x0 as usize) * 4;
                let row_byte_end = ((x0 + w) as usize) * 4;
                for y in (y0 as usize)..((y0 + h) as usize) {
                    scratch_buf.extend_from_slice(
                        &src_raw[y * src_stride + row_byte_start..y * src_stride + row_byte_end],
                    );
                }
                let encoder = WebPEncoder::new_lossless(&mut out);
                encoder
                    .write_image(scratch_buf, w, h, ExtendedColorType::Rgba8)
                    .context("sub-rect WebP encode failed")?;
            }
            Ok(out)
        }
        ImageFormat::Png => {
            let mut out = Vec::new();
            let rgba_len = (w as usize) * (h as usize) * 4;
            scratch_buf.clear();
            scratch_buf.reserve(rgba_len);
            let src_raw = rgba.as_raw();
            let src_stride = (img_w as usize) * 4;
            let row_byte_start = (x0 as usize) * 4;
            let row_byte_end = ((x0 + w) as usize) * 4;
            for y in (y0 as usize)..((y0 + h) as usize) {
                scratch_buf.extend_from_slice(
                    &src_raw[y * src_stride + row_byte_start..y * src_stride + row_byte_end],
                );
            }
            let encoder = PngEncoder::new(&mut out);
            encoder
                .write_image(scratch_buf, w, h, ExtendedColorType::Rgba8)
                .context("sub-rect PNG encode failed")?;
            Ok(out)
        }
    }
}

/// Window scrolling often merges into one large rectangle. Split just the
/// dominant patch on MCU boundaries without turning small edits into more IPC.
pub fn balance_motion_rects(mut rects: Vec<TileCoordRect>, max_bands: usize) -> Vec<TileCoordRect> {
    let max_bands = max_bands.min(8);
    if rects.len() >= max_bands || rects.is_empty() {
        return rects;
    }
    let area = |r: &TileCoordRect| u64::from(r.w) * u64::from(r.h);
    let (index, &largest) = rects
        .iter()
        .enumerate()
        .max_by_key(|(_, r)| area(r))
        .unwrap();
    let bands = (area(&largest) / (512 * 512)) as usize;
    if bands >= 2 && largest.h > 64 {
        let strips = split_fullscreen_into_parallel_bands(
            largest.w,
            largest.h,
            bands.min(max_bands + 1 - rects.len()),
        );
        rects.splice(
            index..=index,
            strips.into_iter().map(|r| TileCoordRect {
                x: largest.x,
                y: largest.y + r.y,
                ..r
            }),
        );
    }
    rects
}

// Share the workers across frames and viewers instead of starting up to
// four new OS threads per frame. Keep room for capture and QUIC processing.
static MEDIA_POOL: std::sync::LazyLock<Option<rayon::ThreadPool>> =
    std::sync::LazyLock::new(|| {
        let cores = std::thread::available_parallelism().map_or(2, usize::from);
        rayon::ThreadPoolBuilder::new()
            .num_threads(cores.clamp(1, 4))
            .thread_name(|idx| format!("apus-image-{idx}"))
            .build()
            .ok()
    });

/// Indexed parallel iteration keeps overlapping patches in paint order.
pub fn encode_rgba_rects_parallel(
    rgba: &RgbaImage,
    rects: &[TileCoordRect],
    format: ImageFormat,
    quality: u8,
) -> Result<Vec<MediaRect>> {
    let encode = |scratch: &mut Vec<u8>, &tr: &TileCoordRect| -> Result<MediaRect> {
        let data = encode_rgba_rect(rgba, tr, format, quality, scratch)?;
        Ok(MediaRect {
            x: tr.x.min(u16::MAX as u32) as u16,
            y: tr.y.min(u16::MAX as u32) as u16,
            w: tr.w.min(u16::MAX as u32) as u16,
            h: tr.h.min(u16::MAX as u32) as u16,
            data: data.into(),
        })
    };
    if rects.len() > 1
        && let Some(pool) = MEDIA_POOL.as_ref()
    {
        return pool.install(|| rects.par_iter().map_init(Vec::new, encode).collect());
    }
    let mut scratch = Vec::new();
    rects.iter().map(|r| encode(&mut scratch, r)).collect()
}

pub fn encode_rgba(rgba: &RgbaImage, format: ImageFormat, quality: u8) -> Result<Vec<u8>> {
    let mut scratch = Vec::new();
    let (w, h) = rgba.dimensions();
    encode_rgba_rect(
        rgba,
        TileCoordRect { x: 0, y: 0, w, h },
        format,
        quality,
        &mut scratch,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_resizes_match_serial_strips_across_worker_boundaries() {
        // Each strip scales by the same ratio as the full canvas. Non-power
        // of two heights exercise row offsets and uneven worker splits.
        for (w, h, dw, dh) in [(2048, 130, 1024, 65), (1536, 99, 1024, 66)] {
            let src = RgbaImage::from_fn(w, h * 8, |x, y| {
                Rgba([x as u8, y as u8, (x ^ y) as u8, (x * y) as u8])
            });
            let full = fast_bilinear_resize_rgba(&src, dw, dh * 8);
            for i in 0..8 {
                let strip = image::imageops::crop_imm(&src, 0, i * h, w, h).to_image();
                let expected = fast_bilinear_resize_rgba(&strip, dw, dh);
                let actual = image::imageops::crop_imm(&full, 0, i * dh, dw, dh).to_image();
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn trimmed_window_preserves_late_edits_on_both_margins() {
        let prev = RgbaImage::new(1920, 1080);
        let mut cur = prev.clone();
        // A wide scrolling window with two distant changes on later rows.
        for y in 207..895 {
            for x in 395..1511 {
                cur.put_pixel(x, y, Rgba([4, 5, 6, 255]));
            }
        }
        cur.put_pixel(301, 749, Rgba([1; 4]));
        cur.put_pixel(1600, 894, Rgba([1; 4]));
        let mask = detect_dirty_tile_mask(&prev, &cur);
        assert!((7..=34).contains(&mask.count_ones()));
        let coarse = merge_tile_mask_to_rects(mask, 1920, 1080);
        let rects = tighten_dirty_rects_mcu_aligned(&prev, &cur, &coarse);
        assert_eq!(rects.len(), 1);
        let rect = rects[0];
        assert_eq!((rect.x, rect.y), (288, 192));
        assert_eq!((rect.x + rect.w, rect.y + rect.h), (1616, 896));
    }

    #[test]
    fn scrolling_window_bands_preserve_offset_edges_and_paint_order() {
        let window = TileCoordRect {
            x: 192,
            y: 16,
            w: 1536,
            h: 1071,
        };
        let caret = TileCoordRect {
            x: 240,
            y: 400,
            w: 16,
            h: 32,
        };
        let mut bands = balance_motion_rects(vec![window, caret], 4);
        assert_eq!(bands.pop(), Some(caret));
        assert!((2..=3).contains(&bands.len()));
        let mut y = window.y;
        for band in bands {
            assert_eq!((band.x, band.y, band.w), (window.x, y, window.w));
            assert_eq!(y % 16, 0);
            y += band.h;
        }
        assert_eq!(y, window.y + window.h);
    }

    #[test]
    fn retina_and_multi_monitor_negative_offset_dpi_mapping_precision() {
        let capturer = Arc::new(SyntheticScreenCapturer::dual_display_with_negative_offset());
        let mapper = Arc::new(DpiMapper::new());
        let service = CaptureService::new(capturer, mapper.clone());

        // 1. Capture Primary Retina display (2880x1800 physical -> downscaled to 1568x980 WebP)
        let frame1 = service
            .capture_frame(Some(1), 1568, ImageFormat::Webp, 80, true, false)
            .unwrap();
        assert_eq!(frame1.image_width, 1568);
        assert_eq!(frame1.image_height, 980);
        assert_eq!(frame1.mime_type, "image/webp");
        assert!(!frame1.bytes.is_empty());

        // Center click on 1568x980 screenshot -> exact center (720, 450) of 1440x900 logical Retina screen!
        let (mon_id, lx, ly) = mapper
            .map_screenshot_to_logical(None, 784.0, 490.0)
            .unwrap();
        assert_eq!(mon_id, 1);
        assert_eq!((lx, ly), (720, 450));

        // Bottom-right boundary overshoot clamps safely inside [0..1439, 0..899]
        let (_, bx, by) = mapper
            .map_screenshot_to_logical(Some(1), 1568.0, 980.0)
            .unwrap();
        assert_eq!((bx, by), (1439, 899));

        // 2. Capture Secondary External monitor at negative logical offset (-2560, -120), 2560x1440 logical
        let frame2 = service
            .capture_frame(Some(2), 1280, ImageFormat::Jpeg, 75, true, false)
            .unwrap();
        assert_eq!(frame2.image_width, 1280);
        assert_eq!(frame2.image_height, 720);

        // Top-left (0, 0) on screenshot -> (-2560, -120)
        let (_, nx0, ny0) = mapper.map_screenshot_to_logical(Some(2), 0.0, 0.0).unwrap();
        assert_eq!((nx0, ny0), (-2560, -120));

        // Center (640, 360) on screenshot -> (-2560 + 1280, -120 + 720) = (-1280, 600)
        let (_, nxc, nyc) = mapper
            .map_screenshot_to_logical(Some(2), 640.0, 360.0)
            .unwrap();
        assert_eq!((nxc, nyc), (-1280, 600));

        // 3. Background live stream capture at 640px MUST NOT overwrite the AI's 1280x720 DPI transform!
        let _chunks = service
            .capture_live_datagram_chunks(1, Some(2), 640, 60, LiveMediaCodec::Jpeg)
            .unwrap();
        let (_, still_x, still_y) = mapper
            .map_screenshot_to_logical(Some(2), 640.0, 360.0)
            .unwrap();
        assert_eq!((still_x, still_y), (-1280, 600));

        // 4. NaN coordinates must be rejected cleanly
        assert!(
            mapper
                .map_screenshot_to_logical(Some(1), f64::NAN, 10.0)
                .is_err()
        );

        // 5. Fast 64-bit RGBA frame hash detects single-pixel text/caret edits deterministically
        let mut img_a = RgbaImage::from_pixel(320, 200, Rgba([18, 24, 34, 255]));
        let h1 = compute_rgba_frame_hash(&img_a);
        assert_eq!(h1, compute_rgba_frame_hash(&img_a));
        img_a.put_pixel(159, 99, Rgba([240, 240, 240, 255]));
        let h2 = compute_rgba_frame_hash(&img_a);
        assert_ne!(h1, h2, "single-pixel cursor/text change must alter hash");

        // 6. 8x6 16px-aligned dirty-tile detector & non-overlapping merger:
        // Two separated edits (top-left cursor + bottom-right clock) produce 2 small disjoint rects!
        let base = RgbaImage::from_pixel(1024, 768, Rgba([20, 26, 36, 255]));
        let mut edited = base.clone();
        edited.put_pixel(10, 10, Rgba([255, 255, 255, 255]));
        edited.put_pixel(1000, 750, Rgba([0, 220, 180, 255]));
        let mask = detect_dirty_tile_mask(&base, &edited);
        assert_eq!(mask.count_ones(), 2);
        let rects = merge_tile_mask_to_rects(mask, 1024, 768);
        assert_eq!(rects.len(), 2);
        assert_eq!(
            rects[0],
            TileCoordRect {
                x: 0,
                y: 0,
                w: 128,
                h: 128
            }
        );
        assert_eq!(
            rects[1],
            TileCoordRect {
                x: 896,
                y: 640,
                w: 128,
                h: 128
            }
        );

        let mut scratch = Vec::new();
        let patch_jpg =
            encode_rgba_rect(&edited, rects[0], ImageFormat::Jpeg, 92, &mut scratch).unwrap();
        assert!(patch_jpg.starts_with(&[0xff, 0xd8]));

        // 7. Win32 BGRA -> opaque RGBA 32-bit vectorized conversion + 4-band parallel SIMD encoding
        let bgra_words = [
            u32::from_le_bytes([0x11, 0x22, 0x33, 0x00]), // alpha=0x00 from GDI BitBlt -> forced 0xFF
            u32::from_le_bytes([0xAA, 0xBB, 0xCC, 0x80]),
        ];
        let mut rgba_out = [0u8; 8];
        win_fast_gdi::bgra_words_to_rgba_bytes(&bgra_words, &mut rgba_out);
        assert_eq!(
            rgba_out,
            [0x33, 0x22, 0x11, 0xFF, 0xCC, 0xBB, 0xAA, 0xFF],
            "BGRA words must swizzle R<->B and force opaque 0xFF alpha"
        );

        let bands = split_fullscreen_into_parallel_bands(1024, 768, 4);
        assert_eq!(bands.len(), 4);
        let mut covered_h = 0u32;
        for (idx, b) in bands.iter().enumerate() {
            assert_eq!(b.x, 0);
            assert_eq!(b.w, 1024);
            assert_eq!(b.y, covered_h);
            if idx + 1 < bands.len() {
                assert_eq!(b.h % 16, 0, "interior band height must be 16px MCU aligned");
            }
            covered_h += b.h;
        }
        assert_eq!(covered_h, 768);

        let encoded_bands =
            encode_rgba_rects_parallel(&edited, &bands, ImageFormat::Jpeg, 76).unwrap();
        assert_eq!(encoded_bands.len(), 4);
        for eb in &encoded_bands {
            assert!(eb.data.starts_with(&[0xff, 0xd8]));
            let decoded = image::load_from_memory(&eb.data).expect("valid parallel SIMD JPEG");
            assert_eq!(decoded.width(), u32::from(eb.w));
            assert_eq!(decoded.height(), u32::from(eb.h));
        }
    }

    #[test]
    fn fast_bilinear_resize_buffer_pool_and_mcu_tight_dirty_rect_precision() {
        // 1. Exact 2x2 center-aligned bilinear average check: [0, 100, 200, 100] -> [100, 100]
        let mut src_2x2 = RgbaImage::new(2, 2);
        src_2x2.put_pixel(0, 0, Rgba([0, 40, 80, 255]));
        src_2x2.put_pixel(1, 0, Rgba([100, 40, 80, 255]));
        src_2x2.put_pixel(0, 1, Rgba([100, 120, 80, 255]));
        src_2x2.put_pixel(1, 1, Rgba([200, 120, 80, 255]));
        let down_1x1 = fast_bilinear_resize_rgba(&src_2x2, 1, 1);
        assert_eq!(down_1x1.dimensions(), (1, 1));
        assert_eq!(*down_1x1.get_pixel(0, 0), Rgba([100, 80, 80, 255]));

        // Edge cases: 0x0 and 1x1 -> upscaled
        assert_eq!(
            fast_bilinear_resize_rgba(&src_2x2, 0, 10).dimensions(),
            (0, 0)
        );
        let up_3x3 = fast_bilinear_resize_rgba(&down_1x1, 3, 3);
        assert_eq!(up_3x3.dimensions(), (3, 3));
        assert_eq!(*up_3x3.get_pixel(2, 2), Rgba([100, 80, 80, 255]));

        // Buffer pool round-trip check
        let buf = win_fast_gdi::take_pooled_rgba_buffer(64 * 1024);
        assert_eq!(buf.len(), 64 * 1024);
        let ptr_before = buf.as_ptr();
        win_fast_gdi::recycle_rgba_buffer(buf);
        let reused = win_fast_gdi::take_pooled_rgba_buffer(64 * 1024);
        assert_eq!(reused.len(), 64 * 1024);
        assert_eq!(reused.as_ptr(), ptr_before);

        // 2. Non-strided row (row 5, not divisible by 8) single-pixel edit + MCU rect tightening
        let prev = RgbaImage::from_pixel(1366, 768, Rgba([16, 20, 28, 255]));
        let mut cur = prev.clone();
        // Caret edit at (37..=39, 53) and right-edge clock edit at (1364, 765)
        for x in 37..=39 {
            cur.put_pixel(x, 53, Rgba([255, 255, 255, 255]));
        }
        cur.put_pixel(1364, 765, Rgba([0, 200, 255, 255]));

        let mask = detect_dirty_tile_mask(&prev, &cur);
        assert_eq!(
            mask.count_ones(),
            2,
            "must detect both non-8-strided single-row edits"
        );
        let coarse = merge_tile_mask_to_rects(mask, 1366, 768);
        assert_eq!(coarse.len(), 2);

        let tight = tighten_dirty_rects_mcu_aligned(&prev, &cur, &coarse);
        assert_eq!(tight.len(), 2);
        // Caret (37..=39, 53) snaps cleanly to 16px MCU box (32, 48, 16, 16) instead of 176x128!
        assert_eq!(
            tight[0],
            TileCoordRect {
                x: 32,
                y: 48,
                w: 16,
                h: 16
            }
        );
        // Unaligned screen edge (1364, 765) on 1366x768 clamps safely to image bounds (1360..1366 -> w=6)
        assert_eq!(
            tight[1],
            TileCoordRect {
                x: 1360,
                y: 752,
                w: 6,
                h: 16
            }
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_videotoolbox_h264_annex_b_zero_bframe_idr_pframe_pli_and_resize() {
        use zerotwo_proto::MediaFrameReassembler;

        let mut encoder = create_hardware_h264_encoder().expect("VideoToolbox H.264 encoder init");
        assert_eq!(encoder.codec(), LiveMediaCodec::H264AnnexB);

        // 1. Frame 0: Must be an IDR keyframe containing Annex-B SPS (7), PPS (8), and IDR slice (5)
        let mut img = RgbaImage::from_fn(640, 360, |x, y| {
            Rgba([(x % 255) as u8, (y % 255) as u8, 120, 255])
        });
        let (kf0, data0) = encoder.encode_rgba_frame(&img).expect("encode IDR frame 0");
        assert!(kf0, "initial H.264 frame must be an IDR keyframe");
        assert_eq!(&data0[..4], &[0, 0, 0, 1]);
        let nals0 = parse_h264_annex_b_nal_types(&data0);
        assert!(
            nals0.contains(&7),
            "IDR keyframe must contain SPS (7): {nals0:?}"
        );
        assert!(
            nals0.contains(&8),
            "IDR keyframe must contain PPS (8): {nals0:?}"
        );
        assert!(
            nals0.contains(&5),
            "IDR keyframe must contain IDR slice (5): {nals0:?}"
        );

        // Verify SPS NAL unit carries VUI `bitstream_restriction_flag = 1` + `max_num_reorder_frames = 0`
        // (prevents 8-frame DPB reorder buffering inside macOS WKWebView WebCodecs VideoDecoder)
        let sps0 = extract_annex_b_nal_by_type(&data0, 7).expect("extract SPS NAL");
        let repatched =
            h264_macos::patch_sps_zero_reorder_latency(&sps0).expect("idempotent VUI patch");
        assert_eq!(
            sps0, repatched,
            "emitted SPS must already contain canonical zero-reorder VUI bitstream restriction"
        );

        // 2. Frame 1: Slight motion -> must produce a zero-B-frame Delta P-frame (NAL type 1, non-keyframe)
        for x in 40..120 {
            for y in 40..90 {
                img.put_pixel(x, y, Rgba([250, 40, 80, 255]));
            }
        }
        let (kf1, data1) = encoder.encode_rgba_frame(&img).expect("encode P-frame 1");
        assert!(!kf1, "subsequent frame must be a delta P-frame");
        let nals1 = parse_h264_annex_b_nal_types(&data1);
        assert!(
            nals1.contains(&1),
            "delta P-frame must contain Coded Slice Non-IDR (1): {nals1:?}"
        );

        // 3. PLI `force_keyframe()` -> next frame MUST immediately emit SPS + PPS + IDR!
        encoder.force_keyframe();
        let (kf2, data2) = encoder
            .encode_rgba_frame(&img)
            .expect("encode forced PLI IDR frame");
        assert!(kf2, "force_keyframe() must emit immediate IDR keyframe");
        let nals2 = parse_h264_annex_b_nal_types(&data2);
        assert!(nals2.contains(&7) && nals2.contains(&8) && nals2.contains(&5));

        // 4. Dynamic resolution switch (odd dimensions 961x541 -> auto-normalized to 960x540 -> new SPS/PPS/IDR)
        let resized_img = RgbaImage::from_fn(961, 541, |x, y| {
            Rgba([40, (x % 200) as u8, (y % 200) as u8, 255])
        });
        let (kf3, data3) = encoder
            .encode_rgba_frame(&resized_img)
            .expect("encode after dynamic resolution change");
        assert!(
            kf3,
            "resolution change must recreate session and emit IDR keyframe"
        );
        let nals3 = parse_h264_annex_b_nal_types(&data3);
        assert!(nals3.contains(&7) && nals3.contains(&8) && nals3.contains(&5));

        // 5. Full CaptureService -> H.264 Datagram Fragmentation -> MediaFrameReassembler E2E check
        let service = CaptureService::new(
            Arc::new(SyntheticScreenCapturer::retina_single_display()),
            Arc::new(DpiMapper::new()),
        );
        let mut svc_enc = None;
        let chunks = service
            .capture_live_datagram_chunks_with_encoder(
                1,
                Some(1),
                960,
                75,
                LiveMediaCodec::H264AnnexB,
                Some(1200),
                &mut svc_enc,
            )
            .expect("capture & fragment H.264 datagrams");
        assert!(svc_enc.is_some());

        let mut reassembler = MediaFrameReassembler::new(4);
        let mut reassembled = None;
        for c in chunks {
            assert!(c.len() <= 1200, "chunk must respect 1200-byte QUIC MTU");
            if let Some(done) = reassembler.push_datagram(&c) {
                reassembled = Some(done);
            }
        }
        let frame = reassembled.expect("reassembled H.264 keyframe");
        assert_eq!(frame.codec, LiveMediaCodec::H264AnnexB);
        assert!(frame.keyframe);
        assert_eq!(frame.width, 960);
        assert_eq!(frame.height, 600);
        let svc_nals = parse_h264_annex_b_nal_types(&frame.data);
        assert!(svc_nals.contains(&7) && svc_nals.contains(&8) && svc_nals.contains(&5));
    }

    #[test]
    fn frame_cost_resize_jpeg_and_sparse_eq_bench() {
        use std::hint::black_box;
        use std::time::Instant;

        let samples: usize = if cfg!(debug_assertions) { 3 } else { 41 };
        let warmup: usize = if cfg!(debug_assertions) { 1 } else { 4 };

        let report = |label: &str, mut run: Box<dyn FnMut() + '_>| {
            for _ in 0..warmup {
                run();
            }
            let mut times = vec![0.0f64; samples];
            for t in &mut times {
                let start = Instant::now();
                run();
                *t = start.elapsed().as_secs_f64() * 1000.0;
            }
            times.sort_by(f64::total_cmp);
            let med = times[samples / 2];
            let p95 = times[(samples * 95 / 100).min(samples - 1)];
            println!("{label}: median {med:.3} ms, p95 {p95:.3} ms");
        };

        for (w, h, dw, dh) in [
            (2560, 1440, 1920, 1080),
            (3024, 1964, 1920, 1248),
            (3840, 2160, 2560, 1440),
            (3840, 2160, 1920, 1080),
        ] {
            let mut src = RgbaImage::new(w, h);
            for (i, run) in src.as_mut().chunks_mut(32).enumerate() {
                run.fill((i ^ (i / (w as usize / 8) * 73)) as u8);
            }
            report(
                &format!("{w}x{h} -> {dw}x{dh}"),
                Box::new(|| {
                    let dst = fast_bilinear_resize_rgba(black_box(&src), dw, dh);
                    win_fast_gdi::recycle_rgba_buffer(black_box(dst.into_raw()));
                }),
            );
            if w == 3840 && dw == 1920 {
                if !cfg!(debug_assertions) {
                    for bands in [1, 4] {
                        let rects = balance_motion_rects(
                            merge_tile_mask_to_rects(ALL_DIRTY_TILES_MASK, w, h),
                            bands,
                        );
                        report(
                            &format!("4K Q96 JPEG, bands={bands}"),
                            Box::new(|| {
                                black_box(
                                    encode_rgba_rects_parallel(&src, &rects, ImageFormat::Jpeg, 96)
                                        .unwrap(),
                                );
                            }),
                        );
                    }
                }

                let mut prev = src.clone();
                for y in 680..1480 {
                    let offset = (y * w as usize + 1280) * 4;
                    prev.as_mut()[offset..offset + 1280 * 4].fill(0);
                }

                // Compare legacy 33MB full-slice equality scan vs 8-row sparse strided pre-check
                report(
                    "4K motion eq (legacy full 33MB slice ==)",
                    Box::new(|| {
                        let eq = black_box(prev.as_raw()) == black_box(src.as_raw());
                        assert!(!eq);
                    }),
                );
                report(
                    "4K motion eq (P1-6 8-row sparse precheck)",
                    Box::new(|| {
                        let eq = rgba_frames_equal_fast(black_box(&prev), black_box(&src));
                        assert!(!eq);
                    }),
                );

                for trim in [false, true] {
                    let mut bytes = 0usize;
                    report(
                        &format!("4K 1280x800 window, trim={trim}"),
                        Box::new(|| {
                            let dirty = detect_dirty_tile_mask(&prev, &src);
                            let mut rects = merge_tile_mask_to_rects(dirty, w, h);
                            if trim {
                                rects = tighten_dirty_rects_mcu_aligned(&prev, &src, &rects);
                            }
                            let rects = balance_motion_rects(rects, 4);
                            let encoded =
                                encode_rgba_rects_parallel(&src, &rects, ImageFormat::Jpeg, 76)
                                    .unwrap();
                            bytes = encoded.iter().map(|r| r.data.len()).sum::<usize>();
                        }),
                    );
                    println!("JPEG bytes: {bytes}");
                }
            }
        }
    }
}
