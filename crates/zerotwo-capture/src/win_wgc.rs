//! Windows Graphics Capture owns the BGRA pool. Only independently owned
//! NV12 textures (or CPU pixels for bitmap fallback) leave this thread.
use super::{CaptureService, LiveFrame, win_dxgi::Readback};
use anyhow::{Context, Result, ensure};
use std::{
    mem::ManuallyDrop,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use windows::{
    Foundation::TypedEventHandler,
    Graphics::{
        Capture::*,
        DirectX::{Direct3D11::IDirect3DDevice, DirectXPixelFormat},
    },
    Win32::{
        Foundation::LUID,
        Graphics::{
            Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_UNKNOWN, D3D_DRIVER_TYPE_WARP},
            Direct3D11::*,
            Dxgi::{
                Common::*, CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIDevice,
                IDXGIFactory1,
            },
            Gdi::HMONITOR,
        },
        System::WinRT::{
            Direct3D11::*, Graphics::Capture::IGraphicsCaptureItemInterop, RO_INIT_MULTITHREADED,
            RoInitialize, RoUninitialize,
        },
    },
    core::{Interface, factory},
};

pub struct GpuFrame {
    pub(crate) device: ID3D11Device,
    pub(crate) texture: ID3D11Texture2D,
    pub(crate) size: (u32, u32),
    pub(crate) adapter_luid: Option<LUID>,
}

const NV12_RING_SLOTS: usize = 4;

unsafe fn find_adapter_for_monitor(hmonitor: HMONITOR) -> Option<(IDXGIAdapter1, LUID)> {
    let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1().ok()? };
    for i in 0.. {
        let Ok(adapter) = (unsafe { factory.EnumAdapters1(i) }) else {
            break;
        };
        for j in 0.. {
            let Ok(output) = (unsafe { adapter.EnumOutputs(j) }) else {
                break;
            };
            if let Ok(desc) = unsafe { output.GetDesc() }
                && desc.Monitor == hmonitor
            {
                let luid = unsafe { adapter.GetDesc1() }.ok().map(|d| d.AdapterLuid)?;
                return Some((adapter, luid));
            }
        }
    }
    None
}

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { RoUninitialize() }
    }
}

pub(super) struct Capture {
    pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    item: GraphicsCaptureItem,
    token: i64,
    closed_token: i64,
    closed: Arc<AtomicBool>,
    ready: mpsc::Receiver<()>,
    device: ID3D11Device,
    adapter_luid: Option<LUID>,
    context: ID3D11DeviceContext,
    readback: Readback,
    processor: Option<Processor>,
    source: Option<Direct3D11CaptureFrame>,
    last: Option<LiveFrame>,
    pub conversion_error: Option<String>,
    _apartment: Apartment,
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.pool.RemoveFrameArrived(self.token);
        let _ = self.item.RemoveClosed(self.closed_token);
        if let Some(frame) = self.source.take() {
            let _ = frame.Close();
        }
        let _ = self.session.Close();
        let _ = self.pool.Close();
    }
}

impl Capture {
    pub fn open(id: Option<u32>) -> Result<Self> {
        unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
        let apartment = Apartment;
        ensure!(GraphicsCaptureSession::IsSupported()?, "WGC unsupported");
        let id = match id {
            Some(id) => id,
            None => xcap::Monitor::all()?
                .into_iter()
                .find(|m| m.is_primary().unwrap_or(false))
                .context("no primary monitor")?
                .id()?,
        };
        let interop = factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()?;
        let hmonitor = HMONITOR(id as usize as _);
        let item: GraphicsCaptureItem = unsafe { interop.CreateForMonitor(hmonitor)? };
        let matched_adapter = unsafe { find_adapter_for_monitor(hmonitor) };
        let (mut device, mut context) = (None, None);
        let mut adapter_luid = None;
        let conversion_error = unsafe {
            let mut create_on = |adapter: Option<&IDXGIAdapter>, driver, flags| {
                D3D11CreateDevice(
                    adapter,
                    driver,
                    Default::default(),
                    flags,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )
            };
            let bgra = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
            let matched_ok = if let Some((ref adapter1, luid)) = matched_adapter
                && let Ok(base_adapter) = adapter1.cast::<IDXGIAdapter>()
            {
                // Win32 rule: explicit `pAdapter` requires `D3D_DRIVER_TYPE_UNKNOWN`.
                if create_on(
                    Some(&base_adapter),
                    D3D_DRIVER_TYPE_UNKNOWN,
                    bgra | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                )
                .or_else(|_| create_on(Some(&base_adapter), D3D_DRIVER_TYPE_UNKNOWN, bgra))
                .is_ok()
                {
                    adapter_luid = Some(luid);
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if matched_ok {
                None
            } else {
                match create_on(
                    None,
                    D3D_DRIVER_TYPE_HARDWARE,
                    bgra | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                )
                .or_else(|_| create_on(None, D3D_DRIVER_TYPE_HARDWARE, bgra))
                {
                    Ok(()) => None,
                    Err(e) => {
                        // A virtual desktop can expose WGC but no D3D hardware.
                        // Use change-driven capture with a software D3D device;
                        // never advertise WARP as GPU conversion.
                        create_on(None, D3D_DRIVER_TYPE_WARP, bgra)
                            .context("WGC hardware and WARP unavailable")?;
                        Some(format!("WGC WARP: D3D11 hardware unavailable ({e})"))
                    }
                }
            }
        };
        let device = device.context("missing WGC device")?;
        let context = context.context("missing WGC context")?;
        // WGC, the processor and the MFT may use this device concurrently.
        unsafe {
            let _ = context
                .cast::<ID3D11Multithread>()?
                .SetMultithreadProtected(true);
        }
        let dxgi: IDXGIDevice = device.cast()?;
        if adapter_luid.is_none() && conversion_error.is_none() {
            adapter_luid = unsafe { dxgi.GetAdapter().and_then(|a| a.GetDesc()) }
                .ok()
                .map(|d| d.AdapterLuid);
        }
        let runtime: IDirect3DDevice =
            unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi)? }.cast()?;
        let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &runtime,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            3,
            item.Size()?,
        )?;
        let session = pool.CreateCaptureSession(&item)?;
        // ApusDesk transmits pointer positions independently. Never start
        // a session with a burned-in cursor, even on older Windows builds.
        session.SetIsCursorCaptureEnabled(false)?;
        ensure!(
            !session.IsCursorCaptureEnabled()?,
            "WGC could not exclude cursor"
        );
        let (tx, ready) = mpsc::sync_channel(1);
        let token = pool.FrameArrived(&TypedEventHandler::new(move |_, _| {
            let _ = tx.try_send(());
            Ok(())
        }))?;
        let closed = Arc::new(AtomicBool::new(false));
        let stopped = closed.clone();
        let closed_token = item.Closed(&TypedEventHandler::new(move |_, _| {
            stopped.store(true, Ordering::Release);
            Ok(())
        }))?;
        let capture = Self {
            session,
            item,
            pool,
            token,
            closed,
            closed_token,
            ready,
            device,
            adapter_luid,
            context,
            readback: Readback::default(),
            processor: None,
            conversion_error,
            last: None,
            source: None,
            _apartment: apartment,
        };
        capture.session.StartCapture()?;
        Ok(capture)
    }

    pub fn next(&mut self, fps: u8, limit: u32, even: bool, gpu: bool) -> Result<LiveFrame> {
        let gpu = gpu && self.conversion_error.is_none();
        let size = self.item.Size()?;
        ensure!(
            size.Width > 0 && size.Height > 0,
            "WGC display disconnected"
        );
        let input = (size.Width as u32, size.Height as u32);
        let output = CaptureService::target_size(input.0, input.1, limit, even);
        let wait = if self.last.is_some() {
            Duration::from_millis(1000u64.div_ceil(u64::from(fps.max(1))).min(32))
        } else {
            Duration::from_millis(500)
        };
        let _ = self.ready.recv_timeout(wait);
        ensure!(!self.closed.load(Ordering::Acquire), "WGC display closed");
        // Notifications can coalesce. Never process a queue of stale frames.
        let mut latest: Option<Direct3D11CaptureFrame> = None;
        for _ in 0..3 {
            match self.pool.TryGetNextFrame() {
                Ok(frame) => {
                    if let Some(old) = latest.replace(frame) {
                        old.Close()?;
                    }
                }
                // WinRT returns S_OK + null when the queue is empty; windows-rs
                // represents that as Error::empty(), not a device failure.
                Err(e) if e.code().is_ok() || e.code() == windows::Win32::Foundation::E_POINTER => {
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(frame) = latest {
            if let Some(old) = self.source.replace(frame) {
                old.Close()?;
            }
        } else {
            unsafe {
                self.device.GetDeviceRemovedReason()?;
            }
            if let Some(last) = &self.last
                && last.dimensions() == output
                && last.is_gpu() == gpu
            {
                return Ok(last.clone());
            }
        }
        // Keep just one of the three pool slots. A stationary desktop need not
        // emit another event when recovering resolution or changing input mode.
        let frame = self
            .source
            .as_ref()
            .context("WGC first frame timed out")?
            .clone();
        let access: IDirect3DDxgiInterfaceAccess = frame.Surface()?.cast()?;
        let texture: ID3D11Texture2D = unsafe { access.GetInterface()? };
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc) };
        ensure!(
            frame.ContentSize()? == size && (desc.Width, desc.Height) == input,
            "WGC display resized"
        );
        if gpu {
            match self.convert(&texture, input, output) {
                Ok(nv12) => {
                    let frame = LiveFrame::Nv12(Arc::new(nv12));
                    self.last = Some(frame.clone());
                    return Ok(frame);
                }
                Err(e) => self.conversion_error = Some(format!("D3D11 BGRA→NV12: {e}")),
            }
        }
        let pixels = self.readback.copy(&self.device, &self.context, &texture)?;
        let pixels = LiveFrame::Rgba(Arc::new(CaptureService::resize_raw(
            pixels, limit, false, even,
        )));
        self.last = Some(pixels.clone());
        Ok(pixels)
    }

    fn convert(
        &mut self,
        texture: &ID3D11Texture2D,
        input: (u32, u32),
        output: (u32, u32),
    ) -> Result<GpuFrame> {
        if self
            .processor
            .as_ref()
            .is_none_or(|p| p.input != input || p.output != output)
        {
            self.processor = Some(Processor::new(&self.device, &self.context, input, output)?);
        }
        let processor = self.processor.as_mut().unwrap();
        let texture = processor.blit(texture)?;
        Ok(GpuFrame {
            device: self.device.clone(),
            texture,
            size: output,
            adapter_luid: self.adapter_luid,
        })
    }
}

struct Processor {
    input: (u32, u32),
    output: (u32, u32),
    video: ID3D11VideoDevice,
    context: ID3D11VideoContext1,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
    slots: [(ID3D11Texture2D, ID3D11VideoProcessorOutputView); NV12_RING_SLOTS],
    cursor: usize,
}

impl Processor {
    fn new(
        device: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        input: (u32, u32),
        output: (u32, u32),
    ) -> Result<Self> {
        let video: ID3D11VideoDevice = device.cast()?;
        let context: ID3D11VideoContext1 = ctx.cast()?;
        let rate = DXGI_RATIONAL {
            Numerator: 60,
            Denominator: 1,
        };
        unsafe {
            let enumerator =
                video.CreateVideoProcessorEnumerator(&D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputFrameRate: rate,
                    InputWidth: input.0,
                    InputHeight: input.1,
                    OutputFrameRate: rate,
                    OutputWidth: output.0,
                    OutputHeight: output.1,
                    Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
                })?;
            let processor = video.CreateVideoProcessor(&enumerator, 0)?;
            context.VideoProcessorSetStreamFrameFormat(
                &processor,
                0,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            );
            context.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            let rect = |(w, h)| windows::Win32::Foundation::RECT {
                left: 0,
                top: 0,
                right: w as i32,
                bottom: h as i32,
            };
            context.VideoProcessorSetStreamSourceRect(&processor, 0, true, Some(&rect(input)));
            context.VideoProcessorSetStreamDestRect(&processor, 0, true, Some(&rect(output)));
            context.VideoProcessorSetStreamColorSpace1(
                &processor,
                0,
                DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
            );
            context.VideoProcessorSetOutputColorSpace1(
                &processor,
                DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
            );

            // Pre-allocate 4-slot NV12 texture + VideoProcessorOutputView ring pool so steady-state
            // 60fps conversion performs zero D3D11 resource allocations while keeping in-flight async
            // MFT input surfaces untouched across up to 3 buffered credits.
            let tex_desc = D3D11_TEXTURE2D_DESC {
                Width: output.0,
                Height: output.1,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
                ..Default::default()
            };
            let view_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                ..Default::default()
            };
            let mut ring_vec = Vec::with_capacity(NV12_RING_SLOTS);
            for _ in 0..NV12_RING_SLOTS {
                let mut texture = None;
                device.CreateTexture2D(&tex_desc, None, Some(&mut texture))?;
                let texture = texture.context("missing NV12 ring texture")?;
                let mut target = None;
                video.CreateVideoProcessorOutputView(
                    &texture,
                    &enumerator,
                    &view_desc,
                    Some(&mut target),
                )?;
                let target = target.context("missing NV12 ring output view")?;
                ring_vec.push((texture, target));
            }
            let slots: [(ID3D11Texture2D, ID3D11VideoProcessorOutputView); NV12_RING_SLOTS] =
                ring_vec
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("NV12 ring slot count mismatch"))?;

            Ok(Self {
                input,
                output,
                video,
                context,
                enumerator,
                processor,
                slots,
                cursor: 0,
            })
        }
    }

    fn blit(&mut self, bgra: &ID3D11Texture2D) -> Result<ID3D11Texture2D> {
        unsafe {
            let mut input = None;
            self.video.CreateVideoProcessorInputView(
                bgra,
                &self.enumerator,
                &D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                },
                Some(&mut input),
            )?;
            let slot_idx = self.cursor;
            self.cursor = (self.cursor + 1) % NV12_RING_SLOTS;
            let (texture, target) = &self.slots[slot_idx];
            let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                pInputSurface: ManuallyDrop::new(input),
                ..Default::default()
            };
            let result = self.context.VideoProcessorBlt(
                &self.processor,
                target,
                0,
                std::slice::from_ref(&stream),
            );
            ManuallyDrop::drop(&mut stream.pInputSurface);
            result?;
            Ok(texture.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_hardware_h264_encoder, parse_h264_annex_b_nal_types};

    #[test]
    #[ignore = "requires an interactive Windows display and a D3D11-aware hardware H.264 MFT"]
    fn wgc_nv12_hardware() {
        let mut capture = Capture::open(None).unwrap();
        let mut encoder = create_hardware_h264_encoder().unwrap();
        for limit in [1920, 1280] {
            let frame = capture.next(60, limit, true, true).unwrap();
            assert!(frame.is_gpu(), "{:?}", capture.conversion_error);
            let (w, h) = frame.dimensions();
            assert!(w.max(h) <= limit && (w | h) & 1 == 0);
            encoder.force_keyframe();
            let (key, data) = encoder.encode_live_frame(&frame).unwrap();
            let nals = parse_h264_annex_b_nal_types(&data);
            assert!(key && nals.contains(&7) && nals.contains(&8) && nals.contains(&5));
            eprintln!("WGC → D3D11 NV12 → {} ({w}×{h})", encoder.name());
            let cpu = capture.next(60, limit, true, false).unwrap();
            assert_eq!(cpu.rgba().unwrap().dimensions(), (w, h));
        }
    }
}
