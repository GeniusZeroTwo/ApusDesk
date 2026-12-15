//! Session-local desktop duplication. The capture thread owns the device,
//! immediate context, and reusable readback texture for their entire lifetime.
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use windows::Win32::Graphics::{
    Direct3D::D3D_DRIVER_TYPE_UNKNOWN,
    Direct3D11::{
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
        D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    },
    Dxgi::{
        Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION_IDENTITY},
        CreateDXGIFactory1, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, IDXGIFactory1,
        IDXGIOutput1, IDXGIOutputDuplication,
    },
};
use windows::core::Interface;

use super::win_fast_gdi::{bgra_words_to_rgba_bytes, take_pooled_rgba_buffer};
use super::{DesktopStream, RgbaImage};

pub(super) struct Duplication {
    output: IDXGIOutputDuplication,
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    readback: Readback,
}

impl Duplication {
    pub(super) fn open(monitor_id: u32) -> Result<Self> {
        // DuplicateOutput must use the adapter that drives this display.
        unsafe {
            let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
            for i in 0.. {
                let Ok(adapter) = factory.EnumAdapters1(i) else {
                    break;
                };
                for j in 0.. {
                    let Ok(output) = adapter.EnumOutputs(j) else {
                        break;
                    };
                    let desc = output.GetDesc()?;
                    if desc.Monitor.0 as u32 != monitor_id {
                        continue;
                    }
                    // Rotated duplication surfaces require an explicit transform;
                    // snapshots already return correctly oriented pixels.
                    ensure!(
                        desc.Rotation == DXGI_MODE_ROTATION_IDENTITY,
                        "rotated DXGI output"
                    );
                    let mut device = None;
                    let mut context = None;
                    D3D11CreateDevice(
                        &adapter,
                        D3D_DRIVER_TYPE_UNKNOWN,
                        Default::default(),
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        None,
                        D3D11_SDK_VERSION,
                        Some(&mut device),
                        None,
                        Some(&mut context),
                    )?;
                    let device = device.context("missing D3D11 device")?;
                    let output = output.cast::<IDXGIOutput1>()?.DuplicateOutput(&device)?;
                    return Ok(Self {
                        output,
                        device,
                        context: context.context("missing D3D11 context")?,
                        readback: Readback::default(),
                    });
                }
            }
        }
        bail!("display not attached to a DXGI adapter")
    }
}

#[derive(Default)]
pub(super) struct Readback {
    staging: Option<ID3D11Texture2D>,
    size: (u32, u32),
}

impl Readback {
    pub(super) fn copy(
        &mut self,
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        source: &ID3D11Texture2D,
    ) -> Result<RgbaImage> {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { source.GetDesc(&mut desc) };
        let (w, h) = (desc.Width, desc.Height);
        ensure!(
            desc.Format == DXGI_FORMAT_B8G8R8A8_UNORM && w > 0 && h > 0,
            "unexpected desktop texture"
        );
        if self.size != (w, h) {
            desc.Usage = D3D11_USAGE_STAGING;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            desc.BindFlags = 0;
            desc.MiscFlags = 0;
            let mut texture = None;
            unsafe { device.CreateTexture2D(&desc, None, Some(&mut texture))? };
            self.staging = texture;
            self.size = (w, h);
        }
        let texture = self.staging.as_ref().context("missing staging texture")?;
        let row_bytes = w as usize * 4;
        let mut pixels = take_pooled_rgba_buffer(row_bytes * h as usize);
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            context.CopyResource(texture, source);
            context.Map(texture, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            let pitch = mapped.RowPitch as usize;
            let base = mapped.pData.cast::<u8>();
            if base.is_null()
                || !base.cast::<u32>().is_aligned()
                || pitch < row_bytes
                || !pitch.is_multiple_of(4)
            {
                context.Unmap(texture, 0);
                bail!("invalid mapped desktop surface");
            }
            // Map guarantees h rows of BGRA pixels, with possible driver
            // padding at the end of each row. Do not read that padding.
            for (y, row) in pixels.chunks_exact_mut(row_bytes).enumerate() {
                let src = std::slice::from_raw_parts(base.add(y * pitch).cast::<u32>(), w as usize);
                bgra_words_to_rgba_bytes(src, row);
            }
            context.Unmap(texture, 0);
        }
        RgbaImage::from_raw(w, h, pixels).context("invalid desktop dimensions")
    }
}

impl Duplication {
    fn acquire(&mut self, timeout: Duration) -> Result<Option<RgbaImage>> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource = None;
        let acquired = unsafe {
            self.output
                .AcquireNextFrame(timeout.as_millis() as u32, &mut info, &mut resource)
        };
        if let Err(e) = acquired {
            if e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                return Ok(None);
            }
            return Err(e.into());
        }
        // Release exactly once per successful acquisition, including on copy
        // errors or cursor-only notifications. The cursor travels separately.
        let frame = (|| {
            if info.LastPresentTime == 0 {
                return Ok(None);
            }
            let texture = resource
                .context("missing desktop resource")?
                .cast::<ID3D11Texture2D>()?;
            self.readback
                .copy(&self.device, &self.context, &texture)
                .map(Some)
        })();
        unsafe { self.output.ReleaseFrame()? };
        frame
    }
}

impl DesktopStream for Duplication {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<RgbaImage>> {
        // DXGI also signals for hardware cursor movements. Yielding a capture
        // slot for each of those skips whole refreshes during mouse drags.
        let start = Instant::now();
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining < Duration::from_millis(1) {
                return Ok(None);
            }
            if let Some(frame) = self.acquire(remaining)? {
                return Ok(Some(frame));
            }
        }
    }
}
