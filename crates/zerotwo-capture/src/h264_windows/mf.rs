//! Hardware MFTs (Intel, NVIDIA, AMD) are asynchronous COM objects. Keep their
//! complete lifecycle on one MTA thread; Tokio's blocking pool can move between
//! calls. Inputs are shared pixels or an immutable D3D11 NV12 surface.
use super::{Headers, write_nv12};
use crate::{HardwareVideoEncoder, LiveFrame, LiveMediaCodec, RgbaImage};
use anyhow::{Context, Result, bail, ensure};
use libloading::os::windows::{LOAD_LIBRARY_SEARCH_SYSTEM32, Library};
use parking_lot::Mutex;
use std::{
    ffi::c_void,
    mem::ManuallyDrop,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, E_NOINTERFACE, E_NOTIMPL, E_POINTER, HANDLE, LUID, S_OK},
        Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D},
        Media::MediaFoundation::*,
        System::{
            Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
            Threading::{CreateEventW, SetEvent, WaitForSingleObject},
        },
    },
    core::{GUID, HRESULT, IUnknown, IUnknown_Vtbl, Interface, PCWSTR},
};

/// Official Windows SDK `mfapi.h` `MFT_ENUM_ADAPTER_LUID` (`{1d39518c-e220-4da8-a07f-ba172552d6b1}`).
const MFT_ENUM_ADAPTER_LUID_ATTR: GUID = GUID::from_u128(0x1d39518c_e220_4da8_a07f_ba172552d6b1);

// Avoid launching a COM worker for every JPEG on machines without hardware
// encoders, missing Media Feature Pack, or exhausted hardware sessions.
static RETRY_AT: Mutex<Option<Instant>> = Mutex::new(None);

pub fn available() -> bool {
    RETRY_AT.lock().is_none_or(|at| Instant::now() >= at)
}

type Packet = (bool, Vec<u8>);
struct Request {
    image: LiveFrame,
    bitrate: u32,
    force: bool,
    reply: SyncSender<Result<(Packet, Arc<str>)>>,
}

impl Request {
    fn device(&self) -> Option<&ID3D11Device> {
        match &self.image {
            LiveFrame::Nv12(frame) => Some(&frame.device),
            LiveFrame::Rgba(_) => None,
        }
    }

    fn adapter_luid(&self) -> Option<LUID> {
        match &self.image {
            LiveFrame::Nv12(frame) => frame.adapter_luid,
            LiveFrame::Rgba(_) => None,
        }
    }
}

pub struct Encoder {
    tx: SyncSender<Request>,
    force: AtomicBool,
    cap: Option<u32>,
    first: bool,
    name: Arc<str>,
}

impl Encoder {
    pub fn new() -> Result<Self> {
        ensure!(available(), "hardware encoder temporarily unavailable");
        let (tx, rx) = mpsc::sync_channel::<Request>(1);
        std::thread::Builder::new()
            .name("apus-mf-h264".into())
            .spawn(move || {
                let mut platform = None;
                let mut session: Option<Session> = None;
                for job in rx {
                    let result = (|| {
                        if platform.is_none() {
                            platform = Some(Platform::start()?);
                        }
                        let mf = platform.as_ref().unwrap();
                        let size = job.image.dimensions();
                        let target_luid = job.adapter_luid();
                        if session.as_ref().is_some_and(|s| {
                            s.size != size
                                || s.device.as_ref() != job.device()
                                || s.adapter_luid != target_luid
                        }) {
                            session = None;
                        }
                        if let Some(s) = &mut session {
                            if s.reconfigure(&job) {
                                match s.encode(mf, &job) {
                                    Ok(pkt) => return Ok(pkt),
                                    Err(_) if job.force => {
                                        // Driver accepted `CODECAPI_AVEncVideoForceKeyFrame` but
                                        // failed to emit IDR in-band; rebuild session below so an
                                        // immediate IDR is produced without tripping global backoff!
                                        session = None;
                                    }
                                    Err(e) => return Err(e),
                                }
                            } else {
                                // Only reached when `job.force` keyframe request is unsupported
                                // on the running session; rebuild session cleanly for a fresh IDR.
                                session = None;
                            }
                        }
                        // Try the matching physical adapter first; fall back to next hardware MFT
                        // if activation, type negotiation or the first real low-latency encode fails.
                        let mut last_error = anyhow::anyhow!("no hardware NV12/H.264 MFT");
                        for activate in mf.devices(target_luid)? {
                            let opened = Session::open(
                                mf,
                                activate,
                                size,
                                job.bitrate,
                                job.device(),
                                target_luid,
                            )
                            .and_then(|mut s| s.encode(mf, &job).map(|pkt| (s, pkt)));
                            match opened {
                                Ok((s, pkt)) => {
                                    session = Some(s);
                                    return Ok(pkt);
                                }
                                Err(err) => last_error = err,
                            }
                        }
                        Err(last_error)
                    })();
                    let result =
                        result.map(|packet| (packet, session.as_ref().unwrap().name.clone()));
                    let failed = result.is_err();
                    if job.reply.send(result).is_err() || failed {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx,
            force: AtomicBool::new(true),
            cap: None,
            first: true,
            name: "Media Foundation".into(),
        })
    }
}

impl HardwareVideoEncoder for Encoder {
    fn name(&self) -> &str {
        &self.name
    }

    fn codec(&self) -> LiveMediaCodec {
        LiveMediaCodec::H264AnnexB
    }

    fn set_max_bitrate_bps(&mut self, cap: Option<u32>) {
        self.cap = cap;
    }

    fn force_keyframe(&self) {
        self.force.store(true, Ordering::Release);
    }

    fn encode_rgba_frame(&mut self, image: &RgbaImage) -> Result<Packet> {
        self.encode_shared_frame(&Arc::new(image.clone()))
    }

    fn encode_shared_frame(&mut self, image: &Arc<RgbaImage>) -> Result<Packet> {
        self.encode_live_frame(&LiveFrame::Rgba(image.clone()))
    }

    fn encode_live_frame(&mut self, image: &LiveFrame) -> Result<Packet> {
        let (w, h) = image.dimensions();
        ensure!(
            (64..=7680).contains(&w) && (64..=7680).contains(&h) && (w | h) & 1 == 0,
            "NV12 requires even desktop dimensions"
        );
        let bitrate = (w * h * 10)
            .clamp(3_500_000, 28_000_000)
            .min(self.cap.unwrap_or(u32::MAX));
        let (reply, rx) = mpsc::sync_channel(1);
        let job = Request {
            image: image.clone(),
            bitrate,
            force: self.force.swap(false, Ordering::AcqRel),
            reply,
        };
        let timeout = Duration::from_millis(if self.first { 1500 } else { 500 });
        self.first = false;
        let result = self
            .tx
            .try_send(job)
            .map_err(|_| anyhow::anyhow!("hardware worker unavailable"))
            .and_then(|_| rx.recv_timeout(timeout).context("hardware encoder stalled"))
            .and_then(|packet| packet);
        // A driver may support hardware encoding from system memory only.
        // Let this session retry CPU input before applying the global backoff.
        if result.is_err() && !image.is_gpu() {
            *RETRY_AT.lock() = Some(Instant::now() + Duration::from_secs(30));
        }
        let (packet, name) = result?;
        self.name = name;
        Ok(packet)
    }
}

// Windows N can lack mfplat.dll entirely. Importing its functions statically
// would fail at process startup before the JPEG fallback could run.
type Startup = unsafe extern "system" fn(u32, u32) -> HRESULT;
type Shutdown = unsafe extern "system" fn() -> HRESULT;
type Create = unsafe extern "system" fn(*mut *mut c_void) -> HRESULT;
type Buffer = unsafe extern "system" fn(u32, *mut *mut c_void) -> HRESULT;
type CreateManager = unsafe extern "system" fn(*mut u32, *mut *mut c_void) -> HRESULT;
type CreateAttributes = unsafe extern "system" fn(*mut *mut c_void, u32) -> HRESULT;
type WrapTexture =
    unsafe extern "system" fn(*const GUID, *mut c_void, u32, i32, *mut *mut c_void) -> HRESULT;
type Enumerate = unsafe extern "system" fn(
    GUID,
    u32,
    *const MFT_REGISTER_TYPE_INFO,
    *const MFT_REGISTER_TYPE_INFO,
    *mut *mut Option<IMFActivate>,
    *mut u32,
) -> HRESULT;
type Enumerate2 = unsafe extern "system" fn(
    GUID,
    u32,
    *const MFT_REGISTER_TYPE_INFO,
    *const MFT_REGISTER_TYPE_INFO,
    *mut c_void,
    *mut *mut Option<IMFActivate>,
    *mut u32,
) -> HRESULT;

struct Platform {
    dll: Library,
    shutdown: Shutdown,
    enumerate: Enumerate,
    enumerate2: Option<Enumerate2>,
    create_attributes: Option<CreateAttributes>,
    media_type: Create,
    sample: Create,
    buffer: Buffer,
}

impl Platform {
    fn start() -> Result<Self> {
        unsafe {
            let dll = Library::load_with_flags("mfplat.dll", LOAD_LIBRARY_SEARCH_SYSTEM32)?;
            let startup = *dll.get::<Startup>(b"MFStartup")?;
            let shutdown = *dll.get::<Shutdown>(b"MFShutdown")?;
            let enumerate = *dll.get::<Enumerate>(b"MFTEnumEx")?;
            let enumerate2 = dll.get::<Enumerate2>(b"MFTEnum2").ok().map(|f| *f);
            let create_attributes = dll
                .get::<CreateAttributes>(b"MFCreateAttributes")
                .ok()
                .map(|f| *f);
            let media_type = *dll.get::<Create>(b"MFCreateMediaType")?;
            let sample = *dll.get::<Create>(b"MFCreateSample")?;
            let buffer = *dll.get::<Buffer>(b"MFCreateMemoryBuffer")?;
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
            if let Err(e) = startup(MF_VERSION, MFSTARTUP_NOSOCKET).ok() {
                CoUninitialize();
                return Err(e.into());
            }
            Ok(Self {
                dll,
                shutdown,
                enumerate,
                enumerate2,
                create_attributes,
                media_type,
                sample,
                buffer,
            })
        }
    }

    fn devices(&self, adapter_luid: Option<LUID>) -> Result<Vec<IMFActivate>> {
        let video = |subtype| MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: subtype,
        };
        let in_info = video(MFVideoFormat_NV12);
        let out_info = video(MFVideoFormat_H264);
        let flags = (MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER).0 as u32;

        unsafe {
            let mut matched_via_enum2 = Vec::new();
            if let (Some(luid), Some(enum2), Some(create_attrs)) =
                (adapter_luid, self.enumerate2, self.create_attributes)
            {
                let mut raw_attrs = ptr::null_mut();
                if create_attrs(&mut raw_attrs, 1).is_ok() && !raw_attrs.is_null() {
                    let attrs = IMFAttributes::from_raw(raw_attrs);
                    let luid_bytes = std::slice::from_raw_parts(
                        (&luid as *const LUID).cast::<u8>(),
                        std::mem::size_of::<LUID>(),
                    );
                    if attrs
                        .SetBlob(&MFT_ENUM_ADAPTER_LUID_ATTR, luid_bytes)
                        .is_ok()
                    {
                        let mut list = ptr::null_mut();
                        let mut count = 0;
                        if enum2(
                            MFT_CATEGORY_VIDEO_ENCODER,
                            flags,
                            &in_info,
                            &out_info,
                            attrs.as_raw(),
                            &mut list,
                            &mut count,
                        )
                        .is_ok()
                            && !list.is_null()
                        {
                            matched_via_enum2 =
                                std::slice::from_raw_parts_mut(list, count as usize)
                                    .iter_mut()
                                    .filter_map(Option::take)
                                    .collect();
                            CoTaskMemFree(Some(list.cast()));
                        }
                    }
                }
            }

            if !matched_via_enum2.is_empty() {
                return Ok(matched_via_enum2);
            }

            let mut list = ptr::null_mut();
            let mut count = 0;
            (self.enumerate)(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                &in_info,
                &out_info,
                &mut list,
                &mut count,
            )
            .ok()?;
            if list.is_null() {
                return Ok(Vec::new());
            }
            // Take ownership of every COM reference before freeing the array.
            let devices: Vec<IMFActivate> = std::slice::from_raw_parts_mut(list, count as usize)
                .iter_mut()
                .filter_map(Option::take)
                .collect();
            CoTaskMemFree(Some(list.cast()));

            let Some(luid) = adapter_luid else {
                return Ok(devices);
            };
            let luid_bytes = std::slice::from_raw_parts(
                (&luid as *const LUID).cast::<u8>(),
                std::mem::size_of::<LUID>(),
            );
            let mut exact = Vec::with_capacity(devices.len());
            let mut hinted = Vec::new();
            let mut other = Vec::new();
            for act in devices {
                let mut blob = [0u8; std::mem::size_of::<LUID>()];
                let mut copied = 0u32;
                if act
                    .GetBlob(&MFT_ENUM_ADAPTER_LUID_ATTR, &mut blob, Some(&mut copied))
                    .is_ok()
                    && copied as usize == blob.len()
                {
                    if blob == luid_bytes {
                        exact.push(act);
                    } else {
                        other.push(act);
                    }
                } else {
                    // Bind vendor MFT activation attribute to the WGC D3D11 adapter LUID
                    // so multi-GPU NVENC / QSV / AMF opens on the same physical GPU.
                    let _ = act.SetBlob(&MFT_ENUM_ADAPTER_LUID_ATTR, luid_bytes);
                    hinted.push(act);
                }
            }
            exact.extend(hinted);
            exact.extend(other);
            Ok(exact)
        }
    }

    fn video_type(&self, (w, h): (u32, u32), subtype: GUID) -> Result<IMFMediaType> {
        unsafe {
            let mut raw = ptr::null_mut();
            (self.media_type)(&mut raw).ok()?;
            let ty = IMFMediaType::from_raw(raw);
            ty.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
            ty.SetGUID(&MF_MT_SUBTYPE, &subtype)?;
            ty.SetUINT64(&MF_MT_FRAME_SIZE, (u64::from(w) << 32) | u64::from(h))?;
            ty.SetUINT64(&MF_MT_FRAME_RATE, (60 << 32) | 1)?;
            ty.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1 << 32) | 1)?;
            ty.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
            ty.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32)?;
            ty.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32)?;
            ty.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32)?;
            Ok(ty)
        }
    }

    fn attach_device(
        &self,
        transform: &IMFTransform,
        device: &ID3D11Device,
    ) -> Result<IMFDXGIDeviceManager> {
        unsafe {
            let create = self
                .dll
                .get::<CreateManager>(b"MFCreateDXGIDeviceManager")?;
            let mut token = 0;
            let mut raw = ptr::null_mut();
            create(&mut token, &mut raw).ok()?;
            let manager = IMFDXGIDeviceManager::from_raw(raw);
            manager.ResetDevice(device, token)?;
            transform.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)?;
            Ok(manager)
        }
    }

    fn texture_sample(&self, texture: &ID3D11Texture2D, len: u32) -> Result<IMFSample> {
        unsafe {
            let wrap = self.dll.get::<WrapTexture>(b"MFCreateDXGISurfaceBuffer")?;
            let mut raw = ptr::null_mut();
            wrap(&ID3D11Texture2D::IID, texture.as_raw(), 0, 0, &mut raw).ok()?;
            let buffer = IMFMediaBuffer::from_raw(raw);
            buffer.SetCurrentLength(len)?;
            (self.sample)(&mut raw).ok()?;
            let sample = IMFSample::from_raw(raw);
            sample.AddBuffer(&buffer)?;
            Ok(sample)
        }
    }

    fn alloc(&self, size: u32) -> Result<(IMFSample, IMFMediaBuffer)> {
        unsafe {
            let mut raw = ptr::null_mut();
            (self.sample)(&mut raw).ok()?;
            let sample = IMFSample::from_raw(raw);
            (self.buffer)(size, &mut raw).ok()?;
            let buffer = IMFMediaBuffer::from_raw(raw);
            sample.AddBuffer(&buffer)?;
            Ok((sample, buffer))
        }
    }
}

impl Drop for Platform {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.shutdown)();
            CoUninitialize();
        }
    }
}

struct Activation(IMFActivate);
impl Drop for Activation {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.ShutdownObject();
        }
    }
}

/// Reference-counted COM `IMFAsyncCallback` signaling an auto-reset Win32 `HANDLE` when an
/// async MFT delivers `METransformNeedInput` / `METransformHaveOutput` via `BeginGetEvent`.
///
/// The Win32 `signal_event` handle is closed exclusively when the COM reference count reaches
/// zero, so an in-flight Media Foundation work-queue callback stays 100% memory- and handle-safe
/// even if `Session::wait` hits its 120ms/300ms timeout and drops `Session`.
#[derive(Default)]
struct AsyncSignalerState {
    abandoned: bool,
    completed: Option<IMFAsyncResult>,
}

#[repr(C)]
struct AsyncEventSignaler {
    vtbl: *const IMFAsyncCallback_Vtbl,
    refs: AtomicU32,
    signal_event: HANDLE,
    state: Mutex<AsyncSignalerState>,
}

static ASYNC_EVENT_SIGNALER_VTBL: IMFAsyncCallback_Vtbl = IMFAsyncCallback_Vtbl {
    base__: IUnknown_Vtbl {
        QueryInterface: AsyncEventSignaler::query_interface,
        AddRef: AsyncEventSignaler::add_ref,
        Release: AsyncEventSignaler::release,
    },
    GetParameters: AsyncEventSignaler::get_parameters,
    Invoke: AsyncEventSignaler::invoke,
};

impl AsyncEventSignaler {
    unsafe fn new() -> Result<(*const Self, IMFAsyncCallback)> {
        let signal_event = unsafe { CreateEventW(None, false, false, PCWSTR::null())? };
        ensure!(!signal_event.is_invalid(), "CreateEventW returned invalid handle");
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &ASYNC_EVENT_SIGNALER_VTBL,
            refs: AtomicU32::new(1),
            signal_event,
            state: Mutex::new(AsyncSignalerState::default()),
        }));
        let callback = unsafe { IMFAsyncCallback::from_raw(raw.cast()) };
        Ok((raw, callback))
    }

    unsafe extern "system" fn query_interface(
        this: *mut c_void,
        iid: *const GUID,
        interface: *mut *mut c_void,
    ) -> HRESULT {
        if interface.is_null() || iid.is_null() {
            return E_POINTER;
        }
        let iid_ref = unsafe { &*iid };
        if *iid_ref == IUnknown::IID || *iid_ref == IMFAsyncCallback::IID {
            unsafe {
                Self::add_ref(this);
                *interface = this;
            }
            S_OK
        } else {
            unsafe {
                *interface = ptr::null_mut();
            }
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn add_ref(this: *mut c_void) -> u32 {
        let sig = unsafe { &*this.cast::<Self>() };
        sig.refs.fetch_add(1, Ordering::Relaxed) + 1
    }

    unsafe extern "system" fn release(this: *mut c_void) -> u32 {
        let sig = unsafe { &*this.cast::<Self>() };
        let prev = sig.refs.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let boxed = unsafe { Box::from_raw(this.cast::<Self>()) };
            unsafe {
                let _ = CloseHandle(boxed.signal_event);
            }
            drop(boxed);
            0
        } else {
            prev - 1
        }
    }

    unsafe extern "system" fn get_parameters(
        _this: *mut c_void,
        _pdwflags: *mut u32,
        _pdwqueue: *mut u32,
    ) -> HRESULT {
        E_NOTIMPL
    }

    unsafe extern "system" fn invoke(this: *mut c_void, pasyncresult: *mut c_void) -> HRESULT {
        let sig = unsafe { &*this.cast::<Self>() };
        {
            let mut state = sig.state.lock();
            if !state.abandoned
                && let Some(borrowed) = unsafe { IMFAsyncResult::from_raw_borrowed(&pasyncresult) }
            {
                state.completed = Some(borrowed.clone());
            }
        }
        unsafe {
            let _ = SetEvent(sig.signal_event);
        }
        S_OK
    }
}

struct AsyncEventWaiter {
    signaler: *const AsyncEventSignaler,
    callback: IMFAsyncCallback,
    pending: bool,
}

impl Drop for AsyncEventWaiter {
    fn drop(&mut self) {
        // Break any `AsyncEventSignaler -> IMFAsyncResult -> IMFAsyncCallback` COM reference cycle
        // if an async callback completed after timeout or fires during `ShutdownObject()`.
        unsafe {
            let mut state = (*self.signaler).state.lock();
            state.abandoned = true;
            state.completed = None;
        }
    }
}

struct Session {
    // Drop `async_waiter` BEFORE `_activation` (`ShutdownObject()`) so late/aborted callbacks
    // observe `abandoned == true` and never retain `IMFAsyncResult`.
    async_waiter: Option<AsyncEventWaiter>,
    _activation: Activation,
    transform: IMFTransform,
    events: Option<IMFMediaEventGenerator>,
    codec: Option<ICodecAPI>,
    supports_dynamic_bitrate: bool,
    name: Arc<str>,
    _manager: Option<IMFDXGIDeviceManager>,
    device: Option<ID3D11Device>,
    adapter_luid: Option<LUID>,
    input: u32,
    output: u32,
    credits: u32,
    size: (u32, u32),
    bitrate: u32,
    index: i64,
    headers: Headers,
}

impl Session {
    fn open(
        mf: &Platform,
        activate: IMFActivate,
        size: (u32, u32),
        bitrate: u32,
        device: Option<&ID3D11Device>,
        adapter_luid: Option<LUID>,
    ) -> Result<Self> {
        let activation = Activation(activate);
        unsafe {
            let mut label = [0u16; 256];
            let mut chars = 0;
            let name = if activation
                .0
                .GetString(&MFT_FRIENDLY_NAME_Attribute, &mut label, Some(&mut chars))
                .is_ok()
                && chars > 0
            {
                String::from_utf16_lossy(&label[..chars as usize]).into()
            } else {
                Arc::from("Media Foundation hardware MFT")
            };
            let transform: IMFTransform = activation.0.ActivateObject()?;
            let attrs = transform.GetAttributes()?;
            let (events, async_waiter) = if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)?;
                let (signaler, callback) = AsyncEventSignaler::new()?;
                (
                    Some(transform.cast()?),
                    Some(AsyncEventWaiter {
                        signaler,
                        callback,
                        pending: false,
                    }),
                )
            } else {
                (None, None)
            };
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
            let manager = if let Some(device) = device {
                ensure!(
                    attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0,
                    "MFT does not support D3D11 surfaces"
                );
                Some(
                    mf.attach_device(&transform, device)
                        .context("MFT D3D11 device manager")?,
                )
            } else {
                None
            };
            let codec = transform.cast::<ICodecAPI>().ok();
            if let Some(api) = &codec {
                // Driver support for individual properties varies.
                let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &true.into());
                let _ = api.SetValue(&CODECAPI_AVEncCommonRealTime, &true.into());
                let _ = api.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &0u32.into());
                let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &120u32.into());
                let _ = api.SetValue(
                    &CODECAPI_AVEncCommonRateControlMode,
                    &(eAVEncCommonRateControlMode_CBR.0 as u32).into(),
                );
            }
            let (mut inputs, mut outputs) = ([0], [0]);
            // E_NOTIMPL means implicit consecutive IDs starting at zero.
            let _ = transform.GetStreamIDs(&mut inputs, &mut outputs);
            let (input, output) = (inputs[0], outputs[0]);
            let encoded = mf.video_type(size, MFVideoFormat_H264)?;
            encoded.SetUINT32(&MF_MT_AVG_BITRATE, bitrate)?;
            encoded.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_High.0 as u32)?;
            transform.SetOutputType(output, &encoded, 0)?;
            let raw = mf.video_type(size, MFVideoFormat_NV12)?;
            raw.SetUINT32(&MF_MT_DEFAULT_STRIDE, size.0)?;
            raw.SetUINT32(&MF_MT_SAMPLE_SIZE, size.0 * size.1 * 3 / 2)?;
            raw.SetUINT32(&MF_MT_ALL_SAMPLES_INDEPENDENT, 1)?;
            transform.SetInputType(input, &raw, 0)?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            Ok(Self {
                _activation: activation,
                name,
                _manager: manager,
                device: device.cloned(),
                adapter_luid,
                transform,
                events,
                async_waiter,
                codec,
                supports_dynamic_bitrate: true,
                input,
                output,
                credits: 0,
                size,
                bitrate,
                index: 0,
                headers: Headers::default(),
            })
        }
    }

    // Asynchronous MFTs issue credits for subsequent pictures before the
    // previous output arrives. Save them; never submit dummy frames to drain.
    // Driven by `BeginGetEvent` + Win32 Event `WaitForSingleObject` with strict
    // 120ms / 300ms timeout bounds (never `INFINITE` and zero 250us busy polling).
    fn wait(&mut self, output: bool) -> Result<()> {
        let (Some(events), Some(waiter)) = (&self.events, &mut self.async_waiter) else {
            return Ok(());
        };
        let timeout_cap_ms: u64 = if self.index == 0 { 300 } else { 120 };
        let deadline = Instant::now() + Duration::from_millis(timeout_cap_ms);
        while output || self.credits == 0 {
            let now = Instant::now();
            ensure!(now < deadline, "MFT event timed out");
            unsafe {
                let sig = &*waiter.signaler;
                let event = if let Some(async_res) = sig.state.lock().completed.take() {
                    waiter.pending = false;
                    events.EndGetEvent(&async_res)?
                } else if !waiter.pending {
                    match events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                        Ok(ev) => ev,
                        Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => {
                            events.BeginGetEvent(&waiter.callback, Option::<&IUnknown>::None)?;
                            waiter.pending = true;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        bail!("MFT event timed out");
                    }
                    let wait_ms = (rem.as_millis().min(u128::from(timeout_cap_ms)) as u32).max(1);
                    let _ = WaitForSingleObject(sig.signal_event, wait_ms);
                    if let Some(async_res) = sig.state.lock().completed.take() {
                        waiter.pending = false;
                        events.EndGetEvent(&async_res)?
                    } else {
                        ensure!(Instant::now() < deadline, "MFT event timed out");
                        continue;
                    }
                };

                event.GetStatus()?.ok()?;
                let kind = event.GetType()? as i32;
                if kind == METransformNeedInput.0 {
                    self.credits += 1;
                } else if kind == METransformHaveOutput.0 {
                    ensure!(output, "unexpected buffered MFT output");
                    return Ok(());
                }
            }
        }
        self.credits -= 1;
        Ok(())
    }

    fn reconfigure(&mut self, job: &Request) -> bool {
        if self.bitrate != job.bitrate && self.supports_dynamic_bitrate {
            if let Some(api) = &self.codec {
                if unsafe {
                    api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &job.bitrate.into())
                }
                .is_ok()
                {
                    self.bitrate = job.bitrate;
                } else {
                    // Driver does not allow mid-stream dynamic bitrate updates: mark unsupported
                    // for this session and keep reusing the running MFT without tearing down!
                    self.supports_dynamic_bitrate = false;
                }
            } else {
                self.supports_dynamic_bitrate = false;
            }
        }
        if !job.force {
            return true;
        }
        let Some(api) = &self.codec else {
            return false;
        };
        unsafe {
            api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &1u32.into())
                .is_ok()
        }
    }

    fn encode(&mut self, mf: &Platform, job: &Request) -> Result<Packet> {
        let (w, h) = self.size;
        let len = w * h * 3 / 2;
        unsafe {
            let mut data = ptr::null_mut();
            let sample = match &job.image {
                LiveFrame::Nv12(frame) => mf
                    .texture_sample(&frame.texture, len)
                    .context("MFCreateDXGISurfaceBuffer")?,
                LiveFrame::Rgba(image) => {
                    let (sample, buffer) = mf.alloc(len)?;
                    buffer.Lock(&mut data, None, None)?;
                    write_nv12(image, std::slice::from_raw_parts_mut(data, len as usize));
                    buffer.Unlock()?;
                    buffer.SetCurrentLength(len)?;
                    sample
                }
            };
            let pts = self.index * 10_000_000 / 60;
            sample.SetSampleTime(pts)?;
            sample.SetSampleDuration((self.index + 1) * 10_000_000 / 60 - pts)?;
            self.wait(false)?;
            self.transform.ProcessInput(self.input, &sample, 0)?;
            self.wait(true)?;
            let frame = self.output_sample(mf)?;
            if self.index == 0 || job.force {
                let ty = self.transform.GetOutputCurrentType(self.output)?;
                if let Ok(n @ 1..=65536) = ty.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) {
                    let mut seq = vec![0; n as usize];
                    ty.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut seq, None)?;
                    self.headers.update(&seq);
                }
            }
            let encoded = frame.ConvertToContiguousBuffer()?;
            let mut n = 0;
            encoded.Lock(&mut data, None, Some(&mut n))?;
            let packet = self.headers.packet(
                std::slice::from_raw_parts(data, n as usize),
                self.index == 0 || job.force,
            );
            encoded.Unlock()?;
            self.index += 1;
            packet
        }
    }

    fn output_sample(&self, mf: &Platform) -> Result<IMFSample> {
        unsafe {
            for _ in 0..2 {
                let info = self.transform.GetOutputStreamInfo(self.output)?;
                let provides =
                    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0;
                let sample = if info.dwFlags & provides as u32 == 0 {
                    Some(mf.alloc(info.cbSize.max(self.size.0 * self.size.1 * 2))?.0)
                } else {
                    None
                };
                let mut buf = MFT_OUTPUT_DATA_BUFFER {
                    dwStreamID: self.output,
                    pSample: ManuallyDrop::new(sample),
                    ..Default::default()
                };
                let result =
                    self.transform
                        .ProcessOutput(0, std::slice::from_mut(&mut buf), &mut 0);
                // Both fields are owned by the caller, including on format change.
                let frame = ManuallyDrop::take(&mut buf.pSample);
                ManuallyDrop::drop(&mut buf.pEvents);
                if let Err(e) = result {
                    if e.code() == MF_E_TRANSFORM_STREAM_CHANGE {
                        let ty = self.transform.GetOutputAvailableType(self.output, 0)?;
                        ensure!(
                            ty.GetGUID(&MF_MT_SUBTYPE)? == MFVideoFormat_H264,
                            "MFT changed codec"
                        );
                        self.transform.SetOutputType(self.output, &ty, 0)?;
                        continue;
                    }
                    return Err(e.into());
                }
                return frame.context("empty MFT output");
            }
        }
        bail!("MFT output format unstable")
    }
}
