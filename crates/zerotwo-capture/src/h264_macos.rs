//! Native macOS `VideoToolbox` zero-B-frame low-latency H.264 hardware video encoder
//! emitting Annex-B (`00 00 00 01`) bitstreams with in-band SPS/PPS on IDR keyframes for WebCodecs.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, anyhow};
use image::RgbaImage;
use parking_lot::Mutex;
use zerotwo_proto::LiveMediaCodec;

use crate::{HardwareVideoEncoder, LiveFrame};
pub use crate::h264::patch_sps_zero_reorder_latency;
use crate::mac_sck::K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE;

type OSStatus = i32;
type CVReturn = i32;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFArrayRef = *const c_void;
type CFStringRef = *const c_void;
type CFBooleanRef = *const c_void;
type CFNumberRef = *const c_void;
type CVPixelBufferRef = *mut c_void;
type CVPixelBufferPoolRef = *mut c_void;
type VTCompressionSessionRef = *mut c_void;
type CMSampleBufferRef = *mut c_void;
type CMFormatDescriptionRef = *const c_void;
type CMBlockBufferRef = *mut c_void;

const K_CM_VIDEO_CODEC_TYPE_H264: u32 = 0x6176_6331; // 'avc1'
const K_CV_PIXEL_FORMAT_TYPE_32_BGRA: u32 = 0x4247_5241; // 'BGRA'
const K_CF_NUMBER_SINT32_TYPE: isize = 3;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;
const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;
const K_CM_TIME_FLAGS_VALID: u32 = 1;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

impl CMTime {
    const INVALID: Self = Self {
        value: 0,
        timescale: 0,
        flags: 0,
        epoch: 0,
    };

    fn make(value: i64, timescale: i32) -> Self {
        Self {
            value,
            timescale,
            flags: K_CM_TIME_FLAGS_VALID,
            epoch: 0,
        }
    }
}

type VTCompressionOutputCallback = unsafe extern "C" fn(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: u32,
    sample_buffer: CMSampleBufferRef,
);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFBooleanRef;
    static kCFBooleanFalse: CFBooleanRef;
    static kCFTypeArrayCallBacks: c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFRelease(cf: CFTypeRef);
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: isize,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    fn CFArrayCreate(
        allocator: CFAllocatorRef,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> CFArrayRef;
    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFDictionaryRef;
    fn CFDictionaryGetValueIfPresent(
        the_dict: CFDictionaryRef,
        key: *const c_void,
        value: *mut *const c_void,
    ) -> u8;
    fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;
    fn CFStringGetCString(string: CFStringRef, buf: *mut u8, len: isize, encoding: u32) -> u8;
    fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> *const c_void;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: CFStringRef;
    static kCVPixelBufferIOSurfacePropertiesKey: CFStringRef;

    fn CVPixelBufferCreate(
        allocator: CFAllocatorRef,
        width: usize,
        height: usize,
        pixel_format_type: u32,
        pixel_buffer_attributes: CFDictionaryRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> CVReturn;
    fn CVPixelBufferPoolCreatePixelBuffer(
        allocator: CFAllocatorRef,
        pixel_buffer_pool: CVPixelBufferPoolRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> CVReturn;
    fn CVPixelBufferGetPixelFormatType(pixel_buffer: CVPixelBufferRef) -> u32;
    fn CVPixelBufferLockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> CVReturn;
    fn CVPixelBufferUnlockBaseAddress(
        pixel_buffer: CVPixelBufferRef,
        unlock_flags: u64,
    ) -> CVReturn;
    fn CVPixelBufferGetBaseAddress(pixel_buffer: CVPixelBufferRef) -> *mut u8;
    fn CVPixelBufferGetBytesPerRow(pixel_buffer: CVPixelBufferRef) -> usize;
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    static kCMSampleAttachmentKey_NotSync: CFStringRef;

    fn CMSampleBufferGetSampleAttachmentsArray(
        sbuf: CMSampleBufferRef,
        create_if_necessary: u8,
    ) -> CFArrayRef;
    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
    fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
    fn CMBlockBufferGetDataLength(the_buffer: CMBlockBufferRef) -> usize;
    fn CMBlockBufferCopyDataBytes(
        the_source_buffer: CMBlockBufferRef,
        offset_to_data: usize,
        data_length: usize,
        destination: *mut c_void,
    ) -> OSStatus;
}

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_EncoderID: CFStringRef;
    static kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_ProfileLevel: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_DataRateLimits: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTProfileLevel_H264_High_AutoLevel: CFStringRef;
    static kVTProfileLevel_H264_Main_AutoLevel: CFStringRef;
    static kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel: CFStringRef;
    static kVTProfileLevel_H264_Baseline_AutoLevel: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;

    fn VTSessionCopyProperty(
        session: VTCompressionSessionRef,
        key: CFStringRef,
        allocator: CFAllocatorRef,
        value: *mut CFTypeRef,
    ) -> OSStatus;
    fn VTCompressionSessionCreate(
        allocator: CFAllocatorRef,
        width: i32,
        height: i32,
        codec_type: u32,
        encoder_specification: CFDictionaryRef,
        source_image_buffer_attributes: CFDictionaryRef,
        compressed_data_allocator: CFAllocatorRef,
        output_callback: VTCompressionOutputCallback,
        output_callback_ref_con: *mut c_void,
        compression_session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTSessionSetProperty(
        session: VTCompressionSessionRef,
        property_key: CFStringRef,
        property_value: CFTypeRef,
    ) -> OSStatus;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: CVPixelBufferRef,
        presentation_time_stamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_refcon: *mut c_void,
        info_flags_out: *mut u32,
    ) -> OSStatus;
    fn VTCompressionSessionCompleteFrames(
        session: VTCompressionSessionRef,
        complete_until_presentation_time_stamp: CMTime,
    ) -> OSStatus;
    fn VTCompressionSessionGetPixelBufferPool(
        session: VTCompressionSessionRef,
    ) -> CVPixelBufferPoolRef;
    fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);
}

type EncodedSlot = Mutex<Option<Result<(bool, Vec<u8>)>>>;

/// Native Apple `VideoToolbox` low-latency H.264 Annex-B hardware encoder.
pub struct VideoToolboxH264Encoder {
    session: VTCompressionSessionRef,
    encoder_name: String,
    width: u32,
    height: u32,
    input_pixel_format: u32,
    frame_index: i64,
    max_bitrate_cap_bps: Option<u32>,
    applied_bitrate_bps: u32,
    force_next_idr: AtomicBool,
    /// Heap-pinned callback slot outliving `session` (invalidated before drop).
    output_slot: Box<EncodedSlot>,
}

// SAFETY: `VTCompressionSessionRef` is exclusively accessed through `&mut self` (with `force_next_idr`
// using lock-free `AtomicBool`), and `VTCompressionSessionCompleteFrames` synchronizes every frame
// callback before `encode_rgba_frame` / `encode_live_frame` returns.
unsafe impl Send for VideoToolboxH264Encoder {}
unsafe impl Sync for VideoToolboxH264Encoder {}

impl VideoToolboxH264Encoder {
    pub fn new() -> Result<Self> {
        Ok(Self {
            session: ptr::null_mut(),
            encoder_name: "VideoToolbox".into(),
            width: 0,
            height: 0,
            input_pixel_format: 0,
            frame_index: 0,
            max_bitrate_cap_bps: None,
            applied_bitrate_bps: 0,
            force_next_idr: AtomicBool::new(true),
            output_slot: Box::new(Mutex::new(None)),
        })
    }

    fn desired_bitrate_bps(&self, width: u32, height: u32) -> u32 {
        let pixels = u64::from(width) * u64::from(height);
        let uncapped = (pixels * 10).clamp(3_500_000, 28_000_000) as u32;
        match self.max_bitrate_cap_bps {
            Some(cap) => uncapped.min(cap).max(450_000),
            None => uncapped,
        }
    }

    fn apply_dynamic_rate_properties(
        &mut self,
        session: VTCompressionSessionRef,
        width: u32,
        height: u32,
    ) {
        if session.is_null() {
            return;
        }
        let target_bps = self.desired_bitrate_bps(width, height);
        if self.applied_bitrate_bps == target_bps {
            return;
        }
        // Reliable QUIC stream transport + explicit PLI (`force_keyframe`) recovery allows a long
        // 480-frame (~8s @ 60fps, within 300~600) GOP so periodic IDRs don't cause bitrate spikes.
        let (kf_frames, kf_secs) = (480, 8);
        unsafe {
            set_cf_int32_property(
                session,
                kVTCompressionPropertyKey_MaxKeyFrameInterval,
                kf_frames,
            );
            set_cf_int32_property(
                session,
                kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
                kf_secs,
            );
            set_cf_int32_property(
                session,
                kVTCompressionPropertyKey_ExpectedFrameRate,
                60,
            );
            set_cf_int32_property(
                session,
                kVTCompressionPropertyKey_AverageBitRate,
                target_bps as i32,
            );
            // Low-latency VBV peak rate constraint (`[bytes_per_sec * 2.5, 1.0_sec]`) bounding
            // worst-case IDR bursts without triggering VideoToolbox hardware VBV frame drops on 4K motion.
            let peak_bytes_per_sec = ((f64::from(target_bps) / 8.0) * 2.5).round() as i64;
            let window_secs: f64 = 1.0;
            set_cf_data_rate_limits(session, peak_bytes_per_sec, window_secs);
        }
        self.applied_bitrate_bps = target_bps;
    }

    fn teardown_session(&mut self) {
        if !self.session.is_null() {
            unsafe {
                VTCompressionSessionInvalidate(self.session);
                CFRelease(self.session as CFTypeRef);
            }
            self.session = ptr::null_mut();
        }
    }

    fn ensure_session(&mut self, width: u32, height: u32, pixel_format: u32) -> Result<()> {
        if !self.session.is_null()
            && self.width == width
            && self.height == height
            && self.input_pixel_format == pixel_format
        {
            return Ok(());
        }
        self.teardown_session();

        let mut new_session: VTCompressionSessionRef = ptr::null_mut();
        let ref_con = (&*self.output_slot as *const EncodedSlot) as *mut c_void;

        // When fed external `SCStream` NV12 `IOSurface` buffers (`420v`), pass `NULL`
        // `source_image_buffer_attributes` so VideoToolbox consumes WindowServer's `IOSurface`
        // directly via zero-copy DMA without allocating an unused internal BGRA pool.
        let src_attrs = if pixel_format == K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE {
            ptr::null()
        } else {
            let fmt_val = pixel_format as i32;
            unsafe {
                let fmt_num = CFNumberCreate(
                    ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&fmt_val as *const i32) as *const c_void,
                );
                if fmt_num.is_null() {
                    ptr::null()
                } else {
                    let empty_iosurface = CFDictionaryCreate(
                        ptr::null(),
                        ptr::null(),
                        ptr::null(),
                        0,
                        &kCFTypeDictionaryKeyCallBacks,
                        &kCFTypeDictionaryValueCallBacks,
                    );
                    let (dict, has_io) = if !empty_iosurface.is_null() {
                        let keys = [
                            kCVPixelBufferPixelFormatTypeKey,
                            kCVPixelBufferIOSurfacePropertiesKey,
                        ];
                        let vals = [fmt_num, empty_iosurface];
                        (
                            CFDictionaryCreate(
                                ptr::null(),
                                keys.as_ptr(),
                                vals.as_ptr(),
                                2,
                                &kCFTypeDictionaryKeyCallBacks,
                                &kCFTypeDictionaryValueCallBacks,
                            ),
                            true,
                        )
                    } else {
                        let keys = [kCVPixelBufferPixelFormatTypeKey];
                        let vals = [fmt_num];
                        (
                            CFDictionaryCreate(
                                ptr::null(),
                                keys.as_ptr(),
                                vals.as_ptr(),
                                1,
                                &kCFTypeDictionaryKeyCallBacks,
                                &kCFTypeDictionaryValueCallBacks,
                            ),
                            false,
                        )
                    };
                    if has_io {
                        CFRelease(empty_iosurface);
                    }
                    CFRelease(fmt_num);
                    dict
                }
            }
        };

        let status = unsafe {
            VTCompressionSessionCreate(
                ptr::null(),
                width as i32,
                height as i32,
                K_CM_VIDEO_CODEC_TYPE_H264,
                ptr::null(),
                src_attrs,
                ptr::null(),
                vt_compression_output_callback,
                ref_con,
                &mut new_session,
            )
        };
        if !src_attrs.is_null() {
            unsafe { CFRelease(src_attrs) };
        }
        if status != 0 || new_session.is_null() {
            return Err(anyhow!(
                "VTCompressionSessionCreate({width}x{height}) failed with OSStatus {status}"
            ));
        }

        unsafe {
            // 1. Real-time hardware encoding mode + strictly disable B-frames (zero decode reordering lag)
            let _ = VTSessionSetProperty(
                new_session,
                kVTCompressionPropertyKey_RealTime,
                kCFBooleanTrue,
            );
            let _ = VTSessionSetProperty(
                new_session,
                kVTCompressionPropertyKey_AllowFrameReordering,
                kCFBooleanFalse,
            );

            // 2. Prefer High AutoLevel (CABAC + 8x8 transform for ~30% sharper UI text at same bitrate);
            //    fall back cleanly to Main -> Constrained Baseline -> Baseline if unsupported.
            let profiles = [
                kVTProfileLevel_H264_High_AutoLevel,
                kVTProfileLevel_H264_Main_AutoLevel,
                kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel,
                kVTProfileLevel_H264_Baseline_AutoLevel,
            ];
            for prof in profiles {
                if VTSessionSetProperty(new_session, kVTCompressionPropertyKey_ProfileLevel, prof)
                    == 0
                {
                    break;
                }
            }

            // 3. Long GOP keyframe interval (480 frames), peak rate limit & target bitrate
            self.applied_bitrate_bps = 0;
            self.apply_dynamic_rate_properties(new_session, width, height);
            let _ = VTCompressionSessionPrepareToEncodeFrames(new_session);
            // Query once per negotiated session, never infer acceleration
            // from the user's codec selection or from the machine model.
            self.encoder_name = "VideoToolbox".into();
            let mut value = ptr::null();
            if VTSessionCopyProperty(
                new_session,
                kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                ptr::null(),
                &mut value,
            ) == 0 && !value.is_null()
            {
                self.encoder_name.push_str(if CFBooleanGetValue(value) != 0 {
                    " (hardware)"
                } else {
                    " (software)"
                });
                CFRelease(value);
            }
            value = ptr::null();
            if VTSessionCopyProperty(
                new_session,
                kVTCompressionPropertyKey_EncoderID,
                ptr::null(),
                &mut value,
            ) == 0 && !value.is_null()
            {
                const UTF8: u32 = 0x0800_0100;
                let mut buf = [0u8; 256];
                if CFStringGetCString(value, buf.as_mut_ptr(), buf.len() as isize, UTF8) != 0
                    && let Ok(id) = std::ffi::CStr::from_bytes_until_nul(&buf)
                {
                    self.encoder_name.push_str(": ");
                    self.encoder_name.push_str(&id.to_string_lossy());
                }
                CFRelease(value);
            }
        }

        self.session = new_session;
        self.width = width;
        self.height = height;
        self.input_pixel_format = pixel_format;
        self.force_next_idr.store(true, Ordering::Release);
        Ok(())
    }

    fn encode_cv_pixel_buffer(&mut self, pixel_buf: CVPixelBufferRef) -> Result<(bool, Vec<u8>)> {
        *self.output_slot.lock() = None;

        let force_idr = self.force_next_idr.swap(false, Ordering::AcqRel);
        let frame_props = if force_idr {
            unsafe {
                let keys = [kVTEncodeFrameOptionKey_ForceKeyFrame];
                let vals = [kCFBooleanTrue];
                CFDictionaryCreate(
                    ptr::null(),
                    keys.as_ptr(),
                    vals.as_ptr(),
                    1,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                )
            }
        } else {
            ptr::null()
        };

        let pts = CMTime::make(self.frame_index, 60);
        self.frame_index = self.frame_index.wrapping_add(1);

        let enc_status = unsafe {
            VTCompressionSessionEncodeFrame(
                self.session,
                pixel_buf,
                pts,
                CMTime::INVALID,
                frame_props,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        let complete_status =
            unsafe { VTCompressionSessionCompleteFrames(self.session, CMTime::INVALID) };

        unsafe {
            if !frame_props.is_null() {
                CFRelease(frame_props);
            }
        }

        if enc_status != 0 {
            self.force_next_idr.store(true, Ordering::Release);
            return Err(anyhow!(
                "VTCompressionSessionEncodeFrame failed with OSStatus {enc_status}"
            ));
        }
        if complete_status != 0 {
            self.force_next_idr.store(true, Ordering::Release);
            return Err(anyhow!(
                "VTCompressionSessionCompleteFrames failed with OSStatus {complete_status}"
            ));
        }

        self.output_slot
            .lock()
            .take()
            .ok_or_else(|| anyhow!("VideoToolbox did not invoke output callback"))?
    }
}

impl Drop for VideoToolboxH264Encoder {
    fn drop(&mut self) {
        self.teardown_session();
    }
}

unsafe fn set_cf_int32_property(session: VTCompressionSessionRef, key: CFStringRef, val: i32) {
    let num = unsafe {
        CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&val as *const i32) as *const c_void,
        )
    };
    if !num.is_null() {
        unsafe {
            let _ = VTSessionSetProperty(session, key, num);
            CFRelease(num);
        }
    }
}

unsafe fn set_cf_data_rate_limits(
    session: VTCompressionSessionRef,
    max_bytes: i64,
    window_secs: f64,
) {
    unsafe {
        let bytes_num = CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT64_TYPE,
            (&max_bytes as *const i64) as *const c_void,
        );
        let secs_num = CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_FLOAT64_TYPE,
            (&window_secs as *const f64) as *const c_void,
        );
        if !bytes_num.is_null() && !secs_num.is_null() {
            let vals = [bytes_num, secs_num];
            let arr = CFArrayCreate(ptr::null(), vals.as_ptr(), 2, &kCFTypeArrayCallBacks);
            if !arr.is_null() {
                let _ = VTSessionSetProperty(
                    session,
                    kVTCompressionPropertyKey_DataRateLimits,
                    arr,
                );
                CFRelease(arr);
            }
        }
        if !bytes_num.is_null() {
            CFRelease(bytes_num);
        }
        if !secs_num.is_null() {
            CFRelease(secs_num);
        }
    }
}

unsafe extern "C" fn vt_compression_output_callback(
    output_callback_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    sample_buffer: CMSampleBufferRef,
) {
    if output_callback_ref_con.is_null() {
        return;
    }
    let slot = unsafe { &*(output_callback_ref_con as *const EncodedSlot) };
    let result = if status != 0 {
        Err(anyhow!(
            "VideoToolbox encode callback failed (OSStatus {status})"
        ))
    } else if sample_buffer.is_null() {
        Err(anyhow!("VideoToolbox dropped frame (null CMSampleBuffer)"))
    } else {
        unsafe { extract_annex_b_from_sample_buffer(sample_buffer) }
    };
    *slot.lock() = Some(result);
}

unsafe fn is_sample_buffer_keyframe(sample_buffer: CMSampleBufferRef) -> bool {
    let attachments = unsafe { CMSampleBufferGetSampleAttachmentsArray(sample_buffer, 0) };
    if attachments.is_null() || unsafe { CFArrayGetCount(attachments) } <= 0 {
        return true;
    }
    let dict = unsafe { CFArrayGetValueAtIndex(attachments, 0) } as CFDictionaryRef;
    if dict.is_null() {
        return true;
    }
    let mut val: *const c_void = ptr::null();
    let present =
        unsafe { CFDictionaryGetValueIfPresent(dict, kCMSampleAttachmentKey_NotSync, &mut val) };
    if present == 0 || val.is_null() {
        return true;
    }
    unsafe { CFBooleanGetValue(val as CFBooleanRef) == 0 }
}

unsafe fn extract_annex_b_from_sample_buffer(
    sample_buffer: CMSampleBufferRef,
) -> Result<(bool, Vec<u8>)> {
    let is_keyframe = unsafe { is_sample_buffer_keyframe(sample_buffer) };
    let format_desc = unsafe { CMSampleBufferGetFormatDescription(sample_buffer) };
    if format_desc.is_null() {
        return Err(anyhow!("CMSampleBuffer missing CMFormatDescription"));
    }

    let mut param_set_count: usize = 0;
    let mut nal_header_len_i32: i32 = 4;
    let hdr_status = unsafe {
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            format_desc,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut param_set_count,
            &mut nal_header_len_i32,
        )
    };

    let mut annex_b = Vec::with_capacity(16 * 1024);

    // Prepend in-band SPS & PPS Annex-B NAL units on every IDR keyframe so WebCodecs VideoDecoder
    // can configure and decode immediately without out-of-band `avcC` description metadata.
    if is_keyframe && hdr_status == 0 {
        for idx in 0..param_set_count {
            let mut ptr_out: *const u8 = ptr::null();
            let mut size_out: usize = 0;
            let st = unsafe {
                CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    format_desc,
                    idx,
                    &mut ptr_out,
                    &mut size_out,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if st == 0 && !ptr_out.is_null() && size_out > 0 {
                annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                let slice = unsafe { std::slice::from_raw_parts(ptr_out, size_out) };
                if (slice[0] & 0x1F) == 7
                    && let Some(patched_sps) = patch_sps_zero_reorder_latency(slice)
                {
                    annex_b.extend_from_slice(&patched_sps);
                } else {
                    annex_b.extend_from_slice(slice);
                }
            }
        }
    }

    let block_buf = unsafe { CMSampleBufferGetDataBuffer(sample_buffer) };
    if block_buf.is_null() {
        return Err(anyhow!("CMSampleBuffer missing CMBlockBuffer payload"));
    }
    let total_len = unsafe { CMBlockBufferGetDataLength(block_buf) };
    if total_len == 0 {
        return Err(anyhow!("empty CMBlockBuffer from VideoToolbox"));
    }

    let mut raw_avcc = vec![0u8; total_len];
    let copy_status = unsafe {
        CMBlockBufferCopyDataBytes(
            block_buf,
            0,
            total_len,
            raw_avcc.as_mut_ptr() as *mut c_void,
        )
    };
    if copy_status != 0 {
        return Err(anyhow!(
            "CMBlockBufferCopyDataBytes failed with OSStatus {copy_status}"
        ));
    }

    let nal_hdr_len = usize::try_from(nal_header_len_i32).unwrap_or(4);
    if !matches!(nal_hdr_len, 1 | 2 | 4) {
        return Err(anyhow!("unsupported AVCC NAL header length {nal_hdr_len}"));
    }

    let mut offset = 0usize;
    while offset + nal_hdr_len <= total_len {
        let nal_len = match nal_hdr_len {
            4 => u32::from_be_bytes(raw_avcc[offset..offset + 4].try_into().unwrap()) as usize,
            2 => u16::from_be_bytes(raw_avcc[offset..offset + 2].try_into().unwrap()) as usize,
            1 => usize::from(raw_avcc[offset]),
            _ => unreachable!(),
        };
        offset += nal_hdr_len;
        if nal_len > total_len.saturating_sub(offset) {
            return Err(anyhow!("corrupt AVCC NAL unit length {nal_len}"));
        }
        if nal_len > 0 {
            annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            let nal_slice = &raw_avcc[offset..offset + nal_len];
            if (nal_slice[0] & 0x1F) == 7
                && let Some(patched_sps) = patch_sps_zero_reorder_latency(nal_slice)
            {
                annex_b.extend_from_slice(&patched_sps);
            } else {
                annex_b.extend_from_slice(nal_slice);
            }
        }
        offset += nal_len;
    }

    if annex_b.is_empty() {
        return Err(anyhow!("VideoToolbox produced zero Annex-B NAL units"));
    }
    Ok((is_keyframe, annex_b))
}

impl HardwareVideoEncoder for VideoToolboxH264Encoder {
    fn name(&self) -> &str {
        &self.encoder_name
    }

    fn codec(&self) -> LiveMediaCodec {
        LiveMediaCodec::H264AnnexB
    }

    fn force_keyframe(&self) {
        self.force_next_idr.store(true, Ordering::Release);
    }

    fn set_max_bitrate_bps(&mut self, max_bps: Option<u32>) {
        if self.max_bitrate_cap_bps != max_bps {
            self.max_bitrate_cap_bps = max_bps;
            if !self.session.is_null() && self.width > 0 && self.height > 0 {
                let s = self.session;
                let w = self.width;
                let h = self.height;
                self.apply_dynamic_rate_properties(s, w, h);
            }
        }
    }

    fn encode_live_frame(&mut self, frame: &LiveFrame) -> Result<(bool, Vec<u8>)> {
        match frame {
            LiveFrame::MacNv12(gpu) => {
                let (w, h) = gpu.size;
                if w < 64 || h < 64 || ((w | h) & 1) != 0 {
                    return Err(anyhow!(
                        "SCStream NV12 frame requires even dimensions >= 64x64, got {w}x{h}"
                    ));
                }
                self.ensure_session(w, h, K_CV_PIXEL_FORMAT_NV12_VIDEO_RANGE)?;
                self.encode_cv_pixel_buffer(gpu.as_raw_pixel_buffer())
            }
            LiveFrame::Rgba(rgba) => self.encode_rgba_frame(rgba),
        }
    }

    fn encode_rgba_frame(&mut self, rgba: &RgbaImage) -> Result<(bool, Vec<u8>)> {
        // H.264 4:2:0 requires even dimensions >= 64x64.
        let target_w = (rgba.width() & !1).max(64);
        let target_h = (rgba.height() & !1).max(64);
        let normalized_cow;
        let src_img = if rgba.width() != target_w || rgba.height() != target_h {
            normalized_cow = image::imageops::resize(
                rgba,
                target_w,
                target_h,
                image::imageops::FilterType::Nearest,
            );
            &normalized_cow
        } else {
            rgba
        };

        self.ensure_session(target_w, target_h, K_CV_PIXEL_FORMAT_TYPE_32_BGRA)?;

        let mut pixel_buf: CVPixelBufferRef = ptr::null_mut();
        let pool_ok = unsafe {
            let pool = VTCompressionSessionGetPixelBufferPool(self.session);
            if !pool.is_null()
                && CVPixelBufferPoolCreatePixelBuffer(ptr::null(), pool, &mut pixel_buf) == 0
                && !pixel_buf.is_null()
            {
                if CVPixelBufferGetPixelFormatType(pixel_buf) == K_CV_PIXEL_FORMAT_TYPE_32_BGRA {
                    true
                } else {
                    CFRelease(pixel_buf as CFTypeRef);
                    pixel_buf = ptr::null_mut();
                    false
                }
            } else {
                pixel_buf = ptr::null_mut();
                false
            }
        };
        let cv_status = if pool_ok {
            0
        } else {
            unsafe {
                CVPixelBufferCreate(
                    ptr::null(),
                    target_w as usize,
                    target_h as usize,
                    K_CV_PIXEL_FORMAT_TYPE_32_BGRA,
                    ptr::null(),
                    &mut pixel_buf,
                )
            }
        };
        if cv_status != 0 || pixel_buf.is_null() {
            return Err(anyhow!(
                "CVPixelBufferCreate failed with CVReturn {cv_status}"
            ));
        }

        // Convert RGBA8 -> BGRA8 directly into the locked IOSurface-backed CVPixelBuffer row stride
        let lock_status = unsafe { CVPixelBufferLockBaseAddress(pixel_buf, 0) };
        if lock_status != 0 {
            unsafe { CFRelease(pixel_buf as CFTypeRef) };
            return Err(anyhow!(
                "CVPixelBufferLockBaseAddress failed with CVReturn {lock_status}"
            ));
        }

        unsafe {
            let dst_base = CVPixelBufferGetBaseAddress(pixel_buf);
            let dst_stride = CVPixelBufferGetBytesPerRow(pixel_buf);
            let src_raw = src_img.as_raw();
            let row_bytes = (target_w as usize) * 4;

            if dst_base.is_null() || dst_stride < row_bytes {
                let _ = CVPixelBufferUnlockBaseAddress(pixel_buf, 0);
                CFRelease(pixel_buf as CFTypeRef);
                return Err(anyhow!("invalid CVPixelBuffer base address or row stride"));
            }

            let h_usize = target_h as usize;
            let dst_total = (h_usize - 1) * dst_stride + row_bytes;
            let dst_all = std::slice::from_raw_parts_mut(dst_base, dst_total);
            let swizzle_row = |src_row: &[u8], dst_row: &mut [u8]| {
                for (src_px, dst_px) in src_row
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst_row[..row_bytes].as_chunks_mut::<4>().0)
                {
                    let px = u32::from_le_bytes(*src_px);
                    let bgra = (px & 0xFF00_FF00)
                        | ((px & 0x00FF_0000) >> 16)
                        | ((px & 0x0000_00FF) << 16);
                    *dst_px = bgra.to_le_bytes();
                }
            };
            if h_usize * row_bytes >= 1280 * 720 * 4 {
                use rayon::prelude::*;
                src_raw[..h_usize * row_bytes]
                    .par_chunks(row_bytes * 64)
                    .zip(dst_all.par_chunks_mut(dst_stride * 64))
                    .for_each(|(src_band, dst_band)| {
                        for (s_row, d_row) in src_band
                            .chunks_exact(row_bytes)
                            .zip(dst_band.chunks_mut(dst_stride))
                        {
                            swizzle_row(s_row, d_row);
                        }
                    });
            } else {
                for (s_row, d_row) in src_raw[..h_usize * row_bytes]
                    .chunks_exact(row_bytes)
                    .zip(dst_all.chunks_mut(dst_stride))
                {
                    swizzle_row(s_row, d_row);
                }
            }
            let _ = CVPixelBufferUnlockBaseAddress(pixel_buf, 0);
        }

        let res = self.encode_cv_pixel_buffer(pixel_buf);
        unsafe {
            CFRelease(pixel_buf as CFTypeRef);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h264::inspect_sps_vui_reorder_restriction;
    use crate::mac_sck::MacNv12Frame;
    use crate::{extract_annex_b_nal_by_type, parse_h264_annex_b_nal_types};
    use std::sync::Arc;

    #[test]
    fn zero_copy_nv12_iosurface_cvpixelbuffer_encodes_cabac_high_profile_and_zero_reorder_sps() {
        let mut enc = VideoToolboxH264Encoder::new().unwrap();
        let raw0 = crate::mac_sck::tests::create_test_nv12_iosurface_pixel_buffer(1280, 720, 40);
        let raw1 = crate::mac_sck::tests::create_test_nv12_iosurface_pixel_buffer(1280, 720, 120);
        let f0 = LiveFrame::MacNv12(Arc::new(
            unsafe { MacNv12Frame::from_retained_raw(raw0, (1280, 720), 1) }.unwrap(),
        ));
        let f1 = LiveFrame::MacNv12(Arc::new(
            unsafe { MacNv12Frame::from_retained_raw(raw1, (1280, 720), 2) }.unwrap(),
        ));
        unsafe {
            CFRelease(raw0 as CFTypeRef);
            CFRelease(raw1 as CFTypeRef);
        }

        // Frame 0: zero-copy NV12 IOSurface -> IDR with SPS(7), PPS(8), IDR(5)
        let (kf0, annex0) = enc.encode_live_frame(&f0).unwrap();
        assert!(kf0);
        let nals0 = parse_h264_annex_b_nal_types(&annex0);
        assert!(nals0.contains(&7) && nals0.contains(&8) && nals0.contains(&5));
        let sps0 = extract_annex_b_nal_by_type(&annex0, 7).unwrap();
        // Verify High profile (100) or Main/Baseline + zero-reorder VUI (`max_num_reorder_frames == 0`)
        assert!(matches!(sps0[1], 100 | 77 | 66));
        let (max_refs, vui) = inspect_sps_vui_reorder_restriction(&sps0).unwrap();
        assert_eq!(vui, Some((0, max_refs.max(1))));

        // Frame 1: delta P-frame (zero B-frame reordering)
        let (kf1, annex1) = enc.encode_live_frame(&f1).unwrap();
        assert!(!kf1);
        assert!(parse_h264_annex_b_nal_types(&annex1).contains(&1));

        // Explicit PLI `force_keyframe()` emits immediate IDR without recreating session
        enc.force_keyframe();
        let (kf2, annex2) = enc.encode_live_frame(&f1).unwrap();
        assert!(kf2);
        let nals2 = parse_h264_annex_b_nal_types(&annex2);
        assert!(nals2.contains(&7) && nals2.contains(&8) && nals2.contains(&5));
    }
}

// H.264 SPS VUI zero-reorder bitstream patcher lives in cross-platform `crate::h264`
// and is re-exported above via `pub use crate::h264::patch_sps_zero_reorder_latency;`.
