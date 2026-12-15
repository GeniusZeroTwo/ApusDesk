//! Native macOS `VideoToolbox` zero-B-frame low-latency H.264 hardware video encoder
//! emitting Annex-B (`00 00 00 01`) bitstreams with in-band SPS/PPS on IDR keyframes for WebCodecs.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, anyhow};
use image::RgbaImage;
use parking_lot::Mutex;
use zerotwo_proto::LiveMediaCodec;

use crate::HardwareVideoEncoder;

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
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFRelease(cf: CFTypeRef);
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: isize,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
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
    frame_index: i64,
    max_bitrate_cap_bps: Option<u32>,
    applied_bitrate_bps: u32,
    force_next_idr: AtomicBool,
    /// Heap-pinned callback slot outliving `session` (invalidated before drop).
    output_slot: Box<EncodedSlot>,
}

// SAFETY: `VTCompressionSessionRef` is exclusively accessed through `&mut self` (with `force_next_idr`
// using lock-free `AtomicBool`), and `VTCompressionSessionCompleteFrames` synchronizes every frame
// callback before `encode_rgba_frame` returns.
unsafe impl Send for VideoToolboxH264Encoder {}
unsafe impl Sync for VideoToolboxH264Encoder {}

impl VideoToolboxH264Encoder {
    pub fn new() -> Result<Self> {
        Ok(Self {
            session: ptr::null_mut(),
            encoder_name: "VideoToolbox".into(),
            width: 0,
            height: 0,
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

    fn apply_dynamic_rate_properties(&mut self, session: VTCompressionSessionRef, width: u32, height: u32) {
        if session.is_null() {
            return;
        }
        let target_bps = self.desired_bitrate_bps(width, height);
        if self.applied_bitrate_bps == target_bps {
            return;
        }
        let (kf_frames, kf_secs) = if self.max_bitrate_cap_bps.is_some() {
            (150, 5)
        } else {
            (60, 2)
        };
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
                kVTCompressionPropertyKey_AverageBitRate,
                target_bps as i32,
            );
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

    fn ensure_session(&mut self, width: u32, height: u32) -> Result<()> {
        if !self.session.is_null() && self.width == width && self.height == height {
            return Ok(());
        }
        self.teardown_session();

        let mut new_session: VTCompressionSessionRef = ptr::null_mut();
        let ref_con = (&*self.output_slot as *const EncodedSlot) as *mut c_void;

        // Configure `source_image_buffer_attributes` with 32BGRA so VideoToolbox's internal
        // IOSurface-backed `CVPixelBufferPool` allocates reusable DMA-ready BGRA buffers directly.
        let fmt_val = K_CV_PIXEL_FORMAT_TYPE_32_BGRA as i32;
        let src_attrs = unsafe {
            let fmt_num = CFNumberCreate(
                ptr::null(),
                K_CF_NUMBER_SINT32_TYPE,
                (&fmt_val as *const i32) as *const c_void,
            );
            if fmt_num.is_null() {
                ptr::null()
            } else {
                let keys = [kCVPixelBufferPixelFormatTypeKey];
                let vals = [fmt_num];
                let dict = CFDictionaryCreate(
                    ptr::null(),
                    keys.as_ptr(),
                    vals.as_ptr(),
                    1,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                CFRelease(fmt_num);
                dict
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

            // 2. Constrained Baseline / Baseline AutoLevel for universal WebCodecs hardware decoding
            let prof_status = VTSessionSetProperty(
                new_session,
                kVTCompressionPropertyKey_ProfileLevel,
                kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel,
            );
            if prof_status != 0 {
                let _ = VTSessionSetProperty(
                    new_session,
                    kVTCompressionPropertyKey_ProfileLevel,
                    kVTProfileLevel_H264_Baseline_AutoLevel,
                );
            }

            // 3. Periodic IDR keyframe interval & target bitrate (dynamically adapts to virtual relay RTT)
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
        self.force_next_idr.store(true, Ordering::Release);
        Ok(())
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
            annex_b.extend_from_slice(&raw_avcc[offset..offset + nal_len]);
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

        self.ensure_session(target_w, target_h)?;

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

            for y in 0..(target_h as usize) {
                let src_row = &src_raw[y * row_bytes..(y + 1) * row_bytes];
                let dst_row =
                    std::slice::from_raw_parts_mut(dst_base.add(y * dst_stride), row_bytes);
                for (src_px, dst_px) in src_row
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst_row.as_chunks_mut::<4>().0)
                {
                    let px = u32::from_le_bytes(*src_px);
                    let bgra = (px & 0xFF00_FF00)
                        | ((px & 0x00FF_0000) >> 16)
                        | ((px & 0x0000_00FF) << 16);
                    *dst_px = bgra.to_le_bytes();
                }
            }
            let _ = CVPixelBufferUnlockBaseAddress(pixel_buf, 0);
        }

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
            CFRelease(pixel_buf as CFTypeRef);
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

// ---------------------------------------------------------------------------
// ISO/IEC 14496-10 H.264 SPS VUI Zero-Reorder Patcher (`max_num_reorder_frames = 0`)
// ---------------------------------------------------------------------------
//
// Apple `VideoToolbox` emits H.264 SPS NAL units with `pic_order_cnt_type = 0` and
// `vui_parameters_present_flag = 0` even when `AllowFrameReordering = false`. Without an
// explicit VUI `bitstream_restriction_flag = 1` + `max_num_reorder_frames = 0`, WebKit /
// `VTDecompressionSession` inside `WebCodecs VideoDecoder` buffers 7–8 frames in its DPB
// before releasing Frame 0. Injecting `max_num_reorder_frames = 0` achieves true 0-frame
// decoder output latency on every IDR and delta P-frame.

struct RbspBitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> RbspBitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u32> {
        if self.bit_pos >= self.bytes.len() * 8 {
            return None;
        }
        let b = (u32::from(self.bytes[self.bit_pos >> 3]) >> (7 - (self.bit_pos & 7))) & 1;
        self.bit_pos += 1;
        Some(b)
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut leading_zeros = 0usize;
        while self.read_bit()? == 0 {
            leading_zeros += 1;
            if leading_zeros > 30 {
                return None;
            }
        }
        if leading_zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(leading_zeros)?;
        Some(((1u32 << leading_zeros) - 1) + suffix)
    }

    fn read_se(&mut self) -> Option<i32> {
        let code = self.read_ue()?;
        let mag = ((code + 1) >> 1) as i32;
        Some(if (code & 1) != 0 { mag } else { -mag })
    }
}

struct RbspBitWriter {
    bits: Vec<u8>,
}

impl RbspBitWriter {
    fn with_capacity(cap_bits: usize) -> Self {
        Self {
            bits: Vec::with_capacity(cap_bits),
        }
    }

    fn copy_prefix_from(&mut self, rbsp: &[u8], bit_count: usize) {
        for idx in 0..bit_count {
            let b = (rbsp[idx >> 3] >> (7 - (idx & 7))) & 1;
            self.bits.push(b);
        }
    }

    fn write_bit(&mut self, bit: u8) {
        self.bits.push(bit & 1);
    }

    fn write_bits(&mut self, val: u32, count: usize) {
        for shift in (0..count).rev() {
            self.write_bit(((val >> shift) & 1) as u8);
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code = u64::from(val) + 1;
        let bit_len = (64 - code.leading_zeros()) as usize;
        for _ in 0..bit_len.saturating_sub(1) {
            self.write_bit(0);
        }
        self.write_bits(code as u32, bit_len);
    }

    fn into_rbsp_bytes(mut self) -> Vec<u8> {
        // rbsp_trailing_bits(): rbsp_stop_one_bit (1) + zero alignment bits
        self.write_bit(1);
        while !self.bits.len().is_multiple_of(8) {
            self.write_bit(0);
        }
        let mut out = Vec::with_capacity(self.bits.len() / 8);
        for chunk in self.bits.as_chunks::<8>().0 {
            let mut byte = 0u8;
            for &b in chunk {
                byte = (byte << 1) | b;
            }
            out.push(byte);
        }
        out
    }
}

fn unescape_ebsp_to_rbsp(ebsp: &[u8]) -> Vec<u8> {
    let mut rbsp = Vec::with_capacity(ebsp.len());
    let mut zero_run = 0usize;
    for &b in ebsp {
        if zero_run >= 2 && b == 0x03 {
            zero_run = 0;
            continue;
        }
        rbsp.push(b);
        zero_run = if b == 0 { zero_run + 1 } else { 0 };
    }
    rbsp
}

fn escape_rbsp_to_ebsp(rbsp: &[u8]) -> Vec<u8> {
    let mut ebsp = Vec::with_capacity(rbsp.len() + 4);
    let mut zero_run = 0usize;
    for &b in rbsp {
        if zero_run >= 2 && b <= 0x03 {
            ebsp.push(0x03);
            zero_run = 0;
        }
        ebsp.push(b);
        zero_run = if b == 0 { zero_run + 1 } else { 0 };
    }
    ebsp
}

fn skip_scaling_list(r: &mut RbspBitReader<'_>, size: usize) -> Option<()> {
    let mut last_scale = 8i32;
    let mut next_scale = 8i32;
    for _ in 0..size {
        if next_scale != 0 {
            let delta = r.read_se()?;
            next_scale = (last_scale + delta + 256) % 256;
        }
        last_scale = if next_scale == 0 {
            last_scale
        } else {
            next_scale
        };
    }
    Some(())
}

fn skip_hrd_parameters(r: &mut RbspBitReader<'_>) -> Option<()> {
    let cpb_cnt_minus1 = r.read_ue()?;
    let _ = r.read_bits(8)?; // bit_rate_scale (4) + cpb_size_scale (4)
    for _ in 0..=cpb_cnt_minus1 {
        let _ = r.read_ue()?; // bit_rate_value_minus1
        let _ = r.read_ue()?; // cpb_size_value_minus1
        let _ = r.read_bit()?; // cbr_flag
    }
    let _ = r.read_bits(20)?; // initial_cpb_removal_delay_length_minus1..time_offset_length
    Some(())
}

/// Patch an H.264 SPS NAL unit (excluding Annex-B start code) so VUI `bitstream_restriction_flag`
/// explicitly sets `max_num_reorder_frames = 0` for zero-buffering `WebCodecs VideoDecoder` output.
pub fn patch_sps_zero_reorder_latency(sps_nal: &[u8]) -> Option<Vec<u8>> {
    if sps_nal.len() < 4 || (sps_nal[0] & 0x1F) != 7 {
        return None;
    }
    let nal_header = sps_nal[0];
    let rbsp = unescape_ebsp_to_rbsp(&sps_nal[1..]);
    let mut r = RbspBitReader::new(&rbsp);

    let profile_idc = r.read_bits(8)?;
    let _constraints = r.read_bits(8)?;
    let _level_idc = r.read_bits(8)?;
    let _sps_id = r.read_ue()?;

    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        let chroma_format_idc = r.read_ue()?;
        if chroma_format_idc == 3 {
            let _ = r.read_bit()?;
        }
        let _ = r.read_ue()?; // bit_depth_luma_minus8
        let _ = r.read_ue()?; // bit_depth_chroma_minus8
        let _ = r.read_bit()?; // qpprime_y_zero_transform_bypass_flag
        if r.read_bit()? == 1 {
            let list_count = if chroma_format_idc != 3 { 8 } else { 12 };
            for idx in 0..list_count {
                if r.read_bit()? == 1 {
                    skip_scaling_list(&mut r, if idx < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = r.read_ue()?;
    let poc_type = r.read_ue()?;
    if poc_type == 0 {
        let _ = r.read_ue()?;
    } else if poc_type == 1 {
        let _ = r.read_bit()?;
        let _ = r.read_se()?;
        let _ = r.read_se()?;
        let cycle_len = r.read_ue()?;
        for _ in 0..cycle_len {
            let _ = r.read_se()?;
        }
    } else if poc_type != 2 {
        return None;
    }

    let max_num_ref_frames = r.read_ue()?;
    let _gaps_allowed = r.read_bit()?;
    let _pic_width_mbs = r.read_ue()?;
    let _pic_height_map_units = r.read_ue()?;
    let frame_mbs_only = r.read_bit()?;
    if frame_mbs_only == 0 {
        let _ = r.read_bit()?;
    }
    let _direct_8x8 = r.read_bit()?;
    if r.read_bit()? == 1 {
        for _ in 0..4 {
            let _ = r.read_ue()?;
        }
    }

    let vui_flag_pos = r.bit_pos;
    let vui_present = r.read_bit()?;
    let mut w = RbspBitWriter::with_capacity(rbsp.len() * 8 + 64);

    if vui_present == 0 {
        w.copy_prefix_from(&rbsp, vui_flag_pos);
        w.write_bit(1); // vui_parameters_present_flag = 1
        for _ in 0..8 {
            // aspect_ratio, overscan, video_signal_type, chroma_loc,
            // timing_info, nal_hrd, vcl_hrd, pic_struct_present_flag = 0
            w.write_bit(0);
        }
    } else {
        // Preserve existing VUI fields (color space, aspect ratio, timing, HRD) up to bitstream_restriction_flag
        if r.read_bit()? == 1 && r.read_bits(8)? == 255 {
            let _ = r.read_bits(32)?;
        }
        if r.read_bit()? == 1 {
            let _ = r.read_bit()?;
        }
        if r.read_bit()? == 1 {
            // video_format (3 bits) + video_full_range_flag (1 bit)
            let _ = r.read_bits(4)?;
            if r.read_bit()? == 1 {
                let _ = r.read_bits(24)?;
            }
        }
        if r.read_bit()? == 1 {
            let _ = r.read_ue()?;
            let _ = r.read_ue()?;
        }
        if r.read_bit()? == 1 {
            let _ = r.read_bits(32)?;
            let _ = r.read_bits(32)?;
            let _ = r.read_bit()?;
        }
        let nal_hrd = r.read_bit()?;
        if nal_hrd == 1 {
            skip_hrd_parameters(&mut r)?;
        }
        let vcl_hrd = r.read_bit()?;
        if vcl_hrd == 1 {
            skip_hrd_parameters(&mut r)?;
        }
        if nal_hrd == 1 || vcl_hrd == 1 {
            let _ = r.read_bit()?;
        }
        let _pic_struct = r.read_bit()?;
        let restriction_flag_pos = r.bit_pos;
        w.copy_prefix_from(&rbsp, restriction_flag_pos);
    }

    w.write_bit(1); // bitstream_restriction_flag = 1
    w.write_bit(1); // motion_vectors_over_pic_boundaries_flag = 1
    w.write_ue(0); // max_bytes_per_pic_denom
    w.write_ue(0); // max_bits_per_mb_denom
    w.write_ue(16); // log2_max_mv_length_horizontal
    w.write_ue(16); // log2_max_mv_length_vertical
    w.write_ue(0); // max_num_reorder_frames = 0 (strictly zero decoder frame buffering!)
    w.write_ue(max_num_ref_frames.max(1)); // max_dec_frame_buffering

    let patched_rbsp = w.into_rbsp_bytes();
    let escaped = escape_rbsp_to_ebsp(&patched_rbsp);
    let mut out = Vec::with_capacity(1 + escaped.len());
    out.push(nal_header);
    out.extend_from_slice(&escaped);
    Some(out)
}
