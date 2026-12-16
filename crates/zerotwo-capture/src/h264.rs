//! Cross-platform H.264 Annex-B / SPS VUI zero-reorder bitstream utilities and
//! fast sparse-stride CPU frame equality pre-checks shared by macOS, Windows, and CPU paths.

use image::RgbaImage;

/// Desktop presets cap the encoder's average rate; the transport can always
/// request less. At 4K the caps are 14/28/56 Mbps, not fixed network targets.
pub fn desktop_bitrate_ceiling(width: u32, height: u32, quality: u8) -> u32 {
    let (per_pixel, min, max) = match quality {
        90.. => (16, 5_000_000, 56_000_000),
        75.. => (10, 3_500_000, 28_000_000),
        _ => (5, 1_500_000, 14_000_000),
    };
    let pixels = u64::from(width) * u64::from(height);
    pixels.saturating_mul(per_pixel).clamp(min, max) as u32
}

#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn encoder_bitrate(width: u32, height: u32, target: Option<u32>) -> u32 {
    target
        .unwrap_or_else(|| desktop_bitrate_ceiling(width, height, 82))
        .clamp(450_000, desktop_bitrate_ceiling(width, height, 92))
}

// ---------------------------------------------------------------------------
// ISO/IEC 14496-10 H.264 SPS VUI Zero-Reorder Patcher
// (`max_num_reorder_frames = 0`, `max_dec_frame_buffering = max_num_ref_frames.max(1)`)
// ---------------------------------------------------------------------------
//
// Hardware H.264 encoders across macOS (`VideoToolbox`) and Windows Media Foundation
// (`NVENC`, Intel `QSV`, AMD `AMF`) frequently emit SPS NAL units with
// `pic_order_cnt_type = 0` and either `vui_parameters_present_flag = 0` or VUI
// lacking `bitstream_restriction_flag = 1`, even when B-frames are disabled.
// Without an explicit VUI `bitstream_restriction_flag = 1` + `max_num_reorder_frames = 0`,
// hardware decoders behind `WebCodecs VideoDecoder` (macOS `VTDecompressionSession`,
// Windows Chromium D3D11VA / `msmpeg2vdec`) hold 4–16 decoded frames in their DPB reorder
// queue before emitting Frame 0. Rewriting every out-of-band and in-band SPS NAL achieves
// deterministic 0-frame decoder reorder latency across platforms.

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

/// Advance an SPS `RbspBitReader` up to `vui_parameters_present_flag`, returning
/// `(max_num_ref_frames, vui_flag_bit_pos)`.
fn parse_sps_prefix_to_vui(r: &mut RbspBitReader<'_>) -> Option<(u32, usize)> {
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
                    skip_scaling_list(r, if idx < 6 { 16 } else { 64 })?;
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

    Some((max_num_ref_frames, r.bit_pos))
}

/// Advance a VUI `RbspBitReader` (positioned right after `vui_parameters_present_flag == 1`)
/// up to `bitstream_restriction_flag`, returning its bit position.
fn skip_vui_to_bitstream_restriction(r: &mut RbspBitReader<'_>) -> Option<usize> {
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
        skip_hrd_parameters(r)?;
    }
    let vcl_hrd = r.read_bit()?;
    if vcl_hrd == 1 {
        skip_hrd_parameters(r)?;
    }
    if nal_hrd == 1 || vcl_hrd == 1 {
        let _ = r.read_bit()?;
    }
    let _pic_struct = r.read_bit()?;
    Some(r.bit_pos)
}

/// Patch an H.264 SPS NAL unit (excluding Annex-B start code) so VUI `bitstream_restriction_flag`
/// explicitly sets `max_num_reorder_frames = 0` and `max_dec_frame_buffering = max_num_ref_frames.max(1)`
/// (i.e. `1` for 1-ref low-latency streams) for zero-buffering `WebCodecs VideoDecoder` output.
pub fn patch_sps_zero_reorder_latency(sps_nal: &[u8]) -> Option<Vec<u8>> {
    // Strip any Annex-B trailing_zero_8bits before parsing.
    let trimmed_end = sps_nal
        .iter()
        .rposition(|&b| b != 0)
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let sps_nal = &sps_nal[..trimmed_end];
    if sps_nal.len() < 4 || (sps_nal[0] & 0x1F) != 7 {
        return None;
    }
    let nal_header = sps_nal[0];
    let rbsp = unescape_ebsp_to_rbsp(&sps_nal[1..]);
    let mut r = RbspBitReader::new(&rbsp);

    let (max_num_ref_frames, vui_flag_pos) = parse_sps_prefix_to_vui(&mut r)?;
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
        let restriction_flag_pos = skip_vui_to_bitstream_restriction(&mut r)?;
        w.copy_prefix_from(&rbsp, restriction_flag_pos);
    }

    w.write_bit(1); // bitstream_restriction_flag = 1
    w.write_bit(1); // motion_vectors_over_pic_boundaries_flag = 1
    w.write_ue(0); // max_bytes_per_pic_denom
    w.write_ue(0); // max_bits_per_mb_denom
    w.write_ue(16); // log2_max_mv_length_horizontal
    w.write_ue(16); // log2_max_mv_length_vertical
    w.write_ue(0); // max_num_reorder_frames = 0 (strictly zero decoder frame buffering!)
    w.write_ue(max_num_ref_frames.max(1)); // max_dec_frame_buffering (1 for 1-ref streams; >= max_num_ref_frames per E.2.1)

    let patched_rbsp = w.into_rbsp_bytes();
    let escaped = escape_rbsp_to_ebsp(&patched_rbsp);
    let mut out = Vec::with_capacity(1 + escaped.len());
    out.push(nal_header);
    out.extend_from_slice(&escaped);
    Some(out)
}

/// Inspect an SPS NAL unit (without start code) and return
/// `Some((max_num_ref_frames, Some((max_num_reorder_frames, max_dec_frame_buffering))))`
/// when VUI `bitstream_restriction_flag == 1`, or `(max_num_ref_frames, None)` otherwise.
pub fn inspect_sps_vui_reorder_restriction(sps_nal: &[u8]) -> Option<(u32, Option<(u32, u32)>)> {
    let trimmed_end = sps_nal
        .iter()
        .rposition(|&b| b != 0)
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let sps_nal = &sps_nal[..trimmed_end];
    if sps_nal.len() < 4 || (sps_nal[0] & 0x1F) != 7 {
        return None;
    }
    let rbsp = unescape_ebsp_to_rbsp(&sps_nal[1..]);
    let mut r = RbspBitReader::new(&rbsp);
    let (max_num_ref_frames, _) = parse_sps_prefix_to_vui(&mut r)?;
    if r.read_bit()? == 0 {
        return Some((max_num_ref_frames, None));
    }
    let _ = skip_vui_to_bitstream_restriction(&mut r)?;
    if r.read_bit()? == 0 {
        return Some((max_num_ref_frames, None));
    }
    let _mv_over_pic = r.read_bit()?;
    let _max_bytes = r.read_ue()?;
    let _max_bits = r.read_ue()?;
    let _mv_h = r.read_ue()?;
    let _mv_v = r.read_ue()?;
    let max_num_reorder_frames = r.read_ue()?;
    let max_dec_frame_buffering = r.read_ue()?;
    Some((
        max_num_ref_frames,
        Some((max_num_reorder_frames, max_dec_frame_buffering)),
    ))
}

/// Locate all Annex-B start codes (`00 00 01` or `00 00 00 01`) in `bitstream`,
/// returning `(start_code_offset, payload_offset)` pairs.
pub fn locate_annex_b_start_codes(bitstream: &[u8]) -> Vec<(usize, usize)> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 2 < bitstream.len() {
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
    starts
}

/// Scan an Annex-B bitstream (`00 00 01` / `00 00 00 01`) and rewrite **all** in-band SPS NAL
/// units (`nal_type == 7`) with VUI `max_num_reorder_frames = 0` /
/// `max_dec_frame_buffering = max_num_ref_frames.max(1)`, preserving start codes and all non-SPS NALs.
pub fn patch_annex_b_sps_zero_reorder(bitstream: &[u8]) -> Vec<u8> {
    let starts = locate_annex_b_start_codes(bitstream);
    if starts.is_empty() {
        return bitstream.to_vec();
    }
    let has_sps = starts.iter().any(|&(_, payload_start)| {
        payload_start < bitstream.len() && (bitstream[payload_start] & 0x1F) == 7
    });
    if !has_sps {
        return bitstream.to_vec();
    }

    let mut out = Vec::with_capacity(bitstream.len() + 32);
    // Preserve any leading prefix before the first start code.
    out.extend_from_slice(&bitstream[..starts[0].0]);

    for (idx, &(sc_start, payload_start)) in starts.iter().enumerate() {
        let payload_end = starts
            .get(idx + 1)
            .map(|&(next_sc, _)| next_sc)
            .unwrap_or(bitstream.len());
        out.extend_from_slice(&bitstream[sc_start..payload_start]);
        let nal = &bitstream[payload_start..payload_end];
        if !nal.is_empty() && (nal[0] & 0x1F) == 7 {
            if let Some(patched) = patch_sps_zero_reorder_latency(nal) {
                out.extend_from_slice(&patched);
            } else {
                out.extend_from_slice(nal);
            }
        } else {
            out.extend_from_slice(nal);
        }
    }
    out
}

/// Two-phase exact RGBA frame equality check:
/// 1. 8-row sparse strided pre-check (`y = 0, 8, 16, ...` plus bottom row) immediately
///    short-circuits motion frames after touching at most 1/8th of memory bandwidth.
/// 2. When all strided rows match, verifies the remaining 7/8th rows so single-pixel
///    edits (e.g. text caret blink on non-8-aligned scanlines) are never missed.
pub fn rgba_frames_equal_fast(a: &RgbaImage, b: &RgbaImage) -> bool {
    if a.dimensions() != b.dimensions() {
        return false;
    }
    let a_raw = a.as_raw();
    let b_raw = b.as_raw();
    if a_raw.len() != b_raw.len() {
        return false;
    }
    if std::ptr::eq(a_raw.as_ptr(), b_raw.as_ptr()) {
        return true;
    }
    let h = a.height() as usize;
    let row_bytes = (a.width() as usize) * 4;
    if h == 0 || row_bytes == 0 {
        return a_raw == b_raw;
    }

    // Phase 1: 8-row sparse stride pre-check + last row.
    let mut y = 0usize;
    while y < h {
        let off = y * row_bytes;
        if a_raw[off..off + row_bytes] != b_raw[off..off + row_bytes] {
            return false;
        }
        y += 8;
    }
    let last_y = h - 1;
    if (last_y & 7) != 0 {
        let off = last_y * row_bytes;
        if a_raw[off..off + row_bytes] != b_raw[off..off + row_bytes] {
            return false;
        }
    }

    // Phase 2: Confirm remaining non-strided scanlines on stationary candidate.
    for row in 0..h {
        if (row & 7) == 0 || row == last_y {
            continue;
        }
        let off = row * row_bytes;
        if a_raw[off..off + row_bytes] != b_raw[off..off + row_bytes] {
            return false;
        }
    }
    true
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use image::Rgba;

    /// Build a real standards-compliant Baseline (`profile_idc = 66`) or High (`profile_idc = 100`)
    /// SPS NAL unit (without Annex-B start code) for testing VUI patching.
    pub(crate) fn build_synthetic_sps_nal(
        profile_idc: u8,
        max_num_ref_frames: u32,
        include_existing_vui_with_bad_reorder: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let mut w = RbspBitWriter::with_capacity(256);
        w.write_bits(u32::from(profile_idc), 8); // profile_idc
        w.write_bits(0x40, 8); // constraint_set flags
        w.write_bits(40, 8); // level_idc = 4.0
        w.write_ue(0); // seq_parameter_set_id = 0
        if profile_idc == 100 {
            w.write_ue(1); // chroma_format_idc = 1 (4:2:0)
            w.write_ue(0); // bit_depth_luma_minus8 = 0
            w.write_ue(0); // bit_depth_chroma_minus8 = 0
            w.write_bit(0); // qpprime_y_zero_transform_bypass_flag = 0
            w.write_bit(0); // seq_scaling_matrix_present_flag = 0
        }
        w.write_ue(0); // log2_max_frame_num_minus4 = 0
        w.write_ue(0); // pic_order_cnt_type = 0
        w.write_ue(0); // log2_max_pic_order_cnt_lsb_minus4 = 0
        w.write_ue(max_num_ref_frames);
        w.write_bit(0); // gaps_in_frame_num_value_allowed_flag
        w.write_ue(119); // pic_width_in_mbs_minus1 (1920px)
        w.write_ue(67); // pic_height_in_map_units_minus1 (1088px)
        w.write_bit(1); // frame_mbs_only_flag = 1
        w.write_bit(1); // direct_8x8_inference_flag = 1
        w.write_bit(0); // frame_cropping_flag = 0

        if let Some((reorder, buffering)) = include_existing_vui_with_bad_reorder {
            w.write_bit(1); // vui_parameters_present_flag = 1
            w.write_bit(0); // aspect_ratio_info_present_flag
            w.write_bit(0); // overscan_info_present_flag
            w.write_bit(1); // video_signal_type_present_flag = 1 (BT.709 color info preserved!)
            w.write_bits(5, 3); // video_format = Unspecified
            w.write_bit(0); // video_full_range_flag = 0 (limited range)
            w.write_bit(1); // colour_description_present_flag = 1
            w.write_bits(1, 8); // colour_primaries = BT.709
            w.write_bits(1, 8); // transfer_characteristics = BT.709
            w.write_bits(1, 8); // matrix_coefficients = BT.709
            w.write_bit(0); // chroma_loc_info_present_flag
            w.write_bit(0); // timing_info_present_flag
            w.write_bit(0); // nal_hrd_parameters_present_flag
            w.write_bit(0); // vcl_hrd_parameters_present_flag
            w.write_bit(0); // pic_struct_present_flag
            w.write_bit(1); // bitstream_restriction_flag = 1
            w.write_bit(1); // motion_vectors_over_pic_boundaries_flag
            w.write_ue(0);
            w.write_ue(0);
            w.write_ue(16);
            w.write_ue(16);
            w.write_ue(reorder);
            w.write_ue(buffering);
        } else {
            w.write_bit(0); // vui_parameters_present_flag = 0
        }

        let rbsp = w.into_rbsp_bytes();
        let ebsp = escape_rbsp_to_ebsp(&rbsp);
        let mut nal = Vec::with_capacity(1 + ebsp.len());
        nal.push(0x67); // nal_ref_idc = 3, nal_unit_type = 7 (SPS)
        nal.extend_from_slice(&ebsp);
        nal
    }

    #[test]
    fn sps_zero_reorder_patch_handles_baseline_and_high_profiles_with_and_without_vui() {
        // 1. Baseline profile without VUI (`vui_parameters_present_flag = 0`, `max_num_ref_frames = 1`)
        let base_no_vui = build_synthetic_sps_nal(66, 1, None);
        assert_eq!(
            inspect_sps_vui_reorder_restriction(&base_no_vui),
            Some((1, None))
        );
        let patched_base = patch_sps_zero_reorder_latency(&base_no_vui).unwrap();
        assert_eq!(
            inspect_sps_vui_reorder_restriction(&patched_base),
            Some((1, Some((0, 1))))
        );
        // Idempotent under re-patching
        assert_eq!(
            patch_sps_zero_reorder_latency(&patched_base).unwrap(),
            patched_base
        );

        // 2. High profile (NVENC/QSV/VideoToolbox CABAC) with existing BT.709 VUI and bad reorder=16
        let high_bad_vui = build_synthetic_sps_nal(100, 1, Some((16, 16)));
        assert_eq!(
            inspect_sps_vui_reorder_restriction(&high_bad_vui),
            Some((1, Some((16, 16))))
        );
        let patched_high = patch_sps_zero_reorder_latency(&high_bad_vui).unwrap();
        assert_eq!(
            inspect_sps_vui_reorder_restriction(&patched_high),
            Some((1, Some((0, 1))))
        );
        assert_eq!(
            patch_sps_zero_reorder_latency(&patched_high).unwrap(),
            patched_high
        );
    }

    #[test]
    fn annex_b_inband_multi_sps_pps_idr_rewrite_patches_every_sps_nal() {
        let sps_a = build_synthetic_sps_nal(66, 1, None);
        let sps_b = build_synthetic_sps_nal(100, 1, Some((4, 8)));
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let sei = [0x06, 0x05, 0x01, 0xAA, 0x80];
        let idr = [0x65, 0x88, 0x84, 0x21, 0xA0];

        // Mix 4-byte (`00 00 00 01`) and 3-byte (`00 00 01`) Annex-B start codes + multiple in-band SPS NALs
        let mut stream = Vec::new();
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&sps_a);
        stream.extend_from_slice(&[0, 0, 1]);
        stream.extend_from_slice(&pps);
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&sei);
        stream.extend_from_slice(&[0, 0, 1]);
        stream.extend_from_slice(&sps_b);
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&idr);

        let rewritten = patch_annex_b_sps_zero_reorder(&stream);
        let starts = locate_annex_b_start_codes(&rewritten);
        assert_eq!(starts.len(), 5);

        let mut patched_sps_count = 0usize;
        for (idx, &(_, payload_start)) in starts.iter().enumerate() {
            let payload_end = starts
                .get(idx + 1)
                .map(|&(next_sc, _)| next_sc)
                .unwrap_or(rewritten.len());
            let nal = &rewritten[payload_start..payload_end];
            if (nal[0] & 0x1F) == 7 {
                patched_sps_count += 1;
                assert_eq!(
                    inspect_sps_vui_reorder_restriction(nal),
                    Some((1, Some((0, 1)))),
                    "every in-band SPS NAL must have max_num_reorder_frames=0 and max_dec_frame_buffering=1"
                );
            }
        }
        assert_eq!(patched_sps_count, 2);
        // Re-running on already-patched stream is strictly idempotent
        assert_eq!(patch_annex_b_sps_zero_reorder(&rewritten), rewritten);
    }

    #[test]
    fn sparse_stride_rgba_equality_matches_exact_comparison_for_all_scanlines() {
        let base = RgbaImage::from_fn(320, 181, |x, y| {
            Rgba([(x & 0xFF) as u8, (y & 0xFF) as u8, ((x ^ y) & 0xFF) as u8, 255])
        });
        assert!(rgba_frames_equal_fast(&base, &base));
        let cloned = base.clone();
        assert!(rgba_frames_equal_fast(&base, &cloned));

        // 1. Edit on a strided row (y = 16) -> Phase 1 fast rejection
        let mut edit_strided = base.clone();
        edit_strided.put_pixel(150, 16, Rgba([255, 0, 0, 255]));
        assert!(!rgba_frames_equal_fast(&base, &edit_strided));

        // 2. Edit on a non-strided interior row (y = 53, 53 % 8 == 5) -> Phase 2 catches it!
        let mut edit_unstrided = base.clone();
        edit_unstrided.put_pixel(319, 53, Rgba([1, 2, 3, 255]));
        assert!(!rgba_frames_equal_fast(&base, &edit_unstrided));

        // 3. Edit on odd bottom row (y = 180) -> Phase 1 bottom-row check catches it!
        let mut edit_bottom = base.clone();
        edit_bottom.put_pixel(0, 180, Rgba([9, 9, 9, 255]));
        assert!(!rgba_frames_equal_fast(&base, &edit_bottom));
    }
}
