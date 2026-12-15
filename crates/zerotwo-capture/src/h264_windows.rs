//! Media Foundation hardware H.264. The pixel and bitstream paths are also
//! tested on non-Windows builders without a GPU.
use super::{MEDIA_POOL, RgbaImage, extract_annex_b_nal_by_type, parse_h264_annex_b_nal_types};
use anyhow::{Result, ensure};
use rayon::prelude::*;

#[cfg(windows)]
pub mod mf;

/// BT.709 limited range. Each task writes two luma rows and one interleaved
/// chroma row directly to the locked MF input buffer, averaging each 2x2 cell.
fn write_nv12(src: &RgbaImage, dst: &mut [u8]) {
    let (w, h) = (src.width() as usize, src.height() as usize);
    let (luma, chroma) = dst.split_at_mut(w * h);
    let convert = |(i, (y, uv)): (usize, (&mut [u8], &mut [u8]))| {
        let rows = &src.as_raw()[i * w * 8..(i + 1) * w * 8];
        let (top, bottom) = rows.split_at(w * 4);
        let (y0, y1) = y.split_at_mut(w);
        for x in (0..w).step_by(2) {
            let mut rgb = [0i32; 3];
            for (row, out) in [(top, &mut *y0), (bottom, &mut *y1)] {
                for col in x..x + 2 {
                    let px = &row[col * 4..col * 4 + 3];
                    let (r, g, b) = (px[0] as i32, px[1] as i32, px[2] as i32);
                    rgb[0] += r;
                    rgb[1] += g;
                    rgb[2] += b;
                    out[col] = (16 + ((47 * r + 157 * g + 16 * b + 128) >> 8)) as u8;
                }
            }
            let [r, g, b] = rgb;
            uv[x] = (128 + ((112 * b - 26 * r - 86 * g + 512) >> 10)) as u8;
            uv[x + 1] = (128 + ((112 * r - 102 * g - 10 * b + 512) >> 10)) as u8;
        }
    };
    if w * h >= 512 * 1024
        && let Some(pool) = MEDIA_POOL.as_ref()
    {
        pool.install(|| {
            luma.par_chunks_exact_mut(2 * w)
                .zip(chroma.par_chunks_exact_mut(w))
                .with_min_len(16)
                .enumerate()
                .for_each(convert);
        });
    } else {
        luma.chunks_exact_mut(2 * w)
            .zip(chroma.chunks_exact_mut(w))
            .enumerate()
            .for_each(convert);
    }
}

/// MFVideoFormat_H264 is Annex B. Some drivers advertise parameter sets in
/// MF_MT_MPEG_SEQUENCE_HEADER only. Every IDR must bootstrap a fresh WebView.
#[derive(Default)]
struct Headers {
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
}

impl Headers {
    fn update(&mut self, data: &[u8]) {
        if let Some(sps) = extract_annex_b_nal_by_type(data, 7) {
            self.sps = Some(sps);
        }
        if let Some(pps) = extract_annex_b_nal_by_type(data, 8) {
            self.pps = Some(pps);
        }
    }

    fn packet(&mut self, data: &[u8], require_idr: bool) -> Result<(bool, Vec<u8>)> {
        let types = parse_h264_annex_b_nal_types(data);
        let idr = types.contains(&5);
        ensure!(
            idr || !require_idr,
            "hardware encoder did not emit requested IDR"
        );
        ensure!(idr || types.contains(&1), "no Annex-B coded picture");
        if types.contains(&7) || types.contains(&8) {
            self.update(data);
        }
        let mut out = Vec::with_capacity(data.len() + 128);
        if idr && !(types.contains(&7) && types.contains(&8)) {
            for nal in [&self.sps, &self.pps] {
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(
                    nal.as_ref()
                        .ok_or_else(|| anyhow::anyhow!("missing SPS/PPS"))?,
                );
            }
        }
        out.extend_from_slice(data);
        Ok((idr, out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_desktop_starts_with_decodable_video_or_jpeg() {
        use crate::{CaptureService, LiveMediaCodec};
        use zerotwo_proto::MediaFrameReassembler;
        let mut encoder = None;
        let image = RgbaImage::new(1280, 720);
        let chunks = CaptureService::new_native()
            .encode_rgba_to_datagram_chunks(
                1,
                &image,
                76,
                LiveMediaCodec::H264AnnexB,
                Some(1200),
                &mut encoder,
            )
            .unwrap();
        let mut reassembler = MediaFrameReassembler::new(4);
        let first = chunks
            .iter()
            .find_map(|chunk| reassembler.push_datagram(chunk))
            .unwrap();
        assert!(first.keyframe);
        if encoder.is_some() {
            assert_eq!(first.codec, LiveMediaCodec::H264AnnexB);
            let types = parse_h264_annex_b_nal_types(&first.data);
            assert!(types.contains(&5) && types.contains(&7) && types.contains(&8));
        } else {
            assert_eq!(first.codec, LiveMediaCodec::Jpeg);
            assert_eq!(image::load_from_memory(&first.data).unwrap().width(), 1280);
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a Windows host with a working hardware H.264 MFT"]
    fn windows_hardware_motion_pli_and_resize() {
        use crate::{HardwareVideoEncoder, RgbaImage};
        use std::sync::Arc;
        let mut encoder = mf::Encoder::new().unwrap();
        for (w, h) in [(1920, 1080), (1280, 720)] {
            let mut image = Arc::new(RgbaImage::new(w, h));
            let mut deltas = 0;
            let start = std::time::Instant::now();
            for i in 0..120 {
                Arc::make_mut(&mut image).put_pixel(i, 0, image::Rgba([255; 4]));
                if i == 60 {
                    encoder.force_keyframe();
                }
                let (key, data) = encoder.encode_shared_frame(&image).unwrap();
                if i == 0 || i == 60 {
                    let nals = parse_h264_annex_b_nal_types(&data);
                    assert!(key && nals.contains(&7) && nals.contains(&8) && nals.contains(&5));
                }
                deltas += usize::from(!key);
            }
            assert!(deltas > 0);
            eprintln!(
                "{w}x{h} hardware encoder: {:.1} fps",
                120. / start.elapsed().as_secs_f64()
            );
        }
    }

    #[test]
    fn nv12_limited_range_and_chroma_order() {
        let mut frame = RgbaImage::new(6, 2);
        for row in frame.as_mut().as_chunks_mut::<24>().0 {
            row[8..16].fill(255);
            row[16] = 255;
            row[20] = 255;
        }
        let mut nv12 = [0u8; 18];
        write_nv12(&frame, &mut nv12);
        assert_eq!(&nv12[..6], &[16, 16, 235, 235, 63, 63]);
        assert_eq!(&nv12[6..12], &nv12[..6]);
        assert_eq!(&nv12[12..], &[128, 128, 128, 128, 102, 240]);
    }

    #[test]
    fn idr_is_independently_decodable_after_recovery() {
        let mut headers = Headers::default();
        let idr = [0, 0, 1, 0x65, 9];
        let delta = [0, 0, 0, 1, 0x41, 1];
        assert!(headers.packet(&idr, true).is_err());
        headers.update(&[0, 0, 0, 1, 0x67, 99, 0, 0, 1, 0x68, 2]);
        let (key, pkt) = headers.packet(&idr, true).unwrap();
        assert!(key);
        assert_eq!(parse_h264_annex_b_nal_types(&pkt), [7, 8, 5]);
        assert_eq!(headers.packet(&pkt, true).unwrap().1, pkt);
        assert!(headers.packet(&delta, true).is_err());
        assert_eq!(
            headers.packet(&delta, false).unwrap(),
            (false, delta.to_vec())
        );
    }
}
