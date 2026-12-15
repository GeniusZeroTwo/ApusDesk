//! Run with `cargo run --release -p zerotwo-capture --example frame_cost`.
use std::hint::black_box;
use std::time::Instant;
use zerotwo_capture::{
    ALL_DIRTY_TILES_MASK, RgbaImage, balance_motion_rects, detect_dirty_tile_mask,
    encode_rgba_rects_parallel, fast_bilinear_resize_rgba, merge_tile_mask_to_rects,
    tighten_dirty_rects_mcu_aligned, win_fast_gdi::recycle_rgba_buffer,
};
use zerotwo_proto::ImageFormat;

fn report(label: &str, mut run: impl FnMut()) {
    for _ in 0..4 {
        run();
    }
    let mut times = [0.0; 41];
    for t in &mut times {
        let start = Instant::now();
        run();
        *t = start.elapsed().as_secs_f64() * 1000.0;
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{label}: median {:.2} ms, p95 {:.2} ms",
        times[20], times[38]
    );
}

fn main() {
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
        report(&format!("{w}x{h} -> {dw}x{dh}"), || {
            let dst = fast_bilinear_resize_rgba(black_box(&src), dw, dh);
            recycle_rgba_buffer(black_box(dst.into_raw()));
        });
        if w == 3840 && dw == 1920 {
            for bands in [1, 4] {
                let rects = balance_motion_rects(
                    merge_tile_mask_to_rects(ALL_DIRTY_TILES_MASK, w, h),
                    bands,
                );
                report(&format!("4K Q96 JPEG, bands={bands}"), || {
                    black_box(
                        encode_rgba_rects_parallel(&src, &rects, ImageFormat::Jpeg, 96).unwrap(),
                    );
                });
            }
            scroll_window(&src);
        }
    }
}

fn scroll_window(src: &RgbaImage) {
    let (w, h) = src.dimensions();
    let mut prev = src.clone();
    for y in 680..1480 {
        let offset = (y * w as usize + 1280) * 4;
        prev.as_mut()[offset..offset + 1280 * 4].fill(0);
    }
    for trim in [false, true] {
        let mut bytes = 0;
        report(&format!("4K 1280x800 window, trim={trim}"), || {
            let dirty = detect_dirty_tile_mask(&prev, src);
            let mut rects = merge_tile_mask_to_rects(dirty, w, h);
            if trim {
                rects = tighten_dirty_rects_mcu_aligned(&prev, src, &rects);
            }
            let rects = balance_motion_rects(rects, 4);
            let encoded = encode_rgba_rects_parallel(src, &rects, ImageFormat::Jpeg, 76).unwrap();
            bytes = encoded.iter().map(|r| r.data.len()).sum::<usize>();
        });
        println!("JPEG bytes: {bytes}");
    }
}
