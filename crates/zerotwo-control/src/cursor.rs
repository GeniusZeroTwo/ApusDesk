//! Real-time global OS system cursor shape detection for Windows (`GetCursorInfo` + stock `IDC_*`
//! handle table + bounded `GetIconInfo` silhouette cache) and macOS (`CGSCurrentCursorSeed` +
//! `[NSCursor currentSystemCursor]` normalized `CGBitmapContext` catalog + geometry classifier).

use zerotwo_proto::RemoteCursorShape;

/// Pure-Rust DPI-independent cursor silhouette & hotspot geometry classifier.
///
/// Used as:
/// 1. Custom `HCURSOR` classifier on Windows (for apps like Firefox / Qt / Electron that allocate
///    custom `CreateIconIndirect` handles instead of shared stock `LoadCursorW(NULL, IDC_*)` handles).
/// 2. Secondary fallback on macOS for custom third-party app cursors not matching any standard or
///    private `NSCursor` singleton.
pub fn classify_cursor_silhouette(
    width: u32,
    height: u32,
    hotspot_x: i32,
    hotspot_y: i32,
    visible_mask: &[bool],
) -> RemoteCursorShape {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || visible_mask.len() != w.saturating_mul(h) {
        return RemoteCursorShape::Default;
    }

    let mut pixel_count = 0usize;
    let mut min_x = w;
    let mut max_x = 0usize;
    let mut min_y = h;
    let mut max_y = 0usize;
    let mut sum_x = 0.0f64;
    let mut sum_y = 0.0f64;

    for y in 0..h {
        let row = &visible_mask[y * w..(y + 1) * w];
        for (x, &vis) in row.iter().enumerate() {
            if vis {
                pixel_count += 1;
                if x < min_x {
                    min_x = x;
                }
                if x > max_x {
                    max_x = x;
                }
                if y < min_y {
                    min_y = y;
                }
                if y > max_y {
                    max_y = y;
                }
                sum_x += x as f64;
                sum_y += y as f64;
            }
        }
    }

    if pixel_count == 0 {
        return RemoteCursorShape::Hidden;
    }

    let bw = (max_x - min_x + 1) as f64;
    let bh = (max_y - min_y + 1) as f64;
    if bw <= 2.0 && bh <= 2.0 {
        return RemoteCursorShape::Crosshair;
    }

    let hx = f64::from(hotspot_x);
    let hy = f64::from(hotspot_y);

    // Helper computing max horizontal span `(row_max_x - row_min_x + 1)` across rows `[y0..=y1]`.
    let max_row_span = |y0: usize, y1: usize| -> usize {
        let lo = y0.clamp(min_y, max_y);
        let hi = y1.clamp(min_y, max_y);
        if lo > hi {
            return 0;
        }
        let mut best = 0usize;
        for y in lo..=hi {
            let row = &visible_mask[y * w..(y + 1) * w];
            let first = row[min_x..=max_x].iter().position(|&v| v);
            let last = row[min_x..=max_x].iter().rposition(|&v| v);
            if let (Some(f), Some(l)) = (first, last) {
                best = best.max(l - f + 1);
            }
        }
        best
    };

    // Helper computing max vertical span `(col_max_y - col_min_y + 1)` across columns `[x0..=x1]`.
    let max_col_span = |x0: usize, x1: usize| -> usize {
        let lo = x0.clamp(min_x, max_x);
        let hi = x1.clamp(min_x, max_x);
        if lo > hi {
            return 0;
        }
        let mut best = 0usize;
        for x in lo..=hi {
            let mut first = None;
            let mut last = 0usize;
            for y in min_y..=max_y {
                if visible_mask[y * w + x] {
                    if first.is_none() {
                        first = Some(y);
                    }
                    last = y;
                }
            }
            if let Some(f) = first {
                best = best.max(last - f + 1);
            }
        }
        best
    };

    // 1. Top-hotspot cursors: Arrow (`Default`) vs Pointing Hand (`Pointer`)
    if bw >= 5.0 && bh >= 7.0 && hy <= (min_y as f64) + (0.20 * bh).max(2.5) {
        if hx <= (min_x as f64) + (0.18 * bw).max(2.5) {
            return RemoteCursorShape::Default;
        }
        if hx >= (min_x as f64) + (0.20 * bw).max(2.5)
            && hx <= (max_x as f64) - (0.10 * bw).max(1.0)
        {
            let finger_y1 = min_y + ((0.26 * bh).round() as usize);
            let palm_y0 = min_y + ((0.44 * bh).round() as usize);
            let finger_span = max_row_span(min_y, finger_y1) as f64;
            let palm_span = max_row_span(palm_y0, max_y) as f64;
            if palm_span >= (finger_span * 1.25).max(finger_span + 2.0) {
                return RemoteCursorShape::Pointer;
            }
        }
        return RemoteCursorShape::Default;
    }

    // 2. Second central moments (PCA / covariance) for interior & centered-hotspot cursors
    let n = pixel_count as f64;
    let mx = sum_x / n;
    let my = sum_y / n;
    let cx = (min_x + max_x) as f64 * 0.5;
    let cy = (min_y + max_y) as f64 * 0.5;

    let mut sxx = 0.0f64;
    let mut syy = 0.0f64;
    let mut sxy = 0.0f64;
    let mut outer_corner_pixels = 0usize;

    for y in min_y..=max_y {
        let dy = (y as f64) - my;
        let far_y = ((y as f64) - cy).abs() > 0.25 * bh;
        let row = &visible_mask[y * w..(y + 1) * w];
        for (offset_x, &vis) in row[min_x..=max_x].iter().enumerate() {
            if vis {
                let x = min_x + offset_x;
                let dx = (x as f64) - mx;
                sxx += dx * dx;
                syy += dy * dy;
                sxy += dx * dy;
                if far_y && ((x as f64) - cx).abs() > 0.25 * bw {
                    outer_corner_pixels += 1;
                }
            }
        }
    }
    sxx /= n;
    syy /= n;
    sxy /= n;

    // 2A. Horizontal dominant (`↔` ResizeEW vs horizontal split bar ResizeRow)
    if bw >= bh * 1.40 && sxx >= syy * 1.95 {
        let left_end = min_x + ((0.20 * bw).round() as usize);
        let right_start = max_x.saturating_sub((0.20 * bw).round() as usize);
        let mid_x0 = min_x + ((0.38 * bw).round() as usize);
        let mid_x1 = min_x + ((0.62 * bw).round() as usize);
        let outer_h = max_col_span(min_x, left_end).max(max_col_span(right_start, max_x)) as f64;
        let center_h = max_col_span(mid_x0, mid_x1) as f64;
        if bh >= 7.0 && outer_h > 0.0 && center_h >= (outer_h * 1.65).max(outer_h + 4.0) {
            return RemoteCursorShape::ResizeRow;
        }
        return RemoteCursorShape::ResizeEW;
    }

    // 2B. Vertical dominant (`↕` ResizeNS vs `I` Text I-beam vs `←|→` ResizeCol)
    if bh >= bw * 1.40 && syy >= sxx * 1.95 {
        if bw <= 4.0 && bh >= 10.0 {
            return RemoteCursorShape::Text;
        }
        let very_top_y1 = min_y + ((0.08 * bh).round() as usize);
        let very_bot_y0 = max_y.saturating_sub((0.08 * bh).round() as usize);
        let top_serif_y1 = min_y + ((0.16 * bh).round() as usize);
        let bot_serif_y0 = max_y.saturating_sub((0.16 * bh).round() as usize);
        let barb_y0 = min_y + ((0.18 * bh).round() as usize);
        let barb_y1 = min_y + ((0.36 * bh).round() as usize);
        let mid_y0 = min_y + ((0.35 * bh).round() as usize);
        let mid_y1 = min_y + ((0.65 * bh).round() as usize);

        let very_top_w = max_row_span(min_y, very_top_y1) as f64;
        let very_bot_w = max_row_span(very_bot_y0, max_y) as f64;
        let top_serif_w = max_row_span(min_y, top_serif_y1) as f64;
        let bot_serif_w = max_row_span(bot_serif_y0, max_y) as f64;
        let barb_w = max_row_span(barb_y0, barb_y1) as f64;
        let mid_w = max_row_span(mid_y0, mid_y1) as f64;

        if bw >= 7.0
            && mid_w >= (barb_w * 1.55).max(barb_w + 4.0)
            && mid_w >= (top_serif_w * 1.55).max(top_serif_w + 4.0)
        {
            return RemoteCursorShape::ResizeCol;
        }

        // I-beam reaches its maximum serif width near the extreme top/bottom (`0..16%`, `84..100%`)
        // and narrows across the stem (`35..65%`) without widening in the arrowhead barb zone (`18..36%`),
        // whereas `↕` / `▲▼` tapers to a narrow point at `min_y` (`0..8%`) and widens at `18..36%`.
        if mid_w > 0.0
            && top_serif_w >= (mid_w * 1.45).max(mid_w + 2.0)
            && bot_serif_w >= (mid_w * 1.45).max(mid_w + 2.0)
            && very_top_w > mid_w
            && very_bot_w > mid_w
            && top_serif_w > barb_w
        {
            return RemoteCursorShape::Text;
        }

        return RemoteCursorShape::ResizeNS;
    }

    // 2C. Diagonal double-headed arrows (`\` ResizeNWSE vs `/` ResizeNESW)
    let aspect = bw / bh.max(1.0);
    if sxx > 0.5 && syy > 0.5 && (0.55..=1.85).contains(&aspect) {
        let corr = sxy / (sxx * syy).sqrt();
        if corr >= 0.42 {
            return RemoteCursorShape::ResizeNWSE;
        }
        if corr <= -0.42 {
            return RemoteCursorShape::ResizeNESW;
        }
    }

    // 2D. Cross-shaped centered cursors (`+` Crosshair vs `✥` Move vs square `ResizeCol` / `ResizeRow`)
    let corner_ratio = (outer_corner_pixels as f64) / n;
    if corner_ratio < 0.10 && bw >= 9.0 && bh >= 9.0 && (0.68..=1.48).contains(&aspect) {
        let north_arm_w = max_row_span(
            min_y + ((0.12 * bh).round() as usize),
            min_y + ((0.28 * bh).round() as usize),
        ) as f64;
        let south_arm_w = max_row_span(
            min_y + ((0.72 * bh).round() as usize),
            min_y + ((0.88 * bh).round() as usize),
        ) as f64;
        let west_arm_h = max_col_span(
            min_x + ((0.12 * bw).round() as usize),
            min_x + ((0.28 * bw).round() as usize),
        ) as f64;
        let east_arm_h = max_col_span(
            min_x + ((0.72 * bw).round() as usize),
            min_x + ((0.88 * bw).round() as usize),
        ) as f64;

        let ns_has_heads = north_arm_w > 0.26 * bw && south_arm_w > 0.26 * bw;
        let ew_has_heads = west_arm_h > 0.26 * bh && east_arm_h > 0.26 * bh;
        let ns_thin = north_arm_w <= 0.23 * bw && south_arm_w <= 0.23 * bw;
        let ew_thin = west_arm_h <= 0.23 * bh && east_arm_h <= 0.23 * bh;

        if ns_has_heads && ew_has_heads {
            return RemoteCursorShape::Move;
        }
        if ew_has_heads && ns_thin {
            return RemoteCursorShape::ResizeCol;
        }
        if ns_has_heads && ew_thin {
            return RemoteCursorShape::ResizeRow;
        }
        if ns_thin && ew_thin {
            return RemoteCursorShape::Crosshair;
        }
    }

    RemoteCursorShape::Default
}

/// Pure-Rust Win32 `ICONINFO` DIB pixel-visibility extractor covering:
/// 1. 32bpp genuine per-pixel ARGB alpha cursors (`has_visible_alpha && has_transparent_alpha`),
/// 2. 24bpp / 32bpp opaque-`0xFF`-alpha masked color cursors (`AND` mask + `XOR` color),
/// 3. Monochrome `hbmColor == NULL` (`2 * H` stacked `AND` + `XOR` mask) cursors.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(crate) fn decode_win32_cursor_mask(
    color_bpp: u16,
    color_dim: Option<(u32, u32, &[u32])>,
    mask_dim: Option<(u32, u32, &[u32])>,
) -> Option<(u32, u32, Vec<bool>)> {
    if let Some((w, h, color_px)) = color_dim {
        let area = (w as usize).saturating_mul(h as usize);
        if w == 0 || h == 0 || color_px.len() < area {
            return None;
        }
        let color_px = &color_px[..area];
        // Note: GDI `GetDIBits` converting 16/24bpp or opaque DDBs into 32bpp `BI_RGB` can populate
        // `alpha = 0xFF` across 100% of pixels. Only trust per-pixel alpha when `bmBitsPixel >= 32`
        // AND the bitmap has both visible (`alpha >= 24`) and transparent (`alpha < 240`) pixels!
        let has_per_pixel_alpha = color_bpp >= 32
            && color_px.iter().any(|&px| (px >> 24) >= 24)
            && color_px.iter().any(|&px| (px >> 24) < 240);

        let mut visible = vec![false; area];
        if has_per_pixel_alpha {
            for (dst, &px) in visible.iter_mut().zip(color_px.iter()) {
                *dst = (px >> 24) >= 32;
            }
        } else if let Some((mw, mh, mask_px)) = mask_dim
            && mw == w
            && mh >= h
            && mask_px.len() >= area
        {
            for i in 0..area {
                let and_white = (mask_px[i] & 0x00FF_FFFF) != 0;
                let rgb_nonzero = (color_px[i] & 0x00FF_FFFF) != 0;
                visible[i] = !and_white || rgb_nonzero;
            }
        } else {
            for (dst, &px) in visible.iter_mut().zip(color_px.iter()) {
                *dst = (px & 0x00FF_FFFF) != 0;
            }
        }
        return Some((w, h, visible));
    }

    // Monochrome Win32 cursor (`hbmColor == NULL`): `hbmMask` has height `2 * H`
    // where top `H` rows are AND (`0` = opaque) and bottom `H` rows are XOR (`!= 0` = inverted).
    if let Some((mw, mh, mask_px)) = mask_dim {
        if mw == 0 || mh == 0 {
            return None;
        }
        let cur_h = if mh >= 2 && mh % 2 == 0 { mh / 2 } else { mh };
        let area = (mw as usize).saturating_mul(cur_h as usize);
        if mask_px.len() < area {
            return None;
        }
        let has_xor = mh == cur_h * 2 && mask_px.len() >= area * 2;
        let mut visible = vec![false; area];
        for i in 0..area {
            let and_bit = (mask_px[i] & 0x00FF_FFFF) != 0;
            let xor_bit = if has_xor {
                (mask_px[area + i] & 0x00FF_FFFF) != 0
            } else {
                false
            };
            visible[i] = !and_bit || xor_bit;
        }
        return Some((mw, cur_h, visible));
    }

    None
}

/// Query the live global system cursor shape on the host OS (`< 2 µs` steady-state cached).
pub fn query_system_cursor_shape() -> RemoteCursorShape {
    #[cfg(target_os = "macos")]
    {
        macos_impl::query_macos_cursor_shape()
    }
    #[cfg(target_os = "windows")]
    {
        windows_impl::query_windows_cursor_shape()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        RemoteCursorShape::Default
    }
}

pub(crate) fn position() -> Option<(i32, i32)> {
    #[cfg(target_os = "macos")]
    {
        macos_impl::position()
    }
    #[cfg(target_os = "windows")]
    {
        windows_impl::position()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

// ===========================================================================
// macOS Global System Cursor Classifier (`CGSCurrentCursorSeed` + `NSCursor`)
// ===========================================================================

#[cfg(target_os = "macos")]
mod macos_impl {
    use std::ffi::{c_char, c_void};
    use std::ptr;
    use std::sync::Arc;

    use parking_lot::Mutex;
    use zerotwo_proto::RemoteCursorShape;

    use super::classify_cursor_silhouette;

    const GRID: usize = 32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventCreate(source: *const c_void) -> *mut c_void;
        fn CGEventGetLocation(event: *const c_void) -> CGPoint;
        fn CGSCurrentCursorSeed() -> i32;
        fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
        fn CGColorSpaceRelease(space: *mut c_void);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut c_void,
            bitmap_info: u32,
        ) -> *mut c_void;
        fn CGContextRelease(c: *mut c_void);
        fn CGContextClearRect(c: *mut c_void, rect: CGRect);
        fn CGContextDrawImage(c: *mut c_void, rect: CGRect, image: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(obj: *const c_void);
    }

    pub(super) fn position() -> Option<(i32, i32)> {
        // Quartz uses the same top-left, global display points as our monitors.
        unsafe {
            let event = CGEventCreate(ptr::null());
            if event.is_null() {
                return None;
            }
            let pt = CGEventGetLocation(event);
            CFRelease(event);
            Some((pt.x.floor() as i32, pt.y.floor() as i32))
        }
    }

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    struct AutoreleasePool(*mut c_void);

    impl AutoreleasePool {
        fn new() -> Self {
            Self(unsafe { objc_autoreleasePoolPush() })
        }
    }

    impl Drop for AutoreleasePool {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { objc_autoreleasePoolPop(self.0) };
            }
        }
    }

    unsafe fn cls(name: &[u8]) -> *mut c_void {
        unsafe { objc_getClass(name.as_ptr() as *const c_char) }
    }

    unsafe fn sel(name: &[u8]) -> *mut c_void {
        unsafe { sel_registerName(name.as_ptr() as *const c_char) }
    }

    unsafe fn msg_ptr0(obj: *mut c_void, s: *mut c_void) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s) }
    }

    unsafe fn msg_bool_sel(obj: *mut c_void, s: *mut c_void, arg_sel: *mut c_void) -> bool {
        // Objective-C `BOOL` is `bool` (u8) on arm64 and `signed char` (i8) on x86_64;
        // reading `i8 != 0` avoids Rust `bool` UB on both architectures.
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i8 =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, arg_sel) != 0 }
    }

    unsafe fn msg_ptr1(obj: *mut c_void, s: *mut c_void, arg: *mut c_void) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, arg) }
    }

    unsafe fn msg_ptr_cstr(obj: *mut c_void, s: *mut c_void, cstr: *const c_char) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, cstr) }
    }

    unsafe fn msg_f64_0(obj: *mut c_void, s: *mut c_void) -> f64 {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64 =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s) }
    }

    unsafe fn msg_point0(obj: *mut c_void, s: *mut c_void) -> CGPoint {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> CGPoint =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s) }
    }

    unsafe fn msg_size0(obj: *mut c_void, s: *mut c_void) -> CGSize {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> CGSize =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s) }
    }

    unsafe fn msg_ptr_2usize(
        obj: *mut c_void,
        s: *mut c_void,
        a: usize,
        b: usize,
    ) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, a, b) }
    }

    unsafe fn msg_cgimage_for_rect(
        img: *mut c_void,
        s: *mut c_void,
        rect_ptr: *mut CGRect,
        ctx: *mut c_void,
        hints: *mut c_void,
    ) -> *mut c_void {
        let f: unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            *mut CGRect,
            *mut c_void,
            *mut c_void,
        ) -> *mut c_void = unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(img, s, rect_ptr, ctx, hints) }
    }

    #[derive(Clone, Copy)]
    struct CursorFingerprint {
        alpha_rows: [u32; GRID],
        dark_rows: [u32; GRID],
        alpha_count: u32,
        norm_hx: f64,
        norm_hy: f64,
    }

    impl CursorFingerprint {
        fn distance_to(&self, other: &Self) -> u32 {
            let mut alpha_diff = 0u32;
            let mut dark_diff = 0u32;
            for y in 0..GRID {
                alpha_diff += (self.alpha_rows[y] ^ other.alpha_rows[y]).count_ones();
                dark_diff += (self.dark_rows[y] ^ other.dark_rows[y]).count_ones();
            }
            let dx = self.norm_hx - other.norm_hx;
            let dy = self.norm_hy - other.norm_hy;
            let hs_penalty = ((dx * dx + dy * dy) * 900.0).round() as u32;
            alpha_diff + dark_diff + hs_penalty
        }

        fn to_bool_mask(self) -> [bool; GRID * GRID] {
            let mut mask = [false; GRID * GRID];
            for y in 0..GRID {
                let bits = self.alpha_rows[y];
                for x in 0..GRID {
                    mask[y * GRID + x] = ((bits >> x) & 1) != 0;
                }
            }
            mask
        }
    }

    /// Rasterize an `NSImage*` + `(hot_x, hot_y)` onto an aspect-preserving `32x32` RGBA8 canvas
    /// so both square (`24x24`, `32x32`) and tight non-square (`24x9`, `28x40`) cursors preserve
    /// their exact geometric aspect ratio and normalized hotspot across 1x and 2x Retina displays.
    unsafe fn extract_nsimage_fingerprint(
        img: *mut c_void,
        hot: CGPoint,
    ) -> Option<CursorFingerprint> {
        if img.is_null() {
            return None;
        }
        unsafe {
            let size = msg_size0(img, sel(b"size\0"));
            if size.width < 1.0 || size.height < 1.0 {
                return None;
            }
            let cg_img = msg_cgimage_for_rect(
                img,
                sel(b"CGImageForProposedRect:context:hints:\0"),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if cg_img.is_null() {
                return None;
            }

            let color_space = CGColorSpaceCreateDeviceRGB();
            if color_space.is_null() {
                return None;
            }
            let mut rgba = [0u8; GRID * GRID * 4];
            // kCGImageAlphaPremultipliedLast = 1
            let ctx = CGBitmapContextCreate(
                rgba.as_mut_ptr().cast::<c_void>(),
                GRID,
                GRID,
                8,
                GRID * 4,
                color_space,
                1,
            );
            CGColorSpaceRelease(color_space);
            if ctx.is_null() {
                return None;
            }

            let canvas_rect = CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: GRID as f64,
                    height: GRID as f64,
                },
            };
            CGContextClearRect(ctx, canvas_rect);

            // Uniform aspect-preserving scale anchored at top-left of memory buffer (`row 0 = top`,
            // which corresponds to CoreGraphics user-space `y = GRID - dst_h`).
            let max_dim = size.width.max(size.height);
            let scale = (GRID as f64) / max_dim;
            let dst_w = (size.width * scale).clamp(1.0, GRID as f64);
            let dst_h = (size.height * scale).clamp(1.0, GRID as f64);
            let draw_rect = CGRect {
                origin: CGPoint {
                    x: 0.0,
                    y: (GRID as f64) - dst_h,
                },
                size: CGSize {
                    width: dst_w,
                    height: dst_h,
                },
            };
            CGContextDrawImage(ctx, draw_rect, cg_img);
            CGContextRelease(ctx);

            let mut alpha_rows = [0u32; GRID];
            let mut dark_rows = [0u32; GRID];
            let mut alpha_count = 0u32;
            for y in 0..GRID {
                let mut a_row = 0u32;
                let mut d_row = 0u32;
                for x in 0..GRID {
                    let base = (y * GRID + x) * 4;
                    let r = u32::from(rgba[base]);
                    let g = u32::from(rgba[base + 1]);
                    let b = u32::from(rgba[base + 2]);
                    let a = rgba[base + 3];
                    if a >= 40 {
                        a_row |= 1u32 << x;
                        alpha_count += 1;
                        if a >= 96 && (r + g + b) < 360 {
                            d_row |= 1u32 << x;
                        }
                    }
                }
                alpha_rows[y] = a_row;
                dark_rows[y] = d_row;
            }

            let norm_hx = ((hot.x * scale) / (GRID as f64)).clamp(0.0, 1.0);
            let norm_hy = ((hot.y * scale) / (GRID as f64)).clamp(0.0, 1.0);
            Some(CursorFingerprint {
                alpha_rows,
                dark_rows,
                alpha_count,
                norm_hx,
                norm_hy,
            })
        }
    }

    unsafe fn extract_nscursor_fingerprint(cursor: *mut c_void) -> Option<CursorFingerprint> {
        if cursor.is_null() {
            return None;
        }
        unsafe {
            let img = msg_ptr0(cursor, sel(b"image\0"));
            if img.is_null() {
                return None;
            }
            let hot = msg_point0(cursor, sel(b"hotSpot\0"));
            extract_nsimage_fingerprint(img, hot)
        }
    }

    /// Load a single-frame vector cursor asset from macOS `HIServices.framework/Resources/cursors/<dir>`
    /// so headless `zerotwo-daemon` processes (where `[NSApplication sharedApplication]` is never
    /// initialized and `+[NSCursor IBeamCursor]` returns `nil`) still have exact reference fingerprints!
    unsafe fn load_hiservices_cursor_fingerprint(cursor_dir_cstr: &[u8]) -> Option<CursorFingerprint> {
        const BASE: &str = "/System/Library/Frameworks/ApplicationServices.framework/Frameworks/HIServices.framework/Resources/cursors/";
        let name = std::str::from_utf8(cursor_dir_cstr.strip_suffix(b"\0").unwrap_or(cursor_dir_cstr)).ok()?;
        let mut pdf_path = String::with_capacity(BASE.len() + name.len() + 16);
        pdf_path.push_str(BASE);
        pdf_path.push_str(name);
        pdf_path.push_str("/cursor.pdf\0");

        let mut plist_path = String::with_capacity(BASE.len() + name.len() + 16);
        plist_path.push_str(BASE);
        plist_path.push_str(name);
        plist_path.push_str("/info.plist\0");

        unsafe {
            let ns_str_cls = cls(b"NSString\0");
            let ns_img_cls = cls(b"NSImage\0");
            let ns_dict_cls = cls(b"NSDictionary\0");
            if ns_str_cls.is_null() || ns_img_cls.is_null() || ns_dict_cls.is_null() {
                return None;
            }
            let utf8_sel = sel(b"stringWithUTF8String:\0");
            let pdf_ns = msg_ptr_cstr(ns_str_cls, utf8_sel, pdf_path.as_ptr() as *const c_char);
            let plist_ns = msg_ptr_cstr(ns_str_cls, utf8_sel, plist_path.as_ptr() as *const c_char);
            if pdf_ns.is_null() || plist_ns.is_null() {
                return None;
            }
            let raw_img = msg_ptr0(ns_img_cls, sel(b"alloc\0"));
            if raw_img.is_null() {
                return None;
            }
            let img = msg_ptr1(raw_img, sel(b"initWithContentsOfFile:\0"), pdf_ns);
            if img.is_null() {
                return None;
            }
            let autoreleased_img = msg_ptr0(img, sel(b"autorelease\0"));
            let size = msg_size0(autoreleased_img, sel(b"size\0"));
            // Skip multi-frame vertical sprite sheets (e.g. `busybutclickable` 28x600).
            if size.width < 1.0 || size.height < 1.0 || size.height > size.width * 3.0 {
                return None;
            }
            let mut hot = CGPoint {
                x: size.width * 0.5,
                y: size.height * 0.5,
            };
            let dict = msg_ptr1(
                ns_dict_cls,
                sel(b"dictionaryWithContentsOfFile:\0"),
                plist_ns,
            );
            if !dict.is_null() {
                let obj_for_key = sel(b"objectForKey:\0");
                let double_val = sel(b"doubleValue\0");
                let hx_key = msg_ptr_cstr(ns_str_cls, utf8_sel, c"hotx".as_ptr());
                let hy_key = msg_ptr_cstr(ns_str_cls, utf8_sel, c"hoty".as_ptr());
                let hx_num = msg_ptr1(dict, obj_for_key, hx_key);
                let hy_num = msg_ptr1(dict, obj_for_key, hy_key);
                if !hx_num.is_null() {
                    hot.x = msg_f64_0(hx_num, double_val);
                }
                if !hy_num.is_null() {
                    hot.y = msg_f64_0(hy_num, double_val);
                }
            }
            extract_nsimage_fingerprint(autoreleased_img, hot)
        }
    }

    type CatalogList = Vec<(CursorFingerprint, RemoteCursorShape)>;
    static REFERENCE_CATALOG: Mutex<Option<(bool, Arc<CatalogList>)>> = Mutex::new(None);

    fn build_reference_catalog() -> (bool, Arc<CatalogList>) {
        let _pool = AutoreleasePool::new();
        let mut list = Vec::with_capacity(40);
        let mut has_nsapp_arrow = false;
        unsafe {
            let ns_cursor_cls = cls(b"NSCursor\0");
            if ns_cursor_cls.is_null() {
                return (false, Arc::new(list));
            }
            let responds_sel = sel(b"respondsToSelector:\0");
            let arrow_sel = sel(b"arrowCursor\0");
            if !arrow_sel.is_null() && msg_bool_sel(ns_cursor_cls, responds_sel, arrow_sel) {
                has_nsapp_arrow = !msg_ptr0(ns_cursor_cls, arrow_sel).is_null();
            }

            // Public + private AppKit window-border & standard system cursor selectors
            // (strictly guarded by `respondsToSelector:` across macOS 12 .. macOS 27+)
            let zero_arg_selectors: &[(&[u8], RemoteCursorShape)] = &[
                (b"arrowCursor\0", RemoteCursorShape::Default),
                (b"IBeamCursor\0", RemoteCursorShape::Text),
                (b"IBeamCursorForVerticalLayout\0", RemoteCursorShape::Text),
                (b"pointingHandCursor\0", RemoteCursorShape::Pointer),
                (b"openHandCursor\0", RemoteCursorShape::Grab),
                (b"closedHandCursor\0", RemoteCursorShape::Grabbing),
                (b"crosshairCursor\0", RemoteCursorShape::Crosshair),
                (
                    b"operationNotAllowedCursor\0",
                    RemoteCursorShape::NotAllowed,
                ),
                (b"columnResizeCursor\0", RemoteCursorShape::ResizeCol),
                (b"rowResizeCursor\0", RemoteCursorShape::ResizeRow),
                (b"resizeLeftRightCursor\0", RemoteCursorShape::ResizeCol),
                (b"resizeUpDownCursor\0", RemoteCursorShape::ResizeRow),
                (b"resizeLeftCursor\0", RemoteCursorShape::ResizeEW),
                (b"resizeRightCursor\0", RemoteCursorShape::ResizeEW),
                (b"resizeUpCursor\0", RemoteCursorShape::ResizeNS),
                (b"resizeDownCursor\0", RemoteCursorShape::ResizeNS),
                (
                    b"_windowResizeEastWestCursor\0",
                    RemoteCursorShape::ResizeEW,
                ),
                (b"_windowResizeEastCursor\0", RemoteCursorShape::ResizeEW),
                (b"_windowResizeWestCursor\0", RemoteCursorShape::ResizeEW),
                (
                    b"_windowResizeNorthSouthCursor\0",
                    RemoteCursorShape::ResizeNS,
                ),
                (b"_windowResizeNorthCursor\0", RemoteCursorShape::ResizeNS),
                (b"_windowResizeSouthCursor\0", RemoteCursorShape::ResizeNS),
                (
                    b"_windowResizeNorthWestSouthEastCursor\0",
                    RemoteCursorShape::ResizeNWSE,
                ),
                (
                    b"_windowResizeNorthWestCursor\0",
                    RemoteCursorShape::ResizeNWSE,
                ),
                (
                    b"_windowResizeSouthEastCursor\0",
                    RemoteCursorShape::ResizeNWSE,
                ),
                (
                    b"_windowResizeNorthEastSouthWestCursor\0",
                    RemoteCursorShape::ResizeNESW,
                ),
                (
                    b"_windowResizeNorthEastCursor\0",
                    RemoteCursorShape::ResizeNESW,
                ),
                (
                    b"_windowResizeSouthWestCursor\0",
                    RemoteCursorShape::ResizeNESW,
                ),
                (b"_helpCursor\0", RemoteCursorShape::Help),
            ];

            for &(sel_name, shape) in zero_arg_selectors {
                let s = sel(sel_name);
                if !s.is_null() && msg_bool_sel(ns_cursor_cls, responds_sel, s) {
                    let cur = msg_ptr0(ns_cursor_cls, s);
                    if let Some(fp) = extract_nscursor_fingerprint(cur)
                        && fp.alpha_count > 0
                    {
                        list.push((fp, shape));
                    }
                }
            }

            // macOS 15+ (`Sequoia` and newer) `frameResizeCursorFromPosition:inDirections:`
            let frame_resize_sel = sel(b"frameResizeCursorFromPosition:inDirections:\0");
            if !frame_resize_sel.is_null()
                && msg_bool_sel(ns_cursor_cls, responds_sel, frame_resize_sel)
            {
                let frame_positions: &[(usize, RemoteCursorShape)] = &[
                    (2, RemoteCursorShape::ResizeEW),
                    (8, RemoteCursorShape::ResizeEW),
                    (1, RemoteCursorShape::ResizeNS),
                    (4, RemoteCursorShape::ResizeNS),
                    (3, RemoteCursorShape::ResizeNWSE),
                    (12, RemoteCursorShape::ResizeNWSE),
                    (9, RemoteCursorShape::ResizeNESW),
                    (6, RemoteCursorShape::ResizeNESW),
                ];
                for &(pos, shape) in frame_positions {
                    for dir in [3usize, 1, 2] {
                        let cur = msg_ptr_2usize(ns_cursor_cls, frame_resize_sel, pos, dir);
                        if let Some(fp) = extract_nscursor_fingerprint(cur)
                            && fp.alpha_count > 0
                        {
                            list.push((fp, shape));
                        }
                    }
                }
            }

            // Headless `HIServices` vector cursor assets (covers `IBeam`, `Move`, `Help` even in
            // `zerotwo-daemon` where `NSApplication` is never initialized).
            for &(dir_name, shape) in &[
                (b"ibeamhorizontal\0" as &[u8], RemoteCursorShape::Text),
                (b"ibeamvertical\0", RemoteCursorShape::Text),
                (b"move\0", RemoteCursorShape::Move),
                (b"help\0", RemoteCursorShape::Help),
            ] {
                if let Some(fp) = load_hiservices_cursor_fingerprint(dir_name)
                    && fp.alpha_count > 0
                {
                    list.push((fp, shape));
                }
            }
        }
        (has_nsapp_arrow, Arc::new(list))
    }

    fn reference_catalog() -> Arc<CatalogList> {
        {
            let guard = REFERENCE_CATALOG.lock();
            if let Some((has_arrow, ref arc_list)) = *guard {
                if has_arrow {
                    return arc_list.clone();
                }
                // Check in O(1) whether `NSApplication` was initialized since our first call.
                let now_has_arrow = unsafe {
                    let c = cls(b"NSCursor\0");
                    let s = sel(b"arrowCursor\0");
                    !c.is_null() && !s.is_null() && !msg_ptr0(c, s).is_null()
                };
                if !now_has_arrow {
                    return arc_list.clone();
                }
            }
        }
        let built = build_reference_catalog();
        let out = built.1.clone();
        *REFERENCE_CATALOG.lock() = Some(built);
        out
    }

    pub(super) unsafe fn classify_nscursor_ptr(cursor: *mut c_void) -> RemoteCursorShape {
        let Some(fp) = (unsafe { extract_nscursor_fingerprint(cursor) }) else {
            return RemoteCursorShape::Default;
        };
        if fp.alpha_count == 0 {
            return RemoteCursorShape::Hidden;
        }

        let catalog = reference_catalog();
        let mut best: Option<(u32, RemoteCursorShape)> = None;
        for &(ref ref_fp, shape) in catalog.iter() {
            let dist = fp.distance_to(ref_fp);
            if best.is_none_or(|(b_dist, _)| dist < b_dist) {
                best = Some((dist, shape));
                if dist == 0 {
                    return shape;
                }
            }
        }
        if let Some((dist, shape)) = best
            && dist <= 130
        {
            return shape;
        }

        let mask = fp.to_bool_mask();
        let hx = (fp.norm_hx * (GRID as f64)).round() as i32;
        let hy = (fp.norm_hy * (GRID as f64)).round() as i32;
        classify_cursor_silhouette(GRID as u32, GRID as u32, hx, hy, &mask)
    }

    static SEED_CACHE: Mutex<Option<(i32, RemoteCursorShape)>> = Mutex::new(None);

    pub(super) fn query_macos_cursor_shape() -> RemoteCursorShape {
        let seed = unsafe { CGSCurrentCursorSeed() };
        if let Some((cached_seed, cached_shape)) = *SEED_CACHE.lock()
            && cached_seed == seed
        {
            return cached_shape;
        }

        let _pool = AutoreleasePool::new();
        let shape = unsafe {
            let ns_cursor_cls = cls(b"NSCursor\0");
            if ns_cursor_cls.is_null() {
                RemoteCursorShape::Default
            } else {
                let sys_sel = sel(b"currentSystemCursor\0");
                if !sys_sel.is_null()
                    && msg_bool_sel(ns_cursor_cls, sel(b"respondsToSelector:\0"), sys_sel)
                {
                    let cur = msg_ptr0(ns_cursor_cls, sys_sel);
                    if cur.is_null() {
                        RemoteCursorShape::Default
                    } else {
                        classify_nscursor_ptr(cur)
                    }
                } else {
                    RemoteCursorShape::Default
                }
            }
        };

        *SEED_CACHE.lock() = Some((seed, shape));
        shape
    }

    #[cfg(test)]
    pub(super) fn test_classify_selector(sel_name: &[u8]) -> Option<RemoteCursorShape> {
        let _pool = AutoreleasePool::new();
        unsafe {
            let ns_cursor_cls = cls(b"NSCursor\0");
            if ns_cursor_cls.is_null() {
                return None;
            }
            let s = sel(sel_name);
            if s.is_null() || !msg_bool_sel(ns_cursor_cls, sel(b"respondsToSelector:\0"), s) {
                return None;
            }
            let cur = msg_ptr0(ns_cursor_cls, s);
            if cur.is_null() {
                return None;
            }
            Some(classify_nscursor_ptr(cur))
        }
    }

    #[cfg(test)]
    pub(super) fn test_classify_selector_pure_geometry(
        sel_name: &[u8],
    ) -> Option<RemoteCursorShape> {
        let _pool = AutoreleasePool::new();
        unsafe {
            let ns_cursor_cls = cls(b"NSCursor\0");
            if ns_cursor_cls.is_null() {
                return None;
            }
            let s = sel(sel_name);
            if s.is_null() || !msg_bool_sel(ns_cursor_cls, sel(b"respondsToSelector:\0"), s) {
                return None;
            }
            let cur = msg_ptr0(ns_cursor_cls, s);
            let fp = extract_nscursor_fingerprint(cur)?;
            let mask = fp.to_bool_mask();
            let hx = (fp.norm_hx * (GRID as f64)).round() as i32;
            let hy = (fp.norm_hy * (GRID as f64)).round() as i32;
            Some(classify_cursor_silhouette(
                GRID as u32,
                GRID as u32,
                hx,
                hy,
                &mask,
            ))
        }
    }

    #[cfg(test)]
    pub(super) fn test_classify_frame_resize(pos: usize, dir: usize) -> Option<RemoteCursorShape> {
        let _pool = AutoreleasePool::new();
        unsafe {
            let ns_cursor_cls = cls(b"NSCursor\0");
            if ns_cursor_cls.is_null() {
                return None;
            }
            let s = sel(b"frameResizeCursorFromPosition:inDirections:\0");
            if s.is_null() || !msg_bool_sel(ns_cursor_cls, sel(b"respondsToSelector:\0"), s) {
                return None;
            }
            let cur = msg_ptr_2usize(ns_cursor_cls, s, pos, dir);
            if cur.is_null() {
                return None;
            }
            Some(classify_nscursor_ptr(cur))
        }
    }

    #[cfg(test)]
    pub(super) fn test_classify_frame_resize_pure_geometry(
        pos: usize,
        dir: usize,
    ) -> Option<RemoteCursorShape> {
        let _pool = AutoreleasePool::new();
        unsafe {
            let ns_cursor_cls = cls(b"NSCursor\0");
            if ns_cursor_cls.is_null() {
                return None;
            }
            let s = sel(b"frameResizeCursorFromPosition:inDirections:\0");
            if s.is_null() || !msg_bool_sel(ns_cursor_cls, sel(b"respondsToSelector:\0"), s) {
                return None;
            }
            let cur = msg_ptr_2usize(ns_cursor_cls, s, pos, dir);
            let fp = extract_nscursor_fingerprint(cur)?;
            let mask = fp.to_bool_mask();
            let hx = (fp.norm_hx * (GRID as f64)).round() as i32;
            let hy = (fp.norm_hy * (GRID as f64)).round() as i32;
            Some(classify_cursor_silhouette(
                GRID as u32,
                GRID as u32,
                hx,
                hy,
                &mask,
            ))
        }
    }

    #[cfg(test)]
    pub(super) fn test_classify_hiservices_pure_geometry(
        dir_name: &[u8],
    ) -> Option<RemoteCursorShape> {
        let _pool = AutoreleasePool::new();
        let fp = unsafe { load_hiservices_cursor_fingerprint(dir_name) }?;
        let mask = fp.to_bool_mask();
        let hx = (fp.norm_hx * (GRID as f64)).round() as i32;
        let hy = (fp.norm_hy * (GRID as f64)).round() as i32;
        Some(classify_cursor_silhouette(
            GRID as u32,
            GRID as u32,
            hx,
            hy,
            &mask,
        ))
    }
}

// ===========================================================================
// Windows Global System Cursor Classifier (`GetCursorInfo` + `IDC_*` + DIB)
// ===========================================================================

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use std::sync::OnceLock;

    use parking_lot::Mutex;
    use zerotwo_proto::RemoteCursorShape;

    use super::{classify_cursor_silhouette, decode_win32_cursor_mask};

    type Hcursor = *mut c_void;
    type Hbitmap = *mut c_void;
    type Hdc = *mut c_void;
    type Hgdiobj = *mut c_void;
    type Bool = i32;

    const CURSOR_SHOWING: u32 = 0x0000_0001;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    const MAX_CUSTOM_CURSOR_CACHE: usize = 128;

    const IDC_ARROW: usize = 32512;
    const IDC_IBEAM: usize = 32513;
    const IDC_WAIT: usize = 32514;
    const IDC_CROSS: usize = 32515;
    const IDC_UPARROW: usize = 32516;
    const IDC_SIZENWSE: usize = 32642;
    const IDC_SIZENESW: usize = 32643;
    const IDC_SIZEWE: usize = 32644;
    const IDC_SIZENS: usize = 32645;
    const IDC_SIZEALL: usize = 32646;
    const IDC_NO: usize = 32648;
    const IDC_HAND: usize = 32649;
    const IDC_APPSTARTING: usize = 32650;
    const IDC_HELP: usize = 32651;
    const IDC_PIN: usize = 32671;
    const IDC_PERSON: usize = 32672;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct CursorInfo {
        cb_size: u32,
        flags: u32,
        h_cursor: Hcursor,
        pt_screen_pos: Point,
    }

    #[repr(C)]
    struct IconInfo {
        f_icon: Bool,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: Hbitmap,
        hbm_color: Hbitmap,
    }

    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetCursorPos(point: *mut Point) -> Bool;
        fn GetCursorInfo(pci: *mut CursorInfo) -> Bool;
        fn LoadCursorW(h_instance: *mut c_void, lp_cursor_name: *const u16) -> Hcursor;
        fn GetIconInfo(h_icon: Hcursor, piconinfo: *mut IconInfo) -> Bool;
    }

    pub(super) fn position() -> Option<(i32, i32)> {
        let mut pt = Point { x: 0, y: 0 };
        (unsafe { GetCursorPos(&mut pt) } != 0).then_some((pt.x, pt.y))
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
        fn DeleteDC(hdc: Hdc) -> Bool;
        fn DeleteObject(ho: Hgdiobj) -> Bool;
        fn GetObjectW(h: Hgdiobj, c: i32, pv: *mut c_void) -> i32;
        fn GetDIBits(
            hdc: Hdc,
            hbm: Hbitmap,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut c_void,
            lpbmi: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
    }

    /// Unconditional RAII guard freeing GDI `HBITMAP` handles returned by `GetIconInfo`.
    struct GdiBitmapGuard(Hbitmap);

    impl Drop for GdiBitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DeleteObject(self.0);
                }
            }
        }
    }

    /// Unconditional RAII guard freeing temporary memory `HDC`.
    struct GdiDcGuard(Hdc);

    impl Drop for GdiDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DeleteDC(self.0);
                }
            }
        }
    }

    static STOCK_CURSORS: OnceLock<Vec<(usize, RemoteCursorShape)>> = OnceLock::new();
    static LAST_HCURSOR: Mutex<Option<(usize, RemoteCursorShape)>> = Mutex::new(None);
    static CUSTOM_CACHE: OnceLock<Mutex<HashMap<usize, RemoteCursorShape>>> = OnceLock::new();

    fn stock_cursor_table() -> &'static [(usize, RemoteCursorShape)] {
        STOCK_CURSORS.get_or_init(|| {
            let mappings: &[(usize, RemoteCursorShape)] = &[
                (IDC_ARROW, RemoteCursorShape::Default),
                (IDC_HAND, RemoteCursorShape::Pointer),
                (IDC_IBEAM, RemoteCursorShape::Text),
                (IDC_SIZEWE, RemoteCursorShape::ResizeEW),
                (IDC_SIZENS, RemoteCursorShape::ResizeNS),
                (IDC_SIZENWSE, RemoteCursorShape::ResizeNWSE),
                (IDC_SIZENESW, RemoteCursorShape::ResizeNESW),
                (IDC_SIZEALL, RemoteCursorShape::Move),
                (IDC_CROSS, RemoteCursorShape::Crosshair),
                (IDC_NO, RemoteCursorShape::NotAllowed),
                (IDC_WAIT, RemoteCursorShape::Wait),
                (IDC_APPSTARTING, RemoteCursorShape::Progress),
                (IDC_HELP, RemoteCursorShape::Help),
                (IDC_UPARROW, RemoteCursorShape::Default),
                (IDC_PIN, RemoteCursorShape::Pointer),
                (IDC_PERSON, RemoteCursorShape::Pointer),
            ];
            let mut out = Vec::with_capacity(mappings.len());
            for &(res_id, shape) in mappings {
                // SAFETY: `MAKEINTRESOURCEW(res_id)` passes standard integer cursor IDs with null HINSTANCE.
                let h = unsafe { LoadCursorW(null_mut(), res_id as *const u16) };
                if !h.is_null() {
                    out.push((h as usize, shape));
                }
            }
            out
        })
    }

    unsafe fn read_hbitmap_bgra32(hdc: Hdc, hbm: Hbitmap) -> Option<(u32, u32, u16, Vec<u32>)> {
        if hbm.is_null() {
            return None;
        }
        let mut bm = Bitmap {
            bm_type: 0,
            bm_width: 0,
            bm_height: 0,
            bm_width_bytes: 0,
            bm_planes: 0,
            bm_bits_pixel: 0,
            bm_bits: null_mut(),
        };
        let got = unsafe {
            GetObjectW(
                hbm,
                size_of::<Bitmap>() as i32,
                (&raw mut bm).cast::<c_void>(),
            )
        };
        if got == 0 || bm.bm_width <= 0 || bm.bm_height <= 0 || bm.bm_width > 256 || bm.bm_height > 512 {
            return None;
        }
        let w = bm.bm_width as u32;
        let h = bm.bm_height as u32;
        let bpp = bm.bm_bits_pixel;
        let mut pixels = vec![0u32; (w as usize) * (h as usize)];
        let mut bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: w as i32,
                // Negative height requests top-down scanlines (row 0 = top of cursor).
                bi_height: -(h as i32),
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: (pixels.len() * 4) as u32,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        };
        let lines = unsafe {
            GetDIBits(
                hdc,
                hbm,
                0,
                h,
                pixels.as_mut_ptr().cast::<c_void>(),
                &raw mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if lines <= 0 {
            return None;
        }
        Some((w, h, bpp, pixels))
    }

    fn inspect_custom_hcursor(h_cursor: Hcursor) -> RemoteCursorShape {
        let mut info = IconInfo {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask: null_mut(),
            hbm_color: null_mut(),
        };
        if unsafe { GetIconInfo(h_cursor, &raw mut info) } == 0 {
            return RemoteCursorShape::Default;
        }
        // Unconditionally release both GDI bitmaps on scope exit!
        let _mask_guard = GdiBitmapGuard(info.hbm_mask);
        let _color_guard = GdiBitmapGuard(info.hbm_color);

        let hdc = unsafe { CreateCompatibleDC(null_mut()) };
        if hdc.is_null() {
            return RemoteCursorShape::Default;
        }
        let _dc_guard = GdiDcGuard(hdc);

        let hx = info.x_hotspot as i32;
        let hy = info.y_hotspot as i32;

        let color_buf = if !info.hbm_color.is_null() {
            unsafe { read_hbitmap_bgra32(hdc, info.hbm_color) }
        } else {
            None
        };
        let mask_buf = if !info.hbm_mask.is_null() {
            unsafe { read_hbitmap_bgra32(hdc, info.hbm_mask) }
        } else {
            None
        };

        let color_bpp = color_buf.as_ref().map_or(0, |c| c.2);
        let color_ref = color_buf
            .as_ref()
            .map(|(w, h, _, px)| (*w, *h, px.as_slice()));
        let mask_ref = mask_buf
            .as_ref()
            .map(|(w, h, _, px)| (*w, *h, px.as_slice()));

        if let Some((w, h, visible)) = decode_win32_cursor_mask(color_bpp, color_ref, mask_ref) {
            return classify_cursor_silhouette(w, h, hx, hy, &visible);
        }

        RemoteCursorShape::Default
    }

    pub(super) fn query_windows_cursor_shape() -> RemoteCursorShape {
        let mut ci = CursorInfo {
            cb_size: size_of::<CursorInfo>() as u32,
            flags: 0,
            h_cursor: null_mut(),
            pt_screen_pos: Point { x: 0, y: 0 },
        };
        if unsafe { GetCursorInfo(&raw mut ci) } == 0 {
            return RemoteCursorShape::Default;
        }
        // Covers both `flags == 0` (cursor hidden) and `CURSOR_SUPPRESSED` (`0x02`, Win10/11 touch/pen).
        if (ci.flags & CURSOR_SHOWING) == 0 || ci.h_cursor.is_null() {
            return RemoteCursorShape::Hidden;
        }

        let key = ci.h_cursor as usize;
        if let Some((last_key, last_shape)) = *LAST_HCURSOR.lock()
            && last_key == key
        {
            return last_shape;
        }

        for &(stock_key, shape) in stock_cursor_table() {
            if stock_key == key {
                *LAST_HCURSOR.lock() = Some((key, shape));
                return shape;
            }
        }

        let cache_mutex = CUSTOM_CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(32)));
        if let Some(&cached) = cache_mutex.lock().get(&key) {
            *LAST_HCURSOR.lock() = Some((key, cached));
            return cached;
        }

        let classified = inspect_custom_hcursor(ci.h_cursor);
        {
            let mut guard = cache_mutex.lock();
            if guard.len() >= MAX_CUSTOM_CURSOR_CACHE {
                guard.clear();
            }
            guard.insert(key, classified);
        }
        *LAST_HCURSOR.lock() = Some((key, classified));
        classified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plot(mask: &mut [bool], w: usize, x: i32, y: i32) {
        let h = mask.len() / w;
        if x >= 0 && y >= 0 && (x as usize) < w && (y as usize) < h {
            mask[(y as usize) * w + (x as usize)] = true;
        }
    }

    #[test]
    fn cursor_silhouette_classifier_identifies_resize_arrows_text_pointer_move_cross_and_hidden() {
        const W: usize = 32;
        const H: usize = 32;

        // 1. Blank transparent cursor -> Hidden
        let blank = vec![false; W * H];
        assert_eq!(
            classify_cursor_silhouette(32, 32, 0, 0, &blank),
            RemoteCursorShape::Hidden
        );

        // 2. Classic top-left Arrow -> Default
        let mut arrow = vec![false; W * H];
        for y in 2..20 {
            let span = ((y - 2) * 3 / 4).min(11);
            for x in 2..=(2 + span) {
                plot(&mut arrow, W, x, y);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 2, 2, &arrow),
            RemoteCursorShape::Default
        );

        // 3. Pointing Hand (index fingertip at top x=12, wider palm below) -> Pointer
        let mut hand = vec![false; W * H];
        for y in 3..14 {
            for x in 11..=14 {
                plot(&mut hand, W, x, y);
            }
        }
        for y in 14..27 {
            for x in 7..=22 {
                plot(&mut hand, W, x, y);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 12, 3, &hand),
            RemoteCursorShape::Pointer
        );

        // 4. Horizontal double-headed window resize arrow (`↔`) -> ResizeEW
        let mut ew = vec![false; W * H];
        for x in 3..=28 {
            for y in 15..=16 {
                plot(&mut ew, W, x, y);
            }
        }
        for d in 0..=5 {
            for y in (15 - d)..=(16 + d) {
                plot(&mut ew, W, 3 + d, y);
                plot(&mut ew, W, 28 - d, y);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &ew),
            RemoteCursorShape::ResizeEW
        );

        // 5. Vertical double-headed window resize arrow (`↕`) -> ResizeNS
        let mut ns = vec![false; W * H];
        for y in 3..=28 {
            for x in 15..=16 {
                plot(&mut ns, W, x, y);
            }
        }
        for d in 0..=5 {
            for x in (15 - d)..=(16 + d) {
                plot(&mut ns, W, x, 3 + d);
                plot(&mut ns, W, x, 28 - d);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &ns),
            RemoteCursorShape::ResizeNS
        );

        // 6. Text I-beam (top & bottom serifs + thin vertical stem) -> Text
        let mut ibeam = vec![false; W * H];
        for x in 12..=20 {
            plot(&mut ibeam, W, x, 4);
            plot(&mut ibeam, W, x, 5);
            plot(&mut ibeam, W, x, 26);
            plot(&mut ibeam, W, x, 27);
        }
        for y in 5..=26 {
            plot(&mut ibeam, W, 16, y);
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &ibeam),
            RemoteCursorShape::Text
        );

        // 7. Northwest-Southeast diagonal double arrow (`\`) -> ResizeNWSE
        let mut nwse = vec![false; W * H];
        for t in 5..=26 {
            for dx in -1..=1 {
                plot(&mut nwse, W, t + dx, t);
            }
        }
        for k in 0..=5 {
            plot(&mut nwse, W, 5 + k, 5);
            plot(&mut nwse, W, 5, 5 + k);
            plot(&mut nwse, W, 26 - k, 26);
            plot(&mut nwse, W, 26, 26 - k);
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &nwse),
            RemoteCursorShape::ResizeNWSE
        );

        // 8. Northeast-Southwest diagonal double arrow (`/`) -> ResizeNESW
        let mut nesw = vec![false; W * H];
        for t in 5..=26 {
            for dx in -1..=1 {
                plot(&mut nesw, W, (31 - t) + dx, t);
            }
        }
        for k in 0..=5 {
            plot(&mut nesw, W, 26 - k, 5);
            plot(&mut nesw, W, 26, 5 + k);
            plot(&mut nesw, W, 5 + k, 26);
            plot(&mut nesw, W, 5, 26 - k);
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &nesw),
            RemoteCursorShape::ResizeNESW
        );

        // 9. 4-Way Move (`✥`) vs thin Crosshair (`+`) vs Column Splitter (`←|→`)
        let mut cross = vec![false; W * H];
        for i in 5..=26 {
            plot(&mut cross, W, 16, i);
            plot(&mut cross, W, i, 16);
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &cross),
            RemoteCursorShape::Crosshair
        );

        let mut move_cur = cross.clone();
        for d in 0..=4 {
            for off in -d..=d {
                plot(&mut move_cur, W, 16 + off, 5 + d);
                plot(&mut move_cur, W, 16 + off, 26 - d);
                plot(&mut move_cur, W, 5 + d, 16 + off);
                plot(&mut move_cur, W, 26 - d, 16 + off);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &move_cur),
            RemoteCursorShape::Move
        );

        let mut col_split = vec![false; W * H];
        for y in 4..=27 {
            plot(&mut col_split, W, 15, y);
            plot(&mut col_split, W, 16, y);
        }
        for x in 5..=26 {
            plot(&mut col_split, W, x, 15);
            plot(&mut col_split, W, x, 16);
        }
        for d in 0..=4 {
            for off in -d..=d {
                plot(&mut col_split, W, 5 + d, 16 + off);
                plot(&mut col_split, W, 26 - d, 16 + off);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(32, 32, 16, 16, &col_split),
            RemoteCursorShape::ResizeCol
        );

        // 10. Tight-cropped non-square resize bitmaps (e.g. 24x10 `ew-resize`, 10x24 `ns-resize`)
        let mut tight_ew = vec![false; 24 * 10];
        for x in 1..=22 {
            plot(&mut tight_ew, 24, x, 4);
            plot(&mut tight_ew, 24, x, 5);
        }
        for d in 0..=3 {
            for y in (4 - d)..=(5 + d) {
                plot(&mut tight_ew, 24, 1 + d, y);
                plot(&mut tight_ew, 24, 22 - d, y);
            }
        }
        assert_eq!(
            classify_cursor_silhouette(24, 10, 12, 5, &tight_ew),
            RemoteCursorShape::ResizeEW
        );
    }

    #[test]
    fn win32_dib_cursor_mask_decoder_handles_argb_opaque_0xff_ddb_masked_and_monochrome() {
        const W: usize = 32;
        const H: usize = 32;
        let mut ew_mask = vec![false; W * H];
        for x in 3..=28 {
            for y in 15..=16 {
                plot(&mut ew_mask, W, x, y);
            }
        }
        for d in 0..=5 {
            for y in (15 - d)..=(16 + d) {
                plot(&mut ew_mask, W, 3 + d, y);
                plot(&mut ew_mask, W, 28 - d, y);
            }
        }

        // Case 1: 32bpp ARGB per-pixel alpha cursor
        let argb: Vec<u32> = ew_mask
            .iter()
            .map(|&vis| if vis { 0xFF00_0000 } else { 0x0000_0000 })
            .collect();
        let (w1, h1, vis1) =
            decode_win32_cursor_mask(32, Some((32, 32, &argb)), None).expect("32bpp ARGB");
        assert_eq!(
            classify_cursor_silhouette(w1, h1, 16, 16, &vis1),
            RemoteCursorShape::ResizeEW
        );

        // Case 2: Win32 GDI 24bpp/32bpp opaque-alpha (`0xFF` on ALL pixels!) masked cursor where
        // background is masked out ONLY by `hbmMask` (`AND = 0x00FFFFFF`, `XOR = 0xFF000000`).
        let opaque_alpha_color: Vec<u32> = ew_mask
            .iter()
            .map(|&vis| if vis { 0xFFFF_FFFF } else { 0xFF00_0000 })
            .collect();
        let and_mask: Vec<u32> = ew_mask
            .iter()
            .map(|&vis| if vis { 0x0000_0000 } else { 0x00FF_FFFF })
            .collect();
        for bpp in [24u16, 32u16] {
            let (w2, h2, vis2) = decode_win32_cursor_mask(
                bpp,
                Some((32, 32, &opaque_alpha_color)),
                Some((32, 32, &and_mask)),
            )
            .expect("opaque-0xFF masked DDB");
            assert_eq!(
                classify_cursor_silhouette(w2, h2, 16, 16, &vis2),
                RemoteCursorShape::ResizeEW,
                "opaque-0xFF DDB with bpp={bpp} must use AND mask instead of solid square alpha"
            );
        }

        // Case 3: Monochrome `hbmColor == NULL` (`32 x 64` stacked AND + XOR mask)
        let mut mono_2h = and_mask.clone();
        mono_2h.extend(
            ew_mask
                .iter()
                .map(|&vis| if vis { 0x00FF_FFFF } else { 0x0000_0000 }),
        );
        let (w3, h3, vis3) =
            decode_win32_cursor_mask(0, None, Some((32, 64, &mono_2h))).expect("monochrome 2*H");
        assert_eq!((w3, h3), (32, 32));
        assert_eq!(
            classify_cursor_silhouette(w3, h3, 16, 16, &vis3),
            RemoteCursorShape::ResizeEW
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_live_nscursor_system_and_window_border_resize_classification() {
        // Live system cursor query must never crash or misclassify as an invalid variant
        let _live = query_system_cursor_shape();

        // Standard public AppKit NSCursor singletons (note: `arrowCursor`/`IBeamCursor` require
        // `NSApplication`, whereas pointingHand/openHand/closedHand/crosshair/notAllowed always exist)
        let mut tested_public = 0usize;
        let required: &[(&[u8], RemoteCursorShape)] = &[
            (b"arrowCursor\0", RemoteCursorShape::Default),
            (b"IBeamCursor\0", RemoteCursorShape::Text),
            (b"pointingHandCursor\0", RemoteCursorShape::Pointer),
            (b"openHandCursor\0", RemoteCursorShape::Grab),
            (b"closedHandCursor\0", RemoteCursorShape::Grabbing),
            (b"crosshairCursor\0", RemoteCursorShape::Crosshair),
            (
                b"operationNotAllowedCursor\0",
                RemoteCursorShape::NotAllowed,
            ),
        ];
        for &(sel_name, expected) in required {
            if let Some(actual) = macos_impl::test_classify_selector(sel_name) {
                tested_public += 1;
                assert_eq!(
                    actual,
                    expected,
                    "NSCursor selector {:?} misclassified",
                    std::str::from_utf8(sel_name)
                );
            }
        }
        assert!(
            tested_public >= 5,
            "expected at least 5 live public AppKit NSCursor singletons, got {tested_public}"
        );

        // Private AppKit window-border resize cursors used by Safari / Chrome / Finder
        let mut tested_private_resize = 0usize;
        let private_resize: &[(&[u8], RemoteCursorShape)] = &[
            (
                b"_windowResizeEastWestCursor\0",
                RemoteCursorShape::ResizeEW,
            ),
            (
                b"_windowResizeNorthSouthCursor\0",
                RemoteCursorShape::ResizeNS,
            ),
            (
                b"_windowResizeNorthWestSouthEastCursor\0",
                RemoteCursorShape::ResizeNWSE,
            ),
            (
                b"_windowResizeNorthEastSouthWestCursor\0",
                RemoteCursorShape::ResizeNESW,
            ),
        ];
        for &(sel_name, expected) in private_resize {
            if let Some(actual) = macos_impl::test_classify_selector(sel_name) {
                tested_private_resize += 1;
                assert_eq!(
                    actual,
                    expected,
                    "macOS window-border cursor {:?} misclassified",
                    std::str::from_utf8(sel_name)
                );
            }
            if let Some(geo) = macos_impl::test_classify_selector_pure_geometry(sel_name) {
                assert_eq!(
                    geo,
                    expected,
                    "pure geometry classifier misclassified real OS resize bitmap {:?}",
                    std::str::from_utf8(sel_name)
                );
            }
        }
        assert_eq!(
            tested_private_resize, 4,
            "all 4 macOS window-border resize cursors must be tested live"
        );

        // Verify pure geometry classifier directly on real OS `HIServices` IBeam & Move vector assets
        // (guaranteed non-null even in headless `cargo test` / `zerotwo-daemon` without `NSApplication`!)
        for &(dir_name, expected) in &[
            (b"ibeamhorizontal\0" as &[u8], RemoteCursorShape::Text),
            (b"move\0", RemoteCursorShape::Move),
        ] {
            if let Some(geo) = macos_impl::test_classify_hiservices_pure_geometry(dir_name) {
                assert_eq!(
                    geo,
                    expected,
                    "pure geometry classifier misclassified real macOS HIServices asset {:?}",
                    std::str::from_utf8(dir_name)
                );
            }
        }

        // Verify pure geometry classifier on real OS Arrow (via currentSystemCursor / arrowCursor) & Pointer
        assert_eq!(
            macos_impl::test_classify_selector_pure_geometry(b"pointingHandCursor\0"),
            Some(RemoteCursorShape::Pointer)
        );

        // Verify macOS 15+ public `frameResizeCursorFromPosition:inDirections:` edges & corners
        // across BOTH catalog lookup AND pure silhouette geometry!
        for &(pos, expected) in &[
            (2usize, RemoteCursorShape::ResizeEW), // Left
            (8, RemoteCursorShape::ResizeEW),      // Right
            (1, RemoteCursorShape::ResizeNS),      // Top
            (4, RemoteCursorShape::ResizeNS),      // Bottom
            (3, RemoteCursorShape::ResizeNWSE),    // TopLeft
            (12, RemoteCursorShape::ResizeNWSE),   // BottomRight
            (9, RemoteCursorShape::ResizeNESW),    // TopRight
            (6, RemoteCursorShape::ResizeNESW),    // BottomLeft
        ] {
            if let Some(actual) = macos_impl::test_classify_frame_resize(pos, 3) {
                assert_eq!(
                    actual, expected,
                    "macOS 15+ frameResizeCursor(pos={pos}) misclassified"
                );
            }
            if let Some(geo) = macos_impl::test_classify_frame_resize_pure_geometry(pos, 3) {
                assert_eq!(
                    geo, expected,
                    "pure geometry misclassified macOS 15+ frameResizeCursor(pos={pos})"
                );
            }
        }
    }
}
