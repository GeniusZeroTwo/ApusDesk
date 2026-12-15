//! Cross-platform sub-millisecond capture pacing, Windows high-resolution waitable timers,
//! and macOS App Nap / latency-critical `NSProcessInfo` activity & Darwin thread QoS scheduling.

use std::time::Instant;

use parking_lot::{Condvar, Mutex};

/// Interruptible high-precision frame pacer for the `apus-cap` capture loop.
///
/// - On Windows, uses `CreateWaitableTimerExW(..., CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, ...)`
///   paired with an interrupt Win32 Event (`WaitForMultipleObjects`) to eliminate the default
///   15.6ms scheduler sleep quantum jitter while preserving `<0.1ms` early wakeup on PLI/stop.
///   Falls back safely to a standard waitable timer or `Condvar::wait_until` if unsupported.
/// - On macOS / Linux, uses `Condvar::wait_until` (paired with `NSActivityLatencyCritical` +
///   `QOS_CLASS_USER_INTERACTIVE` on macOS, which disables timer coalescing in XNU).
pub struct FramePacer {
    #[cfg(windows)]
    win: Option<WinHighResPacer>,
    fallback_lock: Mutex<u64>,
    fallback_cvar: Condvar,
}

#[cfg(windows)]
struct WinHighResPacer {
    timer: windows::Win32::Foundation::HANDLE,
    wake_event: windows::Win32::Foundation::HANDLE,
    high_resolution: bool,
}

#[cfg(windows)]
// SAFETY: Win32 kernel waitable timer and event `HANDLE`s are process-wide thread-safe kernel
// objects synchronized via `SetWaitableTimer`, `SetEvent`, and `WaitForMultipleObjects`.
unsafe impl Send for WinHighResPacer {}
#[cfg(windows)]
unsafe impl Sync for WinHighResPacer {}

#[cfg(windows)]
impl WinHighResPacer {
    fn try_new() -> Option<Self> {
        use windows::Win32::System::Threading::{
            CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateEventW, CreateWaitableTimerExW,
            TIMER_ALL_ACCESS,
        };
        use windows::core::PCWSTR;

        unsafe {
            let wake_event = CreateEventW(None, false, false, PCWSTR::null()).ok()?;
            if wake_event.is_invalid() {
                return None;
            }
            let (timer, high_resolution) = match CreateWaitableTimerExW(
                None,
                PCWSTR::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS.0,
            ) {
                Ok(h) if !h.is_invalid() => (h, true),
                _ => match CreateWaitableTimerExW(None, PCWSTR::null(), 0, TIMER_ALL_ACCESS.0) {
                    Ok(h) if !h.is_invalid() => (h, false),
                    _ => {
                        let _ = windows::Win32::Foundation::CloseHandle(wake_event);
                        return None;
                    }
                },
            };
            Some(Self {
                timer,
                wake_event,
                high_resolution,
            })
        }
    }

    fn wait_until(&self, deadline: Instant) -> bool {
        use windows::Win32::System::Threading::{SetWaitableTimer, WaitForMultipleObjects};

        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let dur = deadline - now;
        // Negative 100ns relative due time.
        let ticks_100ns = (dur.as_nanos() / 100).clamp(1, i64::MAX as u128) as i64;
        let due_time = -ticks_100ns;
        let max_ms = (dur.as_millis().min(5_000) as u32).saturating_add(25);
        unsafe {
            if SetWaitableTimer(self.timer, &due_time, 0, None, None, false).is_err() {
                return false;
            }
            let handles = [self.timer, self.wake_event];
            let _ = WaitForMultipleObjects(&handles, false, max_ms);
            true
        }
    }

    fn wake(&self) {
        unsafe {
            let _ = windows::Win32::System::Threading::SetEvent(self.wake_event);
        }
    }
}

#[cfg(windows)]
impl Drop for WinHighResPacer {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.timer);
            let _ = windows::Win32::Foundation::CloseHandle(self.wake_event);
        }
    }
}

impl Default for FramePacer {
    fn default() -> Self {
        Self::new()
    }
}

impl FramePacer {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            win: WinHighResPacer::try_new(),
            fallback_lock: Mutex::new(0),
            fallback_cvar: Condvar::new(),
        }
    }

    pub fn is_high_resolution(&self) -> bool {
        #[cfg(windows)]
        {
            self.win.as_ref().is_some_and(|w| w.high_resolution)
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    /// Sleep until `deadline` or until `wake()` is invoked.
    pub fn wait_until(&self, deadline: Instant) {
        if Instant::now() >= deadline {
            return;
        }
        #[cfg(windows)]
        if let Some(win) = &self.win
            && win.wait_until(deadline)
        {
            return;
        }
        let mut guard = self.fallback_lock.lock();
        let _ = self.fallback_cvar.wait_until(&mut guard, deadline);
    }

    /// Interrupt an in-progress `wait_until` immediately (e.g. on PLI keyframe request or stop).
    pub fn wake(&self) {
        #[cfg(windows)]
        if let Some(win) = &self.win {
            win.wake();
        }
        let mut guard = self.fallback_lock.lock();
        *guard = guard.wrapping_add(1);
        drop(guard);
        self.fallback_cvar.notify_all();
    }
}

// ---------------------------------------------------------------------------
// macOS NSProcessInfo Latency-Critical Activity Guard & Darwin Thread QoS
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos_sched {
    use std::ffi::c_void;
    use std::mem::transmute;
    use std::ptr;

    // `<Foundation/NSProcessInfo.h>`:
    // NSActivityUserInitiated   = 0x00FFFFFFULL
    // NSActivityLatencyCritical = 0xFF00000000ULL
    const NS_ACTIVITY_USER_INITIATED: u64 = 0x00FF_FFFF;
    const NS_ACTIVITY_LATENCY_CRITICAL: u64 = 0x00FF_0000_0000;
    const NS_ACTIVITY_LIVE_STREAM_OPTS: u64 =
        NS_ACTIVITY_USER_INITIATED | NS_ACTIVITY_LATENCY_CRITICAL;

    // `<sys/qos.h>`:
    pub(super) const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
    pub(super) const QOS_CLASS_USER_INITIATED: u32 = 0x19;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const i8) -> *const c_void;
        fn sel_registerName(str: *const i8) -> *const c_void;
        fn objc_msgSend();
        fn objc_retain(obj: *mut c_void) -> *mut c_void;
        fn objc_release(obj: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

    unsafe extern "C" {
        pub(super) fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32)
        -> i32;
    }

    type MsgProcessInfo = unsafe extern "C" fn(*const c_void, *const c_void) -> *mut c_void;
    type MsgBeginActivity =
        unsafe extern "C" fn(*mut c_void, *const c_void, u64, *const c_void) -> *mut c_void;
    type MsgEndActivity = unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void);

    pub(super) fn begin_latency_critical_activity(reason: &str) -> *mut c_void {
        unsafe {
            let cls = objc_getClass(c"NSProcessInfo".as_ptr());
            if cls.is_null() {
                return ptr::null_mut();
            }
            let sel_proc = sel_registerName(c"processInfo".as_ptr());
            let msg_proc: MsgProcessInfo = transmute(objc_msgSend as *const ());
            let proc_info = msg_proc(cls, sel_proc);
            if proc_info.is_null() {
                return ptr::null_mut();
            }

            let reason_cf = CFStringCreateWithBytes(
                ptr::null(),
                reason.as_ptr(),
                reason.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            );
            if reason_cf.is_null() {
                return ptr::null_mut();
            }

            let sel_begin = sel_registerName(c"beginActivityWithOptions:reason:".as_ptr());
            let msg_begin: MsgBeginActivity = transmute(objc_msgSend as *const ());
            let token = msg_begin(proc_info, sel_begin, NS_ACTIVITY_LIVE_STREAM_OPTS, reason_cf);
            let retained = if token.is_null() {
                ptr::null_mut()
            } else {
                objc_retain(token)
            };
            CFRelease(reason_cf);
            retained
        }
    }

    pub(super) unsafe fn end_latency_critical_activity(token: *mut c_void) {
        if token.is_null() {
            return;
        }
        unsafe {
            let cls = objc_getClass(c"NSProcessInfo".as_ptr());
            if !cls.is_null() {
                let sel_proc = sel_registerName(c"processInfo".as_ptr());
                let msg_proc: MsgProcessInfo = transmute(objc_msgSend as *const ());
                let proc_info = msg_proc(cls, sel_proc);
                if !proc_info.is_null() {
                    let sel_end = sel_registerName(c"endActivity:".as_ptr());
                    let msg_end: MsgEndActivity = transmute(objc_msgSend as *const ());
                    msg_end(proc_info, sel_end, token);
                }
            }
            objc_release(token);
        }
    }
}

/// RAII guard holding an active `NSProcessInfo` `NSActivityUserInitiated | NSActivityLatencyCritical`
/// token on macOS for the duration of a live remote desktop stream (and releasing it immediately on
/// session end so idle daemon power draw stays zero). No-op on non-macOS platforms.
pub struct LiveStreamActivityGuard {
    #[cfg(target_os = "macos")]
    token: *mut std::ffi::c_void,
}

// SAFETY: Apple documents `NSProcessInfo` `beginActivityWithOptions:reason:` / `endActivity:`
// as thread-safe across threads, and `token` is uniquely owned and released once in `Drop`.
unsafe impl Send for LiveStreamActivityGuard {}
unsafe impl Sync for LiveStreamActivityGuard {}

impl LiveStreamActivityGuard {
    pub fn acquire(reason: &str) -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                token: macos_sched::begin_latency_critical_activity(reason),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = reason;
            Self {}
        }
    }

    pub fn is_active(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            !self.token.is_null()
        }
        #[cfg(not(target_os = "macos"))]
        {
            true
        }
    }
}

impl Drop for LiveStreamActivityGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if !self.token.is_null() {
            unsafe {
                macos_sched::end_latency_critical_activity(self.token);
            }
            self.token = std::ptr::null_mut();
        }
    }
}

/// Promote the current OS capture thread (`apus-cap`) to interactive scheduling priority
/// (`QOS_CLASS_USER_INTERACTIVE` on macOS). Returns `true` when applied (or no-op on non-macOS).
pub fn promote_capture_thread_qos() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe {
            macos_sched::pthread_set_qos_class_self_np(
                macos_sched::QOS_CLASS_USER_INTERACTIVE,
                0,
            ) == 0
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// Promote the current OS encoder thread (`apus-enc`) to user-initiated scheduling priority
/// (`QOS_CLASS_USER_INITIATED` on macOS). Returns `true` when applied (or no-op on non-macOS).
pub fn promote_encoder_thread_qos() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe {
            macos_sched::pthread_set_qos_class_self_np(macos_sched::QOS_CLASS_USER_INITIATED, 0)
                == 0
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn frame_pacer_waits_accurately_and_wakes_immediately_on_interrupt() {
        let pacer = Arc::new(FramePacer::new());
        let t0 = Instant::now();
        pacer.wait_until(t0 + Duration::from_millis(8));
        assert!(t0.elapsed() >= Duration::from_millis(6));

        // Early interrupt must wake long before a 500ms deadline
        let pacer_bg = pacer.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            pacer_bg.wake();
        });
        let t1 = Instant::now();
        pacer.wait_until(t1 + Duration::from_millis(500));
        assert!(
            t1.elapsed() < Duration::from_millis(200),
            "FramePacer::wake() must interrupt wait_until promptly"
        );
    }

    #[test]
    fn activity_guard_and_thread_qos_promotion_lifecycle() {
        let guard = LiveStreamActivityGuard::acquire("ApusDesk Live Stream Unit Test");
        assert!(guard.is_active());
        drop(guard);

        let ok = std::thread::spawn(|| {
            let cap_ok = promote_capture_thread_qos();
            let enc_ok = promote_encoder_thread_qos();
            cap_ok && enc_ok
        })
        .join()
        .unwrap();
        assert!(ok, "thread QoS promotion must succeed");
    }
}
