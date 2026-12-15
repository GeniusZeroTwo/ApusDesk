//! Cross-platform mouse & keyboard simulation (`enigo`), Unicode/Chinese clipboard text entry
//! (`arboard`), window listing & focus, native UI Accessibility tree inspection (`AXUIElement` /
//! `UIAutomation`), macOS permission preflight, Controlled-Host Floating Status Indicator Bar,
//! and Emergency AI Kill Switch.

pub mod cursor;
mod file_drag;
#[cfg(target_os = "macos")]
use file_drag::drag_pasteboard;
pub use file_drag::left_button_down;
use file_drag::take_dragged_files;
pub mod overlay;

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub use cursor::{classify_cursor_silhouette, query_system_cursor_shape};
pub use overlay::{
    HostOverlayState, HostStatusOverlayProcess, INTERNAL_OVERLAY_HELPER_FLAG,
    platform_supports_capture_excluded_overlay, run_native_overlay_helper_from_stdin,
};

use anyhow::{Context, Result, anyhow};
use enigo::{
    Button, Coordinate,
    Direction::{Click, Press, Release},
    Enigo, Key, Keyboard, Mouse, Settings,
};
use parking_lot::Mutex;
use serde::Deserialize;
use tokio::sync::watch;
use zerotwo_proto::{MouseButtonKind, RemoteCursorShape, UiNode, WindowSummary};

// ---------------------------------------------------------------------------
// macOS Screen Recording & Accessibility Permission Preflight
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformPermissionStatus {
    pub screen_recording_granted: bool,
    pub accessibility_granted: bool,
}

#[cfg(target_os = "macos")]
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
    fn CGEventSourceKeyState(state_id: i32, key: u16) -> bool;
}

#[cfg(target_os = "windows")]
#[link(name = "user32")]
unsafe extern "system" {
    fn GetAsyncKeyState(v_key: i32) -> i16;
    fn GetClipboardSequenceNumber() -> u32;
}

/// Lock-free O(1) OS clipboard generation counter (`NSPasteboard::changeCount` on macOS,
/// `GetClipboardSequenceNumber` on Windows).
///
/// Allows 450ms background clipboard polling on both controller and agent to skip mutex acquisition,
/// thread-pool dispatch, Win32 `OpenClipboard` global lock contention, and pasteboard IPC whenever
/// the OS clipboard generation counter has not changed.
pub fn os_clipboard_change_token() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        objc2::rc::autoreleasepool(|_| {
            let count = objc2_app_kit::NSPasteboard::generalPasteboard().changeCount();
            Some(count as u64)
        })
    }
    #[cfg(target_os = "windows")]
    {
        let seq = unsafe { GetClipboardSequenceNumber() };
        (seq != 0).then_some(u64::from(seq))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

/// Check OS-level Screen Recording and Accessibility input-injection permissions without crashing.
pub fn check_platform_permissions() -> PlatformPermissionStatus {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Both CoreGraphics and ApplicationServices C functions take zero arguments
        // and return a plain C `bool` querying the current process's TCC status.
        let (screen, ax) = unsafe { (CGPreflightScreenCaptureAccess(), AXIsProcessTrusted()) };
        PlatformPermissionStatus {
            screen_recording_granted: screen,
            accessibility_granted: ax,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        PlatformPermissionStatus {
            screen_recording_granted: true,
            accessibility_granted: true,
        }
    }
}

/// Trigger macOS system TCC prompt for Screen Recording if not yet granted.
pub fn request_screen_capture_permission() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { CGRequestScreenCaptureAccess() }
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// Initialize process-level Per-Monitor DPI Awareness on Windows so `enigo` and `xcap` share coordinates.
pub fn init_platform_dpi_awareness() {
    #[cfg(target_os = "windows")]
    {
        let _ = enigo::set_dpi_awareness();
    }
}

/// Non-blocking OS HID poll returning `true` when the physical local user on the controlled
/// machine is pressing `Ctrl + Alt + Esc` (`Control + Option + Esc` on macOS).
///
/// Uses zero-hook OS HID state queries (`CGEventSourceKeyState` on macOS, `GetAsyncKeyState` on
/// Windows) so a busy daemon can never stall or intercept normal OS keystrokes.
pub fn is_physical_emergency_chord_pressed() -> bool {
    #[cfg(target_os = "macos")]
    {
        const HID_SYSTEM_STATE: i32 = 1; // kCGEventSourceStateHIDSystemState
        const KVK_ESCAPE: u16 = 0x35;
        const KVK_CONTROL: u16 = 0x3B;
        const KVK_RIGHT_CONTROL: u16 = 0x3E;
        const KVK_OPTION: u16 = 0x3A;
        const KVK_RIGHT_OPTION: u16 = 0x3D;

        // SAFETY: `CGEventSourceKeyState` is a pure thread-safe CoreGraphics query taking scalar values.
        unsafe {
            let esc = CGEventSourceKeyState(HID_SYSTEM_STATE, KVK_ESCAPE);
            if !esc {
                return false;
            }
            let ctrl = CGEventSourceKeyState(HID_SYSTEM_STATE, KVK_CONTROL)
                || CGEventSourceKeyState(HID_SYSTEM_STATE, KVK_RIGHT_CONTROL);
            let alt = CGEventSourceKeyState(HID_SYSTEM_STATE, KVK_OPTION)
                || CGEventSourceKeyState(HID_SYSTEM_STATE, KVK_RIGHT_OPTION);
            ctrl && alt
        }
    }
    #[cfg(target_os = "windows")]
    {
        const VK_CONTROL: i32 = 0x11;
        const VK_MENU: i32 = 0x12; // Alt
        const VK_ESCAPE: i32 = 0x1B;

        // SAFETY: `GetAsyncKeyState` is a thread-safe Win32 `user32.dll` query.
        unsafe {
            let esc = (GetAsyncKeyState(VK_ESCAPE) as u16 & 0x8000) != 0;
            if !esc {
                return false;
            }
            let ctrl = (GetAsyncKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
            let alt = (GetAsyncKeyState(VK_MENU) as u16 & 0x8000) != 0;
            ctrl && alt
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Spawn a lightweight background watcher on the controlled computer that trips `kill_switch`
/// within <25ms whenever the local physical operator presses `Ctrl + Alt + Esc`.
pub fn spawn_physical_kill_switch_monitor<F>(
    kill_switch: KillSwitch,
    mut on_tripped: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut() + Send + 'static,
{
    tokio::spawn(async move {
        let mut was_pressed = false;
        let mut interval = tokio::time::interval(Duration::from_millis(25));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let pressed = is_physical_emergency_chord_pressed();
            if pressed && !was_pressed && !kill_switch.is_tripped() {
                kill_switch.trip("Local user pressed physical Ctrl+Alt+Esc on controlled host");
                on_tripped();
            }
            was_pressed = pressed;
        }
    })
}

// ---------------------------------------------------------------------------
// Emergency AI Kill Switch
// ---------------------------------------------------------------------------

/// Instant emergency cut-off switch capable of halting all AI MCP control mutations within <1ms.
#[derive(Debug, Clone)]
pub struct KillSwitch {
    tripped: Arc<AtomicBool>,
    reason: Arc<Mutex<Option<String>>>,
    tx: watch::Sender<bool>,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSwitch {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            tripped: Arc::new(AtomicBool::new(false)),
            reason: Arc::new(Mutex::new(None)),
            tx,
        }
    }

    pub fn trip(&self, reason: impl Into<String>) {
        let msg = reason.into();
        *self.reason.lock() = Some(msg);
        self.tripped.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    pub fn reset(&self) {
        self.tripped.store(false, Ordering::SeqCst);
        *self.reason.lock() = None;
        let _ = self.tx.send(false);
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    pub fn reason(&self) -> Option<String> {
        self.reason.lock().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    pub fn ensure_armed_for_ai(&self) -> Result<()> {
        if self.is_tripped() {
            let why = self
                .reason()
                .unwrap_or_else(|| "local emergency stop triggered".to_string());
            Err(anyhow!(
                "Operation aborted by local user (Kill Switch active: {why})"
            ))
        } else {
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Control Backend Trait (Production OS Backend + Deterministic Mock Backend)
// ---------------------------------------------------------------------------

pub trait ControlBackend: Send + Sync + 'static {
    fn move_mouse(&self, logical_x: i32, logical_y: i32) -> Result<()>;
    fn mouse_click(
        &self,
        logical_x: i32,
        logical_y: i32,
        button: MouseButtonKind,
        double: bool,
    ) -> Result<()>;
    fn mouse_button_state(
        &self,
        logical_x: i32,
        logical_y: i32,
        button: MouseButtonKind,
        pressed: bool,
    ) -> Result<()>;
    fn mouse_drag(
        &self,
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        button: MouseButtonKind,
    ) -> Result<()>;
    fn mouse_scroll(&self, pos: Option<(i32, i32)>, delta_x: i32, delta_y: i32) -> Result<()>;

    fn type_text(&self, text: &str, prefer_clipboard: bool) -> Result<()>;
    fn key_tap(&self, key_name: &str) -> Result<()>;
    fn key_state(&self, key_name: &str, pressed: bool) -> Result<()>;
    fn hotkey(&self, keys: &[String]) -> Result<()>;

    fn clipboard_get(&self) -> Result<String>;

    fn clipboard_files(&self) -> Result<Vec<std::path::PathBuf>> {
        anyhow::bail!("当前环境不支持文件剪贴板")
    }

    fn take_file_drag(&self) -> Result<Vec<std::path::PathBuf>> {
        anyhow::bail!("当前环境不支持拖出文件")
    }

    fn clipboard_set(&self, text: &str) -> Result<()>;

    fn list_windows(&self) -> Result<Vec<WindowSummary>>;
    fn focus_window(
        &self,
        window_id: Option<u32>,
        app_name: Option<&str>,
        title_contains: Option<&str>,
    ) -> Result<(String, String)>;
    fn inspect_ui_tree(
        &self,
        app_name: Option<&str>,
        max_depth: u8,
    ) -> Result<(String, String, Vec<UiNode>)>;

    /// Release any currently held keyboard keys or mouse buttons (invoked on remote session disconnect).
    fn release_all_inputs(&self) {}

    /// Non-blocking fire-and-forget mouse movement for 120Hz+ `FastPointerDatagram` streams.
    /// Coalesces rapid bursts to the latest target without blocking Tokio worker threads.
    fn move_mouse_fast(&self, logical_x: i32, logical_y: i32) {
        let _ = self.move_mouse(logical_x, logical_y);
    }

    /// Non-blocking fire-and-forget mouse/trackpad scroll for 60Hz+ `FastScrollDatagram` streams.
    /// Accumulates rapid scroll bursts at the latest cursor coordinates without blocking Tokio workers.
    fn mouse_scroll_fast(&self, logical_x: i32, logical_y: i32, delta_x: i32, delta_y: i32) {
        let _ = self.mouse_scroll(Some((logical_x, logical_y)), delta_x, delta_y);
    }

    /// Non-blocking query returning the current global OS cursor shape on the controlled host.
    fn query_cursor_shape(&self) -> RemoteCursorShape {
        RemoteCursorShape::Default
    }

    fn cursor_position(&self) -> Option<(i32, i32)> {
        None
    }
}

fn to_enigo_button(b: MouseButtonKind) -> Button {
    match b {
        MouseButtonKind::Left => Button::Left,
        MouseButtonKind::Right => Button::Right,
        MouseButtonKind::Middle => Button::Middle,
    }
}

/// Parse cross-platform key names into `enigo::Key`.
pub fn parse_key_name(raw: &str) -> Result<Key> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("key name cannot be empty"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let key = match lower.as_str() {
        "cmd" | "command" | "meta" | "super" | "win" | "windows" => Key::Meta,
        "ctrl" | "control" => Key::Control,
        "alt" | "option" | "opt" => Key::Alt,
        "shift" => Key::Shift,
        "enter" | "return" => Key::Return,
        "esc" | "escape" => Key::Escape,
        "tab" => Key::Tab,
        "space" | "spacebar" => Key::Space,
        "backspace" => Key::Backspace,
        "delete" | "del" | "forwarddelete" => Key::Delete,
        "up" | "arrowup" => Key::UpArrow,
        "down" | "arrowdown" => Key::DownArrow,
        "left" | "arrowleft" => Key::LeftArrow,
        "right" | "arrowright" => Key::RightArrow,
        "home" => Key::Home,
        "end" => Key::End,
        "pageup" | "pgup" => Key::PageUp,
        "pagedown" | "pgdn" => Key::PageDown,
        "capslock" => Key::CapsLock,
        "f1" => Key::F1,
        "f2" => Key::F2,
        "f3" => Key::F3,
        "f4" => Key::F4,
        "f5" => Key::F5,
        "f6" => Key::F6,
        "f7" => Key::F7,
        "f8" => Key::F8,
        "f9" => Key::F9,
        "f10" => Key::F10,
        "f11" => Key::F11,
        "f12" => Key::F12,
        _ => {
            let mut chars = trimmed.chars();
            let first = chars.next().unwrap();
            if chars.next().is_none() {
                // Normalize uppercase ASCII letters in hotkeys like ["Cmd", "C"] -> 'c'
                Key::Unicode(first.to_ascii_lowercase())
            } else {
                return Err(anyhow!("unrecognized key name '{trimmed}'"));
            }
        }
    };
    Ok(key)
}

#[derive(Debug, Clone, Copy)]
struct RecentReleasedClick {
    button: Button,
    x: i32,
    y: i32,
    pressed_at: Instant,
}

/// Compute `(emit_two_clicks, pre_click_reset_delay)` when executing `mouse_click(..., double = true)`
/// so human GUI double-clicks preceded by an initial `ButtonState(Press/Release)` neither degenerate
/// into triple-clicks (350ms..420ms) nor single-clicks near the 500ms OS double-click boundary.
fn plan_double_click_execution(elapsed_since_first_press: Option<Duration>) -> (bool, Duration) {
    const SAFE_COALESCE_WINDOW: Duration = Duration::from_millis(420);
    const OS_RESET_GUARD_WINDOW: Duration = Duration::from_millis(530);

    match elapsed_since_first_press {
        Some(elapsed) if elapsed < SAFE_COALESCE_WINDOW => (false, Duration::ZERO),
        Some(elapsed) if elapsed < OS_RESET_GUARD_WINDOW => (true, OS_RESET_GUARD_WINDOW - elapsed),
        _ => (true, Duration::ZERO),
    }
}

struct EnigoWorkerState {
    #[cfg(target_os = "macos")]
    drag_change_count: isize,
    enigo: Option<Enigo>,
    held_buttons: Vec<Button>,
    pending_button_press: Option<(Button, Instant)>,
    last_completed_click: Option<RecentReleasedClick>,
}

impl EnigoWorkerState {
    fn ensure_enigo(&mut self) -> Result<&mut Enigo> {
        if self.enigo.is_none() {
            let instance = Enigo::new(&Settings::default()).map_err(|e| {
                anyhow!(
                    "failed initializing input simulator ({e}) — on macOS grant Accessibility permission in System Settings -> Privacy & Security -> Accessibility"
                )
            })?;
            self.enigo = Some(instance);
        }
        Ok(self.enigo.as_mut().expect("enigo initialized"))
    }

    fn release_all(&mut self) {
        self.pending_button_press = None;
        self.last_completed_click = None;
        if let Some(enigo) = self.enigo.as_mut() {
            let (held_keys, held_raw) = enigo.held();
            for k in held_keys {
                let _ = enigo.key(k, Release);
            }
            for raw_code in held_raw {
                let _ = enigo.raw(raw_code, Release);
            }
            for btn in self.held_buttons.drain(..) {
                let _ = enigo.button(btn, Release);
            }
        } else {
            self.held_buttons.clear();
        }
    }
}

type EnigoJob = Box<dyn FnOnce(&mut EnigoWorkerState) + Send + 'static>;

/// Production OS input, clipboard, window, and accessibility controller.
///
/// Owns a **single persistent `Enigo` instance** pinned to a dedicated OS worker thread so:
/// 1. Held modifier keys (`Cmd`, `Ctrl`, `Alt`, `Shift`) and held keys via `key_state` are NOT
///    prematurely released by `Enigo::drop` (`release_keys_when_dropped: true`) between events.
/// 2. macOS `CGEventSource` modifier flags and multi-click (`nth_button_press`) state persist across events.
/// 3. Thread-affine `!Send` OS input handles never cross thread boundaries.
#[derive(Debug, Clone, Copy)]
struct CoalescedFastScroll {
    logical_x: i32,
    logical_y: i32,
    delta_x: i32,
    delta_y: i32,
}

pub struct NativeControlBackend {
    worker_tx: std::sync::mpsc::Sender<EnigoJob>,
    fast_move_slot: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicU64>>>>,
    fast_scroll_slot: Arc<Mutex<Option<Arc<Mutex<CoalescedFastScroll>>>>>,
    clipboard: Mutex<Option<arboard::Clipboard>>,
    clipboard_cache: Mutex<Option<(u64, String)>>,
}

impl Default for NativeControlBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeControlBackend {
    pub fn new() -> Self {
        init_platform_dpi_awareness();
        let (tx, rx) = std::sync::mpsc::channel::<EnigoJob>();
        thread::Builder::new()
            .name("zerotwo-enigo-worker".into())
            .spawn(move || {
                init_platform_dpi_awareness();
                let mut state = EnigoWorkerState {
                    #[cfg(target_os = "macos")]
                    drag_change_count: 0,
                    enigo: None,
                    held_buttons: Vec::new(),
                    pending_button_press: None,
                    last_completed_click: None,
                };
                while let Ok(job) = rx.recv() {
                    job(&mut state);
                }
                state.release_all();
            })
            .expect("failed spawning zerotwo-enigo-worker thread");

        Self {
            worker_tx: tx,
            fast_move_slot: Arc::new(Mutex::new(None)),
            fast_scroll_slot: Arc::new(Mutex::new(None)),
            clipboard: Mutex::new(None),
            clipboard_cache: Mutex::new(None),
        }
    }

    fn with_worker<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut EnigoWorkerState) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        // Fence any pending coalesced fast-pointer / fast-scroll cells so subsequent events
        // never mutate or reorder ahead of a synchronous click or key action.
        *self.fast_move_slot.lock() = None;
        *self.fast_scroll_slot.lock() = None;
        let (res_tx, res_rx) = std::sync::mpsc::sync_channel(1);
        self.worker_tx
            .send(Box::new(move |state| {
                let _ = res_tx.send(f(state));
            }))
            .map_err(|_| anyhow!("input simulator worker thread terminated"))?;
        res_rx
            .recv()
            .map_err(|_| anyhow!("input simulator worker cancelled job"))?
    }

    fn with_enigo<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Enigo) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        self.with_worker(move |state| {
            let enigo = state.ensure_enigo()?;
            f(enigo)
        })
    }

    fn run_on_clipboard_slot<F, R>(slot: &mut Option<arboard::Clipboard>, mut f: F) -> Result<R>
    where
        F: FnMut(&mut arboard::Clipboard) -> Result<R>,
    {
        if slot.is_none() {
            *slot = Some(arboard::Clipboard::new().context("failed opening OS clipboard")?);
        }
        let cb = slot.as_mut().expect("clipboard initialized");
        match f(cb) {
            Ok(val) => Ok(val),
            Err(first_err) => {
                // Re-open clipboard handle once in case the OS session desktop switched
                if let Ok(mut fresh) = arboard::Clipboard::new()
                    && let Ok(val) = f(&mut fresh)
                {
                    *slot = Some(fresh);
                    return Ok(val);
                }
                Err(first_err)
            }
        }
    }

    fn with_clipboard<F, R>(&self, f: F) -> Result<R>
    where
        F: FnMut(&mut arboard::Clipboard) -> Result<R>,
    {
        let mut guard = self.clipboard.lock();
        Self::run_on_clipboard_slot(&mut guard, f)
    }

    fn paste_via_clipboard(&self, text: &str) -> Result<()> {
        // Hold `self.clipboard` lock across the entire temporary set -> paste -> restore cycle so
        // concurrent 450ms bidirectional clipboard sync never observes or overwrites temporary IME paste text.
        *self.clipboard_cache.lock() = None;
        let mut cb_guard = self.clipboard.lock();
        let previous = Self::run_on_clipboard_slot(&mut cb_guard, |cb| {
            let prev = cb.get_text().ok();
            cb.set_text(text.to_string())
                .context("failed setting clipboard text")?;
            Ok(prev)
        })?;

        thread::sleep(Duration::from_millis(25));

        let paste_res = self.with_enigo(|enigo| {
            let modifier = if cfg!(target_os = "macos") {
                Key::Meta
            } else {
                Key::Control
            };
            enigo
                .key(modifier, Press)
                .map_err(|e| anyhow!("modifier press failed: {e}"))?;
            let v_res = enigo.key(Key::Unicode('v'), Click);
            let _ = enigo.key(modifier, Release);
            v_res.map_err(|e| anyhow!("paste keystroke failed: {e}"))
        });

        // Give target application time to read clipboard before restoring user's original clipboard
        thread::sleep(Duration::from_millis(90));
        if let Some(prev) = previous {
            let _ = Self::run_on_clipboard_slot(&mut cb_guard, |cb| {
                let _ = cb.set_text(prev.clone());
                Ok(())
            });
        }
        *self.clipboard_cache.lock() = None;
        paste_res
    }
}

impl ControlBackend for NativeControlBackend {
    fn move_mouse(&self, logical_x: i32, logical_y: i32) -> Result<()> {
        self.with_enigo(move |enigo| {
            enigo
                .move_mouse(logical_x, logical_y, Coordinate::Abs)
                .map_err(|e| anyhow!("move_mouse failed: {e}"))
        })
    }

    fn mouse_click(
        &self,
        logical_x: i32,
        logical_y: i32,
        button: MouseButtonKind,
        double: bool,
    ) -> Result<()> {
        let btn = to_enigo_button(button);
        self.with_worker(move |state| {
            let recent_press_elapsed = if double {
                state
                    .last_completed_click
                    .filter(|prev| {
                        prev.button == btn
                            && (logical_x - prev.x).abs() <= 6
                            && (logical_y - prev.y).abs() <= 6
                    })
                    .map(|prev| prev.pressed_at.elapsed())
            } else {
                None
            };
            state.pending_button_press = None;
            state.last_completed_click = None;

            let (emit_two_clicks, pre_delay) = if double {
                plan_double_click_execution(recent_press_elapsed)
            } else {
                (false, Duration::ZERO)
            };
            if !pre_delay.is_zero() {
                thread::sleep(pre_delay);
            }

            let enigo = state.ensure_enigo()?;
            enigo
                .move_mouse(logical_x, logical_y, Coordinate::Abs)
                .map_err(|e| anyhow!("move_mouse failed: {e}"))?;
            enigo
                .button(btn, Click)
                .map_err(|e| anyhow!("mouse click failed: {e}"))?;
            if double && emit_two_clicks {
                thread::sleep(Duration::from_millis(30));
                enigo
                    .button(btn, Click)
                    .map_err(|e| anyhow!("double click failed: {e}"))?;
            }
            Ok(())
        })
    }

    fn mouse_button_state(
        &self,
        logical_x: i32,
        logical_y: i32,
        button: MouseButtonKind,
        pressed: bool,
    ) -> Result<()> {
        let btn = to_enigo_button(button);
        let dir = if pressed { Press } else { Release };
        self.with_worker(move |state| {
            #[cfg(target_os = "macos")]
            if pressed && btn == Button::Left {
                state.drag_change_count = drag_pasteboard().changeCount();
            }
            let enigo = state.ensure_enigo()?;
            enigo
                .move_mouse(logical_x, logical_y, Coordinate::Abs)
                .map_err(|e| anyhow!("move_mouse failed: {e}"))?;
            enigo
                .button(btn, dir)
                .map_err(|e| anyhow!("mouse button state failed: {e}"))?;
            if pressed {
                if !state.held_buttons.contains(&btn) {
                    state.held_buttons.push(btn);
                }
                state.pending_button_press = Some((btn, Instant::now()));
                state.last_completed_click = None;
            } else {
                state.held_buttons.retain(|&b| b != btn);
                let pressed_at = state
                    .pending_button_press
                    .take()
                    .filter(|(pb, _)| *pb == btn)
                    .map(|(_, ts)| ts)
                    .unwrap_or_else(Instant::now);
                state.last_completed_click = Some(RecentReleasedClick {
                    button: btn,
                    x: logical_x,
                    y: logical_y,
                    pressed_at,
                });
            }
            Ok(())
        })
    }

    fn mouse_drag(
        &self,
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        button: MouseButtonKind,
    ) -> Result<()> {
        let btn = to_enigo_button(button);
        self.with_enigo(move |enigo| {
            enigo
                .move_mouse(from_x, from_y, Coordinate::Abs)
                .map_err(|e| anyhow!("drag start move failed: {e}"))?;
            enigo
                .button(btn, Press)
                .map_err(|e| anyhow!("drag press failed: {e}"))?;

            let steps = 8;
            for i in 1..=steps {
                let ix = from_x + ((to_x - from_x) * i) / steps;
                let iy = from_y + ((to_y - from_y) * i) / steps;
                let _ = enigo.move_mouse(ix, iy, Coordinate::Abs);
                thread::sleep(Duration::from_millis(8));
            }

            let release_res = enigo.button(btn, Release);
            release_res.map_err(|e| anyhow!("drag release failed: {e}"))
        })
    }

    fn mouse_scroll(&self, pos: Option<(i32, i32)>, delta_x: i32, delta_y: i32) -> Result<()> {
        self.with_enigo(move |enigo| {
            if let Some((lx, ly)) = pos {
                enigo
                    .move_mouse(lx, ly, Coordinate::Abs)
                    .map_err(|e| anyhow!("scroll move_mouse failed: {e}"))?;
            }
            if delta_y != 0 {
                // ZeroTwo protocol defines `delta_y < 0` as scroll down, whereas `enigo 0.6.1`
                // defines positive `length > 0` as scroll down (negating internally for Win32/CGEvent).
                enigo
                    .scroll(delta_y.saturating_neg(), enigo::Axis::Vertical)
                    .map_err(|e| anyhow!("vertical scroll failed: {e}"))?;
            }
            if delta_x != 0 {
                enigo
                    .scroll(delta_x, enigo::Axis::Horizontal)
                    .map_err(|e| anyhow!("horizontal scroll failed: {e}"))?;
            }
            Ok(())
        })
    }

    fn type_text(&self, text: &str, prefer_clipboard: bool) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        // Use clipboard paste automatically for Chinese/CJK/Unicode or multiline text to avoid IME corruption
        if prefer_clipboard || !text.is_ascii() || text.contains('\n') {
            return self.paste_via_clipboard(text);
        }
        let owned = text.to_string();
        if self
            .with_enigo(move |enigo| {
                enigo
                    .text(&owned)
                    .map_err(|e| anyhow!("enigo text failed: {e}"))
            })
            .is_err()
        {
            return self.paste_via_clipboard(text);
        }
        Ok(())
    }

    fn key_tap(&self, key_name: &str) -> Result<()> {
        let key = parse_key_name(key_name)?;
        let label = key_name.to_string();
        self.with_enigo(move |enigo| {
            enigo
                .key(key, Click)
                .map_err(|e| anyhow!("key_tap({label}) failed: {e}"))
        })
    }

    fn key_state(&self, key_name: &str, pressed: bool) -> Result<()> {
        let key = parse_key_name(key_name)?;
        let dir = if pressed { Press } else { Release };
        let label = key_name.to_string();
        self.with_enigo(move |enigo| {
            enigo
                .key(key, dir)
                .map_err(|e| anyhow!("key_state({label}) failed: {e}"))
        })
    }

    fn hotkey(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Err(anyhow!("hotkey chord requires at least one key"));
        }
        // Validate all key names BEFORE pressing any modifier so a typo never leaves modifiers stuck!
        let parsed: Vec<Key> = keys
            .iter()
            .map(|k| parse_key_name(k))
            .collect::<Result<Vec<_>>>()?;

        self.with_enigo(move |enigo| {
            let (modifiers, trigger) = parsed.split_at(parsed.len() - 1);
            let mut pressed_mods = Vec::with_capacity(modifiers.len());
            for &m in modifiers {
                if let Err(e) = enigo.key(m, Press) {
                    for &pm in pressed_mods.iter().rev() {
                        let _ = enigo.key(pm, Release);
                    }
                    return Err(anyhow!("hotkey modifier press failed: {e}"));
                }
                pressed_mods.push(m);
            }

            let click_res = enigo.key(trigger[0], Click);
            for &pm in pressed_mods.iter().rev() {
                let _ = enigo.key(pm, Release);
            }
            click_res.map_err(|e| anyhow!("hotkey trigger click failed: {e}"))
        })
    }

    fn clipboard_get(&self) -> Result<String> {
        let pre_tok = os_clipboard_change_token();
        if let Some(tok) = pre_tok
            && let Some((cached_tok, cached_text)) = self.clipboard_cache.lock().as_ref()
            && *cached_tok == tok
        {
            return Ok(cached_text.clone());
        }
        let text = self.with_clipboard(|cb| Ok(cb.get_text().unwrap_or_default()))?;
        if let Some(post_tok) = os_clipboard_change_token() {
            *self.clipboard_cache.lock() = Some((post_tok, text.clone()));
        }
        Ok(text)
    }

    fn clipboard_files(&self) -> Result<Vec<std::path::PathBuf>> {
        self.with_clipboard(|cb| cb.get().file_list().context("请先在被控端复制文件"))
    }

    fn take_file_drag(&self) -> Result<Vec<std::path::PathBuf>> {
        self.with_worker(|state| {
            anyhow::ensure!(
                state.held_buttons.contains(&Button::Left),
                "没有正在拖动的文件"
            );
            let result = take_dragged_files(state);
            state.release_all();
            result
        })
    }

    fn clipboard_set(&self, text: &str) -> Result<()> {
        *self.clipboard_cache.lock() = None;
        let res = self.with_clipboard(|cb| {
            cb.set_text(text.to_string())
                .context("failed writing text to OS clipboard")
        });
        if res.is_ok()
            && let Some(tok) = os_clipboard_change_token()
        {
            *self.clipboard_cache.lock() = Some((tok, text.to_string()));
        }
        res
    }

    fn list_windows(&self) -> Result<Vec<WindowSummary>> {
        let raw_windows = xcap::Window::all().context("failed listing OS windows")?;
        let mut out = Vec::new();
        for w in raw_windows {
            let width = w.width().unwrap_or(0);
            let height = w.height().unwrap_or(0);
            if width < 8 || height < 8 {
                continue;
            }
            let app_name = w.app_name().unwrap_or_default();
            let title = w.title().unwrap_or_default();
            if app_name.is_empty() && title.is_empty() {
                continue;
            }
            out.push(WindowSummary {
                id: w.id().unwrap_or(0),
                pid: w.pid().unwrap_or(0),
                title,
                app_name,
                x: w.x().unwrap_or(0),
                y: w.y().unwrap_or(0),
                width,
                height,
                is_minimized: w.is_minimized().unwrap_or(false),
                is_focused: w.is_focused().unwrap_or(false),
            });
        }
        Ok(out)
    }

    fn focus_window(
        &self,
        window_id: Option<u32>,
        app_name: Option<&str>,
        title_contains: Option<&str>,
    ) -> Result<(String, String)> {
        let windows = self.list_windows().unwrap_or_default();
        let matched = windows.iter().find(|w| {
            if let Some(id) = window_id
                && w.id != id
            {
                return false;
            }
            if let Some(app) = app_name
                && !w
                    .app_name
                    .to_ascii_lowercase()
                    .contains(&app.to_ascii_lowercase())
            {
                return false;
            }
            if let Some(sub) = title_contains
                && !w
                    .title
                    .to_ascii_lowercase()
                    .contains(&sub.to_ascii_lowercase())
            {
                return false;
            }
            true
        });

        let target_app = matched
            .map(|w| w.app_name.clone())
            .or_else(|| app_name.map(ToString::to_string))
            .ok_or_else(|| anyhow!("no matching window or app_name found to focus"))?;
        let target_title = matched.map(|w| w.title.clone()).unwrap_or_default();

        #[cfg(target_os = "macos")]
        {
            let escaped = target_app.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!("tell application \"{escaped}\" to activate");
            let status = Command::new("osascript")
                .arg("-e")
                .arg(script)
                .status()
                .context("failed invoking osascript to activate application")?;
            if !status.success() {
                return Err(anyhow!(
                    "macOS failed activating application '{target_app}'"
                ));
            }
        }

        #[cfg(target_os = "windows")]
        {
            let target_pid = matched.map(|w| w.pid);
            let arg = if let Some(pid) = target_pid {
                format!("(New-Object -ComObject WScript.Shell).AppActivate({pid})")
            } else {
                let escaped = target_app.replace('\'', "''");
                format!("(New-Object -ComObject WScript.Shell).AppActivate('{escaped}')")
            };
            let _ = Command::new("powershell")
                .args(["-NoProfile", "-Command", &arg])
                .output();
        }

        Ok((target_app, target_title))
    }

    fn inspect_ui_tree(
        &self,
        app_name: Option<&str>,
        max_depth: u8,
    ) -> Result<(String, String, Vec<UiNode>)> {
        let depth = max_depth.clamp(1, 5);

        #[cfg(target_os = "macos")]
        {
            if let Ok(res) = inspect_macos_ax_tree(app_name, depth) {
                return Ok(res);
            }
        }

        #[cfg(target_os = "windows")]
        {
            if let Ok(res) = inspect_windows_uia_tree(app_name, depth) {
                return Ok(res);
            }
        }

        // Cross-platform fallback: synthesize top-level interactive Window UiNodes from `list_windows()`
        let windows = self.list_windows().unwrap_or_default();
        let filtered: Vec<&WindowSummary> = windows
            .iter()
            .filter(|w| {
                if let Some(target) = app_name {
                    w.app_name
                        .to_ascii_lowercase()
                        .contains(&target.to_ascii_lowercase())
                } else {
                    true
                }
            })
            .take(20)
            .collect();

        let resolved_app = filtered
            .first()
            .map(|w| w.app_name.clone())
            .or_else(|| app_name.map(ToString::to_string))
            .unwrap_or_else(|| "Desktop".to_string());
        let resolved_title = filtered
            .first()
            .map(|w| w.title.clone())
            .unwrap_or_default();

        let nodes = filtered
            .into_iter()
            .map(|w| UiNode {
                role: "AXWindow".to_string(),
                title: if w.title.is_empty() {
                    w.app_name.clone()
                } else {
                    format!("{} - {}", w.app_name, w.title)
                },
                value: None,
                x: w.x,
                y: w.y,
                width: w.width,
                height: w.height,
                center_x: w.x + (w.width as i32) / 2,
                center_y: w.y + (w.height as i32) / 2,
                enabled: !w.is_minimized,
                focused: w.is_focused,
                children: Vec::new(),
            })
            .collect();

        Ok((resolved_app, resolved_title, nodes))
    }

    fn release_all_inputs(&self) {
        let _ = self.with_worker(|state| {
            state.release_all();
            Ok(())
        });
    }

    fn move_mouse_fast(&self, logical_x: i32, logical_y: i32) {
        let packed = pack_mouse_coords(logical_x, logical_y);
        let cell = {
            let mut slot = self.fast_move_slot.lock();
            if let Some(existing) = slot.as_ref() {
                existing.store(packed, Ordering::Release);
                return;
            }
            let fresh = Arc::new(std::sync::atomic::AtomicU64::new(packed));
            *slot = Some(fresh.clone());
            fresh
        };
        let slot_for_worker = self.fast_move_slot.clone();
        let _ = self.worker_tx.send(Box::new(move |state| {
            {
                let mut guard = slot_for_worker.lock();
                if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cell)) {
                    *guard = None;
                }
            }
            let (lx, ly) = unpack_mouse_coords(cell.load(Ordering::Acquire));
            if let Ok(enigo) = state.ensure_enigo() {
                let _ = enigo.move_mouse(lx, ly, Coordinate::Abs);
            }
        }));
    }

    fn mouse_scroll_fast(&self, logical_x: i32, logical_y: i32, delta_x: i32, delta_y: i32) {
        if delta_x == 0 && delta_y == 0 {
            return;
        }
        let cell = {
            let mut slot = self.fast_scroll_slot.lock();
            if let Some(existing) = slot.as_ref() {
                let mut acc = existing.lock();
                acc.logical_x = logical_x;
                acc.logical_y = logical_y;
                acc.delta_x = acc.delta_x.saturating_add(delta_x);
                acc.delta_y = acc.delta_y.saturating_add(delta_y);
                return;
            }
            let fresh = Arc::new(Mutex::new(CoalescedFastScroll {
                logical_x,
                logical_y,
                delta_x,
                delta_y,
            }));
            *slot = Some(fresh.clone());
            fresh
        };
        let slot_for_worker = self.fast_scroll_slot.clone();
        let _ = self.worker_tx.send(Box::new(move |state| {
            {
                let mut guard = slot_for_worker.lock();
                if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cell)) {
                    *guard = None;
                }
            }
            let snap = *cell.lock();
            if let Ok(enigo) = state.ensure_enigo() {
                let _ = enigo.move_mouse(snap.logical_x, snap.logical_y, Coordinate::Abs);
                if snap.delta_y != 0 {
                    let _ = enigo.scroll(snap.delta_y.saturating_neg(), enigo::Axis::Vertical);
                }
                if snap.delta_x != 0 {
                    let _ = enigo.scroll(snap.delta_x, enigo::Axis::Horizontal);
                }
            }
        }));
    }

    fn query_cursor_shape(&self) -> RemoteCursorShape {
        query_system_cursor_shape()
    }

    fn cursor_position(&self) -> Option<(i32, i32)> {
        cursor::position()
    }
}

#[inline]
pub(crate) fn pack_mouse_coords(x: i32, y: i32) -> u64 {
    (u64::from(x as u32) << 32) | u64::from(y as u32)
}

#[inline]
pub(crate) fn unpack_mouse_coords(packed: u64) -> (i32, i32) {
    (((packed >> 32) as u32) as i32, (packed as u32) as i32)
}

#[cfg(target_os = "windows")]
fn inspect_windows_uia_tree(
    app_name: Option<&str>,
    max_depth: u8,
) -> Result<(String, String, Vec<UiNode>)> {
    #[derive(Deserialize)]
    struct UiaTreeOutput {
        app_name: String,
        window_title: String,
        nodes: Vec<UiNode>,
    }

    let target_filter = app_name.map(|s| s.replace('\'', "''")).unwrap_or_default();

    let ps_script = format!(
        r#"
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
        Add-Type @"
        using System;
        using System.Runtime.InteropServices;
        public class ZtWin32 {{
            [DllImport("user32.dll")]
            public static extern IntPtr GetForegroundWindow();
        }}
"@
        $root = [System.Windows.Automation.AutomationElement]::RootElement
        $targetFilter = '{target_filter}'
        $win = $null
        if ($targetFilter.Length -gt 0) {{
            $cond = [System.Windows.Automation.Condition]::TrueCondition
            $children = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
            foreach ($c in $children) {{
                $n = $c.Current.Name
                $p = ""
                try {{ $p = (Get-Process -Id $c.Current.ProcessId -ErrorAction SilentlyContinue).ProcessName }} catch {{}}
                if (($n -and $n -match [regex]::Escape($targetFilter)) -or ($p -and $p -match [regex]::Escape($targetFilter))) {{
                    $win = $c; break
                }}
            }}
        }} else {{
            $fg = [ZtWin32]::GetForegroundWindow()
            if ($fg -ne [IntPtr]::Zero) {{
                $win = [System.Windows.Automation.AutomationElement]::FromHandle($fg)
            }}
        }}
        if (-not $win) {{ throw "No target window found" }}
        $procName = "WindowsApp"
        try {{ $procName = (Get-Process -Id $win.Current.ProcessId -ErrorAction SilentlyContinue).ProcessName }} catch {{}}
        $winTitle = [string]$win.Current.Name
        $script:visited = 0
        function Walk-Uia($el, $depth) {{
            if ($script:visited -gt 120 -or $depth -gt {max_depth}) {{ return $null }}
            $script:visited++
            $c = $el.Current
            $rect = $c.BoundingRectangle
            $x = 0; $y = 0; $w = 0; $h = 0
            if (-not $rect.IsEmpty -and -not [double]::IsInfinity($rect.Left)) {{
                $x = [int][math]::Round($rect.Left)
                $y = [int][math]::Round($rect.Top)
                $w = [math]::Max(0, [int][math]::Round($rect.Width))
                $h = [math]::Max(0, [int][math]::Round($rect.Height))
            }}
            $val = $null
            try {{
                $vp = $null
                if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {{
                    $val = ([string]$vp.Current.Value)
                    if ($val.Length -gt 120) {{ $val = $val.Substring(0, 120) }}
                }}
            }} catch {{}}
            $kids = @()
            if ($depth -lt {max_depth}) {{
                try {{
                    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
                    $child = $walker.GetFirstChild($el)
                    $count = 0
                    while ($child -ne $null -and $count -lt 25) {{
                        $node = Walk-Uia $child ($depth + 1)
                        if ($node -ne $null) {{ $kids += $node }}
                        $child = $walker.GetNextSibling($child)
                        $count++
                    }}
                }} catch {{}}
            }}
            return [ordered]@{{
                role = [string]$c.ControlType.ProgrammaticName
                title = [string]$c.Name
                value = $val
                x = $x
                y = $y
                width = $w
                height = $h
                center_x = [int]($x + [math]::Floor($w / 2))
                center_y = [int]($y + [math]::Floor($h / 2))
                enabled = [bool]$c.IsEnabled
                focused = [bool]$c.HasKeyboardFocus
                children = $kids
            }}
        }}
        $rootNode = Walk-Uia $win 0
        $nodesArr = if ($rootNode -ne $null) {{ @($rootNode) }} else {{ @() }}
        (@{{ app_name = [string]$procName; window_title = $winTitle; nodes = $nodesArr }} | ConvertTo-Json -Depth 12 -Compress)
        "#
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .output()
        .context("failed launching PowerShell UIAutomation query")?;
    if !out.status.success() {
        return Err(anyhow!(
            "Windows UIAutomation query failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let parsed: UiaTreeOutput = serde_json::from_slice(out.stdout.trim_ascii())
        .context("invalid JSON from Windows UIAutomation query")?;
    Ok((parsed.app_name, parsed.window_title, parsed.nodes))
}

#[cfg(target_os = "macos")]
fn inspect_macos_ax_tree(
    app_name: Option<&str>,
    max_depth: u8,
) -> Result<(String, String, Vec<UiNode>)> {
    #[derive(Deserialize)]
    struct JxaTreeOutput {
        app_name: String,
        window_title: String,
        nodes: Vec<UiNode>,
    }

    let app_filter = app_name
        .map(|s| serde_json::to_string(s).unwrap_or_else(|_| "null".into()))
        .unwrap_or_else(|| "null".into());

    let jxa_script = format!(
        r#"
        const se = Application("System Events");
        const targetName = {app_filter};
        let proc = null;
        if (targetName) {{
            const matches = se.applicationProcesses.whose({{ name: {{ _contains: targetName }} }})();
            if (matches.length > 0) proc = matches[0];
        }} else {{
            const front = se.applicationProcesses.whose({{ frontmost: true }})();
            if (front.length > 0) proc = front[0];
        }}
        if (!proc) throw new Error("No target process found");
        const appName = proc.name();
        const wins = proc.windows();
        if (wins.length === 0) {{
            JSON.stringify({{ app_name: appName, window_title: "", nodes: [] }});
        }} else {{
            const win = wins[0];
            let winTitle = "";
            try {{ winTitle = win.name() || ""; }} catch (_) {{}}
            let visited = 0;
            function walk(el, depth) {{
                if (visited > 120 || depth > {max_depth}) return null;
                visited++;
                let role = "AXElement", title = "", val = null, pos = [0, 0], sz = [0, 0], en = true, foc = false;
                try {{ role = el.role() || "AXElement"; }} catch (_) {{}}
                try {{ title = el.name() || el.description() || ""; }} catch (_) {{}}
                try {{ const v = el.value(); if (v !== null && v !== undefined && typeof v !== "object") val = String(v).slice(0, 120); }} catch (_) {{}}
                try {{ pos = el.position(); }} catch (_) {{}}
                try {{ sz = el.size(); }} catch (_) {{}}
                try {{ en = Boolean(el.enabled()); }} catch (_) {{}}
                try {{ foc = Boolean(el.focused()); }} catch (_) {{}}
                const x = Math.round(Number(pos[0]) || 0);
                const y = Math.round(Number(pos[1]) || 0);
                const w = Math.max(0, Math.round(Number(sz[0]) || 0));
                const h = Math.max(0, Math.round(Number(sz[1]) || 0));
                const children = [];
                if (depth < {max_depth}) {{
                    try {{
                        const kids = el.uiElements();
                        for (let i = 0; i < Math.min(kids.length, 25); i++) {{
                            const child = walk(kids[i], depth + 1);
                            if (child) children.push(child);
                        }}
                    }} catch (_) {{}}
                }}
                return {{
                    role,
                    title: String(title),
                    value: val,
                    x,
                    y,
                    width: w,
                    height: h,
                    center_x: x + Math.floor(w / 2),
                    center_y: y + Math.floor(h / 2),
                    enabled: en,
                    focused: foc,
                    children
                }};
            }}
            const root = walk(win, 0);
            JSON.stringify({{ app_name: appName, window_title: String(winTitle), nodes: root ? [root] : [] }});
        }}
        "#
    );

    let out = Command::new("osascript")
        .args(["-l", "JavaScript", "-e", &jxa_script])
        .output()
        .context("failed launching JXA osascript")?;
    if !out.status.success() {
        return Err(anyhow!(
            "JXA accessibility query failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let parsed: JxaTreeOutput = serde_json::from_slice(out.stdout.trim_ascii())
        .context("invalid JSON from JXA accessibility query")?;
    Ok((parsed.app_name, parsed.window_title, parsed.nodes))
}

// ---------------------------------------------------------------------------
// Deterministic Mock Control Backend for Automated Integration Testing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedControlOp {
    MoveMouse(i32, i32),
    Click {
        x: i32,
        y: i32,
        button: MouseButtonKind,
        double: bool,
    },
    ButtonState {
        x: i32,
        y: i32,
        button: MouseButtonKind,
        pressed: bool,
    },
    Drag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        button: MouseButtonKind,
    },
    Scroll {
        pos: Option<(i32, i32)>,
        delta_x: i32,
        delta_y: i32,
    },
    TypeText {
        text: String,
        prefer_clipboard: bool,
    },
    KeyTap(String),
    KeyState(String, bool),
    Hotkey(Vec<String>),
    FocusWindow(String),
    ReleaseAllInputs,
}

#[derive(Debug, Default)]
pub struct MockControlBackend {
    ops: Mutex<Vec<RecordedControlOp>>,
    drag_files: Mutex<Vec<std::path::PathBuf>>,
    clipboard: Mutex<String>,
    cursor_shape: Mutex<RemoteCursorShape>,
    cursor_position: Mutex<Option<(i32, i32)>>,
}

impl MockControlBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_ops(&self) -> Vec<RecordedControlOp> {
        self.ops.lock().clone()
    }

    pub fn set_cursor_shape(&self, shape: RemoteCursorShape) {
        *self.cursor_shape.lock() = shape;
    }

    pub fn set_drag_files(&self, paths: Vec<std::path::PathBuf>) {
        *self.drag_files.lock() = paths;
    }
}

impl ControlBackend for MockControlBackend {
    fn move_mouse(&self, logical_x: i32, logical_y: i32) -> Result<()> {
        *self.cursor_position.lock() = Some((logical_x, logical_y));
        self.ops
            .lock()
            .push(RecordedControlOp::MoveMouse(logical_x, logical_y));
        Ok(())
    }

    fn mouse_click(
        &self,
        logical_x: i32,
        logical_y: i32,
        button: MouseButtonKind,
        double: bool,
    ) -> Result<()> {
        self.ops.lock().push(RecordedControlOp::Click {
            x: logical_x,
            y: logical_y,
            button,
            double,
        });
        Ok(())
    }

    fn mouse_button_state(
        &self,
        logical_x: i32,
        logical_y: i32,
        button: MouseButtonKind,
        pressed: bool,
    ) -> Result<()> {
        self.ops.lock().push(RecordedControlOp::ButtonState {
            x: logical_x,
            y: logical_y,
            button,
            pressed,
        });
        Ok(())
    }

    fn mouse_drag(
        &self,
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        button: MouseButtonKind,
    ) -> Result<()> {
        self.ops.lock().push(RecordedControlOp::Drag {
            from_x,
            from_y,
            to_x,
            to_y,
            button,
        });
        Ok(())
    }

    fn mouse_scroll(&self, pos: Option<(i32, i32)>, delta_x: i32, delta_y: i32) -> Result<()> {
        self.ops.lock().push(RecordedControlOp::Scroll {
            pos,
            delta_x,
            delta_y,
        });
        Ok(())
    }

    fn type_text(&self, text: &str, prefer_clipboard: bool) -> Result<()> {
        self.ops.lock().push(RecordedControlOp::TypeText {
            text: text.to_string(),
            prefer_clipboard,
        });
        Ok(())
    }

    fn key_tap(&self, key_name: &str) -> Result<()> {
        let _ = parse_key_name(key_name)?;
        self.ops
            .lock()
            .push(RecordedControlOp::KeyTap(key_name.to_string()));
        Ok(())
    }

    fn key_state(&self, key_name: &str, pressed: bool) -> Result<()> {
        let _ = parse_key_name(key_name)?;
        self.ops
            .lock()
            .push(RecordedControlOp::KeyState(key_name.to_string(), pressed));
        Ok(())
    }

    fn hotkey(&self, keys: &[String]) -> Result<()> {
        if keys.is_empty() {
            return Err(anyhow!("hotkey chord requires at least one key"));
        }
        for k in keys {
            let _ = parse_key_name(k)?;
        }
        self.ops
            .lock()
            .push(RecordedControlOp::Hotkey(keys.to_vec()));
        Ok(())
    }

    fn clipboard_get(&self) -> Result<String> {
        Ok(self.clipboard.lock().clone())
    }

    fn take_file_drag(&self) -> Result<Vec<std::path::PathBuf>> {
        Ok(std::mem::take(&mut *self.drag_files.lock()))
    }

    fn clipboard_set(&self, text: &str) -> Result<()> {
        *self.clipboard.lock() = text.to_string();
        Ok(())
    }

    fn list_windows(&self) -> Result<Vec<WindowSummary>> {
        Ok(vec![WindowSummary {
            id: 101,
            pid: 4242,
            title: "ZeroTwo Mock Terminal".into(),
            app_name: "Terminal".into(),
            x: 100,
            y: 80,
            width: 900,
            height: 600,
            is_minimized: false,
            is_focused: true,
        }])
    }

    fn focus_window(
        &self,
        _window_id: Option<u32>,
        app_name: Option<&str>,
        _title_contains: Option<&str>,
    ) -> Result<(String, String)> {
        let name = app_name.unwrap_or("Terminal").to_string();
        self.ops
            .lock()
            .push(RecordedControlOp::FocusWindow(name.clone()));
        Ok((name, "ZeroTwo Mock Terminal".into()))
    }

    fn inspect_ui_tree(
        &self,
        app_name: Option<&str>,
        _max_depth: u8,
    ) -> Result<(String, String, Vec<UiNode>)> {
        let app = app_name.unwrap_or("Terminal").to_string();
        Ok((
            app,
            "ZeroTwo Mock Terminal".into(),
            vec![UiNode {
                role: "AXButton".into(),
                title: "Submit".into(),
                value: None,
                x: 400,
                y: 300,
                width: 120,
                height: 40,
                center_x: 460,
                center_y: 320,
                enabled: true,
                focused: false,
                children: Vec::new(),
            }],
        ))
    }

    fn release_all_inputs(&self) {
        self.ops.lock().push(RecordedControlOp::ReleaseAllInputs);
    }

    fn query_cursor_shape(&self) -> RemoteCursorShape {
        *self.cursor_shape.lock()
    }

    fn cursor_position(&self) -> Option<(i32, i32)> {
        *self.cursor_position.lock()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_parser_handles_modifiers_arrows_function_keys_and_rejects_unknown() {
        assert_eq!(parse_key_name("Cmd").unwrap(), Key::Meta);
        assert_eq!(parse_key_name("ctrl").unwrap(), Key::Control);
        assert_eq!(parse_key_name("Option").unwrap(), Key::Alt);
        assert_eq!(parse_key_name("Enter").unwrap(), Key::Return);
        assert_eq!(parse_key_name("F12").unwrap(), Key::F12);
        assert_eq!(parse_key_name("C").unwrap(), Key::Unicode('c'));
        assert!(parse_key_name("").is_err());
        assert!(parse_key_name("NonExistentKeyName").is_err());
    }

    #[test]
    fn kill_switch_trip_and_reset_cycle() {
        let ks = KillSwitch::new();
        assert!(!ks.is_tripped());
        assert!(ks.ensure_armed_for_ai().is_ok());

        ks.trip("Human moved physical mouse");
        assert!(ks.is_tripped());
        let err = ks.ensure_armed_for_ai().unwrap_err().to_string();
        assert!(err.contains("Operation aborted by local user"));
        assert!(err.contains("Human moved physical mouse"));

        ks.reset();
        assert!(!ks.is_tripped());
        assert!(ks.ensure_armed_for_ai().is_ok());
    }

    #[test]
    fn double_click_execution_planner_prevents_triple_and_missed_double_clicks() {
        // Standalone AI MCP double_click -> emit 2 clicks immediately
        assert_eq!(plan_double_click_execution(None), (true, Duration::ZERO));

        // Fast (150ms) and normal (380ms) human GUI double-clicks -> coalesce into 1 remaining click
        assert_eq!(
            plan_double_click_execution(Some(Duration::from_millis(150))),
            (false, Duration::ZERO)
        );
        assert_eq!(
            plan_double_click_execution(Some(Duration::from_millis(380))),
            (false, Duration::ZERO)
        );

        // Boundary 470ms (near OS 500ms double-click expiry) -> wait 60ms reset guard, then emit 2 clicks
        assert_eq!(
            plan_double_click_execution(Some(Duration::from_millis(470))),
            (true, Duration::from_millis(60))
        );

        // > 530ms -> OS double-click state already expired, emit 2 clicks immediately
        assert_eq!(
            plan_double_click_execution(Some(Duration::from_millis(650))),
            (true, Duration::ZERO)
        );
    }

    #[test]
    fn fast_pointer_atomic_coord_pack_unpack_preserves_negative_multi_monitor_bounds() {
        for &(x, y) in &[
            (0, 0),
            (1919, 1079),
            (-2560, -120),
            (-3840, 2160),
            (i32::MIN, i32::MAX),
            (i32::MAX, i32::MIN),
        ] {
            assert_eq!(unpack_mouse_coords(pack_mouse_coords(x, y)), (x, y));
        }
    }

    #[test]
    fn fast_pointer_coalescing_fences_across_discrete_worker_events() {
        type FastMoveSlot = Arc<Mutex<Option<Arc<std::sync::atomic::AtomicU64>>>>;
        type JobQueue = Vec<Box<dyn FnOnce() -> &'static str>>;
        type TraceLog = Arc<Mutex<Vec<(String, i32, i32)>>>;

        let slot: FastMoveSlot = Arc::new(Mutex::new(None));
        let mut queue: JobQueue = Vec::new();
        let trace: TraceLog = Arc::new(Mutex::new(Vec::new()));

        let enqueue_fast =
            |x: i32, y: i32, slot: &FastMoveSlot, queue: &mut JobQueue, trace: &TraceLog| {
                let packed = pack_mouse_coords(x, y);
                let mut guard = slot.lock();
                if let Some(existing) = guard.as_ref() {
                    existing.store(packed, Ordering::Release);
                    return;
                }
                let cell = Arc::new(std::sync::atomic::AtomicU64::new(packed));
                *guard = Some(cell.clone());
                drop(guard);
                let slot_cl = slot.clone();
                let trace_cl = trace.clone();
                queue.push(Box::new(move || {
                    {
                        let mut g = slot_cl.lock();
                        if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cell)) {
                            *g = None;
                        }
                    }
                    let (lx, ly) = unpack_mouse_coords(cell.load(Ordering::Acquire));
                    trace_cl.lock().push(("move".into(), lx, ly));
                    "move"
                }));
            };

        // Pre-release drag moves coalesce into 1 cell -> (295, 298)
        enqueue_fast(120, 130, &slot, &mut queue, &trace);
        enqueue_fast(295, 298, &slot, &mut queue, &trace);

        // Discrete button release at (300, 300) detaches the active cell fence
        *slot.lock() = None;
        {
            let trace_cl = trace.clone();
            queue.push(Box::new(move || {
                trace_cl.lock().push(("release".into(), 300, 300));
                "release"
            }));
        }

        // Post-release moves BEFORE worker drains must NOT time-travel into pre-release move!
        enqueue_fast(550, 560, &slot, &mut queue, &trace);
        enqueue_fast(640, 480, &slot, &mut queue, &trace);

        assert_eq!(queue.len(), 3, "2 coalesced move cells + 1 discrete event");
        for job in queue {
            let _ = job();
        }
        assert_eq!(
            *trace.lock(),
            vec![
                ("move".into(), 295, 298),
                ("release".into(), 300, 300),
                ("move".into(), 640, 480),
            ]
        );
    }
}
