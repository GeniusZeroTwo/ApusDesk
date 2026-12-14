use super::EnigoWorkerState;
use anyhow::Result;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use enigo::{Direction::Click, Key, Keyboard};
use std::path::PathBuf;

#[cfg(target_os = "macos")]
pub(super) fn drag_pasteboard() -> objc2::rc::Retained<objc2_app_kit::NSPasteboard> {
    use objc2_app_kit::{NSPasteboard, NSPasteboardNameDrag};
    NSPasteboard::pasteboardWithName(unsafe { NSPasteboardNameDrag })
}

#[cfg(target_os = "macos")]
pub(super) fn take_dragged_files(state: &mut EnigoWorkerState) -> Result<Vec<PathBuf>> {
    use objc2::ClassType;
    use objc2_foundation::{NSArray, NSURL};

    // Ignore stale pasteboard contents on text or window drags.
    let paths = objc2::rc::autoreleasepool(|_| {
        let board = drag_pasteboard();
        if board.changeCount() == state.drag_change_count {
            return Vec::new();
        }
        let classes = NSArray::from_slice(&[NSURL::class()]);
        let Some(items) = (unsafe { board.readObjectsForClasses_options(&classes, None) }) else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|obj| {
                let url = obj.downcast::<NSURL>().ok()?;
                if !url.isFileURL() {
                    return None;
                }
                url.path().map(|p| PathBuf::from(p.to_string()))
            })
            .collect::<Vec<_>>()
    });
    anyhow::ensure!(!paths.is_empty(), "没有正在拖动的文件");
    state.ensure_enigo()?.key(Key::Escape, Click)?;
    Ok(paths)
}

#[cfg(target_os = "windows")]
pub(super) fn take_dragged_files(state: &mut EnigoWorkerState) -> Result<Vec<PathBuf>> {
    use enigo::Direction::{Press, Release};
    use std::{thread, time::Duration};
    #[repr(C)]
    struct GuiThreadInfo {
        size: u32,
        flags: u32,
        windows: [isize; 6],
        caret: [i32; 4],
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> isize;
        fn GetClassNameW(window: isize, class: *mut u16, len: i32) -> i32;
        fn GetClipboardSequenceNumber() -> u32;
        fn GetGUIThreadInfo(thread: u32, info: *mut GuiThreadInfo) -> i32;
    }
    // Explorer retains its selection when an OLE drag is cancelled. Only
    // accept fresh CF_HDROP data, never a previous file on the clipboard.
    let window = unsafe { GetForegroundWindow() };
    let mut class = [0u16; 64];
    let n = unsafe { GetClassNameW(window, class.as_mut_ptr(), class.len() as i32) };
    let mut info = GuiThreadInfo {
        size: std::mem::size_of::<GuiThreadInfo>() as u32,
        flags: 0,
        windows: [0; 6],
        caret: [0; 4],
    };
    anyhow::ensure!(
        matches!(
            String::from_utf16_lossy(&class[..n as usize]).as_str(),
            "CabinetWClass" | "ExploreWClass" | "Progman" | "WorkerW"
        ) && unsafe { GetGUIThreadInfo(0, &mut info) } != 0
            && info.flags & 2 == 0,
        "没有正在拖动的文件"
    );
    state.ensure_enigo()?.key(Key::Escape, Click)?;
    thread::sleep(Duration::from_millis(35));
    state.release_all();
    anyhow::ensure!(unsafe { GetForegroundWindow() } == window, "文件窗口已切换");
    let before = unsafe { GetClipboardSequenceNumber() };
    let enigo = state.ensure_enigo()?;
    enigo.key(Key::Control, Press)?;
    let copied = enigo.key(Key::Unicode('c'), Click);
    enigo.key(Key::Control, Release)?;
    copied?;
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(25));
        if unsafe { GetClipboardSequenceNumber() } != before
            && let Ok(files) = arboard::Clipboard::new().and_then(|mut cb| cb.get().file_list())
            && !files.is_empty()
        {
            return Ok(files);
        }
    }
    anyhow::bail!("没有正在拖动的文件")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(super) fn take_dragged_files(_: &mut EnigoWorkerState) -> Result<Vec<PathBuf>> {
    anyhow::bail!("请先复制文件，再从拖放菜单取回")
}

/// Check physical state after asynchronous staging, even outside the webview.
pub fn left_button_down() -> bool {
    #[cfg(target_os = "macos")]
    {
        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {
            fn CGEventSourceButtonState(source: i32, button: u32) -> bool;
        }
        unsafe { CGEventSourceButtonState(0, 0) }
    }
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetAsyncKeyState(key: i32) -> i16;
        }
        unsafe { GetAsyncKeyState(1) < 0 }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        // Other platforms initiate a native drag only on a new tray press.
        true
    }
}
