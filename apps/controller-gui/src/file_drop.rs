use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::Deserialize;
use tauri::{AppHandle, Emitter, Manager, State};
use zerotwo_agent::file_drop::{Transfer, transfer};

use super::{ControllerAppState, ZeroTwoClientSession};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    Disabled,
    ToRemote,
    Both,
}

struct Staged {
    _dir: tempfile::TempDir,
    paths: Vec<PathBuf>,
}

#[derive(Default)]
pub(super) struct SessionDrops {
    staged: Mutex<Option<Arc<Staged>>>,
    busy: tokio::sync::Mutex<()>,
}

#[tauri::command]
pub(super) fn set_file_drop_mode(state: State<'_, Arc<ControllerAppState>>, mode: Mode) {
    let active = state.active.lock();
    state.drop_mode.send_if_modified(|current| {
        let changed = *current != mode;
        *current = mode;
        changed
    });
    if mode != Mode::Both
        && let Some(w) = active.as_ref()
    {
        w.drops.staged.lock().take();
    }
}

struct Job {
    session: ZeroTwoClientSession,
    drops: Arc<SessionDrops>,
    mode: tokio::sync::watch::Receiver<Mode>,
}

impl Job {
    fn new(state: &ControllerAppState) -> Result<Self, String> {
        let active = state.active.lock();
        let w = active
            .as_ref()
            .filter(|w| !w.session.is_closed())
            .ok_or("远控已断开")?;
        Ok(Self {
            session: w.session.clone(),
            drops: w.drops.clone(),
            mode: state.drop_mode.subscribe(),
        })
    }

    async fn run(&mut self, app: &AppHandle, op: Transfer<'_>) -> Result<Vec<PathBuf>, String> {
        let _guard = self.drops.busy.try_lock().map_err(|_| "已有文件正在传输")?;
        let upload = matches!(op, Transfer::Upload(_));
        match (*self.mode.borrow(), upload) {
            (Mode::Both, _) | (Mode::ToRemote, true) => {}
            _ => return Err("当前模式不允许此方向的文件拖放".into()),
        }
        let mut last = Instant::now();
        let progress = |done: u64, total: u64| {
            if last.elapsed() > Duration::from_millis(180) {
                let _ = app.emit("zerotwo://file-progress", (upload, done, total));
                last = Instant::now();
            }
        };
        tokio::select! {
            biased;
            _ = self.mode.changed() => Err("拖放模式已切换，传输已取消".into()),
            res = transfer(&self.session, op, progress) => res.map_err(|e| e.to_string()),
        }
    }
}

// Only the native drop handler can supply local source paths.
pub(super) fn on_drop(app: &AppHandle, paths: &[PathBuf]) {
    let state = app.state::<Arc<ControllerAppState>>();
    let Ok(mut job) = Job::new(&state) else {
        return;
    };
    if paths.is_empty()
        || *job.mode.borrow() == Mode::Disabled
        || job
            .drops
            .staged
            .lock()
            .as_ref()
            .is_some_and(|s| paths.iter().any(|p| s.paths.contains(p)))
    {
        return;
    }
    let app = app.clone();
    let paths = paths.to_owned();
    tauri::async_runtime::spawn(async move {
        let result = job.run(&app, Transfer::Upload(&paths)).await;
        if !job.session.is_closed() {
            let message = match result {
                Ok(_) => format!("已发送 {} 个文件至被控端「下载 / ApusDesk」", paths.len()),
                Err(e) => format!("文件发送失败：{e}"),
            };
            let _ = app.emit("zerotwo://file-drop-result", message);
        }
    });
}

#[tauri::command]
pub(super) async fn prepare_file_drag(
    state: State<'_, Arc<ControllerAppState>>,
    app: AppHandle,
    from_drag: bool,
) -> Result<Vec<String>, String> {
    let mut job = Job::new(&state)?;
    let dir = tempfile::Builder::new()
        .prefix("apusdesk-drop-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let paths = job
        .run(
            &app,
            Transfer::Download {
                dir: dir.path(),
                from_drag,
            },
        )
        .await?;
    let names = paths
        .iter()
        .map(|p| {
            p.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let mut staged = job.drops.staged.lock();
    if job.mode.has_changed().unwrap_or(true) || job.session.is_closed() {
        return Err("文件拖放已取消".into());
    }
    *staged = Some(Arc::new(Staged { _dir: dir, paths }));
    Ok(names)
}

#[tauri::command]
pub(super) fn clear_file_drag(state: State<'_, Arc<ControllerAppState>>) {
    if let Some(w) = state.active.lock().as_ref() {
        w.drops.staged.lock().take();
    }
}

#[tauri::command]
pub(super) fn start_file_drag(
    state: State<'_, Arc<ControllerAppState>>,
    window: tauri::WebviewWindow,
) -> Result<(), String> {
    let job = Job::new(&state)?;
    if *job.mode.borrow() != Mode::Both {
        return Err("仅双向模式可以拖出文件".into());
    }
    let staged = job.drops.staged.lock().clone().ok_or("请重新拖取文件")?;
    let app = window.app_handle().clone();
    app.run_on_main_thread(move || {
        if job.mode.has_changed().unwrap_or(true)
            || job.session.is_closed()
            || !zerotwo_control::left_button_down()
        {
            return;
        }
        #[cfg(target_os = "linux")]
        let Ok(gtk_window) = window.gtk_window() else {
            return;
        };
        let result = drag::start_drag(
            #[cfg(target_os = "linux")]
            &gtk_window,
            #[cfg(not(target_os = "linux"))]
            &window,
            drag::DragItem::Files(staged.paths.clone()),
            drag::Image::Raw(include_bytes!("../icons/drag.png").to_vec()),
            move |_, _| {
                let _keep_alive = &staged;
            },
            drag::Options::default(),
        );
        if let Err(e) = result {
            let _ = window.emit("zerotwo://file-drop-result", format!("拖出失败：{e}"));
        }
    })
    .map_err(|e| e.to_string())
}
