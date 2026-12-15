//! Local Windows session privileges. No elevation or startup operation is an agent RPC.
use anyhow::{Context, Result, ensure};
use std::path::PathBuf;
use windows::{
    Win32::{
        Foundation::*,
        Security::{Authorization::ConvertSidToStringSidW, *},
        System::{Com::*, TaskScheduler::*, Threading::*, Variant::VARIANT},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{BSTR, HSTRING, Interface, Owned, PCWSTR, PWSTR, w},
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};

fn token(process: HANDLE) -> Result<Owned<HANDLE>> {
    let mut handle = HANDLE::default();
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut handle)?;
        Ok(Owned::new(handle))
    }
}

fn token_dword(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<u32> {
    let mut value = 0u32;
    unsafe {
        GetTokenInformation(token, class, Some((&raw mut value).cast()), 4, &mut 0)?;
    }
    Ok(value)
}

// TokenUser and TokenIntegrityLevel both return a SID_AND_ATTRIBUTES followed
// by the SID storage. Never move the buffer while reading its embedded pointer.
#[repr(C)]
#[derive(Default)]
struct TokenSid {
    attributes: SID_AND_ATTRIBUTES,
    storage: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
}

impl TokenSid {
    fn read(&mut self, token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<PSID> {
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some((&raw mut *self).cast()),
                size_of::<Self>() as u32,
                &mut 0,
            )?;
            let sid = self.attributes.Sid;
            ensure!(IsValidSid(sid).as_bool(), "无效的 Windows SID");
            Ok(sid)
        }
    }
}

fn integrity(token: HANDLE) -> Result<u32> {
    let mut data = TokenSid::default();
    let sid = data.read(token, TokenIntegrityLevel)?;
    unsafe {
        let n = *GetSidSubAuthorityCount(sid);
        ensure!(n > 0, "缺少完整性级别");
        Ok(*GetSidSubAuthority(sid, u32::from(n - 1)))
    }
}

fn window_integrity(window: HWND) -> Option<u32> {
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
        if pid == 0 || pid == std::process::id() {
            return None;
        }
        let process = Owned::new(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let other = token(*process).ok()?;
        integrity(*other).ok()
    }
}

pub(crate) fn higher_integrity_window() -> bool {
    // A failed token query (protected process, window closed, etc.) is not
    // evidence of UIPI. UIAccess senders are exempt from the normal restriction.
    unsafe {
        let Ok(own) = token(GetCurrentProcess()) else {
            return false;
        };
        let Ok(level) = integrity(*own) else {
            return false;
        };
        if token_dword(*own, TokenUIAccess).ok() != Some(0) {
            return false;
        }
        let higher = |window| window_integrity(window).is_some_and(|other| other > level);
        let foreground = GetForegroundWindow();
        if higher(foreground) {
            return true;
        }
        let mut point = POINT::default();
        if GetCursorPos(&mut point).is_err() {
            return false;
        }
        let target = WindowFromPoint(point);
        target != foreground && higher(target)
    }
}

fn current_user_sid() -> Result<String> {
    unsafe {
        let own = token(GetCurrentProcess())?;
        let mut data = TokenSid::default();
        let sid = data.read(*own, TokenUser)?;
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text)?;
        let result = text.to_string();
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(result?)
    }
}

fn elevated() -> Result<bool> {
    let own = token(unsafe { GetCurrentProcess() })?;
    Ok(token_dword(*own, TokenElevation)? != 0)
}

fn can_elevate() -> Result<bool> {
    let own = token(unsafe { GetCurrentProcess() })?;
    // Supplying another account's credentials would start a different host
    // with a different pairing token, settings and session identity.
    Ok(token_dword(*own, TokenElevationType)? == TokenElevationTypeLimited.0 as u32)
}

struct Apartment(bool);

impl Apartment {
    fn enter() -> Result<Self> {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            return Ok(Self(false));
        }
        hr.ok()?;
        Ok(Self(true))
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

/// Only relaunch the current application, never a path or options supplied by
/// the WebView. Keep the old host alive if the user declines the OS prompt.
pub fn request_admin_restart() -> Result<()> {
    ensure!(can_elevate()?, "请使用本机管理员账户操作");
    let _com = Apartment::enter()?;
    let file = HSTRING::from(std::env::current_exe()?.as_os_str());
    let args = HSTRING::from(format!("--wait-for-apusdesk={}", std::process::id()));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            if e.code() == ERROR_CANCELLED.to_hresult() {
                anyhow::bail!("已取消管理员重启，当前连接保持不变");
            }
            return Err(e.into());
        }
        ensure!(!info.hProcess.is_invalid(), "管理员进程未启动");
        let child = Owned::new(info.hProcess);
        ensure!(
            WaitForSingleObject(*child, 200) == WAIT_TIMEOUT,
            "管理员进程启动失败"
        );
    }
    Ok(())
}

/// Avoid attaching to the old instance's UDP listener or overwriting hub.json
/// while its graceful shutdown is still running.
pub fn wait_for_previous(pid: u32) -> Result<()> {
    unsafe {
        let handle = match OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            Ok(handle) => Owned::new(handle),
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            WaitForSingleObject(*handle, 30_000) == WAIT_OBJECT_0,
            "旧实例未退出"
        );
    }
    Ok(())
}

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE: &str = "ApusDeskAgent";
const LOGIN_SOURCE: &str = "dev.darling.apusdesk.login";

pub(super) fn normal_login() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN)
        .and_then(|k| k.get_raw_value(VALUE))
        .is_ok()
}

fn set_normal_login(enabled: bool) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN)?;
    let remove = |name: &str| match key.delete_value(name) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    };
    remove("ZeroTwoAgent")?;
    if enabled {
        let exe = std::env::current_exe()?;
        key.set_value(VALUE, &format!("\"{}\" --minimized", exe.display()))?;
    } else {
        remove(VALUE)?;
    }
    Ok(())
}

// Never schedule a privileged launch from Downloads, a user-writable desktop,
// a removable drive, or a path passed in via IPC.
fn installed_exe() -> Result<PathBuf> {
    let root = unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None)?;
        let dir = path.to_string();
        CoTaskMemFree(Some(path.0.cast()));
        PathBuf::from(dir?)
    };
    let exe = std::env::current_exe()?;
    let expected = root.join("ApusDesk").join("ApusDesk.exe");
    ensure!(
        exe.canonicalize()? == root.canonicalize()?.join("ApusDesk").join("ApusDesk.exe"),
        "请将程序安装到 {} 后再启用管理员自启",
        expected.display()
    );
    Ok(expected)
}

struct LoginTask {
    service: ITaskService,
    folder: ITaskFolder,
    name: BSTR,
    user: BSTR,
    _com: Apartment,
}

impl LoginTask {
    fn open() -> Result<Self> {
        let com = Apartment::enter()?;
        let sid = current_user_sid()?;
        unsafe {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            let none = VARIANT::default();
            service.Connect(&none, &none, &none, &none)?;
            Ok(Self {
                folder: service.GetFolder(&BSTR::from("\\"))?,
                service,
                name: BSTR::from(format!("ApusDesk Login {sid}")),
                user: BSTR::from(sid),
                _com: com,
            })
        }
    }

    fn registered(&self) -> Result<Option<IRegisteredTask>> {
        unsafe {
            match self.folder.GetTask(&self.name) {
                Ok(task) => {
                    let definition = task.Definition()?;
                    let mut source = BSTR::default();
                    definition.RegistrationInfo()?.Source(&mut source)?;
                    let mut level = TASK_RUNLEVEL_TYPE::default();
                    definition.Principal()?.RunLevel(&mut level)?;
                    ensure!(
                        source == LOGIN_SOURCE && level == TASK_RUNLEVEL_HIGHEST,
                        "存在其他同名登录任务，请检查 Windows 任务计划程序"
                    );
                    Ok(Some(task))
                }
                Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    }

    fn create(&self) -> Result<()> {
        let exe = installed_exe()?;
        unsafe {
            let task = self.service.NewTask(0)?;
            let registration = task.RegistrationInfo()?;
            registration.SetSource(&BSTR::from(LOGIN_SOURCE))?;
            registration.SetDescription(&BSTR::from(
                "ApusDesk · 当前用户登录时以管理员权限启动，可在本机被控安全策略中关闭",
            ))?;
            let principal = task.Principal()?;
            principal.SetUserId(&self.user)?;
            principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)?;
            principal.SetRunLevel(TASK_RUNLEVEL_HIGHEST)?;
            let login: ILogonTrigger = task.Triggers()?.Create(TASK_TRIGGER_LOGON)?.cast()?;
            login.SetUserId(&self.user)?;
            let action: IExecAction = task.Actions()?.Create(TASK_ACTION_EXEC)?.cast()?;
            action.SetPath(&BSTR::from(exe.to_str().context("无效的安装路径")?))?;
            action.SetArguments(&BSTR::from("--minimized"))?;
            let settings = task.Settings()?;
            settings.SetAllowDemandStart(VARIANT_FALSE)?;
            settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE)?;
            settings.SetStopIfGoingOnBatteries(VARIANT_FALSE)?;
            settings.SetExecutionTimeLimit(&BSTR::from("PT0S"))?;
            settings.SetMultipleInstances(TASK_INSTANCES_IGNORE_NEW)?;
            let none = VARIANT::default();
            self.folder.RegisterTaskDefinition(
                &self.name,
                &task,
                TASK_CREATE.0,
                &none,
                &none,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &none,
            )?;
        }
        Ok(())
    }
}

pub(super) fn admin_login() -> Result<bool> {
    let task = LoginTask::open()?;
    Ok(match task.registered()? {
        Some(registered) => unsafe { registered.Enabled()?.as_bool() },
        None => false,
    })
}

#[derive(serde::Serialize)]
pub struct HostAccess {
    elevated: bool,
    can_elevate: bool,
    admin_login: Option<bool>,
    installed: bool,
}

pub fn host_access() -> Result<HostAccess> {
    Ok(HostAccess {
        elevated: elevated()?,
        can_elevate: can_elevate()?,
        admin_login: admin_login().ok(),
        installed: installed_exe().is_ok(),
    })
}

pub(super) fn set_login(enabled: bool, admin: bool) -> Result<()> {
    let task = match LoginTask::open() {
        Ok(task) => task,
        // Keep normal startup usable on machines without Task Scheduler.
        Err(_) if !admin && (enabled || normal_login()) => return set_normal_login(enabled),
        Err(e) => return Err(e.context("无法连接 Windows 任务计划程序")),
    };
    let previous = task.registered()?;
    if enabled && admin {
        ensure!(elevated()?, "请先以管理员身份重启 ApusDesk");
        if let Some(registered) = &previous {
            installed_exe()?;
            ensure!(
                unsafe { registered.Enabled()?.as_bool() },
                "计划任务已被系统禁用，请在任务计划程序中检查"
            );
        } else {
            task.create()?;
        }
        if let Err(e) = set_normal_login(false) {
            if previous.is_none() {
                unsafe { task.folder.DeleteTask(&task.name, 0) }
                    .context("普通自启清理失败，且无法撤销管理员自启")?;
            }
            return Err(e);
        }
    } else if previous.is_some() {
        ensure!(elevated()?, "请先以管理员身份重启，再关闭管理员自启");
        let was_normal = normal_login();
        set_normal_login(enabled)?;
        if let Err(e) = unsafe { task.folder.DeleteTask(&task.name, 0) } {
            if enabled && !was_normal {
                set_normal_login(false).context("无法撤销普通自启")?;
            }
            return Err(e.into());
        }
    } else {
        set_normal_login(enabled)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_current_windows_security_context() -> Result<()> {
        let own = token(unsafe { GetCurrentProcess() })?;
        let level = integrity(*own)?;
        assert!(current_user_sid()?.starts_with("S-1-"));
        if can_elevate()? {
            assert!(!elevated()? && level < 0x3000);
        }
        if elevated()? {
            assert!(level >= 0x3000);
        }
        assert!(window_integrity(HWND::default()).is_none());
        Ok(())
    }
}
