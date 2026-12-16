//! Safe archive extraction, binary header validation, atomic in-place self-replacement
//! (macOS `ApusDesk.app` / Mach-O & Windows portable `.exe` / `%ProgramFiles%\ApusDesk\ApusDesk.exe`
//! with UAC re-verified helper), automatic rollback on failure, and `--wait-for-apusdesk` relaunch.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail, ensure};

#[cfg(windows)]
use serde::{Deserialize, Serialize};

#[cfg(windows)]
use crate::crypto::{embedded_pq_pubkey_b64, sha256_bytes};
use crate::manifest::UpdateManifest;
#[cfg(windows)]
use crate::manifest::{MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, ensure_strict_upgrade_allowed};

/// Default `~/.apusdesk` configuration directory shared with the main application.
pub fn default_update_config_dir() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    home.join(".apusdesk")
}

#[cfg(any(feature = "client", windows))]
pub(crate) fn atomic_write_json_0600<T: serde::Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let encoded = serde_json::to_vec_pretty(val)?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let res = fs::write(&tmp, &encoded).and_then(|_| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)
    });
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(path, &encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

/// Maximum uncompressed bytes extracted from an update archive (`512 MiB`).
pub const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum entry count inside an update archive (`2048`).
pub const MAX_ARCHIVE_ENTRIES: usize = 2048;

/// Maximum symlink resolution depth inside a macOS `.app` bundle archive.
const MAX_SYMLINK_HOPS: usize = 32;

/// CLI flag passed when spawning a newly updated instance so it waits for the old PID to release
/// UDP listener ports (`19020`) and `~/.apusdesk/hub.json` before initializing.
pub const WAIT_FOR_APUSDESK_PREFIX: &str = "--wait-for-apusdesk=";

/// Internal Windows UAC helper flag used ONLY when non-elevated `%ProgramFiles%\ApusDesk\ApusDesk.exe`
/// requests administrator self-replacement of its own `std::env::current_exe()`.
pub const APPLY_ELEVATED_UPDATE_FLAG: &str = "--apply-elevated-update";

/// Prefix form `--apply-elevated-update=<spec_path>` so elevated UAC helpers locate the pending
/// update descriptor even when UAC elevates into a separate local Administrator profile.
pub const APPLY_ELEVATED_UPDATE_PREFIX: &str = "--apply-elevated-update=";

/// Check whether an OS process `pid` is currently alive.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }

    #[cfg(windows)]
    {
        use windows::{
            Win32::{
                Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, STILL_ACTIVE},
                System::Threading::{
                    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                },
            },
            core::Owned,
        };
        unsafe {
            match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(h) => {
                    let owned = Owned::new(h);
                    let mut code = 0u32;
                    if GetExitCodeProcess(*owned, &mut code).is_ok() {
                        code == STILL_ACTIVE.0 as u32
                    } else {
                        true
                    }
                }
                Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => false,
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => true,
                Err(_) => false,
            }
        }
    }

    #[cfg(unix)]
    {
        let Ok(target) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if target <= 0 {
            return false;
        }
        let rc = unsafe { libc::kill(target, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// Wait up to 30 seconds for a previous `ApusDesk` instance (`pid`) to terminate cleanly.
pub fn wait_for_previous_instance(pid: u32) -> Result<()> {
    if pid == 0 || pid == std::process::id() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        use std::time::{Duration, Instant};
        use windows::{
            Win32::{
                Foundation::{
                    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, STILL_ACTIVE, WAIT_OBJECT_0,
                },
                System::Threading::{
                    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                    PROCESS_SYNCHRONIZE, WaitForSingleObject,
                },
            },
            core::Owned,
        };
        unsafe {
            match OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
                Ok(h) => {
                    let handle = Owned::new(h);
                    ensure!(
                        WaitForSingleObject(*handle, 30_000) == WAIT_OBJECT_0,
                        "等待旧版本进程 (PID={pid}) 退出超时"
                    );
                    Ok(())
                }
                Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => Ok(()),
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    // Fallback when waiting across integrity levels (e.g. Medium waiting on High):
                    // poll `PROCESS_QUERY_LIMITED_INFORMATION` + `GetExitCodeProcess`.
                    let query_handle =
                        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                            Ok(qh) => Owned::new(qh),
                            Err(qe) if qe.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                                return Ok(());
                            }
                            Err(qe) if qe.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                                // PID was likely recycled by a protected system process; yield briefly.
                                std::thread::sleep(Duration::from_millis(250));
                                return Ok(());
                            }
                            Err(qe) => return Err(qe.into()),
                        };
                    let deadline = Instant::now() + Duration::from_secs(30);
                    while Instant::now() < deadline {
                        let mut code = 0u32;
                        if GetExitCodeProcess(*query_handle, &mut code).is_err()
                            || code != STILL_ACTIVE.0 as u32
                        {
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    bail!("等待旧版本进程 (PID={pid}) 退出超时")
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    #[cfg(unix)]
    {
        use std::time::{Duration, Instant};
        let Ok(target) = libc::pid_t::try_from(pid) else {
            return Ok(());
        };
        if target <= 0 {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let rc = unsafe { libc::kill(target, 0) };
            if rc != 0 {
                let errno = io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::ESRCH) {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        bail!("等待旧版本进程 (PID={pid}) 退出超时")
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        Ok(())
    }
}

fn parse_pid_after_prefix(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?;
    let mid = if suffix.is_empty() {
        rest
    } else {
        rest.strip_suffix(suffix)?
    };
    let digits = mid.split(['-', '.']).next()?;
    digits.parse::<u32>().ok().filter(|&p| p > 0)
}

fn should_cleanup_pid_tagged(owner_pid: Option<u32>) -> bool {
    match owner_pid {
        Some(pid) => !is_pid_alive(pid),
        None => true,
    }
}

fn cleanup_install_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(pid_opt) = s
            .strip_prefix(".ApusDesk.exe.old.")
            .or_else(|| s.strip_prefix(".ApusDesk.exe.new."))
            .or_else(|| s.strip_prefix(".apusdesk-old-"))
            .or_else(|| s.strip_prefix(".apusdesk-new-"))
            .or_else(|| s.strip_prefix(".apusdesk-verified-pkg-"))
            .map(|tail| tail.parse::<u32>().ok())
        {
            if should_cleanup_pid_tagged(pid_opt) {
                let _ = fs::remove_file(entry.path());
            }
        } else if s.starts_with(".apusdesk-backup-") {
            let pid_opt = parse_pid_after_prefix(s, ".apusdesk-backup-", ".app")
                .or_else(|| parse_pid_after_prefix(s, ".apusdesk-backup-", ""));
            if should_cleanup_pid_tagged(pid_opt) {
                let _ = fs::remove_dir_all(entry.path());
            }
        } else if s.starts_with(".apusdesk-stage-") {
            let pid_opt = parse_pid_after_prefix(s, ".apusdesk-stage-", "");
            if should_cleanup_pid_tagged(pid_opt) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Liveness-aware cleanup of leftover `.old` binaries, backups, and temporary staging directories
/// belonging to already-terminated PIDs (never touching in-flight staging directories of live PIDs).
pub fn cleanup_stale_update_files_for_paths(cur_exe: &Path, updates_dir: &Path) {
    let old_direct = add_file_suffix(cur_exe, ".old");
    let _ = fs::remove_file(&old_direct);

    if let Some(exe_dir) = cur_exe.parent() {
        cleanup_install_dir(exe_dir);
    }
    if let Some(app_bundle) = find_enclosing_macos_app_bundle(cur_exe)
        && let Some(bundle_parent) = app_bundle.parent()
    {
        cleanup_install_dir(bundle_parent);
    }

    let Ok(entries) = fs::read_dir(updates_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.starts_with("staging-") {
            let owner_pid = parse_pid_after_prefix(s, "staging-", "");
            if should_cleanup_pid_tagged(owner_pid) {
                let _ = fs::remove_dir_all(entry.path());
            }
        } else if s == "elevated_apply.json" {
            let _ = fs::remove_file(entry.path());
        } else if s.starts_with("elevated_apply_") && s.ends_with(".json") {
            let owner_pid = parse_pid_after_prefix(s, "elevated_apply_", ".json");
            if should_cleanup_pid_tagged(owner_pid) {
                let _ = fs::remove_file(entry.path());
            }
        } else if s.starts_with("elevated_error_") && s.ends_with(".txt") {
            let owner_pid = parse_pid_after_prefix(s, "elevated_error_", ".txt");
            if should_cleanup_pid_tagged(owner_pid) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Best-effort startup cleanup of leftover `.old` binaries, backups, and temporary staging directories.
pub fn cleanup_stale_update_files() {
    let updates_dir = default_update_config_dir().join("updates");
    if let Ok(cur_exe) = std::env::current_exe() {
        cleanup_stale_update_files_for_paths(&cur_exe, &updates_dir);
    }
}

fn add_file_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Validate that a relative archive entry path contains ONLY `Component::Normal` segments
/// (blocking `..`, absolute `/`, Windows drive prefixes, and empty paths).
fn sanitize_relative_archive_path(raw: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("归档条目路径包含非 UTF-8 字符"))?;
                ensure!(
                    !s.is_empty() && s != "." && s != ".." && !s.contains('\0'),
                    "非法归档路径段: {s}"
                );
                clean.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("拦截归档路径穿越攻击 (Path Traversal): {}", raw.display());
            }
        }
    }
    Ok(clean)
}

/// Ensure every existing ancestor directory between `base` and `base.join(rel_parent)` is a real
/// directory and NOT a symbolic link.
fn ensure_real_dir_ancestors(base: &Path, rel: &Path) -> Result<()> {
    let mut cur = base.to_path_buf();
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    for comp in parent.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    ensure!(
                        !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                        "拦截通过非目录或符号链接父路径写入归档条目: {}",
                        rel.display()
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
enum PendingStep {
    CurDir,
    ParentDir,
    Normal(String),
}

fn collect_link_steps(target: &Path) -> Result<Vec<PendingStep>> {
    ensure!(
        !target.is_absolute(),
        "禁止归档内包含绝对路径符号链接: {}",
        target.display()
    );
    let mut steps = Vec::new();
    for comp in target.components() {
        match comp {
            Component::CurDir => steps.push(PendingStep::CurDir),
            Component::ParentDir => steps.push(PendingStep::ParentDir),
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("符号链接目标包含非 UTF-8 字符"))?;
                ensure!(
                    !s.is_empty() && !s.contains('\0'),
                    "非法符号链接路径段: {s}"
                );
                steps.push(PendingStep::Normal(s.to_string()));
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("拦截非法符号链接目标: {}", target.display());
            }
        }
    }
    ensure!(
        !steps.is_empty(),
        "符号链接目标不能为空: {}",
        target.display()
    );
    Ok(steps)
}

/// Simulate POSIX `namei` path resolution across ALL symlinks in `symlink_map` (including
/// multi-hop intermediate directory symlinks, chained relative targets like `Current/../../x`,
/// and cyclic links) to guarantee no symlink or path inside the archive can ever escape
/// `root_component` (`ApusDesk.app`).
fn resolve_bundle_steps(
    start_resolved: Vec<String>,
    mut pending: Vec<PendingStep>,
    symlink_map: &BTreeMap<PathBuf, PathBuf>,
    root_component: &str,
    context_label: &Path,
) -> Result<Vec<String>> {
    let mut cur = start_resolved;
    let mut hops: usize = 0;
    // Reverse so we can `pop()` from the end in O(1) FIFO order.
    pending.reverse();

    while let Some(step) = pending.pop() {
        match step {
            PendingStep::CurDir => {}
            PendingStep::ParentDir => {
                ensure!(
                    cur.len() > 1,
                    "拦截归档符号链接逃逸攻击 (Symlink Escape): {}",
                    context_label.display()
                );
                cur.pop();
            }
            PendingStep::Normal(seg) => {
                cur.push(seg);
                let candidate: PathBuf = cur.iter().collect();
                if let Some(nested_target) = symlink_map.get(&candidate) {
                    hops += 1;
                    ensure!(
                        hops <= MAX_SYMLINK_HOPS,
                        "拦截归档符号链接循环嵌套攻击: {}",
                        context_label.display()
                    );
                    cur.pop();
                    let nested_steps = collect_link_steps(nested_target)?;
                    for ns in nested_steps.into_iter().rev() {
                        pending.push(ns);
                    }
                }
            }
        }
        ensure!(
            cur.first().map(String::as_str) == Some(root_component),
            "符号链接目标逃逸出 {root_component}: {}",
            context_label.display()
        );
    }

    Ok(cur)
}

fn verify_all_bundle_symlinks(
    symlink_map: &BTreeMap<PathBuf, PathBuf>,
    all_entry_paths: &[PathBuf],
    root_component: &str,
) -> Result<()> {
    // 1. Verify every symlink (resolving its own parent path through `symlink_map` first, then walking its target).
    for (entry_rel, link_target) in symlink_map {
        let parent_steps: Vec<PendingStep> = entry_rel
            .parent()
            .into_iter()
            .flat_map(Path::components)
            .filter_map(|c| match c {
                Component::Normal(s) => s.to_str().map(|v| PendingStep::Normal(v.to_string())),
                _ => None,
            })
            .collect();
        ensure!(
            !parent_steps.is_empty(),
            "禁止将顶层 {root_component} 本身替换为符号链接"
        );
        let resolved_parent =
            resolve_bundle_steps(Vec::new(), parent_steps, symlink_map, root_component, entry_rel)?;
        let target_steps = collect_link_steps(link_target)?;
        let _ = resolve_bundle_steps(
            resolved_parent,
            target_steps,
            symlink_map,
            root_component,
            entry_rel,
        )?;
    }

    // 2. Reject any regular file, directory, or symlink whose ancestor path traverses another symlink.
    for p in all_entry_paths {
        let mut prefix = PathBuf::new();
        if let Some(parent) = p.parent() {
            for comp in parent.components() {
                if let Component::Normal(seg) = comp {
                    prefix.push(seg);
                    ensure!(
                        !symlink_map.contains_key(&prefix),
                        "拦截归档通过符号链接父目录写入子条目: {} (符号链接父目录 {})",
                        p.display(),
                        prefix.display()
                    );
                }
            }
        }
    }

    Ok(())
}

/// Extract a verified macOS `ApusDesk-*.app.tar.gz` archive into `dest_dir/ApusDesk.app`
/// with strict Tar-Slip, multi-hop symlink-escape, decompression-bomb, and Mach-O binary checks.
pub fn extract_macos_app_tar_gz(archive_path: &Path, dest_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest_dir)?;
    let app_dir = dest_dir.join("ApusDesk.app");
    if fs::symlink_metadata(&app_dir).is_ok() {
        fs::remove_dir_all(&app_dir)?;
    }

    let tar_gz = fs::File::open(archive_path)
        .with_context(|| format!("无法打开 macOS 更新归档: {}", archive_path.display()))?;
    let gz = flate2::read::GzDecoder::new(tar_gz);
    let mut archive = tar::Archive::new(gz);
    archive.set_preserve_permissions(false);
    archive.set_unpack_xattrs(false);

    let mut total_bytes: u64 = 0;
    let mut entry_count: usize = 0;
    let mut pending_symlinks: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut all_entry_paths: Vec<PathBuf> = Vec::new();

    for entry_res in archive.entries().context("读取 tar.gz 归档头失败")? {
        let mut entry = entry_res.context("解析 tar.gz 条目失败")?;
        entry_count += 1;
        ensure!(
            entry_count <= MAX_ARCHIVE_ENTRIES,
            "更新归档文件条目过多 (>{MAX_ARCHIVE_ENTRIES})"
        );

        let entry_type = entry.header().entry_type();
        if entry_type.is_pax_global_extensions() {
            continue;
        }

        let raw_path = entry.path().context("无效的 tar 条目路径")?.into_owned();
        let clean_rel = sanitize_relative_archive_path(&raw_path)?;
        if clean_rel.as_os_str().is_empty() {
            continue;
        }

        let first_seg = clean_rel
            .components()
            .next()
            .and_then(|c| match c {
                Component::Normal(s) => s.to_str(),
                _ => None,
            })
            .unwrap_or("");
        ensure!(
            first_seg == "ApusDesk.app",
            "macOS 热更新归档顶层目录必须为 ApusDesk.app，发现非法条目: {}",
            clean_rel.display()
        );

        let out_path = dest_dir.join(&clean_rel);
        all_entry_paths.push(clean_rel.clone());

        if entry_type.is_dir() {
            ensure_real_dir_ancestors(dest_dir, &clean_rel)?;
            match fs::symlink_metadata(&out_path) {
                Ok(meta) => {
                    ensure!(
                        !meta.file_type().is_symlink() && meta.file_type().is_dir(),
                        "归档目录条目与已有非目录文件冲突: {}",
                        clean_rel.display()
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&out_path)?;
                }
                Err(e) => return Err(e.into()),
            }
        } else if entry_type.is_file() {
            ensure_real_dir_ancestors(dest_dir, &clean_rel)?;
            ensure!(
                fs::symlink_metadata(&out_path).is_err()
                    && !pending_symlinks.contains_key(&clean_rel),
                "拒绝归档内重复覆盖路径条目: {}",
                clean_rel.display()
            );
            let remaining = MAX_EXTRACTED_BYTES.saturating_sub(total_bytes);
            let mut limited = (&mut entry).take(remaining.saturating_add(1));
            let mut out_file = fs::File::create(&out_path)?;
            let copied = io::copy(&mut limited, &mut out_file)?;
            total_bytes = total_bytes.saturating_add(copied);
            ensure!(
                total_bytes <= MAX_EXTRACTED_BYTES,
                "更新归档解压体积超出安全上限 ({MAX_EXTRACTED_BYTES} bytes)"
            );
            out_file.flush()?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let header_mode = entry.header().mode().unwrap_or(0o644) & 0o777;
                let is_macos_exec = clean_rel.starts_with("ApusDesk.app/Contents/MacOS");
                let final_mode = if is_macos_exec || (header_mode & 0o111 != 0) {
                    0o755
                } else {
                    0o644
                };
                let _ = out_file.set_permissions(fs::Permissions::from_mode(final_mode));
            }
        } else if entry_type.is_symlink() {
            let link_target = entry
                .link_name()
                .context("读取符号链接目标失败")?
                .ok_or_else(|| anyhow!("符号链接缺少目标路径"))?
                .into_owned();
            let _ = collect_link_steps(&link_target)?;
            ensure!(
                fs::symlink_metadata(&out_path).is_err()
                    && !pending_symlinks.contains_key(&clean_rel),
                "拒绝归档内重复符号链接路径条目: {}",
                clean_rel.display()
            );
            pending_symlinks.insert(clean_rel, link_target);
        } else {
            bail!(
                "拒绝归档中的非常规文件类型 ({:?}): {}",
                entry_type,
                clean_rel.display()
            );
        }
    }

    // Validate all symlinks across multi-hop chains BEFORE materializing a single symlink on disk!
    verify_all_bundle_symlinks(&pending_symlinks, &all_entry_paths, "ApusDesk.app")?;

    #[cfg(unix)]
    for (clean_rel, link_target) in &pending_symlinks {
        ensure_real_dir_ancestors(dest_dir, clean_rel)?;
        let out_path = dest_dir.join(clean_rel);
        ensure!(
            fs::symlink_metadata(&out_path).is_err(),
            "符号链接目标路径已被占用: {}",
            clean_rel.display()
        );
        std::os::unix::fs::symlink(link_target, &out_path)?;
    }

    #[cfg(not(unix))]
    ensure!(
        pending_symlinks.is_empty(),
        "当前平台不支持解压 Unix 符号链接"
    );

    let plist_path = app_dir.join("Contents").join("Info.plist");
    let main_bin = app_dir.join("Contents").join("MacOS").join("ApusDesk");

    ensure!(
        plist_path.is_file(),
        "更新归档缺少 ApusDesk.app/Contents/Info.plist"
    );
    ensure!(
        main_bin.is_file(),
        "更新归档缺少主程序 ApusDesk.app/Contents/MacOS/ApusDesk"
    );
    verify_macho_binary(&main_bin)?;

    #[cfg(target_os = "macos")]
    clear_macos_quarantine_recursive(&app_dir);

    Ok(app_dir)
}

fn verify_macho_binary(bin_path: &Path) -> Result<()> {
    let mut f = fs::File::open(bin_path)?;
    let meta = f.metadata()?;
    ensure!(
        meta.len() >= 4096,
        "macOS 可执行文件体积异常过小 ({} bytes)",
        meta.len()
    );
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic)?;
    let is_macho = matches!(
        magic,
        // MH_MAGIC_64 / MH_CIGAM_64
        [0xCF, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            // FAT_MAGIC / FAT_CIGAM (Universal binary)
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
    );
    ensure!(is_macho, "解压出的 ApusDesk 主程序不是有效的 macOS Mach-O 二进制文件");
    Ok(())
}

#[cfg(target_os = "macos")]
fn clear_macos_quarantine_recursive(root: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    if let Ok(c_path) = CString::new(root.as_os_str().as_bytes()) {
        unsafe {
            let _ = libc::removexattr(
                c_path.as_ptr(),
                c"com.apple.quarantine".as_ptr(),
                libc::XATTR_NOFOLLOW,
            );
        }
    }
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.is_dir()
        && let Ok(entries) = fs::read_dir(root)
    {
        for entry in entries.flatten() {
            clear_macos_quarantine_recursive(&entry.path());
        }
    }
}

/// Extract `ApusDesk.exe` from a verified Windows `.zip` (or raw `.exe`) update package into
/// `dest_exe`, enforcing Zip-Slip protection, decompression size limits, and PE `MZ` + `PE\0\0` checks.
pub fn extract_windows_exe_from_package(
    package_path: &Path,
    artifact_name: &str,
    dest_exe: &Path,
) -> Result<()> {
    if let Some(parent) = dest_exe.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let res: Result<()> = (|| {
        let lower = artifact_name.to_ascii_lowercase();
        if lower.ends_with(".zip") {
            let reader = fs::File::open(package_path).with_context(|| {
                format!("无法打开 Windows 更新压缩包: {}", package_path.display())
            })?;
            let mut archive = zip::ZipArchive::new(reader).context("解析 Windows ZIP 更新包失败")?;
            ensure!(
                archive.len() <= 128,
                "Windows ZIP 更新包内文件条目过多 ({} > 128)",
                archive.len()
            );

            let mut target_idx: Option<usize> = None;
            let mut found_root_exe = false;
            for i in 0..archive.len() {
                let file = archive.by_index(i).context("读取 ZIP 条目失败")?;
                let Some(enclosed) = file.enclosed_name() else {
                    bail!(
                        "拦截 ZIP 路径穿越条目: {}",
                        file.name().unwrap_or_else(|_| "<non-utf8>".into())
                    );
                };
                let clean = sanitize_relative_archive_path(&enclosed)?;
                if file.is_dir() {
                    continue;
                }
                ensure!(
                    !file.is_symlink(),
                    "拒绝 Windows ZIP 更新包中的符号链接条目: {}",
                    clean.display()
                );
                let is_apusdesk_exe = clean
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("ApusDesk.exe"));
                if is_apusdesk_exe {
                    // Prefer root-level `ApusDesk.exe` over nested paths while still scanning
                    // all remaining entries for Zip-Slip / symlink violations.
                    if clean.components().count() == 1 && !found_root_exe {
                        target_idx = Some(i);
                        found_root_exe = true;
                    } else if target_idx.is_none() {
                        target_idx = Some(i);
                    }
                }
            }

            let idx =
                target_idx.ok_or_else(|| anyhow!("Windows 更新压缩包内未找到 ApusDesk.exe"))?;
            let mut zip_entry = archive.by_index(idx)?;
            let mut limited = (&mut zip_entry).take(MAX_EXTRACTED_BYTES.saturating_add(1));
            let mut out = fs::File::create(dest_exe)?;
            let written = io::copy(&mut limited, &mut out)?;
            ensure!(
                written <= MAX_EXTRACTED_BYTES,
                "ApusDesk.exe 解压体积超出安全上限 ({MAX_EXTRACTED_BYTES} bytes)"
            );
            out.flush()?;
            out.sync_all()?;
        } else if lower.ends_with(".exe") {
            let mut src = fs::File::open(package_path)?;
            let mut limited = (&mut src).take(MAX_EXTRACTED_BYTES.saturating_add(1));
            let mut out = fs::File::create(dest_exe)?;
            let written = io::copy(&mut limited, &mut out)?;
            ensure!(
                written <= MAX_EXTRACTED_BYTES,
                "ApusDesk.exe 体积超出安全上限"
            );
            out.flush()?;
            out.sync_all()?;
        } else {
            bail!("不支持的 Windows 更新包格式: {artifact_name}");
        }

        verify_pe_executable(dest_exe)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(dest_exe);
    }
    res
}

pub fn verify_pe_executable(exe_path: &Path) -> Result<()> {
    let mut f = fs::File::open(exe_path)?;
    let meta = f.metadata()?;
    ensure!(
        meta.len() >= 4096,
        "Windows 可执行文件体积异常过小 ({} bytes)",
        meta.len()
    );
    let mut header = [0u8; 64];
    f.read_exact(&mut header)?;
    ensure!(
        &header[0..2] == b"MZ",
        "解压出的 ApusDesk.exe 不是有效的 Windows PE 可执行程序 (缺少 MZ 头)"
    );
    let pe_offset = u32::from_le_bytes([header[60], header[61], header[62], header[63]]) as u64;
    ensure!(
        pe_offset >= 64 && pe_offset.saturating_add(4) <= meta.len(),
        "Windows PE 头偏移量无效"
    );
    f.seek(SeekFrom::Start(pe_offset))?;
    let mut pe_sig = [0u8; 4];
    f.read_exact(&mut pe_sig)?;
    ensure!(
        &pe_sig == b"PE\0\0",
        "解压出的 ApusDesk.exe 缺少有效的 PE COFF 签名头 (PE\\0\\0)"
    );
    Ok(())
}

/// Locate the enclosing `.app` bundle directory when `current_exe` is `<Bundle.app>/Contents/MacOS/<bin>`.
pub fn find_enclosing_macos_app_bundle(current_exe: &Path) -> Option<PathBuf> {
    let macos_dir = current_exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    let app_name = app_dir.file_name()?.to_str()?;
    if app_name.ends_with(".app") {
        Some(app_dir.to_path_buf())
    } else {
        None
    }
}

/// Atomically replace a macOS `.app` bundle (or standalone Mach-O binary) with the verified
/// `.app.tar.gz` archive at `archive_path`, returning the executable path to relaunch and a
/// rollback guard in case spawning fails.
pub struct StagedSwapRollback {
    target_path: PathBuf,
    backup_path: PathBuf,
    staging_dir: PathBuf,
    committed: bool,
}

impl StagedSwapRollback {
    /// Mark the swap & relaunch as permanently committed and remove backup + staging directories.
    pub fn commit_and_cleanup(mut self) {
        self.committed = true;
        if self.backup_path.is_dir() {
            let _ = fs::remove_dir_all(&self.backup_path);
        } else {
            let _ = fs::remove_file(&self.backup_path);
        }
        let _ = fs::remove_dir_all(&self.staging_dir);
    }

    /// Restore the original `.app` bundle / binary when spawning the updated binary fails.
    pub fn rollback(mut self) {
        self.committed = true;
        if self.target_path.is_dir() {
            let _ = fs::remove_dir_all(&self.target_path);
        } else {
            let _ = fs::remove_file(&self.target_path);
        }
        let _ = fs::rename(&self.backup_path, &self.target_path);
        let _ = fs::remove_dir_all(&self.staging_dir);
    }
}

impl Drop for StagedSwapRollback {
    fn drop(&mut self) {
        if !self.committed {
            if self.target_path.is_dir() {
                let _ = fs::remove_dir_all(&self.target_path);
            } else {
                let _ = fs::remove_file(&self.target_path);
            }
            let _ = fs::rename(&self.backup_path, &self.target_path);
            let _ = fs::remove_dir_all(&self.staging_dir);
        }
    }
}

pub fn stage_and_swap_macos_target(
    archive_path: &Path,
    current_exe: &Path,
) -> Result<(PathBuf, StagedSwapRollback)> {
    let exe_str = current_exe.to_string_lossy();
    if current_exe.starts_with("/Volumes/") || exe_str.contains("/AppTranslocation/") {
        bail!(
            "当前程序运行在只读磁盘映像 (/Volumes) 或系统隔离沙盒 (AppTranslocation) 中，请先将 ApusDesk.app 拖入「应用程序」文件夹后再执行热更新"
        );
    }

    let pid = std::process::id();

    if let Some(app_bundle) = find_enclosing_macos_app_bundle(current_exe) {
        let parent_dir = app_bundle
            .parent()
            .ok_or_else(|| anyhow!("无法定位 ApusDesk.app 所在父目录"))?;
        let stage_dir = parent_dir.join(format!(".apusdesk-stage-{pid}"));
        let _ = fs::remove_dir_all(&stage_dir);
        if let Err(e) = fs::create_dir_all(&stage_dir) {
            if e.kind() == io::ErrorKind::PermissionDenied {
                bail!(
                    "当前账户对 {} 没有写入权限，无法原位替换 ApusDesk.app",
                    parent_dir.display()
                );
            }
            if e.kind() == io::ErrorKind::ReadOnlyFilesystem {
                bail!(
                    "当前 ApusDesk.app 位于只读文件系统中 ({})，请先将其移入「应用程序」文件夹后再执行热更新",
                    parent_dir.display()
                );
            }
            return Err(e).context("创建应用更新暂存目录失败");
        }

        let extracted_app = match extract_macos_app_tar_gz(archive_path, &stage_dir) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
        };

        let backup_app = parent_dir.join(format!(".apusdesk-backup-{pid}.app"));
        let _ = fs::remove_dir_all(&backup_app);

        if let Err(e) = fs::rename(&app_bundle, &backup_app) {
            let _ = fs::remove_dir_all(&stage_dir);
            bail!(
                "无法移动旧版 ApusDesk.app 进行原子替换 ({}): {e}",
                app_bundle.display()
            );
        }

        if let Err(e) = fs::rename(&extracted_app, &app_bundle) {
            let _ = fs::rename(&backup_app, &app_bundle);
            let _ = fs::remove_dir_all(&stage_dir);
            bail!("替换新版 ApusDesk.app 失败（已自动回滚旧版本）: {e}");
        }

        let relaunch_exe = app_bundle
            .join("Contents")
            .join("MacOS")
            .join("ApusDesk");
        let guard = StagedSwapRollback {
            target_path: app_bundle,
            backup_path: backup_app,
            staging_dir: stage_dir,
            committed: false,
        };
        Ok((relaunch_exe, guard))
    } else {
        // Standalone Mach-O binary (not packaged inside `*.app/Contents/MacOS/*`)
        let parent_dir = current_exe
            .parent()
            .ok_or_else(|| anyhow!("无法定位当前程序所在目录"))?;
        let stage_dir = parent_dir.join(format!(".apusdesk-stage-{pid}"));
        let _ = fs::remove_dir_all(&stage_dir);
        if let Err(e) = fs::create_dir_all(&stage_dir) {
            if e.kind() == io::ErrorKind::PermissionDenied {
                bail!(
                    "当前账户对 {} 没有写入权限，无法原位替换可执行文件",
                    parent_dir.display()
                );
            }
            return Err(e).context("创建二进制更新暂存目录失败");
        }

        let extracted_app = match extract_macos_app_tar_gz(archive_path, &stage_dir) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
        };
        let new_bin = extracted_app
            .join("Contents")
            .join("MacOS")
            .join("ApusDesk");
        let backup_bin = parent_dir.join(format!(".apusdesk-old-{pid}"));
        let _ = fs::remove_file(&backup_bin);

        if let Err(e) = fs::rename(current_exe, &backup_bin) {
            let _ = fs::remove_dir_all(&stage_dir);
            bail!("移动旧版可执行文件失败: {e}");
        }
        if let Err(e) = fs::rename(&new_bin, current_exe) {
            let _ = fs::rename(&backup_bin, current_exe);
            let _ = fs::remove_dir_all(&stage_dir);
            bail!("写入新版可执行文件失败（已自动回滚）: {e}");
        }
        let guard = StagedSwapRollback {
            target_path: current_exe.to_path_buf(),
            backup_path: backup_bin,
            staging_dir: stage_dir,
            committed: false,
        };
        Ok((current_exe.to_path_buf(), guard))
    }
}

#[derive(Debug)]
struct InstallDirPermissionDenied(io::Error);

impl std::fmt::Display for InstallDirPermissionDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "安装目录写入权限不足: {}", self.0)
    }
}

impl std::error::Error for InstallDirPermissionDenied {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn is_permission_or_privilege_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
        || (cfg!(windows) && e.raw_os_error() == Some(1314))
}

/// Returns `true` iff `err` failed specifically because the target executable's installation
/// directory requires elevated write/rename permissions (as opposed to an error reading or
/// validating the downloaded update package).
pub fn is_install_dir_permission_denied(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.is::<InstallDirPermissionDenied>())
}

/// Atomically replace a writable Windows `.exe` in-place by renaming the running image to `.old`
/// and moving the verified `.new` executable into `target_exe`.
pub fn atomic_swap_windows_exe_in_place(
    package_path: &Path,
    artifact_name: &str,
    target_exe: &Path,
) -> Result<PathBuf> {
    let exe_dir = target_exe
        .parent()
        .ok_or_else(|| anyhow!("无法解析 ApusDesk.exe 所在目录"))?;
    let pid = std::process::id();
    let staged_new = exe_dir.join(format!(".ApusDesk.exe.new.{pid}"));
    let _ = fs::remove_file(&staged_new);

    // Probe write access in `exe_dir` BEFORE decompressing `package_path` so `%ProgramFiles%`
    // installs fail fast into UAC elevation and `package_path` read errors are never misclassified.
    match fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&staged_new)
    {
        Ok(probe) => drop(probe),
        Err(e) if is_permission_or_privilege_error(&e) => {
            return Err(anyhow::Error::new(InstallDirPermissionDenied(e))
                .context(format!("无权写入安装目录 {}", exe_dir.display())));
        }
        Err(e) => {
            return Err(e).with_context(|| format!("无法在安装目录创建暂存文件 {}", staged_new.display()));
        }
    }

    if let Err(e) = extract_windows_exe_from_package(package_path, artifact_name, &staged_new) {
        let _ = fs::remove_file(&staged_new);
        return Err(e);
    }

    let preferred_old = add_file_suffix(target_exe, ".old");
    let old_path = if !preferred_old.exists() || fs::remove_file(&preferred_old).is_ok() {
        preferred_old
    } else {
        exe_dir.join(format!(".ApusDesk.exe.old.{pid}"))
    };
    let _ = fs::remove_file(&old_path);

    if let Err(e) = fs::rename(target_exe, &old_path) {
        let _ = fs::remove_file(&staged_new);
        if is_permission_or_privilege_error(&e) {
            return Err(anyhow::Error::new(InstallDirPermissionDenied(e))
                .context("无权重命名安装目录中的旧版 ApusDesk.exe"));
        }
        return Err(e).context("重命名运行中的旧版 ApusDesk.exe 失败");
    }

    if let Err(e) = fs::rename(&staged_new, target_exe) {
        let _ = fs::rename(&old_path, target_exe);
        let _ = fs::remove_file(&staged_new);
        return Err(e).context("替换新版 ApusDesk.exe 失败（已自动回滚旧版本）");
    }

    Ok(old_path)
}

#[cfg(windows)]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingElevatedUpdateSpec {
    requester_pid: u32,
    config_dir: PathBuf,
    package_path: PathBuf,
    error_path: PathBuf,
    platform_key: String,
    manifest: UpdateManifest,
}

#[cfg(windows)]
#[derive(Debug, Default, Deserialize)]
struct MinimalPersistedUpdateState {
    #[serde(default)]
    highest_seen_version: Option<String>,
}

#[cfg(windows)]
fn default_pending_elevated_spec_path() -> PathBuf {
    default_update_config_dir()
        .join("updates")
        .join("elevated_apply.json")
}

/// Synchronously run the elevated self-updater (`current_exe() --apply-elevated-update=<spec_path>`)
/// via local UAC to verify and swap `%ProgramFiles%\ApusDesk\ApusDesk.exe` in place WITHOUT
/// spawning the GUI from the elevated process (preserving the caller's original non-elevated user
/// account, `%USERPROFILE%`, and Explorer drag-and-drop UIPI integrity level, while surfacing any
/// extraction/swap error back to the still-running GUI).
#[cfg(windows)]
fn run_uac_elevated_swap(spec: &PendingElevatedUpdateSpec, spec_path: &Path) -> Result<()> {
    use windows::{
        Win32::{
            Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
            System::{
                Com::{
                    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
                    CoUninitialize,
                },
                Threading::{GetExitCodeProcess, WaitForSingleObject},
            },
            UI::{
                Shell::{
                    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
                },
                WindowsAndMessaging::SW_HIDE,
            },
        },
        core::{HSTRING, Owned, PCWSTR, w},
    };

    let _ = fs::remove_file(&spec.error_path);
    atomic_write_json_0600(spec_path, spec)?;

    let hr =
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let need_uninit = hr.is_ok();
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }
    let _com = ComGuard(need_uninit);

    // Always invoke `std::env::current_exe()` (e.g. `%ProgramFiles%\ApusDesk\ApusDesk.exe`) —
    // never execute an unprivileged binary path before re-verifying inside the elevated process!
    let exe_hstr = HSTRING::from(std::env::current_exe()?.as_os_str());
    let mut quoted_arg = std::ffi::OsString::from("\"");
    quoted_arg.push(APPLY_ELEVATED_UPDATE_PREFIX);
    quoted_arg.push(spec_path.as_os_str());
    quoted_arg.push("\"");
    let args_hstr = HSTRING::from(&quoted_arg);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe_hstr.as_ptr()),
        lpParameters: PCWSTR(args_hstr.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            let _ = fs::remove_file(spec_path);
            let _ = fs::remove_file(&spec.error_path);
            if e.code() == ERROR_CANCELLED.to_hresult() {
                bail!("已取消管理员授权，热更新未执行，当前程序保持运行");
            }
            return Err(e.into());
        }
        if info.hProcess.is_invalid() {
            let _ = fs::remove_file(spec_path);
            let _ = fs::remove_file(&spec.error_path);
            bail!("管理员热更新辅助进程未启动");
        }
        let child = Owned::new(info.hProcess);
        let wait_rc = WaitForSingleObject(*child, 60_000);
        let _ = fs::remove_file(spec_path);
        if wait_rc != WAIT_OBJECT_0 {
            let _ = fs::remove_file(&spec.error_path);
            bail!("等待管理员热更新替换文件超时 (60s)");
        }
        let mut exit_code = 1u32;
        GetExitCodeProcess(*child, &mut exit_code)?;
        if exit_code != 0 {
            let detail = fs::read_to_string(&spec.error_path)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let _ = fs::remove_file(&spec.error_path);
            match detail {
                Some(msg) => bail!("管理员热更新失败：{msg}"),
                None => bail!("管理员热更新辅助进程异常退出 (exit={exit_code})"),
            }
        }
        let _ = fs::remove_file(&spec.error_path);
    }
    Ok(())
}

/// Entrypoint executed when `ApusDesk.exe` is launched with `--apply-elevated-update[=<spec_path>]` via UAC.
///
/// Security invariants:
/// 1. Target executable is ALWAYS `std::env::current_exe()` (never read from user-writable JSON).
/// 2. Reads `spec_path` with a strict `MAX_MANIFEST_BYTES` cap, opens `package_path` with
///    `FILE_SHARE_READ` ONLY (blocking concurrent user-space writes / TOCTOU) and strict
///    `asset.size <= MAX_PACKAGE_BYTES` cap, and re-verifies BOTH the ML-DSA-65 post-quantum
///    manifest/asset signatures against the compiled-in PQ public key AND strict SemVer
///    anti-downgrade + anti-rollback before swapping in place.
/// 3. Never spawns an elevated GUI/Agent process — exits `0` immediately after atomic swap so the
///    waiting non-elevated instance spawns the updated `ApusDesk.exe` under its own user token.
#[cfg(windows)]
pub fn run_elevated_windows_update_helper(
    current_version: &str,
    spec_path_override: Option<&Path>,
) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_SHARE_READ: u32 = 0x0000_0001;

    let spec_path = spec_path_override
        .map(Path::to_path_buf)
        .unwrap_or_else(default_pending_elevated_spec_path);

    let mut spec_file =
        fs::File::open(&spec_path).context("无法读取待执行的管理员热更新清单")?;
    let mut spec_bytes = Vec::with_capacity(4096);
    (&mut spec_file)
        .take((MAX_MANIFEST_BYTES as u64).saturating_add(1))
        .read_to_end(&mut spec_bytes)
        .context("读取管理员热更新清单失败")?;
    drop(spec_file);
    let _ = fs::remove_file(&spec_path);
    ensure!(
        spec_bytes.len() <= MAX_MANIFEST_BYTES,
        "管理员热更新清单文件超出最大允许长度 ({MAX_MANIFEST_BYTES} bytes)"
    );

    let spec: PendingElevatedUpdateSpec =
        serde_json::from_slice(&spec_bytes).context("解析管理员热更新参数失败")?;
    let error_path = spec.error_path.clone();

    let res: Result<()> = (|| {
        let trusted_pubkey = embedded_pq_pubkey_b64()
            .ok_or_else(|| anyhow!("当前构建未嵌入后量子更新公钥"))?;

        // 1. Re-verify ML-DSA-65 manifest signature, anti-downgrade & anti-rollback inside elevated process.
        let remote_ver = spec.manifest.verify(trusted_pubkey, false)?;
        let highest_seen = fs::read(spec.config_dir.join("update_state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<MinimalPersistedUpdateState>(&b).ok())
            .and_then(|s| s.highest_seen_version);
        ensure_strict_upgrade_allowed(current_version, highest_seen.as_deref(), &remote_ver)?;

        let asset = spec
            .manifest
            .platforms
            .get(&spec.platform_key)
            .ok_or_else(|| anyhow!("缺少平台条目 `{}`", spec.platform_key))?;
        ensure!(
            asset.size > 0 && asset.size <= MAX_PACKAGE_BYTES,
            "更新包大小超出允许上限 ({} bytes)",
            asset.size
        );

        // 2. Target is strictly our own protected kernel image path (`%ProgramFiles%\ApusDesk\ApusDesk.exe`).
        let self_exe = std::env::current_exe().context("无法获取当前程序路径")?;
        let exe_dir = self_exe
            .parent()
            .ok_or_else(|| anyhow!("无法定位安装目录"))?;

        // 3. Read `package_path` with `FILE_SHARE_READ` only (no write sharing -> zero TOCTOU),
        //    bounded strictly by `asset.size`, and verify SHA-256 + ML-DSA-65 asset signature!
        let mut locked_src = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&spec.package_path)
            .context("无法锁定更新包进行管理员复核")?;
        let src_len = locked_src.metadata()?.len();
        ensure!(
            src_len == asset.size,
            "更新包磁盘大小 ({src_len}) 与后量子签名清单大小 ({}) 不一致",
            asset.size
        );

        let mut pkg_bytes = Vec::with_capacity(asset.size as usize);
        (&mut locked_src)
            .take(asset.size.saturating_add(1))
            .read_to_end(&mut pkg_bytes)?;
        drop(locked_src);

        let digest = sha256_bytes(&pkg_bytes);
        spec.manifest.verify_downloaded_asset_bytes(
            &spec.platform_key,
            pkg_bytes.len() as u64,
            &digest,
            trusted_pubkey,
        )?;

        // 4. Clean up any dead-PID backups in `%ProgramFiles%\ApusDesk` while elevated, then copy
        //    the verified package into protected `exe_dir` and swap `self_exe` atomically in place.
        cleanup_install_dir(exe_dir);
        let protected_pkg = exe_dir.join(format!(".apusdesk-verified-pkg-{}", std::process::id()));
        fs::write(&protected_pkg, &pkg_bytes)?;
        let swap_res = atomic_swap_windows_exe_in_place(&protected_pkg, &asset.artifact, &self_exe);
        let _ = fs::remove_file(&protected_pkg);
        swap_res?;
        Ok(())
    })();

    if let Err(ref e) = res {
        let _ = fs::write(&error_path, format!("{e:#}"));
    }
    res
}

/// Apply the verified update package (`package_path`) in-place for the current platform and
/// spawn the updated `ApusDesk` binary with `--wait-for-apusdesk=<current_pid>`.
///
/// Once this returns `Ok(())`, the caller should immediately initiate graceful application exit.
pub fn apply_verified_update_and_spawn(
    package_path: &Path,
    artifact_name: &str,
    #[allow(unused_variables)] platform_key: &str,
    #[allow(unused_variables)] manifest: &UpdateManifest,
) -> Result<()> {
    let current_exe = std::env::current_exe().context("无法获取当前运行程序路径")?;
    let pid = std::process::id();

    #[cfg(target_os = "macos")]
    {
        let _ = artifact_name;
        let (relaunch_exe, guard) = stage_and_swap_macos_target(package_path, &current_exe)?;
        match Command::new(&relaunch_exe)
            .arg(format!("{WAIT_FOR_APUSDESK_PREFIX}{pid}"))
            .spawn()
        {
            Ok(_child) => {
                guard.commit_and_cleanup();
                if let Some(dl_stage) = package_path.parent() {
                    let _ = fs::remove_dir_all(dl_stage);
                }
                Ok(())
            }
            Err(e) => {
                guard.rollback();
                bail!("启动新版 ApusDesk 失败（已自动恢复原版本）: {e}");
            }
        }
    }

    #[cfg(windows)]
    {
        match atomic_swap_windows_exe_in_place(package_path, artifact_name, &current_exe) {
            Ok(old_exe) => {
                match Command::new(&current_exe)
                    .arg(format!("{WAIT_FOR_APUSDESK_PREFIX}{pid}"))
                    .spawn()
                {
                    Ok(_child) => {
                        if let Some(dl_stage) = package_path.parent() {
                            let _ = fs::remove_dir_all(dl_stage);
                        }
                        Ok(())
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&current_exe);
                        let _ = fs::rename(&old_exe, &current_exe);
                        bail!("启动新版 ApusDesk.exe 失败（已自动回滚原版本）: {e}");
                    }
                }
            }
            Err(err) => {
                if is_install_dir_permission_denied(&err) {
                    // Installed in `%ProgramFiles%\ApusDesk\ApusDesk.exe` while running non-elevated:
                    // run UAC elevated helper synchronously to re-verify ML-DSA-65 signature & swap
                    // `current_exe` in place, then spawn the updated `current_exe` under our own
                    // non-elevated user token!
                    let cfg_dir = default_update_config_dir();
                    let updates_dir = cfg_dir.join("updates");
                    fs::create_dir_all(&updates_dir)?;
                    let spec_path = updates_dir.join(format!("elevated_apply_{pid}.json"));
                    let error_path = updates_dir.join(format!("elevated_error_{pid}.txt"));
                    let spec = PendingElevatedUpdateSpec {
                        requester_pid: pid,
                        config_dir: cfg_dir,
                        package_path: package_path.to_path_buf(),
                        error_path,
                        platform_key: platform_key.to_string(),
                        manifest: manifest.clone(),
                    };
                    run_uac_elevated_swap(&spec, &spec_path)?;
                    if let Some(dl_stage) = package_path.parent() {
                        let _ = fs::remove_dir_all(dl_stage);
                    }
                    Command::new(&current_exe)
                        .arg(format!("{WAIT_FOR_APUSDESK_PREFIX}{pid}"))
                        .spawn()
                        .context("管理员已完成原位更新，但启动新版 ApusDesk.exe 失败")?;
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (package_path, artifact_name, current_exe, pid);
        bail!("当前操作系统暂不支持自动原位热替换，请前往下载页面获取新版安装包")
    }
}
