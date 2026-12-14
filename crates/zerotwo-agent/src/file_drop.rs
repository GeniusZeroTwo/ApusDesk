//! Interactive file drops share the authenticated QUIC connection but never
//! put file contents through the webview or the video/control queues.
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tempfile::TempPath;
use tokio::fs;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use zerotwo_net::ZeroTwoClientSession;
use zerotwo_proto::{
    DropAction, DropFile, PermissionLevel, RpcRequest, RpcResponse, read_frame, write_frame,
};

use crate::AgentCore;

const IDLE: Duration = Duration::from_secs(30);
const MAX_FILES: usize = 128;
const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;

fn validate(files: &[DropFile]) -> Result<u64> {
    ensure!(
        (1..=MAX_FILES).contains(&files.len()),
        "一次可拖放 1–128 个文件"
    );
    let mut total = 0;
    for file in files {
        let name = &file.name;
        ensure!(
            !name.is_empty()
                && !name.ends_with(['.', ' '])
                && !name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
                && !name.chars().any(char::is_control),
            "无效的文件名"
        );
        ensure!(
            file.size <= MAX_BYTES - total,
            "每次拖放总大小不能超过 8 GiB"
        );
        total += file.size;
    }
    Ok(total)
}

async fn manifest(paths: &[PathBuf]) -> Result<Vec<DropFile>> {
    ensure!(paths.len() <= MAX_FILES, "一次最多拖放 128 个文件");
    let mut files = Vec::new();
    for path in paths {
        let meta = fs::symlink_metadata(path).await?;
        ensure!(meta.is_file(), "仅支持普通文件，请先将文件夹压缩");
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("无效的文件名")?;
        files.push(DropFile {
            name: name.into(),
            size: meta.len(),
        });
    }
    validate(&files)?;
    Ok(files)
}

async fn copy_exact(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl AsyncWrite + Unpin,
    mut remaining: u64,
    progress: &mut impl FnMut(u64),
) -> Result<()> {
    let mut buf = vec![0; 128 * 1024];
    while remaining > 0 {
        let n = remaining.min(buf.len() as u64) as usize;
        timeout(IDLE, src.read_exact(&mut buf[..n])).await??;
        timeout(IDLE, dst.write_all(&buf[..n])).await??;
        remaining -= n as u64;
        progress(n as u64);
    }
    dst.flush().await?;
    Ok(())
}

async fn send_files(
    paths: &[PathBuf],
    files: &[DropFile],
    mut out: impl AsyncWrite + Unpin,
    mut progress: impl FnMut(u64),
) -> Result<()> {
    for (path, file) in paths.iter().zip(files) {
        let src = fs::File::open(path).await?;
        let meta = src.metadata().await?;
        ensure!(
            meta.is_file() && meta.len() == file.size,
            "传输期间源文件已变化"
        );
        copy_exact(src, &mut out, file.size, &mut progress).await?;
    }
    Ok(())
}

async fn receive_files(
    dir: &Path,
    files: &[DropFile],
    mut input: impl AsyncRead + Unpin,
    mut progress: impl FnMut(u64),
) -> Result<Vec<TempPath>> {
    validate(files)?;
    fs::create_dir_all(dir).await?;
    ensure!(fs::symlink_metadata(dir).await?.is_dir(), "接收目录无效");
    let mut staged = Vec::new();
    for file in files {
        let (dest, temp) = tempfile::NamedTempFile::new_in(dir)?.into_parts();
        copy_exact(
            &mut input,
            fs::File::from_std(dest),
            file.size,
            &mut progress,
        )
        .await?;
        staged.push(temp);
    }
    Ok(staged)
}

fn publish(staged: Vec<TempPath>, files: &[DropFile]) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for (mut temp, file) in staged.into_iter().zip(files) {
        let name = Path::new(&file.name);
        let stem = name.file_stem().context("无效的文件名")?.to_string_lossy();
        let ext = name
            .extension()
            .map(|s| format!(".{}", s.to_string_lossy()))
            .unwrap_or_default();
        let mut target = temp.with_file_name(name);
        for n in 1.. {
            match temp.persist_noclobber(&target) {
                Ok(()) => break,
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists && n <= 999 => {
                    temp = e.path;
                    target = temp.with_file_name(format!("{stem} ({n}){ext}"));
                }
                Err(e) => return Err(e.error.into()),
            }
        }
        paths.push(target);
    }
    Ok(paths)
}

pub(super) async fn serve(
    core: &AgentCore,
    action: DropAction,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
) -> Result<()> {
    send.set_priority(-2)?;
    let check = || -> Result<()> {
        ensure!(
            core.permission() == PermissionLevel::FullAccess,
            "被控端未授权完全控制"
        );
        Ok(())
    };
    match action {
        DropAction::Upload(files) => {
            validate(&files)?;
            let dir = core.drop_dir.as_deref().context("找不到被控端下载目录")?;
            write_frame(send, &RpcResponse::FileDropReady { files: vec![] }).await?;
            let staged = receive_files(dir, &files, &mut *recv, |_| {}).await?;
            // A cancelled stream must never publish even a zero-length file.
            ensure!(
                timeout(IDLE, recv.read_to_end(1)).await?? == [1],
                "文件传输已取消"
            );
            check()?;
            publish(staged, &files)?;
        }
        DropAction::TakeDrag | DropAction::CopiedFiles => {
            let ctrl = core.control.clone();
            let paths = tokio::task::spawn_blocking(move || match action {
                DropAction::TakeDrag => ctrl.take_file_drag(),
                _ => ctrl.clipboard_files(),
            })
            .await??;
            let files = manifest(&paths).await?;
            check()?;
            write_frame(
                send,
                &RpcResponse::FileDropReady {
                    files: files.clone(),
                },
            )
            .await?;
            send_files(&paths, &files, send, |_| {}).await?;
        }
    }
    Ok(())
}

async fn response(recv: &mut quinn::RecvStream) -> Result<RpcResponse> {
    let response = timeout(IDLE, read_frame(recv))
        .await?
        .context("未收到文件响应，请确认两端均已升级")?;
    if let RpcResponse::Error { code, message } = response {
        if code == "permission_denied" {
            bail!("文件拖放需要被控端授予完全控制权限");
        }
        bail!("{message}");
    }
    Ok(response)
}

/// Local sources are supplied only by the native drop event. Downloads
/// always go to a private staging directory until the OS drag starts.
pub enum Transfer<'a> {
    Upload(&'a [PathBuf]),
    Download { dir: &'a Path, from_drag: bool },
}

pub async fn transfer(
    session: &ZeroTwoClientSession,
    transfer: Transfer<'_>,
    mut progress: impl FnMut(u64, u64),
) -> Result<Vec<PathBuf>> {
    let (mut send, mut recv) = timeout(IDLE, session.connection().open_bi()).await??;
    send.set_priority(-2)?;
    let action = match transfer {
        Transfer::Upload(paths) => DropAction::Upload(manifest(paths).await?),
        Transfer::Download {
            from_drag: true, ..
        } => DropAction::TakeDrag,
        Transfer::Download { .. } => DropAction::CopiedFiles,
    };
    write_frame(
        &mut send,
        &RpcRequest::FileDrop {
            action: action.clone(),
        },
    )
    .await?;
    let RpcResponse::FileDropReady { files } = response(&mut recv).await? else {
        bail!("被控端未就绪");
    };
    let mut done = 0;
    let mut advance = |n, total| {
        done += n;
        progress(done, total);
    };
    match transfer {
        Transfer::Upload(paths) => {
            let DropAction::Upload(files) = action else {
                unreachable!()
            };
            let total = validate(&files)?;
            send_files(paths, &files, &mut send, |n| advance(n, total)).await?;
            send.write_all(&[1]).await?;
            send.finish()?;
            ensure!(
                matches!(response(&mut recv).await?, RpcResponse::FileDropComplete),
                "发送未完成"
            );
            Ok(Vec::new())
        }
        Transfer::Download { dir, .. } => {
            send.finish()?;
            let total = validate(&files)?;
            let staged = receive_files(dir, &files, &mut recv, |n| advance(n, total)).await?;
            ensure!(
                matches!(response(&mut recv).await?, RpcResponse::FileDropComplete),
                "接收未完成"
            );
            publish(staged, &files)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authenticated_file_drop_enforces_permissions_and_roundtrips() -> Result<()> {
        use std::sync::Arc;
        use zerotwo_capture::{CaptureService, DpiMapper, SyntheticScreenCapturer};
        use zerotwo_control::{KillSwitch, MockControlBackend};
        use zerotwo_net::{NodeIdentity, ZeroTwoEndpoint};
        let bind = || {
            ZeroTwoEndpoint::bind_addr(
                "127.0.0.1:0".parse().unwrap(),
                NodeIdentity::generate().unwrap(),
            )
        };
        let host = bind()?;
        let addr = host.local_addr()?;
        let pin = host.identity().fingerprint_hex.clone();
        let ctrl = Arc::new(MockControlBackend::new());
        let mut core = AgentCore::new(
            crate::AgentConfig::new("test", PermissionLevel::ControlInput, addr.port()),
            CaptureService::new(
                Arc::new(SyntheticScreenCapturer::retina_single_display()),
                Arc::new(DpiMapper::new()),
            ),
            ctrl.clone(),
            KillSwitch::new(),
        );
        let root = tempfile::tempdir()?;
        let inbox = root.path().join("inbox");
        core.drop_dir = Some(inbox.clone());
        let agent = core.clone();
        let server = tokio::spawn(async move { agent.serve_endpoint(host).await });
        let client = bind()?;
        let session = client
            .connect_direct_immediate(addr, "test", Some(pin), "files", Duration::from_secs(4))
            .await?;
        let paths = [root.path().join("测试.bin")];
        let data: Vec<u8> = (0..1_200_001).map(|v| v as u8).collect();
        fs::write(&paths[0], &data).await?;
        let fetch = || Transfer::Download {
            dir: root.path(),
            from_drag: true,
        };
        assert!(
            transfer(&session, Transfer::Upload(&paths), |_, _| {})
                .await
                .is_err()
        );
        assert!(!inbox.exists());
        core.set_permission(PermissionLevel::FullAccess);
        transfer(&session, Transfer::Upload(&paths), |_, _| {}).await?;
        let sent = inbox.join("测试.bin");
        assert_eq!(fs::read(&sent).await?, data);
        ctrl.set_drag_files(vec![sent]);
        core.set_permission(PermissionLevel::ObserveOnly);
        assert!(transfer(&session, fetch(), |_, _| {}).await.is_err());
        core.set_permission(PermissionLevel::FullAccess);
        let saved = transfer(&session, fetch(), |_, _| {}).await?;
        assert_eq!(saved, [root.path().join("测试 (1).bin")]);
        assert_eq!(fs::read(&saved[0]).await?, data);
        session.close("done");
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn batch_is_binary_safe_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [dir.path().join("测试.bin"), dir.path().join("empty")];
        let payload = vec![0xfa; 310_001];
        fs::write(&paths[0], &payload).await.unwrap();
        fs::write(&paths[1], []).await.unwrap();
        let files = manifest(&paths).await.unwrap();
        let (mut a, mut b) = tokio::io::duplex(4096);
        let (sent, received) = tokio::join!(
            send_files(&paths, &files, &mut a, |_| {}),
            receive_files(dir.path(), &files, &mut b, |_| {})
        );
        sent.unwrap();
        let saved = publish(received.unwrap(), &files).unwrap();
        assert_eq!(saved[0], dir.path().join("测试 (1).bin"));
        assert_eq!(fs::read(&saved[0]).await.unwrap(), payload);
        assert_eq!(fs::read(&saved[1]).await.unwrap(), Vec::<u8>::new());
    }

    #[tokio::test]
    async fn rejects_unsafe_paths_and_cleans_up_interrupted_batch() {
        for name in ["..", ".", "/abs", "../x", "a\\b", "c:foo", "a\0b"] {
            assert!(
                validate(&[DropFile {
                    name: name.into(),
                    size: 0
                }])
                .is_err()
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let files = [DropFile {
            name: "incomplete".into(),
            size: 4,
        }];
        assert!(
            receive_files(dir.path(), &files, &[1, 2][..], |_| {})
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
