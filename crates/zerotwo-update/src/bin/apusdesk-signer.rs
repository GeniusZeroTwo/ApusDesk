//! `apusdesk-signer`: Pure-Rust NIST FIPS 204 ML-DSA-65 Post-Quantum key generator, public-key
//! extractor, `latest.json` release manifest signer, and CI verifier.
//!
//! Compiles with `--no-default-features` in ~3 seconds on Linux, macOS, and Windows with zero
//! system C dependencies.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::Utc;
use sha2::{Digest, Sha256};
use zerotwo_update::{
    CLOUDFLARE_PAGES_MAX_ASSET_BYTES, DEFAULT_GITHUB_REPO, DEFAULT_UPDATE_BASE_URL,
    UnsignedAssetInput, UpdateManifest, embedded_pq_pubkey_b64, encode_pq_public_key,
    generate_pq_keypair, hex_encode_lower, normalize_https_base_url, parse_normalized_semver,
    parse_pq_public_key, parse_pq_signing_key, pq_pubkey_fingerprint_hex,
};

fn print_usage() {
    eprintln!(
        "ApusDesk Post-Quantum Release Signer (NIST FIPS 204 ML-DSA-65)\n\
         \n\
         Usage:\n\
           apusdesk-signer keygen [--out-seed <FILE>]\n\
           apusdesk-signer pubkey [--check-embedded]\n\
           apusdesk-signer sign-manifest --version <VER> --output <latest.json> [options]\n\
           apusdesk-signer verify --manifest <latest.json> [--pubkey <BASE64>] [artifact checks]\n\
         \n\
         Options for `sign-manifest`:\n\
           --version <VER>          Release version / tag (e.g. v0.8.1 or 0.8.1)\n\
           --output <PATH>          Output path for signed latest.json\n\
           --base-url <URL>         Cloudflare Pages custom domain (default: {DEFAULT_UPDATE_BASE_URL})\n\
           --github-repo <REPO>     Fallback GitHub repo owner/name (default: {DEFAULT_GITHUB_REPO}, `none` to omit)\n\
           --release-tag <TAG>      Tag folder name on Cloudflare Pages / GitHub Release (default: v<VERSION>)\n\
           --cf-pages-25mib-fallback Omit Cloudflare Pages URL for any asset > 25 MiB and route it directly to GitHub Releases\n\
           --enforce-cf-pages-limit Fail if any signed asset exceeds Cloudflare Pages 25 MiB single-file limit\n\
           --notes <TEXT>           Release notes string\n\
           --notes-file <PATH>      Read release notes from UTF-8 file\n\
           --published-at <RFC3339> Explicit timestamp (default: current UTC time)\n\
           --macos-arm64 <PATH>     Path to ApusDesk-*-macos-arm64.app.tar.gz\n\
           --macos-x64 <PATH>       Path to ApusDesk-*-macos-x64.app.tar.gz\n\
           --windows-x64 <PATH>     Path to ApusDesk-*-windows-x64.zip (or .exe)\n\
           --key-file <PATH>        Read signing key from file instead of APUSDESK_UPDATE_SIGNING_KEY env\n\
         \n\
         Options for `verify`:\n\
           --manifest <PATH>        Path to latest.json\n\
           --pubkey <BASE64>        Trusted ML-DSA-65 public key (defaults to APUSDESK_UPDATE_PQ_PUBKEY or embedded)\n\
           --macos-arm64 <PATH>     Verify actual macOS arm64 package size, SHA-256 & ML-DSA-65 asset signature\n\
           --macos-x64 <PATH>       Verify actual macOS x64 package size, SHA-256 & ML-DSA-65 asset signature\n\
           --windows-x64 <PATH>     Verify actual Windows x64 package size, SHA-256 & ML-DSA-65 asset signature"
    );
}

fn hash_file_sha256_and_size(path: &Path) -> Result<([u8; 32], u64)> {
    let mut f = fs::File::open(path)
        .with_context(|| format!("无法打开构建产物文件: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    ensure!(total > 0, "构建产物文件为空: {}", path.display());
    Ok((hasher.finalize().into(), total))
}

fn load_signing_key_raw(key_file: Option<&Path>) -> Result<zeroize::Zeroizing<String>> {
    if let Some(path) = key_file {
        let content = fs::read_to_string(path)
            .with_context(|| format!("无法读取签名私钥文件: {}", path.display()))?;
        return Ok(zeroize::Zeroizing::new(content));
    }
    let env_val = std::env::var("APUSDESK_UPDATE_SIGNING_KEY")
        .context("未设置环境变量 APUSDESK_UPDATE_SIGNING_KEY（或传入 --key-file）")?;
    Ok(zeroize::Zeroizing::new(env_val))
}

fn cmd_keygen(args: &[String]) -> Result<()> {
    let mut out_seed: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-seed" if i + 1 < args.len() => {
                out_seed = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => bail!("未知参数 `{other}`"),
        }
    }

    let mat = generate_pq_keypair()?;
    if let Some(path) = out_seed {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, mat.seed_hex.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        eprintln!("私钥种子已安全写入 (0600): {}", path.display());
    }

    println!("# === NIST FIPS 204 ML-DSA-65 后量子热更新签名密钥对 ===");
    println!("# 1. 请将下方私钥种子存入 GitHub Actions Repository Secret `APUSDESK_UPDATE_SIGNING_KEY`（切勿提交到 Git）：");
    println!("APUSDESK_UPDATE_SIGNING_KEY={}", *mat.seed_hex);
    println!();
    println!("# 2. 公钥指纹 (SHA-256)：");
    println!("PUBLIC_KEY_FINGERPRINT={}", mat.public_key_fingerprint);
    println!();
    println!("# 3. 后量子验证公钥 (Base64, 1952 bytes) — 可填入 GitHub Actions Variable `APUSDESK_UPDATE_PQ_PUBKEY`");
    println!("#    或写入 crates/zerotwo-update/src/crypto.rs 的 BUILTIN_UPDATE_PQ_PUBKEY_B64：");
    println!("APUSDESK_UPDATE_PQ_PUBKEY={}", mat.public_key_b64);
    Ok(())
}

fn cmd_pubkey(args: &[String]) -> Result<()> {
    let mut key_file: Option<PathBuf> = None;
    let mut check_embedded = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key-file" if i + 1 < args.len() => {
                key_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--check-embedded" => {
                check_embedded = true;
                i += 1;
            }
            other => bail!("未知参数 `{other}`"),
        }
    }

    let raw_sk = load_signing_key_raw(key_file.as_deref())?;
    let (pk, _sk) = parse_pq_signing_key(&raw_sk)?;
    let (pk_b64, derived_fp) = encode_pq_public_key(pk);

    if check_embedded
        && let Some(embedded) = embedded_pq_pubkey_b64()
    {
        let (_, emb_bytes) = parse_pq_public_key(embedded)?;
        let emb_fp = pq_pubkey_fingerprint_hex(&emb_bytes);
        ensure!(
            emb_fp == derived_fp,
            "内置公钥指纹 ({emb_fp}) 与 APUSDESK_UPDATE_SIGNING_KEY 推导出的公钥指纹 ({derived_fp}) 不一致！"
        );
    }

    println!("{pk_b64}");
    Ok(())
}

fn cmd_sign_manifest(args: &[String]) -> Result<()> {
    let mut version: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut primary_base = DEFAULT_UPDATE_BASE_URL.to_string();
    let mut github_repo = Some(DEFAULT_GITHUB_REPO.to_string());
    let mut release_tag: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut notes_file: Option<PathBuf> = None;
    let mut published_at: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut enforce_cf_pages_limit = false;
    let mut cf_pages_25mib_fallback = false;
    let mut platform_files: Vec<(String, PathBuf)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" if i + 1 < args.len() => {
                version = Some(args[i + 1].clone());
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--base-url" | "--r2-base-url" if i + 1 < args.len() => {
                primary_base = args[i + 1].clone();
                i += 2;
            }
            "--enforce-cf-pages-limit" => {
                enforce_cf_pages_limit = true;
                i += 1;
            }
            "--cf-pages-25mib-fallback" => {
                cf_pages_25mib_fallback = true;
                i += 1;
            }
            "--github-repo" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                github_repo = if v.is_empty() || v.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(v.to_string())
                };
                i += 2;
            }
            "--release-tag" if i + 1 < args.len() => {
                release_tag = Some(args[i + 1].trim().to_string());
                i += 2;
            }
            "--notes" if i + 1 < args.len() => {
                notes = Some(args[i + 1].clone());
                i += 2;
            }
            "--notes-file" if i + 1 < args.len() => {
                notes_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--published-at" if i + 1 < args.len() => {
                published_at = Some(args[i + 1].clone());
                i += 2;
            }
            "--key-file" if i + 1 < args.len() => {
                key_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            flag @ ("--macos-arm64" | "--macos-x64" | "--windows-x64" | "--windows-arm64" | "--linux-x64")
                if i + 1 < args.len() =>
            {
                let platform = flag.trim_start_matches("--").to_string();
                platform_files.push((platform, PathBuf::from(&args[i + 1])));
                i += 2;
            }
            other => bail!("未知或缺少值的参数 `{other}`"),
        }
    }

    let ver_raw = version.ok_or_else(|| anyhow!("缺少必填参数 --version"))?;
    let out_path = output.ok_or_else(|| anyhow!("缺少必填参数 --output"))?;
    ensure!(
        !platform_files.is_empty(),
        "请至少指定一个平台产物（如 --macos-arm64 / --windows-x64）"
    );

    let (canonical_ver, _) = parse_normalized_semver(&ver_raw)?;
    let tag = release_tag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("v{canonical_ver}"));
    let clean_primary_base = normalize_https_base_url(&primary_base)?;

    let final_notes = if let Some(nf) = notes_file {
        fs::read_to_string(&nf)
            .with_context(|| format!("读取 --notes-file 失败: {}", nf.display()))?
            .trim()
            .to_string()
    } else {
        notes.unwrap_or_else(|| format!("ApusDesk v{canonical_ver} 版本更新"))
    };

    let pub_time = published_at.unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));

    let raw_sk = load_signing_key_raw(key_file.as_deref())?;
    let (pk, sk) = parse_pq_signing_key(&raw_sk)?;

    let mut assets = Vec::with_capacity(platform_files.len());
    for (platform, file_path) in &platform_files {
        let artifact = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("无法提取产物文件名: {}", file_path.display()))?
            .to_string();
        let (digest, size) = hash_file_sha256_and_size(file_path)?;
        let mut include_primary_url = true;
        if size > CLOUDFLARE_PAGES_MAX_ASSET_BYTES {
            if enforce_cf_pages_limit {
                bail!(
                    "平台 {platform} 产物 {artifact} 体积为 {size} bytes，超出 Cloudflare Pages Free 单文件 25 MiB ({CLOUDFLARE_PAGES_MAX_ASSET_BYTES} bytes) 上限"
                );
            } else if cf_pages_25mib_fallback {
                ensure!(
                    github_repo.is_some(),
                    "平台 {platform} 产物 {artifact} 体积为 {size} bytes，超出 Cloudflare Pages 单文件 25 MiB 上限且未配置 --github-repo 兜底仓库"
                );
                include_primary_url = false;
                eprintln!(
                    "警告: 平台 {platform} 产物 {artifact} 体积 ({size} bytes) 超出 Cloudflare Pages 单文件 25 MiB 上限，已从 latest.json 省略 Pages 链接并直连 GitHub Releases 兜底源"
                );
            } else {
                eprintln!(
                    "警告: 平台 {platform} 产物 {artifact} 体积 ({size} bytes) 超出 Cloudflare Pages 单文件 25 MiB 上限，建议确认主源支持 >25 MiB 文件或启用 --cf-pages-25mib-fallback"
                );
            }
        }
        let sha_hex = hex_encode_lower(&digest);

        let mut urls = Vec::with_capacity(2);
        if include_primary_url {
            urls.push(format!("{clean_primary_base}/releases/{tag}/{artifact}"));
        }
        if let Some(ref repo) = github_repo {
            urls.push(format!(
                "https://github.com/{repo}/releases/download/{tag}/{artifact}"
            ));
        }

        assets.push(UnsignedAssetInput {
            platform: platform.clone(),
            artifact,
            urls,
            sha256: sha_hex,
            size,
        });
    }

    let manifest = UpdateManifest::sign_new(
        &canonical_ver,
        pub_time,
        final_notes,
        assets,
        pk,
        &sk,
        false,
    )?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let json_bytes = serde_json::to_vec_pretty(&manifest)?;
    fs::write(&out_path, json_bytes)?;

    eprintln!(
        "✓ 已生成并完成 ML-DSA-65 后量子签名的版本清单: {} (v{}, {} 个平台, 公钥指纹={}…)",
        out_path.display(),
        manifest.version,
        manifest.platforms.len(),
        &manifest.public_key_fingerprint[..16]
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<()> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut pubkey_opt: Option<String> = None;
    let mut platform_files: Vec<(String, PathBuf)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" | "-m" if i + 1 < args.len() => {
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--pubkey" if i + 1 < args.len() => {
                pubkey_opt = Some(args[i + 1].clone());
                i += 2;
            }
            flag @ ("--macos-arm64" | "--macos-x64" | "--windows-x64" | "--windows-arm64" | "--linux-x64")
                if i + 1 < args.len() =>
            {
                let platform = flag.trim_start_matches("--").to_string();
                platform_files.push((platform, PathBuf::from(&args[i + 1])));
                i += 2;
            }
            other => bail!("未知或缺少值的参数 `{other}`"),
        }
    }

    let m_path = manifest_path.ok_or_else(|| anyhow!("缺少必填参数 --manifest"))?;
    let pubkey = pubkey_opt
        .or_else(|| std::env::var("APUSDESK_UPDATE_PQ_PUBKEY").ok())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| embedded_pq_pubkey_b64().map(ToString::to_string))
        .ok_or_else(|| {
            anyhow!("请通过 --pubkey 或环境变量 APUSDESK_UPDATE_PQ_PUBKEY 指定验证公钥")
        })?;

    let raw = fs::read(&m_path)
        .with_context(|| format!("读取清单文件失败: {}", m_path.display()))?;
    let manifest: UpdateManifest =
        serde_json::from_slice(&raw).context("解析 latest.json 失败")?;

    let ver = manifest.verify(&pubkey, false)?;
    for (platform, path) in &platform_files {
        let (digest, size) = hash_file_sha256_and_size(path)?;
        manifest
            .verify_downloaded_asset_bytes(platform, size, &digest, &pubkey)
            .with_context(|| format!("平台 {platform} 磁盘文件 {} 校验失败", path.display()))?;
    }

    eprintln!(
        "✓ ML-DSA-65 后量子清单与产物校验全部通过: v{ver} ({} 个平台声明, {} 个本地产物核验成功)",
        manifest.platforms.len(),
        platform_files.len()
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(subcmd) = args.first().map(String::as_str) else {
        print_usage();
        std::process::exit(1);
    };

    let res = match subcmd {
        "keygen" => cmd_keygen(&args[1..]),
        "pubkey" => cmd_pubkey(&args[1..]),
        "sign-manifest" => cmd_sign_manifest(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(anyhow!("未知子命令 `{other}`")),
    };

    if let Err(e) = res {
        eprintln!("apusdesk-signer 错误: {e:#}");
        std::process::exit(1);
    }
}
