//! Version manifest (`latest.json`), deterministic length-prefixed ML-DSA-65 signing transcripts,
//! and SemVer anti-downgrade / anti-rollback enforcement.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail, ensure};
use fips204::ml_dsa_65;
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    ASSET_SIGN_CTX, MANIFEST_SIGN_CTX, PQ_SIGNATURE_ALGORITHM, constant_time_eq, decode_hex_32,
    encode_pq_public_key, parse_pq_public_key, pq_pubkey_fingerprint_hex, sign_transcript,
    verify_transcript,
};
use crate::url_guard::validate_download_url;

pub const CURRENT_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Default cardless zero-billing Cloudflare Pages custom domain in `alienware.eu.org` for mainland China direct pull.
pub const DEFAULT_UPDATE_BASE_URL: &str = "https://dl.alienware.eu.org";

/// Compatibility alias for `DEFAULT_UPDATE_BASE_URL`.
pub const DEFAULT_R2_UPDATE_BASE_URL: &str = DEFAULT_UPDATE_BASE_URL;

/// Cloudflare Pages Free single-file asset size ceiling (`25 MiB = 26,214,400 bytes`).
pub const CLOUDFLARE_PAGES_MAX_ASSET_BYTES: u64 = 25 * 1024 * 1024;

/// GitHub repository (`owner/repo`) used as secondary fallback download source.
pub const DEFAULT_GITHUB_REPO: &str = "GeniusZeroTwo/ApusDesk";

/// Hard upper bound on any single update archive (`256 MiB`) to prevent disk/memory exhaustion.
pub const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;

/// Hard upper bound on `latest.json` manifest size (`256 KiB`).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Hard upper bound on per-platform mirror/fallback URLs inside `latest.json`.
pub const MAX_ASSET_URLS: usize = 16;

/// Per-platform signed binary package descriptor inside `latest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformUpdateAsset {
    /// Pure basename of the update package (e.g. `ApusDesk-0.8.1-macos-arm64.app.tar.gz` or `ApusDesk-0.8.1-windows-x64.zip`).
    pub artifact: String,
    /// Ordered HTTPS download URLs (Cloudflare Pages custom domain primary -> GitHub Releases fallback).
    pub urls: Vec<String>,
    /// 64-char lowercase hex SHA-256 of the exact package bytes.
    pub sha256: String,
    /// Exact byte length of the update package.
    pub size: u64,
    /// Base64 NIST FIPS 204 ML-DSA-65 signature over `build_asset_transcript(...)` (`ctx = ASSET_SIGN_CTX`).
    pub signature: String,
}

/// Top-level `latest.json` release manifest published to Cloudflare Pages (`dl.alienware.eu.org`) and GitHub Releases.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateManifest {
    pub schema_version: u32,
    /// Canonical SemVer string without leading `v` (e.g. `"0.8.1"`).
    pub version: String,
    /// RFC 3339 UTC publication timestamp (e.g. `"2026-12-16T06:00:00Z"`).
    pub published_at: String,
    /// Human-readable release notes (plain text).
    #[serde(default)]
    pub notes: String,
    /// Cryptographic signature algorithm identifier (`"ml-dsa-65"`).
    pub signature_algorithm: String,
    /// 64-char SHA-256 hex fingerprint of the signing ML-DSA-65 public key.
    pub public_key_fingerprint: String,
    /// Target platform map (`"macos-arm64"`, `"macos-x64"`, `"windows-x64"`).
    pub platforms: BTreeMap<String, PlatformUpdateAsset>,
    /// Base64 NIST FIPS 204 ML-DSA-65 signature over `build_manifest_transcript(...)` (`ctx = MANIFEST_SIGN_CTX`).
    pub manifest_signature: String,
}

/// Unsigned input asset passed to `UpdateManifest::sign_new`.
#[derive(Debug, Clone)]
pub struct UnsignedAssetInput {
    pub platform: String,
    pub artifact: String,
    pub urls: Vec<String>,
    pub sha256: String,
    pub size: u64,
}

/// Normalize a version string (stripping an optional single leading `'v'` or `'V'`) and parse SemVer.
pub fn parse_normalized_semver(raw: &str) -> Result<(String, Version)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let ver = Version::parse(stripped)
        .with_context(|| format!("无效的语义化版本号 `{raw}` (期望如 0.8.1)"))?;
    Ok((ver.to_string(), ver))
}

/// Canonical platform key for the running OS + CPU architecture.
pub fn current_platform_key() -> Option<&'static str> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("macos-arm64")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("macos-x64")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("windows-x64")
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        Some("windows-arm64")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("linux-x64")
    } else {
        None
    }
}

/// Validate that `artifact` is a safe single filename with no path separators or traversal.
pub fn validate_artifact_filename(artifact: &str) -> Result<()> {
    ensure!(
        !artifact.is_empty() && artifact.len() <= 160,
        "更新包文件名长度无效"
    );
    ensure!(
        artifact != "."
            && artifact != ".."
            && !artifact.contains('/')
            && !artifact.contains('\\')
            && !artifact.contains("..")
            && !artifact.bytes().any(|b| b.is_ascii_control()),
        "更新包文件名包含非法路径字符: {artifact}"
    );
    Ok(())
}

pub fn validate_platform_key(platform: &str) -> Result<()> {
    ensure!(
        !platform.is_empty()
            && platform.len() <= 32
            && platform
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "无效的目标平台标识: {platform}"
    );
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("transcript field < 4GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Build the deterministic binary transcript signed by `PlatformUpdateAsset::signature`.
///
/// Binds `(version, platform, artifact, size, sha256_bytes)` together to prevent cross-platform
/// asset substitution, version freeze/re-labeling, and truncation attacks.
pub fn build_asset_transcript(
    version: &str,
    platform: &str,
    artifact: &str,
    size: u64,
    sha256_bytes: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"APUSDESK-PQ-ASSET-V1\0");
    push_len_prefixed(&mut buf, version.as_bytes());
    push_len_prefixed(&mut buf, platform.as_bytes());
    push_len_prefixed(&mut buf, artifact.as_bytes());
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(sha256_bytes);
    buf
}

/// Build the deterministic binary transcript signed by `UpdateManifest::manifest_signature`.
pub fn build_manifest_transcript(
    schema_version: u32,
    version: &str,
    published_at: &str,
    notes: &str,
    platforms: &BTreeMap<String, PlatformUpdateAsset>,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(b"APUSDESK-PQ-MANIFEST-V1\0");
    buf.extend_from_slice(&schema_version.to_be_bytes());
    push_len_prefixed(&mut buf, version.as_bytes());
    push_len_prefixed(&mut buf, published_at.as_bytes());
    push_len_prefixed(&mut buf, notes.as_bytes());
    let count = u32::try_from(platforms.len()).map_err(|_| anyhow!("平台条目过多"))?;
    buf.extend_from_slice(&count.to_be_bytes());
    for (platform_key, entry) in platforms {
        let digest = decode_hex_32(&entry.sha256)?;
        push_len_prefixed(&mut buf, platform_key.as_bytes());
        push_len_prefixed(&mut buf, entry.artifact.as_bytes());
        buf.extend_from_slice(&entry.size.to_be_bytes());
        buf.extend_from_slice(&digest);
        let url_count =
            u32::try_from(entry.urls.len()).map_err(|_| anyhow!("平台下载链接数量过多"))?;
        buf.extend_from_slice(&url_count.to_be_bytes());
        for u in &entry.urls {
            push_len_prefixed(&mut buf, u.as_bytes());
        }
    }
    Ok(buf)
}

impl UpdateManifest {
    /// Construct and sign a complete `UpdateManifest` (both per-platform asset signatures and
    /// top-level manifest signature) using NIST FIPS 204 `ML-DSA-65`, then self-verify before returning.
    pub fn sign_new(
        version_raw: &str,
        published_at: String,
        notes: String,
        assets: Vec<UnsignedAssetInput>,
        pk: ml_dsa_65::PublicKey,
        sk: &ml_dsa_65::PrivateKey,
        allow_loopback_http_for_test: bool,
    ) -> Result<Self> {
        ensure!(!assets.is_empty(), "至少需要提供一个平台的更新包才能生成 latest.json");
        let (canonical_version, _) = parse_normalized_semver(version_raw)?;
        ensure!(
            !published_at.trim().is_empty() && published_at.len() <= 64,
            "published_at 时间戳无效"
        );
        ensure!(notes.len() <= 32 * 1024, "更新说明过长 (>32 KiB)");

        let (pubkey_b64, pubkey_fp) = encode_pq_public_key(pk);
        let mut platforms = BTreeMap::new();

        for item in assets {
            validate_platform_key(&item.platform)?;
            validate_artifact_filename(&item.artifact)?;
            ensure!(
                item.size > 0 && item.size <= MAX_PACKAGE_BYTES,
                "更新包大小超出合法范围 ({} bytes)",
                item.size
            );
            ensure!(
                !item.urls.is_empty() && item.urls.len() <= MAX_ASSET_URLS,
                "平台 {} 下载链接数量无效 ({}，允许 1..={MAX_ASSET_URLS})",
                item.platform,
                item.urls.len()
            );
            let mut validated_urls = Vec::with_capacity(item.urls.len());
            for u in &item.urls {
                validated_urls.push(validate_download_url(u, allow_loopback_http_for_test)?);
            }
            let sha_lower = item.sha256.trim().to_ascii_lowercase();
            let sha_bytes = decode_hex_32(&sha_lower)?;
            let asset_transcript = build_asset_transcript(
                &canonical_version,
                &item.platform,
                &item.artifact,
                item.size,
                &sha_bytes,
            );
            let asset_sig = sign_transcript(sk, &asset_transcript, ASSET_SIGN_CTX)?;
            if platforms
                .insert(
                    item.platform.clone(),
                    PlatformUpdateAsset {
                        artifact: item.artifact,
                        urls: validated_urls,
                        sha256: sha_lower,
                        size: item.size,
                        signature: asset_sig,
                    },
                )
                .is_some()
            {
                bail!("重复的平台条目: {}", item.platform);
            }
        }

        let manifest_transcript = build_manifest_transcript(
            CURRENT_MANIFEST_SCHEMA_VERSION,
            &canonical_version,
            &published_at,
            &notes,
            &platforms,
        )?;
        let manifest_signature = sign_transcript(sk, &manifest_transcript, MANIFEST_SIGN_CTX)?;

        let manifest = Self {
            schema_version: CURRENT_MANIFEST_SCHEMA_VERSION,
            version: canonical_version,
            published_at,
            notes,
            signature_algorithm: PQ_SIGNATURE_ALGORITHM.to_string(),
            public_key_fingerprint: pubkey_fp,
            platforms,
            manifest_signature,
        };
        // Self-verify immediately to prevent any faulty key/signature from ever being emitted.
        manifest.verify(&pubkey_b64, allow_loopback_http_for_test)?;
        Ok(manifest)
    }

    /// Cryptographically verify the entire `UpdateManifest` and all platform asset entries
    /// against `trusted_pubkey_b64` (NIST FIPS 204 ML-DSA-65).
    pub fn verify(
        &self,
        trusted_pubkey_b64: &str,
        allow_loopback_http_for_test: bool,
    ) -> Result<Version> {
        ensure!(
            self.schema_version == CURRENT_MANIFEST_SCHEMA_VERSION,
            "不支持的版本清单格式 schema_version={}（请手动下载新版客户端）",
            self.schema_version
        );
        ensure!(
            self.signature_algorithm == PQ_SIGNATURE_ALGORITHM,
            "不支持的签名算法 `{}`（强制要求后量子 {}）",
            self.signature_algorithm,
            PQ_SIGNATURE_ALGORITHM
        );
        ensure!(!self.platforms.is_empty(), "版本清单中未包含任何平台更新包");
        ensure!(self.notes.len() <= 32 * 1024, "版本清单更新说明超出长度限制");

        let (pk, pk_bytes) = parse_pq_public_key(trusted_pubkey_b64)?;
        let expected_fp = pq_pubkey_fingerprint_hex(&pk_bytes);
        let claimed_fp = self.public_key_fingerprint.trim().to_ascii_lowercase();
        ensure!(
            constant_time_eq(expected_fp.as_bytes(), claimed_fp.as_bytes()),
            "更新包后量子签名公钥指纹不匹配（本地信任指纹 {}…，远端清单指纹 {}…）",
            &expected_fp[..12],
            &claimed_fp[..claimed_fp.len().min(12)]
        );

        let (canonical_ver_str, parsed_ver) = parse_normalized_semver(&self.version)?;
        ensure!(
            self.version == canonical_ver_str,
            "清单版本号必须为规范 SemVer 格式（不能带前导 v）: {}",
            self.version
        );

        for (platform_key, entry) in &self.platforms {
            validate_platform_key(platform_key)?;
            validate_artifact_filename(&entry.artifact)?;
            ensure!(
                entry.size > 0 && entry.size <= MAX_PACKAGE_BYTES,
                "平台 {platform_key} 更新包大小异常: {} bytes",
                entry.size
            );
            ensure!(
                !entry.urls.is_empty() && entry.urls.len() <= MAX_ASSET_URLS,
                "平台 {platform_key} 下载链接数量异常 ({}，允许 1..={MAX_ASSET_URLS})",
                entry.urls.len()
            );
            for u in &entry.urls {
                validate_download_url(u, allow_loopback_http_for_test)?;
            }
            ensure!(
                entry
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "平台 {platform_key} SHA-256 必须为 64 位小写十六进制"
            );
            let sha_bytes = decode_hex_32(&entry.sha256)?;
            let asset_transcript = build_asset_transcript(
                &self.version,
                platform_key,
                &entry.artifact,
                entry.size,
                &sha_bytes,
            );
            verify_transcript(&pk, &asset_transcript, &entry.signature, ASSET_SIGN_CTX)
                .with_context(|| format!("平台 {platform_key} 更新包后量子签名验证失败"))?;
        }

        let manifest_transcript = build_manifest_transcript(
            self.schema_version,
            &self.version,
            &self.published_at,
            &self.notes,
            &self.platforms,
        )?;
        verify_transcript(
            &pk,
            &manifest_transcript,
            &self.manifest_signature,
            MANIFEST_SIGN_CTX,
        )
        .context("latest.json 清单整体 ML-DSA-65 后量子签名验证失败")?;

        Ok(parsed_ver)
    }

    /// Verify a downloaded file's actual `(byte_size, sha256_bytes)` against both the manifest's
    /// platform entry AND the ML-DSA-65 per-asset signature directly.
    pub fn verify_downloaded_asset_bytes(
        &self,
        platform_key: &str,
        actual_size: u64,
        actual_sha256: &[u8; 32],
        trusted_pubkey_b64: &str,
    ) -> Result<()> {
        let (pk, _) = parse_pq_public_key(trusted_pubkey_b64)?;
        let entry = self
            .platforms
            .get(platform_key)
            .ok_or_else(|| anyhow!("当前清单未包含平台 `{platform_key}` 的更新包"))?;

        ensure!(
            actual_size == entry.size,
            "更新包字节大小不匹配：期望 {} 字节，实际下载 {} 字节",
            entry.size,
            actual_size
        );
        let expected_sha = decode_hex_32(&entry.sha256)?;
        ensure!(
            constant_time_eq(actual_sha256, &expected_sha),
            "更新包 SHA-256 完整性校验失败（文件可能损坏或被中间人篡改）"
        );

        let transcript = build_asset_transcript(
            &self.version,
            platform_key,
            &entry.artifact,
            actual_size,
            actual_sha256,
        );
        verify_transcript(&pk, &transcript, &entry.signature, ASSET_SIGN_CTX)
            .context("下载完成的更新包 ML-DSA-65 后量子签名复核失败")?;
        Ok(())
    }
}

/// Result of comparing a PQ-verified remote manifest version against current & highest-seen versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionDisposition {
    /// Strictly newer version (`remote > current` and `remote >= highest_seen`).
    UpdateAvailable(Version),
    /// Running binary is already equal to `remote` (and not rolled back below `highest_seen`).
    UpToDate(Version),
    /// Running binary is newer than the published manifest (e.g. unreleased local dev build).
    /// Must NEVER be offered as an update or installed.
    CurrentIsNewer { current: Version, remote: Version },
}

/// Evaluate anti-downgrade & anti-rollback rules on an already PQ-verified `remote_version`.
///
/// - Rejects rollback attacks where `remote_version < highest_seen_version` while `remote_version >= current_version`
///   (or when `remote_version == current_version < highest_seen_version`? No: if `current < highest_seen` and
///   `remote < highest_seen`, a mirror is serving a stale/rolled-back manifest older than a previously
///   PQ-verified release!).
pub fn evaluate_version_upgrade(
    current_version_raw: &str,
    highest_seen_raw: Option<&str>,
    remote_version: &Version,
) -> Result<VersionDisposition> {
    let (_, current_ver) = parse_normalized_semver(current_version_raw)?;
    let highest_opt = highest_seen_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| parse_normalized_semver(s).ok().map(|(_, v)| v));

    if let Some(ref highest) = highest_opt
        && remote_version < highest
    {
        bail!(
            "检测到版本回滚风险：本机曾验证过更新的官方签名版本 v{highest}，拒绝回退到旧清单 v{remote_version}"
        );
    }

    if remote_version > &current_ver {
        Ok(VersionDisposition::UpdateAvailable(remote_version.clone()))
    } else if remote_version == &current_ver {
        Ok(VersionDisposition::UpToDate(remote_version.clone()))
    } else {
        Ok(VersionDisposition::CurrentIsNewer {
            current: current_ver,
            remote: remote_version.clone(),
        })
    }
}

/// Strict pre-install assertion requiring `remote_version > max(current_version, highest_seen - epsilon)`.
/// Specifically: `remote_version` MUST be strictly greater than `current_version` AND `>= highest_seen`.
pub fn ensure_strict_upgrade_allowed(
    current_version_raw: &str,
    highest_seen_raw: Option<&str>,
    remote_version: &Version,
) -> Result<()> {
    match evaluate_version_upgrade(current_version_raw, highest_seen_raw, remote_version)? {
        VersionDisposition::UpdateAvailable(_) => Ok(()),
        VersionDisposition::UpToDate(cur) => {
            bail!("当前已是最新版本 v{cur}，无需重复覆盖安装")
        }
        VersionDisposition::CurrentIsNewer { current, remote } => {
            bail!("安全防降级拦截：当前运行版本 v{current} 高于目标版本 v{remote}")
        }
    }
}
